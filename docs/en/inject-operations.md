# Diagnose failures and check the validation and limits

By default, `inject-run` does not stop the loader when a rewrite fails.
This page explains how to find out why a hook is missing, which flags set the behavior on failure, how rewrites are checked, and what the limits are.

| Goal | Section |
|---|---|
| Know what happens to a load on failure, and use `--fail-closed` | [What happens when a rewrite fails](#what-happens-when-a-rewrite-fails) |
| Find the cause from the stderr lines | [Read the diagnostics on stderr](#read-the-diagnostics-on-stderr) |
| Read `refused` in the hooks file | [Fall back or refuse with EPERM](#fall-back-or-refuse-with-eperm) |
| Understand the retry after the kernel refuses a rewrite | [Retry a refused rewrite with fewer sites](#retry-a-refused-rewrite-with-fewer-sites) |
| Check rewrites, and use `--validate-regions` | [Scope of the load-stream check](#scope-of-the-load-stream-check), [Check rewrites with the region validator](#check-rewrites-with-the-region-validator) |
| Choose how the target stops, and know what happens to child processes | [Choose how the target stops on syscalls](#choose-how-the-target-stops-on-syscalls) |
| Check the equivalence claim and its premise | [Equivalence claim and its premise](#equivalence-claim-and-its-premise) |
| Check which programs and loaders are out of reach | [Limits](#limits), [Kernel requirements](#kernel-requirements) |

For how to write rules, see [Add hooks at load time with inject-run](inject-run.md).
The flags are:

```text
bpf-ninja inject-run [--config FILE] [--fail-closed] [--hooks-json FILE] [--lookups-json FILE [--lookups-kinds KINDS]] [--stop-every-syscall] [--validate-regions] -- TARGET [ARGS...]
```

## What happens when a rewrite fails

By default, when the transformation, the metadata, the BTF load, the substituted kernel load or the checker fails, the original program loads unchanged.
That is failing open.

- When no rewrite loads, `inject-run` retries the original syscall with its original arguments. It does the same when the checker cannot read, decode or validate the instructions.
- It does not retry with another hook form. The only other rewrites it tries are the one after the [jump sequence limit](#retry-at-the-jump-sequence-limit) and those [with fewer sites](#retry-a-refused-rewrite-with-fewer-sites).
- By default, a stream to which the checker cannot be applied loads without the check. See [Scope of the load-stream check](#scope-of-the-load-stream-check).
- Under a rule that names its site with `map`, a load can be refused with `EPERM` even by default. [Fall back or refuse with EPERM](#fall-back-or-refuse-with-eperm) gives the conditions.
- The loader's verifier log buffer can still hold the log of the attempted load.
- A target that exits successfully has not necessarily been injected; check the diagnostic or the hooks file.

When the `arg:untrusted` probe was inconclusive and a program with untrusted hooks is then rejected with `EINVAL`, `EOPNOTSUPP` or `EACCES`, the diagnostic adds a hint.
The hint always suggests `"static_untrusted": true`.
For a read-only map's lookup hook, it also offers `"copy_read_only": true` as an alternative.

### Refuse loads without hooks with `--fail-closed`

To make every matched load either carry its hooks or be refused, add `--fail-closed`.

```sh
sudo bpf-ninja inject-run --fail-closed --config rules.json --hooks-json hooks.json -- ./loader
```

- When a program that a rule matches cannot be injected, its load gets `EPERM`. That covers a failure of the transformation, the metadata, the BTF load, the substituted kernel load or the checker, and a stream the checker cannot be applied to.
- A `BPF_BTF_LOAD` or `BPF_PROG_LOAD` call whose arguments `inject-run` cannot read gets `EPERM` too, because `inject-run` cannot tell whether the call matches a rule.
- Programs that no rule matches load unchanged.
- A load is refused only when no rewrite loads. Sites that the retry dropped are accepted, as skipped sites are.

### Exit status and interruption

- The exit status is the target's, or 128 plus the signal number if a signal killed the target. A nonzero status also prints `target exited with status N`.
- `inject-run` exits with status 1 and an `error: ...` line when its configuration is invalid, when it fails, or when SIGINT or SIGTERM stops it. It also does so if writing the hooks or lookups file fails, even when the target succeeded.
- The target inherits stdin, stdout and stderr. `inject-run` writes its diagnostics to stderr, prefixed with `inject-run:`.
- An invalid configuration fails before the target starts.
- A broken ptrace stop sequence, a failed register restore or a failed cleanup of the scratch area is fatal, and `inject-run` kills and reaps the target.
- SIGINT or SIGTERM sent to `inject-run` kills the target instead of being forwarded to it.
- If the tracing thread dies, the kernel kills the target. This is the effect of `PTRACE_O_EXITKILL`.

## Read the diagnostics on stderr

Each line below starts with `inject-run:`.

A load that was injected prints these lines:

| Diagnostic | Meaning |
|---|---|
| `program "P": untrusted hook form F (REASON)` | The hook form chosen for a matched load |
| `program "P": checker accepted sites=N hooks=N floor=N` | The assembled substituted stream passed the load-stream check |
| `program "P": region validator validated windows=N time=Tus` | With `--validate-regions`, follows the checker line. The [region validator](#check-rewrites-with-the-region-validator) validated the N windows of the rewrite in T microseconds |
| `program "P": injected hook "H" (...), tracee fd N` | The rewritten program loaded. The line names each hook with its map and site PCs, then each skipped site, `maps` name and `calls` name with the reason. After a [jump sequence limit](#retry-at-the-jump-sequence-limit) retry, it ends with `, lookup branches miss-first` |
| `program "P": hook "H" observes only the result of C: REASON` | Follows the injected line, once for each call hook whose callee has a row with `arg` in the table but gets the result-only hook in this program. REASON is the hook's `arg_reason` in the [hooks file](inject-reference.md#hooks-file) |
| `program "P": outside the theorem's premise: calls NAME, ...` | Follows the injected line for a load with `outside_premise` in the hooks file |
| `program "P": kernel functions without a review record: calls NAME, ...` | Follows the injected line for a load with `not_reviewed` in the hooks file |
| `site pc N (map M) is dead in this load: CAUSE` | In the load just listed, the verifier removed every hook of this site. Printed with `--hooks-json`. See `dead_in_this_load` in the hooks file |
| `program "P": map "M" types from ELF sha256 ...: key "K", value "V"` | `map_btf` supplied these types |

The checks and the retries print these lines:

| Diagnostic | Meaning |
|---|---|
| `program "P": checker not applicable: REASON; load not validated` | The checker cannot pair this stream. By default the substituted load proceeds without the check. `--fail-closed` returns `EPERM`. With `--validate-regions`, the load ends as it does after a checker rejection |
| `program "P": injection skipped: checker rejected the transform: ERR; probe was not installed; attempted ...` | The stream could not be read or decoded, or the checker rejected it. By default the original program is loaded instead. `--fail-closed` returns `EPERM` |
| `program "P": injection skipped: region validator rejected the transform: ERR; probe was not installed; attempted ...` | The region validator rejected the rewrite, failed, or timed out, the checker could not be applied, or the tracee's instructions changed during validation. ERR names the failed stage, the window with its rule and reason, or the other cause. The load ends as it does after a checker rejection |
| `program "P": stack depth unavailable: ERR` | The stack audit failed. The load ends as [Fall back or refuse with EPERM](#fall-back-or-refuse-with-eperm) describes |
| `program "P": ...: verifier jump sequence limit: ...; retrying with lookup misses first` | The verifier refused the rewritten program with `The sequence of N jumps is too complex`. See [Retry at the jump sequence limit](#retry-at-the-jump-sequence-limit) |
| `program "P": ERR with the loader's verifier log; trying the rewrite with a log of its own` | The kernel answered `ENOSPC` to the rewritten program while it wrote the loader's verifier log, which it also does when only the log does not fit. `inject-run` loads the rewrite once more with a log of its own to tell the two apart |
| `program "P": transformed PROG_LOAD: ERR; retrying with fewer sites` | The kernel refused the rewritten program. After the load with its own log was refused, the line starts with `trial PROG_LOAD:` instead. See [Retry a refused rewrite with fewer sites](#retry-a-refused-rewrite-with-fewer-sites) |
| `program "P": N sites requested, K kept after T trial loads (budget 24, U used before); dropped pc A: REASON; ...` | The retry's result. N is the number of sites the first rewrite hooked that the retry may drop, and K the number of sites the loaded rewrite hooks. N does not count a lookup the rule selects with `map`, nor the dispatch entry. Each dropped site follows with its reason |
| `program "P": N sites requested, no rewrite loaded after T trial loads (budget 24, U used before); the original program loads` | The retry found no rewrite the kernel accepts, or the rewrite it kept was refused when loaded. The original program loads. With `--fail-closed`, the line ends with `the load is refused (--fail-closed)` instead |

A load that was not injected prints these lines:

| Diagnostic | Meaning |
|---|---|
| `program "P": injection skipped: ERR[; attempted ...]` | A read, metadata, transform or BTF-load error, or no rewrite loaded, not even after the retry. After a rejection, the line names the hooks it attempted |
| `bpf command N: injection skipped: ERR` | `inject-run` could not read or accept the arguments of a `BPF_BTF_LOAD` or `BPF_PROG_LOAD` call. A matched load without BTF is an example. When two rules match the same load, ERR is `ambiguous program selectors` |
| `global arg:untrusted probe inconclusive: ERR` | The probe failed for a reason other than the tag. The global form is kept |
| `program "P": lookup discovery skipped: ERR` or `failed: ERR` | `--lookups-json` could not list this program |
| `program "P": cannot query program ID: ERR` | The hooks file lists the program with `prog_id` 0. Captures are not told about the load |

For captures that follow hooks, these lines appear:

| Diagnostic | Meaning |
|---|---|
| `capture pid N follows [HOOKS]`, `capture pid N disconnected` | A capture that follows these hooks subscribed to this run's loads, or went away |
| `program "P" (id=N): held the load T for H of C following captures` | The load was announced to the C captures that follow one of its hooks, and H of them confirmed their observers before the loader resumed. `T` uses Go duration syntax, such as `42ms` or `1.001s` |
| `capture pid N did not confirm its observers on program id=M within 1s; ...` | The load continued at the deadline, and the connection was closed. If the capture reconnects, the next load waits up to one second for it again |
| `refused a capture: ERR`, `refused capture pid N: ERR` | The peer does not run as root, or speaks another protocol version |
| `captures cannot follow this run's loads: ERR` | All 32 sockets in this network namespace are taken by other `inject-run` processes. Captures then find this run's programs by polling |

For what the capture does, see [Follow a hook across reloads](inject-hook-capture.md#follow-a-hook-across-reloads).

## Fall back or refuse with EPERM

When no rewrite loads, or the load cannot be rewritten at all, the original program loads without hooks by default.
The loader's other programs are still matched against the rules.
With `--fail-closed`, every such load is refused with `EPERM`.

Under a rule that names its site with `map`, a load for which the kernel cannot give the [stack audit](inject-reference.md#stack-floor) is refused with `EPERM`, even without `--fail-closed`. This also holds when `all_matches` or `site_pcs` widens the rule to several sites.
These are the cases:

- The program is offloaded.
- The trial load of the original program failed with no verdict on the program. This applies to `ENOSPC`, `EFAULT`, `ENOMEM`, `EAGAIN`, or `EBUSY` regardless of the log. It also applies to a statistics-only log, or an empty log with an errno other than `EACCES` or `EINVAL`. The `stack depth unavailable` line then says `trial PROG_LOAD ended without a verdict on the program with ERRNO`.
- The kernel gave no functions for a trial that loaded. The kernel gives no `func_info` to a loader that has neither `CAP_BPF` nor `CAP_SYS_ADMIN`.

Under every other rule, the original program loads in the same cases.
That covers rules with `auto`, and rules with `calls`, `entry` or `tail_calls` without `auto`.

Without `--fail-closed`, these loads go through unchanged under every rule, `map` rules included, and the loader sees the kernel's own error and log:

- A program the verifier refuses. Its trial log gives a reason and the errno is not one of the five above, or the log is empty with `EACCES` or `EINVAL`.
- A program the stack analysis cannot take.
- A program with an [indirect jump](#scope-of-the-load-stream-check).
- A load whose audit failed on the loader's side, because the loader's memory or one of its descriptors could not be read or written. Its `cause` is `stack`. A query that the kernel answers is not such a failure.

The hooks file's `refused` lists each load that a rule matched and that ended without hooks, with `program`, `func`, `reason`, `cause` and `outcome`.
`refused` is absent when there is no such load.
Each `BPF_PROG_LOAD` call has its own entry, so a load that the loader repeats after a refusal has two entries.

| `cause` | Meaning |
|---|---|
| `sites` | The rule's `sites` refused the load |
| `stack` | The stack audit was unavailable |
| `analysis` | The stack analysis cannot take the program |
| `verifier` | The verifier refused the trial load of the original program |
| `checker` | The load-stream check or the region validator rejected the rewrite |
| `retry` | The kernel refused the rewrite, and the retry loaded none |
| `loader_log` | The rewrite passes with `inject-run`'s own log but not with the loader's log buffer |
| `selector` | More than one rule matches the load |
| `transform` | The load could not be rewritten |

| `outcome` | Meaning |
|---|---|
| `original_loaded` | The original program loaded |
| `original_refused` | The kernel refused the original program as well |
| `load_refused` | `inject-run` refused the load: under `--fail-closed`, or for a `map` rule whose stack audit the kernel cannot give |

## Retry at the jump sequence limit

The verifier keeps at most 8192 branches pending on one path.
The rewrite tests each lookup's result before its hooks.
That test keeps one more branch pending until the verifier returns to it.

- In the default layout, the hit follows the test and the miss waits. This costs nothing where the program continues after a miss, but where the program continues after a hit, it leaves one more pending branch per site and per loop iteration.
- A program close to the limit then fails with `The sequence of 8193 jumps is too complex`. LoxiLB's `tc_packet_func_fw` is an example.

When the rewritten load of a program with hit or `any` lookup hooks fails, `inject-run` retries like this:

1. It loads the program once more with a verifier log of its own, without touching the loader's log, to find out why.
2. If the reason is this limit, it rewrites the program with every lookup's miss following the test and the hit waiting, and loads that. The loader's log buffer then holds that load's log.
3. If the second layout fails as well, the load is [retried with fewer sites](#retry-a-refused-rewrite-with-fewer-sites), as any refused rewrite is.

The miss-first layout has the opposite cost, so it is only the fallback.
A refused load binds no map, so the earlier attempts leave nothing behind.

## Retry a refused rewrite with fewer sites

When the kernel refuses the rewritten program, `inject-run` looks for a smaller rewrite that loads.
It searches with trial loads.
A trial load carries a verifier log of its own and closes the program it loaded right away.
The search is a bounded heuristic, not a search for the one site at fault: a kernel may refuse two sites together and accept each alone.

### Search steps

The candidates for dropping are the sites that the refused rewrite hooked. A lookup that the rule selects explicitly with `map` is not a candidate, nor is the dispatch entry. The entry hook is never dropped.

The candidates are ordered as lookups, other map calls, tail calls, and callees with a typed table row. Result-only hooks of helpers and then kernel functions follow. Among result-only hooks, scalar ones come before pointer ones; within each kind, the order is by pc.

The search proceeds in four steps:

1. First, `inject-run` loads the rewrite without any of the candidates. This is the base. If the kernel refuses the base, the original program loads, or under `--fail-closed` the load fails with `EPERM`.
2. When the base hooks nothing, the base is the original program itself. That is the case for a rule without `entry` and without a `map` lookup. Such a base is not loaded and does not count against the budget, and the search starts from it.
3. By bisection, the search keeps the longest prefix of the candidates that loads together with the sites kept so far, and drops the next site. It then tries the other sites of that site's hook together, then each alone, and then the kept sites plus the rest. It repeats until no candidate is left.
4. Finally, `inject-run` loads the last rewrite that a trial accepted, exactly as it was tried: the same sites, instructions and metadata, never a combination that no trial loaded. If the kernel still refuses it, the original program loads, or under `--fail-closed` the load fails with `EPERM`.

### Dropped sites and the trial budget

- A site is dropped only after a trial in which it was the one site added to sites that loaded. Its reason is `load: refused in this combination (the kept sites plus this one): MESSAGE`, where MESSAGE is the verifier's last message, or the errno when no log was read. The reason says nothing about the site on its own.
- A trial whose rewrite the transform itself refuses counts as refused. Passing the kernel's limit of 256 functions is an example.
- Every trial, and the repeated load of the [jump sequence limit](#retry-at-the-jump-sequence-limit) section, count against a budget of 24 verifications per program load. The load of the miss-first rewrite and the final load of the kept rewrite do not, so a refused load takes at most 26 verifications after the first rewrite.
- When the budget is used up, the sites not kept by then are dropped with `load: not kept: the budget of 24 trial loads was used up`.
- A trial that fails for any reason other than the kernel's refusal ends the retry, even when an earlier trial passed. The original program loads, or under `--fail-closed` the load fails with `EPERM`. The load-time checker refusing a trial's rewrite is an example.
- stderr reports the number of requested sites, the number of kept sites, and each dropped site with its reason. The hooks file lists the dropped sites in `skipped`.

### Handling ENOSPC with the loader's verifier log

When the loader asked for a verifier log and the rewrite failed with `ENOSPC`, the handling changes.
The kernel may have returned that errno in place of the verifier's refusal.

- `inject-run` loads the rewrite once more with a log of its own. This load counts against the budget.
- If that load is refused, the retry runs on its refusal.
- If that load passes, the loader's log buffer is too small for the rewrite. The original program loads with the loader's log, and the `cause` in `refused` is `loader_log`. On kernel 6.4 and later, the kernel may refuse that load with `ENOSPC` as well.
- A log that the loader asks for only in the common attribute, which the `BPF_COMMON_ATTRS` flag of Linux 7.3 adds to the call, is not read.

## Scope of the load-stream check

`inject-run` checks the substituted instruction stream right before `BPF_PROG_LOAD`.
This check needs no option.

- `inject-run` labels the original decoded instructions, derives the hook ranges and the plan-based site targets after the transformation, and marshals the result into instructions.
- After it allocates the substituted `bpf_attr` and instruction buffer in the tracee, it reads back the exact byte range that `attr.insns` and `insn_cnt` name.
- It decodes and checks that byte range immediately before it resumes the stopped thread for `BPF_PROG_LOAD`.

The check establishes that the bytes read at that moment satisfy `pkg/injectcheck` under the per-function floors of the trial load and the plan-based site targets.
It does not establish these:

- The check does not freeze the tracee's memory. A sibling thread can still change the instruction buffer after the read and before the kernel copies it.
- It does not establish kernel acceptance, the meaning of the BTF, fd identity, verifier correctness, JIT correctness, or the behavior of observers attached from outside.

The checker cannot pair an indirect `callx` instruction with its target.
`inject.BuildLookupTargets` therefore returns `inject.ErrCheckerNotApplicable` for a matched transformed stream that contains `callx`.
Such a load is handled like this:

| Flag | Result |
|---|---|
| None | `inject-run` prints `checker not applicable: cannot pair indirect callx at instruction N; load not validated` and loads the substituted stream without the check. Programs that use indirect BPF calls, such as Kmesh, load this way |
| `--fail-closed` | The load is refused with `EPERM` |
| `--validate-regions` only | The rewrite cannot be validated, so the original program loads |

A program with an indirect jump (`BPF_JA|BPF_X`) is not rewritten.

- Its jump table holds instruction indexes of the original program and is frozen before the load, so inserted instructions would send the jump to the wrong place.
- A successful load binds the table for good, so `inject-run` skips the trial load too.
- The original program loads, even under a rule that names its site with `map`. Under `--fail-closed`, the load is refused with `EPERM`.

## Check rewrites with the region validator

`--validate-regions` adds a second check to each rewrite that the load-stream check accepted.
The region validator of [`tools/regionval`](../../tools/regionval/README.md) runs this check, and the `bpf-ninja` binary contains it as `bpf-ninja regionval`.
For each window of inserted instructions, the validator decides whether the window keeps the original program's behavior, and whether the hooks at map lookups get the lookup's key and value.

```sh
sudo bpf-ninja inject-run --validate-regions --config rules.json --hooks-json hooks.json -- ./loader
```

Figure [-@fig:inject-ops-symbolic-window] shows how symbolic execution checks a lookup `site` window on every path. It verifies that inserted writes stay below the stack floor and that the hook receives the lookup key and result. It also verifies that original arguments, return values, callee-saved registers, and the original stack frame remain intact. See [How a rewrite is checked](internals/injection-verification.md#run-each-window-symbolically) for the rules and proofs in full.

![Non-interference obligations and hook argument bindings checked by symbolic execution on a lookup site window](../figures/svg/regionval-symbolic-window.svg){#fig:inject-ops-symbolic-window width=155mm}

### How validation runs

A validation runs like this:

- Right before the rewrite is loaded, `inject-run` writes a capture file into a new private temporary directory. The file holds the original and the rewritten instructions it checked, both programs' function records, the rewrite's BTF, the stack floors the rewrite used, and the instruction correspondence.
- It runs the running `bpf-ninja` image, `/proc/self/exe`, with the arguments `regionval --no-async-preempt-off FILE`, and then removes the directory.
- Only the user that `inject-run` runs as can read and write that directory.
- Replacing the `bpf-ninja` file during the run does not change the validator.
- The validator shares no code with the rewriter or the checker.
- After the validator returns, `inject-run` reads the instructions from the tracee again and rejects the rewrite if they changed. A thread of the loader can still change them after that read, and the function and line records are not read again.

### Validation results and cost

The results are:

- A validated rewrite loads, and stderr shows `region validator validated windows=N time=Tus` after the checker line.
- A rewrite the validator does not validate ends the load as a checker rejection does: the original program loads, or under `--fail-closed` the load is refused with `EPERM`. The same holds when the validator exits with an error, prints something other than its result, or runs longer than 5 seconds. The hooks file lists the load in `refused` with the cause `checker`.
- The validator is sound but not complete: it can fail to validate a correct rewrite, for example one whose inserted code it cannot split into windows. Such a load falls back to the original program as well.
- Only the rewrite sent to the kernel is validated, including after the [jump sequence limit](#retry-at-the-jump-sequence-limit) retry and the [retry with fewer sites](#retry-a-refused-rewrite-with-fewer-sites). Trial loads are not validated.
- A rewrite to which the checker cannot be applied, that is, one with `callx`, cannot be validated, so it ends as a checker rejection does.

Each validated load costs one validator run, and the time grows with the number of windows.
In load-only tests of 20 XDP and tc rewrites (4 to 9 windows each), a load took a median of 9 to 10 milliseconds and at most 20 milliseconds.
On saved rewrites with up to 149 windows, validation alone took at most about 130 ms.

## Choose how the target stops on syscalls

By default, `inject-run` installs a seccomp filter in the target.
It installs the filter when the target's first syscall returns; `execve`, `execveat` and `rt_sigreturn` do not count as the first syscall.

- With the filter, the target stops only on native `bpf(2)` calls with `BPF_PROG_LOAD` or `BPF_BTF_LOAD`, including when the command carries the `BPF_COMMON_ATTRS` flag of Linux 7.3.
- Other `bpf(2)` commands, such as map operations, and every other syscall run without a stop.
- With `--stop-every-syscall`, or where the filter cannot be used, every thread of the target stops at the entry and exit of every syscall instead.
- Each of those stops costs the target about 12 to 14 µs. A target that makes many syscalls, such as one that updates maps in a loop, runs much slower.
- What is injected is the same in both modes.

```sh
sudo bpf-ninja inject-run --stop-every-syscall --config rules.json --hooks-json hooks.json -- ./loader
```

### When inject-run falls back to every syscall

When the filter is in place, `inject-run` logs `inject-run: stopping only on bpf()` to stderr.
In these cases it stops on every syscall instead, and logs `inject-run: stopping on every syscall: REASON` to stderr:

- The target already runs under seccomp: `Seccomp` in `/proc/PID/status` is not 0. A filter inherited from a container runtime or a systemd unit could kill or refuse the call that adds the filter.
- `seccomp(2)` refuses the filter, for example with `EACCES` because the target lacks `CAP_SYS_ADMIN` and `inject-run` never sets `no_new_privs`, or with `EINVAL` or `ENOSYS` on a kernel without seccomp filter support.
- The target's seccomp mode cannot be read from `/proc/PID/status`.
- The target's first syscall comes from a process that is not native x86-64, or from a process that has more than one thread.

### Child processes and mode differences

The filter is never removed, and child processes inherit it.
A `SECCOMP_RET_TRACE` with no tracer fails `bpf(2)` with `ENOSYS`.
The filter mode therefore behaves like this:

- `inject-run` traces every child process until it exits, without instrumenting it, even after the target has exited.
- `inject-run` returns when the last child process exits, with the target's status, as `strace -f` does.
- If child processes are still running when the target exits, it logs `inject-run: target exited with status N; waiting for M child processes (PIDs ...); interrupt to kill them` to stderr.
- A loader that leaves a daemon behind therefore keeps `inject-run` waiting. Use `--stop-every-syscall` to let the daemon outlive `inject-run`.
- A child created with `clone(CLONE_UNTRACED)` is not traced. It carries the filter without a tracer, so its program and BTF loads fail with `ENOSYS`, and so do those of anything it executes.

The two modes differ for the target as follows:

| | Filter (default) | Every syscall |
|---|---|---|
| Stops | Program and BTF loads | Entry and exit of every syscall |
| Child processes from fork, vfork, or clone without `CLONE_THREAD` | Traced and kept running, never instrumented | Not traced. A clone without `CLONE_THREAD` is detached at its first stop |
| Child processes still running when the target process exits | Still traced. `inject-run` returns the target's status when the last of them exits | Keep running. `inject-run` returns at once |
| Child processes created with `CLONE_UNTRACED` | Program and BTF loads fail with `ENOSYS` | Unchanged |
| `strace` or `gdb` attach | Refused for the target and its child processes | Refused for the target |
| `SIGSTOP` | The target and its child processes stay stopped until `SIGCONT`. `State` shows `t` | The target stays stopped until `SIGCONT`, and `State` shows `t`. Child processes stop as usual |
| `Seccomp` in `/proc/self/status` | 2. `prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)` fails with `EINVAL`. `no_new_privs` is not set | Unchanged |
| A load that the target's own seccomp filter denies or sends to a listener | Not seen by `inject-run`: nothing is logged or injected | Seen before the filter runs |

In both modes, cancelling or killing `inject-run` kills the target.
In the filter mode it kills the child processes too, including those still running after the target exited.

## Equivalence claim and its premise

A rewritten program that the kernel accepts gives the same return value, packet effects, and map effects as the original for the same inputs and state.
This assumes the original program does not depend on its own compiled code or on counters advanced by inserted instructions.
It also assumes no dependence on code run or registered by a callee, or on time.

Figure [-@fig:inject-ops-segment-preservation] shows how each validated window preserves the correspondence `Corr` between synchronization points. Both programs therefore end with the same observation: termination, packet and context memory, final map state, and the trace of original events. See [How a rewrite is checked](internals/injection-verification.md#from-windows-to-the-whole-execution) for the theorem in detail.

![How the original program O and the rewritten program T stay aligned across windows to produce the same observation](../figures/svg/regionval-segment-preservation.svg){#fig:inject-ops-segment-preservation width=155mm}

### Call and memory premises

The premise assumes the original program calls none of the helpers or kernel functions listed below.

| Category | Excluded calls |
|---|---|
| Code, stack, branch, and perf helpers | Helpers returning code addresses, a call stack, or branch records: `bpf_get_stack`, `bpf_get_stackid`, `bpf_get_task_stack`, `bpf_get_branch_snapshot`, `bpf_get_func_ip`, `bpf_read_branch_records`. Perf-counter helpers: `bpf_perf_event_read`, `bpf_perf_event_read_value`, `bpf_perf_prog_read_value`. |
| Subprogram callback and lock helpers | Helpers that call back into or register a subprogram of the same program: `bpf_for_each_map_elem`, `bpf_loop`, `bpf_find_vma`, `bpf_user_ringbuf_drain`, `bpf_timer_set_callback`. Verifier-tracked locks: `bpf_spin_lock`, `bpf_spin_unlock`. |
| Callback and exception kernel functions | Any kernel function with a parameter pointing to a function prototype. Also `bpf_rbtree_add_impl`, `bpf_wq_set_callback`, `bpf_wq_set_callback_impl`, `bpf_task_work_schedule_signal`, `bpf_task_work_schedule_resume`, the `_impl` forms of the last two, and `bpf_throw`. |
| Lock and critical-section kernel functions | `bpf_res_spin_lock*`, `bpf_res_spin_unlock*`, `bpf_preempt_disable`, `bpf_preempt_enable`, `bpf_rcu_read_lock`, `bpf_rcu_read_unlock`, `bpf_local_irq_save`, `bpf_local_irq_restore`. |
| Iterators and lock-held kernel functions | Iterators `bpf_iter_*_new`, `_next`, `_destroy`. Functions the verifier lets run with a lock held: `bpf_list_*`, `bpf_rbtree_*`, `bpf_refcount_acquire_impl`, `bpf_stream_*`, `bpf_arena_*_pages`. |
| Allocation, cast, and other kernel functions | `bpf_obj_new_impl`, `bpf_percpu_obj_new_impl`, `bpf_obj_drop_impl`, `bpf_percpu_obj_drop_impl`, `bpf_cast_to_kern_ctx`, `bpf_rdonly_cast`, `bpf_session_cookie`, `bpf_session_is_return`, `__bpf_trap`. |

Helpers that only cause other programs to run, such as `bpf_tail_call` or a sockmap update, and helpers that take and release a lock inside the call, are within the premise. Kernel functions that return nothing, such as `bpf_ct_release`, are also within the premise, although `calls` cannot hook them.

Seven helpers depend on the program's code or on counters only through how they are used: `bpf_probe_read_kernel`, `bpf_probe_read_kernel_str`, `bpf_snprintf`, `bpf_snprintf_btf`, `bpf_trace_printk`, `bpf_trace_vprintk` and `bpf_perf_event_output`. The program does not hand the first six an address of its own code or of the kernel stack. The records it sends with `bpf_perf_event_output`, `bpf_trace_printk` and `bpf_trace_vprintk` are compared without the stacks, counters and time that the consumer adds to them.

The program does not observe its stack or task memory through typed task or per-CPU pointers. It also does not store pointers to its own code or stack into a map, the packet or an output record. Such pointers are the address of a subprogram, obtained with `ld_imm64` of a function, and, in a subprogram, the distance from its frame to a caller's frame. The reserved slots change that distance, and both need `CAP_PERFMON`.

### Runtime environment and reviewed kernel functions

The stack slots the tool reserves lie below every access the original program makes, and the stack audit checks this before every rewrite. The same inputs and state include concurrent updates by other programs and by user space, and the random number stream. Time is not part of them: the clock helpers stay callable and may return other values. Where the verifier rewrites calls, such as fast-call patterns and hidden arguments, it treats both programs alike.

Every kernel function the program calls has been checked against the premise. The checked ones are `bpf_xdp_ct_lookup`, `bpf_skb_ct_lookup`, and `bpf_ct_release` in vmlinux and in the `nf_conntrack` module. A review record matches both the function name and the defining kernel BTF (vmlinux or the module's kernel name passed by the load).

That match establishes only the BTF definition, not which code runs. After checking the call against that BTF, the kernel resolves the function's address by global name across vmlinux and loaded modules. The premise therefore also assumes no other loaded module defines a symbol of that name. The XDP receive-metadata functions are not checked, because the verifier substitutes the driver's own function for them, and a driver's function can run other code. `inject-run` does not name the driver.

### Recording loads outside the premise

A load outside the premise appears in two fields of the [hooks file](inject-reference.md#hooks-file), each with its own log line.

| Field | Log line | Meaning |
|---|---|---|
| `outside_premise` | `program "P": outside the theorem's premise: calls NAME, ...` | The calls that the premise rules out. The claim does not hold for this load |
| `not_reviewed` | `program "P": kernel functions without a review record: calls NAME, ...` | The kernel functions not checked against the premise. The claim is not stated for this load |

- Neither field changes where hooks go. A program outside the premise still gets hooks at its other calls as usual.
- A kernel-function call that could not be named is listed as `a kernel function that could not be named`.
- Some parts of the premise are not detected: the use of the seven helpers above, and a stored code or stack address.
- Neither field is known before a load. The lookups file does not have them.

## Limits

### Processes and loaders

| Area | Limit |
|---|---|
| Target processes and attach | `inject-run` instruments only the launched process and its threads, and cannot attach to a running process. [Choose how the target stops on syscalls](#choose-how-the-target-stops-on-syscalls) describes what happens to child processes. |
| Sibling threads and concurrent changes | Sibling threads keep running while the loading thread is stopped. The checker reads the substituted stream right before resuming, but cannot stop a sibling from changing that buffer afterward. Do not use `inject-run` with loaders that change load buffers, replace referenced fds, unshare fd tables, or exec during another thread's load. |
| Ordinary signals | `inject-run` forwards ordinary signals outside syscall replay. The target and followed child processes stay stopped on `SIGSTOP` until `SIGCONT`, with `State` `t` (tracing stop). A thread in syscall replay is the exception: it finishes the replay and runs on. |
| Seccomp and replay stops | It does not fully support seccomp tracing and notification, or uncatchable signals during replay. Another unexpected stop during replay ends supervision. |
| ABI and tested loaders | It handles only native x86-64 `bpf(2)` calls; compat and x32 calls pass through without injection. The integration tests use a Go loader built on cilium/ebpf. C and libbpf loaders use the same syscall path but have no integration test. |

### Programs that can be rewritten

| Aspect | Limit and behavior |
|---|---|
| Program types and BTF | `inject-run` rewrites the 15 supported network and tunnel program types across all 11 hook kinds when loaded with BTF and `func_info`. A loader without `CAP_BPF` cannot load BTF, so its cgroup_skb programs load unchanged or are refused under `--fail-closed`. One rule applies per program. |
| Record and buffer sizes | A rewrite needs 8-byte `func_info` records and 16-byte `line_info` records. Input buffers can be at most 16 MiB each, and attr at most 4096 bytes. |
| Unsupported extensions | Loads with kernel-side CO-RE records, map references by fd-array index, tokens, signatures, or unknown extensions are not rewritten. A matched load loads unchanged or is refused under `--fail-closed`; an unmatched load passes unchanged and `--lookups-json` logs `lookup discovery skipped`. A module BTF fd array for kernel-function calls passes through unchanged. |
| Offloaded XDP | An offloaded XDP load sets `prog_ifindex` without `BPF_F_XDP_DEV_BOUND_ONLY` and gets no hooks. Its trial load reports no stack depth, so every site has reason `stack audit unavailable`. A host-run device-bound program is hooked as usual. |
| Indirect jump | A program with an indirect jump (`BPF_JA|BPF_X`) is not rewritten. Its sites are not observed, and it does not appear in `--lookups-json`. |
| `BPF_MAP_TYPE_INSN_ARRAY` | A program referencing this map without an indirect jump fails to load when matched or discovered by `--lookups-json`, even when failing open. A successful trial load binds the array, so later loads get `EBUSY`, though the loader may report a different final error after retrying. |

### Rules and selectors

- A function-name selector uses the BTF that `inject-run` saw the loader load. It may not match when the BTF fd was duplicated, inherited, passed in from outside, or evicted from the 64 MiB cache. In that case, use the kernel program name.
- A rule's `sites` is bound to one listing fingerprint. When a program is loaded in several builds under one name, narrow it by names, not by sites.
- Source calls that the compiler merged into one instruction are one site.

### Where hooks can go

Where map calls can be hooked, and how the hooks and lookups files record `ctx_source`, depend on the enclosing function:

| Placement | Conditions and `ctx_source` |
|---|---|
| Entry function and called subprograms | Map calls can be hooked in the entry function and in called subprograms. In a subprogram, its BTF parameter, its callers, and the context value it holds must all be proved. |
| `bpf_loop` and `bpf_for_each_map_elem` callbacks | Hooked when the entry function passes a pointer into its own frame at the same offset at every call. The callback loads context from the entry slot on entry, and `ctx_source` reports the register and offset, such as `callback:r2:fp-104`. |
| Static functions holding no context | The entry passes context and the function saves it on entry from a proved parameter or an argument register never read before write. Every direct call must load that register from its caller's context slot. `ctx_source` lists each function's register and start index, such as `pass:r5@120,saved-r1@40` (`saved-` marks saving its own parameter). |

A callback site's hook takes untrusted pointers, unless its key, and an update's value, are on the callback's own stack. See [Load on kernels without `arg:untrusted`](inject-observers.md#load-on-kernels-without-arguntrusted).

Other callbacks, and sites that cannot be proved, are skipped. The kernel does not check the context that a generated static hook receives; that context rests on these proofs and the checker.

### Call hooks

- Some calls are never hooked, and each is listed with its reason. The callees of [Check which names you can use](inject-call-and-capture.md#check-which-names-you-can-use) are excluded because inserted code would change what they report or the verifier treats them specially.
- A call right before or after another call, and a call at the start of its function, are excluded because the validators could not tell inserted code from the original. A kernel-function call unnamed in kernel or module BTF, and a succeeding tail call that does not return, are excluded too.
- A result-only call hook sees no arguments. Arguments are captured only for the callees with a row in the table.
- Its pointer result is seen only as NULL or not NULL. When the hook has a `ret_type`, a capture reads the fields its condition names through it. The pointer itself is never recorded.
- A kernel function result narrower than 8 bytes occupies the low `ret_size` bytes of `ret`.
  For these results and helper results, `ret_signed` determines the sign.
  An 8-byte kernel function result compares as unsigned.
- The region validator treats a kernel-function call as reading r1 to r5, and the load-time checker does not see kernel-function names. The deny list for kernel functions is enforced by the transformer alone.
- The rewrite is equivalent to the original program under the premise of [Equivalence claim and its premise](#equivalence-claim-and-its-premise).

### Packet capture

- In L3-start programs (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`), `--func` records start at the IP header with no Ethernet header. In `sk-skb` and `sk-msg`, records contain L7 stream payload bytes under `DLT_USER0` (147).

## Kernel requirements

| Need | For | Kernel |
|---|---|---|
| `PTRACE_GET_SYSCALL_INFO` | `inject-run` itself | 5.3 or newer |
| seccomp filters (`CONFIG_SECCOMP_FILTER`) | Stopping only on loads | Without them, `inject-run` stops on every syscall |
| `arg:untrusted` on global functions | The global form of untrusted hooks | 6.18 or newer in CI. Older kernels get static hooks automatically |
| Static BPF functions | Static hooks | 6.1 or newer in CI |
| BPF JIT enabled | Any hook in a program that calls `bpf_tail_call` | The x86-64 JIT must be on. Otherwise the rewritten load fails |
| fentry and kernel BTF | `--func` capture and observers at a hook | Kernel BTF at `/sys/kernel/btf/vmlinux` |
| `bpf_get_func_arg` | `--arg-filter` on pointer members at a hook | 5.17 or newer |
| `bpf_get_func_ret` | Exit and gated capture at a static hook whose ctx is read with `bpf_probe_read_kernel` | 5.17 or newer |
| More than one tracing attach to the same function of a program that uses tail calls | Several observers or captures at one hook, or a gated capture | Any kernel except 7.0 up to and including 7.2.5. There, an attach to a function that already has an fexit fails and can crash the machine. bpf-ninja does not capture at a function that is already traced, but it cannot stop your own observer or another tool. Observers at different hooks work |

CI runs the `pkg/inject` hook tests on 6.1, 6.6, 6.12, 6.15, 6.18, 7.0, 7.1, 7.2 and 7.3-rc4.
