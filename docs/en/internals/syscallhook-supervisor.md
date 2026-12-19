# How pkg/syscallhook intercepts a load

This page follows, stage by stage, how the `inject-run` supervisor stops a loader's `BPF_PROG_LOAD` and loads the rewritten program in the loader's place.
Use it when you change `pkg/syscallhook` and need to know where each stage lives in the code and which path a failure takes.
For what users do, see [Add hooks at load time with inject-run](../inject-run.md); for diagnostics and behavior on failure, see [Diagnostics, checks and limits](../inject-operations.md).
The instruction rewrite itself is covered in [How pkg/inject rewrites a program](inject-pipeline-and-abi.md), and the checks of the rewrite in [How a rewrite is checked](injection-verification.md).

## The sequence

The table lists, in order, what the supervisor does for one `BPF_PROG_LOAD`.
Figure [-@fig:inject-load-sequence] shows a successful first attempt with `--validate-regions`.
The numbers refer to the table below.
Step 9 applies only if [the kernel refuses the load](#retry-a-refused-load).

![From pausing the loader to returning the new file descriptor](../../figures/svg/inject-load-sequence.svg){#fig:inject-load-sequence width=150mm}

| Step | What happens | Functions |
|---:|---|---|
| 1 | Reads the attr of the stopped thread, selects a rule, and skips the original syscall | `entry`, `progLoadEntry`, `beginRemote` |
| 2 | Loads the original program as a trial and works out the floor of each function. The `--lookups-json` listing is built here too | `stackAudit`, `preloadDepths`, `discover` |
| 3 | Decides the form of the hooks that would be untrusted | `chooseHookForm` |
| 4 | Reads the instructions and metadata and rewrites them with `pkg/inject` | `transform`, `rewriteLoad` |
| 5 | Loads the BTF of the rewrite inside the tracee | `loadRewriteBTF` |
| 6 | Writes the replacement buffers into the tracee, reads the instructions back and checks them with `pkg/injectcheck` | `substituteLoad`, `checkSubstituted`, `checkLoad` |
| 7 | With `--validate-regions`, runs the region validator and reads the instructions again | `validateSubstituted`, `validateRegions` |
| 8 | Issues `BPF_PROG_LOAD` with the replacement attr | `load` |
| 9 | When the load is refused, goes on to the miss-first layout, a trial with its own log, or a retry with fewer sites | `rewriteMatched`, `afterFailedRewrite`, `retryLoad` |
| 10 | Tells the capture about the successful load and waits for its acknowledgement | `reportInjection`, `announceInjections` |
| 11 | Rewrites the hooks file and resumes the loader's thread with the return value | `hooksWriter.add`, `remote.finish` |

The code centers on [run_linux_amd64.go](../../../pkg/syscallhook/run_linux_amd64.go) and is split into these files:

| File | Contents |
|---|---|
| [runloop_linux_amd64.go](../../../pkg/syscallhook/runloop_linux_amd64.go) | The wait loop and the handling of each kind of stop |
| [remote_linux_amd64.go](../../../pkg/syscallhook/remote_linux_amd64.go) | Issuing syscalls inside the tracee |
| [check_linux_amd64.go](../../../pkg/syscallhook/check_linux_amd64.go) | Building the input of `pkg/injectcheck` and running the check |
| [regionval_linux_amd64.go](../../../pkg/syscallhook/regionval_linux_amd64.go) | The region validator's capture file and its run |
| [degrade.go](../../../pkg/syscallhook/degrade.go) | The search for a retry with fewer sites |
| [form_linux_amd64.go](../../../pkg/syscallhook/form_linux_amd64.go), [tailcall_guard_linux_amd64.go](../../../pkg/syscallhook/tailcall_guard_linux_amd64.go) | The `arg:untrusted` probe and the tail call probe |
| [config.go](../../../pkg/syscallhook/config.go), [sites.go](../../../pkg/syscallhook/sites.go), [map_types.go](../../../pkg/syscallhook/map_types.go) | Rule parsing, `sites` selection, and filling in types from `map_btf` |
| [attr.go](../../../pkg/syscallhook/attr.go) | Offset and size checks for `bpf_attr` |

## Start the target under ptrace

`Run` starts the target and switches to `PTRACE_SEIZE` at the first stop.

`run` calls `runtime.LockOSThread` so every ptrace operation runs on one OS thread.
The target is started by `exec.Command` with `SysProcAttr.Ptrace` set, so `PTRACE_TRACEME` stops it right after exec.
`seize` moves the target to `PTRACE_SEIZE` so group stops can be handled:

1. Detach with `PTRACE_DETACH` and `SIGSTOP`, and wait for the target to stop in a group stop.
2. Attach again with `PTRACE_SEIZE` and send `SIGCONT`.
3. Run the target to the signal-delivery stop for `SIGCONT`, and resume it without delivering that signal. Other signals that arrive in the meantime are sent again later.

The options are `PTRACE_O_TRACESYSGOOD`, `PTRACE_O_TRACECLONE`, `PTRACE_O_TRACEEXEC` and `PTRACE_O_EXITKILL`.
If the supervisor dies, `PTRACE_O_EXITKILL` makes the kernel kill the target.
`procSet` holds the target and the traced child processes as pidfds.
On abort, the supervisor sends `SIGKILL` through these pidfds, so it kills exactly the same processes, never an unrelated one that reused the pid.

`tracing.loop` receives stops with `wait4` on any child, and `onStop` dispatches on the kind of stop.
It handles clone, fork, vfork, exec and seccomp events, and syscall stops.
It resumes a group stop with `PTRACE_LISTEN`, which keeps the stop, and tells a syscall entry from an exit with `PTRACE_GET_SYSCALL_INFO`.
Because the wait loop can consume the status of any child, `Run` must not be called from a process that has other children it waits for.

## Stop only bpf() with a seccomp filter

By default, the target stops only on `bpf(2)` loads.
This section explains how, and how it differs from stopping on every syscall.
For the difference as users see it, see [Choose how the target stops on syscalls](../inject-operations.md#choose-how-the-target-stops-on-syscalls).

At first the target stops at the entry and exit of every syscall.
At the exit of the target's first syscall, `installFilter` issues `seccomp(2)` inside the target and installs `bpfStopFilter`.
`execve`, `execveat` and `rt_sigreturn` do not return right after the `SYSCALL` instruction, so they do not count as the first syscall.
The filter stops with `SECCOMP_RET_TRACE` only the calls that meet all of these conditions and lets the rest through:

- The arch is `AUDIT_ARCH_X86_64`.
- The syscall number is `SYS_bpf`.
- The low 32 bits of the command, without the `BPF_COMMON_ATTRS` bit, are `BPF_PROG_LOAD` or `BPF_BTF_LOAD`.

The action data of a stopped call is `0x4250`.
`seccompStop` treats a stop with any other data as coming from the target's own filter, and fails the call with `ENOSYS`, as the kernel would.
Once the filter is installed, the supervisor adds `PTRACE_O_TRACESECCOMP`, `PTRACE_O_TRACEFORK` and `PTRACE_O_TRACEVFORK`.
Child processes inherit the filter, so the supervisor traces them too.
It lets their `bpf(2)` calls through without rewriting them, and when the target exits first, it waits for the remaining child processes.

`filterUnusable` keeps stopping on every syscall, without the filter, when:

- `Seccomp` in `/proc/PID/status` cannot be read or is not 0.
- The target is not a native x86-64 process.
- The target has more than one thread at its first syscall.

When `seccomp(2)` fails, the supervisor also keeps stopping on every syscall.
With `--stop-every-syscall`, it does not install the filter.
With the filter in place, `resume` resumes with `PtraceCont` and uses `PtraceSyscall` only for the `bpf(2)` calls that need an exit stop.
Those are `BPF_BTF_LOAD` and the loads that matched a rule but are let through without a rewrite.
For the latter, the kernel's result is recorded in `refused` at the exit stop.

## Issue syscalls inside the tracee

The supervisor issues its own syscalls from inside the stopped thread.
This mechanism is called `remote`.
The trial load, the BTF load, map info queries and the replacement load are all issued from inside the tracee in this way.
This is needed because fd numbers mean something only inside the tracee, and the load must run with the target's privileges and limits.

- `beginRemote` checks that the 2 bytes before the stop address are an x86-64 `SYSCALL` instruction, and blocks every catchable signal. At an entry stop it sets `orig_rax` to -1 to skip the original syscall, and runs to the exit stop.
- `call` moves `rip` in the saved registers back by 2, sets the syscall number and arguments, and runs through the entry and exit stops. It writes neither to executable memory nor to the target's stack.
- `alloc` maps 64 MiB of anonymous memory inside the tracee with `mmap` on first use, and writes buffers there.
- `bpf` and `info` put an attr in that memory and issue `bpf(2)`. `info` is `BPF_OBJ_GET_INFO_BY_FD`.
- `finish` unmaps the memory with `munmap` and restores the registers, with the return value in `rax`, and the original signal mask.

When a ptrace operation fails midway, `remote.broken` records it and every later call fails.
To avoid resuming the target with uncertain registers and memory, the supervisor kills the target on this error and exits.

## Handle one BPF_PROG_LOAD

A load that matches a rule is handled in the order of Figure [-@fig:inject-load-sequence].

### Read the attr and select a rule

`entry` handles only calls whose command is `BPF_PROG_LOAD` or `BPF_BTF_LOAD`.
The attr can be up to 4096 bytes.
A call with a larger attr, or whose attr cannot be read, is let through without a rewrite; with `--fail-closed` it gets `EPERM`.
`progLoadEntry` proceeds in this order:

1. `loadNames` reads the program name from the attr and the entry function name from the remembered BTF.
2. `selectRule` selects a rule. When two rules match, the load is not rewritten, with the reason `selector`.
3. `loadAttrError` checks the attr with `parseProgAttr`. If a rule matched an unsupported attr, the load goes through unchanged, or gets `EPERM` with `--fail-closed`.
4. `beginRemote` skips the original syscall; everything after this runs from inside the tracee.

`parseProgAttr` leaves a load unchanged if it lacks BTF and func_info or if its record sizes are not 8 and 16 bytes.
It also leaves unchanged loads with unknown extensions or instructions that reference a map by fd_array index.
`checkProgExtensions` refuses extension fields that hold instruction offsets, such as kernel-side CO-RE records, a token, or a signature over the original instructions.
`fd_array` passes through unchanged: the rewrite adds no map or kfunc call, so every index into it keeps its meaning.

Without `--lookups-json`, a load that matches no rule goes through untouched.

### Find the floors with a trial load

`preloadDepths` loads the original program unchanged as a trial and reads each function's stack depth:

1. `offloadAudit` skips loads offloaded to a device, because the host verifier does not report stack depths for an offloaded program.
2. `programBTF` and `extractRaw` read the instructions, func_info, line_info, and map information from the tracee.
3. If there is an indirect jump, `BPF_JA|BPF_X`, it stops without a trial load. A successful load binds the instruction table permanently, so the original load would then fail.
4. It copies the attr, points the log at a 64 KiB buffer with `BPF_LOG_STATS`, and issues `BPF_PROG_LOAD`.
5. `ParseStackDepths` reads the depths from the log, and `loadedFunctions` finds the order of the loaded functions by querying func_info.
6. `FrameFloorsRaw` works out each function's floor, and the trial's fd is closed.

`trialLoadError` sorts the failure of the trial into two cases.
When the verifier refused the program, it is `errTrialVerifier`; when the errno says nothing about the program, such as `ENOSPC` or `EBUSY`, it is `errAuditUnavailable`.
With `--lookups-json`, `discover` then lists the program's calls and passes the list to `OnDiscover`.

### Decide the hook form

`chooseHookForm` decides whether the hooks that would be untrusted are global or static.
When the rule sets `static_untrusted`, they are static.
Otherwise `probeGlobalUntrusted` loads a small program from the supervisor's process and checks whether the kernel accepts `arg:untrusted` on a global function.
The probe runs once per run, and later loads reuse its result.

| Result | Form | `hook_form.reason` |
|---|---|---|
| The probe passed | global | `probe_arg_untrusted_supported` |
| The verifier log refused the tag | static | `probe_arg_untrusted_unsupported` |
| Failed for another reason | global | `probe_inconclusive` |
| Set by the rule | static | `config_static_untrusted_true` |

### Rewrite

`transform` reads the transform's input from the tracee again, then calls `rewriteLoad`.

#### Read the inputs back from the tracee

1. `programBTF` reads the BTF. If the ID of the remembered BTF matches the ID of the live fd, it uses that BTF; otherwise it reads the BTF from the kernel by ID.
2. `readEntryName` reads the entry function name again and confirms that the rule still matches.
3. `extractRaw` reads the instructions, func_info, and line_info, issues `BPF_OBJ_GET_INFO_BY_FD` inside the tracee for each map, and opens each map's BTF from the kernel by ID. The kernel does not report the flags of an inner-map template, so every inner map counts as `BPF_F_RDONLY_PROG`.
4. `programModules` opens the module BTF from the fd_array of kfunc calls.

#### Rewrite the instructions in rewriteLoad

`rewriteLoad` does the following inside `guard`, which turns a panic into an error:

1. `listing` lists the map calls and call sites and works out their labels and the fingerprint. The rule's `sites` builds `Drop` from this listing; a load whose listing fingerprint differs from the one the `sites` entries were copied from gets no hooks.
2. `supplyMapTypes` fills in the types of maps without BTF from the `map_btf` ELF file. It changes only the hook metadata, never a live map. It refuses a live map that already has BTF, or whose type, sizes, or flags differ from the ELF's. Through `CheckSuppliedMapTypes`, it also refuses types that are not data or that contain a special field.
3. It builds a `LookupRequestRaw` from the rule and sets the floors, the hook form, and `MissFirst`.
4. `injectcheck.Label` labels the original instructions.
5. `TransformLookupRawGuarded` rewrites. The tail call probe is also called from here.
6. `PremiseCalls` and `NotReviewed` record the calls that fall outside the premises of the equivalence claim.
7. `loadCheckInputs` builds the certificate and premises for `pkg/injectcheck`.
8. The instructions are marshalled to the wire format.

`loadCheckPolicy` decides what to do when the checker cannot be applied to a rewrite.
A rewrite with `callx` is loaded unchecked by default, and refused with `--fail-closed`.
With `--validate-regions` it cannot be validated, so it is treated as a checker refusal.

### Check and load the replacement instructions

`load` loads the rewrite in the loader's place:

1. `loadRewriteBTF` loads the rewrite's BTF with `BPF_BTF_LOAD` inside the tracee, because an fd held by the supervisor cannot serve as `prog_btf_fd`.
2. `substituteLoad` writes the instructions, func_info, and line_info to the scratch memory and builds a copy of the attr that points to them.
3. `checkSubstituted` reads back from the tracee the range that `insns` and `insn_cnt` in the attr describe, and `checkLoad` decodes it and checks it with `pkg/injectcheck`.
4. With `--validate-regions`, `validateSubstituted` runs the region validator and, when it finishes, reads the instructions once more. If the bytes changed, the load is refused.
5. It issues `BPF_PROG_LOAD` with the replacement attr. It keeps the loader's command and the common attr passed in the 4th and 5th arguments with the `BPF_COMMON_ATTRS` bit by a Linux 7.3 loader.
6. `copyOutputFields` copies `log_true_size`, which the kernel wrote, to the loader's attr.
7. It closes the fd of the rewrite's BTF.

The check sees the bytes as they are just before the kernel copies the buffer.
It cannot stop a sibling thread from changing the buffer after the check.
How the region validator runs is described in [Run the region validator from inject-run](injection-verification.md#run-the-region-validator-from-inject-run).

### Retry a refused load

When the kernel refuses the rewrite, `rewriteRefusal` first looks for the reason.
If the miss-first layout would change the rewrite, `hitJumpLimit` loads it again with the supervisor's own log and looks for `jumps is too complex` in the log.
When the rewrite hit this limit, `rewriteMatched` rewrites it again with `MissFirst` and starts over from step 4 of the table in [The sequence](#the-sequence).

If the load is still refused, `failedLoad` decides where to go next:

| Situation | Next stage |
|---|---|
| The loader asked for a verifier log and the load was refused with `ENOSPC` | `stepLogTrial`: one trial with the supervisor's own log. If it passes, the loader's log buffer is taken to be too small and the original program is loaded; if it is refused, the retry proceeds with that reason |
| The kernel refused | `stepRetry`: `retryLoad` searches with fewer sites |
| The check refused, the transform failed, or no stack audit was available | The original program is loaded. With `--fail-closed` the load is refused with `EPERM`; it is also refused when the kernel cannot produce a stack audit for a rule that names its site explicitly with `map` |

`retryLoad` uses `degrade` to search, with trial loads, for a smaller rewrite that loads.
Candidate sites are ordered by `RetryRank` and then by pc; lookups named explicitly with `map` and the entry call of a dispatch hook are never candidates.
The trials, the loads that probe the jump limit, and the trial with the supervisor's own log together count against `trialBudget`, which is 24.
The search steps and the reason strings are in [Retry a refused rewrite with fewer sites](../inject-operations.md#retry-a-refused-rewrite-with-fewer-sites).
The last rewrite that a trial accepted is loaded exactly as it was tried.

When no rewrite loads, `loadWithoutHooks` replays the original syscall with the original registers, or returns `EPERM` with `--fail-closed`.
The replacement attr and buffers live in the scratch memory, so the original attr and buffers are unchanged.
`OnRefuse` records the result in `refused` in the hooks file.
`refusalCause` sets `cause`, and `refusalOutcome` sets `outcome`.

### Report the load and resume

When the load succeeds, `reportInjection` reads the program ID and tag with `info` and calls `OnInject`.
The `OnInject` of `inject-run` notifies the capture and then rewrites the hooks file.
Both run while the loader's thread is still stopped; `finish` resumes the thread afterwards.
The loader receives the new fd only after this.
As a result, the capture can attach its observers before the loader attaches or runs the program, and the hooks file already lists the program.

## Failure kinds and handling

This section lists why a load ends without hooks and the rules for falling back to the original program or refusing the load.

`refusalCause` sets the `cause` of `refused` in the hooks file to one of these values:

| `cause` | Situation |
|---|---|
| `sites` | The rule's `sites` refused the load |
| `analysis` | The stack analysis cannot handle the program. Panics and indirect jumps also go here |
| `verifier` | The verifier refused the trial load of the original program |
| `stack` | The kernel cannot produce a stack audit, or an operation on the tracee side failed |
| `checker` | The load-time checker or the region validator refused the rewrite, or the checker cannot be applied |
| `retry` | The kernel refused the rewrite, and the retries did not produce a load either |
| `loader_log` | The rewrite passes with the supervisor's own log but not with the loader's log buffer |
| `selector` | Two or more rules matched the load |
| `transform` | The load could not be rewritten |

`refuseOriginal` decides whether to refuse a load that would end without hooks.
It refuses with `--fail-closed`, and when the kernel cannot produce a stack audit for a rule that names its site explicitly with `map`.
Otherwise the original program is loaded.
`guard` turns a panic in the analysis into an error, so the supervisor keeps running and only that load ends without hooks.
A broken order of ptrace stops, a failure to restore registers, and a failure to clean up the scratch memory are fatal, and kill the target.

## Remember BPF_BTF_LOAD

The supervisor also stops `BPF_BTF_LOAD` and remembers the loaded BTF.
`BPF_PROG_LOAD` refers to its BTF only by fd, so selecting a rule by entry function name requires the contents of the BTF loaded earlier.

- `btfLoadEntry` reads the BTF blob from the tracee at the entry stop and keeps it with the thread.
- At the exit stop, if the call succeeded, `exit` issues `BPF_OBJ_GET_INFO_BY_FD` inside the tracee to read the BTF ID, and remembers the blob by fd.
- It remembers at most 64 MiB in total and drops everything beyond that. It also drops everything when the target execs.
- When a load's `prog_btf_fd` is a remembered fd, `loadNames` reads the entry function name from that blob.
- `programBTF` uses the blob only when the remembered ID matches the ID of the live fd. This rules out a reused fd that now refers to a different BTF.

A rule by function name may not match when the BTF is behind a duplicated fd, is inherited, was passed in from outside, or was dropped.
In that case, write the rule with the kernel program name.

## Write the hooks file and the lookups file

`cmd/bpf-ninja` writes the `--hooks-json` and `--lookups-json` files.
Their formats are in the [Hooks file](../inject-reference.md#hooks-file) and [Lookups file](../inject-reference.md#lookups-file) sections.

Both files are created with an empty list before the target starts.
`writeJSONFile` does this by writing a temporary file in the same directory and renaming it.
A reader always sees a complete version.
The temporary file is created with mode 0644, so unprivileged readers can read it.

- `hooksWriter` in [inject_run_json.go](../../../cmd/bpf-ninja/inject_run_json.go) writes the hooks file. `add` adds a successful load, `refuse` adds a load that ended without hooks, and each rewrites the whole file.
- `add` checks that each generated hook appears in the loaded program's func_info. When the verifier removed an unreachable hook, the hook and its sites get `dead_in_this_load`.
- `lookupsWriter` in [inject_run_lookups.go](../../../cmd/bpf-ninja/inject_run_lookups.go) writes the lookups file from the listing that `OnDiscover` receives.

A failed write does not stop the target.
The error goes to stderr, and when the target succeeds, `inject-run` exits with status 1.

## Hold the load until the capture attaches

`inject-run` tells the capture about each successful load and holds the loader until the capture has attached its observers.
The protocol is in [internal/follow](../../../internal/follow/follow.go).
The capture side is described in [Attach observers to reloaded programs](../capture-datapath.md#attach-observers-to-reloaded-programs).

- Using `follow.Listen`, the supervisor binds the first free slot among the abstract unix sockets `@bpf-ninja/inject-run/<slot>`. Slots run from 0 to 31.
- The capture connects to every slot and sends the names of the hooks it follows in `hello`. Each side checks with `SO_PEERCRED` that the other runs as root.
- `announceInjections` calls `Server.Announce` for each load. `Announce` sends `load` to the captures that follow any hook of that program, and waits for every `ack` or for `HoldDeadline`, which is 1 second.
- The capture attaches its observers and then returns `ack`. Captures serialize follower admission and attach with the lock file `/run/bpf-ninja/follow.lock`, waiting at most 1 second for it. A capture refuses to follow a program that already has a tracing link it does not hold. If a capture misses `HoldDeadline`, its connection is closed and the load goes on.

A failed or late observer attach does not refuse the load, even with `--fail-closed`.
Abstract sockets are per network namespace, so a capture in another namespace gets no notification and finds the program by watching program IDs.

## Limits

This section lists the limits imposed by the supervisor's design.
The user-facing list is in [Limits](../inject-operations.md#limits).

- Only the started process and its threads are instrumented. Child processes are traced but not rewritten.
- Only the loading thread is stopped; sibling threads keep running. A loader that changes the buffer after the read-back and the check is not supported.
- Only native x86-64 `bpf(2)` calls are handled. Compat and x32 calls go through without a rewrite.
- An unexpected stop during a syscall replay ends supervision.

## Related pages

- [How pkg/inject rewrites a program](inject-pipeline-and-abi.md) covers the transform in step 4.
- [How a rewrite is checked](injection-verification.md) covers the checks in steps 6 and 7.
- [Overall structure and module map](../architecture/README.md) shows the structure of inject-run as a whole.
- [Diagnostics, checks and limits](../inject-operations.md) covers the stderr diagnostics and the behavior on failure from the user's side.
