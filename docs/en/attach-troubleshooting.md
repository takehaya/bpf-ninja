# Functions missing from a loaded program

If fentry or fexit reports `Subprog <name> doesn't exist`, check the program ID and the exact BTF function name:

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

A name in BTF does not make a function attachable.
`--list-funcs` reports an availability reason for each function.

## Availability reasons

| Reason | Meaning |
|---|---|
| `present` | The BTF type ID is in the loaded program's `func_info`. The kernel still runs its other attach checks. |
| `absent_from_loaded_func_info` | The BTF FUNC exists but is not in this program's `func_info`. See [below](#a-function-absent-from-func_info). |
| `missing_btf_func` | No BTF FUNC has this exact name. |
| `not_in_target_program` | The BTF has only an external declaration, with no body in this target. |
| `unknown` | bpf-ninja could not check membership, for example because reading `func_info` was denied or is unsupported. |

A `func_info` record count of zero means the loader did not supply `func_info`, or the caller lacks `CAP_BPF`.
An `unknown` target still goes through kernel validation; a failed load keeps its verifier error and full log.
bpf-ninja never guesses a name or redirects a request to another program.

Some kernels lose tail-call reachability metadata when a static or global BPF subprogram contains `bpf_tail_call` and calls another BPF subprogram. The attached JIT code can then crash even though the program loaded successfully.
Adding a hook call with `inject-run` can create that shape.

When a rewrite would introduce that shape into a program that did not already have it, `inject-run` runs a native `BPF_PROG_TEST_RUN` probe once without attaching it. It refuses the affected hook sites if the kernel fails the probe or the result is inconclusive. Other sites remain available, and the normal failure policy applies when none remain.

For static generated hooks, which carry the `bpf-ninja:hook` tag, bpf-ninja skips the ordinary translated-instruction context proof.
The hook's first argument comes from the context slot reserved below the original function's stack floor, so the capture prints `N generated hook(s): context check rests on the stack floor.` instead of running that proof.
Untagged static functions keep the ordinary proof and refusal behavior.

## An argument whose position cannot be verified

`cannot verify argument position` means that bpf-ninja cannot establish which register holds the named argument.
Clang can remove an unused parameter of a static function even when `--list-params` shows it.
Passing a vector or a value larger than 8 bytes can shift later arguments.
When a capture starts, the error stops all of it before attachment, including when several targets were selected.
For a program that joins a running capture, it is reported as a [gap](inject-hook-capture.md#find-the-programs-a-capture-missed) and the capture goes on.

Follow the remedy in the message: make the function global, pass the vector or large parameter by pointer, or remove the argument reads and filter on the packet.
See [Check that arguments stay in registers](arg-member-filter.md#check-that-arguments-stay-in-registers).

## A function with an __int128 parameter

On affected x86 kernels, an fentry or fexit on a function that takes an `__int128` by value can corrupt the running program or panic the machine.
bpf-ninja does not attach to such a function there, and with several targets it skips that one.
Before 6.6 the problem is limited to static functions.
[The fix](https://github.com/torvalds/linux/commit/814cba835ef648e0c5eb79505c96c0493b29eea6) is in 6.1.191, 6.6.160, 6.12.110, 6.18.52, 7.2.6 and 7.3.
bpf-ninja compares the version in `uname -r`, so it also refuses on a distribution kernel that carries the fix under an older version.
Pass the parameter by pointer, capture at the caller, or update the kernel.

## A function absent from func_info

The reason alone cannot tell these two causes apart:

- The verifier removed the function as unreachable in this load, for example because the configuration disabled a feature. Nothing in that function can run now. Reload the program with the feature enabled to observe it.
- Shared BTF describes a function whose body belongs to another program.
  Target that program instead.

Any kernel can remove an unreachable static function.
Only kernels with lazy verification of global subprograms remove an unreachable global function.
Linux 6.8 added that mechanism in [commit 2afae08c9dcb8ac648414277cec70c2fe6a34d9e](https://github.com/torvalds/linux/commit/2afae08c9dcb8ac648414277cec70c2fe6a34d9e). Whether an older kernel has it depends on its backports.

There is one narrower case where bpf-ninja can prove that the verifier removed the function.
After `inject-run` creates a hook, it checks the generated hook against the same load's `func_info` and, when the hook is absent, writes `dead_in_this_load` and `dead_cause` to `--hooks-json`.
A site is marked dead only when all generated hooks for that site are absent.
If the check cannot be completed, bpf-ninja records `dead_check_error` and does not guess a dead mark.

## Several functions or programs

A request for one distinct program and function fails with the full diagnostic when that function is unavailable, even if the same `--func` name is repeated. With several distinct `--func` names or several programs, bpf-ninja skips unavailable targets. It also skips an individual target that the static-context proof or the tail call guard refuses, or whose observer the kernel rejects. Observers already attached to other targets stay. An [argument whose position cannot be verified](#an-argument-whose-position-cannot-be-verified) is not skipped: it stops the whole capture before any target is attached.

A name missing from the BTF of some selected programs (`missing_btf_func`) is skipped without a warning and is not counted in the stderr summary line below. A name missing from every selected program is an error. If no target attaches, the command fails; it never weakens an observer or guesses that a refused context is safe.

When targets are skipped, bpf-ninja warns with a short reason on stderr for each target and reports the result with the following outputs.

| Output and marker | Meaning |
|---|---|
| stderr summary line (`Skipped N target(s): ...`) | Gives separate counts for absent functions (`absent_from_loaded_func_info`), external declarations (`not_in_target_program`), static-context refusals, tail call guard refusals ([`tail_call_guard_refused`](cli/gated-capture.md#check-the-combinations-that-cannot-be-used)), and observer-load failures. |
| stderr coverage warning (`warning: PARTIAL COVERAGE: coverage=partial requested=N attached=N skipped=N`) | Printed when targets are skipped at load time by the static-context proof, the tail call guard or the kernel. This stable key/value line gives the script-readable coverage status, and the following `capturing (...)` line names only attached targets. |
| pcapng interface name with `--record` (prefixed with `SKIPPED:`) | Keeps the pcapng interface slot of a refused target so that the site IDs of later targets do not change. |

`--list-params --json` prints an array of the attachable entries, each with `func`, `id` and `params`. Skipped targets appear only in the stderr warnings. `--json` applies only to listings; capture output stays packet data.

## The --list-funcs listing

- `--list-funcs` lists every BTF FUNC, including absent functions and external declarations.
- Functions of other programs that share the object's BTF also show `absent_from_loaded_func_info`, so this reason alone does not prove the verifier removed the function.
- Rows are matched by their exact BTF type IDs, so functions with the same name keep their own availability.
- Text rows show a short reason.
  JSON adds an `availability` object with `reason`, `btf_func_present`, `func_type_id` when known, and `detail` when the availability could not be determined.
- If the availability is `unknown`, text mode prints the first detail once per program.
- `--list-progs --list-funcs` shows the same availability fields as `--list-funcs` for each program.
