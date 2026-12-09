# Narrow down capture problems

First, record the commit or release you ran, the kernel, the command, stderr and the exit code.
If the pcap payload contains sensitive data, do not attach it to a public issue as it is; prepare a fixture that reproduces the problem.

| Symptom | Check first | Read next |
|---|---|---|
| The expression fails to parse | The tcpdump syntax needs `--cbpf`, which works only in a build with libpcap. In the DSL, make the chain fit where the packet starts (L2/L3) | [DSL](dsl-usage.md) |
| The target is not found | Give `-i` or `-p` for XDP, `-p` for tc and netfilter, and `--cgroup` or `-p` for cgroup-skb. Check BTF, privileges, the current ID and the function name | [Capture guide](cli/capture.md) |
| xdp mode refuses an existing XDP program | Use entry/exit to observe an existing program. Do not detach it unconditionally just to observe | [Choosing a mode](cli/capture.md) |
| The capture stays at 0 and does not end | The count increases only with matching records. If nothing matches, stop with Ctrl-C | [Matches and non-matches](examples/capture-recipes.md) |
| `capturing (...)...` does not appear | Tell a failed start from a wait in setup. Do not take the absence of a final summary as a successful result of 0 | [Earlier investigation of attach under heavy load](attach-under-load-rcu-finding.md) |
| Set updates do not take effect | Check that the same pin/key is referred to. Attach again after a resize. Also check the capped/finalized state and tag reuse | [Set guide](cli/sets.md) |
| The finished file of a tag is missing | Tell live shards from an ack. Check that every entry was deleted, and check stderr, the drain and output errors. Do not take a fixed number of seconds as success | [Output guide](cli/output.md) |
| convert refuses the input | Check whether the input is raw V3 or V2. Check that you did not pass a pcap-ng shard or raw V1 | [Offline output](examples/offline-output.md) |
| `FOLLOW GAP` appears and `capture status=incomplete` | A capture at a generated hook follows programs after a reload. `reason=late` means that a new program may have run before the observer was attached. Even in the same network namespace, the one-second deadline expiring, the interval before a reconnect, and a load from another `inject-run` that has not connected yet can all give `late`. `reason=observed_by_other` means that another capture or tool is already observing the program, or that the follower lock could not be taken within one second. If `reason=attach_failed` appears with a follower lock error, check that `/run/bpf-ninja` is writable. With any other `reason` too, the program is not observed | [Follow a program after a reload](inject-hook-capture.md) |
| Fewer packets than expected | Check the filter, NIC, ring, hold and writer counters separately. Do not conclude from the exit code alone that nothing was lost | [Lifecycle](../capture-lifecycle.md), [tuning](tuning.md) |

Reproduce problems with loading into the kernel or attaching on a real kernel with the required privileges.
A successful `--dump-asm` shows only that compilation succeeded.

The stack frame calculation of `inject-run` uses 16-byte rounding on Linux 6.9 and later when `net.core.bpf_jit_enable` is `1` or `2`.
Otherwise, or when the kernel release or the sysctl cannot be read, it uses 32-byte rounding.
A rule cannot override this detection.
A rule that contains the removed `frame_rounding` is an error that asks you to delete the field.

## Investigate fentry/fexit subprog errors

When `Subprog <name> doesn't exist` appears, check the program ID and the exact BTF function name.
The error messages of bpf-ninja link to [Functions missing from a loaded program](attach-troubleshooting.md), which covers the same subject.

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

A name in BTF does not make a function attachable.
`--list-funcs` gives the availability reason of each function.

| Reason | Meaning |
|---|---|
| `present` | The BTF type ID is in the loaded `func_info`. At attach time the kernel still runs its other checks |
| `absent_from_loaded_func_info` | The BTF FUNC exists but is not in the `func_info` of this program. See [the next section](#functions-missing-from-func_info) |
| `missing_btf_func` | No BTF FUNC has exactly this name |
| `not_in_target_program` | The BTF has only an external declaration, and this target has no body for the function |
| `unknown` | Membership in `func_info` could not be checked, for example because reading it was denied or is unsupported |

If the `func_info` record count is 0, the loader did not pass `func_info`, or the caller lacks `CAP_BPF`.
`unknown` targets are still validated by the kernel. If the load fails, keep the original verifier error and the whole log.
bpf-ninja does not guess similar names or move the request to another program.

On some kernels, when a static or global BPF subprogram contains `bpf_tail_call` and also calls another BPF subprogram, the information about tail-call reachability is lost. The JIT code then crashes after attach even though the load succeeded.
Adding hook calls with `inject-run` can create this instruction structure.
Only when the rewrite would create the structure where the original program did not have it, `inject-run` runs a small native probe program once with `BPF_PROG_TEST_RUN`, without attaching it. If the probe detects the problem or its result cannot be decided, `inject-run` rejects the affected hook sites.
Other sites are kept. If none remain, the usual failure policy applies.

### Functions missing from func_info

The reason alone cannot tell these two causes apart.

- The verifier judged the function unreachable in this load and removed it. This happens, for example, when the configuration disables a feature.
  The code of a removed function does not run in this load.
  Load the program again with the feature enabled to observe it.
  Any kernel can remove an unreachable static function.
  Only kernels that support lazy verification of global subprogs remove an unreachable global function.
  This mechanism was introduced in Linux 6.8 by [commit 2afae08c9dcb8ac648414277cec70c2fe6a34d9e](https://github.com/torvalds/linux/commit/2afae08c9dcb8ac648414277cec70c2fe6a34d9e). Whether an older kernel has it depends on backports.
- Shared BTF describes a function whose body is in another program.
  In this case, target that program.

In a limited case, bpf-ninja can prove the first cause.
`inject-run` checks each generated hook against the `func_info` of the same load, and if the hook is missing, it records `dead_in_this_load` and `dead_cause` in `--hooks-json`.
A site is marked dead only when every generated hook that reports that site is missing.
If the check cannot be made, it records `dead_check_error` and does not guess that the site is dead.

### When you give several functions or programs

- When you give a single pair of program and function and the function cannot be used, bpf-ninja fails with a detailed explanation. The same applies when you repeat the same `--func`.
- When you give several different `--func` flags or several programs, bpf-ninja skips the targets that cannot be used.
  When the static context proof rejects a target, or the kernel rejects the observer of a target, only that target is skipped, and observers already attached to other targets stay attached.
  bpf-ninja prints a short reason for each target. It also prints to stderr the number of skipped targets, separately for functions missing from `func_info`, external declarations, static context rejections and observer load failures, in a line that starts with `Skipped N target(s):`.
  When targets are skipped at load time, it also prints `warning: PARTIAL COVERAGE: coverage=partial requested=N attached=N skipped=N`, a stable key/value line that scripts can read.
  The `capturing (...)` line that follows shows only the attached targets.
  With `--record`, the interface slot of a rejected target is kept so that the site IDs that follow do not change, but its pcapng interface name gets the prefix `SKIPPED:`.
- A function name missing from the BTF of some of the programs is skipped without a warning.
  A function name missing from every program is an error.
- If nothing can be attached, the capture fails. bpf-ninja never assumes that a rejected context is safe, and never weakens the observer checks.
- `--list-params --json` prints an array of the targets that can be attached. Each element has `func`, `id` and `params`.
  Skipped targets appear only in the warnings on stderr.
- `--json` applies only to listings. The capture output stays packet data.

### The --list-funcs listing

- `--list-funcs` lists every BTF FUNC, including functions missing from `func_info` and external declarations.
- Functions of other programs that share the object's BTF also show `absent_from_loaded_func_info`. This reason alone therefore does not mean that the verifier removed the function.
- Each row is decided by its exact BTF type ID. Functions with the same name each have their own availability.
- The text output shows only a short reason.
  In JSON, `availability` contains `reason` and `btf_func_present`, plus `func_type_id` when it is known and `detail` when the availability could not be determined.
- When the availability is `unknown`, the text output shows the first detail obtained, once per program.
- `--list-progs --list-funcs` shows the same information.
