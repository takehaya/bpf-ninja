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

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

A name in BTF does not make a function attachable.
`--list-funcs` gives the availability reason of each function.
[Functions missing from a loaded program](attach-troubleshooting.md) explains how to read the reasons, why a function can be absent from `func_info`, and what happens when you give several functions or programs.
The error messages of bpf-ninja link to that page too.
