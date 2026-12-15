# Narrow down capture problems

First, record the commit or release you ran, the kernel, the command, stderr, and the exit code.
If the pcap payload contains sensitive data, do not attach it to a public issue unchanged; prepare a fixture that reproduces the problem.

| Symptom | Check first | Read next |
|---|---|---|
| The expression fails to parse | The tcpdump syntax needs `--cbpf`, which works only in a build with libpcap and rejects `DLT_USER0` hooks. In the DSL, align the chain with where the packet starts (L2, L3, or L7 `where ...`) | [DSL](dsl-usage.md) |
| The target is not found | Pass `-i` for XDP, `--cgroup` for `cgroup-skb`/`sock-ops`, `--netns` for `flow-dissector`, `--sockmap` for `sk-skb`/`sk-msg`, or `-p` for any hook. Check BTF, privileges, the current ID, and the function name | [Capture guide](cli/capture.md) |
| xdp mode refuses an existing XDP program | Use entry/exit to observe an existing program. Do not detach it unconditionally just to observe it | [Choosing a mode](cli/capture.md) |
| The capture stays at 0 and does not end | The count increases only for matching records. If nothing matches, stop with Ctrl-C | [Expected results of the automated checks](examples/netns-capture.md#expected-results) |
| `capturing (...)...` does not appear | Distinguish a failed start from a wait during setup. Do not mistake the absence of a final summary for a successful capture of 0 records | [Earlier investigation of attach under heavy load](attach-under-load-rcu-finding.md) |
| Set updates do not take effect | Check that you refer to the same pin/key. Attach again after a resize. Also check the capped/finalized state and tag reuse | [Set guide](cli/sets.md) |
| The finished file of a tag is missing | Distinguish live shards from an ack. Check that every entry was deleted, and check stderr, the drain, and output errors. Do not treat a fixed number of seconds as success | [Output guide](cli/output.md) |
| convert refuses the input | Check whether the input is raw V3 or V2. Check that you did not pass a pcap-ng shard or raw V1 | [Offline output](examples/offline-output.md) |
| `FOLLOW GAP` appears and `capture status=incomplete` | A capture at a generated hook follows reloaded programs and logs this when a reload goes unobserved. Check the `reason` list below | [Follow a program after a reload](inject-hook-capture.md) |
| Fewer packets than expected | Check the filter, NIC, ring, hold, and writer counters separately. Do not conclude from the exit code alone that nothing was lost | [Lifecycle](../capture-lifecycle.md), [tuning](tuning.md) |

Each `FOLLOW GAP` `reason` indicates a specific cause.

- `reason=late` means a new program may have run before the observer attached. Even in the same network namespace, this can happen from the one-second deadline expiring, a reconnect gap, or a load from another `inject-run` that has not connected yet.
- `reason=observed_by_other` means another capture or tool is already observing the program, or the follower lock could not be acquired within one second.
- `reason=attach_failed` with a follower lock error means you should check that `/run/bpf-ninja` is writable.
- Any other `reason` also means the program is not observed.

To reproduce kernel-loading or attach problems, run on a real kernel with the required privileges.
A successful `--dump-asm` shows only that compilation succeeded.

`inject-run` calculates stack frames with 16-byte rounding on Linux 6.9 and later when `net.core.bpf_jit_enable` is `1` or `2`.
Otherwise, or when it cannot read the kernel release or the sysctl, it uses 32-byte rounding.
A rule cannot override this detection.
A rule that contains the removed `frame_rounding` field is an error that asks you to delete it.

## Investigate fentry/fexit subprog errors

If `Subprog <name> doesn't exist` appears, check the program ID and the exact BTF function name.

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

A name in BTF does not make a function attachable.
`--list-funcs` gives the availability reason for each function.
[Functions missing from a loaded program](attach-troubleshooting.md) explains how to read the reasons, why a function can be absent from `func_info`, and what happens when you pass several functions or programs.
bpf-ninja's error messages link to that page too.
