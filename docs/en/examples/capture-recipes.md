# Capture ICMP in an isolated environment

This recipe creates two dedicated network namespaces and a veth pair, and checks matches and non-matches in xdp mode, the legacy syntax, raw-dump and set updates.
It does not touch existing interfaces or XDP programs.
The whole procedure is in [docs-capture.sh](../../../scripts/test/docs-capture.sh).

## Requirements

- A disposable Linux VM and root privileges
- Kernel BTF (`/sys/kernel/btf/vmlinux`) and a mounted bpffs
- iproute2, ping, tcpdump, GNU timeout and nsenter
- A C compiler (gcc is the cgo default) and the libpcap development package (`libpcap-dev` on Ubuntu)

If anything is missing, the script detects it and stops.
It does not mount anything or install packages.
Also check the [supported environments](../getting-started.md#requirements-for-capturing-packets).

## Run

The script also tests the legacy `--cbpf`, so build with libpcap enabled.
With a binary built by the default `make build`, the script stops before it creates the network.
Run the following in the repository root.

```sh
make build-libpcap
sudo bash scripts/test/docs-capture.sh
```

## Expected results

The script creates two namespaces with unique names and assigns 192.0.2.1/30 to `doc0` on the receiving side and 192.0.2.2/30 to `doc1` on the sending side.
It attaches to `doc0`, waits for `capturing (...)...`, and then sends pings to 192.0.2.1 from the sending side.

| Case | Expression and flags | Result |
|---|---|---|
| DSL match | `eth/ipv4/icmp[type==8]`, `-c 3` | 3 packets in the summary and the pcap |
| DSL non-match | `eth/ipv4/tcp[dport==80]` | The script stops the capture with SIGTERM after the pings; 0 packets in the summary and the pcap |
| Legacy match | `--cbpf 'icmp'`, `-c 3` | 3 ICMP packets |
| raw-dump | The same ICMP expression, `-c 3`, `--raw-dump` | 3 packets in the pcap after `convert` |
| Set update | [runtime set](runtime-sets.md) | 6 packets, reflecting a del and an add during the same capture |
| Tag finalize | `eth/ipv4/icmp[type in @types]`, `--set`, `--split-by-tag`, `--finalize-on-del`, tag 7 of the same set | After deleting the entry, 3 packets can be read from the merged tag file `tag.7.pcap`, and again after `merge --base` |

A successful start is judged by the `capturing (...)...` message, not by elapsed time.
In the non-match case the count is never reached, so the capture is stopped with a signal.
A timeout, a failed start, a missing summary or a pcap that cannot be read fails the script with a non-zero exit status instead of being treated as a valid result of 0 packets.
At the end, the script prints `Documentation capture examples passed`.

## Stop and clean up

Each capture has a time limit.
On exit or interruption, the script stops its running child processes and removes the namespaces and pins it created.
The pcaps and stderr are kept in the `/tmp/bpf-ninja-docs.*` directory the script prints.
After you have checked them, remove only this directory by hand.
When you report a bug, include the commit, `uname -r` and the final summary.

This script checks a small ICMP capture and its output.
CI runs it too.
Broader regression tests run with `make test-bpf` and `make test-integration`. For the environment they need, see [privileged tests](../../privileged-tests.md).

[Capture guide](../cli/capture.md) · [Output guide](../cli/output.md)
