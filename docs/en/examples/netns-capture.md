# Test captures in isolated network namespaces

Run [docs-capture.sh](../../../scripts/test/docs-capture.sh) in a disposable Linux VM to check six capture scenarios.
The script connects two temporary network namespaces with a veth pair and sends ICMP packets between them.
It leaves existing interfaces and XDP programs untouched.

To compare packets at entry and exit yourself, [test XDP capture manually](../handtest.md).
For individual commands, see [Common capture recipes](capture-recipes.md).
To run the automated checks for `--stat` counting commands in the same way, see [Common counting recipes](stat-recipes.md#run-the-automated-checks).

## Requirements

- A disposable Linux VM and root privileges
- Kernel BTF (`/sys/kernel/btf/vmlinux`) and a mounted bpffs
- iproute2, ping, tcpdump, GNU timeout, and nsenter
- A C compiler (gcc is the cgo default) and the libpcap development package (`libpcap-dev` on Ubuntu)

The script detects anything missing and stops.
It does not mount anything or install packages.
See also the [supported environments](../getting-started.md#requirements-for-capturing-packets).

## Run

The script also tests the legacy `--cbpf`, so build with libpcap enabled.
With a binary from the default `make build`, the script stops before it creates the network.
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
| DSL non-match | `eth/ipv4/tcp[dport==80]` | The script stops the capture with SIGTERM after the pings. Both the summary and the pcap show 0 packets. |
| Legacy match | `--cbpf 'icmp'`, `-c 3` | 3 ICMP packets |
| raw-dump | The same ICMP expression, `-c 3`, `--raw-dump` | 3 packets in the pcap after `convert` |
| Set update | [runtime set](runtime-sets.md) | 6 packets, reflecting a del and an add during the same capture |
| Tag finalize | `eth/ipv4/icmp[type in @types]`, `--set`, `--split-by-tag`, `--finalize-on-del`, tag 7 of the same set | After deleting the entry, 3 packets can be read from the merged tag file `tag.7.pcap`, and again after `merge --base` |

The script waits for `capturing (...)...` to confirm that capture has started.
The non-match case omits `-c`, so the script sends SIGTERM after the pings.
A timeout, failed start, missing summary, or unreadable pcap makes the script exit with a non-zero status.
It is not treated as a valid 0-packet result.
At the end, the script prints `Documentation capture examples passed`.

## Stop and clean up

Each capture has a time limit.
On exit or interruption, the script stops its child processes and removes the namespaces and pins it created.
The script keeps the pcaps and stderr in the `/tmp/bpf-ninja-docs.*` directory it prints.
After you check them, remove only this directory by hand.
When you report a bug, include the commit, `uname -r`, and the final summary.

This script checks a small ICMP capture and its output.
CI runs it too.
Broader regression tests run with `make test-bpf` and `make test-integration`.
For the environment they need, see [privileged tests](../../privileged-tests.md).
