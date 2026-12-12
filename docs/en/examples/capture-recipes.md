# Capture ICMP in an isolated environment

This recipe creates two dedicated network namespaces and a veth pair, then checks matches and non-matches in xdp mode, the legacy syntax, raw-dump, and set updates.
It leaves existing interfaces and XDP programs untouched.
The full procedure is in [docs-capture.sh](../../../scripts/test/docs-capture.sh).

## Common capture recipes

The six workflows below cover the main capture patterns. Replace `eth0` with the interface in your environment.

```sh
# 1) DSL match: capture 3 packets and exit
sudo bpf-ninja --mode xdp -i eth0 -c 3 -w match.pcapng 'eth/ipv4/icmp[type==8]'

# 2) DSL non-match: stop with Ctrl-C because the count is never reached
sudo bpf-ninja --mode xdp -i eth0 -w nomatch.pcapng 'eth/ipv4/tcp[dport==80]'

# 3) Legacy syntax (--cbpf requires a build with libpcap)
sudo bpf-ninja --cbpf --mode xdp -i eth0 -c 3 -w legacy.pcapng 'icmp'

# 4) Save with raw-dump and convert to pcap-ng after stopping
sudo bpf-ninja --mode xdp -i eth0 -c 3 --raw-dump -w raw 'eth/ipv4/icmp[type==8]'
bpf-ninja convert -r 'raw.W*.cpu*.raw' -o raw.pcapng
```

Live filtering with a set and splitting output per tag work as follows. For running `set del` and `set add` during a capture, see [Update a set during a capture](runtime-sets.md).

```sh
# 5) Live filtering with a set
PIN=/sys/fs/bpf/types
sudo bpf-ninja set create "$PIN" --key 'type:u8'
sudo bpf-ninja set add "$PIN" type=8 tag=7
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" -w set.pcapng 'eth/ipv4/icmp[type in @types]'

# 6) Split per tag and finalize on entry deletion (remaining shards can be merged with merge --base)
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" --split-by-tag --finalize-on-del -w tag.pcap 'eth/ipv4/icmp[type in @types]'
bpf-ninja merge --base tag.pcap
```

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
| DSL non-match | `eth/ipv4/tcp[dport==80]` | The script stops the capture with SIGTERM after the pings; 0 packets in the summary and the pcap |
| Legacy match | `--cbpf 'icmp'`, `-c 3` | 3 ICMP packets |
| raw-dump | The same ICMP expression, `-c 3`, `--raw-dump` | 3 packets in the pcap after `convert` |
| Set update | [runtime set](runtime-sets.md) | 6 packets, reflecting a del and an add during the same capture |
| Tag finalize | `eth/ipv4/icmp[type in @types]`, `--set`, `--split-by-tag`, `--finalize-on-del`, tag 7 of the same set | After deleting the entry, 3 packets can be read from the merged tag file `tag.7.pcap`, and again after `merge --base` |

A successful start is judged by the `capturing (...)...` message, not by elapsed time.
In the non-match case the count is never reached, so the script stops the capture with a signal.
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
