# bpf-ninja

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/icons/bpf-ninja/logo-b.svg">
    <img src="docs/icons/bpf-ninja/logo-w.svg" width="360" alt="bpf-ninja">
  </picture>
</p>

bpf-ninja captures packets at BPF hook points: XDP, tc, cgroup-skb and netfilter.
tcpdump cannot show what an XDP or tc program did to a packet, and cBPF filters cannot read the inner headers of VXLAN, GTP, MPLS or SRv6.

- It attaches fentry or fexit to a running program without changing it, so you see the packet the program received, or the packet and verdict it produced.
- `--mode xdp` captures on a netdev that has no XDP program.
- Filters use a built-in DSL that walks through encapsulations, such as `eth/ipv4/udp/vxlan/eth/ipv4/tcp`.
- Output is pcap-ng, to stdout or to per-CPU files.
- The tcpdump syntax (`--cbpf`, through [cbpfc](https://github.com/cloudflare/cbpfc)) is kept for compatibility in an optional libpcap build and is planned for removal.
- The experimental [`inject-run`](docs/en/inject-run.md) adds hooks after map, helper and kernel-function calls in selected XDP, tc, cgroup_skb or netfilter programs as an unmodified loader loads them. It runs on Linux x86-64.

[Documentation site](https://profile.takemio.net/bpf-ninja/) · [Documentation / ドキュメント](docs/README.md) · [日本語の導入](docs/ja/getting-started.md) · [Examples](docs/en/examples/capture-recipes.md)

## Install

```bash
# One-liner (downloads pre-built binary from GitHub Releases, requires jq)
curl -fsSL https://raw.githubusercontent.com/takehaya/bpf-ninja/main/scripts/install.sh | sudo bash

# Specific version
curl -fsSL https://raw.githubusercontent.com/takehaya/bpf-ninja/main/scripts/install.sh | sudo bash -s -- --version vX.Y.Z

# Or via go install (requires Go; no libpcap needed)
CGO_ENABLED=0 go install github.com/takehaya/bpf-ninja/cmd/bpf-ninja@latest

# Or build from source
git clone https://github.com/takehaya/bpf-ninja.git
cd bpf-ninja
make build
```


The default release archive, `bpf-ninja_<version>_linux_x86_64.tar.gz`, is statically linked, needs no libpcap, and is the one the installer selects.
The legacy `--cbpf` filters need the `_enable_libpcap` archive from the same release, which needs the libpcap runtime.
[Quick start and requirements](docs/en/getting-started.md) has the build details.

## Quick start

```bash
# Observe the XDP program attached to eth0 (fentry on its entry)
sudo bpf-ninja -i eth0 | tcpdump -n -r -

# Filter with the DSL (the default syntax)
sudo bpf-ninja -i eth0 "eth/ipv4/tcp[dport==80]" | tcpdump -n -r -

# See the verdict (fexit) and filter on it
sudo bpf-ninja -i eth0 --mode exit "eth/ipv4/tcp where action == XDP_DROP" | tcpdump -n -r -

# Capture on a netdev with no XDP program
sudo bpf-ninja --mode xdp -i eth0 "eth/ipv4/tcp[dport==443]" | tcpdump -n -r -

# Attach by program ID: XDP, tc, cgroup-skb or netfilter, detected from the program type
sudo bpf-ninja -p 42 | tcpdump -n -r -

# Write to files and stop after 100 packets (see Sharded output)
sudo bpf-ninja -i eth0 -w capture.pcap -c 100

# Legacy tcpdump syntax (libpcap build only)
sudo bpf-ninja --cbpf -i eth0 "host 10.0.0.1 and tcp port 80" | tcpdump -n -r -
```

## Where to go next

| What you want to do | Page |
|---|---|
| Choose the capture point (`--mode`) and the target (`-i`, `-p`, `--cgroup`, `--func`) | [Choose the capture point and the target](docs/en/cli/capture.md) |
| Capture on entry and exit together, and keep only the packets that match both | [Capture packets that match at entry and exit](docs/en/cli/gated-capture.md) |
| Learn what the filter DSL can express | [Introduction to the Kunai filter DSL](docs/en/dsl-introduction.md) |
| Write filter expressions | [bpf-ninja DSL usage guide](docs/en/dsl-usage.md) |
| Add a custom protocol | [Add a new protocol in P4](docs/en/dsl-vocab-authoring.md) |
| Filter on function arguments and struct members | [Filter on arguments and members](docs/en/arg-member-filter.md) |
| Match against sets that you update during a capture | [Create and update set maps](docs/en/cli/sets.md) |
| Choose the output: shards, raw dump, files per tag and size limits | [Output and capture completion](docs/en/cli/output.md) |
| Read `capture status` and check that a capture completed | [Capture completion and loss counters](docs/capture-lifecycle.md) |
| Reduce losses and tune throughput | [Reduce losses and tune throughput](docs/en/tuning.md) |
| Add hooks at load time with `inject-run` | [Add hooks at load time with inject-run](docs/en/inject-run.md) |
| Start from a working recipe | [Capture ICMP in an isolated environment](docs/en/examples/capture-recipes.md) and the other examples |
| Check a filter without loading it | [Check a filter without loading it](docs/en/examples/inspect-filter.md) |
| Find out why a capture fails or captures nothing | [Narrow down capture problems](docs/en/troubleshooting.md) |
| Look up a flag | [All CLI commands and flags](docs/en/cli/generated/commands.md) |
| Look up a protocol and its fields | [Bundled protocol reference](docs/en/cli/generated/protocols.md) |

The Japanese pages are listed in [docs/ja/README.md](docs/ja/README.md).

## Requirements

- Linux kernel 5.8 or later with BTF (`/sys/kernel/btf/vmlinux`)
- Root privileges
- Go 1.25 or later to build. Release binaries do not need Go.
- For the optional `enable_libpcap` build only: libpcap at run time, and a C compiler and libpcap-dev to build from source

Some features need a newer kernel or a program already loaded.
[Requirements for capturing packets](docs/en/getting-started.md#requirements-for-capturing-packets) has the table for each feature.

## Development

`make build` builds the default binary, and `make test` runs the unit tests.
[CONTRIBUTING.md](CONTRIBUTING.md) describes the privileged and integration tests, the kernel matrix and the checks a change must pass.

## Publications

- [eBPF Workshop 2026: Kunai](docs/publications/ebpf_workshop_2026/README.md) —
  paper source, figures, measurement data, and build instructions.

## Acknowledgements

bpf-ninja's design was inspired by the following projects:

- [xdp-dump](https://github.com/xdp-project/xdp-tools/blob/main/xdp-dump/README.org) (xdp-tools): the fentry/fexit trampoline approach for tracing XDP programs
- [xdpcap](https://github.com/cloudflare/xdpcap) (Cloudflare): tcpdump filter compilation via cBPF→eBPF ([cbpfc](https://github.com/cloudflare/cbpfc)), and the overall architecture of capturing XDP packets to pcap


## License

bpf-ninja is licensed under the [Apache License 2.0](LICENSE).

The eBPF programs that bpf-ninja generates and loads into the kernel declare the `GPL` license because they call GPL-only kernel helpers.
