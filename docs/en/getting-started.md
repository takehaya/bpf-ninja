# Quick start and requirements

Checking a filter needs neither BPF loading nor root.
Start by building on Linux and running the [offline example](examples/inspect-filter.md).

## Build

Run the commands in the root directory of the repository.
The Go version is the one `go.mod` names.
A normal build needs no C compiler and no libpcap.
To use a release binary instead, see [Install a release binary](#install-a-release-binary).

```sh
make build
./bpf-ninja --version
./bpf-ninja --help
```

`--version` and `-V` print the version, the commit and the build date.
`--help` and `-h` print the list of flags. They also work on each subcommand, as in `bpf-ninja set create --help`.
A build from source normally reports the version `dev`.
When you report a bug, include the commit from `git rev-parse HEAD` and the output of `uname -r`.

Build with libpcap only if you use the legacy tcpdump syntax (`--cbpf`).
This build needs a C compiler (gcc is the cgo default) and the libpcap development package.
Install `libpcap-dev` on Ubuntu or `libpcap-devel` on Fedora, then run the command below.
If you do not want to use a compiler, use the `enable_libpcap` release binary.

```sh
make build-libpcap
# The same build without make
CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja
```

## Install a release binary

Each release on GitHub has two archives for Linux x86-64.
`checksums.txt` in the release covers both.

| Archive | What it contains |
|---|---|
| `bpf-ninja_<version>_linux_x86_64.tar.gz` | The default build. It is statically linked and needs no libpcap. DSL filters, pcap-ng output, `convert` and `merge` work |
| `bpf-ninja_<version>_linux_x86_64_enable_libpcap.tar.gz` | The build with libpcap, for the legacy `--cbpf` filters. It needs the libpcap runtime |

The install script downloads the default archive from GitHub Releases and installs `bpf-ninja` in `/usr/local/bin`.
It needs `jq`.
`go install` builds the default build and needs Go, but no libpcap.
A release binary needs no Go.

```sh
# Install the latest release
curl -fsSL https://raw.githubusercontent.com/takehaya/bpf-ninja/main/scripts/install.sh | sudo bash

# Install a specific version
curl -fsSL https://raw.githubusercontent.com/takehaya/bpf-ninja/main/scripts/install.sh | sudo bash -s -- --version vX.Y.Z

# Build and install with Go
CGO_ENABLED=0 go install github.com/takehaya/bpf-ninja/cmd/bpf-ninja@latest
```

To use `--cbpf`, download the `enable_libpcap` archive from the same release and install the `bpf-ninja` binary in it.

## Requirements for capturing packets

- Linux 5.8 or later, with `/sys/kernel/btf/vmlinux`
- root privileges
- For entry and exit modes, a target BPF program with BTF already loaded
- For xdp mode, no XDP program attached to the target interface

Some features have further requirements.

| Feature | What it needs |
|---|---|
| `--mode entry` and `--mode exit` | A target BPF program (XDP, tc clsact, cgroup-skb or netfilter) already loaded with BTF. With `-i`, an XDP program attached to the interface. Give a tc target with `-p <progID>`, and a cgroup-skb target with `--cgroup <path>` or `-p` |
| `--mode xdp` | No XDP program attached to the interface. bpf-ninja becomes the XDP program |
| Plain DSL chains and `--cbpf` filters | Linux 5.8 or later |
| The DSL chain quantifiers `+`, `*` and `{n,m}` with `m` above 4 on a fixed-length layer, variable-length headers (IPv6 extension headers, GTP options, SRv6 segments) and alternation (`(a\|b)`) | Linux 5.17 or later, for `bpf_loop` and bpf2bpf subprograms. A repeated variable-length layer, such as `ipv4+` or `ipv6*`, unrolls to `MAX_DEPTH` parser machines instead of a `bpf_loop` chain. The option or extension walk of each machine still needs 5.17 |
| Pointer arguments: member filters and echo, `[0]` reads of scalar pointers, NULL comparisons of pointers and set keys built from members | The `bpf_get_func_arg` helper, in Linux 5.17 or later |
| Exit and gated capture at a static function whose context bpf-ninja reads with `bpf_probe_read_kernel` | The `bpf_get_func_ret` helper, in Linux 5.17 or later. See [Target a static function](cli/capture.md#target-a-static-function) |
| netfilter targets | Linux 6.4 or later |
| `--rx-hwts` | Linux 6.8 or later and driver support |

How to choose a mode and a target is explained in [Choose the capture point and the target](cli/capture.md).

## First capture

Use a disposable Linux VM for your first capture.
The [isolated capture recipe](examples/capture-recipes.md) creates a namespace and a veth pair and checks that the filter matches and does not match as expected.
The steps for observing an existing target are in the [manual tests](handtest.md).
Do not change a production interface or an existing XDP program for a test.

On an interface with an XDP program attached, the following command captures packets at entry.

```sh
sudo ./bpf-ninja -i eth0 -c 10 'eth/ipv4/tcp[dport==443]' | tcpdump -n -r -
```

## What to read next

- [Examples](examples/capture-recipes.md): check matches and non-matches in an isolated environment.
- [Capture guide](cli/capture.md): choose a mode and a target.
- [Introduction to the Kunai filter DSL](dsl-introduction.md): get an overview of the filter syntax and choose the page to read next.
- [inject-run](inject-run.md), with a worked example: look up map operations with `--list-progs --list-maps` and add observation hooks at load time. This is an experimental feature for Linux x86-64.
- [What a stop means](../capture-lifecycle.md): what to check after a capture stops.

[Back to the documentation](README.md)
