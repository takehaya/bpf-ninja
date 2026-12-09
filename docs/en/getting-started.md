# Quick start and requirements

Checking a filter needs neither BPF loading nor root.
Start by building on Linux and running the [offline example](examples/inspect-filter.md).

## Build

Run the commands in the root directory of the repository.
The Go version is the one `go.mod` names.
A normal build needs no C compiler and no libpcap.
To use a release binary instead, see [Install](../../README.md#install).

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
```

## Requirements for capturing packets

- Linux 5.8 or later, with `/sys/kernel/btf/vmlinux`
- root privileges
- For entry and exit modes, a target BPF program with BTF already loaded
- For xdp mode, no XDP program attached to the target interface

Some features have further requirements.
Some DSL loops and reading pointer arguments need Linux 5.17 or later.
netfilter needs 6.4 or later, and hardware timestamps need 6.8 or later and driver support.
See [Prerequisites](../../README.md#prerequisites) and [Modes](../../README.md#modes) for details.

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
- [inject-run](inject-run.md), with a worked example: look up map operations with `--list-progs --list-maps` and add observation hooks at load time (an experimental feature for Linux x86-64).
- [What a stop means](../capture-lifecycle.md): what to check after a capture stops.

[Back to the documentation](README.md)
