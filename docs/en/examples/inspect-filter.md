# Check a filter without loading it

This example shows how an expression is interpreted and which instructions it produces.
It loads no BPF, so it needs no root privileges, target program, interface, or traffic.
After running `make build` on Linux, run the following commands from the repository root.

## Run

```sh
./bpf-ninja --dsl-help
./bpf-ninja --dsl-help ipv4
./bpf-ninja --dump-asm filter 'eth/ipv4/tcp[dport==443]'
./bpf-ninja --dump-asm full --dump-hook xdp --mode exit 'eth/ipv4/tcp where action == XDP_DROP'
```

- `--dsl-help` shows the short syntax reference and the list of bundled protocols.
  `--dsl-help ipv4` shows the fields of one protocol, its aux headers and options, the protocols it is dispatched from and to, and notes such as a variable layout.
- `filter` shows the filter's own instructions. `full` shows the instructions assembled into a complete program: a tracing program for entry and exit, or an XDP program for `--mode xdp`.
- `--dump-hook` selects one of the 11 hook kinds (`xdp`, `tc`, `cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `socket-filter`, `sock-ops`, `sk-skb`, `sk-msg`; default `xdp`) for offline work. `--mode` selects `entry`, `exit` or `xdp`.
- Warnings go to stderr. Only the instructions go to stdout.

## Legacy syntax

The tcpdump syntax `tcp port 443` requires `--cbpf`.
`--cbpf` works only in a build with libpcap, and that build needs a C compiler and the libpcap development package.

```sh
make build-libpcap
./bpf-ninja --cbpf --dump-asm filter 'tcp port 443'
```

In the default build, `--cbpf` prints an error that explains how to build and then exits, even when combined with `--dump-asm`. Only `--dsl-help` still works when `--cbpf` is given.

## Check an error

```sh
./bpf-ninja --dump-asm filter 'eth/ipv4/tcp[dport==65536]'
```

65536 does not fit in a 16-bit port number.
Confirm that the error is printed and that the exit code is not 0.
When the DSL handles Ethernet frames, start the expression with `eth`.
At hooks that start at L3, start with the IP header.

## Read the results

Each command exits on its own and creates no files or kernel resources.
The printed instructions show only that compilation succeeded.
Whether the verifier accepts the program and whether it matches real packets are checked with the [automated checks](netns-capture.md) or the [privileged tests](../../privileged-tests.md).
