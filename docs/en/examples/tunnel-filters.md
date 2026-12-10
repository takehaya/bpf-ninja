# Check expressions for tunnel contents

This example checks expressions with several levels of headers before loading them.
After running `make build` on Linux, run these commands in the repository root.
It needs no root privileges, no traffic generator and no interface.

```sh
./bpf-ninja --dsl-help vxlan
./bpf-ninja --dsl-help gtp
./bpf-ninja --dsl-help srv6
./bpf-ninja --dump-asm filter \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
./bpf-ninja --dump-asm filter \
  'eth/ipv4@outer/udp/gtp[teid==4096]/ipv4@inner/tcp[dport==443]'
./bpf-ninja --dump-asm filter \
  'eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)'
```

Check the dispatches and fields in the protocol help. Also check that the three expressions print instructions and exit normally.

- Inside VXLAN there is an Ethernet header, while in the GTP example IPv4 follows directly. That is why the chains differ.
- When you refer to the same protocol more than once, give it a label such as `@outer`.
- `capture headers+64` sets the length to save. It does not widen what the parser can read.

## What to check with real traffic

The commands on this page tell you only that the expressions compile.
Whether the header order, ports, TEID and presence of an SRH in real frames match the expression has to be checked with packet fixtures.
Whether the packet starts at L2 or at L3 depends on the hook. Check this starting point and the kernel features you need, too.
At entry and exit, the filter can read only the first 512 bytes of the packet. With `--mode xdp`, a chain of fixed-length layers only can read past 512 bytes, while variable-length headers and the layers and fields read after them must still fit within this range. For details, see [Only the first 512 bytes of a packet can be read](../dsl-usage.md#only-the-first-512-bytes-of-a-packet-can-be-read).
The [DSL vectors](../../../pkg/kunai/dsltest/) and the [program tests](../../../internal/program/) check compilation, loading into the kernel and packet verdicts separately.

Each command exits by itself and creates no files or kernel resources.
For starting and stopping a capture and checking the pcap, see the [isolated recipe](capture-recipes.md). For entry and exit on an existing target, see the [manual tests](../handtest.md).
