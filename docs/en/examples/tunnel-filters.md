# Filters for tunnels and stacked headers

<a id="check-expressions-for-tunnel-contents"></a>Filter on TCP ports inside VXLAN and GTP-U and check expressions with multiple headers.
The second section shows live captures on XDP and tc.

## Check the expressions before loading them

After running `make build` on Linux, run these commands in the repository root.
These checks need no root privileges, traffic generator or interface.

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
./bpf-ninja --dump-asm filter \
  'eth/vlan[tci==100]/ipv4/tcp[dport==443]'
./bpf-ninja --dump-asm filter \
  'eth/qinq/vlan/ipv4/tcp'
./bpf-ninja --dump-asm filter \
  'eth/mpls+/ipv4/tcp[dport==443]'
```

Check the dispatches and fields in the protocol help. Also check that all the expressions print instructions and exit normally.

- Inside VXLAN there is an Ethernet header, while in the GTP example IPv4 follows directly. That is why the chains differ.
- When you refer to the same protocol more than once, give it a label such as `@outer`.
- `capture headers+64` sets the length to save. It does not widen what the parser can read.

## What to check with real traffic

To capture on a live interface or tc program, run commands like the following. In tc, the kernel moves the outer VLAN tag into skb metadata, so pass `--tc-vlan-reinsert` when filtering on the VLAN tag.

```sh
# Capture inside VXLAN or MPLS at the entry of an XDP program
sudo bpf-ninja -i eth0 -c 10 -w vxlan.pcapng \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
sudo bpf-ninja -i eth0 -c 10 -w mpls.pcapng \
  'eth/mpls+/ipv4/tcp[dport==443]'

# Reinsert the outer VLAN tag when capturing on a tc program
sudo bpf-ninja -p "$TC_PROG_ID" --tc-vlan-reinsert \
  'eth/vlan[tci==100]/ipv4/tcp[dport==443]' -w vlan100.pcapng
```

The `--dump-asm` commands above tell you only that the expressions compile.
Use packet fixtures to verify whether the header order, ports, TEID, and presence of an SRH in real frames match the expression.
The hook determines whether the packet starts at L2 or L3. Check this starting point and the kernel features you need as well.

At entry and exit, the filter can read only the first 512 bytes of the packet. With `--mode xdp`, a chain of fixed-length layers only can read past 512 bytes. Variable-length headers, along with any layers and fields read after them, must still fit within this range. For details, see [Only the first 512 bytes of a packet can be read](../dsl-usage.md#only-the-first-512-bytes-of-a-packet-can-be-read).
The [DSL vectors](../../../pkg/kunai/dsltest/) and the [program tests](../../../internal/program/) check compilation, loading into the kernel, and packet verdicts separately.

The `--dsl-help` and `--dump-asm` commands above exit on their own and create no files or kernel resources.
To start and stop a capture and check the pcap, see the [automated checks](netns-capture.md).
To observe entry and exit on a test program, [test XDP capture manually](../handtest.md).
