# Filters for tunnels and stacked headers

<a id="check-expressions-for-tunnel-contents"></a>Filter on TCP ports inside VXLAN and GTP-U and check expressions with multiple headers.
The last section shows live captures on XDP and tc.

<div class="tunnel-examples">

## Check the expressions before loading them

After running `make build` on Linux, run these commands in the repository root.
These checks need no root privileges, traffic generator or interface.

Each example shows the lines of `--dsl-help` output that tell you how to write the filter.
If `--dump-asm filter` prints instructions, the expression compiled.

### Follow VXLAN with Ethernet

<div class="dsl-help">

```sh
./bpf-ninja --dsl-help vxlan
```

```text
Dispatched from: udp
Dispatches to:
  via              -> eth
```

</div>

In the [VXLAN help](../cli/generated/protocols.md#vxlan), `Dispatched from` lists the preceding headers and `Dispatches to` lists the possible next headers.
The chain goes from `udp` through `vxlan` to `eth`, so include a second `eth` before the inner IPv4 header.

```sh
./bpf-ninja --dump-asm filter \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
```

`capture headers+64` saves the headers and up to 64 bytes after them.
It does not extend the range the parser can read.

### Match a GTP-U TEID

<div class="dsl-help">

```sh
./bpf-ninja --dsl-help gtp
```

```text
  msg_type             bit<8>    @1
    ECHO_REQUEST             = 1     (0x01)
    ECHO_RESPONSE            = 2     (0x02)
    ERROR_INDICATION         = 26    (0x1a)
    END_MARKER               = 254   (0xfe)
    G_PDU                    = 255   (0xff)
  length               bit<16>   @2
  teid                 bit<32>   @4
```

</div>

The [GTP field list](../cli/generated/protocols.md#gtp) shows that `teid` is 32 bits wide.
The `@4` means it starts four bytes from the start of the header.
Use `gtp[teid==4096]` to match the TEID without specifying a byte offset.

```sh
./bpf-ninja --dump-asm filter \
  'eth/ipv4@outer/udp/gtp[teid==4096]/ipv4@inner/tcp[dport==443]'
```

Here IPv4 follows GTP-U directly.
The labels `@outer` and `@inner` distinguish the two IPv4 headers.

### Find an address in the SRv6 segment list

<div class="dsl-help">

```sh
./bpf-ninja --dsl-help srv6
```

```text
Aux header stacks:
  segments[0..7] (srv6_seg_h × 16 bytes each)
    addr                 bit<128>  @0
```

</div>

The [SRv6 help](../cli/generated/protocols.md#srv6) goes on to show `where any(srv6.segments.<field> == X)`.
Replace `<field>` with `addr` and `X` with `fc00::1` to check whether any of the first eight segments matches that address.

```sh
./bpf-ninja --dump-asm filter \
  'eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)'
```

### Check VLAN, QinQ and MPLS expressions

```sh
./bpf-ninja --dump-asm filter \
  'eth/vlan[tci==100]/ipv4/tcp[dport==443]'
./bpf-ninja --dump-asm filter \
  'eth/qinq/vlan/ipv4/tcp'
./bpf-ninja --dump-asm filter \
  'eth/mpls+/ipv4/tcp[dport==443]'
```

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

</div>
