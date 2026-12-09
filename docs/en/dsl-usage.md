# bpf-ninja DSL usage guide

By default, filter expressions are compiled as the bpf-ninja DSL. Its goal is to let you write multi-level encapsulations that are hard to express in tcpdump/cbpfc (GTP-U over UDP, MPLS label stacks, VXLAN inner Ethernet and so on) in the shape of the protocol stack.

This document is for users. The formal EBNF and a table of examples are in [dsl-grammar.md](./dsl-grammar.md). To write a new protocol vocabulary, see the [vocabulary authoring guide](./dsl-vocab-authoring.md).

[Choosing what to capture](cli/capture.md), [output and completion](cli/output.md), [set operations](cli/sets.md) and the [capture recipes](examples/capture-recipes.md) are separate guides.
This page explains the syntax and meaning of filter expressions.
To narrow down problems, see [Troubleshooting](troubleshooting.md); to check tunnel expressions, see the [tunnel recipe](examples/tunnel-filters.md).

## Quick start

```bash
sudo bpf-ninja -i veth0 "eth/ipv4/tcp[dport==443]"
```

- The DSL is the default, and the default static build needs no libpcap.
- The tcpdump/cBPF syntax of `--cbpf` needs the `enable_libpcap` release binary, or a binary built with `CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja`.
  Building from source needs the libpcap development package, and running needs libpcap.
  It is treated as legacy and prints a deprecation notice.
  In the default build it is an error that tells you to use the DSL or rebuild.
- Pass the filter expression as the last positional argument.
- The existing flags, such as `-w pcap`, `-c count` and `--mode entry/exit/xdp`, all work with the DSL.

How to choose the capture point (`--mode`) and the target is explained in the [capture guide](cli/capture.md).
When you write a filter expression, the kind of target matters for where the chain starts.

- At XDP and tc targets, the packet starts at the Ethernet header. Start the chain with `eth/...`.
- At cgroup-skb and netfilter targets, the packet starts at the network header (L3) and has no Ethernet header. Start the chain with `ipv4/...` or `ipv6/...`. A chain that starts with `eth/...` prints a warning and reads the wrong offsets.

## Grammar

### Layer chain

Join layers with slashes.

```
eth/ipv4/tcp
eth/ipv6/icmp6
eth/ipv4/udp/vxlan/eth/ipv4/tcp     # 内側 Ethernet を再度展開
eth/ipv4/udp/gtp/ipv4/tcp           # GTP-U の内側 IP
```

The third line expands the inner Ethernet frame again; the fourth reaches the inner IP of GTP-U.

Each layer is a lowercase protocol name defined in the vocabulary. The bundled vocabulary has the following protocols. Their fields are listed in [All bundled protocols](cli/generated/protocols.md).

| Name | Use | Notes |
|---|---|---|
| `eth` | Ethernet II | DIX format, 14 bytes |
| `ipv4`, `ipv6` | L3 |
| `tcp`, `udp` | L4 |
| `icmp`, `icmp6` | Usable for type/code filters |
| `vlan`, `qinq` | 802.1Q / 802.1ad |
| `cw` | EoMPLS control word |
| `mpls` | Label stack (details below) |
| `gre`, `vxlan`, `geneve` | Encapsulation |
| `esp` | IPsec ESP (protocol 50 of IPv4 / IPv6) | Reads only the fixed 8 cleartext bytes (`spi`, `seq`). What follows is encrypted, so end the chain at `esp` |
| `gtp` | GTP-U (fixed 8 B, plus an optional 4 B selected by the E/S/PN flags, plus a list of extension headers) |
| `srv6` | SRH (fixed 8 B plus the segment list). The segment list is accessible as an aux header stack, `srv6.segments[N]` |
| `pfcp` | PFCP (UDP 8805). After the fixed 4 B, the S flag selects an aux header in node form (`pfcp.node`, 4 B) or session form (`pfcp.sess`, 12 B with the SEID). IEs are not parsed |
| `sctp` | SCTP. The 12 B common header and the header of the first chunk (`sctp.chunk`, 4 B). Later chunks are not read |
| `arp` | ARP for IPv4 (28 B, ethertype 0x0806 after eth / vlan / qinq). Rejected unless hlen = 6 and plen = 4. htype and ptype are not checked |
| `nsh` | NSH (8 B of base and service path header). For MD type 1, the 16 B context can be read as `nsh.md1`. For MD type 2, the TLVs are skipped by length. next_proto leads to ipv4 / ipv6 / eth / mpls |
| `erspan` | ERSPAN type II (protocol type 0x88BE) and type III (0x22EB) over GRE. Type I is not covered, because the GRE sequence-number bit is required. After the common 4 B, the version selects `erspan.v2` (4 B) or `erspan.v3` (8 B; the O bit skips the 8 B platform subheader). Type III handles only Ethernet payloads with FT = 0 |
| `igmp` | The common 8 B of IGMP v2 / v3 (`type`, `max_resp_code`, `checksum`, `group`). In a v3 report, `max_resp_code` is read as the Flags. The group records of a v3 report and the extension of a v3 query are not read |

### Quantifier

A quantifier follows a layer and expresses consecutive occurrences.

| Syntax | Meaning |
|---|---|
| (none) | Exactly once |
| `?` | 0 or 1 times (optional) |
| `+` | 1 or more times. A fixed-length layer is expanded with bpf_loop; a parser-machine layer with a self edge (ipv4, ipv6) expands its parser once per instance, up to `<PROTO>_MAX_DEPTH` instances (8 for ipv4, 4 for ipv6) |
| `*` | 0 or more times (skipped by a peek at the start). The bound is the same as for `+` |
| `{n}` | Exactly n times (static unroll, equivalent to `{n,n}`. `{1,1}` ≡ `1` is proved in Lean for protocols without a chain-end signal: `spec/lean/Kunai/Laws.lean: one_eq_range_layer`. For mpls, `{1,1}` also requires the end of the stack) |
| `{n,m}` | n to m times. A fixed-length layer is statically unrolled for m≤4 and uses bpf_loop above that. A parser-machine layer with a self edge (ipv4, ipv6) accepts m≤8, and the parser runs once per instance. To refer to that layer in `where`, give it an `@label`, which points to the last header that matched |
| `{n,}` | n or more times. The bound is the same as for `+`, and an expression whose n exceeds `<PROTO>_MAX_DEPTH` is a type error |

Some examples:

```
eth/vlan?/ipv4/tcp                  # 任意 VLAN 1 段
eth/vlan{1,3}/ipv4/tcp              # VLAN 1〜3 段
eth/mpls+/ipv4/tcp                  # MPLS label stack (s-bit で終端)
eth/mpls{2,8}/ipv4/tcp              # MPLS 2〜8 段 (9 段以上のスタックには match しない)
eth/vlan*/ipv4/tcp                  # VLAN 0〜N 段
```

In order: one optional VLAN tag; 1 to 3 VLAN tags; an MPLS label stack ended by the s-bit; 2 to 8 MPLS labels (a stack of 9 or more does not match); 0 to N VLAN tags.

For a protocol with a mark for the end of the stack, such as the MPLS s-bit, if the header at the upper bound of the quantifier lacks that mark, the stack is taken to be deeper than the bound and the packet is rejected. This rule is decided in D-024 of [`spec/lean/DECISIONS.md`](../../spec/lean/DECISIONS.md). `eth/mpls{1,2}/ipv4/tcp` does not match a stack of 3 or more, and `mpls?` matches only packets without MPLS and stacks that end after one label. The bound of `mpls+` and `mpls*` is `MPLS_MAX_DEPTH`, 8 labels. For protocols without an end mark, such as `vlan`, the chain moves on to the next layer when the bound is reached. Quantifiers are greedy and do not backtrack, so for a protocol with an end mark, writing the same protocol right after the quantifier, as in `mpls?/mpls` or `mpls{1,4}/mpls`, means the trailing `mpls` never matches. The same protocol after an unbounded quantifier, as in `vlan+/vlan`, matches only stacks deeper than the bound. The resolver prints a warning for these forms and suggests a single quantifier such as `mpls{1,2}` or `mpls{2,5}`.

#### VLAN tags in tc

In tc, the kernel usually moves one outer VLAN tag into skb metadata before the program runs, so that tag is not in the bytes the filter sees. By default the filter runs on these bytes: `eth/ipv4/tcp` also matches tagged frames, and forms that require the outer tag (`eth/vlan/…`, `eth/vlan[tci==100]/…`) can never match a tagged frame, so they are a type error at compile time. The optional form `eth/vlan?/ipv4/tcp` is accepted. You can also read the fields of an optional outer tag in a bracket or in `where`, but only a tag that remains in the bytes can be read. In a frame with a single tag, `vlan?` is absent, `vlan[tci==100]?` is not evaluated, and `where vlan.tci == 100` is false. With `--tc-vlan-reinsert`, bpf-ninja puts the tag from the metadata back right after the MAC addresses in the bytes passed to the filter, and you can write the filter for the frame as it is on the wire: `eth/vlan[tci==100]/ipv4/tcp` matches an 802.1Q frame, `eth/qinq/vlan/ipv4/tcp` matches a QinQ frame, and `eth/ipv4/tcp` no longer matches tagged frames. Either way, the captured bytes are the ones the kernel holds, without the tag in the metadata. With the option, a capture whose length is set by a layer, such as `capture vlan`, takes 4 bytes more. A pcap-syntax filter given with `--cbpf` runs on the bytes the kernel holds, whatever the option. On the path where a static `--func` reads the context with `bpf_probe_read_kernel`, a filter with the option is rejected. cgroup-skb and netfilter start at L3, so VLAN tags do not concern them.

On ingress the tag is always moved into the metadata. On egress, frames sent from a VLAN device with the default `reorder_hdr on` have the tag in the metadata, but frames written with a tag to a packet socket keep the tag in the bytes. With `--tc-vlan-reinsert`, the latter use the bytes as they are, so the filter sees both as the same frame. Only one outer tag moves into the metadata. The restriction applies only to a `vlan` / `qinq` right after the root `eth`; tags inside a tunnel can be read from the bytes even by default. For example, `eth/ipv4/udp/vxlan/eth/vlan[tci==100]/ipv4/tcp` works as written. In a QinQ frame only the outer S-tag moves into the metadata, and the inner C-tag stays in the bytes. So by default the `vlan` of `eth/vlan?/ipv4/tcp` matches the C-tag, and `eth/ipv4/tcp` does not match QinQ frames. `eth/vlan[tci==100]?/ipv4/tcp` and `where vlan.tci == 100` also read this C-tag. To decide on the frame as it is on the wire, including the S-tag, add `--tc-vlan-reinsert`. To match regardless of whether a tag is present and of its kind, note that in default tc a required `(vlan|qinq)` is a compile-time error and an alternation cannot take `?`, so write `eth/qinq?/vlan?/ipv4/tcp`.

### Predicate

`[field==value]` puts a condition on a header field of the same layer. Several comma-separated conditions are combined with AND.

```
eth/ipv4/tcp[dport==443]
eth/ipv4[src==10.0.0.1, dst==192.168.1.0/24]/tcp   # 複数フィールド (AND)
eth/ipv4/tcp[sport==12345, dport==443]              # port の両端を指定
eth/ipv4[ttl==64]/icmp[type==8]                     # 異なるレイヤに別々の predicate
eth/ipv6/tcp[sport==80]
eth/ipv6[src==2001:db8::/32]/tcp                   # IPv6 CIDR
eth/ipv6[dst==fe80::1]/udp                         # IPv6 アドレス
eth[dst==de:ad:be:ef:00:01]/ipv4/tcp               # MAC アドレス
```

The examples show several fields (AND), both ports, separate predicates on different layers, an IPv6 CIDR, an IPv6 address and a MAC address.

The supported operators are `==`, `!=`, `<`, `<=`, `>` and `>=`.

Values are integer literals (decimal / hexadecimal with `0x`), IPv4 (`10.0.0.1`), IPv4 CIDR (`10.0.0.0/8`), IPv6 (`fe80::1`), IPv6 CIDR (`2001:db8::/32`) and MAC (`de:ad:be:ef:00:01`).

Every literal supports `==` / `!=`. Ordered comparisons (`<`, `<=`, `>`, `>=`) work with integer literals and with IPv4 / IPv6 / MAC address literals. An address is compared as the unsigned integer read from its bytes on the wire, so `ipv4[src >= 128.0.0.0]` matches addresses with the top bit set. CIDRs support only `==` / `!=`. Address literals in a `where` clause still support only `==` / `!=`; write ordered comparisons there with an integer literal such as `int<128>(n)`.

`field in [...]` is an OR that is true if the field matches any of the candidates. Candidates can be integers, ranges `lo..hi`, addresses and CIDRs. Addresses and CIDRs are compared as with `==`, and a CIDR matches by prefix.

```
eth/ipv4/tcp[dport in [80, 443, 8000..8080]]       # 整数と範囲
eth/ipv4[dst in [10.0.0.1, 10.0.0.2]]/tcp           # IPv4 アドレスの列
eth/ipv4[src in [10.0.0.0/8, 192.168.1.1]]/tcp      # CIDR とアドレスの混在
eth/ipv6[src in [fc00::1, fc00::/16]]/tcp           # IPv6
eth[src in [aa:bb:cc:dd:ee:01, 11:22:33:44:55:66]]/ipv4/tcp
eth/ipv6/srv6[segments[1].addr in [fc00::1, fc00::2]]/tcp
```

The examples show integers and ranges, a list of IPv4 addresses, CIDRs mixed with addresses, IPv6, MAC addresses and SRv6 segments.

It also works on bit-sliced fields. `ipv6[dst[96:128] in [10.0.0.1, 10.0.0.2]]` compares the lower 32 bits with a list of IPv4 addresses. An integer for a 128-bit or 48-bit field is compared as the address whose value is that integer: the `5` in `eth[src in [11:22:33:44:55:66, 5]]` or `eth[src == 5]` is the same as 00:00:00:00:00:05. Range candidates likewise compare the bytes of the field as a big-endian number: `eth[src in [0x667788990000..0x66778899ffff]]` matches 66:77:88:99:00:00 through 66:77:88:99:ff:ff. The ends of a range are integers up to 2^64-1, so for a 128-bit field only addresses whose upper 64 bits are 0 fall in a range. A slice that does not start or end on a byte boundary is read as a number and compared with the value of the address: `ipv6[dst[92:124] == 10.0.0.1]` compares the 32 bits from bit 92 of dst with 10.0.0.1. A slice of 64 bits or less can be read even when it spans 9 bytes, as in `ipv6[dst[60:124] == 0xa00000]`. A field that does not start on a byte boundary can also be sliced, so the IPv6 DSCP can be written as `ipv6[traffic_class[0:6] == 46]` or `ipv6[traffic_class[0:6] in [40..47]]`. Option fields work the same way: the 15-bit `ingress_port` of the Geneve OVN option can be written as `geneve[ovn.ingress_port == 7]` or `geneve[ovn.ingress_port in [1, 7]]`.

Aux header fields can also be accessed inside a bracket. Here is the GTP-U opt block as an example.

```
eth/ipv4/udp/gtp[opt.next_ext == 0]/ipv4/tcp     # GTP の auxiliary header opt の next_ext field
```

This reads the `next_ext` field of the GTP auxiliary header `opt`.

Aux header stacks such as `gtp.exts` and `srv6.segments` need an index or `where any/all(...)`, though. See [Where clause](#where-clause) for details.

TCP / IPv4 / Geneve options (`tcp[mss.value == 1460]`, `ipv4[rr.pointer == 4]` and so on) can also be referred to in a bracket. The parser walks the option area to find their position, so these bracket conditions are evaluated after the walk. In a packet without the option the condition is false, and `!=` does not hold either. A filter that refers to two or more kinds of TCP option is accepted only when every option condition is written with `==`. The conditions can be in a bracket or in the `where` clause. The exact conditions are explained in the TCP option part below. IPv4 and Geneve options have no such restriction. Inside a bracket you can also write `tcp[options.MSS.value == 1460]`, as in a `where` clause, and it is the same condition as `tcp[mss.value == 1460]`. A stack inside an option, such as the SACK blocks, is written through the option, as in `tcp[options.SACK.blocks[0].left == 5]`; `tcp[blocks[0].left == 5]` is a type error. An entry whose index does not fit in the option length is treated as absent.

### Where clause

Add `where <expr>` after the layer chain to write broader conditions.

```
eth/ipv4/tcp where tcp.dport == 443 or tcp.dport == 80
eth/ipv4/tcp where ipv4.total_length > 100 and tcp.dport == 443
eth/ipv4/tcp where action == XDP_DROP            # exit mode 限定
```

The last line works only in exit mode.

#### Operators

| Kind | Operators |
|---|---|
| Comparison | `==`, `!=`, `<`, `<=`, `>`, `>=` |
| Arithmetic | `+`, `-`, `*`, `/`, `%` |
| Bitwise | `&`, `\|`, `^`, `<<`, `>>` |
| Logical | `or`, `and`, `not` (`&&`/`\|\|` also work) |
| Parentheses | `(`, `)` |

Arithmetic on IPv6 addresses (`Int<128>`) is limited to `+` and `-`. Write a constant of 2⁶⁴ or more as `int<128>(decimal value)` (a plain integer literal is at most 64 bits):

```
eth/ipv6/tcp where ipv6.src + int<128>(18446744073709551616) == ipv6.dst
eth/ipv6/srv6/tcp where srv6.segments[0].addr + 1 == srv6.segments[1].addr
eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == 2
```

A 16-byte aux field such as a segment can be read as a 64-bit value with a `[0:64]` or `[64:128]` slice, like the primary `ipv6.dst[64:128]`. This works with static and dynamic indexes alike, and also inside a bracket predicate. You can compare it with a value of up to 64 bits, as in `srv6[segments[1].addr[0:64] == 0xfc00000000000000]`.

IPv4 / IPv6 / MAC address literals and CIDRs are compared with the width after slicing. You can compare the lower 32 bits of an IPv6 address with an IPv4 literal, as in `ipv6.dst[96:128] == 10.0.0.1` or `ipv6.dst[96:128] == 10.0.0.0/8`. Conversely, `ipv6.dst[64:128] == fc00::2` compares a 64-bit slice with a 128-bit literal and is a type error. A slice compared with an address literal must start and end on byte boundaries.

Arithmetic nesting is limited to 16 levels in the MVP. Beyond that, it is `ErrNotImplemented`. The limit is the constant `maxArithDepth`. When both sides of a comparison are 16 levels deep, it is also `ErrNotImplemented`, because there is no room to save one of the values. Inside `Bool == Bool`, saving the outer truth value takes one level each time, so the limit is lower by that much. `Bool == Bool` itself nests up to 11 levels.

#### Only the first 512 bytes of a packet can be read

A filter can read only the first 512 bytes of the packet (`codegen.ScratchBufSize`). fentry / fexit / tc copy only this much into scratch and read it there, so layers and fields beyond it do not match. `--mode xdp` reads the packet directly, but the positions of variable-length walks (the IPv4 / TCP option areas, IPv6 extension headers, the SRv6 segment list, GTP-U extension headers) are cut off at 512 bytes on every host. A packet whose walk goes past 512 bytes, or whose layers or fields after the walk lie past 512 bytes, is therefore rejected. A chain of fixed-length layers only can read past 512 bytes in XDP. The Lean specification has no such limit, and this is the only known case where the two give different results (vector `srv6-past-scratch-window`, DECISIONS D-029 addendum 2).

#### Field references

| Form | Example | Use |
|---|---|---|
| `proto.field` | `tcp.dport` | A field of the primary header (when the chain has one instance) |
| `@label.field` | `outer.src` | Tells instances apart by label when the same protocol appears more than once |
| `proto.aux.field` | `gtp.opt.next_ext` | A field of a single auxiliary header |
| `proto.stack[N].field` | `srv6.segments[0].addr` | Entry N of an aux header stack (static index) |
| `proto.stack[expr].field` | `srv6.segments[srv6.last_entry].addr` | Dynamic index (from a field of the parent header) |
| `proto.options.NAME.field` | `tcp.options.MSS.value` | TCP/IPv4 option lookup |

Whether the index of a stack is static or dynamic, if it points at or past the number of extracted entries, that entry is treated as absent, and an atom that contains it is false, even with `!=`. The number of entries is the count field the protocol declares (`last_entry + 1` for srv6); for an array inside an option (such as `tcp.options.SACK.blocks[i]`), it comes from the length byte of that option; otherwise it is the number of entries the parser pushed. Static indexes in a bracket predicate follow the same rule.

You can also refer to the fields of quantified layers.

- A layer with `?` / `{0,1}` (`eth/vlan?/ipv4/tcp where vlan.tci == 100`): in a packet without the layer, an atom that contains its field is false (with both `==` and `!=`). Write "absent, or not 100" as `not (vlan.tci == 100)`.
- A layer with `{n,m>1}` / `+` / `*` can match several headers, so the bare protocol name is an ambiguity error. With an `@label`, it points to the last header that matched (`eth/mpls@m{1,8}/ipv4/tcp where m.label == 7`).
- A layer with `{0,0}` takes no header. Its bracket predicate is not evaluated and its label is not bound, so an atom that reads that `@label` is false. Reading it by the bare protocol name, without an `@label`, is an error. The next layer dispatches with the layer before the `{0,0}` as its parent (`eth/mpls{0,0}/mpls/ipv4/tcp` is the same as `eth/mpls/ipv4/tcp`). As the target of `capture`, it captures up to the layer before it.
- Layers after a quantified layer (`eth/vlan?/ipv4/tcp where ipv4.ttl == 64`) can be referred to normally. Their offsets are resolved at run time. There is no fixed limit on the number of layers with run-time offsets. However, the stack area that holds run-time offsets, aux positions, alternation member numbers and `options.valid` results is 36 slots for the whole filter, and a filter that does not fit is `ErrNotImplemented`.
- A member of an alternation (`eth/(ipv4|ipv6)/tcp where ipv4.ttl == 64`, or with a label, `(ipv4@a|ipv6) where a.ttl == 64`): in a packet where another member matched, an atom that contains its field is false (the same as when a `?` layer is absent). List per-member conditions with `or` (`where ipv4.ttl == 64 or ipv6.hop_limit == 64`).
- When the layer that holds the stack of an `any` / `all` is absent, both are false (unlike an empty stack).

To see which aux headers, stacks and options a protocol exposes, print its full reference with `bpf-ninja --dsl-help <proto>`. For example, `--dsl-help srv6` lists the fields and access patterns of the `segments[0..7]` stack, `--dsl-help gtp` lists the `opt` aux header and the `exts[0..8]` stack, and `--dsl-help tcp` lists the named entries of the options walk.

#### Examples of aux header, stack and option access

```
# GTP-U の opt block の next_ext (gating 自動)
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0

# SRv6 segment list の特定位置
eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1            # 最終 dest (wire 先頭)
eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr == X    # 最後の hop
eth/ipv6/srv6/tcp where srv6.segments[srv6.segments_left].addr == X # 現 active hop

# IPv6 / GTP-U extension headers
eth/ipv6/tcp where ipv6.exts[0].next_header == 44                    # exts[1] の type
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0x85           # gtp.exts[0] の type
eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].next_ext == 0x85        # gtp.exts[1] の type (gtp.exts[0] が 4 byte のとき)
eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].ext_type[0:4] == 1      # gtp.exts[0] の中身の先頭 4 bit

# TCP option lookup (走査して match)
eth/ipv4/tcp where tcp.options.MSS.value == 1460
eth/ipv4/tcp where tcp.options.WS.shift > 5
eth/ipv4/tcp where tcp.options.TS.tsval > 0
```

The block shows:

- the `next_ext` of the GTP-U opt block, which is gated automatically;
- specific positions in the SRv6 segment list: the final destination (first on the wire), the last hop, and the currently active hop;
- IPv6 and GTP-U extension headers: the type of `exts[1]`, the type of `gtp.exts[0]`, the type of `gtp.exts[1]` (when `gtp.exts[0]` is 4 bytes), and the first 4 bits of the content of `gtp.exts[0]`;
- TCP option lookups, which walk the options and match.

The type of a GTP-U extension header is not in the extension itself but in the Next Extension Header Type of the one before it (TS 29.281 §5.2.1). The type of `gtp.exts[0]` is in `gtp.opt.next_ext`. When `gtp.exts[0]` through `gtp.exts[i]` are all 4 bytes (`ext_length == 1`), the type of `gtp.exts[i+1]` is in `gtp.exts[i].next_ext`. Despite its name, `gtp.exts[i].ext_type` is the first 2 bytes of the content of `gtp.exts[i]`; in a PDU Session Container it holds the PDU type and the QFI. To check a type together with its content, list the indexes one by one, because `any(...)` cannot refer to the previous entry. For example, a packet whose PDU Session Container has PDU type 1 and QFI 9, with the container as the first or the second extension, is written like this.

```
eth/ipv4/udp/gtp/ipv4/udp where
  (gtp.opt.next_ext == 0x85 and gtp.exts[0].ext_type[0:4] == 1 and gtp.exts[0].ext_type[10:16] == 9) or
  (gtp.exts[0].next_ext == 0x85 and gtp.exts[1].ext_type[0:4] == 1 and gtp.exts[1].ext_type[10:16] == 9)
```

The second term holds only when `gtp.exts[0]` is 4 bytes.

The `gtp` parser (`pkg/kunai/protocols/gtp.p4`) reads the fourth byte of each extension as `next_ext`, whatever its length, and that value also decides whether it moves on to the next extension. In TS 29.281 the Next Extension Header Type is the last byte of the extension, so after an extension longer than 4 bytes the correspondence above no longer holds. The walk either stops before the real chain ends or reads into the inner packet as if it were an extension, so the layers after `gtp` are not read from the right position, and a filter with layers after `gtp` may not match that packet whatever its conditions. `gtp.exts` holds at most 9 extensions. A filter with layers after `gtp` never matches, whatever its conditions, a packet with 10 or more extensions or a packet whose extension list goes past the first 512 bytes. In a filter that ends at `gtp`, the tenth and later extensions are simply not in `gtp.exts`.

When one filter looks at two or more kinds of TCP option, write every condition that reads an option field in the form `<option>.<field> == <constant>`. Put these conditions in a bracket, or as terms of the outermost `and` of the `where` clause. Other terms of the `where` clause, such as `tcp.dport == 80`, `ipv4.ttl == 64` and `options.valid`, can be mixed in freely as long as they do not read options. If you write a constant that does not fit the field with `int<128>(n)`, the filter matches no packet. Mixing in a condition that reads an option with `!=`, an ordered comparison, `in` or `.exists`, or inside `or` or `not`, is `ErrNotImplemented`. An option `==` in the bracket of a layer that may be absent, such as `tcp?` or an alternation member, also compiles. In a packet where the layer is absent, the condition is not evaluated, as with any other bracket.

```
eth/ipv4/tcp where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7                     # compile できる
eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]                                                     # compile できる
eth/ipv4/tcp[mss.value == 1460] where tcp.options.WS.shift == 7 and tcp.dport == 80                 # compile できる
eth/ipv4/tcp[mss.value == 1460, ts.tsval > 5]                                                      # ErrNotImplemented
eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]?                                                    # compile できる
eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp)                                               # compile できる
```

The lines marked `# compile できる` compile; the line marked `# ErrNotImplemented` does not.

When the filter looks at only one kind of TCP option, and for IPv4 and Geneve options, this restriction does not apply. For how it works, see [`dsl-multi-option-accumulator.md`](./dsl-multi-option-accumulator.md).

#### Quantifiers (`any` / `all`)

You can quantify over all entries of an aux header stack.

```
# どれかの segment が一致 (∃)
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)

# 全 segment が一致 (∀)
eth/ipv6/srv6/tcp where all(srv6.segments.addr == fc00::1)
```

The first matches if any segment matches (∃); the second if every segment matches (∀).

Inside `any/all`, write the aux header stack name without an index. It becomes the iteration variable. EXPR can contain at most one stack reference; more than one is a parse error.

Stacks counted by a parent field, such as the SRv6 segments, get an automatic count guard, and the walk ignores entries past `srv6.last_entry+1`.

Entries beyond the capacity of the stack are not kept (8 for srv6.segments). An SRH with 9 or more segments is valid, so it is not rejected: the first 8 are kept, and the next header is read from `(last_entry+1) × 16` onward. In this case `any` and `srv6.segments[i]` see only the 8 kept entries, and `all` is false (because not every entry can be checked).

#### SRv6 without an SRH

The `srv6` layer represents the SRH (Segment Routing Header, a Routing Header of routing type 4). Some SRv6 packets carry no SRH:
- With H.Encaps.Red (reduced encapsulation) of RFC 8986, when there is only one segment and no flags, tags or TLVs are needed. The SRH is omitted, and the SID is only in the destination address of the outer IPv6 header.
- With the compressed SIDs (uSID / CSID) of RFC 9800. Several SIDs are packed into one IPv6 address (a CSID container), and the packet can traverse several hops without an SRH.

Such a packet is an ordinary IPv6 packet as a sequence of headers, so it does not match `eth/ipv6/srv6/...` (there is no `srv6`). Tell them apart by the destination address being a SID (a locator prefix).

```
# SRH があってもなくても、SRv6 locator 宛て
eth/ipv6/srv6?/tcp where ipv6.dst == fc00:0:1::/48

# SRH の無い SRv6 だけ (SRH があるものは除く)
eth/ipv6/tcp where ipv6.dst == fc00:0:1::/48

# uSID: 宛先アドレスの中の個々の CSID を bit slice で読む (locator block 32 bit、uSID 16 bit の例)
eth/ipv6/tcp where ipv6.dst[0:32] == 0xfc000000 and ipv6.dst[32:48] == 0x0100
```

The first expression matches packets to the SRv6 locator with or without an SRH; the second matches only SRv6 without an SRH; the third reads individual CSIDs in the destination address with bit slices (with a 32-bit locator block and 16-bit uSIDs).

When the `srv6` layer is present, the SRH exists, and by RFC 8754 the segment list has at least one entry. An SRH with a broken segment list rejects the whole packet (srv6.p4 has `@kunai_option_region[on_fault=fail]`, D-029).

#### The action atom

`action == <NAME>` works only with `--mode exit` (fexit). At `entry` (fentry) the return value of the downstream program does not exist yet, and with `--mode xdp` bpf-ninja itself always returns `XDP_PASS`, so there is nothing to observe; the resolver rejects both.

| Target (detected automatically) | Supported constants |
|---|---|
| XDP program (fexit) | `XDP_ABORTED`, `XDP_DROP`, `XDP_PASS`, `XDP_TX`, `XDP_REDIRECT` |
| TC clsact program (fexit) | `TC_ACT_UNSPEC` (-1), `TC_ACT_OK`, `TC_ACT_RECLASSIFY`, `TC_ACT_SHOT`, `TC_ACT_PIPE`, `TC_ACT_STOLEN`, `TC_ACT_QUEUED`, `TC_ACT_REPEAT`, `TC_ACT_REDIRECT`, `TC_ACT_TRAP` |
| cgroup-skb program (fexit) | `SK_DROP` (0), `SK_PASS` (1). The egress-only values 2/3 (drop with congestion notification) have no uapi name, so there is no atom for them; in the pcap they go to the `cgroup-skb:UNKNOWN(n)` interface |
| netfilter program (fexit) | `NF_DROP` (0), `NF_ACCEPT` (1) |

For the constant table of each host adapter, see `FexitCapabilities()` in `pkg/kunai/host/xdp/xdp.go` / `pkg/kunai/host/tc/tc.go` / `pkg/kunai/host/cgroupskb/cgroupskb.go` / `pkg/kunai/host/netfilter/netfilter.go`. A new host provides an `Action map[string]int32` of the same shape and an `ActionFetcher` in `Capabilities.Lang`.

### Capture clause

`capture` controls in detail how much of the packet is sent to the ringbuf, and under what conditions.

```
eth/ipv4/tcp                                # 既定 (snaplen 1500)
eth/ipv4/tcp capture all                    # 既定と同じ
eth/ipv4/tcp capture headers                # chain 全レイヤのヘッダ合計バイトのみ
eth/ipv4/tcp capture headers+64             # ヘッダ + 64 byte ペイロード
eth/ipv4/tcp capture headers+128 where tcp.dport > 1024

# 特定 layer まで (label / proto 名で指定)
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner       # @inner の末尾まで
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner+64    # +64 byte
eth/ipv4/tcp capture ipv4                                  # chain に 1 つだけなら proto 名でも可

# 先頭からの絶対バイト数
eth/ipv4/tcp capture absolute 96
```

The block shows:

- the default (snaplen 1500), `capture all` (the same as the default), only the total header bytes of all layers in the chain, and the headers plus 64 bytes of payload;
- capture up to a specific layer, named by label or protocol: to the end of `@inner`, 64 bytes more, or by protocol name when the chain has only one instance;
- an absolute number of bytes from the start.

A per-capture `where` is combined with the top-level `where` by AND.

The MVP has these limits:

- A list of fields (`capture tcp.flags, ipv4.dst`) is not supported.
- The length of `capture headers` is the sum of the fixed header lengths of the layers. It does not include variable parts the parser walked, such as IPv4 options, TCP options or IPv6 extension headers. For a frame with an 8-byte Hop-by-Hop extension header, `eth/ipv6/tcp capture headers` cuts at 74 bytes, so use `headers+N` or `capture all` when you want the extension headers too.
- The capture length is a bound fixed at compile time. In a filter with quantified layers (`?`/`+`/`*`/`{n,m}`), it takes the length for the maximum number of matches of those layers (`eth/vlan?/ipv4/tcp capture headers` is 58 bytes, `eth/mpls+/ipv4/tcp capture headers` includes 32 bytes for MPLS_MAX_DEPTH, and `eth/ipv4+/tcp capture headers` is 194 bytes for 8 IPv4 headers). In packets where a layer is absent or shorter, that much extra is captured (it is cut at `min(pkt_len, bound)`). When the target is a layer that may be absent, such as `capture vlan`, the same bound is used when it is absent. With several capture clauses, the implementation also uses a single value, the largest bound among the clauses, so run-time choices such as "vlan+8 if there is a vlan, otherwise ipv4+8" are not possible in the implementation (although the specification can express them by dropping clauses).
- When you name a layer by protocol and the chain has several instances, it is an ambiguity error. Make it unique with an `@label`.
- `absolute` is a contextual keyword inside capture. In the rare case where a label is named `absolute`, `absolute+0` forces the label reading.

#### The snaplen trade-off

Without a `capture` clause, the filter is treated as sugar for `capture all` and captures the full packet by default. It falls back to the host's `DefaultCapLen=1500`, the equivalent of `-s 0` in libpcap / tcpdump. This design favors tcpdump-compatible behavior: writing `tcp where dport==443` captures the payload too.

For high-rate captures (around 1 Mpps and above), where you want to shrink the ringbuf reservation to raise throughput, write `capture headers` or `headers+N` explicitly.

| Expression | ringbuf reservation | Use |
|---|---|---|
| `tcp where dport==443` (implicit `capture all`) | 1500 B | Like tcpdump; keeps the full payload |
| `tcp where dport==443 capture headers` | 54 B | High rate; header analysis only |
| `tcp where dport==443 capture headers+64` | 118 B | Headers plus the first 64 B of L7 |
| `--snaplen N` (CLI override) | N B | Clamps all of the above to N |

Reading into scratch for filter evaluation is always shrunk to the range the filter reads (`inferFilterMinPrefix`), whatever the `capture` clause. The `capture` clause changes only the ringbuf reservation and the size of the pcap output.

### Alternation

`(a|b|c)` writes alternatives in parentheses.

```
eth/(vlan|qinq)
eth/(vlan|qinq)/ipv4/tcp
```

The codegen enforces these MVP restrictions:

- 2 to 4 alternatives
- Quantifiers such as `?`/`+`/`*` cannot be put on the whole alternation; only QuantOne is allowed
- It cannot be the first layer
- Each alternative needs a Field dispatch const from the parent (an alternative with a NoCheck dispatch is not allowed)
- Nested alternation groups are flattened and treated as equivalent to `(a|b|c|d)`
- Header sizes may differ between alternatives. When they differ, field references in later layers go through run-time offsets
- The layer after the alternation must have a dispatch const for each alternative. If all alternatives share it, as with VLAN/QinQ → IPv4, it is a single check; if the field differs, as with IPv4/IPv6 → TCP, it works as a per-alternative dispatch (diverged dispatch).

An alternation takes the first alternative whose parent dispatch matches, and does not try the next one even if that alternative's predicate or bounds check fails. This rule is decided in D-004 of [`spec/lean/DECISIONS.md`](../../spec/lean/DECISIONS.md) and corresponds to [E-Layer-Alt-First] in `dsl-types.md`. Alternatives of the same protocol use the same dispatch under any parent, so if you write the same protocol in two alternatives, as in `eth/ipv4/(tcp[dport == 80]|tcp[sport == 22])`, the later alternative never matches any packet. A comparison that reads the label of a later alternative, as in `eth/(ipv4@a|ipv4@b)/tcp where b.ttl == 64`, is also always false. The resolver prints a warning for these forms. Merge the alternatives into one and join the conditions with `or` in `where`, as in `eth/ipv4/tcp where tcp.dport == 80 or tcp.sport == 22`. If you only list values of the same field, you can also write `tcp[dport in [80, 443]]`.

### Label

When the same protocol appears two or more times, `proto.field` is ambiguous. You can name instances with `@name`.

```
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.dst == 0xc0a80101 and inner.ttl == 64
```

Label names consist of letters, digits and `_`. Reserved words such as `XDP_*` cannot be used. In the MVP, each protocol can have at most 2 labels.

## Examples

### Basics

```bash
# ICMP echo request だけ
sudo bpf-ninja -i veth0 "eth/ipv4/icmp[type==8]"

# IPv6 TCP に絞って snaplen 256
sudo bpf-ninja -i veth0 "eth/ipv6/tcp capture headers+128"

# fexit 観測で XDP が DROP したものだけ
sudo bpf-ninja -i veth0 --mode exit "eth/ipv4/tcp where action == XDP_DROP"
```

The commands capture only ICMP echo requests, IPv6 TCP with a snaplen of 256, and, observing with fexit, only what XDP dropped.

### Encapsulation

```bash
# VLAN 任意 1 段の TCP/443
sudo bpf-ninja -i veth0 "eth/vlan?/ipv4/tcp[dport==443]"

# QinQ + VLAN いずれか
sudo bpf-ninja -i veth0 "eth/(vlan|qinq)/ipv4/tcp"

# MPLS スタック (s-bit で終端、IPv4 ペイロード)
sudo bpf-ninja -i veth0 "eth/mpls+/ipv4/tcp"

# VXLAN inner Ethernet/IP/TCP
sudo bpf-ninja -i veth0 "eth/ipv4/udp/vxlan/eth/ipv4/tcp"

# GTP-U inner IP, ラベル付き outer/inner
sudo bpf-ninja -i veth0 \
  "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.src == 0xc0a80001"
```

The commands capture TCP/443 with one optional VLAN tag, either QinQ or VLAN, an MPLS stack ended by the s-bit with an IPv4 payload, VXLAN with inner Ethernet/IP/TCP, and the inner IP of GTP-U with labelled outer and inner headers.

### Combining where and capture

```bash
# total_length 100 byte 超の TCP のみ、ヘッダ + 64 byte 取得
sudo bpf-ninja -i veth0 \
  "eth/ipv4/tcp where ipv4.total_length > 100 capture headers+64"

# TCP/443 か TCP/80
sudo bpf-ninja -i veth0 \
  "eth/ipv4/tcp where tcp.dport == 443 or tcp.dport == 80"
```

The first command captures only TCP with a total_length over 100 bytes, taking the headers plus 64 bytes; the second captures TCP/443 or TCP/80.

## Examples of type errors

These are the main error patterns of the resolver and parser. For details, see [`dsl-types.md`](./dsl-types.md).

### A value does not fit the field width

```
$ bpf-ninja -i eth0 'eth/ipv4/tcp where tcp.dport > 99999'
1:32: value 99999 does not fit in bit<16> (in arithmetic context)
```

`tcp.dport` is a `bit<16>` field, so 99999 cannot be narrowed to it. Rewrite it as `> 65535` or use a wider field.

### An integer literal exceeds 64 bits

```
$ bpf-ninja -i eth0 'eth/ipv6/tcp where ipv6.src == 18446744073709551616'
1:32: integer literal 18446744073709551616 exceeds 64 bits; write int<128>(18446744073709551616) for a wider value
```

A plain integer literal is at most 64 bits. Write `int<128>(…)` or use an IPv6 literal (`::1:0:0:0:0`).

### A CIDR has host bits set

```
$ bpf-ninja -i eth0 'eth/ipv4[src==10.0.0.5/24]/tcp'
1:15: CIDR "10.0.0.5/24" has host bits set; network would be 10.0.0.0/24
  (suggestion: 10.0.0.0/24 for the subnet, or 10.0.0.5/32 for the single host)
```

A CIDR must be a network address aligned to its boundary. State which you mean: `10.0.0.0/24` for a subnet match, `10.0.0.5/32` for a host match.

### Division or modulo by zero (static)

```
$ bpf-ninja -i eth0 'eth/ipv4/tcp where tcp.dport / 0 == 1'
1:30: division by zero
```

The resolver rejects it to catch mistakes. When the divisor is 0 at run time, BPF returns `0` by default.

### An ordered comparison on Bool

```
$ bpf-ninja -i eth0 'eth/ipv4/tcp where true < false'
1:25: ordered comparison < not allowed for Bool (Bool supports only == and !=)
```

Bool has no natural order, so `<`, `>` and the like are not allowed. Use `==` (iff) / `!=` (xor).

## Bool atoms

You can write a bool atom directly under `where` ([`dsl-types.md` §5.4](./dsl-types.md)).

```
where true                              # 常に match (where 省略と等価)
where false                             # 常に no-match
where gtp.opt.exists                    # GTP-U の opt block が抽出されたか
where not tcp.options.valid             # TCP option 領域が壊れている packet だけ (D-029)
# bracket でも書ける (肯定形のみ): eth/ipv4/tcp[options.valid, dport == 443]
where tcp.dport                         # tcp.dport != 0 の縮約 (Int<N> -> Bool decay)
where (tcp.dport == 443) == gtp.opt.exists   # iff (両方真 or 両方偽)
where (tcp.dport == 443) != gtp.opt.exists   # xor (片方だけ真)
```

In order: always match (the same as omitting `where`); never match; whether the GTP-U opt block was extracted; only packets whose TCP option area is broken (D-029), which can also be written in a bracket in the positive form, as in `eth/ipv4/tcp[options.valid, dport == 443]`; shorthand for `tcp.dport != 0` (the `Int<N> -> Bool` decay); iff (both true or both false); and xor (exactly one true).

## Inspect the eBPF asm with `--dump-asm` as a hand test

With `--dump-asm`, bpf-ninja compiles the filter, prints the resulting eBPF instructions to stdout without loading them, and exits. `-i` / `-p` are not needed. It is useful for trying various expressions and checking what the codegen does.

Dumping the DSL works in the default build.
`--cbpf --dump-asm filter` and `--cbpf --dump-asm full` both need the `enable_libpcap` build; in the default build they print an error that explains this.

There are two scopes.

| Value | Scope |
|---|---|
| `--dump-asm filter` | Prints only the filter Main, Callbacks and CaptureInfo produced by kunai (DSL) or cbpfc (tcpdump). Target-agnostic ABI (R0=pkt_start, R1=pkt_end → R2=accept/reject @ filter_result) |
| `--dump-asm full` | Prints the complete tracing program: the above wrapped in the tracing program's wrapper (reading the context, copying into scratch, writing to the ringbuf, returning). Nothing is loaded, so map FDs stay as 0 placeholders, which is fine |

```bash
# DSL filter のみ
bpf-ninja --dump-asm filter "eth/ipv4/tcp where tcp.dport == 443"

# tcpdump filter のみ (cbpfc 出力、enable_libpcap ビルドと --cbpf が必要)
bpf-ninja --cbpf --dump-asm filter "tcp port 443"

# 完全な tracing program (mode 別に shape が変わる)
bpf-ninja --dump-asm full --mode entry "eth/ipv4/tcp[dport==443]"
bpf-ninja --dump-asm full --mode exit "eth/ipv4/tcp where action == XDP_DROP"

# hook を指定する (既定は xdp)
bpf-ninja --dump-asm filter --dump-hook tc "eth/vlan?/ipv4/tcp"
bpf-ninja --dump-asm filter --dump-hook cgroup-skb "ipv4/tcp"
```

The commands dump only a DSL filter; only a tcpdump filter (cbpfc output, which needs the `enable_libpcap` build and `--cbpf`); the complete tracing program, whose shape depends on the mode; and a filter for a given hook (the default is xdp).

`--dump-asm` has no target, so give the hook kind with `--dump-hook xdp|tc|cgroup-skb|netfilter`. The default is `xdp`. You can check locally where the handling of the filter depends on the hook. For example, `--dump-hook tc "eth/vlan/ipv4/tcp"` gives the type error explained in [VLAN tags in tc](#vlan-tags-in-tc), and `--dump-hook cgroup-skb "eth/ipv4/tcp"` prints a warning about where the chain starts.

`--dump-asm full` has no target function, so for the position of the `--mode exit` return value it shows the offset `+8` for a function with one argument as a placeholder. A real attach finds the position from the BTF of each target.

DSL parse errors and type errors go through the same path, so `--dump-asm filter` also works as a syntax and type sanity check. It prints the error to stderr before loading and exits with 1.

Resolver warnings also go to stderr as lines that start with `warning:`, as in a normal capture. For example, if you write the same protocol twice in an alternation, as in `eth/ipv4/(tcp|tcp)`, a warning that the later member never matches is printed before the asm. The asm goes only to stdout, so warnings do not get mixed into pipes or diffs.

## How it works

What an expression compiles to, and which kernels it runs on, is explained in [What it compiles to](dsl-introduction.md#what-it-compiles-to).

## References

- [dsl-introduction.md](./dsl-introduction.md): an overview of Kunai and a guide to the other pages
- [dsl-grammar.md](./dsl-grammar.md): the formal EBNF and examples
- [dsl-types.md](./dsl-types.md): the type system (types, implicit conversions, widening, fit checks, the error catalogue)
- [All bundled protocols](cli/generated/protocols.md): the list of vocabularies and fields. The definitions are in `pkg/kunai/protocols/*.p4`
- [Vocabulary authoring guide](./dsl-vocab-authoring.md): how to add a new protocol
