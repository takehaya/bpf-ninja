# Writing filter expressions with examples

<a id="bpf-ninja-dsl-usage-guide"></a>Filter expressions compile as the bpf-ninja DSL by default. The DSL lets you write multi-level encapsulations in the shape of the protocol stack. This covers cases that are hard to write in tcpdump/cbpfc, such as GTP-U over UDP, MPLS label stacks, and VXLAN inner Ethernet.

This document is for users. The formal EBNF and a table of examples are in [DSL grammar](./dsl-grammar.md). To write a new protocol vocabulary, see the [vocabulary authoring guide](./dsl-vocab-authoring.md).

The guides on [choosing what to capture](cli/capture.md), [output and completion](cli/output.md), [set operations](cli/sets.md) and [capture recipes](examples/capture-recipes.md) cover those topics separately.
This page explains the syntax and meaning of filter expressions.
To track down problems, see [Troubleshooting](troubleshooting.md); to check tunnel expressions, see the [tunnel recipe](examples/tunnel-filters.md).

## Quick start

```bash
sudo bpf-ninja -i veth0 "eth/ipv4/tcp[dport==443]"
```

- The DSL is the default, and the default static build needs no libpcap.
- The tcpdump/cBPF syntax behind `--cbpf` requires the `enable_libpcap` release binary, or a binary built with `CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja`. In the default build, `--cbpf` is an error that tells you to use the DSL or rebuild.
  - Building from source needs the libpcap development package, and running needs libpcap.
  - This path is legacy. Each run prints `warning: --cbpf selects the legacy cBPF path; prefer the default DSL.` to stderr.
- Pass the filter expression as the last positional argument.
- Existing flags such as `-w pcap`, `-c count` and `--mode entry/exit/xdp` all work with the DSL.

The [capture guide](cli/capture.md) explains how to choose the capture point (`--mode`) and the target.
The kind of target decides where the chain starts.

- At L2 targets (`xdp`, `tc`, `socket-filter`), the packet starts at the Ethernet header. Start the chain with `eth/...`.
- At L3 targets (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`), the packet starts at the IP header. Start with `ipv4/...` or `ipv6/...`; `eth/...` warns and reads the wrong offsets.
- At L7 payload targets (`sk-skb`, `sk-msg`), there is no L2/L3 header. Write layer-less predicates such as `where action == SK_PASS`.

## Grammar

### Layer chain

Join layers with slashes.

```
eth/ipv4/tcp
eth/ipv6/icmp6
eth/ipv4/udp/vxlan/eth/ipv4/tcp     # expands the inner Ethernet again
eth/ipv4/udp/gtp/ipv4/tcp           # inner IP of GTP-U
```

Each child must declare every parent it can follow in the vocabulary.
For example, `udp/gtp?/ipv4` allows IPv4 after GTP-U and directly after UDP.
The direct UDP form checks the IP version on any port.
Add a UDP port predicate to narrow it.
See [All bundled protocols](cli/generated/protocols.md) for the declared pairs and fields.

| Name | Use | Notes |
|---|---|---|
| `eth` | Ethernet II | DIX format, 14 bytes |
| `ipv4`, `ipv6` | L3 | Both IP versions can follow `ipv4`, `ipv6` or `srv6` (protocol 4 or 41), and `mpls`, `gtp`, `udp` or `esp` (version check) |
| `tcp`, `udp` | L4 | |
| `icmp`, `icmp6` | Type, code and message-specific aux headers. Both have `echo_req`, `echo_rep` and `param`. ICMPv4 also has `unreach` and `redirect`. ICMPv6 adds `ptb`, `ns`, `na` and `ra`. | `icmp/ipv4` (types 3, 5, 11, 12) and `icmp6/ipv6` (types 1–4) read the quoted packet after eight bytes. Use `icmp[echo_req.id == 0x1234]` for an Echo ID or `icmp6[ns.target == fe80::1]` for an NDP target. |
| `vlan`, `qinq` | 802.1Q / 802.1ad | `qinq` tags can be stacked, as in `eth/qinq/qinq` and `eth/vlan/qinq` |
| `cw` | EoMPLS control word | |
| `mpls` | Label stack (details below) | Protocol 137 after `ipv4`, `ipv6`, `srv6` or `ah`. `udp/mpls` uses destination port 6635. `geneve/mpls` requires `protocol_type` 0x8847. |
| `gre`, `vxlan`, `geneve` | Encapsulation | `udp/gre` uses destination port 4754. Use `vxlan/eth/ipv4` for VXLAN. Geneve selects the payload by `protocol_type`: `geneve/eth` requires 0x6558, `geneve/ipv4` 0x0800 and `geneve/ipv6` 0x86DD. |
| `esp` | IPsec ESP (protocol 50 of IPv4 / IPv6 / AH / the SRH, or UDP port 4500 NAT-T) | Reads only the fixed 8 cleartext bytes (`spi`, `seq`). Use `esp[spi != 0]` on UDP/4500 to exclude IKEv2 Non-ESP Markers. End the chain at `esp` when the payload is encrypted. `esp/ipv4` and `esp/ipv6` read a tunnel without encryption (see [ESP without encryption](#esp-without-encryption)) |
| `gtp` | GTP-U (fixed 8 B, plus an optional 4 B selected by the E/S/PN flags and a list of extension headers) | |
| `srv6` | SRH (fixed 8 B plus the segment list). The segment list is available as an aux header stack, `srv6.segments[N]` | |
| `pfcp` | PFCP (UDP 8805). After the fixed 4 B, the S flag selects an aux header in node form (`pfcp.node`, 4 B) or session form (`pfcp.sess`, 12 B with the SEID). IEs are not parsed | |
| `sctp` | SCTP. Reads the 12 B common header and the header of the first chunk (`sctp.chunk`, 4 B). Later chunks are not read | |
| `arp` | ARP for IPv4 (28 B, ethertype 0x0806 after eth / vlan / qinq). Rejected unless hlen = 6 and plen = 4. htype and ptype are not checked | |
| `nsh` | NSH (8 B of base and service path header). For MD type 1, the 16 B context can be read as `nsh.md1`. For MD type 2, the TLVs are skipped by length. | `geneve/nsh` requires `protocol_type` 0x894F. `next_proto` selects IPv4 (1), IPv6 (2), Ethernet (3), another NSH (4) or MPLS (5). |
| `erspan` | ERSPAN type II (protocol type 0x88BE) and type III (0x22EB) over GRE. Type I is not covered, because the GRE sequence-number bit is required. After the common 4 B, the version selects `erspan.v2` (4 B) or `erspan.v3` (8 B; the O bit skips the 8 B platform subheader). Type III handles only Ethernet payloads with FT = 0 | |
| `igmp` | The common 8 B of IGMP v2 / v3 (`type`, `max_resp_code`, `checksum`, `group`). In a v3 report, `max_resp_code` is read as the Flags. The group records of a v3 report and the extension of a v3 query are not read | |
| `ah` | IPsec AH (protocol 51 of IPv4 / IPv6 / the SRH). Reads the fixed 12 B (`next_header`, `payload_len`, `reserved`, `spi`, `seq`) and skips `(payload_len - 1) * 4` ICV bytes. The chain continues to the next layer, as in `eth/ipv4/ah/tcp` | Write tunnel mode as `eth/ipv4/ah/ipv4/tcp`. `ah` cannot directly follow `ah` |
| `pim` | The common 4 B of PIM version 2 (`version`, `type`, `reserved`, `checksum`). The message body is not read | The version is not checked. Write, for example, `pim[version == 2, type == 0]` |
| `vrrp` | The common 8 B of VRRPv2 / VRRPv3 / CARP (IP protocol 112): `version`, `type`, `vrid`, `priority`, `count`, `adver_int`, `checksum`. The virtual IP address list is not read | `adver_int` is bytes 4 and 5. Read the VRRPv3 interval as `adver_int[4:16]`. Read VRRPv2 interval and CARP advbase as `adver_int[8:16]`. CARP vhid is `vrid`, and demotion is `adver_int[0:8]` |
| `rarp` | RARP (28 B, ethertype 0x8035 after eth / vlan / qinq). The layout is that of `arp`. Rejected unless hlen = 6 and plen = 4 | A request is `rarp[oper == 3]`, and a reply is `rarp[oper == 4]` |
| `pppoed` | The 6 B of PPPoE discovery (ethertype 0x8863): `version`, `type`, `code`, `session_id`, `length`. The tags are not read | A PADI is `pppoed[code == 0x09]` |
| `pppoes` | PPPoE session (ethertype 0x8864). Reads 8 B: the 6 B PPPoE header and the PPP Protocol field (`ppp_proto`, 16 bits). `ppp_proto` leads to ipv4 / ipv6 / mpls | For LCP and other control protocols, write `pppoes[ppp_proto == 0xc021]`. A `ppp_proto` compressed to 1 byte is not recognized |
| `llc` | Common 3 B (`dsap`, `ssap`, `ctrl`) of IEEE 802.2 LLC (802.3 length <= 0x05DC). Rejects Novell raw 802.3 (0xFFFF). Leads to `snap`, `stp`, `isis` and `ipv4` (both SAPs 0x06 and control 0x03) | Mask `ctrl` for U / S / I checks, such as `where llc.ctrl & 0xef == UI` or `llc.ctrl & 0x0f == RR` |
| `snap` | 5 B (`oui`, `pid`) of IEEE 802.2 SNAP under LLC UI SAP 0xAA. For OUI 0x000000, `pid` leads to ipv4, ipv6, arp, rarp, vlan, lldp, and lacp | Match Cisco CDP and other non-zero OUIs with predicates such as `snap[oui == CISCO, pid == 0x2000]` |
| `stp` | Spanning Tree BPDU under LLC UI SAP 0x42. Reads the common 4 B, plus `stp.cfg` (31 B) for CONFIG or `stp.rst` (32 B) for RST / MST. TCN is 4 B only | Match flags and MACs with `stp[cfg.root_mac == ...]` or `where stp.rst.flags & PROPOSAL != 0` |
| `isis` | Common 8 B of IS-IS (LLC UI SAP 0xFE, NLPID 0x83). Rejects other NLPIDs such as CLNP and ES-IS. PDU bodies and TLVs are not read | Match L1 traffic with `isis[pdu_type in [L1_LAN_IIH, PTP_IIH, L1_LSP, L1_CSNP, L1_PSNP]]` |
| `lldp` | First 2 B TLV header (`tlv_type` 7 bits, `tlv_len` 9 bits) of LLDP (ethertype 0x88CC / SNAP). Later TLVs and values are not read | Write predicates such as `lldp[tlv_type == CHASSIS_ID]` |
| `lacp` | First 46 B of LACP (Slow Protocols ethertype 0x8809 / SNAP, subtype 0x01): Actor and Partner TLVs plus Collector max delay. Rejects `subtype != 0x01` | Match MACs and flags with `lacp[actor_sys == ...]` or `where lacp.actor_state & SYNCHRONIZATION != 0` |
| `bfd` | Mandatory 24 B BFD Control header (UDP 3784 / 4784). Excludes BFD Echo (UDP 3785) and variable-length Authentication sections | Match session state and flags with `bfd[sta == UP]` or `where bfd.flags & POLL != 0` |
| `dns` | Fixed 12 B DNS header over UDP 53 (`id`, `qr`, `opcode`, `rcode`, section counts). Excludes DNS-over-TCP and compressed names past byte 12 | Match response error codes with `dns[qr == 1, rcode == NXDOMAIN]` |
| `wireguard` | Common 4 B prefix (`type` 1..4) plus per-type aux (`init`, `resp`, `cookie`, `data`) over UDP 51820. Wire fields use little-endian byte order | Match message types with `wireguard[type == HANDSHAKE_INIT]` (self-validating) |
| `ospf` | Shared 14 B OSPF prefix (IP protocol 89) plus `v2` (10 B auth) / `v3` (2 B instance ID) aux headers. Rejects other versions | Match OSPFv2 or OSPFv3 with `ospf[version == V2, type == HELLO]` |
| `dhcp` | First 44 B of DHCPv4 / BOOTP (UDP dport 67 / 68) through `chaddr_mac`. Excludes `sname`, `file`, and DHCP Option TLVs | Match replies and flags with `dhcp[op == BOOTREPLY]` or `where dhcp.flags & BROADCAST != 0` |
| `bgp` | 19 B BGP-4 header (`marker`, `length`, `type` 1..5) plus `open` / `notif` aux headers over TCP 179 (stateless per-segment) | Match messages with `bgp[open.my_as == 65001]` or `bgp[notif.error_code == CEASE]` |
| `quic` | First byte of a QUIC packet over UDP 443 (`form`, `fixed`, raw 2-bit `long_type`). Long headers add `quic.long` (`version`, `dcid_len`), `quic.dcid` (`id`, only when the destination connection ID is 8 bytes long) and `quic.scid` (`len`), which lies behind the destination connection ID. The source connection ID and what follows it are not read | Match the first packets of QUIC v1 with `quic[form == LONG, long_type == 0, long.version == 1]`. The numbers of `long_type` depend on the version |

The `quic` layer recognizes QUIC by the UDP port only, so a filter can match other traffic by mistake.

- Either port is enough. Any UDP packet whose source or destination port is 443 can match.
- A short header needs one payload byte. Every payload whose first bit is 0 counts as one, so `quic[form == SHORT]` also matches traffic that is not QUIC.
- The `fixed` bit is not checked. Adding `fixed == 1` leaves out some of the other traffic. Endpoints that agreed on RFC 9287 may clear the bit, and then you miss their packets.
- Version 0 (`long.version == 0`) is a Version Negotiation packet. Its `long_type` does not name a packet type.
- The 20-byte limit of v1 and v2 on connection IDs is not checked, and nothing behind `quic.scid.len` is read. A packet that ends inside the source connection ID still matches.

#### Packets quoted in ICMP errors

Use the inner IP header to filter errors by the destination of the original packet.
For example, `eth/ipv4/icmp[type == TIME_EXCEEDED]/ipv4[dst == 192.0.2.1]` matches Time Exceeded replies to traceroute probes sent to 192.0.2.1.
For each error type in the table, Kunai needs at least 8 bytes from the start of the ICMP message in the captured packet.
It ignores the IPv4 total length and IPv6 payload length, so link-layer padding counts.
For example, a 4-byte Time Exceeded message matches `icmp[type == 11]` if the capture includes at least 4 bytes of Ethernet padding after it.

For Parameter Problem, `icmp.param.pointer` (8 bits) and `icmp6.param.pointer` (32 bits) give the byte offset of the error from the start of the original packet.

#### ESP without encryption

`esp/ipv4` and `esp/ipv6` read the inner packet of an ESP tunnel that authenticates without encrypting (NULL encryption, RFC 2410).
The ESP header does not say whether the payload is encrypted, so Kunai checks only the inner IP header.
Encrypted payloads can pass that check by chance.
With AES-CBC, that is about 1 packet in 20.
With AES-GCM on Linux, the first bytes stay the same within a tunnel, so in about 1 tunnel in 20 every packet passes.

- Select the tunnel by its SPI, as in `eth/ipv4/esp[spi == 0x1001]/ipv4/tcp`. The SPI names one security association, and `ip xfrm state` shows its algorithm.
- If you do not know the SPI, compare the two lengths: `eth/ipv4@outer/esp/ipv4@inner where outer.total_length - inner.total_length < 80`. This leaves out almost all encrypted packets. It also leaves out packets with long padding.
- AES-GMAC (RFC 4543) puts 8 bytes in front of the inner packet. Kunai does not skip them, so it does not find the inner packet.
- Transport mode (`esp/tcp`, `esp/udp`) is an error, because nothing in front of the payload identifies it.

### Quantifier

A quantifier follows a layer and expresses consecutive occurrences.

| Syntax | Meaning |
|---|---|
| (none) | Exactly once |
| `?` | 0 or 1 times (optional) |
| `+` | 1 or more times. Fixed-length layers expand with bpf_loop. Parser-machine layers with a self edge (ipv4, ipv6, nsh) expand once per instance up to `<PROTO>_MAX_DEPTH` (8 for ipv4 and nsh, 4 for ipv6) |
| `*` | 0 or more times (skipped by a peek at the start). The bound is the same as for `+` |
| `{n}` | Exactly n times (static unroll, equivalent to `{n,n}`). `{1,1}` ≡ `1` is proved in Lean for protocols without a chain-end signal: `spec/lean/Kunai/Laws.lean: one_eq_range_layer`. For mpls, `{1,1}` also requires the end of the stack |
| `{n,m}` | n to m times. Fixed-length layers unroll statically for m≤4 and use bpf_loop above that. Parser-machine layers with a self edge (ipv4, ipv6, nsh) accept m≤8, running the parser once per instance |
| `{n,}` | n or more times. The bound is the same as for `+`, and an expression whose n exceeds `<PROTO>_MAX_DEPTH` is a type error |

- An explicit `m` in `{n,m}` is not limited by `<PROTO>_MAX_DEPTH`. That bound applies only to `+`, `*`, and `{n,}`.
- To refer to a `{n,m}` layer in `where`, give it an `@label`. The label points to the last header that matched.

Some examples:

```
eth/vlan?/ipv4/tcp                  # one optional VLAN tag
eth/vlan{1,3}/ipv4/tcp              # 1 to 3 VLAN tags
eth/mpls+/ipv4/tcp                  # MPLS label stack (ended by the s-bit)
eth/mpls{2,8}/ipv4/tcp              # 2 to 8 MPLS labels (a stack of 9 or more does not match)
eth/vlan*/ipv4/tcp                  # 0 to N VLAN tags
```

Some protocols mark the end of the stack, such as the MPLS s-bit. If the header at the upper bound of a quantifier lacks that mark, the packet is rejected (D-024 in [Kunai semantics decision log](spec/lean-decisions.md)). `eth/mpls{1,2}/ipv4/tcp` does not match a stack of 3 or more, and `mpls?` matches only packets without MPLS or with a single label. The bound of `mpls+` and `mpls*` is `MPLS_MAX_DEPTH` (8 labels). For protocols without an end mark, such as `vlan`, the chain moves to the next layer at the bound.

Quantifiers are greedy and never backtrack. For a protocol with an end mark, writing the same protocol right after a quantifier (`mpls?/mpls`, `mpls{1,4}/mpls`) means the trailing `mpls` never matches. The same protocol after an unbounded quantifier (`vlan+/vlan`) matches only stacks deeper than the bound. The resolver warns on these forms and suggests a single quantifier such as `mpls{1,2}` or `mpls{2,5}`.

#### VLAN tags in tc

Figure [-@fig:tc-vlan-reinsert] follows a frame with a single tag (VLAN ID 100) at tc ingress.
The kernel moves the outer tag into `skb` metadata.
With `--tc-vlan-reinsert`, the filter can read the tag again, but the captured packet still omits it.

![Filter input and captured bytes for a frame with one VLAN tag](../figures/svg/tc-vlan-reinsert-en.svg){#fig:tc-vlan-reinsert width=145mm}

##### Default behavior vs `--tc-vlan-reinsert`

By default, the filter runs on the bytes the kernel holds. With `--tc-vlan-reinsert`, bpf-ninja puts the tag from metadata back right after the MAC addresses in the bytes passed to the filter. You can then write the filter for the frame as it appears on the wire.

```sh
sudo bpf-ninja -p "$TC_PROG_ID" --tc-vlan-reinsert 'eth/vlan[tci==100]/ipv4/tcp[dport==443]' -w vlan100.pcapng
```

| Frame | Default tc | `--tc-vlan-reinsert` |
|---|---|---|
| Untagged | `eth/ipv4/tcp` matches. | `eth/ipv4/tcp` matches. |
| Single 802.1Q tag | The outer tag moves into metadata. `eth/ipv4/tcp` matches, while required outer-tag forms (`eth/vlan/…`, `eth/vlan[tci==100]/…`) are a compile-time type error. | The outer tag is put back into the filter bytes. `eth/vlan[tci==100]/ipv4/tcp` matches, and `eth/ipv4/tcp` no longer matches. |
| QinQ (S-tag + C-tag) | Only the outer S-tag moves into metadata; the inner C-tag stays in the bytes. The `vlan` of `eth/vlan?/ipv4/tcp` matches the C-tag, and `eth/ipv4/tcp` does not match. | The S-tag is put back into the filter bytes. `eth/qinq/vlan/ipv4/tcp` checks both S-tag and C-tag as on the wire. |
| VLAN inside a tunnel | Unaffected. For example, `eth/ipv4/udp/vxlan/eth/vlan[tci==100]/ipv4/tcp` works as written. | Works as written. |

In default tc, the optional form `eth/vlan?/ipv4/tcp` is accepted. You can read fields of an optional outer tag in a bracket or in `where`, but only when a tag remains in the bytes. On a single-tagged frame, `vlan?` is absent, `vlan[tci==100]?` is not evaluated, and `where vlan.tci == 100` is false. On a QinQ frame, `eth/vlan[tci==100]?/ipv4/tcp` and `where vlan.tci == 100` read the inner C-tag.

To match untagged, single-tagged, and S-tag + C-tag frames alike, write `eth/qinq?/vlan?/ipv4/tcp`. In default tc, a required `(vlan|qinq)` is a compile-time error, and an alternation cannot take `?`.

##### Ingress, egress, and other hooks

- On ingress, the outer tag always moves into metadata.
- On egress, frames from a VLAN device (`reorder_hdr on` by default) keep the tag in metadata, whereas tagged frames written to a packet socket keep the tag in the bytes. With `--tc-vlan-reinsert`, the latter uses the bytes as-is, so both look identical to the filter.
- Only one outer tag right after the root `eth` moves into metadata. The filter can read tags inside a tunnel from the bytes even by default.
- In L3-start hooks (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`) and L7 hooks (`sk-skb`, `sk-msg`), outer VLAN tags do not apply.

##### Captured bytes and incompatible options

- In both modes, captured bytes are the ones the kernel holds, without the tag from metadata.
- With `--tc-vlan-reinsert`, a capture whose length is set by a layer, such as `capture vlan`, takes 4 more bytes.
- A pcap-syntax filter given with `--cbpf` always runs on the bytes the kernel holds. bpf-ninja therefore refuses `--tc-vlan-reinsert` together with `--cbpf`.
- On the path where a static `--func` reads the context with `bpf_probe_read_kernel`, bpf-ninja rejects a filter with `--tc-vlan-reinsert`.

### Predicate

`[field==value]` puts a condition on a header field of the same layer. Several comma-separated conditions are combined with AND.

```
eth/ipv4/tcp[dport==443]
eth/ipv4[src==10.0.0.1, dst==192.168.1.0/24]/tcp   # several fields (AND)
eth/ipv4/tcp[sport==12345, dport==443]              # both ports
eth/ipv4[ttl==64]/icmp[type==8]                     # separate predicates on different layers
eth/ipv6/tcp[sport==80]
eth/ipv6[src==2001:db8::/32]/tcp                   # IPv6 CIDR
eth/ipv6[dst==fe80::1]/udp                         # IPv6 address
eth[dst==de:ad:be:ef:00:01]/ipv4/tcp               # MAC address
```

The supported operators are `==`, `!=`, `<`, `<=`, `>` and `>=`.

Values are integer literals (decimal / hexadecimal with `0x` / octal with `0o`), IPv4 (`10.0.0.1`), IPv4 CIDR (`10.0.0.0/8`), IPv6 (`fe80::1`), IPv6 CIDR (`2001:db8::/32`) and MAC (`de:ad:be:ef:00:01`).

When a field has named constants, write a name in place of the integer. `bpf-ninja --dsl-help tcp` lists the names and values of a protocol's fields.

```
eth/ipv4/icmp[type == ECHO_REQUEST]                 # same as icmp[type == 8]
eth/ipv4/icmp[type in [ECHO_REQUEST, ECHO_REPLY]]
eth/ipv4/tcp[flags == SYN]                          # packets whose flags are SYN alone
eth/arp[oper == REQUEST]
```

Names are case-sensitive. `tcp[flags == SYN]` does not match a SYN+ACK packet. Test whether a flag is set with `&` in a `where` clause.

Every literal supports `==` / `!=`. Ordered comparisons (`<`, `<=`, `>`, `>=`) work with integer literals and with IPv4 / IPv6 / MAC address literals. An address is compared as the unsigned integer read from its bytes on the wire, so `ipv4[src >= 128.0.0.0]` matches addresses with the top bit set. CIDRs support only `==` / `!=`. Address literals in a `where` clause support only `==` / `!=`; write ordered comparisons there with an integer literal such as `int<128>(n)`.

#### Using in and bit slices

`field in [...]` is an OR: it is true if the field matches any of the candidates. Candidates can be integers, ranges `lo..hi`, addresses and CIDRs. Addresses and CIDRs are compared as with `==`, and a CIDR matches by prefix.

```
eth/ipv4/tcp[dport in [80, 443, 8000..8080]]       # integers and ranges
eth/ipv4[dst in [10.0.0.1, 10.0.0.2]]/tcp           # list of IPv4 addresses
eth/ipv4[src in [10.0.0.0/8, 192.168.1.1]]/tcp      # CIDRs mixed with addresses
eth/ipv6[src in [fc00::1, fc00::/16]]/tcp           # IPv6
eth[src in [aa:bb:cc:dd:ee:01, 11:22:33:44:55:66]]/ipv4/tcp
eth/ipv6/srv6[segments[1].addr in [fc00::1, fc00::2]]/tcp
```

`in [...]` and comparisons also work on bit-sliced fields. For example, `ipv6[dst[96:128] in [10.0.0.1, 10.0.0.2]]` compares the lower 32 bits with a list of IPv4 addresses.

- On a 48-bit or 128-bit field, an integer is compared as the address with that value. The `5` in `eth[src in [11:22:33:44:55:66, 5]]` or `eth[src == 5]` equals `00:00:00:00:00:05`. Range candidates compare field bytes as a big-endian number, so `eth[src in [0x667788990000..0x66778899ffff]]` matches `66:77:88:99:00:00` through `66:77:88:99:ff:ff`. Range endpoints are integers up to 2^64-1, so on a 128-bit field only addresses with zero upper 64 bits fall in a range.
- A slice that does not start or end on a byte boundary is read as a number and compared with the address value. `ipv6[dst[92:124] == 10.0.0.1]` compares the 32 bits starting at bit 92 with `10.0.0.1`. A slice of 64 bits or less can be read even across 9 bytes, as in `ipv6[dst[60:124] == 0xa00000]`.
- A field that does not start on a byte boundary can also be sliced, and option fields work the same way. Write the IPv6 DSCP as `ipv6[traffic_class[0:6] == 46]` or `ipv6[traffic_class[0:6] in [40..47]]`. Write the 15-bit `ingress_port` of the Geneve OVN option as `geneve[ovn.ingress_port == 7]` or `geneve[ovn.ingress_port in [1, 7]]`.

#### Referring to aux headers and options

Aux header fields can also be accessed inside a bracket. The GTP-U opt block is an example.

```
eth/ipv4/udp/gtp[opt.next_ext == 0]/ipv4/tcp     # next_ext field of the GTP auxiliary header opt
```

Aux header stacks such as `gtp.exts` and `srv6.segments` need an index or `where any/all(...)`, though. See [Where clause](#where-clause) for details.

TCP / IPv4 / Geneve options (`tcp[mss.value == 1460]`, `ipv4[rr.pointer == 4]`, and so on) can also be referred to in a bracket. The parser walks the option area to find their position, so these bracket conditions are evaluated after the walk. In a packet without the option, the condition is false, and `!=` does not hold either.

Inside a bracket, `tcp[options.MSS.value == 1460]` is equivalent to `tcp[mss.value == 1460]`. A stack inside an option, such as SACK blocks, must be written through the option: `tcp[options.SACK.blocks[0].left == 5]` works, while `tcp[blocks[0].left == 5]` is a type error. An entry whose index exceeds the option length is treated as absent.

A filter that refers to two or more kinds of TCP option is accepted only when every option condition uses `==`. The conditions can appear in a bracket or in `where`; see [Conditions that read multiple TCP options](#conditions-that-read-multiple-tcp-options) below for the exact rules. IPv4 and Geneve options have no such restriction.

### Where clause

Add `where <expr>` after the layer chain to express broader conditions.

```
eth/ipv4/tcp where tcp.dport == 443 or tcp.dport == 80
eth/ipv4/tcp where ipv4.total_length > 100 and tcp.dport == 443
eth/ipv4/tcp where action == XDP_DROP            # exit mode only
```

#### Operators

| Kind | Operators |
|---|---|
| Comparison | `==`, `!=`, `<`, `<=`, `>`, `>=` |
| Arithmetic | `+`, `-`, `*`, `/`, `%` |
| Bitwise | `&`, `\|`, `^`, `<<`, `>>` |
| Logical | `or`, `and`, `not` (`&&`/`\|\|` also work) |
| Parentheses | `(`, `)` |

Test bits such as the TCP flags with `&`. A named constant is one of a field in the same comparison.

```
eth/ipv4/tcp where tcp.flags & SYN != 0             # SYN is set
eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN   # SYN is set and ACK is clear
eth/ipv4/tcp where tcp.flags & (FIN | RST) != 0     # FIN or RST is set
eth/ipv4/tcp where ipv4.flags & DF != 0             # don't fragment (DF)
eth/ipv4/tcp where tcp.flags & SYN != 0 and ipv4.flags & DF != 0   # each comparison has its own field
```

One comparison takes its named constants from one table of constants. It can name several fields when they have the same table, as in `outer.flags == inner.flags | DF`. Two tables are the same when their names and values agree, in the order of declaration; fields of two different enums qualify when their tables do. `tcp.flags` and `ipv4.flags` have different tables, so to use the constants of both, write two comparisons joined with `and`, as in the last example.

Arithmetic on IPv6 addresses (`Int<128>`) supports only `+` and `-`. Write a constant of 2⁶⁴ or more as `int<128>(decimal value)`; a plain integer literal holds at most 64 bits:

```
eth/ipv6/tcp where ipv6.src + int<128>(18446744073709551616) == ipv6.dst
eth/ipv6/srv6/tcp where srv6.segments[0].addr + 1 == srv6.segments[1].addr
eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == 2
```

A 16-byte aux field, such as a segment, reads as a 64-bit value through a `[0:64]` or `[64:128]` slice, like the primary `ipv6.dst[64:128]`. This works with static and dynamic indexes alike and inside a bracket predicate. You can compare the slice with a value of up to 64 bits, as in `srv6[segments[1].addr[0:64] == 0xfc00000000000000]`.

IPv4 / IPv6 / MAC address literals and CIDRs are compared at the width after slicing. You can compare the lower 32 bits of an IPv6 address with an IPv4 literal, as in `ipv6.dst[96:128] == 10.0.0.1` or `ipv6.dst[96:128] == 10.0.0.0/8`. Conversely, `ipv6.dst[64:128] == fc00::2` compares a 64-bit slice with a 128-bit literal and is a type error. A slice that does not start or end on a byte boundary can also be compared with an IPv4 or MAC literal or an IPv4 CIDR. It is read as a number, as in `ipv6.dst[92:124] == 10.0.0.1`.

Arithmetic nesting is limited to 16 levels in the MVP. Beyond that, the result is `ErrNotImplemented`; the limit is the constant `maxArithDepth`. When both sides of a comparison are 16 levels deep, the result is also `ErrNotImplemented`, because there is no room to save one of the values. Inside `Bool == Bool`, saving the outer truth value takes one level each time, so the limit is lower by that much. `Bool == Bool` itself nests up to 11 levels.

#### Packet length `pkt_len()`

In `where` arithmetic, the zero-argument builtin `pkt_len()` (`Int<32>`) returns the full packet length in bytes. It reflects the total length before the 512-byte scratch window or `sk_buff` linear head truncation, and works in layer-less filters as well.

```
where pkt_len() > 1500                                    # packets longer than 1500 bytes
eth/ipv4/tcp where ipv4.total_length + 14 != pkt_len()    # mismatch with IPv4 total length
```

With `--tc-vlan-reinsert`, frames whose metadata outer VLAN tag is reinserted include those 4 bytes. On multi-buffer XDP (`BPF_F_XDP_HAS_FRAGS`) tracing targets, `pkt_len()` counts only the linear segment (matching `orig_len`). Because `pkt_len` is not a lexer keyword, custom `.p4` protocols can still declare fields named `pkt_len`.

#### Only the first 512 bytes of a packet can be read

A filter can read only the first 512 bytes of the packet (`codegen.ScratchBufSize`). fentry / fexit / tc copy only this much into scratch and read from there, so layers and fields past the limit do not match. `--mode xdp` reads the packet directly, so a chain of only fixed-length layers can read past 512 bytes in XDP.

However, variable-length walks (IPv4 / TCP option areas, IPv6 extension headers, the SRv6 segment list, and GTP-U extension headers) are cut off at 512 bytes on every host. A packet whose walk goes past 512 bytes, or whose layers or fields after the walk lie past 512 bytes, is rejected.

The [SRv6 examples](dsl-semantics.md#testing-the-read-limit-with-srv6) compare Lean and BPF verdicts when the TCP header ends before or after the 512-byte limit.

#### Field references

| Form | Example | Use |
|---|---|---|
| `proto.field` | `tcp.dport` | A field of the primary header (when the chain has one instance) |
| `@label.field` | `outer.src` | Tells instances apart by label when the same protocol appears more than once |
| `proto.aux.field` | `gtp.opt.next_ext` | A field of a single auxiliary header |
| `proto.stack[N].field` | `srv6.segments[0].addr` | Entry N of an aux header stack (static index) |
| `proto.stack[expr].field` | `srv6.segments[srv6.last_entry].addr` | Dynamic index (from a field of the parent header) |
| `proto.options.NAME.field` | `tcp.options.MSS.value` | TCP/IPv4 option lookup |

If a static or dynamic stack index points at or past the number of extracted entries, that entry is absent. Any atom containing it is false, even with `!=`. The entry count comes from the protocol's declared count field (`last_entry + 1` for srv6) or, for an array inside an option (`tcp.options.SACK.blocks[i]`), from that option's length byte. Otherwise it is the number of entries pushed by the parser. Static indexes in a bracket predicate follow the same rule.

Fields of quantified layers and alternation members follow these rules.

| Form | Behavior |
|---|---|
| `?` / `{0,1}` | In a packet without the layer (as in `eth/vlan?/ipv4/tcp where vlan.tci == 100`), an atom containing its field is false for both `==` and `!=`. Write absent-or-not-100 as `not (vlan.tci == 100)`. |
| `{n,m>1}` / `+` / `*` | Because the layer can match several headers, the bare protocol name is an ambiguity error. With an `@label`, it points to the last matched header (`eth/mpls@m{1,8}/ipv4/tcp where m.label == 7`). |
| `{0,0}` | Takes no header, evaluates no bracket predicate, and binds no label, so an atom reading `@label` is false and the bare protocol name is an error. The next layer dispatches from the preceding layer, so `eth/mpls{0,0}/mpls/ipv4/tcp` equals `eth/mpls/ipv4/tcp`, and `capture` stops at the preceding layer. |
| Alternation member | In `eth/(ipv4\|ipv6)/tcp where ipv4.ttl == 64` or `(ipv4@a\|ipv6) where a.ttl == 64`, an atom reading a member's field is false when another member matches, as with an absent `?` layer. Combine per-member conditions with `or` (`where ipv4.ttl == 64 or ipv6.hop_limit == 64`). |

Layers after a quantified layer (`eth/vlan?/ipv4/tcp where ipv4.ttl == 64`) can be referred to normally. Their offsets are resolved at run time, with no fixed limit on how many layers can use run-time offsets. However, the stack area holding run-time offsets, aux positions, alternation member numbers, and `options.valid` results has 36 slots for the whole filter, and exceeding it fails with `ErrNotImplemented`. When the layer holding an `any` / `all` stack is absent, both are false, unlike an empty stack.

To see which aux headers, stacks, and options a protocol exposes, run `bpf-ninja --dsl-help <proto>`. For example, `--dsl-help srv6` lists the `segments[0..7]` stack fields and access patterns. `--dsl-help gtp` lists the `opt` aux header and `exts[0..8]` stack, and `--dsl-help tcp` lists the named entries of the options walk.

```sh
bpf-ninja --dsl-help
bpf-ninja --dsl-help srv6
```

#### Examples of aux header, stack and option access

```
# next_ext of the GTP-U opt block (gated automatically)
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0

# Specific positions in the SRv6 segment list
eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1            # final destination (first on the wire)
eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr == fc00::1    # last hop
eth/ipv6/srv6/tcp where srv6.segments[srv6.segments_left].addr == fc00::1 # currently active hop

# IPv6 / GTP-U extension headers
eth/ipv6/tcp where ipv6.exts[0].next_header == 44                    # type of exts[1]
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0x85           # type of gtp.exts[0]
eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].next_ext == 0x85        # type of gtp.exts[1] (when gtp.exts[0] is 4 bytes)
eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].ext_type[0:4] == 1      # first 4 bits of the content of gtp.exts[0]

# TCP option lookup (walks the options and matches)
eth/ipv4/tcp where tcp.options.MSS.value == 1460
eth/ipv4/tcp where tcp.options.WS.shift > 5
eth/ipv4/tcp where tcp.options.TS.tsval > 0
```

##### Reading GTP-U extension headers and parser limits

The preceding header's Next Extension Header Type field identifies each GTP-U extension header (TS 29.281, section 5.2.1).
In Figure [-@fig:gtp-ext-chain], both extensions are 4 bytes long.
The first extension's `next_ext` value of `0x85` identifies the second as a PDU Session Container.

![Each next_ext identifies the following extension, and 0x00 ends the chain](../figures/svg/gtp-ext-chain-en.svg){#fig:gtp-ext-chain width=145mm}

The type of `gtp.exts[0]` sits in `gtp.opt.next_ext`. When `gtp.exts[0]` through `gtp.exts[i]` are all 4 bytes (`ext_length == 1`), the type of `gtp.exts[i+1]` sits in `gtp.exts[i].next_ext`. Despite its name, `gtp.exts[i].ext_type` is the first 2 bytes of the content of `gtp.exts[i]`, which holds the PDU type and QFI in a PDU Session Container.

Because `any(...)` cannot refer to the previous entry, list the indexes one by one to check a type together with its content. The following example matches a PDU Session Container with PDU type 1 and QFI 9 in the first or second extension.

```
eth/ipv4/udp/gtp/ipv4/udp where
  (gtp.opt.next_ext == 0x85 and gtp.exts[0].ext_type[0:4] == 1 and gtp.exts[0].ext_type[10:16] == 9) or
  (gtp.exts[0].next_ext == 0x85 and gtp.exts[1].ext_type[0:4] == 1 and gtp.exts[1].ext_type[10:16] == 9)
```

The second term holds only when `gtp.exts[0]` is 4 bytes. The `gtp` parser (`pkg/kunai/protocols/gtp.p4`) has the following limits:

- The parser always reads the fourth byte of each extension as `next_ext` and uses it to decide whether to continue. In TS 29.281, Next Extension Header Type is the last byte, so after an extension longer than 4 bytes this mapping breaks. The walk may stop early or read into the inner packet, and a filter with layers after `gtp` does not match. Nor does one ending at `gtp` if the next extension read is cut or has `ext_length` 0.
- `gtp.exts` holds at most 9 extensions. A filter with layers after `gtp` never matches a packet with 10 or more extensions. In a filter that ends at `gtp`, the tenth and later extensions are omitted from `gtp.exts`.
- No filter matches a packet whose extension list runs past the first 512 bytes. None matches one whose second or later extension is cut by the end of the packet or has `ext_length` 0.

##### Conditions that read multiple TCP options

When one filter looks at two or more kinds of TCP option, write every option-field condition as `<option>.<field> == <constant>`. Place these conditions in a bracket or as terms of the outermost `and` of `where`. This restriction does not apply to a single kind of TCP option, or to IPv4 and Geneve options.

- Non-option terms such as `tcp.dport == 80`, `ipv4.ttl == 64`, and `options.valid` can be mixed into `where` freely. Option `==` conditions in the bracket of an optional layer (`tcp?` or an alternation member) also compile and are skipped when the layer is absent.
- If you write a constant that does not fit the field with `int<128>(n)`, the filter compiles and matches no packet. Writing the same constant as a plain integer literal is a type error.
- Mixing in an option condition using `!=`, an ordered comparison, `in`, or `.exists`, or placing one inside `or` or `not`, fails with `ErrNotImplemented`.

```
eth/ipv4/tcp where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7                     # compiles
eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]                                                     # compiles
eth/ipv4/tcp[mss.value == 1460] where tcp.options.WS.shift == 7 and tcp.dport == 80                 # compiles
eth/ipv4/tcp[mss.value == 1460, ts.tsval > 5]                                                      # ErrNotImplemented
eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]?                                                    # compiles
eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp)                                               # compiles
```

For how it works, see [Generate filters on several TCP options with a bit accumulator and forget](./dsl-multi-option-accumulator.md).

#### Quantifiers (`any` / `all`)

You can quantify over all entries of an aux header stack.

```
# Any segment matches (∃)
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)

# Every segment matches (∀)
eth/ipv6/srv6/tcp where all(srv6.segments.addr == fc00::1)
```

Inside `any/all`, write the aux header stack name without an index. It becomes the iteration variable. EXPR can contain at most one stack reference; more than one is a parse error.

Stacks counted by a parent field, such as the SRv6 segments, get an automatic count guard, and the walk ignores entries past `srv6.last_entry+1`.

Entries beyond the capacity of the stack are not kept (8 for srv6.segments). An SRH with 9 or more segments is valid, so it is not rejected: the first 8 are kept, and the next header is read from `(last_entry+1) × 16` onward. In this case `any` and `srv6.segments[i]` see only the 8 kept entries, and `all` is false, because not every entry can be checked.

#### SRv6 without an SRH

The `srv6` layer represents the SRH (Segment Routing Header, a Routing Header of routing type 4). Some SRv6 packets carry no SRH:
- With H.Encaps.Red (reduced encapsulation) of RFC 8986, when there is only one segment and no flags, tags or TLVs are needed. The SRH is omitted, and the SID is only in the destination address of the outer IPv6 header.
- With the compressed SIDs (uSID / CSID) of RFC 9800. Several SIDs are packed into one IPv6 address (a CSID container), and the packet can traverse several hops without an SRH.

Such a packet is an ordinary IPv6 packet when read as a sequence of headers, so it does not match `eth/ipv6/srv6/...`, because there is no `srv6`. Tell them apart by the destination address being a SID (a locator prefix).

```
# To the SRv6 locator, with or without an SRH
eth/ipv6/srv6?/tcp where ipv6.dst == fc00:0:1::/48

# Only SRv6 without an SRH (packets with an SRH excluded)
eth/ipv6/tcp where ipv6.dst == fc00:0:1::/48

# uSID: read each CSID in the destination address with a bit slice (32-bit locator block, 16-bit uSIDs)
eth/ipv6/tcp where ipv6.dst[0:32] == 0xfc000000 and ipv6.dst[32:48] == 0x0100
```

When the `srv6` layer is present, the SRH exists, and by RFC 8754 the segment list has at least one entry. An SRH with a broken segment list rejects the whole packet; srv6.p4 has `@kunai_option_region[on_fault=fail]` (D-029).

#### The action atom

`action == <NAME>` works only with `--mode exit` (fexit). At `entry` (fentry), the downstream program's return value does not exist yet, and with `--mode xdp`, bpf-ninja always returns `XDP_PASS` itself, so there is nothing to observe. The resolver rejects both.

| Target (detected automatically) | Supported constants |
|---|---|
| XDP program (fexit) | `XDP_ABORTED`, `XDP_DROP`, `XDP_PASS`, `XDP_TX`, `XDP_REDIRECT` |
| TC clsact program (fexit) | `TC_ACT_UNSPEC` (-1), `TC_ACT_OK`, `TC_ACT_RECLASSIFY`, `TC_ACT_SHOT`, `TC_ACT_PIPE`, `TC_ACT_STOLEN`, `TC_ACT_QUEUED`, `TC_ACT_REPEAT`, `TC_ACT_REDIRECT`, `TC_ACT_TRAP` |
| cgroup-skb program (fexit) | `SK_DROP` (0), `SK_PASS` (1). The egress-only values 2/3 (drop with congestion notification) have no uapi name, so there is no atom for them; in the pcap they go to the `cgroup-skb:UNKNOWN(n)` interface |
| netfilter program (fexit) | `NF_DROP` (0), `NF_ACCEPT` (1) |
| lwt program (fexit) | `BPF_OK` (0), `BPF_DROP` (2), `BPF_REDIRECT` (7), `BPF_LWT_REROUTE` (128) |
| flow-dissector program (fexit) | `BPF_OK` (0), `BPF_DROP` (2), `BPF_FLOW_DISSECTOR_CONTINUE` (129) |
| sk-reuseport program (fexit) | `SK_DROP` (0), `SK_PASS` (1) |
| socket-filter program (fexit) | `SKF_DROP` (0), `SKF_PASS` (1); non-zero byte-length returns collapse to 1 |
| sock-ops program (fexit) | `SOCK_OPS_ZERO` (0), `SOCK_OPS_NONZERO` (1); non-zero returns collapse to 1 |
| sk-skb / sk-msg program (fexit) | `SK_DROP` (0), `SK_PASS` (1); `sk-skb` collapses non-zero `stream_parser` returns to 1 |

For each host adapter's constant table, see `FexitCapabilities()` under `pkg/kunai/host/` and [Host ABI reference](host-abi-reference.md). A new host provides an `Action map[string]int32` of the same shape and an `ActionFetcher` in `Capabilities.Lang`.

### Capture clause

`capture` gives detailed control over how much of the packet is sent to the ringbuf and under what conditions.

```
eth/ipv4/tcp                                # default (snaplen 1500)
eth/ipv4/tcp capture all                    # same as the default
eth/ipv4/tcp capture headers                # only the header bytes of all layers in the chain
eth/ipv4/tcp capture headers+64             # headers + 64 bytes of payload
eth/ipv4/tcp capture headers+128 where tcp.dport > 1024

# Up to a specific layer (by label or protocol name)
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner       # to the end of @inner
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner+64    # +64 byte
eth/ipv4/tcp capture ipv4                                  # a protocol name works if the chain has only one

# Absolute number of bytes from the start
eth/ipv4/tcp capture absolute 96
```

A per-capture `where` is ANDed with the top-level `where`.

In the MVP, field lists such as `capture tcp.flags, ipv4.dst` are not supported. Naming a layer by protocol when the chain has several instances is an ambiguity error; use an `@label` to make it unique. `absolute` is a contextual keyword inside capture, so in the rare case of a label named `absolute`, write `absolute+0` to force the label reading.

The length of `capture headers` is the sum of the fixed header lengths of the layers. It excludes variable-length parts the parser traversed, such as IPv4 options, TCP options, or IPv6 extension headers. For a frame with an 8-byte Hop-by-Hop extension header, `eth/ipv6/tcp capture headers` cuts off at 74 bytes, so use `headers+N` or `capture all` to include the extension headers.

The capture length is a compile-time bound up to 65535 bytes (16-bit `caplen`). Gated captures may hit a lower hold-map limit. In a filter with quantified layers (`?`/`+`/`*`/`{n,m}`), it uses the length for the maximum number of matches. For example, `eth/vlan?/ipv4/tcp capture headers` is 58 bytes, `eth/mpls+/ipv4/tcp capture headers` includes 32 bytes for `MPLS_MAX_DEPTH`, and `eth/ipv4+/tcp capture headers` is 194 bytes for 8 IPv4 headers.

When a layer is absent or shorter, the capture includes that much extra, capped at `min(pkt_len, bound)`. For an optional target layer such as `capture vlan`, the same bound applies when the layer is absent. With several capture clauses, the implementation uses one value: the largest bound among the clauses. When one of them is `capture all`, it uses the host default length (1500 bytes) unless that bound is longer. It cannot choose at run time between `vlan+8` and `ipv4+8`, although the specification can express that by dropping clauses.

#### The snaplen trade-off

Without a `capture` clause, the filter is sugar for `capture all`. It falls back to the host's `DefaultCapLen=1500`: a packet of up to 1500 bytes is captured in full, and a longer packet is cut at 1500 bytes. This design favors tcpdump-compatible behavior: writing `tcp where dport==443` also captures the payload.

For high-rate captures (around 1 Mpps and above), write `capture headers` or `headers+N` explicitly to shrink the ringbuf reservation and raise throughput.

| Expression | ringbuf reservation | Use |
|---|---|---|
| `tcp where dport==443` (implicit `capture all`) | 1500 B | Like tcpdump; keeps the payload within the first 1500 B |
| `tcp where dport==443 capture headers` | 54 B | High rate; header analysis only |
| `tcp where dport==443 capture headers+64` | 118 B | Headers plus the first 64 B of L7 |
| `--snaplen N` (CLI override) | N B | Clamps all of the above to N |

The scratch read for filter evaluation is always limited to the range the filter reads (`inferFilterMinPrefix`), regardless of the `capture` clause. The `capture` clause changes only the ringbuf reservation and the size of the pcap output.

### Alternation

`(a|b|c)` writes alternatives inside parentheses.

```
eth/(vlan|qinq)
eth/(vlan|qinq)/ipv4/tcp
```

The codegen enforces these MVP restrictions:

- 2 to 4 alternatives
- Quantifiers such as `?`/`+`/`*` cannot be applied to the whole alternation; only QuantOne is allowed
- It cannot be the first layer
- Each alternative needs a Field dispatch const from the parent; an alternative with a NoCheck dispatch is not allowed
- Nested alternation groups are flattened and treated as equivalent to `(a|b|c|d)`
- Header sizes may differ between alternatives. When they do, field references in later layers use run-time offsets
- The layer after the alternation must have a dispatch const for each alternative. When all alternatives share it (VLAN/QinQ → IPv4), it uses a single check. When the checks differ, including when one alternative uses `NO_CHECK`, each alternative uses its own rule (diverged dispatch).

In `eth/ipv4/udp/(geneve|mpls)/mpls+`, Geneve must name MPLS in its `protocol_type` field.
If MPLS matches instead, the group consumes the first label.
The `+` requires at least one more label, so a first label with `s = 1` rejects the packet.
With `?` or `*`, that bit lets the filter skip the extra labels.

An alternation takes the first alternative whose parent dispatch matches. It does not try the next one, even if that alternative's predicate or bounds check fails. This rule comes from D-004 in [Kunai semantics decision log](spec/lean-decisions.md) and corresponds to [E-Layer-Alt-First] in `dsl-types.md`.

Alternatives of the same protocol use the same dispatch under any parent. If you write the same protocol twice, as in `eth/ipv4/(tcp[dport == 80]|tcp[sport == 22])`, the later alternative never matches. A comparison reading a later alternative's label (`eth/(ipv4@a|ipv4@b)/tcp where b.ttl == 64`) is also always false. The resolver warns on these forms. Merge the alternatives into one and join the conditions with `or` in `where` (`eth/ipv4/tcp where tcp.dport == 80 or tcp.sport == 22`), or use `tcp[dport in [80, 443]]` for one field.

### Label

When the same protocol appears two or more times, `proto.field` is ambiguous. Name instances with `@name`.

```
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.dst == 0xc0a80101 and inner.ttl == 64
```

Label names consist of letters, digits, and `_`. You cannot use reserved words such as `XDP_*`. In the MVP, each protocol can have at most 2 labels.

## Examples

### Basics

```bash
# Only ICMP echo requests
sudo bpf-ninja -i veth0 "eth/ipv4/icmp[type == ECHO_REQUEST]"

# Only IPv6 TCP, snaplen 256
sudo bpf-ninja -i veth0 "eth/ipv6/tcp capture headers+128"

# Observing with fexit, only what XDP dropped
sudo bpf-ninja -i veth0 --mode exit "eth/ipv4/tcp where action == XDP_DROP"
```

### Encapsulation

```bash
# TCP/443 with one optional VLAN tag
sudo bpf-ninja -i veth0 "eth/vlan?/ipv4/tcp[dport==443]"

# Either QinQ or VLAN
sudo bpf-ninja -i veth0 "eth/(vlan|qinq)/ipv4/tcp"

# MPLS stack (ended by the s-bit, IPv4 payload)
sudo bpf-ninja -i veth0 "eth/mpls+/ipv4/tcp"

# TCP port 443 inside MPLS over UDP
sudo bpf-ninja -i veth0 "eth/ipv4/udp/mpls+/ipv4/tcp[dport == 443]"

# VXLAN inner Ethernet/IP/TCP
sudo bpf-ninja -i veth0 "eth/ipv4/udp/vxlan/eth/ipv4/tcp"

# Ethernet inside Geneve, with an inner IPv4 destination
sudo bpf-ninja -i veth0 "eth/ipv4/udp/geneve/eth/ipv4[dst == 10.0.0.1]"

# GTP-U inner IP, labelled outer/inner
sudo bpf-ninja -i veth0 \
  "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.src == 0xc0a80001"

# TCP inside an ESP tunnel without encryption, SPI 0x1001
sudo bpf-ninja -i veth0 "eth/ipv4/esp[spi == 0x1001]/ipv4/tcp"
```

### Combining where and capture

```bash
# Only TCP with total_length over 100 bytes; take headers + 64 bytes
sudo bpf-ninja -i veth0 \
  "eth/ipv4/tcp where ipv4.total_length > 100 capture headers+64"

# TCP/443 or TCP/80
sudo bpf-ninja -i veth0 \
  "eth/ipv4/tcp where tcp.dport == 443 or tcp.dport == 80"
```

## Examples of type errors

These are the main error patterns the resolver and parser produce. For details, see [Kunai DSL types and operations](./dsl-types.md).

### A value does not fit the field width

```
sudo bpf-ninja -i eth0 'eth/ipv4/tcp where tcp.dport > 99999'
1:32: value 99999 does not fit in bit<16> (in arithmetic context)
```

`tcp.dport` is a `bit<16>` field, so 99999 cannot be narrowed to that width. Rewrite it as `> 65535` or use a wider field.

### An integer literal exceeds 64 bits

```
sudo bpf-ninja -i eth0 'eth/ipv6/tcp where ipv6.src == 18446744073709551616'
1:32: integer literal 18446744073709551616 exceeds 64 bits; write int<128>(18446744073709551616) for a wider value
```

A plain integer literal holds at most 64 bits. Write `int<128>(…)` or use an IPv6 literal (`::1:0:0:0:0`).

### A CIDR has host bits set

```
sudo bpf-ninja -i eth0 'eth/ipv4[src==10.0.0.5/24]/tcp'
1:15: CIDR "10.0.0.5/24" has host bits set; network would be 10.0.0.0/24
  (suggestion: 10.0.0.0/24 for the subnet, or 10.0.0.5/32 for the single host)
```

A CIDR must be a network address aligned to its boundary. Say which one you mean: `10.0.0.0/24` for a subnet match, `10.0.0.5/32` for a host match.

### Division or modulo by zero (static)

```
sudo bpf-ninja -i eth0 'eth/ipv4/tcp where tcp.dport / 0 == 1'
1:30: division by zero
```

The resolver rejects it to catch mistakes. At run time, when the divisor is 0, BPF returns `0` by default.

### An ordered comparison on Bool

```
sudo bpf-ninja -i eth0 'eth/ipv4/tcp where true < false'
1:25: ordered comparison < not allowed for Bool (Bool supports only == and !=)
```

Bool has no natural order, so `<`, `>` and the like are not allowed. Use `==` (iff) / `!=` (xor).

## Bool atoms

You can write a bool atom directly under `where` ([Kunai DSL types and operations (§5.4)](./dsl-types.md#54-intn--bool-coercion-bool-context)).

```
where true                              # always matches (same as omitting where)
where false                             # never matches
where gtp.opt.exists                    # whether the GTP-U opt block was extracted
where not tcp.options.valid             # only packets with a broken TCP option area (D-029)
# also in a bracket (positive form only): eth/ipv4/tcp[options.valid, dport == 443]
where tcp.dport                         # shorthand for tcp.dport != 0 (Int<N> -> Bool decay)
where (tcp.dport == 443) == gtp.opt.exists   # iff (both true or both false)
where (tcp.dport == 443) != gtp.opt.exists   # xor (exactly one true)
```

## Inspect the eBPF asm with `--dump-asm` as a hand test

With `--dump-asm`, bpf-ninja compiles the filter, prints the resulting eBPF instructions to stdout without loading them, and exits. You do not need `-i` / `-p`. Use it to try out expressions and see what the codegen produces.

Dumping the DSL works in the default build.
`--cbpf --dump-asm filter` and `--cbpf --dump-asm full` both require the `enable_libpcap` build; in the default build they print an error explaining this.

There are two scopes.

| Value | Scope |
|---|---|
| `--dump-asm filter` | Prints only the filter Main, Callbacks and CaptureInfo produced by kunai (DSL) or cbpfc (tcpdump). Target-agnostic ABI (R0=pkt_start, R1=pkt_end → R2=accept/reject @ filter_result) |
| `--dump-asm full` | Prints the complete tracing program: the above wrapped in the tracing program's wrapper (reading the context, copying into scratch, writing to the ringbuf, returning). Nothing is loaded, so map FDs stay as 0 placeholders, which is fine |

```bash
# DSL filter only
bpf-ninja --dump-asm filter "eth/ipv4/tcp where tcp.dport == 443"

# tcpdump filter only (cbpfc output; needs the enable_libpcap build and --cbpf)
bpf-ninja --cbpf --dump-asm filter "tcp port 443"

# Complete tracing program (its shape depends on the mode)
bpf-ninja --dump-asm full --mode entry "eth/ipv4/tcp[dport==443]"
bpf-ninja --dump-asm full --mode exit "eth/ipv4/tcp where action == XDP_DROP"

# Choose the hook (default xdp)
bpf-ninja --dump-asm filter --dump-hook tc "eth/vlan?/ipv4/tcp"
bpf-ninja --dump-asm filter --dump-hook cgroup-skb "ipv4/tcp"
```

`--dump-asm` has no target, so specify one of the 11 hook kinds with `--dump-hook` (`xdp`, `tc`, `cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `socket-filter`, `sock-ops`, `sk-skb`, `sk-msg`; default `xdp`). This lets you check locally how the hook affects filter handling. For example, `--dump-hook tc "eth/vlan/ipv4/tcp"` gives the type error explained in [VLAN tags in tc](#vlan-tags-in-tc), and `--dump-hook cgroup-skb "eth/ipv4/tcp"` prints a warning about where the chain starts.

`--dump-asm full` has no target function, so for the position of the `--mode exit` return value it shows the offset `+8` for a function with one argument as a placeholder. A real attach finds the position from the BTF of each target.

DSL parse errors and type errors go through the same path, so `--dump-asm filter` also works as a syntax and type sanity check. It prints the error to stderr before loading and exits with 1.

Resolver warnings also go to stderr as lines that start with `warning:`, as in a normal capture. For example, if you write the same protocol twice in an alternation, as in `eth/ipv4/(tcp|tcp)`, a warning that the later member never matches appears before the asm. The asm goes only to stdout, so warnings do not get mixed into pipes or diffs.

## How it works

See [What it compiles to](dsl-introduction.md#what-it-compiles-to) for what an expression compiles to and which kernels it runs on.

## References

- [Introduction to the Kunai filter DSL](./dsl-introduction.md): an overview of Kunai and a guide to the other pages
- [DSL grammar](./dsl-grammar.md): the formal EBNF and examples
- [Kunai DSL types and operations](./dsl-types.md): the type system, covering types, implicit conversions, widening, fit checks, the error catalogue
- [All bundled protocols](cli/generated/protocols.md): the list of vocabularies and fields. The definitions are in `pkg/kunai/protocols/*.p4`
- [Vocabulary authoring guide](./dsl-vocab-authoring.md): how to add a new protocol
