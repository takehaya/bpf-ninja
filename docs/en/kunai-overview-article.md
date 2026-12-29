# Why the Kunai vocabulary uses P4-16

Kunai stores its protocol knowledge in the vocabulary files under `pkg/kunai/protocols/*.p4`.
That knowledge covers things like the layout of the IPv4 header, or which value in which parent-protocol field selects the next protocol.
This page explains why Kunai chose a subset of P4-16 as the language for that vocabulary.
To learn how to write `.p4` files, see [Writing a custom protocol](dsl-vocab-authoring.md); to learn how they are loaded, see [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md).

## Three ways to write it

There are three ways to keep protocol knowledge in one place:

1. Hardcode it in Go as a struct per protocol, with field offsets written out by hand.
2. Write it declaratively as static YAML or JSON declaration files.
3. Borrow an existing packet description language.

Kunai chose the third: a strict subset of P4-16.
Kunai calls this subset `p4lite`.

## Why P4-16

Kunai chose P4-16 for these reasons:

- P4 is a language designed to describe packet headers. A `header` block describes the field layout, and a `parser` block describes extraction, `transition select` and variable extension headers.
- The official P4 compiler can check the syntax. `make p4c-check` passes every bundled `.p4` file through `p4test --parse-only`, and CI runs the same check when the `.p4` files or the vocabulary implementation change. As long as Kunai does not extend the P4 grammar, the vocabulary files stay valid P4-16.
- Kunai expresses declarative metadata, such as dispatch, variable trailers and option walks, through naming conventions for families of consts and through parser blocks. The consts and parser blocks are standard P4-16 syntax; Kunai gives meaning to the naming conventions and the shapes of the templates.

Consts for dispatch between layers carry the `KUNAI_` prefix: a Field dispatch is `KUNAI_<SELF>_<PARENT>_<FIELD> = <value>`, and a NoCheck dispatch is `KUNAI_<SELF>_<PARENT>_NO_CHECK = true`. Value-only consts, such as a routing_type or an option kind, and structural consts such as `<SELF>_MAX_DEPTH` have no prefix. Leaving them unprefixed keeps `KUNAI_` as a marker for dispatch edges only.

A variable trailer is written with the template `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` in a parser block. This corresponds to Mechanism 1 in [Read the Kunai compiler pipeline §6.5](dsl-walk.md#65-the-eight-vocabulary-mechanisms-from-the-generators-side).

For example, here is an excerpt from `pkg/kunai/protocols/ipv4.p4`:

```p4
header ipv4_h {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> total_length;
    /* ... */
}

// dispatch to ipv4 from Ethernet, VLAN and QinQ
const bit<16> KUNAI_IPV4_ETH_ETHERTYPE  = 0x0800;
const bit<16> KUNAI_IPV4_VLAN_ETHERTYPE = 0x0800;
const bit<16> KUNAI_IPV4_QINQ_ETHERTYPE = 0x0800;
const bool KUNAI_IPV4_MPLS_NO_CHECK = true;
const bool KUNAI_IPV4_GTP_NO_CHECK  = true;
const bool KUNAI_IPV4_UDP_NO_CHECK  = true;

// walk the option area that IHL gives, counting what remains with ParserCounter
//   - the declared NO_CHECK edges use the version == 4 check
//   - the walk state reads one option at a time and stops when the counter reaches 0 or at EOL
parser IPv4Parser(packet_in pkt,
                  out ipv4_h                  hdr,
                  out ipv4_opt_router_alert_h router_alert,
                  out ipv4_opt_rr_h           rr,
                  out ipv4_rr_addr_h[9]       addrs) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set(((bit<8>)(hdr.ihl - 5)) << 5);
        transition select(hdr.version) {
            4:       walk;
            default: reject;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _):                    accept;
            (false, IPV4_OPT_EOL):         accept;
            (false, IPV4_OPT_NOP):         parse_nop;
            (false, IPV4_OPT_RR):          parse_rr;
            (false, IPV4_OPT_ROUTER_ALERT): parse_router_alert;
            (false, _):                    reject;
        }
    }
    /* parse_nop, parse_rr and parse_router_alert are omitted */
}
```

Because the vocabulary is data, you can add a new protocol by dropping in one `.p4` file, without editing Kunai's code. When adding a protocol to this repository, also regenerate the derived files and run the checks listed in [Writing a custom protocol](dsl-vocab-authoring.md#10-tests-and-checklist).

Kunai bundles 42 protocols: eth, ipv4, ipv6, tcp, udp, icmp, icmp6, vlan, qinq, cw, mpls, gre, vxlan, geneve, gtp, srv6, esp, pfcp, sctp, arp, nsh, erspan and igmp. It also bundles ah, pim, vrrp, rarp, pppoed, pppoes, llc, snap, stp, isis, lldp, lacp and bfd. Routing, VPN and control protocols dns, wireguard, ospf, dhcp and bgp, and the transport quic, are included as well.

The child declares a constant for each parent it can follow.
For example, `KUNAI_IPV4_MPLS_NO_CHECK` allows `mpls/ipv4`, and the IPv4 parser checks the version.
The same parser cannot authorize `vxlan/ipv4`. VXLAN carries Ethernet, so write `vxlan/eth/ipv4`.
See [Bind layers to the vocabulary and select the dispatch](dsl-resolver.md#33-bind-layers-to-the-vocabulary-and-select-the-dispatch) and [Self-validation](dsl-vocab-authoring.md#62-self-validation).
