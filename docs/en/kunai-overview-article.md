# Why the Kunai vocabulary uses P4-16

Kunai keeps its knowledge of protocols in the vocabulary in `pkg/kunai/protocols/*.p4`.
This is knowledge such as the layout of the IPv4 header, or which value of which field of the parent protocol leads to the next protocol.
This page explains why a subset of P4-16 was chosen as the language of that vocabulary.
For how to write `.p4` files, see [Writing a custom protocol](dsl-vocab-authoring.md); for how they are loaded, see [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md).

## Three ways to write it

There are three ways to keep protocol knowledge in one place:

1. Hardcode it in Go, with a Go struct per protocol and its field offsets written out.
2. Write it declaratively in YAML or JSON, as static declaration files.
3. Borrow an existing packet description language.

Kunai chose the third: a strict subset of P4-16.
Kunai calls this subset `p4lite`.

## Why P4-16

P4-16 was chosen for these reasons:

- P4 is a language designed to describe packet headers. A `header` block describes the field layout, and a `parser` block describes extraction, `transition select` and variable extension headers.
- The official P4 compiler can check the syntax. `make p4c-check` passes every bundled `.p4` file through `p4test --parse-only`, and CI runs the same check when the `.p4` files or the vocabulary implementation change. As long as Kunai does not extend the P4 grammar, the vocabulary files stay valid P4-16.
- Declarative metadata such as dispatch, variable trailers and option walks is expressed through naming conventions for families of consts and through parser blocks. Consts for dispatch between layers carry the `KUNAI_` prefix: a Field dispatch is `KUNAI_<SELF>_<PARENT>_<FIELD> = <value>`, and a NoCheck dispatch is `KUNAI_<SELF>_<PARENT>_NO_CHECK = true`. Value-only consts, such as a routing_type or an option kind, and structural consts such as `<SELF>_MAX_DEPTH` have no prefix, which keeps `KUNAI_` as a marker for dispatch edges only. A variable trailer is written, for example, with the template `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` in a parser block, which is Mechanism 1 in [`dsl-internals.md` §6.5](dsl-internals.md#65-the-eight-vocabulary-mechanisms-from-the-generators-side). The consts and parser blocks are standard P4-16 syntax; Kunai gives meaning to the naming conventions and the shapes of the templates.

As an example, here is an excerpt from `pkg/kunai/protocols/ipv4.p4`:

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

// walk the option area that IHL gives, counting what remains with ParserCounter
//   - self-validation (version == 4): even where the parent has no Field dispatch
//     (under MPLS or GTP-U), checking version=4 allows the chain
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
There are 23 bundled protocols: eth, ipv4, ipv6, tcp, udp, icmp, icmp6, vlan, qinq, cw, mpls, gre, vxlan, geneve, gtp, srv6, esp, pfcp, sctp, arp, nsh, erspan and igmp.

Where the parent has no field that identifies the child protocol, the `transition select` in the child's parser block validates the child itself.
This is described in [Bind layers to the vocabulary and select the dispatch](dsl-internals.md#33-bind-layers-to-the-vocabulary-and-select-the-dispatch) and in the self-validation section of [Writing a custom protocol](dsl-vocab-authoring.md).
