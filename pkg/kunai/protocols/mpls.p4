// MPLS label entry (RFC 3032). Each entry is 32 bits and a stack is
// represented in the DSL via repetition (e.g. `mpls+`). The s bit
// marks the bottom of the stack; it is declared below as
// MPLS_CHAIN_END_S, and chain codegen masks it out of each consumed
// label to end the walk early (see encodeChainEndField).
header mpls_h {
    bit<20> label;
    bit<3>  tc;
    bit<1>  s;
    bit<8>  ttl;
}

// Dispatch from Ethernet via the MPLS unicast EtherType. The
// multicast variant (0x8848) is intentionally omitted from the MVP.
// MPLS rides under VLAN and QinQ with the same 0x8847 because the
// EtherType identifies the *payload* protocol, independent of the
// outer L2 carrier.
const bit<16> KUNAI_MPLS_ETH_ETHERTYPE  = 0x8847;
const bit<16> KUNAI_MPLS_VLAN_ETHERTYPE = 0x8847;
const bit<16> KUNAI_MPLS_QINQ_ETHERTYPE = 0x8847;

// Under NSH, next_proto 5 names MPLS (RFC 8300 §2.2).
const bit<8>  KUNAI_MPLS_NSH_NEXT_PROTO = 5;

// GRE and Geneve carry the MPLS unicast EtherType.
const bit<16> KUNAI_MPLS_GRE_PROTOCOL_TYPE    = 0x8847;
const bit<16> KUNAI_MPLS_GENEVE_PROTOCOL_TYPE = 0x8847;

// MPLS-in-IP (RFC 4023), including after SRv6 or AH.
const bit<8> KUNAI_MPLS_IPV4_PROTOCOL    = 137;
const bit<8> KUNAI_MPLS_IPV6_NEXT_HEADER = 137;
const bit<8> KUNAI_MPLS_SRV6_NEXT_HEADER = 137;
const bit<8> KUNAI_MPLS_AH_NEXT_HEADER   = 137;

// MPLS-in-UDP (RFC 7510).
const bit<16> KUNAI_MPLS_UDP_DPORT = 6635;

// In a PPPoE session, PPP protocol 0x0281 names MPLS unicast
// (RFC 3032 §4.3).
const bit<16> KUNAI_MPLS_PPPOES_PPP_PROTO = 0x0281;

// Stacked MPLS labels: the next label sits immediately after the
// previous one with no boundary marker. The user opts in by writing
// `mpls+` or `mpls{n,m}`. KUNAI_ marks this self-dispatch edge.
const bool KUNAI_MPLS_MPLS_NO_CHECK = true;

// Default bpf_loop iteration cap for `mpls+` / `mpls*`. Real-world
// stacks rarely exceed four; eight leaves slack for edge deployments
// without running up against the 5.17 loop limits.
const bit<8> MPLS_MAX_DEPTH = 8;

// Stack-bottom signal: when the s-bit of the just-consumed label is
// 1 the chain ends because no more labels follow. Width matches the
// header field exactly (bit<1>); chain-end codegen handles the
// sub-byte mask + shift.
const bit<1> MPLS_CHAIN_END_S = 1;

parser MplsParser(packet_in pkt, out mpls_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
