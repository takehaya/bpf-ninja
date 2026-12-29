// Ethernet II (DIX) header.
header eth_h {
    bit<48> dst;
    bit<48> src;
    bit<16> ethertype;
}

// These edges rely on the order in the filter. In particular,
// geneve/eth does not test protocol_type, while geneve/ipv4 and
// geneve/ipv6 have their own EtherType checks.
const bool KUNAI_ETH_MPLS_NO_CHECK   = true;
const bool KUNAI_ETH_CW_NO_CHECK     = true;
const bool KUNAI_ETH_VXLAN_NO_CHECK  = true;
const bool KUNAI_ETH_GENEVE_NO_CHECK = true;
// ERSPAN always carries the mirrored Ethernet frame.
const bool KUNAI_ETH_ERSPAN_NO_CHECK = true;

// Under NSH, next_proto 3 names Ethernet (RFC 8300 §2.2).
const bit<8> KUNAI_ETH_NSH_NEXT_PROTO = 3;

// Under GRE, protocol type 0x6558 names Transparent Ethernet Bridging
// (EoGRE / NVGRE, RFC 1701, RFC 2784).
const bit<16> KUNAI_ETH_GRE_PROTOCOL_TYPE = 0x6558;

parser EthParser(packet_in pkt, out eth_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
