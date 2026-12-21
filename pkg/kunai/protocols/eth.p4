// Ethernet II (DIX) header.
header eth_h {
    bit<48> dst;
    bit<48> src;
    bit<16> ethertype;
}

// Dispatch from a parent is identified by KUNAI_<SELF>_<PARENT>_<FIELD>.
// When eth has no identifying field in the parent (L2VPN-over-MPLS or
// Ethernet-over-PWE3 Control Word, VXLAN, Geneve), we declare the
// boundary as KUNAI_<SELF>_<PARENT>_NO_CHECK and rely on the user's
// explicit ordering in the one-liner DSL. KUNAI_ marks these as
// inter-layer dispatch edges.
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
