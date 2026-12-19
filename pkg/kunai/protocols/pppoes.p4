// PPPoE Session stage (RFC 2516 §6): the 6-byte PPPoE header under
// ethertype 0x8864 (code is 0, session_id is the one PADS assigned),
// followed by the PPP frame. The PPP frame begins with the Protocol
// field (RFC 1661 §2), with no Address and Control bytes before it.
// The field names what the session carries, so the header ends with
// it as ppp_proto and is 8 bytes:
//
//   0x0021 IPv4, 0x0057 IPv6, 0x0281 MPLS unicast,
//   0xc021 LCP, 0xc023 PAP, 0xc223 CHAP, 0x8021 IPCP, 0x8057 IPV6CP.
//
// ppp_proto is read as the uncompressed 16 bits. RFC 2516 §7 does not
// recommend Protocol-Field-Compression; a frame that compresses the
// field to 1 byte still matches bare `eth/pppoes`, but ppp_proto reads
// the compressed byte plus the first payload byte, so child dispatch
// does not match (spec DECISIONS D-050). The edges to ipv4, ipv6 and
// mpls are declared in the child protocols' files
// (KUNAI_<CHILD>_PPPOES_PPP_PROTO). version and type are not checked.
header pppoes_h {
    bit<4>  version;
    bit<4>  type;
    bit<8>  code;
    bit<16> session_id;
    bit<16> length;
    bit<16> ppp_proto;
}

// Ethernet/VLAN/QinQ select pppoes via the ethertype.
const bit<16> KUNAI_PPPOES_ETH_ETHERTYPE  = 0x8864;
const bit<16> KUNAI_PPPOES_VLAN_ETHERTYPE = 0x8864;
const bit<16> KUNAI_PPPOES_QINQ_ETHERTYPE = 0x8864;

parser PppoesParser(packet_in pkt, out pppoes_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
