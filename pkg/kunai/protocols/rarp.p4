// RARP (RFC 903): Reverse ARP for IPv4 over Ethernet-style 48-bit
// hardware addresses. The packet has the ARP layout (RFC 826), 28
// bytes with 6-byte hardware and 4-byte protocol addresses, under its
// own ethertype 0x8035; oper is 3 (request reverse) or 4 (reply
// reverse).
//
// As in arp.p4, the field layout holds only when the address lengths
// are 6 and 4, so the start state rejects any other combination, and
// the hardware and protocol types are not checked (spec DECISIONS
// D-049). oper is not checked either: match a request with
// `rarp[oper == REQUEST]`.
// Nothing is carried inside RARP, so rarp is a terminal layer.

// RARP operation codes (RFC 903): request reverse and reply reverse.
enum bit<16> rarp_oper_t {
    REQUEST = 3,
    REPLY   = 4,
}

header rarp_h {
    bit<16>     htype;
    bit<16>     ptype;
    bit<8>      hlen;
    bit<8>      plen;
    rarp_oper_t oper;
    bit<48>     sha;
    bit<32>     spa;
    bit<48>     tha;
    bit<32>     tpa;
}

// Ethernet/VLAN/QinQ select rarp via the ethertype.
const bit<16> KUNAI_RARP_ETH_ETHERTYPE  = 0x8035;
const bit<16> KUNAI_RARP_VLAN_ETHERTYPE = 0x8035;
const bit<16> KUNAI_RARP_QINQ_ETHERTYPE = 0x8035;

// RFC 903 / RFC 1042: SNAP with OUI 0x000000 encapsulates EtherType 0x8035 (RARP).
const bool KUNAI_RARP_SNAP = snap.oui == 0x000000 && snap.pid == 0x8035;

parser RarpParser(packet_in pkt, out rarp_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.hlen, hdr.plen) {
            (6, 4):  accept;
            default: reject;
        }
    }
}
