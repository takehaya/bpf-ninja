// PPPoE Discovery stage (RFC 2516 §5): the 6-byte PPPoE header under
// ethertype 0x8863. code names the packet:
//
//   0x09 PADI, 0x07 PADO, 0x19 PADR, 0x65 PADS, 0xa7 PADT.
//
// session_id is 0 until PADS assigns one. The payload is a list of
// tags (16-bit type, 16-bit length, value); they are not walked,
// because a tag is skipped by a 16-bit length and p4lite advances by a
// single length byte only (spec DECISIONS D-050). version and type are
// both 1 in RFC 2516 and are not checked. Nothing is carried inside a
// discovery packet, so pppoed is a terminal layer.

// PPPoE Discovery packet codes (RFC 2516 §5).
enum bit<8> pppoed_code_t {
    PADO = 0x07,
    PADI = 0x09,
    PADR = 0x19,
    PADS = 0x65,
    PADT = 0xa7,
}

header pppoed_h {
    bit<4>        version;
    bit<4>        type;
    pppoed_code_t code;
    bit<16>       session_id;
    bit<16>       length;
}

// Ethernet/VLAN/QinQ select pppoed via the ethertype.
const bit<16> KUNAI_PPPOED_ETH_ETHERTYPE  = 0x8863;
const bit<16> KUNAI_PPPOED_VLAN_ETHERTYPE = 0x8863;
const bit<16> KUNAI_PPPOED_QINQ_ETHERTYPE = 0x8863;

parser PppoedParser(packet_in pkt, out pppoed_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
