// Link Layer Discovery Protocol (IEEE 802.1AB-2016 §8.4, §8.5).
//
// An LLDPDU is a sequence of Type-Length-Value (TLV) structures where
// each TLV opens with a 2-octet header: a 7-bit type and a 9-bit value
// length. IEEE 802.1AB mandates Chassis ID (1), Port ID (2), and Time
// To Live (3) in order at the start of every LLDPDU, ending with
// End Of LLDPDU (0).
//
// Only the first TLV's 2-octet header is modelled here: later TLVs
// would need a walk advancing by the 9-bit tlv_len field, whereas
// p4lite advances by a single length byte only (spec DECISIONS D-050,
// D-058). Nothing is carried inside LLDP, so lldp is a terminal layer
// and is not self-validating.

// LLDP TLV type codes (IEEE 802.1AB-2016 Table 8-1).
enum bit<7> lldp_tlv_type_t {
    END          = 0,
    CHASSIS_ID   = 1,
    PORT_ID      = 2,
    TTL          = 3,
    PORT_DESC    = 4,
    SYS_NAME     = 5,
    SYS_DESC     = 6,
    SYS_CAP      = 7,
    MGMT_ADDR    = 8,
    ORG_SPECIFIC = 127,
}

header lldp_h {
    lldp_tlv_type_t tlv_type;
    bit<9>          tlv_len;
}

// IEEE 802.1AB-2016 §7.1: EtherType 0x88CC under Ethernet, VLAN, QinQ,
// and RFC 1042 SNAP (OUI 0x000000).
const bit<16> KUNAI_LLDP_ETH_ETHERTYPE  = 0x88CC;
const bit<16> KUNAI_LLDP_VLAN_ETHERTYPE = 0x88CC;
const bit<16> KUNAI_LLDP_QINQ_ETHERTYPE = 0x88CC;
const bool    KUNAI_LLDP_SNAP           = snap.oui == 0x000000 && snap.pid == 0x88cc;

parser LldpParser(packet_in pkt, out lldp_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
