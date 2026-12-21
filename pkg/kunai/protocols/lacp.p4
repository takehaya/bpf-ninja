// Link Aggregation Control Protocol (IEEE 802.1AX-2014 §6.4.2.2,
// formerly IEEE 802.3ad).
//
// IEEE 802.3 Slow Protocols share EtherType 0x8809 and distinguish
// protocols by the leading 1-octet subtype (0x01 LACP, 0x02 Marker,
// 0x03 OAM, 0x0A OSSP such as ESMC). LacpParser requires subtype == 0x01 and
// rejects other Slow Protocols, making lacp self-validating on subtype
// (spec DECISIONS D-059).
//
// Models the first 46 octets common to LACP v1 and v2: subtype,
// version, the 20-octet Actor Information TLV, the 20-octet Partner
// Information TLV, and the Collector Information TLV header plus
// collector_max_delay. The 12-octet Collector reserved area and the
// trailing Terminator / v2 TLVs are not parsed, and nothing is carried
// inside LACP, so lacp is a terminal layer.

// Actor and Partner State flag bit masks (IEEE 802.1AX-2014 §6.4.2.3).
// Test one with `where lacp.actor_state & SYNCHRONIZATION != 0`.
enum bit<8> lacp_state_t {
    ACTIVITY        = 0x01,
    TIMEOUT         = 0x02,
    AGGREGATION     = 0x04,
    SYNCHRONIZATION = 0x08,
    COLLECTING      = 0x10,
    DISTRIBUTING    = 0x20,
    DEFAULTED       = 0x40,
    EXPIRED         = 0x80,
}

header lacp_h {
    bit<8>       subtype;
    bit<8>       version;
    bit<8>       actor_tlv_type;
    bit<8>       actor_info_len;
    bit<16>      actor_sys_priority;
    bit<48>      actor_sys;
    bit<16>      actor_key;
    bit<16>      actor_port_priority;
    bit<16>      actor_port;
    lacp_state_t actor_state;
    bit<24>      actor_reserved;
    bit<8>       partner_tlv_type;
    bit<8>       partner_info_len;
    bit<16>      partner_sys_priority;
    bit<48>      partner_sys;
    bit<16>      partner_key;
    bit<16>      partner_port_priority;
    bit<16>      partner_port;
    lacp_state_t partner_state;
    bit<24>      partner_reserved;
    bit<8>       collector_tlv_type;
    bit<8>       collector_info_len;
    bit<16>      collector_max_delay;
}

// IEEE 802.3 Slow Protocols EtherType 0x8809 under Ethernet, VLAN,
// QinQ, and RFC 1042 SNAP (OUI 0x000000).
const bit<16> KUNAI_LACP_ETH_ETHERTYPE  = 0x8809;
const bit<16> KUNAI_LACP_VLAN_ETHERTYPE = 0x8809;
const bit<16> KUNAI_LACP_QINQ_ETHERTYPE = 0x8809;
const bool    KUNAI_LACP_SNAP           = snap.oui == 0x000000 && snap.pid == 0x8809;

// IEEE 802.3 Slow Protocols subtype 0x01 identifies LACP. Value-only
// select const (phantom parent SUBTYPE, no KUNAI_ prefix).
const bit<8> LACP_SUBTYPE_LACP = 0x01;

parser LacpParser(packet_in pkt, out lacp_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.subtype) {
            LACP_SUBTYPE_LACP: accept;
            default:           reject;
        }
    }
}
