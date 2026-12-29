// IEEE 802.2 Logical Link Control (ISO/IEC 802.2 / ISO/IEC 8802-2) over
// IEEE 802.3 length-framed Ethernet (length <= 1500 / 0x05DC).
//
// Models the 3-octet common header (DSAP, SSAP, first Control octet).
// All bundled child layers over LLC (ipv4, snap, stp, isis) use Unnumbered
// Information (UI, ctrl == 0x03), whose header is 3 octets. I-format
// ((ctrl & 0x01) == 0) and S-format ((ctrl & 0x03) == 0x01) frames carry
// a second control octet after ctrl; that octet is not extracted (spec
// DECISIONS D-052).
//
// Novell NetWare raw 802.3 frames place an IPX header (starting with
// checksum 0xFFFF) directly after the 802.3 length field with no 802.2
// header. Matching libpcap's `llc` primitive, LlcParser rejects
// (dsap, ssap) == (0xFF, 0xFF). The default branch accepts, so llc is
// not self-validating.

// Well-known IEEE 802 Service Access Points (IEEE 802 Numbers).
enum bit<8> llc_sap_t {
    NULL    = 0x00,
    STP     = 0x42,
    SNAP    = 0xaa,
    IPX     = 0xe0,
    NETBIOS = 0xf0,
    OSI     = 0xfe,
    GLOBAL  = 0xff,
}

// First control octet PDU codes (ISO/IEC 8802-2 §5.2; pcap-filter(7)):
// supervisory S-format codes (test with `where llc.ctrl & 0x0f == RR`)
// and unnumbered U-format codes with P/F = 0 (test with
// `where llc.ctrl & 0xef == UI` to ignore P/F = 0x10).
enum bit<8> llc_ctrl_t {
    RR    = 0x01,
    UI    = 0x03,
    RNR   = 0x05,
    REJ   = 0x09,
    DISC  = 0x43,
    UA    = 0x63,
    SABME = 0x6f,
    FRMR  = 0x87,
    XID   = 0xaf,
    TEST  = 0xe3,
}

header llc_h {
    llc_sap_t  dsap;
    llc_sap_t  ssap;
    llc_ctrl_t ctrl;
}

// IEEE 802.3 length field (0..1500 / 0x05DC) under Ethernet, VLAN, and QinQ.
const bool KUNAI_LLC_ETH  = eth.ethertype <= 0x05DC;
const bool KUNAI_LLC_VLAN = vlan.ethertype <= 0x05DC;
const bool KUNAI_LLC_QINQ = qinq.ethertype <= 0x05DC;

// Novell raw 802.3 marker (IPX checksum 0xFFFF in place of DSAP/SSAP).
const tuple<llc_sap_t, llc_sap_t> LLC_RAW_802_3 = { llc_sap_t.GLOBAL, llc_sap_t.GLOBAL };

parser LlcParser(packet_in pkt, out llc_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.dsap, hdr.ssap) {
            LLC_RAW_802_3: reject;
            default:       accept;
        }
    }
}
