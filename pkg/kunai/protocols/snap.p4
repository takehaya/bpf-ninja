// IEEE 802.2 SNAP — Subnetwork Access Protocol (IEEE 802, RFC 1042):
// the 5-octet extension header (24-bit OUI + 16-bit Protocol ID)
// carried inside an unnumbered LLC UI frame (DSAP = 0xAA, SSAP = 0xAA,
// Control = 0x03).
//
// When OUI is 0x000000 (ETHERNET), pid carries an IEEE 802 EtherType;
// child edges to ipv4 (0x0800), arp (0x0806), rarp (0x8035), vlan
// (0x8100), ipv6 (0x86DD), lacp (0x8809), and lldp (0x88CC) are
// declared in those protocols' files
// (`const bool KUNAI_<CHILD>_SNAP = snap.oui == 0x000000 && snap.pid == ...`).
// Other OUIs (Cisco 0x00000C, AppleTalk 0x080007) are matched with
// predicates on `oui` and `pid` (spec DECISIONS D-053).

// Well-known SNAP Organizationally Unique Identifiers (IEEE OUI registry,
// RFC 1042, pcap-filter(7)).
enum bit<24> snap_oui_t {
    ETHERNET  = 0x000000,
    CISCO     = 0x00000c,
    APPLETALK = 0x080007,
}

header snap_h {
    snap_oui_t oui;
    bit<16>    pid;
}

// IEEE 802 / RFC 1042: SNAP rides over LLC UI (DSAP = 0xAA, SSAP = 0xAA,
// Control = 0x03).
const bool KUNAI_SNAP_LLC = llc.dsap == 0xaa && llc.ssap == 0xaa && llc.ctrl == 0x03;

parser SnapParser(packet_in pkt, out snap_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
