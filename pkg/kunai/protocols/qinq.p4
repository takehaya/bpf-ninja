// IEEE 802.1ad Service VLAN (Q-in-Q). Same 4-byte shape as vlan_h; the
// distinguishing ethertype is 0x88A8 rather than 0x8100.
header qinq_h {
    bit<16> tci;
    bit<16> ethertype;
}

// QinQ is carried directly inside Ethernet (IEEE 802.1ad 0x88A8 only;
// legacy 0x9100/0x9200 TPIDs are intentionally omitted so the edge
// stays single-valued).
const bit<16> KUNAI_QINQ_ETH_ETHERTYPE = 0x88A8;

// Stacked service tags: a further 0x88A8 tag may follow a QinQ tag
// (`eth/qinq/qinq`, `qinq+`, `qinq{n,m}`) or a VLAN tag
// (`eth/vlan/qinq`).
const bit<16> KUNAI_QINQ_QINQ_ETHERTYPE = 0x88A8;
const bit<16> KUNAI_QINQ_VLAN_ETHERTYPE = 0x88A8;

parser QinqParser(packet_in pkt, out qinq_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
