// VXLAN (RFC 7348). 8-byte header carrying a 24-bit VNI; payload is
// always an Ethernet frame.

// VXLAN flags (RFC 7348 §5), as bit masks of the flags byte: I says
// the VNI is valid and is set on every VXLAN packet.
enum bit<8> vxlan_flags_t {
    I = 0x08,
}

header vxlan_h {
    vxlan_flags_t flags;
    bit<24>       reserved1;
    bit<24>       vni;
    bit<8>        reserved2;
}

// Dispatch from UDP via the IANA-assigned destination port, plus the
// Linux kernel's pre-IANA default 8472 that Cilium and flannel still
// ship as their VXLAN default. The _ALT_<NAME> suffix folds the extra
// value into the same dispatch edge (vocab/loader.go
// mergeAltDispatchConsts); the name documents where it comes from.
const bit<16> KUNAI_VXLAN_UDP_DPORT = 4789;
const bit<16> KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY = 8472;

parser VxlanParser(packet_in pkt, out vxlan_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
