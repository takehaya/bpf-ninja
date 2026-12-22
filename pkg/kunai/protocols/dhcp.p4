// DHCPv4 / BOOTP fixed header over UDP (RFC 2131 §2, RFC 951).
//
// Models the first 44 octets through `chaddr` (`op`, `htype`, `hlen`, `hops`,
// `xid`, `secs`, `flags`, `ciaddr`, `yiaddr`, `siaddr`, `giaddr`, and the
// 16-octet `chaddr` split into the 48-bit MAC prefix `chaddr_mac` plus
// 10-octet padding `chaddr_pad1` / `chaddr_pad2`). The legacy `sname` (64 B),
// `file` (128 B), magic cookie, and trailing DHCP options are not read, keeping
// `FilterMinPrefix` compact; `dhcp` is terminal (spec DECISIONS D-067).

// BOOTP / DHCP message opcodes (RFC 2131 §2).
enum bit<8> dhcp_op_t {
    BOOTREQUEST = 1,
    BOOTREPLY   = 2,
}

// DHCP flags bit masks (RFC 2131 §2): bit 0 (0x8000) is the Broadcast flag B.
enum bit<16> dhcp_flags_t {
    BROADCAST = 0x8000,
}

header dhcp_h {
    dhcp_op_t    op;
    bit<8>       htype;
    bit<8>       hlen;
    bit<8>       hops;
    bit<32>      xid;
    bit<16>      secs;
    dhcp_flags_t flags;
    bit<32>      ciaddr;
    bit<32>      yiaddr;
    bit<32>      siaddr;
    bit<32>      giaddr;
    bit<48>      chaddr_mac;
    bit<16>      chaddr_pad1;
    bit<64>      chaddr_pad2;
}

// IANA DHCPv4 / BOOTP UDP ports: server 67, client 68.
const bool KUNAI_DHCP_UDP = udp.dport == 67 || udp.dport == 68;

parser DhcpParser(packet_in pkt, out dhcp_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
