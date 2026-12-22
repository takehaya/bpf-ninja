// DNS message header over UDP (RFC 1035 §4.1.1, RFC 2535 / RFC 4035 AD/CD
// flags, RFC 2136 UPDATE, RFC 1996 NOTIFY).
//
// Models only the fixed 12-octet DNS header (`id`, flags/opcode/rcode bits, and
// section RR counts). Question and resource record names/sections past octet 12
// use variable-length label compression and are not walked; dns is terminal.
//
// UDP-only (`udp.dport == 53 || udp.sport == 53`): DNS over TCP prepends a
// 2-octet length prefix before the DNS message and is excluded so the header
// offset matches on UDP frames (spec DECISIONS D-064).

// DNS Opcode (RFC 1035 §4.1.1, RFC 1996, RFC 2136).
enum bit<4> dns_opcode_t {
    QUERY  = 0,
    IQUERY = 1,
    STATUS = 2,
    NOTIFY = 4,
    UPDATE = 5,
}

// DNS Response Code — base 4-bit header field (RFC 1035 §4.1.1).
enum bit<4> dns_rcode_t {
    NOERROR  = 0,
    FORMERR  = 1,
    SERVFAIL = 2,
    NXDOMAIN = 3,
    NOTIMP   = 4,
    REFUSED  = 5,
}

header dns_h {
    bit<16>      id;
    bit<1>       qr;
    dns_opcode_t opcode;
    bit<1>       aa;
    bit<1>       tc;
    bit<1>       rd;
    bit<1>       ra;
    bit<1>       z;
    bit<1>       ad;
    bit<1>       cd;
    dns_rcode_t  rcode;
    bit<16>      qdcount;
    bit<16>      ancount;
    bit<16>      nscount;
    bit<16>      arcount;
}

// RFC 1035: standard DNS over UDP port 53 (both requests to 53 and responses from 53).
const bool KUNAI_DNS_UDP = udp.dport == 53 || udp.sport == 53;

parser DnsParser(packet_in pkt, out dns_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
