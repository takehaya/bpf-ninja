// ICMP (IPv4) header. MVP: fixed 4-byte common header; echo/redirect
// payloads are deferred.
header icmp_h {
    bit<8>  type;
    bit<8>  code;
    bit<16> checksum;
}

const bit<8> KUNAI_ICMP_IPV4_PROTOCOL = 1;
// After AH (RFC 4302), next_header names the protected protocol.
const bit<8> KUNAI_ICMP_AH_NEXT_HEADER = 1;

parser IcmpParser(packet_in pkt, out icmp_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
