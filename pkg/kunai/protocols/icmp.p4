// ICMP (IPv4) header. MVP: fixed 4-byte common header; echo/redirect
// payloads are deferred.

// ICMP message types (IANA ICMP Type Numbers): RFC 792 for the
// original set, RFC 950 for the address mask pair, RFC 1256 for
// router advertisement / solicitation. RFC 1122 and later documents
// deprecate some of them (source quench, information, address mask);
// they are named because they still appear on the wire.
enum bit<8> icmp_type_t {
    ECHO_REPLY        = 0,
    DEST_UNREACH      = 3,
    SOURCE_QUENCH     = 4,
    REDIRECT          = 5,
    ECHO_REQUEST      = 8,
    ROUTER_ADVERT     = 9,
    ROUTER_SOLICIT    = 10,
    TIME_EXCEEDED     = 11,
    PARAM_PROBLEM     = 12,
    TIMESTAMP_REQUEST = 13,
    TIMESTAMP_REPLY   = 14,
    INFO_REQUEST      = 15,
    INFO_REPLY        = 16,
    MASK_REQUEST      = 17,
    MASK_REPLY        = 18,
}

header icmp_h {
    icmp_type_t type;
    bit<8>      code;
    bit<16>     checksum;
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
