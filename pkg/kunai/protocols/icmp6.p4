// ICMPv6 header. MVP: fixed 4-byte common header; NDP option parsing
// and echo/redirect payloads are deferred.

// ICMPv6 message types (IANA ICMPv6 Parameters): RFC 4443 for the
// error messages (1-4) and echo (128, 129), RFC 2710 for MLD
// (130-132), RFC 4861 for neighbor discovery (133-137), RFC 2894 for
// router renumbering (138), RFC 4620 for node information (139, 140),
// RFC 3122 for inverse neighbor discovery (141, 142), RFC 9777 (which
// obsoletes RFC 3810) for the MLDv2 report (143), RFC 6275 for Mobile
// IPv6 (144-147).
enum bit<8> icmp6_type_t {
    DEST_UNREACH          = 1,
    PACKET_TOO_BIG        = 2,
    TIME_EXCEEDED         = 3,
    PARAM_PROBLEM         = 4,
    ECHO_REQUEST          = 128,
    ECHO_REPLY            = 129,
    MLD_QUERY             = 130,
    MLD_REPORT            = 131,
    MLD_DONE              = 132,
    ROUTER_SOLICIT        = 133,
    ROUTER_ADVERT         = 134,
    NEIGHBOR_SOLICIT      = 135,
    NEIGHBOR_ADVERT       = 136,
    REDIRECT              = 137,
    ROUTER_RENUMBERING    = 138,
    NODE_INFO_QUERY       = 139,
    NODE_INFO_REPLY       = 140,
    INV_NEIGHBOR_SOLICIT  = 141,
    INV_NEIGHBOR_ADVERT   = 142,
    MLDV2_REPORT          = 143,
    DHAAD_REQUEST         = 144,
    DHAAD_REPLY           = 145,
    MOBILE_PREFIX_SOLICIT = 146,
    MOBILE_PREFIX_ADVERT  = 147,
}

header icmp6_h {
    icmp6_type_t type;
    bit<8>       code;
    bit<16>      checksum;
}

const bit<8> KUNAI_ICMP6_IPV6_NEXT_HEADER = 58;
// After SRv6 (RFC 8754) and AH (RFC 4302), next_header names the inner protocol.
const bit<8> KUNAI_ICMP6_SRV6_NEXT_HEADER = 58;
const bit<8> KUNAI_ICMP6_AH_NEXT_HEADER   = 58;

parser Icmp6Parser(packet_in pkt, out icmp6_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
