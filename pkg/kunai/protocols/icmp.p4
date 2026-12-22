// ICMP (IPv4) header (RFC 792, RFC 1191 §4).
//
// The 4-byte common header (type, code, checksum) is the primary `icmp_h`.
// Message-specific 4-byte words are exposed as aux headers gated on type:
//   - ECHO_REQUEST (8) -> `icmp.echo_req` (`id`, `seq`)
//   - ECHO_REPLY   (0) -> `icmp.echo_rep` (`id`, `seq`)
//   - DEST_UNREACH (3) -> `icmp.unreach`  (`unused`, `next_hop_mtu`)
//   - REDIRECT     (5) -> `icmp.redirect` (`gateway`)
//
// Other ICMP types accept after the 4-byte common header so `eth/ipv4/icmp`
// matches every ICMP packet without self-validating (spec DECISIONS D-061).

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

// Echo Request / Reply body (RFC 792): Identifier + Sequence Number.
header icmp_echo_h {
    bit<16> id;
    bit<16> seq;
}

// Destination Unreachable body with Path MTU Discovery next-hop MTU
// (RFC 792, RFC 1191 §4).
header icmp_unreach_h {
    bit<16> unused;
    bit<16> next_hop_mtu;
}

// Redirect body (RFC 792): 32-bit Gateway Internet Address.
header icmp_redirect_h {
    bit<32> gateway;
}

const bit<8> KUNAI_ICMP_IPV4_PROTOCOL = 1;
// After AH (RFC 4302), next_header names the protected protocol.
const bit<8> KUNAI_ICMP_AH_NEXT_HEADER = 1;

parser IcmpParser(packet_in pkt,
                  out icmp_h          hdr,
                  out icmp_echo_h     echo_req,
                  out icmp_echo_h     echo_rep,
                  out icmp_unreach_h  unreach,
                  out icmp_redirect_h redirect) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.type) {
            icmp_type_t.ECHO_REQUEST: parse_echo_req;
            icmp_type_t.ECHO_REPLY:   parse_echo_rep;
            icmp_type_t.DEST_UNREACH: parse_unreach;
            icmp_type_t.REDIRECT:     parse_redirect;
            default:                  accept;
        }
    }
    state parse_echo_req {
        pkt.extract(echo_req);
        transition accept;
    }
    state parse_echo_rep {
        pkt.extract(echo_rep);
        transition accept;
    }
    state parse_unreach {
        pkt.extract(unreach);
        transition accept;
    }
    state parse_redirect {
        pkt.extract(redirect);
        transition accept;
    }
}
