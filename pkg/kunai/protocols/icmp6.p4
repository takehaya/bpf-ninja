// ICMPv6 header (RFC 4443, RFC 4861).
//
// The 4-byte common header (type, code, checksum) is the primary `icmp6_h`.
// Message-specific fixed headers are exposed as aux headers gated on type:
//   - ECHO_REQUEST     (128) -> `icmp6.echo_req` (`id`, `seq`, 4 B)
//   - ECHO_REPLY       (129) -> `icmp6.echo_rep` (`id`, `seq`, 4 B)
//   - PACKET_TOO_BIG     (2) -> `icmp6.ptb`      (`mtu`, 4 B)
//   - PARAM_PROBLEM      (4) -> `icmp6.param`    (`pointer`, 4 B)
//   - NEIGHBOR_SOLICIT (135) -> `icmp6.ns`       (`reserved`, `target`, 20 B)
//   - NEIGHBOR_ADVERT  (136) -> `icmp6.na`       (`flags`, `reserved`, `target`, 20 B)
//   - ROUTER_ADVERT    (134) -> `icmp6.ra`       (`cur_hop_limit`, `flags`, ..., 12 B)
//
// DEST_UNREACH (1) and TIME_EXCEEDED (3) skip the unused word before
// the quoted packet. Other types accept after the common header.
// NDP options past the fixed header are not walked (spec D-062, D-073).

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

// Neighbor Advertisement flags (RFC 4861 §4.4): R/S/O bits in the first
// 3 bits of the 32-bit flags+reserved word. Test with `where icmp6.na.flags & ROUTER != 0`.
enum bit<3> icmp6_na_flags_t {
    ROUTER    = 0x4,
    SOLICITED = 0x2,
    OVERRIDE  = 0x1,
}

// Router Advertisement flags (RFC 4861 §4.2): M (Managed) and O (Other)
// config bits immediately following cur_hop_limit. Test with `where icmp6.ra.flags & MANAGED != 0`.
enum bit<2> icmp6_ra_flags_t {
    MANAGED = 0x2,
    OTHER   = 0x1,
}

header icmp6_h {
    icmp6_type_t type;
    bit<8>       code;
    bit<16>      checksum;
}

// Echo Request / Reply body (RFC 4443 §4.1, §4.2).
header icmp6_echo_h {
    bit<16> id;
    bit<16> seq;
}

// Packet Too Big body (RFC 4443 §3.2): 32-bit link MTU.
header icmp6_ptb_h {
    bit<32> mtu;
}

// Parameter Problem (RFC 4443 §3.4): byte offset into the invoking packet.
header icmp6_param_h {
    bit<32> pointer;
}

// Neighbor Solicitation body (RFC 4861 §4.3): Reserved + 128-bit Target Address.
header icmp6_ns_h {
    bit<32>  reserved;
    bit<128> target;
}

// Neighbor Advertisement body (RFC 4861 §4.4): R/S/O flags + Reserved + 128-bit Target Address.
header icmp6_na_h {
    icmp6_na_flags_t flags;
    bit<29>          reserved;
    bit<128>         target;
}

// Router Advertisement body (RFC 4861 §4.2): Cur Hop Limit, M/O flags, Router Lifetime,
// Reachable Time, Retrans Timer (NDP options past octet 16 are not parsed).
header icmp6_ra_h {
    bit<8>           cur_hop_limit;
    icmp6_ra_flags_t flags;
    bit<6>           reserved;
    bit<16>          router_lifetime;
    bit<32>          reachable_time;
    bit<32>          retrans_timer;
}

const bit<8> KUNAI_ICMP6_IPV6_NEXT_HEADER = 58;
// After SRv6 (RFC 8754) and AH (RFC 4302), next_header names the inner protocol.
const bit<8> KUNAI_ICMP6_SRV6_NEXT_HEADER = 58;
const bit<8> KUNAI_ICMP6_AH_NEXT_HEADER   = 58;

parser Icmp6Parser(packet_in pkt,
                   out icmp6_h       hdr,
                   out icmp6_echo_h  echo_req,
                   out icmp6_echo_h  echo_rep,
                   out icmp6_ptb_h   ptb,
                   out icmp6_param_h param,
                   out icmp6_ns_h    ns,
                   out icmp6_na_h    na,
                   out icmp6_ra_h    ra) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.type) {
            icmp6_type_t.ECHO_REQUEST:     parse_echo_req;
            icmp6_type_t.ECHO_REPLY:       parse_echo_rep;
            icmp6_type_t.PACKET_TOO_BIG:   parse_ptb;
            icmp6_type_t.DEST_UNREACH:     skip_unused;
            icmp6_type_t.TIME_EXCEEDED:    skip_unused;
            icmp6_type_t.PARAM_PROBLEM:    parse_param;
            icmp6_type_t.NEIGHBOR_SOLICIT: parse_ns;
            icmp6_type_t.NEIGHBOR_ADVERT:  parse_na;
            icmp6_type_t.ROUTER_ADVERT:    parse_ra;
            default:                       accept;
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
    state parse_ptb {
        pkt.extract(ptb);
        transition accept;
    }
    state skip_unused {
        pkt.advance(32);
        transition accept;
    }
    state parse_param {
        pkt.extract(param);
        transition accept;
    }
    state parse_ns {
        pkt.extract(ns);
        transition accept;
    }
    state parse_na {
        pkt.extract(na);
        transition accept;
    }
    state parse_ra {
        pkt.extract(ra);
        transition accept;
    }
}
