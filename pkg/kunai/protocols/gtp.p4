// GTP-U v1 (3GPP TS 29.281): UDP-encapsulated tunnel protocol used by
// 5G UPF and earlier mobile cores. The MVP models the common form:
// fixed 8-byte header, optional 4-byte block if any of E/S/PN is set,
// and a self-referencing extension header chain terminated by
// next_ext==0.

// GTP-U message types (3GPP TS 29.281 §6.1, Table 6.1-1).
enum bit<8> gtp_msg_type_t {
    ECHO_REQUEST     = 1,
    ECHO_RESPONSE    = 2,
    ERROR_INDICATION = 26,
    END_MARKER       = 254,
    G_PDU            = 255,
}

// Next Extension Header Type values (3GPP TS 29.281 §5.2.1, Figure
// 5.2.1-3). NONE ends the chain.
enum bit<8> gtp_ext_type_t {
    NONE                  = 0,
    UDP_PORT              = 0x40,
    RAN_CONTAINER         = 0x81,
    NR_RAN_CONTAINER      = 0x84,
    PDU_SESSION_CONTAINER = 0x85,
    PDCP_PDU_NUMBER       = 0xc0,
}

header gtp_h {
    bit<3>         version;
    bit<1>         pt;
    bit<1>         reserved;
    bit<1>         e;
    bit<1>         s;
    bit<1>         pn;
    gtp_msg_type_t msg_type;
    bit<16>        length;
    bit<32>        teid;
}

// Present when any of E/S/PN is set.
header gtp_opt_h {
    bit<16>        seq;
    bit<8>         npdu;
    gtp_ext_type_t next_ext;
}

// Extension header (TS 29.281 §5.2.1): ext_length counts the whole
// header in 4-byte units, so the common 4-byte extension has
// ext_length == 1 and @kunai_variable_tail consumes the remaining
// (ext_length - 1) × 4 bytes (ext_length == 0 is malformed → reject).
// The chain terminates at next_ext == 0.
// The type of an extension is carried in the preceding next_ext
// (opt.next_ext for the first one), not in this header: ext_type
// holds the first two content bytes, e.g. PDU type and QFI of a
// PDU Session Container.
// next_ext is read at byte 3 of every extension. TS 29.281 puts it in
// the last octet, so the chain is only followed correctly through
// 4-byte extensions (ext_length == 1).
@kunai_variable_tail[len_field=ext_length, scale=4, min_total=4]
header gtp_ext_h {
    bit<8>         ext_length;
    bit<16>        ext_type;
    gtp_ext_type_t next_ext;
}

// Dispatch from UDP: GTP-U uses destination port 2152.
const bit<16> KUNAI_GTP_UDP_DPORT = 2152;

// Cap iterations of the parse_ext self-loop so the verifier accepts
// the bpf_loop call. Real frames rarely carry more than 1-2 ext
// headers; 8 leaves headroom without exploding the instruction budget.
const bit<8> GTP_MAX_DEPTH = 8;

parser GtpParser(packet_in pkt,
                   out gtp_h gtp,
                   out gtp_opt_h opt,
                   out gtp_ext_h[9] exts) {
    state start {
        pkt.extract(gtp);
        transition select(gtp.e, gtp.s, gtp.pn) {
            (0, 0, 0): accept;
            default:   parse_opt;
        }
    }
    state parse_opt {
        pkt.extract(opt);
        transition select(opt.next_ext) {
            gtp_ext_type_t.NONE: accept;
            _:                   parse_ext;
        }
    }
    state parse_ext {
        pkt.extract(exts.next);
        transition select(exts.last.next_ext) {
            gtp_ext_type_t.NONE: accept;
            _:                   parse_ext;
        }
    }
}
