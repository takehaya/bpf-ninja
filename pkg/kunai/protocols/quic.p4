// QUIC packet header over UDP (RFC 8999, RFC 9000 §17).
//
// The first byte is the primary `quic_h`. A packet with the long header
// (`form` 1: Initial, 0-RTT, Handshake, Retry, Version Negotiation) goes on
// with the version and the two connection IDs, each behind its length byte;
// RFC 8999 fixes that layout for every version:
//
//   - `quic.long` (`version`, `dcid_len`), the destination connection ID
//     follows it
//   - `quic.dcid` (`id`), the destination connection ID when it is 8 bytes
//     long. Another length has no such header.
//   - `quic.scid` (`len`), the length of the source connection ID, behind the
//     destination one
//
// A packet with the short header (`form` 0) has none of them. Its destination
// connection ID has no length on the wire, so the parser stops after the
// first byte. The source connection ID is not exposed: a parser that extracts
// it would reject a packet cut inside it. quic is terminal: what follows the
// connection IDs is encrypted or depends on the version.
//
// `long_type` is the raw value of the two type bits. It names a packet type
// only in a long header whose version defines it. QUIC v1 numbers the types
// 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry; v2 (RFC 9369) numbers them 1, 2,
// 3, 0. Match the version with it. Version Negotiation (version 0) has no
// type: a server sets the bits to any value.
//
// `protected` is the raw value of the low four bits. Header protection hides
// them in Initial, 0-RTT and Handshake packets. Version Negotiation and Retry
// packets have no header protection and leave the bits unused. In a short
// header it covers the low five bits: these four and the last of `long_type`.
//
// The parser does not check the `fixed` bit, which endpoints may clear
// (RFC 9287), so quic is not self-validating.

enum bit<1> quic_form_t {
    SHORT = 0,
    LONG  = 1,
}

header quic_h {
    quic_form_t form;
    bit<1>      fixed;
    bit<2>      long_type;
    bit<4>      protected;
}

header quic_long_h {
    bit<32> version;
    bit<8>  dcid_len;
}

header quic_dcid_h {
    bit<64> id;
}

header quic_scid_h {
    bit<8> len;
}

// Default UDP port 443, both directions.
const bool KUNAI_QUIC_UDP = udp.dport == 443 || udp.sport == 443;

parser QuicParser(packet_in pkt,
                  out quic_h      hdr,
                  out quic_long_h long,
                  out quic_dcid_h dcid,
                  out quic_scid_h scid) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.form) {
            quic_form_t.LONG: parse_long;
            default:          accept;
        }
    }
    state parse_long {
        pkt.extract(long);
        transition select(long.dcid_len) {
            8:       parse_dcid;
            default: skip_dcid;
        }
    }
    state parse_dcid {
        pkt.extract(dcid);
        transition parse_scid;
    }
    state skip_dcid {
        pkt.advance(((bit<32>)(long.dcid_len - 0)) << 3);
        transition parse_scid;
    }
    state parse_scid {
        pkt.extract(scid);
        transition accept;
    }
}
