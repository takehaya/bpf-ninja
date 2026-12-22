// OSPFv2 (RFC 2328 §A.3.1) and OSPFv3 (RFC 5340 §A.3.1) common header.
//
// Both versions share the leading 14 octets (`version`, `type`, `length`,
// `router_id`, `area_id`, `checksum`), modelled as the primary `ospf_h`.
// Version-specific trailers are exposed as aux headers gated on `version`:
//
//   - V2 (2): 10-octet `ospf.v2` (`au_type`, `auth`) -> 24-octet OSPFv2 header
//   - V3 (3):  2-octet `ospf.v3` (`instance_id`, `zero`) -> 16-octet OSPFv3 header
//
// OspfParser accepts only version 2 or 3, making `ospf` self-validating on
// `version` (spec DECISIONS D-066). Packet-type-specific bodies are not parsed,
// so `ospf` is a terminal layer.

// OSPF protocol versions (RFC 2328, RFC 5340).
enum bit<8> ospf_version_t {
    V2 = 2,
    V3 = 3,
}

// OSPF packet types (RFC 2328 §A.3.1, RFC 5340 §A.3.1).
enum bit<8> ospf_type_t {
    HELLO   = 1,
    DB_DESC = 2,
    LS_REQ  = 3,
    LS_UPD  = 4,
    LS_ACK  = 5,
}

header ospf_h {
    ospf_version_t version;
    ospf_type_t    type;
    bit<16>        length;
    bit<32>        router_id;
    bit<32>        area_id;
    bit<16>        checksum;
}

header ospf_v2_h {
    bit<16> au_type;
    bit<64> auth;
}

header ospf_v3_h {
    bit<8> instance_id;
    bit<8> zero;
}

// IANA IP protocol number 89 (OSPF IGP) over IPv4, IPv6, AH, and SRv6.
const bit<8> KUNAI_OSPF_IPV4_PROTOCOL    = 89;
const bit<8> KUNAI_OSPF_IPV6_NEXT_HEADER = 89;
const bit<8> KUNAI_OSPF_AH_NEXT_HEADER   = 89;
const bit<8> KUNAI_OSPF_SRV6_NEXT_HEADER = 89;

parser OspfParser(packet_in pkt,
                  out ospf_h    hdr,
                  out ospf_v2_h v2,
                  out ospf_v3_h v3) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.version) {
            ospf_version_t.V2: parse_v2;
            ospf_version_t.V3: parse_v3;
            default:           reject;
        }
    }
    state parse_v2 {
        pkt.extract(v2);
        transition accept;
    }
    state parse_v3 {
        pkt.extract(v3);
        transition accept;
    }
}
