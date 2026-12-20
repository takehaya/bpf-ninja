// VRRP version 2 (RFC 3768) and version 3 (RFC 9568), and OpenBSD CARP.
// All three use IP protocol 112 and an 8-byte header with the same field
// boundaries, so one header covers them. Version 3 identifies VRRPv3,
// while VRRPv2 and OpenBSD CARP advertisements both start with 0x21
// (version 2, type 1) and cannot be told apart from the header alone.
//
// Bytes 4..5 are one 16-bit field, adver_int, because the split
// inside them differs by protocol:
//
//   VRRPv3: rsvd (4 bits) + max_adver_int (12 bits, centiseconds).
//           Read `adver_int[4:16]` for the interval (RFC 9568 §5.2.6
//           requires receivers to ignore rsvd, `adver_int[0:4]`).
//   VRRPv2: auth_type (8 bits) + adver_int (8 bits, seconds).
//           `adver_int[0:8]` and `adver_int[8:16]`; with auth_type 0
//           (no authentication) `adver_int` itself is the interval.
//   CARP:   vhid is `vrid`, advskew is `priority`, authlen is `count`,
//           demotion is `adver_int[0:8]`, and advbase is `adver_int[8:16]`.
//
// The virtual IP address list (count entries of 4 or 16 bytes), the
// VRRPv2 authentication data and the CARP counter and digest are not
// parsed (spec DECISIONS D-048). Nothing is carried inside VRRP, so
// vrrp is a terminal layer.

// VRRP packet type (RFC 3768 §5.3.2, RFC 9568 §5.2.2): advertisement
// is the only one defined.
enum bit<4> vrrp_type_t {
    ADVERTISEMENT = 1,
}

header vrrp_h {
    bit<4>      version;
    vrrp_type_t type;
    bit<8>      vrid;
    bit<8>      priority;
    bit<8>      count;
    bit<16>     adver_int;
    bit<16>     checksum;
}

// IANA protocol number 112, under IPv4, IPv6 and AH (authentication
// type 2 of RFC 2338 puts the VRRP packet behind AH).
const bit<8> KUNAI_VRRP_IPV4_PROTOCOL    = 112;
const bit<8> KUNAI_VRRP_IPV6_NEXT_HEADER = 112;
const bit<8> KUNAI_VRRP_AH_NEXT_HEADER   = 112;

parser VrrpParser(packet_in pkt, out vrrp_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
