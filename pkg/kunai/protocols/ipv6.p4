// IPv6 base header.
header ipv6_h {
    bit<4>   version;
    bit<8>   traffic_class;
    bit<20>  flow_label;
    bit<16>  payload_length;
    bit<8>   next_header;
    bit<8>   hop_limit;
    bit<128> src;
    bit<128> dst;
}

// Extension header (RFC 8200). The first 8 bytes of every chained
// IPv6 ext header share this fixed shape; the variable-length tail
// is `hdr_ext_len * 8` more bytes consumed by @kunai_variable_tail.
// Fragment (44) is the lone exception with hdr_ext_len always 0,
// keeping the fixed-formula valid. Preserve all eight length bits;
// the generated packet-window and scalar bounds checks reject an
// extension that exceeds the available scratch window.
// @kunai_writeback keeps ipv6.next_header in sync with the chain
// tail's next_header so the next layer's dispatch (tcp/udp/icmp6/...)
// sees the inner protocol rather than the first ext type.
@kunai_variable_tail[len_field=hdr_ext_len, scale=8, mask=0xff]
@kunai_writeback[source=next_header, parent=ipv6.next_header]
header ipv6_ext_h {
    bit<8>  next_header;
    bit<8>  hdr_ext_len;
    bit<48> _opts;
}

// Ethernet/VLAN/QinQ select ipv6 via the ethertype.
const bit<16> KUNAI_IPV6_ETH_ETHERTYPE  = 0x86DD;
const bit<16> KUNAI_IPV6_VLAN_ETHERTYPE = 0x86DD;
const bit<16> KUNAI_IPV6_QINQ_ETHERTYPE = 0x86DD;

// RFC 2464 / RFC 1042: SNAP with OUI 0x000000 encapsulates EtherType 0x86DD (IPv6).
const bool KUNAI_IPV6_SNAP = snap.oui == 0x000000 && snap.pid == 0x86DD;

// Under GRE, dispatch on the EtherType-shaped protocol_type field.
const bit<16> KUNAI_IPV6_GRE_PROTOCOL_TYPE = 0x86DD;

// Geneve identifies a direct IP payload by EtherType.
const bit<16> KUNAI_IPV6_GENEVE_PROTOCOL_TYPE = 0x86DD;

// MPLS and GTP-U carry no IP version tag. Direct IP over UDP has no
// fixed port. ESP with NULL encryption (RFC 2410) names the payload
// only in its trailer (spec D-071). Use the IP parser's version check
// on these four edges.
const bool KUNAI_IPV6_MPLS_NO_CHECK = true;
const bool KUNAI_IPV6_GTP_NO_CHECK  = true;
const bool KUNAI_IPV6_UDP_NO_CHECK  = true;
const bool KUNAI_IPV6_ESP_NO_CHECK  = true;

// These errors quote an IPv6 packet after the second word (spec D-073).
const bool KUNAI_IPV6_ICMP6 = icmp6.type == 1 || icmp6.type == 2 ||
                              icmp6.type == 3 || icmp6.type == 4;

// Under NSH, next_proto 2 names IPv6 (RFC 8300 §2.2).
const bit<8>  KUNAI_IPV6_NSH_NEXT_PROTO = 2;

// AH in tunnel mode (RFC 4302 §3.1.2): next_header 41 names the inner
// IPv6 packet.
const bit<8>  KUNAI_IPV6_AH_NEXT_HEADER = 41;

// In a PPPoE session, PPP protocol 0x0057 names IPv6 (RFC 5072).
const bit<16> KUNAI_IPV6_PPPOES_PPP_PROTO = 0x0057;

// IPv6-in-IPv6 tunneling (RFC 2473): the outer ipv6's next_header is
// 41 (IANA "IPv6"). Lets users write `eth/ipv6/ipv6/tcp` for v6-in-v6
// tunnels without resorting to a chain quantifier — each ipv6 layer
// runs its own parser machine, so ext headers on either layer are
// handled correctly.
const bit<8>  KUNAI_IPV6_IPV6_NEXT_HEADER = 41;

// IPv6-in-IPv4 tunneling (6in4, RFC 4213): the outer ipv4's protocol is 41.
const bit<8>  KUNAI_IPV6_IPV4_PROTOCOL = 41;

// SRv6 carrying IPv6 (RFC 8986): the SRH next_header is 41.
const bit<8>  KUNAI_IPV6_SRV6_NEXT_HEADER = 41;

// IPv6 extension-header next_header values (IANA protocol numbers)
// that the parser chains into ext parsing. These are value-only
// select-match consts (no inter-layer dispatch role) because their
// parent token NH is not a protocol, so they are written *without* the
// KUNAI_ prefix (KUNAI_ is reserved for dispatch edges): the loader
// folds each into the matching select arm (they dispatch to the same
// protocol's own ext walk, not to a child layer).
const bit<8>  IPV6_NH_HOP_BY_HOP = 0;  // Hop-by-Hop Options (RFC 8200)
const bit<8>  IPV6_NH_FRAGMENT   = 44; // Fragment (RFC 8200)
const bit<8>  IPV6_NH_DEST_OPTS  = 60; // Destination Options (RFC 8200)

// Bound the number of extension headers independently of their byte lengths.
// Each iteration checks the complete header against the available packet
// window; the length must never be masked down to meet this resource budget.
// The same constant is the number of IPv6 headers `ipv6+`, `ipv6*` and
// `ipv6{n,}` stand for (one parser machine per instance, at most 8).
const bit<8> IPV6_MAX_DEPTH = 4;

// The parser rejects version != 6. Under MPLS, GTP-U, UDP and ESP the
// declared NO_CHECK edges also use this test to detect absence.
// The next_header field selects extension headers.
// 0 / 44 / 60 walk into ext-chain parsing, anything else accepts the
// primary header and lets the outer chain pick the next protocol.
parser IPv6Parser(packet_in pkt,
                    out ipv6_h hdr,
                    out ipv6_ext_h[8] exts) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.version, hdr.next_header) {
            (6, IPV6_NH_HOP_BY_HOP): parse_ext;   // Hop-by-Hop options
            (6, IPV6_NH_FRAGMENT):   parse_ext;   // Fragment
            (6, IPV6_NH_DEST_OPTS):  parse_ext;   // Destination options
            (6, _):                        accept;      // any other inner protocol
            default:                       reject;      // version != 6
        }
    }
    state parse_ext {
        pkt.extract(exts.next);
        transition select(exts.last.next_header) {
            IPV6_NH_HOP_BY_HOP: parse_ext;
            IPV6_NH_FRAGMENT:   parse_ext;
            IPV6_NH_DEST_OPTS:  parse_ext;
            default:                  accept;
        }
    }
}
