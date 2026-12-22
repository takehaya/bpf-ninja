// BGP-4 message header over TCP (RFC 4271 §4.1, RFC 2918 Route Refresh).
//
// Models the 19-octet fixed BGP header (`marker` 128b, `length` 16b, `type` 8b)
// as the primary `bgp_h`, plus message-specific aux headers gated on `type`:
//
//   - OPEN         (1): `bgp.open`  (`version`, `my_as`, `hold_time`, `bgp_id`, `opt_param_len`)
//   - NOTIFICATION (3): `bgp.notif` (`error_code`, `error_subcode`)
//
// BgpParser accepts types 1..5 (`OPEN`, `UPDATE`, `NOTIFICATION`, `KEEPALIVE`,
// `ROUTE_REFRESH`) and rejects all other values, making `bgp` self-validating
// on `type` (spec DECISIONS D-068). Because Kunai inspects each TCP segment
// without TCP stream reassembly, messages split or coalesced mid-stream across
// segments rely on single-segment alignment; callers may additionally match
// `bgp[marker == ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]`. Terminal layer.

// BGP message types (RFC 4271 §4.1, RFC 2918 §3).
enum bit<8> bgp_type_t {
    OPEN          = 1,
    UPDATE        = 2,
    NOTIFICATION  = 3,
    KEEPALIVE     = 4,
    ROUTE_REFRESH = 5,
}

// BGP NOTIFICATION error codes (RFC 4271 §4.5).
enum bit<8> bgp_error_code_t {
    HEADER_ERR         = 1,
    OPEN_ERR           = 2,
    UPDATE_ERR         = 3,
    HOLD_TIMER_EXPIRED = 4,
    FSM_ERR            = 5,
    CEASE              = 6,
}

header bgp_h {
    bit<128>   marker;
    bit<16>    length;
    bgp_type_t type;
}

// BGP OPEN fixed body (RFC 4271 §4.2, 10 octets following the 19-octet header).
header bgp_open_h {
    bit<8>  version;
    bit<16> my_as;
    bit<16> hold_time;
    bit<32> bgp_id;
    bit<8>  opt_param_len;
}

// BGP NOTIFICATION header (RFC 4271 §4.5, error code + subcode).
header bgp_notif_h {
    bgp_error_code_t error_code;
    bit<8>           error_subcode;
}

// RFC 4271: BGP-4 runs over TCP port 179 (both client-initiated and server-side).
const bool KUNAI_BGP_TCP = tcp.dport == 179 || tcp.sport == 179;

parser BgpParser(packet_in pkt,
                 out bgp_h       hdr,
                 out bgp_open_h  open,
                 out bgp_notif_h notif) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.type) {
            bgp_type_t.OPEN:          parse_open;
            bgp_type_t.UPDATE:        accept;
            bgp_type_t.NOTIFICATION:  parse_notif;
            bgp_type_t.KEEPALIVE:     accept;
            bgp_type_t.ROUTE_REFRESH: accept;
            default:                  reject;
        }
    }
    state parse_open {
        pkt.extract(open);
        transition accept;
    }
    state parse_notif {
        pkt.extract(notif);
        transition accept;
    }
}
