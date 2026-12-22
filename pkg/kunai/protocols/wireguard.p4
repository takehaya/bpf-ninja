// WireGuard protocol headers over UDP (WireGuard whitepaper §5.4).
//
// Every WireGuard message begins with the same 4-octet type+reserved prefix,
// modelled as the primary `wireguard_h`. The message-type-specific unencrypted
// header fields follow and are exposed as aux headers gated on `type`:
//
//   - HANDSHAKE_INIT (1): `wireguard.init` (`sender_index`)
//   - HANDSHAKE_RESP (2): `wireguard.resp` (`sender_index`, `receiver_index`)
//   - COOKIE_REPLY   (3): `wireguard.cookie` (`receiver_index`)
//   - TRANSPORT_DATA (4): `wireguard.data` (`receiver_index`, `counter`)
//
// WireguardParser accepts only types 1..4 and rejects all other values, making
// `wireguard` self-validating on `type` (spec DECISIONS D-065). Encrypted Noise
// payloads past these headers are not parsed, so wireguard is terminal.
//
// Endianness note: WireGuard encodes `sender_index`, `receiver_index`, and
// `counter` in little-endian wire byte order, while Kunai loads integer fields
// as big-endian. Compare exact constants byte-swapped if matching wire values.

// WireGuard message types (WireGuard §5.4.1..5.4.6).
enum bit<8> wireguard_type_t {
    HANDSHAKE_INIT = 1,
    HANDSHAKE_RESP = 2,
    COOKIE_REPLY   = 3,
    TRANSPORT_DATA = 4,
}

header wireguard_h {
    wireguard_type_t type;
    bit<24>          reserved;
}

header wireguard_init_h {
    bit<32> sender_index;
}

header wireguard_resp_h {
    bit<32> sender_index;
    bit<32> receiver_index;
}

header wireguard_cookie_h {
    bit<32> receiver_index;
}

header wireguard_data_h {
    bit<32> receiver_index;
    bit<64> counter;
}

// Default WireGuard UDP port 51820 (both directions). Any `udp/wireguard`
// chain enforces this dispatch condition; self-validation applies only when
// `wireguard` follows a parent without a `wireguard` dispatch constant (e.g.
// `mpls/wireguard`).
const bool KUNAI_WIREGUARD_UDP = udp.dport == 51820 || udp.sport == 51820;

parser WireguardParser(packet_in pkt,
                       out wireguard_h        hdr,
                       out wireguard_init_h   init,
                       out wireguard_resp_h   resp,
                       out wireguard_cookie_h cookie,
                       out wireguard_data_h   data) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.type) {
            wireguard_type_t.HANDSHAKE_INIT: parse_init;
            wireguard_type_t.HANDSHAKE_RESP: parse_resp;
            wireguard_type_t.COOKIE_REPLY:   parse_cookie;
            wireguard_type_t.TRANSPORT_DATA: parse_data;
            default:                         reject;
        }
    }
    state parse_init {
        pkt.extract(init);
        transition accept;
    }
    state parse_resp {
        pkt.extract(resp);
        transition accept;
    }
    state parse_cookie {
        pkt.extract(cookie);
        transition accept;
    }
    state parse_data {
        pkt.extract(data);
        transition accept;
    }
}
