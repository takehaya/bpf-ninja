// Bidirectional Forwarding Detection (BFD) Control packets (RFC 5880
// §4.1, RFC 5881 §4, RFC 5883 §4).
//
// Models the mandatory 24-octet BFD Control header carried over UDP
// destination port 3784 (Single-Hop, RFC 5881) or 4784 (Multihop,
// RFC 5883). BFD Echo (UDP port 3785) carries an implementation-defined
// payload per RFC 5880 §4.2 and is intentionally excluded. The optional
// variable-length Authentication section (present when flags & AUTH != 0)
// is not walked, and nothing is carried inside BFD, so bfd is a
// terminal layer (spec DECISIONS D-060).

// BFD diagnostic codes (RFC 5880 §4.1).
enum bit<5> bfd_diag_t {
    NONE                 = 0,
    TIME_EXPIRED         = 1,
    ECHO_FAILED          = 2,
    NEIGHBOR_DOWN        = 3,
    FORWARDING_RESET     = 4,
    PATH_DOWN            = 5,
    CONCAT_PATH_DOWN     = 6,
    ADMIN_DOWN           = 7,
    REV_CONCAT_PATH_DOWN = 8,
}

// BFD session state (RFC 5880 §4.1).
enum bit<2> bfd_state_t {
    ADMIN_DOWN = 0,
    DOWN       = 1,
    INIT       = 2,
    UP         = 3,
}

// BFD control flags in the low 6 bits of octet 1 (RFC 5880 §4.1):
// P (Poll) = 0x20, F (Final) = 0x10, C (CPI) = 0x08, A (Auth) = 0x04,
// D (Demand) = 0x02, M (Multipoint) = 0x01.
enum bit<6> bfd_flags_t {
    MULTIPOINT = 0x01,
    DEMAND     = 0x02,
    AUTH       = 0x04,
    CPI        = 0x08,
    FINAL      = 0x10,
    POLL       = 0x20,
}

header bfd_h {
    bit<3>      version;
    bfd_diag_t  diag;
    bfd_state_t sta;
    bfd_flags_t flags;
    bit<8>      detect_mult;
    bit<8>      length;
    bit<32>     my_disc;
    bit<32>     your_disc;
    bit<32>     desired_min_tx;
    bit<32>     required_min_rx;
    bit<32>     required_min_echo_rx;
}

// Single-Hop (3784, RFC 5881 §4) and Multihop (4784, RFC 5883 §4) BFD
// Control over UDP.
const bool KUNAI_BFD_UDP = udp.dport == 3784 || udp.dport == 4784;

parser BfdParser(packet_in pkt, out bfd_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
