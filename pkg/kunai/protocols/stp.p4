// Spanning Tree Protocol BPDUs over IEEE 802.2 LLC (IEEE 802.1D-2004
// §9.3, IEEE 802.1Q-2022 §14.3).
//
// Every BPDU starts with the same 4-octet header (protocol_id, version,
// bpdu_type), modelled as the primary `stp_h`:
//
//   bpdu_type 0x00 (CONFIG): 31-octet Configuration BPDU body (35 octets
//                            in total), exposed as aux `stp.cfg`.
//   bpdu_type 0x02 (RST):    32-octet Rapid / Multiple Spanning Tree BPDU
//                            body including version_1_length (36 octets
//                            in total), exposed as aux `stp.rst`.
//   bpdu_type 0x80 (TCN):    4-octet Topology Change Notification BPDU
//                            with no body.
//
// MSTP extension fields past octet 36 are not walked. The default branch
// accepts after the 4-octet common header so stp is not self-validating
// and unknown BPDU types still match `eth/llc/stp` (spec DECISIONS D-054).
// Nothing is carried inside a BPDU, so stp is a terminal layer.

// BPDU protocol versions (IEEE 802.1D-2004 §9.3.1..9.3.3, IEEE 802.1Q §14.3).
enum bit<8> stp_version_t {
    STP  = 0x00,
    RSTP = 0x02,
    MSTP = 0x03,
    SPT  = 0x04,
}

// BPDU type codes (IEEE 802.1D-2004 §9.3).
enum bit<8> stp_bpdu_type_t {
    CONFIG = 0x00,
    RST    = 0x02,
    TCN    = 0x80,
}

// BPDU flags bit masks (IEEE 802.1D-2004 §9.3.1, §9.3.3). Test one with
// `where stp.cfg.flags & TC != 0` or `where stp.rst.flags & PROPOSAL != 0`.
enum bit<8> stp_flags_t {
    TC         = 0x01,
    PROPOSAL   = 0x02,
    LEARNING   = 0x10,
    FORWARDING = 0x20,
    AGREEMENT  = 0x40,
    TCA        = 0x80,
}

header stp_h {
    bit<16>         protocol_id;
    stp_version_t   version;
    stp_bpdu_type_t bpdu_type;
}

header stp_cfg_h {
    stp_flags_t flags;
    bit<16>     root_priority;
    bit<48>     root_mac;
    bit<32>     root_path_cost;
    bit<16>     bridge_priority;
    bit<48>     bridge_mac;
    bit<16>     port_id;
    bit<16>     message_age;
    bit<16>     max_age;
    bit<16>     hello_time;
    bit<16>     forward_delay;
}

header stp_rst_h {
    stp_flags_t flags;
    bit<16>     root_priority;
    bit<48>     root_mac;
    bit<32>     root_path_cost;
    bit<16>     bridge_priority;
    bit<48>     bridge_mac;
    bit<16>     port_id;
    bit<16>     message_age;
    bit<16>     max_age;
    bit<16>     hello_time;
    bit<16>     forward_delay;
    bit<8>      version_1_length;
}

// IEEE 802.1D-2004 §7.12.3: Bridge Spanning Tree Protocol uses LSAP 0x42
// for both DSAP and SSAP with LLC Type 1 UI (ctrl = 0x03).
const bool KUNAI_STP_LLC = llc.dsap == 0x42 && llc.ssap == 0x42 && llc.ctrl == 0x03;

parser StpParser(packet_in pkt,
                 out stp_h     hdr,
                 out stp_cfg_h cfg,
                 out stp_rst_h rst) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.bpdu_type) {
            stp_bpdu_type_t.CONFIG: parse_cfg;
            stp_bpdu_type_t.RST:    parse_rst;
            default:                accept;
        }
    }
    state parse_cfg {
        pkt.extract(cfg);
        transition accept;
    }
    state parse_rst {
        pkt.extract(rst);
        transition accept;
    }
}
