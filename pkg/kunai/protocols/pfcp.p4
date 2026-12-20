// PFCP (3GPP TS 29.244 §7.2.2): the N4/Sxa/Sxb control protocol
// between the 5G SMF and UPF (and the EPC CP/UP functions). Only the
// message header is modelled; the information elements that follow it
// are not parsed, so pfcp is a terminal layer.
//
// The first 4 octets are common to every message. The S flag selects
// one of two header tails:
//
//   S = 0 (node related messages): sequence number (24) + spare (8)
//   S = 1 (session related messages): SEID (64) + sequence number (24)
//         + message priority (4, meaningful when MP = 1) + spare (4)
//
// Both tails are aux headers gated on s: `pfcp.node.seq` and
// `pfcp.sess.seid` / `pfcp.sess.seq` / `pfcp.sess.priority`.

// PFCP message types (3GPP TS 29.244 §7.3, Table 7.3-1): the main node
// related messages (1-13 of the block 1-17; the session set messages
// 14-17 are left out) and the session related messages (50-57).
enum bit<8> pfcp_msg_type_t {
    HEARTBEAT_REQUEST              = 1,
    HEARTBEAT_RESPONSE             = 2,
    PFD_MGMT_REQUEST               = 3,
    PFD_MGMT_RESPONSE              = 4,
    ASSOC_SETUP_REQUEST            = 5,
    ASSOC_SETUP_RESPONSE           = 6,
    ASSOC_UPDATE_REQUEST           = 7,
    ASSOC_UPDATE_RESPONSE          = 8,
    ASSOC_RELEASE_REQUEST          = 9,
    ASSOC_RELEASE_RESPONSE         = 10,
    VERSION_NOT_SUPPORTED_RESPONSE = 11,
    NODE_REPORT_REQUEST            = 12,
    NODE_REPORT_RESPONSE           = 13,
    SESSION_ESTAB_REQUEST          = 50,
    SESSION_ESTAB_RESPONSE         = 51,
    SESSION_MOD_REQUEST            = 52,
    SESSION_MOD_RESPONSE           = 53,
    SESSION_DEL_REQUEST            = 54,
    SESSION_DEL_RESPONSE           = 55,
    SESSION_REPORT_REQUEST         = 56,
    SESSION_REPORT_RESPONSE        = 57,
}

header pfcp_h {
    bit<3>          version;
    bit<2>          spare;
    bit<1>          fo;
    bit<1>          mp;
    bit<1>          s;
    pfcp_msg_type_t msg_type;
    bit<16>         length;
}

header pfcp_node_h {
    bit<24> seq;
    bit<8>  spare;
}

header pfcp_sess_h {
    bit<64> seid;
    bit<24> seq;
    bit<4>  priority;
    bit<4>  spare;
}

// Dispatch from UDP via the IANA-assigned port 8805. A request goes to
// 8805; a response goes back to the requester's source port, which is
// 8805 in practice but is not fixed by TS 29.244, so only the
// destination port is used (as for GTP-U).
const bit<16> KUNAI_PFCP_UDP_DPORT = 8805;

parser PfcpParser(packet_in pkt,
                  out pfcp_h      hdr,
                  out pfcp_node_h node,
                  out pfcp_sess_h sess) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.s) {
            0:       parse_node;
            default: parse_sess;
        }
    }
    state parse_node {
        pkt.extract(node);
        transition accept;
    }
    state parse_sess {
        pkt.extract(sess);
        transition accept;
    }
}
