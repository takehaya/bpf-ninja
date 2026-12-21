// IS-IS Intra-Domain Routing Protocol over IEEE 802.2 LLC (ISO/IEC
// 10589:2002 §9, RFC 1195).
//
// Models the 8-octet common IS-IS header shared by every PDU type
// (Hello, LSP, CSNP, PSNP). PDU-specific fixed fields and trailing TLVs
// are not parsed, so isis is a terminal layer (spec DECISIONS D-055).
//
// OSI protocols share LLC UI SAP 0xFE (DSAP = 0xFE, SSAP = 0xFE,
// Control = 0x03) and distinguish protocols by the leading ISO/IEC TR
// 9577 NLPID octet (0x81 CLNP, 0x82 ES-IS, 0x83 IS-IS). IsisParser
// requires nlpid == 0x83 and rejects anything else, making isis
// self-validating on nlpid as well.

// IS-IS PDU types in the low 5 bits of octet 5 (ISO/IEC 10589:2002 §9,
// pcap-filter(7): l1, l2, iih, lsp, snp, csnp, psnp).
enum bit<5> isis_pdu_type_t {
    L1_LAN_IIH = 15,
    L2_LAN_IIH = 16,
    PTP_IIH    = 17,
    L1_LSP     = 18,
    L2_LSP     = 20,
    L1_CSNP    = 24,
    L2_CSNP    = 25,
    L1_PSNP    = 26,
    L2_PSNP    = 27,
}

header isis_h {
    bit<8>          nlpid;
    bit<8>          hdr_len;
    bit<8>          version;
    bit<8>          id_len;
    bit<3>          reserved;
    isis_pdu_type_t pdu_type;
    bit<8>          pdu_version;
    bit<8>          reserved2;
    bit<8>          max_area_addrs;
}

// OSI network layer over IEEE 802.2 LLC Type 1 UI (DSAP = 0xFE,
// SSAP = 0xFE, Control = 0x03).
const bool KUNAI_ISIS_LLC = llc.dsap == 0xfe && llc.ssap == 0xfe && llc.ctrl == 0x03;

// ISO/IEC TR 9577 NLPID for IS-IS (0x83 = 131). Value-only select const
// (phantom parent NLPID, no KUNAI_ prefix).
const bit<8> ISIS_NLPID_ISIS = 0x83;

parser IsisParser(packet_in pkt, out isis_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.nlpid) {
            ISIS_NLPID_ISIS: accept;
            default:         reject;
        }
    }
}
