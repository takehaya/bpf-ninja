// PIM version 2 (RFC 7761 §4.9). Every message starts with the same
// 4 bytes: version, type, reserved and checksum:
//
//   0 Hello, 1 Register, 2 Register-Stop, 3 Join/Prune, 4 Bootstrap,
//   5 Assert, 6 Graft, 7 Graft-Ack, 8 Candidate-RP-Advertisement.
//
// The message body differs by type and is built from encoded
// addresses whose length depends on the address family, so it is not
// parsed (spec DECISIONS D-047). The version is not checked. The
// packet a Register carries is not reached, so pim is a terminal
// layer.

// PIM message types (RFC 7761 §4.9).
enum bit<4> pim_type_t {
    HELLO         = 0,
    REGISTER      = 1,
    REGISTER_STOP = 2,
    JOIN_PRUNE    = 3,
    BOOTSTRAP     = 4,
    ASSERT        = 5,
    GRAFT         = 6,
    GRAFT_ACK     = 7,
    CRP_ADVERT    = 8,
}

header pim_h {
    bit<4>     version;
    pim_type_t type;
    bit<8>     reserved;
    bit<16>    checksum;
}

// IANA protocol number 103, under IPv4, IPv6, the SRH and AH.
const bit<8> KUNAI_PIM_IPV4_PROTOCOL    = 103;
const bit<8> KUNAI_PIM_IPV6_NEXT_HEADER = 103;
const bit<8> KUNAI_PIM_SRV6_NEXT_HEADER = 103;
const bit<8> KUNAI_PIM_AH_NEXT_HEADER   = 103;

parser PimParser(packet_in pkt, out pim_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
