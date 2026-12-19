// AH (RFC 4302): IPsec Authentication Header. The 12-byte fixed part
// (next header, payload length, reserved, SPI, sequence number) is
// followed by the Integrity Check Value, padded to a multiple of 4
// bytes. AH does not encrypt, so the header that next_header names
// follows in the clear and the chain continues into it, in transport
// mode (tcp, udp, ...) and in tunnel mode (ipv4, ipv6).
//
// RFC 4302 §2.2: payload_len is the length of the whole AH in 32-bit
// words minus 2, so AH is (payload_len + 2) * 4 bytes and the ICV
// after the 3 fixed words is (payload_len - 1) * 4 bytes:
//
//   payload_len 1: 0-byte ICV (accepted structurally as a 12-byte AH;
//                  RFC 8221 §6 deprecates NULL authentication).
//   payload_len 4: 96-bit ICV (HMAC-SHA1-96 and others), AH is 24 bytes.
//   payload_len 0: shorter than the fixed part, rejected.
//
// The parser is permissive on alignment and does not enforce RFC 4302
// §2.2's 8-octet IPv6 length rule (odd payload_len under IPv6 is
// accepted in 4-byte units). The ICV is skipped, not extracted. The
// edges to the next header are declared in the child protocols' files
// (KUNAI_<CHILD>_AH_NEXT_HEADER). AH directly inside AH has no edge
// (spec DECISIONS D-046).
header ah_h {
    bit<8>  next_header;
    bit<8>  payload_len;
    bit<16> reserved;
    bit<32> spi;
    bit<32> seq;
}

// IANA protocol number 51, under IPv4, IPv6 and the SRH.
const bit<8> KUNAI_AH_IPV4_PROTOCOL    = 51;
const bit<8> KUNAI_AH_IPV6_NEXT_HEADER = 51;
const bit<8> KUNAI_AH_SRV6_NEXT_HEADER = 51;

parser AhParser(packet_in pkt, out ah_h hdr) {
    state start {
        pkt.extract(hdr);
        transition skip_icv;
    }
    // The ICV and its padding: (payload_len - 1) words after the fixed
    // 3. A payload_len below 1 rejects.
    state skip_icv {
        pkt.advance(((bit<32>)(hdr.payload_len - 1)) << 5);
        transition accept;
    }
}
