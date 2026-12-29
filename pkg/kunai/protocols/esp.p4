// ESP (RFC 4303): IPsec Encapsulating Security Payload. The 8-byte
// fixed header (SPI + Sequence Number) is always plaintext, so we
// can match on it. Past byte 8 the payload is readable only when the
// SA does not encrypt (NULL encryption, RFC 2410). ipv4.p4 and
// ipv6.p4 declare that tunnel-mode case (`esp/ipv4`, `esp/ipv6`).
// ESP states neither the encryption nor the payload protocol in front
// of the payload: next_header is in the trailer. The inner IP version
// is the only check, so encrypted payloads can match by chance; select
// the SA with `esp[spi == N]` (spec D-071). The 8-byte IV of
// ENCR_NULL_AUTH_AES_GMAC (RFC 4543) is not skipped.
//
// Use case: ACL / capture for tunnel-mode ESP (`spi == 0x12345678`,
// `seq > N` etc.) — predicate work lands later when aux/primary
// fields wider than the L4 trail get first-class support.
header esp_h {
    bit<32> spi;
    bit<32> seq;
}

// IPv4 protocol number 50 / IPv6 next_header 50 (IANA assigned).
const bit<8> KUNAI_ESP_IPV4_PROTOCOL    = 50;
const bit<8> KUNAI_ESP_IPV6_NEXT_HEADER = 50;
// ESP after SRv6 (RFC 8754) and AH (RFC 4302): AH authenticates, ESP encrypts.
const bit<8> KUNAI_ESP_SRV6_NEXT_HEADER = 50;
const bit<8> KUNAI_ESP_AH_NEXT_HEADER   = 50;

// UDP encapsulation of ESP for NAT Traversal (RFC 3948 §2.1, port 4500).
// Both dport and sport are matched (symmetrical UDP/4500 flow). When UDP/4500
// also carries IKEv2 traffic with a 4-octet Non-ESP Marker of all zeroes at
// offset 0, filter ESP-only frames explicitly with `esp[spi != 0]` (spec D-063).
const bool KUNAI_ESP_UDP = udp.dport == 4500 || udp.sport == 4500;

parser EspParser(packet_in pkt, out esp_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
