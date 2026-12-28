package dsltest

import (
	"encoding/binary"
	"testing"
)

// TestInnerIPChecksParentField feeds frames whose outer header names TCP
// while the TCP source port starts with the bits of an IP version. The
// inner IP layer must be told by the outer header's next-protocol field,
// not by those bits; the same frames with the right number match.
func TestInnerIPChecksParentField(t *testing.T) {
	eth := func(ethertype uint16) []byte {
		return binary.BigEndian.AppendUint16([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, ethertype)
	}
	ipv4 := func(proto byte) []byte {
		h := make([]byte, 20)
		h[0], h[8], h[9] = 0x45, 64, proto
		return h
	}
	ipv6 := func(next byte) []byte {
		h := make([]byte, 40)
		h[0], h[6], h[7] = 0x60, next, 64
		return h
	}
	srh := func(next byte) []byte {
		h := make([]byte, 24) // one segment
		h[0], h[1], h[2] = next, 2, 4
		return h
	}
	// body looks like an IP header of the given version, or like TCP from
	// source port 0x4500 (17664) or 0x6000 (24576).
	body := func(first, next byte) []byte {
		b := make([]byte, 60)
		b[0], b[6], b[9] = first, next, next
		return b
	}
	frame := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	for _, tc := range []struct {
		name, expr string
		frame      func(next byte) []byte
		inner      byte // the parent's value for the inner protocol
	}{
		{"ipv4_ipv6", "eth/ipv4/ipv6", func(n byte) []byte { return frame(eth(0x0800), ipv4(n), body(0x60, 59)) }, 41},
		{"ipv6_ipv4", "eth/ipv6/ipv4", func(n byte) []byte { return frame(eth(0x86dd), ipv6(n), body(0x45, 59)) }, 4},
		{"srv6_ipv6", "eth/ipv6/srv6/ipv6", func(n byte) []byte { return frame(eth(0x86dd), ipv6(43), srh(n), body(0x60, 59)) }, 41},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New(t, tc.expr)
			if !r.Match(t, tc.frame(tc.inner)) {
				t.Errorf("%s: parent value %d: no match, want match", tc.expr, tc.inner)
			}
			if r.Match(t, tc.frame(6)) {
				t.Errorf("%s: matched a TCP segment (parent value 6)", tc.expr)
			}
		})
	}
}
