package dsltest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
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

// The quoted datagram starts eight bytes into an ICMP error. For types
// whose parser stops at four bytes, even an IP-looking second word must
// not count as the start of a quote.
func TestQuotedIPDispatch(t *testing.T) {
	v4 := BuildEthIPv4TCP(t, 1, 2)
	v6 := BuildEthIPv6TCP(t, net.ParseIP("fc00::1"), net.ParseIP("fc00::2"), 1, 2)
	for _, tc := range []struct {
		expr                  string
		outer, inner          []byte
		accepted, short, echo []byte
	}{
		{"eth/ipv4/icmp/ipv4", bytes.Clone(v4[:34]), v4[14:], []byte{3, 5, 11, 12}, []byte{4}, []byte{0, 8}},
		{"eth/ipv6/icmp6/ipv6", bytes.Clone(v6[:54]), v6[14:], []byte{1, 2, 3, 4}, []byte{133}, []byte{128, 129}},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			r := New(t, tc.expr)
			if len(tc.outer) == 34 {
				tc.outer[23] = 1
				binary.BigEndian.PutUint16(tc.outer[16:], uint16(28+len(tc.inner)))
			} else {
				tc.outer[20] = 58
				binary.BigEndian.PutUint16(tc.outer[18:], uint16(8+len(tc.inner)))
			}
			frame := func(typ byte, word []byte) []byte {
				return bytes.Join([][]byte{tc.outer, {typ, 0, 0, 0}, word, tc.inner}, nil)
			}
			for _, typ := range tc.accepted {
				r.MustMatch(t, frame(typ, make([]byte, 4)), fmt.Sprintf("type %d, quote at byte 8", typ))
				r.MustReject(t, frame(typ, nil), fmt.Sprintf("type %d, missing second word", typ))
			}
			for _, typ := range tc.short {
				r.MustReject(t, frame(typ, tc.inner[:4]), fmt.Sprintf("type %d, parser stops at byte 4", typ))
			}
			for _, typ := range tc.echo {
				r.MustReject(t, frame(typ, make([]byte, 4)), fmt.Sprintf("type %d, echo payload", typ))
			}
		})
	}
}

func TestTunnelIPDispatch(t *testing.T) {
	v4 := BuildEthIPv4TCP(t, 1, 2)[14:]
	v6 := BuildEthIPv6TCP(t, net.ParseIP("fc00::1"), net.ParseIP("fc00::2"), 1, 2)[14:]
	for _, tc := range []struct {
		name         string
		inner, other []byte
		etherType    uint16
	}{
		{"ipv4", v4, v6, 0x0800},
		{"ipv6", v6, v4, 0x86dd},
	} {
		udp := func(port uint16, body []byte) []byte { return BuildEthIPv4UDP(t, 1234, port, body) }
		for _, parent := range []struct {
			expr  string
			frame func([]byte) []byte
		}{
			{"eth/mpls", func(ip []byte) []byte { return mcEthFrame(0x8847, append([]byte{0, 0, 1, 64}, ip...)...) }},
			{"eth/ipv4/udp", func(ip []byte) []byte { return udp(9999, ip) }},
			{"eth/ipv4/udp/gtp", func(ip []byte) []byte {
				return udp(2152, append([]byte{0x30, 255, 0, byte(len(ip)), 0, 0, 0, 1}, ip...))
			}},
		} {
			t.Run(parent.expr+"/"+tc.name, func(t *testing.T) {
				r := New(t, parent.expr+"/"+tc.name)
				r.MustMatch(t, parent.frame(tc.inner), "matching version")
				r.MustReject(t, parent.frame(tc.other), "other version")
			})
		}
		t.Run("geneve/"+tc.name, func(t *testing.T) {
			r := New(t, "eth/ipv4/udp/geneve/"+tc.name)
			frame := func(proto uint16) []byte {
				return udp(6081, append(geneveHeader(1, layers.EthernetType(proto)), tc.inner...))
			}
			r.MustMatch(t, frame(tc.etherType), "IP EtherType")
			r.MustReject(t, frame(0x6558), "Ethernet EtherType with IP-looking bytes")
		})
	}
}

func TestCompileSelfValidationNeedsDeclaration(t *testing.T) {
	const foo = `
header foo_h { bit<8> version; }
parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.version) { 1: accept; default: reject; }
    }
}
`
	undeclared := loadVocab(t, map[string]string{"eth": ethVocabSrc, "foo": foo})
	declared := loadVocab(t, map[string]string{
		"eth": ethVocabSrc,
		"foo": "const bool KUNAI_FOO_ETH_NO_CHECK = true;" + foo,
	})
	for _, expr := range []string{"eth/foo", "eth/foo?"} {
		t.Run(expr, func(t *testing.T) {
			_, err := kunai.CompileWithVocab(expr, undeclared, codegen.Capabilities{})
			if err == nil || !strings.Contains(err.Error(), `no dispatch constant for "foo" under "eth"`) {
				t.Errorf("without declaration: %v", err)
			}
			r := NewWithVocab(t, expr, declared)
			r.MustMatch(t, ethFoo(1), "version 1")
			if expr == "eth/foo?" {
				r.MustMatch(t, ethFoo(2), "skip absent foo")
			} else {
				r.MustReject(t, ethFoo(2), "wrong version")
			}
		})
	}
}
