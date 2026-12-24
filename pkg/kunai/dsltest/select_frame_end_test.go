package dsltest

import (
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

const ethVocabSrc = `
header eth_h { bit<48> dst; bit<48> src; bit<16> ethertype; }
parser EthParser(packet_in pkt, out eth_h hdr) {
    state start { pkt.extract(hdr); transition accept; }
}
`

// loadVocab loads a vocabulary from .p4 sources keyed by protocol name.
func loadVocab(t *testing.T, srcs map[string]string) map[string]*vocab.ProtocolSpec {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, src := range srcs {
		fsys["vocab/"+name+".p4"] = &fstest.MapFile{Data: []byte(src)}
	}
	specs, err := vocab.Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return specs
}

// frameEndVocab loads eth plus a 2-byte foo layer (ethertype 0x88b5)
// whose parser body is fooParser.
func frameEndVocab(t *testing.T, fooParser string) map[string]*vocab.ProtocolSpec {
	t.Helper()
	return loadVocab(t, map[string]string{"eth": ethVocabSrc, "foo": `
extern ParserCounter { ParserCounter(); void set(in bit<8> value); void decrement(in bit<8> value); bool is_zero(); }
header foo_h { bit<8> n; bit<8> b; }
const bit<16> KUNAI_FOO_ETH_ETHERTYPE = 0x88b5;
` + fooParser})
}

func ethFoo(b ...byte) []byte {
	return append([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xb5}, b...)
}

// TestLookaheadSelectPastFrameEnd runs a select on a lookahead at a
// constant offset over a frame that ends at the key. The bytes past the
// frame are the previous packet's, so the 17-byte frame runs first.
func TestLookaheadSelectPastFrameEnd(t *testing.T) {
	r := NewWithVocab(t, "eth/foo", frameEndVocab(t, `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(pkt.lookahead<bit<8>>()) { 1: accept; default: reject; } }
}
`))
	r.MustMatch(t, ethFoo(0, 0, 1), "lookahead byte 1 inside the frame")
	r.MustReject(t, ethFoo(0, 0), "lookahead past the frame end, after a frame that held a 1 there")

	r24 := NewWithVocab(t, "eth/foo", frameEndVocab(t, `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(pkt.lookahead<bit<24>>()) { 0x010203: accept; default: reject; } }
}
`))
	r24.MustMatch(t, ethFoo(0, 0, 1, 2, 3, 4), "24-bit key followed by a byte")
	r24.MustMatch(t, ethFoo(0, 0, 1, 2, 3), "24-bit key that ends the frame")
	r24.MustReject(t, ethFoo(0, 0, 1, 2), "24-bit key cut short")
	r24.MustReject(t, ethFoo(0, 0, 1, 2, 4), "24-bit key with another last byte")
}

// TestCounterWalkEndsAtFrameEnd runs a walk keyed only on is_zero()
// whose region ends at the frame end: the last iteration reads no byte.
func TestCounterWalkEndsAtFrameEnd(t *testing.T) {
	r := NewWithVocab(t, "eth/foo", frameEndVocab(t, `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk  { transition select(pc.is_zero()) { true: accept; false: one; } }
    state one   { pkt.advance(16); pc.decrement(1); transition walk; }
}
`))
	r.MustMatch(t, ethFoo(2, 0, 1, 2, 3, 4), "two 2-byte steps that end the frame")
	r.MustMatch(t, ethFoo(0, 0), "an empty region at the frame end")
	r.MustMatch(t, ethFoo(2, 0, 1, 2, 3, 4, 9), "two steps and a trailing byte")
	r.MustReject(t, ethFoo(2, 0, 1, 2, 3), "the second step cut short")
}
