package main

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// TestSelectKeyNamesItsParameter: two parameters of one header type are two
// headers, and a select key names the one it reads.
func TestSelectKeyNamesItsParameter(t *testing.T) {
	v, err := vocab.Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(`header foo_h { bit<8> n; }
header o_h { bit<8> k; }
parser P(packet_in pkt, out foo_h h, out o_h a, out o_h b) {
    state start { pkt.extract(h); pkt.extract(a); pkt.extract(b); transition select(a.k) { 1: accept; default: reject; } }
}`)}}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := machineLean(v["foo"]), `keys := [.field "a" false 0 8]`; !strings.Contains(got, want) {
		t.Errorf("machine = %s\nwant it to contain %s", got, want)
	}
}

// TestCounterSetNamesItsParameter: a counter set reads the header it names,
// which need not be the first one of its type.
func TestCounterSetNamesItsParameter(t *testing.T) {
	v, err := vocab.Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(`extern ParserCounter { ParserCounter(); void set(in bit<8> value); void decrement(in bit<8> value); bool is_zero(); }
header foo_h { bit<8> n; }
parser P(packet_in pkt, out foo_h h, out foo_h a) {
    ParserCounter() pc;
    state start { pkt.extract(h); pkt.extract(a); pc.set((bit<8>)(a.n + 0)); transition select(pc.is_zero()) { true: accept; default: reject; } }
}`)}}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := machineLean(v["foo"]), `counters := [.set "pc" "a" `; !strings.Contains(got, want) {
		t.Errorf("machine = %s\nwant it to contain %s", got, want)
	}
}

// TestOneEdgePerParent: of a NO_CHECK constant and a field constant for one
// parent, the filter dispatches by the field; the spec reads one edge.
func TestOneEdgePerParent(t *testing.T) {
	v, err := vocab.Load(fstest.MapFS{
		"vocab/eth.p4": {Data: []byte("header eth_h { bit<8> t; }")},
		"vocab/foo.p4": {Data: []byte("const bool KUNAI_FOO_ETH_NO_CHECK = true;\nconst bit<8> KUNAI_FOO_ETH_T = 5;\nheader foo_h { bit<8> n; }")},
	}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	if got := edgesLean(v["foo"]); len(got) != 1 || !strings.Contains(got[0], ".range 5 5") {
		t.Errorf("edges = %v, want the one by t", got)
	}
}
