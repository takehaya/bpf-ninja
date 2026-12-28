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
