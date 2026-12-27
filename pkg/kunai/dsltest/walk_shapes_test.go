package dsltest

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai/protocols"
)

// TestWalkShapes runs parsers whose walk reads a header behind a
// variable-length skip, walks options that carry a tail, or ends a region
// that a counter measures from where the walk enters it. Each case names
// the bytes a wrong position would take for the right ones.
func TestWalkShapes(t *testing.T) {
	const depth = "const bit<8> FOO_MAX_DEPTH = 3;"
	const options = `
header n_h { bit<8> kind; bit<8> v; }
@kunai_variable_tail[len_field=len, scale=1]
header t_h { bit<8> kind; bit<8> len; }
`
	const regionWalk = `
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 5): opt; (false, _): reject; } }
    state opt { pkt.extract(n); pc.decrement(2); transition walk; }
}
`
	const writeBack = `
header foo_h { bit<8> next; bit<8> n; }
@kunai_writeback[source=k, parent=foo.next]
header o_h { bit<8> k; }
`
	for _, tc := range []struct {
		name, expr, foo string
		frames          []selectKeyFrame
	}{
		{"stack behind a tail", "eth/foo where foo.s[1].k == 7", auxPositionTailHeaders + depth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition more; }
    state more { pkt.extract(s.next); transition select(s.last.pad) { 1: more; default: accept; } }
}
`, []selectKeyFrame{
			{"second entry", ethFoo(3, 0, 9, 9, 9, 6, 1, 7, 0), true},
			{"7 in the first entry", ethFoo(3, 0, 9, 9, 9, 7, 1, 6, 0), false},
			{"7 behind the only entry", ethFoo(3, 0, 9, 9, 9, 6, 0, 7, 0), false},
			{"7 where the entry lies without the tail", ethFoo(2, 0, 9, 9, 7, 1, 6, 0), false},
		}},
		{"stack with bytes between the entries", "eth/foo where foo.s[1].pad == 7", auxPositionHeaders + depth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: push; 6: skip; default: accept; } }
    state push { pkt.extract(s.next); transition walk; }
    state skip { pkt.advance(8); transition walk; }
}
`, []selectKeyFrame{
			{"one byte between", ethFoo(0, 0, 5, 1, 6, 5, 7, 0), true},
			{"none between", ethFoo(0, 0, 5, 1, 5, 7, 0), true},
			{"a byte in front of the first", ethFoo(0, 0, 6, 5, 1, 6, 5, 7, 0), true},
			{"one entry", ethFoo(0, 0, 5, 1, 6, 6, 7, 0), false},
			{"7 one entry size behind the first", ethFoo(0, 0, 5, 1, 6, 5, 1, 7, 0), false},
		}},
		{"counter set in the state that skips a tail", "eth/foo/bar", counterExtern + auxPositionTailHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"2 bytes of tail, 1 counted", ethFoo(2, 1, 9, 9, 9, 0x77), true},
			{"no tail", ethFoo(0, 2, 9, 9, 0x77), true},
			{"the bytes behind the tail are no count", ethFoo(2, 1, 0, 0, 0x77, 9), false},
			{"cut short", ethFoo(2, 3, 9, 9, 9, 9), false},
		}},
		{"option with a tail", "eth/foo/bar", auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out t_h t, out n_h n) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: opt; 6: nop; default: accept; } }
    state opt { pkt.extract(t); transition walk; }
    state nop { pkt.extract(n); transition walk; }
}
`, []selectKeyFrame{
			{"3 bytes of tail", ethFoo(0, 0, 5, 3, 9, 9, 9, 6, 0, 0x77), true},
			{"no tail", ethFoo(0, 0, 5, 0, 0x77), true},
			{"0x77 in the tail", ethFoo(0, 0, 5, 3, 0x77, 9, 9, 6, 0, 9), false},
			{"tail cut short", ethFoo(0, 0, 5, 3, 0x77, 9), false},
		}},
		{"option behind an option with a tail", "eth/foo where foo.n.v == 7", auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out t_h t, out n_h n) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: opt; 6: nop; default: accept; } }
    state opt { pkt.extract(t); transition walk; }
    state nop { pkt.extract(n); transition walk; }
}
`, []selectKeyFrame{
			{"behind the tail", ethFoo(0, 0, 5, 2, 9, 9, 6, 7, 0), true},
			{"in the tail", ethFoo(0, 0, 5, 2, 6, 7, 6, 9, 0), false},
		}},
		{"option of two kinds", "eth/foo where foo.n.v == 7", auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out n_h n) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: opt; 6: opt; default: accept; } }
    state opt { pkt.extract(n); transition walk; }
}
`, []selectKeyFrame{
			{"the first kind", ethFoo(0, 0, 5, 7, 0), true},
			{"the second kind", ethFoo(0, 0, 6, 7, 0), true},
			{"the last one counts", ethFoo(0, 0, 5, 7, 6, 1, 0), false},
			{"none", ethFoo(0, 0, 0, 7), false},
		}},
		{"option extracted by two states", "eth/foo where foo.n.v == 7", auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out n_h n) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: opt; 6: far; default: accept; } }
    state opt { pkt.extract(n); transition walk; }
    state far { pkt.extract(n); pkt.advance(8); transition walk; }
}
`, []selectKeyFrame{
			{"one state", ethFoo(0, 0, 5, 7, 0), true},
			{"the other", ethFoo(0, 0, 6, 7, 9, 0), true},
			{"the last one counts", ethFoo(0, 0, 6, 7, 9, 5, 1, 0), false},
		}},
		{"state that only selects on a lookahead", "eth/foo", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition check; }
    state check { transition select(pkt.lookahead<bit<8>>()) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"1", ethFoo(0, 0, 1), true},
			{"2", ethFoo(0, 0, 2), false},
			{"nothing", ethFoo(0, 0), false},
		}},
		{"state that only selects on a counter", "eth/foo", counterExtern + auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition check; }
    state check { transition select(pc.is_zero()) { true: accept; false: reject; } }
}
`, []selectKeyFrame{
			{"zero", ethFoo(0, 0), true},
			{"the region holds its byte, which is skipped", ethFoo(0, 1, 0xaa), true},
			{"the region is cut short", ethFoo(0, 2, 0xaa), false},
		}},
		{"advance by a field of an aux header", "eth/foo/bar", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); pkt.extract(o); transition skip; }
    state skip { pkt.advance(((bit<32>)(o.k - 0)) << 3); transition accept; }
}
`, []selectKeyFrame{
			{"3 bytes", ethFoo(0, 0, 3, 0, 9, 9, 9, 0x77), true},
			{"none", ethFoo(0, 0, 0, 3, 0x77), true},
			{"0x77 at h.a bytes", ethFoo(1, 1, 3, 1, 9, 0x77, 9, 9), false},
			{"cut short", ethFoo(0, 0, 3, 0, 0x77), false},
		}},
		{"region behind an advance", "eth/foo/bar", counterExtern + auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out n_h n) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.a - 0)) << 3); transition walk; }` + regionWalk, []selectKeyFrame{
			{"valid", ethFoo(1, 4, 9, 5, 1, 5, 2, 0x77), true},
			{"skipped", ethFoo(1, 4, 9, 5, 1, 6, 2, 0x77), true},
			{"0x77 where it ends without the advance", ethFoo(1, 4, 9, 5, 1, 6, 0x77, 9), false},
			{"past the frame", ethFoo(1, 4, 9, 5, 1, 0x77), false},
		}},
		{"option of a region behind an advance", "eth/foo where foo.n.v == 2", counterExtern + auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out n_h n) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.a - 0)) << 3); transition walk; }` + regionWalk, []selectKeyFrame{
			{"valid", ethFoo(1, 4, 9, 5, 1, 5, 2), true},
			{"skipped", ethFoo(1, 4, 9, 5, 2, 6, 2), false},
		}},
		{"region whose counter an earlier state decrements", "eth/foo/bar", counterExtern + auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out o_h o, out n_h n) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition mid; }
    state mid { pkt.extract(o); pc.decrement(2); transition walk; }` + regionWalk, []selectKeyFrame{
			{"4 bytes with o", ethFoo(0, 4, 1, 0, 5, 1, 0x77, 9, 9), true},
			{"0x77 at 4 bytes behind o", ethFoo(0, 4, 1, 0, 5, 1, 9, 9, 0x77), false},
			{"skipped", ethFoo(0, 4, 1, 0, 6, 1, 0x77, 9, 9), true},
			{"no room for o", ethFoo(0, 1, 1, 0, 0x77, 9, 9), false},
		}},
		{"region behind a header the counter leaves out", "eth/foo/bar", counterExtern + auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out o_h o, out n_h n) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition mid; }
    state mid { pkt.extract(o); transition walk; }` + regionWalk, []selectKeyFrame{
			{"valid", ethFoo(0, 2, 1, 0, 5, 1, 0x77), true},
			{"skipped", ethFoo(0, 2, 1, 0, 6, 1, 0x77), true},
			{"0x77 at 2 bytes behind the header", ethFoo(0, 2, 1, 0, 0x77, 9), false},
			{"past the frame", ethFoo(0, 2, 1, 0, 6), false},
		}},
		{"region behind a header the filter reads", "eth/foo where not foo.o.exists", counterExtern + auxPositionHeaders + options + `
parser F(packet_in pkt, out foo_h h, out one_h o, out n_h n) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition mid; }
    state mid { pkt.extract(o); transition walk; }` + regionWalk, []selectKeyFrame{
			{"skipped", ethFoo(0, 2, 7, 6, 1), true},
			{"valid", ethFoo(0, 2, 7, 5, 1), false},
			{"past the frame", ethFoo(0, 2, 7, 5), false},
		}},
		{"write-back without a tail", "eth/foo where foo.next == 1 and foo.o.k == 1", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"the header says 0", ethFoo(0, 0, 1), true},
			{"the header says 1", ethFoo(1, 0, 0), false},
		}},
		{"next layer by a byte written back without a tail", "eth/foo@f{1,3} where f.o.k == 7", "const bit<8> KUNAI_FOO_FOO_NEXT = 1;" + writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"the second foo", ethFoo(0, 0, 1, 0, 0, 7), true},
			{"one foo", ethFoo(1, 0, 6, 0, 0, 7), false},
			{"the only foo", ethFoo(1, 0, 7, 0, 0, 1), true},
		}},
		{"select on a byte written back without a tail", "eth/foo", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition parse_o; }
    state parse_o { pkt.extract(o); transition select(h.next) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"written back", ethFoo(0, 0, 1), true},
			{"replaced", ethFoo(1, 0, 0), false},
		}},
		{"select on a byte written back in a loop", "eth/foo", `
header foo_h { bit<8> nh; bit<8> b; }
@kunai_writeback[source=nh, parent=foo.nh]
header we_h { bit<8> kind; bit<8> nh; }
parser F(packet_in pkt, out foo_h h, out we_h[9] e, out foo_h[9] p) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: ext; 6: again; default: accept; } }
    state ext { pkt.extract(e.next); transition walk; }
    state again { pkt.extract(p.next); transition select(h.nh) { 5: walk; default: reject; } }
}
`, []selectKeyFrame{
			{"the header says 5", ethFoo(5, 0, 6, 0, 0), true},
			{"written back", ethFoo(0, 0, 5, 5, 6, 0, 0), true},
			{"replaced", ethFoo(5, 0, 5, 1, 6, 0, 0), false},
			{"the later one counts", ethFoo(0, 0, 5, 1, 5, 5, 6, 0, 0), true},
		}},
		{"start declared last", "eth/foo where foo.o.k == 7", auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state parse_o { pkt.extract(o); transition accept; }
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: parse_o; } }
}
`, []selectKeyFrame{
			{"o", ethFoo(1, 1, 9, 7, 0), true},
			{"no o", ethFoo(1, 0, 9, 7, 0), false},
		}},
		{"24-bit lookahead that ends the frame behind a tail", "eth/foo where foo.o.k == 1", auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(pkt.lookahead<bit<24>>()) { 0x010203: parse_o; default: accept; } }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"three bytes", ethFoo(1, 0, 9, 1, 2, 3), true},
			{"four bytes", ethFoo(1, 0, 9, 1, 2, 3, 4), true},
			{"two bytes", ethFoo(1, 0, 9, 1, 2), false},
		}},
		{"lookahead past the frame behind a tail", "eth/foo where not foo.o.exists", auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(pkt.lookahead<bit<16>>()) { 0x0102: parse_o; default: accept; } }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"no byte", ethFoo(1, 0, 9), true},
			{"one byte", ethFoo(1, 0, 9, 1), true},
			{"o", ethFoo(1, 0, 9, 1, 2), false},
		}},
		{"lookahead past the frame at a constant offset", "eth/foo", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(pkt.lookahead<bit<8>>()) { 1: reject; default: accept; } }
}
`, []selectKeyFrame{
			{"no byte", ethFoo(0, 0), true},
			{"1", ethFoo(0, 0, 1), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, tc.expr, tc.foo, tc.frames)
		})
	}
}

// TestQuicStatesInAnyOrder: the entry state runs first wherever the parser
// declares it.
func TestQuicStatesInAnyOrder(t *testing.T) {
	src, err := fs.ReadFile(protocols.FS, "quic.p4")
	if err != nil {
		t.Fatal(err)
	}
	const start, scid = "    state start {", "    state parse_scid {"
	i, j := strings.Index(string(src), start), strings.Index(string(src), scid)
	end := j + strings.Index(string(src[j:]), "\n    }\n") + len("\n    }\n")
	if i < 0 || j < i || end < j {
		t.Fatal("quic.p4 no longer declares parse_scid behind start")
	}
	moved := string(src[:i]) + string(src[j:end]) + string(src[i:j]) + string(src[end:])
	srcs := bundledSources(t)
	srcs["quic"] = moved
	r := NewWithVocab(t, "eth/ipv4/udp/quic where quic.scid.len == 0", loadVocab(t, srcs))
	r.MustMatch(t, BuildEthIPv4UDP(t, 4433, 443, []byte{0xc0, 0, 0, 0, 1, 0, 0}), "an empty source connection ID")
	r.MustReject(t, BuildEthIPv4UDP(t, 4433, 443, []byte{0xc0, 0, 0, 0, 1, 0, 1, 9}), "a source connection ID of one byte")
}
