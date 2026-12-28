package dsltest

import (
	"bytes"
	"io/fs"
	"slices"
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
	const counted = counterExtern + `
header foo_h { bit<8> next; bit<8> n; }
header o_h { bit<8> k; }
`
	const skipByLength = `
    state parse_a { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`
	const twoKinds = `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 2: parse_o; 3: parse_o; default: accept; } }
    state parse_o { pkt.extract(o); transition walk; }
}
`
	const ownerOfTwoKinds = `
header a_h { bit<8> kind; bit<8> length; }
parser F(packet_in pkt, out foo_h h, out a_h a, out o_h[4] blocks) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): parse_a; (false, 3): parse_a; (false, _): reject; } }
    state parse_a { pkt.extract(a); pc.decrement(a.length); pkt.advance(((bit<32>)(a.length - 2)) << 3); transition walk; }
}
`
	const onePerByte = `
const bit<8> FOO_MAX_DEPTH = 1;
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 9): reject; (false, _): push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`
	const countedPush = `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`
	const kindV = `
header foo_h { bit<8> next; bit<8> n; }
header a_h { bit<8> k; bit<8> v; }
header b_h { bit<8> k; bit<8> v; }
header o_h { bit<8> k; }
`
	const twoLoops = `
parser F(packet_in pkt, out foo_h h, out a_h a, out b_h b) {
    state start { pkt.extract(h); transition select(h.next) { 0: walk; default: other; } }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: parse_a; 2: parse_a; 0: accept; default: skip; } }
    state parse_a { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state skip { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state other { transition select(pkt.lookahead<bit<8>>()) { 3: parse_b; 1: step; 2: step; default: accept; } }
    state parse_b { pkt.extract(b); transition other; }
    state step { pkt.advance(16); transition other; }
}
`
	const shortOption = `
header r_h { bit<8> kind; bit<8> length; bit<32> v; }
header w_h { bit<8> kind; bit<8> length; bit<128> v; }
parser F(packet_in pkt, out foo_h h, out r_h r, out w_h w) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: parse_r; 2: parse_w; default: accept; } }
    state parse_r { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state parse_w { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`
	const wideKindOwner = `
header a_h { bit<16> kind; bit<8> length; }
parser F(packet_in pkt, out foo_h h, out a_h a, out o_h[4] blocks) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<16>>()) { 0x0100: parse_a; 0x0104: parse_a; default: accept; } }
    state parse_a { pkt.extract(a); pkt.advance(((bit<32>)(a.length - 3)) << 3); transition walk; }
}
`
	const regionToReject = counterExtern + `
header foo_h { bit<8> n; }
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: reject; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`
	regionOfRejects := strings.Replace(regionToReject, "false: step;", "false: reject;", 1)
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
		{"advance-only option of two kinds", "eth/foo where foo.a.length == 2", counted + `
header a_h { bit<8> kind; bit<8> length; }
parser F(packet_in pkt, out foo_h h, out a_h a) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): parse_a; (false, 3): parse_a; (false, _): reject; } }` + skipByLength, []selectKeyFrame{
			{"the first kind", ethFoo(0, 2, 2, 2), true},
			{"the second kind", ethFoo(0, 2, 3, 2), true},
			{"the last one counts", ethFoo(0, 5, 2, 2, 3, 3, 2), false},
			{"the last one counts, the other way round", ethFoo(0, 5, 3, 3, 2, 2, 2), true},
			{"none", ethFoo(0, 0, 2, 2), false},
			{"a fault behind it", ethFoo(0, 3, 2, 2, 9), false},
		}},
		{"advance-only option that is also the default", "eth/foo where foo.options.A.length == 2", counted + `
header a_h { bit<8> kind; bit<8> length; }
parser F(packet_in pkt, out foo_h h, out a_h a) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): parse_a; (false, _): parse_a; } }` + skipByLength, []selectKeyFrame{
			{"its kind", ethFoo(0, 2, 2, 2), true},
			{"another kind is no a", ethFoo(0, 2, 3, 2), false},
			{"another kind behind it", ethFoo(0, 5, 2, 2, 3, 3, 9), true},
		}},
		{"two advance-only options, one of two kinds", "eth/foo where foo.options.A.length == 2 and foo.options.B.length == 3", counted + `
header a_h { bit<8> kind; bit<8> length; }
parser F(packet_in pkt, out foo_h h, out a_h a, out a_h b) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): parse_a; (false, 3): parse_a; (false, 4): parse_b; (false, _): reject; } }
    state parse_b { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }` + skipByLength, []selectKeyFrame{
			{"the first kind", ethFoo(0, 5, 2, 2, 4, 3, 9), true},
			{"the second kind", ethFoo(0, 5, 4, 3, 9, 3, 2), true},
			{"a later a", ethFoo(0, 8, 2, 2, 4, 3, 9, 3, 3, 9), false},
			{"no b", ethFoo(0, 2, 2, 2), false},
		}},
		{"stack in an advance-only option of two kinds", "eth/foo where foo.options.A.blocks[1].k == 7", counted + `
header a_h { bit<8> kind; bit<8> length; }
parser F(packet_in pkt, out foo_h h, out a_h a, out o_h[4] blocks) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): parse_a; (false, 3): parse_a; (false, _): reject; } }` + skipByLength, []selectKeyFrame{
			{"the first kind", ethFoo(0, 4, 2, 4, 6, 7), true},
			{"the second kind", ethFoo(0, 4, 3, 4, 6, 7), true},
			{"one block", ethFoo(0, 4, 3, 3, 6, 7), false},
		}},
		{"extracted option of two kinds by its option name", "eth/foo where foo.options.O.k == 2", counted + twoKinds, []selectKeyFrame{
			{"the first kind", ethFoo(0, 0, 2, 0), true},
			{"the second kind", ethFoo(0, 0, 3, 0), false},
			{"the last one counts", ethFoo(0, 0, 3, 2, 0), true},
			{"none", ethFoo(0, 0, 0, 2), false},
		}},
		{"presence of an extracted option of two kinds", "eth/foo where foo.options.O.exists", counted + twoKinds, []selectKeyFrame{
			{"the second kind", ethFoo(0, 0, 3, 0), true},
			{"none", ethFoo(0, 0, 0, 2), false},
		}},
		{"bracket on an extracted option of two kinds", "eth/foo[options.O.k == 3]", counted + twoKinds, []selectKeyFrame{
			{"the second kind", ethFoo(0, 0, 3, 0), true},
			{"the first kind", ethFoo(0, 0, 2, 0), false},
			{"none", ethFoo(0, 0, 0, 3), false},
		}},
		{"stack in an extracted option of two kinds", "eth/foo where foo.options.a.blocks[0].k == 7", counted + ownerOfTwoKinds, []selectKeyFrame{
			{"the first kind", ethFoo(0, 3, 2, 3, 7), true},
			{"the second kind", ethFoo(0, 3, 3, 3, 7), true},
			{"no block", ethFoo(0, 2, 2, 2, 7), false},
			{"the last option counts", ethFoo(0, 6, 2, 3, 7, 3, 3, 6), false},
		}},
		{"any over a stack in an extracted option of two kinds", "eth/foo where any(foo.options.a.blocks.k == 7)", counted + ownerOfTwoKinds, []selectKeyFrame{
			{"the second block", ethFoo(0, 4, 3, 4, 6, 7), true},
			{"behind the only block", ethFoo(0, 4, 3, 3, 6, 7), false},
			{"no option", ethFoo(0, 0, 3, 3, 7), false},
		}},
		{"bracket on a stack in an extracted option of two kinds", "eth/foo[options.a.blocks[1].k == 7]", counted + ownerOfTwoKinds, []selectKeyFrame{
			{"the second block", ethFoo(0, 4, 3, 4, 6, 7), true},
			{"one block", ethFoo(0, 4, 3, 3, 6, 7), false},
		}},
		{"region of one more byte than a field says", "eth/foo", counted + `
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 1)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): step; (false, _): reject; } }
    state step { pc.decrement(1); pkt.advance(8); transition walk; }
}
`, []selectKeyFrame{
			{"one byte short", ethFoo(0, 0), false},
			{"all of it", ethFoo(0, 0, 9), true},
			{"two of three", ethFoo(0, 2, 2, 2), false},
			{"three of three", ethFoo(0, 2, 2, 2, 2), true},
		}},
		{"next layer behind a region of one more byte than a field says", "eth/foo/bar", counted + `
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 1)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): step; (false, _): reject; } }
    state step { pc.decrement(1); pkt.advance(8); transition walk; }
}
`, []selectKeyFrame{
			{"behind it", ethFoo(0, 1, 2, 2, 0x77), true},
			{"in it", ethFoo(0, 1, 2, 0x77, 9), false},
		}},
		{"fault in a region of one more byte than a field says", "eth/foo@f{2} where f.n == 1", counterExtern + "const bit<8> KUNAI_FOO_FOO_NEXT = 1;" + writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 1)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): step; (false, _): reject; } }
    state step { pkt.extract(o); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"the second foo behind the region", ethFoo(1, 1, 2, 9, 0, 1, 2, 2), true},
			{"one byte early", ethFoo(1, 1, 2, 9, 1, 0, 2, 2), false},
		}},
		{"walk that the depth limit ends inside a region", "eth/foo where foo.s[2].k == 7", counted + onePerByte, []selectKeyFrame{
			{"two of three entries pushed", ethFoo(2, 3, 1, 1, 7), false},
		}},
		{"runtime index past the entries of a walk that the depth limit ends", "eth/foo where foo.s[foo.next].k == 7", counted + onePerByte, []selectKeyFrame{
			{"entry 2", ethFoo(2, 3, 1, 1, 7), false},
			{"entry 1", ethFoo(1, 3, 1, 7, 1), true},
		}},
		{"any over a walk that the depth limit or an end marker ends", "eth/foo where any(foo.s.k == 7)", counted + onePerByte, []selectKeyFrame{
			{"behind the last entry", ethFoo(2, 3, 1, 1, 7), false},
			{"behind the end marker", ethFoo(2, 3, 1, 0, 7), false},
			{"the last entry", ethFoo(2, 3, 1, 7, 1), true},
		}},
		{"all over a walk that the depth limit or an end marker ends", "eth/foo where all(foo.s.k == 1)", counted + onePerByte, []selectKeyFrame{
			{"behind the last entry", ethFoo(2, 3, 1, 1, 7), true},
			{"behind the end marker", ethFoo(2, 3, 1, 0, 7), true},
			{"the last entry", ethFoo(2, 3, 1, 7, 1), false},
		}},
		{"walk that pushes what its counter says", "eth/foo where all(foo.s.k == 1)", counted + "const bit<8> FOO_MAX_DEPTH = 4;" + countedPush, []selectKeyFrame{
			{"every entry", ethFoo(0, 2, 1, 1, 7), true},
			{"the last entry", ethFoo(0, 2, 1, 7, 1), false},
			{"more than the stack holds", ethFoo(0, 5, 1, 1, 1, 1, 1), false},
			{"past the frame", ethFoo(0, 3, 1, 1), false},
		}},
		{"walk that the depth limit ends short of its counter", "eth/foo where any(foo.s.k == 7)", counted + "const bit<8> FOO_MAX_DEPTH = 2;" + countedPush, []selectKeyFrame{
			{"the third entry", ethFoo(0, 4, 1, 1, 7, 1), true},
			{"behind it", ethFoo(0, 4, 1, 1, 1, 7), false},
		}},
		{"counted walk that some packets skip", "eth/foo where foo.s[0].k == 7", counted + "const bit<8> FOO_MAX_DEPTH = 3;" + `
header e_h { bit<8> k; bit<8> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out e_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition select(h.next) { 0: accept; default: walk; } }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"walked", ethFoo(1, 1, 7, 0), true},
			{"skipped", ethFoo(0, 1, 7, 0), false},
		}},
		{"counted walk that some packets skip, and the next layer", "eth/foo/bar", counted + "const bit<8> FOO_MAX_DEPTH = 3;" + `
header e_h { bit<8> k; bit<8> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out e_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition select(h.next) { 0: accept; default: walk; } }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"walked", ethFoo(1, 1, 7, 0, 0x77), true},
			{"skipped", ethFoo(0, 1, 0x77, 0, 9), true},
			{"skipped, 0x77 where the walk would end", ethFoo(0, 1, 9, 0, 0x77), false},
		}},
		{"counted walk with an end marker", "eth/foo where any(foo.s.v == 7)", counted + "const bit<8> FOO_MAX_DEPTH = 3;" + `
header e_h { bit<8> k; bit<8> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out e_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, _): push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"in front of the marker", ethFoo(0, 3, 1, 7, 0, 0, 1, 1), true},
			{"behind it", ethFoo(0, 3, 1, 1, 0, 0, 1, 7), false},
		}},
		{"counted walk that refuses an entry", "eth/foo", counted + "const bit<8> FOO_MAX_DEPTH = 3;" + `
header e_h { bit<8> k; bit<8> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out e_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition select(s.last.k) { 1: walk; default: reject; } }
}
`, []selectKeyFrame{
			{"none refused", ethFoo(0, 2, 1, 0, 1, 0), true},
			{"the second", ethFoo(0, 2, 1, 0, 9, 0), false},
		}},
		{"counted walk over entries with a tail", "eth/foo where foo.s[1].k == 7", counted + "const bit<8> FOO_MAX_DEPTH = 3;" + `
@kunai_variable_tail[len_field=v, scale=1]
header e_h { bit<8> k; bit<8> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out e_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"behind the tail", ethFoo(0, 2, 1, 1, 9, 7, 0), true},
			{"in the tail", ethFoo(0, 2, 1, 1, 7, 9, 0), false},
			{"one entry", ethFoo(0, 1, 1, 1, 9, 7, 0), false},
		}},
		{"next layer behind counted entries with a tail", "eth/foo/bar", counted + "const bit<8> FOO_MAX_DEPTH = 3;" + `
@kunai_variable_tail[len_field=v, scale=1]
header e_h { bit<8> k; bit<8> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out e_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"behind the tail", ethFoo(0, 1, 1, 1, 9, 0x77), true},
			{"in the tail", ethFoo(0, 1, 1, 1, 0x77, 9), false},
		}},
		{"counter set and changed before the walk", "eth/foo where foo.s[1].k == 7", counted + "const bit<8> FOO_MAX_DEPTH = 3;" + `
header e_h { bit<8> k; bit<8> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out e_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); pc.decrement(1); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"two of three", ethFoo(0, 3, 1, 0, 7, 0), true},
			{"one of two", ethFoo(0, 2, 1, 0, 7, 0), false},
		}},
		{"declared stack on a parser of one state", "eth/foo", counted + `
parser F(packet_in pkt, out foo_h h, @kunai_layout[after=primary] @kunai_stack_count[field=n] out o_h[4] s) {
    state start { pkt.extract(h); transition accept; }
}
`, []selectKeyFrame{
			{"no entry", ethFoo(0, 0), true},
			{"cut short", ethFoo(0), false},
		}},
		{"counter decremented by a peeked byte of 1", "eth/foo/bar", counted + `
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition mid; }
    state mid { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"by 1", ethFoo(0, 4, 9, 1, 9, 0x77), true},
			{"by 0", ethFoo(0, 2, 9, 0, 0x77), true},
			{"by 2", ethFoo(0, 4, 9, 2, 0x77), true},
			{"by more than it holds", ethFoo(0, 1, 9, 2, 0x77), false},
		}},
		{"counter decremented by a peeked byte of 1 in a loop", "eth/foo/bar", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, _): step; } }
    state step { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(16); transition walk; }
}
`, []selectKeyFrame{
			{"by 1", ethFoo(0, 2, 9, 1, 9, 1, 0x77), true},
			{"by 2", ethFoo(0, 2, 9, 2, 0x77), true},
			{"by more than it holds", ethFoo(0, 1, 9, 2, 0x77), false},
		}},
		{"advance by a peeked length in a loop with another counter step", "eth/foo/bar", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, _): step; } }
    state step { pc.decrement(1); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`, []selectKeyFrame{
			{"by 3", ethFoo(0, 1, 9, 3, 9, 0x77), true},
			{"by 0", ethFoo(0, 1, 0x77, 0, 9), false},
			{"by 1", ethFoo(0, 1, 9, 1, 9), false},
			{"by 0 with 0x77 everywhere", ethFoo(0, 1, 0x77, 0, 0x77, 0x77), false},
		}},
		{"kind behind the case for any kind", "eth/foo/bar", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, _): step; (false, 3): reject; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"a 3 in the region", ethFoo(0, 2, 3, 9, 0x77), true},
			{"no 3", ethFoo(0, 2, 9, 9, 0x77), true},
			{"region past the packet", ethFoo(0, 9, 9, 0x77), false},
		}},
		{"option behind the case for any kind", "eth/foo where foo.o.exists", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): opt; (false, _): step; (false, 3): opt; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
    state opt { pkt.extract(o); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"the kind in front", ethFoo(0, 2, 9, 2), true},
			{"the kind behind", ethFoo(0, 2, 9, 3), false},
		}},
		{"second case for a kind", "eth/foo/bar", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 3): step; (false, 3): reject; (false, _): step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"a 3", ethFoo(0, 2, 3, 9, 0x77), true},
			{"no 3", ethFoo(0, 2, 9, 9, 0x77), true},
		}},
		{"kind behind an exhausted counter", "eth/foo", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, 5): reject; (true, _): accept; (false, _): step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"5 behind the region", ethFoo(0, 1, 9, 5), false},
			{"6 behind the region", ethFoo(0, 1, 9, 6), true},
			{"5 in the region", ethFoo(0, 1, 5, 6), true},
			{"packet ends", ethFoo(0, 1, 9), true},
			{"empty region", ethFoo(0, 0, 5), false},
		}},
		{"kinds behind an exhausted counter that accept", "eth/foo/bar", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, 0x77): accept; (true, 0x77): reject; (true, _): reject; (false, _): step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"0x77 behind the region", ethFoo(0, 1, 9, 0x77), true},
			{"another byte", ethFoo(0, 1, 9, 6, 0x77), false},
			{"packet ends", ethFoo(0, 1, 9), false},
		}},
		{"kind for either state of the counter", "eth/foo", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (_, 5): reject; (true, _): accept; (false, _): step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"5 behind the region", ethFoo(0, 1, 9, 5), false},
			{"5 in the region", ethFoo(0, 2, 5, 9, 6), false},
			{"no 5", ethFoo(0, 2, 9, 9, 6), true},
			{"packet ends", ethFoo(0, 1, 9), true},
		}},
		{"default for an exhausted counter", "eth/foo", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (false, _): step; (true, 5): reject; default: accept; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"5 behind the region", ethFoo(0, 1, 9, 5), false},
			{"6 behind the region", ethFoo(0, 1, 9, 6), true},
		}},
		{"kind behind an exhausted counter in a region with skipped faults", "eth/foo where foo.o.exists", counted + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, 5): reject; (true, _): accept; (false, 2): opt; (false, _): step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
    state opt { pkt.extract(o); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"option", ethFoo(0, 1, 2, 6), true},
			{"option, then a fault behind the region", ethFoo(0, 1, 2, 5), false},
		}},
		{"layer behind a skipped fault at the end of the region", "eth/foo/bar", counted + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, 0x77): reject; (true, _): accept; (false, _): step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"fault", ethFoo(0, 1, 9, 0x77), true},
		}},
		{"second case for a kind without a counter", "eth/foo/bar", counted + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 0x77: accept; 1: opt; 1: reject; default: step; } }
    state opt { pkt.extract(o); transition walk; }
    state step { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`, []selectKeyFrame{
			{"an option", ethFoo(0, 0, 1, 0x77), true},
			{"a skip", ethFoo(0, 0, 9, 2, 0x77), true},
		}},
		{"kind behind the case for any kind without a counter", "eth/foo/bar", counted + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 0x77: accept; _: step; 1: reject; } }
    state step { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`, []selectKeyFrame{
			{"a 1", ethFoo(0, 0, 1, 2, 0x77), true},
		}},
		{"presence of a header that writes back the byte it is selected by", "eth/foo where foo.o.exists", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.next) { 0: accept; default: s1; } }
    state s1 { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"o is 0", ethFoo(1, 9, 0), true},
			{"no o", ethFoo(0, 9, 0), false},
		}},
		{"compare with a header that writes back the byte it is selected by", "eth/foo where foo.o.k == 0", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.next) { 0: accept; default: s1; } }
    state s1 { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"o is 0", ethFoo(1, 9, 0), true},
			{"no o", ethFoo(0, 9, 0), false},
		}},
		{"arithmetic on a header that writes back the byte it is selected by", "eth/foo where foo.o.k + 1 == 1", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.next) { 0: accept; default: s1; } }
    state s1 { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"o is 0", ethFoo(1, 9, 0), true},
			{"no o", ethFoo(0, 9, 0), false},
		}},
		{"field compare with a header that writes back the byte it is selected by", "eth/foo where foo.o.k == foo.next", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.next) { 0: accept; default: s1; } }
    state s1 { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"o is 0", ethFoo(1, 9, 0), true},
			{"no o", ethFoo(0, 9, 0), false},
		}},
		{"no header that writes back the byte it is selected by", "eth/foo where not foo.o.exists", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.next) { 0: accept; default: s1; } }
    state s1 { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"o is 0", ethFoo(1, 9, 0), false},
			{"no o", ethFoo(0, 9, 0), true},
		}},
		{"header selected by one value of the byte it writes back", "eth/foo where foo.o.exists", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.next) { 2: s1; default: accept; } }
    state s1 { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"o is 0", ethFoo(2, 9, 0), true},
			{"o is 2", ethFoo(2, 9, 2), true},
			{"no o", ethFoo(1, 9, 2), false},
		}},
		{"bracket on a header that writes back the byte it is selected by", "eth/foo[o.k == 0]", writeBack + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.next) { 0: accept; default: s1; } }
    state s1 { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
			{"o is 0", ethFoo(1, 9, 0), true},
			{"no o", ethFoo(0, 9, 0), false},
		}},
		{"16-bit kind behind a counter", "eth/foo", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<16>>()) { (true, _): accept; (false, 0): accept; (false, 0x0909): reject; (false, 0x0102): parse_o; (false, _): step; } }
    state parse_o { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"the kind reaches past the region", ethFoo(0, 1, 9, 9), false},
			{"any other kind there", ethFoo(0, 1, 9, 8), true},
			{"packet ends in the kind", ethFoo(0, 1, 9), true},
			{"whole kinds", ethFoo(0, 3, 7, 7, 7, 7), true},
			{"0 past the region", ethFoo(0, 1, 0, 0), true},
			{"region past the packet", ethFoo(0, 2, 7), false},
		}},
		{"16-bit kind behind a counter, other kinds reject", "eth/foo", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<16>>()) { (true, _): accept; (false, 0): accept; (false, 0x0909): reject; (false, 0x0102): parse_o; (false, _): reject; } }
    state parse_o { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`, []selectKeyFrame{
			{"0 past the region", ethFoo(0, 1, 0, 0), true},
			{"packet ends in the kind", ethFoo(0, 1, 0), false},
			{"another kind", ethFoo(0, 1, 9, 8), false},
		}},
		{"option of a 16-bit kind", "eth/foo where foo.options.O.k == 1", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<16>>()) { (true, _): accept; (false, 0): accept; (false, 0x0909): reject; (false, 0x0102): parse_o; (false, _): step; } }
    state parse_o { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"the option", ethFoo(0, 2, 1, 2), true},
			{"the option, then one byte", ethFoo(0, 3, 1, 2, 7), true},
			{"one byte", ethFoo(0, 1, 7), false},
			{"one byte in front", ethFoo(0, 3, 7, 1, 2), true},
			{"its kind reaches past the region", ethFoo(0, 1, 1, 2), false},
		}},
		{"no option of a 16-bit kind", "eth/foo where not foo.options.O.exists", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<16>>()) { (true, _): accept; (false, 0): accept; (false, 0x0909): reject; (false, 0x0102): parse_o; (false, _): step; } }
    state parse_o { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"one byte at the end of the packet", ethFoo(0, 1, 1), true},
			{"the option", ethFoo(0, 2, 1, 2), false},
		}},
		{"advance by a peeked length in a loop without a counter", "eth/foo", counted + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 0: accept; default: step; } }
    state step { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`, []selectKeyFrame{
			{"by 3", ethFoo(0, 0, 9, 3, 9, 0), true},
			{"by 0", ethFoo(0, 0, 9, 0, 0), false},
			{"by 1", ethFoo(0, 0, 9, 1, 0), false},
		}},
		{"two folded options and a pushed stack", "eth/foo where foo.a.v == 7 and foo.b.v == 8 and foo.s[0].k == 3", kindV + foldedAndStack, []selectKeyFrame{
			{"all three", ethFoo(0, 0, 1, 7, 2, 8, 3, 0), true},
			{"the stack first", ethFoo(0, 0, 3, 1, 7, 3, 2, 8, 0), true},
			{"no a", ethFoo(0, 0, 3, 2, 8, 0), false},
			{"three entries, neither option", ethFoo(0, 0, 3, 3, 3, 0), false},
			{"no entry", ethFoo(0, 0, 1, 7, 2, 8, 0), false},
		}},
		{"options of two loops", "eth/foo where foo.a.exists or foo.b.v == 8", kindV + twoLoops, []selectKeyFrame{
			{"a", ethFoo(0, 0, 1, 2, 0), true},
			{"a by its other kind", ethFoo(0, 0, 2, 2, 0), true},
			{"the kinds of a in the other loop", ethFoo(1, 0, 1, 2, 2, 2, 0), false},
			{"b", ethFoo(1, 0, 3, 8, 0), true},
			{"the kind of b in the loop of a", ethFoo(0, 0, 3, 8, 0), false},
		}},
		{"folded options of two loops", "eth/foo where foo.a.v == 2 and foo.b.v == 2", kindV + twoLoops, []selectKeyFrame{
			{"a", ethFoo(0, 0, 1, 2, 3, 2, 0), false},
			{"b", ethFoo(1, 0, 1, 2, 3, 2, 0), false},
		}},
		{"kind of the option in front of another state", "eth/foo where foo.a.exists", kindV + `
parser F(packet_in pkt, out foo_h h, out a_h a) {
    state start { pkt.extract(h); transition select(h.next) { 0: walk; default: other; } }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: parse_a; default: accept; } }
    state parse_a { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state other { transition select(pkt.lookahead<bit<8>>()) { 1: step; default: accept; } }
    state step { pkt.advance(8); transition other; }
}
`, []selectKeyFrame{
			{"in the loop of a", ethFoo(0, 0, 1, 2, 0), true},
			{"in the other loop", ethFoo(1, 0, 1, 2, 0), false},
		}},
		{"second loop on the region's counter", "eth/foo", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition select(h.next) { 0: walk; default: other; } }
    state walk { transition select(pc.is_zero()) { true: accept; false: one; } }
    state one { pkt.advance(8); pc.decrement(1); transition walk; }
    state other { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 1): step; default: reject; } }
    state step { pkt.advance(8); pc.decrement(1); transition other; }
}
`, []selectKeyFrame{
			{"other, no byte", ethFoo(1, 0), true},
			{"other, one byte", ethFoo(1, 1, 1), true},
			{"other, another kind", ethFoo(1, 1, 2), false},
			{"other, cut short", ethFoo(1, 2, 1), false},
			{"walk, another kind", ethFoo(0, 1, 2), true},
			{"walk, cut short", ethFoo(0, 2, 1), false},
		}},
		{"loop on a counter it does not decrement", "eth/foo where foo.s[0].k == 7", counted + `
const bit<8> FOO_MAX_DEPTH = 3;
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    ParserCounter() pc;
    ParserCounter() other;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(other.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"one entry by the other counter", ethFoo(0, 1, 7), false},
		}},
		{"entries counted by a length behind a 16-bit kind", "eth/foo where foo.options.a.blocks[0].k == 7", counted + wideKindOwner, []selectKeyFrame{
			{"one entry", ethFoo(0, 0, 1, 0, 4, 7, 0, 0), true},
			{"no entry", ethFoo(0, 0, 1, 4, 3, 7, 0), false},
		}},
		{"any over entries counted by a length behind a 16-bit kind", "eth/foo where any(foo.options.a.blocks.k == 7)", counted + wideKindOwner, []selectKeyFrame{
			{"the second entry", ethFoo(0, 0, 1, 0, 5, 6, 7, 0, 0), true},
			{"behind the only entry", ethFoo(0, 0, 1, 4, 4, 6, 7, 0), false},
		}},
		{"slice of an option cut short by its length", "eth/foo where not (foo.r.v[0:8] == 9)", counted + shortOption, []selectKeyFrame{
			{"all there", ethFoo(0, 0, 1, 6, 7, 0, 0, 0), true},
			{"the slice differs", ethFoo(0, 0, 1, 6, 9, 0, 0, 0), false},
			{"the slice is there, the field is not", ethFoo(0, 0, 1, 3, 7), false},
		}},
		{"address prefix of an option cut short by its length", "eth/foo where not (foo.r.v == 9.0.0.0/8)", counted + shortOption, []selectKeyFrame{
			{"all there", ethFoo(0, 0, 1, 6, 7, 0, 0, 0), true},
			{"the prefix is there, the field is not", ethFoo(0, 0, 1, 3, 7), false},
		}},
		{"address of an option cut short by its length", "eth/foo where not (foo.w.v == 2001:db8::1)", counted + shortOption, []selectKeyFrame{
			{"all there", ethFoo(slices.Concat([]byte{0, 0, 2, 18}, make([]byte, 16))...), true},
			{"half of it", ethFoo(slices.Concat([]byte{0, 0, 2, 10}, make([]byte, 8))...), false},
		}},
		{"loop to itself in a case no packet takes", "eth/foo", counted + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition more; }
    state more { pkt.extract(o); transition select(o.k, pkt.lookahead<bit<8>>()) { (_, _): accept; (1, 2): more; default: reject; } }
}
`, []selectKeyFrame{
			{"the case that comes later", ethFoo(0, 0, 1, 2), true},
			{"no byte for o", ethFoo(0, 0), false},
		}},
		{"default that no packet takes", "eth/foo", counted + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition more; }
    state more { pkt.extract(o); transition select(pc.is_zero()) { true: accept; false: reject; default: more; } }
}
`, []selectKeyFrame{
			{"zero", ethFoo(0, 0, 1), true},
			{"not zero", ethFoo(0, 1, 1), false},
		}},
		{"states that no packet reaches", "eth/foo where not foo.o.exists", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition select(h.next) { 1: other; _: reject; 2: dead; } }
    state dead { pkt.extract(o); transition accept; }
    state walk { transition select(pc.is_zero()) { true: accept; false: one; } }
    state one { pkt.advance(8); pc.decrement(1); transition walk; }
    state other { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 1): step; default: reject; } }
    state step { pkt.advance(8); pc.decrement(1); transition other; }
}
`, []selectKeyFrame{
			{"the loop", ethFoo(1, 1, 1), true},
			{"another kind", ethFoo(1, 1, 2), false},
			{"the case that comes later", ethFoo(2, 0, 1), false},
		}},
		{"many kinds in a region counted in entries", "eth/foo", counted + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 255): accept; (false, 1): step; (false, 2): step; (false, 3): step; (false, 4): step; (false, 5): step; (false, 6): step; (false, 7): step; (false, 8): step; (false, 9): step; (false, 10): step; (false, 11): step; default: reject; } }
    state step { pkt.advance(16); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"none", ethFoo(0, 0), true},
			{"the last kind", ethFoo(0, 1, 11, 9), true},
			{"another kind", ethFoo(0, 1, 12, 9), false},
			{"an end marker", ethFoo(0, 2, 1, 9, 255), true},
			{"cut short", ethFoo(0, 2, 1, 9, 1), false},
		}},
		{"two entries of a stack with one between them", "eth/foo where foo.s[0].k == 1 and foo.s[2].k == 2", counted + `
const bit<8> FOO_MAX_DEPTH = 3;
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: push; 2: push; 3: skip; default: accept; } }
    state push { pkt.extract(s.next); transition walk; }
    state skip { pkt.advance(8); transition walk; }
}
`, []selectKeyFrame{
			{"1, 1, 2", ethFoo(0, 0, 1, 1, 2), true},
			{"1, 2, 1", ethFoo(0, 0, 1, 2, 1), false},
			{"1, 2", ethFoo(0, 0, 1, 3, 2), false},
		}},
		{"default in front of a case", "eth/foo", `
header foo_h { bit<8> n; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.n) { 2: reject; default: accept; 1: reject; } }
}
`, []selectKeyFrame{
			{"the case in front", ethFoo(2), false},
			{"the case behind", ethFoo(1), true},
			{"no case", ethFoo(3), true},
		}},
		{"stack pushed where no packet gets", "eth/foo where not any(foo.s.k == 7)", `
header foo_h { bit<8> n; }
header o_h { bit<8> k; }
parser F(packet_in pkt, out foo_h h, @kunai_stack_count[field=n] out o_h[1] s) {
    state start { pkt.extract(h); transition select(h.n) { 1: accept; 1: push; default: reject; } }
    state push { pkt.extract(s.next); transition accept; }
}
`, []selectKeyFrame{
			{"1", ethFoo(1, 7), true},
			{"2", ethFoo(2, 7), false},
		}},
		{"stack pushed where no packet gets, next to an option", "eth/foo where foo.options.a.length == 3 and not any(foo.s.k == 7)", counterExtern + `
header foo_h { bit<8> next; bit<8> n; }
header a_h { bit<8> kind; bit<8> length; }
header o_h { bit<8> k; }
parser F(packet_in pkt, out foo_h h, out a_h a, out o_h[1] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition select(h.next) { 0: walk; _: accept; 1: push; } }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 1): parse_a; (false, _): reject; } }
    state parse_a { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state push { pkt.extract(s.next); transition accept; }
}
`, []selectKeyFrame{
			{"option", ethFoo(0, 3, 1, 3, 7), true},
			{"no option", ethFoo(1, 3, 1, 3, 7), false},
		}},
		{"counter set from a header of the primary's type behind an advance", "eth/foo", counterExtern + `
header foo_h { bit<8> n; }
parser F(packet_in pkt, out foo_h h, out foo_h a) {
    ParserCounter() pc;
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.n - 0)) << 3); transition after; }
    state after { pkt.extract(a); pc.set((bit<8>)(a.n + 0)); transition select(pc.is_zero()) { true: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"0 behind one byte", ethFoo(1, 9, 0), true},
			{"1 behind one byte", ethFoo(1, 9, 1), false},
			{"1 behind nothing", ethFoo(0, 1), false},
		}},
		{"counter set from the primary extracted again", "eth/foo", counterExtern + `
header foo_h { bit<8> n; }
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition select(pc.is_zero()) { true: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"the second is 0", ethFoo(1, 0), true},
			{"the first is 0", ethFoo(0, 1), false},
		}},
		{"counter set from a header at a recorded position", "eth/foo", counterExtern + `
header foo_h { bit<8> n; }
header x_h { bit<8> len; bit<8> n; }
parser F(packet_in pkt, out foo_h h, out x_h x) {
    ParserCounter() pc;
    state start { pkt.extract(h); transition select(h.n) { 0: near; default: far; } }
    state near { pkt.extract(x); transition skip; }
    state far { pkt.advance(8); transition more; }
    state more { pkt.extract(x); transition skip; }
    state skip { pkt.advance(((bit<32>)(x.len - 0)) << 3); transition last; }
    state last { pc.set((bit<8>)(x.n + 0)); transition select(pc.is_zero()) { true: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"near, 0", ethFoo(0, 1, 0, 7), true},
			{"near, 1", ethFoo(0, 0, 1), false},
			{"far, 0", ethFoo(1, 9, 1, 0, 7), true},
			{"far, 1", ethFoo(1, 9, 0, 1), false},
		}},
		{"region counted by the second header of the entry state", "eth/foo/bar", counterExtern + `
header foo_h { bit<8> n; }
header x_h { bit<8> v; bit<8> n; }
parser F(packet_in pkt, out foo_h h, out x_h x) {
    ParserCounter() pc;
    state start { pkt.extract(h); pkt.extract(x); pc.set((bit<8>)(x.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []selectKeyFrame{
			{"region of 1", ethFoo(0, 0, 1, 9, 0x77), true},
			{"region of 0", ethFoo(1, 1, 0, 9, 0x77), false},
		}},
		{"region walk that ends in reject", "eth/foo", regionToReject, []selectKeyFrame{
			{"region of 1", ethFoo(1, 3), true},
			{"region past the packet", ethFoo(2, 1), false},
		}},
		{"region walk that ends in reject, options not valid", "eth/foo where not foo.options.valid", regionToReject, []selectKeyFrame{
			{"region of 1", ethFoo(1, 3), true},
			{"region past the packet", ethFoo(2, 1), false},
		}},
		{"region walk that ends in reject, options valid", "eth/foo where foo.options.valid", regionToReject, []selectKeyFrame{
			{"region of 1", ethFoo(1, 3), false},
		}},
		{"region walk of rejects", "eth/foo", regionOfRejects, []selectKeyFrame{
			{"region of 1", ethFoo(1, 3), true},
			{"region past the packet", ethFoo(2, 1), false},
			{"no region", ethFoo(0), true},
		}},
		{"region walk of rejects, options not valid", "eth/foo where not foo.options.valid", regionOfRejects, []selectKeyFrame{
			{"region of 1", ethFoo(1, 3), true},
			{"region past the packet", ethFoo(2, 1), false},
			{"no region", ethFoo(0), true},
		}},
		{"region walk of rejects, options valid", "eth/foo where foo.options.valid", regionOfRejects, []selectKeyFrame{
			{"region of 1", ethFoo(1, 3), false},
			{"region past the packet", ethFoo(2, 1), false},
			{"no region", ethFoo(0), false},
		}},
		{"region walk that ends in reject or at the depth limit", "eth/foo", "const bit<8> FOO_MAX_DEPTH = 1;" + strings.Replace(regionToReject, "parser F", "@kunai_option_region[on_fault=fail]\nparser F", 1), []selectKeyFrame{
			{"region of 1", ethFoo(1, 3), false},
			{"region of 2", ethFoo(2, 3, 3), true},
		}},
		{"loop of one state without an accept", "eth/foo", `
const bit<8> FOO_MAX_DEPTH = 1;
header foo_h { bit<8> n; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.n) { 1: start; default: reject; } }
}
`, []selectKeyFrame{
			{"past the depth limit", ethFoo(1, 1), true},
			{"one iteration", ethFoo(1, 0), false},
			{"none", ethFoo(0, 1), false},
		}},
		{"loop on a kind without an accept", "eth/foo", `
const bit<8> FOO_MAX_DEPTH = 1;
header foo_h { bit<8> n; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: step; default: reject; } }
    state step { pkt.advance(8); transition walk; }
}
`, []selectKeyFrame{
			{"past the depth limit", ethFoo(0, 1, 1), true},
			{"one iteration", ethFoo(0, 1, 0), false},
			{"none", ethFoo(0, 0), false},
		}},
		{"loop that only the depth limit ends", "eth/foo", `
const bit<8> FOO_MAX_DEPTH = 1;
header foo_h { bit<8> n; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition start; }
}
`, []selectKeyFrame{
			{"two headers", ethFoo(0, 0), true},
			{"one header", ethFoo(0), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, tc.expr, tc.foo, tc.frames)
		})
	}
}

// foldedAndStack walks two options and a stack with a position for each
// entry; a filter that compares both options folds them into one check.
const foldedAndStack = `
const bit<8> FOO_MAX_DEPTH = 4;
parser F(packet_in pkt, out foo_h h, out a_h a, out b_h b, out o_h[5] s) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 0: accept; 1: parse_a; 2: parse_b; 3: push; default: skip; } }
    state parse_a { pkt.extract(a); transition walk; }
    state parse_b { pkt.extract(b); transition walk; }
    state push { pkt.extract(s.next); transition walk; }
    state skip { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`

// TestFoldedOptionsAtPacketStart folds two options of a layer that starts
// the packet with a header of one byte, so that the region the walk reads
// ends before the eighth byte. BPF_PROG_TEST_RUN takes no packet under 14
// bytes; the bytes behind the region fill it up. The depth and the 16
// equalities give the verifier many iterations and result bits to follow.
func TestFoldedOptionsAtPacketStart(t *testing.T) {
	const headers = `
header foo_h { bit<8> n; }
header a_h { bit<8> k; bit<8> v; }
header b_h { bit<8> k; bit<8> v; }
header o_h { bit<8> k; }
`
	const step = `{ pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
`
	const region = counterExtern + `
const bit<8> FOO_MAX_DEPTH = 40;
parser F(packet_in pkt, out foo_h h, out a_h a, out b_h b) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): parse_a; (false, 4): parse_a; (false, 3): parse_b; (false, _): skip; } }
    state parse_a ` + step + `    state parse_b ` + step + `    state skip ` + step + `}
`
	regionFrames := []selectKeyFrame{
		{"region of 4 bytes", []byte{4, 4, 2, 3, 2}, true},
		{"region of 7 bytes", []byte{7, 4, 2, 3, 2, 5, 3, 0}, true},
		{"no b", []byte{4, 4, 2, 5, 2}, false},
		{"b of 3 bytes", []byte{5, 4, 2, 3, 3, 0}, false},
		{"b behind the region", []byte{2, 4, 2, 3, 2, 9, 9, 9}, false},
	}
	for _, tc := range []struct {
		name, expr, foo string
		frames          []selectKeyFrame
	}{
		{"walk", "foo where foo.a.v == 7 and foo.b.v == 8", foldedAndStack, []selectKeyFrame{
			{"both", []byte{0, 1, 7, 2, 8, 0}, true},
			{"another b", []byte{0, 1, 7, 2, 9, 0}, false},
			{"the last b counts", []byte{0, 2, 9, 1, 7, 2, 8, 0}, true},
			{"no a", []byte{0, 2, 8, 0}, false},
		}},
		{"region, where", "foo where foo.a.v == 2 and foo.b.v == 2", region, regionFrames},
		{"region, bracket", "foo[a.v == 2, b.v == 2]", region, regionFrames},
		{"region, 16 equalities", "foo where foo.a.v == 2 and foo.b.v == 2" + strings.Repeat(" and foo.a.k == 4 and foo.b.k == 3", 7), region, regionFrames},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := slices.Clone(tc.frames)
			for i := range frames {
				frames[i].pkt = append(frames[i].pkt, bytes.Repeat([]byte{9}, 14)...)
			}
			runSelectKeyFrames(t, tc.expr, headers+tc.foo, frames)
		})
	}
}

// TestFoldedOptionPastItsRegion: an option whose length is shorter than its
// header reaches past the end of the region; its fields are read as far as
// the packet goes, also when two options are compared in one check.
func TestFoldedOptionPastItsRegion(t *testing.T) {
	const foo = counterExtern + `
header foo_h { bit<8> next; bit<8> n; }
header a_h { bit<8> k; bit<8> v; }
header r_h { bit<8> kind; bit<8> length; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out a_h a, out r_h r) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 1): parse_a; (false, 2): parse_r; (false, _): skip; } }
    state parse_a { pkt.extract(a); pc.decrement(2); transition walk; }
    state parse_r { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state skip { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`
	for _, expr := range []string{"eth/foo where foo.r.v == 5", "eth/foo where foo.a.v == 7 and foo.r.v == 5"} {
		runSelectKeyFrames(t, expr, foo, []selectKeyFrame{
			{"inside", ethFoo(0, 5, 1, 7, 2, 3, 5), true},
			{"behind the region", ethFoo(0, 4, 1, 7, 2, 2, 5), true},
			{"another value behind the region", ethFoo(0, 4, 1, 7, 2, 2, 6), false},
			{"behind the packet", ethFoo(0, 4, 1, 7, 2, 2), false},
		})
	}
	wide := strings.Replace(foo, "header r_h { bit<8> kind; bit<8> length; bit<8> v; }", "header r_h { bit<8> kind; bit<16> v; }", 1)
	for _, expr := range []string{"eth/foo where foo.r.v == 0x0205", "eth/foo where foo.a.v == 7 and foo.r.v == 0x0205"} {
		runSelectKeyFrames(t, expr, wide, []selectKeyFrame{
			{"the length byte is part of the field", ethFoo(0, 4, 1, 7, 2, 2, 5), true},
			{"another value", ethFoo(0, 4, 1, 7, 2, 2, 6), false},
			{"behind the packet", ethFoo(0, 4, 1, 7, 2, 2), false},
		})
	}
}

// TestFoldedOptionWithLengthInItsFirstByte: the bytes behind the length byte
// are read as far as the packet goes also where that is the first byte.
func TestFoldedOptionWithLengthInItsFirstByte(t *testing.T) {
	const foo = counterExtern + `
header foo_h { bit<8> n; }
header a_h { bit<8> k; bit<8> v; }
header r_h { bit<8> length; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out a_h a, out r_h r) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 2): parse_a; (false, 1): parse_r; (false, _): skip; } }
    state parse_a { pkt.extract(a); pc.decrement(2); transition walk; }
    state parse_r { pc.decrement((bit<8>)pkt.lookahead<bit<8>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<8>>()[7:0]) << 3); transition walk; }
    state skip { pc.decrement((bit<8>)pkt.lookahead<bit<8>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<8>>()[7:0]) << 3); transition walk; }
}
`
	for _, expr := range []string{"eth/foo where foo.r.v == 9", "eth/foo where foo.a.v == 7 and foo.r.v == 9"} {
		runSelectKeyFrames(t, expr, foo, []selectKeyFrame{
			{"behind the region", ethFoo(3, 2, 7, 1, 9), true},
			{"another value behind the region", ethFoo(3, 2, 7, 1, 8), false},
			{"behind the packet", ethFoo(3, 2, 7, 1), false},
		})
	}
}

// TestFoldedOptionsWithStackValue: a host value that reads the stack does
// not change the verdict on the folded options, nor they the value.
func TestFoldedOptionsWithStackValue(t *testing.T) {
	v := selectKeyVocab(t, `
header foo_h { bit<8> next; bit<8> n; }
header a_h { bit<8> k; bit<8> v; }
header b_h { bit<8> k; bit<8> v; }
header o_h { bit<8> k; }
`+foldedAndStack)
	const expr = "eth/foo where foo.a.v == 7 and foo.b.v == 8"
	out, err := compileValues(t, expr, v, "foo.s[0].k")
	if err != nil {
		t.Fatal(err)
	}
	for _, fill := range specStackFills {
		r := NewFromOutputStackFilled(t, expr, out, 0, fill)
		r.checkValues(t, ethFoo(0, 0, 1, 7, 2, 8, 3, 0), 1, 3)
		r.checkValues(t, ethFoo(0, 0, 1, 7, 2, 8, 0), 0, 0)
		r.MustReject(t, ethFoo(0, 0, 3, 2, 8, 0), "no a")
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
