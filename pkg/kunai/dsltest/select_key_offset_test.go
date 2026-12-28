package dsltest

import (
	"errors"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// selectKeyVocab loads eth plus the given foo and bar layers. bar is one
// byte that must be 0x77, so eth/foo/bar matches only when foo leaves
// the cursor on that byte.
func selectKeyVocab(t *testing.T, fooSrc string) map[string]*vocab.ProtocolSpec {
	t.Helper()
	return loadVocab(t, map[string]string{
		"eth": ethVocabSrc,
		"foo": "const bit<16> KUNAI_FOO_ETH_ETHERTYPE = 0x88b5;\n" + fooSrc,
		"bar": `
header bar_h { bit<8> m; }
const bool KUNAI_BAR_FOO_NO_CHECK = true;
parser B(packet_in pkt, out bar_h h) {
    state start { pkt.extract(h); transition select(h.m) { 0x77: accept; default: reject; } }
}
`,
	})
}

const counterExtern = `
extern ParserCounter { ParserCounter(); void set(in bit<8> value); void decrement(in bit<8> value); bool is_zero(); }
`

type selectKeyFrame struct {
	name  string
	pkt   []byte
	match bool
}

func runSelectKeyFrames(t *testing.T, expr, fooSrc string, frames []selectKeyFrame) {
	t.Helper()
	r := NewWithVocab(t, expr, selectKeyVocab(t, fooSrc))
	for _, f := range frames {
		if f.match {
			r.MustMatch(t, f.pkt, f.name)
		} else {
			r.MustReject(t, f.pkt, f.name)
		}
	}
}

// TestLookaheadSelectAfterVariableTail: a lookahead key reads the byte
// after the variable tail its state skips, while a field key of the same
// select reads the header in front of the tail.
func TestLookaheadSelectAfterVariableTail(t *testing.T) {
	const tailed = `
@kunai_variable_tail[len_field=a, scale=1]
header foo_h { bit<8> a; bit<8> b; }
`
	t.Run("lookahead", func(t *testing.T) {
		runSelectKeyFrames(t, "eth/foo", tailed+`
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(pkt.lookahead<bit<8>>()) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"1 after a 2-byte tail", ethFoo(2, 0, 9, 9, 1), true},
			{"1 in the tail, the frame ends after it", ethFoo(2, 0, 1, 1), false},
			{"1 in the tail, 9 after it", ethFoo(2, 0, 1, 1, 9), false},
			{"1 after an empty tail", ethFoo(0, 0, 1), true},
		})
	})
	t.Run("field and lookahead", func(t *testing.T) {
		runSelectKeyFrames(t, "eth/foo", tailed+`
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.b, pkt.lookahead<bit<16>>()) { (5, 0x0102): accept; (6, _): accept; default: reject; } }
}
`, []selectKeyFrame{
			{"both keys", ethFoo(2, 5, 9, 9, 1, 2), true},
			{"the lookahead value in the tail", ethFoo(2, 5, 1, 2, 9, 9), false},
			{"another field value", ethFoo(2, 4, 9, 9, 1, 2), false},
			{"a wildcard lookahead at the frame end", ethFoo(2, 6, 9, 9), true},
		})
	})
}

// TestFieldSelectAfterAdvance: a field key reads its header after the
// state advanced the cursor past it, by a literal or a variable length.
func TestFieldSelectAfterAdvance(t *testing.T) {
	const foo = `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition sk; }
    state sk { pkt.advance(ADVANCE); transition select(h.a) { 1: accept; default: reject; } }
}
`
	for _, tc := range []struct {
		name, advance string
		frames        []selectKeyFrame
	}{
		{"literal", "16", []selectKeyFrame{
			{"a is 1", ethFoo(1, 0, 9, 9), true},
			{"1 in the skipped bytes", ethFoo(0, 0, 1, 9), false},
			{"skip cut short", ethFoo(1, 0, 9), false},
		}},
		{"field", "((bit<32>)(h.b - 0)) << 3", []selectKeyFrame{
			{"a is 1", ethFoo(1, 2, 9, 9), true},
			{"1 in the skipped bytes", ethFoo(0, 2, 1, 9), false},
		}},
		{"lookahead", "((bit<32>)pkt.lookahead<bit<8>>()[7:0]) << 3", []selectKeyFrame{
			{"a is 1", ethFoo(1, 0, 3, 9, 9), true},
			{"1 in the skipped bytes", ethFoo(0, 0, 3, 1, 9), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, "eth/foo", strings.Replace(foo, "ADVANCE", tc.advance, 1), tc.frames)
		})
	}
}

// TestCounterSelectAfterVariableAdvance: an is_zero() select reads no
// packet byte, so a variable advance in its state saves nothing for it.
func TestCounterSelectAfterVariableAdvance(t *testing.T) {
	runSelectKeyFrames(t, "eth/foo", counterExtern+`
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.a + 0)); transition sk; }
    state sk { pkt.advance(((bit<32>)(h.b - 0)) << 3); transition select(pc.is_zero()) { true: accept; default: reject; } }
}
`, []selectKeyFrame{
		{"a is 0", ethFoo(0, 2, 9, 9), true},
		{"a is 1", ethFoo(1, 2, 9, 9), false},
		{"skip cut short", ethFoo(0, 2, 9), false},
	})
}

// TestFieldSelectOnEarlierHeader: a field key reads the header it names,
// not the one extracted last.
func TestFieldSelectOnEarlierHeader(t *testing.T) {
	const headers = `
header foo_h { bit<8> a; bit<8> b; }
header opt_h { bit<8> k; bit<8> v; }
`
	for _, tc := range []struct {
		name, src string
		frames    []selectKeyFrame
	}{
		{"extracted in the state before", headers + `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); transition select(h.a) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"a is 1", ethFoo(1, 0, 0, 0), true},
			{"k is 1", ethFoo(0, 0, 1, 0), false},
		}},
		{"both headers in one select", headers + `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); transition select(h.a, o.k) { (1, 2): accept; default: reject; } }
}
`, []selectKeyFrame{
			{"a is 1, k is 2", ethFoo(1, 0, 2, 0), true},
			{"a is 2, k is 1", ethFoo(2, 0, 1, 0), false},
			{"a is 1, k is 1", ethFoo(1, 0, 1, 0), false},
		}},
		{"two headers of one type", headers + `
parser F(packet_in pkt, out foo_h h, out opt_h o, out opt_h p) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); pkt.extract(p); transition select(o.k) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"o.k is 1", ethFoo(0, 0, 1, 0, 0, 0), true},
			{"p.k is 1", ethFoo(0, 0, 0, 0, 1, 0), false},
		}},
		{"variable tail after the later header", `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=v, scale=1]
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); transition select(h.a, o.k) { (1, 2): accept; default: reject; } }
}
`, []selectKeyFrame{
			{"a is 1, k is 2", ethFoo(1, 0, 2, 2, 9, 9), true},
			{"a is 0, k is 2", ethFoo(0, 0, 2, 2, 1, 2), false},
		}},
		{"variable tail before the later header", `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=v, scale=1]
header opt_h { bit<8> k; bit<8> v; }
header end_h { bit<8> x; }
parser F(packet_in pkt, out foo_h h, out opt_h o, out end_h e) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); pkt.extract(e); transition select(o.k, e.x) { (1, 2): accept; default: reject; } }
}
`, []selectKeyFrame{
			{"k is 1, x is 2", ethFoo(0, 0, 1, 2, 9, 9, 2), true},
			{"k is 1, 2 in the tail", ethFoo(0, 0, 1, 2, 2, 2, 9), false},
			{"k is 0, x is 2", ethFoo(0, 0, 0, 2, 9, 9, 2), false},
		}},
		{"variable tail of the header and of a later one", `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=v, scale=1]
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out opt_h o, out opt_h p) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); pkt.extract(p); transition select(o.k) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"o.k is 1", ethFoo(0, 0, 1, 2, 9, 9, 0, 0), true},
			{"o.k is 0, 1 in its tail", ethFoo(0, 0, 0, 2, 1, 1, 0, 0), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, "eth/foo", tc.src, tc.frames)
		})
	}
}

// TestFieldSelectOnEarlierHeaderInSelfLoop: the same in a self-loop,
// whose first iteration runs inline and the later ones in the bpf_loop
// callback.
func TestFieldSelectOnEarlierHeaderInSelfLoop(t *testing.T) {
	runSelectKeyFrames(t, "eth/foo/bar", `
header foo_h { bit<8> a; bit<8> b; }
header ext_h { bit<8> kind; bit<8> v; }
header end_h { bit<8> x; }
parser F(packet_in pkt, out foo_h h, out ext_h[9] exts, out end_h e) {
    state start { pkt.extract(h); transition walk; }
    state walk { pkt.extract(exts.next); pkt.extract(e); transition select(exts.last.kind) { 1: walk; default: accept; } }
}
`, []selectKeyFrame{
		{"one entry", ethFoo(0, 0, 0, 1, 1, 0x77), true},
		{"three entries", ethFoo(0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0x77), true},
		{"three entries, bar after the second", ethFoo(0, 0, 1, 0, 0, 1, 0, 0, 0x77, 1, 1, 9), false},
	})
}

// TestFieldSelectOnReextractedHeader: a key saved before a variable tail
// is read again when its header is extracted again behind the tail.
func TestFieldSelectOnReextractedHeader(t *testing.T) {
	const headers = `
header foo_h { bit<8> a; bit<8> b; }
header ext_h { bit<8> kind; bit<8> x; }
@kunai_variable_tail[len_field=v, scale=1]
header opt_h { bit<8> k; bit<8> v; }
`
	for _, tc := range []struct {
		name, expr, src string
		frames          []selectKeyFrame
	}{
		{"stack", "eth/foo", headers + `
parser F(packet_in pkt, out foo_h h, out opt_h o, out ext_h[4] s) {
    state start { pkt.extract(h); pkt.extract(s.next); transition n; }
    state n { pkt.extract(o); pkt.extract(s.next); transition select(s.last.kind) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"kinds 9, 1", ethFoo(0, 0, 9, 0, 0, 0, 1, 0), true},
			{"kinds 1, 9", ethFoo(0, 0, 1, 0, 0, 0, 9, 0), false},
			{"kinds 0, 1 around a one-byte option", ethFoo(0, 0, 0, 0, 7, 0, 1, 0), true},
			{"kinds 1, 0 around a one-byte option", ethFoo(0, 0, 1, 0, 7, 0, 0, 0), false},
		}},
		{"primary header", "eth/foo", headers + `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); pkt.extract(h); transition select(h.a) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"a is 9, then 1", ethFoo(9, 0, 0, 0, 1, 0), true},
			{"a is 1, then 9", ethFoo(1, 0, 0, 0, 9, 0), false},
		}},
		{"stack in a self-loop", "eth/foo/bar", "const bit<8> FOO_MAX_DEPTH = 3;\n" + headers + `
parser F(packet_in pkt, out foo_h h, out opt_h o, out ext_h[10] s) {
    state start { pkt.extract(h); pkt.extract(s.next); transition walk; }
    state walk { pkt.extract(o); pkt.extract(s.next); transition select(s.last.kind) { 1: walk; default: accept; } }
}
`, []selectKeyFrame{
			{"kinds 9, 1, 0", ethFoo(0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0x77), true},
			{"kinds 9, 1, 1, 0", ethFoo(0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0x77), true},
			{"kinds 9, 1, 0, bar one byte late", ethFoo(0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 9, 0x77), false},
			{"kinds 9, 1, 0, 0, bar after the fourth", ethFoo(0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, tc.expr, tc.src, tc.frames)
		})
	}
}

// writeBackHeaders declares an extension whose nh byte replaces foo.nh.
const writeBackHeaders = `
header foo_h { bit<8> nh; bit<8> b; }
@kunai_variable_tail[len_field=len, scale=1]
@kunai_writeback[source=nh, parent=foo.nh]
header we_h { bit<8> nh; bit<8> len; }
`

// TestFieldSelectOnWrittenBackField: a key on the field a write-back
// replaces reads the replaced value, as the spec does.
func TestFieldSelectOnWrittenBackField(t *testing.T) {
	for _, tc := range []struct {
		name, expr, src string
		frames          []selectKeyFrame
	}{
		{"stack", "eth/foo", writeBackHeaders + `
parser F(packet_in pkt, out foo_h h, out we_h[4] exts) {
    state start { pkt.extract(h); transition select(h.nh) { 1: ext; default: accept; } }
    state ext { pkt.extract(exts.next); transition select(h.nh) { 2: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"nh 1, replaced by 2", ethFoo(1, 0, 2, 0), true},
			{"nh 1, replaced by 2, with a tail", ethFoo(1, 0, 2, 1, 9), true},
			{"nh 1, replaced by 1", ethFoo(1, 0, 1, 0), false},
			{"nh 2, no extension", ethFoo(2, 0), true},
		}},
		{"plain header", "eth/foo", writeBackHeaders + `
parser F(packet_in pkt, out foo_h h, out we_h o) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); transition select(h.nh) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"nh 0, replaced by 1", ethFoo(0, 0, 1, 0), true},
			{"nh 1, replaced by 0", ethFoo(1, 0, 0, 0), false},
		}},
		{"self-loop", "eth/foo/bar", writeBackHeaders + `
parser F(packet_in pkt, out foo_h h, out we_h[9] exts) {
    state start { pkt.extract(h); transition walk; }
    state walk { pkt.extract(exts.next); transition select(h.nh) { 1: walk; default: accept; } }
}
`, []selectKeyFrame{
			{"three extensions", ethFoo(1, 0, 1, 0, 1, 1, 9, 2, 0, 0x77), true},
			{"one extension", ethFoo(1, 0, 2, 0, 0x77), true},
			{"one extension, bar one byte late", ethFoo(1, 0, 2, 0, 9, 0x77), false},
			{"three extensions, bar after the second", ethFoo(1, 0, 1, 0, 1, 0, 0x77, 0), false},
		}},
		{"on some paths into the state", "eth/foo", writeBackHeaders + `
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out we_h[4] e, out opt_h[4] o) {
    state start { pkt.extract(h); transition select(h.b) { 1: ext; default: opt; } }
    state ext { pkt.extract(e.next); transition sk; }
    state opt { pkt.extract(o.next); transition sk; }
    state sk { transition select(h.nh) { 2: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"nh 1, replaced by 2", ethFoo(1, 1, 2, 1, 9), true},
			{"nh 2, replaced by 1", ethFoo(2, 1, 1, 1, 9), false},
			{"nh 2, not replaced", ethFoo(2, 0, 1, 0), true},
			{"nh 1, not replaced", ethFoo(1, 0, 2, 0), false},
		}},
		{"saved before the write-back", "eth/foo", writeBackHeaders + `
@kunai_variable_tail[len_field=v, scale=1]
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out opt_h o, out we_h e) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); pkt.extract(e); transition select(h.nh, h.b) { (2, 3): accept; default: reject; } }
}
`, []selectKeyFrame{
			{"nh 1, replaced by 2", ethFoo(1, 3, 0, 1, 9, 2, 0), true},
			{"nh 2, replaced by 1", ethFoo(2, 3, 0, 1, 9, 1, 0), false},
			{"another b", ethFoo(1, 4, 0, 1, 9, 2, 0), false},
		}},
		{"extracted again after the write-back", "eth/foo", writeBackHeaders + `
parser F(packet_in pkt, out foo_h h, out we_h o) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); pkt.extract(h); transition select(h.nh) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"nh 0, replaced by 0, then 1", ethFoo(0, 0, 0, 0, 1, 0), true},
			{"nh 1, replaced by 1, then 0", ethFoo(1, 0, 1, 0, 0, 0), false},
		}},
		{"stack of the primary header's type", "eth/foo/bar", `
@kunai_variable_tail[len_field=len, scale=1]
@kunai_writeback[source=nh, parent=foo.nh]
header foo_h { bit<8> nh; bit<8> len; }
parser F(packet_in pkt, out foo_h h, out foo_h[9] exts) {
    state start { pkt.extract(h); transition select(h.nh) { 1: walk; default: accept; } }
    state walk { pkt.extract(exts.next); transition select(exts.last.nh) { 1: walk; default: accept; } }
}
`, []selectKeyFrame{
			{"three entries", ethFoo(1, 1, 9, 1, 0, 1, 1, 9, 2, 0, 0x77), true},
			{"no entry", ethFoo(2, 1, 9, 0x77), true},
			{"one entry, bar after a second", ethFoo(1, 0, 2, 0, 1, 0, 0x77), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, tc.expr, tc.src, tc.frames)
		})
	}
}

// TestFieldSelectNeverRead: a field key at no fixed distance compiles
// when no case reads it, and so does a key whose distance differs only
// along a branch that is never taken.
func TestFieldSelectNeverRead(t *testing.T) {
	const tailed = `
@kunai_variable_tail[len_field=v, scale=1]
header foo_h { bit<8> a; bit<8> v; }
`
	for _, tc := range []struct {
		name, expr, src string
		frames          []selectKeyFrame
	}{
		{"only a default", "eth/foo", tailed + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition sk; }
    state sk { transition select(h.a) { default: accept; } }
}
`, []selectKeyFrame{
			{"whole tail", ethFoo(1, 1, 9), true},
			{"tail cut short", ethFoo(1, 2, 9), false},
		}},
		{"always a wildcard", "eth/foo", tailed + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition sk; }
    state sk { transition select(h.a, pkt.lookahead<bit<8>>()) { (_, 1): accept; default: reject; } }
}
`, []selectKeyFrame{
			{"1 after the tail", ethFoo(1, 1, 9, 1), true},
			{"9 after an empty tail", ethFoo(1, 0, 9), false},
		}},
		{"always a wildcard, before another layer", "eth/foo/bar", tailed + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition sk; }
    state sk { transition select(h.a, pkt.lookahead<bit<8>>()) { (_, 0x77): accept; default: reject; } }
}
`, []selectKeyFrame{
			{"0x77 after the tail", ethFoo(0, 1, 9, 0x77), true},
			{"0x78 after the tail", ethFoo(0, 1, 9, 0x78), false},
		}},
		{"a case after an all-wildcard one", "eth/foo", `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.a) { 1: sk; default: skip; } }
    state skip { pkt.advance(16); transition select(pkt.lookahead<bit<8>>()) { _: accept; 1: sk; } }
    state sk { transition select(h.b) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"a is 1, b is 1", ethFoo(1, 1), true},
			{"a is 1, b is 0", ethFoo(1, 0), false},
			{"a is 0", ethFoo(0, 0, 9, 9, 9), true},
		}},
		{"a default after both is_zero() cases", "eth/foo", counterExtern + `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition select(h.a) { 1: sk; default: skip; } }
    state skip { pkt.advance(16); transition select(pc.is_zero()) { true: accept; false: reject; default: sk; } }
    state sk { transition select(h.b) { 1: accept; default: reject; } }
}
`, []selectKeyFrame{
			{"a is 1, b is 1", ethFoo(1, 1), true},
			{"a is 1, b is 0", ethFoo(1, 0), false},
			{"a is 0, b is 0", ethFoo(0, 0, 9, 9), true},
			{"a is 0, b is 1", ethFoo(0, 1, 9, 9), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, tc.expr, tc.src, tc.frames)
		})
	}
}

// TestFieldSelectOnLastHeader: selects in later states on the header
// extracted last, with nothing extracted or advanced in between.
func TestFieldSelectOnLastHeader(t *testing.T) {
	runSelectKeyFrames(t, "eth/foo", `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition sa; }
    state sa { transition select(h.a) { 1: sb; default: reject; } }
    state sb { transition select(h.b) { 2: accept; default: reject; } }
}
`, []selectKeyFrame{
		{"a is 1, b is 2", ethFoo(1, 2), true},
		{"a is 1, b is 1", ethFoo(1, 1), false},
		{"a is 2, b is 2", ethFoo(2, 2), false},
	})
	// ft picks a state that selects on the same header again, like erspan.
	runSelectKeyFrames(t, "eth/foo/bar", `
header foo_h { bit<8> a; bit<8> b; }
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition n; }
    state n { pkt.extract(o); transition select(o.k) { 1: chk; default: accept; } }
    state chk { transition select(o.v) { 0: accept; default: skip; } }
    state skip { pkt.advance(16); transition accept; }
}
`, []selectKeyFrame{
		{"k is 0", ethFoo(0, 0, 0, 5, 0x77), true},
		{"k is 1, v is 0", ethFoo(0, 0, 1, 0, 0x77), true},
		{"k is 1, v is 5", ethFoo(0, 0, 1, 5, 9, 9, 0x77), true},
		{"k is 1, v is 5, no skipped bytes", ethFoo(0, 0, 1, 5, 0x77, 9, 9), false},
	})
}

// TestFieldSelectAtUnknownDistanceRefused: a field key whose header is at
// no fixed distance behind the cursor is refused, not misread.
func TestFieldSelectAtUnknownDistanceRefused(t *testing.T) {
	for _, tc := range []struct{ name, key, src string }{
		{"variable tail in an earlier state", "h.a", `
@kunai_variable_tail[len_field=b, scale=1]
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition sk; }
    state sk { transition select(h.a) { 1: accept; default: reject; } }
}
`},
		{"variable advance in an earlier state", "h.a", `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.b - 0)) << 3); transition sk; }
    state sk { transition select(h.a) { 1: accept; default: reject; } }
}
`},
		{"paths that advance by different lengths", "h.b", `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.a) { 1: skip; default: sk; } }
    state skip { pkt.advance(16); transition sk; }
    state sk { transition select(h.b) { 1: accept; default: reject; } }
}
`},
		{"header in front of a self-loop", "h.a", `
header foo_h { bit<8> a; bit<8> b; }
header ext_h { bit<8> kind; bit<8> len; }
parser F(packet_in pkt, out foo_h h, out ext_h[9] exts) {
    state start { pkt.extract(h); transition walk; }
    state walk { pkt.extract(exts.next); transition select(h.a) { 1: walk; default: accept; } }
}
`},
		{"stack element left behind a variable tail", "exts.last.kind", `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=len, scale=1]
header ext_h { bit<8> kind; bit<8> len; }
parser F(packet_in pkt, out foo_h h, out ext_h[9] exts) {
    state start { pkt.extract(h); transition one; }
    state one { pkt.extract(exts.next); transition sk; }
    state sk { transition select(exts.last.kind) { 1: accept; default: reject; } }
}
`},
		{"variable advance on one path, a state before the select", "h.b", `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.a) { 1: mid; default: skip; } }
    state skip { pkt.advance(((bit<32>)pkt.lookahead<bit<8>>()[7:0]) << 3); transition mid; }
    state mid { transition sk; }
    state sk { transition select(h.b) { 1: accept; default: reject; } }
}
`},
		{"variable advance on one path", "h.b", `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.a) { 1: skip; default: sk; } }
    state skip { pkt.advance(((bit<32>)pkt.lookahead<bit<8>>()[7:0]) << 3); transition sk; }
    state sk { transition select(h.b) { 1: accept; default: reject; } }
}
`},
		{"header extracted on one path", "o.last.k", `
header foo_h { bit<8> a; bit<8> b; }
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out opt_h[4] o, out opt_h[4] p) {
    state start { pkt.extract(h); transition select(h.a) { 1: n; default: m; } }
    state n { pkt.extract(o.next); transition sk; }
    state m { pkt.extract(p.next); transition sk; }
    state sk { transition select(o.last.k) { 1: accept; default: reject; } }
}
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSelectKeyRefused(t, tc.src, "select key "+tc.key+" at ", "move the select into the state that extracts")
		})
	}
}

func checkSelectKeyRefused(t *testing.T, fooSrc string, want ...string) {
	t.Helper()
	_, err := kunai.CompileWithVocab("eth/foo", selectKeyVocab(t, fooSrc), codegen.Capabilities{})
	if !errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("err = %v; want ErrNotImplemented", err)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("err = %v; want it to contain %q", err, w)
		}
	}
}

// TestFieldSelectOnUnextractedHeaderRefused: a key on a header no path
// has extracted gets its own error, also when a later state extracts it.
func TestFieldSelectOnUnextractedHeaderRefused(t *testing.T) {
	const headers = `
header foo_h { bit<8> a; bit<8> b; }
header opt_h { bit<8> k; bit<8> v; }
`
	for _, tc := range []struct{ name, key, src string }{
		{"never", "o.k", `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition select(o.k) { 1: accept; default: reject; } }
}
`},
		{"never, and no case compares it", "o.k", `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition select(o.k) { _: accept; } }
}
`},
		{"later", "o.last.k", `
parser F(packet_in pkt, out foo_h h, out opt_h[4] o) {
    state start { pkt.extract(h); transition select(o.last.k) { 1: n; default: reject; } }
    state n { pkt.extract(o.next); transition accept; }
}
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSelectKeyRefused(t, headers+tc.src, "select key "+tc.key+" at ", "no state on the way here extracts o")
		})
	}
}

// TestFieldSelectOnWrittenBackFieldRefused: a key on a replaced field is
// refused where the write-back slot may not hold the value the spec reads.
func TestFieldSelectOnWrittenBackFieldRefused(t *testing.T) {
	for name, src := range map[string]string{
		"header extracted again on one path": writeBackHeaders + `
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out we_h[4] e, out opt_h[4] o) {
    state start { pkt.extract(h); transition select(h.b) { 1: again; default: opt; } }
    state again { pkt.extract(h); transition n; }
    state opt { pkt.extract(o.next); transition n; }
    state n { pkt.extract(e.next); transition select(h.nh) { 1: accept; default: reject; } }
}
`,
		"header not extracted on one path": writeBackHeaders + `
header opt_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out opt_h[4] o, out we_h[4] e) {
    state start { transition select(pkt.lookahead<bit<8>>()) { 1: a; default: b; } }
    state a { pkt.extract(h); transition n; }
    state b { pkt.extract(o.next); transition n; }
    state n { pkt.extract(e.next); transition select(h.nh) { 2: accept; default: reject; } }
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			checkSelectKeyRefused(t, src, "select key h.nh at ", "@kunai_writeback replaces this field", "select on the field it is copied from")
		})
	}
}

// TestReadOfHeaderMissedOnOnePathRefused: a walk that reads a field of a
// header which some path did not extract is refused, also where the header
// would lie at a constant offset or in an earlier iteration of the loop.
func TestReadOfHeaderMissedOnOnePathRefused(t *testing.T) {
	const headers = counterExtern + `
header foo_h { bit<8> a; bit<8> b; }
header opt_h { bit<8> k; bit<8> v; }
`
	for name, src := range map[string]string{
		"advance": `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition select(h.a) { 1: read; default: skip; } }
    state read { pkt.extract(o); transition skip; }
    state skip { pkt.advance(((bit<32>)(o.k - 0)) << 3); transition accept; }
}
`,
		"decrement": `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition select(h.a) { 1: read; default: skip; } }
    state read { pkt.extract(o); transition skip; }
    state skip { pc.decrement(o.k); transition accept; }
}
`,
		"set": `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); transition select(h.a) { 1: read; default: skip; } }
    state read { pkt.extract(o); transition skip; }
    state skip { pc.set((bit<8>)(o.k + 0)); transition select(pc.is_zero()) { true: accept; default: reject; } }
}
`,
		"advance in a loop": `
parser F(packet_in pkt, out foo_h h, out opt_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: read; 2: skip; default: accept; } }
    state read { pkt.extract(o); transition walk; }
    state skip { pkt.advance(((bit<32>)(o.v - 0)) << 3); transition walk; }
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			checkSelectKeyRefused(t, headers+src, `state "skip" reads a field of o, which some path to it does not extract`)
		})
	}
}

// TestLoopSiblingSelectsAnotherHeader: an option's state that checks a byte
// of another header, here of the option's own type, does not check the
// option's length.
func TestLoopSiblingSelectsAnotherHeader(t *testing.T) {
	v := selectKeyVocab(t, counterExtern+`
header foo_h { bit<8> k; bit<8> n; }
parser F(packet_in pkt, out foo_h h, out foo_h a) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 1): parse_a; (false, _): skip; } }
    state parse_a { pkt.extract(a); pc.decrement(2); transition select(h.n) { 2: walk; default: reject; } }
    state skip { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`)
	for _, expr := range []string{"eth/foo where foo.options.valid", "eth/foo where foo.a.exists"} {
		_, err := kunai.CompileWithVocab(expr, v, codegen.Capabilities{})
		if !errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "the distance from h to the cursor is not fixed") {
			t.Errorf("%s: err = %v; want the select key refused", expr, err)
		}
	}
}

// TestCounterInTupleRefused: outside the entry of a TLV loop a counter is
// tested alone, and the message says what to write instead.
func TestCounterInTupleRefused(t *testing.T) {
	checkSelectKeyRefused(t, counterExtern+`
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.a + 0)); transition select(pc.is_zero(), h.b) { (true, 0): accept; default: reject; } }
}
`, "select key pc.is_zero() at 8:80", "test the counter and the other keys in separate states")
}

// TestSelfLoopWithAdvanceOrCounterRefused: the bpf_loop callback of a
// self-loop runs neither, so the state is refused.
func TestSelfLoopWithAdvanceOrCounterRefused(t *testing.T) {
	for name, stmt := range map[string]string{
		"advance": "pkt.advance(8);",
		"counter": "pc.decrement(1);",
	} {
		t.Run(name, func(t *testing.T) {
			checkSelectKeyRefused(t, counterExtern+`
header foo_h { bit<8> a; bit<8> b; }
header ext_h { bit<8> kind; bit<8> x; }
parser F(packet_in pkt, out foo_h h, out ext_h[9] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.a + 0)); transition walk; }
    state walk { pkt.extract(s.next); `+stmt+` transition select(s.last.kind) { 1: walk; default: accept; } }
}
`, `state "walk" of foo loops on itself with counter operations or pkt.advance`)
		})
	}
}

// TestLookaheadAdvanceOfZeroRejected: an advance by a lookahead byte must
// move past that byte (D-028), outside a loop too.
func TestLookaheadAdvanceOfZeroRejected(t *testing.T) {
	runSelectKeyFrames(t, "eth/foo/bar", `
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)pkt.lookahead<bit<8>>()[7:0]) << 3); transition accept; }
}
`, []selectKeyFrame{
		{"1 byte", ethFoo(0, 0, 1, 0x77), true},
		{"2 bytes", ethFoo(0, 0, 2, 9, 0x77), true},
		{"0 bytes", ethFoo(0, 0, 0, 0x77), false},
	})
}
