package dsltest

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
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

const regionForm = "walk behind a counter of bytes, region up to the packet's end"

type lookaheadKeyForm struct {
	name, parser string
	front        func(more []byte, left int) []byte // what lies between eth and the key
}

// lookaheadKeyForms are the parser forms that select on a lookahead key of
// N bits at the end of what foo's bytes put in front of it. KEY and MORE are
// key values, HIT and MISS the targets of KEY and of any other key.
var lookaheadKeyForms = []lookaheadKeyForm{
	{"inline", `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(pkt.lookahead<bit<N>>()) { KEY: HIT; default: MISS; } }
}
`, func(_ []byte, _ int) []byte { return []byte{0, 0} }},
	{"inline behind a skip", `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.n - 0)) << 3); transition look; }
    state look { transition select(pkt.lookahead<bit<N>>()) { KEY: HIT; default: MISS; } }
}
`, func(_ []byte, _ int) []byte { return []byte{3, 0, 7, 7, 7} }},
	{"state that loops on itself", `
header key_h { bit<N> v; }
parser F(packet_in pkt, out foo_h h, out key_h k) {
    state start { pkt.extract(h); transition more; }
    state more { pkt.extract(k); transition select(pkt.lookahead<bit<N>>()) { MORE: more; KEY: HIT; default: MISS; } }
}
`, func(more []byte, _ int) []byte { return slices.Concat([]byte{0, 0}, more, more, more) }},
	{"state that loops on itself, two keys", `
header key_h { bit<8> first; REST }
parser F(packet_in pkt, out foo_h h, out key_h k) {
    state start { pkt.extract(h); transition more; }
    state more { pkt.extract(k); transition select(k.first, pkt.lookahead<bit<N>>()) { (9, MORE): more; (5, KEY): MISS; (_, KEY): HIT; (5, _): HIT; default: MISS; } }
}
`, func(more []byte, _ int) []byte { return slices.Concat([]byte{0, 0}, more, more) }},
	{"walk", `
header key_h { bit<N> v; }
parser F(packet_in pkt, out foo_h h, out key_h k) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<N>>()) { MORE: opt; KEY: HIT; default: MISS; } }
    state opt { pkt.extract(k); transition walk; }
}
`, func(more []byte, _ int) []byte { return slices.Concat([]byte{0, 0}, more, more) }},
	{regionForm, `
header key_h { bit<N> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out key_h k) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<N>>()) { (true, _): MISS; (false, MORE): opt; (false, KEY): HIT; (false, _): MISS; } }
    state opt { pkt.extract(k); pc.decrement(BYTES); transition walk; }
}
`, func(more []byte, left int) []byte { return slices.Concat([]byte{byte(len(more) + left), 0}, more) }},
	{"walk behind a counter of bytes, one byte of the region left", `
header key_h { bit<N> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out key_h k) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<N>>()) { (true, _): MISS; (false, MORE): opt; (false, KEY): HIT; (false, _): MISS; } }
    state opt { pkt.extract(k); pc.decrement(BYTES); transition walk; }
}
`, func(more []byte, left int) []byte {
		return slices.Concat([]byte{byte(len(more) + min(left, 1)), 0}, more)
	}},
	{"walk behind a counter of options", `
header key_h { bit<N> v; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out key_h k) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<N>>()) { (true, _): reject; (false, MORE): opt; (false, KEY): HIT; (false, _): MISS; } }
    state opt { pkt.extract(k); pc.decrement(MOVE); transition walk; }
}
`, func(more []byte, _ int) []byte { return slices.Concat([]byte{100, 0}, more, more) }},
}

// eachLookaheadKeyForm runs test on every form, for keys of 1, 2 and 3 bytes
// whose value leads to accept or to reject. The front of a frame repeats more.
func eachLookaheadKeyForm(t *testing.T, test func(t *testing.T, form lookaheadKeyForm, parser string, key, more []byte, hitAccepts bool)) {
	for _, form := range lookaheadKeyForms {
		for n := 1; n <= 3; n++ {
			for _, hitAccepts := range []bool{true, false} {
				key, more := []byte{1, 2, 3}[:n], []byte{9, 8, 7}[:n]
				hit, miss := "accept", "reject"
				if !hitAccepts {
					hit, miss = miss, hit
				}
				parser := strings.NewReplacer(
					"REST", []string{"", "bit<8> rest;", "bit<16> rest;"}[n-1], "bit<N>", fmt.Sprintf("bit<%d>", 8*n),
					"BYTES", fmt.Sprint(n), "MOVE", fmt.Sprint(n+1),
					"KEY", fmt.Sprintf("0x%x", key), "MORE", fmt.Sprintf("0x%x", more),
					"HIT", hit, "MISS", miss,
				).Replace(form.parser)
				t.Run(fmt.Sprintf("%s/%d bits, key %ss", form.name, 8*n, hit), func(t *testing.T) {
					test(t, form, parser, key, more, hitAccepts)
				})
			}
		}
	}
}

// TestLookaheadKeyAtFrameEnd ends the frame at every distance from the start
// of a lookahead key, in every parser form that has one. A key the frame
// holds selects its case, one it cuts short the default (spec D-033). The
// frame that holds the key runs first, so that the bytes behind the end of
// the later ones are the key's.
func TestLookaheadKeyAtFrameEnd(t *testing.T) {
	eachLookaheadKeyForm(t, func(t *testing.T, form lookaheadKeyForm, parser string, key, more []byte, hitAccepts bool) {
		out, err := kunai.CompileWithVocab("eth/foo", frameEndVocab(t, parser), codegen.Capabilities{})
		if err != nil {
			t.Fatal(err)
		}
		for _, fill := range specStackFills {
			r := NewFromOutputStackFilled(t, "eth/foo", out, 0, fill)
			for left := len(key) + 2; left >= 0; left-- {
				pkt := ethFoo(slices.Concat(form.front(more, left), slices.Concat(key, []byte{5, 5})[:left])...)
				if got, want := r.Match(t, pkt), (left >= len(key)) == hitAccepts; got != want {
					t.Errorf("%d bytes from the key on (% x): match %t, want %t", left, pkt[14:], got, want)
				}
			}
		}
	})
}

// TestLookaheadKeyAtWindowEnd is TestLookaheadKeyAtFrameEnd with a frame that
// goes on behind the 512 bytes a filter reads: a skip of 2 * h.b bytes, and
// of one byte more for an odd distance, takes the key there.
func TestLookaheadKeyAtWindowEnd(t *testing.T) {
	const window = 512
	toLoop := regexp.MustCompile(`(state start .*)transition (\w+); }`)
	eachLookaheadKeyForm(t, func(t *testing.T, form lookaheadKeyForm, parser string, key, more []byte, hitAccepts bool) {
		if !toLoop.MatchString(parser) {
			return // the key lies right behind the header
		}
		for odd := range 2 {
			far := toLoop.ReplaceAllString(parser, fmt.Sprintf(`${1}transition far; }
    state far { pkt.advance(((bit<32>)(h.b - 0)) << 4); transition odd; }
    state odd { pkt.advance(%d); transition ${2}; }`, 8*(1+odd)))
			out, err := kunai.CompileWithVocab("eth/foo", frameEndVocab(t, far), codegen.Capabilities{})
			if err != nil {
				t.Fatal(err)
			}
			for _, fill := range specStackFills {
				r := NewFromOutputStackFilled(t, "eth/foo", out, 0, fill)
				for left := len(key) + 2; left >= 0; left-- {
					front := form.front(more, left)
					skip := window - left - len(ethFoo(front...)) - 1 - odd
					if skip%2 != 0 {
						continue
					}
					front[1] = byte(skip / 2)
					pkt := ethFoo(slices.Concat(front[:2], make([]byte, skip+1+odd), front[2:], key, bytes.Repeat([]byte{5}, 100))...)
					if got, want := r.Match(t, pkt), (left >= len(key)) == hitAccepts; got != want {
						t.Errorf("%d bytes from the key on: match %t, want %t", left, got, want)
					}
				}
			}
		}
	})
}

// TestLookaheadKeyAcrossRegionEnd ends a region counted in bytes before,
// inside and behind a key, and the frame at every distance from there on. The
// key is read up to the frame's end while the counter is not zero.
func TestLookaheadKeyAcrossRegionEnd(t *testing.T) {
	eachLookaheadKeyForm(t, func(t *testing.T, form lookaheadKeyForm, parser string, key, more []byte, hitAccepts bool) {
		if form.name != regionForm {
			return
		}
		out, err := kunai.CompileWithVocab("eth/foo", frameEndVocab(t, parser), codegen.Capabilities{})
		if err != nil {
			t.Fatal(err)
		}
		for _, fill := range specStackFills {
			r := NewFromOutputStackFilled(t, "eth/foo", out, 0, fill)
			for left := len(key) + 2; left >= 0; left-- {
				for region := range left + 1 {
					pkt := ethFoo(slices.Concat(form.front(more, region), slices.Concat(key, []byte{5, 5})[:left])...)
					if got, want := r.Match(t, pkt), (region > 0 && left >= len(key)) == hitAccepts; got != want {
						t.Errorf("%d bytes of the region and %d of the frame from the key on: match %t, want %t", region, left, got, want)
					}
				}
			}
		}
	})
}

// TestTwoOptionsUpToWindowEnd compares two options of a walk in one check,
// with the walk ending at the last byte a filter reads or short of it, and
// the packet ending there or later.
func TestTwoOptionsUpToWindowEnd(t *testing.T) {
	const parser = `
header a_h { bit<8> k; bit<8> v; }
header b_h { bit<8> k; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out a_h a, out b_h b) {
    state start { pkt.extract(h); transition far; }
    state far { pkt.advance(((bit<32>)(h.n - 0)) << 4); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: parse_a; 2: parse_b; 3: reject; default: accept; } }
    state parse_a { pkt.extract(a); transition walk; }
    state parse_b { pkt.extract(b); transition walk; }
}
`
	const expr = "eth/foo where foo.a.v == 7 and foo.b.v == 8"
	out, err := kunai.CompileWithVocab(expr, frameEndVocab(t, parser), codegen.Capabilities{})
	if err != nil {
		t.Fatal(err)
	}
	for _, fill := range specStackFills {
		r := NewFromOutputStackFilled(t, expr, out, 0, fill)
		for short := 0; short <= 4; short += 2 {
			skip := 512 - short - len(ethFoo(0, 0)) - 4
			for _, behind := range [][]byte{nil, {3}, bytes.Repeat([]byte{3}, 100), {9}} {
				pkt := ethFoo(slices.Concat([]byte{byte(skip / 2), 0}, make([]byte, skip), []byte{1, 7, 2, 8}, behind)...)
				want := short == 0 || len(behind) == 0 || behind[0] != 3
				if got := r.Match(t, pkt); got != want {
					t.Errorf("walk ending %d bytes before the window's end, %d bytes behind it: match %t, want %t", short, len(behind), got, want)
				}
			}
		}
	}
}
