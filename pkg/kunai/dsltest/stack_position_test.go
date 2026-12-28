package dsltest

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

const stackDepth = "const bit<8> FOO_MAX_DEPTH = 3;"

// stackTailHeaders are the headers of a foo whose stack entries carry pad
// bytes behind them.
const stackTailHeaders = `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=pad, scale=1]
header o_h { bit<8> k; bit<8> pad; }
header one_h { bit<8> v; }
`

const stackSelfLoop = `
    state more { pkt.extract(s.next); transition select(s.last.k) { 1: more; 2: more; default: accept; } }
}
`

// stackShapes are the ways the entries of the header stack s come to lie:
// the first one at no fixed offset, or not one entry size behind another.
var stackShapes = []struct{ name, foo string }{
	{"behind a variable tail", auxPositionTailHeaders + stackDepth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: more; } }` + stackSelfLoop},
	{"on paths of different length", auxPositionHeaders + stackDepth + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h[4] s) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; 1: parse_m; default: more; } }
    state parse_m { pkt.extract(m); transition more; }` + stackSelfLoop},
	{"entries with a tail on paths of different length", stackTailHeaders + stackDepth + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h[4] s) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; 1: parse_m; default: more; } }
    state parse_m { pkt.extract(m); transition more; }` + stackSelfLoop},
	{"other bytes between the entries", auxPositionHeaders + stackDepth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: push; 2: push; 3: skip; default: accept; } }
    state push { pkt.extract(s.next); transition walk; }
    state skip { pkt.advance(8); transition walk; }
}
`},
	{"loop selected on a lookahead", auxPositionTailHeaders + stackDepth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: more; } }
    state more { pkt.extract(s.next); transition select(pkt.lookahead<bit<8>>()) { 1: more; 2: more; 0: reject; default: accept; } }
}
`},
	{"pushed state by state", auxPositionHeaders + stackDepth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition select(h.b) { 0: second; default: first; } }
    state first { pkt.extract(s.next); pkt.advance(8); transition select(s.last.k) { 1: second; default: accept; } }
    state second { pkt.extract(s.next); transition third; }
    state third { pkt.extract(s.next); transition accept; }
}
`},
	{"in a region", counterExtern + auxPositionHeaders + stackDepth + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition select(h.a) { 0: parse_m; default: walk; } }
    state parse_m { pkt.extract(m); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 3): skip; (false, 4): reject; (false, _): push; } }
    state push { pkt.extract(s.next); pc.decrement(2); transition walk; }
    state skip { pkt.advance(8); pc.decrement(1); transition walk; }
}
`},
	{"counted by a field, with an end marker", counterExtern + auxPositionHeaders + stackDepth + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, _): push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`},
	{"counted by a field, on some paths", counterExtern + auxPositionHeaders + stackDepth + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition select(h.a) { 0: accept; default: walk; } }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`},
	{"counted by a field, up to the depth limit", counterExtern + auxPositionHeaders + stackDepth + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}
`},
}

// stackPacket is an eth/foo frame of mostly small bytes, so that the walks
// take many steps, cut at a random place.
func stackPacket(rnd *rand.Rand) []byte {
	foo := make([]byte, 26)
	for i := range foo {
		if foo[i] = byte(rnd.IntN(4)); rnd.IntN(4) == 0 {
			foo[i] = byte(rnd.IntN(256))
		}
	}
	foo[1] = byte(rnd.IntN(16))
	pkt := ethFoo(foo...)
	if rnd.IntN(3) == 0 {
		pkt = pkt[:14+rnd.IntN(len(foo))]
	}
	return pkt
}

// TestStackEntriesMatchWalk reads the stacks of stackShapes in every form
// and compares the verdict, and the fields as host values, with the walk.
func TestStackEntriesMatchWalk(t *testing.T) {
	type entries struct {
		k, pad []uint64
		a, b   int
	}
	at := func(v []uint64, i int, ok func(uint64) bool) bool { return i < len(v) && ok(v[i]) }
	is := func(n uint64) func(uint64) bool { return func(v uint64) bool { return v == n } }
	not := func(f func(uint64) bool) func(uint64) bool { return func(v uint64) bool { return !f(v) } }
	filters := []struct {
		expr string
		want func(e entries) bool
	}{
		{"eth/foo where foo.s[0].k == 1", func(e entries) bool { return at(e.k, 0, is(1)) }},
		{"eth/foo where foo.s[1].pad != 1", func(e entries) bool { return at(e.pad, 1, not(is(1))) }},
		{"eth/foo where not (foo.s[2].k == 1)", func(e entries) bool { return !at(e.k, 2, is(1)) }},
		{"eth/foo[s[1].k == 2]", func(e entries) bool { return at(e.k, 1, is(2)) }},
		{"eth/foo[s[0].pad in [0, 2..200]]", func(e entries) bool { return at(e.pad, 0, func(v uint64) bool { return v == 0 || v >= 2 && v <= 200 }) }},
		{"eth/foo where foo.s[foo.a].k == 1", func(e entries) bool { return at(e.k, e.a, is(1)) }},
		{"eth/foo where foo.s[foo.a].pad != 1", func(e entries) bool { return at(e.pad, e.a, not(is(1))) }},
		{"eth/foo where any(foo.s.k == 1)", func(e entries) bool { return slices.Contains(e.k, 1) }},
		{"eth/foo where not any(foo.s.k == 2 and foo.s.pad == 1)", func(e entries) bool {
			for i := range e.k {
				if e.k[i] == 2 && e.pad[i] == 1 {
					return false
				}
			}
			return true
		}},
		{"eth/foo where all(foo.s.k != 2)", func(e entries) bool { return !slices.Contains(e.k, 2) }},
		{"eth/foo where foo.s[1].k == foo.s[0].k + 1", func(e entries) bool { return len(e.k) > 1 && e.k[1] == e.k[0]+1 }},
	}
	for _, shape := range stackShapes {
		t.Run(shape.name, func(t *testing.T) {
			v := selectKeyVocab(t, shape.foo)
			for _, fill := range specStackFills {
				var runners []*Runner
				for _, f := range filters {
					out, err := kunai.CompileWithVocab(f.expr, v, codegen.Capabilities{})
					if err != nil {
						t.Fatalf("%s: %v", f.expr, err)
					}
					runners = append(runners, NewFromOutputStackFilled(t, f.expr, out, 0, fill))
				}
				chain := NewWithVocab(t, "eth/foo/bar", v)
				out, err := compileValues(t, "eth/foo", v, "foo.s[0].k", "foo.s[1].pad", "foo.s[foo.a].k + foo.b")
				if err != nil {
					t.Fatal(err)
				}
				values := NewFromOutputStackFilled(t, "eth/foo", out, 0, fill)
				rnd := rand.New(rand.NewPCG(5, 6))
				seen := make([]int, 5)
				for range 600 {
					w := walker{spec: v["foo"], layer: 14, pkt: stackPacket(rnd)}
					accepted := w.run()
					var e entries
					for _, off := range w.stacks["s"] {
						e.k, e.pad = append(e.k, uint64(w.pkt[off])), append(e.pad, uint64(w.pkt[off+1]))
					}
					if accepted {
						e.a, e.b = int(w.pkt[14]), int(w.pkt[15])
						seen[len(e.k)]++
					}
					for i, f := range filters {
						if got, want := runners[i].Match(t, w.pkt), accepted && f.want(e); got != want {
							t.Fatalf("%s on % x: match %t, want %t (entries %+v at %v)", f.expr, w.pkt[14:], got, want, e, w.stacks["s"])
						}
					}
					checkLayerEnd(t, chain, &w, accepted)
					if !accepted {
						values.MustReject(t, w.pkt, fmt.Sprintf("% x", w.pkt))
						continue
					}
					var mask uint64
					var want [3]uint64
					if len(e.k) > 0 {
						mask, want[0] = mask|1, e.k[0]
					}
					if len(e.k) > 1 {
						mask, want[1] = mask|2, e.pad[1]
					}
					if e.a < len(e.k) {
						mask, want[2] = mask|4, e.k[e.a]+uint64(e.b)
					}
					values.checkValues(t, w.pkt, mask, want[:]...)
				}
				if seen[1] == 0 || seen[2] == 0 {
					t.Fatalf("entries per packet: %v; want packets with one and with two", seen)
				}
			}
		})
	}
}

// TestRecordedStacksInChains reads header stacks at recorded positions in
// the chains that put their slots next to the other slot families. The
// entries of stk follow each other; those of var carry pad bytes, so each
// has a slot of its own.
func TestRecordedStacksInChains(t *testing.T) {
	srcs := bundledSources(t)
	const loop = `
parser F(packet_in pkt, out p_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition more; }
    state more { pkt.extract(s.next); transition select(s.last.k) { 1: more; 2: more; default: accept; } }
}
`
	const primary = `
@kunai_variable_tail[len_field=len, scale=1]
header p_h { bit<8> len; bit<8> next; }
`
	srcs["stk"] = "const bit<16> KUNAI_STK_ETH_ETHERTYPE = 0x88b5;\nconst bit<8> KUNAI_STK_STK_NEXT = 1;\nconst bit<8> STK_MAX_DEPTH = 3;" + primary + `
header o_h { bit<8> k; bit<8> pad; }` + loop
	srcs["var"] = "const bit<16> KUNAI_VAR_ETH_ETHERTYPE = 0x88b6;\nconst bit<8> KUNAI_VAR_VAR_NEXT = 1;\nconst bit<8> VAR_MAX_DEPTH = 3;" + primary + `
@kunai_variable_tail[len_field=pad, scale=1]
header o_h { bit<8> k; bit<8> pad; }` + loop
	srcs["ipv4"] += "\nconst bit<8> KUNAI_IPV4_STK_NEXT = 4;\nconst bit<8> KUNAI_IPV4_VAR_NEXT = 4;\n"
	for _, proto := range []string{"stk", "var"} {
		srcs[proto] = strings.ReplaceAll(srcs[proto], "p_h", proto+"_h")
	}

	mss := v4tcpFrame(t, nil)[14:]
	mss = slices.Insert(mss, 40, 2, 4, 5, 180, 1, 3, 3, 7)
	mss[32] = 7 << 4 // data offset
	mss[3] += 8      // total length
	// layer is one stk or var layer behind two filler bytes; an entry of
	// kind k carries k pad bytes when it is a var.
	layer := func(proto string, next byte, kinds ...byte) []byte {
		b := []byte{2, next, 0xee, 0xee}
		for _, k := range kinds {
			b = append(b, k, k)
			if proto == "var" {
				b = append(b, slices.Repeat([]byte{0xee}, int(k))...)
			}
		}
		return b
	}
	v := loadVocab(t, srcs)
	for _, proto := range []string{"stk", "var"} {
		eth := ethFoo()
		if proto == "var" {
			eth[13] = 0xb6
		}
		frame := func(layers ...[]byte) []byte { return slices.Concat(append([][]byte{eth}, layers...)...) }
		one := func(kinds ...byte) []byte { return frame(layer(proto, 4, kinds...), mss) }
		plain := append(ethFoo()[:12:12], append([]byte{8, 0}, mss...)...)
		for _, tc := range []struct {
			name, expr string
			frames     []selectKeyFrame
		}{
			{"index", "eth/P/ipv4/tcp where P.s[2].k == 7", []selectKeyFrame{
				{"third entry", one(1, 2, 7), true}, {"second entry", one(1, 7), false}, {"fourth entry", one(1, 1, 1, 7), false},
			}},
			{"the last entry", "eth/P/ipv4/tcp where P.s[3].k == 7", []selectKeyFrame{
				{"four", one(1, 2, 1, 7), true}, {"three", one(1, 2, 7), false},
			}},
			{"index and any", "eth/P/ipv4/tcp where P.s[0].k == 2 and any(P.s.k == 7)", []selectKeyFrame{
				{"both", one(2, 1, 7), true}, {"no 7", one(2, 1, 6), false}, {"first is 1", one(1, 2, 7), false},
			}},
			{"before a tcp option", "eth/P/ipv4/tcp where all(P.s.pad != 1) and tcp.options.MSS.value == 1460", []selectKeyFrame{
				{"no 1", one(2, 2, 2, 5), true}, {"a 1", one(2, 2, 1, 5), false},
			}},
			{"before two tcp options", "eth/P/ipv4/tcp where P.s[1].k == 7 and tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7", []selectKeyFrame{
				{"all", one(1, 7), true}, {"8", one(1, 8), false},
			}},
			{"in an alternation", "eth/(P|vlan)/ipv4/tcp where P.s[1].k == 7", []selectKeyFrame{
				{"7", one(2, 7), true}, {"8", one(2, 8), false}, {"the other member", slices.Insert(slices.Clone(plain), 12, 0x81, 0, 0, 7), false},
			}},
			{"optional", "eth/P?/ipv4/tcp where not any(P.s.k == 7)", []selectKeyFrame{
				{"7", one(2, 7), false}, {"8", one(2, 8), true}, {"no layer", plain, true},
			}},
			{"repeated", "eth/P@x{1,2}/ipv4/tcp where x.s[1].k == 7", []selectKeyFrame{
				{"one", one(2, 7), true},
				{"the last", frame(layer(proto, 1, 8), layer(proto, 4, 1, 7), mss), true},
				{"the first only", frame(layer(proto, 1, 1, 7), layer(proto, 4, 8), mss), false},
			}},
			{"bracket on a repeated layer", "eth/P[s[1].k == 7]{2}/ipv4/tcp", []selectKeyFrame{
				{"both", frame(layer(proto, 1, 2, 7), layer(proto, 4, 1, 7), mss), true},
				{"the last only", frame(layer(proto, 1, 7), layer(proto, 4, 1, 7), mss), false},
			}},
			{"condition of a capture", "eth/P/ipv4/tcp capture headers+8 where P.s[1].k == 7", []selectKeyFrame{
				{"7", one(2, 7), true}, {"8", one(2, 8), false},
			}},
		} {
			t.Run(proto+"/"+tc.name, func(t *testing.T) {
				expr := strings.ReplaceAll(tc.expr, "P", proto)
				out, err := kunai.CompileWithVocab(expr, v, codegen.Capabilities{})
				if err != nil {
					t.Fatal(err)
				}
				if n := out.Capture.FilterMinPrefix; n != 0 {
					t.Fatalf("the filter claims to read %d bytes, but the entries lie anywhere", n)
				}
				r := NewFromOutput(t, expr, out, 0)
				for _, f := range tc.frames {
					if f.match {
						r.MustMatch(t, f.pkt, f.name)
					} else {
						r.MustReject(t, f.pkt, f.name)
					}
				}
			})
		}
		t.Run(proto+"/set key", func(t *testing.T) {
			caps := codegen.Capabilities{}
			caps.Lang.SetSlots = newSpecSetSlots([]specSet{{Name: "x", Width: 8}})
			out, err := kunai.CompileWithVocab("eth/"+proto+"[s[1].k in @x]", v, caps)
			if err != nil {
				t.Fatal(err)
			}
			r := NewFromOutput(t, proto, out, 0)
			if matched, region := r.MatchKey(t, one(2, 7)); !matched || !slices.Equal(r.SetKey(t, region, "x"), []byte{7}) {
				t.Errorf("match %t, key % x; want 7", matched, r.SetKey(t, region, "x"))
			}
			r.MustReject(t, one(7), "one entry")
		})
	}
}
