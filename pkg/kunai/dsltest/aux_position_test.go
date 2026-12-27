package dsltest

import (
	"bytes"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/protocols"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// auxPositionHeaders are the headers of the foo layers below: h is the
// primary header, o the aux header the filters read. Only a foo that
// tails h skips h.a bytes behind it.
const auxPositionHeaders = `
header foo_h { bit<8> a; bit<8> b; }
header o_h { bit<8> k; bit<8> pad; }
header one_h { bit<8> v; }
header three_h { bit<24> v; }
`

const auxPositionTailHeaders = "@kunai_variable_tail[len_field=a, scale=1]" + auxPositionHeaders

// auxPositionShapes are the ways an aux header comes to lie at no fixed
// offset behind the layer's start, or to be extracted on some paths only.
// The expected verdicts follow the spec: the aux is read where the parser
// extracted it (AuxView), and is absent when the parser did not.
var auxPositionShapes = []struct {
	name, foo string
	frames    []selectKeyFrame // for `foo.o.k == 1`
}{
	{"behind a literal advance", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); pkt.advance(16); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
		{"k is 1", ethFoo(0, 0, 9, 9, 1, 0), true},
		{"1 in the skipped bytes", ethFoo(0, 0, 1, 0, 9, 9), false},
		{"o cut short", ethFoo(0, 0, 9, 9, 1), false},
	}},
	{"behind a variable tail", auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
		{"k is 1", ethFoo(2, 0, 9, 9, 1, 0), true},
		{"k is 1 after an empty tail", ethFoo(0, 0, 1, 0), true},
		{"1 in the tail", ethFoo(2, 0, 1, 0, 9, 9), false},
	}},
	{"behind a field advance", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.b - 0)) << 3); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
		{"k is 1", ethFoo(0, 3, 9, 9, 9, 1, 0), true},
		{"1 in the skipped bytes", ethFoo(0, 3, 1, 1, 1, 9, 9), false},
	}},
	{"behind a lookahead advance", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)pkt.lookahead<bit<8>>()[7:0]) << 3); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
		{"k is 1", ethFoo(0, 0, 3, 9, 9, 1, 0), true},
		{"1 in the skipped bytes", ethFoo(0, 0, 3, 1, 1, 9, 9), false},
	}},
	{"two hops from the entry", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h o) {
    state start { pkt.extract(h); transition select(h.a) { 1: parse_m; default: accept; } }
    state parse_m { pkt.extract(m); transition select(m.v) { 5: parse_o; default: accept; } }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
		{"k is 1", ethFoo(1, 0, 5, 1, 0), true},
		{"m does not lead to o", ethFoo(1, 0, 4, 1, 0), false},
		{"h does not lead to m", ethFoo(0, 0, 5, 1, 0), false},
	}},
	{"on paths of different length", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h x, out three_h y, out o_h o) {
    state start { pkt.extract(h); transition select(h.a) { 1: parse_x; 2: parse_y; 3: parse_o; default: accept; } }
    state parse_x { pkt.extract(x); transition parse_o; }
    state parse_y { pkt.extract(y); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
		{"through x", ethFoo(1, 0, 9, 1, 0), true},
		{"through y", ethFoo(2, 0, 9, 9, 9, 1, 0), true},
		{"directly", ethFoo(3, 0, 1, 0), true},
		{"through x, k is 9", ethFoo(1, 0, 1, 9, 1, 1), false},
		{"through y, k is 9", ethFoo(2, 0, 1, 1, 1, 9, 1), false},
		{"not at all", ethFoo(0, 0, 1, 1, 1, 1, 1), false},
	}},
	{"extracted twice", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.a) { 0: accept; default: parse_o; } }
    state parse_o { pkt.extract(o); transition select(o.pad) { 2: again; default: accept; } }
    state again { pkt.extract(o); transition accept; }
}
`, []selectKeyFrame{
		{"once", ethFoo(1, 0, 1, 0, 9, 9), true},
		{"the later one is read", ethFoo(1, 0, 9, 2, 1, 0), true},
		{"the earlier one is not", ethFoo(1, 0, 1, 2, 9, 0), false},
		{"not at all", ethFoo(0, 0, 1, 0, 1, 0), false},
	}},
}

// TestAuxAtRecordedPosition reads an aux header whose position or
// presence only the parser walk decides.
func TestAuxAtRecordedPosition(t *testing.T) {
	for _, tc := range auxPositionShapes {
		t.Run(tc.name, func(t *testing.T) {
			runSelectKeyFrames(t, "eth/foo where foo.o.k == 1", tc.foo, tc.frames)
		})
	}
}

// TestPrimaryReadAfterVariableSkip: a field advance and pc.set read the
// primary header's byte after a variable-length skip moved the cursor.
func TestPrimaryReadAfterVariableSkip(t *testing.T) {
	frames := []selectKeyFrame{
		{"2 bytes of tail, 1 of the advance", ethFoo(2, 1, 9, 9, 9, 0x77), true},
		{"no tail", ethFoo(0, 2, 9, 9, 0x77), true},
		{"no advance", ethFoo(2, 0, 5, 5, 0x77), true},
		{"the bytes behind the tail are no length", ethFoo(2, 1, 0, 0, 0x77, 9), false},
		{"cut short", ethFoo(2, 3, 9, 9, 9, 9), false},
	}
	t.Run("field advance", func(t *testing.T) {
		runSelectKeyFrames(t, "eth/foo/bar", auxPositionTailHeaders+`
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.b - 0)) << 3); transition accept; }
}
`, frames)
	})
	t.Run("counter set", func(t *testing.T) {
		runSelectKeyFrames(t, "eth/foo/bar", counterExtern+auxPositionTailHeaders+`
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); transition count; }
    state count { pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, frames)
	})
}

// chainVocab is the bundled vocabulary plus sfc, a layer whose aux headers
// both need a recorded position, between eth and ipv4 or another sfc. o
// follows a variable tail; p follows o when o.pad is 1.
func chainVocab(t *testing.T) map[string]*vocab.ProtocolSpec {
	t.Helper()
	srcs := map[string]string{"sfc": `
const bit<16> KUNAI_SFC_ETH_ETHERTYPE = 0x88b5;
const bit<8> KUNAI_SFC_SFC_NEXT = 1;
@kunai_variable_tail[len_field=len, scale=1]
header sfc_h { bit<8> len; bit<8> next; }
header o_h { bit<8> k; bit<8> pad; }
parser F(packet_in pkt, out sfc_h h, out o_h o, out o_h p) {
    state start { pkt.extract(h); transition parse_o; }
    state parse_o { pkt.extract(o); transition select(o.pad) { 1: parse_p; default: accept; } }
    state parse_p { pkt.extract(p); transition accept; }
}
`}
	files, err := fs.Glob(protocols.FS, "*.p4")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := fs.ReadFile(protocols.FS, f)
		if err != nil {
			t.Fatal(err)
		}
		srcs[strings.TrimSuffix(f, ".p4")] = string(b)
	}
	srcs["ipv4"] += "\nconst bit<8> KUNAI_IPV4_SFC_NEXT = 4;\n"
	return loadVocab(t, srcs)
}

// sfcLayer is one sfc layer: `tail` filler bytes, o.k, and p.k unless it
// is negative.
func sfcLayer(next byte, tail int, k byte, pk int) []byte {
	b := append([]byte{byte(tail), next}, bytes.Repeat([]byte{0xee}, tail)...)
	if pk < 0 {
		return append(b, k, 0)
	}
	return append(b, k, 1, byte(pk), 0)
}

// TestRecordedAuxInChains reads recorded auxes in the chains that put
// their slots next to the other slot families: two in one layer, options
// behind the layer, an alternation, and a repeated layer.
func TestRecordedAuxInChains(t *testing.T) {
	v := chainVocab(t)
	ethSFC := ethFoo()
	mss := v4tcpFrame(t, nil)[14:]
	mss = slices.Insert(mss, 40, 2, 4, 5, 180, 1, 3, 3, 7)
	mss[32] = 7 << 4 // data offset
	mss[3] += 8      // total length
	sack := v4tcpFrame(t, nil)[14:]
	sack = slices.Insert(sack, 40, 1, 1, 5, 10, 0, 0, 0, 100, 0, 0, 0, 200)
	sack[32] = 8 << 4 // data offset
	sack[3] += 12     // total length
	frame := func(layers ...[]byte) []byte { return slices.Concat(append([][]byte{ethSFC}, layers...)...) }
	plain := append(ethFoo()[:12:12], append([]byte{8, 0}, mss...)...)

	for _, tc := range []struct {
		name, expr string
		frames     []selectKeyFrame
	}{
		{"one slot", "eth/sfc/ipv4/tcp where sfc.o.k == 7", []selectKeyFrame{
			{"k is 7", frame(sfcLayer(4, 3, 7, -1), mss), true},
			{"k is 8", frame(sfcLayer(4, 3, 8, 7), mss), false},
		}},
		{"two slots", "eth/sfc/ipv4/tcp where sfc.o.k == 7 and sfc.p.k == 9", []selectKeyFrame{
			{"both", frame(sfcLayer(4, 5, 7, 9), mss), true},
			{"p is 8", frame(sfcLayer(4, 5, 7, 8), mss), false},
			{"no p", frame(sfcLayer(4, 5, 7, -1), mss), false},
		}},
		{"two slots, one absent", "eth/sfc/ipv4/tcp where sfc.o.k == 7 and not sfc.p.exists", []selectKeyFrame{
			{"no p", frame(sfcLayer(4, 5, 7, -1), mss), true},
			{"p", frame(sfcLayer(4, 5, 7, 8), mss), false},
		}},
		{"before a tcp option", "eth/sfc/ipv4/tcp where sfc.o.k == 7 and tcp.options.MSS.value == 1460", []selectKeyFrame{
			{"both", frame(sfcLayer(4, 3, 7, -1), mss), true},
			{"k is 8", frame(sfcLayer(4, 3, 8, -1), mss), false},
		}},
		{"before two tcp options", "eth/sfc/ipv4/tcp where sfc.o.k == 7 and tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7", []selectKeyFrame{
			{"all", frame(sfcLayer(4, 3, 7, -1), mss), true},
			{"k is 8", frame(sfcLayer(4, 3, 8, -1), mss), false},
		}},
		{"in the body of any", "eth/sfc/ipv4/tcp where any(tcp.options.SACK.blocks.left == 100 and sfc.o.k == 7)", []selectKeyFrame{
			{"both", frame(sfcLayer(4, 3, 7, -1), sack), true},
			{"k is 8", frame(sfcLayer(4, 3, 8, -1), sack), false},
			{"no SACK", frame(sfcLayer(4, 3, 7, -1), mss), false},
		}},
		{"in an alternation", "eth/(sfc|vlan)/ipv4/tcp where sfc.o.k == 7", []selectKeyFrame{
			{"k is 7", frame(sfcLayer(4, 3, 7, -1), mss), true},
			{"k is 8", frame(sfcLayer(4, 3, 8, -1), mss), false},
			{"the other member", slices.Insert(slices.Clone(plain), 12, 0x81, 0, 0, 7), false},
		}},
		{"optional", "eth/sfc?/ipv4/tcp where not sfc.p.exists", []selectKeyFrame{
			{"p", frame(sfcLayer(4, 3, 7, 1), mss), false},
			{"no p", frame(sfcLayer(4, 3, 7, -1), mss), true},
			{"no layer", plain, true},
		}},
		{"repeated twice", "eth/sfc@s{2}/ipv4/tcp where s.o.k == 7", []selectKeyFrame{
			{"the last is read", frame(sfcLayer(1, 3, 8, 7), sfcLayer(4, 2, 7, -1), mss), true},
			{"the first is not", frame(sfcLayer(1, 3, 7, -1), sfcLayer(4, 2, 8, 7), mss), false},
		}},
		{"repeated once or twice", "eth/sfc@s{1,2}/ipv4/tcp where s.p.k == 9", []selectKeyFrame{
			{"one", frame(sfcLayer(4, 3, 8, 9), mss), true},
			{"two", frame(sfcLayer(1, 3, 8, -1), sfcLayer(4, 2, 7, 9), mss), true},
			{"p in the first only", frame(sfcLayer(1, 3, 8, 9), sfcLayer(4, 2, 7, -1), mss), false},
		}},
		{"repeated any number of times", "eth/sfc@s+/ipv4/tcp where s.o.k == 7", []selectKeyFrame{
			{"one", frame(sfcLayer(4, 3, 7, 9), mss), true},
			{"three", frame(sfcLayer(1, 3, 8, -1), sfcLayer(1, 0, 8, 7), sfcLayer(4, 2, 7, -1), mss), true},
			{"the last is not 7", frame(sfcLayer(1, 3, 7, -1), sfcLayer(4, 2, 8, 7), mss), false},
		}},
		{"bracket on a repeated layer", "eth/sfc[o.k == 7]{2}/ipv4/tcp", []selectKeyFrame{
			{"both", frame(sfcLayer(1, 3, 7, 9), sfcLayer(4, 2, 7, -1), mss), true},
			{"the first is 8", frame(sfcLayer(1, 3, 8, 7), sfcLayer(4, 2, 7, -1), mss), false},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewWithVocab(t, tc.expr, v)
			for _, f := range tc.frames {
				if f.match {
					r.MustMatch(t, f.pkt, f.name)
				} else {
					r.MustReject(t, f.pkt, f.name)
				}
			}
		})
	}
}

// TestStackBehindLiteralAdvance: a header stack's entries are counted from
// where the first one lies, not from the end of the header before it.
func TestStackBehindLiteralAdvance(t *testing.T) {
	const src = auxPositionHeaders + `
const bit<8> FOO_MAX_DEPTH = 3;
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); pkt.advance(16); transition more; }
    state more { pkt.extract(s.next); transition select(s.last.pad) { 1: more; default: accept; } }
}
`
	two := ethFoo(0, 0, 5, 1, 6, 1, 7, 0)
	runSelectKeyFrames(t, "eth/foo where foo.s[1].k == 7", src, []selectKeyFrame{
		{"second entry", two, true},
		{"only one entry", ethFoo(0, 0, 5, 1, 6, 0, 7, 0), false},
	})
	runSelectKeyFrames(t, "eth/foo where any(foo.s.k == 5)", src, []selectKeyFrame{{"5 in the skipped bytes", two, false}})
}

// TestAuxPositionShapesRefused: the shapes the walk cannot place correctly
// are refused with the state to change, never read at a wrong offset.
func TestAuxPositionShapesRefused(t *testing.T) {
	const depth = "const bit<8> FOO_MAX_DEPTH = 3;"
	for _, tc := range []struct {
		name, expr, foo string
		want            []string
	}{
		{"repeated header behind a tail", "eth/foo where foo.s[0].k == 1", auxPositionTailHeaders + depth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition more; }
    state more { pkt.extract(s.next); transition select(s.last.pad) { 1: more; default: accept; } }
}
`, []string{`stack "s" of protocol "foo" starts at no fixed offset`, `state "more"`}},
		{"any over a repeated header behind a tail", "eth/foo where any(foo.s.k == 1)", auxPositionTailHeaders + depth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition more; }
    state more { pkt.extract(s.next); transition select(s.last.pad) { 1: more; default: accept; } }
}
`, []string{`stack "s" of protocol "foo" starts at no fixed offset`}},
		{"repeated header with bytes between", "eth/foo where foo.s[1].k == 1", auxPositionHeaders + depth + `
parser F(packet_in pkt, out foo_h h, out o_h[4] s) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: push; 6: skip; default: accept; } }
    state push { pkt.extract(s.next); transition walk; }
    state skip { pkt.advance(8); transition walk; }
}
`, []string{`the entries of stack "s" of protocol "foo" do not follow each other`, `state "push"`}},
		{"counter set in the state that skips a tail", "eth/foo", counterExtern + auxPositionTailHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`, []string{`state "start"`, `counter "pc"`, "variable tail of foo_h"}},
		{"option with a tail", "eth/foo", `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=len, scale=1]
header t_h { bit<8> kind; bit<8> len; }
header n_h { bit<8> kind; }
parser F(packet_in pkt, out foo_h h, out t_h t, out n_h n) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 5: opt; 6: nop; default: accept; } }
    state opt { pkt.extract(t); transition walk; }
    state nop { pkt.extract(n); transition walk; }
}
`, []string{`state "opt" extracts t`, "variable tail", `loop of state "walk"`}},
		{"state that only selects on a lookahead", "eth/foo", auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition check; }
    state check { transition select(pkt.lookahead<bit<8>>()) { 1: accept; default: reject; } }
}
`, []string{`state "check" only selects on a lookahead`}},
		{"region with skipped faults behind an advance", "eth/foo where foo.n.v == 2", counterExtern + auxPositionHeaders + `
header n_h { bit<8> kind; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out n_h n) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.a - 0)) << 3); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 5): opt; (false, _): reject; } }
    state opt { pkt.extract(n); pc.decrement(2); transition walk; }
}
`, []string{`option region walked by state "walk" starts at no fixed offset`, "on_fault=fail"}},
		{"advance by a field of a header extracted twice", "eth/foo", auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h) {
    state start { pkt.extract(h); transition select(h.b) { 1: again; default: skip; } }
    state again { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.b - 0)) << 3); transition accept; }
}
`, []string{`state "skip" advances by a field of h`, "no fixed distance"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := kunai.CompileWithVocab(tc.expr, selectKeyVocab(t, tc.foo), codegen.Capabilities{})
			if err == nil {
				t.Fatal("compiled; want a refusal")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v; want it to contain %q", err, w)
				}
			}
		})
	}
}
