package vocab

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// loadAux loads a synthetic foo.p4 and returns the layout of its aux
// `opt`. The source must declare a `foo_h` primary so the loader's
// primary-header convention is satisfied.
func loadAux(t *testing.T, src string) *AuxLayout {
	t.Helper()
	specs, err := Load(fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}, "vocab")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	layout := specs["foo"].ParseStateMachine.AuxLayouts["opt"]
	if layout == nil {
		t.Fatal("no layout for opt")
	}
	return layout
}

// TestAuxLayoutPosition pins which auxes keep a constant offset and which
// the parser walk records. An aux is recorded as soon as one compare on
// one byte of the primary header does not decide its presence, or its
// offset is not the same on every path; a recorded one carries neither an
// offset nor a gating, so nothing can read it at a wrong place.
func TestAuxLayoutPosition(t *testing.T) {
	const headers = `
header foo_h { bit<6> pad; bit<4> straddler; bit<3> flags; bit<3> more; }
header foo_opt_h { bit<8> data; }
header one_h { bit<8> v; }
`
	const tailed = `
@kunai_variable_tail[len_field=n, scale=1]
header foo_h { bit<8> n; bit<8> flags; }
header foo_opt_h { bit<8> data; }
`
	gate := func(off int, mask uint64, op GatingOp, value uint64) *AuxGating {
		return &AuxGating{ByteOff: off, Mask: mask, Op: op, Value: value}
	}
	body := func(params, states string) string {
		return "parser P(packet_in pkt, out foo_h hdr, " + params + "out foo_opt_h opt) {\n" + states + "\n}"
	}
	const parseOpt = "\nstate parse_opt { pkt.extract(opt); transition accept; }"
	for _, c := range []struct {
		name, src string
		offset    int // UnknownDist: recorded
		gating    *AuxGating
	}{
		{"every packet", headers + body("", "state start { pkt.extract(hdr); transition parse_opt; }"+parseOpt), 2, nil},
		{"every packet, in the entry state", headers + body("", "state start { pkt.extract(hdr); pkt.extract(opt); transition accept; }"), 2, nil},
		{"every packet, behind a literal advance", headers + body("", "state start { pkt.extract(hdr); pkt.advance(16); transition parse_opt; }"+parseOpt), 4, nil},
		{"default arm", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.flags) { 0: accept; default: parse_opt; } }"+parseOpt), 2, gate(1, 0x38, GatingNe, 0)},
		{"explicit arm", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.flags) { 0: accept; 5: parse_opt; default: accept; } }"+parseOpt), 2, gate(1, 0x38, GatingEq, 0x28)},
		{"default arm behind two cases", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.flags) { 0: accept; 1: accept; default: parse_opt; } }"+parseOpt), UnknownDist, nil},
		{"default arm behind a non-zero case", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.flags) { 1: accept; default: parse_opt; } }"+parseOpt), UnknownDist, nil},
		{"two explicit arms", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.flags) { 1: parse_opt; 2: parse_opt; default: accept; } }"+parseOpt), UnknownDist, nil},
		{"an arm an earlier one shadows", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.flags) { 1: accept; 1: parse_opt; default: accept; } }"+parseOpt), 0, &AuxGating{Never: true}},
		{"key across a byte boundary", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.straddler) { 0: accept; default: parse_opt; } }"+parseOpt), UnknownDist, nil},
		{"keys in two bytes", headers + body("", "state start { pkt.extract(hdr); transition select(hdr.pad, hdr.flags) { (0, 0): accept; default: parse_opt; } }"+parseOpt), UnknownDist, nil},
		{"key is a lookahead", headers + body("", "state start { pkt.extract(hdr); transition select(pkt.lookahead<bit<8>>()) { 1: parse_opt; default: accept; } }"+parseOpt), UnknownDist, nil},
		{"two hops", headers + body("out one_h m, ", "state start { pkt.extract(hdr); transition mid; }\nstate mid { pkt.extract(m); transition select(m.v) { 1: parse_opt; default: accept; } }"+parseOpt), UnknownDist, nil},
		{"two paths", headers + body("out one_h m, ", "state start { pkt.extract(hdr); transition select(hdr.flags) { 1: mid; default: parse_opt; } }\nstate mid { pkt.extract(m); transition parse_opt; }"+parseOpt), UnknownDist, nil},
		{"two extracts", headers + body("", "state start { pkt.extract(hdr); pkt.extract(opt); transition select(hdr.flags) { 1: parse_opt; default: accept; } }"+parseOpt), UnknownDist, nil},
		{"behind a variable tail", tailed + body("", "state start { pkt.extract(hdr); transition parse_opt; }"+parseOpt), UnknownDist, nil},
		{"behind a field advance", headers + body("", "state start { pkt.extract(hdr); transition skip; }\nstate skip { pkt.advance(((bit<32>)(hdr.flags - 0)) << 3); transition parse_opt; }"+parseOpt), UnknownDist, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := loadAux(t, c.src)
			if got.OffsetInLayer != c.offset || got.Recorded != (c.offset == UnknownDist) || !reflect.DeepEqual(got.Gating, c.gating) {
				t.Errorf("offset %d, recorded %t, gating %+v; want offset %d, gating %+v", got.OffsetInLayer, got.Recorded, got.Gating, c.offset, c.gating)
			}
		})
	}
}

// loadGatingP4 wraps a single synthetic .p4 source through the vocab
// loader and returns its error.
func loadGatingP4(t *testing.T, src string) error {
	t.Helper()
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	return err
}

func TestLookaheadDecrementAfterAdvanceRejected(t *testing.T) {
	src := `header foo_h { bit<8> length; }
extern ParserCounter {
 ParserCounter();
 void set(in bit<8> value);
 void decrement(in bit<8> value);
 bool is_zero();
}
parser P(packet_in pkt, out foo_h hdr) {
 ParserCounter() pc;
 state start {
  pkt.extract(hdr);
  pkt.advance(8);
  pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]);
  transition accept;
 }
}`
	err := loadGatingP4(t, src)
	if err == nil || !strings.Contains(err.Error(), "lookahead counter decrement must precede pkt.advance") {
		t.Fatalf("expected operation-order diagnostic, got %v", err)
	}
}

func TestParserOperationOrderRejected(t *testing.T) {
	prefix := `header foo_h { bit<8> length; }
 extern ParserCounter { ParserCounter(); void set(in bit<8> value); void decrement(in bit<8> value); bool is_zero(); }
 parser P(packet_in pkt, out foo_h hdr) { ParserCounter() pc; state start { `
	for _, body := range []string{
		`pkt.advance(8); pkt.extract(hdr);`,
		`pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.extract(hdr);`,
		`pc.decrement(1); pkt.extract(hdr);`,
		`pkt.extract(hdr); pkt.advance(8); pc.set((bit<8>)(hdr.length + 0));`,
	} {
		if err := loadGatingP4(t, prefix+body+` transition accept; } }`); err == nil || !strings.Contains(err.Error(), "must precede") {
			t.Fatalf("body=%s error=%v", body, err)
		}
	}
}

func TestSingleStateOperationsNotElided(t *testing.T) {
	src := `header foo_h { bit<8> length; }
 parser P(packet_in pkt, out foo_h hdr) { state start { pkt.extract(hdr); pkt.advance(16); transition accept; } }`
	v, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	if v["foo"].ParseStateMachine == nil {
		t.Fatal("advance disappeared in trivial parser shortcut")
	}
}
