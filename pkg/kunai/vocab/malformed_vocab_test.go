package vocab

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai/protocols"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

// These tests pin the exact load-time diagnostics (and a few accepted
// shapes) of the parser-machine builder and the annotation readers for
// malformed vocabulary files that the bundled protocols never produce.
// Each source goes through the real Load() pipeline as vocab/foo.p4.

// parserCounterExtern is the extern declaration a vocab file needs
// before it can instantiate a ParserCounter.
const parserCounterExtern = `extern ParserCounter { ParserCounter(); void set(in bit<8> value); void decrement(in bit<8> value); bool is_zero(); }
`

// requireLoadError loads src as vocab/foo.p4 and requires Load to fail
// with exactly want.
func requireLoadError(t *testing.T, src, want string) {
	t.Helper()
	err := loadGatingP4(t, src)
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	if err.Error() != want {
		t.Errorf("err = %q\nwant  %q", err.Error(), want)
	}
}

// TestBuildStateRejects pins the per-state statement checks of
// buildState.
func TestBuildStateRejects(t *testing.T) {
	const headers = `header foo_h { bit<8> length; bit<8> kind; }
header foo_opt_h { bit<8> data; }
`
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "two_stack_pushes",
			body: `state start { pkt.extract(hdr); pkt.extract(opts.next); pkt.extract(opts.next); transition accept; }`,
			want: "vocab/foo.p4:5:2: state \"start\" pushes 2 stack entries; MVP allows at most one stack push per state",
		},
		{
			name: "three_stack_pushes",
			body: `state start { pkt.extract(opts.next); pkt.extract(opts.next); pkt.extract(opts.next); transition accept; }`,
			want: "vocab/foo.p4:5:2: state \"start\" pushes 3 stack entries; MVP allows at most one stack push per state",
		},
		{
			name: "field_advance_after_literal_advance",
			body: `state start { pkt.extract(hdr); transition skip; }
 state skip { pkt.advance(8); pkt.advance(((bit<32>)(hdr.length - 1)) << 3); transition accept; }`,
			want: "vocab/foo.p4:6:31: field-based pkt.advance requires its own state",
		},
		{
			name: "literal_advance_after_field_advance",
			body: `state start { pkt.extract(hdr); transition skip; }
 state skip { pkt.advance(((bit<32>)(hdr.length - 1)) << 3); pkt.advance(8); transition accept; }`,
			want: "vocab/foo.p4:6:62: field-based pkt.advance requires its own state",
		},
		{
			name: "extract_with_primary_field_advance",
			body: `state start { pkt.extract(hdr); pkt.advance(((bit<32>)(hdr.length - 1)) << 3); transition accept; }`,
			want: "vocab/foo.p4:5:2: state \"start\" mixes pkt.extract with primary-targeted pkt.advance; MVP requires the advance to live in its own state (R4 is fixed at primary-end on entry)",
		},
		{
			name: "extract_after_advance",
			body: `state start { pkt.advance(8); pkt.extract(hdr); transition accept; }`,
			want: "vocab/foo.p4:5:32: pkt.extract must precede counter operations and pkt.advance in a state",
		},
		{
			name: "extract_after_counter",
			body: `state start { pc.decrement(1); pkt.extract(hdr); transition accept; }`,
			want: "vocab/foo.p4:5:33: pkt.extract must precede counter operations and pkt.advance in a state",
		},
		{
			name: "cursor_dependent_counter_after_advance",
			body: `state start { pkt.extract(hdr); pkt.advance(8); pc.set((bit<8>)(hdr.length + 0)); transition accept; }`,
			want: "vocab/foo.p4:5:50: cursor-dependent counter operation must precede pkt.advance",
		},
		{
			name: "extract_error_precedes_push_count",
			body: `state start { pkt.extract(opts.next); pkt.extract(opts.next); pkt.extract(nope); transition accept; }`,
			want: "vocab/foo.p4:5:64: extract(nope) targets parser variable \"nope\" which is not an `out` header parameter",
		},
		{
			name: "push_count_precedes_transition_error",
			body: `state start { pkt.extract(opts.next); pkt.extract(opts.next); transition nowhere; }`,
			want: "vocab/foo.p4:5:2: state \"start\" pushes 2 stack entries; MVP allows at most one stack push per state",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := headers + parserCounterExtern +
				`parser P(packet_in pkt, out foo_h hdr, out foo_opt_h[4] opts) { ParserCounter() pc;
 ` + tc.body + `
}`
			requireLoadError(t, src, tc.want)
		})
	}
}

// TestBuildStateKeepsStatementOrder pins that the extracts, advances
// and counter operations of one state are kept in source order.
func TestBuildStateKeepsStatementOrder(t *testing.T) {
	src := `header foo_h { bit<8> length; bit<8> kind; }
header foo_opt_h { bit<8> data; }
header foo_aux_h { bit<16> data; }
` + parserCounterExtern + `parser P(packet_in pkt, out foo_h hdr, out foo_aux_h aux, out foo_opt_h[4] opts) { ParserCounter() pc;
 state start { pkt.extract(hdr); pkt.extract(aux); pkt.extract(opts.next); pc.decrement(2); pc.decrement(1); pkt.advance(8); pkt.advance(16); pc.decrement(3); transition accept; }
}`
	v, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	m := v["foo"].ParseStateMachine
	if m == nil || len(m.States) != 1 {
		t.Fatalf("machine = %+v, want one state", m)
	}
	st := m.States[0]
	if len(st.Extracts) != 3 || st.Extracts[0].OutParam != "hdr" || st.Extracts[1].OutParam != "aux" || !st.Extracts[2].IsStackPush || st.Extracts[2].StackName != "opts" {
		t.Errorf("Extracts = %+v, want hdr, aux, opts.next", st.Extracts)
	}
	if len(st.Advances) != 2 || st.Advances[0].LiteralBytes != 1 || st.Advances[1].LiteralBytes != 2 {
		t.Errorf("Advances = %+v, want 1 then 2 literal bytes", st.Advances)
	}
	if len(st.Counters) != 3 || st.Counters[0].LiteralBytes != 2 || st.Counters[1].LiteralBytes != 1 || st.Counters[2].LiteralBytes != 3 {
		t.Errorf("Counters = %+v, want decrements by 2, 1, 3", st.Counters)
	}
	if st.Trans.Kind != TransAccept {
		t.Errorf("Trans = %+v, want accept", st.Trans)
	}
}

// TestBuildSelectRejects pins the key and case checks of buildSelect.
func TestBuildSelectRejects(t *testing.T) {
	const headers = `header foo_h { bit<8> length; bit<8> kind; }
header foo_opt_h { bit<8> data; }
`
	cases := []struct {
		name string
		sel  string
		want string
	}{
		{
			name: "unknown_parser_parameter",
			sel:  `select(nope.kind) { 1: accept; default: reject; }`,
			want: "vocab/foo.p4:6:21: select key \"nope.kind\" references unknown parser parameter \"nope\"",
		},
		{
			name: "unknown_field",
			sel:  `select(hdr.nope) { 1: accept; default: reject; }`,
			want: "vocab/foo.p4:6:21: select key \"hdr.nope\" references unknown field \"nope\" in header \"foo_h\"",
		},
		{
			name: "stack_key_not_last",
			sel:  `select(opts.kind) { 1: accept; default: reject; }`,
			want: "vocab/foo.p4:6:21: select key \"opts.kind\" on stack \"opts\" must be opts.last.<field>",
		},
		{
			name: "lookahead_width",
			sel:  `select(pkt.lookahead<bit<32>>()) { 1: accept; default: reject; }`,
			want: "vocab/foo.p4:6:21: `pkt.lookahead<bit<32>>()` select keys must be 8, 16, or 24 bits; for other widths, slice the value inside a pkt.advance arg or extract a header first",
		},
		{
			name: "undeclared_counter",
			sel:  `select(qc.is_zero()) { true: accept; default: reject; }`,
			want: "vocab/foo.p4:6:21: select key references undeclared counter \"qc\"",
		},
		{
			name: "key_error_precedes_case_error",
			sel:  `select(hdr.kind, hdr.nope) { (1, 1): nowhere; default: reject; }`,
			want: "vocab/foo.p4:6:31: select key \"hdr.nope\" references unknown field \"nope\" in header \"foo_h\"",
		},
		{
			name: "unknown_case_target",
			sel:  `select(hdr.kind) { 1: nowhere; default: reject; }`,
			want: "vocab/foo.p4:6:33: transition target \"nowhere\" is not a known state",
		},
		{
			name: "unknown_default_target",
			sel:  `select(hdr.kind) { 1: accept; default: nowhere; }`,
			want: "vocab/foo.p4:6:44: transition target \"nowhere\" is not a known state",
		},
		{
			name: "two_defaults",
			sel:  `select(hdr.kind) { 1: accept; default: reject; default: accept; }`,
			want: "vocab/foo.p4:6:61: `transition select` has two `default` cases",
		},
		{
			name: "too_many_keys",
			sel:  `select(hdr.kind, hdr.kind, hdr.kind, hdr.kind, hdr.kind, hdr.kind, hdr.kind, hdr.kind, hdr.kind) { default: reject; }`,
			want: "vocab/foo.p4:6:14: `transition select` has 9 keys; MVP cap is 3",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := headers + parserCounterExtern +
				`parser P(packet_in pkt, out foo_h hdr, out foo_opt_h[4] opts) { ParserCounter() pc;
 state start { pkt.extract(hdr);
  transition ` + tc.sel + `
 }
}`
			requireLoadError(t, src, tc.want)
		})
	}
}

// TestBuildSelectKeysAndCases pins the SelectOp built from a select
// that mixes the three key kinds: keys and cases stay in source order
// and the default case sets Default.
func TestBuildSelectKeysAndCases(t *testing.T) {
	src := `header foo_h { bit<8> length; bit<8> kind; }
` + parserCounterExtern + `parser P(packet_in pkt, out foo_h hdr) { ParserCounter() pc;
 state start { pkt.extract(hdr);
  transition select(pc.is_zero(), hdr.kind, pkt.lookahead<bit<16>>()) {
   (true, 1, _): accept;
   (false, 2, 7): next;
   default: next;
  }
 }
 state next { transition accept; }
}`
	v, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	m := v["foo"].ParseStateMachine
	if m == nil || len(m.States) != 2 {
		t.Fatalf("machine = %+v, want two states", m)
	}
	sel := m.States[0].Trans.Select
	if sel == nil {
		t.Fatalf("start has no select: %+v", m.States[0].Trans)
	}
	if len(sel.Keys) != 3 {
		t.Fatalf("Keys = %+v, want 3", sel.Keys)
	}
	if k := sel.Keys[0]; k.Kind != SelectKeyCounterIsZero || k.Counter != "pc" {
		t.Errorf("Keys[0] = %+v, want pc.is_zero()", k)
	}
	if k := sel.Keys[1]; k.Kind != SelectKeyField || k.Field.HeaderName != "foo_h" || k.Field.FieldName != "kind" || k.Field.BitOffset != 8 || k.Field.BitWidth != 8 {
		t.Errorf("Keys[1] = %+v, want foo_h.kind at bit 8 width 8", k)
	}
	if k := sel.Keys[2]; k.Kind != SelectKeyLookahead || k.Bits != 16 {
		t.Errorf("Keys[2] = %+v, want a 16-bit lookahead", k)
	}
	if sel.Default != 1 {
		t.Errorf("Default = %d, want 1 (state next)", sel.Default)
	}
	if len(sel.Cases) != 2 {
		t.Fatalf("Cases = %+v, want 2", sel.Cases)
	}
	c0, c1 := sel.Cases[0], sel.Cases[1]
	if c0.Target != StateAccept || len(c0.Values) != 3 ||
		c0.Values[0] != (MatchVal{IsBool: true, Bool: true}) || c0.Values[1] != (MatchVal{Value: 1}) || c0.Values[2] != (MatchVal{IsWildcard: true}) {
		t.Errorf("Cases[0] = %+v, want (true, 1, _): accept", c0)
	}
	if c1.Target != 1 || len(c1.Values) != 3 ||
		c1.Values[0] != (MatchVal{IsBool: true}) || c1.Values[1] != (MatchVal{Value: 2}) || c1.Values[2] != (MatchVal{Value: 7}) {
		t.Errorf("Cases[1] = %+v, want (false, 2, 7): next", c1)
	}
}

// TestVariableTailAnnotationRejects pins every reject of
// lowerKunaiVariableTail, in the order the keys are checked.
func TestVariableTailAnnotationRejects(t *testing.T) {
	cases := []struct {
		name string
		ann  string
		want string
	}{
		{"unknown_key", `len_field=len, scale=4, bogus=1`, "vocab/foo.p4:2:1: @kunai_variable_tail does not accept key \"bogus\""},
		{"missing_len_field", `scale=4`, "vocab/foo.p4:2:1: @kunai_variable_tail on header \"foo_ext_h\" is missing required key `len_field`"},
		{"len_field_not_ident", `len_field=4, scale=4`, "vocab/foo.p4:2:1: @kunai_variable_tail.len_field must be an identifier (got 0)"},
		{"len_field_unknown", `len_field=nope, scale=4`, "vocab/foo.p4:2:1: @kunai_variable_tail.len_field references unknown field \"nope\" in header \"foo_ext_h\""},
		{"len_field_crosses_byte", `len_field=wide, scale=4`, "vocab/foo.p4:2:1: @kunai_variable_tail.len_field \"wide\" crosses a byte boundary (bits [8,20) — only single-byte fields are supported)"},
		{"missing_scale", `len_field=len`, "vocab/foo.p4:2:1: @kunai_variable_tail is missing required int key \"scale\""},
		{"scale_not_int", `len_field=len, scale=four`, "vocab/foo.p4:2:1: @kunai_variable_tail.scale must be an int literal"},
		{"scale_zero", `len_field=len, scale=0`, "vocab/foo.p4:2:1: @kunai_variable_tail.scale must be a positive power of two (got 0)"},
		{"scale_not_power_of_two", `len_field=len, scale=6`, "vocab/foo.p4:2:1: @kunai_variable_tail.scale must be a positive power of two (got 6)"},
		{"mask_not_int", `len_field=len, scale=4, mask=all`, "vocab/foo.p4:2:1: @kunai_variable_tail.mask must be an int literal"},
		{"mask_zero", `len_field=len, scale=4, mask=0`, "vocab/foo.p4:2:1: @kunai_variable_tail.mask=0 makes the trail length always zero — unintended"},
		{"mask_too_wide", `len_field=len, scale=4, mask=0x10`, "vocab/foo.p4:2:1: @kunai_variable_tail.mask=0x10 exceeds the 4-bit field \"len\" (max 0xf)"},
		{"shift_not_int", `len_field=len, scale=4, shift=none`, "vocab/foo.p4:2:1: @kunai_variable_tail.shift must be an int literal"},
		{"base_not_int", `len_field=len, scale=4, base=none`, "vocab/foo.p4:2:1: @kunai_variable_tail.base must be an int literal"},
		{"base_too_large", `len_field=len, scale=4, base=4294967304`, "vocab/foo.p4:2:1: @kunai_variable_tail.base=4294967304 is larger than 65535"},
		{"scale_too_large", `len_field=len, scale=131072`, "vocab/foo.p4:2:1: @kunai_variable_tail.scale=131072 is larger than 65535"},
		{"min_total_not_int", `len_field=len, scale=4, min_total=none`, "vocab/foo.p4:2:1: @kunai_variable_tail.min_total must be an int literal"},
		{"min_total_not_multiple", `len_field=len, scale=4, min_total=6`, "vocab/foo.p4:2:1: @kunai_variable_tail.min_total=6 must be a multiple of scale=4 below 65536"},
		{"min_total_too_large", `len_field=len, scale=4, min_total=65536`, "vocab/foo.p4:2:1: @kunai_variable_tail.min_total=65536 must be a multiple of scale=4 below 65536"},
		{"mask_before_shift", `len_field=len, scale=4, min_total=6, base=none, shift=none, mask=0`, "vocab/foo.p4:2:1: @kunai_variable_tail.mask=0 makes the trail length always zero — unintended"},
		{"shift_before_base", `len_field=len, scale=4, min_total=6, base=none, shift=none`, "vocab/foo.p4:2:1: @kunai_variable_tail.shift must be an int literal"},
		{"base_before_min_total", `len_field=len, scale=4, min_total=6, base=none`, "vocab/foo.p4:2:1: @kunai_variable_tail.base must be an int literal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := `header foo_h { bit<8> a; }
@kunai_variable_tail[` + tc.ann + `]
header foo_ext_h { bit<4> pad; bit<4> len; bit<12> wide; bit<4> rest; }`
			requireLoadError(t, src, tc.want)
		})
	}
}

// TestVariableTailAnnotationLowering pins the VariableTailSpec built
// from the optional keys and from their defaults.
func TestVariableTailAnnotationLowering(t *testing.T) {
	cases := []struct {
		name string
		ann  string
		want VariableTailSpec
	}{
		{
			name: "defaults",
			ann:  `len_field=len, scale=4`,
			want: VariableTailSpec{LenFieldByteOff: 1, LenMask: 0x3C, LenShift: 2, Scale: 4},
		},
		{
			name: "all_keys",
			ann:  `len_field=len, scale=8, mask=0x7, shift=3, base=5, min_total=16`,
			want: VariableTailSpec{LenFieldByteOff: 1, LenMask: 0x1C, LenShift: 3, Scale: 8, Base: 5, MinTotal: 16},
		},
		{
			name: "zero_shift_and_base",
			ann:  `len_field=len, scale=1, shift=0, base=0, min_total=0`,
			want: VariableTailSpec{LenFieldByteOff: 1, LenMask: 0x3C, LenShift: 0, Scale: 1},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := `header foo_h { bit<8> a; }
@kunai_variable_tail[` + tc.ann + `]
header foo_ext_h { bit<8> kind; bit<2> pad; bit<4> len; bit<2> rest; }`
			v, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
			if err != nil {
				t.Fatal(err)
			}
			ann := v["foo"].HeaderAnnotations["foo_ext_h"]
			if ann == nil || ann.VariableTail == nil {
				t.Fatalf("foo_ext_h has no @kunai_variable_tail: %+v", v["foo"].HeaderAnnotations)
			}
			if *ann.VariableTail != tc.want {
				t.Errorf("VariableTail = %+v, want %+v", *ann.VariableTail, tc.want)
			}
		})
	}
}

// TestParserParamAnnotationRejects pins the structural checks
// forEachParserParamAnnotation runs before a reader sees an annotation,
// and that a different annotation on the same parameter is skipped.
func TestParserParamAnnotationRejects(t *testing.T) {
	cases := []struct {
		name   string
		params string
		want   string
	}{
		{
			name:   "unknown_key",
			params: `@kunai_stack_count[field=b, bogus=1] out seg_h[8] segments`,
			want:   "vocab/foo.p4:3:40: @kunai_stack_count does not accept key \"bogus\"",
		},
		{
			name:   "unknown_key_precedes_shape",
			params: `@kunai_stack_count[field=b, bogus=1] out foo_h other`,
			want:   "vocab/foo.p4:3:40: @kunai_stack_count does not accept key \"bogus\"",
		},
		{
			name:   "not_an_array",
			params: `@kunai_stack_count[field=b] out foo_h other`,
			want:   "vocab/foo.p4:3:40: @kunai_stack_count only applies to `out X[N] name` parameters (got \"other\")",
		},
		{
			name:   "duplicate_on_one_param",
			params: `@kunai_stack_count[field=b] @kunai_layout[after=primary] @kunai_stack_count[field=a] out seg_h[8] segments`,
			want:   "vocab/foo.p4:3:97: parameter \"segments\" has multiple @kunai_stack_count annotations",
		},
		{
			name:   "second_param_rejected_after_first_accepted",
			params: `@kunai_stack_count[field=b] out seg_h[8] segments, @kunai_stack_count[field=a] out foo_h other`,
			want:   "vocab/foo.p4:3:91: @kunai_stack_count only applies to `out X[N] name` parameters (got \"other\")",
		},
		{
			name:   "missing_field",
			params: `@kunai_stack_count[offset=1] out seg_h[8] segments`,
			want:   "vocab/foo.p4:3:40: @kunai_stack_count on parameter \"segments\" is missing required key `field`",
		},
		{
			name:   "field_not_ident",
			params: `@kunai_stack_count[field=1] out seg_h[8] segments`,
			want:   "vocab/foo.p4:3:40: @kunai_stack_count.field must be an identifier (got 0)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := `header foo_h { bit<8> a; bit<8> b; }
header seg_h { bit<128> addr; }
parser P(packet_in pkt, out foo_h hdr, ` + tc.params + `) {
 state start { pkt.extract(hdr); transition accept; }
}`
			requireLoadError(t, src, tc.want)
		})
	}
}

// TestStackCountOfCounterWalk: a stack that the parser fills by a counter
// gets its count from what seeds the counter, and an explicit
// @kunai_stack_count that says something else is refused.
func TestStackCountOfCounterWalk(t *testing.T) {
	const walk = `header foo_h { bit<8> next; bit<8> left; bit<8> last; bit<8> pad; }
header seg_h { bit<128> addr; }
` + parserCounterExtern + `@kunai_option_region[on_fault=fail]
parser P(packet_in pkt, out foo_h hdr, ANNOTATION out seg_h[8] segments) { ParserCounter() pc;
 state start { pkt.extract(hdr); pc.set((bit<8>)(hdr.last + 1)); transition walk; }
 state walk { transition select(pc.is_zero()) { true: accept; false: consume_seg; } }
 state consume_seg { pkt.extract(segments.next); pc.decrement(1); transition walk; }
}`
	cases := []struct {
		name       string
		annotation string
		refusal    string
	}{
		{"derived", ``, ""},
		{"the same", `@kunai_stack_count[field=last, offset=1]`, ""},
		{"another field", `@kunai_stack_count[field=left, offset=1]`, `vocab/foo.p4: @kunai_stack_count gives stack "segments" left + 1 entries, but the parser pushes last + 1 of them; drop the annotation, which such a stack does not need`},
		{"another offset", `@kunai_stack_count[field=last]`, `vocab/foo.p4: @kunai_stack_count gives stack "segments" last + 0 entries, but the parser pushes last + 1 of them; drop the annotation, which such a stack does not need`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.Replace(walk, "ANNOTATION", tc.annotation, 1)
			if tc.refusal != "" {
				requireLoadError(t, src, tc.refusal)
				return
			}
			v, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
			if err != nil {
				t.Fatal(err)
			}
			counts := v["foo"].StackCounts
			if len(counts) != 1 || counts["segments"] == nil {
				t.Fatalf("StackCounts = %+v, want one entry for segments", counts)
			}
			if want := (StackCountSpec{ByteOff: 2, Addend: 1}); *counts["segments"] != want {
				t.Errorf("StackCounts[segments] = %+v, want %+v", *counts["segments"], want)
			}
		})
	}
}

// TestLoadFileRejects pins loadFile's own diagnostics and their
// precedence over the later phases.
func TestLoadFileRejects(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "duplicate_header_precedes_missing_primary",
			src:  `header bar_h { bit<8> a; } header bar_h { bit<8> a; }`,
			want: "vocab/foo.p4:1:28: duplicate header \"bar_h\"",
		},
		{
			name: "missing_primary_lists_headers_in_order",
			src:  `header zed_h { bit<8> a; } header bar_h { bit<8> a; }`,
			want: "vocab/foo.p4: missing primary header \"foo_h\" (declared headers: [zed_h bar_h])",
		},
		{
			name: "missing_primary_precedes_const_error",
			src:  `header bar_h { bit<8> a; } const bit<8> NOPE = 1;`,
			want: "vocab/foo.p4: missing primary header \"foo_h\" (declared headers: [bar_h])",
		},
		{
			name: "const_error_precedes_parser_error",
			src: `header foo_h { bit<8> a; } const bit<8> NOPE = 1;
parser P(packet_in pkt, out nope_h hdr) { state start { transition accept; } }`,
			want: "vocab/foo.p4: const \"NOPE\" must begin with \"FOO_\" (self-prefix derived from filename)",
		},
		{
			name: "chain_end_unknown_field",
			src:  `header foo_h { bit<8> a; } const bit<8> FOO_MAX_DEPTH = 4; const bit<8> FOO_CHAIN_END_NOPE = 1;`,
			want: "vocab/foo.p4: CHAIN_END const \"FOO_CHAIN_END_NOPE\" references unknown field \"nope\"",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireLoadError(t, tc.src, tc.want)
		})
	}
}

// TestLoadFileRejectsEmptyProtocolName pins that a file named just
// ".p4" has no protocol name to load under.
func TestLoadFileRejectsEmptyProtocolName(t *testing.T) {
	_, err := Load(fstest.MapFS{"vocab/.p4": {Data: []byte(`header _h { bit<8> a; }`)}}, "vocab")
	want := "vocab/.p4: empty protocol name after stripping .p4"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

// TestLoadEnumSelectArm pins the type check of an `<Enum>.<MEMBER>`
// select arm against its key: the key is a field of that enum, or a
// bit<N> of the enum's width. p4c rejects the other shapes as type
// errors; without the check they would load and never match.
func TestLoadEnumSelectArm(t *testing.T) {
	const decls = `
enum bit<4> ver_t { V1 = 1, V2 = 2 }
enum bit<4> other_t { X = 1 }
enum bit<8> wide_t { W = 1 }
header foo_h { bit<1> o; bit<3> pad; ver_t ver; bit<4> nib; bit<4> pad2; bit<8> b; }
`
	cases := []struct {
		name string
		sel  string
		want string // empty: loads
	}{
		{"same_enum_key", "h.ver) { ver_t.V2", ""},
		{"plain_key_same_width", "h.nib) { ver_t.V2", ""},
		{"tuple", "h.ver, h.b) { (ver_t.V1, wide_t.W)", ""},
		{"one_bit_key", "h.o) { ver_t.V2", "select arm ver_t.V2 is a bit<4> enum value but key h.o is bit<1>"},
		{"wider_enum", "h.nib) { wide_t.W", "select arm wide_t.W is a bit<8> enum value but key h.nib is bit<4>"},
		{"narrower_enum", "h.b) { ver_t.V1", "select arm ver_t.V1 is a bit<4> enum value but key h.b is bit<8>"},
		{"other_enum_key", "h.ver) { other_t.X", "select arm other_t.X does not match key h.ver, whose type is enum ver_t"},
		{"tuple_second_slot", "h.ver, h.b) { (ver_t.V1, ver_t.V1)", "select arm ver_t.V1 is a bit<4> enum value but key h.b is bit<8>"},
		{"lookahead_key", "pkt.lookahead<bit<8>>()) { ver_t.V1", "select arm ver_t.V1 is a bit<4> enum value but key pkt.lookahead<bit<8>>() is bit<8>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := decls + "parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition select(" +
				tc.sel + ": accept; default: reject; } } }"
			_, err := Load(fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}, "vocab")
			if tc.want == "" {
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestLoadLiteralSelectArm pins the type check of a literal select arm:
// a number must fit the key's bits, true/false only goes with a
// `<counter>.is_zero()` key, and that key otherwise takes only `_`. Without it
// such an arm loads and never matches, or matches as 0 (true included).
func TestLoadLiteralSelectArm(t *testing.T) {
	const decls = `
header foo_h { bit<4> nib; bit<4> pad; bit<8> b; }
`
	cases := []struct {
		name string
		sel  string
		want string // empty: loads
	}{
		{"fits", "h.b) { 255", ""},
		{"fits_nibble", "h.nib) { 15", ""},
		{"too_wide", "h.b) { 256", "select arm 256 does not fit key h.b, which is bit<8>"},
		{"too_wide_nibble", "h.nib) { 22", "select arm 22 does not fit key h.nib, which is bit<4>"},
		{"tuple_second_slot", "h.nib, h.b) { (1, 300)", "select arm 300 does not fit key h.b, which is bit<8>"},
		{"bool_on_field", "h.b) { true", "select arm true for key h.b, which is bit<8>"},
		{"lookahead_too_wide", "pkt.lookahead<bit<8>>()) { 256", "select arm 256 does not fit key pkt.lookahead<bit<8>>(), which is bit<8>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := decls + "parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition select(" +
				tc.sel + ": accept; default: reject; } } }"
			_, err := Load(fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}, "vocab")
			if tc.want == "" {
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestLoadIsZeroSelectArmNumber pins that a `<counter>.is_zero()` key
// takes only true/false: srv6.p4's walk with `1:` in place of `true:`.
func TestLoadIsZeroSelectArmNumber(t *testing.T) {
	// srv6 dispatches from ipv6, so the whole bundled set loads with it.
	fsys := fstest.MapFS{}
	paths, err := fs.Glob(protocols.FS, "*.p4")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		src, err := fs.ReadFile(protocols.FS, p)
		if err != nil {
			t.Fatal(err)
		}
		if p == "srv6.p4" {
			edited := strings.Replace(string(src), "true:  accept;", "1:  accept;", 1)
			if edited == string(src) {
				t.Fatal("srv6.p4 has no `true:  accept;` arm to edit")
			}
			src = []byte(edited)
		}
		fsys["vocab/"+p] = &fstest.MapFile{Data: src}
	}
	want := "select arm 1 for a `<counter>.is_zero()` key, which only matches the literals true/false"
	if _, err := Load(fsys, "vocab"); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want it to contain %q", err, want)
	}
}

// TestParseBoundsCraftedInput: p4lite refuses sizes that would exhaust
// the stack or wrap an integer, and still parses the largest valid ones.
func TestParseBoundsCraftedInput(t *testing.T) {
	parens := func(n int) string { return strings.Repeat("(", n) + "true" + strings.Repeat(")", n) }
	chain := func(n int) string { return "eth.x == 1" + strings.Repeat(" || eth.x == 1", n-1) }
	state := func(body string) string {
		return "header foo_h { bit<8> b; }\nparser F(packet_in pkt, out foo_h hdr) { state start { pkt.extract(hdr); " + body + " } }"
	}
	for _, tc := range []struct {
		name, src, want string
	}{
		{"deep_parens", "const bool D = " + parens(100000) + ";", "const expression has more than 1024 terms"},
		{"deep_not", "const bool D = " + strings.Repeat("!", 100000) + "true;", "const expression has more than 1024 terms"},
		{"long_chain", "const bool D = " + chain(513) + ";", "const expression has more than 1024 terms"},
		{"parens_at_limit", "const bool D = " + parens(1023) + ";", ""},
		{"two_chains_at_limit", "const bool A = " + chain(512) + ";\nconst bool B = " + chain(512) + ";", ""},
		{"wide_lookahead", state("transition select(pkt.lookahead<bit<9223372036854775824>>()) { 1: accept; default: reject; }"),
			"pkt.lookahead<bit<9223372036854775824>>() is wider than 4096 bits"},
		{"lookahead_slice_past_64_bits", state("pkt.advance(((bit<32>)pkt.lookahead<bit<104>>()[7:0]) << 3); transition accept;"), ""},
		{"shift_past_window", state("pkt.advance(((bit<64>)(hdr.b - 2)) << 34); transition accept;"), "shift S=34 is larger than 12"},
		{"array_too_large", "header foo_h { bit<8> b; }\nparser F(packet_in pkt, out foo_h[4294967297] s) { state start { transition accept; } }",
			"array size 4294967297 must be between 1 and 65535"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p4lite.Parse([]byte(tc.src), "foo.p4")
			if tc.want == "" {
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestLoadRejectsEnumMemberKunaiWord: an enum member named like a word
// of the filter language could be written in a bracket but not in a
// where clause, so the load refuses it.
func TestLoadRejectsEnumMemberKunaiWord(t *testing.T) {
	for word := range kunaiWhereWords {
		t.Run(word, func(t *testing.T) {
			src := "enum bit<8> k_t { A = 1, " + word + " = 2 }\nheader foo_h { k_t k; }\n" +
				"parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }"
			_, err := Load(fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}, "vocab")
			// `in`, `true`, `false` and `action` are P4-16 keywords and
			// fail in p4lite before the loader sees them.
			want := "is a word of the Kunai filter language"
			switch word {
			case "in", "true", "false":
				want = "cannot be an enum member name"
			case "action":
				want = `p4lite does not support "action"`
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want it to contain %q", err, want)
			}
		})
	}
}
