package p4lite

import (
	"reflect"
	"testing"
)

// These tests pin the exact diagnostics (message and position) of
// parseConst, parseParser and parseCase for malformed input, including
// a lexer error at each point where they consume a token, plus the AST
// of the accepted shapes the other tests do not spell out.

// requireParseError parses src and requires the exact error text want.
func requireParseError(t *testing.T, src, want string) {
	t.Helper()
	_, err := Parse([]byte(src), "t.p4")
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	if err.Error() != want {
		t.Errorf("err = %q\nwant  %q", err.Error(), want)
	}
}

func TestParseConstRejects(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"eof_after_const", `const`, "t.p4:1:6: expected 'bool', 'bit<N>', or 'tuple<...>' in const, got EOF"},
		{"unknown_type", `const foo X = 1;`, "t.p4:1:7: expected 'bool', 'bit<N>', or 'tuple<...>' in const, got identifier"},
		{"lexer_error_after_bool", `const bool $`, "t.p4:1:12: unexpected character '$'"},
		{"lexer_error_after_bit", `const bit $`, "t.p4:1:11: unexpected character '$'"},
		{"missing_langle", `const bit 8> X = 1;`, "t.p4:1:11: expected '<', got integer (\"8\")"},
		{"width_not_int", `const bit<x> X = 1;`, "t.p4:1:11: expected integer, got identifier (\"x\")"},
		{"width_zero", `const bit<0> X = 0;`, "t.p4:1:11: const bit width 0 out of range [1,64]"},
		{"width_too_large", `const bit<65> X = 1;`, "t.p4:1:11: const bit width 65 out of range [1,64]"},
		{"missing_rangle", `const bit<8 X = 1;`, "t.p4:1:13: expected '>', got identifier (\"X\")"},
		{"missing_name", `const bit<8> = 1;`, "t.p4:1:14: expected identifier, got '=' (\"=\")"},
		{"bool_missing_name", `const bool = true;`, "t.p4:1:12: expected identifier, got '=' (\"=\")"},
		{"missing_equals", `const bit<8> X 1;`, "t.p4:1:16: expected '=', got integer (\"1\")"},
		{"bool_value_not_bool", `const bool X = 1;`, "t.p4:1:16: expected boolean expression in const bool, got integer literal"},
		{"lexer_error_after_bool_value", `const bool X = true $`, "t.p4:1:21: unexpected character '$'"},
		{"int_value_not_int", `const bit<8> X = true;`, "t.p4:1:18: expected integer, got 'true' (\"true\")"},
		{"int_value_overflow", `const bit<8> X = 256;`, "t.p4:1:18: value 256 does not fit in bit<8>"},
		{"int_missing_semi", `const bit<8> X = 1`, "t.p4:1:19: expected ';', got EOF (\"\")"},
		{"bool_missing_semi", `const bool X = false`, "t.p4:1:21: expected ';', got EOF (\"\")"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireParseError(t, tc.src, tc.want)
		})
	}
}

func TestParseConstShapes(t *testing.T) {
	src := `const bool A = false;
const bool B = true;
const bit<64> C = 18446744073709551615;
const bit<1> D = 1;
const bit<63> E = 9223372036854775807;`
	f, err := Parse([]byte(src), "t.p4")
	if err != nil {
		t.Fatal(err)
	}
	want := []Const{
		{Name: "A", IsBool: true, Pos: Position{Line: 1, Col: 1}},
		{Name: "B", IsBool: true, Bool: true, Pos: Position{Line: 2, Col: 1}},
		{Name: "C", Bits: 64, Int: 18446744073709551615, Pos: Position{Line: 3, Col: 1}},
		{Name: "D", Bits: 1, Int: 1, Pos: Position{Line: 4, Col: 1}},
		{Name: "E", Bits: 63, Int: 9223372036854775807, Pos: Position{Line: 5, Col: 1}},
	}
	if len(f.Consts) != len(want) {
		t.Fatalf("consts = %d, want %d", len(f.Consts), len(want))
	}
	for i, w := range want {
		if !reflect.DeepEqual(*f.Consts[i], w) {
			t.Errorf("const[%d] = %+v, want %+v", i, *f.Consts[i], w)
		}
	}
}

func TestParseParserRejects(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"missing_name", `parser (packet_in pkt) {}`, "t.p4:1:8: expected identifier, got '(' (\"(\")"},
		{"missing_lparen", `parser P {}`, "t.p4:1:10: expected '(', got '{' (\"{\")"},
		{"bad_param_annotation", `parser P(@x(1) packet_in pkt) {}`, "t.p4:1:12: positional annotation form @x(...) is not supported in p4lite; use the structured form @x[k=v, ...]"},
		{"bad_second_annotation", `parser P(@x[k=1] @y packet_in pkt) {}`, "t.p4:1:21: expected '[' to start structured annotation arg list for @y, got 'packet_in'"},
		{"bad_param_direction", `parser P(in h_t hdr) {}`, "t.p4:1:10: expected 'packet_in' or 'out' in parser parameter, got identifier"},
		{"annotation_without_param", `parser P(@x[k=1]) {}`, "t.p4:1:17: expected 'packet_in' or 'out' in parser parameter, got ')'"},
		{"lexer_error_after_param", `parser P(packet_in pkt $`, "t.p4:1:24: unexpected character '$'"},
		{"missing_comma", `parser P(packet_in pkt out h_t hdr) {}`, "t.p4:1:24: expected ')', got 'out' (\"out\")"},
		{"eof_in_params", `parser P(packet_in pkt,`, "t.p4:1:24: expected 'packet_in' or 'out' in parser parameter, got EOF"},
		{"trailing_comma_in_params", `parser P(packet_in pkt,) {}`, "t.p4:1:24: expected 'packet_in' or 'out' in parser parameter, got ')'"},
		{"trailing_comma_in_annotation", `parser P(@a[k=1,] packet_in pkt) {}`, "t.p4:1:17: expected identifier, got ']' (\"]\")"},
		{"trailing_comma_in_select", `parser P(packet_in pkt, out h_t hdr) { state start { transition select(hdr.a,) { default: accept; } } }`, "t.p4:1:78: expected identifier, got ')' (\")\")"},
		{"missing_lbrace", `parser P(packet_in pkt) state start { transition accept; }`, "t.p4:1:25: expected '{', got 'state' (\"state\")"},
		{"bad_state", `parser P(packet_in pkt) { state { transition accept; } }`, "t.p4:1:33: expected identifier, got '{' (\"{\")"},
		{"bad_counter", `parser P(packet_in pkt) { ParserCounter pc; }`, "t.p4:1:41: expected '(', got identifier (\"pc\")"},
		{"duplicate_counter", "parser P(packet_in pkt) {\n ParserCounter() pc;\n state start { transition accept; }\n ParserCounter() pc;\n}", "t.p4:4:2: ParserCounter \"pc\" already declared at 2:2"},
		{"unknown_member", `parser P(packet_in pkt) { foo }`, "t.p4:1:27: expected 'state' or 'ParserCounter' in parser body, got identifier (\"foo\")"},
		{"unknown_member_after_state", `parser P(packet_in pkt) { state start { transition accept; } transition accept; }`, "t.p4:1:62: expected 'state' or 'ParserCounter' in parser body, got 'transition' (\"transition\")"},
		{"eof_in_body", `parser P(packet_in pkt) { state start { transition accept; }`, "t.p4:1:61: expected '}', got EOF (\"\")"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireParseError(t, tc.src, tc.want)
		})
	}
}

// TestParseParserShapes pins the declaration order of params, counters
// and states, which annotations land on which param, and that an empty
// parameter list or body is accepted.
func TestParseParserShapes(t *testing.T) {
	src := `parser P(@a[k=1] @b[x=y] packet_in pkt, out h_t hdr, @c[] out s_t[4] st) {
 ParserCounter() c1;
 state start { transition next; }
 ParserCounter() c2;
 state next { transition reject; }
}
parser Empty() {}`
	f, err := Parse([]byte(src), "t.p4")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Parsers) != 2 {
		t.Fatalf("parsers = %d, want 2", len(f.Parsers))
	}
	par := f.Parsers[0]
	if par.Name != "P" || par.Pos != (Position{Line: 1, Col: 1}) {
		t.Errorf("parser = %q at %s, want P at 1:1", par.Name, par.Pos)
	}
	if len(par.Params) != 3 {
		t.Fatalf("params = %+v, want 3", par.Params)
	}
	annNames := func(p Param) []string {
		var out []string
		for _, a := range p.Annotations {
			out = append(out, a.Name)
		}
		return out
	}
	if p := par.Params[0]; !p.IsPacketIn || p.VarName != "pkt" || !reflect.DeepEqual(annNames(p), []string{"a", "b"}) {
		t.Errorf("params[0] = %+v, want packet_in pkt with @a @b", p)
	}
	if p := par.Params[0]; p.Pos != (Position{Line: 1, Col: 26}) {
		t.Errorf("params[0].Pos = %s, want 1:26 (the param, not its annotations)", p.Pos)
	}
	if p := par.Params[1]; !p.IsOut || p.TypeName != "h_t" || p.VarName != "hdr" || p.IsArray || p.Annotations != nil {
		t.Errorf("params[1] = %+v, want out h_t hdr without annotations", p)
	}
	if p := par.Params[2]; !p.IsOut || !p.IsArray || p.ArraySize != 4 || p.VarName != "st" || !reflect.DeepEqual(annNames(p), []string{"c"}) {
		t.Errorf("params[2] = %+v, want out s_t[4] st with @c", p)
	}
	wantCounters := []CounterInst{
		{Name: "c1", Pos: Position{Line: 2, Col: 2}},
		{Name: "c2", Pos: Position{Line: 4, Col: 2}},
	}
	if !reflect.DeepEqual(par.Counters, wantCounters) {
		t.Errorf("counters = %+v, want %+v", par.Counters, wantCounters)
	}
	if len(par.States) != 2 || par.States[0].Name != "start" || par.States[1].Name != "next" {
		t.Errorf("states = %+v, want start, next", par.States)
	}
	empty := f.Parsers[1]
	if empty.Name != "Empty" || empty.Params != nil || empty.Counters != nil || empty.States != nil {
		t.Errorf("Empty = %+v, want no params, counters or states", empty)
	}
}

func TestParseCaseRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"lexer_error_after_default", `default $`, "t.p4:3:45: unexpected character '$'"},
		{"lexer_error_after_lparen", `( $`, "t.p4:3:39: unexpected character '$'"},
		{"lexer_error_in_tuple_value", `(1 $`, "t.p4:3:40: unexpected character '$'"},
		{"lexer_error_after_tuple_comma", `(1, $`, "t.p4:3:41: unexpected character '$'"},
		{"bad_tuple_value", `(1, :): accept;`, "t.p4:3:41: expected integer, named const, <Enum>.<MEMBER>, '_' or true/false in select match, got ':'"},
		{"tuple_missing_comma", `(1 2): accept;`, "t.p4:3:40: expected ')', got integer (\"2\")"},
		{"tuple_unterminated", `(1, 2: accept;`, "t.p4:3:42: expected ')', got ':' (\":\")"},
		{"tuple_eof", `(1, 2`, "t.p4:3:42: expected ')', got EOF (\"\")"},
		{"tuple_too_few", "\n   (1): accept;", "t.p4:4:4: select case has 1 values, expected 2"},
		{"tuple_too_many", "\n   (1, 2, 3): accept;", "t.p4:4:4: select case has 3 values, expected 2"},
		{"tuple_empty", `(): accept;`, "t.p4:3:37: select case has 0 values, expected 2"},
		{"tuple_trailing_comma", `(1,): accept;`, "t.p4:3:40: expected integer, named const, <Enum>.<MEMBER>, '_' or true/false in select match, got ')'"},
		{"tuple_trailing_comma_two_values", `(1, 2,): accept;`, "t.p4:3:43: expected integer, named const, <Enum>.<MEMBER>, '_' or true/false in select match, got ')'"},
		{"single_value_for_two_keys", "\n   1: accept;", "t.p4:4:4: select case has 1 value, expected 2"},
		{"lexer_error_in_single_value", `1 $`, "t.p4:3:39: unexpected character '$'"},
		{"no_value", `: accept;`, "t.p4:3:37: expected 'default', value (int or true/false), or '(' for select case, got ':'"},
		{"missing_colon", `default accept;`, "t.p4:3:45: expected ':', got 'accept' (\"accept\")"},
		{"missing_colon_after_tuple", `(1, 2) accept;`, "t.p4:3:44: expected ':', got 'accept' (\"accept\")"},
		{"missing_target", `default: ;`, "t.p4:3:46: expected state name or 'accept'/'reject', got ';'"},
		{"missing_semi", `default: accept }`, "t.p4:3:53: expected ';', got '}' (\"}\")"},
		{"arity_error_precedes_missing_colon", `(1) accept;`, "t.p4:3:37: select case has 1 values, expected 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := `parser P(packet_in pkt, out h_t hdr) {
 state start {
  transition select(hdr.a, hdr.b) { ` + tc.body
			requireParseError(t, src, tc.want)
		})
	}
}

// TestParseCaseShapes pins the Case built from each accepted form.
func TestParseCaseShapes(t *testing.T) {
	src := `parser P(packet_in pkt, out h_t hdr) {
 state start {
  transition select(hdr.a, hdr.b) {
   (1, _): accept;
   default: reject;
   (true, 3): start;
  }
 }
 state one {
  transition select(hdr.a) {
   7: accept;
   (8): reject;
   false: one;
   _: start;
  }
 }
}`
	f, err := Parse([]byte(src), "t.p4")
	if err != nil {
		t.Fatal(err)
	}
	states := f.Parsers[0].States
	wantTuple := []Case{
		{Values: []Match{{Value: 1, Pos: Position{Line: 4, Col: 5}}, {IsWildcard: true, Pos: Position{Line: 4, Col: 8}}}, Target: "accept", Pos: Position{Line: 4, Col: 4}},
		{IsDefault: true, Target: "reject", Pos: Position{Line: 5, Col: 4}},
		{Values: []Match{{IsBool: true, Bool: true, Pos: Position{Line: 6, Col: 5}}, {Value: 3, Pos: Position{Line: 6, Col: 11}}}, Target: "start", Pos: Position{Line: 6, Col: 4}},
	}
	if got := states[0].Transition.Select.Cases; !reflect.DeepEqual(got, wantTuple) {
		t.Errorf("tuple cases = %+v\nwant         %+v", got, wantTuple)
	}
	wantSingle := []Case{
		{Values: []Match{{Value: 7, Pos: Position{Line: 11, Col: 4}}}, Target: "accept", Pos: Position{Line: 11, Col: 4}},
		{Values: []Match{{Value: 8, Pos: Position{Line: 12, Col: 5}}}, Target: "reject", Pos: Position{Line: 12, Col: 4}},
		{Values: []Match{{IsBool: true, Pos: Position{Line: 13, Col: 4}}}, Target: "one", Pos: Position{Line: 13, Col: 4}},
		{Values: []Match{{IsWildcard: true, Pos: Position{Line: 14, Col: 4}}}, Target: "start", Pos: Position{Line: 14, Col: 4}},
	}
	if got := states[1].Transition.Select.Cases; !reflect.DeepEqual(got, wantSingle) {
		t.Errorf("single cases = %+v\nwant          %+v", got, wantSingle)
	}
}
