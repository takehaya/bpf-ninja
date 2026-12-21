package p4lite

import (
	"strings"
	"testing"
)

func TestParseConstTupleShapes(t *testing.T) {
	src := `
enum bit<8> sap_t {
    SNAP = 0xAA,
    RAW  = 0xFF,
}
const bit<8> UI = 0x03;
const bool FLAG = true;
const tuple<bit<8>, bit<16>> PAIR = { 0x00, 0x05DC };
const tuple<sap_t, bit<8>, bool> MIXED = { sap_t.SNAP, UI, FLAG };
`
	f, err := Parse([]byte(src), "t.p4")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(f.Consts) != 4 {
		t.Fatalf("consts = %d, want 4", len(f.Consts))
	}
	pair := f.Consts[2]
	if !pair.IsTuple || len(pair.Tuple) != 2 {
		t.Fatalf("PAIR = %+v", pair)
	}
	if pair.Tuple[0].Bits != 8 || pair.Tuple[0].Int != 0 || pair.Tuple[1].Bits != 16 || pair.Tuple[1].Int != 0x05DC {
		t.Errorf("PAIR.Tuple = %+v", pair.Tuple)
	}
	mixed := f.Consts[3]
	if !mixed.IsTuple || len(mixed.Tuple) != 3 {
		t.Fatalf("MIXED = %+v", mixed)
	}
	if mixed.Tuple[0].Enum == nil || mixed.Tuple[0].Enum.Name != "sap_t" || mixed.Tuple[0].EnumMember != "SNAP" || mixed.Tuple[0].Int != 0xAA {
		t.Errorf("MIXED.Tuple[0] = %+v", mixed.Tuple[0])
	}
	if mixed.Tuple[1].Bits != 8 || mixed.Tuple[1].Int != 0x03 {
		t.Errorf("MIXED.Tuple[1] = %+v", mixed.Tuple[1])
	}
	if !mixed.Tuple[2].IsBool || !mixed.Tuple[2].Bool {
		t.Errorf("MIXED.Tuple[2] = %+v", mixed.Tuple[2])
	}
}

func TestParseConstTupleInSelect(t *testing.T) {
	src := `
enum bit<8> sap_t {
    RAW = 0xFF,
}
header h_t { sap_t dsap; bit<8> ssap; }
const tuple<sap_t, bit<8>> RAW_IPX = { sap_t.RAW, 0xFF };
parser P(packet_in pkt, out h_t hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.dsap, hdr.ssap) {
            RAW_IPX: reject;
            default: accept;
        }
    }
}
`
	f, err := Parse([]byte(src), "t.p4")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cs := f.Parsers[0].States[0].Transition.Select.Cases
	if len(cs) != 2 || len(cs[0].Values) != 2 {
		t.Fatalf("cases = %+v", cs)
	}
	if cs[0].Values[0].Value != 0xFF || cs[0].Values[0].Enum == nil || cs[0].Values[0].EnumMember != "RAW" {
		t.Errorf("case[0][0] = %+v", cs[0].Values[0])
	}
	if cs[0].Values[1].Value != 0xFF || cs[0].Values[1].Enum != nil {
		t.Errorf("case[0][1] = %+v", cs[0].Values[1])
	}
}

func TestParseConstTupleRejects(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"empty_type", `const tuple<> X = {};`, "expected 'bool', 'bit<N>', or enum name"},
		{"empty_val", `const tuple<bit<8>> X = {};`, "has 0 values, expected 1"},
		{"too_few", `const tuple<bit<8>, bit<8>> X = { 1 };`, "has 1 values, expected 2"},
		{"too_many", `const tuple<bit<8>> X = { 1, 2 };`, "too many values"},
		{"overflow", `const tuple<bit<8>> X = { 256 };`, "does not fit in bit<8>"},
		{"wrong_enum", "enum bit<8> a_t { A = 1 }\nenum bit<8> b_t { B = 1 }\nconst tuple<a_t> X = { b_t.B };", "expects enum a_t"},
		{"width_mismatch_ref", "const bit<16> W = 1;\nconst tuple<bit<8>> X = { W };", "cannot take bit<16>"},
		{"select_arity_mismatch", `
header h_t { bit<8> a; bit<8> b; }
const tuple<bit<8>> ONE = { 1 };
parser P(packet_in pkt, out h_t h) {
    state start {
        pkt.extract(h);
        transition select(h.a, h.b) {
            ONE: accept;
            default: reject;
        }
    }
}`, `tuple const "ONE" has 1 values, expected 2`},
		{"tuple_in_scalar_slot", `
header h_t { bit<8> a; bit<8> b; }
const tuple<bit<8>, bit<8>> TWO = { 1, 2 };
parser P(packet_in pkt, out h_t h) {
    state start {
        pkt.extract(h);
        transition select(h.a, h.b) {
            (TWO, 1): accept;
            default: reject;
        }
    }
}`, `references tuple const "TWO" where a scalar value is required`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.src), "t.p4")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParseConstBoolExprPrecedence(t *testing.T) {
	// P4-16 binds `&` tighter than `==`, so `gre.flags & 0x1000 == 0x1000`
	// parses as `(gre.flags & 0x1000) == 0x1000`.
	src := `
const bool A = gre.flags & 0x1000 == 0x1000 && (gre.protocol_type == 0x88BE || gre.protocol_type == 0x22EB);
const bool B = !(eth.ethertype > 0x05DC);
`
	f, err := Parse([]byte(src), "t.p4")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	a := f.Consts[0]
	if !a.IsBool || a.Expr == nil || a.Expr.Kind != ConstExprLogicalAnd {
		t.Fatalf("A = %+v", a)
	}
	if a.Expr.Left.Kind != ConstExprCmp || a.Expr.Left.CmpOp != ConstCmpEq || a.Expr.Left.Left.Kind != ConstExprBitAnd {
		t.Errorf("A.Left = %+v; want (flags & 0x1000) == 0x1000", a.Expr.Left)
	}
	if a.Expr.Right.Kind != ConstExprLogicalOr {
		t.Errorf("A.Right = %+v; want LogicalOr", a.Expr.Right)
	}
	b := f.Consts[1]
	if !b.IsBool || b.Expr == nil || b.Expr.Kind != ConstExprNot || b.Expr.Unary.Kind != ConstExprCmp || b.Expr.Unary.CmpOp != ConstCmpGt {
		t.Errorf("B = %+v", b)
	}
}

func TestParseConstBoolExprRejects(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"bare_field", `const bool X = eth.ethertype;`, "expected boolean expression"},
		{"int_and", `const bool X = 1 && 2;`, "expected boolean expression"},
		{"cmp_bitand", `const bool X = (eth.ethertype == 1) & 1 == 1;`, "expected value expression"},
		{"single_pipe", `const bool X = eth.ethertype == 1 | eth.ethertype == 2;`, "unexpected character '|'"},
		{"bool_expr_in_select", `
header h_t { bit<8> a; }
const bool E = eth.ethertype <= 0x05DC;
parser P(packet_in pkt, out h_t h) {
    state start {
        pkt.extract(h);
        transition select(h.a) {
            E: accept;
            default: reject;
        }
    }
}`, `boolean expression const "E"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.src), "t.p4")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}
