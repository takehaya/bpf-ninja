package resolve

import (
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// The tests below pin the wording of every type-system error helper
// against docs/ja/dsl-types.md §8. The catalog there is informally
// formatted but each "code" line should be reproducible by calling
// the matching helper here. If the spec's wording moves the test
// breaks, prompting whoever updated the wording to update both.
//
// We compare on the message body (= without the "<file>:L:C: "
// position prefix that errorf prepends) so the assertions stay
// position-agnostic.

func errorMessage(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		t.Fatal("nil error")
	}
	msg := err.Error()
	if i := strings.Index(msg, ": "); i > 0 {
		// Strip the "1:1: " position prefix.
		return msg[i+2:]
	}
	return msg
}

func TestErrFitInFieldMatchesSpec(t *testing.T) {
	got := errorMessage(t, errFitInField(ast.Position{Line: 1, Col: 1}, 99999, 16, "tcp", "dport"))
	want := "value 99999 does not fit in 16-bit field tcp.dport"
	if got != want {
		t.Errorf("\n  got:  %q\n  want: %q", got, want)
	}
}

func TestErrFitInArithMatchesSpec(t *testing.T) {
	got := errorMessage(t, errFitInArith(ast.Position{Line: 1, Col: 1}, 99999, 16))
	want := "value 99999 does not fit in bit<16> (in arithmetic context)"
	if got != want {
		t.Errorf("\n  got:  %q\n  want: %q", got, want)
	}
}

func TestErrStaticDivZeroMatchesSpec(t *testing.T) {
	for op, want := range map[ast.ArithOp]string{
		ast.ArithDiv: "division by zero",
		ast.ArithMod: "modulo by zero",
	} {
		got := errorMessage(t, errStaticDivZero(ast.Position{Line: 1, Col: 1}, op))
		if got != want {
			t.Errorf("op %v:\n  got:  %q\n  want: %q", op, got, want)
		}
	}
}

func TestErrLiteralFieldShapeMatchesSpec(t *testing.T) {
	ref := &ir.FieldRef{
		Layer: &ir.LayerInstance{Spec: &vocab.ProtocolSpec{Name: "tcp"}},
		Field: &vocab.Field{Name: "dport", Bits: 16},
	}
	got := errorMessage(t, errLiteralFieldShape(ast.Position{Line: 1, Col: 1}, "IPv4 address", 32, ref))
	want := "IPv4 address literal needs a bit<32> field; tcp.dport is bit<16>"
	if got != want {
		t.Errorf("\n  got:  %q\n  want: %q", got, want)
	}
}

func TestErrLiteralFieldShapePrintsSliceAndAux(t *testing.T) {
	ref := &ir.FieldRef{
		Layer: &ir.LayerInstance{Spec: &vocab.ProtocolSpec{Name: "ipv6"}},
		Field: &vocab.Field{Name: "dst", Bits: 128},
		Slice: &ir.FieldSlice{Lo: 64, Hi: 128},
	}
	got := errorMessage(t, errLiteralFieldShape(ast.Position{Line: 1, Col: 1}, "IPv6 address", 128, ref))
	want := "IPv6 address literal needs a bit<128> field; ipv6.dst[64:128] is bit<64>"
	if got != want {
		t.Errorf("\n  got:  %q\n  want: %q", got, want)
	}

	aux := &ir.FieldRef{
		Layer: &ir.LayerInstance{Spec: &vocab.ProtocolSpec{Name: "srv6"}},
		Field: &vocab.Field{Name: "addr", Bits: 128},
		Aux:   &ir.AuxRef{OutParam: "segments", FieldBitWidth: 128},
		Slice: &ir.FieldSlice{Lo: 96, Hi: 128},
	}
	got = errorMessage(t, errLiteralFieldShape(ast.Position{Line: 1, Col: 1}, "IPv6 address", 128, aux))
	want = "IPv6 address literal needs a bit<128> field; srv6.segments.addr[96:128] is bit<32>"
	if got != want {
		t.Errorf("\n  got:  %q\n  want: %q", got, want)
	}
}

// TestFieldRefPathStackElement: a diagnostic names a stack element the
// way the filter reaches it. A stack inside an option keeps its
// `options.<NAME>.` (the stack alone is refused), and a dynamic index is
// printed like a static one.
func TestFieldRefPathStackElement(t *testing.T) {
	for expr, want := range map[string]string{
		"eth/ipv4/tcp where tcp.options.SACK.blocks[1].left == SYN":            "tcp.options.SACK.blocks[1].left has no named constants",
		"eth/ipv4/tcp where any(tcp.options.SACK.blocks.left == SYN)":          "tcp.options.SACK.blocks.left has no named constants",
		"eth/ipv4/udp/gtp where gtp.exts[gtp.msg_type].next_ext == NOPE":       `gtp.exts[gtp.msg_type].next_ext has no named constant "NOPE"`,
		"eth/ipv4/udp/gtp@g where g.exts[g.msg_type].next_ext == NOPE":         `g.exts[g.msg_type].next_ext has no named constant "NOPE"`,
		"eth/ipv4/udp/gtp where gtp.exts[1].next_ext == NOPE":                  `gtp.exts[1].next_ext has no named constant "NOPE"`,
		"eth/ipv4/udp/gtp where gtp.exts[gtp.msg_type].next_ext == 10.0.0.1":   "gtp.exts[gtp.msg_type].next_ext is bit<8>",
		"eth/ipv4/tcp where tcp.options.SACK.blocks[1].left[0:16] == 10.0.0.1": "tcp.options.SACK.blocks[1].left[0:16] is bit<16>",
	} {
		resolveErr(t, expr, nil, want)
	}
}

func TestErrUnknownActionLiteralMatchesSpec(t *testing.T) {
	got := errorMessage(t, errUnknownActionLiteral(ast.Position{Line: 1, Col: 1}, "XDP_FOO", 5))
	want := `unknown action "XDP_FOO" (host accepts 5 symbols)`
	if got != want {
		t.Errorf("\n  got:  %q\n  want: %q", got, want)
	}
}

func TestErrOrderedNotAllowedMatchesSpec(t *testing.T) {
	got := errorMessage(t, errOrderedNotAllowed(ast.Position{Line: 1, Col: 1}, ast.CmpLt, "CIDR"))
	want := "ordered comparison < not allowed for CIDR (CIDR supports only == and !=)"
	if got != want {
		t.Errorf("\n  got:  %q\n  want: %q", got, want)
	}
}

// TestResolveRejectsBareIdentValue locks the resolver's typing reject
// for a bracket predicate whose value is a bare identifier on a field
// without named constants: the name cannot be a constant of the field,
// so the resolver stops it before codegen and says which values a
// predicate takes.
func TestResolveRejectsBareIdentValue(t *testing.T) {
	cases := []string{
		"eth/ipv4/tcp[dport==true]",
		"eth/ipv4/tcp[dport==port]",
		"eth/ipv4/tcp[dport==X]",
		// 'in' list element bare-ident is also rejected — typing rule
		// is per-element, not per-predicate.
		"eth/ipv4/tcp[dport in [443, foo]]",
	}
	for _, expr := range cases {
		f, perr := parser.Parse(expr, "t.dsl", nil)
		if perr != nil {
			t.Fatalf("%s: parse: %v", expr, perr)
		}
		_, err := Resolve(f, loadVocab(t), nil)
		if err == nil {
			t.Errorf("%s: expected reject", expr)
			continue
		}
		if msg := err.Error(); !strings.Contains(msg, "tcp.dport has no named constants, so") || !strings.Contains(msg, "is not a predicate value for it") {
			t.Errorf("%s: error message lacks the typing hint: %v", expr, msg)
		}
	}
}
