package codegen

import (
	"testing"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// A quantifier whose body folds to false is false itself when that holds
// for every packet: any() always, all() only over a domain that is
// statically non-empty (a declared capacity and no runtime count). The
// quantifier is kept otherwise, with its body unfolded for the walker.
func TestFoldQuantifierOverConstantFalseBody(t *testing.T) {
	pos := ast.Position{Line: 1, Col: 11}
	quantifier := func(kind ast.WhereKind, spec *vocab.ProtocolSpec, capacity int) *ir.Condition {
		layer := &ir.LayerInstance{Spec: spec}
		iter := &ir.FieldRef{Layer: layer, Aux: &ir.AuxRef{OutParam: "entries", Stack: &ir.StackIndex{IsIterator: true}}}
		return &ir.Condition{
			Kind: kind,
			Pos:  pos,
			Inner: &ir.Condition{
				Kind:  ast.WAnd,
				Left:  &ir.Condition{Kind: ast.WAtomLiteralCmp, LiteralField: iter},
				Right: &ir.Condition{Kind: ast.WAtomBoolLit, BoolLitValue: false},
			},
			QuantTarget: &ir.QuantTarget{Layer: layer, OutParam: "entries", Capacity: capacity},
		}
	}
	uncounted := &vocab.ProtocolSpec{Name: "foo"}
	counted := &vocab.ProtocolSpec{Name: "foo", StackCounts: map[string]*vocab.StackCountSpec{"entries": {}}}
	for _, tc := range []struct {
		name      string
		w         *ir.Condition
		wantFalse bool
	}{
		{"any", quantifier(ast.WAny, uncounted, 4), true},
		{"any over a runtime count", quantifier(ast.WAny, counted, 4), true},
		{"any over no capacity", quantifier(ast.WAny, uncounted, 0), true},
		{"all over a static domain", quantifier(ast.WAll, uncounted, 4), true},
		{"all over a runtime count", quantifier(ast.WAll, counted, 4), false},
		{"all over no capacity", quantifier(ast.WAll, uncounted, 0), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := foldBooleanConstants(tc.w)
			if tc.wantFalse {
				if got.Kind != ast.WAtomBoolLit || got.BoolLitValue || got.Pos != pos {
					t.Fatalf("folded to %+v, want the literal false at %v", got, pos)
				}
				return
			}
			if got == tc.w {
				t.Fatalf("returned the caller's node, want a copy")
			}
			if got.Kind != tc.w.Kind || got.Inner != tc.w.Inner || got.QuantTarget != tc.w.QuantTarget {
				t.Fatalf("folded to %+v, want the quantifier with its body unfolded", got)
			}
		})
	}
}

func TestLayerlessFoldedTrueOmitsRejectBlock(t *testing.T) {
	cases := []struct {
		name  string
		where *ir.Condition
	}{
		{"where_true", &ir.Condition{Kind: ast.WAtomBoolLit, BoolLitValue: true}},
		{"where_not_false", &ir.Condition{Kind: ast.WNot, Inner: &ir.Condition{Kind: ast.WAtomBoolLit, BoolLitValue: false}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Gen(&ir.Program{Where: tc.where}, Capabilities{Host: HostLayout{PacketStartsAtPayload: true}})
			if err != nil {
				t.Fatalf("Gen: %v", err)
			}
			for _, ins := range out.Main {
				if ins.Symbol() == dslReject {
					t.Fatalf("unexpected unreachable %q symbol emitted for %s", dslReject, tc.name)
				}
			}
		})
	}
}

// TestGenAnyZeroPushBoundOmitsUnreachableMatchLanding verifies that a
// declare-only pushed stack with zero push sites (pushBound == 0) emits
// constantFail without an unreachable any_match landing symbol.
func TestGenAnyZeroPushBoundOmitsUnreachableMatchLanding(t *testing.T) {
	spec := &vocab.ProtocolSpec{
		Name: "synth",
		ParseStateMachine: &vocab.ParseStateMachine{
			StackRefs: map[string]*vocab.HeaderStack{
				"entries": {Capacity: 4, ElemSize: 4},
			},
		},
	}
	layer := &ir.LayerInstance{Spec: spec}
	iter := &ir.FieldRef{
		Layer: layer,
		Aux:   &ir.AuxRef{OutParam: "entries", Stack: &ir.StackIndex{Capacity: 4, IsIterator: true}},
	}
	w := &ir.Condition{
		Kind:        ast.WAny,
		Inner:       &ir.Condition{Kind: ast.WAtomBoolLit, BoolLitValue: true},
		QuantTarget: &ir.QuantTarget{Layer: layer, OutParam: "entries", Capacity: 4, IterRef: iter},
	}
	ctx := &whereCtx{p: &ir.Program{Layers: []*ir.LayerInstance{layer}}}
	insns, err := ctx.genAny(w, dslReject)
	if err != nil {
		t.Fatalf("genAny: %v", err)
	}
	if len(insns) != 2 || insns[0].OpCode.ALUOp() != asm.Mov || insns[1].OpCode.JumpOp() != asm.JEq || insns[1].Reference() != dslReject {
		t.Fatalf("genAny zero-iter emitted %v, want constantFail(%q) conditional jump", insns, dslReject)
	}
	for _, ins := range insns {
		if sym := ins.Symbol(); sym != "" {
			t.Fatalf("unexpected unreachable landing symbol %q in zero-iteration genAny", sym)
		}
	}
}
