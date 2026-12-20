package codegen

import (
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
)

// foldBooleanConstants removes constant control-flow arms before emitting BPF.
// Delegates to ir.FoldBooleanConstants so resolver-side runtime-offset
// marking and codegen demand/emission see the exact same folded view.
func foldBooleanConstants(w *ir.Condition) *ir.Condition {
	return ir.FoldBooleanConstants(w)
}

func foldBooleanConstantsForProgram(p *ir.Program, w *ir.Condition) *ir.Condition {
	if p == nil {
		return ir.FoldBooleanConstants(w)
	}
	return ir.FoldBooleanConstantsWithLayers(p.Layers, w)
}

func isBoolLiteral(x *ir.Condition) bool { return x != nil && x.Kind == ast.WAtomBoolLit }
