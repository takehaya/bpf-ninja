package codegen

import (
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
)

// foldBooleanConstants removes constant control-flow arms before emitting BPF.
// The verifier rejects structurally unreachable branches even when the source
// expression is valid. Copy nodes so compiling never mutates the caller's IR.
func foldBooleanConstants(w *ir.Condition) *ir.Condition {
	if w == nil {
		return nil
	}
	c := *w
	c.Left, c.Right = foldBooleanConstants(w.Left), foldBooleanConstants(w.Right)
	// Quantifier walkers discover iterator bounds from the original inner
	// field references. Fold their instantiated predicates when gen is called,
	// after the walker has established its domain (including empty domains).
	if w.Kind != ast.WAny && w.Kind != ast.WAll {
		c.Inner = foldBooleanConstants(w.Inner)
	}
	c.BoolL, c.BoolR = foldBooleanConstants(w.BoolL), foldBooleanConstants(w.BoolR)
	switch c.Kind {
	case ast.WAny, ast.WAll:
		if quantifierFoldsFalse(w) {
			return boolLiteralAt(false, w.Pos)
		}
	case ast.WNot:
		if isBoolLiteral(c.Inner) {
			return boolLiteralAt(!c.Inner.BoolLitValue, w.Pos)
		}
	case ast.WAnd, ast.WOr:
		if folded, ok := foldJunction(&c); ok {
			return folded
		}
	case ast.WAtomBoolEq:
		if equal, ok := foldBoolEquality(&c); ok {
			return boolLiteralAt(equal, w.Pos)
		}
	}
	return &c
}

// boolLiteralAt is the constant condition v, positioned at pos.
func boolLiteralAt(v bool, pos ast.Position) *ir.Condition {
	return &ir.Condition{Kind: ast.WAtomBoolLit, BoolLitValue: v, Pos: pos}
}

// isBoolLiteral reports whether x is a constant condition.
func isBoolLiteral(x *ir.Condition) bool { return x != nil && x.Kind == ast.WAtomBoolLit }

// quantifierFoldsFalse reports whether the any() / all() w is false for
// every packet because its folded body is.
func quantifierFoldsFalse(w *ir.Condition) bool {
	inner := foldBooleanConstants(w.Inner)
	if !isBoolLiteral(inner) || inner.BoolLitValue {
		return false
	}
	// any(false) is false whatever the domain. all(false) is false
	// when the domain is statically non-empty. A true body is not
	// folded: the quantifier is still false on an absent layer
	// (D-003) and all() on a truncated stack (D-029), which the
	// generated guards decide.
	if w.Kind == ast.WAny {
		return true
	}
	count, err := stackCountSource(w)
	return err == nil && count == nil && w.QuantTarget.Capacity > 0
}

// foldJunction folds the `and` / `or` c when one of its folded operands
// is constant: the constant decides the result, or leaves the other
// operand. ok is false when neither operand is constant.
func foldJunction(c *ir.Condition) (folded *ir.Condition, ok bool) {
	for _, pair := range [][2]*ir.Condition{{c.Left, c.Right}, {c.Right, c.Left}} {
		if !isBoolLiteral(pair[0]) {
			continue
		}
		v := pair[0].BoolLitValue
		if c.Kind == ast.WAnd {
			if !v {
				return boolLiteralAt(false, c.Pos), true
			}
			return pair[1], true
		}
		if v {
			return boolLiteralAt(true, c.Pos), true
		}
		return pair[1], true
	}
	return nil, false
}

// foldBoolEquality evaluates the bool equality c when both of its folded
// operands are constant; ok is false otherwise.
func foldBoolEquality(c *ir.Condition) (equal, ok bool) {
	if !isBoolLiteral(c.BoolL) || !isBoolLiteral(c.BoolR) {
		return false, false
	}
	equal = c.BoolL.BoolLitValue == c.BoolR.BoolLitValue
	if c.BoolEqOp == ast.CmpNeq {
		equal = !equal
	}
	return equal, true
}
