package ir

import "github.com/takehaya/bpf-ninja/pkg/kunai/ast"

// FoldBooleanConstants removes constant control-flow arms from a resolved
// condition without mutating the caller's IR. Used both by resolver-side
// runtime-offset marking (so dead branches never allocate unused entry
// slots) and by codegen (so option demand, validity slots, accumulator
// analysis, and BPF emission never see structurally unreachable branches).
func FoldBooleanConstants(w *Condition) *Condition {
	if w == nil {
		return nil
	}
	c := *w
	c.Left, c.Right = FoldBooleanConstants(w.Left), FoldBooleanConstants(w.Right)
	// Quantifiers with QuantTarget.IterRef retain their stack identity
	// independently of c.Inner, so folding c.Inner cannot lose the
	// iteration domain and strips dead sub-expressions (e.g. `false and
	// tcp.options.MSS.value == 1460`) before demand/slot planning.
	// Synthetic tests that omit IterRef keep the original inner tree
	// until instantiation.
	if (w.Kind != ast.WAny && w.Kind != ast.WAll) || (w.QuantTarget != nil && w.QuantTarget.IterRef != nil) {
		c.Inner = FoldBooleanConstants(w.Inner)
	}
	c.BoolL, c.BoolR = FoldBooleanConstants(w.BoolL), FoldBooleanConstants(w.BoolR)
	switch c.Kind {
	case ast.WAny, ast.WAll:
		if quantifierFoldsFalse(&c) {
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

// HasRuntimeStackCount reports whether the aux stack ref indexes has a
// runtime element count (owner option length byte, primary-header
// @kunai_stack_count field, or parser-machine push-count demand slot).
func HasRuntimeStackCount(ref *FieldRef) bool {
	if ref == nil || ref.Aux == nil {
		return false
	}
	if ref.Aux.OwnerOption != nil {
		return true
	}
	if ref.Layer == nil || ref.Layer.Spec == nil {
		return false
	}
	if ref.Layer.Spec.StackCounts[ref.Aux.OutParam] != nil {
		return true
	}
	if ref.Aux.Stack == nil {
		return false
	}
	m := ref.Layer.Spec.ParseStateMachine
	return m != nil && m.StackRefs[ref.Aux.OutParam] != nil && m.AuxLayouts[ref.Aux.OutParam] == nil
}

func boolLiteralAt(v bool, pos ast.Position) *Condition {
	return &Condition{Kind: ast.WAtomBoolLit, BoolLitValue: v, Pos: pos}
}

func isBoolLiteral(x *Condition) bool { return x != nil && x.Kind == ast.WAtomBoolLit }

func quantifierFoldsFalse(w *Condition) bool {
	inner := w.Inner
	if w.QuantTarget == nil || w.QuantTarget.IterRef == nil {
		inner = FoldBooleanConstants(w.Inner)
	}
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
	if w.QuantTarget == nil || w.QuantTarget.Capacity <= 0 {
		return false
	}
	iterRef := w.QuantTarget.IterRef
	if iterRef == nil {
		WalkConditionFieldRefs(w.Inner, func(ref *FieldRef) {
			if iterRef == nil && ref != nil && ref.Aux != nil && ref.Aux.Stack != nil && ref.Aux.Stack.IsIterator {
				iterRef = ref
			}
		})
	}
	return iterRef != nil && !HasRuntimeStackCount(iterRef)
}

func foldJunction(c *Condition) (folded *Condition, ok bool) {
	for _, pair := range [][2]*Condition{{c.Left, c.Right}, {c.Right, c.Left}} {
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

func foldBoolEquality(c *Condition) (equal, ok bool) {
	if !isBoolLiteral(c.BoolL) || !isBoolLiteral(c.BoolR) {
		return false, false
	}
	equal = c.BoolL.BoolLitValue == c.BoolR.BoolLitValue
	if c.BoolEqOp == ast.CmpNeq {
		equal = !equal
	}
	return equal, true
}
