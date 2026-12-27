package ir

import "github.com/takehaya/bpf-ninja/pkg/kunai/ast"

// FoldBooleanConstants removes constant control-flow arms from a resolved
// condition without mutating the caller's IR. When layer presence context
// is available, prefer FoldBooleanConstantsWithLayers so guaranteed-true
// atoms on mandatory non-alternation layers fold consistently before
// runtime-offset marking, demand planning, and BPF emission.
func FoldBooleanConstants(w *Condition) *Condition {
	return FoldBooleanConstantsWithLayers(nil, w)
}

// FoldBooleanConstantsWithLayers folds constant boolean sub-expressions
// using layers to identify top-level mandatory non-alternation layers.
// Only layers in that whitelist qualify for guaranteed-true atom folding
// (primary `/0` CIDR equality and unconditionally-extracted `.exists`),
// preserving optional-layer, alternation-member, aux-presence, option,
// and stack-entry guards.
func FoldBooleanConstantsWithLayers(layers []*LayerInstance, w *Condition) *Condition {
	if w == nil {
		return nil
	}
	var mandatory map[*LayerInstance]bool
	if len(layers) > 0 {
		mandatory = make(map[*LayerInstance]bool, len(layers))
		for _, l := range layers {
			if l != nil && len(l.Alternation) == 0 && !l.Absentable() {
				mandatory[l] = true
			}
		}
	}
	return foldWithMandatory(w, mandatory)
}

func foldWithMandatory(w *Condition, mandatory map[*LayerInstance]bool) *Condition {
	if w == nil {
		return nil
	}
	c := *w
	c.Left, c.Right = foldWithMandatory(w.Left, mandatory), foldWithMandatory(w.Right, mandatory)
	// Quantifiers with QuantTarget.IterRef retain their stack identity
	// independently of c.Inner, so folding c.Inner cannot lose the
	// iteration domain and strips dead sub-expressions (e.g. `false and
	// tcp.options.MSS.value == 1460`) before demand/slot planning.
	// Synthetic tests that omit IterRef keep the original inner tree
	// until instantiation.
	if (w.Kind != ast.WAny && w.Kind != ast.WAll) || (w.QuantTarget != nil && w.QuantTarget.IterRef != nil) {
		c.Inner = foldWithMandatory(w.Inner, mandatory)
	}
	c.BoolL, c.BoolR = foldWithMandatory(w.BoolL, mandatory), foldWithMandatory(w.BoolR, mandatory)
	if isGuaranteedTrueAtom(&c, mandatory) {
		return boolLiteralAt(true, w.Pos)
	}
	if isGuaranteedFalseAtom(&c) {
		return boolLiteralAt(false, w.Pos)
	}
	switch c.Kind {
	case ast.WAny, ast.WAll:
		if quantifierFoldsFalse(&c, mandatory) {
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

func isGuaranteedTrueAtom(c *Condition, mandatory map[*LayerInstance]bool) bool {
	if len(mandatory) == 0 {
		return false
	}
	switch c.Kind {
	case ast.WAtomLiteralCmp:
		return c.LiteralOp == ast.CmpEq &&
			c.LiteralValue != nil && c.LiteralValue.Kind == ast.ValCIDR && c.LiteralValue.Prefix == 0 &&
			c.LiteralField != nil && c.LiteralField.Aux == nil && mandatory[c.LiteralField.Layer]
	case ast.WAtomBoolExists:
		return isAlwaysExtractedExists(c.BoolField, mandatory)
	}
	return false
}

func isGuaranteedFalseAtom(c *Condition) bool {
	return c.Kind == ast.WAtomBoolExists &&
		c.BoolField != nil && c.BoolField.Aux != nil &&
		c.BoolField.Aux.Gating != nil && c.BoolField.Aux.Gating.Never
}

func isAlwaysExtractedExists(ref *FieldRef, mandatory map[*LayerInstance]bool) bool {
	if ref == nil || ref.Aux == nil || ref.Aux.Gating != nil || ref.Aux.Stack != nil || ref.Aux.OwnerOption != nil {
		return false
	}
	if !mandatory[ref.Layer] || ref.Layer.Spec == nil {
		return false
	}
	if _, skips := ref.Layer.Spec.SkipsRegionFault(); skips {
		return false
	}
	m := ref.Layer.Spec.ParseStateMachine
	if m == nil {
		return false
	}
	layout := m.AuxLayouts[ref.Aux.OutParam]
	return layout != nil && layout.Extracted && !layout.IsDynamicEligible && !layout.Recorded && layout.Gating == nil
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

func quantifierFoldsFalse(w *Condition, mandatory map[*LayerInstance]bool) bool {
	inner := w.Inner
	if w.QuantTarget == nil || w.QuantTarget.IterRef == nil {
		inner = foldWithMandatory(w.Inner, mandatory)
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

// CanRejectPacket reports whether evaluating w at where-evaluation time
// can trigger a packet-bounds rejection (D-006) rather than evaluating
// to false/absent.
func CanRejectPacket(w *Condition) bool {
	if w == nil {
		return false
	}
	switch w.Kind {
	case ast.WAtomBoolLit, ast.WAtomAction, ast.WAtomBoolExists, ast.WAtomBoolValid:
		return false
	case ast.WAtomLiteralCmp:
		return fieldRefCanReject(w.LiteralField)
	case ast.WAtomArith:
		return ArithCanReject(w.ArithL) || ArithCanReject(w.ArithR)
	case ast.WNot, ast.WAny, ast.WAll:
		return CanRejectPacket(w.Inner)
	case ast.WAnd, ast.WOr:
		return CanRejectPacket(w.Left) || CanRejectPacket(w.Right)
	case ast.WAtomBoolEq:
		return CanRejectPacket(w.BoolL) || CanRejectPacket(w.BoolR)
	}
	return true
}

// ArithCanReject reports whether evaluating arithmetic expression a can
// trigger a packet-bounds rejection (D-006).
func ArithCanReject(a *ArithExpr) bool {
	if a == nil {
		return false
	}
	if a.Kind == ast.ArithField {
		return fieldRefCanReject(a.Field)
	}
	return ArithCanReject(a.Left) || ArithCanReject(a.Right)
}

// fieldRefCanReject reports whether reading ref at where-evaluation time
// can fail packet bounds (D-006) rather than evaluating to absent (D-027).
// Primary header fields are already bounded by layer extraction, and aux
// headers extracted via `extract(...)` were bounded when extracted.
// Advance-only options (e.g. RR), owner-bound option stacks, and
// declare-only @kunai_stack_count stacks without parser extraction can
// reference bytes beyond the packet end and must not be discarded by
// `x or true` / `x and false` folding.
func fieldRefCanReject(ref *FieldRef) bool {
	if ref == nil || ref.Aux == nil {
		return false
	}
	if ref.Aux.OwnerOption != nil {
		return true
	}
	if ref.Layer == nil || ref.Layer.Spec == nil || ref.Layer.Spec.ParseStateMachine == nil {
		return false
	}
	m := ref.Layer.Spec.ParseStateMachine
	if ref.Aux.Stack == nil {
		layout := m.AuxLayouts[ref.Aux.OutParam]
		return layout != nil && !layout.Extracted && (layout.Gating == nil || !layout.Gating.Never)
	}
	return ref.Layer.Spec.StackCounts[ref.Aux.OutParam] != nil && ref.Layer.Spec.StackPushBound(ref.Aux.OutParam) == 0
}

func foldJunction(c *Condition) (folded *Condition, ok bool) {
	if isBoolLiteral(c.Left) {
		v := c.Left.BoolLitValue
		if c.Kind == ast.WAnd {
			if !v {
				return boolLiteralAt(false, c.Pos), true
			}
			return c.Right, true
		}
		if v {
			return boolLiteralAt(true, c.Pos), true
		}
		return c.Right, true
	}
	if !isBoolLiteral(c.Right) {
		return nil, false
	}
	v := c.Right.BoolLitValue
	if c.Kind == ast.WAnd {
		if v {
			return c.Left, true
		}
		if !CanRejectPacket(c.Left) {
			return boolLiteralAt(false, c.Pos), true
		}
		return nil, false
	}
	if !v {
		return c.Left, true
	}
	if !CanRejectPacket(c.Left) {
		return boolLiteralAt(true, c.Pos), true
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
