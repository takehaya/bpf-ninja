package resolve

import (
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
)

// checkLiteralWidthShape pins the network-literal RHS (or LHS) to a
// field whose effective bit width equals it: IPv4 / CIDR-v4 →
// bit<32>, IPv6 / CIDR-v6 → bit<128>, MAC → bit<48>. The effective
// width is the slice's when the field is sliced (T-FieldSlice), so
// `ipv6.dst[96:128] == 10.0.0.1` is well-typed and
// `ipv6.dst[64:128] == fc00::2` is not. Mismatches surface via
// errLiteralFieldShape so the user gets a clear diagnostic before
// codegen. dsl-types.md §7.5.
func checkLiteralWidthShape(ref *ir.FieldRef, v *ast.Value, pos ast.Position) error {
	want := 0
	desc := ""
	switch v.Kind {
	case ast.ValIPv4:
		want, desc = 32, "IPv4 address"
	case ast.ValIPv6:
		want, desc = 128, "IPv6 address"
	case ast.ValMAC:
		want, desc = 48, "MAC address"
	case ast.ValCIDR:
		if v.AF == 4 {
			want, desc = 32, "IPv4 CIDR"
		} else {
			want, desc = 128, "IPv6 CIDR"
		}
	default:
		return errorf(pos, "internal: %v is not a network literal", v.Kind)
	}
	if ref.EffectiveBits() != want {
		return errLiteralFieldShape(pos, desc, want, ref)
	}
	return nil
}

// isNetworkLiteral reports whether v is typed by its own shape (an
// address or a CIDR) rather than narrowed to the field like an integer.
func isNetworkLiteral(v *ast.Value) bool {
	if v == nil {
		return false
	}
	switch v.Kind {
	case ast.ValIPv4, ast.ValIPv6, ast.ValMAC, ast.ValCIDR:
		return true
	}
	return false
}

// checkBracketIntFit covers the bracket-predicate variant of the
// literal narrow check (dsl-types.md §7.2 row "Bracket predicate"):
// `tcp[dport == V]` rejects V whose value cannot be narrowed to the
// field's effective (possibly sliced) bit width. The fit predicate is shared with the
// arith-context check (literalFitsBits) so signed-extended negative
// literals (e.g. `dport == -1` ⇒ stored as 0xffff..ff) are accepted
// when they would land in the field's `[-2^(N-1), 2^N)` range
// (dsl-types.md §7.3). Returns nil if the predicate is not a shape
// that needs this check (non-int literal, no field, or wide enough
// field).
func checkBracketIntFit(field *ir.FieldRef, v *ast.Value, layerName string, pos ast.Position) error {
	if v == nil || field.Field == nil {
		return nil
	}
	bits := field.EffectiveBits()
	fieldName := field.Field.Name
	if field.Aux != nil {
		fieldName = field.Aux.OutParam + "." + fieldName
	}
	switch v.Kind {
	case ast.ValInt:
		if !literalFitsBits(v.Int, v.Negative, bits) {
			return errFitInField(pos, v.Int, bits, layerName, fieldName)
		}
	case ast.ValRange:
		// Both bounds must fit: a bound past the field width would be
		// masked by codegen into a different range (D-011).
		for _, b := range []uint64{v.RangeLo, v.RangeHi} {
			if !literalFitsBits(b, false, bits) {
				return errFitInField(pos, b, bits, layerName, fieldName)
			}
		}
		if v.RangeLo > v.RangeHi {
			return errorf(pos, "range %d..%d on %s.%s is empty (lower bound above the upper bound)", v.RangeLo, v.RangeHi, layerName, fieldName)
		}
	}
	return nil
}

// typing.go implements the static type checks defined by
// docs/ja/dsl-types.md. Per D0 (b+1) the resolver enforces fit-check,
// division-by-zero and the operator set above 64 bits (§13.9: + and -
// only); codegen separately reports ErrNotImplemented for the Int<128>
// operand shapes it has not wired (a slice between 65 and 127 bits,
// Int<128> aux fields).

// checkArithCondition runs all type-related validations against a
// resolved WAtomArith condition: literal fit checks against the
// inferred target width and static divide-by-zero detection.
func checkArithCondition(c *ir.Condition) error {
	if c == nil {
		return nil
	}
	bits := arithCmpTargetBits(c)
	if bits == 0 {
		bits = 64
	}
	if err := checkArithExpr(c.ArithL, bits); err != nil {
		return err
	}
	if err := checkArithExpr(c.ArithR, bits); err != nil {
		return err
	}
	return nil
}

// checkArithExpr walks an arith subtree and applies fit checks plus
// static div/mod-by-zero detection. `bits` is the target width that
// integer literals at the leaves must fit into; for div/mod RHS the
// width is irrelevant — `0` is rejected unconditionally.
func checkArithExpr(e *ir.ArithExpr, bits int) error {
	if e == nil {
		return nil
	}
	switch e.Kind {
	case ast.ArithConst:
		// `int<128>(n)` is typed Int<128> and fits by construction.
		if e.Wide {
			return nil
		}
		if !literalFitsBits(e.Const, e.Negative, bits) {
			return errFitInArith(e.Pos, e.Const, bits)
		}
	case ast.ArithField:
		// Field references are typed by their declared bit width;
		// nothing to check here. A node without a field is a bare
		// name bindNamedConsts did not turn into a constant.
		if e.Field == nil {
			return errorf(e.Pos, "internal: named constant left unbound")
		}
	case ast.ArithPktLen:
		// pkt_len() is typed Int<32>; nothing to validate at the leaf.
	case ast.ArithBinOp:
		if (e.Op == ast.ArithDiv || e.Op == ast.ArithMod) && isZeroLiteral(e.Right) {
			return errStaticDivZero(e.Pos, e.Op)
		}
		// Above 64 bits only `+` and `-` are defined (dsl-types.md §13.9):
		// `*` on Int<128> was dropped in favour of bit slices, and the
		// rest has no use that a CIDR literal or a slice does not cover.
		wl, wr := exprMaxFieldBits(e.Left), exprMaxFieldBits(e.Right)
		if w := max(wl, wr); w > 64 && e.Op != ast.ArithAdd && e.Op != ast.ArithSub {
			return errorf(e.Pos, "%s on Int<%d>: only + and - are defined on fields wider than 64 bits (use a bit slice `field[lo:hi]` or a CIDR literal)", e.Op, w)
		}
		// A literal operand takes the width of the operand next to it, and
		// 64 bits when that has no field either (§7.3, D-009; Lean
		// `sideWidths`): `ipv4.ttl + 300` does not type, whatever the
		// comparison around it is.
		if err := checkArithExpr(e.Left, literalContextBits(wr)); err != nil {
			return err
		}
		if err := checkArithExpr(e.Right, literalContextBits(wl)); err != nil {
			return err
		}
	}
	return nil
}

// literalContextBits is the width a literal operand of a binary node is
// checked against: the width of the operand next to it, or 64 bits when
// that has no field either (0). Codegen narrows the literal the same way
// (genArithBinOp passes the sibling's width, 0 meaning no narrowing).
func literalContextBits(siblingBits int) int {
	if siblingBits == 0 {
		return 64
	}
	return siblingBits
}

// arithCmpTargetBits picks the comparison's target width per the
// uniform widening rule (dsl-types.md §5.2): the wider operand wins,
// or the field operand wins when one side is a literal. Returns 0 if
// no field is reachable from either side (purely literal expression),
// in which case the caller should fall back to 64-bit fit checking.
func arithCmpTargetBits(c *ir.Condition) int {
	lBits := exprMaxFieldBits(c.ArithL)
	rBits := exprMaxFieldBits(c.ArithR)
	switch {
	case lBits == 0 && rBits == 0:
		return 0
	case lBits == 0:
		return rBits
	case rBits == 0:
		return lBits
	default:
		if lBits > rBits {
			return lBits
		}
		return rBits
	}
}

// exprMaxFieldBits returns the largest declared bit width of any
// field reachable from an arith expression, counting an `int<128>(n)`
// literal as an Int<128> operand. Returns 0 if the expression has no
// typed operand (plain literals only, or nil).
func exprMaxFieldBits(e *ir.ArithExpr) int {
	if e == nil {
		return 0
	}
	switch e.Kind {
	case ast.ArithConst:
		if e.Wide {
			return 128
		}
	case ast.ArithField:
		return e.Field.EffectiveBits()
	case ast.ArithPktLen:
		return 32
	case ast.ArithBinOp:
		l := exprMaxFieldBits(e.Left)
		r := exprMaxFieldBits(e.Right)
		if l > r {
			return l
		}
		return r
	}
	return 0
}

// literalFitsBits distinguishes signed source literals from positive values
// sharing the same uint64 bit pattern. The lexer/parser already enforce the
// signed 64-bit lower bound; narrowing must preserve that sign explicitly.
func literalFitsBits(v uint64, negative bool, bits int) bool {
	if bits <= 0 || bits >= 64 {
		return true
	}
	if negative {
		// -0 is valid too. Reinterpretation avoids negating MinInt64.
		return int64(v) >= -(int64(1)<<(bits-1)) && int64(v) <= 0
	}
	return v < uint64(1)<<bits
}

func isZeroLiteral(e *ir.ArithExpr) bool {
	return e != nil && e.Kind == ast.ArithConst && e.Const == 0 && e.ConstHi == 0
}

// detachTrailingSlice peels a `[lo:hi]` slice index off the last
// segment of fp so the existing dispatch logic in
// resolveQualifiedField / resolveUnqualifiedField doesn't choke on
// it as a forbidden trailing index. The returned FieldPath shares
// the original Parts slice but truncates Indices when the last
// slot held a slice. The caller re-attaches the slice to the
// resolved FieldRef via attachSlice, which checks the bounds (and
// byte alignment for slices wider than 64 bits).
func detachTrailingSlice(fp *ast.FieldPath) (*ast.FieldPath, *ast.IndexExpr, error) {
	if fp == nil || len(fp.Parts) == 0 || len(fp.Indices) == 0 {
		return fp, nil, nil
	}
	// Indices is parallel to Parts but may be shorter when the
	// trailing segment has no `[…]` attached. Bound-check both
	// before peeking at the trailing slot.
	last := len(fp.Parts) - 1
	if last >= len(fp.Indices) {
		return fp, nil, nil
	}
	idx := fp.Indices[last]
	if idx == nil || !idx.IsSlice {
		return fp, nil, nil
	}
	// dsl-types.md §3.4 allows arbitrary lo / hi as long as the
	// resulting width fits the codegen's load-and-mask path. The
	// field-aware alignment / range validation runs in attachSlice
	// once the FieldRef is known.
	cleaned := *fp
	cleaned.Indices = append([]*ast.IndexExpr(nil), fp.Indices...)
	cleaned.Indices[last] = nil
	return &cleaned, idx, nil
}

// tryDesugarMultiLDXSliceCmp converts a `slice == slice` (or `!=`)
// comparison whose width exceeds a single LDX into an AND / OR of
// LDX-sized sub-comparisons. Returns nil when the pattern doesn't
// match, in which case the caller proceeds with the regular cmp
// emit.
//
// Mechanics: split the slice's bit range from `lo` greedily into
// LDX-aligned chunks (8 / 4 / 2 / 1 bytes), build a per-chunk cmp
// Condition, and combine left-to-right with WAnd (for ==) or WOr
// (for !=). Each sub-cmp targets a single-LDX-sized slice on each
// side so the existing 64-bit pipeline handles them without any
// new emit. byte-aligned slices in (64, 128) (e.g. [0:96]) are
// the obvious win; degenerate widths like 88 (= 8+2+1 bytes) work
// too via 3-way split.
func tryDesugarMultiLDXSliceCmp(al, ar *ir.ArithExpr, op ast.CmpOp, pos ast.Position) *ir.Condition {
	if al == nil || ar == nil {
		return nil
	}
	if al.Kind != ast.ArithField || ar.Kind != ast.ArithField {
		return nil
	}
	if al.Field == nil || ar.Field == nil {
		return nil
	}
	if al.Field.Slice == nil || ar.Field.Slice == nil {
		return nil
	}
	if op != ast.CmpEq && op != ast.CmpNeq {
		return nil
	}
	lWidth := al.Field.Slice.Bits()
	rWidth := ar.Field.Slice.Bits()
	if lWidth != rWidth {
		return nil
	}
	if lWidth <= 64 {
		// Fits a single LDX; no desugar needed.
		return nil
	}
	chunks := splitSliceIntoLDXChunks(lWidth)
	if len(chunks) <= 1 {
		return nil
	}
	conds := make([]*ir.Condition, 0, len(chunks))
	for _, ch := range chunks {
		lhsRef := cloneFieldRefWithSlice(al.Field, al.Field.Slice.Lo+ch.lo, al.Field.Slice.Lo+ch.hi)
		rhsRef := cloneFieldRefWithSlice(ar.Field, ar.Field.Slice.Lo+ch.lo, ar.Field.Slice.Lo+ch.hi)
		conds = append(conds, &ir.Condition{
			Kind:   ast.WAtomArith,
			ArithL: &ir.ArithExpr{Kind: ast.ArithField, Field: lhsRef, Pos: pos},
			ArithR: &ir.ArithExpr{Kind: ast.ArithField, Field: rhsRef, Pos: pos},
			Op:     op,
			Pos:    pos,
		})
	}
	combiner := ast.WAnd
	if op == ast.CmpNeq {
		combiner = ast.WOr
	}
	return combineConditions(conds, combiner, pos)
}

// chunk is a half-open bit range produced by splitSliceIntoLDXChunks.
type chunk struct {
	lo, hi int
}

// splitSliceIntoLDXChunks divides a width-bit byte-aligned range
// into chunks each fitting a single asmSizeFor-acceptable LDX
// (8 / 4 / 2 / 1 bytes). Greedy from the start. Width must be a
// multiple of 8; the caller's byte-aligned check (in attachSlice)
// guarantees this.
func splitSliceIntoLDXChunks(width int) []chunk {
	var chunks []chunk
	pos := 0
	for pos < width {
		bytesLeft := (width - pos) / 8
		var chunkBytes int
		switch {
		case bytesLeft >= 8:
			chunkBytes = 8
		case bytesLeft >= 4:
			chunkBytes = 4
		case bytesLeft >= 2:
			chunkBytes = 2
		default:
			chunkBytes = 1
		}
		chunks = append(chunks, chunk{lo: pos, hi: pos + chunkBytes*8})
		pos += chunkBytes * 8
	}
	return chunks
}

// cloneFieldRefWithSlice returns a shallow copy of orig with its
// Slice field replaced by [lo, hi). Layer / Field / Aux pointers
// are preserved so downstream codegen finds the same vocab metadata.
func cloneFieldRefWithSlice(orig *ir.FieldRef, lo, hi int) *ir.FieldRef {
	cp := *orig
	cp.Slice = &ir.FieldSlice{Lo: lo, Hi: hi}
	return &cp
}

// combineConditions folds conds left-to-right with kind ∈ {WAnd, WOr}.
// Caller guarantees len(conds) ≥ 1.
func combineConditions(conds []*ir.Condition, kind ast.WhereKind, pos ast.Position) *ir.Condition {
	result := conds[0]
	for _, c := range conds[1:] {
		result = &ir.Condition{Kind: kind, Left: result, Right: c, Pos: pos}
	}
	return result
}

// attachSlice validates a detached `[lo:hi]` slice against the
// resolved FieldRef's underlying width and pins it on the ref.
func attachSlice(ref *ir.FieldRef, slice *ast.IndexExpr) error {
	if ref == nil || slice == nil {
		return nil
	}
	width := 0
	switch {
	case ref.Aux != nil:
		width = ref.Aux.FieldBitWidth
	case ref.Field != nil:
		width = ref.Field.Bits
	}
	if width <= 0 {
		return errorf(slice.Pos, "bit-slice [%d:%d] applied to a field with unknown width", slice.SliceLo, slice.SliceHi)
	}
	if slice.SliceLo >= slice.SliceHi {
		return errorf(slice.Pos, "bit-slice [%d:%d] requires lo < hi", slice.SliceLo, slice.SliceHi)
	}
	if slice.SliceHi > uint64(width) {
		return errorf(slice.Pos, "bit-slice [%d:%d] exceeds field width bit<%d>", slice.SliceLo, slice.SliceHi, width)
	}
	bits := int(slice.SliceHi - slice.SliceLo)
	// Cap at 128 bits = the widest single field the spec models.
	// Within the [1, 128] band:
	//   - widths ≤ 64 ride the single-LDX cmp / arith path (with a
	//     post-load shift+mask for non-aligned sub-byte slices)
	//   - widths > 64 ride the F12 desugar (= AND/OR-chain of
	//     LDX-aligned sub-cmps); only available in cmp context, not
	//     arith binops
	if bits > 128 {
		return errorf(slice.Pos, "bit-slice [%d:%d] yields %d bits; the spec caps at bit<128>", slice.SliceLo, slice.SliceHi, bits)
	}
	// For widths > 64 the F12 desugar requires byte-aligned
	// endpoints — the multi-chunk split currently only steps in
	// 8-bit increments. Sub-byte slices wider than 64 would need
	// additional plumbing; reject up front.
	if bits > 64 && (slice.SliceLo%8 != 0 || slice.SliceHi%8 != 0) {
		return errorf(slice.Pos, "bit-slice [%d:%d] yields %d bits and is not byte-aligned; the > 64 desugar path requires byte-aligned endpoints", slice.SliceLo, slice.SliceHi, bits)
	}
	ref.Slice = &ir.FieldSlice{Lo: int(slice.SliceLo), Hi: int(slice.SliceHi)}
	return nil
}

// lintArithCondition is the F1 strict-arith pass. It walks both
// sides of the cmp and reports binops whose operand shapes almost
// certainly wrap at the field's natural width. The set is
// intentionally narrow — we want to flag the obvious traps
// (`field + field`, `field - field` with RHS ≥ LHS, `field *
// field`) without false-positiving on the everyday `tcp.dport + 1`
// pattern. Callers opt in via resolve.Options.StrictArithLint.
func lintArithCondition(c *ir.Condition) error {
	if c == nil {
		return nil
	}
	if err := lintArithExpr(c.ArithL); err != nil {
		return err
	}
	return lintArithExpr(c.ArithR)
}

func lintArithExpr(e *ir.ArithExpr) error {
	if e == nil || e.Kind != ast.ArithBinOp {
		return nil
	}
	if err := lintArithExpr(e.Left); err != nil {
		return err
	}
	if err := lintArithExpr(e.Right); err != nil {
		return err
	}
	leftIsField := e.Left != nil && (e.Left.Kind == ast.ArithField || e.Left.Kind == ast.ArithPktLen)
	rightIsField := e.Right != nil && (e.Right.Kind == ast.ArithField || e.Right.Kind == ast.ArithPktLen)
	switch e.Op {
	case ast.ArithAdd, ast.ArithMul:
		if leftIsField && rightIsField {
			return errArithOverflowSuspect(e.Pos, e.Op)
		}
	case ast.ArithSub:
		if leftIsField && rightIsField {
			lb := exprMaxFieldBits(e.Left)
			rb := exprMaxFieldBits(e.Right)
			if rb >= lb {
				return errArithUnderflowSuspect(e.Pos, lb, rb)
			}
		}
	}
	return nil
}
