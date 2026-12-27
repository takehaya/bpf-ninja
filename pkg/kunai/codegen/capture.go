package codegen

import (
	"fmt"
	"math"
	"os"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// computeCapture walks p.Captures, derives the perf-output length the
// wrapper should use, and folds any per-capture `where` into the
// top-level where via AND. The merged condition replaces p.Where as
// the filter gate, so the MVP treats "capture only when X" as
// "filter to X". Multiple clauses take the max length (so no clause
// is truncated) and AND their wheres together; a `capture all` among
// them sets CaptureAll, so the host keeps at least its default length.
// Per-clause length semantics live on captureLength.
//
// When no `capture` clause is present, the chain is treated as if the
// user wrote `capture all` — MaxCapLen stays 0, which the host adapter
// interprets as "use the configured DefaultCapLen (= 1500 B,
// libpcap-equivalent)". This is the principle-of-least-surprise
// behaviour: `tcp where dport == 443` captures full packets, the same
// way tcpdump does. The where-clause-derived prefix is still exposed
// separately via FilterMinPrefix (below) and used to size the
// in-kernel scratch read; that throughput optimisation is preserved
// without surprising users into silently truncated payloads.
//
// Users who want the ringbuf-reservation throughput win (small
// reservation → more records fit simultaneously → less back-pressure)
// must opt in via an explicit `capture headers` or `capture headers+N`
// clause. R32 reproduces this behaviour with explicit `capture
// headers` cells.
func computeCapture(p *ir.Program, topWhere *ir.Condition) (CaptureInfo, *ir.Condition, error) {
	merged := topWhere
	info := CaptureInfo{}

	if len(p.Captures) == 0 {
		// No clause = `capture all` sugar. Leave MaxCapLen = 0 so the
		// host falls back to DefaultCapLen. FilterMinPrefix below still
		// runs the analyser to size the scratch read.
	} else {
		for _, c := range p.Captures {
			if c.Unsupported != "" {
				return CaptureInfo{}, nil, withPos(fmt.Errorf("%w: %s", ErrNotImplemented, c.Unsupported), c.Pos)
			}
			length, err := captureLength(c, p)
			if err != nil {
				return CaptureInfo{}, nil, withPos(err, c.Pos)
			}
			// A host may hold the length in 32 bits.
			if length > math.MaxInt32 {
				return CaptureInfo{}, nil, withPos(fmt.Errorf("capture length %d is too large", length), c.Pos)
			}
			if c.Kind == ast.CapAll {
				info.CaptureAll = true
			}
			if length > info.MaxCapLen {
				info.MaxCapLen = length
			}
			if c.Where != nil {
				merged = andCondition(merged, c.Where, c.Pos)
			}
		}
	}

	merged = foldBooleanConstantsForProgram(p, merged)

	// FilterMinPrefix bounds the bytes the *filter* itself must read,
	// independent of the payload's MaxCapLen above. It's the max of
	// (a) the chain's natural header prefix sum (covers dispatch reads
	// through every layer), and (b) the last byte read by the folded
	// where condition or a value expression. The host uses this to size
	// its scratch probe_read_kernel. Optimisation-only: on any analysis
	// bail (quantified chain, het-alt, unresolved alt spec) leave it
	// at zero so the host keeps the conservative ScratchBufSize.
	info.FilterMinPrefix = inferFilterMinPrefix(p, merged)
	return info, merged, nil
}

// inferFilterMinPrefix returns the maximum byte offset the compiled
// filter must read from the packet, or 0 if the analysis is not
// statically decidable for this chain shape.
//
// The recover() is load-bearing: prefixHeaderSizeMaxAlt → altPrefixSizeRange
// → headerSize derefs alt.Spec, which can be nil for programs that the
// resolver hasn't fully tightened (e.g. nested-alternation-on-quantified
// chains, which the test suite checks are rejected downstream — see
// TestCompileNestedAlternationQuantifiedRejected). The host treats prefix=0
// as "analyser bailed, use ScratchBufSize fallback"; logging the panic so
// the underlying defect stays visible.
func inferFilterMinPrefix(p *ir.Program, where *ir.Condition) (prefix int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "kunai: filter-min-prefix analyser panicked (falling back to ScratchBufSize): %v\n", r)
			prefix = 0
		}
	}()
	// Primary header sizes do not bound parser lookaheads, option-region
	// end checks, or fields after variable advances. Until those bounds are
	// statically proven, use the existing full scratch-window fallback.
	// In particular, validating an unqueried TCP option region still needs
	// its end to fit R1; copying only the 20-byte TCP prefix rejects it.
	var needsFullWindow func(*ir.LayerInstance) bool
	needsFullWindow = func(l *ir.LayerInstance) bool {
		if l.NeedsRuntimeOffset || l.Quant != ast.QuantOne {
			return true
		}
		for _, alt := range l.Alternation {
			if needsFullWindow(alt) {
				return true
			}
		}
		return l.Spec != nil && (l.Spec.ParseStateMachine != nil || len(l.Spec.FlagTriggers) > 0)
	}
	for _, layer := range p.Layers {
		if needsFullWindow(layer) {
			return 0
		}
	}
	if n, err := prefixHeaderSizeMaxAlt(p, nil, "filter min prefix"); err == nil {
		prefix = n
	}
	if n, err := inferMinCapLenFromWhere(p, where); err == nil && n > prefix {
		prefix = n
	}
	return prefix
}

// captureLength returns the static capture length for a single clause:
//   - CapAll: 0 (wrapper uses its configured default)
//   - CapHeaders / CapHeadersPlus: prefix sum of header sizes + Extra
//   - CapToLayer: prefix sum up to and including the target layer + Extra
//   - CapAbsolute: c.Extra (= N), independent of chain shape
//
// The length is a compile-time constant computed from the chain's
// shape: the fixed header of every layer, a heterogeneous alternation
// counting its largest member and a quantified layer every instance it
// may match (prefixHeaderSizeUpper). The host clamps it with
// min(pkt_len, MaxCapLen). Options and extension headers the parser
// walks are not counted, so a frame carrying them is cut inside its
// last header, and a skipped optional layer or a shorter stack
// over-captures by the unused instances' bytes; the verdict is
// unaffected. The spec defines `headers` the same way (D-039,
// headersBound in Eval/Where.lean). It drops a `capture <layer>` clause
// whose target is absent (D-020); the length being an immediate, Go
// captures the bound instead.
func captureLength(c *ir.CaptureClause, p *ir.Program) (int, error) {
	switch c.Kind {
	case ast.CapAll:
		return 0, nil
	case ast.CapHeaders, ast.CapHeadersPlus:
		total, err := prefixHeaderSizeUpper(p, nil, "capture headers")
		if err != nil {
			return 0, err
		}
		return total + c.Extra, nil
	case ast.CapToLayer:
		if c.TargetLayer == nil {
			return 0, fmt.Errorf("codegen: capture to-layer missing resolved target")
		}
		// The prefix stops before the target; add every instance the
		// target may match to capture through the whole stack.
		prefix, err := prefixHeaderSizeUpper(p, c.TargetLayer, "capture <label>")
		if err != nil {
			return 0, err
		}
		hs, err := headerSize(c.TargetLayer.Spec)
		if err != nil {
			return 0, err
		}
		n, err := layerMaxInstances(c.TargetLayer)
		if err != nil {
			return 0, err
		}
		return prefix + n*hs + c.Extra, nil
	case ast.CapAbsolute:
		// Resolver already enforces Extra > 0; no defence-in-depth
		// check here keeps the error path single-sourced.
		return c.Extra, nil
	}
	return 0, fmt.Errorf("%w: unknown capture kind %v", ErrNotImplemented, c.Kind)
}

// inferMinCapLenFromWhere derives the smallest packet prefix length
// the where condition and host values demand. Returns 0 (= "use
// the host default") when:
//   - the condition has no field references (e.g. action-only fexit
//     filters like `where action == XDP_DROP`),
//   - any reference's owning layer or any preceding layer in the chain
//     has runtime-variable offsets (the analyser cannot statically
//     bound the prefix in that case), or
//   - a het-alt or quantified layer prefix forces us into the same
//     "max-of-alts" upper bound captureLength uses.
//
// Aux-header field refs add the aux's offset within its layer plus the
// field's bit window inside the aux. A bit-slice reference counts the
// load window it is read through (applySliceToOffset), and so does a
// field off a byte boundary (subByteWindow). The fields of
// bracket predicates count like the where clause's.
func inferMinCapLenFromWhere(p *ir.Program, where *ir.Condition) (int, error) {
	maxOff := 0
	bailed := false
	var walkErr error

	visit := func(fr *ir.FieldRef) {
		if walkErr != nil || bailed {
			return
		}
		if fr.Layer == nil {
			return // action atom or scalar literal — no field offset
		}
		// Bail if the layer or any preceding layer in the chain has a
		// runtime-variable offset (then we cannot statically bound the
		// prefix). The "preceding layer" check is necessary because the
		// per-layer NeedsRuntimeOffset only flags the layer itself; a
		// preceding TLV-walked layer makes everything after it
		// runtime-variable too.
		for _, l := range p.Layers {
			if l.NeedsRuntimeOffset {
				bailed = true
				return
			}
			if l == fr.Layer {
				break
			}
		}

		prefix, err := prefixHeaderSizeMaxAlt(p, fr.Layer, "snaplen analysis")
		if err != nil {
			// The reference points at an alt-member layer or some
			// other arrangement we cannot statically bound; bail so
			// the host falls back to DefaultCapLen. We deliberately
			// do not propagate the error — the analyser is a
			// best-effort optimisation, and any genuinely-unsupported
			// reference will surface a clearer error from the main
			// codegen passes.
			bailed = true
			return
		}

		// Field-end byte offset within the layer.
		var startBit int
		switch {
		case recordedAuxLayoutOf(fr) != nil:
			bailed = true // it lies wherever the walk extracts it
			return
		case fr.Aux != nil:
			startBit = fr.Aux.OffsetInLayer*8 + fr.Aux.FieldBitOff
		case fr.Field != nil:
			fieldBitOff, _, ok := vocab.BitOffsetIn(fr.Layer.Spec.Fields, fr.Field.Name)
			if !ok {
				return // field not found in spec — should not happen, conservative skip
			}
			startBit = fieldBitOff
		default:
			return
		}
		sliceLo := 0
		if fr.Slice != nil {
			sliceLo = fr.Slice.Lo
		}
		endBit := startBit + sliceLo + fr.EffectiveBits()
		// A slice is read through a load window that can reach past its
		// last byte (applySliceToOffset); the prefix covers the window.
		// The window is counted from the field's byte floor.
		if fr.Slice != nil {
			if off, n, err := applySliceToOffset(fr, 0, 0); err == nil && (startBit/8+off+n)*8 > endBit {
				endBit = (startBit/8 + off + n) * 8
			}
		}
		// So is a field that does not fill its bytes (subByteWindow).
		if bitOff, w, ok := bareSubByteField(fr); ok {
			if _, n, ok := subByteWindow(bitOff, w); ok && (startBit/8+n)*8 > endBit {
				endBit = (startBit/8 + n) * 8
			}
		}
		fieldEnd := (endBit + 7) / 8 // round up to byte

		candidate := prefix + fieldEnd
		if candidate > maxOff {
			maxOff = candidate
		}
	}
	ir.WalkConditionFieldRefs(where, visit)
	for _, e := range p.Values {
		ir.WalkArithFieldRefs(e, visit)
	}
	// Bracket predicates read their fields too: the load window of a
	// slice of a field off a byte boundary can reach past the layer's
	// header.
	for _, l := range p.Layers {
		for _, inst := range append([]*ir.LayerInstance{l}, l.Alternation...) {
			for _, pred := range inst.Predicates {
				if pred.Field != nil {
					visit(pred.Field)
				}
			}
		}
	}

	if walkErr != nil {
		return 0, walkErr
	}
	if bailed {
		return 0, nil
	}
	return maxOff, nil
}

func andCondition(left, right *ir.Condition, pos ast.Position) *ir.Condition {
	if left == nil {
		return right
	}
	return &ir.Condition{
		Kind:  ast.WAnd,
		Left:  left,
		Right: right,
		Pos:   pos,
	}
}
