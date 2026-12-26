package codegen

import (
	"fmt"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
)

// MaxValues keeps all results above fp-128, which the host may reuse
// after the filter.
const MaxValues = 8

// ValueSlots gives R10-relative offsets of 64-bit words on the accept path.
// Bit i of the mask at Present is set iff the expression at index i produced
// a result, stored at Offsets[i] in host byte order. A missing value's word
// is zero. With no expressions the struct is zero and no slots are written.
type ValueSlots struct {
	Present      int16
	Offsets      []int16
	MaxFieldBits []int    // widest input field of each expression, after slicing
	HighOffsets  []int16  // upper word of a wide field, zero for a single word
	Protocols    []string // resolved protocol for a field, including a labelled layer
	words        int
}

func valueSlots(values []*ir.ArithExpr) ValueSlots {
	n := len(values)
	if n == 0 {
		return ValueSlots{}
	}
	s := ValueSlots{Present: arithStackSlot(0), Offsets: make([]int16, n), MaxFieldBits: make([]int, n)}
	s.HighOffsets = make([]int16, n)
	s.Protocols = make([]string, n)
	s.words = n
	for i, e := range values {
		if e != nil && e.Field != nil {
			s.Protocols[i] = e.Field.Layer.Spec.Name
			if e.Field.EffectiveBits() > 64 {
				s.words++
				s.HighOffsets[i] = arithStackSlot(s.words)
			}
		}
		s.MaxFieldBits[i] = arithMaxFieldBits(values[i])
		s.Offsets[i] = arithStackSlot(i + 1)
	}
	return s
}

// genValues runs after where. The layer cursor is dead, so R4 can hold
// the presence mask across scalar arithmetic (which uses R2, R3 and R5).
func genValues(p *ir.Program, lang LangCaps, qo queriedOptions, slots ValueSlots) (asm.Instructions, error) {
	if len(p.Values) == 0 {
		return nil, nil
	}
	// Initialise even the missing paths so the host can read the result
	// words without the verifier having to correlate them with the mask.
	out := asm.Instructions{asm.Mov.Imm(asm.R4, 0).WithSymbol("dsl_values")}
	for i := 0; i <= MaxValues; i++ {
		out = append(out, asm.StoreMem(asm.R10, arithStackSlot(i), asm.R4, asm.DWord))
	}
	ctx := whereCtx{p: p, lang: lang, anchors: make(map[*ir.LayerInstance]layerAnchor), queried: qo}
	firstSpill := 1 + slots.words
	for i, e := range p.Values {
		if e == nil { // references a layer quantified {0,0}
			continue
		}
		if limit := maxArithDepth - firstSpill; arithNesting(e) > limit {
			return nil, withPos(fmt.Errorf("%w: value %d exceeds %d levels of arithmetic with %d values", ErrNotImplemented, i+1, limit, len(p.Values)), e.Pos)
		}
		next := qo.labels.fresh("value_done")
		ctx.atomFail = next
		ctx.atomSeenLayers = map[*ir.LayerInstance]bool{}
		ctx.atomSeenStacks = map[string]bool{}
		var body asm.Instructions
		var err error
		if high := slots.HighOffsets[i]; high != 0 {
			body, err = ctx.wideValue(e.Field, high, arithStackSlot(firstSpill))
		} else {
			body, err = ctx.genArithWithBits(e, firstSpill, 64)
		}
		if err != nil {
			return nil, fmt.Errorf("value %d: %w", i+1, withPos(err, e.Pos))
		}
		// Bounds checks (even for primary fields) bypass atomFail in
		// where. Retarget only this expression's checks, never the filter.
		for _, ins := range body {
			if ins.Reference() == dslReject {
				ins = ins.WithReference(next)
			}
			out = append(out, ins)
		}
		out = append(out,
			asm.StoreMem(asm.R10, slots.Offsets[i], asm.R3, asm.DWord),
			asm.Or.Imm(asm.R4, 1<<i),
			asm.StoreMem(asm.R10, slots.Present, asm.R4, asm.DWord).WithSymbol(next),
		)
	}
	return out, nil
}

// Read both halves with the usual field guards. Publish neither word until
// both reads succeeded. Bit zero in a field slice is the network-order MSB.
func (c *whereCtx) wideValue(ref *ir.FieldRef, high, spill int16) (asm.Instructions, error) {
	start := 0
	if ref.Slice != nil {
		start = ref.Slice.Lo
	}
	end := start + ref.EffectiveBits()
	part := *ref
	part.Slice = &ir.FieldSlice{Lo: start, Hi: end - 64}
	hi, err := c.genArithFieldLoad(&part)
	if err != nil {
		return nil, err
	}
	part.Slice = &ir.FieldSlice{Lo: end - 64, Hi: end}
	lo, err := c.genArithFieldLoad(&part)
	if err != nil {
		return nil, err
	}
	body := append(hi, asm.StoreMem(asm.R10, spill, asm.R3, asm.DWord))
	body = append(body, lo...)
	return append(body, asm.LoadMem(asm.R2, asm.R10, spill, asm.DWord), asm.StoreMem(asm.R10, high, asm.R2, asm.DWord)), nil
}
