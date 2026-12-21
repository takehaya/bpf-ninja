package codegen

import (
	"fmt"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// dispatchLoadSite abstracts loading bytes from a parent protocol's
// primary header across all four dispatch contexts (static, bounded,
// variable-parent bounded, and bpf_loop callback). Every load writes
// only `dst` (plus the caller's bounded scalar register when bounded) so
// live registers such as R2/R4/R5 are preserved across clauses.
type dispatchLoadSite struct {
	spec      *vocab.ProtocolSpec
	dst       asm.Register
	failLabel string
	labels    *labeler
	wbOff     int   // >= 0 when parent has a 1-byte write-back slot at wbOff
	wbSlot    int16
	loadBytes func(byteOff int, size asm.Size) asm.Instructions
}

func parentWriteBackInfo(parent *ir.LayerInstance, qo queriedOptions) (int, int16) {
	if parent == nil {
		return -1, 0
	}
	wb := writeBackOf(parent.Spec)
	if wb == nil {
		return -1, 0
	}
	slot, ok := qo.writeBackSlot(parent)
	if !ok {
		return -1, 0
	}
	return wb.ParentByteOff, slot
}

// emitDispatchClauses compiles a DNF list of DispatchClauses (from a
// `const bool KUNAI_<SELF>_<PARENT> = <expr>;` declaration) into BPF
// instructions that fall through on match and jump to site.failLabel on
// mismatch.
func (s dispatchLoadSite) landing(label string) asm.Instruction {
	return asm.Mov.Reg(s.dst, s.dst).WithSymbol(label)
}

func emitDispatchClauses(site dispatchLoadSite, clauses []vocab.DispatchClause) (asm.Instructions, error) {
	if len(clauses) == 0 {
		return nil, fmt.Errorf("codegen: empty dispatch clauses on parent %q", site.spec.Name)
	}
	if len(clauses) == 1 {
		return emitOneDispatchClause(site, clauses[0], site.failLabel)
	}
	okLabel := site.labels.fresh("disp_ok")
	var insns asm.Instructions
	for i, cl := range clauses {
		if i+1 < len(clauses) {
			nextLabel := site.labels.fresh("disp_next")
			clInsns, err := emitOneDispatchClause(site, cl, nextLabel)
			if err != nil {
				return nil, err
			}
			insns = append(insns, clInsns...)
			insns = append(insns, asm.Ja.Label(okLabel), site.landing(nextLabel))
			continue
		}
		clInsns, err := emitOneDispatchClause(site, cl, site.failLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, clInsns...)
	}
	insns = append(insns, site.landing(okLabel))
	return insns, nil
}

func emitOneDispatchClause(site dispatchLoadSite, cl vocab.DispatchClause, mismatchLabel string) (asm.Instructions, error) {
	var insns asm.Instructions
	for _, pred := range cl.Preds {
		pInsns, err := emitDispatchPred(site, pred, mismatchLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, pInsns...)
	}
	return insns, nil
}

func emitDispatchPred(site dispatchLoadSite, pred vocab.DispatchFieldPred, mismatchLabel string) (asm.Instructions, error) {
	bitOff, bits, err := findFieldBitOffset(site.spec, pred.FieldName)
	if err != nil {
		return nil, err
	}
	if bits < 1 || bits > 32 {
		return nil, fmt.Errorf("%w: dispatch field %s.%s is %d bits (max 32)", ErrNotImplemented, site.spec.Name, pred.FieldName, bits)
	}
	if bitOff%8 == 0 && bits == 24 {
		return emitDispatchPred24(site, bitOff/8, pred, mismatchLabel)
	}
	load, err := emitDispatchFieldLoadHostOrder(site, bitOff, bits)
	if err != nil {
		return nil, err
	}
	cmp, err := emitDispatchScalarPred(site.dst, bits, pred, mismatchLabel)
	if err != nil {
		return nil, err
	}
	return append(load, cmp...), nil
}

func emitDispatchFieldLoadHostOrder(site dispatchLoadSite, bitOff, bits int) (asm.Instructions, error) {
	if site.wbOff >= 0 && bitOff%8 == 0 && bits == 8 && bitOff/8 == site.wbOff {
		return asm.Instructions{asm.LoadMem(site.dst, asm.R10, site.wbSlot, asm.DWord)}, nil
	}
	if bitOff%8 == 0 && (bits == 8 || bits == 16 || bits == 32) {
		bytes := bits / 8
		size, err := asmSizeFor(bytes)
		if err != nil {
			return nil, err
		}
		insns := site.loadBytes(bitOff/8, size)
		if bytes > 1 {
			insns = append(insns, asm.HostTo(asm.BE, site.dst, size))
		}
		return insns, nil
	}
	winOff, loadBytes, ok := subByteWindow(bitOff, bits)
	if !ok || loadBytes > 4 {
		return nil, fmt.Errorf("%w: dispatch field at bit %d width %d does not fit a <=4-byte load window", ErrNotImplemented, bitOff, bits)
	}
	size, err := asmSizeFor(loadBytes)
	if err != nil {
		return nil, err
	}
	insns := site.loadBytes(winOff, size)
	if loadBytes > 1 {
		insns = append(insns, asm.HostTo(asm.BE, site.dst, size))
	}
	if shift := loadBytes*8 - (bitOff%8 + bits); shift > 0 {
		insns = append(insns, asm.RSh.Imm(site.dst, int32(shift)))
	}
	if bits < 32 {
		insns = append(insns, asm.And.Imm(site.dst, int32((uint64(1)<<bits)-1)))
	}
	return insns, nil
}

// emitDispatchScalarPred emits host-order comparisons on dst for a field
// of width bits (1..32, excluding 24 which takes emitDispatchPred24).
// 32-bit fields use BPF_JMP32 / ALU32 so unsigned values >= 0x80000000
// never suffer 64-bit immediate sign extension.
func emitDispatchScalarPred(dst asm.Register, bits int, pred vocab.DispatchFieldPred, mismatchLabel string) (asm.Instructions, error) {
	use32 := bits == 32
	switch pred.Op {
	case vocab.DispatchPredRange:
		if pred.Lo == pred.Hi {
			return asm.Instructions{dispatchJumpImm(asm.JNE, dst, pred.Lo, mismatchLabel, use32)}, nil
		}
		var insns asm.Instructions
		if pred.Lo > 0 {
			insns = append(insns, dispatchJumpImm(asm.JLT, dst, pred.Lo, mismatchLabel, use32))
		}
		maxVal := (uint64(1) << bits) - 1
		if pred.Hi < maxVal {
			insns = append(insns, dispatchJumpImm(asm.JGT, dst, pred.Hi, mismatchLabel, use32))
		}
		return insns, nil
	case vocab.DispatchPredMaskEq:
		return asm.Instructions{
			dispatchAndImm(dst, pred.Mask, use32),
			dispatchJumpImm(asm.JNE, dst, pred.Lo, mismatchLabel, use32),
		}, nil
	case vocab.DispatchPredMaskNe:
		return asm.Instructions{
			dispatchAndImm(dst, pred.Mask, use32),
			dispatchJumpImm(asm.JEq, dst, pred.Lo, mismatchLabel, use32),
		}, nil
	default:
		return nil, fmt.Errorf("codegen: unknown dispatch predicate op %d", pred.Op)
	}
}

func dispatchAndImm(dst asm.Register, mask uint64, use32 bool) asm.Instruction {
	if use32 {
		return asm.And.Imm32(dst, int32(mask))
	}
	return asm.And.Imm(dst, int32(mask))
}

func dispatchJumpImm(op asm.JumpOp, dst asm.Register, val uint64, label string, use32 bool) asm.Instruction {
	if use32 {
		return op.Imm32(dst, int32(val), label)
	}
	return op.Imm(dst, int32(val), label)
}

// emitDispatchPred24 evaluates a predicate on a byte-aligned 24-bit
// field (e.g. snap.oui) using only `site.dst` via a 2-byte Half load at
// byteOff (HostTo BE) and a 1-byte Byte load at byteOff+2, never reading
// past the 3-byte field.
func emitDispatchPred24(site dispatchLoadSite, byteOff int, pred vocab.DispatchFieldPred, mismatchLabel string) (asm.Instructions, error) {
	loadHi := func() asm.Instructions {
		insns := site.loadBytes(byteOff, asm.Half)
		return append(insns, asm.HostTo(asm.BE, site.dst, asm.Half))
	}
	loadLo := func() asm.Instructions {
		return site.loadBytes(byteOff+2, asm.Byte)
	}
	switch pred.Op {
	case vocab.DispatchPredRange:
		return emitDispatchRange24(site, loadHi, loadLo, pred.Lo, pred.Hi, mismatchLabel), nil
	case vocab.DispatchPredMaskEq:
		return emitDispatchMaskEq24(site.dst, loadHi, loadLo, pred.Mask, pred.Lo, mismatchLabel), nil
	case vocab.DispatchPredMaskNe:
		return emitDispatchMaskNe24(site, loadHi, loadLo, pred.Mask, pred.Lo, mismatchLabel), nil
	default:
		return nil, fmt.Errorf("codegen: unknown 24-bit dispatch predicate op %d", pred.Op)
	}
}

func emitDispatchRange24(site dispatchLoadSite, loadHi, loadLo func() asm.Instructions, lo, hi uint64, mismatchLabel string) asm.Instructions {
	if lo == hi {
		insns := loadHi()
		insns = append(insns, asm.JNE.Imm(site.dst, int32(lo>>8), mismatchLabel))
		insns = append(insns, loadLo()...)
		insns = append(insns, asm.JNE.Imm(site.dst, int32(lo&0xFF), mismatchLabel))
		return insns
	}
	var insns asm.Instructions
	if lo > 0 {
		loHi, loLo := lo>>8, lo&0xFF
		insns = append(insns, loadHi()...)
		if loHi > 0 {
			insns = append(insns, asm.JLT.Imm(site.dst, int32(loHi), mismatchLabel))
		}
		if loLo > 0 {
			loOk := site.labels.fresh("disp24_look")
			insns = append(insns, asm.JGT.Imm(site.dst, int32(loHi), loOk))
			insns = append(insns, loadLo()...)
			insns = append(insns, asm.JLT.Imm(site.dst, int32(loLo), mismatchLabel), site.landing(loOk))
		}
	}
	if hi < 0xFFFFFF {
		hiHi, hiLo := hi>>8, hi&0xFF
		insns = append(insns, loadHi()...)
		if hiHi < 0xFFFF {
			insns = append(insns, asm.JGT.Imm(site.dst, int32(hiHi), mismatchLabel))
		}
		if hiLo < 0xFF {
			hiOk := site.labels.fresh("disp24_hiok")
			insns = append(insns, asm.JLT.Imm(site.dst, int32(hiHi), hiOk))
			insns = append(insns, loadLo()...)
			insns = append(insns, asm.JGT.Imm(site.dst, int32(hiLo), mismatchLabel), site.landing(hiOk))
		}
	}
	return insns
}

func emitDispatchMaskEq24(dst asm.Register, loadHi, loadLo func() asm.Instructions, mask, val uint64, mismatchLabel string) asm.Instructions {
	var insns asm.Instructions
	if maskHi := mask >> 8; maskHi != 0 {
		insns = append(insns, loadHi()...)
		insns = append(insns, asm.And.Imm(dst, int32(maskHi)), asm.JNE.Imm(dst, int32(val>>8), mismatchLabel))
	}
	if maskLo := mask & 0xFF; maskLo != 0 {
		insns = append(insns, loadLo()...)
		insns = append(insns, asm.And.Imm(dst, int32(maskLo)), asm.JNE.Imm(dst, int32(val&0xFF), mismatchLabel))
	}
	return insns
}

func emitDispatchMaskNe24(site dispatchLoadSite, loadHi, loadLo func() asm.Instructions, mask, val uint64, mismatchLabel string) asm.Instructions {
	maskHi, maskLo := mask>>8, mask&0xFF
	if maskHi != 0 && maskLo != 0 {
		neOk := site.labels.fresh("disp24_neok")
		insns := loadHi()
		insns = append(insns, asm.And.Imm(site.dst, int32(maskHi)), asm.JNE.Imm(site.dst, int32(val>>8), neOk))
		insns = append(insns, loadLo()...)
		insns = append(insns, asm.And.Imm(site.dst, int32(maskLo)), asm.JEq.Imm(site.dst, int32(val&0xFF), mismatchLabel), site.landing(neOk))
		return insns
	}
	if maskHi != 0 {
		insns := loadHi()
		return append(insns, asm.And.Imm(site.dst, int32(maskHi)), asm.JEq.Imm(site.dst, int32(val>>8), mismatchLabel))
	}
	insns := loadLo()
	return append(insns, asm.And.Imm(site.dst, int32(maskLo)), asm.JEq.Imm(site.dst, int32(val&0xFF), mismatchLabel))
}
