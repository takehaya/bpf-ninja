package inject

import "github.com/cilium/ebpf/asm"

// stackFrameDepth bounds this frame, independently of its callers' frames.
// Track constant R10 aliases only inside basic blocks. Count pointer formation
// too: the allowed helpers access memory forward from their pointer arguments,
// so its offset bounds their deepest access regardless of the buffer size.
// An escaping or unsupported alias restores the caller-certified bound for the
// whole frame. In particular, a callee may subtract from a passed stack pointer,
// and a spilled pointer may later be reloaded: neither is followed here.
func stackFrameDepth(insns asm.Instructions, lowest int16) int {
	depth, _ := stackFrameDepthExact(insns, lowest)
	return depth
}

func stackFrameDepthExact(insns asm.Instructions, lowest int16) (int, bool) {
	depth := 0
	bySymbol := map[string]int{}
	it := insns.Iterate()
	for it.Next() {
		ins := it.Ins
		bySymbol[ins.Symbol()] = int(it.Offset)
		class := ins.OpCode.Class()
		if (class == asm.LdXClass && ins.Src == asm.RFP) ||
			((class == asm.StClass || class == asm.StXClass) && ins.Dst == asm.RFP) {
			depth = max(depth, -int(ins.Offset))
		}
	}
	targets, ok := frameJumpTargets(insns, bySymbol)
	if !ok {
		return max(depth, -int(lowest)), false
	}

	aliases := frameAliasScan{depth: depth, precise: true}
	aliases.regs[asm.RFP].stack = true
	it = insns.Iterate()
	for aliases.precise && it.Next() {
		if targets[int(it.Offset)] && aliases.live() {
			aliases.precise = false
			break
		}
		aliases.track(it.Ins)
	}
	if !aliases.precise {
		aliases.depth = max(aliases.depth, -int(lowest))
	}
	return aliases.depth, aliases.precise
}

// frameJumpTargets collects the offsets the frame's jumps target, resolving
// symbolic ones with bySymbol. It reports false for a jump to a symbol that
// bySymbol does not have.
func frameJumpTargets(insns asm.Instructions, bySymbol map[string]int) (map[int]bool, bool) {
	targets := map[int]bool{}
	it := insns.Iterate()
	for it.Next() {
		ins, op := it.Ins, it.Ins.OpCode
		if !op.Class().IsJump() || op.JumpOp() == asm.Call || op.JumpOp() == asm.Exit {
			continue
		}
		target := int(it.Offset) + 1 + int(ins.Offset)
		if op.Class() == asm.Jump32Class && op.JumpOp() == asm.Ja {
			target = int(it.Offset) + 1 + int(ins.Constant)
		}
		if ref := ins.Reference(); ref != "" {
			var ok bool
			target, ok = bySymbol[ref]
			if !ok {
				return nil, false
			}
		}
		targets[target] = true
	}
	return targets, true
}

// frameAlias says whether a register holds R10 plus the constant off.
type frameAlias struct {
	stack bool
	off   int64
}

// frameAliasScan follows the constant R10 aliases through a frame's
// instructions in order. depth is the deepest stack offset seen so far;
// precise turns false at the first alias the scan cannot follow.
type frameAliasScan struct {
	regs    [asm.R10 + 1]frameAlias
	depth   int
	precise bool
}

// live reports whether a register other than R10 holds an alias.
func (a *frameAliasScan) live() bool {
	for _, p := range a.regs[:asm.RFP] {
		if p.stack {
			return true
		}
	}
	return false
}

// count deepens the frame to the stack offset off, or gives up on an offset
// outside the frame.
func (a *frameAliasScan) count(off int64) {
	if off < -512 || off > 0 {
		a.precise = false
		return
	}
	a.depth = max(a.depth, -int(off))
}

// track applies one instruction to the aliases.
func (a *frameAliasScan) track(ins *asm.Instruction) {
	op := ins.OpCode
	class := op.Class()
	switch {
	case class == asm.ALU64Class && op.ALUOp() == asm.Mov && op.Source() == asm.RegSource && ins.Offset == 0:
		a.regs[ins.Dst] = a.regs[ins.Src]
	case class == asm.ALU64Class && (op.ALUOp() == asm.Add || op.ALUOp() == asm.Sub) && op.Source() == asm.ImmSource:
		a.trackOffset(ins)
	case class.IsALU():
		a.trackOverwrite(ins)
	case op == asm.LoadImmOp(asm.DWord):
		a.regs[ins.Dst] = frameAlias{}
	case class == asm.LdXClass && op.Mode() == asm.MemMode:
		if p := a.regs[ins.Src]; p.stack {
			a.count(p.off + int64(ins.Offset))
		}
		a.regs[ins.Dst] = frameAlias{}
	case (class == asm.StClass || class == asm.StXClass) && op.Mode() == asm.MemMode:
		a.trackStore(ins)
	case class.IsJump() && op.JumpOp() == asm.Call:
		a.trackCall(ins)
	case class.IsJump() && op.JumpOp() == asm.Exit:
		a.precise = !a.regs[asm.R0].stack // do not return a pointer into this frame
		clear(a.regs[:asm.RFP])
	case class.IsJump():
		a.precise = !a.live()
	default:
		a.precise = !a.live() && ins.Src != asm.RFP && ins.Dst != asm.RFP
	}
}

// trackOffset moves the alias in the destination of a 64-bit addition or
// subtraction of an immediate, and counts the offset it reaches.
func (a *frameAliasScan) trackOffset(ins *asm.Instruction) {
	if p := &a.regs[ins.Dst]; p.stack {
		if ins.OpCode.ALUOp() == asm.Add {
			p.off += ins.Constant
		} else {
			p.off -= ins.Constant
		}
		a.count(p.off)
	}
}

// trackOverwrite drops the alias in the destination of any other arithmetic
// instruction, and gives up when that instruction computes with an alias.
func (a *frameAliasScan) trackOverwrite(ins *asm.Instruction) {
	op := ins.OpCode
	// Only a plain immediate MOV can discard an alias safely here.
	if op.ALUOp() != asm.Mov || op.Source() != asm.ImmSource {
		a.precise = !a.regs[ins.Dst].stack && (op.Source() != asm.RegSource || !a.regs[ins.Src].stack)
	}
	a.regs[ins.Dst] = frameAlias{}
}

// trackStore counts a store through an alias, and gives up when the stored
// register holds one.
func (a *frameAliasScan) trackStore(ins *asm.Instruction) {
	if p := a.regs[ins.Dst]; p.stack {
		a.count(p.off + int64(ins.Offset))
	}
	if ins.OpCode.Class() == asm.StXClass && a.regs[ins.Src].stack {
		a.precise = false // pointer escape, including a stack spill
	}
}

// trackCall counts the aliases a call takes as arguments, which only the
// helpers of forwardStackArg may take, and drops the registers it clobbers.
func (a *frameAliasScan) trackCall(ins *asm.Instruction) {
	for r := asm.R1; r <= asm.R5; r++ {
		if p := a.regs[r]; p.stack {
			if !ins.IsBuiltinCall() || !forwardStackArg(asm.BuiltinFunc(ins.Constant), r) {
				a.precise = false
			}
			a.count(p.off)
		}
	}
	for r := asm.R0; r <= asm.R5; r++ {
		a.regs[r] = frameAlias{}
	}
}

// These helpers neither retain stack pointers nor return them, and access
// only [arg, arg+size). Unknown helpers and all BPF/kfunc calls use the audit.
func forwardStackArg(fn asm.BuiltinFunc, reg asm.Register) bool {
	switch fn {
	case asm.FnMapLookupElem, asm.FnMapDeleteElem:
		return reg == asm.R2
	case asm.FnMapUpdateElem:
		return reg == asm.R2 || reg == asm.R3
	case asm.FnXdpLoadBytes:
		return reg == asm.R3
	case asm.FnFibLookup:
		return reg == asm.R2
	default:
		return false
	}
}
