package ctxflow

import (
	"testing"

	"github.com/cilium/ebpf/asm"
)

// TestStep pins the transfer function one instruction class at a time: the
// whole state after the step, so a case also says what the step leaves alone.
func TestStep(t *testing.T) {
	ctx, fn, anyKind := ctxKind{t: ctxValue}, ctxKind{t: ctxFunc}, ctxKind{t: ctxAny}
	frame := func(off int16) ctxKind { return ctxKind{t: ctxFrame, off: off} }
	slot := func(off int) int {
		i, ok := ctxSlot(off)
		if !ok {
			t.Fatalf("fp%+d is not a tracked slot", off)
		}
		return i
	}
	pseudo := func(dst, src asm.Register) asm.Instruction {
		ins := asm.LoadImm(dst, 0, asm.DWord)
		ins.Src = src
		return ins
	}
	movsx := asm.Mov.Reg(asm.R6, asm.R1)
	movsx.Offset = 32
	// asm.StoreImm refuses a 64-bit store, which the kernel has.
	storeImm := asm.Instruction{OpCode: asm.OpCode(asm.StClass).SetMode(asm.MemMode).SetSize(asm.DWord), Dst: asm.RFP, Offset: -8}
	nospec := asm.Instruction{OpCode: asm.OpCode(asm.StClass).SetMode(asm.AtomicMode).SetSize(asm.DWord), Dst: asm.RFP, Offset: -8}

	for _, c := range []struct {
		name string
		pre  func(s *ctxState)
		ins  asm.Instruction
		want func(s *ctxState) // applied to the state pre built
	}{
		{"mov copies its source", func(s *ctxState) { s.regs[1] = ctx }, asm.Mov.Reg(asm.R6, asm.R1),
			func(s *ctxState) { s.regs[6] = ctx }},
		{"mov of the frame pointer", func(s *ctxState) {}, asm.Mov.Reg(asm.R2, asm.RFP),
			func(s *ctxState) { s.regs[2] = frame(0) }},
		{"mov of a constant", func(s *ctxState) { s.regs[6] = ctx }, asm.Mov.Imm(asm.R6, 0),
			func(s *ctxState) { s.regs[6] = ctxKind{} }},
		{"sign-extending mov gives a scalar", func(s *ctxState) { s.regs[1], s.regs[6] = ctx, ctx }, movsx,
			func(s *ctxState) { s.regs[6] = ctxKind{} }},
		{"32-bit mov gives a scalar", func(s *ctxState) { s.regs[1], s.regs[6] = ctx, ctx }, asm.Mov.Reg32(asm.R6, asm.R1),
			func(s *ctxState) { s.regs[6] = ctxKind{} }},

		{"add of a constant moves a frame pointer", func(s *ctxState) { s.regs[2] = frame(0) }, asm.Add.Imm(asm.R2, -8),
			func(s *ctxState) { s.regs[2] = frame(-8) }},
		{"sub of a constant moves a frame pointer", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.Sub.Imm(asm.R2, 8),
			func(s *ctxState) { s.regs[2] = frame(-16) }},
		{"add back to the frame top", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.Add.Imm(asm.R2, 8),
			func(s *ctxState) { s.regs[2] = frame(0) }},
		{"add to the frame bottom", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.Add.Imm(asm.R2, -504),
			func(s *ctxState) { s.regs[2] = frame(-512) }},
		{"add above the frame", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.Add.Imm(asm.R2, 16),
			func(s *ctxState) { s.regs[2] = anyKind }},
		{"sub below the frame", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.Sub.Imm(asm.R2, 505),
			func(s *ctxState) { s.regs[2] = anyKind }},
		{"add of a register to a frame pointer", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.Add.Reg(asm.R2, asm.R3),
			func(s *ctxState) { s.regs[2] = anyKind }},
		{"add of a frame pointer to a scalar", func(s *ctxState) { s.regs[3] = frame(-8) }, asm.Add.Reg(asm.R2, asm.R3),
			func(s *ctxState) { s.regs[2] = anyKind }},
		{"add of a function pointer", func(s *ctxState) { s.regs[3] = fn }, asm.Add.Reg(asm.R2, asm.R3),
			func(s *ctxState) { s.regs[2] = anyKind }},
		{"add of a constant to a function pointer", func(s *ctxState) { s.regs[2] = fn }, asm.Add.Imm(asm.R2, 8),
			func(s *ctxState) { s.regs[2] = anyKind }},
		{"add of a constant to the context", func(s *ctxState) { s.regs[1] = ctx }, asm.Add.Imm(asm.R1, 4),
			func(s *ctxState) { s.regs[1] = ctxKind{} }},
		{"add of the context to a scalar", func(s *ctxState) { s.regs[1], s.regs[2] = ctx, ctx }, asm.Sub.Reg(asm.R2, asm.R1),
			func(s *ctxState) { s.regs[2] = ctxKind{} }},
		{"32-bit add on a frame pointer gives a scalar", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.Add.Imm32(asm.R2, -8),
			func(s *ctxState) { s.regs[2] = ctxKind{} }},
		{"other arithmetic on a frame pointer gives a scalar", func(s *ctxState) { s.regs[2] = frame(-8) }, asm.And.Imm(asm.R2, -8),
			func(s *ctxState) { s.regs[2] = ctxKind{} }},

		{"load of a spilled slot", func(s *ctxState) { s.slots[slot(-8)] = ctx }, asm.LoadMem(asm.R6, asm.RFP, -8, asm.DWord),
			func(s *ctxState) { s.regs[6] = ctx }},
		{"load through a moved frame pointer", func(s *ctxState) { s.regs[2], s.slots[slot(-24)] = frame(-16), fn }, asm.LoadMem(asm.R6, asm.R2, -8, asm.DWord),
			func(s *ctxState) { s.regs[6] = fn }},
		{"load of part of a slot gives a scalar", func(s *ctxState) { s.regs[6], s.slots[slot(-8)] = ctx, ctx }, asm.LoadMem(asm.R6, asm.RFP, -8, asm.Word),
			func(s *ctxState) { s.regs[6] = ctxKind{} }},
		{"load across two slots gives a scalar", func(s *ctxState) { s.regs[6], s.slots[slot(-8)], s.slots[slot(-16)] = ctx, ctx, ctx }, asm.LoadMem(asm.R6, asm.RFP, -12, asm.DWord),
			func(s *ctxState) { s.regs[6] = ctxKind{} }},
		{"load below the tracked frame gives a scalar", func(s *ctxState) { s.regs[6] = ctx }, asm.LoadMem(asm.R6, asm.RFP, -520, asm.DWord),
			func(s *ctxState) { s.regs[6] = ctxKind{} }},
		{"load through an unknown pointer", func(s *ctxState) { s.regs[2] = anyKind }, asm.LoadMem(asm.R6, asm.R2, 0, asm.DWord),
			func(s *ctxState) { s.regs[6] = anyKind }},
		{"load through the context gives a scalar", func(s *ctxState) { s.regs[1], s.regs[6], s.slots[slot(-8)] = ctx, ctx, ctx }, asm.LoadMem(asm.R6, asm.R1, -8, asm.DWord),
			func(s *ctxState) { s.regs[6] = ctxKind{} }},

		{"ld_imm64 of a function", func(s *ctxState) {}, pseudo(asm.R2, asm.PseudoFunc),
			func(s *ctxState) { s.regs[2] = fn }},
		{"ld_imm64 of a map", func(s *ctxState) { s.regs[1] = ctx }, pseudo(asm.R1, asm.PseudoMapFD),
			func(s *ctxState) { s.regs[1] = ctxKind{} }},
		{"legacy packet load clobbers R0-R5", func(s *ctxState) {
			for r := range s.regs {
				s.regs[r] = ctx
			}
		}, asm.LoadAbs(0, asm.Byte), func(s *ctxState) {
			for r := asm.R0; r <= asm.R5; r++ {
				s.regs[r] = ctxKind{}
			}
		}},
		{"nospec changes nothing", func(s *ctxState) { s.slots[slot(-8)] = ctx }, nospec,
			func(s *ctxState) {}},

		{"spill", func(s *ctxState) { s.regs[1] = ctx }, asm.StoreMem(asm.RFP, -8, asm.R1, asm.DWord),
			func(s *ctxState) { s.slots[slot(-8)] = ctx }},
		{"spill through a moved frame pointer", func(s *ctxState) { s.regs[1], s.regs[2] = frame(-64), frame(-16) }, asm.StoreMem(asm.R2, -8, asm.R1, asm.DWord),
			func(s *ctxState) { s.slots[slot(-24)] = frame(-64) }},
		{"partial store leaves a scalar", func(s *ctxState) { s.regs[1], s.slots[slot(-8)] = ctx, ctx }, asm.StoreMem(asm.RFP, -8, asm.R1, asm.Word),
			func(s *ctxState) { s.slots[slot(-8)] = ctxKind{} }},
		{"store across two slots leaves scalars", func(s *ctxState) {
			s.regs[1], s.slots[slot(-8)], s.slots[slot(-16)], s.slots[slot(-24)] = ctx, ctx, fn, fn
		}, asm.StoreMem(asm.RFP, -12, asm.R1, asm.DWord),
			func(s *ctxState) { s.slots[slot(-8)], s.slots[slot(-16)] = ctxKind{}, ctxKind{} }},
		{"store of a constant", func(s *ctxState) { s.slots[slot(-8)] = ctx }, storeImm,
			func(s *ctxState) { s.slots[slot(-8)] = ctxKind{} }},
		{"partial store of a constant", func(s *ctxState) { s.slots[slot(-16)] = ctx }, asm.StoreImm(asm.RFP, -16, 0, asm.Word),
			func(s *ctxState) { s.slots[slot(-16)] = ctxKind{} }},
		{"store through an unknown pointer", func(s *ctxState) { s.regs[1], s.regs[2], s.slots[slot(-8)] = ctx, anyKind, ctx }, asm.StoreMem(asm.R2, 0, asm.R1, asm.DWord),
			func(s *ctxState) {
				for i := range s.slots {
					s.slots[i] = anyKind
				}
			}},
		{"store through another pointer reaches the floor", func(s *ctxState) {
			s.regs[1], s.floor = ctx, -16
			s.slots[slot(-8)], s.slots[slot(-16)], s.slots[slot(-24)] = frame(-32), fn, frame(-8)
		}, asm.StoreMem(asm.R1, 0, asm.R3, asm.DWord),
			func(s *ctxState) { s.slots[slot(-8)] = anyKind }},

		{"atomic on the frame", func(s *ctxState) { s.regs[0], s.regs[3], s.slots[slot(-24)] = ctx, ctx, ctx }, asm.Xchg.Mem(asm.RFP, asm.R3, asm.DWord, -24),
			func(s *ctxState) { s.regs[0], s.regs[3], s.slots[slot(-24)] = anyKind, anyKind, anyKind }},
		{"atomic on other memory", func(s *ctxState) { s.regs[0], s.regs[1], s.regs[3], s.slots[slot(-8)] = ctx, ctx, fn, ctx }, asm.Xchg.Mem(asm.R1, asm.R3, asm.DWord, 0),
			func(s *ctxState) { s.regs[0], s.regs[1] = ctxKind{}, ctxKind{} }},
		{"atomic with a frame pointer operand", func(s *ctxState) { s.regs[0], s.regs[1], s.regs[3] = ctx, ctx, frame(-8) }, asm.Xchg.Mem(asm.R1, asm.R3, asm.DWord, 0),
			func(s *ctxState) { s.regs[0], s.regs[1], s.regs[3] = anyKind, anyKind, anyKind }},

		{"jump changes nothing", func(s *ctxState) { s.regs[1], s.slots[slot(-8)] = ctx, ctx }, asm.JEq.Imm(asm.R1, 0, "x"),
			func(s *ctxState) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got ctxState
			c.pre(&got)
			want := got
			c.want(&want)
			got.step(c.ins)
			if got != want {
				t.Errorf("step(%v):\n got regs %+v floor %d\nwant regs %+v floor %d", c.ins, got.regs, got.floor, want.regs, want.floor)
				for i := range got.slots {
					if got.slots[i] != want.slots[i] {
						t.Errorf("fp%+d = %+v, want %+v", -8*(i+1), got.slots[i], want.slots[i])
					}
				}
			}
		})
	}
}
