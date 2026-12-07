package ctxflow

import (
	"testing"

	"github.com/cilium/ebpf/asm"
)

// TestCallbackCall pins what CallbackCall returns on its own: the callback
// with the indices of `r3 = r10` and of the call, or the exact reason.
func TestCallbackCall(t *testing.T) {
	load := func(dst asm.Register) asm.Instruction {
		ins := asm.LoadImm(dst, 0, asm.DWord)
		ins.Src = asm.PseudoFunc
		return ins
	}
	fp, branch := asm.Mov.Reg(asm.R3, asm.RFP), asm.JEq.Imm(asm.R7, 0, "x")
	subprog := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: 1}
	movsx := asm.Mov.Reg(asm.R3, asm.RFP)
	movsx.Offset = 32

	for _, c := range []struct {
		name       string
		insns      asm.Instructions
		i          int
		want       Callback
		from, call int
	}{
		{"bpf_loop", asm.Instructions{fp, asm.Add.Imm(asm.R3, -16), load(asm.R2), asm.FnLoop.Call()}, 2,
			Callback{Helper: asm.FnLoop, Param: asm.R2, Arg: -16}, 0, 3},
		{"bpf_for_each_map_elem", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), load(asm.R2), asm.Mov.Imm(asm.R4, 0), asm.FnForEachMapElem.Call()}, 2,
			Callback{Helper: asm.FnForEachMapElem, Param: asm.R4, Arg: -8}, 0, 4},
		{"constant adds sum up", asm.Instructions{fp, asm.Add.Imm(asm.R3, -32), asm.Add.Imm(asm.R3, 8), load(asm.R2), asm.FnLoop.Call()}, 3,
			Callback{Helper: asm.FnLoop, Param: asm.R2, Arg: -24}, 0, 4},
		{"context formed after the pointer load", asm.Instructions{load(asm.R2), fp, asm.Add.Imm(asm.R3, -512), asm.FnLoop.Call()}, 0,
			Callback{Helper: asm.FnLoop, Param: asm.R2, Arg: -512}, 1, 3},
		{"stores and other registers are skipped", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), asm.StoreMem(asm.R3, 0, asm.R1, asm.DWord), asm.Mov.Imm(asm.R1, 4), load(asm.R2), asm.FnLoop.Call()}, 4,
			Callback{Helper: asm.FnLoop, Param: asm.R2, Arg: -8}, 0, 5},
		{"only the first call counts", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), load(asm.R2), asm.FnLoop.Call(), asm.FnTimerSetCallback.Call()}, 2,
			Callback{Helper: asm.FnLoop, Param: asm.R2, Arg: -8}, 0, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, from, call, why := CallbackCall(c.insns, c.i)
			if got != c.want || from != c.from || call != c.call || why != "" {
				t.Errorf("CallbackCall = %+v, %d, %d, %q; want %+v, %d, %d", got, from, call, why, c.want, c.from, c.call)
			}
		})
	}

	for _, c := range []struct {
		name  string
		insns asm.Instructions
		i     int
		want  string
	}{
		{"pointer in another register", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), load(asm.R4), asm.FnLoop.Call()}, 2,
			"the function pointer is not loaded into the helper's callback argument"},
		{"no call", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), load(asm.R2), asm.Mov.Imm(asm.R0, 0)}, 2,
			"the function pointer reaches no call"},
		{"pointer load is the last instruction", asm.Instructions{load(asm.R2)}, 0,
			"the function pointer reaches no call"},
		{"branch before the call", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), load(asm.R2), branch, asm.FnLoop.Call()}, 2,
			"a branch separates the function pointer from its call"},
		{"exit before the call", asm.Instructions{load(asm.R2), asm.Return(), asm.FnLoop.Call()}, 0,
			"a branch separates the function pointer from its call"},
		{"pointer overwritten", asm.Instructions{load(asm.R2), asm.Mov.Imm(asm.R2, 0), asm.FnLoop.Call()}, 0,
			"the function pointer is copied, stored or overwritten before its call"},
		{"pointer stored", asm.Instructions{load(asm.R2), asm.StoreMem(asm.RFP, -8, asm.R2, asm.DWord), asm.FnLoop.Call()}, 0,
			"the function pointer is copied, stored or overwritten before its call"},
		{"atomic before the call", asm.Instructions{load(asm.R2), asm.Xchg.Mem(asm.RFP, asm.R1, asm.DWord, -8), asm.FnLoop.Call()}, 0,
			"the function pointer is copied, stored or overwritten before its call"},
		{"call to a BPF function", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), load(asm.R2), subprog}, 2,
			"the function pointer goes to a call that is not a helper"},
		{"timer", asm.Instructions{load(asm.R2), asm.FnTimerSetCallback.Call()}, 0,
			"asynchronous callback (bpf_timer_set_callback): the caller's frame is gone when it runs"},
		{"other helper", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), load(asm.R2), asm.FnFindVma.Call()}, 2,
			"the callback goes to FnFindVma, not bpf_loop or bpf_for_each_map_elem"},
		{"context never set", asm.Instructions{load(asm.R2), asm.FnLoop.Call()}, 0,
			"the callback context is not R10 plus a constant"},
		{"context set before a branch", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), branch, load(asm.R2), asm.FnLoop.Call()}, 3,
			"the callback context is not R10 plus a constant in the helper's block"},
		{"atomic before the helper", asm.Instructions{fp, asm.Add.Imm(asm.R3, -8), asm.Xchg.Mem(asm.RFP, asm.R1, asm.DWord, -8), load(asm.R2), asm.FnLoop.Call()}, 3,
			"an atomic or legacy packet load may overwrite the callback context before the helper"},
		{"context from another register", asm.Instructions{asm.Mov.Reg(asm.R3, asm.R1), load(asm.R2), asm.FnLoop.Call()}, 1,
			"the callback context is not R10 plus a constant"},
		{"context subtracted", asm.Instructions{fp, asm.Sub.Imm(asm.R3, 8), load(asm.R2), asm.FnLoop.Call()}, 2,
			"the callback context is not R10 plus a constant"},
		{"sign-extending mov of R10", asm.Instructions{movsx, asm.Add.Imm(asm.R3, -8), load(asm.R2), asm.FnLoop.Call()}, 2,
			"the callback context is not R10 plus a constant"},
		{"NULL context", asm.Instructions{asm.Mov.Imm(asm.R3, 0), load(asm.R2), asm.FnLoop.Call()}, 1,
			"the callback context is NULL"},
		{"constant context", asm.Instructions{asm.Mov.Imm(asm.R3, 0), asm.Add.Imm(asm.R3, 8), load(asm.R2), asm.FnLoop.Call()}, 2,
			"the callback context is not R10 plus a constant"},
		{"context is R10 itself", asm.Instructions{fp, load(asm.R2), asm.FnLoop.Call()}, 1,
			"the callback context R10+0 is outside the frame"},
		{"context above the last slot", asm.Instructions{fp, asm.Add.Imm(asm.R3, -4), load(asm.R2), asm.FnLoop.Call()}, 2,
			"the callback context R10-4 is outside the frame"},
		{"context below the frame", asm.Instructions{fp, asm.Add.Imm(asm.R3, -520), load(asm.R2), asm.FnLoop.Call()}, 2,
			"the callback context R10-520 is outside the frame"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, from, call, why := CallbackCall(c.insns, c.i)
			if why != c.want || got != (Callback{}) || from != 0 || call != 0 {
				t.Errorf("CallbackCall = %+v, %d, %d, %q; want the refusal %q", got, from, call, why, c.want)
			}
		})
	}
}

// TestArgReadsErrors pins the errors ArgReads gives for control flow it cannot
// follow, and that a symbolic call resolves like a numeric one.
func TestArgReadsErrors(t *testing.T) {
	call := func(off int64) asm.Instruction {
		return asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: off}
	}
	jump := func(off int16) asm.Instruction {
		j := asm.JEq.Imm(asm.R0, 0, "")
		j.Offset = off
		return j
	}
	gotol := asm.Instruction{OpCode: asm.OpCode(asm.Jump32Class).SetJumpOp(asm.Ja), Constant: 1, Offset: 9}

	for _, c := range []struct {
		name  string
		insns asm.Instructions
		start int
		want  string
	}{
		{"falls off the end", asm.Instructions{asm.Mov.Imm(asm.R0, 0)}, 0, "control leaves the program at 1"},
		{"jump outside the program", asm.Instructions{jump(5), asm.Return()}, 0, "instruction 0 targets no instruction"},
		{"jump into an instruction", asm.Instructions{jump(1), asm.LoadImm(asm.R0, 0, asm.DWord), asm.Return()}, 0, "instruction 0 targets no instruction"},
		{"jump to an unknown symbol", asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Ja.Label("nowhere"), asm.Return()}, 0, `instruction 1 references unknown symbol "nowhere"`},
		{"call outside the program", asm.Instructions{call(7), asm.Return()}, 0, "instruction 0 targets no instruction"},
		{"call to an unknown symbol", asm.Instructions{asm.Call.Label("nowhere"), asm.Return()}, 0, `instruction 0 references unknown symbol "nowhere"`},
		{"direct recursion", asm.Instructions{call(-1), asm.Return()}, 0, "recursive call to instruction 0"},
		{"mutual recursion", asm.Instructions{call(1), asm.Return(), call(-3), asm.Return()}, 0, "recursive call to instruction 0"},
		{"callee falls off the end", asm.Instructions{call(1), asm.Return(), asm.Mov.Imm(asm.R0, 0)}, 0, "control leaves the program at 3"},
		{"start outside the program", asm.Instructions{asm.Return()}, 3, "control leaves the program at 3"},
		// Both paths fail; the one falling through the branch is walked first.
		{"fallthrough is walked before the branch target", asm.Instructions{jump(1), asm.Ja.Label("nowhere"), asm.Mov.Imm(asm.R0, 0)}, 0, `instruction 1 references unknown symbol "nowhere"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := ArgReads(c.insns, c.start)
			if err == nil || err.Error() != c.want || got != 0 {
				t.Errorf("ArgReads = %06b, %v; want the error %q", got, err, c.want)
			}
		})
	}

	for _, c := range []struct {
		name  string
		insns asm.Instructions
		want  uint8
	}{
		{"symbolic call", asm.Instructions{asm.Mov.Imm(asm.R1, 0), asm.Call.Label("f"), asm.Return(),
			asm.Mov.Reg(asm.R0, asm.R3).WithSymbol("f"), asm.Return()}, regs(asm.R3)},
		{"symbolic jump", asm.Instructions{asm.Ja.Label("end"), asm.Mov.Reg(asm.R0, asm.R4),
			asm.Mov.Reg(asm.R0, asm.R2).WithSymbol("end"), asm.Return()}, regs(asm.R2)},
		{"gotol takes its 32-bit offset", asm.Instructions{gotol, asm.Mov.Reg(asm.R0, asm.R4), asm.Mov.Reg(asm.R0, asm.R2), asm.Return()}, regs(asm.R2)},
		{"callee called twice", asm.Instructions{call(3), asm.Mov.Imm(asm.R5, 0), call(1), asm.Return(),
			asm.Mov.Reg(asm.R0, asm.R5), asm.Return()}, regs(asm.R5)},
		{"callee's writes do not count as the caller's", asm.Instructions{call(2), asm.Mov.Reg(asm.R0, asm.R4), asm.Return(),
			asm.Mov.Imm(asm.R4, 0), asm.Return()}, 0},
		{"loop", asm.Instructions{asm.Mov.Imm(asm.R1, 0), asm.Add.Reg(asm.R1, asm.R2), jump(-2), asm.Mov.Reg(asm.R0, asm.R3), asm.Return()}, regs(asm.R2, asm.R3)},
		{"exit reads R0, which is not an argument", asm.Instructions{asm.Return()}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := ArgReads(c.insns, 0)
			if err != nil || got != c.want {
				t.Errorf("ArgReads = %06b, %v; want %06b", got, err, c.want)
			}
		})
	}
}
