package ctxflow

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func regs(rs ...asm.Register) uint8 {
	var out uint8
	for _, r := range rs {
		out |= 1 << r
	}
	return out
}

func TestArgReads(t *testing.T) {
	skip := func(op asm.JumpOp, r asm.Register, off int16) asm.Instruction {
		j := op.Imm(r, 0, "")
		j.Offset = off
		return j
	}
	call := func(off int32) asm.Instruction {
		c := asm.Call.Label("")
		c.Src, c.Constant = asm.PseudoCall, int64(off)
		return c
	}
	kfunc := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall, Constant: 1}
	for _, tc := range []struct {
		name  string
		insns asm.Instructions
		want  uint8
	}{
		{"nothing", asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}, 0},
		{"mov reads its source only", asm.Instructions{asm.Mov.Reg(asm.R0, asm.R2), asm.Return()}, regs(asm.R2)},
		{"alu reads its destination", asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Add.Reg(asm.R0, asm.R3), asm.Add.Imm(asm.R4, 1), asm.Return()}, regs(asm.R3, asm.R4)},
		{"written first", asm.Instructions{asm.Mov.Imm(asm.R1, 0), asm.Mov.Reg(asm.R0, asm.R1), asm.Return()}, 0},
		{"store reads both", asm.Instructions{asm.StoreMem(asm.R1, 0, asm.R2, asm.DWord), asm.StoreImm(asm.R3, 0, 0, asm.Word), asm.Mov.Imm(asm.R0, 0), asm.Return()}, regs(asm.R1, asm.R2, asm.R3)},
		{"load reads its base", asm.Instructions{asm.LoadMem(asm.R0, asm.R4, 0, asm.DWord), asm.Return()}, regs(asm.R4)},
		{"helper reads its arguments", asm.Instructions{asm.FnMapLookupElem.Call(), asm.Return()}, regs(asm.R1, asm.R2)},
		{"five-argument helper", asm.Instructions{asm.FnPerfEventOutput.Call(), asm.Return()}, regs(asm.R1, asm.R2, asm.R3, asm.R4, asm.R5)},
		// bpf_trace_printk is variadic and BPF_CALL_5: it reads R3-R5 whatever
		// its format uses, and the verifier checks only R1 and R2.
		{"trace_printk reads all", asm.Instructions{asm.FnTracePrintk.Call(), asm.Return()}, regs(asm.R1, asm.R2, asm.R3, asm.R4, asm.R5)},
		{"unknown helper reads all", asm.Instructions{asm.BuiltinFunc(9999).Call(), asm.Return()}, regs(asm.R1, asm.R2, asm.R3, asm.R4, asm.R5)},
		{"kfunc reads all", asm.Instructions{kfunc, asm.Return()}, regs(asm.R1, asm.R2, asm.R3, asm.R4, asm.R5)},
		{"call clobbers", asm.Instructions{asm.Mov.Imm(asm.R1, 0), asm.Mov.Imm(asm.R2, 0), asm.FnMapLookupElem.Call(), asm.Mov.Reg(asm.R0, asm.R3), asm.Return()}, 0},
		{"written on one path only", asm.Instructions{skip(asm.JEq, asm.R0, 1), asm.Mov.Imm(asm.R5, 0), asm.Mov.Reg(asm.R0, asm.R5), asm.Return()}, regs(asm.R5)},
		{"written on both paths", asm.Instructions{skip(asm.JEq, asm.R0, 2), asm.Mov.Imm(asm.R5, 0), asm.Ja.Label(""), asm.Mov.Imm(asm.R5, 1), asm.Mov.Reg(asm.R0, asm.R5), asm.Return()}, 0},
		{"branch reads its operand", asm.Instructions{skip(asm.JEq, asm.R3, 0), asm.Mov.Imm(asm.R0, 0), asm.Return()}, regs(asm.R3)},
		{"atomic reads R0 and operands", asm.Instructions{asm.StoreXAdd(asm.R1, asm.R2, asm.DWord), asm.Return()}, regs(asm.R1, asm.R2)},
		// injectcheck counts these two as reading R5 as well as writing it.
		{"sign-extending move", asm.Instructions{asm.MovSX32.Reg(asm.R5, asm.R1), asm.Return()}, regs(asm.R1, asm.R5)},
		{"load-acquire", asm.Instructions{asm.LoadAcquire(asm.R5, asm.R1, asm.DWord, 0), asm.Return()}, regs(asm.R1, asm.R5)},
		{"legacy packet load", asm.Instructions{asm.LoadInd(asm.R0, asm.R4, 0, asm.Byte), asm.Mov.Reg(asm.R0, asm.R1), asm.Return()}, regs(asm.R1, asm.R2, asm.R3, asm.R4, asm.R5)},
		{"subprogram reads what its callee reads", asm.Instructions{asm.Mov.Imm(asm.R1, 0), call(1), asm.Return(), asm.Mov.Reg(asm.R0, asm.R2), asm.Return()}, regs(asm.R2)},
	} {
		// The "written on both paths" jump is a ja +1.
		for i := range tc.insns {
			if tc.insns[i].OpCode.JumpOp() == asm.Ja && tc.insns[i].Reference() == "" && tc.insns[i].Offset == 0 && tc.insns[i].OpCode.Class() == asm.JumpClass {
				tc.insns[i].Offset = 1
			}
		}
		got, err := ArgReads(tc.insns, 0)
		if err != nil || got != tc.want {
			t.Errorf("%s: reads = %06b err = %v, want %06b", tc.name, got, err, tc.want)
		}
	}
	// The verifier checks a global callee's arguments against its prototype
	// whatever its body reads, so a call to one reads R1-R5.
	i64 := &btf.Int{Name: "long", Size: 8, Encoding: btf.Signed}
	global := &btf.Func{Name: "g", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{Return: i64}}
	toGlobal := asm.Instructions{asm.Mov.Imm(asm.R1, 0), call(1), asm.Return(), btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0), global), asm.Return()}
	if got, err := ArgReads(toGlobal, 0); err != nil || got != regs(asm.R2, asm.R3, asm.R4, asm.R5) {
		t.Errorf("global callee: reads = %06b err = %v", got, err)
	}
	if _, err := ArgReads(asm.Instructions{call(-1), asm.Return()}, 0); err == nil || !strings.Contains(err.Error(), "recursive") {
		t.Errorf("recursion: %v", err)
	}
	if _, err := ArgReads(asm.Instructions{skip(asm.JEq, asm.R0, 5), asm.Return()}, 0); err == nil {
		t.Error("a jump outside the program was followed")
	}
	if FreeArg(regs(asm.R1, asm.R5)) != asm.R4 || FreeArg(regs(asm.R1, asm.R2, asm.R3, asm.R4, asm.R5)) != 0 {
		t.Error("FreeArg")
	}
}

// A register CertainArgReads returns is evidence that the callers pass it, so
// an unknown instruction must not supply evidence or let it through.
func TestCertainArgReads(t *testing.T) {
	callee := func(linkage btf.FuncLinkage, ins asm.Instruction) asm.Instruction {
		return btf.WithFuncMetadata(ins, &btf.Func{Name: "callee", Linkage: linkage, Type: &btf.FuncProto{Params: make([]btf.FuncParam, 3)}})
	}
	raw := func(op asm.OpCode, off int16, imm int64) asm.Instruction {
		return asm.Instruction{OpCode: op, Dst: asm.R3, Src: asm.R3, Offset: off, Constant: imm}
	}
	alu, jump, stx := asm.OpCode(asm.ALU64Class), asm.OpCode(asm.JumpClass), asm.OpCode(asm.StXClass)|asm.OpCode(asm.DWord)
	atomic := stx.SetMode(asm.AtomicMode)
	read := asm.Mov.Reg(asm.R0, asm.R3)
	for _, tc := range []struct {
		name string
		ins  asm.Instruction
		want uint8 // before "r0 = r3; exit", then a callee
	}{
		{"add", asm.Add.Imm(asm.R3, 1), regs(asm.R3)},
		{"signed division", asm.SDiv.Reg(asm.R3, asm.R2), regs(asm.R2, asm.R3)},
		{"byte swap", asm.BSwap(asm.R3, asm.Word), regs(asm.R3)},
		{"sign-extending move", asm.MovSX32.Reg(asm.R3, asm.R2), regs(asm.R2)},
		{"load", asm.LoadMem(asm.R3, asm.R2, 0, asm.Word), regs(asm.R2)},
		{"64-bit immediate", asm.LoadImm(asm.R3, 1, asm.DWord), 0},
		{"store", asm.StoreMem(asm.R2, 0, asm.R4, asm.Word), regs(asm.R2, asm.R3, asm.R4)},
		{"fetch-and-add", asm.FetchAdd.Mem(asm.R2, asm.R3, asm.DWord, 0), regs(asm.R2, asm.R3)},
		{"exchange as the kernel dumps it", raw(atomic.SetAtomicOp(asm.Xchg), 0, 0xe1), regs(asm.R3)},
		{"load-acquire", asm.LoadAcquire(asm.R3, asm.R2, asm.DWord, 0), regs(asm.R2)},
		{"store-release", asm.StoreRelease(asm.R2, asm.R3, asm.DWord, 0), regs(asm.R2, asm.R3)},
		{"comparison", asm.JEq.Reg(asm.R2, asm.R3, ""), regs(asm.R2, asm.R3)},
		{"fixed-arity helper", asm.FnXdpLoadBytes.Call(), regs(asm.R1, asm.R2, asm.R3, asm.R4)},
		{"helper with fewer arguments", asm.FnRedirect.Call(), regs(asm.R1, asm.R2)},
		{"static callee", loadedCall(2, 1), regs(asm.R3)},
		{"relative call in a short program", loadedCall(0, 2), regs(asm.R3)},
		{"move that adds the per-CPU offset", asm.Instruction{OpCode: asm.Mov.Op(asm.RegSource), Dst: asm.R3, Src: asm.R2, Offset: -1}, regs(asm.R2)},

		{"unknown ALU operation", raw(alu|0xe0, 0, 0), 0},
		{"unknown variant of a move", raw(asm.Mov.Op(asm.RegSource), 64, 0), 0},
		{"unknown atomic", raw(atomic|0x7000, 0, 0x70), 0},
		{"unknown atomic outside the decoded bits", raw(atomic, 0, 0x200), 0},
		{"unknown store mode", raw(stx|0xa0, 0, 0), 0},
		{"speculation barrier", raw(asm.OpCode(asm.StClass).SetMode(asm.AtomicMode), 0, 0), 0},
		{"unknown load mode", raw(asm.OpCode(asm.LdXClass)|0xa0, 0, 0), 0},
		{"legacy packet load", asm.LoadInd(asm.R0, asm.R3, 0, asm.Byte), 0},
		{"conditional jump without operands", raw(jump.SetJumpOp(asm.JCOND), 0, 0), 0},
		{"unknown jump", raw(jump|0xf0, 0, 0), 0},
		{"indirect jump", raw(jump|asm.OpCode(asm.RegSource), 0, 0), 0},
		{"variadic helper", asm.FnTracePrintk.Call(), 0},
		{"unnamed helper", asm.FnUnspec.Call(), 0},
		{"helper address", asm.BuiltinFunc(383344).Call(), 0},
		{"kfunc", asm.Instruction{OpCode: jump.SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall, Constant: 1}, 0},
	} {
		insns := asm.Instructions{tc.ins, read, asm.Return(), callee(btf.StaticFunc, read), asm.Return()}
		got, err := CertainArgReads(insns, 0)
		if err != nil || got != tc.want {
			t.Errorf("%s: %06b, %v; want %06b", tc.name, got, err, tc.want)
		}
		if may, err := ArgReads(insns, 0); err == nil && got&^may != 0 {
			t.Errorf("%s: certainly reads %06b, but may read only %06b", tc.name, got, may)
		}
	}

	// A global callee counts by its body: Clang leaves R3 unset at a call to one
	// that ignores it. A write counts against a read only on a path that has not
	// read the register yet, so an argument may be updated in a loop.
	ignore, write := asm.Mov.Imm(asm.R0, 0), asm.Mov.Reg(asm.R3, asm.R1)
	skip := func(op asm.JumpOp, off int16) asm.Instruction {
		return asm.Instruction{OpCode: jump.SetJumpOp(op), Dst: asm.R2, Offset: off}
	}
	for _, tc := range []struct {
		name  string
		insns asm.Instructions
		want  uint8
	}{
		{"global callee reads", asm.Instructions{loadedCall(1, 1), asm.Return(), callee(btf.GlobalFunc, read), asm.Return()}, regs(asm.R3)},
		{"global callee ignores", asm.Instructions{loadedCall(1, 1), asm.Return(), callee(btf.GlobalFunc, ignore), asm.Return()}, 0},
		{"callee writes on one path", asm.Instructions{loadedCall(1, 1), asm.Return(), callee(btf.StaticFunc, skip(asm.JEq, 1)), write, read, asm.Return()}, regs(asm.R1, asm.R2)},
		{"set and used under one condition", asm.Instructions{skip(asm.JEq, 1), write, ignore, skip(asm.JEq, 1), read, asm.Return()}, regs(asm.R1, asm.R2)},
		{"read under a condition", asm.Instructions{skip(asm.JEq, 1), read, write, asm.Return()}, regs(asm.R1, asm.R2, asm.R3)},
		{"updated in a loop", asm.Instructions{asm.Add.Reg(asm.R3, asm.R2), skip(asm.JNE, -2), asm.Return()}, regs(asm.R2, asm.R3)},
		{"fetch updates its source in a loop", asm.Instructions{asm.FetchAdd.Mem(asm.R1, asm.R3, asm.DWord, 0), skip(asm.JNE, -2), asm.Return()}, regs(asm.R1, asm.R2, asm.R3)},
		{"fetch writes its source before the read", asm.Instructions{skip(asm.JEq, 2), write, asm.FetchAdd.Mem(asm.R1, asm.R3, asm.DWord, 0), read, asm.Return()}, regs(asm.R1, asm.R2)},
		{"read before a loop", asm.Instructions{read, asm.Add.Reg(asm.R3, asm.R2), skip(asm.JNE, -2), asm.Return()}, regs(asm.R2, asm.R3)},
		{"set in one turn of a loop and used in the next", asm.Instructions{skip(asm.JEq, 1), read, write, asm.Add.Imm(asm.R2, 1), skip(asm.JNE, -5), asm.Return()}, regs(asm.R1, asm.R2)},
		{"unknown instruction on one path", asm.Instructions{skip(asm.JEq, 1), raw(alu|0xe0, 0, 0), read, asm.Return()}, regs(asm.R2)},
		{"unknown jump on one path", asm.Instructions{skip(asm.JEq, 1), raw(jump|asm.OpCode(asm.RegSource), 0, 0), read, asm.Return()}, 0},
		{"unknown call after the read", asm.Instructions{asm.Mov.Reg(asm.R6, asm.R3), loadedCall(7, 1), asm.Mov.Reg(asm.R0, asm.R4), asm.Return()}, regs(asm.R3)},
	} {
		if got, err := CertainArgReads(tc.insns, 0); err != nil || got != tc.want {
			t.Errorf("%s: %06b, %v; want %06b", tc.name, got, err, tc.want)
		}
	}
}

// passProgram is entry(ctx) -> mid -> leaf. mid takes the context as its
// parameter when midCtx; leaf takes none. readAll makes the named function
// read R1-R5 before writing them.
func passProgram(midCtx bool, readAll string, linkage btf.FuncLinkage) (asm.Instructions, btf.Type) {
	ctx := &btf.Struct{Name: "xdp_md", Size: 24}
	i64 := &btf.Int{Name: "long", Size: 8, Encoding: btf.Signed}
	ctxParam := btf.FuncParam{Name: "ctx", Type: &btf.Pointer{Target: ctx}}
	n := btf.FuncParam{Name: "n", Type: i64}
	head := func(name string, ins asm.Instruction, linkage btf.FuncLinkage, params ...btf.FuncParam) asm.Instruction {
		return btf.WithFuncMetadata(ins.WithSymbol(name), &btf.Func{Name: name, Linkage: linkage, Type: &btf.FuncProto{Return: i64, Params: params}})
	}
	body := func(name string) asm.Instructions {
		if name != readAll {
			return nil
		}
		return asm.Instructions{asm.Mov.Reg(asm.R0, asm.R1), asm.Add.Reg(asm.R0, asm.R2), asm.Add.Reg(asm.R0, asm.R3), asm.Add.Reg(asm.R0, asm.R4), asm.Add.Reg(asm.R0, asm.R5)}
	}
	entry := asm.Instructions{head("entry", asm.Mov.Reg(asm.R6, asm.R1), btf.GlobalFunc, ctxParam)}
	if !midCtx {
		entry = append(entry, asm.Mov.Imm(asm.R1, 7))
	}
	entry = append(entry, asm.Call.Label("mid"), asm.Return())
	midParam := n
	if midCtx {
		midParam = ctxParam
	}
	mid := asm.Instructions{head("mid", asm.Mov.Reg(asm.R6, asm.R1), btf.StaticFunc, midParam)}
	mid = append(mid, body("mid")...)
	mid = append(mid, asm.Mov.Imm(asm.R1, 1), asm.Call.Label("leaf"), asm.Return())
	leaf := asm.Instructions{head("leaf", asm.Mov.Imm(asm.R0, 0), linkage, n)}
	leaf = append(leaf, body("leaf")...)
	leaf = append(leaf, asm.Return())
	out := append(append(entry, mid...), leaf...)
	return out, ctx
}

func TestProvePass(t *testing.T) {
	proofOf := func(insns asm.Instructions, ctx btf.Type, name string) Proof {
		for _, fn := range functions(insns, ctx) {
			if fn.Name == name {
				return Prove(insns, ctx)[fn.Start]
			}
		}
		t.Fatalf("no function %s", name)
		return Proof{}
	}
	insns, ctx := passProgram(false, "", btf.StaticFunc)
	leaf := proofOf(insns, ctx, "leaf")
	if leaf.Proven || len(leaf.Pass) != 2 || leaf.Pass[0].Name != "leaf" || leaf.Pass[0].Reg != asm.R5 || leaf.Pass[0].Saved ||
		leaf.Pass[1].Name != "mid" || leaf.Pass[1].Reg != asm.R5 || leaf.Pass[1].Saved || leaf.Pass[0].Index != 8 || leaf.Pass[1].Start != 4 {
		t.Fatalf("free chain: %+v", leaf.Pass)
	}
	insns, ctx = passProgram(true, "", btf.StaticFunc)
	leaf = proofOf(insns, ctx, "leaf")
	if len(leaf.Pass) != 2 || leaf.Pass[0].Reg != asm.R5 || !leaf.Pass[1].Saved || leaf.Pass[1].Reg != asm.R1 {
		t.Fatalf("saved chain: %+v", leaf.Pass)
	}
	if entry := proofOf(insns, ctx, "entry"); entry.Pass != nil || entry.PassReason != "" {
		t.Fatalf("entry: %+v", entry)
	}
	for _, tc := range []struct {
		name    string
		midCtx  bool
		readAll string
		linkage btf.FuncLinkage
		want    string
	}{
		{"global", false, "", btf.GlobalFunc, "ctx pass: not a static function"},
		{"all read", false, "leaf", btf.StaticFunc, "ctx pass: every argument register is read before written"},
		{"caller cannot", false, "mid", btf.StaticFunc, "ctx pass: a caller cannot pass the context (mid@"},
	} {
		insns, ctx := passProgram(tc.midCtx, tc.readAll, tc.linkage)
		if leaf := proofOf(insns, ctx, "leaf"); leaf.Pass != nil || !strings.HasPrefix(leaf.PassReason, tc.want) {
			t.Errorf("%s: %+v", tc.name, leaf)
		}
	}
}
