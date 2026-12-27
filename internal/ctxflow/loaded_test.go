package ctxflow

import (
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// loadedProgram is a program of size instructions with a function at each key
// of heads that starts with the given instructions. The rest is r0 = 0, with an
// exit before each function. Every function takes the context.
func loadedProgram(size int, heads map[int]asm.Instructions) (asm.Instructions, *btf.Struct) {
	ctx := &btf.Struct{Name: "xdp_md", Size: 24}
	insns := slices.Repeat(asm.Instructions{asm.Mov.Imm(asm.R0, 0)}, size)
	insns[size-1] = asm.Return()
	for pc, head := range heads {
		if pc > 0 {
			insns[pc-1] = asm.Return()
		}
		copy(insns[pc:], head)
		fn := &btf.Func{Name: "f", Linkage: btf.StaticFunc, Type: &btf.FuncProto{Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: ctx}}}}}
		if pc == 0 {
			fn.Name, fn.Linkage = "entry", btf.GlobalFunc
		}
		insns[pc] = btf.WithFuncMetadata(insns[pc], fn)
	}
	return insns, ctx
}

func loadedCall(off int16, imm int64) asm.Instruction {
	return asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Offset: off, Constant: imm}
}

func TestResolveCalls(t *testing.T) {
	// The call is at pc 40000. Functions 1 and 4 are 2^16 apart.
	starts := []int{0, 10, 39000, 40000, 65546, 80000}
	for _, tc := range []struct {
		name string
		call asm.Instruction
		want int // pc of the callee, 0 if unknown
	}{
		{"distance that fits", loadedCall(39000-40001, 2), 39000},
		{"distance cut to 16 bits", loadedCall((80000-40001)-1<<16, -2), 80000},
		{"distance cut to 16 bits, two candidates", loadedCall(65546-40001, 4), 0},
		{"callee's number", loadedCall(0, 5), 80000},
		{"number of a callee whose distance fits", loadedCall(0, 2), 0},
		{"hidden number", loadedCall(0, 0), 0},
		{"no function there", loadedCall(1, 2), 0},
	} {
		heads := map[int]asm.Instructions{}
		for _, pc := range starts {
			heads[pc] = nil
		}
		heads[40000] = asm.Instructions{tc.call}
		insns, _ := loadedProgram(90000, heads)
		got, known := ResolveCalls(insns)
		want := loadedCall(0, int64(tc.want-40001))
		if tc.want == 0 {
			want = asm.FnUnspec.Call()
		}
		call := got[40000]
		call.Metadata = asm.Metadata{}
		if known != (tc.want != 0) || call != want {
			t.Errorf("%s: %+v, known=%v; want %+v", tc.name, call, known, want)
		}
		if insns[40000].Offset != tc.call.Offset || insns[40000].Constant != tc.call.Constant {
			t.Errorf("%s: the argument was changed", tc.name)
		}
	}
}

// The far callee ignores R3 or does not pass the context, and the function a
// misread distance leads to does the opposite.
func TestFarCalls(t *testing.T) {
	reads, ignores := asm.Instructions{asm.Mov.Reg(asm.R0, asm.R3)}, asm.Instructions{asm.Mov.Reg(asm.R0, asm.R2)}
	for _, tc := range []struct {
		name string
		call asm.Instruction
		far  asm.Instructions
		want uint8
	}{
		{"cut distance, reads", loadedCall(1000-60001+1<<16, -2), reads, regs(asm.R3)},
		{"cut distance, ignores", loadedCall(1000-60001+1<<16, -2), ignores, regs(asm.R2)},
		{"callee's number, reads", loadedCall(0, 1), reads, regs(asm.R3)},
		{"callee's number, ignores", loadedCall(0, 1), ignores, regs(asm.R2)},
		{"unknown", loadedCall(0, 0), reads, 0},
	} {
		// pc 60002 is one instruction after the call.
		insns, _ := loadedProgram(70000, map[int]asm.Instructions{0: nil, 1000: tc.far, 60000: {tc.call, asm.Return()}, 60002: reads})
		if got, err := CertainArgReads(insns, 60000); err != nil || got != tc.want {
			t.Errorf("%s: %06b, %v; want %06b", tc.name, got, err, tc.want)
		}
	}

	// entry passes the context to f. A far function calls f without it.
	keep, clear := asm.Mov.Reg(asm.R6, asm.R1), asm.Mov.Imm(asm.R1, 0)
	for _, tc := range []struct {
		name string
		call asm.Instruction
		want string
	}{
		{"cut distance", loadedCall(1000-60002+1<<16, -2), "a caller does not pass the context"},
		{"callee's number", loadedCall(0, 1), "a caller does not pass the context"},
		{"unknown", loadedCall(0, 0), "does not show which function"},
	} {
		insns, _ := loadedProgram(70000, map[int]asm.Instructions{0: {keep, loadedCall(998, 1)}, 1000: nil, 60000: {clear, tc.call, asm.Return()}})
		btf.FuncMetadata(&insns[1000]).Name = "target"
		if got := CallsRefusal(insns, "target"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
