package inject

import (
	"errors"
	"reflect"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// stackCallGraphAudit links functions by numeric and symbolic calls and by
// callback references, keeps every reference in walk and each callee once,
// and takes each frame's fallback bound from the audit.
func TestStackCallGraphAuditEdges(t *testing.T) {
	fn := func(name string) *btf.Func { return &btf.Func{Name: name, Type: &btf.FuncProto{}} }
	numeric := func(delta int64) asm.Instruction {
		return asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: delta}
	}
	callback := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: 6}
	insns := asm.Instructions{
		asm.StoreImm(asm.RFP, -24, 0, asm.Word).WithSymbol("entry"), // 0, no BTF function
		numeric(6),            // 1 -> 8 (leaf)
		asm.Call.Label("mid"), // 2
		callback,              // 3-4 -> 10 (cb)
		numeric(2),            // 5 -> 8 (leaf)
		asm.Return(),          // 6
		btf.WithFuncMetadata(asm.FnTailCall.Call().WithSymbol("mid"), fn("mid")),                 // 7
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R2, asm.RFP), fn("leaf")),                           // 8, no symbol
		asm.Add.Reg(asm.R2, asm.R1),                                                              // 9, an alias the scan cannot follow
		btf.WithFuncMetadata(asm.StoreImm(asm.RFP, -8, 0, asm.Word).WithSymbol("sym"), fn("cb")), // 10
		asm.Return(), // 11
	}
	got, err := stackCallGraphAudit(insns, StackAudit{LowestOffset: -64, Frames: map[string]int16{"leaf": -128}})
	if err != nil {
		t.Fatal(err)
	}
	want := []stackFunc{
		{name: "entry", depth: 24, callees: []int{2, 1, 3}, walk: []int{2, 1, 3, 2}},
		{name: "mid", depth: 0, tailCall: true},
		{name: "leaf", depth: 128},
		{name: "cb", depth: 8},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("graph\n got %+v\nwant %+v", got, want)
	}
	if viaLowest, err := stackCallGraph(insns, -64); err != nil || viaLowest[2].depth != 64 {
		t.Errorf("stackCallGraph: leaf %+v, %v", viaLowest, err)
	}
}

// A call or a callback reference that does not land on a function start, or
// names a symbol no function carries, is refused at its slot.
func TestStackCallGraphAuditRefusals(t *testing.T) {
	sub := btf.WithFuncMetadata(asm.Return().WithSymbol("sub"), &btf.Func{Name: "sub", Type: &btf.FuncProto{}})
	for _, tc := range []struct {
		name  string
		insns asm.Instructions
		want  string
	}{
		{"numeric call", asm.Instructions{asm.Mov.Imm(asm.R0, 0),
			{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: 0}, asm.Return(), sub},
			"inject: refused: function reference at 1 does not target a subprogram"},
		{"symbolic call", asm.Instructions{asm.LoadImm(asm.R1, 0, asm.DWord), asm.Call.Label("absent"), asm.Return(), sub},
			"inject: refused: function reference at 2 does not target a subprogram"},
		{"callback reference", asm.Instructions{
			{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: 0}, asm.Return(), sub},
			"inject: refused: function reference at 0 does not target a subprogram"},
	} {
		got, err := stackCallGraphAudit(tc.insns, StackAudit{})
		if got != nil || !errors.Is(err, ErrRefused) || err.Error() != tc.want {
			t.Errorf("%s: %v %v, want refusal %q", tc.name, got, err, tc.want)
		}
	}
}
