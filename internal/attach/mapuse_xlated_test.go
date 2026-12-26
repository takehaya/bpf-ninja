package attach

import (
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

var xlatedTestMaps = map[uint32]mapIdentity{
	5: {"percpu", ebpf.PerCPUHash}, 7: {"flows", ebpf.Hash}, 8: {"stats", ebpf.Array}, 9: {"jmp", ebpf.ProgramArray}, 10: {".bss", ebpf.Array},
}

func xlatedMapLoad(dst asm.Register, id uint32, src asm.Register) asm.Instruction {
	ins := asm.LoadImm(dst, int64(id), asm.DWord)
	ins.Src = src
	return ins
}

// xlatedHelperCall is a helper call as the kernel dumps it: imm is the
// helper's address relative to __bpf_call_base.
func xlatedHelperCall(imm int64) asm.Instruction {
	return asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Constant: imm}
}

// TestAnalyzeXlatedFunctions covers a dump with BTF and helper addresses:
// uses, calls and callbacks go to the function they are in, a pointer reaches
// only the next helper call of its basic block, and it is dropped when its
// register is overwritten or its function ends.
func TestAnalyzeXlatedFunctions(t *testing.T) {
	start := func(name string, ins asm.Instruction) asm.Instruction {
		return btf.WithFuncMetadata(ins, &btf.Func{Name: name})
	}
	funcLoad := func(dst asm.Register, rel int64) asm.Instruction {
		ins := asm.LoadImm(dst, rel, asm.DWord)
		ins.Src = asm.PseudoFunc
		return ins
	}
	// A JIT-ed dump has the target in off and the subprogram index in imm; the
	// interpreter's has the target in imm.
	jitCall := func(rel int16) asm.Instruction {
		return asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Offset: rel, Constant: 1}
	}
	interpreterCall := func(rel int64) asm.Instruction {
		return asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: rel}
	}
	branch := asm.JEq.Imm(asm.R6, 0, "")
	branch.Offset = 1
	symbols := map[int64]string{1: "htab_map_lookup_elem", 2: "htab_map_update_elem", 3: "htab_map_delete_elem", 4: "bpf_ktime_get_ns"}

	insns := asm.Instructions{
		// main, at pc 0.
		start("main", xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD)), // pc 0: reaches the lookup
		xlatedHelperCall(1),                       // pc 2
		funcLoad(asm.R2, 40),                      // pc 3: cb, at pc 44
		xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD), // pc 5: reaches a helper without a symbol
		xlatedHelperCall(9),                       // pc 7
		xlatedHelperCall(2),                       // pc 8: no pointer is left for the update
		jitCall(22),                               // pc 9: sub, at pc 32
		interpreterCall(21),                       // pc 10: sub again
		xlatedMapLoad(asm.R1, 8, asm.PseudoMapFD), // pc 11: dropped at the branch
		branch, // pc 13
		xlatedMapLoad(asm.R1, 8, asm.PseudoMapFD),     // pc 14: overwritten
		asm.Mov.Reg(asm.R1, asm.R6),                   // pc 16
		asm.Add.Imm(asm.R1, 8),                        // pc 17
		xlatedMapLoad(asm.R1, 8, asm.PseudoMapFD),     // pc 18: inlined array lookup
		asm.Add.Imm(asm.R1, 312),                      // pc 20
		xlatedMapLoad(asm.R2, 9, asm.PseudoMapFD),     // pc 21: reaches the tail call
		xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD),     // pc 23: a tail call takes its map in R2
		asm.FnTailCall.Call(),                         // pc 25
		xlatedMapLoad(asm.R1, 5, asm.PseudoMapFD),     // pc 26: overwritten by a load
		asm.LoadMem(asm.R1, asm.R1, 0, asm.DWord),     // pc 28
		xlatedMapLoad(asm.R3, 10, asm.PseudoMapValue), // pc 29
		asm.Return(), // pc 31
		// sub, at pc 32.
		start("sub", xlatedMapLoad(asm.R1, 8, asm.PseudoMapFD)), // pc 32: a 32-bit add is no inlined lookup
		asm.Add.Imm32(asm.R1, 8),                                // pc 34
		xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD),               // pc 35: nor is an add to a hash map pointer
		asm.Add.Imm(asm.R1, 8),                                  // pc 37
		xlatedHelperCall(3),                                     // pc 38
		xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD),               // pc 39: a helper that is no map operation
		xlatedHelperCall(4),                                     // pc 41
		jitCall(1),                                              // pc 42: cb
		asm.Return(),                                            // pc 43
		// cb, at pc 44.
		start("cb", asm.Mov.Imm(asm.R0, 0)),       // pc 44
		xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD), // pc 45: dropped where the function ends
		// tail, at pc 47.
		start("tail", xlatedHelperCall(3)),         // pc 47
		funcLoad(asm.R4, -4),                       // pc 48: pc 45 starts no function
		interpreterCall(-5),                        // pc 50: nor does pc 46
		xlatedMapLoad(asm.R1, 99, asm.PseudoMapFD), // pc 51: a map that cannot be opened
		asm.Return(),                               // pc 53
	}
	got := analyzeXlated(insns, "prog", func(id uint32) mapIdentity { return xlatedTestMaps[id] }, func(imm int64) string { return symbols[imm] })
	want := []FuncMaps{
		{Name: "main", Calls: []string{"sub"}, Callbacks: []string{"cb"}, Maps: []MapUse{
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpLookup, PC: 0},
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpRef, PC: 5},
			{MapID: 8, MapName: "stats", MapType: ebpf.Array, Op: MapOpRef, PC: 11},
			{MapID: 8, MapName: "stats", MapType: ebpf.Array, Op: MapOpRef, PC: 14},
			{MapID: 8, MapName: "stats", MapType: ebpf.Array, Op: MapOpLookup, Inlined: true, PC: 18},
			{MapID: 9, MapName: "jmp", MapType: ebpf.ProgramArray, Op: MapOpTailCall, PC: 21},
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpRef, PC: 23},
			{MapID: 5, MapName: "percpu", MapType: ebpf.PerCPUHash, Op: MapOpRef, PC: 26},
			{MapID: 10, MapName: ".bss", MapType: ebpf.Array, Op: MapOpValue, PC: 29},
		}},
		{Name: "sub", Calls: []string{"cb"}, Maps: []MapUse{
			{MapID: 8, MapName: "stats", MapType: ebpf.Array, Op: MapOpRef, PC: 32},
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpRef, PC: 35},
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: "ktime_get_ns", PC: 39},
		}},
		{Name: "cb", Maps: []MapUse{
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpRef, PC: 45},
		}},
		{Name: "tail", Maps: []MapUse{
			{MapID: 99, Op: MapOpRef, PC: 51},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		for i := range got {
			if i < len(want) && !reflect.DeepEqual(got[i], want[i]) {
				t.Errorf("function %d =\n %+v\nwant\n %+v", i, got[i], want[i])
			}
		}
		t.Fatalf("got %d functions, want %d", len(got), len(want))
	}
}

// TestAnalyzeXlatedLines pins the source line of a use: the helper call's or
// the first inlined instruction's, else the map load's; an instruction
// without line info keeps the last line, and a function starts without one.
func TestAnalyzeXlatedLines(t *testing.T) {
	// A *btf.Line only comes out of a compiled object; keep the fixture free
	// of system headers so the unit test builds without kernel or libbpf packages.
	const lineSource = `
#define SEC(name) __attribute__((section(name), used))
SEC("xdp") int line_fixture(volatile int *p) {
	int a = *p;
	int b = *p;
	int c = *p;
	return a + b + c;
}
`
	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, lineSource))
	if err != nil {
		t.Fatal(err)
	}
	var lines []*btf.Line
	seen := map[uint32]bool{}
	for _, ins := range spec.Programs["line_fixture"].Instructions {
		if l, ok := ins.Source().(*btf.Line); ok && l.LineNumber() != 0 && !seen[l.LineNumber()] {
			seen[l.LineNumber()] = true
			lines = append(lines, l)
		}
	}
	if len(lines) < 3 {
		t.Fatalf("the object has %d source lines, want 3", len(lines))
	}
	a, b, c := lines[0], lines[1], lines[2]
	file := a.FileName()

	insns := asm.Instructions{
		btf.WithFuncMetadata(xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD), &btf.Func{Name: "f"}).WithSource(a), // pc 0
		xlatedHelperCall(1).WithSource(b),                       // pc 2
		xlatedMapLoad(asm.R1, 8, asm.PseudoMapFD),               // pc 3: no line info
		asm.Add.Imm(asm.R1, 8).WithSource(c),                    // pc 5
		xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD).WithSource(a), // pc 6
		asm.Return(), // pc 8
		btf.WithFuncMetadata(xlatedMapLoad(asm.R1, 7, asm.PseudoMapFD), &btf.Func{Name: "g"}), // pc 9
		asm.Return(), // pc 11
	}
	got := analyzeXlated(insns, "prog", func(id uint32) mapIdentity { return xlatedTestMaps[id] }, func(int64) string { return "htab_map_lookup_elem" })
	want := []FuncMaps{
		{Name: "f", Maps: []MapUse{
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpLookup, File: file, Line: b.LineNumber(), PC: 0},
			{MapID: 8, MapName: "stats", MapType: ebpf.Array, Op: MapOpLookup, Inlined: true, File: file, Line: c.LineNumber(), PC: 3},
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpRef, File: file, Line: a.LineNumber(), PC: 6},
		}},
		{Name: "g", Maps: []MapUse{
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: MapOpRef, PC: 9},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("uses =\n %+v\nwant\n %+v", got, want)
	}
}

func TestHelperID(t *testing.T) {
	const base = 0xffffffff81000000
	syms := &KernelSymbols{base: base, names: map[uint64]string{
		base + 0x100: "bpf_xdp_load_bytes", base + 0x200: "bpf_l3_csum_replace", base + 0x300: "htab_map_update_elem", base - 0x100: "bpf_unspec",
	}}
	for _, tc := range []struct {
		syms *KernelSymbols
		imm  int64
		want asm.BuiltinFunc
	}{
		{syms, 0x100, asm.FnXdpLoadBytes},
		{syms, 0x200, asm.FnL3CsumReplace},
		{syms, 0x300, asm.FnUnspec},
		{syms, -0x100, asm.FnUnspec},
		{syms, 0, asm.FnUnspec},
		{syms, int64(asm.FnTailCall), asm.FnTailCall},
		{syms, int64(asm.FnRedirect), asm.FnUnspec},
		{nil, 0x100, asm.FnUnspec},
		{nil, int64(asm.FnTailCall), asm.FnTailCall},
	} {
		if got := tc.syms.HelperID(tc.imm); got != tc.want {
			t.Errorf("HelperID(%#x) = %v, want %v", tc.imm, got, tc.want)
		}
	}
}
