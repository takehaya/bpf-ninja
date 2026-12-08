package inject

import (
	"reflect"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// FrameFloors refuses verifier accounting that does not match the functions
// of the instructions. A refusal after the report started keeps the floors
// computed so far.
func TestFrameFloorsErrors(t *testing.T) {
	fn := func(name string) *btf.Func { return &btf.Func{Name: name, Type: &btf.FuncProto{}} }
	two := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol("entry"), fn("entry")), asm.Return(),
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol("sub"), fn("sub")), asm.Return(),
	}
	twins := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol("entry"), fn("entry")), asm.Return(),
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol("again"), fn("entry")), asm.Return(),
	}
	for _, tc := range []struct {
		name      string
		depths    []int
		loaded    []string
		insns     asm.Instructions
		want      string
		wantFuncs int
	}{
		{"count", []int{8}, []string{"entry", "sub"}, two, "verifier reported 1 stack depths for 2 loaded functions", 0},
		{"ambiguous loaded name before its depth", []int{8, 600}, []string{"entry", "entry"}, two, `loaded function name "entry" is ambiguous`, 0},
		{"negative depth", []int{8, -1}, []string{"entry", "sub"}, two, `function "sub" has invalid verifier stack depth -1`, 0},
		{"depth past the stack", []int{513, 8}, []string{"entry", "sub"}, two, `function "entry" has invalid verifier stack depth 513`, 0},
		{"unnamed function", []int{8}, []string{"entry"}, asm.Instructions{asm.Return()}, "function at instruction 0 has no name", 0},
		{"no functions", nil, nil, nil, "program has no functions", 0},
		{"ambiguous function", []int{8}, []string{"entry"}, twins, `function name "entry" is ambiguous`, 1},
		{"loaded function without instructions", []int{8, 8}, []string{"entry", "gone"}, two, `loaded function "gone" is absent from the original instruction metadata`, 2},
	} {
		report, err := FrameFloors(tc.depths, tc.loaded, tc.insns, KernelInfo{Release: "6.12.0", Major: 6, Minor: 12})
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want error %q", tc.name, err, tc.want)
		}
		if report.Source != "verifier" || report.Kernel != "6.12.0" || report.Functions == nil || len(report.Functions) != tc.wantFuncs || report.SkippedFunctions != nil {
			t.Errorf("%s: report %+v", tc.name, report)
		}
	}
}

// FrameFloors takes the deeper of the verifier's depth and the text scan for
// a live function, the text scan alone for a dead one, and skips a function
// whose scan is not exact only on a kernel before 6.8.
func TestFrameFloorsSources(t *testing.T) {
	fn := func(name string) *btf.Func { return &btf.Func{Name: name, Type: &btf.FuncProto{}} }
	insns := asm.Instructions{
		btf.WithFuncMetadata(asm.StoreImm(asm.RFP, -16, 0, asm.Word).WithSymbol("entry"), fn("entry")), asm.Return(),
		btf.WithFuncMetadata(asm.StoreImm(asm.RFP, -40, 0, asm.Word).WithSymbol("deep"), fn("deep")), asm.Return(),
		btf.WithFuncMetadata(asm.StoreImm(asm.RFP, -24, 0, asm.Word).WithSymbol("same"), fn("same")), asm.Return(),
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R2, asm.RFP).WithSymbol("alias"), fn("alias")),
		asm.Add.Reg(asm.R2, asm.R1), asm.StoreImm(asm.R2, 0, 0, asm.Word), asm.Return(),
		btf.WithFuncMetadata(asm.StoreImm(asm.RFP, -48, 0, asm.Word).WithSymbol("dead"), fn("dead")), asm.Return(),
	}
	const note = "the verifier counted more than the deepest direct access (aliases, callee writes through a caller pointer, or verifier-added stack use)"
	const skip = "kernel before 6.8 does not count variable-offset stack accesses and the text scan is not exact"
	access := func(pc int, off int16) *TextAccess { return &TextAccess{PC: pc, Offset: off} }
	slots := func(floor int16) *FrameSlots {
		s := lookupSlots(floor)
		return &FrameSlots{Context: s.ctx, Key: s.key, Result: s.result, Map: s.mapSlot, Value: s.updateValue(true)}
	}
	want := []FrameFloor{
		{Name: "entry", Start: 0, VerifiedDepth: 32, TextDepth: 16, TextExact: true, Floor: -32, Source: "verifier", Note: note, DeepestTextAccess: access(0, -16), Slots: slots(-32)},
		{Name: "deep", Start: 2, VerifiedDepth: 8, TextDepth: 40, TextExact: true, Floor: -40, Source: "text", DeepestTextAccess: access(2, -40), Slots: slots(-40)},
		{Name: "same", Start: 4, VerifiedDepth: 24, TextDepth: 24, TextExact: true, Floor: -24, Source: "verifier", DeepestTextAccess: access(4, -24), Slots: slots(-24)},
		{Name: "alias", Start: 6, VerifiedDepth: 64, TextDepth: 64, TextExact: false, Floor: -64, Source: "verifier", Slots: slots(-64)},
		{Name: "dead", Start: 10, TextDepth: 48, TextExact: true, Floor: -48, Source: "dead", Dead: true, DeepestTextAccess: access(10, -48)},
	}
	depths, loaded := []int{32, 8, 24, 64}, []string{"entry", "deep", "same", "alias"}
	for _, kernel := range []KernelInfo{{Major: 6, Minor: 8}, {Major: 7}, {Major: 6, Minor: 7}, {Major: 5, Minor: 15}} {
		report, err := FrameFloors(depths, loaded, insns, kernel)
		if err != nil {
			t.Fatal(err)
		}
		wantFuncs, wantSkipped := append([]FrameFloor(nil), want...), []SkippedFunction(nil)
		if kernel.Major < 6 || kernel.Major == 6 && kernel.Minor < 8 {
			wantFuncs[3].SkipReason = skip
			wantSkipped = []SkippedFunction{{Name: "alias", Reason: skip}}
		}
		if !reflect.DeepEqual(report.Functions, wantFuncs) || !reflect.DeepEqual(report.SkippedFunctions, wantSkipped) {
			t.Errorf("kernel %d.%d:\n got %+v\n     %+v\nwant %+v\n     %+v", kernel.Major, kernel.Minor, report.Functions, report.SkippedFunctions, wantFuncs, wantSkipped)
		}
	}
}
