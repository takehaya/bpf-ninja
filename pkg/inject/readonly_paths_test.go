package inject

import (
	"errors"
	"maps"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// readOnlyStep through the stack accesses and atomic forms the fixtures do
// not reach: a stack pointer whose offset is not followed reads what any slot
// may hold and writes to all of them, and an atomic fetch returns the old slot.
func TestReadOnlyStepStackAndAtomicPaths(t *testing.T) {
	type regs = map[asm.Register]pointerState
	type slots = map[int64]pointerState
	ro, roMap := pointerState{readOnly: true}, pointerState{roMap: true}
	both := pointerState{readOnly: true, roMap: true}
	unknown := pointerState{stack: stackUnknown}
	known := func(off int64) pointerState { return pointerState{stack: stackKnown, off: off} }
	narrowLoad := atomicMem(atomicLoadAcquire, asm.R5, asm.R4, -16)
	narrowLoad.OpCode = narrowLoad.OpCode.SetSize(asm.Word)
	for _, tc := range []struct {
		name      string
		ins       asm.Instruction
		regs      regs
		slots     slots
		anySlot   pointerState
		wantRegs  regs // RFP is always the frame pointer
		wantSlots slots
		wantAny   pointerState
	}{
		{"load through an unknown stack pointer", asm.LoadMem(asm.R3, asm.R2, 0, asm.DWord),
			regs{asm.R2: unknown}, slots{-8: roMap}, ro,
			regs{asm.R2: unknown, asm.R3: both}, slots{-8: roMap}, ro},
		{"narrow load through an unknown stack pointer", asm.LoadMem(asm.R3, asm.R2, 0, asm.Word),
			regs{asm.R2: unknown, asm.R3: ro}, slots{-8: roMap}, ro,
			regs{asm.R2: unknown}, slots{-8: roMap}, ro},
		{"load of an untracked slot", asm.LoadMem(asm.R3, asm.R2, -8, asm.DWord),
			regs{asm.R2: known(-16)}, slots{-8: roMap}, ro,
			regs{asm.R2: known(-16), asm.R3: ro}, slots{-8: roMap}, ro},
		{"load through a scalar", asm.LoadMem(asm.R3, asm.R2, 0, asm.DWord),
			regs{asm.R2: ro, asm.R3: ro}, slots{-8: roMap}, ro,
			regs{asm.R2: ro}, slots{-8: roMap}, ro},
		{"store through an unknown stack pointer", asm.StoreMem(asm.R2, 0, asm.R3, asm.DWord),
			regs{asm.R2: unknown, asm.R3: ro}, slots{-8: roMap}, pointerState{},
			regs{asm.R2: unknown, asm.R3: ro}, slots{-8: roMap}, ro},
		{"narrow store through an unknown stack pointer", asm.StoreMem(asm.R2, 0, asm.R3, asm.Word),
			regs{asm.R2: unknown, asm.R3: ro}, slots{-8: roMap}, pointerState{},
			regs{asm.R2: unknown, asm.R3: ro}, slots{-8: roMap}, pointerState{}},
		{"store of a pointer into an empty frame", asm.StoreMem(asm.R2, -8, asm.R3, asm.DWord),
			regs{asm.R2: known(-8), asm.R3: ro}, nil, pointerState{},
			regs{asm.R2: known(-8), asm.R3: ro}, slots{-16: ro}, pointerState{}},
		{"unaligned store clears both slots it overlaps", asm.StoreMem(asm.R2, -12, asm.R3, asm.DWord),
			regs{asm.R2: known(0), asm.R3: ro}, slots{-16: roMap, -8: roMap, -24: roMap}, pointerState{},
			regs{asm.R2: known(0), asm.R3: ro}, slots{-24: roMap}, pointerState{}},
		{"immediate store clears the slot", asm.StoreImm(asm.RFP, -8, 0, asm.Word),
			regs{}, slots{-8: roMap}, ro,
			regs{}, slots{}, ro},
		{"legacy packet load", asm.LoadAbs(0, asm.Word),
			regs{asm.R0: ro, asm.R1: ro, asm.R5: ro, asm.R6: ro}, nil, pointerState{},
			regs{asm.R6: ro}, nil, pointerState{}},
		{"scalar += stack pointer", asm.Add.Reg(asm.R1, asm.R2),
			regs{asm.R2: known(-8)}, nil, pointerState{},
			regs{asm.R1: unknown, asm.R2: known(-8)}, nil, pointerState{}},
		{"stack pointer += register", asm.Add.Reg(asm.R1, asm.R3),
			regs{asm.R1: known(-8), asm.R3: ro}, nil, pointerState{},
			regs{asm.R1: {readOnly: true, stack: stackUnknown}, asm.R3: ro}, nil, pointerState{}},
		{"stack pointer -= register", asm.Sub.Reg(asm.R1, asm.R3),
			regs{asm.R1: known(-8), asm.R3: ro}, nil, pointerState{},
			regs{asm.R1: unknown, asm.R3: ro}, nil, pointerState{}},
		{"stack pointer -= constant", asm.Sub.Imm(asm.R1, 8),
			regs{asm.R1: known(-8)}, nil, pointerState{},
			regs{asm.R1: known(-16)}, nil, pointerState{}},
		{"map pointer += constant is no map", asm.Add.Imm(asm.R1, 8),
			regs{asm.R1: {readOnly: true, roMap: true, devMap: true, innerROMap: true}}, nil, pointerState{},
			regs{asm.R1: {readOnly: true, innerROMap: true}}, nil, pointerState{}},
		{"load-acquire", atomicMem(atomicLoadAcquire, asm.R5, asm.R4, -16),
			regs{asm.R4: known(0)}, slots{-16: ro}, pointerState{},
			regs{asm.R4: known(0), asm.R5: ro}, slots{-16: ro}, pointerState{}},
		{"narrow load-acquire", narrowLoad,
			regs{asm.R4: known(0), asm.R5: ro}, slots{-16: ro}, pointerState{},
			regs{asm.R4: known(0)}, slots{-16: ro}, pointerState{}},
		{"store-release", atomicMem(atomicStoreRelease, asm.RFP, asm.R2, -16),
			regs{asm.R2: ro}, slots{-16: roMap}, pointerState{},
			regs{asm.R2: ro}, slots{-16: ro}, pointerState{}},
		{"cmpxchg returns the old slot in R0", atomicMem(asm.CmpXchg, asm.RFP, asm.R2, -16),
			regs{asm.R2: roMap}, slots{-16: ro, -8: roMap}, pointerState{},
			regs{asm.R0: ro, asm.R2: roMap}, slots{-8: roMap}, pointerState{}},
		{"xchg returns the old slot in its source", atomicMem(asm.Xchg, asm.RFP, asm.R2, -16),
			regs{asm.R2: roMap}, slots{-16: ro}, pointerState{},
			regs{asm.R2: ro}, slots{}, pointerState{}},
		{"fetch-add through an unknown stack pointer", atomicMem(asm.FetchAdd, asm.R3, asm.R2, 0),
			regs{asm.R3: unknown}, slots{-16: ro}, roMap,
			regs{asm.R2: both, asm.R3: unknown}, slots{-16: ro}, roMap},
		{"atomic add without fetch only clears the slot", atomicMem(asm.AddAtomic, asm.RFP, asm.R2, -16),
			regs{asm.R0: roMap, asm.R2: roMap}, slots{-16: ro}, pointerState{},
			regs{asm.R0: roMap, asm.R2: roMap}, slots{}, pointerState{}},
	} {
		s, want := readOnlyState{slots: maps.Clone(tc.slots), anySlot: tc.anySlot}, readOnlyState{slots: tc.wantSlots, anySlot: tc.wantAny}
		s.regs[asm.RFP] = known(0)
		for r, p := range tc.regs {
			s.regs[r] = p
		}
		for r, p := range tc.wantRegs {
			want.regs[r] = p
		}
		want.regs[asm.RFP] = known(0)
		readOnlyStep(&s, &tc.ins, func(*asm.Instruction) pointerState {
			t.Errorf("%s: resolved a map", tc.name)
			return pointerState{}
		}, false, false, false)
		if !s.equal(want) || (s.slots == nil) != (want.slots == nil) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, s, want)
		}
	}
}

// readOnlyStep on calls and map loads: what a call returns depends on the
// helper, on what R1 holds and on what the program's subprograms may reach.
func TestReadOnlyStepCallsAndMapLoads(t *testing.T) {
	type regs = map[asm.Register]pointerState
	ro, roMap, devMap, inner := pointerState{readOnly: true}, pointerState{roMap: true}, pointerState{devMap: true}, pointerState{innerROMap: true}
	known := func(off int64) pointerState { return pointerState{stack: stackKnown, off: off} }
	valueLoad := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R3, Src: asm.PseudoMapValue, Constant: 7}
	kfunc := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall, Constant: 9}
	call := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: 3}
	for _, tc := range []struct {
		name                        string
		ins                         asm.Instruction
		regs                        regs
		anySlot                     pointerState
		mapPointer                  pointerState
		subprogReadOnly, subprogDev bool
		kfuncReadOnly               bool
		wantRegs                    regs
		wantAny                     pointerState
	}{
		{name: "lookup in a read-only map", ins: asm.FnMapLookupElem.Call(),
			regs: regs{asm.R1: roMap, asm.R2: ro, asm.R6: ro}, wantRegs: regs{asm.R0: ro, asm.R6: ro}},
		{name: "per-CPU lookup in a devmap", ins: asm.FnMapLookupPercpuElem.Call(),
			regs: regs{asm.R1: devMap}, wantRegs: regs{asm.R0: ro}},
		{name: "lookup in a map of read-only maps", ins: asm.FnMapLookupElem.Call(),
			regs: regs{asm.R1: inner}, wantRegs: regs{asm.R0: roMap}},
		{name: "lookup in a writable map", ins: asm.FnMapLookupElem.Call(),
			regs: regs{asm.R1: ro, asm.R0: ro}, wantRegs: regs{}},
		{name: "another helper on a read-only map", ins: asm.FnMapUpdateElem.Call(),
			regs: regs{asm.R1: roMap}, wantRegs: regs{}},
		{name: "kfunc result with a read-only map", ins: kfunc, kfuncReadOnly: true,
			regs: regs{asm.R1: roMap}, wantRegs: regs{asm.R0: ro}},
		{name: "kfunc result without one", ins: kfunc,
			regs: regs{asm.R1: devMap}, wantRegs: regs{}},
		{name: "kfunc with helper id 1 does not match map lookup",
			ins:  asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall, Constant: int64(asm.FnMapLookupElem)},
			regs: regs{asm.R1: devMap}, wantRegs: regs{}},
		{name: "kfunc callback stores through a stack argument", ins: kfunc, subprogReadOnly: true,
			regs: regs{asm.R2: known(-8)}, wantRegs: regs{}, wantAny: pointerState{readOnly: true, roMap: true, innerROMap: true, stack: stackUnknown}},
		{name: "callback helper stores through a stack argument", ins: asm.FnLoop.Call(), subprogDev: true,
			regs: regs{asm.R3: known(-8)}, wantRegs: regs{}, wantAny: pointerState{devMap: true, stack: stackUnknown}},
		{name: "helper without a callback stores nothing", ins: asm.FnKtimeGetNs.Call(), subprogReadOnly: true, subprogDev: true,
			regs: regs{asm.R3: known(-8)}, wantRegs: regs{}},
		{name: "subprogram call returns what its arguments reach", ins: call,
			regs: regs{asm.R1: roMap, asm.R6: roMap}, wantRegs: regs{asm.R0: {readOnly: true, roMap: true}, asm.R6: roMap}},
		{name: "subprogram call with a stack argument", ins: call, subprogDev: true, anySlot: ro,
			regs:     regs{asm.R1: known(-8)},
			wantRegs: regs{asm.R0: {readOnly: true, devMap: true, stack: stackUnknown}}, wantAny: pointerState{readOnly: true, devMap: true, stack: stackUnknown}},
		{name: "map load", ins: asm.LoadMapPtr(asm.R3, 7), mapPointer: inner,
			regs: regs{asm.R3: ro}, wantRegs: regs{asm.R3: inner}},
		{name: "value load of a read-only map", ins: valueLoad, mapPointer: roMap,
			regs: regs{}, wantRegs: regs{asm.R3: ro}},
		{name: "value load of a devmap", ins: valueLoad, mapPointer: devMap,
			regs: regs{}, wantRegs: regs{asm.R3: ro}},
		{name: "value load of a map of maps", ins: valueLoad, mapPointer: inner,
			regs: regs{asm.R3: ro}, wantRegs: regs{}},
		{name: "plain 64-bit constant", ins: asm.LoadImm(asm.R3, 1, asm.DWord), mapPointer: roMap,
			regs: regs{asm.R3: ro}, wantRegs: regs{}},
		{name: "32-bit move", ins: asm.Mov.Reg32(asm.R3, asm.R4),
			regs: regs{asm.R3: ro, asm.R4: ro}, wantRegs: regs{asm.R4: ro}},
		{name: "sign-extending move", ins: asm.Instruction{OpCode: asm.Mov.Op(asm.RegSource), Dst: asm.R3, Src: asm.R4, Offset: 32},
			regs: regs{asm.R3: ro, asm.R4: ro}, wantRegs: regs{asm.R4: ro}},
		{name: "branch", ins: asm.JEq.Imm(asm.R3, 0, ""),
			regs: regs{asm.R0: ro, asm.R3: ro}, wantRegs: regs{asm.R0: ro, asm.R3: ro}},
	} {
		s, want := readOnlyState{anySlot: tc.anySlot}, readOnlyState{anySlot: tc.wantAny}
		s.regs[asm.RFP] = known(0)
		for r, p := range tc.regs {
			s.regs[r] = p
		}
		for r, p := range tc.wantRegs {
			want.regs[r] = p
		}
		want.regs[asm.RFP] = known(0)
		readOnlyStep(&s, &tc.ins, func(*asm.Instruction) pointerState { return tc.mapPointer }, tc.subprogReadOnly, tc.subprogDev, tc.kfuncReadOnly)
		if !s.equal(want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, s, want)
		}
	}
}

// readOnlyPointers stops at a path that runs off the program and returns the
// refusal of a branch relocTarget does not follow.
func TestReadOnlyPointersEdges(t *testing.T) {
	resolve := func(*asm.Instruction) (string, *RawMap) {
		return "fd:7", &RawMap{Type: ebpf.Array, Flags: bpfFRdonlyProg}
	}
	index := func(insns asm.Instructions) map[int]int {
		indices := map[int]int{}
		for it := insns.Iterate(); it.Next(); {
			indices[int(it.Offset)] = it.Index
		}
		return indices
	}
	roMap := pointerState{roMap: true}
	fp := pointerState{stack: stackKnown}

	open := asm.Instructions{asm.LoadMapPtr(asm.R1, 7), asm.Mov.Reg(asm.R6, asm.R1)}
	before, err := readOnlyPointers(open, index(open), resolve)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]readOnlyState{0: {}, 2: {}, 3: {}}
	for pc, s := range want {
		s.regs[asm.RFP] = fp
		if pc >= 2 {
			s.regs[asm.R1] = roMap
		}
		if pc == 3 {
			s.regs[asm.R6] = roMap
		}
		want[pc] = s
	}
	if !maps.EqualFunc(before, want, readOnlyState.equal) {
		t.Errorf("open-ended program:\n got %+v\nwant %+v", before, want)
	}

	// Both arms of a branch join at the exit: R6 may hold the map on one.
	join := asm.Instructions{asm.LoadMapPtr(asm.R1, 7), asm.JEq.Imm(asm.R2, 0, "out"), asm.Mov.Reg(asm.R6, asm.R1),
		asm.Mov.Imm(asm.R1, 0), asm.Return().WithSymbol("out")}
	join[1].Offset = 2
	join[1] = join[1].WithReference("")
	before, err = readOnlyPointers(join, index(join), resolve)
	if err != nil {
		t.Fatal(err)
	}
	atExit := readOnlyState{}
	atExit.regs[asm.RFP], atExit.regs[asm.R1], atExit.regs[asm.R6] = fp, roMap, roMap
	if len(before) != 5 || !before[5].equal(atExit) {
		t.Errorf("joined exit:\n got %+v\nwant %+v", before, atExit)
	}

	wild := asm.JEq.Imm(asm.R1, 0, "")
	wild.Offset = 100
	for _, tc := range []struct {
		name  string
		insns asm.Instructions
		want  string
	}{
		{"branch", asm.Instructions{asm.LoadMapPtr(asm.R1, 7), wild, asm.Return()},
			"inject: refused: branch at 2 targets 103, not an instruction boundary"},
		{"indirect jump", asm.Instructions{asm.LoadMapPtr(asm.R1, 7),
			{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Ja).SetSource(asm.RegSource), Dst: asm.R3}, asm.Return()},
			"inject: refused: indirect jump at 2 is unsupported"},
	} {
		got, err := readOnlyPointers(tc.insns, index(tc.insns), resolve)
		if got != nil || !errors.Is(err, ErrRefused) || err.Error() != tc.want {
			t.Errorf("%s: %v %v, want refusal %q", tc.name, got, err, tc.want)
		}
	}
	// Without a read-only map or a devmap nothing is followed, a wild branch included.
	plain := asm.Instructions{wild, asm.Return()}
	if got, err := readOnlyPointers(plain, index(plain), func(*asm.Instruction) (string, *RawMap) { return "", nil }); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no read-only map: %v %v", got, err)
	}
}

func TestReadOnlyPointersSubprograms(t *testing.T) {
	roMapSpec := &RawMap{Type: ebpf.Array, Flags: bpfFRdonlyProg, KeySize: 4, ValueSize: 8}
	rwMapSpec := &RawMap{Type: ebpf.Hash, KeySize: 4, ValueSize: 8}
	resolve := func(ins *asm.Instruction) (string, *RawMap) {
		switch {
		case ins.Reference() == "ro" || ins.Constant == 11:
			return "ro", roMapSpec
		case ins.Reference() == "rw" || ins.Constant == 12:
			return "rw", rwMapSpec
		}
		return "", nil
	}
	index := func(insns asm.Instructions) map[int]int {
		indices := map[int]int{}
		for it := insns.Iterate(); it.Next(); {
			indices[int(it.Offset)] = it.Index
		}
		return indices
	}
	fnMeta := func(name string, linkage btf.FuncLinkage) *btf.Func {
		return &btf.Func{Name: name, Linkage: linkage, Type: &btf.FuncProto{Return: &btf.Int{Name: "int", Size: 4}}}
	}
	roValLoad := func(dst asm.Register) asm.Instruction {
		return asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: dst, Src: asm.PseudoMapValue, Constant: 11}
	}
	lookupPC := func(t *testing.T, insns asm.Instructions, afterPC int) int {
		t.Helper()
		for it := insns.Iterate(); it.Next(); {
			if int(it.Offset) >= afterPC && it.Ins.IsBuiltinCall() && asm.BuiltinFunc(it.Ins.Constant) == asm.FnMapLookupElem {
				return int(it.Offset)
			}
		}
		t.Fatalf("no lookup after pc %d", afterPC)
		return -1
	}

	t.Run("subprogram loads read-only map value directly", func(t *testing.T) {
		entry := asm.Instructions{
			btf.WithFuncMetadata(asm.Call.Label("sub").WithSymbol("entry"), fnMeta("entry", btf.GlobalFunc)),
			asm.Return(),
		}
		sub := asm.Instructions{
			btf.WithFuncMetadata(roValLoad(asm.R2).WithSymbol("sub"), fnMeta("sub", btf.StaticFunc)),
			asm.LoadMapPtr(asm.R1, 12),
			asm.FnMapLookupElem.Call(),
			asm.Return(),
		}
		insns := append(entry, sub...)
		before, err := readOnlyPointers(insns, index(insns), resolve)
		if err != nil {
			t.Fatal(err)
		}
		pc := lookupPC(t, insns, 2)
		if !before[pc].regs[asm.R2].readOnly {
			t.Fatalf("direct RO load in subprogram: before[%d].R2 = %+v, want readOnly", pc, before[pc].regs[asm.R2])
		}
	})

	t.Run("entry passes read-only arg to static subprogram (symbolic and numeric)", func(t *testing.T) {
		for _, numeric := range []bool{false, true} {
			name := "symbolic"
			callIns := asm.Call.Label("sub")
			if numeric {
				name = "numeric"
				// entry: roValLoad(2 slots, pc 0) + call(1 slot, pc 2) + exit(1 slot, pc 3) -> sub at pc 4; delta = 4 - 2 - 1 = 1
				callIns = asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: 1}
			}
			t.Run(name, func(t *testing.T) {
				entry := asm.Instructions{
					btf.WithFuncMetadata(roValLoad(asm.R2).WithSymbol("entry"), fnMeta("entry", btf.GlobalFunc)),
					callIns,
					asm.Return(),
				}
				sub := asm.Instructions{
					btf.WithFuncMetadata(asm.LoadMapPtr(asm.R1, 12).WithSymbol("sub"), fnMeta("sub", btf.StaticFunc)),
					asm.FnMapLookupElem.Call(),
					asm.Return(),
				}
				insns := append(entry, sub...)
				before, err := readOnlyPointers(insns, index(insns), resolve)
				if err != nil {
					t.Fatal(err)
				}
				pc := lookupPC(t, insns, 4)
				if !before[pc].regs[asm.R2].readOnly {
					t.Fatalf("passed RO arg (%s): before[%d].R2 = %+v, want readOnly", name, pc, before[pc].regs[asm.R2])
				}
			})
		}
	})

	t.Run("multi-caller join marks readOnly if any caller passes RO", func(t *testing.T) {
		entry := asm.Instructions{
			btf.WithFuncMetadata(asm.Mov.Reg(asm.R2, asm.RFP).WithSymbol("entry"), fnMeta("entry", btf.GlobalFunc)),
			asm.Add.Imm(asm.R2, -4),
			asm.Call.Label("sub"),
			roValLoad(asm.R2),
			asm.Call.Label("sub"),
			asm.Return(),
		}
		sub := asm.Instructions{
			btf.WithFuncMetadata(asm.LoadMapPtr(asm.R1, 12).WithSymbol("sub"), fnMeta("sub", btf.StaticFunc)),
			asm.FnMapLookupElem.Call(),
			asm.Return(),
		}
		insns := append(entry, sub...)
		before, err := readOnlyPointers(insns, index(insns), resolve)
		if err != nil {
			t.Fatal(err)
		}
		pc := lookupPC(t, insns, 7)
		if !before[pc].regs[asm.R2].readOnly {
			t.Fatalf("multi-caller join: before[%d].R2 = %+v, want readOnly", pc, before[pc].regs[asm.R2])
		}
	})

	t.Run("stack identity isolation and foreign stack forwarding", func(t *testing.T) {
		// Caller spills RO pointer at caller fp-8 and passes R1 = fp-8 to sub1,
		// which forwards R1 to sub2.
		// sub1 uses its OWN fp-8 for a scalar lookup key (must stay readOnly=false)
		// and reloads *(u64 *)(R1 + 0) into R3 (must be readOnly=true).
		entry := asm.Instructions{
			btf.WithFuncMetadata(roValLoad(asm.R6).WithSymbol("entry"), fnMeta("entry", btf.GlobalFunc)),
			asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -8),
			asm.Call.Label("sub1"),
			asm.Return(),
		}
		sub1 := asm.Instructions{
			btf.WithFuncMetadata(asm.Mov.Reg(asm.R7, asm.R1).WithSymbol("sub1"), fnMeta("sub1", btf.StaticFunc)),
			asm.StoreImm(asm.RFP, -8, 1, asm.DWord),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8),
			asm.LoadMapPtr(asm.R1, 12),
			asm.FnMapLookupElem.Call(), // lookup 1: own fp-8 key -> NOT readOnly
			asm.LoadMem(asm.R3, asm.R7, 0, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R7),
			asm.Call.Label("sub2"),
			asm.Return(),
		}
		sub2 := asm.Instructions{
			btf.WithFuncMetadata(asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord).WithSymbol("sub2"), fnMeta("sub2", btf.StaticFunc)),
			asm.LoadMapPtr(asm.R1, 12),
			asm.FnMapLookupElem.Call(), // lookup 2: loaded from forwarded caller stack -> readOnly
			asm.Return(),
		}
		insns := append(append(entry, sub1...), sub2...)
		before, err := readOnlyPointers(insns, index(insns), resolve)
		if err != nil {
			t.Fatal(err)
		}
		pc1 := lookupPC(t, insns, 7)
		if before[pc1].regs[asm.R2].readOnly {
			t.Fatalf("callee own fp-8 falsely tainted: before[%d].R2 = %+v", pc1, before[pc1].regs[asm.R2])
		}
		// Right after LoadMem(R3, R7, 0) in sub1 (pc1 + 2), R3 must be readOnly.
		if !before[pc1+2].regs[asm.R3].readOnly {
			t.Fatalf("load from caller stack in sub1: before[%d].R3 = %+v, want readOnly", pc1+2, before[pc1+2].regs[asm.R3])
		}
		pc2 := lookupPC(t, insns, pc1+1)
		if !before[pc2].regs[asm.R2].readOnly {
			t.Fatalf("forwarded caller stack in sub2: before[%d].R2 = %+v, want readOnly", pc2, before[pc2].regs[asm.R2])
		}
	})

	t.Run("global subprogram incoming arg vs own stack", func(t *testing.T) {
		entry := asm.Instructions{
			btf.WithFuncMetadata(roValLoad(asm.R6).WithSymbol("entry"), fnMeta("entry", btf.GlobalFunc)),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		}
		gfn := asm.Instructions{
			btf.WithFuncMetadata(asm.Mov.Reg(asm.R2, asm.R1).WithSymbol("gfn"), fnMeta("gfn", btf.GlobalFunc)),
			asm.LoadMapPtr(asm.R1, 12),
			asm.FnMapLookupElem.Call(), // lookup 1: incoming R1 -> readOnly
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.LoadMapPtr(asm.R1, 12),
			asm.FnMapLookupElem.Call(), // lookup 2: own fp-4 -> NOT readOnly
			asm.Return(),
		}
		insns := append(entry, gfn...)
		before, err := readOnlyPointers(insns, index(insns), resolve)
		if err != nil {
			t.Fatal(err)
		}
		pc1 := lookupPC(t, insns, 4)
		if !before[pc1].regs[asm.R2].readOnly {
			t.Fatalf("global subprog incoming R1: before[%d].R2 = %+v, want readOnly", pc1, before[pc1].regs[asm.R2])
		}
		pc2 := lookupPC(t, insns, pc1+1)
		if before[pc2].regs[asm.R2].readOnly {
			t.Fatalf("global subprog own stack: before[%d].R2 = %+v, want !readOnly", pc2, before[pc2].regs[asm.R2])
		}
	})

	t.Run("end-to-end transformLookup marks subprogram RO key hook untrusted", func(t *testing.T) {
		spec := subprogramLookupFixture("register")
		spec.Maps["rodata"] = &ebpf.MapSpec{
			Name: "rodata", Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: bpfFRdonlyProg,
			Key: &btf.Int{Name: "u32", Size: 4}, Value: &btf.Int{Name: "u64", Size: 8},
		}
		// Replace sub's key setup (fp-4) with a PseudoMapValue load from rodata.
		insns := spec.Programs["p"].Instructions
		subIdx := -1
		for i, ins := range insns {
			if ins.Symbol() == "sub" {
				subIdx = i
				break
			}
		}
		roKey := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoMapValue}.WithReference("rodata")
		subBody := asm.Instructions{
			btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("sub").WithSource(asm.Comment("sub")), btf.FuncMetadata(&insns[subIdx])),
			roKey,
			asm.LoadMapPtr(asm.R1, 0).WithReference("sessions"),
			asm.FnMapLookupElem.Call(),
			asm.Mov.Imm(asm.R0, 2),
			asm.Return(),
		}
		spec.Programs["p"].Instructions = append(insns[:subIdx], subBody...)
		plan, err := transformLookup(spec, autoReq())
		if err != nil || len(plan.hooks) != 1 || !plan.hooks[0].Untrusted {
			t.Fatalf("subprogram RO key hook: plan=%+v err=%v, want Untrusted=true", plan, err)
		}
	})

	t.Run("foreign stack copied back into own stack by 3rd-level callee", func(t *testing.T) {
		for _, spilledForeign := range []bool{false, true} {
			name := "direct-arg"
			if spilledForeign {
				name = "spilled-foreign-ptr"
			}
			t.Run(name, func(t *testing.T) {
				// Only entry loads the read-only map; subprogReadOnly is false.
				entry := asm.Instructions{
					btf.WithFuncMetadata(roValLoad(asm.R6).WithSymbol("entry"), fnMeta("entry", btf.GlobalFunc)),
					asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
					asm.Mov.Reg(asm.R1, asm.RFP),
					asm.Add.Imm(asm.R1, -8),
					asm.Call.Label("mid"),
					asm.Return(),
				}
				var mid asm.Instructions
				if spilledForeign {
					// mid spills &entry[fp-8] into mid[fp-16] and passes only &mid[fp-8] to copy.
					mid = asm.Instructions{
						btf.WithFuncMetadata(asm.StoreMem(asm.RFP, -16, asm.R1, asm.DWord).WithSymbol("mid"), fnMeta("mid", btf.StaticFunc)),
						asm.Mov.Reg(asm.R1, asm.RFP),
						asm.Add.Imm(asm.R1, -8),
						asm.Call.Label("copy"),
						asm.LoadMem(asm.R2, asm.RFP, -8, asm.DWord),
						asm.LoadMapPtr(asm.R1, 12),
						asm.FnMapLookupElem.Call(),
						asm.Return(),
					}
				} else {
					// mid passes both &mid[fp-8] (R1) and &entry[fp-8] (R2) to copy.
					mid = asm.Instructions{
						btf.WithFuncMetadata(asm.Mov.Reg(asm.R2, asm.R1).WithSymbol("mid"), fnMeta("mid", btf.StaticFunc)),
						asm.Mov.Reg(asm.R1, asm.RFP),
						asm.Add.Imm(asm.R1, -8),
						asm.Call.Label("copy"),
						asm.LoadMem(asm.R2, asm.RFP, -8, asm.DWord),
						asm.LoadMapPtr(asm.R1, 12),
						asm.FnMapLookupElem.Call(),
						asm.Return(),
					}
				}
				var copyFn asm.Instructions
				if spilledForeign {
					// copy loads the spilled &entry[fp-8] from R1-8 (mid[fp-16]) before copying into *R1 (mid[fp-8]).
					copyFn = asm.Instructions{
						btf.WithFuncMetadata(asm.LoadMem(asm.R2, asm.R1, -8, asm.DWord).WithSymbol("copy"), fnMeta("copy", btf.StaticFunc)),
						asm.LoadMem(asm.R3, asm.R2, 0, asm.DWord),
						asm.StoreMem(asm.R1, 0, asm.R3, asm.DWord),
						asm.Mov.Imm(asm.R0, 0),
						asm.Return(),
					}
				} else {
					copyFn = asm.Instructions{
						btf.WithFuncMetadata(asm.LoadMem(asm.R3, asm.R2, 0, asm.DWord).WithSymbol("copy"), fnMeta("copy", btf.StaticFunc)),
						asm.StoreMem(asm.R1, 0, asm.R3, asm.DWord),
						asm.Mov.Imm(asm.R0, 0),
						asm.Return(),
					}
				}
				insns := append(append(entry, mid...), copyFn...)
				before, err := readOnlyPointers(insns, index(insns), resolve)
				if err != nil {
					t.Fatal(err)
				}
				pc := lookupPC(t, insns, 7)
				if !before[pc].regs[asm.R2].readOnly {
					t.Fatalf("%s: before[%d].R2 = %+v, want readOnly", name, pc, before[pc].regs[asm.R2])
				}
			})
		}
	})

	t.Run("subprogram returning inner read-only map from outer map-in-map", func(t *testing.T) {
		outerSpec := &RawMap{Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 4, InnerFlags: bpfFRdonlyProg}
		outerResolve := func(ins *asm.Instruction) (string, *RawMap) {
			if ins.Reference() == "outer" || ins.Constant == 13 {
				return "outer", outerSpec
			}
			return resolve(ins)
		}
		// Only entry loads outer (so subprogReadOnly is false).
		entry := asm.Instructions{
			btf.WithFuncMetadata(asm.LoadMapPtr(asm.R1, 13).WithSymbol("entry"), fnMeta("entry", btf.GlobalFunc)),
			asm.Call.Label("mid"),
			asm.Return(),
		}
		mid := asm.Instructions{
			btf.WithFuncMetadata(asm.Call.Label("getInner").WithSymbol("mid"), fnMeta("mid", btf.StaticFunc)),
			asm.Mov.Reg(asm.R1, asm.R0),
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(), // lookup on inner RO map returned by getInner
			asm.Mov.Reg(asm.R2, asm.R0),
			asm.LoadMapPtr(asm.R1, 12),
			asm.FnMapLookupElem.Call(), // lookup on rw map with RO value as key
			asm.Return(),
		}
		getInner := asm.Instructions{
			btf.WithFuncMetadata(asm.StoreImm(asm.RFP, -4, 0, asm.Word).WithSymbol("getInner"), fnMeta("getInner", btf.StaticFunc)),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.Return(),
		}
		insns := append(append(entry, mid...), getInner...)
		before, err := readOnlyPointers(insns, index(insns), outerResolve)
		if err != nil {
			t.Fatal(err)
		}
		pc1 := lookupPC(t, insns, 4)
		pc2 := lookupPC(t, insns, pc1+1)
		if !before[pc2].regs[asm.R2].readOnly {
			t.Fatalf("inner RO map via subprogram: before[%d].R2 = %+v, want readOnly", pc2, before[pc2].regs[asm.R2])
		}
	})
}
