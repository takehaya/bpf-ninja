package inject

import (
	"errors"
	"maps"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
