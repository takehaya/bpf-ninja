package inject

import (
	"maps"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// pointerState is what readOnlyPointers knows about one register.
type pointerState struct {
	readOnly   bool // may point into the value of a BPF_F_RDONLY_PROG map
	roMap      bool // is a BPF_F_RDONLY_PROG value map
	innerROMap bool // is a map-in-map whose inner-map template is BPF_F_RDONLY_PROG
	devMap     bool // is a devmap or devmap hash, whose lookups return read-only values
	stack      stackKind
	off        int64 // the offset from R10 when stack is stackKnown
}

type stackKind uint8

const (
	notStack     stackKind = iota
	stackKnown             // the current frame's R10 plus a known offset
	stackUnknown           // the current frame's stack at an unknown offset
	stackForeign           // a caller's stack pointer passed into a subprogram
	stackAny               // either the current frame's stack or a caller's stack
)

// readOnlyState is the state before one instruction of a function.
type readOnlyState struct {
	regs [asm.R10 + 1]pointerState
	// slots are tracked 8-byte stack spills by offset from R10. anySlot is
	// state that an unknown slot of the current frame may hold. foreign is
	// state that a caller's stack slot reached through a foreign stack pointer
	// may hold.
	slots   map[int64]pointerState
	anySlot pointerState
	foreign pointerState
}

func (s readOnlyState) equal(o readOnlyState) bool {
	return s.regs == o.regs && s.anySlot == o.anySlot && s.foreign == o.foreign && maps.Equal(s.slots, o.slots)
}

func isOwnStack(k stackKind) bool {
	return k == stackKnown || k == stackUnknown || k == stackAny
}

func isForeignStack(k stackKind) bool {
	return k == stackForeign || k == stackAny
}

func joinStack(aKind, bKind stackKind, aOff, bOff int64) (stackKind, int64) {
	if aKind == bKind && aOff == bOff {
		return aKind, aOff
	}
	own := isOwnStack(aKind) || isOwnStack(bKind)
	foreign := isForeignStack(aKind) || isForeignStack(bKind)
	switch {
	case own && foreign:
		return stackAny, 0
	case foreign:
		return stackForeign, 0
	case own:
		return stackUnknown, 0
	default:
		return notStack, 0
	}
}

func asForeign(p pointerState) pointerState {
	if p.stack != notStack {
		p.stack, p.off = stackForeign, 0
	}
	return p
}

func joinPointer(a, b pointerState) pointerState {
	stack, off := joinStack(a.stack, b.stack, a.off, b.off)
	return pointerState{
		readOnly:   a.readOnly || b.readOnly,
		roMap:      a.roMap || b.roMap,
		innerROMap: a.innerROMap || b.innerROMap,
		devMap:     a.devMap || b.devMap,
		stack:      stack,
		off:        off,
	}
}

func joinTracked(a, b pointerState) pointerState {
	if a == (pointerState{}) {
		return b
	}
	if b == (pointerState{}) {
		return a
	}
	return joinPointer(a, b)
}

// join merges o into s: what may hold on either path may hold after both.
func (s readOnlyState) join(o readOnlyState) readOnlyState {
	out := readOnlyState{
		slots:   maps.Clone(s.slots),
		anySlot: joinTracked(s.anySlot, o.anySlot),
		foreign: joinTracked(s.foreign, o.foreign),
	}
	for r := range s.regs {
		out.regs[r] = joinPointer(s.regs[r], o.regs[r])
	}
	for off, p := range o.slots {
		if out.slots == nil {
			out.slots = map[int64]pointerState{}
		}
		out.slots[off] = joinTracked(out.slots[off], p)
	}
	return out
}

// readOnlyPointers returns, for each reachable instruction of the entry
// function and its subprograms, which registers may point into a
// BPF_F_RDONLY_PROG map's value: a map-value load of such a map, a lookup in
// it, and the values they reach through registers, constant offsets, tracked
// pointer spills, subprogram arguments and joining paths. A pointer the
// verifier sees as a scalar, such as one loaded from map memory, does not
// count. A subprogram call that is passed a stack pointer may store such a
// pointer in the caller's stack, and may return one, when a subprogram
// references such a map.
//
// A map-in-map's inner-map template and cilium/ebpf's unresolved .kconfig
// map-value loads count too. Without any such load nothing is marked.
//
// A devmap's value is read-only to programs too (see progFlags), but its
// pointer reaches the value only through a lookup: only that lookup's result
// is marked, kfunc results stay unmarked unless another such map is
// referenced, and a subprogram makes calls return read-only memory only when
// it both references a devmap and looks up or calls something it could pass it to,
// or when a devmap pointer already reaches the call through an argument or the stack.
// A subprogram that references a devmap may still hand the pointer back, so a
// call may return a devmap pointer, or store one through a stack argument.
func readOnlyPointers(insns asm.Instructions, indices map[int]int, resolve lookupMapResolver) (map[int]readOnlyState, error) {
	f := readOnlyFlow{
		insns:         insns,
		indices:       indices,
		resolve:       resolve,
		before:        map[int]readOnlyState{},
		subprogStarts: map[int]bool{},
		funcOf:        map[int]int{},
		bySymbol:      map[string]int{},
	}
	f.scanMapLoads()
	if !f.roMaps && !f.devMaps {
		return f.before, nil
	}

	entry := readOnlyState{}
	entry.regs[asm.RFP] = pointerState{stack: stackKnown}
	f.reach(0, entry)
	f.seedSubprogs()
	for len(f.work) > 0 {
		pc := f.work[len(f.work)-1]
		f.work = f.work[:len(f.work)-1]
		if err := f.stepAt(pc); err != nil {
			return nil, err
		}
	}
	return f.before, nil
}

// readOnlyFlow is the state of readOnlyPointers: the program, what its map
// loads say about it as a whole, its function layout, and the worklist over
// the entry function and subprograms.
type readOnlyFlow struct {
	insns   asm.Instructions
	indices map[int]int
	resolve lookupMapResolver

	// roMaps and devMaps are whether the program loads a read-only map and a
	// devmap; subprogReadOnly and subprogDevMap are what a call to one of its
	// subprograms may return (see scanMapLoads).
	roMaps, devMaps                bool
	subprogReadOnly, subprogDevMap bool

	subprogStarts map[int]bool
	funcOf        map[int]int
	bySymbol      map[string]int
	seededStarts  []int

	// The state before each pc reached so far, and the pcs yet to run.
	before map[int]readOnlyState
	work   []int
}

// mapPointer is what a map load leaves in its register.
func (f *readOnlyFlow) mapPointer(ins *asm.Instruction) pointerState {
	_, m := f.resolve(ins)
	if m == nil {
		// cilium/ebpf represents a .kconfig extern as an unresolved
		// PseudoMapValue load whose private metadata creates the map later.
		if ins.IsLoadFromMap() && ins.Src == asm.PseudoMapValue {
			return pointerState{roMap: true}
		}
		return pointerState{}
	}
	if m.Type == ebpf.DevMap || m.Type == ebpf.DevMapHash {
		return pointerState{devMap: true}
	}
	mapInMap := m.Type == ebpf.HashOfMaps || m.Type == ebpf.ArrayOfMaps
	return pointerState{roMap: !mapInMap && m.Flags&bpfFRdonlyProg != 0,
		innerROMap: mapInMap && m.InnerFlags&bpfFRdonlyProg != 0}
}

// scanMapLoads finds which kinds of read-only map the program loads, indexes
// subprogram boundaries and symbols, and finds whether a subprogram may hand a
// pointer into a read-only map back to its caller.
func (f *readOnlyFlow) scanMapLoads() {
	// Subprograms follow the entry function. devLoad and devUse are whether
	// the current subprogram loads a devmap pointer and looks something up or
	// makes a call that could. subprogDevMap is whether any subprogram loads one.
	inSubprog := false
	devLoad, devUse := false, false
	curFunc := 0
	type cbRef struct {
		pc  int
		ins *asm.Instruction
	}
	var cbRefs []cbRef
	endFunc := func() { f.subprogReadOnly = f.subprogReadOnly || inSubprog && devLoad && devUse }
	it := f.insns.Iterate()
	for it.Next() {
		pc := int(it.Offset)
		if sym := it.Ins.Symbol(); sym != "" {
			f.bySymbol[sym] = pc
		}
		if fnMeta := btf.FuncMetadata(it.Ins); pc > 0 && fnMeta != nil {
			endFunc()
			inSubprog, devLoad, devUse = true, false, false
			curFunc++
			f.subprogStarts[pc] = true
			if fnMeta.Linkage == btf.GlobalFunc {
				f.seededStarts = append(f.seededStarts, pc)
			}
		}
		f.funcOf[pc] = curFunc
		if it.Ins.IsLoadOfFunctionPointer() {
			cbRefs = append(cbRefs, cbRef{pc: pc, ins: it.Ins})
		}
		if it.Ins.IsLoadFromMap() {
			switch p := f.mapPointer(it.Ins); {
			case p.devMap:
				f.devMaps, devLoad, f.subprogDevMap = true, true, f.subprogDevMap || inSubprog
			case p != (pointerState{}):
				f.roMaps, f.subprogReadOnly = true, f.subprogReadOnly || inSubprog
			}
		}
		fn := asm.BuiltinFunc(it.Ins.Constant)
		devUse = devUse || it.Ins.IsFunctionCall() ||
			it.Ins.IsBuiltinCall() && (fn == asm.FnMapLookupElem || fn == asm.FnMapLookupPercpuElem || takesCallback(fn))
	}
	endFunc()
	for _, ref := range cbRefs {
		if target, ok := f.resolveFuncTarget(ref.pc, ref.ins); ok && f.subprogStarts[target] {
			f.seededStarts = append(f.seededStarts, target)
		}
	}
}

func (f *readOnlyFlow) resolveFuncTarget(pc int, ins *asm.Instruction) (int, bool) {
	if ref := ins.Reference(); ref != "" {
		target, ok := f.bySymbol[ref]
		return target, ok
	}
	if ins.IsLoadOfFunctionPointer() {
		delta, ok := funcPointerDelta(ins.Constant)
		if !ok {
			return 0, false
		}
		return pc + 1 + delta, true
	}
	return pc + 1 + int(ins.Constant), true
}

// seedSubprogs seeds global subprograms and callback subprograms conservatively
// when the program references a read-only map or devmap.
func (f *readOnlyFlow) seedSubprogs() {
	seeded := readOnlyState{foreign: pointerState{readOnly: true}}
	seeded.regs[asm.RFP] = pointerState{stack: stackKnown}
	for r := asm.R1; r <= asm.R5; r++ {
		seeded.regs[r] = pointerState{readOnly: true, stack: stackForeign}
	}
	for _, pc := range f.seededStarts {
		f.reach(pc, seeded)
	}
}

// callerToCallee derives a callee's entry state from caller state s before a
// bpf-to-bpf call. Caller stack pointers become stackForeign so they cannot
// alias the callee's own R10 frame while still preserving spilled read-only
// pointers loaded through caller-stack arguments.
func callerToCallee(s *readOnlyState) readOnlyState {
	callee := readOnlyState{}
	callee.regs[asm.RFP] = pointerState{stack: stackKnown}
	hasStackArg := false
	for r := asm.R1; r <= asm.R5; r++ {
		p := s.regs[r]
		if p.stack != notStack {
			hasStackArg = true
		}
		callee.regs[r] = asForeign(p)
	}
	if hasStackArg {
		foreign := joinTracked(asForeign(s.anySlot), asForeign(s.foreign))
		for _, slot := range s.slots {
			foreign = joinTracked(foreign, asForeign(slot))
		}
		callee.foreign = foreign
	}
	return callee
}

// reach joins s into the state before pc, and queues pc when that adds to it.
func (f *readOnlyFlow) reach(pc int, s readOnlyState) {
	if old, seen := f.before[pc]; seen {
		s = old.join(s)
		if s.equal(old) {
			return
		}
	}
	f.before[pc] = s
	f.work = append(f.work, pc)
}

// stepAt applies the instruction at pc to its own copy of the state before
// it, propagates caller arguments into static subprograms on bpf-to-bpf calls,
// and passes the result on to the instructions that may follow in the same
// function.
func (f *readOnlyFlow) stepAt(pc int) error {
	idx, ok := f.indices[pc]
	if !ok {
		return nil
	}
	ins := &f.insns[idx]
	s := f.before[pc]
	s.slots = maps.Clone(s.slots)
	if ins.IsFunctionCall() {
		if _, _, _, err := relocCall(ins, pc, f.indices); err != nil {
			return err
		}
		if calleePC, ok := f.resolveFuncTarget(pc, ins); ok && f.subprogStarts[calleePC] {
			f.reach(calleePC, callerToCallee(&s))
		}
	}
	readOnlyStep(&s, ins, f.mapPointer, f.subprogReadOnly, f.subprogDevMap, f.roMaps)
	next := pc + int(ins.Size()/asm.InstructionSize)
	op := ins.OpCode
	switch {
	case op.JumpOp() == asm.Exit:
		return nil
	case !op.Class().IsJump() || op.JumpOp() == asm.Call:
		if !f.subprogStarts[next] {
			f.reach(next, s)
		}
		return nil
	}
	target, relative, function, err := relocTarget(ins, pc, f.indices, f.insns)
	if err != nil {
		return err
	}
	if relative && !function && f.funcOf[target] == f.funcOf[pc] {
		f.reach(target, s)
	}
	if op.JumpOp() != asm.Ja && !f.subprogStarts[next] {
		f.reach(next, s)
	}
	return nil
}

// readOnlyStep applies ins to s (see readOnlyPointers). kfuncReadOnly marks
// kfunc results.
func readOnlyStep(s *readOnlyState, ins *asm.Instruction, mapPointer func(*asm.Instruction) pointerState, subprogReadOnly, subprogDevMap, kfuncReadOnly bool) {
	op, class := ins.OpCode, ins.OpCode.Class()
	regs := &s.regs
	st := readOnlyInsn{s: s, ins: ins}
	switch {
	case ins.IsBuiltinCall() || ins.IsKfuncCall():
		st.callHelper(subprogReadOnly, subprogDevMap, kfuncReadOnly)
	case ins.IsFunctionCall():
		ret := subprogCall(s, subprogReadOnly, subprogDevMap)
		clear(regs[asm.R0 : asm.R5+1])
		regs[asm.R0] = ret
	case class.IsJump():
	case class == asm.LdClass && op != asm.LoadImmOp(asm.DWord):
		// A legacy packet load sets R0 and clobbers R1-R5.
		clear(regs[asm.R0 : asm.R5+1])
	case op == asm.LoadImmOp(asm.DWord):
		regs[ins.Dst] = st.loadImm(mapPointer)
	case class == asm.ALU64Class && op.ALUOp() == asm.Mov && op.Source() == asm.RegSource && ins.Offset == 0:
		regs[ins.Dst] = regs[ins.Src]
	case class == asm.ALU64Class && (op.ALUOp() == asm.Add || op.ALUOp() == asm.Sub):
		regs[ins.Dst] = st.addSub()
	case class.IsALU():
		regs[ins.Dst] = pointerState{}
	case class == asm.LdXClass:
		regs[ins.Dst] = st.load(regs[ins.Src])
	case class == asm.StXClass && op.AtomicOp() == atomicLoadAcquire:
		regs[ins.Dst] = st.load(regs[ins.Src])
	case class == asm.StXClass && op.AtomicOp() == atomicStoreRelease:
		st.store(regs[ins.Src])
	case class == asm.StXClass && op.Mode() == asm.AtomicMode:
		st.fetch()
	case class == asm.StXClass:
		st.store(regs[ins.Src])
	case class == asm.StClass:
		st.store(pointerState{})
	}
	regs[asm.RFP] = pointerState{stack: stackKnown}
}

// readOnlyInsn is one instruction of readOnlyStep with the state it changes.
type readOnlyInsn struct {
	s   *readOnlyState
	ins *asm.Instruction
}

// clearSlots forgets the tracked spills that size bytes at off overlap.
func (st readOnlyInsn) clearSlots(off int64, size int64) {
	for slot := off &^ 7; slot < off+size; slot += 8 {
		delete(st.s.slots, slot)
	}
}

// load and store access ins.Offset from a base register; only 8-byte
// accesses move a pointer.
func (st readOnlyInsn) load(base pointerState) pointerState {
	s := st.s
	if st.ins.OpCode.Size() != asm.DWord {
		return pointerState{}
	}
	switch base.stack {
	case stackKnown:
		return joinTracked(s.anySlot, s.slots[base.off+int64(st.ins.Offset)])
	case stackUnknown:
		p := s.anySlot
		for _, slot := range s.slots {
			p = joinTracked(p, slot)
		}
		return p
	case stackForeign:
		return s.foreign
	case stackAny:
		p := joinTracked(s.foreign, s.anySlot)
		for _, slot := range s.slots {
			p = joinTracked(p, slot)
		}
		return p
	}
	return pointerState{}
}

// store writes p through the base register ins.Dst (see load).
func (st readOnlyInsn) store(p pointerState) {
	s, ins, op := st.s, st.ins, st.ins.OpCode
	if op.Size() != asm.DWord {
		p = pointerState{}
	}
	switch base := s.regs[ins.Dst]; base.stack {
	case stackKnown:
		off := base.off + int64(ins.Offset)
		st.clearSlots(off, int64(op.Size().Sizeof()))
		if p != (pointerState{}) && off%8 == 0 {
			if s.slots == nil {
				s.slots = map[int64]pointerState{}
			}
			s.slots[off] = p
		}
	case stackUnknown:
		s.anySlot = joinTracked(s.anySlot, p)
	case stackForeign:
		s.foreign = joinTracked(s.foreign, asForeign(p))
	case stackAny:
		s.anySlot = joinTracked(s.anySlot, p)
		s.foreign = joinTracked(s.foreign, asForeign(p))
	}
}

// fetch applies an atomic operation other than a load-acquire or a
// store-release.
func (st readOnlyInsn) fetch() {
	ins, op, regs := st.ins, st.ins.OpCode, &st.s.regs
	// A fetch returns the old value, which may be a spilled pointer; the
	// slot is left holding a scalar.
	old := st.load(regs[ins.Dst])
	if base := regs[ins.Dst]; base.stack == stackKnown {
		st.clearSlots(base.off+int64(ins.Offset), int64(op.Size().Sizeof()))
	}
	switch atomic := op.AtomicOp(); {
	case atomic == asm.CmpXchg:
		regs[asm.R0] = old
	case atomic&atomicFetch != 0:
		regs[ins.Src] = old
	}
}

// callHelper applies a helper or kfunc call: R0 takes what the call may
// return from a read-only map, and R1-R5 are clobbered.
func (st readOnlyInsn) callHelper(subprogReadOnly, subprogDevMap, kfuncReadOnly bool) {
	ins, regs := st.ins, &st.s.regs
	ret := pointerState{}
	fn := asm.BuiltinFunc(ins.Constant)
	if ins.IsKfuncCall() || takesCallback(fn) {
		// The callback is a subprogram and may write through a stack argument.
		subprogCall(st.s, subprogReadOnly, subprogDevMap)
	}
	if ins.IsKfuncCall() && kfuncReadOnly || ins.IsBuiltinCall() && (fn == asm.FnMapLookupElem || fn == asm.FnMapLookupPercpuElem) && (regs[asm.R1].roMap || regs[asm.R1].devMap) {
		ret.readOnly = true
	}
	if ins.IsBuiltinCall() && (fn == asm.FnMapLookupElem || fn == asm.FnMapLookupPercpuElem) && regs[asm.R1].innerROMap {
		ret.roMap = true
	}
	clear(regs[asm.R0 : asm.R5+1])
	regs[asm.R0] = ret
}

// loadImm is what a 64-bit immediate load leaves in its register: a map
// load its map, a map-value load a pointer into the value.
func (st readOnlyInsn) loadImm(mapPointer func(*asm.Instruction) pointerState) pointerState {
	ins := st.ins
	p := pointerState{}
	switch {
	case ins.IsLoadFromMap() && ins.Src == asm.PseudoMapValue:
		// The verifier refuses a devmap value load; mark one anyway.
		mp := mapPointer(ins)
		p.readOnly = mp.roMap || mp.devMap
	case ins.IsLoadFromMap():
		p = mapPointer(ins)
	}
	return p
}

// addSub is what a 64-bit addition or subtraction leaves in ins.Dst: no
// longer a map, still a pointer, and a stack pointer whose offset stays
// known only when a constant moves it.
func (st readOnlyInsn) addSub() pointerState {
	ins, op, regs := st.ins, st.ins.OpCode, &st.s.regs
	p := regs[ins.Dst]
	p.roMap, p.devMap = false, false
	if src := regs[ins.Src]; op.ALUOp() == asm.Add && op.Source() == asm.RegSource {
		// scalar += pointer makes a pointer.
		p.readOnly = p.readOnly || src.readOnly
		if src.stack != notStack && p.stack == notStack {
			p.stack, _ = joinStack(notStack, src.stack, 0, 0)
		} else if src.stack != notStack && p.stack != notStack {
			p.stack, p.off = joinStack(p.stack, src.stack, 0, 0)
		}
	}
	switch {
	case p.stack == stackKnown && op.Source() == asm.ImmSource && op.ALUOp() == asm.Add:
		p.off += int64(ins.Constant)
	case p.stack == stackKnown && op.Source() == asm.ImmSource:
		p.off -= int64(ins.Constant)
	case p.stack == stackKnown:
		p.stack, p.off = stackUnknown, 0
	}
	return p
}

// subprogCall applies a call to a subprogram, or a callback a helper calls,
// to s before the call clobbers R0-R5. The subprogram may return what its
// arguments reach and store it through a stack argument; with subprogDevMap
// that includes a devmap pointer it loads itself.
func subprogCall(s *readOnlyState, subprogReadOnly, subprogDevMap bool) pointerState {
	ret := pointerState{readOnly: subprogReadOnly, roMap: subprogReadOnly, innerROMap: subprogReadOnly, devMap: subprogDevMap}
	ownArg, foreignArg := false, false
	absorb := func(p pointerState) {
		ret = joinTracked(ret, p)
		ret.readOnly = ret.readOnly || p.roMap || p.innerROMap || p.devMap
		ret.roMap = ret.roMap || p.innerROMap
	}
	for r := asm.R1; r <= asm.R5; r++ {
		p := s.regs[r]
		absorb(p)
		ownArg = ownArg || isOwnStack(p.stack)
		foreignArg = foreignArg || isForeignStack(p.stack)
	}
	if ownArg {
		for _, p := range s.slots {
			absorb(p)
			foreignArg = foreignArg || isForeignStack(p.stack)
		}
		absorb(s.anySlot)
		foreignArg = foreignArg || isForeignStack(s.anySlot.stack)
	}
	if foreignArg {
		absorb(s.foreign)
	}
	if ownArg {
		s.anySlot = joinTracked(s.anySlot, ret)
	}
	if foreignArg {
		s.foreign = joinTracked(s.foreign, asForeign(ret))
	}
	return ret
}

// takesCallback reports whether helper fn calls a subprogram of the program.
func takesCallback(fn asm.BuiltinFunc) bool {
	switch fn {
	case asm.FnLoop, asm.FnForEachMapElem, asm.FnTimerSetCallback, asm.FnFindVma, asm.FnUserRingbufDrain:
		return true
	}
	return false
}

// Atomic forms cilium/ebpf does not export: load-acquire reads into Dst from
// Src, store-release writes Src through Dst, and the fetch bit returns the old
// value in Src.
const (
	atomicFetch        asm.AtomicOp = 0x0100
	atomicLoadAcquire  asm.AtomicOp = 0x1_0000
	atomicStoreRelease asm.AtomicOp = 0x1_1000
)
