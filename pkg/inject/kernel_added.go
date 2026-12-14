package inject

import (
	"maps"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// uncloneReason says why kernelAddedCalls lists bpf_skb_pull_data.
const uncloneReason = "not hookable, added by the kernel at load: the verifier puts bpf_skb_pull_data(skb, 0) in front of a tc program " +
	"that writes packet data directly, as this one may, and it runs when the skb is cloned"

// kernelAddedCalls lists, without a site, each Calls name that the kernel
// may also call from instructions it adds to this program at load, after the
// rewrite: no hook can follow such a call. For sched_cls, sched_act,
// lwt_xmit, and sk_skb, the verifier adds bpf_unclone_prologue
// (net/core/filter.c) for direct packet writes; it calls bpf_skb_pull_data
// only for a cloned skb. Checked on 6.12 and 7.0.
func kernelAddedCalls(insns asm.Instructions, typ ebpf.ProgramType, req LookupRequest) ([]LookupSite, error) {
	if typ != ebpf.SchedCLS && typ != ebpf.SchedACT && typ != ebpf.LWTXmit && typ != ebpf.SkSKB || !slices.Contains(req.Calls, "bpf_skb_pull_data") {
		return nil, nil
	}
	if writes, err := writesPacket(insns, req.Kernel, req.Modules); !writes || err != nil {
		return nil, err
	}
	return []LookupSite{{Call: "bpf_skb_pull_data", Reason: uncloneReason, KernelAdded: true}}, nil
}

// What a register or stack slot may hold, for writesPacket.
const (
	holdsCtx uint8 = 1 << iota
	holdsPacket
	holdsStack
)

// packetValue follows pointer kinds and, when known, a stack frame and offset.
// stackKind is shared with the read-only pointer analysis.
type packetValue struct {
	kind  uint8
	stack stackKind
	frame int
	off   int64
}

func joinPacket(a, b packetValue) packetValue {
	if a == (packetValue{}) {
		return b
	}
	if b == (packetValue{}) {
		return a
	}
	out := a
	out.kind |= b.kind
	if a.stack != b.stack || a.frame != b.frame || a.off != b.off {
		out.stack, out.frame, out.off = notStack, 0, 0
		if out.kind&holdsStack != 0 {
			out.stack = stackUnknown
		}
	}
	return out
}

type packetSlot struct {
	frame int
	off   int64
}

// packetState is the state before one instruction, with exact local spills.
type packetState struct {
	regs  [asm.R10 + 1]packetValue
	slots map[int64]packetValue
}

func (s packetState) join(o packetState) packetState {
	out := packetState{slots: maps.Clone(s.slots)}
	for r := range s.regs {
		out.regs[r] = joinPacket(s.regs[r], o.regs[r])
	}
	for off, k := range o.slots {
		if out.slots == nil {
			out.slots = map[int64]packetValue{}
		}
		out.slots[off] = joinPacket(out.slots[off], k)
	}
	return out
}

// writesPacket reports whether a tc program may write packet data directly,
// which makes the verifier set seen_direct_write (may_access_direct_pkt_data
// in kernel/bpf/verifier.c): a store through a pointer derived from the
// context's data or data_meta, or a call of bpf_dynptr_slice_rdwr. Both
// successors of every conditional jump count. Pointers follow moves, additions,
// spills to R10 and stack aliases, bpf-to-bpf arguments and results, and callback inputs.
// Constant stack offsets retain their frame through aliases and call arguments.
// Cross-frame slots have per-slot summaries; unknown targets share a summary.
func writesPacket(insns asm.Instructions, kernel *btf.Spec, modules map[int16]*btf.Spec) (bool, error) {
	flow, err := newPacketFlow(insns, kernel, modules)
	if err != nil {
		return false, err
	}
	for {
		oldSpilled, oldAliasedStores := flow.spilled, flow.aliasedStores
		oldSlots, oldCrossStores := maps.Clone(flow.slots), maps.Clone(flow.crossStores)
		if writes, err := flow.runPass(); writes || err != nil {
			return writes, err
		}
		delete(flow.found, 0)
		if maps.Equal(flow.found, flow.rets) && flow.spilled == oldSpilled && flow.aliasedStores == oldAliasedStores && maps.Equal(flow.slots, oldSlots) && maps.Equal(flow.crossStores, oldCrossStores) {
			return false, nil
		}
		flow.rets = flow.found
	}
}

// packetFlow is the state of writesPacket: where the program's instructions
// and functions are, the summaries that carry over from one pass to the next,
// and the worklist of the pass that runs.
type packetFlow struct {
	insns   asm.Instructions
	kernel  *btf.Spec
	modules map[int16]*btf.Spec

	indices   map[int]int
	funcOf    map[int]int // pc to the pc of its function's first instruction
	symbols   map[string]int
	starts    []int
	callbacks []int // address-taken functions, in ascending order

	// Summaries grow across passes, including stores into a caller's frame.
	rets                   map[int]packetValue
	slots, crossStores     map[packetSlot]packetValue
	spilled, aliasedStores packetValue

	// The pass that runs: the state before each pc it has reached, the pcs
	// it has yet to run, and what each function's exits return.
	before map[int]packetState
	work   []int
	found  map[int]packetValue
}

// newPacketFlow indexes the instructions, functions and symbols of insns and
// starts with empty summaries.
func newPacketFlow(insns asm.Instructions, kernel *btf.Spec, modules map[int16]*btf.Spec) (*packetFlow, error) {
	f := &packetFlow{
		insns: insns, kernel: kernel, modules: modules,
		indices: map[int]int{}, funcOf: map[int]int{}, symbols: map[string]int{},
		rets: map[int]packetValue{}, slots: map[packetSlot]packetValue{}, crossStores: map[packetSlot]packetValue{},
	}
	it := insns.Iterate()
	for it.Next() {
		pc := int(it.Offset)
		if btf.FuncMetadata(it.Ins) != nil || pc == 0 {
			f.starts = append(f.starts, pc)
		}
		if sym := it.Ins.Symbol(); sym != "" {
			f.symbols[sym] = pc
		}
		f.indices[pc], f.funcOf[pc] = it.Index, f.starts[len(f.starts)-1]
	}
	// Resolve address-taken functions for helper and kfunc callbacks, in
	// program order: the refusal is that of the first load that has one.
	taken := map[int]bool{}
	for it = insns.Iterate(); it.Next(); {
		if it.Ins.IsLoadOfFunctionPointer() {
			target, _, _, err := relocTarget(it.Ins, int(it.Offset), f.indices, insns)
			if err != nil {
				return nil, err
			}
			taken[target] = true
		}
	}
	f.callbacks = slices.Sorted(maps.Keys(taken))
	return f, nil
}

// packetFramePointer is R10 in the function that starts at frame.
func packetFramePointer(frame int) packetValue {
	return packetValue{kind: holdsStack, stack: stackKnown, frame: frame}
}

// reach joins s into the state before pc, and queues pc when that adds to it.
func (f *packetFlow) reach(pc int, s packetState) {
	if _, ok := f.indices[pc]; !ok {
		return
	}
	if old, seen := f.before[pc]; seen {
		if s = old.join(s); s.regs == old.regs && maps.Equal(s.slots, old.slots) {
			return
		}
	}
	f.before[pc] = s
	f.work = append(f.work, pc)
}

// runPass runs every function from its start, under the summaries of the
// passes before, until no state before an instruction grows. It reports a
// direct packet write as soon as it meets one, and leaves in found what the
// functions return.
func (f *packetFlow) runPass() (bool, error) {
	f.before, f.work = map[int]packetState{}, nil
	// Callers and helper arguments add inputs to these initial states.
	for _, start := range f.starts {
		s := packetState{}
		s.regs[asm.R10] = packetFramePointer(start)
		if start == 0 {
			s.regs[asm.R1] = packetValue{kind: holdsCtx}
		}
		f.reach(start, s)
	}
	f.found = map[int]packetValue{}
	for len(f.work) > 0 {
		pc := f.work[len(f.work)-1]
		f.work = f.work[:len(f.work)-1]
		st := f.stepAt(pc)
		if writes, err := st.run(); writes || err != nil {
			return writes, err
		}
	}
	return false, nil
}

// packetStep is one instruction of a pass: ins at pc, in the function that
// starts at frame, with the state before it in s and next the pc after it.
type packetStep struct {
	flow  *packetFlow
	pc    int
	frame int
	next  int
	ins   *asm.Instruction
	s     packetState
}

// stepAt takes the instruction at pc with its own copy of the state before it.
func (f *packetFlow) stepAt(pc int) packetStep {
	ins := &f.insns[f.indices[pc]]
	s := f.before[pc]
	s.regs[asm.R10] = packetFramePointer(f.funcOf[pc])
	s.slots = maps.Clone(s.slots)
	next := pc + int(ins.Size()/asm.InstructionSize)
	return packetStep{flow: f, pc: pc, frame: f.funcOf[pc], next: next, ins: ins, s: s}
}

// run applies the instruction to its state and passes the result on to the
// instructions that may follow. It reports whether the instruction may write
// packet data directly.
func (st *packetStep) run() (bool, error) {
	f, ins, s := st.flow, st.ins, &st.s
	op, class := ins.OpCode, ins.OpCode.Class()
	switch {
	case op.JumpOp() == asm.Exit:
		f.found[st.frame] = joinPacket(f.found[st.frame], s.regs[asm.R0])
		return false, nil
	case ins.IsKfuncCall():
		if _, name, named := callee(ins, f.kernel, f.modules); name == "bpf_dynptr_slice_rdwr" || !named && ins.Offset == 0 {
			return true, nil
		}
		fallthrough
	case ins.IsBuiltinCall():
		st.callHelper()
		return false, nil
	case ins.IsFunctionCall():
		st.callFunction()
		return false, nil
	case class == asm.StXClass && op.AtomicOp() == atomicLoadAcquire:
		s.regs[ins.Dst] = st.load(ins.Src)
	case class == asm.StXClass && op.Mode() == asm.AtomicMode && op.AtomicOp() != atomicStoreRelease:
		st.fetch()
	case class.IsStore():
		if s.regs[ins.Dst].kind&holdsPacket != 0 && ins.OpCode.Mode() == asm.MemMode {
			return true, nil
		}
		st.store(st.storedValue())
	case class.IsLoad():
		if class == asm.LdXClass {
			s.regs[ins.Dst] = st.load(ins.Src)
		} else {
			s.regs[ins.Dst] = packetValue{}
		}
	case class == asm.ALU64Class:
		st.alu64()
	case class == asm.ALUClass:
		s.regs[ins.Dst] = packetValue{}
	}
	if !class.IsJump() {
		f.reach(st.next, *s)
		return false, nil
	}
	return false, st.branch()
}

// branch passes the state on to both successors of a jump: its target, and
// unless it always jumps, the instruction after it.
func (st *packetStep) branch() error {
	f, ins := st.flow, st.ins
	target, relative, _, err := relocTarget(ins, st.pc, f.indices, f.insns)
	if err != nil {
		return err
	}
	if relative {
		f.reach(target, st.s)
	}
	if ins.OpCode.JumpOp() != asm.Ja {
		f.reach(st.next, st.s)
	}
	return nil
}

// load is what a load through base may yield: a packet pointer from the
// context's data or data_meta, and what a stack slot may hold.
func (st *packetStep) load(base asm.Register) packetValue {
	const skbData, skbDataMeta = 76, 140 // offsets in struct __sk_buff
	f, ins := st.flow, st.ins
	var value packetValue
	p := st.s.regs[base]
	if p.kind&holdsCtx != 0 && (ins.Offset == skbData || ins.Offset == skbDataMeta) {
		value.kind |= holdsPacket
	}
	if ins.OpCode.Size() == asm.DWord && p.kind&holdsStack != 0 {
		switch p.stack {
		case stackKnown:
			slot := packetSlot{p.frame, p.off + int64(ins.Offset)}
			k := f.slots[slot]
			if p.frame == st.frame {
				k = joinPacket(st.s.slots[slot.off], f.crossStores[slot])
			}
			value = joinPacket(value, joinPacket(k, f.aliasedStores))
		case stackUnknown:
			value = joinPacket(value, f.spilled)
		}
	}
	return value
}

// storedValue is what a store instruction may spill: the source register of a
// 64-bit register store, and nothing otherwise.
func (st *packetStep) storedValue() packetValue {
	ins, op := st.ins, st.ins.OpCode
	value := packetValue{}
	if op.Class() == asm.StXClass && (op.Mode() == asm.MemMode || op.AtomicOp() == atomicStoreRelease) && op.Size() == asm.DWord {
		value = st.s.regs[ins.Src]
	}
	return value
}

// store records value in the summaries of the stack slot the instruction's
// destination may point to, and in this frame's own slots.
func (st *packetStep) store(value packetValue) {
	f, ins := st.flow, st.ins
	p := st.s.regs[ins.Dst]
	if p.kind&holdsStack == 0 {
		return
	}
	f.spilled = joinPacket(f.spilled, value)
	if p.stack != stackKnown {
		f.aliasedStores = joinPacket(f.aliasedStores, value)
		return
	}
	off := p.off + int64(ins.Offset)
	if p.frame == st.frame {
		st.storeLocal(off, value)
	}
	if value != (packetValue{}) && off%8 == 0 {
		slot := packetSlot{p.frame, off}
		f.slots[slot] = joinPacket(f.slots[slot], value)
		if p.frame != st.frame {
			f.crossStores[slot] = joinPacket(f.crossStores[slot], value)
		}
	}
}

// storeLocal records a store of value at off of this frame in the exact local
// spills.
func (st *packetStep) storeLocal(off int64, value packetValue) {
	ins, s := st.ins, &st.s
	// Only R10 certainly targets this slot; aliases may also hold untracked pointers.
	if ins.Dst == asm.R10 {
		for slot := off &^ 7; slot < off+int64(ins.OpCode.Size().Sizeof()); slot += 8 {
			delete(s.slots, slot)
		}
	}
	if value != (packetValue{}) && off%8 == 0 {
		if s.slots == nil {
			s.slots = map[int64]packetValue{}
		}
		s.slots[off] = joinPacket(s.slots[off], value)
	}
}

// fetch applies an atomic operation that reads its slot back.
func (st *packetStep) fetch() {
	ins, s := st.ins, &st.s
	// A fetch returns the old slot value, including spilled pointers.
	old := st.load(ins.Dst)
	st.store(packetValue{})
	switch atomic := ins.OpCode.AtomicOp(); {
	case atomic == asm.CmpXchg:
		s.regs[asm.R0] = old
	case atomic&atomicFetch != 0:
		s.regs[ins.Src] = old
	}
}

// alu64 applies a 64-bit operation: a move copies what its source holds, an
// addition or a subtraction keeps a pointer, and anything else leaves a scalar.
func (st *packetStep) alu64() {
	ins, s := st.ins, &st.s
	op := ins.OpCode
	switch src := (packetValue{}); op.ALUOp() {
	case asm.Mov:
		if op.Source() == asm.RegSource {
			src = s.regs[ins.Src]
		}
		s.regs[ins.Dst] = src
	case asm.Add, asm.Sub:
		if op.ALUOp() == asm.Add && op.Source() == asm.RegSource {
			src = s.regs[ins.Src]
		}
		p := joinPacket(s.regs[ins.Dst], src)
		switch {
		case p.stack == stackKnown && op.Source() == asm.ImmSource:
			if op.ALUOp() == asm.Add {
				p.off += ins.Constant
			} else {
				p.off -= ins.Constant
			}
		case p.kind&holdsStack != 0:
			p.stack, p.frame, p.off = stackUnknown, 0, 0
		}
		s.regs[ins.Dst] = p
	default:
		s.regs[ins.Dst] = packetValue{}
	}
}

// callHelper passes the arguments of a helper or kfunc call on to every
// callback, and goes on after the call with the registers it clobbers cleared.
func (st *packetStep) callHelper() {
	f, s := st.flow, &st.s
	// Callback signatures differ: any helper argument may reach any
	// callback parameter, including a pointer to a caller's stack.
	var input packetValue
	for _, k := range s.regs[asm.R1 : asm.R5+1] {
		input = joinPacket(input, k)
	}
	// The worklist is a stack, so the callback at the lowest pc, queued last,
	// runs first: which refusal or write ends the pass must not vary by run.
	for _, target := range slices.Backward(f.callbacks) {
		args := packetState{}
		for r := asm.R1; r <= asm.R5; r++ {
			args.regs[r] = input
		}
		args.regs[asm.R10] = packetFramePointer(target)
		f.reach(target, args)
	}
	clear(s.regs[asm.R0 : asm.R5+1])
	f.reach(st.next, *s)
}

// callFunction passes the arguments of a bpf-to-bpf call on to its target, and
// goes on after the call with what the target returned in the passes before.
// The result of a target that is not in the program may hold anything.
func (st *packetStep) callFunction() {
	f, ins, s := st.flow, st.ins, &st.s
	target, ok := f.symbols[ins.Reference()]
	if ins.Reference() == "" {
		_, ok = f.indices[st.pc+1+int(ins.Constant)]
		target = st.pc + 1 + int(ins.Constant)
	}
	r0 := packetValue{kind: holdsCtx | holdsPacket | holdsStack, stack: stackUnknown}
	if ok {
		args := packetState{}
		args.regs[asm.R10] = packetFramePointer(target)
		copy(args.regs[asm.R1:asm.R5+1], s.regs[asm.R1:asm.R5+1])
		f.reach(target, args)
		r0 = f.rets[target]
	}
	clear(s.regs[asm.R0 : asm.R5+1])
	s.regs[asm.R0] = r0
	f.reach(st.next, *s)
}
