package ctxflow

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// function is one BTF-described function in an instruction stream. CtxParam
// is the zero-based context parameter, or -1 when the prototype has none.
type function struct {
	Name     string
	Start    int
	End      int
	Linkage  btf.FuncLinkage
	CtxParam int
}

// State is the context provenance immediately before an instruction.
type State struct{ state ctxState }

// Proof describes whether a function starts with a proved program context and
// the states proved inside it. Global functions are independent BTF roots;
// static functions require every direct caller to pass the context.
type Proof struct {
	Proven bool
	Reason string
	States map[int]State
	// Callback is set when the function is a synchronous callback whose context
	// is proved through its caller's frame. Proven stays false: nothing passes it
	// the context as an argument, so a static hook on it cannot read one.
	Callback *Callback
	// Pass is set for a function other than the entry when the context can be
	// passed down to it (see Pass): the function itself first, then every
	// function between it and the entry. PassReason says why not otherwise.
	Pass       []Pass
	PassReason string
}

// functions returns the BTF function ranges and identifies parameters whose
// pointee is ctxStruct. Malformed or duplicate metadata is left for Prove to
// refuse; this function only describes ranges it can see.
func functions(insns asm.Instructions, ctxStruct btf.Type) []function {
	ctxStruct = pointee(ctxStruct)
	var out []function
	for it := insns.Iterate(); it.Next(); {
		fn := btf.FuncMetadata(it.Ins)
		if fn == nil {
			continue
		}
		f := function{Name: fn.Name, Start: int(it.Offset), Linkage: fn.Linkage, CtxParam: -1}
		if proto, ok := fn.Type.(*btf.FuncProto); ok {
			for i, param := range proto.Params {
				if sameType(pointee(param.Type), ctxStruct) {
					f.CtxParam = i
					break
				}
			}
		}
		out = append(out, f)
	}
	for i := range out {
		out[i].End = int(insns.Size() / asm.InstructionSize)
		if i+1 < len(out) {
			out[i].End = out[i+1].Start
		}
	}
	return out
}

func pointee(typ btf.Type) btf.Type {
	if typ == nil {
		return nil
	}
	typ = btf.UnderlyingType(typ)
	if ptr, ok := typ.(*btf.Pointer); ok {
		return btf.UnderlyingType(ptr.Target)
	}
	return typ
}

func sameType(a, b btf.Type) bool {
	if a == nil || b == nil {
		return false
	}
	return a == b
}

type flowProgram struct {
	insns          asm.Instructions
	funcs          []function
	at             map[int]int
	symbols        map[string]int
	starts         map[int]int
	callback       map[int]bool
	refs           map[int][]callSite
	callers        map[int][]callSite
	writeFree      map[int]bool
	fnPtrElsewhere bool
}

type callSite struct {
	caller int
	pc     int
}

// Prove establishes context provenance for each BTF function. It fails closed
// on stack arguments, indirect jumps, malformed calls and control flow outside
// the containing function, and on a callback unless proveCallback accepts it.
func Prove(insns asm.Instructions, ctxStruct btf.Type) map[int]Proof {
	p := newFlowProgram(insns, ctxStruct)
	out := make(map[int]Proof, len(p.funcs))
	if len(p.funcs) == 0 || p.funcs[0].Start != 0 {
		return out
	}

	for _, fn := range p.funcs {
		proof := Proof{States: map[int]State{}}
		switch {
		case fn.CtxParam < 0 || fn.CtxParam >= 5:
			proof.Reason = "function has no context parameter"
		case fn.Start == p.funcs[0].Start && fn.CtxParam != 0:
			proof.Reason = "entry function has no context first parameter"
		case p.callback[fn.Start]:
			proof.Reason = "function is used as a callback"
		}
		out[fn.Start] = proof
	}

	remaining := len(p.funcs)
	for progress := true; progress && remaining > 0; {
		settled := p.settleRound(out)
		progress, remaining = settled > 0, remaining-settled
	}
	p.refuseUnsettled(out)
	p.proveCallbacks(out)
	chains, why := p.passes(out)
	for start, proof := range out {
		if start != 0 {
			proof.Pass, proof.PassReason = chains[start], why[start]
			out[start] = proof
		}
	}
	return out
}

// settleRound visits the functions in order once, settling in out each open
// function whose proof no longer waits on a caller, and returns how many it
// settled. A function settled early in the round counts for its callees
// later in the same round.
func (p *flowProgram) settleRound(out map[int]Proof) int {
	settled := 0
	for i, fn := range p.funcs {
		proof := out[fn.Start]
		if proof.Proven || proof.Reason != "" {
			continue
		}
		// The verifier checks a global function independently from its
		// callers. Start it from its BTF-described context parameter just
		// like the program entry; only static functions inherit the
		// obligation that every direct caller passes context.
		if i == 0 || fn.Linkage == btf.GlobalFunc {
			states, reason := p.analyze(fn)
			proof.States, proof.Reason = states, reason
			proof.Proven = reason == ""
			out[fn.Start] = proof
			settled++
			continue
		}
		callers := p.callers[fn.Start]
		if len(callers) == 0 {
			proof.Reason = "function has no direct caller"
			out[fn.Start] = proof
			settled++
			continue
		}
		ready, bad := p.callersPassContext(fn, callers, out)
		if !ready {
			continue
		}
		if bad != "" {
			proof.Reason = bad
		} else {
			proof.States, proof.Reason = p.analyze(fn)
			proof.Proven = proof.Reason == ""
		}
		out[fn.Start] = proof
		settled++
	}
	return settled
}

// callersPassContext checks that every direct caller of the static function
// fn passes the context in fn's context parameter. ready is false while a
// caller's own proof is still open; otherwise bad names the first caller
// that does not pass the context, or is empty when all do.
func (p *flowProgram) callersPassContext(fn function, callers []callSite, out map[int]Proof) (ready bool, bad string) {
	for _, call := range callers {
		callerProof := out[p.funcs[call.caller].Start]
		if !callerProof.Proven {
			if callerProof.Reason == "" {
				return false, ""
			}
			return true, fmt.Sprintf("a caller does not pass the context (%s@%d)", p.funcs[call.caller].Name, call.pc)
		}
		state, ok := callerProof.States[call.pc]
		reg := asm.R1 + asm.Register(fn.CtxParam)
		if !ok || state.state.reg(reg).t != ctxValue {
			return true, fmt.Sprintf("a caller does not pass the context (%s@%d)", p.funcs[call.caller].Name, call.pc)
		}
	}
	return true, ""
}

// refuseUnsettled gives a reason to every function the rounds left open,
// a function waiting on a caller whose own proof never settled.
func (p *flowProgram) refuseUnsettled(out map[int]Proof) {
	for _, fn := range p.funcs {
		proof := out[fn.Start]
		if !proof.Proven && proof.Reason == "" {
			call := p.callers[fn.Start][0]
			proof.Reason = fmt.Sprintf("a caller does not pass the context (%s@%d)", p.funcs[call.caller].Name, call.pc)
			out[fn.Start] = proof
		}
	}
}

// proveCallbacks refuses each function used as a callback, attaching the
// Callback that proveCallback accepts or else its more specific reason.
func (p *flowProgram) proveCallbacks(out map[int]Proof) {
	for _, fn := range p.funcs {
		if proof := out[fn.Start]; p.callback[fn.Start] {
			proof.Reason = "function is used as a callback"
			var why string
			if proof.Callback, why = p.proveCallback(fn, out[p.funcs[0].Start]); why != "" {
				proof.Reason = why
			}
			out[fn.Start] = proof
		}
	}
}

// CallsRefusal reports why calls to name in a loaded program are not proved to
// pass the program context in R1. The target's first BTF parameter supplies the
// context type.
func CallsRefusal(insns asm.Instructions, name string) string {
	insns, known := ResolveCalls(insns)
	if !known {
		return "the kernel does not show which function every call reaches"
	}
	target, ctxStruct, found := -1, btf.Type(nil), false
	for it := insns.Iterate(); it.Next(); {
		fn := btf.FuncMetadata(it.Ins)
		if fn == nil || fn.Name != name {
			continue
		}
		if found {
			return "the target function name is ambiguous"
		}
		found, target = true, int(it.Offset)
		proto, ok := fn.Type.(*btf.FuncProto)
		if !ok || len(proto.Params) == 0 {
			return "the target has no BTF context pointer in its first parameter"
		}
		param := btf.UnderlyingType(proto.Params[0].Type)
		ptr, ok := param.(*btf.Pointer)
		if !ok || ptr.Target == nil {
			return "the target has no BTF context pointer in its first parameter"
		}
		ctxStruct = btf.UnderlyingType(ptr.Target)
	}
	if !found {
		return "the target function is absent from BTF function metadata"
	}
	proof, ok := Prove(insns, ctxStruct)[target]
	if !ok {
		return "the target function is outside the proved function graph"
	}
	if !proof.Proven {
		return proof.Reason
	}
	return ""
}

func newFlowProgram(insns asm.Instructions, ctxStruct btf.Type) *flowProgram {
	p := &flowProgram{insns: insns, funcs: functions(insns, ctxStruct), at: map[int]int{}, symbols: map[string]int{},
		starts: map[int]int{}, callback: map[int]bool{}, refs: map[int][]callSite{}, callers: map[int][]callSite{}, writeFree: map[int]bool{}}
	for i, fn := range p.funcs {
		p.starts[fn.Start] = i
	}
	for it := insns.Iterate(); it.Next(); {
		pc := int(it.Offset)
		p.at[pc] = it.Index
		if symbol := it.Ins.Symbol(); symbol != "" {
			p.symbols[symbol] = pc
		}
	}
	for i, fn := range p.funcs {
		p.writeFree[fn.Start] = p.functionWriteFree(fn)
		for pc := fn.Start; pc < fn.End; {
			idx, ok := p.at[pc]
			if !ok {
				break
			}
			ins := &insns[idx]
			if ins.IsLoadOfFunctionPointer() {
				if target, ok := p.target(pc, ins); ok {
					p.callback[target] = true
					p.refs[target] = append(p.refs[target], callSite{i, pc})
				}
				p.fnPtrElsewhere = p.fnPtrElsewhere || i > 0
			}
			if ins.IsFunctionCall() {
				if target, ok := p.target(pc, ins); ok {
					p.callers[target] = append(p.callers[target], callSite{i, pc})
				}
			}
			pc += int(ins.Size() / asm.InstructionSize)
		}
	}
	return p
}

func (p *flowProgram) target(pc int, ins *asm.Instruction) (int, bool) {
	if ref := ins.Reference(); ref != "" {
		target, ok := p.symbols[ref]
		return target, ok
	}
	rel := int(ins.Offset)
	if ins.IsFunctionCall() && ins.Offset == 0 || ins.IsLoadOfFunctionPointer() ||
		ins.OpCode.Class() == asm.Jump32Class && ins.OpCode.JumpOp() == asm.Ja {
		rel = int(int32(ins.Constant))
	}
	target := pc + 1 + rel
	_, ok := p.starts[target]
	return target, ok
}

func (p *flowProgram) functionWriteFree(fn function) bool {
	for pc := fn.Start; pc < fn.End; {
		idx, ok := p.at[pc]
		if !ok {
			return false
		}
		ins, cls := &p.insns[idx], p.insns[idx].OpCode.Class()
		if ins.OpCode.JumpOp() == asm.Call || (cls == asm.StXClass || cls == asm.StClass && ins.OpCode.Mode() != asm.AtomicMode) && ins.Dst != asm.RFP {
			return false
		}
		pc += int(ins.Size() / asm.InstructionSize)
	}
	return true
}

func (p *flowProgram) analyze(fn function) (map[int]State, string) {
	var initial ctxState
	initial.regs[asm.R1+asm.Register(fn.CtxParam)] = ctxKind{t: ctxValue}
	in, work := map[int]ctxState{fn.Start: initial}, []int{fn.Start}
	merge := func(pc int, state ctxState) {
		if old, seen := in[pc]; seen {
			if state = old.join(state); state == old {
				return
			}
		}
		in[pc] = state
		work = append(work, pc)
	}
	for len(work) != 0 {
		pc := work[len(work)-1]
		work = work[:len(work)-1]
		state := in[pc]
		idx, ok := p.at[pc]
		if !ok || pc < fn.Start || pc >= fn.End {
			return nil, "control leaves the function or lands inside an instruction"
		}
		ins := &p.insns[idx]
		if ins.OpCode.Class().IsStore() && ins.Dst == regParams {
			return nil, "function passes a stack argument through r11"
		}
		in[pc] = state
		succ, reason := p.flow(pc, ins, &state)
		if reason != "" {
			return nil, reason
		}
		for _, target := range succ {
			if target < fn.Start || target >= fn.End {
				return nil, "control leaves the function or lands inside an instruction"
			}
			merge(target, state)
		}
	}
	states := make(map[int]State, len(in))
	for pc, state := range in {
		states[pc] = State{state}
	}
	return states, ""
}

// flow applies the instruction at pc to state and returns the instructions
// control can reach next, or the reason the instruction cannot be followed.
func (p *flowProgram) flow(pc int, ins *asm.Instruction, state *ctxState) (succ []int, reason string) {
	next := pc + int(ins.Size()/asm.InstructionSize)
	op := ins.OpCode
	switch {
	case op.Class().IsJump() && op.JumpOp() == asm.Call:
		if reason = p.flowCall(pc, ins, state); reason != "" {
			return nil, reason
		}
		return []int{next}, ""
	case op.Class().IsJump() && op.JumpOp() == asm.Ja && op.Source() == asm.RegSource:
		return nil, fmt.Sprintf("the indirect jump at instruction %d is not followed", pc)
	case op.Class().IsJump() && op.JumpOp() == asm.Exit:
		return nil, ""
	case op.Class().IsJump():
		var target int
		if target, reason = p.jumpTarget(pc, ins); reason != "" {
			return nil, reason
		}
		succ = []int{target}
		if op.JumpOp() != asm.Ja {
			succ = append(succ, next)
		}
		return succ, ""
	default:
		state.step(*ins)
		return []int{next}, ""
	}
}

// flowCall applies the call at pc to state, or returns why the call cannot
// be followed.
func (p *flowProgram) flowCall(pc int, ins *asm.Instruction, state *ctxState) string {
	keep := state.regs
	callee, direct := -1, false
	if ins.IsFunctionCall() {
		callee, direct = p.target(pc, ins)
		if !direct {
			return fmt.Sprintf("the call at instruction %d does not reach a function start", pc)
		}
	}
	state.call(!direct, direct && p.writeFree[callee], p.fnPtrElsewhere)
	if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnGetSmpProcessorId) {
		for reg := asm.R1; reg <= asm.R5; reg++ {
			state.regs[reg] = joinCtx(keep[reg], ctxKind{})
		}
	}
	return ""
}

// jumpTarget returns where the jump at pc lands when taken, or why it has
// no target.
func (p *flowProgram) jumpTarget(pc int, ins *asm.Instruction) (int, string) {
	if ref := ins.Reference(); ref != "" {
		target, ok := p.symbols[ref]
		if !ok {
			return 0, fmt.Sprintf("the jump at instruction %d has no target", pc)
		}
		return target, ""
	}
	target, op := pc+1+int(ins.Offset), ins.OpCode
	if op.Class() == asm.Jump32Class && op.JumpOp() == asm.Ja {
		target = pc + 1 + int(int32(ins.Constant))
	}
	return target, ""
}

// HeldAt returns a context held in R6-R9, preferring the lowest register, or
// otherwise in the shallowest aligned 8-byte stack slot.
func HeldAt(state State) (reg asm.Register, slot int16, ok bool) {
	for reg = asm.R6; reg <= asm.R9; reg++ {
		if state.state.reg(reg).t == ctxValue {
			return reg, 0, true
		}
	}
	for i, kind := range state.state.slots {
		if kind.t == ctxValue {
			return 0, int16(-8 * (i + 1)), true
		}
	}
	return 0, 0, false
}
