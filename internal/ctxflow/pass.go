package ctxflow

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Pass says how a static function gets the program context into its own
// reserved slot: it stores Reg there on entry. If Saved, Reg is its proved
// context parameter. Otherwise every direct call to it sets Reg, an argument
// register the function never reads before writing it, to the context its
// caller keeps in its reserved slot. Start is the function's raw pc, Index its
// decoded index.
type Pass struct {
	Name  string
	Start int
	Index int
	Reg   asm.Register
	Saved bool
}

// helperArgs is the argument count of helpers 0-211, from the prototypes in
// libbpf's bpf_helper_defs.h (Linux 7.0). A helper reads only these
// registers; an unknown helper counts as reading R1-R5. bpf_trace_printk (6)
// is variadic and reads R1-R5.
var helperArgs = "0" +
	"2423050055533002131442215435333231032322103231125434424352242243254544444434141024255132244" +
	"311111155433344421553333210445113053124322221111144434233541421242020315453413231111341454" +
	"332101144533231442255333220442"

// ArgReads returns, as a bit set over R1-R5 (bit r for Rr), the argument
// registers that some path from the function starting at decoded index start
// reads before writing. A helper call reads its arguments, a kfunc call R1-R5,
// a bpf-to-bpf call what its callee reads before writing, or R1-R5 when the
// callee's BTF says it is not static: the verifier checks a global callee's
// arguments against its prototype. A call or a legacy packet load writes
// R0-R5. An atomic counts as reading R0 and its operands and writing nothing.
// It needs no other BTF, and an offline checker without function metadata
// accepts at least what it accepts here. It fails on a jump or call that does
// not resolve to an instruction.
func ArgReads(insns asm.Instructions, start int) (uint8, error) {
	return argReads(insns, start, false)
}

// CertainArgReads is ArgReads for a loaded program, erring the other way: a
// register it returns is evidence that the function's callers pass it. It
// returns those that an instruction reads and that no path to it writes before
// reading them. The verifier keeps an instruction only if it reached it, on one
// of these paths, with the register initialized. So the function got it from
// its caller, and compiled code reads such a register only as an argument.
// Without the condition on every path, a local variable would count that is set
// and used under the same condition.
//
// An instruction that exact does not know reads nothing and may write every
// register. A call that forwards a register in place reads it like any
// instruction: a helper takes all its fixed arguments, and a bpf-to-bpf callee
// those its own body certainly reads. A global callee's prototype is no
// evidence, because Clang leaves a register unset at a call when the callee
// ignores that parameter. Helper calls need their IDs, which a loaded program's
// instructions do not carry.
func CertainArgReads(insns asm.Instructions, start int) (uint8, error) {
	insns, _ = ResolveCalls(insns)
	return argReads(insns, start, true)
}

func argReads(insns asm.Instructions, start int, certain bool) (uint8, error) {
	a := argReader{certain: certain, insns: insns, pcs: make([]int, len(insns)), index: map[int]int{}, symbols: map[string]int{}, memo: map[int]uint8{}, busy: map[int]bool{}}
	pc := 0
	for i := range insns {
		a.pcs[i], a.index[pc] = pc, i
		if sym := insns[i].Symbol(); sym != "" {
			a.symbols[sym] = i
		}
		pc += int(insns[i].Size() / asm.InstructionSize)
	}
	r, err := a.reads(start)
	return r &^ 1, err
}

// argReader is the state of one argReads call: the program with its raw pcs
// and symbols, and what each function reached so far reads.
type argReader struct {
	certain bool // count only certain reads (CertainArgReads)
	insns   asm.Instructions
	pcs     []int          // raw pc of each decoded index
	index   map[int]int    // decoded index of each raw pc
	symbols map[string]int // decoded index of each symbol
	memo    map[int]uint8  // reads of each function already walked, by its start
	busy    map[int]bool   // functions being walked, to refuse recursion
}

// target returns the decoded index the jump or call at i goes to.
func (a *argReader) target(i int) (int, error) {
	ins := &a.insns[i]
	if ref := ins.Reference(); ref != "" {
		if t, ok := a.symbols[ref]; ok {
			return t, nil
		}
		return 0, fmt.Errorf("instruction %d references unknown symbol %q", i, ref)
	}
	rel := int(ins.Offset)
	// The kernel dumps a JIT-ed program's calls with the target in off.
	if ins.IsFunctionCall() && ins.Offset == 0 || ins.OpCode.Class() == asm.Jump32Class && ins.OpCode.JumpOp() == asm.Ja {
		rel = int(int32(ins.Constant))
	}
	if t, ok := a.index[a.pcs[i]+1+rel]; ok {
		return t, nil
	}
	return 0, fmt.Errorf("instruction %d targets no instruction", i)
}

// access is what the paths to an instruction did with R0-R5 before it.
type access struct {
	fresh uint8 // some path neither read nor wrote it
	lost  uint8 // some path wrote it before reading it
}

// reads returns the registers R0-R5 that some path from the function at start
// reads before writing, or those it certainly reads (see CertainArgReads).
func (a *argReader) reads(start int) (uint8, error) {
	if r, ok := a.memo[start]; ok {
		return r, nil
	}
	if a.busy[start] {
		return 0, fmt.Errorf("recursive call to instruction %d", start)
	}
	a.busy[start] = true
	defer delete(a.busy, start)
	before, uses, work := map[int]access{start: {fresh: 0b111111}}, map[int]uint8{}, []int{start}
	lost := uint8(0) // at a jump that may lead to any instruction
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		if i < 0 || i >= len(a.insns) {
			return 0, fmt.Errorf("control leaves the program at %d", i)
		}
		s := before[i]
		if op := a.insns[i].OpCode; a.certain && op.Class().IsJump() && op.JumpOp() != asm.Call && !exact(&a.insns[i]) {
			lost |= s.fresh | s.lost
			continue
		}
		use, def, err := a.operandsAt(i)
		if err != nil {
			return 0, err
		}
		uses[i] = use
		s.fresh &^= use
		s.lost |= s.fresh & def
		s.fresh &^= def
		succ, err := a.successors(i)
		if err != nil {
			return 0, err
		}
		for _, n := range succ {
			old, seen := before[n]
			if both := (access{old.fresh | s.fresh, old.lost | s.lost}); !seen || both != old {
				before[n] = both
				work = append(work, n)
			}
		}
	}
	out := uint8(0)
	for i, use := range uses {
		if a.certain {
			out |= use &^ (before[i].lost | lost)
		} else {
			out |= use & before[i].fresh
		}
	}
	a.memo[start] = out
	return out, nil
}

// operandsAt returns the registers R0-R5 the instruction at i reads and writes
// (see operands), with a bpf-to-bpf call's reads taken from its callee.
func (a *argReader) operandsAt(i int) (use, def uint8, err error) {
	ins := &a.insns[i]
	if a.certain && !exact(ins) {
		return 0, 0b111111, nil
	}
	use, def = operands(ins, a.certain)
	if !ins.IsFunctionCall() {
		return use, def, nil
	}
	t, err := a.target(i)
	if err != nil {
		return 0, 0, err
	}
	if fn := btf.FuncMetadata(&a.insns[t]); !a.certain && fn != nil && fn.Linkage != btf.StaticFunc {
		return 0b111110, def, nil
	}
	use, err = a.reads(t)
	return use, def, err
}

// successors returns the instructions control may reach from the one at i: a
// jump's target first, then the next instruction unless the jump always
// leaves; none after an exit.
func (a *argReader) successors(i int) ([]int, error) {
	op := a.insns[i].OpCode
	switch {
	case op.Class().IsJump() && op.JumpOp() == asm.Exit:
		return nil, nil
	case op.Class().IsJump() && op.JumpOp() != asm.Call:
		t, err := a.target(i)
		if err != nil {
			return nil, err
		}
		if op.JumpOp() != asm.Ja {
			return []int{t, i + 1}, nil
		}
		return []int{t}, nil
	}
	return []int{i + 1}, nil
}

const (
	loadAcquire  = asm.AtomicOp(0x100 << 8)
	storeRelease = asm.AtomicOp(0x110 << 8)
)

// exact reports whether operands knows precisely which of R1-R5 ins reads and
// writes. It lists what is known, so an instruction or a variant that a later
// kernel adds is not exact.
func exact(ins *asm.Instruction) bool {
	op := ins.OpCode
	switch cls := op.Class(); {
	case cls.IsALU():
		// An offset left after decoding selects an unknown variant, except -1:
		// the verifier's move that adds the CPU's per-CPU offset.
		return op.ALUOp()&0xf0 <= asm.Swap && (ins.Offset == 0 || ins.Offset == -1 && op == asm.Mov.Op(asm.RegSource))
	case cls == asm.LdClass:
		return op == asm.LoadImmOp(asm.DWord)
	case cls == asm.LdXClass:
		return op.Mode() == asm.MemMode || op.Mode() == asm.MemSXMode
	case cls == asm.StXClass && op.Mode() == asm.AtomicMode:
		switch op.AtomicOp() {
		case asm.AddAtomic, asm.AndAtomic, asm.OrAtomic, asm.XorAtomic, asm.FetchAdd, asm.FetchAnd, asm.FetchOr, asm.FetchXor,
			asm.Xchg, asm.CmpXchg, loadAcquire, storeRelease:
			return ins.Constant&^0x1ff == 0 // the bits AtomicOp holds
		}
		return false
	case cls.IsStore():
		return op.Mode() == asm.MemMode
	case (op.JumpOp() == asm.Ja || op.JumpOp() == asm.Call) && op.Source() == asm.RegSource:
		return false // through a register
	case ins.IsBuiltinCall():
		return ins.Constant > 0 && ins.Constant < int64(len(helperArgs)) && ins.Constant != int64(asm.FnTracePrintk)
	case op.JumpOp() == asm.Call:
		return ins.IsFunctionCall()
	}
	return op.JumpOp() <= asm.JSLE
}

// operands returns the registers R0-R5 an instruction reads and writes,
// reading more and writing fewer when unsure. A bpf-to-bpf call's reads come
// from its callee (see ArgReads). A sign-extending move and a load-acquire only
// write Dst, but they count as reading it unless certain: injectcheck counts
// them so and would reject a context passed in that register.
func operands(ins *asm.Instruction, certain bool) (use, def uint8) {
	bit := func(r asm.Register) uint8 {
		if r <= asm.R5 {
			return 1 << r
		}
		return 0
	}
	const args = 0b111110
	op := ins.OpCode
	src := op.Source() == asm.RegSource
	switch cls := op.Class(); {
	case cls.IsALU():
		switch op.ALUOp() {
		case asm.Mov:
		case asm.MovSX8, asm.MovSX16, asm.MovSX32:
			if !certain {
				use = bit(ins.Dst)
			}
		case asm.Neg, asm.Swap:
			src = false
			use = bit(ins.Dst)
		default:
			use = bit(ins.Dst)
		}
		if src {
			use |= bit(ins.Src)
		}
		return use, bit(ins.Dst)
	case cls == asm.LdXClass:
		return bit(ins.Src), bit(ins.Dst)
	case cls == asm.LdClass && op == asm.LoadImmOp(asm.DWord):
		return 0, bit(ins.Dst)
	case cls == asm.LdClass:
		return bit(ins.Src) | args, 0b111111
	case cls == asm.StClass:
		return bit(ins.Dst), 0
	case cls == asm.StXClass && op.Mode() == asm.MemMode:
		return bit(ins.Dst) | bit(ins.Src), 0
	case certain && op.AtomicOp() == loadAcquire:
		return bit(ins.Src), bit(ins.Dst)
	case cls == asm.StXClass:
		return bit(ins.Dst) | bit(ins.Src) | 1, 0
	case op.JumpOp() == asm.Exit:
		return 1, 0
	case op.JumpOp() == asm.Call:
		use = args
		if ins.IsBuiltinCall() && ins.Constant >= 0 && ins.Constant < int64(len(helperArgs)) {
			use = uint8(1<<(helperArgs[ins.Constant]-'0'+1)-1) &^ 1
		}
		return use, 0b111111
	case op.JumpOp() == asm.Ja:
		return 0, 0
	case cls.IsJump():
		use = bit(ins.Dst)
		if src {
			use |= bit(ins.Src)
		}
		return use, 0
	}
	return 0b111111, 0
}

// FreeArg returns the highest argument register in R1-R5 not in reads, or 0.
func FreeArg(reads uint8) asm.Register {
	for r := asm.R5; r >= asm.R1; r-- {
		if reads&(1<<r) == 0 {
			return r
		}
	}
	return 0
}

// passes returns, for each function but the entry, the functions that pass the
// context down to it: itself first, then every function on a call chain from
// the entry up to one that saves its proved context parameter, each once.
// Otherwise it gives the reason the function cannot get the context passed.
func (p *flowProgram) passes(proofs map[int]Proof) (map[int][]Pass, map[int]string) {
	out, why, busy := map[int][]Pass{}, map[int]string{}, map[int]bool{}
	var resolve func(fn function) ([]Pass, string)
	resolve = func(fn function) ([]Pass, string) {
		if chain, ok := out[fn.Start]; ok {
			return chain, ""
		}
		if reason, ok := why[fn.Start]; ok {
			return nil, reason
		}
		if busy[fn.Start] {
			return nil, "ctx pass: the function is reached recursively"
		}
		busy[fn.Start] = true
		chain, reason := p.pass(fn, proofs[fn.Start].Proven, resolve)
		delete(busy, fn.Start)
		if reason != "" {
			why[fn.Start] = reason
		} else {
			out[fn.Start] = chain
		}
		return chain, reason
	}
	for _, fn := range p.funcs[1:] {
		resolve(fn)
	}
	return out, why
}

func (p *flowProgram) pass(fn function, proven bool, resolve func(function) ([]Pass, string)) ([]Pass, string) {
	switch {
	case fn.Linkage != btf.StaticFunc:
		return nil, "ctx pass: not a static function"
	case p.callback[fn.Start]:
		return nil, "ctx pass: the function is used as a callback"
	case proven:
		return []Pass{{Name: fn.Name, Start: fn.Start, Index: p.at[fn.Start], Reg: asm.R1 + asm.Register(fn.CtxParam), Saved: true}}, ""
	case len(p.callers[fn.Start]) == 0:
		return nil, "ctx pass: the function has no direct caller"
	}
	reads, err := ArgReads(p.insns, p.at[fn.Start])
	if err != nil {
		return nil, "ctx pass: " + err.Error()
	}
	reg := FreeArg(reads)
	if reg == 0 {
		return nil, "ctx pass: every argument register is read before written"
	}
	chain, seen := []Pass{{Name: fn.Name, Start: fn.Start, Index: p.at[fn.Start], Reg: reg}}, map[int]bool{fn.Start: true}
	for _, call := range p.callers[fn.Start] {
		if call.caller == 0 {
			continue
		}
		caller := p.funcs[call.caller]
		up, why := resolve(caller)
		if why != "" {
			return nil, fmt.Sprintf("ctx pass: a caller cannot pass the context (%s@%d)", caller.Name, call.pc)
		}
		for _, pass := range up {
			if !seen[pass.Start] {
				seen[pass.Start] = true
				chain = append(chain, pass)
			}
		}
	}
	return chain, ""
}
