package injectcheck

import (
	"maps"

	"github.com/cilium/ebpf/asm"
)

type value struct {
	id    int
	ptr   int
	frame bool
}
type cell struct {
	v     value
	width int
}
type state struct {
	regs  [11]value
	stack map[int]cell
	calls int
	when  TargetWhen
}

func initial() state {
	s := state{stack: map[int]cell{}, when: TargetAny}
	for r := range s.regs {
		s.regs[r] = value{id: r + 1}
	}
	s.regs[10] = value{id: idFrame, frame: true}
	return s
}
func (s state) clone() state { s.stack = maps.Clone(s.stack); return s }
func (s *state) store(at, width int, v value) {
	for k, c := range s.stack {
		if k < at+width && at < k+c.width {
			delete(s.stack, k)
		}
	}
	s.stack[at] = cell{v, width}
}
func width(ins asm.Instruction) int { return int(ins.OpCode.Size().Sizeof()) }

// checkAfter checks is, the postlude inserted after the helper or call at
// site: its framing and structure first, then every path through it, from
// the state the prelude before leaves.
func checkAfter(site int, helper asm.Instruction, before, is, out asm.Instructions, pcs []int, idx map[int]int, js []int, hooks map[int]bool, targets targetBindings, f int, entryCtx bool, ctx *CtxSource) error {
	p := &postlude{
		site: site, helper: helper, is: is, f: f,
		out: out, pcs: pcs, idx: idx, js: js, hooks: hooks, targets: targets,
		isLookup: helperID(helper) == asm.FnMapLookupElem || helperID(helper) == asm.FnMapLookupPercpuElem,
		tail:     helperID(helper) == asm.FnTailCall,
		call:     targets.callAt(site) != nil,
	}
	if len(is) == 0 {
		return reject(PostludeMissing, "missing helper observation postlude")
	}
	// Helper postludes assume verifier-accepted originals: R1-R5 are unreadable after a helper,
	// and RET_VOID tail-call failure also leaves R0 unreadable. P2-P5 may
	// clobber these registers even when syntactic liveness includes infeasible
	// paths. R0 is restored for other helpers; P6 still needs liveness because
	// its load does not invalidate caller-saved registers.
	if !p.tail {
		if err := p.checkSaveRestore(); err != nil {
			return err
		}
	}
	if err := p.checkStructure(); err != nil {
		return err
	}
	return p.walk(0, p.start(before, entryCtx, ctx))
}

// postlude is the check of one site's postlude: the site and its inserted
// instructions, what resolves their calls, and the steps walked so far.
type postlude struct {
	site   int
	helper asm.Instruction
	is     asm.Instructions
	f      int // the frame floor the inserted slots are relative to

	// hookCall resolves the call is[i] as out[js[i]].
	out     asm.Instructions
	pcs     []int
	idx     map[int]int
	js      []int
	hooks   map[int]bool
	targets targetBindings

	isLookup bool // the helper is a map lookup, per-CPU or not
	tail     bool // the helper is a tail call
	// A call site's postlude has no branch and saves R0 first.
	call bool

	visits int // steps walked, over all paths
}

// checkSaveRestore checks that the postlude of a helper other than a tail
// call saves R0 in the result slot and ends by restoring it.
func (p *postlude) checkSaveRestore() error {
	is, f := p.is, p.f
	// P2/P3 save the result once, optionally after loading saved flags.
	save := 0
	if !p.call && is[0].OpCode.Class() == asm.LdXClass {
		save = 1
	}
	if len(is) <= save+1 || !same(is[save], asm.StoreMem(asm.RFP, int16(f+slotResult), asm.R0, asm.DWord)) || !same(is[len(is)-1], asm.LoadMem(asm.R0, asm.RFP, int16(f+slotResult), asm.DWord)) {
		return reject(ResultSaveRestore, "missing full-width R0 save/restore")
	}
	return nil
}

// checkStructure checks how many calls and branches the postlude has: a
// lookup's result guard, at most one jump and one or two calls, or another
// helper's one call and at most one guard, none after a tail call or at a
// call site.
func (p *postlude) checkStructure() error {
	is := p.is
	branches, calls, conditions := 0, 0, 0
	for _, ins := range is {
		if ins.IsFunctionCall() {
			calls++
		}
		if ins.OpCode.Class().IsJump() && !ins.IsFunctionCall() {
			branches++
			if ins.OpCode.JumpOp() != asm.Ja {
				conditions++
			}
		}
	}
	if p.isLookup {
		if calls < 1 || calls > 2 || conditions != 1 || branches > 2 || len(is) < 2 || (is[1].OpCode.JumpOp() != asm.JEq && is[1].OpCode.JumpOp() != asm.JNE) {
			return reject(LookupStructure, "not a lookup branch/call structure")
		}
	} else if calls != 1 || branches > 1 || conditions != branches || (p.tail || p.call) && branches != 0 {
		return reject(HelperStructure, "not a non-lookup helper branch/call structure")
	}
	return nil
}

// start is the state the postlude starts in: the context where the site
// keeps it, the spills and loads of the prelude before, and the helper's
// result in R0 with R1-R5 unreadable.
func (p *postlude) start(before asm.Instructions, entryCtx bool, ctx *CtxSource) state {
	f := p.f
	s := initial()
	if entryCtx {
		s.stack[f+slotContext] = cell{value{id: idContext}, 8}
	}
	if ctx != nil {
		if ctx.Reg != 0 {
			s.regs[ctx.Reg] = value{id: idContext}
		} else {
			s.stack[int(ctx.Slot)] = cell{value{id: idContext}, 8}
		}
	}
	for _, ins := range before {
		if ins.OpCode.Class() == asm.LdXClass {
			cell := s.stack[int(ins.Offset)]
			s.regs[ins.Dst] = cell.v
		} else {
			s.store(int(ins.Offset), 8, s.regs[ins.Src])
		}
	}
	s.regs[0] = value{id: idResult}
	for r := 1; r <= 5; r++ {
		s.regs[r] = value{}
	}
	if p.tail {
		s.regs[0] = value{}
	}
	return s
}

// walk checks every path from postlude instruction i in state s: it applies
// the instruction to s and walks on, down both arms of a result guard.
func (p *postlude) walk(i int, s state) error {
	p.visits++
	if p.visits > postludeBudget {
		return reject(PathBudget, "postlude path budget exceeded")
	}
	if i == len(p.is) {
		return p.end(s)
	}
	ins := p.is[i]
	cl := ins.OpCode.Class()
	if ins.Dst > asm.RFP || ins.Src > asm.RFP {
		return reject(RegisterInvalid, "invalid register")
	}
	var err error
	switch {
	case cl == asm.StXClass && ins.OpCode.Mode() == asm.MemMode:
		err = p.stepStore(i, &s)
	case cl == asm.LdXClass && ins.OpCode.Mode() == asm.MemMode:
		err = p.stepLoad(i, &s)
	case cl == asm.ALUClass || cl == asm.ALU64Class:
		err = p.stepALU(i, &s)
	case ins.IsFunctionCall():
		err = p.stepCall(i, &s)
	case cl.IsJump() && ins.OpCode.JumpOp() != asm.Call && ins.OpCode.JumpOp() != asm.Exit:
		return p.branch(i, s)
	default:
		return reject(PostludeInstruction, "instruction outside helper observation: %v", ins)
	}
	if err != nil {
		return err
	}
	return p.walk(i+1, s)
}

// end checks the state s a path leaves the postlude in: the hook planned
// for its result arm was called and, unless the helper is a tail call, R0
// holds the helper's result again.
func (p *postlude) end(s state) error {
	if s.calls == 0 && p.targets.planned(p.site, s.when, p.isLookup) {
		return reject(CallTarget, "site %d planned %s hook is not called", p.site, s.when)
	}
	if !p.tail && s.regs[0].id != idResult {
		return reject(ResultPath, "R0 not restored on every path")
	}
	return nil
}

// read checks that postlude instruction i may read r: a register the
// helper observation uses, holding a value on this path.
func (s *state) read(r asm.Register, i int) error {
	if r > asm.R5 && r != asm.RFP {
		return reject(RegisterRead, "inserted read of R%d outside helper observation", r)
	}
	if s.regs[r].id == idUndefined {
		return reject(RegisterUndefined, "read of undefined R%d at postlude %d", r, i)
	}
	return nil
}

// stepStore applies the store at i: the result spill that opens the
// postlude, or the second half of a lookup value copy.
func (p *postlude) stepStore(i int, s *state) error {
	is, f := p.is, p.f
	ins := is[i]
	at, w := int(ins.Offset), width(ins)
	if ins.Dst != asm.RFP || at < stackBottom || at+w > f {
		return reject(StoreBounds, "inserted store outside reserved frame")
	}
	if err := s.read(ins.Src, i); err != nil {
		return err
	}
	result := at == f+slotResult && ins.Src == asm.R0 && w == 8 && (i == 0 || i == 1 && is[0].OpCode.Class() == asm.LdXClass)
	copyPair := p.isLookup && s.calls == 0 && i > 0 && ins.Src == asm.R1 && at+w <= f+slotMap && same(is[i-1], asm.LoadMem(asm.R1, asm.R0, is[i-1].Offset, ins.OpCode.Size())) && is[i-1].Offset >= 0
	if !result && !copyPair {
		return reject(StoreShape, "store is not result spill or lookup value copy")
	}
	s.store(at, w, s.regs[ins.Src])
	return nil
}

// stepLoad applies the load at i: of a spill, into R1-R5 or as the final
// restore of R0, or the first half of a lookup value copy.
func (p *postlude) stepLoad(i int, s *state) error {
	is := p.is
	ins := is[i]
	if ins.Dst > asm.R5 {
		return reject(LoadClobber, "inserted load clobbers R%d", ins.Dst)
	}
	if ins.Dst == asm.R0 && i != len(is)-1 {
		return reject(ResultLoad, "R0 load outside final restore")
	}
	if ins.Src == asm.RFP {
		cell, ok := s.stack[int(ins.Offset)]
		if !ok || cell.width != width(ins) {
			return reject(SpillUninitialized, "load from uninitialized/nonmatching spill %d", ins.Offset)
		}
		s.regs[ins.Dst] = cell.v
		return nil
	}
	if !p.isLookup || s.calls != 0 || ins.Src != asm.R0 || ins.Dst != asm.R1 || ins.Offset < 0 || i+1 >= len(is) || is[i+1].OpCode.Class() != asm.StXClass {
		return reject(CopyShape, "non-stack load is not lookup value copy")
	}
	if err := s.read(ins.Src, i); err != nil {
		return err
	}
	s.regs[ins.Dst] = value{id: idOpaque}
	return nil
}

// stepALU applies the ALU instruction at i, which may write R1-R5 only: a
// move, a reserved-frame pointer calculation, or an And, LSh or Or.
func (p *postlude) stepALU(i int, s *state) error {
	ins := p.is[i]
	cl := ins.OpCode.Class()
	if ins.Dst == asm.R0 || ins.Dst > asm.R5 {
		return reject(ALUClobber, "inserted ALU clobbers R%d", ins.Dst)
	}
	if ins.Offset != 0 {
		return reject(ALUEncoding, "unsupported ALU encoding")
	}
	op := ins.OpCode.ALUOp()
	src, err := aluSource(i, ins, s)
	if err != nil {
		return err
	}
	if op != asm.Mov {
		if err := s.read(ins.Dst, i); err != nil {
			return err
		}
	}
	switch op {
	case asm.Mov:
		s.regs[ins.Dst] = src
		if cl == asm.ALUClass && src.id != idImm32 {
			s.regs[ins.Dst] = value{id: idOpaque}
		}
	case asm.Add:
		return p.framePointerAdd(ins, s)
	case asm.And, asm.LSh, asm.Or:
		s.regs[ins.Dst] = value{id: idOpaque}
	default:
		return reject(ALUOperation, "ALU operation %s outside helper observation", op)
	}
	return nil
}

// aluSource is the value of the source operand of ins, the ALU instruction
// at i: a zero or 32-bit immediate a move may keep, the source register's
// value once it may be read, or opaque.
func aluSource(i int, ins asm.Instruction, s *state) (value, error) {
	cl, op := ins.OpCode.Class(), ins.OpCode.ALUOp()
	src := value{id: idOpaque}
	if cl == asm.ALU64Class && op == asm.Mov && ins.OpCode.Source() == asm.ImmSource && ins.Constant == 0 {
		src = value{id: idZero}
	}
	if cl == asm.ALUClass && op == asm.Mov && ins.OpCode.Source() == asm.ImmSource {
		src = value{id: idImm32, ptr: int(int32(ins.Constant))}
	}
	if ins.OpCode.Source() == asm.RegSource {
		if err := s.read(ins.Src, i); err != nil {
			return value{}, err
		}
		src = s.regs[ins.Src]
	}
	return src, nil
}

// framePointerAdd applies the Add ins as a pointer calculation: a 64-bit
// immediate added to a frame pointer, staying in the reserved stack.
func (p *postlude) framePointerAdd(ins asm.Instruction, s *state) error {
	f := p.f
	if ins.OpCode.Class() != asm.ALU64Class || ins.OpCode.Source() != asm.ImmSource || !s.regs[ins.Dst].frame || ins.Constant < stackBottom || ins.Constant >= int64(f) {
		return reject(PointerCalculation, "not a reserved-frame pointer calculation")
	}
	v := s.regs[ins.Dst]
	v.ptr += int(ins.Constant)
	if v.ptr < stackBottom || v.ptr >= f {
		return reject(PointerBounds, "frame pointer outside reserved stack")
	}
	s.regs[ins.Dst] = v
	return nil
}

// stepCall applies the call at i: the one hook call of its path, to the
// hook planned for the path's result arm, with the saved context in R1 and
// the planned or generic arguments after it.
func (p *postlude) stepCall(i int, s *state) error {
	f := p.f
	lookupArm := p.isLookup && (s.when == TargetHit || s.when == TargetMiss)
	binding, err := hookCall(p.out, p.pcs, p.idx, p.js[i], p.hooks, p.targets, p.site, s.when, lookupArm)
	if err != nil {
		return err
	}
	s.calls++
	if s.calls > 1 {
		return reject(MultipleCalls, "multiple hooks on one site path")
	}
	if ctx, ok := s.stack[f+slotContext]; !ok || s.regs[asm.R1] != ctx.v {
		return reject(HookArguments, "R1 is not the saved context")
	}
	if binding.args != nil {
		if err := plannedArgs(*s, f, binding); err != nil {
			return err
		}
	}
	if err := p.mapArgs(s); err != nil {
		return err
	}
	for r := 0; r <= 5; r++ {
		s.regs[r] = value{}
	}
	s.regs[0] = value{id: idOpaque}
	return nil
}

// mapArgs checks R3-R5 of a hook call against the site's map slot, when it
// is filled: the dispatch arguments after a tail call, or the generic
// arguments of a helper whose map, its R1, the slot holds.
func (p *postlude) mapArgs(s *state) error {
	f := p.f
	mp, hasMap := s.stack[f+slotMap]
	if p.tail && hasMap {
		key := value{id: idFrame, ptr: f + slotKey, frame: true}
		if s.regs[asm.R3] != key || s.regs[asm.R4].id != idZero || s.regs[asm.R5] != mp.v {
			return reject(HookArguments, "dispatch tail-call arguments R3-R5 have wrong provenance or order")
		}
	} else if generic := hasMap && mp.v == (value{id: int(asm.R1) + 1}); generic {
		key := s.stack[f+slotKey].v
		bad := s.regs[asm.R5] != mp.v
		switch helperID(p.helper) {
		case asm.FnMapLookupElem, asm.FnMapLookupPercpuElem:
			bad = bad || s.regs[asm.R3] != key || s.regs[asm.R4].id != idResult
		case asm.FnMapUpdateElem:
			bad = bad || s.regs[asm.R3] != key || s.regs[asm.R4] != s.stack[f+slotValue].v
		case asm.FnMapDeleteElem:
			bad = bad || s.regs[asm.R3] != key || s.regs[asm.R4].id != idZero
		case asm.FnMapPushElem, asm.FnMapPopElem, asm.FnMapPeekElem:
			bad = bad || s.regs[asm.R3].id != idZero || s.regs[asm.R4] != key
		}
		if bad {
			return reject(HookArguments, "generic hook arguments R3-R5 have wrong provenance or order")
		}
	}
	return nil
}

// branch walks on from the forward branch at i, which may not leave the
// postlude: a jump, or a result guard.
func (p *postlude) branch(i int, s state) error {
	ins := p.is[i]
	if ins.Reference() != "" || ins.Offset < 0 {
		return reject(BranchForward, "non-forward postlude branch")
	}
	j := i + 1 + int(ins.Offset)
	if j > len(p.is) {
		return reject(BranchEscape, "branch escapes site postlude")
	}
	if ins.OpCode.JumpOp() == asm.Ja {
		return p.jump(i, j, s)
	}
	return p.guard(i, j, s)
}

// jump walks on from j, the target of the jump at i, which must be
// canonical.
func (p *postlude) jump(i, j int, s state) error {
	ins := p.is[i]
	if ins.OpCode.Class() != asm.JumpClass || ins.Constant != 0 || ins.Dst != 0 || ins.Src != 0 {
		return reject(BranchEncoding, "noncanonical site jump")
	}
	// The value-copy and argument checks read the instruction before a
	// store or call, not the one the path ran, so a lookup's jump may
	// only end the postlude.
	if p.isLookup && j < len(p.is)-1 {
		return reject(LookupStructure, "lookup jump lands inside the postlude")
	}
	return p.walk(j, s)
}

// guard walks both arms of the conditional branch at i, which must test
// the helper's R0 against zero: the fall-through, then the arm taken to j,
// each as the result arm it stands for.
func (p *postlude) guard(i, j int, s state) error {
	ins := p.is[i]
	cl, op := ins.OpCode.Class(), ins.OpCode.JumpOp()
	allowed := p.isLookup && cl == asm.JumpClass && (op == asm.JEq || op == asm.JNE) || !p.isLookup && cl == asm.Jump32Class && op == asm.JSGE
	if p.tail || ins.Dst != asm.R0 || ins.Constant != 0 || ins.OpCode.Source() != asm.ImmSource || !allowed {
		return reject(BranchGuard, "branch not a helper result guard")
	}
	if err := s.read(asm.R0, i); err != nil {
		return err
	}
	fall, taken := s.clone(), s
	if p.isLookup {
		fall.when, taken.when = TargetHit, TargetMiss
		if op == asm.JNE {
			fall.when, taken.when = TargetMiss, TargetHit
		}
	} else {
		fall.when, taken.when = TargetError, targetSuccess
	}
	if err := p.walk(i+1, fall); err != nil {
		return err
	}
	return p.walk(j, taken)
}

// plannedArgs checks a hook call's argument registers against the roles the
// plan gives them, and that no register past the last argument is set.
func plannedArgs(s state, f int, b *targetBinding) error {
	slot := func(at int) (value, bool) { c, ok := s.stack[at]; return c.v, ok }
	for i, role := range b.args {
		r := asm.R1 + asm.Register(i)
		got := s.regs[r]
		var ok bool
		switch role {
		case ArgCtx:
			var v value
			v, ok = slot(f + slotContext)
			ok = ok && got == v
		case ArgSite:
			ok = got == value{id: idImm32, ptr: int(b.sitePC)}
		case ArgKey:
			var v value
			v, ok = slot(f + slotKey)
			ok = ok && got == v
		case ArgValue:
			// The result, or a pointer to its copy below the fixed slots.
			ok = got.id == idResult || got.frame && got.ptr < f+slotMap
		case ArgRet:
			ok = got == value{id: idResult}
		case ArgArg:
			// The key slot holds the argument register as it was at the call.
			// The entry-value term is implied today: checkBefore admits only
			// store(f+slotKey, R<ArgReg>) into the key slot before a call
			// target, so got == v alone would do. It is kept as a second
			// guard, and TestPlannedArgsArgEntryValue checks it on its own.
			var v value
			v, ok = slot(f + slotKey)
			ok = ok && v == value{id: b.argReg + 1} && got == v
		case ArgMap:
			var v value
			v, ok = slot(f + slotMap)
			ok = ok && got == v
		}
		if !ok {
			return reject(HookArguments, "R%d is not the planned %s argument", r, role)
		}
	}
	for r := asm.R1 + asm.Register(len(b.args)); r <= asm.R5; r++ {
		if s.regs[r].id != idUndefined {
			return reject(HookArguments, "R%d is set past the planned %d arguments", r, len(b.args))
		}
	}
	return nil
}

func checkU32(site int, load asm.Instruction, is, out asm.Instructions, pcs []int, idx map[int]int, js []int, hooks map[int]bool, targets targetBindings, f int, live uint16) error {
	if !same(load, asm.LoadMem(asm.R2, asm.R0, load.Offset, asm.Word)) {
		return reject(U32Placement, "insertion is not at a u32 load")
	}
	if live&u32Clobbers != 0 {
		return reject(U32Live, "u32 clobbers live registers mask %#x", live&u32Clobbers)
	}
	if f+slotKey < stackBottom || len(is) != 6 {
		return reject(U32Length, "not a six-instruction u32 region")
	}
	want := asm.Instructions{asm.StoreMem(asm.RFP, int16(f+slotContext), asm.R0, asm.DWord), asm.StoreMem(asm.RFP, int16(f+slotKey), asm.R2, asm.DWord), asm.Mov.Imm32(asm.R1, int32(is[2].Constant)), is[3], asm.LoadMem(asm.R0, asm.RFP, int16(f+slotContext), asm.DWord), asm.LoadMem(asm.R2, asm.RFP, int16(f+slotKey), asm.DWord)}
	if !equal(is, want) {
		return reject(U32Shape, "not a u32 save/call/restore sequence")
	}
	if _, err := hookCall(out, pcs, idx, js[3], hooks, targets, site, TargetAny, false); err != nil {
		return err
	}
	start, err := target(out, pcs, idx, js[3])
	if err != nil {
		return err
	}
	if start+3 > len(out) || !isU32Hook(out[start:start+3]) {
		return reject(U32Hook, "u32 call does not target a u32 hook")
	}
	return nil
}

// liveness computes a conservative fixed point on the original CFG. Known
// helpers use their arity; BPF calls use callee live-in; unknown helpers and
// kfuncs read all argument registers.
func liveness(in asm.Instructions, pcs []int, idx map[int]int) ([]uint16, error) {
	f := liveFlow{in: in, pcs: pcs, idx: idx, live: make([]uint16, len(in)+1)}
	if err := f.scan(); err != nil {
		return nil, err
	}
	for change := true; change; {
		var err error
		if change, err = f.sweep(); err != nil {
			return nil, err
		}
	}
	// Check consumes liveness at the lexical continuation, which is precisely
	// where helper/u32 postludes return. The final sentinel has no live registers.
	return f.live, nil
}

// liveFlow is the dataflow problem liveness solves: for each original
// instruction the registers it reads and writes and the instructions that
// may run next, and the registers found live before it so far.
type liveFlow struct {
	in  asm.Instructions
	pcs []int
	idx map[int]int

	reads, writes []uint16
	succ          [][]int
	live          []uint16 // one longer than in: the final sentinel
}

// scan fills in what each instruction reads and writes and its successors.
func (f *liveFlow) scan() error {
	n := len(f.in)
	f.reads, f.writes, f.succ = make([]uint16, n), make([]uint16, n), make([][]int, n)
	for i, ins := range f.in {
		f.reads[i], f.writes[i] = readsWrites(ins)
		var err error
		if f.succ[i], err = f.successors(i); err != nil {
			return err
		}
	}
	return nil
}

// regBit is the mask of register r, or of every register for one past R10.
func regBit(r asm.Register) uint16 {
	if r > asm.RFP {
		return allRegs
	}
	return 1 << r
}

// readsWrites gives the registers ins reads and the registers it writes, as
// masks. For a BPF call the reads are a placeholder: liveBefore takes the
// callee's live-in registers instead.
func readsWrites(ins asm.Instruction) (r, w uint16) {
	switch ins.OpCode.Class() {
	case asm.ALUClass, asm.ALU64Class:
		w = regBit(ins.Dst)
		if ins.OpCode.ALUOp() != asm.Mov {
			r |= regBit(ins.Dst)
		}
		if ins.OpCode.Source() == asm.RegSource {
			r |= regBit(ins.Src)
		}
	case asm.LdXClass:
		r = regBit(ins.Src)
		w = regBit(ins.Dst)
	case asm.LdClass:
		if ins.OpCode.Mode() != asm.ImmMode {
			r = allRegs
		}
		w = regBit(ins.Dst)
	case asm.StClass:
		r = regBit(ins.Dst)
	case asm.StXClass:
		r = regBit(ins.Dst) | regBit(ins.Src)
	case asm.JumpClass, asm.Jump32Class:
		switch ins.OpCode.JumpOp() {
		case asm.Call:
			r = argRegs
			w = callerSaved
			if ins.IsBuiltinCall() {
				r = helperReads(ins.Constant)
			}
		case asm.Exit:
			r = resultRegs
		case asm.Ja:
		default:
			r = regBit(ins.Dst)
			if ins.OpCode.Source() == asm.RegSource {
				r |= regBit(ins.Src)
			}
		}
	default:
		r = allRegs
	}
	return r, w
}

// successors lists the instructions that may run right after instruction i:
// the target of a jump or a branch, and the next instruction unless i is a
// jump or an exit.
func (f *liveFlow) successors(i int) ([]int, error) {
	ins := f.in[i]
	cl := ins.OpCode.Class()
	var succ []int
	if cl.IsJump() && ins.OpCode.JumpOp() != asm.Call && ins.OpCode.JumpOp() != asm.Exit {
		j, e := target(f.in, f.pcs, f.idx, i)
		if e != nil {
			return nil, e
		}
		succ = append(succ, j)
	}
	if !cl.IsJump() || ins.OpCode.JumpOp() != asm.Ja && ins.OpCode.JumpOp() != asm.Exit {
		succ = append(succ, i+1)
	}
	return succ, nil
}

// sweep recomputes the registers live before each instruction, from the last
// to the first, and reports whether any changed.
func (f *liveFlow) sweep() (bool, error) {
	change := false
	for i := len(f.in) - 1; i >= 0; i-- {
		v, err := f.liveBefore(i)
		if err != nil {
			return false, err
		}
		if v != f.live[i] {
			f.live[i] = v
			change = true
		}
	}
	return change, nil
}

// liveBefore is the registers live before instruction i, given those live
// before its successors: what it reads, and what is live after it that it
// does not write. A BPF call reads the argument registers live at its callee.
func (f *liveFlow) liveBefore(i int) (uint16, error) {
	after := uint16(0)
	for _, j := range f.succ[i] {
		after |= f.live[j]
	}
	r := f.reads[i]
	if f.in[i].IsFunctionCall() {
		j, e := target(f.in, f.pcs, f.idx, i)
		if e != nil {
			return 0, e
		}
		r = f.live[j] & argRegs
	}
	return r | after&^f.writes[i], nil
}
