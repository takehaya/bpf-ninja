// Package injectcheck independently checks the instruction-level safety of an
// injection. It does not import the transformer. A certificate supplies only
// correspondence hints: every hint and every otherwise unaccounted bytecode
// instruction is checked. Acceptance is conditional on the original and
// transformed programs being valid BPF, the BPF calling convention, and the
// caller's trusted stack-alias audit and plan-derived site targets.
package injectcheck

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Span is a half-open range of decoded instruction indices, not raw slots.
type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// TargetWhen is the planned helper result on which a hook runs.
type TargetWhen string

const (
	TargetHit     TargetWhen = "hit"
	TargetMiss    TargetWhen = "miss"
	TargetAny     TargetWhen = "any"
	TargetError   TargetWhen = "error"
	targetSuccess TargetWhen = "success"
)

// SiteTarget binds one original helper site and result arm to a planned hook.
// Site -1 is the entry hook. Args is the planned hook's argument list from R1
// on for a lookup site, one of the lookupABIs; SitePC is the immediate its
// ArgSite argument carries. A wrapped site needs Args. Elsewhere nil Args
// leaves the arguments to the provenance rules alone. A target whose Args is
// one of the callABIs is a call target: a hook right after a helper outside
// the map helpers, or after a kernel-function call, on condition any. A call
// target after a helper that runs or registers a callback is refused. For a
// kernel function the no-callback, no-lock and returns-once premises are
// enforced by the transformer's deny-list, not here: the checker sees only a
// BTF id, never a kernel function's name. An accepted hook is safe because
// checkHook admits only load-only hook bodies and the postlude restores R0
// and keeps R6-R9 and the stack, not because the kernel refuses the load.
type SiteTarget struct {
	Site   int        `json:"site"`
	When   TargetWhen `json:"when"`
	Hook   int        `json:"hook"` // Decoded instruction index of the hook start.
	Ctx    *CtxSource `json:"ctx,omitempty"`
	Args   []ArgRole  `json:"args,omitempty"`
	SitePC int32      `json:"site_pc,omitempty"`
	ArgReg int        `json:"arg_reg,omitempty"` // 1..5 iff Args contains ArgArg
}

// ArgRole is what one hook argument holds.
type ArgRole string

const (
	ArgCtx   ArgRole = "ctx"
	ArgSite  ArgRole = "site"  // SiteTarget.SitePC
	ArgKey   ArgRole = "key"   // the helper's R2
	ArgValue ArgRole = "value" // the helper's R0; unwrapped, any stack pointer below the map slot
	ArgMap   ArgRole = "map"   // the helper's R1
	ArgArg   ArgRole = "arg"   // the callee's R<SiteTarget.ArgReg> at the call, kept in the key slot
	ArgRet   ArgRole = "ret"   // the callee's R0, exactly
)

// lookupABIs are the argument lists a lookup hook can have: typed without
// and with the site, a typed miss without the value, and generic.
var lookupABIs = [][]ArgRole{
	{ArgCtx, ArgKey, ArgValue},
	{ArgCtx, ArgKey},
	{ArgCtx, ArgSite, ArgKey, ArgValue},
	{ArgCtx, ArgSite, ArgKey},
	{ArgCtx, ArgSite, ArgKey, ArgValue, ArgMap},
}

// callABIs are the argument lists a call hook can have: the result alone, and
// the memory argument and the result.
var callABIs = [][]ArgRole{
	{ArgCtx, ArgSite, ArgRet},
	{ArgCtx, ArgSite, ArgArg, ArgRet},
}

// CtxSource is the plan-proved context value used to initialize a callee
// frame. Reg is R6-R9, or Slot is an aligned offset in the audited frame. For a
// synchronous callback, Param (R2 or R4) holds the entry frame's R10+Arg at the
// callback's entry, and the callback loads the entry's context slot through it.
// Pass is set when the context is passed down from the entry: Pass[0] is the
// site's function, and the rest the functions above it that pass it on.
type CtxSource struct {
	Reg   int         `json:"reg,omitempty"`
	Slot  int16       `json:"slot,omitempty"`
	Param int         `json:"param,omitempty"`
	Arg   int16       `json:"arg,omitempty"`
	Pass  []PassFrame `json:"pass,omitempty"`
}

// PassFrame is a function, at decoded original index Start, that stores Reg
// (R1-R5) into its context slot on entry. Unless Saved, Reg is a register the
// function never reads before writing it, and every direct call to it loads
// the context into Reg from the caller's slot right before the call. If Saved,
// Reg is the function's own context parameter; that rests on the
// transformer's proof, like Reg and Slot.
type PassFrame struct {
	Start int  `json:"start"`
	Reg   int  `json:"reg"`
	Saved bool `json:"saved,omitempty"`
}

func isCallABI(args []ArgRole) bool {
	return slices.ContainsFunc(callABIs, func(abi []ArgRole) bool { return slices.Equal(abi, args) })
}

// helperID is the helper a call names, or FnUnspec for any other
// instruction: a kfunc's immediate is a BTF id, so every helper-id test goes
// through here.
func helperID(ins asm.Instruction) asm.BuiltinFunc {
	if !ins.IsBuiltinCall() {
		return asm.FnUnspec
	}
	return asm.BuiltinFunc(ins.Constant)
}

func (c CtxSource) equal(o CtxSource) bool {
	return c.Reg == o.Reg && c.Slot == o.Slot && c.Param == o.Param && c.Arg == o.Arg && slices.Equal(c.Pass, o.Pass)
}

// Certificate is untrusted layout metadata. Original[i] locates original
// instruction i in the output; Hooks lists inserted functions. Wrappers lists
// inserted functions that hold a lookup helper (see checkWrapper).
type Certificate struct {
	Original []int  `json:"original"`
	Hooks    []Span `json:"hooks"`
	Wrappers []Span `json:"wrappers,omitempty"`
}

// Counts reports input size, checked sites and declared hook bodies.
// Sites is partial when Check returns an error.
type Counts struct {
	Instructions int `json:"instructions"`
	Sites        int `json:"sites"`
	Hooks        int `json:"hooks"`
}

// Premises contains trusted caller inputs: the stack audit and the target
// binding built from the rewrite plan, never from transformed call references.
type Premises struct {
	LowestOffset int16        `json:"lowest_offset"`
	Frames       []FrameFloor `json:"frames,omitempty"`
	Targets      []SiteTarget `json:"targets"`
}

// FrameFloor applies LowestOffset from Start until the next frame start.
// Start is a decoded instruction index in the original program.
type FrameFloor struct {
	Start        int   `json:"start"`
	LowestOffset int16 `json:"lowest_offset"`
}

type label struct{}

// Label adds correspondence hints before a transform that preserves metadata.
// These hints are never used as evidence that an instruction is unchanged.
func Label(in asm.Instructions) {
	for i := range in {
		in[i].Metadata.Set(label{}, i)
	}
}

// FromLabels extracts hints, including hook ranges supplied by the caller.
// Missing, repeated or forged labels are rejected here or by Check.
func FromLabels(out asm.Instructions, n int, hooks []Span) (Certificate, error) {
	c := Certificate{Original: make([]int, n), Hooks: hooks}
	for i := range c.Original {
		c.Original[i] = -1
	}
	for j, ins := range out {
		if i, ok := ins.Metadata.Get(label{}).(int); ok {
			if i < 0 || i >= n || c.Original[i] != -1 {
				return c, reject(LabelInvalid, "duplicate/invalid original label %d", i)
			}
			c.Original[i] = j
		}
	}
	return c, nil
}

func same(a, b asm.Instruction) bool {
	return a.OpCode == b.OpCode && a.Dst == b.Dst && a.Src == b.Src && a.Offset == b.Offset && a.Constant == b.Constant
}
func slots(in asm.Instructions) ([]int, map[int]int) {
	pcs := make([]int, len(in))
	index := make(map[int]int, len(in))
	pc := 0
	for i, ins := range in {
		pcs[i] = pc
		index[pc] = i
		pc += int(ins.Size() / asm.InstructionSize)
	}
	return pcs, index
}
func edge(ins asm.Instruction) bool {
	return ins.IsFunctionReference() || (ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() != asm.Call && ins.OpCode.JumpOp() != asm.Exit)
}
func target(in asm.Instructions, pcs []int, index map[int]int, i int) (int, error) {
	ins := in[i]
	if ref := ins.Reference(); ref != "" {
		if (ins.IsFunctionReference() && ins.Constant != -1) || (!ins.IsFunctionReference() && ins.Offset != -1) {
			return 0, reject(EdgeResolved, "already resolved symbolic edge at %d", i)
		}
		found := -1
		for j, x := range in {
			if x.Symbol() == ref {
				if found >= 0 {
					return 0, reject(SymbolAmbiguous, "ambiguous symbol %q", ref)
				}
				found = j
			}
		}
		if found < 0 {
			return 0, reject(SymbolUnresolved, "unresolved symbol %q", ref)
		}
		return found, nil
	}
	delta := int(ins.Offset)
	switch {
	case ins.IsLoadOfFunctionPointer():
		c := ins.Constant
		if c != int64(uint32(c)) && c != int64(int32(c)) {
			return 0, reject(EdgeSlot, "function-pointer load at %d has malformed constant %#x", i, uint64(c))
		}
		delta = int(int32(c))
	case ins.IsFunctionReference() || (ins.OpCode.Class() == asm.Jump32Class && ins.OpCode.JumpOp() == asm.Ja):
		delta = int(ins.Constant)
	}
	j, ok := index[pcs[i]+1+delta]
	if !ok {
		return 0, reject(EdgeSlot, "edge at %d targets non-instruction slot %d", i, pcs[i]+1+delta)
	}
	return j, nil
}

// Check checks all original instructions, every explicit control-flow edge,
// all gaps and all hook bodies. Unknown forms fail closed. It never loads BPF.
// Associated maps are unsupported: callers must supply both streams before
// map association, with the same external symbol/FD bindings throughout.
func Check(in, out asm.Instructions, c Certificate, premises Premises) (Counts, error) {
	ck := checker{in: in, out: out, c: c, premises: premises, counts: Counts{Instructions: len(in), Hooks: len(c.Hooks)}}
	err := ck.run()
	return ck.counts, err
}

// checker is the state of one Check: its inputs, and what each phase of run
// derives from them for the phases after it.
type checker struct {
	in, out  asm.Instructions
	c        Certificate
	premises Premises
	counts   Counts // Sites grows as checkRegions accepts them

	// owners[j] says what transformed instruction j is: the index of the
	// original it is, -2 inside a hook or wrapper, -1 for other inserted code.
	owners   []int
	hooks    map[int]bool // starts of the certificate's hooks
	wrappers map[int]Span // the certificate's wrappers, by start
	targets  targetBindings

	opcs, npcs []int       // the raw slot of each original and transformed instruction
	oi, ni     map[int]int // the original and transformed instruction at each raw slot
	// gaps[k] lists the inserted instructions outside hooks and wrappers
	// between originals k-1 and k. The claim phases take the instructions they
	// account for from the ends of a gap; checkRegions checks what is left.
	gaps [][]int

	callbacks map[int]CtxSource   // callback-context premises, by function start
	passes    map[int]passPremise // passed-context premises, by function start
	// functionStarts[t] is the context prologue inserted at the start of
	// original function t, on which function references to t land.
	functionStarts map[int]int
	passLoads      map[int]int // the context load inserted before an original call, by that call
	needEntryCtx   bool        // true when a pass load or callback prologue reads the entry context slot
	// starts[t] is where an edge to original t lands: its prelude, or itself.
	starts   []int
	before   []asm.Instructions // each site's prelude
	wrapped  map[int]Span       // the wrapper of each site whose helper moved into one
	live     []uint16           // the registers live before each original instruction
	entryEnd int                // the end of the entry frame, set by compareOriginals
}

// run runs the phases of Check in order; the first error ends the check.
func (ck *checker) run() error {
	if err := ck.checkInputs(); err != nil {
		return err
	}
	if err := ck.claimOwners(); err != nil {
		return err
	}
	if err := ck.bindTargets(); err != nil {
		return err
	}
	if err := ck.checkInserted(); err != nil {
		return err
	}
	if err := ck.findGaps(); err != nil {
		return err
	}
	if err := ck.contextPremises(); err != nil {
		return err
	}
	if err := ck.claimContextCode(); err != nil {
		return err
	}
	if err := ck.claimPreludes(); err != nil {
		return err
	}
	var err error
	if ck.live, err = liveness(ck.in, ck.opcs, ck.oi); err != nil {
		return inputError(InputOriginalCFG, "original CFG: %v", err)
	}
	if err := ck.compareOriginals(); err != nil {
		return err
	}
	if err := ck.checkRegions(); err != nil {
		return err
	}
	return ck.targets.checkUsed()
}

// lowestAt is the trusted stack floor of the function that owns original
// instruction i.
func (ck *checker) lowestAt(i int) int {
	lowest := int(ck.premises.LowestOffset)
	for _, frame := range ck.premises.Frames {
		if frame.Start > i {
			break
		}
		lowest = int(frame.LowestOffset)
	}
	return lowest
}

// floorAt is lowestAt rounded down to 8 bytes: the frame floor the inserted
// slots are relative to.
func (ck *checker) floorAt(i int) int { return ck.lowestAt(i) &^ 7 }

// gather returns the transformed instructions at the indices js.
func (ck *checker) gather(js []int) asm.Instructions {
	is := make(asm.Instructions, len(js))
	for i, j := range js {
		is[i] = ck.out[j]
	}
	return is
}

// checkInputs refuses inputs that the later phases could not index or
// compare: an empty original, an indirect jump, a certificate of the wrong
// length, a floor outside the frame, a register past r10, an associated map.
func (ck *checker) checkInputs() error {
	in, out, c := ck.in, ck.out, ck.c
	if len(in) == 0 {
		return inputError(InputOriginalEmpty, "original must contain instructions")
	}
	if err := noIndirectJump(in, out); err != nil {
		return err
	}
	if len(c.Original) == 0 {
		return inputError(InputCertificateEmpty, "certificate.original must not be empty")
	}
	if len(c.Original) != len(in) {
		return inputError(InputCertificateLength, "certificate.original length %d differs from original length %d", len(c.Original), len(in))
	}
	if err := checkFloors(ck.premises, len(in)); err != nil {
		return err
	}
	if err := checkRegisters(in, out); err != nil {
		return err
	}
	if err := unassociated(in); err != nil {
		return fmt.Errorf("original: %w", err)
	}
	if err := unassociated(out); err != nil {
		return fmt.Errorf("transformed: %w", err)
	}
	return nil
}

// noIndirectJump rejects an indirect jump in either stream.
func noIndirectJump(in, out asm.Instructions) error {
	// A jump table's targets are outside both streams, so no edge can be compared.
	for _, stream := range []asm.Instructions{in, out} {
		for i, ins := range stream {
			if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() == asm.Ja && ins.OpCode.Source() == asm.RegSource {
				return reject(IndirectJump, "indirect jump at instruction %d", i)
			}
		}
	}
	return nil
}

// checkFloors checks the trusted stack floors of an original of n
// instructions: each lies in [-512,0], and the per-function ones have
// increasing starts within the original, the first at instruction 0.
func checkFloors(premises Premises, n int) error {
	if premises.LowestOffset > 0 || premises.LowestOffset < stackBottom {
		return inputError(InputStackFloor, "lowest_offset must be in [-512,0], got %d", premises.LowestOffset)
	}
	for i, frame := range premises.Frames {
		if frame.LowestOffset > 0 || frame.LowestOffset < stackBottom {
			return inputError(InputStackFloor, "frames[%d].lowest_offset must be in [-512,0], got %d", i, frame.LowestOffset)
		}
		if frame.Start < 0 || frame.Start >= n || i > 0 && frame.Start <= premises.Frames[i-1].Start {
			return inputError(InputStackFloor, "frames must have increasing starts within the original program")
		}
	}
	if len(premises.Frames) != 0 && premises.Frames[0].Start != 0 {
		return inputError(InputStackFloor, "frames must start at original instruction 0")
	}
	return nil
}

// checkRegisters refuses a register past r10 in either stream: an input
// error in the original, a rejection in the transformed stream.
func checkRegisters(in, out asm.Instructions) error {
	for i, a := range in {
		if a.Dst > asm.RFP || a.Src > asm.RFP {
			return inputError(InputRegister, "original instruction %d: invalid register dst=%d src=%d", i, a.Dst, a.Src)
		}
	}
	// No later step indexes register state with a field past r10.
	for j, a := range out {
		if a.Dst > asm.RFP || a.Src > asm.RFP {
			return reject(RegisterInvalid, "transformed instruction %d: invalid register dst=%d src=%d", j, a.Dst, a.Src)
		}
	}
	return nil
}

// claimOwners gives every transformed instruction the certificate accounts
// for its owner: the original it is, or the hook or wrapper it lies in. The
// originals must be in order, and no instruction may have two owners. Each
// hook body is checked here.
func (ck *checker) claimOwners() error {
	out, c := ck.out, ck.c
	ck.owners = make([]int, len(out))
	for i := range ck.owners {
		ck.owners[i] = -1
	}
	prev := -1
	for i, j := range c.Original {
		if j <= prev || j >= len(out) {
			return inputError(OriginalOrder, "original %d missing or out of order at %d", i, j)
		}
		ck.owners[j] = i
		prev = j
	}
	ck.hooks = map[int]bool{}
	for _, h := range c.Hooks {
		if err := ck.claimSpan(h, "hook"); err != nil {
			return err
		}
		if err := checkHook(out[h.Start:h.End]); err != nil {
			return fmt.Errorf("hook %d: %w", h.Start, err)
		}
		ck.hooks[h.Start] = true
	}
	ck.wrappers = map[int]Span{}
	for _, w := range c.Wrappers {
		if err := ck.claimSpan(w, "wrapper"); err != nil {
			return err
		}
		ck.wrappers[w.Start] = w
	}
	return nil
}

// claimSpan gives an inserted function its instructions. The span, a "hook"
// or a "wrapper" as what says, must lie in the transformed stream and
// overlap nothing owned so far.
func (ck *checker) claimSpan(s Span, what string) error {
	if s.Start < 0 || s.End <= s.Start || s.End > len(ck.out) {
		return inputError(HookRange, "invalid %s range %+v", what, s)
	}
	for j := s.Start; j < s.End; j++ {
		if ck.owners[j] != -1 {
			return inputError(HookOverlap, "overlapping %s at %d", what, j)
		}
		ck.owners[j] = -2
	}
	return nil
}

// bindTargets builds the target bindings from the trusted premises and
// checks every call target against the original call it follows.
func (ck *checker) bindTargets() error {
	targets, err := newTargetBindings(ck.premises.Targets, len(ck.in), ck.hooks)
	if err != nil {
		return err
	}
	ck.targets = targets
	funcStarts := originalFunctionStarts(ck.in, ck.premises.Frames)
	for _, key := range targets.sorted() {
		b := targets[key]
		if !b.call {
			continue // the entry target's site is -1
		}
		if err := checkCallTarget(ck.in, funcStarts, key.site, b); err != nil {
			return err
		}
	}
	return nil
}

// checkCallTarget refuses a call target b at original index site that the
// transformer never plans: not after a helper outside the map helpers or a
// kernel function, after a helper that runs or registers a callback, passing
// a register the helper does not read, or at a position callTargetPosition
// names.
func checkCallTarget(in asm.Instructions, funcStarts map[int]bool, site int, b *targetBinding) error {
	ins := in[site]
	if !callTargetCentre(ins) {
		return inputError(InputTarget, "call target at %d is not a call of a helper outside the map helpers or of a kernel function", site)
	}
	if ins.IsBuiltinCall() && helperID(ins) == asm.FnUnspec {
		return inputError(InputTarget, "call target at %d is a call of helper id 0, which is not a helper", site)
	}
	if id := helperID(ins); callbackHelper(id) {
		return inputError(InputTarget, "call target at %d is a call of %v, which runs or registers a callback", site, id)
	}
	if id := helperID(ins); b.argReg != 0 && id != asm.FnUnspec && helperReads(int64(id))&(1<<b.argReg) == 0 {
		return inputError(InputTarget, "call target at %d passes r%d, which %v does not read", site, b.argReg, id)
	}
	if reason := callTargetPosition(in, funcStarts, site); reason != "" {
		return inputError(InputTarget, "call target at %d: %s", site, reason)
	}
	return nil
}

// checkInserted checks what holds for inserted instructions wherever they
// are: none carries load-time metadata, and nothing falls through into a
// hook or a wrapper.
func (ck *checker) checkInserted() error {
	for j, owner := range ck.owners {
		if owner < 0 {
			if err := noLoadMetadata(ck.out[j]); err != nil {
				return fmt.Errorf("transformed instruction %d: %w", j, err)
			}
		}
	}
	// Hook bodies were excluded above; reject any fall-through into one.
	for _, h := range slices.Concat(ck.c.Hooks, ck.c.Wrappers) {
		if h.Start == 0 || !terminal(ck.out[h.Start-1]) {
			return reject(HookFallthrough, "fall-through into hook %d", h.Start)
		}
	}
	return nil
}

// findGaps groups the inserted instructions outside hooks and wrappers by
// the original instruction they precede. No hook or wrapper may split a
// group.
func (ck *checker) findGaps() error {
	ck.opcs, ck.oi = slots(ck.in)
	ck.npcs, ck.ni = slots(ck.out)
	gaps := make([][]int, len(ck.in)+1)
	k := 0
	for j, owner := range ck.owners {
		if owner >= 0 {
			k = owner + 1
		} else if owner == -1 {
			gaps[k] = append(gaps[k], j)
		}
	}
	for _, g := range gaps {
		for j := 1; j < len(g); j++ {
			if g[j] != g[j-1]+1 {
				return reject(RegionSplit, "hook splits an insertion region")
			}
		}
	}
	ck.gaps = gaps
	return nil
}

// contextPremises re-derives the callback and passed-context premises from
// the original stream and checks their floors: a callback's context argument
// is not below the entry floor, and a site has the frame floor of the
// function whose prologue fills its context slot.
func (ck *checker) contextPremises() error {
	callbacks, callbackOwner, err := callbackFrames(ck.in, ck.opcs, ck.oi, ck.targets, ck.premises.Frames)
	if err != nil {
		return err
	}
	for _, start := range slices.Sorted(maps.Keys(callbacks)) {
		if ctx := callbacks[start]; int(ctx.Arg) < ck.lowestAt(0) {
			return reject(CtxProvenance, "the callback at %d gets fp%d, below the entry floor %d", start, ctx.Arg, ck.lowestAt(0))
		}
	}
	for _, site := range slices.Sorted(maps.Keys(callbackOwner)) {
		if start := callbackOwner[site]; ck.floorAt(site) != ck.floorAt(start) {
			return reject(CtxProvenance, "callback site %d has floor %d, but the callback at %d stores the context below floor %d", site, ck.floorAt(site), start, ck.floorAt(start))
		}
	}
	passes, passOwner, err := passFrames(ck.in, ck.opcs, ck.oi, ck.targets, ck.premises.Frames)
	if err != nil {
		return err
	}
	for _, site := range slices.Sorted(maps.Keys(passOwner)) {
		if start := passOwner[site]; ck.floorAt(site) != ck.floorAt(start) {
			return reject(CtxProvenance, "site %d has floor %d, but its function at %d stores the context below floor %d", site, ck.floorAt(site), start, ck.floorAt(start))
		}
	}
	ck.callbacks, ck.passes = callbacks, passes
	return nil
}

// claimContextCode takes from the gaps the instructions that carry the
// context into a callee frame: the prologue of each function the context is
// passed through, the load before each call to one, and the prologue of
// each callback.
func (ck *checker) claimContextCode() error {
	ck.functionStarts = map[int]int{}
	// A function the context is passed through stores it on entry. Each call
	// to one that takes it in a free register first loads it from the
	// caller's slot; a branch to the call lands on that load.
	ck.passLoads = map[int]int{}
	if err := ck.claimPassStores(); err != nil {
		return err
	}
	if err := ck.claimPassLoads(); err != nil {
		return err
	}
	return ck.claimCallbackPrologues()
}

// claimPassStores takes the context store that starts each function the
// context is passed through.
func (ck *checker) claimPassStores() error {
	out, gaps := ck.out, ck.gaps
	for _, start := range slices.Sorted(maps.Keys(ck.passes)) {
		pass := ck.passes[start]
		g := gaps[start]
		if len(g) == 0 || !same(out[g[0]], asm.StoreMem(asm.RFP, int16(ck.floorAt(start)+slotContext), asm.Register(pass.frame.Reg), asm.DWord)) || ck.floorAt(start)+slotContext < stackBottom {
			return reject(CtxProvenance, "the function at %d does not start by storing r%d in its context slot", start, pass.frame.Reg)
		}
		ck.functionStarts[start] = g[0]
		gaps[start] = g[1:]
	}
	return nil
}

// claimPassLoads takes the load of the caller's context slot right before
// each call that passes the context in a free register.
func (ck *checker) claimPassLoads() error {
	out, gaps := ck.out, ck.gaps
	for _, start := range slices.Sorted(maps.Keys(ck.passes)) {
		pass := ck.passes[start]
		for _, call := range pass.calls {
			from := ck.floorAt(call.caller) + slotContext
			if call.caller == 0 {
				if len(gaps[0]) == 0 {
					return reject(CtxProvenance, "the call at %d loads an entry context slot that is never spilled", call.at)
				}
				ck.needEntryCtx = true
			}
			if from < stackBottom {
				return reject(CtxProvenance, "the call at %d loads context from fp%d, below the stack bottom", call.at, from)
			}
			if ck.floorAt(call.at) != ck.floorAt(call.caller) {
				return reject(CtxProvenance, "the call at %d has floor %d, but its function at %d keeps the context below floor %d", call.at, ck.floorAt(call.at), call.caller, ck.floorAt(call.caller))
			}
			g := gaps[call.at]
			if len(g) == 0 || !same(out[g[len(g)-1]], asm.LoadMem(asm.Register(pass.frame.Reg), asm.RFP, int16(from), asm.DWord)) {
				return reject(CtxProvenance, "the call at %d to the function at %d does not load the context into r%d first", call.at, start, pass.frame.Reg)
			}
			ck.passLoads[call.at] = g[len(g)-1]
			gaps[call.at] = g[:len(g)-1]
		}
	}
	return nil
}

// claimCallbackPrologues takes the context load and store that start each
// callback holding a site.
func (ck *checker) claimCallbackPrologues() error {
	gaps := ck.gaps
	for _, start := range slices.Sorted(maps.Keys(ck.callbacks)) {
		ctx := ck.callbacks[start]
		if len(gaps[0]) == 0 {
			return reject(CtxProvenance, "callback at %d reads an entry context slot that is never spilled", start)
		}
		ck.needEntryCtx = true
		if ck.floorAt(0)+slotContext < stackBottom || ck.floorAt(start)+slotContext < stackBottom {
			return reject(CtxProvenance, "callback at %d uses a context slot below the stack bottom", start)
		}
		g := gaps[start]
		want := asm.Instructions{
			asm.LoadMem(asm.R0, asm.Register(ctx.Param), int16(ck.floorAt(0)+slotContext-int(ctx.Arg)), asm.DWord),
			asm.StoreMem(asm.RFP, int16(ck.floorAt(start)+slotContext), asm.R0, asm.DWord),
		}
		if len(g) < len(want) || !equal(ck.gather(g[:len(want)]), want) {
			return reject(CtxProvenance, "callback at %d does not start with the context load its premise names", start)
		}
		ck.functionStarts[start] = g[0]
		gaps[start] = g[len(want):]
	}
	return nil
}

// claimPreludes takes each site's prelude from the end of the gap before it,
// and settles where an edge to each original instruction lands.
func (ck *checker) claimPreludes() error {
	// A helper's prelude is the trailing sequence of stack spills before it.
	ck.starts = slices.Clone(ck.c.Original)
	ck.before = make([]asm.Instructions, len(ck.in))
	if err := ck.claimWrapperPreludes(); err != nil {
		return err
	}
	if err := ck.claimHelperPreludes(); err != nil {
		return err
	}
	// The one-time entry prologue is excluded from backward edges to original 0,
	// but a branch to a call that passes the context lands on its load.
	ck.starts[0] = ck.c.Original[0]
	for at, load := range ck.passLoads {
		ck.starts[at] = load
	}
	return nil
}

// claimWrapperPreludes finds the wrapped sites and takes the prelude of
// each. Every wrapper must be called by exactly one site.
func (ck *checker) claimWrapperPreludes() error {
	in, out, gaps := ck.in, ck.out, ck.gaps
	// A wrapped site is a lookup helper whose output is a call to a wrapper,
	// entered through the one instruction that loads ctx into R4.
	ck.wrapped = map[int]Span{}
	calledWrappers := map[int]bool{}
	for i := range in {
		j := ck.c.Original[i]
		if !out[j].IsFunctionCall() || in[i].IsFunctionCall() {
			continue
		}
		t, e := target(out, ck.npcs, ck.ni, j)
		if e != nil {
			return fmt.Errorf("transformed call: %w", e)
		}
		w, ok := ck.wrappers[t]
		if !ok {
			continue
		}
		if calledWrappers[t] {
			return reject(WrapperCall, "wrapper %d called by two sites", t)
		}
		calledWrappers[t] = true
		ck.wrapped[i] = w
		g := gaps[i]
		if len(g) == 0 {
			return reject(WrapperPrelude, "site %d loads no context for its wrapper", i)
		}
		ck.starts[i] = g[len(g)-1]
		ck.before[i] = asm.Instructions{out[g[len(g)-1]]}
		gaps[i] = g[:len(g)-1]
	}
	if len(calledWrappers) != len(ck.wrappers) {
		return reject(WrapperCall, "a wrapper is not called by any site")
	}
	return nil
}

// claimHelperPreludes takes and checks the prelude of each unwrapped site: a
// supported helper, or a call with a call target.
func (ck *checker) claimHelperPreludes() error {
	in, out, gaps, targets := ck.in, ck.out, ck.gaps, ck.targets
	for i := range in {
		if !supportedHelper(in[i]) && targets.callAt(i) == nil {
			continue
		}
		if _, ok := ck.wrapped[i]; ok {
			continue
		}
		g := gaps[i]
		ctx := siteCtx(targets, i)
		n := ck.preludeStart(g, ctx)
		if n >= len(g) {
			continue
		}
		ck.starts[i] = g[n]
		for _, j := range g[n:] {
			ck.before[i] = append(ck.before[i], out[j])
		}
		gaps[i] = g[:n]
		if err := checkBefore(in[i], ck.before[i], ck.floorAt(i), ck.lowestAt(i), ctx, targets.callAt(i)); err != nil {
			return fmt.Errorf("site %d prelude: %w", i, err)
		}
	}
	return nil
}

// preludeStart is where a site's prelude starts in the gap g before it: at
// the first of its trailing stack spills or, when a load of the context slot
// that ctx names precedes them, at the first of the stack spills before that
// load, or at the load.
func (ck *checker) preludeStart(g []int, ctx *CtxSource) int {
	out := ck.out
	n := len(g)
	for n > 0 && stackSpill(out[g[n-1]]) {
		n--
	}
	if n > 0 && ctx != nil && ctx.Slot != 0 && n < len(g) &&
		same(out[g[n-1]], asm.LoadMem(asm.R0, asm.RFP, ctx.Slot, asm.DWord)) {
		n--
		for n > 0 && stackSpill(out[g[n-1]]) {
			n--
		}
	}
	return n
}

// compareOriginals checks that every original instruction is unchanged at
// its place in the transformed stream but for its relocated edge, and audits
// its direct stack access.
func (ck *checker) compareOriginals() error {
	// Function-referenced subprogram/callback entries delimit the entry frame.
	// The entry spill initializes only the entry frame, never a callee frame.
	ck.entryEnd = len(ck.in)
	for i := range ck.in {
		if err := ck.compareOriginal(i); err != nil {
			return err
		}
	}
	return nil
}

// compareOriginal compares original instruction i with its transformed copy.
func (ck *checker) compareOriginal(i int) error {
	a, b := ck.in[i], ck.out[ck.c.Original[i]]
	if err := compareMetadata(a, b); err != nil {
		return fmt.Errorf("original instruction %d: %w", i, err)
	}
	if _, ok := ck.wrapped[i]; ok {
		return nil // checkWrapper finds this instruction, unchanged, in the wrapper
	}
	aa, bb := a, b
	if edge(a) {
		if err := ck.checkEdge(i, a); err != nil {
			return err
		}
		if a.IsFunctionReference() {
			aa.Constant = 0
			bb.Constant = 0
		} else if a.OpCode.Class() == asm.Jump32Class && a.OpCode.JumpOp() == asm.Ja {
			aa.Constant = 0
			bb.Constant = 0
		} else {
			aa.Offset = 0
			bb.Offset = 0
		}
	} else if a.Reference() != b.Reference() {
		return reject(OriginalReference, "original %d reference changed", i)
	}
	if !same(aa, bb) {
		return reject(OriginalChanged, "original instruction %d changed: %s", i, differingFields(aa, bb))
	}
	if err := stackAudit(a, ck.lowestAt(i)); err != nil {
		return fmt.Errorf("original %d: %w", i, err)
	}
	return nil
}

// checkEdge checks that the edge a at original index i, relocated, lands
// where its original target went: at the target's prelude or, for a function
// reference, at the function's context prologue. A function reference also
// bounds the entry frame.
func (ck *checker) checkEdge(i int, a asm.Instruction) error {
	t, e := target(ck.in, ck.opcs, ck.oi, i)
	if e != nil {
		return inputError(InputOriginalCFG, "original edge: %v", e)
	}
	if a.IsFunctionReference() {
		ck.entryEnd = min(ck.entryEnd, t)
	}
	if a.IsFunctionReference() && t == 0 {
		return inputError(InputOriginalCFG, "original function reference targets entry")
	}
	u, e := target(ck.out, ck.npcs, ck.ni, ck.c.Original[i])
	if e != nil {
		return fmt.Errorf("transformed edge: %w", e)
	}
	expected := ck.starts[t]
	if head, ok := ck.functionStarts[t]; ok && a.IsFunctionReference() {
		expected = head
	}
	if u != expected {
		return reject(EdgeTarget, "edge %d targets %d; expected %d (original %d)", i, u, expected, t)
	}
	return nil
}

// checkRegions checks what is left of the gaps: the entry region, and the
// region after each original instruction together with its prelude.
func (ck *checker) checkRegions() error {
	if len(ck.gaps[0]) > 0 {
		if err := checkEntry(ck.gather(ck.gaps[0]), ck.out, ck.npcs, ck.ni, ck.gaps[0], ck.hooks, ck.targets, ck.floorAt(0)); err != nil {
			return fmt.Errorf("entry: %w", err)
		}
	} else if ck.needEntryCtx {
		return reject(CtxProvenance, "entry context slot is read without an entry spill")
	}
	for i := range ck.in {
		if err := ck.checkSite(i); err != nil {
			return err
		}
	}
	return nil
}

// checkSite checks the inserted code around original instruction i as that
// of a wrapped site, of a helper or call site, or of a u32 site, and counts
// the site. With neither a prelude nor a call target nor code after it,
// there is nothing to check.
func (ck *checker) checkSite(i int) error {
	in, out, gaps, targets := ck.in, ck.out, ck.gaps, ck.targets
	after := ck.gather(gaps[i+1])
	if w, ok := ck.wrapped[i]; ok {
		return ck.checkWrappedSite(i, w, after)
	}
	// A call site's prelude may be empty: its hook takes no key and its
	// context is already in the slot.
	if len(ck.before[i]) > 0 || targets.callAt(i) != nil {
		if err := checkAfter(i, in[i], ck.before[i], after, out, ck.npcs, ck.ni, gaps[i+1], ck.hooks, targets,
			ck.floorAt(i), len(gaps[0]) > 0 && i < ck.entryEnd || callbackSite(targets, i), siteCtx(targets, i)); err != nil {
			return fmt.Errorf("site %d: %w", i, err)
		}
		ck.counts.Sites++
	} else if len(after) > 0 {
		// A u32 region saves R0 in its frame's context slot, which a
		// callback's prologue reads in the entry and fills in the callback.
		if len(ck.callbacks) != 0 || len(ck.passes) != 0 {
			return reject(CtxProvenance, "u32 region after %d may overwrite a context slot that a callback or a passed context reads or fills", i)
		}
		if err := checkU32(i, in[i], after, out, ck.npcs, ck.ni, gaps[i+1], ck.hooks, targets, ck.floorAt(i), ck.live[i+1]); err != nil {
			return fmt.Errorf("gap after %d: %w", i, err)
		}
		ck.counts.Sites++
	}
	return nil
}

// checkWrappedSite checks site i, whose helper moved into the wrapper w: no
// postlude, the planned context load as its prelude, and the planned wrapper
// body.
func (ck *checker) checkWrappedSite(i int, w Span, after asm.Instructions) error {
	if len(after) != 0 {
		return reject(WrapperShape, "site %d has a postlude beside its wrapper", i)
	}
	if err := checkWrapperPrelude(ck.before[i][0], ck.targets.ctxForSite(i), ck.lowestAt(i), ck.floorAt(i), len(ck.gaps[0]) > 0 && i < ck.entryEnd); err != nil {
		return fmt.Errorf("site %d: %w", i, err)
	}
	if err := checkWrapper(i, ck.in[i], ck.out, ck.npcs, ck.ni, w, ck.hooks, ck.targets); err != nil {
		return fmt.Errorf("site %d wrapper: %w", i, err)
	}
	ck.counts.Sites++
	return nil
}

// siteCtx is the context a site's prelude initializes: none in a callback or
// a function the context is passed to, whose prologue did so already.
func siteCtx(targets targetBindings, site int) *CtxSource {
	if callbackSite(targets, site) {
		return nil
	}
	return targets.ctxForSite(site)
}

// callbackSite reports a site whose function's prologue fills its context slot.
func callbackSite(targets targetBindings, site int) bool {
	ctx := targets.ctxForSite(site)
	return ctx != nil && (ctx.Param != 0 || len(ctx.Pass) != 0)
}

// body returns the instructions reachable from start through jumps and
// fall-through, without following calls.
func body(in asm.Instructions, pcs []int, index map[int]int, start int) map[int]bool {
	seen := map[int]bool{}
	work := []int{start}
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		if i < 0 || i >= len(in) || seen[i] {
			continue
		}
		seen[i] = true
		ins := in[i]
		if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() != asm.Call && ins.OpCode.JumpOp() != asm.Exit {
			if t, err := target(in, pcs, index, i); err == nil {
				work = append(work, t)
			}
		}
		if !terminal(ins) {
			work = append(work, i+1)
		}
	}
	return seen
}

func stackAudit(ins asm.Instruction, floor int) error {
	cl := ins.OpCode.Class()
	if cl == asm.LdXClass && ins.Src == asm.RFP || (cl == asm.StClass || cl == asm.StXClass) && ins.Dst == asm.RFP {
		if int(ins.Offset) < floor {
			return reject(StackAudit, "direct stack access %d below audit %d", ins.Offset, floor)
		}
	}
	return nil
}
func supportedHelper(ins asm.Instruction) bool {
	if !ins.IsBuiltinCall() {
		return false
	}
	switch asm.BuiltinFunc(ins.Constant) {
	case asm.FnMapLookupElem, asm.FnMapLookupPercpuElem, asm.FnMapUpdateElem, asm.FnMapDeleteElem, asm.FnMapPushElem, asm.FnMapPopElem, asm.FnMapPeekElem, asm.FnTailCall:
		return true
	}
	return false
}

// callTargetCentre reports a call that a call target may follow: a helper
// outside the map helpers and the tail call, or a kernel function.
func callTargetCentre(ins asm.Instruction) bool {
	return ins.IsBuiltinCall() && !supportedHelper(ins) || ins.IsKfuncCall()
}

// originalFunctionStarts are the original indices that start a function:
// 0, the start of every trusted frame floor, the target of every function
// reference, and every instruction carrying BTF function info.
func originalFunctionStarts(in asm.Instructions, frames []FrameFloor) map[int]bool {
	starts := map[int]bool{0: true}
	for _, frame := range frames {
		starts[frame.Start] = true
	}
	pcs, index := slots(in)
	for i := range in {
		if in[i].IsFunctionReference() {
			if t, err := target(in, pcs, index, i); err == nil {
				starts[t] = true
			}
		}
		if btf.FuncMetadata(&in[i]) != nil {
			starts[i] = true
		}
	}
	return starts
}

// callTargetPosition gives the reason a call target cannot be at original
// index site by its position, the transformer's reasons for not planning
// one there: an original call right before or after it, whose run of
// inserted code the validators could not tell from its own, or the start of
// its function, where code inserted before the call cannot be told from the
// function's prologue.
func callTargetPosition(in asm.Instructions, starts map[int]bool, site int) string {
	isCall := func(j int) bool {
		return j >= 0 && j < len(in) && in[j].OpCode.Class().IsJump() && in[j].OpCode.JumpOp() == asm.Call
	}
	switch {
	case isCall(site-1) || isCall(site+1):
		return "the instruction before or after the call is a call"
	case starts[site]:
		return "the call is the first instruction of its function"
	}
	return ""
}

// callbackHelper reports the helpers that take a callback (ARG_PTR_TO_FUNC
// in Linux 6.12 and 7.0): a hook after one is outside the proof's premise S0.
// It covers helpers only. Kernel functions that take a callback, take a lock
// or do not return once are refused by the transformer's deny-list, since
// the checker cannot see kernel-function names.
func callbackHelper(id asm.BuiltinFunc) bool {
	switch id {
	case asm.FnForEachMapElem, asm.FnTimerSetCallback, asm.FnFindVma, asm.FnLoop, asm.FnUserRingbufDrain:
		return true
	}
	return false
}
func stackSpill(ins asm.Instruction) bool {
	return ins.OpCode == asm.StoreMem(asm.RFP, 0, asm.R0, asm.DWord).OpCode && ins.Dst == asm.RFP
}

// checkBefore checks is, the prelude inserted before the helper or call at a
// site in the frame with floor f: it is one of the spill sequences of that
// helper or, when call is not nil, the one of that call target, and every
// slot it names is inside the stack.
func checkBefore(helper asm.Instruction, is asm.Instructions, f, lowest int, ctx *CtxSource, call *targetBinding) error {
	p := prelude{f: f, lowest: lowest, ctx: ctx}
	var variants []asm.Instructions
	if call != nil {
		variants = p.callVariants(call)
	} else {
		for _, withMap := range []bool{false, true} {
			variants = append(variants, p.helperVariants(helper, withMap)...)
		}
	}
	if slices.ContainsFunc(variants, func(v asm.Instructions) bool { return equal(is, v) }) {
		for _, ins := range is {
			if int(ins.Offset) < stackBottom {
				return reject(SpillBounds, "stack spill outside frame")
			}
		}
		return nil
	}
	if ctx != nil {
		return reject(CtxProvenance, "callee context initialization does not match its premise")
	}
	return reject(PreludeShape, "not a helper observation spill sequence")
}

// prelude builds the spill sequences checkBefore accepts at one site: the
// frame floor its slots are relative to, the trusted stack floor of its
// function, and the context source its target names, if any.
type prelude struct {
	f, lowest int
	ctx       *CtxSource
}

// spill is the store of r into the stack slot at off.
func spill(off int, r asm.Register) asm.Instruction {
	return asm.StoreMem(asm.RFP, int16(off), r, asm.DWord)
}

// withCtx appends to v the initialization of the context slot from the
// source the premise names: nothing without a premise, a store of R6-R9, or
// a load of an aligned slot at or above the stack floor through R0 and its
// store. It is nil for any other source.
func (p prelude) withCtx(v asm.Instructions) asm.Instructions {
	f, lowest, ctx := p.f, p.lowest, p.ctx
	if ctx == nil {
		return v
	}
	switch {
	case ctx.Reg >= int(asm.R6) && ctx.Reg <= int(asm.R9) && ctx.Slot == 0:
		return append(v, spill(f+slotContext, asm.Register(ctx.Reg)))
	case ctx.Reg == 0 && int(ctx.Slot) >= lowest && ctx.Slot <= -8 && ctx.Slot%8 == 0:
		return append(v, asm.LoadMem(asm.R0, asm.RFP, ctx.Slot, asm.DWord), spill(f+slotContext, asm.R0))
	default:
		return nil
	}
}

// callVariants lists the preludes of a call target, at most one.
func (p prelude) callVariants(call *targetBinding) []asm.Instructions {
	// The callee's argument register goes to the key slot before the
	// context initialization; without an argument, only the latter.
	v := asm.Instructions{}
	if call.argReg != 0 {
		v = asm.Instructions{spill(p.f+slotKey, asm.Register(call.argReg))}
	}
	if v = p.withCtx(v); v != nil {
		return []asm.Instructions{v}
	}
	return nil
}

// helperVariants lists the preludes of a map helper or a tail call, with
// the spill of its map if withMap.
func (p prelude) helperVariants(helper asm.Instruction, withMap bool) []asm.Instructions {
	if helperID(helper) == asm.FnTailCall {
		return p.tailCallVariants(withMap)
	}
	if v := p.withCtx(p.helperSpills(helper, withMap)); v != nil {
		return []asm.Instructions{v}
	}
	return nil
}

// tailCallVariants is the two preludes of a tail call: the spill of its
// index and, withMap, of its map, alone and followed by the initialization
// of the context slot from R1.
func (p prelude) tailCallVariants(withMap bool) []asm.Instructions {
	f := p.f
	v := asm.Instructions{spill(f+slotKey, asm.R3)}
	if withMap {
		v = append(v, spill(f+slotMap, asm.R2))
	}
	without := slices.Clone(v)
	return []asm.Instructions{without, append(v, spill(f+slotContext, asm.R1))}
}

// helperSpills is the argument spills before a map helper other than a tail
// call: R2, then an update's flags and value or a push's flags and, withMap,
// the map.
func (p prelude) helperSpills(helper asm.Instruction, withMap bool) asm.Instructions {
	f := p.f
	v := asm.Instructions{spill(f+slotKey, asm.R2)}
	switch helperID(helper) {
	case asm.FnMapUpdateElem:
		at := f + slotMap
		if withMap {
			at = f + slotValue
		}
		v = append(v, spill(f+slotResult, asm.R4), spill(at, asm.R3))
	case asm.FnMapPushElem:
		v = append(v, spill(f+slotResult, asm.R3))
	}
	if withMap {
		v = append(v, spill(f+slotMap, asm.R1))
	}
	return v
}
func equal(a, b asm.Instructions) bool { return slices.EqualFunc(a, b, same) }

func isU32Hook(is asm.Instructions) bool {
	return equal(is, asm.Instructions{asm.Mov.Reg32(asm.R0, asm.R1), asm.Xor.Reg32(asm.R0, asm.R2), asm.Return()})
}
func checkHook(is asm.Instructions) error {
	if isU32Hook(is) || equal(is, asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}) {
		return nil
	}
	// A 4- or 8-byte read of ctx at 0 (or 4-byte read at 76 for flow_dissector,
	// whose verifier forbids __sk_buff.len at 0 and allows __sk_buff.data at 76).
	// None of these reads has a side effect.
	validCtxRead := same(is[0], asm.LoadMem(asm.R0, asm.R1, 0, asm.Word)) ||
		same(is[0], asm.LoadMem(asm.R0, asm.R1, 0, asm.DWord)) ||
		same(is[0], asm.LoadMem(asm.R0, asm.R1, 76, asm.Word))
	if len(is) < 3 || !validCtxRead || !equal(is[len(is)-2:], asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}) {
		return reject(HookShape, "not an observer hook")
	}
	body := is[1 : len(is)-2]
	// Typed nullable pointer pairs, or untrusted fault-handled loads.
	for _, regs := range [][]asm.Register{nil, {asm.R2}, {asm.R2, asm.R3}, {asm.R3}, {asm.R3, asm.R4}, {asm.R3, asm.R4, asm.R5}} {
		plain, guarded := asm.Instructions{}, asm.Instructions{}
		for _, r := range regs {
			load := asm.LoadMem(asm.R0, r, 0, asm.Byte)
			plain = append(plain, load)
			j := asm.JEq.Imm(r, 0, "")
			j.Offset = 1
			guarded = append(guarded, j, load)
		}
		if equal(body, plain) || equal(body, guarded) {
			return nil
		}
	}
	return reject(HookBody, "not an observer pointer-read sequence (stores/calls forbidden)")
}

// checkWrapperPrelude accepts only the load of a planned ctx source into R4.
// R4 is dead there: a lookup reads R1, R2 and, per-CPU, R3, and R1-R5 are
// unreadable after a helper.
func checkWrapperPrelude(ins asm.Instruction, ctx *CtxSource, lowest, f int, entryCtx bool) error {
	var want asm.Instruction
	switch {
	case ctx != nil && (ctx.Param != 0 || len(ctx.Pass) != 0):
		// Its Slot is zero: the context reaches the site through the
		// function's prologue, which a wrapped site never has.
		return reject(WrapperPrelude, "a callback or passed context has no wrapper prelude")
	case ctx != nil && ctx.Reg != 0:
		want = asm.Mov.Reg(asm.R4, asm.Register(ctx.Reg))
	case ctx != nil:
		if ctx.Slot >= 0 {
			return reject(WrapperPrelude, "wrapper context slot %d is not below r10", ctx.Slot)
		}
		if int(ctx.Slot) < lowest {
			return reject(CtxProvenance, "wrapper context slot %d is below the frame floor", ctx.Slot)
		}
		want = asm.LoadMem(asm.R4, asm.RFP, ctx.Slot, asm.DWord)
	case entryCtx && f+slotContext >= stackBottom:
		want = asm.LoadMem(asm.R4, asm.RFP, int16(f+slotContext), asm.DWord)
	default:
		return reject(WrapperPrelude, "site outside the entry frame has no planned context source")
	}
	if !same(ins, want) {
		return reject(WrapperPrelude, "not the planned context load into R4")
	}
	return nil
}

// checkWrapper accepts exactly the function pkg/inject generates in place of
// this site's lookup helper, built from the site's plan. A wrapped site is the
// original helper call in a callee:
//   - The helper is the original's, with the original's R1, R2 and R3: nothing
//     writes them between the site and the helper.
//   - R0 returns to the caller unchanged on every path: it goes to R8 at once
//     and comes back after the hook. What the caller reads afterwards is what
//     it read after the helper, since R1-R5 are unreadable either way.
//   - The caller's R6-R10 and stack stay intact: the wrapper names no R10, and
//     the BPF calling convention gives a callee its own R6-R9.
//   - Each result arm the plan names calls its hook with the planned arguments
//     and no others: R6 is R4 on entry, the ctx of checkWrapperPrelude; R7 the
//     key; R0 the value; R9 the map, kept only when a hook takes it; the site
//     is the planned immediate. An arm the plan does not name calls nothing.
//
// The guard may test for a hit or a miss first; anything else fails closed.
func checkWrapper(site int, helper asm.Instruction, out asm.Instructions, pcs []int, idx map[int]int, w Span, hooks map[int]bool, targets targetBindings) error {
	if c := asm.BuiltinFunc(helper.Constant); !helper.IsBuiltinCall() || c != asm.FnMapLookupElem && c != asm.FnMapLookupPercpuElem {
		return reject(WrapperShape, "only a lookup helper can move into a wrapper")
	}
	plan, err := plannedWrapper(site, targets)
	if err != nil {
		return err
	}
	head := plan.head(helper)
	tail := asm.Instructions{asm.Mov.Reg(asm.R0, asm.R8), asm.Return()}
	is := out[w.Start:w.End]
	bodies := plan.bodies()
	k := slices.IndexFunc(bodies, func(body asm.Instructions) bool {
		return sameWrapper(is, slices.Concat(head, body, tail))
	})
	if k < 0 {
		return reject(WrapperShape, "not the planned lookup wrapper body")
	}
	body := bodies[k]
	first, second := plan.arms(body)
	n := 0
	for j := range body {
		if !body[j].IsFunctionCall() {
			continue
		}
		when := first
		if n > 0 {
			when = second
		}
		n++
		if _, err := hookCall(out, pcs, idx, w.Start+len(head)+j, hooks, targets, site, when, true); err != nil {
			return err
		}
	}
	return nil
}

// wrapperPlan is what a wrapped site's targets plan for its wrapper: the
// hook of each result arm, or nil for an arm that calls nothing, together
// with each arm's planned argument moves and call.
type wrapperPlan struct {
	hit, miss     *targetBinding
	onHit, onMiss asm.Instructions
}

// plannedWrapper is the plan of the wrapper of site: at least one result arm
// has a target, and each target has its planned arguments.
func plannedWrapper(site int, targets targetBindings) (wrapperPlan, error) {
	hit, miss := targets.arm(site, TargetHit), targets.arm(site, TargetMiss)
	if hit == nil && miss == nil {
		return wrapperPlan{}, reject(CallTarget, "wrapped site %d has no planned hook", site)
	}
	plan := wrapperPlan{hit: hit, miss: miss}
	var err error
	if hit != nil {
		if plan.onHit, err = wrapperArm(site, hit); err != nil {
			return wrapperPlan{}, err
		}
	}
	if miss != nil {
		if plan.onMiss, err = wrapperArm(site, miss); err != nil {
			return wrapperPlan{}, err
		}
	}
	return plan, nil
}

// head is the start of the wrapper, up to the copy of the helper's result:
// it keeps the context and the key, and the map when a planned hook takes
// it, and runs the helper.
func (p wrapperPlan) head(helper asm.Instruction) asm.Instructions {
	withMap := false
	for _, b := range []*targetBinding{p.hit, p.miss} {
		withMap = withMap || b != nil && slices.Contains(b.args, ArgMap)
	}
	head := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R4), asm.Mov.Reg(asm.R7, asm.R2)}
	if withMap {
		head = append(head, asm.Mov.Reg(asm.R9, asm.R1))
	}
	return append(head, helper, asm.Mov.Reg(asm.R8, asm.R0))
}

// bodies lists what the plan allows between the head and the tail of the
// wrapper: the result guard, which may test for a hit or a miss first, and
// the planned arms.
func (p wrapperPlan) bodies() []asm.Instructions {
	switch {
	case p.hit != nil && p.miss != nil:
		return []asm.Instructions{
			slices.Concat(asm.Instructions{wrapperGuard(asm.JEq, len(p.onHit)+1)}, p.onHit, asm.Instructions{jaBy(len(p.onMiss))}, p.onMiss),
			slices.Concat(asm.Instructions{wrapperGuard(asm.JNE, len(p.onMiss)+1)}, p.onMiss, asm.Instructions{jaBy(len(p.onHit))}, p.onHit),
		}
	case p.hit != nil:
		return []asm.Instructions{
			slices.Concat(asm.Instructions{wrapperGuard(asm.JEq, len(p.onHit))}, p.onHit),
			slices.Concat(asm.Instructions{wrapperGuard(asm.JNE, 1), jaBy(len(p.onHit))}, p.onHit),
		}
	default:
		return []asm.Instructions{slices.Concat(asm.Instructions{wrapperGuard(asm.JNE, len(p.onMiss))}, p.onMiss)}
	}
}

// arms gives the result arm of the first hook call in body, one of bodies,
// and of the second.
func (p wrapperPlan) arms(body asm.Instructions) (first, second TargetWhen) {
	// The arm that runs on a hit is the one after a JEq guard.
	first, second = TargetHit, TargetMiss
	if body[0].OpCode.JumpOp() == asm.JNE {
		first, second = TargetMiss, TargetHit
	}
	if p.hit == nil || p.miss == nil {
		first, second = TargetMiss, TargetMiss
		if p.miss == nil {
			first, second = TargetHit, TargetHit
		}
	}
	return first, second
}

// wrapperArm is an arm's argument moves and its call, whose target hookCall
// checks. Every argument role must be one a lookup wrapper can supply.
func wrapperArm(site int, b *targetBinding) (asm.Instructions, error) {
	if b.args == nil {
		return nil, inputError(InputTarget, "wrapped site %d target has no planned arguments", site)
	}
	from := map[ArgRole]asm.Register{ArgCtx: asm.R6, ArgKey: asm.R7, ArgValue: asm.R0, ArgMap: asm.R9}
	var is asm.Instructions
	for i, role := range b.args {
		if role == ArgSite {
			is = append(is, asm.Mov.Imm32(asm.R1+asm.Register(i), b.sitePC))
			continue
		}
		reg, ok := from[role]
		if !ok {
			return nil, inputError(InputTarget, "wrapped site %d target has unsupported wrapper argument role %q", site, role)
		}
		is = append(is, asm.Mov.Reg(asm.R1+asm.Register(i), reg))
	}
	return append(is, asm.Call.Label("")), nil
}

// wrapperGuard is the test of the helper's result against zero that
// branches by offset: j is JEq, taken on a miss, or JNE, taken on a hit.
func wrapperGuard(j asm.JumpOp, offset int) asm.Instruction {
	ins := asm.JEq.Imm(asm.R0, 0, "")
	if j == asm.JNE {
		ins = asm.JNE.Imm(asm.R0, 0, "")
	}
	ins.Offset = int16(offset)
	return ins
}

// sameWrapper reports whether the wrapper is is want, taking any call to
// another BPF function for a call in want.
func sameWrapper(is, want asm.Instructions) bool {
	call := asm.Call.Label("")
	return len(want) == len(is) && slices.EqualFunc(is, want, func(a, b asm.Instruction) bool {
		if b.OpCode == call.OpCode && b.Src == call.Src {
			return a.IsFunctionCall() && a.OpCode == call.OpCode
		}
		return same(a, b)
	})
}

func jaBy(n int) asm.Instruction {
	ja := asm.Ja.Label("")
	ja.Offset = int16(n)
	return ja
}

type targetKey struct {
	site int
	when TargetWhen
}

type targetBinding struct {
	hook   int
	used   bool
	ctx    *CtxSource
	args   []ArgRole
	sitePC int32
	argReg int
	call   bool // args is one of the callABIs
}

type targetBindings map[targetKey]*targetBinding

// sorted returns the keys by site and then by condition: a loop that may
// stop at an error takes the targets in this order, so that the error it
// reports is that of the lowest site and not of the map's order.
func (b targetBindings) sorted() []targetKey {
	return slices.SortedFunc(maps.Keys(b), func(x, y targetKey) int {
		return cmp.Or(cmp.Compare(x.site, y.site), cmp.Compare(x.when, y.when))
	})
}

func newTargetBindings(targets []SiteTarget, sites int, hooks map[int]bool) (targetBindings, error) {
	b := make(targetBindings, len(targets))
	whenBySite := map[int][]string{} // conditions in input order
	ctxBySite := map[int]CtxSource{}
	ctxSet := map[int]bool{}
	for _, target := range targets {
		if target.Site < -1 || target.Site >= sites || !hooks[target.Hook] {
			return nil, inputError(InputTarget, "invalid site target %+v", target)
		}
		if target.Ctx != nil && (target.Site < 0 || !validCtxSource(target.Ctx, sites)) {
			return nil, inputError(InputTarget, "invalid context source in site target %+v", target)
		}
		ctx := CtxSource{}
		if target.Ctx != nil {
			ctx = *target.Ctx
		}
		if prior, ok := ctxBySite[target.Site]; ok && (!prior.equal(ctx) || ctxSet[target.Site] != (target.Ctx != nil)) {
			return nil, inputError(InputTarget, "inconsistent context sources at site %d", target.Site)
		}
		ctxBySite[target.Site] = ctx
		ctxSet[target.Site] = target.Ctx != nil
		call, err := plannedHook(target)
		if err != nil {
			return nil, err
		}
		key := targetKey{target.Site, target.When}
		if _, ok := b[key]; ok {
			return nil, inputError(InputTarget, "duplicate site target site=%d when=%s", target.Site, target.When)
		}
		b[key] = &targetBinding{hook: target.Hook, ctx: target.Ctx, args: target.Args, sitePC: target.SitePC, argReg: target.ArgReg, call: call}
		whenBySite[target.Site] = append(whenBySite[target.Site], string(target.When))
	}
	for _, target := range targets {
		if when := whenBySite[target.Site]; b[targetKey{target.Site, target.When}].call && len(when) > 1 {
			return nil, inputError(InputTarget, "call site %d has a second target: conditions %s", target.Site, strings.Join(when, ", "))
		}
	}
	return b, nil
}

// validCtxSource reports whether ctx is one of the four context sources, in
// a program of sites instructions: a register R6-R9, an aligned slot in the
// frame, a callback parameter with its entry-frame offset, or a list of
// functions the context is passed through.
func validCtxSource(ctx *CtxSource, sites int) bool {
	plain := ctx.Param == 0 && ctx.Arg == 0 && len(ctx.Pass) == 0
	validReg := plain && ctx.Reg >= int(asm.R6) && ctx.Reg <= int(asm.R9) && ctx.Slot == 0
	validSlot := plain && ctx.Reg == 0 && ctx.Slot <= -8 && ctx.Slot >= stackBottom && ctx.Slot%8 == 0
	validCallback := ctx.Reg == 0 && ctx.Slot == 0 && len(ctx.Pass) == 0 && (ctx.Param == int(asm.R2) || ctx.Param == int(asm.R4)) && ctx.Arg <= -8 && ctx.Arg >= stackBottom
	validPass := ctx.Reg == 0 && ctx.Slot == 0 && ctx.Param == 0 && ctx.Arg == 0 && len(ctx.Pass) != 0
	for _, frame := range ctx.Pass {
		validPass = validPass && frame.Start > 0 && frame.Start < sites && frame.Reg >= int(asm.R1) && frame.Reg <= int(asm.R5)
	}
	return validReg || validSlot || validCallback || validPass
}

// plannedHook checks what a target says of its hook alone: the condition,
// the argument list, the argument register and the site PC. It reports
// whether the target is a call target.
func plannedHook(target SiteTarget) (bool, error) {
	switch target.When {
	case TargetHit, TargetMiss, TargetAny, TargetError:
	default:
		return false, inputError(InputTarget, "invalid site target condition %q", target.When)
	}
	call := isCallABI(target.Args)
	if target.Args != nil && (target.Site < 0 || !call && !slices.ContainsFunc(lookupABIs, func(abi []ArgRole) bool { return slices.Equal(abi, target.Args) })) {
		return false, inputError(InputTarget, "invalid hook arguments in site target %+v", target)
	}
	if hasArg := slices.Contains(target.Args, ArgArg); hasArg != (target.ArgReg != 0) || target.ArgReg < 0 || target.ArgReg > int(asm.R5) {
		return false, inputError(InputTarget, "argument register %d does not match the hook arguments in site target %+v", target.ArgReg, target)
	}
	if call && target.When != TargetAny {
		return false, inputError(InputTarget, "call site target on condition %q, not any: %+v", target.When, target)
	}
	if target.SitePC != 0 && !slices.Contains(target.Args, ArgSite) || target.SitePC < 0 {
		return false, inputError(InputTarget, "site PC without a site argument in site target %+v", target)
	}
	return call, nil
}

// callAt is the call target planned at site, or nil.
func (b targetBindings) callAt(site int) *targetBinding {
	if target := b[targetKey{site, TargetAny}]; target != nil && target.call {
		return target
	}
	return nil
}

func (b targetBindings) ctxForSite(site int) *CtxSource {
	var found *CtxSource
	for key, target := range b {
		if key.site != site || target.ctx == nil {
			continue
		}
		if found == nil {
			copy := *target.ctx
			found = &copy
		}
	}
	return found
}

// arm is the target of a lookup result arm: its own, or the site's any.
func (b targetBindings) arm(site int, when TargetWhen) *targetBinding {
	if target := b[targetKey{site, when}]; target != nil {
		return target
	}
	return b[targetKey{site, TargetAny}]
}

func (b targetBindings) consume(site int, when TargetWhen, hook int, lookupArm bool) (*targetBinding, error) {
	target := b[targetKey{site, when}]
	if target == nil && lookupArm {
		target = b.arm(site, when)
	}
	if target == nil {
		for planned := range b {
			if planned.site == site {
				return nil, reject(CallTarget, "site %d has no target for %s", site, when)
			}
		}
		if len(b) != 0 {
			return nil, reject(CallTarget, "call at unplanned site %d", site)
		}
		return nil, inputError(InputTargetMissing, "site %d has no target binding", site)
	}
	if hook != target.hook {
		return nil, reject(CallTarget, "site %d %s call targets hook %d; expected %d", site, when, hook, target.hook)
	}
	target.used = true
	return target, nil
}

// planned reports whether the plan expects a hook on this result arm.
func (b targetBindings) planned(site int, when TargetWhen, lookup bool) bool {
	if b[targetKey{site, when}] != nil {
		return true
	}
	return lookup && (when == TargetHit || when == TargetMiss) && b[targetKey{site, TargetAny}] != nil
}

func (b targetBindings) checkUsed() error {
	for _, key := range b.sorted() {
		if target := b[key]; !target.used {
			return reject(CallTarget, "planned site target is not called: site=%d when=%s hook=%d", key.site, key.when, target.hook)
		}
	}
	return nil
}

func hookCall(out asm.Instructions, pcs []int, idx map[int]int, j int, hooks map[int]bool, targets targetBindings, site int, when TargetWhen, lookupArm bool) (*targetBinding, error) {
	ins := out[j]
	if !ins.IsFunctionCall() {
		return nil, reject(CallKind, "inserted call is not bpf-to-bpf")
	}
	t, e := target(out, pcs, idx, j)
	if e != nil {
		return nil, e
	}
	if !hooks[t] {
		return nil, reject(CallTarget, "inserted call targets non-hook %d", t)
	}
	return targets.consume(site, when, t, lookupArm)
}
func checkEntry(is, out asm.Instructions, pcs []int, idx map[int]int, js []int, hooks map[int]bool, targets targetBindings, f int) error {
	if !same(is[0], asm.StoreMem(asm.RFP, int16(f+slotContext), asm.R1, asm.DWord)) || f+slotContext < stackBottom {
		return reject(EntrySpill, "not entry context spill")
	}
	if len(is) == 1 {
		return nil
	}
	call := 1
	if len(is) == 7 {
		if !equal(is[1:5], asm.Instructions{asm.Mov.Imm32(asm.R2, -1), asm.Mov.Imm(asm.R3, 0), asm.Mov.Imm(asm.R4, 0), asm.Mov.Imm(asm.R5, 0)}) {
			return reject(EntryArguments, "invalid dispatch entry arguments")
		}
		call = 5
	}
	if len(is) != call+2 || !same(is[len(is)-1], asm.LoadMem(asm.R1, asm.RFP, int16(f+slotContext), asm.DWord)) {
		return reject(EntryRestore, "not entry call/restore")
	}
	_, err := hookCall(out, pcs, idx, js[call], hooks, targets, -1, TargetAny, false)
	return err
}

func terminal(ins asm.Instruction) bool {
	return ins.OpCode.Class().IsJump() && (ins.OpCode.JumpOp() == asm.Exit || ins.OpCode.JumpOp() == asm.Ja)
}

func differingFields(a, b asm.Instruction) string {
	var fields []string
	if a.OpCode != b.OpCode {
		fields = append(fields, fmt.Sprintf("opcode %s -> %s", a.OpCode, b.OpCode))
	}
	if a.Dst != b.Dst {
		fields = append(fields, fmt.Sprintf("dst %s -> %s", a.Dst, b.Dst))
	}
	if a.Src != b.Src {
		fields = append(fields, fmt.Sprintf("src %s -> %s", a.Src, b.Src))
	}
	if a.Offset != b.Offset {
		fields = append(fields, fmt.Sprintf("offset %d -> %d", a.Offset, b.Offset))
	}
	if a.Constant != b.Constant {
		fields = append(fields, fmt.Sprintf("constant %d -> %d", a.Constant, b.Constant))
	}
	return strings.Join(fields, ", ")
}
