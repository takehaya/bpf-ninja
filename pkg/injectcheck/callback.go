package injectcheck

import (
	"cmp"
	"maps"
	"slices"

	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/ctxflow"
)

// callbackFrames maps the start of each function holding a callback-context
// site to its premise, and each such site to that start, after re-deriving the
// premise from the original stream: the site is reachable from the start
// without a call, the function is never called directly, and every reference
// to it is reachable from instruction 0 and passes Param's helper R10+Arg,
// with no branch landing between `r3 = r10` and the helper call. Static
// linkage rests on the transformer's proof. With a callback, no frame floor
// may start inside the entry or a callback after its start, and an entry site
// may not name a context source: either could move or rewrite a context slot
// a callback reads or fills.
func callbackFrames(in asm.Instructions, pcs []int, index map[int]int, targets targetBindings, frames []FrameFloor) (map[int]CtxSource, map[int]int, error) {
	s, err := newCallbackScan(in, pcs, index)
	if err != nil {
		return nil, nil, err
	}
	keys := slices.SortedFunc(maps.Keys(targets), func(a, b targetKey) int { return cmp.Or(cmp.Compare(a.site, b.site), cmp.Compare(a.when, b.when)) })
	for _, key := range keys {
		binding := targets[key]
		if binding.ctx == nil || binding.ctx.Param == 0 {
			continue
		}
		if err := s.bind(key.site, *binding.ctx); err != nil {
			return nil, nil, err
		}
	}
	if len(s.out) != 0 {
		if err := s.checkSlots(targets, frames); err != nil {
			return nil, nil, err
		}
	}
	return s.out, s.owner, nil
}

// callbackScan is what callbackFrames reads off the original stream, and
// the premises it has re-derived from it so far.
type callbackScan struct {
	in    asm.Instructions
	pcs   []int
	index map[int]int

	refs      map[int][]int // the instructions that load a function's address, by its start
	calls     map[int]bool  // the starts of the functions called directly
	landings  map[int]bool  // the branch targets
	functions []int         // the target of every function reference
	entry     map[int]bool  // the body of the entry function

	bodies map[int]map[int]bool // the body of each callback, by its start
	out    map[int]CtxSource    // the premise of each callback, by its start
	owner  map[int]int          // the start of the callback holding each site
}

// newCallbackScan resolves the original's edges into the function
// references, direct calls and branch landings callbackFrames needs.
func newCallbackScan(in asm.Instructions, pcs []int, index map[int]int) (*callbackScan, error) {
	s := &callbackScan{
		in: in, pcs: pcs, index: index,
		refs: map[int][]int{}, calls: map[int]bool{}, landings: map[int]bool{}, functions: []int{},
		bodies: map[int]map[int]bool{}, out: map[int]CtxSource{}, owner: map[int]int{},
	}
	for i, ins := range in {
		if !edge(ins) {
			continue
		}
		t, err := target(in, pcs, index, i)
		if err != nil {
			return nil, inputError(InputOriginalCFG, "original edge: %v", err)
		}
		if !ins.IsFunctionReference() {
			s.landings[t] = true
			continue
		}
		s.functions = append(s.functions, t)
		if ins.IsLoadOfFunctionPointer() {
			s.refs[t] = append(s.refs[t], i)
		} else {
			s.calls[t] = true
		}
	}
	s.entry = body(in, pcs, index, 0)
	return s, nil
}

// functionOf is the closest referenced function start at or before site, or
// -1 when there is none.
func (s *callbackScan) functionOf(site int) int {
	start := -1
	for _, f := range s.functions {
		if f <= site && f > start {
			start = f
		}
	}
	return start
}

// bind assigns a site whose premise is the callback context ctx to the
// callback that holds it. The first site of a callback re-derives the
// premise from the references to that callback; a later one must name the
// same premise.
func (s *callbackScan) bind(site int, ctx CtxSource) error {
	start := s.functionOf(site)
	if start < 0 || len(s.refs[start]) == 0 {
		return reject(CtxProvenance, "site %d is not in a function used as a callback", site)
	}
	if s.bodies[start] == nil {
		s.bodies[start] = body(s.in, s.pcs, s.index, start)
	}
	if !s.bodies[start][site] {
		return reject(CtxProvenance, "site %d is not reachable from the callback at %d", site, start)
	}
	s.owner[site] = start
	if prior, ok := s.out[start]; ok {
		if !prior.equal(ctx) {
			return inputError(InputTarget, "inconsistent callback context premises in the function at %d", start)
		}
		return nil
	}
	s.out[start] = ctx
	if s.calls[start] {
		return reject(CtxProvenance, "the callback at %d is also called directly", start)
	}
	for _, ref := range s.refs[start] {
		if err := s.checkReference(start, ref, ctx); err != nil {
			return err
		}
	}
	return nil
}

// checkReference checks the reference at ref to the callback at start: it is
// reachable from instruction 0 and passes the helper the R10+Arg that ctx
// names in Param, with no branch landing between the context argument and
// the helper call.
func (s *callbackScan) checkReference(start, ref int, ctx CtxSource) error {
	if !s.entry[ref] {
		return reject(CtxProvenance, "the callback at %d is referenced outside the entry function", start)
	}
	use, from, call, why := ctxflow.CallbackCall(s.in, ref)
	if why != "" {
		return reject(CtxProvenance, "the callback at %d: %s", start, why)
	}
	if int(use.Param) != ctx.Param || use.Arg != ctx.Arg {
		return reject(CtxProvenance, "the callback at %d gets r%d = fp%d, not the premise's r%d = fp%d", start, use.Param, use.Arg, ctx.Param, ctx.Arg)
	}
	for j := from + 1; j <= call; j++ {
		if s.landings[j] {
			return reject(CtxProvenance, "a branch lands at %d, between the callback context at %d and the helper call at %d", j, from, call)
		}
	}
	return nil
}

// checkSlots checks, once there is a callback, that nothing moves or
// rewrites a context slot a callback reads or fills: no frame floor starts
// inside the entry or a callback after its start, and no entry site names a
// context source.
func (s *callbackScan) checkSlots(targets targetBindings, frames []FrameFloor) error {
	// A frame at an unreferenced root, such as an exception callback, is
	// outside both.
	for _, frame := range frames {
		inside := frame.Start != 0 && s.entry[frame.Start]
		for start, b := range s.bodies {
			inside = inside || frame.Start != start && b[frame.Start]
		}
		if inside {
			return reject(CtxProvenance, "a frame floor starts at %d, inside the entry or a callback", frame.Start)
		}
	}
	for _, key := range targets.sorted() {
		if binding := targets[key]; s.entry[key.site] && binding.ctx != nil && binding.ctx.Param == 0 && len(binding.ctx.Pass) == 0 {
			return reject(CtxProvenance, "entry site %d names a context source, which would rewrite the slot callbacks read", key.site)
		}
	}
	return nil
}
