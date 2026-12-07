package injectcheck

import (
	"cmp"
	"maps"
	"slices"

	"github.com/cilium/ebpf/asm"
)

// passCall is a direct call, at original index at, inside the function that
// starts at caller.
type passCall struct{ at, caller int }

type passPremise struct {
	frame PassFrame
	calls []passCall // every call to the function, unless the frame is Saved
}

// passFrames collects the passed-context premises of the site targets and
// re-derives each from the original stream: the function is called directly
// and never used as a callback; unless Saved, it reads its register before
// writing it on no path (by liveness), and every call to it lies in the entry or in another
// function with a premise, whose slot the call loads from. It returns the
// premises by function start and the function start of each site that names
// one. No frame floor may start inside such a function, or inside the entry
// when a call there passes the context, after its start: the slot would move
// or be overwritten by the original code.
func passFrames(in asm.Instructions, pcs []int, index map[int]int, targets targetBindings, frames []FrameFloor) (map[int]passPremise, map[int]int, error) {
	s, err := newPassScan(in, pcs, index)
	if err != nil {
		return nil, nil, err
	}
	owner, err := s.collect(targets)
	if err != nil {
		return nil, nil, err
	}
	out := map[int]passPremise{}
	for _, start := range slices.Sorted(maps.Keys(s.premises)) {
		premise, err := s.derive(start)
		if err != nil {
			return nil, nil, err
		}
		out[start] = premise
	}
	for _, frame := range frames {
		inside := s.fromEntry && frame.Start != 0 && s.bodyOf(0)[frame.Start]
		for start := range out {
			inside = inside || frame.Start != start && s.bodyOf(start)[frame.Start]
		}
		if inside {
			return nil, nil, reject(CtxProvenance, "a frame floor starts at %d, inside a function the context is passed through", frame.Start)
		}
	}
	return out, owner, nil
}

// passScan is what passFrames reads off the original stream, and what it
// has collected from the targets so far.
type passScan struct {
	in    asm.Instructions
	pcs   []int
	index map[int]int

	refs   map[int]bool         // the starts of the functions whose address is loaded
	calls  map[int][]int        // the direct calls to a function, by its start
	starts []int                // 0 and the target of every function reference
	bodies map[int]map[int]bool // the bodies bodyOf has computed, by function start

	premises  map[int]PassFrame // the premise of each function the targets name, by its start
	live      []uint16          // the checker's liveness, computed on first use
	fromEntry bool              // a call in the entry passes the context
}

// newPassScan resolves the original's function references into the
// callback references and direct calls passFrames needs.
func newPassScan(in asm.Instructions, pcs []int, index map[int]int) (*passScan, error) {
	s := &passScan{
		in: in, pcs: pcs, index: index,
		refs: map[int]bool{}, calls: map[int][]int{}, starts: []int{0},
		bodies: map[int]map[int]bool{}, premises: map[int]PassFrame{},
	}
	for i, ins := range in {
		if !ins.IsFunctionReference() {
			continue
		}
		t, err := target(in, pcs, index, i)
		if err != nil {
			return nil, inputError(InputOriginalCFG, "original edge: %v", err)
		}
		if ins.IsLoadOfFunctionPointer() {
			s.refs[t] = true
		} else {
			s.calls[t] = append(s.calls[t], i)
		}
		s.starts = append(s.starts, t)
	}
	return s, nil
}

// bodyOf is the body of the function at start, computed once.
func (s *passScan) bodyOf(start int) map[int]bool {
	if s.bodies[start] == nil {
		s.bodies[start] = body(s.in, s.pcs, s.index, start)
	}
	return s.bodies[start]
}

// ownerOf returns the function containing i: the closest start at or
// before it, from which i must be reachable.
func (s *passScan) ownerOf(i int) int {
	best := -1
	for _, start := range s.starts {
		if start <= i && start > best {
			best = start
		}
	}
	if best < 0 || !s.bodyOf(best)[i] {
		return -1
	}
	return best
}

// collect gathers the passed-context premises the targets name, which must
// agree on each function, and returns the function start of each site that
// names one: the first function of its list, from which the site must be
// reachable.
func (s *passScan) collect(targets targetBindings) (map[int]int, error) {
	owner := map[int]int{}
	keys := slices.SortedFunc(maps.Keys(targets), func(a, b targetKey) int { return cmp.Or(cmp.Compare(a.site, b.site), cmp.Compare(a.when, b.when)) })
	for _, key := range keys {
		ctx := targets[key].ctx
		if ctx == nil || len(ctx.Pass) == 0 {
			continue
		}
		for _, frame := range ctx.Pass {
			if prior, ok := s.premises[frame.Start]; ok && prior != frame {
				return nil, inputError(InputTarget, "inconsistent passed-context premises for the function at %d", frame.Start)
			}
			s.premises[frame.Start] = frame
		}
		if start := ctx.Pass[0].Start; !s.bodyOf(start)[key.site] {
			return nil, reject(CtxProvenance, "site %d is not reachable from the function at %d its context premise names", key.site, start)
		} else {
			owner[key.site] = start
		}
	}
	return owner, nil
}

// derive re-derives the premise of the function at start from the original
// stream: it is called directly and never used as a callback and, unless
// Saved, it reads its register before writing it on no path, and every call
// to it lies in the entry or in another function with a premise.
func (s *passScan) derive(start int) (passPremise, error) {
	frame := s.premises[start]
	switch {
	case s.refs[start]:
		return passPremise{}, reject(CtxProvenance, "the function at %d the context is passed to is used as a callback", start)
	case len(s.calls[start]) == 0:
		return passPremise{}, reject(CtxProvenance, "the function at %d the context is passed to is never called directly", start)
	}
	premise := passPremise{frame: frame}
	if frame.Saved {
		return premise, nil
	}
	// Read-before-write comes from the checker's own liveness, not from the
	// transformer's analysis: a helper reads its prototype's arguments, an
	// unknown helper or kfunc R1-R5, a legacy packet load every register, a
	// subprogram call what its callee reads, and an atomic its operands.
	if s.live == nil {
		var err error
		if s.live, err = liveness(s.in, s.pcs, s.index); err != nil {
			return passPremise{}, err
		}
	}
	if s.live[start]&(1<<frame.Reg) != 0 {
		return passPremise{}, reject(CtxProvenance, "the function at %d reads r%d before writing it, so it cannot take the context there", start, frame.Reg)
	}
	for _, at := range s.calls[start] {
		caller := s.ownerOf(at)
		if _, ok := s.premises[caller]; caller != 0 && !ok {
			return passPremise{}, reject(CtxProvenance, "the call at %d to the function at %d is in a function with no passed context", at, start)
		}
		s.fromEntry = s.fromEntry || caller == 0
		premise.calls = append(premise.calls, passCall{at: at, caller: caller})
	}
	return premise, nil
}
