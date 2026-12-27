package vocab

import (
	"maps"
	"slices"

	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

// HeaderPos says where the latest header of an out parameter lies.
type HeaderPos struct {
	Behind int // bytes from its start to the cursor, or UnknownDist
	// A write-back replaces a byte of the header at the layer's start.
	// Each of these holds when it does on some path.
	First   bool // it is the header at the layer's start
	Patched bool // a write-back replaced its byte
	NoSlot  bool // the write-back slot does not hold that byte
}

// UnknownDist is the distance of a header that lies at no compile-time
// constant: a variable-length skip moved the cursor since, or the paths
// to this point disagree.
const UnknownDist = -1

// HeaderDist holds the position of every out parameter some path has
// extracted, and of atCursor and layerStart.
type HeaderDist map[string]HeaderPos

const (
	// atCursor is the entry for a header extracted at the cursor's
	// position: First only while the cursor is at the layer's start.
	atCursor = ""
	// layerStart is the entry for the layer's start itself. A loop's back
	// edge leaves it alone, so inside a loop it is the distance the first
	// iteration starts at.
	layerStart = "<layer>"
)

// Move records a cursor advance of n bytes, or of UnknownDist.
func (d HeaderDist) Move(n int) {
	for param, pos := range d {
		if n == UnknownDist {
			pos.Behind = UnknownDist
		} else if pos.Behind != UnknownDist {
			pos.Behind += n
		}
		d[param] = pos
	}
	d[atCursor] = HeaderPos{NoSlot: true}
}

// merge widens d to what holds on the paths of o as well, and reports
// whether that changed it.
func (d HeaderDist) merge(o HeaderDist) bool {
	before := maps.Clone(d)
	for param := range o {
		if _, ok := d[param]; !ok {
			d[param] = HeaderPos{Behind: UnknownDist, NoSlot: true}
		}
	}
	for param, pos := range d {
		other, ok := o[param]
		if !ok || pos.Behind != other.Behind {
			pos.Behind = UnknownDist
		}
		// A path that never extracts the header gives the slot no value for it.
		if !ok {
			pos.NoSlot = true
		}
		pos.First = pos.First || other.First
		pos.Patched = pos.Patched || other.Patched
		pos.NoSlot = pos.NoSlot || other.NoSlot
		d[param] = pos
	}
	return !maps.Equal(before, d)
}

// TrackExtract records an extract in d, without the variable tail of its
// header. absorbed is set for a state inlined into a loop callback.
func (p *ProtocolSpec) TrackExtract(d HeaderDist, ex ExtractOp, absorbed bool) {
	pos := d[atCursor]
	d.Move(ex.HeaderSize / 8)
	pos.Behind = ex.HeaderSize / 8
	d[ex.OutParam] = pos

	ann := p.HeaderAnnotations[ex.HeaderName]
	if ann == nil || ann.WriteBack == nil {
		return
	}
	// Only the emit of a variable tail stores the byte, and an absorbed
	// state emits none.
	stored := p.SkipsTailAtExtract(ex.HeaderName) && !absorbed
	for param, pos := range d {
		pos.Patched = pos.Patched || pos.First
		pos.NoSlot = pos.NoSlot || !stored
		d[param] = pos
	}
}

// DefersPrimaryTail reports whether the variable_tail on headerName is
// applied as a post-machine absolute re-anchor of the cursor instead of
// inline at extract. True only for the primary header of an aux-stack
// walk (SRv6): the element-driven segment walk must read the variable
// region intact, so advancing the cursor by the full region at extract
// time would push the walk's first segment read past the segments.
func (p *ProtocolSpec) DefersPrimaryTail(headerName string) bool {
	if headerName != p.HeaderName {
		return false
	}
	_, _, ok := p.AuxWalkSegmentTail()
	return ok
}

// SkipsTailAtExtract reports whether extracting headerName also skips a
// variable tail behind it.
func (p *ProtocolSpec) SkipsTailAtExtract(headerName string) bool {
	ann := p.HeaderAnnotations[headerName]
	return ann != nil && ann.VariableTail != nil && !p.DefersPrimaryTail(headerName)
}

// resolveHeaderPositions computes the header positions at the entry of
// every state (HeadersAtEntry), over all paths into it (a loop's back edge
// is one of them), the distance of every state's entry and every extract
// from the layer's start, and from these the aux layouts. It is the only
// place that decides whether a distance is a compile-time constant.
func (p *ProtocolSpec) resolveHeaderPositions(primary *p4lite.Header) error {
	m := p.ParseStateMachine
	if m == nil {
		return nil
	}
	absorbed := map[int]bool{}
	for i, s := range m.States {
		maps.Copy(absorbed, MultiStateLoopAbsorbedStates(m.States, i))
		s.OffsetAtEntry = UnknownDist
	}
	m.States[m.EntryIdx].HeadersAtEntry = HeaderDist{atCursor: {First: true}, layerStart: {}}
	for work := []int{m.EntryIdx}; len(work) > 0; work = work[1:] {
		idx := work[0]
		out := p.runState(m.States[idx], absorbed[idx])
		targets := m.States[idx].Trans.EmittedTargets()
		selfLoop := slices.Contains(targets, idx)
		for _, succ := range targets {
			if succ < 0 { // accept or reject
				continue
			}
			next, from := m.States[succ], maps.Clone(out)
			switch {
			case next.HeadersAtEntry != nil && (succ == idx || absorbed[idx]):
				from[layerStart] = next.HeadersAtEntry[layerStart]
			case selfLoop: // out is after one iteration, the exit after any
				from[layerStart] = HeaderPos{Behind: UnknownDist}
			}
			if next.HeadersAtEntry == nil {
				next.HeadersAtEntry = from
				work = append(work, succ)
			} else if next.HeadersAtEntry.merge(from) {
				work = append(work, succ)
			}
		}
	}

	var err error
	if m.AuxLayouts, err = computeAuxLayouts(p, primary); err != nil {
		return err
	}
	return resolveOwnedStacks(m.States, m.StackRefs, m.AuxLayouts, p.Source)
}

// runState records the offsets of s and of its extracts, and returns the
// header positions after its body.
func (p *ProtocolSpec) runState(s *ParseState, absorbed bool) HeaderDist {
	out := maps.Clone(s.HeadersAtEntry)
	s.OffsetAtEntry = out[layerStart].Behind
	for i := range s.Extracts {
		ex := &s.Extracts[i]
		ex.Offset = out[layerStart].Behind
		p.TrackExtract(out, *ex, absorbed)
		if p.SkipsTailAtExtract(ex.HeaderName) {
			out.Move(UnknownDist)
		}
	}
	for _, adv := range s.Advances {
		if adv.Kind == AdvanceOpLiteral {
			out.Move(adv.LiteralBytes)
		} else {
			out.Move(UnknownDist)
		}
	}
	return out
}

// PushesWithGaps reports whether the loop that runs state idx, which
// pushes a stack entry, consumes other bytes between two entries.
func (m *ParseStateMachine) PushesWithGaps(idx int) bool {
	s := m.States[idx]
	consumes := func(s *ParseState) int { return len(s.Extracts) + len(s.Advances) }
	if slices.Contains(s.Trans.EmittedTargets(), idx) {
		return consumes(s) > 1
	}
	if !IsMultiStateLoopSibling(m.States, idx) {
		return false
	}
	n := 0
	for sib := range MultiStateLoopAbsorbedStates(m.States, LoopSiblingTarget(s)) {
		n += consumes(m.States[sib])
	}
	return n > 1
}

// IsCounterIsZero reports whether the select's keys are a single
// `<counter>.is_zero()` peek.
func (sel *SelectOp) IsCounterIsZero() bool {
	return sel != nil && len(sel.Keys) == 1 && sel.Keys[0].Kind == SelectKeyCounterIsZero
}

// EmittedCases returns the cases codegen emits for a select on packet
// bytes, and whether the default follows them: a case of wildcards only
// always matches, so what comes after it is dead.
func (sel *SelectOp) EmittedCases() ([]SelectCase, bool) {
	for i, kase := range sel.Cases {
		if !slices.ContainsFunc(kase.Values, func(v MatchVal) bool { return !v.IsWildcard }) {
			return sel.Cases[:i+1], false
		}
	}
	return sel.Cases, true
}

// ComparesKey reports whether an emitted case compares key i.
func (sel *SelectOp) ComparesKey(i int) bool {
	cases, _ := sel.EmittedCases()
	return slices.ContainsFunc(cases, func(kase SelectCase) bool { return !kase.Values[i].IsWildcard })
}

// EmittedTargets returns the targets of the branches codegen emits for t.
func (t TransitionOp) EmittedTargets() []int {
	if t.Kind != TransSelect {
		return []int{t.Target}
	}
	if t.Select.IsCounterIsZero() {
		return []int{t.Select.CounterIsZeroTarget(true), t.Select.CounterIsZeroTarget(false)}
	}
	var targets []int
	cases, hasDefault := t.Select.EmittedCases()
	for _, kase := range cases {
		targets = append(targets, kase.Target)
	}
	if hasDefault {
		targets = append(targets, t.Select.Default)
	}
	return targets
}

// CounterIsZeroTarget picks the dispatch target of an is_zero() select for
// one outcome, falling back to the default when no explicit case matches.
// The loader has already validated that the select has two-arm shape.
func (sel *SelectOp) CounterIsZeroTarget(zero bool) int {
	for _, kase := range sel.Cases {
		mv := kase.Values[0]
		if (mv.IsBool && mv.Bool == zero) || mv.IsWildcard {
			return kase.Target
		}
	}
	return sel.Default
}
