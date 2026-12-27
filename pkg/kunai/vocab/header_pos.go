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
	// Gap holds, for a stack, when other bytes lie on some path between the
	// end of its latest entry and the cursor.
	Gap bool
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
		pos.Gap = true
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
		pos.Gap = pos.Gap || other.Gap
		d[param] = pos
	}
	return !maps.Equal(before, d)
}

// TrackExtract records an extract in d, without the variable tail of its
// header.
func (p *ProtocolSpec) TrackExtract(d HeaderDist, ex ExtractOp) {
	pos := d[atCursor]
	d.Move(ex.HeaderSize / 8)
	pos.Behind = ex.HeaderSize / 8
	pos.Gap = false
	d[ex.OutParam] = pos

	if ann := p.HeaderAnnotations[ex.HeaderName]; ann == nil || ann.WriteBack == nil {
		return
	}
	for param, pos := range d {
		pos.Patched = pos.Patched || pos.First
		d[param] = pos
	}
}

// HasVariableTail reports whether extracting headerName also skips a
// variable tail behind it.
func (p *ProtocolSpec) HasVariableTail(headerName string) bool {
	ann := p.HeaderAnnotations[headerName]
	return ann != nil && ann.VariableTail != nil
}

// resolveHeaderPositions computes the header positions at the entry of
// every state (HeadersAtEntry), over all paths into it (a loop's back edge
// is one of them), the distance of every state's entry and every extract
// from the layer's start, and from these the aux layouts, the bases of the
// header stacks and the headers the walk reads at no known distance. It is
// the only place that decides whether a distance is a compile-time constant.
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
		out := p.runState(m.States[idx])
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
	m.resolveStackBases()
	p.resolvePositionReads()
	return resolveOwnedStacks(m.States, m.StackRefs, m.AuxLayouts, p.Source)
}

// runState records the offsets of s and of its extracts, and returns the
// header positions after its body.
func (p *ProtocolSpec) runState(s *ParseState) HeaderDist {
	out := maps.Clone(s.HeadersAtEntry)
	s.OffsetAtEntry = out[layerStart].Behind
	for i := range s.Extracts {
		ex := &s.Extracts[i]
		ex.Offset = out[layerStart].Behind
		if ex.IsStackPush && out[ex.OutParam].Gap {
			p.ParseStateMachine.StackRefs[ex.OutParam].Gaps = true
		}
		p.TrackExtract(out, *ex)
		if p.HasVariableTail(ex.HeaderName) {
			out.Move(UnknownDist)
			pos := out[ex.OutParam]
			pos.Gap = false // the next entry starts behind the tail
			out[ex.OutParam] = pos
		}
	}
	for _, adv := range s.Advances {
		out.advance(adv)
	}
	return out
}

// advance records a pkt.advance.
func (d HeaderDist) advance(adv AdvanceOp) {
	if adv.Kind == AdvanceOpLiteral {
		d.Move(adv.LiteralBytes)
	} else {
		d.Move(UnknownDist)
	}
}

// resolveStackBases finds where entry 0 of every pushed stack lies
// (HeaderStack.Offset). It is a constant only when all of the stack's
// first pushes lie there; with a gap before an entry, an iteration that
// pushes nothing may also precede entry 0.
func (m *ParseStateMachine) resolveStackBases() {
	pushed := map[string]bool{}
	for _, s := range m.States {
		if s.HeadersAtEntry == nil {
			continue
		}
		for _, ex := range s.Extracts {
			if !ex.IsStackPush {
				continue
			}
			st := m.StackRefs[ex.OutParam]
			if st.Gaps || (pushed[ex.OutParam] && st.Offset != ex.Offset) {
				st.Offset = UnknownDist
			} else {
				st.Offset = ex.Offset
			}
			pushed[ex.OutParam] = true
		}
	}
}

// Locate says how a reader finds the latest header of param where the
// headers lie as d says: behind the cursor, or, with behind UnknownDist, at
// a constant offset from the layer's start, or, with both UnknownDist, only
// at the position recorded when it was extracted.
func (m *ParseStateMachine) Locate(d HeaderDist, param string) (behind, offset int) {
	if pos, ok := d[param]; ok && pos.Behind != UnknownDist {
		return pos.Behind, UnknownDist
	}
	offset = UnknownDist
	if at := auxExtractors(m.States, param); len(at) == 1 && !m.inLoop(at[0]) {
		for _, ex := range m.States[at[0]].Extracts {
			if ex.OutParam == param {
				offset = ex.Offset
			}
		}
	}
	return UnknownDist, offset
}

// inLoop reports whether the walk may run state idx more than once.
func (m *ParseStateMachine) inLoop(idx int) bool {
	return slices.Contains(m.States[idx].Trans.EmittedTargets(), idx) || IsMultiStateLoopSibling(m.States, idx)
}

// resolvePositionReads lists the headers whose recorded position the walk
// itself reads (PositionReads).
func (p *ProtocolSpec) resolvePositionReads() {
	m := p.ParseStateMachine
	read := func(d HeaderDist, param string) {
		if behind, offset := m.Locate(d, param); behind == UnknownDist && offset == UnknownDist && !slices.Contains(m.PositionReads, param) {
			m.PositionReads = append(m.PositionReads, param)
		}
	}
	for _, s := range m.States {
		if s.HeadersAtEntry == nil {
			continue
		}
		d := maps.Clone(s.HeadersAtEntry)
		for _, ex := range s.Extracts {
			p.TrackExtract(d, ex)
			if p.HasVariableTail(ex.HeaderName) {
				d.Move(UnknownDist)
			}
		}
		for _, op := range s.Counters {
			if op.Kind == CounterOpDecrement && op.DecrementFieldName != "" {
				read(d, op.DecrementTarget)
			}
		}
		for _, adv := range s.Advances {
			if adv.Kind == AdvanceOpField {
				read(d, adv.Target)
			}
			d.advance(adv)
		}
	}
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

// KindArm is what a loop does at an option of one kind.
type KindArm struct {
	Kind   uint64
	Target int
}

// KindArms resolves the select of a loop on a lookahead kind, alone or
// behind a counter, for a counter that is zero or not: the kinds that have
// a case of their own, in order, and the target for any other kind and for
// one the packet is too short for. The first case that matches is the one
// taken, so a case behind another for the same kind, or behind the one for
// any kind, names nothing.
func (sel *SelectOp) KindArms(zero bool) (arms []KindArm, rest int) {
	for _, kase := range sel.Cases {
		kind := kase.Values[len(kase.Values)-1]
		counter := MatchVal{IsWildcard: true}
		if len(kase.Values) == 2 {
			counter = kase.Values[0]
		}
		switch {
		case !counter.IsWildcard && counter.Bool != zero:
		case kind.IsWildcard:
			return arms, kase.Target
		case !slices.ContainsFunc(arms, func(a KindArm) bool { return a.Kind == kind.Value }):
			arms = append(arms, KindArm{kind.Value, kase.Target})
		}
	}
	return arms, sel.Default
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
