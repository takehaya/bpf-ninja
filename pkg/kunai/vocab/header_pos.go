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
	// Missed is set when some path did not extract it. Behind may still be a
	// constant then, relative to the layer's start (Locate).
	Missed bool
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
			d[param] = HeaderPos{Behind: UnknownDist, NoSlot: true, Missed: true}
		}
	}
	for param, pos := range d {
		other, ok := o[param]
		if !ok || pos.Behind != other.Behind {
			pos.Behind = UnknownDist
		}
		// A path that never extracts the header gives the slot no value for it.
		if !ok {
			pos.NoSlot, pos.Missed = true, true
		}
		pos.First = pos.First || other.First
		pos.Patched = pos.Patched || other.Patched
		pos.NoSlot = pos.NoSlot || other.NoSlot
		pos.Gap = pos.Gap || other.Gap
		pos.Missed = pos.Missed || other.Missed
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
		targets := TransitionTargets(m.States[idx].Trans)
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

	for _, s := range m.States {
		p.resolveOffsets(s)
	}

	var err error
	if m.AuxLayouts, err = computeAuxLayouts(p, primary); err != nil {
		return err
	}
	m.resolveStackBases()
	p.resolvePositionReads()
	return resolveOwnedStacks(m.States, m.StackRefs, m.AuxLayouts, p.Source)
}

// resolveOffsets records the offsets of s and of its extracts, and the
// stacks it pushes onto behind a gap.
func (p *ProtocolSpec) resolveOffsets(s *ParseState) {
	if s.HeadersAtEntry == nil { // no path reaches it
		return
	}
	d := maps.Clone(s.HeadersAtEntry)
	s.OffsetAtEntry = d[layerStart].Behind
	for i := range s.Extracts {
		ex := &s.Extracts[i]
		ex.Offset = d[layerStart].Behind
		if ex.IsStackPush && d[ex.OutParam].Gap {
			p.ParseStateMachine.StackRefs[ex.OutParam].Gaps = true
		}
		p.moveExtract(d, *ex)
	}
}

// moveExtract records an extract in d, with the variable tail of its header.
func (p *ProtocolSpec) moveExtract(d HeaderDist, ex ExtractOp) {
	p.TrackExtract(d, ex)
	if p.HasVariableTail(ex.HeaderName) {
		d.Move(UnknownDist)
		pos := d[ex.OutParam]
		pos.Gap = false // the next entry starts behind the tail
		d[ex.OutParam] = pos
	}
}

// runState returns the header positions after the body of s.
func (p *ProtocolSpec) runState(s *ParseState) HeaderDist {
	out := maps.Clone(s.HeadersAtEntry)
	for _, ex := range s.Extracts {
		p.moveExtract(out, ex)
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

// WrittenBack reports whether k, a field of the header at pos, is the byte a
// write-back replaced (spec evalKey reads the patched packet).
func (p *ProtocolSpec) WrittenBack(k FieldRef, pos HeaderPos) bool {
	if !pos.Patched {
		return false
	}
	for _, ann := range p.HeaderAnnotations {
		if ann != nil && ann.WriteBack != nil { // all of them name one byte
			return k.BitOffset/8 == ann.WriteBack.ParentByteOff
		}
	}
	return false
}

// inLoop reports whether the walk may run state idx more than once.
func (m *ParseStateMachine) inLoop(idx int) bool {
	return slices.Contains(TransitionTargets(m.States[idx].Trans), idx) || IsMultiStateLoopSibling(m.States, idx)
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
			p.moveExtract(d, ex)
		}
		for _, op := range s.Counters {
			if op.Kind == CounterOpSet {
				read(d, op.Target)
			} else if op.DecrementFieldName != "" {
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

// ComparesKey reports whether a case compares key i.
func (sel *SelectOp) ComparesKey(i int) bool {
	return slices.ContainsFunc(sel.Cases, func(kase SelectCase) bool { return !kase.Values[i].IsWildcard })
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
