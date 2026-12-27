package codegen

import (
	"fmt"
	"maps"
	"slices"
	"sort"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// queriedOptions is the demand walker's result: the dynamic-eligible aux
// references per layer, and the stack plan that places their slots and
// the layers' runtime entry slots. The zero value has no demand and no
// slots.
type queriedOptions struct {
	// demand maps each LayerInstance to the dynamic-eligible AuxLayouts
	// that the program's where clauses (top-level + per-layer brackets +
	// per-capture) actually reference, sorted by their kinds for
	// deterministic codegen. The TLV-walk callback writes one stack slot
	// per (layer, queried option) pair, not per spec-eligible aux, so the
	// per-iteration verifier state cost follows what the program needs
	// (TCP declares four eligible options; a program that only reads
	// tcp.options.MSS pays for one slot, not four).
	demand map[*ir.LayerInstance][]*vocab.AuxLayout
	// recorded maps each LayerInstance to the headers whose position its
	// parser records at the extract, by descending name (recordedNames): those
	// the program reads (vocab.AuxLayout.Recorded, a stack of unknown
	// vocab.HeaderStack.Offset) and those the walk itself reads
	// (vocab.ParseStateMachine.PositionReads). They share the options'
	// readers (locatedBySlot) and nothing else: the walk does not find
	// them by a kind byte, and the accumulator never folds them.
	recorded map[*ir.LayerInstance][]string
	plan     *stackPlan
	// labels numbers the labels of this compile; every copy shares it.
	labels *labeler
	// members maps each alternation member to its index in its group
	// (the group's chain position is the member's own LayerPos).
	members map[*ir.LayerInstance]int
	// whereOnlyGroups are the groups whose matched-member slot exists for
	// where / capture reads alone (no dispatch or value reads them).
	whereOnlyGroups map[int]bool
}

// of returns the layer's demand list (nil when nothing is queried).
func (qo queriedOptions) of(layer *ir.LayerInstance) []*vocab.AuxLayout { return qo.demand[layer] }

// entrySlot is the stack slot holding the layer's runtime entry offset
// (planStack); only layers the resolver marked NeedsRuntimeOffset have one.
func (qo queriedOptions) entrySlot(layer *ir.LayerInstance) (int16, error) {
	if qo.plan == nil {
		return 0, fmt.Errorf("codegen: runtime entry slot of %s requested without a stack plan", layer.DisplayName())
	}
	if slot, ok := qo.plan.entry[layer.LayerPos]; ok {
		return slot, nil
	}
	return 0, fmt.Errorf("codegen: %s has no runtime entry slot (the resolver did not mark it)", layer.DisplayName())
}

// matchedSlot is the stack slot in which the alternation group at chain
// position `pos` records the index of its matched member; ok is false
// when nothing reads it: no where / capture clause reads a member of the
// group and the next layer dispatches the same way under every member.
func (qo queriedOptions) matchedSlot(pos int) (slot int16, ok bool) {
	if qo.plan == nil {
		return 0, false
	}
	slot, ok = qo.plan.matched[pos]
	return slot, ok
}

// dropWhereReads forgets the matched-member slots that only where /
// capture reads asked for, when the where clause is lowered elsewhere
// (the accumulator plan) and no guard will read them. Those slots are the
// last ones planned, so nothing else moves.
func (qo queriedOptions) dropWhereReads() {
	if qo.plan == nil {
		return
	}
	for pos := range qo.whereOnlyGroups {
		delete(qo.plan.matched, pos)
	}
}

// validSlot is the slot holding whether `layer`'s option region parsed
// (1) or was malformed (0); ok is false when no `.options.valid` atom
// reads it.
func (qo queriedOptions) validSlot(layer *ir.LayerInstance) (int16, bool) {
	if qo.plan == nil {
		return 0, false
	}
	slot, ok := qo.plan.valid[layer]
	return slot, ok
}

// writeBackSlot is the slot a layer's parser walk writes the written-back
// primary-header byte to (@kunai_writeback, D-032); the layer's next
// dispatch and every read of that byte use it instead of the packet.
func (qo queriedOptions) writeBackSlot(layer *ir.LayerInstance) (int16, bool) {
	if qo.plan == nil {
		return 0, false
	}
	slot, ok := qo.plan.writeBack[layer]
	return slot, ok
}

// withWriteBackOverlay returns `a` reading the layer's written-back byte
// from its write-back slot when the layer's protocol declares one.
func (qo queriedOptions) withWriteBackOverlay(a layerAnchor, layer *ir.LayerInstance) layerAnchor {
	wb := writeBackOf(layer.Spec)
	if wb == nil {
		return a
	}
	if slot, ok := qo.writeBackSlot(layer); ok {
		a.WriteBack, a.WriteBackOff, a.WriteBackSlot = true, wb.ParentByteOff, slot
	}
	return a
}

// readsAltMember reports whether any matched-member slot is planned,
// i.e. whether a where atom can need a member guard.
func (qo queriedOptions) readsAltMember() bool {
	return qo.plan != nil && len(qo.plan.matched) > 0
}

// collectQueriedOptions walks the resolved program (merging and folding
// where + capture conditions) and gathers every dynamic-eligible aux
// reference, then plans the stack slots.
func collectQueriedOptions(p *ir.Program) (queriedOptions, error) {
	if p == nil {
		return queriedOptions{demand: map[*ir.LayerInstance][]*vocab.AuxLayout{}, recorded: map[*ir.LayerInstance][]string{}}, nil
	}
	merged := p.Where
	for _, cap := range p.Captures {
		if cap != nil && cap.Where != nil {
			merged = andCondition(merged, cap.Where, cap.Pos)
		}
	}
	return collectQueriedOptionsWithWhere(p, foldBooleanConstantsForProgram(p, merged))
}

// collectQueriedOptionsWithWhere walks p's layer predicates and the
// already-merged, constant-folded where condition, gathering every
// surviving dynamic-eligible aux reference and planning stack slots.
// Preserves sort-by-kind-byte ordering so slot indices stay stable
// across compiles regardless of source order.
func collectQueriedOptionsWithWhere(p *ir.Program, where *ir.Condition) (queriedOptions, error) {
	qo := queriedOptions{demand: map[*ir.LayerInstance][]*vocab.AuxLayout{}, recorded: map[*ir.LayerInstance][]string{}}
	if p == nil {
		return qo, nil
	}
	for _, layer := range p.Layers {
		visitLayerPredicates(layer, qo.record)
		if layer == nil {
			continue
		}
		for _, l := range append([]*ir.LayerInstance{layer}, layer.Alternation...) {
			if l != nil && l.Spec != nil && l.Spec.ParseStateMachine != nil {
				qo.recordNames(l, l.Spec.ParseStateMachine.PositionReads)
			}
		}
	}
	// A where / capture read of an alternation member needs to know
	// whether that member is the one that matched. A member's own bracket
	// predicate runs inside its branch and does not.
	qo.members = alternationMemberIndex(p.Layers)
	// Values still need their member guards if an accumulator replaces
	// the entire where clause. Only slots requested solely by where or
	// capture may be dropped in that case.
	keepGroups := divergedDispatchGroups(p.Layers)
	for _, e := range p.Values {
		ir.WalkArithFieldRefs(e, func(f *ir.FieldRef) { qo.recordRead(f, keepGroups) })
	}
	readGroups := maps.Clone(keepGroups)
	qo.recordReads(p, where, readGroups)
	qo.sortDemand()
	qo.whereOnlyGroups = map[int]bool{}
	for pos := range readGroups {
		if !keepGroups[pos] {
			qo.whereOnlyGroups[pos] = true
		}
	}
	plan, err := planStack(p.Layers, qo.demand, readGroups, validReadLayers(p, where), qo.recorded)
	if err != nil {
		return queriedOptions{}, err
	}
	// Every demand key is a layer of the program (or an alternation
	// member), so the plan placed its slots; anything else is a walker or
	// resolver bug, caught here rather than as a silent "not recorded".
	for layer := range qo.demand {
		if _, ok := plan.aux[layer]; !ok {
			return queriedOptions{}, fmt.Errorf("codegen: %s has queried options but is not a layer of the program", layer.DisplayName())
		}
	}
	for layer := range qo.recorded {
		if _, ok := plan.recorded[layer]; !ok {
			return queriedOptions{}, fmt.Errorf("codegen: %s has queried auxes but is not a layer of the program", layer.DisplayName())
		}
	}
	qo.plan = plan
	return qo, nil
}

// alternationMemberIndex maps every alternation member of the chain to
// its index in its group.
func alternationMemberIndex(layers []*ir.LayerInstance) map[*ir.LayerInstance]int {
	members := map[*ir.LayerInstance]int{}
	for _, layer := range layers {
		if layer == nil {
			continue
		}
		for j, alt := range layer.Alternation {
			members[alt] = j
		}
	}
	return members
}

// divergedDispatchGroups is the chain positions of the alternation groups
// whose matched member the next layer's dispatch reads.
func divergedDispatchGroups(layers []*ir.LayerInstance) map[int]bool {
	dispatchGroups := map[int]bool{}
	divergedUnder := func(l *ir.LayerInstance) bool {
		return l != nil && l.Dispatch != nil && l.Dispatch.IsAltDiverged
	}
	for i, layer := range layers {
		if layer == nil {
			continue
		}
		// The layer after a group whose members dispatch it differently
		// (`(ipv4|ipv6)/tcp`, or a second group `(ipv4|ipv6)/(tcp|udp)`)
		// picks its dispatch by the matched member.
		if i > 0 && layers[i-1] != nil && len(layers[i-1].Alternation) > 0 &&
			(divergedUnder(layer) || slices.ContainsFunc(layer.Alternation, divergedUnder)) {
			dispatchGroups[layers[i-1].LayerPos] = true
		}
	}
	return dispatchGroups
}

// recordReads records the demand of every surviving where / capture field
// reference, and adds to readGroups the groups whose member one of them
// reads.
func (qo queriedOptions) recordReads(p *ir.Program, where *ir.Condition, readGroups map[int]bool) {
	visitRead := func(f *ir.FieldRef) { qo.recordRead(f, readGroups) }
	ir.WalkConditionFieldRefs(where, visitRead)
	for _, cap := range p.Captures {
		if cap == nil {
			continue
		}
		for _, f := range cap.Fields {
			visitRead(f)
		}
	}
}

func (qo queriedOptions) recordRead(f *ir.FieldRef, groups map[int]bool) {
	qo.record(f)
	if f != nil {
		if _, ok := qo.members[f.Layer]; ok {
			groups[f.Layer.LayerPos] = true
		}
	}
}

// sortDemand orders every layer's demand by kind byte, then by name.
func (qo queriedOptions) sortDemand() {
	for layer, layouts := range qo.demand {
		sort.Slice(layouts, func(i, j int) bool {
			if c := slices.Compare(layouts[i].Kinds, layouts[j].Kinds); c != 0 {
				return c < 0
			}
			return layouts[i].OutParam < layouts[j].OutParam
		})
		qo.demand[layer] = layouts
	}
	for _, names := range qo.recorded {
		slices.Sort(names)
		slices.Reverse(names) // entry k of a stack then lies 8k bytes above entry 0
	}
}

// validReadLayers is the layers and alternation members whose option
// validity something reads.
func validReadLayers(p *ir.Program, where *ir.Condition) map[*ir.LayerInstance]bool {
	// `<layer>.options.valid` atoms: the walk must run for those layers
	// and record its outcome.
	validRead := map[*ir.LayerInstance]bool{}
	markValidAtoms(where, validRead)
	for _, layer := range p.Layers {
		if layer == nil {
			continue
		}
		for _, l := range append([]*ir.LayerInstance{layer}, layer.Alternation...) {
			if hasValidPredicate(l) {
				validRead[l] = true
			}
		}
	}
	return validRead
}

// hasValidPredicate reports whether one of l's bracket predicates is
// `options.valid`.
func hasValidPredicate(l *ir.LayerInstance) bool {
	for _, pred := range l.Predicates {
		if pred != nil && pred.Kind == ast.PredValid {
			return true
		}
	}
	return false
}

// markValidAtoms adds to validRead the layer of every
// `<layer>.options.valid` atom in c.
func markValidAtoms(c *ir.Condition, validRead map[*ir.LayerInstance]bool) {
	if c == nil {
		return
	}
	if c.Kind == ast.WAtomBoolValid && c.BoolField != nil {
		validRead[c.BoolField.Layer] = true
	}
	for _, sub := range []*ir.Condition{c.Left, c.Right, c.Inner, c.BoolL, c.BoolR} {
		markValidAtoms(sub, validRead)
	}
}

// visitLayerPredicates fans visit() over a layer's bracket
// predicates plus every Alternation member. Bracket predicates
// carry FieldRef on Predicate.Field directly; ir.WalkConditionFieldRefs
// only covers where-clause / capture conditions, not these.
func visitLayerPredicates(l *ir.LayerInstance, visit func(*ir.FieldRef)) {
	if l == nil {
		return
	}
	for _, pred := range l.Predicates {
		if pred == nil {
			continue
		}
		visit(pred.Field)
	}
	for _, alt := range l.Alternation {
		visitLayerPredicates(alt, visit)
	}
}

// dynamicAuxLayoutOf returns the AuxLayout entry a FieldRef refers
// to when (and only when) the aux is dynamic-eligible — i.e. would
// be served by a parser-machine slot rather than the static-offset
// path. The eligibility predicate is shared between the demand
// walker (recording references) and the where codegen (looking up
// allocated slots) so they agree on which refs the slot allocator
// owns.
func dynamicAuxLayoutOf(f *ir.FieldRef) *vocab.AuxLayout {
	if f == nil || f.Aux == nil || f.Layer == nil || f.Layer.Spec == nil {
		return nil
	}
	// Owner-bound stacks ride past their option's per-packet base.
	// The slot the demand walker records is the owner's, not the
	// stack's — the stack header itself has no AuxLayout entry.
	if owner := f.Aux.OwnerOption; owner != nil {
		if owner.Recorded {
			return nil
		}
		return owner
	}
	machine := f.Layer.Spec.ParseStateMachine
	if machine == nil {
		return nil
	}
	layout, ok := machine.AuxLayouts[f.Aux.OutParam]
	if !ok || layout == nil || !layout.IsDynamicEligible {
		return nil
	}
	return layout
}

// recordedNames lists the recorded positions a read of f needs, nil when f
// lies at a constant offset or in an option the walk finds by its kind byte
// (dynamicAuxLayoutOf):
//
//   - an aux whose position the parser records (vocab.AuxLayout.Recorded)
//     has one, under its own name, and so has a stack bound to such an
//     option;
//   - an entry of a stack whose base only the walk knows
//     (vocab.HeaderStack.Offset) is found from entry 0 when the entries
//     follow each other and are of one size. Otherwise each entry has its
//     own position (entrySlots): a constant index needs one, a dynamic one
//     or an iterator all that can be pushed.
func recordedNames(f *ir.FieldRef) []string {
	if f == nil || f.Aux == nil || f.Layer == nil || f.Layer.Spec == nil || f.Layer.Spec.ParseStateMachine == nil {
		return nil
	}
	name := f.Aux.OutParam
	if f.Aux.OwnerOption != nil {
		name = f.Aux.OwnerOption.OutParam
	}
	if layout := f.Layer.Spec.ParseStateMachine.AuxLayouts[name]; layout != nil {
		if layout.Recorded {
			return []string{name}
		}
		return nil
	}
	switch {
	case !isRecordedStack(f):
		return nil
	case !entrySlots(f.Layer.Spec, name):
		return []string{recordedEntry(name, 0)}
	case f.Aux.Stack.IsStatic:
		return []string{recordedEntry(name, int(f.Aux.Stack.Static))}
	}
	names := make([]string, min(f.Aux.Stack.Capacity, pushBound(f.Layer.Spec, name)))
	for k := range names {
		names[k] = recordedEntry(name, k)
	}
	return names
}

// recordedEntry names the recorded position of entry k of a stack. The names
// of the entries sort by k, which keeps their slots next to each other.
func recordedEntry(stack string, k int) string { return fmt.Sprintf("%s[%02d]", stack, k) }

// isRecordedStack reports whether f indexes a stack the parser pushes onto
// at no constant offset.
func isRecordedStack(f *ir.FieldRef) bool {
	if f == nil || f.Aux == nil || f.Aux.Stack == nil || f.Aux.OwnerOption != nil || f.Layer == nil || f.Layer.Spec == nil || f.Layer.Spec.ParseStateMachine == nil {
		return false
	}
	st := f.Layer.Spec.ParseStateMachine.StackRefs[f.Aux.OutParam]
	return st != nil && st.Offset == vocab.UnknownDist
}

// entrySlots reports whether the entries of a recorded stack are found by
// their own positions, because entry N does not lie N entry sizes behind
// entry 0: other bytes may lie between them, or they have a variable tail.
func entrySlots(spec *vocab.ProtocolSpec, stack string) bool {
	st := spec.ParseStateMachine.StackRefs[stack]
	return st.Gaps || spec.HasVariableTail(st.HeaderName)
}

// isRecorded reports whether f names one header whose position the parser
// records: a recorded aux, the recorded option a stack is bound to, or a
// constant index into a recorded stack.
func isRecorded(f *ir.FieldRef) bool {
	return len(recordedNames(f)) == 1 && (f.Aux.Stack == nil || f.Aux.OwnerOption != nil || f.Aux.Stack.IsStatic)
}

// locatedBySlot reports whether f reads an aux through a slot its parser
// walk filled: an option, a stack bound to one, or a recorded aux or stack
// entry. Every value reader asks here: the slot's sentinel stands in for
// the gating, there is no constant offset, and the read must run after the
// walk.
func locatedBySlot(f *ir.FieldRef) bool {
	return dynamicAuxLayoutOf(f) != nil || isRecorded(f)
}

// recordNames adds names to the layer's recorded positions.
func (qo queriedOptions) recordNames(layer *ir.LayerInstance, names []string) {
	for _, name := range names {
		if !slices.Contains(qo.recorded[layer], name) {
			qo.recorded[layer] = append(qo.recorded[layer], name)
		}
	}
}

// record adds a dynamic-eligible aux reference to the layer's
// demand list, deduping. Static auxes and primary-header refs are
// silently dropped — they ride the static-offset path. A reference
// into a push-counted stack records that stack's count slot, and one to a
// header the parser records its position (recordedNames).
func (qo queriedOptions) record(f *ir.FieldRef) {
	if names := recordedNames(f); names != nil {
		qo.recordNames(f.Layer, names)
	}
	layout := dynamicAuxLayoutOf(f)
	if layout == nil {
		layout = qo.stackCountLayout(f)
	}
	if layout == nil {
		return
	}
	if slices.Contains(qo.demand[f.Layer], layout) {
		return
	}
	qo.demand[f.Layer] = append(qo.demand[f.Layer], layout)
}

// needsPushCount reports whether a stack reference can only learn how
// many entries the packet carries from the parser machine itself: a
// top-level out-stack (`extract(exts.next)` in ipv6 / gtp) with no
// @kunai_stack_count field and no owner option. Such a stack gets a
// demand slot that the machine increments on every push (spec D-031:
// an entry past the pushed count is absent).
func needsPushCount(f *ir.FieldRef) bool {
	if f == nil || f.Aux == nil || f.Aux.Stack == nil || f.Aux.OwnerOption != nil || f.Layer == nil || f.Layer.Spec == nil {
		return false
	}
	machine := f.Layer.Spec.ParseStateMachine
	return machine != nil && isPushedStack(machine, f.Aux.OutParam) && f.Layer.Spec.StackCounts[f.Aux.OutParam] == nil
}

// isPushedStack reports whether `name` is an out-stack the machine pushes
// onto. The loader lists out-stacks in StackRefs and never in AuxLayouts
// (pinned by vocab's loader tests), so the two name spaces are disjoint;
// the AuxLayouts check keeps that assumption explicit.
func isPushedStack(machine *vocab.ParseStateMachine, name string) bool {
	return machine.StackRefs[name] != nil && machine.AuxLayouts[name] == nil
}

// stackCountLayout returns the layer's demand entry for the push count
// of the stack `f` indexes, synthesizing it on first use. The loader
// never lists an out-stack in AuxLayouts (stacks live in StackRefs), so
// a demand entry whose OutParam names a stack is a count slot — see
// isStackCountLayout.
func (qo queriedOptions) stackCountLayout(f *ir.FieldRef) *vocab.AuxLayout {
	if !needsPushCount(f) {
		return nil
	}
	for _, l := range qo.demand[f.Layer] {
		if l.OutParam == f.Aux.OutParam {
			return l
		}
	}
	st := f.Layer.Spec.ParseStateMachine.StackRefs[f.Aux.OutParam]
	return &vocab.AuxLayout{OutParam: f.Aux.OutParam, HeaderName: st.HeaderName, HeaderRef: st.HeaderRef, HeaderSize: st.ElemSize}
}

// isStackCountLayout reports whether a demand entry is a stack's push
// count rather than an option's position: its slot starts at 0 and the
// machine adds one per push, instead of starting at the absent sentinel
// and recording the cursor when the option's kind byte matches.
func isStackCountLayout(layer *ir.LayerInstance, layout *vocab.AuxLayout) bool {
	machine := layer.Spec.ParseStateMachine
	return machine != nil && isPushedStack(machine, layout.OutParam)
}

// optionDemand is the layer's demand list without its stack count
// entries: the options whose positions the TLV walk records.
func (qo queriedOptions) optionDemand(layer *ir.LayerInstance) []*vocab.AuxLayout {
	var out []*vocab.AuxLayout
	for _, l := range qo.demand[layer] {
		if !isStackCountLayout(layer, l) {
			out = append(out, l)
		}
	}
	return out
}

// stackCountSlot returns the slot holding the push count of `stack` in
// `layer`, when a where / capture clause or a bracket predicate demanded it.
func (qo queriedOptions) stackCountSlot(layer *ir.LayerInstance, stack string) (int16, bool) {
	for _, l := range qo.demand[layer] {
		if l.OutParam == stack && isStackCountLayout(layer, l) {
			return qo.dynamicAuxSlotForLayout(layer, l)
		}
	}
	return 0, false
}

// recordedSlot is the slot holding the recorded position `name`
// (recordedNames) of `layer`, when something reads it.
func (qo queriedOptions) recordedSlot(layer *ir.LayerInstance, name string) (int16, bool) {
	i := slices.Index(qo.recorded[layer], name)
	if i < 0 || qo.plan == nil {
		return 0, false
	}
	base, ok := qo.plan.recorded[layer]
	return base - int16(i)*8, ok
}

// auxSlotFor is the slot holding where the walk found f's aux (an option,
// the option a stack is bound to, or a recorded aux), when f reads one the
// walk locates (locatedBySlot) and the demand set has it.
func (qo queriedOptions) auxSlotFor(f *ir.FieldRef) (int16, bool) {
	if isRecorded(f) {
		return qo.recordedSlot(f.Layer, recordedNames(f)[0])
	}
	layout := dynamicAuxLayoutOf(f)
	if layout == nil {
		return 0, false
	}
	return qo.dynamicAuxSlotForLayout(f.Layer, layout)
}

// ownerSlot is the slot holding where the walk found owner, an option that
// a stack is bound to.
func (qo queriedOptions) ownerSlot(layer *ir.LayerInstance, owner *vocab.AuxLayout) (int16, bool) {
	if owner.Recorded {
		return qo.recordedSlot(layer, owner.OutParam)
	}
	return qo.dynamicAuxSlotForLayout(layer, owner)
}

// dynamicAuxSlotForLayout returns the stack slot reserved for a
// given (layer, queried-aux) pair. The per-layer demand list is
// kind-byte-sorted; the layout's index in that list times 8 plus
// the cumulative offset of prior layers' demands is the slot.
//
// Returns (0, false) when the layout is not in the layer's demand
// set — indicates the caller is reaching for a slot that wasn't
// allocated, which means the where / capture walker missed a
// reference. Caller should fall back or fail loudly.
func (qo queriedOptions) dynamicAuxSlotForLayout(layer *ir.LayerInstance, layout *vocab.AuxLayout) (int16, bool) {
	if layer == nil || layout == nil {
		return 0, false
	}
	demand, ok := qo.demand[layer]
	if !ok {
		return 0, false
	}
	for idx, l := range demand {
		if l != layout {
			continue
		}
		slot, err := qo.slotForLayer(layer, idx+1)
		if err != nil {
			return 0, false
		}
		return slot, true
	}
	return 0, false
}

// slotForLayer returns the stack slot at index `slotIdx` (1-based) in
// `layer`'s demand list: the layer's first demand slot in the stack plan
// (planStack packs the lists in chain order, so a layer that queries no
// option takes no space) minus 8 bytes per earlier entry.
func (qo queriedOptions) slotForLayer(layer *ir.LayerInstance, slotIdx int) (int16, error) {
	demand := qo.demand[layer]
	if slotIdx <= 0 || slotIdx > len(demand) {
		return 0, fmt.Errorf("codegen: dynamic aux slot %d of %s out of range [1, %d]", slotIdx, layer.DisplayName(), len(demand))
	}
	if qo.plan == nil {
		return 0, fmt.Errorf("codegen: dynamic aux slot of %s requested without a stack plan", layer.DisplayName())
	}
	base, ok := qo.plan.aux[layer]
	if !ok {
		return 0, fmt.Errorf("codegen: %s has demand but no planned aux slots (not a layer of the program)", layer.DisplayName())
	}
	return base - int16(slotIdx-1)*8, nil
}

// dynamicAuxSentinel is the value stored in a dynamic aux offset
// slot before any extract has overwritten it. Where-time access
// compares the slot value against this constant — equality means
// the option was not present in this packet. -1 (= 0xFFFF...) is
// outside every valid offset (offsets are non-negative and bounded
// by ScratchBufSize).
const dynamicAuxSentinel = int32(-1)
