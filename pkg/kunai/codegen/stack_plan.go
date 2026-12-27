package codegen

import (
	"fmt"
	"slices"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// stackPlanTop is the first slot of the demand-driven part of kunai's
// stack, right below the fixed regions (arith, bpf_loop ctx, parser
// counters; see the KunaiStackTop docblock for the map).
const stackPlanTop = int16(-232)

// bpfStackBottom is the lowest slot the BPF stack offers.
const bpfStackBottom = int16(-512)

// stackPlan places the slots whose number depends on the filter: one
// runtime entry slot per layer group the resolver marked
// NeedsRuntimeOffset (alternation members share their group's slot), then
// every layer's dynamic-aux demand (option positions, push counts), packed
// in chain order from stackPlanTop downward, then one matched-member slot
// per alternation group whose matched member something reads (a where /
// capture clause on a member, or the next layer's per-member dispatch),
// then the option-validity, write-back and recorded-aux slots.
// Positions that need no slot take no space, so the only bound is the BPF
// stack itself.
//
// Entry slots are keyed by chain position: the group's members share the
// position, and the `?` lowering in genLayerInner emits a copy of the
// layer, so the pointer is not an identity there. Aux slots are keyed by
// the layer the demand walker recorded (members have their own demand),
// which is also the pointer every aux lookup uses today.
type stackPlan struct {
	entry map[int]int16
	aux   map[*ir.LayerInstance]int16 // the layer's first demand slot
	// matched holds, per alternation group (by chain position), the slot
	// the group records the index of its matched member in.
	matched map[int]int16
	// valid holds, per layer a `.options.valid` atom reads, the slot its
	// parser walk sets to 1 when the option region parsed and 0 when it
	// was malformed.
	valid map[*ir.LayerInstance]int16
	// writeBack holds, per layer whose parser walk writes an aux byte back
	// into its primary header (@kunai_writeback: ipv6.next_header), the
	// slot that byte lives in. The packet is never written; the layer's
	// next dispatch and every read of the field use the slot (D-032).
	writeBack map[*ir.LayerInstance]int16
	// recorded holds, per layer, the first slot of the auxes the program
	// reads at a position the parser records (queriedOptions.recorded).
	recorded map[*ir.LayerInstance]int16
}

// planStack lays out `layers`, their demand and the alternation groups
// in `readGroups` (chain positions of the groups whose matched member is
// read); it fails when the plan would run past the BPF stack.
func planStack(layers []*ir.LayerInstance, demand map[*ir.LayerInstance][]*vocab.AuxLayout, readGroups map[int]bool, validRead map[*ir.LayerInstance]bool, recorded map[*ir.LayerInstance][]*vocab.AuxLayout) (*stackPlan, error) {
	p := &stackPlanner{
		plan:   &stackPlan{entry: map[int]int16{}, aux: map[*ir.LayerInstance]int16{}, matched: map[int]int16{}, valid: map[*ir.LayerInstance]int16{}, writeBack: map[*ir.LayerInstance]int16{}, recorded: map[*ir.LayerInstance]int16{}},
		cursor: int(stackPlanTop),
	}
	if err := p.placeEntrySlots(layers); err != nil {
		return nil, err
	}
	if err := p.placeAuxSlots(layers, demand, p.plan.aux, "the dynamic aux slots"); err != nil {
		return nil, err
	}
	if err := p.placeMatchedSlots(layers, readGroups); err != nil {
		return nil, err
	}
	if err := p.placeValidSlots(layers, validRead); err != nil {
		return nil, err
	}
	if err := p.placeWriteBackSlots(layers); err != nil {
		return nil, err
	}
	if err := p.placeAuxSlots(layers, recorded, p.plan.recorded, "the recorded aux slots"); err != nil {
		return nil, err
	}
	return p.plan, nil
}

// stackPlanner builds a stackPlan one slot family at a time; the families
// are packed in the order planStack places them.
type stackPlanner struct {
	plan *stackPlan
	// cursor is the next free slot, moving down from stackPlanTop.
	cursor int
}

// take hands out `slots` consecutive slots for `l`, naming it when the
// plan runs past the BPF stack.
func (p *stackPlanner) take(l *ir.LayerInstance, slots int, what string) (int16, error) {
	first := p.cursor
	p.cursor -= 8 * slots
	if p.cursor+8 < int(bpfStackBottom) {
		return 0, fmt.Errorf("%w: %s of %s (chain position %d, %d bytes) end %d bytes past the 512-byte BPF stack: the runtime entry slots, dynamic aux slots and matched-member slots of this filter do not fit (reference fewer options, or a shallower chain)", ErrNotImplemented, what, l.DisplayName(), l.LayerPos+1, 8*slots, int(bpfStackBottom)-(p.cursor+8))
	}
	return int16(first), nil
}

// placeEntrySlots gives one runtime entry slot to every chain position
// with a layer, or an alternation member, marked NeedsRuntimeOffset.
func (p *stackPlanner) placeEntrySlots(layers []*ir.LayerInstance) error {
	marked := func(l *ir.LayerInstance) bool { return l != nil && l.NeedsRuntimeOffset }
	for _, l := range layers {
		if l == nil || (!marked(l) && !slices.ContainsFunc(l.Alternation, marked)) {
			continue
		}
		if _, dup := p.plan.entry[l.LayerPos]; dup {
			return fmt.Errorf("codegen: two marked layers share chain position %d (%s); the resolver assigns LayerPos", l.LayerPos, l.DisplayName())
		}
		slot, err := p.take(l, 1, "the runtime entry slot")
		if err != nil {
			return err
		}
		p.plan.entry[l.LayerPos] = slot
	}
	return nil
}

// placeAuxSlots gives every layer and alternation member with aux demand
// one slot per demanded layout, recording the first in `into`.
func (p *stackPlanner) placeAuxSlots(layers []*ir.LayerInstance, demand map[*ir.LayerInstance][]*vocab.AuxLayout, into map[*ir.LayerInstance]int16, what string) error {
	for _, l := range layers {
		if l == nil {
			continue
		}
		for _, m := range append([]*ir.LayerInstance{l}, l.Alternation...) {
			if n := len(demand[m]); m != nil && n > 0 {
				slot, err := p.take(m, n, what)
				if err != nil {
					return err
				}
				into[m] = slot
			}
		}
	}
	return nil
}

// placeMatchedSlots gives one matched-member slot to every alternation
// group in `readGroups`.
func (p *stackPlanner) placeMatchedSlots(layers []*ir.LayerInstance, readGroups map[int]bool) error {
	for _, l := range layers {
		if l == nil || len(l.Alternation) == 0 || !readGroups[l.LayerPos] {
			continue
		}
		slot, err := p.take(l, 1, "the matched-member slot")
		if err != nil {
			return err
		}
		p.plan.matched[l.LayerPos] = slot
	}
	return nil
}

// placeValidSlots gives one option-validity slot to every layer and
// alternation member in `validRead`.
func (p *stackPlanner) placeValidSlots(layers []*ir.LayerInstance, validRead map[*ir.LayerInstance]bool) error {
	for _, l := range layers {
		if l == nil {
			continue
		}
		// Alternation members run their own walk, so each read member
		// gets its own flag; the where guard checks which one matched.
		for _, m := range append([]*ir.LayerInstance{l}, l.Alternation...) {
			if m == nil || !validRead[m] {
				continue
			}
			slot, err := p.take(m, 1, "the option-validity slot")
			if err != nil {
				return err
			}
			p.plan.valid[m] = slot
		}
	}
	return nil
}

// placeWriteBackSlots gives one write-back slot to every layer and
// alternation member whose protocol declares a write-back.
func (p *stackPlanner) placeWriteBackSlots(layers []*ir.LayerInstance) error {
	for _, l := range layers {
		if l == nil {
			continue
		}
		// Not demand-driven: the layer's own next dispatch reads the slot.
		for _, m := range append([]*ir.LayerInstance{l}, l.Alternation...) {
			if m == nil || writeBackOf(m.Spec) == nil {
				continue
			}
			slot, err := p.take(m, 1, "the write-back slot")
			if err != nil {
				return err
			}
			p.plan.writeBack[m] = slot
		}
	}
	return nil
}
