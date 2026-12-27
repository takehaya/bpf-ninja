package program

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/record"
	"golang.org/x/sys/unix"
)

// followerSnapKeys is the number of follower observers that can record in
// filter mode at once. Each needs its own snapshot key, because one observer
// can interrupt another on the same CPU.
const followerSnapKeys = 1024

// ErrProbeStopped is returned when a target is added after Quiesce.
var ErrProbeStopped = errors.New("the capture has stopped")

// ErrObservedByOther is returned when another capture or tool already has
// a tracing link on a follower target, or the link list cannot be read.
var ErrObservedByOther = errors.New("another observer is attached to the program")

// ErrLayoutChanged is returned for a target whose record layout decodes
// differently from the layout of the site it would join.
var ErrLayoutChanged = errors.New("the record layout differs from the site's")

// AttachFollower attaches this capture's observers to t, a program loaded
// after the capture started that has the function the initial target at
// index slot has. The observers are built like the initial ones, with the
// same maps and the slot's site id, so their records reach the same rings,
// counters and pcapng interface; tf and rec are t's own argument filters and
// record layout, resolved against its BTF. rec must decode like the slot's
// layout (record.SameComment), since the reader has only that one.
//
// A failure leaves the probe as it was. The returned diagnostics do not
// refuse the target.
func (p *Probe) AttachFollower(slot int, t attach.Target, tf filter.TargetFilters, rec *record.Layout) ([]attach.TargetDiagnostic, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	plan := p.plan
	switch {
	case p.detached:
		return nil, ErrProbeStopped
	case plan == nil:
		return nil, errors.New("this probe takes no further targets")
	case plan.gated:
		return nil, errors.New("a gated (entry + exit) capture takes exactly one target function")
	case slot < 0 || slot >= plan.slots:
		return nil, fmt.Errorf("site %d is not one of the capture's %d sites", slot, plan.slots)
	}
	if err := plan.checkFollowerHook(t); err != nil {
		return nil, err
	}
	var slotRec *record.Layout
	if plan.records != nil {
		slotRec = plan.records[slot]
	}
	if !record.SameComment(slotRec, rec) {
		return nil, ErrLayoutChanged
	}
	if err := p.admitFollower(t); err != nil {
		return nil, err
	}
	if err := checkArgumentPositions(p.extensionGuard, t, tf, rec, nil, nil); err != nil {
		return nil, err
	}

	snapKey, ownKey, nhoffSlot, ownNhoff, err := p.allocFollowerSlots(plan, slot, rec)
	if err != nil {
		return nil, err
	}
	startProgs := len(p.progs)
	notes, reason, err := p.attachTarget(plan, nhoffSlot, t, plan.targetSite(slot, snapKey, tf, rec))
	if err != nil {
		p.releaseFollowerSlots(snapKey, ownKey, nhoffSlot, ownNhoff)
		if reason != "" {
			err = fmt.Errorf("%s: %w", reason, err)
		}
		return notes, err
	}
	p.bindFollowerSlots(startProgs, snapKey, ownKey, nhoffSlot, ownNhoff)
	return notes, nil
}

func (plan *attachPlan) checkFollowerHook(t attach.Target) error {
	if h, ok := hook.ByProgramType(t.EffectiveHookType()); !ok || h != plan.hook {
		return fmt.Errorf("program (id=%d) is not a %s program", t.ProgID, plan.hook.Kind)
	}
	return nil
}

// admitFollower refuses t when an observer that is not this probe's is on its
// program. It takes a new extension guard: the freplace checks need the links
// as they are now, not as they were when the capture started. Called with
// p.mu held.
func (p *Probe) admitFollower(t attach.Target) error {
	own := p.observerLinksLocked(t.ProgID)
	total, scanErr := tracingLinksOnWith(func() (int, error) {
		var ids []uint32
		kinds, err := scanTracingLinksOn(t.ProgID, 0, &ids)
		n := len(kinds)
		if err == nil && n > own && p.CounterLinks != nil {
			counters := p.CounterLinks(t.ProgID)
			for _, id := range ids {
				if counters[id] {
					n--
				}
			}
		}
		return n, err
	})
	if err := followerLinkDecision(total, own, scanErr); err != nil {
		return err
	}
	guard, err := attach.NewExtensionGuard()
	if err != nil {
		return err
	}
	p.extensionGuard = guard
	return nil
}

func (p *Probe) allocFollowerSlots(plan *attachPlan, slot int, rec *record.Layout) (snapKey int, ownKey bool, nhoffSlot int, ownNhoff bool, err error) {
	snapKey, nhoffSlot = slot, slot
	ownKey = rec != nil && rec.Mode == record.ModeFilter
	if ownKey {
		if len(rec.Fields) > plan.maxFields {
			return 0, false, 0, false, fmt.Errorf("the record has %d fields, the capture's sites at most %d", len(rec.Fields), plan.maxFields)
		}
		if len(p.snapFree) == 0 {
			return 0, false, 0, false, fmt.Errorf("%d followed programs already record filter fields", followerSnapKeys)
		}
		snapKey = p.snapFree[len(p.snapFree)-1]
		p.snapFree = p.snapFree[:len(p.snapFree)-1]
	}
	ownNhoff = plan.nhoffFD > 0
	if ownNhoff {
		if len(p.nhoffFree) == 0 {
			if ownKey {
				p.snapFree = append(p.snapFree, snapKey)
			}
			return 0, false, 0, false, fmt.Errorf("no free flow-dissector nhoff slots for followed program")
		}
		nhoffSlot = p.nhoffFree[len(p.nhoffFree)-1]
		p.nhoffFree = p.nhoffFree[:len(p.nhoffFree)-1]
	}
	return snapKey, ownKey, nhoffSlot, ownNhoff, nil
}

func (p *Probe) releaseFollowerSlots(snapKey int, ownKey bool, nhoffSlot int, ownNhoff bool) {
	if ownKey {
		p.snapFree = append(p.snapFree, snapKey)
	}
	if ownNhoff {
		p.nhoffFree = append(p.nhoffFree, nhoffSlot)
	}
}

// bindFollowerSlots attaches per-target follower keys to the first observer
// only so DetachFollowers never double-frees when a target attaches multiple
// observers (e.g. flow-dissector exit + companion nhoff fentry).
func (p *Probe) bindFollowerSlots(startProgs, snapKey int, ownKey bool, nhoffSlot int, ownNhoff bool) {
	if len(p.progs) <= startProgs {
		return
	}
	first := p.progs[startProgs]
	if ownKey {
		if p.followerSnap == nil {
			p.followerSnap = map[*ebpf.Program]int{}
		}
		p.followerSnap[first] = snapKey
	}
	if ownNhoff {
		if p.followerNhoff == nil {
			p.followerNhoff = map[*ebpf.Program]int{}
		}
		p.followerNhoff[first] = nhoffSlot
	}
}

// DetachFollowers rolls back this capture's observers on one follower program.
func (p *Probe) DetachFollowers(progID uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.detached {
		return
	}
	if p.plan != nil && p.plan.stat != nil {
		p.detachStatObservers(progID)
		return
	}
	for i := len(p.progs) - 1; i >= 0; i-- {
		pr := p.progs[i]
		if p.owner[pr] != progID {
			continue
		}
		_ = p.links[i].Close()
		_ = pr.Close()
		delete(p.owner, pr)
		if snapKey, ok := p.followerSnap[pr]; ok {
			p.snapFree = append(p.snapFree, snapKey)
			delete(p.followerSnap, pr)
		}
		if nhoffSlot, ok := p.followerNhoff[pr]; ok {
			p.nhoffFree = append(p.nhoffFree, nhoffSlot)
			delete(p.followerNhoff, pr)
		}
		p.links = append(p.links[:i], p.links[i+1:]...)
		p.progs = append(p.progs[:i], p.progs[i+1:]...)
	}
}

// ObserverLinks reports how many of this probe's links are attached to the
// program with the given ID. Each holds one kernel reference on it.
func (p *Probe) ObserverLinks(progID uint32) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.observerLinksLocked(progID)
}

func (p *Probe) observerLinksLocked(progID uint32) int {
	if len(p.links) != len(p.progs) {
		return 0
	}
	n := 0
	for _, pr := range p.progs {
		if p.owner[pr] == progID {
			n++
		}
	}
	return n
}

func followerLinkDecision(total, own int, scanErr error) error {
	if scanErr != nil {
		return fmt.Errorf("%w: cannot read all tracing links: %v", ErrObservedByOther, scanErr)
	}
	if total != own {
		return fmt.Errorf("%w: found %d tracing links, %d held by this capture", ErrObservedByOther, total, own)
	}
	return nil
}

// tracingLinksOn returns the attach type of every tracing link whose target
// object has the given ID and, unless btfID is 0, whose target function has
// that BTF ID in the object's BTF. A link being published is retried; any
// unreadable walk fails closed.
func tracingLinksOn(progID uint32, btfID btf.TypeID) ([]ebpf.AttachType, error) {
	return tracingLinksOnWith(func() ([]ebpf.AttachType, error) { return scanTracingLinksOn(progID, btfID, nil) })
}

func tracingLinksOnWith[T any](scan func() (T, error)) (T, error) {
	var none T
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		var links T
		links, err = scan()
		if err == nil {
			return links, nil
		}
		if !errors.Is(err, unix.EAGAIN) {
			return none, err
		}
		time.Sleep(time.Millisecond)
	}
	return none, err
}

// ids, unless nil, gets the ID of each link found.
func scanTracingLinksOn(progID uint32, btfID btf.TypeID, ids *[]uint32) ([]ebpf.AttachType, error) {
	it := new(link.Iterator)
	defer it.Close()
	var kinds []ebpf.AttachType
	for it.Next() {
		header, err := attach.LinkHeader(it.Link)
		if err != nil {
			return nil, err
		}
		if header.Type != link.TracingType {
			continue
		}
		info, err := it.Link.Info()
		if err != nil {
			return nil, err
		}
		tr := info.Tracing()
		if tr == nil {
			return nil, fmt.Errorf("tracing link %d: no target in its info", header.ID)
		}
		if tr.TargetObjectId == progID && (btfID == 0 || btf.TypeID(tr.TargetBtfId) == btfID) {
			kinds = append(kinds, ebpf.AttachType(tr.AttachType))
			if ids != nil {
				*ids = append(*ids, header.ID)
			}
		}
	}
	if it.Err() != nil {
		return nil, it.Err()
	}
	return kinds, nil
}
