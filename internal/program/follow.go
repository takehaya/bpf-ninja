package program

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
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
	if h, ok := hook.ByProgramType(t.EffectiveHookType()); !ok || h != plan.hook {
		return nil, fmt.Errorf("program (id=%d) is not a %s program", t.ProgID, plan.hook.Kind)
	}
	var slotRec *record.Layout
	if plan.records != nil {
		slotRec = plan.records[slot]
	}
	if !record.SameComment(slotRec, rec) {
		return nil, ErrLayoutChanged
	}
	total, scanErr := tracingLinksOn(t.ProgID)
	if err := followerLinkDecision(total, p.observerLinksLocked(t.ProgID), scanErr); err != nil {
		return nil, err
	}
	// The freplace checks need the links as they are now, not as they were
	// when the capture started.
	guard, err := attach.NewExtensionGuard()
	if err != nil {
		return nil, err
	}
	p.extensionGuard = guard

	snapKey, ownKey, nhoffSlot, ownNhoff, err := p.allocFollowerSlots(plan, slot, rec)
	if err != nil {
		return nil, err
	}
	startProgs := len(p.progs)
	notes, reason, err := p.attachTarget(plan, slot, snapKey, nhoffSlot, t, tf, rec)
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

// tracingLinksOn counts the tracing links whose target object has the given
// ID. A link being published is retried; any unreadable walk fails closed.
func tracingLinksOn(progID uint32) (int, error) {
	return tracingLinksOnWith(func() (int, error) { return scanTracingLinksOn(progID) })
}

func tracingLinksOnWith(scan func() (int, error)) (int, error) {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		var n int
		n, err = scan()
		if err == nil {
			return n, nil
		}
		if !errors.Is(err, unix.EAGAIN) {
			return 0, err
		}
		time.Sleep(time.Millisecond)
	}
	return 0, err
}

func readLinkHeaderType(l link.Link) (link.Type, bool, error) {
	fdLink, ok := l.(interface{ FD() int })
	if !ok {
		return 0, false, fmt.Errorf("link %T does not expose an FD", l)
	}
	var header struct{ Type, ID, Program uint32 }
	var pinned runtime.Pinner
	pinned.Pin(&header)
	attr := struct {
		FD, Len uint32
		Info    uint64
	}{uint32(fdLink.FD()), uint32(unsafe.Sizeof(header)), uint64(uintptr(unsafe.Pointer(&header)))}
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_OBJ_GET_INFO_BY_FD, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	pinned.Unpin()
	if errno == unix.ENOENT {
		return 0, false, nil
	}
	if errno != 0 {
		return 0, false, fmt.Errorf("reading link header: %w", errno)
	}
	return link.Type(header.Type), true, nil
}

func scanTracingLinksOn(progID uint32) (int, error) {
	it := new(link.Iterator)
	defer it.Close()
	n := 0
	for it.Next() {
		ltype, ok, err := readLinkHeaderType(it.Link)
		if err != nil {
			return 0, err
		}
		if !ok || ltype != link.TracingType {
			continue
		}
		info, err := it.Link.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if tr := info.Tracing(); tr != nil && tr.TargetObjectId == progID {
			n++
		}
	}
	if it.Err() != nil {
		return 0, it.Err()
	}
	return n, nil
}
