package program

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
)

// AttachInjectedStat adds an entry counter under the follower lock. A
// capture can already be present. attachTarget still applies the per-function
// tail call guard, counting every tracing link including our own.
func (p *Probe) AttachInjectedStat(t attach.Target, tf filter.TargetFilters, sites []uint32) (int, []attach.TargetDiagnostic, error) {
	return p.attachStatFollower(0, t, tf, nil, true, sites)
}

// CheckInjectedStatReattach checks the links that would remain after
// closing this counter. The actual attach checks again, with no exclusions.
func CheckInjectedStatReattach(prog *ebpf.Program, name string, linkID uint32) error {
	guard, err := attach.NewExtensionGuard()
	if err != nil {
		return err
	}
	if err := guard.Check(prog, name, false); err != nil {
		return err
	}
	p := Probe{extensionGuard: guard}
	t := attach.Target{Program: prog, FuncName: name}
	return tracedTailCallDecision(name, kernelHasTailCallAttachBug(),
		func() bool { return performsTailCall(prog) },
		func() (int, error) { return p.funcTracingLinksExcept(t, linkID) })
}

// ReattachInjectedStat resumes a detached point of the same verified load.
// Initializing a follower here would allocate new keys and reset minima.
func (p *Probe) ReattachInjectedStat(slot int, t attach.Target, tf filter.TargetFilters) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.detached {
		return ErrProbeStopped
	}
	if s := p.plan.stat.slots[slot]; s == nil || s.observer != nil {
		return fmt.Errorf("counter slot %d is not detached", slot)
	}
	guard, err := attach.NewExtensionGuard()
	if err != nil {
		return err
	}
	p.extensionGuard = guard
	_, _, err = p.attachTarget(p.plan, 0, slot, slot, t, tf, nil)
	return err
}

// CounterLinkID identifies the single fentry link of a counted hook.
func (p *Probe) CounterLinkID(id uint32) (uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.links {
		if p.owner[p.progs[i]] == id {
			h, err := attach.LinkHeader(p.links[i])
			return h.ID, err
		}
	}
	return 0, fmt.Errorf("no link for program %d", id)
}

// The existing barrier's inner array has a single word. Read it directly
// so stopping a counter needs no extra map or helper on the hot path.
func injectedStatGuard(fd int) asm.Instructions {
	return asm.Instructions{
		asm.LoadMapValue(asm.R0, fd, 0),
		asm.LoadMem(asm.R0, asm.R0, 0, asm.Word),
		asm.JNE.Imm(asm.R0, 0, "exit"),
	}
}

// StopInjectedStat stops increments and waits for observers that passed
// the guard. Keep the links until the client has printed the final counts.
func (p *Probe) StopInjectedStat() error {
	if err := p.InnerMaps[0].Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
		return fmt.Errorf("stopping counters: %w", err)
	}
	return p.Barrier()
}
