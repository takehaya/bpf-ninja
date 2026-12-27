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
// tail call guard.
func (p *Probe) AttachInjectedStat(t attach.Target, tf filter.TargetFilters, sites []uint32) (int, []attach.TargetDiagnostic, error) {
	return p.attachStatFollower(0, t, tf, nil, true, sites)
}

// CheckInjectedAttach reports, before a counter's link closes, what would
// refuse the counter that comes in its place. The link itself is an fentry,
// which the tail call guard allows. The actual attach checks again.
func CheckInjectedAttach(prog *ebpf.Program, name string) error {
	guard, err := attach.NewExtensionGuard()
	if err != nil {
		return err
	}
	p := Probe{extensionGuard: guard}
	unlock, _, err := p.checkTracedTailCallTarget(attach.Target{Program: prog, FuncName: name})
	unlock()
	if err != nil {
		return err
	}
	return guard.Check(prog, name, false)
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
	_, _, err = p.attachTarget(p.plan, slot, t, p.plan.targetSite(0, slot, tf, nil))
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
// the guard. Keep the links until the client has the final counts.
func (p *Probe) StopInjectedStat() error {
	if err := p.InnerMaps[0].Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
		return fmt.Errorf("stopping counters: %w", err)
	}
	return p.Barrier()
}

// FinalStatCalls reuses Close's detach and barrier, leaving the maps open
// for one last read. Every table counts the same calls. Read just the first
// and skip decoding its value columns, especially histogram buckets.
func (p *Probe) FinalStatCalls(slots []int) (map[int][]StatSample, error) {
	p.statReadMu.Lock()
	defer p.statReadMu.Unlock()
	if err := p.Quiesce(); err != nil {
		return nil, err
	}
	table := *p.plan.stat.tables[0]
	table.columns = nil
	samples := make(map[int][]StatSample, len(slots))
	for _, slot := range slots {
		samples[slot] = make([]StatSample, 1)
	}
	return samples, table.readTable(0, samples)
}
