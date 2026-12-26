package program

import (
	"fmt"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
)

// AttachInjectedStat adds an entry counter under the follower lock. A
// capture can already be present. attachTarget still applies the per-function
// tail call guard, counting every tracing link including our own.
func (p *Probe) AttachInjectedStat(t attach.Target, tf filter.TargetFilters) (int, error) {
	slot, _, err := p.attachStatFollower(0, t, tf, nil, true)
	return slot, err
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
