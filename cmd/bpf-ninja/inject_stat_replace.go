//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
)

// replace ends the counters in the way of r like stat del and registers r.
// While the client receives the final counts, the list has a deletion in the
// place of r. A hook that r matches then starts under the outcome, not under
// a request that is about to go.
func (o *counterOwner) replace(req follow.StatRequest, r *counterRequest) ([]pastHook, []string, error) {
	o.mu.Lock()
	ended, err := o.checkReplace(r, req.Done)
	if err != nil {
		o.mu.Unlock()
		return nil, nil, err
	}
	if len(ended) == 0 {
		defer o.mu.Unlock()
		return o.register(r, false)
	}
	cutoff := o.loadSeq
	notes := o.effects(r)
	before := o.requests
	o.requests = before.with(&counterRequest{selector: r.selector})
	v := o.retire(ended)
	o.mu.Unlock()

	failed := "nothing added"
	err = o.conclude(req, v)
	if err == nil {
		failed = "the counters were deleted, but nothing added"
		if err := o.free(v); err != nil {
			notes = append(notes, "stat: closing the old counters: "+safeText(err.Error()))
		}
		o.forgetGone(r.selector)
		var work []pastHook
		o.mu.Lock()
		work, _, err = o.register(r, false)
		o.mu.Unlock()
		if err == nil {
			for i := range work {
				work[i].late = work[i].l.seq > cutoff
			}
			return work, notes, nil
		}
	}
	return nil, nil, fmt.Errorf("%s: %w", failed, errors.Join(err, o.restore(before, ended)))
}

// restore puts the old list back after a replacement that added nothing. The
// ended counters stay deleted. A hook that the old list counts, without a
// counter or a refusal, was loaded in the meantime and starts late.
func (o *counterOwner) restore(before requestList, ended []*ownedCounter) error {
	o.mu.Lock()
	for _, c := range ended {
		before = before.with(&counterRequest{selector: c.counterKey})
	}
	o.requests = before
	var work []pastHook
	from := o.origins()
	starts := map[counterKey]bool{}
	for _, l := range o.history() {
		for _, name := range slices.Sorted(maps.Keys(l.hooks)) {
			k := counterKey{name, l.rule}
			if _, known := starts[k]; !known {
				starts[k] = o.find(k) == nil && o.issues[k] == "" && o.startDecided(k, from)
			}
			if starts[k] {
				work = append(work, pastHook{l: l, key: k, late: true})
			}
		}
	}
	o.mu.Unlock()
	skipped, _, err := o.addLoaded(work)
	if len(skipped) > 0 {
		return errors.Join(err, errors.New(strings.Join(skipped, "\n")))
	}
	return err
}

// checkReplace runs with mu held, dropping it for the expensive checks.
// A load can start another conflicting counter, add a slot to one already
// checked or consume some of the shared budget. In each case check again
// before stopping anything.
func (o *counterOwner) checkReplace(r *counterRequest, done <-chan struct{}) ([]*ownedCounter, error) {
	for {
		ended := o.conflicts(r)
		if len(ended) == 0 {
			return nil, nil
		}
		_, work, err := o.plan(r, false, ended)
		if err != nil {
			return nil, err
		}
		var probes []*program.Probe
		counted := map[countedHook]bool{}
		for _, c := range ended {
			probes = slices.AppendSeq(probes, maps.Values(c.probes))
			for _, p := range c.points {
				if p.linkID != 0 {
					counted[countedHook{c.counterKey, p.load.id}] = true
				}
			}
		}
		budget := o.budget.Without(probes)
		seq := o.loadSeq
		o.mu.Unlock()
		err = checkLoads(r.def, work, counted, budget)
		o.mu.Lock()
		select {
		case <-done:
			return nil, errors.New("stat client disconnected")
		default:
		}
		if seq == o.loadSeq {
			return ended, err
		}
	}
}

// countedHook is a hook in one loaded program.
type countedHook struct {
	counterKey
	id uint32
}

// Even a load that disappears with the old links can pass the check. Each
// other load that is counted must pass independently before any counter gives
// up its links. One that is not counted loses nothing: add reports it.
func checkLoads(def *ownedCounter, work []pastHook, counted map[countedHook]bool, budget *program.StatBudget) error {
	type table struct {
		counterKey
		kind ebpf.ProgramType
	}
	checks := map[table]*program.InjectedStatCheck{}
	for _, w := range work {
		k := table{w.key, w.l.kind}
		if checks[k] == nil {
			checks[k] = &program.InjectedStatCheck{Stage: def.stage(nil, budget)}
		}
		if err := checkCounter(def, w, checks[k]); err != nil && !errors.Is(err, errLoadGone) && counted[countedHook{w.key, w.l.id}] {
			return fmt.Errorf("nothing replaced: %s cannot count \"%s\": %s", w.key.label(), def.describe(), safeText(err.Error()))
		}
	}
	return nil
}
