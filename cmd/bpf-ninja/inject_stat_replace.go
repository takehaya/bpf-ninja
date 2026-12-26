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
	if err := o.checkReplace(r); err != nil {
		return nil, nil, err
	}
	o.mu.Lock()
	ended := o.conflicts(r)
	if len(ended) == 0 {
		defer o.mu.Unlock()
		return o.register(r, false)
	}
	// A load can have changed the numbers since the check.
	if _, _, err := o.plan(r, false, ended); err != nil {
		o.mu.Unlock()
		return nil, nil, err
	}
	notes := o.effects(r)
	before := o.requests
	o.requests = before.with(&counterRequest{selector: r.selector})
	v := o.retire(ended)
	o.mu.Unlock()

	failed := "nothing added"
	err := o.conclude(req, v)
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
	_, err := o.addLoaded(work)
	return err
}

// checkReplace refuses a replacement that would leave a counted hook without
// a counter, as far as that is known before the old one stops: the limits,
// the arguments, the filter and the memory. The verifier has its say later.
func (o *counterOwner) checkReplace(r *counterRequest) error {
	o.mu.Lock()
	ended := o.conflicts(r)
	_, work, err := o.plan(r, false, ended)
	counting := map[counterKey]bool{}
	var probes []*program.Probe
	for _, c := range ended {
		counting[c.counterKey] = slices.ContainsFunc(c.points, func(p *ownedPoint) bool { return p.linkID != 0 })
		probes = slices.AppendSeq(probes, maps.Values(c.probes))
	}
	o.mu.Unlock()
	if err != nil || len(ended) == 0 {
		return err
	}
	type table struct {
		counterKey
		kind ebpf.ProgramType
	}
	budget := o.budget.Without(probes)
	fits := map[table]bool{}
	reasons := map[counterKey]string{}
	for _, w := range work {
		k := table{w.key, w.l.kind}
		if fits[k] {
			continue // later loads share the tables
		}
		switch err := checkCounter(r.def, w, budget); {
		case err == nil:
			fits[k], counting[w.key] = true, false
		case !errors.Is(err, errLoadGone):
			reasons[w.key] = err.Error()
		}
	}
	var lost []string
	for _, c := range ended {
		if reason := reasons[c.counterKey]; counting[c.counterKey] && reason != "" {
			lost = append(lost, fmt.Sprintf("%s cannot count \"%s\": %s", c.label(), r.def.describe(), safeText(reason)))
		}
	}
	if len(lost) > 0 {
		return fmt.Errorf("nothing replaced: %s", strings.Join(lost, "\n"))
	}
	return nil
}
