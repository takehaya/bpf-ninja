//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
)

type reattachResult struct {
	PID     int    `json:"pid"`
	Program string `json:"program"`

	Func       string `json:"func"`
	Freed      int    `json:"freed"`
	Reattached int    `json:"reattached"`
	LeftAlone  int    `json:"left_alone"`
	Skipped    int    `json:"skipped"`
}

type reattachPoint struct {
	*ownedPoint
	counter *ownedCounter
	result  *reattachResult
	oldLink uint32
	start   time.Time
}

// Snapshot only attached points. Loads after this snapshot get their usual
// first attachment and never incur a gap from this command.
func (o *counterOwner) reattachPoints(names []string) ([]*reattachResult, [][]reattachPoint, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var selected []*ownedCounter
	if len(names) == 0 {
		selected = o.counters
	}
	for _, name := range names {
		s, err := parseSelector(name)
		if err != nil {
			return nil, nil, err
		}
		matched := false
		for _, c := range o.counters {
			if !s.matches(c.counterKey) {
				continue
			}
			matched = true
			if !slices.Contains(selected, c) {
				selected = append(selected, c)
			}
		}
		if !matched {
			return nil, nil, fmt.Errorf("%w %q", errNoCounter, name)
		}
	}
	var results []*reattachResult
	var versions [][]reattachPoint
	index := map[uint32]int{}
	for _, c := range selected {
		result := &reattachResult{Func: c.name, Program: c.rule}
		results = append(results, result)
		for _, p := range c.points {
			if p.linkID == 0 {
				continue
			}
			k, ok := index[p.progID]
			if !ok {
				k = len(versions)
				index[p.progID] = k
				versions = append(versions, nil)
			}
			versions[k] = append(versions[k], reattachPoint{ownedPoint: p, counter: c, result: result, oldLink: p.linkID})
		}
	}
	return results, versions, nil
}

func (o *counterOwner) reattach(req follow.StatRequest) (follow.StatReply, error) {
	results, versions, err := o.reattachPoints(req.Hooks)
	if err != nil {
		return follow.StatReply{}, err
	}
	var out, diag bytes.Buffer
	for _, points := range versions {
		if o.stopping.Load() {
			return follow.StatReply{}, errors.New("inject-run is stopping")
		}
		if err := o.reattachVersion(points, &diag); err != nil {
			for _, p := range points {
				p.result.LeftAlone++
			}
			fmt.Fprintf(&diag, "stat reattach: prog %d left alone: %v\n", points[0].progID, err)
		}
	}
	for _, r := range results {
		r.PID = req.PID
		if req.JSON {
			if err := json.NewEncoder(&out).Encode(r); err != nil {
				return follow.StatReply{}, err
			}
		} else {
			if req.PID > 0 {
				fmt.Fprintf(&out, "PID %d  ", req.PID)
			}
			fmt.Fprintf(&out, "%s freed=%d reattached=%d left_alone=%d skipped=%d\n", safeText(counterKey{r.Func, r.Program}.String()), r.Freed, r.Reattached, r.LeftAlone, r.Skipped)
		}
	}
	return follow.StatReply{Output: out.String(), Diagnostic: diag.String()}, nil
}

// Close the preflight FD before dropping the links. Otherwise even an
// unused program would survive the check.
func checkReattach(points []reattachPoint) error {
	prog, err := points[0].load.open()
	if err != nil {
		return err
	}
	defer func() { _ = prog.Close() }()
	for _, p := range points {
		if err := program.CheckInjectedStatReattach(prog, p.funcName, p.oldLink); err != nil {
			return err
		}
	}
	return nil
}

// Keep the same lock order as a load. Release both locks between versions.
// A second hook on the same program would itself keep the program alive,
// so drop all selected links on that program before reopening it by ID.
func (o *counterOwner) reattachVersion(points []reattachPoint, diag *bytes.Buffer) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	unlock, err := program.LockFollowers()
	if err != nil {
		return err
	}
	defer unlock()
	if err := checkReattach(points); err != nil {
		return err
	}
	if o.stopping.Load() {
		return errors.New("inject-run is stopping")
	}
	for i := range points {
		p := &points[i]
		p.start = time.Now()
		p.counter.probes[p.load.kind].DetachFollowers(p.progID)
		o.forgetLink(p.ownedPoint)
	}
	for _, p := range points {
		err := retryReattach(func() error { return o.resume(p) })
		if errors.Is(err, errLoadGone) {
			p.state = statGone
			p.result.Freed++
			o.forget(p.progID)
			continue
		}
		p.gaps++
		p.gapMs += uint64((time.Since(p.start) + time.Millisecond - 1) / time.Millisecond)
		if err != nil {
			p.state, p.skipReason = statSkipped, err.Error()
			p.result.Skipped++
			fmt.Fprintf(diag, "stat reattach: prog %d func %s skipped: %v\n", p.progID, p.funcName, err)
		} else {
			p.result.Reattached++
		}
	}
	return nil
}

func retryReattach(attach func() error) error {
	var err error
	for range 2 {
		err = attach()
		if err == nil || errors.Is(err, errLoadGone) {
			return err
		}
	}
	return fmt.Errorf("reattach failed twice: %w", err)
}

func (o *counterOwner) resume(p reattachPoint) error {
	// A duplicate FD held by another process can outlive our close.
	// Never install two observers that increment the same slot.
	old, err := link.NewFromID(link.ID(p.oldLink))
	if err == nil {
		_ = old.Close()
		return fmt.Errorf("counter link %d is still open", p.oldLink)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("checking old counter link %d: %w", p.oldLink, err)
	}
	prog, err := p.load.open()
	if err != nil {
		return err
	}
	defer func() { _ = prog.Close() }()
	return o.bind(p.counter, p.ownedPoint, p.load, prog)
}
