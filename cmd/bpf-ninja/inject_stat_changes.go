//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

// Each hook and program type has its own bounded set of maps. Bound the
// number of tables requested across all hooks, including hooks still waiting
// for a load. Load history is separate and also exists without counters.
const (
	maxCounterTables   = 256
	maxRememberedHooks = 65536
)

// Keep no program FD for stat add. The ID can be reused, even by a
// program with the same tag. Its load time must precede this notification.
type injectedLoad struct {
	id                               uint32
	seq                              uint64
	rule, entry, name, tag, fallback string
	loaded                           time.Duration
	kind                             ebpf.ProgramType
	seen                             time.Duration
	hooks                            map[string][]uint32 // PCs for hooks with a site parameter
}

func loadIdentity(inj syscallhook.Injection) injectedLoad {
	l := injectedLoad{rule: inj.RuleProgram, entry: inj.Func, id: inj.ProgID, name: inj.Program, tag: inj.Tag, kind: inj.Type, seen: bootNow()}
	l.hooks = make(map[string][]uint32)
	for _, h := range inj.Hooks {
		pcs := l.hooks[h.Name]
		if siteParam(h) {
			for _, site := range h.Sites {
				if len(pcs) == program.MaxStatEntries {
					break
				}
				pcs = append(pcs, site.SitePC)
			}
		}
		l.hooks[h.Name] = pcs
	}
	return l
}

func (o *counterOwner) remember(l injectedLoad) {
	// Once an identity is lost we cannot guarantee coverage of existing
	// programs on a new add. Already registered hooks still see every load.
	if o.remembered > maxRememberedHooks {
		return
	}
	o.loadSeq++
	l.seq = o.loadSeq
	o.remembered += max(1, len(l.hooks))
	if old, ok := o.loads[l.id]; ok {
		o.remembered -= max(1, len(old.hooks))
	}
	if o.remembered > maxRememberedHooks {
		return
	}
	if l.id == 0 {
		o.unknown = append(o.unknown, l)
		return
	}
	if o.loads == nil {
		o.loads = make(map[uint32]injectedLoad)
	}
	o.loads[l.id] = l
}

var errNoCounter = errors.New("no counter")

func (o *counterOwner) request(req follow.StatRequest) (follow.StatReply, error) {
	if o.stopping.Load() {
		return follow.StatReply{}, errors.New("inject-run is stopping")
	}
	if req.Top != nil && (*req.Top < 0 || req.JSON || !req.Prints()) {
		return follow.StatReply{}, errors.New("invalid top value for stat request")
	}
	if req.Op != "reattach" && req.Hooks != nil {
		return follow.StatReply{}, errors.New("only stat reattach accepts hooks")
	}
	definition := req.Stat != "" || req.MoreStats != nil || len(req.Args) > 0 || req.Filter != "" || req.SkipExisting || req.Replace
	if req.Op == "links" && req.ProgID != 0 && !req.JSON && req.Func == "" && !definition {
		o.linksMu.Lock()
		defer o.linksMu.Unlock()
		return follow.StatReply{Links: slices.Clone(o.links[req.ProgID])}, nil
	}
	if req.ProgID != 0 {
		return follow.StatReply{}, errors.New("a stat command cannot select a program ID")
	}
	// Permit one waiting reader alongside the active command. A slow
	// terminal must not create an unbounded queue of stale snapshots.
	if req.Op == "read" {
		n := o.readers.Add(1)
		defer o.readers.Add(-1)
		if n > 2 {
			return follow.StatReply{}, errors.New("counter reading in progress, retry later")
		}
	}
	// Serialize commands. Loads can attach between versions during add
	// and reattach, and while a client receives the final counts.
	queue := o.commandQueue()
	select {
	case queue <- struct{}{}:
		defer func() { <-queue }()
	case <-req.Done:
		return follow.StatReply{}, errors.New("stat client disconnected")
	}
	if o.stopping.Load() {
		return follow.StatReply{}, errors.New("inject-run is stopping")
	}
	// The client may have given up in the queue. Change nothing for it.
	if req.Alive != nil {
		if err := req.Alive(); err != nil {
			return follow.StatReply{}, err
		}
	}
	reply, err := o.dispatch(req, definition)
	if errors.Is(err, errNoCounter) {
		list, e := o.snapshot(follow.StatRequest{Op: "read", PID: req.PID, Command: req.Command})
		if e == nil {
			err = fmt.Errorf("%w\n%s", err, list.Output)
		}
	}
	return reply, err
}

func (o *counterOwner) dispatch(req follow.StatRequest, definition bool) (follow.StatReply, error) {
	switch {
	case req.Op == "reattach" && req.Func == "" && !definition:
		return o.reattach(req)
	case req.Op == "read" && !definition:
		return o.snapshot(req)
	case req.Op == "add" && (req.Replace && !req.SkipExisting && req.Final != nil || !req.Replace && !req.JSON):
		r, err := newCounterRequest(req.Func, append([]string{req.Stat}, req.MoreStats...), req.Args, req.Filter)
		if err != nil {
			return follow.StatReply{}, err
		}
		return o.add(req, r)
	case req.Op == "del" && !definition && req.Func != "" && req.Final != nil:
		return follow.StatReply{}, o.del(req)
	default:
		return follow.StatReply{}, errors.New("invalid stat request")
	}
}

// Compare the parsed columns within each table. Packet ASTs are allocated
// afresh on every request and are fully determined by the expression text.
func sameCounterTable(a, b statTableRequest) bool {
	return a.maxEntries == b.maxEntries && a.by == b.by && slices.EqualFunc(a.columns, b.columns, func(x, y statColumn) bool {
		x.packet, y.packet = nil, nil
		return x == y
	})
}

func (l injectedLoad) identity() injectedLoad { l.hooks = nil; return l }

func (o *counterOwner) missing(c *ownedCounter, l injectedLoad, reason string) {
	if p := o.point(c, l.id, l.kind); p != nil {
		p.load = l.identity()
		p.skip(errors.New(reason))
	}
}

func sameDefinition(a, b *ownedCounter) bool {
	return slices.EqualFunc(a.req.tables, b.req.tables, sameCounterTable) && slices.Equal(a.args, b.args) && a.expr == b.expr
}

func (o *counterOwner) find(k counterKey) *ownedCounter {
	for _, c := range o.counters {
		if c.counterKey == k {
			return c
		}
	}
	return nil
}

func (o *counterOwner) refuse(k counterKey, err error) {
	if o.logf != nil {
		o.logf("rule %q: refusing stat for hook %q: %s", k.rule, k.name, diagnosticLine(err.Error()))
	}
	if o.issues == nil {
		o.issues = map[counterKey]string{}
	}
	if len(o.issues) >= maxRememberedHooks {
		k = counterKey{}
		err = errors.New("too many counter refusals")
	}
	o.issues[k] = err.Error()
}

// start adds a counter for a hook. It has no point yet.
func (o *counterOwner) start(key counterKey, def *ownedCounter) {
	c := *def
	c.counterKey = key
	o.nextCounter++
	c.id = o.nextCounter
	c.probes = map[ebpf.ProgramType]*program.Probe{}
	c.attempts = map[ebpf.ProgramType]int{}
	o.counters = append(o.counters, &c)
	for _, l := range o.unknown {
		if l.rule == key.rule && l.fallback != "" {
			o.missing(&c, l, l.fallback)
		}
	}
}

// register puts r in the list and starts a counter at each loaded hook it
// decides for. The caller holds mu and attaches the counters. A load that
// comes meanwhile either is in the history or finds r in the list.
func (o *counterOwner) register(r *counterRequest, skip bool) ([]pastHook, []string, error) {
	if !skip && o.redundant(r) {
		return nil, nil, nil
	}
	var notes []string
	if skip {
		notes = o.keeps(r)
	} else {
		if err := conflictError(o.conflicts(r)); err != nil {
			return nil, nil, err
		}
		notes = o.effects(r)
	}
	list, work, err := o.plan(r, skip, nil)
	if err != nil {
		return nil, nil, err
	}
	o.requests = list
	maps.DeleteFunc(o.issues, func(k counterKey, _ string) bool {
		return k.name != "" && r.selector.matches(k) && o.find(k) == nil && slices.Contains(list.inPlay(k), r)
	})
	for _, w := range work {
		if o.find(w.key) == nil {
			o.start(w.key, r.def)
		}
	}
	return work, notes, nil
}

var errNoneCounted = errors.New("none of the loaded programs is counted, the counter stays for later loads")

// The counter also covers later loads, so it stays registered even if every
// attach fails. Only then is the request an error.
func (o *counterOwner) add(req follow.StatRequest, r *counterRequest) (follow.StatReply, error) {
	o.forgetGone(r.selector)
	var err error
	var work []pastHook
	var notes []string
	if req.Replace {
		work, notes, err = o.replace(req, r)
	} else {
		o.mu.Lock()
		work, notes, err = o.register(r, req.SkipExisting)
		o.mu.Unlock()
	}
	if err != nil {
		return follow.StatReply{}, err
	}
	skipped, counted, err := o.addLoaded(work)
	if err != nil {
		return follow.StatReply{}, err
	}
	notes = append(notes, skipped...)
	if note := o.outcome(r, req.SkipExisting); note != "" {
		notes = append(notes, note)
	} else if req.Replace && counted {
		notes = append(notes, fmt.Sprintf("stat: %s now counts %s", r.selector.label(), r.def.describe()))
	}
	if len(skipped) > 0 && !counted {
		return follow.StatReply{}, fmt.Errorf("%w\n%s", errNoneCounted, strings.Join(notes, "\n"))
	}
	return follow.StatReply{Diagnostic: noteLines(notes)}, nil
}

func noteLines(notes []string) string {
	if len(notes) == 0 {
		return ""
	}
	return strings.Join(notes, "\n") + "\n"
}

// outcome says so if an add started no counter.
func (o *counterOwner) outcome(r *counterRequest, skip bool) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	listed := slices.Contains(o.requests, r)
	same := !listed && !skip
	exists := slices.ContainsFunc(o.counters, func(c *ownedCounter) bool { return r.selector.matches(c.counterKey) })
	switch {
	case listed && o.origins()[r]:
		return ""
	case listed || same && !exists:
		return "stat: waiting for hook " + r.selector.label()
	case same:
		return fmt.Sprintf("stat: nothing new, every hook that matches %s already counts this", r.selector.label())
	default:
		return fmt.Sprintf("stat: nothing added, every hook that matches %s is already decided", r.selector.label())
	}
}

// addLoaded attaches the counters that register or restore started. Loads can
// attach in between. A program that is gone gets no point, and a counter
// without any goes too.
func (o *counterOwner) addLoaded(work []pastHook) (skipped []string, counted bool, err error) {
	for _, w := range work {
		p, err := o.addPoint(w)
		if err != nil {
			return skipped, counted, err
		}
		if p == nil {
			continue
		}
		if p.state == statSkipped {
			skipped = append(skipped, fmt.Sprintf("stat: %s point %d: %s", w.key.label(), p.point, safeText(p.skipReason)))
		} else {
			counted = true
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.counters = slices.DeleteFunc(o.counters, func(c *ownedCounter) bool {
		return len(c.points) == 0 && c.overLimit == 0 && slices.ContainsFunc(work, func(w pastHook) bool { return w.key == c.counterKey })
	})
	return skipped, counted, nil
}

func (o *counterOwner) addPoint(w pastHook) (*ownedPoint, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopping.Load() {
		return nil, errors.New("inject-run is stopping")
	}
	l, c := w.l, o.find(w.key)
	if l.id != 0 && o.loads[l.id].seen != l.seen {
		return nil, nil
	}
	p := o.point(c, l.id, l.kind)
	if p == nil {
		return nil, nil
	}
	p.load = l.identity()
	p.existing = !w.late
	err := attachCounter(o, c, p, l)
	if errors.Is(err, errLoadGone) {
		o.forget(l.id)
		c.attempts[l.kind]--
		c.points = c.points[:len(c.points)-1]
		return nil, nil
	}
	if err != nil {
		p.skip(err)
	}
	if w.late {
		p.gaps, p.gapMs = 1, uint64((bootNow()-l.seen+time.Millisecond-1)/time.Millisecond)
	}
	return p, nil
}

// forgetGone drops the remembered loads whose program no longer exists, so
// that an add starts no counter for them.
func (o *counterOwner) forgetGone(s counterKey) {
	o.mu.Lock()
	past := slices.Collect(maps.Values(o.loads))
	o.mu.Unlock()
	for _, l := range past {
		if !matchesHook(s.rule, l.rule) {
			continue
		}
		seen := l.seen
		prog, err := openLoad(&l)
		if prog != nil {
			_ = prog.Close()
		}
		if !errors.Is(err, errLoadGone) {
			continue
		}
		o.mu.Lock()
		if o.loads[l.id].seen == seen {
			o.forget(l.id)
		}
		o.mu.Unlock()
	}
}

func (o *counterOwner) forget(id uint32) {
	if l, ok := o.loads[id]; ok && o.remembered <= maxRememberedHooks {
		o.remembered -= max(1, len(l.hooks))
	}
	delete(o.loads, id)
}

// retire moves counters to the stopped ones. Later loads do not reach them.
func (o *counterOwner) retire(list []*ownedCounter) counterView {
	v := counterView{counters: list, issues: map[counterKey]string{}}
	ended := func(c *ownedCounter) bool { return slices.Contains(list, c) }
	o.stopped = append(slices.DeleteFunc(o.stopped, ended), list...)
	o.counters = slices.DeleteFunc(o.counters, ended)
	for _, c := range list {
		if msg, ok := o.issues[c.counterKey]; ok {
			v.issues[c.counterKey] = msg
		}
	}
	return v
}

// remove ends the counting of new loads. It returns the counters to stop,
// with those that an earlier del could not deliver.
func (o *counterOwner) remove(s counterKey) (counterView, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	found := slices.DeleteFunc(slices.Concat(o.stopped, o.counters), func(c *ownedCounter) bool { return !s.matches(c.counterKey) })
	issues := maps.Clone(o.issues)
	maps.DeleteFunc(issues, func(k counterKey, _ string) bool { return k.name == "" || !s.matches(k) })
	// After a del that did not reach the client, only a refusal can be left.
	if len(found)+len(issues) == 0 && !slices.ContainsFunc(o.requests, func(q *counterRequest) bool { return q.def != nil && s.overlaps(q.selector) }) {
		return counterView{}, fmt.Errorf("%w or waiting request matches %q, nothing deleted", errNoCounter, s)
	}
	r := &counterRequest{selector: s}
	list := o.requests.with(r)
	// Stopping a counter or collecting final counts must always be possible.
	if len(found)+len(issues) == 0 && list.changes() > maxCounterRequests {
		return counterView{}, errTooManyRequests
	}
	var notes []string
	if len(found) == 0 {
		notes = []string{fmt.Sprintf("stat: nothing to stop now, %s only affects later loads", s.label())}
	}
	notes = append(notes, o.effects(r)...)
	v := o.retire(found)
	v.notes = noteLines(notes)
	v.last = fmt.Sprintf("stat: %s stays deleted on later loads until added again\n", s.label())
	maps.Copy(v.issues, issues)
	o.fallbacks(s, &v)
	o.requests = list
	return v, nil
}

func (o *counterOwner) del(req follow.StatRequest) error {
	s, err := parseSelector(req.Func)
	if err != nil {
		return err
	}
	v, err := o.remove(s)
	if err != nil {
		return err
	}
	if err := o.conclude(req, v); err != nil {
		return err
	}
	return o.free(v)
}

// conclude hands the final counts to the client. After any failure the
// counters stay stopped, and the next del prints the same counts.
func (o *counterOwner) conclude(req follow.StatRequest, v counterView) error {
	err := v.deliver(req)
	if err == nil {
		return nil
	}
	for _, c := range v.counters {
		err = errors.Join(err, o.park(c))
	}
	if len(v.counters) > 0 {
		return fmt.Errorf("final counts not delivered, counter kept stopped, see \"bpf-ninja stat\": %w", err)
	}
	return err
}

// free releases the counters whose final counts the client has.
func (o *counterOwner) free(v counterView) error {
	o.mu.Lock()
	o.stopped = slices.DeleteFunc(o.stopped, func(c *ownedCounter) bool { return slices.Contains(v.counters, c) })
	for k := range v.issues {
		if k.name != "" {
			delete(o.issues, k)
		}
	}
	o.mu.Unlock()
	var err error
	for _, c := range v.counters {
		err = errors.Join(err, o.release(c))
	}
	return err
}

func (v counterView) deliver(req follow.StatRequest) error {
	var err error
	for _, c := range v.counters {
		if c.stopped {
			continue
		}
		for _, probe := range c.probes {
			err = errors.Join(err, probe.StopInjectedStat())
		}
	}
	if err != nil {
		return err
	}
	reply, err := v.write(req, map[counterKey]string{})
	if err != nil {
		return err
	}
	return req.Final(reply)
}

// park closes the links so that old program versions can go away. The maps
// stay open for the next reading.
func (o *counterOwner) park(c *ownedCounter) error {
	var err error
	for _, probe := range c.probes {
		err = errors.Join(err, probe.Quiesce())
	}
	for _, p := range c.points {
		o.forgetLink(p)
	}
	c.stopped = true
	return err
}

func (o *counterOwner) release(c *ownedCounter) error {
	var err error
	for _, probe := range c.probes {
		err = errors.Join(err, probe.Close())
	}
	for _, p := range c.points {
		o.forgetLink(p)
	}
	return err
}

func (o *counterOwner) forgetLink(p *ownedPoint) {
	if p.linkID == 0 {
		return
	}
	o.linksMu.Lock()
	defer o.linksMu.Unlock()
	ids := slices.DeleteFunc(o.links[p.progID], func(id uint32) bool { return id == p.linkID })
	if len(ids) == 0 {
		delete(o.links, p.progID)
	} else {
		o.links[p.progID] = ids
	}
	p.linkID = 0
}
