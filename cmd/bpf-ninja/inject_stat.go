//go:build linux && amd64

package main

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

// Each rule and hook pair has its own lifetime. Within a hook, all loads of the same
// program type share a compiled plan and tables, with a fresh slot per load.
type ownedCounter struct {
	counterKey
	raw       []string
	id        int
	req       statRequest
	args      []string
	expr      string
	probes    map[ebpf.ProgramType]*program.Probe
	points    []*ownedPoint
	attempts  map[ebpf.ProgramType]int
	overLimit int
	stopped   bool // deleted and detached, final counts not yet delivered
}

type ownedPoint struct {
	statRow
	linkID   uint32
	load     injectedLoad // identity even when stat add history is full
	existing bool         // this program was already loaded at stat add
	resume   uint32       // old link ID while a failed stat reattach can be retried
	detached time.Time    // gapMs covers the time up to here
	readStat func(int) ([]program.StatSample, error)
}

func newCounterRequest(name string, stats, args []string, expr string) (*counterRequest, error) {
	s, err := parseSelector(name)
	if err != nil {
		return nil, err
	}
	def, err := parseCounter(s.name, stats, args, expr)
	if err != nil {
		return nil, err
	}
	return &counterRequest{selector: s, def: def}, nil
}

// Rules can check expressions before a concrete hook name exists.
func parseCounter(name string, stats, args []string, expr string) (*ownedCounter, error) {
	var req statRequest
	if len(stats) == 0 {
		return nil, errors.New("counting needs at least one --stat")
	}
	if err := req.parseTables(stats, false); err != nil {
		return nil, err
	}
	// Compare effective limits while keeping the original spelling for the list.
	for i, table := range req.specs() {
		req.tables[i].maxEntries = table.KeyLimit()
		switch {
		case table.By == "action":
			return nil, errors.New("by action needs a program verdict, unavailable at hook entry")
		case strings.HasPrefix(table.By, "@"):
			return nil, fmt.Errorf("by %s needs a pinned set, unavailable with inject-run and stat add", table.By)
		}
	}
	for _, arg := range args {
		if _, err := filter.ParseArgFilter(arg); err != nil {
			return nil, fmt.Errorf("--arg-filter: %w", err)
		}
	}
	if expr != "" {
		f, err := parser.Parse(expr, "", nil)
		if err != nil {
			return nil, fmt.Errorf("--filter: %w", err)
		}
		if len(f.Captures) > 0 {
			return nil, errors.New("--filter cannot contain a capture clause")
		}
	}
	return &ownedCounter{counterKey: counterKey{name: name}, raw: stats, req: req, args: args, expr: expr, probes: map[ebpf.ProgramType]*program.Probe{}, attempts: map[ebpf.ProgramType]int{}}, nil
}

// mu protects changes to counter membership and point lists. Never take it while holding the
// cross-process follower lock in a capture: a load can be waiting for that
// lock. Link queries use a separate index published before unlocking.
type counterOwner struct {
	budget      program.StatBudget
	commands    chan struct{}
	queueOnce   sync.Once
	readers     atomic.Int32
	stopping    atomic.Bool
	mu          sync.Mutex
	loads       map[uint32]injectedLoad
	loadSeq     uint64         // order in which loads reached the request list under mu
	remembered  int            // hook identities kept for stat add
	unknown     []injectedLoad // no usable ID, including earlier fallback loads
	counters    []*ownedCounter
	stopped     []*ownedCounter // deleted, kept until a client has the final counts
	requests    requestList
	issues      map[counterKey]string
	nextCounter int

	logf    func(string, ...any)
	next    int
	workers sync.WaitGroup
	linksMu sync.Mutex
	links   map[uint32][]uint32
}

func (o *counterOwner) commandQueue() chan struct{} {
	o.queueOnce.Do(func() { o.commands = make(chan struct{}, 1) })
	return o.commands
}

func (o *counterOwner) close() error {
	o.workers.Wait()
	if len(o.counters)+len(o.stopped) == 0 {
		return nil
	}
	defer catchStatPipe()()
	var err error
	for _, c := range slices.Concat(o.counters, o.stopped) {
		if len(c.points) > 0 {
			fmt.Fprintf(os.Stderr, "stat: %s ended with inject-run, %s\n", c.label(), c.finalCalls())
		}
		err = errors.Join(err, o.release(c))
	}
	return err
}

// Bound the point list even when every attach fails before obtaining a
// map slot. No row is allocated for attempts beyond the follower limit.
func (o *counterOwner) point(c *ownedCounter, id uint32, kind ebpf.ProgramType) *ownedPoint {
	if c.attempts[kind] >= 1+program.StatFollowerSlots {
		c.overLimit++
		return nil
	}
	c.attempts[kind]++
	o.next++
	p := &ownedPoint{statRow: statRow{point: o.next, progID: id, funcName: c.name, state: statFollow, follower: true}}
	c.points = append(c.points, p)
	return p
}

func (p *ownedPoint) skip(err error) {
	p.state, p.skipReason, p.gaps = statSkipped, err.Error(), 1
}

// Run alongside the existing capture announcement. The loader waits for
// both within the same second. A slow kernel operation cannot be cancelled,
// so wait for outstanding workers at shutdown and mark late points as gaps.
func (o *counterOwner) duringHold(work func(time.Time), next func()) {
	start := time.Now()
	done := make(chan struct{})
	o.workers.Go(func() {
		defer close(done)
		o.mu.Lock()
		defer o.mu.Unlock()
		work(start)
	})
	next()
	select {
	case <-done:
	case <-time.After(time.Until(start.Add(follow.HoldDeadline))):
	}
}

func (o *counterOwner) refused(r syscallhook.Refusal) {
	if r.Outcome != "original_loaded" {
		return
	}
	o.duringHold(func(time.Time) {
		if o.logf != nil && slices.ContainsFunc(o.requests, func(q *counterRequest) bool { return q.entry != 0 && q.selector.rule == r.RuleProgram }) {
			o.logf("rule %q: program %q loaded without hooks (%s), its stat entries do not count this load", r.RuleProgram, r.Program, r.Reason)
		}
		l := injectedLoad{rule: r.RuleProgram, name: r.Program, entry: r.Func, seen: bootNow(), fallback: fmt.Sprintf("program %q loaded without hooks: %s", r.Program, r.Reason)}
		if r.RuleProgram == "" && r.Program != "" {
			o.refuse(counterKey{}, errors.New(l.fallback))
			return
		}
		o.remember(l)
		for _, c := range o.counters {
			if c.rule == l.rule {
				o.missing(c, l, l.fallback)
			}
		}
	}, func() {})
}

func (o *counterOwner) onInject(next func(syscallhook.Injection)) func(syscallhook.Injection) {
	return func(inj syscallhook.Injection) {
		l := loadIdentity(inj)
		announce := func() {
			if next != nil {
				next(inj)
			}
		}
		// Without counters, remember only identities, without opening any
		// program or waiting for a concurrent socket request.
		if o.mu.TryLock() {
			empty := len(o.counters) == 0 && len(o.requests) == 0
			if empty {
				o.remember(l)
			}
			o.mu.Unlock()
			if empty {
				announce()
				return
			}
		}
		o.duringHold(func(start time.Time) {
			o.countLoad(inj, l, start)
		}, announce)
	}
}

func (o *counterOwner) countLoad(inj syscallhook.Injection, l injectedLoad, start time.Time) {
	o.registerLoad(inj)
	o.remember(l)
	for _, c := range o.counters {
		if c.rule != l.rule {
			continue
		}
		if _, ok := l.hooks[c.name]; !ok {
			o.missing(c, l, fmt.Sprintf("hook %s absent from load %d", c.counterKey, l.id))
			continue
		}
		p := o.point(c, l.id, l.kind)
		if p == nil {
			continue
		}
		p.load = l.identity()
		if err := attachCounter(o, c, p, l); err != nil {
			p.skip(err)
		}
		elapsed := time.Since(start)
		if elapsed >= follow.HoldDeadline {
			p.gaps = 1
		}
		if p.gaps != 0 {
			p.gapMs = uint64((elapsed + time.Millisecond - 1) / time.Millisecond)
		}
	}
}

var errLoadGone = errors.New("injected program no longer exists")

// Tests without BPF replace these.
var (
	attachCounter = (*counterOwner).attach
	checkCounter  = (*ownedCounter).check
	openLoad      = (*injectedLoad).open
	findHook      = injectedLoad.target
)

func (o *counterOwner) attach(c *ownedCounter, p *ownedPoint, l injectedLoad) error {
	if o.stopping.Load() {
		return errors.New("inject-run is stopping")
	}
	prog, err := openLoad(&l)
	if err != nil {
		return err
	}
	defer func() { _ = prog.Close() }()
	p.load = l.identity()
	unlock, err := program.LockFollowers()
	if err != nil {
		return err
	}
	defer unlock()
	return o.bind(c, p, l, prog)
}

func (l *injectedLoad) open() (*ebpf.Program, error) {
	if l.id == 0 {
		return nil, fmt.Errorf("program %q: cannot read injected program ID", l.name)
	}
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(l.id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errLoadGone
	}
	if err != nil {
		return nil, err
	}
	pi, err := prog.Info()
	if err == nil {
		loaded, ok := pi.LoadTime()
		if !ok || loaded > l.seen || l.loaded != 0 && loaded != l.loaded || pi.Tag != l.tag || pi.Type != l.kind {
			err = fmt.Errorf("program %d no longer matches the injected load", l.id)
		} else {
			l.loaded = loaded
		}
	}
	if err != nil {
		_ = prog.Close()
		return nil, err
	}
	return prog, nil
}

func (l injectedLoad) target(prog *ebpf.Program, name string) (attach.Target, error) {
	info := &attach.ProgInfo{Program: prog, ProgID: l.id, Type: l.kind, HookType: l.kind}
	targets, _, err := attach.ResolveTargets([]*attach.ProgInfo{info}, []string{name}, false)
	if err != nil {
		return attach.Target{}, err
	}
	if !targets[0].Generated {
		return attach.Target{}, fmt.Errorf("%s is not a generated hook", name)
	}
	return targets[0], nil
}

// Called under the follower lock, including publication of the new link.
func (o *counterOwner) bind(c *ownedCounter, p *ownedPoint, l injectedLoad, prog *ebpf.Program) error {
	if o.stopping.Load() {
		return errors.New("inject-run is stopping")
	}
	t, tf, err := c.resolve(l, prog, c.name)
	if err != nil {
		return err
	}
	if err := c.load(p, t, tf, l.hooks[c.name], &o.budget); err != nil {
		if errors.Is(err, program.ErrStatKeyUnresolved) {
			return fmt.Errorf("%s: %w", gapFilterUnresolved, err)
		}
		return fmt.Errorf("%s: %w", gapAttachFailed, err)
	}
	p.load = l.identity()
	o.linksMu.Lock()
	defer o.linksMu.Unlock()
	if o.links == nil {
		o.links = map[uint32][]uint32{}
	}
	o.links[p.progID] = append(o.links[p.progID], p.linkID)
	return nil
}

// resolve finds the hook in a program and the arguments that c reads there.
func (c *ownedCounter) resolve(l injectedLoad, prog *ebpf.Program, name string) (t attach.Target, tf filter.TargetFilters, err error) {
	if t, err = findHook(l, prog, name); err != nil {
		return t, tf, err
	}
	if tf.Args, err = filter.ParseAndValidateFilters(c.args, t.Params); err == nil {
		tf.StatArgs, err = c.req.resolveArgs(t)
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", gapFilterUnresolved, err)
	}
	return t, tf, err
}

// check finds out without a kernel object whether c could count a loaded hook.
func (c *ownedCounter) check(w pastHook, check *program.InjectedStatCheck) error {
	prog, err := openLoad(&w.l)
	if err != nil {
		return err
	}
	defer func() { _ = prog.Close() }()
	t, tf, err := c.resolve(w.l, prog, w.key.name)
	if err != nil {
		return err
	}
	if err := program.CheckInjectedAttach(prog, w.key.name); err != nil {
		return err
	}
	return check.Check(t, tf, w.l.hooks[w.key.name])
}

func (c *ownedCounter) stage(sites []uint32, budget *program.StatBudget) program.Stage {
	return program.Stage{StatBudget: budget, Expr: c.expr, InjectedStat: true, Stats: c.req.specs(), StatSites: [][]uint32{sites}}
}

func (c *ownedCounter) load(p *ownedPoint, t attach.Target, tf filter.TargetFilters, sites []uint32, budget *program.StatBudget) error {
	kind := t.EffectiveHookType()
	probe := c.probes[kind]
	var err error
	if p.readStat != nil {
		err = probe.ReattachInjectedStat(p.slot, t, tf)
	} else if probe == nil {
		probe, err = program.LoadStat([]attach.Target{t}, c.stage(sites, budget), []filter.TargetFilters{tf}, true, nil, true)
		if err == nil {
			c.probes[kind] = probe
		}
	} else {
		p.slot, _, err = probe.AttachInjectedStat(t, tf, sites)
	}
	if err != nil {
		return err
	}
	p.linkID, err = probe.CounterLinkID(p.progID)
	if err != nil {
		probe.DetachFollowers(p.progID)
		return err
	}
	p.readStat = probe.ReadStat
	return nil
}

// Include released versions and the other key. Use each key's previous
// per-CPU reading so a wrap between snapshots does not lose calls.
func (c *ownedCounter) finalCalls() string {
	if !slices.ContainsFunc(c.points, func(p *ownedPoint) bool { return p.readStat != nil }) {
		return "no counts available: " + diagnosticLine(c.points[len(c.points)-1].skipReason)
	}
	samples, err := c.readSamples((*program.Probe).FinalStatCalls)
	if err != nil {
		return "read failed: " + diagnosticLine(err.Error())
	}
	var total big.Int
	for i, tables := range samples {
		if tables == nil {
			continue // never attached
		}
		p, sample := c.points[i], tables[0]
		if sample.Keys == nil {
			p.calls.update(sample.Calls)
			total.Add(&total, &p.calls.total)
			continue
		}
		for key, row := range sample.Keys {
			v := p.keys[key]
			if v == nil {
				v = new(statValues)
			}
			v.calls.update(row.Calls)
			total.Add(&total, &v.calls.total)
		}
	}
	return "calls=" + total.String()
}

func (c *ownedCounter) readSamples(read func(*program.Probe, []int) (map[int][]program.StatSample, error)) ([][]program.StatSample, error) {
	samples := make([][]program.StatSample, len(c.points))
	slots := make(map[ebpf.ProgramType][]int)
	for i, p := range c.points {
		if p.readStat == nil {
			continue
		}
		if c.probes[p.load.kind] != nil {
			slots[p.load.kind] = append(slots[p.load.kind], p.slot)
			continue
		}
		var err error
		samples[i], err = p.readStat(p.slot)
		if err != nil {
			return nil, fmt.Errorf("reading point %d: %w", p.point, err)
		}
	}
	for kind, ids := range slots {
		batch, err := read(c.probes[kind], ids)
		if err != nil {
			return nil, fmt.Errorf("reading hook %s: %w", c.name, err)
		}
		for i, p := range c.points {
			if p.readStat != nil && p.load.kind == kind {
				samples[i] = batch[p.slot]
			}
		}
	}
	return samples, nil
}

// Collect all tables together, but count gaps and misses once per observer.
// A reader gets cumulative totals even if another reader just took a snapshot.
func (c *ownedCounter) snapshot(st *statStatus, retained map[uint32]bool, stderr *bytes.Buffer) (*statReading, error) {
	if c.overLimit > 0 {
		st.overLimit += c.overLimit
		st.follow.gaps.Add(uint64(c.overLimit))
		fmt.Fprintf(stderr, "stat: func %s: point limit reached, %d loads not counted\n", safeText(c.String()), c.overLimit)
	}
	rows := statRows{stderr: stderr, injected: true, columns: c.req.tables[0].columns, more: c.req.tables[1:]}
	shown := make([]statRow, len(c.points))
	samples, err := c.readSamples((*program.Probe).ReadStats)
	if err != nil {
		return nil, err
	}
	for i, p := range c.points {
		if p.columns == nil {
			rows.initColumns(&p.statRow)
		}
		rows.rows = append(rows.rows, &p.statRow)
		shown[i] = p.visible()
		if c.stopped && shown[i].state == statFollow {
			shown[i].state = statStopped
		}
		st.follow.gaps.Add(p.gaps)
		st.follow.gapMs.Add(p.gapMs)
		if p.state == statSkipped {
			fmt.Fprintf(stderr, "stat: %s point %d: %s\n", safeText(c.String()), p.point, safeText(p.skipReason))
		}
		if p.readStat == nil {
			continue
		}
		if p.linkID == 0 {
			continue
		}
		retained[p.progID] = true
		st.follow.attached.Add(1)
		if p.gaps == 0 && !p.existing {
			st.follow.held.Add(1)
		}
	}
	r := &statReading{at: time.Now()}
	rows.collect(r, rows.rows, shown, samples)
	for _, row := range rows.rows {
		st.recursionMisses.Add(st.recursionMisses, &row.misses.total)
	}
	st.complete = st.complete && !rows.lostUpdates
	return r, nil
}

func serveInjection(opts *syscallhook.Options, owner *counterOwner, logf func(string, ...any), command string) (func(), error) {
	configured := owner != nil
	if owner == nil {
		owner = new(counterOwner)
	}
	owner.logf = logf

	server, err := follow.Listen(follow.Options{Logf: logf, Command: command, Stat: owner.request})
	if err != nil {
		if configured {
			return nil, fmt.Errorf("cannot serve counters: %w", err)
		}
		logf("captures cannot follow this run's loads: %v", err)
		return func() {}, nil
	}
	opts.OnInject = owner.onInject(announceInjections(opts.OnInject, server, logf))
	next := opts.OnRefuse
	opts.OnRefuse = func(r syscallhook.Refusal) {
		owner.refused(r)
		if next != nil {
			next(r)
		}
	}
	return func() {
		owner.stopping.Store(true)
		_ = server.Close()
		if err := owner.close(); err != nil {
			logf("closing counters: %v", err)
		}
	}, nil
}
