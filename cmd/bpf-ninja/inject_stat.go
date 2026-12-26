//go:build linux && amd64

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

// Each hook has its own lifetime. Within a hook, all loads of the same
// program type share a compiled plan and tables, with a fresh slot per load.
type ownedCounter struct {
	name      string
	rules     map[string]bool // matching rule selectors, nil for explicit --func
	req       statRequest
	args      []string
	expr      string
	probes    map[ebpf.ProgramType]*program.Probe
	points    []*ownedPoint
	attempts  map[ebpf.ProgramType]int
	overLimit int
}

type ownedPoint struct {
	statRow
	linkID   uint32
	load     injectedLoad // identity even when stat add history is full
	existing bool         // this program was already loaded at stat add
	readStat func(int) ([]program.StatSample, error)
}

func validCounterName(name string) bool {
	return name != "" && len(name) <= inject.MaxHookName && leadingIdent(name) == name && (name[0] < '0' || name[0] > '9')
}

func newCounter(name string, stats []string, args []string, expr string) (*ownedCounter, error) {
	if !validCounterName(name) {
		return nil, fmt.Errorf("invalid hook name %q", name)
	}
	return parseCounter(name, stats, args, expr)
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
	for _, table := range req.tables {
		switch {
		case table.by == "action":
			return nil, errors.New("by action needs a program verdict, unavailable at hook entry")
		case strings.HasPrefix(table.by, "@"):
			return nil, fmt.Errorf("by %s needs a pinned set, unavailable with inject-run and stat add", table.by)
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
	return &ownedCounter{name: name, req: req, args: args, expr: expr, probes: map[ebpf.ProgramType]*program.Probe{}, attempts: map[ebpf.ProgramType]int{}}, nil
}

// mu protects changes to counter membership and point lists. Never take it while holding the
// cross-process follower lock in a capture: a load can be waiting for that
// lock. Link queries use a separate index published before unlocking.
type counterOwner struct {
	budget     program.StatBudget
	commands   sync.Mutex
	readers    atomic.Int32
	stopping   atomic.Bool
	mu         sync.Mutex
	loads      map[uint32]injectedLoad
	remembered int            // hook identities kept for stat add
	unknown    map[string]int // loads without a usable ID, by hook
	counters   []*ownedCounter
	rules      map[string][]syscallhook.HookStat
	deleted    map[string]bool // stat del suppresses later automatic registration
	ruleErrors uint64
	logf       func(string, ...any)
	next       int
	workers    sync.WaitGroup
	linksMu    sync.Mutex
	links      map[uint32][]uint32
}

func (o *counterOwner) close() error {
	o.workers.Wait()
	var err error
	for _, c := range o.counters {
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
	o.warnUnmatched(r.RuleProgram, nil)
	if r.Outcome != "original_loaded" {
		return
	}
	if o.mu.TryLock() {
		empty := len(o.counters) == 0
		o.mu.Unlock()
		if empty {
			return
		}
	}
	o.duringHold(func(time.Time) {
		for _, c := range o.counters {
			if c.rules != nil && !c.rules[r.RuleProgram] {
				continue
			}
			if p := o.point(c, 0, 0); p != nil {
				p.skip(fmt.Errorf("program %q loaded without hooks: %s", r.Program, r.Reason))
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
		if len(o.rules[inj.RuleProgram]) == 0 && o.mu.TryLock() {
			empty := len(o.counters) == 0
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
	o.registerRules(inj)
	o.remember(l)
	for _, c := range o.counters {
		if _, ok := l.hooks[c.name]; !ok || c.rules != nil && !c.rules[inj.RuleProgram] {
			continue
		}
		p := o.point(c, l.id, l.kind)
		if p == nil {
			continue
		}
		if err := o.attach(c, p, l); err != nil {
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

func (o *counterOwner) attach(c *ownedCounter, p *ownedPoint, l injectedLoad) error {
	if o.stopping.Load() {
		return errors.New("inject-run is stopping")
	}
	prog, err := l.open()
	if err != nil {
		return err
	}
	defer func() { _ = prog.Close() }()
	unlock, err := program.LockFollowers()
	if err != nil {
		return err
	}
	defer unlock()
	return o.bind(c, p, l, prog)
}

func (l injectedLoad) open() (*ebpf.Program, error) {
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
		if !ok || loaded > l.seen || pi.Tag != l.tag || pi.Type != l.kind {
			err = fmt.Errorf("program %d no longer matches the injected load", l.id)
		}
	}
	if err != nil {
		_ = prog.Close()
		return nil, err
	}
	return prog, nil
}

// Called under the follower lock, including publication of the new link.
func (o *counterOwner) bind(c *ownedCounter, p *ownedPoint, l injectedLoad, prog *ebpf.Program) error {
	if o.stopping.Load() {
		return errors.New("inject-run is stopping")
	}
	info := &attach.ProgInfo{Program: prog, ProgID: l.id, Type: l.kind, HookType: l.kind}
	targets, _, err := attach.ResolveTargets([]*attach.ProgInfo{info}, []string{c.name}, false)
	if err != nil {
		return err
	}
	t := targets[0]
	if !t.Generated {
		return fmt.Errorf("%s is not a generated hook", c.name)
	}
	args, err := filter.ParseAndValidateFilters(c.args, t.Params)
	if err != nil {
		return fmt.Errorf("%s: %w", gapFilterUnresolved, err)
	}
	sums, err := c.req.resolveArgs(t)
	if err != nil {
		return fmt.Errorf("%s: %w", gapFilterUnresolved, err)
	}
	tf := filter.TargetFilters{Args: args, StatArgs: sums}
	if err := c.load(p, t, tf, l.hooks[c.name], &o.budget); err != nil {
		if errors.Is(err, program.ErrStatKeyUnresolved) {
			return fmt.Errorf("%s: %w", gapFilterUnresolved, err)
		}
		return fmt.Errorf("%s: %w", gapAttachFailed, err)
	}
	p.load = l
	p.load.hooks = nil // existing slots already have their site keys
	o.linksMu.Lock()
	defer o.linksMu.Unlock()
	if o.links == nil {
		o.links = map[uint32][]uint32{}
	}
	o.links[p.progID] = append(o.links[p.progID], p.linkID)
	return nil
}

func (c *ownedCounter) load(p *ownedPoint, t attach.Target, tf filter.TargetFilters, sites []uint32, budget *program.StatBudget) error {
	kind := t.EffectiveHookType()
	probe := c.probes[kind]
	var err error
	if p.readStat != nil {
		err = probe.ReattachInjectedStat(p.slot, t, tf)
	} else if probe == nil {
		stage := program.Stage{StatBudget: budget, Expr: c.expr, InjectedStat: true, Stats: c.req.specs(), StatSites: [][]uint32{sites}}
		probe, err = program.LoadStat([]attach.Target{t}, stage, []filter.TargetFilters{tf}, true, nil, true)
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

// commands keeps these probes and their existing slots alive. A held load
// may append new points or create another probe during the map walk.
func (o *counterOwner) snapshot(req follow.StatRequest) (follow.StatReply, error) {
	o.mu.Lock()
	counters := make([]*ownedCounter, 0, len(o.counters))
	for _, c := range o.counters {
		view := *c
		view.probes = maps.Clone(c.probes)
		counters = append(counters, &view)
	}
	refused := o.ruleErrors
	o.mu.Unlock()
	return writeCounters(counters, req, refused)
}

func (c *ownedCounter) readSamples() ([][]program.StatSample, error) {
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
		batch, err := c.probes[kind].ReadStats(ids)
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
		fmt.Fprintf(stderr, "stat: func %s: point limit reached, %d loads not counted\n", c.name, c.overLimit)
	}
	rows := statRows{stderr: stderr, injected: true, columns: c.req.tables[0].columns, more: c.req.tables[1:]}
	shown := make([]statRow, len(c.points))
	samples, err := c.readSamples()
	if err != nil {
		return nil, err
	}
	for i, p := range c.points {
		if p.columns == nil {
			rows.initColumns(&p.statRow)
		}
		rows.rows = append(rows.rows, &p.statRow)
		shown[i] = p.visible()
		st.follow.gaps.Add(p.gaps)
		st.follow.gapMs.Add(p.gapMs)
		if p.state == statSkipped {
			fmt.Fprintf(stderr, "stat: point %d: %s\n", p.point, p.skipReason)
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

func snapshotCounters(counters []*ownedCounter, asJSON bool, ruleErrors uint64) (follow.StatReply, error) {
	return writeCounters(counters, follow.StatRequest{JSON: asJSON}, ruleErrors)
}

func writeCounters(counters []*ownedCounter, req follow.StatRequest, ruleErrors uint64) (follow.StatReply, error) {
	var stdout, stderr bytes.Buffer
	var w io.Writer = &stdout
	if req.Output != nil {
		w = req.Output
	}
	out := statOutput{stdout: w, stderr: &stderr, json: req.JSON, mode: "entry", following: true}
	st := statStatus{complete: true, recursionMisses: new(big.Int), follow: new(followStats)}
	if ruleErrors != 0 {
		st.follow.gaps.Add(ruleErrors)
		fmt.Fprintf(&stderr, "stat: %d rule counter requests refused, see inject-run diagnostics\n", ruleErrors)
	}
	retained := map[uint32]bool{}
	for _, c := range counters {
		if len(c.points) == 0 {
			fmt.Fprintf(&stderr, "stat: waiting for hook %s\n", c.name)
			continue
		}
		for _, probe := range c.probes {
			program.WriteWarnings(&stderr, probe.Warnings)
		}
		r, err := c.snapshot(&st, retained, &stderr)
		if err != nil {
			return follow.StatReply{}, err
		}
		out.columns, out.by, out.more = c.req.tables[0].columns, c.req.tables[0].by, c.req.tables[1:]
		if err := out.reading(r); err != nil {
			return follow.StatReply{}, err
		}
	}
	n := len(retained)
	st.retained = &n
	st.complete = st.complete && st.follow.gaps.Load() == 0 && st.recursionMisses.Sign() == 0
	if err := out.status(st); err != nil {
		return follow.StatReply{}, err
	}
	return follow.StatReply{Output: stdout.String(), Diagnostic: stderr.String()}, nil
}

func startInjectionServer(opts *syscallhook.Options, owner *counterOwner, logf func(string, ...any)) (func(), error) {
	configured := owner != nil
	if owner == nil {
		owner = new(counterOwner)
	}
	owner.logf = logf
	server, err := follow.Listen(follow.Options{Logf: logf, Stat: owner.request})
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
