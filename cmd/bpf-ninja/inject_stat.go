//go:build linux && amd64

package main

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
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
	"github.com/urfave/cli/v3"
)

// Each hook has its own lifetime. Within a hook, all loads of the same
// program type share a compiled plan and table, with a fresh slot per load.
type ownedCounter struct {
	name   string
	req    statRequest
	args   []string
	expr   string
	probes map[ebpf.ProgramType]*program.Probe
	points []*ownedPoint
}

type ownedPoint struct {
	statRow
	linkID   uint32
	existing bool // this program was already loaded at stat add
	probe    *program.Probe
}

func validCounterName(name string) bool {
	return name != "" && len(name) <= inject.MaxHookName && leadingIdent(name) == name && (name[0] < '0' || name[0] > '9')
}

func newCounter(name, stat string, args []string, expr string) (*ownedCounter, error) {
	if !validCounterName(name) {
		return nil, fmt.Errorf("invalid hook name %q", name)
	}
	table, err := parseStat(stat)
	if err != nil {
		return nil, fmt.Errorf("--stat: %w", err)
	}
	if table.by != "" || slices.ContainsFunc(table.columns, func(c statColumn) bool { return c.packet != nil || c.form != "" }) {
		return nil, errors.New("inject-run supports only calls, bytes and argument sums")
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
	return &ownedCounter{name: name, req: statRequest{columns: table.columns, tables: []statTableRequest{*table}}, args: args, expr: expr, probes: map[ebpf.ProgramType]*program.Probe{}}, nil
}

func initialCounters(cmd *cli.Command) (*counterOwner, error) {
	stats, names := cmd.StringSlice("stat"), cmd.StringSlice("func")
	if len(stats) == 0 && len(names) == 0 && !cmd.IsSet("arg-filter") && !cmd.IsSet("filter") {
		return nil, nil
	}
	if len(stats) != 1 || len(names) == 0 {
		return nil, errors.New("counting needs one --stat and at least one --func HOOK")
	}
	if err := checkCounterFlags(cmd); err != nil {
		return nil, err
	}
	o := new(counterOwner)
	for _, name := range names {
		if slices.ContainsFunc(o.counters, func(c *ownedCounter) bool { return c.name == name }) {
			continue
		}
		c, err := newCounter(name, stats[0], cmd.StringSlice("arg-filter"), cmd.String("filter"))
		if err != nil {
			return nil, err
		}
		o.counters = append(o.counters, c)
	}
	return o, nil
}

// mu serializes snapshots and loads. Never take it while holding the
// cross-process follower lock in a capture: a load can be waiting for that
// lock. Link queries use a separate index published before unlocking.
type counterOwner struct {
	commands sync.Mutex
	stopping atomic.Bool
	mu       sync.Mutex
	loads    map[uint32]injectedLoad
	unknown  map[string]int // loads without a usable ID, by hook
	counters []*ownedCounter
	next     int
	workers  sync.WaitGroup
	linksMu  sync.Mutex
	links    map[uint32][]uint32
}

func (o *counterOwner) close() error {
	o.workers.Wait()
	var err error
	for _, c := range o.counters {
		err = errors.Join(err, o.release(c))
	}
	return err
}

func (o *counterOwner) point(c *ownedCounter, id uint32) *ownedPoint {
	o.next++
	n := len(c.req.columns)
	p := &ownedPoint{statRow: statRow{point: o.next, progID: id, funcName: c.name, state: statFollow, follower: true, columns: make([]statCounter, n), missing: make([]statCounter, n)}}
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
	if o.mu.TryLock() {
		empty := len(o.counters) == 0
		o.mu.Unlock()
		if empty {
			return
		}
	}
	o.duringHold(func(time.Time) {
		for _, c := range o.counters {
			o.point(c, 0).skip(fmt.Errorf("program %q loaded without hooks: %s", r.Program, r.Reason))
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
			o.remember(l)
			for _, c := range o.counters {
				if !slices.Contains(l.hooks, c.name) {
					continue
				}
				p := o.point(c, l.id)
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
		}, announce)
	}
}

var errLoadGone = errors.New("injected program no longer exists")

func (o *counterOwner) attach(c *ownedCounter, p *ownedPoint, l injectedLoad) error {
	if o.stopping.Load() {
		return errors.New("inject-run is stopping")
	}
	if l.id == 0 {
		return fmt.Errorf("program %q: cannot read injected program ID", l.name)
	}
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(l.id))
	if errors.Is(err, os.ErrNotExist) {
		return errLoadGone
	}
	if err != nil {
		return err
	}
	defer func() { _ = prog.Close() }()
	pi, err := prog.Info()
	if err != nil {
		return err
	}
	loaded, ok := pi.LoadTime()
	if !ok || loaded > l.seen || pi.Tag != l.tag || pi.Type != l.kind {
		return fmt.Errorf("program %d no longer matches the injected load", l.id)
	}
	info := &attach.ProgInfo{Program: prog, ProgID: l.id, Type: pi.Type, HookType: pi.Type}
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
	unlock, err := program.LockFollowers()
	if err != nil {
		return err
	}
	defer unlock()
	if o.stopping.Load() {
		return errors.New("inject-run is stopping")
	}
	tf := filter.TargetFilters{Args: args, StatArgs: sums}
	if err := c.load(p, t, tf); err != nil {
		return fmt.Errorf("%s: %w", gapAttachFailed, err)
	}
	id, err := p.probe.CounterLinkID(p.progID)
	if err != nil {
		p.probe.DetachFollowers(p.progID)
		p.probe = nil
		return err
	}
	o.linksMu.Lock()
	defer o.linksMu.Unlock()
	if o.links == nil {
		o.links = map[uint32][]uint32{}
	}
	p.linkID = id
	o.links[p.progID] = append(o.links[p.progID], id)
	return nil
}

func (c *ownedCounter) load(p *ownedPoint, t attach.Target, tf filter.TargetFilters) error {
	kind := t.EffectiveHookType()
	probe := c.probes[kind]
	var err error
	if probe == nil {
		probe, err = program.LoadStat([]attach.Target{t}, program.Stage{Expr: c.expr, InjectedStat: true, Stats: []program.StatSpec{{Columns: c.req.tables[0].columnNames()}}}, []filter.TargetFilters{tf}, true, nil, true)
		if err == nil {
			c.probes[kind] = probe
		}
	} else {
		p.slot, err = probe.AttachInjectedStat(t, tf)
	}
	if err == nil {
		p.probe = probe
	}
	return err
}

func snapshotCounters(counters []*ownedCounter, asJSON bool) (follow.StatReply, error) {
	var stdout, stderr bytes.Buffer
	out := statOutput{stdout: &stdout, stderr: &stderr, json: asJSON, mode: "entry", following: true}
	st := statStatus{recursionMisses: new(big.Int), follow: new(followStats)}
	retained := map[uint32]bool{}
	for _, c := range counters {
		r := &statReading{}
		for _, p := range c.points {
			samples := make([]program.StatSample, 1)
			if p.probe != nil {
				var err error
				samples, err = p.probe.ReadStat(p.slot)
				if err != nil {
					return follow.StatReply{}, fmt.Errorf("reading point %d: %w", p.point, err)
				}
				retained[p.progID] = true
				st.follow.attached.Add(1)
				if p.gaps == 0 && !p.existing {
					st.follow.held.Add(1)
				}
			} else {
				fmt.Fprintf(&stderr, "stat: point %d: %s\n", p.point, p.skipReason)
			}
			st.follow.gaps.Add(p.gaps)
			st.follow.gapMs.Add(p.gapMs)
			r.rows = append(r.rows, p.take(statRow{state: p.state, skipReason: p.skipReason, follower: true, gaps: p.gaps, gapMs: p.gapMs}, samples[0], false))
			st.recursionMisses.Add(st.recursionMisses, &p.misses.total)
		}
		if len(r.rows) == 0 {
			fmt.Fprintf(&stderr, "stat: waiting for hook %s\n", c.name)
			continue
		}
		r.at = time.Now()
		out.columns = c.req.columns
		if err := out.reading(r); err != nil {
			return follow.StatReply{}, err
		}
	}
	n := len(retained)
	st.retained = &n
	st.complete = st.follow.gaps.Load() == 0 && st.recursionMisses.Sign() == 0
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
