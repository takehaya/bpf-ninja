//go:build linux && amd64

package main

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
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
	maxCounterTables   = 32
	maxRememberedHooks = 65536
)

// Keep no program FD for stat add. The ID can be reused, even by a
// program with the same tag. Its load time must precede this notification.
type injectedLoad struct {
	id        uint32
	name, tag string
	kind      ebpf.ProgramType
	seen      time.Duration
	hooks     map[string][]uint32 // PCs for hooks with a site parameter
}

func loadIdentity(inj syscallhook.Injection) injectedLoad {
	l := injectedLoad{id: inj.ProgID, name: inj.Program, tag: inj.Tag, kind: inj.Type, seen: bootNow()}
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
	if o.remembered > maxRememberedHooks || len(l.hooks) == 0 {
		return
	}
	o.remembered += len(l.hooks) - len(o.loads[l.id].hooks)
	if o.remembered > maxRememberedHooks {
		return
	}
	if l.id == 0 {
		if o.unknown == nil {
			o.unknown = make(map[string]int)
		}
		for name := range l.hooks {
			o.unknown[name]++
		}
		return
	}
	if o.loads == nil {
		o.loads = make(map[uint32]injectedLoad)
	}
	o.loads[l.id] = l
}

func (o *counterOwner) request(req follow.StatRequest) (follow.StatReply, error) {
	if o.stopping.Load() {
		return follow.StatReply{}, errors.New("inject-run is stopping")
	}
	if req.Op != "reattach" && req.Hooks != nil {
		return follow.StatReply{}, errors.New("only stat reattach accepts hooks")
	}
	definition := req.Stat != "" || req.MoreStats != nil || len(req.Args) > 0 || req.Filter != ""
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
	// and reattach, and while the terminal prints a deleted counter.
	o.commands.Lock()
	defer o.commands.Unlock()
	if o.stopping.Load() {
		return follow.StatReply{}, errors.New("inject-run is stopping")
	}
	switch {
	case req.Op == "reattach" && req.Func == "" && !definition:
		return o.reattach(req)
	case req.Op == "read" && req.Func == "" && !definition:
		return o.snapshot(req)
	case req.Op == "add" && !req.JSON:
		c, err := newCounter(req.Func, append([]string{req.Stat}, req.MoreStats...), req.Args, req.Filter)
		if err != nil {
			return follow.StatReply{}, err
		}
		return follow.StatReply{}, o.add(c)
	case req.Op == "del" && !definition && validCounterName(req.Func) && req.Final != nil:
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

// registerLocked returns the existing counter for an identical request.
// Rule counters start at this load, with no backfill from other rules.
func (o *counterOwner) registerLocked(c *ownedCounter) (*ownedCounter, error) {
	tables := len(c.req.tables)
	for _, old := range o.counters {
		tables += len(old.req.tables)
		if old.name != c.name {
			continue
		}
		if slices.EqualFunc(old.req.tables, c.req.tables, sameCounterTable) && slices.Equal(old.args, c.args) && old.expr == c.expr {
			return old, nil
		}
		return nil, fmt.Errorf("hook %s already has a different counter", c.name)
	}
	if tables > maxCounterTables {
		return nil, fmt.Errorf("inject-run accepts at most %d counter tables across all hooks, remove a counter with stat del", maxCounterTables)
	}
	if c.rules == nil && o.remembered > maxRememberedHooks {
		return nil, fmt.Errorf("stat add: load history exceeded %d hooks, restart inject-run to count existing programs", maxRememberedHooks)
	}
	o.counters = append(o.counters, c)
	return nil, nil
}

// Register and copy the past loads in one critical section. Each OnInject
// either recorded its load before this point, or sees the new counter and
// handles the load itself. Never enumerate all programs in the kernel.
func (o *counterOwner) register(c *ownedCounter) ([]injectedLoad, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	old, err := o.registerLocked(c)
	if err != nil || old != nil {
		return nil, err
	}
	if n := o.unknown[c.name]; n != 0 {
		p := o.point(c, 0, 0)
		p.skip(fmt.Errorf("cannot check %d earlier load(s) of %s without a program ID", n, c.name))
		p.gaps = uint64(n)
	}
	var past []injectedLoad
	for _, l := range o.loads {
		if _, ok := l.hooks[c.name]; ok {
			past = append(past, l)
		}
	}
	return past, nil
}

func (o *counterOwner) add(c *ownedCounter) error {
	past, err := o.register(c)
	if err != nil {
		return err
	}
	slices.SortFunc(past, func(a, b injectedLoad) int { return cmp.Compare(a.seen, b.seen) })
	for _, l := range past {
		o.mu.Lock()
		if o.stopping.Load() {
			o.mu.Unlock()
			return errors.New("inject-run is stopping")
		}
		if current, ok := o.loads[l.id]; ok && current.seen == l.seen {
			p := o.point(c, l.id, l.kind)
			if p == nil {
				o.mu.Unlock()
				continue
			}
			p.existing = true
			err := o.attach(c, p, l)
			switch {
			case errors.Is(err, errLoadGone):
				// An old load that is already gone isn't part of this request.
				o.forget(l.id)
				c.attempts[l.kind]--
				c.points = c.points[:len(c.points)-1]
			case err != nil:
				p.skip(err)
			}
		}
		o.mu.Unlock()
	}
	return nil
}

func (o *counterOwner) forget(id uint32) {
	if o.remembered <= maxRememberedHooks {
		o.remembered -= len(o.loads[id].hooks)
	}
	delete(o.loads, id)
}

func (o *counterOwner) del(req follow.StatRequest) (err error) {
	o.mu.Lock()
	i := slices.IndexFunc(o.counters, func(c *ownedCounter) bool { return c.name == req.Func })
	if i < 0 {
		o.mu.Unlock()
		return fmt.Errorf("no counter for hook %q", req.Func)
	}
	c := o.counters[i]
	o.counters = slices.Delete(o.counters, i, i+1)
	if len(o.rules) != 0 {
		if o.deleted == nil {
			o.deleted = make(map[string]bool)
		}
		o.deleted[c.name] = true
	}
	o.mu.Unlock()
	// No load can add a point to c now. Even a lost connection or a
	// failed last read must release every link and map.
	defer func() { err = errors.Join(err, o.release(c)) }()
	for _, p := range c.probes {
		if err := p.StopInjectedStat(); err != nil {
			return err
		}
	}
	reply, err := writeCounters([]*ownedCounter{c}, req, 0)
	if err != nil {
		return err
	}
	return req.Final(reply)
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
