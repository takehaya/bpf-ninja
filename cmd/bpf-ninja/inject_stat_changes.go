//go:build linux && amd64

package main

import (
	"cmp"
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
	maxCounterChanges  = 1024
	maxRememberedHooks = 65536
)

// Keep no program FD for stat add. The ID can be reused, even by a
// program with the same tag. Its load time must precede this notification.
type injectedLoad struct {
	id                               uint32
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

var errNoCounter = errors.New("no counter for hook")

func (o *counterOwner) request(req follow.StatRequest) (follow.StatReply, error) {
	if o.stopping.Load() {
		return follow.StatReply{}, errors.New("inject-run is stopping")
	}
	if req.Top != nil && (*req.Top < 0 || req.JSON || req.Op != "read" && req.Op != "del") {
		return follow.StatReply{}, errors.New("invalid top value for stat request")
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
	// and reattach, and while a client receives the final counts.
	o.commands.Lock()
	defer o.commands.Unlock()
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
	case req.Op == "add" && !req.JSON:
		c, err := newCounter(req.Func, append([]string{req.Stat}, req.MoreStats...), req.Args, req.Filter)
		if err != nil {
			return follow.StatReply{}, err
		}
		return o.add(c)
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

// Changes are ordered because a narrow delete can punch a hole in a
// pattern, then a later add can fill some or all of that hole.
type counterChange struct {
	selector counterKey
	def      *ownedCounter // nil suppresses older requests, including the rule
	matched  bool
}

func (o *counterOwner) selection(key counterKey) (*ownedCounter, bool) {
	var def *ownedCounter
	deleted := false
	for i := range o.changes {
		ch := &o.changes[i]
		if !ch.selector.matches(key) {
			continue
		}
		if ch.def == nil {
			deleted = true
			def = nil
			continue
		}
		if def == nil {
			def = ch.def
		}
	}
	return def, deleted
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
		o.logf("rule %q: refusing stat for hook %q: %v", k.rule, k.name, err)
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

func (o *counterOwner) tableCount() int {
	n := 0
	for _, c := range slices.Concat(o.counters, o.stopped) {
		n += len(c.req.tables)
	}
	for _, ch := range o.changes {
		if ch.def != nil && !ch.matched {
			n += len(ch.def.req.tables)
		}
	}
	return n
}

func counterLimit() error {
	return fmt.Errorf("inject-run accepts at most %d counter tables across all hooks, remove a counter with stat del", maxCounterTables)
}

func (o *counterOwner) ensureCounter(key counterKey, def *ownedCounter) error {
	if old := o.find(key); old != nil {
		if sameDefinition(old, def) {
			return nil
		}
		return fmt.Errorf("already selected by --func %s with a different counter", key)
	}
	// Exchange waiting reservations for one set of concrete tables.
	for i, ch := range o.changes {
		if ch.def != nil && ch.selector.matches(key) {
			o.changes[i].matched = true
		}
	}
	if o.tableCount()+len(def.req.tables) > maxCounterTables {
		return counterLimit()
	}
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
	return nil
}

type pastCounter struct {
	l injectedLoad
	c *ownedCounter
}

// A deletion can cover just the intersection, e.g. h*@x between
// an older h* and a new *@x.
func excluded(a, b counterKey, deletions []counterKey) bool {
	return slices.ContainsFunc(deletions, func(d counterKey) bool {
		return (matchesHook(d.name, a.name) || matchesHook(d.name, b.name)) &&
			(matchesHook(d.rule, a.rule) || matchesHook(d.rule, b.rule))
	})
}

// Reject known conflicts before the first attach. A covering delete
// cancels earlier adds for this selector, even before its first load.
func (o *counterOwner) checkAdd(s counterKey, def *ownedCounter) (matched, duplicate bool, err error) {
	for _, c := range o.stopped {
		if s.matches(c.counterKey) {
			return false, false, fmt.Errorf("%s holds final counts, run stat del '%s' first", c.counterKey, c.counterKey)
		}
	}
	for _, c := range o.counters {
		if !s.matches(c.counterKey) {
			continue
		}
		if !sameDefinition(c, def) {
			return false, false, fmt.Errorf("hook %s already has a different counter", c.counterKey)
		}
		matched = true
	}
	var exclusions []counterKey
	for i := len(o.changes) - 1; i >= 0; i-- {
		ch := o.changes[i]
		if !s.overlaps(ch.selector) {
			continue
		}
		if ch.def == nil {
			if ch.selector.matches(s) {
				break
			}
			exclusions = append(exclusions, ch.selector)
			continue
		}
		if excluded(s, ch.selector, exclusions) {
			continue
		}
		if !sameDefinition(ch.def, def) {
			return false, false, fmt.Errorf("hook %s already has a different counter", ch.selector)
		}
		if len(exclusions) == 0 && ch.selector.matches(s) {
			return matched, true, nil
		}
	}
	return matched, false, nil
}

// Preflight every matching definition and table before publishing a change.
// A held load either appears here or registers through the new selector.
func (o *counterOwner) register(def *ownedCounter) ([]pastCounter, error) {
	s, err := parseSelector(def.name)
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	matched, duplicate, err := o.checkAdd(s, def)
	if err != nil || duplicate {
		return nil, err
	}
	// A wider identical add takes over covered requests, including
	// their waiting reservations. Keep deletions to suppress old rules.
	changes := slices.DeleteFunc(slices.Clone(o.changes), func(ch counterChange) bool {
		return ch.def != nil && s.matches(ch.selector)
	})
	if len(changes) >= maxCounterChanges {
		return nil, errors.New("too many counter selectors, restart inject-run")
	}
	if o.remembered > maxRememberedHooks {
		return nil, fmt.Errorf("stat add: load history exceeded %d hooks, restart inject-run to count existing programs", maxRememberedHooks)
	}
	past := o.history()
	keys := map[counterKey]bool{}
	for _, l := range past {
		for name := range l.hooks {
			k := counterKey{name, l.rule}
			if s.matches(k) && o.find(k) == nil {
				keys[k] = true
			}
		}
	}
	wait := !matched && len(keys) == 0
	n := len(keys)
	if wait {
		n++
	}
	before := o.changes
	o.changes = changes
	if o.tableCount()+n*len(def.req.tables) > maxCounterTables {
		o.changes = before
		return nil, counterLimit()
	}
	o.changes = append(o.changes, counterChange{selector: s, def: def, matched: !wait})
	var work []pastCounter
	for _, l := range past {
		for _, name := range slices.Sorted(maps.Keys(l.hooks)) {
			key := counterKey{name, l.rule}
			if !keys[key] {
				continue
			}
			if err := o.ensureCounter(key, def); err != nil {
				return nil, err
			}
			work = append(work, pastCounter{l, o.find(key)})
		}
	}
	return work, nil
}

func (o *counterOwner) history() []injectedLoad {
	past := slices.Clone(o.unknown)
	past = append(past, slices.Collect(maps.Values(o.loads))...)
	slices.SortFunc(past, func(a, b injectedLoad) int { return cmp.Compare(a.seen, b.seen) })
	return past
}

var errNoneCounted = errors.New("none of the loaded programs is counted, the counter stays for later loads")

// The counter also covers later loads, so it stays registered even if every
// attach fails. Only then is the request an error.
func (o *counterOwner) add(def *ownedCounter) (follow.StatReply, error) {
	past, err := o.register(def)
	if err != nil {
		return follow.StatReply{}, err
	}
	var skipped strings.Builder
	counted := false
	for _, w := range past {
		p, err := o.addLoaded(w)
		if err != nil {
			return follow.StatReply{}, err
		}
		switch {
		case p == nil:
		case p.state == statSkipped:
			fmt.Fprintf(&skipped, "stat: %s point %d: %s\n", safeText(w.c.String()), p.point, safeText(p.skipReason))
		default:
			counted = true
		}
	}
	if skipped.Len() > 0 && !counted {
		return follow.StatReply{}, fmt.Errorf("%w\n%s", errNoneCounted, strings.TrimSpace(skipped.String()))
	}
	return follow.StatReply{Diagnostic: skipped.String()}, nil
}

// Return no point for a program that is gone or past the point limit.
func (o *counterOwner) addLoaded(w pastCounter) (*ownedPoint, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopping.Load() {
		return nil, errors.New("inject-run is stopping")
	}
	l, c := w.l, w.c
	if l.id != 0 && o.loads[l.id].seen != l.seen {
		return nil, nil
	}
	p := o.point(c, l.id, l.kind)
	if p == nil {
		return nil, nil
	}
	p.load = l.identity()
	p.existing = true
	err := o.attach(c, p, l)
	if errors.Is(err, errLoadGone) {
		o.forget(l.id)
		c.attempts[l.kind]--
		c.points = c.points[:len(c.points)-1]
		return nil, nil
	}
	if err != nil {
		p.skip(err)
	}
	return p, nil
}

func (o *counterOwner) forget(id uint32) {
	if l, ok := o.loads[id]; ok && o.remembered <= maxRememberedHooks {
		o.remembered -= max(1, len(l.hooks))
	}
	delete(o.loads, id)
}

func (o *counterOwner) pending(s counterKey) bool {
	var exclusions []counterKey
	for i := len(o.changes) - 1; i >= 0; i-- {
		ch := o.changes[i]
		if ch.def == nil {
			if ch.selector == s || ch.selector.matches(s) {
				return false
			}
			exclusions = append(exclusions, ch.selector)
		} else if s.overlaps(ch.selector) && !excluded(s, ch.selector, exclusions) {
			return true
		}
	}
	for rule, entries := range o.rules {
		for _, e := range entries {
			key := counterKey{e.Func, rule}
			if s.overlaps(key) && !excluded(s, key, exclusions) {
				return true
			}
		}
	}
	return false
}

// remove ends the counting of new loads. The counters move to the stopped
// ones and are returned with those an earlier del could not deliver.
func (o *counterOwner) remove(s counterKey) (counterView, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	matches := func(c *ownedCounter) bool { return s.matches(c.counterKey) }
	v := counterView{issues: map[counterKey]string{}}
	for _, c := range slices.Concat(o.stopped, o.counters) {
		if matches(c) {
			v.counters = append(v.counters, c)
		}
	}
	if len(v.counters) == 0 && !o.pending(s) {
		return counterView{}, fmt.Errorf("%w %q", errNoCounter, s)
	}
	changes := slices.DeleteFunc(slices.Clone(o.changes), func(ch counterChange) bool {
		return s.matches(ch.selector)
	})
	if len(changes) >= maxCounterChanges {
		return counterView{}, errors.New("too many counter selectors, restart inject-run")
	}
	o.fallbacks(s, &v)
	o.changes = append(changes, counterChange{selector: s})
	o.stopped = append(slices.DeleteFunc(o.stopped, matches), v.counters...)
	o.counters = slices.DeleteFunc(o.counters, matches)
	for k, msg := range o.issues {
		if k.name != "" && s.matches(k) {
			v.issues[k] = msg
		}
	}
	return v, nil
}

// del frees the counters only once the client has their final counts. After
// any failure they stay stopped, and the next del prints the same counts.
func (o *counterOwner) del(req follow.StatRequest) error {
	s, err := parseSelector(req.Func)
	if err != nil {
		return err
	}
	v, err := o.remove(s)
	if err != nil {
		return err
	}
	if err = v.deliver(req); err != nil && len(v.counters) > 0 {
		for _, c := range v.counters {
			err = errors.Join(err, o.park(c))
		}
		return fmt.Errorf("final counts not delivered, counter kept stopped: %w", err)
	}
	o.mu.Lock()
	o.stopped = slices.DeleteFunc(o.stopped, func(c *ownedCounter) bool { return slices.Contains(v.counters, c) })
	for k := range v.issues {
		if k.name != "" {
			delete(o.issues, k)
		}
	}
	o.mu.Unlock()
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
