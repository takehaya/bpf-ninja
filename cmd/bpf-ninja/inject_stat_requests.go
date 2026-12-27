//go:build linux && amd64

package main

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const maxCounterRequests = 1024

var errTooManyRequests = errors.New("too many counter selectors, restart inject-run")

// A counterRequest is a stat entry of a rule, --func, stat add or stat del.
type counterRequest struct {
	selector counterKey
	def      *ownedCounter // nil for stat del
	entry    int           // position in the stat list of the rule, from 1
}

// A requestList has the requests in the order given, rule entries first. The
// last one that matches a hook decides when the hook is first seen. After
// that its counter goes on until stat del, whatever the list says.
// A list is never changed in place, so a reader can keep it.
type requestList []*counterRequest

// with adds r as the last request. Those it covers can never decide again.
func (l requestList) with(r *counterRequest) requestList {
	kept := slices.DeleteFunc(slices.Clone(l), func(q *counterRequest) bool { return r.selector.matches(q.selector) })
	return append(kept, r)
}

// changes is the number of requests without the rule entries.
func (l requestList) changes() int {
	n := 0
	for _, r := range l {
		if r.entry == 0 {
			n++
		}
	}
	return n
}

// before adds r as the first request, unless a later one covers it.
func (l requestList) before(r *counterRequest) requestList {
	if slices.ContainsFunc(l, func(q *counterRequest) bool { return q.selector.matches(r.selector) }) {
		return l
	}
	return append(requestList{r}, l...)
}

// inPlay returns the requests that can decide for some hook of s, in order.
// None before the last one that covers s can. The matching entries of a rule
// decide together. For a single hook this is the add or del that decides, or
// one or more entries.
func (l requestList) inPlay(s counterKey) requestList {
	var found requestList
	rule := false
	for _, r := range slices.Backward(l) {
		if rule && r.entry == 0 {
			break
		}
		if !s.overlaps(r.selector) {
			continue
		}
		found = append(found, r)
		if r.selector.matches(s) {
			if r.entry == 0 {
				break
			}
			rule = true
		}
	}
	slices.Reverse(found)
	return found
}

// definition returns what the requests in play for one hook count there, nil
// if nothing.
func (l requestList) definition(name string) (*ownedCounter, error) {
	if len(l) == 0 {
		return nil, nil
	}
	first := l[0]
	if len(l) == 1 {
		return first.def, nil
	}
	var stats []string
	for _, r := range l {
		if r.def.expr != first.def.expr || !slices.Equal(r.def.args, first.def.args) {
			return nil, fmt.Errorf("stat[%d] func %q and stat[%d] func %q have different filters", first.entry-1, first.selector.name, r.entry-1, r.selector.name)
		}
		stats = append(stats, r.def.raw...)
	}
	return parseCounter(name, stats, first.def.args, first.def.expr)
}

// deleted reports whether a hook is not counted because of a stat del.
func (l requestList) deleted(k counterKey) bool {
	from := l.inPlay(k)
	return len(from) > 0 && from[0].def == nil
}

// counts reports whether a request still counts hooks like name in a rule.
func (l requestList) counts(name, rule string) bool {
	return slices.ContainsFunc(l.inPlay(counterKey{name, rule}), func(r *counterRequest) bool { return r.def != nil })
}

// origins returns the requests that the counters came from, including the
// planned ones. All other adds and rule entries wait.
func (o *counterOwner) origins(planned ...counterKey) map[*counterRequest]bool {
	from := map[*counterRequest]bool{}
	add := func(k counterKey) {
		for _, r := range o.requests.inPlay(k) {
			from[r] = true
		}
	}
	for _, c := range o.counters {
		add(c.counterKey)
	}
	for _, k := range planned {
		add(k)
	}
	return from
}

// tableCount includes the first set of tables of each add that waits, so that
// its first load is not refused. Rule entries reserve nothing.
func (o *counterOwner) tableCount(from map[*counterRequest]bool) int {
	n := 0
	for _, c := range slices.Concat(o.counters, o.stopped) {
		n += len(c.req.tables)
	}
	for _, r := range o.requests {
		if r.def != nil && r.entry == 0 && !from[r] {
			n += len(r.def.req.tables)
		}
	}
	return n
}

func counterLimit() error {
	return fmt.Errorf("inject-run accepts at most %d counter tables across all hooks, remove a counter with stat del", maxCounterTables)
}

// label is for messages. A program name can have any character.
func (s counterKey) label() string { return safeText(s.String()) }

// describe shows a definition the way it was asked for.
func (c *ownedCounter) describe() string {
	text := strings.Join(c.raw, ", ")
	for _, arg := range c.args {
		text += " --arg-filter '" + arg + "'"
	}
	if c.expr != "" {
		text += " --filter '" + c.expr + "'"
	}
	return safeText(text)
}

// effects names the waiting requests that r changes, and the deletions that
// it ends.
func (o *counterOwner) effects(r *counterRequest) []string {
	verb := "replaces"
	if r.def == nil {
		verb = "deletes"
	}
	var notes []string
	from := o.origins()
	for _, q := range o.requests.inPlay(r.selector) {
		covered := r.selector.matches(q.selector)
		switch {
		case q.def == nil:
			if r.def != nil && covered && q.selector != r.selector {
				notes = append(notes, fmt.Sprintf("stat: counts %s again, it was deleted", q.selector.label()))
			}
		case r.def != nil && sameDefinition(q.def, r.def) || from[q]:
		case covered:
			notes = append(notes, fmt.Sprintf("stat: %s waiting %s (%s)", verb, q.selector.label(), q.def.describe()))
		default:
			notes = append(notes, fmt.Sprintf("stat: waiting %s (%s) no longer applies to %s", q.selector.label(), q.def.describe(), r.selector.label()))
		}
	}
	return firstNotes(notes)
}

// keeps names what --skip-existing leaves as it is.
func (o *counterOwner) keeps(r *counterRequest) []string {
	var notes []string
	add := func(k counterKey, text string) {
		notes = append(notes, fmt.Sprintf("stat: keeps %s (%s)", k.label(), text))
	}
	// A concrete request may already be named by its counter. A pattern
	// can still decide for other hooks even after one match.
	named := map[counterKey]*ownedCounter{}
	for _, c := range o.conflicts(r) {
		add(c.counterKey, c.describe())
		named[c.counterKey] = c
	}
	for _, q := range o.requests.inPlay(r.selector) {
		if q.def == nil {
			add(q.selector, "deleted")
		} else if c := named[q.selector]; c == nil || !sameDefinition(c, q.def) {
			add(q.selector, q.def.describe())
		}
	}
	return notes
}

func firstNotes(notes []string) []string {
	const most = 8
	if n := len(notes) - most; n > 0 {
		return append(notes[:most:most], fmt.Sprintf("stat: and %d more", n))
	}
	return notes
}

// conflicts returns the counters that r matches and that count something else.
func (o *counterOwner) conflicts(r *counterRequest) []*ownedCounter {
	found := slices.DeleteFunc(slices.Clone(o.counters), func(c *ownedCounter) bool {
		return !r.selector.matches(c.counterKey) || sameDefinition(c, r.def)
	})
	slices.SortFunc(found, func(a, b *ownedCounter) int { return compareKeys(a.counterKey, b.counterKey) })
	return found
}

func conflictError(found []*ownedCounter) error {
	if len(found) == 0 {
		return nil
	}
	var lines strings.Builder
	for _, c := range found {
		fmt.Fprintf(&lines, "%s already counts \"%s\"\n", c.label(), c.describe())
	}
	end := "that counter"
	if len(found) > 1 {
		end = "those counters"
	}
	return fmt.Errorf("nothing added: %sto change a counter: stat del '%s' (prints its final counts), then stat add with every --stat\n"+
		"or add --skip-existing to count only the rest, or --replace to end %s", lines.String(), found[0].label(), end)
}

// redundant reports whether r changes nothing: the last request that overlaps
// it asks for the same at every hook, and no loaded one lacks its counter.
func (o *counterOwner) redundant(r *counterRequest) bool {
	from := o.requests.inPlay(r.selector)
	if len(from) == 0 || o.remembered > maxRememberedHooks {
		return false
	}
	last := from[len(from)-1]
	if last.def == nil || !last.selector.matches(r.selector) || !sameDefinition(last.def, r.def) {
		return false
	}
	// Other entries of the same rule add tables.
	if last.entry != 0 && len(from) > 1 && from[len(from)-2].entry != 0 {
		return false
	}
	// A waiting add has its own row and reserves its first set of tables.
	duplicate := last.entry == 0 && last.selector == r.selector && slices.Equal(last.def.raw, r.def.raw)
	if !duplicate && !slices.ContainsFunc(o.counters, func(c *ownedCounter) bool { return r.selector.matches(c.counterKey) }) {
		return false
	}
	for k := range o.issues {
		if k.name != "" && r.selector.matches(k) && o.find(k) == nil {
			return false
		}
	}
	hasUncounted := func(l injectedLoad) bool {
		for name := range l.hooks {
			if k := (counterKey{name, l.rule}); r.selector.matches(k) && o.find(k) == nil {
				return true
			}
		}
		return false
	}
	for _, l := range o.loads {
		if hasUncounted(l) {
			return false
		}
	}
	return !slices.ContainsFunc(o.unknown, hasUncounted)
}

type pastHook struct {
	l    injectedLoad
	key  counterKey
	late bool // a request already covered this load when it came
}

// plan returns the list with r and the loaded hooks that r starts to count,
// or why the add is refused. ended are counters that make room for it. The
// caller holds mu. Nothing changes.
func (o *counterOwner) plan(r *counterRequest, skip bool, ended []*ownedCounter) (requestList, []pastHook, error) {
	list := o.requests.with(r)
	if skip {
		list = o.requests.before(r)
	}
	for _, c := range o.stopped {
		if !skip && r.selector.matches(c.counterKey) {
			return nil, nil, fmt.Errorf("%s holds final counts, run stat del '%s' first", c.label(), c.label())
		}
	}
	if list.changes() > maxCounterRequests {
		return nil, nil, errTooManyRequests
	}
	if o.remembered > maxRememberedHooks {
		return nil, nil, fmt.Errorf("stat add: load history exceeded %d hooks, restart inject-run to count existing programs", maxRememberedHooks)
	}
	requests, counters := o.requests, o.counters
	defer func() { o.requests, o.counters = requests, counters }()
	o.requests = list
	o.counters = slices.DeleteFunc(slices.Clone(counters), func(c *ownedCounter) bool { return slices.Contains(ended, c) })
	var work []pastHook
	var keys []counterKey
	starts := map[counterKey]bool{}
	for _, l := range o.history() {
		for _, name := range slices.Sorted(maps.Keys(l.hooks)) {
			k := counterKey{name, l.rule}
			if _, known := starts[k]; !known {
				starts[k] = r.selector.matches(k) && o.find(k) == nil && slices.Contains(list.inPlay(k), r)
				if starts[k] {
					if keys = append(keys, k); len(keys) > maxCounterTables {
						return nil, nil, counterLimit()
					}
				}
			}
			if starts[k] {
				work = append(work, pastHook{l: l, key: k})
			}
		}
	}
	if o.tableCount(o.origins(keys...))+len(keys)*len(r.def.req.tables) > maxCounterTables {
		return nil, nil, counterLimit()
	}
	return list, work, nil
}

// history returns the loads that stat add can still count, oldest first.
func (o *counterOwner) history() []injectedLoad {
	past := slices.Clone(o.unknown)
	past = append(past, slices.Collect(maps.Values(o.loads))...)
	slices.SortFunc(past, func(a, b injectedLoad) int { return cmp.Compare(a.seen, b.seen) })
	return past
}
