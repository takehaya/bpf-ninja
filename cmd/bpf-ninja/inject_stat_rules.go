//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"slices"

	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"github.com/urfave/cli/v3"
)

// A listing without rules can use --stat as a template. In all other
// cases the flags select explicit counters, independent of rule entries.
func initialCounters(cmd *cli.Command, rules []syscallhook.Rule) (*counterOwner, []syscallhook.HookStat, error) {
	if err := checkTop(cmd, false); err != nil {
		return nil, nil, err
	}
	stats, names := cmd.StringSlice("stat"), cmd.StringSlice("func")
	filters := cmd.IsSet("arg-filter") || cmd.IsSet("filter")
	o := new(counterOwner)
	for _, rule := range rules {
		if len(rule.Stat) == 0 {
			continue
		}
		if o.rules == nil {
			o.rules = make(map[string][]syscallhook.HookStat)
		}
		for i, entry := range rule.Stat {
			if _, err := newCounter(entry.Func, []string{entry.Count}, entry.ArgFilter, entry.Filter); err != nil {
				return nil, nil, fmt.Errorf("rule %q stat[%d] func %q: %w", rule.Program, i, entry.Func, err)
			}
		}
		o.rules[rule.Program] = rule.Stat
	}
	explicit := len(stats) != 0 || len(names) != 0 || filters
	if !explicit && len(o.rules) == 0 {
		return nil, nil, nil
	}
	if err := checkCounterFlags(cmd); err != nil {
		return nil, nil, err
	}
	if len(stats) != 0 && len(names) == 0 && len(rules) == 0 && cmd.String("lookups-json") != "" && !filters {
		if _, err := parseCounter("", stats, nil, ""); err != nil {
			return nil, nil, err
		}
		var entries []syscallhook.HookStat
		for _, text := range stats {
			entries = append(entries, syscallhook.HookStat{Func: "*", Count: text})
		}
		return nil, entries, nil
	}
	if !explicit {
		return o, nil, nil
	}
	if len(stats) == 0 || len(names) == 0 {
		return nil, nil, errors.New("counting needs at least one --stat and one or more --func HOOK flags")
	}
	for _, name := range names {
		c, err := newCounter(name, stats, cmd.StringSlice("arg-filter"), cmd.String("filter"))
		if err != nil {
			return nil, nil, err
		}
		if _, err := o.add(c); err != nil {
			return nil, nil, err
		}
	}
	return o, nil, nil
}

// Called under mu, before the first attach. Keep the transform's order
// when deciding which hooks fit in the remaining table budget.
func (o *counterOwner) registerRules(inj syscallhook.Injection) {
	entries := o.rules[inj.RuleProgram]

	matched := make([]bool, len(entries))
	for _, h := range inj.Hooks {
		var indices []int
		for i, entry := range entries {
			if matchesHook(entry.Func, h.Name) {
				matched[i] = true
				indices = append(indices, i)
			}
		}
		key := counterKey{h.Name, inj.RuleProgram}
		def, deleted := o.selection(key)
		if def != nil {
			if err := o.ensureCounter(key, def); err != nil {
				o.refuse(key, err)
				continue
			}
		}
		if len(indices) == 0 || deleted {
			continue
		}
		if err := o.registerRuleHook(inj.RuleProgram, h.Name, indices); err != nil {
			o.refuse(key, err)
		}
	}
	for i, entry := range entries {
		if !matched[i] && o.logf != nil {
			o.logf("rule %q stat[%d] func %q matched no generated hook", inj.RuleProgram, i, entry.Func)
		}
	}
}

// List the entries of each rule that no load has resolved yet, like waiting
// add requests. initialCounters has checked the expressions.
func (o *counterOwner) waitingEntries(s counterKey) []*ownedCounter {
	var waiting []*ownedCounter
	for rule, entries := range o.rules {
		for _, e := range entries {
			key := counterKey{e.Func, rule}
			_, deleted := o.selection(key)
			if deleted || !s.overlaps(key) || slices.ContainsFunc(o.counters, func(c *ownedCounter) bool { return key.matches(c.counterKey) }) {
				continue
			}
			if c, err := parseCounter(e.Func, []string{e.Count}, e.ArgFilter, e.Filter); err == nil {
				c.counterKey = key
				waiting = append(waiting, c)
			}
		}
	}
	return waiting
}

func (o *counterOwner) registerRuleHook(rule, name string, indices []int) error {
	key := counterKey{name, rule}
	if c := o.find(key); c != nil && c.fromRule {
		return nil
	}
	entries := o.rules[rule]
	first := entries[indices[0]]
	stats := make([]string, 0, len(indices))
	for _, i := range indices {
		e := entries[i]
		if e.Filter != first.Filter || !slices.Equal(e.ArgFilter, first.ArgFilter) {
			return fmt.Errorf("stat[%d] func %q and stat[%d] func %q have different filters", indices[0], first.Func, i, e.Func)
		}
		stats = append(stats, e.Count)
	}
	c, err := newCounter(name, stats, first.ArgFilter, first.Filter)
	if err != nil {
		return err
	}
	c.fromRule = true
	return o.ensureCounter(key, c)
}
