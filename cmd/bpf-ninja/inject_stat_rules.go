//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"github.com/urfave/cli/v3"
)

// A listing without rules can use --stat as a template. In all other
// cases the flags select explicit counters, independent of rule entries.
func initialCounters(cmd *cli.Command, rules []syscallhook.Rule) (*counterOwner, []syscallhook.HookStat, error) {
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
			if _, err := parseCounter("", []string{entry.Count}, entry.ArgFilter, entry.Filter); err != nil {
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
		if _, err := o.register(c); err != nil {
			return nil, nil, err
		}
	}
	return o, nil, nil
}

// Only '*' is special. Consume the prefix and each intervening literal
// at its earliest match, then check the suffix against what remains.
func matchesHook(pattern, name string) bool {
	prefix, rest, star := strings.Cut(pattern, "*")
	if !star {
		return name == pattern
	}
	name, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	for {
		part, tail, more := strings.Cut(rest, "*")
		if !more {
			return strings.HasSuffix(name, part)
		}
		if _, name, ok = strings.Cut(name, part); !ok {
			return false
		}
		rest = tail
	}
}

// Called under mu, before the first attach. Keep the transform's order
// when deciding which hooks fit in the remaining table budget.
func (o *counterOwner) registerRules(inj syscallhook.Injection) {
	entries := o.rules[inj.RuleProgram]
	if len(entries) == 0 {
		return
	}
	matched := make([]bool, len(entries))
	for _, h := range inj.Hooks {
		var indices []int
		for i, entry := range entries {
			if matchesHook(entry.Func, h.Name) {
				matched[i] = true
				indices = append(indices, i)
			}
		}
		if len(indices) == 0 || o.deleted[h.Name] {
			continue
		}
		if err := o.registerRuleHook(inj.RuleProgram, h.Name, indices); err != nil {
			o.ruleErrors++
			o.logf("rule %q: refusing stat for hook %q: %v", inj.RuleProgram, h.Name, err)
		}
	}
	o.warnUnmatched(inj.RuleProgram, matched)
}

func (o *counterOwner) warnUnmatched(rule string, matched []bool) {
	for i, entry := range o.rules[rule] {
		if matched == nil || !matched[i] {
			o.logf("rule %q stat[%d] func %q matched no generated hook", rule, i, entry.Func)
		}
	}
}

func (o *counterOwner) registerRuleHook(rule, name string, indices []int) error {
	for _, c := range o.counters {
		if c.name == name {
			if c.rules == nil {
				return fmt.Errorf("already selected by --func %s", name)
			}
			if c.rules[rule] {
				return nil // same rule and hook on a reload
			}
		}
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
	c.rules = map[string]bool{rule: true}
	old, err := o.registerLocked(c)
	if old != nil {
		old.rules[rule] = true
	}
	return err
}
