//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"slices"

	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"github.com/urfave/cli/v3"
)

// A listing without rules can use --stat as a template. In all other cases
// the flags are requests after those of the rules.
func initialCounters(cmd *cli.Command, rules []syscallhook.Rule, logf func(string, ...any)) (*counterOwner, []syscallhook.HookStat, error) {
	stats, names := cmd.StringSlice("stat"), cmd.StringSlice("func")
	filters := cmd.IsSet("arg-filter") || cmd.IsSet("filter")
	o := &counterOwner{logf: logf}
	for _, rule := range rules {
		if err := o.addRule(rule); err != nil {
			return nil, nil, err
		}
	}
	explicit := len(stats) != 0 || len(names) != 0 || filters
	if !explicit && len(o.requests) == 0 {
		return nil, nil, nil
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
		if err := o.addInitial(name, stats, cmd.StringSlice("arg-filter"), cmd.String("filter")); err != nil {
			return nil, nil, err
		}
	}
	return o, nil, nil
}

func (o *counterOwner) addRule(rule syscallhook.Rule) error {
	for i, entry := range rule.Stat {
		r, err := newCounterRequest(entry.Func, []string{entry.Count}, entry.ArgFilter, entry.Filter)
		if err != nil {
			return fmt.Errorf("rule %q stat[%d] func %q: %w", rule.Program, i, entry.Func, err)
		}
		for j, prev := range rule.Stat[:i] {
			if (prev.Filter != entry.Filter || !slices.Equal(prev.ArgFilter, entry.ArgFilter)) && overlap(prev.Func, entry.Func) {
				return fmt.Errorf("rule %q: stat[%d] func %q and stat[%d] func %q overlap but have different filters. Use the same filter and ordered arg_filter values or narrow the patterns", rule.Program, j, prev.Func, i, entry.Func)
			}
		}
		r.selector.rule, r.entry = rule.Program, i+1
		o.requests = append(o.requests, r)
	}
	return nil
}

func (o *counterOwner) addInitial(name string, stats, args []string, expr string) error {
	r, err := newCounterRequest(name, stats, args, expr)
	if err != nil {
		return err
	}
	_, notes, err := o.register(r, false)
	for _, note := range notes {
		if o.logf != nil {
			o.logf("%s", note)
		}
	}
	return err
}

// registerLoad starts a counter at each new hook that a request covers. Called
// under mu, before the first attach. Keep the transform's order when deciding
// which hooks fit in the remaining table budget.
func (o *counterOwner) registerLoad(inj syscallhook.Injection) {
	from := o.origins()
	for _, h := range inj.Hooks {
		if k := (counterKey{h.Name, inj.RuleProgram}); o.find(k) == nil {
			o.startDecided(k, from)
		}
	}
	for _, r := range o.requests {
		if r.entry == 0 || r.selector.rule != inj.RuleProgram || o.logf == nil {
			continue
		}
		if !slices.ContainsFunc(inj.Hooks, func(h inject.LookupHook) bool { return matchesHook(r.selector.name, h.Name) }) {
			o.logf("rule %q stat[%d] func %q matched no generated hook", inj.RuleProgram, r.entry-1, r.selector.name)
		}
	}
}

// startDecided starts what the list says for a hook without a counter. from
// has the origins of the counters and gets those of the new one.
func (o *counterOwner) startDecided(k counterKey, from map[*counterRequest]bool) bool {
	decide := o.requests.inPlay(k)
	def, err := decide.definition(k.name)
	if def == nil && err == nil {
		return false
	}
	var waited []*counterRequest
	for _, r := range decide {
		if !from[r] {
			from[r] = true
			waited = append(waited, r)
		}
	}
	if err == nil && o.tableCount(from)+len(def.req.tables) > maxCounterTables {
		err = counterLimit()
	}
	if err != nil {
		for _, r := range waited {
			delete(from, r)
		}
		o.refuse(k, err)
		return false
	}
	o.start(k, def)
	return true
}
