package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/urfave/cli/v3"
)

// Only the hooks selected at startup are followed, by name. Recheck the
// signature on each load: the same name may now be another map's hit hook.
type lookupStats struct {
	name  string
	roles map[string]string // function name to hit or miss
}

type lookupNames struct{ hit, miss string }

func defaultLookupNames(name string) lookupNames {
	// Match inject.autoHookName's spelling. Only the hooks file knows
	// which names the injector changed to avoid collisions.
	hit := "ninja_" + strings.Map(func(r rune) rune {
		if r <= 127 && isIdentByte(byte(r)) {
			return r
		}
		return '_'
	}, name)
	return lookupNames{hit, hit + "_miss"}
}

func sharedLookupHook(name string) error {
	return fmt.Errorf("cannot separate hits and misses at a shared lookup hook; use --func %s --stat calls in two runs with --arg-filter 'value!=null' and --arg-filter 'value==null'", name)
}

func lookupHooks(prog siteHooksProg, name string) (lookupNames, error) {
	var names lookupNames
	for _, h := range prog.Hooks {
		matches := false
		for _, s := range h.Sites {
			if s.Kind != "lookup" {
				continue
			}
			if h.Map == name || s.Map == name {
				if h.Kind == "generic" || h.Kind == "dispatch" {
					return names, sharedLookupHook(h.Name)
				}
				matches = h.Map == name
			}
		}
		if !matches {
			continue
		}
		var dest *string
		switch h.When {
		case "hit":
			dest = &names.hit
		case "miss":
			dest = &names.miss
		default:
			return names, sharedLookupHook(h.Name)
		}
		if *dest != "" || h.Name == "" {
			return names, fmt.Errorf("ambiguous %s hook for map %s", h.When, name)
		}
		*dest = h.Name
	}
	return names, nil
}

func lookupRole(t attach.Target) string {
	if !t.Generated {
		return ""
	}
	p := t.Params
	if len(p) > 0 && p[0].Name == "site" && p[0].Kind == "" && p[0].Size == 4 {
		p = p[1:]
	}
	if len(p) == 0 || p[0].Name != "key" || p[0].Kind == "" {
		return ""
	}
	switch {
	case len(p) == 1:
		return "miss"
	case len(p) == 2 && p[1].Name == "value" && p[1].Kind != "":
		return "hit"
	}
	return ""
}

func (l *lookupStats) targets(cmd *cli.Command, infos []*attach.ProgInfo) ([]attach.Target, []attach.TargetDiagnostic, error) {
	path := cmd.String("hooks-json")
	var data []byte
	if path != "" {
		var err error
		if data, err = os.ReadFile(path); err != nil {
			return nil, nil, fmt.Errorf("--lookup-stats: %w", err)
		}
	}
	var targets []attach.Target
	var notes []attach.TargetDiagnostic
	seen := map[uint32]bool{}
	for _, info := range infos {
		if seen[info.ProgID] {
			continue
		}
		seen[info.ProgID] = true
		ts, ds, err := l.programTargets(info, path, data, cmd.Bool("allow-dispatcher-slot"))
		if err != nil {
			return nil, nil, fmt.Errorf("--lookup-stats: map %s in prog %d: %w", l.name, info.ProgID, err)
		}
		targets = append(targets, ts...)
		notes = append(notes, ds...)
	}
	printTargetDiagnostics(os.Stderr, notes)
	return targets, notes, nil
}

func (l *lookupStats) programTargets(info *attach.ProgInfo, path string, data []byte, allowSlot bool) ([]attach.Target, []attach.TargetDiagnostic, error) {
	names := defaultLookupNames(l.name)
	if path != "" {
		pi, err := info.Program.Info()
		if err != nil {
			return nil, nil, err
		}
		prog, err := siteHooksProgram(data, path, info.ProgID, pi.Tag)
		if err != nil {
			return nil, nil, err
		}
		if names, err = lookupHooks(prog, l.name); err != nil {
			return nil, nil, err
		}
	}
	var targets []attach.Target
	var notes []attach.TargetDiagnostic
	for i, fn := range []string{names.hit, names.miss} {
		if fn == "" || info.FuncAvailability(fn).Unavailable() {
			continue
		}
		ts, ds, err := attach.ResolveTargets([]*attach.ProgInfo{info}, []string{fn}, allowSlot)
		if err != nil {
			return nil, nil, err
		}
		role := []string{"hit", "miss"}[i]
		if lookupRole(ts[0]) != role {
			if slices.ContainsFunc(ts[0].Params, func(p attach.FuncParamInfo) bool { return p.Name == "info" }) {
				return nil, nil, sharedLookupHook(fn)
			}
			if path != "" {
				return nil, nil, fmt.Errorf("%s is not a generated %s hook", fn, role)
			}
			continue
		}
		if prev := l.roles[fn]; prev != "" && prev != role {
			return nil, nil, fmt.Errorf("hook %s has conflicting lookup roles across programs", fn)
		}
		l.roles[fn] = role
		targets = append(targets, ts...)
		notes = append(notes, ds...)
	}
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("no generated lookup hooks; load with inject-run's built-in lookup rule or pass --hooks-json for custom names; for shared hooks use --func and separate --arg-filter 'value!=null' and 'value==null' runs")
	}
	return targets, notes, nil
}
