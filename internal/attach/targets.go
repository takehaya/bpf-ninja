// Multi-target resolution for `-p` (repeatable) × `--func` (repeatable):
// expand program × function into the concrete (program, BTF func) pairs a
// fentry/fexit probe can attach to. Multi-stage dispatchers (cpu_dispatch →
// CPUMAP → per-direction handlers) put capture points in separate programs,
// and noinline subfunctions get one copy per calling program (e.g. a
// `upf_capture_point_dl` in both the v4 and the v6 handler), so covering
// UL+DL takes several attaches in one run.
package attach

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
)

const (
	TargetStaticCtxRefused     = "static_context_check_refused"
	TargetStaticCtxUnchecked   = "static_context_check_uses_stack_floor"
	TargetObserverLoadFailed   = "observer_load_failed"
	TargetTailCallGuardRefused = "tail_call_guard_refused"
)

// Target is one (program, function) pair to attach a tracing probe to.
// Params carries the func's filterable integer parameters, resolved once
// from the program's cached BTF so downstream arg-filter / list-params /
// arg-echo consumers don't re-parse BTF per use.
type Target struct {
	Program             *ebpf.Program
	ProgID              uint32
	FuncName            string
	Type                ebpf.ProgramType
	HookType            ebpf.ProgramType
	Params              []FuncParamInfo
	enumParams          []FuncParamInfo
	Availability        FuncAvailability
	AllowDispatcherSlot bool
	// Generated is set when the function carries inject-run's hook decl tag
	// (hookabi.HookTag): a generated observation hook, not just named like one.
	Generated bool
}

// CloseTargets closes the programs of all targets. Each program handle is
// opened once per -p / -i even when several funcs target it, so dedup by
// pointer before closing.
func CloseTargets(targets []Target) {
	seen := map[*ebpf.Program]bool{}
	for _, t := range targets {
		if t.Program != nil && !seen[t.Program] {
			seen[t.Program] = true
			_ = t.Program.Close()
		}
	}
}

// TargetDiagnostic records a skipped or unreadable target.
type TargetDiagnostic struct {
	ProgID       uint32
	FuncName     string
	Availability FuncAvailability
	Reason       string
	Detail       string
	Skipped      bool
}

func (d TargetDiagnostic) String() string {
	if d.Reason != "" {
		return fmt.Sprintf("program (id=%d) function %q: %s: %s", d.ProgID, d.FuncName, d.Reason, d.Detail)
	}
	return fmt.Sprintf("program (id=%d) function %q: %s", d.ProgID, d.FuncName, d.Availability)
}

// ResolveTargets expands programs × exact function names.
// A single distinct function in one program fails when absent. Multi-selections
// retain diagnostics for skipped functions; unknown membership proceeds to kernel validation.
// Targets borrow the ProgInfo handles; the caller owns their lifetime.
// Program-type validation (uniform, supported) is owned by program.loadMulti,
// the single enforcement point every attach path passes through.
func ResolveTargets(infos []*ProgInfo, funcNames []string, allowDispatcherSlot bool) ([]Target, []TargetDiagnostic, error) {
	r := targetResolver{infos: infos, allowDispatcherSlot: allowDispatcherSlot, seenPair: map[string]bool{}, funcFound: map[string]bool{}}
	r.funcNames = make([]string, 0, len(funcNames))
	for _, name := range funcNames {
		if !slices.Contains(r.funcNames, name) {
			r.funcNames = append(r.funcNames, name)
		}
	}
	r.multi = len(infos) > 1 || len(r.funcNames) > 1
	for _, info := range infos {
		names := r.funcNames
		if len(names) == 0 {
			names = []string{info.FuncName}
		}
		for _, fn := range names {
			if err := r.resolve(info, fn); err != nil {
				return nil, r.diagnostics, err
			}
		}
	}
	for _, fn := range r.funcNames {
		if !r.funcFound[fn] {
			return nil, r.diagnostics, fmt.Errorf("%s: function %q not found in any target program's BTF; available functions: %v", FuncMissing, fn, availableFuncs(infos))
		}
	}
	if len(r.targets) == 0 {
		return nil, r.diagnostics, fmt.Errorf("no attachable (program, function) pairs resolved; see https://github.com/takehaya/bpf-ninja/blob/main/docs/en/attach-troubleshooting.md")
	}
	return r.targets, r.diagnostics, nil
}

// targetResolver is the state of one ResolveTargets call.
type targetResolver struct {
	infos               []*ProgInfo
	funcNames           []string // the requested names, each once
	multi               bool     // more than one program or name is selected
	allowDispatcherSlot bool
	seenPair            map[string]bool // "progID/func" pairs already resolved
	funcFound           map[string]bool // names some program's BTF has
	targets             []Target
	diagnostics         []TargetDiagnostic
}

// resolve adds the target for function fn of info, or a diagnostic when a
// multi-selection skips it. A single selection fails instead of skipping.
func (r *targetResolver) resolve(info *ProgInfo, fn string) error {
	a := info.FuncAvailability(fn)
	if a.Reason == FuncMissing {
		if !r.multi {
			return fmt.Errorf("program (id=%d) function %q: %s; available functions: %v", info.ProgID, fn, a.Explain(), availableFuncs(r.infos))
		}
		return nil // Missing BTF names are expected across programs; check all below.
	}
	r.funcFound[fn] = true
	key := fmt.Sprintf("%d/%s", info.ProgID, fn)
	if r.seenPair[key] {
		return nil
	}
	r.seenPair[key] = true
	d := TargetDiagnostic{ProgID: info.ProgID, FuncName: fn, Availability: a}
	if a.Unavailable() {
		if !r.multi {
			return fmt.Errorf("program (id=%d) function %q: %s", info.ProgID, fn, a.Explain())
		}
		d.Skipped = true
		r.diagnostics = append(r.diagnostics, d)
		return nil
	}
	if a.Reason == FuncUnknown {
		r.diagnostics = append(r.diagnostics, d)
	}
	target := Target{Program: info.Program, ProgID: info.ProgID, FuncName: fn,
		Type: info.Type, HookType: info.HookType, AllowDispatcherSlot: r.allowDispatcherSlot, Availability: a}
	if err := r.funcParams(info, &target); err != nil {
		return err
	}
	target.HookType = target.EffectiveHookType()
	r.targets = append(r.targets, target)
	return nil
}

// funcParams reads the parameters of function fn and whether it is a generated
// hook from info's BTF. It reads nothing for an entry function taken without
// a requested name, unless the program is an extension.
func (r *targetResolver) funcParams(info *ProgInfo, target *Target) error {
	if len(r.funcNames) == 0 && info.Type != ebpf.Extension {
		return nil
	}
	spec, err := info.BTFSpecCached()
	if err != nil {
		return fmt.Errorf("program (id=%d): %w", info.ProgID, err)
	}
	fn := target.FuncName
	target.Params, target.enumParams, err = funcParamsFromSpec(spec, fn)
	if err != nil {
		return fmt.Errorf("program (id=%d) func %s: %w", info.ProgID, fn, err)
	}
	target.Generated = IsGeneratedHook(spec, fn)
	return nil
}

// HasStatParams includes enum parameters that only counters can use.
func (t Target) HasStatParams() bool { return len(t.Params)+len(t.enumParams) > 0 }

// ResolveStatArg also accepts named enum parameters, which are absent
// from the parameters available to filters and captures.
func (t Target) ResolveStatArg(expr string) (FuncParamInfo, error) {
	for _, p := range t.enumParams {
		if expr == p.Name {
			return p, nil
		}
	}
	return ResolveArg(expr, t.Params)
}

// availableFuncs collects the BTF function names across all target
// programs, for the not-found error message.
func availableFuncs(infos []*ProgInfo) []string {
	var names []string
	seen := map[string]bool{}
	for _, info := range infos {
		spec, err := info.BTFSpecCached()
		if err != nil {
			continue
		}
		funcs, err := ListFuncsFromSpec(spec)
		if err != nil {
			continue
		}
		for _, f := range funcs {
			if !seen[f.Name] {
				seen[f.Name] = true
				names = append(names, f.Name)
			}
		}
	}
	return names
}

// EffectiveHookType also supports hand-built non-EXT targets.
func (t Target) EffectiveHookType() ebpf.ProgramType {
	if t.HookType == 0 && t.Type != ebpf.Extension {
		return t.Type
	}
	return t.HookType
}
