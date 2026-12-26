package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

// resolveAttachTargets resolves the concrete (program, func) attach pairs
// of the run, printing the resolver's diagnostics on stderr.
func resolveAttachTargets(cmd *cli.Command, infos []*attach.ProgInfo, stat *statRequest) ([]attach.Target, []attach.TargetDiagnostic, error) {
	if stat != nil && stat.lookup != nil {
		return stat.lookup.targets(cmd, infos)
	}
	funcNames := cmd.StringSlice("func")
	targets, diagnostics, err := attach.ResolveTargets(infos, funcNames, cmd.Bool("allow-dispatcher-slot"))
	printTargetDiagnostics(os.Stderr, diagnostics)
	if err != nil {
		return nil, nil, err
	}
	if err := validateImplicitEntryParams(cmd, targets); err != nil {
		return nil, nil, err
	}
	for _, t := range targets {
		logVerbose(cmd, "attach target: prog id=%d func=%q", t.ProgID, t.FuncName)
	}
	return targets, diagnostics, nil
}

// argFilters is the --arg-filter list, split into "@NAME" set references
// and plain expressions, with its resolution per target.
type argFilters struct {
	setRefs    []string
	plainExprs []string
	// resolve binds the expressions to one target's own BTF param layout.
	resolve func(attach.Target) (filter.TargetFilters, error)
	// perTarget holds resolve's result for each target, by target index;
	// nil without argument conditions or sums.
	perTarget []filter.TargetFilters
}

// resolveArgFilters splits --arg-filter and resolves it against every
// target.
func resolveArgFilters(cmd *cli.Command, targets []attach.Target, sets []*setmap.Set, stat *statRequest) (*argFilters, error) {
	af := &argFilters{}
	af.setRefs, af.plainExprs = filter.SplitFilterExprs(cmd.StringSlice("arg-filter"))
	hasSums := stat != nil && slices.ContainsFunc(stat.columns, func(c statColumn) bool { return c.arg != "" })
	af.resolve = func(t attach.Target) (filter.TargetFilters, error) {
		tf, err := resolveTargetFilters(cmd, af.plainExprs, af.setRefs, sets, t)
		if err == nil && hasSums {
			tf.StatArgs, err = stat.resolveArgs(t)
		}
		return tf, err
	}
	if len(af.plainExprs) > 0 || len(af.setRefs) > 0 || hasSums {
		af.perTarget = make([]filter.TargetFilters, len(targets))
		for i, t := range targets {
			var err error
			if af.perTarget[i], err = af.resolve(t); err != nil {
				return nil, err
			}
		}
	}
	return af, nil
}

// observerRun is one fentry/fexit run against resolved targets: the
// packet capture, the --stat counters, or the --arg-echo diagnostic.
type observerRun struct {
	cmd     *cli.Command
	opts    *runOptions
	infos   []*attach.ProgInfo
	targets []attach.Target
	// diagnostics are the resolver's, with the functions it skipped.
	diagnostics []attach.TargetDiagnostic
	sets        []*setmap.Set
	filters     *argFilters
	// startedAt and boundaryID mark where capture startup began, for
	// following programs loaded after it.
	startedAt  time.Duration
	boundaryID uint32
}

// argEcho loads the --arg-echo probe on the single resolved target and
// prints its calls until stopped.
func (r *observerRun) argEcho() error {
	if err := r.opts.rec.unsupported("--arg-echo"); err != nil {
		return err
	}
	if len(r.targets) != 1 {
		return fmt.Errorf("--arg-echo supports exactly one (program, func) target; %d resolved", len(r.targets))
	}
	if len(r.filters.setRefs) > 0 {
		return fmt.Errorf("--arg-echo does not support set references (@%s); use plain --arg-filter expressions", r.filters.setRefs[0])
	}
	t := r.targets[0]
	var af []filter.ArgFilter
	if r.filters.perTarget != nil {
		af = r.filters.perTarget[0].Args
	}
	echoParams, err := attach.ResolveEchoArgs(r.opts.args, t.Params)
	if err != nil {
		return err
	}
	probe, err := program.LoadArgEcho(t.Program, t.FuncName, af, echoParams, r.opts.isFexit, t.AllowDispatcherSlot, t.Availability)
	if err != nil {
		return err
	}
	printProbeWarnings(probe)
	return runArgEchoLoop(r.cmd, probe, t.FuncName)
}

// capture loads the capture probe on the resolved targets and runs the
// capture loop until it ends.
func (r *observerRun) capture() error {
	cmd, o := r.cmd, r.opts
	filters := r.filters.perTarget
	stages := captureStages(cmd, o)
	multiPoint := len(stages) > 1

	useDSL := resolveFilterSyntax(cmd)
	if multiPoint {
		warnGatedCapture(cmd, stages, o.emit)
		if err := o.rec.unsupported("a gated (entry + exit) capture"); err != nil {
			return err
		}
	}
	if cmd.Bool("raw-dump") {
		if err := o.rec.unsupported("--raw-dump"); err != nil {
			return err
		}
	}
	layouts, err := o.rec.layouts(r.targets, filters)
	if err != nil {
		return err
	}
	for _, m := range o.rec.omitted(r.targets, filters) {
		logVerbose(cmd, "%s", m)
	}
	followEnabled := !cmd.Bool("no-follow") && !multiPoint
	loadProbe := captureLoadProbe(followEnabled)
	probe, err := loadProbe(r.targets, stages, filters, useDSL, r.sets, o.emit, layouts)
	if err != nil {
		return err
	}
	printTargetDiagnostics(os.Stderr, probe.TargetDiagnostics)
	printPartialCoverage(os.Stderr, len(r.targets), probe.AttachedTargetIndices)
	printProbeWarnings(probe)

	attached := attachedTargets(r.targets, probe.AttachedTargetIndices)
	iface := ""
	if len(r.targets) == 1 {
		iface = r.infos[0].IfaceName
	}
	label := captureTargetLabel(attached, iface)
	hookType := attached[0].EffectiveHookType()
	h, ok := hook.ByProgramType(hookType)
	if !ok {
		// The capture loop that releases the probe never starts.
		return errors.Join(hook.UnsupportedTypeError(hookType), probe.Quiesce(), probe.Close())
	}
	cfg := r.outputConfig(h, multiPoint, layouts, probe)
	var following *followManager
	if followEnabled {
		probe.CounterLinks = follow.Options{}.CounterLinks
		following = r.follower(h, layouts, probe, probe.AttachedTargetIndices, nil)
	}
	return runCaptureLoop(cmd, probe, cfg, fmt.Sprintf("%s, mode=%s", label, o.mode), r.sets, following, nil)
}

// captureStages returns the capture stages of the run with their filters.
func captureStages(cmd *cli.Command, o *runOptions) []program.Stage {
	// One capture stage per --mode. A single mode takes the positional
	// words joined as its filter (unquoted `tcp port 80` still works);
	// two modes take one filter each (validated above).
	rawReturn := len(cmd.StringSlice("func")) > 0 || cmd.IsSet("lookup-stats")
	var stages []program.Stage
	if len(o.modes) == 1 {
		filterExpr := strings.Join(o.args, " ")
		if filterExpr != "" {
			logVerbose(cmd, "filter: %s", filterExpr)
		}
		stages = []program.Stage{{IsFexit: o.isFexit, RawReturn: o.isFexit && rawReturn, Expr: filterExpr}}
	} else {
		for i, m := range o.modes {
			expr := ""
			if len(o.args) > 0 {
				expr = o.args[i]
			}
			logVerbose(cmd, "%s filter: %s", m, expr)
			isFexit := m == "exit"
			stages = append(stages, program.Stage{IsFexit: isFexit, RawReturn: isFexit && rawReturn, Expr: expr})
		}
	}
	return stages
}

// warnGatedCapture prints the stderr notices of a gated (entry + exit)
// capture: what an unfiltered entry stage costs, and what a PREEMPT_RT
// kernel can drop.
func warnGatedCapture(cmd *cli.Command, stages []program.Stage, emit program.Emit) {
	for _, st := range stages {
		if !st.IsFexit && st.Expr == "" && emit != program.EmitExit {
			fmt.Fprintf(os.Stderr, "warning: no entry filter — every packet is copied into the hold slot until its exit verdict is known\n")
		}
	}
	if rt, err := os.ReadFile("/sys/kernel/realtime"); err == nil && strings.TrimSpace(string(rt)) == "1" {
		fmt.Fprintf(os.Stderr, "warning: PREEMPT_RT kernel: the per-CPU hold of a gated capture assumes the fentry and fexit of one invocation run back to back; pairs may be dropped\n")
	}
	logVerbose(cmd, "gated capture: entry AND exit, emit=%s", cmd.String("emit"))
}

// outputConfig lays out the writer for the hook the probe attached to:
// verdict or raw-return naming, the gated layout, and the record
// interfaces of the attached targets.
func (r *observerRun) outputConfig(h *hook.Hook, multiPoint bool, layouts []*record.Layout, probe *program.Probe) output.Config {
	cmd, isFexit, targets := r.cmd, r.opts.isFexit, r.targets
	cfg := outputConfigFor(h, isFexit)
	if isFexit && len(cmd.StringSlice("func")) > 0 {
		// Explicit capture points can return application values unrelated to
		// the enclosing hook's verdict. Keep their raw bits in the pcap name.
		cfg.RawReturn = true
		cfg.Actions = []output.ActionName{{Value: 0, Name: "return:0x00000000"}}
	}
	cfg.MultiPoint = multiPoint
	if layouts != nil {
		recordOutput(&cfg, targets, layouts, probe.AttachedTargetIndices, isFexit)
		for _, i := range probe.AttachedTargetIndices {
			l := layouts[i]
			if l != nil {
				logVerbose(cmd, "record %s at %s (id=%d)", l.Mode, targets[i].FuncName, targets[i].ProgID)
			}
		}
	}
	return cfg
}

// follower builds the manager that attaches the run to programs loaded
// after startup; it is nil when no attached target is a generated hook.
// stat takes what a --stat run shows per function; a capture has none.
func (r *observerRun) follower(h *hook.Hook, layouts []*record.Layout, probe followProbe, attached []int, stat *statRows) *followManager {
	cmd := r.cmd
	fc := followConfig{filters: r.filters.resolve, stderr: os.Stderr, boundaryID: r.boundaryID, startedAt: r.startedAt,
		lock: program.LockFollowers, logf: func(format string, args ...any) { logVerbose(cmd, format, args...) }}
	if layouts != nil {
		fc.layout = r.opts.rec.layout
	}
	if stat != nil {
		fc.onGap, fc.onObserved = stat.followGap, stat.programObserved
		if lookup := r.opts.stat.lookup; lookup != nil {
			fc.filters = func(t attach.Target) (filter.TargetFilters, error) {
				if lookupRole(t) != lookup.roles[t.FuncName] {
					return filter.TargetFilters{}, fmt.Errorf("lookup hook %s changed signature", t.FuncName)
				}
				return r.filters.resolve(t)
			}
		}
	}
	fc.newClient = func(hooks []string, handle follow.Handler) followClient {
		return follow.NewClient(hooks, handle, follow.Options{Logf: fc.logf})
	}
	return newFollowManager(probe, &kernelFollowSource{hook: h, allowSlot: cmd.Bool("allow-dispatcher-slot")},
		r.targets, attached, fc)
}
