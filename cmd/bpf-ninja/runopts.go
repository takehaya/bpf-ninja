package main

import (
	"fmt"
	"os"
	"runtime/pprof"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/program"
)

// runOptions is what run derives from the flags alone, before it looks
// at any target program.
type runOptions struct {
	// modes holds the --mode values with the deprecated tc-* aliases
	// renamed; mode joins them into the single capture point for the
	// paths that take exactly one (--dump-asm, native XDP) and the run
	// label otherwise.
	modes []string
	mode  string
	// dumpHook is the hook --dump-asm compiles for.
	dumpHook    hook.Kind
	isFexit     bool
	isXDPNative bool
	// args are the positional filter words.
	args []string
	emit program.Emit
	rec  recordRequest
	stat *statRequest // nil without --stat
}

// runDSLHelp handles --dsl-help: the general DSL reference, or one
// protocol's fields.
func runDSLHelp(cmd *cli.Command) error {
	// Positional arg, when present, names a bundled protocol
	// whose fields the user wants to inspect.
	if args := cmd.Args().Slice(); len(args) > 0 {
		return printProtoHelp(os.Stdout, args[0])
	}
	return printDSLHelp(os.Stdout)
}

// startCPUProfile starts the --cpuprofile profile; an empty path starts
// nothing. The returned stop is never nil, also on error, and releases
// whatever was acquired: the caller defers it to end the profile and
// close its file when the run returns.
func startCPUProfile(path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return func() {}, fmt.Errorf("cpuprofile: %w", err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		return func() { _ = f.Close() }, fmt.Errorf("cpuprofile start: %w", err)
	}
	return func() {
		pprof.StopCPUProfile()
		_ = f.Close()
	}, nil
}

// parseRunOptions applies the flags that set package-level options and
// checks every flag combination that needs no target program. The order
// of the steps is the order in which a user meets their errors.
func parseRunOptions(cmd *cli.Command) (*runOptions, error) {
	for _, fn := range cmd.StringSlice("func") {
		if strings.Contains(fn, "@") {
			return nil, fmt.Errorf("--func HOOK@PROGRAM requires inject-run or stat add, use --func HOOK with --no-follow for one load")
		}
	}
	if err := applyReaderFlags(cmd); err != nil {
		return nil, err
	}
	if err := validateOutputFlags(cmd); err != nil {
		return nil, err
	}
	if err := validateSetEntryFlags(cmd); err != nil {
		return nil, err
	}
	if err := applyProbeFlags(cmd); err != nil {
		return nil, err
	}

	o, err := parseModes(cmd)
	if err != nil {
		return nil, err
	}
	// --emit is validated here, before the --dump-asm / --mode xdp /
	// --arg-echo early returns, so a stray value never passes silently.
	o.emit, err = program.ParseEmit(cmd.String("emit"))
	if err != nil {
		return nil, err
	}
	if cmd.IsSet("emit") && len(o.modes) < 2 {
		return nil, fmt.Errorf("--emit only applies with two --mode (entry + exit); a single --mode always emits its own records")
	}
	o.rec, err = parseRecordFlags(cmd)
	if err != nil {
		return nil, err
	}
	if err := applyRxHWTimestamp(cmd, o.isXDPNative); err != nil {
		return nil, err
	}

	if err := applyRecordIdent(cmd, o.isXDPNative); err != nil {
		return nil, err
	}
	o.rec.opt.Ident = program.RecordIdent
	if err := validateMembersFlags(cmd); err != nil {
		return nil, err
	}
	if o.stat, err = parseStatFlags(cmd, o); err != nil {
		return nil, err
	}
	return o, nil
}

// applyReaderFlags sets the ringbuf reader options (timestamps, CPU
// affinity, busy polling, ring size, wakeups) from their flags, refusing
// the ones that need --fast-reader without it.
func applyReaderFlags(cmd *cli.Command) error {
	capture.LegacyTimestamp = cmd.Bool("legacy-timestamp")
	capture.DisableCPUAffinity = cmd.Bool("no-cpu-affinity")
	capture.BusyPoll = cmd.Bool("busy-poll")
	if capture.BusyPoll && !cmd.Bool("fast-reader") {
		return fmt.Errorf("--busy-poll requires --fast-reader (it spins the in-tree fast reader)")
	}
	capture.SplitCoreRX = int(cmd.Int("rx-cores"))
	if capture.SplitCoreRX > 0 && !cmd.Bool("fast-reader") {
		return fmt.Errorf("--rx-cores requires --fast-reader (split-core mode only applies to the in-tree fast reader)")
	}
	sz, err := ringbufBytes(cmd.Int("ringbuf-size"))
	if err != nil {
		return err
	}
	program.RingbufSize = sz
	if cmd.Bool("no-wakeup") {
		if !cmd.Bool("fast-reader") {
			return fmt.Errorf("--no-wakeup requires --fast-reader")
		}
		capture.NoWakeup = true
	}
	return nil
}

// validateOutputFlags checks which output options can be combined.
func validateOutputFlags(cmd *cli.Command) error {
	// Check these before suggesting -w or a second --mode for capture.
	if cmd.IsSet("stat") {
		for _, name := range []string{"split-by-tag", "emit"} {
			if cmd.IsSet(name) {
				return fmt.Errorf("--stat cannot be combined with --%s", name)
			}
		}
	}
	if mib := cmd.Int("in-memory-buffer"); mib > 0 {
		if !cmd.Bool("raw-dump") {
			return fmt.Errorf("--in-memory-buffer requires --raw-dump")
		}
	}
	if cmd.Bool("split-by-tag") {
		// Splitting routes packets into per-tag files, so it needs a file
		// base to derive names from; stdout is a single stream, and the
		// raw/null paths do not produce pcap files to split.
		switch {
		case cmd.String("write") == "":
			return fmt.Errorf("--split-by-tag requires -w <path> (stdout is a single stream and cannot be split)")
		case cmd.Bool("raw-dump"):
			return fmt.Errorf("--split-by-tag cannot be combined with --raw-dump")
		case cmd.Bool("null-output"):
			return fmt.Errorf("--split-by-tag cannot be combined with --null-output")
		}
	}
	if cmd.Int("max-bytes") < 0 {
		return fmt.Errorf("--max-bytes must be >= 0")
	}
	if cmd.Int("max-bytes") > 0 {
		// The cap counts pcap-ng bytes at the writer; the raw and null
		// paths never reach that writer.
		switch {
		case cmd.Bool("raw-dump"):
			return fmt.Errorf("--max-bytes cannot be combined with --raw-dump")
		case cmd.Bool("null-output"):
			return fmt.Errorf("--max-bytes cannot be combined with --null-output")
		}
	}
	return nil
}

// validateSetEntryFlags checks the flags driven by set entries
// (--exit-when-capped, --finalize-on-del): both act on per-tag files and
// need a set to read entries from.
func validateSetEntryFlags(cmd *cli.Command) error {
	if cmd.Bool("exit-when-capped") {
		switch {
		case !cmd.Bool("split-by-tag"):
			return fmt.Errorf("--exit-when-capped requires --split-by-tag (per-entry caps apply to per-tag files)")
		case len(cmd.StringSlice("set")) == 0:
			return fmt.Errorf("--exit-when-capped requires at least one --set (caps come from `set add ... max-bytes=N` entries)")
		}
	}
	if cmd.Bool("finalize-on-del") {
		switch {
		case !cmd.Bool("split-by-tag"):
			return fmt.Errorf("--finalize-on-del requires --split-by-tag (it finalizes per-tag files)")
		case len(cmd.StringSlice("set")) == 0:
			return fmt.Errorf("--finalize-on-del requires at least one --set (entry removal is the finalize signal)")
		}
	}
	return nil
}

// applyProbeFlags sets the options of the generated probe (snaplen,
// prefetch, VLAN reinsertion) and the latency sampling period from
// their flags.
func applyProbeFlags(cmd *cli.Command) error {
	if snaplen := cmd.Int("snaplen"); snaplen < 0 || snaplen > program.MaxCapLen {
		return fmt.Errorf("--snaplen must be between 0 and %d (got %d)", program.MaxCapLen, snaplen)
	} else if snaplen > 0 {
		program.SnaplenOverride = int(snaplen)
	}
	if cmd.Bool("observer-prefetch") {
		program.ObserverPrefetch = true
	}
	if err := applyTCVlanReinsert(cmd); err != nil {
		return err
	}
	if period := cmd.Int("latency-sample-period"); period > 0 {
		capture.LatencySamplePeriod = int64(period)
	}
	return nil
}

// parseModes reads --mode, --dump-hook and the positional filters into
// the capture points of the run. It renames the deprecated tc-* aliases
// in place, warning on stderr, and rejects mode combinations that cannot
// run.
func parseModes(cmd *cli.Command) (*runOptions, error) {
	o := &runOptions{modes: cmd.StringSlice("mode")}
	// The hook kind (xdp / tc / ...) is auto-detected from the target
	// program's type; --mode only picks the capture point(s). dumpHook is
	// the one place a hook must be named explicitly, because --dump-asm
	// compiles without a target program to detect from.
	o.dumpHook = hook.Kind(cmd.String("dump-hook"))
	for i, m := range o.modes {
		switch m {
		case "entry":
		case "exit":
			o.isFexit = true
		case "tc-entry", "tc-exit":
			newMode := strings.TrimPrefix(m, "tc-")
			fmt.Fprintf(os.Stderr, "warning: --mode %s is deprecated; the hook is auto-detected from the target program, use --mode %s\n", m, newMode)
			if o.dumpHook == "" {
				o.dumpHook = hook.KindTC
			}
			o.modes[i] = newMode
			if newMode == "exit" {
				o.isFexit = true
			}
		case "xdp":
			o.isXDPNative = true
		default:
			return nil, fmt.Errorf("invalid mode %q: must be entry, exit, or xdp (tc-entry / tc-exit are deprecated aliases)", m)
		}
	}
	// Two modes (entry + exit) take one quoted filter after each --mode
	// (urfave keeps flags and positionals interleaved in order), or none.
	o.args = cmd.Args().Slice()
	if err := validateModeCombination(cmd, o); err != nil {
		return nil, err
	}
	// mode is the single capture point for the paths that take exactly
	// one (--dump-asm, native XDP) and the run label otherwise.
	o.mode = strings.Join(o.modes, "+")
	if o.dumpHook == "" {
		o.dumpHook = hook.KindXDP
	}
	return o, nil
}

// validateModeCombination checks what a run with more than one --mode
// may contain; a single mode always passes.
func validateModeCombination(cmd *cli.Command, o *runOptions) error {
	modes, args := o.modes, o.args
	if len(modes) <= 1 {
		return nil
	}
	switch {
	case o.isXDPNative:
		return fmt.Errorf("--mode xdp cannot be combined with other modes")
	case modes[0] == modes[1] || len(modes) > 2:
		return fmt.Errorf("--mode accepts entry and exit at most once each (got %s)", strings.Join(modes, ", "))
	case len(args) != 0 && len(args) != len(modes):
		return fmt.Errorf("with %d --mode flags give one quoted filter after each --mode (or none); got %d positional arguments", len(modes), len(args))
	case cmd.Bool("arg-echo"):
		return fmt.Errorf("--arg-echo takes a single --mode (it attaches one probe and prints its args; no gated capture)")
	case cmd.Bool("split-by-tag"):
		return fmt.Errorf("--split-by-tag takes a single --mode (per-tag files use the single-point layout)")
	}
	return nil
}

// applyRxHWTimestamp handles --rx-hwts: it needs --mode xdp, and falls
// back to software timestamps with a warning when the kernel lacks the
// kfunc.
func applyRxHWTimestamp(cmd *cli.Command, isXDPNative bool) error {
	if !cmd.Bool("rx-hwts") {
		return nil
	}
	if !isXDPNative {
		return fmt.Errorf("--rx-hwts requires --mode xdp (kfunc only available on XDP-native)")
	}
	if err := program.ResolveHWTimestampKfunc(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: --rx-hwts requested but kfunc unavailable (%v); falling back to software bpf_ktime_get_ns\n", err)
	} else {
		// ice xdp_metadata_rx_timestamp returns wall-clock-aligned
		// ns (PHC initialised to system time at driver load), so
		// ParseRawSample must NOT add the monotonic→wall offset.
		capture.WallOffsetNs = 0
	}
	return nil
}

// runDumpAsm handles --dump-asm: it renders the program for one capture
// point without loading it, so it takes none of the flags that select a
// running program.
func runDumpAsm(cmd *cli.Command, scope string, o *runOptions) error {
	if err := o.rec.unsupported("--dump-asm"); err != nil {
		return err
	}
	if cmd.String("site") != "" || cmd.String("hooks-json") != "" {
		return fmt.Errorf("--dump-asm does not take --site or --hooks-json: they select a site of a running program")
	}
	if len(o.modes) > 1 {
		return fmt.Errorf("--dump-asm renders one capture point; pass a single --mode")
	}
	filterExpr := strings.Join(cmd.Args().Slice(), " ")
	useDSL := resolveFilterSyntax(cmd)
	return program.DumpAsm(os.Stdout, os.Stderr, program.DumpScope(scope), filterExpr, useDSL, o.mode, o.dumpHook)
}

// validateListingFlags checks the flags that only shape the --list-* and
// --stat output.
func validateListingFlags(cmd *cli.Command) error {
	// --json only shapes the --list-* and --stat output; on a normal
	// capture run it would silently do nothing while pcap still streamed to
	// stdout. Reject it early so a JSON-consuming pipeline fails loudly
	// instead.
	if cmd.Bool("json") && !cmd.Bool("list-progs") && !cmd.Bool("list-funcs") && !cmd.Bool("list-params") && len(cmd.StringSlice("stat")) == 0 {
		return fmt.Errorf("--json only applies to --list-progs / --list-funcs / --list-params / --stat")
	}

	if cmd.Bool("list-maps") && !cmd.Bool("list-progs") {
		return fmt.Errorf("--list-maps needs --list-progs")
	}
	if cmd.String("lookups-json") != "" && !cmd.Bool("list-maps") {
		return fmt.Errorf("--lookups-json needs --list-maps")
	}
	return nil
}

// followBoundaryID returns the ID of the newest loaded program, the
// boundary past which a single-mode capture follows later loads, or 0
// when the capture does not follow.
func followBoundaryID(cmd *cli.Command, modes []string) uint32 {
	boundaryID := uint32(0)
	if !cmd.Bool("no-follow") && len(modes) == 1 {
		boundaryID = latestProgramID()
	}
	return boundaryID
}
