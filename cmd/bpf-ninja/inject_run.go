//go:build linux && amd64

package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"github.com/urfave/cli/v3"
)

// announceInjections returns an OnInject that announces the load to captures
// before running next (nil for none). It returns when they have confirmed
// their observers or the hold deadline has passed; a capture that fails or is
// late reports that itself, and the load continues either way.
func announceInjections(next func(syscallhook.Injection), server *follow.Server, logf func(string, ...any)) func(syscallhook.Injection) {
	return func(inj syscallhook.Injection) {
		if inj.ProgID != 0 {
			names := make([]string, len(inj.Hooks))
			for i, h := range inj.Hooks {
				names[i] = h.Name
			}
			start := time.Now()
			if notified, held := server.Announce(inj.ProgID, names); notified > 0 {
				logf("program %q (id=%d): held the load %s for %d of %d following captures", inj.Program, inj.ProgID, time.Since(start).Round(time.Millisecond), held, notified)
			}
		}
		if next != nil {
			next(inj)
		}
	}
}

func newInjectRunCommand() *cli.Command {
	return &cli.Command{
		Name:                      "inject-run",
		Usage:                     "run an unmodified BPF loader under the experimental ptrace injector",
		ArgsUsage:                 "-- <target> [args...]",
		DisableSliceFlagSeparator: true,
		Flags: append([]cli.Flag{
			&cli.StringFlag{Name: "config", Usage: "JSON injection rules file, including optional stat entries for generated hooks (otherwise BPF_NINJA_INJECT_CONFIG contains JSON)"},
			&cli.BoolFlag{Name: "fail-closed", Usage: "refuse matched loads when injection fails; default retries the original load"},
			&cli.StringFlag{Name: "hooks-json", Usage: "write the injected programs' hooks and skipped sites as JSON to this file, rewritten after each injected load"},
			&cli.BoolFlag{Name: "stop-every-syscall", Usage: "stop the target at every syscall, not only at program and BTF loads; the default falls back to this where its seccomp filter cannot be used"},
			&cli.StringFlag{Name: "lookups-json", Usage: "write every loaded XDP, tc, cgroup_skb and netfilter program's lookups and maps, with a rule to edit, as JSON to this file. Without input rules or --func, each --stat adds a table for all hooks to each suggested rule"},
			&cli.StringFlag{Name: "lookups-kinds", Usage: "with --lookups-json, the comma-separated kinds to list and name in each rule: lookups, map_calls, helpers, kfuncs, tail_calls, entry (default all); lookups alone writes a hook rule for the maps with lookups"},
			&cli.BoolFlag{Name: "validate-regions", Usage: "validate each rewrite with the region validator (bpf-ninja regionval) before it loads; a rewrite it does not validate, or one the checker cannot be applied to, is treated as a checker rejection"},
		}, counterFlags()...),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if err := checkCounterFlags(cmd); err != nil {
				return err
			}
			input, closeInput, err := injectRunConfig(cmd)
			if err != nil {
				return err
			}
			defer closeInput()
			var rules []syscallhook.Rule
			if input != nil {
				if rules, err = syscallhook.ParseConfig(input); err != nil {
					return err
				}
			}
			kinds, err := injectRunLookupsKinds(cmd)
			if err != nil {
				return err
			}
			logf := func(format string, args ...any) {
				_, _ = fmt.Fprintf(os.Stderr, "inject-run: "+format+"\n", args...)
			}
			owner, stats, err := initialCounters(cmd, rules, logf)
			if err != nil {
				return err
			}
			var validator []string
			if cmd.Bool("validate-regions") {
				// The running image, even if its file is replaced during the run;
				// the child must not re-exec, which would go through the path.
				const self = "/proc/self/exe"
				if _, err := os.Stat(self); err != nil {
					return fmt.Errorf("--validate-regions: %w", err)
				}
				validator = []string{self, "regionval", "--no-async-preempt-off"}
			}
			ctx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer cancel()
			opts := syscallhook.Options{Rules: rules, FailClosed: cmd.Bool("fail-closed"), EverySyscall: cmd.Bool("stop-every-syscall"), FrameRounding: inject.RunningKernelFrameRounding(), RegionValidator: validator}
			// The target owns stdout, so the hooks go to a file. It exists,
			// empty, before the target starts.
			var files injectRunFiles
			if err := files.writeHooks(cmd.String("hooks-json"), &opts); err != nil {
				return err
			}
			// Captures that follow a hook subscribe to this run's loads. Each
			// injected load is announced before the hooks file is written,
			// and the loader stays stopped until both steps finish.
			stop, err := serveInjection(&opts, owner, logf, cmd.Args().First())
			if err != nil {
				return err
			}
			defer stop()
			if err := files.writeLookups(cmd.String("lookups-json"), kinds, stats, &opts); err != nil {
				return err
			}
			code, err := syscallhook.Run(ctx, cmd.Args().Slice(), opts)
			if err != nil {
				return err
			}
			if code != 0 {
				return cli.Exit(fmt.Sprintf("target exited with status %d", code), code)
			}
			return files.err()
		},
	}
}

// injectRunConfig returns the reader of the injection rules: the --config
// file, otherwise BPF_NINJA_INJECT_CONFIG. Without either the reader is nil,
// which only --lookups-json allows. The returned func closes the --config
// file.
func injectRunConfig(cmd *cli.Command) (io.Reader, func(), error) {
	if path := cmd.String("config"); path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, err
		}
		return f, func() { _ = f.Close() }, nil
	}
	if os.Getenv("BPF_NINJA_INJECT_CONFIG") == "" {
		if cmd.String("lookups-json") == "" {
			return nil, nil, fmt.Errorf("--config or BPF_NINJA_INJECT_CONFIG is required")
		}
		return nil, func() {}, nil
	}
	return strings.NewReader(os.Getenv("BPF_NINJA_INJECT_CONFIG")), func() {}, nil
}

// injectRunFiles is the first failure to write each of --hooks-json and
// --lookups-json during the run. A failure does not stop the target: it is
// reported on stderr and returned after the run.
type injectRunFiles struct {
	hooksErr, lookupsErr error
}

// writeHooks, with a --hooks-json path, creates the file and makes opts add
// every injected and every refused load to it.
func (f *injectRunFiles) writeHooks(path string, opts *syscallhook.Options) error {
	if path == "" {
		return nil
	}
	hooks, err := newHooksWriter(path)
	if err != nil {
		return fmt.Errorf("--hooks-json: %w", err)
	}
	opts.OnInject = func(inj syscallhook.Injection) {
		if err := hooks.add(inj); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "inject-run: --hooks-json: %v\n", err)
			f.hooksErr = cmp.Or(f.hooksErr, err)
			return
		}
		for _, site := range hooks.lastDead {
			_, _ = fmt.Fprintf(os.Stderr, "inject-run: site pc %d (map %s) is dead in this load: %s\n", site.PC, site.Map, site.DeadCause)
		}
	}
	opts.OnRefuse = func(refusal syscallhook.Refusal) {
		if err := hooks.refuse(refusal); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "inject-run: --hooks-json: %v\n", err)
			f.hooksErr = cmp.Or(f.hooksErr, err)
		}
	}
	return nil
}

// injectRunLookupsKinds parses --lookups-kinds and checks that it is paired
// with --lookups-json before any output file is created.
func injectRunLookupsKinds(cmd *cli.Command) (map[string]bool, error) {
	kinds, err := parseLookupsKinds(cmd.String("lookups-kinds"))
	if err != nil {
		return nil, fmt.Errorf("--lookups-kinds: %w", err)
	}
	if cmd.String("lookups-kinds") != "" && cmd.String("lookups-json") == "" {
		return nil, fmt.Errorf("--lookups-kinds needs --lookups-json")
	}
	return kinds, nil
}

// writeLookups, with a --lookups-json path, creates the file and makes opts
// add every discovered load to it.
func (f *injectRunFiles) writeLookups(path string, kinds map[string]bool, stats []syscallhook.HookStat, opts *syscallhook.Options) error {
	if path == "" {
		return nil
	}
	lookups, err := newLookupsWriter(path, kinds)
	if err != nil {
		return fmt.Errorf("--lookups-json: %w", err)
	}
	lookups.stats = stats
	opts.OnDiscover = func(d syscallhook.Discovery) {
		if err := lookups.add(d); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "inject-run: --lookups-json: %v\n", err)
			f.lookupsErr = cmp.Or(f.lookupsErr, err)
		}
	}
	return nil
}

// err is the failure the run ends with when the target exited with status 0:
// that of the hooks file before that of the lookups file.
func (f *injectRunFiles) err() error {
	if f.hooksErr != nil {
		return fmt.Errorf("--hooks-json: %w", f.hooksErr)
	}
	if f.lookupsErr != nil {
		return fmt.Errorf("--lookups-json: %w", f.lookupsErr)
	}
	return nil
}
