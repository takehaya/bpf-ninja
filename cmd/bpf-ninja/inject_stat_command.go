package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/urfave/cli/v3"
)

func counterFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringSliceFlag{Name: "func", Usage: "count at HOOK or HOOK@PROGRAM, with * wildcards on either side (repeatable with inject-run)"},
		&cli.StringSliceFlag{Name: "stat", Usage: "count matching hook calls with optional bytes, sum, hist, min and max columns, e.g. '(bytes, hist(pkt_len())) by arg:site'. Repeat for separate tables with shared filters. Group by a packet field or integer argument. After the key, max_entries N sets the table total across loads (1 to 1000000, default 16384 or 1024 with hist). Each point gets an extra other row. Sites follow each load. No verdicts, pinned sets or capture"},
		&cli.StringSliceFlag{Name: "arg-filter", Usage: "match a hook argument, e.g. 'site==42' (repeatable)"},
		&cli.StringFlag{Name: "filter", Usage: "match a Kunai packet filter at the hook"},
	}
}

func newStatCommand() *cli.Command {
	return &cli.Command{
		Name: "stat", Usage: "list hooks and counters across inject-run processes or show matching tables (* matches any sequence)", ArgsUsage: "[HOOK[@PROGRAM]]",
		Flags: []cli.Flag{
			topFlag(),
			&cli.IntFlag{Name: "pid", Usage: "select the inject-run process by PID when several are running"},
			&cli.BoolFlag{Name: "json", Usage: "print results as JSON Lines"},
		},
		Commands: []*cli.Command{
			{Name: "add", Usage: "count matching injected hooks on current and future loads", Flags: append(counterFlags(),
				&cli.BoolFlag{Name: "skip-existing", Usage: "count only hooks that no counter, waiting request, rule entry or deletion covers, instead of refusing a conflict"},
				&cli.BoolFlag{Name: "replace", Usage: "end each matching counter that counts something else, print its final counts as stat del does, and count anew from zero"},
			), DisableSliceFlagSeparator: true, Action: counterAction(addStatCommand)},
			{Name: "del", Usage: "print final counts and remove matching counters, including waiting requests", ArgsUsage: "HOOK[@PROGRAM]", Action: counterAction(delStatCommand)},
			{Name: "reattach", Usage: "release unused program versions and resume counting the rest without resetting totals", ArgsUsage: "[HOOK[@PROGRAM]...]", Action: counterAction(func(_ context.Context, cmd *cli.Command) error {
				return sendStatCommand(cmd, follow.StatRequest{Op: "reattach", Hooks: cmd.Args().Slice(), JSON: cmd.Bool("json")})
			})},
		},
		Action: counterAction(func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() > 1 || cmd.Args().Len() == 1 && cmd.Args().First() == "" {
				return fmt.Errorf("stat takes at most one nonempty HOOK[@PROGRAM]")
			}
			return sendStatCommand(cmd, follow.StatRequest{Op: "read", Func: cmd.Args().First(), JSON: cmd.Bool("json")})
		}),
	}
}

// counterAction checks the flags given too early before run looks for them.
func counterAction(run cli.ActionFunc) cli.ActionFunc {
	return func(ctx context.Context, cmd *cli.Command) error {
		if err := checkCounterFlags(cmd); err != nil {
			return err
		}
		return run(ctx, cmd)
	}
}

// checkCounterFlags refuses the capture flags of bpf-ninja itself. stat and
// inject-run would silently drop them, such as a filter on a counter request.
func checkCounterFlags(cmd *cli.Command) error {
	lineage := cmd.Lineage()
	root := lineage[len(lineage)-1]
	for _, f := range root.Flags {
		name := f.Names()[0]
		if !f.IsSet() || name == "no-async-preempt-off" { // main reads it from the arguments
			continue
		}
		own := findFlag(cmd, name)
		if own == nil {
			return fmt.Errorf("--%s is unavailable with %s", name, cmd.FullName())
		}
		value := " ..."
		if _, ok := own.(*cli.BoolFlag); ok {
			value = ""
		}
		return fmt.Errorf("--%s is given before %q and would be ignored, write: %s --%s%s", name, lineage[len(lineage)-2].Name, cmd.FullName(), name, value)
	}
	return nil
}

// findFlag returns the flag that a subcommand of bpf-ninja uses itself.
func findFlag(cmd *cli.Command, name string) cli.Flag {
	if name == "top" && cmd.Name == "reattach" {
		return nil
	}
	lineage := cmd.Lineage()
	for _, c := range lineage[:len(lineage)-1] {
		for _, f := range c.Flags {
			if slices.Contains(f.Names(), name) {
				return f
			}
		}
	}
	return nil
}

func sendStatCommand(cmd *cli.Command, req follow.StatRequest) error {
	if err := checkTop(cmd, req.Prints()); err != nil {
		return err
	}
	if cmd.IsSet("top") {
		req.Top = new(cmd.Int("top"))
	}
	if req.Func != "" || req.Op == "add" || req.Op == "del" {
		if _, err := parseSelector(req.Func); err != nil {
			return err
		}
	}
	for _, name := range req.Hooks {
		if _, err := parseSelector(name); err != nil {
			return err
		}
	}
	pid := cmd.Int("pid")
	if cmd.IsSet("pid") && pid <= 0 {
		return fmt.Errorf("--pid needs a positive process ID")
	}
	defer catchStatPipe()()
	reply, err := (follow.Options{StatOutput: cmd.Root().Writer}).StatCommand(pid, req)
	var outErr error
	if reply.Output != "" {
		if _, outErr = io.WriteString(cmd.Root().Writer, reply.Output); outErr != nil {
			reply.MarkOutputFailed()
		}
	}
	_, diagErr := io.WriteString(cmd.Root().ErrWriter, reply.Diagnostic)
	return errors.Join(err, outErr, diagErr)
}

func addStatCommand(_ context.Context, cmd *cli.Command) error {
	stats, names := cmd.StringSlice("stat"), cmd.StringSlice("func")
	skip, replace := cmd.Bool("skip-existing"), cmd.Bool("replace")
	switch {
	case cmd.Args().Len() != 0:
		example := "calls by arg:site"
		if len(stats) > 0 {
			expr := stats[len(stats)-1] + " " + strings.Join(cmd.Args().Slice(), " ")
			if !strings.ContainsAny(expr, "'\r\n") && !strings.Contains(expr, " --") {
				example = safeText(expr)
			}
		}
		return fmt.Errorf("stat add takes no positional arguments. Quote the whole expression, for example --stat '%s'", example)
	case len(names) != 1 || len(stats) == 0:
		return errors.New("stat add needs one --func HOOK and at least one --stat, without positional arguments")
	case skip && replace:
		return errors.New("--skip-existing cannot be combined with --replace")
	case cmd.Bool("json") && !replace:
		return errors.New("--json with stat add needs --replace, which prints final counts")
	}
	return sendStatCommand(cmd, follow.StatRequest{Op: "add", Func: names[0], Stat: stats[0], MoreStats: stats[1:], Args: cmd.StringSlice("arg-filter"), Filter: cmd.String("filter"), SkipExisting: skip, Replace: replace, JSON: cmd.Bool("json")})
}

func delStatCommand(_ context.Context, cmd *cli.Command) error {
	if cmd.Args().Len() != 1 {
		return errors.New("stat del needs one hook name")
	}
	return sendStatCommand(cmd, follow.StatRequest{Op: "del", Func: cmd.Args().First(), JSON: cmd.Bool("json")})
}
