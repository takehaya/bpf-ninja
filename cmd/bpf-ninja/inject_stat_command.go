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
			{Name: "add", Usage: "count matching injected hooks on current and future loads", Flags: counterFlags(), DisableSliceFlagSeparator: true, Action: addStatCommand},
			{Name: "del", Usage: "print final counts and remove matching counters, including waiting requests", ArgsUsage: "HOOK[@PROGRAM]", Action: delStatCommand},
			{Name: "reattach", Usage: "release unused program versions and resume counting the rest without resetting totals", ArgsUsage: "[HOOK[@PROGRAM]...]", Action: func(_ context.Context, cmd *cli.Command) error {
				return sendStatCommand(cmd, follow.StatRequest{Op: "reattach", Hooks: cmd.Args().Slice(), JSON: cmd.Bool("json")})
			}},
		},
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() > 1 || cmd.Args().Len() == 1 && cmd.Args().First() == "" {
				return fmt.Errorf("stat takes at most one nonempty HOOK[@PROGRAM]")
			}
			return sendStatCommand(cmd, follow.StatRequest{Op: "read", Func: cmd.Args().First(), JSON: cmd.Bool("json")})
		},
	}
}

// urfave exposes root capture flags to subcommands. Do not silently
// drop conditions such as --mode exit or --set on a counter request.
func checkCounterFlags(cmd *cli.Command) error {
	for _, name := range cmd.FlagNames() {
		if name == "top" && cmd.Name == "del" || name == "pid" || name == "json" && cmd.Name != "inject-run" {
			continue
		}
		if !slices.ContainsFunc(cmd.Flags, func(f cli.Flag) bool { return slices.Contains(f.Names(), name) }) {
			return fmt.Errorf("--%s is unavailable with %s", name, cmd.FullName())
		}
	}
	return nil
}

func sendStatCommand(cmd *cli.Command, req follow.StatRequest) error {
	if err := checkTop(cmd, req.Op == "read" || req.Op == "del"); err != nil {
		return err
	}
	if cmd.IsSet("top") {
		req.Top = new(cmd.Int("top"))
	}
	if err := checkCounterFlags(cmd); err != nil {
		return err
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
	printReply := func(reply follow.StatReply) error {
		_, outErr := io.WriteString(cmd.Root().Writer, reply.Output)
		if outErr != nil {
			// The supervisor formatted the status before the terminal write.
			reply.Diagnostic = strings.Replace(reply.Diagnostic, "stat status=complete ", "stat status=incomplete ", 1)
		}
		_, diagErr := io.WriteString(cmd.Root().ErrWriter, reply.Diagnostic)
		return errors.Join(outErr, diagErr)
	}
	reply, err := (follow.Options{PrintFinal: printReply, StatOutput: cmd.Root().Writer}).StatCommand(pid, req)
	return errors.Join(err, printReply(reply))
}

func addStatCommand(_ context.Context, cmd *cli.Command) error {
	stats, names := cmd.StringSlice("stat"), cmd.StringSlice("func")
	if cmd.Args().Len() != 0 || len(names) != 1 || len(stats) == 0 || cmd.Bool("json") {
		return errors.New("stat add needs one --func HOOK and at least one --stat, without --json or positional arguments")
	}
	return sendStatCommand(cmd, follow.StatRequest{Op: "add", Func: names[0], Stat: stats[0], MoreStats: stats[1:], Args: cmd.StringSlice("arg-filter"), Filter: cmd.String("filter")})
}

func delStatCommand(_ context.Context, cmd *cli.Command) error {
	if cmd.Args().Len() != 1 {
		return errors.New("stat del needs one hook name")
	}
	return sendStatCommand(cmd, follow.StatRequest{Op: "del", Func: cmd.Args().First(), JSON: cmd.Bool("json")})
}
