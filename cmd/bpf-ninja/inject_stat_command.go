package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/urfave/cli/v3"
)

func newStatCommand() *cli.Command {
	return &cli.Command{
		Name: "stat", Usage: "read the counters of a running inject-run once",
		Flags: []cli.Flag{
			&cli.IntFlag{Name: "pid", Usage: "select the inject-run process by PID when several are running"},
			&cli.BoolFlag{Name: "json", Usage: "print counts and status as JSON Lines"},
		},
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() != 0 {
				return fmt.Errorf("stat takes no arguments")
			}
			return sendStatCommand(cmd, follow.StatRequest{Op: "read", JSON: cmd.Bool("json")})
		},
	}
}

func sendStatCommand(cmd *cli.Command, req follow.StatRequest) error {
	pid := cmd.Int("pid")
	if cmd.IsSet("pid") && pid <= 0 {
		return fmt.Errorf("--pid needs a positive process ID")
	}
	reply, err := (follow.Options{}).StatCommand(pid, req)
	_, outErr := io.WriteString(cmd.Root().Writer, reply.Output)
	_, diagErr := io.WriteString(cmd.Root().ErrWriter, reply.Diagnostic)
	return errors.Join(err, outErr, diagErr)
}
