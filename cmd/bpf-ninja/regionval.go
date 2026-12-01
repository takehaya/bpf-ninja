package main

import (
	"context"
	"encoding/json"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/tools/regionval"
)

// newRegionvalCommand is tools/regionval's command line inside bpf-ninja,
// which inject-run --validate-regions runs as its validator. Its output and
// exit codes are those of tools/regionval/cmd/regionval.
func newRegionvalCommand() *cli.Command {
	return &cli.Command{
		Name:      "regionval",
		Usage:     "check capture files with the region validator and print one JSON result per line (see tools/regionval/README.md)",
		ArgsUsage: "capture.json...",
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() == 0 {
				return cli.Exit("usage: bpf-ninja regionval capture.json...", 2)
			}
			enc := json.NewEncoder(cmd.Root().Writer)
			for _, path := range cmd.Args().Slice() {
				if err := enc.Encode(regionval.Run(path)); err != nil {
					return cli.Exit(err, 1)
				}
			}
			return nil
		},
	}
}
