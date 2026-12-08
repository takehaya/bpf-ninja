// bpf-ninja merge: reconcile the per-CPU tag shard files left by a
// --split-by-tag capture into one pcap-ng per tag. A clean shutdown merges
// automatically; this subcommand handles the case where the capture was
// killed and the <base>.cpuN.<tag> files are still lying around.

package main

import (
	"context"
	"fmt"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/output"
)

func newMergeFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name: "base", Aliases: []string{"b"},
			Usage: "the -w base path used during capture (e.g. out.pcap); its out.cpuN.<tag> shards are merged into out.<tag>.pcap",
		},
		&cli.BoolFlag{
			Name:  "fexit",
			Usage: "the shards came from --mode exit (they carry a per-verdict pcap-ng interface); set this so the merged file keeps the same interfaces",
		},
	}
}

func newMergeCommand() *cli.Command {
	return &cli.Command{
		Name:  "merge",
		Usage: "merge leftover per-CPU tag shards from --split-by-tag into one pcap-ng per tag",
		Description: `Merge the per-CPU tag shard files a --split-by-tag capture leaves behind
(out.cpuN.<tag>.pcap for --base out.pcap) into a single time-ordered pcap-ng
per tag (out.<tag>.pcap). A clean shutdown does this automatically; run this when the
capture was killed and the per-CPU files still need reconciling. The shard
files are left in place.

Examples:
  bpf-ninja merge --base out.pcap
  bpf-ninja merge -b out.pcap --fexit`,
		Flags:  newMergeFlags(),
		Action: runMerge,
	}
}

func runMerge(_ context.Context, cmd *cli.Command) error {
	base := cmd.String("base")
	if base == "" {
		return fmt.Errorf("--base/-b required")
	}
	// No hook flag here: for --fexit shards the merge seeds its verdict
	// interfaces from the shard files themselves, whichever hook wrote them.
	if err := output.MergeTagShards(base, output.Config{IsFexit: cmd.Bool("fexit")}, nil); err != nil {
		return fmt.Errorf("merging tag shards for %s: %w", base, err)
	}
	return nil
}
