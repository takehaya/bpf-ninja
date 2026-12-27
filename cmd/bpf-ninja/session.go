package main

import (
	"fmt"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/program"
)

// captureClock is the clock line of the run's session comment. The flags
// that choose the clock have been applied.
func captureClock() string {
	switch {
	case capture.LegacyTimestamp:
		return "clock=reader"
	case program.HWTimestampKfuncID != 0:
		// The NIC may leave individual packets on bpf_ktime_get_ns.
		return "clock=rx-hwts"
	}
	return fmt.Sprintf("clock=monotonic wall_offset_ns=%d", capture.WallOffsetNs)
}

// sessionComment describes an observer run for its files: the clock, and
// the attached targets. bySite numbers them as the hook layout does.
func (r *observerRun) sessionComment(h *hook.Hook, attached []int, bySite bool) string {
	names := map[uint32]string{}
	for _, info := range r.infos {
		names[info.ProgID] = info.FuncName
	}
	var programs []string
	for _, i := range attached {
		t := r.targets[i]
		p := fmt.Sprintf("id=%d hook=%s name=%s func=%s", t.ProgID, h.Kind, names[t.ProgID], t.FuncName)
		if bySite {
			p = fmt.Sprintf("site_id=%d %s", i+1, p)
		}
		programs = append(programs, p)
	}
	return output.SessionComment(captureClock(), programs)
}

// applyRecordIdent handles --record-ident. Only the pcap-ng of an observer
// can carry the ident of a packet.
func applyRecordIdent(cmd *cli.Command, isXDPNative bool) error {
	if !cmd.Bool("record-ident") {
		return nil
	}
	refused := func(where string) error {
		return fmt.Errorf("--record-ident does not apply to %s", where)
	}
	switch {
	case isXDPNative:
		return refused("--mode xdp: an XDP program cannot read the address of its packet buffer")
	case cmd.Bool("raw-dump"):
		return refused("--raw-dump, whose format has no field for it")
	case cmd.Bool("arg-echo"):
		return refused("--arg-echo")
	case cmd.String("dump-asm") != "":
		return refused("--dump-asm")
	}
	program.RecordIdent = true
	return nil
}
