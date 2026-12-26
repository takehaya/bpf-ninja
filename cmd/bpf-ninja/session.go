package main

import (
	"fmt"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/program"
)

// captureClock is the clock of the run's timestamps, without its programs.
// The flags that choose it have been applied.
func captureClock() output.Session {
	switch {
	case capture.LegacyTimestamp:
		return output.Session{Clock: output.ClockReader}
	case program.HWTimestampKfuncID != 0:
		return output.Session{Clock: output.ClockRxHWTS}
	}
	return output.Session{Clock: output.ClockMonotonic, WallOffsetNs: capture.WallOffsetNs}
}

// session describes an observer run for its files: the clock, and the
// attached targets. bySite numbers them as the hook layout does.
func (r *observerRun) session(h *hook.Hook, attached []int, bySite bool) output.Session {
	names := map[uint32]string{}
	for _, info := range r.infos {
		names[info.ProgID] = info.FuncName
	}
	s := captureClock()
	for _, i := range attached {
		t := r.targets[i]
		p := output.SessionProgram{ID: t.ProgID, Hook: string(h.Kind), Name: names[t.ProgID], Func: t.FuncName}
		if bySite {
			p.SiteID = i + 1
		}
		s.Programs = append(s.Programs, p)
	}
	return s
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
