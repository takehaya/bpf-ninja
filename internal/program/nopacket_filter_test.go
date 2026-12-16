package program

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
)

func TestNoPacketReadSkipsScratch(t *testing.T) {
	stages := []Stage{{Expr: "where action == XDP_DROP", IsFexit: true}}
	comp, anyFexit, anyScratch, err := compileStages(stages, true, ebpf.XDP, nil)
	if err != nil {
		t.Fatalf("compileStages: %v", err)
	}
	if !anyFexit {
		t.Fatalf("anyFexit = false, want true")
	}
	if anyScratch {
		t.Fatalf("anyScratch = true for layer-less action filter, want false")
	}
	if !comp[0].out.Capture.NoPacketRead {
		t.Fatalf("NoPacketRead = false, want true")
	}

	body, err := buildFilterBody(&hook.Hook{Kind: hook.KindXDP}, comp[0].out, filter.TargetFilters{}, 0, nil, nil, nil)
	if err != nil {
		t.Fatalf("buildFilterBody: %v", err)
	}
	for _, ins := range body {
		if ins.IsBuiltinCall() {
			switch asm.BuiltinFunc(ins.Constant) {
			case asm.FnMapLookupElem:
				t.Errorf("unexpected scratch FnMapLookupElem in NoPacketRead filter body")
			case asm.FnProbeReadKernel:
				t.Errorf("unexpected FnProbeReadKernel in NoPacketRead filter body")
			}
		}
	}
}

func TestBpfNoPacketReadFilterVerifiesAndMatches(t *testing.T) {
	prog := loadDummyXDP(t)
	pkt := tcpPacket(0x42, 1234, 443)

	// Match case: dummy XDP returns XDP_PASS.
	matchProbe := loadProbeOrFail(t, prog, xdpFuncName, "where action == XDP_PASS", true, true)
	if _, err := prog.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
		t.Fatalf("prog.Run (match): %v", err)
	}
	if got := drainMarkers(t, matchProbe, 1); got[0x42] != 1 {
		t.Fatalf("NoPacketRead match lost: %v", got)
	}
	_ = matchProbe.Close()

	// Reject case: dummy XDP returns XDP_PASS, filter demands XDP_DROP.
	rejectProbe := loadProbeOrFail(t, prog, xdpFuncName, "where action == XDP_DROP", true, true)
	if _, err := prog.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
		t.Fatalf("prog.Run (reject): %v", err)
	}
	if got := drainMarkers(t, rejectProbe, 0); len(got) != 0 {
		t.Fatalf("NoPacketRead reject unexpectedly captured: %v", got)
	}
}
