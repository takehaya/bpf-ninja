package program

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/attach"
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

func TestNoPacketReadPktLenSkipsScratchAndModes(t *testing.T) {
	// Single-stage entry/exit: reads R8 (orig_len), NoPacketRead=true, skips scratch.
	stages := []Stage{{Expr: "where pkt_len() > 100", IsFexit: false}}
	comp, _, anyScratch, err := compileStages(stages, true, ebpf.XDP, nil)
	if err != nil {
		t.Fatalf("compileStages(entry pkt_len): %v", err)
	}
	if anyScratch || !comp[0].out.Capture.NoPacketRead {
		t.Fatalf("layer-less pkt_len() should have NoPacketRead=true and anyScratch=false")
	}

	// Gated capture: entry reads R8, exit reads [R8 + holdExitLen] (u32 load).
	gatedStages := []Stage{
		{Expr: "where pkt_len() > 50", IsFexit: false},
		{Expr: "where pkt_len() > 50", IsFexit: true},
	}
	gComp, _, _, err := compileStages(gatedStages, true, ebpf.XDP, nil)
	if err != nil {
		t.Fatalf("compileStages(gated pkt_len): %v", err)
	}
	sawHoldLoad := false
	for _, ins := range gComp[1].out.Main {
		if ins.OpCode == asm.LoadMemOp(asm.Word) && ins.Src == asm.R8 && ins.Offset == holdExitLen {
			sawHoldLoad = true
		}
	}
	if !sawHoldLoad {
		t.Fatalf("gated exit pkt_len() did not load from [R8+%d]:\n%v", holdExitLen, gComp[1].out.Main)
	}

	// XDP native mode: must read R9 (R8 holds data_end PTR_TO_PACKET_END).
	xdpOut, err := compileFilterWithMode("where pkt_len() > 50", true, false, false, pktLenR9, ebpf.XDP, nil)
	if err != nil {
		t.Fatalf("compileFilterWithMode(xdp native): %v", err)
	}
	for _, ins := range xdpOut.Main {
		if ins.Src == asm.R8 || ins.Dst == asm.R8 {
			t.Fatalf("XDP native pkt_len() touched R8 (data_end): %v", ins)
		}
	}

	// Static tc/socket-filter hooks must reject --tc-vlan-reinsert even on
	// NoPacketRead=true filters (where pkt_len() would otherwise dereference R6).
	if tc, ok := hook.ByName(hook.KindTC); ok {
		prev := TCVlanReinsert
		TCVlanReinsert = true
		defer func() { TCVlanReinsert = prev }()
		out, err := compileFilterWithMode("where pkt_len() > 60", true, false, false, pktLenTracingR8, ebpf.SchedCLS, nil)
		if err != nil {
			t.Fatalf("compileFilterWithMode(tc reinsert pkt_len): %v", err)
		}
		if _, err := buildFilterBody(staticTCHook(tc, "static_hook"), out, filter.TargetFilters{}, 0, nil, nil, nil); err == nil {
			t.Fatalf("staticTCHook accepted NoPacketRead=true wire-frame filter under TCVlanReinsert")
		}
	}
}

func TestBpfNoPacketReadPktLenVerifiesAndMatches(t *testing.T) {
	prog := loadDummyXDP(t)
	pkt := tcpPacket(0x51, 1234, 443) // 64-byte Eth+IPv4+TCP frame

	matchProbe := loadProbeOrFail(t, prog, xdpFuncName, "where pkt_len() == 64", false, true)
	if _, err := prog.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
		t.Fatalf("prog.Run (match): %v", err)
	}
	if got := drainMarkers(t, matchProbe, 1); got[0x51] != 1 {
		t.Fatalf("pkt_len() match lost: %v", got)
	}
	_ = matchProbe.Close()

	rejectProbe := loadProbeOrFail(t, prog, xdpFuncName, "where pkt_len() > 100", false, true)
	if _, err := prog.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
		t.Fatalf("prog.Run (reject): %v", err)
	}
	if got := drainMarkers(t, rejectProbe, 0); len(got) != 0 {
		t.Fatalf("pkt_len() reject unexpectedly captured: %v", got)
	}
	_ = rejectProbe.Close()

	// Gated capture: both entry (R8) and exit ([R8 + holdExitLen]) evaluate pkt_len().
	targets := []attach.Target{{Program: prog, FuncName: xdpFuncName, Type: ebpf.XDP}}
	gatedProbe, err := LoadMultiPoint(targets, []Stage{
		{Expr: "where pkt_len() == 64"},
		{Expr: "where pkt_len() == 64 and action == XDP_PASS", IsFexit: true},
	}, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatalf("LoadMultiPoint(pkt_len): %v", err)
	}
	defer func() { _ = gatedProbe.Close() }()
	if _, err := prog.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
		t.Fatalf("prog.Run (gated pkt_len): %v", err)
	}
	if got := drainMarkers(t, gatedProbe, 2); got[0x51] != 2 {
		t.Fatalf("gated pkt_len() expected 2 records (entry+exit), got: %v", got)
	}
}

func TestBpfXDPNativePktLenVerifies(t *testing.T) {
	// Skip when unprivileged (same guard as loadDummyXDP).
	_ = loadDummyXDP(t)
	out, err := compileFilterWithMode("eth/ipv4/tcp where pkt_len() == 64", true, false, false, pktLenR9, ebpf.XDP, nil)
	if err != nil {
		t.Fatalf("compileFilterWithMode: %v", err)
	}
	outer, inner, err := createShardedRingbuf("xdp_pktlen_test")
	if err != nil {
		t.Fatalf("createShardedRingbuf: %v", err)
	}
	defer func() {
		_ = outer.Close()
		for _, m := range inner {
			_ = m.Close()
		}
	}()
	insns := buildXDPNativeInsns(out, outer.FD(), nil, 0, 0)
	xdpProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "bpfninja_pktlen",
		Type:         ebpf.XDP,
		Instructions: insns,
		License:      "GPL",
	})
	if err != nil {
		t.Fatalf("ebpf.NewProgram(XDP native pkt_len): %v", err)
	}
	defer func() { _ = xdpProg.Close() }()
	pkt := tcpPacket(0x52, 1234, 443)
	ret, err := xdpProg.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatalf("xdpProg.Run: %v", err)
	}
	if ret != uint32(xdpPass) {
		t.Fatalf("xdpProg ret = %d, want %d", ret, xdpPass)
	}
}
