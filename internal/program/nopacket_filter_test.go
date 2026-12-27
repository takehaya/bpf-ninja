package program

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/kunai"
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

	body, err := buildFilterBody(&hook.Hook{Kind: hook.KindXDP}, comp[0].out, filter.TargetFilters{}, 0, nil, nil, nil, "")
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
		wireOut := comp[0].out
		wireOut.WireFrame = true
		if _, err := buildFilterBody(staticTCHook(tc, "static_hook"), wireOut, filter.TargetFilters{}, 0, nil, nil, nil, ""); err == nil {
			t.Fatalf("staticTCHook accepted NoPacketRead=true wire-frame filter under TCVlanReinsert")
		}
	}
}

func TestBuildFilterCapsLazyOuterVlanLenAdjust(t *testing.T) {
	prev := TCVlanReinsert
	TCVlanReinsert = true
	defer func() { TCVlanReinsert = prev }()

	sentinel := errors.New("no kernel BTF")
	calls := 0
	tc, ok := hook.ByName(hook.KindTC)
	if !ok {
		t.Fatal("missing tc hook")
	}
	h := *tc
	h.OuterVlanLenAdjust = func(asm.Register, asm.Register) (asm.Instructions, error) {
		calls++
		return nil, sentinel
	}

	// Filters without pkt_len() must not trigger OuterVlanLenAdjust (and thus BTF).
	caps, lf := buildFilterCaps(&h, false, false, pktLenTracingR8, nil)
	if _, err := kunai.Compile("eth/vlan/ipv4/tcp", caps); err != nil {
		t.Fatalf("kunai.Compile without pkt_len(): %v", err)
	}
	if calls != 0 || lf.err != nil {
		t.Fatalf("OuterVlanLenAdjust invoked without pkt_len(): calls=%d err=%v", calls, lf.err)
	}

	// Filters using pkt_len() must invoke OuterVlanLenAdjust and surface its error.
	caps, lf = buildFilterCaps(&h, false, false, pktLenTracingR8, nil)
	if _, err := kunai.Compile("eth/vlan/ipv4/tcp where pkt_len() > 64", caps); err != nil {
		t.Fatalf("kunai.Compile with pkt_len(): %v", err)
	}
	if calls == 0 || !errors.Is(lf.err, sentinel) {
		t.Fatalf("OuterVlanLenAdjust error not recorded for pkt_len(): calls=%d err=%v", calls, lf.err)
	}

	// A global TC NoPacketRead filter (e.g. `where action == TC_ACT_OK`) under
	// --tc-vlan-reinsert must not invoke OuterVlanLenAdjust in buildFilterBody.
	calls = 0
	exitCaps, exitLF := buildFilterCaps(&h, true, false, pktLenTracingR8, nil)
	exitOut, err := kunai.Compile("where action == TC_ACT_OK", exitCaps)
	if err != nil {
		t.Fatalf("kunai.Compile(where action == TC_ACT_OK): %v", err)
	}
	if calls != 0 || exitLF.err != nil {
		t.Fatalf("OuterVlanLenAdjust invoked for action-only filter: calls=%d err=%v", calls, exitLF.err)
	}
	exitOut.WireFrame = true
	if _, err := buildFilterBody(&h, exitOut, filter.TargetFilters{}, 0, nil, nil, nil, ""); err != nil {
		t.Fatalf("buildFilterBody(global tc action-only wire-frame): %v", err)
	}
	if calls != 0 {
		t.Fatalf("buildFilterBody invoked OuterVlanLenAdjust for global tc action-only filter: calls=%d", calls)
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
	testutil.SkipIfNotRoot(t)
	prog, ring, _ := loadXDPNative(t, "eth/ipv4/tcp where pkt_len() == 64", true)
	rd, err := ringbuf.NewReader(ring)
	if err != nil {
		t.Fatalf("ringbuf reader: %v", err)
	}
	defer func() { _ = rd.Close() }()

	// Matching 64-byte frame must pass XDP_PASS and emit a capture record.
	matchPkt := tcpPacket(0x52, 1234, 443)
	out := make([]byte, len(matchPkt)+64)
	ret, _, err := runXDPOnce(prog, matchPkt, out)
	if err != nil {
		t.Fatalf("runXDPOnce(match): %v", err)
	}
	if ret != uint32(xdpPass) {
		t.Fatalf("xdpProg match ret = %d, want %d", ret, xdpPass)
	}
	rd.SetDeadline(time.Now().Add(time.Second))
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("matching 64-byte frame produced no capture record: %v", err)
	}
	gotPkt, err := capture.ParseRawSample(rec.RawSample)
	if err != nil {
		t.Fatalf("ParseRawSample: %v", err)
	}
	if len(gotPkt.Data) != len(matchPkt) {
		t.Fatalf("captured len = %d, want %d", len(gotPkt.Data), len(matchPkt))
	}

	// Non-matching 80-byte frame must still return XDP_PASS and emit no record.
	rejectPkt := append(tcpPacket(0x53, 1234, 443), make([]byte, 16)...)
	out = make([]byte, len(rejectPkt)+64)
	ret, _, err = runXDPOnce(prog, rejectPkt, out)
	if err != nil {
		t.Fatalf("runXDPOnce(reject): %v", err)
	}
	if ret != uint32(xdpPass) {
		t.Fatalf("xdpProg reject ret = %d, want %d", ret, xdpPass)
	}
	rd.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if rec, err := rd.Read(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("non-matching 80-byte frame unexpectedly captured (len=%d, err=%v)", len(rec.RawSample), err)
	}
}
