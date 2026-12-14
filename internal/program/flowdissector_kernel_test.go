package program

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

var flowDissectorTestHook, _ = hook.ByName(hook.KindFlowDissector)

// skBuffFlowKeysOffset is offsetof(struct __sk_buff, flow_keys) in UAPI linux/bpf.h.
const skBuffFlowKeysOffset = 144

// mutateNhoffInsns emits instructions that add 20 to ctx->flow_keys->nhoff
// (ctx in R1), simulating a real flow dissector advancing nhoff during parsing.
func mutateNhoffInsns() asm.Instructions {
	skip := asm.JEq.Imm(asm.R2, 0, "")
	skip.Offset = 3
	return asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, skBuffFlowKeysOffset, asm.DWord), // R2 = skb->flow_keys
		skip,
		asm.LoadMem(asm.R3, asm.R2, 0, asm.Half),  // R3 = flow_keys->nhoff
		asm.Add.Imm(asm.R3, 20),                   // advance past IPv4 header
		asm.StoreMem(asm.R2, 0, asm.R3, asm.Half), // flow_keys->nhoff += 20
	}
}

// resetNhoffZeroInsns sets ctx->flow_keys->nhoff = 0 (ctx in R1) before
// calling a subprogram so the subprogram observes nhoff == 0 even under
// bpf_prog_test_run_flow_dissector (which hardcodes initial nhoff = ETH_HLEN).
func resetNhoffZeroInsns() asm.Instructions {
	skip := asm.JEq.Imm(asm.R2, 0, "")
	skip.Offset = 1
	return asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, skBuffFlowKeysOffset, asm.DWord),
		skip,
		asm.StoreImm(asm.R2, 0, 0, asm.Half),
	}
}

func loadDummyFlowDissector(t testing.TB, funcName string, verdict int32) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	ctx := &btf.Pointer{Target: &btf.Struct{Name: "__sk_buff", Size: 192}}
	entry := &btf.Func{
		Name:    funcName,
		Linkage: btf.GlobalFunc,
		Type: &btf.FuncProto{
			Return: integer,
			Params: []btf.FuncParam{{Name: "skb", Type: ctx}},
		},
	}
	insns := append(mutateNhoffInsns(),
		asm.Mov.Imm(asm.R0, verdict),
		asm.Return(),
	)
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(funcName), entry)
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         funcName,
		Type:         ebpf.FlowDissector,
		License:      "GPL",
		Instructions: insns,
	})
	if err != nil {
		t.Fatalf("loading FlowDissector program: %+v", err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	return prog
}

// loadZeroNhoffFlowDissector loads a flow_dissector program whose entrypoint
// resets flow_keys->nhoff to 0 before calling a global subprogram funcName
// that mutates flow_keys->nhoff += 20 and returns verdict.
func loadZeroNhoffFlowDissector(t testing.TB, funcName string, verdict int32) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	ctx := &btf.Pointer{Target: &btf.Struct{Name: "__sk_buff", Size: 192}}
	entry := &btf.Func{
		Name:    "fd_zero_nhoff_entry",
		Linkage: btf.GlobalFunc,
		Type: &btf.FuncProto{
			Return: integer,
			Params: []btf.FuncParam{{Name: "skb", Type: ctx}},
		},
	}
	sub := &btf.Func{
		Name:    funcName,
		Linkage: btf.GlobalFunc,
		Type: &btf.FuncProto{
			Return: integer,
			Params: []btf.FuncParam{{Name: "skb", Type: ctx}},
		},
	}
	subBody := append(mutateNhoffInsns(),
		asm.Mov.Imm(asm.R0, verdict),
		asm.Return(),
	)
	subBody[0] = btf.WithFuncMetadata(subBody[0].WithSymbol(funcName), sub)
	insns := append(resetNhoffZeroInsns(),
		asm.Call.Label(funcName),
		asm.Return(),
	)
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(entry.Name), entry)
	insns = append(insns, subBody...)
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "fd_zero_nhoff",
		Type:         ebpf.FlowDissector,
		License:      "GPL",
		Instructions: insns,
	})
	if err != nil {
		t.Fatalf("loading zero-nhoff FlowDissector program: %+v", err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	return prog
}

func loadStaticFlowDissectorTarget(t *testing.T, resetNhoff bool) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	ctx := &btf.Pointer{Target: &btf.Struct{Name: "__sk_buff", Size: 192}}
	entry := &btf.Func{
		Name:    "flow_dissector_target",
		Linkage: btf.GlobalFunc,
		Type:    &btf.FuncProto{Return: integer, Params: []btf.FuncParam{{Name: "ctx", Type: ctx}}},
	}
	fn := &btf.Func{
		Name:    "static_hook",
		Linkage: btf.StaticFunc,
		Type: &btf.FuncProto{
			Return: integer,
			Params: []btf.FuncParam{
				{Name: "ctx", Type: ctx},
				{Name: "value", Type: &btf.Pointer{Target: integer}},
			},
		},
	}
	// static_hook mutates ctx->flow_keys->nhoff and returns BPF_DROP (2);
	// entry returns BPF_OK (0).
	staticBody := append(mutateNhoffInsns(),
		asm.Mov.Imm(asm.R0, 2),
		asm.Return(),
	)
	staticBody[0] = btf.WithFuncMetadata(staticBody[0].WithSymbol(fn.Name), fn)
	var insns asm.Instructions
	if resetNhoff {
		insns = append(insns, resetNhoffZeroInsns()...)
	}
	insns = append(insns,
		asm.StoreImm(asm.RFP, -8, 7, asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.Call.Label(fn.Name),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	)
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(entry.Name), entry)
	insns = append(insns, staticBody...)
	target, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "fd_static_test",
		Type:         ebpf.FlowDissector,
		License:      "GPL",
		Instructions: insns,
	})
	if err != nil {
		t.Fatalf("target load (FlowDissector): %+v", err)
	}
	t.Cleanup(func() { _ = target.Close() })
	return target
}

// TestBpfFlowDissectorCapture verifies fentry, fexit, gated entry+exit, and
// verdict filtering (BPF_OK, BPF_DROP, BPF_FLOW_DISSECTOR_CONTINUE) under
// skb-less BPF_PROG_TEST_RUN (ctx->skb == NULL) for both Ethernet frames
// (nhoff == 14) and raw L3 frames (nhoff == 0), while the target mutates
// ctx->flow_keys->nhoff.
func TestBpfFlowDissectorCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	frame := untaggedIPv4TCP()
	wantL3 := frame[14:]

	inputs := []struct {
		name       string
		data       []byte
		zeroNhoff  bool
		modes      []string
	}{
		{"nhoff14_eth", frame, false, []string{"entry", "exit", "gated", "exit-miss"}},
		{"nhoff0_l3", wantL3, true, []string{"entry", "exit", "gated"}},
	}

	cases := []struct {
		name      string
		verdict   int32
		matchExpr string
		missExpr  string
	}{
		{"ok", 0, "ipv4/tcp where action == BPF_OK", "ipv4/tcp where action == BPF_DROP"},
		{"drop", 2, "ipv4/tcp where action == BPF_DROP", "ipv4/tcp where action == BPF_OK"},
		{"continue", 129, "ipv4/tcp where action == BPF_FLOW_DISSECTOR_CONTINUE", "ipv4/tcp where action == BPF_DROP"},
	}

	for _, inp := range inputs {
		t.Run(inp.name, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					fnName := "fd_prog_test"
					var target *ebpf.Program
					if inp.zeroNhoff {
						target = loadZeroNhoffFlowDissector(t, fnName, tc.verdict)
					} else {
						target = loadDummyFlowDissector(t, fnName, tc.verdict)
					}

					for _, mode := range inp.modes {
						t.Run(mode, func(t *testing.T) {
							var stages []Stage
							switch mode {
							case "entry":
								stages = []Stage{{Expr: "ipv4/tcp"}}
							case "exit":
								stages = []Stage{{Expr: tc.matchExpr, IsFexit: true}}
							case "gated":
								stages = []Stage{{Expr: "ipv4/tcp"}, {Expr: tc.matchExpr, IsFexit: true}}
							case "exit-miss":
								stages = []Stage{{Expr: tc.missExpr, IsFexit: true}}
							}

							probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: fnName, Type: ebpf.FlowDissector}}, stages, nil, true, nil, EmitBoth)
							if err != nil {
								t.Fatalf("LoadMultiPoint: %+v", err)
							}
							defer func() { _ = probe.Close() }()

							_, err = target.Run(&ebpf.RunOptions{Data: inp.data, Repeat: 1})
							if err != nil {
								t.Fatalf("BPF_PROG_TEST_RUN (FlowDissector): %v", err)
							}
							if err := probe.Quiesce(); err != nil {
								t.Fatal(err)
							}
							got := readCapture(t, probe)
							want := [2]int{1, 0}
							switch mode {
							case "exit":
								want = [2]int{0, 1}
							case "gated":
								want = [2]int{1, 1}
							case "exit-miss":
								want = [2]int{0, 0}
							}
							if [2]int{len(got[0]), len(got[1])} != want {
								t.Fatalf("entry/exit records=%d/%d, want %v", len(got[0]), len(got[1]), want)
							}
							for m, pkts := range got {
								for _, pkt := range pkts {
									if !bytes.Equal(pkt.Data, wantL3) || pkt.OrigLen != uint32(len(wantL3)) {
										t.Errorf("mode %d: orig_len=%d len=%d (first bytes=%x), want len=%d (first bytes=%x)",
											m, pkt.OrigLen, len(pkt.Data), pkt.Data[:min(16, len(pkt.Data))], len(wantL3), wantL3[:min(16, len(wantL3))])
									}
									if m == 1 && pkt.Action != uint32(tc.verdict) {
										t.Errorf("mode 1: action=%d, want %d", pkt.Action, tc.verdict)
									}
								}
							}
						})
					}
				})
			}
		})
	}
}

// TestBpfStaticFlowDissectorCapture verifies that static subprogram attachment
// on a FlowDissector program falls back to bpf_probe_read_kernel when the kernel
// leaves R6 as a scalar, normalizes both Ethernet (nhoff == 14) and raw L3
// (nhoff == 0) frames across entry, exit, and gated modes while static_hook
// mutates flow_keys->nhoff, even when ctx->skb is NULL.
func TestBpfStaticFlowDissectorCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	frame := untaggedIPv4TCP()
	wantL3 := frame[14:]

	inputs := []struct {
		name       string
		data       []byte
		resetNhoff bool
	}{
		{"nhoff14_eth", frame, false},
		{"nhoff0_l3", wantL3, true},
	}

	for _, inp := range inputs {
		t.Run(inp.name, func(t *testing.T) {
			target := loadStaticFlowDissectorTarget(t, inp.resetNhoff)
			if fallback, err := staticNeedsProbeRead(flowDissectorTestHook, target, "static_hook", ebpf.AttachTraceFEntry, attach.FuncAvailability{}); err != nil || !fallback {
				t.Fatalf("fixture must reject direct bpf_flow_dissector reads: probe_read=%v err=%v", fallback, err)
			}
			for _, mode := range []string{"entry", "exit", "gated"} {
				exprs := []string{"ipv4/tcp", "ipv4/tcp where action == BPF_DROP", "ipv4/tcp where action == BPF_OK"}
				if mode == "entry" {
					exprs = exprs[:1]
				}
				for _, expr := range exprs {
					t.Run(mode+"/"+expr, func(t *testing.T) {
						stages := []Stage{{Expr: expr, IsFexit: mode == "exit"}}
						if mode == "gated" {
							stages = []Stage{{Expr: "ipv4/tcp"}, {Expr: expr, IsFexit: true}}
						}
						probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: "static_hook", Type: ebpf.FlowDissector}}, stages, nil, true, nil, EmitBoth)
						if err != nil {
							t.Fatalf("capture load: %+v", err)
						}
						defer func() { _ = probe.Close() }()

						if _, err := target.Run(&ebpf.RunOptions{Data: inp.data, Repeat: 1}); err != nil {
							t.Fatalf("BPF_PROG_TEST_RUN: %v", err)
						}
						if err := probe.Quiesce(); err != nil {
							t.Fatal(err)
						}
						got := readCapture(t, probe)
						want := [2]int{1, 0}
						switch mode {
						case "exit":
							want = [2]int{0, 1}
						case "gated":
							want = [2]int{1, 1}
						}
						if strings.HasSuffix(expr, "BPF_OK") {
							want = [2]int{}
						}
						if [2]int{len(got[0]), len(got[1])} != want {
							t.Fatalf("entry/exit records=%d/%d, want %v", len(got[0]), len(got[1]), want)
						}
						for m, pkts := range got {
							for _, pkt := range pkts {
								if !bytes.Equal(pkt.Data, wantL3) || pkt.OrigLen != uint32(len(wantL3)) {
									t.Errorf("mode %d: orig_len=%d len=%d, want %d", m, pkt.OrigLen, len(pkt.Data), len(wantL3))
								}
								if m == 1 && pkt.Action != 2 {
									t.Errorf("mode 1: action=%d, want BPF_DROP (2)", pkt.Action)
								}
							}
						}
					})
				}
			}
		})
	}
}
