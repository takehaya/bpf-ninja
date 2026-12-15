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

var lwtTestHook, _ = hook.ByName(hook.KindLWT)

func loadDummyLWT(t testing.TB, typ ebpf.ProgramType, funcName string, verdict int32) *ebpf.Program {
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
	insns := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, verdict).WithSymbol(funcName), entry),
		asm.Return(),
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         funcName,
		Type:         typ,
		License:      "GPL",
		Instructions: insns,
	})
	if err != nil {
		t.Fatalf("loading %s program: %+v", typ, err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	return prog
}

func loadStaticLWTTarget(t *testing.T, typ ebpf.ProgramType) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	ctx := &btf.Pointer{Target: &btf.Struct{Name: "__sk_buff", Size: 192}}
	entry := &btf.Func{
		Name:    "lwt_target",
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
	// static_hook returns BPF_DROP (2); entry returns BPF_OK (0).
	insns := asm.Instructions{
		asm.StoreImm(asm.RFP, -8, 7, asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.Call.Label(fn.Name),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 2).WithSymbol(fn.Name), fn),
		asm.Return(),
	}
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(entry.Name), entry)
	target, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "lwt_static_test",
		Type:         typ,
		License:      "GPL",
		Instructions: insns,
	})
	if err != nil {
		t.Fatalf("target load (%s): %+v", typ, err)
	}
	t.Cleanup(func() { _ = target.Close() })
	return target
}

// TestBpfLWTCapture verifies fentry, fexit, gated entry+exit, and verdict
// filtering (BPF_OK, BPF_DROP, BPF_LWT_REROUTE) across LWT program types using
// BPF_PROG_TEST_RUN without veth.
func TestBpfLWTCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	frame := untaggedIPv4TCP()
	wantL3 := frame[14:]

	cases := []struct {
		name       string
		typ        ebpf.ProgramType
		verdict    int32
		matchExpr  string
		missExpr   string
		canTestRun bool
	}{
		{"lwt_in/ok", ebpf.LWTIn, 0, "ipv4/tcp where action == BPF_OK", "ipv4/tcp where action == BPF_DROP", true},
		{"lwt_out/drop", ebpf.LWTOut, 2, "ipv4/tcp where action == BPF_DROP", "ipv4/tcp where action == BPF_OK", true},
		{"lwt_xmit/reroute", ebpf.LWTXmit, 128, "ipv4/tcp where action == BPF_LWT_REROUTE", "ipv4/tcp where action == BPF_OK", true},
		// The Linux kernel does not implement test_run for BPF_PROG_TYPE_LWT_SEG6LOCAL;
		// load and fentry/fexit/gated attach are still verified here.
		{"lwt_seg6local/ok", ebpf.LWTSeg6Local, 0, "ipv4/tcp where action == BPF_OK", "ipv4/tcp where action == BPF_DROP", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fnName := "lwt_prog_test"
			target := loadDummyLWT(t, tc.typ, fnName, tc.verdict)

			for _, mode := range []string{"entry", "exit", "gated", "exit-miss"} {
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

					probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: fnName, Type: tc.typ}}, stages, nil, true, nil, EmitBoth)
					if err != nil {
						t.Fatalf("LoadMultiPoint: %+v", err)
					}
					defer func() { _ = probe.Close() }()

					if !tc.canTestRun {
						return
					}
					ret, err := target.Run(&ebpf.RunOptions{Data: frame, Repeat: 1})
					if err != nil {
						t.Fatalf("BPF_PROG_TEST_RUN (%s): %v", tc.typ, err)
					}
					if ret != uint32(tc.verdict) {
						t.Fatalf("ret=%d, want %d", ret, tc.verdict)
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
								t.Errorf("mode %d: orig_len=%d len=%d, want %d", m, pkt.OrigLen, len(pkt.Data), len(wantL3))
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
}

// TestBpfStaticLWTCapture verifies that static subprogram attachment on an LWT
// program falls back to bpf_probe_read_kernel when the kernel leaves R6 as a
// scalar, and captures L3 packets across entry, exit, and gated modes.
func TestBpfStaticLWTCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	frame := untaggedIPv4TCP()
	wantL3 := frame[14:]

	for _, typ := range []ebpf.ProgramType{ebpf.LWTIn, ebpf.LWTXmit} {
		t.Run(typ.String(), func(t *testing.T) {
			target := loadStaticLWTTarget(t, typ)
			if fallback, err := staticNeedsProbeRead(lwtTestHook, target, "static_hook", ebpf.AttachTraceFEntry, attach.FuncAvailability{}); err != nil || !fallback {
				t.Fatalf("fixture must reject direct sk_buff reads: probe_read=%v err=%v", fallback, err)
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
						probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: "static_hook", Type: typ}}, stages, nil, true, nil, EmitBoth)
						if err != nil {
							t.Fatalf("capture load: %+v", err)
						}
						defer func() { _ = probe.Close() }()

						ret, err := target.Run(&ebpf.RunOptions{Data: frame, Repeat: 1})
						if err != nil || ret != 0 {
							t.Fatalf("target ret=%d err=%v", ret, err)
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
