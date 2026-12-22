package program

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

func TestCompileFilter(t *testing.T) {
	requireCBPF(t)
	tests := []struct {
		name string
		expr string
	}{
		{"icmp", "icmp"},
		{"arp", "arp"},
		{"tcp port", "tcp port 80"},
		{"host", "host 10.0.0.1"},
		{"complex", "tcp port 80 and host 10.0.0.1"},
		{"vlan", "vlan 100"},
		{"udp", "udp"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := compileFilter(tt.expr, false, false, ebpf.XDP)
			if err != nil {
				t.Fatalf("compileFilter(%q) failed: %v", tt.expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatalf("compileFilter(%q) returned empty instructions", tt.expr)
			}
		})
	}
}

func TestCompileFilterInvalid(t *testing.T) {
	requireCBPF(t)
	_, err := compileFilter("not a valid filter ???", false, false, ebpf.XDP)
	if err == nil {
		t.Fatal("expected error for invalid filter, got nil")
	}
}

func TestCompileFilterHookLinkTypes(t *testing.T) {
	requireCBPF(t)
	for _, progType := range []ebpf.ProgramType{ebpf.CGroupSKB, ebpf.Netfilter, ebpf.SchedCLS, ebpf.SchedACT, ebpf.XDP} {
		t.Run(progType.String(), func(t *testing.T) {
			for _, expr := range []string{"ip", "ip6", "tcp port 443"} {
				out, err := compileFilter(expr, false, false, progType)
				if err != nil {
					t.Fatalf("compileFilter(%q): %v", expr, err)
				}
				if len(out.Main) == 0 {
					t.Fatalf("compileFilter(%q) returned empty instructions", expr)
				}
			}
			_, err := compileFilter("ether host 00:11:22:33:44:55", false, false, progType)
			wantError := progType == ebpf.CGroupSKB || progType == ebpf.Netfilter
			if (err != nil) != wantError {
				t.Errorf("Ethernet filter: err = %v, want error = %v", err, wantError)
			}
		})
	}
}

// TestCompileFilterCBPFScratchBelowHostSlots checks that a cBPF filter's
// scratch memory M[] stays below KunaiStackTop like kunai's own stack, off
// the host slots that live across the filter (tag at -8, fexit action at
// -12, args pointer at -48).
func TestCompileFilterCBPFScratchBelowHostSlots(t *testing.T) {
	requireCBPF(t)
	for _, expr := range []string{
		"tcp port 80 and (ip[2:2] - ((ip[0]&0xf)<<2)) - ((tcp[12]&0xf0)>>2) != 0",
		"(ip[2:2] & 0xff) - (ip[3] & 0xf) > 0",
		"len - ip[2:2] > 0",
		"ip[1]-(ip[2]-(ip[3]-(ip[4]-(ip[5]-(ip[6]-(ip[7]-(ip[8]-(ip[9]-(ip[10]-(ip[11]-ip[12])))))))))) > 0",
	} {
		out, err := compileFilter(expr, false, false, ebpf.XDP)
		if err != nil {
			t.Fatalf("compileFilter(%q): %v", expr, err)
		}
		n := 0
		for _, ins := range out.Main {
			if ins.Dst != asm.R10 && ins.Src != asm.R10 {
				continue
			}
			n++
			if ins.Offset > codegen.KunaiStackTop {
				t.Errorf("%q: %v uses host stack slot fp%d", expr, ins, ins.Offset)
				break
			}
		}
		if n == 0 {
			t.Errorf("%q uses no scratch memory, so it checks nothing", expr)
		}
	}
}

func TestCompileFilterDSL(t *testing.T) {
	out, err := compileFilter("eth/ipv4/tcp[dport==443]", true, false, ebpf.XDP)
	if err != nil {
		t.Fatalf("compileFilter(DSL): %v", err)
	}
	if len(out.Main) == 0 {
		t.Fatal("compileFilter(DSL) returned empty instructions")
	}
}

func TestCompileFilterDSLInvalid(t *testing.T) {
	_, err := compileFilter("not-a-dsl-expr", true, false, ebpf.XDP)
	if err == nil {
		t.Fatal("expected error for invalid DSL, got nil")
	}
}

func TestBuildTracingInsns(t *testing.T) {
	tests := []struct {
		name    string
		filter  asm.Instructions
		isFexit bool
	}{
		{"entry_no_filter", nil, false},
		{"exit_no_filter", nil, true},
		{"entry_with_filter", dummyFilter(), false},
		{"exit_with_filter", dummyFilter(), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// FD==0 は実際のmapではないが、命令生成のテストには十分
			insns, err := buildTracingInsns(codegen.Output{Main: tt.filter}, filter.TargetFilters{}, 0, 0, 0, tt.isFexit, 8, ebpf.XDP, nil, nil, 0)
			if err != nil {
				t.Fatalf("buildTracingInsns: %v", err)
			}
			if len(insns) == 0 {
				t.Fatal("buildTracingInsns returned empty instructions")
			}

			// 最後の命令が Return であること
			last := insns[len(insns)-1]
			if last.OpCode != asm.Return().OpCode {
				t.Fatalf("last instruction is not Return: %v", last)
			}
		})
	}
}

func TestBuildTracingInsnsLabels(t *testing.T) {
	filterInsns := dummyFilter()
	insns, err := buildTracingInsns(codegen.Output{Main: filterInsns}, filter.TargetFilters{}, 0, 0, 0, false, 0, ebpf.XDP, nil, nil, 0)
	if err != nil {
		t.Fatalf("buildTracingInsns: %v", err)
	}

	labels := map[string]bool{}
	for _, insn := range insns {
		if sym := insn.Symbol(); sym != "" {
			labels[sym] = true
		}
	}

	// "exit" ラベルは必ず存在する
	if !labels["exit"] {
		t.Error("missing 'exit' label")
	}

	// フィルタ付きなら "filter_result" と "len_ok" が存在する
	if !labels["filter_result"] {
		t.Error("missing 'filter_result' label")
	}
	if !labels["len_ok"] {
		t.Error("missing 'len_ok' label")
	}
}

// dummyFilter は最小限のフィルタ命令 (常にマッチ) を返す。
// cbpfc の出力をシミュレートする。
func dummyFilter() asm.Instructions {
	return asm.Instructions{
		asm.Mov.Imm(asm.R2, 1), // R2 = 1 (match)
	}
}

func TestCompileStagesRawReturnDisablesCollapse(t *testing.T) {
	norm, _, _, err := compileStages([]Stage{{Expr: "eth/ipv4 where action == SKF_PASS", IsFexit: true}}, true, ebpf.SocketFilter, nil)
	if err != nil {
		t.Fatalf("compileStages normalized: %v", err)
	}
	raw, _, _, err := compileStages([]Stage{{Expr: "eth/ipv4 where action == SKF_PASS", IsFexit: true, RawReturn: true}}, true, ebpf.SocketFilter, nil)
	if err != nil {
		t.Fatalf("compileStages raw: %v", err)
	}
	if len(norm[0].out.Main) != len(raw[0].out.Main)+2 {
		t.Fatalf("expected RawReturn=true to omit the 2-insn collapse sequence: norm=%d raw=%d", len(norm[0].out.Main), len(raw[0].out.Main))
	}
}

func TestBuildTracingInsnsRejectsHostWrapperJumpOverflow(t *testing.T) {
	// 4095 repeated ethertype predicates fit within codegen's internal
	// 16-bit jump limit (~32,763 words) but push the tracing wrapper's
	// prelude jump to "exit" past 32,767 words.
	preds := make([]string, 4095)
	for i := range preds {
		preds[i] = "ethertype == 2048"
	}
	expr := "eth[" + strings.Join(preds, ", ") + "]"
	out, err := kunai.Compile(expr, codegen.Capabilities{})
	if err != nil {
		t.Fatalf("kunai.Compile: unexpected error %v", err)
	}
	if _, err := buildTracingInsns(out, filter.TargetFilters{}, 0, 0, 0, false, 8, ebpf.XDP, nil, nil, 0); !errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("buildTracingInsns(oversized filter): err = %v, want codegen.ErrNotImplemented", err)
	}
}

func TestCompileStagesAndHoldCapLenUpperBound(t *testing.T) {
	t.Run("dsl capture > 65535", func(t *testing.T) {
		_, _, _, err := compileStages([]Stage{{Expr: "eth/ipv4 capture absolute 65536"}}, true, ebpf.XDP, nil)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum 65535") {
			t.Fatalf("expected caplen upper-bound error, got %v", err)
		}
	})
	t.Run("SnaplenOverride > 65535", func(t *testing.T) {
		prev := SnaplenOverride
		SnaplenOverride = 65536
		t.Cleanup(func() { SnaplenOverride = prev })
		_, _, _, err := compileStages([]Stage{{Expr: "eth/ipv4"}}, true, ebpf.XDP, nil)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum 65535") {
			t.Fatalf("expected caplen upper-bound error, got %v", err)
		}
	})
	t.Run("dsl capture == 65535", func(t *testing.T) {
		comp, _, _, err := compileStages([]Stage{{Expr: "eth/ipv4 capture absolute 65535"}}, true, ebpf.XDP, nil)
		if err != nil {
			t.Fatalf("capture absolute 65535 unexpected error: %v", err)
		}
		if comp[0].out.Capture.MaxCapLen != 65535 {
			t.Fatalf("MaxCapLen = %d, want 65535", comp[0].out.Capture.MaxCapLen)
		}
	})
	t.Run("createGatedHold > 65535", func(t *testing.T) {
		var p Probe
		_, _, _, err := p.createGatedHold(65536, EmitBoth)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum 65535") {
			t.Fatalf("expected hold caplen upper-bound error, got %v", err)
		}
	})
}

func TestCompileStagesRejectsIncompleteCompositeSet(t *testing.T) {
	sets := []*setmap.Set{{
		SpecRef: setmap.SpecRef{Name: "flows"},
		Def: &setmap.Definition{
			KeySize: 8,
			Fields: []setmap.KeyField{
				{Name: "sport", Off: 0, Size: 2},
				{Name: "dport", Off: 2, Size: 2},
			},
			ValFields: []setmap.KeyField{{Name: setmap.ValFieldTag, Off: 0, Size: 4}},
		},
	}}
	_, _, _, err := compileStages([]Stage{{Expr: "eth/ipv4/tcp[sport in @flows]"}}, true, ebpf.XDP, sets)
	if err == nil || !strings.Contains(err.Error(), "incomplete composite key (missing dport)") {
		t.Fatalf("expected incomplete composite key error, got %v", err)
	}
	if _, _, _, err := compileStages([]Stage{{Expr: "eth/ipv4/tcp[sport in @flows, dport in @flows]"}}, true, ebpf.XDP, sets); err != nil {
		t.Fatalf("complete composite key unexpected error: %v", err)
	}
}

func TestLoadXDPNativeFinishCompileValidation(t *testing.T) {
	t.Run("capture > 65535 rejected before BPF syscall", func(t *testing.T) {
		_, err := LoadXDPNative(nil, "eth/ipv4 capture absolute 65536", true, nil)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum 65535") {
			t.Fatalf("expected caplen upper-bound error, got %v", err)
		}
	})
	t.Run("SnaplenOverride > 65535 rejected before BPF syscall", func(t *testing.T) {
		prev := SnaplenOverride
		SnaplenOverride = 65536
		t.Cleanup(func() { SnaplenOverride = prev })
		_, err := LoadXDPNative(nil, "eth/ipv4", true, nil)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum 65535") {
			t.Fatalf("expected caplen upper-bound error, got %v", err)
		}
	})
	t.Run("incomplete composite set rejected before BPF syscall", func(t *testing.T) {
		sets := []*setmap.Set{{
			SpecRef: setmap.SpecRef{Name: "flows"},
			Def: &setmap.Definition{
				KeySize: 8,
				Fields: []setmap.KeyField{
					{Name: "sport", Off: 0, Size: 2},
					{Name: "dport", Off: 2, Size: 2},
				},
				ValFields: []setmap.KeyField{{Name: setmap.ValFieldTag, Off: 0, Size: 4}},
			},
		}}
		_, err := LoadXDPNative(nil, "eth/ipv4/tcp[sport in @flows]", true, sets)
		if err == nil || !strings.Contains(err.Error(), "incomplete composite key (missing dport)") {
			t.Fatalf("expected incomplete composite key error, got %v", err)
		}
	})
}
