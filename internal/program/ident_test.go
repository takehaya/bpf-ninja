package program

import (
	"bytes"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/recordbuild"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// recordIdent turns RecordIdent on for the rest of the test.
func recordIdent(t *testing.T) {
	t.Helper()
	old := RecordIdent
	RecordIdent = true
	t.Cleanup(func() { RecordIdent = old })
}

// TestIdentGrowsRecord: the ident instructions build, and only with
// RecordIdent.
func TestIdentGrowsRecord(t *testing.T) {
	h, _ := hook.ByName(hook.KindXDP)
	build := func() int {
		insns, err := buildTracingInsnsForHook(h, codegen.Output{}, filter.TargetFilters{}, 1, 2, 3, false, 0, nil, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		return len(insns)
	}
	plain := build()
	recordIdent(t)
	if n := build(); n <= plain {
		t.Errorf("%d instructions with the ident, %d without", n, plain)
	}
}

// TestBpfRecordIdent runs a target once under each kind of capture and
// checks that the record names a kernel buffer, the same one at entry and
// exit, and still carries the whole packet.
func TestBpfRecordIdent(t *testing.T) {
	recordIdent(t)
	for _, c := range []struct {
		name string
		load func(*testing.T) *ebpf.Program
		fn   string
		skb  bool
	}{
		{"xdp", func(t *testing.T) *ebpf.Program { return loadDummyXDP(t) }, xdpFuncName, false},
		{"tc", func(t *testing.T) *ebpf.Program { return loadDummyTC(t) }, tcFuncName, true},
		{"static tc", loadStaticTCTarget, "static_hook", true},
	} {
		for mode, stages := range map[string][]Stage{
			"entry": {{}},
			"exit":  {{IsFexit: true}},
			"gated": {{Expr: "where pkt_len() > 0"}, {IsFexit: true}},
		} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				target := c.load(t)
				probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: c.fn, Type: target.Type()}}, stages, nil, true, nil, EmitBoth)
				if err != nil {
					t.Fatalf("capture load: %+v", err)
				}
				defer func() { _ = probe.Close() }()
				input := untaggedIPv4TCP()
				if _, err := target.Run(&ebpf.RunOptions{Data: input}); err != nil {
					t.Fatal(err)
				}
				if err := probe.Quiesce(); err != nil {
					t.Fatal(err)
				}
				got := readCapture(t, probe)
				pkts := append(got[0], got[1]...)
				if len(pkts) != len(stages) {
					t.Fatalf("%d records, want %d", len(pkts), len(stages))
				}
				for _, p := range pkts {
					// Kernel addresses have the top bit set on 64-bit machines.
					if p.Ident[0]>>63 != 1 || (p.Ident[1]>>63 == 1) != c.skb || !c.skb && p.Ident[1] != 0 {
						t.Errorf("mode %d: ident %#x", p.Mode, p.Ident)
					}
					if p.Ident != pkts[0].Ident {
						t.Errorf("exit ident %#x, entry ident %#x", p.Ident, pkts[0].Ident)
					}
					if !bytes.HasSuffix(input, p.Data) || len(p.Data) < len(input)-14 {
						t.Errorf("mode %d: data %x, want %x", p.Mode, p.Data, input)
					}
				}
			})
		}
	}
}

// TestBpfRecordIdentWithRecord: the ident block goes before a --record
// block, which reads the same as without it.
func TestBpfRecordIdentWithRecord(t *testing.T) {
	elf := recordFixtureELF(t)
	res, id := loadInjected(t, elf, inject.LookupRequest{ProgramName: "record_target", Auto: true,
		Dispatch: true, StaticUntrusted: true, HookName: "rec", Stack: inject.StackAudit{LowestOffset: -448}})
	seedRecordMaps(t, id)
	recordIdent(t)
	_, epbs := recordRun(t, id, []string{res.Hooks[0].Name}, recordbuild.Options{Mode: record.ModeEntry, MaxBytes: 256, Ident: true})
	for i, epb := range epbs {
		note, addr, _ := strings.Cut(epb.note, " data_hard_start=0x")
		v, err := strconv.ParseUint(addr, 16, 64)
		if err != nil || v>>63 != 1 {
			t.Fatalf("missing XDP buffer address in %q", epb.note)
		}
		epbs[i].note = note
	}
	if got, want := noteCounts(epbs), dispatchWant(res); len(want) != 6 || !maps.Equal(got, want) {
		t.Fatalf("records %v, want %v", got, want)
	}
}

// TestBpfRecordIdentRefused: the error comes from the load, before a probe.
func TestBpfRecordIdentRefused(t *testing.T) {
	target := loadDummyFlowDissector(t, "flow_ident", 0)
	recordIdent(t)
	probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: "flow_ident", Type: ebpf.FlowDissector}}, []Stage{{}}, nil, true, nil, EmitBoth)
	if probe != nil {
		_ = probe.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "--record-ident does not support the flow-dissector hook") {
		t.Fatalf("err = %v", err)
	}
}
