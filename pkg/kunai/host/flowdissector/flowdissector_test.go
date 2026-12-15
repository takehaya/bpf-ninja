package flowdissector

import (
	"fmt"
	"testing"

	"github.com/cilium/ebpf/asm"
)

// TestActionsUAPI pins Actions to the Linux uapi/linux/bpf.h enum bpf_ret_code
// values valid for BPF_PROG_TYPE_FLOW_DISSECTOR.
func TestActionsUAPI(t *testing.T) {
	want := map[string]int32{
		"BPF_OK":                      0,
		"BPF_DROP":                    2,
		"BPF_FLOW_DISSECTOR_CONTINUE": 129,
	}
	if len(Actions) != len(want) {
		t.Fatalf("len(Actions) = %d, want %d", len(Actions), len(want))
	}
	for k, v := range want {
		got, ok := Actions[k]
		if !ok || got != v {
			t.Errorf("Actions[%q] = %d (ok=%v), want %d", k, got, ok, v)
		}
	}
}

func TestFexitFetcherShape(t *testing.T) {
	insns := FexitFetcher().EmitFetch(asm.R0)
	want := asm.Instructions{
		asm.LoadMem(asm.R0, asm.R10, -48, asm.DWord),
		asm.LoadMem(asm.R0, asm.R0, 8, asm.Word),
	}
	if len(insns) != len(want) {
		t.Fatalf("EmitFetch emitted %d insns, want %d", len(insns), len(want))
	}
	for i := range want {
		if fmt.Sprint(insns[i]) != fmt.Sprint(want[i]) {
			t.Errorf("insn[%d] = %v, want %v", i, insns[i], want[i])
		}
	}
}

func TestCapabilities(t *testing.T) {
	entry := EntryCapabilities()
	if !entry.Host.PacketStartsAtL3 || !entry.Host.VlanInMetadata {
		t.Errorf("EntryCapabilities().Host = %+v, want PacketStartsAtL3 and VlanInMetadata", entry.Host)
	}
	if len(entry.Lang.Action) != 0 || entry.Lang.ActionFetcher != nil {
		t.Errorf("EntryCapabilities().Lang = %+v, want empty", entry.Lang)
	}

	fexit := FexitCapabilities()
	if !fexit.Host.PacketStartsAtL3 || !fexit.Host.VlanInMetadata {
		t.Errorf("FexitCapabilities().Host = %+v, want PacketStartsAtL3 and VlanInMetadata", fexit.Host)
	}
	if len(fexit.Lang.Action) != len(Actions) || fexit.Lang.ActionFetcher == nil {
		t.Errorf("FexitCapabilities().Lang = %+v, want Actions and non-nil ActionFetcher", fexit.Lang)
	}
}
