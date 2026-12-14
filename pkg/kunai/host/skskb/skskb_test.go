package skskb

import (
	"fmt"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestActions(t *testing.T) {
	want := map[string]int32{
		"SK_DROP": 0,
		"SK_PASS": 1,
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
	skip := asm.JEq.Imm(asm.R0, 0, "")
	skip.Offset = 1
	want := asm.Instructions{
		asm.LoadMem(asm.R0, asm.R10, -48, asm.DWord),
		asm.LoadMem(asm.R0, asm.R0, 8, asm.Word),
		skip,
		asm.Mov.Imm(asm.R0, 1),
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
	if !entry.Host.PacketStartsAtPayload || entry.Host.PacketStartsAtL3 || entry.Host.VlanInMetadata {
		t.Errorf("EntryCapabilities().Host = %+v, want PacketStartsAtPayload only", entry.Host)
	}
	if len(entry.Lang.Action) != 0 || entry.Lang.ActionFetcher != nil {
		t.Errorf("EntryCapabilities().Lang = %+v, want empty", entry.Lang)
	}

	fexit := FexitCapabilities()
	if !fexit.Host.PacketStartsAtPayload || fexit.Host.PacketStartsAtL3 || fexit.Host.VlanInMetadata {
		t.Errorf("FexitCapabilities().Host = %+v, want PacketStartsAtPayload only", fexit.Host)
	}
	if len(fexit.Lang.Action) != len(Actions) || fexit.Lang.ActionFetcher == nil {
		t.Errorf("FexitCapabilities().Lang = %+v, want Actions and non-nil ActionFetcher", fexit.Lang)
	}
}
