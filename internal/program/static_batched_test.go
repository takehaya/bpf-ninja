package program

import (
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/hook"
)

func countProbeReads(insns asm.Instructions) int {
	n := 0
	for _, ins := range insns {
		if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnProbeReadKernel {
			n++
		}
	}
	return n
}

func TestEmitBatchedProbeReads(t *testing.T) {
	// Contiguous fields within staticBatchMaxSpan collapse into 1 read and preserve natural alignment.
	insns, slots, bottom := emitBatchedProbeReads(asm.R6, -160, staticBatchMaxSpan, "exit", []probeField{
		{offset: 208, size: 8},
		{offset: 112, size: 4},
		{offset: 116, size: 4},
		{offset: 190, size: 2},
		{offset: 200, size: 8},
	})
	if got := countProbeReads(insns); got != 1 {
		t.Fatalf("contiguous sk_buff-like fields: got %d probe_reads, want 1", got)
	}
	if bottom%8 != 0 {
		t.Fatalf("bottom %d is not 8-byte aligned", bottom)
	}
	for i, f := range []probeField{{208, 8}, {112, 4}, {116, 4}, {190, 2}, {200, 8}} {
		if int(slots[i])%int(f.size) != 0 {
			t.Errorf("field %d (off=%d size=%d): slot %d is misaligned", i, f.offset, f.size, slots[i])
		}
	}

	// Widely separated fields (like sk_msg: sg.size=12, data=640, data_end=648) split into 2 reads.
	insns2, slots2, bottom2 := emitBatchedProbeReads(asm.R6, -160, staticBatchMaxSpan, "exit", []probeField{
		{offset: 640, size: 8},
		{offset: 648, size: 8},
		{offset: 12, size: 4},
	})
	if got := countProbeReads(insns2); got != 2 {
		t.Fatalf("sk_msg-like fields: got %d probe_reads, want 2", got)
	}
	if bottom2%8 != 0 {
		t.Fatalf("bottom2 %d is not 8-byte aligned", bottom2)
	}
	if slots2[0]%8 != 0 || slots2[1]%8 != 0 || slots2[2]%4 != 0 {
		t.Errorf("misaligned slots2: %v", slots2)
	}
}

func TestStaticPrologueBatchedReadCounts(t *testing.T) {
	if _, _, _, err := hook.SkBuffPacketOffsets(); err != nil {
		t.Skipf("kernel BTF not available: %v", err)
	}
	check := func(name string, h *hook.Hook, maxReads int) {
		t.Helper()
		insns, err := h.PacketPrologue()
		if err != nil {
			t.Fatalf("%s PacketPrologue: %v", name, err)
		}
		if got := countProbeReads(insns); got > maxReads {
			t.Errorf("%s: got %d probe_read calls, want <= %d", name, got, maxReads)
		}
	}
	tc, _ := hook.ByName(hook.KindTC)
	check("staticTCHook", staticTCHook(tc, "f"), 1)

	if _, err := hook.NFCtxSkbOffset(); err == nil {
		nf, _ := hook.ByName(hook.KindNetfilter)
		check("staticNFHook", staticNFHook(nf, "f", false), 2)
	}

	sr, _ := hook.ByName(hook.KindSkReuseport)
	check("staticSkReuseportHook", staticSkReuseportHook(sr, false), 2)

	so, _ := hook.ByName(hook.KindSockOps)
	check("staticSockOpsHook", staticSockOpsHook(so), 2)

	sm, _ := hook.ByName(hook.KindSkMsg)
	check("staticSkMsgHook", staticSkMsgHook(sm), 2)

	fd, _ := hook.ByName(hook.KindFlowDissector)
	check("staticFlowDissectorHook(fentry)", staticFlowDissectorHook(fd, false, 0, 0), 3) // 1 ctx + 1 skb + 1 fallback nhoff
	check("staticFlowDissectorHook(fexit)", staticFlowDissectorHook(fd, true, 0, 0), 2)   // 1 ctx + 1 skb
}
