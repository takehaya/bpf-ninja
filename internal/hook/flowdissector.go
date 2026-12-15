package hook

import (
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/google/gopacket/layers"
	fdhost "github.com/takehaya/bpf-ninja/pkg/kunai/host/flowdissector"
)

var flowDissectorHook = &Hook{
	Kind:      KindFlowDissector,
	ProgTypes: []ebpf.ProgramType{ebpf.FlowDissector},
	// fentry/fexit on a flow dissector program sees `struct bpf_flow_dissector *`
	// at args[0] (flow_keys, skb, data, data_end). ctx->skb can be NULL on
	// skb-less dissection (eth_get_headlen, XDP, BPF_PROG_TEST_RUN), so the
	// prologue reads [ctx->data, ctx->data_end) directly and only loads skb->len
	// when ctx->skb is non-NULL.
	PacketPrologue:  flowDissectorPacketPrologue,
	PrologueCanExit: true,
	Identity:        flowDissectorIdentity,
	EntryCaps:      fdhost.EntryCapabilities,
	FexitCaps:      fdhost.FexitCapabilities,
	// Mirrors fdhost.Actions; consistency is asserted by
	// TestHookActionsMatchHostVocab.
	Actions: []ActionName{
		{Value: 0, Name: "flow-dissector:BPF_OK"},
		{Value: 2, Name: "flow-dissector:BPF_DROP"},
		{Value: 129, Name: "flow-dissector:BPF_FLOW_DISSECTOR_CONTINUE"},
	},
	LinkType: layers.LinkTypeRaw,
}

// flowDissectorIdentity loads ctx->data from R6 (struct bpf_flow_dissector *).
// ctx->data is invariant between entry and exit even when ctx->skb is NULL.
func flowDissectorIdentity(dst asm.Register) (asm.Instructions, error) {
	fd, err := FlowDissectorOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct bpf_flow_dissector offsets via BTF: %w", err)
	}
	return asm.Instructions{asm.LoadMem(dst, asm.R6, int16(fd.Data), asm.DWord)}, nil
}

// FlowDissectorStageHook returns a clone of h whose PacketPrologue normalizes
// [ctx->data, ctx->data_end) to the validated L3 start and stashes/consumes
// the entry L3 offset across fentry/fexit via nhoffFD[slot].
func FlowDissectorStageHook(h *Hook, isFexit bool, nhoffFD int, slot uint32) *Hook {
	clone := *h
	clone.PacketPrologue = func() (asm.Instructions, error) {
		return flowDissectorPrologue(isFexit, nhoffFD, slot)
	}
	return &clone
}

// flowDissectorPacketPrologue is the default (fentry, no stash map) prologue
// used by --dump-asm and entry-only captures.
func flowDissectorPacketPrologue() (asm.Instructions, error) {
	return flowDissectorPrologue(false, 0, 0)
}

// flowDissectorPrologue reads [ctx->data, ctx->data_end) from
// `struct bpf_flow_dissector` (R6), normalizes R7/R9/R8 to the validated L3
// start, and (when nhoffFD > 0) stashes the entry L3 offset in nhoffFD[slot]
// at fentry and consumes it at fexit so mutated flow_keys->nhoff is never read.
func flowDissectorPrologue(isFexit bool, nhoffFD int, slot uint32) (asm.Instructions, error) {
	fd, err := FlowDissectorOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct bpf_flow_dissector offsets via BTF: %w", err)
	}
	_, lenOff, _, err := SkBuffPacketOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	headOff, netHdrOff, err := SkBuffL3Offsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff L3 offsets via BTF: %w", err)
	}

	insns := append(tracingPrelude(),
		asm.LoadMem(asm.R7, asm.R6, int16(fd.Data), asm.DWord),    // R7 = data = ctx->data
		asm.LoadMem(asm.R2, asm.R6, int16(fd.DataEnd), asm.DWord), // R2 = data_end = ctx->data_end
		asm.JGT.Reg(asm.R7, asm.R2, "exit"),                       // if data > data_end: exit
		asm.Mov.Reg(asm.R9, asm.R2),                               // R9 = data_end
		asm.Sub.Reg(asm.R9, asm.R7),                               // R9 = pkt_len = data_end - data
		asm.Mov.Reg(asm.R8, asm.R9),                               // R8 = orig_len (skb == NULL default)
		asm.LoadMem(asm.R1, asm.R6, int16(fd.Skb), asm.DWord),     // R1 = ctx->skb
		asm.JEq.Imm(asm.R1, 0, "__skip_skb_len"),
		asm.LoadMem(asm.R8, asm.R1, int16(lenOff), asm.Word), // R8 = skb->len
	)
	patchRelJumps(insns, "__skip_skb_len", len(insns))

	if !isFexit {
		if nhoffFD > 0 {
			insns = append(insns,
				asm.StoreImm(asm.R10, -160, int64(slot), asm.Word),
				asm.LoadMapPtr(asm.R1, nhoffFD),
				asm.Mov.Reg(asm.R2, asm.R10),
				asm.Add.Imm(asm.R2, -160),
				asm.FnMapLookupElem.Call(),
				asm.Mov.Reg(asm.R5, asm.R0), // R5 = slotPtr (may be NULL)
				asm.JEq.Imm(asm.R5, 0, "__skip_clear"),
				asm.StoreImm(asm.R5, 12, 0, asm.Word), // clear valid before any early exit
			)
			patchRelJumps(insns, "__skip_clear", len(insns))
		}
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R6, int16(fd.Skb), asm.DWord),
			asm.JEq.Imm(asm.R1, 0, "__fk_fallback"),
			asm.LoadMem(asm.R2, asm.R1, int16(netHdrOff), asm.Half),
			asm.JEq.Imm(asm.R2, 0xffff, "__fk_fallback"),
			asm.LoadMem(asm.R3, asm.R1, int16(headOff), asm.DWord),
			asm.Add.Reg(asm.R3, asm.R2),
			asm.JLT.Reg(asm.R3, asm.R7, "__fk_fallback"),
			asm.LoadMem(asm.R4, asm.R6, int16(fd.DataEnd), asm.DWord),
			asm.JGT.Reg(asm.R3, asm.R4, "__fk_fallback"),
			asm.Mov.Reg(asm.R1, asm.R3),
			asm.Sub.Reg(asm.R1, asm.R7),
			asm.Ja.Label("__validate"),
		)
		patchRelJumps(insns, "__fk_fallback", len(insns))
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R6, int16(fd.FlowKeys), asm.DWord),
			asm.JEq.Imm(asm.R1, 0, "exit"),
			asm.LoadMem(asm.R1, asm.R1, int16(fd.Nhoff), asm.Half),
		)
		patchRelJumps(insns, "__validate", len(insns))
		insns = append(insns, asm.JGT.Reg(asm.R1, asm.R9, "exit"))
		if nhoffFD > 0 {
			insns = append(insns,
				asm.JEq.Imm(asm.R5, 0, "__skip_stash"),
				asm.StoreMem(asm.R5, 0, asm.R6, asm.DWord),
				asm.StoreMem(asm.R5, 8, asm.R1, asm.Word),
				asm.StoreImm(asm.R5, 12, 1, asm.Word),
			)
			patchRelJumps(insns, "__skip_stash", len(insns))
		}
	} else {
		if nhoffFD > 0 {
			insns = append(insns,
				asm.StoreImm(asm.R10, -160, int64(slot), asm.Word),
				asm.LoadMapPtr(asm.R1, nhoffFD),
				asm.Mov.Reg(asm.R2, asm.R10),
				asm.Add.Imm(asm.R2, -160),
				asm.FnMapLookupElem.Call(),
				asm.JEq.Imm(asm.R0, 0, "__fexit_fallback"),
				asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
				asm.JNE.Reg(asm.R1, asm.R6, "__fexit_fallback"),
				asm.LoadMem(asm.R2, asm.R0, 12, asm.Word),
				asm.StoreImm(asm.R0, 12, 0, asm.Word),
				asm.JNE.Imm(asm.R2, 1, "__fexit_fallback"),
				asm.LoadMem(asm.R1, asm.R0, 8, asm.Word),
				asm.JGT.Reg(asm.R1, asm.R9, "exit"),
				asm.Ja.Label("__apply"),
			)
			patchRelJumps(insns, "__fexit_fallback", len(insns))
		}
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R6, int16(fd.Skb), asm.DWord),
			asm.JEq.Imm(asm.R1, 0, "exit"),
			asm.LoadMem(asm.R2, asm.R1, int16(netHdrOff), asm.Half),
			asm.JEq.Imm(asm.R2, 0xffff, "exit"),
			asm.LoadMem(asm.R3, asm.R1, int16(headOff), asm.DWord),
			asm.Add.Reg(asm.R3, asm.R2),
			asm.JLT.Reg(asm.R3, asm.R7, "exit"),
			asm.LoadMem(asm.R4, asm.R6, int16(fd.DataEnd), asm.DWord),
			asm.JGT.Reg(asm.R3, asm.R4, "exit"),
			asm.Mov.Reg(asm.R1, asm.R3),
			asm.Sub.Reg(asm.R1, asm.R7),
			asm.JGT.Reg(asm.R1, asm.R9, "exit"),
		)
		patchRelJumps(insns, "__apply", len(insns))
	}

	// Shared apply tail: R1 = validated l3_off <= R9.
	insns = append(insns,
		asm.Add.Reg(asm.R7, asm.R1),
		asm.Sub.Reg(asm.R9, asm.R1),
		asm.JLT.Reg(asm.R8, asm.R1, "__clamp_orig"),
		asm.Sub.Reg(asm.R8, asm.R1),
		asm.Ja.Label("__apply_done"),
	)
	patchRelJumps(insns, "__clamp_orig", len(insns))
	insns = append(insns, asm.Mov.Reg(asm.R8, asm.R9))
	patchRelJumps(insns, "__apply_done", len(insns))
	return insns, nil
}

// patchRelJumps replaces every jump referencing label with a raw BPF relative
// offset to targetIdx (counting LDDW instructions as 2 slots), leaving no
// internal named symbols in the returned prologue.
func patchRelJumps(insns asm.Instructions, label string, targetIdx int) {
	slots := make([]int, len(insns)+1)
	for i, ins := range insns {
		w := 1
		if ins.OpCode == asm.LoadImmOp(asm.DWord) {
			w = 2
		}
		slots[i+1] = slots[i] + w
	}
	for i := range insns {
		if insns[i].Reference() == label {
			insns[i] = insns[i].WithReference("")
			insns[i].Offset = int16(slots[targetIdx] - slots[i+1])
		}
	}
}

// FlowDissectorLayout holds the kernel BTF byte offsets needed by the
// flow-dissector tracing prologues.
type FlowDissectorLayout struct {
	Data     uint32 // struct bpf_flow_dissector.data
	DataEnd  uint32 // struct bpf_flow_dissector.data_end
	Skb      uint32 // struct bpf_flow_dissector.skb
	FlowKeys uint32 // struct bpf_flow_dissector.flow_keys
	Nhoff    uint32 // struct bpf_flow_keys.nhoff
}

// FlowDissectorOffsets returns the kernel BTF byte offsets of
// `struct bpf_flow_dissector` and `struct bpf_flow_keys.nhoff`.
// Cached at first call, same rationale as SkBuffPacketOffsets.
func FlowDissectorOffsets() (FlowDissectorLayout, error) {
	flowDissectorOnce.Do(func() {
		spec, loadErr := btf.LoadKernelSpec()
		if loadErr != nil {
			flowDissectorErr = fmt.Errorf("loading kernel BTF: %w", loadErr)
			return
		}
		var ctx *btf.Struct
		if typeErr := spec.TypeByName("bpf_flow_dissector", &ctx); typeErr != nil {
			flowDissectorErr = fmt.Errorf("BTF type bpf_flow_dissector not found: %w", typeErr)
			return
		}
		dataM, okData := findMember(ctx, "data", 0)
		dataEndM, okDataEnd := findMember(ctx, "data_end", 0)
		skbM, okSkb := findMember(ctx, "skb", 0)
		fkM, okFK := findMember(ctx, "flow_keys", 0)
		if !okData || !okDataEnd || !okSkb || !okFK {
			flowDissectorErr = fmt.Errorf("BTF struct bpf_flow_dissector missing member (data=%v data_end=%v skb=%v flow_keys=%v)", okData, okDataEnd, okSkb, okFK)
			return
		}
		var fk *btf.Struct
		if typeErr := spec.TypeByName("bpf_flow_keys", &fk); typeErr != nil {
			flowDissectorErr = fmt.Errorf("BTF type bpf_flow_keys not found: %w", typeErr)
			return
		}
		nhoffM, okNhoff := findMember(fk, "nhoff", 0)
		if !okNhoff {
			flowDissectorErr = fmt.Errorf("BTF struct bpf_flow_keys missing nhoff member")
			return
		}
		flowDissectorLayout = FlowDissectorLayout{
			Data:     dataM.Offset.Bytes(),
			DataEnd:  dataEndM.Offset.Bytes(),
			Skb:      skbM.Offset.Bytes(),
			FlowKeys: fkM.Offset.Bytes(),
			Nhoff:    nhoffM.Offset.Bytes(),
		}
	})
	return flowDissectorLayout, flowDissectorErr
}

var (
	flowDissectorOnce   sync.Once
	flowDissectorLayout FlowDissectorLayout
	flowDissectorErr    error
)
