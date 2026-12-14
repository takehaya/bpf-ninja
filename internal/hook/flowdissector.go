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
	PacketPrologue: flowDissectorPacketPrologue,
	Identity:       flowDissectorIdentity,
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
	dataOff, _, _, err := FlowDissectorOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct bpf_flow_dissector offsets via BTF: %w", err)
	}
	return asm.Instructions{asm.LoadMem(dst, asm.R6, int16(dataOff), asm.DWord)}, nil
}

// flowDissectorPacketPrologue reads [ctx->data, ctx->data_end) from
// `struct bpf_flow_dissector` (R6). When ctx->skb is non-NULL, orig_len (R8)
// is loaded from skb->len; otherwise R8 defaults to pkt_len (data_end - data).
// flow_keys->nhoff is deliberately not added because the target program mutates
// it during parsing before fexit.
func flowDissectorPacketPrologue() (asm.Instructions, error) {
	dataOff, dataEndOff, skbOff, err := FlowDissectorOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct bpf_flow_dissector offsets via BTF: %w", err)
	}
	_, lenOff, _, err := SkBuffPacketOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	skipSkb := asm.JEq.Imm(asm.R1, 0, "")
	skipSkb.Offset = 1
	return append(tracingPrelude(),
		asm.LoadMem(asm.R7, asm.R6, int16(dataOff), asm.DWord),    // R7 = ctx->data
		asm.LoadMem(asm.R8, asm.R6, int16(dataEndOff), asm.DWord), // R8 = ctx->data_end
		asm.Mov.Reg(asm.R9, asm.R8),                               // R9 = data_end
		asm.Sub.Reg(asm.R9, asm.R7),                               // R9 = pkt_len = data_end - data
		asm.Mov.Reg(asm.R8, asm.R9),                               // R8 = orig_len (skb == NULL default)
		asm.LoadMem(asm.R1, asm.R6, int16(skbOff), asm.DWord),     // R1 = ctx->skb
		skipSkb,                                                   // if skb == NULL, keep R8 = pkt_len
		asm.LoadMem(asm.R8, asm.R1, int16(lenOff), asm.Word),      // R8 = skb->len
	), nil
}

// FlowDissectorOffsets returns the kernel BTF byte offsets of
// `struct bpf_flow_dissector`'s `data`, `data_end`, and `skb` members.
// Cached at first call, same rationale as SkBuffPacketOffsets.
func FlowDissectorOffsets() (data uint32, dataEnd uint32, skb uint32, err error) {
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
		dataMember, okData := findMember(ctx, "data", 0)
		dataEndMember, okDataEnd := findMember(ctx, "data_end", 0)
		skbMember, okSkb := findMember(ctx, "skb", 0)
		if !okData || !okDataEnd || !okSkb {
			flowDissectorErr = fmt.Errorf("BTF struct bpf_flow_dissector missing data, data_end, or skb member (data=%v data_end=%v skb=%v)", okData, okDataEnd, okSkb)
			return
		}
		flowDissectorDataOff = dataMember.Offset.Bytes()
		flowDissectorDataEndOff = dataEndMember.Offset.Bytes()
		flowDissectorSkbOff = skbMember.Offset.Bytes()
	})
	return flowDissectorDataOff, flowDissectorDataEndOff, flowDissectorSkbOff, flowDissectorErr
}

var (
	flowDissectorOnce       sync.Once
	flowDissectorDataOff    uint32
	flowDissectorDataEndOff uint32
	flowDissectorSkbOff     uint32
	flowDissectorErr        error
)
