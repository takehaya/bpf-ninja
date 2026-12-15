package hook

import (
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/google/gopacket/layers"
	sohost "github.com/takehaya/bpf-ninja/pkg/kunai/host/sockops"
)

var sockOpsHook = &Hook{
	Kind:      KindSockOps,
	ProgTypes: []ebpf.ProgramType{ebpf.SockOps},
	// fentry/fexit on a SOCK_OPS program sees `struct bpf_sock_ops_kern *` at
	// args[0]. Many callbacks (STATE_CB, RTT_CB, etc.) carry neither ctx->skb
	// nor ctx->syn_skb, so the prologue skips them cleanly to "exit".
	// Packet-carrying callbacks have skb->data at the L4 TCP header, and
	// skbL3WindowInsns shifts R7 back to skb->head + skb->network_header.
	PacketPrologue:        sockOpsPacketPrologue,
	PrologueCanExit:       true,
	GatedEarlySkip:        sockOpsGatedEarlySkip,
	Identity:              sockOpsIdentity,
	EntryCaps:             sohost.EntryCapabilities,
	FexitCaps:             sohost.FexitCapabilities,
	CollapseNonZeroAction: true,
	// Mirrors sohost.Actions; consistency is asserted by
	// TestHookActionsMatchHostVocab.
	Actions: []ActionName{
		{Value: 0, Name: "sock-ops:SOCK_OPS_ZERO"},
		{Value: 1, Name: "sock-ops:SOCK_OPS_NONZERO"},
	},
	LinkType: layers.LinkTypeRaw,
}

const (
	// SockOpsHdrOptLenCB and SockOpsWriteHdrOptCB are pre-IP TX callbacks
	// invoked from tcp_transmit_skb before the IP layer sets skb->network_header.
	SockOpsHdrOptLenCB   = 14 // BPF_SOCK_OPS_HDR_OPT_LEN_CB
	SockOpsWriteHdrOptCB = 15 // BPF_SOCK_OPS_WRITE_HDR_OPT_CB
)

// sockOpsIdentity uses the bpf_sock_ops_kern pointer itself (R6 = ctx),
// which is invariant across entry and exit of a single callback invocation.
func sockOpsIdentity(dst asm.Register) (asm.Instructions, error) {
	return asm.Instructions{asm.Mov.Reg(dst, asm.R6)}, nil
}

// sockOpsGatedEarlySkip bails out before gated fentry/fexit touch the per-CPU
// hold map on packetless callbacks (pre-IP TX HDR_OPT_LEN_CB/WRITE_HDR_OPT_CB,
// or callbacks where both ctx->skb and ctx->syn_skb are NULL). All three fields
// are kernel-internal/read-only in BPF_PROG_TYPE_SOCK_OPS, so the decision is
// strictly identical at fentry and fexit. Preserves R1; clobbers only R2/R3.
func sockOpsGatedEarlySkip() (asm.Instructions, error) {
	opOff, skbOff, synSkbOff, err := SockOpsOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct bpf_sock_ops_kern offsets via BTF: %w", err)
	}
	haveSkb := asm.JNE.Imm(asm.R3, 0, "")
	haveSkb.Offset = 2 // skip syn_skb fallback load + NULL check
	return asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord),                 // R2 = args[0] (bpf_sock_ops_kern *)
		asm.LoadMem(asm.R3, asm.R2, int16(opOff), asm.Byte),       // R3 = ctx->op
		asm.JEq.Imm(asm.R3, SockOpsHdrOptLenCB, "exit"),           // pre-IP TX callback
		asm.JEq.Imm(asm.R3, SockOpsWriteHdrOptCB, "exit"),         // pre-IP TX callback
		asm.LoadMem(asm.R3, asm.R2, int16(skbOff), asm.DWord),     // R3 = ctx->skb
		haveSkb,                                                   // non-NULL ctx->skb -> continue
		asm.LoadMem(asm.R3, asm.R2, int16(synSkbOff), asm.DWord),  // R3 = ctx->syn_skb
		asm.JEq.Imm(asm.R3, 0, "exit"),                            // packetless callback
	}, nil
}

// sockOpsPacketPrologue skips pre-IP TX callbacks (HDR_OPT_LEN_CB and
// WRITE_HDR_OPT_CB), reads ctx->skb (falling back to ctx->syn_skb) from
// struct bpf_sock_ops_kern (R6), skips NULL or zero-length skbs, loads the
// linear sk_buff window, and shifts R7/R8/R9 back to the L3 network header.
func sockOpsPacketPrologue() (asm.Instructions, error) {
	opOff, skbOff, synSkbOff, err := SockOpsOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct bpf_sock_ops_kern offsets via BTF: %w", err)
	}
	dataOff, lenOff, dataLenOff, err := SkBuffPacketOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	l3Insns, err := skbL3WindowInsns(asm.R1)
	if err != nil {
		return nil, err
	}
	haveSkb := asm.JNE.Imm(asm.R1, 0, "")
	haveSkb.Offset = 2 // skip syn_skb fallback load + NULL check
	insns := append(tracingPrelude(),
		asm.LoadMem(asm.R2, asm.R6, int16(opOff), asm.Byte), // R2 = ctx->op (u8)
		asm.JEq.Imm(asm.R2, SockOpsHdrOptLenCB, "exit"),
		asm.JEq.Imm(asm.R2, SockOpsWriteHdrOptCB, "exit"),
		asm.LoadMem(asm.R1, asm.R6, int16(skbOff), asm.DWord), // R1 = ctx->skb
		haveSkb,
		asm.LoadMem(asm.R1, asm.R6, int16(synSkbOff), asm.DWord), // R1 = ctx->syn_skb
		asm.JEq.Imm(asm.R1, 0, "exit"),                           // packetless callback
		asm.LoadMem(asm.R9, asm.R1, int16(lenOff), asm.Word),     // R9 = skb->len
		asm.JEq.Imm(asm.R9, 0, "exit"),                           // zero-length skb
		asm.LoadMem(asm.R8, asm.R1, int16(dataLenOff), asm.Word), // R8 = skb->data_len
		asm.Sub.Reg(asm.R9, asm.R8),                              // R9 = linear head length
		asm.LoadMem(asm.R7, asm.R1, int16(dataOff), asm.DWord),   // R7 = skb->data
		asm.Add.Reg(asm.R8, asm.R9),                              // R8 = orig_len = skb->len
	)
	return append(insns, l3Insns...), nil
}

// SockOpsOffsets returns the kernel BTF byte offsets of
// `struct bpf_sock_ops_kern`'s `op`, `skb`, and `syn_skb` members. Cached at
// first call, same rationale as SkBuffPacketOffsets.
func SockOpsOffsets() (op uint32, skb uint32, synSkb uint32, err error) {
	sockOpsOnce.Do(func() {
		spec, loadErr := btf.LoadKernelSpec()
		if loadErr != nil {
			sockOpsErr = fmt.Errorf("loading kernel BTF: %w", loadErr)
			return
		}
		var ctx *btf.Struct
		if typeErr := spec.TypeByName("bpf_sock_ops_kern", &ctx); typeErr != nil {
			sockOpsErr = fmt.Errorf("BTF type bpf_sock_ops_kern not found: %w", typeErr)
			return
		}
		opM, okOp := findMember(ctx, "op", 0)
		skbM, okSkb := findMember(ctx, "skb", 0)
		synM, okSyn := findMember(ctx, "syn_skb", 0)
		if !okOp || !okSkb || !okSyn {
			sockOpsErr = fmt.Errorf("BTF struct bpf_sock_ops_kern missing op, skb, or syn_skb member (op=%v skb=%v syn_skb=%v)", okOp, okSkb, okSyn)
			return
		}
		sockOpsOpOff = opM.Offset.Bytes()
		sockOpsSkbOff = skbM.Offset.Bytes()
		sockOpsSynSkbOff = synM.Offset.Bytes()
	})
	return sockOpsOpOff, sockOpsSkbOff, sockOpsSynSkbOff, sockOpsErr
}

var (
	sockOpsOnce      sync.Once
	sockOpsOpOff     uint32
	sockOpsSkbOff    uint32
	sockOpsSynSkbOff uint32
	sockOpsErr       error
)
