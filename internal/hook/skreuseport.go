package hook

import (
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/google/gopacket/layers"
	srhost "github.com/takehaya/bpf-ninja/pkg/kunai/host/skreuseport"
)

var skReuseportHook = &Hook{
	Kind:      KindSkReuseport,
	ProgTypes: []ebpf.ProgramType{ebpf.SkReuseport},
	// fentry/fexit on an SK_REUSEPORT program sees `struct sk_reuseport_kern *`
	// at args[0]. ctx->skb is NULL during SO_REUSEPORT socket migration
	// (reuseport_migrate_sock), so the prologue skips cleanly to "exit".
	// Otherwise skb->data points at the L4 header and skbL3WindowInsns shifts
	// R7 back to skb->head + skb->network_header so filters and pcap-ng see L3.
	PacketPrologue:  skReuseportPacketPrologue,
	PrologueCanExit: true,
	GatedEarlySkip:  skReuseportGatedEarlySkip,
	Identity:        skReuseportIdentity,
	Ident:           IdentSkb,
	EntryCaps:       srhost.EntryCapabilities,
	FexitCaps:       srhost.FexitCapabilities,
	// Mirrors srhost.Actions; consistency is asserted by
	// TestHookActionsMatchHostVocab.
	Actions: []ActionName{
		{Value: 0, Name: "sk-reuseport:SK_DROP"},
		{Value: 1, Name: "sk-reuseport:SK_PASS"},
	},
	LinkType: layers.LinkTypeRaw,
}

// skReuseportIdentity loads ctx->skb from R6 (struct sk_reuseport_kern *).
func skReuseportIdentity(dst asm.Register) (asm.Instructions, error) {
	skbOff, err := SkReuseportSkbOffset()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_reuseport_kern offsets via BTF: %w", err)
	}
	return asm.Instructions{asm.LoadMem(dst, asm.R6, int16(skbOff), asm.DWord)}, nil
}

// skReuseportGatedEarlySkip bails out before gated fentry/fexit touch the
// per-CPU hold map on packetless socket migration callbacks (ctx->skb == NULL
// or skb->len == 0). Both are read-only in BPF_PROG_TYPE_SK_REUSEPORT, so the
// decision is strictly identical at fentry and fexit. Preserves R1; clobbers
// only R2/R3.
func skReuseportGatedEarlySkip() (asm.Instructions, error) {
	skbOff, err := SkReuseportSkbOffset()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_reuseport_kern offsets via BTF: %w", err)
	}
	_, lenOff, _, err := SkBuffPacketOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	return asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord),             // R2 = args[0] (sk_reuseport_kern *)
		asm.LoadMem(asm.R2, asm.R2, int16(skbOff), asm.DWord), // R2 = ctx->skb
		asm.JEq.Imm(asm.R2, 0, "exit"),                        // NULL during reuseport_migrate_sock
		asm.LoadMem(asm.R3, asm.R2, int16(lenOff), asm.Word),  // R3 = skb->len
		asm.JEq.Imm(asm.R3, 0, "exit"),                        // alloc_skb(0) placeholder
	}, nil
}

// skReuseportPacketPrologue reads ctx->skb from struct sk_reuseport_kern (R6),
// skips NULL skb (socket migration), loads the linear sk_buff window, and
// shifts R7/R8/R9 back to the L3 network header when present.
func skReuseportPacketPrologue() (asm.Instructions, error) {
	skbOff, err := SkReuseportSkbOffset()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_reuseport_kern offsets via BTF: %w", err)
	}
	dataOff, lenOff, dataLenOff, err := SkBuffPacketOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	l3Insns, err := skbL3WindowInsns(asm.R1)
	if err != nil {
		return nil, err
	}
	insns := append(tracingPrelude(),
		asm.LoadMem(asm.R1, asm.R6, int16(skbOff), asm.DWord),    // R1 = ctx->skb
		asm.JEq.Imm(asm.R1, 0, "exit"),                           // NULL during reuseport_migrate_sock
		asm.LoadMem(asm.R9, asm.R1, int16(lenOff), asm.Word),     // R9 = skb->len
		asm.JEq.Imm(asm.R9, 0, "exit"),                           // alloc_skb(0) placeholder during packetless migration
		asm.LoadMem(asm.R8, asm.R1, int16(dataLenOff), asm.Word), // R8 = skb->data_len
		asm.Sub.Reg(asm.R9, asm.R8),                              // R9 = linear head length
		asm.LoadMem(asm.R7, asm.R1, int16(dataOff), asm.DWord),   // R7 = skb->data
		asm.Add.Reg(asm.R8, asm.R9),                              // R8 = orig_len = skb->len
	)
	return append(insns, l3Insns...), nil
}

// SkReuseportSkbOffset returns the kernel BTF byte offset of
// `struct sk_reuseport_kern`'s `skb` member. Cached at first call, same
// rationale as SkBuffPacketOffsets.
func SkReuseportSkbOffset() (uint32, error) {
	skReuseportOnce.Do(func() {
		spec, loadErr := btf.LoadKernelSpec()
		if loadErr != nil {
			skReuseportErr = fmt.Errorf("loading kernel BTF: %w", loadErr)
			return
		}
		var ctx *btf.Struct
		if typeErr := spec.TypeByName("sk_reuseport_kern", &ctx); typeErr != nil {
			skReuseportErr = fmt.Errorf("BTF type sk_reuseport_kern not found: %w", typeErr)
			return
		}
		skbM, ok := findMember(ctx, "skb", 0)
		if !ok {
			skReuseportErr = fmt.Errorf("BTF struct sk_reuseport_kern has no skb member")
			return
		}
		skReuseportSkbOff = skbM.Offset.Bytes()
	})
	return skReuseportSkbOff, skReuseportErr
}

var (
	skReuseportOnce   sync.Once
	skReuseportSkbOff uint32
	skReuseportErr    error
)
