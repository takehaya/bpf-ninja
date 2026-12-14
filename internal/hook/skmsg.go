package hook

import (
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/google/gopacket/layers"
	skmsghost "github.com/takehaya/bpf-ninja/pkg/kunai/host/skmsg"
)

var skMsgHook = &Hook{
	Kind:            KindSkMsg,
	ProgTypes:       []ebpf.ProgramType{ebpf.SkMsg},
	PacketPrologue:  skMsgPacketPrologue,
	PrologueCanExit: true,
	Identity:        skMsgIdentity,
	EntryCaps:       skmsghost.EntryCapabilities,
	FexitCaps:       skmsghost.FexitCapabilities,
	// Mirrors skmsghost.Actions; consistency is asserted by
	// TestHookActionsMatchHostVocab.
	Actions: []ActionName{
		{Value: 0, Name: "sk-msg:SK_DROP"},
		{Value: 1, Name: "sk-msg:SK_PASS"},
	},
	LinkType: layers.LinkType(147), // DLT_USER0 (L7 stream payload)
}

// skMsgIdentity uses the struct sk_msg pointer itself (R6 = ctx),
// which is invariant across entry and exit of a single invocation.
func skMsgIdentity(dst asm.Register) (asm.Instructions, error) {
	return asm.Instructions{asm.Mov.Reg(dst, asm.R6)}, nil
}

// skMsgPacketPrologue loads [ctx->data, ctx->data_end) and ctx->sg.size from
// struct sk_msg (R6). When data == data_end (before bpf_msg_pull_data),
// caplen (R9) is 0 while orig_len (R8) still reports msg->sg.size; only
// data > data_end jumps to "exit".
func skMsgPacketPrologue() (asm.Instructions, error) {
	dataOff, dataEndOff, sgSizeOff, err := SkMsgOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_msg offsets via BTF: %w", err)
	}
	return append(tracingPrelude(),
		asm.LoadMem(asm.R7, asm.R6, int16(dataOff), asm.DWord),    // R7 = ctx->data
		asm.LoadMem(asm.R2, asm.R6, int16(dataEndOff), asm.DWord), // R2 = ctx->data_end
		asm.JGT.Reg(asm.R7, asm.R2, "exit"),                       // guard data > data_end
		asm.Mov.Reg(asm.R9, asm.R2),
		asm.Sub.Reg(asm.R9, asm.R7),                               // R9 = caplen (may be 0 before bpf_msg_pull_data)
		asm.LoadMem(asm.R8, asm.R6, int16(sgSizeOff), asm.Word),   // R8 = orig_len = ctx->sg.size
	), nil
}

// SkMsgOffsets returns the kernel BTF byte offsets of `struct sk_msg`'s
// `data`, `data_end`, and `sg.size` members. Cached at first call, same
// rationale as SkBuffPacketOffsets.
func SkMsgOffsets() (data uint32, dataEnd uint32, sgSize uint32, err error) {
	skMsgOnce.Do(func() {
		spec, loadErr := btf.LoadKernelSpec()
		if loadErr != nil {
			skMsgErr = fmt.Errorf("loading kernel BTF: %w", loadErr)
			return
		}
		var ctx *btf.Struct
		if typeErr := spec.TypeByName("sk_msg", &ctx); typeErr != nil {
			skMsgErr = fmt.Errorf("BTF type sk_msg not found: %w", typeErr)
			return
		}
		dataM, okData := findMember(ctx, "data", 0)
		dataEndM, okDataEnd := findMember(ctx, "data_end", 0)
		sgM, okSG := findMember(ctx, "sg", 0)
		var sizeM btf.Member
		var okSize bool
		if okSG {
			sizeM, okSize = findMember(sgM.Type, "size", sgM.Offset)
		}
		if !okData || !okDataEnd || !okSG || !okSize {
			skMsgErr = fmt.Errorf("BTF struct sk_msg missing data, data_end, or sg.size member (data=%v data_end=%v sg=%v size=%v)", okData, okDataEnd, okSG, okSize)
			return
		}
		skMsgDataOff = dataM.Offset.Bytes()
		skMsgDataEndOff = dataEndM.Offset.Bytes()
		skMsgSGSizeOff = sizeM.Offset.Bytes()
	})
	return skMsgDataOff, skMsgDataEndOff, skMsgSGSizeOff, skMsgErr
}

var (
	skMsgOnce       sync.Once
	skMsgDataOff    uint32
	skMsgDataEndOff uint32
	skMsgSGSizeOff  uint32
	skMsgErr        error
)
