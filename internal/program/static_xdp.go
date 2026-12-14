package program

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/hook"
)

// staticNeedsProbeRead checks the actual target instead of a kernel version:
// on 6.1, btf_check_subprog_arg_match can mark static hooks with non-ctx pointer
// arguments unreliable; bpf_check_attach_target then discards their prototype.
// args[0] becomes SCALAR_VALUE, so h's first ctx load (xdp_buff or sk_buff) is
// rejected with "R6 invalid mem access 'scalar'". Reproduced for XDP on matrix
// kernels 6.1, 6.6, 6.12, 6.15, 6.18, 7.0, 7.1, 7.2 and 7.3-rc4, while static
// ctx-only helpers accept direct loads on all of them. This is target
// dependent, so a tiny, unattached load probe preserves working targets'
// existing codegen and handles backports without guessing a version boundary.
// Other errors propagate.
func staticNeedsProbeRead(h *hook.Hook, target *ebpf.Program, name string, attachType ebpf.AttachType, availability attach.FuncAvailability) (bool, error) {
	if availability.Unavailable() {
		return false, fmt.Errorf("function %q: %s", name, availability.Explain())
	}
	insns, err := h.PacketPrologue()
	if err != nil {
		return false, err
	}
	insns = append(insns, asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"), asm.Return())
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.Tracing, AttachType: attachType, AttachTo: name,
		AttachTarget: target, Instructions: insns, License: "GPL",
	})
	if err == nil {
		return false, p.Close()
	}
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) && strings.Contains(strings.Join(ve.Log, "\n"), "R6 invalid mem access 'scalar'") {
		return true, nil
	}
	return false, tracingLoadError("direct context probe", name, availability, err)
}

// Read the same xdp_buff layout as hook.xdpPacketPrologue through the fault-
// handled helper. The temporary stack is dead before set/packet filtering.
func staticXDPHook(h *hook.Hook, isFexit bool) *hook.Hook {
	clone := *h
	clone.PacketPrologue = func() (asm.Instructions, error) {
		return asm.Instructions{
			asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
			asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
			asm.Mov.Reg(asm.R3, asm.R6),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -160),
			asm.Mov.Imm(asm.R2, 16), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord),
			asm.LoadMem(asm.R8, asm.R10, -152, asm.DWord),
			asm.Mov.Reg(asm.R9, asm.R8), asm.Sub.Reg(asm.R9, asm.R7),
			asm.Mov.Reg(asm.R8, asm.R9), // R8 = orig_len, as in hook.xdpPacketPrologue
		}, nil
	}
	clone.Identity = probeReadIdentity(isFexit, 24)
	return &clone
}

// probeReadIdentity reads the 8-byte pointer at R6+off, the identity a
// static hook's ctx leads to (xdp_buff.data_hard_start, bpf_nf_ctx.skb), through the
// fault-handled helper.
func probeReadIdentity(isFexit bool, off int32) func(asm.Register) (asm.Instructions, error) {
	return func(dst asm.Register) (asm.Instructions, error) {
		// Gated exit keeps its expected identity in R2. At entry R2 may
		// be uninitialized after ktime_get_ns, and must not be spilled.
		insns := asm.Instructions{asm.StoreMem(asm.R10, -136, asm.R0, asm.DWord)}
		if isFexit {
			insns = append(insns, asm.StoreMem(asm.R10, -144, asm.R2, asm.DWord))
		}
		insns = append(insns,
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, off),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, argMemberTmp),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R0, asm.R10, -136, asm.DWord),
		)
		if isFexit {
			insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -144, asm.DWord))
		}
		return append(insns, asm.LoadMem(dst, asm.R10, argMemberTmp, asm.DWord)), nil
	}
}

// staticTCHook reads the sk_buff fields hook.skbPacketPrologue loads through
// the fault-handled helper, for tc and cgroup_skb; skbIdentity is a register move and stays valid.
// The temporary stack is dead before arg/set/packet filtering.
func staticTCHook(h *hook.Hook, name string) *hook.Hook {
	clone := *h
	clone.PacketPrologue = func() (asm.Instructions, error) { return staticSkbPrologue(nil) }
	// The tag loader reads sk_buff directly; only a wire-frame filter calls it.
	if h.OuterVlanTag != nil {
		clone.OuterVlanTag = func() (asm.Instructions, error) {
			return nil, fmt.Errorf("--tc-vlan-reinsert is not supported at static tc function %q, whose context is read with bpf_probe_read_kernel; omit the flag or capture at a global function", name)
		}
	}
	return &clone
}

// staticNFHook is staticTCHook for netfilter: it first reads bpf_nf_ctx.skb,
// as hook.nfPacketPrologue does, and its identity is that skb pointer.
func staticNFHook(h *hook.Hook, name string, isFexit bool) *hook.Hook {
	clone := staticTCHook(h, name)
	clone.PacketPrologue = func() (asm.Instructions, error) {
		skb, err := hook.NFCtxSkbOffset()
		if err != nil {
			return nil, fmt.Errorf("resolving struct bpf_nf_ctx offsets via BTF: %w", err)
		}
		return staticSkbPrologue(&skb)
	}
	clone.Identity = func(dst asm.Register) (asm.Instructions, error) {
		skb, err := hook.NFCtxSkbOffset()
		if err != nil {
			return nil, fmt.Errorf("resolving struct bpf_nf_ctx offsets via BTF: %w", err)
		}
		return probeReadIdentity(isFexit, int32(skb))(dst)
	}
	return clone
}

// staticSkbPrologue loads R6 = ctx and reads the sk_buff fields with
// bpf_probe_read_kernel. The sk_buff is the ctx itself, or, with ctxSkb set,
// the pointer at that ctx offset, held in R7 until the fields are read.
func staticSkbPrologue(ctxSkb *uint32) (asm.Instructions, error) {
	data, length, dataLen, err := hook.SkBuffPacketOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	insns := asm.Instructions{
		asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
		asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
	}
	skb := asm.R6
	if ctxSkb != nil {
		skb = asm.R7
		insns = append(insns,
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(*ctxSkb)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -160),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord),
		)
	}
	for _, field := range []struct {
		offset uint32
		slot   int32
		size   int32
	}{{data, -160, 8}, {length, -152, 4}, {dataLen, -148, 4}} {
		insns = append(insns,
			asm.Mov.Reg(asm.R3, skb), asm.Add.Imm(asm.R3, int32(field.offset)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, field.slot),
			asm.Mov.Imm(asm.R2, field.size), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
		)
	}
	return append(insns,
		asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord),
		asm.LoadMem(asm.R9, asm.R10, -152, asm.Word),
		asm.LoadMem(asm.R8, asm.R10, -148, asm.Word),
		asm.Sub.Reg(asm.R9, asm.R8), // only the linear head, as in skbPacketPrologue
		asm.Add.Reg(asm.R8, asm.R9), // R8 = orig_len = skb->len
	), nil
}

// staticSkReuseportHook reads struct sk_reuseport_kern.skb, guards skb == NULL
// (socket migration), reads sk_buff fields, and applies the backward L3 window
// shift via bpf_probe_read_kernel for static subprograms whose R6 is a scalar.
func staticSkReuseportHook(h *hook.Hook, isFexit bool) *hook.Hook {
	clone := *h
	clone.PacketPrologue = func() (asm.Instructions, error) {
		skbOff, err := hook.SkReuseportSkbOffset()
		if err != nil {
			return nil, fmt.Errorf("resolving struct sk_reuseport_kern offsets via BTF: %w", err)
		}
		dataOff, lenOff, dataLenOff, err := hook.SkBuffPacketOffsets()
		if err != nil {
			return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
		}
		headOff, netHdrOff, err := hook.SkBuffL3Offsets()
		if err != nil {
			return nil, fmt.Errorf("resolving struct sk_buff L3 offsets via BTF: %w", err)
		}
		insns := asm.Instructions{
			asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
			asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(skbOff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -168),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R7, asm.R10, -168, asm.DWord), // R7 = ctx->skb
			asm.JEq.Imm(asm.R7, 0, "exit"),                // NULL during reuseport_migrate_sock
		}
		for _, field := range []struct {
			offset uint32
			slot   int32
			size   int32
		}{
			{dataOff, -160, 8},
			{lenOff, -152, 4},
			{dataLenOff, -148, 4},
			{headOff, -176, 8},
			{netHdrOff, -184, 2},
		} {
			insns = append(insns,
				asm.Mov.Reg(asm.R3, asm.R7), asm.Add.Imm(asm.R3, int32(field.offset)),
				asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, field.slot),
				asm.Mov.Imm(asm.R2, field.size), asm.FnProbeReadKernel.Call(),
				asm.JNE.Imm(asm.R0, 0, "exit"),
			)
		}
		insns = append(insns,
			asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord), // R7 = skb->data
			asm.LoadMem(asm.R9, asm.R10, -152, asm.Word),  // R9 = skb->len
			asm.JEq.Imm(asm.R9, 0, "exit"),                // alloc_skb(0) placeholder during packetless migration
			asm.LoadMem(asm.R8, asm.R10, -148, asm.Word),  // R8 = skb->data_len
			asm.Sub.Reg(asm.R9, asm.R8),                   // R9 = linear head length
			asm.Add.Reg(asm.R8, asm.R9),                   // R8 = orig_len = skb->len
			asm.LoadMem(asm.R2, asm.R10, -184, asm.Half),  // R2 = skb->network_header
			asm.JEq.Imm(asm.R2, 0xffff, "exit"),
			asm.LoadMem(asm.R3, asm.R10, -176, asm.DWord), // R3 = skb->head
			asm.Add.Reg(asm.R3, asm.R2),                   // R3 = net_ptr = head + network_header
			asm.JGT.Reg(asm.R3, asm.R7, "exit"),
			asm.Mov.Reg(asm.R2, asm.R7),
			asm.Sub.Reg(asm.R2, asm.R3), // R2 = delta = data - net_ptr
			asm.JGT.Imm(asm.R2, 512, "exit"),
			asm.Mov.Reg(asm.R7, asm.R3),
			asm.Add.Reg(asm.R9, asm.R2),
			asm.Add.Reg(asm.R8, asm.R2),
		)
		return insns, nil
	}
	clone.Identity = func(dst asm.Register) (asm.Instructions, error) {
		skbOff, err := hook.SkReuseportSkbOffset()
		if err != nil {
			return nil, fmt.Errorf("resolving struct sk_reuseport_kern offsets via BTF: %w", err)
		}
		return probeReadIdentity(isFexit, int32(skbOff))(dst)
	}
	return &clone
}

// staticSockOpsHook skips pre-IP TX callbacks (HDR_OPT_LEN_CB and
// WRITE_HDR_OPT_CB), reads struct bpf_sock_ops_kern.skb (falling back to
// syn_skb), guards NULL and zero-length skbs, reads sk_buff fields, and applies
// the backward L3 window shift via bpf_probe_read_kernel for static subprograms
// whose R6 is a scalar. Identity stays the R6 ctx pointer (Mov.Reg(dst, R6)).
func staticSockOpsHook(h *hook.Hook) *hook.Hook {
	clone := *h
	clone.PacketPrologue = func() (asm.Instructions, error) {
		opOff, skbOff, synSkbOff, err := hook.SockOpsOffsets()
		if err != nil {
			return nil, fmt.Errorf("resolving struct bpf_sock_ops_kern offsets via BTF: %w", err)
		}
		dataOff, lenOff, dataLenOff, err := hook.SkBuffPacketOffsets()
		if err != nil {
			return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
		}
		headOff, netHdrOff, err := hook.SkBuffL3Offsets()
		if err != nil {
			return nil, fmt.Errorf("resolving struct sk_buff L3 offsets via BTF: %w", err)
		}
		haveSkb := asm.JNE.Imm(asm.R7, 0, "")
		haveSkb.Offset = 9 // skip syn_skb probe_read (7 insns) + LoadMem + JEq 0
		insns := asm.Instructions{
			asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
			asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(opOff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -168),
			asm.Mov.Imm(asm.R2, 1), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R2, asm.R10, -168, asm.Byte), // R2 = ctx->op (u8)
			asm.JEq.Imm(asm.R2, hook.SockOpsHdrOptLenCB, "exit"),
			asm.JEq.Imm(asm.R2, hook.SockOpsWriteHdrOptCB, "exit"),
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(skbOff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -168),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R7, asm.R10, -168, asm.DWord), // R7 = ctx->skb
			haveSkb,
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(synSkbOff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -168),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R7, asm.R10, -168, asm.DWord), // R7 = ctx->syn_skb
			asm.JEq.Imm(asm.R7, 0, "exit"),                // packetless callback
		}
		for _, field := range []struct {
			offset uint32
			slot   int32
			size   int32
		}{
			{dataOff, -160, 8},
			{lenOff, -152, 4},
			{dataLenOff, -148, 4},
			{headOff, -176, 8},
			{netHdrOff, -184, 2},
		} {
			insns = append(insns,
				asm.Mov.Reg(asm.R3, asm.R7), asm.Add.Imm(asm.R3, int32(field.offset)),
				asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, field.slot),
				asm.Mov.Imm(asm.R2, field.size), asm.FnProbeReadKernel.Call(),
				asm.JNE.Imm(asm.R0, 0, "exit"),
			)
		}
		insns = append(insns,
			asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord), // R7 = skb->data
			asm.LoadMem(asm.R9, asm.R10, -152, asm.Word),  // R9 = skb->len
			asm.JEq.Imm(asm.R9, 0, "exit"),                // zero-length skb
			asm.LoadMem(asm.R8, asm.R10, -148, asm.Word),  // R8 = skb->data_len
			asm.Sub.Reg(asm.R9, asm.R8),                   // R9 = linear head length
			asm.Add.Reg(asm.R8, asm.R9),                   // R8 = orig_len = skb->len
			asm.LoadMem(asm.R2, asm.R10, -184, asm.Half),  // R2 = skb->network_header
			asm.JEq.Imm(asm.R2, 0xffff, "exit"),
			asm.LoadMem(asm.R3, asm.R10, -176, asm.DWord), // R3 = skb->head
			asm.Add.Reg(asm.R3, asm.R2),                   // R3 = net_ptr = head + network_header
			asm.JGT.Reg(asm.R3, asm.R7, "exit"),
			asm.Mov.Reg(asm.R2, asm.R7),
			asm.Sub.Reg(asm.R2, asm.R3), // R2 = delta = data - net_ptr
			asm.JGT.Imm(asm.R2, 512, "exit"),
			asm.Mov.Reg(asm.R7, asm.R3),
			asm.Add.Reg(asm.R9, asm.R2),
			asm.Add.Reg(asm.R8, asm.R2),
		)
		return insns, nil
	}
	return &clone
}

// staticSkMsgHook reads struct sk_msg's data, data_end, and sg.size fields
// via bpf_probe_read_kernel for static subprograms whose R6 is a scalar.
// Identity stays the R6 ctx pointer (Mov.Reg(dst, R6)).
func staticSkMsgHook(h *hook.Hook) *hook.Hook {
	clone := *h
	clone.PacketPrologue = func() (asm.Instructions, error) {
		dataOff, dataEndOff, sgSizeOff, err := hook.SkMsgOffsets()
		if err != nil {
			return nil, fmt.Errorf("resolving struct sk_msg offsets via BTF: %w", err)
		}
		insns := asm.Instructions{
			asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
			asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
		}
		for _, field := range []struct {
			offset uint32
			slot   int32
			size   int32
		}{
			{dataOff, -160, 8},
			{dataEndOff, -152, 8},
			{sgSizeOff, -144, 4},
		} {
			insns = append(insns,
				asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(field.offset)),
				asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, field.slot),
				asm.Mov.Imm(asm.R2, field.size), asm.FnProbeReadKernel.Call(),
				asm.JNE.Imm(asm.R0, 0, "exit"),
			)
		}
		insns = append(insns,
			asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord), // R7 = ctx->data
			asm.LoadMem(asm.R2, asm.R10, -152, asm.DWord), // R2 = ctx->data_end
			asm.JGT.Reg(asm.R7, asm.R2, "exit"),           // guard data > data_end
			asm.Mov.Reg(asm.R9, asm.R2),
			asm.Sub.Reg(asm.R9, asm.R7),                   // R9 = caplen (may be 0)
			asm.LoadMem(asm.R8, asm.R10, -144, asm.Word),  // R8 = orig_len = ctx->sg.size
		)
		return insns, nil
	}
	return &clone
}

// staticFlowDissectorHook reads [ctx->data, ctx->data_end), nullable
// ctx->skb, and flow_keys->nhoff from struct bpf_flow_dissector through
// bpf_probe_read_kernel, matching hook.FlowDissectorStageHook.
func staticFlowDissectorHook(h *hook.Hook, isFexit bool, nhoffFD int, slot uint32) *hook.Hook {
	clone := *h
	clone.PacketPrologue = func() (asm.Instructions, error) {
		return staticFlowDissectorPrologue(isFexit, nhoffFD, slot)
	}
	clone.Identity = func(dst asm.Register) (asm.Instructions, error) {
		fd, err := hook.FlowDissectorOffsets()
		if err != nil {
			return nil, fmt.Errorf("resolving struct bpf_flow_dissector offsets via BTF: %w", err)
		}
		return probeReadIdentity(isFexit, int32(fd.Data))(dst)
	}
	return &clone
}

// staticFlowDissectorPrologue mirrors hook.FlowDissectorStageHook using
// bpf_probe_read_kernel for static subprograms whose R6 is a scalar.
// Scratch stack slots (dead after PacketPrologue):
//
//	-152: data_end (8B)
//	-160: general probe_read / map key temp (8B)
//	-168: ctx->skb (8B)
//	-176: nhoff slot pointer (8B, fentry with nhoffFD > 0)
//	-184: skb->network_header (2B)
func staticFlowDissectorPrologue(isFexit bool, nhoffFD int, slot uint32) (asm.Instructions, error) {
	fd, err := hook.FlowDissectorOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct bpf_flow_dissector offsets via BTF: %w", err)
	}
	_, lenOff, _, err := hook.SkBuffPacketOffsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	headOff, netHdrOff, err := hook.SkBuffL3Offsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff L3 offsets via BTF: %w", err)
	}

	insns := asm.Instructions{
		asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
		asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
	}
	for _, field := range []struct {
		offset uint32
		slot   int32
	}{{fd.Data, -160}, {fd.DataEnd, -152}, {fd.Skb, -168}} {
		insns = append(insns,
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(field.offset)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, field.slot),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
		)
	}
	insns = append(insns,
		asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord), // R7 = data
		asm.LoadMem(asm.R2, asm.R10, -152, asm.DWord), // R2 = data_end
		asm.JGT.Reg(asm.R7, asm.R2, "exit"),           // if data > data_end: exit
		asm.Mov.Reg(asm.R9, asm.R2), asm.Sub.Reg(asm.R9, asm.R7),
		asm.Mov.Reg(asm.R8, asm.R9), // R8 = orig_len (skb == NULL default)
		asm.LoadMem(asm.R3, asm.R10, -168, asm.DWord),
		asm.JEq.Imm(asm.R3, 0, "__skip_skb_len"),
		asm.Add.Imm(asm.R3, int32(lenOff)),
		asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -160),
		asm.Mov.Imm(asm.R2, 4), asm.FnProbeReadKernel.Call(),
		asm.JNE.Imm(asm.R0, 0, "exit"),
		asm.LoadMem(asm.R8, asm.R10, -160, asm.Word), // R8 = skb->len
	)
	patchStaticRelJumps(insns, "__skip_skb_len", len(insns))

	emitSkbL3 := func(failLabel string) asm.Instructions {
		return asm.Instructions{
			asm.LoadMem(asm.R3, asm.R10, -168, asm.DWord),
			asm.JEq.Imm(asm.R3, 0, failLabel),
			asm.Add.Imm(asm.R3, int32(netHdrOff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -184),
			asm.Mov.Imm(asm.R2, 2), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, failLabel),
			asm.LoadMem(asm.R2, asm.R10, -184, asm.Half),
			asm.JEq.Imm(asm.R2, 0xffff, failLabel),
			asm.LoadMem(asm.R3, asm.R10, -168, asm.DWord),
			asm.Add.Imm(asm.R3, int32(headOff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -160),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, failLabel),
			asm.LoadMem(asm.R3, asm.R10, -160, asm.DWord),
			asm.LoadMem(asm.R2, asm.R10, -184, asm.Half),
			asm.Add.Reg(asm.R3, asm.R2),
			asm.JLT.Reg(asm.R3, asm.R7, failLabel),
			asm.LoadMem(asm.R4, asm.R10, -152, asm.DWord),
			asm.JGT.Reg(asm.R3, asm.R4, failLabel),
			asm.Mov.Reg(asm.R1, asm.R3),
			asm.Sub.Reg(asm.R1, asm.R7),
		}
	}

	if !isFexit {
		if nhoffFD > 0 {
			insns = append(insns,
				asm.StoreImm(asm.R10, -160, int64(slot), asm.Word),
				asm.LoadMapPtr(asm.R1, nhoffFD),
				asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -160),
				asm.FnMapLookupElem.Call(),
				asm.StoreMem(asm.R10, -176, asm.R0, asm.DWord), // save slotPtr across probe_read calls
				asm.JEq.Imm(asm.R0, 0, "__skip_clear"),
				asm.StoreImm(asm.R0, 12, 0, asm.Word), // clear valid before any early exit
			)
			patchStaticRelJumps(insns, "__skip_clear", len(insns))
		}
		insns = append(insns, emitSkbL3("__fk_fallback")...)
		insns = append(insns, asm.Ja.Label("__validate"))
		patchStaticRelJumps(insns, "__fk_fallback", len(insns))
		insns = append(insns,
			asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(fd.FlowKeys)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -160),
			asm.Mov.Imm(asm.R2, 8), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R3, asm.R10, -160, asm.DWord),
			asm.JEq.Imm(asm.R3, 0, "exit"),
			asm.Add.Imm(asm.R3, int32(fd.Nhoff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -160),
			asm.Mov.Imm(asm.R2, 2), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R1, asm.R10, -160, asm.Half),
		)
		patchStaticRelJumps(insns, "__validate", len(insns))
		insns = append(insns, asm.JGT.Reg(asm.R1, asm.R9, "exit"))
		if nhoffFD > 0 {
			insns = append(insns,
				asm.LoadMem(asm.R5, asm.R10, -176, asm.DWord),
				asm.JEq.Imm(asm.R5, 0, "__skip_stash"),
				asm.StoreMem(asm.R5, 0, asm.R6, asm.DWord),
				asm.StoreMem(asm.R5, 8, asm.R1, asm.Word),
				asm.StoreImm(asm.R5, 12, 1, asm.Word),
			)
			patchStaticRelJumps(insns, "__skip_stash", len(insns))
		}
	} else {
		if nhoffFD > 0 {
			insns = append(insns,
				asm.StoreImm(asm.R10, -160, int64(slot), asm.Word),
				asm.LoadMapPtr(asm.R1, nhoffFD),
				asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -160),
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
			patchStaticRelJumps(insns, "__fexit_fallback", len(insns))
		}
		insns = append(insns, emitSkbL3("exit")...)
		insns = append(insns, asm.JGT.Reg(asm.R1, asm.R9, "exit"))
		patchStaticRelJumps(insns, "__apply", len(insns))
	}

	// Shared apply tail: R1 = validated l3_off <= R9.
	insns = append(insns,
		asm.Add.Reg(asm.R7, asm.R1),
		asm.Sub.Reg(asm.R9, asm.R1),
		asm.JLT.Reg(asm.R8, asm.R1, "__clamp_orig"),
		asm.Sub.Reg(asm.R8, asm.R1),
		asm.Ja.Label("__apply_done"),
	)
	patchStaticRelJumps(insns, "__clamp_orig", len(insns))
	insns = append(insns, asm.Mov.Reg(asm.R8, asm.R9))
	patchStaticRelJumps(insns, "__apply_done", len(insns))
	return insns, nil
}

func patchStaticRelJumps(insns asm.Instructions, label string, targetIdx int) {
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
