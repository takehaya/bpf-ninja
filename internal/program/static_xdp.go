package program

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/hook"
)

type probeField struct {
	offset uint32
	size   uint32
}

// staticBatchMaxSpan is the maximum contiguous byte span grouped into one
// bpf_probe_read_kernel call in static subfunction prologues. 120 bytes covers
// all sk_buff packet + L3 fields (len..data = 104 B on Linux 6.1..7.3) in a
// single helper call while keeping total BPF stack well below the 512 B limit.
const staticBatchMaxSpan = 120

// emitBatchedProbeReads groups struct fields whose offsets lie within maxSpan
// bytes into contiguous 8-byte-aligned bpf_probe_read_kernel calls into stack
// slots allocated downward from stackTop (which must be 8-byte aligned).
// Returns the emitted instructions, the R10-relative stack offset for each
// input field (in input order), and the lowest stack offset used.
// ptrReg MUST be callee-saved (R6..R9) when multiple spans may be emitted.
func emitBatchedProbeReads(ptrReg asm.Register, stackTop int16, maxSpan uint32, failLabel string, fields []probeField) (asm.Instructions, []int16, int16) {
	if len(fields) == 0 {
		return nil, nil, stackTop
	}
	order := make([]int, len(fields))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		if fields[a].offset < fields[b].offset {
			return -1
		}
		if fields[a].offset > fields[b].offset {
			return 1
		}
		return 0
	})

	type span struct {
		start   uint32
		end     uint32
		members []int
	}
	var spans []span
	for _, idx := range order {
		f := fields[idx]
		fEnd := f.offset + f.size
		if len(spans) > 0 {
			cur := &spans[len(spans)-1]
			candEnd := max(cur.end, fEnd)
			if candEnd-cur.start <= maxSpan {
				cur.end = candEnd
				cur.members = append(cur.members, idx)
				continue
			}
		}
		spans = append(spans, span{
			start:   f.offset &^ 7,
			end:     fEnd,
			members: []int{idx},
		})
	}

	slots := make([]int16, len(fields))
	cursor := stackTop
	var insns asm.Instructions
	for _, sp := range spans {
		rawSize := sp.end - sp.start
		allocSize := (rawSize + 7) &^ 7
		cursor -= int16(allocSize)
		insns = append(insns, asm.Mov.Reg(asm.R3, ptrReg))
		if sp.start != 0 {
			insns = append(insns, asm.Add.Imm(asm.R3, int32(sp.start)))
		}
		insns = append(insns,
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, int32(cursor)),
			asm.Mov.Imm(asm.R2, int32(rawSize)), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, failLabel),
		)
		for _, idx := range sp.members {
			slots[idx] = cursor + int16(fields[idx].offset-sp.start)
		}
	}
	return insns, slots, cursor
}

// staticNeedsProbeRead checks the actual target instead of a kernel version:
// on 6.1, btf_check_subprog_arg_match can mark static hooks with non-ctx pointer
// arguments unreliable; bpf_check_attach_target then discards their prototype.
// args[0] becomes SCALAR_VALUE, so h's first ctx load (xdp_buff or sk_buff) is
// rejected with "R6 invalid mem access 'scalar'". Reproduced for XDP on matrix
// kernels 6.1, 6.6, 6.12, 6.15, 6.18, 7.0, 7.1, 7.2 and 7.3-rc4, while static
// ctx-only helpers accept direct loads on all of them. This is target
// dependent, so a tiny, unattached load probe preserves working targets'
// existing codegen and handles backports without guessing a version boundary.
// Other errors propagate. The load counts for the rule in tailcall_guard.go:
// call this only after the guard and before the fexit is attached.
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
		errMsg := fmt.Errorf("--tc-vlan-reinsert is not supported at static tc function %q, whose context is read with bpf_probe_read_kernel; omit the flag or capture at a global function", name)
		clone.WireFrameErr = errMsg
		clone.OuterVlanTag = func() (asm.Instructions, error) {
			return nil, errMsg
		}
		if h.OuterVlanLenAdjust != nil {
			clone.OuterVlanLenAdjust = func(_, _ asm.Register) (asm.Instructions, error) {
				return nil, errMsg
			}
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
	forRead, slots, _ := emitBatchedProbeReads(skb, -160, staticBatchMaxSpan, "exit", []probeField{
		{offset: data, size: 8},
		{offset: length, size: 4},
		{offset: dataLen, size: 4},
	})
	insns = append(insns, forRead...)
	return append(insns,
		asm.LoadMem(asm.R7, asm.R10, slots[0], asm.DWord),
		asm.LoadMem(asm.R9, asm.R10, slots[1], asm.Word),
		asm.LoadMem(asm.R8, asm.R10, slots[2], asm.Word),
		asm.Sub.Reg(asm.R9, asm.R8), // only the linear head, as in skbPacketPrologue
		asm.Add.Reg(asm.R8, asm.R9), // R8 = orig_len = skb->len
	), nil
}

// staticSkReuseportHook reads struct sk_reuseport_kern.skb, guards skb == NULL
// (socket migration), reads sk_buff fields, and applies the backward L3 window
// shift via bpf_probe_read_kernel for static subprograms whose R6 is a scalar.
func staticSkReuseportHook(h *hook.Hook, isFexit bool) *hook.Hook {
	clone := *h
	clone.GatedEarlySkip = nil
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
		skbRead, slots, _ := emitBatchedProbeReads(asm.R7, -160, staticBatchMaxSpan, "exit", []probeField{
			{offset: dataOff, size: 8},
			{offset: lenOff, size: 4},
			{offset: dataLenOff, size: 4},
			{offset: headOff, size: 8},
			{offset: netHdrOff, size: 2},
		})
		insns = append(insns, skbRead...)
		insns = append(insns,
			asm.LoadMem(asm.R7, asm.R10, slots[0], asm.DWord), // R7 = skb->data
			asm.LoadMem(asm.R9, asm.R10, slots[1], asm.Word),  // R9 = skb->len
			asm.JEq.Imm(asm.R9, 0, "exit"),                    // alloc_skb(0) placeholder during packetless migration
			asm.LoadMem(asm.R8, asm.R10, slots[2], asm.Word),  // R8 = skb->data_len
			asm.Sub.Reg(asm.R9, asm.R8),                       // R9 = linear head length
			asm.Add.Reg(asm.R8, asm.R9),                       // R8 = orig_len = skb->len
			asm.LoadMem(asm.R2, asm.R10, slots[4], asm.Half),  // R2 = skb->network_header
			asm.JEq.Imm(asm.R2, 0xffff, "exit"),
			asm.LoadMem(asm.R3, asm.R10, slots[3], asm.DWord), // R3 = skb->head
			asm.Add.Reg(asm.R3, asm.R2),                       // R3 = net_ptr = head + network_header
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
	clone.GatedEarlySkip = nil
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
		insns := asm.Instructions{
			asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
			asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
		}
		ctxRead, ctxSlots, _ := emitBatchedProbeReads(asm.R6, -160, staticBatchMaxSpan, "exit", []probeField{
			{offset: opOff, size: 1},
			{offset: skbOff, size: 8},
			{offset: synSkbOff, size: 8},
		})
		haveSkb := asm.JNE.Imm(asm.R7, 0, "")
		haveSkb.Offset = 2 // skip syn_skb fallback load + NULL check
		insns = append(insns, ctxRead...)
		insns = append(insns,
			asm.LoadMem(asm.R2, asm.R10, ctxSlots[0], asm.Byte), // R2 = ctx->op (u8)
			asm.JEq.Imm(asm.R2, hook.SockOpsHdrOptLenCB, "exit"),
			asm.JEq.Imm(asm.R2, hook.SockOpsWriteHdrOptCB, "exit"),
			asm.LoadMem(asm.R7, asm.R10, ctxSlots[1], asm.DWord), // R7 = ctx->skb
			haveSkb,
			asm.LoadMem(asm.R7, asm.R10, ctxSlots[2], asm.DWord), // R7 = ctx->syn_skb
			asm.JEq.Imm(asm.R7, 0, "exit"),                       // packetless callback
		)
		skbRead, slots, _ := emitBatchedProbeReads(asm.R7, -160, staticBatchMaxSpan, "exit", []probeField{
			{offset: dataOff, size: 8},
			{offset: lenOff, size: 4},
			{offset: dataLenOff, size: 4},
			{offset: headOff, size: 8},
			{offset: netHdrOff, size: 2},
		})
		insns = append(insns, skbRead...)
		insns = append(insns,
			asm.LoadMem(asm.R7, asm.R10, slots[0], asm.DWord), // R7 = skb->data
			asm.LoadMem(asm.R9, asm.R10, slots[1], asm.Word),  // R9 = skb->len
			asm.JEq.Imm(asm.R9, 0, "exit"),                    // zero-length skb
			asm.LoadMem(asm.R8, asm.R10, slots[2], asm.Word),  // R8 = skb->data_len
			asm.Sub.Reg(asm.R9, asm.R8),                       // R9 = linear head length
			asm.Add.Reg(asm.R8, asm.R9),                       // R8 = orig_len = skb->len
			asm.LoadMem(asm.R2, asm.R10, slots[4], asm.Half),  // R2 = skb->network_header
			asm.JEq.Imm(asm.R2, 0xffff, "exit"),
			asm.LoadMem(asm.R3, asm.R10, slots[3], asm.DWord), // R3 = skb->head
			asm.Add.Reg(asm.R3, asm.R2),                       // R3 = net_ptr = head + network_header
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
		msgRead, slots, _ := emitBatchedProbeReads(asm.R6, -160, staticBatchMaxSpan, "exit", []probeField{
			{offset: dataOff, size: 8},
			{offset: dataEndOff, size: 8},
			{offset: sgSizeOff, size: 4},
		})
		insns = append(insns, msgRead...)
		insns = append(insns,
			asm.LoadMem(asm.R7, asm.R10, slots[0], asm.DWord), // R7 = ctx->data
			asm.LoadMem(asm.R2, asm.R10, slots[1], asm.DWord), // R2 = ctx->data_end
			asm.JGT.Reg(asm.R7, asm.R2, "exit"),               // guard data > data_end
			asm.Mov.Reg(asm.R9, asm.R2),
			asm.Sub.Reg(asm.R9, asm.R7),                       // R9 = caplen (may be 0)
			asm.LoadMem(asm.R8, asm.R10, slots[2], asm.Word),  // R8 = orig_len = ctx->sg.size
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
// batched bpf_probe_read_kernel spans for static subprograms whose R6 is a
// scalar. Scratch stack slots (allocated downward from -160, dead after
// PacketPrologue) hold the bpf_flow_dissector span, mapKey/nhoffPtr temps,
// and the sk_buff span.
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
	ctxRead, ctxSlots, ctxBottom := emitBatchedProbeReads(asm.R6, -160, staticBatchMaxSpan, "exit", []probeField{
		{offset: fd.Data, size: 8},
		{offset: fd.DataEnd, size: 8},
		{offset: fd.Skb, size: 8},
		{offset: fd.FlowKeys, size: 8},
	})
	dataSlot, dataEndSlot, skbSlot, fkSlot := ctxSlots[0], ctxSlots[1], ctxSlots[2], ctxSlots[3]
	mapKeySlot := ctxBottom - 8
	nhoffPtrSlot := ctxBottom - 16
	skbRead, skbSlots, _ := emitBatchedProbeReads(asm.R8, ctxBottom-16, staticBatchMaxSpan, "exit", []probeField{
		{offset: lenOff, size: 4},
		{offset: headOff, size: 8},
		{offset: netHdrOff, size: 2},
	})
	lenSlot, headSlot, netHdrSlot := skbSlots[0], skbSlots[1], skbSlots[2]

	insns = append(insns, ctxRead...)
	insns = append(insns,
		asm.LoadMem(asm.R7, asm.R10, dataSlot, asm.DWord),    // R7 = data
		asm.LoadMem(asm.R2, asm.R10, dataEndSlot, asm.DWord), // R2 = data_end
		asm.JGT.Reg(asm.R7, asm.R2, "exit"),                  // if data > data_end: exit
		asm.Mov.Reg(asm.R9, asm.R2), asm.Sub.Reg(asm.R9, asm.R7),
		asm.Mov.Reg(asm.R8, asm.R9), // R8 = orig_len (skb == NULL default)
	)

	// emitSkbL3AfterRead computes R1 = l3_off from the stack slots populated
	// by skbRead. Callers must only emit it on the skb != NULL branch right
	// after skbRead so older verifiers (Linux 6.1) never see unallocated stack
	// reads on the skb == NULL path.
	emitSkbL3AfterRead := func(failLabel string) asm.Instructions {
		return asm.Instructions{
			asm.LoadMem(asm.R2, asm.R10, netHdrSlot, asm.Half),
			asm.JEq.Imm(asm.R2, 0xffff, failLabel),
			asm.LoadMem(asm.R3, asm.R10, headSlot, asm.DWord),
			asm.Add.Reg(asm.R3, asm.R2),
			asm.JLT.Reg(asm.R3, asm.R7, failLabel),
			asm.LoadMem(asm.R4, asm.R10, dataEndSlot, asm.DWord),
			asm.JGT.Reg(asm.R3, asm.R4, failLabel),
			asm.Mov.Reg(asm.R1, asm.R3),
			asm.Sub.Reg(asm.R1, asm.R7),
		}
	}

	if !isFexit {
		if nhoffFD > 0 {
			insns = append(insns,
				asm.StoreImm(asm.R10, mapKeySlot, int64(slot), asm.Word),
				asm.LoadMapPtr(asm.R1, nhoffFD),
				asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, int32(mapKeySlot)),
				asm.FnMapLookupElem.Call(),
				asm.StoreMem(asm.R10, nhoffPtrSlot, asm.R0, asm.DWord), // save slotPtr across probe_read calls
				asm.JEq.Imm(asm.R0, 0, "__skip_clear"),
				asm.StoreImm(asm.R0, 12, 0, asm.Word), // clear valid before any early exit
			)
			patchStaticRelJumps(insns, "__skip_clear", len(insns))
		}
		insns = append(insns,
			asm.LoadMem(asm.R3, asm.R10, skbSlot, asm.DWord),
			asm.JEq.Imm(asm.R3, 0, "__fk_fallback"),
			asm.Mov.Reg(asm.R8, asm.R3), // callee-saved skb ptr across skbRead
		)
		insns = append(insns, skbRead...)
		insns = append(insns, asm.LoadMem(asm.R8, asm.R10, lenSlot, asm.Word)) // R8 = skb->len
		insns = append(insns, emitSkbL3AfterRead("__fk_fallback")...)
		insns = append(insns, asm.Ja.Label("__validate"))
		patchStaticRelJumps(insns, "__fk_fallback", len(insns))
		insns = append(insns,
			asm.LoadMem(asm.R3, asm.R10, fkSlot, asm.DWord),
			asm.JEq.Imm(asm.R3, 0, "exit"),
			asm.Add.Imm(asm.R3, int32(fd.Nhoff)),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, int32(mapKeySlot)),
			asm.Mov.Imm(asm.R2, 2), asm.FnProbeReadKernel.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R1, asm.R10, mapKeySlot, asm.Half),
		)
		patchStaticRelJumps(insns, "__validate", len(insns))
		insns = append(insns, asm.JGT.Reg(asm.R1, asm.R9, "exit"))
		if nhoffFD > 0 {
			insns = append(insns,
				asm.LoadMem(asm.R5, asm.R10, nhoffPtrSlot, asm.DWord),
				asm.JEq.Imm(asm.R5, 0, "__skip_stash"),
				asm.StoreMem(asm.R5, 0, asm.R6, asm.DWord),
				asm.StoreMem(asm.R5, 8, asm.R1, asm.Word),
				asm.StoreImm(asm.R5, 12, 1, asm.Word),
			)
			patchStaticRelJumps(insns, "__skip_stash", len(insns))
		}
	} else {
		emitFexitNhoffLookup := func(missLabel string) asm.Instructions {
			return asm.Instructions{
				asm.StoreImm(asm.R10, mapKeySlot, int64(slot), asm.Word),
				asm.LoadMapPtr(asm.R1, nhoffFD),
				asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, int32(mapKeySlot)),
				asm.FnMapLookupElem.Call(),
				asm.JEq.Imm(asm.R0, 0, missLabel),
				asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
				asm.JNE.Reg(asm.R1, asm.R6, missLabel),
				asm.LoadMem(asm.R2, asm.R0, 12, asm.Word),
				asm.StoreImm(asm.R0, 12, 0, asm.Word),
				asm.JNE.Imm(asm.R2, 1, missLabel),
				asm.LoadMem(asm.R1, asm.R0, 8, asm.Word),
				asm.JGT.Reg(asm.R1, asm.R9, "exit"),
			}
		}
		insns = append(insns, asm.LoadMem(asm.R3, asm.R10, skbSlot, asm.DWord))
		if nhoffFD == 0 {
			insns = append(insns,
				asm.JEq.Imm(asm.R3, 0, "exit"),
				asm.Mov.Reg(asm.R8, asm.R3), // callee-saved skb ptr across skbRead
			)
			insns = append(insns, skbRead...)
			insns = append(insns, asm.LoadMem(asm.R8, asm.R10, lenSlot, asm.Word))
			insns = append(insns, emitSkbL3AfterRead("exit")...)
			insns = append(insns, asm.JGT.Reg(asm.R1, asm.R9, "exit"))
		} else {
			insns = append(insns,
				asm.JEq.Imm(asm.R3, 0, "__fexit_no_skb"),
				asm.Mov.Reg(asm.R8, asm.R3), // callee-saved skb ptr across skbRead
			)
			insns = append(insns, skbRead...)
			insns = append(insns, asm.LoadMem(asm.R8, asm.R10, lenSlot, asm.Word))
			insns = append(insns, emitFexitNhoffLookup("__fexit_skb_l3")...)
			insns = append(insns, asm.Ja.Label("__apply"))
			patchStaticRelJumps(insns, "__fexit_skb_l3", len(insns))
			insns = append(insns, emitSkbL3AfterRead("exit")...)
			insns = append(insns,
				asm.JGT.Reg(asm.R1, asm.R9, "exit"),
				asm.Ja.Label("__apply"),
			)
			patchStaticRelJumps(insns, "__fexit_no_skb", len(insns))
			insns = append(insns, emitFexitNhoffLookup("exit")...)
			patchStaticRelJumps(insns, "__apply", len(insns))
		}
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
