// Package flowdissector provides kunai host adapters for hosts attached as
// fentry / fexit on a flow dissector BPF program
// (BPF_PROG_TYPE_FLOW_DISSECTOR). Importing this package is the canonical way
// to enable flow-dissector-specific DSL atoms (`where action == BPF_OK/...`)
// in a kunai filter; the kunai core itself holds no flow-dissector knowledge —
// see pkg/kunai/codegen/caps.go for the Capabilities contract this package
// conforms to.
//
// A flow dissector program sees [ctx->data, ctx->data_end) starting at the
// network (L3) header — there is no Ethernet header in the packet window — so
// both capability sets carry HostLayout.PacketStartsAtL3 and DSL chains should
// root at ipv4/ipv6.
package flowdissector

import (
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// Actions matches the flow dissector program verdicts (uapi/linux/bpf.h
// enum bpf_ret_code).
var Actions = map[string]int32{
	"BPF_OK":                      0,
	"BPF_DROP":                    2,
	"BPF_FLOW_DISSECTOR_CONTINUE": 129,
}

// FexitFetcher is the default adapter for a single-context-parameter entry
// function: the wrapper saves args at fp-48 and the return sits at args+8.
// Wrappers for arbitrary subfunctions must supply an ActionFetcher matching
// their target ABI. bpf-ninja overrides this with a canonical saved-return slot
// populated from each target's BTF prototype, so mixed arities can share filters.
func FexitFetcher() codegen.ActionFetcher { return fexitFetcher{} }

type fexitFetcher struct{}

func (fexitFetcher) EmitFetch(dst asm.Register) asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(dst, asm.R10, -48, asm.DWord),
		asm.LoadMem(dst, dst, 8, asm.Word),
	}
}

// FexitCapabilities returns the standard codegen.Capabilities for hosts
// attached as fexit on a flow dissector program. The Lang group carries the
// BPF_* action atoms (parser label reservation is derived from Lang.Action by
// kunai.Compile). Host sets PacketStartsAtL3 (no Ethernet header in the
// window) and VlanInMetadata (no in-band VLAN tags to parse).
func FexitCapabilities() codegen.Capabilities {
	return codegen.Capabilities{
		Lang: codegen.LangCaps{
			Action:        Actions,
			ActionFetcher: FexitFetcher(),
		},
		Host: hostLayout(),
	}
}

// EntryCapabilities returns the codegen.Capabilities for hosts attached
// as fentry on a flow dissector program. fentry has no verdict yet, so the
// Lang group stays empty; the packet-layout facts hold at both attach points.
func EntryCapabilities() codegen.Capabilities {
	return codegen.Capabilities{Host: hostLayout()}
}

func hostLayout() codegen.HostLayout {
	return codegen.HostLayout{
		VlanInMetadata:   true,
		PacketStartsAtL3: true,
	}
}
