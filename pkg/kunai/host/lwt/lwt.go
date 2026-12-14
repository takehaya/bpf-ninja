// Package lwt provides kunai host adapters for hosts attached as
// fentry / fexit on a lightweight-tunnel (LWT) BPF program
// (BPF_PROG_TYPE_LWT_IN, BPF_PROG_TYPE_LWT_OUT, BPF_PROG_TYPE_LWT_XMIT,
// BPF_PROG_TYPE_LWT_SEG6LOCAL). Importing this package is the canonical way
// to enable LWT-specific DSL atoms (`where action == BPF_OK/BPF_DROP/...`)
// in a kunai filter; the kunai core itself holds no LWT knowledge — see
// pkg/kunai/codegen/caps.go for the Capabilities contract this package
// conforms to.
//
// An LWT program sees skb->data pointing at the NETWORK (L3) header —
// there is no Ethernet header in the packet window — so both capability sets
// carry HostLayout.PacketStartsAtL3 and DSL chains should root at ipv4/ipv6.
// Note: an LWT_XMIT program that calls bpf_lwt_push_encap(..., BPF_LWT_ENCAP_ETH, ...)
// prepends an Ethernet header before exit; fexit observers still default to
// L3 framing.
package lwt

import (
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// Actions matches the LWT program verdicts (uapi/linux/bpf.h).
var Actions = map[string]int32{
	"BPF_OK":          0,
	"BPF_DROP":        2,
	"BPF_REDIRECT":    7,
	"BPF_LWT_REROUTE": 128,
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
// attached as fexit on an LWT program. The Lang group carries the BPF_*
// action atoms (parser label reservation is derived from Lang.Action by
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
// as fentry on an LWT program. fentry has no verdict yet, so the Lang group
// stays empty; the packet-layout facts hold at both attach points.
func EntryCapabilities() codegen.Capabilities {
	return codegen.Capabilities{Host: hostLayout()}
}

func hostLayout() codegen.HostLayout {
	return codegen.HostLayout{
		VlanInMetadata:   true,
		PacketStartsAtL3: true,
	}
}
