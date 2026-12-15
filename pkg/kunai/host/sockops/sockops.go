// Package sockops provides kunai host adapters for hosts attached as
// fentry / fexit on a SOCK_OPS BPF program (BPF_PROG_TYPE_SOCK_OPS).
// Importing this package is the canonical way to enable sock-ops-specific
// DSL atoms (`where action == SOCK_OPS_NONZERO/SOCK_OPS_ZERO`) in a kunai filter;
// the kunai core itself holds no sock-ops knowledge — see
// pkg/kunai/codegen/caps.go for the Capabilities contract this package conforms to.
//
// Packet-carrying SOCK_OPS callbacks expose an sk_buff whose `skb->data` sits
// at the TCP (L4) header; bpf-ninja shifts the packet window back to
// `skb->head + skb->network_header` (the L3 IP header), so both capability
// sets carry HostLayout.PacketStartsAtL3 and DSL chains root at ipv4/ipv6.
package sockops

import (
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// Actions defines the normalized return-value labels for BPF_PROG_TYPE_SOCK_OPS:
// 0 maps to SOCK_OPS_ZERO and any non-zero return (1, option length, or
// negative error code) collapses to 1 (SOCK_OPS_NONZERO). SOCK_OPS return
// values are callback-specific rather than packet pass/drop verdicts.
var Actions = map[string]int32{
	"SOCK_OPS_ZERO":    0,
	"SOCK_OPS_NONZERO": 1,
}

// FexitFetcher is the default adapter for a single-context-parameter entry
// function: the wrapper saves args at fp-48 and the return sits at args+8,
// collapsing any non-zero return to 1 (SOCK_OPS_NONZERO).
// bpf-ninja overrides this with its canonical saved-return slot fetcher.
func FexitFetcher() codegen.ActionFetcher { return fexitFetcher{} }

type fexitFetcher struct{}

func (fexitFetcher) EmitFetch(dst asm.Register) asm.Instructions {
	skip := asm.JEq.Imm(dst, 0, "")
	skip.Offset = 1
	return asm.Instructions{
		asm.LoadMem(dst, asm.R10, -48, asm.DWord),
		asm.LoadMem(dst, dst, 8, asm.Word),
		skip,
		asm.Mov.Imm(dst, 1),
	}
}

// FexitCapabilities returns the standard codegen.Capabilities for hosts
// attached as fexit on a SOCK_OPS program.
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
// as fentry on a SOCK_OPS program.
func EntryCapabilities() codegen.Capabilities {
	return codegen.Capabilities{Host: hostLayout()}
}

func hostLayout() codegen.HostLayout {
	return codegen.HostLayout{
		VlanInMetadata:   true,
		PacketStartsAtL3: true,
	}
}
