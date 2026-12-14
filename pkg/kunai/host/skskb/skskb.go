// Package skskb provides kunai host adapters for hosts attached as
// fentry / fexit on an SK_SKB BPF program (BPF_PROG_TYPE_SK_SKB).
// Importing this package is the canonical way to enable sk-skb-specific
// DSL atoms (`where action == SK_PASS/SK_DROP`) in a kunai filter; the kunai
// core itself holds no sk-skb knowledge — see pkg/kunai/codegen/caps.go
// for the Capabilities contract this package conforms to.
//
// An SK_SKB program sees L7 stream payload bytes at skb->data (no L2/L3
// header), so both capability sets carry HostLayout.PacketStartsAtPayload.
// Stream verdict programs return SK_DROP (0) or SK_PASS (1), while stream
// parser programs return 0 or a positive byte length; fexit normalizes any
// non-zero return to SK_PASS (1).
package skskb

import (
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// Actions defines the normalized verdicts for BPF_PROG_TYPE_SK_SKB:
// 0 drops the message and any non-zero return (SK_PASS or a stream parser
// byte length) collapses to 1 (SK_PASS).
var Actions = map[string]int32{
	"SK_DROP": 0,
	"SK_PASS": 1,
}

// FexitFetcher is the default adapter for a single-context-parameter entry
// function: the wrapper saves args at fp-48 and the return sits at args+8,
// collapsing any non-zero return to 1 (SK_PASS).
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
// attached as fexit on an SK_SKB program. Host sets PacketStartsAtPayload
// because skb->data holds L7 stream payload bytes.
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
// as fentry on an SK_SKB program.
func EntryCapabilities() codegen.Capabilities {
	return codegen.Capabilities{Host: hostLayout()}
}

func hostLayout() codegen.HostLayout {
	return codegen.HostLayout{
		PacketStartsAtPayload: true,
	}
}
