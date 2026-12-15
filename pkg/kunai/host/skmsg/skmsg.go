// Package skmsg provides kunai host adapters for hosts attached as
// fentry / fexit on an SK_MSG BPF program (BPF_PROG_TYPE_SK_MSG).
// Importing this package is the canonical way to enable sk-msg-specific
// DSL atoms (`where action == SK_PASS/SK_DROP`) in a kunai filter; the kunai
// core itself holds no sk-msg knowledge — see pkg/kunai/codegen/caps.go
// for the Capabilities contract this package conforms to.
//
// An SK_MSG program sees L7 stream payload bytes at [msg->data, msg->data_end)
// (no L2/L3 header), so both capability sets carry HostLayout.PacketStartsAtPayload.
package skmsg

import (
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// Actions matches the SK_MSG program verdicts (uapi/linux/bpf.h enum sk_action).
var Actions = map[string]int32{
	"SK_DROP": 0,
	"SK_PASS": 1,
}

// FexitFetcher is the default adapter for a single-context-parameter entry
// function: the wrapper saves args at fp-48 and the return sits at args+8.
// bpf-ninja overrides this with its canonical saved-return slot fetcher.
func FexitFetcher() codegen.ActionFetcher { return fexitFetcher{} }

type fexitFetcher struct{}

func (fexitFetcher) EmitFetch(dst asm.Register) asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(dst, asm.R10, -48, asm.DWord),
		asm.LoadMem(dst, dst, 8, asm.Word),
	}
}

// FexitCapabilities returns the standard codegen.Capabilities for hosts
// attached as fexit on an SK_MSG program. Host sets PacketStartsAtPayload
// because msg->data holds L7 stream payload bytes.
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
// as fentry on an SK_MSG program.
func EntryCapabilities() codegen.Capabilities {
	return codegen.Capabilities{Host: hostLayout()}
}

func hostLayout() codegen.HostLayout {
	return codegen.HostLayout{
		PacketStartsAtPayload: true,
	}
}
