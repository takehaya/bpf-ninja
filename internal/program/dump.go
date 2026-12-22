package program

import (
	"fmt"
	"io"
	"strings"

	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// DumpScope selects how much of the eBPF program DumpAsm renders.
type DumpScope string

const (
	// DumpScopeFilter renders just the kunai/cbpfc filter output —
	// Main + Callbacks + CaptureInfo. Useful for hand-testing a DSL
	// or tcpdump expression in isolation; nothing about the surrounding
	// bpf-ninja wrapper is shown.
	DumpScopeFilter DumpScope = "filter"

	// DumpScopeFull renders the full tracing program that loadProbe
	// would have built (loadPacketPointers + filter + bpf_xdp_output
	// + Return), with map FDs left at 0 since nothing is loaded.
	DumpScopeFull DumpScope = "full"
)

// DumpAsm compiles a filter expression and writes the resulting eBPF
// instructions to w in human-readable form. Nothing is loaded.
//
// scope picks between filter-only ("filter") and the wrapped program
// ("full"). mode picks the wrapper shape: "entry"/"exit" for the
// fentry/fexit tracing wrapper, "xdp" for the XDP-native wrapper.
// kind names the hook whose capabilities and prologue to render —
// there is no target program to auto-detect it from here, so the CLI
// passes --dump-hook (default xdp). Mode is ignored when scope ==
// DumpScopeFilter except that it drives the Capabilities passed to
// the kunai compile (exit enables the action atom).
//
// Non-fatal resolver / codegen warnings go to warnW as "warning:"
// lines, before the asm reaches w, so a terminal shows them above a
// long listing and w stays pure asm for diffing or piping. A compile
// or render error returns before writing any. warnW must be non-nil;
// pass io.Discard to drop the warnings.
func DumpAsm(w, warnW io.Writer, scope DumpScope, expr string, useDSL bool, mode string, kind hook.Kind) error {
	if expr == "" {
		return fmt.Errorf("--dump-asm requires a filter expression")
	}

	h, ok := hook.ByName(kind)
	if !ok {
		return fmt.Errorf("--dump-hook: unknown hook %q", kind)
	}
	switch mode {
	case "entry", "exit", "xdp":
	default:
		return fmt.Errorf("invalid mode %q: must be entry, exit, or xdp", mode)
	}
	isFexit := mode == "exit"
	isXDPNative := mode == "xdp"
	if isXDPNative && h.Kind != hook.KindXDP {
		return fmt.Errorf("--mode xdp is XDP-native; it cannot combine with --dump-hook %s", kind)
	}

	// xdp-native keeps packet length in R9 (R8 holds data_end), while tracing
	// wrappers keep orig_len in R8.
	lenSrc := pktLenTracingR8
	if isXDPNative {
		lenSrc = pktLenR9
	}
	out, err := compileFilterWithMode(expr, useDSL, isFexit, false, lenSrc, h.ProgTypes[0], nil)
	if err != nil {
		return err
	}
	if err := finishCompile(&out, nil); err != nil {
		return err
	}

	var buf strings.Builder
	switch scope {
	case DumpScopeFilter, "":
		renderFilter(&buf, out, useDSL, mode)
	case DumpScopeFull:
		if err := renderFull(&buf, out, mode, isFexit, isXDPNative, h); err != nil {
			return err
		}
	default:
		return fmt.Errorf("--dump-asm: unknown scope %q (expected: filter | full)", scope)
	}

	WriteWarnings(warnW, out.Warnings)
	_, err = io.WriteString(w, buf.String())
	return err
}

// WriteWarnings writes non-fatal resolver / codegen notices one per
// line as "warning: <text>", the shape the CLI prints on stderr for
// both live captures and --dump-asm.
func WriteWarnings(w io.Writer, warnings []string) {
	for _, msg := range warnings {
		_, _ = fmt.Fprintln(w, "warning:", msg)
	}
}

func renderFilter(buf *strings.Builder, out codegen.Output, useDSL bool, mode string) {
	syntax := "tcpdump → cBPF → eBPF (cbpfc)"
	if useDSL {
		syntax = "DSL → eBPF (kunai)"
	}

	fmt.Fprintf(buf, "=== Filter (%s, mode=%s) ===\n\n", syntax, mode)

	buf.WriteString("=== Main (R0=pkt_start, R1=pkt_end → R2=accept/reject @ filter_result) ===\n")
	if len(out.Main) == 0 {
		buf.WriteString("  (empty)\n")
	} else {
		fmt.Fprintln(buf, out.Main)
	}

	buf.WriteString("=== Callbacks (bpf2bpf subprograms for bpf_loop) ===\n")
	if len(out.Callbacks) == 0 {
		buf.WriteString("  (none)\n")
	} else {
		fmt.Fprintln(buf, out.Callbacks)
	}

	buf.WriteString("=== CaptureInfo ===\n")
	if out.Capture.MaxCapLen == 0 {
		fmt.Fprintf(buf, "  MaxCapLen: 0 (caller default — typically %d)\n", defaultCapLen)
	} else {
		fmt.Fprintf(buf, "  MaxCapLen: %d\n", out.Capture.MaxCapLen)
	}
}

func renderFull(buf *strings.Builder, out codegen.Output, mode string, isFexit, isXDPNative bool, h *hook.Hook) error {
	var (
		insns asm.Instructions
		shape string
	)
	if isXDPNative {
		insns = buildXDPNativeInsns(out, 0, nil, 0, 0)
		if err := codegen.ValidateJumpDisplacements(insns); err != nil {
			return err
		}
		shape = "XDP-native program"
	} else {
		stageHook := h
		if h.Kind == hook.KindFlowDissector {
			stageHook = hook.FlowDissectorStageHook(h, isFexit, 0, 0)
		}
		var err error
		insns, err = buildTracingInsnsForHook(stageHook, out, filter.TargetFilters{}, 0, 0, 0, isFexit, 8, nil, nil, 0)
		if err != nil {
			return err
		}
		shape = "tracing program (return offset +8 is a one-parameter placeholder; live attach resolves BTF)"
	}

	fmt.Fprintf(buf, "=== Full %s (mode=%s, target=<not-resolved>, map FDs=0 placeholder) ===\n\n", shape, mode)
	fmt.Fprintln(buf, insns)
	return nil
}
