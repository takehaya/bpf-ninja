package codegen

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai/dslvocab"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/kunai/resolve"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

func TestEmitSelfLoopRejectsFailureAndTracksCursorBound(t *testing.T) {
	specs, err := dslvocab.Bundled()
	if err != nil {
		t.Fatalf("dslvocab.Bundled: %v", err)
	}
	f, err := parser.Parse("eth/ipv6/tcp", "", nil)
	if err != nil {
		t.Fatalf("parser.Parse: %v", err)
	}
	prog, err := resolve.ResolveWithOptions(f, specs, nil, resolve.Options{})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	out, err := Gen(prog, Capabilities{})
	if err != nil {
		t.Fatalf("Gen: %v", err)
	}
	cbText := out.Callbacks.String()
	for _, want := range []string{"_reject:", "MovImm dst: r0 imm: -1", "StXMemDW dst: r2 src: r0 off: 0 imm: 0"} {
		if !strings.Contains(cbText, want) {
			t.Fatalf("self-loop callback missing %q:\n%s", want, cbText)
		}
	}
	mainText := out.Main.String()
	if !strings.Contains(mainText, "JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>") {
		t.Fatalf("main stream missing post-loop cursor bound check:\n%s", mainText)
	}
}

func TestEmitSelfLoopRejectsNonTerminalTargetState(t *testing.T) {
	specs, err := dslvocab.Bundled()
	if err != nil {
		t.Fatalf("dslvocab.Bundled: %v", err)
	}
	ctx := &pmCtx{spec: specs["ipv6"], labelNS: "dsl_test"}
	addr := callbackSelectAddr("cb_case", "reject")

	t.Run("direct non-terminal target", func(t *testing.T) {
		_, err := ctx.emitCallbackTransition(vocab.TransitionOp{
			Kind:   vocab.TransDirect,
			Target: 2,
		}, 1, "break", "cont", "reject", addr)
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("expected ErrNotImplemented, got %v", err)
		}
	})

	t.Run("select non-terminal case target", func(t *testing.T) {
		sel := &vocab.SelectOp{
			Keys:    []vocab.SelectKey{{Kind: vocab.SelectKeyField, Field: vocab.FieldRef{BitOffset: 0, BitWidth: 8}}},
			Cases:   []vocab.SelectCase{{Target: 2, Values: []vocab.MatchVal{{Value: 1}}}},
			Default: vocab.StateAccept,
		}
		_, err := ctx.emitCallbackTransition(vocab.TransitionOp{
			Kind:   vocab.TransSelect,
			Select: sel,
		}, 1, "break", "cont", "reject", addr)
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("expected ErrNotImplemented, got %v", err)
		}
	})

	t.Run("select non-terminal default target", func(t *testing.T) {
		sel := &vocab.SelectOp{
			Keys:    []vocab.SelectKey{{Kind: vocab.SelectKeyField, Field: vocab.FieldRef{BitOffset: 0, BitWidth: 8}}},
			Cases:   []vocab.SelectCase{{Target: vocab.StateAccept, Values: []vocab.MatchVal{{Value: 1}}}},
			Default: 2,
		}
		_, err := ctx.emitCallbackTransition(vocab.TransitionOp{
			Kind:   vocab.TransSelect,
			Select: sel,
		}, 1, "break", "cont", "reject", addr)
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("expected ErrNotImplemented, got %v", err)
		}
	})
}

// TestAuxWalkRejectsElementPastPacket pins that a bpf_loop any()/all()
// element read past the packet leaves the reject flag and the main program
// rejects on it: the parser would not have extracted the stack (spec
// D-029), so neither quantifier may decide on the elements before it.
func TestAuxWalkRejectsElementPastPacket(t *testing.T) {
	for _, expr := range []string{
		"eth/ipv6/srv6 where any(srv6.segments.addr == fc00::1)",
		"eth/ipv6/srv6 where not all(srv6.segments.addr == fc00::1)",
	} {
		out := genBundled(t, expr)
		if cb := out.Callbacks.String(); !regexp.MustCompile(`auxwalk_cb_\d+_reject:`).MatchString(cb) {
			t.Errorf("%s: aux walk callback has no reject block:\n%s", expr, cb)
		}
		if main := out.Main.String(); !strings.Contains(main, "JEqImm dst: r3 off: -1 imm: 2 <dsl_reject>") {
			t.Errorf("%s: main program does not reject on the aux walk's reject flag:\n%s", expr, main)
		}
	}
}

// genBundled compiles expr against the bundled vocabulary for XDP entry.
func genBundled(t *testing.T, expr string) Output {
	t.Helper()
	specs, err := dslvocab.Bundled()
	if err != nil {
		t.Fatalf("dslvocab.Bundled: %v", err)
	}
	f, err := parser.Parse(expr, "", nil)
	if err != nil {
		t.Fatalf("parser.Parse(%q): %v", expr, err)
	}
	prog, err := resolve.ResolveWithOptions(f, specs, nil, resolve.Options{})
	if err != nil {
		t.Fatalf("resolve(%q): %v", expr, err)
	}
	out, err := Gen(prog, Capabilities{})
	if err != nil {
		t.Fatalf("Gen(%q): %v", expr, err)
	}
	return out
}
