package codegen

import (
	"errors"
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
