package codegen

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/dslvocab"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/kunai/resolve"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// TestEmitSelfLoopRejectsFailureAndTracksCursorBound pins the self-loop's
// reject path: the callback's reject block writes -1 to ctx.offset, and
// the main program checks the cursor against ScratchBufSize right after
// bpf_loop returns and the scratch pointers are reloaded.
func TestEmitSelfLoopRejectsFailureAndTracksCursorBound(t *testing.T) {
	out := genBundled(t, "eth/ipv6/tcp")
	cb := out.Callbacks
	i := slices.IndexFunc(cb, func(ins asm.Instruction) bool { return strings.HasSuffix(ins.Symbol(), "parse_ext_cb_reject") })
	if i < 0 || i+1 >= len(cb) || fmt.Sprint(cb[i]) != "MovImm dst: r0 imm: -1" || fmt.Sprint(cb[i+1]) != "StXMemDW dst: r2 src: r0 off: 0 imm: 0" {
		t.Fatalf("self-loop callback has no reject block writing -1 to ctx.offset:\n%s", cb)
	}
	// Every bounds check of the walk (an extract or trail past the packet
	// end in R5, the cursor past ScratchBufSize) goes to the reject block.
	for _, ins := range cb {
		end := ins.OpCode.Source() == asm.RegSource && ins.Src == asm.R5
		window := ins.OpCode.Source() == asm.ImmSource && ins.Constant == ScratchBufSize
		if ins.OpCode.JumpOp() == asm.JGT && (end || window) && !strings.HasSuffix(ins.Reference(), "_reject") {
			t.Errorf("self-loop bounds check %v jumps to %s, want the reject block", ins, ins.Reference())
		}
	}
	m := out.Main
	i = slices.IndexFunc(m, func(ins asm.Instruction) bool { return ins.IsBuiltinCall() && ins.Constant == int64(asm.FnLoop) })
	if i < 0 || i+4 >= len(m) {
		t.Fatalf("main stream has no bpf_loop call:\n%s", m)
	}
	if j := m[i+4]; j.OpCode.JumpOp() != asm.JGT || j.Dst != offsetBase || j.Constant != ScratchBufSize || j.Reference() != dslReject {
		t.Fatalf("instruction after the reloads is %v, want the cursor check against %d to %s:\n%s", j, ScratchBufSize, dslReject, m)
	}
}

// TestEmitSelfLoopRefusesCountersAndAdvances pins that a self-looping
// state with counter operations or pkt.advance is refused (the callback
// replays only the extracts and the transition), and so is one selecting
// on a lookahead (past the packet the spec takes the default arm).
func TestEmitSelfLoopRefusesCountersAndAdvances(t *testing.T) {
	specs, err := dslvocab.Bundled()
	if err != nil {
		t.Fatalf("dslvocab.Bundled: %v", err)
	}
	ctx := &pmCtx{spec: specs["ipv6"], labelNS: "dsl_test"}
	for _, st := range []*vocab.ParseState{
		{Name: "parse_ent", Counters: []vocab.CounterOp{{}}},
		{Name: "parse_ent", Advances: []vocab.AdvanceOp{{}}},
		{Name: "parse_ent", Trans: vocab.TransitionOp{Kind: vocab.TransSelect, Select: &vocab.SelectOp{
			Keys: []vocab.SelectKey{{Kind: vocab.SelectKeyLookahead}}, Default: vocab.StateAccept,
		}}},
	} {
		if _, _, err := ctx.emitSelfLoop(st, 1); !errors.Is(err, ErrNotImplemented) {
			t.Errorf("%+v: got %v, want ErrNotImplemented", st, err)
		}
	}
}

// TestCallbackTransitionRoutesTerminals pins where each self-loop edge
// goes: accept to the break label, reject to the reject label, the state
// itself to the continue label.
func TestCallbackTransitionRoutesTerminals(t *testing.T) {
	specs, err := dslvocab.Bundled()
	if err != nil {
		t.Fatalf("dslvocab.Bundled: %v", err)
	}
	// parse_ext (state 1) loops on itself; its select is reused with
	// other targets.
	m := specs["ipv6"].ParseStateMachine
	ctx := &pmCtx{spec: specs["ipv6"], machine: m, labelNS: "dsl_test"}
	addr := callbackSelectAddr("cb_case", "addrfail")
	// As emitSelfLoopCallback does: the select reads the entry just extracted.
	addr.dist = distAtEntry(m.States[1])
	ctx.extracted(&addr, m.States[1].Trans.Select, m.States[1].Extracts[0])
	sel := func(first, def int) vocab.TransitionOp {
		s := *m.States[1].Trans.Select
		s.Cases = slices.Clone(s.Cases)
		for i := range s.Cases {
			s.Cases[i].Target = 1
		}
		s.Cases[0].Target, s.Default = first, def
		return vocab.TransitionOp{Kind: vocab.TransSelect, Select: &s}
	}
	for _, c := range []struct {
		name string
		t    vocab.TransitionOp
		want []string
	}{
		{"accept", vocab.TransitionOp{Kind: vocab.TransAccept}, []string{"break"}},
		{"reject", vocab.TransitionOp{Kind: vocab.TransReject}, []string{"reject"}},
		{"self", vocab.TransitionOp{Kind: vocab.TransDirect, Target: 1}, []string{"cont"}},
		{"select reject case", sel(vocab.StateReject, vocab.StateAccept), []string{"reject", "cont", "break"}},
		{"select self case, reject default", sel(1, vocab.StateReject), []string{"cont", "reject"}},
	} {
		insns, err := ctx.emitCallbackTransition(c.t, 1, "break", "cont", "reject", addr)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, l := range []string{"break", "cont", "reject"} {
			if want := slices.Contains(c.want, l); referencesLabel(insns, l) != want {
				t.Errorf("%s: references %q = %t, want %t:\n%s", c.name, l, !want, want, insns)
			}
		}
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
		// The message tells this refusal apart from select-key refusals.
		if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "also transitions to state") {
			t.Fatalf("expected the self-loop target refusal, got %v", err)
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
		// The message tells this refusal apart from select-key refusals.
		if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "also transitions to state") {
			t.Fatalf("expected the self-loop target refusal, got %v", err)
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
		// The message tells this refusal apart from select-key refusals.
		if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "also transitions to state") {
			t.Fatalf("expected the self-loop target refusal, got %v", err)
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
		for _, l := range auxWalkEndCheckTargets(out.Callbacks) {
			if !strings.HasSuffix(l, "_reject") {
				t.Errorf("%s: a packet-end check of the SRv6 walk jumps to %s, want the reject label", expr, l)
			}
		}
	}
	// An owner-option stack: a length byte past the packet is an empty
	// stack (break), an element past it rejects.
	out := genBundled(t, "eth/ipv4/tcp where any(ipv4.options.RR.addrs.addr == 10.0.0.9)")
	got := auxWalkEndCheckTargets(out.Callbacks)
	if len(got) < 2 || !strings.HasSuffix(got[0], "_break") || slices.ContainsFunc(got[1:], func(l string) bool { return !strings.HasSuffix(l, "_reject") }) {
		t.Errorf("record-route walk packet-end checks jump to %v, want the break label first and the reject label after", got)
	}
}

// auxWalkEndCheckTargets lists, in order, the labels the aux walk
// callbacks' packet-end checks (a JGT against R5) jump to.
func auxWalkEndCheckTargets(cb asm.Instructions) []string {
	var out []string
	in := false
	for _, ins := range cb {
		if sym := ins.Symbol(); sym != "" {
			in = strings.HasPrefix(sym, "dsl_auxwalk_cb_")
		}
		if in && ins.OpCode.JumpOp() == asm.JGT && ins.OpCode.Source() == asm.RegSource && ins.Src == asm.R5 {
			out = append(out, ins.Reference())
		}
	}
	return out
}

// genBundled compiles expr against the bundled vocabulary for XDP entry.
func genBundled(t *testing.T, expr string) Output {
	t.Helper()
	specs, err := dslvocab.Bundled()
	if err != nil {
		t.Fatalf("dslvocab.Bundled: %v", err)
	}
	return genWith(t, specs, expr)
}

func genWith(t *testing.T, specs map[string]*vocab.ProtocolSpec, expr string) Output {
	t.Helper()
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
