package codegen

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// qinqSpec mirrors the bundled 802.1ad header shape (4 bytes: tpid +
// ethertype) so alternation tests can pair it with vlan without
// running the full vocab loader.
var (
	qinqFromEthConst = &vocab.DispatchConst{
		Type: vocab.DispatchField, Name: "QINQ_ETH_ETHERTYPE",
		Parent: "eth", FieldName: "ethertype", Bits: 16, Value: 0x88A8,
	}
	qinqSpec = newSpecWithConsts(
		"qinq", "qinq_h",
		[]vocab.Field{
			{Name: "tpid", Bits: 16},
			{Name: "ethertype", Bits: 16},
		},
		*qinqFromEthConst,
	)
)

func TestGenAlternationEmitsSequencedDispatch(t *testing.T) {
	eth := &ir.LayerInstance{Spec: ethSpec}
	vlanAlt := &ir.LayerInstance{
		Spec:     vlanSpecForChain,
		Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: vlanFromEthConst},
	}
	qinqAlt := &ir.LayerInstance{
		Spec:     qinqSpec,
		Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: qinqFromEthConst},
	}
	group := &ir.LayerInstance{Alternation: []*ir.LayerInstance{vlanAlt, qinqAlt}}
	p := &ir.Program{Layers: []*ir.LayerInstance{eth, group}}

	out, err := Gen(p, Capabilities{})
	if err != nil {
		t.Fatalf("Gen: %v", err)
	}

	// Alt 1 (qinq) is the jump target from alt 0's dispatch miss, so
	// the stream must carry `dsl_alt_<index>_1` on some instruction.
	// The group-end label also lands on the final advance.
	sawAlt1, sawEnd := false, false
	for _, ins := range out.Main {
		sym := ins.Symbol()
		if strings.HasPrefix(sym, "dsl_alt_") && strings.HasSuffix(sym, "_1") {
			sawAlt1 = true
		}
		if strings.HasPrefix(sym, "dsl_alt_end_") {
			sawEnd = true
		}
	}
	if !sawAlt1 {
		t.Error("expected dsl_alt_<i>_1 symbol marking the second alternative's entry")
	}
	if !sawEnd {
		t.Error("expected dsl_alt_end_<i> landing on the shared advance")
	}

	// One advance per alt now that P3-12 lifted the uniform-size
	// constraint — each alt block bumps R4 by its own header size
	// inline before falling through to altEnd.
	if got := countOffsetAdvances(out.Main, 4); got != 2 {
		t.Errorf("expected 2 offsetBase advances (one per alt) for the alt group, got %d", got)
	}
}

func TestGenAlternationAcceptsNonUniformSize(t *testing.T) {
	// P3-12: alts of different header sizes (vlan 4B vs ipv4 20B) now
	// compile. Each alt advances R4 by its own size inline; the post-
	// group landing is just a Mov R3,R3 noop. Heterogeneous dispatch
	// is also exercised (vlan dispatches via ethertype=0x8100, ipv4
	// via ethertype=0x0800) — same field, different values, so
	// IsAltDiverged stays false (the next-layer dispatch isn't
	// affected by the disagreement on the alt's *own* parent value).
	eth := &ir.LayerInstance{Spec: ethSpec}
	vlanAlt := &ir.LayerInstance{
		Spec:     vlanSpecForChain,
		Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: vlanFromEthConst},
	}
	ipv4Alt := &ir.LayerInstance{
		Spec:     ipv4Spec,
		Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: ipv4EthertypeConst},
	}
	group := &ir.LayerInstance{Alternation: []*ir.LayerInstance{vlanAlt, ipv4Alt}}
	p := &ir.Program{Layers: []*ir.LayerInstance{eth, group}}

	out, err := Gen(p, Capabilities{})
	if err != nil {
		t.Fatalf("Gen: %v", err)
	}
	if got := countOffsetAdvances(out.Main, 4); got != 1 {
		t.Errorf("expected 1 advance of 4 bytes (vlan), got %d", got)
	}
	if got := countOffsetAdvances(out.Main, 20); got != 1 {
		t.Errorf("expected 1 advance of 20 bytes (ipv4), got %d", got)
	}
}

func TestGenAlternationRejectsSingleAlt(t *testing.T) {
	eth := &ir.LayerInstance{Spec: ethSpec}
	vlanAlt := &ir.LayerInstance{
		Spec:     vlanSpecForChain,
		Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: vlanFromEthConst},
	}
	group := &ir.LayerInstance{Alternation: []*ir.LayerInstance{vlanAlt}}
	p := &ir.Program{Layers: []*ir.LayerInstance{eth, group}}
	_, err := Gen(p, Capabilities{})
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("err = %v; want ErrNotImplemented for single-alt group", err)
	}
}

func TestGenAlternationRejectsFirstLayer(t *testing.T) {
	vlanAlt := &ir.LayerInstance{
		Spec:     vlanSpecForChain,
		Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: vlanFromEthConst},
	}
	qinqAlt := &ir.LayerInstance{
		Spec:     qinqSpec,
		Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: qinqFromEthConst},
	}
	group := &ir.LayerInstance{Alternation: []*ir.LayerInstance{vlanAlt, qinqAlt}}
	p := &ir.Program{Layers: []*ir.LayerInstance{group}}
	_, err := Gen(p, Capabilities{})
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("err = %v; want ErrNotImplemented for first-layer alt group", err)
	}
}

func TestGenAlternationDivergedChainEndSelfEdge(t *testing.T) {
	fooFromEth := &vocab.DispatchConst{
		Type: vocab.DispatchField, Name: "FOO_ETH_ETHERTYPE",
		Parent: "eth", FieldName: "ethertype", Bits: 16, Value: 0x88b5,
	}
	barFromEth := &vocab.DispatchConst{
		Type: vocab.DispatchField, Name: "BAR_ETH_ETHERTYPE",
		Parent: "eth", FieldName: "ethertype", Bits: 16, Value: 0x88b6,
	}
	fooFromFoo := &vocab.DispatchConst{
		Type: vocab.DispatchField, Name: "FOO_FOO_NXT",
		Parent: "foo", FieldName: "nxt", Bits: 8, Value: 7,
	}
	fooFromBar := &vocab.DispatchConst{
		Type: vocab.DispatchField, Name: "FOO_BAR_NXT",
		Parent: "bar", FieldName: "nxt", Bits: 8, Value: 7,
	}
	fooSpec := newSpecWithConsts(
		"foo", "foo_h",
		[]vocab.Field{
			{Name: "s", Bits: 1},
			{Name: "pad", Bits: 7},
			{Name: "nxt", Bits: 8},
		},
		*fooFromEth, *fooFromFoo, *fooFromBar,
	)
	fooSpec.ChainEnd = &vocab.ChainEndConst{Name: "FOO_CHAIN_END_S", FieldName: "s", Bits: 1, Value: 1}
	barSpec := newSpecWithConsts(
		"bar", "bar_h",
		[]vocab.Field{
			{Name: "pad", Bits: 16},
			{Name: "nxt", Bits: 8},
		},
		*barFromEth,
	)

	mkGroup := func(a, b *ir.LayerInstance) *ir.LayerInstance {
		return &ir.LayerInstance{LayerPos: 1, Alternation: []*ir.LayerInstance{a, b}}
	}
	cases := []struct {
		name      string
		alts      []*ir.LayerInstance
		altConsts []*vocab.DispatchConst
	}{
		{
			name: "foo_then_bar",
			alts: []*ir.LayerInstance{
				{Spec: fooSpec, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: fooFromEth}},
				{Spec: barSpec, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: barFromEth}},
			},
			altConsts: []*vocab.DispatchConst{fooFromFoo, fooFromBar},
		},
		{
			name: "bar_then_foo",
			alts: []*ir.LayerInstance{
				{Spec: barSpec, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: barFromEth}},
				{Spec: fooSpec, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: fooFromEth}},
			},
			altConsts: []*vocab.DispatchConst{fooFromBar, fooFromFoo},
		},
		{
			name: "same_spec_diverged",
			alts: []*ir.LayerInstance{
				{Spec: fooSpec, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: fooFromEth}},
				{Spec: fooSpec, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: fooFromEth}},
			},
			altConsts: []*vocab.DispatchConst{fooFromFoo, fooFromFoo},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eth := &ir.LayerInstance{Spec: ethSpec}
			group := mkGroup(tc.alts[0], tc.alts[1])
			child := &ir.LayerInstance{
				LayerPos: 2,
				Spec:     fooSpec,
				Dispatch: &ir.DispatchChoice{
					Type:          vocab.DispatchField,
					Const:         tc.altConsts[0],
					AltConsts:     tc.altConsts,
					IsAltDiverged: true,
				},
			}
			p := &ir.Program{Layers: []*ir.LayerInstance{eth, group, child}}
			out, err := Gen(p, Capabilities{})
			if err != nil {
				t.Fatal(err)
			}
			// Both edges test nxt == 7. Only foo must first test s
			// (the high bit of byte zero) against the same miss label.
			member, ended := 0, false
			for _, ins := range out.Main {
				if ins.Reference() != dslReject {
					continue
				}
				if ins.OpCode.JumpOp() == asm.JEq && ins.Constant == 0x80 {
					ended = true
				}
				if ins.OpCode.JumpOp() == asm.JNE && ins.Constant == 7 {
					if member >= len(tc.alts) {
						t.Fatal("extra field check")
					}
					if ended != (tc.alts[member].Spec == fooSpec) {
						t.Errorf("member %d: chain-end check before edge = %v", member, ended)
					}
					member++
					ended = false
				}
			}
			if member != len(tc.alts) {
				t.Errorf("got %d field checks, want %d", member, len(tc.alts))
			}
		})
	}

	fooSpec.FlagTriggers = []vocab.FlagTrigger{{}}
	self := &ir.LayerInstance{Spec: fooSpec}
	_, err := genAltMemberDispatch(self, self, fooFromFoo, queriedOptions{}, true, false, dslReject)
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "variable-length") {
		t.Fatalf("variable-length self edge: %v", err)
	}
}

func TestGenAlternationDivergedNoCheckMember(t *testing.T) {
	innerEthSpec := newSpec("eth", "eth_h",
		vocab.Field{Name: "dst", Bits: 48},
		vocab.Field{Name: "src", Bits: 48},
		vocab.Field{Name: "ethertype", Bits: 16},
	)
	mplsSpec := newSpec("mpls", "mpls_h", vocab.Field{Name: "stack", Bits: 32})
	mplsFromEth := &vocab.DispatchConst{
		Type: vocab.DispatchField, Name: "KUNAI_MPLS_ETH_ETHERTYPE",
		Parent: "eth", FieldName: "ethertype", Bits: 16, Value: 0x8847,
	}
	ethFromVlan := &vocab.DispatchConst{
		Type: vocab.DispatchField, Name: "KUNAI_ETH_VLAN_ETHERTYPE",
		Parent: "vlan", FieldName: "ethertype", Bits: 16, Value: 0x6558,
	}
	ethFromMpls := &vocab.DispatchConst{
		Type: vocab.DispatchNoCheck, Name: "KUNAI_ETH_MPLS_NO_CHECK",
		Parent: "mpls", Bool: true,
	}

	build := func(firstNoCheck, noCheckVal bool) *ir.Program {
		nc := *ethFromMpls
		nc.Bool = noCheckVal
		vlanAlt := &ir.LayerInstance{LayerPos: 1, Spec: vlanSpecForChain, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: vlanFromEthConst}}
		mplsAlt := &ir.LayerInstance{LayerPos: 1, Spec: mplsSpec, Dispatch: &ir.DispatchChoice{Type: vocab.DispatchField, Const: mplsFromEth}}
		alts := []*ir.LayerInstance{vlanAlt, mplsAlt}
		consts := []*vocab.DispatchConst{ethFromVlan, &nc}
		if firstNoCheck {
			alts = []*ir.LayerInstance{mplsAlt, vlanAlt}
			consts = []*vocab.DispatchConst{&nc, ethFromVlan}
		}
		eth := &ir.LayerInstance{LayerPos: 0, Spec: ethSpec}
		group := &ir.LayerInstance{LayerPos: 1, Alternation: alts}
		child := &ir.LayerInstance{
			LayerPos: 2,
			Spec:     innerEthSpec,
			Dispatch: &ir.DispatchChoice{
				Type:          consts[0].Type,
				Const:         consts[0],
				AltConsts:     consts,
				IsAltDiverged: true,
			},
		}
		return &ir.Program{Layers: []*ir.LayerInstance{eth, group, child}}
	}

	for _, firstNoCheck := range []bool{false, true} {
		out, err := Gen(build(firstNoCheck, true), Capabilities{})
		if err != nil {
			t.Fatalf("Gen(firstNoCheck=%v): %v", firstNoCheck, err)
		}
		sawDone := false
		for _, ins := range out.Main {
			if strings.HasPrefix(ins.Symbol(), "dsl_altdisp_done_") {
				sawDone = true
			}
		}
		if !sawDone {
			t.Errorf("firstNoCheck=%v: expected dsl_altdisp_done landing", firstNoCheck)
		}
	}

	if _, err := Gen(build(false, false), Capabilities{}); err == nil {
		t.Fatal("expected error when diverged NO_CHECK const has Bool=false")
	}
}
