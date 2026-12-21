package codegen

import (
	"testing"
	"testing/fstest"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/kunai/resolve"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

func TestDispatchClause32BitUsesJump32(t *testing.T) {
	spec := newSpec("parent", "parent_h",
		vocab.Field{Name: "tag", Bits: 8},
		vocab.Field{Name: "flags", Bits: 32},
	)
	dc := &vocab.DispatchConst{
		Type:   vocab.DispatchField,
		Name:   "KUNAI_CHILD_PARENT",
		Parent: "parent",
		Clauses: []vocab.DispatchClause{
			{Preds: []vocab.DispatchFieldPred{
				{FieldName: "flags", Op: vocab.DispatchPredMaskEq, Lo: 0x80000000, Mask: 0x80000000},
			}},
		},
	}
	fixed, err := emitFieldDispatchCheck(spec, dc, 5, asm.R3, nil, "fail", newLabeler())
	if err != nil {
		t.Fatal(err)
	}
	bounded, err := emitFieldDispatchCheckBounded(spec, dc, asm.R4, asm.R5, asm.R3, -5, "fail", newLabeler())
	if err != nil {
		t.Fatal(err)
	}
	for name, insns := range map[string]asm.Instructions{"fixed": fixed, "bounded": bounded} {
		if got := insns[len(insns)-1].OpCode.Class(); got != asm.Jump32Class {
			t.Errorf("%s 32-bit compare class = %v, want %v", name, got, asm.Jump32Class)
		}
	}
}

func TestDispatchClause16BitRangeUsesHostToBE(t *testing.T) {
	out, err := genMultiValueVocab(t, `
const bool KUNAI_FOO_ETH = eth.ethertype <= 0x05DC;
`, "eth/foo")
	if err != nil {
		t.Fatalf("Gen: %v", err)
	}
	sawSwap := false
	sawJGT := false
	for _, ins := range out.Main {
		if ins.OpCode == asm.HostTo(asm.BE, asm.R3, asm.Half).OpCode {
			sawSwap = true
		}
		if ins.OpCode.JumpOp() == asm.JGT && ins.Constant == 0x05DC {
			sawJGT = true
		}
	}
	if !sawSwap || !sawJGT {
		t.Errorf("sawSwap=%v sawJGT=%v; want both true for eth.ethertype <= 0x05DC", sawSwap, sawJGT)
	}
}

func TestDispatchClause24BitSubByteAndSelfLoopCompile(t *testing.T) {
	fs := fstest.MapFS{
		"vocab/eth.p4": &fstest.MapFile{Data: []byte(`
header eth_h { bit<48> dst; bit<48> src; bit<16> ethertype; }
parser EthParser(packet_in pkt, out eth_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
		"vocab/snap.p4": &fstest.MapFile{Data: []byte(`
header snap_h { bit<24> oui; bit<16> pid; }
const bool KUNAI_SNAP_ETH = eth.ethertype <= 0x05DC;
const bool KUNAI_SNAP_SNAP = snap.oui >= 0x000001 && snap.oui <= 0x0000FF;
parser SnapParser(packet_in pkt, out snap_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
		"vocab/sub.p4": &fstest.MapFile{Data: []byte(`
header sub_h { bit<4> ver; bit<4> kind; bit<8> pad; }
const bool KUNAI_SUB_SNAP = snap.oui == 0x000000 && snap.pid == 0x0800;
parser SubParser(packet_in pkt, out sub_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
		"vocab/leaf.p4": &fstest.MapFile{Data: []byte(`
header leaf_h { bit<8> x; }
const bool KUNAI_LEAF_SUB = sub.ver == 4 && (sub.kind == 1 || sub.kind == 2);
parser LeafParser(packet_in pkt, out leaf_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
	}
	specs, err := vocab.Load(fs, "vocab")
	if err != nil {
		t.Fatalf("vocab.Load: %v", err)
	}
	for _, expr := range []string{
		"eth/snap/sub/leaf",
		"eth/snap+/sub/leaf",
		"eth/snap?",
		"eth/snap/sub?",
	} {
		t.Run(expr, func(t *testing.T) {
			f, err := parser.Parse(expr, "", nil)
			if err != nil {
				t.Fatalf("parser.Parse: %v", err)
			}
			prog, err := resolve.Resolve(f, specs, nil)
			if err != nil {
				t.Fatalf("resolve.Resolve: %v", err)
			}
			out, err := Gen(prog, Capabilities{})
			if err != nil {
				t.Fatalf("Gen: %v", err)
			}
			if err := ValidateJumpDisplacements(out.Main); err != nil {
				t.Fatalf("ValidateJumpDisplacements(Main): %v", err)
			}
			if len(out.Callbacks) > 0 {
				if err := ValidateJumpDisplacements(out.Callbacks); err != nil {
					t.Fatalf("ValidateJumpDisplacements(Callbacks): %v", err)
				}
			}
		})
	}
}
