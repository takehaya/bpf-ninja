package codegen

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/kunai/resolve"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// A fixed-length option arm of a (counter, kind) walk whose counter is no
// proven region end (parse_ws consumes bytes without decrementing it)
// cannot hand its length to a shared advance: it checks the option's
// length byte itself and jumps to the default arm. The bundled protocols
// all take the shared advance, so this pins the other lowering.
func TestCounterKindFixedLengthArmWithoutRegionCounter(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/eth.p4": &fstest.MapFile{Data: []byte(`
header eth_h { bit<48> dst; bit<48> src; bit<16> ethertype; }
parser EthParser(packet_in pkt, out eth_h hdr) {
    state start { pkt.extract(hdr); transition accept; }
}
`)},
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h     { bit<8> ihl; bit<24> _pad; }
header foo_mss_h { bit<8> kind; bit<8> length; bit<16> value; }
header foo_ws_h  { bit<8> kind; bit<8> length; bit<8> shift;  bit<8> _pad; }
const bit<16> KUNAI_FOO_ETH_ETHERTYPE = 0x0800;
const bit<8>  FOO_PARSER_MAX_DEPTH = 8;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h hdr, out foo_mss_h mss, out foo_ws_h ws) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set(((bit<8>)(hdr.ihl - 1)) << 5);
        transition select(hdr.ihl) {
            1:       accept;
            default: walk;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _):  accept;
            (false, 2):  parse_mss;
            (false, 3):  parse_ws;
            (false, _):  parse_unknown;
        }
    }
    state parse_mss     { pkt.extract(mss); pc.decrement(4); transition select(mss.length) { 4: walk; default: reject; } }
    state parse_ws      { pkt.extract(ws);  transition walk; }
    state parse_unknown {
        pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]);
        pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3);
        transition walk;
    }
}
`)},
	}
	specs, err := vocab.Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("vocab.Load: %v", err)
	}
	f, err := parser.Parse("eth/foo where foo.options.ws.shift == 7", "", nil)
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
	// The arm of kind 2 (MSS): from its kind compare to its skip landing.
	kindCompare := asm.JNE.Imm(asm.R0, 0, "").OpCode
	var arm []string
	skip := ""
	for _, ins := range out.Callbacks {
		if skip == "" && ins.OpCode == kindCompare && ins.Constant == 2 && strings.HasSuffix(ins.Reference(), "_skip") {
			skip = ins.Reference()
		}
		if skip == "" {
			continue
		}
		line := fmt.Sprint(ins)
		if sym := ins.Symbol(); sym != "" {
			line = sym + ": " + line
		}
		arm = append(arm, line)
		if ins.Symbol() == skip {
			break
		}
	}
	want := []string{
		// The length byte of the extracted option, checked against the
		// option's fixed length (4), then the default arm's advance.
		"JNEImm dst: r0 off: -1 imm: 2 <dsl_pm_foo_1_0_tlvcb_5_skip>",
		"MovReg dst: r1 src: r3",
		"AddImm dst: r1 imm: 1",
		"JGTImm dst: r1 off: -1 imm: 511 <dsl_pm_foo_1_0_walk_cb_reject>",
		"MovReg dst: r0 src: r4",
		"AddReg dst: r0 src: r1",
		"AddImm dst: r0 imm: 1",
		"JGTReg dst: r0 off: -1 src: r5 <dsl_pm_foo_1_0_walk_cb_reject>",
		"JGTReg dst: r0 off: -1 src: r6 <dsl_pm_foo_1_0_walk_cb_reject>",
		"LdXMemB dst: r0 src: r0 off: -1 imm: 0",
		"JNEImm dst: r0 off: -1 imm: 4 <dsl_pm_foo_1_0_walk_cb_reject>",
		"Ja off: -1 <dsl_pm_foo_1_0_default_4>",
		"dsl_pm_foo_1_0_tlvcb_5_skip: MovReg dst: r3 src: r3",
	}
	if !slices.Equal(arm, want) {
		t.Errorf("fixed-length arm:\n%s\nwant:\n%s", strings.Join(arm, "\n"), strings.Join(want, "\n"))
	}
}
