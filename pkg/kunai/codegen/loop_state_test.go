package codegen

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/takehaya/bpf-ninja/pkg/kunai/dslvocab"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// TestLoopStateHiddenBeforeCall pins that the instructions right before
// every bpf_loop call hide each main-frame slot the callback stores to from
// the verifier (emitLoopCall), for every emitter that starts a loop.
func TestLoopStateHiddenBeforeCall(t *testing.T) {
	specs, err := vocab.Load(fstest.MapFS{
		"vocab/eth.p4": {Data: []byte("header eth_h { bit<48> dst; bit<48> src; bit<16> type; }\nparser E(packet_in pkt, out eth_h h) { state start { pkt.extract(h); transition accept; } }")},
		"vocab/var.p4": {Data: []byte(`
const bit<16> KUNAI_VAR_ETH_ETHERTYPE = 0x88b6;
const bit<8> VAR_MAX_DEPTH = 3;
@kunai_variable_tail[len_field=n, scale=1]
header var_h { bit<8> n; }
@kunai_variable_tail[len_field=pad, scale=1]
header e_h { bit<8> k; bit<8> pad; }
parser V(packet_in pkt, out var_h h, out e_h[4] s) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 0: accept; default: push; } }
    state push { pkt.extract(s.next); transition walk; }
}`)},
	}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	bundled, err := dslvocab.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(specs, bundled)
	for _, tc := range []struct {
		expr string
		want []int // slots each loop of the filter hides, in program order
	}{
		{"eth/vlan+/ipv4", []int{1}},                                                            // the cursor
		{"eth/vlan@v+/ipv4 where v.tci == 5", []int{2}},                                         // and the start of the last tag
		{"eth/ipv6/tcp", []int{2}},                                                              // the cursor and the write-back of next_header
		{"eth/ipv6 where ipv6.exts[2].next_header == 60", []int{3}},                             // and the push count
		{"eth/ipv4 where ipv4.options.RR.exists", []int{2}},                                     // the cursor and one position
		{"eth/ipv4 where ipv4.options.RR.exists or ipv4.options.ROUTER_ALERT.exists", []int{3}}, // and another
		{"eth/ipv4/udp/geneve where geneve.options.OVN.exists", []int{2}},                       // the cursor and one position; the end of the options is only read
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]", []int{2}},                            // the cursor and the accumulator
		{"eth/ipv6/srv6 where any(srv6.segments.addr == fc00::1)", []int{2, 1}},                 // the ipv6 walk, then the flag of any()
		{"eth/ipv6/srv6 where all(srv6.segments.addr == fc00::1)", []int{2, 1}},                 // and of all()
		{"eth/var where var.s[1].k == 7", []int{3}},                                             // the cursor, the push count and one entry
		{"eth/var where var.s[0].k == 7 or any(var.s.k == 8)", []int{6}},                        // the four entries, stored through one computed address
	} {
		out := genWith(t, specs, tc.expr)
		stored := map[string][]int16{} // callback name -> main-frame slots it stores to
		var cb string
		for i, ins := range out.Callbacks {
			if fn := btf.FuncMetadata(&ins); fn != nil {
				cb = fn.Name
			}
			if !ins.OpCode.Class().IsStore() || ins.Dst == asm.R10 {
				continue
			}
			n := int64(1)
			if ins.Dst != asm.R2 {
				// slot n of the entries of a stack: if n >= N skip; n <<= 3; addr = R2; addr += n
				guard := out.Callbacks[i-4]
				if guard.OpCode.JumpOp() != asm.JGE || guard.Dst != out.Callbacks[i-1].Src || out.Callbacks[i-2].Src != asm.R2 {
					t.Fatalf("%s: %v stores to an unknown slot", tc.expr, ins)
				}
				n = guard.Constant
			}
			for k := range n {
				stored[cb] = append(stored[cb], ins.Offset+bpfLoopCtxOffsetSlot+int16(8*k))
			}
		}
		var got []int
		for i, ins := range out.Main {
			if !ins.IsBuiltinCall() || ins.Constant != int64(asm.FnLoop) {
				continue
			}
			// Five instructions load the arguments; the second names the callback.
			slots := stored[out.Main[i-4].Reference()]
			slices.Sort(slots)
			slots = slices.Compact(slots)
			got = append(got, len(slots))
			var want []string
			if len(slots) > 0 {
				cb := out.Main[i-4].Reference()
				add := asm.StoreXAdd(asm.R10, asm.R3, asm.DWord)
				add.Offset = slots[0]
				hide := asm.Instructions{
					// the first 8 bytes of the packet window, or what an atomic add leaves in the first slot
					asm.LoadMem(asm.R1, asm.R10, bpfLoopCtxScratchStartSlot, asm.DWord),
					asm.LoadMem(asm.R3, asm.R10, bpfLoopCtxScratchEndSlot, asm.DWord),
					asm.Mov.Reg(asm.R2, asm.R1),
					asm.Add.Imm(asm.R2, 8),
					asm.JGT.Reg(asm.R2, asm.R3, cb+"_hide_short"),
					asm.LoadMem(asm.R1, asm.R1, 0, asm.DWord),
					asm.Ja.Label(cb + "_hide"),
					asm.Mov.Imm(asm.R3, 0).WithSymbol(cb + "_hide_short"),
					add,
					asm.LoadMem(asm.R1, asm.R10, slots[0], asm.DWord),
				}
				for k, slot := range slots {
					load := asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord)
					if k == 0 {
						load = load.WithSymbol(cb + "_hide")
					}
					hide = append(hide, load, asm.Xor.Reg(asm.R3, asm.R1), asm.Xor.Reg(asm.R3, asm.R1), asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord))
				}
				for _, w := range hide {
					// Sprint leaves out the label an instruction carries.
					want = append(want, fmt.Sprint(w.Symbol(), " ", w))
				}
			}
			var have []string
			for _, h := range out.Main[i-5-len(want) : i-5] {
				have = append(have, fmt.Sprint(h.Symbol(), " ", h))
			}
			if !slices.Equal(have, want) {
				t.Errorf("%s: before the call of %s:\n%s\nwant\n%s", tc.expr, out.Main[i-4].Reference(), strings.Join(have, "\n"), strings.Join(want, "\n"))
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: loops hide %v slots, want %v", tc.expr, got, tc.want)
		}
	}
}

// TestLoopWrittenSlotsRefusesOtherStores: a store the slot list cannot
// describe is a codegen error, not a slot left as a known constant.
func TestLoopWrittenSlotsRefusesOtherStores(t *testing.T) {
	for _, ins := range []asm.Instruction{
		asm.StoreMem(asm.R6, 0, asm.R0, asm.DWord),
		asm.StoreMem(asm.R2, 0, asm.R0, asm.Word),
		asm.StoreMem(asm.R1, 0, asm.R0, asm.DWord), // a computed address without its slots
	} {
		if slots, err := loopWrittenSlots(asm.Instructions{ins}); err == nil {
			t.Errorf("%v: slots %v, want an error", ins, slots)
		}
	}
}
