package codegen

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// TestLoopStateHiddenBeforeCall pins that the instructions right before
// every bpf_loop call negate each main-frame slot the callback stores to
// twice (emitLoopCall), for every emitter that starts a loop.
func TestLoopStateHiddenBeforeCall(t *testing.T) {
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
	} {
		out := genBundled(t, tc.expr)
		stored := map[string][]int16{} // callback name -> main-frame slots it stores to
		var cb string
		for _, ins := range out.Callbacks {
			if fn := btf.FuncMetadata(&ins); fn != nil {
				cb = fn.Name
			}
			if ins.OpCode.Class().IsStore() && ins.Dst != asm.R10 {
				stored[cb] = append(stored[cb], ins.Offset+bpfLoopCtxOffsetSlot)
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
			for _, slot := range slots {
				for _, w := range (asm.Instructions{
					asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord), asm.Neg.Imm(asm.R3, 0), asm.Neg.Imm(asm.R3, 0), asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord),
				}) {
					want = append(want, fmt.Sprint(w))
				}
			}
			var have []string
			for _, h := range out.Main[i-5-len(want) : i-5] {
				have = append(have, fmt.Sprint(h))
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
	} {
		if slots, err := loopWrittenSlots(asm.Instructions{ins}); err == nil {
			t.Errorf("%v: slots %v, want an error", ins, slots)
		}
	}
}
