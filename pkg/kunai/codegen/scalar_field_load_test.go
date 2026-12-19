package codegen

import (
	"testing"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
)

// TestEmitScalarFieldLoadContract pins what the bracket and where
// emitters rely on from emitScalarFieldLoad at a bracket site (R4
// anchored, the one bpf_loop callbacks replay), for every shape it reads
// (a primary field, a slice, a sub-byte field, a gated aux, a static
// entry, a walked entry, and 3- and 6-byte fields read as two chunks):
// R10 is never touched; the last instruction
// loads R3; every jump takes the site's fail label, or dslReject for the
// window bounds check emitFieldLoad owns, and a gated aux or a walked
// entry does reach the fail label; and the returned width matches the
// load.
func TestEmitScalarFieldLoadContract(t *testing.T) {
	cases := []struct {
		expr     string
		layer    int
		bytes    int
		failable bool
	}{
		{"eth/ipv4[ttl == 64]/tcp", 1, 1, false},
		{"eth/ipv4[src[24:32] == 5]/tcp", 1, 1, false},
		{"eth/ipv4[flags == 2]/tcp", 1, 1, false},
		{"eth/ipv4/udp/gtp[opt.next_ext == 0]/ipv4/tcp", 3, 1, true},
		{"eth/ipv6/srv6[segments[1].addr[96:128] == 5]/tcp", 2, 4, false},
		{"eth/ipv6[dst[60:124] == 5]/tcp", 1, 8, false},
		{"eth/ipv6/srv6[segments[1].addr[60:124] == 5]/tcp", 2, 8, false},
		{"eth/ipv6[exts[1].next_header == 6]/tcp", 1, 1, true},
		{"eth/ipv4/udp/gtp[exts[1].next_ext == 0]/ipv4/tcp", 3, 1, true},
		{"eth/ipv4/udp/vxlan[vni == 100]", 3, 3, false},
		{"eth/ipv4/udp/pfcp[node.seq == 7]", 3, 3, true},
		{"eth/ipv6[exts[0]._opts == 0]/tcp", 1, 6, false},
		{"eth/ipv6[exts[1]._opts == 0]/tcp", 1, 6, true},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			prog := parseResolveBundled(t, tc.expr)
			ref := prog.Layers[tc.layer].Predicates[0].Field
			site := predicateLoadSite(nil)
			site.fail = "fail"
			insns, bytes, size, err := emitScalarFieldLoad(ref, site)
			if err != nil {
				t.Fatalf("emitScalarFieldLoad: %v", err)
			}
			if bytes != tc.bytes {
				t.Errorf("bytes = %d, want %d", bytes, tc.bytes)
			}
			reachesFail := false
			for _, ins := range insns {
				reachesFail = reachesFail || ins.Reference() == "fail"
				if ins.Dst == asm.R10 || ins.Src == asm.R10 {
					t.Errorf("%v touches R10", ins)
				}
				if ins.OpCode.Class().IsJump() && ins.Reference() != "fail" && ins.Reference() != dslReject {
					t.Errorf("%v jumps to %q, want the site's fail label", ins, ins.Reference())
				}
			}
			if reachesFail != tc.failable {
				t.Errorf("a jump to the fail label: %v, want %v", reachesFail, tc.failable)
			}
			if len(insns) == 0 {
				t.Fatal("no instructions")
			}
			last := insns[len(insns)-1]
			if last.OpCode.Class() != asm.LdXClass || last.Dst != asm.R3 || last.OpCode.Size() != size {
				t.Errorf("last insn %v, want a %v load into R3", last, size)
			}
		})
	}
}

// TestEmitScalarFieldLoadChunks pins how a 3- or 6-byte field is read at
// each kind of site: its bytes are proved in bounds once, then the
// trailing chunk loads into R2 and the leading chunk into R3, both
// inside the field. A field at a constant offset is read below the end
// pointer the proof leaves in R3, through any anchor, and writes no
// other register; an entry the walk located is read off R5.
func TestEmitScalarFieldLoadChunks(t *testing.T) {
	type load struct {
		dst, src asm.Register
		off      int16
		size     asm.Size
	}
	vni := parseResolveBundled(t, "eth/ipv4/udp/vxlan[vni == 100]").Layers[3].Predicates[0].Field
	seq := parseResolveBundled(t, "eth/ipv4/udp/pfcp[sess.seq == 9]").Layers[3].Predicates[0].Field
	opts0 := parseResolveBundled(t, "eth/ipv6[exts[0]._opts == 0]/tcp").Layers[1].Predicates[0].Field
	opts1 := parseResolveBundled(t, "eth/ipv6[exts[1]._opts == 0]/tcp").Layers[1].Predicates[0].Field
	for _, tc := range []struct {
		name   string
		ref    *ir.FieldRef
		anchor layerAnchor
		tail   load
		lead   load
		// proofs is the number of end-pointer checks against R1; -1 skips
		// the count (a walk makes its own).
		proofs int
	}{
		{"3 bytes, R4", vni, r4Anchor(), load{asm.R2, asm.R3, -1, asm.Byte}, load{asm.R3, asm.R3, -3, asm.Half}, 1},
		{"3 bytes, slot", vni, slotAnchor(-240), load{asm.R2, asm.R3, -1, asm.Byte}, load{asm.R3, asm.R3, -3, asm.Half}, 1},
		{"3 bytes, absolute", vni, absAnchor(42), load{asm.R2, asm.R3, -1, asm.Byte}, load{asm.R3, asm.R3, -3, asm.Half}, 1},
		// The gate is one more read (of the flags byte).
		{"3 bytes, gated aux", seq, r4Anchor(), load{asm.R2, asm.R3, -1, asm.Byte}, load{asm.R3, asm.R3, -3, asm.Half}, 2},
		{"6 bytes, entry 0", opts0, r4Anchor(), load{asm.R2, asm.R3, -2, asm.Half}, load{asm.R3, asm.R3, -6, asm.Word}, 1},
		// _opts is bytes 2..7 of the entry R5 points at.
		{"6 bytes, walked entry", opts1, r4Anchor(), load{asm.R2, asm.R5, 6, asm.Half}, load{asm.R3, asm.R5, 2, asm.Word}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := predicateLoadSite(nil)
			site.gate, site.load = tc.anchor, tc.anchor
			insns, _, size, err := emitScalarFieldLoad(tc.ref, site)
			if err != nil {
				t.Fatalf("emitScalarFieldLoad: %v", err)
			}
			if len(insns) < 2 {
				t.Fatalf("%d instructions", len(insns))
			}
			if size != tc.lead.size {
				t.Errorf("returned size %v, want the leading chunk's %v", size, tc.lead.size)
			}
			for i, want := range []load{tc.tail, tc.lead} {
				ins := insns[len(insns)-2+i]
				got := load{ins.Dst, ins.Src, ins.Offset, ins.OpCode.Size()}
				if ins.OpCode.Class() != asm.LdXClass || got != want {
					t.Errorf("load %d: %v, want %+v", i, ins, want)
				}
			}
			proofs := 0
			for _, ins := range insns {
				if ins.OpCode.Class().IsJump() && ins.OpCode.Source() == asm.RegSource && ins.Src == asm.R1 {
					proofs++
				}
				if tc.proofs >= 0 && ins.Dst != asm.R2 && ins.Dst != asm.R3 && !ins.OpCode.Class().IsJump() {
					t.Errorf("%v writes a register other than R2 and R3", ins)
				}
			}
			if tc.proofs >= 0 && proofs != tc.proofs {
				t.Errorf("%d end-pointer checks, want %d", proofs, tc.proofs)
			}
		})
	}
}

// TestEmitScalarFieldLoadVariableOffset7 pins the bounds proof of a
// 7-byte field at a runtime offset (R4 or a slot anchor): the scalar is
// clamped to ScratchBufSize - 7 before the end pointer is formed, which
// is what bounds the read of a PTR_TO_MAP_VALUE scratch (the verifier
// narrows nothing through the pointer compare there, boundedScalarEnd),
// the end pointer is 7 past the field's start, and both Words load from
// inside those 7 bytes. No bundled field is 7 bytes wide.
func TestEmitScalarFieldLoadVariableOffset7(t *testing.T) {
	ref := subByteFieldRef(8, 56)
	for name, anchor := range map[string]layerAnchor{"r4": r4Anchor(), "slot": slotAnchor(-240)} {
		t.Run(name, func(t *testing.T) {
			site := predicateLoadSite(nil)
			site.gate, site.load = anchor, anchor
			insns, bytes, size, err := emitScalarFieldLoad(ref, site)
			if err != nil {
				t.Fatalf("emitScalarFieldLoad: %v", err)
			}
			if bytes != 7 || size != asm.Word {
				t.Fatalf("bytes, size = %d, %v; want 7, Word", bytes, size)
			}
			if len(insns) < 6 {
				t.Fatalf("%d instructions:\n%v", len(insns), insns)
			}
			// ..., clamp, R3 = R0 + scalar, R3 += 7, end check, tail, lead.
			n := len(insns)
			clamp, add, end, tail, lead := insns[n-6], insns[n-4], insns[n-3], insns[n-2], insns[n-1]
			if clamp.OpCode != asm.JGT.Op(asm.ImmSource) || clamp.Dst != asm.R3 || clamp.Constant != ScratchBufSize-7 || clamp.Reference() != dslReject {
				t.Errorf("pre-clamp %v, want JGT R3, %d -> %s", clamp, ScratchBufSize-7, dslReject)
			}
			if add.OpCode != asm.Add.Op(asm.ImmSource) || add.Dst != asm.R3 || add.Constant != 7 {
				t.Errorf("end adjustment %v, want Add R3, 7", add)
			}
			if end.OpCode != asm.JGT.Op(asm.RegSource) || end.Dst != asm.R3 || end.Src != asm.R1 {
				t.Errorf("end check %v, want JGT R3, R1", end)
			}
			if tail.OpCode != asm.LoadMemOp(asm.Word) || tail.Dst != asm.R2 || tail.Src != asm.R3 || tail.Offset != -4 {
				t.Errorf("trailing chunk %v, want a Word into R2 from R3-4", tail)
			}
			if lead.OpCode != asm.LoadMemOp(asm.Word) || lead.Dst != asm.R3 || lead.Src != asm.R3 || lead.Offset != -7 {
				t.Errorf("leading chunk %v, want a Word into R3 from R3-7", lead)
			}
		})
	}
}

// TestFieldLoadChunks pins the two loads of a 3-, 5-, 6- and 7-byte
// field: they cover every byte of the field and none outside it, and
// emitFieldValue composes them into the field's big-endian value. The
// registers start as the loads leave them on a little-endian host.
func TestFieldLoadChunks(t *testing.T) {
	field := []byte{0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7}
	le := func(b []byte) uint64 {
		var v uint64
		for i := len(b) - 1; i >= 0; i-- {
			v = v<<8 | uint64(b[i])
		}
		return v
	}
	for _, n := range []int{3, 5, 6, 7} {
		lead, tail, err := fieldLoadChunks(n)
		if err != nil {
			t.Fatalf("fieldLoadChunks(%d): %v", n, err)
		}
		if !isMultiChunkBytes(n) || tail == asm.InvalidSize {
			t.Fatalf("%d bytes: not read as two chunks", n)
		}
		ln, tn := lead.Sizeof(), tail.Sizeof()
		if ln > n || tn > n || ln+tn < n {
			t.Fatalf("%d bytes: chunks of %d and %d bytes do not cover the field from inside", n, ln, tn)
		}
		reg := map[asm.Register]uint64{asm.R3: le(field[:ln]), asm.R2: le(field[n-tn : n])}
		for _, ins := range emitFieldValue(&ir.FieldRef{}, n, lead) {
			switch ins.OpCode.ALUOp() {
			case asm.Swap:
				width := int(ins.Constant) / 8
				reg[ins.Dst] = byteSwap(reg[ins.Dst]&(1<<(8*width)-1), width)
			case asm.LSh:
				reg[ins.Dst] <<= uint(ins.Constant)
			case asm.Or:
				reg[ins.Dst] |= reg[ins.Src]
			default:
				t.Fatalf("%d bytes: unexpected %v", n, ins)
			}
		}
		var want uint64
		for _, b := range field[:n] {
			want = want<<8 | uint64(b)
		}
		if reg[asm.R3] != want {
			t.Errorf("%d bytes: value %#x, want %#x", n, reg[asm.R3], want)
		}
	}
	for _, n := range []int{1, 2, 4, 8} {
		if _, tail, err := fieldLoadChunks(n); err != nil || tail != asm.InvalidSize || isMultiChunkBytes(n) {
			t.Errorf("%d bytes: tail %v, err %v; want one load", n, tail, err)
		}
	}
}

// TestEmitScalarFieldLoadAnchors pins which anchor each part of the read
// goes through: an aux's gating through the gate anchor, the field
// through the load anchor (a bracket predicate behind a write-back
// overlay gates off R4 but reads through the overlay slot), and a walked
// entry from the gate anchor with the site's fail label, as
// predicateLoadSite builds it.
func TestEmitScalarFieldLoadAnchors(t *testing.T) {
	readsSlot := func(insns asm.Instructions) bool {
		for _, ins := range insns {
			if ins.OpCode.Class() == asm.LdXClass && ins.Src == asm.R10 && ins.Offset == -240 {
				return true
			}
		}
		return false
	}
	gated := parseResolveBundled(t, "eth/ipv4/udp/gtp[opt.next_ext == 0]/ipv4/tcp").Layers[3].Predicates[0].Field
	primary := parseResolveBundled(t, "eth/ipv4[ttl == 64]/tcp").Layers[1].Predicates[0].Field
	walked := parseResolveBundled(t, "eth/ipv6[exts[1].next_header == 6]/tcp").Layers[1].Predicates[0].Field
	for _, tc := range []struct {
		name       string
		gate, load layerAnchor
		ref        *ir.FieldRef
		want       bool
	}{
		{"primary through the load slot", r4Anchor(), slotAnchor(-240), primary, true},
		{"primary ignores the gate slot", slotAnchor(-240), r4Anchor(), primary, false},
		{"gating through the gate slot", slotAnchor(-240), r4Anchor(), gated, true},
		{"walked entry from the gate slot", slotAnchor(-240), r4Anchor(), walked, true},
		{"walked entry ignores the load slot", r4Anchor(), slotAnchor(-240), walked, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := predicateLoadSite(nil)
			site.gate, site.load = tc.gate, tc.load
			insns, _, _, err := emitScalarFieldLoad(tc.ref, site)
			if err != nil {
				t.Fatalf("emitScalarFieldLoad: %v", err)
			}
			if got := readsSlot(insns); got != tc.want {
				t.Errorf("reads slot -240: %v, want %v", got, tc.want)
			}
		})
	}
	insns, _, _, err := emitScalarFieldLoad(walked, predicateLoadSite(nil))
	if err != nil {
		t.Fatalf("emitScalarFieldLoad: %v", err)
	}
	for _, ins := range insns {
		if ins.OpCode.Class().IsJump() && ins.Reference() != dslReject {
			t.Errorf("predicateLoadSite: %v jumps to %q, want %q", ins, ins.Reference(), dslReject)
		}
	}
}
