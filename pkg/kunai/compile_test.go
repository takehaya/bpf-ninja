package kunai

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	cgskbhost "github.com/takehaya/bpf-ninja/pkg/kunai/host/cgroupskb"
	xdphost "github.com/takehaya/bpf-ninja/pkg/kunai/host/xdp"
	"github.com/takehaya/bpf-ninja/pkg/kunai/protocols"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// compileForTest wraps Compile with the zero Capabilities so most
// tests stay terse and target-agnostic. Tests that need action atoms
// pass xdphost.FexitCapabilities() explicitly. Callers that need the
// CaptureInfo or the callback subprograms should invoke Compile
// directly.
func compileForTest(expr string) (asm.Instructions, error) {
	out, err := Compile(expr, codegen.Capabilities{})
	return out.Instructions(), err
}

// TestCompileConcurrently compiles filters of the bundled protocols at the
// same time; they share one loaded vocabulary, which no compile may write to.
// It proves this under `go test -race`.
func TestCompileConcurrently(t *testing.T) {
	exprs := []string{
		"eth/ipv4",
		"eth/ipv4/tcp where tcp.options.MSS.value == 1460",
		"eth/ipv4/tcp where tcp.options.valid and tcp.options.SACK.length == 10",
		"eth/ipv6/srv6 where srv6.segments[0].addr == fc00::1",
		"eth/ipv6/tcp",
		"eth/vlan/ipv4/udp/vxlan/eth/ipv4",
		"eth/ipv4/udp/gtp/ipv4",
		"eth/ipv4/udp/geneve/eth",
		"eth/ipv4/gre/ipv4",
		"eth/mpls/ipv4",
		"eth/ipv4/ah/esp",
		"eth/arp",
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for _, expr := range exprs {
				if _, err := compileForTest(expr); err != nil {
					t.Errorf("Compile(%q): %v", expr, err)
				}
			}
		})
	}
	wg.Wait()
}

// runCompileExprCases asserts that each expression compiles cleanly
// at fentry and produces a non-empty main instruction stream. Most
// "<feature> succeeds" tests want exactly this shape.
func runCompileExprCases(t *testing.T, cases []string) {
	t.Helper()
	for _, expr := range cases {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatalf("Compile(%q) produced empty instructions", expr)
			}
		})
	}
}

func TestCompileEthIPv4TCPSucceeds(t *testing.T) {
	insns, err := compileForTest("eth/ipv4/tcp")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWithIntegerPredicateSucceeds(t *testing.T) {
	insns, err := compileForTest("eth/ipv4/tcp[dport==443]")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileIPv4Predicates(t *testing.T) {
	runCompileExprCases(t, []string{
		"eth/ipv4[src==10.0.0.1]/tcp",
		"eth/ipv4[dst==192.168.1.42]/tcp",
		"eth/ipv4[dst==10.0.0.0/8]/tcp",
		"eth/ipv4[src==192.168.0.0/16]/tcp[dport==443]",
		"eth/ipv4[src==0.0.0.0/0]/tcp", // /0 ==-match collapses to a no-op (host-bits must be 0)
	})
}

func TestCompileIPv6Predicates(t *testing.T) {
	runCompileExprCases(t, []string{
		"eth/ipv6[src==fe80::1]/tcp",
		"eth/ipv6[dst==::1]/tcp",
		"eth/ipv6[src==2001:db8::1]/tcp",
		"eth/ipv6[src==fe80::/10]/tcp",       // /10 — only high half masked
		"eth/ipv6[dst==2001:db8::/32]/tcp",   // /32 — high half partial
		"eth/ipv6[src==2001:db8::1/128]/tcp", // /128 — host match
		"eth/ipv6[src==::/0]/tcp",            // /0 ==-match collapses to no-op
	})
}

func TestCompileIPv6NotEqualSucceeds(t *testing.T) {
	runCompileExprCases(t, []string{
		"eth/ipv6[src!=fe80::1]/tcp",
		"eth/ipv6[dst!=2001:db8::/32]/tcp",
		"eth/ipv6[src!=2001:db8::1/128]/tcp", // /128 collapses to host !=
		"eth/ipv6[src!=::/0]/tcp",            // /0 != is `Ja dsl_reject`
	})
}

func TestCompileMACPredicates(t *testing.T) {
	runCompileExprCases(t, []string{
		"eth[dst==de:ad:be:ef:00:01]/ipv4/tcp",
		"eth[src==00:11:22:33:44:55]/ipv4/tcp",
	})
}

func TestCompileMACNotEqualSucceeds(t *testing.T) {
	runCompileExprCases(t, []string{
		"eth[dst!=de:ad:be:ef:00:01]/ipv4/tcp",
		"eth[src!=00:11:22:33:44:55]/ipv4/tcp",
	})
}

func TestCompileIPv4OrderedShape(t *testing.T) {
	// An ordered IPv4 compare swaps the loaded word to host order and
	// compares it as an unsigned number: `>` rejects on JLE, `<=` on JGT.
	for _, c := range []struct {
		expr string
		miss asm.JumpOp
	}{
		{"eth/ipv4[src > 10.0.0.0]/tcp", asm.JLE},
		{"eth/ipv4[src <= 10.0.0.0]/tcp", asm.JGT},
		{"eth/ipv4[src < 10.0.0.0]/tcp", asm.JGE},
		{"eth/ipv4[src >= 10.0.0.0]/tcp", asm.JLT},
	} {
		insns, err := compileForTest(c.expr)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		if n := countInsns(insns, isSwap); n != 1 {
			t.Errorf("%s: %d byte swaps, want 1", c.expr, n)
		}
		for i, ins := range insns {
			if !isLdImm64(asm.R5, 0x0a000000)(ins) {
				continue
			}
			if next := insns[i+1]; next.OpCode.JumpOp() != c.miss || next.Src != asm.R5 || next.Reference() != "dsl_reject" {
				t.Errorf("%s: after the constant %v; want %v.Reg R3, R5 → dsl_reject", c.expr, next, c.miss)
			}
		}
	}
	// The sliced word of an IPv6 address orders the same way.
	if _, err := compileForTest("eth/ipv6[dst[96:128] > 10.0.0.0]/tcp"); err != nil {
		t.Fatal(err)
	}
}

func TestCompileMACOrderedShape(t *testing.T) {
	// Two chunks: the first four octets decide a strict inequality
	// (JLT → match, JGT → reject), equality falls through to the last two
	// octets, whose miss is JGE for `<`.
	insns, err := compileForTest("eth[dst < aa:bb:cc:dd:ee:ff]/ipv4/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if n := countInsns(insns, isSwap); n != 2 {
		t.Errorf("%d byte swaps, want 2", n)
	}
	seen := 0
	for i, ins := range insns {
		switch {
		case isLdImm64(asm.R5, 0xaabbccdd)(ins):
			seen++
			if a, b := insns[i+1], insns[i+2]; a.OpCode.JumpOp() != asm.JLT || !strings.HasPrefix(a.Reference(), "dsl_pred_match_") || b.OpCode.JumpOp() != asm.JGT || b.Reference() != "dsl_reject" {
				t.Errorf("after the word constant: %v, %v; want JLT → match, JGT → reject", a, b)
			}
			if ld := insns[i-2]; ld.OpCode.Class() != asm.LdXClass || ld.OpCode.Size() != asm.Word {
				t.Errorf("before the word constant's swap: %v; want a Word load", ld)
			}
		case isLdImm64(asm.R5, 0xeeff)(ins):
			seen++
			if a := insns[i+1]; a.OpCode.JumpOp() != asm.JGE || a.Reference() != "dsl_reject" {
				t.Errorf("after the half constant: %v; want JGE → reject", a)
			}
			if ld := insns[i-2]; ld.OpCode.Class() != asm.LdXClass || ld.OpCode.Size() != asm.Half {
				t.Errorf("before the half constant's swap: %v; want a Half load", ld)
			}
		}
	}
	if seen != 2 {
		t.Errorf("found %d chunk constants, want 2", seen)
	}
}

func TestCompileIPv6OrderedPrimaryShape(t *testing.T) {
	// A primary field keeps its constants in R5: high half decides with
	// JLT → match / JGT → reject, the low half misses with JGE for `<`.
	insns, err := compileForTest("eth/ipv6[src < fc00::1]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	hi, lo := int64(-0x0400000000000000), int64(1)
	for i, ins := range insns {
		switch {
		case isLdImm64(asm.R5, hi)(ins):
			if a, b := insns[i+1], insns[i+2]; a.OpCode.JumpOp() != asm.JLT || a.Src != asm.R5 || !strings.HasPrefix(a.Reference(), "dsl_pred_match_") || b.OpCode.JumpOp() != asm.JGT || b.Reference() != "dsl_reject" {
				t.Errorf("after the high constant: %v, %v; want JLT → match, JGT → reject", a, b)
			}
		case isLdImm64(asm.R5, lo)(ins):
			if a := insns[i+1]; a.OpCode.JumpOp() != asm.JGE || a.Src != asm.R5 || a.Reference() != "dsl_reject" {
				t.Errorf("after the low constant: %v; want JGE → reject", a)
			}
		}
	}
	if countInsns(insns, isLdImm64(asm.R5, hi)) != 1 || countInsns(insns, isLdImm64(asm.R5, lo)) != 1 {
		t.Error("expected one high and one low constant in R5")
	}
	if countInsns(insns, func(ins asm.Instruction) bool {
		return ins.OpCode.Class() == asm.LdClass && ins.OpCode.Mode() == asm.ImmMode && ins.Dst == asm.R2 && ins.Reference() == ""
	}) != 0 {
		t.Error("a primary field's ordered compare must not use R2")
	}
}

func TestCompileOrderedAuxUsesR2(t *testing.T) {
	// Every aux ordered compare keeps its constants in R2, because the
	// prelude may leave the entry address in R5: a sliced IPv4 word and a
	// sliced MAC window of a segment, not only the 128-bit field.
	for _, c := range []struct {
		expr   string
		consts []int64
	}{
		{"eth/ipv6/srv6[segments[1].addr[96:128] > 10.0.0.0]/tcp", []int64{0x0a000000}},
		{"eth/ipv6/srv6[segments[1].addr[80:128] < 00:00:0a:00:00:01]/tcp", []int64{0x00000a00, 0x0001}},
	} {
		insns, err := compileForTest(c.expr)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		for _, k := range c.consts {
			if n := countInsns(insns, isLdImm64(asm.R2, k)); n != 1 {
				t.Errorf("%s: LdImmDW R2, %#x: %d, want 1", c.expr, k, n)
			}
			if n := countInsns(insns, isLdImm64(asm.R5, k)); n != 0 {
				t.Errorf("%s: constant %#x in R5; want R2 on an aux field", c.expr, k)
			}
		}
	}
}

func TestCompileIPv6OrderedAuxShape(t *testing.T) {
	// An aux field's prelude may leave the entry address in R5, so the
	// constants of an ordered compare live in R2 there.
	insns, err := compileForTest("eth/ipv6/srv6[segments[1].addr < fc00::2]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if n := countInsns(insns, isLdImm64(asm.R2, 2)); n != 1 {
		t.Errorf("LdImmDW R2, 2 (low half of fc00::2): %d, want 1", n)
	}
	if n := countInsns(insns, isLdImm64(asm.R2, int64(-0x0400000000000000))); n != 1 {
		t.Errorf("LdImmDW R2, fc00<<48: %d, want 1", n)
	}
	if n := countInsns(insns, func(ins asm.Instruction) bool {
		return ins.OpCode.JumpOp() == asm.JGE && ins.Src == asm.R2 && ins.Reference() == "dsl_reject"
	}); n != 1 {
		t.Errorf("JGE R3, R2 → dsl_reject: %d, want 1", n)
	}
}

func TestCompileOrderedCIDRIsTypingError(t *testing.T) {
	// A CIDR has no order; the resolver refuses it before codegen, as the
	// spec's checkValue does.
	for _, expr := range []string{"eth/ipv4[src < 10.0.0.0/8]/tcp", "eth/ipv6[src > fc00::/16]/tcp"} {
		_, err := compileForTest(expr)
		if err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "ordered comparison") {
			t.Errorf("%s: err = %v; want a typing error about the ordered comparison", expr, err)
		}
	}
}

func TestCompileInSetNeedsHostSupport(t *testing.T) {
	// Without a SetSlotResolver the host does not support set matching,
	// so `in @set` is rejected (zero Capabilities).
	_, err := Compile("eth/ipv4/udp/gtp[teid in @teids]", codegen.Capabilities{})
	if !errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("expected ErrNotImplemented for `in @set` without host support, got %v", err)
	}
}

// fakeSetSlots is a test SetSlotResolver: set "teids" has a 4-byte "teid"
// key field at host slot R10-40.
type fakeSetSlots struct{}

func (fakeSetSlots) HasSet(name string) bool { return name == "teids" }
func (fakeSetSlots) SlotFor(set, field string) (int16, int, bool) {
	if set == "teids" && field == "teid" {
		return -40, 4, true
	}
	return 0, 0, false
}

// TestCompileInSetKeyWrittenTwice pins that one key slot of a set takes
// one extraction: the host looks the set up once, so a second predicate
// on the same key field would silently overwrite the first. (A composite
// set's distinct key fields are distinct slots and may each be written.)
func TestCompileInSetKeyWrittenTwice(t *testing.T) {
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: fakeSetSlots{}}}
	_, err := Compile("eth/ipv4/udp/gtp[teid in @teids, teid in @teids]", caps)
	if err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "written twice") {
		t.Fatalf("Compile: err = %v; want the key-written-twice error", err)
	}
}

// TestCompileDeepChainRuntimeOffsets pins that the number of layers with a
// runtime entry slot is bounded only by the stack plan, not by a fixed
// cap: both chains put their where field past the seventh position.
func TestCompileDeepChainRuntimeOffsets(t *testing.T) {
	for _, expr := range []string{
		"eth/ipv4/udp/gtp/ipv4/udp/vxlan/eth/ipv4/tcp where tcp.dport == 80",
		"eth/vlan?/vlan?/vlan?/vlan?/vlan?/vlan?/vlan?/ipv4/tcp where tcp.dport == 80",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
}

func TestCompileInSetExtractsToSlotStayingMapAgnostic(t *testing.T) {
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: fakeSetSlots{}}}
	out, err := Compile("eth/ipv4/udp/gtp[teid in @teids]", caps)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// The host is told which field went to which slot.
	if len(out.Extractions) != 1 {
		t.Fatalf("extractions = %+v, want 1", out.Extractions)
	}
	if ex := out.Extractions[0]; ex.SetName != "teids" || ex.FieldName != "teid" || ex.StackOff != -40 || ex.StoreSize != 4 {
		t.Errorf("extraction = %+v", ex)
	}

	insns := out.Instructions()
	// Invariant: kunai never emits a map lookup — the host does that.
	for _, ins := range insns {
		if ins.OpCode.JumpOp() == asm.Call && ins.Src != asm.PseudoCall && ins.Constant == int64(asm.FnMapLookupElem) {
			t.Fatal("codegen emitted FnMapLookupElem; kunai must stay map-agnostic")
		}
	}
	// The extracted field is stored into the host slot (R10-40).
	var stored bool
	for _, ins := range insns {
		if ins.Dst == asm.R10 && ins.OpCode.Class().IsStore() && int16(ins.Offset) == -40 {
			stored = true
		}
	}
	if !stored {
		t.Error("no store of the extracted field to host slot R10-40")
	}
	// Byte-order contract: a multi-byte field is byte-swapped to host
	// order (BPF_END, not BSwap) so the stored key matches `set add`.
	swapOp := asm.HostTo(asm.BE, asm.R3, asm.Word).OpCode
	var swapped bool
	for _, ins := range insns {
		if ins.OpCode == swapOp {
			swapped = true
		}
	}
	if !swapped {
		t.Error("no HostTo(BE) byte-swap before the slot store (byte-order would mismatch the map key)")
	}
}

// wideSlot returns an 8-byte slot for teid, wider than gtp.teid (4 bytes),
// to exercise the exact-width-match rejection.
type wideSlot struct{}

func (wideSlot) HasSet(name string) bool                            { return name == "teids" }
func (wideSlot) SlotFor(_, _ string) (off int16, size int, ok bool) { return -40, 8, true }

func TestCompileInSetRejectsWidthMismatch(t *testing.T) {
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: wideSlot{}}}
	_, err := Compile("eth/ipv4/udp/gtp[teid in @teids]", caps)
	if err == nil || !strings.Contains(err.Error(), "widths must match") {
		t.Fatalf("expected width-mismatch rejection, got %v", err)
	}
}

func TestCompileInSetRejectsSlotOutsideHostRegion(t *testing.T) {
	// A slot sharing a byte with kunai's stack (the 8 bytes at
	// KunaiStackTop and below), reaching past the frame, misaligned or of
	// no store width must be rejected: the extraction would be clobbered
	// mid-filter or refused by the verifier.
	for _, c := range []struct {
		off  int16
		size int
		want string
	}{
		{-200, 4, "outside the host stack region"},
		{-56, 4, "outside the host stack region"},
		{-52, 4, "outside the host stack region"},
		{-2, 4, "outside the host stack region"},
		{0, 4, "outside the host stack region"},
		{8, 4, "outside the host stack region"},
		{-46, 4, "not aligned"},
		{-36, 8, "not aligned"},
		{-40, 3, "must be 1, 2, 4, 8 or 16"},
		{-48, 4, ""},
		{-4, 4, ""},
	} {
		caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: slotAt{"teids": {c.off, c.size}}}}
		_, err := Compile("eth/ipv4/udp/gtp[teid in @teids]", caps)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("slot %d size %d: %v", c.off, c.size, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("slot %d size %d: got %v, want %q", c.off, c.size, err, c.want)
		}
	}
}

func TestCompileInSetRejectsOverlappingSlots(t *testing.T) {
	for _, c := range []struct {
		expr  string
		slots slotAt
	}{
		{"eth/ipv4[src in @b]/udp/gtp[teid in @a]", slotAt{"a": {-36, 4}, "b": {-36, 4}}},
		// The second slot shares its bytes with the tail of the first.
		{"eth[dst in @a]/ipv4/udp/gtp[teid in @b]", slotAt{"a": {-40, 8}, "b": {-36, 4}}},
	} {
		caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: c.slots}}
		if _, err := Compile(c.expr, caps); err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Errorf("%s: expected overlapping-slot rejection, got %v", c.expr, err)
		}
	}
}

// slotAt hands every key field of a set the one slot given for the set.
type slotAt map[string]struct {
	off  int16
	size int
}

func (s slotAt) HasSet(name string) bool { _, ok := s[name]; return ok }
func (s slotAt) SlotFor(set, _ string) (int16, int, bool) {
	v, ok := s[set]
	return v.off, v.size, ok
}

// sidSlot is a scalar 16-byte ipv6 set at -40 (a SID set). Like a real
// scalar set, its lone key field is name-agnostic, so it matches any DSL
// field (ipv6.dst, srv6.segments[N].addr) referencing @sids.
type sidSlot struct{}

func (sidSlot) HasSet(name string) bool { return name == "sids" }
func (sidSlot) SlotFor(set, _ string) (off int16, size int, ok bool) {
	if set == "sids" {
		return -40, 16, true
	}
	return 0, 0, false
}

func TestCompileInSetIPv6DstRawByteStore(t *testing.T) {
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: sidSlot{}}}
	out, err := Compile("eth/ipv6[dst in @sids]", caps)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Extractions) != 1 {
		t.Fatalf("extractions = %+v, want 1", out.Extractions)
	}
	if ex := out.Extractions[0]; ex.SetName != "sids" || ex.FieldName != "dst" || ex.StackOff != -40 || ex.StoreSize != 16 {
		t.Errorf("extraction = %+v", ex)
	}

	insns := out.Instructions()
	// Both 8-byte halves are stored to the host slot: R10-40 and R10-32.
	var loAt40, hiAt32 bool
	for _, ins := range insns {
		if ins.Dst == asm.R10 && ins.OpCode.Class().IsStore() && ins.OpCode.Size() == asm.DWord {
			switch int16(ins.Offset) {
			case -40:
				loAt40 = true
			case -32:
				hiAt32 = true
			}
		}
	}
	if !loAt40 || !hiAt32 {
		t.Errorf("want DWord stores at -40 and -32, got lo=%v hi=%v", loAt40, hiAt32)
	}
	// Byte-order: a 16-byte address is a raw wire-byte copy — NO HostTo.
	for _, sz := range []asm.Size{asm.Word, asm.DWord, asm.Half} {
		swapOp := asm.HostTo(asm.BE, asm.R3, sz).OpCode
		for _, ins := range insns {
			if ins.OpCode == swapOp {
				t.Fatal("16-byte extraction emitted HostTo(BE); it must copy raw network-order bytes")
			}
		}
	}
	// Map-agnostic invariant still holds.
	for _, ins := range insns {
		if ins.OpCode.JumpOp() == asm.Call && ins.Src != asm.PseudoCall && ins.Constant == int64(asm.FnMapLookupElem) {
			t.Fatal("codegen emitted FnMapLookupElem; kunai must stay map-agnostic")
		}
	}
}

func TestCompileInSetSRv6SegmentRawByteStore(t *testing.T) {
	// A static aux-stack element (a specific SID in the SRH list) extracts
	// as raw wire bytes too — same 16-byte path as ipv6.dst, only the
	// offset resolves through the aux fold instead of the primary header.
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: sidSlot{}}}
	out, err := Compile("eth/ipv6/srv6[segments[0].addr in @sids]", caps)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Extractions) != 1 {
		t.Fatalf("extractions = %+v, want 1", out.Extractions)
	}
	if ex := out.Extractions[0]; ex.SetName != "sids" || ex.StackOff != -40 || ex.StoreSize != 16 {
		t.Errorf("extraction = %+v", ex)
	}

	insns := out.Instructions()
	var loAt40, hiAt32 bool
	for _, ins := range insns {
		if ins.Dst == asm.R10 && ins.OpCode.Class().IsStore() && ins.OpCode.Size() == asm.DWord {
			switch int16(ins.Offset) {
			case -40:
				loAt40 = true
			case -32:
				hiAt32 = true
			}
		}
	}
	if !loAt40 || !hiAt32 {
		t.Errorf("want DWord stores at -40 and -32, got lo=%v hi=%v", loAt40, hiAt32)
	}
	// Raw wire-byte copy: no HostTo on the extracted SID.
	for _, sz := range []asm.Size{asm.Word, asm.DWord, asm.Half} {
		swapOp := asm.HostTo(asm.BE, asm.R3, sz).OpCode
		for _, ins := range insns {
			if ins.OpCode == swapOp {
				t.Fatal("segment SID extraction emitted HostTo(BE); it must copy raw network-order bytes")
			}
		}
	}
	// Map-agnostic: still no lookup in kunai.
	for _, ins := range insns {
		if ins.OpCode.JumpOp() == asm.Call && ins.Src != asm.PseudoCall && ins.Constant == int64(asm.FnMapLookupElem) {
			t.Fatal("codegen emitted FnMapLookupElem; kunai must stay map-agnostic")
		}
	}
}

func TestCompileInSetRejectsDynamicSegmentIndex(t *testing.T) {
	// A dynamic stack index cannot be extracted (no runtime address
	// compute in the raw-copy path); resolve rejects it inside a bracket.
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: sidSlot{}}}
	_, err := Compile("eth/ipv6/srv6[segments[srv6.last_entry].addr in @sids]", caps)
	if err == nil || !strings.Contains(err.Error(), "constant index") {
		t.Fatalf("expected dynamic-index rejection, got %v", err)
	}
}

func TestCompileVlanOptionalSucceeds(t *testing.T) {
	// `?` quantifier + real vlan vocab — verifies end-to-end path.
	insns, err := compileForTest("eth/vlan?/ipv4/tcp")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileVlanOptionalWithPredicateSucceeds(t *testing.T) {
	insns, err := compileForTest("eth/vlan?/ipv4/tcp[dport==443]")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereActionAtFExit(t *testing.T) {
	out, err := Compile("eth/ipv4/tcp where action == XDP_DROP", xdphost.FexitCapabilities())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Main) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereActionAtFEntryFails(t *testing.T) {
	// `action == XDP_DROP` requires the host to declare a non-nil
	// Capabilities.Action map. With the zero Capabilities the
	// resolver rejects the atom early with a host-mismatch message.
	_, err := Compile("eth/ipv4/tcp where action == XDP_DROP", codegen.Capabilities{})
	if err == nil {
		t.Fatal("expected error compiling action atom against zero Capabilities")
	}
	if !strings.Contains(err.Error(), "not available on this host") {
		t.Fatalf("error = %v; want host-mismatch message", err)
	}
}

func TestCompileWhereArithCompare(t *testing.T) {
	// eth/ipv4/tcp where ipv4.total_length == 100
	insns, err := compileForTest("eth/ipv4/tcp where ipv4.total_length == 100")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereDeepNestedArith(t *testing.T) {
	// Left-leaning chain of 15 `+` binops — the largest tree the
	// post-10b maxArithDepth=16 guard accepts (deepest binop at
	// call-depth 14, its leaf children at call-depth 15 < 16).
	// Pre-10b maxArithDepth=8 rejected anything past 7 binops; this
	// expression is the headline gain for the 8 → 16 bump and
	// confirms the stack re-layout (arith spill 0..15 at -56..-176)
	// doesn't trip the verifier or other slot allocators.
	//
	// Using tcp.sport (a 16-bit field) keeps codegen on the 64-bit
	// arith path that owns slot 0..15.
	expr := "eth/ipv4/tcp where tcp.sport+1+2+3+4+5+6+7+8+9+10+11+12+13+14 == 100"
	insns, err := compileForTest(expr)
	if err != nil {
		t.Fatalf("Compile %q: %v", expr, err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereBoolLitTrue(t *testing.T) {
	// `where true` is the identity condition; compile must succeed.
	insns, err := compileForTest("eth/ipv4/tcp where true")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereBoolLitFalse(t *testing.T) {
	// `where false` always rejects; compile must succeed.
	insns, err := compileForTest("eth/ipv4/tcp where false")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereBareBoolFieldDecay(t *testing.T) {
	// `where tcp.dport` triggers Int<16> -> Bool decay -> `tcp.dport != 0`.
	// (tcp.dport is byte-aligned; the sub-byte field-load path that gates
	// flag bits is exercised by TestCompileSubByteField.)
	insns, err := compileForTest("eth/ipv4/tcp where tcp.dport")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereBoolEqIff(t *testing.T) {
	insns, err := compileForTest("eth/ipv4/tcp where (tcp.dport == 443) == (tcp.sport == 443)")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereNetworkLiteralOnLHS(t *testing.T) {
	// Network literal on the LHS resolves to the same WAtomLiteralCmp
	// IR as the field-LHS form, so codegen reuses the existing
	// emitIPv4/IPv6/MAC/CIDR predicate paths.
	for _, expr := range []string{
		"eth/ipv4/tcp where 10.0.0.1 == ipv4.dst",
		"eth/ipv4/tcp where 10.0.0.0/8 != ipv4.dst",
		"eth/ipv4/tcp where aa:bb:cc:dd:ee:ff == eth.dst",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileBracketInAccepted(t *testing.T) {
	// F7: bracket-predicate `in [...]` for integer alternatives.
	for _, expr := range []string{
		"eth/ipv4/tcp[dport in [80, 443]]",
		"eth/ipv4/tcp[dport in [80, 443, 8080, 8443]]",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileBracketInOutOfRangeRejected(t *testing.T) {
	// Each alternative is fit-checked against the field width.
	_, err := compileForTest("eth/ipv4/tcp[dport in [99999]]")
	if err == nil || !strings.Contains(err.Error(), "does not fit") {
		t.Fatalf("err = %v; want fit-check rejection", err)
	}
}

func TestCompileWhereBitwiseOps(t *testing.T) {
	// F6: full bitwise op set. `&`, `<<`, `>>` at mul/div precedence;
	// `|`, `^` at add/sub precedence.
	for _, expr := range []string{
		"eth/ipv4/tcp where tcp.dport & 0xff == 80",
		"eth/ipv4/tcp where ipv4.ttl & 0x0f != 0",
		"eth/ipv4/tcp where tcp.dport | 0x80 == 80",
		"eth/ipv4/tcp where tcp.dport ^ 0x01 == 80",
		"eth/ipv4/tcp where tcp.dport >> 4 == 0",
		"eth/ipv4/tcp where tcp.dport << 1 == 160",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileBitSlice(t *testing.T) {
	// `field[lo:hi]` MVP: byte-aligned slices on Int<128> fields,
	// usable in both bracket predicates and where-arith.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src[0:32] == 0x20010db8",
		"eth/ipv6/tcp where ipv6.src[96:128] == ipv6.dst[96:128]",
		"eth/ipv6/tcp where ipv6.src[64:128] == ipv6.dst[64:128]",
		"eth/ipv6/tcp where ipv6.src[0:64] != ipv6.dst[0:64]",
		"eth/ipv6[src[0:32]==0x20010db8]/tcp",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

// TestCompileCaptureHeadersQuantifiedAltGroup: capture sizing runs before
// the alternation-group quantifier is refused, and used to dereference the
// group's nil Spec for an open bound. It must come back as an error.
func TestCompileCaptureHeadersQuantifiedAltGroup(t *testing.T) {
	for _, expr := range []string{
		"eth/(vlan|qinq)+/ipv4/tcp capture headers",
		"eth/(vlan|qinq)*/ipv4/tcp capture headers",
		"eth/(vlan|qinq){1,}/ipv4/tcp capture headers",
		"eth/(vlan|qinq)+/ipv4/tcp capture ipv4+8",
	} {
		if _, err := compileForTest(expr); !errors.Is(err, codegen.ErrNotImplemented) {
			t.Errorf("Compile(%q) = %v; want ErrNotImplemented", expr, err)
		}
	}
}

// TestCompileQuantifiedAltGroupNamesQuantifier: the refusal prints the
// quantifier, not the kind's placeholder (`{n,m}`). `{1,2}` reaches the
// alternation emitter's refusal, `{1,}` with a capture the capture sizing
// (layerMaxInstances); `+` printed right before and is the control.
func TestCompileQuantifiedAltGroupNamesQuantifier(t *testing.T) {
	for expr, want := range map[string]string{
		"eth/(vlan|qinq){1,2}/ipv4/tcp":                "quantifier {1,2} on",
		"eth/(vlan|qinq){1,}/ipv4/tcp capture headers": "quantifier {1,} on",
		"eth/(vlan|qinq)+/ipv4/tcp":                    "quantifier + on",
	} {
		_, err := compileForTest(expr)
		if !errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), want) {
			t.Errorf("Compile(%q) = %v; want ErrNotImplemented naming %q", expr, err, want)
		}
	}
}

func TestCompileBitSliceRejected(t *testing.T) {
	// Slice-related resolver rejections that survive the F13
	// non-aligned support: out-of-field-width, empty range,
	// and >64bit non-aligned slice (the F12 desugar requires
	// byte-aligned endpoints when crossing the 64-bit boundary).
	for _, c := range []struct {
		expr string
		want string
	}{
		{"eth/ipv6/tcp where ipv6.src[0:200] == 0", "exceeds field width"},
		{"eth/ipv6/tcp where ipv6.src[64:64] == 0", "lo < hi"},
		{"eth/ipv6/tcp where ipv6.src[1:80] == ipv6.dst[1:80]", "not byte-aligned"},
	} {
		t.Run(c.expr, func(t *testing.T) {
			_, err := compileForTest(c.expr)
			if err == nil {
				t.Fatalf("Compile(%q): expected error containing %q", c.expr, c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v; want substring %q", err, c.want)
			}
		})
	}
}

// TestCompileNetworkLiteralSliceWidth: a network literal is typed
// against the field's width after its bit-slice (dsl-types.md §7.5, Lean
// liftValue over Ref.width). A 64-bit half of an address is not an IPv6
// literal's field, in a where clause or a bracket, on a primary or an
// aux field; a 32-bit tail is an IPv4 literal's field and compiles to a
// compare of exactly those bytes.
func TestCompileNetworkLiteralSliceWidth(t *testing.T) {
	for _, c := range []struct {
		expr string
		want string
	}{
		{"eth/ipv6/tcp where ipv6.dst[64:128] == fc00::2", "IPv6 address literal needs a bit<128> field; ipv6.dst[64:128] is bit<64>"},
		{"eth/ipv6/tcp where fc00::2 == ipv6.dst[64:128]", "ipv6.dst[64:128] is bit<64>"},
		{"eth/ipv6/tcp where ipv6.dst[64:128] == fc00::/16", "IPv6 CIDR literal needs a bit<128> field; ipv6.dst[64:128] is bit<64>"},
		{"eth/ipv6[dst[64:128] == fc00::2]/tcp", "IPv6 address literal needs a bit<128> field; ipv6.dst[64:128] is bit<64>"},
		{"eth/ipv6[dst[64:128] in [fc00::1, fc00::2]]/tcp", "ipv6.dst[64:128] is bit<64>"},
		{"eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == fc00::2", "IPv6 address literal needs a bit<128> field; srv6.segments[1].addr[64:128] is bit<64>"},
		{"eth/ipv6/srv6[segments[1].addr[64:128] == fc00::2]/tcp", "srv6.segments[1].addr[64:128] is bit<64>"},
		{"eth/ipv6/tcp where ipv6.dst[64:128] == 10.0.0.1", "IPv4 address literal needs a bit<32> field; ipv6.dst[64:128] is bit<64>"},
		// Unsliced shapes keep the same diagnostic, in brackets too (the
		// bracket path used to reach codegen and fail there).
		{"eth/ipv4/tcp where ipv4.src == fc00::1", "IPv6 address literal needs a bit<128> field; ipv4.src is bit<32>"},
		{"eth/ipv4[src == fc00::1]/tcp", "IPv6 address literal needs a bit<128> field; ipv4.src is bit<32>"},
		{"eth/ipv4[src in [10.0.0.1, fc00::1]]/tcp", "ipv4.src is bit<32>"},
	} {
		t.Run(c.expr, func(t *testing.T) {
			_, err := compileForTest(c.expr)
			if err == nil {
				t.Fatalf("Compile(%q): expected error containing %q", c.expr, c.want)
			}
			if errors.Is(err, codegen.ErrNotImplemented) {
				t.Fatalf("Compile(%q) = %v; want a typing error, not ErrNotImplemented", c.expr, err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v; want substring %q", err, c.want)
			}
		})
	}

	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.dst[96:128] == 10.0.0.1",
		"eth/ipv6/tcp where 10.0.0.1 == ipv6.dst[96:128]",
		"eth/ipv6/tcp where ipv6.dst[96:128] != 10.0.0.1",
		"eth/ipv6/tcp where ipv6.dst[96:128] == 10.0.0.0/8",
		"eth/ipv6/tcp where ipv6.dst[80:128] == 00:00:0a:00:00:01",
		"eth/ipv6/tcp where ipv6.dst[0:128] == fc00::1",
		"eth/ipv6[dst[96:128] == 10.0.0.1]/tcp",
		"eth/ipv6[dst[96:128] == 10.0.0.0/8]/tcp",
		"eth/ipv6[dst[80:128] == 00:00:0a:00:00:01]/tcp",
		"eth/ipv6/srv6/tcp where srv6.segments[1].addr[96:128] == 0.0.0.2",
		"eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[96:128] == 0.0.0.2",
		"eth/ipv6/srv6[segments[1].addr[96:128] == 0.0.0.2]/tcp",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}

	// A slice that is 32 bits wide but not on byte boundaries is read as
	// a number: the 8-byte window ending at the address's last byte (byte
	// 8, so it stays inside the field) shifted down by 4 bits and masked,
	// then compared with 10.0.0.1 as the plain constant rather than a
	// byte-swapped one.
	expr := "eth/ipv6/tcp where ipv6.dst[92:124] == 10.0.0.1"
	insns, err := compileForTest(expr)
	if err != nil {
		t.Fatalf("Compile(%q): %v", expr, err)
	}
	shift := -1
	for i, ins := range insns {
		if ins.OpCode.ALUOp() == asm.RSh && ins.Dst == asm.R3 && ins.Constant == 4 {
			shift = i
		}
		if shift >= 0 && i > shift && ins.OpCode.JumpOp() == asm.JNE && ins.Dst == asm.R3 && ins.Constant == 0x0a000001 {
			return
		}
	}
	t.Errorf("Compile(%q): no `RSh R3, 4` followed by `JNE R3, 0x0a000001`\n%v", expr, insns)
}

// TestCompileIPv4LiteralOnSliceReadsSlicedBytes pins the window the
// compare reads: `ipv6.dst[96:128]` is the last word of the address, at
// byte 14 + 24 + 12 = 50 of the frame, so the bounded load ends at 54.
// `==` jumps away on inequality, `!=` on equality.
func TestCompileIPv4LiteralOnSliceReadsSlicedBytes(t *testing.T) {
	// 10.0.0.1 read as a little-endian word is 0x0100000a; the compare
	// materialises it with a 64-bit immediate load and a register jump.
	const want = int64(0x0100000a)
	for _, c := range []struct {
		expr string
		jump asm.JumpOp
	}{
		{"eth/ipv6/tcp where ipv6.dst[96:128] == 10.0.0.1", asm.JNE},
		{"eth/ipv6/tcp where ipv6.dst[96:128] != 10.0.0.1", asm.JEq},
	} {
		t.Run(c.expr, func(t *testing.T) {
			insns, err := compileForTest(c.expr)
			if err != nil {
				t.Fatal(err)
			}
			for i, ins := range insns {
				if ins.OpCode.Class() != asm.LdClass || ins.OpCode.Mode() != asm.ImmMode || ins.Constant != want || i == 0 || i+1 >= len(insns) {
					continue
				}
				if next := insns[i+1]; next.OpCode.JumpOp() != c.jump || next.OpCode.Source() != asm.RegSource {
					t.Fatalf("instruction after the literal = %v; want %v.Reg", next, c.jump)
				}
				// The load right before the literal must be a word at [ptr-4]
				// with the pointer proven against R1 after an Add of 54.
				if ld := insns[i-1]; ld.OpCode.Class() != asm.LdXClass || ld.OpCode.Size() != asm.Word || ld.Offset != -4 {
					t.Fatalf("instruction before the literal = %v; want a word load at [ptr-4]", ld)
				}
				for j := i - 2; j >= 0 && j > i-6; j-- {
					if insns[j].OpCode.ALUOp() == asm.Add && insns[j].OpCode.Source() == asm.ImmSource && insns[j].Constant == 54 {
						return
					}
				}
				t.Fatalf("no `Add ptr, 54` before the sliced load at %d", i)
			}
			t.Fatalf("no 64-bit immediate %#x found", want)
		})
	}
}

// TestCompileDynamicIndexIPv4LiteralJumps pins the jump the dynamic-index
// IPv4 arm emits: the body is the equality check and whereDynamicMultiByte
// routes `!=`, so the register jump after the literal is JNE for both ops
// (for `!=` it lands on the match label instead of dsl_reject).
func TestCompileDynamicIndexIPv4LiteralJumps(t *testing.T) {
	const want = int64(0x02000000) // 0.0.0.2 as a little-endian word
	for _, c := range []struct {
		expr   string
		target string
	}{
		{"eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[96:128] == 0.0.0.2", "dsl_reject"},
		{"eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[96:128] != 0.0.0.2", "where_lit_match"},
	} {
		t.Run(c.expr, func(t *testing.T) {
			insns, err := compileForTest(c.expr)
			if err != nil {
				t.Fatal(err)
			}
			for i, ins := range insns {
				if ins.OpCode.Class() != asm.LdClass || ins.OpCode.Mode() != asm.ImmMode || ins.Constant != want || i+1 >= len(insns) {
					continue
				}
				next := insns[i+1]
				if next.OpCode.JumpOp() != asm.JNE || next.OpCode.Source() != asm.RegSource || !strings.Contains(next.Reference(), c.target) {
					t.Fatalf("instruction after the literal = %v; want JNE.Reg to %s…", next, c.target)
				}
				return
			}
			t.Fatalf("no 64-bit immediate %#x found", want)
		})
	}
}

func TestCompileBitSliceNonAligned(t *testing.T) {
	// F13: slice endpoints no longer need to be byte-aligned. The
	// codegen rounds the load up to the next pow-of-2 byte size and
	// emits shift+mask after the bswap so the register holds the
	// slice bits in host order.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src[3:9] == 1",     // sub-byte within first byte
		"eth/ipv6/tcp where ipv6.src[4:12] == 0xff", // crosses byte boundary
		"eth/ipv6/tcp where ipv6.src[0:24] == 0xa0", // byte-aligned but odd byte count
		"eth/ipv6[src[3:9]==1]/tcp",                 // bracket form
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileSubByteField(t *testing.T) {
	// Non-byte-aligned / sub-byte-sized primary fields read via a
	// covering window + post-load shift+mask, in both where clauses
	// and bracket predicates. These were ErrNotImplemented before the
	// field-load generalization; the bit-extraction math is pinned in
	// codegen.slice_test.go and the packet-level correctness in
	// dsltest. Here we only assert they compile to non-empty bytecode.
	runCompileExprCases(t, []string{
		"eth/ipv4/tcp where tcp.flags & 0x02 != 0", // SYN, bit<9>@103
		"eth/ipv4/tcp where tcp.data_offset == 5",  // bit<4>@96
		"eth/ipv4 where ipv4.version == 4",         // bit<4>@0, shift 4
		"eth/ipv4 where ipv4.ihl >= 5",             // bit<4>@4, ordered
		"eth/ipv4 where ipv4.flags & 0x2 != 0",     // DF, bit<3>@48
		"eth/ipv4 where ipv4.frag_offset == 0",     // bit<13>@51, 2-byte window
		"eth/ipv6 where ipv6.traffic_class == 0",   // bit<8>@4
		"eth/ipv4[ihl==5]/tcp",                     // bracket predicate, eq
		"eth/ipv4[version==4]/tcp",                 // bracket predicate, shift
		"eth/ipv4[ihl in [5, 6]]/tcp",              // bracket 'in' predicate
	})
}

func TestCompileSubByteRawOffsetStillRejected(t *testing.T) {
	// kunai has no raw byte-offset escape hatch: every field is named
	// via the P4 vocab. pcap-filter's `tcp[13]` style stays rejected by
	// design (the §6 reverse gap), even though tcp.flags is now readable.
	_, err := compileForTest("eth/ipv4/tcp where tcp[13] & 0x02 != 0")
	if err == nil {
		t.Fatal("expected raw byte-offset access to be rejected")
	}
	if !strings.Contains(err.Error(), "must be qualified") {
		t.Errorf("err = %v; want 'must be qualified'", err)
	}
}

func TestCompileBitSlice128IsSugar(t *testing.T) {
	// `field[0:128]` is the full Int<128> field. Between two such
	// slices the resolver's chunk desugar compiles it; against a
	// constant or in arithmetic the dual-LDX pipeline loads the field.
	insns, err := compileForTest("eth/ipv6/tcp where ipv6.src[0:128] == ipv6.dst[0:128]")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileBitSliceMidWidthSplit(t *testing.T) {
	// F12: slice widths in (64, 128) are now desugared in the
	// resolver into a chain of LDX-aligned sub-cmps, so the
	// previously-staged shapes compile cleanly. Each sub-cmp rides
	// the existing single-LDX path.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src[0:96] == ipv6.dst[0:96]",     // 8+4
		"eth/ipv6/tcp where ipv6.src[0:80] == ipv6.dst[0:80]",     // 8+2
		"eth/ipv6/tcp where ipv6.src[0:72] == ipv6.dst[0:72]",     // 8+1
		"eth/ipv6/tcp where ipv6.src[0:88] == ipv6.dst[0:88]",     // 8+2+1
		"eth/ipv6/tcp where ipv6.src[0:120] == ipv6.dst[0:120]",   // 8+4+2+1
		"eth/ipv6/tcp where ipv6.src[0:96] != ipv6.dst[0:96]",     // != → OR-chain
		"eth/ipv6/tcp where ipv6.src[32:128] == ipv6.dst[32:128]", // non-zero start
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileWhereIPv6Arith128(t *testing.T) {
	// F4: 128-bit equality comparisons in the where-arith path.
	// Plain field == field, plus field + const / field - const for
	// adjacent-address checks. Multiplication and field+field stay
	// staged (F5).
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src + 1 == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src - 1 == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src != ipv6.dst",
		// A 16-byte aux field (an SRH segment) is an Int<128> operand too:
		// static index, runtime index, and on either side of ±.
		"eth/ipv6/srv6/tcp where srv6.segments[1].addr == int<128>(334965454937798799971759379190646833154)",
		"eth/ipv6/srv6/tcp where srv6.segments[0].addr + 1 == srv6.segments[1].addr",
		"eth/ipv6/srv6/tcp where ipv6.dst - srv6.segments[0].addr == 1",
		"eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr == ipv6.dst",
		"eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr + int<128>(18446744073709551616) == ipv6.dst",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileWhereIPv6MulIllTyped(t *testing.T) {
	// Above 64 bits only + and - are defined (dsl-types.md §13.9): `*`
	// was dropped in favour of bit slices (F5/F11), and bitwise / div /
	// mod / shifts have no 128-bit codegen. The resolver rejects them as
	// a typing error, not as an implementation limit.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src * 2 == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src & 1 == 1",
		"eth/ipv6/tcp where ipv6.src >> 64 == 0",
	} {
		_, err := compileForTest(expr)
		if err == nil || !strings.Contains(err.Error(), "only + and - are defined") {
			t.Errorf("Compile(%q) = %v; want the §13.9 operator error", expr, err)
		}
	}
	// A 64-bit slice of the same field keeps every operator.
	if _, err := compileForTest("eth/ipv6/tcp where ipv6.src[64:128] * 2 == ipv6.dst[64:128]"); err != nil {
		t.Errorf("slice arithmetic: %v", err)
	}
	// A slice, a narrower field, or a sub-64-bit expression next to a full
	// Int<128> operand computes in 64 bits and joins zero-extended.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src[64:128] + ipv6.dst == 1",
		"eth/ipv6/tcp where ipv6.src + tcp.dport == 1",
		"eth/ipv6/tcp where ipv6.src == tcp.dport * 2",
		"eth/ipv6/tcp where ipv6.src + tcp.dport * 2 == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src == tcp.dport + -1", // -1 is 0xffff next to dport
		"eth/ipv6/tcp where ipv6.src == 2 * 3",          // literals only: 64 bits
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
	// A 128-bit expression on the right of ± is computed first.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src + (ipv6.dst + 1) == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src - (ipv6.dst - (ipv6.src + ipv6.dst)) == 1",
		"eth/ipv6/tcp where (ipv6.src + ipv6.dst) - ipv6.src == (ipv6.dst - 1) + (ipv6.src + ipv6.dst)",
		"eth/ipv6/tcp where (ipv6.src == ipv6.dst - (ipv6.src + ipv6.dst)) == (tcp.dport == 80)",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
	// Both sides parking: the left result is held above the reserved
	// slots while the right side runs.
	for _, expr := range []string{
		"eth/ipv6/tcp where (ipv6.src + ipv6.dst) - (ipv6.dst + ipv6.src) == 0",
		"eth/ipv6/tcp where (ipv6.src + ipv6.dst + 1) + (ipv6.dst + ipv6.src) == 0",
		"eth/ipv6/tcp where (ipv6.src == (ipv6.src + ipv6.dst) - (ipv6.dst + ipv6.src)) == (tcp.dport == 80)",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
	// Still refused: a slice wider than 64 bits.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src[0:96] + ipv6.dst == 1",
	} {
		if _, err := compileForTest(expr); !errors.Is(err, codegen.ErrNotImplemented) {
			t.Errorf("Compile(%q) = %v; want ErrNotImplemented", expr, err)
		}
	}
	// A literal fits the width of the operand next to it, at any nesting.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src == tcp.dport * 70000",
		"eth/ipv6/tcp where ipv6.src == tcp.dport * 70000 + tcp.seq",
		"eth/ipv4/tcp where ipv4.ttl + 300 == tcp.dport",
	} {
		if _, err := compileForTest(expr); err == nil || errors.Is(err, codegen.ErrNotImplemented) {
			t.Errorf("Compile(%q) = %v; want a resolver error", expr, err)
		}
	}
	// Constants above int32 are a 64-bit load, at every width.
	for _, expr := range []string{
		"eth/ipv4/tcp where tcp.seq == 2147483648",
		"eth/ipv6/tcp where ipv6.src[64:128] == 4294967296",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
}

// TestArith128NestingInsideBoolEq pins the bool-eq term of the 128-bit
// nesting guards. A bool-eq parks its operands' truth values at the top
// of the arith region, so the slots a 128-bit expression may take shrink
// with each enclosing `==`. Without that term the hold slots of a
// both-sides node overwrite a parked truth value and the filter compiles
// to a wrong verdict.
func TestArith128NestingInsideBoolEq(t *testing.T) {
	// bothPark(k) nests k both-sides nodes on the right: S - (S - (… S)).
	const s = "(ipv6.src + ipv6.dst)"
	bothPark := func(k int) string {
		e := s
		for range k {
			e = s + " - (" + e + ")"
		}
		return e
	}
	// narrow(k) is a sub-64-bit expression nested k levels.
	narrow := func(k int) string {
		e := "tcp.dport"
		for range k {
			e = "tcp.dport + (" + e + ")"
		}
		return e
	}
	// boolEq wraps an atom in d nested `==`. On the right the atom runs
	// while the left operands' truth values are parked; on the left it runs
	// before any is. The limits are the same for both.
	boolEq := func(atom string, d int, right bool) string {
		for range d {
			if right {
				atom = "(tcp.dport == 80) == (" + atom + ")"
			} else {
				atom = "(" + atom + ") == (tcp.dport == 80)"
			}
		}
		return atom
	}
	// refusal is the guard's message; the per-node ceiling of the 64-bit
	// pipeline backs up the narrow guard, so its message is what tells the
	// two apart.
	for _, tc := range []struct {
		atom    string
		d       int
		refusal string
	}{
		{bothPark(5) + " == 0", 0, ""},
		{bothPark(5) + " == 0", 1, ""},
		{bothPark(5) + " == 0", 2, "both sides"},
		{bothPark(4) + " == 0", 2, ""},
		{bothPark(4) + " == 0", 3, ""},
		{"ipv6.src == " + narrow(11), 0, ""},
		{"ipv6.src == " + narrow(11), 1, "sub-64-bit expression"},
		{"ipv6.src == " + narrow(10), 1, ""},
	} {
		for _, right := range []bool{false, true} {
			expr := "eth/ipv6/tcp where " + boolEq(tc.atom, tc.d, right)
			_, err := compileForTest(expr)
			switch {
			case tc.refusal == "" && err != nil:
				t.Errorf("Compile(%q): %v", expr, err)
			case tc.refusal != "" && (!errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), tc.refusal)):
				t.Errorf("Compile(%q) = %v; want ErrNotImplemented from the %q guard", expr, err, tc.refusal)
			}
		}
	}
}

func TestCompileWhereIPv6FieldFieldArith(t *testing.T) {
	// F4 (full): `field + field` and `field - field` on Int<128>
	// compile via the dual-LDX pipeline and stack-bridged carry/borrow
	// propagation (no host-callee-saved registers touched).
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src + ipv6.dst == ipv6.src",
		"eth/ipv6/tcp where ipv6.src - ipv6.dst == ipv6.src",
		// Const path also works alongside (existing F4 partial,
		// regression guard).
		"eth/ipv6/tcp where ipv6.src + 1 == ipv6.dst",
		"eth/ipv6/tcp where ipv6.dst - 1 == ipv6.src",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileWhereIPv6OrderedCmp(t *testing.T) {
	// F3 where-arith: lexicographic compare for `<`, `≤`, `>`, `≥` on
	// Int<128> reaches the where path now (genArithCompare128 ordered
	// branch), mirroring the bracket-side support.
	for _, expr := range []string{
		"eth/ipv6/tcp where ipv6.src < ipv6.dst",
		"eth/ipv6/tcp where ipv6.src <= ipv6.dst",
		"eth/ipv6/tcp where ipv6.src > ipv6.dst",
		"eth/ipv6/tcp where ipv6.src >= ipv6.dst",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileBracketIPv6OrderedCmp(t *testing.T) {
	// F3: lexicographic compare for `<`, `≤`, `>`, `≥` on IPv6.
	for _, expr := range []string{
		"eth/ipv6[dst < fe80::ffff]/tcp",
		"eth/ipv6[dst <= fe80::ffff]/tcp",
		"eth/ipv6[dst > 2001:db8::1]/tcp",
		"eth/ipv6[dst >= ::1]/tcp",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := compileForTest(expr)
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

// countInsns counts the instructions of insns that satisfy pred.
func countInsns(insns asm.Instructions, pred func(asm.Instruction) bool) int {
	n := 0
	for _, ins := range insns {
		if pred(ins) {
			n++
		}
	}
	return n
}

// isJumpImm reports a `op reg, imm → label` compare against c.
func isJumpImm(op asm.JumpOp, reg asm.Register, c int64) func(asm.Instruction) bool {
	return func(ins asm.Instruction) bool {
		return ins.OpCode.JumpOp() == op && ins.OpCode.Source() == asm.ImmSource && ins.Dst == reg && ins.Constant == c
	}
}

// isLdImm64 reports a 64-bit immediate load of c into reg.
func isLdImm64(reg asm.Register, c int64) func(asm.Instruction) bool {
	return func(ins asm.Instruction) bool {
		return ins.OpCode.Class() == asm.LdClass && ins.OpCode.Mode() == asm.ImmMode && ins.Dst == reg && ins.Constant == c
	}
}

func isSwap(ins asm.Instruction) bool {
	return ins.OpCode.Class() == asm.ALUClass && ins.OpCode.ALUOp() == asm.Swap
}

func TestCompileBracketInIPv4Alternatives(t *testing.T) {
	// An IPv4 alternative is a 32-bit integer: the list stays on the
	// load-once path and each address becomes one JEq against the
	// byte-swapped constant (10.0.0.1 → 0x0100000a), with no byte swap.
	insns, err := compileForTest("eth/ipv4[src in [10.0.0.1, 10.0.0.2]]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if n := countInsns(insns, isJumpImm(asm.JEq, asm.R3, 0x0100000a)); n != 1 {
		t.Errorf("JEq R3, 0x0100000a: %d, want 1", n)
	}
	if n := countInsns(insns, isJumpImm(asm.JEq, asm.R3, 0x0200000a)); n != 1 {
		t.Errorf("JEq R3, 0x0200000a: %d, want 1", n)
	}
	if n := countInsns(insns, isSwap); n != 0 {
		t.Errorf("%d byte swaps, want 0", n)
	}
	// A CIDR alternative masks a copy in R2 so the loaded word survives
	// for the next alternative; /8 in LE register order is 0xff.
	insns, err = compileForTest("eth/ipv4[src in [10.0.0.0/8, 192.168.1.1]]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	masked := false
	for i, ins := range insns {
		if ins.OpCode.ALUOp() == asm.And && ins.Dst == asm.R2 {
			masked = true
			if ins.Constant != 0xff {
				t.Fatalf("And R2 mask = %#x, want 0xff", ins.Constant)
			}
			if prev := insns[i-1]; prev.OpCode.ALUOp() != asm.Mov || prev.Dst != asm.R2 || prev.Src != asm.R3 {
				t.Fatalf("instruction before the mask = %v; want Mov R2, R3", prev)
			}
			if next := insns[i+1]; next.OpCode.JumpOp() != asm.JEq || next.Dst != asm.R2 || next.Constant != 0x0a {
				t.Fatalf("instruction after the mask = %v; want JEq R2, 0x0a", next)
			}
			break
		}
	}
	if !masked {
		t.Fatal("no And R2 mask found for the CIDR alternative")
	}
	if n := countInsns(insns, isJumpImm(asm.JEq, asm.R3, 0x0101a8c0)); n != 1 {
		t.Errorf("JEq R3, 192.168.1.1 LE: %d, want 1", n)
	}
	// With a range in the list the register is in host order, so the
	// mask and the network are too.
	insns, err = compileForTest("eth/ipv4[src in [10.0.0.0/8, 1..5]]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if n := countInsns(insns, isSwap); n != 1 {
		t.Errorf("%d byte swaps, want 1", n)
	}
	if n := countInsns(insns, func(ins asm.Instruction) bool {
		return ins.OpCode.ALUOp() == asm.And && ins.Dst == asm.R2 && ins.Constant == int64(int32(-16777216))
	}); n != 1 {
		t.Errorf("And R2, 0xff000000: %d, want 1", n)
	}
	if n := countInsns(insns, isJumpImm(asm.JEq, asm.R2, 0x0a000000)); n != 1 {
		t.Errorf("JEq R2, 0x0a000000: %d, want 1", n)
	}
	// A /0 alternative makes the list true: no compare and no match
	// landing at all.
	insns, err = compileForTest("eth/ipv4[src in [0.0.0.0/0, 10.0.0.1]]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if n := countInsns(insns, isJumpImm(asm.JEq, asm.R3, 0x0100000a)); n != 0 {
		t.Errorf("JEq after a /0 alternative: %d, want 0", n)
	}
}

func TestCompileBracketInSlicedIPv4Alternatives(t *testing.T) {
	// The sliced word is loaded through the slice path (host order after
	// one swap), so the alternatives compare against the plain addresses.
	insns, err := compileForTest("eth/ipv6[dst[96:128] in [10.0.0.1, 10.0.0.2]]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if n := countInsns(insns, isSwap); n != 1 {
		t.Errorf("%d byte swaps, want 1", n)
	}
	for _, c := range []int64{0x0a000001, 0x0a000002} {
		if n := countInsns(insns, isJumpImm(asm.JEq, asm.R3, c)); n != 1 {
			t.Errorf("JEq R3, %#x: %d, want 1", c, n)
		}
	}
}

func TestCompileBracketInIPv6Alternatives(t *testing.T) {
	// fc00::1 as two LE DWords: high 0x00000000000000fc, low
	// 0x0100000000000000. fc00::/16 masks the high half only, so the
	// second alternative loads one half and compares it against 0xfc.
	insns, err := compileForTest("eth/ipv6[src in [fc00::1, fc00::/16]]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	for c, want := range map[int64]int{0xfc: 2, 0x0100000000000000: 1, 0xffff: 1} {
		if n := countInsns(insns, isLdImm64(asm.R2, c)); n != want {
			t.Errorf("LdImmDW R2, %#x: %d, want %d", c, n, want)
		}
	}
	next, match := 0, 0
	for _, ins := range insns {
		if strings.HasPrefix(ins.Symbol(), "dsl_pred_in_next_") {
			next++
		}
		if ins.OpCode.JumpOp() == asm.Ja && strings.HasPrefix(ins.Reference(), "dsl_pred_match_") {
			match++
		}
	}
	if next != 1 || match != 1 {
		t.Errorf("next labels %d, jumps to the match landing %d; want 1 and 1", next, match)
	}
	// A /0 alternative: the list is true, no compare follows the load.
	insns, err = compileForTest("eth/ipv6[src in [::/0, fc00::1]]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if n := countInsns(insns, func(ins asm.Instruction) bool { return ins.OpCode.JumpOp() == asm.JNE && ins.Src == asm.R2 }); n != 0 {
		t.Errorf("JNE against R2 after a /0 alternative: %d, want 0", n)
	}
}

func TestCompileBracketInMACAlternatives(t *testing.T) {
	// Each MAC alternative reloads the Word and the Half; constants are
	// the LE forms aa:bb:cc:dd → 0xddccbbaa, ee:ff → 0xffee.
	insns, err := compileForTest("eth[src in [aa:bb:cc:dd:ee:ff, 11:22:33:44:55:66]]/ipv4/tcp")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []int64{0xddccbbaa, 0xffee, 0x44332211, 0x6655} {
		if n := countInsns(insns, isLdImm64(asm.R2, c)); n != 1 {
			t.Errorf("LdImmDW R2, %#x: %d, want 1", c, n)
		}
	}
	words := countInsns(insns, func(ins asm.Instruction) bool {
		return ins.OpCode.Class() == asm.LdXClass && ins.OpCode.Size() == asm.Word && ins.Offset == -4
	})
	halves := countInsns(insns, func(ins asm.Instruction) bool {
		return ins.OpCode.Class() == asm.LdXClass && ins.OpCode.Size() == asm.Half && ins.Offset == -2
	})
	if words < 2 || halves < 2 {
		t.Errorf("bounded loads: %d words, %d halves; want at least 2 each", words, halves)
	}
	// A 48-bit slice window is a MAC-sized field too.
	if _, err := compileForTest("eth/ipv6[dst[80:128] in [00:00:0a:00:00:01, 00:00:0a:00:00:02]]/tcp"); err != nil {
		t.Fatal(err)
	}
}

func TestCompileBracketInIntegerOnWideField(t *testing.T) {
	// An integer on a 128-bit or 48-bit field is the address with that
	// number, alone or among addresses, in a list or a single compare.
	for _, expr := range []string{
		"eth/ipv6[dst in [fc00::1, 5]]/tcp",
		"eth/ipv6[dst in [5, -1]]/tcp",
		"eth[dst in [aa:bb:cc:dd:ee:ff, 5]]/ipv4/tcp",
		"eth[dst == 5]/ipv4/tcp",
		"eth[dst > 5]/ipv4/tcp",
		"eth/ipv6[dst != 5]/tcp",
		"eth/ipv6/srv6[segments[1].addr in [fc00::1, 2]]/tcp",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
	// `-0` is zero, not the all-ones high half of a negative literal.
	zero, err := compileForTest("eth/ipv6[src == 0]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	negZero, err := compileForTest("eth/ipv6[src == -0]/tcp")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(zero) != fmt.Sprint(negZero) {
		t.Errorf("ipv6[src == -0] compiles unlike ipv6[src == 0]")
	}
	// A range there compares the addresses its bounds name.
	for _, expr := range []string{
		"eth/ipv6[dst in [fc00::1, 1..5]]/tcp",
		"eth[dst in [1..5]]/ipv4/tcp",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
}

func TestCompileUnalignedSliceNetworkLiteral(t *testing.T) {
	// A slice whose ends are off byte boundaries is read as a number, like
	// an integer field's slice, and the literal compares as the number of
	// its bytes: primary or aux, bracket or where, single literal or list.
	for _, expr := range []string{
		"eth/ipv6/srv6[segments[1].addr[76:124] in [00:00:0a:00:00:01]]/tcp",
		"eth/ipv6/srv6[segments[1].addr[76:124] in [00:00:0a:00:00:01, 5]]/tcp",
		"eth/ipv6/srv6[segments[1].addr[76:124] == 00:00:0a:00:00:01]/tcp",
		"eth/ipv6/srv6[segments[1].addr[4:36] == 10.0.0.1]/tcp",
		"eth/ipv6/srv6/tcp where srv6.segments[1].addr[4:36] == 10.0.0.1",
		"eth/ipv6/tcp where ipv6.dst[92:124] != 10.0.0.0/8",
		"eth/ipv6[dst[92:124] >= 10.0.0.1]/tcp",
		"eth[src[4:36] == 103.120.137.154]/ipv4/tcp",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
}

func TestCompileMACLiteralPrimaryLoadIsBounded(t *testing.T) {
	// The first MAC chunk is a Word at [ptr-4] whose pointer was proven
	// against R1 right before the load.
	insns, err := compileForTest("eth[dst == aa:bb:cc:dd:ee:ff]/ipv4/tcp")
	if err != nil {
		t.Fatal(err)
	}
	for i, ins := range insns {
		if ins.OpCode.Class() != asm.LdXClass || ins.OpCode.Size() != asm.Word || ins.Offset != -4 {
			continue
		}
		if prev := insns[i-1]; prev.OpCode.JumpOp() != asm.JGT || prev.Src != asm.R1 {
			t.Fatalf("instruction before the MAC word load = %v; want JGT ptr, R1", prev)
		}
		return
	}
	t.Fatal("no word load at [ptr-4] found")
}

func TestCompileWhereBareBoolExistsAux(t *testing.T) {
	// `where gtp.opt.exists` reuses the aux-gating emit path: the
	// parser machine has already extracted opt only on the E|S|PN tuple.
	insns, err := compileForTest("eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.exists")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileWhereLogicalCombination(t *testing.T) {
	// "tcp.dport == 443 or tcp.dport == 80" exercises OR over two arith atoms.
	insns, err := compileForTest("eth/ipv4/tcp where tcp.dport == 443 or tcp.dport == 80")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileSurfacesParseError(t *testing.T) {
	_, err := compileForTest("eth/ipv4/")
	if err == nil {
		t.Fatal("expected parse error")
	}
	if errors.Is(err, codegen.ErrNotImplemented) {
		t.Errorf("parse error masked by ErrNotImplemented: %v", err)
	}
}

func TestCompileSurfacesResolveError(t *testing.T) {
	_, err := compileForTest("eth/bogus/tcp")
	if err == nil {
		t.Fatal("expected resolve error")
	}
	if errors.Is(err, codegen.ErrNotImplemented) {
		t.Errorf("resolve error masked by ErrNotImplemented: %v", err)
	}
	if !strings.Contains(err.Error(), "unknown protocol") {
		t.Errorf("error = %v; want 'unknown protocol'", err)
	}
}

func TestCompileAlternationLastLayerSucceeds(t *testing.T) {
	// `eth/(vlan|qinq)` — both alts have the same 4-byte header size
	// and sit at the tail of the filter. Post-group dispatch is not
	// yet supported, so this is the MVP shape.
	out, err := Compile("eth/(vlan|qinq)", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Main) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestResolverAcceptsAlternationAgreementOK(t *testing.T) {
	// Internal-machinery regression test: when an alt group is
	// followed by another layer, the resolver requires every alt
	// member to agree on the dispatch const for that next layer.
	// `(vlan|qinq)` is the only bundled-vocab pair where the rule
	// is satisfiable (both 4-byte headers, both dispatch ipv4 via
	// ethertype==0x0800), so it doubles as the positive smoke
	// covering selectAltParentDispatch in resolve/layer.go.
	//
	// Pair test: TestResolverRejectsAlternationDivergence
	// (negative case for ipv4|ipv6 — different sizes, different
	// dispatch fields).
	out, err := Compile("eth/(vlan|qinq)/ipv4/tcp", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Main) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

func TestCompileQinqVlanChainCoversAllTagShapes(t *testing.T) {
	// Practical pattern: `eth/qinq?/vlan?/ipv4/tcp` is the recommended
	// way to write a single filter that matches every realistic
	// tagging shape on Ethernet — untagged, single VLAN, QinQ-only
	// S-tag, and the typical QinQ-stacked S+C tags. It works because
	// `?` peeks the parent's last-2-byte ethertype field, which has
	// the same semantic ("next protocol") in eth, qinq, and vlan.
	//
	// Alternation cannot do this (`(vlan|qinq)` matches one tag
	// only; stacked frames need a different chain shape), so
	// optional layers are the answer for tag-flexibility filters.
	insns, err := compileForTest("eth/qinq?/vlan?/ipv4/tcp")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty instructions")
	}
}

// TestCompileWhereOnQuantifiedLayers pins D-003 / D-013 / D-018 end to
// end: fields of an optional layer and of the layers after it compile
// (the absent layer makes the atom false at run time), a labelled
// repeated layer binds its last instance on both chain lowerings, and an
// unlabelled repeated layer is a type error, not an implementation limit.
func TestCompileWhereOnQuantifiedLayers(t *testing.T) {
	for _, expr := range []string{
		"eth/vlan?/ipv4/tcp where vlan.tci == 100",
		"eth/vlan?/ipv4/tcp where not (vlan.tci == 1)",
		"eth/vlan?/ipv4/tcp where vlan.tci != 1",
		"eth/vlan?/ipv4/tcp where ipv4.ttl == 64",
		"eth/qinq?/vlan?/ipv4/tcp where vlan.tci == 100 and ipv4.ttl == 64",
		"eth/mpls@m{1,3}/ipv4/tcp where m.label == 7", // static unroll
		"eth/mpls@m{1,8}/ipv4/tcp where m.label == 7", // bpf_loop
		"eth/mpls@m*/ipv4/tcp where not (m.label == 7)",
		"eth/mpls{1,8}/ipv4/tcp where ipv4.total_length > 100", // the README example
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
	_, err := compileForTest("eth/mpls{1,3}/ipv4/tcp where mpls.label == 7")
	if err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("unlabelled repeated layer: expected a resolver ambiguity error, got %v", err)
	}
	// A member of a heterogeneous alternation shares its group's slot;
	// the read is guarded by the group's matched-member slot.
	if _, err = compileForTest("eth/vlan?/(ipv4|ipv6)/tcp where ipv4.ttl == 64"); err != nil {
		t.Fatalf("het-alt member after an optional layer: %v", err)
	}
	// Capturing an alternation member behind an optional layer sizes the
	// bound from the member itself.
	out, err := Compile("eth/vlan?/(ipv4|ipv6)/tcp capture ipv4+8", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("capture alt member: %v", err)
	}
	if out.Capture.MaxCapLen != 14+4+20+8 {
		t.Fatalf("capture alt member: MaxCapLen = %d, want %d", out.Capture.MaxCapLen, 14+4+20+8)
	}
}

// TestCompileCaptureUpperBoundOverQuantifiers pins that capture lengths
// over quantified layers are the compile-time upper bound (every instance
// the quantifier allows), which the host clamps with the packet length.
func TestCompileCaptureUpperBoundOverQuantifiers(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want int
	}{
		{"eth/vlan?/ipv4/tcp capture headers", 14 + 4 + 20 + 20},
		{"eth/vlan?/ipv4/tcp capture vlan", 14 + 4},
		{"eth/mpls{1,3}/ipv4/tcp capture headers", 14 + 3*4 + 20 + 20},
		{"eth/mpls+/ipv4/tcp capture headers", 14 + 8*4 + 20 + 20}, // MPLS_MAX_DEPTH = 8
		{"eth/mpls@m+/ipv4/tcp capture m+8", 14 + 8*4 + 8},
	} {
		out, err := Compile(tc.expr, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("%s: %v", tc.expr, err)
		}
		if out.Capture.MaxCapLen != tc.want {
			t.Errorf("%s: MaxCapLen = %d, want %d", tc.expr, out.Capture.MaxCapLen, tc.want)
		}
	}
}

// TestCompileInRangeBoundsFit pins that both bounds of a range alternative
// must fit the field and that a range is only an `in` alternative: the
// resolver rejects before codegen could mask a bound into a different
// range. (`90..80` is caught earlier, by the lexer; the resolver keeps
// the same rule for programmatically built ASTs.)
func TestCompileInRangeBoundsFit(t *testing.T) {
	for _, expr := range []string{"eth/ipv4/tcp[dport in [0..70000]]", "eth/ipv4/tcp[dport in [65535..70000]]", "eth/ipv4/tcp[dport in [90..80]]", "eth/ipv4/tcp[dport == 79..81]"} {
		_, err := compileForTest(expr)
		if err == nil || errors.Is(err, codegen.ErrNotImplemented) {
			t.Errorf("%s: expected a resolver error, got %v", expr, err)
		}
	}
}

// TestCompileOptionalSelfEdgeWithChainEnd pins that an optional
// continuation of a chain-end protocol (`mpls/mpls?`, `mpls/mpls*`) is
// accepted: the previous label's s bit stands in for the dispatch peek.
func TestCompileOptionalSelfEdgeWithChainEnd(t *testing.T) {
	for _, expr := range []string{"eth/mpls/mpls?/ipv4/tcp", "eth/mpls/mpls*/ipv4/tcp", "eth/mpls/mpls{0,3}/ipv4/tcp", "eth/mpls/mpls?/mpls?/ipv4/tcp"} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
}

// TestCompileConsecutiveOptionals pins that a layer after consecutive
// optional layers dispatches against whichever of them matched (D-034):
// `eth/vlan?/mpls?/ipv4` needs a cascade (ipv4 self-validates under
// mpls but needs ethertype 0x0800 under vlan or eth), while
// `eth/qinq?/vlan?/ipv4` keeps one static read (ethertype sits in the
// last two bytes of eth, qinq and vlan alike).
func TestCompileConsecutiveOptionals(t *testing.T) {
	for _, expr := range []string{
		"eth/vlan?/mpls?/ipv4/tcp",
		"eth/qinq?/vlan?/mpls?/ipv4/tcp",
		"eth/vlan?/mpls{1,3}/ipv4/tcp",
		"eth/mpls?/mpls+/ipv4/tcp", // quantified after optional: cascade on the self edge
		// a uniform run needs no slot, so a deep chain stays under the slot cap
		"eth/ipv4/udp/vxlan/eth/ipv4/udp/vxlan/eth/qinq?/vlan?/ipv4/tcp",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
	// An alternation among the runtime parents keeps the static rule, so
	// a non-uniform dispatch behind it is refused rather than misread.
	for _, expr := range []string{"eth/(vlan|qinq)/mpls?/ipv4/tcp", "eth/(vlan|qinq)/mpls?/mpls?/ipv4/tcp"} {
		if _, err := compileForTest(expr); !errors.Is(err, codegen.ErrNotImplemented) {
			t.Errorf("%s: expected ErrNotImplemented, got %v", expr, err)
		}
	}
	// An alternation after optionals needs a field dispatch for every
	// member under every runtime parent: a type error from the resolver.
	if _, err := compileForTest("eth/vlan?/mpls?/(ipv4|ipv6)/tcp"); err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "needs a field dispatch") {
		t.Errorf("alternation after optionals: expected a resolver error, got %v", err)
	}
}

// TestCompileOptionalVariableLayers pins `?` / `{0,1}` on a variable-length
// layer: the parser machine (or the flag-trigger emit) runs with a failed
// dispatch routed to the absent path, the dispatch being the parent's
// field constant or a NO_CHECK self-validation probe. Repeating such a
// layer stays refused.
func TestCompileOptionalVariableLayers(t *testing.T) {
	for _, expr := range []string{
		"eth/ipv4?",
		"eth/ipv6/srv6?/tcp",
		"eth/ipv6/srv6{0,1}/tcp where tcp.options.mss.value == 1460",
		"eth/ipv6/srv6?/tcp where all(srv6.segments.addr != fc00::1)",
		"eth/ipv4/gre?/ipv4/tcp",
		"eth/ipv4/ipv4?/ipv4?/tcp",
		"eth/vlan?/ipv4?",
		"eth/mpls/ipv4?",        // NO_CHECK: self-validation probe
		"eth/vlan?/mpls?/ipv4?", // probe under mpls, ethertype under vlan / eth
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
	// Repeating a layer needs a dispatch constant under itself: without one
	// it is a typing error (srv6, gre); with one, a variable-length layer
	// is still an implementation limit (ipv4 in ipv4).
	for _, expr := range []string{"eth/ipv6/srv6{0,2}/tcp", "eth/ipv6/srv6*/tcp", "eth/ipv4/gre{0,2}/ipv4/tcp", "eth/ipv4/gre*/ipv4/tcp"} {
		if _, err := compileForTest(expr); err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "under itself") {
			t.Errorf("Compile(%q) = %v; want the self-dispatch typing error", expr, err)
		}
	}
	// A parser-machine layer with a self edge repeats up to the static
	// cap: one machine per instance (genStaticMachineChain).
	for _, expr := range []string{
		"eth/ipv4/ipv4{0,2}/tcp",
		"eth/ipv4{1,2}/tcp",
		"eth/ipv4{2,2}/tcp",
		"eth/ipv4[options.valid]{1,2}/tcp",
		"eth/ipv4[ttl==64]{1,4}/tcp",
		"eth/ipv4@o{1,2}/tcp where o.ttl == 64",
		"eth/ipv4@o{1,2}/tcp where o.options.RR.kind == 7",
		"eth/ipv6{1,2}/tcp",
		"eth/ipv4/gre?/ipv4{1,2}/tcp",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
	// An open bound stands for MAX_DEPTH instances (ipv4 8, ipv6 4), as the
	// spec evaluates it, and a bound up to the machine cap unrolls too.
	for _, expr := range []string{
		"eth/ipv4+/tcp",
		"eth/ipv4{1,8}/tcp",
		"eth/ipv4{1,5}/tcp",
		"eth/ipv4{2,}/tcp",
		"eth/ipv4/ipv4*/tcp",
		"eth/ipv4/ipv4+/tcp",
		"eth/ipv4/ipv4{0,}/tcp",
		"eth/ipv4[ttl==64]+/tcp",
		"eth/ipv4[options.valid]+/tcp",
		"eth/ipv4@o+/tcp where o.options.RR.kind == 7",
		"eth/ipv6+/tcp",
		"eth/ipv6{1,5}/tcp",
		"eth/ipv6/ipv6*/tcp",
		"eth/ipv6@o+/tcp where o.exts[0].next_header == 6",
		"eth/ipv4+/tcp capture headers",
		"eth/vlan?/ipv4+/tcp",
		// the minimum may equal MAX_DEPTH: exactly that many instances
		"eth/ipv4{8,}/tcp",
		"eth/ipv6{4,}/tcp",
		"eth/mpls{8,}/ipv4/tcp",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("Compile(%q): %v", expr, err)
		}
	}
	// Past the machine cap stays an implementation limit.
	for _, expr := range []string{"eth/ipv4{1,9}/tcp", "eth/ipv6/ipv6{0,9}/tcp"} {
		if _, err := compileForTest(expr); !errors.Is(err, codegen.ErrNotImplemented) {
			t.Errorf("Compile(%q) = %v; want ErrNotImplemented", expr, err)
		}
	}
	// A minimum above MAX_DEPTH on an open bound can never be met: a
	// typing error (spec `iterate` runs out of fuel below the minimum), on
	// fixed-length layers too.
	for _, expr := range []string{"eth/ipv4{9,}/tcp", "eth/ipv6{5,}/tcp", "eth/mpls{9,}/ipv4/tcp"} {
		if _, err := compileForTest(expr); err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "MAX_DEPTH") {
			t.Errorf("Compile(%q) = %v; want the MAX_DEPTH typing error", expr, err)
		}
	}
}

// TestCompileBracketOnPushCountedStack pins that a bracket predicate
// indexing a stack the parser machine pushes onto compiles: it is
// evaluated after the walk, when the push count that guards the index is
// final (D-031), for a protocol without write-back (gtp) as for one with
// (ipv6), like the where form.
func TestCompileBracketOnPushCountedStack(t *testing.T) {
	for _, expr := range []string{
		"eth/ipv4/udp/gtp[exts[0].next_ext == 1]/ipv4/tcp",
		"eth/ipv4/udp/gtp[teid == 1, exts[1].ext_type == 0]/ipv4/tcp",
		"eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].next_ext == 1",
		"eth/ipv6[exts[1].next_header == 6]/tcp",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Fatalf("%s must compile: %v", expr, err)
		}
	}
	// A repeated parser-machine layer runs one machine per instance, so
	// each instance's predicates wait for its own walk and push count
	// (genStaticMachineChain). The fixed-layout chains (vlan, mpls) have
	// no push-counted stack to index.
	for _, expr := range []string{"eth/ipv6[exts[0].next_header == 6]{1,2}/tcp", "eth/ipv6/ipv6[exts[0].next_header == 6]{0,2}/tcp"} {
		if _, err := compileForTest(expr); err != nil {
			t.Fatalf("%s must compile: %v", expr, err)
		}
	}
	// gtp has no gtp-under-gtp constant, so repeating it is a typing error
	// before any predicate is looked at (D-037).
	if _, err := compileForTest("eth/ipv4/udp/gtp[exts[0].ext_type == 1]{1,2}/ipv4/tcp"); err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "under itself") {
		t.Fatalf("repeated gtp: expected the self-dispatch typing error, got %v", err)
	}
	// `in [...]` brackets carry the same push-count guard.
	if _, err := compileForTest("eth/ipv6[exts[1].next_header in [6, 60]]/tcp"); err != nil {
		t.Fatalf("in-list bracket on a push-counted stack must compile: %v", err)
	}
	// Bit slices narrow the loaded window on walked entries too.
	for _, expr := range []string{"eth/ipv6/tcp where ipv6.exts[1].next_header[4:8] == 6", "eth/ipv6[exts[1].next_header[4:8] == 6]/tcp", "eth/ipv6/tcp where ipv6.exts[0].next_header[0:4] == 0"} {
		if _, err := compileForTest(expr); err != nil {
			t.Fatalf("%s must compile: %v", expr, err)
		}
	}
	// Variable-length entries (ipv6 and, since ext_length is honoured, gtp)
	// are addressed from a runtime index by walking up to the push bound.
	for _, expr := range []string{"eth/ipv6/tcp where ipv6.exts[ipv6.hop_limit].next_header == 6", "eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[gtp.msg_type].next_ext == 6"} {
		if _, err := compileForTest(expr); err != nil {
			t.Fatalf("%s: %v", expr, err)
		}
	}
	// Entry 0 keeps its constant offset (the constant-offset readers such
	// as the set key extraction take it; TestCompileInSetWalkedEntry covers
	// the walked entries behind it).
	if _, err := compileForTest("eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].ext_type == 1"); err != nil {
		t.Fatalf("gtp.exts[0] must compile: %v", err)
	}
}

func TestCompileAlternationDivergentSize(t *testing.T) {
	// P3-12: `eth/(ipv4|ipv6)/tcp` is the canonical user-facing alt
	// case. ipv4 and ipv6 differ in header size (20 vs 40 bytes) AND
	// in the dispatch field for tcp (ipv4.protocol at byte 9 vs
	// ipv6.next_header at byte 6). Both alts have variable layout
	// (ipv4 IHL options, ipv6 ext-header walk) so this also exercises
	// the layer-entry-slot path of the diverged dispatch emit.
	for _, expr := range []string{
		"eth/(ipv4|ipv6)/tcp",
		"eth/(ipv4|ipv6)/udp",
		// Bracket predicate inside the post-alt layer: uses R4-relative
		// addressing so the runtime offset works whichever alt matched.
		"eth/(ipv4|ipv6)/tcp[dport==443]",
		"eth/(ipv4|ipv6)/udp[dport==53]",
	} {
		t.Run(expr, func(t *testing.T) {
			insns, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(insns.Main) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileAlternationHetSizeWhere(t *testing.T) {
	// PR-A/PR-B: where / capture across a heterogeneous-size alt now
	// works via per-layer entry slots. The resolver marks the post-
	// alt layer NeedsRuntimeOffset; codegen stores R4 to a slot at
	// layer entry; downstream where field loads address through the
	// slot instead of R0+static_prefix.
	for _, expr := range []string{
		"eth/(ipv4|ipv6)/tcp where tcp.dport == 443",
		"eth/(ipv4|ipv6)/tcp where tcp.dport > 1024",
		// Capture: max-alt rounding picks ipv6 (40) for the prefix.
		"eth/(ipv4|ipv6)/tcp capture headers+64",
		// Option lookup past het-alt — exercises slot anchor through
		// the option-walk loop.
		"eth/(ipv4|ipv6)/tcp where tcp.options.MSS.value == 1460",
	} {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

// TestAccPlanDropsMatchedMemberStore: under the multi-option accumulator
// plan no where guard runs, so the alternation does not record which
// member matched (the slot was asked for by the where clause alone).
func TestAccPlanDropsMatchedMemberStore(t *testing.T) {
	stores := func(expr string) int {
		out, err := Compile(expr, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("Compile(%q): %v", expr, err)
		}
		// The member index store sits right before the alt's exit: a
		// `Ja dsl_alt_end_*`, or the end landing itself for the last alt.
		n := 0
		for i := 1; i+1 < len(out.Main); i++ {
			ins, next := out.Main[i], out.Main[i+1]
			atExit := strings.HasPrefix(next.Reference(), "dsl_alt_end_") || strings.HasPrefix(next.Symbol(), "dsl_alt_end_")
			if atExit && ins.OpCode.Class().IsStore() && ins.Dst == asm.R10 && ins.Src == asm.R3 &&
				out.Main[i-1].Dst == asm.R3 && out.Main[i-1].OpCode.Source() == asm.ImmSource {
				n++
			}
		}
		return n
	}
	if n := stores("eth/ipv4/(tcp|udp) where tcp.options.MSS.value == 1460"); n != 2 {
		t.Errorf("guarded where: %d matched-member stores, want 2", n)
	}
	if n := stores("eth/ipv4/(tcp|udp) where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7"); n != 0 {
		t.Errorf("accumulator plan: %d matched-member stores, want 0", n)
	}
}

// TestAlternationDispatchOnce: a non-last member's guard is its parent
// dispatch, so its body does not compare the parent field again. Each
// member's protocol value appears in exactly one compare.
func TestAlternationDispatchOnce(t *testing.T) {
	out, err := Compile("eth/ipv4/(tcp|udp|icmp)", codegen.Capabilities{})
	if err != nil {
		t.Fatal(err)
	}
	for _, proto := range []int64{6, 17, 1} {
		n := 0
		for _, ins := range out.Main {
			if ins.OpCode.Class().IsJump() && ins.OpCode.Source() == asm.ImmSource && ins.Constant == proto &&
				(ins.OpCode.JumpOp() == asm.JNE || ins.OpCode.JumpOp() == asm.JEq) && ins.Dst == asm.R3 {
				n++
			}
		}
		if n != 1 {
			t.Errorf("ipv4.protocol == %d compared %d times, want 1", proto, n)
		}
	}
}

func TestCompileAlternationMemberWhere(t *testing.T) {
	// `where ipv6.src == ...` references an alt member directly, by
	// protocol name or by label. The atom is false when another member
	// matched: the group records the matched member's index and the read
	// tests it first.
	for _, expr := range []string{
		"eth/(ipv4|ipv6)/tcp where ipv6.src == fe80::1",
		"eth/(ipv4|ipv6)/tcp where ipv4.src == 10.0.0.1",
		"eth/(ipv4@a|ipv6@b)/tcp where a.ttl == 64 or b.hop_limit == 64",
		"eth/ipv4/(tcp@x|udp) where x.dport == 80",
		"eth/(vlan@v|qinq)/ipv4/tcp where v.tci == 100",
	} {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileNestedAlternationFlattens(t *testing.T) {
	// P3-13: nested alt groups are flattened in the resolver. The
	// flat result rides the existing P3-12 codegen — heterogeneous
	// sizes / dispatches across all flat leaves work the same.
	for _, expr := range []string{
		"eth/((vlan|qinq)|ipv4)",
		"eth/((vlan|qinq)|(ipv4|ipv6))",
		"eth/(((vlan|qinq)|ipv4)|ipv6)",
	} {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatal("expected non-empty instructions")
			}
		})
	}
}

func TestCompileNestedAlternationCapOverflow(t *testing.T) {
	// Flattening can blow past altCountCap (= 4). Codegen surfaces
	// the cap error verbatim; this test pins down the user-visible
	// behaviour so we don't accidentally start over-flattening.
	_, err := Compile("eth/((vlan|qinq)|(vlan|qinq|vlan))", codegen.Capabilities{})
	if err == nil {
		t.Fatal("expected ErrNotImplemented for flatten cap overflow")
	}
	if !errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("err = %v; want ErrNotImplemented", err)
	}
	if !strings.Contains(err.Error(), "exceeds MVP cap") {
		t.Errorf("error should mention MVP cap: %v", err)
	}
}

func TestCompileNestedAlternationQuantifiedRejected(t *testing.T) {
	// `(a|b)?` inside an outer alt is NOT flattened — the optional
	// semantics differ from a flat alt — and the resolver rejects it as a
	// type error (alternatives carry no quantifier, §12).
	_, err := Compile("eth/((vlan|qinq)?|ipv4)", codegen.Capabilities{})
	if err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "alternatives cannot carry quantifiers") {
		t.Fatalf("err = %v; want a resolver error on the quantified inner alt group", err)
	}
}

func TestCompileStaticChainSucceeds(t *testing.T) {
	// `{n,m}` with m <= 4 rides the static-unroll path; these cover
	// both field self-dispatch (VLAN) and NO_CHECK self-dispatch (MPLS).
	cases := []string{
		"eth/vlan{1,3}/ipv4/tcp",
		"eth/vlan{3,3}/ipv4/tcp",
		"eth/mpls{1,4}/ipv4/tcp",
		"eth/mpls{2,2}/ipv4/tcp",
	}
	for _, expr := range cases {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatalf("Compile(%q) produced empty instructions", expr)
			}
		})
	}
}

func TestCompileBpfLoopChainCompiles(t *testing.T) {
	// Chains beyond the static-unroll cap and open-ended `+` ride the
	// bpf_loop path. Verifier coverage lives in
	// internal/program.TestBpfEntryWithDSLFilter.
	cases := []string{
		"eth/vlan{1,5}/ipv4/tcp",
		"eth/vlan+/ipv4/tcp",
		"eth/mpls+/ipv4/tcp",
	}
	for _, expr := range cases {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatalf("Compile(%q) produced empty instructions", expr)
			}
		})
	}
}

func TestCompileStarQuantifierCompiles(t *testing.T) {
	// `*` rides the bpf_loop path with a pre-chain peek that can skip
	// the whole iteration group when the parent dispatch mismatches.
	out, err := Compile("eth/mpls*/ipv4/tcp", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Main) == 0 || len(out.Callbacks) == 0 {
		t.Fatalf("expected main + callbacks for `*`, got %d/%d", len(out.Main), len(out.Callbacks))
	}
}

func TestCompileStarOnFirstLayerRejected(t *testing.T) {
	// No outer parent to peek before the chain: a type error from the
	// resolver, not an implementation limit.
	_, err := Compile("vlan*/ipv4/tcp", codegen.Capabilities{})
	if err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "first layer cannot be optional") {
		t.Fatalf("err = %v; want a resolver error for `*` on the first layer", err)
	}
}

func TestCompileIcmpAndIcmp6Succeed(t *testing.T) {
	cases := []string{
		"eth/ipv4/icmp",
		"eth/ipv6/icmp6",
		"eth/ipv4/icmp[type==8]",
		"eth/ipv6/icmp6[type==128] capture headers+16",
	}
	for _, expr := range cases {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			if len(out.Main) == 0 {
				t.Fatalf("Compile(%q) produced empty instructions", expr)
			}
		})
	}
}

func TestCompileCaptureHeadersPlusReportsLength(t *testing.T) {
	out, err := Compile("eth/ipv4/tcp capture headers+64", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Main) == 0 {
		t.Fatal("expected non-empty instructions")
	}
	// eth(14) + ipv4(20) + tcp(20) + 64 = 118
	if out.Capture.MaxCapLen != 14+20+20+64 {
		t.Errorf("MaxCapLen = %d, want %d", out.Capture.MaxCapLen, 14+20+20+64)
	}
}

// TestCompileCaptureLengthTooLarge pins that a capture length past
// math.MaxInt32 is refused instead of wrapping: headers+(2^64-1) used to
// become headers-1.
func TestCompileCaptureLengthTooLarge(t *testing.T) {
	if _, err := Compile("eth/ipv4/tcp capture absolute 2147483647", codegen.Capabilities{}); err != nil {
		t.Fatalf("absolute 2147483647: %v", err)
	}
	for _, expr := range []string{
		"eth/ipv4/tcp capture headers+18446744073709551615",
		"eth/ipv4/tcp capture absolute 9223372036854775808",
		"eth/ipv4/tcp capture tcp+4294967296",
		"eth/ipv4/tcp capture absolute 2147483648",
		"eth/ipv4/tcp capture headers+2147483647",
	} {
		if _, err := Compile(expr, codegen.Capabilities{}); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Errorf("%s: got %v, want a too-large error", expr, err)
		}
	}
}

// TestCompileCaptureAllKeepsWholePacket pins that `capture all` next to
// other clauses is reported as CaptureAll, in either order, while
// MaxCapLen keeps the largest other clause: the host captures its default
// length or that, whichever is longer.
func TestCompileCaptureAllKeepsWholePacket(t *testing.T) {
	for _, c := range []struct {
		expr string
		max  int
	}{
		{"eth/ipv4/tcp capture all capture headers", 54},
		{"eth/ipv4/tcp capture headers capture all", 54},
		{"eth/ipv4/tcp capture all capture absolute 9000", 9000},
		{"eth/ipv4/tcp capture all", 0},
	} {
		out, err := Compile(c.expr, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		if !out.Capture.CaptureAll || out.Capture.MaxCapLen != c.max {
			t.Errorf("%s: CaptureAll = %t, MaxCapLen = %d; want true, %d", c.expr, out.Capture.CaptureAll, out.Capture.MaxCapLen, c.max)
		}
	}
}

func TestCompilePerCaptureWhereReachesCodegen(t *testing.T) {
	// Smoke-test: a per-capture where must flow through resolve →
	// codegen instead of being silently dropped. The action atom
	// against a zero Capabilities is the cheapest atom that fails
	// loudly the moment resolve sees it.
	_, err := Compile(
		"eth/ipv4/tcp capture headers+32 where action == XDP_DROP",
		codegen.Capabilities{},
	)
	if err == nil {
		t.Fatal("expected per-capture action atom to fail against zero Capabilities")
	}
	if !strings.Contains(err.Error(), "not available on this host") {
		t.Fatalf("error = %v; want host-mismatch message", err)
	}
}

// TestZeroCapsIsHostAgnostic locks in the kunai-vs-host boundary:
// when the caller passes the zero Capabilities, the emitted main
// instruction stream must not read or write any register / stack
// slot the host owns (R6-R8 callee-saved, R9 read-only, stack[-48]
// host scratch). If a future change leaks XDP-specific assumptions
// back into the core codegen this test should turn red.
func TestZeroCapsIsHostAgnostic(t *testing.T) {
	cases := []string{
		"eth/ipv4/tcp",
		"eth/ipv4/tcp[dport==443]",
		"eth/ipv4[src==10.0.0.0/8]/tcp",
		"eth/(vlan|qinq)/ipv4/tcp",
		"eth/mpls+/ipv4/tcp",
		"eth/ipv4/tcp where ipv4.total_length > 100 capture headers+64",
		// Int<128> compare paths exercise the dual-half compare in
		// genArithCompare128. R9 is host pkt_len that
		// captureWithXdpOutput reads after filter eval, so a kunai
		// write would silently truncate MaxCapLen — pin both R6-R8
		// and R9 here so the regression is caught at unit time.
		"eth/ipv6/tcp where ipv6.src == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src != ipv6.dst",
		"eth/ipv6/tcp where ipv6.src < ipv6.dst",
		"eth/ipv6/tcp where ipv6.src + 1 == ipv6.dst",
		"eth/ipv6/tcp where ipv6.src + ipv6.dst == ipv6.src",
		"eth/ipv6/tcp where ipv6.src == ipv6.dst capture headers+64",
	}
	for _, expr := range cases {
		t.Run(expr, func(t *testing.T) {
			out, err := Compile(expr, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", expr, err)
			}
			all := append(asm.Instructions{}, out.Main...)
			all = append(all, out.Callbacks...)
			for _, ins := range all {
				if isHostOwned(ins) {
					t.Errorf("instruction touches host-owned register or stack slot: %+v", ins)
				}
			}
		})
	}
}

// isHostOwned reports whether ins touches a host-only resource per
// the ABI contract documented in codegen/codegen.go: R6-R8 must not
// be referenced (callee-saved from kunai's view), R9 is the host's
// pkt_len that captureWithXdpOutput re-reads after filter eval (so
// any kunai write would silently truncate MaxCapLen), and any R10
// slot shallower than codegen.KunaiStackTop is the host's scratch
// range.
func isHostOwned(ins asm.Instruction) bool {
	for _, r := range []asm.Register{asm.R6, asm.R7, asm.R8, asm.R9} {
		if ins.Dst == r || ins.Src == r {
			return true
		}
	}
	if (ins.Dst == asm.R10 || ins.Src == asm.R10) && ins.Offset > codegen.KunaiStackTop && ins.Offset < 0 {
		return true
	}
	return false
}

// TestVlanInMetadataRejectsVlanLayers asserts the VlanInMetadata host
// policy (e.g. tc, where the kernel strips the outer VLAN tag into skb
// metadata before the program runs). A mandatory outer vlan/qinq layer
// could never match a tagged frame there and is a type error. An
// optional outer tag compiles, with or without a predicate or a where /
// capture read: the filter sees the bytes the kernel holds, so the tag
// is absent on a single-tagged frame and the C-tag is read on a QinQ
// frame (spec D-003 / D-008). Every expression must still compile under
// the zero (in-band) Capabilities used by XDP and the test harness.
func TestVlanInMetadataRejectsVlanLayers(t *testing.T) {
	// A mandatory vlan or qinq layer is a type error at such a host.
	illTyped := []string{
		"eth/vlan/ipv4/tcp",
		"eth/vlan[tci==100]/ipv4/tcp where tcp.dport == 80", // mandatory + field
		"eth/vlan+/ipv4/tcp",
		"eth/(vlan|qinq)/ipv4/tcp", // alternation members are mandatory
		"eth/(qinq|vlan)/ipv4/tcp",
		"eth/((vlan|qinq)|ipv4)",
		"eth/qinq/vlan/ipv4/tcp where tcp.dport == 80",
		"eth/qinq/vlan?/ipv4/tcp where tcp.dport == 80", // an 802.1ad outer tag is moved too
		"eth/((qinq|mpls)|ipv4)",
	}
	// Optional tags are matchable at a VlanInMetadata host: at most one
	// tag survives in the bytes, and the skip path covers untagged /
	// single-tag / QinQ traffic. A predicate or a read on the optional
	// tag sees the C-tag of a QinQ frame and nothing on a single-tagged
	// one (the layer is absent: the predicate is not evaluated, the where
	// atom is false).
	accepted := []string{
		"eth/vlan?/ipv4/tcp",
		"eth/qinq?/vlan?/ipv4/tcp",
		"eth/vlan*/ipv4/tcp",
		"eth/vlan?/ipv4/tcp where ipv4.ttl == 64",  // past the tag: runtime offset, no tag read
		"eth/vlan[tci==100]?/ipv4/tcp",             // optional and reads tci
		"eth/vlan?/ipv4/tcp where vlan.tci == 100", // where reads the tag
		"eth/vlan?/ipv4/tcp capture vlan",          // capture targets the tag
	}
	tcCaps := codegen.Capabilities{Host: codegen.HostLayout{VlanInMetadata: true}}
	// Only the outer tag is in metadata: a tag inside a tunnel is in the
	// packet bytes, so it may be mandatory and read (spec D-008).
	for _, expr := range []string{
		"eth/ipv4/udp/vxlan/eth/vlan/ipv4/tcp",
		"eth/ipv4/udp/vxlan/eth/vlan[tci==100]/ipv4/tcp where vlan.tci == 100",
		"eth/ipv4/udp/vxlan/eth/qinq/vlan/ipv4/tcp capture vlan",
		"eth/vlan?/ipv4/udp/vxlan/eth/vlan@i[tci==100]/ipv4/tcp where i.tci == 100",
	} {
		t.Run("inner/"+expr, func(t *testing.T) {
			if _, err := Compile(expr, tcCaps); err != nil {
				t.Errorf("inner tag with VlanInMetadata: %v", err)
			}
		})
	}
	// The outer tag read by label compiles too; its atom is false when the
	// optional tag is absent (vector host-tc-outer-labelled-where).
	if _, err := Compile("eth/vlan@o?/ipv4/udp/vxlan/eth/vlan@i/ipv4/tcp where not (o.tci == 100)", tcCaps); err != nil {
		t.Errorf("outer tag read by label: %v", err)
	}
	for _, expr := range illTyped {
		t.Run("illTyped/"+expr, func(t *testing.T) {
			_, err := Compile(expr, tcCaps)
			if !errors.Is(err, codegen.ErrVlanInMetadata) || errors.Is(err, codegen.ErrNotImplemented) {
				t.Fatalf("Compile(%q) with VlanInMetadata = %v; want ErrVlanInMetadata", expr, err)
			}
		})
	}
	// The advice is one the user can follow: a tag inside an alternation
	// cannot take `?`, so the alternation is rewritten, and the rewrite
	// compiles.
	for _, tc := range []struct{ expr, advice, rewrite string }{
		{"eth/vlan/ipv4/tcp", "(vlan?)", "eth/vlan?/ipv4/tcp"},
		{"eth/(vlan|qinq)/ipv4/tcp", "write qinq?/vlan? instead", "eth/qinq?/vlan?/ipv4/tcp"},
		{"eth/((qinq|mpls)|ipv4)", "write qinq?/(mpls|ipv4) instead", "eth/qinq?/(mpls|ipv4)"},
		{"eth/(vlan|qinq|ipv4)", "write qinq?/vlan?/ipv4 instead", "eth/qinq?/vlan?/ipv4"},
	} {
		if _, err := Compile(tc.expr, tcCaps); err == nil || !strings.Contains(err.Error(), tc.advice) {
			t.Errorf("Compile(%q) = %v; want the advice %q", tc.expr, err, tc.advice)
		}
		if _, err := Compile(tc.rewrite, tcCaps); err != nil {
			t.Errorf("the advised rewrite %q does not compile: %v", tc.rewrite, err)
		}
	}
	for _, expr := range accepted {
		t.Run("accept/"+expr, func(t *testing.T) {
			if _, err := Compile(expr, tcCaps); err != nil {
				t.Fatalf("Compile(%q) with VlanInMetadata: expected success, got %v", expr, err)
			}
		})
	}
	for _, expr := range append(append([]string{}, illTyped...), accepted...) {
		t.Run("inband/"+expr, func(t *testing.T) {
			if _, err := Compile(expr, codegen.Capabilities{}); err != nil {
				t.Fatalf("Compile(%q) with zero caps: expected success, got %v", expr, err)
			}
		})
	}
}

// Cache correctness for dslvocab.Bundled is covered in its own
// package; Compile merely threads the call through.

// TestCompileCgroupSKBHost pins the cgroup-skb host adapter surface:
// SK_* action atoms resolve at fexit, and the L3-start layout flips
// the chain-root advice (warn on eth roots, stay silent on ipv4/ipv6).
func TestCompileCgroupSKBHost(t *testing.T) {
	t.Run("action atoms", func(t *testing.T) {
		out, err := Compile("ipv4/tcp where action == SK_DROP", cgskbhost.FexitCapabilities())
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if len(out.Main) == 0 {
			t.Fatal("empty instructions")
		}
	})
	t.Run("action atoms rejected at entry", func(t *testing.T) {
		_, err := Compile("ipv4/tcp where action == SK_DROP", cgskbhost.EntryCapabilities())
		if err == nil {
			t.Fatal("expected entry-caps compile to reject the action atom")
		}
	})
	t.Run("ipv4 root has no warning", func(t *testing.T) {
		out, err := Compile("ipv4/tcp", cgskbhost.EntryCapabilities())
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if len(out.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %v", out.Warnings)
		}
	})
	t.Run("eth root warns", func(t *testing.T) {
		out, err := Compile("eth/ipv4/tcp", cgskbhost.EntryCapabilities())
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "no Ethernet header") {
			t.Fatalf("expected the L3-start eth-root warning, got %v", out.Warnings)
		}
	})
	t.Run("vlan layer rejected", func(t *testing.T) {
		_, err := Compile("eth/vlan/ipv4/tcp", cgskbhost.EntryCapabilities())
		if !errors.Is(err, codegen.ErrVlanInMetadata) {
			t.Fatalf("expected ErrVlanInMetadata for vlan on cgroup-skb, got %v", err)
		}
	})
}

// TestCompileL2HostRootWarningUnchanged pins the default polarity: with
// the zero Capabilities a non-eth root still draws the L2 advice.
func TestCompileL2HostRootWarningUnchanged(t *testing.T) {
	out, err := Compile("ipv4/tcp", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "is not 'eth'") {
		t.Fatalf("expected the L2 non-eth-root warning, got %v", out.Warnings)
	}
}

// TestCompileShadowedAlternativeWarning: the resolver's notice on a
// repeated alternation member reaches the compiled output.
func TestCompileShadowedAlternativeWarning(t *testing.T) {
	out, err := Compile("eth/ipv4/(tcp[dport == 80]|tcp[sport == 22])", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Warnings) != 1 || !strings.HasPrefix(out.Warnings[0], "tcp at 1:11 and tcp at 1:28 are members of one alternation") {
		t.Fatalf("expected the shadowed-member warning, got %v", out.Warnings)
	}
}

// TestOptionRegionPolicyCompiles: `.valid` exists only where a region's
// faults are skipped, and only those layers get the malformed landing
// (spec D-029, @kunai_option_region). srv6 says on_fault=fail.
func TestOptionRegionPolicyCompiles(t *testing.T) {
	_, err := Compile("eth/ipv6/srv6/tcp where srv6.segments.valid", codegen.Capabilities{})
	if err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "on_fault=skip") {
		t.Fatalf("srv6.segments.valid: got %v, want the type error naming on_fault=skip", err)
	}
	landing := func(expr string) bool {
		out, err := Compile(expr, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("Compile(%q): %v", expr, err)
		}
		for _, ins := range out.Main {
			if strings.Contains(ins.Symbol(), "_malformed_") {
				return true
			}
		}
		return false
	}
	if !landing("eth/ipv4/tcp where tcp.options.MSS.value == 1460") {
		t.Errorf("tcp: no malformed landing for a skipped region")
	}
	if landing("eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)") {
		t.Errorf("srv6: a malformed landing although on_fault=fail")
	}
}

// TestCompileFlagTriggerReadIsBounded pins the packet-pointer safety of
// the flag-byte read that gates gre's optional words. The read looks
// back into the just-passed primary header through offsetBase, which is
// a range scalar behind ipv4's IHL, and a negative LDX through a freshly
// built packet pointer is rejected on PTR_TO_PACKET (native XDP). The
// bounded idiom checks the end pointer at `ptr + 1` and loads `[ptr - 1]`
// through the same register: the test locates the C-flag mask (the first
// trigger), takes the nearest load before it as the flag-byte read and
// requires that shape, with the reject label on the check (a bounds
// failure after the dispatch matched rejects, also under `?`, D-005).
// Register names and any moves in between are not pinned.
func TestCompileFlagTriggerReadIsBounded(t *testing.T) {
	for _, expr := range []string{
		"eth/ipv4/gre/ipv4/tcp",
		"eth/ipv4/gre?/ipv4/tcp",
		"eth/ipv4{1,2}/gre?/ipv4/tcp",
	} {
		insns, err := compileForTest(expr)
		if err != nil {
			t.Fatalf("Compile(%q): %v", expr, err)
		}
		mask := -1
		for i, ins := range insns {
			if ins.OpCode == asm.And.Op(asm.ImmSource) && ins.Dst == asm.R3 && ins.Constant == 0x80 {
				mask = i
				break
			}
		}
		if mask < 2 {
			t.Fatalf("%s: C-flag mask not found", expr)
		}
		load := mask - 1
		for load > 0 && (insns[load].OpCode.Class() != asm.LdXClass || insns[load].OpCode.Mode() != asm.MemMode) {
			load--
		}
		ld, chk := insns[load], insns[load-1]
		ptr := ld.Src
		okLoad := ld.OpCode == asm.LoadMemOp(asm.Byte) && ld.Dst == ptr && ld.Offset == -1
		okCheck := chk.OpCode == asm.JGT.Op(asm.RegSource) && chk.Dst == ptr && chk.Src == asm.R1 && chk.Reference() == "dsl_reject"
		if !okLoad || !okCheck {
			t.Fatalf("%s: flag byte read is\n%v\n%v\nwant `JGT ptr, R1 -> dsl_reject` then `LDX.B ptr, [ptr-1]` (bounded idiom)", expr, chk, ld)
		}
		// The trigger reads the byte from the register the load wrote
		// (`Mov R3, <byte>` right before the mask): a load into another
		// register would verify and silently test the wrong value.
		if mv := insns[mask-1]; mv.OpCode != asm.Mov.Op(asm.RegSource) || mv.Dst != asm.R3 || mv.Src != ld.Dst {
			t.Fatalf("%s: instruction before the mask is %v; want `Mov R3, %v` (the flag byte's register)", expr, mv, ld.Dst)
		}
	}
}

// TestCompileAuxStaticIndexSlice pins that a bit-slice narrows a 16-byte
// aux field behind a static stack index to a loadable window, as it does
// for a primary ipv6 address and for a runtime index: the width check in
// fieldRefByteOffset applies to the slice, not the field.
func TestCompileAuxStaticIndexSlice(t *testing.T) {
	runCompileExprCases(t, []string{
		"eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == 2",
		"eth/ipv6/srv6/tcp where srv6.segments[0].addr[0:64] == 0xfc00000000000000",
		"eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] + 1 == 3",
		"eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == srv6.segments[0].addr[64:128] + 1",
		"eth/ipv6/srv6[segments[0].addr[64:128] == 1]/tcp",
	})
	// A 65..127-bit slice still has no single-register load.
	if _, err := compileForTest("eth/ipv6/srv6/tcp where srv6.segments[1].addr[0:96] == 1"); !errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("96-bit slice of a segment: err = %v, want ErrNotImplemented", err)
	}
}

// sidSlot8 is sidSlot with an 8-byte key slot: the shape a host declares
// for a set keyed by half an address.
type sidSlot8 struct{}

func (sidSlot8) HasSet(name string) bool { return name == "sids" }
func (sidSlot8) SlotFor(set, _ string) (off int16, size int, ok bool) {
	if set == "sids" {
		return -40, 8, true
	}
	return 0, 0, false
}

// TestCompileInSetKeyWidthErrors: a 3-byte field's key is its 4-byte
// window, so a 2-byte key field is a plain width mismatch, and a slice
// between 64 and 128 bits has no key type. Neither is ErrNotImplemented.
func TestCompileInSetKeyWidthErrors(t *testing.T) {
	for expr, want := range map[string]string{
		"eth/ipv4/udp/vxlan[vni in @k]": "is 4 bytes but set @k key field",
		"eth[dst in @k]/ipv4/tcp":       "is 8 bytes but set @k key field",
		"eth/ipv6[dst[0:96] in @k]/tcp": "a 96-bit slice; a set key is at most 64 bits",
	} {
		_, err := Compile(expr, keySlotCaps(2)())
		if err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), want) {
			t.Errorf("Compile(%q) = %v; want an error containing %q", expr, err, want)
		}
	}
}

// TestCompileInSetSRv6SegmentSliceKey pins the in-set key a sliced segment
// yields now that the static aux path admits slices: one 8-byte extraction
// swapped to host order before the store, like the primary ipv6.dst[64:128].
func TestCompileInSetSRv6SegmentSliceKey(t *testing.T) {
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: sidSlot8{}}}
	out, err := Compile("eth/ipv6/srv6[segments[0].addr[64:128] in @sids]", caps)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(out.Extractions) != 1 || out.Extractions[0].StackOff != -40 || out.Extractions[0].StoreSize != 8 {
		t.Fatalf("extractions = %+v, want one 8-byte key at -40", out.Extractions)
	}
	insns := out.Instructions()
	swapped := false
	for _, ins := range insns {
		if ins.OpCode.Class().IsALU() && ins.OpCode.ALUOp() == asm.Swap && ins.Dst == asm.R3 {
			swapped = true
		}
		if ins.Dst == asm.R10 && ins.OpCode.Class().IsStore() && int16(ins.Offset) == -40 {
			if !swapped {
				t.Fatalf("the key is stored before the host-order swap:\n%v", insns)
			}
			return
		}
	}
	t.Fatalf("no store of the key at -40:\n%v", insns)
}

// byteSetSlots is a test SetSlotResolver for the walked-entry shapes: set
// "nh" has a one-byte "next_header" key, set "nextexts" a one-byte
// "next_ext" key and set "types" a two-byte "ext_type" key, all at -40.
type byteSetSlots struct{}

func (byteSetSlots) HasSet(name string) bool {
	return name == "nh" || name == "nextexts" || name == "types"
}
func (byteSetSlots) SlotFor(set, field string) (int16, int, bool) {
	switch {
	case set == "nh" && field == "next_header", set == "nextexts" && field == "next_ext":
		return -40, 1, true
	case set == "types" && field == "ext_type":
		return -40, 2, true
	}
	return 0, 0, false
}

// TestCompileInSetWalkedEntry: a static index into variable-length
// entries (ipv6.exts[1], gtp.exts[1]) has no constant offset, so the set
// key is read from the walked entry (R5-relative) and stored in the slot,
// after the push-count guard the bracket already emits.
func TestCompileInSetWalkedEntry(t *testing.T) {
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: byteSetSlots{}}}
	for _, c := range []struct {
		expr   string
		off    int16    // the field's offset inside the entry
		size   asm.Size // the load and store size
		bytes  int
		swaps  int // a multi-byte key is stored in host order
		guard  int32
		insert string
	}{
		{"eth/ipv6[exts[1].next_header in @nh]/tcp", 0, asm.Byte, 1, 0, 1, ""},
		{"eth/ipv4/udp/gtp[exts[1].next_ext in @nextexts]/ipv4/tcp", 3, asm.Byte, 1, 0, 1, ""},
		{"eth/ipv4/udp/gtp[exts[2].ext_type in @types]/ipv4/tcp", 1, asm.Half, 2, 1, 2, ""},
	} {
		out, err := Compile(c.expr, caps)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		insns := out.Instructions()
		found := false
		for i, ins := range insns {
			if ins.OpCode.Class() != asm.StXClass || ins.Dst != asm.R10 || ins.Offset != -40 || ins.Src != asm.R3 {
				continue
			}
			found = true
			if ins.OpCode.Size() != c.size {
				t.Errorf("%s: key store %v; want size %v", c.expr, ins, c.size)
			}
			// Walk back over the optional byte swap to the load.
			j := i - 1
			swaps := 0
			for insns[j].OpCode.Class() == asm.ALUClass && insns[j].OpCode.ALUOp() == asm.Swap {
				swaps++
				j--
			}
			if swaps != c.swaps {
				t.Errorf("%s: %d byte swaps before the store, want %d", c.expr, swaps, c.swaps)
			}
			if ld := insns[j]; ld.OpCode.Class() != asm.LdXClass || ld.Dst != asm.R3 || ld.Src != asm.R5 || ld.OpCode.Size() != c.size || ld.Offset != c.off {
				t.Errorf("%s: load before the key store %v; want a %v load from the walked entry (R5) at %d", c.expr, ld, c.size, c.off)
			}
			// The push-count guard precedes the walk: the count slot is
			// compared against the index and the entry is absent at or below it.
			guarded := false
			for k := j; k > 0 && k > j-40; k-- {
				if g := insns[k]; g.OpCode.JumpOp() == asm.JLE && g.OpCode.Source() == asm.ImmSource && g.Constant == int64(c.guard) && g.Reference() == "dsl_reject" && insns[k-1].OpCode.Class() == asm.LdXClass && insns[k-1].Src == asm.R10 {
					guarded = true
					break
				}
			}
			if !guarded {
				t.Errorf("%s: no `JLE count, %d → dsl_reject` guard before the walked load", c.expr, c.guard)
			}
		}
		if !found {
			t.Errorf("%s: no store into the key slot", c.expr)
		}
		if len(out.Extractions) != 1 || out.Extractions[0].StoreSize != c.bytes {
			t.Errorf("%s: extract slots %+v; want one %d-byte extraction", c.expr, out.Extractions, c.bytes)
		}
	}
	// Entry 0 keeps the constant-offset path.
	if _, err := Compile("eth/ipv6[exts[0].next_header in @nh]/tcp", caps); err != nil {
		t.Fatal(err)
	}
	// A fixed-size stack keeps the constant-offset raw copy for any index:
	// segments[1] starts 24 bytes into the SRH (8 + 16).
	out, err := Compile("eth/ipv6/srv6[segments[1].addr in @sids]/tcp", codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: sidSlot{}}})
	if err != nil {
		t.Fatal(err)
	}
	for i, ins := range out.Instructions() {
		if ins.OpCode.Class() == asm.StXClass && ins.Dst == asm.R10 && ins.Offset == -40 {
			if ld := out.Instructions()[i-1]; ld.OpCode.Class() != asm.LdXClass || ld.OpCode.Size() != asm.DWord || ld.Offset != -8 {
				t.Fatalf("segments[1] key: load before the store %v; want a DWord load at [ptr-8]", ld)
			}
			for j := i - 2; j > i-8; j-- {
				if a := out.Instructions()[j]; a.OpCode.ALUOp() == asm.Add && a.OpCode.Source() == asm.ImmSource && a.Constant == 24 {
					return
				}
			}
			t.Fatal("segments[1] key: no `Add ptr, 24` (entry 1 starts 24 bytes into the SRH) before the load")
		}
	}
	t.Fatal("segments[1] key: no store into the key slot")
}

// TestCompileBracketOnTLVOption: an option the parser's walk finds at a
// runtime offset (tcp.mss, tcp.ts, ipv4 RR, geneve ovn) is read in a
// bracket after the walk, off the slot where the walk recorded it: the
// slot load is followed by the absent-option sentinel check. Every
// predicate kind takes that path, on a single layer, a repeated one, an
// alternation member and as a set key.
func TestCompileBracketOnTLVOption(t *testing.T) {
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: mssSetSlots{}}}
	for _, c := range []struct{ expr, proto string }{
		{"eth/ipv4/tcp[mss.value == 1460]", "tcp"},
		{"eth/ipv4/tcp[ts.tsval == 7]", "tcp"},
		{"eth/ipv4/tcp[ts.tsval > 7]", "tcp"},
		{"eth/ipv4/tcp[ts.tsval[24:32] == 1]", "tcp"},
		{"eth/ipv4/tcp[mss.value in [1460, 1400]]", "tcp"},
		{"eth/ipv4/tcp[mss.value in [1400..1460]]", "tcp"},
		{"eth/ipv4/tcp[ts.tsval == 10.0.0.1]", "tcp"},
		{"eth/ipv4/tcp[ts.tsval in [10.0.0.0/8, 192.168.0.1]]", "tcp"},
		{"eth/ipv4/tcp[mss.value in @mss]", "tcp"},
		{"eth/ipv4[rr.pointer == 4]/tcp", "ipv4"},
		{"eth/ipv4/udp/geneve[ovn.option_class == 0x102]/eth", "geneve"},
		{"eth/ipv4[rr.pointer == 4]{1,2}/tcp", "ipv4"},
		{"eth/ipv4[rr.pointer == 4]+/tcp", "ipv4"},
		{"eth/ipv4/(tcp[mss.value == 1460]|udp)", "tcp"},
	} {
		out, err := Compile(c.expr, caps)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if !hasOptionSlotRead(out.Main, c.proto) {
			t.Errorf("%s: no option slot load and sentinel check after the %s walk", c.expr, c.proto)
		}
	}
	// The option's key goes into the set's slot once the walk found it.
	out, err := Compile("eth/ipv4/tcp[mss.value in @mss]", caps)
	if err != nil {
		t.Fatalf("in @mss: %v", err)
	}
	if !storesKeyAfterSlotRead(out.Main, -40) {
		t.Error("in @mss: no 2-byte store into the key slot after the option slot read")
	}
	// The same options written in the where clause compile (accumulator),
	// and so does a bracket next to a where on the same option (one
	// option: the slot path).
	for _, expr := range []string{
		"eth/ipv4/tcp where tcp.mss.value == 1460 and tcp.ts.tsval == 7",
		"eth/ipv4/tcp[mss.value == 1460] where tcp.mss.value == 1460",
	} {
		if _, err := compileForTest(expr); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
}

// TestCompileBracketOptionsFoldIntoAccumulator checks that bracket
// equalities on two or more TCP options fold into the accumulator like
// where equalities do: the walk records no option position (no slot read
// after it) and the chain ends in a mask check with one bit per equality.
func TestCompileBracketOptionsFoldIntoAccumulator(t *testing.T) {
	for _, c := range []struct {
		expr string
		mask int32
		// rest reads a slot after the tcp walk of its own (the optional
		// layer's entry, another layer's option), which hasOptionSlotRead
		// cannot tell from an option slot; the kernel tests cover them.
		restReadsSlot bool
	}{
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5]", 0b11, false},
		{"eth/ipv4/tcp[options.MSS.value == 1460, options.TS.tsval == 5]", 0b11, false},
		{"eth/ipv4/tcp[mss.value == 1460] where tcp.ts.tsval == 7", 0b11, false},
		{"eth/ipv4/tcp[mss.value == 1460] where tcp.mss.value == 1460 and tcp.ts.tsval == 7", 0b111, false},
		{"eth/ipv4/tcp[dport == 80, mss.value == 1460, ws.shift == 7]", 0b11, false},
		{"eth/ipv4/tcp[options.valid, mss.value == 1460, ws.shift == 7]", 0b11, false},
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == -1]", 0b11, false},
		// Conjuncts that read no TCP option stay a where condition.
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7] where tcp.dport == 80", 0b11, false},
		{"eth/ipv4/tcp where tcp.mss.value == 1460 and tcp.ws.shift == 7 and ipv4.ttl == 64", 0b11, false},
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7] where ipv4.ttl == 64 or ipv4.ttl == 128", 0b11, false},
		// A where term on the layer makes an absent layer fail anyway.
		{"eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp) where tcp.options.valid", 0b11, false},
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]? where tcp.sack_perm.kind == 4", 0b111, false},
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]? where tcp.dport == 80", 0b11, true},
		// With no where term on a layer that may be absent, the check runs
		// inside the layer, where its bracket runs.
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5]?", 0b11, false},
		{"eth/ipv4/(tcp[mss.value == 1460, ts.tsval == 5]|udp)", 0b11, false},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5]? where not tcp.dport == 80", 0b11, true},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5]? where tcp.dport == 80 or ipv4.ttl == 1", 0b11, true},
		// A capture condition is part of the where clause and folds too.
		{"eth/ipv4/tcp where tcp.ws.shift == 7 capture headers where tcp.mss.value == 1460", 0b11, false},
		{"eth/ipv4/tcp[mss.value == 1460] where tcp.ws.shift == 7 capture headers where tcp.dport == 80", 0b11, false},
		// Another layer's option equality stays in the rest.
		{"eth/ipv4/tcp where tcp.mss.value == 1460 and tcp.ws.shift == 7 and ipv4.rr.pointer == 4", 0b11, true},
	} {
		out, err := compileForTest(c.expr)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if !c.restReadsSlot && hasOptionSlotRead(out, "tcp") {
			t.Errorf("%s: an option slot is read after the walk; the accumulator should cover every option", c.expr)
		}
		if !hasAccMaskCheck(out, c.mask) {
			t.Errorf("%s: no accumulator mask check for mask %#b", c.expr, c.mask)
		}
	}
	for _, c := range []struct{ expr, why string }{
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval > 5]", "the bracket predicate on tcp.ts.tsval is not `== <integer>`"},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval in [1, 2]]", "the bracket predicate on tcp.ts.tsval is not `== <integer>`"},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval != 5]", "the bracket predicate on tcp.ts.tsval is not `== <integer>`"},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 10.0.0.1]", "the bracket predicate on tcp.ts.tsval is not `== <integer>`"},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5] where tcp.mss.value > 1000", "tcp.mss.value is read by a where or capture term"},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5] where not tcp.ts.tsval == 6", "tcp.ts.tsval is read by a where or capture term"},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5] where tcp.mss.exists", "is read by a where or capture term"},
		{"eth/ipv4/tcp[mss.value == 1460, ts.tsval == 5] capture headers where tcp.mss.value > 1000", "tcp.mss.value is read by a where or capture term"},
		{"eth/ipv4/tcp[mss.value[0:8] == 5, ts.tsval == 5]", "the bracket predicate on tcp.mss.value is not `== <integer>` on the whole field"},
		{"eth/ipv4/tcp where tcp.mss.value == 1460 and tcp.options.SACK.blocks[1].left == 5", "tcp.sack.blocks[1].left is read by a where or capture term the walk cannot fold"},
		// Two tcp members of one alternation: only the first can match,
		// and the reason says so as the resolver's warning does.
		{"eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|tcp[sack_perm.kind == 4, ts.tsval == 5])", "tcp at 1:11 and tcp at 1:49 are members of one alternation with the same protocol; an alternation commits to the first member whose dispatch matches and never tries the rest, so tcp at 1:49 never matches; keep one of them"},
		{"eth/ipv4/(tcp@a|tcp@b) where a.mss.value == 1 and a.ws.shift == 2 and b.sack_perm.kind == 4 and b.ts.tsval == 5", "tcp@a at 1:11 and tcp@b at 1:17 are members of one alternation"},
		// The first tcp queries one option and is no candidate, yet it is
		// the member that matches.
		{"eth/ipv4/(tcp[mss.value == 1]|tcp[mss.value == 1460, ws.shift == 7]|tcp[sack_perm.kind == 4, ts.tsval == 5])", "tcp at 1:11, tcp at 1:31 and tcp at 1:69 are members of one alternation with the same protocol; an alternation commits to the first member whose dispatch matches and never tries the rest, so tcp at 1:31 and tcp at 1:69 never match; keep one of them"},
		// A member of another protocol between them is not listed.
		{"eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp|tcp[sack_perm.kind == 4, ts.tsval == 5])", "tcp at 1:11 and tcp at 1:53 are members of one alternation with the same protocol; an alternation commits to the first member whose dispatch matches and never tries the rest, so tcp at 1:53 never matches; keep one of them"},
		{repeatedOptionEqualities(16), "the filter has 17 equalities on tcp options; the walk folds at most 16"},
	} {
		_, err := compileForTest(c.expr)
		if !errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: err = %v; want ErrNotImplemented saying %q", c.expr, err, c.why)
		}
		// Every refusal has a reason, so the generic advice to rewrite
		// the reads, wrong for these, is not given.
		if err != nil && strings.Contains(err.Error(), "rewrite the reads") {
			t.Errorf("%s: err = %v; want the reason instead of the generic advice", c.expr, err)
		}
		// The walk cannot fold options read under `or`, so no reason
		// proposes it.
		if err != nil && strings.Contains(err.Error(), "`or`") {
			t.Errorf("%s: err = %v; proposes `or`, which the walk cannot fold", c.expr, err)
		}
	}
	// accMaxAtoms equalities still fold.
	out, err := compileForTest(repeatedOptionEqualities(15))
	if err != nil {
		t.Fatalf("16 equalities: %v", err)
	}
	if !hasAccMaskCheck(out, 0xffff) {
		t.Errorf("16 equalities: no accumulator mask check for mask 0xffff")
	}
}

// TestCompileInLayerAccCheckPlacement pins where the folded check of a
// layer that may be absent runs: past the tcp walk's done landing and
// before the landing where its absent path rejoins (the optional layer's
// chain end, the alternation's end). After the chain it would reject the
// packets that skip the layer. A where term on the layer keeps the check
// after the chain.
func TestCompileInLayerAccCheckPlacement(t *testing.T) {
	for _, c := range []struct {
		expr, rejoin string
		inLayer      bool
	}{
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]?", "dsl_chain_done_", true},
		{"eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp)", "dsl_alt_end_", true},
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]? where tcp.dport == 80", "dsl_chain_done_", false},
	} {
		out, err := compileForTest(c.expr)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		done, rejoin, check := -1, -1, -1
		for i := range out {
			sym := out[i].Symbol()
			if strings.HasPrefix(sym, "dsl_pm_tcp_") && strings.HasSuffix(sym, "_done") {
				done = i
			}
			if done >= 0 && rejoin < 0 && strings.HasPrefix(sym, c.rejoin) {
				rejoin = i
			}
			if hasAccMaskCheck(out[i:min(i+3, len(out))], 0b11) {
				check = i
			}
		}
		if done < 0 || rejoin < 0 || check < 0 {
			t.Fatalf("%s: done %d, rejoin %d, check %d; want all found", c.expr, done, rejoin, check)
		}
		if got := check > done && check < rejoin; got != c.inLayer {
			t.Errorf("%s: check at %d, tcp done at %d, rejoin at %d; in the layer = %v, want %v", c.expr, check, done, rejoin, got, c.inLayer)
		}
	}
}

// repeatedOptionEqualities is a filter with n equalities on tcp.mss.value
// and one on tcp.ws.shift; the accumulator folds each into its own bit.
func repeatedOptionEqualities(n int) string {
	terms := []string{"tcp.ws.shift == 7"}
	for i := 1; i <= n; i++ {
		terms = append(terms, fmt.Sprintf("tcp.mss.value == %d", i))
	}
	return "eth/ipv4/tcp where " + strings.Join(terms, " and ")
}

// hasAccMaskCheck reports the accumulator check emitAccMaskCheck emits:
// a stack slot load into R3, `R3 &= mask` and `if R3 != mask` reject.
func hasAccMaskCheck(insns asm.Instructions, mask int32) bool {
	for i := 0; i+2 < len(insns); i++ {
		ld, and, jne := insns[i], insns[i+1], insns[i+2]
		if ld.OpCode.Class().IsLoad() && ld.Src == asm.R10 && ld.Dst == asm.R3 &&
			and.OpCode.ALUOp() == asm.And && and.Dst == asm.R3 && and.Constant == int64(mask) &&
			jne.OpCode.JumpOp() == asm.JNE && jne.Dst == asm.R3 && jne.Constant == int64(mask) {
			return true
		}
	}
	return false
}

// hasOptionSlotRead reports an R10 slot load into R3 followed by the
// dynamic-aux sentinel check, the shape every option read starts with,
// after the walk of proto (past a dsl_pm_<proto>_…_done label).
func hasOptionSlotRead(insns asm.Instructions, proto string) bool {
	walked := false
	for i := 0; i+1 < len(insns); i++ {
		if sym := insns[i].Symbol(); strings.HasPrefix(sym, "dsl_pm_"+proto+"_") && strings.HasSuffix(sym, "_done") {
			walked = true
		}
		ld, chk := insns[i], insns[i+1]
		if walked && ld.OpCode.Class() == asm.LdXClass && ld.Src == asm.R10 && ld.Dst == asm.R3 &&
			chk.OpCode.JumpOp() == asm.JEq && chk.Dst == asm.R3 && chk.Constant == -1 {
			return true
		}
	}
	return false
}

// storesKeyAfterSlotRead reports a half-word store into the stack key
// slot after an option slot read.
func storesKeyAfterSlotRead(insns asm.Instructions, slot int16) bool {
	read := false
	for i, ins := range insns {
		if i+1 < len(insns) && ins.OpCode.Class() == asm.LdXClass && ins.Src == asm.R10 && insns[i+1].Constant == -1 {
			read = true
		}
		if read && ins.OpCode.Class() == asm.StXClass && ins.Dst == asm.R10 && ins.Offset == slot && ins.OpCode.Size() == asm.Half {
			return true
		}
	}
	return false
}

// mssSetSlots declares a two-byte set "mss" keyed on "value".
type mssSetSlots struct{}

func (mssSetSlots) HasSet(name string) bool { return name == "mss" }
func (mssSetSlots) SlotFor(set, field string) (int16, int, bool) {
	if set == "mss" && field == "value" {
		return -40, 2, true
	}
	return 0, 0, false
}

// TestCompileBracketNestedOptionSpelling: `options.MSS.value` is the long
// spelling of `mss.value` inside a bracket and compiles to the same
// program; a stack inside an option is reached through it.
func TestCompileBracketNestedOptionSpelling(t *testing.T) {
	long, err := compileForTest("eth/ipv4/tcp[options.MSS.value in [1400, 1460]]")
	if err != nil {
		t.Fatalf("long spelling: %v", err)
	}
	short, err := compileForTest("eth/ipv4/tcp[mss.value in [1400, 1460]]")
	if err != nil {
		t.Fatalf("short spelling: %v", err)
	}
	// Labels carry a per-compile counter; compare the instructions.
	same := len(long) == len(short)
	for i := 0; same && i < len(long); i++ {
		a, b := long[i], short[i]
		same = a.OpCode == b.OpCode && a.Dst == b.Dst && a.Src == b.Src && a.Offset == b.Offset && a.Constant == b.Constant
	}
	if !same {
		t.Error("options.MSS.value and mss.value compile to different programs")
	}
	for _, expr := range []string{
		"eth/ipv4/tcp[options.SACK.blocks[1].left == 5]",
		"eth/ipv4[options.RR.addrs[0].addr in [10.0.0.0/8, 192.168.0.1]]/tcp",
	} {
		out, err := Compile(expr, codegen.Capabilities{})
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		proto := "tcp"
		if strings.Contains(expr, "RR") {
			proto = "ipv4"
		}
		if !hasOptionSlotRead(out.Main, proto) {
			t.Errorf("%s: no option slot read after the %s walk", expr, proto)
		}
	}
}

// TestCompileSliceWindowInFilterMinPrefix pins that a slice of a narrow
// field adds nothing past its layer to the scratch prefix: eth.src[12:44]
// is read as 5 bytes, frame bytes 7 to 11, so the prefix is the 14-byte
// header (it was 15 when an 8-byte window ran past the header).
func TestCompileSliceWindowInFilterMinPrefix(t *testing.T) {
	for _, expr := range []string{"eth where eth.src[12:44] == 5", "eth[src[12:44] == 5]"} {
		out, err := Compile(expr, codegen.Capabilities{})
		if err != nil {
			t.Fatal(err)
		}
		if got := out.Capture.FilterMinPrefix; got != 14 {
			t.Errorf("%s: FilterMinPrefix = %d; want 14", expr, got)
		}
	}
}

// TestCompileAlternationMixedChainEndSelfEdgeRejected pins that a child
// protocol with a CHAIN_END signal following a mixed alternation
// (`root/(foo|bar)/foo`, `root/(bar|foo)/foo`, `root/(foo|bar)/(foo|bar)`)
// is rejected with ErrNotImplemented even when both parents dispatch on
// the same field value (`nxt == 7`) and selectAltParentDispatch marks
// the child dispatch as IsAltDiverged.
func TestCompileAlternationMixedChainEndSelfEdgeRejected(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/root.p4": &fstest.MapFile{Data: []byte(`
header root_h {
    bit<8> proto;
}
`)},
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
const bit<8> KUNAI_FOO_ROOT_PROTO = 1;
const bit<8> KUNAI_FOO_FOO_NXT = 7;
const bit<8> KUNAI_FOO_BAR_NXT = 7;
const bit<1> FOO_CHAIN_END_END = 1;

header foo_h {
    bit<1> end;
    bit<7> pad;
    bit<8> nxt;
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
const bit<8> KUNAI_BAR_ROOT_PROTO = 2;
const bit<8> KUNAI_BAR_FOO_NXT = 8;
const bit<8> KUNAI_BAR_BAR_NXT = 8;

header bar_h {
    bit<8> pad;
    bit<8> nxt;
}
`)},
	}
	v, err := vocab.Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("vocab.Load: %v", err)
	}
	for _, expr := range []string{
		"root/(foo|bar)/foo",
		"root/(bar|foo)/foo",
		"root/(foo|bar)/(foo|bar)",
	} {
		t.Run(expr, func(t *testing.T) {
			_, err := CompileWithVocab(expr, v, codegen.Capabilities{})
			if !errors.Is(err, codegen.ErrNotImplemented) {
				t.Fatalf("CompileWithVocab(%q) err = %v; want codegen.ErrNotImplemented", expr, err)
			}
		})
	}
}

// TestCompileSelfValidatingChainEndAcrossOptionalRejected pins that a
// self-validating protocol declaring CHAIN_END is not treated as dispatch-
// equivalent across a mixed self/non-self runtime parent set when an
// optional layer sits in between, and that dispatchVia routes self-
// validating runtime parents through genDispatch's ChainEnd check.
func TestCompileSelfValidatingChainEndAcrossOptionalRejected(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/root.p4": &fstest.MapFile{Data: []byte(`
header root_h {
    bit<8> proto;
}
`)},
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
const bit<8> KUNAI_FOO_ROOT_PROTO = 1;
const bool KUNAI_FOO_FOO_NO_CHECK = true;
const bool KUNAI_FOO_BAR_NO_CHECK = true;
const bool KUNAI_FOO_MID_NO_CHECK = true;
const bit<1> FOO_CHAIN_END_END = 1;

header foo_h {
    bit<8> nxt;
    bit<1> end;
    bit<7> pad;
}

parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.end) {
            0: accept;
            1: accept;
            default: reject;
        }
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
const bit<8> KUNAI_BAR_ROOT_PROTO = 2;

header bar_h {
    bit<8> nxt;
}
`)},
		"vocab/mid.p4": &fstest.MapFile{Data: []byte(`
const bit<8> KUNAI_MID_FOO_NXT = 1;
const bit<8> KUNAI_MID_BAR_NXT = 1;
const bit<8> KUNAI_MID_MID_NXT = 1;

header mid_h {
    bit<8> nxt;
}
`)},
	}
	v, err := vocab.Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("vocab.Load: %v", err)
	}
	for _, expr := range []string{
		"root/(bar|foo)/mid?/foo",
		"root/(foo|bar)/mid?/foo",
		"root/foo/mid?/foo",
		"root/foo/mid?/mid?/foo",
	} {
		t.Run(expr, func(t *testing.T) {
			_, err := CompileWithVocab(expr, v, codegen.Capabilities{})
			if !errors.Is(err, codegen.ErrNotImplemented) {
				t.Fatalf("CompileWithVocab(%q) err = %v; want codegen.ErrNotImplemented", expr, err)
			}
		})
	}
}

// TestCompileNamedConstEqualsInteger: a named constant of a field's
// `enum bit<N>` compiles to the same instructions as the integer it
// stands for, in a bracket, an `in` list and a where comparison, on
// primary, auxiliary and stack fields alike.
func TestCompileNamedConstEqualsInteger(t *testing.T) {
	cases := []struct{ named, integer string }{
		{"eth/ipv4/tcp[flags == SYN]", "eth/ipv4/tcp[flags == 2]"},
		{"eth/ipv4/tcp[flags != ACK]", "eth/ipv4/tcp[flags != 0x10]"},
		{"eth/ipv4/icmp[type == ECHO_REQUEST]", "eth/ipv4/icmp[type == 8]"},
		{"eth/ipv4/icmp[type in [ECHO_REQUEST, ECHO_REPLY]]", "eth/ipv4/icmp[type in [8, 0]]"},
		{"eth/ipv4/icmp[type in [ECHO_REQUEST, 3, 11..12]]", "eth/ipv4/icmp[type in [8, 3, 11..12]]"},
		{"eth/ipv6/icmp6[type == NEIGHBOR_SOLICIT]", "eth/ipv6/icmp6[type == 135]"},
		{"eth/arp[oper == REQUEST]", "eth/arp[oper == 1]"},
		{"eth/rarp[oper == REQUEST]", "eth/rarp[oper == 3]"},
		{"eth/ipv4/sctp[chunk.type == INIT]", "eth/ipv4/sctp[chunk.type == 1]"},
		{"eth/ipv4/udp/gtp[msg_type == G_PDU]", "eth/ipv4/udp/gtp[msg_type == 255]"},
		{"eth/ipv4/udp/gtp[opt.next_ext == PDU_SESSION_CONTAINER]", "eth/ipv4/udp/gtp[opt.next_ext == 0x85]"},
		{"eth/ipv4/udp/gtp[exts[0].next_ext == NONE]", "eth/ipv4/udp/gtp[exts[0].next_ext == 0]"},
		{"eth/ipv4/icmp where icmp.type == ECHO_REQUEST", "eth/ipv4/icmp where icmp.type == 8"},
		{"eth/ipv4/icmp where ECHO_REQUEST == icmp.type", "eth/ipv4/icmp where 8 == icmp.type"},
		{"eth/ipv4/tcp where tcp.flags & SYN != 0", "eth/ipv4/tcp where tcp.flags & 2 != 0"},
		{"eth/ipv4/tcp where tcp.flags & SYN", "eth/ipv4/tcp where tcp.flags & 2"},
		{"eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN", "eth/ipv4/tcp where tcp.flags & (2 | 0x10) == 2"},
		{"eth/ipv4/tcp where tcp.flags & SYN == tcp.flags & ACK", "eth/ipv4/tcp where tcp.flags & 2 == tcp.flags & 0x10"},
		{"eth/ipv4/tcp where ipv4.flags & DF != 0", "eth/ipv4/tcp where ipv4.flags & 2 != 0"},
		{"eth/ipv4@outer/ipv4@inner/tcp where outer.flags == inner.flags | DF", "eth/ipv4@outer/ipv4@inner/tcp where outer.flags == inner.flags | 2"},
		{"eth/ipv4/tcp where tcp.flags & SYN != 0 and ipv4.flags & DF != 0", "eth/ipv4/tcp where tcp.flags & 2 != 0 and ipv4.flags & 2 != 0"},
		{"eth/ipv4/sctp where sctp.chunk.type == INIT", "eth/ipv4/sctp where sctp.chunk.type == 1"},
		{"eth/ipv4/udp/gtp where gtp.exts[0].next_ext == PDU_SESSION_CONTAINER", "eth/ipv4/udp/gtp where gtp.exts[0].next_ext == 0x85"},
		{"eth/ipv4/udp/gtp where any(gtp.exts.next_ext == PDU_SESSION_CONTAINER)", "eth/ipv4/udp/gtp where any(gtp.exts.next_ext == 0x85)"},
		{"eth/ipv4/gre/nsh[md_type == MD_TYPE1]", "eth/ipv4/gre/nsh[md_type == 1]"},
		{"eth/ipv4/gre/erspan[version == TYPE2]", "eth/ipv4/gre/erspan[version == 1]"},
		{"eth/ipv4/udp/vxlan[flags == I]", "eth/ipv4/udp/vxlan[flags == 8]"},
		{"eth/ipv4/udp/geneve where geneve.flags & C != 0", "eth/ipv4/udp/geneve where geneve.flags & 0x40 != 0"},
		// ordered bracket comparisons, ordered and arithmetic where
		// comparisons, a non-zero name inside all(), `not (...)` and
		// `capture ... where`
		{"eth/ipv4/tcp[flags < AE]", "eth/ipv4/tcp[flags < 0x100]"},
		{"eth/ipv4/tcp[flags <= ACK]", "eth/ipv4/tcp[flags <= 0x10]"},
		{"eth/ipv4/tcp[flags > SYN]", "eth/ipv4/tcp[flags > 2]"},
		{"eth/ipv4/tcp[flags >= AE]", "eth/ipv4/tcp[flags >= 0x100]"},
		{"eth/ipv4/icmp where icmp.type < ECHO_REQUEST", "eth/ipv4/icmp where icmp.type < 8"},
		{"eth/ipv4/icmp where icmp.type + ECHO_REQUEST > 8", "eth/ipv4/icmp where icmp.type + 8 > 8"},
		{"eth/ipv4/udp/gtp where all(gtp.exts.next_ext != PDU_SESSION_CONTAINER)", "eth/ipv4/udp/gtp where all(gtp.exts.next_ext != 0x85)"},
		{"eth/ipv4/tcp where not (tcp.flags & SYN)", "eth/ipv4/tcp where not (tcp.flags & 2)"},
		{"eth/ipv4/tcp capture headers where tcp.flags & SYN", "eth/ipv4/tcp capture headers where tcp.flags & 2"},
		{"eth/ipv4/udp/gtp where any((gtp.exts.next_ext == NONE) == true)", "eth/ipv4/udp/gtp where any((gtp.exts.next_ext == 0) == true)"},
		{"eth/ipv4/udp/gtp where any(gtp.opt.exists == (gtp.exts.next_ext == NONE))", "eth/ipv4/udp/gtp where any(gtp.opt.exists == (gtp.exts.next_ext == 0))"},
		{"eth/ipv4/udp/gtp where all((gtp.exts.next_ext == PDU_SESSION_CONTAINER) != true)", "eth/ipv4/udp/gtp where all((gtp.exts.next_ext == 0x85) != true)"},
	}
	for _, tc := range cases {
		t.Run(tc.named, func(t *testing.T) {
			named, err := compileForTest(tc.named)
			if err != nil {
				t.Fatalf("Compile(%q): %v", tc.named, err)
			}
			integer, err := compileForTest(tc.integer)
			if err != nil {
				t.Fatalf("Compile(%q): %v", tc.integer, err)
			}
			if got, want := fmt.Sprint(named), fmt.Sprint(integer); got != want {
				t.Errorf("%q and %q compile differently:\n%s\n--- want ---\n%s", tc.named, tc.integer, got, want)
			}
		})
	}
}

// TestCompileFoldedQuantifierDoesNotConsumeEntrySlot pins that a
// quantifier folded to constant false by a dropped `{0,0}` layer does
// not mark its layer NeedsRuntimeOffset or consume a runtime entry slot
// in the 512-byte BPF stack budget, and that an unfolded sub-byte
// dynamic index surfaces codegen.ErrNotImplemented rather than a
// resolver type error.
func TestCompileFoldedQuantifierDoesNotConsumeEntrySlot(t *testing.T) {
	expr := "eth/vlan@v{0,0}/" +
		strings.Repeat("ipv4[options.valid, rr.pointer == 4]/", 18) +
		"tcp where not any(tcp.options.SACK.blocks.left == v.tci)"
	if _, err := compileForTest(expr); err != nil {
		t.Fatalf("Compile(18-ipv4 + folded quant) unexpected error: %v", err)
	}
	if _, err := compileForTest("eth/ipv4/tcp where ipv4.options.RR.addrs[ipv4.ihl].addr == 0"); !errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("Compile(sub-byte dynamic index on RR) err = %v, want codegen.ErrNotImplemented", err)
	}
	// Live dynamic index directly reaching dynamicIndexSource -> findFieldByteOffset:
	if _, err := compileForTest("eth/ipv6/tcp where ipv6.exts[ipv6.version].next_header == 6"); !errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("Compile(sub-byte dynamic index on ipv6.exts) err = %v, want codegen.ErrNotImplemented", err)
	}
	if _, err := compileForTest("eth/ipv6/tcp where true or ipv6.exts[ipv6.version].next_header == 6"); err != nil {
		t.Fatalf("Compile(folded sub-byte dynamic index on ipv6.exts) unexpected error: %v", err)
	}
}

// loadPatchedBundledVocab clones protocols.FS, applies patch to fileName,
// and loads the resulting vocabulary.
func loadPatchedBundledVocab(t *testing.T, fileName string, patch func(string) string) map[string]*vocab.ProtocolSpec {
	t.Helper()
	entries, err := protocols.FS.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir protocols.FS: %v", err)
	}
	fsys := fstest.MapFS{}
	patched := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".p4") {
			continue
		}
		data, err := protocols.FS.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if e.Name() == fileName {
			data = []byte(patch(string(data)))
			patched = true
		}
		fsys["vocab/"+e.Name()] = &fstest.MapFile{Data: data}
	}
	if !patched {
		t.Fatalf("%s not found in protocols.FS", fileName)
	}
	v, err := vocab.Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("vocab.Load: %v", err)
	}
	return v
}

// TestCompileCustomVocabLargeStackQuantifierAfterFold verifies that
// folding `or false` inside a quantifier over a custom-vocab stack
// larger than bpfLoopChainCap (32) falls back to bounded static unroll
// capped by the runtime count source (63 for IPv4 RR even at capacity
// 2048), keeping all internal BPF jump displacements within int16.
func TestCompileCustomVocabLargeStackQuantifierAfterFold(t *testing.T) {
	for _, capStr := range []string{"33", "2048"} {
		t.Run("cap_"+capStr, func(t *testing.T) {
			v := loadPatchedBundledVocab(t, "ipv4.p4", func(s string) string {
				out := strings.Replace(s, "ipv4_rr_addr_h[9]", "ipv4_rr_addr_h["+capStr+"]", 1)
				if out == s {
					t.Fatal("failed to patch ipv4_rr_addr_h[9] in ipv4.p4")
				}
				return out
			})
			expr := "eth/ipv4/tcp where any((ipv4.options.RR.addrs.addr == 10.0.0.10) or false)"
			out, err := CompileWithVocab(expr, v, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("CompileWithVocab(%q): %v", expr, err)
			}
			all := out.Instructions()
			wordOffsets := make(map[string]int64)
			var curOff int64
			for _, ins := range all {
				if sym := ins.Symbol(); sym != "" {
					wordOffsets[sym] = curOff
				}
				curOff += int64(ins.Size() / asm.InstructionSize)
			}
			curOff = 0
			for _, ins := range all {
				if ref := ins.Reference(); ref != "" && ins.OpCode.Class().IsJump() {
					if target, ok := wordOffsets[ref]; ok {
						delta := target - curOff - 1
						if delta < math.MinInt16 || delta > math.MaxInt16 {
							t.Fatalf("jump to %q spans %d instructions (outside int16)", ref, delta)
						}
					}
				}
				curOff += int64(ins.Size() / asm.InstructionSize)
			}
		})
	}
}

type narrowSetSlots struct{}

func (narrowSetSlots) HasSet(name string) bool { return name == "known" }
func (narrowSetSlots) SlotFor(set, field string) (int16, int, bool) {
	if set == "known" && field == "ttl" {
		return -40, 4, true
	}
	return 0, 0, false
}

// TestCompileConstantFalseStillValidatesStaticErrors pins that folding
// `where` to constant false does not bypass chain-depth validation or
// set-declaration / duplicate-key / key-width checks.
func TestCompileConstantFalseStillValidatesStaticErrors(t *testing.T) {
	if _, err := Compile("eth/vlan{33}/ipv4 where not (ipv4.src == 0.0.0.0/0)", codegen.Capabilities{}); err == nil || errors.Is(err, codegen.ErrNotImplemented) {
		t.Fatalf("vlan{33} + folded false: err = %v; want resolver error (not ErrNotImplemented)", err)
	}
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: fakeSetSlots{}}}
	if _, err := Compile("eth/ipv4[src in @missing] where not (ipv4.src == 0.0.0.0/0)", caps); err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "unknown set @missing") {
		t.Fatalf("missing set + folded false: err = %v; want unknown set @missing", err)
	}
	if _, err := Compile("eth/ipv4/udp/gtp[teid in @teids, teid in @teids] where not (ipv4.src == 0.0.0.0/0)", caps); err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "written twice") {
		t.Fatalf("duplicate set + folded false: err = %v; want written twice error", err)
	}
	widthCaps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: narrowSetSlots{}}}
	if _, err := Compile("eth/ipv4[ttl in @known] where not (ipv4.src == 0.0.0.0/0)", widthCaps); err == nil || errors.Is(err, codegen.ErrNotImplemented) || !strings.Contains(err.Error(), "widths must match") {
		t.Fatalf("width mismatch + folded false: err = %v; want widths must match error", err)
	}
}

// TestCompileNeverExtractedCustomAuxExistsIsFalse pins that a declared
// but never-extracted non-dispatched `out` aux header (whether its own
// header type or sharing a header type with an extracted `out` param)
// does not fold `.exists` to true and preserves Never gating in bracket
// `/0` CIDR predicates.
func TestCompileNeverExtractedCustomAuxExistsIsFalse(t *testing.T) {
	t.Run("distinct_header_type", func(t *testing.T) {
		v := loadPatchedBundledVocab(t, "sctp.p4", func(s string) string {
			s = strings.Replace(s,
				"header sctp_chunk_h {",
				"header sctp_spare_h {\n    bit<32> tag;\n}\n\nheader sctp_chunk_h {",
				1)
			s = strings.Replace(s,
				"out sctp_chunk_h chunk) {",
				"out sctp_chunk_h chunk,\n                  out sctp_spare_h spare) {",
				1)
			return s
		})
		out, err := CompileWithVocab("eth/ipv4/sctp where sctp.spare.exists", v, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("CompileWithVocab(sctp.spare.exists): %v", err)
		}
		if !out.Capture.NoPacketRead {
			t.Fatalf("sctp.spare.exists should fold to constant false (NoPacketRead=true), got %+v", out.Capture)
		}
		if _, err := CompileWithVocab("eth/ipv4/sctp where sctp.spare.exists or ipv4.options.RR.addrs[ipv4.ihl].addr == 0", v, codegen.Capabilities{}); !errors.Is(err, codegen.ErrNotImplemented) {
			t.Fatalf("sctp.spare.exists or unsupported dynamic index: err = %v; want ErrNotImplemented (RHS must remain live)", err)
		}
		brOut, err := CompileWithVocab("eth/ipv4/sctp[spare.tag == 0.0.0.0/0]", v, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("CompileWithVocab(sctp[spare.tag == 0.0.0.0/0]): %v", err)
		}
		baseOut, err := CompileWithVocab("eth/ipv4/sctp", v, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("CompileWithVocab(eth/ipv4/sctp): %v", err)
		}
		if len(brOut.Main) <= len(baseOut.Main) {
			t.Fatalf("sctp[spare.tag == 0.0.0.0/0] bypassed Never gating (main=%d <= base=%d)", len(brOut.Main), len(baseOut.Main))
		}
	})

	t.Run("shared_header_type", func(t *testing.T) {
		v := loadPatchedBundledVocab(t, "sctp.p4", func(s string) string {
			return strings.Replace(s,
				"out sctp_chunk_h chunk) {",
				"out sctp_chunk_h chunk,\n                  out sctp_chunk_h spare) {",
				1)
		})
		out, err := CompileWithVocab("eth/ipv4/sctp where sctp.spare.exists", v, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("CompileWithVocab(shared-type sctp.spare.exists): %v", err)
		}
		if !out.Capture.NoPacketRead {
			t.Fatalf("shared-type sctp.spare.exists should fold to constant false (NoPacketRead=true), got %+v", out.Capture)
		}
		if _, err := CompileWithVocab("eth/ipv4/sctp where sctp.spare.exists or ipv4.options.RR.addrs[ipv4.ihl].addr == 0", v, codegen.Capabilities{}); !errors.Is(err, codegen.ErrNotImplemented) {
			t.Fatalf("shared-type sctp.spare.exists or unsupported dynamic index: err = %v; want ErrNotImplemented", err)
		}
	})
}

// TestCompileFoldedWhereCidr0UpdatesFilterMinPrefix pins that capture
// prefix analysis runs after constant folding so eliminated fields do
// not inflate FilterMinPrefix.
func TestCompileFoldedWhereCidr0UpdatesFilterMinPrefix(t *testing.T) {
	out, err := Compile("eth where eth.src[12:44] == 0.0.0.0/0", codegen.Capabilities{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if out.Capture.FilterMinPrefix != 14 {
		t.Fatalf("FilterMinPrefix = %d, want 14", out.Capture.FilterMinPrefix)
	}
}

type testPktLenFetcher struct{}

func (testPktLenFetcher) EmitFetch(dst asm.Register) asm.Instructions {
	return asm.Instructions{asm.Mov.Reg32(dst, asm.R8)}
}

func TestCompilePktLenABIAndFetcher(t *testing.T) {
	// Zero Capabilities: reads R9 via Mov32, never writes R6-R9 or reads R6-R8,
	// never touches host stack slots shallower than KunaiStackTop, and keeps
	// NoPacketRead=true for a layer-less filter.
	for _, tc := range []struct {
		expr           string
		wantNoPktRead  bool
	}{
		{"where pkt_len() > 1500", true},
		{"eth/ipv6/tcp where ipv6.src + pkt_len() == ipv6.dst", false},
	} {
		out, err := Compile(tc.expr, codegen.Capabilities{})
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.expr, err)
		}
		if out.Capture.NoPacketRead != tc.wantNoPktRead {
			t.Fatalf("Compile(%q): NoPacketRead = %v, want %v", tc.expr, out.Capture.NoPacketRead, tc.wantNoPktRead)
		}
		sawR9Read := false
		for _, ins := range out.Main {
			for _, r := range []asm.Register{asm.R6, asm.R7, asm.R8} {
				if ins.Dst == r || ins.Src == r {
					t.Errorf("zero-caps %q touched R%d: %v", tc.expr, r, ins)
				}
			}
			if ins.Dst == asm.R9 {
				t.Errorf("zero-caps %q wrote R9: %v", tc.expr, ins)
			}
			if (ins.Dst == asm.R10 || ins.Src == asm.R10) && ins.Offset > codegen.KunaiStackTop && ins.Offset < 0 {
				t.Errorf("zero-caps %q touched host stack slot %d: %v", tc.expr, ins.Offset, ins)
			}
			if ins.Src == asm.R9 {
				sawR9Read = true
			}
		}
		if !sawR9Read {
			t.Fatalf("zero-caps %q did not read R9:\n%v", tc.expr, out.Main)
		}
	}

	// Custom PacketLenFetcher overrides the default R9 read.
	caps := codegen.Capabilities{Lang: codegen.LangCaps{PacketLenFetcher: testPktLenFetcher{}}}
	outCustom, err := Compile("where pkt_len() > 1500", caps)
	if err != nil {
		t.Fatalf("Compile custom PacketLenFetcher: %v", err)
	}
	sawR8Read := false
	for _, ins := range outCustom.Main {
		if ins.Src == asm.R9 || ins.Dst == asm.R9 {
			t.Errorf("custom PacketLenFetcher unexpectedly touched R9: %v", ins)
		}
		if ins.Src == asm.R8 {
			sawR8Read = true
		}
	}
	if !sawR8Read {
		t.Fatalf("custom PacketLenFetcher did not read R8:\n%v", outCustom.Main)
	}
}
