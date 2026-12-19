package dsltest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// loadMultiChunkVocab is eth plus protocols whose byte-aligned fields are
// 3, 5, 6 and 7 bytes wide, the widths no single LDX reads, in every
// place a scalar field is read from. The bundled vocabulary has 3- and
// 6-byte fields only, none of them ending its header.
//
//   - h3, h5, h6, h7: a header that is one such field. The field ends the
//     frame, so a load wider than the field would leave the packet.
//   - mcstack: a counted stack of 32-byte entries holding one field of
//     each width; the 7-byte one ends the entry.
//   - mcopt: options a TLV walk locates, each a kind byte and one such
//     field that ends the option.
//   - mcloop: a self-repeating 4-byte header (a 3-byte field and a stop
//     byte) whose bracket predicates replay in the bpf_loop callback.
var loadMultiChunkVocab = sync.OnceValues(func() (map[string]*vocab.ProtocolSpec, error) {
	const ethSrc = `
header eth_h { bit<48> dst; bit<48> src; bit<16> ethertype; }
parser EthParser(packet_in pkt, out eth_h hdr) {
    state start { pkt.extract(hdr); transition accept; }
}
`
	const counterExtern = `
extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}
`
	const mcstackSrc = `
header mcstack_h { bit<8> count; bit<8> idx; bit<16> tag; }
header mcstack_e { bit<24> f3; bit<40> f5; bit<48> f6; bit<64> pad; bit<24> pad2; bit<56> f7; }
const bit<16> KUNAI_MCSTACK_ETH_ETHERTYPE = 0x88c8;
` + counterExtern + `
@kunai_option_region[on_fault=fail]
parser McstackParser(packet_in pkt, out mcstack_h hdr, out mcstack_e[4] entries) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set((bit<8>)(hdr.count + 0));
        transition walk;
    }
    state walk {
        transition select(pc.is_zero()) {
            true:  accept;
            false: consume;
        }
    }
    state consume {
        pkt.extract(entries.next);
        pc.decrement(1);
        transition walk;
    }
}
`
	// opt_len counts the option bytes: a 1-byte NOP, or a kind byte and a
	// value of the kind's width.
	const mcoptSrc = `
header mcopt_h { bit<8> opt_len; bit<8> pad; bit<16> tag; }
header opt3_h { bit<8> kind; bit<24> val; }
header opt5_h { bit<8> kind; bit<40> val; }
header opt6_h { bit<8> kind; bit<48> val; }
header opt7_h { bit<8> kind; bit<56> val; }
const bit<16> KUNAI_MCOPT_ETH_ETHERTYPE = 0x88c9;
const bit<8> MCOPT_MAX_DEPTH = 8;
` + counterExtern + `
@kunai_option_region[on_fault=fail]
parser McoptParser(packet_in pkt, out mcopt_h hdr, out opt3_h o3, out opt5_h o5, out opt6_h o6, out opt7_h o7) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set((bit<8>)(hdr.opt_len + 0));
        transition walk;
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true, _):  accept;
            (false, 1): parse_nop;
            (false, 3): parse_o3;
            (false, 5): parse_o5;
            (false, 6): parse_o6;
            (false, 7): parse_o7;
            (false, _): reject;
        }
    }
    state parse_nop { pkt.advance(8); pc.decrement(1); transition walk; }
    state parse_o3  { pkt.extract(o3); pc.decrement(4); transition walk; }
    state parse_o5  { pkt.extract(o5); pc.decrement(6); transition walk; }
    state parse_o6  { pkt.extract(o6); pc.decrement(7); transition walk; }
    state parse_o7  { pkt.extract(o7); pc.decrement(8); transition walk; }
}
`
	const mcloopSrc = `
header mcloop_h { bit<24> x; bit<8> stop; }
const bit<16> KUNAI_MCLOOP_ETH_ETHERTYPE = 0x88ca;
const bool KUNAI_MCLOOP_MCLOOP_NO_CHECK = true;
const bit<8> MCLOOP_CHAIN_END_STOP = 1;
const bit<8> MCLOOP_MAX_DEPTH = 8;
parser McloopParser(packet_in pkt, out mcloop_h hdr) {
    state start { pkt.extract(hdr); transition accept; }
}
`
	fsys := fstest.MapFS{
		"vocab/eth.p4":     &fstest.MapFile{Data: []byte(ethSrc)},
		"vocab/mcstack.p4": &fstest.MapFile{Data: []byte(mcstackSrc)},
		"vocab/mcopt.p4":   &fstest.MapFile{Data: []byte(mcoptSrc)},
		"vocab/mcloop.p4":  &fstest.MapFile{Data: []byte(mcloopSrc)},
	}
	for _, w := range multiChunkWidths {
		name := strings.ToUpper(w.proto)
		fsys["vocab/"+w.proto+".p4"] = &fstest.MapFile{Data: fmt.Appendf(nil, `
header %[1]s_h { bit<%[2]d> x; }
const bit<16> KUNAI_%[3]s_ETH_ETHERTYPE = %#[4]x;
parser %[3]sParser(packet_in pkt, out %[1]s_h hdr) {
    state start { pkt.extract(hdr); transition accept; }
}
`, w.proto, 8*w.bytes, name, w.ethertype)}
	}
	return vocab.Load(fsys, "vocab")
})

// multiChunkWidths are the single-field headers of loadMultiChunkVocab.
// Every byte of a sample differs and has its top bit set, so a chunk
// read from the wrong place or sign-extended shows.
var multiChunkWidths = []struct {
	proto     string
	ethertype uint16
	bytes     int
	keyBits   int
	sample    uint64
}{
	{"h3", 0x88c3, 3, 32, 0x91a2b3},
	{"h5", 0x88c5, 5, 64, 0x91a2b3c4d5},
	{"h6", 0x88c6, 6, 64, 0x91a2b3c4d5e6},
	{"h7", 0x88c7, 7, 64, 0x91a2b3c4d5e6f7},
}

// beBytes is v as n big-endian bytes.
func beBytes(v uint64, n int) []byte {
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = byte(v)
		v >>= 8
	}
	return out
}

func mcEthFrame(ethertype uint16, payload ...byte) []byte {
	pkt := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, byte(ethertype >> 8), byte(ethertype)}
	return append(pkt, payload...)
}

type multiChunkCase struct {
	expr          string
	match, reject [][]byte
}

func runMultiChunkCases(t *testing.T, specs map[string]*vocab.ProtocolSpec, cases []multiChunkCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			r := NewWithVocab(t, tc.expr, specs)
			for i, p := range tc.match {
				r.MustMatch(t, p, fmt.Sprintf("match #%d (% x)", i, p[14:]))
			}
			for i, p := range tc.reject {
				r.MustReject(t, p, fmt.Sprintf("reject #%d (% x)", i, p[14:]))
			}
		})
	}
}

// checkMultiChunkKey compiles a filter with one set @k of keyBits and
// checks the key it leaves for pkt is want in native byte order, zero-
// extended to the key's width.
func checkMultiChunkKey(t *testing.T, specs map[string]*vocab.ProtocolSpec, expr string, keyBits int, pkt []byte, want uint64, absent []byte) {
	t.Helper()
	t.Run(expr, func(t *testing.T) {
		caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: newSpecSetSlots([]specSet{{Name: "k", Width: keyBits}})}}
		out, err := kunai.CompileWithVocab(expr, specs, caps)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		r := NewFromOutput(t, expr, out, 0)
		matched, region := r.MatchKey(t, pkt)
		if !matched {
			t.Fatalf("the filter rejected a packet whose field is all there; region %x", region)
		}
		wantKey := binary.NativeEndian.AppendUint64(nil, want)
		if keyBits == 32 {
			wantKey = binary.NativeEndian.AppendUint32(nil, uint32(want))
		}
		if got := r.SetKey(t, region, "k"); !bytes.Equal(got, wantKey) {
			t.Errorf("key %x, want %x (region %x)", got, wantKey, region)
		}
		if absent != nil {
			r.MustReject(t, absent, "the field is absent")
		}
	})
}

// TestMultiChunkPrimaryFields reads a 3-, 5-, 6- and 7-byte primary
// field that ends the frame: every comparison in a bracket and in where,
// a negative literal, in-lists, arithmetic, `or` / `not`, byte-aligned
// slices, and a set key. Nothing follows the field, so a read past it
// would reject the frames that must match.
//
// The unsliced 6-byte field in a bracket comparison or `in [...]` keeps
// the MAC comparison path (emitMACPredicate, emitInAddrList). Its 4+2
// load is what where, arithmetic, a slice and `in @k` read here, and
// any() / all() and a runtime index in TestMultiChunkAuxStack.
func TestMultiChunkPrimaryFields(t *testing.T) {
	specs, err := loadMultiChunkVocab()
	if err != nil {
		t.Fatalf("vocab: %v", err)
	}
	for _, w := range multiChunkWidths {
		frame := func(v uint64) []byte { return mcEthFrame(w.ethertype, beBytes(v, w.bytes)...) }
		s, top := w.sample, uint64(1)<<(8*w.bytes)-1
		// One bit of each byte flipped, low and high: every byte of both
		// chunks takes part in the value.
		var flips [][]byte
		for b := range w.bytes {
			flips = append(flips, frame(s^1<<(8*b)), frame(s^0x80<<(8*b)))
		}
		same := [][]byte{frame(s)}
		below, above := [][]byte{frame(0), frame(s - 1)}, [][]byte{frame(s + 1), frame(top)}
		p, x := w.proto, w.proto+".x"
		runMultiChunkCases(t, specs, []multiChunkCase{
			{fmt.Sprintf("eth/%s[x == %#x]", p, s), same, flips},
			{fmt.Sprintf("eth/%s[x != %#x]", p, s), flips, same},
			{fmt.Sprintf("eth/%s[x < %#x]", p, s), below, append(same, above...)},
			{fmt.Sprintf("eth/%s[x <= %#x]", p, s), append(same, below...), above},
			{fmt.Sprintf("eth/%s[x > %#x]", p, s), above, append(same, below...)},
			{fmt.Sprintf("eth/%s[x >= %#x]", p, s), append(same, above...), below},
			{fmt.Sprintf("eth/%s[x == -1]", p), [][]byte{frame(top)}, [][]byte{frame(top - 1), frame(0)}},
			{fmt.Sprintf("eth/%s[x in [1..10, %#x]]", p, s), [][]byte{frame(1), frame(10), frame(s)}, [][]byte{frame(0), frame(11), frame(s + 1)}},
			{fmt.Sprintf("eth/%s[x in [%#x, %#x]]", p, s, s+2), [][]byte{frame(s), frame(s + 2)}, [][]byte{frame(s + 1), frame(0)}},
			{fmt.Sprintf("eth/%s where %s == %#x", p, x, s), same, flips},
			{fmt.Sprintf("eth/%s where %s != %#x", p, x, s), flips, same},
			{fmt.Sprintf("eth/%s where %s < %#x", p, x, s), below, append(same, above...)},
			{fmt.Sprintf("eth/%s where %s <= %#x", p, x, s), append(same, below...), above},
			{fmt.Sprintf("eth/%s where %s > %#x", p, x, s), above, append(same, below...)},
			{fmt.Sprintf("eth/%s where %s >= %#x", p, x, s), append(same, above...), below},
			{fmt.Sprintf("eth/%s where %s == -1", p, x), [][]byte{frame(top)}, [][]byte{frame(top - 1), frame(0)}},
			{fmt.Sprintf("eth/%s where %s + 1 == %#x", p, x, s+1), same, [][]byte{frame(s + 1), frame(s - 1)}},
			{fmt.Sprintf("eth/%s where %s - %s == 0", p, x, x), same, nil},
			{fmt.Sprintf("eth/%s where %s == 0 or %s == %#x", p, x, x, s), [][]byte{frame(0), frame(s)}, [][]byte{frame(s + 1)}},
			{fmt.Sprintf("eth/%s where not (%s == %#x)", p, x, s), flips, same},
			// The whole header must be there.
			{fmt.Sprintf("eth/%s", p), same, [][]byte{frame(s)[:14+w.bytes-1]}},
		})
		// A byte-aligned slice the field is too narrow to hold a rounded-up
		// load for is read in its own bytes too: the full-width slice, and
		// the 5 bytes ending a 6- or 7-byte field.
		full := fmt.Sprintf("x[0:%d]", 8*w.bytes)
		sliced := []multiChunkCase{
			{fmt.Sprintf("eth/%s[%s == %#x]", p, full, s), same, flips},
			{fmt.Sprintf("eth/%s[%s >= %#x]", p, full, s), append(same, above...), below},
			{fmt.Sprintf("eth/%s[%s in [1..10, %#x]]", p, full, s), [][]byte{frame(1), frame(10), frame(s)}, [][]byte{frame(0), frame(11), frame(s + 1)}},
			{fmt.Sprintf("eth/%s where %s.%s == %#x", p, p, full, s), same, flips},
			{fmt.Sprintf("eth/%s where %s == %s.%s", p, x, p, full), append(same, flips...), nil},
		}
		if w.bytes > 5 {
			tail := fmt.Sprintf("x[%d:%d]", 8*(w.bytes-5), 8*w.bytes)
			in, out := [][]byte{frame(s), frame(s ^ 0x80<<(8*(w.bytes-1)))}, [][]byte{frame(s ^ 1), frame(s ^ 0x80<<32)}
			sliced = append(sliced,
				multiChunkCase{fmt.Sprintf("eth/%s[%s == %#x]", p, tail, s&(1<<40-1)), in, out},
				multiChunkCase{fmt.Sprintf("eth/%s where %s.%s == %#x", p, p, tail, s&(1<<40-1)), in, out})
		}
		runMultiChunkCases(t, specs, sliced)
		checkMultiChunkKey(t, specs, fmt.Sprintf("eth/%s[%s in @k]", p, full), w.keyBits, frame(s), s, nil)
		// The key's 4 or 8 bytes would run past the header, so the key is
		// read in the field's own bytes.
		checkMultiChunkKey(t, specs, fmt.Sprintf("eth/%s[x in @k]", p), w.keyBits, frame(s), s, nil)
	}
}

// mcEntry is one mcstack entry; mcStackFrame packs the header (count,
// idx) and the entries, each padded with ones between f6 and f7. The
// last entry's f7 ends the frame.
type mcEntry struct{ f3, f5, f6, f7 uint64 }

func mcStackFrame(idx byte, entries ...mcEntry) []byte {
	body := []byte{byte(len(entries)), idx, 0, 0}
	for _, e := range entries {
		body = append(body, beBytes(e.f3, 3)...)
		body = append(body, beBytes(e.f5, 5)...)
		body = append(body, beBytes(e.f6, 6)...)
		body = append(body, bytes.Repeat([]byte{0xff}, 11)...)
		body = append(body, beBytes(e.f7, 7)...)
	}
	return mcEthFrame(0x88c8, body...)
}

// TestMultiChunkAuxStack reads the 3-, 5-, 6- and 7-byte fields of a
// stack entry by a static index (bracket and where), a runtime index and
// any() / all(), and as a set key; an index past the entries is absent.
func TestMultiChunkAuxStack(t *testing.T) {
	specs, err := loadMultiChunkVocab()
	if err != nil {
		t.Fatalf("vocab: %v", err)
	}
	e0 := mcEntry{0x112233, 0x0102030405, 0x112233445566, 0x01020304050607}
	e1 := mcEntry{0x91a2b3, 0x91a2b3c4d5, 0x91a2b3c4d5e6, 0x91a2b3c4d5e6f7}
	two, one := mcStackFrame(1, e0, e1), mcStackFrame(1, e0)
	var cases []multiChunkCase
	for _, f := range []struct {
		name string
		bits int
		v    uint64
		miss mcEntry
	}{
		{"f3", 24, e1.f3, mcEntry{e1.f3 ^ 0x800000, e1.f5, e1.f6, e1.f7}},
		{"f5", 40, e1.f5, mcEntry{e1.f3, e1.f5 ^ 1, e1.f6, e1.f7}},
		{"f6", 48, e1.f6, mcEntry{e1.f3, e1.f5, e1.f6 ^ 0x800000000000, e1.f7}},
		{"f7", 56, e1.f7, mcEntry{e1.f3, e1.f5, e1.f6, e1.f7 ^ 1<<24}},
	} {
		wrong := mcStackFrame(1, e0, f.miss)
		cases = append(cases,
			multiChunkCase{fmt.Sprintf("eth/mcstack[entries[1].%s == %#x]", f.name, f.v), [][]byte{two}, [][]byte{wrong, one}},
			multiChunkCase{fmt.Sprintf("eth/mcstack where mcstack.entries[1].%s == %#x", f.name, f.v), [][]byte{two}, [][]byte{wrong, one}},
			multiChunkCase{fmt.Sprintf("eth/mcstack where mcstack.entries[mcstack.idx].%s == %#x", f.name, f.v),
				[][]byte{two}, [][]byte{wrong, mcStackFrame(0, e0, e1), mcStackFrame(2, e0, e1)}},
			multiChunkCase{fmt.Sprintf("eth/mcstack where mcstack.entries[mcstack.idx].%s > %#x", f.name, f.v-1),
				[][]byte{two}, [][]byte{mcStackFrame(0, e0, e1), one}},
			multiChunkCase{fmt.Sprintf("eth/mcstack where any(mcstack.entries.%s == %#x)", f.name, f.v),
				[][]byte{two, mcStackFrame(0, e1, e0, e0)}, [][]byte{wrong, one, mcStackFrame(0)}},
			multiChunkCase{fmt.Sprintf("eth/mcstack where all(mcstack.entries.%s >= %#x)", f.name, f.v),
				[][]byte{mcStackFrame(0, e1, e1), mcStackFrame(0)}, [][]byte{two}},
			// The full-width slice reads the same bytes; f7's end the entry.
			multiChunkCase{fmt.Sprintf("eth/mcstack[entries[1].%s[0:%d] == %#x]", f.name, f.bits, f.v), [][]byte{two}, [][]byte{wrong, one}},
			multiChunkCase{fmt.Sprintf("eth/mcstack where mcstack.entries[mcstack.idx].%s[0:%d] == %#x", f.name, f.bits, f.v),
				[][]byte{two}, [][]byte{wrong, mcStackFrame(0, e0, e1), mcStackFrame(2, e0, e1)}},
			multiChunkCase{fmt.Sprintf("eth/mcstack where any(mcstack.entries.%s[0:%d] == %#x)", f.name, f.bits, f.v),
				[][]byte{two, mcStackFrame(0, e1, e0, e0)}, [][]byte{wrong, one, mcStackFrame(0)}},
		)
	}
	// An absent entry makes its atom false, not the filter.
	cases = append(cases, multiChunkCase{"eth/mcstack where mcstack.entries[1].f7 == 0 or mcstack.entries[0].f3 == 0x112233",
		[][]byte{one, two}, [][]byte{mcStackFrame(0, e1)}})
	runMultiChunkCases(t, specs, cases)

	checkMultiChunkKey(t, specs, "eth/mcstack[entries[1].f7 in @k]", 64, two, e1.f7, one)
	checkMultiChunkKey(t, specs, "eth/mcstack[entries[1].f6 in @k]", 64, two, e1.f6, one)
	checkMultiChunkKey(t, specs, "eth/mcstack[entries[1].f5 in @k]", 64, two, e1.f5, one)
	checkMultiChunkKey(t, specs, "eth/mcstack[entries[0].f3 in @k]", 32, two, e0.f3, mcStackFrame(0))
	checkMultiChunkKey(t, specs, "eth/mcstack[entries[1].f7[0:56] in @k]", 64, two, e1.f7, one)
}

// mcOptFrame packs the mcopt header (opt_len = the option bytes) and the
// options; mcOpt is one option, a kind byte and a value of the kind's
// width. The last option's value ends the frame.
func mcOptFrame(opts ...[]byte) []byte {
	all := bytes.Join(opts, nil)
	return mcEthFrame(0x88c9, append([]byte{byte(len(all)), 0, 0, 0}, all...)...)
}

func mcOpt(width int, val uint64) []byte {
	return append([]byte{byte(width)}, beBytes(val, width)...)
}

// TestMultiChunkDynamicOption reads a 3-, 5-, 6- and 7-byte field of an
// option the parser walk locates, from a bracket and from where and as a
// set key. The option is absent on a frame of NOPs, and its value ends
// the frame, so the read stays inside the field.
func TestMultiChunkDynamicOption(t *testing.T) {
	specs, err := loadMultiChunkVocab()
	if err != nil {
		t.Fatalf("vocab: %v", err)
	}
	nop := []byte{1}
	absent := mcOptFrame(nop, nop)
	var cases []multiChunkCase
	for _, w := range multiChunkWidths {
		o, v := fmt.Sprintf("o%d.val", w.bytes), w.sample
		with := mcOptFrame(nop, mcOpt(w.bytes, v))
		// Each chunk's bytes: the first, the last, and the one the two
		// Words of a 7-byte field share.
		miss := [][]byte{absent}
		for _, b := range []int{0, w.bytes / 2, w.bytes - 1} {
			miss = append(miss, mcOptFrame(mcOpt(w.bytes, v^0x80<<(8*b))))
		}
		cases = append(cases,
			multiChunkCase{fmt.Sprintf("eth/mcopt[%s == %#x]", o, v), [][]byte{with}, miss},
			multiChunkCase{fmt.Sprintf("eth/mcopt[%s in [1..10, %#x]]", o, v), [][]byte{with, mcOptFrame(mcOpt(w.bytes, 10))}, miss},
			multiChunkCase{fmt.Sprintf("eth/mcopt where mcopt.%s == %#x", o, v), [][]byte{with}, miss},
			multiChunkCase{fmt.Sprintf("eth/mcopt where mcopt.%s + 1 == %#x", o, v+1), [][]byte{with}, miss},
			multiChunkCase{fmt.Sprintf("eth/mcopt where mcopt.%s > %#x", o, v-1), [][]byte{with}, [][]byte{absent, mcOptFrame(mcOpt(w.bytes, v-1))}},
			// An absent option makes its atom false, so `not` holds and
			// `or` falls to its other side.
			multiChunkCase{fmt.Sprintf("eth/mcopt where not (mcopt.%s == %#x)", o, v), miss, [][]byte{with}},
			multiChunkCase{fmt.Sprintf("eth/mcopt where mcopt.%s == %#x or mcopt.tag == 0", o, v+1), [][]byte{with, absent}, nil},
			// The full-width slice reads the same bytes, which end the frame.
			multiChunkCase{fmt.Sprintf("eth/mcopt[%s[0:%d] == %#x]", o, 8*w.bytes, v), [][]byte{with}, miss},
			multiChunkCase{fmt.Sprintf("eth/mcopt where mcopt.%s[0:%d] == %#x", o, 8*w.bytes, v), [][]byte{with}, miss},
		)
		checkMultiChunkKey(t, specs, fmt.Sprintf("eth/mcopt[%s in @k]", o), w.keyBits, with, v, absent)
		checkMultiChunkKey(t, specs, fmt.Sprintf("eth/mcopt[%s[0:%d] in @k]", o, 8*w.bytes), w.keyBits, with, v, absent)
	}
	runMultiChunkCases(t, specs, cases)
}

// TestMultiChunkBpfLoopCallback replays a 3-byte bracket predicate (the
// field, and its full-width slice) in the bpf_loop callback of a repeated
// layer: the callback keeps its ctx in R6 and may not touch the stack,
// and every header must satisfy the predicate.
func TestMultiChunkBpfLoopCallback(t *testing.T) {
	specs, err := loadMultiChunkVocab()
	if err != nil {
		t.Fatalf("vocab: %v", err)
	}
	// Each header is x and a stop byte, 1 on the last.
	frame := func(xs ...uint64) []byte {
		var body []byte
		for i, x := range xs {
			stop := byte(0)
			if i == len(xs)-1 {
				stop = 1
			}
			body = append(append(body, beBytes(x, 3)...), stop)
		}
		return mcEthFrame(0x88ca, body...)
	}
	const x = 0x91a2b3
	for _, expr := range []string{"eth/mcloop[x == 0x91a2b3]+", "eth/mcloop[x > 0x91a2b2]+", "eth/mcloop[x in [1..2, 0x91a2b3]]+", "eth/mcloop[x[0:24] == 0x91a2b3]+"} {
		t.Run(expr, func(t *testing.T) {
			out, err := kunai.CompileWithVocab(expr, specs, codegen.Capabilities{})
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			if len(out.Callbacks) == 0 {
				t.Fatal("no bpf_loop callback: the predicate was not replayed in one")
			}
			r := NewFromOutput(t, expr, out, 0)
			r.MustMatch(t, frame(x), "one header")
			r.MustMatch(t, frame(x, x, x), "three headers")
			r.MustReject(t, frame(x, x^1), "the second header's last byte differs")
			r.MustReject(t, frame(x^0x800000, x), "the first header's first byte differs")
			r.MustReject(t, frame(x, x, 0), "the third header differs")
		})
	}
}
