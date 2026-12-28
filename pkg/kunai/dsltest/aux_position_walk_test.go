package dsltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// walker runs a parser block on a packet the way the spec does
// (spec/lean/Kunai/Eval/Machine.lean, `run`): the reference for where a
// header lies. It leaves out what the vocabularies here do not use: stacks
// that can fill up, and declared lengths.
type walker struct {
	spec     *vocab.ProtocolSpec
	pkt      []byte
	layer    int // offset of the layer
	cursor   int
	views    map[string]int   // latest offset of each out parameter
	stacks   map[string][]int // offset of each entry
	patches  map[int]byte     // written-back bytes, by offset
	counters map[string]int
	region   int // where the declared region ends, -1 before the walk enters it
	// atExtract sees every extract, with the state it is in and its index.
	atExtract func(state *vocab.ParseState, i int)
}

var errWalkReject = errors.New("reject")

func (w *walker) byteAt(off int) (int, error) {
	if off >= len(w.pkt) {
		return 0, errWalkReject
	}
	return int(w.pkt[off]), nil
}

func (w *walker) advance(n int) error {
	if w.cursor+n > len(w.pkt) {
		return errWalkReject
	}
	w.cursor += n
	return nil
}

// length evaluates a length expression on the byte at base+LenByteOff.
func (w *walker) length(base int, l *vocab.HeaderLength) (int, error) {
	b, err := w.byteAt(base + l.LenByteOff)
	if err != nil {
		return 0, err
	}
	v := ((b & l.LenMask) >> l.LenShift) * l.Scale
	if v < l.Base {
		return 0, errWalkReject
	}
	return v - l.Base + l.Addend, nil
}

func (w *walker) extract(state *vocab.ParseState, i int) error {
	ex := state.Extracts[i]
	if w.atExtract != nil {
		w.atExtract(state, i)
	}
	at := w.cursor
	if err := w.advance(ex.HeaderSize / 8); err != nil {
		return err
	}
	if ex.IsStackPush {
		w.stacks[ex.OutParam] = append(w.stacks[ex.OutParam], at)
	}
	w.views[ex.OutParam] = at
	ann := w.spec.HeaderAnnotations[ex.HeaderName]
	if ann != nil && ann.WriteBack != nil {
		defer func() { w.patches[w.layer+ann.WriteBack.ParentByteOff] = w.pkt[at+ann.WriteBack.SourceByteOff] }()
	}
	if ann == nil || ann.VariableTail == nil {
		return nil
	}
	vt := ann.VariableTail
	b, err := w.byteAt(at + vt.LenFieldByteOff)
	if err != nil {
		return err
	}
	total := ((b&vt.LenMask)>>vt.LenShift)*vt.Scale + vt.Base
	if total < vt.MinTotal {
		return errWalkReject
	}
	return w.advance(total - vt.MinTotal)
}

func (w *walker) count(op vocab.CounterOp) error {
	var n int
	var err error
	switch {
	case op.Kind == vocab.CounterOpSet:
		at, ok := w.views[op.Target]
		if !ok {
			return errWalkReject
		}
		w.counters[op.Counter], err = w.length(at, op.Skip)
		return err
	case op.DecrementFieldName != "":
		at, ok := w.views[op.DecrementTarget]
		if !ok {
			return errWalkReject
		}
		n, err = w.byteAt(at + op.DecrementByteOff)
	case op.DecrementLookaheadByteOffR:
		n, err = w.byteAt(w.cursor + op.DecrementLookaheadByteOff)
	default:
		n = op.LiteralBytes
	}
	if err != nil || n > w.counters[op.Counter] {
		return errWalkReject
	}
	w.counters[op.Counter] -= n
	return nil
}

func (w *walker) skip(adv vocab.AdvanceOp) error {
	if adv.Kind == vocab.AdvanceOpLiteral {
		return w.advance(adv.LiteralBytes)
	}
	base := w.cursor
	if adv.Kind == vocab.AdvanceOpField {
		var ok bool
		if base, ok = w.views[adv.Target]; !ok {
			return errWalkReject
		}
	}
	n, err := w.length(base, adv.Skip)
	if err != nil {
		return err
	}
	if adv.Kind == vocab.AdvanceOpLookahead && n <= adv.Skip.LenByteOff {
		return errWalkReject // no progress past the length byte (D-028)
	}
	return w.advance(n)
}

// key reads a select key; ok is false for a lookahead past the packet's
// end, which matches wildcards only (D-033).
func (w *walker) key(k vocab.SelectKey) (v uint64, ok bool, err error) {
	bitOff, width := 8*w.cursor, k.Bits
	switch k.Kind {
	case vocab.SelectKeyCounterIsZero:
		if w.counters[k.Counter] == 0 {
			v = 1
		}
		return v, true, nil
	case vocab.SelectKeyField:
		bitOff, width = 8*w.views[k.Field.OutParam]+k.Field.BitOffset, k.Field.BitWidth
	}
	if bitOff+width > 8*len(w.pkt) {
		if k.Kind == vocab.SelectKeyLookahead {
			return 0, false, nil
		}
		return 0, false, errWalkReject
	}
	return bitsAt(w.patched(k.Kind == vocab.SelectKeyField), bitOff, width), true, nil
}

// patched is the packet with the write-backs applied, which is how a field
// is read.
func (w *walker) patched(field bool) []byte {
	if !field || len(w.patches) == 0 {
		return w.pkt
	}
	pkt := bytes.Clone(w.pkt)
	for off, b := range w.patches {
		pkt[off] = b
	}
	return pkt
}

func bitsAt(pkt []byte, bitOff, width int) (v uint64) {
	for i := bitOff; i < bitOff+width; i++ {
		v = v<<1 | uint64(pkt[i/8]>>(7-i%8)&1)
	}
	return v
}

func (w *walker) next(s *vocab.ParseState) (int, error) {
	t := s.Trans
	switch t.Kind {
	case vocab.TransAccept:
		return vocab.StateAccept, nil
	case vocab.TransReject:
		return vocab.StateReject, nil
	case vocab.TransDirect:
		return t.Target, nil
	}
	vals, readable := make([]uint64, len(t.Select.Keys)), make([]bool, len(t.Select.Keys))
	for i, k := range t.Select.Keys {
		var err error
		if vals[i], readable[i], err = w.key(k); err != nil {
			return 0, err
		}
	}
	for _, c := range t.Select.Cases {
		match := true
		for i, m := range c.Values {
			want := m.Value
			if m.Bool {
				want = 1
			}
			match = match && (m.IsWildcard || readable[i] && vals[i] == want)
		}
		if match {
			w.sight(t.Select, c)
			return c.Target, nil
		}
	}
	return t.Select.Default, nil
}

// sight places an option at the cursor when the matched case names one of
// its kinds and leads to its state, which does not extract it (D-030).
func (w *walker) sight(sel *vocab.SelectOp, hit vocab.SelectCase) {
	m := w.spec.ParseStateMachine
	if hit.Target < 0 {
		return
	}
	for i, k := range sel.Keys {
		if k.Kind != vocab.SelectKeyLookahead || hit.Values[i].IsWildcard {
			continue
		}
		for name, aux := range m.AuxLayouts {
			if slices.Contains(aux.Kinds, hit.Values[i].Value) && !aux.Extracted && aux.State == hit.Target {
				w.views[name] = w.cursor
			}
		}
	}
}

// step runs one state and returns the next.
func (w *walker) step(s *vocab.ParseState) (int, error) {
	for i := range s.Extracts {
		if err := w.extract(s, i); err != nil {
			return 0, err
		}
	}
	for _, op := range s.Counters {
		if err := w.count(op); err != nil {
			return 0, err
		}
	}
	for _, adv := range s.Advances {
		if err := w.skip(adv); err != nil {
			return 0, err
		}
	}
	return w.next(s)
}

// run walks the parser from the layer's start and reports whether it
// accepted the packet. The cursor is then where the layer ends.
func (w *walker) run() bool {
	w.region = -1
	accepted := w.walk()
	if !accepted && w.region >= 0 {
		// A fault in the declared region leaves the layer with no aux
		// headers, and the next layer behind the region (D-029).
		if _, skips := w.spec.SkipsRegionFault(); skips {
			accepted, w.cursor = true, w.region
			w.views, w.stacks, w.patches = nil, nil, nil
		}
	}
	w.cursor = max(w.cursor, w.region)
	return accepted
}

func (w *walker) walk() bool {
	m := w.spec.ParseStateMachine
	w.cursor, w.views, w.counters = w.layer, map[string]int{}, map[string]int{}
	w.stacks, w.patches = map[string][]int{}, map[int]byte{}
	counter, loop, counted := w.spec.RegionByteCounter()
	depth := w.spec.ChainDepth()
	for idx := m.EntryIdx; ; {
		if counted && idx == loop && w.region < 0 {
			end := w.cursor + w.counters[counter]
			if end > len(w.pkt) {
				return false
			}
			w.region = end
		}
		next, err := w.step(m.States[idx])
		if err != nil || next == vocab.StateReject {
			return false
		}
		if next == vocab.StateAccept {
			return true
		}
		if next <= idx {
			if depth == 0 {
				return true // the depth cap accepts (D-026)
			}
			depth--
		}
		idx = next
	}
}

// walkShapes are auxPositionShapes and the ones where more of the walk
// surrounds the aux: a loop behind it, a length read from further back.
func walkShapes() map[string]string {
	shapes := map[string]string{
		"in front of a counted region": counterExtern + auxPositionTailHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); transition parse_o; }
    state parse_o { pkt.extract(o); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
		"in front of a loop of one state": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o, out one_h m) {
    state start { pkt.extract(h); transition select(h.b) { 0: walk; default: parse_o; } }
    state parse_o { pkt.extract(o); transition walk; }
    state walk { pkt.extract(m); transition select(m.v) { 1: walk; 2: reject; default: accept; } }
}
`,
		"in a loop of one state": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: walk; } }
    state walk { pkt.extract(o); transition select(o.pad) { 1: walk; 2: walk; default: accept; } }
}
`,
		"behind an advance by an earlier header": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 1: parse_m; default: skip; } }
    state parse_m { pkt.extract(m); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.a - 0)) << 3); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`,
		"counted by a header behind an advance": counterExtern + auxPositionHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.a - 0)) << 3); transition parse_o; }
    state parse_o { pkt.extract(o); pc.set((bit<8>)(o.k + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
		"behind a select on two fields with one value": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.a, h.b) { (1, 1): parse_o; default: accept; } }
    state parse_o { pkt.extract(o); transition accept; }
}
`,
		"two auxes behind a tail": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: parse_m; } }
    state parse_m { pkt.extract(m); pkt.extract(o); transition accept; }
}
`,
	}
	for _, s := range auxPositionShapes {
		shapes[s.name] = s.foo
	}
	for name, s := range walkReadShapes {
		shapes[name] = s
	}
	return shapes
}

const tlvHeaders = `
@kunai_variable_tail[len_field=len, scale=1, min_total=2]
header t_h { bit<8> kind; bit<8> len; }
header n_h { bit<8> kind; bit<8> v; }
`

// walkReadShapes are the parsers whose walk itself reads a header at no
// fixed distance, or whose layer ends where a counter says.
var walkReadShapes = map[string]string{
	"counter set in the state that skips the tail": counterExtern + auxPositionTailHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition parse_o; }
    state parse_o { pkt.extract(o); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"counter decremented by a field of a header with a tail": counterExtern + `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=pad, scale=1]
header o_h { bit<8> k; bit<8> pad; }
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition parse_o; }
    state parse_o { pkt.extract(o); pc.decrement(o.pad); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"advance by a field of an aux header": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: parse_m; } }
    state parse_m { pkt.extract(m); pkt.advance(((bit<32>)(m.v - 0)) << 3); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`,
	"advance by a field of an aux header behind a tail": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out one_h x, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: parse_m; default: parse_x; } }
    state parse_x { pkt.extract(x); pkt.advance(((bit<32>)(x.v - 0)) << 3); transition parse_m; }
    state parse_m { pkt.extract(m); transition select(m.v) { 1: skip; default: parse_o; } }
    state skip { pkt.advance(((bit<32>)(h.b - 0)) << 3); transition again; }
    state again { pkt.advance(((bit<32>)(m.v - 0)) << 3); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`,
	"advance by a field of a header extracted twice": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 1: again; default: skip; } }
    state again { pkt.extract(h); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.b - 0)) << 3); transition parse_o; }
    state parse_o { pkt.extract(o); transition accept; }
}
`,
	"a loop that skips by a field of a header in front of it": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 1: parse_m; default: walk; } }
    state parse_m { pkt.extract(m); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: opt; 2: skip; 3: reject; default: accept; } }
    state opt { pkt.extract(o); transition walk; }
    state skip { pkt.advance(((bit<32>)(h.a - 0)) << 3); transition walk; }
}
`,
	"options with a tail": auxPositionHeaders + tlvHeaders + `
parser F(packet_in pkt, out foo_h h, out t_h t, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: opt; 2: tail; 3: reject; default: accept; } }
    state opt { pkt.extract(o); transition walk; }
    state tail { pkt.extract(t); transition walk; }
}
`,
	"options with a checked tail": auxPositionHeaders + tlvHeaders + `
parser F(packet_in pkt, out foo_h h, out t_h t, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: opt; 2: tail; 3: reject; default: accept; } }
    state opt { pkt.extract(o); transition walk; }
    state tail { pkt.extract(t); transition select(t.len) { 2: walk; 3: walk; default: reject; } }
}
`,
	"options with a tail in a region": counterExtern + auxPositionHeaders + tlvHeaders + `
parser F(packet_in pkt, out foo_h h, out t_h t, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 1): opt; (false, 2): tail; (false, _): reject; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
    state tail { pkt.extract(t); pc.decrement(t.len); transition walk; }
}
`,
	"state that only selects on a lookahead": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition parse_o; }
    state parse_o { pkt.extract(o); transition check; }
    state check { transition select(pkt.lookahead<bit<8>>()) { 1: accept; 2: reject; default: accept; } }
}
`,
	"state that only selects on a lookahead behind a tail": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition check; }
    state check { transition select(pkt.lookahead<bit<16>>()) { 0x0101: parse_o; 0x0202: reject; default: accept; } }
    state parse_o { pkt.extract(o); transition accept; }
}
`,
	"state that only selects on a counter": counterExtern + auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition parse_o; }
    state parse_o { pkt.extract(o); transition check; }
    state check { transition select(pc.is_zero()) { true: accept; false: reject; } }
}
`,
	"region with skipped faults behind an advance": counterExtern + auxPositionHeaders + tlvHeaders + `
parser F(packet_in pkt, out foo_h h, out n_h n, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition skip; }
    state skip { pkt.advance(((bit<32>)(h.a - 0)) << 3); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 1): opt; (false, 2): other; (false, _): reject; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
    state other { pkt.extract(n); pc.decrement(2); transition walk; }
}
`,
	"region with skipped faults behind another header": counterExtern + auxPositionHeaders + tlvHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out n_h n, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition select(h.a) { 1: parse_m; 2: walk; default: parse_o; } }
    state parse_m { pkt.extract(m); transition walk; }
    state parse_o { pkt.extract(o); pc.decrement(2); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 2): other; (false, _): reject; } }
    state other { pkt.extract(n); pc.decrement(2); transition walk; }
}
`,
	"counted region of one kind behind another header": counterExtern + auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pkt.extract(o); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.extract(m); pc.decrement(1); transition select(m.v) { 0: walk; 1: walk; 2: walk; default: reject; } }
}
`,
	"option of two kinds skipped by its length": counterExtern + auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 1): parse_o; (false, 2): parse_o; (false, 3): other; (false, _): reject; } }
    state parse_o { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state other { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"option skipped by its length like the ones without a name": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 0: accept; 1: parse_o; 5: reject; default: parse_o; } }
    state parse_o { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`,
	"region of two more bytes than a field says": counterExtern + `
header foo_h { bit<8> a; bit<8> b; }
@kunai_writeback[source=pad, parent=foo.a]
header o_h { bit<8> k; bit<8> pad; }
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 2)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 1): opt; (false, 2): opt; (false, _): reject; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
}
`,
	"counter decremented by a peeked byte in front of the region": counterExtern + auxPositionHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition mid; }
    state mid { pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); transition parse_o; }
    state parse_o { pkt.extract(o); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"counter that counts options": counterExtern + auxPositionHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 1): opt; (false, _): skip; } }
    state opt { pkt.extract(o); pc.decrement(1); transition walk; }
    state skip { pc.decrement(1); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
}
`,
	"cases in an order that hides some of them": counterExtern + auxPositionHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, 1): reject; (false, 2): opt; (_, 0): reject; (true, _): accept; (false, 2): reject; (false, _): step; (false, 1): opt; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"kind that rejects at the end of a region with skipped faults": counterExtern + auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, 1): reject; (true, 2): accept; (true, 3): reject; (true, _): accept; (false, 1): opt; (false, _): step; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"write-backs without a tail": `
header foo_h { bit<8> a; bit<8> b; }
@kunai_writeback[source=k, parent=foo.b]
header o_h { bit<8> k; bit<8> pad; }
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: parse_o; } }
    state parse_o { pkt.extract(o); transition select(h.b) { 1: parse_o; 2: parse_o; 3: reject; default: accept; } }
}
`,
	"write-backs of a header with a tail in a loop over several states": `
header foo_h { bit<8> a; bit<8> b; }
@kunai_variable_tail[len_field=pad, scale=1]
@kunai_writeback[source=k, parent=foo.b]
header o_h { bit<8> k; bit<8> pad; }
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: opt; 2: opt; 3: reject; default: accept; } }
    state opt { pkt.extract(o); transition walk; }
}
`,
	"write-backs in a region": counterExtern + `
header foo_h { bit<8> a; bit<8> b; }
@kunai_writeback[source=pad, parent=foo.a]
header o_h { bit<8> k; bit<8> pad; }
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, 1): opt; (false, 2): opt; (false, _): reject; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
}
`,
	"write-back of the byte that selects the header": `
header foo_h { bit<8> a; bit<8> b; }
@kunai_writeback[source=k, parent=foo.b]
header o_h { bit<8> k; bit<8> pad; }
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: parse_o; } }
    state parse_o { pkt.extract(o); transition accept; }
}
`,
	"kinds of two bytes in a region": counterExtern + auxPositionHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<16>>()) { (true, _): accept; (false, 0x0203): reject; (false, 0x0102): opt; (false, 0x0201): opt; (false, 0x0005): accept; (false, _): step; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"loop of one state selected on a lookahead": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: walk; } }
    state walk { pkt.extract(o); transition select(pkt.lookahead<bit<8>>()) { 1: walk; 2: walk; 3: reject; default: accept; } }
}
`,
	"loop of one state selected on a field and a lookahead": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 0: accept; default: walk; } }
    state walk { pkt.extract(o); transition select(o.pad, pkt.lookahead<bit<16>>()) { (1, _): walk; (_, 0x0102): walk; (2, 0x0101): reject; (_, 0x0201): walk; (3, _): reject; default: accept; } }
}
`,
	"loop of one state selected on a 24-bit lookahead": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { pkt.extract(o); transition select(pkt.lookahead<bit<24>>()) { 0x010101: walk; 0x020101: reject; 0x010201: walk; 0x010102: walk; default: accept; } }
}
`,
	"kinds of two bytes without a counter": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<16>>()) { 0x0102: opt; 0x0201: opt; 0x0202: step; 0x0101: step; 0x0203: reject; default: accept; } }
    state opt { pkt.extract(o); transition walk; }
    state step { pkt.advance(8); transition walk; }
}
`,
	"kinds of three bytes without a counter": auxPositionHeaders + `
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<24>>()) { 0x010203: reject; 0x010201: opt; 0x020101: opt; 0x010101: accept; default: accept; } }
    state opt { pkt.extract(o); transition walk; }
}
`,
	"kinds of three bytes in a region": counterExtern + auxPositionHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<24>>()) { (true, _): accept; (false, 0x010203): reject; (false, 0x010201): opt; (false, 0x020101): opt; (false, 0x010101): opt; (false, _): step; } }
    state opt { pkt.extract(o); pc.decrement(2); transition walk; }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }
}
`,
	"options that the packet's end follows, behind a counter of options": counterExtern + auxPositionHeaders + `
@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out o_h o) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 1): opt; (false, 2): opt; (false, 3): reject; (false, _): accept; } }
    state opt { pkt.extract(o); pc.decrement(1); transition walk; }
}
`,
	"states declared in front of the entry": auxPositionTailHeaders + `
parser F(packet_in pkt, out foo_h h, out one_h m, out o_h o) {
    state parse_o { pkt.extract(o); transition accept; }
    state parse_m { pkt.extract(m); transition select(m.v) { 1: parse_o; default: accept; } }
    state start { pkt.extract(h); transition select(h.b) { 1: parse_m; 2: parse_o; default: accept; } }
}
`,
}

// walkPacket is an eth/foo frame that takes a random path: small bytes in
// front, where the parsers select and count, then bytes that all differ
// from them, cut at a random place.
func walkPacket(rnd *rand.Rand) []byte {
	if rnd.IntN(2) == 0 {
		return stackPacket(rnd)
	}
	foo := make([]byte, 24)
	for i := range foo {
		if foo[i] = byte(rnd.IntN(6)); i >= 6 {
			foo[i] = byte(0x40 + rnd.IntN(0xc0))
		}
	}
	pkt := ethFoo(foo...)
	if rnd.IntN(3) == 0 {
		pkt = pkt[:14+rnd.IntN(len(foo))]
	}
	return pkt
}

// TestConstantOffsetsMatchWalk runs the parsers and checks every constant
// the loader computed for an extract against where the walk extracts it,
// for the shapes above. A distance that
// differs between two paths must be recorded instead.
func TestConstantOffsetsMatchWalk(t *testing.T) {
	check := func(t *testing.T, spec *vocab.ProtocolSpec, layer int, packet func(*rand.Rand) []byte) {
		t.Helper()
		rnd := rand.New(rand.NewPCG(1, 2))
		w := walker{spec: spec, layer: layer}
		w.atExtract = func(s *vocab.ParseState, i int) {
			if ex := s.Extracts[i]; !ex.IsStackPush && ex.Offset != vocab.UnknownDist && w.cursor-layer != ex.Offset && !inLoop(spec, s) {
				t.Fatalf("% x: state %s extracts %s at %d; the loader says %d", w.pkt, s.Name, ex.OutParam, w.cursor-layer, ex.Offset)
			}
		}
		for range 20000 {
			w.pkt = packet(rnd)
			accepted := w.run()
			for name, aux := range spec.ParseStateMachine.AuxLayouts {
				at, extracted := w.views[name]
				if !accepted || !extracted || aux.Recorded || aux.IsDynamicEligible {
					continue
				}
				if at-layer != aux.OffsetInLayer {
					t.Fatalf("% x: %s lies at %d; the loader says %d", w.pkt, name, at-layer, aux.OffsetInLayer)
				}
			}
			for name, aux := range spec.ParseStateMachine.AuxLayouts {
				_, extracted := w.views[name]
				if accepted && !aux.Recorded && !aux.IsDynamicEligible && extracted != gatedIn(aux.Gating, w.pkt[layer:]) {
					t.Fatalf("% x: %s extracted: %t; the gating %+v says otherwise", w.pkt, name, extracted, aux.Gating)
				}
			}
		}
	}
	for name, src := range walkShapes() {
		t.Run(name, func(t *testing.T) {
			check(t, selectKeyVocab(t, src)["foo"], 14, walkPacket)
		})
	}
}

// checkLayerEnd checks that eth/foo/bar reads bar, whose byte must be 0x77,
// at the byte behind foo.
func checkLayerEnd(t *testing.T, chain *Runner, w *walker, accepted bool) {
	t.Helper()
	pkt := bytes.Clone(w.pkt)
	fits := accepted && w.cursor < len(pkt)
	for _, bar := range []byte{0x77, 0x76} {
		if fits {
			pkt[w.cursor] = bar
		}
		// The byte may also be one the walk read.
		again := walker{spec: w.spec, layer: w.layer, pkt: pkt}
		ok := again.run()
		want := ok && again.cursor < len(pkt) && pkt[again.cursor] == 0x77
		if got := chain.Match(t, pkt); got != want {
			t.Fatalf("%s on % x: match %t, want %t (foo ends at %d)", chain.expr, pkt[w.layer:], got, want, again.cursor-w.layer)
		}
	}
}

func gatedIn(g *vocab.AuxGating, layer []byte) bool {
	if g == nil {
		return true
	}
	if g.Never {
		return false
	}
	return (uint64(layer[g.ByteOff])&g.Mask == g.Value) == (g.Op == vocab.GatingEq)
}

// inLoop reports whether s runs more than once, where an extract's offset
// is that of the first iteration.
func inLoop(spec *vocab.ProtocolSpec, s *vocab.ParseState) bool {
	m := spec.ParseStateMachine
	i := slices.Index(m.States, s)
	return slices.Contains(vocab.TransitionTargets(s.Trans), i) || vocab.IsMultiStateLoopSibling(m.States, i) ||
		len(vocab.MultiStateLoopAbsorbedStates(m.States, i)) > 0
}

// TestRecordedAuxMatchesWalk compares the filters with the walk on random
// packets: the verdict, both polarities of an aux's presence, and the
// presence and value of its fields as host values.
func TestRecordedAuxMatchesWalk(t *testing.T) {
	const packets = 1500
	for name, src := range walkShapes() {
		t.Run(name, func(t *testing.T) {
			v := selectKeyVocab(t, src)
			for _, fill := range specStackFills {
				compile := func(expr string, values ...string) *Runner {
					out, err := kunai.CompileWithVocab(expr, v, codegen.Capabilities{})
					if len(values) > 0 {
						out, err = compileValues(t, expr, v, values...)
					}
					if err != nil {
						t.Fatalf("%s: %v", expr, err)
					}
					return NewFromOutputStackFilled(t, expr, out, 0, fill)
				}
				exists := compile("eth/foo where foo.o.exists")
				missing := compile("eth/foo where not foo.o.exists")
				unequal := compile("eth/foo where foo.o.k != 1")
				values := compile("eth/foo", "foo.o.k", "foo.o.pad", "foo.o.k + foo.b")
				chain := compile("eth/foo/bar")
				rnd := rand.New(rand.NewPCG(3, 4))
				present := 0
				for range packets {
					w := walker{spec: v["foo"], layer: 14, pkt: walkPacket(rnd)}
					accepted := w.run()
					at, extracted := w.views["o"]
					for _, c := range []struct {
						r    *Runner
						want bool
					}{
						{exists, accepted && extracted},
						{missing, accepted && !extracted},
						{unequal, accepted && extracted && w.pkt[at] != 1},
					} {
						if got := c.r.Match(t, w.pkt); got != c.want {
							t.Fatalf("%s on % x: match %t, want %t", c.r.expr, w.pkt, got, c.want)
						}
					}
					checkLayerEnd(t, chain, &w, accepted)
					if !accepted {
						values.MustReject(t, w.pkt, fmt.Sprintf("% x", w.pkt))
						continue
					}
					if !extracted {
						values.checkValues(t, w.pkt, 0, 0, 0, 0)
						continue
					}
					present++
					k, pad := uint64(w.pkt[at]), uint64(w.pkt[at+1])
					values.checkValues(t, w.pkt, 7, k, pad, k+uint64(w.patched(true)[15]))
				}
				if present < packets/150 {
					t.Fatalf("only %d of %d packets have the aux", present, packets)
				}
			}
		})
	}
}

// readForms is foo with a tail of h.a bytes and, when h.b is 1, an aux o
// behind it whose fields need every kind of load.
const readForms = `
@kunai_variable_tail[len_field=a, scale=1]
header foo_h { bit<8> a; bit<8> b; }
header o_h { bit<4> hi; bit<4> lo; bit<32> ip; bit<48> mac; bit<128> v6; bit<16> n; bit<40> wide; bit<8> last; }
parser F(packet_in pkt, out foo_h h, out o_h o) {
    state start { pkt.extract(h); transition select(h.b) { 1: parse_o; default: accept; } }
    state parse_o { pkt.extract(o); transition accept; }
}
`

// readFormsFrame is an eth/foo frame of readForms: a tail of `tail` bytes
// and o (its bytes also follow when the packet does not extract it).
func readFormsFrame(tail int, extracted bool, mut func(o []byte)) []byte {
	o := slices.Concat(
		[]byte{0xa7, 10, 1, 2, 3, 0, 0x11, 0x22, 0x33, 0x44, 0x55},
		[]byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 9, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88},
		[]byte{0x12, 0x34, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0x99})
	if mut != nil {
		mut(o)
	}
	b := byte(0)
	if extracted {
		b = 1
	}
	return slices.Concat(ethFoo(byte(tail), b), bytes.Repeat([]byte{0xee}, tail), o)
}

// TestRecordedAuxReadForms reads a recorded aux in every form the language
// has. Each filter accepts the frame, rejects it once one of the bytes it
// reads changes, and treats an aux that was not extracted as absent.
func TestRecordedAuxReadForms(t *testing.T) {
	v := selectKeyVocab(t, readForms)
	for _, tc := range []struct {
		expr   string
		off    int  // byte of o the filter depends on
		absent bool // verdict when o was not extracted
	}{
		{"eth/foo[o.lo == 7]", 0, false},
		{"eth/foo[o.last in [1, 0x99]]", 34, false},
		{"eth/foo[o.ip == 10.1.2.3]", 4, false},
		{"eth/foo[o.n in [1, 0x1200..0x12ff]]", 27, false},
		{"eth/foo[o.v6[4:68] == 0x0010db8000000098]", 18, false},
		{"eth/foo where foo.o.hi == 10", 0, false},
		{"eth/foo where foo.o.ip == 10.1.0.0/16", 2, false},
		{"eth/foo where foo.o.ip != 10.126.0.0/16", 2, false}, // 1 ^ 0x7f
		{"eth/foo where foo.o.mac == 00:11:22:33:44:55", 10, false},
		{"eth/foo where foo.o.v6 == 2001:db8::9:8182:8384:8586:8788", 26, false},
		{"eth/foo where foo.o.v6 == 2001:db8::/32", 12, false},
		{"eth/foo where foo.o.v6[60:124] == 0x9818283848586878", 25, false},
		{"eth/foo where foo.o.n == 0x1234", 28, false},
		{"eth/foo where foo.o.n[4:12] == 0x23", 28, false},
		{"eth/foo where foo.o.wide == 0xf1f2f3f4f5", 33, false},
		{"eth/foo where foo.o.last + 1 == 0x9a", 34, false},
		{"eth/foo where foo.o.last == foo.o.last and foo.o.n - foo.o.last == 0x119b", 34, false},
		{"eth/foo where not (foo.o.last != 0x99)", 34, true},
		{"eth/foo where foo.o.last == 0x99 or not foo.o.exists", 34, true},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			out, err := kunai.CompileWithVocab(tc.expr, v, codegen.Capabilities{})
			if err != nil {
				t.Fatal(err)
			}
			if n := out.Capture.FilterMinPrefix; n != 0 {
				t.Fatalf("the filter claims to read %d bytes, but o lies anywhere", n)
			}
			for _, fill := range specStackFills {
				r := NewFromOutputStackFilled(t, tc.expr, out, 0, fill)
				for _, tail := range []int{0, 3, 200} {
					frame := readFormsFrame(tail, true, nil)
					r.MustMatch(t, frame, fmt.Sprintf("tail %d", tail))
					r.MustReject(t, readFormsFrame(tail, true, func(o []byte) { o[tc.off] ^= 0x7f }), fmt.Sprintf("tail %d, byte %d changed", tail, tc.off))
					r.MustReject(t, frame[:len(frame)-1], fmt.Sprintf("tail %d, o cut short", tail))
					if got := r.Match(t, readFormsFrame(tail, false, nil)); got != tc.absent {
						t.Errorf("tail %d, no o: match %t, want %t", tail, got, tc.absent)
					}
				}
			}
		})
	}
}

// TestRecordedAuxAfterRegionFault: a fault in a region whose faults are
// skipped leaves the layer with no aux headers (D-029), also with those
// extracted before the region, and also when nothing reads the options.
func TestRecordedAuxAfterRegionFault(t *testing.T) {
	const src = counterExtern + auxPositionHeaders + `
header n_h { bit<8> kind; bit<8> v; }
parser F(packet_in pkt, out foo_h h, out o_h o, out n_h n) {
    ParserCounter() pc;
    state start { pkt.extract(h); pkt.extract(o); pc.set((bit<8>)(h.b + 0)); transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 5): opt; (false, _): reject; } }
    state opt { pkt.extract(n); pc.decrement(2); transition walk; }
}
`
	valid, broken := ethFoo(0, 4, 1, 0, 5, 1, 5, 2, 0x77), ethFoo(0, 4, 1, 0, 5, 1, 6, 2, 0x77)
	for _, tc := range []struct {
		expr          string
		valid, broken bool
	}{
		{"eth/foo/bar", true, true},
		{"eth/foo/bar where foo.o.k == 1", true, false},
		{"eth/foo/bar where not foo.o.exists", false, true},
		{"eth/foo/bar where foo.o.k == 1 and foo.n.v == 2", true, false},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			runSelectKeyFrames(t, tc.expr, src, []selectKeyFrame{
				{"valid region", valid, tc.valid},
				{"unknown option", broken, tc.broken},
			})
		})
	}
}

// TestRecordedAuxInSet stores recorded aux fields as set keys: the filter
// admits a frame without the aux to no set.
func TestRecordedAuxInSet(t *testing.T) {
	v := selectKeyVocab(t, readForms)
	for _, tc := range []struct {
		expr  string
		width int
		want  []byte
	}{
		{"eth/foo[o.last in @s]", 8, []byte{0x99}},
		{"eth/foo[o.n in @s]", 16, binary.NativeEndian.AppendUint16(nil, 0x1234)},
		{"eth/foo[o.ip in @s]", 32, binary.NativeEndian.AppendUint32(nil, 0x0a010203)},
		{"eth/foo[o.v6 in @s]", 128, []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 9, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88}},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			caps := codegen.Capabilities{}
			caps.Lang.SetSlots = newSpecSetSlots([]specSet{{Name: "s", Width: tc.width}})
			out, err := kunai.CompileWithVocab(tc.expr, v, caps)
			if err != nil {
				t.Fatal(err)
			}
			r := NewFromOutput(t, tc.expr, out, 0)
			for _, tail := range []int{0, 5, 255} {
				matched, region := r.MatchKey(t, readFormsFrame(tail, true, nil))
				if got := r.SetKey(t, region, "s"); !matched || !bytes.Equal(got, tc.want) {
					t.Errorf("tail %d: match %t, key % x; want % x", tail, matched, got, tc.want)
				}
				r.MustReject(t, readFormsFrame(tail, false, nil), "no o")
			}
		})
	}
}

// TestRecordedAuxTailLengths reads the aux behind every tail length, and
// behind each of them cut at every byte near its end.
func TestRecordedAuxTailLengths(t *testing.T) {
	v := selectKeyVocab(t, readForms)
	out, err := compileValues(t, "eth/foo", v, "foo.o.last", "foo.o.n")
	if err != nil {
		t.Fatal(err)
	}
	r := NewFromOutput(t, "eth/foo", out, 0)
	for tail := range 256 {
		frame := readFormsFrame(tail, true, func(o []byte) { o[34] = byte(tail) })
		r.checkValues(t, frame, 3, uint64(tail), 0x1234)
		r.checkValues(t, readFormsFrame(tail, false, nil), 0, 0, 0)
		for cut := len(frame) - 1; cut >= max(14, len(frame)-40); cut-- {
			r.MustReject(t, frame[:cut], fmt.Sprintf("tail %d, %d of %d bytes", tail, cut, len(frame)))
		}
	}
	frame := readFormsFrame(255, true, nil)
	for cut := 14; cut < len(frame); cut++ { // the kernel runs no shorter frame
		r.MustReject(t, frame[:cut], fmt.Sprintf("%d of %d bytes", cut, len(frame)))
	}
}
