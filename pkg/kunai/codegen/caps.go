package codegen

import "github.com/cilium/ebpf/asm"

// Capabilities is the thin aggregate a host hands to kunai.Compile. It
// composes three phase-scoped capability groups, each consumed by a
// single pipeline phase, so no phase has to reach into a grab-bag of
// unrelated fields:
//
//   - Lex  → the parser (label reservation)
//   - Lang → the resolver and codegen (action atoms)
//   - Host → codegen (host packet-layout facts)
//
// The zero value yields a fully target-agnostic filter — no action
// atoms, no reservations, VLAN assumed in-band — portable across any
// BPF attach point that supplies the runFilter ABI documented in this
// package's doc comment.
//
// Hosts construct a Capabilities from their own adapter package — e.g.
// pkg/kunai/host/xdp.FexitCapabilities() — and pass it to kunai.Compile.
// The kunai core ships no host-specific helpers itself.
//
// Treat a Capabilities (and its groups) as immutable after
// construction: the compile pipeline only reads the maps and the
// fetcher, so multiple goroutines may share one value safely as long
// as no caller mutates the maps.
type Capabilities struct {
	Lex  LexCaps
	Lang LangCaps
	Host HostLayout
}

// LexCaps carries the capabilities the parser needs.
type LexCaps struct {
	// ReservedLabels names that DSL @labels must not collide with.
	// Typically the keys of LangCaps.Action (so a label named "XDP_DROP"
	// cannot shadow the action symbol); kunai.Compile derives that set
	// automatically when this is nil. nil means no reservations.
	ReservedLabels map[string]bool
}

// LangCaps carries the host-specific language extensions: the action
// atom vocabulary and the fetcher that loads the action value. The
// resolver reads Action (to validate `where action == NAME`); codegen
// reads both (to emit the comparison).
type LangCaps struct {
	// Action: symbolic name → integer constant for `where action == NAME`
	// clauses. Keys (e.g. "XDP_DROP") are the symbols accepted in DSL
	// expressions; values are the integers the action register is
	// compared against. nil disables action atoms entirely — both the
	// resolver (atom validity) and codegen treat `action == ...` as an
	// error.
	//
	// Pair Action with a non-nil ActionFetcher.
	Action map[string]int32

	// ActionFetcher emits 1+ instructions that load the current action
	// value into R3 as a u32. Required iff Action is non-nil. The
	// concrete implementation embeds the host's ABI knowledge (e.g.
	// XDP fexit reads stack[-48] then args[1]); host adapter packages
	// provide ready-made implementations.
	ActionFetcher ActionFetcher

	// PacketLenFetcher emits 1+ instructions that load the observed
	// packet length in bytes into dst as a zero-extended u32. Optional:
	// when nil, codegen reads the incoming R9 register (zero-extended
	// to 32 bits via Mov32) per the Main entry ABI. Hosts whose total
	// packet length lives outside R9 (e.g. sk_buff tracing wrappers
	// where R9 is skb_headlen() and R8 or a hold slot carries skb->len)
	// supply a custom fetcher.
	//
	// EmitFetch runs inside Main's arithmetic evaluator: it MUST NOT
	// modify R0, R1, R4, R5, or R6..R10 (it may use R2 as scratch in
	// addition to dst, which is R3), and MUST NOT define named jump
	// symbols (use relative instruction offsets if branching, because
	// multiple pkt_len() calls may appear in one filter).
	PacketLenFetcher PacketLenFetcher

	// SetSlots resolves a `field in @name` predicate to the R10 stack
	// slot where codegen must store the extracted packet field, so the
	// host can look it up in its pinned map after the filter returns.
	// nil disables `in @set`: the resolver still binds the field and
	// checks placement, but codegen rejects the atom with
	// ErrNotImplemented (the set/field/slot validation needs the
	// resolver, which only codegen holds). See SetSlotResolver.
	SetSlots SetSlotResolver
}

// HasSetAtoms reports whether the lang caps configure a set-slot
// resolver. Parallels HasActionAtoms. Note: unlike action atoms
// (validated in the resolver), `in @set` is validated in codegen, which
// is where SetSlots is consulted.
func (l LangCaps) HasSetAtoms() bool {
	return l.SetSlots != nil
}

// HasActionAtoms reports whether the lang caps configure an action map
// + fetcher pair. Used by the resolver to short-circuit `action == X`
// validation when the host has not opted in.
func (l LangCaps) HasActionAtoms() bool {
	return l.Action != nil && l.ActionFetcher != nil
}

// HostLayout carries facts about how the host presents packet bytes to
// the filter — independent of the language extensions in LangCaps.
type HostLayout struct {
	// WideValues lets a host use two result words for a field of 65..128 bits.
	// Arithmetic expressions still produce a single word.
	WideValues bool

	// VlanInMetadata declares that at this host the kernel has already
	// extracted the outer VLAN tag into skb metadata (skb->vlan_tci)
	// before the program runs, so it is NOT present in the packet bytes
	// the filter parses. This is the case at the tc (SCHED_CLS) attach
	// point, where skb_vlan_untag fires before the program, unless the
	// host puts the tag back into the filter's bytes (bpf-ninja's tc host
	// with --tc-vlan-reinsert; see host/tc.WireEntryCapabilities). The zero
	// value (false) assumes VLAN is in-band — correct for XDP and for
	// the target-agnostic BPF_PROG_TEST_RUN harness, which feed raw
	// frames with the tag present.
	//
	// When true, a mandatory outer vlan or qinq layer (right after the
	// root eth, with only tags in between) is the type error
	// ErrVlanInMetadata: it could never match a single-tagged frame. An optional
	// outer tag compiles, with or without predicates and reads: the filter
	// sees the bytes the kernel holds, so the layer is absent on a
	// single-tagged frame and reads the C-tag on a QinQ frame.
	VlanInMetadata bool

	// PacketStartsAtL3 declares that the host presents packet bytes
	// starting at the network (L3) header — there is no Ethernet
	// header in the window the filter parses. This is the case at
	// cgroup-skb attach points, where skb->data points at the IP
	// header. Codegen offsets are chain-root-relative either way; the
	// flag only flips the resolver's chain-root advice, warning on an
	// `eth/...` root (which would misparse) instead of on a non-eth
	// root. The zero value (false) keeps the L2 expectation — correct
	// for XDP and tc.
	PacketStartsAtL3 bool

	// PacketStartsAtPayload declares that the host presents packet bytes
	// starting at the application (L7) stream payload — there is no L2 or
	// L3 header in the window the filter parses (e.g. sk-skb and sk-msg
	// sockmap hooks, which emit DLT_USER0). Suppresses the resolver's L2
	// `eth/...` chain-root warning.
	PacketStartsAtPayload bool
}

// ActionFetcher loads the current action value into a register so the
// where-clause codegen can compare it against a constant. The contract
// is: when EmitFetch returns, the destination register holds the action
// as a u32 (zero-extended from however the host stores it).
type ActionFetcher interface {
	EmitFetch(dst asm.Register) asm.Instructions
}

// PacketLenFetcher loads the observed packet length in bytes into dst as
// a zero-extended u32 for `pkt_len()` in where clauses. See
// LangCaps.PacketLenFetcher for register and label preservation rules.
type PacketLenFetcher interface {
	EmitFetch(dst asm.Register) asm.Instructions
}

// SetSlotResolver maps a `field in @name` predicate to a host-owned
// stack slot. kunai extracts the packet field and stores it there;
// the host looks up its pinned map against those bytes after the filter
// returns. kunai stays map-agnostic: the resolver returns only an R10
// offset and width, never a map, FD, or BTF.
//
// The returned slot [off, off+size) MUST lie in the host region
// [KunaiStackTop+8, 0), aligned to min(size, 8), and share no byte with
// another key field's slot, because the extraction is written during the
// filter and read after it; codegen rejects any other slot. size is the
// key field's width, which must equal the packet field's key width: its
// bytes rounded up to 1, 2, 4 or 8 (a 6-byte MAC is 8), or 16 for a
// 16-byte field. ok is false for an unknown set or a field the set's key
// does not contain.
type SetSlotResolver interface {
	SlotFor(setName, fieldName string) (off int16, size int, ok bool)
	HasSet(setName string) bool
}
