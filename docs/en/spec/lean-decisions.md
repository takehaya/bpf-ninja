# Kunai semantics decision log

<a id="decisions"></a>See [Kunai capabilities and limits](../dsl-support.md) for current support.
This log records the alternatives considered and the reasons for the rules in the [formal semantics](../dsl-semantics.md).

"Current Go behavior" describes observations at the time of each decision.
The initial measurements used `kunai.Compile` and `dsltest.Runner` as root on 2026-10-01, on the commit that added this file (XDP, zero `Capabilities`).
Vector IDs refer to `Kunai/Vectors/*.lean`.

Status values: Proposed (implemented as recommended, awaiting sign-off) / Approved (date).

One entry per open point, numbered `D-NNN`. Each entry records the question, the candidates, what the Go implementation does today (with the test or code that shows it), the recommendation, the status, and where the decision is reflected. Entries are never deleted; a rejected candidate stays in the log.

## D-001: predicate failure midway through a quantifier
- Question: in `mpls[label==5]{1,8}`, when the predicate is false on the second iteration, does (a) iteration stop there and succeed with k=1, or (b) the whole layer fail (✗)? The stop conditions of §13.5 [E-Quant-Range-Step] are only a dispatch miss and bounds; a predicate failure is not among them.
- Candidates: (a) stop and succeed with k iterations / (b) ✗
- Current Go behavior: it depends on the path. Static unrolling (`{1,3}`, m ≤ 4) does (b): `eth/mpls[label == 5]{1,3}/ipv4/tcp` with labels 5,6,7 → reject. The bpf_loop path (`{1,8}`, `+`) applies the predicate to the first iteration only: on the same packet, `{1,8}` → accept, `[label == 6]{1,8}` → reject, `[label == 7]{1,8}` → reject. That is neither (a) nor (b). See `codegen/chain.go:83-133` vs `codegen/bpfloop.go`.
- Recommendation: (b). Reading the predicate as a condition that every instance of the layer must satisfy is consistent with the existing behavior of `vlan[tci==100]?` (`vlan_tagflex_test.go:42-54`). The bpf_loop path is reported as an issue; the Go behavior is not changed here.
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Layer.lean` `iterate` (`.error .pred => throw e`), vectors `quant-pred-mid-fail`, `quant-pred-mid-fail-static`, `quant-pred-first-fail`, `quant-pred-all-hold`

## D-002: greedy matching without backtracking
- Question: `eth/mpls{1,8}/mpls/ipv4` never matches if matching is greedy. Should the spec mandate greedy matching?
- Candidates: (a) fix greedy / (b) backtracking
- Current Go behavior: greedy. `eth/mpls{1,8}/mpls/ipv4/tcp` (3 labels) → reject, `eth/mpls{1,2}/ipv4/tcp` (3 labels) → reject (after consuming 2, ipv4 is parsed from the third label and the version does not match).
- Recommendation: (a). Backtracking is not practical in BPF, and the way §13.5 decides k (stop at the first failure) already implies greedy matching. Open an issue asking the resolver to warn about unreachable chains.
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Layer.lean` `iterate`, vectors `quant-greedy-unreachable`, `quant-range-greedy-overrun`

## D-003: field references to an absent layer
- Question: `eth/vlan?/ipv4 where vlan.tci == 10` when there is no vlan.
- Candidates: (a) the comparison (atom) is false / (b) the filter rejects / (c) type error
- Current Go behavior (as of 2026-10-01): `ErrNotImplemented` at compile time ("where-clause field on quantified layer" / "past quantified layer"). → Implemented in PR #126 (`TestCompileWhereOnQuantifiedLayers`, `dsltest/absent_layer_test.go`): a quantified layer records in its entry slot either "absent" or the start of its last instance, and a where atom jumps to false when the slot is absent. `eth/vlan?/ipv4/tcp where tcp.dport == 80` works (because ipv4 becomes a variable-length slot boundary). The example in `README.ja.md:18`, `eth/mpls{1,8}/ipv4/tcp where ipv4.total_length > 100`, did not compile at first (the example was replaced); it compiles with this implementation (`TestCompileWhereOnQuantifiedLayers`).
- Recommendation: (a). Make each atom false. (b) makes `not (vlan.tci == 1)` impossible to write, and (c) promotes an implementation limit to the spec. Owner's decision (2026-10-01): write the spec purely, and express the Go limits with `goStatus: notImplemented` on the vectors. Note: `not (vlan.tci == 1)` is true when the layer is absent.
- Status: Approved (2026-10-01). Truth table when the layer is absent:

  | Packet | `vlan.tci == 10` | `vlan.tci != 10` | `not (vlan.tci == 10)` |
  |---|---|---|---|
  | vlan present, tci=10 | true | false | false |
  | vlan present, tci=20 | false | true | true |
  | no vlan | false | false | true |

  A comparison on a missing layer is false under every operator. Write "present with tci≠10" as `!=`, and "absent, or present with ≠10" as `not (==)`.
- Reflected in: `Eval/Where.lean` `loadField` (`none`), `evalWhere` `.arith`/`.litCmp` (`| pure false`), vectors `where-absent-layer-false`, `where-absent-layer-not`, `where-past-quantified-ok`

## D-004: order and overlap in an alternation
- Question: when both dispatches match in `(vlan|qinq)`, does the first one win? What does the same-size constraint on alt branches (§11, T-LayerAlt) actually guarantee?
- Candidates: (a) first match commits (later branches are not tried) / (b) require a unique match / (c) try the next branch on failure
- Current Go behavior: (a). `eth/(vlan|qinq)/ipv4/tcp` and `(qinq|vlan)` both accept a vlan packet, and `(vlan[tci == 200]|qinq)` rejects tci=100 (qinq is not tried after the predicate fails). Writing the same proto in two branches, `(ipv4[ttl == 1]|ipv4[ttl == 255])`, fails at load time with "duplicate symbol" (Go bug, issue). There is no same-size constraint in `codegen/alternation.go`, and `dsl-grammar.md:56` / `dsl-usage.md:257` also allow different sizes.
- Recommendation: (a). Add [E-Layer-Alt-First] to §13 and remove the uniform-size constraint of T-LayerAlt (a proposed fix to dsl-types.md).
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Layer.lean` `evalAlt`, vectors `alt-first`, `alt-second`, `alt-none`, `alt-first-pred-fails` (the Go label collision was fixed in `fix/kunai-spec-conformance`)

## D-005: the skip condition of `?` and the stop condition of Range-Step
- Question: case B of [E-Quant-Optional] skips only on a dispatch miss. When the dispatch matches but L(1) fails on bounds, is that a skip or ✗? And [E-Quant-Range-Step] includes a bounds failure among its stop conditions, so read literally `?` ≢ `{0,1}`.
- Candidates: (1) keep the asymmetry of the written spec (`?` gives ✗, `{0,1}` / `*` succeed with k=0) / (2) remove bounds from the Range-Step stop conditions, so that, for every quantifier, only a dispatch miss skips or stops, and a bounds failure is ✗
- Current Go behavior: it depends on the path. Both `eth/vlan?` and `eth/vlan*` reject a packet of eth plus 2 bytes of vlan (`codegen.go:1040-1062` peeks only at the parent's dispatch field, and a later bounded load failure goes to `dslReject`). The bpf_loop path, however, treats a bounds failure midway through the iterations as "stop here": `eth/mpls{1,8}` on a packet whose second label is cut at 2 bytes → accept (k=1). `{0,1}` is `ErrNotImplemented`. Either option disagrees with one of the Go paths.
- Recommendation: (2). Accepting a packet whose dispatch matched but whose header is broken cannot be explained; this option agrees with the measured Go behavior, and `?` ≡ `{0,1}` becomes a theorem.
- Status: Approved (2026-10-01, option 2)
- Reflected in: `Eval/Layer.lean` `iterate` (bounds `throw`), `Laws.lean: opt_eq_range`, vectors `quant-opt-bounds-reject`, `quant-range01-bounds-skip`, `quant-star-bounds-skip`, `quant-range-truncated-mid-chain`, `dsl-types.md` §13.5

## D-006: truncated packets and where
- Question: the chain matched, but a where field lies past the end of the packet.
- Candidates: (a) reject / (b) false
- Current Go behavior: reject (`ranged_predicate_test.go:20` "truncated TCP predicate field"). Within the scope of Phase 2 (primary fields only) this is unreachable, because the chain's bounds checks come first.
- Recommendation: (a).
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Where.lean` `loadField` (`throw .reject`). The vector is added in Phase 5 (aux fields).

## D-007: empty stacks in `any` / `all`
- Question: as the note in §13.8 says, any → false, all → true.
- Current Go behavior: the same (`dsl-types.md:1136`, §6.5).
- Recommendation: adopt. A stack is empty when the layer is present but has 0 elements. When the layer itself is missing (a skipped optional), both `any` and `all` are false, as in D-003 (vector `srv6-all-absent-layer`).
- Status: Approved (2026-10-01, in bulk) (implemented in Phase 5)
- Reflected in: `Eval/Where.lean` `evalWhere` `.any`/`.all`

## D-008: places where the host changes the meaning
- Question: with `packetStartsAtL3`, an `eth` root is a warning, not a reject. How does Lean treat it?
- Candidates: (a) illTyped / (b) evaluate on the bytes and let the result decide
- Current Go behavior: a warning only. `Compile("eth/ipv4", {PacketStartsAtL3: true})` returns no error.
- Recommendation: (b). Warnings are outside the semantics. Evaluate from cursor 0; applying `eth` to an L3 packet simply rejects.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval.lean` (the host takes no part in dispatch), vectors `host-l3-ipv4-root`, `host-l3-eth-root`
- Addendum (2026-10-03): on a `vlanInMetadata` host, a mandatory `vlan` layer (including an alternation branch) is illTyped. Go now returns a type error as well, not `ErrNotImplemented` (`codegen.ErrVlanInMetadata`, vectors `host-tc-vlan-mandatory`, `host-tc-vlan-alt*`, `host-tc-qinq-vlan`). Addendum 2 (2026-10-05): the rule now covers `qinq` too (`Host.tagInMetadata`). The kernel's `skb_vlan_untag` moves the outer 802.1Q and 802.1ad tags to metadata in the same way, so both are missing from the bytes for the same reason. Go also makes a mandatory `qinq` an `ErrVlanInMetadata` (vectors `host-tc-qinq-mandatory`, `host-tc-qinq-optional`).
- Addendum 3 (2026-10-07, owner's decision): the kernel moves only the outer tag to metadata, so the rule is narrowed by position. It covers only tags directly after the root `eth` that are followed only by other tags (vlan / qinq, including alternations of tags only). A tag inside a tunnel (`eth/ipv4/udp/vxlan/eth/vlan/...`) is in the packet bytes, so it may be mandatory and may be read by bracket / where / capture. In `eth/qinq?/vlan`, the vlan has only tags before it, so it stays outer (a type error). Spec: `Check.outerTagPos` (a static rule that looks only at the protocol names of the chain). After review, the matching run-time check in `evalProtoLayer` was removed (it is unreachable for a filter that passed `check`, and when an optional non-tag layer of a user vocabulary is absent it could disagree with the static rule). The rule does not apply to chains whose root is not `eth` (`vlan/...` on tc, hosts that start at L3). Go: every rule of `checkHostLayerSupport` (type error, tag predicates, reads in where / capture) is limited to outer tags. Vectors `host-tc-inner-vlan*`, `host-tc-qinq-opt-then-vlan`.
- Addendum 4 (2026-10-07, owner's decision): bpf-ninja's tc host puts the outer tag that the kernel moved to skb metadata back into the bytes passed to the filter (the 4 bytes of TPID and TCI right after the MAC addresses). The filter sees the frame as it was on the wire, so on tc too, vlan / qinq mean the same as on the other hosts (`eth/vlan[tci==100]/...` matches an ordinary 802.1Q frame, and `eth/qinq/vlan/...` matches QinQ). Only one tag is restored from metadata, and the kernel removes only one (a second tag stays in the bytes). Spec: `HostKind.tc_entry` / `tc_exit` have `vlanInMetadata := false`. The rules of addenda 1 to 3 remain for tc hosts that do not restore the tag (`EntryCapabilities` of `host/tc` in the kunai library, `tc_raw_entry` in the spec) and for cgroup-skb / netfilter. Go: `hook.Hook.OuterVlanTag` (on tc it reads `vlan_proto` / `vlan_tci` of `struct sk_buff` through BTF; up to 6.1 it looks at the `vlan_present` bit) and `program.wireFrameCopy`; the caps are `tc.WireEntryCapabilities` / `WireFexitCapabilities`. Only DSL filters get the tag back (`codegen.Output.WireFrame`); pcap-syntax filters still apply to the bytes the kernel holds. The captured bytes are those the kernel holds (without the tag). Vectors `host-tc-*` (wire), `host-tc-raw-*` (old rule), `TestVlanWireFrameAtTC` on veth.
- Addendum 5 (2026-10-07, owner's decision): the tag is restored only with an option (`--tc-vlan-reinsert`). The default is the same as before addendum 4: the filter applies to the bytes the kernel holds (`eth/ipv4/tcp` also matches a tagged frame, and forms that read the outer tag are refused by the rules of addenda 1 to 3). Spec: `tc_entry` / `tc_exit` go back to `vlanInMetadata := true`, and the forms with the option are `tc_wire_entry` / `tc_wire_exit` (vectors `host-tc-wire-*`). Go: when `program.TCVlanReinsert` is set, compiling for a host that has `hook.Hook.OuterVlanTag` drops `VlanInMetadata`. In both cases the captured bytes are those the kernel holds.
- Addendum 6 (2026-10-10, owner's decision): the Go-only rule is removed that made bracket predicates on an optional outer tag, and reads of it in where / capture, `ErrNotImplemented`. Such filters are evaluated on the bytes, as in Lean. In a frame with a single tag, an optional tag layer is absent (its predicate is not evaluated, and where references are false, D-003); in QinQ the C-tag left in the bytes reads as `vlan`. The only rule left is the type error for a mandatory outer tag (as in Lean's `checkProtoShape`). Vector `host-tc-outer-labelled-where` is ok. Go: `checkHostLayerSupport`, the default case of `TestBpfVlanWireFrameAtTC` on veth.

## D-009: arithmetic width (constant with constant)
- Question: when the width in `mod 2^max(width(e₁), width(e₂))` comes from a constant.
- Candidates: (a) 64 / (b) the width of the context (the sibling operand), or 64 if there is none
- Current Go behavior: a constant is fit-checked against the width of its sibling field ("value 256 does not fit in bit<8> (in arithmetic context)"). Constant with constant is folded (`300 > 200` → true). `-1 == 255` is `ErrNotImplemented` (int32 immediate).
- Recommendation: use (b) to narrow (the fit check); the operation itself is 64-bit per D-015.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Where.lean` `sideWidths`, `evalArith` `.const`, vectors `typ-literal-fit`, `typ-literal-fit-arith`, `where-const-fold`

## D-010: §13 has no evaluation rule for alternation
- Question: §13 has no E-rule for `alt(L̄)` (only T-LayerAlt).
- Recommendation: add [E-Layer-Alt-First] (D-004). A branch must have a field dispatch (NO_CHECK / self-validating branches are illTyped), cannot be quantified, and cannot be the root (all matching Go's `validateAlternatives`).
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Layer.lean` `evalAlt`, vector `alt-root-illtyped`

## D-011: §13 has no rule for bracket `in`
- Question: §13.7 has only [E-Pred-Cmp]. There are no rules for `in [v…]`, `in @set` or `range`.
- Current Go behavior: `in [80, 8000..8080]` was `ErrNotImplemented` (range) → implemented in PR #130 (`lo ≤ v ≤ hi` in host order; the resolver fit-checks both ends against the field width). `in @set` needs SetSlots.
- Recommendation: `in [v…]` = `==` with any of the v. A range is `lo ≤ n ≤ hi`. `in @set` is D-036.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Layer.lean` `evalPred`, `Eval/Check.lean` (both ends of a range fit the field width, lo ≤ hi), vectors `pred-in-list`, `pred-in-range`, `pred-in-range-miss`, `typ-pred-in-range-wide`

## D-012: protocol simplifications in Phase 2
- Question: what was left out when the vocabulary was transcribed by hand.
- Contents: the ipv6 extension headers (for next_header ∈ {0,44,60} Go walks `ipv6_ext_h` and the cursor advances), the kind check of ipv4 options (Go rejects anything other than EOL/NOP/RR/RA; Lean only skips the IHL length), the tcp options walk (Go can reject on the length checks of MSS/WS/SACK/TS), and srv6/gre/gtp/geneve/qinq/esp/icmp. The vectors use only packets that avoid these (ipv4 options are NOP, tcp options are NOP).
- Status: Approved (2026-10-01, in bulk) (resolved in Phase 5)
- Reflected in: `Vocab.lean`
- D-070 specifies how Geneve selects a direct IP payload.

## D-013: unlabelled references in a chain with the same proto more than once
- Question: resolving `eth/ipv4/ipv4/tcp where ipv4.ttl` and `eth/mpls{1,8}/… where mpls.label`.
- Current Go behavior: a static duplicate gives "protocol is ambiguous (2 instances); qualify with an @label". A quantified layer was the `ErrNotImplemented` of D-003 → in PR #126 `lookupByQualifier` treats a quantified layer with an upper bound ≠ 1 as several instances and gives the same ambiguity error (vector `where-repeated-unlabelled`).
- Recommendation: illTyped when there can statically be 2 or more (a duplicate, or a quantifier with an upper bound ≠ 1). For labels, the last binding wins, as `Λ ⊕ {ℓ ↦ inst}` says.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Where.lean` `staticCount`, `resolveRef`, vectors `where-ambiguous`, `where-label-inner-outer`

## D-014: shift amounts
- Question: when the RHS of `<<` / `>>` is 64 or more.
- Current Go behavior: BPF's masked shift (`& 63`, since the ALU is 64-bit). `ipv4.ttl << 65 == 0` → false (= `<< 1`).
- Recommendation: `b % 64`.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Where.lean` `binop`

## D-015: arithmetic wrap width (§13.9 disagrees with the implementation)
- Question: §13.9 says `+ − *` wrap `mod 2^max(width(e₁), width(e₂))`.
- Current Go behavior: no wrap. It computes in 64-bit registers and narrows only constants. `eth/ipv4/tcp where ipv4.ttl + 1 > 200` is true for ttl=255 (under §13.9, (255+1) mod 256 = 0 and it would be false). `ipv4.ttl + 1 == 0` → false.
- Recommendation: change §13.9 to match the implementation: "compute in Int<64>, fit-check constants against the context width". This is BPF's natural behavior, and generating per-node wraps would gain nothing. Arithmetic with fields wider than 64 bits (ipv6 src/dst) is D-035.
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Where.lean` `binop` (64-bit), vectors `where-arith-no-wrap`, `where-arith-ops`

## D-016: declared header length shorter than the fixed part
- Question: ipv4 `ihl < 5`, tcp `data_offset < 5`.
- Current Go behavior: reject (`ihl=4` → reject; `tcp_boundary_test.go:75`, n<5 reject).
- Recommendation: reject (the Fail-Pred family).
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Layer.lean` `extract` (`if l < spec.fixedLen then throw .pred`), vectors `chain-ipv4-ihl4`, `chain-tcp-dataoffset4`

## D-017: the kind of failure of self-validation (a parser-block reject)
- Question: is the ⊥ of `select(version) { 4: …; default: reject }` a dispatch miss or a predicate failure? (This affects whether `ipv4?` skips.)
- Candidates: (a) always Fail-Pred (as §14.4 says) / (b) always a dispatch miss (skip) / (c) a miss only when there is no parent const and self-validation is the only dispatch; Fail-Pred when there is a parent const
- Current Go behavior: `eth/ipv4/tcp` with version=5 → reject. `eth/ipv4?/tcp` fails to load in the verifier ("math between map_value pointer and register with unbounded min value"), issue 4. `eth/mpls/ipv4?/tcp` compiles.
- Recommendation: (c). In `mpls/ipv4?` the version is the only evidence for "is the next layer ipv4", so a miss (skip) is natural. In `eth/ipv4?` the ethertype already says ipv4, so version≠4 is corruption and gives ✗, as in D-005.
- Status: Approved (2026-10-01, option c)
- Reflected in: `Eval/Layer.lean` `dispatch` (no edge + `requires` checked at the dispatch stage), `extract` (`requires`), vectors `quant-selfvalidating-skip`, `quant-selfvalidating-present`, `quant-selfvalidating-short-v4` / `-short-v6` / `-empty`, `quant-selfvalidating-cascade`, `quant-selfvalidating-broken`, `typ-no-dispatch-after-skip` (without a parent constant, Go probes the fields that the parser's entry select requires), `dsl-types.md` §13.5
- D-070 restricts the parser probe to declared non-self `NO_CHECK` edges.

## D-018: rebinding the label of a quantified layer
- Question: `mpls@m{1,8}` rebinds `m` on every iteration.
- Current Go behavior: `where m.label` was `ErrNotImplemented` → implemented in PR #126: each iteration of static unrolling and the bpf_loop callback overwrite the entry slot, and the last instance remains (vectors `where-label-repeated-last`, `-first-miss`).
- Recommendation: the last binding wins, as `Λ ⊕` says (D-013).
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Layer.lean` `extract` (cons onto labels), `Eval/Where.lean` `resolveRef`

## D-019: evaluation order of `and` / `or`
- Question: §6.3 says short-circuit, while §13.8 [E-W-And]/[E-W-Or] evaluate both sides. They differ when the second operand rejects (D-006).
- Current Go behavior: codegen short-circuits with jumps. Not observable within Phase 2 (primary fields are already bounds-checked by the chain).
- Recommendation: evaluate both sides, but when the first operand decides the result, ignore a dynamic reject from the second (the same result as short-circuiting). Type errors are not hidden.
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Where.lean` `logic`

## D-020: the target layer of a capture is absent
- Question: `eth/vlan?/ipv4 capture vlan` when there is no vlan.
- Candidates: (a) drop only that capture clause / (b) reject (in line with D-021)
- Recommendation: (a). With several clauses, as in `capture vlan+8 capture ipv4+8`, you can express "vlan+8 if there is a vlan, otherwise ipv4+8", so dropping the clause is more expressive. In Go, `capture <layer>` after `?` is `ErrNotImplemented`; recheck when it is implemented.
- Status: Approved (2026-10-01, option a)
- Reflected in: `Eval/Where.lean` `evalCapture` `.toLayer`
- Go (PR #126): the capture length is the compile-time upper bound (as if every instance were present, `prefixHeaderSizeUpper`). When the target layer is absent, the clause cannot be dropped, and the upper bound is captured (the verdicts agree; vectors `cap-absent-layer`, `cap-present-layer`).
- Addendum (2026-10-05): a capture whose target is a member of an alternation (`(ipv4@a|ipv6) capture a`) follows the same rule: on a packet where another member matched, `a` is absent and the clause is dropped. Here too, Go captures the compile-time upper bound (the size of that member). Unlike a where atom (which since #146 checks the matched-member slot), the capture length is an immediate, so the two cannot agree unless the path that passes the length to the host changes (vectors `cap-alt-member-*`).

## D-021: combining a per-capture `where`
- Question: §13.6 reads as if `gate(c, σ) = false` only drops the capture clause (without changing the verdict). `dsl-grammar.md:219` / `dsl-usage.md:217` say it is ANDed with the where of the whole filter.
- Candidates: (a) gate (drop the clause) / (b) AND (reject when false)
- Current Go behavior: (b). `eth/ipv4/tcp capture all where tcp.dport == 1` rejects a packet with dport=80.
- Recommendation: (b). The grammar, the usage guide, and the implementation agree, so change `eval-captures` in §13.6 to "accept only when every gate is true".
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Where.lean` `evalCapture` (`throw .reject`), vectors `cap-where-false-rejects`, `cap-where-true`, `syn-capture`

## D-022: `%` by zero
- Question: §13.9 says `%` returns 0 when n₂ = 0.
- Current Go behavior: as BPF defines `MOD`, it returns the dividend (`tcp.dport % ipv4.ttl == 0` is false for ttl=0, dport=80). `/` by zero gives 0 (agrees).
- Recommendation: return `n₁`, as BPF does. Fix §13.9.
- Status: Approved (2026-10-01)
- Reflected in: `Eval/Where.lean` `binop` `.mod`, vector `where-mod-by-zero-dynamic`
- Update (2026-12-14). `checkArith` rejects a literal zero divisor for both `/` and `%`. The runtime rules apply when the divisor evaluates to zero.

## D-023: equalities that could not be proven (Phase 4)
- `opt_eq_range` (`L?` ≡ `L{0,1}`): holds after option 2 of D-005 was adopted (`Laws.lean: opt_eq_range`). It would not have held with option 1.
- `alt_comm`: does not hold (first match wins). `Laws.lean: alt_order_matters`.
- `and_comm_where` / `or_comm_where`: hold under the assumption that neither side stops (throws reject / illTyped) (`Laws.lean`). Without the assumption, they are asymmetric because of the short-circuit of D-019.
- `bracket_eq_where` (`…/p[f op v]` ≡ `…/p where p.f op v`): not proven. Both share `cmpValue` / `narrowInt`, so they should agree when p is unique in the chain, not quantified and not the root, but the proof that ties the Fail-Pred of `extract` and the false of `evalWhere` to the reject of `eval` is long, and was deferred in Phase 4. Agreement is checked case by case with vectors such as `pred-cmp` / `where-cmp-ops`. (→ Proven in the addendum of 2026-10-03 below; its conditions are the correct ones.)
- `prefix_independence` / `filterMinPrefix`: not started.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Laws.lean`
- Addendum (2026-10-03): `bracket_eq_where` is proven in `Laws.lean`. The statement is at the level of `evalChain` / `evalWhere`, with a shared context `c`: when p is not quantified and has no other predicate, the chain without the bracket matches with `stF`, and the name of p in `stF` refers to the instance that layer extracted (unique in the chain, not hidden by a label), then the chain with `[f op v]` matches with the same `stF` if the where atom `p.f op v` is true in `stF`, and is Fail-Pred if it is false. The "not the root" condition was not needed. Only the report when the atom cannot be evaluated differs (the bracket stops the chain at its own layer, so a field past the end of the packet is a bounds failure right there; the where runs after the whole chain). This covers one cmp predicate. The equality at the level of the whole filter's `eval` (the two filters have different `c.layers` and `check`) is not shown: it needs lemmas that `staticProto` / `check` do not depend on the preds, and that `staticCount = 1` makes the name refer to that instance. For the proof, `extract` was split into `extractInst` / `checkPreds` / `State.push`, and `resolveRest` now takes neither head nor path and returns a `RefBody` (which `Ref` extends). This changes one ill-typed message: `unsupported: field path` now starts from the protocol name whether the head is a label or the path is a bracket's (no head) (vectors `typ-path-unsupported-deep`, `-label`, `-bracket`). Lemmas: `evalChain_append`, `evalChain_proto_inv`, `extract_cmp`, `litCmp_eq_evalPred`, `bracket_eq_where_at` (the form with the chain split).
- Addendum 2 (2026-10-03): extended to the level of the whole filter's `eval` (`Laws.lean: bracket_iff_where_eval`). When p is not quantified and has no other predicate, is the first layer of its protocol in the chain, no layer has the name of p as its label, the name resolves statically to the protocol itself (`staticProto`), the bracket's path resolves, and both filters pass `check`, then `…/p[f op v]/…` accepts ⇔ `…/p/… where p.f op v` accepts. Only accept is related: on a packet that neither accepts, the reports (reject / illTyped) can differ, because the bracket stops the chain at its own layer. "The name refers to the instance of that layer" is derived, not assumed: evaluating the chain adds to the state only the instance of its own layer's protocol and its own layer's label (`evalChain_grows`). To make the contexts of the two filters equal, `Ctx.layers` became the shape of the chain (`Layer.shape`: with bracket predicates dropped), and the part of `check` that looks at predicates now takes `F.layers`. Every assumption is static, and for a concrete filter it is discharged by evaluation (`tcp_dport_bracket_iff_where`: for any packet). Remaining: deriving one filter's `check` success from the other's, and reject ⇒ reject.
- Addendum 3 (2026-10-03): the static side is proven (`Eval/Check.lean: check_bracket_where`): if the bracket form passes `check`, so does the where form, and the bracket's path resolves. This removes "check of the where form", "the bracket path resolves", and "p is the first layer of its protocol" from the assumptions of `bracket_iff_where_eval` (the last follows from `staticProto` returning the name itself: `Eval/Where.lean: staticProto_unique`). "No layer has the name of p as its label" also leaves the assumptions: in a filter that passes `check`, no label is a protocol name (`check_labels`). Three assumptions remain: p is not quantified and has no other predicate, the name resolves to the protocol itself, and the bracket form passes `check`. For the proof, the loop of `check` was rewritten as the structurally recursive `allOk` (the same order, stopping at the first error; vectors unchanged). reject ⇒ reject is not started: when the bracket is false, the where form goes on to the failure of later layers, so in general it does not hold.
- Finding: `labelProto` (static) does not look at the labels of alternation members, but `evalAlt` binds member labels, and `resolveRef` (dynamic) looks at `st.labels` first. When a label equals a protocol name (`eth/ipv4/(tcp@ipv4|udp) where ipv4.src == …`), it is ipv4 statically but reads the tcp instance at run time. Go's resolver makes a collision between a label and a protocol name a type error, so the same rule was added to Lean's `check` to close the gap. Duplicate labels (Go: `duplicate label`) are likewise a type error (vectors `typ-label-collides`, `typ-label-collides-alt`, `typ-label-duplicate`). Referring from where to the label of a member (`(tcp@x|udp) where x.dport …`) was at first illTyped in Lean as an unknown name. Addendum (2026-10-03): `labelProto` now also looks at the labels of alternation members (Go's resolver always accepted them). The meaning stays that of D-003: on a packet where that member did not match, the label is not bound and the atom is false. Referring to a member by protocol name (`(vlan|qinq) where vlan.tci == 100`) works the same way. Go disagreed here: for alternations of equal size it read the same offset without checking which member matched (on a qinq packet `vlan.tci` read the qinq tci and accepted), and alternations of different sizes were `ErrNotImplemented`. It now records the number of the matched member in a stack slot, an atom that reads a member checks it first, and alternations of different sizes work too (vectors `where-alt-*`). Captures whose target is a member are still unsupported. Referring by protocol name to an alternation with two members of the same protocol (`(ipv4@a|ipv4@b) where ipv4.ttl …`) is ambiguous and illTyped (`staticCount` counts members, as Go's resolver does). Two Go bugs were fixed at the same time: two alternations in a row (`eth/(ipv4|ipv6)/(tcp|udp)`) were refused by the verifier (a member of the second group read the number of the matched member from an uninitialized register; the number is now read from the slot; vectors `alt-two-groups*`). And when the body of `any` / `all` read an absent layer other than the stack's owner, the whole quantifier became false (`all(x.f == 1 or vlan.tci == 5)`; absence now makes only that atom false; vectors `where-quant-other-*`). The theorem above assumes that no layer has the name of p as its label.
- Update (2026-12-14). `litCmp_int_eq_arith` connects the intermediate comparison to integer evaluation. `tcp_dport_bracket_iff_where` now uses the parser’s `arith` form for any host read limit.

## D-024: over-run when the upper bound m is reached
- Question: `mpls{1,2}` on a 3-label stack. Range-Step in §13.5 only says "stop at k = m with ✓", but moving on to the next layer (or accepting if there is none) with the third label still there contradicts reading the filter as "a stack of depth 1 to 2".
- Candidates: (a) ✓ unconditionally at k = m / (b) for a proto that declares a chain end, ✗ unless the m-th header carries the end signal (MPLS s=1)
- Current Go behavior: static unrolling (`chainEndRequire`) does (b); the bpf_loop path (`+`, `{n,m>4}`) does (a) (a known gap, see the comment in `bpfloop.go`).
- Recommendation: (b). Apply the same rule to `{n,m}` and `+`/`*` (m = MAX_DEPTH), read as "a stack deeper than the supported depth is rejected". The bpf_loop side is an issue.
- Consequence: `{1,1}` ≡ `1` holds only for protos without a chain end (an assumption was added to `Laws.lean: one_eq_range_layer`). For mpls, `{1,1}` implies "the stack ends here", so it differs from `mpls` (Go agrees). `?` ≡ `{0,1}` is kept by imposing the same requirement on `?`.
- Status: Approved (2026-10-07, (b))
- Reflected in: `Eval/Layer.lean` `chainEnded` / `iterate` / `extractOpt`, `Laws.lean`, vectors `quant-overrun-bounded`, `quant-overrun-open` (goStatus mismatch), `quant-exact-bound`

## D-025: the length of a variable-length layer
- Question: `total_bytes(p, P, π)` in §13.4 is "primary + the sum of the extracted aux", but even when tcp stops its walk at EOL, Go advances to data_offset×4.
- Recommendation: `len = max(declared length, length consumed by the parser machine)`. The declared length is ipv4 IHL / tcp data_offset / geneve opt_len (from `vocab.HeaderLength`). For srv6 it equals what the machine consumes (= 8 + 16×(last_entry+1)).
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Layer.lean` `extract`, `gen/vocab2lean` `declaredLength`

## D-026: the iteration limit of the parser machine
- Question: §14 does not define the role of `MAX_DEPTH`. Go uses it as bpf_loop's max_iter (a self-loop runs once inline plus MAX_DEPTH times) and accepts when the limit is reached.
- Recommendation: count a transition to the same or an earlier state as one iteration, and accept after `MAX_DEPTH` transitions (leaving the state as is). ipv6 (MAX_DEPTH=4) reads up to the fifth extension header and accepts without reading the sixth → the following dispatch misses.
- Current Go behavior: the same (vectors `ipv6-ext-five-at-depth`, `ipv6-ext-six-exceeds-depth`).
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Machine.lean` `run`
- Addendum (2026-10-06): Go's TLV walk (`emitMultiStateSelfLoop`: the options of ipv4 / tcp / geneve) had no inline first iteration and ran bpf_loop only `MAX_DEPTH` times (one dispatch too few). Fixed to `MAX_DEPTH + 1` times (vectors `ipv4-opt-depth-last-dispatch-*`).

## D-027: fields of an option / aux that was not extracted
- Question: `tcp.options.MSS.value == 1460` when there is no MSS.
- Candidates: (a) the atom is false (as in D-003) / (b) the filter rejects
- Current Go behavior: (b). It sees the sentinel -1 and jumps to `dslReject`, so `not (tcp.options.MSS.value == 1460)` rejects too.
- Recommendation: (a), for the same reason as D-003. `.exists` asks explicitly.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Where.lean` `loadRef`, vectors `tcp-opt-mss-absent`, `tcp-opt-mss-absent-not` (goStatus mismatch), `gtp-opt-field-absent`

## D-028: a TLV walk that does not advance
- Question: when the length of an unknown option is 0 / 1, `advance(len)` does not go past the bytes already read.
- Current Go behavior: reject (`JLT len, off+1` in `parser_region.go`).
- Recommendation: an advance driven by a lookahead is ⊥ unless it moves past the bytes it read.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Machine.lean` `doAdvance`, vectors `tcp-opt-unknown-len0`, `tcp-opt-unknown-len1`

## D-029: a broken option region
- Question: a packet with broken options (unknown kind, length 0, crossing the end of the region) under `eth/ipv4/tcp`.
- Original decision (2026-10-01): in the spec the parser machine always runs and rejects on ⊥. Go skips the walk for filters that do not refer to options (demand-driven) and accepts; this was kept as a deliberate deviation (a mismatch).
- Revision (2026-10-05, owner's decision): making Go's demand-driven handling the spec would make `where tcp.dport == 80 or tcp.options.MSS.exists` reject even when the left side is true (the verdict would depend on whether options were written in the filter), so it is not adopted. Instead, when the walk reaches ⊥ inside a declared option region (a layer with a `lenRule`: ipv4's IHL, tcp's data_offset, geneve's opt_len), the layer is taken to have no options at all, and the chain continues past the declared length. An atom that reads an option is false, as for the absence in D-003 / D-027 (`not (…)` is true, `any` is false, `all` is true). Everything is dropped, including options seen partway. An invalid declared length, and a region that does not fit in the packet, still reject.
- Properties: the verdict depends only on what the atoms read, and is local. Laws such as the commutativity of `or` / `and` still hold. As a way to refuse broken options, `<layer>.options.valid` (Bool) was added (2026-10-06, `Where.optionsValid`, `Inst.optsValid`): it can be written only for a layer with a declared option region (otherwise illTyped), and is false when the layer is absent. When this atom is present, Go runs the walk even if the filter does not refer to that layer's options, and keeps the result in a slot (vectors `tcp-opts-valid*`, `ipv4-opts-valid-malformed`, `typ-opts-valid-no-region`).
- Reflected in: `Eval/Layer.lean` `extractBody`. Go: `parser_loop.go` `emitMultiStateSelfLoop` (a reject in the callback goes to the `_malformed_` landing: R4 goes back to the walk entry, the option slots become absent, and a bulk advance moves past the declared length), `skipsRegionFaultAt` (formerly `hasDeclaredOptionRegion`). The srv6 segment walk has no declared length and is not covered (it still rejects). F10 pin 257→283. Vectors `tcp-opt-malformed-*`, `ipv4-opt-malformed*`. The mismatches went to 0. The disagreement between Go and the spec on how many times an option region is dispatched (the D-026 addendum) was fixed at the same time.
- Addendum (2026-10-06, owner's decision): the "declared region" is now decided from the P4 structure and annotations only, not from protocol names. A region with a declared boundary is a walk in which a loop state of the parser ends on `is_zero()` of a counter set from the header (the options of ipv4 / tcp / geneve, the segments of srv6). A self-terminating chain (the extension headers of ipv6 / gtp) does not know its end until it has walked there, so a failure always rejects. How a failure inside the region is handled is declared on the parser with `@kunai_option_region[on_fault=skip|fail]`, with `skip` as the default (the layer gets none of that walk's aux and moves past the declared length; `.valid` reads it). `fail` rejects the packet. srv6.p4 declares `fail` (an SRH whose segments cannot be read is not a valid SRH; RFC 8754 requires at least one segment). In the current implementation `skip` can be written only for walks whose region is counted in bytes (each path out of the loop decreases the counter by the number of bytes it consumed); when the default `skip` hits any other walk, the loader fails and asks for an explicit `fail`. The decision lives in one place, Go's `vocab.ProtocolSpec.SkipsRegionFault`, and the resolver (`.valid`), codegen (the malformed landing), and the spec's vocabulary generator (`ProtoSpec.regionLoop`) refer to it. In Lean, a reject after entering a loop state while the machine runs is distinguished as `MFail.regionFault`, and only that makes `extractBody` produce "no aux" (a failure of the header itself still rejects). The annotation value is `fail` to avoid the P4 keyword `reject`. For a `fail` region, Go runs the walk even when the filter does not read the region (skipping it would miss a broken region and accept, which would make the verdict depend on how the filter is written; it costs more instructions and verifier exploration). The aux stack walk is still skipped, because the re-anchor check rejects the same failure. Only a multi-state loop whose select ends on `counter.is_zero()` and whose other branches all go back into the loop counts as a region; a single-state counter loop is currently not a region (a failure always rejects). An annotation on a parser without a region, and a duplicate annotation, are loader errors. The spec's declared length (`lenRule`) is built only from the expression that sets the counter of a region counted in bytes (the same expression Go uses for the position past the region). Among regions not counted in bytes, a walk that pushes fixed-length elements with an element-count counter (srv6) has "number of elements × element length" as its `lenRule` (see addendum 2; the same expression as Go's re-anchor). Any other walk (such as one with a field length) has no `lenRule`, and the layer ends where the machine stopped consuming. Go also moves on from where the walk ended. Vectors `srv6-segments-truncated-fails`, `typ-srv6-segments-valid`, `geneve-version-one`. Planned next: a valid SRH whose segments exceed the stack capacity (8) is to be read as far as it fits, marked as truncated, and the chain continues (as a general stack rule).
- Addendum 2 (2026-10-07, owner's decision): when a stack reaches its capacity inside a declared region, instead of P-Extract-Stack-Full (⊥), the element is skipped without being pushed (the cursor and the counter advance), and the instance is marked as truncated (`MState.truncated` → `Inst.truncated`). `all` is false on a truncated stack (the elements not seen cannot be checked); `any` and index references look only at the remaining elements. Outside a region (in a self-terminating chain) it is still ⊥. The motivation is SRHs with 9 or more segments (capacity 8), which RFC allows. This is independent of on_fault (exceeding the capacity is not a broken region). The spec therefore keeps "the loop of a declared region" (`ProtoSpec.regionLoop`, independent of the policy) separate from whether its failures are skipped (`regionSkips`). Go: the re-anchor to the header after srv6 uses last_entry as is, without rejecting it against the capacity (and without masking it), and stops at the scratch range check. `all` is false when the count from the header exceeds the capacity (`truncatedStackGuard`). F8 pin 333→332. Added after review: (1) a region counted by number of elements, such as srv6, also gets a declared length in the spec (`lenRule` = count × element length, the same expression as Go's re-anchor). Without it, the position where the walk stopped at MAX_DEPTH was taken as the next header, and Go disagreed with 10 or more segments. (2) Go's constant folding does not fold an `any` / `all` whose body is true (absent layers in D-003 and truncation in D-029 are decided at run time). (3) A stack outside a region must be able to hold every element the walk can push (1 + MAX_DEPTH), or the loader fails (a push onto a full stack should reject, but the generated code does not count, so this is guaranteed by making it unreachable). The `exts` of gtp.p4 became 9 (before, a ninth extension header made Go accept and the spec reject). (4) Updated 2026-12-14. The BPF tests set `Host.filterBytes` to `codegen.ScratchBufSize`. In `eth/ipv6/srv6/tcp` the TCP header ends at byte 498 with 26 segments and byte 514 with 27. A 512-byte limit rejects the latter. The tests also check the 30-segment vector `srv6-past-scratch-window`. (5) The exception to the loader's capacity rule is limited to stacks pushed inside a region whose count is read from the header (those whose truncation Go can detect, `AuxWalkSegmentTail`). With gtp's capacity at 9, `gtp.exts[8]` can be written, and `any` / `all` unroll 9 times. Owner-bound stacks (the addrs of ipv4 RR, the blocks of tcp SACK) do not exceed their capacity within the maximum option region length (40 bytes). Vectors `srv6-over-capacity*`. The declared length of (1) applies to the parser shape that addendum 2 of D-031 defines, not to every region counted in elements.

- Addendum 3 (2026-12-28): where a region counted in bytes starts. The `lenRule` measured it from the end of the primary header, which is right only when the parser sets the counter and enters the loop with nothing in between. With a header or a skip in between, the region starts where the walk enters the loop and holds the bytes its counter then says (`ProtoSpec.regionCounter`, `MState.regionEnd`): a parser whose declared length covers a header in front of the options decrements the counter by it, as the length expression of the wire format does. A region that ends past the packet rejects at that point. The layer length is the maximum of the consumed length and that end. ipv4, tcp and geneve have nothing in between, so none of their vectors changes. Go: `RegionByteCounter`, `emitRegionEnd`; the bulk advance, the check before the walk and the malformed landing use the same end.
- D-070 specifies how Geneve selects a direct IP payload.

## D-030: "sighting" options, and duplicates
- Question: `parse_sack` / `parse_rr` do not `extract`; they advance by the length with a lookahead, so the α of §14 has no SACK / RR view. Yet `tcp.options.SACK.blocks[0]` can be referenced.
- Current Go behavior: it records the position where the kind byte matched (prelude). When the same option appears more than once, the last one wins.
- Recommendation: place the option's view at the cursor when the lookahead key matches one of the option's kind bytes (`OptionDecl.kinds`). For duplicates, the last one wins. An owner-bound stack (blocks, addrs) takes its element count from the owner's length byte.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Machine.lean` `sightOptions`, `Eval/Where.lean` `stackEntries`, vectors `tcp-opt-sack-*`, `ipv4-rr-*`, `tcp-opt-mss-duplicate-last-wins`
- Addendum (2026-12-28): an option that several kind bytes lead to is sighted for each of them. `OptionDecl` held at most one kind, so such an option had none and was never sighted. The kinds are those the dispatch cases name; a kind that only the default sends to the state is not that option. `<proto>.options.NAME` names any aux with a kind, whether its state extracts it or not. The bundled options have one kind each, so none of their vectors changes. Go: `AuxLayout.Kinds`. The case must also lead to the option's own state (`OptionDecl.state`, Go `AuxLayout.State`): the same kind in another loop of the parser is not that option.

## D-031: the number of stack elements and out-of-range indexes
- Question: the iteration range of `any`/`all` when only 1 element was extracted for `ipv6.exts[1]`.
- Candidates: (a) the number of extracted elements (`count(stack(σ))`) / (b) the capacity
- Current Go behavior: a stack without a count source (ipv6.exts, gtp.exts) unrolls its capacity of 8, and a static index reads the bytes without looking at the count. `srv6.segments[2] != …` is true when out of range.
- Recommendation: (a). An out-of-range index is absent → the atom is false (D-027).
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Where.lean` `stackEntries` / `refView`, `Eval/Layer.lean` `evalPred` (brackets follow the same rule), vectors `ipv6-exts-index-absent`, `ipv6-exts-all`, `srv6-segments-index-absent`, `ipv6-exts-bracket-index-absent`, `gtp-exts-bracket-absent` (Go agrees after #120/#121/conformance-4)
- Addendum (2026-10-10): for a stack with a count field (srv6.segments), a dynamic index (`segments[srv6.segments_left]`) and a static index in a bracket (`srv6[segments[1].addr != …]`) did not look at the count in Go, and for an index at or above the count read and compared the following bytes (the tcp header). Fixed so that `emitDynamicIndexRead` (on the where side) and `genPredicate` (on the bracket side) guard with the count byte (`last_entry + 1`). Vectors `srv6-segments-dynamic-at-count`, `srv6-segments-dynamic-last`, `srv6-segments-bracket-index-absent`, `srv6-segments-bracket-index`.
- Addendum 2 (2026-12-28): where the count of a pushed stack comes from. In general it is the number of entries the walk pushed, and the layer ends where the walk ends (a region counted in bytes: at the region's end, D-029). The count and the layer's end come from a field of the primary header instead only for a parser that does nothing but push as many entries as that field says, which is the shape of srv6. All of these must hold:
  - The parser has three states: the entry, the loop and the state that pushes. No header has a tail or a write-back.
  - The entry state extracts the primary header, sets the counter with `pc.set((bit<N>)(hdr.<F> + K))` and nothing else, and goes to the loop or rejects. A path from the entry straight to accept is outside the shape.
  - The loop selects on `pc.is_zero()` alone: true accepts, false goes to the state that pushes.
  - That state pushes one entry, decrements the counter by the literal 1 and goes back to the loop without a condition.
  - `MAX_DEPTH` is at least the stack's capacity, so that a count above the capacity is a truncated stack (D-029) and no smaller one is cut.

  The count is then `hdr.<F> + K`, and the layer ends that many entries behind the primary header, also when it is above the capacity and `MAX_DEPTH` ends the walk early, which is the only case where the two readings differ. In this shape a `@kunai_stack_count` that names another field or addend is an error; on a stack pushed by any other parser it has no effect. For those parsers, reading the field would give a wrong count or a wrong end as soon as a path skips the loop, an arm ends it early or an entry is longer than its header.

## D-032: bracket predicates and write-back
- Question: in `ipv6[next_header == 6]/tcp` with extension headers present, does the predicate see the value before or after write-back?
- Current Go behavior: it evaluates right after the first extract, so it sees the original value (0). `where ipv6.next_header` sees the value after write-back.
- Recommendation: the value after aux-extract (after write-back), as `∀ ρ ∈ π̄. ⟨ρ, σ'⟩` in §13.4 [E-Layer-Proto-1] says. Brackets and where see the same value.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Layer.lean` `extract` (predicates are evaluated with the patches of `inst`), vector `ipv6-next-header-writeback-bracket` (goStatus mismatch)
- Addendum (2026-10-11): Go implemented write-back as a store into the packet, so with native XDP, where the filter runs on the live packet, an IPv6 frame with extension headers went out with XDP_PASS with its next_header overwritten by the inner protocol (tracing hosts write to a scratch copy, so no harm there). For an ipv6 whose entry is a range, the store was also refused by the verifier. Changed to the same overlay as Lean's patches: the value is kept in a stack slot per layer instance, and the dispatch of later layers, where, and bracket read that slot. Capture returns the wire bytes, as `evalCapture` does.
- Addendum (2026-12-20): when a runtime index names the written-back byte (`ipv6.exts[ipv6.next_header]`), Go read the index off the wire (`emitDynamicIndexRead`). On a frame with a Hop-by-Hop header the specification's index is 6 and Go's was 0, so Go read entry 0 and matched where entry 6 is absent. The index now comes from the layer's slot, like every other read of that byte. Vectors `ipv6-exts-index-writeback*`.

## D-033: an unreadable lookahead key
- Question: when the counter is 0 and the cursor is exactly at the end of the packet, the lookahead of `select(pc.is_zero(), lookahead<8>)` cannot be read. Should it accept with `(true, _)`, or is it ⊥?
- Current Go behavior: accept (`eth/vlan?/ipv4` on exactly 34 bytes of eth + ipv4).
- Recommendation: an unreadable key matches only a wildcard (the same result as lazy evaluation).
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Machine.lean` `evalKey` / `valMatches`, generated vectors `*/trunc34`

## D-034: the dispatch parent after a skipped chain
- Question: in `eth/mpls*/ipv4` with zero mpls, is the `parent_dispatch` of ipv4 eth (the preceding layer at run time) or mpls (the preceding layer statically)?
- Current Go behavior: static (mpls). mpls→ipv4 has no const and is treated as self-validating, and a filter that does not refer to options does not run the parser machine (D-029), so the version is not checked either. As a result, `eth/mpls*/ipv4/tcp` accepts a frame with ethertype 0x0806 (ARP). `eth/vlan*/ipv4/tcp` has an ethertype const on vlan→ipv4, so it rejects correctly.
- Recommendation: the preceding layer at run time (the last instance in σ). `parent_dispatch(p, σ, P)` in §13.4 is written as a function of σ, and Lean implements it that way. Go: an issue.
- Status: Approved (2026-10-01, in bulk)
- Reflected in: `Eval/Layer.lean` `dispatch`, generated vectors `quant-mpls-star-zero/flip12`, `/flip13` (Go agrees after `fix/kunai-spec-conformance-2`). Go's grandparent dispatch covers the shape "one optional layer, whose parent is not optional, followed by an unquantified layer". For consecutive optionals Go uses the dispatch against the static parent as is, and accepts the shape only when that dispatch reads the same for every possible run-time parent (the same constant at the same position from the parent's end) (`eth/qinq?/vlan?/ipv4`: the ethertype is the last 2 bytes of eth, qinq and vlan alike). Other shapes (`eth/vlan?/mpls?/ipv4`: ipv4 is self-validating under mpls, but has an ethertype under vlan) are `ErrNotImplemented` (vectors `absent-consecutive-*`).
- D-070 requires a declaration for every possible parent, including MPLS.

## D-035: arithmetic wider than 64 bits
- Question: §13.9 says computation is in Int<64> (D-015), and Lean made arithmetic with Int<128> (ipv6 src/dst) illTyped. Go computes `+` `-` in 128 bits (two 64-bit halves with carry and borrow) and also compares in 128 bits. `*` was removed in dsl-types §9.1 (bit slices replace it), and `/` `%` bitwise and shift have no codegen (`ErrNotImplemented`).
- Recommendation: make Go's implemented range the spec. When an operand is wider than 64 bits, `+` `-` are `mod 2^w` (w = the maximum width, in practice 128) and every other operator is illTyped. Comparisons compare values whatever the width. Constants are fit-checked against the context width (128). On the Go side the resolver makes `*` and the like a type error (not ErrNotImplemented).
- Status: Approved (2026-10-02)
- Reflected in: `Eval/Where.lean` `wideArithWidth` / `binop (w := …)`, `Eval/Check.lean` `checkArith`, vectors `arith-128-*`, `typ-arith-128-mul`, `typ-arith-128-band`; Go `resolve/typing.go` `checkArithExpr`
- Addendum (2026-10-03): Go now implements mixed widths too (`ipv6.src + tcp.dport`, `ipv6.src == tcp.dport * 2`). A subexpression of 64 bits or less is computed in the 64-bit pipeline and zero-extended. A literal inside such a subexpression is fit-checked against the subexpression's width (`ipv6.src == tcp.dport * 70000` is a type error). D-009 (a literal takes the width of its neighbouring operand) is also applied to Go's 64-bit path: the resolver fit-checks against the neighbour's width for each binop (`ipv4.ttl + 300 == tcp.dport` is a type error), and codegen reads a negative literal as two's complement in the neighbour's width (`tcp.dport + -1` adds 0xffff). Still not implemented in Go: slices of 65 to 127 bits (a 128-bit expression on the right of `±` is #143; on both sides (`(a + b) - (c + d)`) it was implemented on 2026-10-06: the left result is saved above the reserved slots while the right side is computed. Only this form uses an extra slot, so the nesting limit of other expressions does not change. Vectors `arith-128-wide-right*`, `arith-128-wide-both*`) (vectors `arith-128-mixed-width-*`, `arith-128-const-binop`, `typ-arith-128-narrow-fit*`, `typ-literal-fit-arith-sibling`, `where-negative-literal-sibling`).

## D-036: the meaning of `in @set`
- Question: inside the filter, `field in @name` only extracts the key; the host does the membership lookup after the filter and ANDs it into the verdict (`emitPktSetLookups` in `internal/program`). Lean made it illTyped in Phase 2.
- Current Go behavior: `ErrNotImplemented` on hosts without SetSlots; a type error for an undeclared set; the key width must equal the field width; rejected on quantified layers and alternation members (because some paths would not write the key).
- Recommendation: give the Host its declared sets (name, key width, elements), and define `in @name` as "if declared, whether the field's value is among the elements; if undeclared, illTyped". The key width must equal the load window the filter reads for the field (the smallest of 1/2/4/8 bytes that covers the bit range, 16 for Int<128>; the 4-bit `ihl` is bit<8>, the 8-bit `traffic_class` starting at bit 4 is bit<16>). Quantified layers and alternation members are not allowed. The same set may appear only once in a filter (the host has one key per set and looks up once; Go codegen refuses a second write to the same key slot, while a different field of a composite key has a different slot and can be written). When the referenced keys are laid out in chain order, each aligned to its own width (at most 8), they must fit in the host's 16-byte key buffer (all of these are illTyped; in Go they are ordinary resolver / codegen errors). The set declarations themselves (duplicates, element ranges) are the host's concern, and the spec does not look at them. Only scalar sets are covered; composite keys (several fields, with the host zero-filling unwritten fields) are outside the spec. The spec covers the end-to-end verdict (filter ∧ lookup). Among the vectors with sets, the Go runner checks the accepts on the kernel (the filter alone also accepts), and only compiles the rejects, since they may come from the lookup. Addendum (2026-10-11): the runner reads back the key the filter wrote to the key area, looks it up in the vector's members, and ANDs that with the filter's verdict. Reject vectors are checked on the kernel too (vectors `pred-inset-ipv6*`, `pred-inset-two-sets*`, `pred-inset-unused-set`, `pred-inset-window-miss`).
- Status: Approved (2026-10-02)
- Reflected in: `Host.lean` `SetDecl` / `Host.sets`, `Eval/Layer.lean` `evalPred`, `Eval/Check.lean` `checkPred` / `checkProtoLayer`, vectors `pred-inset-*`, `typ-pred-inset-*`, `syn-pred-inset`; Go `dsltest` `specSetSlots`; Go `emitInSetPredicate` reads a constant index into variable-length entries (`ipv6[exts[1].next_header in @nh]`) through the walk (2026-10-11, vectors `pred-inset-exts-*`, `typ-pred-inset-exts-width`)
- Addendum (2026-10-16, owner's decision): three points of the key width rule are settled. (1) `[0:128]`, which covers a whole Int<128> field, is the same as the field, and the key is 16 bytes. A slice of 65 to 127 bits has no key type that can be declared, so it is illTyped (a resolver type error in Go). The old `keyBytes` treated `[0:128]` as bit<64>. (2) A byte-aligned field whose width is not 1/2/4/8 bytes (the 24-bit `vxlan.vni` / `geneve.vni`, the 48-bit `eth.src` / `eth.dst`) also uses as its key the smallest load window that covers it (4 / 8 bytes), and the value is the field's number zero-extended. The old `keyBytes` required bit<24> / bit<48>, which no `set create` type provided. `set add` also accepts `aa:bb:cc:dd:ee:ff` for a u64 field. In Go, 3- to 7-byte aux fields (only `_opts` of the ipv6 ext) and windows that extend past the header's fixed length return `ErrNotImplemented`. (3) A slice of a field that does not start on a byte boundary (`ipv6[traffic_class[0:4]]`, `ipv4[ihl[2:4]]`) stays well-typed in the spec; Go gives `ErrNotImplemented` (as for `==`).
- Reflected in (addendum): `Eval/Check.lean` `keyBytes` / `checkPred`, vectors `pred-inset-vxlan-vni*`, `pred-inset-geneve-vni`, `pred-inset-mac-*`, `typ-pred-inset-vni-width`, `typ-pred-inset-mac-width`, `pred-inset-ipv6-full-slice*`, `typ-pred-inset-slice-96`, `typ-pred-inset-slice-72-unaligned`, `pred-inset-subbyte-field-slice`, `pred-inset-ihl-slice`; Go `resolve/predicate.go`, `codegen/predicate.go` `emitInSetPredicate` / `field128RawOffset`, `internal/setmap/ops.go` `parseKeyValue`; `dsl-types.md` §13.7, the set section of `dsl-usage.md` (#239, #241)
- Addendum (2026-10-16, owner's decision): (3) above is implemented in Go. A slice of a primary field that does not start on a byte boundary is read through the smallest window covering the bit range on the header, `[bitOff+lo, bitOff+hi)`, with the field's bit position added, and extracted with a shift and a mask (`codegen` `sliceBits`). The window starts at the field's byte floor and, unlike a byte-aligned field, is not aligned to the end of the field. The key width equals `keyBytes`: `traffic_class[0:4]` is 1 byte, and DSCP, `traffic_class[0:6]`, is 2 bytes. Usable in bracket comparisons, `in [..]` and `in @set`, and in where comparisons and arithmetic. Aux fields that do not start on a byte boundary (`rsv` / `ingress_port` of the geneve OVN option) remain unimplemented even when read without a slice.
- Reflected in (addendum): vectors `pred-inset-subbyte-field-slice` / `pred-inset-ihl-slice` changed to ok, and `pred-ipv6-dscp*`, `where-ipv6-dscp*`, `where-ipv6-ecn`, `where-ipv6-flow-label-slice`, `pred-inset-dscp`, `typ-pred-inset-dscp-width` added; `tc` / `flowLabel` in `ipv6` of `Packets.lean`; Go `codegen.go` `fieldIntraByteBit` / `sliceBits` and the slice helpers, the snaplen estimate in `capture.go`; `dsl-types.md` §3.4 and §8.8, `dsl-usage.md`
- Addendum (2026-10-17, owner's decision): aux fields that do not start on a byte boundary, and aux fields narrower than 1 byte, are implemented in Go. These are `rsv` (bit 32 of the option, 1 bit) and `ingress_port` (bits 33 to 48) of the geneve OVN option. As for primary fields, they are read through the smallest window that covers the bit range starting at the field's byte floor, and extracted with a shift and a mask. Slices also count from this byte floor. The three ways of reading (a constant offset, the option position the parser recorded, and a run-time index) use the same window (`codegen` `auxFieldWindow`). The window must fit inside the entry; a form that extends past it is `ErrNotImplemented`, because the walk checked only the bytes of the entry, and what lies beyond may be outside the packet. No field of the bundled vocabulary falls under this. The path that compares with a network literal and the 128-bit path still require byte alignment. The spec's `loadRefOn` has read in bits from the start, so the only Lean change is added vectors.
- Reflected in (addendum): vectors `geneve-opt-ovn-ingress*`, `geneve-opt-ovn-rsv*`, `bracket-geneve-ovn-*` added; Go `codegen.go` `auxFieldWindow` / `bareSubByteField`, `where.go` `dynamicOffsetAuxEntryOff`, the snaplen estimate in `capture.go`; the annotations of `geneve.p4`, `dsl-types.md` §8.8, `dsl-usage.md`
- Addendum (2026-12-19): Go now reads byte-aligned 3-, 5-, 6- and 7-byte fields as integers. No LDX has these widths, and the covering 4- or 8-byte window leaves the packet when the field ends its header or entry. Go therefore reads only the field's bytes. It bounds-checks the field's range once and combines two loads, one at the field's start and one ending on its last byte (2+1, 4+1, 4+2; a 7-byte field uses 4+4 with the fourth byte shared). The same read serves a primary field, a gated aux, a stack entry (static index, runtime index, or behind variable-length entries), and an option the walk locates (`codegen` `emitScalarFieldLoad` / `fieldLoadChunks` / `emitFieldValue`). Bracket comparisons, `in [...]`, and `where` comparisons and arithmetic work on these fields. A 48-bit field without a slice is still compared as a MAC address in a bracket comparison and in `in [...]` (`emitMACPredicate` / `emitInAddrList`). At that width the two loads serve `where` comparisons and arithmetic, `any` / `all`, a runtime index, and `in @set`. For `in @set`, the 3- to 7-byte aux fields and the primary fields whose window passes the fixed header, which point (2) of the 2026-10-16 addendum left as `ErrNotImplemented`, are read in the field's bytes and zero-extended to a 4- or 8-byte key. A primary field whose window fits in the header (`vxlan.vni`, `eth.dst`) still takes one load. A field off a byte boundary whose window passes its entry (`erspan.v2.index`, D-044) is unchanged. The specification's `loadRefOn` and `keyBytes` are unchanged; the only Lean change is the added vectors. The bundled vocabulary has no 5- or 7-byte field, so Go tests those two widths with a test vocabulary (`dsltest` `TestMultiChunk*`).
- Reflected in (addendum): vectors `pfcp-node-seq`, `pfcp-sess-seq`, `arp-where-tha-int`, `nsh-where-spi` changed to ok, and `vxlan-pred-vni*`, `vxlan-where-vni-*`, `geneve-pred-vni*`, `nsh-pred-spi*`, `nsh-where-spi-le`, `pfcp-pred-*-seq*`, `pfcp-where-seq-or-*`, `pfcp-where-not-node-seq*`, `pfcp-where-sess-seq-ne-absent`, `rarp-where-tha-int*`, `eth-where-src-*`, `eth-where-dst-negative*`, `ipv6-where-src-plus-mac*`, `pred-inset-ipv6-exts-opts*`, `ipv6-exts-walked-opts*` added; Go `codegen.go` `emitScalarFieldLoad` / `fieldLoadChunks` / `emitFieldValue` / `emitFieldEnd`, `predicate.go` `emitIntPredicate` / `emitInPredicate` / `inSetKey`, `where.go` `emitDynamicAuxEnd`; `dsl-types.md` §3.2 / §8.8 / §9
- Addendum (2026-12-20): a byte-aligned 3-, 5-, 6- or 7-byte slice is now read in the slice's own bytes with the same two loads when the covering 4- or 8-byte window does not fit in the field (`vxlan.vni[0:24]`, `ipv6.exts[i]._opts[0:48]`) (`applySliceToOffset`). Before, the window passed the field, and `_opts[0:48]` read 2 bytes past its 8-byte entry. On a frame ending with the entry the specification accepts and Go rejected, and for a walked entry the verifier refused the load on PTR_TO_PACKET. A window that fits in its field (`ipv6.dst[80:128]`) and a slice off byte boundaries (`eth.src[4:36]`) are read as before. A slice under `in @set` is read in the slice's bytes and zero-extended to a 4- or 8-byte key.
- Reflected in (2026-12-20 addendum): vectors `ipv6-exts-opts-slice*`, `ipv6-exts-walked-opts-slice*`, `ipv6-exts-bracket-walked-opts-slice*`, `pred-inset-ipv6-exts-opts-slice`, `vxlan-pred-vni-slice*`; Go `codegen.go` `applySliceToOffset` / `alignedFieldBytes`, `predicate.go` `inSetKey.sizeKey`, `dsltest` `TestMultiChunk*`
- Addendum (2026-12-23): the 2026-12-20 read now covers a slice whose ends are off byte boundaries too. A slice covering 3, 5, 6 or 7 bytes of a field too narrow for the rounded window (`ipv6.exts[i]._opts[0:44]`, `eth.src[4:36]`, `eth.src[12:44]`) is read in those bytes with the two loads, then shifted and masked (`emitFieldValue`). Before, its 8-byte window passed the field: on a frame ending with the field the specification accepts and Go rejected, and for a walked entry the verifier refused the load on PTR_TO_PACKET. The aux entry bound check applies to every window (`auxFieldWindow`). The specification is unchanged; the only Lean change is added vectors.
- Reflected in (2026-12-23 addendum): vectors `ipv6-exts-opts-unaligned-slice-frame-end`, `ipv6-exts-opts-unaligned-slice-second`, `where-eth-src-unaligned-slice-frame-end`; Go `codegen.go` `applySliceToOffset` / `auxFieldWindow` / `emitFieldValue`, `internal/program` XDP-native load test

## D-037: the self edge of a repeated layer
- Question: the second and later instances of `{n,m}` (m > 1), `*` and `+` dispatch with their own protocol as the parent. `check` does not include the protocol itself in `possibleParents`, so it does not look at the self edge: `srv6{0,2}` passes statically, and at run time the second instance falls to the probe of D-017 (routing_type == 4) (when the low byte of tcp's sport is 4, it is taken as a second srv6 and rejected). `gre{0,2}` becomes illTyped only after one gre has matched, which violates "illTyped does not depend on the packet".
- Current Go behavior: codegen gives `ErrNotImplemented` with `chained X has no self-dispatch const`.
- Recommendation: a layer that can extract a second header (`*`, `+`, `{n,}`, `{n,m}` with m > 1; decided by the form of the quantifier, independent of the value of `MAX_DEPTH`) requires a declared self edge, and is illTyped without one. The self-validation probe is not used to link the chain. Go gives the same type error in the resolver (`checkChainShape`). `?` / `{0,1}` need no self edge.
- Note: the iteration limit of `*` / `+` is `<PROTO>_MAX_DEPTH`. For ipv6 this constant doubles as the limit of the extension header walk (4) and does not mean nesting depth. Separate them when repetition of variable-length layers is implemented.
- Addendum (2026-10-11): `*` / `+` / `{n,}` and `{n,m>4}` of variable-length layers are implemented in Go. The method unrolls one parser machine per instance (`genStaticMachineChain`), and an open bound is replaced by `<PROTO>_MAX_DEPTH` instances (the default 8 for ipv4, 4 for ipv6), as in Lean's `evalProtoLayer`. MAX_DEPTH stays a single constant that serves as both the walk depth and the chain depth (separating them needs a new vocabulary constant and a spec change, so it will be handled as a new decision when another protocol needs different values). The implementation limit is 8 instances; an explicit `{n,m}` or a MAX_DEPTH above that is ErrNotImplemented (Lean is well-typed up to `chainCap` 32, so a vector such as `ipv4{1,9}` needs `goStatus := .notImplemented`). A `{n,}` whose n exceeds MAX_DEPTH is illTyped in Lean's `iterate` by running out of fuel; to match, Go makes it a resolver type error too (vector `typ-quant-open-min-above-depth`).
- Status: Approved (2026-10-03)
- Reflected in: `Eval/Check.lean` `checkProtoShape`, vectors `typ-repeat-no-self-edge`, `typ-repeat-no-self-edge-star`, `quant-machine-plus-*`, `quant-machine-open-*`, `quant-machine-star-*`, `quant-machine-ipv6-*`, `cap-headers-machine-plus`, `bracket-opts-valid-plus`; Go `resolve/resolve.go` `checkChainShape`, `codegen/chain.go` `machineChainBounds`

## D-038: integer literals wider than 64 bits
- Question: §11.2 / dsl-types §4.1 gave the range of integer literals as [−2⁶³, 2⁶⁴), but Lean's `Arith.const` holds any `Int` and accepted constants of 2⁶⁴ or more in an `Int<128>` context. Go's lexer cannot read literals wider than 64 bits. Yet there are cases where you want to add a 128-bit constant, as in `ipv6.src + 2^64`.
- Decision (owner's decision, 2026-10-07): a bare integer literal stays in [−2⁶³, 2⁶⁴) (also in an `Int<128>` context; beyond that it is illTyped). Write 2⁶⁴ or more as the typed literal `int<128>(n)` (decimal, [0, 2¹²⁸)). `int<128>(n)` takes no width from its context; it is always `Int<128>`, and can also hold small values. Arithmetic that includes it is computed in 128 bits (D-035, `+` `-` only). It can be written only inside where expressions, not as the value of a bracket predicate.
- Reflected in: `Syntax.lean` `Arith.wide`, `Eval/Core.lean` `narrowInt` (64-bit range) / `wideLit`, `Eval/Where.lean` `arithWidth` / `evalArith`, `Eval/Check.lean` `checkArith`, `Print.lean`, `Json.lean`, vectors `arith-128-wide-lit*`, `tcp-opt-mss-wide`, `typ-arith-128-wide-mul`, `typ-arith-128-plain-too-wide`; Go lexer `TokWide`, `ast/ir.ArithExpr.Wide` / `ConstHi`; the resolver and codegen treat `int<128>(n)` as an Int<128> operand

## D-039: the length of `capture headers`
- Question: §13.6 defined `capture headers` as up to the cursor at the end of the chain (`π_now`). Go's `captureLength` takes as `MaxCapLen` a constant decided at compile time from the shape of the chain (the fixed header length of each layer, the upper count for a quantifier, the largest member for an alternation), and the host captures `min(pkt_len, MaxCapLen)`. For `eth/ipv6/tcp capture headers` on a frame with an 8-byte Hop-by-Hop header, the spec gives 82 bytes and Go 74 bytes, and the same difference appears with IPv4 options and TCP options (found in the review of #180).
- Candidates: (a) make Go follow the cursor (the filter saves the cursor at the end of the chain in a slot and returns it on accept, and the three hosts, xdp native / tracing / gated, clamp caplen; the ringbuf reserve needs a constant, so for chains with variable-length layers it widens to the host default of 1500) / (b) make the spec follow Go's static upper bound.
- Decision (owner's decision, 2026-10-11): (b). The length reaches the host as the constant of the ringbuf reserve (the same constraint on the same path as the D-020 addendum), and dsl-usage / dsl-grammar were always written to mean a sum of fixed headers. If you want the options and extension headers too, use `headers+N` or `capture all`. `capture <layer>` stays as in D-020 (the spec uses the instance's range, Go the static upper bound).
- Reflected in: `Eval/Where.lean` `maxInstances` / `headersBound` / `evalCapture`, vectors `cap-headers-ipv4-options`, `cap-headers-tcp-options`, `cap-headers-quant-opt`, `cap-headers-quant-range`, `cap-headers-quant-plus`, `cap-headers-quant-open`, `cap-headers-quant-plus-clamped`, `cap-headers-alt-ipv6`, `cap-headers-alt-ipv4`, `cap-headers-plus-ipv4-options`, `cap-headers-ipv6-ext`, `cap-headers-plus-ipv6-ext`, `cap-headers-srv6`, `cap-headers-vxlan`; the Go runner (`pkg/kunai/dsltest/spec_capture_test.go`) compares `min(MaxCapLen, |P|)` with Lean's maximum end for vectors with only `headers` / `absolute` clauses; `dsl-types.md` §13.6, the capture section of `dsl-usage.md`, `spec/lean/README.md`

## D-040: the PFCP vocabulary
- Question: add PFCP (3GPP TS 29.244 §7.2.2, UDP 8805), header only. The S flag changes the shape of the second half of the header (node form / session form). Should IEs be parsed?
- Decision: the fixed 4 bytes (`version`, `spare`, `fo`, `mp`, `s`, `msg_type`, `length`) are the primary, and the second half is two aux gated by s: s = 0 is `node` (`seq` 24 bits + spare), s = 1 is `sess` (`seid` 64 bits, `seq` 24 bits, `priority` 4 bits + spare). The two aux are mutually exclusive, and a comparison on an absent aux is false, as in D-003 / D-027. s decides the shape of the second half, so if the second half does not fit in the packet, it rejects (with s = 1 it rejects even at a length that would be enough for the node form). Dispatch is only `udp.dport == 8805` (a response's destination port is the requester's source port, and TS 29.244 does not fix it to 8805; the same treatment as GTP-U).
- Left out: the walk of IEs (a TLV sequence). pfcp is a terminal layer with no edge to a child layer. An IE type is 16 bits, and the lookahead that p4lite's TLV walk can use as a select key is 8/16/24 bits, but an IE length is 16 bits and the lookahead of `pkt.advance` can take only a 1-byte slice, so a walk that skips IEs by length cannot be written.
- Current Go behavior: all vectors compile. The 3-byte aux fields (`pfcp.node.seq`, `pfcp.sess.seq`) are read in the field's own bytes, as the 2026-12-19 addendum to D-036 describes.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/pfcp.p4`, vectors `pfcp-*` in `Vectors/Protocols.lean`

## D-041: the SCTP vocabulary
- Question: how much of the SCTP (RFC 9260) common header and chunk header to represent.
- Decision: the 12-byte common header (`sport`, `dport`, `vtag`, `checksum`) is the primary, and the header of the first chunk (`type`, `flags`, `length`) is an aux `chunk` that is always extracted. RFC 9260 §3 requires at least one chunk, so a packet that ends after the common header is rejected (vector `sctp-no-chunk`). Dispatch is `ipv4.protocol` / `ipv6.next_header` / `srv6.next_header` == 132 (the same parents as tcp / udp).
- Left out: the second and later chunks, and the contents of chunks (the TSN of DATA, the initiate tag of INIT and so on). A chunk is skipped by its 16-bit length rounded up to a multiple of 4, but the only lengths p4lite's `pkt.advance` can read are a 1-byte field or a 1-byte slice of a lookahead, and the rounding cannot be written either. sctp is a terminal layer.
- Current Go behavior: every vector compiles (Runner.Match needs root, so it runs in CI).
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/sctp.p4`, vectors `sctp-*`

## D-042: the ARP vocabulary
- Question: ARP (RFC 826) carries the lengths of the hardware / protocol addresses in its own header. When only the Ethernet / IPv4 form (28 bytes) is represented, what should be checked?
- Decision: the fixed 28 bytes of `htype`, `ptype`, `hlen`, `plen`, `oper`, `sha` (48 bits), `spa`, `tha` (48 bits), `tpa`. The start state rejects anything other than `(hlen, plen) == (6, 4)`. Only these two decide where the fields are, so `htype` (Ethernet = 1 and IEEE 802 = 6 have the same shape) and `ptype` are not checked. To limit a filter to ARP for IPv4, write `arp[ptype == 0x0800]`. Dispatch is ethertype 0x0806 from eth / vlan / qinq.
- Consequence: the default of the start state's select is reject, so arp is self-validating like ipv4 and can be written after a parent without an edge (`eth/mpls/arp` is well-typed and accepts when the label is followed by hlen 6 / plen 4, vector `arp-under-mpls-selfvalidating`). With a parent constant, `eth/arp?` rejects rather than skips when the lengths differ (D-017 (c), vector `arp-opt-broken`).
- Left out: ARP with address lengths other than 6 / 4 (such as ATM ARP for IPv6), and RARP (ethertype 0x8035; D-049 makes it a separate protocol, `rarp`). Also checking `ptype == 0x0800` was not adopted, because Go's codegen cannot use a field wider than 1 byte as a select key of the parser (`select key arp_h.ptype straddles byte boundary`). It is not needed for the layout to be correct, so nothing is lost.
- Current Go behavior: all vectors compile. The 48-bit `sha` / `tha` compare with MAC literals, and also with integers and other fields, and take part in arithmetic (the 2026-12-19 addendum to D-036).
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/arp.p4`, vectors `arp-*`
- D-070 makes `mpls/arp` ill-typed. The child still validates its header under declared parents.

## D-043: the NSH vocabulary
- Question: NSH (RFC 8300) has context headers whose shape depends on the MD type (type 1 is a fixed 16 bytes, type 2 is variable-length TLVs). How much to represent?
- Decision: the 8 bytes of the base header and the service path header (`version`, `o`, `u1`, `ttl`, `length`, `u2`, `md_type`, `next_proto`, `spi`, `si`) are the primary. `md_type == 1` extracts the 16-byte context as an aux `md1` (`ctx1` to `ctx4`), and `md_type == 2` skips `length` (the length of the whole NSH in 4-byte units) minus 8 bytes. Other MD types are rejected. `length < 2` is rejected (vector `nsh-md2-length-below-2`). Dispatch is 0x894F as the ethertype from eth / vlan / qinq and as the protocol_type of gre. The children by `next_proto` are ipv4 (1), ipv6 (2), eth (3) and mpls (5) (the constants are in the children's .p4 files).
- Consequence: the default of the start state's select is reject, so nsh is self-validating (`requires md_type ∈ {1, 2}`). With a parent constant, `eth/nsh?` rejects rather than skips on an invalid MD type (D-017 (c)).
- Left out: the contents of MD type 2 TLVs. A TLV's length is the low 7 bits of its fourth byte (in bytes, with the value padded to a multiple of 4), and p4lite's lookahead-based advance / counter decrement uses a byte only as it is (or shifted), so masking the U bit and rounding up to a multiple of 4 cannot be written, and the TLVs cannot be walked one by one. Packets of MD type 1 with `length != 6` are not checked either (the 16-byte context is read and the chain moves on). next_proto 4 (NSH in NSH) and 6 to 8 (experimental) have no edge to a child protocol.
- Current Go behavior: all vectors compile. The 24-bit `spi` reads as is in a bracket and in `where` (the 2026-12-19 addendum to D-036).
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/nsh.p4` and `KUNAI_*_NSH_NEXT_PROTO` in `eth.p4` / `ipv4.p4` / `ipv6.p4` / `mpls.p4`, vectors `nsh-*`
- D-070 retains the MD type check on declared edges. It cannot authorize another parent.
- See D-072 for `geneve/nsh` and `nsh/nsh`.

## D-044: the ERSPAN vocabulary
- Question: should ERSPAN type II and type III (over GRE) be one protocol or two? How should the platform-specific subheader of type III (the O bit) be handled?
- Decision: one protocol, `erspan`. The first 4 bytes (`version`, `vlan`, `cos`, `en`, `t`, `session_id`) are in the same position in both, so they are the primary, and `version` selects the second half: 1 (type II) is the aux `v2` (`reserved`, `index`), 2 (type III) is the aux `v3` (`timestamp`, `sgt`, `p`, `ft`, `hw_id`, `d`, `gra`, `o`). Other versions are rejected. Dispatch is the gre protocol_type 0x88BE (type II) and 0x22EB of `_ALT_TYPE3` (type III), and in addition requires the GRE sequence-number bit. Type III allows only an Ethernet payload with FT = 0. The child is `eth` (`KUNAI_ETH_ERSPAN_NO_CHECK`). The `en` of type II is BSO in type III, and the same bit is read under the same name.
- Consequence: the GRE sequence-number bit distinguishes type I and type II, which share protocol type 0x88BE, in the packet. What decides the layout is the version, not the GRE protocol type: version 2 on 0x88BE is read as type III (vector `erspan-version-over-gre-type`). The default of the start state is reject, so erspan is self-validating (`requires version ∈ {1, 2}`).
- Left out: the contents of the type III platform-specific subheader. When O = 1, `pkt.advance(64)` skips its 8 bytes without extracting them. The subheader lies beyond the O bit of v3, two selects from the entry state, which the loader did not support when this was decided. Type I (no ERSPAN header, GRE 0x88BE without the sequence-number bit) and type III payloads with FT other than 0 are not represented either.
- Current Go behavior: expressions that read `v2.index` (20 bits from bit 12) are `ErrNotImplemented` ("read through bytes [1,5), past its 4-byte entry", the "aux field whose window extends past the entry" of the D-036 addendum). The other fields and the skip with O = 1 compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/erspan.p4`, `KUNAI_ETH_ERSPAN_NO_CHECK` in `eth.p4`, vectors `erspan*` (`erspan2-index` is goStatus notImplemented)

## D-045: the IGMP vocabulary
- Question: IGMP v2 (RFC 2236) and IGMP v3 (RFC 9776) share a layout for the first 8 bytes, but in a v3 report the last 4 bytes have a different meaning, and a v3 query has the same type as a v2 query, with an extension after it. What should be represented?
- Decision: only the common 8 bytes (`type`, `max_resp_code`, `checksum`, `group`) form the primary header. In a v3 report (type 0x22), `max_resp_code` holds the Flags from RFC 9776 section 4.2.3, and `group` holds Reserved (16) + Number of Group Records (16). Dispatch is `ipv4.protocol == 2`. Group records are not extracted.
- Consequence: a v3 report with 0 records is accepted as the common header, with or without padding (vectors `igmp-v3-report-no-records`, `igmp-v3-report-no-records-padding`). Padding is not exposed as records.
- Left out: the v3 query extension (S, QRV, QQIC, number of sources, source list) and the group records of a v3 report. A v3 query has the same type, 0x11, as a v2 query; the only difference is the IP payload length (12 bytes or more), which the parser's select cannot see. The group-record count is 16 bits, and the loader took only a 1-byte mask of the primary as an aux gate when this was decided, so it could not correctly decide whether any records exist. A v1 (RFC 1112) type 0x12 reads as the same 8 bytes as v2.
- Current Go behavior: all vectors compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/igmp.p4`, vectors `igmp-*`

## D-046: the AH vocabulary
- Question: AH (RFC 4302, IP protocol 51) does not encrypt, so the header after it can be read as it is. The length of the ICV depends on the algorithm. What should be read, and how far should the chain continue?
- Decision: the fixed 12 bytes (`next_header`, `payload_len`, `reserved`, `spi`, `seq`) are the primary. `payload_len` is the length of the whole AH in 4-byte units minus 2 (RFC 4302 §2.2), so the ICV and its padding after the fixed part are `(payload_len - 1) * 4` bytes, and the parser's second state skips them. Structurally, `payload_len == 1` (12 bytes with a 0-byte ICV, though RFC 8221 §6 deprecates NULL authentication) and odd `payload_len` under IPv6 (4-byte units without enforcing RFC 4302 §2.2's 8-octet IPv6 alignment rule, vector `ah-ipv6-odd-payload-len`) are accepted. `payload_len == 4` is 24 bytes with a 96-bit ICV. `payload_len == 0` is shorter than the fixed part and is rejected (vector `ah-payload-len-0-reject`). Dispatch is `ipv4.protocol` / `ipv6.next_header` / `srv6.next_header` == 51. The children by `next_header` are tcp (6), udp (17), sctp (132), esp (50), icmp (1), icmp6 (58), igmp (2), gre (47), pim (103), vrrp (112), and for tunnel mode ipv4 (4) and ipv6 (41) (the constants are in the children's .p4 files).
- Consequence: if the ICV does not fit in the packet or the 512-byte scratch window, it rejects (vectors `ah-truncated-icv`, `ah-past-scratch-window`). If `payload_len` is shorter than the actual ICV, the next layer is read from inside the ICV (vectors `ah-payload-len-short-of-icv`, `ah-payload-len-short-of-icv-miss`). The layer is variable-length but its parents have constants, so `ipv4/ah?/tcp` and `ipv6/ah?/tcp` can be written, and a matching parent with `payload_len == 0` rejects rather than skips (D-017 (c), vectors `ah-opt-absent`, `ah-opt-present`, `ah-opt-broken`, `ah-ipv6-opt-present`, `ah-ipv6-opt-absent`). Under IPv6, the dispatch comes after the write-back of the extension headers in front of AH (vector `ah-ipv6-hbh-tcp`). Per D-039, `capture headers` counts only the fixed 12 bytes and not the ICV.
- Left out: the contents of the ICV (not extracted). AH directly after AH (there is no `KUNAI_AH_AH_NEXT_HEADER`, so `ah/ah` is illTyped, vector `typ-ah-ah-no-edge`). Extension headers that follow AH under IPv6 (such as Destination Options, vector `ah-ipv6-post-ext-reject`) are not read either, because the extension header walk of ipv6 runs only inside the ipv6 layer.
- Current Go behavior: all vectors compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/ah.p4` and `KUNAI_*_AH_NEXT_HEADER` in `tcp.p4` / `udp.p4` / `sctp.p4` / `esp.p4` / `icmp.p4` / `icmp6.p4` / `igmp.p4` / `gre.p4` / `ipv4.p4` / `ipv6.p4` / `pim.p4` / `vrrp.p4`, vectors `ah-*`, `typ-ah-ah-no-edge`

## D-047: the PIM vocabulary
- Question: every PIM version 2 message (RFC 7761, IP protocol 103) starts with the same 4 bytes, and what follows has a different shape for each type. What should be represented?
- Decision: only the common 4 bytes (`version`, `type`, `reserved`, `checksum`) are the primary. Dispatch is `ipv4.protocol` / `ipv6.next_header` / `srv6.next_header` / `ah.next_header` == 103. `version` is not checked (vector `pim-version-not-validated`). To limit a filter to version 2, write `pim[version == 2]`.
- Left out: the message body (the options of Hello, the group and source lists of Join/Prune, the packet a Register carries and so on). The body is built from encoded addresses whose length depends on the address family, and cannot be written as a fixed header. The chain does not continue into the IP packet inside a Register (type 1) either, so pim is a terminal layer.
- Current Go behavior: all vectors compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/pim.p4`, vectors `pim-*`

## D-048: the VRRP and CARP vocabulary
- Question: IP protocol 112 is used by VRRPv2 (RFC 3768), VRRPv3 (RFC 9568) and CARP. The field boundaries of the first 8 bytes are the same except in bytes 4 and 5. Can one header represent all three?
- Decision: one protocol, `vrrp`, with the 8 bytes (`version`, `type`, `vrid`, `priority`, `count`, `adver_int`, `checksum`) as the primary. Bytes 4 and 5 are split differently by protocol and version, so they stay one 16-bit field, `adver_int`, and are read through slices. In VRRPv3, `adver_int[0:4]` is rsvd and `adver_int[4:16]` is the 12-bit Max Advertise Interval; because receivers must ignore rsvd (RFC 9568 §5.2.6), read `adver_int[4:16]` for the interval (vectors `vrrp-v3-max-adver-int`, `vrrp-v3-rsvd-nonzero`). In VRRPv2, `adver_int[0:8]` is the Auth Type and `adver_int[8:16]` is the 8-bit Advertisement Interval; when the Auth Type is 0, `adver_int` can also be read as it is. For OpenBSD CARP, vhid is read as `vrid`, advskew as `priority`, authlen as `count`, demotion as `adver_int[0:8]`, and advbase as `adver_int[8:16]` (vector `vrrp-carp-demotion`). Dispatch is `ipv4.protocol` / `ipv6.next_header` / `ah.next_header` == 112.
- Consequence: `version` is not checked, so all three are present as `vrrp`. VRRPv2 and OpenBSD CARP both start with byte 0x21 (version 2, type 1) and cannot be told apart from the header. In a VRRPv2 packet with nonzero Auth Type or a VRRPv3 packet with nonzero rsvd, the whole `adver_int` is not the interval (vectors `vrrp-v2-auth-type-whole-field-miss`, `vrrp-v3-rsvd-nonzero-whole-miss`).
- Left out: the list of virtual IP addresses (`count` entries, 4 bytes for IPv4 and 16 bytes for IPv6), the authentication data of VRRPv2, and the counter and digest of CARP. The header ends after 8 bytes, and vrrp is a terminal layer.
- Current Go behavior: all vectors compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/vrrp.p4`, vectors `vrrp-*`

## D-049: the RARP vocabulary
- Question: RARP (RFC 903, ethertype 0x8035) uses the packet layout of ARP under another ethertype. D-042 left RARP out of `arp`. Should `arp` get the ethertype, or should RARP be a separate protocol?
- Decision: a separate protocol, `rarp`. The header is the same 28 bytes as `arp` (`htype`, `ptype`, `hlen`, `plen`, `oper`, `sha`, `spa`, `tha`, `tpa`), and the start state rejects anything other than `(hlen, plen) == (6, 4)`. Dispatch is ethertype 0x8035 from eth / vlan / qinq. `oper` (3 = request reverse, 4 = reply reverse) is not checked (vector `rarp-oper-not-validated`). Adding 0x8035 to `arp` with `_ALT_` was not adopted, because a filter written as `arp` would then also match RARP.
- Consequence: like `arp`, it is self-validating and can be written after a parent without an edge (vector `rarp-under-mpls-selfvalidating`). In that position `arp` and `rarp` accept the same bytes; they differ only where the parent has an ethertype (vectors `rarp-arp-packet-reject`, `arp-rarp-packet-reject`). With a parent constant, `eth/rarp?` rejects rather than skips when the lengths differ (D-017 (c), vector `rarp-opt-broken`).
- Left out: address lengths other than 6 / 4. `htype` and `ptype` are not checked, for the same reason as in D-042.
- Current Go behavior: all vectors compile. Expressions that compare the 48-bit `sha` / `tha` with an integer compile as in D-042 (vectors `rarp-where-tha-int*`).
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/rarp.p4`, vectors `rarp-*`, `arp-rarp-packet-reject`
- D-070 makes `mpls/rarp` ill-typed. The child still validates its header under declared parents.

## D-050: the PPPoE discovery and session vocabulary
- Question: PPPoE (RFC 2516) uses the same 6-byte header in the discovery stage (ethertype 0x8863) and the session stage (0x8864). In the session stage a PPP frame follows, and the PPP Protocol field decides its contents. Should this be one protocol, and should PPP be a separate layer?
- Decision: two protocols. `pppoed` is the 6 bytes (`version`, `type`, `code`, `session_id`, `length`) and is a terminal layer. `pppoes` is the same 6 bytes plus the PPP Protocol field as `ppp_proto` (16 bits), 8 bytes in all, and its children by `ppp_proto` are ipv4 (0x0021), ipv6 (0x0057) and mpls (0x0281) (the constants are in the children's .p4 files). Dispatch for both is the ethertype from eth / vlan / qinq. PPP is not a separate layer because in PPPoE the PPP frame begins with the Protocol field (RFC 2516 §6, there are no Address and Control bytes), so `ppp_proto` would be the layer's only field. libpcap's `pppoes` also reads the Protocol field as the 16 bits from byte 6 and places the next layer at byte 8.
- Consequence: `pppoes` is fixed-length and its parents have constants, so `eth/pppoes?/ipv4/tcp` can be written. When it is absent, ipv4 dispatches on `eth.ethertype`, and when it is present, on `pppoes.ppp_proto` (D-034, vectors `pppoes-opt-absent`, `pppoes-opt-present`). Control protocols such as LCP (0xc021) and IPCP (0x8021) have no child layer, so write `pppoes[ppp_proto == 0xc021]` (vector `pppoes-pred-ppp-proto-lcp`). Neither `pppoed` nor `pppoes` has a reject branch in its start state, so neither is self-validating (vector `typ-pppoed-not-selfvalidating`).
- Left out: the walk of the `pppoed` tags (16-bit type, 16-bit length, value). A tag is skipped by a 16-bit length, but the only length p4lite's `pkt.advance` can read is 1 byte (as for the IEs of D-040). A `ppp_proto` compressed to 1 byte by Protocol-Field-Compression is read as 2 bytes (including the first payload byte) by terminal `eth/pppoes` (vector `pppoes-compressed-ppp-proto-terminal`), so child dispatch does not match (RFC 2516 §7 does not recommend PFC, vector `pppoes-compressed-ppp-proto-reject`). `version` and `type` (both 1) are not checked (vector `pppoed-version-not-validated`). `length` is not compared with the actual packet length either (vector `pppoes-length-not-validated`).
- Current Go behavior: all vectors compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/pppoed.p4`, `pppoes.p4` and `KUNAI_*_PPPOES_PPP_PROTO` in `ipv4.p4` / `ipv6.p4` / `mpls.p4`, vectors `pppoed-*`, `pppoes-*`, `typ-pppoed-terminal`

## D-051: named constants of a field through `enum bit<N>`
- Question: SYN of `tcp.flags` and ECHO_REQUEST of `icmp.type` should be written by name, not by number. Where are the names declared, and at which position of a filter is a name read as the constant of which field? The handling of `field has FLAG` (`PredHas`), which only the parser accepted, is decided here too.
- Decision: the names are declared in the vocabulary's `.p4` as a P4-16 serializable enum (`enum bit<N> E { A = 1, ... }`, P4-16 v1.2.5 §7.2.1), and a header field is declared with that type. No annotation of our own is added. The field stays an integer of the enum's width, and a name is another spelling of an integer that field can hold (`FieldSpec.consts`). A name is looked up by exact, case-sensitive match.
  - Bracket: the `NAME` of `p[f == NAME]` and `p[f in [NAME, ...]]` is a constant of `f` (`.ident` in `liftValue`). It is a type error when `f` has no constants, when it has no such name, and when `f` carries a bit slice. A slice is a part of the field, and a constant is a value of the whole field (`Ref.valueField`).
  - Where: in a comparison `l op r`, a one-segment path with no index is not a field but the name of a constant (an unqualified field path could never be written). The scope is one comparison. Its qualified fields are resolved left to right, and then (1) with none of them, the error is "must be qualified" as before, (2) a bit slice on any of them is a type error, (3) fields whose tables of constants (the sequence of names and values) differ make the name ambiguous, a type error, (4) an empty table is a type error. Otherwise the names are replaced by their integers from that table, and the comparison is typed and evaluated as a comparison of integers (`substArithConsts`). Two references to one field, `tcp.flags & SYN == tcp.flags & ACK`, and two instances of one protocol, `outer.flags == inner.flags | DF`, have the same table and pass. The search for the stack that `any` / `all` iterates replaces the names first, too (`quantStack`).
  - `has` leaves the grammar. A flag test is `where tcp.flags & SYN != 0`, and several flags are `where tcp.flags & (SYN | ACK) == SYN`.
- Consequence: a filter written with names is the same predicate as the filter written with integers (vectors `const-pred-*`, `const-where-*`; Go's `TestCompileNamedConstEqualsInteger` checks that the instructions are identical). `tcp[flags == SYN]` matches when the flags are SYN alone, and does not match SYN+ACK (vector `const-pred-tcp-syn-miss`). `eth/ipv4/tcp[flags == SYN]` and `eth/ipv4/tcp where tcp.flags == SYN` in the form the parser writes (the name is a one-segment path) accept the same packets, for any packet (Laws.lean `tcp_flags_syn_bracket_iff_where`, a theorem about this one filter). For any field, operator and name, what is proven is an equality at the level of `evalWhere` (`litCmp_ident_eq_arith`: when the path resolves without a slice, its field declares the name, and the iteration environment is empty, the literal comparison and the arithmetic comparison the parser writes have the same `evalWhere` value). The general form for the `eval` of a whole filter is not proven. A path that resolves is always qualified, so the name of a constant never captures a field reference (`bareConst?_of_resolvePath`). The error of `where tcp.dport == XDP_DROP` changes from "must be qualified" to "XDP_DROP is not a field reference, and tcp.dport has no named constants".
- Left out: a comparison of constants only (`where SYN == 2`: with no field there is no table). A constant against a bit slice. A comparison of fields whose tables of constants differ (`where (tcp.flags & SYN) == icmp.type`). What is compared is the table (the sequence of names and values), not the enum's name, so fields of two enums with the same table can share a comparison. The plain `enum E { A, B }` (it has no wire value). Annotations on an enum. Going from a value back to its name (for display) is not handled.
- Current Go behavior: the 48 positive vectors (`const-*`) compile, and the 13 negative vectors (`typ-const-*`) and `typ-pred-ident` are refused as `illTyped`. The verdicts on packets are checked by the privileged suite of CI (`make test-bpf`), which runs the vectors as root. The resolver replaces a name by its integer in the IR and keeps the name in the AST (`ast.ValIdent` and a one-segment `ArithField`). Go and Lean agree on the class of the result (accept, reject, `illTyped`). The text of an error, and which error is reported when an input has several, are not fixed.
- Status: Approved (2026-12-20)
- Reflected in: `Kunai/Machine.lean` (`FieldSpec.consts`, `const?`), `Kunai/Eval/Core.lean` (`liftValue`), `Kunai/Eval/Where.lean` (`Ref.valueField`, `substArithConsts`, `substWhereConsts`, `quantStack`), `Kunai/Eval/Check.lean`, `Kunai/Laws.lean`, vectors `const-*`, `typ-const-*`, `typ-pred-ident`; in Go, `vocab/p4lite` (`Enum`), `vocab` (`Field.Enum`, `FieldFromP4`), `resolve/predicate.go` (`namedConstValue`), `resolve/where.go` (`bindNamedConsts`)

## D-052: the LLC vocabulary
- Question: IEEE 802.2 LLC rides on IEEE 802.3 length frames (`ethertype <= 0x05DC`). U-format uses 3 bytes while I/S-format uses 4 bytes. How should Novell raw 802.3 (`0xFFFF`) be handled?
- Decision: use the common 3 bytes (`dsap`, `ssap`, `ctrl`) as the primary header, dispatched from eth / vlan / qinq on `ethertype <= 0x05DC`. `LlcParser` rejects `(0xFF, 0xFF)` and accepts by default.
- Consequence: because the default branch accepts, `llc` is not self-validating (`typ-llc-not-selfvalidating`). On `eth/llc?`, a raw 802.3 `0xFFFF` frame rejects rather than skips (D-017 (c)). Test U / S / I formats by masking `ctrl`.
- Left out: the second control byte of I-format and S-format frames. Every bundled child protocol (`snap`, `stp`, `isis`) uses UI (`ctrl == 0x03`), so the 3-byte boundary aligns cleanly.
- Current Go behavior: all vectors compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/llc.p4`, vectors `llc-*`, `typ-llc-not-selfvalidating`
- See D-070 for the SAP and control values that select IPv4 directly under LLC.

## D-053: the SNAP vocabulary and child edges
- Question: should IEEE 802.2 SNAP (5 bytes: 24-bit OUI + 16-bit PID) be a separate layer or part of `llc`? Which OUI `0x000000` EtherTypes should connect as child edges?
- Decision: make `snap` a 5-byte protocol (`oui`, `pid`) dispatched under `llc` on `dsap == 0xaa && ssap == 0xaa && ctrl == 0x03`. Connect ipv4, ipv6, arp, rarp, and vlan via `snap.oui == 0x000000 && snap.pid == ...`.
- Consequence: a non-zero OUI (such as Cisco `0x00000c`) rejects `ipv4` even when `pid` is `0x0800` (`snap-ipv4-oui-miss`). `vlan` behind `eth/llc/snap` is inner and passes on `tc`. `eth/llc?/snap?` is ill-typed because `snap` has no edge under `eth` (`typ-snap-after-opt-llc`).
- Left out: child protocols under OUIs other than `0x000000` (such as Cisco CDP or AppleTalk). Match them with predicates like `snap[oui == CISCO, pid == 0x2000]`. `snap` has a trivial parser and is not self-validating.
- Current Go behavior: all vectors compile.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/snap.p4` and `KUNAI_*_SNAP` in `ipv4.p4` / `ipv6.p4` / `arp.p4` / `rarp.p4` / `vlan.p4`, vectors `snap-*`, `typ-snap-not-selfvalidating`, `typ-snap-after-opt-llc`

## D-054: the STP vocabulary
- Question: IEEE 802.1D / 802.1Q BPDUs differ in size: Config is 35 bytes, RST / MST is 36 bytes, and TCN is 4 bytes. How should the main fields be exposed without rejecting 4-byte TCN frames?
- Decision: use the common 4 bytes (`protocol_id`, `version`, `bpdu_type`) as the primary header. Extract the 31-byte aux `cfg` for CONFIG (0x00) and the 32-byte aux `rst` for RST (0x02), and accept TCN and others by default.
- Consequence: because the default accepts, `stp` is not self-validating (`typ-stp-not-selfvalidating`). A 4-byte TCN accepts with `cfg` and `rst` absent (D-003 / D-027). Dispatch under `llc` requires `dsap == 0x42 && ssap == 0x42 && ctrl == 0x03`.
- Left out: MSTP extensions past byte 36 and Cisco PVST+ over SNAP. `protocol_id == 0` is not checked. `stp` is a terminal layer (`typ-stp-terminal`).
- Current Go behavior: all vectors compile. The 48-bit `root_mac` and `bridge_mac` fields also compare against MAC literals.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/stp.p4`, vectors `stp-*`, `typ-stp-terminal`, `typ-stp-not-selfvalidating`

## D-055: the IS-IS vocabulary
- Question: OSI protocols (CLNP `0x81`, ES-IS `0x82`, IS-IS `0x83`) all share LLC SAP `0xFE / 0xFE / 0x03` and differ in the leading NLPID byte. How should IS-IS be identified and bounded?
- Decision: use the common 8 bytes of ISO/IEC 10589 (`nlpid`, `hdr_len`, `version`, `id_len`, `reserved`, `pdu_type`, `pdu_version`, `reserved2`, `max_area_addrs`) as the primary header. Dispatch from `llc` on SAP `0xFE`, and reject `nlpid != 0x83` in the parser.
- Consequence: validating `nlpid` makes `isis` self-validating, so it can follow a parent without an edge (`isis-under-mpls-selfvalidating`). Under `llc`, `eth/llc/isis?` commits on SAP `0xFE` and rejects CLNP / ES-IS (D-017 (c)).
- Left out: per-PDU fixed bodies, trailing TLVs, and separate vocabularies for CLNP / ES-IS. Match all OSI LLC traffic with `eth/llc[dsap == OSI, ssap == OSI]`. `isis` is a terminal layer (`typ-isis-terminal`).
- Current Go behavior: all vectors compile. The 5-bit `pdu_type` supports `in [...]` with named constants for L1 / L2 / IIH / LSP / SNP groups.
- Status: Proposed
- Reflected in: `pkg/kunai/protocols/isis.p4`, vectors `isis-*`, `llc-alt-snap-stp-isis-*`, `typ-isis-terminal`
- D-070 makes `mpls/isis` ill-typed. The child still validates its header under declared parents.

## D-056: the `pkt_len()` builtin (packet length)
- Question: Filters need packet length in `where` clauses (like pcap-filter's `len`, `less`, and `greater`). How should it avoid colliding with protocol field names (`pkt_len`, `len`) and avoid truncation by the 512-byte scratch window or linear head length?
- Decision: Add a zero-argument builtin `pkt_len()` (`Arith.pktLen`) in `where` arithmetic without adding a lexer keyword. Its type is `Int<32>`, and its value is the full packet length before the host's 512-byte scratch window or `skb_headlen()` truncation (`P.length mod 2³²`).
- Consequence: A layer-less filter such as `where pkt_len() > 1500` keeps `NoPacketRead = true` and skips the scratch copy. It widens against narrower fields (`ipv4.total_length + 14 == pkt_len()`) and zero-extends into `Int<128>` `+` / `-`. Protocol fields named `pkt_len` keep working in `[pkt_len == ...]` and `proto.pkt_len`.
- ABI: When `LangCaps.PacketLenFetcher` is nil, codegen reads the incoming `R9` register with `Mov32`. `bpf-ninja`'s tracing wrappers supply a fetcher reading `orig_len` (`R8`, or `hold + holdExitLen` on gated exit) and add 4 under `--tc-vlan-reinsert` when an outer VLAN tag is reinserted. Native XDP uses the default `R9`. On multi-buffer XDP (`BPF_F_XDP_HAS_FRAGS`) tracing targets, `orig_len`—and therefore `pkt_len()`—counts only the linear segment (known limit, pinned by `TestBpfOrigLenXDPFrags`).
- Left out: `pkt_len()` inside bracket predicates and calls with arguments.
- Status: Decided
- Reflected in: `Syntax.lean` `Arith.pktLen`, `Print.lean`, `Json.lean`, `Eval/Core.lean` `Ctx.packetLen`, `Eval.lean`, `Eval/Where.lean`, `Eval/Check.lean`, vectors `where-pkt-len-*`, `typ-pkt-len-overflow`; Go `ast.ArithPktLen`, `parser/where.go`, `resolve/where.go`, `resolve/typing.go`, `codegen/caps.go` `PacketLenFetcher`, `codegen/where.go`, `internal/hook/hook.go` `OuterVlanLenAdjust`, `internal/hook/{tc,socketfilter}.go`, `internal/program/{program,program_xdp,dump}.go`

## D-057: SRv6 and GRE inter-layer dispatch edges
- Question: The existing SRv6 (`srv6.next_header`) and GRE (`gre.protocol_type`) definitions lacked standard dispatch edges for ICMPv6, ESP, and GRE under SRv6, and Transparent Ethernet Bridging (`0x6558`) and MPLS (`0x8847`) under GRE.
- Decision: Add five edges to the existing `.p4` files: `KUNAI_ICMP6_SRV6_NEXT_HEADER = 58`, `KUNAI_ESP_SRV6_NEXT_HEADER = 50`, `KUNAI_GRE_SRV6_NEXT_HEADER = 47`, `KUNAI_ETH_GRE_PROTOCOL_TYPE = 0x6558` (RFC 1701 / 2784), and `KUNAI_MPLS_GRE_PROTOCOL_TYPE = 0x8847` (RFC 4023).
- Consequence: Inner `eth` and `mpls+` work after GRE optional C / K / S flags, and `icmp6` / `esp` / `gre` work after SRv6 segment lists with no compiler changes. `0x6558` is disjoint from `erspan` (`0x88BE` / `0x22EB`).
- Status: Decided
- Reflected in: `pkg/kunai/protocols/{icmp6,esp,gre,eth,mpls}.p4`, vectors `srv6-icmp6*`, `srv6-esp`, `srv6-gre-ipv4-tcp`, `gre-eth-*`, `gre-mpls-*`

## D-058: the LLDP vocabulary
- Question: An IEEE 802.1AB LLDPDU is a list of TLVs with a 7-bit type and a 9-bit length, which p4lite's single-byte length advance (D-050) cannot walk. How much should be modelled?
- Decision: Model only the first TLV's 2-byte header (`tlv_type` 7 bits, `tlv_len` 9 bits) as primary `lldp_h`, dispatched on EtherType `0x88CC` (`eth`, `vlan`, `qinq`) and `snap` (`oui == 0x000000 && pid == 0x88cc`).
- Consequence: Because the parser accepts unconditionally, `lldp` is not self-validating (`typ-lldp-not-selfvalidating`) and is a terminal layer (`typ-lldp-terminal`). `FilterMinPrefix` stays 16 bytes for `eth/lldp`.
- Left out: Walking later TLVs and decoding TLV payloads.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/lldp.p4`, vectors `lldp-*`, `typ-lldp-*`

## D-059: the LACP vocabulary
- Question: IEEE 802.3 Slow Protocols share EtherType `0x8809` and split on the leading 1-byte `subtype` (`0x01` LACP, `0x02` Marker, `0x03` OAM, `0x0A` ESMC). How should LACP be identified and bounded?
- Decision: Model the 46-byte prefix shared by LACP v1 and v2 (`subtype`, `version`, 20-byte Actor TLV, 20-byte Partner TLV, and the first 4 bytes of the Collector TLV) as primary `lacp_h`, dispatch from `0x8809` (`eth`, `vlan`, `qinq`, `snap`), and reject `subtype != 0x01` in `LacpParser`.
- Consequence: Validating `subtype` makes `lacp` self-validating (`lacp-under-mpls-selfvalidating`). The 48-bit `actor_sys` and `partner_sys` compare against MAC literals, and `actor_state` / `partner_state` support `lacp_state_t` named flag masks.
- Left out: The 12-byte Collector reserved area, Terminator / v2 trailing TLVs, and separate vocabularies for Marker / OAM / ESMC. `lacp` is a terminal layer (`typ-lacp-terminal`).
- Status: Decided
- Reflected in: `pkg/kunai/protocols/lacp.p4`, vectors `lacp-*`, `typ-lacp-terminal`
- D-070 makes `mpls/lacp` ill-typed. The child still validates its header under declared parents.

## D-060: the BFD vocabulary
- Question: BFD Control (RFC 5880) uses UDP 3784 for Single-Hop (RFC 5881) and UDP 4784 for Multihop (RFC 5883), while UDP 3785 (BFD Echo) has an implementation-defined payload. How should BFD be dispatched and bounded?
- Decision: Model the mandatory 24-byte BFD Control header (`version`, `diag`, `sta`, `flags`, `detect_mult`, `length`, `my_disc`, `your_disc`, `desired_min_tx`, `required_min_rx`, `required_min_echo_rx`) as primary `bfd_h`, dispatched on `udp.dport == 3784 || udp.dport == 4784`.
- Consequence: UDP 3785 (BFD Echo) does not match (`bfd-echo-3785-reject`). Because the parser accepts unconditionally, `bfd` is not self-validating (`typ-bfd-not-selfvalidating`) and is a terminal layer (`typ-bfd-terminal`).
- Left out: The variable-length Authentication section when `flags & AUTH != 0` and BFD Echo (UDP 3785).
- Status: Decided
- Reflected in: `pkg/kunai/protocols/bfd.p4`, vectors `bfd-*`, `typ-bfd-*`

## D-061: ICMPv4 aux headers
- Question: `icmp` previously exposed only the 4-byte common header (`type`, `code`, `checksum`), leaving Echo `id`/`seq`, Destination Unreachable `next_hop_mtu` (RFC 1191), and Redirect `gateway` unreachable.
- Decision: Add one-hop `type` branches in `IcmpParser` extracting four 4-byte aux headers (`echo_req`, `echo_rep`, `unreach`, `redirect`), keeping `default: accept` for other types.
- Consequence: `icmp` stays non-self-validating (`icmp-default-other-type-4b`), while the covered types check all 8 bytes and gate each aux header (`icmp-aux-*`). Separate `echo_req` and `echo_rep` out-params satisfy `gatingFromSelect`'s single-case constraint.
- Left out: Embedded inner IP packets after error messages and ICMP multi-part extensions.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/icmp.p4`, vectors `icmp-aux-*`, `icmp-default-other-type-4b`
- See D-070 for the quoted IPv4 packet after types 3 and 5.
- See D-073 for the other error types that carry a quoted packet.

## D-062: ICMPv6 aux headers
- Question: `icmp6` previously exposed only the 4-byte common header, leaving Echo `id`/`seq`, Packet Too Big `mtu`, and NDP (NS / NA / RA) target addresses and flags unreachable.
- Decision: Add one-hop `type` branches in `Icmp6Parser` extracting `echo_req`, `echo_rep`, `ptb`, `ns`, `na`, and `ra` aux headers, keeping `default: accept` for other types.
- Consequence: `icmp6` stays non-self-validating while supporting IPv6 `ns.target` / `na.target` equality and CIDR matching plus `na.flags` / `ra.flags` bitmask tests (`icmp6-aux-*`).
- Left out: Trailing NDP option TLVs (link-layer address options, etc.) and separate bodies for RS / Redirect.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/icmp6.p4`, vectors `icmp6-aux-*`, `icmp6-default-other-type-4b`
- See D-070 for the quoted IPv6 packet after Packet Too Big.
- See D-073 for the other error types that carry a quoted packet.

## D-063: IPsec NAT-T over UDP (`udp` → `esp`)
- Question: RFC 3948 multiplexes ESP and IKEv2 (whose leading 4-byte Non-ESP Marker is zero) over UDP port 4500.
- Decision: Add `const bool KUNAI_ESP_UDP = udp.dport == 4500 || udp.sport == 4500;` to `esp.p4` while keeping `EspParser` unconditional (`accept`).
- Consequence: Filters such as `eth/ipv4/udp/esp` and `eth/ipv6/udp/esp` match UDP/4500 in either direction; callers that want to exclude IKEv2 Non-ESP Markers write `esp[spi != 0]` (`esp-udp-natt-*`).
- Status: Decided
- Reflected in: `pkg/kunai/protocols/esp.p4`, vectors `esp-udp-natt-*`

## D-064: the DNS vocabulary (UDP 53)
- Question: DNS over UDP places the Question name directly after the fixed 12-byte header, whereas DNS over TCP (RFC 1035 §4.2.2) prepends a 2-byte length prefix. How should DNS be scoped?
- Decision: Model only the fixed 12-byte DNS header (`id`, `qr`, `opcode`, `aa`, `tc`, `rd`, `ra`, `z`, `ad`, `cd`, `rcode`, and section counts) as primary `dns_h`, dispatched only on `udp.dport == 53 || udp.sport == 53`.
- Consequence: Covers bidirectional DNS-over-UDP traffic while avoiding offset mismatches on TCP length prefixes (`dns` is non-self-validating and terminal).
- Left out: DNS-over-TCP, compressed Question / RR wire names, and EDNS0 / DNSSEC extensions.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/dns.p4`, vectors `dns-*`, `typ-dns-*`

## D-065: the WireGuard vocabulary
- Question: WireGuard (UDP 51820) carries unencrypted type-specific index/counter fields immediately after a common 4-byte `type` + `reserved` prefix.
- Decision: Model the 4-byte prefix as primary `wireguard_h` and branch in `WireguardParser` on `type` (1..4) to extract aux headers `init` (`sender_index`), `resp` (`sender_index`, `receiver_index`), `cookie` (`receiver_index`), and `data` (`receiver_index`, `counter`), rejecting all other `type` values.
- Consequence: `wireguard` is self-validating (`wireguard-under-mpls-selfvalidating`) and terminal. WireGuard encodes index/counter fields little-endian while Kunai loads big-endian integers; users comparing wire values byte-swap exact constants accordingly.
- Left out: Encrypted Noise payloads, ephemeral public keys, MAC tags, and encapsulated inner packets.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/wireguard.p4`, vectors `wireguard-*`, `typ-wireguard-terminal`
- D-070 makes `mpls/wireguard` ill-typed. The child still validates its header under declared parents.

## D-066: the OSPF (OSPFv2 / OSPFv3) vocabulary
- Question: OSPFv2 (RFC 2328, 24 B) and OSPFv3 (RFC 5340, 16 B) share IP protocol 89 and an identical 14-byte prefix (`version`..`checksum`), diverging only in the trailing octets.
- Decision: Model the shared 14-byte prefix as primary `ospf_h`, dispatch on protocol 89 from `ipv4`, `ipv6`, `ah`, and `srv6`, and branch in `OspfParser` on `version` (`V2` -> `v2` 10 B, `V3` -> `v3` 2 B, `default: reject`).
- Consequence: One `ospf` vocabulary covers both OSPFv2 and OSPFv3 and is self-validating on `version` (`ospf-v2-hello`, `ospf-v3-instance`, `ospf-srv6`).
- Left out: Message-specific Hello / DBD / LSR / LSU / LSAck bodies and LSA lists (`ospf` is terminal).
- Status: Decided
- Reflected in: `pkg/kunai/protocols/ospf.p4`, vectors `ospf-*`, `typ-ospf-terminal`

## D-067: the DHCPv4 / BOOTP vocabulary
- Question: Full fixed BOOTP/DHCP headers reach 236 bytes because of the legacy `sname` (64 B) and `file` (128 B) fields, which would inflate `FilterMinPrefix` and minimum packet length.
- Decision: Model the first 44 bytes through `chaddr` (`op`..`giaddr`, `chaddr_mac` 48 bits + 80 bits padding) as primary `dhcp_h`, dispatched on `udp.dport == 67 || udp.dport == 68`.
- Consequence: Inspects client/server opcodes, addresses (`ciaddr`/`yiaddr`/`siaddr`/`giaddr`), client MAC (`chaddr_mac`), and `flags & BROADCAST` compactly. Because the parser accepts unconditionally, `dhcp` is non-self-validating and terminal.
- Left out: `sname`, `file`, magic cookie, DHCP Option TLVs (including Option 53 Message Type), and DHCPv6.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/dhcp.p4`, vectors `dhcp-*`, `typ-dhcp-*`

## D-068: the BGP-4 vocabulary
- Question: BGP-4 (RFC 4271) runs over TCP port 179 and is the first bundled protocol dispatched under `tcp` after the TCP options walk.
- Decision: Model the 19-byte BGP common header (`marker` 128 bits, `length` 16 bits, `type` 8 bits) as primary `bgp_h`, dispatch on `tcp.dport == 179 || tcp.sport == 179`, and branch in `BgpParser` on `type` (1..5), extracting aux `open` (10 B) and `notif` (2 B) and rejecting all other values.
- Consequence: `bgp` is self-validating and terminal. Inspection is stateless per TCP segment (no TCP stream reassembly), assuming segment-aligned BGP headers (callers can also verify `bgp[marker == ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]`). Combining TCP option walks with BGP (`eth/ipv4/tcp/bgp where tcp.options.MSS.value == 1460`) works through the existing post-walk R4 re-anchor (`bgp-after-tcp-options-mss`).
- Left out: TCP stream reassembly, OPEN optional parameters, and UPDATE path attributes / NLRI lists.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/bgp.p4`, vectors `bgp-*`, `typ-bgp-terminal`

## D-069: the QUIC vocabulary
- Question: A QUIC long header (RFC 8999) puts the source connection ID's length behind a destination connection ID of 0 to 255 bytes, and a short header carries no length at all. What can a filter read?
- Decision: Model the first byte as primary `quic_h` (`form`, `fixed`, `long_type`, `protected`), dispatched on `udp.dport == 443 || udp.sport == 443`. When `form` is 1, extract aux `long` (`version`, `dcid_len`). A destination connection ID of 8 bytes is aux `dcid` (`id`), and one of any other length is skipped. Then extract aux `scid` (`len`).
- Consequence: The spec reads `scid` where the machine extracted it; Go records that position in a stack slot during the walk (`quic-scid-len-behind-dcid`, `quic-scid-len-255-byte-dcid`). An atom that reads `dcid.id` is false for another length (`quic-dcid-id-20-bytes`). `long_type` and `protected` are raw bits: QUIC v1 and v2 (RFC 9369) number the packet types differently, Version Negotiation has no type, and neither it nor Retry has header protection. The `fixed` bit is not checked (RFC 9287), so `quic` is not self-validating.
- Left out: The source connection ID. Extracting an 8-byte one would make a packet cut inside it stop matching `quic`, also for filters that do not read it (`quic-scid-truncated`). Also left out: destination connection IDs of other lengths, the token, the packet number and everything encrypted.
- Status: Decided
- Reflected in: `pkg/kunai/protocols/quic.p4`, vectors `quic-*`, `typ-quic-*`

## D-070: Declared parent edges and self-validation
- **Question** Can a parser that rejects some headers identify its protocol under any parent?
- **Decision** Require a constant in the child for each possible parent, including alternation members and parents exposed when optional layers are absent. Field dispatch takes precedence. A non-self `NO_CHECK` edge uses the child's `requires` when nonempty. A readable mismatch skips an optional child. Once a field selects the child, a malformed header rejects. A self edge keeps plain NoCheck and can use a chain-end mark.
- **Reason** Inferring an edge from the parser alone let a TCP source port look like an inner IP version. It also admitted unrelated pairs such as `tcp/geneve`. A declaration separates which pairs exist from how a packet selects one.
- **Consequences** IP and SRv6 use protocol numbers 4 and 41. LLC selects IPv4 by both SAPs and UI control. Geneve selects IP by `protocol_type`. MPLS, GTP-U and direct UDP use explicit `NO_CHECK` edges for both IP versions. Only ICMP types 3 and 5 and ICMPv6 type 2 consume the second word before a quoted IP packet. VXLAN carries Ethernet.
- **Status** Decided
- **Reflected in** `ProtocolSpec.SelectDispatch`, `Eval/Check.lean` `checkEdge`, `Eval/Layer.lean` `dispatch`, vectors `edge-*` and `*-under-mpls-*`.
- See D-073 for the other error types that carry a quoted packet.
- See D-074 for Ethernet under Geneve.

## D-071: IP inside ESP without encryption (`esp` → `ipv4` / `ipv6`)
- **Question** ESP with NULL encryption (RFC 2410) carries a readable inner packet in tunnel mode, but its header names neither the encryption nor the payload protocol. `next_header` is in the trailer, behind a payload and in front of an ICV of unknown length.
- **Decision** Declare `NO_CHECK` edges for both IP versions, as under UDP. The inner IP parser's version check selects the child. Declare no edge for a transport-mode payload, because TCP and UDP headers have nothing that identifies them.
- **Consequences** Ciphertext matches `esp/ipv4` when its first byte reads as version 4 with an IHL of 5 or more, 11 of 256 values, and `esp/ipv6` for 16 of 256. These are odds per packet for a random IV (AES-CBC). The AES-GCM IV on Linux is a per-SA salt XORed with the sequence number, so its first bytes stay constant and either all packets of an SA match or none. `esp[spi == N]` selects the security association. `where outer.total_length - inner.total_length < 80` rejects most ciphertext without the SPI. The 8-byte IV of ENCR_NULL_AUTH_AES_GMAC (RFC 4543) is not skipped.
- **Status** Decided
- **Reflected in** `pkg/kunai/protocols/{esp,ipv4,ipv6}.p4`, vectors `edge-esp*`, `typ-esp-tcp`.

## D-072: NSH, MPLS and GRE encapsulation
- **Question** Which parent fields identify NSH, MPLS and GRE on the wire?
- **Decision** Geneve carries the EtherType for NSH (0x894F) or MPLS (0x8847). NSH `next_proto` 4 selects another NSH (RFC 8300 §2.2). Protocol 137 selects MPLS (RFC 4023) after IPv4, IPv6, SRv6 or AH. UDP destination ports 6635 (RFC 7510) and 4754 (RFC 8086) select MPLS and GRE respectively.
- **Consequences** Each pair uses one field constant in the child (D-070). Repeated NSH headers use the same field check after each context (D-037).
- **Status** Decided
- **Reflected in** `pkg/kunai/protocols/{nsh,mpls,gre}.p4`, vectors `tunnelEdgeVectors`.

## D-073: Quoted packets in ICMP errors
- **Question** Time Exceeded, Parameter Problem and ICMPv6 Destination Unreachable stopped at the common header. The quoted IP packet starts four bytes later.
- **Decision** Read two words before `icmp/ipv4` for types 3, 5, 11 and 12 (RFC 792) and before `icmp6/ipv6` for types 1 through 4 (RFC 4443 §3). Skip the unused word with `pkt.advance(32)` as in the ERSPAN parser's fixed skip. Parameter Problem exposes `param.pointer` as 8 bits for ICMPv4 and 32 bits for ICMPv6.
- **Consequences** ICMPv4 types 11 and 12 and ICMPv6 types 1, 3 and 4 now require 8 bytes from the start of the ICMP message in the captured packet, even for a filter such as `icmp[type == 11]`.
  Kunai ignores the IPv4 total length and IPv6 payload length, so link-layer padding counts.
  The header alone suffices if the filter ends at ICMP. The default branch still accepts 4 bytes.
  For these newly recognized types, `icmp/ipv4[...]?` and `icmp6/ipv6[...]?` now treat the quoted packet as present.
  A failed predicate rejects the packet where the filter previously treated the optional layer as absent.
- **Status** Decided
- **Reflected in** `pkg/kunai/protocols/{icmp,icmp6,ipv4,ipv6}.p4`, vectors `quoteVectors`, `icmp-default-other-type-4b` and `icmp6-default-other-type-4b`.

## D-074: Ethernet under Geneve
- **Question** `geneve/eth` used `NO_CHECK`, even though Geneve carries `protocol_type` to name its payload.
- **Decision** A child checks the parent's payload-type field whenever the parent has one; `NO_CHECK` remains for parents without such a field. Require `geneve.protocol_type == 0x6558` (Transparent Ethernet Bridging, RFC 8926 §3.4) for `geneve/eth`, while `vxlan/eth` keeps `NO_CHECK`.
- **Consequences** A Geneve packet whose `protocol_type` is not 0x6558 no longer matches `geneve/eth`, including direct IP payloads and senders that leave the field 0. A diverged dispatch after an alternation such as `udp/(vxlan|geneve)/eth` may now contain `NO_CHECK` members alongside checked members.
- **Status** Decided
- **Reflected in** `pkg/kunai/protocols/eth.p4`, `pkg/kunai/resolve/layer.go`, `pkg/kunai/codegen/codegen.go`, vectors `edge-geneve-eth*` and `edge-alt-*geneve*eth*`.

## Candidate issues on the Go side (not changed in this work)

The items below were handled in `fix/kunai-spec-conformance`; the text of the other findings is in `issues/`.

1. A quantifier predicate on the bpf_loop path was applied only to the first iteration (D-001); the callback now re-evaluates the predicate on every iteration.
2. The example in `README.ja.md:18` did not compile (D-003), so it was replaced. Where-clause field references after a quantified layer remain unimplemented.
3. An alternation that used the same proto twice failed at load time with "duplicate symbol" (D-004); the label names now include the layer index.
4. `eth/ipv4?/tcp` failed in the verifier (D-017); a variable-length / self-validating optional layer returned `ErrNotImplemented`. Later, support was added for `?` / `{0,1}` on a variable-length layer whose parent has a dispatch constant (`ipv6/srv6?`, `eth/ipv4?`, `ipv4/gre?`): the failure target of the parser machine's entry dispatch is the absent label, and the dispatch precedes the bounds check, the slot store, and the advance, so the absent path touches neither R4 nor the slots (vectors `quant-selfvalidating-broken`, `quant-opt-*`, `srv6-opt-*`, `gre-opt-*`, `srv6-all-absent-layer`). For `?` on a self-validating layer without a parent constant (`mpls/ipv4?`, or in a cascade `ipv6/srv6?/ipv4?`, where the parent is run-time and has no constant), the primary fields required by the parser's entry select (`vocab.Requires`, the same source as Lean's `requires`) are probed before the layer is consumed. A value the select rejects is a miss and skips; if the fields cannot be read, that is not a miss. The layer's own bounds check rejects it (vectors `quant-selfvalidating-*`, `srv6-opt-then-ipv4-opt`). Repetition of variable-length layers (`{0,m>1}`, `*`) is not implemented.
5. `{0,1}` returned `ErrNotImplemented` (D-005); `{0,m}` (m ≤ 4) now uses the `?` peek path and static unrolling.
6. The resolver did not warn about the unreachable chain `mpls{1,8}/mpls` (D-002); it now does.
7. The text of `dsl-types.md` was fixed in `feat/lean-spec` (D-004, D-015, D-021, D-022).
8. The bpf_loop path treated a bounds failure midway through the iterations as "stop" (D-005); it now rejects a bounds failure after a matching dispatch.
9. The bpf_loop path's RangeMin check was off by one for VLAN (which stops on self-dispatch); this was fixed along with item 8.

10. At the iteration limit, the bpf_loop path did not require the chain-end signal (D-024); after the loop, the end signal of the last header is now required (`fix/kunai-spec-conformance-3`).

11. A field reference to an option that was not extracted rejected the whole filter (D-027); the fail label is now routed so that the atom becomes false (`fix/kunai-spec-conformance-2`).
12. Broken option regions (D-029) were resolved by the spec revision of 2026-10-05: when the walk fails inside a declared option region, the parser treats the layer as having no options and continues the chain. Go treats filters that refer to options the same way (0 mismatches).
13. Static indexes ignored the count, and `!=` was true out of range (D-031). Stacks with a count source (srv6, SACK, RR) were fixed in #120; stacks the parser machine pushes (ipv6.exts, gtp.exts) were fixed in #121, with a demand slot that counts the pushes. On the reading side, `exts[i]` on variable-length extension headers finds its position by following the earlier entries (`fix/kunai-spec-conformance-4`, vectors `ipv6-exts-index-after-long-ext`, `ipv6-exts-any-after-long-ext`). The reader resolves a dynamic index into variable-length entries by stopping, at the index's step, a walk unrolled to the push limit (PR #131, vectors `ipv6-exts-dynamic-index-var-len*`, `gtp-ext-dynamic-index`). As the addendum of 2026-10-10 states, dynamic indexes into stacks with a count field and static indexes in brackets use the same guard.
14. Bracket predicates saw the value before write-back (D-032); for protocols with write-back, they are now evaluated after the walk.
15. `tcp.options.X.exists` is now implemented.
16. `eth/mpls*/ipv4/tcp` accepted ARP (D-034); the dispatch after a skipped layer now uses the run-time parent. A single optional layer dispatches to the grandparent through the absent edge (#120); consecutive optional layers choose the run-time parent with a cascade that tries the entry slot (absent sentinel) of each optional, nearest first (`fix/kunai-consecutive-optionals`, vectors `absent-consecutive-*`). Shapes where every candidate reads the same dispatch (`eth/qinq?/vlan?/ipv4`) still use one static dispatch.
17. On the spec side, Lean's bracket predicates accepted only fields of the primary header; `resolveBracket` was extended with the same rules as `where` (T-FieldAux / T-FieldStackStatic, false when absent, the value after write-back) (`fix/kunai-spec-conformance-4`, vectors `ipv6-exts-bracket-*`, `gtp-exts-bracket`). For a bracket predicate that indexes a push-counted stack, Go evaluates it after the walk and guards it with the push count (ipv6, which has write-back, evaluates every predicate after the walk; gtp, which does not, moves only that predicate after the walk and leaves the others before it; vectors `gtp-exts-bracket`, `gtp-exts-bracket-absent`, `gtp-exts-bracket-mixed`). Quantified fixed-length layers (vlan, mpls) remain `ErrNotImplemented`, because the count is not settled when the predicate is replayed on each iteration (only variable-length layers have push-counted stacks, so this does not occur in practice). `{n,m}` on a variable-length layer runs a machine per instance, so it guards with the per-instance count (19).
18. A self-edge dispatch ignored the chain-end signal of the previous header: on a one-label stack, `eth/mpls/mpls` read the second label from the first 4 bytes of ipv4. `genDispatch` now first checks the end signal against a parent of the same proto (PR #128, vectors `chain-mpls-self-edge-miss`, `quant-self-edge-opt`, `quant-self-edge-star`).

19. Repetition of a variable-length layer with a self edge (`ipv4{1,2}`, `ipv4{0,2}`, m ≤ 4): one parser machine is emitted per instance, and the second and later machines dispatch over the self edge from the previous instance's entry (`genStaticMachineChain`, the PR's vector `bracket-opts-valid-repeated`). Bracket predicates run per instance, and `where` references point to the last instance. `ipv4*` / `ipv4+` / `{n,}` and `{n,m}` (m ≤ 8) are implemented with the same unrolling (2026-10-11, the D-037 addendum).

Remaining: repeating a protocol without a self edge (`srv6{0,2}`, `gre*`) is a type error (D-037). The implementation limits repetition of variable-length layers to 8 instances.

20. A lookahead key that runs past the packet matches only a wildcard (D-033), in a select outside a walk as well: the next arm is tried, and `default` is taken at the end. At a constant offset the key was read without a bounds check, from bytes a previous packet left in the scratch buffer (`TestLookaheadSelectPastFrameEnd`). A 24-bit key needs its 3 bytes only, also at an offset that is not constant.

    The end of a declared region does not limit a lookahead: a 16-bit kind of a `(<counter>.is_zero(), lookahead)` walk with one byte of the region left is read across that end.

    The loops do the same: a TLV walk keyed on the lookahead alone or together with a counter, and a state that loops on itself on a lookahead key. Each iteration reads exactly the 1, 2 or 3 bytes of the key, up to the end of the packet (`TestLookaheadKeyAtFrameEnd`, `TestLookaheadKeyAtWindowEnd`).

21. Codegen reads a field select key at its header's distance behind the cursor. These shapes read the wrong bytes before and now follow the spec: a field key of a header extracted before another one (`TestFieldSelectOnEarlierHeader`), one of a header extracted again behind a variable tail (`TestFieldSelectOnReextractedHeader`), one in a state that runs `pkt.advance` (`TestFieldSelectAfterAdvance`), and a lookahead key in a state that extracts a `@kunai_variable_tail` header (`TestLookaheadSelectAfterVariableTail`). A key on the field a `@kunai_writeback` replaces reads the layer's write-back slot, so it sees the new value as `evalKey` does (`TestFieldSelectOnWrittenBackField`).

    Go still refuses these filters with `ErrNotImplemented`, where the spec evaluates the first two. No bundled protocol has them.
    - The distance is not fixed in the selecting state: a variable-length skip in an earlier state lies between the header and the cursor, or the paths into the state, a loop's back edge included, leave the header at different distances or do not all extract it. Moving the select into the state that extracts the header avoids it. A key that no case compares is not refused, and neither is a path behind an all-wildcard case.
    - The key names a written-back field, and some path extracts the header again or does not extract it.
    - No state on the way to the select extracts the header. The spec calls this ill-typed.

    A `@kunai_writeback` header without a `@kunai_variable_tail`, or extracted in a TLV walk, did not store the new value: the next dispatch, `where` and the value expressions read the old byte. The extract now stores it in every case (`TestWalkShapes`).

    The loader refuses a protocol whose `@kunai_writeback`s name different parent fields, because the layer keeps one write-back byte. Before, which of them a select key, a `where` or the next dispatch read changed from one compile to the next.

22. A header is read where the parser extracted it, and is absent when the packet did not extract it. An aux at one constant offset whose presence one byte of the primary header decides keeps that offset and compare. Any other one is recorded in a stack slot during the walk (`vocab.AuxLayout.Recorded`): behind a literal `pkt.advance` or a variable tail, where the wrong bytes were read before, and behind a field or lookahead advance, two selects from the entry, on paths of different length or extracted twice, where the vocabulary did not load (`TestAuxAtRecordedPosition`, `TestRecordedAuxMatchesWalk`). An advance of zero bytes by a lookahead rejects outside a loop too (D-028, `TestLookaheadAdvanceOfZeroRejected`).

    The same positions serve a header stack that starts behind a variable-length skip or on paths of different length, or whose entries do not lie one entry size apart (`TestStackEntriesMatchWalk`), and the walk itself: `pc.set`, a decrement and `pkt.advance` read the latest header of their target, wherever it lies. A TLV walk skips the variable tail of an option, a state that only selects is a plain select, and an option that several kind bytes or several states lead to is recorded at its extract instead of by its kind (`TestWalkShapes`). The states run from the entry state on, whatever order they are declared in.

    Go still refuses these shapes, where the spec evaluates them. No bundled protocol has them.
    - A state that loops on itself with a counter operation or a `pkt.advance`, or that leaves its loop to a state other than accept or reject.
    - A loop over several states other than the TLV walk of [dsl-vocab-authoring](../dsl-vocab-authoring.md) §7.7, for example one with a state that selects on a lookahead behind an extract. It is a load error.
    - A select on `<counter>.is_zero()` together with another key, anywhere but in the entry of a TLV walk.
    - An option predicate in the bracket of a repeated layer, when the filter reads two or more options of the layer and the walk skips unknown options by a length byte: their equalities are folded into one check behind the chain (`TestRepeatedLayerBracketNotFolded`).
    - A state of a TLV loop that another state also enters, or in which the parser starts. It is a load error (`TestLoopBodyEnteredFromOutside`).
    - An advance or a counter operation that reads a header some path to the state did not extract (`TestReadOfHeaderMissedOnOnePathRefused`).
    - A stack behind an option whose header has no `length` byte (`TestOwnedStackNeedsLengthField`), or that another state extracts without stepping over the entries (`TestOwnerExtractedWithoutItsStack`). It is a load error.
    - A parser that no packet can take to accept. It is a load error (`TestParserWithoutAccept`).
    - A header stack that a count of entries bounds (`srv6.segments`) and that starts at no fixed offset must hold every entry the walk can push. At a fixed offset it may be smaller and is then truncated (D-029).
