# Formal semantics of the Kunai DSL

<div class="formal-spec">

The `ipv4.ttl` field is 8 bits wide. When its value is 255, `ipv4.ttl + 1` evaluates to 256.
The [typing rule](#122-arithmetic) checks that the literal `1` fits in 8 bits.
The [evaluation rule](#139-arithmetic-evaluation) adds the values in 64 bits.

The rules below describe how Kunai assigns types at compile time and evaluates expressions on each packet.
For a list of types and errors, see [Part I (§1 to §10)](./dsl-types.md).

<div class="spec-nav" id="contents">

[§11 Syntax](#11-abstract-syntax)
[§12 Types](#12-typing-judgments)
[§13 Evaluation](#13-operational-semantics)
[§14 Parser](#14-semantics-of-the-p4lite-parser-machine)
[§15 Code](#15-correspondence-with-the-implementation-soundness-sketch)

</div>

## 11. Abstract syntax

The [DSL grammar](./dsl-grammar.md) defines the input syntax.
The parser (`pkg/kunai/parser/`) turns the input into an abstract syntax tree (AST).

<div class="lean-source">

<span>Lean 4</span>
[AST definitions](../../spec/lean/Kunai/Syntax.lean)

</div>

### 11.1 Notation

A filter `F = ⟨L̄, w?, c̄⟩` has a sequence of layers `L̄`, an optional `where` expression `w?` and a sequence of capture clauses `c̄`.
An overbar denotes zero or more elements. A trailing `?` marks an optional element.

| Symbol | Meaning |
| --- | --- |
| `F, L, q` | Filter, layer and quantifier |
| `p, ℓ` | Protocol name declared in the vocabulary and label |
| `π, w, e` | Bracket predicate, `where` expression (`Bool`) and arithmetic expression (`Int`) |
| `c, f, v` | Capture clause, field reference and literal |
| `op_c, op_a, op_eq` | Comparison, arithmetic and equality operators |

### 11.2 Inductive definition

#### Layers and bracket predicates

| Form | Meaning and constraints |
| --- | --- |
| `L ::= proto(p, ℓ?, q, π̄)` | A single protocol layer |
| `L ::= alt(L̄)` | Choice of 2 to 4 `proto` branches. Sizes may differ. |
| `q ::= 1 \| ? \| + \| * \| {n,m} \| {n,}` | Repetition count with `n,m ∈ ℕ` |
| `π ::= cmp(f, op_c, v)` | Compare a field with a literal |
| `π ::= in(f, v̄)` | Integers, network literals or ranges `lo..hi` (§13.7) |
| `π ::= in(f, @name)` | Membership in a set declared by the host (§13.7) |
| `π ::= valid` | `[options.valid]` checks the option region for errors (D-029) |

No predicate tests a flag.
Use the bitwise `&` operator in §6.1 to test bits.

#### Where expressions and arithmetic

| Form | Meaning and constraints |
| --- | --- |
| `w ::= or(w, w) \| and(w, w) \| not(w)` | Disjunction, conjunction and negation |
| `w ::= atom_arith(e, op_c, e)` | Compare arithmetic expressions |
| `w ::= atom_lit_cmp(f, op_eq, v_net)` | The network literal can appear on either side |
| `w ::= atom_action(a)` | `action == XDP_*` |
| `w ::= atom_quant(κ, w)` | `κ ∈ {any, all}` |
| `w ::= atom_bool_lit(b)` | `b ∈ {true, false}` |
| `w ::= atom_bool_exists(f_aux)` | Whether the parser extracted the auxiliary header |
| `w ::= atom_valid(r)` | `r.options.valid` takes a protocol name or label `r` (D-029) |
| `w ::= atom_bool_eq(w, op_eq, w)` | `Bool == Bool` / `Bool != Bool` |
| `e ::= const(n)` | `n ∈ [−2⁶³, 2⁶⁴)`. The context determines the width. |
| `e ::= wide(n)` | `int<128>(n)`, `n ∈ [0, 2¹²⁸)`, `Int<128>` (D-038) |
| `e ::= field(f)` | Field reference |
| `e ::= binop(op_a, e, e)` | Binary operation |
| `op_c` | `==`, `!=`, `<`, `≤`, `>`, `≥` |
| `op_a` | `+`, `−`, `*`, `/`, `%`, `&`, `\|`, `^`, `<<`, `>>` |
| `op_eq` | `==`, `!=` |

#### Field references and literals

| Form | Meaning and constraints |
| --- | --- |
| `f ::= ident` | Primary field |
| `f ::= ident.ident` | `<aux>.<field>` / `@<label>.<field>` |
| `f ::= ident[idx].ident` | Static index into an auxiliary header stack |
| `f ::= ident[f].ident` | Dynamic index from a parent field |
| `f ::= ident.options.IDENT.ident` | Option lookup |
| `f ::= ident.exists` | Presence of an auxiliary header (`Bool`) |
| `v ::= int_lit(n)` | `n ∈ [−2⁶³, 2⁶⁴)` |
| `v ::= range_lit(lo, hi)` | Range `N..M` for `in` only |
| `v ::= ipv4_lit \| ipv6_lit \| mac_lit` | `Int<32>` / `Int<128>` / `Int<48>` |
| `v ::= cidr_lit(af, prefix)` | `af ∈ {4, 6}` |
| `v ::= bool_lit(b)` | `b ∈ {true, false}` |
| `v ::= action_lit(a)` | `a ∈ caps.Lang.Action ∪ XDP_*` |
| `v ::= ident_lit(name)` | A named constant declared by the field's `enum bit<N>` (§4.8, D-051) |
| `v ::= string_lit(s)` | Parser only. The code generator does not support strings. |
| `a` | Host actions `XDP_PASS`, `XDP_DROP`, `XDP_TX`, `XDP_REDIRECT` and `XDP_ABORTED` |

#### Capture clauses

In `c ::= cap(spec, w?)`, `spec` selects the capture range.
The parser maps each form to a `CaptureKind` in the AST.

| Spec form | AST and range |
| --- | --- |
| `all` | `CapAll`<br>The whole packet in the model. The host applies its default capture limit. |
| `headers` | `CapHeaders`<br>headers accumulated up to the end of the chain |
| `headers+N` | `CapHeadersPlus`<br>the above + N bytes |
| `label+N` / `proto+N` / `layer-target` | `CapToLayer` (`Extra=N`)<br>up to the target layer + N bytes |
| `absolute(N)` | `CapAbsolute`<br>a static N bytes, independent of the chain structure |
| `fields(f̄)` | `CapFields`<br>a list of individual fields; not supported by codegen |

### 11.3 The environment Γ

Type checking and evaluation share the environment `Γ`.

| Component of `Γ = ⟨V, Λ, Σ, Caps⟩` | Role |
| --- | --- |
| `V : Vocabulary` | Maps each protocol name to its `ProtocolSpec`, including field widths and auxiliary header structure |
| `Λ : Label → LayerInst` | Resolved label bindings |
| `Σ : Stack → AuxSpec` | Declared stack shape, including capacity |
| `Caps : Action → Int<32>` | Actions accepted by the host and their values |

The resolver takes the syntax tree and Γ as input and outputs the IR, a subset of the abstract syntax, with type information.

## 12. Typing judgments

Read `Γ ⊢ e : τ` as expression `e` has type `τ` in environment `Γ`.
If all the premises of a rule hold, its conclusion follows.
For example, `ipv4.ttl` is an 8-bit field, so `T-FieldPrim` gives `Γ ⊢ field(ipv4.ttl) : Int<8>`.

<div class="lean-source">

<span>Lean 4</span>
[Static checks](../../spec/lean/Kunai/Eval/Check.lean)

</div>

### 12.1 Values and expressions

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-IntLit` | `v ∈ [−2⁶³, 2⁶⁴)` | `Γ ⊢ const(v) : Int<·>` |
| `T-WideLit` | `n ∈ [0, 2¹²⁸)` | `Γ ⊢ wide(n) : Int<128>` |
| `T-FieldPrim` | `f` is an `N`-bit primary field of `p` | `Γ ⊢ field(f) : Int<N>` |
| `T-FieldAux` | `f` is an `N`-bit field of auxiliary header `h` extracted by `p` in the chain | `Γ ⊢ field(p.h.f) : Int<N>` |
| `T-FieldStackStatic` | `f` is an `N`-bit field of `s[i]`<br>`i ∈ [0, capacity(s))` | `Γ ⊢ field(p.s[i].f) : Int<N>` |
| `T-BoolLit` | `b ∈ {true, false}` | `Γ ⊢ bool_lit(b) : Bool` |
| `T-ActionLit` | `a ∈ Caps` | `Γ ⊢ action_lit(a) : Action` |
| `T-ConstLit` | `f : Int<N>` has no bit-slice<br>`consts(f)(name) = k` | `Γ ⊢_f ident_lit(name) : Int<N>` |

</div>

In `T-ConstLit`, `consts(f)` is the table of names and values that the `enum bit<N>` of field `f` declares.
In a bracket, `f` is the field of the predicate.
In a where clause the scope is one comparison: when all fields of the comparison have the same table, the name is looked up in it (D-051).
The value of the named constant is `k`, and the later rules treat it as `const(k)`.

The dot in `Int<·>` means the context determines the width.
The following literals have fixed types.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-IPv4Lit` | `ipv4_lit` | `ipv4_lit : Int<32>` |
| `T-IPv6Lit` | `ipv6_lit` | `ipv6_lit : Int<128>` |
| `T-MACLit` | `mac_lit` | `mac_lit : Int<48>` |
| `T-CIDR4Lit` | `cidr_lit(4, k)` | `cidr_lit(4, k) : CIDR4` |
| `T-CIDR6Lit` | `cidr_lit(6, k)` | `cidr_lit(6, k) : CIDR6` |

</div>

When a network literal is compared with a field (§7.5, T-CmpCIDR4 / T-CmpCIDR6 in §12.3), the field's width is its width after T-FieldSlice of §3.4. `ipv6.dst[96:128]` is Int<32>, so it can be compared with an IPv4 literal; `ipv6.dst[64:128]` is Int<64>, so it cannot be compared with an IPv6 literal.

### 12.2 Arithmetic

In `ipv4.ttl + 1`, the width of `ttl` sets the type of `1` to `Int<8>`. The expression also has type `Int<8>`.
[§13.9](#139-arithmetic-evaluation) defines the runtime width.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-ArithBin` | `Γ ⊢ e₁ : Int<N>`<br>`Γ ⊢ e₂ : Int<M>`<br>`op_a ∈ {+, −, *, /, %, &, \|, ^, <<, >>}`<br>`op_a ∈ {/, %} ⇒ e₂ ∉ {const(0), wide(0)}`<br>`max(N, M) > 64 ⇒ op_a ∈ {+, −}` | `Γ ⊢ binop(op_a, e₁, e₂) : Int<max(N, M)>` |

</div>

The bitwise and shift operators (`&`, `|`, `^`, `<<`, `>>`) follow the same widening rule as arithmetic.
The right operand of `<<` / `>>` is conceptually a scalar shift amount.
Type computation treats it like any other binary operand, but in practice a static literal is recommended, as at the end of §6.1.

For literal narrowing, when `Γ ⊢ e₁ : Int<·>`, N is decided by the surrounding context, and the literal goes through the fit check (§7).
That context is either the width of the field it is compared with, or the width of the other operand of an arithmetic binop.

#### Division and remainder by zero

A literal zero divisor is a type error.
If a field evaluates to zero at runtime, the rules in §13.9 apply.
These examples use `tcp.dport = 80` and `ipv4.ttl = 0`.

| Filter | Result |
| --- | --- |
| `eth/ipv4/tcp where (tcp.dport / 0) == 0` | Type error |
| `eth/ipv4/tcp where (tcp.dport % 0) == 80` | Type error |
| `eth/ipv4/tcp where (tcp.dport / ipv4.ttl) == 0` | Accept because the quotient is 0 |
| `eth/ipv4/tcp where (tcp.dport % ipv4.ttl) == 80` | Accept because the remainder is 80 |

### 12.3 Comparison

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-CmpEq-Int` | `Γ ⊢ e₁ : Int<N>`<br>`Γ ⊢ e₂ : Int<M>`<br>`op_c ∈ {==, !=}` | `Γ ⊢ cmp(e₁, op_c, e₂) : Bool` |
| `T-CmpOrd-Int` | `Γ ⊢ e₁ : Int<N>`<br>`Γ ⊢ e₂ : Int<M>`<br>`op_c ∈ {<, ≤, >, ≥}` | `Γ ⊢ cmp(e₁, op_c, e₂) : Bool` |
| `T-CmpCIDR4` | `Γ ⊢ e : Int<32>`<br>`op_c ∈ {==, !=}` | `Γ ⊢ cmp(e, op_c, cidr_lit(4,k)) : Bool` |
| `T-CmpCIDR6` | `Γ ⊢ e : Int<128>`<br>`op_c ∈ {==, !=}` | `Γ ⊢ cmp(e, op_c, cidr_lit(6,k)) : Bool` |
| `T-CmpAction` | `Γ ⊢ a : Action` | `Γ ⊢ cmp(action_keyword, ==, a) : Bool` |

</div>

Integer equality widens both operands to `Int<max(N,M)>`.
For ordered comparisons in brackets and `where`, code generation requires `max(N,M) ≤ 128`.
The CIDR rules apply with the literal on either side (§6.2).

No rule covers an ordered comparison on `CIDR4`, `CIDR6`, `Action` or `Bool`, so such a comparison is a type error. A comparison with `action` takes only the form `action == NAME`; `!=` and the swapped form are not in the syntax (§6.2).

### 12.4 Bool atoms and logical connectives

In a Boolean context, an integer expression `e` means `e != 0`.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-Where-Bool-Decay` | `Γ ⊢ e : Int<N>` | `Γ ⊢ atom_arith(e, !=, const(0)) : Bool` |
| `T-Where-BoolLit` | `b ∈ {true, false}` | `Γ ⊢ atom_bool_lit(b) : Bool` |
| `T-Where-Exists` | `f_aux` has the form `<proto>.<aux>` | `Γ ⊢ atom_bool_exists(f_aux) : Bool` |
| `T-Where-BoolEq` | `Γ ⊢ w₁ : Bool`<br>`Γ ⊢ w₂ : Bool`<br>`op_eq ∈ {==, !=}` | `Γ ⊢ atom_bool_eq(w₁, op_eq, w₂) : Bool` |
| `T-And` | `Γ ⊢ w₁ : Bool`<br>`Γ ⊢ w₂ : Bool` | `Γ ⊢ and(w₁, w₂) : Bool` |
| `T-Or` | `Γ ⊢ w₁ : Bool`<br>`Γ ⊢ w₂ : Bool` | `Γ ⊢ or(w₁, w₂) : Bool` |
| `T-Not` | `Γ ⊢ w : Bool` | `Γ ⊢ not(w) : Bool` |
| `T-Quant` | `Γ, x : aux-stack(s) ⊢ w : Bool`<br>`κ ∈ {any, all}`<br>`w` iterates one stack `s`. All unindexed references to it denote the same element `x`. | `Γ ⊢ atom_quant(κ, w) : Bool` |

</div>

The predicate `skip-region(spec)` requires a byte counter delimiting the option region and no `@kunai_option_region[on_fault=fail]` declaration.
Using `options.valid` on any other layer is a type error.
In both forms, `options` must match the option segment name of `p`.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-Where-Valid` | `r` resolves statically to layer `p`<br>`skip-region(V(p))` | `Γ ⊢ atom_valid(r) : Bool` |
| `T-Pred-Valid` | `π̄` is the bracket predicate list of `p`<br>`skip-region(V(p))` | `Γ ⊢_p valid : Bool` |

</div>

### 12.5 The whole filter

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-Layer` | `p ∈ V`<br>The chain position and parser permit `q`<br>`∀ π ∈ π̄. Γ ⊢ π : Predicate-of-p` | `Γ ⊢ proto(p, ℓ?, q, π̄) : LayerOK` |
| `T-LayerAlt` | `∀ L ∈ L̄. Γ ⊢ L : LayerOK`<br>`∀ L ∈ L̄. L = proto(p, ℓ?, 1, π̄)`<br>The choice follows a parent with a Field dispatch constant for each branch. Sizes may differ (D-004). | `Γ ⊢ alt(L̄) : LayerOK` |
| `T-Filter` | `Γ ⊢ L̄ : LayerOK*`<br>`Γ ⊢ w : Bool` when present<br>`∀ c ∈ c̄. Γ ⊢ c : CaptureOK` | `Γ ⊢ ⟨L̄, w?, c̄⟩ : FilterOK` |

</div>

#### Rules that depend on the host

A host where the kernel moves the outer VLAN tag into skb metadata, such as tc, cgroup-skb or netfilter, sets `vlanInMetadata`. On such a host, a `vlan` / `qinq` layer at the outer tag position must be optional. A layer is at the outer tag position when the root of the chain is `eth` and only tags lie between the root and that layer. The tags are `vlan` and `qinq`, and an alternation made only of tags also counts as a tag. The check looks only at the protocol names of the chain.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `T-Layer-OuterTag` | `H.vlanInMetadata`<br>`L̄ = L_0 · L_1 · … · L_k`<br>`L_0 = proto(eth, ℓ?, 1, π̄)`<br>`∀ j ∈ (0, i). tag(L_j)`<br>`L_i = proto(p, ℓ?, q, π̄) ∨ (L_i = alt(L̄′) ∧ proto(p, ℓ?, q, π̄) ∈ L̄′)`<br>`p ∈ {vlan, qinq} ∧ lo(q) ≥ 1` | `Γ ⊬ L_i : LayerOK` |

</div>

`H` is the declaration of the host that receives the filter (`Caps` in Γ). `tag(L)` holds when L is `proto(p, …)` with p ∈ {vlan, qinq}, or when L is `alt(L̄')` and every member of L̄' is. `lo(q)` is the quantifier's lower bound; members of an alternation have no quantifier, so it is 1 for them. [T-Layer] cannot apply to a layer that this rule matches.

In Lean, `outerTagPos` and `checkProtoShape` in `Check.lean` implement it, and Go returns `codegen.ErrVlanInMetadata`. The rule does not apply to tags inside a tunnel or to chains whose root is not `eth`. With `--tc-vlan-reinsert` on the bpf-ninja tc host, the specification's host is `tc_wire_entry` / `tc_wire_exit`. On that host `vlanInMetadata` is false, so the rule does not apply.

An optional outer tag does not match this rule and compiles, including reads in bracket predicates, where and capture. The filter sees the bytes the kernel holds, so on a frame with one tag the layer is absent, and on a QinQ frame it reads the C-tag. The reasoning is in D-008 of [Kunai semantics decision log](./spec/lean-decisions.md) and its addenda 1 to 6.

## 13. Operational semantics

Each packet receives a verdict of `accept` or `reject`.
The arrow `⇓` relates an expression or filter to its final result (big-step semantics).

<div class="lean-source">

<span>Lean 4</span>
[Filter evaluation](../../spec/lean/Kunai/Eval.lean)
[Layers and repetition](../../spec/lean/Kunai/Eval/Layer.lean)
[Where and capture](../../spec/lean/Kunai/Eval/Where.lean)

</div>

<div class="spec-index">

- [13.1 State](#131-states-and-judgments)
- [13.2 Filter](#132-the-whole-filter)
- [13.3 Chain](#133-layer-chain)
- [13.4 Single layer](#134-single-layer-proto-q--1)
- [13.5 Quantifiers](#135-quantifiers)
- [13.6 Capture range](#136-capture-evaluation)
- [13.7 Predicates](#137-bracket-predicates)
- [13.8 Where](#138-where-expressions)
- [13.9 Arithmetic](#139-arithmetic-evaluation)

</div>

### 13.1 States and judgments

The packet `P` is an immutable byte sequence.
When the host sets a read limit `B`, the chain, `where` and capture conditions see only the first `min(B, |P|)` bytes.
Without a limit they see the whole packet. Capture ranges in §13.6 refer to the original packet.

Reading each layer updates the state `σ = ⟨π, α, Λ⟩`.
Here `π` denotes the cursor. In §11 it denotes a predicate.

| State | Meaning |
| --- | --- |
| `π : ℕ` | Byte offset, initially 0 |
| `α : (LayerInst × AuxName) ⇀ AuxView` | Offset and bytes of each extracted auxiliary header |
| `Λ : Label → LayerInst` | Label bindings built as the chain advances |

| Judgment | Meaning |
| --- | --- |
| `⟨L̄, σ⟩ ⇓_P σ' ✓` | The chain succeeds with final state `σ'` |
| `⟨L̄, σ⟩ ⇓_P ✗` | The chain fails |
| `⟨w, σ⟩ ⇓_P b` | The `where` expression yields `b ∈ Bool` |
| `⟨e, σ⟩ ⇓_P n` | Arithmetic yields `n ∈ Int` |
| `⟨F, P⟩ ⇓ accept(captures) \| reject` | Final filter verdict |

### 13.2 The whole filter

The filter accepts a packet when the chain succeeds and both the filter and capture conditions hold.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-Filter-Accept` | `⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ⟨π', α', Λ'⟩ ✓`<br>`w` absent or `⟨w, ⟨π', α', Λ'⟩⟩ ⇓_P true`<br>`captures = eval-captures(c̄, ⟨π', α', Λ'⟩, P)` | `⟨⟨L̄, w?, c̄⟩, P⟩ ⇓ accept(captures)` |
| `E-Filter-Reject-Chain` | `⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ✗` | `⟨F, P⟩ ⇓ reject` |
| `E-Filter-Reject-Where` | Chain succeeds and `⟨w, σ⟩ ⇓_P false` | `⟨F, P⟩ ⇓ reject` |

</div>

### 13.3 Layer chain

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-Chain-Empty` | None | `⟨ε, σ⟩ ⇓_P σ ✓` |
| `E-Chain-Cons` | `⟨L, σ⟩ ⇓_P σ' ✓`<br>`⟨L̄, σ'⟩ ⇓_P σ'' ✓` | `⟨L · L̄, σ⟩ ⇓_P σ'' ✓` |
| `E-Chain-Fail` | `⟨L, σ⟩ ⇓_P ✗` | `⟨L · L̄, σ⟩ ⇓_P ✗` |

</div>

### 13.4 Single layer (proto, q = 1)

For `L = proto(p, ℓ?, 1, π̄)`, check the bounds and parent dispatch, then extract auxiliary headers with the parser in §14.
Bind the label `ℓ` if present and test the bracket predicates in the updated state.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-Layer-Proto-1` | `π + \|p_header\| ≤ \|P\|`<br>`parent_dispatch(p, ⟨π, α, Λ⟩, P) = ok`<br>`⟨α', ok⟩ = aux-extract(p, π, P, α)`<br>`inst = layer-instance-of(p, π, ok)`<br>`π' = π + total_bytes(p, P, π)`<br>`Λ' = Λ ⊕ {ℓ ↦ inst}`<br>`∀ ρ ∈ π̄. ⟨ρ, ⟨π', α', Λ'⟩⟩ ⇓_P true` | `⟨L, ⟨π, α, Λ⟩⟩ ⇓_P ⟨π', α', Λ'⟩ ✓` |
| `E-Layer-Proto-1-Fail-Bounds` | `π + \|p_header\| > \|P\|` | `⟨L, σ⟩ ⇓_P ✗` |
| `E-Layer-Proto-1-Fail-Disp` | `parent_dispatch(p, σ, P) = miss` | `⟨L, σ⟩ ⇓_P ✗` |
| `E-Layer-Proto-1-Fail-Pred` | `∃ ρ ∈ π̄. ⟨ρ, σ'⟩ ⇓_P false` | `⟨L, σ⟩ ⇓_P ✗` |

</div>

The value of `total_bytes` includes the primary header and extracted auxiliary headers.
If `ok = false`, use the declared length (D-029).
Both `E-Pred-Valid` and `E-W-Valid` read this flag.

For `L̄ = L_1 · … · L_k`, the first branch matching the dispatch determines the result.
Even if that branch fails, evaluation stops (D-004, D-010).

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-Layer-Alt-First` | `∃ i. parent_dispatch(p_i, σ, P) = ok`<br>`∀ j < i. parent_dispatch(p_j, σ, P) = miss`<br>`⟨L_i, σ⟩ ⇓_P r` | `⟨alt(L̄), σ⟩ ⇓_P r` |
| `E-Layer-Alt-None` | `∀ i. parent_dispatch(p_i, σ, P) = miss` | `⟨alt(L̄), σ⟩ ⇓_P ✗` |

</div>

The chain root needs no dispatch.
For every other layer, the child's vocabulary must declare an edge from each possible parent, including each alternative and any parent exposed by skipping layers (D-070).
A missing edge is a type error, even if the child validates its own header.

`parent_dispatch(p, σ, P)` returns `miss` when the previous header is p itself and carries p's end mark (`<SELF>_CHAIN_END_<FIELD>`, such as the MPLS s-bit = 1).
This check runs before the dispatch constant kind is inspected.

- A Field edge tests the parent's fields. A mismatch is a `miss`. Once the field selects the child, failure of its own check rejects the packet.
- A `NO_CHECK` edge from a different protocol uses the child's required primary fields, if any. A readable value outside the allowed set gives a `miss`, so `mpls/ipv4?` skips a different version. An unreadable field falls through to the header bounds check.
- Other `NO_CHECK` edges return `ok` after the end-mark check. They cannot detect absence, so a zero lower bound is a type error unless the edge is a self edge with an end mark. In `mpls/mpls?`, the first label's `s = 1` skips the second label.

### 13.5 Quantifiers

The quantifier `q` sets the bounds on repetitions of `L(1)` from §13.4.
For example, `?` permits zero or one occurrence and `{n,m}` permits `n` through `m` occurrences.

`E-Quant-Optional` uses the presence of a layer and its end mark to evaluate `L(?)`.

| Case | Condition and result |
| --- | --- |
| `A` | `⟨L(1), σ⟩ ⇓_P σ' ✓ ∧ ended(p, σ')`<br>`⇒ ⟨L(?), σ⟩ ⇓_P σ' ✓` |
| `B` | `parent_dispatch(p, σ, P) = miss`<br>`⇒ ⟨L(?), σ⟩ ⇓_P σ ✓` |
| `C` | `⟨L(1), σ⟩ ⇓_P σ' ✓ ∧ ¬ended(p, σ')`<br>`⇒ ⟨L(?), σ⟩ ⇓_P ✗` (D-024) |

For `L({n,m})`, assume `n ≤ m` and start from `σ_0 = σ`.
Let `k` count successful reads of `L(1)`.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-Quant-Range-Step` | `∀ i ∈ [0, k). ⟨L(1), σ_i⟩ ⇓_P σ_{i+1} ✓`<br>`parent_dispatch(p, σ_k, P) = miss ∨ k = m`<br>`n ≤ k ≤ m`<br>`k = m ≥ 1 ⇒ ended(p, σ_m)` | `⟨L({n,m}), σ⟩ ⇓_P σ_k ✓` |
| `E-Quant-Range-Fail` | At the stopping point, `k < n` | `⟨L({n,m}), σ⟩ ⇓_P ✗` |
| `E-Quant-Range-Fail-Overrun` | At `k = m ≥ 1`, only the last premise of Range-Step fails<br>`¬ended(p, σ_m)` (D-024) | `⟨L({n,m}), σ⟩ ⇓_P ✗` |
| `E-Quant-Range-Fail-Extract` | `∃ i < m. ∀ j < i. ⟨L(1), σ_j⟩ ⇓_P σ_{j+1} ✓`<br>`parent_dispatch(p, σ_i, P) = ok`<br>`⟨L(1), σ_i⟩ ⇓_P ✗` | `⟨L({n,m}), σ⟩ ⇓_P ✗` |

</div>

| Rule | Equivalent bounded form |
| --- | --- |
| `E-Quant-Plus` | `L(+) ≡ L({1, m_chain})` |
| `E-Quant-Star` | `L(*) ≡ L({0, m_chain})` |
| `E-Quant-Open` | `L({n,}) ≡ L({n, m_chain})` |

#### When iteration stops

Here `m_chain` is the `<SELF>_MAX_DEPTH` declared by the protocol's vocabulary; for `mpls`, it is 8. `evalProtoLayer` in Lean's `Eval/Layer.lean` uses `spec.maxDepth` and treats values above 32 (`chainCap`) as illTyped. Go enforces the same limit of 32 (`bpfLoopChainCap`).

For a protocol p with an end-of-stack mark such as the MPLS s-bit, `ended(p, σ)` holds when the last p header taken in σ carries that mark.
The end mark is declared in the vocabulary with a `<SELF>_CHAIN_END_<FIELD>` const such as `MPLS_CHAIN_END_S`.
For a protocol without a mark, it is always true.

If iteration stops at the upper bound without the end mark present, the stack is deeper than the quantifier allows, and the result is ✗.
When iteration stops on a dispatch miss, the mark is not checked.
As §13.4 notes, parent_dispatch returns miss right after a header carrying the end mark.
A stack that stopped on a miss has therefore either ended already or is followed by a header other than p.
This rule is based on D-024 in [Kunai semantics decision log](./spec/lean-decisions.md); in Lean, `chainEnded`, `iterate`, and `extractOpt` implement it.

Iteration stops normally only on a parent_dispatch miss or upon reaching the upper bound.
When the dispatch matches and L(1) then fails (out of bounds, or a bracket predicate does not hold), the layer is not skipped as in case B of `?`.
The whole layer is ✗ ([Kunai semantics decision log](./spec/lean-decisions.md) D-001, D-005).

#### Optional layers and repetition bounds

<div class="lean-proof">

Proved in Lean 4

For the same protocol layer, `?` and `{0,1}` produce identical evaluation results.
Both skip the layer only on a dispatch miss.

- `eth/mpls/mpls?/ipv4/tcp`
- `eth/mpls/mpls{0,1}/ipv4/tcp`

[Read the theorem and proof of `opt_eq_range`](../../spec/lean/Kunai/Laws.lean#L82-L90)

</div>

In the implementation, `+` / `*` / `{n,m>4}` on a fixed-length layer are emitted by `pkg/kunai/codegen/bpfloop.go` as `bpf_loop` plus a bpf2bpf callback.
`{n,m≤4}` is unrolled statically by `chain.go`.
Both paths check the end mark when they reach the upper bound.
For a variable-length layer with a parser machine such as ipv4 or ipv6, `genStaticMachineChain` expands the parser machine per instance for every quantifier.
An open bound becomes `<PROTO>_MAX_DEPTH` instances, matching the fuel of `iterate`.

### 13.6 Capture evaluation

`eval-captures` resolves each capture clause into a byte range from the chain state ⟨π', α', Λ'⟩ after the layers are resolved.

When every gate is true, `eval-captures(c̄, σ, P) = [eval-cap(c, σ, P) | c ∈ c̄]`.
If any gate is false, `⟨F, P⟩ ⇓ reject`.
Each capture condition combines with the filter condition by logical AND (D-021).

| Gate | Value |
| --- | --- |
| `gate(cap(spec, ε), σ)` | `true` |
| `gate(cap(spec, w), σ)` | `⟨w, σ⟩ ⇓_P true` |

Lean returns a pair of offsets for each clause. The notation below also shows the corresponding bytes.
Each result is a triple `(offset_start, offset_end, view)` with `view ⊆ P[offset_start..offset_end]`.
The table abbreviates the view as `…`.

| `spec` | `eval-cap(cap(spec, _), σ, P)` |
| --- | --- |
| `all` | `(0, \|P\|, P)` |
| `headers` | `(0, min(hdrs(L̄), \|P\|), …)` |
| `headers+N` | `(0, min(hdrs(L̄) + N, \|P\|), …)` |
| `label+N` | `(off(Λ[label]), min(off(Λ[label]) + \|label_layer\| + N, \|P\|), …)` |
| `proto+N` | `(off(layer_of(proto)), …)` |
| `absolute(N)` | `(0, min(N, \|P\|), …)` |
| `layer-target` | Byte range of the layer instance |

If a layer was skipped and `Λ[label]` is absent, omit that clause (D-020).
The implementation uses the compile-time upper bound with every instance present, so it can capture extra bytes when some are missing.

The chain structure determines the constant `hdrs` (D-039).
The fixed length `fixed(p)` excludes options and extension headers. The bound `m_chain(p)` comes from §13.5.

| Expression | Value |
| --- | --- |
| `hdrs(L̄)` | `Σ_{L ∈ L̄} hdrs(L)` |
| `hdrs(proto(p, _, q, _))` | `fixed(p) × inst(q)` |
| `hdrs(alt(L̄))` | `max_{L ∈ L̄} hdrs(L)` |
| `inst(1), inst(?)` | `1` |
| `inst({n,m})` | `m` |
| `inst(+), inst(*), inst({n,})` | `m_chain(p)` |

In the implementation, `pkg/kunai/codegen/capture.go` expands `eval-captures` into BPF instructions and writes the view to the perf event.

### 13.7 Bracket predicates

The function `lift(v)` converts a literal to a number.
It converts a named constant to its value in `consts(f)`.
Each element `a` in an `in` list is an integer, IPv4, IPv6, MAC or CIDR literal, or an inclusive range.
The comparison `op_=` uses `==` from `E-Pred-Cmp`, which tests prefix membership for CIDR.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-Pred-Cmp` | `⟨field(f), σ⟩ ⇓_P n_f`<br>`v_n = lift(v) : Int<N>`<br>`op_c(n_f, v_n) = b` | `⟨cmp(f, op_c, v), σ⟩ ⇓_P b` |
| `E-Pred-In` | `⟨field(f), σ⟩ ⇓_P n_f`<br>`b = ∃ a ∈ ā. ((a = v ∧ op_=(n_f, v)) ∨ (a = lo..hi ∧ lo ≤ n_f ≤ hi))` | `⟨in(f, ā), σ⟩ ⇓_P b` |
| `E-Pred-InSet` | `⟨field(f), σ⟩ ⇓_P n_f`<br>`S = sets_H(name)`<br>`width(S) = 8·ldx(f)`<br>`b = (n_f ∈ members(S))` | `⟨in(f, @name), σ⟩ ⇓_P b` |
| `E-Pred-Valid` | `inst` is the layer instance in `σ'`. See §14.4 for `ok`. | `⟨valid, σ'⟩ ⇓_P ok(inst)` |

</div>

#### Key width for named sets

The host declares `sets_H(name)`. An undeclared name is a type error.
The host looks up the key after evaluating the filter and combines the result with its verdict using logical AND.

The load width `ldx(f)` is the smallest window of 1, 2, 4 or 8 bytes covering the field bits in the header.
Fields of 3 and 6 bytes use 4 and 8 bytes respectively.
The slices `traffic_class[0:4]` and `traffic_class[0:6]` use 1 and 2 bytes respectively.
A whole `Int<128>` field, including `[0:128]`, uses 16 bytes (D-036).

The layer of `in @name` must sit at a position where it is always extracted.
On a quantified layer (`?`, `*`, `+`, `{n,m}`) or a member of an alternation, it is ill-typed because some paths would not write the key (D-036).
The host keeps one key per set and performs one lookup, so a filter that refers to the same set from two predicates is ill-typed.

A filter is also ill-typed if its referenced keys, laid out in chain order and aligned to their widths, do not fit in the host's 16-byte key buffer.
The specification covers only scalar sets, not sets with composite keys.
A slice key must be 64 bits or less, or `[0:128]`, which covers a whole Int<128> field.
A slice of 65 to 127 bits has no key type and is ill-typed.

Besides the layer's primary fields, `f` can refer to an aux header or a constant-index stack element under the same T-FieldAux / T-FieldStackStatic rules as `where`.
Examples are `srv6[segments[0].addr == …]` and `ipv6[exts[1].next_header == 6]`.
The read behaves the same as `load(f, σ', P)`.
[Theorem `bracket_eq_where`](../../spec/lean/Kunai/Laws.lean#L226-L245) relates the comparison in brackets to the corresponding `where` expression.

An unextracted aux header or an out-of-range element makes the predicate false (D-027 / D-031), and the read sees the value after write-back (D-032).
Unindexed iterators and dynamic indexes are ill-typed in a bracket; use `where` instead.

#### When a bracket comparison can move to where

<div class="lean-proof">

Proved in Lean 4

These filters accept exactly the same packets.

- `eth/ipv4/tcp[dport < 1024]`
- `eth/ipv4/tcp where tcp.dport < 1024`

[Read the proof for this example](../../spec/lean/Kunai/Laws.lean#L779-L803)

[The general theorem `bracket_iff_where_eval`](../../spec/lean/Kunai/Laws.lean#L612-L671) requires a mandatory, unquantified layer that its protocol name identifies uniquely.
The bracket form must type-check and have a single comparison on that layer.
Moving this comparison supplies the only `where` condition. Neither filter has a capture clause.
If neither accepts, the reasons for failure can differ.

</div>

### 13.8 Where expressions

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-W-And` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂`<br>`b = b₁ ∧ b₂` | `⟨and(w₁, w₂), σ⟩ ⇓_P b` |
| `E-W-Or` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂`<br>`b = b₁ ∨ b₂` | `⟨or(w₁, w₂), σ⟩ ⇓_P b` |
| `E-W-Not` | `⟨w, σ⟩ ⇓_P b` | `⟨not(w), σ⟩ ⇓_P ¬b` |
| `E-W-BoolLit` | None | `⟨atom_bool_lit(b), σ⟩ ⇓_P b` |
| `E-W-BoolEq-iff` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂` | `⟨atom_bool_eq(w₁, ==, w₂), σ⟩ ⇓_P (b₁ ↔ b₂)` |
| `E-W-BoolEq-xor` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂` | `⟨atom_bool_eq(w₁, !=, w₂), σ⟩ ⇓_P (b₁ ⊕ b₂)` |

</div>

#### Comparisons and layer presence

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-W-Arith` | `⟨e₁, σ⟩ ⇓_P n₁`<br>`⟨e₂, σ⟩ ⇓_P n₂`<br>`op_c(n₁, n₂) = b` | `⟨atom_arith(e₁, op_c, e₂), σ⟩ ⇓_P b` |
| `E-W-LitCmp` | `⟨field(f), σ⟩ ⇓_P n`<br>`v_n = lift(v_net)`<br>`op_eq(n, v_n) = b` | `⟨atom_lit_cmp(f, op_eq, v_net), σ⟩ ⇓_P b` |
| `E-W-Action` | fexit only<br>`a_actual = host-action-of(σ)`<br>`op_c(a_actual, a) = b` | `⟨atom_action(action == a), σ⟩ ⇓_P b` |
| `E-W-Exists` | `(LayerInst × AuxName) ∈ dom(α)` | `⟨atom_bool_exists(f_aux), σ⟩ ⇓_P true` |
| `E-W-Exists` | `(LayerInst × AuxName) ∉ dom(α)` | `⟨atom_bool_exists(f_aux), σ⟩ ⇓_P false` |
| `E-W-Valid` | `r` resolves to `inst` in `σ` | `⟨atom_valid(r), σ⟩ ⇓_P ok(inst)` |
| `E-W-Valid-Absent` | `r` has no instance in `σ`, as with a skipped `?` layer | `⟨atom_valid(r), σ⟩ ⇓_P false` |

</div>

#### Quantifying over stacks

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-W-Any` | `∃ i ∈ [0, count(stack(σ))). ⟨w[x ↦ stack[i]], σ⟩ ⇓_P true` | `⟨any(w), σ⟩ ⇓_P true` |
| `E-W-All` | `present(stack(σ)) ∧ ¬truncated(stack(σ))`<br>`∀ i ∈ [0, count(stack(σ))). ⟨w[x ↦ stack[i]], σ⟩ ⇓_P true` | `⟨all(w), σ⟩ ⇓_P true` |

</div>

If the parser dropped entries because the stack filled up, `all` is false because it cannot check every entry.
`any` checks the retained entries (§14.5).

On an empty stack, `any` is false and `all` is true.
If `?` or `*` skipped the entire layer that owns the stack, both are false (D-003, D-007).

### 13.9 Arithmetic evaluation

The operation `load` also reads extracted auxiliary headers.
If `?` or `*` skipped the layer of `f`, the atom containing `f` evaluates to false (D-003).

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `E-A-Const` | §7.3 determines the width `N` | `⟨const(n), σ⟩ ⇓_P n mod 2^N` |
| `E-A-Wide` | None | `⟨wide(n), σ⟩ ⇓_P n` |
| `E-A-Field` | `load(f, σ, P) = n` | `⟨field(f), σ⟩ ⇓_P n` |
| `E-A-BinOp` | `⟨e₁, σ⟩ ⇓_P n₁`<br>`⟨e₂, σ⟩ ⇓_P n₂`<br>`w = max(width(e₁), width(e₂))`<br>Compute `r` using the table below | `⟨binop(op_a, e₁, e₂), σ⟩ ⇓_P r` |

</div>

| Operator for `w ≤ 64` | Result `r` |
| --- | --- |
| `+, −, *, &, \|, ^` | `(n₁ op_a n₂) mod 2^64` (D-015) |
| `/` | `⌊n₁ / n₂⌋`. A runtime divisor of zero yields `0`. |
| `%` | `n₁ mod n₂`. A runtime divisor of zero yields `n₁` (D-022). |
| `<<, >>` | Shift `n₁` by `n₂ mod 64` bits (D-014) |

For `w > 64`, addition and subtraction yield `(n₁ op_a n₂) mod 2^w`.
The implementation uses two words for `Int<128>` (D-035).
Other operators cause a type error. Use a bit slice or a CIDR literal (§9).

For `w ≤ 64`, the literal fit check (§7.3) uses `w` and arithmetic uses `Int<64>`.
This explains why `ipv4.ttl + 1` yields 256 when the TTL is 255.
For IPv6 `src` and `dst`, addition and subtraction wrap modulo `2^128`.
Comparisons use the values regardless of width.

#### Value expressions for the host

A host can pass up to eight integer expressions to `kunai.CompileWithValues`.
Parse each string with `parser.ParseValue`.
The expressions use the arithmetic rules of `where` and refer to the same layers and labels as the filter.

Each arithmetic operand must fit in 64 bits. For a wider field, select a slice such as `ipv6.src[64:128]`.
With `Host.WideValues`, a field on its own can occupy two of the eight result words for a width of 65 to 128 bits.
With `n` result words, each expression can nest binary operators up to `15 − n` levels because the results and the presence mask share the arithmetic stack.

Kunai evaluates the expressions only on a match.
If a layer or option is absent, or a read extends past the packet or its first 512 bytes, only that result is missing.
For example, suppose the filter allows an optional VLAN tag before IPv4.
When an untagged IPv4 packet matches, the host still gets `ipv4.ttl` even though `vlan.tci` is missing.

`Output.Values` gives the stack offsets relative to R10.
Bit `i` of the mask at `Present` tells the host whether the 64-bit word at `Offsets[i]` holds a result, counting from zero.
For a wide field, the same bit covers the upper word at `HighOffsets[i]`.
A clear bit means all words of the result are zero. A set bit with a zero word means the expression evaluated to zero.

## 14. Semantics of the p4lite parser machine

The extraction semantics of aux headers come from interpreting the `parser` block of `pkg/kunai/protocols/*.p4` as a small-step machine.

<div class="lean-source">

<span>Lean 4</span>
[Parser transitions](../../spec/lean/Kunai/Eval/Machine.lean)

</div>

### 14.1 State

| Component of `ψ = ⟨s, π, α⟩` | Meaning |
| --- | --- |
| `s : StateName` | Current state, one of `start`, a user-defined state, `accept` or `reject` |
| `π : ℕ` | Byte offset relative to the current layer |
| `α : AuxView record` | Record of extracted auxiliary headers |

`accept` and `reject` are terminal.

### 14.2 Step rules

The arrow `→` denotes one parser step.
An `extract` records the position and bytes of a header in `α` and advances `π` by its length.
The next stack index `k` is the number of entries before extraction.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `P-Extract` | `extract(h)`<br>`π + \|h\| ≤ \|proto bytes\|`<br>`view = ⟨π, P[π..π+\|h\|]⟩`<br>`α' = α ⊕ {h ↦ view}`<br>`π' = π + \|h\|` | `⟨s_extract, π, α⟩ → ⟨s_next, π', α'⟩` |
| `P-Extract-Stack` | `extract(stack.next)`<br>`\|stack\| < capacity(stack)`<br>`view = ⟨π, P[π..π+\|h\|]⟩`<br>`α' = α ⊕ {stack[k] ↦ view}`<br>`π' = π + \|h\|` | `⟨s, π, α⟩ → ⟨s_loop_or_next, π', α'⟩` |
| `P-Extract-Stack-Full` | `\|stack\| = capacity(stack)` | `⟨s, π, α⟩ → ⟨reject⟩` |

</div>

See §14.5 for the exception when a stack fills inside a declared option region.
A `transition` in state `s` changes only the parser state.

<div class="inference">

| Rule | Premises | Conclusion |
| --- | --- | --- |
| `P-Trans-Direct` | `transition s'` | `⟨s, π, α⟩ → ⟨s', π, α⟩` |
| `P-Trans-Select` | `transition select(k) { v_i: s_i; default: s_d }`<br>`k_value = eval-key(k, α)`<br>`∃ i. v_i = k_value` | `⟨s, π, α⟩ → ⟨s_i, π, α⟩` |
| `P-Trans-Accept` | `accept` | `⟨s, π, α⟩ → ⟨accept, π, α⟩` |
| `P-Trans-Reject` | `reject` | `⟨s, π, α⟩ → ⟨reject⟩` |

</div>

If no `v_i` matches, the next state is `⟨s_d, π, α⟩`.
Without a `default` branch, the result is `⟨reject⟩`.

### 14.3 Select-key evaluation

The key in `transition select(k)` is a field of an extracted header, optionally masked. It names the parser parameter `p` of that header: `p.field`, or `p.last.field` when `p` is a stack.

`α[p] = ⟨_, bytes⟩` is the latest header extracted into `p`.
The function `interpret_field` reads an unsigned integer in network byte order.
A masked key such as `gtp.flags & 0xE0` applies bitwise AND.

| `k` | `eval-key(k, α)` |
| --- | --- |
| `p.field` | `interpret_field(bytes, field)` |
| `p.field & const` | `eval-key(p.field, α) AND const` |

The parser may have extracted other headers or advanced the cursor since: the key still reads the latest header in `p`. A field that `@kunai_writeback` replaced reads as the new value (§14.5). A key on a parameter that no `extract()` has filled is an error.

In the implementation, `pkg/kunai/vocab/p4lite/parser.go` stores the select expression in the AST, and `pkg/kunai/codegen/parser_select.go` expands it into `R3 = mem[π - d + field_offset]`, plus `R3 &= const` when needed. `d` is the distance from the start of the header to the cursor. Codegen refuses a key whose `d` is not a compile-time constant (`ErrNotImplemented`).

### 14.4 Aux extraction for a whole layer

`aux-extract(p, π, P, α)` in `[E-Layer-Proto-1]` is defined as the transitive closure from `start` to `accept` (or `reject`):

Start at `⟨start, 0, α⟩` and follow transitions (`→*`).
The cursor is relative to the start of the layer.

| Stopping condition | `aux-extract(p, π, P, α)` |
| --- | --- |
| `→* ⟨accept, π_final, α'⟩` | `⟨α', true⟩` |
| `→* ⟨reject⟩` inside the option loop and `skip-region(V(p))` holds (D-029) | `⟨α, false⟩` |
| All other paths to `⟨reject⟩` | `⊥` |

In the second case, the layer has no options, and partially extracted options are dropped as well.
The next layer starts at the end of the declared region. The region starts where the walk enters the loop and holds as many bytes as its counter then says.
The flag `ok(inst)` is recorded on the instance and read by `[E-Pred-Valid]` and `[E-W-Valid]`.
The `α'` of `[E-Layer-Proto-1]` is the first element of this pair.

`⊥` (reject) is a failure of the layer itself and is handled like `[E-Layer-Proto-1-Fail-Pred]`: ⟨L, σ⟩ ⇓_P ✗, and a `?` layer does not skip.
A layer without an option region, a layer declaring `on_fault=fail` (srv6 in the bundled vocabulary), and a reject before entering the region all fall under the third case.

### 14.5 Syntax §14 leaves out, and its meaning

The bundled `.p4` files use additional syntax beyond §14.2.
The table shows how `spec/lean/Kunai/Eval/Machine.lean` interprets it (D-025 to D-032).
The symbol `⊥` denotes failure. See §14.4 for how its location affects the result.

| Syntax | Meaning |
|---|---|
| `pkt.extract(h)` with `π + \|h\| > \|P\|` | ⊥ |
| `pkt.advance(N)` / `advance((f − K) ≪ S)` / `advance(lookahead[hi:lo] ≪ S)` | advance π; ⊥ past the end of the packet. A lookahead-driven advance that fails to move past the bytes it read is ⊥ (D-028) |
| `c.set(expr)` / `c.decrement(n)` / `c.is_zero()` | the counter is a natural number. ⊥ when a decrement exceeds what is left |
| `pkt.lookahead<bit<M>>()` | read M bits from π. ⊥ past the end |
| `@kunai_variable_tail` | right after the extract, consume `((byte & mask) ≫ shift) × scale − min_total + base` more bytes. ⊥ when the scaled value is below `min_total` |
| `@kunai_writeback[source, parent]` | overlay bytes of the aux header onto the instance as the values of the matching bytes of the primary header. Later select keys, dispatch, where, and bracket predicates see these values (D-032). Go keeps the values in a per-layer stack slot without rewriting the packet, so capture returns the bytes on the wire |
| `extract(stack.next)` with `\|stack\| = capacity` | inside the declared region, skip the element without pushing it (advancing the cursor and counter) and mark the stack as truncated. `all` is false for that stack, while `any` and index references see only the elements that were kept. Outside the region, ⊥ (P-Extract-Stack-Full) |
| `MAX_DEPTH` | each transition to the same or an earlier state counts as one iteration; accept after `MAX_DEPTH` of them (D-026) |
| a lookahead that reads the kind byte of an option | add to α a view of that option that starts at the cursor π, so that where can read the option although `parse_sack` and `parse_rr` do not extract it (D-030). For duplicates, the last option wins |
| length of the layer | `max(declared length, length the machine consumed)` (D-025) |
| ⊥ inside a declared option region (the IHL of ipv4, the data_offset of tcp, the opt_len of geneve) | the layer is not rejected and has no options (as if the region were empty). The chain continues after the declared length (D-029). If the declared length itself is invalid (data_offset < 5 and so on) or the region does not fit in the packet when the walk enters it, reject |

In a `where` expression, an atom that references an unextracted option or an out-of-range stack index evaluates to false (D-027, D-031). `any` and `all` range over the number of extracted elements. For an owner-bound stack, that number is given by the owner's length byte.

#### Broken option regions

For broken option regions (D-029), the packet is not rejected when the walk fails on an unknown kind, a zero length, or an option crossing the region end.
The layer is treated as having no options.
An atom that reads an option evaluates to false, just as for an unextracted option, so `not (tcp.options.MSS.value == 1460)` is true.
Options seen before the failure are dropped as well.
The verdict depends only on what the atom reads, not on whether the filter refers to options elsewhere.

In a filter that does not refer to options, Go skips the walk entirely and advances only by the declared length.
In one that does, a failed walk resets the option slots to absent and advances by the declared length.
A layer with `on_fault=fail` runs the walk even when the filter does not read the region, and rejects if the region is broken.

Which layers get this treatment is decided by the P4 definition of the protocol.
It applies to any layer whose header declares the length of a counter-bounded walk and whose parser has no `@kunai_option_region[on_fault=fail]`.
In the bundled vocabulary, this covers ipv4, tcp, and geneve.
Because srv6 declares `fail`, a broken segment list is rejected.

#### Checking with options.valid

The Boolean expression `<layer>.options.valid` checks whether the parser completed the option region without errors.
Using it on a layer that fails the requirements in §12.4 is a type error.
It evaluates to false when the layer is absent.

On a chain that requires TCP, `where not tcp.options.valid` selects packets whose TCP options failed to parse.
Use `where tcp.options.valid and …` to apply another condition to packets with a valid option region.
This check forces the parser to inspect the region even if the filter refers to no individual option.

It can also be written as the bracket predicate `tcp[options.valid]`.
Like other predicates, a false value after the layer is dispatched rejects the packet, and on a `?` layer it does not become a skip (D-001).
On a repeated layer such as `ipv4[options.valid]{1,2}`, it is evaluated per instance.

It can also be combined in the accumulator path, where two or more equality comparisons on options of the same layer are joined with `and`.
A flag of the same layer is checked together with the mask check, and a flag of another layer afterward.
The test vectors are `tcp-opts-valid-with-two-options` and `tcp-opts-valid-with-two-options-other-layer`.

## 15. Correspondence with the implementation (soundness sketch)

<div class="lean-source">

<span>Lean 4</span>
[Proved theorems](../../spec/lean/Kunai/Laws.lean)
[Proof and test coverage](#154-what-is-proved-and-what-is-checked)

</div>

### 15.1 Implementation stages and formal sections

| Implementation stage | Package and section |
| --- | --- |
| Concrete syntax → AST | `pkg/kunai/parser/`, `pkg/kunai/lexer/`<br>§11 Abstract syntax |
| AST → IR + type check | `pkg/kunai/resolve/`<br>§12 Typing judgments |
| IR → eBPF instructions | `pkg/kunai/codegen/`<br>§13, §14 Operational semantics |
| Interpreting the vocabulary parser block | `pkg/kunai/vocab/p4lite/`<br>§14 Parser machine |

### 15.2 Soundness conjecture (correctness of the code generator)

Assume `Γ ⊢ F : FilterOK` and that `kunai.Compile` succeeds.
Give Lean and the runtime the same host settings `H`, vocabulary `V` and packet `P`.
`H.filterBytes` bounds how many bytes the filter can read.
The conjecture is that the two judgments in each row are equivalent.

| Execution | Specification |
| --- | --- |
| `run(insns, P) ↓ accept` | `∃ cs. eval H V F P = accept(cs)` |
| `run(insns, P) ↓ reject` | `eval H V F P = reject` |

`run` executes the verified instructions in XDP and includes the host's set lookups in its verdict.
The table compares acceptance and rejection. Section 15.4 describes the separate checks on capture ranges `cs`.

The conjecture raises three proof obligations. A complete proof remains open.

1. Type soundness requires the resolver to produce IR without error when `Γ ⊢ F : FilterOK`. The checks in `resolve/typing.go` include literal widths and division by a constant zero (§12).
2. Code generation must preserve the meaning of the IR for instructions emitted by the tables in `codegen/`. Unsupported well-typed cases such as arithmetic on 65 to 127-bit slices return `ErrNotImplemented` (§9). Multiplication, division and modulo on `Int<128>` are type errors.
3. Verifier acceptance requires the kernel BPF verifier to accept the emitted instructions. The regression workflow `.github/workflows/bpf_load_test.yaml` runs `internal/program/load_dsl_test.go` across a kernel matrix to test this property empirically.

### 15.3 Proof sketch (approach for each sub-claim)

§11 and §13 are reimplemented in `spec/lean/` as total functions that Lean 4 can run (§15.4). Neither codegen soundness nor verifier acceptance has a machine proof; what follows is a human-level sketch.

#### Type soundness (resolver, structural induction)

The resolver walks the AST recursively from the root. Each §12 rule maps to a resolver function:

| §12 rule | Resolver implementation |
|---|---|
| T-FieldPrim / T-FieldAux | `resolve/where.go::resolveQualifiedField`. A bare protocol name binds only when the chain has one static instance of it. A quantifier with an upper bound other than 1 (`{n,m>1}`, `+`, `*`) counts as several instances and is ambiguous (D-013, `lookupByQualifier`). `@label` refers to the last matched instance (D-018) |
| T-IntLit + narrow | `resolve/typing.go::checkArithExpr` |
| T-CmpEq-Int / T-CmpOrd-Int | `resolve/typing.go::checkArithCondition` (through `arithCmpTargetBits`) |
| T-CmpCIDR4 / T-CmpCIDR6 | `resolve/typing.go::checkLiteralWidthShape` |
| T-Where-Bool-Decay | rewritten to WAtomArith by the parser (whereBool) |
| T-And / T-Or / T-Not | the `WAnd / WOr / WNot` branches of `resolve/where.go::resolveWhere` |
| T-Quant | `resolve/where.go::findQuantTarget` |

The induction hypothesis is that if every subexpression is well-typed, the resolver returns the corresponding IR node without error.

The induction step: for each rule, the typing premises hold ⇒ the resolver function expects the structure those premises describe ⇒ it returns IR or enters a known error path.

Every §12 rule is checked on the resolver side (`resolve/typing.go`, `resolve/typing_errors.go`). Only paths that never appear in the IR go unchecked, because the parser rejects them first.

#### Codegen soundness (operational simulation)

The code generator expands IR nodes into `asm.Instructions`. The sub-claim is:

> For each IR node `n`, the reduction `⇓` defined in §13 agrees with the result of running the instruction sequence that `gen(n, ...)` emits.

This is an operational simulation lemma, which can be written as:

> `∀ n, σ. ⟨n, σ⟩ ⇓_P b`
> `⟹ ∃ σ_bpf'. bpf-step*(insns(n), σ_bpf(σ)) = σ_bpf'(σ, b)`

Here `σ_bpf` encodes the evaluation state `σ` as BPF registers and stack state. See the ABI contract in the package doc of `pkg/kunai/codegen/codegen.go` for details (R0=data, R1=data_end, KunaiStackTop and so on).

Typical sub-lemmas:

- For operands up to 64 bits, `add R3, R5` must produce `(n₁ + n₂) mod 2^64` (§13.9).
- For equality, `JEq R3, imm, label` must branch to `label` when the operands are equal and fall through otherwise.
- Chain step simulation: `π' = π + total_bytes` of `[E-Layer-Proto-1]` ⟺ the emitted `add R4, |hdr|`, where `R4` is the cursor.

A mechanical proof could encode BPF instructions as uninterpreted functions in SMT; this project instead relies on empirical checks: passing the verifier, and packet tests with dsltest.

#### Verifier acceptance (inductive structure)

Whether the BPF verifier accepts a program is up to the kernel, but kunai keeps these structural constraints:

1. Stack use stays within KunaiStackTop, which the package doc of `pkg/kunai/codegen/codegen.go` fixes.
2. Loop bounds: static unrolls are constant, and `bpf_loop` gets its upper bound as a constant argument.
3. Pointer arithmetic: `R0 ≤ R4 ≤ R1` holds at every step; the emitted chain inserts the bounds checks.
4. Register lifetime: caller-saved registers (R1-R5) are kept only within the relevant block.

If the instruction sequence keeps these constraints and passes the verifier, it meets the precondition of operational soundness: the instructions can run.

### 15.4 What is proved and what is checked

| Method | Coverage |
| --- | --- |
| Executable specification | [`Kunai.eval`](../../spec/lean/Kunai/Eval.lean) takes a host, vocabulary, filter and packet. It reports a type error, rejection or acceptance. |
| Machine-checked proofs | [The theorems](../../spec/lean/Kunai/Laws.lean) establish properties of the Lean evaluator, including [quantifier equivalence](#optional-layers-and-repetition-bounds) and [when a comparison can move to `where`](#when-a-bracket-comparison-can-move-to-where). |
| Tests on real kernels | [`TestSpecVectors`](../../pkg/kunai/dsltest/spec_vectors_test.go) reads [test vectors](../../pkg/kunai/dsltest/testdata/spec_vectors.json) exported by Lean. When run as root, it compares verdicts with actual BPF execution for cases expected to compile. |

The Go resolver checks the §12 rules in `resolve/typing.go` and `resolve/typing_errors.go`.
It also rejects ordered comparisons on Booleans and network literals.
The [Kunai semantics decision log](./spec/lean-decisions.md) records clarifications and differences from the Go implementation.

CI matches the filters starting with `eth/` on this page to Lean's output and checks that the Go parser builds the same syntax trees.
For unsupported expressions (`goStatus = notImplemented`), Go must return `ErrNotImplemented`.
For accepted examples using only `headers`, `headers+N` or `absolute N`, the tests also compare the largest capture end offset.
The machine proofs do not cover code generation correctness or acceptance by the kernel verifier (§15.3).

#### Testing the read limit with SRv6

Apply `eth/ipv6/srv6/tcp where tcp.dport == 80` to packets with destination port 80.
The BPF tests give Lean the same limit generated from `codegen.ScratchBufSize` (512 bytes).
With `n` segments and no options or TLVs, reading the complete TCP header requires `14 + 40 + 8 + 16n + 20` bytes.

| Segments | BPF and Lean verdict |
| --- | --- |
| 26 | Accept. The headers fit in 498 bytes even when the payload extends past byte 512. |
| 27 | Reject. The TCP header ends at byte 514. |
| 30 | Reject. The SRv6 header ends at byte 542. |

With no host read limit, Lean accepts the same 27-segment packet.

#### Known verifier corner cases

Some forms are well-typed and compile but could still be rejected by the kernel verifier. The code generator handles them as follows:

- When a filter's top-level where evaluates to constant false (such as `where false`), Gen skips the layer chain and emits only a minimal always-reject program (R2=0 → filter_result) (`codegen.go::isConstantFalseCondition`). Without this shortcut, `where false` jumps over the accept tail, and the state that the chain's bounds checks leave behind becomes dead; the verifier's liveness check would reject that program.

</div>
