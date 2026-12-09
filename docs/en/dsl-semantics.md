# Formal semantics of the Kunai DSL

This page is Part II of the Kunai DSL language specification.
Part I, which defines types, literals, operations, fit checks, the list of type errors and the implementation coverage, is [`dsl-types.md`](./dsl-types.md).
Section numbers run on across the two pages, so §1 to §10 in the text refer to sections of `dsl-types.md`.

## Contents

11. [Abstract syntax](#11-abstract-syntax)
12. [Typing judgments](#12-typing-judgments)
13. [Operational semantics](#13-operational-semantics)
14. [Semantics of the p4lite parser machine](#14-semantics-of-the-p4lite-parser-machine)
15. [Correspondence with the implementation (soundness sketch)](#15-correspondence-with-the-implementation-soundness-sketch)

Part I is a practical specification for implementers: which check goes where. Part II is the formal definition of the language; it writes out the abstract syntax, the typing rules and the operational semantics as judgments. It is the basis for proving, as a lemma, that the code generator is correct: passing the verifier implies behaving as the specification says.

When the implementation and Part II disagree, either the code or Part II is wrong. How the two correspond is set out in §9 of Part I (code generator coverage) and in §15.

## 11. Abstract syntax

`dsl-grammar.md` covers the concrete syntax, the EBNF that the parser accepts. This section gives the abstract syntax, an inductive definition of the AST nodes. Mapping concrete to abstract syntax is the job of the parser (`pkg/kunai/parser/`).

### 11.1 Notation

The metavariables are:

| Symbol | Meaning |
|---|---|
| `F` | filter (the root of a filter expression) |
| `L` | layer (one element of the chain) |
| `q` | quantifier |
| `π` | bracket predicate |
| `w` | where expression (Bool value) |
| `e` | arith expression (Int value) |
| `c` | capture clause |
| `f` | field reference |
| `v` | literal value |
| `op_c` | comparison operator |
| `op_a` | arithmetic operator |
| `p` | protocol name (declared in the vocabulary) |
| `ℓ` | label |

### 11.2 Inductive definition

```
F  ::= ⟨L̄, w?, c̄⟩                                         filter

L  ::= proto(p, ℓ?, q, π̄)                                  single protocol layer
     | alt(L̄)                                              alternation (2 to 4 alternatives, each a proto; sizes may differ)

q  ::= 1 | ? | + | * | {n,m} | {n,}                        quantifier (n,m ∈ ℕ)

π  ::= cmp(f, op_c, v)                                     bracket cmp predicate
     | in(f, v̄)                                            v̄ ∈ (Int_lit | Int_lit..Int_lit)* (integers and ranges; both ends fit the width of f)
     | valid                                               `[options.valid]`: the option region of this layer is intact (D-029)
     (`has` is not in π because codegen does not support it; write the bitwise `&` of §6.1)

w  ::= or(w, w) | and(w, w) | not(w)
     | atom_arith(e, op_c, e)                              arithmetic cmp
     | atom_lit_cmp(f, op_c, v_net)                        ⨯ order-symmetric: the literal may be the LHS or the RHS
     | atom_action(a)                                      action == XDP_*
     | atom_quant(κ, w)                                    κ ∈ {any, all}
     | atom_bool_lit(b)                                    b ∈ {true, false}
     | atom_bool_exists(f_aux)                             whether the aux header was extracted
     | atom_valid(r)                                       `r.options.valid`; r is a protocol name or a label (D-029)
     | atom_bool_eq(w, op_eq, w)                           Bool == Bool / != Bool

e  ::= const(n)                                            n ∈ [−2⁶³, 2⁶⁴), untyped (narrow in context)
     | wide(n)                                             `int<128>(n)`, n ∈ [0, 2¹²⁸), Int<128> (D-038)
     | field(f)                                            FieldRef
     | binop(op_a, e, e)

c  ::= cap(spec, w?)                                       spec ::= all | headers | headers+N | label+N | proto+N | absolute(N) | layer-target | fields(f̄)

op_c ::= == | != | < | ≤ | > | ≥
op_a ::= + | − | * | / | % | & | \| | ^ | << | >>
op_eq ::= == | !=

f  ::= ident                                               primary field
     | ident.ident                                         <aux>.<field> or @<label>.<field>
     | ident[idx].ident                                    aux stack static index
     | ident[f].ident                                      aux stack dynamic index (parent field)
     | ident.options.IDENT.ident                           option lookup
     | ident.exists                                        aux extract bool

v  ::= int_lit(n)                                          n ∈ [−2⁶³, 2⁶⁴)
     | range_lit(lo, hi)                                   N..M, `in` predicate only
     | ipv4_lit | ipv6_lit | mac_lit                       fixed-width Int<32> / Int<128> / Int<48>
     | cidr_lit(af, prefix)                                af ∈ {4, 6}
     | bool_lit(b)
     | action_lit(a)                                       a ∈ caps.Lang.Action ∪ XDP_*
     | ident_lit(name)                                     bare identifier (action keyword carrier; resolver narrows)
     | string_lit(s)                                       parser-only, unsupported by codegen

a  ::= XDP_PASS | XDP_DROP | XDP_TX | XDP_REDIRECT | XDP_ABORTED  (host-supplied)
```

An overline, as in `L̄`, means zero or more repetitions. `?` means optional.

How capture specs map from the concrete syntax to the AST `CaptureKind`:

| Spec form | AST kind | Notes |
|---|---|---|
| `all` | `CapAll` | the whole scratch buffer |
| `headers` | `CapHeaders` | headers accumulated up to the end of the chain |
| `headers+N` | `CapHeadersPlus` | the above + N bytes |
| `label+N` / `proto+N` / `layer-target` | `CapToLayer` (`Extra=N`) | up to the target layer + N bytes |
| `absolute(N)` | `CapAbsolute` | a static N bytes, independent of the chain structure |
| `fields(f̄)` | `CapFields` | a list of individual fields; not supported by codegen |

### 11.3 The environment Γ

Typing and the semantics refer to this environment:

```
Γ = ⟨V, Λ, Σ, Caps⟩

V    : Vocabulary           — proto name → ProtocolSpec (field widths and aux header structure declared in the vocabulary)
Λ    : Label  → LayerInst   — resolved label-to-layer binding
Σ    : Stack  → AuxSpec     — declared shape of each aux header stack (capacity and so on)
Caps : Action → Int<32>     — the action key set the host accepts
```

The resolver takes the syntax tree and Γ as input, and outputs the IR, a subset of the abstract syntax, with type information.

## 12. Typing judgments

A judgment has the form `Γ ⊢ e : τ`: under environment Γ, e has type τ.

### 12.1 Values and expressions

```
[T-IntLit]                                  [T-FieldPrim]
v ∈ [−2⁶³, 2⁶⁴)                            f is an N-bit primary field of protocol p
─────────────────                          ─────────────────────────────────────
Γ ⊢ const(v) : Int<·>                      Γ ⊢ field(f) : Int<N>

(untyped — N is decided by the context)


[T-WideLit]
n ∈ [0, 2¹²⁸)
─────────────────────
Γ ⊢ wide(n) : Int<128>


[T-FieldAux]                                [T-FieldStackStatic]
f is an N-bit field of aux header h         f is an N-bit field of entry i of stack s
h ∈ aux extract of p, p ∈ chain             i ∈ [0, capacity(s))
────────────────────────────────────       ─────────────────────────────────────
Γ ⊢ field(p.h.f) : Int<N>                  Γ ⊢ field(p.s[i].f) : Int<N>


[T-IPv4Lit]   [T-IPv6Lit]   [T-MACLit]    [T-CIDR4Lit]               [T-CIDR6Lit]
ipv4_lit       ipv6_lit       mac_lit      cidr_lit(4, k)             cidr_lit(6, k)
─────────────  ─────────────  ──────────   ─────────────────          ─────────────────
: Int<32>      : Int<128>     : Int<48>    : CIDR4                    : CIDR6


[T-BoolLit]                       [T-ActionLit]
b ∈ {true, false}                 a ∈ Caps
─────────────────                ──────────────
Γ ⊢ bool_lit(b) : Bool           Γ ⊢ action_lit(a) : Action
```

When a network literal is compared with a field (§7.5, T-CmpCIDR4 / T-CmpCIDR6 in §12.3), the width of the field is its width after T-FieldSlice of §3.4. `ipv6.dst[96:128]` is Int<32>, so it can be compared with an IPv4 literal; `ipv6.dst[64:128]` is Int<64>, so it cannot be compared with an IPv6 literal.

### 12.2 Arithmetic

```
[T-ArithBin]
Γ ⊢ e₁ : Int<N>     Γ ⊢ e₂ : Int<M>
op_a ∈ {+, −, *, /, %, &, |, ^, <<, >>}
e₂ ≠ const(0) when op_a = / or %                   ; static div-zero reject (§6.1)
──────────────────────────────────────────────
Γ ⊢ binop(op_a, e₁, e₂) : Int<max(N, M)>           ; the width is for literal narrowing; the value is computed in 64 bits (§13.9); bitwise / shift have the same result type
```

The bitwise and shift operators (`&`, `|`, `^`, `<<`, `>>`) follow the same widening rule as arithmetic. The right operand of `<<` / `>>` is conceptually a scalar shift amount. In the type computation it is treated like any other binary operand, but in practice a static literal is recommended, as at the end of §6.1.

For literal narrowing, when `Γ ⊢ e₁ : Int<·>`, N is decided by the surrounding context, either the width of the field it is compared with or the width of the other operand of an arithmetic binop. The literal goes through the fit check (§7).

### 12.3 Comparison

```
[T-CmpEq-Int]
Γ ⊢ e₁ : Int<N>     Γ ⊢ e₂ : Int<M>     op_c ∈ {==, !=}
─────────────────────────────────────────────────────
Γ ⊢ cmp(e₁, op_c, e₂) : Bool                                   ; widening to Int<max(N,M)>


[T-CmpOrd-Int]
Γ ⊢ e₁ : Int<N>     Γ ⊢ e₂ : Int<M>     op_c ∈ {<, ≤, >, ≥}
─────────────────────────────────────────────────────
Γ ⊢ cmp(e₁, op_c, e₂) : Bool                                   ; codegen max(N,M) ≤ 128 (both bracket and where-arith)


[T-CmpCIDR4]                                  [T-CmpCIDR6]
Γ ⊢ e : Int<32>    op_c ∈ {==, !=}            Γ ⊢ e : Int<128>    op_c ∈ {==, !=}
──────────────────────────────────             ──────────────────────────────────
Γ ⊢ cmp(e, op_c, cidr_lit(4,k)) : Bool        Γ ⊢ cmp(e, op_c, cidr_lit(6,k)) : Bool

(symmetric: the same type whether the literal is the LHS or the RHS, §6.2)


[T-CmpAction]
Γ ⊢ a : Action
─────────────────────────────────
Γ ⊢ cmp(action_keyword, ==, a) : Bool
```

There is no rule for an ordered comparison on `CIDR4`, `CIDR6`, `Action` or `Bool`, so such a comparison is a type error. A comparison with `action` has only the form `action == NAME`; `!=` and the swapped form are not in the syntax (§6.2).

### 12.4 Bool atoms and logical connectives

```
[T-Where-Bool-Decay]
Γ ⊢ e : Int<N>
─────────────────────────────────                  ; an Int<N> in a "Bool context" is coerced as != 0
Γ ⊢ atom_arith(e, !=, const(0)) : Bool


[T-Where-BoolLit]                  [T-Where-Exists]
b ∈ {true, false}                  f_aux is an aux ref (`<proto>.<aux>` shape)
──────────────────                ─────────────────────────────────────
Γ ⊢ atom_bool_lit(b) : Bool       Γ ⊢ atom_bool_exists(f_aux) : Bool


[T-Where-Valid]                                     [T-Pred-Valid]
r resolves statically to layer p                    π̄ is the bracket of layer p
skip-region(V(p))                                  skip-region(V(p))
────────────────────────────                      ──────────────────────
Γ ⊢ atom_valid(r) : Bool                           Γ ⊢_p valid : Bool

skip-region(spec): the parser of spec has an option region whose length the header declares (a walk bounded by a counter that counts bytes),
and does not declare `@kunai_option_region[on_fault=fail]`. Writing it on a layer that does not satisfy this is ill-typed.
In both `r.options.valid` and `[options.valid]`, `options` must match the name of the option segment of p.


[T-Where-BoolEq]
Γ ⊢ w₁ : Bool     Γ ⊢ w₂ : Bool     op_eq ∈ {==, !=}
─────────────────────────────────────────────────
Γ ⊢ atom_bool_eq(w₁, op_eq, w₂) : Bool


[T-And] [T-Or]                          [T-Not]
Γ ⊢ w₁ : Bool    Γ ⊢ w₂ : Bool          Γ ⊢ w : Bool
────────────────────────────────       ─────────────────
Γ ⊢ and(w₁, w₂) : Bool                 Γ ⊢ not(w) : Bool
Γ ⊢ or(w₁, w₂) : Bool


[T-Quant]
Γ, x : aux-stack(s) ⊢ w : Bool         exactly 1 index-less reference to stack s in w
κ ∈ {any, all}                         (= iteration variable)
──────────────────────────────────
Γ ⊢ atom_quant(κ, w) : Bool
```

### 12.5 The whole filter

```
[T-Layer]
proto(p, ℓ?, q, π̄):
  p ∈ V
  q is in a context that allows it (head of the chain + extractability by the parser machine)
  ∀ π ∈ π̄. Γ ⊢ π : Predicate-of-p
─────────────────────────────────────────
Γ ⊢ proto(p, ℓ?, q, π̄) : LayerOK


[T-LayerAlt]
∀ L ∈ L̄. Γ ⊢ L : LayerOK
∀ L ∈ L̄. L = proto(p, ℓ?, 1, π̄)  and  a Field dispatch const from the parent to p exists
alt(L̄) is not the head of the chain
────────────────────────────────────────────────
Γ ⊢ alt(L̄) : LayerOK

(the alternatives may differ in size, D-004)


[T-Filter]
Γ ⊢ L̄ : LayerOK*
Γ ⊢ w? : Bool     (when w is present)
∀ c ∈ c̄. Γ ⊢ c : CaptureOK
─────────────────────────────────────────
Γ ⊢ ⟨L̄, w?, c̄⟩ : FilterOK
```

#### Rules that depend on the host

A host where the kernel moves the outer VLAN tag into skb metadata, such as tc, cgroup-skb or netfilter, sets `vlanInMetadata`. On such a host, a `vlan` / `qinq` layer at the position of the outer tag must be optional. The outer tag position is one where the root of the chain is `eth` and only tags lie between the root and that layer. The tags are `vlan` and `qinq`, and an alternation made only of tags also counts as a tag. The check looks only at the protocol names of the chain.

```
[T-Layer-OuterTag]                              ; D-008
H.vlanInMetadata
L̄ = L_0 · L_1 · … · L_k,   L_0 = proto(eth, ℓ?, 1, π̄)
∀ j ∈ (0, i).  tag(L_j)
L_i = proto(p, ℓ?, q, π̄)  or  L_i = alt(L̄')  and  proto(p, ℓ?, q, π̄) ∈ L̄'
p ∈ {vlan, qinq}     lo(q) ≥ 1
─────────────────────────────────────────────
Γ ⊬ L_i : LayerOK
```

`H` is the declaration of the host that receives the filter (`Caps` in Γ). `tag(L)` holds when L is `proto(p, …)` with p ∈ {vlan, qinq}, or when L is `alt(L̄')` and every member of L̄' is. `lo(q)` is the lower bound of the quantifier; members of an alternation have no quantifier, so it is 1 for them. [T-Layer] cannot be applied to a layer that this rule matches.

In Lean, `outerTagPos` and `checkProtoShape` in `Check.lean` implement it, and Go returns `codegen.ErrVlanInMetadata`. The rule does not apply to tags inside a tunnel or to chains whose root is not `eth`. With `--tc-vlan-reinsert` on the bpf-ninja tc host, the specification's host is `tc_wire_entry` / `tc_wire_exit`. On that host `vlanInMetadata` is false, so the rule does not apply.

An optional outer tag does not match this rule and compiles, including reads in bracket predicates, where and capture. The filter sees the bytes the kernel holds, so on a frame with one tag the layer is absent, and on a QinQ frame it reads the C-tag. The reasoning is in D-008 of `spec/lean/DECISIONS.md` and its addenda 1 to 6.

## 13. Operational semantics

Filter evaluation is defined in big-step (`⇓`) form. Each packet is judged `accept` or `reject`.

### 13.1 States and judgments

```
σ = ⟨π, α, Λ⟩
  π : ℕ                                       cursor (byte offset, initially 0)
  α : (LayerInst × AuxName) ⇀ AuxView         aux extraction record (offset + bytes of each extracted aux header)
  Λ : Label → LayerInst                       label-to-instance binding (extended while the chain is resolved)

P : Packet                                    bytes (immutable)

Judgments:
  ⟨L̄, σ⟩ ⇓_P σ' ✓                            the whole chain succeeds, with final state σ'
  ⟨L̄, σ⟩ ⇓_P ✗                                 the chain fails somewhere
  ⟨w, σ⟩ ⇓_P b                                a where expression evaluates to b ∈ Bool
  ⟨e, σ⟩ ⇓_P n                                an arith expression evaluates to n ∈ Int
  ⟨F, P⟩ ⇓ accept(α, Λ, captures) | reject     final verdict of the whole filter
```

### 13.2 The whole filter

```
[E-Filter-Accept]
⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ⟨π', α', Λ'⟩ ✓
w is empty, or ⟨w, ⟨π', α', Λ'⟩⟩ ⇓_P true
captures = eval-captures(c̄, ⟨π', α', Λ'⟩, P)
─────────────────────────────────────────────
⟨⟨L̄, w?, c̄⟩, P⟩ ⇓ accept(α', Λ', captures)


[E-Filter-Reject-Chain]                        [E-Filter-Reject-Where]
⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ✗                          the chain is ✓ but ⟨w, σ⟩ ⇓_P false
─────────────────                              ────────────────────────────
⟨F, P⟩ ⇓ reject                                ⟨F, P⟩ ⇓ reject
```

### 13.3 Layer chain

```
[E-Chain-Empty]
─────────────────
⟨ε, σ⟩ ⇓_P σ ✓


[E-Chain-Cons]
⟨L, σ⟩ ⇓_P σ' ✓        ⟨L̄, σ'⟩ ⇓_P σ'' ✓
────────────────────────────────────────────
⟨L · L̄, σ⟩ ⇓_P σ'' ✓


[E-Chain-Fail]
⟨L, σ⟩ ⇓_P ✗
─────────────────
⟨L · L̄, σ⟩ ⇓_P ✗
```

### 13.4 Single layer (proto, q = 1)

```
[E-Layer-Proto-1]
L = proto(p, ℓ?, 1, π̄)
π + |p_header| ≤ |P|
parent_dispatch(p, ⟨π, α, Λ⟩, P) = ok          ; p can be derived from the dispatch const of the parent layer
⟨α', ok⟩ = aux-extract(p, π, P, α)            ; aux extraction by the §14 parser machine
inst = layer-instance-of(p, π, ok)             ; ok is read by [E-Pred-Valid] / [E-W-Valid]
π' = π + total_bytes(p, P, π)                 ; total size of the primary header + extracted aux headers; the declared header length if ok = false (D-029)
Λ' = Λ ⊕ {ℓ ↦ inst}                           ; bind the label if there is one
∀ ρ ∈ π̄. ⟨ρ, ⟨π', α', Λ'⟩⟩ ⇓_P true           ; every bracket predicate holds
─────────────────────────────────────────────
⟨L, ⟨π, α, Λ⟩⟩ ⇓_P ⟨π', α', Λ'⟩ ✓


[E-Layer-Proto-1-Fail-Bounds]                 [E-Layer-Proto-1-Fail-Disp]
π + |p_header| > |P|                          parent_dispatch(p, σ, P) = mismatch
─────────────────                             ─────────────────────────────────
⟨L, σ⟩ ⇓_P ✗                                  ⟨L, σ⟩ ⇓_P ✗

[E-Layer-Proto-1-Fail-Pred]
∃ ρ ∈ π̄. ⟨ρ, σ'⟩ ⇓_P false
─────────────────────────────
⟨L, σ⟩ ⇓_P ✗

[E-Layer-Alt-First]                           ; D-004 / D-010
L̄ = L_1 · … · L_k
∃ i. parent_dispatch(p_i, σ, P) = ok  and  ∀ j < i. parent_dispatch(p_j, σ, P) = miss
⟨L_i, σ⟩ ⇓_P r                                ; the result of the chosen alternative is the result of alt (later alternatives are not tried)
─────────────────────────────────────────────
⟨alt(L̄), σ⟩ ⇓_P r

[E-Layer-Alt-None]
∀ i. parent_dispatch(p_i, σ, P) = miss
─────────────────────────────────────────────
⟨alt(L̄), σ⟩ ⇓_P ✗
```

`parent_dispatch(p, σ, P)` is first miss when the previous header is p itself and that header carries p's end mark (`<SELF>_CHAIN_END_<FIELD>`, such as the MPLS s-bit = 1). This check comes before the kind of constant is looked at. Otherwise, if the dispatch const of the parent layer is a Field, the value of that field of the parent decides. If it is NO_CHECK, the result is always ok. If there is no const and p is self-validating (its parser block has `default: reject`), p's own header check (such as `version == 4` for ipv4) decides (D-017). When a parent const exists and p's own header check then fails, the result is not miss but [E-Layer-Proto-1-Fail-Pred]. Putting `?` / `*` / `{0,m}` under NO_CHECK is a type error, because absence cannot be detected.

### 13.5 Quantifiers

For a quantifier `q`, the reduction of `L(q)` is defined by whether the q-iteration succeeds. `L(1)` is as in §13.4. The others are defined by iteration plus constraints on the lower and upper bounds.

```
[E-Quant-Optional]                            ; q = ?
proto(p, ?, π̄) at most once:
  case A:  ⟨L(1), σ⟩ ⇓_P σ' ✓  and  ended(p, σ')   ⇒  ⟨L(?), σ⟩ ⇓_P σ' ✓
  case B:  parent_dispatch(p, σ, P) = miss          ⇒  ⟨L(?), σ⟩ ⇓_P σ ✓        ; skip
  case C:  ⟨L(1), σ⟩ ⇓_P σ' ✓  and  ¬ended(p, σ')  ⇒  ⟨L(?), σ⟩ ⇓_P ✗        ; D-024


[E-Quant-Range-Step {n,m}]                    ; q = {n,m},  n ≤ m
σ_0 = σ
∀ i ∈ [0, k).  ⟨L(1), σ_i⟩ ⇓_P σ_{i+1} ✓
stop at i = k with parent_dispatch(p, σ_k, P) = miss, or at k = m
n ≤ k ≤ m
if k = m ≥ 1, then ended(p, σ_m)
─────────────────────────────────────────────
⟨L({n,m}), σ⟩ ⇓_P σ_k ✓


[E-Quant-Range-Fail {n,m}]
k < n in the above
─────────────────
⟨L({n,m}), σ⟩ ⇓_P ✗


[E-Quant-Range-Fail-Overrun {n,m}]            ; D-024
all premises of Range-Step but the last hold with k = m ≥ 1
¬ended(p, σ_m)
─────────────────
⟨L({n,m}), σ⟩ ⇓_P ✗


[E-Quant-Range-Fail-Extract {n,m}]
∃ i < m.  ∀ j < i. ⟨L(1), σ_j⟩ ⇓_P σ_{j+1} ✓
parent_dispatch(p, σ_i, P) = ok   and   ⟨L(1), σ_i⟩ ⇓_P ✗      ; out of bounds, or a predicate fails
─────────────────────────────────────────────
⟨L({n,m}), σ⟩ ⇓_P ✗


[E-Quant-Plus]    ≡  L({1, m_chain})            ; m_chain is <SELF>_MAX_DEPTH of the vocabulary
[E-Quant-Star]    ≡  L({0, m_chain})
[E-Quant-Open]    ≡  L({n, m_chain})            ; q = {n,}
```

Here `m_chain` is the `<SELF>_MAX_DEPTH` that the protocol's vocabulary declares; for `mpls` it is 8. `evalProtoLayer` in Lean's `Eval/Layer.lean` uses `spec.maxDepth` and makes values above 32 (`chainCap`) illTyped. Go uses the same limit of 32 (`bpfLoopChainCap`).

`ended(p, σ)` holds, for a protocol p that has an end-of-stack mark such as the MPLS s-bit, when the last p header taken in σ carries that mark. The end mark is declared in the vocabulary with a `<SELF>_CHAIN_END_<FIELD>` const such as `MPLS_CHAIN_END_S`. For a protocol without a mark it is always true. If the iteration stops at the upper bound and the end mark is not there, the stack is deeper than the quantifier allows, and the result is ✗. When the iteration stops on a dispatch miss, the mark is not checked. As §13.4 says, parent_dispatch is miss right after a header that carries the end mark, so a stack that stopped on a miss has either ended already or is followed by a header that is not p. `?` has the same requirement as `{0,1}`. The basis is D-024 in `spec/lean/DECISIONS.md`; in Lean, `chainEnded` / `iterate` / `extractOpt` implement it.

The iteration stops normally only on a parent_dispatch miss or on reaching the upper bound. When the dispatch matches and L(1) then fails (out of bounds, or a bracket predicate does not hold), the layer is not skipped as in case B of `?`; the whole layer is ✗ (`spec/lean/DECISIONS.md` D-001, D-005). So `L?` ≡ `L{0,1}` (`spec/lean/Kunai/Laws.lean: opt_eq_range`).

In the implementation, `+` / `*` / `{n,m>4}` on a fixed-length layer are emitted by `pkg/kunai/codegen/bpfloop.go` as `bpf_loop` + a bpf2bpf callback, and `{n,m≤4}` is unrolled statically by `chain.go`. Both paths check the end mark when they reach the upper bound. A variable-length layer with a parser machine (ipv4, ipv6) expands the parser machine per instance for every quantifier (`genStaticMachineChain`), and an open bound becomes `<PROTO>_MAX_DEPTH` instances, the same value as the fuel of `iterate`.

### 13.6 Capture evaluation

`eval-captures` resolves each capture clause into a byte range per clause, from the chain state ⟨π', α', Λ'⟩ after the layers are resolved.

```
captures : list of (offset_start, offset_end, view)
  view ⊆ P[offset_start..offset_end]

eval-captures(c̄, σ, P) = [eval-cap(c, σ, P) | c ∈ c̄]          ; only when ∀ c ∈ c̄. gate(c, σ) = true
                                                                 ; if any gate is false, ⟨F, P⟩ ⇓ reject

gate(cap(spec, ε),  σ)         = true
gate(cap(spec, w),  σ)         = ⟨w, σ⟩ ⇓_P true             ; per-capture where clause, ANDed with the where of the whole filter (D-021)

eval-cap(cap(all, _), σ, P)             = (0, |P|, P)
eval-cap(cap(headers, _), σ, P)         = (0, min(hdrs(L̄), |P|), …)          ; hdrs is a constant fixed by the shape of the chain (D-039)
eval-cap(cap(headers+N, _), σ, P)       = (0, min(hdrs(L̄) + N, |P|), …)
eval-cap(cap(label+N, _), σ, P)         = (off(Λ[label]), min(off(...) + |label_layer| + N, |P|), …)
                                                                 ; when Λ[label] is missing (the layer was skipped), this clause is left out (D-020).
                                                                 ; the implementation's capture length is the compile-time maximum (all instances present), so it captures extra bytes when they are missing

hdrs(L̄)                 = Σ_{L ∈ L̄} hdrs(L)
hdrs(proto(p, _, q, _)) = fixed(p) × inst(q)                     ; fixed(p) = the fixed header length of p (options / extension headers not included)
hdrs(alt(L̄))            = max_{L ∈ L̄} hdrs(L)
inst(1) = inst(?) = 1,  inst({n,m}) = m,  inst(+) = inst(*) = inst({n,}) = m_chain(p)   ; m_chain of §13.5 (illTyped above 32)
eval-cap(cap(proto+N, _), σ, P)         = (off(layer_of(proto)), …)
eval-cap(cap(absolute(N), _), σ, P)     = (0, min(N, |P|), …)
eval-cap(cap(layer-target,_), σ, P)     = byte range of the layer instance
```

In the implementation, `pkg/kunai/codegen/capture.go` expands `eval-captures` into BPF instructions and puts the view on the perf event.

### 13.7 Bracket predicates

```
[E-Pred-Cmp]
⟨field(f), σ⟩ ⇓_P n_f
v_n = lift(v) : Int<N>                       ; numeric value of v when it is int_lit / ipv4_lit / ...
op_c(n_f, v_n) = b
─────────────────────────────────────────────
⟨cmp(f, op_c, v), σ⟩ ⇓_P b
```

```
[E-Pred-In]                                            [E-Pred-InSet]
⟨field(f), σ⟩ ⇓_P n_f                                  ⟨field(f), σ⟩ ⇓_P n_f
b = ∃ a ∈ ā. (a = v ∧ op_=(n_f, v) )                   S = sets_H(name)                 ; a set the host declared; ill-typed if there is none
        ∨ (a = lo..hi ∧ lo ≤ n_f ≤ hi)                 width(S) = 8·ldx(f)              ; the key width is the smallest load window of 1/2/4/8 bytes that covers the bit range of f, so 3-byte and 6-byte fields take 4 / 8 bytes. A slice is counted by its bit range in the header: `traffic_class[0:4]` is 1 byte, `[0:6]` is 2 bytes. A whole Int<128> field, including `[0:128]`, is 16 (D-036)
        ; v is an int / ipv4 / ipv6 / mac / cidr literal. op_= is the `==` of [E-Pred-Cmp]; for a cidr it is a prefix match
─────────────────────────────────                      b = (n_f ∈ members(S))           ; the host does the lookup after the filter and ANDs it into the verdict
⟨in(f, ā), σ⟩ ⇓_P b                                    ─────────────────────────────────
                                                       ⟨in(f, @name), σ⟩ ⇓_P b
```

```
[E-Pred-Valid]
inst = the instance of this layer (in σ')
─────────────────────────────
⟨valid, σ'⟩ ⇓_P ok(inst)                     ; ok is the flag that aux-extract of §14.4 returns
```

The layer of `in @name` must be at a position where it is always extracted. On a quantified layer (`?` `*` `+` `{n,m}`) or a member of an alternation it is ill-typed, because some paths would not write the key (D-036). The host keeps one key per set and does one lookup, so a filter that refers to the same set from two predicates is ill-typed too. A filter whose referenced keys (in chain order, each aligned to its width) do not fit in the host's key buffer (16 bytes) is also ill-typed. The specification covers only scalar sets, not sets with composite keys. A slice key must be 64 bits or less, or `[0:128]`, which covers a whole Int<128> field. A slice of 65 to 127 bits has no key type and is ill-typed.

Besides the layer's own primary fields, `f` can refer, by the same rules as where, to an aux header or to a stack element with a constant index (`srv6[segments[0].addr == …]`, `ipv6[exts[1].next_header == 6]`) (T-FieldAux / T-FieldStackStatic). The read is the same as `load(f, σ', P)`. The theorems that state this sharing are `bracket_eq_where` in `Laws.lean` of `spec/lean`, and `bracket_iff_where_eval`, which states that the whole filter accepts the same packets. Their assumptions and scope are in the docstrings of the theorems. An aux header that was not extracted or an element out of range makes the predicate false (D-027 / D-031), and the read sees the value after write-back (D-032). The iterator form without an index and dynamic indexes are ill-typed in a bracket (use `where`).

### 13.8 Where expressions

```
[E-W-And]                                     [E-W-Or]
⟨w₁, σ⟩ ⇓_P b₁    ⟨w₂, σ⟩ ⇓_P b₂              ⟨w₁, σ⟩ ⇓_P b₁    ⟨w₂, σ⟩ ⇓_P b₂
b = b₁ ∧ b₂                                   b = b₁ ∨ b₂
─────────────────────────                     ─────────────────────────
⟨and(w₁, w₂), σ⟩ ⇓_P b                       ⟨or(w₁, w₂), σ⟩ ⇓_P b


[E-W-Not]                                     [E-W-Arith]
⟨w, σ⟩ ⇓_P b                                  ⟨e₁, σ⟩ ⇓_P n₁    ⟨e₂, σ⟩ ⇓_P n₂
─────────────────                             op_c(n₁, n₂) = b
⟨not(w), σ⟩ ⇓_P ¬b                            ────────────────────────────────
                                              ⟨atom_arith(e₁, op_c, e₂), σ⟩ ⇓_P b


[E-W-LitCmp]                                  [E-W-Action]
⟨field(f), σ⟩ ⇓_P n                          a_actual = host-action-of(σ)        ; fexit only
v_n = lift(v_net)                            op_c(a_actual, a) = b
op_c(n, v_n) = b                             ────────────────────────────────
─────────────────────────                    ⟨atom_action(action == a), σ⟩ ⇓_P b
⟨atom_lit_cmp(f, op_c, v_net), σ⟩ ⇓_P b


[E-W-BoolLit]                                 [E-W-Exists]
                                              (LayerInst × AuxName) ∈ dom(α)
─────────────────────────────                 ─────────────────────────
⟨atom_bool_lit(b), σ⟩ ⇓_P b                   ⟨atom_bool_exists(f_aux), σ⟩ ⇓_P true

                                              (LayerInst × AuxName) ∉ dom(α)
                                              ─────────────────────────
                                              ⟨atom_bool_exists(f_aux), σ⟩ ⇓_P false


[E-W-Valid]                                   [E-W-Valid-Absent]
r resolves to instance inst of σ              r resolves to no instance of σ          ; a skipped `?` and so on
─────────────────────────────                 ─────────────────────────────
⟨atom_valid(r), σ⟩ ⇓_P ok(inst)               ⟨atom_valid(r), σ⟩ ⇓_P false


[E-W-BoolEq-iff]                              [E-W-BoolEq-xor]
⟨w₁, σ⟩ ⇓_P b₁    ⟨w₂, σ⟩ ⇓_P b₂              ⟨w₁, σ⟩ ⇓_P b₁    ⟨w₂, σ⟩ ⇓_P b₂
─────────────────────────────                 ─────────────────────────────
⟨atom_bool_eq(w₁, ==, w₂), σ⟩ ⇓_P (b₁ ↔ b₂)   ⟨atom_bool_eq(w₁, !=, w₂), σ⟩ ⇓_P (b₁ ⊕ b₂)


[E-W-Any]                                     [E-W-All]
∃ i ∈ [0, count(stack(σ))).                  ∀ i ∈ [0, count(stack(σ))).
  ⟨w[x ↦ stack[i]], σ⟩ ⇓_P true                ⟨w[x ↦ stack[i]], σ⟩ ⇓_P true
─────────────────────────────                ─────────────────────────────
⟨any(w), σ⟩ ⇓_P true                         ⟨all(w), σ⟩ ⇓_P true

(empty stack: any ⇓ false, all ⇓ true. When the layer that holds the stack is not in σ (a skipped `?` / `*`): any ⇓ false, all ⇓ false; D-003 / D-007)
```

### 13.9 Arithmetic evaluation

```
[E-A-Const]                          [E-A-Field]
                                     load(f, σ, P) = n                   ; field load, including extracted aux headers
                                                                         ; when the layer of f is not in σ (skipped by ? / *),
                                                                         ; any atom that contains f is false (D-003)
─────────────────────                ───────────────────────
⟨const(n), σ⟩ ⇓_P n                  ⟨field(f), σ⟩ ⇓_P n


[E-A-Wide]
─────────────────────
⟨wide(n), σ⟩ ⇓_P n


[E-A-BinOp]
⟨e₁, σ⟩ ⇓_P n₁    ⟨e₂, σ⟩ ⇓_P n₂
w = max(width(e₁), width(e₂)) ≤ 64:
op_a ∈ {+, −, *, &, |, ^}: r = (n₁ op_a n₂) mod 2^64                      ; computed in Int<64> (D-015)
op_a = /:  r = n₂ ≠ 0 ? ⌊n₁ / n₂⌋ : 0                                    ; dynamic 0 → 0 (BPF default)
op_a = %:  r = n₂ ≠ 0 ? n₁ mod n₂ : n₁                                   ; dynamic 0 → dividend (BPF default, D-022)
op_a ∈ {<<, >>}: shift amount is n₂ mod 64                               ; BPF masked shift (D-014)
w > 64:
op_a ∈ {+, −}: r = (n₁ op_a n₂) mod 2^w                                  ; Int<128> is computed in 2 words (D-035)
op_a ∉ {+, −}: ill-typed                                                 ; §9; write a bit slice or a CIDR literal
──────────────────────────────────────────────
⟨binop(op_a, e₁, e₂), σ⟩ ⇓_P r
```

Arithmetic up to 64 bits is done in Int<64> whatever the declared widths of the operands; `max(width(e₁), width(e₂))` is used only for literal narrowing (the fit check of §7.3). `ipv4.ttl + 1` is 256 when ttl = 255; it does not wrap to 0. Arithmetic involving a field wider than 64 bits (the ipv6 src / dst) defines only `+` and `-`, and wraps at 2^128 (D-035). A comparison compares the values, whatever their widths.

## 14. Semantics of the p4lite parser machine

The extraction semantics of aux headers come from interpreting the `parser` block of `pkg/kunai/protocols/*.p4` as a small-step machine.

### 14.1 State

```
ψ = ⟨s, π, α⟩
  s : StateName        the current parser state (`start`, a user-defined state, `accept`, `reject`)
  π : ℕ                cursor (offset relative to the proto layer)
  α : AuxView record   the extracted aux headers so far
```

`accept` and `reject` are terminal.

### 14.2 Step rules

```
[P-Extract]
statement of state s: extract(h)
π + |h| ≤ |proto bytes|
view = ⟨π, P[π..π+|h|]⟩
α' = α ⊕ {h ↦ view}
π' = π + |h|
─────────────────────────────────────
⟨s_extract, π, α⟩ → ⟨s_next, π', α'⟩


[P-Extract-Stack]
statement of state s: extract(stack.next)
|stack| < capacity(stack)
view = ⟨π, P[π..π+|h|]⟩
α' = α ⊕ {stack[k] ↦ view}        ; k = current count
π' = π + |h|
─────────────────────────────────────
⟨s, π, α⟩ → ⟨s_loop_or_next, π', α'⟩

[P-Extract-Stack-Full]
|stack| = capacity(stack)
─────────────────────────
⟨s, π, α⟩ → ⟨reject⟩


[P-Trans-Direct]
transition of state s: transition s'
─────────────────────
⟨s, π, α⟩ → ⟨s', π, α⟩


[P-Trans-Select]
transition of state s: transition select(k) { v_i: s_i; default: s_d }
k_value = eval-key(k, α)                ; §14.3
∃ i. v_i = k_value
─────────────────────────
⟨s, π, α⟩ → ⟨s_i, π, α⟩

(no match: ⟨s_d, π, α⟩; with no default clause and every v_i a miss → ⟨reject⟩)


[P-Trans-Accept]                       [P-Trans-Reject]
transition of state s: accept           transition of state s: reject
─────────────────────                   ─────────────────────
⟨s, π, α⟩ → ⟨accept, π, α⟩              ⟨s, π, α⟩ → ⟨reject⟩
```

### 14.3 Select-key evaluation

The key `k` of `transition select(k) { ... }` is a restricted p4lite expression of at most these two kinds:

```
k ::= field_name                      ; a field of the primary header extracted just before
    | field_name & const              ; with a bit mask applied (e.g. gtp.flags & 0xE0)

eval-key(k, α) =
  case field_name:
    α[current_header] = ⟨_, bytes⟩
    return interpret_field(bytes, field_name)        ; unsigned int in network byte order
  case field_name & const:
    return eval-key(field_name, α) AND const         ; bitwise AND
```

`current_header` is bound to the header that the extract block extracted last with `extract()`. The p4lite parser enforces the order of extract and transition, so a select key always refers to a field of the header just extracted.

In the implementation, `pkg/kunai/vocab/p4lite/parser.go` stores the select expression in the AST, and `pkg/kunai/codegen/parser_select.go` expands it into `R3 = mem[π + field_offset]`, plus `R3 &= const` when needed.

### 14.4 Aux extraction for a whole layer

`aux-extract(p, π, P, α)` in `[E-Layer-Proto-1]` is defined as the transitive closure from `start` to `accept` (or `reject`):

```
aux-extract(p, π, P, α) = ⟨α', true⟩   if ⟨start, 0, α⟩ →* ⟨accept, π_final, α'⟩       (relative to the proto bytes)
                        = ⟨α, false⟩   if →* ⟨reject⟩ after entering the loop of the option region, and
                                          skip-region(V(p))                              ; D-029
                        = ⊥            if →* ⟨reject⟩ (otherwise)
```

In the second case the layer has no options (options extracted part of the way are dropped too), and the next layer starts at the declared length (the end of the region that the length field of the header sets). The flag (`ok(inst)`) is recorded on the instance and read by `[E-Pred-Valid]` / `[E-W-Valid]`. The `α'` of `[E-Layer-Proto-1]` is the first element of this pair. `⊥` (reject) is a failure of the layer itself and is handled like `[E-Layer-Proto-1-Fail-Pred]`: ⟨L, σ⟩ ⇓_P ✗, and a `?` layer does not skip. A layer without an option region, a layer that declares `on_fault=fail` (srv6 in the bundled vocabulary) and a reject before entering the region fall under the third case.

### 14.5 Syntax §14 leaves out, and its meaning

The bundled `.p4` files use syntax that the rules of §14.2 do not cover. `spec/lean/Kunai/Eval/Machine.lean` interprets it as follows (DECISIONS D-025 to D-032).

| Syntax | Meaning |
|---|---|
| `pkt.extract(h)` with `π + \|h\| > \|P\|` | ⊥ |
| `pkt.advance(N)` / `advance((f − K) ≪ S)` / `advance(lookahead[hi:lo] ≪ S)` | advance π. ⊥ past the end of the packet. A lookahead-driven advance that does not move past the bytes it read is ⊥ (D-028) |
| `c.set(expr)` / `c.decrement(n)` / `c.is_zero()` | the counter is a natural number. ⊥ when a decrement exceeds what is left |
| `pkt.lookahead<bit<M>>()` | read M bits from π. ⊥ past the end |
| `@kunai_variable_tail` | right after the extract, consume `((byte & mask) ≫ shift) × scale − min_total + base` more bytes. ⊥ when the scaled value is below `min_total` |
| `@kunai_writeback[source, parent]` | overlay bytes of the aux header on the instance as the values of the matching bytes of the primary header. Later dispatch, where and bracket predicates see these values (D-032). Go keeps the values in a stack slot per layer and does not rewrite the packet. Capture returns the bytes on the wire |
| `extract(stack.next)` with `\|stack\| = capacity` | inside the declared region, skip the element without pushing it (the cursor and the counter advance) and mark the stack as truncated. `all` is false for that stack, and `any` and index references see only the elements that were kept. Outside the region, ⊥ (P-Extract-Stack-Full) |
| `MAX_DEPTH` | each transition to the same or an earlier state counts as one iteration; accept after `MAX_DEPTH` of them (D-026) |
| a lookahead that reads the kind byte of an option | add to α a view of that option that starts at the cursor π, so that where can read the option although `parse_sack` / `parse_rr` do not extract it (D-030). For duplicates, the last one wins |
| length of the layer | `max(declared length, length the machine consumed)` (D-025) |
| ⊥ inside a declared option region (the IHL of ipv4, the data_offset of tcp, the opt_len of geneve) | the layer is not rejected and has no options (as if the region were empty). The chain continues after the declared length (D-029). If the declared length itself is invalid (data_offset < 5 and so on) or the region does not fit in the packet, reject |

On the where side, an atom that contains an option that was not extracted or a stack index out of range is false (D-027, D-031). `any`/`all` range over the number of extracted elements. For an owner-bound stack, that number is given by the owner's length byte.

Broken option regions (D-029): when the walk fails, on an unknown kind, a length of 0, an option that crosses the end of the region and so on, the packet is not rejected. The layer is treated as having no options, and an atom that reads an option is false, as for an option that was not extracted (`not (tcp.options.MSS.value == 1460)` is true). Options seen before the failure are dropped too. The verdict depends only on what the atom reads, not on whether the filter refers to options elsewhere. Go skips the walk entirely in a filter that does not refer to options, advancing by the declared length only. In a filter that does, a failed walk resets the option slots to absent and advances by the declared length. A layer with `on_fault=fail` runs the walk even when the filter does not read the region (and rejects if it is broken). Which layers get this treatment is decided by the P4 definition of the protocol: a layer whose header declares the length of a region (a walk bounded by a counter) and whose parser has no `@kunai_option_region[on_fault=fail]`. In the bundled vocabulary these are ipv4 / tcp / geneve; srv6 declares `fail`, so a broken segment list is rejected. The broken region itself can be read as `<layer>.options.valid` (Bool). It can be written only on a layer that gets this treatment, and is a type error elsewhere. It is false when the layer is absent. `where not tcp.options.valid` selects only broken packets, and `where tcp.options.valid and …` selects packets that are not broken. It can also be written as the bracket predicate `tcp[options.valid]`. Like other predicates, a false value after the layer is dispatched rejects the packet; on a `?` layer it does not become a skip, D-001; on a repeated layer such as `ipv4[options.valid]{1,2}` it is evaluated per instance. Writing this atom makes the layer run the walk even when no option is referred to. It can also be mixed into an expression that joins two or more equality comparisons on options of the same layer with `and` (the accumulator path). A flag of the same layer is checked together with the mask check, and a flag of another layer is checked after the mask check (vectors `tcp-opts-valid-with-two-options`, `tcp-opts-valid-with-two-options-other-layer`).

## 15. Correspondence with the implementation (soundness sketch)

### 15.1 Implementation stages and formal sections

| Implementation stage | Package | Formal section |
|---|---|---|
| Concrete syntax → AST | `pkg/kunai/parser/`, `pkg/kunai/lexer/` | §11 Abstract syntax |
| AST → IR + type check | `pkg/kunai/resolve/` | §12 Typing judgments |
| IR → eBPF instructions | `pkg/kunai/codegen/` | §13, §14 Operational semantics |
| Interpreting the vocabulary parser block | `pkg/kunai/vocab/p4lite/` | §14 Parser machine |

### 15.2 Soundness conjecture (correctness of the code generator)

The claim that a filter F that compiles returns, for any packet P, the same verdict as the semantics of the specification is formalized as:

```
∀ F, P.  Γ ⊢ F : FilterOK   ∧   kunai.Compile(F) = (insns, _, nil)
       ⇒ run(insns, P) ↓ accept(α, Λ, captures)  iff  ⟨F, P⟩ ⇓ accept(α, Λ, captures)
       ⇒ run(insns, P) ↓ reject                  iff  ⟨F, P⟩ ⇓ reject
```

Here `run(insns, P)` is the result of running `insns`, after the kernel BPF verifier accepted them, as XDP.

The implementation guarantees these parts of it:

1. Type soundness (resolver) is the guarantee that `Γ ⊢ F : FilterOK` ⇒ the resolver produces IR and returns no error. In the implementation, `resolve/typing.go` runs every §12 rule, including the fit check and div-zero. A missing case should be rejected as a type error; anything that slips through is a specification bug or an implementation bug.
2. Codegen soundness (BPF instructions) is the guarantee that well-typed IR ⇒ an equivalent instruction sequence. The implementation is the table-driven emit under `codegen/`. As §9 says, well-typed forms that the code generator does not emit (such as arithmetic on a slice of 65 to 127 bits) give `ErrNotImplemented`. Multiplication, division and modulo on Int<128> are type errors. Soundness holds for the instruction sequences that are emitted.
3. Verifier acceptance is the property that the emitted instruction sequence passes the kernel BPF verifier. There is no formal guarantee; a regression test that runs `internal/program/load_dsl_test.go` on the kernel matrix of `.github/workflows/bpf_load_test.yaml` checks it empirically.

There is no complete lemma-style proof. The main purpose of this page is to fix, as a specification, the ground on which such a proof can be built.

### 15.3 Proof sketch (approach for each sub-claim)

§11 and §13 are written again in `spec/lean/` as total functions that Lean 4 can run (§15.4). Codegen soundness and verifier acceptance have no machine proof; what follows is a sketch at the human level.

#### Type soundness (resolver, structural induction)

The resolver walks the AST recursively from the root. The resolver functions for each §12 rule are:

| §12 rule | Resolver implementation |
|---|---|
| T-FieldPrim / T-FieldAux | `resolve/where.go::resolveQualifiedField`. A bare protocol name binds only when the chain has exactly one static instance of it; a quantifier whose upper bound is not 1 (`{n,m>1}`, `+`, `*`) counts as several and is ambiguous (D-013, `lookupByQualifier`). `@label` refers to the last matched instance (D-018) |
| T-IntLit + narrow | `resolve/typing.go::checkArithExpr` |
| T-CmpEq-Int / T-CmpOrd-Int | `resolve/typing.go::checkArithCondition` (through `arithCmpTargetBits`) |
| T-CmpCIDR4 / T-CmpCIDR6 | `resolve/typing.go::checkLiteralWidthShape` |
| T-Where-Bool-Decay | rewritten to WAtomArith by the parser (parseCmpOrBoolAtom) |
| T-And / T-Or / T-Not | the `WAnd / WOr / WNot` branches of `resolve/where.go::resolveWhere` |
| T-Quant | `resolve/where.go::findQuantTarget` |

The induction hypothesis: if each subexpression is well-typed, the resolver returns the corresponding IR node without an error.

The induction step: for each rule, the typing premises hold ⇒ the resolver function expects the structure of the premises ⇒ it returns IR or enters a known error path.

Every §12 rule is checked on the resolver side (`resolve/typing.go`, `resolve/typing_errors.go`). The resolver does not check only the paths that never appear in the IR, because the parser rejects them first.

#### Codegen soundness (operational simulation)

The code generator expands IR nodes into `asm.Instructions`. The sub-claim is:

> For each IR node `n`, the reduction `⇓` defined in §13 agrees with the result of running the instruction sequence that `gen(n, ...)` emits.

This is an operational simulation lemma, and can be written as:

```
∀ n, σ.  ⟨n, σ⟩ ⇓_P b   ⟹   ∃ σ_bpf'.  bpf-step*(insns(n), σ_bpf(σ)) = σ_bpf'(σ, b)
```

Here `σ_bpf` encodes the packet σ as BPF registers and stack state. For details, see the ABI contract in the package doc of `pkg/kunai/codegen/codegen.go` (R0=data, R1=data_end, KunaiStackTop and so on).

Typical sub-lemmas:

- Arith binop simulation: `binop(+, e₁, e₂) ⇓ n₁ + n₂ mod 2^w` ⟺ the result of the `add R3, R5` (BPF 64-bit add) that `gen(...)` emits agrees.
- Cmp simulation: `cmp(e, ==, v) ⇓ b` ⟺ the routing of the emitted `JEq R3, imm, label` agrees; b=true when the jump target == fallthrough.
- Chain step simulation: `π' = π + total_bytes` of `[E-Layer-Proto-1]` ⟺ the emitted `add R4, |hdr|`, where `R4` is the cursor.

To prove all of this mechanically, one could encode BPF instructions as uninterpreted functions in SMT; this project relies instead on empirical checks: passing the verifier, and packet tests with dsltest.

#### Verifier acceptance (inductive structure)

Whether the BPF verifier accepts a program is up to the kernel, but kunai keeps these structural constraints:

1. Stack use stays within KunaiStackTop, which the package doc of `pkg/kunai/codegen/codegen.go` fixes.
2. Loop bounds: static unrolls are constant, and `bpf_loop` gets its upper bound as a constant argument.
3. Pointer arithmetic: `R0 ≤ R4 ≤ R1` holds at every step; the chain emit inserts the bounds checks.
4. Register lifetime: caller-saved registers (R1-R5) are kept only within the relevant block.

If the instruction sequence passes the verifier while keeping these, the precondition of operational soundness, that the instructions can run, is met.

### 15.4 What is proved and what is checked

| Item | Coverage |
|---|---|
| §12 rules for type soundness | the resolver checks every rule (resolve/typing.go and typing_errors.go; ordered comparisons on Bool and on network literals are rejected again on the resolver side) |
| Lemma-style proof of codegen soundness | none (only the sketch of §15.3) |
| Formal property for verifier acceptance | none (empirical checks only) |
| Mechanization framework | Lean 4 (`spec/lean/`). The §11 abstract syntax and the §13 semantics are implemented as the total function `Kunai.eval`, and golden vectors written to `pkg/kunai/dsltest/testdata/spec_vectors.json` are checked against BPF on real kernels. Only the syntax and the semantics are covered, not the BPF instruction sequence or the verifier. Behavior that §13 left undefined, and how disagreements with the implementation are settled, are recorded in `spec/lean/DECISIONS.md` |

#### Known verifier corner cases

Forms that are well-typed and compile but could be rejected by the kernel verifier, and how the code generator handles them:

- For a filter whose top-level where evaluates to a constant false (such as `where false`), Gen skips emitting the layer chain and returns only a minimal always-reject program (R2=0 → filter_result) (`codegen.go::isConstantFalseCondition`). Without this shortcut, `where false` jumps over the accept tail, and the state that the chain's bounds checks leave behind becomes dead; the verifier's liveness check would reject that program.
