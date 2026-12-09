# Kunai DSL の形式仕様を読む

このページは、Kunai DSL の言語仕様の Part II です。
型、リテラル、演算、値域チェック、型エラーの一覧、実装範囲を定める Part I は [`dsl-types.md`](./dsl-types.md) にあります。
節の番号は 2 つの文書で通しなので、本文の §1 から §10 は `dsl-types.md` の節を指します。

## 目次

11. [抽象構文](#11-抽象構文)
12. [型付け規則 (Typing Judgments)](#12-型付け規則-typing-judgments)
13. [操作的意味論 (Operational Semantics)](#13-操作的意味論-operational-semantics)
14. [p4lite parser machine の意味論](#14-p4lite-parser-machine-の意味論)
15. [実装との対応 (Soundness sketch)](#15-実装との対応-soundness-sketch)

Part I は、どこに何の check を入れるかという実装者向けの実用仕様です。Part II は言語仕様としての形式定義であり、抽象構文・型付け規則・操作的意味論を judgment 形式で書き下します。verifier 通過 ⇒ spec 通り動くという codegen の正当性を、lemma として証明するときの土台になります。

実装が Part II と乖離した場合は、コードか Part II のどちらかが間違っています。両者の対応は、Part I の §9 (codegen の対応範囲) と §15 にまとめています。

## 11. 抽象構文

`dsl-grammar.md` は、parser が受理する EBNF である具象構文を扱います。本節は、AST node の inductive 定義である抽象構文を表します。具象 → 抽象の対応は parser (`pkg/kunai/parser/`) の責務です。

### 11.1 表記

メタ変数は次のとおりです。

| 記号 | 意味 |
|---|---|
| `F` | filter (フィルタ式の根) |
| `L` | layer (chain の 1 要素) |
| `q` | quantifier |
| `π` | bracket predicate |
| `w` | where 式 (Bool 値) |
| `e` | arith 式 (Int 値) |
| `c` | capture clause |
| `f` | field reference |
| `v` | リテラル値 |
| `op_c` | 比較演算子 |
| `op_a` | 算術演算子 |
| `p` | protocol 名 (vocab で declare) |
| `ℓ` | label |

### 11.2 inductive 定義

```
F  ::= ⟨L̄, w?, c̄⟩                                         filter

L  ::= proto(p, ℓ?, q, π̄)                                  単一 protocol layer
     | alt(L̄)                                              alternation (2〜4 枝、各枝は proto、サイズは異なってよい)

q  ::= 1 | ? | + | * | {n,m} | {n,}                        quantifier (n,m ∈ ℕ)

π  ::= cmp(f, op_c, v)                                     bracket cmp predicate
     | in(f, v̄)                                            v̄ ∈ (Int_lit | Int_lit..Int_lit)* (整数と範囲、両端は f の幅に収まる)
     | valid                                               `[options.valid]`: この layer の option 領域が壊れていない (D-029)
     (`has` は codegen が対応しないので π に含めない。§6.1 の bitwise `&` で書く)

w  ::= or(w, w) | and(w, w) | not(w)
     | atom_arith(e, op_c, e)                              算術 cmp
     | atom_lit_cmp(f, op_c, v_net)                        ⨯ 順序対称: literal は LHS / RHS どちら可
     | atom_action(a)                                      action == XDP_*
     | atom_quant(κ, w)                                    κ ∈ {any, all}
     | atom_bool_lit(b)                                    b ∈ {true, false}
     | atom_bool_exists(f_aux)                             aux 抽出済みか
     | atom_valid(r)                                       `r.options.valid`、r は protocol 名か label (D-029)
     | atom_bool_eq(w, op_eq, w)                           Bool == Bool / != Bool

e  ::= const(n)                                            n ∈ [−2⁶³, 2⁶⁴), untyped (narrow in context)
     | wide(n)                                             `int<128>(n)`、n ∈ [0, 2¹²⁸)、Int<128> (D-038)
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

`L̄` 等の overline は 0 個以上の繰り返しを表します。`?` は optional を表します。

capture spec 対応表 (concrete syntax → AST `CaptureKind`) は次のとおりです。

| spec 形 | AST kind | 備考 |
|---|---|---|
| `all` | `CapAll` | scratch buffer 全部 |
| `headers` | `CapHeaders` | chain 末尾までの header 累積 |
| `headers+N` | `CapHeadersPlus` | 上記 + N byte |
| `label+N` / `proto+N` / `layer-target` | `CapToLayer` (`Extra=N`) | 対象 layer まで + N byte |
| `absolute(N)` | `CapAbsolute` | chain 構造に依存しない静的 N byte |
| `fields(f̄)` | `CapFields` | 個別 field 列挙、codegen 非対応 |

### 11.3 環境 Γ

型付けと意味論で参照する環境は次のとおりです。

```
Γ = ⟨V, Λ, Σ, Caps⟩

V    : Vocabulary           — proto 名 → ProtocolSpec (vocab で declare された field 幅・aux header 構造)
Λ    : Label  → LayerInst   — 解決済 label-to-layer binding
Σ    : Stack  → AuxSpec     — aux header stack の declared 形 (capacity 等)
Caps : Action → Int<32>     — host が許容する action keyset
```

resolver は構文木 + Γ を入力に取り、抽象構文の subset である IR と型情報を出力します。

## 12. 型付け規則 (Typing Judgments)

判断の形式は `Γ ⊢ e : τ` で、環境 Γ のもとで e の型が τ であることを表します。

### 12.1 値・式

```
[T-IntLit]                                  [T-FieldPrim]
v ∈ [−2⁶³, 2⁶⁴)                            f は protocol p の N-bit primary field
─────────────────                          ─────────────────────────────────────
Γ ⊢ const(v) : Int<·>                      Γ ⊢ field(f) : Int<N>

(untyped — context 文脈で N を決定)


[T-WideLit]
n ∈ [0, 2¹²⁸)
─────────────────────
Γ ⊢ wide(n) : Int<128>


[T-FieldAux]                                [T-FieldStackStatic]
f は aux header h の N-bit field           f は stack s の i番目 entry の N-bit field
h ∈ p の aux extract、p ∈ chain            i ∈ [0, capacity(s))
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

network literal と field の比較 (§7.5、§12.3 の T-CmpCIDR4 / T-CmpCIDR6) が照らす field の幅は、§3.4 の T-FieldSlice を適用した後の幅です。`ipv6.dst[96:128]` は Int<32> なので IPv4 literal と比較でき、`ipv6.dst[64:128]` は Int<64> なので IPv6 literal とは比較できません。

### 12.2 算術

```
[T-ArithBin]
Γ ⊢ e₁ : Int<N>     Γ ⊢ e₂ : Int<M>
op_a ∈ {+, −, *, /, %, &, |, ^, <<, >>}
op_a = / または % のとき e₂ ≠ const(0)             ; 静的 div-zero reject (§6.1)
──────────────────────────────────────────────
Γ ⊢ binop(op_a, e₁, e₂) : Int<max(N, M)>           ; 幅は literal narrow 用。値は 64 bit で計算 (§13.9)。bitwise / shift も同じ結果型
```

bitwise / shift 演算 (`&`, `|`, `^`, `<<`, `>>`) も算術と同じ widening 規則に従います。`<<` / `>>` の RHS は概念的にスカラーの shift 量です。型計算上は他の二項演算と同じ扱いですが、§6.1 末尾のとおり実用上は static literal を推奨します。

literal narrow では、`Γ ⊢ e₁ : Int<·>` のとき、cmp 相手 field の幅か算術 binop の他方の幅という surrounding context から N を決定します。fit-check (§7) を通します。

### 12.3 比較

```
[T-CmpEq-Int]
Γ ⊢ e₁ : Int<N>     Γ ⊢ e₂ : Int<M>     op_c ∈ {==, !=}
─────────────────────────────────────────────────────
Γ ⊢ cmp(e₁, op_c, e₂) : Bool                                   ; widening to Int<max(N,M)>


[T-CmpOrd-Int]
Γ ⊢ e₁ : Int<N>     Γ ⊢ e₂ : Int<M>     op_c ∈ {<, ≤, >, ≥}
─────────────────────────────────────────────────────
Γ ⊢ cmp(e₁, op_c, e₂) : Bool                                   ; codegen max(N,M) ≤ 128 (bracket と where-arith の両方)


[T-CmpCIDR4]                                  [T-CmpCIDR6]
Γ ⊢ e : Int<32>    op_c ∈ {==, !=}            Γ ⊢ e : Int<128>    op_c ∈ {==, !=}
──────────────────────────────────             ──────────────────────────────────
Γ ⊢ cmp(e, op_c, cidr_lit(4,k)) : Bool        Γ ⊢ cmp(e, op_c, cidr_lit(6,k)) : Bool

(対称: literal が LHS でも RHS でも同 type、§6.2)


[T-CmpAction]
Γ ⊢ a : Action
─────────────────────────────────
Γ ⊢ cmp(action_keyword, ==, a) : Bool
```

`CIDR4`、`CIDR6`、`Action`、`Bool` に対する順序付き cmp は rule が存在しないため、型エラーになります。`action` の比較は `action == NAME` の形だけです。§6.2 のとおり、`!=` と左右を入れ替えた形は構文にありません。

### 12.4 Bool atom と論理結合

```
[T-Where-Bool-Decay]
Γ ⊢ e : Int<N>
─────────────────────────────────                  ; "Bool 文脈" で Int<N> が現れたら != 0 として coerce
Γ ⊢ atom_arith(e, !=, const(0)) : Bool


[T-Where-BoolLit]                  [T-Where-Exists]
b ∈ {true, false}                  f_aux は aux ref (`<proto>.<aux>` shape)
──────────────────                ─────────────────────────────────────
Γ ⊢ atom_bool_lit(b) : Bool       Γ ⊢ atom_bool_exists(f_aux) : Bool


[T-Where-Valid]                                     [T-Pred-Valid]
r が静的に layer p に解決する                       π̄ は layer p の bracket
skip-region(V(p))                                  skip-region(V(p))
────────────────────────────                      ──────────────────────
Γ ⊢ atom_valid(r) : Bool                           Γ ⊢_p valid : Bool

skip-region(spec): spec の parser が長さを宣言する option 領域 (byte で数える counter で区切られた walk) を持ち、
`@kunai_option_region[on_fault=fail]` を宣言していない。満たさない layer に書くと ill-typed。
`r.options.valid` と `[options.valid]` のどちらでも、`options` は p の option segment の名前と一致しなければならない。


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
Γ, x : aux-stack(s) ⊢ w : Bool         w 内で stack s への index-less 参照が exactly 1 個
κ ∈ {any, all}                         (= iteration variable)
──────────────────────────────────
Γ ⊢ atom_quant(κ, w) : Bool
```

### 12.5 Filter 全体

```
[T-Layer]
proto(p, ℓ?, q, π̄):
  p ∈ V
  q が許容される文脈 (chain の頭 + parser machine による extract 可能性)
  ∀ π ∈ π̄. Γ ⊢ π : Predicate-of-p
─────────────────────────────────────────
Γ ⊢ proto(p, ℓ?, q, π̄) : LayerOK


[T-LayerAlt]
∀ L ∈ L̄. Γ ⊢ L : LayerOK
∀ L ∈ L̄. L = proto(p, ℓ?, 1, π̄)  かつ  親から p への Field dispatch const が存在
alt(L̄) は chain の先頭ではない
────────────────────────────────────────────────
Γ ⊢ alt(L̄) : LayerOK

(枝のサイズは異なってよい、D-004)


[T-Filter]
Γ ⊢ L̄ : LayerOK*
Γ ⊢ w? : Bool     (w が在る場合)
∀ c ∈ c̄. Γ ⊢ c : CaptureOK
─────────────────────────────────────────
Γ ⊢ ⟨L̄, w?, c̄⟩ : FilterOK
```

#### host によって規則が変わる

tc / cgroup-skb / netfilter のように kernel が外側の VLAN tag を skb metadata に移す host は、`vlanInMetadata` を真にします。この host では、外側の tag の位置にある `vlan` / `qinq` layer を省略可能にしなければなりません。外側の tag の位置とは、chain の root が `eth` で、root からその layer までの間に tag しか無い位置です。tag は `vlan` と `qinq` で、tag だけから成る alternation も tag として数えます。この判定は chain の protocol 名だけを見ます。

```
[T-Layer-OuterTag]                              ; D-008
H.vlanInMetadata
L̄ = L_0 · L_1 · … · L_k,   L_0 = proto(eth, ℓ?, 1, π̄)
∀ j ∈ (0, i).  tag(L_j)
L_i = proto(p, ℓ?, q, π̄)  または  L_i = alt(L̄')  かつ  proto(p, ℓ?, q, π̄) ∈ L̄'
p ∈ {vlan, qinq}     lo(q) ≥ 1
─────────────────────────────────────────────
Γ ⊬ L_i : LayerOK
```

`H` は filter を受け取る host の宣言 (Γ の `Caps`) です。`tag(L)` は、L が `proto(p, …)` で p ∈ {vlan, qinq} であるか、L が `alt(L̄')` で L̄' のすべての member がそうであることを表します。`lo(q)` は quantifier の下限で、alternation の member は quantifier を持たないので 1 です。この規則に当たる layer には [T-Layer] を適用できません。

Lean では `Check.lean` の `outerTagPos` と `checkProtoShape` が対応し、Go は `codegen.ErrVlanInMetadata` を返します。トンネルの内側の tag と、root が `eth` でない chain には適用されません。bpf-ninja の tc host に `--tc-vlan-reinsert` を付けると、spec の host は `tc_wire_entry` / `tc_wire_exit` になります。この host では `vlanInMetadata` が偽なので、この規則は適用されません。

省略可能な外側の tag はこの規則に当たらず、bracket predicate や where / capture での読み取りを含めて compile できます。filter は kernel が持つ byte 列を見るので、tag が 1 枚のフレームではこの layer は不在になり、QinQ のフレームでは C-tag を読みます。判断の根拠は `spec/lean/DECISIONS.md` の D-008 と追記 1〜6 にあります。

## 13. 操作的意味論 (Operational Semantics)

big-step (`⇓`) 形式で filter 評価を定義します。1 packet ごとに `accept` / `reject` を判定します。

### 13.1 状態と判断

```
σ = ⟨π, α, Λ⟩
  π : ℕ                                       cursor (バイト offset、初期 0)
  α : (LayerInst × AuxName) ⇀ AuxView         aux 抽出記録 (extract 済 aux のオフセット + bytes)
  Λ : Label → LayerInst                       label-to-instance binding (chain 解決中に拡張)

P : Packet                                    bytes (immutable)

判断:
  ⟨L̄, σ⟩ ⇓_P σ' ✓                            chain 全体が成功、終状態 σ'
  ⟨L̄, σ⟩ ⇓_P ✗                                 chain どこかで失敗
  ⟨w, σ⟩ ⇓_P b                                where 式は b ∈ Bool に評価
  ⟨e, σ⟩ ⇓_P n                                arith 式は n ∈ Int に評価
  ⟨F, P⟩ ⇓ accept(α, Λ, captures) | reject     filter 全体の最終判断
```

### 13.2 Filter 全体

```
[E-Filter-Accept]
⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ⟨π', α', Λ'⟩ ✓
w が空、または ⟨w, ⟨π', α', Λ'⟩⟩ ⇓_P true
captures = eval-captures(c̄, ⟨π', α', Λ'⟩, P)
─────────────────────────────────────────────
⟨⟨L̄, w?, c̄⟩, P⟩ ⇓ accept(α', Λ', captures)


[E-Filter-Reject-Chain]                        [E-Filter-Reject-Where]
⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ✗                          chain は ✓ だが ⟨w, σ⟩ ⇓_P false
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

### 13.4 単一 layer (proto, q = 1)

```
[E-Layer-Proto-1]
L = proto(p, ℓ?, 1, π̄)
π + |p_header| ≤ |P|
parent_dispatch(p, ⟨π, α, Λ⟩, P) = ok          ; 親 layer の dispatch const から p を導出可
⟨α', ok⟩ = aux-extract(p, π, P, α)            ; §14 parser machine で aux 抽出
inst = layer-instance-of(p, π, ok)             ; ok は [E-Pred-Valid] / [E-W-Valid] が読む
π' = π + total_bytes(p, P, π)                 ; primary header + extracted aux のサイズ合計。ok = false (D-029) なら header の宣言長
Λ' = Λ ⊕ {ℓ ↦ inst}                           ; label が在れば bind
∀ ρ ∈ π̄. ⟨ρ, ⟨π', α', Λ'⟩⟩ ⇓_P true           ; bracket predicate がすべて成立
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
∃ i. parent_dispatch(p_i, σ, P) = ok  かつ  ∀ j < i. parent_dispatch(p_j, σ, P) = miss
⟨L_i, σ⟩ ⇓_P r                                ; 採用した枝の結果がそのまま alt の結果 (後続の枝は試さない)
─────────────────────────────────────────────
⟨alt(L̄), σ⟩ ⇓_P r

[E-Layer-Alt-None]
∀ i. parent_dispatch(p_i, σ, P) = miss
─────────────────────────────────────────────
⟨alt(L̄), σ⟩ ⇓_P ✗
```

`parent_dispatch(p, σ, P)` は、まず直前の header が p 自身で、その header が p の終端の印 (`<SELF>_CHAIN_END_<FIELD>`、MPLS の s-bit = 1) を持つなら miss です。この判定は const の種類より先に行います。それ以外では、親 layer の dispatch const が Field なら親のその field の値で判定します。NO_CHECK なら常に ok です。const が無く、p が self-validating (parser block が `default: reject` を持つ) なら、p のヘッダ自身の検査 (ipv4 の `version == 4` など) で判定します。根拠は D-017 です。親 const があるうえでヘッダ自身の検査に失敗した場合は miss ではなく [E-Layer-Proto-1-Fail-Pred] です。NO_CHECK の下に `?` / `*` / `{0,m}` を置くことは不在を検出できないため型エラーです。

### 13.5 Quantifier

quantifier `q` に対して、`L(q)` の reduction を q-iteration が成功したかどうかで定義します。`L(1)` は §13.4 のとおりです。それ以外は反復 + 上下限の制約で定義します。

```
[E-Quant-Optional]                            ; q = ?
proto(p, ?, π̄) は最大 1 回:
  case A:  ⟨L(1), σ⟩ ⇓_P σ' ✓  かつ  ended(p, σ')   ⇒  ⟨L(?), σ⟩ ⇓_P σ' ✓
  case B:  parent_dispatch(p, σ, P) = miss          ⇒  ⟨L(?), σ⟩ ⇓_P σ ✓        ; skip
  case C:  ⟨L(1), σ⟩ ⇓_P σ' ✓  かつ  ¬ended(p, σ')  ⇒  ⟨L(?), σ⟩ ⇓_P ✗        ; D-024


[E-Quant-Range-Step {n,m}]                    ; q = {n,m},  n ≤ m
σ_0 = σ
∀ i ∈ [0, k).  ⟨L(1), σ_i⟩ ⇓_P σ_{i+1} ✓
i = k で parent_dispatch(p, σ_k, P) = miss、または k = m で停止
n ≤ k ≤ m
k = m ≥ 1 なら ended(p, σ_m)
─────────────────────────────────────────────
⟨L({n,m}), σ⟩ ⇓_P σ_k ✓


[E-Quant-Range-Fail {n,m}]
上記の k < n
─────────────────
⟨L({n,m}), σ⟩ ⇓_P ✗


[E-Quant-Range-Fail-Overrun {n,m}]            ; D-024
Range-Step の最後の前提以外が k = m ≥ 1 で成り立つ
¬ended(p, σ_m)
─────────────────
⟨L({n,m}), σ⟩ ⇓_P ✗


[E-Quant-Range-Fail-Extract {n,m}]
∃ i < m.  ∀ j < i. ⟨L(1), σ_j⟩ ⇓_P σ_{j+1} ✓
parent_dispatch(p, σ_i, P) = ok   かつ   ⟨L(1), σ_i⟩ ⇓_P ✗      ; bounds 越え、または predicate 失敗
─────────────────────────────────────────────
⟨L({n,m}), σ⟩ ⇓_P ✗


[E-Quant-Plus]    ≡  L({1, m_chain})            ; m_chain は vocab の <SELF>_MAX_DEPTH
[E-Quant-Star]    ≡  L({0, m_chain})
[E-Quant-Open]    ≡  L({n, m_chain})            ; q = {n,}
```

ここで `m_chain` は protocol の vocab が宣言する `<SELF>_MAX_DEPTH` です。`mpls` では 8 です。Lean の `Eval/Layer.lean` の `evalProtoLayer` は `spec.maxDepth` を使い、32 (`chainCap`) を超える値を illTyped にします。Go も同じ 32 (`bpfLoopChainCap`) を上限にします。

`ended(p, σ)` は、p が MPLS の s-bit のようなスタックの終端を示す印を持つ protocol のとき、σ で最後に取り出した p の header にその印があることを表します。終端の印は vocab の `MPLS_CHAIN_END_S` のような `<SELF>_CHAIN_END_<FIELD>` const で宣言します。印を持たない protocol では常に真です。上限に達して反復を止めた時点で終端の印が無ければ、スタックは quantifier が許すより深いので ✗ になります。dispatch の miss で止まった場合は検査しません。§13.4 のとおり、終端の印を持つ header の次では parent_dispatch が miss になるので、miss で止まったスタックは既に終端しているか、次の header が p ではありません。`?` は `{0,1}` と同じ要求を持ちます。根拠は `spec/lean/DECISIONS.md` の D-024 で、Lean では `chainEnded` / `iterate` / `extractOpt` が対応します。

反復が正常に止まるのは parent_dispatch の miss か上限への到達だけです。dispatch が一致したうえで L(1) が失敗した場合 (bounds 越え、bracket predicate の不成立) は、`?` の case B のような skip にはなりません。layer 全体が ✗ になります。根拠は `spec/lean/DECISIONS.md` の D-001 と D-005 です。したがって `L?` ≡ `L{0,1}` です。`spec/lean/Kunai/Laws.lean` の `opt_eq_range` がこれを示しています。

実装対応としては、固定長 layer の `+` / `*` / `{n,m>4}` は `pkg/kunai/codegen/bpfloop.go` で `bpf_loop` + bpf2bpf callback として emit し、`{n,m≤4}` は `chain.go` で静的に unroll します。どちらの経路も上限に達したところで終端の印を確かめます。parser machine を持つ可変長 layer (ipv4、ipv6) は、どの quantifier でも instance ごとに `genStaticMachineChain` で parser machine を展開します。open bound は、`iterate` の fuel と同じ値である `<PROTO>_MAX_DEPTH` 個の instance に置き換えます。

### 13.6 Capture 評価

`eval-captures` は、層解決後の chain 状態 ⟨π', α', Λ'⟩ から各 capture clause を clause ごとのバイト範囲に解決します。

```
captures : list of (offset_start, offset_end, view)
  view ⊆ P[offset_start..offset_end]

eval-captures(c̄, σ, P) = [eval-cap(c, σ, P) | c ∈ c̄]          ; ∀ c ∈ c̄. gate(c, σ) = true のときのみ
                                                                 ; いずれかの gate が false なら ⟨F, P⟩ ⇓ reject

gate(cap(spec, ε),  σ)         = true
gate(cap(spec, w),  σ)         = ⟨w, σ⟩ ⇓_P true             ; per-capture where 句。filter 全体の where と AND 合成 (D-021)

eval-cap(cap(all, _), σ, P)             = (0, |P|, P)
eval-cap(cap(headers, _), σ, P)         = (0, min(hdrs(L̄), |P|), …)          ; hdrs は chain の形から決まる定数 (D-039)
eval-cap(cap(headers+N, _), σ, P)       = (0, min(hdrs(L̄) + N, |P|), …)
eval-cap(cap(label+N, _), σ, P)         = (off(Λ[label]), min(off(...) + |label_layer| + N, |P|), …)
                                                                 ; Λ[label] が無い (layer が skip された) ときはこの句を省く (D-020)。
                                                                 ; 実装の capture 長は compile 時の上限 (全 instance がある場合) で、無いときは余分に capture する

hdrs(L̄)                 = Σ_{L ∈ L̄} hdrs(L)
hdrs(proto(p, _, q, _)) = fixed(p) × inst(q)                     ; fixed(p) = p の固定ヘッダ長 (option / 拡張ヘッダは含まない)
hdrs(alt(L̄))            = max_{L ∈ L̄} hdrs(L)
inst(1) = inst(?) = 1,  inst({n,m}) = m,  inst(+) = inst(*) = inst({n,}) = m_chain(p)   ; §13.5 の m_chain (32 を超えると illTyped)
eval-cap(cap(proto+N, _), σ, P)         = (off(layer_of(proto)), …)
eval-cap(cap(absolute(N), _), σ, P)     = (0, min(N, |P|), …)
eval-cap(cap(layer-target,_), σ, P)     = layer-instance のバイト範囲
```

実装対応としては、`pkg/kunai/codegen/capture.go` が `eval-captures` を BPF instruction に展開し、perf event に view を載せます。

### 13.7 Bracket predicate

```
[E-Pred-Cmp]
⟨field(f), σ⟩ ⇓_P n_f
v_n = lift(v) : Int<N>                       ; v が int_lit / ipv4_lit / ... の場合の数値化
op_c(n_f, v_n) = b
─────────────────────────────────────────────
⟨cmp(f, op_c, v), σ⟩ ⇓_P b
```

```
[E-Pred-In]                                            [E-Pred-InSet]
⟨field(f), σ⟩ ⇓_P n_f                                  ⟨field(f), σ⟩ ⇓_P n_f
b = ∃ a ∈ ā. (a = v ∧ op_=(n_f, v) )                   S = sets_H(name)                 ; host が宣言した set、無ければ ill-typed
        ∨ (a = lo..hi ∧ lo ≤ n_f ≤ hi)                 width(S) = 8·ldx(f)              ; key 幅は f の bit 範囲を覆う最小の load 窓 1/2/4/8 byte で、3 byte や 6 byte の field も 4 / 8 byte。slice は header 上の bit 範囲で数え、`traffic_class[0:4]` は 1 byte、`[0:6]` は 2 byte。Int<128> の field 全体は `[0:128]` を含めて 16 (D-036)
        ; v は int / ipv4 / ipv6 / mac / cidr の literal。op_= は [E-Pred-Cmp] の `==` と同じで、cidr は prefix の一致
─────────────────────────────────                      b = (n_f ∈ members(S))           ; lookup は host が filter の後に行い verdict に AND
⟨in(f, ā), σ⟩ ⇓_P b                                    ─────────────────────────────────
                                                       ⟨in(f, @name), σ⟩ ⇓_P b
```

```
[E-Pred-Valid]
inst = この layer の instance (σ' 内)
─────────────────────────────
⟨valid, σ'⟩ ⇓_P ok(inst)                     ; ok は §14.4 の aux-extract が返す flag
```

`in @name` の layer は必ず抽出される位置に無ければなりません。量化された layer (`?` `*` `+` `{n,m}`) と alternation の member では、key が書かれない経路があるため、D-036 のとおり ill-typed です。host は set ごとに key を 1 つ持って 1 回 lookup します。そのため、同じ set を 2 つの predicate から参照する filter も ill-typed です。参照した key を chain 順に各 key の幅で align して並べた結果が host の key buffer の 16 byte に収まらない filter も ill-typed です。仕様が扱うのは scalar set だけで、複合 key の set は対象外です。slice の key は 64 bit 以下か、Int<128> の field 全体を指す `[0:128]` に限ります。65 bit から 127 bit の slice には key の型がないので ill-typed です。

`f` は layer 自身の primary field を指します。where と同じ規則 (T-FieldAux / T-FieldStackStatic) で、aux header / 定数 index の stack 要素 (`srv6[segments[0].addr == …]`, `ipv6[exts[1].next_header == 6]`) も指せます。読み出しは `load(f, σ', P)` と同じです。この共有を述べた定理が `spec/lean` の `Laws.lean` の `bracket_eq_where` です。filter 全体について accept が一致することを述べた定理が `bracket_iff_where_eval` です。仮定と範囲は定理の docstring にあります。D-027 / D-031 のとおり、抽出されなかった aux や範囲外の要素は predicate を false にします。読み出しは、D-032 のとおり write-back 後の値を見ます。index 無しの iterator 形と動的 index は bracket では ill-typed なので、`where` を使います。

### 13.8 Where 式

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
⟨field(f), σ⟩ ⇓_P n                          a_actual = host-action-of(σ)        ; fexit のみ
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
r が σ の instance inst に解決する            r が σ のどの instance にも解決しない   ; skip された `?` など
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

(空 stack のとき: any ⇓ false, all ⇓ true。stack を持つ layer 自体が σ に無いとき (skip された `?` / `*`): any ⇓ false, all ⇓ false — D-003 / D-007)
```

### 13.9 算術評価

```
[E-A-Const]                          [E-A-Field]
                                     load(f, σ, P) = n                   ; aux 抽出済を含む field load
                                                                         ; f の layer が σ に無い (? / * で skip) とき、
                                                                         ; f を含む atom は false (D-003)
─────────────────────                ───────────────────────
⟨const(n), σ⟩ ⇓_P n                  ⟨field(f), σ⟩ ⇓_P n


[E-A-Wide]
─────────────────────
⟨wide(n), σ⟩ ⇓_P n


[E-A-BinOp]
⟨e₁, σ⟩ ⇓_P n₁    ⟨e₂, σ⟩ ⇓_P n₂
w = max(width(e₁), width(e₂)) ≤ 64:
op_a ∈ {+, −, *, &, |, ^}: r = (n₁ op_a n₂) mod 2^64                      ; Int<64> で計算 (D-015)
op_a = /:  r = n₂ ≠ 0 ? ⌊n₁ / n₂⌋ : 0                                    ; 動的 0 → 0 (BPF 既定)
op_a = %:  r = n₂ ≠ 0 ? n₁ mod n₂ : n₁                                   ; 動的 0 → 被除数 (BPF 既定、D-022)
op_a ∈ {<<, >>}: shift 量は n₂ mod 64                                    ; BPF の masked shift (D-014)
w > 64:
op_a ∈ {+, −}: r = (n₁ op_a n₂) mod 2^w                                  ; Int<128> は 2 word で計算 (D-035)
op_a ∉ {+, −}: ill-typed                                                 ; §9、bit slice か CIDR literal で書く
──────────────────────────────────────────────
⟨binop(op_a, e₁, e₂), σ⟩ ⇓_P r
```

64 bit までの算術は operand の宣言幅にかかわらず Int<64> で行い、`max(width(e₁), width(e₂))` は literal narrow (§7.3 の fit check) にだけ使います。`ipv4.ttl + 1` は ttl = 255 のとき 256 であり、0 には巻き戻りません。64 bit を超える field (ipv6 の src / dst) を含む算術は、`+` と `-` だけが定義されています。結果は D-035 のとおり 2^128 で巻き戻ります。比較は幅に関係なく値どうしの比較です。

## 14. p4lite parser machine の意味論

aux header の extract semantics を定義します。`pkg/kunai/protocols/*.p4` の `parser` block を small-step machine として解釈します。

### 14.1 状態

```
ψ = ⟨s, π, α⟩
  s : StateName        現在の parser state (`start`、ユーザ定義状態、`accept`、`reject`)
  π : ℕ                cursor (proto layer 内の相対 offset)
  α : AuxView record   抽出済 aux の蓄積
```

`accept` / `reject` は terminal です。

### 14.2 step 規則

```
[P-Extract]
state s の statement: extract(h)
π + |h| ≤ |proto bytes|
view = ⟨π, P[π..π+|h|]⟩
α' = α ⊕ {h ↦ view}
π' = π + |h|
─────────────────────────────────────
⟨s_extract, π, α⟩ → ⟨s_next, π', α'⟩


[P-Extract-Stack]
state s の statement: extract(stack.next)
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
state s の transition: transition s'
─────────────────────
⟨s, π, α⟩ → ⟨s', π, α⟩


[P-Trans-Select]
state s の transition: transition select(k) { v_i: s_i; default: s_d }
k_value = eval-key(k, α)                ; §14.3
∃ i. v_i = k_value
─────────────────────────
⟨s, π, α⟩ → ⟨s_i, π, α⟩

(マッチしないとき: ⟨s_d, π, α⟩;  default 句が不在で全 v_i miss なら → ⟨reject⟩)


[P-Trans-Accept]                       [P-Trans-Reject]
state s の transition: accept           state s の transition: reject
─────────────────────                   ─────────────────────
⟨s, π, α⟩ → ⟨accept, π, α⟩              ⟨s, π, α⟩ → ⟨reject⟩
```

### 14.3 select-key 評価

`transition select(k) { ... }` の鍵 `k` は p4lite の制限 expression で、次の最大 2 種です。

```
k ::= field_name                      ; 直前に extract した primary header の field
    | field_name & const              ; bit-mask 適用 (例: gtp.flags & 0xE0)

eval-key(k, α) =
  case field_name:
    α[current_header] = ⟨_, bytes⟩
    return interpret_field(bytes, field_name)        ; ネットワークバイトオーダで unsigned int
  case field_name & const:
    return eval-key(field_name, α) AND const         ; ビット単位 AND
```

`current_header` は extract block 内で直前に `extract()` した header に bound されています。p4lite parser は extract と transition の順序を強制するため、select-key は常にちょうど抽出された header の field を指します。

実装対応としては、`pkg/kunai/vocab/p4lite/parser.go` が select expression を AST に格納し、`pkg/kunai/codegen/parser_select.go` がこれを `R3 = mem[π + field_offset]` + 必要なら `R3 &= const` に展開します。

### 14.4 layer 全体で aux を抽出する

`[E-Layer-Proto-1]` における `aux-extract(p, π, P, α)` は、`start → accept` (または `reject`) までの transitive closure として次のように定義されます。

```
aux-extract(p, π, P, α) = ⟨α', true⟩   if ⟨start, 0, α⟩ →* ⟨accept, π_final, α'⟩       (proto bytes 内 relative)
                        = ⟨α, false⟩   if →* ⟨reject⟩ が option 領域の loop に入った後で、
                                          skip-region(V(p))                              ; D-029
                        = ⊥            if →* ⟨reject⟩ (それ以外)
```

2 番目の場合、その layer は option を 1 つも持ちません。途中まで抽出した option も捨てます。次の layer は宣言長から始まります。宣言長は header の長さ field から決まる領域の終わりです。flag (`ok(inst)`) は instance に記録され、`[E-Pred-Valid]` / `[E-W-Valid]` が読みます。`[E-Layer-Proto-1]` の `α'` はこの組の 1 番目です。`⊥` (reject) はその layer 自身の失敗で、`[E-Layer-Proto-1-Fail-Pred]` と同じく ⟨L, σ⟩ ⇓_P ✗ になります。`?` の layer でも skip にはなりません。3 番目の場合に当たるのは、option 領域を持たない layer です。`on_fault=fail` を宣言した layer (bundled vocab では srv6) も、領域に入る前の reject も同じです。

### 14.5 §14 が省略している構文とその意味を補う

bundled の `.p4` は §14.2 の規則に無い構文を使います。`spec/lean/Kunai/Eval/Machine.lean` は、DECISIONS D-025〜D-032 のとおり次のように解釈します。

| 構文 | 意味 |
|---|---|
| `pkt.extract(h)` で `π + \|h\| > \|P\|` | ⊥ |
| `pkt.advance(N)` / `advance((f − K) ≪ S)` / `advance(lookahead[hi:lo] ≪ S)` | π を進めます。パケット末尾を越えれば ⊥ です。lookahead 駆動の advance は、D-028 のとおり、読んだバイトを越えて進まなければ ⊥ です。 |
| `c.set(expr)` / `c.decrement(n)` / `c.is_zero()` | counter は自然数です。decrement が残量を超えれば ⊥ です。 |
| `pkt.lookahead<bit<M>>()` | π から M bit を読みます。末尾を越えれば ⊥ です。 |
| `@kunai_variable_tail` | extract の直後に `((byte & mask) ≫ shift) × scale − min_total + base` バイトを追加で消費します。scaled 値が `min_total` 未満なら ⊥ です。 |
| `@kunai_writeback[source, parent]` | aux の byte を、primary header の該当 byte の値として instance に重ねます。後続の dispatch、where、bracket predicate は D-032 のとおりこの値を見ます。Go は値を layer ごとの stack slot に持ち、packet は書き換えません。capture は wire の byte を返します。 |
| `extract(stack.next)` で `\|stack\| = capacity` | 宣言された領域の中なら、要素を積まずに読み飛ばし、stack に切り詰めの印を付けます。cursor と counter は進みます。`all` はその stack に対して false になり、`any` と index 参照は残った要素だけを見ます。領域の外なら ⊥ です。これは P-Extract-Stack-Full の規則です。 |
| `MAX_DEPTH` | 同じか手前の状態への遷移を 1 反復と数え、D-026 のとおり `MAX_DEPTH` 回で accept します。 |
| lookahead で option の kind byte を読んだ | cursor π から始まるその option の view を α に加えます。D-030 の規則で、`parse_sack` / `parse_rr` が extract しない option を where から読めるようにするためのものです。重複は最後が勝ちます。 |
| layer の長さ | `max(宣言長, machine が消費した長さ)` (D-025) |
| 宣言された option 領域 (ipv4 の IHL、tcp の data_offset、geneve の opt_len) の中で ⊥ | layer は reject されず、領域が空だった場合と同じく option を 1 つも持ちません。chain は D-029 のとおり宣言長の先へ進みます。宣言長そのものが data_offset < 5 のように不正な場合と、領域が packet に収まらない場合は reject です。 |

where 側では、D-027 / D-031 のとおり、抽出されなかった option や範囲外の stack index を含む atom は false です。`any`/`all` は抽出した要素数を範囲とし、owner-bound stack の要素数は owner の length byte から決めます。

壊れた option 領域の扱いは D-029 で決めています。kind 不明、長さ 0、領域の末尾をまたぐ option などで walk が失敗しても、packet は reject されません。その layer は option を持たないものとして扱われ、option を読む atom は抽出されなかった option と同じく false になります。たとえば `not (tcp.options.MSS.value == 1460)` は true です。途中までに見えた option も含めて全部が無いことになります。verdict はその atom が読むものだけで決まり、filter の他の場所で option を参照しているかどうかには依存しません。Go は option を参照しない filter では walk 自体を省き、宣言長だけ進めます。参照する filter では、walk が失敗したとき option の slot を不在に戻して宣言長だけ進めます。`on_fault=fail` の layer は、filter がその領域を読まなくても walk を走らせ、壊れていれば reject します。どの layer がこの扱いになるかは、protocol の P4 定義で決まります。header が長さを宣言する領域、つまり counter で区切られた walk を持ち、parser に `@kunai_option_region[on_fault=fail]` が無い layer です。bundled vocab では ipv4 / tcp / geneve が該当します。srv6 は `fail` を宣言しているので、segment list が壊れていれば reject します。壊れた領域そのものは Bool 型の `<layer>.options.valid` で読めます。これはこの扱いになる layer にだけ書けます。それ以外では型エラーになります。layer が無ければ false です。`where not tcp.options.valid` で壊れた packet だけを、`where tcp.options.valid and …` で壊れた packet を除いて選べます。bracket predicate としても `tcp[options.valid]` と書けます。他の predicate と同じく、layer が dispatch された後に false なら reject します。`?` の layer でも D-001 のとおり skip にはなりません。`ipv4[options.valid]{1,2}` のように繰り返す layer では、instance ごとに評価されます。この atom を書くと、その layer は option を参照しなくても walk が走ります。同じ layer の option の等値比較を 2 つ以上 `and` で並べた式 (accumulator 経路) にも混ぜられます。同じ layer の flag は mask check と一緒に確かめます。別の layer の flag は mask check の後で確かめます。vector は `tcp-opts-valid-with-two-options` と `tcp-opts-valid-with-two-options-other-layer` です。

## 15. 実装との対応 (Soundness sketch)

### 15.1 各実装ステージ ↔ 形式仕様

| 実装ステージ | パッケージ | 対応する formal section |
|---|---|---|
| 具象構文 → AST | `pkg/kunai/parser/`、`pkg/kunai/lexer/` | §11 抽象構文 |
| AST → IR + 型検査 | `pkg/kunai/resolve/` | §12 型付け規則 |
| IR → eBPF instructions | `pkg/kunai/codegen/` | §13、§14 操作的意味論 |
| vocab parser block 解釈 | `pkg/kunai/vocab/p4lite/` | §14 parser machine |

### 15.2 Soundness conjecture (codegen の正当性)

Compile が成功した filter F は任意の packet P に対して spec の意味論と同じ判断を返す、という主張を次のように定式化します。

```
∀ F, P.  Γ ⊢ F : FilterOK   ∧   kunai.Compile(F) = (insns, _, nil)
       ⇒ run(insns, P) ↓ accept(α, Λ, captures)  iff  ⟨F, P⟩ ⇓ accept(α, Λ, captures)
       ⇒ run(insns, P) ↓ reject                  iff  ⟨F, P⟩ ⇓ reject
```

ここで `run(insns, P)` は、kernel BPF verifier に通った `insns` を XDP として実行した結果です。

このうち実装が保証する範囲は次のとおりです。

1. Type soundness (resolver) は、`Γ ⊢ F : FilterOK` ⇒ resolver は IR を生成してエラーを返さない、という保証です。実装としては `resolve/typing.go` で fit-check / div-zero を含むすべての §12 rule を網羅的に走らせます。不足ケースは型エラーとして reject されるべきで、見逃しがあれば spec バグまたは実装バグです。
2. Codegen soundness (BPF instructions) は、well-typed IR ⇒ 等価な命令列、という保証です。実装は `codegen/` 配下のテーブル駆動 emit です。§9 のとおり、型は OK でも codegen が命令を生成しない形 (65〜127 bit の slice を使う算術など) は `ErrNotImplemented` になります。Int<128> の乗算、除算、剰余は型エラーです。Soundness は emit に成功した命令列について成立します。
3. Verifier 通過性は、emit された命令列が kernel BPF verifier に通る、という性質です。形式的保証はありませんが、`internal/program/load_dsl_test.go` を `.github/workflows/bpf_load_test.yaml` の kernel matrix で実行する回帰 test で経験的に検証しています。

lemma-style の完全な証明はありません。本書の主目的は、証明できる土台を spec として固定することです。

### 15.3 Proof sketch (各 sub-claim の方針)

§11 と §13 は、§15.4 のとおり、Lean 4 で実行可能な全域関数として `spec/lean/` に書き直してあります。Codegen soundness と verifier 通過性には機械証明がなく、以下は人間レベルの sketch です。

#### Type soundness (resolver、構造帰納)

resolver は AST を root から再帰的に walk します。各 §12 rule に対応する resolver の関数は次のとおりです。

| §12 rule | resolver 実装 |
|---|---|
| T-FieldPrim / T-FieldAux | `resolve/where.go::resolveQualifiedField`。素の proto 名は chain 内の静的 instance 数が 1 のときだけ束縛します。上限が 1 でない量化 (`{n,m>1}`, `+`, `*`) は複数扱いで ambiguous になります。根拠は D-013 と `lookupByQualifier` です。`@label` は D-018 のとおり最後にマッチした instance を指します。 |
| T-IntLit + narrow | `resolve/typing.go::checkArithExpr` |
| T-CmpEq-Int / T-CmpOrd-Int | `resolve/typing.go::checkArithCondition` (経由で `arithCmpTargetBits`) |
| T-CmpCIDR4 / T-CmpCIDR6 | `resolve/typing.go::checkLiteralWidthShape` |
| T-Where-Bool-Decay | parser の parseCmpOrBoolAtom が WAtomArith に書き換えます。 |
| T-And / T-Or / T-Not | `resolve/where.go::resolveWhere` の `WAnd / WOr / WNot` 分岐 |
| T-Quant | `resolve/where.go::findQuantTarget` |

帰納仮説は、各部分式が well-typed なら resolver は対応する IR ノードを返してエラーを出さない、というものです。

帰納ステップは、各 rule で前提の typing が成立 ⇒ resolver の関数は前提の構造を expect ⇒ IR を返すか既知のエラーパスに入る、という流れです。

§12 の rule はすべて resolver 側 (`resolve/typing.go`、`resolve/typing_errors.go`) で検査します。resolver が検査しないのは、parser が先に reject するため IR に現れない経路だけです。

#### Codegen soundness (operational simulation)

codegen は IR ノードを `asm.Instructions` に展開します。サブクレームは次のとおりです。

> 各 IR ノード `n` について、§13 で定義された `⇓` の reduction が `gen(n, ...)` の emit する命令列を実行した場合の結果と一致します。

これは operational simulation lemma と呼ぶ形で、次のように表せます。

```
∀ n, σ.  ⟨n, σ⟩ ⇓_P b   ⟹   ∃ σ_bpf'.  bpf-step*(insns(n), σ_bpf(σ)) = σ_bpf'(σ, b)
```

ここで `σ_bpf` は packet σ を BPF レジスタ + stack 状態に encode する操作です。詳細は `pkg/kunai/codegen/codegen.go` の package doc に書かれた ABI 契約 (R0=data, R1=data_end, KunaiStackTop など) を参照してください。

代表的なサブ lemma は次のとおりです。

- arith binop の simulation では、`binop(+, e₁, e₂) ⇓ n₁ + n₂ mod 2^w` ⟺ `gen(...)` が emit する `add R3, R5` (BPF 64bit add) の結果が一致します。
- cmp simulation では、`cmp(e, ==, v) ⇓ b` ⟺ emit された `JEq R3, imm, label` の routing (jump 先 == fallthrough のとき b=true) が一致します。
- chain step simulation では、`[E-Layer-Proto-1]` の `π' = π + total_bytes` ⟺ emit される `add R4, |hdr|` (`R4` が cursor) が対応します。

これら全部を機械的に証明したい場合は、BPF 命令を非解釈関数で encode する SMT で行う手があります。本プロジェクトでは verifier 通過 + dsltest による packet test という経験的検証に依存します。

#### Verifier acceptance (帰納的構造)

BPF verifier の通過性は kernel に委ねられますが、kunai は次の構造的制約を遵守します。

1. Stack 使用量は KunaiStackTop 以下に収めます。これは `pkg/kunai/codegen/codegen.go` のパッケージ doc で固定しています。
2. Loop bound について、静的 unroll は constant で、`bpf_loop` には引数の上限を const として渡します。
3. Pointer arithmetic については、`R0 ≤ R4 ≤ R1` を毎 step 維持します。chain emit が bounds check を入れます。
4. Register lifetime については、caller-saved (R1-R5) の保持は relevant block 内のみです。

これらを保ちつつ insns 列が verifier に通れば、insns が実行できるという operational soundness の前提条件は満たされます。

### 15.4 証明と検証の範囲

| 項目 | 範囲 |
|---|---|
| Type soundness の §12 rule | resolver が resolve/typing.go と typing_errors.go ですべての rule を検査します。Bool と network literal の ordered cmp も、resolver 側で重ねて reject します。 |
| Codegen soundness の lemma-style 証明 | ありません。§15.3 の sketch だけです。 |
| Verifier acceptance の formal property | ありません。経験的に検証しているだけです。 |
| 機械化の枠組み | Lean 4 (`spec/lean/`) です。§11 抽象構文と §13 意味論を全域関数 `Kunai.eval` として実装し、golden vector を `pkg/kunai/dsltest/testdata/spec_vectors.json` に書き出して実機 BPF と照合します。対象は構文論と意味論だけで、BPF 命令列と verifier は対象外です。§13 で決まっていなかった挙動と、実装との食い違いの扱いは `spec/lean/DECISIONS.md` に記録します。 |

#### 既知の verifier corner case

型 OK で Compile も成功するのに kernel verifier が reject しうる形と、codegen の対処は次のとおりです。

- top-level の where が constant-false に評価される filter (`where false` など) では、Gen は layer chain の emit を省き、最小の always-reject program (R2=0 → filter_result) だけを返します。判定は `codegen.go::isConstantFalseCondition` にあります。この省略が無いと、`where false` が accept tail を飛び越え、chain の bounds check が残した状態が使われないまま残ります。verifier の liveness 検査はその program を reject します。
