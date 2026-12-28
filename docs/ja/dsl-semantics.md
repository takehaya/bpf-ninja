# Kunai DSL の形式仕様を読む

<div class="formal-spec">

`ipv4.ttl` は 8 ビットのフィールドです。
値が 255 のとき、`ipv4.ttl + 1` は 256 になります。
[型付け規則](#122-算術)では、リテラル `1` が 8 ビットに収まるかを調べます。
[評価規則](#139-算術評価)では、64 ビットで足し算をします。

Kunai DSL の形式仕様では、コンパイル時の型検査と、パケットごとの評価を分けて定義します。
型やエラーの一覧は [Part I（§1〜§10）](./dsl-types.md) にあります。

<div class="spec-nav" id="目次">

[§11 構文](#11-抽象構文)
[§12 型付け](#12-型付け規則-typing-judgments)
[§13 評価](#13-操作的意味論-operational-semantics)
[§14 パーサー](#14-p4lite-parser-machine-の意味論)
[§15 実装](#15-実装との対応-soundness-sketch)

</div>

## 11. 抽象構文

[DSL の文法](./dsl-grammar.md) は入力できる文字列を定めます。
パーサー（`pkg/kunai/parser/`）は、その文字列を抽象構文木（AST）に変換します。

<div class="lean-source">

<span>Lean 4</span>
[抽象構文木の定義](../../spec/lean/Kunai/Syntax.lean)

</div>

### 11.1 表記

フィルタ `F = ⟨L̄, w?, c̄⟩` は、レイヤーの列 `L̄`、省略可能な `where` 式 `w?`、キャプチャ句の列 `c̄` からなります。
上線は 0 個以上の並びを、末尾の `?` は省略できる要素を表します。

| 記号 | 意味 |
| --- | --- |
| `F, L, q` | フィルタ、レイヤー、量指定子 |
| `p, ℓ` | 語彙で宣言したプロトコル名とラベル |
| `π, w, e` | 角括弧内の述語、`where` 式（`Bool`）、算術式（`Int`） |
| `c, f, v` | キャプチャ句、フィールド参照、リテラル |
| `op_c, op_a, op_eq` | 比較、算術、等値判定の演算子 |

<span id="112-inductive-定義"></span>

### 11.2 抽象構文木の定義

#### レイヤーと角括弧内の述語

| 構文 | 意味と制約 |
| --- | --- |
| `L ::= proto(p, ℓ?, q, π̄)` | 1 つのプロトコルを表すレイヤー |
| `L ::= alt(L̄)` | 2〜4 個の `proto` から選択。各枝のサイズは異なってもよい |
| `q ::= 1 \| ? \| + \| * \| {n,m} \| {n,}` | 繰り返し回数。`n,m ∈ ℕ` |
| `π ::= cmp(f, op_c, v)` | フィールドとリテラルの比較 |
| `π ::= in(f, v̄)` | 整数、ネットワークリテラル、範囲 `lo..hi` の列（§13.7） |
| `π ::= in(f, @name)` | ホストが宣言した集合への所属判定（§13.7） |
| `π ::= valid` | `[options.valid]` でオプション領域が正常かを判定（D-029） |

フラグを検査する述語はありません。
ビットを検査するには §6.1 の `&` を使います。

#### where 式と算術式

| 構文 | 意味と制約 |
| --- | --- |
| `w ::= or(w, w) \| and(w, w) \| not(w)` | 論理和、論理積、否定 |
| `w ::= atom_arith(e, op_c, e)` | 算術式の比較 |
| `w ::= atom_lit_cmp(f, op_eq, v_net)` | ネットワークリテラルは左右どちらにも置ける |
| `w ::= atom_action(a)` | `action == XDP_*` |
| `w ::= atom_quant(κ, w)` | `κ ∈ {any, all}` |
| `w ::= atom_bool_lit(b)` | `b ∈ {true, false}` |
| `w ::= atom_bool_exists(f_aux)` | 補助ヘッダーを抽出したか |
| `w ::= atom_valid(r)` | `r.options.valid` の `r` はプロトコル名かラベル（D-029） |
| `w ::= atom_bool_eq(w, op_eq, w)` | `Bool == Bool` / `Bool != Bool` |
| `e ::= const(n)` | `n ∈ [−2⁶³, 2⁶⁴)`。幅は文脈で決まる |
| `e ::= wide(n)` | `int<128>(n)`, `n ∈ [0, 2¹²⁸)`, `Int<128>` (D-038) |
| `e ::= field(f)` | フィールド参照 |
| `e ::= binop(op_a, e, e)` | 二項演算 |
| `op_c` | `==`, `!=`, `<`, `≤`, `>`, `≥` |
| `op_a` | `+`, `−`, `*`, `/`, `%`, `&`, `\|`, `^`, `<<`, `>>` |
| `op_eq` | `==`, `!=` |

#### フィールド参照とリテラル

| 構文 | 意味と制約 |
| --- | --- |
| `f ::= ident` | 主ヘッダーのフィールド |
| `f ::= ident.ident` | `<aux>.<field>` / `@<label>.<field>` |
| `f ::= ident[idx].ident` | 補助ヘッダーのスタックを定数で参照 |
| `f ::= ident[f].ident` | 親のフィールドを添字に使う |
| `f ::= ident.options.IDENT.ident` | オプションの参照 |
| `f ::= ident.exists` | 補助ヘッダーの有無（`Bool`） |
| `v ::= int_lit(n)` | `n ∈ [−2⁶³, 2⁶⁴)` |
| `v ::= range_lit(lo, hi)` | `in` で使う範囲 `N..M` |
| `v ::= ipv4_lit \| ipv6_lit \| mac_lit` | `Int<32>` / `Int<128>` / `Int<48>` |
| `v ::= cidr_lit(af, prefix)` | `af ∈ {4, 6}` |
| `v ::= bool_lit(b)` | `b ∈ {true, false}` |
| `v ::= action_lit(a)` | `a ∈ caps.Lang.Action ∪ XDP_*` |
| `v ::= ident_lit(name)` | フィールドの `enum bit<N>` が宣言する名前付き定数（§4.8、D-051） |
| `v ::= string_lit(s)` | パーサーだけが受理し、コード生成は未対応 |
| `a` | ホストが提供する `XDP_PASS`、`XDP_DROP`、`XDP_TX`、`XDP_REDIRECT`、`XDP_ABORTED` |

#### キャプチャ句

`c ::= cap(spec, w?)` の `spec` は取得範囲を指定します。
パーサーは各指定を AST の `CaptureKind` に変換します。

| spec 形 | AST と取得範囲 |
| --- | --- |
| `all` | `CapAll`<br>仕様上はパケット全体。実装ではホストの既定の取得長が上限 |
| `headers` | `CapHeaders`<br>チェーン末尾までのヘッダーの合計長 |
| `headers+N` | `CapHeadersPlus`<br>ヘッダーの合計長に N バイトを追加 |
| `label+N` / `proto+N` / `layer-target` | `CapToLayer` (`Extra=N`)<br>対象レイヤーまでの長さに N バイトを追加 |
| `absolute(N)` | `CapAbsolute`<br>チェーンの構造によらず固定で N バイト |
| `fields(f̄)` | `CapFields`<br>フィールドを個別に列挙。コード生成は未対応 |

### 11.3 環境 Γ

型検査と評価に使う情報を環境 `Γ` にまとめます。

| `Γ = ⟨V, Λ, Σ, Caps⟩` の要素 | 役割 |
| --- | --- |
| `V : Vocabulary` | プロトコル名を `ProtocolSpec` に対応付け、フィールド幅や補助ヘッダーの構造を定める |
| `Λ : Label → LayerInst` | ラベルとレイヤーのインスタンスの対応 |
| `Σ : Stack → AuxSpec` | 容量など、スタックの宣言内容 |
| `Caps : Action → Int<32>` | ホストが許可するアクションとその値 |

リゾルバーは構文木と `Γ` を受け取り、型情報と中間表現（IR）を返します。
IR は抽象構文の一部からなります。

## 12. 型付け規則 (Typing Judgments)

`Γ ⊢ e : τ` は、環境 `Γ` のもとで式 `e` が型 `τ` を持つという判断です。
各規則の前提がすべて成り立つとき、その結論を導けます。
たとえば、`ipv4.ttl` は 8 ビットのフィールドなので、`T-FieldPrim` から `Γ ⊢ field(ipv4.ttl) : Int<8>` を導けます。

<div class="lean-source">

<span>Lean 4</span>
[型検査](../../spec/lean/Kunai/Eval/Check.lean)

</div>

<span id="121-値式"></span>

### 12.1 値と式

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-IntLit` | `v ∈ [−2⁶³, 2⁶⁴)` | `Γ ⊢ const(v) : Int<·>` |
| `T-WideLit` | `n ∈ [0, 2¹²⁸)` | `Γ ⊢ wide(n) : Int<128>` |
| `T-FieldPrim` | `f` は `p` の主ヘッダーの `N` ビットフィールド | `Γ ⊢ field(f) : Int<N>` |
| `T-FieldAux` | `f` は補助ヘッダー `h` の `N` ビットフィールド。チェーン内の `p` が `h` を抽出する | `Γ ⊢ field(p.h.f) : Int<N>` |
| `T-FieldStackStatic` | `f` は `s[i]` の `N` ビットフィールド<br>`i ∈ [0, capacity(s))` | `Γ ⊢ field(p.s[i].f) : Int<N>` |
| `T-BoolLit` | `b ∈ {true, false}` | `Γ ⊢ bool_lit(b) : Bool` |
| `T-ActionLit` | `a ∈ Caps` | `Γ ⊢ action_lit(a) : Action` |
| `T-ConstLit` | `f : Int<N>` にビットスライスが無い<br>`consts(f)(name) = k` | `Γ ⊢_f ident_lit(name) : Int<N>` |

</div>

`T-ConstLit` の `consts(f)` は、フィールド `f` の `enum bit<N>` が宣言する名前と値の表です。
角括弧では `f` は述語のフィールドです。
where 節では比較 1 つが範囲で、その比較のフィールドがすべて同じ表を持つときに、その表で名前を引きます（D-051）。
名前付き定数の値は `k` で、以降の規則では `const(k)` と同じに扱います。

`Int<·>` の点は、文脈から幅を決めることを表します。
次のリテラルは種類ごとに型が決まっています。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-IPv4Lit` | `ipv4_lit` | `ipv4_lit : Int<32>` |
| `T-IPv6Lit` | `ipv6_lit` | `ipv6_lit : Int<128>` |
| `T-MACLit` | `mac_lit` | `mac_lit : Int<48>` |
| `T-CIDR4Lit` | `cidr_lit(4, k)` | `cidr_lit(4, k) : CIDR4` |
| `T-CIDR6Lit` | `cidr_lit(6, k)` | `cidr_lit(6, k) : CIDR6` |

</div>

ネットワークリテラルとフィールドを比べるときは、§3.4 の `T-FieldSlice` で切り出した後の幅を使います（§7.5、§12.3）。
`ipv6.dst[96:128]` は `Int<32>` なので IPv4 リテラルと比較できます。
`ipv6.dst[64:128]` は `Int<64>` なので IPv6 リテラルとは比較できません。

### 12.2 算術

`ipv4.ttl + 1` では、`ttl` の幅から `1` を `Int<8>` として検査し、式の型を `Int<8>` と決めます。
実行時の計算幅は [§13.9](#139-算術評価) で決まります。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-ArithBin` | `Γ ⊢ e₁ : Int<N>`<br>`Γ ⊢ e₂ : Int<M>`<br>`op_a ∈ {+, −, *, /, %, &, \|, ^, <<, >>}`<br>`op_a ∈ {/, %} ⇒ e₂ ∉ {const(0), wide(0)}`<br>`max(N, M) > 64 ⇒ op_a ∈ {+, −}` | `Γ ⊢ binop(op_a, e₁, e₂) : Int<max(N, M)>` |

</div>

ビット演算とシフトにも、算術演算と同じ幅の規則を使います。
`<<` と `>>` の右辺はシフト量です。
§6.1 では、シフト量を定数で指定することを勧めています。

`Int<·>` のリテラルは、比較相手のフィールドか二項演算のもう一方のオペランドに幅を合わせ、値が収まるかを検査します（§7）。

#### ゼロで割るとどうなるか

除数に `0` を直接書くと型エラーになります。
フィールドの値が実行時にゼロになる場合は、§13.9 の規則で計算します。
次の表では `tcp.dport = 80`、`ipv4.ttl = 0` とします。

| フィルタ | 結果 |
| --- | --- |
| `eth/ipv4/tcp where (tcp.dport / 0) == 0` | 型エラー |
| `eth/ipv4/tcp where (tcp.dport % 0) == 80` | 型エラー |
| `eth/ipv4/tcp where (tcp.dport / ipv4.ttl) == 0` | 商が 0 なので受理 |
| `eth/ipv4/tcp where (tcp.dport % ipv4.ttl) == 80` | 剰余が 80 なので受理 |

### 12.3 比較

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-CmpEq-Int` | `Γ ⊢ e₁ : Int<N>`<br>`Γ ⊢ e₂ : Int<M>`<br>`op_c ∈ {==, !=}` | `Γ ⊢ cmp(e₁, op_c, e₂) : Bool` |
| `T-CmpOrd-Int` | `Γ ⊢ e₁ : Int<N>`<br>`Γ ⊢ e₂ : Int<M>`<br>`op_c ∈ {<, ≤, >, ≥}` | `Γ ⊢ cmp(e₁, op_c, e₂) : Bool` |
| `T-CmpCIDR4` | `Γ ⊢ e : Int<32>`<br>`op_c ∈ {==, !=}` | `Γ ⊢ cmp(e, op_c, cidr_lit(4,k)) : Bool` |
| `T-CmpCIDR6` | `Γ ⊢ e : Int<128>`<br>`op_c ∈ {==, !=}` | `Γ ⊢ cmp(e, op_c, cidr_lit(6,k)) : Bool` |
| `T-CmpAction` | `Γ ⊢ a : Action` | `Γ ⊢ cmp(action_keyword, ==, a) : Bool` |

</div>

整数同士の等値比較では両辺を `Int<max(N,M)>` に広げます。
角括弧と `where` のどちらでも、順序比較のコードを生成できるのは `max(N,M) ≤ 128` のときです。
CIDR リテラルは左右どちらに書いても同じ型規則を使います（§6.2）。

`CIDR4`、`CIDR6`、`Action`、`Bool` に対する順序付き cmp には規則が存在しないため、型エラーになります。`action` の比較は `action == NAME` の形のみで、§6.2 のとおり、`!=` や左右を入れ替えた形は構文にありません。

### 12.4 Bool atom と論理結合

真偽値を求める位置に整数式 `e` があれば、`e != 0` として扱います。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-Where-Bool-Decay` | `Γ ⊢ e : Int<N>` | `Γ ⊢ atom_arith(e, !=, const(0)) : Bool` |
| `T-Where-BoolLit` | `b ∈ {true, false}` | `Γ ⊢ atom_bool_lit(b) : Bool` |
| `T-Where-Exists` | `f_aux` は `<proto>.<aux>` 形式の参照 | `Γ ⊢ atom_bool_exists(f_aux) : Bool` |
| `T-Where-BoolEq` | `Γ ⊢ w₁ : Bool`<br>`Γ ⊢ w₂ : Bool`<br>`op_eq ∈ {==, !=}` | `Γ ⊢ atom_bool_eq(w₁, op_eq, w₂) : Bool` |
| `T-And` | `Γ ⊢ w₁ : Bool`<br>`Γ ⊢ w₂ : Bool` | `Γ ⊢ and(w₁, w₂) : Bool` |
| `T-Or` | `Γ ⊢ w₁ : Bool`<br>`Γ ⊢ w₂ : Bool` | `Γ ⊢ or(w₁, w₂) : Bool` |
| `T-Not` | `Γ ⊢ w : Bool` | `Γ ⊢ not(w) : Bool` |
| `T-Quant` | `Γ, x : aux-stack(s) ⊢ w : Bool`<br>`κ ∈ {any, all}`<br>`w` が反復するスタックは `s` だけ。添字なしの参照は何度書いても同じ要素 `x` を指す | `Γ ⊢ atom_quant(κ, w) : Bool` |

</div>

`skip-region(spec)` は、パーサーがバイト数のカウンターでオプション領域を区切り、`@kunai_option_region[on_fault=fail]` を宣言していないことを表します。
この条件を満たさないレイヤーで `options.valid` を使うと型エラーになります。
どちらの形式でも `options` は `p` のオプション領域の名前と一致する必要があります。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-Where-Valid` | `r` は静的にレイヤー `p` に解決する<br>`skip-region(V(p))` | `Γ ⊢ atom_valid(r) : Bool` |
| `T-Pred-Valid` | `π̄` は `p` の角括弧内の述語列<br>`skip-region(V(p))` | `Γ ⊢_p valid : Bool` |

</div>

### 12.5 Filter 全体

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-Layer` | `p ∈ V`<br>チェーン内の位置とパーサーの抽出能力が `q` を許す<br>`∀ π ∈ π̄. Γ ⊢ π : Predicate-of-p` | `Γ ⊢ proto(p, ℓ?, q, π̄) : LayerOK` |
| `T-LayerAlt` | `∀ L ∈ L̄. Γ ⊢ L : LayerOK`<br>`∀ L ∈ L̄. L = proto(p, ℓ?, 1, π̄)`<br>チェーンの先頭以外で、各枝に親からの Field dispatch 定数がある。枝のサイズは異なってもよい（D-004） | `Γ ⊢ alt(L̄) : LayerOK` |
| `T-Filter` | `Γ ⊢ L̄ : LayerOK*`<br>`w` があれば `Γ ⊢ w : Bool`<br>`∀ c ∈ c̄. Γ ⊢ c : CaptureOK` | `Γ ⊢ ⟨L̄, w?, c̄⟩ : FilterOK` |

</div>

#### host によって規則が変わる

tc / cgroup-skb / netfilter のように、kernel が外側の VLAN tag を skb metadata に移す host では、`vlanInMetadata` を真にします。
この host では外側の tag の位置にある `vlan` / `qinq` layer を省略可能にしなければなりません。
外側の tag の位置とは、chain の root が `eth` であり、root からその layer までの間に tag しかない位置です。
tag は `vlan` と `qinq` を指し、tag だけの alternation も含みます。
この判定は chain の protocol 名だけを見ます。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `T-Layer-OuterTag` | `H.vlanInMetadata`<br>`L̄ = L_0 · L_1 · … · L_k`<br>`L_0 = proto(eth, ℓ?, 1, π̄)`<br>`∀ j ∈ (0, i). tag(L_j)`<br>`L_i = proto(p, ℓ?, q, π̄) ∨ (L_i = alt(L̄′) ∧ proto(p, ℓ?, q, π̄) ∈ L̄′)`<br>`p ∈ {vlan, qinq} ∧ lo(q) ≥ 1` | `Γ ⊬ L_i : LayerOK` |

</div>

`H` はホストの宣言（環境 `Γ` の `Caps`）です。
`tag(L)` は、レイヤー `L` が `vlan` か `qinq` の場合と、選択肢の全ての枝がこの条件を満たす場合に成り立ちます。
`lo(q)` は反復回数の下限です。
選択肢の各枝には量指定子がないので、下限は 1 です。

この規則に該当するレイヤーには `T-Layer` を適用できません。
Lean では `Check.lean` の `outerTagPos` と `checkProtoShape` がこの条件を調べ、Go では `codegen.ErrVlanInMetadata` を返します。
トンネルの内側のタグと、先頭が `eth` でないチェーンは対象外です。

tc で `--tc-vlan-reinsert` を指定すると、仕様上のホストは `tc_wire_entry` または `tc_wire_exit` になります。
このとき `vlanInMetadata` は偽なので、この規則は適用されません。

省略可能な外側のタグは、角括弧内の条件、`where` 式、キャプチャ句から参照できます。
フィルタが読むのはカーネルが保持するバイト列です。
カーネルが外側のタグを取り除くと、タグが 1 枚のフレームではこのレイヤーは存在せず、QinQ のフレームでは C-tag を読みます。
詳しくは [Kunai 意味論の設計判断](../../spec/lean/DECISIONS.md) の D-008 と追記 1〜6 を参照してください。

## 13. 操作的意味論 (Operational Semantics)

フィルタはパケットごとに `accept`（受理）か `reject`（拒否）を返します。
`⇓` は、式やフィルタを最後まで評価した結果を表します（ビッグステップ意味論）。

<div class="lean-source">

<span>Lean 4</span>
[フィルタの評価](../../spec/lean/Kunai/Eval.lean)
[レイヤーと反復](../../spec/lean/Kunai/Eval/Layer.lean)
[where 式と取得範囲](../../spec/lean/Kunai/Eval/Where.lean)

</div>

<div class="spec-index">

- [13.1 状態と判断](#131-状態と判断)
- [13.2 フィルタ全体](#132-filter-全体)
- [13.3 チェーン](#133-layer-chain)
- [13.4 単一レイヤー](#134-単一-layer-proto-q--1)
- [13.5 繰り返し](#135-quantifier)
- [13.6 取得範囲](#136-capture-評価)
- [13.7 角括弧の条件](#137-bracket-predicate)
- [13.8 where 式](#138-where-式)
- [13.9 算術評価](#139-算術評価)

</div>

### 13.1 状態と判断

パケット `P` のバイト列は変化しません。
ホストが読み取り上限 `B` を指定すると、チェーン、`where`、キャプチャ条件は先頭の `min(B, |P|)` バイトだけを読みます。
上限がなければパケット全体を読めます。§13.6 の取得範囲は元のパケットに対する範囲です。

各レイヤーを読み終えるたびに、状態 `σ = ⟨π, α, Λ⟩` が更新されます。
ここで `π` は読み取り位置を表します。§11 の述語とは区別してください。

| 状態 | 意味 |
| --- | --- |
| `π : ℕ` | 先頭からのバイト数。初期値は 0 |
| `α : (LayerInst × AuxName) ⇀ AuxView` | 抽出した補助ヘッダーの位置とバイト列 |
| `Λ : Label → LayerInst` | 読み取ったレイヤーに付けたラベル |

| 判断 | 読み方 |
| --- | --- |
| `⟨L̄, σ⟩ ⇓_P σ' ✓` | チェーン全体が成功し、状態 `σ'` に到達 |
| `⟨L̄, σ⟩ ⇓_P ✗` | チェーンの途中で失敗 |
| `⟨w, σ⟩ ⇓_P b` | `where` 式の値は `b ∈ Bool` |
| `⟨e, σ⟩ ⇓_P n` | 算術式の値は `n ∈ Int` |
| `⟨F, P⟩ ⇓ accept(captures) \| reject` | フィルタ全体の判定 |

### 13.2 Filter 全体

チェーンが成功し、`where` と各キャプチャ句の条件がすべて成立したとき、フィルタはパケットを受理します。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-Filter-Accept` | `⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ⟨π', α', Λ'⟩ ✓`<br>`w` がないか `⟨w, ⟨π', α', Λ'⟩⟩ ⇓_P true`<br>`captures = eval-captures(c̄, ⟨π', α', Λ'⟩, P)` | `⟨⟨L̄, w?, c̄⟩, P⟩ ⇓ accept(captures)` |
| `E-Filter-Reject-Chain` | `⟨L̄, ⟨0, ∅, ∅⟩⟩ ⇓_P ✗` | `⟨F, P⟩ ⇓ reject` |
| `E-Filter-Reject-Where` | チェーンは成功し、`⟨w, σ⟩ ⇓_P false` | `⟨F, P⟩ ⇓ reject` |

</div>

### 13.3 Layer chain

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-Chain-Empty` | なし | `⟨ε, σ⟩ ⇓_P σ ✓` |
| `E-Chain-Cons` | `⟨L, σ⟩ ⇓_P σ' ✓`<br>`⟨L̄, σ'⟩ ⇓_P σ'' ✓` | `⟨L · L̄, σ⟩ ⇓_P σ'' ✓` |
| `E-Chain-Fail` | `⟨L, σ⟩ ⇓_P ✗` | `⟨L · L̄, σ⟩ ⇓_P ✗` |

</div>

### 13.4 単一 layer (proto, q = 1)

`L = proto(p, ℓ?, 1, π̄)` では、ヘッダーが収まることと親からの分岐を確かめ、§14 のパーサーで補助ヘッダーを抽出します。
ラベル `ℓ` があればインスタンスに結び付け、更新後の状態で角括弧内の述語を評価します。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-Layer-Proto-1` | `π + \|p_header\| ≤ \|P\|`<br>`parent_dispatch(p, ⟨π, α, Λ⟩, P) = ok`<br>`⟨α', ok⟩ = aux-extract(p, π, P, α)`<br>`inst = layer-instance-of(p, π, ok)`<br>`π' = π + total_bytes(p, P, π)`<br>`Λ' = Λ ⊕ {ℓ ↦ inst}`<br>`∀ ρ ∈ π̄. ⟨ρ, ⟨π', α', Λ'⟩⟩ ⇓_P true` | `⟨L, ⟨π, α, Λ⟩⟩ ⇓_P ⟨π', α', Λ'⟩ ✓` |
| `E-Layer-Proto-1-Fail-Bounds` | `π + \|p_header\| > \|P\|` | `⟨L, σ⟩ ⇓_P ✗` |
| `E-Layer-Proto-1-Fail-Disp` | `parent_dispatch(p, σ, P) = miss` | `⟨L, σ⟩ ⇓_P ✗` |
| `E-Layer-Proto-1-Fail-Pred` | `∃ ρ ∈ π̄. ⟨ρ, σ'⟩ ⇓_P false` | `⟨L, σ⟩ ⇓_P ✗` |

</div>

`total_bytes` は主ヘッダーと抽出した補助ヘッダーの合計長です。
`ok = false` なら宣言長を使います（D-029）。
`E-Pred-Valid` と `E-W-Valid` はこの `ok` を参照します。

選択肢 `L̄ = L_1 · … · L_k` のうち、最初に分岐条件が一致した枝の結果を採用します。
その枝が失敗しても次の枝は試しません（D-004、D-010）。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-Layer-Alt-First` | `∃ i. parent_dispatch(p_i, σ, P) = ok`<br>`∀ j < i. parent_dispatch(p_j, σ, P) = miss`<br>`⟨L_i, σ⟩ ⇓_P r` | `⟨alt(L̄), σ⟩ ⇓_P r` |
| `E-Layer-Alt-None` | `∀ i. parent_dispatch(p_i, σ, P) = miss` | `⟨alt(L̄), σ⟩ ⇓_P ✗` |

</div>

先頭の層には分岐定数が不要です。
それ以降は、子の語彙に親ごとの分岐定数が必要です（D-070）。
選択肢の各層や、層を読み飛ばしたときに親になる層も対象です。
定数がない組み合わせは、子が自己検証しても型エラーです。

`parent_dispatch(p, σ, P)` は、直前のヘッダーも `p` で、そこに終端の印があれば `miss` を返します。
この印は `<SELF>_CHAIN_END_<FIELD>` で定義します。
MPLS なら `s-bit = 1` です。

- `Field` では親のフィールドを調べ、不一致なら `miss` を返します。親が子を選んだ後で子の検査に失敗すると、パケットを拒否します。
- 異なるプロトコルからの `NO_CHECK` では、子のパーサーが値を制限するフィールドがあれば、その値を調べます。読み取れた値が条件から外れれば `miss` です。たとえば `mpls/ipv4?` は別のバージョンなら `ipv4?` を読み飛ばします。読めなければヘッダーの境界検査に進みます。
- その他の `NO_CHECK` では終端の判定後に `ok` を返します。不在を判定できないので、反復回数の下限が 0 なら型エラーです。ただし、同じプロトコルが続いて終端の印がある場合は例外です。`mpls/mpls?` で最初のラベルが `s = 1` なら、次のラベルを読み飛ばします。

### 13.5 Quantifier

量指定子 `q` は、§13.4 の `L(1)` を何回繰り返せるかを決めます。
たとえば `?` は 0 回か 1 回、`{n,m}` は `n` 回以上 `m` 回以下です。

`E-Quant-Optional` では、レイヤーの有無と終端の印から `L(?)` の結果を決めます。

| 場合 | 条件と結果 |
| --- | --- |
| `A` | `⟨L(1), σ⟩ ⇓_P σ' ✓ ∧ ended(p, σ')`<br>`⇒ ⟨L(?), σ⟩ ⇓_P σ' ✓` |
| `B` | `parent_dispatch(p, σ, P) = miss`<br>`⇒ ⟨L(?), σ⟩ ⇓_P σ ✓` |
| `C` | `⟨L(1), σ⟩ ⇓_P σ' ✓ ∧ ¬ended(p, σ')`<br>`⇒ ⟨L(?), σ⟩ ⇓_P ✗` (D-024) |

`L({n,m})` では `n ≤ m` とし、初期状態を `σ_0 = σ` とします。
`k` は `L(1)` の読み取りに成功した回数です。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-Quant-Range-Step` | `∀ i ∈ [0, k). ⟨L(1), σ_i⟩ ⇓_P σ_{i+1} ✓`<br>`parent_dispatch(p, σ_k, P) = miss ∨ k = m`<br>`n ≤ k ≤ m`<br>`k = m ≥ 1 ⇒ ended(p, σ_m)` | `⟨L({n,m}), σ⟩ ⇓_P σ_k ✓` |
| `E-Quant-Range-Fail` | 停止時に `k < n` | `⟨L({n,m}), σ⟩ ⇓_P ✗` |
| `E-Quant-Range-Fail-Overrun` | `k = m ≥ 1` で Range-Step の最後の前提だけが成立しない<br>`¬ended(p, σ_m)` (D-024) | `⟨L({n,m}), σ⟩ ⇓_P ✗` |
| `E-Quant-Range-Fail-Extract` | `∃ i < m. ∀ j < i. ⟨L(1), σ_j⟩ ⇓_P σ_{j+1} ✓`<br>`parent_dispatch(p, σ_i, P) = ok`<br>`⟨L(1), σ_i⟩ ⇓_P ✗` | `⟨L({n,m}), σ⟩ ⇓_P ✗` |

</div>

| 規則 | 上限を補った形 |
| --- | --- |
| `E-Quant-Plus` | `L(+) ≡ L({1, m_chain})` |
| `E-Quant-Star` | `L(*) ≡ L({0, m_chain})` |
| `E-Quant-Open` | `L({n,}) ≡ L({n, m_chain})` |

#### 反復が止まる条件

ここで `m_chain` はプロトコルの語彙で宣言する `<SELF>_MAX_DEPTH` です。`mpls` では 8 です。Lean の `Eval/Layer.lean` の `evalProtoLayer` は `spec.maxDepth` を使い、32 (`chainCap`) を超える値を illTyped にします。Go も同じ 32 (`bpfLoopChainCap`) を上限にします。

`ended(p, σ)` は、p が MPLS の s-bit のようなスタックの終端を示す印を持つ protocol のとき、σ で最後に取り出した p の header にその印があることを表します。
終端の印は vocab の `MPLS_CHAIN_END_S` のような `<SELF>_CHAIN_END_<FIELD>` const で宣言します。
印を持たない protocol では常に真です。

上限に達して反復を止めた時点で終端の印がなければ、スタックは quantifier が許すより深いので ✗ になります。
dispatch の miss で止まった場合は検査しません。
§13.4 のとおり、終端の印を持つ header の次では parent_dispatch が miss になります。そのため、miss で止まったスタックはすでに終端しているか、次の header が p ではありません。
根拠は [Kunai 意味論の設計判断](../../spec/lean/DECISIONS.md) の D-024 で、Lean では `chainEnded` / `iterate` / `extractOpt` が対応します。

反復が正常に止まるのは `parent_dispatch` が `miss` を返したときか、上限に達したときです。
分岐条件が一致した後にパケットの末尾を越えたり、角括弧内の条件が成立しなかったりすると、レイヤー全体が失敗します。
この場合、`?` を指定してもレイヤーは読み飛ばせません（[設計判断](../../spec/lean/DECISIONS.md) D-001、D-005）。

#### 省略可能なレイヤーと反復回数

<div class="lean-proof">

Lean 4 で証明済み

同じプロトコルのレイヤーに `?` と `{0,1}` のどちらを指定しても、評価結果は同じです。
どちらも親の分岐条件が一致しないときだけレイヤーを読み飛ばします。

- `eth/mpls/mpls?/ipv4/tcp`
- `eth/mpls/mpls{0,1}/ipv4/tcp`

[定理 `opt_eq_range` と証明を見る](../../spec/lean/Kunai/Laws.lean#L82-L90)

</div>

固定長レイヤーの `+` / `*` / `{n,m>4}` は `pkg/kunai/codegen/bpfloop.go` で `bpf_loop` + bpf2bpf callback として出力します。
`{n,m≤4}` は `chain.go` で静的にアンロールします。
どちらの経路も上限に達したところで終端の印を確かめます。
parser machine を持つ可変長 layer (ipv4、ipv6) は、どの quantifier でも `genStaticMachineChain` で instance ごとに parser machine を展開します。
open bound は `iterate` の fuel と同じ値である `<PROTO>_MAX_DEPTH` 個の instance に置き換えます。

### 13.6 Capture 評価

`eval-captures` はチェーンを読み終えた時点の状態 `⟨π', α', Λ'⟩` を使って、各キャプチャ句のバイト範囲を決めます。

各句の `gate` がすべて真なら、`eval-captures(c̄, σ, P) = [eval-cap(c, σ, P) | c ∈ c̄]` です。
1 つでも偽なら `⟨F, P⟩ ⇓ reject` です。
句ごとの `where` とフィルタ全体の `where` は論理積で結びます（D-021）。

| 条件 | 評価 |
| --- | --- |
| `gate(cap(spec, ε), σ)` | `true` |
| `gate(cap(spec, w), σ)` | `⟨w, σ⟩ ⇓_P true` |

Lean は各句について開始位置と終了位置を返します。以下では、対応するバイト列も併記します。
各句の結果は `(offset_start, offset_end, view)` で、`view ⊆ P[offset_start..offset_end]` です。
表では `view` の値を `…` で省略しています。

| `spec` | `eval-cap(cap(spec, _), σ, P)` |
| --- | --- |
| `all` | `(0, \|P\|, P)` |
| `headers` | `(0, min(hdrs(L̄), \|P\|), …)` |
| `headers+N` | `(0, min(hdrs(L̄) + N, \|P\|), …)` |
| `label+N` | `(off(Λ[label]), min(off(Λ[label]) + \|label_layer\| + N, \|P\|), …)` |
| `proto+N` | `(off(layer_of(proto)), …)` |
| `absolute(N)` | `(0, min(N, \|P\|), …)` |
| `layer-target` | 対象のレイヤーが占めるバイト範囲 |

対象レイヤーを読み飛ばして `Λ[label]` が存在しない場合、この句を省きます（D-020）。
実装では、全インスタンスが存在するときの上限をコンパイル時に求めるため、実際に取得する範囲が広くなることがあります。

`hdrs` はチェーンの形で決まる定数です（D-039）。
`fixed(p)` はオプションや拡張ヘッダーを除いた固定長、`m_chain(p)` は §13.5 の上限です。

| 式 | 値 |
| --- | --- |
| `hdrs(L̄)` | `Σ_{L ∈ L̄} hdrs(L)` |
| `hdrs(proto(p, _, q, _))` | `fixed(p) × inst(q)` |
| `hdrs(alt(L̄))` | `max_{L ∈ L̄} hdrs(L)` |
| `inst(1), inst(?)` | `1` |
| `inst({n,m})` | `m` |
| `inst(+), inst(*), inst({n,})` | `m_chain(p)` |

`pkg/kunai/codegen/capture.go` は `eval-captures` を BPF 命令に変換し、取得したバイト列を perf イベントに載せます。

### 13.7 Bracket predicate

`lift(v)` は整数や IP アドレスなどのリテラルを数値に変換します。
名前付き定数は `consts(f)` の値に変換します。
`in` の各要素 `a` は整数、IPv4、IPv6、MAC、CIDR のリテラルか、両端を含む範囲です。
`op_=` は `E-Pred-Cmp` の `==` と同じ比較で、CIDR ではプレフィックスの一致を調べます。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-Pred-Cmp` | `⟨field(f), σ⟩ ⇓_P n_f`<br>`v_n = lift(v) : Int<N>`<br>`op_c(n_f, v_n) = b` | `⟨cmp(f, op_c, v), σ⟩ ⇓_P b` |
| `E-Pred-In` | `⟨field(f), σ⟩ ⇓_P n_f`<br>`b = ∃ a ∈ ā. ((a = v ∧ op_=(n_f, v)) ∨ (a = lo..hi ∧ lo ≤ n_f ≤ hi))` | `⟨in(f, ā), σ⟩ ⇓_P b` |
| `E-Pred-InSet` | `⟨field(f), σ⟩ ⇓_P n_f`<br>`S = sets_H(name)`<br>`width(S) = 8·ldx(f)`<br>`b = (n_f ∈ members(S))` | `⟨in(f, @name), σ⟩ ⇓_P b` |
| `E-Pred-Valid` | `inst` は `σ'` にあるこのレイヤーのインスタンス。`ok` は §14.4 の戻り値 | `⟨valid, σ'⟩ ⇓_P ok(inst)` |

</div>

#### 名前付き集合のキー幅

ホストが宣言した集合を `sets_H(name)` で参照します。
未宣言の名前は型エラーです。
ホストはフィルタの評価後に集合を検索し、その結果と判定の論理積を取ります。

`ldx(f)` は、ヘッダー内で `f` のビット範囲を覆う最小の読み出し幅です（1、2、4、8 バイト）。
3 バイトのフィールドは 4 バイト、6 バイトなら 8 バイトを使います。
`traffic_class[0:4]` は 1 バイト、`traffic_class[0:6]` は 2 バイトです。
`Int<128>` 全体を指す参照は `[0:128]` も含めて 16 バイトになります（D-036）。

`in @name` の layer は必ず抽出される位置になければなりません。
量化された layer (`?` `*` `+` `{n,m}`) と alternation の member では、key が書かれない経路があるため、D-036 のとおり ill-typed です。
host は set ごとに key を 1 つ持って 1 回 lookup するため、同じ set を 2 つの predicate から参照する filter は ill-typed です。

参照した key を chain 順に各 key の幅でアラインして並べたとき、host の key buffer（16 byte）に収まらない filter も同様に ill-typed です。
仕様が扱うのは scalar set だけで、複合 key の set は対象外です。
slice の key は 64 bit 以下か、Int<128> の field 全体を指す `[0:128]` に限ります。
65 bit から 127 bit の slice には key の型がないので ill-typed です。

`f` には layer 自身の primary field に加え、aux header や定数 index の stack 要素も指定できます。
規則は where と同じ T-FieldAux / T-FieldStackStatic です。
たとえば `srv6[segments[0].addr == …]` や `ipv6[exts[1].next_header == 6]` です。
読み出しは `load(f, σ', P)` と同じです。
角括弧と `where` で比較結果がどう対応するかは、[定理 `bracket_eq_where`](../../spec/lean/Kunai/Laws.lean#L226-L245) で確認できます。

D-027 / D-031 のとおり、抽出されなかった aux や範囲外の要素は predicate を false にします。
読み出しは D-032 のとおり write-back 後の値を参照します。
index なしの iterator 形と動的 index は bracket では ill-typed なので、`where` を使います。

#### 角括弧の比較を where に移せる条件

<div class="lean-proof">

Lean 4 で証明済み

次の 2 つのフィルタが受理するパケットは同じです。

- `eth/ipv4/tcp[dport < 1024]`
- `eth/ipv4/tcp where tcp.dport < 1024`

[この例の証明を見る](../../spec/lean/Kunai/Laws.lean#L779-L803)

[一般の定理 `bracket_iff_where_eval`](../../spec/lean/Kunai/Laws.lean#L612-L671) では、対象のレイヤーは必ず 1 回現れ、プロトコル名から一意に特定できると仮定します。
角括弧には型検査を通る比較を 1 つだけ置きます。
その比較を `where` に移す以外に `where` 条件やキャプチャ句はありません。
両方が受理しない場合、失敗の理由は異なることがあります。

</div>

### 13.8 Where 式

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-W-And` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂`<br>`b = b₁ ∧ b₂` | `⟨and(w₁, w₂), σ⟩ ⇓_P b` |
| `E-W-Or` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂`<br>`b = b₁ ∨ b₂` | `⟨or(w₁, w₂), σ⟩ ⇓_P b` |
| `E-W-Not` | `⟨w, σ⟩ ⇓_P b` | `⟨not(w), σ⟩ ⇓_P ¬b` |
| `E-W-BoolLit` | なし | `⟨atom_bool_lit(b), σ⟩ ⇓_P b` |
| `E-W-BoolEq-iff` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂` | `⟨atom_bool_eq(w₁, ==, w₂), σ⟩ ⇓_P (b₁ ↔ b₂)` |
| `E-W-BoolEq-xor` | `⟨w₁, σ⟩ ⇓_P b₁`<br>`⟨w₂, σ⟩ ⇓_P b₂` | `⟨atom_bool_eq(w₁, !=, w₂), σ⟩ ⇓_P (b₁ ⊕ b₂)` |

</div>

#### 比較とレイヤーの有無

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-W-Arith` | `⟨e₁, σ⟩ ⇓_P n₁`<br>`⟨e₂, σ⟩ ⇓_P n₂`<br>`op_c(n₁, n₂) = b` | `⟨atom_arith(e₁, op_c, e₂), σ⟩ ⇓_P b` |
| `E-W-LitCmp` | `⟨field(f), σ⟩ ⇓_P n`<br>`v_n = lift(v_net)`<br>`op_eq(n, v_n) = b` | `⟨atom_lit_cmp(f, op_eq, v_net), σ⟩ ⇓_P b` |
| `E-W-Action` | fexit のみ<br>`a_actual = host-action-of(σ)`<br>`op_c(a_actual, a) = b` | `⟨atom_action(action == a), σ⟩ ⇓_P b` |
| `E-W-Exists` | `(LayerInst × AuxName) ∈ dom(α)` | `⟨atom_bool_exists(f_aux), σ⟩ ⇓_P true` |
| `E-W-Exists` | `(LayerInst × AuxName) ∉ dom(α)` | `⟨atom_bool_exists(f_aux), σ⟩ ⇓_P false` |
| `E-W-Valid` | `r` が `σ` 内の `inst` を指す | `⟨atom_valid(r), σ⟩ ⇓_P ok(inst)` |
| `E-W-Valid-Absent` | `?` で読み飛ばした場合など、`σ` に `r` の参照先がない | `⟨atom_valid(r), σ⟩ ⇓_P false` |

</div>

#### スタックに対する any と all

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-W-Any` | `∃ i ∈ [0, count(stack(σ))). ⟨w[x ↦ stack[i]], σ⟩ ⇓_P true` | `⟨any(w), σ⟩ ⇓_P true` |
| `E-W-All` | `present(stack(σ)) ∧ ¬truncated(stack(σ))`<br>`∀ i ∈ [0, count(stack(σ))). ⟨w[x ↦ stack[i]], σ⟩ ⇓_P true` | `⟨all(w), σ⟩ ⇓_P true` |

</div>

スタックの容量を超えた要素を読み飛ばすと、全要素を確認できないので `all` は偽になります。
`any` は保持した要素だけを調べます（§14.5）。

スタックが空なら `any` は偽、`all` は真です。
一方、`?` や `*` でスタックを持つレイヤー自体を読み飛ばした場合は、どちらも偽です（D-003、D-007）。

### 13.9 算術評価

`load` は抽出済みの補助ヘッダーも読み取ります。
`?` や `*` で `f` のレイヤーを読み飛ばした場合、`f` を含む条件は偽になります（D-003）。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `E-A-Const` | `N` は §7.3 で決まる幅 | `⟨const(n), σ⟩ ⇓_P n mod 2^N` |
| `E-A-Wide` | なし | `⟨wide(n), σ⟩ ⇓_P n` |
| `E-A-Field` | `load(f, σ, P) = n` | `⟨field(f), σ⟩ ⇓_P n` |
| `E-A-BinOp` | `⟨e₁, σ⟩ ⇓_P n₁`<br>`⟨e₂, σ⟩ ⇓_P n₂`<br>`w = max(width(e₁), width(e₂))`<br>次の表で `r` を求める | `⟨binop(op_a, e₁, e₂), σ⟩ ⇓_P r` |

</div>

| `w ≤ 64` の演算子 | 計算結果 `r` |
| --- | --- |
| `+, −, *, &, \|, ^` | `(n₁ op_a n₂) mod 2^64` (D-015) |
| `/` | `⌊n₁ / n₂⌋`。実行時に `n₂ = 0` なら `0` |
| `%` | `n₁ mod n₂`。実行時に `n₂ = 0` なら `n₁`（D-022） |
| `<<, >>` | `n₁` を `n₂ mod 64` ビット移動（D-014） |

`w > 64` では `+` と `−` の結果は `(n₁ op_a n₂) mod 2^w` です。
`Int<128>` は 2 ワードで計算します（D-035）。
他の演算子は型エラーになるため、ビットスライスや CIDR リテラルを使います（§9）。

`w ≤ 64` のとき、`w` はリテラルの値域検査（§7.3）に使い、演算には `Int<64>` を使います。
そのため、`ipv4.ttl` が 255 のとき `ipv4.ttl + 1` は 256 になります。
IPv6 の `src` や `dst` では `2^128` で折り返します。
比較は幅にかかわらず値同士を比べます。

#### ホストが受け取る値の式

ホストは `kunai.CompileWithValues` に整数の式を 8 個まで渡せます。
各式の文字列は `parser.ParseValue` で解析します。
式は `where` と同じ算術規則に従い、フィルタと同じレイヤーとラベルを参照します。

算術演算の各被演算子の幅は 64 ビットまでです。より広いフィールドは `ipv6.src[64:128]` のようにスライスします。
`Host.WideValues` を有効にすると、フィールド単独なら 65〜128 ビットの値を結果の 8 ワードのうち 2 ワードに格納できます。
結果が `n` ワードあるとき、二項演算子は各式で `15 − n` 段まで入れ子にできます。計算用のスタックに結果とマスクも置くためです。

Kunai はフィルタに一致したときだけ式を評価します。
レイヤーやオプションがない場合や、読み取りがパケットの末尾または先頭 512 バイトの範囲を超える場合は、その式の値だけが欠けます。
たとえば、IPv4 の前の VLAN タグを省略できるフィルタを考えます。
タグのない IPv4 パケットが一致すると、`vlan.tci` は欠けますが、ホストは `ipv4.ttl` を受け取れます。

`Output.Values` は R10 からの相対位置でスタック上の結果の場所を示します。
`Present` にあるマスクのビット `i` が、`Offsets[i]` の 64 ビットの値を読めるかどうかを表します。番号は 0 から始まります。
2 ワードを使う場合、同じビットが `HighOffsets[i]` の上位ワードにも適用されます。
ビットが 0 なら値の格納先はすべて 0 です。ビットが 1 で値が 0 なら、式の計算結果が 0 です。

## 14. p4lite parser machine の意味論

補助ヘッダーを抽出する過程を、パーサーの状態遷移として定義します。
`pkg/kunai/protocols/*.p4` の `parser` ブロックが、各状態の処理と遷移先を定めます。

<div class="lean-source">

<span>Lean 4</span>
[パーサーの状態遷移](../../spec/lean/Kunai/Eval/Machine.lean)

</div>

### 14.1 状態

| `ψ = ⟨s, π, α⟩` の要素 | 意味 |
| --- | --- |
| `s : StateName` | 現在の状態。`start`、ユーザー定義の状態、`accept`、`reject` のいずれか |
| `π : ℕ` | 現在のレイヤーの先頭からのバイト数 |
| `α : AuxView record` | 抽出した補助ヘッダーの記録 |

`accept` と `reject` に到達すると、パーサーは停止します。

### 14.2 step 規則

`→` はパーサーの 1 回の処理を表します。
`extract` はヘッダーの位置とバイト列を `α` に記録し、その長さだけ `π` を進めます。
スタックへの追加位置 `k` は、追加前の要素数です。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `P-Extract` | `extract(h)`<br>`π + \|h\| ≤ \|proto bytes\|`<br>`view = ⟨π, P[π..π+\|h\|]⟩`<br>`α' = α ⊕ {h ↦ view}`<br>`π' = π + \|h\|` | `⟨s_extract, π, α⟩ → ⟨s_next, π', α'⟩` |
| `P-Extract-Stack` | `extract(stack.next)`<br>`\|stack\| < capacity(stack)`<br>`view = ⟨π, P[π..π+\|h\|]⟩`<br>`α' = α ⊕ {stack[k] ↦ view}`<br>`π' = π + \|h\|` | `⟨s, π, α⟩ → ⟨s_loop_or_next, π', α'⟩` |
| `P-Extract-Stack-Full` | `\|stack\| = capacity(stack)` | `⟨s, π, α⟩ → ⟨reject⟩` |

</div>

宣言されたオプション領域内でスタックが満杯になったときの例外は §14.5 にあります。
状態 `s` の `transition` は次の状態だけを変更します。

<div class="inference">

| 規則 | 前提 | 結論 |
| --- | --- | --- |
| `P-Trans-Direct` | `transition s'` | `⟨s, π, α⟩ → ⟨s', π, α⟩` |
| `P-Trans-Select` | `transition select(k) { v_i: s_i; default: s_d }`<br>`k_value = eval-key(k, α)`<br>`∃ i. v_i = k_value` | `⟨s, π, α⟩ → ⟨s_i, π, α⟩` |
| `P-Trans-Accept` | `accept` | `⟨s, π, α⟩ → ⟨accept, π, α⟩` |
| `P-Trans-Reject` | `reject` | `⟨s, π, α⟩ → ⟨reject⟩` |

</div>

一致する `v_i` がなければ `⟨s_d, π, α⟩` に進みます。
`default` もなければ `⟨reject⟩` になります。

### 14.3 select-key 評価

`transition select(k)` のキーには、抽出済みのヘッダーのフィールドをそのまま使うか、マスクをかけて使います。
キーはそのヘッダーを受け取るパーサーの引数 `p` を `p.field` と名指しし、`p` がスタックなら `p.last.field` と書きます。

`p` に最後に抽出したヘッダーを `α[p] = ⟨_, bytes⟩` とします。
`interpret_field` はネットワークバイト順の符号なし整数を読み取ります。
`gtp.flags & 0xE0` のようにマスクを指定した場合はビットごとの論理積を取ります。

| `k` | `eval-key(k, α)` |
| --- | --- |
| `p.field` | `interpret_field(bytes, field)` |
| `p.field & const` | `eval-key(p.field, α) AND const` |

そのあとでほかのヘッダーを抽出したりカーソルを進めたりしていても、キーは `p` の最後のヘッダーを読みます。
`@kunai_writeback` が置き換えたフィールドは、新しい値として読みます（§14.5）。
どの `extract()` も埋めていない引数をキーにするのは誤りです。

`pkg/kunai/vocab/p4lite/parser.go` は選択式を AST に保存します。
`pkg/kunai/codegen/parser_select.go` は `R3 = mem[π - d + field_offset]` を出力し、マスクがあれば `R3 &= const` を続けます。
`d` はヘッダーの先頭からカーソルまでの距離です。
`d` がコンパイル時の定数にならないキーは、codegen が拒否します（`ErrNotImplemented`）。

### 14.4 layer 全体で aux を抽出する

`E-Layer-Proto-1` の `aux-extract(p, π, P, α)` は、パーサーが `accept` か `reject` に到達したときに結果を返します。

`⟨start, 0, α⟩` から遷移を繰り返します（`→*`）。
カーソルはレイヤーの先頭を 0 とします。

| 停止条件 | `aux-extract(p, π, P, α)` |
| --- | --- |
| `→* ⟨accept, π_final, α'⟩` | `⟨α', true⟩` |
| 領域に入った後で `→* ⟨reject⟩` となり、`skip-region(V(p))` が成立する（D-029） | `⟨α, false⟩` |
| それ以外の `→* ⟨reject⟩` | `⊥` |

2 番目の場合、その layer は途中まで抽出した option も含めて option を 1 つも持たないものとして扱われます。
次の layer は宣言された領域の終わりから始まります。領域は walk が loop に入った位置から始まり、そのときの counter の値だけ続きます。
flag (`ok(inst)`) は instance に記録され、`[E-Pred-Valid]` / `[E-W-Valid]` が読みます。
`[E-Layer-Proto-1]` の `α'` はこの組の 1 番目です。

`⊥` (reject) はその layer 自身の失敗で、`[E-Layer-Proto-1-Fail-Pred]` と同じく ⟨L, σ⟩ ⇓_P ✗ になります。
`?` の layer でも skip にはなりません。
option 領域を持たない layer、`on_fault=fail` を宣言した layer (bundled vocab では srv6)、領域に入る前の reject は 3 番目の場合です。

<span id="145-14-が省略している構文とその意味を補う"></span>

### 14.5 同梱プロトコルで使う追加の構文

同梱の `.p4` ファイルには、§14.2 で扱っていない構文もあります。
この表は `spec/lean/Kunai/Eval/Machine.lean` による解釈を示します（D-025〜D-032）。
`⊥` は処理の失敗を表し、失敗した位置によって §14.4 の結果が決まります。

| 構文 | 意味 |
|---|---|
| `pkt.extract(h)` で `π + \|h\| > \|P\|` | ⊥ |
| `pkt.advance(N)` / `advance((f − K) ≪ S)` / `advance(lookahead[hi:lo] ≪ S)` | π を進めます。パケット末尾を越えれば ⊥ です。lookahead 駆動の advance は、D-028 のとおり、読んだバイトを越えて進まなければ ⊥ です。 |
| `c.set(expr)` / `c.decrement(n)` / `c.is_zero()` | counter は自然数です。decrement が残量を超えれば ⊥ です。 |
| `pkt.lookahead<bit<M>>()` | π から M bit を読みます。末尾を越えれば ⊥ です。 |
| `@kunai_variable_tail` | extract の直後に `((byte & mask) ≫ shift) × scale − min_total + base` バイトを追加で消費します。scaled 値が `min_total` 未満なら ⊥ です。 |
| `@kunai_writeback[source, parent]` | aux の byte を、primary header の該当 byte の値として instance に重ねます。後続の select のキー、dispatch、where、bracket predicate はこの値を見ます (D-032)。Go は値を layer ごとの stack slot に持ち、packet は書き換えません。capture は wire の byte を返します。 |
| `extract(stack.next)` で `\|stack\| = capacity` | 宣言された領域の中なら、要素を積まずに読み飛ばし、stack に切り詰めの印を付けます。cursor と counter は進みます。`all` はその stack に対して false になり、`any` と index 参照は残った要素だけを参照します。領域の外なら ⊥ です (P-Extract-Stack-Full)。 |
| `MAX_DEPTH` | 同じか手前の状態への遷移を 1 反復と数え、`MAX_DEPTH` 回で accept します (D-026)。 |
| lookahead で option の kind byte を読んだ | cursor π から始まるその option の view を α に加えます。D-030 の規則で、`parse_sack` / `parse_rr` が extract しない option を where から読めるようにするためのものです。重複は最後が勝ちます。 |
| layer の長さ | `max(宣言長, machine が消費した長さ)` (D-025) |
| 宣言された option 領域 (ipv4 の IHL、tcp の data_offset、geneve の opt_len) の中で ⊥ | layer は reject されず、領域が空だった場合と同じく option を 1 つも持ちません。chain は D-029 のとおり宣言長の先へ進みます。宣言長そのものが data_offset < 5 のように不正な場合と、loop に入る時点で領域が packet に収まらない場合は reject です。 |

where 側では、D-027 / D-031 のとおり、抽出されなかった option や範囲外の stack index を含む atom は false です。`any`/`all` は抽出した要素数を範囲とし、owner-bound stack の要素数は owner の length byte から決めます。

#### 壊れた option 領域を扱う

IPv4、TCP、Geneve では、宣言された領域の中でオプションの解析に失敗すると、そのレイヤーのオプションをすべて破棄します（D-029）。
種類が不明な場合、長さが 0 の場合、領域の末尾をまたぐ場合が該当します。
失敗する前に読み取ったオプションも残りません。

このとき、オプションを参照する個々の条件は偽になります。
たとえば `not (tcp.options.MSS.value == 1460)` は、内側の比較が偽なので真になります。
フィルタ内の別の箇所でオプションを参照しても、この結果は変わりません。

Go 実装では、オプションを参照しないフィルタは解析を省いて宣言長だけ進みます。
参照するフィルタは、解析に失敗するとオプションの格納先を未抽出の状態に戻し、同じく宣言長だけ進みます。

この動作は、ヘッダーが長さを宣言し、カウンターで区切った領域を持つレイヤーに適用します。
P4 定義に `@kunai_option_region[on_fault=fail]` があると、参照の有無にかかわらず領域を解析し、失敗すればパケットを拒否します。
同梱の srv6 はこの設定を使うので、セグメントリストが壊れていれば拒否します。

#### options.valid で検査する

オプション領域を正常に解析できたかは、`<layer>.options.valid`（Bool 型）で調べます。
§12.4 の条件を満たさないレイヤーに指定すると型エラーになります。
レイヤー自体が存在しない場合も値は偽です。

たとえば TCP が必須のチェーンでは、`where not tcp.options.valid` でオプションの解析に失敗したパケットを選べます。
正常に解析できたパケットに条件を追加するには `where tcp.options.valid and …` と書きます。
この指定があれば、個別のオプションを参照しなくてもパーサーが領域を検査します。

bracket predicate としても `tcp[options.valid]` と書けます。
他の predicate と同じく、layer が dispatch された後に false なら reject し、`?` の layer でも D-001 のとおり skip にはなりません。
`ipv4[options.valid]{1,2}` のように繰り返す layer では instance ごとに評価されます。

同じ layer の option の等値比較を 2 つ以上 `and` で並べた式 (accumulator 経路) にも組み合わせられます。
同じ layer の flag は mask check と一緒に、別の layer の flag は mask check の後で確かめます。
vector は `tcp-opts-valid-with-two-options` と `tcp-opts-valid-with-two-options-other-layer` です。

## 15. 実装との対応 (Soundness sketch)

<div class="lean-source">

<span>Lean 4</span>
[証明した定理](../../spec/lean/Kunai/Laws.lean)
[証明とテストの範囲](#154-証明と検証の範囲)

</div>

### 15.1 各実装ステージ ↔ 形式仕様

| 実装ステージ | パッケージと対応する節 |
| --- | --- |
| 具象構文 → AST | `pkg/kunai/parser/`、`pkg/kunai/lexer/`<br>§11 抽象構文 |
| AST → IR + 型検査 | `pkg/kunai/resolve/`<br>§12 型付け規則 |
| IR → eBPF instructions | `pkg/kunai/codegen/`<br>§13、§14 操作的意味論 |
| vocab parser block 解釈 | `pkg/kunai/vocab/p4lite/`<br>§14 parser machine |

### 15.2 Soundness conjecture (codegen の正当性)

`Γ ⊢ F : FilterOK` が成立し、`kunai.Compile` が成功したとします。
Lean と実行環境には同じホスト設定 `H`、語彙 `V`、パケット `P` を与えます。
`H.filterBytes` はフィルタが読めるバイト数の上限です。
このとき、次の表の各行で実行結果と仕様上の判断が同値になると予想します。

| 実行結果 | 仕様上の判断 |
| --- | --- |
| `run(insns, P) ↓ accept` | `∃ cs. eval H V F P = accept(cs)` |
| `run(insns, P) ↓ reject` | `eval H V F P = reject` |

`run` は検証器を通った命令列を XDP で実行し、ホスト側の集合検索まで含めた判定です。
表で比べるのは受理と拒否です。取得範囲 `cs` の検査は §15.4 に示します。

この予想には、次の 3 つの検証課題があります。
すべてを補題として証明したわけではありません。

1. 型検査では、`Γ ⊢ F : FilterOK` ならリゾルバーがエラーを返さずに IR を生成することを確かめます。`resolve/typing.go` は、値域検査や定数のゼロ除算を含む §12 の規則を検査します。
2. コード生成では、`codegen/` が表に従って生成した命令列と IR の意味が一致することを確かめます。§9 の 65〜127 ビットのスライスを使う算術など、型検査を通っても未実装の式には `ErrNotImplemented` を返します。`Int<128>` の乗算、除算、剰余は型エラーです。
3. 生成した命令列をカーネルの BPF verifier が受理するかは、`.github/workflows/bpf_load_test.yaml` が複数のカーネルで `internal/program/load_dsl_test.go` を実行して検査します。これは回帰テストによる検証です。

### 15.3 Proof sketch (各 sub-claim の方針)

§11 の構文と §13 の評価規則は `spec/lean/` に Lean 4 の全域関数として実装しています。
命令列が仕様どおりに動作することと、verifier が命令列を受理することについては、まだ機械証明がありません。

#### Type soundness (resolver、構造帰納)

resolver は AST をルートから再帰的に走査します。§12 の各ルールに対応する resolver の関数は次のとおりです。

| §12 ルール | resolver 実装 |
|---|---|
| T-FieldPrim / T-FieldAux | `resolve/where.go::resolveQualifiedField`。素の proto 名は chain 内の静的 instance 数が 1 のときだけ束縛し、上限が 1 でない量化 (`{n,m>1}`, `+`, `*`) は複数扱いで曖昧になります (D-013、`lookupByQualifier`)。`@label` は最後にマッチした instance を指します (D-018)。 |
| T-IntLit + narrow | `resolve/typing.go::checkArithExpr` |
| T-CmpEq-Int / T-CmpOrd-Int | `resolve/typing.go::checkArithCondition` (経由で `arithCmpTargetBits`) |
| T-CmpCIDR4 / T-CmpCIDR6 | `resolve/typing.go::checkLiteralWidthShape` |
| T-Where-Bool-Decay | parser の whereBool が WAtomArith に書き換えます。 |
| T-And / T-Or / T-Not | `resolve/where.go::resolveWhere` の `WAnd / WOr / WNot` 分岐 |
| T-Quant | `resolve/where.go::findQuantTarget` |

構造帰納法では、型の正しい各部分式に対してリゾルバーが対応する IR ノードを返すと仮定します。
親の式については、§12 の各規則の前提が成立するとき、対応する関数が IR を返すか、どの条件でエラーを返すかを調べます。

パーサーが先に拒否した式は IR に現れません。
それ以外の式は `resolve/typing.go` と `resolve/typing_errors.go` で検査します。

#### Codegen soundness (operational simulation)

コード生成器は IR ノード `n` を `asm.Instructions` に変換します。
各ノードについて、§13 の規則で評価した結果と `gen(n, ...)` が生成した命令列を実行した結果が一致することを示すのが目標です。
この対応を次の補題で表します。

> `∀ n, σ. ⟨n, σ⟩ ⇓_P b`
> `⟹ ∃ σ_bpf'. bpf-step*(insns(n), σ_bpf(σ)) = σ_bpf'(σ, b)`

ここで `σ_bpf` は状態 `σ` を BPF のレジスタとスタックの状態に変換する操作です。詳細は `pkg/kunai/codegen/codegen.go` のパッケージドキュメントに書かれた ABI 契約 (R0=data, R1=data_end, KunaiStackTop など) を参照してください。

代表的なサブ lemma は次のとおりです。

- 加算では、オペランドがどちらも 64 ビット以下なら、`add R3, R5` の結果と `(n₁ + n₂) mod 2^64` が一致します（§13.9）。
- 等値比較では、`JEq R3, imm, label` は値が等しいときに `label` へ分岐し、異なるときに次の命令へ進みます。
- chain step simulation では、`[E-Layer-Proto-1]` の `π' = π + total_bytes` ⟺ 出力される `add R4, |hdr|` (`R4` がカーソル) が対応します。

これら全部を機械的に証明したい場合は、BPF 命令を非解釈関数でエンコードする SMT を使う手があります。
しかし本プロジェクトでは verifier 通過と dsltest によるパケットテストという経験的検証に依存します。

#### Verifier acceptance (帰納的構造)

BPF verifier の通過性はカーネルに委ねられますが、kunai は次の構造的制約を遵守します。

1. スタック使用量は KunaiStackTop 以下に収めます。これは `pkg/kunai/codegen/codegen.go` のパッケージドキュメントで固定しています。
2. ループ上限について、静的アンロールは定数で、`bpf_loop` には引数の上限を定数として渡します。
3. ポインター演算については `R0 ≤ R4 ≤ R1` を各ステップで維持します。チェーンの出力が境界チェックを入れます。
4. レジスタの寿命については、caller-saved (R1-R5) の保持は該当ブロック内のみです。

これらを保ちつつ insns 列が verifier に通れば、insns が実行できるという operational soundness の前提条件は満たされます。

### 15.4 証明と検証の範囲

| 検証方法 | 確かめられること |
| --- | --- |
| 実行可能な形式仕様 | [`Kunai.eval`](../../spec/lean/Kunai/Eval.lean) はホスト、語彙、フィルタ、パケットを受け取り、型エラー、拒否、受理のいずれかを返します。 |
| Lean 4 による機械証明 | [定理集](../../spec/lean/Kunai/Laws.lean) には、[量指定子の等価性](#省略可能なレイヤーと反復回数) や [比較を `where` に移せる条件](#角括弧の比較を-where-に移せる条件) など、Lean の評価器について証明した性質があります。 |
| 実機での照合 | Lean が出力した[テストベクトル](../../pkg/kunai/dsltest/testdata/spec_vectors.json)を [`TestSpecVectors`](../../pkg/kunai/dsltest/spec_vectors_test.go) で読み込みます。root 権限で実行すると、コンパイルに成功する想定のケースで実際の BPF プログラムの判定と照合します。 |

Go のリゾルバーは §12 の規則を `resolve/typing.go` と `resolve/typing_errors.go` で検査します。
真偽値やネットワークリテラルの順序比較も拒否します。
[Kunai 意味論の設計判断](../../spec/lean/DECISIONS.md) には、仕様の補足と Go 実装との差異を記録しています。

CI はこのページの `eth/` で始まるフィルタを Lean の出力と照合し、Go のパーサーが同じ構文木を作るかを検査します。
未実装の式（`goStatus = notImplemented`）では、Go が `ErrNotImplemented` を返すことを確認します。
`headers`、`headers+N`、`absolute N` だけを使った受理例では、取得範囲の最大終端も比較します。
§15.3 で述べたコード生成の正当性と、生成した命令列をカーネルの verifier が受理することは、どちらも機械証明の対象外です。

#### SRv6 で読み取り上限を確かめる

`eth/ipv6/srv6/tcp where tcp.dport == 80` を、宛先ポートが 80 のパケットに適用します。
BPF のテストでは `codegen.ScratchBufSize` から生成した上限（512 バイト）を Lean にも設定します。
オプションや TLV がない場合、セグメント数を `n` とすると、TCP ヘッダーの末尾までに `14 + 40 + 8 + 16n + 20` バイトが必要です。

| セグメント数 | BPF と Lean の判定 |
| --- | --- |
| 26 | 498 バイトでヘッダーを読み終えるので受理。ペイロードが 512 バイト目より後に続いても受理 |
| 27 | TCP ヘッダーの末尾まで 514 バイト必要なので拒否 |
| 30 | SRv6 ヘッダーの末尾まで 542 バイト必要なので拒否 |

読み取り上限のないホストでは、同じ 27 セグメントの例を受理します。

#### 既知の verifier corner case

型が OK で Compile も成功するのに、カーネルの verifier が拒否しうる形と、codegen の対処は次のとおりです。

- トップレベルの where が定数 false に評価されるフィルタ (`where false` など) では、Gen はレイヤチェーンを省き、常に拒否する最小プログラム (R2=0 → filter_result) を返します。判定は `codegen.go::isConstantFalseCondition` にあります。この省略が無いと、`where false` が accept テールを飛び越え、チェーンの境界チェックが残した状態が使われないまま残ります。verifier の liveness 検査はそのプログラムを reject します。

</div>
