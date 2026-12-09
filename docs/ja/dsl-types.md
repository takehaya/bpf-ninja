# Kunai DSL の型と演算の規則を引く

DSL filter 式の型、リテラル、暗黙変換、演算、値域チェック、型エラー、実装範囲を定める言語仕様です。本ドキュメントは仕様、すなわち resolver / codegen が実装すべきルール集であり、現実装の挙動描写ではありません。どこまで現 codegen が対応するかという実装ステージングは §9 を参照してください。

`dsl-grammar.md` が parser の受理する表記である具象構文を、本書が型と演算の規則を、[`dsl-semantics.md`](./dsl-semantics.md) が抽象構文、型付け規則、操作的意味論を扱います。関係は概ね EBNF (concrete) → AST (abstract syntax) → 型付け規則 → 操作的意味論という対応です。コンパイラの実装は `dsl-internals.md` に、vocab の書き方は `dsl-vocab-authoring.md` にあります。節の番号は 2 つの文書で通しで、§11 以降は `dsl-semantics.md` にあります。

## 目次

### Part I. 型システム (実装済)

1. [はじめに](#1-はじめに)
2. [表記規約](#2-表記規約)
3. [型 τ](#3-型-τ)
4. [リテラル](#4-リテラル)
5. [暗黙変換と widening](#5-暗黙変換と-widening)
6. [演算](#6-演算)
7. [値域チェック (fit check)](#7-値域チェック-fit-check)
8. [型エラー一覧](#8-型エラー一覧)
9. [実装ステージング](#9-実装ステージング)
10. [関連ドキュメント](#10-関連ドキュメント)

### Part II. 形式仕様 (構文論 + 操作的意味論)

Part II は [`dsl-semantics.md`](./dsl-semantics.md) にあります。

11. [抽象構文](./dsl-semantics.md#11-抽象構文)
12. [型付け規則 (Typing Judgments)](./dsl-semantics.md#12-型付け規則-typing-judgments)
13. [操作的意味論 (Operational Semantics)](./dsl-semantics.md#13-操作的意味論-operational-semantics)
14. [p4lite parser machine の意味論](./dsl-semantics.md#14-p4lite-parser-machine-の意味論)
15. [実装との対応 (Soundness sketch)](./dsl-semantics.md#15-実装との対応-soundness-sketch)

## 1. はじめに

### 1.1 動機

DSL は parser / resolver / codegen の 3 段で構成されますが、resolver は従来、フィールドが declare 済みか、dispatch が解決可能かといった構造的検査しか行っておらず、値の型と幅に関する検査には次のような穴がありました。

- bracket predicate `[dport == 99999]` には fit check があり、16bit field に収まらない 99999 を reject していました。
- where 算術 `tcp.dport > 99999` は未検査で、暗黙ゼロ拡張で通っていました。
- `tcp.dport == ipv4.ttl` (16bit vs 8bit) のような異幅 cmp が無警告で通っていました。
- `gtp.opt.exists + 1` のような kind 違反が arith に紛れ込む余地がありました。

本書はこの穴を塞ぐため、全 expression に明示的な型と coercion ルールを与えます。実装は resolver で `static reject` を発火させる形です。

### 1.2 スコープ

- 対象は DSL filter 式の全構造で、layer chain / predicate / where / capture を含みます。
- p4lite vocab 言語 (`.p4` ファイル) は別 type 系のため対象外です。本書は vocab で declare された field の bit 幅を入力として使います。
- reduction や packet 上の評価規則といった操作的意味論は、[`dsl-semantics.md`](./dsl-semantics.md) の §13 と §14 で形式化しています。

### 1.3 目的の優先順位

1. 誤用を早期に検出します。typo / 異幅混在 / kind 違反を resolver で reject します。
2. 直感を保存します。tcpdump 風の式 (`tcp.dport == 443`) は今までどおり通ります。
3. uniform な拡張性を保ちます。IPv4 / IPv6 / MAC を別 kind ではなく `Int<N>` に吸収して構造を単純化します。

## 2. 表記規約

| 記号 | 意味 |
|---|---|
| `e : τ` | 式 e は型 τ を持つ |
| `Γ ⊢ e : τ` | 環境 Γ (vocab + label table) のもとで e の型は τ |
| `τ₁ ⊓ τ₂` | 2 つの型の greatest common type (widening 結果) |
| `v ⤳ Int<N>` | 値 v が Int<N> に narrow される (fit check 付) |
| `Int<N>` | N bit unsigned integer 型 (1 ≤ N ≤ 128) |
| `2ⁿ` | 2 の n 乗 |

EBNF は `dsl-grammar.md` の表記をそのまま流用します。

## 3. 型 τ

### 3.1 型の集合

```
τ ::= Int<N>          N ∈ {1, 2, ..., 128}
    | CIDR4
    | CIDR6
    | Bool
    | Action
```

各型の役割は次のとおりです。

| 型 | 役割 | 由来 |
|---|---|---|
| `Int<N>` | 整数値全般 (フィールド値、リテラル narrow 後、算術結果) | vocab の `bit<N>` field 宣言 |
| `CIDR4` | IPv4 subnet (range として使用) | リテラル `<addr>/<prefix>` (AF=4) |
| `CIDR6` | IPv6 subnet | 同 (AF=6) |
| `Bool` | 真偽値 | cmp 結果 / `<aux>.exists` / `<layer>.options.valid` / quantifier 結果 / Bool literal |
| `Action` | XDP action 等の symbolic 値 | `XDP_DROP` 等の literal |

### 3.2 IPv4 / IPv6 / MAC は型ではなく shaped Int<N>

IPv4 / IPv6 / MAC は独立した型ではなく、Int<N> の特定 width として扱います。

| 概念 | 型 |
|---|---|
| IPv4 アドレス値 | `Int<32>` |
| IPv6 アドレス値 | `Int<128>` |
| MAC アドレス値 | `Int<48>` |

リテラル parser は `ValIPv4` / `ValIPv6` / `ValMAC` を識別しますが、型システム上は単なる Int<N> です。識別情報はエラーメッセージなどの診断用途にのみ使います。

これにより次の利点があります。

- Int<32> 同士なので、`ipv4.dst < 10.0.0.10` のような ordered cmp が自然に書けます。
- MAC も Int<48> として、整数と同じ型規則に従います。ただし 6 byte の field を整数として読む codegen はまだありません。`where` に書けるのは MAC リテラルとの `==` / `!=` で、算術や別の field との比較は `ErrNotImplemented` になります (§8.8)。
- IPv4 とは Int<32> である、MAC とは Int<48> であると説明し直せて、type 系の sort 数が減ります。

### 3.3 Subtyping

subtype 関係は持ちません。`Int<8> ⊑ Int<16>` のような暗黙ワイドニングは subtype ではなく、§5 の explicit な widening 演算として表現します。これにより次の効果があります。

- 異幅 cmp が暗黙に通る事故を意図的な widening に置き換えます。
- subtype 探索が要らないため、型推論が単純になります。
- 将来 `(bit<32>) tcp.dport` のような explicit cast 構文を入れる余地を残します。

### 3.4 Bit-slice

field の特定 bit 範囲は、次の bit-slice 構文で取り出します。

```
field[lo:hi]                    ; half-open bit range, lo inclusive / hi exclusive
                                ; bit 0 = network-order MSB (IETF 規約)
                                ; result type = Int<hi - lo>
```

例を示します。

| 式 | 結果型 | 意味 |
|---|---|---|
| `ipv6.src[0:32]` | `Int<32>` | IPv6 アドレスの先頭 4 octets (= `/32` prefix を数値化) |
| `ipv6.src[96:128]` | `Int<32>` | 末尾 4 octets (IPv6 → IPv4 互換アドレス検査などに) |
| `ipv6.src[64:128]` | `Int<64>` | 下位半分 (subnet identifier + interface ID) |
| `ipv4.dst[0:8]` | `Int<8>` | IPv4 アドレスの最上位 octet (Class A の network 番号など) |
| `ipv6.traffic_class[0:6]` | `Int<6>` | IPv6 の DSCP。traffic_class は header の bit 4 から始まるので、header の bit 4..10 を読む |

結果幅と用途のマトリクス (§9.1) は次のとおりです。

| 範囲 | cmp (`==`/`!=`) | arith binop / bitwise | non-aligned 端点 |
|---|---|---|---|
| `≤ 64` | ✅ single LDX | ✅ single register | ✅ codegen で `pow2 ≥ cover` LDX → bswap → shift+mask。9 byte にまたがる slice は先頭 8 byte と 9 byte 目を別に load して合成。byte の境界から始まらない field の slice も、header 上の bit 範囲を覆う窓で読む (`traffic_class[0:6]` は bit 4..10 なので 2 byte)。slice しない field も、bit が 9 byte にまたがるとき (bit 1 から始まる 64 bit の field など) は `[0:幅]` の slice と同じく読む |
| `(64, 128)` | ✅ 両辺が同じ幅の slice のとき、resolver が LDX-aligned chunks の AND/OR-chain に desugar する (例: `[0:96]` → `[0:64]` AND `[64:96]`)。定数や幅の違う operand とは比べられない | ❌ single register に乗らないため未対応 | ❌ byte-aligned 端点必須 |
| `= 128` | ✅ 128 bit の field の `[0:128]` は field そのものと同じに扱い、定数、`int<128>`、field との比較や大小比較もできる | ✅ field と同じ 128 bit の `+` / `-` | 該当しない |

`!=` の chain は OR で、`==` は AND でつなぎます。endpoint が 64bit 境界を跨ぐ場合は両端が byte-aligned であることが要件で、sub-byte 跨ぎ + 64+ bit は scope 外です。

型ルールは次のとおりです。

```
[T-FieldSlice]
Γ ⊢ field(f) : Int<W>     0 ≤ lo < hi ≤ W
─────────────────────────────────────────
Γ ⊢ field(f)[lo:hi] : Int<hi - lo>
```

意味論は次のとおりです。

```
⟨field(f)[lo:hi], σ⟩ ⇓_P n
  where n = (load(f, σ, P) の bit lo..hi-1 を host order で連結した値)
```

bracket predicate と where 算術の双方で使用できます。

```
eth/ipv6[src[0:32]==0x20010db8]/tcp                        # bracket
where ipv6.src[64:128] == ipv6.dst[64:128]                  # where-arith
where (ipv6.src[0:32] & 0xff000000) != 0                    # arith / bitwise と組合せ
```

実装は `lexer/lexer.go` の TokColon、`parser/predicate.go::tryParseIndexExpr` の slice 分岐、`resolve/typing.go::detachTrailingSlice` + `attachSlice`、`codegen/codegen.go::applySliceToOffset` です。

## 4. リテラル

### 4.1 整数リテラル

| 表記 | 例 |
|---|---|
| 10進 | `443`, `1024` |
| 16進 (`0x` prefix) | `0xff`, `0xc0a80101` |
| 負数 (`-` prefix) | `-1`, `-128` |

parser-time の値域は `[-2⁶³, 2⁶⁴)` です。これを超える数値リテラルは parser でエラーになります。`Int<128>` 文脈 (`ipv6.src` など) でも同じです。

2⁶⁴ 以上の値は型付きリテラル `int<128>(n)` で書きます (D-038)。`n` は 10 進の `[0, 2¹²⁸)` で、空白を挟まずに書きます。

```
eth/ipv6/tcp where ipv6.src + int<128>(18446744073709551616) == ipv6.dst   # 2⁶⁴ を足す
eth/ipv6/tcp where ipv6.dst - ipv6.src == int<128>(1)                      # 小さい値も書ける
```

`int<128>(n)` は文脈から幅を取らず、常に `Int<128>` です。そのため、それを含む算術は 128 bit で計算され (§13.9、`+` `-` のみ)、`tcp.dport - int<128>(100)` は 2¹²⁸ を法として折り返します (64 bit ではない)。書けるのは where 式の中だけで、bracket predicate の値には書けません (`ipv6[src == …]` は IPv6 リテラルか CIDR で書きます)。

`-1` のような負数は、2's complement で文脈型 `Int<N>` に narrow されます。たとえば `Int<16>` 文脈では `-1` ⤳ `0xffff` となります。

### 4.2 IPv4 リテラル

```
ipv4 := octet '.' octet '.' octet '.' octet
octet := 0..255
```

例: `10.0.0.1`, `192.168.1.1`

parser-time 制約は次のとおりです。

- 各 octet が 0..255 の範囲内である必要があります。
- `010.0.0.1` のような zero-prefix octet は reject します。
- `10.0.0.1.` のような trailing dot は reject します。

型は `Int<32>` です。詳細は §3.2 を参照してください。

### 4.3 IPv6 リテラル

RFC 4291 形式に準拠します。

```
ipv6 := full-form | shortened-form | ipv4-mapped-form
```

例: `fe80::1`, `2001:db8::1`, `::ffff:1.2.3.4`

parser-time 制約は次のとおりです。

- RFC 4291 に準拠します。
- zone id (`%eth0`) は packet bytes に乗らないため拒否します。
- bracket form (`[fe80::1]`) は URL 表記との混同を避けるため拒否します。

型は `Int<128>` です。

### 4.4 MAC リテラル

```
mac := octet ':' octet ':' octet ':' octet ':' octet ':' octet   (hex)
```

例: `aa:bb:cc:dd:ee:ff`, `AA:BB:CC:DD:EE:FF`

parser-time 制約は次のとおりです。

- colon 区切り 6 octet のみを受理します。
- 大文字小文字はどちらも許容します。
- dash 区切り (`aa-bb-..`) と Cisco dot 形式 (`aabb.ccdd.eeff`) は拒否します。この決定は確定です。

型は `Int<48>` です。

### 4.4.1 MAC 表記の単一化に関する決定事項

実用上、MAC アドレスには 3 つの慣習表記が流通しています。IEEE / ifconfig / ip-link で使われる colon (`aa:bb:cc:dd:ee:ff`)、Windows や一部 syslog で使われる dash (`aa-bb-cc-dd-ee-ff`)、Cisco IOS で使われる Cisco dot (`aabb.ccdd.eeff`) です。本書はこのうち colon のみを受理します。理由は次のとおりです。

1. lexer の値モード曖昧性を回避するためです。Cisco dot 形式は `aabb.ccdd.eeff` のように `.` を区切り文字に使います。一方、IPv4 リテラルも `.` 区切り (`10.0.0.1`) です。同一トークン内で `.` を 2 用途に分けると、classifier が `aabb.ccdd.eeff` と `10.0.0.1.5` (= 5 oct なので即 reject されますが、先読みコストが要ります) を区別できず、正規表現ベースで解いてもエッジケースが残ります。
2. dash 形式は構造的に value-byte を使うためです。§4.1 のとおり、`-` は値モードで負数 literal の prefix として既に役割を持ちます。`-aa-bb-..` のような頭から `-` で始まる token を MAC として扱おうとすると、負数判定と衝突します。
3. canonical form を統一するためです。1 つの形式に絞ることで、filter 文字列を比較・キャッシュ・diff する処理が単純化されます。
4. 必要なら IDE / wrapper レイヤで変換できるためです。dash / dot 表記を colon に正規化するのは 1 行の置換なので、library 利用者の責務として外側に出します。

このため §4.4 の reject は最終決定であり、follow-up として再検討する予定はありません。

### 4.5 CIDR リテラル

```
cidr4 := ipv4 '/' prefix4   (prefix4: 0..32)
cidr6 := ipv6 '/' prefix6   (prefix6: 0..128)
```

例: `10.0.0.0/24`, `fe80::/64`

parser-time 制約は次のとおりです。

- prefix は AF ごとの範囲内 (`/0`〜`/32` または `/0`〜`/128`) に収まる必要があります。
- host bits 非ゼロは reject します。たとえば `10.0.0.5/24` は reject し、`10.0.0.0/24` を要求します。
  - エラーメッセージでは `network would be 10.0.0.0/24` + `(suggestion: 10.0.0.5/32 for the single host)` のように誘導します。
- 全アドレスに match する `/0` と、host match の `/32` / `/128` は許容します。

型は `CIDR4` / `CIDR6` です。

### 4.6 Bool リテラル

```
bool-lit := 'true' | 'false'
```

型は `Bool` です。

constant folding が可能で、`where true` ≡ `where` 省略、`where false` ≡ 全 reject が成り立ちます。

### 4.7 Action リテラル

upper-case ident で、次の形式です。

```
action-lit := upper-case-ident
```

例: `XDP_DROP`, `XDP_PASS`, `XDP_TX`, `XDP_REDIRECT`, `XDP_ABORTED`

resolver-time 制約は次のとおりです。

- `caps.Lang.Action` map に登録された ident のみ valid です。
- `XDP_FOO` のような登録外 ident は resolver で reject します。

型は `Action` です。

## 5. 暗黙変換と widening

リテラルや異幅整数の比較・演算で発火する暗黙変換ルールを定義します。

### 5.1 リテラルの principal-typing

整数リテラル `v` は parse 直後には型を持たない値として扱います。利用文脈で必要な型が決まったときに、その型に narrow されます。この narrow が値域チェックに相当します。

具体的には次のとおりです。

| 文脈 | narrow 先 | 動作 |
|---|---|---|
| `Int<N>` field との cmp | `Int<N>` | `v` を Int<N> に narrow、fit check (§7) |
| `Int<N>` field との arith | `Int<N>` | 同上 |
| Bool 文脈 (`where v`) | `Bool` | `v != 0` として coerce (§5.4) |
| 単独 `where v` (literal-Bool fold) | `Bool` | `true` / `false` に fold |

`int<128>(n)` は例外で、parse 直後から `Int<128>` です (§4.1)。

注意点として、`UInt` のような専用型を spec 上は導入しません。リテラルは値であって型ではない、と扱います。これは Go の untyped constant に近い設計です。

### 5.2 整数 widening (`Int<N>` × `Int<M>`)

cmp / arith の二項演算で異幅整数が出会ったときは、次のようになります。

```
Int<N> ⊓ Int<M> = Int<max(N, M)>           (zero-extension で短い方を拡張)
```

例を示します。

- `tcp.dport (Int<16>) == ipv4.ttl (Int<8>)` → 両者を `Int<16>` に lift して比較します。上位バイトには 0 が入ります。
- `ipv4.dst (Int<32>) < 0x0a000100 (literal)` → literal を `Int<32>` に narrow し、ordered cmp を `Int<32>` で行います。
- `ipv6.src (Int<128>) == ipv4.dst (Int<32>)` → Int<32> を zero-extend して `Int<128>` に lift します。

DSL の整数はすべて unsigned のため、符号拡張は行いません。

### 5.3 widening の適用範囲

widening は比較演算の両 operand、および算術演算の operand 同士で発火します。算術の結果型は §6.1 のとおり `Int<max(N, M)>` です。

### 5.4 `Int<N>` → `Bool` coercion (Bool 文脈)

Bool が要求される文脈で `Int<N>` 値が現れたときは、C 風の non-zero check として次のように coerce します。

```
v ∈ Int<N> → (v != 0) ∈ Bool         (Bool 要求文脈で発火)
```

Bool 要求文脈は次のとおりです。

- `where atom` (`where mpls.s`)
- `not` の operand (`not mpls.s`)
- `and` / `or` の operand (`mpls.s and ipv4.ttl`)
- `any(...)` / `all(...)` の inner expression
- `Bool == Bool` / `Bool != Bool` の operand (片方が Bool のとき他方も Bool に coerce)

例を示します。

| 式 | 解釈 |
|---|---|
| `where mpls.s` | `mpls.s != 0` (Int<1> → Bool) |
| `where ipv4.ttl` | `ipv4.ttl != 0` (実質 always true、tautology だが型 OK) |
| `where tcp.dport - 80` | `(tcp.dport - 80) != 0` ≡ `tcp.dport != 80` |
| `where 0` | `false` (literal-Bool fold) |
| `where 1` | `true` (literal-Bool fold) |

逆方向 (Bool → Int) の coercion は行いません。`true + 1` のような書き方は型エラーです。

### 5.5 明示 cast 構文

導入しません。follow-up F2 (§9.4) として登録済みで、将来的に必要になったら検討します。

## 6. 演算

### 6.1 算術演算 (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `<<`, `>>`)

operand 制約は次のとおりです。

- リテラル narrow を含め、両 operand とも `Int<N>` である必要があります。
- `Bool`, `Action`, `CIDR4`, `CIDR6` は禁止で、型エラーになります。

結果型は `Int<max(N, M)>` です。この幅はリテラルの fit check (§7.3) に使うだけで、値はこの幅では巻き戻りません。64 bit までの算術は operand の宣言幅にかかわらず 64 bit で計算し、巻き戻るのは 2^64 を超えたときだけです。64 bit を超える field を含む `+` `-` は 2^128 で巻き戻ります (§13.9)。

concrete syntax の binding 強さを表す precedence は次のとおりです。

| precedence | 演算子 |
|---|---|
| 高 | `*` `/` `%` `&` `<<` `>>` (mul-class) |
| 低 | `+` `-` `\|` `^` (add-class) |

bitwise op は通常の C と同様に `&` を mul-class、`|`/`^` を add-class に置きます。これにより `tcp.flags & 0x12 == 0x12` は `(tcp.flags & 0x12) == 0x12` と読まれます。

例を示します。

| 式 | 結果型 | 値 (例) |
|---|---|---|
| `tcp.dport + 1` | `Int<16>` | dport=65535 のとき結果 65536 (巻き戻らない) |
| `tcp.dport + ipv4.ttl` | `Int<16>` (widen) | |
| `ipv6.src + 1` | `Int<128>` mod 2¹²⁸ | 64 bit 超は `+` `-` のみ (§13.9) |
| `ipv4.total_length - 20` | `Int<16>` | total=10 のとき結果 2⁶⁴ − 10 (64 bit で巻き戻る) |
| `tcp.window * 2` | `Int<16>` | window=65535 のとき結果 131070 (巻き戻らない) |
| `tcp.flags & 0x12` | `Int<9>` (TCP flags は 9 bit) | bitwise AND |
| `tcp.dport >> 4` | `Int<16>` | logical right shift |

比較相手のリテラルは宣言幅で fit check されます。`tcp.dport + 1 == 65536` は 65536 が `Int<16>` に収まらないので型エラーです。宣言幅を超えた値は `tcp.dport + 1 > 65535` のように順序比較で調べます。

static な `/0` `%0` は、RHS が literal `0` のとき resolver で reject します。

runtime の 0 除算は BPF の既定に合わせます。`/` は 0 を返し、`%` は被除数をそのまま返します (§13.9)。TTL=0 のとき、`tcp.dport / ipv4.ttl` は 0、`tcp.dport % ipv4.ttl` は `tcp.dport` の値になります。

shift 量について、`<<` / `>>` の RHS は `[0, 64)` 以内の static literal を推奨します。範囲外は静的 reject にはせず、BPF 定義の masked shift 挙動に従います。

### 6.2 比較演算 (`==`, `!=`, `<`, `≤`, `>`, `≥`)

#### Typing matrix

| LHS | RHS | `==` `!=` | `<` `≤` `>` `≥` |
|---|---|---|---|
| `Int<N>` | `Int<M>` | ✅ widen to `Int<max(N,M)>` (codegen ≤128。bracket は dual-LDX、where-arith は F3 ordered + F4 eq/ne) | ✅ 同左 |
| `Int<N>` | literal `v` | ✅ `v ⤳ Int<N>` (fit check, codegen ≤128) | ✅ 同左 |
| literal `v` | `Int<N>` | ✅ 対称 | ✅ 対称 |
| literal `v` | literal `w` | ✅ コンパイル時 fold | ✅ 同左 |
| `Int<32>` | `CIDR4` | ✅ subnet membership | ❌ |
| `Int<128>` | `CIDR6` | ✅ subnet membership | ❌ |
| `Int<N>` (N≠32, ≠128) | `CIDR4` / `CIDR6` | ❌ width mismatch | ❌ |
| `action` | `Action` literal | `==` だけ ✅ (`!=` は parse エラー) | ❌ |
| `Action` literal | `action` | ❌ parse エラー (`action` は左辺にだけ書ける) | ❌ |
| `Bool` | `Bool` | ✅ iff / xor | ❌ |
| `CIDR4/6` | `CIDR4/6` | ❌ | ❌ |
| 異 kind (`Int<32>` × `CIDR6`、`Int<N>` × `Action` 等) | | ❌ | ❌ |

#### LHS / RHS 対称性

`action` を除く比較演算は operand を入れ替えても等価です。例を示します。

- `tcp.dport == 443` ≡ `443 == tcp.dport`
- `ipv4.dst == 10.0.0.0/24` ≡ `10.0.0.0/24 == ipv4.dst`
- `tcp.dport < 1024` ≡ `1024 > tcp.dport` のように、ordered cmp は op を反転します。

parser は LHS / RHS どちらにも literal を許容します。

`action` の比較だけは `action == NAME` の形に限ります。`action != NAME` と `NAME == action` は parse エラーです。一致しないことを条件にするときは `not (action == NAME)` と書きます。

### 6.3 論理演算 (`not`, `and`, `or`)

operand は `Bool` のみです。Int<N> → Bool の coercion 経由で Int<N> が出てくることは許容されます。

```
not  : Bool → Bool
and  : Bool × Bool → Bool
or   : Bool × Bool → Bool
```

短絡評価があります。and は左が false のとき右をスキップし、or は左が true のとき右をスキップします。

### 6.4 CIDR membership

```
== : Int<32> × CIDR4 → Bool       (Int<32> ∈ CIDR4)
== : Int<128> × CIDR6 → Bool      (Int<128> ∈ CIDR6)
!= : 同上の否定
```

§6.2 のとおり、ordered cmp は不可です。CIDR の境界相対比較は `Int<N>` の `<` `>` で次のように書きます。

- range の境界を明示して `ipv4.dst >= 10.0.0.0 and ipv4.dst <= 10.0.0.255` と書きます。

### 6.5 quantifier (`any`, `all`)

```
any : Bool → Bool         (∃ over aux header stack)
all : Bool → Bool         (∀ over aux header stack)
```

inner expression は stack reference を 1 つだけ含む Bool 式です。stack reference の数が 0 または 2 以上の場合は parser-time error になります。

空 stack の場合は次のようになります。
- `any({}) = false`
- `all({}) = true`

詳細は `dsl-grammar.md §1.4` を参照してください。

## 7. 値域チェック (fit check)

### 7.1 概要

リテラル narrow が起きるすべての場面で、値が target 幅に収まるか確認します。

### 7.2 fit check が発火する場面

| 場面 | 例 |
|---|---|
| Bracket predicate | `tcp[dport == 443]` |
| Where literal cmp | `tcp.dport == 443` |
| Where arith cmp | `tcp.dport + 1 > 1000` |
| Arith binop operand | `tcp.dport + 99999` |
| 対称形 (LHS literal) | `443 == tcp.dport` |
| Bool 文脈の literal | `where 0` (= `false`) |

### 7.3 fit の判定基準

`Int<N>` への narrow は、値域 `[-2^(N-1), 2^N)` に収まる必要があります。

- 非負側の上限は `2^N` (= unsigned max + 1) です。
- 負側の下限は `-2^(N-1)` (= signed min) です。

つまり `-1` は全 bit が 1 の値として任意の N で許容されます。`-129` は signed range `[-128, 256)` から外れるため `Int<8>` には収まりませんが、`Int<9>` 以上なら許容されます。

例を示します。

| literal | target | 結果 |
|---|---|---|
| `443` | `Int<16>` | ✅ (443 < 65536) |
| `99999` | `Int<16>` | ❌ (99999 ≥ 65536) |
| `-1` | `Int<8>` | ✅ (`-1 ⤳ 0xff`) |
| `-129` | `Int<8>` | ❌ (`-129 < -128`) |
| `-129` | `Int<16>` | ✅ (`-129 ⤳ 0xff7f`) |

### 7.4 階層 (parse-time / resolve-time)

| Check | タイミング | 場所 |
|---|---|---|
| 整数 literal 値域 (`[-2⁶³, 2⁶⁴)`) | parse-time | lexer / parser |
| IPv4 octet 0..255 | parse-time | parser |
| MAC octet 数 / 形式 | parse-time | parser |
| IPv6 RFC 4291 形式 | parse-time | parser |
| CIDR prefix 範囲 / host bits ゼロ | parse-time | parser |
| `Int<N>` への narrow fit | resolve-time | resolver typing pass |
| width-shape mismatch (kind 違反) | resolve-time | resolver typing pass |
| Action ident keyset 登録 | resolve-time | resolver |

### 7.5 width-shape mismatch (kind 違反)

literal の暗黙幅と field の幅が異なるときに reject します。

| 例 | 結果 |
|---|---|
| `tcp.dport == 10.0.0.1` | ❌ IPv4 literal は Int<32>、tcp.dport は Int<16> → width mismatch |
| `ipv4.dst == fe80::1` | ❌ IPv6 literal は Int<128>、ipv4.dst は Int<32> → width mismatch |
| `tcp.dport == aa:bb:cc:dd:ee:ff` | ❌ MAC literal は Int<48>、tcp.dport は Int<16> → width mismatch |
| `ipv4.dst == fe80::/64` | ❌ CIDR6 (Int<128> 用)、ipv4.dst は Int<32> → AF mismatch |
| `tcp.dport == XDP_DROP` | ❌ Action と Int<16> → kind mismatch |
| `ipv6.dst[64:128] == fc00::2` | ❌ IPv6 literal は Int<128>、slice 後の ipv6.dst[64:128] は Int<64> → width mismatch |
| `ipv6.dst[96:128] == 10.0.0.1` | ✅ slice 後の幅 Int<32> が IPv4 literal と一致する |

field の幅は §3.4 の slice を適用した後の幅 (T-FieldSlice) です。bracket predicate の `==` と `in [...]` の各要素も同じ規則で、`ipv6[dst[64:128] == fc00::2]` は reject、`ipv6[dst[96:128] == 10.0.0.1]` は通ります。

補足すると、§3.2 で IP/MAC を Int<N> に吸収したので同幅であれば OK とも書けますが、リテラル parser が識別している kind 情報 (IPv4 / IPv6 / MAC) を使って、`IPv4 literal cannot be compared with bit<16> field tcp.dport (IPv4 requires bit<32>)` のようなより親切なエラーメッセージを出します。

## 8. 型エラー一覧

resolver / parser が出すエラーメッセージのカタログです。すべて `<position> ` プレフィックス付きで、末尾ピリオドはありません。

### 8.1 fit check 系

実装の helper (`resolve/typing_errors.go`) と一致します。`resolve/typing_errors_test.go` で drift を検知します。

```
value 99999 does not fit in 16-bit field tcp.dport                       # bracket / where literal cmp (errFitInField)
value 99999 does not fit in bit<16> (in arithmetic context)              # where 算術 (errFitInArith)
integer literal 99999999999999999999999 exceeds the supported range [-2^63, 2^64)   # parser-level
```

### 8.2 width / shape mismatch

```
IPv4 address literal needs a bit<32> field; tcp.dport is bit<16>         # errLiteralFieldShape
IPv6 address literal needs a bit<128> field; ipv4.dst is bit<32>
MAC address literal needs a bit<48> field; tcp.dport is bit<16>
IPv4 CIDR literal needs a bit<32> field; tcp.dport is bit<16>
IPv6 CIDR literal needs a bit<128> field; ipv4.dst is bit<32>
IPv6 address literal needs a bit<128> field; ipv6.dst[64:128] is bit<64>   # slice 後の幅と比べる
```

### 8.3 operator 適用エラー

```
ordered comparison < not allowed for Bool (Bool supports only == and !=)                                 # parser & resolver
ordered comparison < not allowed for CIDR (CIDR supports only == and !=)                                 # resolver (errOrderedNotAllowed)
ordered comparison < not allowed for address (address supports only == and !=)                           # resolver (where 句の network literal。bracket では address literal の順序比較を許す)
```

parser は LHS-literal / Bool 経路で早期に reject し、resolver は IR boundary で defense in depth として再 reject します。

### 8.4 coercion / kind mismatch

Spec 上は禁止ですが、現 parser/AST が Bool/Action/CIDR を arith node の operand に出せない構造のため、明示エラーは発生しません。D8 一元化 (`resolve/typing.go`) で operand-kind の resolver-side reject 自体は実装しましたが、parser/AST 構造上 unreachable な経路なので catalog には行が立ちません。

### 8.5 CIDR 専用

```
CIDR "10.0.0.5/24" has host bits set; network would be 10.0.0.0/24 (suggestion: 10.0.0.0/24 for the subnet, or 10.0.0.5/32 for the single host)   # lexer
CIDR "10.0.0.0/33": invalid CIDR address: ...                                         # net.ParseCIDR 由来
```

### 8.6 Action 専用

```
unknown action "XDP_FOO" (host accepts 5 symbols)                                     # errUnknownActionLiteral
action can only be compared with a symbolic action literal; got integer 1
```

### 8.7 division / modulo

```
division by zero                                                                       # errStaticDivZero
modulo by zero
```

### 8.7a overflow / underflow 疑い (F1: opt-in `StrictArithLint`)

`resolve.Options.StrictArithLint` を有効にすると、保守的に検出した overflow / underflow パターンを resolver が型エラーとして次のように reject します。この option を渡せるのは `resolve.ResolveWithOptions` を直接呼ぶコードだけです。`kunai.Compile` と CLI には有効にする手段がありません。

```
arith + on two field operands likely overflows the result width (StrictArithLint); cast or rewrite to make the wrap intent explicit    # errArithOverflowSuspect
arith - on two field operands (LHS bit<16>, RHS bit<16>) likely underflows: RHS is at least as wide as LHS (StrictArithLint)           # errArithUnderflowSuspect
```

検出パターンは false-positive を避けるため保守的で、次のとおりです。
- `field + field` / `field * field` (両 operand が field の加算と乗算)
- `field - field` で RHS の field 幅が LHS の field 幅以上のパターン

`field + const` などの一般パターンは pass します。

### 8.8 codegen 未実装 (resolver は OK、codegen で reject)

`ErrNotImplemented` の wrapped reason として現れます。たとえば `ipv6.dst[0:72] + 1 == 1` のように 65 bit から 127 bit の slice を算術に使うと、メッセージに未配線の理由が書かれます。128 bit の field 全体を指す `[0:128]` は field と同じなので、未実装には当たりません。

```
eth/ipv6/tcp where ipv6.dst[0:72] + 1 == 1          # ErrNotImplemented
eth/ipv6/tcp where ipv6.src[0:96] + ipv6.dst == 1   # ErrNotImplemented
eth/ipv6/tcp where ipv6.src[0:128] + 1 == 1         # compile できる
eth/ipv6/tcp where ipv6.src[0:128] == 1             # compile できる
eth/ipv6[traffic_class[0:6] == 46]/tcp              # compile できる
eth/ipv4/udp/geneve[ovn.ingress_port == 7]          # compile できる
```

3 byte と 6 byte の field を整数として読む形も未実装です。6 byte の MAC は、MAC リテラルとの比較なら書けます。`where` では `==` / `!=`、bracket では順序比較も使えます。MAC の算術と、整数リテラルや別の field との比較は `where` に書けません。3 byte の field (`vxlan.vni`、`geneve.vni`、`nsh.spi`) は bracket でも `where` でもそのままは読めないので、field 全体を指す bit-slice で書きます。

```
eth where eth.src + 1 == eth.dst                    # ErrNotImplemented
eth where eth.src == eth.dst                        # ErrNotImplemented
eth where eth.src == aa:bb:cc:dd:ee:ff              # compile できる
eth[src < aa:bb:cc:dd:ee:ff]                        # compile できる
eth/ipv4/udp/vxlan[vni == 100]                      # ErrNotImplemented
eth/ipv4/udp/vxlan[vni[0:24] == 100]                # compile できる
eth/ipv4/udp/vxlan where vxlan.vni[0:24] == 100     # compile できる
```

bracket predicate の整数リテラルは 64 bit まで比べられます。`tcp[seq > 0x80000000]` や、byte を入れ替えると 2^31 以上になる `tcp[seq == 128]` では、定数を register に置いて比べます。

## 9. 実装ステージング

### 9.1 codegen サポート範囲

型システムは uniform に書かれていますが、codegen の実装は次のように段階的に展開します。

| 操作 | N ≤ 64 | 64 < N ≤ 128 |
|---|---|---|
| `==`, `!=` | ✅ 既存 (single load) | ✅ 既存 (dual load。IPv6 cmp 経路 / F4) |
| `<`, `≤`, `>`, `≥` | ✅ 既存 | ✅ bracket / where-arith 両方実装 (F3、`emitOrderedWireCmp` + `genArithCompare128` ordered branch、register-pair lex compare) |
| `+`, `-` | ✅ 既存 | ✅ where 経路で完全実装 (F4。`field op const`、`field op field` 両方、stack-bridged carry / borrow) |
| `*` | ✅ 既存 | ❌ 型エラー (D-035。F11 bit-slice で代替) |
| `/`, `%`, `&`, `\|`, `^`, `<<`, `>>` | ✅ 既存 | ❌ 型エラー (D-035。bit slice か CIDR literal で書く) |
| bit-slice `field[lo:hi]` | ✅ 任意 bit 範囲 (single LDX + bswap + shift+mask、9 byte にまたがるときは 2 回の LDX、F11/F13) | ✅ byte-aligned 端点に限り cmp 可 (F12 で resolver desugar) |

表の ❌ は型エラー (resolver が拒否) です。型としては well-typed でも codegen が配線していない形 (65〜127 bit の slice) は `ErrNotImplemented` を返します。aux field の `Int<128>` 算術 (`srv6.segments[i].addr`) は primary field と同じに扱います。64 bit 以下の部分式 (幅の狭い field、64 bit までの slice、`tcp.dport * 2`) は 64 bit で計算され、zero-extend されて 128 bit の operand に加わります (`ipv6.src + tcp.dport`)。

Literal narrow (§4.1 / §7.3) について、負数を 2's complement で uint64 化したものを含む整数リテラルは、codegen の最終 emit 直前に対象 field の幅 N でマスクされます。`tcp.dport == -1` ⇒ 比較 immediate = `0xffff` (Int<16> narrow) となります。比較に使うのは、こうして得た field 幅の bit パターンです。int32 の immediate に収まる値は immediate で、収まらない値は register に置いて比べます。実装は bracket predicate 用 (`codegen/predicate.go::emitIntPredicate`) と where arith cmp 用 (`codegen/where.go::genArithWithBits`、target bits は両 operand の field 最大幅から計算) の 2 箇所です。 二項演算の operand になっているリテラルは、比較全体の幅ではなく隣の operand の幅で fit-check され、その幅に narrow されます (隣もリテラルだけなら 64 bit、D-009)。`ipv4.ttl + 300 == tcp.dport` は 300 が `Int<8>` に収まらないので型エラー、`tcp.seq == tcp.dport + -1` の `-1` は `0xffff` です。

### 9.2 段階展開の意図

- 型仕様は uniform で書くため、drift しません。
- 実装は需要に応じて codegen を追加する PR を出すだけで、型仕様は不変です。
- ユーザーには型 OK だが実装待ちであることを素直に伝えます。

### 9.3 実装履歴メモ

`feat/p4_based_dsl` ブランチで DSL コンパイラを 0 から立ち上げ、その上に本書の型システム + 形式仕様を載せました。最終的に次の 6 つの章別 commit に整理して land しました。

| commit | 章 |
|---|---|
| `1ba5b8d7` | feat(dsl): kunai DSL compiler (scaffolding through multi-protocol vocab) |
| `ca45e1a4` | feat(dsl): aux header system (gating, stacks, dynamic indices, option walk) |
| `4e997249` | refactor(dsl): vocab maintenance (self-validating dispatch + p4c interop) |
| `2fc3120d` | feat(dsl): static type system + formal spec (PR-1 ~ D8) ← 本書 Part I + Part II |
| `69e65376` | feat(dsl): F1-F13 follow-up landings ← §9.4 全 follow-up |
| `9e180f54` | chore(dsl): branch review polish (P0 nil-refs + unit tests + doc sync) |

各 commit の body には子機能の内訳とヘルパ関数名・テスト名が並ぶので、`git log --format=full feat/p4_based_dsl ^main` で章別の落とし込みを追えます。本書の D0-D10 各決定がどう実装に降りたかは `2fc3120d` および `69e65376` を参照してください。

pre-squash backup として、161 commit の細かい history を `pre-squash-backup` tag に保存しています。必要なら `git log pre-squash-backup` で個別 commit 単位の追跡が可能です。

### 9.4 follow-up 項目

本書の決定に直接由来する後続作業は次のとおりです。

| # | 項目 | 由来 |
|---|---|---|
| F1 | overflow lint mode ✅ 完了 (`resolve.Options.StrictArithLint` opt-in。`kunai.Compile` と CLI からは有効にできない)。検出パターンは保守的: `field + field` / `field * field` の overflow、`field - field` で RHS の幅が LHS 以上の underflow を error 化。`field + const` などの一般パターンは false-positive を避けるため pass | §6.1 の 64 bit 計算で宣言幅を超える式への安全網 |
| F2 | 明示 cast 構文 (`(bit<32>) tcp.dport`) ⏸ 仕様で導入しないと決定 (§5.5)。F1 の overflow ケアの代替手段が必要になったら再検討 | §5.5 |
| F3 | `Int<128>` ordered cmp の codegen ✅ bracket / where-arith 両方完了。bracket は `emitOrderedWireCmp` (IPv6 の primary と aux、IPv4、MAC の literal を chunk ごとに host order で比べる)、where-arith は `genArithCompare128` の ordered branch で同じ lex compare ロジックを共有 (high half decision + low half fall-through、`highHalfJumps` / `lowHalfMissJump` を流用) | §9.1 |
| F4 | `Int<128>` arith binop (`+`, `-`) の codegen ✅ 完了。`field == field` / `field op const == field` / `field op field == field` の全形が verifier-load 通過。旧版が `field op const` で permission denied になっていたのは emit が R6/R7 (host-callee-saved) を使い ABI 違反していたため。現在は const-relative carry detect (R5+const 後 `R5 < const` で wrap 判定、orig 保存不要) と stack-bridged の field+field shape で R6-R8 完全不使用。実装は `genArith128FieldOpConst` / `genArith128FieldOpField` で分岐 | §9.1 |
| F5 | `Int<128>` arith binop (`*`) の codegen ❌ 廃止 (= スコープから外す)。代替として bit-slice 構文 `field[lo:hi]` を導入 (下記参照)。実用上 IPv6 同士の乗算は使い道がなく、bit-slice の方が prefix/suffix 比較で広く使えるため | §9.1 |
| F11 | bit-slice `field[lo:hi]` ✅ MVP 完了。bracket predicate / where-arith 両方で使用可 | dsl-types.md §3.4 |
| F12 | bit-slice の (64, 128) 中間 width cmp ✅ 完了 (resolver で AND/OR-chain に desugar、`tryDesugarMultiLDXSliceCmp`) | F11 の延長 |
| F13 | bit-slice の non-aligned 範囲 (`[3:9]`, `[4:12]` など) ✅ 完了 (codegen で pow2-cover load → bswap → shift+mask、`emitSliceShiftMask`)。≤ 64bit 内なら任意の bit 範囲を抽出可。`[60:124]` のように 9 byte にまたがる範囲は、`emitSplitSliceLoad` が 8 byte と 1 byte に分けて load し、`emitFieldValue` が合成する | F11 の延長 |
| F6 | bitwise op (`&`, `|`, `^`, `<<`, `>>`) ✅ 完了。precedence: `&` `<<` `>>` は mul/div 級、`|` `^` は add/sub 級 | DSL 機能拡張 (TCP flag check 等で需要) |
| F7 | `field in [...]` 実装 ✅ 整数と範囲 `lo..hi` に加えて IPv4 / IPv6 / MAC / CIDR の alternatives も完了 (`emitInPredicate`、IPv6 と MAC は範囲も含めて `emitInAddrList`)。範囲の端は 64 bit の整数なので、128 bit の field で上位 64 bit が 0 でない範囲は書けない | 既存 dead syntax の有効化 |
| F8 | `field has FLAG` 専用 codegen ⏸ superseded。F6 の bitwise `&` で同等表現 (`tcp.flags & 0x12 == 0x12`) が書けるので独自 emit は不要と判断。resolver は引き続き `PredHas` を `Unsupported` 扱い (使うと `ErrNotImplemented`) で、ユーザーには bitwise 形式を促す形になっている。vocab 側に flag 定数を declare するのは vocab 著者の自由 | F6 で代替 |
| F9 | `flow.*` dead syntax 削除 ✅ 完了 | 整理 |
| F10 | `Bool == Bool` precision-preserving codegen ✅ 完了 | `genConditionAsBool` で各 operand を {0, 1} に評価して register に置き、scratch slot 経由で比較。per-packet operand 評価は 1 回ずつ |

## 10. 関連ドキュメント

- [`dsl-introduction.md`](./dsl-introduction.md) (Kunai の概要と、各ページへの案内)
- [`dsl-grammar.md`](./dsl-grammar.md) (formal EBNF + 例文。本書の具象構文側)
- [`dsl-semantics.md`](./dsl-semantics.md) (Part II。抽象構文、型付け規則、操作的意味論)
- [`dsl-internals.md`](./dsl-internals.md) (コンパイラの実装)
- [`dsl-vocab-authoring.md`](./dsl-vocab-authoring.md) (vocab の書き方)
- [`dsl-usage.md`](./dsl-usage.md) (エンドユーザー向け CLI ガイド)

§11 以降の形式仕様は [`dsl-semantics.md`](./dsl-semantics.md) にあります。
