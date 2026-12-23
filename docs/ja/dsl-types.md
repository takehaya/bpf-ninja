# Kunai DSL の型と演算の規則を引く

DSL filter 式の型、リテラル、暗黙変換、演算、値域チェック、型エラー、実装範囲を定める言語仕様です。resolver はこの規則に従って式を検査し、規則に反する式を型エラーとして拒否します。型としては正しくても、codegen が命令を生成しない形があり、その範囲は §9 にまとめています。

`dsl-grammar.md` は parser が受理する表記 (具象構文) を、本書は型と演算の規則を、[Kunai DSL の形式仕様を読む](./dsl-semantics.md) は抽象構文、型付け規則、操作的意味論を扱います。関係は概ね EBNF (concrete) → AST (abstract syntax) → 型付け規則 → 操作的意味論という対応です。コンパイラの実装は `dsl-internals.md` に、vocab の書き方は `dsl-vocab-authoring.md` にあります。節の番号は 2 つの文書を通しで振っており、§11 以降は `dsl-semantics.md` にあります。

## 目次

### Part I. 型システム

1. [はじめに](#1-はじめに)
2. [表記規約](#2-表記規約)
3. [型 τ](#3-型-τ)
4. [リテラル](#4-リテラル)
5. [暗黙変換と widening](#5-暗黙変換と-widening)
6. [演算](#6-演算)
7. [値域チェック (fit check)](#7-値域チェック-fit-check)
8. [型エラー一覧](#8-型エラー一覧)
9. [codegen の対応範囲を確かめる](#9-codegen-の対応範囲を確かめる)
10. [関連ドキュメント](#10-関連ドキュメント)

### Part II. 形式仕様 (構文論 + 操作的意味論)

Part II は [Kunai DSL の形式仕様を読む](./dsl-semantics.md) にあります。

11. [抽象構文](./dsl-semantics.md#11-抽象構文)
12. [型付け規則 (Typing Judgments)](./dsl-semantics.md#12-型付け規則-typing-judgments)
13. [操作的意味論 (Operational Semantics)](./dsl-semantics.md#13-操作的意味論-operational-semantics)
14. [p4lite parser machine の意味論](./dsl-semantics.md#14-p4lite-parser-machine-の意味論)
15. [実装との対応 (Soundness sketch)](./dsl-semantics.md#15-実装との対応-soundness-sketch)

## 1. はじめに

### 1.1 動機

DSL は parser / resolver / codegen の 3 段で構成されます。resolver は、フィールドが declare されているか、dispatch を解決できるかといった構造の検査に加えて、値の型と幅を検査します。本書はすべての式に明示的な型と型変換 (coercion) ルールを与え、resolver はこの規則に反する式を静的に拒否します。規則は次のような式を扱います。

- bracket predicate `[dport == 99999]` と where 算術 `tcp.dport > 99999` は、99999 が 16bit の field に収まらないので、どちらも拒否します (§7)。
- `tcp.dport == ipv4.ttl` (16bit と 8bit) のような異幅の比較は、短い方を zero-extend して広い方の幅で比べます (§5.2)。
- `gtp.opt.exists + 1` のように Bool を算術に使う式は型エラーです (§6.1、§8.4)。

### 1.2 スコープ

- 対象は DSL filter 式の全体構造で、layer chain / predicate / where / capture を含みます。
- p4lite vocab 言語 (`.p4` ファイル) は別の型体系のため対象外です。本書は vocab で declare された field の bit 幅を入力として使います。
- reduction やパケット上の評価規則といった操作的意味論は、[Kunai DSL の形式仕様を読む](./dsl-semantics.md) の §13 と §14 で形式化しています。

### 1.3 目的の優先順位

1. 誤用を早期に検出します。タイポ / 異幅混在 / kind 違反を resolver で拒否します。
2. 直感を保ちます。tcpdump 風の式 (`tcp.dport == 443`) はそのまま書けます。
3. 一様な拡張性を保ちます。IPv4 / IPv6 / MAC を別の kind ではなく `Int<N>` に吸収して構造を単純化します。

## 2. 表記規約

| 記号 | 意味 |
|---|---|
| `e : τ` | 式 e は型 τ を持ちます。 |
| `Γ ⊢ e : τ` | 環境 Γ (vocab + label table) のもとで、e の型は τ です。 |
| `τ₁ ⊓ τ₂` | 2 つの型の greatest common type (widening の結果) |
| `v ⤳ Int<N>` | 値 v が fit check を伴って Int<N> に narrow されます。 |
| `Int<N>` | N bit の符号なし整数型 (1 ≤ N ≤ 128) |
| `2ⁿ` | 2 の n 乗 |

EBNF の表記は `dsl-grammar.md` のものをそのまま流用します。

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
| `CIDR4` | IPv4 サブネット (範囲として使用) | リテラル `<addr>/<prefix>` (AF=4) |
| `CIDR6` | IPv6 サブネット | 同 (AF=6) |
| `Bool` | 真偽値 | cmp 結果 / `<aux>.exists` / `<layer>.options.valid` / quantifier 結果 / Bool リテラル |
| `Action` | XDP action などのシンボリック値 | `XDP_DROP` などのリテラル |

### 3.2 IPv4 / IPv6 / MAC を shaped Int<N> として扱う

IPv4 / IPv6 / MAC は独立した型ではなく、Int<N> の特定の幅として扱います。

| 概念 | 型 |
|---|---|
| IPv4 アドレス値 | `Int<32>` |
| IPv6 アドレス値 | `Int<128>` |
| MAC アドレス値 | `Int<48>` |

リテラルの parser は `ValIPv4` / `ValIPv6` / `ValMAC` を識別しますが、型システム上は単なる Int<N> です。識別情報はエラーメッセージなどの診断用途にのみ使います。

これにより次の利点があります。

- 両辺が Int<32> なので、アドレスの順序比較を自然に書けます。bracket predicate では `ipv4[dst < 10.0.0.10]`、where 節では `ipv4.dst < 0x0a00000a` と書きます。where 節でアドレスリテラルとの順序比較を書くと、parser が拒否します (§8.3)。
- MAC も Int<48> として、整数と同じ型規則に従います。`where` では、MAC リテラルとの `==` / `!=` のほかに、整数リテラルや別の field との比較と算術も書けます (§8.8)。
- IPv4 は Int<32> であり、MAC は Int<48> であると説明し直せるため、型体系の sort の数が減ります。

### 3.3 Subtyping

subtype 関係はありません。`Int<8> ⊑ Int<16>` のような暗黙のワイドニングは subtype ではなく、§5 の明示的な widening 演算として表現します。これにより次の効果があります。

- 異幅 cmp が暗黙に通る事故を、意図的な widening に置き換えます。
- subtype 探索が不要なため、型推論が単純になります。

### 3.4 Bit-slice

field の特定の bit 範囲は次の bit-slice 構文で取り出します。

```
field[lo:hi]                    ; half-open bit range, lo inclusive / hi exclusive
                                ; bit 0 = network-order MSB (IETF 規約)
                                ; result type = Int<hi - lo>
```

例を示します。

| 式 | 結果型 | 意味 |
|---|---|---|
| `ipv6.src[0:32]` | `Int<32>` | IPv6 アドレスの先頭 4 オクテット (= `/32` prefix を数値化) |
| `ipv6.src[96:128]` | `Int<32>` | 末尾 4 オクテット (IPv6 → IPv4 互換アドレスの検査などに) |
| `ipv6.src[64:128]` | `Int<64>` | 下位半分です。prefix が /64 なら interface ID に当たります。 |
| `ipv4.dst[0:8]` | `Int<8>` | IPv4 アドレスの最上位オクテット (Class A のネットワーク番号など) |
| `ipv6.traffic_class[0:6]` | `Int<6>` | IPv6 の DSCP です。traffic_class はヘッダの bit 4 から始まるため、ヘッダの bit 4..10 を読みます。 |

#### 結果幅ごとの対応

結果幅と用途のマトリクス (§9) は次のとおりです。

| 範囲 | cmp (`==`/`!=`) | 算術二項演算 / ビット演算 | non-aligned 端点 |
|---|---|---|---|
| `≤ 64` | ○ 単一の LDX | ○ 単一のレジスタ | ○ codegen は `pow2 ≥ cover` の LDX、bswap、shift+mask で読み取ります。9 byte にまたがる場合や byte 境界から始まらない field の扱いは表の下に書きます。 |
| `(64, 128)` | ○ 両辺が同じ幅の slice であれば、resolver が LDX-aligned chunks の AND/OR-chain に desugar します。たとえば `[0:96]` は `[0:64]` AND `[64:96]` になります。定数や幅の異なるオペランドとは比較できません。 | × 単一のレジスタに収まらないため対応していません。 | × 端点が byte-aligned である必要があります。 |
| `= 128` | ○ 128 bit の field の `[0:128]` は field 自体と同じように扱い、定数、`int<128>`、field との比較や大小比較もできます。 | ○ field と同じ 128 bit の `+` / `-` | 該当しません。 |

幅が 64 bit 以下の slice が 9 byte にまたがる場合は、先頭 8 byte と 9 byte 目を別々にロードして合成します。byte 境界から始まらない field の slice も、ヘッダ上の bit 範囲を覆う窓で読み取ります。たとえば `traffic_class[0:6]` は bit 4..10 なので 2 byte です。slice しない field でも、bit 1 から始まる 64 bit の field のように bit が 9 byte にまたがる場合は、`[0:幅]` の slice と同様に読み取ります。

`!=` の chain は OR で、`==` は AND でつなぎます。端点が 64 bit 境界を跨ぐ場合、両端が byte-aligned であることが要件です。sub-byte 境界を跨ぐ 64+ bit の slice は対象外です。

#### 型規則と意味論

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
| 8進 (`0o` prefix) | `0o17`, `0o777` |
| 負数 (`-` prefix) | `-1`, `-128` |

接頭辞は `0X`、`0O` とも書けます。`010` のように先頭に 0 を付けた 10 進の数はエラーになります。10 進なら `10`、8 進なら `0o10` と書きます。

パース時点の値域は `[-2⁶³, 2⁶⁴)` です。これを超える数値リテラルは parser でエラーになります。`Int<128>` が要求される文脈 (`ipv6.src` など) でも同じです。

2⁶⁴ 以上の値は D-038 のとおり型付きリテラル `int<128>(n)` で書きます。`n` は 10 進で `[0, 2¹²⁸)` の範囲とし、空白を挟まずに書きます。

```
eth/ipv6/tcp where ipv6.src + int<128>(18446744073709551616) == ipv6.dst   # 2⁶⁴ を足す
eth/ipv6/tcp where ipv6.dst - ipv6.src == int<128>(1)                      # 小さい値も書ける
```

`int<128>(n)` は文脈から幅を取らず、常に `Int<128>` です。そのため、これを含む算術は 128 bit で計算され (§13.9、`+` `-` のみ)、`tcp.dport - int<128>(100)` は 64 bit ではなく 2¹²⁸ を法として折り返します。書けるのは where 式の中だけで、bracket predicate の値には書けません。`ipv6[src == …]` は IPv6 リテラルか CIDR で書きます。

`-1` のような負数は 2 の補数で文脈型 `Int<N>` に narrow されます。たとえば `Int<16>` の文脈では `-1` ⤳ `0xffff` となります。

組み込み関数 `pkt_len()` は `where` の算術項として使え、型は常に `Int<32>` です (D-056)。512 byte の scratch 窓で切り詰められる前のパケット全長 (`mod 2³²`) を返します。

### 4.2 IPv4 リテラル

```
ipv4 := octet '.' octet '.' octet '.' octet
octet := 0..255
```

例: `10.0.0.1`, `192.168.1.1`

パース時の制約は次のとおりです。

- 各 octet が 0..255 の範囲に収まっている必要があります。
- `010.0.0.1` のような先頭 0 付きの octet は拒否します。
- `10.0.0.1.` のような末尾のドットは拒否します。

型は `Int<32>` です。詳細は §3.2 を参照してください。

### 4.3 IPv6 リテラル

RFC 4291 形式に準拠します。

```
ipv6 := full-form | shortened-form | ipv4-mapped-form
```

例: `fe80::1`, `2001:db8::1`, `::ffff:1.2.3.4`

パース時の制約は次のとおりです。

- RFC 4291 に準拠します。
- zone id (`%eth0`) はパケットのバイト列に含まれないため拒否します。
- bracket 形式 (`[fe80::1]`) は URL 表記との混同を避けるため拒否します。

型は `Int<128>` です。

### 4.4 MAC リテラル

```
mac := octet ':' octet ':' octet ':' octet ':' octet ':' octet   (hex)
```

例: `aa:bb:cc:dd:ee:ff`, `AA:BB:CC:DD:EE:FF`

パース時の制約は次のとおりです。

- コロン区切りの 6 octet のみを受理します。
- 大文字・小文字のどちらも許容します。
- ダッシュ区切り (`aa-bb-..`) と Cisco dot 形式 (`aabb.ccdd.eeff`) は拒否します。

型は `Int<48>` です。

### 4.4.1 MAC の表記を 1 つに絞る

実用上、MAC アドレスには 3 つの慣習的な表記が流通しています。IEEE / ifconfig / ip-link のコロン表記 (`aa:bb:cc:dd:ee:ff`)、Windows や一部の syslog のダッシュ表記 (`aa-bb-cc-dd-ee-ff`)、Cisco IOS の Cisco dot 形式 (`aabb.ccdd.eeff`) です。本書はこのうちコロン表記のみを受理します。理由は次のとおりです。

1. lexer の値モードにおける曖昧性を避けるためです。Cisco dot 形式 (`aabb.ccdd.eeff`) と IPv4 リテラル (`10.0.0.1`) は、どちらも `.` を区切り文字に使います。同一トークン内で `.` を 2 通りの用途に使うと、classifier は `aabb.ccdd.eeff` と 5 oct で即座に拒否すべき `10.0.0.1.5` を区別するのに先読みのコストがかかります。正規表現ベースで解いてもエッジケースが残ります。
2. ダッシュ形式は構造上 value-byte を使うためです。§4.1 のとおり、`-` は値モードで負数リテラルの接頭辞としてすでに役割を持っています。`-aa-bb-..` のように先頭が `-` で始まるトークンを MAC として扱おうとすると、負数の判定と衝突します。
3. 正規形 (canonical form) を統一するためです。1 つの形式に絞ることで、フィルタ文字列を比較・キャッシュ・diff する処理が単純になります。
4. 必要なら IDE / wrapper レイヤで変換できるためです。ダッシュ / dot 表記をコロンに正規化するのは 1 行の置換なので、ライブラリ利用者の責務として外側に任せます。

### 4.5 CIDR リテラル

```
cidr4 := ipv4 '/' prefix4   (prefix4: 0..32)
cidr6 := ipv6 '/' prefix6   (prefix6: 0..128)
```

例: `10.0.0.0/24`, `fe80::/64`

パース時の制約は次のとおりです。

- prefix は AF ごとの範囲 (`/0`〜`/32` または `/0`〜`/128`) に収まる必要があります。
- host bits が非ゼロの場合は拒否します。たとえば `10.0.0.5/24` は拒否し、`10.0.0.0/24` を要求します。
  - エラーメッセージは `network would be 10.0.0.0/24` と示し、`(suggestion: 10.0.0.0/24 for the subnet, or 10.0.0.5/32 for the single host)` のように 2 つの書き方を提案します。メッセージ全体は §8.5 にあります。
- すべてのアドレスに一致する `/0` と、ホストに一致する `/32` / `/128` は許容します。

型は `CIDR4` / `CIDR6` です。

### 4.6 Bool リテラル

```
bool-lit := 'true' | 'false'
```

型は `Bool` です。

constant folding が可能で、`where true` ≡ `where` の省略、`where false` ≡ すべて拒否が成り立ちます。

### 4.7 Action リテラル

大文字の ident で、次の形式です。

```
action-lit := upper-case-ident
```

例: `XDP_DROP`, `XDP_PASS`, `XDP_TX`, `XDP_REDIRECT`, `XDP_ABORTED`

resolver 時の制約は次のとおりです。

- `caps.Lang.Action` map に登録された ident のみ有効です。
- `XDP_FOO` のような未登録の ident は resolver で拒否します。

型は `Action` です。

### 4.8 名前付き定数

field の型が vocab の `enum bit<N>` のとき、その enum が宣言する名前を整数の代わりに書けます。
名前は field ごとに決まり、`bpf-ninja --dsl-help <proto>` で一覧できます。

```
eth/ipv4/tcp[flags == SYN]                          # compile できる
eth/ipv4/icmp[type in [ECHO_REQUEST, ECHO_REPLY]]   # compile できる
eth/ipv4/icmp where icmp.type == ECHO_REQUEST       # compile できる
eth/ipv4/tcp where tcp.flags & SYN != 0             # compile できる
eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN   # compile できる
eth/ipv4/udp/gtp[opt.next_ext == PDU_SESSION_CONTAINER]                  # compile できる
eth/ipv4/udp/gtp where any(gtp.exts.next_ext == PDU_SESSION_CONTAINER)   # compile できる
```

GTP-U では、拡張ヘッダの種別をその 1 つ前の `next_ext` に書きます。
そのため `gtp.opt.next_ext` は最初の拡張ヘッダの種別で、`gtp.exts.next_ext` は各拡張ヘッダの次に来るものの種別です。
上の最後の 2 例では、`gtp[opt.next_ext == ...]` が最初の拡張ヘッダを調べ、`any(gtp.exts.next_ext == ...)` が 2 番目以降の拡張ヘッダを調べます。

規則は次のとおりです。

- 名前は整数の別名です。`tcp[flags == SYN]` は `tcp[flags == 2]` と同じ述語になります。
- 型は field の `Int<N>` で、fit check (§7) も整数と同じです。
- 名前は大文字と小文字を区別し、完全に一致するものだけを引きます。
- 角括弧では、名前は左辺の field の定数です。比較演算子の右辺と `in [...]` の要素に書けます。
- where 節では、修飾の無い名前を比較 1 つの中で解決します。その比較の field は、すべて同じ定数の表を持つ必要があります。
- field が 1 つも無い比較では名前を解決できません。`where SYN == 2` は field path のエラーになります。
- bit-slice を付けた field には使えません。定数は field 全体の値だからです。
- `where tcp.flags & SYN` のような Bool 文脈 (§5.4) でも使えます。
- 範囲の端 (`a..b`) と単項 `-` の後ろには名前を書けません。そこには整数を書きます。

同じ field を 2 回書く `tcp.flags & SYN == tcp.flags & ACK` は通ります。
同じ protocol の 2 つの層を比べる `outer.flags == inner.flags | DF` も通ります。
`(tcp.flags & SYN) == icmp.type` は、2 つの field の定数の表が異なるので型エラーです。

`tcp[flags == SYN]` は flags が SYN だけのときに一致し、SYN+ACK の packet には一致しません。
flag が立っているかを調べるには §6.1 の `&` を使います。

## 5. 暗黙変換と widening

リテラルや幅の異なる整数の比較・演算で発火する暗黙変換のルールを定義します。

### 5.1 リテラルの principal-typing

整数リテラル `v` はパース直後には型を持たない値として扱います。利用される文脈で必要な型が決まったときに、その型へ narrow されます。この narrow が値域チェックに相当します。

具体的には次のとおりです。

| 文脈 | narrow 先 | 動作 |
|---|---|---|
| `Int<N>` field との cmp | `Int<N>` | `v` を Int<N> に narrow し、fit check します (§7)。 |
| `Int<N>` field との arith | `Int<N>` | 同上 |
| Bool 文脈 (`where v`) | `Bool` | `v != 0` として coerce します (§5.4)。 |
| 単独 `where v` (literal-Bool fold) | `Bool` | `true` / `false` に fold します。 |

`int<128>(n)` は例外で、パース直後から `Int<128>` です (§4.1)。

注意点として、`UInt` のような専用型は仕様上導入しません。リテラルは型ではなく値として扱います。これは Go の untyped constant に近い設計です。

### 5.2 整数 widening (`Int<N>` × `Int<M>`)

cmp / arith の二項演算で幅の異なる整数を組み合わせるときは、次の規則に従います。

```
Int<N> ⊓ Int<M> = Int<max(N, M)>           (zero-extension で短い方を拡張)
```

例を示します。

- `tcp.dport (Int<16>) == ipv4.ttl (Int<8>)` → 両者を `Int<16>` に lift して比較します。上位バイトには 0 が入ります。
- `ipv4.dst (Int<32>) < 0x0a000100 (リテラル)` → リテラルを `Int<32>` に narrow し、順序比較を `Int<32>` で行います。
- `ipv6.src (Int<128>) == ipv4.dst (Int<32>)` → Int<32> を zero-extend して `Int<128>` に lift します。

DSL の整数はすべて unsigned のため、符号拡張はしません。

### 5.3 widening の適用範囲

widening は比較演算の両オペランド、および算術演算のオペランド同士に適用されます。算術の結果型は §6.1 のとおり `Int<max(N, M)>` です。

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
- `Bool == Bool` / `Bool != Bool` の operand です。片方が Bool のとき、他方も Bool に coerce します。

例を示します。

| 式 | 解釈 |
|---|---|
| `where mpls.s` | `mpls.s != 0` (Int<1> → Bool) |
| `where ipv4.ttl` | `ipv4.ttl != 0` です。ほぼ常に真ですが、型は正しいです。 |
| `where tcp.dport - 80` | `(tcp.dport - 80) != 0` ≡ `tcp.dport != 80` |
| `where 0` | `false` (literal-Bool fold) |
| `where 1` | `true` (literal-Bool fold) |

逆方向 (Bool → Int) には coerce しません。`true + 1` のような書き方は型エラーです。

### 5.5 明示 cast 構文

DSL には明示的な cast 構文がありません。`(bit<32>) tcp.dport` のような書き方は parser がエラーにします。幅の違うオペランドは §5.2 の widening で揃い、field の一部の bit は §3.4 の bit-slice で取り出します。

## 6. 演算

### 6.1 算術演算 (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `<<`, `>>`)

オペランドの制約は次のとおりです。

- リテラル narrow を含め、両オペランドとも `Int<N>` である必要があります。
- `Bool`, `Action`, `CIDR4`, `CIDR6` は禁止で、型エラーになります。

結果型は `Int<max(N, M)>` です。この幅はリテラルの fit check (§7.3) に使うだけで、値はこの幅では巻き戻りません。64 bit までの算術はオペランドの宣言幅にかかわらず 64 bit で計算し、巻き戻るのは 2^64 を超えたときだけです。64 bit を超える field を含む `+` `-` は 2^128 で巻き戻ります (§13.9)。

具象構文における結合の強さ (precedence) は次のとおりです。

| precedence | 演算子 |
|---|---|
| 高 | `*` `/` `%` `&` `<<` `>>` (mul-class) |
| 低 | `+` `-` `\|` `^` (add-class) |

ビット演算は通常の C と同様に `&` を mul-class、`|`/`^` を add-class に置きます。これにより `tcp.flags & 0x12 == 0x12` は `(tcp.flags & 0x12) == 0x12` と解釈されます。

flag の検査はこのビット単位の `&` で書きます。flag の名前は名前付き定数 (§4.8) で書けるので、`tcp.flags & SYN != 0` は SYN が立っている packet に一致します。`tcp.flags & (SYN | ACK) == SYN` は、SYN が立っていて ACK が立っていない packet に一致します。

#### 例と境界動作

例を示します。

| 式 | 結果型 | 値 (例) |
|---|---|---|
| `tcp.dport + 1` | `Int<16>` | dport=65535 のとき結果は 65536 で、巻き戻りません。 |
| `tcp.dport + ipv4.ttl` | `Int<16>` (widen) | |
| `ipv6.src + 1` | `Int<128>` mod 2¹²⁸ | 64 bit を超える算術は `+` `-` だけです (§13.9)。 |
| `ipv4.total_length - 20` | `Int<16>` | total=10 のとき結果は 2⁶⁴ − 10 で、64 bit で巻き戻ります。 |
| `tcp.window * 2` | `Int<16>` | window=65535 のとき結果は 131070 で、巻き戻りません。 |
| `tcp.flags & 0x12` | `Int<9>` (TCP flags は 9 bit) | bitwise AND |
| `tcp.dport >> 4` | `Int<16>` | logical right shift |

比較相手のリテラルは宣言幅で fit check されます。`tcp.dport + 1 == 65536` は 65536 が `Int<16>` に収まらないので型エラーです。宣言幅を超えた値は `tcp.dport + 1 > 65535` のように順序比較で調べます。

静的な `/0` や `%0` は、RHS がリテラル `0` のときに resolver で拒否します。

実行時の 0 除算は BPF の既定に合わせます。`/` は 0 を返し、`%` は被除数をそのまま返します (§13.9)。TTL=0 のとき、`tcp.dport / ipv4.ttl` は 0、`tcp.dport % ipv4.ttl` は `tcp.dport` の値になります。

シフト量について、`<<` / `>>` の RHS には `[0, 64)` の範囲の静的リテラルを推奨します。範囲外でも静的エラーにはせず、BPF で定義された masked shift の挙動に従います。

### 6.2 比較演算 (`==`, `!=`, `<`, `≤`, `>`, `≥`)

#### Typing matrix

| LHS | RHS | `==` `!=` | `<` `≤` `>` `≥` |
|---|---|---|---|
| `Int<N>` | `Int<M>` | ○ `Int<max(N,M)>` へ widen します。codegen は 128 bit まで対応し、bracket は dual-LDX、where-arith は上位と下位の 64 bit を順に比べます。 | ○ 同左 |
| `Int<N>` | リテラル `v` | ○ `v ⤳ Int<N>` (fit check, codegen ≤128) | ○ 同左 |
| リテラル `v` | `Int<N>` | ○ 対称 | ○ 対称 |
| リテラル `v` | リテラル `w` | ○ コンパイル時 fold | ○ 同左 |
| `Int<32>` | `CIDR4` | ○ subnet membership | × |
| `Int<128>` | `CIDR6` | ○ subnet membership | × |
| `Int<N>` (N≠32, ≠128) | `CIDR4` / `CIDR6` | × width mismatch | × |
| `action` | `Action` リテラル | `==` だけ ○ (`!=` は parse エラー) | × |
| `Action` リテラル | `action` | × parse エラーです。`action` は左辺にだけ書けます。 | × |
| `Bool` | `Bool` | ○ iff / xor | × |
| `CIDR4/6` | `CIDR4/6` | × | × |
| 異なる kind (`Int<32>` × `CIDR6`、`Int<N>` × `Action` など) | | × | × |

#### LHS / RHS 対称性

`action` を除く比較演算はオペランドを入れ替えても等価です。例を示します。

- `tcp.dport == 443` ≡ `443 == tcp.dport`
- `ipv4.dst == 10.0.0.0/24` ≡ `10.0.0.0/24 == ipv4.dst`
- `tcp.dport < 1024` ≡ `1024 > tcp.dport` のように、順序比較では演算子を反転します。

parser は LHS と RHS のどちらにもリテラルを許容します。

`action` の比較だけは `action == NAME` の形に限ります。`action != NAME` と `NAME == action` は parse エラーです。一致しないことを条件にするときは `not (action == NAME)` と書きます。

### 6.3 論理演算 (`not`, `and`, `or`)

operand は `Bool` のみです。Int<N> → Bool の coercion を経由して Int<N> が現れることは許容されます。

```
not  : Bool → Bool
and  : Bool × Bool → Bool
or   : Bool × Bool → Bool
```

短絡評価があります。and は左辺が false のとき右辺をスキップし、or は左辺が true のとき右辺をスキップします。

### 6.4 CIDR membership

```
== : Int<32> × CIDR4 → Bool       (Int<32> ∈ CIDR4)
== : Int<128> × CIDR6 → Bool      (Int<128> ∈ CIDR6)
!= : 同上の否定
```

§6.2 のとおり、ordered cmp は使用できません。CIDR の境界を基準にした相対比較は、`Int<N>` の `<` `>` を使って次のように書きます。

- range の境界を明示し、bracket predicate では `ipv4[dst >= 10.0.0.0, dst <= 10.0.0.255]`、where 節では `ipv4.dst >= 0x0a000000 and ipv4.dst <= 0x0a0000ff` と書きます。

### 6.5 quantifier (`any`, `all`)

```
any : Bool → Bool         (∃ over aux header stack)
all : Bool → Bool         (∀ over aux header stack)
```

`any` と `all` は、添字を省略した参照から反復対象のスタックを 1 つ決めます。
同じスタックは式の中で何度参照してもかまいません。各参照は同じ要素を指します。
対象がない場合や異なるスタックを同時に反復する場合は、リゾルバーが型エラーを返します。

stack が空の場合は次のようになります。
- `any({}) = false`
- `all({}) = true`

レイヤー自体がない場合はどちらも偽です。容量を超えて一部しか保持できなかった場合は、`all` は偽になり、`any` は保持した要素だけを調べます。
詳しくは [§13.8 の評価規則](./dsl-semantics.md#138-where-式) を参照してください。

## 7. 値域チェック (fit check)

### 7.1 概要

リテラルの narrow が起きるすべての場面で、値が対象の幅に収まるかを確認します。

### 7.2 fit check が発火する場面を知る

| 場面 | 例 |
|---|---|
| Bracket predicate | `tcp[dport == 443]` |
| where 節のリテラル比較 | `tcp.dport == 443` |
| where 節の算術比較 | `tcp.dport + 1 > 1000` |
| 算術二項演算の operand | `tcp.dport + 99999` |
| 対称形 (LHS リテラル) | `443 == tcp.dport` |
| Bool 文脈のリテラル | `where 0` (= `false`) |

### 7.3 fit の判定基準

`Int<N>` への narrow は値域 `[-2^(N-1), 2^N)` に収まる必要があります。

- 非負側の上限は `2^N` (= unsigned max + 1) です。
- 負側の下限は `-2^(N-1)` (= signed min) です。

つまり、`-1` は全ビットが 1 の値として、任意の N で許容されます。`-129` は signed range `[-128, 256)` から外れるため、`Int<8>` には収まりませんが、`Int<9>` 以上なら許容されます。

例を次に示します。

| リテラル | 対象 | 結果 |
|---|---|---|
| `443` | `Int<16>` | ○ (443 < 65536) |
| `99999` | `Int<16>` | × (99999 ≥ 65536) |
| `-1` | `Int<8>` | ○ (`-1 ⤳ 0xff`) |
| `-129` | `Int<8>` | × (`-129 < -128`) |
| `-129` | `Int<16>` | ○ (`-129 ⤳ 0xff7f`) |

### 7.4 階層 (parse-time / resolve-time)

| チェック | タイミング | 場所 |
|---|---|---|
| 整数リテラルの値域 (`[-2⁶³, 2⁶⁴)`) | parse-time | lexer / parser |
| IPv4 オクテット 0..255 | parse-time | parser |
| MAC オクテット数 / 形式 | parse-time | parser |
| IPv6 RFC 4291 形式 | parse-time | parser |
| CIDR プレフィックスの範囲 / ホストビットがゼロ | parse-time | parser |
| `Int<N>` への narrow の適合 | resolve-time | resolver の型付けパス |
| 幅と形状の不一致 (kind 違反) | resolve-time | resolver の型付けパス |
| Action ident の keyset 登録 | resolve-time | resolver |

### 7.5 width-shape mismatch (kind 違反)

リテラルの暗黙の幅と field の幅が異なる場合は reject します。

| 例 | 結果 |
|---|---|
| `tcp.dport == 10.0.0.1` | × IPv4 リテラルは Int<32>、tcp.dport は Int<16> なので、width mismatch です。 |
| `ipv4.dst == fe80::1` | × IPv6 リテラルは Int<128>、ipv4.dst は Int<32> なので、width mismatch です。 |
| `tcp.dport == aa:bb:cc:dd:ee:ff` | × MAC リテラルは Int<48>、tcp.dport は Int<16> なので、width mismatch です。 |
| `ipv4.dst == fe80::/64` | × CIDR6 は Int<128> 用で、ipv4.dst は Int<32> なので、AF mismatch です。 |
| `tcp.dport == XDP_DROP` | × 値の位置にある `XDP_DROP` は Action リテラルとして解釈されません。`tcp.dport` に名前付き定数は無いので、resolver が拒否します。 |
| `ipv6.dst[64:128] == fc00::2` | × IPv6 リテラルは Int<128>、slice 後の ipv6.dst[64:128] は Int<64> なので、width mismatch です。 |
| `ipv6.dst[96:128] == 10.0.0.1` | ○ slice 後の幅 Int<32> が IPv4 リテラルと一致します。 |

field の幅は §3.4 の slice を適用した後の幅 (T-FieldSlice) です。bracket predicate の `==` と `in [...]` の各要素にも同じ規則が適用され、`ipv6[dst[64:128] == fc00::2]` は reject、`ipv6[dst[96:128] == 10.0.0.1]` は通ります。

Action リテラルを書けるのは `action == NAME` の形だけです。値の位置に書いた名前は、field の名前付き定数 (§4.8) として読まれます。エラーの文言は書いた場所で異なります。bracket predicate の `tcp[dport == XDP_DROP]` は `tcp.dport has no named constants, so "XDP_DROP" is not a predicate value for it. ...` になり、where 節の `tcp.dport == XDP_DROP` は `"XDP_DROP" is not a field reference (a field in a where clause is qualified: ...), and tcp.dport has no named constants it could stand for` になります。

§3.2 で IP と MAC を Int<N> に含めたので、幅が同じであれば通すという規則だけでも足ります。実際には、リテラルの parser が識別した IPv4、IPv6、MAC の kind を使い、`IPv4 address literal needs a bit<32> field; tcp.dport is bit<16>` のように分かりやすいエラーメッセージを出します。

## 8. 型エラー一覧

resolver / parser が出すエラーメッセージの一覧です。すべて `<position> ` というプレフィックスが付き、末尾にピリオドはありません。

### 8.1 fit check 系

実装の helper (`resolve/typing_errors.go`) と一致します。`resolve/typing_errors_test.go` でずれを検知します。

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

parser は LHS-literal / Bool 経路の早い段階で reject し、resolver は IR boundary で defense in depth として再度 reject します。where 節で network literal と ordered cmp を書いた場合は、resolver に届く前に parser が `ordered comparison < not allowed for network literals` を報告します。

### 8.4 coercion / kind mismatch

Bool、CIDR、アドレスリテラルを算術の operand に書くと、parser が次のエラーで拒否します。`action` は `action == NAME` の形でしか書けないため、算術に書くと parse エラーになります。

```
arithmetic operator '+' requires integer operands                        # parser (gtp.opt.exists + 1、ipv4.dst + 10.0.0.0/24 など)
expected '==' after 'action', got '+'                                    # parser
```

resolver (`resolve/typing.go`) にも operand の kind を検査する処理がありますが、parser が先に拒否するため、この経路を通る式は resolver に届きません。

名前付き定数 (§4.8) の誤りは resolver が次のエラーで拒否します。`...` の部分には書き直し方の案内が続きます。

```
tcp.flags has no named constant "NO_SUCH_FLAG" (enum tcp_flags_t declares: FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, AE)   # errUnknownNamedConst
tcp.dport has no named constants, so "SYN" is not a predicate value for it. ...   # errNoNamedConsts (bracket)
"dport" is not a field reference (a field in a where clause is qualified: ...), and tcp.sport has no named constants it could stand for   # errWhereNoNamedConsts (where)
named constant "SYN" cannot be used with the bit-slice tcp.flags[0:4]: ...   # errNamedConstOnSlice
named constant "SYN" is ambiguous: tcp.flags and icmp.type in this comparison do not have the same named constants. ...   # errAmbiguousNamedConst
```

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

フィルタ式では、`action ==` の後に整数を書くと parser が先に拒否し、`expected identifier, got integer ("1")` を報告します。

### 8.7 division / modulo

```
division by zero                                                                       # errStaticDivZero
modulo by zero
```

### 8.7a overflow / underflow 疑い (opt-in の `StrictArithLint`)

`resolve.Options.StrictArithLint` を有効にすると、resolver は保守的に検出した overflow / underflow パターンを次のように型エラーとして拒否します。このオプションを渡せるのは、`resolve.ResolveWithOptions` を直接呼ぶコードだけです。`kunai.Compile` と CLI には有効にする手段がありません。

```
arith + on two field operands likely overflows the result width (StrictArithLint); cast or rewrite to make the wrap intent explicit    # errArithOverflowSuspect
arith - on two field operands (LHS bit<16>, RHS bit<16>) likely underflows: RHS is at least as wide as LHS (StrictArithLint)           # errArithUnderflowSuspect
```

検出パターンは偽陽性を避けるため保守的で、次のとおりです。
- `field + field` / `field * field` (両オペランドが field の加算と乗算)
- `field - field` で RHS の field 幅が LHS の field 幅以上のパターン

`field + const` などの一般パターンは通過します。

### 8.8 resolver を通り codegen が拒否する形を知る

`ErrNotImplemented` のラップされた理由として現れます。たとえば `ipv6.dst[0:72] + 1 == 1` のように、65 bit から 127 bit の slice を算術に使うと、codegen が対応していない理由がメッセージに書かれます。128 bit の field 全体を指す `[0:128]` は field と同じなので、`ErrNotImplemented` にはなりません。

```
eth/ipv6/tcp where ipv6.dst[0:72] + 1 == 1          # ErrNotImplemented
eth/ipv6/tcp where ipv6.src[0:96] + ipv6.dst == 1   # ErrNotImplemented
eth/ipv6/tcp where ipv6.src[0:128] + 1 == 1         # compile できる
eth/ipv6/tcp where ipv6.src[0:128] == 1             # compile できる
eth/ipv6[traffic_class[0:6] == 46]/tcp              # compile できる
eth/ipv4/udp/geneve[ovn.ingress_port == 7]          # compile できる
```

3 / 5 / 6 / 7 バイトの field (`vxlan.vni`、`pfcp.node.seq`、`eth.src` など) には、同じ幅のロード命令がありません。codegen はその field のバイトだけを 2 回のロードで読んで整数にします。field が header や aux entry の末尾にあっても、その外のバイトは読みません。bit-slice を書かなくても、bracket と `where` の比較、算術、`in [...]`、`in @set` にそのまま使えます。

3 / 5 / 6 / 7 バイトにまたがる bit-slice も、スライスを覆う 4 / 8 バイトのロードが field に収まらないとき (`vxlan.vni[0:24]`、`ipv6.exts[0]._opts[0:48]`) は同じ読み方をします。端点がバイト境界にない slice は、そのあと shift と mask で取り出します (`ipv6.exts[0]._opts[0:44]`、`eth.src[12:44]`)。

次の 2 つは読み方が違いますが、結果は同じです。primary field への `in @set` は、4 / 8 バイトの窓が header に収まるとき (`vxlan.vni`、`eth.dst`)、その窓を 1 回のロードで読みます。bit-slice を付けない 48 bit の field は、bracket の比較と `in [...]` では MAC アドレスとして比べます。

```
eth where eth.src + 1 == eth.dst                    # compile できる
eth where eth.src == eth.dst                        # compile できる
eth where eth.src == aa:bb:cc:dd:ee:ff              # compile できる
eth[src < aa:bb:cc:dd:ee:ff]                        # compile できる
eth/ipv4/udp/vxlan[vni == 100]                      # compile できる
eth/ipv4/udp/vxlan where vxlan.vni + 1 == 101       # compile できる
eth/ipv4/udp/pfcp where pfcp.node.seq == 7          # compile できる
eth/ipv4/udp/vxlan[vni[0:24] == 100]                # compile できる
```

バイト境界に揃わない field は、その bit 範囲を覆う窓で読みます (§3.4)。窓が aux entry の外に出る field は読めません。`erspan.v2.index` は 4 バイトの entry の bit 12 から始まる 20 bit の field で、覆う窓がバイト 1 からの 4 バイトになるため `ErrNotImplemented` です。

```
eth/ipv4/gre/erspan where erspan.v2.index == 7      # ErrNotImplemented
```

bracket predicate の整数リテラルは 64 bit まで比べられます。`tcp[seq > 0x80000000]` や、バイトを入れ替えると 2^31 以上になる `tcp[seq == 128]` では、定数をレジスタに置いて比べます。

## 9. codegen の対応範囲を確かめる

型システムは幅によらず同じ規則で書かれていますが、codegen が命令を生成できる演算は、オペランドの幅によって次のように分かれます。

| 操作 | N ≤ 64 | 64 < N ≤ 128 |
|---|---|---|
| `==`, `!=` | ○ single load。3 / 5 / 6 / 7 バイトの field は 2 回のロードで読みます (§8.8 の 2 つの形を除く)。 | ○ dual load |
| `<`, `≤`, `>`, `≥` | ○ | ○ bracket と where-arith の両方で使えます (`emitOrderedWireCmp`、`genArithCompare128` の ordered branch)。レジスタペアを上位から辞書式に比べます。 |
| `+`, `-` | ○ | ○ where 経路で、`field op const` と `field op field` の両方に対応します。キャリー / ボローはスタックを経由して渡します。 |
| `*` | ○ | × D-035 のとおり、型エラーです。bit-slice で書きます。 |
| `/`, `%`, `&`, `\|`, `^`, `<<`, `>>` | ○ | × D-035 のとおり、型エラーです。bit-slice か CIDR リテラルで書きます。 |
| bit-slice `field[lo:hi]` | ○ 任意の bit 範囲を single LDX + bswap + shift+mask で読みます。9 バイトにまたがるときは LDX を 2 回使います。3 / 5 / 6 / 7 バイトにまたがる slice は、覆う 4 / 8 バイトのロードが field の終わりを越えるとき、slice のバイトだけを 2 回の LDX で読みます (§8.8)。端点がバイト境界になければ、そのあと shift+mask します。 | ○ 端点がバイト境界に揃っているときに限り cmp できます。resolver が AND/OR-chain に desugar します。 |

上の表の × は型エラー (resolver が拒否) です。型としては well-typed でも、codegen が命令を生成していない形 (65〜127 bit の slice) は `ErrNotImplemented` を返します。aux field の `Int<128>` 算術 (`srv6.segments[i].addr`) は primary field と同じに扱います。64 bit 以下の部分式 (幅の狭い field、64 bit までの slice、`tcp.dport * 2`) は 64 bit で計算されます。zero-extend された値が 128 bit のオペランドに加わります。たとえば `ipv6.src + tcp.dport` です。

Literal narrow (§4.1 / §7.3) では、負数を 2 の補数で uint64 化したものを含む整数リテラルは、codegen が emit する直前に、対象 field の幅 N でマスクされます。`tcp.dport == -1` ⇒ 比較即値 = `0xffff` (Int<16> narrow) となり、比較にはこの field 幅のビットパターンを使います。int32 の即値に収まる値は即値で比べ、収まらない値はレジスタに置いて比べます。実装は bracket predicate 用 (`codegen/predicate.go::emitIntPredicate`) と where arith cmp 用 (`codegen/where.go::genArithWithBits`、対象ビットは両オペランドの field 最大幅から計算) の 2 箇所です。

二項演算のオペランドになっているリテラルは、比較全体の幅ではなく隣のオペランドの幅で fit-check され、その幅に narrow されます。隣もリテラルだけなら、D-009 のとおり 64 bit です。`ipv4.ttl + 300 == tcp.dport` は 300 が `Int<8>` に収まらないので型エラーになります。`tcp.seq == tcp.dport + -1` の `-1` は `0xffff` です。

## 10. 関連ドキュメント

- [Kunai フィルタ DSL を知る](./dsl-introduction.md) は Kunai の概要と各ページへの案内です。
- [DSL 文法定義](./dsl-grammar.md) は形式的な EBNF と例文で、本書の具象構文側にあたります。
- [Kunai DSL の形式仕様を読む](./dsl-semantics.md) は Part II で、抽象構文、型付け規則、操作的意味論を扱います。
- [Kunai コンパイラのパイプラインを読む](./dsl-internals.md) はコンパイラの実装を説明しています。
- [P4 で新しいプロトコルを追加する](./dsl-vocab-authoring.md) は vocab の書き方を説明しています。
- [フィルタ式の書き方と実例](./dsl-usage.md) はエンドユーザー向けの CLI ガイドです。

§11 以降の形式仕様は [Kunai DSL の形式仕様を読む](./dsl-semantics.md) にあります。
