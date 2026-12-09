# DSL 文法定義

bpf-ninja の DSL は filter 式 DSL と p4lite vocab DSL の 2 言語で構成されます。本ドキュメントには、両者の formal EBNF と、各 production rule に対応する parser 関数 / 例文を載せています。

文法を変更したら、このドキュメントと該当 parser コードを同時に更新する規律でメンテナンスします。

記法は W3C EBNF 風で、次のとおりです。
- `A ::= B` 定義
- `A | B` 選択
- `A?` 0 or 1
- `A*` 0 回以上
- `A+` 1 回以上
- `(A B)` グループ
- `'literal'` リテラル
- `[...]` 文字クラス

## 1. Filter 式 DSL

CLI に位置引数 `<expr>` として渡される一行式です。default は DSL で、`--cbpf` を指定すると legacy tcpdump 構文に切り替わります。

### 1.1 Top-level

```ebnf
filter         ::= layer-chain where-clause? capture-clause*
layer-chain    ::= layer ('/' layer)*
where-clause   ::= 'where' or-expr
capture-clause ::= 'capture' capture-spec ('where' or-expr)?
```

| Production | parser | 例文 (accept) | 例文 (reject) |
|---|---|---|---|
| `filter` | `parser.go::parseFilter` | `eth/ipv4/tcp` | `(空文字列)` |
| `layer-chain` | `layer.go::parseLayerChain` | `eth/ipv4/tcp` | `eth//tcp` (空 layer) |
| `where-clause` | `where.go::parseWhereClause` | `... where tcp.dport == 443` | `... where` (空 expr) |
| `capture-clause` | `capture.go::parseCaptureClause` | `... capture headers+64` | `... capture` (空 spec) |

### 1.2 Layer

```ebnf
layer          ::= layer-atom quantifier?
layer-atom     ::= proto-name ('@' label)? predicate-list?
                 | '(' layer ('|' layer)+ ')'        (* alternation *)
proto-name     ::= [a-z] [a-z0-9_]*
label          ::= [a-zA-Z_] [a-zA-Z0-9_]*
quantifier     ::= '?' | '+' | '*' | '{' INT '}' | '{' INT ',' INT? '}'
```

| Production | parser | 例文 |
|---|---|---|
| `layer` | `layer.go::parseLayerItem` | `ipv4@outer[ttl==64]` / `vlan[tci==100]+` |
| `layer-atom` (proto) | `layer.go::parseProtoLeaf` | `ipv4@outer` |
| `layer-atom` (alt) | `layer.go::parseLayerAltGroup` | `(vlan\|qinq)` |
| `quantifier` | `layer.go::parseQuantifier` / `parseQuantRange` | `?` / `+` / `{1,4}` |

predicate は quantifier より前に書きます。`vlan[tci==100]+` は受け付けますが、`vlan+[tci==100]` は構文エラーです。1 つの layer に書ける `[...]` は 1 つだけで、複数の条件は `[a==1, b==2]` のようにカンマで並べます。

resolver / codegen が enforce する制約は次のとおりです。
- Alternation の alt 数は 2-4 で、先頭 layer には置けず、quantifier も付けられません。各 alt には親からの Field dispatch が必須で、NoCheck は使えません。ネストした group は flatten され、header size は alt 間で異なっていても構いません。
- `?` / `*` は親 dispatch を peek できないため、最初の layer に置けません。
- ラベルは 1 protocol あたり最大 2 個です。

### 1.3 Predicate

```ebnf
predicate-list ::= '[' predicate (',' predicate)* ']'     (* カンマは AND *)
predicate      ::= field-path op value
                 | option-segment '.valid'                (* tcp[options.valid]: option 領域が壊れていない (D-029) *)
                 | field-path 'in' value-list             (* value / integer '..' integer の OR-chain。アドレスと CIDR も書ける *)
                 | field-path 'in' '@' set-name           (* pinned-map 集合照合 *)
                 | field-path 'has' flag-name             (* codegen 非対応 (ErrNotImplemented)。bitwise & で書く *)
field-path     ::= field-name ('.' field-name)*            (* aux access: <aux>.<field>、option は options.<NAME>.<field> も可 *)
field-name     ::= [a-z] [a-z0-9_]*
op             ::= '==' | '!=' | '<' | '<=' | '>' | '>='
value          ::= integer | ipv4 | ipv4-cidr | ipv6 | ipv6-cidr | mac
value-list     ::= '[' alternative (',' alternative)* ']'
alternative    ::= value | integer '..' integer              (* 範囲は両端含む、`in` 専用 *)
set-name       ::= [a-z] [a-z0-9_]*                        (* --set NAME= で宣言した集合 *)
flag-name      ::= [A-Z] [A-Z0-9_]*
integer        ::= '-'? ('0' [xX] [0-9a-fA-F]+ | '0' [oO] [0-7]+ | [0-9]+)    (* 値域: [-2^63, 2^64)。10 進の先頭に 0 は書けない *)
ipv4           ::= INT '.' INT '.' INT '.' INT              (* 各 INT: 0..255、zero-prefix 拒否 *)
ipv4-cidr      ::= ipv4 '/' INT                             (* INT: 0..32、host bits ゼロ必須 *)
ipv6           ::= (* RFC 4291 形式、zone id (%xxx) 拒否、bracket 拒否 *)
ipv6-cidr      ::= ipv6 '/' INT                             (* INT: 0..128、host bits ゼロ必須 *)
mac            ::= [0-9a-fA-F]{2} (':' [0-9a-fA-F]{2}){5}   (* colon 区切り 6 octet *)
```

| Production | parser | 例文 |
|---|---|---|
| `predicate` (cmp) | `predicate.go::parsePredicate` | `[dport==443]`, `[src!=fe80::1]`, `[opt.next_ext == 0]` |
| `predicate` (in) | `predicate.go::parsePredicate` (`PredIn` branch) | `[dport in [80, 443]]`、`[dport in [80, 1000..2000]]` |
| `predicate` (in @set) | `predicate.go::parsePredicate` (`PredInSet` branch) | `gtp[teid in @teids]`、複合キーは `gtp[teid in @f, msg_type in @f]` のようにキーのフィールドごとに同じ set を書きます。値の組が `@f` の 1 つの entry に一致すると match します。複合キーの説明は [Set map の作成と更新](cli/sets.md) にあります。 |
| `predicate` (has) | `predicate.go::parsePredicate` (`PredHas` branch) | `[flags has SYN]` *(codegen reject)* |
| `field-path` (1-part) | `predicate.go::parseFieldPath` | `dport` / `src` |
| `field-path` (2-part = aux) | `predicate.go::parseFieldPath` | `opt.next_ext` (gtp の auxiliary header field) |
| `field-path` (3/4-part = option) | `predicate.go::parseFieldPath` | `options.MSS.value`、`options.SACK.blocks[0].left`。option の中の stack は option を経由して書きます。 |

Op の仕様は次のとおりです。
- `==` / `!=` は全 value 型で動きます。
- `<`, `<=`, `>`, `>=` は整数と IPv4 / IPv6 / MAC のアドレスリテラルで使えます。アドレスはワイヤ上のバイト列を符号なし整数として読んだ値で比べます。CIDR は `==` / `!=` だけです。

`in` の仕様は次のとおりです。
- `field in [...]` は alternative のどれか 1 つに一致すれば true です。alternative には値 (整数、IPv4 / IPv6 / MAC、CIDR) と範囲 `lo..hi` を混ぜて書けます。
- 範囲 `lo..hi` は両端を含みます。両端は 0 以上 2^64 未満の整数で、負数とアドレスは範囲の端に書けません。そのため 128 bit の field では、2^64 以上の値を含む範囲は書けません。
- 8 進は `0o` を付けて書きます。`010` のように先頭に 0 を付けた 10 進の数はエラーになります。10 と読む人と 8 と読む人がいるためです。
- 範囲の両端は、`integer` の書き方に加えて、`0b` の 2 進と、数字の間の `_` も受け付けます。たとえば `[dport in [1_000..0x7d0]]` は 1000 から 2000 までです。

`has` は parser が受け付けますが、codegen が対応していないので `ErrNotImplemented` になります。flag は where 節で `tcp.flags & 0x12 == 0x12` のように bitwise `&` で検査します。詳細は [`dsl-types.md §6.1`](./dsl-types.md#61-算術演算-----------) を参照してください。

CIDR の特例は次のとおりです。
- `/0 ==` は命令ゼロになり、常に match します。
- `/0 !=` は `Ja dsl_reject` になり、常に miss します。
- v4 の `/32` と v6 の `/128` は host match に collapse します。
- host bits 非ゼロは parse-time で reject します。`10.0.0.5/24` は不可で、`10.0.0.0/24` を要求します。`10.0.0.5/30` のような boundary 不一致もすべて reject し、エラーメッセージで `network would be 10.0.0.4/30` の形に誘導します。型仕様は [`dsl-types.md §4.5`](./dsl-types.md#45-cidr-リテラル) を参照してください。

Bracket aux predicate の仕様は次のとおりです。
- `proto[<aux>.<field> op value]` で auxiliary header の field を読みます。
- 例えば `gtp[opt.next_ext == 0]` は、GTP-U の opt block で next_ext == 0 であることを表します。
- GTP の opt のような gating 付き aux では、parser machine の state graph から extract される条件を resolver が逆算し、codegen が gate を emit します。
- gate fail、つまり aux 未抽出の場合は predicate が false になり、packet は reject されます。
- `gtp.exts` や `srv6.segments` のような aux header stack は、bracket 内では index を必須とするか、`where any/all(...)` で量化します。

### 1.4 Where 節

```ebnf
or-expr        ::= and-expr (('or' | '||') and-expr)*
and-expr       ::= not-expr (('and' | '&&') not-expr)*
not-expr       ::= ('not' | '!') not-expr | atom
atom           ::= '(' or-expr ')'
                 | bool-atom                                  (* bare Bool: tcp.syn / gtp.opt.exists / tcp.options.valid / true *)
                 | action-atom
                 | quant-atom
                 | cmp-expr                                   (* literal allowed on either side *)
bool-atom      ::= bool-literal | aux-exists | field-ref      (* Int<N> field also coerces to Bool here *)
bool-literal   ::= 'true' | 'false'
aux-exists     ::= field-ref '.' 'exists'
action-atom    ::= 'action' '==' action-value                 (* only this form: no '!=', no swapped operands *)
action-value   ::= ident                                      (* host-registered action name; see below *)
quant-atom     ::= ('any' | 'all') '(' or-expr ')'
cmp-expr       ::= cmp-operand op cmp-operand
cmp-operand    ::= arith-expr | network-literal
arith-expr     ::= arith-term (('+' | '-' | '|' | '^') arith-term)*
arith-term     ::= arith-factor (('*' | '/' | '%' | '&' | '<<' | '>>') arith-factor)*
arith-factor   ::= ('-')? integer | wide-integer | field-ref | '(' arith-expr ')'
wide-integer   ::= 'int<128>(' [0-9]+ ')'                    (* 空白なし、値域 [0, 2^128)、型は Int<128> (D-038) *)
field-ref      ::= ident index? ('.' ident index?)*           (* see field-ref shapes below *)
index          ::= '[' (integer (':' integer)? | field-ref) ']'
                                                                (* `[N]` = aux stack static index *)
                                                                (* `[lo:hi]` = bit-slice; half-open, bit 0 = MSB; see dsl-types.md §3.4 *)
                                                                (* `[<field-ref>]` = aux stack dynamic index *)
network-literal ::= ipv4 | ipv4-cidr | ipv6 | ipv6-cidr | mac
```

`action` キーワードは DSL レベルで予約された atom です。host がパケット処理完了状態を保持する 1 register を登録すれば、それをフィルタ対象にできます。XDP host (`--mode exit`) は XDP retval を completion-state register として expose します。tc host adapter は TC verdict を completion-state register として expose します。どちらも `Capabilities.Lang.Action` 経由です。右辺の `ident` は host が登録した name → int32 mapping を resolver が lookup する形です。そのため、有効な名前集合は DSL レベルのキーワードではなく host が決めます。バンドルされた XDP host adapter は `XDP_ABORTED` / `XDP_DROP` / `XDP_PASS` / `XDP_TX` / `XDP_REDIRECT` を登録します。

LHS / RHS は対称です。`cmp-expr` は両 operand に IPv4/IPv6/MAC/CIDR の network literal を許します。例えば `443 == tcp.dport`、`10.0.0.0/24 == ipv4.dst`、`fe80::1 == ipv6.src` と書けます。network literal は各 operand の先頭を lexer 値モードで読み、比較時に相手が単一の field-ref であることを検査します。ordered cmp は仕様上 reject されます。型ルールは [`dsl-types.md §6.2`](./dsl-types.md#62-比較演算------) を参照してください。

`bool-atom` 位置に `field-ref` が来た場合、その field の型が `Int<N>` であれば、C 風に Bool 文脈で `!= 0` として coerce されます。詳細は [`dsl-types.md §5.4`](./dsl-types.md#54-intn--bool-coercion-bool-文脈) を参照してください。

`bool-atom` は次の三つの形を取り得ます。下の例の 1 行目から 3 行目がその三つです。4 行目は括弧で囲んだ比較と `bool-atom` を `==` で組み合わせた形で、次の段落の後で説明します。

```
where true                              # bool-literal
where gtp.opt.exists                    # aux-exists (= aux header の抽出有無)
where tcp.dport                         # field-ref → Int<16>→Bool decay (`!= 0`)
where (tcp.dport == 443) == gtp.opt.exists   # parens 越しの bool-eq (iff)
```

括弧は内側の式の型を保持します。`(tcp.dport) == 443` は `tcp.dport == 443` と同じ整数比較で、`(tcp.dport + 1) > 444` も整数の順序比較です。Bool への `!= 0` 変換は `where` 全体や論理演算などの Bool 文脈でだけ行います。`gtp.opt.exists == true` と `true == gtp.opt.exists` はどちらも Bool 同士の比較です。

`bool-atom` を `==` / `!=` で組み合わせた form は `WAtomBoolEq` (= iff / xor) として扱われます。詳細は [`dsl-types.md §6.2`](./dsl-types.md#62-比較演算------) を参照してください。

field-ref の shape、つまり where 節で使えるフィールドアクセスは次のとおりです。

| Shape | 例 | 意味 |
|---|---|---|
| `proto.field` | `tcp.dport` | primary header の field |
| `@label.field` | `outer.src` | 同じ protocol が複数あるときの、ラベルによる識別 |
| `proto.aux.field` | `gtp.opt.next_ext` | 単発 aux header の field (auto gating) |
| `proto.aux.exists` | `gtp.opt.exists` | aux が抽出されたかを表す bool です。`where gtp.opt.exists` のように bare bool atom として書けます。 |
| `proto.options.valid` / `proto[options.valid]` | `tcp.options.valid`, `tcp[options.valid]` | 宣言された option 領域 (ipv4 の IHL、tcp の data_offset、geneve の opt_len) が壊れずに読めたかを表す bool です。領域が壊れていても packet は reject されず、option が無い扱いになるので (D-029)、壊れた packet を弾くにはこれを使います。layer が無ければ false です。 |
| `proto.stack[N].field` | `srv6.segments[0].addr` | aux header stack の N 番目 (静的 index) |
| `proto.stack[proto.f].field` | `srv6.segments[srv6.last_entry].addr` | 動的 index (parent header field 由来) |
| `proto.options.NAME.field` | `tcp.options.MSS.value` | TCP/IPv4 option lookup (`<NAME>` は declared option) |

| Production | parser | 例文 |
|---|---|---|
| `or-expr` | `where.go::parseOrExpr` | `tcp.dport == 443 or tcp.dport == 80` |
| `and-expr` / `cmp-expr` / `arith-expr` | `where.go::parseWhereExpr` | `... and ipv4.ttl > 64` / `ipv4.total_length > 100` / `ipv4.total_length - 20` |
| `not-expr` | `where.go::parseWhereNot` | `not action == XDP_DROP` |
| `action-atom` | `where.go::parseActionAtom` | `action == XDP_DROP` (fexit only) |
| `quant-atom` | `where.go::parseWhereQuantifier` | `any(srv6.segments.addr == fc00::1)` |
| `atom` | `where.go::parseWherePrimary` | `outer.dst` / `0xc0a80101` / `tcp.options.MSS.value` |

二項演算子は `parseWhereExpr` が precedence climbing で 1 つの関数にまとめて処理します。優先順位は弱い順に `or`、`and`、比較、add-class (`+` `-` `|` `^`)、mul-class (`*` `/` `%` `&` `<<` `>>`) の 5 段です。

`any` / `all` の quantifier 仕様は次のとおりです。
- `any(EXPR)` は ∃ にあたります。EXPR 内の index 無しの aux header stack 参照を iteration 変数として扱い、stack の少なくとも 1 entry が EXPR を満たすとき true になります。
- `all(EXPR)` は ∀ にあたり、全 entry が EXPR を満たすとき true になります。
- iteration 変数として、EXPR 内に index 無しの stack 参照を 1 個だけ要求します。複数または 0 個は parse-time error です。
- [`dsl-internals.md` §5.5](./dsl-internals.md#55-any-と-all-を展開する) の bpf_loop の条件に当てはまる式を除き、静的 unroll で stack capacity 回反復します。SRv6 segments のような parent-count 系は、per-iter `iter < parent.last_entry+1` の guard を入れて、実 entry 数を超えた walk が誤 match しないよう保護します。
- 例えば `where any(srv6.segments.addr == fc00::1)` は、経路に該当 segment が含まれることを表します。`any` / `all` の対象は aux header stack だけです。`vlan+` のような量化 layer の各 header は対象にならないので、`eth/vlan@v+/ipv4/tcp where all(v.tci < 4096)` は parse-time error になります。

制約は次のとおりです。
- 算術ネストは 16 段 (`maxArithDepth`) までで、17 段以上は ErrNotImplemented になります。比較の両辺がともに 16 段の場合と、`Bool == Bool` の内側で上限が下がる場合は [`dsl-usage.md` の演算子の節](./dsl-usage.md#演算子) にまとめています。
- `action == NAME` は、host 側で `Capabilities.Lang` の `Action` map と `ActionFetcher` を提供しているときのみ使えます。XDP の場合は fexit attach (`--mode exit`) で `pkg/kunai/host/xdp.FexitCapabilities()` 経由で有効化されます。
- 同 protocol が 2 段以上ある場合、`proto.field` だけでは ambiguous になるため `@label.field` が必須です。
- aux predicate、stack の index 参照、options lookup は、wrapper protocol の中身を見るため、protocol 側の `out` parameter declaration が必要です。詳細は `dsl-internals.md §6` を参照してください。
- Aux 系の補助関数 / stack walk は bracket form (`proto[...]`) と where form の両方で動きます。aux field に対しても、整数比較に加えてアドレスや CIDR のリテラルとの比較が書けます。例えば `srv6[segments[0].addr == fc00::/16]` や `where any(srv6.segments.addr == fc00::/16)` と書けます。

### 1.5 Capture 節

```ebnf
capture-spec   ::= 'all'
                 | 'headers' ('+' INT)?
                 | 'absolute' INT
                 | IDENT ('+' INT)?                 (* layer label or protocol name *)
                 | field-ref (',' field-ref)*       (* parser only, codegen reject *)
```

| Production | parser | 例文 |
|---|---|---|
| `capture-spec` | `capture.go::parseCaptureSpec` | `all` / `headers` / `headers+64` / `inner+64` / `ipv4` / `absolute 96` |
| `CapToLayer` | `capture.go::parseCaptureIdent` | `inner` (label) / `ipv4` (proto, chain 内 1 つだけのとき) |
| `CapAbsolute` | `capture.go::parseCaptureIdent` (`text == "absolute"`) | `absolute 96` |
| (CapFields) | `capture.go::parseCaptureSpec` (`CapFields` branch) | `tcp.flags, ipv4.dst` *(codegen reject)* |

意味論は次のとおりです。
- `headers (+N)?` は、chain 全 layer の固定 header 合計に、指定があれば任意の N bytes を加えた範囲を capture します。
- `<label_or_proto> (+N)?` は、指定 layer の末尾までを、指定があれば任意の N bytes を加えて capture します。label が複数候補にマッチする protocol 名なら ambiguous error になり、chain 内に存在しなければ unknown error になります。
- `absolute N` は先頭固定の N bytes を capture します。chain shape に依存せず、quantifier 制約もありません。

制約は次のとおりです。
- 量化 layer (`?`/`+`/`*`/`{n,m}`) を含む filter の `headers (+N)?` / `<label_or_proto> (+N)?` は、量化 layer が最大数マッチした場合の長さを上限として capture します。layer が少ないパケットでは、その分だけ余分に capture されます。詳しくは [`dsl-usage.md`](./dsl-usage.md) の capture 節を参照してください。
- per-capture の `where` は filter 全体の `where` と AND 合成されます。
- `absolute` は capture 内の contextual keyword です。label が `absolute` という名前と衝突する稀なケースでは、`absolute+0` で label 解釈を強制できます。

## 2. p4lite Vocab DSL

`pkg/kunai/protocols/*.p4` の中身を parse します。[P4-16 仕様](https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html) の strict subset です。

### 2.1 Top-level

```ebnf
file           ::= top-decl*
top-decl       ::= header-decl | const-decl | extern-decl | parser-decl
extern-decl    ::= 'extern' ident '{' opaque-body '}'        (* body skipped; the vocab loader does not read it *)
```

| Production | parser | 例文 |
|---|---|---|
| `file` | `vocab/p4lite/parser.go::Parse` | (proto file 全体) |

Reject keywords (`vocab/p4lite/lexer.go::rejectedKeywords`) は `action`, `table`, `control`, `apply` です。`extern` はどの名前でも受理されますが、本体は opaque-skip され、vocab loader は宣言を読みません。parser block の中でインスタンス化できる extern は `ParserCounter` だけです。`ParserCounter` は mechanism 8 に対応します。

### 2.2 Header

```ebnf
header-decl    ::= 'header' ident '{' field+ '}'
field          ::= 'bit' '<' INT '>' ident ';'
```

| Production | parser | 例文 |
|---|---|---|
| `header-decl` | `vocab/p4lite/parser.go::parseHeader` | `header eth_h { bit<48> dst; ... }` |

制約は次のとおりです。
- `bit<N>` の N は 1..2048 です。
- 全 field の bit 合計は byte の倍数で、loader が enforce します。
- primary header 名は `<filename>_h` です。例えば `mpls.p4` なら `mpls_h` になります。
- field 型は `bit<N>` のみです。`int<N>` / `varbit<N>` / `bool` field は、P4 の範囲内ですが p4lite では除外しており未対応です。

### 2.3 Const

```ebnf
const-decl     ::= 'const' const-type ident '=' literal ';'
const-type     ::= 'bit' '<' INT '>' | 'bool'
literal        ::= integer | 'true' | 'false'
```

| Production | parser | 例文 |
|---|---|---|
| `const-decl` | `vocab/p4lite/parser.go::parseConst` | `const bit<16> KUNAI_IPV4_ETH_ETHERTYPE = 0x0800;` |

Dispatch 命名規約は次のとおりです。loader が `vocab/loader.go` 内の regex で classify します。inter-layer dispatch の const には `KUNAI_` 接頭辞が必須で、loader は接頭辞を剥がしてから regex に掛けます。routing_type や option kind のような value-only const と、`MAX_DEPTH` や `CHAIN_END` のような構造 const は無印です。

| 名前パターン | regex | 意味 |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `reField` | 親の `field` がこの値のとき、自分にディスパッチします。 |
| `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT[_NAME]` | `reField` + `reAltDispatch` | 同じ edge の追加受理値です。base const の `AltValues` にマージされ、いずれかの値に一致すればディスパッチします。`<NAME>` は値の出自を示す説明で、たとえば `KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY = 8472` のように付けます。番号形式の `_ALT<n>` はエラーになります。`_alt` はフィールド名の末尾として予約されています。 |
| `KUNAI_<SELF>_<PARENT>_NO_CHECK = true` | `reNoCheck` | 検査せずに blind cast します。 |
| `<SELF>_MAX_DEPTH = N` | `reMaxDepth` | open な quantifier (`+`、`*`、`{n,}`) が表す instance の数と、その protocol の parser loop の反復の上限です。既定は 8 です。loader が受け付ける最大は 64 で、codegen は用途ごとにそれより低い上限を設けます。上限の一覧は [`dsl-internals.md` §6.6](./dsl-internals.md#66-反復の上限を一覧する) にあります。 |
| `<SELF>_CHAIN_END_<FIELD> = V` | `reChainEnd` | MPLS の s-bit のような chain の終了条件です。 |

`<SELF>_<PARENT>_SANITY_<TYPE>` という名前の const は使えません。値の検査は、parser block 内で `transition select(field) { v: accept; default: reject; }` 形式の self-validating dispatch として declare します。loader は `reSanityName` regex でこの形の名前を見つけると、明示エラーで拒否します。

制約は次のとおりです。
- bit 幅は 1..64 で、値は uint64 で保持します。
- 整数リテラルは 10 進と `0x` の 16 進のみです。`0b` バイナリ、`0o` 8 進、sized literal `8w0xff` は未対応です。
- `A + 1` のような式や名前参照は不可です。

### 2.4 Parser fragment

```ebnf
parser-decl    ::= 'parser' ident '(' params ')' '{' counter-decl? state+ '}'
params         ::= param (',' param)*
param          ::= 'packet_in' ident
                 | 'out' type-ref ident
type-ref       ::= ident ('[' INT ']')?              (* header stack *)
counter-decl   ::= 'ParserCounter' '(' ')' ident ';'  (* mechanism 8: pc; declared once, scoped to the parser block *)
state          ::= 'state' ident '{' stmt* transition '}'
stmt           ::= ident '.' 'extract' '(' arg ')' ';'                                   (* primary / aux header extract *)
                 | 'pkt' '.' 'advance' '(' advance-arg ')' ';'                           (* mechanism 1 / 8 trailer skip *)
                 | ident '.' counter-op ';'                                              (* mechanism 8 ParserCounter ops: pc.set / pc.decrement *)
arg            ::= ident ('.' ident)?                (* ident or ident.next *)
advance-arg    ::= integer                                                               (* template C: literal byte count *)
                 | '(' '(' 'bit' '<' INT '>' ')' field-operand ')' '<<' integer
                                                                                          (* template A: ((bit<N>)(hdr.<F> - K)) << S or ((bit<N>)(hdr.<F> & MASK)) << S *)
                 | '(' '(' 'bit' '<' INT '>' ')' lookahead-slice ')' '<<' integer
                                                                                          (* template B: lookahead-driven trailer (TCP TLV options length byte) *)
field-operand  ::= '(' ident '.' ident ('-' integer | '&' integer) ')'                   (* subtract form (IPv4 IHL / TCP data_offset) or mask form (IPv6 / SRH hdr_ext_len) *)
lookahead-expr ::= 'pkt' '.' 'lookahead' '<' 'bit' '<' INT '>' '>' '(' ')'
lookahead-slice ::= lookahead-expr '[' INT ':' INT ']'                                   (* required slice, written [hi:lo]: inclusive, bit 0 = LSB, hi >= lo *)
counter-op     ::= 'set' '(' counter-set-arg ')'
                 | 'decrement' '(' counter-decrement-arg ')'
counter-set-arg ::= '(' '(' 'bit' '<' INT '>' ')' field-operand ')' '<<' integer         (* shifted form, same shape as template A: pc.set(((bit<N>)(hdr.<F> - K)) << S) *)
                 | '(' 'bit' '<' INT '>' ')' '(' ident '.' ident ('+' integer)? ')'       (* bare-cast form, an element count without a shift: pc.set((bit<N>)(hdr.<F> + K)) *)
counter-decrement-arg ::= integer                                                         (* pc.decrement(<INT>) *)
                 | ident '.' ident                                                        (* pc.decrement(<aux>.<field>) *)
                 | '(' 'bit' '<' INT '>' ')' lookahead-slice                              (* pc.decrement((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) *)
transition     ::= 'transition' transition-target ';'
transition-target ::= 'accept' | 'reject' | ident
                 | 'select' '(' key-list ')' '{' case+ '}'
key-list       ::= key (',' key)*
key            ::= ident ('.' ident)*                                                    (* dotted field path *)
                 | lookahead-expr                                                         (* pkt.lookahead<bit<N>>() as a select key; a bit-slice is not accepted here *)
                 | ident '.' 'is_zero' '(' ')'                                            (* pc.is_zero() — bool match-key, paired with `true` / `false` cases *)
case           ::= case-keyset ':' transition-target ';'
case-keyset    ::= integer | 'true' | 'false' | '_' | 'default'
                 | '(' case-keyset (',' case-keyset)* ')'
```

| Production | parser | 例文 |
|---|---|---|
| `parser-decl` | `vocab/p4lite/parser.go::parseParser` | `parser EthParser(packet_in pkt, out eth_h hdr) {...}` |
| `state` | `vocab/p4lite/parser.go::parseState` | `state start { pkt.extract(hdr); transition accept; }` |
| `transition` | `vocab/p4lite/parser.go::parseTransition` | `transition select(eth.ethertype) { 0x0800: ipv4; default: reject; }` |

制約は次のとおりです。
- 引数 direction は `packet_in` / `out` のみで、`in` / `inout` は未対応です。
- statement は `obj.extract(target)` / `obj.extract(target.next)` / `pkt.advance(...)` / `pc.set(...)` / `pc.decrement(...)` のみです。`verify` / 代入文 / `if` / `else` などは未対応です。詳細は `vocab/p4lite/conformance_test.go::TestSubsetRejectsParserStatementsBeyondExtract` を参照してください。
- `pkt.advance` の template は次の 3 種です。
  - template A の `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` は、IPv4 IHL や TCP data_offset のように、primary header の field × scale で trailer 長を決めます。`- K` の代わりに `& MASK` と書く mask 形 `pkt.advance(((bit<N>)(hdr.<F> & MASK)) << S)` もあります。詳細は internals §6.5 mechanism 1 を参照してください。
  - template B の `pkt.advance(((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) << S)` は、TCP TLV options のように、wire 上の length byte を peek して advance します。slice は省略できません。`[hi:lo]` の順に書き、bit 0 が最下位 bit で両端を含みます。`[0:7]` のような逆順は `use [hi:lo] convention` のエラーになります。詳細は §6.5 mechanism 7 を参照してください。
  - template C の `pkt.advance(<INT>)` は固定 byte 数で、`pkt.advance(8)` などと書きます。
- `pc.set(...)` は parser block の start state でのみ呼べます。counter は per-parser-invocation で 0 に初期化され、変更は 1 回限りです。
- `pc.set` の引数は 2 形です。byte 数を入れる shift 形は template A と同じ `pc.set(((bit<N>)(hdr.<F> - K)) << S)` か、その mask 形です。要素数を入れる bare-cast 形は `pc.set((bit<N>)(hdr.<F> + K))` で、shift がなく `+ K` は省略できます。`pc.set(hdr.<F>)` のように field 名だけを渡す形はありません。
- `pc.decrement(N)` / `pc.decrement(<aux>.<field>)` / `pc.decrement((bit<N>)pkt.lookahead<bit<M>>()[hi:lo])` は self-loop の反復毎に呼びます。zero に到達した時点で `select(pc.is_zero())` の `true` ケースが発火します。
- `select` の key に書く `pkt.lookahead<bit<N>>()` には slice を付けられません。
- `select` case は、整数、1-key bool match の場合の `true`/`false`、`_`、`default`、tuple のみです。同じファイルで宣言した整数の named const も case に書けます。mask の `val &&& mask` と range の `a..b` は未対応です。

convention として、bundled vocab は vlan / udp / icmp などの固定 size protocol でも、trivial block を declare します。block は常に `parser <Proto>Parser(...) { state start { pkt.extract(hdr); transition accept; } }` の形です。loader は `isTrivialMachine` で同 shape を検出し、legacy fixed-size codegen path である `ParseStateMachine = nil` に集約します。block の有無で生成 BPF は変わりませんが、全 vocab が同じ header + const + parser block の 3 段構成になります。`make p4c-check` も自然に通ります。

### 2.5 例文ファイル

最小の vocab 例として、`pkg/kunai/protocols/eth.p4` の抜粋を示します。

```p4
header eth_h {
    bit<48> dst;
    bit<48> src;
    bit<16> ethertype;
}

const bool KUNAI_ETH_MPLS_NO_CHECK = true;

parser EthParser(packet_in pkt, out eth_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

## 3. メンテナンス規約

文法の変更を入れるときは、以下を同じ PR で行います。

1. 本ファイルの該当 EBNF rule を更新します。
2. `pkg/kunai/parser/` または `pkg/kunai/vocab/p4lite/` の parser 関数を修正します。
3. 例文表、つまり本ファイルの例文列を更新します。
4. 型に関わる変更なら [`dsl-types.md`](./dsl-types.md) も更新します。

この文書と parser の食い違いを検出する自動テストはありません。同期は手動のレビューで保ちます。コードブロックの中で `# compile できる` または `# ErrNotImplemented` で終わる例文だけは、`TestDocMarkedDSLExamples` が実際に compile して確かめます。

## Chain root convention

DSL の `layer-chain` は grammar 上 root を制約しませんが、operational semantic としては次のとおりです。

- Ethernet 経由の packet を XDP/TC で受け取る前提では、chain は `eth/...` で始めます。tc clsact でも filter が読む packet は Ethernet header から始まります。
- VLAN/QinQ stacking なら `eth/(vlan|qinq)/...` とします。
- VXLAN inner なら、outer + inner で `eth/ipv4/udp/vxlan/eth/...` とします。

例外は次のとおりです。

- cgroup-skb と netfilter のターゲットでは packet が network header (L3) 始まりなので、`ipv4/...` / `ipv6/...` 起点が正しい chain です。`eth` 起点は逆に warning になり、誤った offset を読みます。
- vocab 学習目的で、自前 testing として特定 protocol だけ codegen を確認したい時は、短 chain も valid です。

XDP と tc では、root が `eth` 以外の短 chain は resolver で warning が出ますが、compile は通ります。cgroup-skb と netfilter では、root が `ipv4` と `ipv6` 以外のときに warning が出ます。

## 4. 参考

- [P4-16 v1.2.5 公式仕様](https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html) では、BNF は Appendix G の P4 grammar にあります。
- [p4c parser grammar](https://github.com/p4lang/p4c/blob/main/frontends/parsers/p4/p4parser.ypp)
- [`dsl-usage.md`](./dsl-usage.md) はエンドユーザー向けガイドで、本ドキュメントのカジュアル版です。
- [`pkg/kunai/vocab/p4lite/conformance_test.go`](../../pkg/kunai/vocab/p4lite/conformance_test.go) は p4lite が拒否する P4-16 構文を pin する test で、subset boundary の正規定義です。
