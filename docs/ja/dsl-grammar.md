# DSL 文法定義

bpf-ninja の DSL は filter 式 DSL と p4lite vocab DSL の 2 言語で構成されます。本ドキュメントには両者の正式な EBNF と、各 production rule に対応する parser 関数 / 例文を載せています。

文法を変更したら、このドキュメントと該当 parser コードを同時に更新する規約で維持します。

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

CLI に位置引数 `<expr>` として渡される一行式です。デフォルトは DSL で、`--cbpf` を指定すると legacy tcpdump 構文に切り替わります。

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
                 | '(' layer ('|' layer)+ ')'        (* 選択 (alternation) *)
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

resolver / codegen が強制する制約は次のとおりです。
- Alternation の alt 数は 2-4 で、先頭 layer には置けず、quantifier も付けられません。各 alt には親からの Field dispatch が必須で、NoCheck は使えません。ネストした group は平坦化 (flatten) され、ヘッダサイズは alt 間で異なっていても構いません。
- `?` / `*` は親 dispatch を peek できないため、最初の layer に置けません。
- ラベルは 1 protocol あたり最大 2 個です。

### 1.3 Predicate

```ebnf
predicate-list ::= '[' predicate (',' predicate)* ']'     (* カンマは AND *)
predicate      ::= field-path op value
                 | option-segment '.valid'                (* tcp[options.valid]: option 領域が壊れていない (D-029) *)
                 | field-path 'in' value-list             (* value / integer '..' integer の OR-chain。アドレスと CIDR も書ける *)
                 | field-path 'in' '@' set-name           (* pinned-map 集合照合 *)
field-path     ::= field-name ('.' field-name)*            (* aux access: <aux>.<field>、option は options.<NAME>.<field> も可 *)
field-name     ::= [a-z] [a-z0-9_]*
op             ::= '==' | '!=' | '<' | '<=' | '>' | '>='
value          ::= integer | ipv4 | ipv4-cidr | ipv6 | ipv6-cidr | mac
                 | const-name                            (* field の enum bit<N> が宣言する名前付き定数 *)
value-list     ::= '[' alternative (',' alternative)* ']'
alternative    ::= value | integer '..' integer              (* 範囲は両端含む、`in` 専用 *)
set-name       ::= [a-z] [a-z0-9_]*                        (* --set NAME= で宣言した集合 *)
const-name     ::= [A-Za-z_] [A-Za-z0-9_]*               (* 大文字と小文字を区別する。例: SYN、ECHO_REQUEST *)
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
| `predicate` (in @set) | `predicate.go::parsePredicate` (`PredInSet` branch) | `gtp[teid in @teids]`、複合キーは `gtp[teid in @f, msg_type in @f]` のようにキーのフィールドごとに同じ set を書きます。値の組が `@f` の 1 つの entry に一致すると match します。複合キーの説明は [フィルタ用の set を作成して更新する](cli/sets.md) にあります。 |
| `predicate` (名前付き定数) | `predicate.go::parsePredicate` | `tcp[flags == SYN]`、`icmp[type in [ECHO_REQUEST, ECHO_REPLY]]` |
| `field-path` (1-part) | `predicate.go::parseFieldPath` | `dport` / `src` |
| `field-path` (2-part = aux) | `predicate.go::parseFieldPath` | `opt.next_ext` (gtp の auxiliary header field) |
| `field-path` (3/4-part = option) | `predicate.go::parseFieldPath` | `options.MSS.value`、`options.SACK.blocks[0].left`。option の中の stack は option を経由して書きます。 |

演算子 `==` と `!=` はすべての value 型で使えます。`<`、`<=`、`>`、`>=` は整数と IPv4 / IPv6 / MAC のアドレスリテラルで使え、アドレスはワイヤ上のバイト列を符号なし整数として比べます。CIDR は `==` と `!=` だけです。

`field in [...]` は alternative のどれか 1 つに一致すれば true です。alternative には値 (整数、IPv4 / IPv6 / MAC、CIDR) と範囲 `lo..hi` を混ぜて書けます。範囲は両端を含み、両端は 0 以上 2^64 未満の整数に限ります。負数とアドレスは範囲の端に書けないため、128 bit の field では 2^64 以上の値を含む範囲は書けません。

8 進は `0o` を付けて書き、`010` のように先頭に 0 を付けた 10 進は 10 と 8 で解釈が割れるためエラーになります。範囲の両端は `integer` の書き方に加え、`0b` の 2 進と数字の間の `_` も受け付けます。たとえば `[dport in [1_000..0x7d0]]` は 1000 から 2000 までです。

`const-name` は、field の型が vocab の `enum bit<N>` のときに、その enum が宣言する名前です。`tcp[flags == SYN]` は `tcp[flags == 2]` と同じ述語になります。field ごとの名前は `bpf-ninja --dsl-help <proto>` で一覧できます。規則は [Kunai DSL の型と演算の規則 (§4.8)](./dsl-types.md#48-名前付き定数) を参照してください。

flag を検査する述語はありません。flag は where 節で `tcp.flags & SYN != 0` のように bitwise `&` で検査します。SYN が立っていて ACK が立っていないことは `tcp.flags & (SYN | ACK) == SYN` と書きます。詳細は [Kunai DSL の型と演算の規則 (§6.1)](./dsl-types.md#61-算術演算-----------) を参照してください。

CIDR の特例は次のとおりです。型仕様は [Kunai DSL の型と演算の規則 (§4.5)](./dsl-types.md#45-cidr-リテラル) を参照してください。

| CIDR の形 | 扱い |
|---|---|
| `/0 ==` | 命令ゼロになり、常に一致します。 |
| `/0 !=` | `Ja dsl_reject` になり、常に不一致になります。 |
| v4 の `/32`、v6 の `/128` | host match に畳み込まれます。 |
| host bits が非ゼロ | パース時に拒否します。`10.0.0.5/24` ではなく `10.0.0.0/24` を要求し、`10.0.0.5/30` のような境界不一致も `network would be 10.0.0.4/30` と案内して拒否します。 |

bracket aux predicate の `proto[<aux>.<field> op value]` は auxiliary header の field を読み、`gtp[opt.next_ext == 0]` は GTP-U opt block の `next_ext == 0` を表します。GTP の `opt` のような gating 付き aux では resolver が state graph から抽出条件を逆算し、codegen が gate を生成します。gate に失敗して aux が未抽出のときは predicate が false になり、パケットは拒否されます。`gtp.exts` や `srv6.segments` のような aux header stack は bracket 内で index を付けるか、`where any/all(...)` で量化します。

### 1.4 Where 節

```ebnf
or-expr        ::= and-expr (('or' | '||') and-expr)*
and-expr       ::= not-expr (('and' | '&&') not-expr)*
not-expr       ::= ('not' | '!') not-expr | atom
atom           ::= '(' or-expr ')'
                 | bool-atom                                  (* 裸の Bool: tcp.syn / gtp.opt.exists / tcp.options.valid / true *)
                 | action-atom
                 | quant-atom
                 | cmp-expr                                   (* リテラルは左右どちらにも書ける *)
bool-atom      ::= bool-literal | aux-exists | field-ref      (* Int<N> field もここでは Bool に暗黙変換される *)
bool-literal   ::= 'true' | 'false'
aux-exists     ::= field-ref '.' 'exists'
action-atom    ::= 'action' '==' action-value                 (* この形のみ: '!=' や左右入替は不可 *)
action-value   ::= ident                                      (* host 登録済みの action 名。後述 *)
quant-atom     ::= ('any' | 'all') '(' or-expr ')'
cmp-expr       ::= cmp-operand op cmp-operand
cmp-operand    ::= arith-expr | network-literal
arith-expr     ::= arith-term (('+' | '-' | '|' | '^') arith-term)*
arith-term     ::= arith-factor (('*' | '/' | '%' | '&' | '<<' | '>>') arith-factor)*
arith-factor   ::= ('-')? integer | wide-integer | builtin-call | field-ref | const-name | '(' arith-expr ')'
                                                                (* const-name = 同じ比較の field の enum が宣言する名前付き定数 (dsl-types.md §4.8) *)
builtin-call   ::= 'pkt_len' '(' ')'                          (* パケット全長、型は Int<32> (D-056)。予約語ではない *)
wide-integer   ::= 'int<128>(' [0-9]+ ')'                    (* 空白なし、値域 [0, 2^128)、型は Int<128> (D-038) *)
field-ref      ::= ident index? ('.' ident index?)*           (* field-ref の形は後述 *)
index          ::= '[' (integer (':' integer)? | field-ref) ']'
                                                                (* `[N]` = aux stack の静的 index *)
                                                                (* `[lo:hi]` = bit-slice。半開区間、bit 0 = MSB。dsl-types.md §3.4 を参照 *)
                                                                (* `[<field-ref>]` = aux stack の動的 index *)
network-literal ::= ipv4 | ipv4-cidr | ipv6 | ipv6-cidr | mac
```

#### action と比較式

`action` キーワードは DSL レベルで予約された atom で、host がパケット処理完了状態を保持する 1 register を登録すれば、それをフィルタ対象にできる機能です。XDP host (`--mode exit`) が XDP retval を、tc host adapter が TC verdict を、それぞれ completion-state register として `Capabilities.Lang.Action` 経由で公開します。

右辺の `ident` は host が登録した name → int32 mapping を resolver が lookup するため、有効な名前集合は DSL レベルのキーワードではなく host が決めます。同梱の XDP host adapter は `XDP_ABORTED` / `XDP_DROP` / `XDP_PASS` / `XDP_TX` / `XDP_REDIRECT` を登録します。

LHS / RHS は対称です。`cmp-expr` は両 operand に IPv4/IPv6/MAC/CIDR の network literal を許容します。例えば `443 == tcp.dport`、`10.0.0.0/24 == ipv4.dst`、`fe80::1 == ipv6.src` と書けます。network literal は各 operand の先頭を lexer 値モードで読み、比較時に相手が単一の field-ref であることを検査します。順序比較は仕様上拒否されます。型ルールは [Kunai DSL の型と演算の規則 (§6.2)](./dsl-types.md#62-比較演算------) を参照してください。

#### Bool 文脈と括弧

`bool-atom` 位置に `field-ref` が来た場合、その field の型が `Int<N>` であれば、C 風に Bool 文脈で `!= 0` として coerce されます。詳細は [Kunai DSL の型と演算の規則 (§5.4)](./dsl-types.md#54-intn--bool-coercion-bool-文脈) を参照してください。

`bool-atom` は次の三つの形を取り得ます。下の例の 1 行目から 3 行目がその三つです。4 行目は括弧で囲んだ比較と `bool-atom` を `==` で組み合わせた形で、次の段落の後で説明します。

```
where true                              # bool-literal
where gtp.opt.exists                    # aux-exists (= aux header の抽出有無)
where tcp.dport                         # field-ref → Int<16>→Bool decay (`!= 0`)
where (tcp.dport == 443) == gtp.opt.exists   # parens 越しの bool-eq (iff)
```

括弧は内側の式の型を保持します。`(tcp.dport) == 443` は `tcp.dport == 443` と同じ整数比較で、`(tcp.dport + 1) > 444` も整数の順序比較です。Bool への `!= 0` 変換は `where` 全体や論理演算などの Bool 文脈でだけ行います。`gtp.opt.exists == true` と `true == gtp.opt.exists` はどちらも Bool 同士の比較です。

`bool-atom` を `==` / `!=` で組み合わせた形式は `WAtomBoolEq` (= iff / xor) として扱われます。詳細は [Kunai DSL の型と演算の規則 (§6.2)](./dsl-types.md#62-比較演算------) を参照してください。

#### field-ref と演算子の優先順位

field-ref の shape、つまり where 節で使えるフィールドアクセスは次のとおりです。

| Shape | 例 | 意味 |
|---|---|---|
| `proto.field` | `tcp.dport` | primary header の field |
| `@label.field` | `outer.src` | 同じ protocol が複数あるときのラベルによる識別 |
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

#### 量化子と制約

`any(EXPR)` は補助ヘッダーのスタックに `EXPR` を満たす要素があれば真になります。
`all(EXPR)` は全要素を保持でき、すべてが `EXPR` を満たすときに真になります。
同じスタックへの添字なしの参照は複数書けます。反復するスタックが 1 つに決まらなければ、リゾルバーが型エラーを返します。

[Kunai コンパイラのパイプラインを読む (§5.5)](./dsl-conditions.md#55-any-と-all-を展開する) の `bpf_loop` 条件に当てはまる式を除き、静的 unroll で stack capacity 回反復します。SRv6 segments のような parent-count 系では、反復ごとに `iter < parent.last_entry+1` の guard を入れて実 entry 数を超えた誤 match を防ぎます。たとえば `where any(srv6.segments.addr == fc00::1)` は経路に該当 segment が含まれることを表します。`any` / `all` の対象は aux header stack だけで、`vlan+` のような量化 layer の各 header には使えないため、`eth/vlan@v+/ipv4/tcp where all(v.tci < 4096)` は型エラーです。

where 節の主な制約は次のとおりです。

| 項目 | 制約 |
|---|---|
| 算術ネスト | 16 段 (`maxArithDepth`) までで、17 段以上は `ErrNotImplemented` です。比較の両辺がともに 16 段のときと `Bool == Bool` の内側で上限が下がる件は [bpf-ninja DSL 利用ガイドの演算子の節](./dsl-usage.md#演算子) にまとめています。 |
| `action == NAME` | host 側が `Capabilities.Lang` の `Action` map と `ActionFetcher` を提供するときのみ使えます。XDP は fexit attach (`--mode exit`) で `pkg/kunai/host/xdp.FexitCapabilities()` 経由で有効になります。 |
| 同 protocol の複数段 | `proto.field` だけでは曖昧になるため `@label.field` が必須です。 |
| aux / stack / options | wrapper protocol の中身を見るため、protocol 側の `out` parameter declaration が必要です ([§6 可変長ヘッダーの走査](dsl-walk.md))。 |
| bracket と where の対応 | aux の補助関数と stack walk は bracket (`proto[...]`) と where の両方で動きます。aux field には整数比較に加え、`srv6[segments[0].addr == fc00::/16]` や `where any(srv6.segments.addr == fc00::/16)` のようにアドレスや CIDR も書けます。 |

### 1.5 Capture 節

```ebnf
capture-spec   ::= 'all'
                 | 'headers' ('+' INT)?
                 | 'absolute' INT
                 | IDENT ('+' INT)?                 (* layer ラベルまたはプロトコル名 *)
                 | field-ref (',' field-ref)*       (* parser のみ受理、codegen は拒否 *)
```

| Production | parser | 例文 |
|---|---|---|
| `capture-spec` | `capture.go::parseCaptureSpec` | `all` / `headers` / `headers+64` / `inner+64` / `ipv4` / `absolute 96` |
| `CapToLayer` | `capture.go::parseCaptureIdent` | `inner` (label) / `ipv4` (proto, chain 内 1 つだけのとき) |
| `CapAbsolute` | `capture.go::parseCaptureIdent` (`text == "absolute"`) | `absolute 96` |
| (CapFields) | `capture.go::parseCaptureSpec` (`CapFields` branch) | `tcp.flags, ipv4.dst` *(codegen reject)* |

意味論は次のとおりです。
- `headers (+N)?` は、chain 内の全 layer の固定 header の合計に、指定があれば任意の N バイトを加えた範囲をキャプチャします。
- `<label_or_proto> (+N)?` は、指定した layer の末尾までを、指定があれば任意の N バイトを加えてキャプチャします。label が複数の候補にマッチする protocol 名であれば ambiguous error、chain 内に存在しなければ unknown error になります。
- `absolute N` は先頭から固定の N バイトをキャプチャします。chain shape に依存せず、quantifier の制約もありませんが、解決後のキャプチャ長は最大 `65535` バイト (16 bit の `caplen` 上限) までです。

制約は次のとおりです。
- 量化 layer (`?`/`+`/`*`/`{n,m}`) を含む filter の `headers (+N)?` / `<label_or_proto> (+N)?` は、量化 layer が最大数マッチしたときの長さを上限としてキャプチャします。layer が少ないパケットでは、その分だけ余分にキャプチャされます。詳しくは [フィルタ式の書き方と実例](./dsl-usage.md) のキャプチャの節を参照してください。
- キャプチャごとの `where` は filter 全体の `where` と AND で合成されます。
- `absolute` はキャプチャ内の文脈依存キーワードです。label 名が `absolute` と衝突する稀なケースでは、`absolute+0` で label としての解釈を強制できます。

## 2. p4lite Vocab DSL

`pkg/kunai/protocols/*.p4` の中身を解析します。[P4-16 仕様](https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html) の厳密なサブセットです。

### 2.1 Top-level

```ebnf
file           ::= top-decl*
top-decl       ::= header-decl | enum-decl | const-decl | extern-decl | parser-decl
extern-decl    ::= 'extern' ident '{' opaque-body '}'        (* 本体は読み飛ばされ、vocab loader は読まない *)
```

| Production | parser | 例文 |
|---|---|---|
| `file` | `vocab/p4lite/parser.go::Parse` | (proto ファイル全体) |

拒否キーワード (`vocab/p4lite/lexer.go::rejectedKeywords`) は `action`、`table`、`control`、`apply` です。`extern` はどの名前でも受理されますが、本体は opaque-skip され、vocab loader は宣言を読みません。parser block の中でインスタンス化できる extern は `ParserCounter` だけです。`ParserCounter` は mechanism 8 に対応します。

### 2.2 Header

```ebnf
header-decl    ::= 'header' ident '{' field+ '}'
field          ::= field-type ident ';'
field-type     ::= 'bit' '<' INT '>' | ident                 (* ident = 先に宣言した enum の名前 *)
enum-decl      ::= 'enum' 'bit' '<' INT '>' ident '{' enum-member (',' enum-member)* ','? '}'
enum-member    ::= ident '=' integer
```

| Production | parser | 例文 |
|---|---|---|
| `header-decl` | `vocab/p4lite/parser.go::parseHeader` | `header eth_h { bit<48> dst; ... }` |
| `enum-decl` | `vocab/p4lite/parser.go::parseEnum` | `enum bit<8> icmp_type_t { ECHO_REPLY = 0, ECHO_REQUEST = 8, }` |

制約は次のとおりです。
- `bit<N>` の N は 1..2048 です。
- 全 field の bit 数の合計はバイトの倍数で、loader がそれを強制します。
- primary header 名は `<filename>_h` です。例えば `mpls.p4` なら `mpls_h` になります。
- field 型は `bit<N>` か、先に宣言した `enum bit<N>` の名前です。`int<N>` / `varbit<N>` / `bool` の field は P4 の範囲内ですが、p4lite では除外しており、未対応です。
- `enum` は P4-16 の serializable enum (`enum bit<N>`、N は 1..64) だけです。member には値が必須で、値は `bit<N>` に収まる必要があります。値の無い `enum E { A, B }` と、enum への annotation は拒否します。
- top level の名前は、file の中の header、enum、const、extern、parser を通して一意です。空の enum と、同じ名前の member も拒否します。member の名前が `_`、P4-16 の予約語、Kunai の filter 言語の語 (`and`、`any`、`exists` など) のときも拒否します。

### 2.3 Const

```ebnf
const-decl     ::= 'const' const-type ident '=' literal ';'
const-type     ::= 'bit' '<' INT '>' | 'bool'
literal        ::= integer | 'true' | 'false'
```

| Production | parser | 例文 |
|---|---|---|
| `const-decl` | `vocab/p4lite/parser.go::parseConst` | `const bit<16> KUNAI_IPV4_ETH_ETHERTYPE = 0x0800;` |

Dispatch の命名規約は次のとおりです。loader が `vocab/loader.go` 内の regex で分類します。inter-layer dispatch の const には `KUNAI_` 接頭辞が必須で、loader は接頭辞を剥がしてから regex に掛けます。routing_type や option kind のような value-only const と、`MAX_DEPTH` や `CHAIN_END` のような構造 const には接頭辞を付けません。

| 名前パターン | regex | 意味 |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `reField` | 親の `field` がこの値のとき、自分にディスパッチします。 |
| `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT[_NAME]` | `reField` + `reAltDispatch` | 同じ edge の追加の受理値です。base const の `AltValues` にマージされ、いずれかの値に一致すればディスパッチします。`<NAME>` は値の出自を示す説明で、たとえば `KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY = 8472` のように付けます。番号形式の `_ALT<n>` はエラーになり、`_alt` はフィールド名の末尾として予約されています。 |
| `KUNAI_<SELF>_<PARENT>_NO_CHECK = true` | `reNoCheck` | 親のフィールドを検査せずに組み合わせを許可します。親と異なる子の自己検証を使えます。 |
| `<SELF>_MAX_DEPTH = N` | `reMaxDepth` | open な quantifier (`+`、`*`、`{n,}`) が表す instance の数と、その protocol の parser loop の反復の上限です。既定は 8 です。loader が受け付ける最大は 64 で、codegen は用途ごとにそれより低い上限を設けます。上限の一覧は [Kunai コンパイラのパイプラインを読む (§6.6)](./dsl-walk.md#66-反復の上限を一覧する) にあります。 |
| `<SELF>_CHAIN_END_<FIELD> = V` | `reChainEnd` | MPLS の s-bit のような chain の終了条件です。 |

`<SELF>_<PARENT>_SANITY_<TYPE>` という名前の const は使えません。値の検査は parser block 内で `transition select(field) { v: accept; default: reject; }` 形式の self-validating dispatch として宣言します。loader は `reSanityName` regex でこの形の名前を見つけると、明示的なエラーで拒否します。

制約は次のとおりです。
- bit 幅は 1..64 で、値は uint64 で保持します。
- 整数リテラルは 10 進と `0x` の 16 進のみです。`0b` のバイナリ、`0o` の 8 進、サイズ付きリテラル `8w0xff` は未対応です。
- `A + 1` のような式や名前参照は不可です。

### 2.4 Parser fragment

```ebnf
parser-decl    ::= 'parser' ident '(' params ')' '{' counter-decl? state+ '}'
params         ::= param (',' param)*
param          ::= 'packet_in' ident
                 | 'out' type-ref ident
type-ref       ::= ident ('[' INT ']')?              (* ヘッダスタック *)
counter-decl   ::= 'ParserCounter' '(' ')' ident ';'  (* mechanism 8: pc。1 回だけ宣言し、parser block 内で有効 *)
state          ::= 'state' ident '{' stmt* transition '}'
stmt           ::= ident '.' 'extract' '(' arg ')' ';'                                   (* primary / aux ヘッダの抽出 *)
                 | 'pkt' '.' 'advance' '(' advance-arg ')' ';'                           (* mechanism 1 / 8 の trailer スキップ *)
                 | ident '.' counter-op ';'                                              (* mechanism 8 の ParserCounter 操作: pc.set / pc.decrement *)
arg            ::= ident ('.' ident)?                (* ident または ident.next *)
advance-arg    ::= integer                                                               (* template C: リテラルのバイト数 *)
                 | '(' '(' 'bit' '<' INT '>' ')' field-operand ')' '<<' integer
                                                                                          (* template A: ((bit<N>)(hdr.<F> - K)) << S または ((bit<N>)(hdr.<F> & MASK)) << S *)
                 | '(' '(' 'bit' '<' INT '>' ')' lookahead-slice ')' '<<' integer
                                                                                          (* template B: lookahead 駆動の trailer (TCP TLV options の長さバイト) *)
field-operand  ::= '(' ident '.' ident ('-' integer | '&' integer) ')'                   (* 減算形 (IPv4 IHL / TCP data_offset) またはマスク形 (IPv6 / SRH hdr_ext_len) *)
lookahead-expr ::= 'pkt' '.' 'lookahead' '<' 'bit' '<' INT '>' '>' '(' ')'
lookahead-slice ::= lookahead-expr '[' INT ':' INT ']'                                   (* 必須の slice。[hi:lo] 順、両端包含、bit 0 = LSB、hi >= lo *)
counter-op     ::= 'set' '(' counter-set-arg ')'
                 | 'decrement' '(' counter-decrement-arg ')'
counter-set-arg ::= '(' '(' 'bit' '<' INT '>' ')' field-operand ')' '<<' integer         (* シフト形、template A と同じ形: pc.set(((bit<N>)(hdr.<F> - K)) << S) *)
                 | '(' 'bit' '<' INT '>' ')' '(' ident '.' ident ('+' integer)? ')'       (* bare-cast 形、シフト無しの要素数: pc.set((bit<N>)(hdr.<F> + K)) *)
counter-decrement-arg ::= integer                                                         (* pc.decrement(<INT>) *)
                 | ident '.' ident                                                        (* pc.decrement(<aux>.<field>) *)
                 | '(' 'bit' '<' INT '>' ')' lookahead-slice                              (* pc.decrement((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) *)
transition     ::= 'transition' transition-target ';'
transition-target ::= 'accept' | 'reject' | ident
                 | 'select' '(' key-list ')' '{' case+ '}'
key-list       ::= key (',' key)*
key            ::= ident ('.' ident)*                                                    (* ドット区切りのフィールドパス *)
                 | lookahead-expr                                                         (* select キーとしての pkt.lookahead<bit<N>>()。bit-slice は不可 *)
                 | ident '.' 'is_zero' '(' ')'                                            (* pc.is_zero() — bool 一致キー。`true` / `false` の case と組で使う *)
case           ::= case-keyset ':' transition-target ';'
case-keyset    ::= integer | 'true' | 'false' | '_' | 'default'
                 | ident                                                                 (* bit<N> の const の名前 *)
                 | ident '.' ident                                                       (* enum の member: gtp_ext_type_t.NONE *)
                 | '(' case-keyset (',' case-keyset)* ')'
```

| Production | parser | 例文 |
|---|---|---|
| `parser-decl` | `vocab/p4lite/parser.go::parseParser` | `parser EthParser(packet_in pkt, out eth_h hdr) {...}` |
| `state` | `vocab/p4lite/parser.go::parseState` | `state start { pkt.extract(hdr); transition accept; }` |
| `transition` | `vocab/p4lite/parser.go::parseTransition` | `transition select(eth.ethertype) { 0x0800: ipv4; default: reject; }` |

引数の direction は `packet_in` と `out` のみで、`in` / `inout` は未対応です。statement は `obj.extract(target)`、`obj.extract(target.next)`、`pkt.advance(...)`、`pc.set(...)`、`pc.decrement(...)` に限られ、`verify` や代入文、`if` / `else` は未対応です。詳細は `vocab/p4lite/conformance_test.go::TestSubsetRejectsParserStatementsBeyondExtract` を参照してください。

`pkt.advance` は次の 3 種の template を受け付けます。

| Template | 形と用途 |
|---|---|
| A | `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` で、IPv4 IHL や TCP `data_offset` のように primary header の field と scale の積で trailer 長を決めます。`- K` の代わりに `& MASK` を使うマスク形もあり、詳細は internals §6.5 mechanism 1 です。 |
| B | `pkt.advance(((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) << S)` で、TCP TLV options のように wire 上の length バイトを peek して進みます。slice は bit 0 を最下位ビットとする両端包含の `[hi:lo]` 順が必須で、`[0:7]` は `use [hi:lo] convention` エラーです (§6.5 mechanism 7)。 |
| C | `pkt.advance(<INT>)` で、`pkt.advance(8)` のように固定のバイト数を進みます。 |

`pc.set(...)` は parser block の start state でのみ呼べます。counter は parser 呼び出しごとに 0 に初期化され、変更できるのは 1 回だけです。引数は 2 形で、バイト数を入れるシフト形は template A と同じ `pc.set(((bit<N>)(hdr.<F> - K)) << S)` またはそのマスク形、要素数を入れる bare-cast 形はシフト無しで `+ K` を省略できる `pc.set((bit<N>)(hdr.<F> + K))` です。`pc.set(hdr.<F>)` のように field 名だけを渡す形はありません。

`pc.decrement(N)`、`pc.decrement(<aux>.<field>)`、`pc.decrement((bit<N>)pkt.lookahead<bit<M>>()[hi:lo])` は self-loop の反復ごとに呼び、ゼロになると `select(pc.is_zero())` の `true` ケースが発火します。`select` のキーに書く `pkt.lookahead<bit<N>>()` には slice を付けられません。`select` の case は整数、1 キーの bool match の `true`/`false`、`_`、`default`、tuple、同ファイルの整数 named const に限ります。マスク (`val &&& mask`) と範囲 (`a..b`) は未対応です。

規約として、同梱の vocab は vlan / udp / icmp などの固定サイズの protocol であっても、常に `parser <Proto>Parser(...) { state start { pkt.extract(hdr); transition accept; } }` の trivial block を宣言します。loader は `isTrivialMachine` で同じ shape を検出し、legacy の固定サイズ codegen path である `ParseStateMachine = nil` に集約します。block の有無で生成される BPF は変わりませんが、すべての vocab が同じ header + const + parser block の 3 段構成になり、`make p4c-check` も自然に通ります。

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

文法の変更を入れるときは、次のことを同じ PR で行います。

1. 本ファイルの該当する EBNF ルールの更新
2. `pkg/kunai/parser/` または `pkg/kunai/vocab/p4lite/` の parser 関数の修正
3. 例文表、つまり本ファイルの例文列の更新
4. 型に関わる変更であれば [Kunai DSL の型と演算の規則](./dsl-types.md) も更新

この文書と parser の食い違いを検出する自動テストはありません。同期は手動のレビューで保ちます。コードブロックの中で `# compile できる` または `# ErrNotImplemented` で終わる例文だけは、`TestDocMarkedDSLExamples` が実際にコンパイルして確かめます。

## 4. Chain root の規約

DSL の `layer-chain` は文法上 root を制約しませんが、動作上の意味論としては次のとおりです。

- Ethernet 経由のパケットを XDP/TC で受け取る前提では、chain は `eth/...` で始めます。tc clsact でも、filter が読むパケットは Ethernet header から始まります。
- VLAN/QinQ をスタックする場合は `eth/(vlan|qinq)/...` とします。
- VXLAN の inner の場合は、outer + inner で `eth/ipv4/udp/vxlan/eth/...` とします。

例外は次のとおりです。

- L3 開始のターゲット (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) では `ipv4/...` / `ipv6/...` 起点が正しい chain です。`eth` 起点は warning になり誤った offset を読みます。
- L7 ペイロードのターゲット (`sk-skb`、`sk-msg`、`PacketStartsAtPayload`) では `where action == SK_PASS` のように layer chain を省けます。layer 無し式では `capture headers` と `capture headers+N` はエラーになります。
- vocab の学習目的で、独自の testing として特定の protocol だけ codegen を確認したいときは、短い chain も有効です。

L2 ターゲット (`xdp`、`tc`、`socket-filter`) では root が `eth` 以外のとき、L3 ターゲットでは `ipv4`/`ipv6` 以外のときに resolver が warning を出します。

## 5. 参考

- [P4-16 v1.2.5 公式仕様](https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html)の Appendix G に P4 grammar の BNF が記載されています。
- [p4c parser grammar](https://github.com/p4lang/p4c/blob/main/frontends/parsers/p4/p4parser.ypp)
- [フィルタ式の書き方と実例](./dsl-usage.md) はエンドユーザー向けのガイドで、本ドキュメントのカジュアル版です。
- [`pkg/kunai/vocab/p4lite/conformance_test.go`](../../pkg/kunai/vocab/p4lite/conformance_test.go) は、p4lite が拒否する P4-16 構文を固定するテストであり、サブセット境界の正規定義です。
