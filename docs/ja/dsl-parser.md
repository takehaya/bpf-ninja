# 2. 字句解析と構文解析を読む

<div class="guide-body">

[コンパイラの全体図に戻る](dsl-internals.md)

この節では式を AST にする `lexer` と `parser` の仕組みを説明します。
parser はプロトコル名やフィールド名を文字列のまま残し、それが存在するかどうかは resolver が調べます。

## 2.1 トークンの種類を知る

トークンの種類は `lexer/token.go` の `TokenKind` です。
`Token` は `Kind`、`Text`、`Int`、`IntHi`、`Value`、`Pos` を持ちます。

| 分類 | `TokenKind` |
|---|---|
| 終端、識別子、数 | `TokEOF`、`TokIdent`、`TokInt`、`TokValue`、`TokWide` |
| キーワード | `TokWhere`、`TokCapture`、`TokAll`、`TokAny`、`TokHeaders`、`TokAnd`、`TokOr`、`TokNot`、`TokIn`、`TokAction`、`TokTrue`、`TokFalse` |
| 記号 | `TokSlash`、`TokAt`、`TokLBracket`、`TokRBracket`、`TokLParen`、`TokRParen`、`TokLBrace`、`TokRBrace`、`TokComma`、`TokDot`、`TokPipe`、`TokQuestion`、`TokPlus`、`TokStar`、`TokMinus`、`TokPercent`、`TokAmp`、`TokCaret`、`TokShl`、`TokShr`、`TokColon`、`TokEq` |
| 比較 | `TokEqEq`、`TokNeq`、`TokLt`、`TokLe`、`TokGt`、`TokGe` |

キーワードは `keywords` の表で決まり、識別子として読んだ綴りが表にあればその種類になります。
`absolute` は表に無く、`TokIdent` として読まれます。
capture 節の parser だけが続く整数を見て `absolute` を特別に扱います。

`TokInt` は 10 進、`0x` の 16 進、`0o` の 8 進のいずれかで、64 ビットに収まらない値はエラーになります。
`010` のように先頭に 0 を付けた 10 進の数も、`parseUint` がエラーにします。
`TokWide` は `int<128>(n)` の形の 1 つのトークンで、下位 64 ビットを `Int`、上位を `IntHi` に持ちます。
`TokValue` は値モードで読んだリテラルで、分類した `*ast.Value` を `Value` に持ちます。

## 2.2 2 つの読み取りモードを使い分ける

lexer には構造を読む `Lexer.Next` と値を読む `Lexer.NextValue` の 2 つのモードがあります。
`10.0.0.0/8` の `/` や IPv6 の `:` を、層の区切りやビットスライスの区切りと混同しないためです。

`NextValue` は空白、`]`、`,`、`)`、`}` の手前までを 1 つの値として読みます。
値に含められる文字は英数字と `.`、`:`、`/`、`_`、`-`、`%` です。
読んだ文字列は `classifyValue` が次の順に分類します。

1. `..` を含めば範囲です。
2. `/` を含めば CIDR です。
3. `.` が 3 つあり `:` が無ければ IPv4 です。
4. `:` を含み、`isMACShape` が真なら MAC、そうでなければ IPv6 です。
5. 整数の形なら整数、識別子の形なら識別子です。

識別子の値は `ast.ValIdent` のまま AST に残ります。
それが field の名前付き定数かどうかは resolver が決めます ([§3.4](dsl-resolver.md#35-フィールド参照を解決して型を検査する))。

parser は、角括弧の中で比較演算子の右辺を読むときと、`in [...]` の値の列を読むときに `advanceValue` を呼び、`NextValue` に切り替えます。
値を読み終えると、`Next` に戻って次のトークンを読みます。

where 節のネットワークリテラルは、`parseWherePrimary` の中で別の方法で読みます。
parser は直前のトークンを読み始めた位置の `Snapshot` を `preCurSnap` に保持しています。
`tryNetworkLiteral` はこの位置に `Restore` で戻って `NextValue` で読み直し、結果が IPv4、IPv6、MAC、CIDR のいずれかならリテラルとして採用します。

読み直す前に、`Next` はリテラルの先頭の数字を `readInt` で読んでいます。`08:00:27:00:00:01` の `08` のように整数として読めない数字でも、`atNetworkLiteral` がその位置の値をネットワークリテラルと判定すれば、`readInt` はエラーにしません。
それ以外なら位置を戻して `Next` で読み直し、整数、`int<128>(n)`、フィールドパスのいずれかとして続けます。

## 2.3 層の列と量化子を組み立てる

層の列は `parser/layer.go` が読みます。
`parseLayerChain` が `/` で区切られた `parseLayerItem` を並べ、`parseLayerItem` が `parseLayerAtom` と量化子を読みます。

- `parseProtoLeaf` は `proto`、`@label`、角括弧の述語の列を読みます。`reservedLabels` にあるラベルは、ここで `label %q collides with a reserved action symbol` として拒否します。
- `parseLayerAltGroup` は `(a|b|...)` を読みます。選択肢は 2 つ以上必要で、入れ子の深さは `maxAltDepth` の 16 までです。
- `parseQuantifier` は `?`、`+`、`*` を `QuantOpt`、`QuantPlus`、`QuantStar` にします。
- `parseQuantRange` は `{n}`、`{n,m}`、`{n,}` を `QuantRange` にします。`{n}` は `RangeMax` を n にし、`{n,}` は `RangeMax` を -1 にします。
- 量化子を 2 つ続けると `cannot chain quantifiers` のエラーになります。

## 2.4 角括弧の述語を読む

角括弧の中は `parser/predicate.go` の `parsePredicateList` が `,` で区切って読みます。
`parsePredicate` はフィールドパスを読んだあと、続くトークンで述語の種類を決めます。

| 形 | `PredKind` | 値の読み方 |
|---|---|---|
| `field op value` | `PredCmp` | `advanceValue` で値を 1 つ読みます。 |
| `field in [v1, v2, ...]` | `PredIn` | `parseValueList` が値モードで列を読みます。 |
| `field in @name` | `PredInSet` | `@` のあとの識別子をセットの名前にします。 |
| `options.valid` | `PredValid` | 値を取りません。 |

フィールドパスの添字は `tryParseIndexExpr` が読みます。
整数で始まれば静的な添字か `[lo:hi]` のビットスライス、識別子で始まれば `[proto.field]` の動的な添字です。

## 2.5 where 節の優先順位を決める

where 節は `parser/where.go` の `parseWhereExpr` が precedence climbing で読みます。
優先順位は 6 段で、数が大きいほど強く結び付きます。

| 段 | 定数 | 演算子 |
|---|---|---|
| 1 | `precOr` | `or` |
| 2 | `precAnd` | `and` |
| 3 | `precNot` | `not` の被演算子の範囲 |
| 4 | `precCmp` | `==`、`!=`、`<`、`<=`、`>`、`>=` |
| 5 | `precAdd` | `+`、`-`、`\|`、`^` |
| 6 | `precMul` | `*`、`/`、`%`、`&`、`<<`、`>>` |

`not` は `precNot` で被演算子を読むので、`not tcp.dport == 80` は比較全体を否定します。
途中の値は `whereValue` が保持し、算術式、真偽値、network literal のどれであるかを区別します。
`combineWhere` は演算子と被演算子の種類から、次のノードを作ります。

- `and` と `or` は、両辺を真偽値に直して `WAnd` か `WOr` にします。整数の被演算子は `!= 0` の比較になります。
- 片側が network literal の比較は `WAtomLiteralCmp` になります。演算子は `==` と `!=` だけで、反対側は 1 つの field path でなければなりません。
- 片側が真偽値の比較は `WAtomBoolEq` になり、演算子は `==` と `!=` だけです。
- それ以外の比較は `WAtomArith` で、算術演算とビット演算は `ast.ArithExpr` になります。

整数の比較を 2 つ続けると `chained comparison not supported` のエラーになります。
`in` は where 節では使えず、角括弧の中で使うよう促すエラーになります。
`(` の入れ子は `maxParenDepth` の 32 まで、`parseWhereExpr` の再帰はその 4 倍までです。

基本の項は `parseWherePrimary` が読みます。
`(`、`not`、`true` と `false`、`action == NAME`、`any(...)` と `all(...)`、負の整数、network literal、整数、`int<128>(n)`、field path の順に試します。
field path の末尾が `.exists` なら `WAtomBoolExists`、`<layer>.<option セグメント>.valid` なら `WAtomBoolValid` になります。
`SYN` のような修飾の無い名前も、1 セグメントの field path (`ArithField`) として読みます。
parser は名前付き定数を区別せず、resolver が比較ごとに値へ置き換えます。

## 2.6 capture 節を読む

capture 節は `parser/capture.go` が読み、複数書くとすべて `Filter.Captures` に並びます。
各節は後ろに専用の `where` を持てます。

| 書き方 | `CaptureKind` |
|---|---|
| `capture all` | `CapAll` |
| `capture headers` | `CapHeaders` |
| `capture headers+N` | `CapHeadersPlus` |
| `capture absolute N` | `CapAbsolute` |
| `capture <label か protocol>` と `+N` 付き | `CapToLayer` |
| `capture f1, f2` | `CapFields` |

`absolute` という名前の label は、`capture absolute+0` と書けば label として読まれます。
`CapFields` は parser が `Unsupported` を立てて返し、codegen が `ErrNotImplemented` で拒みます。

</div>
