# Kunai コンパイラのパイプラインを読む

このページでは Kunai のフィルタ式が BPF の命令列になるまでの処理を、`pkg/kunai` のコードに沿って説明します。
コンパイラを変更する開発者と、その変更をレビューする人が、各段の処理とコードの場所を確認するために使います。
ホストが渡すものと受け取るものは [host ABI リファレンス](host-abi-reference.md) に、vocab loader と試験の仕組みは [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md) にあります。
式の書き方は [フィルタ式の書き方と実例](dsl-usage.md)、文法は [DSL 文法定義](dsl-grammar.md)、型と意味は [Kunai DSL の型と演算の規則を引く](dsl-types.md)、`.p4` の書き方は [P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md) を参照してください。

## 1. 全体の流れをつかむ

この節では、1 本の式がどの関数を順に通るかと、各パッケージの役割を示します。

### 1.1 Compile の 4 つの段をたどる

入口は `pkg/kunai/compile.go` の `Compile` です。
`Compile` は `dslvocab.Bundled` で同梱の vocab を読み、`CompileWithVocab` に渡します。
`CompileWithVocab` は 3 つの関数を順に呼び、どの段で発生したエラーもそのまま返します。
図[-@fig:kunai-compile-pipeline]は、vocab の読み込みを含めた 4 つの段と、段の間を流れる値を示します。

![kunai.Compile が式を codegen.Output にするまでの 4 つの段](../figures/svg/kunai-compile-pipeline.svg){#fig:kunai-compile-pipeline width=140mm}

| 番号 | 呼び出し | 返す値 |
|---:|---|---|
| 1 | `dslvocab.Bundled()` | `map[string]*vocab.ProtocolSpec` です。`protocols.FS` の `.p4` を `vocab.Load` で読んだ結果です。 |
| 2 | `parser.Parse(expr, "", reservedLabels(caps))` | `*ast.Filter` です。名前は文字列のままです。 |
| 3 | `resolve.ResolveWithOptions(f, v, caps.Lang.Action, resolve.Options{PacketStartsAtL3: caps.Host.PacketStartsAtL3})` | `*ir.Program` です。各層が `*vocab.ProtocolSpec` に束ねられています。 |
| 4 | `codegen.Gen(prog, caps)` | `codegen.Output` です。`Main`、`Callbacks`、`Capture`、`Extractions`、`Warnings`、`WireFrame` を持ちます。 |

図の右側の枠は、各段が `caps` から受け取る値を表します。

`reservedLabels(caps)` は、parser が `@label` として拒否する名前の集合を決めます。
`caps.Lex.ReservedLabels` が nil でなければ、それを使います。
nil なら `caps.Lang.Action` のキーから集合を作り、`Action` も nil なら nil を返します。
集合が nil なら、予約する名前が無いことを意味します。

`dslvocab.Bundled` は `protocols.FS` を `vocab.Load` で読み、結果を `sync.Once` で保持します。
`protocols.FS` は `pkg/kunai/protocols/embed.go` の `//go:embed *.p4` です。
`CompileWithVocab` は任意の vocab を受け取るので、試験では合成した `.p4` でもコンパイルできます。

### 1.2 パッケージの役割を知る

`pkg/kunai` 配下のパッケージは次の表のとおりに分かれています。

| パッケージ | 主な入口 | 役割 |
|---|---|---|
| `lexer` | `New`、`Lexer.Next`、`Lexer.NextValue` | 式をトークンに分けます。 |
| `parser` | `Parse` | 再帰下降で `ast.Filter` を作ります。意味の検査はしません。 |
| `ast` | 型の定義だけです | `Filter`、`Layer`、`Predicate`、`WhereExpr`、`CaptureClause`、`Value` を定義します。 |
| `vocab`、`vocab/p4lite` | `vocab.Load`、`p4lite.Parse` | `.p4` を読み、`ProtocolSpec` を作ります。 |
| `dslvocab` | `Bundled` | 同梱 vocab の読み込みを 1 回にまとめます。 |
| `protocols` | `FS` | 同梱の `.p4` を埋め込みます。 |
| `resolve` | `Resolve`、`ResolveWithOptions` | AST を vocab に束ね、型を検査し、IR を作ります。 |
| `ir` | 型と走査関数です | `Program`、`LayerInstance`、`Condition`、`FieldRef` と、`WalkConditionFieldRefs` などを定義します。 |
| `codegen` | `Gen` | IR を cilium/ebpf の `asm.Instructions` にします。 |
| `host/xdp`、`host/tc`、`host/cgroupskb`、`host/netfilter` | `FexitCapabilities` など | ホストごとの `codegen.Capabilities` を返します。 |
| `dsltest` | `New`、`NewOn`、`Runner.Match` | 生成した命令列を XDP の試験プログラムに包んで実行します。 |

vocab loader の内部、`make p4c-check`、`dsltest` と試験の仕組みは [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md) で説明します。

## 2. 字句解析と構文解析を読む

この節では式を AST にする `lexer` と `parser` の仕組みを説明します。
parser はプロトコル名やフィールド名を文字列のまま残し、それが存在するかどうかは resolver が調べます。

### 2.1 トークンの種類を知る

トークンの種類は `lexer/token.go` の `TokenKind` です。
`Token` は `Kind`、`Text`、`Int`、`IntHi`、`Value`、`Pos` を持ちます。

| 分類 | `TokenKind` |
|---|---|
| 終端、識別子、数 | `TokEOF`、`TokIdent`、`TokInt`、`TokValue`、`TokWide` |
| キーワード | `TokWhere`、`TokCapture`、`TokAll`、`TokAny`、`TokHeaders`、`TokAnd`、`TokOr`、`TokNot`、`TokIn`、`TokHas`、`TokAction`、`TokTrue`、`TokFalse` |
| 記号 | `TokSlash`、`TokAt`、`TokLBracket`、`TokRBracket`、`TokLParen`、`TokRParen`、`TokLBrace`、`TokRBrace`、`TokComma`、`TokDot`、`TokPipe`、`TokQuestion`、`TokPlus`、`TokStar`、`TokMinus`、`TokPercent`、`TokAmp`、`TokCaret`、`TokShl`、`TokShr`、`TokColon`、`TokEq` |
| 比較 | `TokEqEq`、`TokNeq`、`TokLt`、`TokLe`、`TokGt`、`TokGe` |

キーワードは `keywords` の表で決まり、識別子として読んだ綴りが表にあればその種類になります。
`absolute` は表に無く、`TokIdent` として読まれます。
capture 節の parser だけが続く整数を見て `absolute` を特別に扱います。

`TokInt` は 10 進、`0x` の 16 進、`0o` の 8 進のいずれかで、64 ビットに収まらない値はエラーになります。
`010` のように先頭に 0 を付けた 10 進の数も、`parseUint` がエラーにします。
`TokWide` は `int<128>(n)` の形の 1 つのトークンで、下位 64 ビットを `Int`、上位を `IntHi` に持ちます。
`TokValue` は値モードで読んだリテラルで、分類した `*ast.Value` を `Value` に持ちます。

### 2.2 2 つの読み取りモードを使い分ける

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

parser は、角括弧の中で比較演算子の右辺を読むときと、`in [...]` の値の列を読むときに `advanceValue` を呼び、`NextValue` に切り替えます。
値を読み終えると、`Next` に戻って次のトークンを読みます。

where 節のネットワークリテラルは、`parseWherePrimary` の中で別の方法で読みます。
parser は直前のトークンを読み始めた位置の `Snapshot` を `preCurSnap` に保持しています。
`tryNetworkLiteral` はこの位置に `Restore` で戻って `NextValue` で読み直し、結果が IPv4、IPv6、MAC、CIDR のいずれかならリテラルとして採用します。

読み直す前に、`Next` はリテラルの先頭の数字を `readInt` で読んでいます。`08:00:27:00:00:01` の `08` のように整数として読めない数字でも、`atNetworkLiteral` がその位置の値をネットワークリテラルと判定すれば、`readInt` はエラーにしません。
それ以外なら位置を戻して `Next` で読み直し、整数、`int<128>(n)`、フィールドパスのいずれかとして続けます。

### 2.3 層の列と量化子を組み立てる

層の列は `parser/layer.go` が読みます。
`parseLayerChain` が `/` で区切られた `parseLayerItem` を並べ、`parseLayerItem` が `parseLayerAtom` と量化子を読みます。

- `parseProtoLeaf` は `proto`、`@label`、角括弧の述語の列を読みます。`reservedLabels` にあるラベルは、ここで `label %q collides with a reserved action symbol` として拒否します。
- `parseLayerAltGroup` は `(a|b|...)` を読みます。選択肢は 2 つ以上必要で、入れ子の深さは `maxAltDepth` の 16 までです。
- `parseQuantifier` は `?`、`+`、`*` を `QuantOpt`、`QuantPlus`、`QuantStar` にします。
- `parseQuantRange` は `{n}`、`{n,m}`、`{n,}` を `QuantRange` にします。`{n}` は `RangeMax` を n にし、`{n,}` は `RangeMax` を -1 にします。
- 量化子を 2 つ続けると `cannot chain quantifiers` のエラーになります。

### 2.4 角括弧の述語を読む

角括弧の中は `parser/predicate.go` の `parsePredicateList` が `,` で区切って読みます。
`parsePredicate` はフィールドパスを読んだあと、続くトークンで述語の種類を決めます。

| 形 | `PredKind` | 値の読み方 |
|---|---|---|
| `field op value` | `PredCmp` | `advanceValue` で値を 1 つ読みます。 |
| `field in [v1, v2, ...]` | `PredIn` | `parseValueList` が値モードで列を読みます。 |
| `field in @name` | `PredInSet` | `@` のあとの識別子をセットの名前にします。 |
| `field has FLAG` | `PredHas` | 識別子を読みます。 |
| `options.valid` | `PredValid` | 値を取りません。 |

フィールドパスの添字は `tryParseIndexExpr` が読みます。
整数で始まれば静的な添字か `[lo:hi]` のビットスライス、識別子で始まれば `[proto.field]` の動的な添字です。

### 2.5 where 節の優先順位を決める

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

### 2.6 capture 節を読む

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

## 3. 名前を解決して IR を作る

ここでは、`resolve` が AST を vocab に束ね、codegen がそのまま使える IR を作る流れを説明します。
型の規則そのものは [Kunai DSL の型と演算の規則を引く](dsl-types.md) にあり、ここでは関数の分担を示します。

### 3.1 resolver の入口と Options を知る

`resolve.Resolve(f, vocab, allowedActions)` は、`Options` を空にして `ResolveWithOptions` を呼びます。
`Compile` から呼ばれる `CompileWithVocab` は `ResolveWithOptions` を直接呼び、`allowedActions` に `caps.Lang.Action` を渡します。

| 引数 | 意味 |
|---|---|
| `allowedActions` | `where action == NAME` で使える名前です。nil なら action atom はすべてエラーになります。 |
| `Options.StrictArithLint` | 既定では報告しない桁あふれの疑いを、エラーにします。`Compile` は使いません。 |
| `Options.PacketStartsAtL3` | パケットが L3 から始まるホストであることを示し、chain の根に関する警告の向きを変えます。 |

### 3.2 resolveFilter の処理順をたどる

`resolveFilter` は次の順に処理します。

1. 層を先頭から `resolveLayer` で解決します。各層には直前の層を親として渡します。
2. `checkChainShape` が、型の規則が除外する chain の形を拒みます。先頭の alternation や optional な層、親との dispatch が無い alternative などです。
3. 1 つの protocol に付いた label が `MaxLabelInstancesPerProto` の 2 を超えないかを検証します。
4. `resolveWhere` が where 節を、`resolveCapture` が各 capture 節を解決します。
5. `ir.Program` を組み立て、`addChainRootWarning` が chain の根について警告を加えます。
6. `checkRuntimeParents` が、実行時に親になりうるすべての層から dispatch があることを検証します。
7. `dropEmptyLayers` が `{0,0}` の層を取り除き、後ろの層の dispatch を選び直します。
8. `addUnreachableChainWarning` と `addShadowedAlternativeWarning` が警告を加えます。
9. `markRuntimeOffsetLayers` が `LayerPos` を振り、実行時の位置を保存すべき層に `NeedsRuntimeOffset` を立てます。
10. `markCascadeParents` が、dispatch を決めるために存在を確認する optional な層にも `NeedsRuntimeOffset` を立てます。

警告は `Program.Warnings` に入り、codegen が `Output.Warnings` にコピーします。

### 3.3 層を vocab に束ねて dispatch を選ぶ

`resolveLayer` は `r.vocab[al.ProtoName]` で `ProtocolSpec` を引き、無ければ `unknown protocol` のエラーにします。
続けて角括弧の述語を `resolveBracketPredicate` で解決し、親があれば dispatch を選びます。

dispatch は親の層から子の層へ移るときの検査です。
`selectDispatch` は子の `SelectDispatchConst(parentName)` を呼び、親の名前を持つ const を探します。
`SelectDispatchConst` は Field dispatch を NoCheck dispatch より優先します。
const が無く、子の `IsSelfValidating` が真なら、`DispatchSelfValidating` を合成します。
どれも無ければ `no dispatch constant for` のエラーにします。

| `vocab.DispatchType` | 意味 | 境界で出す命令 |
|---|---|---|
| `DispatchField` | 親の field が const の値と等しいことを検証します。 | 親の field を load して比較します。 |
| `DispatchNoCheck` | 検査せずに次の層とみなします。 | 出しません。 |
| `DispatchSelfValidating` | 子の parser block の select が自分で検証します。 | 必須の層では出しません。optional な層では `emitSelfValidationProbe` が検証の field を先に調べます。 |

親が alternation のときは `selectAltParentDispatch` が、選択肢ごとの const を集めます。
種類、field、値、幅、`AltValues`、`RequiredMask` がすべて一致すれば、1 つの検査で済む選択になり、`IsAltDiverged` は偽になります。
一致しなければ `IsAltDiverged` を立て、codegen は一致した選択肢の番号で検査を選びます。
このとき、Field dispatch 以外の選択肢が混じると、`alternation alts disagree on dispatch` のエラーになります。

alternation の入れ子は `flattenAltMembers` が平らにします。
量化子の付いた内側の alternation は平らにせず、`checkChainShape` が拒みます。
alternation の選択肢に `in @set` があると、`resolveAlternation` がエラーにします。

### 3.4 ラベルと自動番号を登録する

`resolveLayer` は、同じ protocol の中で何番目の層かに `Index` を振ります。
`@label` が付いていれば、その名前で `labels` に登録します。
protocol 名と同じ label と、同じ label の重複はエラーです。
すべての層は label の有無にかかわらず `autoKey` の `<proto>#<Index>` でも登録されます。
この表が `Program.LabelTable` になります。

lexer は `#` を受け付けないので、式から `<proto>#<Index>` は書けません。
where 節の field path の先頭は `lookupByQualifier` が解決します。
`labels` にある名前ならその層を返します。protocol 名の場合は、chain にその protocol が 1 つしかなく、繰り返さない量化子のときに限り、その層を返します。
2 つ以上ある場合や繰り返しうる場合は、label を付けるよう促すエラーになります。

### 3.5 フィールド参照を解決して型を検査する

where 節の field path は、`resolveQualifiedField` が `ir.FieldRef` に変換します。
末尾の bit-slice はいったん `detachTrailingSlice` で外してから解決し、`attachSlice` で付け直します。
path は `.` で区切られた 2 個から 5 個の部分からなり、その形によって次のように分かれます。

| path | 解決する関数 | 対象 |
|---|---|---|
| `<layer>.<field>` | `resolvePrimaryField` | primary header の field です。 |
| `<layer>.<aux>.<field>` | `resolveAuxField` | 単発の aux header の field です。 |
| `<layer>.<aux>[i].<field>` | `resolveAuxStackField` | aux header の stack の要素です。添字は静的な整数か、同じ層の field です。 |
| `<layer>.<aux>.<field>` を `any` や `all` の中で書く形 | `resolveAuxStackIterField` | 添字を書かない stack の要素で、反復の対象になります。 |
| `<layer>.<option セグメント>.<NAME>.<field>` | `resolveOptionField` | TLV の walk が見つけた option の field です。`<field>` が `exists` なら存在の判定になります。 |
| `<layer>.<option セグメント>.<NAME>.<stack>[i].<field>` | `resolveOptionStackField` | option の中の stack の要素です。 |

`<option セグメント>` の既定は `options` で、`@kunai_option_segment` で変えられます。
`<NAME>` は小文字に変換して parser block の out parameter と照合します。

`FieldRef` は `Layer`、primary の `Field`、aux の場合の `Aux`、bit-slice の `Slice` を持ちます。
`AuxRef` は、out parameter の名前、header の名前、層の先頭からの位置、大きさ、gating、field の bit 位置を持ちます。stack の添字を表す `StackIndex` と、option の中の stack の場合の `OwnerOption` も持ちます。

型の検査は `resolve/typing.go` にあります。
`checkLiteralWidthShape` は network literal と field の幅が一致することを、`checkBracketIntFit` は整数の値が field の幅に収まることを検証します。
`checkArithCondition` は算術式の幅を検査します。`tryDesugarMultiLDXSliceCmp` は、1 回の load では読めない幅の slice の比較を、load の幅ごとの比較の `and` と `or` に書き換えます。
`lintArithCondition` は、`Options.StrictArithLint` のときに桁あふれの疑いをエラーにします。
型のエラーの文面は `resolve/typing_errors.go` に集めてあり、`typing_errors_test.go` が [Kunai DSL の型と演算の規則 §8](dsl-types.md#8-型エラー一覧) の一覧と照合します。

parser と resolver は文法としては正しいものの生成できない形に対して `Unsupported` を立てます。
`has` 述語の文面は `resolveBracketPredicate` が、field の列を取る capture の文面は `resolveCapture` が入れます。
codegen の `checkUnsupported`、`genPredicate`、`computeCapture` がその文面を `ErrNotImplemented` で包んで返します。

### 3.6 IR の形を例で確かめる

IR は `pkg/kunai/ir/ir.go` で定義されています。
`Program` は `Layers`、`Where`、`Captures`、`LabelTable`、`Warnings`、`Pos` を持ちます。
`LayerInstance` は `Spec`、`Label`、`Index`、`LayerPos`、`Predicates`、量化子の `Quant`、`RangeMin`、`RangeMax`、`Dispatch`、`Alternation`、`Unsupported`、`NeedsRuntimeOffset`、`Pos` を持ちます。
alternation の層は `Spec` を持たず、選択肢を `Alternation` に並べます。

次の式を例にします。

```
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp[dport==443] where outer.dst == inner.src
```

resolver が作る IR の要点は次のとおりです。

```
Program
├─ Layers
│   [0] eth   Index=0 LayerPos=0 Dispatch=nil
│   [1] ipv4  Index=0 LayerPos=1 Label="outer" Dispatch=DispatchField(KUNAI_IPV4_ETH_ETHERTYPE)
│   [2] udp   Index=0 LayerPos=2 Dispatch=DispatchField(KUNAI_UDP_IPV4_PROTOCOL)
│   [3] gtp   Index=0 LayerPos=3 Dispatch=DispatchField(KUNAI_GTP_UDP_DPORT)
│   [4] ipv4  Index=1 LayerPos=4 Label="inner" Dispatch=DispatchSelfValidating
│             NeedsRuntimeOffset=true
│   [5] tcp   Index=0 LayerPos=5 Dispatch=DispatchField(KUNAI_TCP_IPV4_PROTOCOL)
│             Predicates=[PredCmp dport == 443]
├─ Where  WAtomArith  ArithL=FieldRef{Layer=[1], Field=dst}  Op=CmpEq
│                     ArithR=FieldRef{Layer=[4], Field=src}
└─ LabelTable  outer, inner, eth#0, ipv4#0, ipv4#1, udp#0, gtp#0, tcp#0
```

gtp は ipv4 を指す const を持たないので、内側の ipv4 は parser block の `transition select(hdr.version)` による `DispatchSelfValidating` になります。
外側の ipv4 と gtp は parser machine を持ち、長さは実行時に決まります。
そのため where 節が読む内側の ipv4 には `NeedsRuntimeOffset` が立ち、codegen はこの層の先頭位置を stack の slot に保存します。
外側の ipv4 は位置が静的に決まるので、印は立ちません。

### 3.7 エラーの型と典型的なメッセージを知る

ここでは、各段が返すエラーの型、位置の付け方、利用者がよく見るメッセージをまとめます。
`.p4` の読み込みで出るエラーは [P4 で新しいプロトコルを追加する §9](dsl-vocab-authoring.md#9-loader-と-codegen-が-reject-するものを知る) にあります。

| 型 | 返す段 | 位置 |
|---|---|---|
| `*lexer.SyntaxError` | lexer、parser | `File`、`Pos`、`Message`、`Hint` を持ちます。`parser.SyntaxError` は同じ型の別名です。 |
| `*resolve.ResolveError` | resolver | `lexer.SyntaxError` の別名で、同じ形の位置情報を持ちます。 |
| `*codegen.PositionedError` | codegen | `Pos` と `Wrapped` を持ち、`Unwrap` で中のエラーを返します。 |
| `codegen.ErrNotImplemented` | codegen | 型は正しいものの codegen が扱わない形です。理由を付けて包まれます。 |
| `codegen.ErrVlanInMetadata` | codegen | VLAN tag を metadata に持つ host で、外側の vlan か qinq の層を必須にした型エラーです。`ErrNotImplemented` を包みません。 |

位置は `ast.Position` の行と列で、`Error` は `1:29: ...` のように先頭に付けます。
`SyntaxError.Error` は `Hint` を含めないので、表示する側が別に出します。

codegen は `withPos` で位置を付けます。
`withPos` は、エラーの連鎖にすでに `PositionedError` があれば何もしません。
そのため、述語ごとに付けた位置が `genLayer` や `genCondition` の外側の位置で上書きされず、最も内側の位置が残ります。
`Pos` の行が 0 の `PositionedError` は、メッセージだけを表示します。
呼び出し側は `errors.Is(err, codegen.ErrNotImplemented)` で実装の上限を見分けられます。

resolver が返す典型的なメッセージは次のとおりです。

| メッセージの要旨 | 意味 |
|---|---|
| `unknown protocol "foo"` | vocab に無い protocol 名です。 |
| `no dispatch constant for "foo" under "udp"` | 親から子への Field と NoCheck の const がなく、子の自己検証もありません。親が alternation なら `under alternative "..."` になります。 |
| `repeated foo needs a dispatch constant under itself` | 2 回以上繰り返せる量化子に、自分自身への dispatch がありません。 |
| `alternation alts disagree on dispatch for "tcp" and at least one alt uses ... dispatch` | 選択肢ごとの dispatch が揃わず、Field dispatch 以外が混じっています。 |
| `label "x" collides with protocol name`、`duplicate label "x"` | label の名前が protocol 名と同じか、重複しています。 |
| `protocol "ipv4" has 3 labeled instances; MVP supports up to 2` | 1 つの protocol に付けた label が多すぎます。 |
| `unknown label or protocol "x"`、`protocol "x" is ambiguous` | where 節の field path の先頭を 1 つの層に特定できません。 |
| `` `action == X` is not available on this host `` | host が `Lang.Action` を渡していません。 |

parser が返す典型的なメッセージは次のとおりです。

| メッセージの要旨 | 意味 |
|---|---|
| `'in' is only valid in bracket predicates` | where 節に `in` を書きました。 |
| `chained comparison not supported; use 'and' to combine` | 整数の比較を続けて書きました。 |
| `ordered comparison < not allowed for network literals` | network literal に順序の比較を使いました。 |
| `label "X" collides with a reserved action symbol` | host の action 名と同じ label です。 |

codegen が `ErrNotImplemented` で返す典型的なメッセージは次のとおりです。
上限の値は §7.1 の表にあります。

| メッセージの要旨 | 意味 |
|---|---|
| `alternation with N alts exceeds MVP cap 4` | 選択肢が `altCountCap` を超えました。 |
| `{1,9} on "ipv4" unrolls to 9 parser machines, more than the 8 supported` | parser machine の層の繰り返しが `staticMachineChainCap` を超えました。 |
| `chain "vlan" max iterations N exceeds verifier-safe cap 32` | 固定長の層の繰り返しが `bpfLoopChainCap` を超えました。 |
| `parser machine P self-loop depth N exceeds cap M`、`multi-state self-loop depth N exceeds cap M` | parser machine の loop の反復が上限を超えました。 |
| `callback "..." has N branch instructions (threshold 64)` | bpf_loop の callback の分岐が `callbackBranchThreshold` を超えました。 |
| `select key ... is N bits; MVP supports up to 8` | parser machine の select の field のキーが 8 bit を超えます。 |
| `variable-trail select with N keys exceeds stash slots` | 退避する select のキーが `stashKeySlots` の 3 つを超えます。 |
| `variable-trail scale N is not a power of two` | 可変長の tail の倍率が 2 の冪ではありません。 |
| `... end N bytes past the 512-byte BPF stack` | stack plan の slot が BPF stack に収まりません。 |
| `field-list capture is not yet implemented`、`'has' predicate not yet implemented` | `Unsupported` が立った形です。 |
| `` `in @x` needs a host that supports set matching `` | host が `Lang.SetSlots` を渡していません。 |

型のエラーの一覧は [Kunai DSL の型と演算の規則 §8](dsl-types.md#8-型エラー一覧) にあります。

## 4. コード生成の骨格を読む

この節は、`codegen.Gen` の処理順、1 つの層の命令列、レジスタと stack の規約を説明します。

### 4.1 codegen.Gen の処理順をたどる

`Gen` は次の順に処理します。

1. `checkHostLayerSupport` が、host の `HostLayout` と一致し得ない層を `ErrVlanInMetadata` として拒否します。型のエラーなので、生成の上限より先に報告します。
2. `checkUnsupported` が、`Unsupported` の立った層と未対応の量化子を拒否します。
3. `computeCapture` が `CaptureInfo` を求め、各 capture 節の `where` を全体の where 節に `and` で合わせます。§8 で説明します。
4. `foldBooleanConstants` が where 節の定数を畳みます。結果が定数の偽なら、`R2 = 0` と `Ja filter_result` だけの命令列を返します。
5. `Mov R4, 0` で層の位置を 0 にします。
6. `collectQueriedOptions` が、where 節、capture、角括弧の述語が読む option と stack の要素を集めます。続いて `planStack` が stack plan を作ります。§4.4 で説明します。
7. `buildAccPlan` が、1 つの TLV の層で 2 つ以上の option を等値比較する形を、1 bit の累積に畳めるかどうかを決めます。仕組みは [複数の TCP option を読むフィルタを bit accumulator と forget で生成する](dsl-multi-option-accumulator.md) にあります。
8. 層ごとに `genLayer` を呼び、命令列と callback を集めます。
9. 累積の計画があれば `emitAccMaskCheck` を出力し、残った where 節は `genCondition` で出力します。
10. 受理の `Mov R2, 1` と `Ja filter_result`、拒否の `dsl_reject` の `Mov R2, 0` を末尾に置きます。
11. `Output` を組み立て、`Instructions().SymbolOffsets()` で同じ label が 2 回置かれていないことを検証します。

label は `labeler` が `dsl_<prefix>_<n>` の形で付けます。
番号は 1 回の `Gen` の中でだけ数えるので、同じ式からは同じ命令列ができます。

### 4.2 1 つの層の命令列を組み立てる

`genLayer` は `genLayerInner` を呼び、エラーに層の位置を付けます。
`genLayerInner` は層の形に応じて呼び出す関数を選びます。

| 層の形 | 関数 |
|---|---|
| alternation | `genAlternation` |
| 量化子なしで parser machine あり | `genParserMachine` |
| 量化子なしで parser machine なし | `genStaticLayer` |
| `?` で parser machine あり | `genOptionalMachineLayer` |
| `?` で parser machine なし | `{0,1}` として `genStaticChain` |
| `{n,1}`、つまり範囲の形で書いた `{0,1}` か `{1,1}` で parser machine あり | `{1,1}` なら `genParserMachine`、`{0,1}` なら `genOptionalMachineLayer` |
| 繰り返す量化子で parser machine あり | `genStaticMachineChain` |
| `{n,m}` で m が `staticChainCap` 以下 | `genStaticChain` |
| それ以外の `{n,m}`、`+`、`*` | `genBpfLoopChain` |

`genStaticLayer` は、次の順に命令を並べます。

1. `emitBounds` が `R0 + R4 + hs > R1` なら `dsl_reject` へ跳ぶ検査を生成します。`hs` は primary header の byte 数です。
2. 先頭以外の層では、`genParentDispatch` が親からの dispatch を生成します。
3. `dispatchJoin` が、直前の optional な層が無かったときの経路の合流点を置きます。
4. `emitPredicates` が角括弧の述語を順に生成します。
5. `emitStaticLayerTail` が、層の位置の保存、`Add R4, hs`、flag で決まる optional field の advance を生成します。

dispatch の命令は親の層をすでに通り過ぎた位置で親の field を読みます。
R4 は子の層の先頭を指しているので、親の field は `fieldOff - parentHS` の負の offset で読みます。
親の長さが実行時に決まる場合は、親が保存した layer-entry slot から親の先頭を読みます。
alternation は、選択肢ごとに自分の dispatch をガードとして置き、外れたら次の選択肢へ進みます。
一致した選択肢の番号を参照する層があれば、各選択肢はその番号を stack plan の matched-member slot に書き込みます。

### 4.3 レジスタの役割を守る

レジスタの規約は `codegen/codegen.go` のパッケージ doc にあります。
host から見た規約は [host ABI リファレンス](host-abi-reference.md#6-filter-の境界でレジスタを守る) にまとめてあり、ここでは生成側の使い方を示します。

| レジスタ | main の命令列での役割 |
|---|---|
| R0 | scratch の先頭です。bpf_loop の呼び出し後は ctx から読み直します。 |
| R1 | scratch の末尾で、bounds 検査の上限です。bpf_loop の呼び出し後は ctx から読み直します。 |
| R2 | 最後に結果の 1 または 0 を置きます。途中では述語の定数の格納先にも使います。 |
| R3 | 作業用です。field の load と比較に使います。 |
| R4 | `offsetBase` で、現在の層の先頭を指す scratch 内の位置です。 |
| R5 | 作業用です。alternation の選択肢の番号を読むときは `matchedAltReg` として使います。 |
| R6 から R9 | 読み書きしません。main の命令列は bpf2bpf の関数を呼ばず、helper は `bpf_loop` だけを呼びます。 |
| R10 | stack です。§4.4 の配置に従います。 |

bpf_loop の callback は別の frame で動き、レジスタの意味が変わります。

| レジスタ | callback での役割 |
|---|---|
| R1 | bpf_loop が渡す反復の番号です。読み込み後は作業用になります。 |
| R2 | ctx への pointer で、main の `R10 - 208` を指します。 |
| R3 | ctx の `offset` から読んだ cursor です。 |
| R4 | ctx の `scratchStart` から読んだ scratch の先頭です。 |
| R5 | ctx の `scratchEnd` から読んだ scratch の末尾です。 |
| R0 | 作業用で、最後に callback の戻り値を置きます。 |
| R6、R7 | callback の中だけで使うことがあります。BPF の呼び出し規約で、呼び出し側の値は保たれます。 |

main の frame の slot を callback から読むときは、`mainStackOffsetFromCb(slot)` で R2 からの offset に変換します。

### 4.4 stack の配置を確かめる

kunai が使う stack は、`KunaiStackTop` の -56 から BPF stack の下限である -512 までです。
host はそれより浅い領域を使います。
kunai がその領域にアクセスするのは、host が渡した `ActionFetcher` の命令と、`SetSlotResolver` が返した slot だけです。
次の表の offset は R10 からの値で、各 slot はその offset から 8 byte を使います。

| offset | 定数 | 内容 |
|---|---|---|
| -56 から -176 | `arithStackBase`、`maxArithDepth`、`arithStackSlot` | 算術の左辺を退避する 16 個の slot です。深さ d の slot は `-56 - 8*d` です。 |
| -208 | `bpfLoopCtxOffsetSlot`、`bpfLoopCtxBaseOffset` | bpf_loop の ctx の `offset` です。callback からは R2 + 0 です。 |
| -200 | `bpfLoopCtxScratchStartSlot` | ctx の `scratchStart` です。callback からは R2 + 8 です。 |
| -192 | `bpfLoopCtxScratchEndSlot` | ctx の `scratchEnd` です。callback からは R2 + 16 です。 |
| -184 | `bpfLoopCtxLayerEntrySlot` | ctx の `layerEntry` で、layer-entry slot とも呼びます。callback からは R2 + 24 です。 |
| -216、-224 | `parserCounterSlotsBase`、`parserCounterMaxSlots` | ParserCounter の slot が 2 つです。 |
| -232 から -512 | `stackPlanTop`、`bpfStackBottom` | stack plan です。36 個の slot があります。 |

算術の slot の使い方は `codegen/where.go` の `arithStackBase` の説明にあります。
128 bit の経路は slot 0 から 4 の 5 個を `arith128ReservedSlots` として使い、`Bool == Bool` は左辺の値を slot 15 から下へ順に置きます。
parser machine は select のキーを `parser_select.go` の `stashKeySlots` に退避し、その offset は -56、-64、-72 です。
これらの offset は算術の slot 0 から 2 と同じ場所ですが、使う時期が重なりません。parser machine は層の命令列の中で動き、算術は where 節に属します。where 節は `genCondition` がすべての層の後に出します。

layer-entry slot は、長さが実行時に決まる層の先頭位置を保持します。
`emitStaticLayerTail` と parser machine の入口はその層の先頭の R4 をここに書き込みます。
次の層の dispatch はここから親の先頭を読み出し、そのあとで自分の先頭を書き込みます。
読む前に上書きしないよう、`parser_state.go` の `emitState` は dispatch のあとに slot へ書き込みます。

stack plan は式によって数の変わる slot を `stackPlanTop` から下へ順に詰めます。
`planStack` は次の 5 種類を、この順に置きます。

1. `NeedsRuntimeOffset` の立った層の entry slot です。`LayerPos` ごとに 1 つで、alternation の選択肢は同じ slot を共有します。
2. 層ごとの dynamic aux slot です。walk が見つけた option の位置や、push した要素の数を持ちます。数は `collectQueriedOptions` が集めた必要数で決まります。
3. 一致した選択肢の番号が参照される alternation の matched-member slot です。
4. `.options.valid` が読む層の option-validity slot です。
5. `@kunai_writeback` を宣言した protocol の層の write-back slot です。

必要な分だけ slot を確保するため、層の数そのものに上限はありません。
合計が 36 個を超えると、`stackPlanner.take` が `ErrNotImplemented` を返します。

### 4.5 verifier を通すための書き方を知る

codegen は、verifier が範囲を証明できる形で命令を生成します。
次の書き方が繰り返し現れます。

- 定数を byte 反転して埋め込みます。LDX はパケットの network order の byte を little-endian として読みます。`byteSwap` で定数の byte を逆にしておけば、`==` と `!=` は実行時の byte swap なしで比較できます。`tcp[dport==443]` は `JNE R3, 0xBB01` になります。
- 順序の比較では `asm.HostTo(asm.BE, ...)` で値を数値に直してから比較します。
- 負の offset は `foldOffsetIntoScalar` で負でない scalar に畳んでから pointer に足します。定数の負の offset で進めた pointer からの load を verifier が拒否するためです。
- `boundedScalarLoad` は、pointer の比較の前に scalar を `ScratchBufSize - size` と比較します。scratch が map value のとき、verifier は pointer の比較から scalar の上限を狭めないためです。
- 動的な添字は load の直後に `JGE R3, Capacity` で stack の容量と比較します。
- label だけを置く命令には `Mov R3, R3` を使います。bpf_loop の呼び出し後に合流する label では、helper が R3 を上書きするため `Mov R0, R0` を使います。
- bpf_loop の callback が ctx に書き戻す cursor は mask します。§6.3 で説明します。
- callback の分岐の数は `assertCallbackComplexity` が数え、`callbackBranchThreshold` を超えるとコンパイルを中止します。

## 5. 条件式を命令に下ろす

この節では、角括弧の述語、where 節、`any` と `all`、action atom の生成方法を説明します。

### 5.1 角括弧の述語を生成する

角括弧の述語は `codegen/predicate.go` の `genPredicate` が生成します。
述語は層の検査の一部で、失敗すると `dsl_reject` へ跳びます。
`genPredicate` は、stack の静的な添字が取り出した要素の数を超えていないかの検査を先に置き、`PredKind` に応じて次の関数を選びます。

| 述語 | 関数 | 生成の要点 |
|---|---|---|
| 整数との比較 | `emitIntPredicate` | `==` と `!=` は byte 反転した定数と比較します。順序の比較は値を数値に直して比較します。 |
| IPv4 | `emitIPv4Predicate` | 4 byte を 1 回読んで比較します。順序の比較は `emitOrderedWireCmp` が値を host order に直してから比較します。 |
| IPv4 の CIDR | `emitIPv4CIDRPredicate` | 読んだ値に byte 反転した mask を AND し、byte 反転した prefix と比較します。 |
| IPv6 | `emitIPv6Predicate` | 8 byte ずつ 2 回読んで比較します。順序の比較は上位の 8 byte で決まらなければ下位の 8 byte を比較します。 |
| IPv6 の CIDR | `emitIPv6CIDRPredicate` | 8 byte の半分ごとに mask して比較します。 |
| MAC | `emitMACPredicate` | 4 byte と 2 byte に分けて比較します。順序の比較も同じ 2 つに分けて比較します。 |
| `in [...]` | `emitInPredicate` | 整数、範囲、IPv4、CIDR は 1 回読んで比較を並べます。IPv6 と MAC は `emitInAddrList` が要素ごとに読みます。 |
| `in @set` | `emitInSetPredicate` | field を host の slot に書き込むだけで、判定には影響しません。[host ABI リファレンス](host-abi-reference.md#53-extractions-で-set-の-key-を受け取る) で説明します。 |
| `options.valid` | `genPredicate` の中 | option-validity slot が 0 なら拒否します。 |

`ipv4[src==10.0.0.0/8]` の比較は、`And R3, 0xff` と、10 を置いたレジスタとの比較になります。
どちらも byte 反転した値です。

parser machine を持つ層では、`splitPredicates` が述語を walk の前と後ろに分けます。
walk が見つける option を読む述語は、位置が決まってから評価するため walk の後ろに回します。

### 5.2 where 節を短絡評価する

where 節は `codegen/where.go` の `genCondition` が生成します。
各ノードは、真なら次の命令へ進み、偽なら渡された失敗の label へ跳ぶ形で生成します。

- `genAnd` は左辺と右辺を同じ失敗の label で続けて生成します。
- `genOr` は左辺の失敗の label を右辺の入口にし、左辺が真なら `Ja` で右辺を飛ばします。
- `genNot` は内側を専用の成功の label で生成し、内側が真なら失敗の label へ跳びます。

label は `dsl_or_right_<n>` のように番号付きで振るので、同じ形が何度現れても衝突しません。
absent になりうる層の field を読む atom は、層の存在を先に確認し、無ければ atom を偽にします。

### 5.3 算術の途中結果を退避する

算術式は構文木を下から評価し、結果を R3 に残します。
2 項演算は左辺を評価して `arithStackSlot(depth)` に退避し、右辺を評価してから左辺を R5 に読み戻して計算します。
深さは `maxArithDepth` の 16 までで、超えると `ErrNotImplemented` になります。
`Bool == Bool` は入れ子ごとに 1 段を使うので、その中の算術はその分だけ浅くなります。
128 bit の値は 2 つの 64 bit に分けて扱い、`genArithCompare128` などが stack を介して上位と下位を受け渡します。

### 5.4 実行時の位置から field を読む

where 節は層の先頭を `layerAnchorFor` で求めてから field を読みます。

| anchor | 使う場面 | 読み方 |
|---|---|---|
| `absAnchor` | 層の位置が静的に決まるとき | R0 に静的な prefix の長さを足して読みます。 |
| `slotAnchor` | 層に `NeedsRuntimeOffset` が立っているとき | entry slot から先頭の位置を読み、R0 に足して読みます。 |
| `r4Anchor` | 層を処理している最中の述語 | R4 からの相対で読みます。 |

長さの変わる層が無い式は、すべて `absAnchor` で読むので slot を使いません。

walk が見つけた option の field は、`genArithFieldLoad` から `emitScalarFieldLoad` を通して読みます。
`dynamicOffsetSlotFor` が option の位置を持つ slot を返し、読み出し側では slot の値を R3 に読み込み、`dynamicAuxSentinel` の -1 なら atom を偽にします。
-1 でなければ、その位置に field の offset を足して `boundedScalarLoad` で読みます。
slot は parser machine の入口で `emitDynamicAuxSentinelInit` が -1 にし、walk が option を見つけたときにその位置で上書きします。

### 5.5 any と all を展開する

`any(...)` と `all(...)` は aux header の stack の要素ごとに中の条件を評価します。
対象の stack は resolver の `findQuantTarget` が決め、`Condition.QuantTarget` に入ります。
生成の方法は 2 つあり、`where_auxloop.go` の `useBpfLoopAuxWalk` が条件の形に応じて選びます。

| 方法 | 関数 | 選ばれる形 |
|---|---|---|
| 静的な展開 | `genQuantUnroll` | 下の bpf_loop の条件に当てはまらないすべての形です。 |
| bpf_loop | `genQuantBpfLoop` | stack の容量が `staticAuxCap` の 2 を超え、中の条件が反復の要素の field と network literal の `==` 1 つだけの形です。さらに、その field が byte の境界にあり、要素の数を実行時に読めて、push の数で数える stack ではないことが条件です。 |

静的な展開は容量の数だけ中の条件を複製し、各回の要素の添字を `rebindIterator` で固定します。
要素の数を実行時に読める stack では、各回の前に `emitCountGuard` が添字と要素の数を比較し、範囲外の回を飛ばします。
push の数で数える stack では、複製の数を `StackPushBound` までに減らします。
`any` は中の条件が真になった回で成功の label へ跳び、`all` は偽になった回で失敗の label へ跳びます。

bpf_loop の方法は callback を容量の回数だけ呼びます。
ctx の `offset` を結果の flag に使い、main の命令列が 0 にしてから呼びます。
callback は、`any` では一致した要素で、`all` では一致しない要素で flag を 1 にします。
呼び出しのあと、`any` は flag が 0 なら、`all` は flag が 0 でなければ失敗の label へ跳びます。

容量が `bpfLoopChainCap` の 32 を超えると `ErrNotImplemented` になります。
option の中の stack では、option の位置を main の命令列で確認し、option が無ければ loop を呼ばずに flag を 0 のままにします。

`all` は、header が宣言する要素の数が stack の容量を超えると偽になります。
`truncatedStackGuard` がこの比較を生成します。
absent になりうる層の stack では、`withQuantLayerGuard` が層の存在を 1 回確認し、無ければ `any` も `all` も偽にします。

次の 2 つの式はそれぞれ bpf_loop と静的な展開になります。

```
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr == fc00::1)  # compile できる
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr[0:16] == 0xfc00)  # compile できる
```

### 5.6 action atom を読む

`action == NAME` は `genActionAtom` が生成します。
host の `ActionFetcher.EmitFetch(R3)` が出力する命令列で action の値を R3 に読み込み、`JNE.Imm32` で `Lang.Action[NAME]` と比較します。
32 bit の比較なので、`TC_ACT_UNSPEC` の -1 のような負の値も R3 の下位 32 bit と一致します。
host がどの命令を返すかは [host ABI リファレンス](host-abi-reference.md#22-langcaps-で-action-と-set-を渡す) にあります。

## 6. 可変長の層を walk する

この節では、繰り返す層と、長さが中身で決まる層の生成方法を説明します。
可変長の構造は 2 つに分けて扱います。
外側に同じ形の header が並ぶ VLAN や MPLS は、別の層として量化子で繰り返します。
1 つの header の中に要素が並ぶ SRv6 の segment や TCP の option は、protocol の parser block が aux header として読みます。

### 6.1 固定長 layer の chain を静的に展開する

固定長の層の `{n,m}` で m が `staticChainCap` の 4 以下なら、`chain.go` の `genStaticChain` が m 回分の命令を並べます。
`?` も `{0,1}` としてここを通ります。

- 1 回目は、n が 1 以上なら通常の層と同じです。n が 0 なら `emitPeekedIterZero` が親の dispatch を先読みして確認し、外れたら chain 全体を飛ばします。
- 2 回目以降は、前の header から自分自身への dispatch を先読みして確認します。そのため、繰り返す protocol には `KUNAI_<SELF>_<SELF>_*` の const が要ります。
- header が n 個そろう前の失敗は拒否になり、n 個そろったあとの確認の失敗は chain の終わりとして `dsl_chain_done_<index>` へ進みます。
- MPLS のように `<SELF>_CHAIN_END_<FIELD>` を持つ protocol は、終端の bit で chain を終えます。上限で終端していなければ、`chainEndRequire` が拒否します。

### 6.2 bpf_loop で chain を回す

固定長の層の `+`、`*`、`{n,}`、m が 4 を超える `{n,m}` は、`bpfloop.go` の `genBpfLoopChain` が生成します。
1 回目は main の命令列に置き、2 回目以降を bpf2bpf の callback にして `bpf_loop` で呼びます。

1. 1 回目を `genStaticLayer` か、optional なら `emitPeekedIterZero` で生成します。
2. 1 回目の header がすでに終端を示していれば、loop を呼ばずに chain を終えます。n が 2 以上ならその場合は拒否します。
3. ctx の `offset`、`layerEntry`、`scratchStart`、`scratchEnd` に R4、R4、R0、R1 を書き込みます。
4. `bpf_loop(maxIter - 1, &callback, &ctx, 0)` を呼びます。`maxIter` は `chainMaxIter` が返す反復の上限で、上限の無い量化子には protocol の `MAX_DEPTH` を使います。
5. 呼び出しのあと、R4、R0、R1 を ctx から読み直し、R4 が `ScratchBufSize` を超えていれば拒否します。
6. n が 2 以上なら、進んだバイト数を header の大きさで割った数が足りているかを確認します。
7. 最後の header が終端を示していなければ、`chainEndRequire` が拒否します。

callback は `genBpfLoopCallback` が作ります。
入口で ctx から R3、R4、R5 を読み、自分自身への dispatch を先読みして確認し、外れたら 1 を返して loop を終えます。
dispatch が通ったあとの bounds 検査や述語の失敗は、chain の終わりではなくパケットの拒否です。
callback は拒否のとき ctx の `offset` に -1 を書いてから 1 を返します。
main の命令列の `JGT R4, ScratchBufSize` は符号なしの比較なので、-1 を拒否として扱います。

callback の先頭の命令には `btf.WithFuncMetadata` で `chainCallbackFunc` の BTF を付けます。
host は callback を自分の最後の `Return` の後ろに置き、main の先頭に `MainFilterFuncBTF` を付けます。

`maxIter` が `bpfLoopChainCap` の 32 を超えると `ErrNotImplemented` になります。
長さの変わる層は callback で固定の大きさしか進められないので、parser machine を持たない可変長の層の繰り返しも `ErrNotImplemented` です。

### 6.3 callback が書き戻す cursor を mask する

callback が cursor を ctx に書き戻すときは、`bpfloop.go` の `storeCallbackCursor` を使います。
この関数は cursor の複製に `callbackCursorMask` の `0x3ff` を AND し、その複製を書き込みます。
書き戻す前の cursor はどの場所でも `ScratchBufSize` 以下であることを確認してあるので、値は変わりません。
verifier から見ると、AND した値は register の id、他の register との定数差、下限を持ちません。
そのため、option の種類や反復の回数だけが違う状態が合流し、verifier の処理量が増えません。

判断の背景と測定は [ADR 0003](adr/0003-mask-bpf-loop-cursor.md) にあります。
CI の各 kernel では、`pkg/kunai/dsltest` の `TestVerifierStats` が処理量を見張ります。

### 6.4 parser machine を命令に下ろす

parser block が 1 つの state で primary を取り出して accept するだけではない場合、loader は `vocab.ParseStateMachine` を作ります。
`parser_state.go` の `genParserMachine` は state ごとに基本ブロックを生成します。

| 遷移 | 命令 |
|---|---|
| `accept` | 層の done landing へ飛ぶ `Ja` です。 |
| `reject` | `dsl_reject` へ飛ぶ `Ja` です。 |
| 別の state への直接の遷移 | その state の label へ飛ぶ `Ja` です。 |
| `transition select` | キーを読み、case ごとに比較して分岐する命令列です。キーの読み方は `parser_select.go` の `selectAddr` が決めます。 |
| 自分自身に戻る遷移 | `emitSelfLoop` が bpf_loop の callback に変換します。 |
| 複数の state を回って戻る loop | `emitMultiStateSelfLoop` が bpf_loop の callback に変換します。 |

入口の state は次の順に命令を生成します。

1. 親からの dispatch を `emitEntryDispatch` で生成します。
2. layer-entry slot に R4 を書き込みます。
3. `@kunai_writeback` がある場合は write-back slot を、`NeedsRuntimeOffset` がある場合は entry slot を書き込みます。
4. `emitDynamicAuxSentinelInit` が、option の位置の slot を -1 に、push の数と累積の slot を 0 にします。option-validity slot は 1 にします。
5. `emitCounterSlotInit` が ParserCounter の slot を 0 にします。
6. state の本体を生成します。

optional な層では、手順 4 の初期化と write-back slot への 0 の書き込みを dispatch より前に生成します。
層が無かった経路でも、slot を読む命令が定義済みの値を見るためです。

自分自身に戻る state は 1 回目の反復を main の命令列で state の本体として実行します。
遷移が自分自身を指すときは loop の入口へ進み、`emitSelfLoop` が残りの反復を callback にして bpf_loop を呼びます。
反復の上限は protocol の `MAX_DEPTH` で、`bpfLoopChainCap` を超えると `ErrNotImplemented` になります。
IPv6 の拡張ヘッダや GTP の拡張ヘッダがこの形です。

parser machine を持つ層の繰り返しでは、`genStaticMachineChain` が instance ごとに 1 つの machine を並べます。
上限の無い量化子は `MAX_DEPTH` の数の instance に置き換え、上限は `staticMachineChainCap` の 8 です。

2 個目以降の instance は、前の instance が layer-entry slot に残した先頭から、自分自身への dispatch を確認します。
外れた場合は chain の終わりとなり、slot は最後に一致した instance の値のまま残ります。
各 instance の option の walk は自分の bpf_loop を持つので、bpf_loop は入れ子になりません。

machine の最後には done landing を置き、すべての経路がここで合流します。
SRv6 のように要素の数を数える walk では、`emitAuxWalkTailReanchor` が done landing のあとで R4 を次の header の位置に置き直します。

### 6.5 vocab の 8 つの機構を生成側から見る

vocab が可変長の構造を宣言する機構は 8 つあります。
次の表は、各機構の宣言と、それが生成する関数を示します。
宣言の書き方は [P4 で新しいプロトコルを追加する §7](dsl-vocab-authoring.md#7-可変長構造でどの機構を選ぶか) にあります。

| 機構 | 宣言 | 同梱の例 | 生成の入口 |
|---|---|---|---|
| 1 | state の `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` | nsh | `parser_trail.go` の `emitVariableTrail` |
| 2 | `<SELF>_CHAIN_END_<FIELD>` と `<SELF>_MAX_DEPTH` | mpls | `bpfloop.go` の `chainEndCheck` と `chainEndRequire` |
| 3 | state が自分自身へ遷移する parser block | ipv6、gtp の拡張ヘッダ | `parser_loop.go` の `emitSelfLoop` |
| 4 | `out h_t[N] name` のスタックと、push する state | srv6 の segment | `codegen.go` の `emitStackEntryAddress` と `emitAuxWalkTailReanchor` |
| 5 | `out h_t name` と、select による gating | gtp の opt | `codegen.go` の `emitAuxGating` |
| 6 | `<SELF>_OPT_FLAGS_BYTE_OFFSET`、`<SELF>_OPT_TRIGGER_<NAME>`、`<SELF>_OPT_LEN_<NAME>` | gre | `codegen.go` の `emitFlagTriggers` |
| 7 | lookahead の kind で分岐して戻る multi-state loop | tcp の option | `parser_loop.go` の `emitMultiStateSelfLoop` |
| 8 | `ParserCounter` で残りを数える loop | ipv4 と geneve の option、srv6 の segment | `parser_counter.go` と `parser_loop.go` |

#### Mechanism 1 で primary header の後ろの trailer を飛ばす

primary の field から長さを求める `pkt.advance` は、`parser_trail.go` の `emitVariableTrail` が展開します。
loader が field のバイト位置、mask、shift、倍率、引く値を求め、codegen は `((byte & mask) >> shift) * scale` から引く値を引いて R4 に足します。
値が引く値を下回るときは失敗とし、足したあとの R4 を `ScratchBufSize` と scratch の末尾の両方と比較します。
同じ計算を、inline では `emitVariableTrailInline`、callback の中では `emitVariableTrailCallback` が生成します。
trailer の中身は field として読めません。

#### Mechanism 2 で同じ header の chain を終える

`<SELF>_CHAIN_END_<FIELD>` は、取り出した header の field が値と等しいときに chain を終えます。
静的な展開でも bpf_loop の callback でも、`chainEndCheck` が終端の検査を生成し、量化子の上限で終端していなければ `chainEndRequire` が拒否します。
`<SELF>_MAX_DEPTH` は上限の無い量化子の反復の上限です。

#### Mechanism 3 で 1 つの state が自分に戻る loop を回す

1 回目の反復は main の命令列にあり、`emitSelfLoop` が残りの反復の callback を作ります。
callback は state の本体と遷移を生成し、自分に戻る遷移では 0 を返して継続し、それ以外では 1 を返して終了します。
loop の後ろは done landing へ跳びます。

#### Mechanism 4 で aux header の stack を読む

スタックの要素の位置は、静的な添字なら `emitStaticStackEntryAddress`、実行時の添字なら `emitStackEntryAddress` が求めます。
実行時の添字は、読んだ値をスタックの容量と要素の数の両方と比較してから使います。
SRv6 の segment は `pc.set((bit<8>)(hdr.last_entry + 1))` で要素の数を数え、`consume_seg` が 1 つずつ push します。
loader の `deriveStackCountsFromCounters` がこの形から要素の数を求めるので、`any` と `all` は `last_entry + 1` を要素の数として使います。
walk のあと、`emitAuxWalkTailReanchor` が R4 を `layer_entry + 8 + (last_entry + 1) * 16` に置き直します。
TLV を持つ SRH では segment の列の末尾が次の header にならないので、その後ろの層には届きません。

#### Mechanism 5 で flag に gate された単発の aux を読む

loader の `computeAuxLayouts` が、aux を取り出す state に至る select の条件を `AuxGating` として求めます。
`emitAuxGating` は、field を読む前に primary のフラグを読んでこの条件を検証し、満たさなければ atom を偽にします。
`gtp.opt.exists` は、この条件そのものを検証します。

#### Mechanism 6 で flag ごとの optional field を飛ばす

`emitFlagTriggers` は、primary を進めたあとでフラグのバイトを R5 に 1 回読みます。
trigger ごとにビットを調べ、立っていれば bounds を確認して `OPT_LEN_<NAME>` のバイト数だけ R4 を進めます。
この機構と自明でない parser block は、loader の `validateLayoutExclusivity` が同じ protocol で使わせません。

#### Mechanism 7 で TLV の option を walk する

entry の state が lookahead の kind で分岐し、各 sibling の state が option を取り出して entry に戻る形です。
`vocab.IsMultiStateLoopEntry` がこの形を見つけ、`vocab.MultiStateLoopAbsorbedStates` が sibling を entry の callback に取り込みます。
`emitMultiStateSelfLoop` は bpf_loop を呼び、`emitMultiStateCallback` が callback を作ります。

inline の 1 回目が無いので、反復の上限は `MAX_DEPTH + 1` で、`parserTLVLoopCap` の 64 を超えると `ErrNotImplemented` になります。
同梱の tcp.p4 の entry は `pc.is_zero()` と lookahead の組で分岐するので、Mechanism 8 の counter の扱いも当てはまります。

callback は kind で分岐する前に `emitDynamicAuxSlotPrelude` を置きます。
この prelude は kind のバイトを読み、読まれる option の kind と一致すれば、その option の dynamic aux slot に現在の cursor を書き込みます。
slot に書く値が kind のバイトだけで決まるので、verifier はどの case を通ったかと、どの slot を書いたかの組み合わせを反復ごとに追いません。
2 つ以上の option を等値で比べる形では、prelude の代わりに `emitAccPrelude` が結果のビットを 1 つの slot に集めます。

walk の中で長さの不正を見つけると、callback は拒否の値を書いて終了します。
header が長さを宣言する領域の walk では、拒否を `<layer>_malformed_<state>` の landing で受け取ります。
この landing は R4 を walk の入口に戻し、option の slot を -1 に戻し、option-validity slot を 0 にして、宣言された長さだけ進みます。
宣言された長さそのものの検査は walk の前に残るので、そちらの失敗は拒否です。

#### Mechanism 8 で ParserCounter が数える領域を walk する

`ParserCounter` は parser block が宣言する残りの数です。
`parser_counter.go` が、counter の操作を次のように変換します。

| 操作 | 命令 |
|---|---|
| machine の入口 | `emitCounterSlotInit` が counter の slot を 0 にします。 |
| `pc.set(...)` | `emitCounterSetValue` が primary のバイトから値を計算し、slot に書きます。 |
| `pc.decrement(N)` | slot を読み、N を下回れば失敗し、N を引いて書き戻します。aux の field や lookahead のバイトを引く形もあります。 |
| `select(pc.is_zero())` | slot が 0 かどうかで分岐します。 |

entry の select のキーは、`pc.is_zero()` だけか、`pc.is_zero()` と lookahead の組です。
`emitMultiStateDispatch` は、前者を `emitMultiStateCounterDispatch` に、後者を `emitMultiStateCounterKindDispatch` に振り分けます。

counter をキーに持つ walk で、その層の option を読む式が 1 つもなければ、`canFallbackToBulkAdvance` が真になります。
このとき `emitCounterDrivenBulkAdvance` は bpf_loop を呼ばずに、`pc.set` と同じ式で計算した長さだけ R4 を進めます。
`.options.valid` を読む層と、失敗を拒否にする領域を持つ層では、walk の結果が必要なのでこの置き換えをしません。
要素の数を数える SRv6 の walk は例外で、置き換えたうえで `emitAuxWalkTailReanchor` が R4 を決めます。

次の 2 つの式では、前者は bpf_loop を呼ばず、後者は TCP の option の walk に bpf_loop を使います。

```
eth/ipv4/tcp[dport==443]  # compile できる
eth/ipv4/tcp where tcp.options.MSS.value == 1460  # compile できる
```

### 6.6 反復の上限を一覧する

walk と展開の上限は次の定数で決まります。

| 定数 | 値 | 場所 | 意味 |
|---|---|---|---|
| `staticChainCap` | 4 | `codegen/chain.go` | 固定長の層を静的に展開する `{n,m}` における m の上限です。 |
| `staticMachineChainCap` | 8 | `codegen/chain.go` | parser machine の層を展開するときの instance 数の上限です。 |
| `bpfLoopChainCap` | 32 | `codegen/bpfloop.go` | bpf_loop の chain の反復回数、1 つの state の self-loop の深さ、`any` と `all` の bpf_loop の容量の上限です。 |
| `parserTLVLoopCap` | 64 | `codegen/parser_loop.go` | multi-state loop の反復回数の上限で、`MAX_DEPTH + 1` と比較します。 |
| `staticAuxCap` | 2 | `codegen/where_auxloop.go` | `any` と `all` を常に静的に展開するときの容量の上限です。 |
| `DefaultMaxDepth` | 8 | `vocab/model.go` | `<SELF>_MAX_DEPTH` を宣言しない protocol の反復回数の上限です。 |
| `maxDepthCap` | 64 | `vocab/loader.go` | loader が受け付ける `<SELF>_MAX_DEPTH` の上限です。 |

loader は `MAX_DEPTH` を 64 まで受け付けますが、codegen は使う場所ごとに上記の上限で拒否します。

## 7. 上限と生成しない形を確かめる

この節では、型としては正しいものの codegen が扱わない形と、資源の上限をまとめます。
`ErrNotImplemented` の説明は `codegen/codegen.go` にあり、利用者向けの一覧はこの節と §3.7 です。

### 7.1 上限と ErrNotImplemented の一覧を引く

| 領域 | 上限と生成しない形 |
|---|---|
| 述語 | `has` 述語は生成しません。`flags & 0x12 == 0x12` のような bit 演算で書けます。 |
| 述語 | 角括弧の述語のうち、walk が見つける option や push で数える stack の要素を読むものは、記録の前に評価する場所では生成しません。where 節に移せば評価できます。 |
| 述語 | `in @set` は host が `Lang.SetSlots` を渡したときだけ生成します。 |
| option | 1 つの TLV の層で 2 つ以上の option を読む式は、すべての読み出しが `<option>.<field> == <const>` という等値の形で、かつ角括弧か where 節の最上位の `and` にあるときだけ生成します。畳める等値は `accMaxAtoms` の 16 個までです。 |
| where | 算術の入れ子は `maxArithDepth` の 16 段までです。`Bool == Bool` は入れ子ごとに 1 段を使い、`Bool == Bool` 自身の入れ子は 11 段までです。 |
| where | `in` は角括弧の中だけで使えます。where 節では `or` の列で書きます。 |
| capture | フィールドの列を取る capture は生成しません。 |
| alternation | 選択肢の数は 2 から `altCountCap` の 4 までです。量化子を付けた alternation は生成しません。 |
| alternation | 先頭の層には置けません。dispatch が揃わない optional な層の後ろにも置けません。 |
| 繰り返し | 固定長の層の繰り返しは `bpfLoopChainCap` の 32 回までです。parser machine の層の繰り返しは `staticMachineChainCap` の 8 instance までです。 |
| 繰り返し | parser machine を持たない可変長の層は繰り返せません。chain-end のルールを持つ parser machine の層も繰り返せません。 |
| parser machine | 1 つの state の self-loop の深さは 32、multi-state loop の反復回数は 64 までです。 |
| parser machine | select のフィールドのキーは 8 bit まで、退避するキーは 3 つまでです。可変長の tail の倍率は 2 の冪に限ります。 |
| callback | bpf_loop の callback の分岐は `callbackBranchThreshold` の 64 までです。 |
| stack | 実行時の位置、option の位置、選択肢の番号などの slot は、合計 36 個までです。 |
| 層の位置 | 長さの変わる層の後ろで、終わりの位置が分からない層は生成しません。 |
| label | 1 つの protocol の label は `MaxLabelInstancesPerProto` の 2 つまでです。これは resolver のエラーです。 |
| scratch | 可変長の walk と、その直後の読み出しは `ScratchBufSize` の 512 byte で打ち切ります。上限を越えたパケットは拒否します。 |

[BPF と照合するテスト](dsl-semantics.md#srv6-で読み取り上限を確かめる)では、Lean の `Host.filterBytes` に `codegen.ScratchBufSize` を設定します。
利用者向けの説明は [フィルタ式の書き方と実例](dsl-usage.md) にあります。

次の式は上記の表にある境界の例です。

```
eth/ipv4{1,8}/tcp  # compile できる
eth/ipv4{1,9}/tcp  # ErrNotImplemented
eth/mpls{1,32}/ipv4  # compile できる
eth/vlan{1,40}/ipv4  # ErrNotImplemented
eth/(ipv4|ipv6|vlan|mpls)  # compile できる
eth/(ipv4|ipv6|vlan|mpls|arp)  # ErrNotImplemented
eth/ipv4/tcp[flags has SYN]  # ErrNotImplemented
eth/ipv4/tcp capture tcp.flags, ipv4.dst  # ErrNotImplemented
```

### 7.2 ErrNotImplemented を試験で固定する

`ErrNotImplemented` の境界は、いくつかの試験が固定しています。

- `pkg/kunai/notimpl_inventory_test.go` の `TestNotImplementedBoundaries` は、文書に書いた上限ごとに、上限を越える式と、その 1 つ内側の式を並べて確かめます。
- 同じファイルの `TestDocMarkedDSLExamples` は、`docs/ja/dsl-*.md` のコードブロックで行末に `# compile できる` か `# ErrNotImplemented` を付けた式をコンパイルし、印のとおりになるかを確かめます。
- Lean の spec が作る vector のうち、`goStatus` が `notImplemented` のものについては、Go が `ErrNotImplemented` を返すことを確かめます。

試験の仕組みは [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md#3-試験の仕組みを使う) にあります。

## 8. capture の長さを推定する

この節は `CaptureInfo` の 2 つの値をコンパイル時に求める方法を説明します。
どちらも `codegen/capture.go` の `computeCapture` が求めます。
host が値をどう使うかは [host ABI リファレンス](host-abi-reference.md#52-captureinfo-を読む) にあります。

### 8.1 MaxCapLen を求める

`MaxCapLen` は host がパケットからコピーする長さです。
capture 節が無ければ 0 のままで、host は自分の既定値を使います。
capture 節があれば、`captureLength` が節ごとの長さを求め、最も大きい値を `MaxCapLen` にします。

| 節 | 長さ |
|---|---|
| `CapAll` | 0 で、host の既定値になります。 |
| `CapHeaders`、`CapHeadersPlus` | `prefixHeaderSizeUpper` が求めた全層の header の長さに N を足します。 |
| `CapToLayer` | 対象の層の手前までの長さに、その層が一致しうる instance の数と header の長さの積、および N を足します。 |
| `CapAbsolute` | N です。 |

長さは header の固定部だけを数えます。
長さの違う選択肢を持つ alternation は最も長い選択肢を、量化子の付いた層は一致しうる最大数の instance を数えます。
walk が読む option や拡張ヘッダは数えないので、それらを持つ frame は最後の header の途中で切れます。
`eth/ipv4/tcp capture headers` は 54 byte、`eth/vlan+/ipv4/udp capture headers` は vlan を `MAX_DEPTH` の 8 個として 74 byte です。vlan は `MAX_DEPTH` を宣言しないので、既定の `DefaultMaxDepth` の 8 になります。

各 capture 節の `where` は全体の where 節に `and` で結合され、フィルタの条件になります。

### 8.2 FilterMinPrefix を求める

`FilterMinPrefix` は、フィルタが判定のために読むパケットの先頭部分の長さです。
tracing の host はこの長さだけパケットを scratch にコピーします。
`inferFilterMinPrefix` が求め、0 は解析を断念したことを意味します。

次の層が 1 つでもあれば 0 を返します。

- `NeedsRuntimeOffset` が立った層、または量化子の付いた層
- parser machine か flag trigger を持つ層、または選択肢のどれかがそれに当たる alternation

それ以外の場合は、alternation の最も長い選択肢で数えた全層の header の長さと、`inferMinCapLenFromWhere` が求めた where 節と角括弧の述語が読むフィールドの末尾を比べ、大きいほうを返します。
`eth/vlan[tci==100]` は 18 byte になり、parser machine を持つ ipv4 を含む `eth/ipv4/tcp` は 0 になります。
`inferFilterMinPrefix` は解析中の panic を捕捉して 0 を返し、標準エラーに理由を書きます。

`FilterMinPrefix` は `MaxCapLen` から独立しています。
where 節から求めた長さは `MaxCapLen` には使わないので、capture 節を書かない式はパケットを既定の長さまでコピーします。

## 関連する文書を読む

- [host ABI リファレンス](host-abi-reference.md) は、`Capabilities`、`Output`、レジスタと stack の規約を host の側から説明します。
- [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md) は、`.p4` の読み込み、p4lite、`make p4c-check`、`dsltest` を説明します。
- [P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md) は、`.p4` を書く人向けの規約です。
- [Kunai DSL の型と演算の規則を引く](dsl-types.md) は、型のルールと意味論です。
- [複数の TCP option を読むフィルタを bit accumulator と forget で生成する](dsl-multi-option-accumulator.md) は、複数の TCP option を 1 回の walk で評価する仕組みです。
- [vocabulary に P4-16 を使う理由](kunai-overview-article.md) は、protocol の知識の書き方を選んだ理由を説明します。
- [`codegen.go`](../../pkg/kunai/codegen/codegen.go) のパッケージ doc は、レジスタと label の規約の原典です。
