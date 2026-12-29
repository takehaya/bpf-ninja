# Kunai の vocab loader と試験の仕組みを読む

このページは `.p4` の vocab を `ProtocolSpec` にする loader の内部と、Kunai のコンパイラを確かめる試験の仕組みを説明します。
loader を変更する開発者、新しい種類の宣言を vocab に足す開発者、コンパイラの変更を試験で確かめる人が使います。
`.p4` を書く人向けの規約とエラーの対処は [P4 で新しいプロトコルを追加する](../dsl-vocab-authoring.md) にあり、このページでは繰り返しません。
loader が作った `ProtocolSpec` をコンパイラがどう使うかは [Kunai コンパイラのパイプラインを読む](../dsl-internals.md) にあります。

## 1. 全体を見渡す

vocab は 2 段の検査を通って `ProtocolSpec` になり、resolver と codegen が読みます。
CI では本物の P4 コンパイラによる検査と、Lean の仕様との照合も実行されます。
図[-@fig:kunai-vocab-load]は、`.p4` が `ProtocolSpec` になる経路と、結果を読む側を示します。

![.p4 の vocab を読み込む経路と、結果の使い道](../../figures/svg/kunai-vocab-load.svg){#fig:kunai-vocab-load width=140mm}

| 図の部分 | 内容 |
|---|---|
| 1 `p4lite.Parse` | 1 段目の検査です。P4-16 の部分集合として構文を検査し、`*p4lite.File` を返します。 |
| 2 build and check the spec | 2 段目の検査のうち、ファイルごとに行う部分です。`loadFile` が名前の規約、parser machine の形、容量を検査し、`ProtocolSpec` を組み立てます。 |
| 2 checks across files | 2 段目の検査のうち、全ファイルを読んだあとに行う部分です。`vocab.Load` が protocol 名の重複、annotation が指す field、dispatch の衝突を調べます。 |
| `map[string]*vocab.ProtocolSpec` | `vocab.Load` の結果です。同梱の vocab の結果は `dslvocab.Bundled` が保持します。 |
| `resolve`、`codegen` | フィルタのコンパイルで spec を読みます。 |
| `WriteProtocolCatalogue`、`WriteProtocolHelp` | `--dsl-help` の出力と `protocols.md` を作ります。 |
| `vocab2lean` | `make lean-vocab` で、Lean の仕様の `VocabData.lean` を作ります。 |
| `make p4c-check` | `.p4` を loader を通さずに読み、`p4test --parse-only` で P4-16 として読めるかを確かめます。 |

| 仕組み | 場所 | 節 |
|---|---|---|
| p4lite の構文の検査 | `pkg/kunai/vocab/p4lite` | §2.3 |
| loader の順序と検査 | `pkg/kunai/vocab/loader.go` | §2.1、§2.4 |
| parser machine の構築 | `pkg/kunai/vocab/parser_machine.go` | §2.5 |
| annotation の読み取り | `pkg/kunai/vocab/header_annotations.go`、`loader.go` | §2.6 |
| stack の容量の検査 | `pkg/kunai/vocab/model.go` | §2.7 |
| `.p4` から作るファイル | `spec/lean/gen/vocab2lean`、`cmd/bpf-ninja` の `TestDocumentation` | §2.8 |
| P4-16 との関係と `make p4c-check` | `scripts/p4c-check.sh`、`docker/p4c-check`、`.github/workflows/p4c-check.yml` | §2.9 |
| root なしで走る試験 | `pkg/kunai/...` | §3.1 |
| パケットを流す試験 | `pkg/kunai/dsltest` | §3.2 |
| 命令列の golden | `pkg/kunai/dsltest/golden_test.go` | §3.3 |
| Lean の spec vector | `spec/lean`、`pkg/kunai/dsltest/spec_vectors_test.go` | §3.4、§3.5 |
| verifier の処理量 | `pkg/kunai/dsltest/verifier_stats_test.go` | §3.6 |
| kernel 上の load の試験 | `internal/program`、`scripts/test/privileged.py` | §3.7 |

## 2. vocab を読み込む

この節は、`vocab.Load` が `.p4` を読み、検査し、`ProtocolSpec` を組み立てる流れを説明します。

### 2.1 Load と loadFile の順序をたどる

`vocab.Load(fsys, root)` は、`root` の直下にある `.p4` だけを名前の順に読みます。
サブディレクトリは読みません。
同梱の vocab は `dslvocab.Bundled` が `protocols.FS` を渡して読みます。

`Load` は最初に、ファイル名から拡張子を除いて小文字にした名前を `knownProtos` に集めます。
この集合は、const の親が本物の protocol かどうかを決めるために使います。
次に、ファイルごとに `loadFile` を呼びます。

`loadFile` は次の順に処理します。

1. `p4lite.Parse` でファイルを構文として読みます。
2. ファイル名から protocol 名を決め、`findPrimaryHeader` が `<name>_h` の primary header を探します。header の名前の重複もここで拒みます。
3. `classifyConsts` が const を分類します。§2.4 で説明します。
4. `buildParseStateMachine` が parser block を state machine にします。§2.5 で説明します。
5. `buildFlagTriggers` が `OPT_TRIGGER_<NAME>` と `OPT_LEN_<NAME>` を組にします。
6. `readHeaderAnnotations`、`readParserOptionSegment`、`readParserOptionRegion`、`readParserParamLayouts` が annotation を読みます。
7. `readParserParamCounts` が、`@kunai_stack_count` で宣言された要素の数を読みます。
8. `ProtocolSpec` を組み立て、`resolvePushedStackCounts` が parser の push する stack の要素の数の求め方を決め、`resolveStackLayouts` が宣言だけの stack の位置を決めます。
9. `validateLoadedSpec` が組み立てた spec を検査します。

すべてのファイルを読んだあと、`Load` はほかのファイルも必要な処理をします。

- 同じ protocol 名のファイルが 2 つあれば拒みます。
- `resolveHeaderWritebackTargets` が `@kunai_writeback` の書き戻し先の field を確かめます。
- `computeRequires` は parser が値を制限する primary のフィールドを記録します。
  `ProtocolSpec.SelectDispatch` は、まず親を指定した定数を探します。
  別のプロトコルを親とする `NO_CHECK` の宣言があれば、このフィールドを `DispatchSelfValidating` に使います。
  codegen は optional な層を消費する前に値を調べます。
- `resolveDispatchExprs` が `const bool KUNAI_<SELF>_<PARENT> = <expr>;` の条件式を親の header に照らして検証し、DNF の条件節へ展開します。
- `checkDispatchCollisions` が、2 つの子が同じ親の共有フィールド上で同じパケットに一致しないかを確かめます。

組み立てた `ProtocolSpec` は `vocab/model.go` で定義されています。
resolver と codegen が主に読む項目は次のとおりです。

| 項目 | 内容 |
|---|---|
| `Name`、`HeaderName`、`Fields` | protocol 名、primary header の名前、primary の field の並びです。 |
| `Consts` | 分類した dispatch の const です。`SelectDispatchConst` が親の名前で引きます。 |
| `MaxDepth`、`ChainEnd` | `<SELF>_MAX_DEPTH` と `<SELF>_CHAIN_END_<FIELD>` です。`ChainDepth` は `MaxDepth` が 0 なら `DefaultMaxDepth` を返します。 |
| `FlagTriggers`、`FlagsByteOffset` | flag で決まる optional field の並びと、flag の byte の位置です。 |
| `ParseStateMachine` | parser block の state machine です。自明な parser block では nil です。 |
| `HeaderAnnotations`、`StackLayouts`、`StackCounts` | annotation から読んだ値と、stack の位置と要素の数の求め方です。 |
| `OptionSegment`、`OptionRegionFault` | option を指す path の 2 番目の部分の名前と、領域の中の失敗の扱いです。 |
| `File`、`Source` | p4lite の AST 全体と、エラーに使うファイルの path です。 |

`HasVariableLayout` は、parser machine か flag trigger を持つ protocol で真になります。codegen は子の dispatch を layer-entry slot から読むかどうかをこれで決めます。

### 2.2 2 段の検査を区別する

vocab の検査は、p4lite による構文の検査と、loader による形と意味の検査の 2 段に分かれます。

| 段 | 関数 | 調べること | エラーの例 |
|---|---|---|---|
| 1 段目 | `p4lite.Parse` | P4-16 の部分集合として書けているかを調べます。宣言、statement、select の書き方、整数の書き方、幅の範囲です。 | `p4lite does not support "action"`、`expected 'state' or 'ParserCounter' in parser body` |
| 2 段目 | `vocab.Load` | 書けた内容が loader と codegen の扱える形かを調べます。名前の規約、parser machine の形、容量、ファイルをまたぐ衝突です。 | `missing primary header`、`parser blocks declared; MVP supports at most one`、`the parser can push N entries onto X but it holds M` |

1 段目を通っても 2 段目で拒まれる例があります。
parser block を 2 つ書いたファイルや、byte の境界に揃わない header を取り出すファイルは、p4lite では読めても loader が拒みます。
`vocab.Load` は内部で `p4lite.Parse` を呼ぶので、1 段目のエラーもそのまま返ります。

p4lite が受け付ける書き方は、P4-16 にも含まれるように作られています。
同梱の `.p4` については、§2.9 の `make p4c-check` が CI でこれを確かめます。

### 2.3 p4lite が受け付ける構文を知る

p4lite は `pkg/kunai/vocab/p4lite` の手書きの再帰下降 parser です。
`lexer.go` がトークンに分け、`parser.go` が `File` を作り、`types.go` が型を定義します。

| 位置 | 受け付けるもの |
|---|---|
| top level | `header`、`enum`、`const`、`extern`、`parser`、`@name[k=v, ...]` の annotation |
| header の field | `bit<N> name;` で、N は 1 から 2048 です。先に宣言した enum の名前も型に書けます。 |
| enum | `enum bit<N> E { A = <int>, ... }` で N は 1 から 64 です。member の値は幅に収まる必要があります。 |
| const | `const bit<N> X = <int>;`（N は 1 から 64）、`const bool X = true;` / `false;` / `<論理式>;`、`const tuple<T1, ...> X = { v1, ... };`（`T` は `bool`、`bit<N>`、または宣言済み `enum`）です。値は幅に収まる必要があります。 |
| extern | `extern <Name> { ... }` で、本体は括弧の対応だけを見て読み飛ばします。 |
| parser の引数 | `packet_in pkt`、`out H name`、`out H[N] name` で、各引数の前に annotation を書けます。 |
| parser の本体 | `state` と、`ParserCounter() name;` による counter の宣言です。 |
| state の statement | `obj.extract(x)`、`obj.extract(x.next)`、`obj.advance(...)`、`counter.set(...)`、`counter.decrement(...)` |
| transition | `accept`、`reject`、state 名、`select(...) { ... }` |
| select のキー | field の path、`pkt.lookahead<bit<N>>()`、`counter.is_zero()` |
| select の case | 整数、同じファイルの const の名前、`E.A` の形の enum の member、`_`、`true` と `false`、それらの組、`default` |
| 整数 | 10 進と `0x` の 16 進です。`010` は 10 進の 10 です。 |

`advance` は 3 つの形だけを受け付けます。
整数の literal、`((bit<N>)(hdr.<F> - K)) << S` か `((bit<N>)(hdr.<F> & MASK)) << S` の field の形、`((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) << S` の lookahead の形です。
`set` は field の形に加えて、`(bit<N>)(hdr.<F> + K)` の形を受け付けます。
`decrement` は整数、`<aux>.<field>`、`(bit<N>)pkt.lookahead<bit<M>>()[hi:lo]` を受け付けます。

annotation は `@name[k=v, ...]` の構造化した形だけで、値は整数、識別子、`proto.field` のいずれかです。
`@name(...)` の位置で並べる形は拒みます。
extern の宣言には annotation を付けられません。

p4lite が拒むものは次のとおりです。

- `action`、`table`、`control`、`apply` は、lexer の `rejectedKeywords` が `p4lite does not support` のエラーにします。
- `struct`、`header_union`、`typedef`、`type`、`package` などの宣言は、top level で `expected 'header', 'enum', 'const', 'extern', 'parser', or '@annotation' at top level` のエラーになります。
- 値の無い `enum E { A, B }` は `only a serializable` で始まるエラーになります。enum への annotation も書けません。
- parser の中の `const` や変数の宣言、代入、`verify` は書けません。
- select の case の mask と範囲、`0b` と `0o` の整数、幅付きの整数は書けません。
- `bool` や `int<N>` や `varbit<N>` の field は書けません。

select の case に書いた const の名前は、`resolveConstMatches` がファイル全体を読んだあとで値に置き換えます。
置き換えた arm は整数を直接書いた arm と同じになります。
p4lite の受け付ける範囲は `p4lite/conformance_test.go` が、P4-16 で書けても p4lite が拒む形を並べて固定しています。

### 2.4 const を分類する

const は名前で意味が決まり、`classifyConsts` が分類します。
まず、同じ名前の const があれば拒みます。
続けて const ごとに `classifyConst` を呼び、名前が `KUNAI_` で始まるかどうかで振り分けます。

`KUNAI_` で始まる const は層から層への dispatch です。
`classifyKunaiConst` が次のように分類します。

| 名前 | 分類 | 条件 |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_NO_CHECK` | `DispatchNoCheck` | `bool` リテラルで、値が `true` でなければなりません。 |
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `DispatchField` | `bit<N>` 型で、`<PARENT>` が `knownProtos` にある protocol でなければなりません。 |
| `KUNAI_<SELF>_<PARENT>` | `DispatchField` | `bool` 条件式で、`<PARENT>` が `knownProtos` にある protocol でなければなりません。Pass 2 の `resolveDispatchExprs` が DNF に展開します。 |

`<PARENT>` が protocol でなければ、`KUNAI_` を外すよう促すエラーになります。
以前あった `@kunai_dispatch_require` は撤廃されており、付けると `const bool KUNAI_<SELF>_<PARENT> = ...;` への移行を促すエラーになります。

`KUNAI_` で始まらない const は、`classifyBareConst` が次の順に調べます。

1. `<SELF>_` で始まらなければ拒みます。
2. `<SELF>_MAX_DEPTH` は `setMaxDepth` が記録します。`bit<N>` 型で、値の範囲は 1 から `maxDepthCap` である 64 までです。
3. `<SELF>_OPT_FLAGS_BYTE_OFFSET`、`<SELF>_OPT_TRIGGER_<NAME>`、`<SELF>_OPT_LEN_<NAME>` は flag trigger の値として記録します。
4. `<SELF>_HDRLEN_` で始まる名前は `pkt.advance` で書くよう促すエラーにします。
5. `<SELF>_CHAIN_END_<FIELD>` は `setChainEnd` が記録します。1 つの protocol につき 1 つだけです。
6. `<SELF>_<PARENT>_NO_CHECK` は、`KUNAI_` を付けるよう促すエラーにします。
7. `SANITY` を含む名前は parser block の自己検証で書くよう促すエラーにします。
8. `<SELF>_<PARENT>_<FIELD>` は `checkValueOnlyConst` が調べます。`<PARENT>` が実際の protocol なら `KUNAI_` を付けるよう促すエラーにし、そうでなければ select の値として受け付けます。
9. どれにも当たらなければ `does not match` というエラーにします。

`CHAIN_END` を `<PARENT>_<FIELD>` より先に調べるので、`<SELF>_CHAIN_END_<X>` は Field dispatch とは解釈されません。
select の値として受け付けた const は `Consts` に入らず、p4lite が select の arm に畳み込みます。

分類後、`mergeAltDispatchConsts` が `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT` と `..._ALT_<NAME>` を base の const の `AltValues` に移します。
`_ALT2` のような番号付きの形は拒否します。
`checkOneFieldDispatchPerParent` は、1 つの子が同じ親に 2 つの Field dispatch を持たないことを検証します。

### 2.5 parser block を state machine にする

`buildParseStateMachine` は、parser block を `vocab.ParseStateMachine` に変換します。
parser block が無いファイルでは nil を返します。

1. parser block が 2 つ以上あれば拒否します。
2. `resolveParserParams` が out 引数を header と stack に分けます。
3. `indexStates` が state に番号を振り、`start` を入口にします。state の数は最大 16 で、上限は `parserMachineMaxStates` です。
4. `resolveCounters` が `ParserCounter` の宣言を集めます。
5. `walkOrder` が、入口の state を先頭に置き、ほかの state をそこへ至る state の後ろに並べます。宣言の順は問いません。続いて `buildState` が、state ごとに statement と遷移を `ParseState` に変換します。
6. `validateStateGraph` が遷移の形を検証します。
7. `isTrivialMachine` が真なら nil を返します。`start` だけの state が primary を取り出して accept する形であり、codegen では固定長の経路として扱います。
8. `resolveHeaderPositions` が、各 header がカーソルからどれだけ後ろにあるかと、各 state と extract が層のどこから始まるかを決めます。
9. `computeAuxLayouts` が、aux header ごとに定数の offset と gating を決めます。定数で決まらない aux には `Recorded` を付け、filter が walk の途中で位置を記録します。`resolveOwnedStacks` は option 内の stack の所有者を決めます。

`buildState` が受け付ける select のキーは最大 3 つで、上限は `parserMachineMaxKeys` です。lookahead のキーは 8、16、24 bit のいずれかです。1 つの state で push できるのは 1 回までです。

`resolveHeaderPositions` はすべての経路をたどります。可変長の読み飛ばしで変わる距離や、経路によって違う距離は `UnknownDist` です。codegen も select の鍵、advance、counter でこの結果を使います。`resolveStackBases` は、各 header stack で先頭の要素が始まる offset を、同じ方法で決めます。walk 自身が位置を覚えておく必要のある header は、`resolvePositionReads` が洗い出します。

`vocab.IsMultiStateLoopEntry` と `vocab.MultiStateLoopAbsorbedStates` は、TLV の walk の入口と、その callback に取り込む state を codegen に知らせます。
loader は extern の宣言を読みません。
`ParserCounter` の宣言は、`make p4c-check` で p4c が名前を解決できるように書きます。

### 2.6 annotation を読む

loader が意味を持たせる annotation は、`header_annotations.go` の定数が名前を定めています。

| annotation | 付ける場所 | 読む関数 |
|---|---|---|
| `@kunai_variable_tail` | header | `readHeaderAnnotations` と `lowerKunaiVariableTail` |
| `@kunai_writeback` | header | `readHeaderAnnotations` と `lowerKunaiWriteback` |
| `@kunai_option_segment` | parser | `readParserOptionSegment` |
| `@kunai_option_region` | parser | `readParserOptionRegion` |
| `@kunai_layout` | parser の引数 | `readParserParamLayouts` |
| `@kunai_stack_count` | parser の引数 | `readParserParamCounts` |

知らない名前の annotation は読み飛ばします。知っている annotation に知らないキーがあれば、`requireKnownKeys` が拒否します。
各キーの意味は [P4 で新しいプロトコルを追加する §8](../dsl-vocab-authoring.md#8-kunai_-アノテーション) にあります。

宣言だけの stack の要素数は、`@kunai_stack_count` で与えた値です。
parser が push する stack では、filter が実行時に push の回数を数えます。ただし、primary の field が示す数とちょうど同じ数の要素を push する parser だと `countedPushWalk` が判定したときは別です。
このとき `resolvePushedStackCounts` は、その field と足す値から要素数を求めます。`@kunai_stack_count` の指定がこれと異なれば拒否します。
同梱の srv6.p4 はこの方法で `last_entry + 1` を要素数にします。

### 2.7 stack の容量を検査する

`validateLoadedSpec` は、組み立てた spec に対して次の検査を行います。

| 関数 | 検査 |
|---|---|
| `validateExits` | reject 以外で終わる経路があり、どの経路も primary header の長さ以上を読んでから終わることを検証します。 |
| `validateOptionRegion` | 失敗を読み飛ばす領域が byte 単位で数えられることと、入口の state で長さが決まることを検証します。 |
| `validateStackCapacity` | parser が push しうる要素数を stack が保持できることを検証します。 |
| `validateDeclareOnlyStacks` | push されない top level の stack に `@kunai_layout` があることを検証します。 |
| `validateLoadedSpec` 内の検査 (`FindField`) | `<SELF>_CHAIN_END_<FIELD>` の field が primary にあることを検証します。 |
| `validateLayoutExclusivity` | flag trigger と自明でない parser block を同じ protocol で使っていないことを検証します。 |

`validateStackCapacity` は、stack ごとに `StackPushBound` を容量と比較します。
`StackPushBound` は、その stack に push する state ごとに 1 を数え、machine が戻る遷移を持つ場合は、さらに `MAX_DEPTH` を足した値です。
容量が足りなければ、`the parser can push N entries onto X but it holds M` というエラーにします。
push する state が 1 つだけで、戻る遷移があり、`MAX_DEPTH` を宣言していなければ、既定の 8 を足して 9 個分の容量が必要です。
長さを宣言する領域内で header の field から要素数を数える stack は、容量を超えた要素を切り捨てて扱うため、この検査の対象外です。

### 2.8 生成するファイルを揃える

`.p4` から生成するファイルが 2 つあり、どちらも `.p4` と一致しているかを CI が検証します。

| ファイル | 作るコマンド | 確かめる CI |
|---|---|---|
| `spec/lean/Kunai/VocabData.lean` | `make lean-vocab` が `spec/lean/gen/vocab2lean` を実行します。 | `.github/workflows/lean-spec.yml` |
| `docs/{ja,en}/cli/generated/protocols.md` | `make docs-update` | `cmd/bpf-ninja` の `TestDocumentation` が検証し、`make docs-check` はこの試験だけを実行します。 |

`vocab2lean` は loader の出力から Lean の vocab を生成するため、Lean の仕様が `.p4` からずれることはありません。

### 2.9 P4-16 との関係を確かめる

p4lite は P4-16 の厳密な部分集合であり、vocab に必要な宣言だけを受け付けます。
主な違いは次のとおりです。

| 領域 | P4-16 | p4lite |
|---|---|---|
| top level の宣言 | header、struct、header_union、enum、error、match_kind、typedef、type があります。ほかに extern、action、table、control、parser、package、instantiation、const もあります。 | header、enum (`enum bit<N>` だけ)、const、extern、parser |
| header の field の型 | `bool`、`bit<N>`、`int<N>`、`varbit<N>`、型の別名、header stack など | `bit<N>` と、`enum bit<N>` の名前だけです。 |
| const の型と値 | 任意の型と式 | `bit<N>` と `bool`、整数の literal だけです。 |
| parser の引数 | `in`、`out`、`inout`、方向なし | `packet_in` と `out` だけです。 |
| parser の中の宣言 | const、変数、instantiation、value_set | `ParserCounter() name;` だけです。 |
| statement | 代入、method 呼び出し、block、条件分岐など | `extract`、`advance`、`set`、`decrement` の決まった形だけです。 |
| select の case | 整数、`default`、`_`、mask、範囲、名前、組 | 整数、const の名前、`_`、`true` と `false`、組、`default` です。 |
| 整数 | 10 進、16 進、8 進、2 進、幅付き | 10 進と 16 進です。 |
| annotation | 任意の宣言に `@name` と `@name(...)` | `@name[k=v, ...]` だけです。 |

`make p4c-check` は、同梱の `.p4` が本物の P4 コンパイラで読めることを検証します。
`scripts/p4c-check.sh` が `docker/p4c-check` の image を作成して実行します。
image は p4c のバージョンを固定した `p4lang/p4c` を基にしています。
`check.sh` は、ファイルごとに `#include <core.p4>` を先頭に追加したコピーを `p4test --parse-only --Werror` に渡します。
検査に通ったファイルは `.p4c-cache` に記録します。ファイルの内容、コンパイラの実行ファイル、検査スクリプトのすべてが前回と同じときだけ、検査を省きます。

CI の `.github/workflows/p4c-check.yml` は、`.p4`、`pkg/kunai/vocab`、`docker/p4c-check`、`scripts/p4c-check.sh`、workflow 自身のいずれかが変わったときに同じ検査を実行します。
Docker の layer と `.p4c-cache` の記録は GitHub Actions の cache に残します。

## 3. 試験の仕組みを使う

この節は Kunai のコンパイラを確かめる試験の種類と、それぞれの仕組みを説明します。

### 3.1 root なしで走る試験を知る

`go test ./pkg/kunai/...` は root 権限なしで実行できます。
パケットを流す試験は root が要るので飛ばされ、コンパイルだけを確かめる試験が実行されます。
`.p4` の構文検証も合わせて実行できます。

```sh
go test ./pkg/kunai/...
make p4c-check
```

| 試験 | 場所 | 確かめること |
|---|---|---|
| package ごとの単体試験 | `lexer`、`parser`、`resolve`、`codegen`、`vocab`、`vocab/p4lite` | 各段の振る舞いとエラーです。`vocab` の試験は同梱の vocab をすべて読みます。 |
| `TestGolden` | `dsltest/golden_test.go` | 生成する命令列が golden と一致することです。§3.3 で説明します。 |
| `TestSpecVectors`、`TestSpecVectorsGenerated` | `dsltest/spec_vectors_test.go` | root なしでは、コンパイルの期待結果と capture の長さだけを確かめます。 |
| `TestSpecASTRoundTrip` | `dsltest/spec_ast_json_test.go` | Lean の印字、Go の parser、JSON の符号化が一致することです。 |
| `TestNotImplementedBoundaries`、`TestDocMarkedDSLExamples` | `pkg/kunai/notimpl_inventory_test.go` | 文書に書いた上限と、文書の例の判定です。 |
| `TestZeroCapsIsHostAgnostic` | `pkg/kunai/compile_test.go` | zero 値の `Capabilities` の filter が host の register と stack に触れないことです。 |

`TestDocMarkedDSLExamples` は、`docs/ja/dsl-*.md` のコードブロックで行末に `# compile できる` か `# ErrNotImplemented` を付けた行をコンパイルします。
対象は `dsl-` で始まるファイルだけなので、ファイル名を変えるとその例は試験から外れます。

### 3.2 dsltest の runner で packet を流す

`pkg/kunai/dsltest` は、コンパイルした filter を XDP の試験プログラムに包み、`BPF_PROG_TEST_RUN` でパケットを流します。
root が要り、root でなければ試験を飛ばします。
bpf-ninja の内部の package に依存しないので、Kunai の試験の helper として単独で使えます。

| 関数 | 用途 |
|---|---|
| `New(t, expr)` | 同梱の vocab と zero 値の `Capabilities` でコンパイルして読み込みます。 |
| `NewOn(t, expr, Target)` | `Target.Caps` でコンパイルし、`Target.Action` を観測した戻り値として見せます。 |
| `NewWithVocab(t, expr, v)` | 試験が作った vocab でコンパイルします。 |
| `NewFromOutput(t, expr, out, action)` | コンパイル済みの `Output` を読み込みます。 |
| `NewFromOutputStackFilled` | kunai の stack の領域を指定の値で埋めてから filter を実行します。 |
| `Runner.Match(t, pkt)` | filter がパケットを受理したかを返します。 |
| `Runner.MatchKey(t, pkt)` | `Match` に加えて、set の key の領域に filter が書いた 16 byte を返します。 |

wrapper は `runner.go` の `buildXDPWrapper` が作ります。
`bpf_xdp_load_bytes` でパケットの先頭を `ScratchBufSize` の大きさの per-CPU map にコピーし、R0 と R1 を用意して filter を実行します。
map の後ろには 16 byte の tracing の引数を模した領域があり、stack の -48 にその pointer を置きます。
そのため、host の `FexitFetcher` は bpf-ninja の fexit と同じ形で action を読めます。
filter の前には set の key の領域の -40 から 16 byte を 0 にします。
結果は XDP の戻り値で、受理なら `XDP_PASS` です。

パケットは `builders.go` の関数が gopacket で組み立てます。
`Build` は `PacketOpts` に従って Ethernet、VLAN、MPLS、IP、IPv4 と TCP の option、L4、payload を並べます。`BuildGTPU`、`BuildSRv6`、`BuildGRE` などが各 protocol の frame を作ります。

### 3.3 golden で命令列の変化を見る

`TestGolden` は、codegen の出力を `dsltest/testdata/golden` と比べます。
対象は spec vector のうちコンパイルできるはずのすべての式と、`goldenCurated` に並べた式です。

- `manifest.tsv` は、対象の式ごとに出力の hash を持ちます。
- `goldenCurated` の式は命令列の全文も `F01.asm` のようなファイルに持ちます。レビューでは主にこの全文を読みます。
- 各式を 2 回コンパイルし、結果が違えば失敗します。label の番号が式だけで決まることも確かめます。
- `hostRegsKept` が、`Main` が R6 から R9 を書き換えず、bpf2bpf の関数を呼ばないことを確かめます。

命令列を変えるつもりの変更では、`make golden-update` で golden を書き直し、変わった式の一覧を確かめます。
`make golden-diff GOLDEN_BASE=main` は、指定した base との間で全式の命令列の差分を表示します。
命令列を変えないつもりの変更では、golden が変わらないことを確かめます。

```sh
make golden-update
make golden-diff GOLDEN_BASE=main
```

### 3.4 Lean から作る spec vector を照合する

`spec/lean` は、Kunai の構文と意味論を Lean 4 の関数として書いた仕様です。
`make lean-gen` が Lean の評価器から 2 つの JSON を作ります。

```sh
make lean-gen
```

| ファイル | 内容 |
|---|---|
| `dsltest/testdata/spec_vectors.json` | Lean の中で期待する判定を証明した golden の vector です。 |
| `dsltest/testdata/spec_vectors_gen.json` | golden のパケットを切り詰めたり byte を反転したりした vector で、判定は Lean の評価器が計算したものです。 |

vector は host の種類、式、パケット、action、set、期待する判定、`goStatus` を持ちます。
`TestSpecVectors` と `TestSpecVectorsGenerated` は vector ごとに次のように確かめます。

| `goStatus` と期待 | 確かめること |
|---|---|
| `notImplemented` | `Compile` が `ErrNotImplemented` を返すことです。 |
| `ok` で期待が `illTyped` | `Compile` が `ErrNotImplemented` 以外のエラーを返すことです。 |
| `ok` で期待が `accept` または `reject` | コンパイルでき、root があればパケットの判定が Lean と一致することです。 |

`goStatus` が `ok` と `notImplemented` 以外ならテストは失敗します。
[SRv6 の読み取り上限](../dsl-semantics.md#srv6-で読み取り上限を確かめる)を検査する `srv6-past-scratch-window` も照合対象です。
Lean と BPF はどちらも 512 バイトを超える読み出しを拒否します。

host の種類は `specHostCaps` が `Capabilities` に対応させ、`Kunai/Host.lean` の host と揃えています。
set を宣言した vector では、`specSetSlots` が bpf-ninja と同じ規則で key の slot を割り当て、filter が書いた key を vector の要素と照合します。

root があるときは、kunai の stack を 0 で埋めた場合と -1 で埋めた場合の 2 回、同じ vector を流します。
書く前の slot を読む filter は、2 回の結果が食い違うので見つかります。
`checkCaptureBound` は、`headers`、`headers+N`、`absolute N` だけの vector で、`MaxCapLen` とパケットの長さの小さいほうが Lean の期待と一致することも確かめます。

CI の `.github/workflows/lean-spec.yml` は、`vocab2lean` の出力と `VocabData.lean`、Lean から作り直した 2 つの JSON と commit された JSON をそれぞれ比べます。
vector の足し方は [Lean 形式仕様の README（英語）](../../../spec/lean/README.md) にあり、仕様の判断の記録は [Lean 仕様の設計判断](../../../spec/lean/DECISIONS.md) にあります。

### 3.5 Lean のモデルが扱わない範囲を知る

Lean の仕様は、式の構文と意味論、aux header を読む p4lite の parser machine を扱います。
`spec/lean/README.md` のとおり、eBPF の命令の意味、codegen の正しさ、verifier は扱いません。
そのため、spec vector の照合は、生成した命令が Lean の判定と同じ判定をすることを、選んだパケットについて確かめるものです。
すべてのパケットで一致することの証明ではありません。

`notImplemented` の vector は、仕様では意味があるが Go が生成しない形です。

verifier が受け付けるかどうかは、Lean の照合とは別に、kernel 上で load する試験が確かめます。

### 3.6 verifier の処理量を見張る

`dsltest/verifier_stats_test.go` の `TestVerifierStats` は、`verifierProbes` の filter を読み込み、verifier が処理した命令数を記録します。
root でなければ何もせずに戻ります。

- 各 filter について、処理した命令数と状態の数を `VSTAT` の行に書きます。
- 最後に、`verifierBaseline` の 1 行と同じ形の `VSTAT-BASELINE` の行を書きます。基準値を更新するときは、この行を貼り付けます。
- 環境変数 `KUNAI_VERIFIER_STRICT` が 1 なら、処理した命令数が基準値に `verifierHeadroom` の 1.5 を掛けた値を超えた filter や、基準値の無い kernel と filter を失敗にします。
- 1 でなければ、同じ結果を記録するだけで失敗にしません。

`scripts/test/privileged.py` は `--kernel` を付けて kernel の image の上で試験するときに `KUNAI_VERIFIER_STRICT=1` を設定します。
開発者の host の kernel では、数が基準値と違っても試験は失敗しません。
失敗の判定に使うのは処理した命令数だけです。
検証にかかる時間は kernel の build で大きく変わるので、kernel をまたいで比べるときも処理した命令数と状態の数を使います。
基準値は kernel のバージョンの major と minor ごとに持ち、`kernelKey` がバージョンの文字列からそのキーを作ります。

### 3.7 kernel 上で load を試す

bpf-ninja の wrapper を含めた load の試験は `internal/program` にあり、名前が `TestBpf` で始まります。
`internal/program/load_dsl_test.go` の `dslEntryExprs` は verifier を通るべき式の一覧です。
`make test-bpf` は `scripts/test/privileged.py` を root で実行し、host の kernel で試験を実行します。
`privileged.py --kernel <版>` は、vimto の VM の中で試験を実行します。
このとき `internal/program` などでは、名前が `TestBpf` で始まる試験だけを選びます。
CI の `.github/workflows/bpf_load_test.yaml` は、`matrix.kernel` に並べた kernel ごとに `privileged.py --kernel` を実行します。

```sh
make test-bpf
python3 scripts/test/privileged.py --kernel <version>
```

## 関連する文書を読む

- [P4 で新しいプロトコルを追加する](../dsl-vocab-authoring.md) は、`.p4` を書く人向けの規約、エラーの対処、試験の手順を解説しています。
- [Kunai コンパイラのパイプラインを読む](../dsl-internals.md) は、`ProtocolSpec` を使うコンパイラの処理を解説しています。
- [DSL 文法定義](../dsl-grammar.md) は、フィルタ式と p4lite の文法を解説しています。
- [Lean 形式仕様の README（英語）](../../../spec/lean/README.md) は、Lean の仕様の構成と vector の足し方を解説しています。
- [root 権限でのテスト（英語）](../../privileged-tests.md) は、root が必要な試験の実行手順を解説しています。
