# Kunai コンパイラのパイプラインを読む

<div class="guide-body">

Kunai はフィルタ式を構文木にし、プロトコルの定義と照合してから BPF 命令を生成します。
たとえば、SRv6 のアドレスを探すループがどこで止まるかは [§5.5 の `any` と `all` の例](dsl-conditions.md#55-any-と-all-を展開する)で確認できます。

## 1. 全体の流れをつかむ

![kunai.Compile が式を codegen.Output にするまでの 4 つの段](../figures/svg/kunai-compile-pipeline.svg){#fig:kunai-compile-pipeline width=140mm}

<div class="compiler-index">

- [§2 字句解析と構文解析](dsl-parser.md#2-字句解析と構文解析を読む)\
  トークン、演算子の優先順位、構文木
- [§3 名前解決と中間表現](dsl-resolver.md#3-名前を解決して-ir-を作る)\
  ラベル、型検査、フィールド参照
- [§4 コード生成の流れ](dsl-codegen.md#4-コード生成の骨格を読む)\
  レジスタ、スタック、境界検査
- [§5 条件式と短絡評価](dsl-conditions.md#5-条件式を命令に下ろす)\
  角括弧、`where`、`any` と `all`
- [§6 可変長ヘッダーの走査](dsl-walk.md#6-可変長の層を-walk-する)\
  反復、`bpf_loop`、パーサーの状態遷移
- [§7 コード生成の制限](dsl-limits.md#7-上限と生成しない形を確かめる)\
  対応する式の形と上限値
- [§8 取得長の計算](dsl-limits.md#8-capture-の長さを推定する)\
  `MaxCapLen` と `FilterMinPrefix`

</div>

### 1.1 Compile の 4 つの段をたどる

入口は `pkg/kunai/compile.go` の `Compile` です。
`Compile` は `dslvocab.Bundled` で同梱の vocab を読み、`CompileWithVocab` に渡します。
`CompileWithVocab` は 3 つの関数を順に呼び、どの段で発生したエラーもそのまま返します。
図[-@fig:kunai-compile-pipeline]は、vocab の読み込みを含めた 4 つの段と、段の間を流れる値を示します。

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


## 関連する文書を読む

- [host ABI リファレンス](host-abi-reference.md) は、`Capabilities`、`Output`、レジスタと stack の規約を host の側から説明します。
- [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md) は、`.p4` の読み込み、p4lite、`make p4c-check`、`dsltest` を説明します。
- [P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md) は、`.p4` を書く人向けの規約です。
- [Kunai DSL の型と演算の規則を引く](dsl-types.md) は、型のルールと意味論です。
- [複数の TCP option を読むフィルタを bit accumulator と forget で生成する](dsl-multi-option-accumulator.md) は、複数の TCP option を 1 回の walk で評価する仕組みです。
- [vocabulary に P4-16 を使う理由](kunai-overview-article.md) は、protocol の知識の書き方を選んだ理由を説明します。
- [`codegen.go`](../../pkg/kunai/codegen/codegen.go) のパッケージ doc は、レジスタと label の規約の原典です。
- [Kunai でできることと制限](dsl-support.md)、[式の書き方](dsl-usage.md)、[文法](dsl-grammar.md)

</div>
