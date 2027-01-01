# コード生成の制限と取得長

<div class="guide-body">

[コンパイラの全体図に戻る](dsl-internals.md)

## 7. 上限と生成しない形を確かめる

この節では、型としては正しいものの codegen が扱わない形と、資源の上限をまとめます。
`ErrNotImplemented` の説明は `codegen/codegen.go` にあり、利用者向けの一覧はこの節と [§3.7](dsl-resolver.md#37-エラーの型と典型的なメッセージを知る) です。

### 7.1 上限と ErrNotImplemented の一覧を引く

| 領域 | 上限と生成しない形 |
|---|---|
| 述語 | 角括弧の述語のうち、walk が見つける option や push で数える stack の要素を読むものは、記録の前に評価する場所では生成しません。where 節に移せば評価できます。 |
| 述語 | `in @set` は host が `Lang.SetSlots` を渡したときだけ生成します。 |
| option | この行と次の行の制限は、知らない option を長さの byte で読み飛ばす walk だけのものです。TCP が当てはまり、IPv4 と Geneve は当てはまりません。このような層で 2 つ以上の option を読む式は、すべての読み出しが `<option>.<field> == <const>` という等値の形で、かつ角括弧か where 節の最上位の `and` にあるときだけ生成します。畳める等値は `accMaxAtoms` の 16 個までです。 |
| option | このような walk を持つ層を繰り返すとき、2 つ以上の option を読む式では、角括弧に option の条件を書けません。まとめた検査は chain の後で 1 回しか走らないためです。読む option を 1 つにするか、`foo[...]/foo[...]` のように層を並べて書きます。 |
| where | 算術の入れ子は `maxArithDepth` の 16 段までです。`Bool == Bool` は入れ子ごとに 1 段を使い、`Bool == Bool` 自身の入れ子は 11 段までです。 |
| where | `in` は角括弧の中だけで使えます。where 節では `or` の列で書きます。 |
| capture | フィールドの列を取る capture は生成しません。 |
| alternation | 選択肢の数は 2 から `altCountCap` の 4 までです。量化子を付けた alternation は生成しません。 |
| alternation | 先頭の層には置けません。dispatch が揃わない optional な層の後ろにも置けません。 |
| alternation | 同じプロトコルが続くときに chain-end を調べるには、そのヘッダーが固定長である必要があります。`eth/ipv4/udp/(geneve\|mpls)/mpls+` の Geneve のように、ほかの選択肢は可変長でも構いません。 |
| alternation | alternation と optional な層の後ろに、それぞれの親で dispatch が異なる層は置けません。`eth/(vlan\|mpls)/ipv4?/mpls` が当てはまります。例外は、`eth/(vlan\|mpls)/mpls?/ipv4` のように、最初の optional な層が chain-end を持つ選択肢と同じプロトコルの場合です。 |
| 繰り返し | 層の繰り返しは `ChainCap` の 32 回までです (resolver のエラー)。parser machine の層の繰り返しは `staticMachineChainCap` の 8 instance までです。 |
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
eth/(vlan|mpls)/mpls*/ipv4  # compile できる
eth/(vlan|mpls)/ipv4?/mpls  # ErrNotImplemented
eth/(ipv4|ipv6|vlan|mpls)  # compile できる
eth/(ipv4|ipv6|vlan|mpls|arp)  # ErrNotImplemented
eth/ipv4/tcp capture tcp.flags, ipv4.dst  # ErrNotImplemented
```

### 7.2 ErrNotImplemented を試験で固定する

`ErrNotImplemented` の境界は、いくつかの試験が固定しています。

- `pkg/kunai/notimpl_inventory_test.go` の `TestNotImplementedBoundaries` は、文書に書いた上限ごとに、上限を越える式と、その 1 つ内側の式を並べて確かめます。
- 同じファイルの `TestDocMarkedDSLExamples` は、`docs/ja/dsl-*.md` のコードブロックで行末に `# compile できる` か `# ErrNotImplemented` を付けた式をコンパイルし、印のとおりになるかを確かめます。
- Lean の spec が作る vector のうち、`goStatus` が `notImplemented` のものについては、Go が `ErrNotImplemented` を返すことを確かめます。

試験の仕組みは [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md#3-試験の仕組みを使う) にあります。

## 8. capture の長さを推定する

この節は `CaptureInfo` の値をコンパイル時に求める方法を説明します。
これらは `codegen/capture.go` の `computeCapture` が求めます。
host が値をどう使うかは [host ABI リファレンス](host-abi-reference.md#52-captureinfo-を読む) にあります。

### 8.1 MaxCapLen を求める

`MaxCapLen` は host がパケットからコピーする長さです。
capture 節が無ければ 0 のままで、host は自分の既定値を使います。
capture 節があれば、`captureLength` が節ごとの長さを求め、最も大きい値を `MaxCapLen` にします。
その中に `capture all` 節があれば `CaptureAll` が立ち、ホストは `MaxCapLen` のほうが長くなければ自身の既定値を使います。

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

</div>
