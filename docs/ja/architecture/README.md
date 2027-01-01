# 全体の構造とコードの対応を知る

このページでは現在の実装を処理の流れに沿って説明します。調べる対象ごとの実装と関連文書も示します。

## 全体の構造をつかむ

### capture の処理経路

capture では、`cmd/bpf-ninja` が target を探します。続いて `internal/program` がフィルタをコンパイルし、プログラムを attach します。
図[-@fig:arch-capture-overview]では、上から順に、ユーザー空間での準備、カーネルでの記録、ユーザー空間での出力を示します。

![フィルタのコンパイルからリングバッファを経て出力するまで](../../figures/svg/arch-capture-overview.svg){#fig:arch-capture-overview width=150mm}

`internal/program` は hook 種別ごとの能力に合わせて `pkg/kunai` でフィルタをコンパイルします。生成した tracing プログラムは target プログラムの関数に fentry または fexit で attach します。
`--mode xdp` では bpf-ninja のプログラムを XDP として netdev に attach します。
`internal/capture` は、プログラムが ringbuf に書いた記録を読み取ります。`internal/output` は、`-w` を付けた場合はファイルに、付けない場合は標準出力に pcapng を書き出します。

### inject-run の注入経路

inject-run では、loader 自身がロードするプログラムに観測 hook を加えます。その hook に対して、前述の capture を attach します。
図[-@fig:arch-inject-overview]では、矢印が呼び出し、生成、attach を、ラベル付きの矢印がデータの流れを、点線が利用者の操作を表します。

![inject-run と capture 連携の全体構造](../../figures/svg/arch-inject-overview.svg){#fig:arch-inject-overview width=150mm}

`pkg/syscallhook` は loader を ptrace の下で起動し、seccomp filter を使って `bpf(2)` の `BPF_PROG_LOAD` と `BPF_BTF_LOAD` のときだけ止めます。
rule に一致したプログラムには `pkg/inject` で観測 hook を追加し、loader のプロセス内でロードします。
`pkg/inject` は context の証明に `internal/ctxflow` を使います。hook の BTF の decl tag には `internal/hookabi` を、呼び出し先の表には `tools/helpergen` の生成物を使います。

置き換える命令列は、ロードの直前に `pkg/injectcheck` が検査します。
`--validate-regions` を付けると、Dafny で健全性を証明した core を持つ `tools/regionval` も検査を行います。
rule に一致しないプログラムはそのままロードされます。
注入や検査に失敗した場合も、`--fail-closed` がなければ元のプログラムをロードします。
`--hooks-json` を指定すると、`cmd/bpf-ninja` が `prog_id` と hook 名を `--hooks-json` に渡したファイルに書くので、それを `-p` と `--func` に渡します。

### reload 後の追従

capture は開始時に、利用者が指定したプログラムだけに observer を attach します。
開始後は、inject-run からの通知と program ID の監視によって、同じ hook 種別で同じ hook を持つ新しいプログラムを追います。
ただし、別の tracing link があるプログラムには follower を付けません。
capture 側の動作は [reload 後のプログラムを追う](../inject-hook-capture.md#reload-後のプログラムを追う) にあります。

capture は `/run/bpf-ninja/follow.lock` を attach の終了まで保持し、取得を最大 1 秒待ちます。
異なる mount namespace ではこの lock を共有しません。
inject-run は、`internal/follow` で通知した capture が処理を終えるまで、全 capture 合計で 1 回のロードにつき最大 1 秒間 loader を止めておく仕組みです。
これにより、loader が新しいプログラムを使う前に observer を attach できます。
1 秒を過ぎるとロードは続行し、capture はその attach を遅れとして報告します。

inject-run の内部は次の 3 つのページで説明します。

- [pkg/inject がプログラムを書き換える手順](../internals/inject-pipeline-and-abi.md) は、site の発見と選択、命令の挿入、hook の ABI、stack の slot を扱います。
- [pkg/syscallhook がロードを横取りする仕組み](../internals/syscallhook-supervisor.md) は、ptrace と seccomp、1 回の `BPF_PROG_LOAD` の手順、失敗時の経路、hooks file、follow の保留を扱います。
- [書き換えの検査の構造](../internals/injection-verification.md) は、等価性の主張、`pkg/injectcheck`、`tools/regionval`、Dafny の証明、証明なしで信頼するものを扱います。

## CLI から出力までのコードを探す

| 調べる対象 | 実装 | 説明と契約 |
|---|---|---|
| 引数と target の探索 | [cmd/bpf-ninja](../../../cmd/bpf-ninja/)、[internal/attach](../../../internal/attach/) | [観測点と対象を選ぶ](../cli/capture.md)、[対応 hook](../cli/capture.md#target-を指定する) |
| 関数ごとの map 利用と注入可否の表示 | [listmaps.go](../../../cmd/bpf-ninja/listmaps.go)、[mapuse.go](../../../internal/attach/mapuse.go) | [inject-run で hook を加える手順](../inject-run-guide.md) |
| load 前の観測 hook 注入 | [pkg/inject](../../../pkg/inject/) | [書き換えの手順と hook の ABI](../internals/inject-pipeline-and-abi.md)、[map の操作の観測](../inject-run-guide.md)、[hook の種類と hooks file](../inject-reference.md)、[u32 の値を観測するライブラリ API](../typed-injection.md) |
| context の証明 | [internal/ctxflow](../../../internal/ctxflow/) | [書き換えの手順と hook の ABI](../internals/inject-pipeline-and-abi.md#context-の証明を-capture-と共有する) |
| hook の BTF の decl tag | [internal/hookabi](../../../internal/hookabi/) | [hook の ABI と decl tag](../internals/inject-pipeline-and-abi.md#hook-の-abi-と-decl-tag-を知る) |
| helper の表の生成 | [tools/helpergen](../../../tools/helpergen/) | [呼び出し先の表と tools/helpergen](../internals/inject-pipeline-and-abi.md#呼び出し先の表と-toolshelpergen-を更新する) |
| 未変更 loader の起動と load 時注入 | [inject-run CLI](../../../cmd/bpf-ninja/inject_run.go)、[pkg/syscallhook](../../../pkg/syscallhook/) | [ロードの横取り](../internals/syscallhook-supervisor.md)、[診断、検査、制約](../inject-operations.md)、[inject-run リファレンス](../inject-reference.md) |
| ロードと capture の連携 | [internal/follow](../../../internal/follow/) | [capture が attach するまでロードを止める](../internals/syscallhook-supervisor.md#capture-が-attach-するまでロードを止める) |
| ロード直前の独立検査 | [pkg/injectcheck](../../../pkg/injectcheck/)、[cmd/inject-check](../../../cmd/inject-check/) | [書き換えの検査の構造](../internals/injection-verification.md)、[pkg/injectcheck の README](../../../pkg/injectcheck/README.ja.md) |
| region validator と Dafny の証明 | [tools/regionval](../../../tools/regionval/)、[dafny](../../../tools/regionval/dafny/) | [書き換えの検査の構造](../internals/injection-verification.md#toolsregionval-が確かめることを知る)、[regionval README](../../../tools/regionval/README.md) |
| hook 種別ごとの能力と packet layout | [internal/hook](../../../internal/hook/)、[host adapters](../../../pkg/kunai/host/) | [host ABI](../host-abi-reference.md) |
| 構文から型付き IR への変換 | [parser](../../../pkg/kunai/parser/)、[resolve](../../../pkg/kunai/resolve/)、[ir](../../../pkg/kunai/ir/) | [文法](../dsl-grammar.md)、[型の仕様](../dsl-types.md) |
| protocol の定義とロード | [protocols](../../../pkg/kunai/protocols/)、[vocab](../../../pkg/kunai/vocab/) | [vocab 作成](../dsl-vocab-authoring.md)、[vocab loader と試験](../internals/kunai-vocab-and-testing.md) |
| eBPF 命令と host ABI | [codegen](../../../pkg/kunai/codegen/)、[internal/program](../../../internal/program/) | [コンパイラのパイプライン](../dsl-internals.md)、[host ABI](../host-abi-reference.md)、[option accumulator](../dsl-multi-option-accumulator.md) |
| ringbuf と reader | [internal/capture](../../../internal/capture/) | [capture datapath](../capture-datapath.md) |
| writer、合算、完了 | [internal/output](../../../internal/output/)、[CLI lifecycle](../../../cmd/bpf-ninja/) | [キャプチャの完了と損失の指標](../capture-lifecycle.md) |
| 回帰試験と形式モデル | [dsltest](../../../pkg/kunai/dsltest/)、[Lean](../../../spec/lean/) | [vocab loader と試験](../internals/kunai-vocab-and-testing.md#3-試験の仕組みを使う)、[root 権限でのテスト（英語）](../../privileged-tests.md)、[Lean 形式仕様の README（英語）](../../../spec/lean/README.md) |

## 解説記事と仕様を使い分ける

[vocabulary に P4-16 を使う理由](../kunai-overview-article.md)では、protocol の知識の書き方を選んだ理由を説明しています。
コンパイラの内部は[コンパイラのパイプライン](../dsl-internals.md)、[host ABI](../host-abi-reference.md)、[vocab loader と試験](../internals/kunai-vocab-and-testing.md)にあります。
サポートする式は文法と型の仕様で、実際の対応は同じバージョンの実装と回帰試験で確認してください。
ABI の定数、ライブラリ API、build 手順は、対応するコードの近くに正規の記述を残します。
横断的な説明のために、それらを別の場所へ複製しません。

## 設計判断を追う

[ADR 一覧](../adr/README.md)には採用、却下、置換の判断を記録します。
番号と場所を維持し、置換時は過去の結論を書き換えず、置換先への参照を追加します。

| 記録 | 状態 | 読むときの条件 |
|---|---|---|
| [0001 zero-copy flush](../adr/0001-fast-reader-zero-copy-flush.md) | 却下 | 当時の reader ownership と測定条件に対する判断 |
| [0002 split-core 幅](../adr/0002-split-core-capture-optimal-width.md) | 採用 | 64 論理 CPU、E810、128B のパケット、cpumap 負荷の記録です。すべての環境での最適値ではありません |
| [0003 callback cursor mask](../adr/0003-mask-bpf-loop-cursor.md) | 採用 | 記載された kernel と verifier の問題に対する判断 |
| [0004 loop entry values](../adr/0004-hide-loop-entry-values.md) | 採用 | 記載された kernel と verifier の問題に対する判断 |

[Lean 仕様の設計判断](../../../spec/lean/DECISIONS.md)の `D-NNN` は、意味論の未確定点と Go/Lean の差を追う別の記録です。
Lean の記録にある提案中や承認済みという状態は、その記録での意味を保ちます。
ADR の状態へ変換したり、番号を統合したりしません。
Lean は DSL と parser-machine のモデルです。eBPF 命令意味論、codegen correctness、verifier 全体の証明は含みません。

## 変更に合わせて文書を保つ

- CLI の挙動を変えたら、利用手順と該当する回帰試験を更新します。
- ABI や output 契約を変えたら、コード近くの定義と横断解説の該当箇所を確認します。
- 設計の理由を変えたら、既存 ADR との関係を記録します。
- 測定を根拠にする場合は、[測定の記録項目](../adr/README.md#測定を記録する)を満たします。

[Kunai フィルタ DSL を知る](../dsl-introduction.md) · [リポジトリの README](../../../README.md)
