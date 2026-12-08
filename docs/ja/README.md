# bpf-ninja ドキュメント

導入、目的に合った手順、式の詳細の順に読んでください。
過去の設計判断と公開論文は、それぞれに記された版と条件で読んでください。

map 操作の injection は、BTF と制御フロー解析によって site の program context を証明できる場合に、呼び出された subprogram 内の site にも対応します。
証明できない site は、段階ごとの理由を付けて従来どおり skip します。

## 導入と操作

| 目的 | 読む資料 |
|---|---|
| 必要条件を確認して導入する | [Getting started](getting-started.md) |
| ロードせずにフィルタを確認する | [Examples](examples/README.md) |
| mode、出力、set の操作を調べる | [capture](cli/capture.md)、[output](cli/output.md)、[sets](cli/sets.md) |
| command、flag、protocol の現在の定義を確認する | [CLI reference](cli/README.md) |
| map、helper、kernel function の呼び出しを列挙し、ロード時に観測 hook を追加する | [inject-run の基本とルールの書き方](inject-run-guide.md)、[--list-progs --list-maps から始める手順](inject-run-guide.md#例で一通りの流れを確かめる)（実験的機能） |
| helper と kernel function の呼び出しを観測し、hook で packet を取る | [call hook と capture](inject-call-and-capture.md) |
| inject-run の診断、失敗時の動作、制約、kernel の要件を確かめる | [診断と失敗、検証、制約](inject-operations.md) |
| inject-run の flag、rule の key、hooks file、lookups file の全項目を調べる | [inject-run の Reference](../en/inject-run.md#reference)（英語） |
| BTF のない map の hook 引数に型を補う | [Loader の ELF から map の型を補う](inject-map-types.md) |
| inject hook で集計、CPU ID、経過時間を観測する | [自作の observer を付ける](inject-observers.md) |
| フィルタを書く | [DSL 索引](dsl-overview.md)、[利用ガイド](dsl-usage.md)、[文法](dsl-grammar.md)、[型と意味](dsl-types.md) |
| 関数の引数や構造体のメンバで絞り込む | [arg-member-filter](arg-member-filter.md) |
| 終了とファイルの完成を判断する | [キャプチャの完了と損失の指標](capture-lifecycle.md) |
| 環境を用意して動作確認する | [手動試験](handtest.md)、[privileged tests](../privileged-tests.md)（英語） |
| 性能を測って調整する | [Tuning](tuning.md) |
| 起動、0件、未完成の出力に関する問題を切り分ける | [Troubleshooting](troubleshooting.md) |

## 実装と設計判断

[実装を読むための案内](architecture/README.md)から、処理の順序とコードの責務をたどれます。

- [Capture datapath](capture-datapath.md)：カーネルから出力までの実装。
- [DSL internals](dsl-internals.md)：compiler の処理。[host ABI](host-abi-reference.md)は host との約束、[vocab loader と試験](internals/kunai-vocab-and-testing.md)は `.p4` の読み込みと試験の仕組み。
- [Map 操作の injection](../en/lookup-site-injection.md)と[u32 load site の typed injection](../en/typed-injection.md)：変換 API、hook ABI、呼び出し側の監査条件（英語）。
- [BPF syscall hook の設計](../en/bpf-syscall-hook-design.md)：`inject-run` の構成と実装状況（英語）。
- [Vocab 作成](dsl-vocab-authoring.md)：protocol を追加する手順。
- [kunai API](../../pkg/kunai/README.ja.md)：Go ライブラリとしての使い方。
- [ADR](adr/)：採用、却下、置換を含む設計判断の履歴。
- [Lean 仕様](../../spec/lean/README.md)と[意味論の決定記録](../../spec/lean/DECISIONS.md)：実装の説明と区別して読む形式モデル。

## 研究と公開成果

[Research 索引](research/README.md)で、資料の種類、対象版、根拠、再現範囲を確認できます。

- [DSL benchmark](dsl-benchmark.md)：比較方法と測定対象。
- [attach under load の調査](attach-under-load-rcu-finding.md)：特定条件での観測と仮説。
- [eBPF Workshop 2026 artifact](../publications/ebpf_workshop_2026/README.md)：固定版の論文資料。
- [保存データと再計算](../publications/ebpf_workshop_2026/data/README.md)：測定条件、集計方法、データの出典。

[全言語の入口](../README.md)
