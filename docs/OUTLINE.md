# bpf-ninja ドキュメント構成

[はじめに](docs/ja/README.md)

## Part 1: 使い方

### 1. 導入と基本操作

- [クイックスタートと前提条件](docs/ja/getting-started.md) | 必要条件の確認と最初のキャプチャ手順
- [CLI ガイドとコマンド体系](docs/ja/cli/README.md) | CLI 全体の読み方とコマンド一覧への案内

### 2. パケットキャプチャと観測点

- [観測モード・対象指定・follow・record](docs/ja/cli/capture.md) | mode 選択、対象指定、`--record`、`follow` の使い方
- [引数・構造体メンバによる絞り込み](docs/ja/arg-member-filter.md) | `--arg-filter` による関数引数・メンバフィルタ
- [動的 @set の作成と運用](docs/ja/cli/sets.md) | 実行時に更新できる `@set` の管理方法
- [出力形式・shard・merge・上限管理](docs/ja/cli/output.md) | pcapng / raw 出力、分割 shard、merge、byte cap
- [キャプチャの完了と損失の指標](docs/ja/capture-lifecycle.md) | `capture status` の読み方と停止時の処理

### 3. Kunai フィルタ DSL

- [Kunai DSL の概要](docs/ja/dsl-overview.md) | Kunai フィルタ DSL の全体像と入口
- [Kunai の設計動機と全体像](docs/ja/kunai-overview-article.md) | Kunai を設計した背景と主な仕組み
- [フィルタ式の書き方と実例](docs/ja/dsl-usage.md) | パケットフィルタ式の構文と実例
- [カスタムプロトコル（p4lite vocab）の作成](docs/ja/dsl-vocab-authoring.md) | `.p4` プロトコル定義を追加する手順

### 4. Bytecode Injection（inject-run）

- [inject-run の基本とルールの書き方](docs/ja/inject-run-guide.md) | 呼び出しの一覧から rule を作り、hook を付けてロードする手順
- [呼び出しの観測と hook での capture](docs/ja/inject-call-and-capture.md) | entry、tail call、call hook の指定と、hook での capture
- [自作の observer を付ける](docs/ja/inject-observers.md) | fentry observer による集計、CPU ID、経過時間の取得
- [Loader ELF からの map 型補完](docs/ja/inject-map-types.md) | BTF のない map に対する型補完手順
- [診断・検証・制約](docs/ja/inject-operations.md) | stderr の診断、失敗時の動作、検査、syscall の停止、制約、kernel の要件

### 5. 実例レシピ・運用・切り分け

- [実例レシピ一覧](docs/ja/examples/README.md) | 目的別の実行例インデックス
- [定番キャプチャレシピ](docs/ja/examples/capture-recipes.md) | よく使うキャプチャコマンドのレシピ集
- [トンネル・多段ヘッダのフィルタ例](docs/ja/examples/tunnel-filters.md) | VLAN・VXLAN・MPLS・SRv6 等のフィルタ例
- [実行時 @set 更新レシピ](docs/ja/examples/runtime-sets.md) | 稼働中フィルタの `@set` を動的更新する例
- [--dump-asm によるフィルタ検査](docs/ja/examples/inspect-filter.md) | ロード前に生成バイトコードを検査する手順
- [raw-dump・convert・merge のオフライン処理](docs/ja/examples/offline-output.md) | 高速ダンプ後のオフライン変換・結合手順
- [性能チューニング](docs/ja/tuning.md) | 取りこぼし低減とスループット調整
- [トラブルシューティング](docs/ja/troubleshooting.md) | 起動・0 件・未完成出力などの切り分け

## Part 2: CLI・DSL リファレンス

- [CLI コマンド・フラグ全一覧](docs/ja/cli/generated/commands.md) | コマンドとフラグの自動生成リファレンス
- [同梱プロトコル全一覧](docs/ja/cli/generated/protocols.md) | 同梱 `.p4` プロトコル定義の自動生成一覧
- [Kunai DSL / p4lite 文法リファレンス](docs/ja/dsl-grammar.md) | フィルタ式と p4lite 語彙の文法定義
- [型規則・演算・エラー仕様](docs/ja/dsl-types.md) | 型システム、演算規則、エラー、形式仕様
- [Kunai Go ライブラリ API](pkg/kunai/README.ja.md) | `pkg/kunai` を Go ライブラリとして利用する API
- [Kunai host ABI リファレンス](docs/ja/host-abi-reference.md) | host が渡す capability と受け取る出力、レジスタと stack の約束

## Part 3: Internal Docs

### 1. アーキテクチャとデータパス

- [全体構造とモジュール対応表](docs/ja/architecture/README.md) | capture と inject-run の全体構成とコード責務
- [キャプチャデータパスと ringbuf 出力](docs/ja/capture-datapath.md) | カーネルから ringbuf・writer までの実装詳細

### 2. Kunai コンパイラ内部

- [コンパイルパイプラインとコード生成](docs/ja/dsl-internals.md) | lexer・parser・resolver・codegen の処理、レジスタと stack、可変長の walk
- [vocab loader と試験の仕組み](docs/ja/internals/kunai-vocab-and-testing.md) | `.p4` の読み込み、p4lite と p4c-check、dsltest と spec vector
- [TCP オプション多段アキュムレータ設計](docs/ja/dsl-multi-option-accumulator.md) | 複数 TCP オプション条件の単一パス評価設計

### 3. Bytecode Injection・検証・テスト

- [独立チェッカ（pkg/injectcheck）](pkg/injectcheck/README.ja.md) | 変換結果の独立検査アーキテクチャと証明書形式
- [手動実機検証チェックリスト](docs/ja/handtest.md) | 実機カーネルでの手動検証手順

## Part 4: ADR・ベンチマーク・研究資料

### 1. ADR（設計判断の記録）

- [ADR 台帳と運用方針](docs/ja/adr/README.md) | 設計判断の記録一覧とルール
- [ADR 0001: fast-reader ゼロコピーフラッシュ](docs/ja/adr/0001-fast-reader-zero-copy-flush.md) | reader ゼロコピーフラッシュの検討と却下記録
- [ADR 0002: split-core 最適幅](docs/ja/adr/0002-split-core-capture-optimal-width.md) | split-core キャプチャの並列幅に関する決定
- [ADR 0003: bpf_loop カーソルマスク](docs/ja/adr/0003-mask-bpf-loop-cursor.md) | verifier 対策としての `bpf_loop` カーソルマスク

### 2. 仕様の決定と測定の記録

- [Kunai 意味論の決定台帳（D-NNN）](spec/lean/DECISIONS.md) | Lean 仕様と Go 実装の意味論決定・差分台帳
- [Kunai フィルタ性能ベンチマーク](docs/ja/dsl-benchmark.md) | フィルタ評価コストの測定方法と結果
- [高負荷下 attach と RCU 調査記録](docs/ja/attach-under-load-rcu-finding.md) | 高負荷下での attach 挙動と RCU の調査メモ

### 3. 研究資料と発表

- [研究資料索引](docs/ja/research/README.md) | 測定記録・発表資料の分類と読み方
- [eBPF Workshop 2026 公開資料](docs/publications/ebpf_workshop_2026/README.md) | 固定版の公開論文・再現アーティファクト
