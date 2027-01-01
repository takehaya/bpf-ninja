# bpf-ninja ドキュメント構成

[はじめに](docs/ja/README.md)

## Part 1: 使い方

### 1. 導入と基本操作

- [クイックスタートと前提条件](docs/ja/getting-started.md) | ビルド、ロード前のフィルタ確認、キャプチャに必要な環境
- [netns でキャプチャを自動検証する](docs/ja/examples/netns-capture.md) | 検証用 VM で ICMP を送信し、フィルタと出力を 6 通りの条件で確認
- [XDP キャプチャを手動で試す](docs/ja/handtest.md) | テスト用の XDP プログラムで入口と出口、サブ関数、tail call、引数の絞り込みを確認
- [CLI コマンドとフラグの一覧](docs/ja/cli/generated/commands.md) | コマンドとフラグの自動生成リファレンス
- [リリース履歴](docs/ja/releases.md) | 各リリースの新機能と、動作の変更

### 2. パケットキャプチャとカウント

パケットキャプチャは、フィルタに一致したパケットを BPF プログラムの処理の前後で保存し、中身を確かめる機能です。どこで取るかは[観測点と対象を選ぶ](ja/cli/capture.md)、保存の形式は[出力の分割、結合とサイズ制限](ja/cli/output.md)で説明します。

ただし、保存するだけでは困る場面もあります。通信が多いとファイルは増え続け、読み出しが追いつかなければパケットが欠けます。破棄された数や、多い宛先ポートを知りたいときは、保存したあとに集計する手間もかかります。

そのようなときは `--stat` を使います。パケットを保存せずに、フィルタに一致した呼び出しとバイト数をカーネル内で数えます。`-w` を付ければ、保存も同時にできます。使い方は[呼び出しとバイト数を数える](ja/cli/stat.md)、目的別の例は[定番カウントレシピ](ja/examples/stat-recipes.md)を参照してください。

- [観測点と対象を選ぶ](docs/ja/cli/capture.md) | 観測モードの選び方と、プログラムや関数を指定する方法
- [呼び出しとバイト数を数える](docs/ja/cli/stat.md) | `--stat` で一致した呼び出しとバイト数を BPF map で数え、表、行の状態、JSON Lines を読む
- [入口と出口の両方で絞り込む](docs/ja/cli/gated-capture.md) | 二つの `--mode` で同じパケットの処理前後を比較し、`--emit` で出力を選択
- [関数の引数とメンバーで絞り込む](docs/ja/arg-member-filter.md) | `--arg-filter` と `--arg-echo` で、整数の引数とポインター引数のメンバーを比べる
- [フィルタ用の set を作成して更新する](docs/ja/cli/sets.md) | `@set` で参照する map の作成、キーの追加と削除、容量の変更
- [出力の分割、結合とサイズ制限](docs/ja/cli/output.md) | pcap-ng と raw の使い分け、tag ごとの分割と出力サイズの上限
- [キャプチャの完了と損失の指標](docs/ja/capture-lifecycle.md) | `capture status` の読み方と停止時の処理

### 3. inject-run によるフックの追加 <!-- page: part1-ch4 -->

- [inject-run の基本とルールの書き方](docs/ja/inject-run-guide.md) | 呼び出しの一覧から rule を作り、hook を付けてロードする手順
- [プログラムの入口と呼び出しの観測](docs/ja/inject-call-and-capture.md) | entry、tail call、call hook の指定と、`ret` と `arg` の読み方
- [生成したフックでパケットを取得する](docs/ja/inject-hook-capture.md) | hook への capture、`--site`、`--record`、reload 後のプログラムの追跡
- [自作の observer を付ける](docs/ja/inject-observers.md) | fentry observer による集計、CPU ID、経過時間の取得
- [Loader ELF からの map 型補完](docs/ja/inject-map-types.md) | BTF のない map に対する型補完手順
- [診断・検証・制約](docs/ja/inject-operations.md) | stderr の診断、失敗時の動作、検査、syscall の停止、制約、kernel の要件
- [inject-run リファレンス](docs/ja/inject-reference.md) | コマンドライン、rule の key、スタック下限、hook の名前、hooks file、lookups file、map の一覧

### 4. 使用例とトラブル対応 <!-- page: part1-ch5 -->

- [定番キャプチャレシピ](docs/ja/examples/capture-recipes.md) | ポートや送信元、XDP の判定による絞り込みと、出力の保存方法
- [定番カウントレシピ](docs/ja/examples/stat-recipes.md) | パケット数やバイト数、XDP の判定、宛先ポート、パケット長の集計と JSON 出力
- [トンネルと多段ヘッダーのフィルタ例](docs/ja/examples/tunnel-filters.md) | VXLAN や GTP-U の内側の条件、VLAN や MPLS の式と取得例
- [実行中の set を更新する](docs/ja/examples/runtime-sets.md) | ICMP の取得条件を途中で変え、tag ごとにファイルを完成させる
- [フィルタをロードせず確認する](docs/ja/examples/inspect-filter.md) | `--dsl-help` と `--dump-asm` で構文と生成された命令を確認
- [保存した出力の変換と結合](docs/ja/examples/offline-output.md) | `convert` で raw を pcap-ng に変換し、`merge` で tag ごとの分割ファイルを結合
- [取りこぼしを減らして性能を調整する](docs/ja/tuning.md) | 損失が生じる場所を調べ、読み出しや出力の設定を選択
- [キャプチャの問題を切り分ける](docs/ja/troubleshooting.md) | 起動できない、0 件のまま終わらない、出力が完成しない場合の確認事項
- [関数が見つからない原因を調べる](docs/ja/attach-troubleshooting.md) | `Subprog` エラーが出たときにロード済みのプログラムの関数名とアタッチできない理由を確認

## Part 2: Kunai

- [Kunai フィルタ DSL を知る](docs/ja/dsl-introduction.md) | DSL の目的、構文の概観、コンパイル先、次に読むページ

### 1. フィルタを書く <!-- page: part1-ch3 -->

- [フィルタ式の書き方と実例](docs/ja/dsl-usage.md) | パケットフィルタ式の構文と実例
- [同梱プロトコルの一覧](docs/ja/cli/generated/protocols.md) | 同梱 `.p4` プロトコル定義の自動生成一覧
- [カスタムプロトコル（p4lite vocab）の作成](docs/ja/dsl-vocab-authoring.md) | `.p4` プロトコル定義を追加する手順

### 2. 文法と形式仕様

- [Kunai でできることと制限](docs/ja/dsl-support.md) | ヘッダー、演算、取得範囲の制限と Lean の検証範囲
- [フィルタ式と p4lite の文法](docs/ja/dsl-grammar.md) | フィルタ式と p4lite 語彙の文法定義
- [型規則・演算・エラー仕様](docs/ja/dsl-types.md) | 型システム、リテラル、演算規則、値域チェック、型エラー、実装範囲
- [Kunai DSL の形式仕様](docs/ja/dsl-semantics.md) | 抽象構文、型付け規則、操作的意味論、parser machine の意味論、実装との対応

### 3. Go ライブラリを組み込む

- [Kunai Go ライブラリ API](pkg/kunai/README.ja.md) | `pkg/kunai` を Go ライブラリとして利用する API
- [Kunai host ABI リファレンス](docs/ja/host-abi-reference.md) | host が渡す capability と受け取る出力、レジスタと stack の約束

### 4. コンパイラの実装とテスト <!-- page: part3-ch2 -->

- [コンパイラの全体図](docs/ja/dsl-internals.md) | 式から BPF 命令までの流れと各段の実装への案内
- [字句解析と構文解析](docs/ja/dsl-parser.md) | トークン、演算子の優先順位、構文木
- [名前解決と中間表現](docs/ja/dsl-resolver.md) | ラベル、型検査、フィールド参照
- [コード生成の流れ](docs/ja/dsl-codegen.md) | レジスタ、スタック、境界検査
- [条件式と短絡評価](docs/ja/dsl-conditions.md) | 角括弧、`where`、`any` と `all`
- [可変長ヘッダーの走査](docs/ja/dsl-walk.md) | 反復、`bpf_loop`、パーサーの状態遷移
- [コード生成の制限と取得長](docs/ja/dsl-limits.md) | 対応する式の形と上限値、`MaxCapLen` と `FilterMinPrefix`
- [vocab loader と試験の仕組み](docs/ja/internals/kunai-vocab-and-testing.md) | `.p4` の読み込み、p4lite と p4c-check、dsltest と spec vector
- [vocabulary に P4-16 を使う理由](docs/ja/kunai-overview-article.md) | protocol の知識の書き方として P4-16 の部分集合を選んだ理由
- [TCP オプション bit アキュムレータ設計](docs/ja/dsl-multi-option-accumulator.md) | 複数 TCP オプション条件の単一パス評価設計
- [Kunai フィルタの性能測定手順](docs/ja/dsl-benchmark.md) | フィルタ評価コストの測定方法と再現手順

## Part 3: 内部設計

### 1. アーキテクチャとデータパス

- [全体構造とモジュール対応表](docs/ja/architecture/README.md) | capture と inject-run の全体構成とコード責務
- [キャプチャデータパスと ringbuf 出力](docs/ja/capture-datapath.md) | カーネルから ringbuf・writer までの実装詳細
- [生成する observer が呼べる helper](docs/ja/observer-helpers.md) | capture と `--arg-echo` の tracing プログラムに許可する helper の一覧と検査の範囲

### 2. Bytecode Injection・検証・テスト <!-- page: part3-ch3 -->

- [書き換えの手順と hook の ABI](docs/ja/internals/inject-pipeline-and-abi.md) | site の発見と選択、命令の挿入、hook の種類と ABI、stack の slot、呼び出し先の表
- [u32 の値を観測するライブラリ API](docs/ja/typed-injection.md) | `inject.Transform` の要求、利用者が保証すること、挿入する命令、出力、拒否
- [ロードの横取りと再試行](docs/ja/internals/syscallhook-supervisor.md) | ptrace と seccomp、1 回の BPF_PROG_LOAD の手順、失敗時の経路、hooks file、follow の保留
- [書き換えの検査の構造](docs/ja/internals/injection-verification.md) | 等価性の主張、pkg/injectcheck、region validator、Dafny の証明、信頼するもの
- [独立チェッカ（pkg/injectcheck）](pkg/injectcheck/README.ja.md) | 変換結果の独立検査アーキテクチャと証明書形式

## Part 4: ADR・調査・研究資料

### 1. ADR（設計判断の記録）

- [ADR 台帳と運用方針](docs/ja/adr/README.md) | 設計判断の記録一覧とルール
- [ADR 0001: fast-reader ゼロコピーフラッシュ](docs/ja/adr/0001-fast-reader-zero-copy-flush.md) | reader ゼロコピーフラッシュの検討と却下記録
- [ADR 0002: split-core 最適幅](docs/ja/adr/0002-split-core-capture-optimal-width.md) | split-core キャプチャの並列幅に関する決定
- [ADR 0003: bpf_loop カーソルマスク](docs/ja/adr/0003-mask-bpf-loop-cursor.md) | verifier 対策としての `bpf_loop` カーソルマスク
- [ADR 0004: loop に入る前の値を隠す](docs/ja/adr/0004-hide-loop-entry-values.md) | verifier 対策として `bpf_loop` に入る前の値を隠す方法
- [Kunai 意味論の決定台帳（D-NNN）](spec/lean/DECISIONS.md) | Lean 仕様と Go 実装の意味論決定・差分台帳

### 2. 高負荷時の調査

- [高負荷時に attach が停止する原因と修正](docs/ja/attach-under-load-rcu-finding.md) | 高負荷下での attach 挙動と RCU の調査メモ

### 3. 研究資料と発表

- [eBPF Workshop 2026 公開資料](docs/publications/ebpf_workshop_2026/README.md) | 固定版の公開論文・再現アーティファクト

### 4. トリビア

- [ロゴとマスコットの由来](docs/ja/icon-trivia.md) | オーベルジーヌの釣り針、bpf-ninja のロゴ、Kunai と菱餅の関係
