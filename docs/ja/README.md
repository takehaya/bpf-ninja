<div class="docs-home">
<div class="docs-hero">

<div class="mascot-story">

[<img src="../../docs/icons/mascot/bpf-ninja-mascot-transparent-512.png" width="240" alt="">アイコンの裏話](icon-trivia.md)

</div>

# bpf-ninja <span>ドキュメント</span>

BPF プログラムを変更せずに、処理前後のパケットと判定を pcap-ng に記録します。
全パケットの保存が重いときや件数だけが必要なときは、`--stat` で一致した呼び出しとバイト数をカーネル内で数えます。
XDP、tc、cgroup-skb、netfilter、LWT、flow-dissector、ソケット・sockmap など 11 種のフックに対応しています。

[クイックスタート](getting-started.md)
[CLI リファレンス](cli/generated/commands.md)

</div>

## 最初に読むページを選ぶ

<div class="guide-grid">

- <i class="fa fa-exchange" aria-hidden="true"></i> [定番キャプチャレシピ](examples/capture-recipes.md)\
  送信元、ポート番号、XDP の判定など、目的に合うコマンドを選びます。
- <i class="fa fa-bar-chart" aria-hidden="true"></i> [定番カウントレシピ](examples/stat-recipes.md)\
  パケットを保存せずに、`--stat` で件数やバイト数、判定やポート別の内訳を数えます。
- <i class="fa fa-filter" aria-hidden="true"></i> [フィルタを書く](dsl-introduction.md)\
  Kunai でポート番号やトンネル内のヘッダーを条件に指定します。
- <i class="fa fa-code-fork" aria-hidden="true"></i> [呼び出しを観測する](inject-run-guide.md)\
  inject-run で map 操作や関数を追います。Linux x86-64 の実験機能です。
- <i class="fa fa-wrench" aria-hidden="true"></i> [問題を切り分ける](troubleshooting.md)\
  起動しないときや、取得したパケットが少ないときの原因を調べます。

</div>

## 実例とリファレンス

### キャプチャとカウント

- [netns でキャプチャを自動検証する](examples/netns-capture.md)
- [XDP キャプチャを手動で試す](handtest.md)
- [観測点と対象を選ぶ](cli/capture.md)
- [呼び出しとバイト数を数える](cli/stat.md)
- [定番カウントレシピ](examples/stat-recipes.md)
- [入口と出口の両方で絞り込む](cli/gated-capture.md)

### 出力と性能

- [出力の分割、結合とサイズ制限](cli/output.md)
- [保存した出力の変換と結合](examples/offline-output.md)
- [キャプチャの完了と損失の指標](capture-lifecycle.md)
- [取りこぼしを減らして性能を調整する](tuning.md)

### フィルタ

- [フィルタ式の書き方と実例](dsl-usage.md)
- [フィルタをロードせず確認する](examples/inspect-filter.md)
- [トンネルと多段ヘッダーのフィルタ例](examples/tunnel-filters.md)
- [同梱プロトコルの一覧](cli/generated/protocols.md)

### 関数の引数と set

- [関数の引数とメンバーで絞り込む](arg-member-filter.md)
- [フィルタ用の set を作成して更新する](cli/sets.md)
- [実行中の set を更新する](examples/runtime-sets.md)

### Kunai の仕様

- [Kunai でできることと制限](dsl-support.md)
- [文法](dsl-grammar.md)
- [型規則](dsl-types.md)
- [形式仕様と Lean の証明](dsl-semantics.md)

### inject-run

- [入口と関数呼び出しの観測](inject-call-and-capture.md)
- [自作の observer を付ける](inject-observers.md)
- [コマンドとルールの仕様](inject-reference.md)

## 実装と検証

### アーキテクチャ

- [実装を読むための案内](architecture/README.md)
- [キャプチャデータパス](capture-datapath.md)
- [Kunai Go ライブラリ API](../../pkg/kunai/README.ja.md)
- [コンパイルパイプライン](dsl-internals.md)

### テストと設計資料

- [root 権限でのテスト（英語）](../privileged-tests.md)
- [設計判断の記録](adr/README.md)
- [eBPF Workshop 2026 公開資料](../publications/ebpf_workshop_2026/README.md)

</div>

[English documentation](../en/README.md)
