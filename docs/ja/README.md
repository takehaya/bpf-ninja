<div class="docs-home">
<div class="docs-hero">

<img src="../../docs/icons/mascot/bpf-ninja-mascot-transparent-512.png" width="240" alt="">

# bpf-ninja <span>ドキュメント</span>

BPF プログラムを変更せずに、処理前後のパケットと判定を pcap-ng に記録します。
XDP、tc、cgroup-skb、netfilter に対応しています。

[クイックスタート](getting-started.md)
[CLI リファレンス](cli/generated/commands.md)

</div>

## 最初に読むページを選ぶ

<div class="guide-grid">

- <i class="fa fa-exchange" aria-hidden="true"></i> [パケットを取得する](cli/capture.md)\
  観測するプログラムと、入口や出口などの観測点を選びます。
- <i class="fa fa-filter" aria-hidden="true"></i> [フィルタを書く](dsl-introduction.md)\
  Kunai でポート番号やトンネル内のヘッダーを条件に指定します。
- <i class="fa fa-code-fork" aria-hidden="true"></i> [呼び出しを観測する](inject-run-guide.md)\
  inject-run で map 操作や関数を追います。Linux x86-64 の実験機能です。
- <i class="fa fa-wrench" aria-hidden="true"></i> [問題を切り分ける](troubleshooting.md)\
  起動しないときや、取得したパケットが少ないときの原因を調べます。

</div>

## 実例とリファレンス

### キャプチャ

- [専用の netns で ICMP を取得する](examples/netns-capture.md)
- [出力形式と停止の手順](cli/output.md)
- [キャプチャの完了と損失の指標](capture-lifecycle.md)
- [性能チューニング](tuning.md)

### フィルタ

- [フィルタ式の書き方と実例](dsl-usage.md)
- [ロードせずに式を確認する](examples/inspect-filter.md)
- [関数の引数とメンバーで絞り込む](arg-member-filter.md)
- [フィルタ用の set を作成して更新する](cli/sets.md)

### Kunai の仕様

- [文法](dsl-grammar.md)
- [型規則](dsl-types.md)
- [同梱プロトコルの一覧](cli/generated/protocols.md)

### inject-run

- [入口と関数呼び出しの観測](inject-call-and-capture.md)
- [自作の observer を付ける](inject-observers.md)
- [コマンドとルールの仕様](inject-reference.md)

## 実装と検証

### アーキテクチャ

- [実装を読むための案内](architecture/README.md)
- [キャプチャデータパス](capture-datapath.md)
- [コンパイルパイプライン](dsl-internals.md)

### テストと設計資料

- [手動試験](handtest.md)
- [root 権限でのテスト（英語）](../privileged-tests.md)
- [設計判断の記録](adr/README.md)
- [eBPF Workshop 2026 公開資料](../publications/ebpf_workshop_2026/README.md)

</div>

[English documentation](../en/README.md)
