# bpf-ninja ドキュメント

bpf-ninja は、動作中の BPF プログラムが扱う packet を pcap-ng で取り出すツールです。
XDP、tc、cgroup-skb、netfilter のプログラムに fentry と fexit で attach します。対象のプログラムを変えずに、プログラムが受け取った packet と、処理を終えた packet およびその判定を記録します。
packet は Kunai というフィルタ DSL で選びます。
トンネルの内側の header も条件に書けます。
XDP プログラムのない interface では、bpf-ninja 自身が XDP プログラムになります。
Linux x86-64 でのみ使える実験的な機能である `inject-run` は、loader がプログラムをロードするときに hook を加えて、map、helper、kernel 関数の呼び出しを観測できるようにします。

## 最初に読むページを選ぶ

目的ごとに、最初に読むページと、その次に読むページを示します。

| 目的 | 最初に読むページ | 次に読むページ |
|---|---|---|
| 必要条件を確かめて最初の packet を取る | [導入と最初の確認](getting-started.md) | [隔離環境で ICMP を取得する](examples/capture-recipes.md) |
| 動いているプログラムの packet を取る | [Capture の観測点と対象を選ぶ](cli/capture.md) | [出力とキャプチャの完了](cli/output.md)、[キャプチャの完了と損失の指標](capture-lifecycle.md) |
| フィルタ式を書く | [Kunai フィルタ DSL を知る](dsl-introduction.md) | [bpf-ninja DSL 利用ガイド](dsl-usage.md)、[フィルタをロードせず確認する](examples/inspect-filter.md) |
| 関数の引数や構造体のメンバーで絞り込む | [関数の引数とメンバーで絞り込む](arg-member-filter.md) | [Set map の作成と更新](cli/sets.md) |
| map、helper、kernel 関数の呼び出しを観測する | [inject-run でロード時に hook を追加する](inject-run-guide.md) | [プログラムの入口と helper、kernel 関数の呼び出しを観測する](inject-call-and-capture.md)、[自作の observer を付ける](inject-observers.md) |
| flag、式、protocol の正確な定義を引く | [CLI コマンドとフラグの一覧](cli/generated/commands.md) | [inject-run のリファレンス](inject-reference.md)、[文法](dsl-grammar.md)、[型規則](dsl-types.md)、[同梱プロトコルの一覧](cli/generated/protocols.md) |
| 動かない、件数が少ないなどの問題を調べる | [キャプチャの問題を切り分ける](troubleshooting.md) | [性能チューニング](tuning.md) |
| 実機で動作を確かめる | [手動試験](handtest.md) | 英語の [privileged tests](../privileged-tests.md) |
| 実装を読む | [実装を読むための案内](architecture/README.md) | [キャプチャデータパス](capture-datapath.md)、[コンパイルパイプライン](dsl-internals.md) |
| 設計判断と測定の記録を読む | [ADR の台帳](adr/README.md) | [eBPF Workshop 2026 公開資料](../publications/ebpf_workshop_2026/README.md) |

英語のドキュメントは [bpf-ninja documentation](../en/README.md) から読めます。
