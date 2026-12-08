# bpf-ninja DSL ドキュメント

[プロジェクト全体の Docs](README.md)

bpf-ninja の filter 式である DSL のドキュメント index です。GTP-U や MPLS、VXLAN、SRv6 のような多段カプセル化は legacy の `--cbpf` が使う tcpdump 構文では書きにくいので、これをプロトコルスタックの形のまま書けるようにするのが目的です。DSL は bpf-ninja の default filter syntax です。

## 役割別にどこから読むか

| あなたは | 読む順 |
|---|---|
| 使いたい (CLI のフィルタ式を書く) | [`dsl-usage.md`](./dsl-usage.md) → [`dsl-grammar.md`](./dsl-grammar.md) (詳しい文法) |
| library として使いたい (Go から `kunai.Compile`) | [`pkg/kunai/README.ja.md`](../../pkg/kunai/README.ja.md)、英語版は [`pkg/kunai/README.md`](../../pkg/kunai/README.md) |
| vocab を書きたい (新プロトコル追加) | [`dsl-vocab-authoring.md`](./dsl-vocab-authoring.md) (hands-on 完全版) + [`pkg/kunai/protocols/`](../../pkg/kunai/protocols/) の既存 .p4 |
| 可変長構造をどう vocab で表すか知りたい (chain vs aux の判断) | [`dsl-internals.md` §6](./dsl-internals.md#6-可変長の層を-walk-する) |
| TCP 多 option フィルタの codegen を知りたい (bit accumulator + forget) | [`dsl-multi-option-accumulator.md`](./dsl-multi-option-accumulator.md) |
| 型 / 演算子の意味を知りたい (異幅 cmp、bit-slice、Bool、CIDR、各種 literal) | [`dsl-types.md` Part I](./dsl-types.md) (実装者向け実用仕様) |
| 形式仕様を読みたい (抽象構文、typing judgments、操作的意味論) | [`dsl-types.md` Part II](./dsl-types.md#part-ii-形式仕様-構文論--操作的意味論) (§11-§15) |
| 中身をレビューしたい (codegen / verifier) | [`dsl-internals.md`](./dsl-internals.md)、[`host-abi-reference.md`](./host-abi-reference.md)、[`internals/kunai-vocab-and-testing.md`](./internals/kunai-vocab-and-testing.md) |
| 性能比較したい | [`dsl-benchmark.md`](./dsl-benchmark.md) |
| 設計思想を物語形式で読みたい (連載 3 部作) | [`kunai-overview-article.md`](./kunai-overview-article.md) → [`kunai-dsl-deepdive.md`](./kunai-dsl-deepdive.md) → [`kunai-codegen-deepdive.md`](./kunai-codegen-deepdive.md) |

関数引数の構造体メンバーで絞り込む場合は、パケット用 DSL とは別に `--arg-filter` を使います。
メンバー一覧の調べ方と `--arg-echo` による確認手順は、[日本語ガイド](./arg-member-filter.md)と [English guide](../en/arg-member-filter.md) を参照してください。

## ファイル一覧

| ファイル | 内容 |
|---|---|
| [`dsl-usage.md`](./dsl-usage.md) | ユーザー向け CLI ガイド (例文豊富) |
| [`dsl-grammar.md`](./dsl-grammar.md) | formal EBNF (filter 式 + p4lite) + 例文 + parser 関数マッピング |
| [`dsl-types.md`](./dsl-types.md) | 言語仕様書 Part I (型・widening・fit check・エラーカタログ・実装ステージング) + Part II (抽象構文・typing rules・操作的意味論・soundness sketch) |
| [`dsl-internals.md`](./dsl-internals.md) | compile pipeline、lexer / parser / resolver / codegen、レジスタと stack、可変長の walk、上限 |
| [`host-abi-reference.md`](./host-abi-reference.md) | host が渡す `Capabilities` と受け取る `Output`、レジスタと stack の約束 |
| [`internals/kunai-vocab-and-testing.md`](./internals/kunai-vocab-and-testing.md) | vocab loader の内部、p4lite と P4-16、`make p4c-check`、dsltest と spec vector |
| [`dsl-vocab-authoring.md`](./dsl-vocab-authoring.md) | vocab 開発の hands-on ガイド。.p4 の書き方全規約 (const / parser block / annotation)、可変長 8 機構の書き分け、loader 制約早見表、テスト手順、実例 walkthrough |
| [`dsl-benchmark.md`](./dsl-benchmark.md) | cbpfc vs DSL のベンチ方法論 |
| [`kunai-overview-article.md`](./kunai-overview-article.md) | 連載 3 部作の第 1 回。なぜ kunai を作ったか / DSL で書ける式 / 全体アーキ (読み物) |
| [`kunai-dsl-deepdive.md`](./kunai-dsl-deepdive.md) | 連載 3 部作の第 2 回。lexer / parser / resolver の実装読み込み (読み物) |
| [`kunai-codegen-deepdive.md`](./kunai-codegen-deepdive.md) | 連載 3 部作の第 3 回。IR → BPF lowering / ABI / chain quantifier 戦略 (読み物) |
| [`../../pkg/kunai/README.md`](../../pkg/kunai/README.md) | library 利用者向け (英語、godoc/pkg.go.dev 想定) |

## 30 秒でわかる概要

```
filter expr  →  AST  →  IR (vocab 解決済)  →  asm.Instructions  →  cilium/ebpf load
   ↑                ↑                              ↑
   one-liner       parser                          codegen
                   (pkg/kunai/parser/)          (pkg/kunai/codegen/)
```

- `eth/ipv4/tcp[dport==443]` 風の layer chain が書けます。各 layer は vocab `.p4` ファイル (`pkg/kunai/protocols/*.p4`) で定義された protocol です。
- vocab は P4-16 の strict subset である p4lite を Go 側の `pkg/kunai/vocab/p4lite/` で parse します。p4c で標準パースできるのが目標です。詳しくは [`internals/kunai-vocab-and-testing.md`](./internals/kunai-vocab-and-testing.md) を参照してください。
- 出力は cilium/ebpf の `asm.Instructions` で、target portable な eBPF subprogram です。kunai コアは XDP / tc 等の host 知識を持たず、host adapter は `pkg/kunai/host/<name>/` サブパッケージに局所化しています。`host/xdp` は XDP fentry/fexit、`host/tc` は TC clsact fentry/fexit、`host/cgroupskb` は cgroup-skb fentry/fexit、`host/netfilter` は netfilter fentry/fexit です。cgroupskb と netfilter は L3 始まりの packet window を扱います。
- caller (`internal/program/program.go`) は `kunai.Compile(expr, caps)` に host capability (`xdphost.FexitCapabilities()` / `tchost.FexitCapabilities()` 等) を渡すことで host を選びます。どの host caps を使うかは `internal/hook` の registry がターゲットプログラムの型から決めます。zero `Capabilities` だと、action atom を使えない target-agnostic な filter が出ます。

## 関連コード

- DSL 本体: `pkg/kunai/`
- Vocab: `pkg/kunai/protocols/*.p4`
- Host adapter: `pkg/kunai/host/xdp/` (XDP fentry/fexit) + `pkg/kunai/host/tc/` (TC clsact fentry/fexit、sk_buff data/len offset を BTF で実行時解決) + `pkg/kunai/host/cgroupskb/` (cgroup-skb fentry/fexit、SK_DROP/SK_PASS + L3 始まり layout) + `pkg/kunai/host/netfilter/` (netfilter fentry/fexit、NF_DROP/NF_ACCEPT + L3 始まり layout)。新 host を追加するときは `host/<name>/` を並べ、`internal/hook` に記述子を 1 個足します
- ABI 契約 (kunai ↔ host): `pkg/kunai/codegen/codegen.go` の package doc + `KunaiStackTop` constant
- 既存 fentry/fexit との接続: `internal/program/program.go::compileFilter`
- CLI 入口: `cmd/bpf-ninja/main.go` の `resolveFilterSyntax()` (DSL がデフォルト、`--cbpf` で legacy)
