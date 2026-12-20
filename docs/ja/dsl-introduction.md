# <span class="kunai-mark" aria-hidden="true"></span>Kunai フィルタ DSL を知る

Kunai は bpf-ninja のパケットフィルタ言語です。
プロトコルを外側から順に並べ、調べたいフィールドの条件を角括弧で囲みます。
たとえば `eth/ipv4/tcp[dport==443]` は、Ethernet と IPv4 の内側にある TCP の宛先ポートが 443 のパケットを選びます。

<div class="kunai-paths">

<span>フィルタを書く</span>
[実例](dsl-usage.md) [文法](dsl-grammar.md) [型とエラー](dsl-types.md)

<span>Go から使う</span>
[ライブラリ API](../../pkg/kunai/README.ja.md) [ホスト ABI](host-abi-reference.md)

</div>

[Kunai でできることと制限](dsl-support.md) に、式の書き方と対応範囲をまとめています。

式は `bpf-ninja` コマンドの最後の引数に指定します。
VXLAN や GTP-U の内側の条件も、各ヘッダーのバイト位置を計算せずに書けます。
IPv6 の拡張ヘッダーをたどったり、SRv6 のセグメントを検索したりすることもできます。

関数の引数や構造体のメンバーで絞り込むときは [`--arg-filter` の使い方](arg-member-filter.md) を参照してください。

## 最小の例を試す

式は BPF をロードせずにコンパイルだけして確かめられます。
root 権限も対象のプログラムも要りません。

```sh
./bpf-ninja --dump-asm filter 'eth/ipv4/tcp[dport==443]'
```

Ethernet、IPv4、TCP の順に積み重なり、TCP の宛先ポートが 443 のパケットに一致する式です。
コンパイルできると、生成した eBPF の命令が標準出力に出ます。

## 構文をひととおり見る

レイヤは `/` でつなぎ、各レイヤのフィールドは `[...]` の中で比べます。
レイヤをまたぐ比較や算術は `where` の後ろに書き、保存する長さは `capture` で決めます。
同じプロトコルが 2 回出てくるときは、`@inner` のようなラベルで区別します。

```
# 基本: encapsulation 階層を chain で表現
eth/ipv4/udp/vxlan/eth/ipv4@inner/tcp[dport==80]

# chain quantifier (+ * ?) で「0 個以上」「1 個以上」を表現
eth/vlan?/ipv4/tcp                                   # VLAN tag は optional
eth/mpls+/ipv4/tcp                                   # MPLS stack は 1 段以上
eth/mpls{1,4}/ipv4/tcp                               # MPLS stack 1-4 段

# alternation
eth/(ipv4|ipv6)/tcp                                  # IPv4 でも IPv6 でも

# 名前付き定数とフラグ判定
eth/ipv4/icmp[type==ECHO_REQUEST]                    # フィールドの enum 定数
eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN    # 初回 SYN パケット

# where 句で arithmetic / boolean / IP literal compare
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.total_length == inner.total_length + 36
eth/ipv6/tcp where ipv6.dst == fc00::/16
eth/ipv4/tcp where (ipv4.src == 10.0.0.0/8 or ipv4.src == 192.168.0.0/16) and tcp.dport == 443

# capture: パケットの何バイトを userspace に渡すか
eth/ipv4/tcp[dport==443] capture headers+128                    # ヘッダ + 128B
eth/ipv6/srv6/tcp capture absolute 256                          # 先頭 256B 固定

# aux header: GTP opt / IPv6 ext / SRv6 segments / TCP options
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == NONE        # GTP optional header の field
eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1        # SRv6 segments[N]
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)      # ∃ 量化
eth/ipv4/tcp where tcp.options.MSS.value == 1460                # TCP option lookup

# action atom (fexit attach 時): XDP の return code で絞り込み
eth/ipv4/tcp where action == XDP_DROP
```

最後の `action` は、プログラムが返した判定です。判定が出るのは出口なので、`--mode exit` でだけ使えます。
使えるプロトコル、フィールド、名前付き定数は `--dsl-help` と [同梱プロトコルの一覧](cli/generated/protocols.md) で調べられます。

## 何にコンパイルされるかを知る

図[-@fig:dsl-compile-overview]はコンパイルの段階を示します。

![Kunai の式が命令列になるまでの段](../figures/svg/kunai-compile-pipeline.svg){#fig:dsl-compile-overview width=140mm}

| 図の値 | 内容 |
|---|---|
| `expr string` | 1 行の式です。 |
| `*ast.Filter` | 式の構文木で、`pkg/kunai/parser` の `parser.Parse` が作ります。 |
| `*ir.Program` | vocabulary を解決した IR で、`pkg/kunai/resolve` の `resolve.ResolveWithOptions` が作ります。 |
| `codegen.Output` | `asm.Instructions` の命令列を持ちます。`pkg/kunai/codegen` の `codegen.Gen` が作り、ホストが cilium/ebpf でカーネルにロードします。 |

Kunai は式を構文木にします。
`pkg/kunai/protocols/*.p4` の vocabulary に照らしてプロトコル、フィールド、親から子へ進む条件を解決します。
型を検査してから eBPF の命令列にコンパイルします。
vocabulary は P4-16 の部分集合である p4lite で書かれています。

生成する命令列は cilium/ebpf の `asm.Instructions` で、特定の hook を前提にしない eBPF のサブプログラムです。
bpf-ninja はこれを対応する全 11 種の hook の fentry/fexit プログラム、または `--mode xdp` の XDP プログラムに組み込んでカーネルにロードします。

固定のチェーンは Linux 5.8 以降で動きます。
固定長 layer の量化子 (`+`、`*`、上限が 4 を超える `{n,m}`)、可変長ヘッダ、alternation は `bpf_loop` と bpf2bpf 呼び出しを使うため、Linux 5.17 以降が必要です。
機能ごとの要件は [パケットを取得するための条件を確認する](getting-started.md#パケットを取得するための条件を確認する) にあります。

## 制限を知る

Kunai の式が読める範囲と、使えるカーネルには次の制限があります。

- entry と exit では、フィルタが読めるのはパケットの先頭 512 byte までです。`--mode xdp` でも、512 byte より先を読めるのは固定長の layer だけの chain です。詳しくは [読めるのはパケットの先頭 512 byte まで](dsl-usage.md#読めるのはパケットの先頭-512-byte-まで) を参照してください。
- L3 開始の hook (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) は IP ヘッダから始まるため、`ipv4/...` か `ipv6/...` から書きます。
- L7 ペイロードの hook (`sk-skb`、`sk-msg`) はヘッダを持たないため、`where action == SK_PASS` のような layer 無し式を書きます。
- `action` は exit でだけ使えます。entry の式に書くとコンパイルエラーになります。
- tcpdump 構文の `--cbpf` は libpcap 付きのビルドでだけ使えます。

## 次に読むページを選ぶ

| 目的 | 読むページ |
|---|---|
| CLI のフィルタ式を書く | [フィルタ式の書き方と実例](dsl-usage.md) |
| トンネルの式をロード前に確かめる | [トンネルと多段ヘッダーのフィルタ例](examples/tunnel-filters.md) |
| 文法を正確に引く | [DSL 文法定義](dsl-grammar.md) |
| 型、演算子、エラーの規則を引く | [Kunai DSL の型と演算の規則を引く](dsl-types.md) |
| 抽象構文、型付け規則、操作的意味論を読む | [Kunai DSL の形式仕様を読む](dsl-semantics.md) |
| 同梱のプロトコルとフィールドを調べる | [同梱プロトコルの一覧](cli/generated/protocols.md) |
| 新しいプロトコルを追加する | [P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md) |
| Go のライブラリとして使う | [Kunai Go ライブラリ API](../../pkg/kunai/README.ja.md) |
| ホストから渡す値と受け取る出力を調べる | [Kunai の host ABI を引く](host-abi-reference.md) |
| コンパイラの実装を読む | [Kunai コンパイラのパイプラインを読む](dsl-internals.md)、[vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md) |
| vocabulary に P4-16 を使う理由を読む | [Kunai の vocabulary に P4-16 を使うのはなぜか](kunai-overview-article.md) |
| cbpfc と比べた性能を見る | [DSL ベンチ方法論](dsl-benchmark.md) |
