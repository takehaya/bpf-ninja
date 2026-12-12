# DSL ベンチ方法論

この資料は比較の方法論です。記載の出力例と過去の測定を、現在の性能値として扱わないでください。
[実装の案内](architecture/README.md) · [ADR の一覧](adr/README.md)

bpf-ninja の既定の DSL と、従来の cbpfc（`--cbpf` の tcpdump 構文）を比較するための測定手順です。
本文の出力例は当時の参考値であり、現在の環境で再測定した結果ではありません。

cbpfc 側の測定には `enable_libpcap` 付きのビルドが必要です。既定のビルドは `--cbpf` をエラーにし、Go ベンチにも `cbpfc/` の行を出しません。どちらも C コンパイラと libpcap-dev を使います。バイナリは次のコマンドで作り、Go ベンチには `-tags enable_libpcap` を付けます。

```sh
make build-libpcap
```

## 何を測るか

3 つの軸を分けて測ります。混ぜて測ると原因が切り分けにくくなります。

| 軸 | 何が出る | 用途 |
|---|---|---|
| コンパイル時間 | `kunai.Compile` / cbpfc が 1 フィルタ式を eBPF 命令に変換するまでの μs | ホットパスではない起動レイテンシ |
| 生成命令数 | main と bpf2bpf callbacks に分けた、フィルタの emit 命令数 | verifier 通過時間と pcap 取得開始までのウォーミング |
| per-packet PPS | フィルタが kernel で動くときのパケット/秒スループット | 真のホットパスであり、ここが本命です |

表の上から順に、コンパイル時間を A 軸、生成命令数を B 軸、per-packet PPS を C 軸と呼びます。A 軸と B 軸は `go test -bench` (`internal/program/bench_test.go`) で取れます。C 軸は kernel + ネットワーク負荷生成器が必要なので別建てです。

## A/B 軸 (Go ベンチ)

```bash
go test -tags enable_libpcap -bench=BenchmarkCompile -benchmem -benchtime=1s ./internal/program/...
```

`-tags enable_libpcap` を外すと `dsl/` の行だけが出ます。

参考値として、Xeon 8362、Linux 6.x での出力例を示します。

```
BenchmarkCompile/cbpfc/ICMP-64         17140   13939 ns/op   14.00 insns/op
BenchmarkCompile/dsl/ICMP-64           62308    3679 ns/op   27.00 insns/op
BenchmarkCompile/cbpfc/TCP_443-64       4726   48349 ns/op   60.00 insns/op
BenchmarkCompile/dsl/TCP_443-64        49881    4615 ns/op   32.00 insns/op
```

`b.ReportMetric` で命令数を `insns/op` で報告するので、`go test -bench` の 1 行に時間と emit サイズが両方載ります。

### Per-pattern microbench (codegen path 単位)

`BenchmarkCompile` は 1 件で 7 つの codegen path をまとめてしまうため、path 単位の regression 検出には向きません。そこで `internal/program/bench_test.go` に 9 つの microbench を追加し、codegen path を次のように分離しました。

| Bench | 計測対象 | 例 expression |
|---|---|---|
| `BenchmarkCompileBaseline` | 最小 chain (regression baseline) | `eth/ipv4/tcp` |
| `BenchmarkPredicateOnly` | bracket predicate (`predicate.go`) | `eth/ipv4[src==10.0.0.1]/tcp` |
| `BenchmarkWhereOnly` | where 句 (`where.go`) | `eth/ipv4/tcp where tcp.dport == 443` |
| `BenchmarkCaptureOnly` | capture metadata (`capture.go`) | `eth/ipv4/tcp capture headers+64` |
| `BenchmarkChainStatic` | 静的アンロール (`chain.go`) | `eth/vlan{1,3}/ipv4/tcp` |
| `BenchmarkChainBpfLoop` | bpf_loop callback (`bpfloop.go`) | `eth/vlan+/ipv4/tcp` |
| `BenchmarkAlternationSimple` | het-alt (`alternation.go`) | `eth/(vlan\|qinq)/ipv4/tcp` |
| `BenchmarkDynamicAuxLookup` | option slot allocation (`option_demand.go` + parser-machine TLV) | `eth/ipv4/tcp where tcp.options.MSS.value == 1460` |
| `BenchmarkVocabLoad` | vocab init (`dslvocab.Bundled` cache miss) | (first compile baseline) |

新しい codegen path を 1 件追加するときは、対応する microbench も足しておくと regression の警告が早く出ます。次のコマンドですべて一度に取得できます。

```sh
go test -bench=. -benchtime=1s ./internal/program/...
```

傾向は次のとおりです。

- コンパイル時間は DSL のほうが短くなります。cbpfc は cBPF → eBPF の純粋なトランスパイラですが、libpcap 経由のパース → cBPF byte-code → eBPF 命令変換と段数が多いため、起動コストが表に出ます。DSL は AST → IR → codegen の 3 段ですが、各段が軽量です。
- 生成命令数は式によって逆転します。L2 と L3 だけの簡単な `icmp` フィルタは cbpfc が短くなります。一方、`tcp port 443` のように L2/L3/L4 の bounds と dispatch をすべて展開する式では cbpfc 側が冗長になりがちです。cBPF の絶対オフセットアクセスを 1:1 で eBPF に展開するためです。
- これらは kernel ホットパスではない数値です。フィルタは load 時に 1 度しかコンパイルされないので、μs オーダーの差は実利用に影響しません。本命は C 軸 (per-packet PPS) です。

cbpfc が読めない式 (MPLS+、VXLAN inner など) は DSL でしか測れません。逆に DSL が読めない式 (tcpdump の `dst host net 10.0.0.0/24`) は cbpfc でしか測れません。同じフィルタを両方で書けるケースだけ、A/B 比較に意味があります。

両方で揃えて比較できる代表的なペアを次に示します。

| 意図 | tcpdump (cbpfc) | DSL |
|---|---|---|
| ICMP | `icmp` | `eth/ipv4/icmp` |
| TCP/443 | `ip and tcp dst port 443` | `eth/ipv4/tcp[dport==443]` |
| ホスト | `ip host 10.0.0.1` | `eth/ipv4 where ipv4.src == 10.0.0.1 or ipv4.dst == 10.0.0.1` |
| TCP and host | `tcp and ip host 10.0.0.1` | `eth/ipv4/tcp where ipv4.src == 10.0.0.1 or ipv4.dst == 10.0.0.1` |

## C 軸 (kernel PPS)

ここからが本命です。手順は次のとおりです。

### 1. 受け側ホスト (capture)

```bash
sudo ip netns add testns
sudo ip link add veth0 type veth peer name veth1
sudo ip link set veth1 netns testns
sudo ip addr add 10.0.0.1/24 dev veth0
sudo ip netns exec testns ip addr add 10.0.0.2/24 dev veth1
sudo ip link set veth0 up
sudo ip netns exec testns ip link set veth1 up
sudo ip netns exec testns ip link set lo up

# Dummy XDP_PASS attachment (xdp_pass.o はリポジトリに含まれないので先に作る)
clang -O2 -g -target bpf -c scripts/test/xdp_pass.c -o scripts/test/xdp_pass.o
sudo ip link set dev veth0 xdp obj scripts/test/xdp_pass.o sec xdp
```

### 2. 送り側 (pktgen / iperf3 / トラフィック生成)

```bash
# pktgen (kernel module、より低レベル)
sudo modprobe pktgen
# /proc/net/pktgen/* で送信プロファイルを書く (手順は manpage を参照)

# 簡易 (iperf3 を netns 内で動かす)
sudo ip netns exec testns iperf3 -s &
sudo iperf3 -c 10.0.0.2 -t 30 -P 4
```

### 3. bpf-ninja を走らせて pps を測定する

3 パターンを同条件で比較します。

```bash
# (A) Filter 無し (すべての packet を capture)
sudo perf stat -e cycles,instructions,cache-misses,task-clock -- \
  timeout 30 ./bpf-ninja -i veth0 --null-output

# (B) cbpfc filter 経由 (--cbpf で legacy 構文に切替。make build-libpcap で作ったバイナリが必要)
sudo perf stat -e cycles,instructions,cache-misses,task-clock -- \
  timeout 30 ./bpf-ninja --cbpf -i veth0 --null-output "tcp port 443"

# (C) DSL filter 経由
sudo perf stat -e cycles,instructions,cache-misses,task-clock -- \
  timeout 30 ./bpf-ninja -i veth0 --null-output "eth/ipv4/tcp[dport==443]"
```

`bpf-ninja` の stderr に `N packets captured` が出力されます。30 秒間走らせると、N/30 が実効 pps になります。`perf stat` の `cycles` / `instructions` は kernel 側のオーバーヘッドの目安です。

### 4. 解釈

期待される傾向は次のとおりです。

| パターン | 想定 pps (相対) | コメント |
|---|---|---|
| フィルタ無し (A) | 100% | ベースライン (XDP_PASS + ringbuf へのコピー) です。 |
| cbpfc (B) | 95-99% | フィルタ評価は線形で、十数命令です。 |
| DSL (C, 単純チェーン) | 90-98% | layer ごとの bounds と dispatch があるので命令数は cbpfc より多いですが、verifier が同等の最適化を入れます。 |
| DSL (C, bpf_loop chain) | 70-90% | bpf_loop callback 1 回あたり ~15 命令と、helper 呼び出しのオーバーヘッドがかかります。MPLS 4 段なら ~80 命令分のオーバーヘッドです。 |

ベースラインに対する相対値を見てください。絶対 pps は CPU / NIC / kernel バージョン / XDP target の最適化レベルで簡単に倍違います。

### 5. fexit の相対オーバーヘッド

`--mode exit` を加えると、trampoline で XDP の戻り値も観測します。fentry よりわずかに重いですが、フィルタ自体の比較結果は変わりません。

```bash
sudo ./bpf-ninja -i veth0 --mode exit --null-output \
  "eth/ipv4/tcp where action == XDP_DROP"
```

## 既知の DSL コスト要因

C 軸で DSL が cbpfc より重く見える典型ケースは次のとおりです。

1. Capture `headers+N` は bpf-ninja の既定の capture 長 `DefaultCapLen` (1500) より小さい場合に、ringbuf の予約量とそこへのコピー量を抑えられる利点があります。逆はありません。
2. Layered chain (`mpls+`、`vlan*`) では bpf_loop helper の呼び出しが 1 回追加されます。イテレーションあたりの callback は line-rate ベンチでは目立ちにくいですが、イテレーション数 × callback 命令数に比例して負荷が増えます。
3. `where` 算術では `ipv4.total_length > 100` のような算術比較は LDX + BSwap + 比較で済むので、cbpfc とほぼ同等です。
4. alternation `(a|b)` は各 alt の dispatch を順に試すため、1 alt あたり線形のコストになります。`(a|b|c|d)` では最悪の場合 4 倍ですが、altCountCap=4 なので有界です。

## ベンチで陥りがちな罠を避ける

- uname -r が違う環境を混ぜてはいけません。bpf_loop は 5.17+ で、それより古いと bpf_loop を使う DSL の chain は load 自体が失敗します。
- フィルタが読むのはパケットの先頭 `ScratchBufSize` (512 byte) までです。ホストごとの扱いは [bpf-ninja DSL 利用ガイド](./dsl-usage.md#読めるのはパケットの先頭-512-byte-まで) を参照してください。キャプチャ量とフィルタ評価範囲が分離されている事実を忘れないでください。ringbuf の record ごとにコピーする byte 数は別で、`MaxCapLen` で制御します。
- veth 環境は GRO/GSO の影響を受けやすいので、次のコマンドでオフロード設定を揃えてください。

```sh
sudo ethtool -K vethX gso off tso off gro off
```

- 負荷源 (pktgen/iperf3) の上限が NIC でなく CPU になっていないか、`mpstat` で確認してください。
- 同じ pcap ファイルへの書き込みで IO が律速していないか確認してください。`--null-output` を使うか、`-c 100` などで頭を切ります。`-w` は指定パスへ rename で上書きマージするため、`sudo` 下で `-w` の出力先に `/dev/null` を渡してはいけません。

## 公開用にまとめる

`docs/ja/` 配下に数値付きのレポートを書きたいときは、次のようにまとめます。

- 環境（kernel uname -r、CPU、NIC、bpf-ninja コミット）を冒頭に明記します。
- 同じハードウェアで cbpfc/DSL/baseline を順番に測るのではなくインターリーブして測定します。温度ドリフトの影響を抑えるためです。
- 標準偏差 / 95% CI を算出します。1 回だけの計測値は当てになりません。
- フィルタ式は同義のものだけを並べ、DSL でしか書けない式は別表にまとめます。

数値は環境に依存するため、本ドキュメントには手順だけを残し、実測レポートは別ファイル (`docs/ja/benchmarks/<date>-<hwtag>.md`) に分けると保守しやすくなります。

## 参考

- [bpf-ninja DSL 利用ガイド](./dsl-usage.md) はフィルタの書き方を説明しています。
- vocab を拡張するときは、[`pkg/kunai/protocols/`](../../pkg/kunai/protocols/) の既存の .p4 ファイルを参考にします。
- `internal/program/bench_test.go` は Go ベンチマークの実装です。
- `scripts/test/setup.sh` は veth 環境をセットアップする際の参考になります。
