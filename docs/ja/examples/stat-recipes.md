# 定番カウントレシピ

パケットキャプチャは、BPF プログラムの処理前後でフィルタに一致したパケットを保存し、中身を確認する機能です。
ただし、保存するだけでは困る場面もあります。
`--stat` は同じフィルタのまま、一致した呼び出しとバイト数をカーネル内の BPF map で数えます。

| 状況 | キャプチャだけで難しい点 | カウントで得られるもの |
|---|---|---|
| 一致する通信が多い、または観測が長い | 一致した全パケットをユーザー空間へコピーし、ファイルが増え続けます。読み出しが追いつかないとファイルからパケットが欠け、記録件数が少なくなります（[損失の指標](../capture-lifecycle.md)） | パケットをコピーせず、カーネル内のカウンタだけを更新します。読み出しが遅れても数は欠けません |
| 破棄数や最も多いポートなど件数を知りたい | 保存したファイルを後から集計する必要があります | 実行中に `by` で判定やポートごとの内訳を分けて表示します |
| どこを見るべきかまだ分からない | 最初から広い条件で保存すると無関係なパケットまで集まります | 先に数えて目立つ判定やポートを見つけ、同じ条件でその通信だけをキャプチャできます |

逆に、カウントではパケットの中身は分かりません。
ヘッダー、ペイロード、パケットの並び順が必要なときは[キャプチャ](capture-recipes.md)を使い、両方必要なときは `--stat` に `-w` を付けます。

このページの出力例は、[stat_demo.c](../../../scripts/test/stat_demo.c) をアタッチした `doc0` の実行結果です。
手元で試すときは `doc0` を BTF 付きの XDP プログラムが動いているインターフェースに置き換えてください。
`--stat` は `--mode xdp` と併用できないため、インターフェースに XDP プログラム（または `-p` で選ぶ対象）が必要です。
表の `RMISS`、`NOPKT`、`GAPS` 列と `stat status` の詳細は[呼び出しとバイト数を数える](../cli/stat.md)を参照してください。

## 一致したパケット数とバイト数を数える

プログラムの入口で、ICMP Echo Request に一致した呼び出し回数とパケット長の合計を 1 秒ごとに表示します。

```sh
sudo bpf-ninja -i doc0 --stat '(calls, bytes)' 'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```text
POINT  PROG  FUNC       STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      -    490      -      0      -      0      -

POINT  PROG  FUNC       STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      0    490      0      0      0      0      0
```

98 バイトの ping を 5 件送ると `CALLS` が `5`、`bytes` が `490` になります。
Ctrl-C で止めると最後の表を出し、数え漏れがなければ stderr に `stat status=complete recursion_misses=0` が出ます。

## 通過と破棄の件数を比べる

`--mode exit` と `by action` で、プログラムが返した判定ごとに件数とバイト数を分けます。
`--interval 0` は終了時にだけ表を 1 回出します。

```sh
sudo bpf-ninja -i doc0 --mode exit --stat '(calls, bytes) by action' --interval 0 'eth/ipv4'
```

```text
POINT  PROG  FUNC       STATE           action  CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow         (all)     10      -    725      -      0      -      0      -
1      6     stat_demo  nofollow  XDP_PASS (2)      8      -    631      -      -      -      -      -
1      6     stat_demo  nofollow  XDP_DROP (1)      2      -     94      -      -      -      -      -
1      6     stat_demo  nofollow         other      0      -      0      -      -      -      -      -
```

`(all)` が合計で、その下に `XDP_PASS`（8 件、631 バイト）と `XDP_DROP`（2 件、94 バイト）が並びます。

## 宛先ポート別の件数を数える

`by udp.dport` で UDP の宛先ポートごとに呼び出し回数を多い順に表示します。

```sh
sudo bpf-ninja -i doc0 --stat 'calls by udp.dport' --interval 0 'eth/ipv4/udp'
```

```text
POINT  PROG  FUNC       STATE     udp.dport  CALLS  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      (all)      5      -      0      -      0      -
1      6     stat_demo  nofollow         53      3      -      -      -      -      -
1      6     stat_demo  nofollow       5000      2      -      -      -      -      -
1      6     stat_demo  nofollow      other      0      -      -      -      -      -
```

ポート 53 宛てが 3 件、5000 宛てが 2 件届いたことが分かります。
表示件数の変更（`--top`）や表の上限（`max_entries`）は[キーごとに数える](../cli/stat.md#キーごとに数える)を参照してください。

## カウントで対象を絞ってからキャプチャする

上の `by action` の結果から `XDP_DROP` が 2 件あると分かったら、次は破棄された UDP パケットだけを宛先ポート別に数えます。

```sh
sudo bpf-ninja -i doc0 --mode exit --stat 'calls by udp.dport' \
  'eth/ipv4/udp where action == XDP_DROP'
```

```text
POINT  PROG  FUNC       STATE     udp.dport  CALLS  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      (all)      2      2      0      0      0      0
1      6     stat_demo  nofollow       5000      2      2      -      -      -      -
1      6     stat_demo  nofollow      other      0      0      -      -      -      -
```

破棄されているのがポート 5000 宛てだと特定できたので、同じ条件に `[dport==5000]` を足してそのパケットだけを保存します。

```sh
sudo bpf-ninja -i doc0 --mode exit -c 2 -w drop5000.pcapng \
  'eth/ipv4/udp[dport==5000] where action == XDP_DROP'
tcpdump -n -r drop5000.pcapng
```

```text
reading from file drop5000.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
23:42:02.658441 IP 192.0.2.2.52648 > 192.0.2.1.5000: UDP, length 5
23:42:02.662126 IP 192.0.2.2.46372 > 192.0.2.1.5000: UDP, length 5
```

通過した通信を保存せずに、破棄された 2 件の中身だけを確認できます。

## パケット長の分布を調べる

`hist(pkt_len())` はパケット長を 2 のべき乗の区間に分けて集計します。

```sh
sudo bpf-ninja -i doc0 --stat 'hist(pkt_len())' --interval 0 'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```text
POINT  PROG  FUNC       STATE     CALLS  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      -      0      -      0      -
hist_pkt_len  POINT 1
RANGE    TOTAL  DELTA
64..127  5      -
```

件数が 1 以上の区間だけが表示され、98 バイトのフレーム 5 件が `64..127` に入ります。

## 数えながら一致したパケットも保存する

`-w` を付けると、同じフィルタに一致したパケットを数えながら保存します。

```sh
sudo bpf-ninja -i doc0 --stat '(calls, bytes)' --interval 0 -w hits.pcapng \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```text
POINT  PROG  FUNC       STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      -    490      -      0      -      0      -
```

リングバッファが満杯でもカウンタは先に更新されます。
終了時は stderr の `stat status=complete` と `capture status=complete` の両方を確認してください。

## JSON Lines で別のツールに渡す

`--json` を付けると、表の代わりに 1 行 1 オブジェクトの JSON Lines を stdout に出力します。

```sh
sudo bpf-ninja -i doc0 --stat '(calls, bytes)' --interval 0 --json \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```json
{"type":"stat","stat":1,"time":"2026-12-27T14:06:07Z","point":1,"slot":0,"prog_id":6,"func":"stat_demo","mode":"entry","state":"nofollow","calls":{"total":5},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":490,"missing":{"total":0}}],"no_packet":{"total":0},"recursion_misses":{"total":0}}
{"type":"status","status":"complete","recursion_misses":0}
```

`type` が `stat` の行から `calls.total` や `values` を読み、最後の `status` 行が `complete` であることを確かめます。

## inject-run でロード時から map 検索の hit と miss を数える

Linux x86-64 では、[inject-run](../inject-run-guide.md) のルールに `stat` を書くと、ロード直後から map 検索の成功（hit）と失敗（miss）を数えられます。
`inject-run` は起動したプロセス自身だけを書き換え、`bash -c` が起動した子プロセスのロードは書き換えません（[子プロセスの扱い](../inject-operations.md#子プロセスの扱いと-2-つの方式の違い)）。
また `inject-run` が終了するとカウンタも閉じるため、ローダー自身（ここでは標準入力を待つ `ip -batch -`）を直接起動します。

```sh
cat > rules.json <<'EOF'
[{"program": "stat_demo", "auto": true, "maps": ["ports"], "ops": ["lookup:any"], "hook_prefix": "ninja",
  "stat": [{"func": "ninja_*", "count": "(calls, bytes)"}]}]
EOF
sudo bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ip -batch -
# ip -batch - の標準入力に次を送ってアタッチし、プロセスを生かしておく
# link set dev doc0 xdp obj stat_demo.o sec xdp
```

別の端末から `bpf-ninja stat` で集計中のカウンタを確認します。

```sh
sudo bpf-ninja stat
```

```text
PID  COMMAND  PROGRAM    FUNC                       COUNT  LOADED  CALLS     STATE
81   ip       stat_demo  ninja_ports       (calls, bytes)       1      3  counting
81   ip       stat_demo  ninja_ports_miss  (calls, bytes)       1      2  counting
```

`ninja_ports` の `3` が検索の hit（ポート 53 宛て）、`ninja_ports_miss` の `2` が miss（ポート 5000 宛て）です。
個別の表の表示（`stat '*'`）や実行中の追加・削除（`stat add`、`stat del`）は[inject-run でロード時から数える](../cli/stat.md#inject-run-でロード時から数える)を参照してください。

## 検証用 VM でまとめて試す

[docs-stat.sh](../../../scripts/test/docs-stat.sh) は、検証用 Linux VM で一時的な netns を作り、[stat_demo.c](../../../scripts/test/stat_demo.c) をビルドしてこのページのコマンドと件数を検証します。
root 権限、カーネル BTF、マウント済みの bpffs、BPF 対応の clang と libbpf ヘッダーが必要です。
さらに iproute2、ping、tcpdump、GNU timeout、nsenter、taskset、python3 を使います。
libpcap は不要なので既定のビルドで実行できます（x86-64 以外では `inject-run` のケースだけをスキップします）。

```sh
make build
sudo bash scripts/test/docs-stat.sh
```

すべての件数と `complete` 状態を確認すると `Documentation stat examples passed` を表示して終了します。
