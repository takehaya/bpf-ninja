# 0004 loop に入る前の値をパケットのバイト列で隠す

- 状態：採用
- 日付：2027-01-01

## load を断られた原因を知る

コンパイルできる filter のロードを、kernel が `BPF program is too large. Processed 1000001 insn` と表示して断りました。
filter は `eth/mpls@l1+/ipv6/udp/geneve/ipv4[rr.length == 3, router_alert.length == 4]` で、値として `geneve.options.GWLB.flags_len`、`ipv6.exts[7]._opts`、`l1.s` を読みます。
walk がいくつも続く、932 命令のプログラムです。
kernel 6.1、6.6、6.12、6.15 は、3,751 から 8,876 命令を処理してロードしました。
kernel 6.18、7.0、7.1、7.2、7.3-rc4 は、上限の 100 万命令で打ち切りました。

`pkg/kunai/codegen/bpfloop.go` の `emitLoopCall` は、`bpf_loop` を呼ぶ前に、callback が書き込む main frame の slot をすべて verifier から見えない値にします。
6.7 より前の kernel と、6.6.15 より前の 6.6.y は、callback を 1 回分しか検証しないので、こうしないと判定を誤ります。
これまでは slot ごとに符号を 2 回反転していました。これらの kernel が `BPF_NEG` をまたいで範囲を追跡しないからです。

Linux 6.17 から、verifier は `BPF_NEG` の結果の範囲を計算します（commit `aced132599b3`、`bpf: Add range tracking for BPF_NEG`）。
それ以降、2 回の符号反転では値を隠せません。
`eth/ipv4 where not (ipv4.options.RR.pointer == (ipv4.options.ROUTER_ALERT.value + 0))` の verifier log で、option がないことを表す -1 の入った slot を見ると、次のように違います。

```
6.15  109: (79) r3 = *(u64 *)(r10 -240)  ; R3_w=-1        7.1  109: ...  ; R3=-1
      110: (87) r3 = -r3                 ; R3_w=scalar()       110: ...  ; R3=1
      111: (87) r3 = -r3                 ; R3_w=scalar()       111: ...  ; R3=-1
```

verifier が `bpf_loop` の呼び出しを pruning するのは、新しい状態のすべての slot が、前に見た状態の範囲に収まる場合だけです。
6.15 では slot が不明な値のまま loop に入るので、callback からの最初の戻りはすでに範囲に収まっていて、callback に入るのは 2 回です。
7.1 では slot が -1、-1、34 として loop に入ります。
最初の戻りには、-1 が収まらない範囲が入っています。
slot ごとに定数のままか範囲かが分かれ、その組み合わせがそれぞれ別の状態になります。
callback に入るのは 98 回です。

後に残る範囲も経路ごとに違うので、次の walk は複数の状態から始まります。
walk が 1 つ増えるたびに、処理量が掛け算で増えます。

対照として、値を隠す処理をすべて外して測りました。
上の小さい filter は、6.15 で 1,132 命令だったものが 9,645 命令になり、冒頭の filter は 6.15 でも断られます。
7.1 では 12,240 に対して 12,216 で、変わりません。

## パケットのバイト列で隠すと決める

`emitLoopCall` は、すべての slot を、パケットの window の先頭 8 バイトと 2 回 XOR します。
window の先頭と末尾は、呼び出し側が直前に ctx へ書き込んでいるので、そこから読みます。

```
r1 = *(u64 *)(r10 + ctx.start)
r3 = *(u64 *)(r10 + ctx.end)
r2 = r1
r2 += 8
if r2 > r3 goto short
r1 = *(u64 *)(r1 + 0)                ; パケットのバイト列。どの verifier にも中身は分からない
goto hide
short:
r3 = 0
lock *(u64 *)(r10 + slot0) += r3     ; window が 8 バイトより短い場合
r1 = *(u64 *)(r10 + slot0)
hide:
r3 = *(u64 *)(r10 + slot)            ; slot ごとに
r3 ^= r1
r3 ^= r1                             ; 値は変わらず、verifier からは不明になる
*(u64 *)(r10 + slot) = r3
```

パケットの中身は、どの kernel の verifier にも分かりません。
不明な値との XOR は不明な値になり、verifier は 2 回の XOR を打ち消しません。option の walk の callback も同じ性質を使っています（[accumulator](../dsl-multi-option-accumulator.md)）。

window が 8 バイトより短いと、読めるバイト列がありません。
その場合は、最初の slot に 0 を atomic add して不明な値を得ます。マトリクスのどの kernel も、atomic 命令が stack の slot に残す値を追跡しません。
付属のプロトコルは 14 バイトの Ethernet ヘッダーから始まるので、8 バイト未満で loop に届くのは自作の語彙だけです。

次の 3 点を守る必要があります。

- どの slot も、最後は register を書き込んだ状態にします。atomic add は slot に生のバイト列を残しますが、verifier が反復の間で範囲を広げるのは、register を退避した slot だけです。
- add は `BPF_FETCH` のない形にします。`BPF_FETCH` を付けると、既知の値が register に残ります。
- 不明な値は R1 に置きます。R1 は呼び出しの引数で上書きされます。書き込んだ register は slot と同じ verifier の id を持ち、6.15 より前の kernel では、R5 に残った写しのせいで後の反復が最初の反復と一致しませんでした。

## 測定の結果を見る

### verifier の処理量を測る

指標は、[ADR 0003](0003-mask-bpf-loop-cursor.md) と同じ processed です。
filter は `pkg/kunai/dsltest/verifier_stats_test.go` の `verifierProbes` にあります。
W1 を新しく足しました。`eth/mpls+/ipv6/udp/geneve/ipv4[rr.length == 3, router_alert.length == 4]` で、断られた filter から値を除いたものです。

ci-kernels のイメージで測った、変更の前と後の値は次のとおりです。7.1、7.2、7.3-rc4 は同じ値でした。

| filter | 6.15 | 6.18 | 7.0 | 7.1 以降 |
|---|---|---|---|---|
| S1 | 2320 > 2442 | 9091 > 2442 | 27956 > 5352 | 11968 > 2648 |
| S4 | 1168 > 1208 | 4319 > 1208 | 13721 > 2630 | 5570 > 1296 |
| S6 | 4513 > 4593 | 14912 > 4747 | 20396 > 5380 | 16742 > 4779 |
| P1 | 1510 > 1554 | 7013 > 1554 | 9753 > 1870 | 7942 > 1570 |
| C1 | 3824 > 3974 | 7641 > 3862 | 7884 > 4002 | 7796 > 3982 |
| C2 | 2481 > 2541 | 6177 > 2529 | 6405 > 2585 | 6177 > 2577 |
| W1 | 7515 > 7635 | 24345 > 2356 | 32054 > 2574 | 27836 > 2386 |

6.1、6.6、6.12 での変化は 6.15 と同じ程度で、どの filter も 8% を超えては変わりません。

断られた filter は、3 つの値を付けたままで、マトリクスのすべての kernel でロードできるようになりました。
processed は 6.1 で 6,921、6.6 で 8,444、6.12 で 3,970、6.15 で 9,095、6.18 で 3,285、7.0 で 3,573、7.1 以降で 3,325 です。

仕様のベクタにある filter のうち、コンパイルできるものは 1,102 本で、そのうち 501 本が loop を使います。
7.1 での processed の合計は、変更前が 1,906,483、変更後が 1,085,922 です。その 501 本で減り、残りの 601 本は同じです。
6.15 での合計は、1,059,072 から 1,078,962 になります。その 501 本で増え、増加は最大で 320 命令、割合では最大で 17% です。
プログラムは、loop を 1 つ呼ぶごとに 10 命令大きくなります。

### 実行時間を測る

filter ごとに XDP プログラムを 1 つ作り、一致するパケット 1 個を `BPF_PROG_TEST_RUN` で 2,000,000 回実行しました。Core i9-12900K 上の KVM ゲストで、kernel は 6.6 です。
表の値はパケット 1 個あたりのナノ秒で、30 回の中央値です。どの回も中央値との差は 2 ns 以内でした。
kernel 6.1 と 7.1 のゲストでも、同じ傾向でした。

| filter | 変更前 | loop ごとに atomic add | パケットのバイト列 |
|---|---|---|---|
| `eth/ipv4/tcp`（loop なし） | 12 | 11 | 12 |
| `eth/ipv4/tcp where tcp.options.MSS.exists` | 32 | 34 | 32 |
| S1 | 37 | 47 | 37 |
| `eth/mpls+/ipv6/udp` | 15 | 23 | 15 |
| W1 | 30 | 43 | 31 |
| 断られた filter | 34 | 54 | 35 |

## 代償と別の形を比べる

測って採用しなかった形は次のとおりです。

- loop ごとに 0 を atomic add し、残りの slot を XOR で隠す形は、verifier の処理量がわずかに少なく、境界の確認も要りません。その代わり、表のとおりパケット 1 個あたり 2 から 20 ns 遅くなります。
- すべての slot に atomic add をする形は、verifier の処理量が上の形と同じで、lock 付きの命令が slot ごとに 1 つになります。
- atomic add の後で slot を読み出して書き戻さない形は、slot に生のバイト列を残します。1,132 命令だった filter が、6.15 で 4,190 命令になります。
- slot ごとに 32 ビットの store を 2 回する形は、断られた filter が 7.1 で 27,824 命令になります。
- 不明な値を R5 に置く形は、断られた filter が 6.12 で 7,325 命令になります。R1 に置くと 3,751 命令です。

## 測り直す

`TestVerifierStats` が、マトリクスのすべての kernel で W1 を測ります。実行のしかたと `verifierBaseline` の更新のしかたは、[ADR 0003](0003-mask-bpf-loop-cursor.md#測り直す) にあります。
命令の並びは、`pkg/kunai/codegen` の `TestLoopStateHiddenBeforeCall` が固定しています。

## 未解決の点を挙げる

6.17 そのものでは測っていません。増加が 6.17 から始まるというのは、kernel のソースから導いたものです。

window が 8 バイトより短い場合の経路は、今後の kernel が変えるかもしれない性質に頼っています。6.17 が `BPF_NEG` で行ったように、stack 上の atomic を追跡する可能性があります。
その kernel では、そこまで早く loop が始まる語彙のロードで verifier の処理量が増えます。判定は正しいままです。
