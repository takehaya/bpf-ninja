# 0003 bpf_loop callback の cursor を mask してから書き戻す

- 状態：採用
- 日付：2026-10-15

## load が遅くなった原因を知る

Linux 7.0 以降の kernel では、TCP option を読む filter のロードが遅くなりました。
dsltest の `TestSpecVectorsGenerated` は、kernel 6.18 のゲストで 46 秒、7.0 から 7.3-rc4 のゲストで 170〜200 秒かかりました。Ubuntu 26.04 のホストでは 5 分のタイムアウトを超えました。
1 回のロードで見ると、最も遅い vector は約 30 ms から約 340 ms になりました。
遅くなるのは option の walk を含む filter だけで、単純な filter のロード時間は変わりません。

原因は、kernel 7.0 で入った commit `f597664454bd` です。件名は `bpf: bpf_scc_visit instance and backedges accumulation for bpf_loop()` で、v7.0 で初めて入り、6.19 には入っていません。
これは安全性の修正で、`Fixes:` に 96c6aa4c63af と c9e31900b54c を挙げています。

それまでの verifier は、bpf_loop の callback 内で作った checkpoint の precision 情報が不完全で、安全でないプログラムを受け入れることがありました。
7.0 からは callback をループとして扱い、状態グラフの戻り辺に沿って precision を伝えます。

kunai の option walk は bpf_loop の callback で、cursor を ctx に書き戻しながら反復します。
書き戻す cursor の値域や、他の register との定数差の関係は、option の種類と反復ごとに異なります。
7.0 からは cursor の slot に precision が付くので、verifier はこの違いを厳密に比較し、状態を合流させなくなりました。
verifier のログでは、cursor の slot に対する `mark_precise` が、P2 で 128 回から 1004 回に増えていました。

6.18 の速さは precision の伝播が不完全だったことの副産物なので、戻すべき基準ではありません。

## verifier の処理量を測る

filter ごとに、verifier が処理した命令数 (processed) と、同時に保持した状態の数の最大値 (peak_states) を比較しました。
検証時間は kernel のビルドごとの差が大きく、比較用の filter でも 7.1 と 7.2 だけが 3 倍ほど遅かったので、kernel をまたぐ比較には使いません。

計測した filter は `pkg/kunai/dsltest/verifier_stats_test.go` の `verifierProbes` にあります。
主なものは次のとおりです。

- S1 は `eth/ipv4/tcp where ipv4.options.valid and (tcp.options.valid and ((tcp.options.MSS.value == 1460) and (tcp.options.WS.shift == 7)))` で、IPv4 と TCP の両方の option を walk します。
- S4 は `eth/ipv4/tcp[mss.value == 1460, ws.shift == 7] where tcp.dport == 80` で、[複数の TCP option を読むフィルタの accumulator](../dsl-multi-option-accumulator.md) を使います。
- P2 は `eth/ipv4/tcp where tcp.options.valid` で、TCP option の walk だけを含みます。
- C1 は `eth/ipv6{1,5}/tcp`、C2 は `eth/vlan?/ipv6/tcp where ipv6.exts[ipv6.hop_limit].next_header == 6`、C3 は `eth/(ipv4|ipv6)/tcp` で、TCP option を読まない比較用の filter です。
- 残りは、S2 の `eth/ipv4/tcp[options.valid] where (tcp.options.MSS.value == 1460) and (tcp.options.WS.shift == 7)`、S3 の `eth/ipv4/tcp[options.valid, mss.value == 1460, ws.shift == 7]`、S5 の `eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp) where tcp.options.valid`、S6 の `eth/vlan?/ipv4/tcp where all((tcp.options.SACK.blocks.right == 200) or (vlan.tci == 5))`、P1 の `eth/ipv4/tcp[mss.value == 1460]`、P3 の `eth/ipv4/tcp where ipv4.options.valid` です。

mask を入れる前の processed は次のとおりで、7.1、7.2、7.3-rc4 は同じ値でした。

| filter | 6.12 | 6.15 | 6.18 | 7.0 | 7.1 以降 |
|---|---|---|---|---|---|
| S1 | 14202 | 14189 | 14141 | 55841 | 23520 |
| S4 | 6880 | 6864 | 6825 | 27693 | 11212 |
| P2 | 3825 | 3847 | 3819 | 6777 | 5252 |
| C1 | 14046 | 14041 | 12350 | 12915 | 12350 |
| C2 | 9335 | 9312 | 7424 | 7892 | 7424 |
| C3 | 1701 | 1738 | 1428 | 1458 | 1394 |

S1 の peak_states は、6.18 では 409 でしたが、7.0 で 6063、7.1 以降で 2257 になりました。
比較用の C1 から C3 は、6.18 と 7.0 以降の間ではほとんど変わりません。

## cursor の複製を mask すると決める

callback が cursor を ctx に書き戻す前に、cursor の複製に `0x3ff` を AND し、その複製を書きます。
helper は `pkg/kunai/codegen/bpfloop.go` の `storeCallbackCursor` で、cursor を書き戻す 6 か所すべてがこれを使います。

書き戻す直前の cursor が、どの場所でも ScratchBufSize (512) 以下であることは確認済みです。
512 以下の値に `0x3ff` を AND しても値は変わらないので、実行時の動作は変わりません。
verifier から見ると、AND の結果には register の id、定数差の関係、下限がありません。
そのため、option の種類や反復が異なっても、書き戻した slot は同じ形になり、状態が合流します。
`0x1ff` は使えません。
パケットが scratch をちょうど埋めると cursor は正当に 512 になり、`0x1ff` ではそれが 0 に巻き戻るからです。

mask は R3 そのものにはかけず、R0 に取った複製にかけます。
書き戻した後に cursor の下限を読む命令が続く場所があるからです。
たとえば、IPv6 拡張ヘッダーの walk では書き戻しの直後に最小長のチェックがあります。chain の callback では直後に cursor の下限をチェックしてから負のオフセットを折り込みます。
R3 を直接 mask すると、それまで静的に成立しなかった分岐が生きた分岐になり、反復ごとに状態が 1 つ増えます。

6 か所すべてで R3 そのものを mask する形では、7.1 以降で C2 が 7424 から 8364 に、C3 が 1394 から 1800 に増えました。
6.18 でも同じく 8364 と 1800 になり、mask の前は 7424 と 1428 でした。
6 か所とも、書き戻した後の R0 は、読まれる前に必ず書き換えられます。

mask を入れた後の processed は次のとおりです。

| filter | 6.12 | 6.15 | 6.18 | 7.0 | 7.1 以降 |
|---|---|---|---|---|---|
| S1 | 14202 → 9066 | 14189 → 9089 | 14141 → 9051 | 55841 → 27916 | 23520 → 11928 |
| S4 | 6880 → 4294 | 6864 → 4294 | 6825 → 4303 | 27693 → 13705 | 11212 → 5554 |
| P2 | 3825 → 2543 | 3847 → 2557 | 3819 → 2537 | 6777 → 3177 | 5252 → 2620 |
| C1 | 14046 → 9872 | 14041 → 9867 | 12350 → 8383 | 12915 → 8483 | 12350 → 8323 |
| C2 | 9335 → 9175 | 9312 → 9152 | 7424 → 7540 | 7892 → 7832 | 7424 → 7608 |
| C3 | 1701 → 2139 | 1738 → 2194 | 1428 → 1794 | 1458 → 1814 | 1394 → 1794 |

TCP option の filter は、7.0 でほぼ半分になり、7.1 以降は 6.18 の元の値より小さくなりました。
S1 の peak_states は、7.0 で 6063 から 3290 に、7.1 以降で 2257 から 1286 に減りました。

6.1 と 6.6 は commit f597664454bd を持たないので、ほとんど変わりません。増える filter でも 3.5% 以内に収まり、6.6 では S2 が 7599 から 3085 に減りました。
spec vector は、CI の matrix にある 9 つの kernel すべてで通りました。6.1、6.6、6.12、6.15、6.18、7.0、7.1、7.2、7.3-rc4 の 9 つです。

## 代償と別の形を比べる

C3 は 6.12 以降で 356〜456 命令、率にして 24〜29% 増えます。
この増加は、IPv6 拡張ヘッダーの walk に入れた mask によるもので、R3 を残す複製の形でも変わりませんでした。
この mask を外すと、C1 の約 30〜34% の減少も消えます。
C3 はもともと軽い filter で、増えた量は C1 で減った量の 1 割ほどなので、受け入れました。

6 か所のうち 3 か所では書き戻しの前に R3 そのものを mask し、残りの 3 か所では mask した複製を書く形もありますが、採りませんでした。
この形にすると、6.12〜6.18 と 7.1 以降で、option の filter である S1〜S6 と P1〜P3 の processed が、複製の形より 0.3〜1.5% 少なくなりました。
C1〜C3 は複製の形と同じでした。
増加を測ったのは、6 か所すべてで R3 そのものを mask する形の C2 です。
書き戻しの後に R3 を何が読むかを場所ごとに論じずに済むよう、6 か所すべてを複製の形にしました。

## 測り直す

`TestVerifierStats` は root で実行すると、filter ごとに 1 行の `VSTAT` を出力し、最後に `verifierBaseline` の 1 行と同じ形式の `VSTAT-BASELINE` を出力します。
手元の kernel では、次のコマンドで実行します。

```sh
sudo go test -count=1 -v -run TestVerifierStats ./pkg/kunai/dsltest
```

`scripts/test/privileged.py --kernel` は、`KUNAI_VERIFIER_STRICT=1` を付けて実行します。
このとき、processed が `verifierBaseline` の値の 1.5 倍を超えた filter と、基準値のない kernel や filter は失敗になります。
kernel のキーはリリースの先頭 2 つの数字なので、7.3-rc4 と 7.3 は同じ行を使います。
上のコマンドのように `KUNAI_VERIFIER_STRICT=1` を付けない場合は、基準値と比較した結果をログに出力するだけで、失敗にはしません。

codegen の変更で processed が意図どおりに変わったときは、CI のログか、アーティファクト `verifier-matrix-kernel-*` の `verifier_stats_kernel_*.log` から `VSTAT-BASELINE` の行を集め、`verifierBaseline` の該当する行を置き換えます。
kernel をまたいで比較するのは、processed と状態の数だけにします。

## 6.x の kernel での変化を追う

6.1 から 6.12 の間でも、TCP option の filter の processed は段階的に増えています。
ghcr.io/cilium/ci-kernels の中間のイメージで `TestVerifierStats` を動かした結果は次のとおりで、mask を入れた後の値です。
括弧の中はイメージの実際のリリースで、タグの多くは stable のポイントリリースを指します。

| filter | 6.1 | 6.6 (6.6.155) | 6.7 (6.7.4) | 6.8-rc4 | 6.8 (6.8.10) | 6.9 (6.9.0) | 6.10 (6.10.13) | 6.11 (6.11.1) | 6.12 (6.12.107) |
|---|---|---|---|---|---|---|---|---|---|
| S1 | 2563 | 6621 | 3867 | 3864 | 6620 | 6212 | 9066 | 9102 | 9066 |
| P1 | 1540 | 3316 | 2019 | 2018 | 3315 | 4063 | 6834 | 6887 | 7002 |
| P2 | 997 | 1544 | 1125 | 1124 | 1543 | 1543 | 2543 | 2563 | 2543 |
| P3 | 962 | 1634 | 1262 | 1261 | 1633 | 1562 | 1543 | 1543 | 1543 |
| C1 | 11112 | 18177 | 16952 | 16951 | 18176 | 19439 | 19439 | 9872 | 9872 |

### 6.8 と 6.10 での増加を追う

6.8-rc4 から 6.8 で TCP option の filter が 1.4 倍から 1.7 倍になりました。原因は、commit `e9a8e5a587ca` の `bpf: check bpf_func_state->callback_depth when pruning states` だと考えています。
6.8-rc4 と 6.8 の差、6.7.4 と 6.6.155 の差がどちらもこの commit の有無と一致するからです。

この commit は bpf_loop の callback の状態を、残りの反復数が異なる状態と合流させていた安全性の不具合を修正します。
バックポートは 6.6.22 と 6.7.10 で入ったので、6.6.155 の値は 6.8 とほぼ同じになり、それより前の 6.7.4 は低くなっています。
安全性の修正なので、この増加は受け入れます。

6.9 から 6.10 では、TCP option の filter だけがさらに 1.5 倍から 1.7 倍になりました。IPv4 option の P3 と比較用の C1 は変わりませんでした。
v6.10 で callback が実行する命令の追跡を変えた commit のうち、仕組みが合う候補は `138cc42c05d1` の `bpf/verifier: improve XOR and OR range computation` です。

この commit からは定数でない register との XOR の結果は unknown にならず、tnum から値域を計算します。
callback の先頭では cursor を 1 バイトの salt と 2 回 XOR して値域の履歴を消していますが、salt が 1 バイトなので 8 ビット目以上の知識が残ります。

そこで salt を 8 バイトにし、境界チェックも 8 バイトにして測りました。
P2 は 6.12 で 2543 から 1572 に戻り、6.9 とほぼ同じ値になりました。
option を 1 種類だけ読む P1 と S6 は 6.12 では約 1.7 倍に増え、6.15 以降では減りました。
複数の option を読む S1 から S5 は 6.12 から 6.18 で約 1.6 倍、7.1 以降で約 1.5 倍に増えました。
7.0 だけは、S1 が 27916 から 23705 に減りました。

増える filter のほうが減る filter より重いので、この変更は採りませんでした。
bisect はしていないので、138cc42c05d1 が原因だとは確定していません。

### 6.11 での減少と中間 kernel の測り方を知る

6.10 から 6.11 で C1 が約半分になりました。
linked register の定数差を追う `98d7ca374ba4` の `bpf: Track delta between "linked" registers` によると考えていますが、確認してはいません。

中間の kernel を CI で計測するには、bpf_load_test のマトリクスにタグを追加し、`privileged.py` の代わりに `KUNAI_VERIFIER_STRICT` を付けずに次のコマンドを実行します。

```sh
vimto -sudo -kernel :TAG -- go test -count=1 -v -run TestVerifierStats ./pkg/kunai/dsltest
```

`privileged.py --kernel` は既知の kernel しか受け付けず、基準値のない kernel を失敗にするからです。

## 未解決の点を挙げる

7.1 で一部が戻った理由は特定していません。
v7.1 に入っていて v7.0 に入っていない commit のうち、仕組みが一致する候補は次のとおりです。
いずれも含まれていることは確認しましたが、bisect はしていません。

- 2cb27158adb3 は dead な stack slot を poison します。
- 7ca5f68cda07 と be23266b4a08 は stack の liveness を 4 バイト単位で追跡します。
- 6762e3a0bce5 は (callsite, depth) ごとに func_instances を持ちます。
- f1606dd0ac49 と b254c6d816e5 は静的に死んだ分岐を pruning します。

2026-10-08 に、bpf_loop の callback の pruning リグレッションを修正するパッチがアップストリームに投稿されました。
件名は `bpf: Fix state pruning regression in bpf_loop() callbacks` で、kernel-patches/bpf の #14273、patchwork の series 1181930 にあります。
このパッチは f597664454bd を Fixes に持ち、`clean_live_states()` で読み込みの印が揃っていない状態を飛ばす処理を外します。
パッチの説明によると、SCC の戻り辺を待つ callback の状態で死んだ stack slot が掃除されず、pruning が効かなくなる不具合を修正します。

Fixes の f597664454bd は 7.0 で入った commit なので、6.x の増加とは関係しません。
2026-10-16 の時点では torvalds/linux に入っていません。
このパッチが入った kernel では、mask の効果を測り直します。
