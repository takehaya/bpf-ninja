# 取りこぼしを減らして性能を調整する

<div class="guide-body">

<a id="取りこぼしを減らし-throughput-を調整する"></a>入力が一時的に集中する場合と、読み出しが追いつかない状態が続く場合では、効く設定が違います。
図[-@fig:tuning-load]のように、集中したあとに未読量が減るなら、リングを大きくすると取りこぼしを減らせます。
入力が読み出しを上回り続けると、容量を増やしても満杯になる時刻が遅くなるだけです。

![軽い負荷、一時的な集中、継続的な過負荷でリングの未読量がどう変わるかを示す模式図。破線はリングの容量](../figures/svg/tuning-load-ja.svg){#fig:tuning-load width=140mm}

`capture status` は終了時の集計です。
これだけでは、図のどの波形だったかは分かりません。
負荷のかけ方と出力先をそろえて基準値を測り、設定は 1 回に 1 つずつ変えます。

## 最初に測る

`capture status` のどのカウンターが増えたかを調べます。
各 field の意味は [キャプチャの完了と損失の指標](capture-lifecycle.md) にあります。

| 増えた項目 | 分かること | 最初に試す設定 |
|---|---|---|
| `ringbuf_reserve_fail` | ring に空きがなく、kernel 側で record を置けませんでした | `--ringbuf-size`、`--snaplen`、reader の設定 |
| `hold_` で始まる field | gated capture の取り置きや入れ子の深さの管理で問題が起きました | [取り置きと取りこぼしを知る](cli/gated-capture.md#取り置きと取りこぼしを知る) |
| `persistence_unconfirmed` | 読み出した record の保存を確認できませんでした | stderr のエラー出力、出力先の storage、`--raw-dump` |
| `affinity_failures` | reader を CPU に固定できませんでした | `--rx-cores` と、許可された CPU の集合 |

集計は filter で落ちた packet を数えず、NIC での drop も含みません。
NIC の統計と、対象プログラムが処理した packet 数も合わせて記録してください。
entry と exit の observer は対象のプログラムを変えませんが、packet ごとに CPU を使います。
bpf-ninja を付けていないときの対象の throughput も測っておきます。

## 診断用の flag で原因を分ける

`ringbuf_reserve_fail` が増えたら、まず同じ負荷で出力を止めて比較します。
`--null-output` で失敗が減れば、保存処理や出力先を調べます。
減らなければ、reader の配置やパケットごとの保存長を見直します。

### `--null-output` で出力の負担を外す

`--null-output` は ring から読んだ record を数えるだけで、pcap-ng を書きません。
読んだ record は `capture status` の `null_discard` に入ります。
`-w` で書き出した場合と比べると、writer と storage の負荷が分かります。
filter と reader の処理は残ります。
`--split-by-tag` と `--max-bytes` とは併用できません。

### `--cpuprofile` で bpf-ninja の CPU を調べる

`--cpuprofile FILE` は capture の開始から終了までの bpf-ninja の Go の CPU profile を FILE に書きます。
`go tool pprof` で、reader、整形、writer のどこに CPU を使っているかを調べられます。
kernel 内の probe と対象プログラムの CPU は含みません。

### `--latency-sample-period` で読み出しの遅れを測る

`--latency-sample-period N` は shard ごとに N 個に 1 個の record について、probe が record に付けた時刻から reader が読んだ時刻までの遅れを記録します。
測るのは `--raw-dump` と `--fast-reader` を一緒に指定したときだけです。
ほかの組み合わせでは標本は報告されません。

終了時に stderr に `latency-sample n=... (ns): p50=... p90=... p99=... p99.9=... p99.99=... max=...` の 1 行を出します。
`--latency-sample-output FILE` を付けると、すべての標本を 1 行に 1 つずつ ns の整数で FILE にも書きます。
標本が 1 つもないときは `latency-sample: no samples collected` と出ます。

## 設定ごとの効果と代償を知る

### 保存する長さと ring の大きさを変える

- `--snaplen N` は packet ごとに保存する長さを N byte に固定します (`0..65535`、gated capture では per-CPU hold map 側の上限が先に効く場合があります)。0 のときは DSL の `capture` 句の長さを使い、それもなければ 1500 byte です。短くすると、packet のコピー量と ring の占有量が減ります。後段の解析に必要な header と payload が残る長さにしてください。
- `--ringbuf-size N` は ring 全体の容量を 1 から 2048 までの 2 の累乗の MiB で指定し、既定は 64 です。shard に分ける mode では possible CPU ごとに均等に割り当て、各 shard は最低 64 KiB で 2 の累乗に切り下げます。大きくすると瞬間的な burst を受け止められますが、reader が平均して追いつかない状態は解消しません。容量の分だけ kernel の memory を使います。

### reader を速くする

- `--fast-reader` は cilium/ebpf の record 単位の API の代わりに、mmap と atomic を使って batch で読む reader を使います。pcap-ng と `--raw-dump` のどちらでも使えます。
- `--no-wakeup` はすべての submit に `BPF_RB_NO_WAKEUP` を付け、kernel が reader を起こさないようにします。既定では、未読量が ring 容量の 1/4 の倍数をまたぐときだけ起こし、それ以外は最大 50 ms 待ちます。この指定では各 shard が 1 ms ごとに起きて読むため、一致が少ないと reader の CPU が増えます。`--fast-reader` が必要です。
- `--busy-poll` は、reader が `epoll_wait` で待たずに読み続けるようにします。shard ごとに 1 つの core を使い切ります。`--fast-reader` が必要です。すでに回り続けている reader を kernel が起こさないよう、`--no-wakeup` と組み合わせて使います。
- `--no-cpu-affinity` は shard N の reader を CPU N に固定する既定の動作を止めます。既定の固定は、BPF の producer が書いた直後の cache line をその CPU で読むためのものです。`--rx-cores` による配置も止めます。固定の効果を比べるときに使います。

### XDP と reader で CPU を分ける

<a id="reader-に専用の-core-を与える"></a>XDP と reader が同じ CPU を取り合うときは、別々の CPU に割り当てます。
図[-@fig:tuning-split-core]では、4 つの論理 CPU のうち CPU 0 と 1 で XDP が動いています。
左は既定の配置、右は `--fast-reader --rx-cores 2` を指定した配置です。

![XDP と CPU を共有する配置（左）と、reader 0 と 1 を CPU 2 と 3 に移した配置（右）](../figures/svg/tuning-split-core.svg){#fig:tuning-split-core width=140mm}

藍色の小さなマスはリングに残っているレコードです。
CPU 0 のリングを読む reader 0 は、左では CPU 0、右では CPU 2 で動きます。
右では reader 0 と 2 が CPU 2 を、reader 1 と 3 が CPU 3 を使います。
どちらの配置でも 4 つのシャードをすべて読みます。

`--rx-cores N` の N は reader を配置できる CPU ID の下限です。
`--fast-reader` と併用します。
bpf-ninja は許可された CPU のうち ID が N 以上のものに reader を順番に割り当て、最後まで行くと先頭に戻ります。
NIC の受信先や XDP の実行先は別に設定します。
XDP が `cpumap` でパケットを振り分ける場合は、振り分け先から reader 用の CPU を外します。

[ADR 0002](adr/0002-split-core-capture-optimal-width.md) では、64 論理 CPU のホストで XDP の実行先を CPU `0..N-1` に、RSS を N 個のキューに絞りました。
`--rx-cores N --busy-poll --no-wakeup` を使うと、シャード `0..N-1` の reader は CPU `N..2N-1` で動きます。
この測定では N=16 のときに最も多く取得でき、分離しない場合より約 19% 多くなりました。

CPU を共有したまま `--busy-poll` を使った測定では、reader が全 CPU を占有し、取得量は 1.30 Mpps から 0.70 Mpps に落ちました。
一方、XDP に割り当てる CPU を減らすと転送能力も下がります。
N を決めるときは、XDP が総流量を処理できるかも確認してください。

### 出力の経路を軽くする

- `--raw-dump` は ring の record をそのまま CPU ごとの `.raw` file に書き、pcap-ng への整形を後の `bpf-ninja convert` に回します。手順は [保存した出力の変換と結合](examples/offline-output.md) にあります。reader か対象のプログラムが律速のときは、効果が小さくなります。
- `--in-memory-buffer N` は `--raw-dump` の shard ごとに起動時に N MiB の memory を確保し、終了時までためることで capture 中の `write(2)` と page fault を避けます。buffer が一杯になると 1 回 disk へ書き出して空にして続け、遅くなるのはそのときだけです。使う memory は N MiB に shard 数を掛けた値です。`--raw-dump` が必要です。

### probe の読み方を変える

- `--observer-prefetch` は、entry と exit の filter が packet を読む範囲を、式が必要とする長さではなく常に先頭 512 byte にします。filter の評価に使う CPU は増えます。その代わり、packet の先頭 512 byte を CPU の cache に読み込みます。
- `--legacy-timestamp` は pcap-ng の各 packet の時刻を、probe が `bpf_ktime_get_ns()` で付けた時刻ではなく、reader が record を読んだときの userspace の時刻にします。時刻は読み出しの遅れの分だけずれます。`--raw-dump` の file には影響しません。

### Go の runtime の設定を戻す

bpf-ninja は起動時に、環境変数 `GODEBUG` に `asyncpreemptoff=1` を加えて自分自身を実行し直します。
reader の goroutine が止まらずに回り続けると、Go が goroutine を切り替えるための SIGURG の処理に CPU を取られるためです。
`GODEBUG` にすでに `asyncpreemptoff=1` が含まれているときは、実行し直しません。
`--no-async-preempt-off` を付けると、この実行し直しを行わず、Go の既定の動作のままにします。
`asyncpreemptoff=1` を付けて実行し直す既定の動作と違いを比べるときに使います。

### ベンチマーク専用の設定を使う

`--bench-drop` は `--mode xdp` でのみ使え、一致の有無にかかわらず、すべての packet に `XDP_DROP` を返します。
ほかの mode では、bpf-ninja はこの flag を無視します。
既定の `XDP_PASS` では kernel が packet ごとに skb を作るので、その処理を外して capture だけの上限を測れます。
packet はすべて破棄されるため、本番通信のないベンチマーク専用環境でだけ使ってください。

## 関連する資料を読む

- [キャプチャデータパス](capture-datapath.md) は ring、reader、writer の実装を説明します。
- [ADR 0001](adr/0001-fast-reader-zero-copy-flush.md) は fast reader の flush からコピーをなくす案を測って採用しなかった記録です。
- [CLI コマンドとフラグの一覧](cli/generated/commands.md) にすべての flag の既定値があります。

</div>
