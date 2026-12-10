# 入口と出口の両方に一致した packet を取る

`--mode entry` と `--mode exit` を両方指定すると、同じプログラムの入口と出口に同時に attach します。
両方の条件に一致した packet だけが出力されます。
この動作を gated capture と呼びます。
decap した後に捨てた packet のように、入口の姿と出口の判定を組にして確かめたいときに使います。
観測点と target の選び方は [Capture の観測点と対象を選ぶ](capture.md) を参照してください。

## 最小の例を試す

```bash
# decap 後に捨てられた packet を、decap 前と decap 後の両方の姿で取る
sudo bpf-ninja -i eth0 \
  --mode entry "eth/ipv4/udp[dport==6081]" \
  --mode exit  "eth/ipv4/tcp where action == XDP_DROP" \
  -w both.pcapng

# 同じ条件で decap 前の姿だけを取る
sudo bpf-ninja -i eth0 --mode entry "eth/ipv4/udp[dport==6081]" \
  --mode exit "eth where action == XDP_DROP" --emit entry
```

## 式を書く

入口と出口の式は、それぞれの時点の packet に合わせて書きます。

- 各 `--mode` の後ろに、引用符で囲んだ式を 1 つずつ指定します。
  式を 1 つも指定しない場合、両方とも無条件になります。
  式の数が `--mode` の数と一致しないとエラーになります。
- `--mode` が 1 つのときは、位置引数を空白でつないだものが式になります。
- 入口の式は、プログラムが受け取った時点の packet に対して評価されます。
- 出口の式は、プログラムの処理が終わった後の packet と判定 (`where action == ...`) に対して評価されます。
  decap や書き換えが行われた後の layout に合わせて記述してください。
  上の例ではプログラムが outer の Ethernet、IPv4、UDP と、その後ろの tunnel header をまとめて剥がすため、出口では inner の Ethernet が先頭になります。

## 出す record を選ぶ

`--emit` で、両方に一致した packet のどの姿を出力するかを選びます。

| 値 | 出す record |
|---|---|
| `both` (既定) | 入口と出口の姿を 1 組で出します。入口の record は出口の判定が出てから書き込まれるため、同じ id と同じ判定が付きます |
| `entry` | 入口の姿だけを出します |
| `exit` | 出口の姿だけを出します。入口では印だけを残すため、最も負荷が軽くなります |

- `--emit` は `--mode` を 2 つ指定したときだけ使用できます。
- `-c` は出力される record の数で数えます。`--emit both` では 1 packet が 2 record になるため、`-c 10` は 5 組分です。

## 使えない組み合わせを確かめる

次の組み合わせと環境では、gated capture を使えないか、警告が出ます。

- 対象にできるのは 1 つの関数だけです。`--func` の複数指定や複数のプログラムとは組み合わせられません。
- `--mode xdp`、`--split-by-tag`、`--arg-echo`、`--record`、`--dump-asm` とは併用できません。
- 同じ `--mode` を 2 回指定することはできません。
- PREEMPT_RT の kernel では起動時に警告が出ます。ペアの記録が欠落することがあります。
- 入口の式を空にすると、すべての packet を一時保存するため警告が出ます。`--emit exit` では警告は出ません。
- tail call を使うプログラム (Cilium や Katran の inline decap など) では、7.0 以上 7.2.5 以下の kernel が 2 本目の attach を拒否します。
  attach の失敗後に trampoline が壊れて machine が panic することがあるため、bpf-ninja は attach を試みずに説明を出して停止します。この問題は CVE-2026-92485 で、7.2.6 と 7.3-rc1 で修正されています。
  kernel のバージョンを読み取れないときも同様に停止します。
  該当する kernel では `--mode` を 1 つずつ使うか、修正済みの kernel を使ってください。

## 取り置きと取りこぼしを知る

入口での姿は、出口の判定が出るまで kernel の中で保持されます。
保持できなかった実行は計数され、capture の状態に表れます。

- 入口での packet の姿は、出口の判定が出るまで CPU ごとの一時領域 (hold) に保持されます。
  出口で両方の条件がそろったときだけ ring に出力されます。
  `--emit exit` 以外では、入口の条件に一致した packet ごとにこのコピーが発生します。
- 対象プログラムが `bpf_clone_redirect` などで同じ関数に入り直しても、入れ子の深さごとに別の領域を使います。
  外側と内側の実行は、それぞれ組にして出力されます。
- 一時領域は CPU ごとに 10 段あり、kernel が許容する送信の入れ子上限を満たしています。
  `bpf_clone_redirect` による入り直しは送信を通り、kernel は外側の実行の下に 9 段までの入れ子しか許さないため、10 段ですべてを保持できます。
  それより深い実行は保持されず、`hold_depth_overflow` に計上されます。
- 別の attach が trampoline を書き換えて probe が飛ばされると、`hold_overwrite` または `hold_unpaired` に計上されます。
  深さの数え方がずれた場合は、次の実行で数え直して `hold_depth_resync` に計上します。
- これらが発生すると、終了時の `capture status` は `incomplete` になります。誤った組み合わせの record が出力されることはありません。
- ring が詰まると、入口の record だけが書き込まれ、出口の record を確保できないことがあります。
  対応する組がない入口の record は取りこぼしとして扱い、判定の証拠には使わないでください。
- kernel 内部では、保持した内容が同じ実行のものかを hook の packet identity で確認します。
  XDP では `xdp_buff->data_hard_start`、tc と cgroup-skb では `sk_buff` のアドレス、netfilter では `bpf_nf_ctx->skb` を使います。
  この値が kernel の外に出ることはありません。

計数の意味は [キャプチャの完了と損失の指標](../capture-lifecycle.md) を参照してください。

## 出力の形式を確かめる

入口と出口の record を対応づけるには、`epb_packetid` が残る出力を使います。

- pcap-ng の interface は、exit mode と同じ判定ごとの interface (`xdp:DROP`、`xdp:PASS` など) に、入口の record 用の `<hook>:entry` (`xdp:entry` や `tc:entry` など) を加えたものです。
- 標準出力への stream と、CPU ごとの shard (`-w path.pcap` の `path.pcap.cpuN`) では、各 record に `epb_packetid` option が付きます。
  値は `cpu << 48 | seq` です。`cpu` は CPU 番号で、`seq` はその CPU で入口の条件に一致した packet の通し番号です。同じ実行の入口と出口の record には同じ値が入ります。
  kernel のアドレスは含まれません。
- raw-dump (`--raw-dump`) の record metadata は 32 byte で、offset 20 に packet id、offset 28 に元のパケット長が入ります。
  raw-dump の形式と変換は [保存済み出力を変換する](../examples/offline-output.md) を参照してください。
  metadata のすべての field は [RawSample の layout を読む](../capture-datapath.md#rawsample-の-layout-を読む) にあります。
- 停止時に合算した `path.pcap`、`merge` した pcap-ng、`convert` で raw-dump から作成した pcap-ng には `epb_packetid` は入りません。
  入口と出口の対応づけが必要なときは、標準出力への stream、CPU ごとの shard、raw-dump のいずれかを使ってください。

実装の詳細は [入口と出口の両方で判定する](../capture-datapath.md#入口と出口の両方で判定する) にあります。
