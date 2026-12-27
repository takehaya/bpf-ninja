# 出力の分割、結合とサイズ制限

<a id="出力とキャプチャの完了"></a>`-w` で pcap-ng の保存先を指定します。
取得中は CPU ごとの shard に書き込み、停止後に 1 つのファイルへ合算します。
`--split-by-tag` では tag ごとのファイルに分け、`--finalize-on-del` ではファイルの出現によって tag ごとの完了を知らせます。
前回のファイルと取り違えないよう、実行ごとに新しい出力ディレクトリを使ってください。

## 停止後に確認する

1. Ctrl-C か SIGTERM で停止を要求し、プロセスの終了を待ちます。
2. 終了コード、`capture status`、loss counters を確認します。
3. 最終的な pcap が読めるか確認します。

`complete` は、対象の drain と出力が完了したことを表します。
すべての wire packet を取得できたことや、fsync による耐久性を保証するものではありません。
損失の指標が出ているときは、終了コードだけで成功と判断しないでください。
この仕様の詳細は [capture lifecycle](../capture-lifecycle.md) にあります。
停止から pcap の検査までの手順は [netns での自動検証](../examples/netns-capture.md) で試せます。

## CPU ごとの shard と合算ファイル

ringbuf は CPU ごとの shard に分かれており、user space でも shard ごとに 1 つのファイルへ書き出します。
各 shard が自分のファイルに書くため、書き込みの間で lock を共有しません。
`-w path.pcap` の出力は次のようになります。

```
path.pcap         ← 全 shard を時刻順に合算した pcap-ng (そのまま使う)
path.pcap.cpu0    ← CPU 0 が受けた packet (残る)
path.pcap.cpu1    ← CPU 1 が受けた packet (残る)
...
path.pcap.cpuN    ← N は /sys/devices/system/cpu/possible の最大 CPU 番号
```

- 停止 (Ctrl-C か `-c`) すると、全 shard を時刻順に合算して `path.pcap` に書き出します。
- 合算中は `merging N shard(s) into path.pcap ...`、完了すると `merged into path.pcap (per-CPU .cpuN kept)` と表示します。
- `.cpuN` ファイルはそのまま残るため、個別に読んだり `mergecap` で手動合算したりできます。

```bash
# 全 CPU 分を時刻順に読む
tcpdump -r path.pcap

# CPU 12 が受けた分だけ読む
tcpdump -r path.pcap.cpu12

# 自分で合算する (path.pcap と同じ内容)
mergecap -w merged.pcap path.pcap.cpu*
```

`-w` を指定しない場合、全 CPU の出力を 1 本の pcap-ng ストリームにまとめて stdout へ流します。
`sudo bpf-ninja ... | tcpdump -r -` で全 CPU 分を確認できます。
stdout は対話的な確認向けです。高 rate の環境では `-w` を使ってください。

## ファイルに残る capture の情報

bpf-ninja が capture で書く pcap-ng には、section header にコメントが入ります。
Wireshark では Statistics > Capture File Properties に表示され、`capinfos` でも読めます。

```
bpf-ninja capture
clock=monotonic wall_offset_ns=1798324662360022550
program id=42 hook=xdp name=xdp_entry func=xdp_entry
```

- `clock` は、パケットの時刻に使った時計です。

  | 値 | 意味 |
  |---|---|
  | `monotonic` | `bpf_ktime_get_ns` (`CLOCK_MONOTONIC`) に `wall_offset_ns` を足した時刻です。既定です |
  | `reader` | ユーザー空間が record を読んだときの wall clock です (`--legacy-timestamp`) |
  | `rx-hwts` | `--rx-hwts` で NIC の受信時刻を使います。受信時刻が取れないパケットには、時差を加えずに `bpf_ktime_get_ns` の値を使うため、1 つのファイルに両方の時刻が混在することがあります |

- `wall_offset_ns` は、wall clock と `CLOCK_MONOTONIC` の差で、開始時に 1 回だけ測ります。時刻からこの値を引くと、カーネルの時刻に正確に戻せます。同じ `CLOCK_MONOTONIC` を使う別のツールの記録と、1 つの順序に並べるときに使います。
- `program` の行は、開始時に attach した関数ごとに 1 行です。プログラムの ID、hook、プログラムの entry 関数、観測した関数を書きます。[`--record`](../inject-hook-capture.md) の capture では、pcap-ng のインターフェースの説明（`if_description`）にある番号も `site_id` として書きます。
- tail call や freplace の先として、capture の途中で attach したプログラムは載りません。`--mode xdp` は観測するプログラムがないので、`program` の行がありません。
- 一覧が pcap-ng の option に収まらないときは、省いたプログラムの数を `programs_omitted` に書きます。

合算したファイルにコメントが入るのは、各入力ファイルの section が 1 つで、すべてに同じ capture のコメントがあるときだけです。
`convert` はコメントを書きません。raw ファイルの offset は、ファイル名の `W<offset>` とヘッダにあります。

## パケットの buffer を識別する (`--record-ident`)

`--record-ident` を付けると、各パケットのコメントに、パケットの buffer のカーネルアドレスが入ります。
[Retis](https://github.com/retis-org/retis) のように、同じアドレスを記録する別のツールの記録と対応づけるときに使います。

| hook の種類 | コメント |
|---|---|
| `xdp` | `data_hard_start=0x...`。パケットの buffer の先頭です |
| `tc`、`cgroup-skb`、`netfilter`、`lwt`、`sk-reuseport`、`socket-filter`、`sk-skb` | `skb=0x... head=0x...`。`sk_buff` のアドレスと、その `skb->head` です |

- 値はカーネルの生のアドレスです。カーネルのアドレスのランダム化を破る手がかりになるので、既定では書きません。この値が入ったファイルは公開しないでください。
- カーネルは同じ buffer を後続のパケットに使い回します。アドレスだけでなく、時刻も合わせて対応づけてください。
- ドライバが XDP のパケットをコピーせずに `sk_buff` にした場合、`data_hard_start` は `skb->head` と同じ値になります。ドライバがコピーした場合は一致しません。
- `--mode xdp`、`--raw-dump`、`--arg-echo`、`--dump-asm`、および flow-dissector、sock-ops、sk-msg の target とは併用できません。

## raw-dump と `convert`

- `--raw-dump -w session` は `session.W<offset>.cpu<N>.raw` を出力します。自動では合算しません。
- 停止後に `bpf-ninja convert -r 'session.W*.cpu*.raw' -o session.pcapng` を実行して pcap-ng に変換します。
- `-r` と `--read` は同じ flag で、入力の `.raw` ファイルか glob の pattern を受け取ります。flag を繰り返して複数指定でき、同じファイルは 1 回だけ読みます。一致するファイルのない pattern は、そのままファイルパスとして開きます。この flag は必須です。
- `-o` と `--output` は出力する pcap-ng の path です。省略すると stdout に出力します。
- `convert` は入力のファイルを 1 つずつ順に書き出します。複数の CPU のファイルを渡すと、出力の packet は CPU ごとにまとまり、全体では時刻順に並びません。
- `convert` に渡せるのは `.raw` ファイルだけです。`.cpuN` の pcap-ng shard は入力にできません。

変換と残った shard の回収手順は [オフライン出力処理](../examples/offline-output.md) にあります。

## tag ごとに pcap を分ける (`--split-by-tag`)

set の value (tag) を使い、一致した packet を tag ごとのファイルに振り分けます。
`-w out.pcap` に `--split-by-tag` を追加すると、tag=1 の packet は `out.1.pcap` に、tag=2 は `out.2.pcap` に出力されます。
ファイル名の拡張子の手前に tag が入ります。

以下は GTP-U の TEID ごとに tag を分ける例です。

```bash
PIN=/sys/fs/bpf/tunnels
sudo bpf-ninja set create $PIN --key "teid:u32"
sudo bpf-ninja set add    $PIN teid=0x1000 tag=1
sudo bpf-ninja set add    $PIN teid=0x2000 tag=2

sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'
```

### 取得中と停止後のファイル

- 取得中は shard と tag の組み合わせごとに `out.cpu0.1.pcap` や `out.cpu1.2.pcap` のような live ファイルが作られます。
- live ファイルは 1 秒ごとに flush されるため、取得中でも `cp`、tcpdump、Wireshark で読み取れます。
  ただし、周期的な flush は完了の合図ではありません。確定した結果が必要なときは、正常終了または finalize による合算ファイルを待ってください。
- 正常に終了すると、tag ごとに時刻順で合算して `out.1.pcap` や `out.2.pcap` を作ります。live ファイルも残ります。
- 途中で kill された場合は合算されません。残ったファイルは後から `bpf-ninja merge` でまとめられます。

```bash
bpf-ninja merge --base out.pcap          # out.cpuN.<tag>.pcap を out.<tag>.pcap にまとめる
bpf-ninja merge --base out.pcap --fexit  # --mode exit で取った場合
```

- `--base` と `-b` は同じ flag で、capture のときに `-w` に渡した path を指定します。この flag は必須です。
- `--fexit` は、`--mode exit` で取った shard に付けます。判定ごとの pcap-ng interface を、合算したファイルでも保ちます。
- `merge` は tag ごとに shard を時刻順に合算します。元の shard は消しません。

### 制約

- `-w` が必要です。stdout は 1 本のストリームなのでファイルを分けられません。
- `--raw-dump`、`--null-output`、[gated capture](gated-capture.md) (`--mode` を 2 つ指定) とは併用できません。
- set に一致しなかった packet は取得されず、どのファイルにも入りません。
- set を使わない filter では全 packet の tag が 0 になり、`out.0.pcap` に出力されます。
- 複数の set を参照する filter では記述順で最後に一致した set の tag が使われます。
- `--value "tag:u64"` などで tag を 8 バイトにした場合、ファイルの振り分けには下位 32 ビットが使われます。
- live ファイルは CPU と tag の組み合わせごとに 1 つ開くため、tag の種類が多いとファイルディスクリプタを多く消費します。
  tag が多いときは `ulimit -n` を引き上げてください。
  ファイルは tag の packet が初めて来たときに開くので、上限に達するとその時点でエラーになり、`ulimit -n` を上げるか tag の種類を減らすよう案内します。

### 書き込みに失敗したときの動作を知る

- write、flush、close のいずれかに失敗すると、非ゼロの終了コードで終了します。不完全な shard から合算ファイルを出力して成功扱いにすることはありません。
- 元の shard は原因調査やデータ回収のために残されます。
- shard が正常で合算ファイルの作成だけに失敗した場合は、capture 停止後に `bpf-ninja merge --base` で合算を再試行できます。`--finalize-on-del` では、合算に失敗しても次の巡回で自動的に再試行します。
- `merge` は存在しない shard があっても処理を続けますが、既存の shard に破損や切り詰めがある場合はエラーにします。
- `--finalize-on-del` で write、flush、close に失敗した tag は再試行しても完了通知や `state=finalized` にはなりません。
- ここでいう完了とは、バッファの flush と close、および合算ファイルの rename までを指します。電源断に備える fsync は含みません。

## set del で tag の出力を完成させる (`--finalize-on-del`)

1 つの常駐プロセスで複数のキャプチャジョブを扱う場合、entry の削除をその tag の終了合図にできます。
`--finalize-on-del` を付けると、ある tag の entry がすべての set から削除され、ringbuf の残りを読み終えた時点でその tag の live ファイルを flush して閉じます。
その後、プロセスを止めずに `out.<tag>.pcap` へ合算します。
合算時は一時ファイルへ書き出してから rename するため、`out.<tag>.pcap` が現れた時点で完了と分かります。
呼び出し側は `set del` の実行、ファイル出現の待機 (inotify や stat)、ファイルの回収という手順で進められます。

```bash
sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag --finalize-on-del -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'

# 別のシェルから: entry を消してファイルを待つ
sudo bpf-ninja set del $PIN teid=0x1000
timeout 30s sh -c 'until [ -f out.1.pcap ]; do sleep 0.1; done'
# timeout したら失敗。capture の stderr とプロセスの状態を確認する
```

### 完了の判定

完了の判定は無通信の経過時間ではなく BPF 処理と出力処理の完了に基づきます。

1. 削除を検出した tag を capture 専用の map で停止させます。
2. kernel の grace period を待ち、実行中の BPF 処理を完了させます。
3. 各 ring の producer 位置を記録します。
4. 全 shard がその位置まで読み切り、writer の書き込み完了を確認してから合算します。

- ほかの tag の保存が遅れていても、未処理の record を残したまま完了と判定することはありません。
- 完了までにかかる秒数は一定ではありません。完了処理に失敗したときは正常完了とみなさず、stderr と終了状態を確認してください。

### 注意

- `--split-by-tag` と `--set` が必要です。tag 0 (set に一致しない packet) は対象外です。
- 停止を始めた tag は使い切りで、同じ capture 内では再利用できません。
  同じ tag の entry を後から追加し直しても record は破棄され、stderr に 1 回だけ警告が出ます。`out.<tag>.pcap` は更新されません。
- 停止した tag は 65,536 個まで保持できます。上限に達したときや同期処理に失敗したときは、エラーを報告します。
- packet が 1 つも来なかった tag でも、entry の削除後に空 (ヘッダのみ) の `out.<tag>.pcap` を作ります。完了の合図として同じように扱えます。
  ただし、capture は set map を約 1 秒ごとに確認します。entry を追加してから約 1 秒以内に削除すると、確認の前に entry が消えるため削除を検知できません。
- live ファイルは合算後も残ります。

## entry ごとの出力上限 (`set add ... max-bytes=N`)

出力バイト数の上限は entry（tag）ごとに set map で管理します。
`set add` に `max-bytes=N` を指定すると、その tag の出力（全 shard の合計）が N バイトに達した時点で、その tag への書き込みだけが止まります。
ほかの tag は取得を続けます。
新規の entry では `max-bytes` を省略するか 0 にすると上限なしになります。既存の entry を同じ tag で更新するときに省略すると、現在の上限を維持します。

```bash
sudo bpf-ninja set add $PIN teid=0x1000 tag=1 max-bytes=104857600
sudo bpf-ninja set add $PIN teid=0x2000 tag=2 max-bytes=10485760
sudo bpf-ninja set add $PIN teid=0x3000 tag=3      # 上限なし

sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag --exit-when-capped -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'
```

### 数え方

- 計算対象は pcap-ng の packet block のバイト数です。ファイルごとの固定ヘッダは含みません。
- 上限の判定は ringbuf のバッチ単位で行うため、shard ごとに最大 1 バッチ分超過することがあります。
- record が持つ情報は tag だけなので、上限は tag 単位で機能します。同じ tag を持つ複数の entry は、1 つの上限枠を共有します。
- 同じ tag の entry 間で上限値が異なるときは、最も大きい値が使われます。上限なし（0）の entry が 1 つでもあれば、その tag は上限なしになります。
- 上限は `--split-by-tag` を指定したときだけ有効です。指定せずに上限付きの entry が存在すると、起動時に警告を出します。

### 変更と状態

- 取得中でも `set add` で上書きすれば上限を変更でき、約 1 秒で反映されます。
  ただし、一度上限に達した tag は後から上限を引き上げても再開しません。
- 既存の entry を `set add` で更新するとき、`max-bytes=` を省略すると現在の上限が維持されます。上限を解除するには `max-bytes=0` を指定します。
- tag を変更する更新は新しいジョブとして扱われ、state と上限はその `set add` の指定値で初期化されます。
- 上限に達した tag の live ファイルは閉じられ、ファイルディスクリプタが解放されます。
  上限到達を検知した CPU のファイルは即座に閉じられ、ほかの CPU のファイルは次にその tag の packet を処理したときに閉じられます。
- キャプチャプロセスと `set add` は map の value を同期なしで読み書きするため、後から書いた方が優先されます。
  競合によって state の書き込みが失われても、約 1 秒ごとの巡回処理で修復されます。
  まれに `set add` による上限の変更が競合で失われることがあります。反映されない場合はもう一度実行してください。

### `--exit-when-capped`

- 上限付きの entry がすべて上限に達した時点で、プロセスは exit 0 で終了します。
  上限なしの entry と tag 0 は判定から除外されます。
- 終了前に通常どおり合算するため、呼び出し側は完成した `out.<tag>.pcap` を回収できます。
- 起動時点で上限付きの entry がすべて capped または finalized の場合、上限付きの entry がすべて完了しているため、上限なしの entry が残っていてもすぐに exit 0 します。
- 上限付きの entry がまだないときは、警告を出して追加されるまで待機します。
  map の value が単一の整数であり上限を保持できない形式のときは、自動終了しない旨を警告します。
- `--split-by-tag` と `--set` が必要です。

### `--finalize-on-del` と組み合わせる

- 上限に達した tag では entry の `state` が `capped` に書き換わり、kernel 側での一致判定も止まります。
- 続けて完了処理に進み、`out.<tag>.pcap` を合算してから、最後に `state=finalized` へ更新します。
- `--exit-when-capped` による終了はこの完了処理を待ちます。そのため、exit 0 した時点ですべての上限付き tag の合算ファイルと `state=finalized` がそろっています。上限到達から exit までは数秒かかります。
- entry 自体は削除されないため、`set list` で各キーのジョブの進行状況を確認できます。
- `--finalize-on-del` を付けない場合は state を書き換えず、上限を超えた record を user space で破棄するだけです。

### pinned map に残る状態を知る

- state は pinned map に保存され、プロセスをまたいで維持されます。
- capped や finalized になった entry は次回の capture でも一致しないため、同じコマンドを再実行してもその tag の packet は取得されません。
- 同じキーを新しいジョブで再利用するには、`set add ... tag=<新しい番号>` で別の tag を割り当てます。同じ tag を再び有効にする方法はありません。
- 外部ツールで作成した pinned map の value が struct の場合、先頭は `tag` で、ほかに持てるのは `state` (u8) と `max_bytes` (u64) だけです。この構造に合わない map は開くときにエラーになります。value が単一の整数の map はそのまま開けます。

## プロセス全体の上限 (`--max-bytes`)

- `--max-bytes N` は、出力の合計が N バイトに達した時点でキャプチャ全体を停止します。バイト数の数え方は entry ごとの上限と同じです。
- `--split-by-tag` がなくても使えます。
- 上限に達して停止すると、`-c` と同様に shard を合算して exit 0 します。
- 0 以上の値を指定してください。0（既定）は上限なしです。
- `--raw-dump` や `--null-output` とは併用できません。
