# 実行中の set を更新する

ICMP の type をキーにした map を更新し、キャプチャを続けながら取得条件を変えます。
root 権限と、マウント済みの bpffs 上に書き込める未使用の pin パスが必要です。
`eth0` は XDP プログラムが付いていない検証用インターフェースに置き換えてください。
このページの二つの例は [netns での自動検証](netns-capture.md)でも試せます。

## set を作って capture する

Terminal 1 で set を作成して entry を入れ、capture を開始します。

```sh
# Terminal 1: set を作って capture を開始する
PIN=/sys/fs/bpf/types
sudo bpf-ninja set create "$PIN" --key 'type:u8'
sudo bpf-ninja set add "$PIN" type=8 tag=7
sudo bpf-ninja set schema "$PIN"
sudo bpf-ninja set list "$PIN"

sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" -w set.pcapng 'eth/ipv4/icmp[type in @types]'
```

`capturing (...)...` が表示されてから、echo request を 3 件送ります。
次に Terminal 2 で entry を削除して 3 件送り、同じ key を再度追加してさらに 3 件送ります。
最終的な pcap と summary の件数は 6 件になります。

```sh
# Terminal 2: パケットを流しながら entry を削除して再度追加する
PIN=/sys/fs/bpf/types
sudo bpf-ninja set del "$PIN" type=8
sudo bpf-ninja set add "$PIN" type=8 tag=7
```

`set list` は現在の map の内容を表示します。
パケットがフィルタに一致したかどうかは、pcap で確認します。

## tag ごとに完成させる

`--split-by-tag --finalize-on-del` を指定すると、entry の削除を合図に tag ごとの合算ファイルを完成させられます。
Terminal 1 で capture を開始し、echo request を 3 件送ります。

```sh
# Terminal 1: tag ごとの分割と削除時の合算を有効にして capture する
PIN=/sys/fs/bpf/types
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" --split-by-tag --finalize-on-del -w tag.pcap 'eth/ipv4/icmp[type in @types]'
```

次に Terminal 2 で entry を削除し、tag=7 の合算ファイル `tag.7.pcap` が作られるまで時間制限付きで待ってから中身を読みます。

```sh
# Terminal 2: entry を削除し、tag.7.pcap の出現を待ってから読む
PIN=/sys/fs/bpf/types
sudo bpf-ninja set del "$PIN" type=8
timeout 15s sh -c 'until [ -f tag.7.pcap ]; do sleep 0.1; done'
tcpdump -n -r tag.7.pcap
```

このファイルの出現が完成の合図です。
一定時間の経過や live shard の存在だけでは、完成と判断しません。
一度 finalize した tag は同じ capture の中では再利用しません。

## 容量の変更と終了

- `set resize` を実行する前に、capture と更新中の writer を止めます。
- pin を置き換えても、既存の capture は古い map を参照し続けます。新しい map を使うには attach し直します。
- entry の削除と unpin は別の操作です。
- capture を止めた後、自分で作った pin だけを `rm -- "$PIN"` で外します。共有の map は削除しません。

`scripts/test/docs-capture.sh` は、一時的なネットワーク名前空間の中で上の 2 つのシナリオ（実行中の更新と tag ごとの完成）を自動で実行し、期待件数、停止、後片付けを確認します。
スクリプトは tcpdump 構文のコンパイルに libpcap を使う `--cbpf` も試すため、libpcap 付きでビルドします。C コンパイラと libpcap の開発用パッケージが必要です。

```sh
make build-libpcap
sudo bash scripts/test/docs-capture.sh
```

複合 key、IPv6 key、cap については [set ガイド](../cli/sets.md) と [出力ガイド](../cli/output.md) を参照してください。
cap は tag 単位で共有され、各 entry の state は pin した map に残ります。pin した map や key を再利用する前に、`set list` で状態を確認してください。
