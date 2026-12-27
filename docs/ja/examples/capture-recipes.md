# 定番キャプチャレシピ

<a id="定番のキャプチャ例"></a>`eth0` は BTF 付きの XDP プログラムが動いている検証用インターフェースに置き換えてください。
既定ではプログラムの入口でパケットを取得します。
別のプログラムや関数を指定するには、[観測点と対象を選ぶ](../cli/capture.md)を参照してください。
対象がまだない場合は、[専用の netns で自動検証する手順](netns-capture.md)から始められます。
パケットを保存せず件数や内訳を数えるときは、[定番カウントレシピ](stat-recipes.md)を参照してください。

`-c` は条件に一致したレコードを数えます。
件数に達する前に止めるには Ctrl-C を押します。
保存先には毎回新しいディレクトリを使ってください。

## TCP 443 番宛てを 10 件表示する

TCP 443 番宛ての IPv4 パケットが届く環境で、出力を `tcpdump` に渡します。

```sh
sudo bpf-ninja -i eth0 -c 10 \
  'eth/ipv4/tcp[dport==443]' \
  | tcpdump -n -r -
```

宛先の末尾が `.443` の行が 10 件表示されると終了します。

## TCP の初回 SYN パケットだけを取得する

`SYN` が立ち `ACK` が立っていない TCP 443 番宛ての接続開始パケットを 10 件取得します。

```sh
sudo bpf-ninja -i eth0 -c 10 \
  'eth/ipv4/tcp[dport==443] where tcp.flags & (SYN | ACK) == SYN' \
  | tcpdump -n -r -
```

`Flags [S]` の行だけが 10 件表示されます。使える定数名は `--dsl-help tcp` や[同梱プロトコルの一覧](../cli/generated/protocols.md)で確認できます。

## 送信元 IP アドレスで絞り込んで pcap-ng に保存する

`192.0.2.2` を調べたい送信元の IPv4 アドレスに置き換えます。

```sh
sudo bpf-ninja -i eth0 -c 10 -w source.pcapng \
  'eth/ipv4[src==192.0.2.2]'
tcpdump -n -r source.pcapng
```

取得が終わったら、`source.pcapng` の送信元が指定したアドレスに限られたことを確認します。

## XDP_DROP になった TCP パケットを調べる

戻り値はプログラムの出口で確認できます。出口でも IPv4 と TCP のヘッダーが残っている場合の例です。

```sh
sudo bpf-ninja -i eth0 --mode exit -c 10 -w drops.pcapng \
  'eth/ipv4/tcp where action == XDP_DROP'
```

`drops.pcapng` には、プログラムが `XDP_DROP` を返した TCP パケットだけが残ります。

## 同じパケットを入口と出口で比較する

対象を 1 つの関数に絞り、入口で TCP 443 番宛て、出口で `XDP_DROP` になったパケットを取得します。

```sh
sudo bpf-ninja -i eth0 \
  --mode entry 'eth/ipv4/tcp[dport==443]' \
  --mode exit 'eth where action == XDP_DROP' \
  --emit both -c 10 -w both.pcapng
```

`--emit both` では 1 パケットが 2 レコードになるため、`-c 10` で 5 組を取得します。
[入口と出口の両方で絞り込む](../cli/gated-capture.md)には、組み合わせの制限も載っています。

## 特定のサブ関数に届いたパケットを調べる

`--list-funcs` で関数名を調べ、`classify_packet` を対象の `__noinline` 関数名に置き換えます。

```sh
sudo bpf-ninja -i eth0 --list-funcs
sudo bpf-ninja -i eth0 --func classify_packet -c 10 -w function.pcapng
```

`function.pcapng` にサブ関数の入口で取得したパケットが入ります。
手動手順の [Part 2](../handtest.md#part-2---func-でサブ関数をプローブする) では、この関数を持つプログラムを作成できます。

## VXLAN や GTP-U の内側の TCP で絞り込む

トンネルの種類に合わせてどちらかを実行します。
GTP-U の例では TEID を `4096` に限定します。

```sh
sudo bpf-ninja -i eth0 -c 10 -w vxlan.pcapng \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
```

```sh
sudo bpf-ninja -i eth0 -c 10 -w gtpu.pcapng \
  'eth/ipv4@outer/udp/gtp[teid==4096]/ipv4@inner/tcp[dport==443]'
```

どちらも内側の TCP 宛先ポートが 443 のパケットを保存します。
[トンネルのフィルタ例](tunnel-filters.md)でヘッダーの順序と保存範囲を確認できます。

## raw-dump を保存して pcap-ng に変換する

ICMP Echo Request を 3 件取得し、キャプチャの終了後に同じ実行の raw ファイルを変換します。

```sh
sudo bpf-ninja -i eth0 -c 3 --raw-dump -w raw \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
bpf-ninja convert -r 'raw.W*.cpu*.raw' -o raw.pcapng
tcpdump -n -r raw.pcapng
```

`tcpdump` で 3 件の Echo Request が読めます。
複数の CPU で取得した場合の並び順は[出力の変換と結合](offline-output.md)を参照してください。

## XDP プログラムのない環境で ICMP を試す

ここからの `--mode xdp` は bpf-ninja 自体をインターフェースにアタッチします。
`eth0` を XDP プログラムが付いていない検証用インターフェースに置き換えてください。

```sh
sudo bpf-ninja --mode xdp -i eth0 -c 3 -w match.pcapng \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

別のホストから対象に ping を送り、受信した Echo Request が 3 件で終了することを確認します。
次は同じ ping だけを送り、Ctrl-C で停止します。

```sh
sudo bpf-ninja --mode xdp -i eth0 -w nomatch.pcapng \
  'eth/ipv4/tcp[dport==80]'
```

TCP 80 番宛ての通信がなければ 0 件です。
libpcap 付きビルドでは、tcpdump 構文でも ICMP を 3 件取得できます。

```sh
sudo bpf-ninja --cbpf --mode xdp -i eth0 -c 3 -w legacy.pcapng 'icmp'
```

## キャプチャ中に set を更新する

`eth0` を XDP プログラムのない検証用インターフェースに置き換えます。
マウント済みの bpffs 上で未使用の pin パスを使います。
端末 1 で ICMP の type 8 を登録し、取得を始めます。

```sh
PIN=/sys/fs/bpf/types
sudo bpf-ninja set create "$PIN" --key 'type:u8'
sudo bpf-ninja set add "$PIN" type=8 tag=7
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" \
  -w set.pcapng 'eth/ipv4/icmp[type in @types]'
```

端末 2 で次のコマンドを 1 行ずつ実行します。
削除前、削除後、再登録後にそれぞれ Echo Request を 3 件ずつ送ります。

```sh
PIN=/sys/fs/bpf/types
sudo bpf-ninja set del "$PIN" type=8
sudo bpf-ninja set add "$PIN" type=8 tag=7
```

端末 1 で Ctrl-C を押すと、削除中の 3 件を除く 6 件が残ります。
同じ set で tag ごとに保存するには、終了を待って次のコマンドを実行します。

```sh
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" \
  --split-by-tag --finalize-on-del -w tag.pcap 'eth/ipv4/icmp[type in @types]'
```

取得中に Echo Request を送り、端末 2 で同じ `set del` を実行すると `tag.7.pcap` が完成します。
[実行中の set を更新する](runtime-sets.md)で、完成の確認と pin の片付け方を説明します。

停止後に分割ファイルが残った場合は、次のコマンドで tag ごとに結合します。

```sh
bpf-ninja merge --base tag.pcap
```

## 検証用 VM でまとめて試す

<a id="専用の-netns-環境で-icmp-を取得する"></a>[netns での自動検証](netns-capture.md)では、ICMP を使って 6 通りのキャプチャ結果を確認できます。

- <a id="必要条件"></a>[必要条件](netns-capture.md#必要条件)
- <a id="実行"></a>[実行](netns-capture.md#実行)
- <a id="期待結果"></a>[期待結果](netns-capture.md#期待結果)
- <a id="停止と片付け"></a>[停止と片付け](netns-capture.md#停止と片付け)
