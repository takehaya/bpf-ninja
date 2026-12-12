# 専用の netns 環境で ICMP を取得する

専用のネットワーク名前空間二つと veth を作成し、xdp モードでの一致と不一致、legacy 構文、raw-dump、set の更新を確認します。
既存のインターフェースや XDP プログラムは操作しません。
一連の手順は [docs-capture.sh](../../../scripts/test/docs-capture.sh) にまとまっています。

## 定番のキャプチャ例

以下の 6 つが代表的な実行手順です。対象インターフェース `eth0` は環境に合わせて置き換えてください。

```sh
# 1) DSL 一致: 3 件取得して終了する
sudo bpf-ninja --mode xdp -i eth0 -c 3 -w match.pcapng 'eth/ipv4/icmp[type==8]'

# 2) DSL 不一致: 件数に達しないため Ctrl-C で停止する
sudo bpf-ninja --mode xdp -i eth0 -w nomatch.pcapng 'eth/ipv4/tcp[dport==80]'

# 3) legacy 構文 (--cbpf には libpcap 付きビルドが必要)
sudo bpf-ninja --cbpf --mode xdp -i eth0 -c 3 -w legacy.pcapng 'icmp'

# 4) raw-dump で保存し、停止後に pcap-ng へ変換する
sudo bpf-ninja --mode xdp -i eth0 -c 3 --raw-dump -w raw 'eth/ipv4/icmp[type==8]'
bpf-ninja convert -r 'raw.W*.cpu*.raw' -o raw.pcapng
```

set を使った実行中の絞り込みと tag ごとの分割は次のように実行します。実行中の `set del` や `set add` の手順は [実行中の set を更新する](runtime-sets.md) を参照してください。

```sh
# 5) set を使った live フィルタリング
PIN=/sys/fs/bpf/types
sudo bpf-ninja set create "$PIN" --key 'type:u8'
sudo bpf-ninja set add "$PIN" type=8 tag=7
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" -w set.pcapng 'eth/ipv4/icmp[type in @types]'

# 6) tag ごとに分割し、entry 削除時に合算する (残った shard は merge --base で合算できる)
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" --split-by-tag --finalize-on-del -w tag.pcap 'eth/ipv4/icmp[type in @types]'
bpf-ninja merge --base tag.pcap
```

## 必要条件

- 検証用の Linux VM と root 権限
- カーネル BTF（`/sys/kernel/btf/vmlinux`）とマウント済みの bpffs
- iproute2、ping、tcpdump、GNU timeout、nsenter
- C コンパイラ（cgo の既定は gcc）と libpcap の開発用パッケージ（Ubuntu では `libpcap-dev`）

不足している項目があると、スクリプトはそれを検出して停止します。
マウントやパッケージのインストールは自動では行いません。
[対応条件](../getting-started.md#パケットを取得するための条件を確認する)もあわせて確認してください。

## 実行

スクリプトは legacy の `--cbpf` もテストするため、libpcap を有効にしてビルドします。
既定の `make build` で作成したバイナリを使うと、ネットワークを作成する前にスクリプトが停止します。
リポジトリのルートで次のコマンドを実行します。

```sh
make build-libpcap
sudo bash scripts/test/docs-capture.sh
```

## 期待結果

スクリプトは一意な名前の名前空間を二つ作り、受信側の `doc0` に 192.0.2.1/30、送信側の `doc1` に 192.0.2.2/30 を設定します。
受信側の `doc0` にアタッチし、`capturing (...)...` が表示されるのを待ってから、送信側で 192.0.2.1 へ ping を送信します。

| ケース | 式と指定 | 結果 |
|---|---|---|
| DSL 一致 | `eth/ipv4/icmp[type==8]`、`-c 3` | サマリーと pcap が 3 件になります。 |
| DSL 不一致 | `eth/ipv4/tcp[dport==80]` | ping の後にスクリプトが SIGTERM で停止し、サマリーと pcap は 0 件です。 |
| legacy 一致 | `--cbpf 'icmp'`、`-c 3` | ICMP が 3 件になります。 |
| raw-dump | 同じ ICMP 式、`-c 3`、`--raw-dump` | `convert` の後に pcap が 3 件になります。 |
| set 更新 | [実行中の set を更新する](runtime-sets.md) | 同じキャプチャ中の del と add を反映して 6 件になります。 |
| tag finalize | `eth/ipv4/icmp[type in @types]`、`--set`、`--split-by-tag`、`--finalize-on-del`、同じ set の tag 7 | entry を削除した後に、合算された tag のファイル `tag.7.pcap` から 3 件を読み取れ、`merge --base` の後も同じ 3 件になります。 |

起動が成功したかどうかは、経過時間ではなく `capturing (...)...` の表示で判定します。
不一致のケースでは指定した件数に達しないため、シグナルで停止します。
タイムアウト、起動失敗、サマリーの欠落、pcap の読み取り失敗があった場合は、正常な 0 件の結果とはみなさず、スクリプトは 0 以外の終了コードで失敗して停止します。
最後に `Documentation capture examples passed` が表示されます。

## 停止と片付け

各キャプチャには時間制限があります。
終了時や中断時には、スクリプトが実行中の子プロセスを停止し、作成した名前空間と pin を削除します。
pcap と stderr は表示された `/tmp/bpf-ninja-docs.*` ディレクトリに残ります。
内容を確認した後、このディレクトリだけを手動で削除してください。
不具合を報告する際は、コミット、`uname -r`、終了時のサマリーも添えてください。

このスクリプトは小規模な ICMP の取得と出力を確認します。
CI でも実行されます。
より広範囲な回帰試験は `make test-bpf` と `make test-integration` で実行できます。必要な環境については [root 権限でのテスト](../../privileged-tests.md) を参照してください。
