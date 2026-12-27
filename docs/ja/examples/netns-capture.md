# netns でキャプチャを自動検証する

<a id="専用の-netns-でキャプチャを自動検証する"></a>[docs-capture.sh](../../../scripts/test/docs-capture.sh) は、検証用の Linux VM で 6 通りのキャプチャを自動で試します。
ネットワーク名前空間（netns）を二つ作り、veth でつないで ICMP パケットを送ります。
既存のインターフェースや XDP プログラムは操作しません。

XDP の処理前後を自分で比べるには、[XDP キャプチャを手動で試す](../handtest.md)に進んでください。
個別のコマンドは[定番キャプチャレシピ](capture-recipes.md)から探せます。
`--stat` の集計コマンドを同じように自動検証する手順は、[定番カウントレシピ](stat-recipes.md#検証用-vm-でまとめて試す)を参照してください。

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
不一致のケースでは `-c` を指定せず、ping の送信後にスクリプトが SIGTERM を送ります。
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
