# 隔離環境で ICMP を取得する

専用の network namespace 二つと veth を作成し、xdp mode での一致と不一致、legacy 構文、raw-dump、set の更新を確認します。
既存の interface や XDP program は操作しません。
一連の手順は [docs-capture.sh](../../../scripts/test/docs-capture.sh) にまとまっています。

## 必要条件

- 使い捨ての Linux VM と root 権限
- kernel BTF（`/sys/kernel/btf/vmlinux`）と mount 済みの bpffs
- iproute2、ping、tcpdump、GNU timeout、nsenter
- C コンパイラ（cgo の既定は gcc）と libpcap の開発用パッケージ（Ubuntu では `libpcap-dev`）

不足している項目があると、script はそれを検出して停止します。
mount やパッケージのインストールは自動で行いません。
[対応条件](../getting-started.md#パケットを取得するための条件を確認する)もあわせて確認してください。

## 実行

script は legacy の `--cbpf` もテストするため、libpcap を有効にして build します。
既定の `make build` で作成した binary を使うと、ネットワークを作成する前に script が停止します。
repository root で次のコマンドを実行します。

```sh
make build-libpcap
sudo bash scripts/test/docs-capture.sh
```

## 期待結果

script は一意な名前の namespace を二つ作り、受信側の `doc0` に 192.0.2.1/30、送信側の `doc1` に 192.0.2.2/30 を設定します。
受信側の `doc0` に attach し、`capturing (...)...` の表示を待ってから送信側で 192.0.2.1 へ ping を送信します。

| ケース | 式と指定 | 結果 |
|---|---|---|
| DSL 一致 | `eth/ipv4/icmp[type==8]`、`-c 3` | summary と pcap が 3 件になります。 |
| DSL 不一致 | `eth/ipv4/tcp[dport==80]` | ping の後に script が SIGTERM で停止し、summary と pcap は 0 件です。 |
| legacy 一致 | `--cbpf 'icmp'`、`-c 3` | ICMP が 3 件になります。 |
| raw-dump | 同じ ICMP 式、`-c 3`、`--raw-dump` | `convert` の後に pcap が 3 件になります。 |
| set 更新 | [runtime set](runtime-sets.md) | 同じ capture 中の del と add を反映して 6 件になります。 |
| tag finalize | `eth/ipv4/icmp[type in @types]`、`--set`、`--split-by-tag`、`--finalize-on-del`、同じ set の tag 7 | entry を削除した後に、合算された tag のファイル `tag.7.pcap` から 3 件を読み取れ、`merge --base` の後も同じ 3 件になります。 |

起動の成功は、経過時間ではなく `capturing (...)...` の表示で判定します。
不一致のケースでは指定した count に達しないため、signal で停止します。
timeout、起動失敗、summary の欠落、pcap の読み取り失敗がある場合は、正常な 0 件の結果として扱わず、script は 0 以外の終了コードで失敗して停止します。
最後に `Documentation capture examples passed` が表示されます。

## 停止と片付け

各 capture には時間制限があります。
終了時や中断時には、script が実行中の子プロセスを停止し、作成した namespace と pin を削除します。
pcap と stderr は、表示された `/tmp/bpf-ninja-docs.*` ディレクトリに残ります。
内容を確認した後、このディレクトリだけを手動で削除してください。
不具合を報告する際は、commit、`uname -r`、終了時の summary も添えてください。

この script は、小規模な ICMP の取得と出力を確認します。
CI でも実行されます。
より広範囲の回帰試験は `make test-bpf` と `make test-integration` で実行できます。必要な環境は [privileged tests](../../privileged-tests.md) を参照してください。

[capture guide](../cli/capture.md) · [output guide](../cli/output.md)
