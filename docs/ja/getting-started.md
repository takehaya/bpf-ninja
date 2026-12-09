# 導入と最初の確認

フィルタの確認だけなら、BPF のロードも root 権限も不要です。
まずは Linux 上でビルドし、[offline の例](examples/inspect-filter.md)を実行してください。

## ビルド

リポジトリのルートディレクトリで実行します。
Go のバージョンは `go.mod` に従います。
通常のビルドに C コンパイラや libpcap は不要です。
配布バイナリを使う場合は [配布バイナリをインストールする](#配布バイナリをインストールする) を参照してください。

```sh
make build
./bpf-ninja --version
./bpf-ninja --help
```

`--version` と `-V` は、バージョン、commit、build の日時を表示します。
`--help` と `-h` は flag の一覧を表示します。`bpf-ninja set create --help` のように、各サブコマンドにも使えます。
ソースからビルドした場合、バージョンは通常 `dev` になります。
不具合を報告する際は、`git rev-parse HEAD` のコミットと `uname -r` の出力も添えてください。

従来の tcpdump 構文（`--cbpf`）を使う場合のみ、libpcap を有効にしてビルドします。
このビルドには C コンパイラ（cgo の既定は gcc）と libpcap の開発用パッケージが必要です。
Ubuntu では `libpcap-dev`、Fedora では `libpcap-devel` をインストールしてから実行してください。
コンパイラを使わない場合は、release の `enable_libpcap` 版バイナリを使います。

```sh
make build-libpcap
# make を使わずに同じものをビルドする
CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja
```

## 配布バイナリをインストールする

GitHub の各 release には、Linux x86-64 用の archive が 2 つあります。
release の `checksums.txt` は両方を対象にしています。

| archive | 内容 |
|---|---|
| `bpf-ninja_<version>_linux_x86_64.tar.gz` | 既定のビルドです。静的にリンクされており、libpcap は不要です。DSL のフィルタ、pcap-ng の出力、`convert` と `merge` が動作します |
| `bpf-ninja_<version>_linux_x86_64_enable_libpcap.tar.gz` | 従来の `--cbpf` フィルタ用に libpcap を有効にしたビルドです。実行時に libpcap が必要です |

インストール用のスクリプトは、既定の archive を GitHub Releases からダウンロードし、`bpf-ninja` を `/usr/local/bin` にインストールします。
このスクリプトには `jq` が必要です。
`go install` は既定のビルドを作ります。Go が必要ですが、libpcap は不要です。
配布バイナリを使う場合は Go は不要です。

```sh
# 最新の release をインストールする
curl -fsSL https://raw.githubusercontent.com/takehaya/bpf-ninja/main/scripts/install.sh | sudo bash

# バージョンを指定してインストールする
curl -fsSL https://raw.githubusercontent.com/takehaya/bpf-ninja/main/scripts/install.sh | sudo bash -s -- --version vX.Y.Z

# Go でビルドしてインストールする
CGO_ENABLED=0 go install github.com/takehaya/bpf-ninja/cmd/bpf-ninja@latest
```

`--cbpf` を使う場合は、同じ release から `enable_libpcap` の archive をダウンロードし、中の `bpf-ninja` バイナリをインストールしてください。

## パケットを取得するための条件を確認する

- Linux 5.8 以降と `/sys/kernel/btf/vmlinux`
- root 権限
- entry モードと exit モードでは、BTF 付きの対象 BPF プログラムがロード済みであることが必要です
- xdp モードでは、対象のインターフェースに XDP がアタッチされていないことが必要です

使用する機能によって追加の要件があります。

| 機能 | 必要なもの |
|---|---|
| `--mode entry` と `--mode exit` | BTF 付きでロード済みの対象 BPF プログラム (XDP、tc clsact、cgroup-skb、netfilter) が必要です。`-i` では、インターフェースに XDP プログラムがアタッチされている必要があります。tc の対象は `-p <progID>` で、cgroup-skb の対象は `--cgroup <path>` か `-p` で指定します |
| `--mode xdp` | インターフェースに XDP プログラムがアタッチされていないことが必要です。bpf-ninja 自体が XDP プログラムになります |
| 単純な DSL の chain と `--cbpf` のフィルタ | Linux 5.8 以降が必要です |
| 固定長の layer に付けた DSL の chain quantifier (`+`、`*`、および `m` が 4 を超える `{n,m}`)、可変長のヘッダ (IPv6 拡張ヘッダ、GTP の option、SRv6 の segment)、alternation (`(a\|b)`) | `bpf_loop` と bpf2bpf のサブプログラムを使うため、Linux 5.17 以降が必要です。`ipv4+` や `ipv6*` のように可変長の layer を繰り返す場合は、`bpf_loop` の chain ではなく `MAX_DEPTH` 個の parser machine に展開します。各 machine の option や拡張ヘッダの走査には、引き続き 5.17 が必要です |
| ポインター引数のメンバーによる絞り込みと echo、スカラーポインターの `[0]` の読み取り、ポインターと NULL の比較、メンバーから組み立てるセットのキー | Linux 5.17 以降にある `bpf_get_func_arg` ヘルパーが必要です |
| bpf-ninja が `bpf_probe_read_kernel` でコンテキストを読む static 関数での exit と gated capture | Linux 5.17 以降にある `bpf_get_func_ret` ヘルパーが必要です。[static 関数を対象にする](cli/capture.md#static-関数を対象にする) を参照してください |
| netfilter の対象 | Linux 6.4 以降が必要です |
| `--rx-hwts` | Linux 6.8 以降とドライバの対応が必要です |

モードと対象の選び方は [Capture の観測点と対象を選ぶ](cli/capture.md) で説明します。

## 最初のキャプチャ

初めてパケットを取得するときは、使い捨ての Linux VM を使ってください。
[隔離 capture recipe](examples/capture-recipes.md)では、namespace と veth を作成してフィルタが期待どおりに一致することと一致しないことを確認します。
既存のターゲットを観測する手順は[手動試験](handtest.md)にあります。
試験のために、運用中のインターフェースや既存の XDP を変更しないでください。

XDP プログラムがアタッチされたインターフェースでは、次のコマンドで entry のパケットを取得できます。

```sh
sudo ./bpf-ninja -i eth0 -c 10 'eth/ipv4/tcp[dport==443]' | tcpdump -n -r -
```

## 次に読む資料を選ぶ

- [Examples](examples/capture-recipes.md)：隔離した環境で一致と不一致を確かめます。
- [capture guide](cli/capture.md)：モードとターゲットを選びます。
- [Kunai フィルタ DSL を知る](dsl-introduction.md)：フィルタ式の構文を概観し、次に読むページを選びます。
- [inject-run](inject-run-guide.md)と[実行例](inject-run-guide.md#例で一通りの流れを確かめる)：`--list-progs --list-maps` でマップ操作を調べ、ロード時に観測用のフックを追加します。Linux x86-64 の実験的機能です。
- [終了の意味](capture-lifecycle.md)：停止した後に何を確認するかを説明します。

[Docs に戻る](README.md)
