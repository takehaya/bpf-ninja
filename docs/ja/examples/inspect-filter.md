# フィルタをロードせず確認する

式の解釈と生成される命令を確認する例です。
BPF をロードしないため、root 権限、対象プログラム、インターフェース、パケット送信は不要です。
Linux で `make build` を実行したあと、リポジトリのルートで次のコマンドを実行します。

## 実行

```sh
./bpf-ninja --dsl-help
./bpf-ninja --dsl-help ipv4
./bpf-ninja --dump-asm filter 'eth/ipv4/tcp[dport==443]'
./bpf-ninja --dump-asm full --dump-hook xdp --mode exit 'eth/ipv4/tcp where action == XDP_DROP'
```

- `--dsl-help` は、簡易構文と同梱のプロトコルの一覧を表示します。
  `--dsl-help ipv4` は、1 つのプロトコルについて注記を表示します。注記の内容は、フィールド、aux header と option、dispatch 元と dispatch 先のプロトコル、可変長の layout などです。
- `filter` はフィルタ本体の命令を表示します。`full` は、entry と exit では tracing プログラムとして、`--mode xdp` では XDP プログラムとして組み立てた命令を表示します。
- `--dump-hook` は、ターゲットを探さないオフライン処理で hook (`xdp`、`tc`、`cgroup-skb`、`netfilter`、既定は `xdp`) を指定します。capture mode は `--mode` で `entry`、`exit`、`xdp` から選びます。
- 警告は stderr に出力されます。stdout には命令だけが出力されます。

## legacy 構文

tcpdump 構文の `tcp port 443` には `--cbpf` が必要です。
`--cbpf` は libpcap 付きのビルドでのみ使えます。ビルドには C コンパイラと libpcap の開発用パッケージが必要です。

```sh
make build-libpcap
./bpf-ninja --cbpf --dump-asm filter 'tcp port 443'
```

既定のビルドで `--cbpf` を指定すると、ビルド方法を示すエラーを表示して終了します。`--dump-asm` と組み合わせた場合も同様です。ただし、`--dsl-help` だけは `--cbpf` が指定されていても動作します。

## エラーの確認

```sh
./bpf-ninja --dump-asm filter 'eth/ipv4/tcp[dport==65536]'
```

65536 は 16 bit のポート番号に収まりません。
エラー内容が表示され、0 以外の終了コードが返ることを確認します。
DSL で Ethernet フレームを扱う場合は `eth` から記述します。
L3 から始まる hook では IP ヘッダから記述します。

## 結果の読み方

各コマンドは自動で終了し、ファイルやカーネルのリソースを作成しません。
命令の表示で分かるのは、コンパイルが成功したことまでです。
verifier による受理と実パケットへの一致は、[隔離 recipe](capture-recipes.md) または [privileged tests](../../privileged-tests.md) で確認します。

[隔離環境で ICMP を取得する](capture-recipes.md)
