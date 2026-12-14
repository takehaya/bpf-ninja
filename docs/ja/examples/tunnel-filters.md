# トンネルと多段ヘッダーのフィルタ例

<a id="トンネル内部の式を確認する"></a>VXLAN や GTP-U の内側の TCP ポートを指定し、トンネルや多段ヘッダーを含む式を検査します。
後半では XDP と tc で実際にパケットを取得します。

## ロード前に式を確認する

Linux で `make build` を実行したあと、リポジトリのルートで実行します。
この確認には root 権限、トラフィック生成器、インターフェースは不要です。

```sh
./bpf-ninja --dsl-help vxlan
./bpf-ninja --dsl-help gtp
./bpf-ninja --dsl-help srv6
./bpf-ninja --dump-asm filter \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
./bpf-ninja --dump-asm filter \
  'eth/ipv4@outer/udp/gtp[teid==4096]/ipv4@inner/tcp[dport==443]'
./bpf-ninja --dump-asm filter \
  'eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)'
./bpf-ninja --dump-asm filter \
  'eth/vlan[tci==100]/ipv4/tcp[dport==443]'
./bpf-ninja --dump-asm filter \
  'eth/qinq/vlan/ipv4/tcp'
./bpf-ninja --dump-asm filter \
  'eth/mpls+/ipv4/tcp[dport==443]'
```

プロトコルのヘルプでディスパッチとフィールドを確認します。すべての式が命令を出力し、正常に終了することも確認します。

- VXLAN の内側には Ethernet があり、GTP の例では直接 IPv4 が続きます。そのためチェーンが異なります。
- 同じプロトコルを複数回参照するときは、`@outer` のようなラベルを付けます。
- `capture headers+64` は保存する長さの指定です。パーサーが読める範囲は広がりません。

## 実際のトラフィックで確認する

実際のインターフェースや tc プログラムで取得するときは、次のように実行します。tc ではカーネルが外側の VLAN tag を skb metadata に移すため、VLAN tag を条件にする場合は `--tc-vlan-reinsert` を指定します。

```sh
# XDP プログラムの入口で VXLAN や MPLS の内側を取得する
sudo bpf-ninja -i eth0 -c 10 -w vxlan.pcapng \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
sudo bpf-ninja -i eth0 -c 10 -w mpls.pcapng \
  'eth/mpls+/ipv4/tcp[dport==443]'

# tc プログラムで外側の VLAN tag を復元して取得する
sudo bpf-ninja -p "$TC_PROG_ID" --tc-vlan-reinsert \
  'eth/vlan[tci==100]/ipv4/tcp[dport==443]' -w vlan100.pcapng
```

冒頭の `--dump-asm` コマンドで分かるのは、式がコンパイルできることです。
実際のフレームでヘッダーの順序、ポート、TEID、SRH の有無が式と一致するかは、パケットフィクスチャで確かめる必要があります。
パケットが L2 と L3 のどちらから始まるかは hook ごとに異なります。この開始位置と必要なカーネル機能も確認します。

entry と exit では、フィルタが読めるのはパケットの先頭 512 バイトまでです。`--mode xdp` では固定長のレイヤーだけのチェーンなら 512 バイトを超えて読めます。可変長のヘッダーと、その後ろで読むレイヤーやフィールドは、この範囲に収まっている必要があります。詳しくは [読めるのはパケットの先頭 512 byte まで](../dsl-usage.md#読めるのはパケットの先頭-512-byte-まで) を参照してください。
[DSL のテストベクタ](../../../pkg/kunai/dsltest/) と [プログラムのテスト](../../../internal/program/) では、コンパイル、カーネルへのロード、パケットの判定をそれぞれ検証します。

冒頭の `--dsl-help` と `--dump-asm` の各コマンドは自動で終了し、ファイルやカーネルのリソースを作成しません。
キャプチャの開始や停止、pcap の確認は [netns での自動検証](netns-capture.md) を参照してください。
[XDP キャプチャを手動で試す](../handtest.md)では、テスト用プログラムの入口と出口を観測します。
