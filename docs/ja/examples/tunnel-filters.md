# トンネルと多段ヘッダーのフィルタ例

<a id="トンネル内部の式を確認する"></a>VXLAN や GTP-U の内側の TCP ポートを指定し、トンネルや多段ヘッダーを含む式を検査します。
後半では XDP と tc で実際にパケットを取得します。

<div class="tunnel-examples">

## ロード前に式を確認する

Linux で `make build` を実行したあと、リポジトリのルートで実行します。
この確認には root 権限、トラフィック生成器、インターフェースは不要です。

各コマンドの下に、`--dsl-help` の出力から式で使う部分を抜粋しました。
`--dump-asm filter` を実行して命令列が表示されれば、式をコンパイルできています。

### VXLAN の次に Ethernet を指定する

<div class="dsl-help">

```sh
./bpf-ninja --dsl-help vxlan
```

```text
Dispatched from: udp
Dispatches to:
  via              -> eth
```

</div>

[VXLAN のヘルプ](../cli/generated/protocols.md#vxlan)では、`Dispatched from` が直前のヘッダー、`Dispatches to` が次に読めるヘッダーを示します。
`udp` から `vxlan` に入り、`eth` に進むので、内側の IPv4 の前にも `eth` を書きます。

```sh
./bpf-ninja --dump-asm filter \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
```

`capture headers+64` はヘッダーに続く 64 バイトまでを保存する指定です。
パーサーが読める範囲は広がりません。

### GTP-U の TEID を指定する

<div class="dsl-help">

```sh
./bpf-ninja --dsl-help gtp
```

```text
  msg_type             bit<8>    @1
    ECHO_REQUEST             = 1     (0x01)
    ECHO_RESPONSE            = 2     (0x02)
    ERROR_INDICATION         = 26    (0x1a)
    END_MARKER               = 254   (0xfe)
    G_PDU                    = 255   (0xff)
  length               bit<16>   @2
  teid                 bit<32>   @4
```

</div>

[GTP のフィールド一覧](../cli/generated/protocols.md#gtp)で、`teid` は 32 ビット幅、`@4` はヘッダーの先頭から 4 バイトの位置を示します。
式では `gtp[teid==4096]` と書けば、バイト位置を指定せずに TEID を比較できます。

```sh
./bpf-ninja --dump-asm filter \
  'eth/ipv4@outer/udp/gtp[teid==4096]/ipv4@inner/tcp[dport==443]'
```

この例では GTP-U の直後に IPv4 が続きます。
外側と内側の IPv4 を `@outer` と `@inner` で区別しています。

### SRv6 のセグメントからアドレスを探す

<div class="dsl-help">

```sh
./bpf-ninja --dsl-help srv6
```

```text
Aux header stacks:
  segments[0..7] (srv6_seg_h × 16 bytes each)
    addr                 bit<128>  @0
```

</div>

[SRv6 のヘルプ](../cli/generated/protocols.md#srv6)には、このあとに `where any(srv6.segments.<field> == X)` という書き方が出てきます。
`<field>` を `addr`、`X` を `fc00::1` に置き換えると、先頭の最大 8 セグメントのどれかがこのアドレスに一致するかを調べられます。

```sh
./bpf-ninja --dump-asm filter \
  'eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)'
```

### VLAN、QinQ、MPLS の式も確認する

```sh
./bpf-ninja --dump-asm filter \
  'eth/vlan[tci==100]/ipv4/tcp[dport==443]'
./bpf-ninja --dump-asm filter \
  'eth/qinq/vlan/ipv4/tcp'
./bpf-ninja --dump-asm filter \
  'eth/mpls+/ipv4/tcp[dport==443]'
```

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

上の `--dump-asm` コマンドで分かるのは、式がコンパイルできることです。
実際のフレームでヘッダーの順序、ポート、TEID、SRH の有無が式と一致するかは、パケットフィクスチャで確かめる必要があります。
パケットが L2 と L3 のどちらから始まるかは hook ごとに異なります。この開始位置と必要なカーネル機能も確認します。

entry と exit では、フィルタが読めるのはパケットの先頭 512 バイトまでです。`--mode xdp` では固定長のレイヤーだけのチェーンなら 512 バイトを超えて読めます。可変長のヘッダーと、その後ろで読むレイヤーやフィールドは、この範囲に収まっている必要があります。詳しくは [読めるのはパケットの先頭 512 byte まで](../dsl-usage.md#読めるのはパケットの先頭-512-byte-まで) を参照してください。
[DSL のテストベクタ](../../../pkg/kunai/dsltest/) と [プログラムのテスト](../../../internal/program/) では、コンパイル、カーネルへのロード、パケットの判定をそれぞれ検証します。

上の `--dsl-help` と `--dump-asm` の各コマンドは自動で終了し、ファイルやカーネルのリソースを作成しません。
キャプチャの開始や停止、pcap の確認は [netns での自動検証](netns-capture.md) を参照してください。
[XDP キャプチャを手動で試す](../handtest.md)では、テスト用プログラムの入口と出口を観測します。

</div>
