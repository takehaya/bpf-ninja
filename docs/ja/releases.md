# リリース履歴

0.33.0 以降の各リリースで、利用者に関わる変更を新しい順に並べています。
それより前のリリースと、すべてのコミットの一覧は [GitHub Releases](https://github.com/takehaya/bpf-ninja/releases) にあります。

## 0.40.0 (2027-01-02)

- フィルタに書けるトンネルが増えました。`geneve/nsh`、`geneve/mpls`、`nsh/nsh`、MPLS in IP（`ipv4/mpls`、`ipv6/mpls`、`srv6/mpls`、`ah/mpls`）、MPLS in UDP（`udp/mpls`）、GRE in UDP（`udp/gre`）です。0.38.0 からはエラーでした。
- 引用されたパケットを読める ICMP エラーの種類が増えました。たとえば `eth/ipv4/icmp[type == TIME_EXCEEDED]/ipv4[dst == 192.0.2.1]` で、192.0.2.1 宛ての traceroute に対する応答を選べます。[ICMP エラーが引用するパケット](dsl-usage.md#icmp-エラーが引用するパケット)を参照してください。
- `(vxlan|geneve)` のようなグループの次に、確かめる欄がある側とない側が混ざる層を書けるようになりました。`udp/(vxlan|geneve)/eth` がその例です。
- 繰り返しの層やオプションをいくつも読むフィルタを、Linux 6.18 以降でも読み込めるようになりました。以前は、一部をカーネルが `BPF program is too large` で断っていました。
- XDP ネイティブモードで、`eth/nsh/mpls*/ipv4?/ipv6` のように途中の層を省略できるフィルタを、Linux 6.1 から 6.15 でも読み込めるようになりました。

動作の変更:

- `geneve/eth` は、protocol type が Ethernet（0x6558）の Geneve パケットだけに一致します。以前は、IPv4、IPv6、NSH、MPLS を運ぶ Geneve パケットにも一致していました。この欄を 0 のまま送る送信元のパケットには一致しなくなります。
- 新しく読むようになった種類の ICMP エラーは、ICMP メッセージの先頭から 8 バイト以上あるパケットだけが `eth/ipv4/icmp` や `eth/ipv6/icmp6` に一致します。以前は、それより短いものにも一致していました。

[0.40.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.40.0)

## 0.39.0 (2026-12-30)

- 暗号化しない ESP トンネル（NULL encryption）の中の IP パケットを、`eth/ipv4/esp[spi == 0x1001]/ipv4/tcp` のように調べられるようになりました。0.38.0 では、`esp/ipv4` と `esp/ipv6` はエラーでした。SPI を書かないと、暗号化されたパケットの一部にも偶然一致するので、SPI でトンネルを絞ってください。[暗号化しない ESP](dsl-usage.md#暗号化しない-esp)を参照してください。

[0.39.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.39.0)

## 0.38.0 (2026-12-29)

- IP パケットの中の IP パケットを調べるフィルタが、関係のない通信に一致しなくなりました。以前の `eth/ipv4/ipv6`、`eth/ipv6/ipv4`、`eth/ipv6/srv6/ipv6` は外側のプロトコル番号を確かめず、たとえば送信元ポート 24576 の TCP にも一致していました。これらで取り込んだパケットや集計の結果には、関係のない通信が混ざっている可能性があります。
- `eth/vlan*/mpls?` のように、繰り返しの層の直後に省略できる層を書いたフィルタを、Linux 6.1 から 6.15 でも読み込めるようになりました。

動作の変更:

- 2 つのプロトコルをつなげられるのは、外側と内側の組み合わせが Kunai に定義されている場合だけになりました。以前は、定義のない組み合わせも一部を受け付けていました。エラーには、内側のプロトコルの前に書けるものを表示します。
  - VXLAN が運ぶのは Ethernet なので、`vxlan/ipv4` は `vxlan/eth/ipv4` と書いてください。
  - `esp/ipv4`、`esp/ipv6`、`geneve/nsh` もエラーになります。こうしたパケットは実在しますが、Kunai にはまだ定義がありません。
- `icmp/ipv4` が ICMP のエラーに引用されたパケットを読むのは、タイプ 3 と 5 だけです。`icmp6/ipv6` ではタイプ 2 だけです。
- 自作の `.p4` 定義には、前に書けるプロトコルごとに定数が 1 つ必要です。`KUNAI_<CHILD>_<PARENT>_NO_CHECK = true` と書くと、これまでどおりその組み合わせを受け付けます。[P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md)を参照してください。

[0.38.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.38.0)

## 0.37.0 (2026-12-29)

- Kunai で `quic` を使えるようになりました。`eth/ipv4/udp/quic[form == LONG, long.version == 1]` のように、long header のバージョンや connection ID の長さを条件にできます。QUIC かどうかは UDP のポート 443 だけで判断するので、同じポートを使うほかの通信にも一致することがあります。
- `quic` はラベルの名前に使えなくなりました。`eth/ipv4/udp@quic where quic.dport == 443` は、`eth/ipv4/udp@q where q.dport == 443` のように書き換えてください。
- 自作の `.p4` 定義では、次の点が変わります。
  - 長さがパケットごとに変わる部分の後ろにあるヘッダーを、正しい位置から読むようになりました。以前は、エラーを出さずに違う位置を読んでいました。付属のプロトコルには影響していません。
  - これまで読み込めた定義の一部を断るようになりました。直し方はエラーに表示します。たとえば `reject` で終わらない経路では、必ずそのプロトコル自身のヘッダーを extract する必要があります。

[0.37.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.37.0)

## 0.36.3 (2026-12-28)

- 6.6.15 より古い Linux で、一部のフィルタがエラーを出さずに誤った判定をする不具合を直しました。条件に合うパケットを取りこぼすことがあり、`not (...)` を付けた条件では、合わないパケットを通すことがありました。古いカーネルで次のフィルタを使っていた場合、取り込んだパケットや集計の結果が正しくない可能性があります。
  - IPv6 と GTP の拡張ヘッダーを 2 以上の番号で読む条件（例: `ipv6.exts[2].next_header == 60`）と、拡張ヘッダーに対する `any()` や `all()`
  - IPv4 か Geneve のオプションを 1 つのフィルタで 2 つ読む条件（例: `ipv4.options.ROUTER_ALERT.exists and ipv4.options.RR.exists`）
  - `mpls{4,8}` のように、繰り返すヘッダーに最小の個数を付けた条件

[0.36.3 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.3)

## 0.36.2 (2026-12-28)

コマンドの動作は 0.36.1 と同じです。ドキュメントを追加しました。

- [定番カウントレシピ](examples/stat-recipes.md)で、パケットを保存せずに呼び出し回数とバイト数を数える例を、コマンドと出力の組で紹介します。
- 使い方の 2 章で、キャプチャとカウントの使い分けを説明します。

[0.36.2 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.2)

## 0.36.1 (2026-12-27)

- `inject-run` は、一度も付けられなかったカウンタについて、数がない理由を表示します。
- `stat del` と `stat add --replace` は、結果を書き出せなかったときも、カウンタを変更したことと、数が不完全なことを知らせます。
- `--stat` のエラーが、直し方を具体的に示すようになりました。たとえば、パケットのフィールドを使う式にフィルタがないときは、そのまま使えるフィルタの書き方を案内します。

[0.36.1 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.1)

## 0.36.0 (2026-12-27)

- `--stat` で、パケットを保存せずに呼び出し回数とバイト数を BPF map で数えられます。`inject-run` を使うと、プログラムをロードした時点から数えます。[呼び出し回数とバイト数を数える](cli/stat.md)を参照してください。
- フィルタで使えるプロトコルが 18 個増えました。AH、BFD、BGP、DHCP、DNS、IS-IS、LACP、LLC、LLDP、OSPF、PIM、PPPoED、PPPoES、RARP、SNAP、STP、VRRP、WireGuard です。[同梱プロトコルの一覧](cli/generated/protocols.md)を参照してください。
- フィルタに、パケットの長さを表す `pkt_len()` と、`icmp[type == ECHO_REQUEST]` のような名前付きの定数を書けます。
- pcapng に、時刻の基準となる時計と観測したプログラムを記録します。`merge` は、入口と出口のパケットを対応付けるオプションを残します。

動作の変更:

- `ipv6` か `gtp` で終わるフィルタは、拡張ヘッダーが途中で切れているパケットや、形式が正しくないパケットに一致しなくなりました。
- tail call を行うプログラムの観測で Linux 6.19 から 7.2.5 がパニックするおそれのあるロード（CVE-2026-92485）を断ります。`__int128` の引数を持つ関数も、正しく扱えない x86 カーネルでは断ります。
- 引数の位置を確認できない関数では、`--arg-filter`、`--arg-echo`、`--record` を断ります。以前は、static 関数で警告なしに別の引数を読むことがありました。

[0.36.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.0)

## 0.35.0 (2026-12-16)

- キャプチャと `inject-run` の対象に、flow dissector、LWT、sk_reuseport、socket filter、sock_ops、sk_skb、sk_msg が加わりました。[観測点と対象を選ぶ](cli/capture.md)を参照してください。
- `--netns` でネットワーク名前空間の flow dissector を、`--sockmap` で sockmap に付いたプログラムを選べます。

動作の変更:

- フィルタは、`tcp.dport == 010` のように 0 で始まる 10 進数を断ります。以前は 8 進数として読み、8 と比べていました。8 進数は `0o` を付けて書きます。

[0.35.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.35.0)

## 0.34.2 (2026-12-08)

- プログラムの出口で保存したファイルを `merge` で結合しても、すべての verdict のインターフェースが残ります。
- `merge` は、壊れた pcapng ブロックをエラーとして報告します。以前は、壊れ方によってはクラッシュしました。

[0.34.2 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.34.2)

## 0.34.1 (2026-12-02)

- `inject-run --validate-regions` が、制限時間を過ぎても検証プログラムの出力を待ち続けることがなくなりました。

[0.34.1 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.34.1)

## 0.34.0 (2026-12-01)

- `inject-run --validate-regions` は、書き換えたプログラムをロードする前に、もう 1 つの独立した検査にかけます。検査を通らなければ、既定では元のプログラムをロードします。[診断・検証・制約](inject-operations.md)を参照してください。

[0.34.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.34.0)

## 0.33.1 (2026-11-24)

動作の変更:

- `--ringbuf-size` に指定できるのは、1 から 2048（MiB）までの 2 のべき乗だけです。以前は、大きすぎる値が何も知らせずに小さいバッファになり、0 や負の値は既定値になっていました。

[0.33.1 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.33.1)

## 0.33.0 (2026-11-22)

- `inject-run` で、helper とカーネル関数の呼び出しにも hook を付けられます。プログラムの呼び出しをすべて一覧にし、そのまま使えるルールも書き出します。[inject-run の基本とルールの書き方](inject-run-guide.md)を参照してください。
- `inject-run` の対象に、cgroup_skb、netfilter、デバイスに結び付いた XDP プログラムが加わりました。
- 生成した hook でのキャプチャは、後からロードされたプログラムの同じ hook も追います。`--arg-filter` が比べた値は、パケットのコメントに残ります。[生成したフックでパケットを取得する](inject-hook-capture.md)を参照してください。
- `--arg-filter` で、`q->imsi` のように、ポインター引数が指す構造体のメンバーを比べられます。
- フィルタで PFCP、SCTP、ARP、NSH、ERSPAN、IGMP を使えます。

動作の変更:

- `stack_lowest_offset` か `frame_rounding` を含むルールを断ります。この 2 つのキーは削除してください。値は `inject-run` が求めます。
- `inject-run` がローダーを止めるのは、プログラムか BTF をロードするときだけになりました。`--stop-every-syscall` を付けると、以前の動作に戻ります。
- `--snaplen` で短くしたパケットでも、pcapng に元の長さを記録します。

[0.33.0 のすべての変更](https://github.com/takehaya/bpf-ninja/releases/tag/v0.33.0)
