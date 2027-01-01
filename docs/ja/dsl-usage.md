# フィルタ式の書き方と実例

<a id="bpf-ninja-dsl-利用ガイド"></a>bpf-ninja は既定でフィルタ式を Kunai DSL としてコンパイルします。tcpdump/cbpfc では書きにくい多段カプセル化を、プロトコルスタックの形のまま記述できます。対象には GTP-U over UDP、MPLS label stack、VXLAN inner Ethernet などが含まれます。

このドキュメントは利用者向けです。formal な EBNF と例文表は [DSL 文法定義](./dsl-grammar.md) にあります。新しいプロトコル vocab を書きたい場合は [vocab 作成ガイド](./dsl-vocab-authoring.md) を参照してください。

[capture の選択](cli/capture.md)、[出力と完了](cli/output.md)、[set の操作](cli/sets.md)、[キャプチャのレシピ](examples/capture-recipes.md) は別のガイドです。
このページはフィルタ式の構文と意味を説明します。
問題の切り分けは [トラブルシューティング](troubleshooting.md)、トンネル式の確認は [トンネル式の確認](examples/tunnel-filters.md) を参照してください。

## クイックスタート

```bash
sudo bpf-ninja -i veth0 "eth/ipv4/tcp[dport==443]"
```

- DSL が default で、既定の静的ビルドは libpcap 不要です。
- tcpdump/cBPF 構文の `--cbpf` には `enable_libpcap` 版の配布バイナリ、または `CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja` で作ったバイナリが必要です。既定ビルドでは DSL の利用か再ビルドを案内するエラーになります。
  - ソースからのビルドには libpcap 開発パッケージ、実行時には libpcap が必要です。
  - legacy 扱いのため、実行のたびに `warning: --cbpf selects the legacy cBPF path; prefer the default DSL.` を stderr に出力します。
- フィルタ式は位置引数として末尾に渡します。
- 既存の `-w pcap`、`-c count`、`--mode entry/exit/xdp` などはすべて DSL でも使えます。

観測点 (`--mode`) と target の選び方は [capture の選択](cli/capture.md) で説明しています。
フィルタ式を書くときに target の種類が関係するのは、chain の起点です。

- L2 開始の target (`xdp`、`tc`、`socket-filter`) では packet は Ethernet ヘッダから始まります。chain は `eth/...` で始めます。
- L3 開始の target (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) では packet は IP ヘッダから始まります。`ipv4/...` か `ipv6/...` で始めます。`eth/...` は警告になり誤った位置を読みます。
- L7 ペイロードの target (`sk-skb`、`sk-msg`) には L2/L3 ヘッダがありません。`where action == SK_PASS` のように layer chain を省いて書きます。

## 文法

### Layer chain

レイヤをスラッシュで連結します。

```
eth/ipv4/tcp
eth/ipv6/icmp6
eth/ipv4/udp/vxlan/eth/ipv4/tcp     # 内側 Ethernet を再度展開
eth/ipv4/udp/gtp/ipv4/tcp           # GTP-U の内側 IP
```

レイヤごとに、親として指定できるプロトコルが vocab で決まっています。
たとえば `udp/gtp?/ipv4` では GTP-U の直後にも UDP の直後にも IPv4 を指定できます。
UDP の直後ではポート番号に関係なく IP バージョンを調べます。
ポートを絞るには UDP に述語を付けます。
組み合わせとフィールドは [同梱プロトコル全一覧](cli/generated/protocols.md) にあります。

| 名前 | 用途 | 補足 |
|---|---|---|
| `eth` | Ethernet II | DIX 形式、14 byte |
| `ipv4`、`ipv6` | L3 | `ipv4`、`ipv6`、`srv6` の後ではプロトコル番号（4 または 41）、`mpls`、`gtp`、`udp`、`esp` の後では version で IPv4 と IPv6 を識別します。 |
| `tcp`、`udp` | L4 | |
| `icmp`、`icmp6` | タイプ、コード、メッセージ別の aux ヘッダーを読めます。`echo_req`、`echo_rep`、`param` は共通です。ICMPv4 には `unreach` と `redirect`、ICMPv6 には `ptb`、`ns`、`na`、`ra` もあります。 | `icmp/ipv4`（タイプ 3、5、11、12）と `icmp6/ipv6`（タイプ 1〜4）は 8 バイトのヘッダーに続く引用パケットを読みます。Echo の ID は `icmp[echo_req.id == 0x1234]`、NDP のターゲットは `icmp6[ns.target == fe80::1]` で指定できます。 |
| `vlan`、`qinq` | 802.1Q / 802.1ad | `qinq` は `eth/qinq/qinq` や `eth/vlan/qinq` のように重ねて書けます。 |
| `cw` | EoMPLS Control Word | |
| `mpls` | ラベルスタック（詳細は後述） | `ipv4`、`ipv6`、`srv6`、`ah` の直後ではプロトコル番号 137、`udp/mpls` では宛先ポート 6635、`geneve/mpls` では `protocol_type` 0x8847 に一致します。 |
| `gre`、`vxlan`、`geneve` | encapsulation | `udp/gre` は宛先ポート 4754 に一致します。VXLAN では `vxlan/eth/ipv4` と書きます。Geneve の `protocol_type` が 0x6558 なら `geneve/eth`、0x0800 なら `geneve/ipv4`、0x86DD なら `geneve/ipv6` と書きます。 |
| `esp` | IPsec ESP (IPv4 / IPv6 / AH / SRH の protocol 50、または UDP 4500 の NAT-T) | 平文の固定 8 B (`spi`、`seq`) だけを読みます。UDP 4500 で IKEv2 Non-ESP Marker を除外するには `esp[spi != 0]` を使います。中身が暗号化されている場合、chain は `esp` で終えます。暗号化しないトンネルは `esp/ipv4` と `esp/ipv6` で読めます（[暗号化しない ESP](#暗号化しない-esp)）。 |
| `gtp` | GTP-U (固定 8 B + E/S/PN flag で optional 4 B + ext header 列) | |
| `srv6` | SRH (固定 8 B + segment list) です。segment list は `srv6.segments[N]` で aux header stack として参照できます。 | |
| `pfcp` | PFCP (UDP 8805) です。固定 4 B の後に、S flag によって node 形式 (`pfcp.node`、4 B) か session 形式 (`pfcp.sess`、SEID 付き 12 B) の aux header が続きます。IE は解析しません。 | |
| `sctp` | SCTP です。共通ヘッダ 12 B と、最初の chunk の header (`sctp.chunk`、4 B) を読みます。2 つ目以降の chunk は読みません。 | |
| `arp` | IPv4 の ARP (28 B、eth / vlan / qinq の ethertype 0x0806) です。hlen = 6 かつ plen = 4 でなければ reject します。htype と ptype は検査しません。 | |
| `nsh` | NSH (base + service path header の 8 B) です。MD type 1 は context 16 B を `nsh.md1` で読めます。MD type 2 は length 分の TLV を読み飛ばします。 | `geneve/nsh` は `protocol_type` 0x894F に一致します。`next_proto` に応じて IPv4 (1)、IPv6 (2)、Ethernet (3)、次の NSH (4)、MPLS (5) へ進みます。 |
| `erspan` | GRE 上の ERSPAN type II (0x88BE) / III (0x22EB) です。GRE の sequence-number bit が必須で、type I は対象外です。共通 4 B の後に `erspan.v2` (4 B) か `erspan.v3` (8 B、O bit で subheader 8 B をスキップ) を読みます。type III は FT = 0 の Ethernet のみ対象です。 | |
| `igmp` | IGMP v2 / v3 の共通 8 B (`type`, `max_resp_code`, `checksum`, `group`) です。v3 report では `max_resp_code` を Flags として読みます。v3 report の group record と v3 query の拡張部は読みません。 | |
| `ah` | IPsec AH (IPv4 / IPv6 / SRH の protocol 51) です。固定 12 B (`next_header`、`payload_len`、`reserved`、`spi`、`seq`) を読み、ICV の `(payload_len - 1) * 4` B を読み飛ばします。暗号化されないので、`eth/ipv4/ah/tcp` のように次の layer へ進めます。 | tunnel mode は `eth/ipv4/ah/ipv4/tcp` と書きます。`ah` の直後に `ah` は書けません。 |
| `pim` | PIM version 2 の共通 4 B (`version`、`type`、`reserved`、`checksum`) です。message の本体は読みません。 | version は検査しません。`pim[version == 2, type == 0]` のように書きます。 |
| `vrrp` | VRRPv2 / VRRPv3 / CARP (IP protocol 112) の共通 8 B です。`version`、`type`、`vrid`、`priority`、`count`、`adver_int`、`checksum` を読みます。virtual IP address の列は読みません。 | `adver_int` は 4〜5 byte 目の 16 bit です。VRRPv3 の間隔は `adver_int[4:16]`、VRRPv2 の間隔と CARP の advbase は `adver_int[8:16]` で読みます。CARP の vhid は `vrid`、demotion は `adver_int[0:8]` です。 |
| `rarp` | RARP (28 B、eth / vlan / qinq の ethertype 0x8035) です。形は `arp` と同じで、hlen = 6 かつ plen = 4 でなければ reject します。 | request は `rarp[oper == 3]`、reply は `rarp[oper == 4]` です。 |
| `pppoed` | PPPoE discovery (ethertype 0x8863) の 6 B (`version`、`type`、`code`、`session_id`、`length`) です。tag は読みません。 | PADI は `pppoed[code == 0x09]` です。 |
| `pppoes` | PPPoE session (ethertype 0x8864) です。PPPoE の 6 B と PPP の Protocol field (`ppp_proto`、16 bit) を合わせた 8 B を読みます。`ppp_proto` によって ipv4 / ipv6 / mpls へ進みます。 | LCP などの制御 protocol は `pppoes[ppp_proto == 0xc021]` と書きます。1 byte に圧縮された `ppp_proto` は認識しません。 |
| `llc` | IEEE 802.2 LLC (802.3 長さ <= 0x05DC) の共通 3 B (`dsap`、`ssap`、`ctrl`) です。Novell raw 802.3 (0xFFFF) は reject します。`snap` / `stp` / `isis` / `ipv4`（両 SAP が 0x06、ctrl が 0x03）へ進みます。 | U / S / I 判定は `where llc.ctrl & 0xef == UI` や `llc.ctrl & 0x0f == RR` のように `ctrl` をマスクします。 |
| `snap` | IEEE 802.2 SNAP (LLC UI SAP 0xAA) の 5 B (`oui`、`pid`) です。OUI 0x000000 の `pid` から ipv4 / ipv6 / arp / rarp / vlan / lldp / lacp へ進みます。 | Cisco CDP などは `snap[oui == CISCO, pid == 0x2000]` と書きます。 |
| `stp` | Spanning Tree BPDU (LLC UI SAP 0x42) です。共通 4 B の後に CONFIG は `stp.cfg` (31 B)、RST / MST は `stp.rst` (32 B) を読みます。TCN は 4 B のみです。 | フラグや MAC は `stp[cfg.root_mac == ...]`、`where stp.rst.flags & PROPOSAL != 0` のように書きます。 |
| `isis` | IS-IS (LLC UI SAP 0xFE、NLPID 0x83) の共通 8 B です。`nlpid == 0x83` 以外 (CLNP / ES-IS など) は reject します。PDU 本体と TLV は読みません。 | L1 フィルタは `isis[pdu_type in [L1_LAN_IIH, PTP_IIH, L1_LSP, L1_CSNP, L1_PSNP]]` のように書きます。 |
| `lldp` | LLDP (ethertype 0x88CC / SNAP) の先頭 TLV ヘッダ 2 B (`tlv_type` 7 bit、`tlv_len` 9 bit) です。2 つ目以降の TLV と値は読みません。 | `lldp[tlv_type == CHASSIS_ID]` のように書きます。 |
| `lacp` | LACP (Slow Protocols ethertype 0x8809 / SNAP、subtype 0x01) の先頭 46 B (Actor / Partner TLV と Collector 最大遅延) です。`subtype != 0x01` は reject します。 | MAC や状態フラグは `lacp[actor_sys == ...]`、`where lacp.actor_state & SYNCHRONIZATION != 0` と書きます。 |
| `bfd` | BFD Control (UDP 3784 / 4784) の必須 24 B ヘッダです。BFD Echo (UDP 3785) と可変長 Authentication 領域は対象外です。 | `bfd[sta == UP]`、`where bfd.flags & POLL != 0` のように書きます。 |
| `dns` | DNS over UDP (port 53) の固定 12 B ヘッダ (`id`、`qr`、`opcode`、`rcode`、各件数) です。TCP プレフィックスや 12 B 以降のラベル名は読みません。 | `dns[qr == 1, rcode == NXDOMAIN]` のように書きます。 |
| `wireguard` | WireGuard (UDP 51820) の共通 4 B (`type` 1〜4) と種別ごとの aux (`init` / `resp` / `cookie` / `data`) です。index / counter はリトルエンディアン表現です。 | `wireguard[type == HANDSHAKE_INIT]` のように書きます (`type` で自己検証)。 |
| `ospf` | OSPF (IP protocol 89) の共通 14 B と `v2` (認証 10 B) / `v3` (instance_id 等 2 B) の aux です。version 2・3 以外は reject します。 | `ospf[version == V2, type == HELLO]` のように書きます。 |
| `dhcp` | DHCPv4 / BOOTP (UDP dport 67 / 68) の先頭 44 B (`chaddr_mac` まで) です。`sname`、`file`、DHCP Option 列は読みません。 | `dhcp[op == BOOTREPLY]`、`where dhcp.flags & BROADCAST != 0` のように書きます。 |
| `bgp` | BGP-4 (TCP 179) の共通 19 B (`marker`、`length`、`type` 1〜5) と `open` / `notif` の aux です (TCP セグメント単位のステートレス解析)。 | `bgp[open.my_as == 65001]`、`bgp[notif.error_code == CEASE]` のように書きます。 |
| `quic` | QUIC over UDP (port 443) の先頭 1 B (`form`、`fixed`、生の 2 bit の `long_type`) です。long header には `quic.long` (`version`、`dcid_len`)、`quic.dcid` (`id`。宛先 connection ID が 8 byte のときだけ)、宛先 connection ID の後ろにある `quic.scid` (`len`) が続きます。送信元 connection ID とその先は読みません。 | QUIC v1 の Initial は `quic[form == LONG, long_type == 0, long.version == 1]` と書きます。`long_type` の番号は version によって変わります。 |

`quic` の層は UDP の port だけで QUIC と判断するので、フィルタが QUIC 以外の通信に一致することがあります。

- port はどちらか片方で足ります。送信元か宛先の port が 443 の UDP パケットは、どれも一致する可能性があります。
- short header は payload が 1 byte あれば成立します。先頭の bit が 0 の payload はすべて short header とみなすので、`quic[form == SHORT]` は QUIC でない通信にも一致します。
- `fixed` の bit は検査しません。`fixed == 1` を加えると、QUIC 以外の通信の一部を除けます。ただし、RFC 9287 に合意した端点はこの bit を 0 にすることがあり、そのパケットには一致しなくなります。
- version が 0 (`long.version == 0`) のパケットは Version Negotiation です。このとき `long_type` はパケットの種類を表しません。
- v1 と v2 が定める connection ID の 20 byte の上限は検査しません。`quic.scid.len` より後ろは読まないので、送信元 connection ID の途中で終わるパケットにも一致します。

#### ICMP エラーが引用するパケット

元のパケットの宛先でエラーを絞り込むには、内側の IP ヘッダーを指定します。
例えば、192.0.2.1 宛ての traceroute に対する Time Exceeded 応答は `eth/ipv4/icmp[type == TIME_EXCEEDED]/ipv4[dst == 192.0.2.1]` で抽出できます。
表に挙げたエラーのタイプでは、キャプチャしたパケットに ICMP メッセージの先頭から少なくとも 8 バイトが必要です。
IPv4 の全長や IPv6 のペイロード長を参照しないため、リンク層のパディングも数えます。
例えば、4 バイトの Time Exceeded メッセージでも、直後に Ethernet のパディングが 4 バイト以上残っていれば `icmp[type == 11]` に一致します。

Parameter Problem の場合、`icmp.param.pointer`（8 ビット）と `icmp6.param.pointer`（32 ビット）は、元のパケットの先頭から問題の箇所までのバイト数を表します。

#### 暗号化しない ESP

`esp/ipv4` と `esp/ipv6` は、認証だけを行い暗号化しない ESP トンネル（NULL encryption、RFC 2410）の内側を読みます。
ESP のヘッダーには中身が暗号化されているかどうかの情報がないので、Kunai は内側の IP ヘッダーの形だけを調べます。
暗号化された中身も、偶然この検査を通ることがあります。
AES-CBC では、パケット 20 個に 1 個ほどが通ります。
Linux の AES-GCM では先頭の数バイトがトンネルごとに固定なので、トンネル 20 本に 1 本ほどで全パケットが通ります。

- トンネルは `eth/ipv4/esp[spi == 0x1001]/ipv4/tcp` のように SPI で絞ります。SPI はセキュリティアソシエーションを表す番号で、使っているアルゴリズムは `ip xfrm state` で確認できます。
- SPI が分からないときは、`eth/ipv4@outer/esp/ipv4@inner where outer.total_length - inner.total_length < 80` のように外側と内側の長さを比べます。暗号化されたパケットはほぼ除けますが、長いパディングが付いたパケットも外れます。
- AES-GMAC（RFC 4543）は内側のパケットの前に 8 バイトを置きます。Kunai はこれを読み飛ばさないので、内側のパケットを見つけられません。
- トランスポートモード（`esp/tcp`、`esp/udp`）はエラーです。中身を見分ける手がかりがヘッダーにありません。

### Quantifier

レイヤの後ろに付けます。連続出現を表します。

| 構文 | 意味 |
|---|---|
| (なし) | 必ず 1 回 |
| `?` | 0 または 1 回 (optional) |
| `+` | 1 回以上です。固定長 layer は bpf_loop で展開します。self edge を持つ parser-machine の layer は instance ごとに parser を展開します。上限の `<PROTO>_MAX_DEPTH` は ipv4 と nsh が 8、ipv6 が 4 です。 |
| `*` | 0 回以上で、先頭を peek して該当しなければスキップします。上限は `+` と同じです。 |
| `{n}` | ちょうど n 回で、静的にアンロールし、`{n,n}` と等価です。chain-end 信号を持たない proto で `{1,1}` ≡ `1` であることは、`spec/lean/Kunai/Laws.lean` の `one_eq_range_layer` として Lean で保証しています。mpls では `{1,1}` がスタックの終端も要求します。 |
| `{n,m}` | n〜m 回です。固定長 layer は m≤4 なら静的にアンロールし、それより大きければ bpf_loop を使います。self edge を持つ parser-machine の layer (ipv4、ipv6、nsh) は m≤8 まで書け、instance ごとに parser が動作します。 |
| `{n,}` | n 回以上です。上限は `+` と同じで、n が `<PROTO>_MAX_DEPTH` を超える式は型エラーになります。 |

- `{n,m}` で明示した m は `<PROTO>_MAX_DEPTH` に制限されません。`<PROTO>_MAX_DEPTH` が上限になるのは `+`、`*`、`{n,}` だけです。
- `{n,m}` の layer を `where` で参照するには `@label` を付けます。label は最後に match した header を指します。

例を示します。

```
eth/vlan?/ipv4/tcp                  # 任意 VLAN 1 段
eth/vlan{1,3}/ipv4/tcp              # VLAN 1〜3 段
eth/mpls+/ipv4/tcp                  # MPLS label stack (s-bit で終端)
eth/mpls{2,8}/ipv4/tcp              # MPLS 2〜8 段 (9 段以上のスタックには match しない)
eth/vlan*/ipv4/tcp                  # VLAN 0〜N 段
```

MPLS の s-bit のようにスタックの終端を示す印を持つ protocol では、quantifier の上限に達した header にその印がなければ packet を reject します。この規則は [Kunai 意味論の設計判断](../../spec/lean/DECISIONS.md) の D-024 で定めました。`eth/mpls{1,2}/ipv4/tcp` は 3 段以上のスタックに match せず、`mpls?` は MPLS が無いパケットか 1 段のスタックにだけ match します。`mpls+` と `mpls*` の上限は `MPLS_MAX_DEPTH` の 8 段です。終端の印を持たない `vlan` などでは上限に達したところで次の layer に進みます。

quantifier は欲張りで後戻りしません。終端の印を持つ protocol で `mpls?/mpls` や `mpls{1,4}/mpls` のように quantifier の直後に同じ protocol を書くと、後ろの `mpls` は match しません。`vlan+/vlan` のように上限の無い quantifier の後ろに同じ protocol を書いた形も、上限の段数より深いスタックにしか match しません。resolver はこれらの形に warning を出し、`mpls{1,2}` や `mpls{2,5}` のように 1 つの quantifier にまとめた書き方を示します。

#### tc で VLAN tag を扱う

図[-@fig:tc-vlan-reinsert] は、VLAN ID が 100 のタグを 1 枚持つフレームを tc ingress で受け取る例です。
カーネルは外側のタグを `skb` のメタデータに移します。
`--tc-vlan-reinsert` を付けるとフィルタは元のタグを読めますが、保存するパケットにはタグが入りません。

![単一タグのフレームでフィルタの入力とキャプチャ出力を比較](../figures/svg/tc-vlan-reinsert-ja.svg){#fig:tc-vlan-reinsert width=145mm}

##### 既定の動作と `--tc-vlan-reinsert` を比べる

既定では filter は kernel が持つ byte 列をそのまま見ます。`--tc-vlan-reinsert` を付けると、bpf-ninja は metadata の tag を filter に渡す byte 列の MAC アドレスの直後に戻します。これにより、filter を回線上のフレームどおりに書けます。

```sh
sudo bpf-ninja -p "$TC_PROG_ID" --tc-vlan-reinsert 'eth/vlan[tci==100]/ipv4/tcp[dport==443]' -w vlan100.pcapng
```

| フレーム | 既定の tc | `--tc-vlan-reinsert` |
|---|---|---|
| タグなし | `eth/ipv4/tcp` が match します。 | `eth/ipv4/tcp` が match します。 |
| 802.1Q (単一タグ) | 外側 tag は metadata に移ります。`eth/ipv4/tcp` が match し、必須の `eth/vlan/…` や `eth/vlan[tci==100]/…` は compile 時の型エラーになります。 | 外側 tag を byte 列に戻します。`eth/vlan[tci==100]/ipv4/tcp` が match し、`eth/ipv4/tcp` は match しません。 |
| QinQ (S-tag + C-tag) | 外側の S-tag だけが metadata に移り、内側の C-tag は byte 列に残ります。`eth/vlan?/ipv4/tcp` の `vlan` が C-tag に match し、`eth/ipv4/tcp` は match しません。 | S-tag を byte 列に戻します。`eth/qinq/vlan/ipv4/tcp` で S-tag と C-tag の両方を回線どおりに判定できます。 |
| トンネル内側の VLAN | 制約の対象外です。たとえば `eth/ipv4/udp/vxlan/eth/vlan[tci==100]/ipv4/tcp` はそのまま書けます。 | そのまま書けます。 |

既定の tc でも optional にした `eth/vlan?/ipv4/tcp` は書けます。optional な外側 tag の field を bracket や `where` で読むこともできますが、読めるのは byte 列に残っている tag だけです。単一タグのフレームでは `vlan?` は不在になり、`vlan[tci==100]?` は評価されず、`where vlan.tci == 100` は false になります。QinQ のフレームでは `eth/vlan[tci==100]?/ipv4/tcp` や `where vlan.tci == 100` が内側の C-tag を読みます。

タグなし、単一タグ、S-tag + C-tag のフレームにまとめて match させたいときは、`eth/qinq?/vlan?/ipv4/tcp` と書きます。既定の tc では必須の `(vlan|qinq)` が compile 時のエラーになり、alternation には `?` を付けられないためです。

##### 方向とほかの hook での扱いを知る

- ingress では、外側の tag が常に metadata に移ります。
- egress では、既定の `reorder_hdr on` の VLAN デバイスから送られたフレームの tag は metadata にあります。一方、packet socket に tag 付きで書き込まれたフレームでは、tag が byte 列に残ります。`--tc-vlan-reinsert` を付けると、後者は byte 列をそのまま使うため、filter からはどちらも同じフレームに見えます。
- metadata に移るのは root の `eth` 直後の外側 tag 1 枚だけです。トンネルの内側の tag は既定のままでも byte 列から読めます。
- L3 開始の hook (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) と L7 hook (`sk-skb`、`sk-msg`) では、外側 VLAN tag は関係しません。

##### キャプチャ出力と併用できない指定を知る

- 既定でも `--tc-vlan-reinsert` でも、capture される byte 列は kernel が持っているもので、metadata の tag は含みません。
- `--tc-vlan-reinsert` を付けたとき、`capture vlan` のように layer で長さを決める capture は 4 byte 多めに取ります。
- `--cbpf` の pcap 形式フィルタは常に kernel が持つ byte 列を対象にします。そのため、bpf-ninja は `--tc-vlan-reinsert` と `--cbpf` の併用を拒否します。
- static な `--func` でコンテキストを `bpf_probe_read_kernel` で読む経路では、filter に `--tc-vlan-reinsert` を付けると拒否します。

### Predicate

`[field==value]` で同レイヤのヘッダフィールドに条件を付けます。カンマ区切りで複数条件を書くと AND になります。

```
eth/ipv4/tcp[dport==443]
eth/ipv4[src==10.0.0.1, dst==192.168.1.0/24]/tcp   # 複数フィールド (AND)
eth/ipv4/tcp[sport==12345, dport==443]              # port の両端を指定
eth/ipv4[ttl==64]/icmp[type==8]                     # 異なるレイヤに別々の predicate
eth/ipv6/tcp[sport==80]
eth/ipv6[src==2001:db8::/32]/tcp                   # IPv6 CIDR
eth/ipv6[dst==fe80::1]/udp                         # IPv6 アドレス
eth[dst==de:ad:be:ef:00:01]/ipv4/tcp               # MAC アドレス
```

サポートする演算子は `==`、`!=`、`<`、`<=`、`>`、`>=` です。

値には整数リテラル (10 進 / `0x` 16 進 / `0o` 8 進) とアドレス・CIDR を書けます。アドレスと CIDR は IPv4 (`10.0.0.1`)、IPv4 CIDR (`10.0.0.0/8`)、IPv6 (`fe80::1`)、IPv6 CIDR (`2001:db8::/32`)、MAC (`de:ad:be:ef:00:01`) に対応します。

field に名前付き定数があれば、整数の代わりに名前を書けます。名前と値は `bpf-ninja --dsl-help tcp` のように protocol を指定すると一覧できます。

```
eth/ipv4/icmp[type == ECHO_REQUEST]                 # icmp[type == 8] と同じ
eth/ipv4/icmp[type in [ECHO_REQUEST, ECHO_REPLY]]
eth/ipv4/tcp[flags == SYN]                          # flags が SYN だけの packet
eth/arp[oper == REQUEST]
```

名前は大文字と小文字を区別します。`tcp[flags == SYN]` は SYN+ACK の packet には一致しません。flag が立っているかは `where` 節の `&` で調べます。

すべてのリテラルで `==` / `!=` が使えます。ordered な比較 (`<`、`<=`、`>`、`>=`) は整数リテラルと、IPv4 / IPv6 / MAC のアドレスリテラルで使えます。アドレスはワイヤ上のバイト列を符号なし整数として読んだ値で比べるので、`ipv4[src >= 128.0.0.0]` は最上位ビットが立つアドレスに一致します。CIDR は `==` / `!=` だけです。`where` 句のアドレスリテラルは `==` / `!=` だけで、順序比較は `int<128>(n)` のような整数リテラルで書きます。

#### in と bit slice を使う

`field in [...]` は候補のどれかに一致すれば真になる OR 条件です。候補には整数、範囲 `lo..hi`、アドレス、CIDR を書けます。アドレスと CIDR は `==` と同じ比較で、CIDR は prefix の一致です。

```
eth/ipv4/tcp[dport in [80, 443, 8000..8080]]       # 整数と範囲
eth/ipv4[dst in [10.0.0.1, 10.0.0.2]]/tcp           # IPv4 アドレスの列
eth/ipv4[src in [10.0.0.0/8, 192.168.1.1]]/tcp      # CIDR とアドレスの混在
eth/ipv6[src in [fc00::1, fc00::/16]]/tcp           # IPv6
eth[src in [aa:bb:cc:dd:ee:01, 11:22:33:44:55:66]]/ipv4/tcp
eth/ipv6/srv6[segments[1].addr in [fc00::1, fc00::2]]/tcp
```

`in [...]` と比較演算は bit-slice した field にも使えます。たとえば `ipv6[dst[96:128] in [10.0.0.1, 10.0.0.2]]` は下位 32 bit を IPv4 アドレスの列と比べます。

- 48 bit や 128 bit の field では、整数はその整数を値とするアドレスとして比べます。`eth[src in [11:22:33:44:55:66, 5]]` や `eth[src == 5]` の `5` は `00:00:00:00:00:05` と同じです。範囲の候補も field のバイト列を big endian の数として比べ、`eth[src in [0x667788990000..0x66778899ffff]]` は `66:77:88:99:00:00` から `66:77:88:99:ff:ff` までに一致します。範囲の端は 2^64-1 までの整数なので、128 bit の field では上位 64 bit が 0 のアドレスだけが範囲に入ります。
- byte 境界に揃わない slice は数として読み、アドレスの値と比べます。`ipv6[dst[92:124] == 10.0.0.1]` は `dst` の 92 bit 目から 32 bit を `10.0.0.1` と比べます。64 bit 以下の slice は `ipv6[dst[60:124] == 0xa00000]` のように 9 byte にまたがっていても読めます。
- byte 境界で始まらない field や option の field もそのまま slice できます。IPv6 の DSCP は `ipv6[traffic_class[0:6] == 46]` や `ipv6[traffic_class[0:6] in [40..47]]` と書けます。Geneve の OVN option の 15 bit の `ingress_port` も、`geneve[ovn.ingress_port == 7]` や `geneve[ovn.ingress_port in [1, 7]]` と書けます。

#### aux header と option を参照する

Aux header field にも bracket 内でアクセスできます。GTP-U の opt block を例に示します。

```
eth/ipv4/udp/gtp[opt.next_ext == 0]/ipv4/tcp     # GTP の auxiliary header opt の next_ext field
```

ただし `gtp.exts` や `srv6.segments` などの aux header stack には index または `where any/all(...)` が必要です。詳細は §Where 節を参照してください。

TCP / IPv4 / Geneve の option (`tcp[mss.value == 1460]` や `ipv4[rr.pointer == 4]` など) も bracket で参照できます。parser が option 領域を走査して位置を決めるため、これらの条件は走査の後に評価します。option が無いパケットでは条件は偽になり、`!=` も成り立ちません。

bracket 内でも `where` 句と同じく `tcp[options.MSS.value == 1460]` と書けて、`tcp[mss.value == 1460]` と同じ条件になります。SACK の block のように option の中にある stack は `tcp[options.SACK.blocks[0].left == 5]` のように option を経由して書きます。`tcp[blocks[0].left == 5]` は型エラーです。option の長さに収まらない index の entry は無いものとして扱います。

TCP で 2 種類以上の option を参照するフィルタは、option の条件をすべて `==` で書いたときだけ受け付けます。条件は bracket と `where` 句のどちらに書いてもかまいません。詳しい条件は後の [複数の TCP option を参照する条件を書く](#複数の-tcp-option-を参照する条件を書く) で説明します。IPv4 と Geneve の option にはこの制限がありません。

### Where 節

レイヤチェーンの後に `where <expr>` を付けて、より広い条件を書きます。

```
eth/ipv4/tcp where tcp.dport == 443 or tcp.dport == 80
eth/ipv4/tcp where ipv4.total_length > 100 and tcp.dport == 443
eth/ipv4/tcp where action == XDP_DROP            # exit mode 限定
```

#### 演算子

| 種類 | 演算子 |
|---|---|
| 比較 | `==`, `!=`, `<`, `<=`, `>`, `>=` |
| 算術 | `+`, `-`, `*`, `/`, `%` |
| bit 演算 | `&`, `\|`, `^`, `<<`, `>>` |
| 論理 | `or`, `and`, `not` (`&&`/`\|\|` も可) |
| カッコ | `(`, `)` |

TCP の flag のような bit は `&` で検査します。名前付き定数は、同じ比較にある field のものを書けます。

```
eth/ipv4/tcp where tcp.flags & SYN != 0             # SYN が立っている
eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN   # SYN が立ち、ACK は立っていない
eth/ipv4/tcp where tcp.flags & (FIN | RST) != 0     # FIN か RST が立っている
eth/ipv4/tcp where ipv4.flags & DF != 0             # 分割禁止 (DF)
eth/ipv4/tcp where tcp.flags & SYN != 0 and ipv4.flags & DF != 0   # 比較ごとに field が決まる
```

1 つの比較に書ける名前付き定数は、1 つの定数の表の分だけです。表が同じ field なら、`outer.flags == inner.flags | DF` のように 1 つの比較で複数参照できます。表が同じとは、名前と値の並びが宣言順まで含めて一致することで、一致していれば別の enum の field でもかまいません。`tcp.flags` と `ipv4.flags` は表が異なるので、両方の定数を使うときは、最後の例のように比較を分けて `and` でつなぎます。

IPv6 アドレス (`Int<128>`) の算術は `+` と `-` だけです。素の整数リテラルは 64 bit までなので、2⁶⁴ 以上の定数は `int<128>(10 進の値)` で書きます。

```
eth/ipv6/tcp where ipv6.src + int<128>(18446744073709551616) == ipv6.dst
eth/ipv6/srv6/tcp where srv6.segments[0].addr + 1 == srv6.segments[1].addr
eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == 2
```

segment のような 16 byte の aux field も、primary の `ipv6.dst[64:128]` と同じく `[0:64]` や `[64:128]` の slice で 64 bit の値として読めます。静的 index でも動的 index でも同じで、bracket predicate の中でも使えます。`srv6[segments[1].addr[0:64] == 0xfc00000000000000]` のように、64 bit までの値と比べられます。

IPv4 / IPv6 / MAC のアドレスリテラルと CIDR は slice 後の幅と比べます。`ipv6.dst[96:128] == 10.0.0.1` や `ipv6.dst[96:128] == 10.0.0.0/8` のように、IPv6 アドレスの下位 32 bit を IPv4 のリテラルと比較できます。逆に `ipv6.dst[64:128] == fc00::2` は 64 bit の slice と 128 bit のリテラルなので型エラーになります。byte 境界で始まらない、または終わらない slice も、IPv4 や MAC のリテラル、IPv4 の CIDR と比べられます。`ipv6.dst[92:124] == 10.0.0.1` のように、slice は数として読みます。

算術ネストは MVP では 16 段までです。それを超えると `ErrNotImplemented` になります。上限は `maxArithDepth` 定数で管理されています。比較の両辺がともに 16 段のときも、片方の値を退避する場所が無いので `ErrNotImplemented` です。`Bool == Bool` の内側では外側の真偽値の退避に 1 段ずつ使うので、その分だけ浅くなります。`Bool == Bool` 自体の入れ子は 11 段までです。

#### パケット長 `pkt_len()`

`where` 句の算術式では、組み込み関数 `pkt_len()` (`Int<32>`) でパケット全体のバイト長を参照できます。512 byte の scratch 上限や `sk_buff` の線形ヘッド長で切り詰められる前の全長を返し、レイヤ無しの式でも使えます。

```
where pkt_len() > 1500                                    # 1500 byte 超のパケット
eth/ipv4/tcp where ipv4.total_length + 14 != pkt_len()    # IPv4 長とフレーム長の不一致
```

`--tc-vlan-reinsert` 有効時にメタデータの外側 VLAN タグが戻されたフレームでは、再挿入した 4 byte を含む wire 長を返します。multi-buffer XDP (`BPF_F_XDP_HAS_FRAGS`) の tracing 対象では、`orig_len` と同じく線形部の長さだけを数えます。`pkt_len` は予約語ではないため、独自 `.p4` プロトコルのフィールド名としてもそのまま使えます。

#### 読めるのはパケットの先頭 512 byte まで

filter が読めるのはパケットの先頭 512 byte (`codegen.ScratchBufSize`) までです。fentry / fexit / tc ではこの分だけを scratch にコピーして読むため、そこから先の layer や field は match しません。`--mode xdp` はパケットを直接読むため、固定長の layer だけの chain なら 512 byte より先も読めます。

一方、可変長の walk は host に関係なく 512 byte で打ち切られます。対象は IPv4 / TCP の option 領域、IPv6 拡張ヘッダ、SRv6 の segment list、GTP-U の extension header です。walk が 512 byte を越えるパケットや、walk より後ろの layer / field が 512 byte を越えるパケットは reject されます。

[SRv6 の検証例](dsl-semantics.md#srv6-で読み取り上限を確かめる)では、TCP ヘッダーの末尾が 512 バイトに収まる場合と超える場合で、Lean と BPF の判定を比べています。

#### フィールド参照

| 形 | 例 | 用途 |
|---|---|---|
| `proto.field` | `tcp.dport` | primary header の field (チェーン内 1 個のとき) |
| `@label.field` | `outer.src` | 同じ protocol が複数あるときの、ラベルによる識別 |
| `proto.aux.field` | `gtp.opt.next_ext` | 単発 auxiliary header の field |
| `proto.stack[N].field` | `srv6.segments[0].addr` | aux header stack の N 番目 (静的 index) |
| `proto.stack[expr].field` | `srv6.segments[srv6.last_entry].addr` | 動的 index (parent header field 由来) |
| `proto.options.NAME.field` | `tcp.options.MSS.value` | TCP/IPv4 option lookup |

stack の index は静的でも動的でも、抽出された要素数以上を指すとその要素は不在として扱われ、それを含む atom は `!=` でも false になります。要素数は srv6 なら `last_entry + 1` のように protocol が宣言した count field です。option の中の配列 (`tcp.options.SACK.blocks[i]` など) なら、その option の length byte です。それ以外は parser が push した数です。bracket predicate の静的 index も同じ規則です。

量化された layer や alternation の field は次の規則で参照できます。

| 形 | 振る舞い |
|---|---|
| `?` / `{0,1}` | layer が無いパケットでは、その field を含む atom は `==` でも `!=` でも false になります。不在か 100 以外を選ぶには `not (vlan.tci == 100)` と書きます。 |
| `{n,m>1}` / `+` / `*` | 複数 header にマッチしうるため、素の proto 名は ambiguous エラーになります。`@label` を付けると最後にマッチした header を指し、`eth/mpls@m{1,8}/ipv4/tcp where m.label == 7` のように書けます。 |
| `{0,0}` | header を 1 つも取らず、bracket の predicate も評価されません。label は束縛されないため `@label` を読む atom は false、素の proto 名はエラーです。次の layer は手前の layer から dispatch されるため `eth/mpls{0,0}/mpls/ipv4/tcp` は `eth/mpls/ipv4/tcp` と同じで、`capture` の対象にすると手前の layer までを取ります。 |
| alternation の member | `eth/(ipv4\|ipv6)/tcp where ipv4.ttl == 64` や `(ipv4@a\|ipv6) where a.ttl == 64` は、別の member がマッチしたパケットで atom が false になります。`?` の layer が不在のときと同じ扱いで、member ごとの条件は `where ipv4.ttl == 64 or ipv6.hop_limit == 64` のように `or` で並べます。 |

`eth/vlan?/ipv4/tcp where ipv4.ttl == 64` の `ipv4` のように、量化 layer の後ろの layer は普通に参照できます。offset は実行時に解決され、実行時 offset を持てる layer 数に固定の上限はありません。ただし実行時 offset、aux の位置、alternation の member 番号、`options.valid` の結果を置く stack 領域は filter 全体で 36 slot です。これに収まらない filter は `ErrNotImplemented` になります。また `any` / `all` の対象 stack を持つ layer が無いときは、空 stack のときと違い、どちらも false です。

あるプロトコルで使える aux / stack / options を調べたいときは、`bpf-ninja --dsl-help <proto>` で full reference を出せます。たとえば `--dsl-help srv6` は `segments[0..7]` stack の field と access pattern を一覧します。`--dsl-help gtp` は `opt` aux と `exts[0..8]` stack、`--dsl-help tcp` は options walk の named entries を一覧します。

```sh
bpf-ninja --dsl-help
bpf-ninja --dsl-help srv6
```

#### Aux header / stack / options アクセスの実例

```
# GTP-U の opt block の next_ext (gating 自動)
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0

# SRv6 segment list の特定位置
eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1            # 最終 dest (wire 先頭)
eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr == fc00::1    # 最後の hop
eth/ipv6/srv6/tcp where srv6.segments[srv6.segments_left].addr == fc00::1 # 現 active hop

# IPv6 / GTP-U extension headers
eth/ipv6/tcp where ipv6.exts[0].next_header == 44                    # exts[1] の type
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0x85           # gtp.exts[0] の type
eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].next_ext == 0x85        # gtp.exts[1] の type (gtp.exts[0] が 4 byte のとき)
eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].ext_type[0:4] == 1      # gtp.exts[0] の中身の先頭 4 bit

# TCP option lookup (走査して match)
eth/ipv4/tcp where tcp.options.MSS.value == 1460
eth/ipv4/tcp where tcp.options.WS.shift > 5
eth/ipv4/tcp where tcp.options.TS.tsval > 0
```

##### GTP-U extension header の読み方と制限を知る

GTP-U の拡張ヘッダーの型は、直前のヘッダーの Next Extension Header Type に入ります（TS 29.281 第 5.2.1 節）。
図[-@fig:gtp-ext-chain] は、4 バイトの拡張ヘッダーが 2 個続く例です。
1 個目の `next_ext` が `0x85` なので、2 個目が PDU Session Container だと分かります。

![直前の next_ext が次の拡張ヘッダーの型を示し、0x00 で連鎖が終わる](../figures/svg/gtp-ext-chain-ja.svg){#fig:gtp-ext-chain width=145mm}

`gtp.exts[0]` の type は `gtp.opt.next_ext` にあります。`gtp.exts[0]` から `gtp.exts[i]` までがすべて 4 byte (`ext_length == 1`) のとき、`gtp.exts[i+1]` の type は `gtp.exts[i].next_ext` にあります。`gtp.exts[i].ext_type` は名前に反して `gtp.exts[i]` の中身の先頭 2 byte で、PDU Session Container では PDU type と QFI を含みます。

`any(...)` では一つ前の entry を参照できないため、type と中身を対にして確かめるには index ごとに並べます。たとえば PDU Session Container の PDU type が 1、QFI が 9 の packet で、container が 1 個目か 2 個目にある場合は次のように書きます。

```
eth/ipv4/udp/gtp/ipv4/udp where
  (gtp.opt.next_ext == 0x85 and gtp.exts[0].ext_type[0:4] == 1 and gtp.exts[0].ext_type[10:16] == 9) or
  (gtp.exts[0].next_ext == 0x85 and gtp.exts[1].ext_type[0:4] == 1 and gtp.exts[1].ext_type[10:16] == 9)
```

2 項目は `gtp.exts[0]` が 4 byte のときに限ります。`gtp` の parser (`pkg/kunai/protocols/gtp.p4`) には次の制限があります。

- parser は長さによらず各 extension の 4 byte 目を `next_ext` として読み、次の extension へ進むかも決めます。TS 29.281 では末尾 byte にあるため、4 byte を超える extension の後ろでは対応が崩れ、walk が早く止まるか内側を読み進んで不一致になります。
- `gtp.exts` に入る extension は 9 個までです。`gtp` の後ろに layer を書いた filter は、extension が 10 個以上ある packet にどの条件でも一致しません。`gtp` で終わる filter では、10 個目以降が `gtp.exts` に入らないだけです。
- extension の列が先頭 512 byte を越える packet には、どの filter も一致しません。2 個目以降の extension がパケットの末尾で切れているか、`ext_length` が 0 の packet も同じです。

##### 複数の TCP option を参照する条件を書く

1 つの filter で TCP の option を 2 種類以上見る場合は、option の field を読む条件をすべて `<option>.<field> == <定数>` の形にします。この条件は bracket に書くか、`where` 句の一番外側の `and` の項として書きます。見る TCP の option が 1 種類のときと、IPv4 や Geneve の option では、この制約はありません。

- `tcp.dport == 80`、`ipv4.ttl == 64`、`options.valid` のように option を読まない項は `where` 句に自由に混ぜられます。`tcp?` や alternation の member の bracket に option の `==` を書く形も compile でき、layer が不在の packet では評価されません。
- `int<128>(n)` で field に収まらない定数を書くと、その filter は compile でき、どの packet にも一致しません。同じ定数を普通の整数リテラルで書くと型エラーになります。
- option を `!=`、大小比較、`in`、`.exists` で読む条件や、`or` と `not` の内側で読む条件を混ぜると `ErrNotImplemented` になります。

```
eth/ipv4/tcp where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7                     # compile できる
eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]                                                     # compile できる
eth/ipv4/tcp[mss.value == 1460] where tcp.options.WS.shift == 7 and tcp.dport == 80                 # compile できる
eth/ipv4/tcp[mss.value == 1460, ts.tsval > 5]                                                      # ErrNotImplemented
eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]?                                                    # compile できる
eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp)                                               # compile できる
```

仕組みは [複数 TCP option の bit accumulator と forget](./dsl-multi-option-accumulator.md) を参照してください。

#### Quantifier (`any` / `all`)

aux header stack の全 entry に対して量化できます。

```
# どれかの segment が一致 (∃)
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)

# 全 segment が一致 (∀)
eth/ipv6/srv6/tcp where all(srv6.segments.addr == fc00::1)
```

`any/all` 内では aux header stack 名を index 無しで書きます。これが iteration 変数になります。EXPR 内に書ける stack 参照は 1 個までで、複数あると parse error になります。

SRv6 segments のような parent-count 系には自動 count guard が入り、`srv6.last_entry+1` を超えた walk は無視されます。

stack の容量を超える要素は保持されません。srv6.segments の容量は 8 個です。9 個以上の segment を持つ SRH も正当なので reject はせず、最初の 8 個だけを保持して、次の header は `(last_entry+1) × 16` の先から読みます。このとき `any` と `srv6.segments[i]` は保持した 8 個だけを見ます。`all` は全部を確かめられないため false になります。

#### SRH の無い SRv6 を選ぶ

`srv6` layer は SRH (Segment Routing Header、routing type 4 の Routing Header) を表します。SRv6 でも SRH を付けない packet があります。
- RFC 8986 の H.Encaps.Red (reduced encapsulation) では、segment が 1 つで flag / tag / TLV も不要なとき SRH を省きます。SID は外側 IPv6 の宛先アドレスにだけ置きます。
- RFC 9800 の圧縮 SID (uSID / CSID) では、複数の SID を 1 つの IPv6 アドレス (CSID container) に詰め、SRH 無しで複数 hop をたどれます。

この packet は header の並びとしては普通の IPv6 で、`srv6` が無いので、`eth/ipv6/srv6/...` には match しません。宛先アドレスが SID (locator prefix) であることで書き分けます。

```
# SRH があってもなくても、SRv6 locator 宛て
eth/ipv6/srv6?/tcp where ipv6.dst == fc00:0:1::/48

# SRH の無い SRv6 だけ (SRH があるものは除く)
eth/ipv6/tcp where ipv6.dst == fc00:0:1::/48

# uSID: 宛先アドレスの中の個々の CSID を bit slice で読む (locator block 32 bit、uSID 16 bit の例)
eth/ipv6/tcp where ipv6.dst[0:32] == 0xfc000000 and ipv6.dst[32:48] == 0x0100
```

`srv6` layer があるときは SRH が実在し、RFC 8754 により segment list は 1 個以上あります。srv6.p4 が `@kunai_option_region[on_fault=fail]` を宣言しているので、segment list が壊れた SRH は packet ごと reject されます。この扱いは D-029 で定めました。

#### action atom

`action == <NAME>` は `--mode exit` (fexit) でのみ使えます。`entry` (fentry) では下流プログラムの戻り値がまだ存在しません。`--mode xdp` は bpf-ninja 自身が常に `XDP_PASS` を返す立場で、観測対象がありません。そのため、いずれも resolver で reject されます。

| ターゲット (自動判別) | サポートされる定数 |
|---|---|
| XDP プログラム (fexit) | `XDP_ABORTED`, `XDP_DROP`, `XDP_PASS`, `XDP_TX`, `XDP_REDIRECT` |
| TC clsact プログラム (fexit) | `TC_ACT_UNSPEC` (-1), `TC_ACT_OK`, `TC_ACT_RECLASSIFY`, `TC_ACT_SHOT`, `TC_ACT_PIPE`, `TC_ACT_STOLEN`, `TC_ACT_QUEUED`, `TC_ACT_REPEAT`, `TC_ACT_REDIRECT`, `TC_ACT_TRAP` |
| cgroup-skb プログラム (fexit) | `SK_DROP` (0), `SK_PASS` (1)。egress 専用の 2/3 (輻輳通知付き drop) は uapi 名が無いため atom は無く、pcap 側では `cgroup-skb:UNKNOWN(n)` interface に分類されます |
| netfilter プログラム (fexit) | `NF_DROP` (0), `NF_ACCEPT` (1) |
| lwt プログラム (fexit) | `BPF_OK` (0), `BPF_DROP` (2), `BPF_REDIRECT` (7), `BPF_LWT_REROUTE` (128) |
| flow-dissector プログラム (fexit) | `BPF_OK` (0), `BPF_DROP` (2), `BPF_FLOW_DISSECTOR_CONTINUE` (129) |
| sk-reuseport プログラム (fexit) | `SK_DROP` (0), `SK_PASS` (1) |
| socket-filter プログラム (fexit) | `SKF_DROP` (0), `SKF_PASS` (1)。非ゼロのバイト長返却は 1 に正規化されます |
| sock-ops プログラム (fexit) | `SOCK_OPS_ZERO` (0), `SOCK_OPS_NONZERO` (1)。非ゼロの戻り値は 1 に正規化されます |
| sk-skb / sk-msg プログラム (fexit) | `SK_DROP` (0), `SK_PASS` (1)。`sk-skb` では `stream_parser` の非ゼロ返却も 1 に正規化されます |

host adapter ごとの定数表は `pkg/kunai/host/` 配下の各 `FexitCapabilities()` と [host ABI リファレンス](host-abi-reference.md) を参照してください。新 host を足すときは `Capabilities.Lang` に同じ形の `Action map[string]int32` + `ActionFetcher` を用意します。

### Capture 節

`capture` でパケットを ringbuf に送る量・条件を細かく制御できます。

```
eth/ipv4/tcp                                # 既定 (snaplen 1500)
eth/ipv4/tcp capture all                    # 既定と同じ
eth/ipv4/tcp capture headers                # chain 全レイヤのヘッダ合計バイトのみ
eth/ipv4/tcp capture headers+64             # ヘッダ + 64 byte ペイロード
eth/ipv4/tcp capture headers+128 where tcp.dport > 1024

# 特定 layer まで (label / proto 名で指定)
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner       # @inner の末尾まで
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner+64    # +64 byte
eth/ipv4/tcp capture ipv4                                  # chain に 1 つだけなら proto 名でも可

# 先頭からの絶対バイト数
eth/ipv4/tcp capture absolute 96
```

per-capture の `where` はトップレベルの `where` と AND で合成されます。

MVP ではフィールド列指定 (`capture tcp.flags, ipv4.dst`) に未対応です。proto 名で指定するとき chain 内に複数 instance があると ambiguous error になるため、`@label` で一意化します。`absolute` は capture 内の contextual keyword で、label 名が `absolute` と衝突する稀なケースでは `absolute+0` で label 解釈を強制できます。

`capture headers` の長さは各 layer の固定ヘッダ長の合計で、IPv4 option や TCP option、IPv6 拡張ヘッダのように parser が歩いた可変部分は含みません。`eth/ipv6/tcp capture headers` に 8 byte の Hop-by-Hop 拡張ヘッダが付いたフレームでは 74 byte で切れるため、拡張ヘッダまで欲しいときは `headers+N` か `capture all` を使います。

capture の長さは compile 時に決まる上限です (`0..65535` byte まで。record メタデータの `caplen` が 16 bit のためで、gated capture では per-CPU hold map 側の上限が先に効く場合があります)。量化 layer (`?`/`+`/`*`/`{n,m}`) を含むフィルタでは、その layer が最大数マッチしたときの長さを取ります。たとえば `eth/vlan?/ipv4/tcp capture headers` は 58 byte、`eth/mpls+/ipv4/tcp capture headers` は `MPLS_MAX_DEPTH` 分の 32 byte を含み、`eth/ipv4+/tcp capture headers` は 8 個の IPv4 ヘッダ分の 194 byte です。

layer が無いか短いパケットでは、その分だけ余分に capture され、`min(pkt_len, 上限)` で切られます。`capture vlan` のように無いかもしれない layer を対象にしても、不在時に同じ上限が使われます。複数の capture 句を書いた場合も、実装は句ごとの上限の最大値を 1 つ使います。句の 1 つが `capture all` なら、その最大値が host の既定値 (1500 byte) より長くないかぎり既定値を使います。vlan があれば `vlan+8`、無ければ `ipv4+8` のような実行時の使い分けは、仕様上は句を落として表現できますが、実装ではできません。

#### snaplen トレードオフ (重要)

`capture` 句を書かない場合は `capture all` の sugar として扱われます。host 側の `DefaultCapLen=1500` にフォールバックするので、1500 byte までの packet は全体を取り、それより長い packet は 1500 byte で切り詰めます。これは `tcp where dport==443` と書いたら payload まで取れるという tcpdump 互換の UX を優先した設計です。

高 rate capture (>1 Mpps 級) で ringbuf 予約サイズを縮めて throughput を上げたい場合は、明示的に `capture headers` または `headers+N` を書きます。

| 書き方 | ringbuf 予約 | 用途 |
|---|---|---|
| `tcp where dport==443` (= `capture all` 暗黙) | 1500 B | tcpdump に近い使い方で、先頭 1500 B までの payload を残します。 |
| `tcp where dport==443 capture headers` | 54 B | 高 rate で、header だけを解析したいとき |
| `tcp where dport==443 capture headers+64` | 118 B | header + L7 先頭 64 B |
| `--snaplen N` (CLI 上書き) | N B | 上記のすべてを N で clamp します。 |

なお filter 評価のための scratch への読み出しは、`capture` 句に関係なく、filter が読む範囲 (`inferFilterMinPrefix`) まで常に縮められます。`capture` 句で変わるのは ringbuf 予約と pcap 出力のサイズだけです。

### Alternation

`(a|b|c)` でカッコ区切りの選択肢を書けます。

```
eth/(vlan|qinq)
eth/(vlan|qinq)/ipv4/tcp
```

codegen が enforce する MVP 制約は次のとおりです。

- alt は 2〜4 個です。
- `?`/`+`/`*` などの quantifier は alt 全体には付けられず、QuantOne だけです。
- 先頭の layer には置けません。
- 各 alt には親からの Field dispatch const が必要で、NoCheck dispatch の alt は置けません。
- ネストした alt group は flatten され、`(a|b|c|d)` と等価に扱われます。
- header size は alt 間で異なっていても構いません。サイズが異なる場合、後続 layer の field 参照は実行時 offset 経由になります。
- alt 後の layer は各 alt に対する dispatch const を持っている必要があります。VLAN/QinQ → IPv4 のように全 alt で揃っていれば単一チェックになります。IPv4/IPv6 → TCP のように検査が異なる場合や、片方が `NO_CHECK` の場合も、alt ごとの dispatch (diverged dispatch) として動きます。

`eth/ipv4/udp/(geneve|mpls)/mpls+` で Geneve が一致した場合は、`protocol_type` が MPLS を示す必要があります。
MPLS が一致した場合は、グループが最初のラベルを読み取ります。
`+` はさらに 1 個以上のラベルを要求するため、最初のラベルが `s = 1` ならパケットを拒否します。
`?` や `*` なら、そこでラベルの読み取りを終えます。

alternation は親の dispatch が一致した最初の alt を採用します。その alt の predicate や bounds が失敗しても、次の alt を試しません。この規則は [Kunai 意味論の設計判断](../../spec/lean/DECISIONS.md) の D-004 で定めたもので、`dsl-types.md` の [E-Layer-Alt-First] にあたります。

同じ protocol の alt はどの親の下でも同じ dispatch を使います。そのため、`eth/ipv4/(tcp[dport == 80]|tcp[sport == 22])` のように同じ protocol を 2 つの alt に書くと、後ろの alt はどのパケットにも match しません。`eth/(ipv4@a|ipv4@b)/tcp where b.ttl == 64` のように後ろの alt の label を読む比較も、常に false になります。resolver はこの形に warning を出します。alt を 1 つにまとめ、条件は `eth/ipv4/tcp where tcp.dport == 80 or tcp.sport == 22` のように `where` の `or` でつなぎます。同じ field の値を並べるだけなら、`tcp[dport in [80, 443]]` とも書けます。

### Label

同じ protocol が 2 段以上現れると、`proto.field` では曖昧になります。`@name` で明示できます。

```
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.dst == 0xc0a80101 and inner.ttl == 64
```

ラベル名に使える文字は英数字と `_` です。`XDP_*` などの予約語は使えません。MVP では 1 つの protocol につき最大 2 つのラベルです。

## 実例

### 基本

```bash
# ICMP echo request だけ
sudo bpf-ninja -i veth0 "eth/ipv4/icmp[type == ECHO_REQUEST]"

# IPv6 TCP に絞って snaplen 256
sudo bpf-ninja -i veth0 "eth/ipv6/tcp capture headers+128"

# fexit 観測で XDP が DROP したものだけ
sudo bpf-ninja -i veth0 --mode exit "eth/ipv4/tcp where action == XDP_DROP"
```

### encapsulation

```bash
# VLAN 任意 1 段の TCP/443
sudo bpf-ninja -i veth0 "eth/vlan?/ipv4/tcp[dport==443]"

# QinQ + VLAN いずれか
sudo bpf-ninja -i veth0 "eth/(vlan|qinq)/ipv4/tcp"

# MPLS スタック (s-bit で終端、IPv4 ペイロード)
sudo bpf-ninja -i veth0 "eth/mpls+/ipv4/tcp"

# MPLS over UDP の内側で TCP 宛先ポート 443 に一致
sudo bpf-ninja -i veth0 "eth/ipv4/udp/mpls+/ipv4/tcp[dport == 443]"

# VXLAN inner Ethernet/IP/TCP
sudo bpf-ninja -i veth0 "eth/ipv4/udp/vxlan/eth/ipv4/tcp"

# Geneve 内の Ethernet フレームを内側の IPv4 宛先で絞る
sudo bpf-ninja -i veth0 "eth/ipv4/udp/geneve/eth/ipv4[dst == 10.0.0.1]"

# GTP-U inner IP, ラベル付き outer/inner
sudo bpf-ninja -i veth0 \
  "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.src == 0xc0a80001"

# 暗号化しない ESP トンネル（SPI 0x1001）の内側の TCP
sudo bpf-ninja -i veth0 "eth/ipv4/esp[spi == 0x1001]/ipv4/tcp"
```

### where と capture の組合せ

```bash
# total_length 100 byte 超の TCP のみ、ヘッダ + 64 byte 取得
sudo bpf-ninja -i veth0 \
  "eth/ipv4/tcp where ipv4.total_length > 100 capture headers+64"

# TCP/443 か TCP/80
sudo bpf-ninja -i veth0 \
  "eth/ipv4/tcp where tcp.dport == 443 or tcp.dport == 80"
```

## 型エラーの例

resolver と parser が出力する主なエラーパターンを示します。詳しくは [Kunai DSL の型と演算の規則](./dsl-types.md) を参照してください。

### 値が field 幅に収まらない

```
sudo bpf-ninja -i eth0 'eth/ipv4/tcp where tcp.dport > 99999'
1:32: value 99999 does not fit in bit<16> (in arithmetic context)
```

`tcp.dport` は `bit<16>` の field なので、99999 を narrow できません。`> 65535` に書き直すか、より広い field を使います。

### 整数リテラルが 64 bit を超える

```
sudo bpf-ninja -i eth0 'eth/ipv6/tcp where ipv6.src == 18446744073709551616'
1:32: integer literal 18446744073709551616 exceeds 64 bits; write int<128>(18446744073709551616) for a wider value
```

素の整数リテラルは 64 bit までです。`int<128>(…)` として書くか、IPv6 リテラル (`::1:0:0:0:0`) を使います。

### CIDR の host bits が立っている

```
sudo bpf-ninja -i eth0 'eth/ipv4[src==10.0.0.5/24]/tcp'
1:15: CIDR "10.0.0.5/24" has host bits set; network would be 10.0.0.0/24
  (suggestion: 10.0.0.0/24 for the subnet, or 10.0.0.5/32 for the single host)
```

CIDR は boundary に整列した network address を要求します。`10.0.0.0/24` で subnet match、`10.0.0.5/32` で host match という使い分けを明示します。

### division / modulo by zero (静的)

```
sudo bpf-ninja -i eth0 'eth/ipv4/tcp where tcp.dport / 0 == 1'
1:30: division by zero
```

書き間違いを防ぐため、resolver が reject します。runtime に divisor が 0 の場合は、BPF の既定どおり `0` が返ります。

### Bool を ordered cmp で比べる

```
sudo bpf-ninja -i eth0 'eth/ipv4/tcp where true < false'
1:25: ordered comparison < not allowed for Bool (Bool supports only == and !=)
```

Bool には自然な順序がないため、`<` や `>` などは禁止です。`==` (iff) / `!=` (xor) を使います。

## Bool atom の使い方

[Kunai DSL の型と演算の規則 (§5.4)](./dsl-types.md#54-intn--bool-coercion-bool-文脈) にあるとおり、`where` の直下には bool atom を書けます。

```
where true                              # 常に match (where 省略と等価)
where false                             # 常に no-match
where gtp.opt.exists                    # GTP-U の opt block が抽出されたか
where not tcp.options.valid             # TCP option 領域が壊れている packet だけ (D-029)
# bracket でも書ける (肯定形のみ): eth/ipv4/tcp[options.valid, dport == 443]
where tcp.dport                         # tcp.dport != 0 の縮約 (Int<N> -> Bool decay)
where (tcp.dport == 443) == gtp.opt.exists   # iff (両方真 or 両方偽)
where (tcp.dport == 443) != gtp.opt.exists   # xor (片方だけ真)
```

## Hand-test として `--dump-asm` で eBPF asm を覗く

`--dump-asm` を付けると、フィルタをコンパイルした結果の eBPF 命令列を、load せずに stdout へ print して exit します。`-i` / `-p` は不要です。いろいろな式を試して codegen の挙動を確認したいときに便利です。

DSL の dump は既定のビルドで使えます。
`--cbpf --dump-asm filter` と `--cbpf --dump-asm full` はどちらも `enable_libpcap` ビルドが必要で、既定のビルドでは案内エラーになります。

スコープは 2 段階あります。

| 値 | 範囲 |
|---|---|
| `--dump-asm filter` | kunai (DSL) または cbpfc (tcpdump) が出力した filter Main + Callbacks + CaptureInfo だけを print します。ABI は target-agnostic です (R0=pkt_start, R1=pkt_end → R2=accept/reject @ filter_result)。 |
| `--dump-asm full` | 上記を tracing program の wrapper で囲んだ、完全な tracing program を print します。wrapper は context の読み出し、scratch へのコピー、ringbuf への書き込み、return を行います。load しないため、map FD は 0 の placeholder のままで問題ありません。 |

```bash
# DSL filter のみ
bpf-ninja --dump-asm filter "eth/ipv4/tcp where tcp.dport == 443"

# tcpdump filter のみ (cbpfc 出力、enable_libpcap ビルドと --cbpf が必要)
bpf-ninja --cbpf --dump-asm filter "tcp port 443"

# 完全な tracing program (mode 別に shape が変わる)
bpf-ninja --dump-asm full --mode entry "eth/ipv4/tcp[dport==443]"
bpf-ninja --dump-asm full --mode exit "eth/ipv4/tcp where action == XDP_DROP"

# hook を指定する (既定は xdp)
bpf-ninja --dump-asm filter --dump-hook tc "eth/vlan?/ipv4/tcp"
bpf-ninja --dump-asm filter --dump-hook cgroup-skb "ipv4/tcp"
```

`--dump-asm` には対象がないため、hook の種類は `--dump-hook` で全 11 種 (`xdp`、`tc`、`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`socket-filter`、`sock-ops`、`sk-skb`、`sk-msg`、既定 `xdp`) から指定します。hook によって filter の扱いが変わる箇所を、手元で確かめられます。たとえば `--dump-hook tc "eth/vlan/ipv4/tcp"` は [tc で VLAN tag を扱う](#tc-で-vlan-tag-を扱う) で説明した型エラーになり、`--dump-hook cgroup-skb "eth/ipv4/tcp"` は chain の起点についての warning を出します。

`--dump-asm full` は対象の関数が決まっていないため、`--mode exit` の戻り値の位置として、引数が 1 個のときの offset `+8` を仮に表示します。実際に attach するときは、対象ごとの BTF から位置を求めます。

DSL の parse error / type error も同じ経路を通るため、`--dump-asm filter` は構文や型のサニティチェックにも使えます。load の前に stderr へ error を出して exit 1 します。

resolver が出力する warning も、通常のキャプチャと同じく `warning:` で始まる行として stderr に出ます。たとえば `eth/ipv4/(tcp|tcp)` のように alternation に同じ protocol を 2 回書くと、後ろの member が match しないことを知らせる warning が asm より先に出ます。asm は stdout にだけ出るため、パイプや diff に warning が混ざることはありません。

## 仕組みを知る

式が何にコンパイルされ、どの kernel で動くかは、[何にコンパイルされるかを知る](dsl-introduction.md#何にコンパイルされるかを知る) で説明しています。

## 参考

- [Kunai フィルタ DSL を知る](./dsl-introduction.md) は Kunai の概要と、ほかのページへの案内です。
- [DSL 文法定義](./dsl-grammar.md) は formal EBNF と例文を載せています。
- [Kunai DSL の型と演算の規則](./dsl-types.md) は型システム（型、暗黙変換、widening、fit check、エラーカタログ）を説明しています。
- [同梱プロトコル全一覧](cli/generated/protocols.md) は vocab と field の一覧です。定義は `pkg/kunai/protocols/*.p4` にあります。
- [vocab 作成ガイド](./dsl-vocab-authoring.md) は新しいプロトコルの追加手順を説明しています。
