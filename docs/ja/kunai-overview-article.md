# Kunai の vocabulary に P4-16 を使うのはなぜか

Kunai はプロトコルの知識を `pkg/kunai/protocols/*.p4` の vocabulary に集めています。
IPv4 ヘッダがどのようなレイアウトになっているか、親プロトコルのどのフィールドがどの値のときに次のプロトコルへ進むか、といった知識です。
このページでは vocabulary の書き方として P4-16 の部分集合を選んだ理由を説明します。
`.p4` の書き方は [P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md) を、読み込みの実装は [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md) を参照してください。

## 3 つの書き方を比べる

プロトコルの知識をどこかに集める方法には、次の 3 つがあります。

1. Go コードにハードコードする方法です。各プロトコルを Go の struct にして、フィールドのオフセットを書きます。
2. YAML / JSON で宣言的に書く方法です。静的な宣言ファイルを使います。
3. 既存のパケット記述言語を借りる方法です。

Kunai が選んだのは 3 番目で、P4-16 の厳密な部分集合です。
Kunai はこれを `p4lite` と呼びます。

## P4-16 を選んだ理由を知る

P4-16 を選んだ理由は次のとおりです。

- P4 はパケットヘッダを記述するために作られた言語です。`header` ブロックでフィールドのレイアウトを、`parser` ブロックで extract / transition select / 可変長拡張ヘッダを表現できます。
- 公式の P4 コンパイラで構文を検証できます。`make p4c-check` は同梱されているすべての `.p4` を `p4test --parse-only` に通します。CI も `.p4` や vocab の実装が変わったときに同じ検査を実行します。Kunai 側で P4 の文法を拡張しないかぎり、vocab ファイルは P4-16 として有効なままです。
- dispatch / variable-trailer / option-walk といった宣言的なメタデータは、const family の命名規約と parser ブロックで表現します。const と parser ブロックは P4-16 の標準構文であり、Kunai は命名規約や template の形状を解釈します。

inter-layer dispatch の const には `KUNAI_` 接頭辞を付ける規約です。Field dispatch は `KUNAI_<SELF>_<PARENT>_<FIELD> = <value>`、NoCheck は `KUNAI_<SELF>_<PARENT>_NO_CHECK = true` とします。一方、routing_type や option kind のような value-only const と、`<SELF>_MAX_DEPTH` などの構造 const には接頭辞を付けません。接頭辞を付けないことで、`KUNAI_` を dispatch edge 専用のマーカーに保ちます。

variable trailer は parser ブロックの `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` template で書きます。これは [Kunai コンパイラのパイプラインを読む §6.5](dsl-walk.md#65-vocab-の-8-つの機構を生成側から見る) の Mechanism 1 に当たります。

例として、`pkg/kunai/protocols/ipv4.p4` から抜粋します。

```p4
header ipv4_h {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> total_length;
    /* ... */
}

// Ethernet / VLAN / QinQ から ipv4 への dispatch
const bit<16> KUNAI_IPV4_ETH_ETHERTYPE  = 0x0800;
const bit<16> KUNAI_IPV4_VLAN_ETHERTYPE = 0x0800;
const bit<16> KUNAI_IPV4_QINQ_ETHERTYPE = 0x0800;
const bool KUNAI_IPV4_MPLS_NO_CHECK = true;
const bool KUNAI_IPV4_GTP_NO_CHECK  = true;
const bool KUNAI_IPV4_UDP_NO_CHECK  = true;

// IHL が示す option 領域は ParserCounter で残りを数えながら歩く
//   - NO_CHECK を宣言した組み合わせでは version == 4 で判定する
//   - walk state が option を 1 つずつ読み、counter が 0 になるか EOL に達したら終える
parser IPv4Parser(packet_in pkt,
                  out ipv4_h                  hdr,
                  out ipv4_opt_router_alert_h router_alert,
                  out ipv4_opt_rr_h           rr,
                  out ipv4_rr_addr_h[9]       addrs) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set(((bit<8>)(hdr.ihl - 5)) << 5);
        transition select(hdr.version) {
            4:       walk;
            default: reject;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _):                    accept;
            (false, IPV4_OPT_EOL):         accept;
            (false, IPV4_OPT_NOP):         parse_nop;
            (false, IPV4_OPT_RR):          parse_rr;
            (false, IPV4_OPT_ROUTER_ALERT): parse_router_alert;
            (false, _):                    reject;
        }
    }
    /* parse_nop / parse_rr / parse_router_alert は省略 */
}
```

vocabulary をデータとして持つため、Kunai のコードを編集しなくても、`.p4` ファイルを 1 つ置くだけで新しいプロトコルを追加できます。このリポジトリにプロトコルを追加するときは、[P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md#10-テストとチェックリスト) の手順に従って生成ファイルの更新とテストも実行します。

同梱されているプロトコルは 42 個です。eth、ipv4、ipv6、tcp、udp、icmp、icmp6、vlan、qinq、cw、mpls、gre を含みます。さらに vxlan、geneve、gtp、srv6、esp、pfcp、sctp、arp、nsh、erspan、igmp も同梱しています。ah、pim、vrrp、rarp、pppoed、pppoes、llc、snap、stp、isis、lldp、lacp、bfd も使えます。さらに dns、wireguard、ospf、dhcp、bgp、quic も同梱しています。

子のプロトコルが、親として許可するプロトコルごとに定数を宣言します。
たとえば `KUNAI_IPV4_MPLS_NO_CHECK` が `mpls/ipv4` を許可し、IPv4 の parser が version を検査します。
VXLAN が運ぶのは Ethernet フレームなので、`vxlan/eth/ipv4` と書きます。
この仕組みは [層を vocab に束ねて dispatch を選ぶ](dsl-resolver.md#33-層を-vocab-に束ねて-dispatch-を選ぶ) と [自己検証](dsl-vocab-authoring.md#62-自己検証) で説明しています。
