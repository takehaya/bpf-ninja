# Kunai の vocabulary に P4-16 を使うのはなぜか

Kunai は、protocol の知識を `pkg/kunai/protocols/*.p4` の vocabulary に集めています。
IPv4 の header がどのような layout か、親の protocol のどの field がどの値のときに次の protocol に進むか、といった知識です。
このページでは、その vocabulary の書き方に P4-16 の部分集合を選んだ理由を説明します。
`.p4` の書き方は [P4 で新しいプロトコルを追加する](dsl-vocab-authoring.md) を、読み込みの実装は [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md) を参照してください。

## 3 つの書き方を比べる

protocol の知識をどこかに集める方法には、次の 3 つがあります。

1. Go コードで hardcode する方法です。各 protocol を Go struct にして field offset を書きます。
2. YAML / JSON で declarative に書く方法です。静的 declaration ファイルを使います。
3. 既存の packet-description language を借りる方法です。

Kunai が選んだのは 3 番目の、P4-16 の strict subset です。
Kunai はこれを `p4lite` と呼びます。

## P4-16 を選んだ理由を知る

P4-16 を選んだ理由は次のとおりです。

- P4 はそのまま packet header 記述用に作られた言語です。`header` block で field layout を、`parser` block で extract / transition select / variable extension headers を表現できます。
- 公式の P4 コンパイラが構文を検証できます。`make p4c-check` は、同梱のすべての `.p4` を `p4test --parse-only` に通します。CI も、`.p4` や vocab の実装が変わったときに同じ検査を実行します。Kunai 側で P4 の文法を拡張しないかぎり、vocab ファイルは P4-16 として valid なままです。
- dispatch / variable-trailer / option-walk といった declarative metadata は、const family の命名規約と parser block で表現します。inter-layer dispatch の const には `KUNAI_` 接頭辞を付ける規約です。Field dispatch は `KUNAI_<SELF>_<PARENT>_<FIELD> = <value>` です。NoCheck は `KUNAI_<SELF>_<PARENT>_NO_CHECK = true` です。一方 routing_type や option kind のような value-only const と `<SELF>_MAX_DEPTH` などの構造 const は無印で、`KUNAI_` を dispatch edge 専用のマーカに保ちます。variable trailer は parser block の `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` template で書きます。これは [`dsl-internals.md` §6.5](dsl-internals.md#65-vocab-の-8-つの機構を生成側から見る) の Mechanism 1 に当たります。const と parser block は P4-16 の標準構文で、Kunai は命名規約や template 形状の方を解釈します。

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

// IHL が示す option 領域は ParserCounter で残りを数えながら歩く
//   - 自己検証 (version == 4) — 親に Field dispatch がない場合 (MPLS / GTP-U
//     の下) でも、 version=4 を確認することで chain を許可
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

vocabulary をデータとして持つので、Kunai のコードを編集せずに、`.p4` のファイルを 1 つ置くだけで新しい protocol を追加できます。このリポジトリに protocol を追加するときは、[P4 で新しいプロトコルを追加する Vocab 開発ガイド](dsl-vocab-authoring.md#10-テストとチェックリスト) の手順に従って生成ファイルの更新とテストも実行します。
同梱の protocol は eth、ipv4、ipv6、tcp、udp、icmp、icmp6、vlan、qinq、cw、mpls、gre、vxlan、geneve、gtp、srv6、esp、pfcp、sctp、arp、nsh、erspan、igmp の 23 個です。

親の field を持たない場所では、子の protocol をどう識別するかを子の parser block の `transition select` が自分で検証します。
この仕組みは [層を vocab に束ねて dispatch を選ぶ](dsl-internals.md#33-層を-vocab-に束ねて-dispatch-を選ぶ) と [自己検証](dsl-vocab-authoring.md#62-自己検証) で説明しています。
