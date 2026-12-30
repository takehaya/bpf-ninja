# P4 で新しいプロトコルを追加する

`pkg/kunai/protocols/*.p4` に、P4-16 の厳密なサブセットである p4lite でプロトコル定義を 1 ファイル追加すると、DSL のレイヤ名として使えるようになります。本書は `pkg/kunai/vocab/loader.go` と `pkg/kunai/vocab/parser_machine.go` の実装に基づいたハンズオンガイドです。ファイルの書き方、const / parser block / annotation の全規約、loader や resolver、codegen が reject するもの、テスト手順までをまとめます。

loader がこの形式をどう読むかは [vocab loader と試験の仕組み](./internals/kunai-vocab-and-testing.md) を参照してください。可変長構造 8 機構を codegen がどう扱うかは [Kunai コンパイラのパイプラインを読む (§6)](./dsl-walk.md#6-可変長の層を-walk-する) で説明しています。p4lite の形式的な EBNF は [DSL 文法定義](./dsl-grammar.md) にあります。

## 目次

1. [クイックスタート](#1-クイックスタート)
2. [ファイル規約](#2-ファイル規約)
3. [p4lite で書けるものと書けないものを知る](#3-p4lite-で書けるものと書けないものを知る)
4. [Header 宣言](#4-header-宣言)
5. [Const 宣言の名前で意味を決める](#5-const-宣言の名前で意味を決める)
6. [Parser block を実行コードに落とす](#6-parser-block-を実行コードに落とす)
7. [可変長構造でどの機構を選ぶか](#7-可変長構造でどの機構を選ぶか)
8. [@kunai_* アノテーション](#8-kunai_-アノテーション)
9. [loader と codegen が reject するものを知る](#9-loader-と-codegen-が-reject-するものを知る)
10. [テストとチェックリスト](#10-テストとチェックリスト)
11. [実例として WireGuard を追加する](#11-実例として-wireguard-を追加する)

## 1. クイックスタート

固定長ヘッダを持ち、親のフィールドで識別できるプロトコルなら、次の 5 ステップで完了します。

```p4
// pkg/kunai/protocols/foo.p4
header foo_h {              // ← primary header 名は <ファイル名>_h 固定
    bit<8>  version;
    bit<8>  flags;
    bit<16> reserved;
}

// foo は UDP dport==4444 で識別 (Field dispatch)
const bit<16> KUNAI_FOO_UDP_DPORT = 4444;

parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

1. 上記のファイルを `pkg/kunai/protocols/foo.p4` に置きます。`//go:embed *.p4` が取り込むので、リビルドするだけで読み込まれます。
2. `go test ./pkg/kunai/...` を実行し、vocab がロードできることと、既存テストが緑のままであることを確認します。
3. `make p4c-check` を実行し、実際の p4c でも parse できることを確認します。CI でも同じ検査が実行されます。
4. `internal/program/load_dsl_test.go` の `dslEntryExprs` に式を 1 本追加し、`make test-bpf` で実際の verifier を通過することを確認します。
5. `make lean-vocab` と `make docs-update` を実行し、更新された `spec/lean/Kunai/VocabData.lean`、`docs/ja/cli/generated/protocols.md`、`docs/en/cli/generated/protocols.md` をまとめて commit します。いずれも `.p4` から生成されるファイルで、CI が生成結果との一致を検査します。

これで DSL から `eth/ipv4/udp/foo` と書けるようになります。`dport==4444` のチェックは dispatch const から自動的に emit されます。

## 2. ファイル規約

| 項目 | 規約 |
|---|---|
| 配置 | `pkg/kunai/protocols/<name>.p4` に置きます。1 プロトコルにつき 1 ファイルで、サブディレクトリは読まれません。 |
| プロトコル名 | ファイル名から `.p4` を除いた小文字の名前が、DSL のレイヤ名になります。`mpls.p4` であれば `eth/mpls/ipv4` のように書きます。 |
| primary header | `<name>_h` という名前の header 宣言が必須です。無いと loader が reject します。 |
| 補助 header | option、拡張ヘッダ、スタック要素用に、同じファイルへいくつでも宣言できます。名前が重複すると reject されます。 |
| const prefix | すべての const は self-prefix、つまり `<NAME の uppercase>_` で始めます。違反すると reject されます。 |
| 取り込み | `protocols/embed.go` の `//go:embed *.p4` により、自動的にビルドへ含まれます。 |
| P4-16 互換 | `p4c --parse-only` を通る必要があります。`make p4c-check` で検証でき、CI でもゲートされます。kunai の拡張は annotation と `extern ParserCounter` だけで、どちらも標準 P4-16 の範囲に収まっています。 |

## 3. p4lite で書けるものと書けないものを知る

p4lite は `pkg/kunai/vocab/p4lite/` にある、P4-16 の厳密なサブセットを対象にした手書きのパーサです。次の構文を受け付けます。

- `header H { bit<N> f; ... }`。N は 1..2048 の範囲です。
- `enum bit<N> E { A = <int>, ... }`。P4-16 の serializable enum で、N は 1..64 の範囲です。header の field の型に書けます (§4)。
- `const bit<N> X = <int>;`、`const bool X = true;` / `false;`、汎用タプル定数 `const tuple<T1, ...> X = { v1, ... };`（`T` は `bool`、`bit<N>`、または宣言済み `enum`）、および親フィールド条件式 `const bool KUNAI_<SELF>_<PARENT> = <expr>;`（§5.1）
- `parser P(packet_in pkt, out H hdr, out H2[N] stack) { state ... }`。parser block は 1 ファイルにつき 1 個までです。
- state 内の statement です。`pkt.extract(<out>)`、`pkt.extract(<stack>.next)`、`pkt.advance(...)` の 3 テンプレート (§7.1) と、ParserCounter の `set`、`decrement` を書けます。
- `transition accept;`、`transition reject;`、`transition <state>;`、`transition select(...) { ... }`。select のタプルに指定できるキーは最大 3 個です。
- `extern ParserCounter { ... }` の宣言と、parser 内の `ParserCounter() pc;` によるインスタンス化
- structured annotation `@name[k=v, ...]`。header、parser、parser パラメータに付与できます。

P4-16 として valid であっても、次の構文は reject されます。

- `action` / `table` / `control` / `apply`、および parser block 内での `ParserCounter` 以外の `extern` のインスタンス化です。トップレベルの `extern` 宣言自体はどの名前でも受理され、本体は読み飛ばされます。
- positional annotation `@name(arg, arg)`。受け付けるのは構造化 KV 形式だけです。
- 任意の式、代入、`verify()` は書けません。statement は上記のテンプレートに限ります。

P4-16 との違いの一覧は [vocab loader と試験の仕組み §2.9](./internals/kunai-vocab-and-testing.md#29-p4-16-との関係を確かめる) を参照してください。

## 4. Header 宣言

```p4
header mpls_h {
    bit<20> label;
    bit<3>  tc;
    bit<1>  s;
    bit<8>  ttl;
}
```

- フィールドは `bit<N> name;` の並びで、名前に使えるのは小文字、アンダースコア、数字です。
- 全フィールドのビット数の合計は 8 の倍数、つまりバイト境界に整列していなければなりません。primary header だけでなく、extract やスタック要素になる補助 header も同様です。
- `mpls[label==100]` や `where ipv4.ttl < 5` のような DSL の predicate は、ここで宣言したフィールド名をそのまま使います。`bit<20> label` のような sub-byte フィールドのマスクとシフトは codegen が処理するため、wire layout どおりに素直に書いてください。

field の値に名前を付けるには、P4-16 の serializable enum を header より前に宣言し、field の型に書きます。独自の annotation は要りません。

```p4
enum bit<8> icmp_type_t {
    ECHO_REPLY   = 0,
    DEST_UNREACH = 3,
    ECHO_REQUEST = 8,
}

header icmp_h {
    icmp_type_t type;
    bit<8>      code;
    bit<16>     checksum;
}
```

- field の幅は enum の幅になり、wire layout は `bit<N>` で書いたときと変わりません。
- DSL では member の名前がその field の名前付き定数になり、`icmp[type == ECHO_REQUEST]` や `where tcp.flags & SYN != 0` と書けます。
- 名前はその enum を型にした field だけのものです。別の field や別の protocol の enum と同じ名前を使えます。
- flag の field では、member の値を bit mask にします。`tcp.p4` の `tcp_flags_t` は `SYN = 0x002` のように宣言しています。
- member には値が必須です。値の無い `enum E { A, B }`、空の enum、同じ名前の member、幅に収まらない値は reject されます。
- 同じ enum を複数の field に使えます。`gtp.p4` は `gtp_ext_type_t` を `gtp_opt_h.next_ext` と `gtp_ext_h.next_ext` に使っています。

member の名前には、`_`、`in` や `int` などの P4-16 の予約語、Kunai の filter 言語の語を使えません。
filter 言語の語は、`and`、`or`、`not`、`in`、`any`、`all`、`where`、`capture`、`headers`、`action`、`true`、`false`、`exists`、`valid` です。
where 節がこれらを構文として読むためです。

enum の名前は、file の中の header、enum、const、extern、parser を通して一意です。

値は RFC や IANA の表から引き、enum の上のコメントに出典を書きます。

補助 header の用途は GTP の `gtp_opt_h` のような単発 aux、IPv6 の `ipv6_ext_h` や SRv6 の `srv6_seg_h` のようなスタック要素、TCP の `tcp_opt_mss_h` のような TLV option の 3 種類です。それぞれの形の使い方は §7 で説明します。

## 5. Const 宣言の名前で意味を決める

const はその名前のパターンに応じて、loader の `vocab/loader.go::classifyConsts` が分類します。`<SELF>` はファイル名の大文字、`<PARENT>` は親プロトコル名の大文字で、アンダースコアを含まない単一トークン、`<FIELD>` は親 primary header のフィールド名の大文字で、アンダースコアを含められます。

`KUNAI_` はレイヤ間 dispatch のマーカです。親レイヤから自分へ遷移する dispatch const (Field / NoCheck / self-dispatch) には `KUNAI_` を付けます。それ以外の value-only const と構造 const には付けません。

value-only const は select-match の値そのものを表します。routing_type や option kind、next-header 種別のように、実在のプロトコルではない phantom parent を持ちます。たとえば `SRV6_ROUTING_TYPE`、`IPV4_OPT_RR`、`IPV6_NH_FRAGMENT` がこれに当たります。これらは parser block の select arm に畳み込まれるだけで、dispatch edge ではないため接頭辞を付けません。`<SELF>_MAX_DEPTH` / `<SELF>_CHAIN_END_<FIELD>` / `<SELF>_OPT_*` のような構造 const も同様です。

loader はこの規約を強制します。実在する親への Field / NO_CHECK なのに `KUNAI_` が無い場合はエラーになります。逆に `KUNAI_` が付いていて親が非プロトコルの場合もエラーになります。

| パターン | 型 | 意味 |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `bit<N>` | 単一値の Field dispatch です。親の `field` がこの値のとき、自分として展開します。 |
| `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT[_NAME]` | `bit<N>`、base と同幅 | 同じ edge で追加で受理する値で、base の `AltValues` にマージされていずれかに一致すれば展開します。`<NAME>` は値の由来を表す説明で、複数並べるときは名前で区別します。base が無い、幅が異なる、値が重複する、番号形式の `_ALT<n>` を使う場合はロードエラーになります。たとえば `KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY = 8472` は、Cilium / flannel における Linux の旧来のポートを表します。 |
| `KUNAI_<SELF>_<PARENT>` | `bool`（条件式） | 式ベースの Field dispatch です。親の primary header フィールドに対する比較（`==`、`!=`、`<`、`<=`、`>`、`>=`）、ビットマスク（`&`）、論理演算（`&&`、`||`、`!`、括弧）をそのまま書けます。範囲判定、複数フィールドの AND、OR 条件、ビットマスク付き条件を 1 行で表現できます (§5.1)。 |
| `KUNAI_<SELF>_<PARENT>_NO_CHECK` | `bool`、true 固定 | 親のフィールドを調べません。子の自己検証を使える場合があります (§5.2)。 |
| `<SELF>_MAX_DEPTH` | `bit<N>`、1..64 | chain quantifier や parser self-loop など、bpf_loop 系の反復の上限です。宣言しない場合は既定の 8 になります。 |
| `<SELF>_CHAIN_END_<FIELD>` | `bit<N>` | chain の終了条件で、1 プロトコルに 1 個まで宣言できます。`<FIELD>` は primary に存在している必要があります。 |
| `<SELF>_OPT_FLAGS_BYTE_OFFSET` | `bit<N>` | flag-triggered optional (§7.6) のフラグバイトの位置で、primary 内に限られます。 |
| `<SELF>_OPT_TRIGGER_<NAME>` | `bit<N>`、範囲 (0, 0xFF] | フラグのビットマスクです。`OPT_LEN_<NAME>` と必ずペアで宣言します。 |
| `<SELF>_OPT_LEN_<NAME>` | `bit<N>`、0 より大 | trigger が成立したときに進めるバイト数です。 |
| `<SELF>_<NAME>` | `tuple<T1, ...>` | `KUNAI_` を付けない value-only のタプル定数です。複数キーの `transition select(k1, k2, ...)` の case ラベルでそのまま使えます。 |

1 つの子が 1 つの親に宣言できる Field dispatch は 1 つだけです。単一フィールドの別値なら `_ALT_<NAME>` に書き、範囲判定・複数フィールド条件・マスク条件・OR 条件が必要なら `const bool KUNAI_<SELF>_<PARENT> = <expr>;` を使います。

別の子が同じ親に対して同じパケットに一致しうる Field dispatch（単一値・`_ALT_`・式ベースの範囲やマスクを含む）を宣言すると、ロードエラーになります。そのパケットは両方の子に match するため、alternation や optional layer では先に書いた子だけが採用され、後ろの子は気づかないうちに隠れてしまうからです。親自身への self edge も比較の対象になりますが、値を持たない NO_CHECK の dispatch は対象になりません。同じ親フィールド条件で区別したい 2 つの protocol は 1 つの protocol にまとめて predicate で見分けます。

次の family や annotation は撤廃済みで、宣言すると loader がエラーで reject します。

- `*_SANITY_*` family は parser block の自己検証 `transition select(<field>) { ...; default: reject; }` に置き換えます (§6.2)。
- `<SELF>_HDRLEN_*` family は parser block の `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` に置き換えます (§7.1)。
- `@kunai_dispatch_require` annotation は `const bool KUNAI_<SELF>_<PARENT> = <expr>;` に置き換えます (§5.1)。

### 5.1 Field dispatch

```p4
// ipv4 は eth または vlan 経由で来るとき、親の ethertype が 0x0800
const bit<16> KUNAI_IPV4_ETH_ETHERTYPE  = 0x0800;
const bit<16> KUNAI_IPV4_VLAN_ETHERTYPE = 0x0800;
const bit<16> KUNAI_IPV4_QINQ_ETHERTYPE = 0x0800;

// 範囲・複数フィールド・マスク・OR は const bool の条件式で書く（erspan.p4）
const bool KUNAI_ERSPAN_GRE = (gre.flags & 0x1000) == 0x1000
                           && (gre.protocol_type == 0x88BE || gre.protocol_type == 0x22EB);
```

- 単一値の `const bit<N>` ではビット幅を親フィールドの宣言幅と一致させます。`ethertype` であれば `bit<16>` です。
- 値はバイトスワップせず、直感どおりに書きます。ネットワークバイトオーダーへの変換は codegen の役目です。
- `const bool KUNAI_<SELF>_<PARENT> = <expr>;` では、`==`、`!=`、`<`、`<=`、`>`、`>=`、`&`、`&&`、`||`、`!`、`()` を使えます。対象は親 primary header の 8 / 16 / 24 / 32 bit（byte-aligned）と、4 byte 窓に収まる sub-byte フィールドです。
- 演算子優先順位は P4-16 に従い、`&` は比較演算子より強く結合します。式はロード時に DNF（最大 64 節）へ正規化され、恒偽または無条件真の式はエラーになります。無条件遷移には `NO_CHECK` を使います。
- 親が複数ある場合は、上記のように同じ条件でも親ごとに別の const として 1 行ずつ宣言します。
- `(ipv4|ipv6)/tcp` のような alternation の直後に置くレイヤは、各 alt に対する dispatch const を 1 つずつ宣言しておく必要があります。各 alt の条件と親末尾からのビット位置・幅が揃っていれば単一のチェックに展開されます。検査が異なる場合は、一致した選択肢に応じて親のフィールドか子のヘッダーを調べるか、検査なしで進みます（§5.2）。

### 5.2 NoCheck dispatch

```p4
const bool KUNAI_IPV4_MPLS_NO_CHECK = true;   // IPv4 version
const bool KUNAI_ETH_VXLAN_NO_CHECK = true;   // VXLAN inner Ethernet
const bool KUNAI_MPLS_MPLS_NO_CHECK = true;   // MPLS label stack (区切り無し)
```

親のフィールドから子を識別できない組み合わせを許可するときは、`NO_CHECK = true` を宣言します。
`false` はロードエラーです。
`mpls/ipv4?` では IPv4 の parser が version に 4 を要求するため、別の値なら `ipv4?` を読み飛ばします。
`vxlan/eth` の Ethernet にはこの検査がないため、フィルターに書いた順に読みます。
そのため `vxlan/eth?` は不在を判定できず、型エラーになります。

同じプロトコルが続く場合は、parser が自己検証しても NoCheck のままです。
`mpls/mpls?` では直前のラベルの終端ビットで停止を判定します。

### 5.3 chain quantifier 用の self-dispatch

`KUNAI_<SELF>_<SELF>_*` は `+` / `*` / `{n,m}` の 2 周目以降に読まれます。self-dispatch もレイヤ間 dispatch edge なので、`KUNAI_` を付けます。

```p4
const bit<16> KUNAI_VLAN_VLAN_ETHERTYPE = 0x8100;  // inner VLAN は ethertype 再一致で識別
const bool    KUNAI_MPLS_MPLS_NO_CHECK  = true;    // label に区切りが無いので blind
```

self-dispatch の無いプロトコルは quantifier で chain できません。chain の終了条件をフィールド値で示せる場合は、次のように `CHAIN_END` も併せて宣言します。

```p4
const bit<1> MPLS_CHAIN_END_S = 1;   // bottom-of-stack ビット
```

### 5.4 dispatch type の選び方

子のファイルで、許可する親ごとに定数を宣言します。
途中の層を省略したときに親になるプロトコルも対象です。
たとえば `udp/gtp?/ipv4` には `KUNAI_IPV4_GTP_NO_CHECK` と `KUNAI_IPV4_UDP_NO_CHECK` の両方が必要です。
宣言が足りないと `no dispatch constant for ...` というエラーになります。

1. Geneve の `protocol_type` のように親がペイロードを識別できる場合は Field を使います。Field は NoCheck より優先されます。
2. 親で識別できない場合は `NO_CHECK` を宣言し、子に識別用のフィールドがあれば parser で検査します (§6.2)。
3. どちらでも識別できない場合は、VXLAN 内の Ethernet のようにペイロードが分かっている組み合わせだけに `NO_CHECK` を使います。

## 6. Parser block を実行コードに落とす

parser block は単なる宣言ではありません。loader の `vocab/parser_machine.go::buildParseStateMachine` が state machine に変換し、codegen が実際に実行される eBPF に展開します。例外は次の最小形だけです。

### 6.1 固定長で検証なしの trivial 形を書く

```p4
parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

1 つの state で primary を extract して accept するだけの形は trivial と判定されます。この形では parser machine を作らず、bounds check と固定 advance だけからなる固定長の高速経路を通ります。固定長プロトコルは必ずこの形で書きます。

### 6.2 自己検証

```p4
parser SRv6Parser(packet_in pkt, out srv6_h hdr, ...) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.routing_type) {
            SRV6_ROUTING_TYPE: walk;     // routing_type 4 で SRH 確定
            default:           reject;   // それ以外は不一致
        }
    }
    ...
}
```

start state の `transition select` で primary header のフィールドに許す値を列挙し、`default: reject` でほかの値を拒否できます。
別のプロトコルを親とする `NO_CHECK` の宣言があると、resolver はこの検査を `DispatchSelfValidating` として使います。
optional な層で、読み取れた値が条件から外れればその層を読み飛ばします。
Field dispatch ですでにヘッダーを選んだ場合は、`srv6?` のように省略できる層でも検査の失敗でパケットを拒否します。

reject しないすべての case で値を制限する primary のフィールドが少なくとも 1 つ必要です。
`(1, _): accept;` と `(_, 1): accept;` には共通の制限対象がないため、不在を判定できません。
start state の write-back が書き換えるフィールドは数えません。

なお、`transition select` に `default` を書かなかった場合も暗黙に reject になります。P4-16 の spec ではこのケースは未規定ですが、codegen の決定性を保つため reject に固定しています。

### 6.3 state 本体に statement を書く

| statement | 意味 | 制約 |
|---|---|---|
| `pkt.extract(<out>)` | aux や primary を取り込み、R4 を進めます。 | 対象の header は byte-aligned である必要があります。同じ aux を複数の state で extract すると、filter はパケットが最後に通った extract の位置を読みます。 |
| `pkt.extract(<stack>.next)` | スタックに 1 要素を push します。 | push は 1 つの state につき 1 回までです。 |
| `pkt.advance(...)` | byte 単位でスキップします。テンプレートは §7.1 の 3 種です。 | primary フィールドで駆動する advance は extract と同じ state に置けないため、専用の state に分けます。aux 駆動、lookahead、literal の advance は同じ state に置けます。 |
| `pc.set(...)` / `pc.decrement(...)` | ParserCounter の操作 (§7.8) | `set` が読むフィールドは 1 byte 以内です。その header は、state に至るすべての経路で extract しておきます。 |

1 つの state の中では `extract`、counter 操作、`advance` の順に書くのが基本です。

- 定数の `decrement` は順序に依存しないので、`advance` の後にも書けます。
- `lookahead` や header のフィールドを読む counter 操作は、cursor が動く前に評価されます。この扱いは inline の state でも loop の callback でも変わりません。
- 次の書き方は未対応として拒否します。必要なときは state を分けてください。
  - `advance` や counter 操作の後に `extract` を書く
  - フィールドに依存する counter 操作を `advance` の後に書く
  - フィールドに依存する `advance` を、ほかの `advance` と同じ state に書く
- state が 1 つだけの parser でも、追加の counter 操作と `advance` は省略されません。

### 6.4 transition select の鍵

鍵は最大 3 本のタプルです。鍵にできるのは次の 3 種です。

- extract 済み header のフィールド `hdr.<field>` または `<stack>.last.<field>` です。aux gating に使う場合は単一 byte 内に収める必要があります。
- `pkt.lookahead<bit<N>>()` です。未消費の先頭 N bit を覗きます。N は 8、16、24 のいずれかです。
- `<counter>.is_zero()` です。ParserCounter の残量を判定します。case 値は `true` または `false` です。

複数の case に当てはまるときは、先に書いた case に進みます。`default` は何にでも一致するので、その後ろに書いた case は効果がありません。

`<counter>.is_zero()` は単独で使います。例外は TLV の loop の entry state (§7.7) で、lookahead の鍵を 1 つだけ続けて書けます。counter とフィールドの両方を調べるときは、state を 2 つに分けます。

case 値は整数 literal、同一ファイルで宣言した named const、`<enum>.<MEMBER>` の形の enum の member、wildcard の `_`、bool のいずれかです。鍵の field の型が enum なら、`gtp.p4` の `gtp_ext_type_t.NONE: accept;` のように member で書けます。範囲 match は書けません。named const を使うと識別値に名前が付くので、srv6.p4 の `SRV6_ROUTING_TYPE: walk;` のように value-only const (§5) を立てて、コメントで RFC を引きながら書けます。整数 literal を inline で書く場合は、その値の出典をコメントで残します。

enum の member を書けるのは、その enum を型にした鍵か、enum と同じ幅の `bit<N>` の鍵です。
それ以外の鍵と `<counter>.is_zero()` の鍵では、loader が reject します。
数値は鍵の幅に収まる値だけを書けます。`true` と `false` は `<counter>.is_zero()` の鍵にだけ書け、この鍵にはほかに wildcard の `_` だけを書けます。それ以外の arm は loader が reject します。

## 7. 可変長構造でどの機構を選ぶか

可変長や多態のプロトコルは、下表から機構を選びます。codegen 上の扱いは [Kunai コンパイラのパイプラインを読む (§6.5)](./dsl-walk.md#65-vocab-の-8-つの機構を生成側から見る) の Mechanism 1 から 8 にあります。ここでは vocab に何を書くかだけを示します。

| 構造 | 機構 | 実例 |
|---|---|---|
| 固定 header と、長さフィールドで駆動する不透明な trailer | §7.1 variable trailer | nsh の length です。tcp の data_offset と ipv4 の ihl は、この機構を使わず、§7.7 と §7.8 の ParserCounter に option 領域の長さを入れます。 |
| 区切りが無く、ユーザーが `+` で明示する同一 header の連接 | §7.2 chain self-loop | mpls |
| next フィールドで自走する同一形の拡張ヘッダ連鎖 | §7.3 parser self-loop | ipv6 ext、gtp ext |
| ParserCounter で要素数を数えながら 1 個ずつ push する固定間隔の要素列 | §7.4 element-driven stack walk | srv6 segments |
| フラグで gate された単発 optional | §7.5 gated single aux | gtp opt |
| フラグの bit ごとに長さが決まる optional 列 | §7.6 flag-triggered | gre |
| kind byte で dispatch する TLV option 列 | §7.7 TLV options walk | tcp options |
| byte 数 counter で終端を判定する TLV walk | §7.8 ParserCounter walk | ipv4 options |

排他制約として、OPT_* const family (§7.6) と non-trivial parser block は同一ファイルで併用できません。loader の `validateLayoutExclusivity` が reject します。codegen は parser machine を優先するので、OPT_* が気付かれないまま無効になる事故を防ぐのが目的です。

カーネル下限にも注意してください。§7.2 / §7.3 / §7.7 / §7.8 の self-loop と chain quantifier は `bpf_loop` に変換されるため、Linux 5.17 以降が必須です。trivial と §7.1 / §7.5 / §7.6 だけのチェインは、より古いカーネルでも動作します。

### 7.1 variable trailer に `pkt.advance` の 3 テンプレートを使う

statement として書ける advance は次の 3 形のみで、任意の式は parse されません。

```p4
pkt.advance(64);                                            // (a) literal: 固定 bit 数 (8 の倍数、> 0)
pkt.advance(((bit<32>)(hdr.ihl - 5)) << 5);                 // (b) field 減算形: (F - K) * 2^(S-3) byte
pkt.advance(((bit<32>)(hdr.hdr_ext_len & 0x0F)) << 6);      // (b') field mask 形: (F & MASK) * 2^(S-3) byte
pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); // (c) lookahead 形: 覗いた byte 値 * 2^(S-3) byte
```

制約は `parser_machine.go` の `buildAdvance*` にあります。

- (b) と (b') の `F` は 1 byte 内に収まるフィールドに限り、byte 境界は跨げません。`-K` と `&MASK` は併用できません。
- codegen は byte 単位でしか進められないため、shift は `S >= 3` が必要です。1 歩は 512 byte までなので `S <= 12` です。
- (c) の lookahead 幅 M は 8 の倍数で 4096 以下 (filter が読む 512 byte の窓) です。slice `[hi:lo]` はちょうど 8 bit かつ byte 境界から始まる必要があります。
- mask は verifier 対策を兼ねます。`& 0x0F` のように上限を抑えておくと、verifier が静的上限を証明できます。同じ目的のキャップは ipv6.p4 の `@kunai_variable_tail[..., mask=0xff]` (§8) でも使われています。raw advance の実例は ipv4.p4 / tcp.p4 のコメントを参照してください。
- (b) で primary を対象にする advance は、extract と同じ state には書けません。専用の state に分けます。ほかの可変長の読み飛ばしの後ろにも置けます。先に extract した aux のフィールドで進めることもでき、そのときの `target` は aux です。

### 7.2 MPLS 型の chain self-loop

vocab 側は const だけで済み、parser block は trivial のままにします。self-dispatch の `KUNAI_MPLS_MPLS_NO_CHECK`、構造 const の `MPLS_MAX_DEPTH`、`MPLS_CHAIN_END_S` を §5 のとおり宣言します。ユーザーが `mpls+` や `mpls{1,8}` のように上限が無いか 4 を超える quantifier を書いたときだけ bpf_loop に変換されます。`mpls{1,3}` のように上限が 4 以下なら静的に unroll します。

### 7.3 IPv6 ext 型の parser self-loop

`extract(<stack>.next)` で 1 要素を push し、`<stack>.last` で直前の要素を参照しながら自走する形です。

```p4
parser IPv6Parser(packet_in pkt, out ipv6_h hdr, out ipv6_ext_h[8] exts) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.version, hdr.next_header) {
            (6,  0): parse_ext;
            (6, 44): parse_ext;
            (6, 60): parse_ext;
            (6,  _): accept;
            default: reject;
        }
    }
    state parse_ext {
        pkt.extract(exts.next);                  // push (1 state 1 push)
        transition select(exts.last.next_header) {
            0:  parse_ext;                       // self-loop
            44: parse_ext;
            60: parse_ext;
            default: accept;
        }
    }
}
```

- loop の上限は `<SELF>_MAX_DEPTH` で、スタック容量は上限を兼ねません。loader はスタック容量として、push を行う state の数に (1 + `<SELF>_MAX_DEPTH`) を掛けた値以上を要求し、足りないと `the parser can push N entries onto X but it holds M` の load エラーにします。`<SELF>_MAX_DEPTH` を宣言しないと既定の 8 が使われるので、push が 1 か所でも容量は 9 必要です。ipv6.p4 は `IPV6_MAX_DEPTH = 4` を宣言しているため必要な容量は 5 で、`[8]` に収まります。
- 要素 header が可変長 tail を持つ場合は、`@kunai_variable_tail` を header に付けます (§8)。
- 連鎖の最後の next_header を親の dispatch に反映したい場合は `@kunai_writeback` を使います (§8)。

### 7.4 SRv6 型の element-driven stack walk

SRv6 の segment list は ParserCounter をセグメント数で seed し、1 要素ずつ push する element-driven walk で表現します。bundled srv6.p4 は `@kunai_layout` / `@kunai_stack_count` / `@kunai_variable_tail` を一切使いません。要素数も next-header 位置もこの walk の形から loader と codegen が導出します。

```p4
@kunai_option_region[on_fault=fail]      // 要素数で数える walk には必須 (§8)
parser SRv6Parser(packet_in pkt,
                    out srv6_h        hdr,
                    out srv6_seg_h[8] segments) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        // セグメント数 = last_entry + 1 で counter を seed
        // (RFC 8754: last_entry は最後のセグメントの index)
        pc.set((bit<8>)(hdr.last_entry + 1));
        transition select(hdr.routing_type) {
            SRV6_ROUTING_TYPE: walk;     // routing_type 4 で SRH 確定
            default:           reject;
        }
    }
    state walk {
        transition select(pc.is_zero()) {
            true:  accept;
            false: consume_seg;
        }
    }
    state consume_seg {
        pkt.extract(segments.next);      // 16 byte を 1 個 push
        pc.decrement(1);                 // 1 要素ぶん減らす
        transition walk;
    }
}
```

`pc.set((bit<8>)(hdr.<F> + K))` の bare-cast add 形 (scale=1) が walk を element-driven にします。1 セグメントを push するごとに counter が 1 減るため、loader は `any` / `all` の要素数を seed フィールド `last_entry` と addend `+1` から導出し、`@kunai_stack_count` は不要です。`consume_seg` がスタックへ push するため `@kunai_layout` も不要で、スタックの base は push state の layer-entry offset (`sizeof(srv6_h)` = 8) から決まります。

ほかの walk では、seed の値と push の回数が一致するとは限りません。次の walk は、counter が 0 になる前に終端マーカーで終わることがあります。

```p4
state walk {
    transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
        (true,  _): accept;
        (false, 0): accept;        // 終端マーカー
        (false, _): consume_seg;
    }
}
```

このような walk では、filter が実行時に push の回数を数えます。レイヤは walk が終わった位置で終わります。スタックには、walk が push しうる要素の数である `<SELF>_MAX_DEPTH` + 1 個以上の容量が必要です。

seed の値を要素数として使うのは、parser が srv6.p4 と同じ形のときだけです。条件は次のとおりです。

- entry state は primary を extract して counter を設定し、ループに進むか reject します。
- ループは counter だけで終わります。
- 1 つだけの sibling は、要素を 1 個 push し、counter を 1 減らしてループに戻ります。
- primary header にも要素にも、variable tail と write-back がありません。
- `<SELF>_MAX_DEPTH` はスタックの容量以上です。

同じ count から next-header 位置も決まります。walk の収束後、codegen は R4 を `layer_entry + 8 + (last_entry+1)*16` へ再アンカーします。これは TLV を持たない SRH では segment list の末尾がそのまま next header になるという RFC 8754 の性質を使っています。そのため Padding や HMAC などの末尾 TLV を持つ SRH を越えて `eth/ipv6/srv6/tcp` のように別レイヤを繋ぐのは非対応です。RFC 8754 Section 2 で TLV は optional のため規約準拠の制限であり、`srv6.segments[N]` や `any` / `all` は末尾 TLV の有無に関わらず動きます。

`routing_type 4` は `SRV6_ROUTING_TYPE` という value-only const で名付けます。phantom parent の `ROUTING` なので `KUNAI_` は付けません。詳しくは §5 を参照してください。loader は select arm に畳み込むだけで dispatch edge とは扱いません。

### 7.5 GTP 型の gated single aux

```p4
state start {
    pkt.extract(gtp);
    transition select(gtp.e, gtp.s, gtp.pn) {
        (0, 0, 0): accept;        // 全 bit 0 → optional 無し
        default:   parse_opt;     // どれか立っていれば aux あり
    }
}
state parse_opt {
    pkt.extract(opt);
    ...
}
```

aux を読む filter は、パケットがその aux を持つかどうかを調べます。次の 2 つの形では、primary header との 1 回の比較で済みます。

1. default→aux 形は、上の GTP の例の形です。明示した case がちょうど 1 個で、その値がすべて 0 です。default は aux state を指します。
2. explicit 形では、1 個の明示した case が aux state を指します。鍵は 1 本で、値は具体値です。quic.p4 はこの形で `long` に進みます。

   ```p4
   transition select(hdr.form) {
       quic_form_t.LONG: parse_long;
       default:          accept;
   }
   ```

gating の鍵は primary header のフィールドで、全鍵が同一 byte 内に収まる必要があります。aux はどの経路でも同じ offset に置きます。すべてのパケットが通る state の aux には検査が要りません。

#### walk が aux の位置を記録する

```p4
state skip_dcid {
    pkt.advance(((bit<32>)(long.dcid_len - 0)) << 3);
    transition parse_scid;
}
state parse_scid {
    pkt.extract(scid);             // 位置はパケットごとに変わる
    transition accept;
}
```

quic.p4 の `scid` は、長さがパケットごとに違う connection ID の後ろにあります。このような aux では、walk が extract した位置を stack slot に記録し、filter がそれを読みます。extract しなかったパケットは、その aux を持たないものとして扱います。

記録のための宣言は要りません。§7.7 の option を除き、上の 2 つの形に当てはまらない aux は、どれも位置を記録します。たとえば次のような aux です。

- 可変長の `pkt.advance` や `@kunai_variable_tail` の後ろにある aux
- entry state から select を 2 回以上たどる aux
- 長さの違う経路が合流した先にある aux
- 複数の state で extract する aux

記録する aux は、8 byte の slot 36 個のうち 1 個を使います。slot を使うのは、filter がその aux を読むときだけです。

#### 長さが違う要素をスタックに積む

```p4
@kunai_variable_tail[len_field=ext_length, scale=4, min_total=4]
header gtp_ext_h { bit<8> ext_length; bit<16> ext_type; gtp_ext_type_t next_ext; }

state parse_ext {
    pkt.extract(exts.next);        // 次の要素はこの要素の tail の後ろから始まる
    transition select(exts.last.next_ext) {
        gtp_ext_type_t.NONE: accept;
        _:                   parse_ext;
    }
}
```

gtp.p4 の拡張ヘッダは variable tail を持つため、要素と要素の間隔が決まりません。このようなスタックでは、filter が読む要素ごとに slot が要ります。ループが要素の間でほかの byte を消費する場合も同じです。

- 定数の添字は slot を 1 個使います。
- `s[h.i]`、`any`、`all` は、walk が push しうる要素の数だけ slot を使います。

長さが固定の要素も、可変長の読み飛ばしの後ろや、長さの違う経路が合流した先から始められます。この場合は、先頭の要素の位置に slot を 1 個、要素数に 1 個使います。

### 7.6 GRE 型の flag-triggered optional

parser block は trivial のままにして、§5 の表にある OPT_* const で宣言します。P4-16 の `select` は等値マッチしかできず bit-test を表現できないため、この族だけ const 駆動になっています。gre.p4 のコメントも参照してください。

```p4
const bit<8> GRE_OPT_FLAGS_BYTE_OFFSET = 0;     // flag byte の位置 (primary 内)
const bit<8> GRE_OPT_TRIGGER_C         = 0x80;  // bit mask
const bit<8> GRE_OPT_LEN_C             = 4;     // 立っていたら 4 byte 進む
const bit<8> GRE_OPT_TRIGGER_K         = 0x20;
const bit<8> GRE_OPT_LEN_K             = 4;
```

宣言順が wire 上の出現順になり、codegen はその順で advance します。TRIGGER と LEN は NAME で必ずペアにします。

### 7.7 TCP 型の TLV options walk

kind byte で dispatch する TLV 列です。`tcp.p4` の entry state は次の形です。ここでは kind の多くを省きました。

```p4
state parse_options {
    transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
        (true,  _): accept;               // option の byte が残っていない
        (false, 1): parse_nop;
        (false, 2): parse_mss;
        (false, _): parse_unknown_opt;
    }
}
```

形状の要件は `IsMultiStateLoopEntry` が定義しており、次のとおりです。

- `parse_options` のような entry state は本体が空で、`transition select` だけを持ちます。
- select の鍵は `pkt.lookahead<bit<N>>()` 単独、`<counter>.is_zero()` 単独、その 2 本のタプルのいずれかです。N は 8、16、24 のいずれかです。kind の途中でパケットが終わるときは、ほかの kind と同じ case に進みます。
- 各 case の遷移先は accept / reject か、entry に戻る sibling state です。sibling は直接戻るほかに、extract したヘッダのフィールドを `select` で検証し、正常なら entry、不正なら `default: reject;` に遷移できます。
- sibling に入れるのは entry state からだけです。ほかの state でも同じ処理が必要なら、sibling と同じ内容の state を別に書きます。parser の `start` も sibling にはできません。

複数の case に当てはまるときは、P4 と同じく先に書いた case に進みます。`(false, _)` より後ろにある同じ counter 状態の case や、同じ kind の 2 つ目の case は効果がありません。counter が 0 のときの case でも `(true, 5): reject` のように kind を書けます。この場合は領域の直後の byte と比較し、遷移先は accept か reject に限ります。

sibling の書き方には次の 3 パターンがあります。以下は `tcp.p4` からの抜粋で、`pc` は TCP options の残り byte 数を管理する ParserCounter です (§7.8)。`pkt.extract(mss)` は宣言されたヘッダ長の 4 byte を読み進めますが、パケット中の `mss.length` が 4 であることまでは保証しないため、続く `select` で検証します。

```p4
state parse_mss {                             // (1) extract + 長さ検証
    pkt.extract(mss);
    pc.decrement(4);
    transition select(mss.length) {
        4: parse_options;
        default: reject;
    }
}
state parse_nop {                             // (2) 固定スキップ形
    pkt.advance(8);
    pc.decrement(1);
    transition parse_options;
}
state parse_sack {                            // (3) advance-only 形
    pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]);
    pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3);
    transition parse_options;
}
```

(3) は dispatched-but-not-extracted 形です。state 名を `parse_<aux>` にしておくと、loader が、その state に進む dispatch case の kind 値と `out tcp_opt_sack_h sack` のような out param を関連付けます。これにより、extract 無しでも DSL から `tcp.options.SACK.kind` などを参照できます。default だけを通ってその state に進む kind は、この option として扱いません。

codegen はループの callback の kind dispatch の前に、slot prelude と呼ぶ短い命令列を出力します。この命令列が kind byte を調べ、そのときの R3 を option base として stack slot に記録します。extract と field 駆動 advance の組よりも verifier に優しい形です。詳細は tcp.p4 の `parse_sack` コメントを参照してください。

#### option header に variable tail を付ける

```p4
@kunai_variable_tail[len_field=length, scale=1, min_total=2]
header tcp_opt_tfo_h { bit<8> kind; bit<8> length; }

state parse_tfo {
    pkt.extract(tfo);              // 2 byte を読み、tail を飛ばす
    pc.decrement(tfo.length);      // option 全体の長さ
    transition parse_options;
}
```

上の例は TCP Fast Open (kind 34) の option で、同梱の tcp.p4 にはありません。header に `@kunai_variable_tail` を付けると、walk は extract の後で tail を読み飛ばします。`length` は option 全体の長さなので、header の 2 byte を `min_total` で差し引きます。counter も同じ `length` で減らします。このような byte が無ければ、領域を byte 単位で数えられません。

extract する 1 つの option に、複数の kind byte や複数の state から進んでも構いません。この場合、filter は prelude ではなく extract の時点で位置を記録します。

#### option の後ろに配列を置く

SACK blocks や IPv4 RR addrs のように、option の後ろに固定長要素の配列がぶら下がる形では、`out tcp_sack_block_h[4] blocks` のように宣言だけのスタックを並べておきます。loader の `resolveOwnedStacks` が owner を自動で束ねます。owner になるのは、extract 1 個とその aux 駆動の advance 1 個を持つ state、または `parse_<aux>` の advance-only state です。DSL からは `tcp.options.SACK.blocks[0].left` のような 5-part path で届きます。

owner の header には、byte 境界から始まる `bit<8> length` が必要です。この値は option 全体の byte 数で、option 自身の header も含みます。要素の数はこの値から計算します。

DSL 上の参照名は `<proto>.options.<OUT_PARAM 名>.<field>` です。`options` セグメント名は `@kunai_option_segment` で変更できます。out param 名は case-insensitive に解決されるため、DSL では `MSS` や `SACK` のような大文字表記が使えます。

### 7.8 IPv4 型の ParserCounter walk

トレーラの残 byte 数で終端を判定する Tofino TNA 互換の形です。vocab には次の extern 宣言が必要です。

```p4
extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser IPv4Parser(packet_in pkt, out ipv4_h hdr, ...) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set(((bit<8>)(hdr.ihl - 5)) << 5);   // 残 trailer byte 数 (§7.1 と同じ cast-shift 形)
        transition select(hdr.version) {
            4:       walk;
            default: reject;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _):   accept;          // counter 枯渇 → 終了
            (false, 0):   accept;          // EOL
            (false, 1):   parse_nop;
            (false, 148): parse_router_alert;
            (false, _):   reject;
        }
    }
    state parse_nop { pkt.advance(8); pc.decrement(1); transition walk; }
    ...
}
```

`decrement` の引数には 3 つの形があります。literal の `pc.decrement(4)`、aux フィールドの `pc.decrement(opt.length)`、lookahead slice の `pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0])` です。aux フィールド形は byte-aligned な 8 bit フィールドに限り、primary は使えません。`set` が読むのは 1 byte 以内のフィールドです。primary のほか、state に至るすべての経路で extract した aux のフィールドも読めます。

`decrement` が読む値は、0 を含めて counter の残り以下なら何でも構いません。lookahead で読んだ長さによる `pkt.advance` は、読んだ byte より先に進む必要があります。長さがそれより小さいパケットは reject され、領域の中なら不正な領域として扱われます。

## 8. @kunai_* アノテーション

annotation はすべて structured 形式 `@name[k=v, ...]` で書きます。未知の annotation 名は将来の予約として無視されますが、既知の annotation にある未知のキーは reject されます。typo に気付かないまま no-op になるのを防ぐためです。header と parser の annotation の定義は `vocab/header_annotations.go` にあります。

| annotation | 付く場所 | キー | 用途 |
|---|---|---|---|
| `@kunai_variable_tail` | header | `len_field` 必須、`scale` 必須かつ 2 冪、`mask`、`shift`、`base`、`min_total` | extract の後に、`(field値 [& mask] [>> shift]) * scale - min_total + base` byte だけさらに進む可変 tail を表します。`min_total` は、gtp_ext_h の `ext_length` × 4 のように length field が固定部込みの全長を表すときに、その固定部を差し引くために使います。scaled 値が `min_total` 未満なら、header 不正として reject します。`len_field` は 1 byte 内のフィールドに限ります。 |
| `@kunai_writeback` | header | `source` 必須、`parent=proto.field` 必須 | スタック要素の `source` byte を親 header の field 値として見せます。後続の dispatch、where、bracket predicate は ipv6 ext の next_header のように連鎖の最終値を使えます。値は layer ごとの stack slot に保持し、パケットは書き換えません。両 field とも byte-aligned な 8 bit です。 |
| `@kunai_option_segment` | parser | `name` 必須 | DSL の option セグメント名を `options` から変更します。 |
| `@kunai_option_region` | parser | `on_fault` 必須 (`skip` / `fail`) | header が長さを宣言する counter 区切りの walk で、parse 失敗時の扱いを `skip` か `fail` で決めます。省略時は `skip` ですが、byte で数えない領域では `fail` の明示が必要です (spec D-029)。詳細と条件は表の下を参照してください。 |
| `@kunai_layout` | parser param の `out X[N]` | `after` 必須。値は `primary` または他 stack 名 | declare-only スタックの base offset を anchor し、push されない top-level スタックには必須です。SRv6 は §7.4 の element-driven walk を使い base が push state から決まるため、bundled vocab では現在使われていません。loader は引き続きサポートします。 |
| `@kunai_stack_count` | parser param の `out X[N]` | `field` 必須、`offset` | `any` / `all` quantifier 用の実行時要素数を、primary の `field` 値 + `offset` で与えます。`field` は byte-aligned な 8 bit です。要素数を counter から導出する stack (§7.4) では、seed と異なる宣言はエラーになります。parser が push するほかの stack では walk が要素を数えるので、宣言しても効果はありません。 |

`@kunai_option_region` の動作と制約は次のとおりです。

- `skip` では layer はその walk の aux を持たず宣言された長さの先へ進み、失敗は `<proto>.<option セグメント>.valid` で確認できます。`fail` ではパケットを reject し、filter が読まなくても walk するため命令数が増えます。
- 領域として認識されるのは、select が `counter.is_zero()` で終わり他の枝がすべて loop に戻る multi-state loop です。counter は loop に入る前に header field から設定します。1 状態の counter loop は対象外です。
- byte 単位で数える領域は、パケットが loop に入った位置から始まり、そのときの counter の値だけ続きます。それまでに何を extract し、読み飛ばし、decrement したかは問いません。長さのフィールドと option の間に header があり、宣言された長さがその header を含むときは、header のサイズだけ counter を decrement します。
- spec D-029 のとおり、要素数を数える counter のように byte 単位で宣言されない walk は `skip` にできず、`fail` の明示が必要です。領域の無い parser に書く、2 回書く、未知の key を書く場合はいずれも loader エラーになります。

使用例は `variable_tail` と `writeback` を使う ipv6.p4 にあります。以前 erspan.p4 で使っていた `@kunai_dispatch_require` は撤廃され、現在は `const bool KUNAI_ERSPAN_GRE = ...;` (§5.1) で記述します。`@kunai_layout` / `@kunai_stack_count` は現在 bundled vocab に使用者はいませんが、loader は両方の annotation を引き続き解釈します。

## 9. loader と codegen が reject するものを知る

vocab を書いたら、まず `go test ./pkg/kunai/vocab/...` で確認します。典型的なエラーとその対処を早見表として示します。まずは `vocab/loader.go` の loader が出すエラーです。

| エラーの要旨 | 原因と対処 |
|---|---|
| `missing primary header "<name>_h"` | primary header 名がファイル名と一致していません。 |
| ``only a serializable `enum bit<N> <Name> { A = 1, ... }` is supported`` | 値の無い enum か、`enum int<N>` です。underlying type に書けるのは `bit<N>` だけです。`enum bit<N>` にして member に値を書きます (§4)。 |
| `unknown field type "X"` | field の型が `bit<N>` でも、先に宣言した enum でもありません。enum は header より前に宣言します。 |
| `value N of E.A does not fit in bit<W>`、`enum "E" declares member "A" twice` | enum の member の値が幅を超えているか、名前が重複しています。 |
| `"in" cannot be an enum member name`、`declares member "any", which is a word of the Kunai filter language` | member の名前が `_`、P4-16 の予約語、filter 言語の語のいずれかです。名前を変えます (§4)。 |
| `const expression has more than 1024 terms` | 細工したファイルを止める上限です。operand、`!`、括弧の組をそれぞれ 1 項と数えます。余分な括弧と `!` を減らします。 |
| `pkt.lookahead<bit<N>>() is wider than 4096 bits`、`shift S=N is larger than 12`、`array size N must be between 1 and 65535`、`@kunai_variable_tail.base=N is larger than 65535` | 細工したファイルを止める上限です。覗き読みと advance の 1 歩は、filter が読む 512 byte の窓を出られません。これより大きい値は、codegen が出す 32 bit の値で桁あふれします (§7.1)。 |
| `select arm E.A is a bit<8> enum value but key h.f is bit<4>`、`select arm E.A does not match key h.f, whose type is enum F` | enum の member を、幅の違う鍵か別の enum の鍵の case 値に書きました。型が enum の鍵に書ける member は、その同じ enum のものだけです。`bit<N>` の鍵には、同じ幅の enum の member か整数を書きます (§6)。 |
| `const "X" must begin with "<SELF>_"` | self-prefix が抜けています。 |
| `const "X" does not match <SELF>_{...} or KUNAI_<SELF>_{...}` | 命名パターンに一致していません。`<PARENT>` に underscore を含めた場合などが典型です。 |
| `... is an inter-layer dispatch edge — prefix it with KUNAI_` / `... is an inter-layer dispatch edge, prefix it with KUNAI_` | 実在する親に対する Field / NO_CHECK という dispatch shape に、印が付いていません。`KUNAI_` を付けます (§5)。 |
| `KUNAI_ marks an inter-layer dispatch edge ... drop the KUNAI_ prefix for a value-only select-match const` | `KUNAI_` が付いているのに、親が routing_type や option kind のような非プロトコルです。`KUNAI_` を外します (§5)。 |
| `uses the SANITY family, which has been removed` | parser block の自己検証 (§6.2) に書き換えます。 |
| `HDRLEN_* const family is no longer supported` | `pkt.advance` テンプレート (§7.1) に書き換えます。 |
| `duplicate const "X"` / `duplicate header "X"` / `duplicate enum "X"` / `enum "X" has the name of a const declared above` / `duplicate protocol "X"` | 重複宣言です。header、enum、const、extern、parser は file の中で 1 つの名前空間を共有します。p4c の無い vendored 環境でもエラーになるよう、loader でも検査しています。 |
| `dispatch consts "X" and "Y" both dispatch under "p"` | 1 つの子が同じ親に 2 つの Field dispatch を宣言しています。1 つを残し、同じ field に対する別の値なら `_ALT_<NAME>` に書きます (§5)。 |
| `dispatch const "X" claims p.f == v, which "Y" in ... already claims` | 別の子が同じ親 field の同じ値を宣言しています。どちらかの値を変えるか、1 つの protocol にまとめて predicate で見分けます (§5)。 |
| `@kunai_dispatch_require on "X" has been removed` | 撤廃済みの `@kunai_dispatch_require` を使っています。`const bool KUNAI_<SELF>_<PARENT> = <expr>;` (§5.1) に書き換えます。 |
| `dispatch expression "X" ...` | `const bool KUNAI_<SELF>_<PARENT> = <expr>;` の親名・フィールド名・ビット幅（最大 32 bit / 4 byte 窓）・マスク・値域・充足可能性（恒偽／無条件真）のいずれかに違反しています (§5.1)。 |
| `declares both a non-trivial parser block and OPT_TRIGGER_*` | §7.6 と parser machine は排他です。どちらかに寄せます。 |
| `OPT_TRIGGER_X declared without matching OPT_LEN_X` | TRIGGER と LEN はペアが必須です。逆向きも同じです。 |
| `MAX_DEPTH ... exceeds cap 64` | loader の上限は 64 です。codegen は chain の反復と 1 状態の self-loop を 32 までしか扱わないので、後述の表も参照してください。verifier の命令数予算も考えると、一桁を推奨します。 |
| `top-level declare-only aux stack "X" has no @kunai_layout` | push されない top-level スタックを使うと出ます。`@kunai_layout[after=primary]` を付けます (§8)。SRv6 のように `consume_seg` で push する形 (§7.4) なら、このエラーは出ません。 |
| `CHAIN_END const "X" references unknown field` | `<FIELD>` が primary にありません。 |
| `@kunai_option_region is missing required key on_fault` / `on_fault must be skip or fail` / `given twice` | §8 のとおり、annotation には `on_fault=skip` か `on_fault=fail` を 1 回だけ書きます。 |
| `@kunai_option_region on a parser with no header-bounded region` | 領域を持たない parser に annotation を書いています。§8 を参照して annotation を外します。 |
| `the region walked by state "X" is not counted in bytes` | 失敗を `skip` できない領域です。§8 と spec D-029 のとおり、loop のどの経路でも counter を byte 単位で減らすか、`@kunai_option_region[on_fault=fail]` を付けます。 |

次に、`vocab/parser_machine.go` の parser machine が出すエラーです。

| エラーの要旨 | 原因と対処 |
|---|---|
| `parser blocks declared; MVP supports at most one` | parser block は 1 個までです。 |
| `parser "P" has N states; MVP cap is 16` | state 数が上限を超えています。 |
| `transition select has N keys; MVP cap is 3` | 鍵は 3 本までです。タプルを分解します。 |
| `` `pkt.lookahead<bit<N>>()` select keys must be 8, 16, or 24 bits `` | 覗き読みの鍵は 8、16、24 bit のいずれかです。ほかの幅は `pkt.advance` の引数で slice するか、先に header を extract します。 |
| `select arm N does not fit key K, which is bit<W>` / `select arm true for key K` / `select arm N for a <counter>.is_zero() key` | 数値は鍵の幅に収め、`true` と `false` は `<counter>.is_zero()` の鍵にだけ書きます (§6.4)。 |
| `state "X" pushes N stack entries; MVP allows at most one` | push は 1 つの state に 1 回までです。 |
| `state "X" mixes pkt.extract with primary-targeted pkt.advance` | primary 駆動の advance を専用の state に分離します。 |
| `has no start state` | P4-16 で必須の `state start` がありません。 |
| `no packet leads parser "P" to accept` | すべての経路が reject で終わるので、どのフィルタも一致しません。深さの上限で終わりうるループと、`on_fault=skip` の領域は、accept で終わるものとして数えます。先に書いた `_` の case に隠れている case がないか確かめます。 |
| `parser "P" can end in state "S" after N bytes, but foo_h has M` | 層の長さは、primary header の長さ以上です。reject で終わらない経路では、必ず primary header を extract します。ループや領域があれば、その手前で extract します。 |
| `@kunai_stack_count gives stack "X" F + K entries, but the parser pushes G + L of them` | 要素数が annotation と `pc.set` で食い違っています (§7.4)。annotation を消します。 |
| `state "S" belongs to the loop of state "L" and is also entered from state "T"` | TLV の loop に属する state は、その loop の中でだけ動きます (§7.7)。`T` からの経路には、同じ内容の別の state を用意します。 |
| `the parser starts in state "S", which the loop of state "L" also runs` | 開始 state は loop の一部にできません。loop には専用の state を用意します。 |
| `` stack "X" lies behind option "Y", whose header "Y_h" has no byte-aligned `bit<8> length` field `` | option の後ろに並ぶ要素の数は、その option の `length` から求めます (§7.7)。長さの byte をこの名前で宣言します。 |
| `state "S" extracts option "Y" without skipping the entries of stack "X" behind it, as state "T" does` | option を extract する state は、どれも後ろの要素を advance で読み飛ばす必要があります。その kind の遷移先を `T` にします。 |

最後に、DSL 式のコンパイル時に resolver と codegen が出すエラーです。

| エラーの要旨 | 原因と対処 |
|---|---|
| `no dispatch constant for "foo" under "udp"` | 途中の層を省略した場合も含め、`foo` の親を確認します。`udp/foo` を許可するには `foo.p4` に `KUNAI_FOO_UDP_<FIELD>`、`KUNAI_FOO_UDP`、`KUNAI_FOO_UDP_NO_CHECK` のいずれかを宣言します (§5.4)。 |
| `repeated foo needs a dispatch constant under itself` | 2 回以上繰り返せる quantifier、つまり `+`、`*`、上限が 2 以上の `{n,m}` には self-dispatch が要ります。§5.3 と spec D-037 のとおり `KUNAI_FOO_FOO_*` を宣言します。self-dispatch が無い protocol には `?` までしか付けられません。 |
| `"mpls" after the alternation (vlan\|mpls) mixes a self edge with other parents` | `CHAIN_END` を持つプロトコルが、同じプロトコルと別の親を混ぜた alternation の直後にあります。選択肢ごとにフィルタを分けます。 |
| `parser machine P self-loop depth N exceeds cap M` / `multi-state self-loop depth N exceeds cap M` | `<SELF>_MAX_DEPTH` を下げます。既定は 8 です。1 状態の self-loop は 32 まで、TLV walk のような multi-state loop は反復が `MAX_DEPTH` + 1 回で上限が 64 なので、`MAX_DEPTH` は 63 までです。 |
| `state "S" of P loops on itself and also transitions to state "T"` / `loops on itself with counter operations or pkt.advance` | 1 状態の self-loop が繰り返すのは extract と、取り出したフィールドか `pkt.lookahead` で選ぶ自分自身・accept・reject への遷移だけです。accept のあとは次の layer の dispatch に任せます。ほかの状態へ抜けるループはどの形でも書けません。counter や `pkt.advance` には §7.7 の TLV walk か §7.8 の ParserCounter walk を使います。 |
| `chain "foo" max iterations N exceeds verifier-safe cap 32` | `foo+` / `foo*` の反復は `<SELF>_MAX_DEPTH` 回で、上限は 32 です。`<SELF>_MAX_DEPTH` を下げるか、`foo{n,m}` で上限を明示します。 |
| `select key h.f at L:C: the distance from h to the cursor is not fixed in this state` | 鍵が前の state で extract した header を指し、その間に可変長の読み飛ばしがあるか、state に入る経路 (loop を含む) によって位置が変わります。その header を extract する state に select を移します。 |
| `state "S" reads a field of h, which some path to it does not extract` | `pkt.advance` や counter の操作が、state に入る経路のどれかで extract されない header を使っています。すべての経路で extract するか、extract する経路だけが入る state に分けます。 |
| `select key pc.is_zero() at L:C: a select tests a counter alone, or together with one pkt.lookahead key where a TLV loop starts` | 1 つの select が counter とほかの鍵を調べています (§6.4)。counter を調べる state と、ほかの鍵を調べる state に分けます。 |
| `select key h.f at L:C: no state on the way here extracts h` | 鍵が指す header は、select より前に extract されていません。先に extract します。 |
| `select key h.f at L:C: @kunai_writeback replaces this field, and codegen does not keep the new value here` | どれかの経路が `h` をもう一度 extract するか、extract しません。`h.f` を置き換える header の `source` のフィールドで select します。 |
| `@kunai_writeback on "X" targets P.F, but another header of the protocol writes back to P.G; a protocol may write back to one field only` | layer が保持する write-back の byte は 1 つです。write-back の対象は親の 1 つの field にします。 |

## 10. テストとチェックリスト

```bash
# 1. vocab がロードでき、resolver / codegen の既存テストが緑のまま (root 不要)
go test ./pkg/kunai/...

# 2. packet-level の意味検証 (root 必要、BPF_PROG_TEST_RUN)
#    gopacket でフレームを組み、DSL が accept/reject を正しく出すかを実カーネルで確認
sudo env "PATH=$PATH" "HOME=$HOME" "GOPATH=$(go env GOPATH)" "GOMODCACHE=$(go env GOMODCACHE)" \
    go test -v ./pkg/kunai/dsltest/

# 3. 実 verifier 通過 (host 込み)。新プロトコルの式を
#    internal/program/load_dsl_test.go の dslEntryExprs に足してから:
make test-bpf

# 4. カーネル matrix (CI は 6.1 / 6.6 / 6.12 / 6.15 / 6.18 / 7.0 / 7.1 / 7.2 / 7.3-rc4)。特に bpf_loop を使う形
#    (§7.3 / §7.7 / §7.8) は古いカーネルの 1M insn 予算に当たりやすいので必須
vimto -kernel :6.6 exec -- go test -v -count 1 -timeout 5m ./internal/program/ -run TestBpf

# 5. 本物の p4c で parse できるか (docker 必要、CI ゲート)
make p4c-check

# 6. .p4 から生成するファイルを更新する (CI ゲート)
#    spec/lean/Kunai/VocabData.lean と docs/{ja,en}/cli/generated/protocols.md
make lean-vocab
make docs-update
```

手順 4 の `vimto` は VM 上でテストを動かすランナーです。導入と使い方は [root 権限でのテスト](../privileged-tests.md) を参照してください。

リリース前のチェックリストを示します。

- [ ] primary header 名が `<ファイル名>_h` で、全 header が byte-aligned です。
- [ ] 子が自己検証する場合も、親ごとに `KUNAI_` 付きの定数を宣言しました。ヘッダーを識別できる組み合わせでは、一致する場合としない場合をテストしました。
- [ ] quantifier に対応させる必要があれば self-dispatch を宣言し、必要に応じて CHAIN_END と MAX_DEPTH も宣言しました。
- [ ] 可変長は §7 の 8 機構から選び、OPT_* と parser machine を混ぜていません。
- [ ] `pkt.advance` の mask で、verifier 向けの静的上限を確保しています (§7.1)。
- [ ] `dslEntryExprs` に式を追加し、dsltest に accept と reject の両方のケースを追加しました。
- [ ] `make p4c-check` が通ります。
- [ ] `make lean-vocab` と `make docs-update` を実行し、生成された差分を commit しました。
- [ ] 既存の .p4 の流儀に合わせ、識別値や layout の出典である RFC や 3GPP 文書をコメントで引用しました。
- [ ] `docs/ja/dsl-usage.md` と `docs/en/dsl-usage.md` のプロトコル一覧に追記しました。

なお、`internal/program/filterset_test.go` の `WantInsns` は命令数の pin であり、codegen 本体を変えたときだけ更新します。vocab 追加だけで既存の pin が動いた場合は意図しない副作用なので、原因を調べてください。

## 11. 実例として WireGuard を追加する

UDP 上のプロトコルで、msg_type が 1..4 のいずれかであるという自己検証も働かせる例です。
同梱の `wireguard.p4` がポート 51820 の WireGuard を扱っているので、この短い版には別の名前とポートを付けます。

```p4
// pkg/kunai/protocols/mywg.p4
//
// WireGuard transport (https://www.wireguard.com/protocol/).
// 全 message type 共通の先頭 4 byte: type (1 byte) + reserved (3 byte)。
header mywg_h {
    bit<8>  msg_type;
    bit<24> reserved;
}

// 待ち受けポートを検査します。ポートを固定しない運用では、
// この宣言を次の行の宣言に置き換えます。
// const bool KUNAI_MYWG_UDP_NO_CHECK = true;
const bit<16> KUNAI_MYWG_UDP_DPORT = 51821;

// msg_type は 1〜4 だけを許します。NO_CHECK を宣言した場合は
// この検査で mywg? の有無も判定します。
parser MyWgParser(packet_in pkt, out mywg_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.msg_type) {
            1:       accept;
            2:       accept;
            3:       accept;
            4:       accept;
            default: reject;
        }
    }
}
```

次のように確認します。

```bash
go test ./pkg/kunai/vocab/... ./pkg/kunai/resolve/...   # ロード + 解決
make p4c-check                                          # P4-16 互換
```

`internal/program/load_dsl_test.go` の `dslEntryExprs` に次を追加します。

```go
"eth/ipv4/udp/mywg",
"eth/ipv4/udp/mywg where mywg.msg_type == 4",
```

`make test-bpf` で verifier を通過させ、`pkg/kunai/dsltest/` に gopacket でフレームを組み立てる accept / reject テストを追加します。既存の `runner_test.go` のパターンを踏襲してください。これで次のように WireGuard パケットを絞り込めます。

```sh
sudo bpf-ninja -i eth0 'eth/ipv4/udp/mywg where mywg.msg_type == 1'
```

## 関連ドキュメント

- [vocab loader と試験の仕組み](./internals/kunai-vocab-and-testing.md) では、loader の処理順、const の分類、p4lite と P4-16 の違い、`make p4c-check` を説明しています。
- [Kunai コンパイラのパイプラインを読む (§6)](./dsl-walk.md#6-可変長の層を-walk-する) では、可変長 8 機構が codegen 上でどう扱われるかを説明しています。
- [DSL 文法定義](./dsl-grammar.md) では、filter 式と p4lite の formal EBNF を定義しています。
- [フィルタ式の書き方と実例](./dsl-usage.md) は対応プロトコル一覧を含むユーザー向けの CLI ガイドです。
