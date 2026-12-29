# 観測点と対象を選ぶ

<a id="capture-の観測点と対象を選ぶ"></a>パケットを取得する場所を観測点、観測するプログラムを対象（target）と呼びます。
まず[必要な環境](../getting-started.md#パケットを取得するための条件を確認する)を確認してください。

- 条件に合うコマンドは[定番キャプチャレシピ](../examples/capture-recipes.md)で探せます。
- スクリプトで取得と出力を確認するには [netns での自動検証](../examples/netns-capture.md)を使います。
- [手動の手順](../handtest.md)ではテスト用の XDP プログラムを作り、入口と出口を観測します。

例に出てくる `eth0`、プログラム ID、関数名は説明用の値です。
実際の値は `--list-progs` や `--list-funcs` で確認してください。

## 最小の例を試す

```sh
sudo bpf-ninja -i eth0 -c 10 -w first.pcap 'eth/ipv4/tcp[dport==443]'
```

インターフェース `eth0` に付いた XDP プログラムの入口で、宛先ポートが 443 の TCP パケットを 10 個取得し、`first.pcap` に書き出します。
`-w` を省くと、pcap-ng を標準出力に書き出します。

## 観測点を選ぶ

図[-@fig:capture-points] の上段は受信パケットの経路の一例です。
この経路では XDP と tc で Ethernet ヘッダーから、netfilter と cgroup-skb では IP ヘッダーからフィルタ式を書きます。
対応する全 11 種の hook は次の節にまとめています。

下段は、プログラム A が tail call で B に処理を渡す例です。
bpf-ninja 単体で観測できるのは、プログラムの入口（`entry`）、出口（`exit`）、`__noinline` サブ関数（`--func`）です。
tail call では B の入口の fentry が動きません。
B の開始時点や map 操作、helper や kfunc の呼び出しを観測するには、[inject-run](../inject-run-guide.md) でロード時にフックを追加します。

![受信パケットの経路とプログラム内の観測点。丸は既存の関数に付けるプローブ、四角は inject-run で追加するフック](../../figures/svg/capture-points-ja.svg){#fig:capture-points width=155mm}

| 指定 | 付く場所 | 使う場面 |
|---|---|---|
| `--mode entry` (既定) | 既存プログラムの入口 (fentry) | プログラムが受け取った直後のパケットを確認するときに使います。 |
| `--mode exit` | 既存プログラムの出口 (fexit) | 戻り値 (`where action == ...`) や書き換え後のパケットを確認するときに使います。 |
| `--mode entry EXPR --mode exit EXPR` | 入口と出口の両方 | 両方の条件に一致したパケットだけを取得するときに使います。[入口と出口の両方で絞り込む](gated-capture.md) で説明します。 |
| `--mode xdp` | bpf-ninja 自体がインターフェースの XDP プログラムになります。 | XDP プログラムが付いていないインターフェースで取得するときに使います。 |

entry と exit を使うには、BTF 付きの target プログラムがあらかじめ動いている必要があります。
どちらも BPF trampoline 経由で attach し、target プログラムを変更しません。
entry で見えるのはパケットだけです。
exit では `XDP_PASS`、`TC_ACT_OK`、`SK_PASS` などの判定も見えます。
hook ごとの判定の名前は [action atom](../dsl-usage.md#action-atom) に載っています。

`--mode xdp` には BTF は不要です。
hook の種類は target のプログラム型から自動で判定されます。
11 種類の hook (15 の `ebpf.ProgramType`) に対応しており、一覧は [対応する hook の種類と link type](#対応する-hook-の種類と-link-type) にあります。
`--mode tc-entry` と `--mode tc-exit` は非推奨の別名です。
指定すると警告を表示し、それぞれ `entry`、`exit` として動作します。

## target を指定する

| 指定 | 意味 |
|---|---|
| `-i IFACE`、`--interface IFACE` | インターフェースに付いた XDP プログラム |
| `-p ID`、`--prog-id ID` | program ID (対応する全 hook 種類)。複数指定できます |
| `--cgroup PATH` | cgroup v2 に付いた `cgroup-skb` または `sock-ops` プログラム (`BPF_PROG_QUERY` で ingress + egress + sock-ops を列挙)。両方が同じ cgroup に付いている場合は `-p ID` で明示します |
| `--netns PATH` | network namespace パス (`/proc/self/ns/net` や `/var/run/netns/foo` など) に付いた `flow-dissector` プログラム |
| `--sockmap ID\|PATH` | `SOCKMAP` または `SOCKHASH` (数値の map ID または bpffs の pin パス) に付いた `sk-skb` または `sk-msg` プログラム。両方が同じ map に付いている場合は `-p ID` で明示します |
| `-i IFACE --prog-name NAME` | インターフェースから到達できるプログラムを名前で選びます。複数指定できます |
| `--func NAME` | entry 関数の代わりに `__noinline` のサブ関数を対象にします。複数指定できます |

`-i`、`-p`、`--cgroup`、`--netns`、`--sockmap` はいずれか 1 つだけを指定します。
`-p`、`--prog-name`、`--func` のように複数指定できるフラグでは値をカンマで区切りません。`-p 1610 -p 1611` のように、値ごとにフラグを繰り返します。

### 対応する hook の種類と link type

| Hook 種類 | `ebpf.ProgramType` | セレクタ | Link type | DSL の開始層 |
|---|---|---|---|---|
| `xdp` | `XDP` | `-i`、`-p` | `LINKTYPE_ETHERNET` (1) | `eth/...` |
| `tc` | `SchedCLS`、`SchedACT` | `-p` | `LINKTYPE_ETHERNET` (1) | `eth/...` |
| `cgroup-skb` | `CGroupSKB` | `--cgroup`、`-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `netfilter` | `Netfilter` | `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `lwt` | `LWTIn`、`LWTOut`、`LWTXmit`、`LWTSeg6Local` | `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `flow-dissector` | `FlowDissector` | `--netns`、`-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `sk-reuseport` | `SkReuseport` | `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `socket-filter` | `SocketFilter` | `-p` | `LINKTYPE_ETHERNET` (1) | `eth/...` |
| `sock-ops` | `SockOps` | `--cgroup`、`-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `sk-skb` | `SkSKB` | `--sockmap`、`-p` | `LINKTYPE_USER0` (147) | `where ...` (ペイロードのみ) |
| `sk-msg` | `SkMsg` | `--sockmap`、`-p` | `LINKTYPE_USER0` (147) | `where ...` (ペイロードのみ) |

全 11 種類の hook について実行可能な最小例と検証手順を [hook キャプチャのサンプル集](../../../examples/hooks/README.md) にまとめています。

tc、netfilter、lwt、sk-reuseport、socket-filter の target は `-p ID` で指定します (ID は `bpftool prog show` などで確認します)。
tc では、カーネルが外側の VLAN tag を skb metadata に移してからプログラムを実行します。
tag を条件にするフィルタの書き方と `--tc-vlan-reinsert` は [tc で VLAN tag を扱う](../dsl-usage.md#tc-で-vlan-tag-を扱う) を参照してください。

L3 開始の target (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) は network header (L3) から始まり、Ethernet ヘッダを含みません。
フィルタ式は `ipv4/...` または `ipv6/...` で始めます。
`eth/...` で始めると警告が出て、誤った位置を読みます。
pcap-ng の link type は `LINKTYPE_RAW` (101) になり、Wireshark と tcpdump は先頭の version から IPv4 か IPv6 かを判定します。

netfilter の target は Linux 6.4 以降で使えます。
exit 判定は `where action == NF_DROP` または `where action == NF_ACCEPT` で絞り込めます。

`socket-filter`、`sock-ops`、`sk-skb` の stream parser はバイト長やコールバック固有の非 0 整数を返します。
これらでは `where action == ...` と pcap-ng インターフェースの両方で、非 0 の戻り値を `1` (`SKF_PASS`、`SOCK_OPS_NONZERO`、`SK_PASS`) に正規化します (`CollapseNonZeroAction`)。
`--func` でサブ関数を対象にした場合は生の戻り値をそのまま保持します。

`sk-skb` と `sk-msg` は L2/L3 ヘッダを持たない L7 ストリームのペイロードを扱います。
pcap-ng の link type は `LINKTYPE_USER0` (`DLT_USER0`, 147) です。
DSL ではパケット層のチェインを省略します (例: `where action == SK_PASS`)。`--cbpf` は拒否されます。

```bash
# cgroup-skb / sock-ops では packet が IP ヘッダから始まる
sudo bpf-ninja --cgroup /sys/fs/cgroup/my-service "ipv4/tcp[dport==443]" | tcpdump -n -r -
sudo bpf-ninja --cgroup /sys/fs/cgroup/my-service --mode exit "ipv4/tcp where action == SK_DROP"

# --netns で flow-dissector を観測する
sudo bpf-ninja --netns /var/run/netns/ns1 --mode exit "ipv4/icmp where action == BPF_OK"

# --sockmap で sk-skb / sk-msg を観測する (数値の map ID または pin パス)
sudo bpf-ninja --sockmap /sys/fs/bpf/my_sockmap --mode exit "where action == SK_PASS" -w payload.pcapng
```

### freplace のプログラムを対象にする

attach 済みの freplace (`BPF_PROG_TYPE_EXT`) も `-p <EXT_ID>` で指定できます。
`-p <dispatcher_ID> --list-progs` は freplace の子プログラムを表示します。
パケットの読み方と action 名は置換元の型に従って決まり、probe と BTF は EXT 自身を参照します。
attach されていない EXT は拒否します。

```bash
sudo bpf-ninja -p <EXT_ID> --mode entry 'eth/ipv4' --mode exit 'eth/ipv4' --emit both -w ext.pcap
sudo bpf-ninja -p <EXT_ID> --list-params
```

- EXT の entry が ctx の後に `orig_ret` などの整数引数を持つ場合は、`--func` なしで `--arg-filter`、`--list-params`、`--arg-echo` を使えます。
- 置換済みの stub への probe は拒否し、指定すべき EXT ID をエラーメッセージに表示します。
- freplace link を持つプログラムでは、ほかの global subfunction への probe も既定で拒否します。`--allow-dispatcher-slot` で解除できますが、その probe のために、後から行う freplace が `EBUSY` になる可能性があります。
- link の一覧は取得した時点のものです。並行して attach の状態が変わると、カーネルの attach エラーになる場合があります。そのときは一覧を取り直してください。

## 開始して停止する

出力先、停止するまでの件数、表示の詳しさは次のフラグで指定します。

| 指定 | 意味 |
|---|---|
| `-w PATH`、`--write PATH` | pcap-ng を PATH に書きます。指定しないと、1 本の pcap-ng ストリームを標準出力に書きます。shard と合算は [出力の分割、結合とサイズ制限](output.md) で説明します |
| `-c N`、`--count N` | N 個のパケットを取得したら停止します。0 は上限なしを意味し、既定値です |
| `--record-ident` | パケットの buffer のカーネルアドレスを各パケットのコメントに書き、別のツールの記録と対応づけられるようにします。[パケットの buffer を識別する](output.md#パケットの-buffer-を識別する---record-ident)を参照してください |
| `-v`、`--verbose` | attach した target などの詳しい情報を stderr に出します |

起動後に `capturing (...)...` と表示されてから、パケットを送ります。
Ctrl-C または `-c N` で停止すると、summary が表示され、最終的な pcap が出力されます。
条件に一致しないパケットは count に含まれません。そのため、一致しないことを確かめる試験では手動で停止してください。
停止後の確認手順は [出力の分割、結合とサイズ制限](output.md#停止後に確認する) を参照してください。

## `--mode xdp` で interface に直接 attach する

通常、bpf-ninja は既存のプログラム (XDP や tc のプログラムなど) に fentry/fexit で attach して観測するツールです。
一方 `--mode xdp` では bpf-ninja 自体が XDP プログラムとしてインターフェースに attach されます。

```bash
# TCP/443 だけを取り、ほかは素通しする (XDP_PASS)
sudo bpf-ninja --mode xdp -i eth0 "eth/ipv4/tcp[dport==443]"

# UDP をすべて取る
sudo bpf-ninja --mode xdp -i eth0 "eth/ipv4/udp"

# tcpdump の構文は --cbpf で使う (enable_libpcap 付きの build が必要)
sudo bpf-ninja --cbpf --mode xdp -i eth0 "tcp port 443"
```

- 条件に一致したパケットは per-CPU の ringbuf に書き込まれます。
- 戻り値は既定で `XDP_PASS` です。
  `--bench-drop` を指定すると、一致したかどうかにかかわらず、すべてのパケットに `XDP_DROP` を返します。本番通信のないベンチマーク専用環境でだけ使ってください。
- XDP プログラムがすでに付いているインターフェースでは起動しません。
  `error: interface eth0 already has XDP program (id=42, mode=driver); use --mode entry to observe it via fentry, or detach the existing program first` というエラーを出して停止します。
- `-i` の指定が必須です。
  `-p`、`--prog-name`、`--cgroup`、`--netns`、`--sockmap`、`--func`、`--arg-filter`、`--site`、`--hooks-json`、`--list-*` は併用できません。
- `--rx-hwts` (NIC のハードウェアタイムスタンプ) は `--mode xdp` でのみ使用できます。
  kfunc が使えない環境では警告を出し、ソフトウェアの時刻にフォールバックします。
  kfunc を使うときは、bpf-ninja は自身の XDP プログラムを対象のインターフェースに bind してロードします。
- [`--record`](../inject-hook-capture.md#判断材料を-packet-と一緒に記録する) は使用できません。
- `--raw-dump` が書く各 record の metadata では、`mode` field の値は 2 になります。entry は 0、exit は 1 です。field の一覧は [RawSample の layout を読む](../capture-datapath.md#rawsample-の-layout-を読む) にあります。

`--mode xdp` では、DSL と `--cbpf` のどちらのフィルタもロードできます。
フィルタはパケット上で直接動作するため、可変オフセットで読み出すときはパケット末尾との境界を比較します。

IPv4 と IPv6 はどちらも内側に IPv4 または IPv6 を指定できます。
たとえば `eth/ipv4/ipv6/tcp` や `eth/ipv6/ipv4/tcp` です。
外側の `protocol` または `next_header` で内側の IP を識別します（IPv4 は 4、IPv6 は 41）。
`ipv4{1,2}` や `ipv6{1,2}` の繰り返しでも同じ値を調べます。
gre の optional word、alternation、quantifier、capture 句、where 句も使用できます。
IPv6 拡張ヘッダの値はスタックに保持するため、`--mode xdp` は受け取ったフレームを書き換えずにそのまま通します。

## 複数のプログラムと関数に attach する

`-p` と `--func` はどちらも複数回指定できます。
`--func` で指定した関数ごとに、指定したプログラムのうち BTF とロード済みの `func_info` にその関数を持つものすべてに attach します。
`--func` を省略すると、各プログラムの entry 関数に attach します。

| 状況 | 動作 |
|---|---|
| 関数名が一部のプログラムの BTF にない | 警告を出さずにそのプログラムをスキップします |
| 関数名がどのプログラムの BTF にもない | エラーになります |
| 複数の関数名または複数のプログラムで、BTF FUNC はあるが `func_info` にない対象や外部宣言がある | 理由付きの警告を出してスキップし、件数を stderr に出力します |
| プログラム 1 つと関数名 1 つの指定で、その関数が使えない | 詳しい説明を表示して失敗します |
| すべての対象をスキップした | 切り分け資料へのリンクを表示して失敗します |

問題の切り分けは [Subprog エラーの調べ方](../troubleshooting.md#fentryfexit-の-subprog-エラーを調べる) を参照してください。

- すべての attach 点は 1 本の共有 ringbuf に書き込むため、出力は 1 つの pcap に時刻順に記録されます。
- `--arg-filter` は関数ごとに BTF を参照して解決します。同じ param 名が関数によって別の位置にあっても正しく動作します。
  指定した引数がない関数や、その位置を確認できない関数が 1 つでもあると、どの対象にも attach せずにエラーを返します。
- hook の種類が異なる target (XDP と tc など) は混在させられません。hook の種類ごとに bpf-ninja を起動してください。

たとえばモバイルコアの UPF では上り (UL) と下り (DL) の capture point が別のプログラムにあります。
これらのプログラムには多段の dispatcher (cpu_dispatch → CPUMAP → 方向別ハンドラ) を通って到達します。
`__noinline` のサブ関数は呼び出し元のプログラムごとにコピーされるため、DL の関数は IPv4 ハンドラ (id 1610) と IPv6 ハンドラ (id 1611) の両方に存在します。
この場合も関数名 1 つで両方に attach でき、UL と合わせて 1 回の起動で済みます。

```bash
# dispatcher から末端の program ID までを洗い出す
sudo bpf-ninja -i ens2f0 --list-progs

# UL と DL (v4 と v6) に 1 回で付ける。upf_capture_point_dl は 1610 と 1611 に、
# upf_capture_point_ul は 1614 だけに一致する
sudo bpf-ninja -p 1610 -p 1611 -p 1614 \
  --func upf_capture_point_ul --func upf_capture_point_dl \
  --arg-filter "imsi=999990000000001" -w all.pcap
```

### `--list-progs` で到達できるプログラムを調べる

`--list-progs` は、起点のプログラムから到達できるプログラムをたどって一覧表示します。
起点は `-i` の XDP、`-p` の ID、`--cgroup` の `cgroup-skb`/`sock-ops`、`--netns` の `flow-dissector`、または `--sockmap` の `sk-skb`/`sk-msg` プログラムです。
たどる経路は次の 3 種類です。

- freplace は関数を置き換えている attach 済みの EXT プログラムです。
- tail call は `bpf_tail_call` が使う `PROG_ARRAY` の entry が指す先です。
- redirect は `CPUMAP`、`DEVMAP`、`DEVMAP_HASH` の entry に付いた XDP プログラムで、`bpf_redirect_map()` の redirect 先です。

到達した先も同じようにたどるため、多段の構成でも末端のプログラム ID まで表示されます。
`--list-maps` を加えると、関数ごとの呼び出しと map の使い方も表示します。
詳しい使い方は [map の呼び出しを一覧する](../inject-run-guide.md#1-map-の呼び出しを一覧する) を参照してください。

### `--prog-name` で名前から選ぶ

```bash
sudo bpf-ninja -i ens2f0 --prog-name upf_dl_v4 --prog-name upf_dl_v6 \
  --func upf_capture_point_dl --arg-filter "imsi=999990000000001" -w dl.pcap
```

- `--prog-name` は `-i` の到達ツリーから名前を解決します。`-i` の指定が必須です。
- `--mode xdp` では使用できません。tc のプログラムは `-p` で指定してください。
- カーネルのプログラム名は 15 文字で切り詰められるため、長い名前は前方一致で解決します。
- 同じ名前に複数のプログラムが一致すると、特定できないためエラーになります。そのときは `-p <id>` を使ってください。

### `--json` で一覧を JSON にする

`--json` を付けると、`--list-progs`、`--list-funcs`、`--list-params` の結果を JSON 形式で stdout に出力します。
`--list-progs` と `--list-funcs` を同時に渡すと、到達ツリーの各プログラムに BTF 関数の一覧が付きます。
`--stat` と併用すると、数を [JSON Lines](stat.md#json-lines-で出力する) で出力します。
entry と exit のキャプチャで、これらのどれも指定せずに `--json` を指定するとエラーになります。

```bash
# 到達ツリーを JSON で
sudo bpf-ninja -i ens2f0 --list-progs --json | jq '.[].reachable[].name'

# 到達ツリーと各プログラムの BTF 関数を JSON で
sudo bpf-ninja -i ens2f0 --list-progs --list-funcs --json | jq '.[].reachable[] | {name, funcs}'
```

## attach するサブ関数を用意する

`--func` は、target プログラムの entry 関数の代わりに、`__noinline` のサブ関数に fentry または fexit を attach します。
サブ関数は `struct xdp_md *ctx` のようなプログラムのコンテキストを第 1 引数に取る必要があります。
global と static のどちらの `__noinline` サブ関数も使えます。

```c
/* global: BTF に必ず残ります */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 1 > data_end) return 1;
    return 2;
}

/* static: これも使えますが、本体に実際の処理が必要です */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 1 > data_end) return -1;
    return 2;
}
```

- サブ関数の本体には `ctx->data` を読むなどの実際の処理を書いてください。
  `return 2;` のように処理のない本体は、`clang -O2` が定数に畳み込み、bpf2bpf の呼び出しを消してしまいます。
- static 関数に未使用の引数があると、それ以降の引数の位置がずれることがあります。
  [引数がレジスターから落ちていないか確かめる](../arg-member-filter.md#引数がレジスターから落ちていないか確かめる) を参照してください。
- static のサブ関数でコンテキストを読む方法は [static 関数を対象にする](#static-関数を対象にする) を参照してください。

## `--func` を指定した exit の戻り値を読む

`--mode exit --func NAME` は、対象の関数ごとに BTF の prototype から戻り値の位置を求めます。
引数の数が異なる関数を複数指定しても、DSL の `action` と pcap の metadata には、関数ごとに実際の戻り値が使われます。

- 対応する prototype は、先頭が context pointer で、引数が 1 個から 5 個の scalar または pointer (それぞれ 8 byte 以下) のものです。戻り値は 32 bit の integer または enum である必要があります。
- void、pointer、64 bit の戻り値と、aggregate の引数は、値を切り詰めずにエラーにします。
- pcap-ng の interface 名は `return:0x00000002` のような生の 32 bit 値になります。
  helper 関数の戻り値が hook の判定と同じ数値でも、呼び出し元の最終的な XDP や tc の判定を意味するとは限らないためです。
- DSL の `action == XDP_PASS` などの定数は数値として比較します。その関数の戻り値が定数と等しいかを検査します。
- `--func` を指定しない exit では、interface 名は `xdp:DROP` のような hook の判定名になります。

## static 関数を対象にする

`--func` で static 関数を選ぶと、カーネルがコンテキストの直接読み取りを拒否することがあります。
対応する全 11 種の hook の static 関数で、直接読み取りのプローブが scalar コンテキストとして拒否された場合、失敗を処理できるヘルパーでコンテキストを読み取ります。
直接読み取りが通る static 関数は、そのまま直接読み取ります。

### 引数の位置を確かめる

`--arg-filter`、`--arg-echo`、`--record` で引数を読むときは、関数の BTF プロトタイプを調べます。
static 関数では引数が 2〜5 個で、最後の引数のレジスターを読む命令が必要です。関数の先頭からその命令までのどの経路でも、一度も読まないうちにこのレジスターに書き込んでいないことを確かめます。
ベクトルや、8 バイトを超える構造体や整数を値で受け取る関数は、global 関数でもエラーになります。

キャプチャの開始時に確認できない場合は、どの対象にも attach しません。対処は [引数がレジスターから落ちていないか確かめる](../arg-member-filter.md#引数がレジスターから落ちていないか確かめる) を参照してください。
`inject-run` がタグを付けたフックではこの検査を省きます。

### 呼び出し元が context を渡しているかを確かめる

失敗を処理できる読み取りはどのポインターでもコンテキストとして受け付けてしまいます。
そのためこの経路を使う前に、bpf-ninja は対象の変換後の命令列を調べ、すべての呼び出しが第 1 引数にプログラムのコンテキストを渡していることを確かめます。
直接呼び出しの連鎖にある各関数が BTF のコンテキスト引数を持ち、対象関数の第 1 引数まで同じコンテキストを渡していることを確かめます。
コンテキストは各呼び出し位置でレジスターか 8 byte のスタック退避に残っている必要があります。

検査は次のいずれかに当てはまるときに拒否します。

- コンテキストを渡さない呼び出し元、またはコンテキスト引数のない関数があります。
- 対象関数が関数ポインターとして使われているか、間接ジャンプがあります。
- 呼び出し先がコンテキストの退避を上書きする可能性があります。
- コンテキストの退避がヘルパーか kfunc に渡したスタックバッファに重なるか、それより上にあり、再読み込みまでに呼び出しかスタック以外を指すポインター経由の書き込みがあります。
- スタックポインターと関数ポインターでありうる値の両方を受け取るヘルパーか kfunc の呼び出しより前に、コンテキストを退避しています。このような呼び出しにはフレームに書き込みうるコールバックが渡ります。
- スタック引数を r11 経由で格納しています。r11 は Linux 7.2 以降が 6 番目以降の引数に使うレジスターです。
- オフセットが 16 ビットに収まらない場合などに、カーネルの出力から BPF 関数の呼び出し先を特定できません。
- x86-64 以外のホストで、変換後の命令列がヘルパー ID を隠しています。CAP_SYSLOG を与え、`kernel.kptr_restrict` を 2 未満に保てば避けられます。

拒否されたときは呼び出し元か global 関数でキャプチャしてください。
複数 target のキャプチャでは拒否された target を警告付きでスキップし、ほかの target への attach は維持します。1 つも attach できなければ失敗します。
エントリが呼ぶ関数を後から extension で置き換える場合は考慮しません。そのためには、プログラム自体を置き換えるのと同じ権限が必要だからです。

`inject-run` が `bpf-ninja:hook` タグを付けたフックではこの検査を省略します。
第 1 引数は保存済みのプログラムコンテキストであり、その整合性は注入時に決めた [スタック下限 (stack floor)](../inject-reference.md#スタック下限を知る) に依存します。
このタグはその関数を生成したことをローダー側が表明するものです。別のローダーが付けたタグを bpf-ninja は検証しません。

### この経路で packet を読む

static な `sk_buff` 系 hook (`tc`、`cgroup-skb`、`lwt`、`socket-filter`、`sk-skb`) では、カーネル BTF のオフセットを使い `data`、`len`、`data_len` を `bpf_probe_read_kernel` で読みます。
ラッパー型 hook (`netfilter`、`sk-reuseport`、`sock-ops`、`flow-dissector`、`sk-msg`) では、まず各コンテキスト構造体のフィールドを同じく `bpf_probe_read_kernel` で読みます。
`sk_buff` 系のキャプチャ範囲は線形ヘッドの `len - data_len` bytes に限られ、fragment は含みません。
読み取りや `sk-reuseport`/`sock-ops` の L3 復元に失敗した場合はキャプチャしません。

`tc` と `socket-filter` ではこの経路で `--tc-vlan-reinsert` を指定してフィルタを使うと、`--tc-vlan-reinsert is not supported at static tc function "NAME"` として拒否します。
それ以外の hook ではこのフラグは効果がありません。

これらの経路で exit と gated キャプチャを使うには、action を取得するために、upstream Linux 5.17 以降にある `bpf_get_func_ret` も必要です。
カーネルが BTF プロトタイプを破棄している可能性があるため、引数の数から戻り値の位置を推測しません。

- [入口と出口の両方で絞り込む](gated-capture.md)
- [生成したフックでパケットを取得する](../inject-hook-capture.md)
- [関数の引数とメンバーで絞り込む](../arg-member-filter.md)
- [出力の分割、結合とサイズ制限](output.md)
- [CLI コマンドとフラグの一覧](generated/commands.md)
