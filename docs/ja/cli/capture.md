# Capture の対象と観測点

このページでは、packet を取得する場所 (観測点) と、対象にするプログラム (target) の選び方を説明します。
必要な環境と対応 hook は [README の Modes](../../../README.md#modes) を参照してください。
準備から停止までを一通り試すには [隔離 capture recipe](../examples/capture-recipes.md) を使ってください。
例にある `eth0`、program ID、関数名は説明用の値です。
実際の値は `--list-progs` や `--list-funcs` で確認してください。

## 最小の例

```sh
sudo bpf-ninja -i eth0 -c 10 -w first.pcap 'eth/ipv4/tcp[dport==443]'
```

interface `eth0` に付いた XDP プログラムの入口で、TCP の 443 番宛ての packet を 10 個取り、`first.pcap` に書きます。
`-w` を省くと、pcap-ng を標準出力に書きます。

## 観測点を選ぶ

| 指定 | 付く場所 | 使う場面 |
|---|---|---|
| `--mode entry` (既定) | 既存プログラムの入口 (fentry) | プログラムが受け取った直後の packet を確認する |
| `--mode exit` | 既存プログラムの出口 (fexit) | 戻り値 (`where action == ...`) や書き換え後の packet を確認する |
| `--mode entry EXPR --mode exit EXPR` | 入口と出口の両方 | 両方の条件に一致した packet だけを取得する。[入口と出口の両方に一致した packet を取る](gated-capture.md) で説明します |
| `--mode xdp` | bpf-ninja 自体が interface の XDP になる | XDP が付いていない interface で取得する |

entry と exit を使うには、BTF 付きの target プログラムが先に動いている必要があります。
hook の種類 (XDP、tc、cgroup-skb、netfilter) は target から自動で判定されます。
`--mode tc-entry` と `--mode tc-exit` は非推奨の別名です。
指定すると警告を表示し、`entry` および `exit` として動作します。

## target を指定する

| 指定 | 意味 |
|---|---|
| `-i IFACE` | interface に付いた XDP プログラム |
| `-p ID` | program ID。複数指定できます |
| `--cgroup PATH` | cgroup v2 に付いた cgroup-skb プログラム (ingress と egress) |
| `-i IFACE --prog-name NAME` | interface から到達できるプログラムを名前で選びます。複数指定できます |
| `--func NAME` | entry 関数の代わりに `__noinline` のサブ関数を対象にします。複数指定できます |

`-i`、`-p`、`--cgroup` はいずれか 1 つだけを指定します。
`-p`、`--prog-name`、`--func` のように複数指定できる flag は、値をカンマで区切りません。`-p 1610 -p 1611` のように、値ごとに flag を繰り返します。

hook の種類ごとの注意点は次のとおりです。

- tc の target は `-p ID` で指定します。interface から tc のプログラムを探す指定はありません。
- tc では、kernel が外側の VLAN tag を skb metadata に移してからプログラムを動かします。tag を条件にするフィルタの書き方と `--tc-vlan-reinsert` は [tc での VLAN tag](../dsl-usage.md#tc-での-vlan-tag) を参照してください。
- cgroup-skb の target では、packet は network header (L3) から始まり、Ethernet ヘッダを含みません。フィルタ式は `ipv4/...` または `ipv6/...` で始めます。`eth/...` で始めると警告が出て、誤った位置を読みます。pcap-ng の link type は LINKTYPE_RAW になり、Wireshark と tcpdump は先頭の version から IPv4 と IPv6 を判定します。
- netfilter の target は Linux 6.4 以降で使え、`-p ID` で指定します。cgroup-skb と同じく packet は L3 から始まります。exit の判定は `where action == NF_DROP` または `where action == NF_ACCEPT` で絞れます。kernel が netfilter の BPF プログラムの戻り値をこの 2 つに限っているので、判定はこれですべてです。

### freplace のプログラムを対象にする

attach 済みの freplace (`BPF_PROG_TYPE_EXT`) も `-p <EXT_ID>` で指定できます。
`-p <dispatcher_ID> --list-progs` は freplace の子プログラムを表示します。
packet の読み方と action 名は置換元の型から選び、probe と BTF の参照先は EXT 自身になります。
attach されていない EXT は拒否します。

```bash
sudo bpf-ninja -p <EXT_ID> --mode entry 'eth/ipv4' --mode exit 'eth/ipv4' --emit both -w ext.pcap
sudo bpf-ninja -p <EXT_ID> --list-params
```

- EXT の entry が ctx の後に `orig_ret` などの整数引数を持つ場合、`--func` なしで `--arg-filter`、`--list-params`、`--arg-echo` を使えます。
- 置換済みの stub への probe は拒否し、指定すべき EXT ID をエラーに表示します。
- freplace link を持つプログラムでは、ほかの global subfunction への probe も既定で拒否します。`--allow-dispatcher-slot` で解除できますが、その probe が後の freplace を `EBUSY` にする可能性があります。
- link の一覧は取得した時点のものです。並行して attach が変わると kernel の attach エラーになる場合があります。そのときは一覧を取り直してください。

## 開始と停止

起動後に `capturing (...)...` と表示されてから packet を送ります。
Ctrl-C または `-c N` で停止すると、summary が表示されて最終的な pcap が出力されます。
条件に一致しない packet は count に含まれないため、一致しないことを確認する試験では手動で停止してください。
停止後の確認手順は [出力とキャプチャの完了](output.md#停止後に確認すること) を参照してください。

## `--mode xdp` で interface に直接 attach する

通常、bpf-ninja は既存の XDP プログラムに fentry/fexit で attach する観測ツールです。
一方 `--mode xdp` では、bpf-ninja 自体が XDP プログラムとして interface に attach されます。

```bash
# TCP/443 だけを取り、ほかは素通しする (XDP_PASS)
sudo bpf-ninja --mode xdp -i eth0 "eth/ipv4/tcp[dport==443]"

# UDP をすべて取る
sudo bpf-ninja --mode xdp -i eth0 "eth/ipv4/udp"

# tcpdump の構文は --cbpf で使う (enable_libpcap 付きの build が必要)
sudo bpf-ninja --cbpf --mode xdp -i eth0 "tcp port 443"
```

- 条件に一致した packet は per-CPU の ringbuf に書き込まれます。
- 戻り値は既定で `XDP_PASS` です。
  `--bench-drop` を指定すると、一致の有無にかかわらず、すべての packet に `XDP_DROP` を返します。これは隔離されたベンチマーク環境専用です。
- すでに XDP が付いている interface では起動しません。
  `error: interface eth0 already has XDP program (id=42, mode=driver); use --mode entry to observe it via fentry, or detach the existing program first` というエラーを出して停止します。
- `-i` の指定が必須です。
  `-p`、`--prog-name`、`--cgroup`、`--func`、`--arg-filter`、`--site`、`--hooks-json`、`--list-*` は併用できません。
- `--rx-hwts` (NIC の hardware timestamp) は `--mode xdp` でのみ使用できます。
  kfunc が使えない環境では警告を出し、software の時刻に戻ります。
  kfunc を使うとき、bpf-ninja は自分の XDP プログラムを対象の interface に bind してロードします。
- [`--record`](../inject-hook-capture.md#判断材料を-packet-と一緒に記録する) は使用できません。
- raw-dump の record metadata では、mode の値は 2 になります (entry は 0、exit は 1)。

`--mode xdp` では、DSL と `--cbpf` のどちらの filter もロードできます。
filter は packet 上で直接動作するため、可変 offset の読み出し時には packet 末尾との境界比較が行われます。
IPv4 と IPv6 の chain、IPv6 を親にした dispatch (`eth/ipv6/ipv6/tcp`、`eth/ipv4/ipv6/tcp`)、`ipv4{1,2}` や `ipv6{1,2}` の繰り返し、gre の optional word、alternation、quantifier、capture 句、where 句を使用できます。
IPv6 拡張ヘッダの値は stack に保持するため、`--mode xdp` は受け取った frame を書き換えずにそのまま通します。

## 複数のプログラムと関数に attach する

`-p` と `--func` はどちらも複数回指定できます。
各 `--func` は、指定したプログラムのうち、BTF とロード済みの `func_info` にその関数を持つものすべてに attach します。
`--func` を省略すると、各プログラムの entry 関数に attach します。

| 状況 | 動作 |
|---|---|
| 関数名が一部のプログラムの BTF にない | 警告を出さずにそのプログラムをスキップします |
| 関数名がどのプログラムの BTF にもない | エラーになります |
| 複数の関数名または複数のプログラムで、BTF FUNC はあるが `func_info` にない対象や外部宣言がある | 理由付きの警告を出してスキップし、件数を stderr に出力します |
| プログラム 1 つと関数名 1 つの指定で、その関数が使えない | 詳しい説明を表示して失敗します |
| すべての対象をスキップした | 切り分け資料へのリンクを表示して失敗します |

問題の切り分けは [Subprog エラーの調べ方](../troubleshooting.md#fentryfexit-の-subprog-エラーを調べる) を参照してください。

- すべての attach 点は 1 本の共有 ringbuf に書き込むため、出力は 1 つの pcap に時刻順で記録されます。
- `--arg-filter` は関数ごとに BTF を引いて解決します。同じ param 名が関数によって別の位置にあっても正しく動作します。
  指定した param を持たない関数が混ざるとエラーになります。
- hook の種類が違う target (XDP と tc など) は混在できません。hook ごとに bpf-ninja を起動してください。

たとえばモバイルコアの UPF では、上り (UL) と下り (DL) の capture point が別のプログラムにあり、多段の dispatcher (cpu_dispatch → CPUMAP → 方向別ハンドラ) を通ります。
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
起点は `-i` の XDP、`-p` の ID、または `--cgroup` の cgroup-skb プログラムです。
たどる経路は次の 3 種類です。

- freplace は、関数を置き換えている attach 済みの EXT プログラムです。
- tail call は、`bpf_tail_call` が使う `PROG_ARRAY` の entry が指す先です。
- redirect は、`CPUMAP`、`DEVMAP`、`DEVMAP_HASH` の entry に付いた XDP プログラムで、`bpf_redirect_map()` の飛び先です。

到達した先も同じようにたどるため、多段の構成でも末端のプログラム ID まで表示されます。
`--list-maps` を追加すると、関数ごとの呼び出しと map の使い方も表示します。
詳しい使い方は [map の呼び出しを一覧する](../inject-run-guide.md#1-map-の呼び出しを一覧する) を参照してください。

### ID の代わりに名前で選ぶ (`--prog-name`)

```bash
sudo bpf-ninja -i ens2f0 --prog-name upf_dl_v4 --prog-name upf_dl_v6 \
  --func upf_capture_point_dl --arg-filter "imsi=999990000000001" -w dl.pcap
```

- `--prog-name` は `-i` の到達ツリーから名前を解決します。`-i` の指定が必須です。
- `--mode xdp` では使用できません。tc のプログラムは `-p` で指定してください。
- kernel のプログラム名は 15 文字で切り詰められるため、長い名前は前方一致で解決します。
- 同じ名前に複数のプログラムが一致すると、特定できないためエラーになります。そのときは `-p <id>` を使ってください。

### 一覧を JSON で得る (`--json`)

`--json` を付けると、`--list-progs`、`--list-funcs`、`--list-params` の結果を JSON 形式で stdout に出力します。
`--list-progs` と `--list-funcs` を同時に渡すと、到達ツリーの各プログラムに BTF 関数の一覧が付きます。
entry と exit の capture で、これらの一覧なしに `--json` を指定するとエラーになります。

```bash
# 到達ツリーを JSON で
sudo bpf-ninja -i ens2f0 --list-progs --json | jq '.[].reachable[].name'

# 到達ツリーと各プログラムの BTF 関数を JSON で
sudo bpf-ninja -i ens2f0 --list-progs --list-funcs --json | jq '.[].reachable[] | {name, funcs}'
```

## `--func` を指定した exit の戻り値

`--mode exit --func NAME` は、対象の関数ごとに BTF の prototype から戻り値の位置を求めます。
引数の数が異なる関数を複数指定しても、DSL の `action` と pcap の metadata は、それぞれの関数の実際の戻り値を使います。

- 対応する prototype は、先頭が context pointer で、引数が 1 個から 5 個の scalar または pointer (それぞれ 8 byte 以下)、戻り値が 32 bit の integer または enum のものです。
- void、pointer、64 bit の戻り値と、aggregate の引数は、値を切り詰めずにエラーにします。
- pcap-ng の interface 名は、`return:0x00000002` のような生の 32 bit 値になります。
  helper 関数の戻り値が hook の判定と同じ数値でも、呼び出し元の最終的な XDP や tc の判定を意味するとは限らないためです。
- DSL の `action == XDP_PASS` などの定数は数値として比較します。その関数の戻り値が定数と等しいかを検査します。
- `--func` を指定しない exit では、interface 名は `xdp:DROP` のような hook の判定名になります。

## 関数引数の値を見る (`--arg-echo`)

`--arg-echo` は、`--func` で選んだ関数がどのような引数で呼ばれているかを表示します。
packet の取得は行いません。
`--arg-filter "imsi=..."` が一致しないときに、IMSI が 10 進数か TBCD かなどを確かめるのに使えます。

```bash
# 絞り込みに使える引数を確認する
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --list-params
#   imsi  [8 bytes, unsigned, arg index 1]
#   teid  [4 bytes, unsigned, arg index 2]

# 1 回だけ表示して終了する
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --arg-echo -c 1
#   upf_capture_point_ul: imsi=999990000000001 (0x38d7c50ba9c01) teid=12345 (0x3039)
```

- `--func` の指定、または絞り込める引数を持つ entry 関数が必要です。
- 既定では、`--list-params` が挙げる整数引数を 10 進数と 16 進数で表示します。
  位置引数に `'q->imsi'` や `'value[0]'` のような式を書くと、その値を表示します。
- `--arg-filter` と組み合わせると、条件に一致した呼び出しだけを表示します。
- 同じ値の組が連続すると、1 行にまとめて `(xN)` と表示します。
- `-c N` で N 件表示して終了します。指定しないと Ctrl-C で止めるまで続きます。
- 対象にできるのは (プログラム, 関数) の 1 組だけです。
- `--set` と `--arg-filter @NAME` は使用できません。指定できる `--mode` も 1 つだけです。

## 自作の capture point で `--arg-filter` が当たらないとき

`--func` で狙う capture point を自作するときは、引数を関数の本体で使う必要があります。
関数本体が空だと、コンパイラは使わない引数をレジスタ (r1 から r5) から落とすことがあります。
BTF の関数シグネチャは残るため、`--list-params` は正しく表示され、attach も capture も成功します。
しかし fentry/fexit の trampoline が保存するのはレジスタの中身であるため、bpf-ninja は呼び出し元が残した無関係な値を読み取ってしまいます。

このときの症状は次のとおりです。

- filter なしの capture は正常に動きます。`--list-params` も正しく表示されます。
- `--arg-filter "imsi=<真値>"` や `--arg-filter @SET` の完全一致が 1 件も当たりません。
- 範囲比較 (`imsi>=...`) は、桁だけ合う値で一致したりしなかったりします。
  目的の値を計算している途中の断片がレジスタに残っているためです。

この問題が疑わしいときは、まず `--arg-echo` で trampoline が保存した値を確認してください。
datapath 側のデバッグ出力と食い違っていれば、引数がレジスタから落ちています。

対策は、対象プログラム側で引数をレジスタに固定することです。
リポジトリの `include/keep_args.h` にある `KEEP_ARGS()` を関数本体の先頭に置いてください。

```c
#include "keep_args.h"

__attribute__((noinline))
int upf_capture_point_ul(struct xdp_md *ctx, __u64 imsi, __u32 teid) {
    KEEP_ARGS(ctx, imsi, teid);
    return 0;
}
```

`KEEP_ARGS` は各引数をレジスタ入力の空の asm に通すだけで、命令は増えません。
libbpf の `bpf_helpers.h` がある環境では、同じ働きをする `barrier_var()` を引数ごとに並べても構いません。

[入口と出口の両方に一致した packet を取る](gated-capture.md) · [生成した hook で packet を取る](../inject-hook-capture.md) · [出力とキャプチャの完了](output.md) · [CLI コマンドとフラグの一覧](generated/commands.md)
