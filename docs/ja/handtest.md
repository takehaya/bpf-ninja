# XDP キャプチャを手動で試す

<a id="bpf-ninja-のパケットキャプチャを手で試す"></a>検証用の Linux VM に小さな XDP プログラムを用意し、ping を送って処理前後のパケットを比べます。
初めて試す場合は、ビルド後に [Part 1](#part-1-エントリ関数に-fentry-と-fexit-を付ける) を最後まで進めてください。
フィルタの一致と不一致を確かめ、pcap を読み、件数だけを数え、作成した環境を片付けるところまで試せます。

- [Part 2](#part-2---func-でサブ関数をプローブする) では `--func` でサブ関数を選びます。
- [Part 3](#part-3-tail-call-の先でサブ関数をプローブする) では tail call の呼び出し先を観測します。
- [Part 4](#part-4---arg-filter-で引数を絞り込む) では `--arg-filter` で引数の値を絞り込みます。

コマンドを探すときは[定番キャプチャレシピ](examples/capture-recipes.md)、スクリプトで動作を確かめるときは [netns での自動検証](examples/netns-capture.md)を参照してください。

## 前提条件を確かめる

端末を二つ開きます。
端末 1 で環境の作成とキャプチャを行い、`capturing (...)...` が表示されたら端末 2 から ping を送ります。
キャプチャは Ctrl-C で止めます。
各 Part の最後に、その手順で作ったリソースだけを削除してください。

各 Part は同じ名前を使います。
`nstest`、`vtest0`、`vtest1` が既に存在する場合は実行を中止してください。
Part 3 では bpffs を `/sys/fs/bpf` にマウントしておきます。

- bpf2bpf call と tail call の共存をサポートする Linux kernel 6.x 以上
- root 権限
- clang、Linux と libbpf の開発用ヘッダー、bpftool、tcpdump、ip (iproute2)、ping (iputils)、awk、`-P` 対応の GNU grep
- C コンパイラ (cgo の既定は gcc)、libpcap の開発用ファイル (Debian/Ubuntu では `libpcap-dev`) とその実行時ライブラリ
- 1.5 節で legacy の `--cbpf` を使うための、`enable_libpcap` を有効にしたビルド

## 0. ビルドする

```bash
cd /path/to/bpf-ninja
CGO_ENABLED=1 go build -tags enable_libpcap -o bpf-ninja ./cmd/bpf-ninja/
```

## Part 1 エントリ関数に fentry と fexit を付ける

最も単純なケースです。XDP プログラムのエントリ関数にアタッチし、パケットをキャプチャします。

### 1.1 テスト用のプログラムを作る

```bash
cat > /tmp/xdp_simple.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_pass(struct xdp_md *ctx) {
    return 2; /* XDP_PASS */
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_simple.c -o /tmp/xdp_simple.o
```

### 1.2 環境を作る

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

# XDP プログラムをアタッチします
sudo ip link set dev vtest0 xdp obj /tmp/xdp_simple.o sec xdp
```

疎通を確認します。

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 1.3 fentry で XDP の処理前を取る

ターミナル 1 で実行します。

```bash
sudo ./bpf-ninja -i vtest0 -v | tcpdump -n -r -
```

ターミナル 2 で実行します。

```bash
sudo ip netns exec nstest ping -c 5 10.77.0.1
```

ICMP パケットがキャプチャされることを確認します。

### 1.4 fexit で XDP の処理後を取る

```bash
sudo ./bpf-ninja -i vtest0 --mode exit -v | tcpdump -n -r -
```

`capturing (...)...` が出たら、1.3 節と同様にターミナル 2 から ping を送ります。

ICMP パケットがキャプチャされることを確認します。

### 1.5 フィルタを付けて取る

```bash
# マッチするフィルタ
sudo ./bpf-ninja -i vtest0 "eth/ipv4/icmp" -v | tcpdump -n -r -

# マッチしないフィルタ
sudo ./bpf-ninja -i vtest0 --cbpf "tcp port 80" -v | tcpdump -n -r -
```

各コマンドは別々に実行し、`capturing (...)...` が表示されてからターミナル 2 で ping を送ります。
送信したらターミナル 1 で Ctrl-C を押し、終了時の summary を確認します。
DSL の `eth/ipv4/icmp` では ICMP が記録され、従来の `--cbpf "tcp port 80"` では `0 packets captured` になります。
一致しない場合、件数は増えないため、`-c 3` を終了条件にしないでください。
起動の失敗や summary の欠落を、0 件の結果として扱わないでください。

### 1.6 pcap ファイルに書き出す

```bash
sudo ./bpf-ninja -i vtest0 "eth/ipv4/icmp" -w /tmp/capture.pcap -c 5
# 別のターミナルで capturing (...)... を確かめてから実行します
# sudo ip netns exec nstest ping -c 5 10.77.0.1
# capture が正常に終了してから実行します
tcpdump -n -r /tmp/capture.pcap
```

pcap-ng 形式のファイルが生成され、tcpdump で読み取れることを確認します。`-w` は拡張子にかかわらず pcap-ng 形式で書き出します。

### 1.7 件数だけを数える

パケットを保存せず、一致した呼び出しとバイト数だけをカーネル内の BPF map で数えます。

```bash
sudo ./bpf-ninja -i vtest0 --stat '(calls, bytes)' "eth/ipv4/icmp"
# 最初の表が表示されてから、別のターミナルで実行します
# sudo ip netns exec nstest ping -c 5 10.77.0.1
```

送信後にターミナル 1 で Ctrl-C を押します。
`vtest0` の XDP プログラムは `nstest` から届いた Echo Request だけを処理します。
5 回の ping で `CALLS` が `5`、`bytes` が `490`、stderr に `stat status=complete` が出ることを確認します。
`RMISS` や `NOPKT` などの列の意味は[呼び出しとバイト数を数える](cli/stat.md)を参照してください。

### 1.8 後片付けをする

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

## Part 2 `--func` でサブ関数をプローブする

`__noinline` サブ関数にアタッチしてキャプチャします。
global と static の両方を含むプログラムで動作を確認します。

### 2.1 テスト用のプログラムを作る

```
xdp_main
  └─ classify_packet  [global __noinline]
      └─ parse_headers  [static __noinline]
```

```bash
cat > /tmp/xdp_subfunc.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP 0x0800

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16        h_proto;
} __attribute__((packed));

struct iphdr {
    __u8   ihl_ver;
    __u8   tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8   ttl;
    __u8   protocol;
    __be16 check;
    __be32 saddr;
    __be32 daddr;
} __attribute__((packed));

/* static __noinline は、verifier が呼び出し元のコンテキストで検証します */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;

    return ip->protocol;
}

/* global __noinline は、verifier が独立して検証します */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    volatile int proto = parse_headers(ctx);
    (void)proto;
    return 2; /* XDP_PASS */
}

SEC("xdp")
int xdp_main(struct xdp_md *ctx) {
    return classify_packet(ctx);
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_subfunc.c -o /tmp/xdp_subfunc.o
```

> `__noinline` サブ関数の body には、`ctx->data` などにアクセスする非自明な処理が必要です。
> `return 2;` だけの trivial な body は `clang -O2` で定数畳み込みされ、bpf2bpf call ごと消えてしまいます。

### 2.2 環境を作る

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

sudo ip link set dev vtest0 xdp obj /tmp/xdp_subfunc.o sec xdp
```

疎通を確認します。

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 2.3 `--list-funcs` で関数の一覧を確かめる

```bash
sudo ./bpf-ninja -i vtest0 --list-funcs
```

期待する出力は次のとおりです。

```
BTF functions in program (id=XXXX):
  parse_headers                            [static] present
  classify_packet                          [global] present
  xdp_main                                 [global] present
```

### 2.4 global の `classify_packet` に fentry を付ける

2.4 節から 2.6 節では、`capturing (...)...` が出てから 1.3 節と同様にターミナル 2 から ping を送り、Ctrl-C で停止します。

```bash
sudo ./bpf-ninja -i vtest0 --func classify_packet -v | tcpdump -n -r -
```

ICMP パケットがキャプチャされることを確認します。

### 2.5 static の `parse_headers` に fentry を付ける

```bash
sudo ./bpf-ninja -i vtest0 --func parse_headers -v | tcpdump -n -r -
```

同様にキャプチャされることを確認します。

### 2.6 サブ関数に fexit を付ける

```bash
sudo ./bpf-ninja -i vtest0 --func classify_packet --mode exit -v | tcpdump -n -r -
```

キャプチャされることを確認します。

### 2.7 存在しない関数名でエラーにする

```bash
sudo ./bpf-ninja -i vtest0 --func no_such_func
```

利用できる関数名を含むエラーメッセージが表示されることを確認します。

### 2.8 後片付けをする

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

## Part 3 tail call の先でサブ関数をプローブする

dispatcher が tail call で leaf を呼び出す構成で、
leaf 内のサブ関数に fentry/fexit をアタッチできることを確認します。

### 3.1 テスト用のプログラムを作る

```
xdp_dispatcher
  └─ tail call ─→ xdp_leaf
                    └─ classify_packet  [global]
                        └─ parse_headers  [static]
```

```bash
cat > /tmp/xdp_tc_subfunc.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP 0x0800

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16        h_proto;
} __attribute__((packed));

struct iphdr {
    __u8   ihl_ver;
    __u8   tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8   ttl;
    __u8   protocol;
    __be16 check;
    __be32 saddr;
    __be32 daddr;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} prog_array SEC(".maps");

/* static __noinline */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;

    return ip->protocol;
}

/* global __noinline */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    volatile int proto = parse_headers(ctx);
    (void)proto;
    return 2;
}

SEC("xdp")
int xdp_leaf(struct xdp_md *ctx) {
    return classify_packet(ctx);
}

SEC("xdp")
int xdp_dispatcher(struct xdp_md *ctx) {
    bpf_tail_call(ctx, &prog_array, 0);
    return 2;
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_tc_subfunc.c -o /tmp/xdp_tc_subfunc.o
```

### 3.2 環境を作る

pin は今回の実行専用のディレクトリに置きます。
3.8 節の後片付けまで、`PIN_DIR` を設定した端末を使ってください。

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

# bpftool で dispatcher と leaf を別のプログラムとしてロードします
PIN_DIR=$(sudo mktemp -d /sys/fs/bpf/tctest-XXXXXX)
sudo bpftool prog loadall /tmp/xdp_tc_subfunc.o "${PIN_DIR:?}"

# プログラム ID を取得します
DISP_ID=$(sudo bpftool prog show pinned "$PIN_DIR/xdp_dispatcher" | head -1 | awk '{print $1}' | tr -d ':')
LEAF_ID=$(sudo bpftool prog show pinned "$PIN_DIR/xdp_leaf" | head -1 | awk '{print $1}' | tr -d ':')
echo "DISP_ID=$DISP_ID LEAF_ID=$LEAF_ID"

# dispatcher をインターフェースにアタッチします
sudo bpftool net attach xdp id "$DISP_ID" dev vtest0

# prog_array を pin して tail call を設定します
MAP_ID=$(sudo bpftool prog show id "$DISP_ID" | grep -oP 'map_ids \K\d+')
sudo bpftool map pin id "$MAP_ID" "$PIN_DIR/prog_array"
sudo bpftool map update pinned "$PIN_DIR/prog_array" key 0 0 0 0 value id "$LEAF_ID"
```

疎通を確認します。

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 3.3 `--list-progs` で tail call のツリーを確かめる

```bash
sudo ./bpf-ninja -i vtest0 --list-progs
```

期待する出力は次のとおりです。

```
id=XXXX   xdp_dispatcher
id=YYYY   xdp_leaf (tailcall[0])
```

`--list-maps` を追加すると、同じプログラムが関数の木として表示され、関数ごとに、呼び出す関数と使用する map が並びます。
map の行には map の名前と種類、`lookup`、`update`、`delete`、`tail_call` などの操作、およびソースの行が表示されます。dispatcher の program array は `tail_call` の行になり、`→` のあとに leaf のプログラム ID が表示されます。

```bash
sudo ./bpf-ninja -i vtest0 --list-progs --list-maps
```

### 3.4 leaf のサブ関数を一覧する

3.4 節から 3.7 節は、3.2 節で `$LEAF_ID` を設定した同じシェルで実行するか、表示された ID に置き換えて実行します。

```bash
sudo ./bpf-ninja -p $LEAF_ID --list-funcs
```

期待する出力は次のとおりです。関数の並び順はコンパイラによって変わります。

```
BTF functions in program (id=YYYY):
  classify_packet                          [global] present
  parse_headers                            [static] present
  xdp_leaf                                 [global] present
  xdp_dispatcher                           [global] absent_from_loaded_func_info
```

両方のプログラムがオブジェクトの BTF を共有するため、`xdp_dispatcher` は `absent_from_loaded_func_info` として表示されます。

### 3.5 tail call を経たサブ関数で fentry が発火するか試す

3.5 節と 3.6 節では、`capturing (...)...` が出てから 1.3 節と同様にターミナル 2 から ping を送り、Ctrl-C で停止します。

```bash
sudo ./bpf-ninja -p $LEAF_ID --func classify_packet -v | tcpdump -n -r -
```

ICMP パケットがキャプチャされることを確認します。
tail call 先のプログラム内の bpf2bpf call では、トランポリンが正常に動作します。

### 3.6 サブ関数に fexit を付ける

```bash
sudo ./bpf-ninja -p $LEAF_ID --func classify_packet --mode exit -v | tcpdump -n -r -
```

キャプチャされることを確認します。

### 3.7 tail call 先のエントリ関数では発火しないことを確かめる

```bash
sudo ./bpf-ninja -p $LEAF_ID -v | tcpdump -n -r -
```

`0 packets captured` になることを確認します。
1.5 節と同様に、キャプチャが始まってから ping を送り、Ctrl-C で停止して終了時の summary を確認します。
tail call は `jmp` でエントリのトランポリンをバイパスするので、
エントリ関数への fentry は発火しません。
一方、内部の bpf2bpf call は通常の関数呼び出しなので、トランポリンが動作します。

### 3.8 後片付けをする

```bash
sudo bpftool net detach xdp dev vtest0
sudo rm -- "${PIN_DIR:?}/prog_array" "$PIN_DIR/xdp_dispatcher" "$PIN_DIR/xdp_leaf"
sudo rmdir -- "$PIN_DIR"
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

## Part 4 `--arg-filter` で引数を絞り込む

`--func` で指定したサブ関数の引数の値で絞り込みます。
この Part では整数型の引数 (先頭の `xdp_md` コンテキストポインターを除く) を試します。ポインター引数と構造体メンバーでの絞り込みは [関数の引数とメンバーで絞り込む](arg-member-filter.md) を参照してください。
絞り込みに使える整数の引数を持つエントリ関数では `--func` を省略できますが、この例のエントリ関数は `ctx` しか持ちません。

### 4.1 テスト用のプログラムを作る

```
xdp_entry
  └─ process_packet(ctx, tunnel_id)  [global __noinline, u32 引数付き]
```

```bash
cat > /tmp/xdp_argfilter.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

__attribute__((noinline))
int process_packet(struct xdp_md *ctx, __u32 tunnel_id) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 1 > data_end)
        return 1;
    volatile __u32 id = tunnel_id; /* 最適化で引数が消えるのを防ぎます */
    return (id > 0) ? 2 : 1;
}

SEC("xdp")
int xdp_entry(struct xdp_md *ctx) {
    return process_packet(ctx, 42);
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_argfilter.c -o /tmp/xdp_argfilter.o
```

### 4.2 環境を作る

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

sudo ip link set dev vtest0 xdp obj /tmp/xdp_argfilter.o sec xdp
```

疎通を確認します。

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 4.3 `--list-params` で絞り込めるパラメータを確かめる

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --list-params
```

期待する出力は次のとおりです。

```
Filterable parameters for process_packet (id=XXXX):
  tunnel_id            [4 bytes, unsigned, arg index 1]
```

### 4.4 `--list-params` を `--func` なしで実行してエラーにする

```bash
sudo ./bpf-ninja -i vtest0 --list-params
```

`--list-params requires --func or an entry function with filterable parameters` を含むエラーになることを確認します。
この XDP エントリ関数は絞り込みに使える引数を持たないからです。

### 4.5 完全一致のフィルタで一致させる

4.5 節から 4.10 節の各コマンドは別々に実行し、`capturing (...)...` が出てから 1.3 節と同様にターミナル 2 から ping を送り、Ctrl-C で停止して終了 summary を確かめます。

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=42" -v | tcpdump -n -r -
```

tunnel_id=42 なので、パケットがキャプチャされることを確認します。

### 4.6 完全一致のフィルタで外す

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=99" -v | tcpdump -n -r -
```

`0 packets captured` になることを確認します。
1.5 節と同様に ping を送ってから Ctrl-C で停止し、終了時の summary を確認します。

### 4.7 範囲で絞り込む

```bash
# マッチ (42 は 40..50 の範囲内)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=40..50" -v | tcpdump -n -r -

# 不一致 (42 は 100..200 の範囲外)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=100..200" -v | tcpdump -n -r -
```

### 4.8 比較で絞り込む

```bash
# >= (42 >= 40 → マッチ)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id>=40" -v | tcpdump -n -r -

# <= (42 <= 50 → マッチ)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id<=50" -v | tcpdump -n -r -

# >= (42 >= 100 → 不一致)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id>=100" -v | tcpdump -n -r -
```

### 4.9 16 進数の値を使う

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=0x2a" -v | tcpdump -n -r -
```

0x2a = 42 なので、キャプチャされることを確認します。

### 4.10 パケットフィルタと組み合わせる

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=42" "eth/ipv4/icmp" -v | tcpdump -n -r -
```

引数フィルタとパケットフィルタの両方を満たすパケットだけがキャプチャされることを確認します。

### 4.11 存在しないパラメータ名でエラーにする

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "no_such=42"
```

利用できるパラメータ名を含むエラーメッセージが表示されることを確認します。

### 4.12 `--arg-filter` を `--func` なしで実行してエラーにする

```bash
sudo ./bpf-ninja -i vtest0 --arg-filter "tunnel_id=42"
```

`--arg-filter requires --func or an entry function with filterable parameters` を含むエラーになることを確認します。
この XDP エントリ関数には絞り込みに使える引数がないためです。

### 4.13 後片付けをする

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

## 関連資料

関数が見つからない場合や `Subprog` エラーが発生したときは、[Subprog エラーの切り分け](troubleshooting.md#fentryfexit-の-subprog-エラーを調べる)と[関数が見つからない原因を調べる](attach-troubleshooting.md)を参照してください。
ロード時に hook を追加する実験的な `inject-run` については、[inject-run の利用手順](inject-run-guide.md)を参照してください。
[ドキュメントの入口](README.md)に戻ります。
