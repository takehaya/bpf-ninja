# 自作の observer を付ける

`inject-run` が追加した hook には、自作の fentry プログラムを observer として attach できます。
observer は hook の引数を読み、自分の map に書き込みます。
対象のプログラムの判定は変えられません。

observer を書くのは、CLI では結果を得られないときです。

| 目的 | 節 |
|---|---|
| 呼び出しと失敗の回数を kernel の中で集計する | [呼び出しと失敗を数える](#呼び出しと失敗を数える) |
| 選んだ event に CPU ID を加える | [失敗した呼び出しに CPU ID を付ける](#失敗した呼び出しに-cpu-id-を付ける) |
| hook をまたいで状態を持ち、経過時間を測る | [入口から push までの時間を測る](#入口から-push-までの時間を測る) |
| helper と kernel 関数の call hook を読む | [call hook の引数を読む](#call-hook-の引数を読む) |
| `arg:untrusted` を知らない kernel で hook を使う | [arg:untrusted のない kernel でロードする](#arguntrusted-のない-kernel-でロードする) |

packet の byte 列と長さを取るには、bpf-ninja の capture を使ってください。
例のプログラムと rule には、[例で一通りの流れを確かめる](inject-run-guide.md#例で一通りの流れを確かめる) のものを使います。

## CLI で足りるかを先に確かめる

まず CLI を試します。
`--func` は hook を選び、`--arg-filter` は整数引数で呼び出しを選び、`--arg-echo` はその引数を表示し、`-w` は packet を保存します。
失敗した push だけを保存するには、capture に引数の filter を加えます。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_recent_push \
  --arg-filter 'status.ret!=0' -w push.pcap
```

packet の代わりに引数を表示するには、別の command を実行します。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_recent_push \
  --arg-filter 'status.ret!=0' --arg-echo
```

- `--arg-echo` を付けると、packet の capture ではなく引数の出力になります。`push.pcap` を書くには 1 つ目の command を使います。
- `status.ret` は helper の結果を符号付き整数として表します。そのため、この条件は flag の値によらず、失敗した push を選びます。
- CLI が生成する observer が呼べる helper は、[生成する observer が呼べる helper を知る](observer-helpers.md) の一覧に限られます。自作の observer は、この一覧による検査を通りません。

capture の使い方は [生成した hook で packet を取る](inject-hook-capture.md) を参照してください。

## observer を hook に attach する

`inject-run` は observer を attach しません。
observer の側で、次の手順を踏みます。

1. [hooks file](inject-reference.md#hooks-file-を読む) の `prog_id` でプログラムを開きます。
2. fentry プログラムを、hook の名前を指定して attach します。
3. 引数を `bpf_get_func_arg` で読み、pointer の先の memory を `bpf_probe_read_kernel` で読みます。

`prog_id` のプログラムの hook に attach した fentry プログラムは、その hook の呼び出しをすべて受け取ります。
次の observer は、例の `bpf/observer.c` です。
引数を `bpf_get_func_arg` で読み、ring buffer で user space へ送ります。

```c
struct event {
  __u32 op;
  __u32 site;
  __u64 value;
  __u64 status;
};
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} events SEC(".maps");

static int report(void *ctx, __u32 op) {
  __u64 site = 0, value = 0, status = 0;
  struct event *e;

  bpf_get_func_arg(ctx, 1, &site);
  bpf_get_func_arg(ctx, 2, &value);
  bpf_get_func_arg(ctx, 3, &status);
  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return 0;
  e->op = op;
  e->site = site;
  e->value = 0;
  /* The bloom filter holds __u32 values, the queue __u64 ones. */
  bpf_probe_read_kernel(&e->value, op == 2 ? sizeof(__u32) : sizeof(__u64),
                        (void *)value);
  e->status = status;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("fentry/ninja_recent_push")
int on_push(void *ctx) { return report(ctx, 0); }

SEC("fentry/ninja_recent_pop")
int on_pop(void *ctx) { return report(ctx, 1); }

SEC("fentry/ninja_seen_peek")
int on_peek(void *ctx) { return report(ctx, 2); }
```

Go の側は例の `observer/main.go` です。
変換後のプログラムを ID で開いて attach の target にし、event を 1 つずつ表示します。

```go
target, _ := ebpf.NewProgramFromID(ebpf.ProgramID(id))
spec, _ := ebpf.LoadCollectionSpec("observer.o")
for _, p := range spec.Programs {
	p.AttachTarget = target
}
coll, _ := ebpf.NewCollection(spec)
for _, name := range []string{"on_push", "on_pop", "on_peek"} {
	l, _ := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
	defer func() { _ = l.Close() }()
}
// read coll.Maps["events"] with ringbuf.NewReader and print each record
```

引数の読み方には次の注意があります。

- observer は、引数を `bpf_get_func_arg` で生の `u64` として受け取ります。
- `status` の下位 32 bit を符号付き整数に cast した値が helper の戻り値です。上位の bit には push の flag が入ります。
- hook の pointer 引数を fentry の context から直接読む書き方は、kernel 7.0 で `invalid bpf_context access` として拒否されました。`BPF_PROG` で `const __u64 *value` を受ける書き方がこれに当たります。
- bpftrace 0.25 は hook を `fentry:bpf:ID:ninja_recent_push` のように一覧に出しますが、引数を解釈できませんでした。
- ring buffer を使う observer は、reserve に失敗した event を捨てます。

build と実行の command は [examples/inject-walkthrough](../../examples/inject-walkthrough) にあります。

### trace を読む

次の trace は、loader を最初に実行した後に observer を開始したときのものです。
最初の実行は 64 byte の packet で、queue の 1 つ目の slot を埋めています。

```
peek site=11 value=80 ret=-2 flags=0
push site=24 value=80 ret=0 flags=0
peek site=11 value=96 ret=-2 flags=0
push site=24 value=96 ret=-7 flags=0
pop  site=30 value=64 ret=0 flags=0
peek site=11 value=112 ret=-2 flags=0
push site=24 value=112 ret=0 flags=0
push site=24 value=64 ret=-7 flags=0
pop  site=30 value=80 ret=0 flags=0
push site=24 value=80 ret=0 flags=0
push site=24 value=96 ret=-7 flags=0
pop  site=30 value=112 ret=0 flags=0
```

- peek は、bloom filter がまだ見ていない長さのときだけ現れます。結果は `ret=-2` で、`ENOENT` です。rule が失敗した peek だけを観測するためです。
- 3 つ目の packet の push は `E2BIG` で失敗し、`ret=-7` になります。queue には 64 と 80 が入っています。続く pop が 64 を取り出すので、queue には 80 が残り、96 は入りません。
- それ以降、64 byte と 96 byte の packet はいつも queue が満杯の状態に当たります。push に失敗し、最も古い長さを pop するだけなので、queue に 64 と 96 が入ることはありません。
- このプログラムは、queue が満杯のときに最も古い長さを pop して場所を空けますが、新しい長さを push し直していません。最近の 2 つの長さを保つつもりなら、push の flag に `BPF_ANY` ではなく `BPF_EXIST` を渡す必要があります。`BPF_EXIST` を渡すと、満杯の queue への push は最も古い要素を捨てます。

プログラムの action は変わりません。
hook を付けたすべての実行が `XDP_PASS` を返し、`inject-run` なしで loader を実行したときと同じです。

## 3 つの例を使う

[examples/inject-observers](../../examples/inject-observers) の 3 つの例は、walkthrough の XDP プログラムと loader をそのまま使います。
build、実行、検証の command はその [README](../../examples/inject-observers/README.md) にあります。

- これらの例では、loader はプログラムの ID を表示した後、start file が現れるまで workload の開始を待ちます。observer は、attach と reader の準備を終えてからこの file を作ります。これにより、observer の開始が遅れても、最初の 4 回の bloom filter の push を観測できます。
- 回数、CPU の割り当て、経過時間は、実行ごとに変わることがあります。
- `site` は元の命令の位置であり、compiler の version によって変わります。clang 18 で build したプログラムの push の site は 20 と 27 で、clang 21 では 18 と 24 です。

### 呼び出しと失敗を数える

[count.c](../../examples/inject-observers/bpf/count.c) は、`ninja_recent_push`、`ninja_recent_pop`、`ninja_seen_peek` に attach します。
呼び出しと失敗を `(op, site)` ごとに、128 個の key を持てる per-CPU の hash map で数えます。

```c
  __u64 site = 0, status = 0;
  bpf_get_func_arg(ctx, 1, &site);
  bpf_get_func_arg(ctx, 3, &status);
  struct key key = {.op = op, .site = site};
  struct counter zero = {}, *c = bpf_map_lookup_elem(&counters, &key);
  if (!c) {
    bpf_map_update_elem(&counters, &key, &zero, BPF_NOEXIST);
    c = bpf_map_lookup_elem(&counters, &key);
  }
  if (c) {
    c->calls++;
    /* The upper half holds push flags, not the helper's return value. */
    c->failures += (__s32)status != 0;
  }
```

- Go の command は CPU ごとの値を合計し、累積の合計を 1 秒ごとに表示します。
- BPF の observer は呼び出しごとの event を送りません。user space は、数えるために呼び出しを 1 つずつ受け取る必要がありません。
- 回数は observer を attach した時点から始まります。読み出した値は、CPU 全体で同じ瞬間の snapshot にはなりません。
- 使う rule は `push:any` と `pop:any` を持ちますが、peek は `peek:error` だけです。そのため、数えた peek はすべて失敗です。成功した peek も数えるには、walkthrough の rule を写して `peek:any` に変えます。

kernel 7.0.13 での snapshot の例は次のとおりです。

```text
snapshot
hook=ninja_recent_push site=24 calls=6 failures=2
hook=ninja_recent_pop site=30 calls=2 failures=0
hook=ninja_seen_peek site=11 calls=4 failures=4
```

### 失敗した呼び出しに CPU ID を付ける

[conditional.c](../../examples/inject-observers/bpf/conditional.c) は、同じ 3 つの hook に attach します。push、pop、peek の失敗した呼び出しについて event を出します。
失敗だけを選ぶことは `--arg-filter` でもできます。
この observer は、選んだ event に `bpf_get_smp_processor_id()` の値を加えます。これは `--arg-echo` では得られません。
ring buffer の領域を reserve する前に、kernel の中で `status` の符号付きの下位 32 bit を調べます。

```c
  __u64 site = 0, value = 0, status = 0;
  bpf_get_func_arg(ctx, 3, &status);
  if ((__s32)status == 0)
    return 0;
  bpf_get_func_arg(ctx, 1, &site);
  bpf_get_func_arg(ctx, 2, &value);
  struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return 0;
  /* ... copy op, site, value and status into e ... */
  e->cpu = bpf_get_smp_processor_id();
  e->pad = 0;
  bpf_ringbuf_submit(e, 0);
```

- 成功した peek は rule がすでに除いています。この observer は、rule が `:any` である push と pop についても、成功した呼び出しを除きます。
- 2 要素の queue は、満杯のとき `-7` を返します。これは `-E2BIG` です。bloom filter の miss は `-2` を返します。これは `-ENOENT` です。
- 実際の XDP の traffic では、CPU ID は hook が動いた場所を表します。softirq で実行されるため、PID と comm は packet の送信元の特定には使えません。

kernel 7.0.13 での最初の event は次のとおりです。

```text
hook=ninja_seen_peek site=11 value=64 ret=-2 cpu=0
hook=ninja_seen_peek site=11 value=80 ret=-2 cpu=0
hook=ninja_seen_peek site=11 value=96 ret=-2 cpu=1
hook=ninja_recent_push site=24 value=96 ret=-7 cpu=1
```

### 入口から push までの時間を測る

[latency.c](../../examples/inject-observers/bpf/latency.c) は、hook をまたいで状態を持ちます。
これは CLI の引数の filter ではできません。
この例の [rule](../../examples/inject-observers/latency-rules.json) は、walkthrough の rule に `"entry": true` を加えて `ninja_entry(ctx)` を追加します。
entry の observer は、1 要素の per-CPU の array に timestamp を保存します。
queue と bloom filter の push の hook に付けた observer は、現在の時刻からその timestamp を引きます。

```c
SEC("fentry/ninja_entry")
int on_entry(void *ctx) {
  __u32 key = 0;
  __u64 *t = bpf_map_lookup_elem(&start, &key);
  if (t)
    *t = bpf_ktime_get_ns();
  return 0;
}

static int report(void *ctx, __u32 op) {
  __u64 now = bpf_ktime_get_ns(), site = 0, status = 0;
  __u32 key = 0;
  __u64 *t = bpf_map_lookup_elem(&start, &key);
  if (!t || !*t)
    return 0;
  __u64 elapsed = now - *t;
  /* ... emit op, site, status and elapsed through the ring buffer ... */
```

- Go の command は `on_entry` を最初に attach し、link を逆の順序で閉じます。両方の push の observer を detach するまで、entry の observer は付いたままです。これにより、終了の途中で残っている push の observer が、前の実行の timestamp を使うことを防ぎます。
- 最初の entry の timestamp より前では、`report` は event を出しません。
- Go の command は、指定した例と合わない object を、理由を示すエラーで拒否します。
- latency の event は、hook の名前と元の命令の位置 `site` の両方を示します。
- この時間には、間にある map の呼び出しと observer の overhead が含まれます。push の helper だけの時間でも、プログラム全体の実行時間でもありません。
- per-CPU の slot は、CPU ごとに 1 つの実行が入れ子にならずに動くこの例に合わせたものです。入れ子の実行には別の状態が必要です。tail call で到達した entry hook は timestamp を上書きします。

kernel 7.0.13 での実行では、bloom filter の push と queue の push の両方が出ます。

```text
hook=ninja_seen_push site=18 ret=0 ns=454
hook=ninja_recent_push site=24 ret=0 ns=3417
hook=ninja_seen_push site=18 ret=0 ns=1505
hook=ninja_recent_push site=24 ret=0 ns=18062
```

## call hook の引数を読む

rule の `calls` は、名前を書いた呼び出し先ごとに 1 つの hook `HOOK_<name>` を追加し、その呼び出しのたびに直後で呼びます。
observer は、map の hook と同じように、名前を指定して attach します。
rule の書き方と対象になる呼び出し先は [helper と kernel 関数の呼び出しを観測する](inject-call-and-capture.md#helper-と-kernel-関数の呼び出しを観測する) を参照してください。

hook の prototype は次の 3 つのどれかです。

| hook | prototype | 呼び出し先 |
|---|---|---|
| 型付きの引数を持つもの | `ctx, u32 site, const T *arg, u64 ret` | `bpf_fib_lookup` では `T` が `struct bpf_fib_lookup` です。`bpf_skb_load_bytes`、`bpf_xdp_load_bytes`、`bpf_probe_read_kernel` では `arg` が `struct { u8 bytes[N]; }` です。XDP の受信 metadata の kernel 関数 `bpf_xdp_metadata_rx_timestamp`、`bpf_xdp_metadata_rx_hash`、`bpf_xdp_metadata_rx_vlan_tag` では、`T` が kernel の prototype に従って `u64`、`u32`、`u16` です |
| 結果だけを持つ scalar のもの | `ctx, u32 site, u64 ret` | 結果が整数である、そのほかのすべての helper と kernel 関数です。`bpf_ktime_get_ns` がその例です |
| 結果だけを持つ pointer のもの | `ctx, u32 site, const void *ret` | 結果が pointer である helper と kernel 関数です |

socket と conntrack の lookup は、pointer の結果と引数の両方を持ち、prototype は `ctx, u32 site, const void *arg, const void *ret` です。
hooks file には、call hook ごとに `arg_reg`、`arg_type`、`arg_size`、`ret`、`ret_size`、`ret_signed`、`ret_type` が載ります。

observer は次のように読みます。

- それぞれの引数を `bpf_get_func_arg` で `u64` として読みます。`site` が引数 1 で、hook が `arg` を持てばその次が `arg`、最後が `ret` です。
- `arg` は、呼び出しが終わった時点における呼び出し先の引数の address です。`bpf_probe_read_kernel` で `arg_size` byte を読みます。
- scalar の `ret` は結果そのものです。hooks file に `ret_size` があるときは、下位のその byte 数だけが結果です。`ret_signed` が true なら符号拡張します。
- pointer の `ret` は、呼び出しが失敗したとき NULL です。その先には `ret_type` が示す kernel の構造体があり、field を `bpf_probe_read_kernel` で読みます。
- pointer を持つ hook と、`arg` に型を付けられない hook は、`arg:untrusted` の下で `const void *` の pointer を取ります。その tag を知らない kernel と `static_untrusted` を指定した rule では、static になります。

よくある選択は CLI でできます。
`ret` と `arg` の比較と記録の規則は [`ret` と `arg` の読み方を確かめる](inject-call-and-capture.md#ret-と-arg-の読み方を確かめる) にあります。

## arg:untrusted のない kernel でロードする

次の hook は、`arg:untrusted` の pointer を取ります。

- `BPF_F_RDONLY_PROG` または `BPF_F_WRONLY_PROG` の map の lookup hook です。
- value に `bpf_spin_lock`、`bpf_timer`、kptr などの field を持つ map の lookup hook です。
- key または value が読み取り専用である map の value の中を指す可能性のある hook です。
- callback の中に site を持つ hook のうち、key が callback 自身の stack でないもの、または update の value が callback 自身の stack でないものです。
- generic の `HOOK_any` の hook と dispatch hook です。

この tag を知らない kernel は、global の形をとるこれらの hook を拒否します。
`inject-run` は次のように形を決めます。

- 既定では、実行ごとに 1 回、最小の probe プログラムをロードして tag を検査します。
- kernel が probe を受け付ければ、これらの hook は global のままです。
- verifier が、未対応の tag または大きさのない `UNKNOWN` の参照として probe を拒否すれば、これらの hook は static になります。
- probe は kernel の version ではなく ABI を検査するので、backport にも対応します。
- 権限や資源など別の理由で probe が失敗したときは、それを log に出して global の形を保ちます。その後 kernel が hook を拒否すると、ロードは [失敗したときの既定の動作を知る](inject-operations.md#失敗したときの既定の動作を知る) のとおりに扱われます。
- `"static_untrusted": true` は、probe を行わずにこれらの hook を static にします。
- この選択が作用するのはこれらの hook だけです。通常の型付きの hook は global のままです。

static な hook の observer は、`ctx` を含むすべての引数を `u64` の address として読み、memory を `bpf_probe_read_kernel` で読みます。

`"copy_read_only": true` を書くと、`BPF_F_RDONLY_PROG` の map については型付きの hook を保てます。
この hook は、value を stack にコピーしたものへの pointer を受け取ります。
書き込み専用の map と generic hook は、引き続き global か static かの選択に従います。
`copy_read_only` は `dispatch` と併用できず、コピーには hook の stack の slot より下の stack が必要です。詳しくは [stack の床を知る](inject-reference.md#stack-の床を知る) を参照してください。

[hooks file](inject-reference.md#hooks-file-を読む) は、選択を `hook_form` に、それぞれの hook の形を真偽値の field `untrusted`、`copied`、`static` に示します。
これらの形の背景にある verifier の規則は [pkg/inject がプログラムを書き換える手順](internals/inject-pipeline-and-abi.md#typeduntrustedstatic-の-hook-を使い分ける) を参照してください。

## BTF のない map に型を補う

loader が BTF なしで map を作ると、hook は key と value を型のない byte 列として渡します。`value->identity` のような member の filter は失敗します。
loader の ELF に key と value の型があれば、rule の `map_btf` で hook に型を補えます。
設定と拒否の条件は [Loader の ELF から map の型を補う](inject-map-types.md) を参照してください。
