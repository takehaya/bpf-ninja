# 自作の observer を付ける

`inject-run` が追加した hook には、自作の fentry プログラムを observer として attach できます。
observer は hook の引数を読み、自分の map に書き込みます。
対象プログラムの判定は変えられません。

observer を書くのは、CLI では結果が得られないときです。

| 目的 | 節 |
|---|---|
| 呼び出しと失敗の回数を kernel の中で集計する | [呼び出しと失敗を数える](#呼び出しと失敗を数える) |
| 選んだイベントに CPU ID を加える | [失敗した呼び出しに CPU ID を付ける](#失敗した呼び出しに-cpu-id-を付ける) |
| hook をまたいで状態を持ち、経過時間を測る | [入口から push までの時間を測る](#入口から-push-までの時間を測る) |
| helper と kernel 関数の call hook を読む | [call hook の引数を読む](#call-hook-の引数を読む) |
| `arg:untrusted` を知らない kernel で hook を使う | [arg:untrusted のない kernel でロードする](#arguntrusted-のない-kernel-でロードする) |

パケットのバイト列と長さを取るには、bpf-ninja の capture を使ってください。
例のプログラムとルールは [例で一通りの流れを確かめる](inject-run-guide.md#例で一通りの流れを確かめる) のものを使います。

## CLI で足りるかを先に確かめる

まず CLI を試します。
`--func` は hook を選び、`--arg-filter` は整数引数で呼び出しを選び、`--arg-echo` はその引数を表示し、`-w` はパケットを保存します。
失敗した push だけを保存するには、capture に引数のフィルタを加えます。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_recent_push \
  --arg-filter 'status.ret!=0' -w push.pcap
```

パケットの代わりに引数を表示するには、別のコマンドを実行します。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_recent_push \
  --arg-filter 'status.ret!=0' --arg-echo
```

- `--arg-echo` を付けると、パケットのキャプチャではなく引数の出力になります。`push.pcap` を書くには 1 つ目のコマンドを使います。
- `status.ret` は helper の結果を符号付き整数として表します。そのため、この条件はフラグの値によらず、失敗した push を選びます。
- CLI が生成する observer が呼べる helper は、[生成する observer が呼べる helper を知る](observer-helpers.md) の一覧に限られます。自作の observer は、この一覧に基づく検査を受けません。

capture の使い方は [生成した hook で packet を取る](inject-hook-capture.md) を参照してください。

## observer を hook に attach する

`inject-run` は observer を attach しません。
observer 側では、次の手順を行います。

1. [hooks ファイル](inject-reference.md#hooks-file-を読む) の `prog_id` でプログラムを開きます。
2. fentry プログラムを、hook の名前を指定して attach します。
3. 引数を `bpf_get_func_arg` で読み、ポインタの先のメモリを `bpf_probe_read_kernel` で読みます。

`prog_id` が指すプログラムの hook に attach した fentry プログラムは、その hook の呼び出しをすべて受け取ります。
次の observer は、例の `bpf/observer.c` です。
引数を `bpf_get_func_arg` で読み、ring buffer でユーザ空間へ送ります。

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

Go 側は例の `observer/main.go` です。
変換後のプログラムを ID で開いて attach の対象にし、イベントを 1 つずつ表示します。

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
- `status` の下位 32 ビットを符号付き整数にキャストした値が helper の戻り値です。上位のビットには push のフラグが入ります。
- hook のポインタ引数を fentry のコンテキストから直接読む書き方は、kernel 7.0 で `invalid bpf_context access` として拒否されました。`BPF_PROG` で `const __u64 *value` を受ける書き方がこれに当たります。
- bpftrace 0.25 は hook を `fentry:bpf:ID:ninja_recent_push` のように一覧に出しますが、引数を解釈できませんでした。
- ring buffer を使う observer は、領域の予約に失敗したイベントを捨てます。

ビルドと実行のコマンドは [examples/inject-walkthrough](../../examples/inject-walkthrough) にあります。

### trace を読む

次のトレースは、loader を最初に実行した後で observer を開始したときのものです。
最初の実行は 64 バイトのパケットで、キューの 1 つ目の slot を埋めています。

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

- peek はブルームフィルタがまだ見ていない長さのときにだけ現れます。結果は `ret=-2` で、`ENOENT` です。これは、ルールが失敗した peek だけを観測するためです。
- 3 つ目のパケットの push は `E2BIG` で失敗し、`ret=-7` になります。キューには 64 と 80 が入っています。続く pop が 64 を取り出すので、キューには 80 が残り、96 は入りません。
- それ以降、64 バイトと 96 バイトのパケットはいつもキューが満杯の状態に当たります。push に失敗し、最も古い長さを pop するだけなので、キューに 64 と 96 が入ることはありません。
- このプログラムは、キューが満杯のときに最も古い長さを pop して場所を空けますが、新しい長さを push し直していません。最近の 2 つの長さを保つつもりなら、push のフラグに `BPF_ANY` ではなく `BPF_EXIST` を渡す必要があります。`BPF_EXIST` を渡すと、満杯のキューへの push は最も古い要素を捨てます。

プログラムの動作は変わりません。
hook を付けたすべての実行が `XDP_PASS` を返し、`inject-run` なしで loader を実行したときと同じです。

## 3 つの例を使う

[examples/inject-observers](../../examples/inject-observers) の 3 つの例は、walkthrough の XDP プログラムと loader をそのまま使います。
ビルド、実行、検証のコマンドはその [README](../../examples/inject-observers/README.md) にあります。

- これらの例では、loader はプログラムの ID を表示した後、start ファイルが現れるまでワークロードの開始を待ちます。observer は、attach とリーダーの準備を終えてからこのファイルを作ります。これにより、observer の開始が遅れても、最初の 4 回のブルームフィルタの push を観測できます。
- 回数、CPU の割り当て、経過時間は、実行ごとに変わることがあります。
- `site` は元の命令の位置であり、コンパイラのバージョンによって変わります。clang 18 でビルドしたプログラムの push の site は 20 と 27 で、clang 21 では 18 と 24 です。

### 呼び出しと失敗を数える

[count.c](../../examples/inject-observers/bpf/count.c) は、`ninja_recent_push`、`ninja_recent_pop`、`ninja_seen_peek` に attach します。
呼び出しと失敗を `(op, site)` ごとに、128 個のキーを持てる per-CPU の hash map で数えます。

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

- Go のコマンドは CPU ごとの値を合計し、累積の合計を 1 秒ごとに表示します。
- BPF の observer は呼び出しごとのイベントを送りません。ユーザ空間では、数えるために呼び出しを 1 つずつ受け取る必要がありません。
- 回数は observer を attach した時点から始まります。読み出した値は、CPU 全体で同じ瞬間のスナップショットにはなりません。
- 使うルールには `push:any` と `pop:any` がありますが、peek は `peek:error` だけです。そのため、数えた peek はすべて失敗です。成功した peek も数えるには、walkthrough のルールをコピーして `peek:any` に変えます。

kernel 7.0.13 でのスナップショットの例は次のとおりです。

```text
snapshot
hook=ninja_recent_push site=24 calls=6 failures=2
hook=ninja_recent_pop site=30 calls=2 failures=0
hook=ninja_seen_peek site=11 calls=4 failures=4
```

### 失敗した呼び出しに CPU ID を付ける

[conditional.c](../../examples/inject-observers/bpf/conditional.c) は、同じ 3 つの hook に attach し、push、pop、peek の失敗した呼び出しについてイベントを出します。
失敗した呼び出しだけを選ぶことは `--arg-filter` でもできます。
この observer は選んだイベントに `bpf_get_smp_processor_id()` の値を加えます。これは `--arg-echo` では得られません。
ring buffer の領域を予約する前に、kernel の中で `status` の符号付きの下位 32 ビットを調べます。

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

- 成功した peek はルールがすでに除いています。この observer は、ルールが `:any` である push と pop についても、成功した呼び出しを除きます。
- 2 要素のキューは、満杯のとき `-7` を返します。これは `-E2BIG` です。ブルームフィルタのミスは `-2` を返します。これは `-ENOENT` です。
- 実際の XDP のトラフィックでは、CPU ID は hook が動いた場所を表します。softirq で実行されるため、PID と comm はパケットの送信元の特定には使えません。

kernel 7.0.13 での最初のイベントは次のとおりです。

```text
hook=ninja_seen_peek site=11 value=64 ret=-2 cpu=0
hook=ninja_seen_peek site=11 value=80 ret=-2 cpu=0
hook=ninja_seen_peek site=11 value=96 ret=-2 cpu=1
hook=ninja_recent_push site=24 value=96 ret=-7 cpu=1
```

### 入口から push までの時間を測る

[latency.c](../../examples/inject-observers/bpf/latency.c) は、hook をまたいで状態を保持します。
これは CLI の引数のフィルタでは実現できません。
この例の [ルール](../../examples/inject-observers/latency-rules.json) は、walkthrough のルールに `"entry": true` を加え、`ninja_entry(ctx)` を追加します。
entry の observer は、1 要素の per-CPU 配列に timestamp を保存します。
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

- Go のコマンドは `on_entry` を最初に attach し、link を逆の順序で閉じます。push の observer を両方とも detach するまで、entry の observer は付いたままです。これにより、終了処理の途中で残っている push の observer が、前の実行の timestamp を使うのを防ぎます。
- 最初の entry の timestamp より前では、`report` はイベントを出しません。
- Go のコマンドは、指定した例に合わないオブジェクトを、理由を示すエラーで拒否します。
- latency のイベントは、hook の名前と、元の命令の位置 `site` の両方を示します。
- この時間には間にある map の呼び出しと observer のオーバーヘッドが含まれます。push の helper だけにかかる時間でも、プログラム全体の実行時間でもありません。
- per-CPU の slot は、CPU ごとに 1 つの実行が入れ子にならずに動くこの例に適しています。入れ子の実行には別の状態が必要です。tail call で到達した entry hook は timestamp を上書きします。

kernel 7.0.13 での実行では、bloom filter の push と queue の push の両方が出ます。

```text
hook=ninja_seen_push site=18 ret=0 ns=454
hook=ninja_recent_push site=24 ret=0 ns=3417
hook=ninja_seen_push site=18 ret=0 ns=1505
hook=ninja_recent_push site=24 ret=0 ns=18062
```

## call hook の引数を読む

ルールの `calls` は、名前を記した呼び出し先ごとに 1 つの hook `HOOK_<name>` を追加し、その呼び出しのたびに、その直後で呼び出します。
observer は、map の hook と同じく、名前を指定して attach します。
ルールの書き方と対象になる呼び出し先については [helper と kernel 関数の呼び出しを観測する](inject-call-and-capture.md#helper-と-kernel-関数の呼び出しを観測する) を参照してください。

hook の prototype は次の 3 つのいずれかです。

| hook | prototype | 呼び出し先 |
|---|---|---|
| 型付きの引数を持つもの | `ctx, u32 site, const T *arg, u64 ret` | `bpf_fib_lookup` では `T` が `struct bpf_fib_lookup` です。`bpf_skb_load_bytes`、`bpf_xdp_load_bytes`、`bpf_probe_read_kernel` では `arg` が `struct { u8 bytes[N]; }` です。XDP の受信 metadata の kernel 関数 `bpf_xdp_metadata_rx_timestamp`、`bpf_xdp_metadata_rx_hash`、`bpf_xdp_metadata_rx_vlan_tag` では、`T` が kernel の prototype に従って `u64`、`u32`、`u16` です |
| 結果だけを持つ scalar のもの | `ctx, u32 site, u64 ret` | 結果が整数である、そのほかのすべての helper と kernel 関数です。`bpf_ktime_get_ns` がその例です |
| 結果だけを持つ pointer のもの | `ctx, u32 site, const void *ret` | 結果が pointer である helper と kernel 関数です |

socket と conntrack の lookup は、pointer の結果と引数の両方を備え、prototype は `ctx, u32 site, const void *arg, const void *ret` です。
hooks ファイルには、call hook ごとに `arg_reg`、`arg_type`、`arg_size`、`ret`、`ret_size`、`ret_signed`、`ret_type` が載ります。

observer は次のように読みます。

- それぞれの引数を `bpf_get_func_arg` で `u64` として読みます。`site` が引数 1 で、hook が `arg` を持てばその次が `arg`、最後が `ret` です。
- `arg` は、呼び出しが終わった時点での呼び出し先の引数のアドレスです。`bpf_probe_read_kernel` で `arg_size` byte を読みます。
- scalar の `ret` は結果そのものです。hooks ファイルに `ret_size` があるときは、下位のその byte 数だけが結果です。`ret_signed` が true なら符号拡張します。
- pointer の `ret` は、呼び出しが失敗したとき NULL です。その先には `ret_type` が示す kernel の構造体があり、field を `bpf_probe_read_kernel` で読みます。
- pointer を持つ hook と、`arg` に型を付けられない hook は、`arg:untrusted` の下で `const void *` の pointer を取ります。その tag を知らない kernel と、`static_untrusted` を指定したルールでは、static になります。

よくある選択は CLI で行えます。
`ret` と `arg` の比較と記録に関する規則は [`ret` と `arg` の読み方を確かめる](inject-call-and-capture.md#ret-と-arg-の読み方を確かめる) にあります。

## arg:untrusted のない kernel でロードする

次の hook は `arg:untrusted` の pointer を取ります。

- `BPF_F_RDONLY_PROG` または `BPF_F_WRONLY_PROG` の map の lookup hook です。
- value に `bpf_spin_lock`、`bpf_timer`、kptr などの field を持つ map の lookup hook です。
- key または value が読み取り専用の map の value の内部を指す可能性のある hook です。
- callback の中に site を持つ hook のうち、key が callback 自身の stack にないもの、または update の value が callback 自身の stack にないものです。
- generic な `HOOK_any` の hook と dispatch hook です。

この tag を知らない kernel はこれらの hook の global の形を拒否します。
`inject-run` は次のように形を決めます。

- 既定では、実行ごとに 1 回、最小の probe プログラムをロードして tag を検査します。
- kernel が probe を受け付ければ、これらの hook は global のままです。
- verifier が、未対応の tag、または大きさのない `UNKNOWN` への参照として probe を拒否すれば、これらの hook は static になります。
- probe は kernel のバージョンではなく ABI を検査するので、backport にも対応します。
- 権限や資源など別の理由で probe が失敗したときは、その内容をログに出して global の形を保ちます。その後、kernel が hook を拒否した場合は、ロードは [失敗したときの既定の動作を知る](inject-operations.md#失敗したときの既定の動作を知る) のとおりに扱われます。
- `"static_untrusted": true` は、probe を行わずにこれらの hook を static にします。
- この選択が作用するのは、これらの hook だけです。通常の型付き hook は global のままです。

static な hook の observer は `ctx` を含むすべての引数を `u64` のアドレスとして読み、メモリを `bpf_probe_read_kernel` で読みます。

`"copy_read_only": true` を書くと、`BPF_F_RDONLY_PROG` の map については型付きの hook を保てます。
この hook は value を stack にコピーしたものへの pointer を受け取ります。
書き込み専用の map と generic hook は、引き続き global か static かの選択に従います。
`copy_read_only` は `dispatch` と併用できず、コピーには hook の stack の slot より下の stack が必要です。詳しくは [stack の床を知る](inject-reference.md#stack-の床を知る) を参照してください。

[hooks ファイル](inject-reference.md#hooks-file-を読む) は選択を `hook_form` に、それぞれの hook の形を真偽値の field `untrusted`、`copied`、`static` に示します。
これらの形の背景にある verifier の規則については [pkg/inject がプログラムを書き換える手順](internals/inject-pipeline-and-abi.md#typeduntrustedstatic-の-hook-を使い分ける) を参照してください。

## BTF のない map に型を補う

loader が BTF なしで map を作ると、hook は key と value を型のないバイト列として渡し、`value->identity` のような member に対するフィルタは失敗します。
loader の ELF に key と value の型があれば、ルールの `map_btf` で hook に型を補えます。
設定と拒否の条件については [Loader の ELF から map の型を補う](inject-map-types.md) を参照してください。
