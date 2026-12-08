# helper と kernel 関数の呼び出しを観測し、hook で packet を取る

`inject-run` の rule に `entry`、`tail_calls`、`calls` を書くと、map の呼び出し以外の場所にも hook を置けます。
置いた hook には bpf-ninja の capture を付けられ、hook の引数で packet を選べます。
このページでできることは次のとおりです。

| 目的 | 節 |
|---|---|
| tail call で入った実行も含めて、プログラムの入口を観測する | [プログラムの入口と失敗した tail call を観測する](#プログラムの入口と失敗した-tail-call-を観測する) |
| route lookup の結果や時計の値など、helper と kernel 関数の結果を見る | [helper と kernel 関数の呼び出しを観測する](#helper-と-kernel-関数の呼び出しを観測する) |
| XDP の受信 metadata の値を読む | [XDP の受信 metadata を読む](#xdp-の受信-metadata-を読む) |
| conntrack の entry など、返された pointer の先を読む | [pointer の結果の先にある field を読む](#pointer-の結果の先にある-field-を読む) |
| hook に届いた packet を保存し、hook の引数で絞り込む | [hook で packet を取る](#hook-で-packet-を取る) |

rule file の基本と、hook 付きでロードする手順は [inject-run でロード時に hook を追加する](inject-run-guide.md) を参照してください。
例にある `$PROG_ID` は、`inject-run --hooks-json` が書いた file の `prog_id` です。

## プログラムの入口と失敗した tail call を観測する

プログラムに付けた fentry は、そのプログラムに `bpf_tail_call` で入った実行では動きません。
入口の hook を使うと、その実行も観測できます。

```json
[{"program": "next_stage", "entry": true, "hook": "obs"}]
```

- `"entry": true` は `HOOK_entry(ctx)` を追加します。この hook は、tail call で入った場合も含め、すべての実行の先頭で動きます。
- `"tail_calls": true` は `HOOK_tail_call(ctx, u32 site, u32 index)` を追加します。この hook は、プログラムのどこかで `bpf_tail_call` が失敗した後に動きます。
- 成功した tail call は戻ってこないので、hook を呼びません。
- `tail_calls` を指定するプログラムは、`bpf_tail_call` を呼んでいる必要があります。
- どちらの key も、lookup の rule と一緒に書くことも、単独で書くこともできます。
- `bpf_tail_call` を呼ぶプログラムは、BPF JIT が有効なときだけ hook 付きでロードできます。

## helper と kernel 関数の呼び出しを観測する

```json
[{"program": "xdp_ingress", "calls": ["bpf_fib_lookup", "bpf_ktime_get_ns", "bpf_xdp_ct_lookup"],
  "hook": "obs"}]
```

`calls` には、プログラムが結果を使っている helper と kernel 関数の名前を書きます。
kernel 関数は kfunc とも呼びます。
プログラムが呼んでいる呼び出し先には、名前ごとに 1 つの hook `HOOK_<name>` が付き、その呼び出しのたびに直後で動きます。
hook は呼び出しの結果を `ret` として受け取ります。
memory の引数を持つ呼び出し先では、呼び出しが終わった時点のその引数も `arg` として受け取ります。

| 呼び出し先 | hook の引数 | `arg` | `ret` |
|---|---|---|---|
| `bpf_ktime_get_ns`、`bpf_jiffies64`、`bpf_get_prandom_u32`、`bpf_get_smp_processor_id`、`bpf_get_hash_recalc`、tc の `bpf_get_socket_cookie`、XDP の `bpf_xdp_get_buff_len` | `(ctx, u32 site, u64 ret)` | ありません | 値です |
| tc の `bpf_skb_load_bytes`、XDP の `bpf_xdp_load_bytes` | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | 呼び出し後の宛先 buffer です。R3 が指し、大きさは R4 にある定数 N です | 結果の code です |
| `bpf_sk_lookup_tcp`、`bpf_sk_lookup_udp`、`bpf_skc_lookup_tcp` | `(ctx, u32 site, const void *arg, const void *ret)` | R2 が指す tuple です。lookup はこれを読むだけです | socket の pointer です。型は `struct sock` で、`bpf_skc_lookup_tcp` では `struct sock_common` です |
| `bpf_probe_read_kernel` | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | 呼び出し後の宛先 buffer です。R1 が指し、大きさは R2 にある定数 N です | 結果の code です |
| `bpf_fib_lookup` | `(ctx, u32 site, const struct bpf_fib_lookup *arg, u64 ret)` | R2 が指す lookup の parameter です。lookup が値を埋めた後の内容です | lookup の結果の code です |
| `bpf_xdp_ct_lookup`、`bpf_skb_ct_lookup` | `(ctx, u32 site, const void *arg, const void *ret)` | R4 が指す option です。lookup が設定した error を含み、型のない `arg_size` byte として渡ります | connection の pointer です。型は `struct nf_conn` です |
| 結果が整数であるほかの helper。たとえば `bpf_get_numa_node_id` や `bpf_redirect` です | `(ctx, u32 site, u64 ret)` | ありません | 値です |
| `bpf_sk_fullsock`、`bpf_tcp_sock`、`bpf_ringbuf_reserve`、`bpf_this_cpu_ptr`、`bpf_kptr_xchg`、`bpf_get_listener_sock`、`bpf_skc_to_*` の cast、`bpf_sk_storage_get`、`bpf_cgrp_storage_get`、`bpf_task_storage_get`、`bpf_per_cpu_ptr`、`bpf_dynptr_data`、`bpf_get_current_task_btf`、`bpf_task_pt_regs` | `(ctx, u32 site, const void *ret)` | ありません | pointer です。socket の種類と BTF ID の種類には型が付きます。`bpf_task_storage_get` を tc で使えるのは kernel 6.18 以降です |
| 結果が整数または enum であるほかの kernel 関数。たとえば `bpf_dynptr_from_xdp` です | `(ctx, u32 site, u64 ret)` | ありません | 値です。8 byte より狭い結果は下位の byte だけを埋めます |
| 結果が pointer であるほかの kernel 関数。`void *` も含み、たとえば `bpf_dynptr_slice` や `bpf_task_from_pid` です | `(ctx, u32 site, const void *ret)` | ありません | pointer です。prototype が構造体または共用体への pointer を返すときは型が付きます |

`calls` は単独でも、`map`、`auto`、`entry`、`tail_calls` と一緒でも使えます。
`dispatch` とは併用できません。
`ops`、`maps`、`func`、`line`、`all_matches`、`site_pcs`、`copy_read_only` は map の呼び出しを選ぶ key であり、`calls` には作用しません。

`calls` という語は、ほかの場所では別の意味で使われます。
[lookups file](../en/inject-run.md#lookups-file) の `calls` は map helper の呼び出しの一覧です。
[`--list-maps`](../en/inject-run.md#map-listing-of-a-running-program) の `calls` は、ある関数が呼ぶ BPF 関数の一覧です。

### 指定できる名前を確かめる

表に行のある呼び出し先のほか、`calls` にはすべての helper と、kernel 関数を kernel 上の名前で書けます。
kernel 関数は、動作中の kernel のものと、プログラムが fd array で BTF を渡した module のものが対象です。
ただし、次の呼び出し先には hook を付けられません。

- callback を実行または登録するものには付けられません。kernel 関数では、関数 prototype への pointer を引数に持つものがこれに当たります。
- lock または critical section を取得または解放するもの、戻ってこないもの、何も返さないものには付けられません。
- iterator の kernel 関数 `bpf_iter_*_new`、`_next`、`_destroy` には付けられません。
- verifier が lock を保持したままの実行を許す kernel 関数には付けられません。`bpf_list_*`、`bpf_rbtree_*` などです。
- 割り当てを行う `bpf_obj_new_impl` とその仲間、cast の `bpf_cast_to_kern_ctx` と `bpf_rdonly_cast`、verifier が inline 展開または拒否する呼び出しには付けられません。
- `bpf_get_stack`、`bpf_get_stackid`、`bpf_get_task_stack`、`bpf_get_branch_snapshot`、`bpf_get_func_ip`、`bpf_read_branch_records` には付けられません。これらは native code の address や branch record を読み、挿入した code がその内容を変える可能性があります。
- `bpf_perf_event_read`、`bpf_perf_event_read_value`、`bpf_perf_prog_read_value` には付けられません。これらの counter は挿入した code も数えます。
- map の helper と `bpf_tail_call` には付けられません。これらは `ops` と `tail_calls` で観測します。
- 表にない pointer の結果を返す helper には付けられません。`bpf_get_local_storage`、`bpf_inode_storage_get`、`bpf_sock_from_file` です。helper の pointer の種類は、kernel での test があるものだけを有効にしています。

名前の誤りは次のように扱います。

- hook を付けられない名前は、`Calls name "NAME" cannot be hooked: REASON` として拒否します。
- 空の名前と、2 回書いた名前は、設定のエラーになります。
- そのロードの helper でも kernel 関数でもない名前には site がなく、hooks file の `skipped_calls` に載ります。詳細は [呼び出しを一覧して既製の rule でロードする](inject-run-guide.md#呼び出しを一覧して既製の-rule-でロードする) を参照してください。
- プログラムが呼んでいない名前は、hook を追加しません。

[lookups file](../en/inject-run.md#lookups-file) の `callees` には、プログラムの呼び出し先がすべて載ります。
hook を付けられない呼び出し先には `reason` が付きます。

### hook が付かない呼び出しを確かめる

hook を付けられない呼び出しの site は、そのまま動き、理由とともに `skipped` に載ります。
プログラムのほかの呼び出しの site は hook を保ちます。
次の site の理由は `call:` で始まります。

- 別の呼び出しの直前または直後にある呼び出しです。
- 関数の最初の命令である呼び出しです。
- 名前を特定できない kernel 関数の呼び出しです。
- hook の slot が関数の stack の床の下に収まらない呼び出しです。
- hook を加えるとプログラムが kernel の上限である 256 関数を超える呼び出しです。

context を得られない関数にある呼び出しと、stack の床を得られない関数にある呼び出しも skip します。
これらの site の理由は map の呼び出しの site と同じ文面で、`call:` は付きません。

上限に当たったときは、次の順で hook を外します。

- 書き換えが kernel の call chain の stack 上限を超えるときは、どの rule でも、最初にすべての call hook を外します。
- 256 関数の上限では、プログラムが収まるまで、call hook を呼び出し先 1 つずつ外します。外す順序は [拒否された書き換えを site を減らして再試行する](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) にある順序の末尾からです。
- call hook がなくなってもプログラムが大きすぎるとき、`auto` は map の site を同じように skip し、理由は `the program would have N functions, more than the kernel's 256` になります。`auto` のない rule は拒否されます。

そのほかに、次の場合があります。

- hook の名前が 127 byte を超える呼び出し先は、`hook name "H" is longer than 127 bytes` として skip します。
- kernel が hook を拒否する呼び出しは、`load:` で始まる理由とともに [再試行](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) で外れます。kernel 6.10 から 6.14 での `bpf_preempt_disable` の区間の中の呼び出しがその例です。
- spin lock を取るプログラムでも call hook は残ります。lock を保持している間に kernel が受け付けるのは `bpf_spin_unlock` と少数の kfunc だけであり、どれも hook を付けられないので、hook の付いた呼び出しが lock の区間に入ることはありません。
- 呼び出しの site もほかの hook も残らないときは、変換が `no call site is instrumented (N skipped)` で失敗します。

kernel は、ロードの時点で、呼び出し先への呼び出しを自分でプログラムに加えることがあります。
その呼び出しには hook を付けられません。
該当するのは、packet data を直接書き込む可能性のある tc プログラムでの `bpf_skb_pull_data` です。

- injection の行に `; call "bpf_skb_pull_data" (not hookable, added by the kernel at load: ...)` が付き、hooks file の [`kernel_added_calls`](../en/inject-run.md#hooks-file) に載ります。
- プログラム自身が書いた `bpf_skb_pull_data` の呼び出しには、hook が付きます。
- ほかに hook を付けるものが残らないときは、ロードを拒否し、`kernel_added_calls` は書きません。拒否の診断 `no call site is instrumented` に、加えられた呼び出しの名前が出ます。

kfunc の名前、site の label、引数の型を得るために、`inject-run` は動作中の kernel の BTF を 1 回読みます。
読むのは、rule があるとき、または `--lookups-json` を付けたときです。
conntrack のように module にある kernel 関数は、プログラムが fd array で渡す module の BTF から名前を得ます。

| 診断 | 意味 |
|---|---|
| `kernel BTF unavailable: kernel-function calls are not hooked: ERR` | kernel の BTF を読めません。kernel 関数の呼び出しは、名前を特定できないものとして skip します |
| `module BTF at fd_array offset N unavailable: its kernel-function calls are not hooked: ERR` | module の BTF を読めません。その module の kernel 関数の呼び出しは、名前を特定できないものとして skip します |
| `module BTF at fd_array offset N has no name: its kernel-function calls are reported as not reviewed: ERR` | module の名前だけを読めません。呼び出しには hook が付き、[`not_reviewed`](../en/inject-run.md#hooks-file) に載ります |

### `ret` と `arg` の読み方を確かめる

capture では、`ret` と `arg` を `--arg-filter`、`--arg-echo`、`--record` で使えます。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_bpf_fib_lookup --arg-filter 'ret!=0' -w fib.pcapng
bpf-ninja -p "$PROG_ID" --func ninja_bpf_fib_lookup --arg-filter 'arg->ifindex=4' --arg-echo
bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_ct_lookup --arg-filter 'ret=null' -w miss.pcapng
```

整数の `ret` は次のように扱います。

- kernel 関数の整数の結果が 8 byte より狭いとき、結果は `ret` の下位の byte だけに入り、それより上の byte は結果の一部ではありません。hooks file はその幅を `ret_size` に示し、capture はその byte だけを記録します。
- filter はその byte だけを比較し、結果が符号付きなら符号拡張します。失敗した `int` の結果は `--arg-filter 'ret==-22'` で選べます。符号なしの結果には、その幅の符号なしの数値を書きます。
- 8 byte の結果は符号なしで比較します。helper の結果と、`long` を返す kernel 関数の結果がこれに当たります。そのため `ret<=-1` はすべての呼び出しに一致します。
- capture は、狭い符号付きの結果を `ret=-22` のように符号付きの 10 進数で書きます。8 byte の結果も `ret=-1` のように符号付き 64 bit の 10 進数で書きますが、filter は符号なしで比較します。

pointer の `ret` は次のように扱います。

- pointer の `ret` は `null` と比較できます。型のある `ret` は `ret->FIELD` でも比較できます。
- pointer の address は記録しません。`--record entry` は `ret` を省きます。`--record filter` は `ret=null` または `ret!=null` と、条件に書いた field を書きます。

`arg` は次のように扱います。

- 型のある `arg` の member は `arg->member` で選びます。
- `arg` に型を付けられないときと、`ret` が pointer であるすべての hook では、`arg` は `const void *` になります。
- この `arg` の大きさは、すべての byte が単純な data であるときに decl tag `bpf-ninja:arg_size=N` に入り、capture は `arg->bytes[i]` で byte ごとに読みます。`arg` の型が `struct bpf_sock_tuple` になる socket の lookup では、この tag が付きません。
- `arg:untrusted` のない kernel と、`static_untrusted` を指定した rule では、そのような hook は static になり、型付きの prototype を保ちます。
- conntrack の lookup では、`struct bpf_ct_opts` の `error` が byte 4 から 7 にある little-endian の `s32` です。`--arg-filter 'arg->bytes[4]==254'` は、`error` に -2 を設定した lookup を選びます。-2 は `-ENOENT` で、その最下位 byte が 0xfe です。
- `--record entry` は、`site`、10 進数の `ret`、`arg` の member を書きます。たとえば `site=560 ret=0 arg->family=2 ... arg->ifindex=4` です。大きさの分かる `const void *arg` は `arg=0200...` のように 16 進数で書き、大きさの tag がない `arg` は省きます。
- `--record filter` も、整数の `ret` を 10 進数で書きます。

表に行のある呼び出し先でも、`arg` を渡せないことがあります。

- 1 つのプログラムの中で `arg` の大きさが複数あるとき、大きさが呼び出しの basic block で設定した定数でないとき、大きさが 1 から 512 の範囲にないときが該当します。
- その呼び出し先は skip されません。すべての site が、行のない呼び出し先と同じ hook に切り替わります。hook の名前は変わらず、形は結果に応じて `(ctx, u32 site, u64 ret)` または `(ctx, u32 site, const void *ret)` です。
- hooks file には、その hook の `arg_reg`、`arg_type`、`arg_size` が載らず、`arg_reason` に理由が載ります。たとえば `bpf_xdp_load_bytes is called with more than one argument size in this program (14 and 20)` です。stderr にも、プログラムと hook ごとに 1 回、同じ理由が出ます。

## XDP の受信 metadata を読む

`bpf_xdp_metadata_rx_timestamp`、`bpf_xdp_metadata_rx_hash`、`bpf_xdp_metadata_rx_vlan_tag` は、status を返し、値を pointer 経由で書き込みます。
そのため hook の形は `(ctx, u32 site, const T *arg, u64 ret)` になります。
`ret` は `int` の status です。
`arg` は呼び出し後の値の buffer で、kernel の prototype に従って型が付きます。

| kernel 関数 | `arg` の register | `arg` の型 | 内容 |
|---|---|---|---|
| `bpf_xdp_metadata_rx_timestamp` | R2 | `u64` | timestamp です |
| `bpf_xdp_metadata_rx_hash` | R2 | `u32` | hash です |
| `bpf_xdp_metadata_rx_vlan_tag` | R3 | `u16` | host byte order の VLAN tag control information です。下位 12 bit が VLAN ID です |

capture は、`--arg-filter`、`--arg-echo`、`--record` でこの値を `arg[0]` として読みます。
たとえば `--arg-filter 'ret==0' --arg-echo 'arg[0]'` と書きます。
hash の `rss_type` と VLAN の protocol は取得しません。

`--arg-filter` は 16 bit すべてを比較し、mask を持ちません。
`arg[0]==100` が VLAN 100 に一致するのは、priority が 0 で DEI が 0 のときだけです。
priority が 3 なら、TCI は 0x6064、10 進数で 24676 になります。
priority を問わずに VLAN ID を選ぶには、TCI を表示して ID の部分を取り出します。

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_metadata_rx_vlan_tag --arg-filter 'ret==0' --arg-echo 'arg[0]' 2>&1 |
  awk 'match($0, /arg\[0\]=[0-9]+/) { tci = substr($0, RSTART + 7, RLENGTH - 7); if (tci % 4096 == 100) print }'
```

- これらの kernel 関数が buffer に書き込むのは、0 を返したときだけです。呼び出しが失敗して `ret` が 0 でないとき、`arg[0]` にあるのは呼び出し前にプログラムの buffer にあった値であり、kernel から得た値ではありません。`ret==0` の条件と一緒に読んでください。
- プログラムは、device に bind してロードする必要があります。これらの kernel 関数は、`prog_ifindex` と `BPF_F_XDP_DEV_BOUND_ONLY` の指定を要求します。試行ロードも同じ device に bind します。
- hardware offload 用にロードしたプログラムには hook が付きません。`prog_ifindex` を指定し、この flag を付けないロードがこれに当たります。
- 値の buffer がプログラム自身の stack にないとき、`arg` は型のない `const void *` になり、`arg->bytes[N]` で読みます。

## pointer の結果の先にある field を読む

呼び出し先が返す pointer の型が分かるとき、hook の decl tag `bpf-ninja:ret_type=NAME` と hooks file の `ret_type` に、その先にある kernel の構造体または共用体の名前が入ります。
`bpf_xdp_ct_lookup` では `nf_conn` です。
その hook での capture は、`ret->FIELD` で pointer の先の field を読めます。

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --list-params --members
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --arg-filter 'ret->status==14' --record filter -w ct.pcapng
```

- lookup が見つからなかった場合のように `ret` が NULL のとき、member の条件は不成立になります。
- `ret_type` がないとき、`ret` は NULL との比較にだけ使えます。
- 結果だけを受け取る call hook は引数を受け取りません。引数を取得できるのは、表に行のある呼び出し先だけです。

型が付く呼び出し先と、この読み取りの規則は [呼び出しフックが返すポインターの先を読む](arg-member-filter.md#呼び出しフックが返すポインターの先を読む) にあります。

## helper の呼び出しを例で観測する

[例で一通りの流れを確かめる](inject-run-guide.md#例で一通りの流れを確かめる) の `prog.c` は、map の helper 以外の helper も kernel 関数も呼びません。
そのため、その一覧には `callees` がなく、既製の rule には `calls` がありません。
helper を呼ぶプログラムでも、手順は同じ 3 つです。

次の一覧は、test 用のプログラム `xdp_ingress` に対する結果です。
このプログラムは `sessions` を lookup し、時計を 2 回読み、NUMA node を読み、spin lock を取ります。
line info がないので、label には命令の slot が入ります。

```json
"callees": [
  {"name": "bpf_ktime_get_ns", "kind": "helper", "ret": "scalar", "typed": false, "sites": [8, 12]},
  {"name": "bpf_get_numa_node_id", "kind": "helper", "ret": "scalar", "typed": false, "sites": [10]},
  {"name": "bpf_spin_lock", "kind": "helper", "ret": "void", "typed": false, "sites": [14],
   "reason": "takes or releases a lock or a critical section"}
],
"call_sites": [
  {"kind": "call", "pc": 8, "call": "bpf_ktime_get_ns", "func": "xdp_ingress", "label": "bpf_ktime_get_ns@xdp_ingress+8", "ctx_source": "entry"},
  ...
],
"rule": {"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "entry": true,
  "calls": ["bpf_ktime_get_ns", "bpf_get_numa_node_id"], "ops": ["lookup:any"], "hook_prefix": "ninja"}
```

- 既製の rule は、`reason` のない 2 つの呼び出し先を挙げます。spin lock には hook が付きません。
- この rule でロードすると、挙げた呼び出し先ごとに 1 つの hook が付き、呼び出しのたびに直後で動きます。`ninja_bpf_ktime_get_ns(ctx, u32 site, u64 ret)` は、時計の値を `ret` で受け取ります。`site` は呼び出しの `pc` です。
- この hook での capture は、map の hook と同じように行えます。`--site` を使うと、1 つの呼び出しだけで取れます。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_bpf_ktime_get_ns --arg-echo -c 5 'site' 'ret'
bpf-ninja -p "$PROG_ID" --hooks-json hooks.json --site 'bpf_ktime_get_ns@xdp_ingress+12' -w clock.pcap
```

## hook で packet を取る

hook は、プログラムの `ctx` を第 1 引数に取ります。
そのため bpf-ninja の capture は、プログラムのほかの関数と同じように hook に attach でき、hook が呼ばれるたびにその packet を pcap に書きます。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_sessions -w sessions.pcap
bpf-ninja -p "$PROG_ID" --func ninja_sessions --list-params --members
bpf-ninja -p "$PROG_ID" --func ninja_sessions --arg-filter 'value->action==2' -w action2.pcap
```

- capture が packet を受け取るのは、プログラムが hook を呼んだときだけです。何が取れるかは rule で決まります。
- `--list-params` は hook の整数引数と pointer 引数を一覧にし、`--members` は member と scalar の参照先の式を表示します。
- `--arg-filter` では、key と value の member を選べます。hook が持っていれば `site` と `status` も選べます。call hook では `arg` と `ret` を選べ、型のある pointer の結果ではその先の field も選べます。
- `status.ret` と `status.flags` は、`status` の半分ずつを選びます。`status` と書くと `(u32)ret | flags << 32` の全体を比較するため、`status=0` は `BPF_EXIST` 付きの push のような flag 付きの成功には一致しません。詳細は [ヘルパーの結果で選ぶ](arg-member-filter.md#ヘルパーの結果で選ぶ) を参照してください。
- `--mode exit` を付けると、capture は hook から戻るときに動きます。記録される戻り値は hook のもので常に 0 であり、プログラムの action ではありません。記録を行う capture は、各コメントの先頭にこれを `return=0x00000000` と書きます。
- cgroup_skb と netfilter のプログラムでは packet が network header から始まるため、`--func` の record には Ethernet header がありません。

[例で一通りの流れを確かめる](inject-run-guide.md#例で一通りの流れを確かめる) でロードしたプログラムでは、次のようになります。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_recent_push -v -c 3 -w push.pcap
```

```
attach target: prog id=2 func="ninja_recent_push"
capturing (prog "ninja_recent_push" id=2, mode=entry, sharded, 2 shards via ringbuf.Reader)...

3 packets captured
```

- この例の rule は `peek` なので、`ninja_seen_peek` で取れるのは、bloom filter がまだ見ていない長さの packet だけです。4 つの長さがすべて入った後は何も取れません。すべての peek を取るには `peek:any` を使います。
- `--arg-filter site=24` は pc 24 の push を残し、`--arg-filter status.ret==0` は成功した呼び出しを残します。
- この loader の packet は 0 で埋められているため、`tcpdump` は切り詰められた frame として表示します。

### site を 1 つ選んで取る

`--site LABEL|PC --hooks-json hooks.json` は、1 つの site から呼ばれたときの packet だけを取ります。

```sh
bpf-ninja -p "$PROG_ID" --hooks-json hooks.json --site 'bpf_fib_lookup@xdp_fwd_main:41#2' -w fib.pcap
```

使い方と制約は [inject した hook の 1 か所で取る](cli/capture.md#inject-した-hook-の-1-か所で取る---site) にあります。
`--site` が拒否したときの診断は次のとおりです。

| 診断 | 原因 |
|---|---|
| `--site: FILE has no program with prog_id N` | hooks file に `-p` のプログラムがありません |
| `--site: FILE lists prog_id N with tag X but the loaded program has tag Y; the file is from another load` | hooks file の `tag` がロード済みのプログラムの tag と違います。file は別のロードのものです |
| `--site: no site "L" in program N` | その label または `pc` の site がプログラムにありません |
| `--site: "L" names N sites; give one of L#1 L#2 ...` | suffix のない label が複数の site を指しています。引数の filter は AND でつながり、`site==A \|\| site==B` を表せません |
| `--site: "L" names one site; give L#N` | suffix のない label が、hook の付いた 1 つの site だけを指しています。[一覧から site を選ぶ](inject-run-guide.md#一覧から-site-を選ぶ) の rule での `bpf_fib_lookup@xdp_fwd_main:41` がその例です |
| `--site: hook "H" is a KIND hook, which has no site parameter; capture it with --func H` | hook に `site` 引数がありません。hooks file にその hook の `site_param` がない場合です |
| `--site: FILE is a version N hooks file, written by an older build without site_param; write it again with this build's inject-run --hooks-json` | hooks file の version が 2 か 1 であるか、`version` がなく 0 として読まれました |
| `--site: FILE: unsupported version N` | hooks file の version が対応しているものより新しいです |

hooks file の形式は [Hooks file](../en/inject-run.md#hooks-file) を参照してください。

### key と value で絞り込む

value が `struct pol { __u32 action; __u16 port; }` である hash map を例にします。
生成された型付きの hook の引数を調べてから、value で絞り込みます。

```sh
bpf-ninja -p "$PROG_ID" --func ninja_policies --list-params --members
bpf-ninja -p "$PROG_ID" --func ninja_policies \
  --arg-filter 'value->action==2' -c 3 -w action2.pcap
```

[test fixture](../../scripts/test/argmember/) は、このような map を `inject-run` の下でロードし、`BPF_PROG_TEST_RUN` で port 443、80、22 宛ての TCP packet を送ります。
port 443 と 80 には action が 2 と 1 の entry があり、port 22 は見つかりません。
kernel 7.0.13 では、引数の一覧に次の行が含まれます。

```text
  value: const struct pol * (arg index 3)
    value->action  __u32  off 0  size 4  unsigned  filterable
    value->port  __u16  off 4  size 2  unsigned  filterable
```

capture は `3 packets captured` を報告し、tcpdump の 3 行はすべて宛先 port が 443 です。
最初の行は次のとおりです。

```text
20:31:00.340572 IP 10.0.0.1.40000 > 10.0.0.2.443: Flags [S], seq 0:10, win 0, length 10
```

- `value->action!=2` は port 80 を選びます。
- `value->port==be16(443)` は port 443 を選びます。`port` には network byte order の byte 列が入っているためです。記録された `value->port` は、格納された byte 列を host byte order の整数として表示し、`be16` の literal の形にはなりません。
- set も使えます。`--set 'ports=/sys/fs/bpf/ports,key(dport=arg:key->dport)' --arg-filter '@ports'` のように書きます。
- 比較、set の対応付け、読み取りの失敗については [ポインター引数のメンバーを調べて絞り込む](arg-member-filter.md) を参照してください。

scalar への pointer を取る hook では、添字 0 で値を読みます。

- bloom filter と queue の hook は scalar への pointer を取ります。`ninja_seen_peek` や `ninja_recent_push` では `--arg-filter 'value[0]==64'` を使います。
- すべての長さが bloom filter に入った後も値の検査を続けるには、`peek:any` を使います。
- 例の loader は、queue に大きさ 0 の BTF の key を与えています。これにより、queue の value の型 `__u64` が map の作成後も残ります。
- この key がないと、loader は BTF なしで queue の作成をやり直します。そのとき hook は value を型のない byte 列として表し、`[0]` を使えません。

lookup の miss を取るには、hook の形に注意します。

- 型付きの lookup hook は、hit のときだけ呼ばれます。`_miss` の hook には `value` 引数がありません。
- `--arg-filter 'value==null'` で miss を取るには、`lookup:any` を指定した dispatch hook を使います。この hook の `const void *value` は NULL になることがあります。
- `value!=null` は、value を参照せずに hit を選びます。
- global な hook の `arg:untrusted` の pointer を拒否する kernel では、`inject-run` がその hook を自動で static にします。test matrix の中では 6.1、6.6、6.12、6.15 がこれに当たります。`"static_untrusted": true` を書くと、常に static になります。

### 判断材料を packet と一緒に記録する

`inject-run` が生成した hook での capture は、その呼び出しを決めた値を、各 packet の pcapng コメントに書きます。
書く内容は `--record` で選びます。
値の選び方、記録の規則、コメントの書式は [判断材料を packet と一緒に記録する](cli/capture.md#判断材料を-packet-と一緒に記録する---record) にあります。

次は、[record fixture](../../internal/program/record_kernel_test.go) での例です。
この fixture のプログラムは、`pols` を lookup して update し、読み取り専用の map `ro` を lookup します。
`ro` の hook は static です。
出力は kernel 7.0.13 のものです。

```sh
bpf-ninja -p "$PROG_ID" --func rec_pols --arg-filter 'value->pol_rc>=3' \
  --arg-filter 'key->policy_index<=9' -c 2 -w filter.pcapng
bpf-ninja -p "$PROG_ID" --func rec_pols --func rec_pols_update --func rec_ro \
  --record entry -c 10 -w entry.pcapng
tshark -r entry.pcapng -T fields -e frame.interface_name -e frame.comment
```

```text
rec_pols	site=13 key->policy_index=1 value->pol_rc=2 value->port=1001 value->pad=0
rec_pols_update	site=30 status=0x0000000200000000 key->policy_index=1 value->pol_rc=10 value->port=0 value->pad=0
rec_ro	site=35 key[0]=1 value[0]=7
...
rec_pols_update	site=30 status=0x00000002fffffffe key->policy_index=5 value->pol_rc=50 value->port=0 value->pad=0
```

- `filter.pcapng` のコメントは `value->pol_rc=3 key->policy_index=2` と `value->pol_rc=4 key->policy_index=3` です。
- 値で packet を選ぶには、`-Y 'frame.comment matches "value->pol_rc=3( |$)"'` を使います。`contains` では `value->pol_rc=30` にも一致します。
- `filter` は、条件が検査した値を記録します。`entry` は hook で field を読むため、filter が検査していない field は、並行して変わる map の entry と食い違うことがあります。
- `entry` は map の value 全体を file に書きます。value に host の外へ出したくない data があるときは、`filter` を使うか、`--record-max` を小さくしてください。

### static な hook での読み取りを確かめる

static な XDP、tc、cgroup_skb、netfilter の hook では、kernel が context の直接の読み取りを拒否することがあります。
そのとき capture は、`bpf_probe_read_kernel` で context を読みます。

- これは代替の経路です。直接の読み取りを受け付ける static 関数では、直接の読み取りを続けます。
- capture は先に、対象の static 関数へのすべての呼び出しが、第 1 引数にプログラムの context を渡していることを確かめます。この検査が拒否する条件は [ポインター引数のメンバーを調べて絞り込む](arg-member-filter.md) にあります。
- `inject-run` が生成し、`bpf-ninja:hook` の tag が付いた hook では、この検査を繰り返しません。第 1 引数は、保存済みのプログラムの context です。
- この経路の tc、cgroup_skb、netfilter の hook では、packet の線形の先頭部分だけを取ります。
- この経路の tc の hook では、`--tc-vlan-reinsert` を付けた filter を拒否します。cgroup_skb と netfilter の packet には Ethernet header がないため、この flag は効果を持ちません。
- この経路での exit の capture と gated capture は、action を `bpf_get_func_ret` で得ます。kernel が hook の BTF の prototype を捨てているためです。この helper は upstream の Linux 5.17 以降にあります。

### reload 後のプログラムを追う

capture の実行中に loader がプログラムをロードし直すと、`inject-run` はそのロードを最大 1 秒止め、その間に capture が新しいプログラムへ attach します。
follower を付けるのは、別の capture やツールがそのプログラムをまだ観測していないときだけです。
`--site` を付けた capture は、reload 後のプログラムを追いません。
追跡の条件、gap の報告、`--no-follow` は [reload 後のプログラムを追う](cli/capture.md#reload-後のプログラムを追う) を参照してください。
