# プログラムの入口と helper、kernel 関数の呼び出しを観測する

`inject-run` のルールに `entry`、`tail_calls`、`calls` を書くと、map の呼び出し以外の場所にも hook を置けます。
置いた hook には bpf-ninja の capture を付けられ、hook の引数でパケットを選べます。capture の手順は [生成したフックでパケットを取得する](inject-hook-capture.md) にあります。
このページでできることは次のとおりです。

| 目的 | 節 |
|---|---|
| tail call で入った実行も含めて、プログラムの入口を観測する | [プログラムの入口と失敗した tail call を観測する](#プログラムの入口と失敗した-tail-call-を観測する) |
| route lookup の結果や時計の値など、helper と kernel 関数の結果を見る | [helper と kernel 関数の呼び出しを観測する](#helper-と-kernel-関数の呼び出しを観測する) |
| XDP の受信 metadata の値を読む | [XDP の受信 metadata を読む](#xdp-の受信-metadata-を読む) |
| conntrack の entry など、返された pointer の先を読む | [pointer の結果の先にある field を読む](#pointer-の結果の先にある-field-を読む) |
| hook に届いた packet を保存し、hook の引数で絞り込む | [生成したフックでパケットを取得する](inject-hook-capture.md) |

ルールファイルの基本と、hook 付きでロードする手順は [inject-run でロード時に hook を追加する](inject-run-guide.md) を参照してください。
例にある `$PROG_ID` は、`inject-run --hooks-json` が書いたファイルの `prog_id` です。

## プログラムの入口と失敗した tail call を観測する

プログラムに付けた fentry は、そのプログラムに `bpf_tail_call` で入った実行では動きません。
入口の hook を使うと、その実行も観測できます。

```json
[{"program": "next_stage", "entry": true, "hook": "obs"}]
```

- `"entry": true` は `HOOK_entry(ctx)` を追加します。この hook は、tail call で入った場合も含め、すべての実行の先頭で動きます。
- `"tail_calls": true` は `HOOK_tail_call(ctx, u32 site, u32 index)` を追加します。この hook は、プログラムのどこかで `bpf_tail_call` が失敗した後に動きます。
- 成功した tail call は戻ってこないので、hook を呼びません。
- `tail_calls` を指定するプログラムは `bpf_tail_call` を呼んでいる必要があります。
- どちらのキーも lookup のルールと一緒に書くことも、単独で書くこともできます。
- `bpf_tail_call` を呼ぶプログラムは、BPF JIT が有効なときだけ hook 付きでロードできます。

## helper と kernel 関数の呼び出しを観測する

```json
[{"program": "xdp_ingress", "calls": ["bpf_fib_lookup", "bpf_ktime_get_ns", "bpf_xdp_ct_lookup"],
  "hook": "obs"}]
```

`calls` には呼び出しを観測したい helper とカーネル関数の名前を書きます。
カーネル関数は kfunc とも呼びます。
`calls` に書いた名前のうちプログラムが実際に呼ぶものには、名前ごとに 1 つの hook `HOOK_<name>` が付き、呼び出しのたびにその直後で動きます。
hook は呼び出しの結果を `ret` として受け取ります。
メモリ引数を持つ呼び出し先では、呼び出し後のその引数も `arg` として受け取ります。

| 呼び出し先 | hook の引数 | `arg` | `ret` |
|---|---|---|---|
| `bpf_ktime_get_ns`、`bpf_jiffies64`、`bpf_get_prandom_u32`、`bpf_get_smp_processor_id`、`bpf_get_hash_recalc`、tc の `bpf_get_socket_cookie`、XDP の `bpf_xdp_get_buff_len` | `(ctx, u32 site, u64 ret)` | ありません | 値です |
| tc の `bpf_skb_load_bytes`、XDP の `bpf_xdp_load_bytes` | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | 呼び出し後の宛先 buffer です。R3 が指し、大きさは R4 にある定数 N です | 結果の code です |
| `bpf_sk_lookup_tcp`、`bpf_sk_lookup_udp`、`bpf_skc_lookup_tcp` | `(ctx, u32 site, const void *arg, const void *ret)` | R2 が指す tuple です。lookup はこれを読むだけです | socket の pointer です。型は `struct sock` で、`bpf_skc_lookup_tcp` では `struct sock_common` です |
| `bpf_probe_read_kernel` | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | 呼び出し後の宛先 buffer です。R1 が指し、大きさは R2 にある定数 N です | 結果の code です |
| `bpf_fib_lookup` | `(ctx, u32 site, const struct bpf_fib_lookup *arg, u64 ret)` | R2 が指す lookup の parameter です。lookup が値を埋めた後の内容です | lookup の結果の code です |
| `bpf_xdp_ct_lookup`、`bpf_skb_ct_lookup` | `(ctx, u32 site, const void *arg, const void *ret)` | R4 が指す option です。lookup が設定した error を含み、型のない `arg_size` byte として渡ります | connection の pointer です。型は `struct nf_conn` です |
| 結果が整数であるほかの helper。たとえば `bpf_get_numa_node_id` や `bpf_redirect` です | `(ctx, u32 site, u64 ret)` | ありません | 値です |
| `bpf_sk_fullsock`、`bpf_tcp_sock`、`bpf_ringbuf_reserve`、`bpf_this_cpu_ptr`、`bpf_kptr_xchg`、`bpf_get_listener_sock`、`bpf_skc_to_*` の cast、`bpf_sk_storage_get`、`bpf_cgrp_storage_get`、`bpf_task_storage_get`、`bpf_per_cpu_ptr`、`bpf_dynptr_data`、`bpf_get_current_task_btf`、`bpf_task_pt_regs` | `(ctx, u32 site, const void *ret)` | ありません | pointer です。socket 系と BTF ID 系のものには型が付きます。`bpf_task_storage_get` を tc で使えるのは kernel 6.18 以降です |
| 結果が整数または enum であるほかの kernel 関数。たとえば `bpf_dynptr_from_xdp` です | `(ctx, u32 site, u64 ret)` | ありません | 値です。8 byte より狭い結果は下位の byte だけを埋めます |
| 結果が pointer であるほかの kernel 関数。`void *` も含み、たとえば `bpf_dynptr_slice` や `bpf_task_from_pid` です | `(ctx, u32 site, const void *ret)` | ありません | pointer です。prototype が構造体または共用体への pointer を返すときは型が付きます |

`calls` は単独でも、`map`、`auto`、`entry`、`tail_calls` と一緒でも使えます。
`dispatch` とは併用できません。
`ops`、`maps`、`func`、`line`、`all_matches`、`site_pcs`、`copy_read_only` は map の呼び出しを選ぶキーであり、`calls` には作用しません。

`calls` という語はほかの場所では別の意味で使われます。
[lookups ファイル](inject-reference.md#lookups-file-を読む) の `calls` は map helper の呼び出しの一覧です。
[`--list-maps`](inject-reference.md#ロード済みのプログラムの-map-の一覧を読む) の `calls` は、ある関数が呼ぶ BPF 関数の一覧です。

### 指定できる名前を確かめる

表にある呼び出し先のほか、`calls` にはすべての helper と、カーネル関数をカーネル上の名前で書けます。
カーネル関数は動作中のカーネルのものと、プログラムが fd array で BTF を渡した module のものが対象です。
ただし、次の呼び出し先には hook を付けられません。

| hook を付けられない呼び出し先 | 例や理由 |
|---|---|
| callback を実行または登録するもの | カーネル関数では、関数 prototype への pointer を引数に持つものがこれに当たります。 |
| lock や critical section の取得・解放、戻らない関数、void 関数 | lock または critical section を取得・解放するもの、戻ってこないもの、何も返さないものです。 |
| iterator のカーネル関数 | `bpf_iter_*_new`、`_next`、`_destroy` です。 |
| lock を保持したまま実行できるカーネル関数 | verifier が lock 保持中の実行を許す `bpf_list_*`、`bpf_rbtree_*` などです。 |
| 割り当て・cast・inline 展開または拒否される呼び出し | `bpf_obj_new_impl` などの割り当て用カーネル関数、cast の `bpf_cast_to_kern_ctx` と `bpf_rdonly_cast`、verifier が inline 展開または拒否する呼び出しです。 |
| stack や branch の情報を読む呼び出し | `bpf_get_stack`、`bpf_get_stackid`、`bpf_get_task_stack`、`bpf_get_branch_snapshot`、`bpf_get_func_ip`、`bpf_read_branch_records` です。native code の address や branch record を読むため、挿入した code が内容を変える可能性があります。 |
| perf event の counter を読む呼び出し | `bpf_perf_event_read`、`bpf_perf_event_read_value`、`bpf_perf_prog_read_value` です。counter が挿入した code も数えてしまいます。 |
| map の helper と `bpf_tail_call` | これらは `ops` と `tail_calls` で観測します。 |
| 表にない pointer の結果を返す helper | `bpf_get_local_storage`、`bpf_inode_storage_get`、`bpf_sock_from_file` です。helper が返す pointer の種類は、カーネルでのテストがあるものだけを有効にしています。 |

名前の誤りや未解決の名前は次のように扱います。

- hook を付けられない名前は `Calls name "NAME" cannot be hooked: REASON` として拒否します。
- 空の名前と 2 回書いた名前は設定のエラーになります。
- そのロードの helper でもカーネル関数でもない名前には site がなく、hooks ファイルの `skipped_calls` に載ります。詳細は [呼び出しを一覧して既製の rule でロードする](inject-run-guide.md#呼び出しを一覧して既製の-rule-でロードする) を参照してください。
- プログラムが呼んでいない名前は hook を追加しません。

[lookups ファイル](inject-reference.md#lookups-file-を読む) の `callees` には、プログラムの呼び出し先がすべて載ります。
hook を付けられない呼び出し先には `reason` が付きます。

### hook が付かない呼び出しを確かめる

hook を付けられない呼び出しの site は、そのまま動き、理由とともに hooks ファイルの `skipped` に載ります。
プログラムのほかの呼び出しの site は hook を保ちます。
次の site では、理由が `call:` で始まります。

- 別の呼び出しの直前または直後にある呼び出し
- 関数の最初の命令である呼び出し
- 名前を特定できないカーネル関数の呼び出し
- hook の slot が関数のスタック下限の下に収まらない呼び出し
- hook を加えるとプログラムがカーネルの上限である 256 関数を超える呼び出し

context を得られない関数にある呼び出しと、スタック下限を得られない関数にある呼び出しも skip します。
これらの site では、理由は map 呼び出しの site と同じ文面になり、`call:` は付きません。

上限に当たったときは決まった順で hook を外します。
書き換えがカーネルの call chain の stack 上限を超えるときは、どのルールでも最初にすべての call hook を外します。
256 関数の上限では、プログラムが収まるまで [拒否された書き換えを site を減らして再試行する](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) にある順序の末尾から、呼び出し先ごとに 1 つずつ call hook を外します。
call hook がなくなってもプログラムが大きすぎるとき、`auto` は map の site を同じように skip し、理由は `the program would have N functions, more than the kernel's 256` になります。`auto` のないルールは拒否されます。

そのほかに、次の場合にも skip や失敗が起きます。

| 場合 | 動作と理由 |
|---|---|
| hook の名前が 127 byte を超える呼び出し先 | `hook name "H" is longer than 127 bytes` として skip します。 |
| カーネルが hook を拒否する呼び出し | `load:` で始まる理由とともに [再試行](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) で外れます。カーネル 6.10 から 6.14 での、`bpf_preempt_disable` 区間内の呼び出しがその例です。 |
| spin lock を取るプログラム | call hook は残ります。lock を保持している間にカーネルが受け付けるのは `bpf_spin_unlock` と少数の kfunc だけであり、どれも hook を付けられないため、hook の付いた呼び出しが lock の区間に入ることはありません。 |
| 呼び出しの site もほかの hook も残らないとき | 変換が `no call site is instrumented (N skipped)` で失敗します。 |

カーネルはロード時に、呼び出し先への呼び出しをプログラムへ自ら加えることがあります。
該当するのはパケットデータを直接書き込む可能性のある tc プログラムでの `bpf_skb_pull_data` であり、この呼び出しには hook を付けられません。
その場合、stderr の injection 行に `; call "bpf_skb_pull_data" (not hookable, added by the kernel at load: ...)` が付き、hooks ファイルの [`kernel_added_calls`](inject-reference.md#hooks-file-を読む) に載ります。
プログラム自身が書いた `bpf_skb_pull_data` の呼び出しには hook が付きます。
ほかに hook を付けるものが残らないときはロードを拒否して `kernel_added_calls` は書かず、拒否の診断 `no call site is instrumented` に加えられた呼び出しの名前を出します。

kfunc の名前、site の label、引数の型を得るために、`inject-run` は動作中のカーネルの BTF を 1 回読みます。
読むのはルールがあるとき、または `--lookups-json` を付けたときです。
conntrack のように module にあるカーネル関数は、プログラムが fd array で渡す module の BTF から名前を得ます。

| 診断 | 意味 |
|---|---|
| `kernel BTF unavailable: kernel-function calls are not hooked: ERR` | カーネルの BTF を読めません。カーネル関数の呼び出しは、名前を特定できないものとして skip します |
| `module BTF at fd_array offset N unavailable: its kernel-function calls are not hooked: ERR` | module の BTF を読めません。その module のカーネル関数の呼び出しは、名前を特定できないものとして skip します |
| `module BTF at fd_array offset N has no name: its kernel-function calls are reported as not reviewed: ERR` | module の名前だけを読めません。呼び出しには hook が付き、[`not_reviewed`](inject-reference.md#hooks-file-を読む) に載ります |

### `ret` と `arg` の読み方を確かめる

capture では `ret` と `arg` を `--arg-filter`、`--arg-echo`、`--record` で使えます。
なお、`--arg-filter` では `=` と `==` は同じ意味です。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_fib_lookup --arg-filter 'ret!=0' -w fib.pcapng
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_fib_lookup --arg-filter 'arg->ifindex=4' --arg-echo
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_ct_lookup --arg-filter 'ret=null' -w miss.pcapng
```

#### 整数の `ret` とポインターの `ret`

カーネル関数が返す整数の結果が 8 byte より狭いとき、その結果は `ret` の下位の byte にだけ入り、それより上の byte は結果の一部ではありません。
hooks ファイルはその幅を `ret_size` に示し、capture はその byte だけを記録します。
filter もその byte だけを比較し、結果が符号付きであれば符号拡張します。
失敗した `int` の結果は `--arg-filter 'ret==-22'` で選べ、符号なしの結果にはその幅の符号なしの数値を書きます。

helper の場合、`--arg-filter`、`--arg-echo`、`--stat` は宣言された戻り値の符号を使います。
たとえば `bpf_fib_lookup` で `--arg-filter 'ret<0'` を指定すると、負のエラーだけを選び、正の結果コードは除きます。
hooks ファイルでは `ret_size` がなくても、符号付きの戻り値に `ret_signed` が付きます。

`bpf_ktime_get_ns` と `bpf_get_socket_cookie` の戻り値は符号なしです。
カーネル関数の 8 byte の戻り値も符号なしで比較します。
capture のコメントでは、8 byte の結果をすべて符号付きの 10 進数で表示します。符号なしでも最上位ビットが 1 なら負の数に見えます。

pointer の `ret` は `null` と比較でき、型のある `ret` は `ret->FIELD` でも比較できます。
pointer の address は記録しません。
`--record entry` は `ret` を省き、`--record filter` は `ret=null` または `ret!=null` に加えて条件に書いた field を書きます。

#### `arg` の型と記録

型のある `arg` の member は `arg->member` で選びます。
`arg` に型を付けられないときと、`ret` が pointer であるすべての hook では、`arg` は `const void *` になります。

すべての byte が単純な data であるとき、この `arg` の大きさは BTF の decl tag `bpf-ninja:arg_size=N` に入り、capture は `arg->bytes[i]` で byte ごとに読みます。
`arg` の型が `struct bpf_sock_tuple` になる socket の lookup には、この tag が付きません。
`arg:untrusted` のないカーネルと `static_untrusted` を指定したルールでは、そのような hook は static になり、型付きの prototype を保ちます。

conntrack の lookup では、`struct bpf_ct_opts` の `error` は byte 4 から 7 にある little-endian の `s32` です。
`--arg-filter 'arg->bytes[4]==254'` は `error` に -2 を設定した lookup を選びます。
-2 は `-ENOENT` であり、その最下位 byte が 0xfe です。

`--record entry` は `site`、10 進数の `ret`、`arg` の member を書きます。
たとえば `site=560 ret=0 arg->family=2 ... arg->ifindex=4` です。
大きさが分かる `const void *arg` は `arg=0200...` のように 16 進数で書き、大きさの tag がない `arg` は省きます。
`--record filter` も整数の `ret` を 10 進数で書きます。

#### `arg` を渡せない場合を確かめる

表にある呼び出し先でも、`arg` を渡せないことがあります。
1 つのプログラムの中で `arg` の大きさが複数あるとき、大きさが呼び出しの basic block で設定した定数でないとき、大きさが 1 から 512 の範囲にないときのいずれかが該当します。
その呼び出し先は skip されず、すべての site が表にない呼び出し先と同じ hook に切り替わります。
hook の名前は変わらず、形は結果に応じて `(ctx, u32 site, u64 ret)` または `(ctx, u32 site, const void *ret)` です。

このとき hooks ファイルにはその hook の `arg_reg`、`arg_type`、`arg_size` は載らず、代わりに `arg_reason` に理由が載ります。
たとえば `bpf_xdp_load_bytes is called with more than one argument size in this program (14 and 20)` です。
stderr にも、プログラムと hook ごとに 1 回、同じ理由が出ます。

## XDP の受信 metadata を読む

`bpf_xdp_metadata_rx_timestamp`、`bpf_xdp_metadata_rx_hash`、`bpf_xdp_metadata_rx_vlan_tag` は status を返し、値を pointer 経由で書き込みます。
そのため hook の形は `(ctx, u32 site, const T *arg, u64 ret)` になります。
`ret` は `int` の status です。
`arg` は呼び出しによって値が書き込まれる buffer で、カーネルの prototype に従って型が付きます。

| カーネル関数 | `arg` の register | `arg` の型 | 内容 |
|---|---|---|---|
| `bpf_xdp_metadata_rx_timestamp` | R2 | `u64` | timestamp です |
| `bpf_xdp_metadata_rx_hash` | R2 | `u32` | hash です |
| `bpf_xdp_metadata_rx_vlan_tag` | R3 | `u16` | host byte order の VLAN tag control information です。下位 12 bit が VLAN ID です |

capture は `--arg-filter`、`--arg-echo`、`--record` でこの値を `arg[0]` として読みます。
hash の `rss_type` と VLAN の protocol は取得しません。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_metadata_rx_timestamp --arg-filter 'ret==0' --arg-echo 'arg[0]'
```

`--arg-filter` は 16 bit すべてを比較し、mask を持ちません。
`arg[0]==100` が VLAN 100 に一致するのは、priority が 0 で DEI が 0 のときだけです。
priority が 3 なら、TCI は 0x6064、10 進数で 24676 になります。
priority に関係なく VLAN ID を選ぶには、TCI を表示して ID の部分を取り出します。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_metadata_rx_vlan_tag --arg-filter 'ret==0' --arg-echo 'arg[0]' 2>&1 |
  awk 'match($0, /arg\[0\]=[0-9]+/) { tci = substr($0, RSTART + 7, RLENGTH - 7); if (tci % 4096 == 100) print }'
```

- これらのカーネル関数が buffer に書き込むのは 0 を返したときだけです。呼び出しが失敗して `ret` が 0 でないとき、`arg[0]` にあるのは呼び出し前にプログラムの buffer にあった値であり、カーネルから得た値ではありません。`ret==0` の条件と一緒に読んでください。
- プログラムは device に bind してロードする必要があります。これらのカーネル関数は `prog_ifindex` と `BPF_F_XDP_DEV_BOUND_ONLY` の指定を要求します。試行ロードも同じ device に bind します。
- hardware offload 用にロードしたプログラムには hook が付きません。`prog_ifindex` を指定し、このフラグを付けないロードがこれに当たります。
- 値の buffer がプログラム自身の stack にないとき、`arg` は型のない `const void *` になり、`arg->bytes[i]` で読みます。

## pointer の結果の先にある field を読む

呼び出し先が返すポインターの型が分かるとき、hook の decl tag `bpf-ninja:ret_type=NAME` と hooks ファイルの `ret_type` に、その先にあるカーネルの構造体または共用体の名前が入ります。
`bpf_xdp_ct_lookup` では `nf_conn` です。
その hook での capture は `ret->FIELD` でポインターの先の field を読めます。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_ct_lookup --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_ct_lookup --arg-filter 'ret->status==14' --record filter -w ct.pcapng
```

- lookup が見つからなかった場合のように `ret` が NULL のとき、member の条件は不成立になります。
- `ret_type` がないとき、`ret` は NULL との比較にだけ使えます。
- `ctx`、`site`、`ret` だけを受け取る call hook には `arg` がありません。`arg` を受け取るのはこのページの表で `arg` を持つ呼び出し先だけです。

型が付く呼び出し先と、この読み取りの規則は [呼び出しフックが返すポインターの先を読む](arg-member-filter.md#呼び出しフックが返すポインターの先を読む) にあります。

## helper の呼び出しを例で観測する

[例で一通りの流れを確かめる](inject-run-guide.md#例で一通りの流れを確かめる) の `prog.c` は map の helper 以外の helper もカーネル関数も呼びません。
そのため、その一覧には `callees` がなく、生成されたルールには `calls` がありません。
helper を呼ぶプログラムでも、手順は同じ 3 つです。

次の一覧は、`--lookups-json` の出力例として示す対象プログラム `xdp_ingress` に対する結果です。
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

- 生成されたルールは `reason` のない 2 つの呼び出し先を挙げます。spin lock には hook が付きません。
- このルールでロードすると、挙げた呼び出し先ごとに 1 つの hook が付き、呼び出しのたびにその直後で動きます。`ninja_bpf_ktime_get_ns(ctx, u32 site, u64 ret)` は時計の値を `ret` で受け取ります。`site` は呼び出しの `pc` です。
- この hook での capture は map の hook と同じように行えます。`--site` を使うと、1 つの呼び出しだけで取れます。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_ktime_get_ns --arg-echo -c 5 'site' 'ret'
sudo bpf-ninja -p "$PROG_ID" --hooks-json hooks.json --site 'bpf_ktime_get_ns@xdp_ingress+12' -w clock.pcap
```

## hook で packet を取る

call hook も map の hook と同じように capture の `--func` で指定でき、`ret` と `arg` でパケットを選べます。
hook への capture、`--site` で 1 つの呼び出しだけを取る方法、`--record` による記録、reload 後のプログラムの追跡は [生成したフックでパケットを取得する](inject-hook-capture.md) にあります。
