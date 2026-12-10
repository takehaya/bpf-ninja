# inject-run のリファレンスを引く

このページは、`inject-run` のコマンドライン、rule の key、stack の床、hook の名前を、項目ごとに示します。hooks file、lookups file、ロード済みのプログラムの map の一覧も、項目ごとに示します。
手順は [inject-run でロード時に hook を追加する](inject-run-guide.md) を、診断と制約は [失敗を診断し、検証と制約を確かめる](inject-operations.md) を参照してください。

## コマンドラインを指定する

`inject-run` の flag は `--` の前に、target の command と引数は `--` の後に書きます。

```text
bpf-ninja inject-run [--config FILE] [--fail-closed] [--hooks-json FILE] [--lookups-json FILE [--lookups-kinds KINDS]] [--stop-every-syscall] [--validate-regions] -- TARGET [ARGS...]
```

| Flag | 意味 |
|---|---|
| `--config FILE` | rule file (JSON) です。指定しないときは、環境変数 `BPF_NINJA_INJECT_CONFIG` に入れた JSON そのものを読みます。 |
| `--fail-closed` | 一致したロードの変換、検査、置き換えた kernel へのロードのいずれかが失敗したとき、または checker を適用できないときに、そのロードを `EPERM` で拒否します。指定しないときは、検査に失敗したロードは元のプログラムをロードし、checker を適用できない変換後のプログラムは検査せずにロードします。 |
| `--hooks-json FILE` | hook を加えたプログラムとその hook を FILE に書きます。[hooks file を読む](#hooks-file-を読む) を参照してください。 |
| `--lookups-json FILE` | target がロードするすべての XDP、tc、cgroup_skb、netfilter のプログラムを、map、helper、kernel 関数、tail call の呼び出しと既製の rule とともに書きます。このとき rule は省略できます。[lookups file を読む](#lookups-file-を読む) を参照してください。 |
| `--lookups-kinds KINDS` | `--lookups-json` と一緒に使い、一覧にして各 rule に書く種類をカンマ区切りで選びます。種類は `lookups`、`map_calls`、`helpers`、`kfuncs`、`tail_calls`、`entry` です。既定はすべてです。`lookups` だけを指定すると、lookup のある map に対する `hook` の rule を書きます。 |
| `--stop-every-syscall` | program と BTF のロードのときだけでなく、すべての syscall の入口と出口で target を止めます。[syscall での止め方を選ぶ](inject-operations.md#syscall-での止め方を選ぶ) を参照してください。 |
| `--validate-regions` | checker が受け付けた書き換えを、ロードの前に region validator で検査します。[region validator で書き換えを検査する](inject-operations.md#region-validator-で書き換えを検査する) を参照してください。 |

- `--config` は `BPF_NINJA_INJECT_CONFIG` より優先します。
  どちらもないときは `--lookups-json` が必要です。
- target は stdin、stdout、stderr を受け継ぎます。
  `inject-run` は診断を、先頭に `inject-run:` を付けて stderr に書きます。
- 終了 status は target のものです。target が signal で終了したときは 128 に signal の番号を足した値です。
  target の status が 0 でないときは、`target exited with status N` も表示します。
- 次のときは、`inject-run` が status 1 と `error: ...` の行で終了します。設定が不正なとき、`inject-run` 自身が失敗したとき、SIGINT か SIGTERM で止められたとき、target は成功したが hooks file か lookups file の書き込みに失敗したときです。
- `BPF_BTF_LOAD` と、一致した `BPF_PROG_LOAD` 以外の `bpf(2)` の command は、変えずにそのまま通します。
- `inject-run` には、ptrace、target の BPF 操作、`inject-run` のプロセス自身が ID で BTF object を開く権限が必要です。
  試験は root で実行しています。

## rule の key を書く

設定は rule を並べた JSON の配列です。
`inject-run` は、未知の key、配列の後ろの余分なデータ、空の配列、同じ `program` に対する内容の違う 2 つの rule、1 MiB を超える file を、target の起動前に拒否します。
下の表に対する誤りの多くも、このときに見つけます。
一致する呼び出しのない指定のような残りの誤りは、プログラムがロードされたときに初めて分かります。そのロードの injection が失敗します。
`program` が一度もロードされない rule については、診断は何も出ません。

| Key | 型 | 既定 | 意味 | 制約 |
|---|---|---|---|---|
| `program` | string | 必須 | 書き換えるプログラムです。kernel のプログラム名か、entry 関数の名前で指定します。 | kernel のプログラム名は 15 文字までです。関数名はそれより長くても構いません。1 つのプログラムに rule は 1 つです。2 回ロードされるプログラムの既製の rule のように、同じプログラムに対する内容の同じ rule は 1 つとして扱います。 |
| `hook_prefix` | string | `hook_prefix` か `hook` が必須 | hook の名前の prefix です。`map` の rule が付ける lookup の hook と、`dispatch` の rule が付ける 1 つの hook には suffix が付きません。`map` の rule の miss の hook の名前は `_miss` で終わります。`hook_prefix` で書いた rule は、すべての種類を明示します。`maps`、`ops`、`calls` がないか空なら、その種類には hook を付けません。`map` の rule は site を自分で 1 つ指定し、`hook` のときと同じく `ops` なしでその lookup を観測します。 | `hook` と同じです。`hook` と両方書くときは同じ値にします。 |
| `hook` | string | `hook_prefix` か `hook` が必須 | hook の名前です。`auto`、`entry`、`tail_calls`、`calls`、`ops` があるときは hook の名前の prefix になります。`dispatch` では 1 つの hook の名前です。`hook` で書いた rule では、`maps` と `ops` は下の既定を使います。 | C の識別子です。最も長い suffix を付けても 127 byte に収まる必要があります。[hook の名前と引数を知る](#hook-の名前と引数を知る) を参照してください。 |
| `map` | string | なし | この map に対する lookup を観測します。kernel の map 名で正確に指定します。 | `auto` とは併用できません。rule には `map`、`auto`、`entry`、`tail_calls`、`calls` のうち 1 つが必要です。 |
| `func` | string | なし | `map` と一緒に使い、この BTF 関数の中の lookup だけを選びます。 | `map` が必要です。 |
| `line` | integer | なし | `map` と一緒に使い、この source 行の lookup だけを選びます。 | `map` が必要です。 |
| `all_matches` | bool | false | `map` と一緒に使い、ちょうど 1 つに一致することを求める代わりに、一致するすべての lookup を選びます。 | `map` が必要です。`site_pcs` とは併用できません。 |
| `site_pcs` | integer array | なし | `map` と一緒に使い、これらのロード時の命令 index にある lookup を選びます。 | `map` が必要です。`all_matches` とは併用できません。それぞれの PC は、ほかの条件にも一致する lookup であり、1 回だけ書きます。 |
| `auto` | bool | false | 観測する操作の呼び出しのうち、対応しているものすべてに hook を付けます。観測する操作は既定で lookup で、`ops` があればそこに書いた操作です。map と操作の組ごとに 1 つの hook を作ります。 | `map`、`func`、`line`、`all_matches`、`site_pcs` とは併用できません。 |
| `maps` | string array | すべての map。`hook_prefix` ではなし | `auto` と一緒に使い、これらの map に対する呼び出しだけを選びます。kernel の名前で正確に指定します。ほかの map への呼び出しは変えずに動きます。 | `auto` が必要です。名前は重複できません。`hook` で書いた rule では、それぞれの名前が rule の観測する呼び出しに一致する必要があります。`hook_prefix` で書いた rule では、そのような呼び出しのない名前には hook を付けず、理由とともに `skipped_maps` に載せます。 |
| `ops` | string array | `["lookup"]`。`hook_prefix` ではなし | hook を呼ぶ呼び出しと結果です。[観測する map と操作を選ぶ](inject-run-guide.md#観測する-map-と操作を選ぶ) の表を参照してください。 | `map` か `auto` が必要です。`lookup` 以外の操作には `auto` が必要です。それぞれの操作は 1 回だけ書けるので、`lookup:hit` と `lookup:miss` を並べると拒否します。代わりに `lookup:any` を使います。 |
| `entry` | bool | false | プログラムの先頭に `HOOK_entry(ctx)` を加えます。 | |
| `tail_calls` | bool | false | 失敗したそれぞれの tail call の後に `HOOK_tail_call(ctx, site, index)` を加えます。 | プログラムが `bpf_tail_call` を呼んでいる必要があります。 |
| `calls` | string array | なし | 名前を書いた helper と kernel 関数それぞれの呼び出しの後に `HOOK_<name>` を加えます。[helper と kernel 関数の呼び出しを観測する](inject-call-and-capture.md#helper-と-kernel-関数の呼び出しを観測する) を参照してください。 | helper と kernel 関数の kernel 上の名前を、それぞれ 1 回ずつ書きます。その節が拒否するものは書けません。`dispatch` とは併用できません。 |
| `dispatch` | bool | false | すべての site を、`hook` に書いた名前の 1 つの hook に送ります。 | `copy_read_only`、`map_btf`、`calls` とは併用できません。 |
| `copy_read_only` | bool | false | `BPF_F_RDONLY_PROG` の map の value を stack に写し、その写しを型付きの hook に渡します。 | `dispatch` とは併用できません。写しには slot より下の stack が必要です。 |
| `static_untrusted` | bool | false (probe で決める) | `arg:untrusted` の pointer を取ることになる hook を、probe せずに static にします。 | |
| `map_btf` | object | なし | BTF なしで作られた map の key と value の型です。 | [Loader の ELF から map の型を補う](inject-map-types.md) を参照してください。 |
| `sites` | object | なし | `{"build": FINGERPRINT, "only": [...]}` か `{"build": FINGERPRINT, "except": [...]}` です。label か `pc` で site を残すか外します。一覧の `build` に結び付きます。[一覧から site を選ぶ](inject-run-guide.md#一覧から-site-を選ぶ) を参照してください。 | `hook_prefix` が必要です。`only` と `except` のどちらか一方だけを書きます。`map`、`func`、`line`、`all_matches`、`site_pcs` とは併用できません。 |

## stack の床を知る

`inject-run` は、各 hook の退避用の slot を、site を持つ関数に割り当てられた最も深い stack の byte より下に置きます。
この関数ごとの床は、verifier の統計を有効にして元のプログラムを 1 回ロードし、ロードされた関数の順序を読んで求めます。試行の file descriptor はすぐに閉じます。
verifier の計算には、stack の別名、helper の buffer、可変の offset、呼び出し元の frame pointer を通した書き込みが含まれます。
fast-call の spill を除去した後などに、直接の命令が verifier の報告より深くまで届くときは、直接のアクセスを優先します。
試行は元のロードの属性を使い、検証を 1 回増やします。大きなプログラムでは数秒かかることがあります。

Linux 6.8 より前の kernel は、可変の offset のアクセスのすべてを報告する深さに含めません。
その kernel では、命令の走査が正確でない関数には床がありません。
走査が正確なのは、すべての stack のアクセスが `R10` か、`R10` を写したレジスタからの定数の offset である間だけです。
写しを可変の offset で使う、memory に格納する、返す、または jump の時点でいずれかのレジスタに持っているときは、正確ではありません。
写しを BPF 関数、kfunc、helper に渡すときも正確ではありません。
例外は、map の lookup、update、delete の helper の key、map の update の helper の value、`bpf_xdp_load_bytes` の buffer です。
床のない関数には `skip_reason` `kernel before 6.8 does not count variable-offset stack accesses and the text scan is not exact` が付きます。stderr の床の行には `NAME skipped (REASON)` と出ます。
プログラムがどうなるかは、その関数の場所によって決まります。

- entry 関数に床がないときは、どの rule でもプログラムを書き換えられません。変換は `entry function "NAME" has no usable stack floor` で失敗します。
- `auto` は、床のないほかの関数にある site を、理由 `stack floor unavailable for this function` で skip し、残りに hook を付けます。
  そのような関数を通して context を渡す site は、`ctx pass: stack floor unavailable for NAME` で skip します。
  site が 1 つも残らず、rule が `entry` も `tail_calls` の hook も加えないときは、変換は `no supported lookup sites (N skipped)` で失敗します。
- そのような site を選ぶ明示の rule では、変換が `lookup at PC: stack floor unavailable for this function` か、`ctx pass` の理由で失敗します。
- どの rule でも、`tail_calls` は床のない関数の中の tail call を skip します。

変換が失敗すると、`program "P": injection skipped: inject: refused: ...` が出ます。
試行ロードか解析が失敗したときに、どの rule が元のプログラムをロードするか、どの rule がロードを拒否するかは、[kernel が書き換えを拒否したときの動作を知る](inject-run-guide.md#kernel-が書き換えを拒否したときの動作を知る) にあります。

`--lookups-json` と `--hooks-json` の `stack` block には、kernel の release、すべての関数の verifier と直接の命令から求めた深さ、関数ごとに選んだ床とその床の出所、予約した slot が載ります。
各 hook の site にも `frame` と `floor` が載ります。
stderr には、変換の前に同じ床を短い 1 行で出します。
手動で上書きする方法はありません。
`stack_lowest_offset` を含む rule は、それを削除するよう求めるエラーで拒否されます。

変換はそれぞれの床を 8 byte 単位に切り下げ、その frame の退避用の slot をその下に置きます。
slot を持つ frame は、hook も呼び出します。
frame を 32 byte に丸める kernel、つまり 6.1 の世代の kernel と interpreter では、その呼び出しを 512 byte の stack のうち 32 byte と数えます。そのため、変換は slot を 480 byte 以内に収めます。
Linux 6.9 以降で `net.core.bpf_jit_enable` が `1` か `2` のときは、`inject-run` は JIT の 16 byte の丸めと 0 byte の空の hook frame を使います。site の frame が 512 byte をすべて使えるようにします。
`uname` か sysctl を読めないとき、または状態を判別できないときは、32 byte の規則のままにします。
rule で上書きする方法はありません。
廃止した `frame_rounding` を含む rule は、それを削除するよう求めるエラーで拒否されます。
余裕を残せる最も深い床は、rule によって次のように決まります。

| rule にあるもの | slot | 32 byte または不明 | Linux 6.9 以降の JIT |
|---|---:|---:|---:|
| `map`、`auto`、`calls` | 3 | -456 | -488 |
| `tail_calls`。`entry` はあってもなくてもよく、lookup はありません | 2 | -464 | -496 |
| `entry` だけ。`dispatch` があってもかまいません | 1 | -472 | -504 |
| `map`、`auto`、`tail_calls` のいずれかと `dispatch` | 4 | -448 | -480 |
| `update` の操作 | 4 | -448 | -480 |
| `update` の操作と `dispatch` | 5 | -440 | -472 |

残りはプログラムによって決まるので、変換が検査します。
generic hook は 4 つ目の slot を使い、境界は -448 です。generic hook が update の site に付くときは 5 つ目を使い、境界は -440 です。
`copy_read_only` は value の写しを 4 つ目の slot の下に置きます。そのため、写した value には、-448 に value の大きさを 8 byte 単位に切り上げた値を足した値以上の境界が必要です。
`auto` は収まらない site を skip し、明示の `map` の rule は失敗します。
拒否の理由には、関数と、収まらない slot か byte 数が出ます。

収まらない lookup の site でも、それ自身が stack を必要としないときは、6.9 以降の JIT の規則では拒否しません。
変換はその helper を小さな static 関数に移します。slot N の site では `HOOK__siteN` です。
この関数は、ctx、key、結果、map を自分の R6 から R9 に持ち、helper と hook を呼び、helper の結果を返します。
stack を使わないので 0 byte と数え、kernel が 1 つの呼び出しの連なりに許す 8 段の frame の上限に 1 段を加えます。
site は ctx を R4 に読みます。entry の frame にある退避用の slot から読むか、subprogram でそれを持つレジスタか slot から読みます。
そのため entry の frame の site にはその 1 つの slot が必要で、entry の床は最も深くて `-504` になります。
32 byte の規則ではこの関数を 32 byte と数えるので、この形は使いません。
この形をとるのは `lookup` の site だけです。読み取り専用の value の写しには、引き続き stack が必要です。
この形をとる site の `wrapper` に、その関数が載ります。

## hook の名前と引数を知る

hook の名前の `MAP` は map の名前で、`[A-Za-z0-9_]` 以外の文字を `_` に置き換えたものです。
その名前が空、不正、使用済み、または長すぎるときは、`inject-run` は hook を `HOOK_<index>` と名付けます。
`site` は呼び出しのロード時の命令 index です。
`status` の下位 32 bit には helper の結果が、その上には update か push の flag が入ります。`--arg-filter` はこれを `status.ret` と `status.flags` として読みます。
`ctx` は、XDP では `struct xdp_md *`、tc と cgroup_skb では `struct __sk_buff *`、netfilter では `struct bpf_nf_ctx *` です。

| rule | hook | 引数 |
|---|---|---|
| `map` | `HOOK` | `(ctx, const KEY *key, const VALUE *value)` |
| `map` と `lookup:miss` か `lookup:any` | `HOOK_miss` | `(ctx, const KEY *key)` |
| `auto` の lookup | `HOOK_MAP` | `(ctx, u32 site, const KEY *key, const VALUE *value)` |
| `auto` の lookup の miss | `HOOK_MAP_miss` | `(ctx, u32 site, const KEY *key)` |
| `update` | `HOOK_MAP_update` | `(ctx, u32 site, const KEY *key, const VALUE *value, u64 status)` |
| `delete` | `HOOK_MAP_delete` | `(ctx, u32 site, const KEY *key, u64 status)` |
| `push`、`pop`、`peek` | `HOOK_MAP_push`、`HOOK_MAP_pop`、`HOOK_MAP_peek` | `(ctx, u32 site, const VALUE *value, u64 status)` |
| 実行時にだけ分かる map への呼び出し (map-in-map か間接の map pointer)、または XSK map、sockmap、sockhash の lookup | `HOOK_any`、`HOOK_any_update`、`HOOK_any_delete`、`HOOK_any_push`、`HOOK_any_pop`、`HOOK_any_peek` | `(ctx, u64 info, const void *key, const void *value, const void *map)` |
| `entry` | `HOOK_entry` | `(ctx)` |
| `tail_calls` | `HOOK_tail_call` | `(ctx, u32 site, u32 index)` |
| `calls` | `HOOK_<name>`。たとえば `HOOK_bpf_fib_lookup` | `(ctx, u32 site, u64 ret)` か `(ctx, u32 site, const void *ret)` です。一部の呼び出し先では `ret` の前に `arg` が入ります。[helper と kernel 関数の呼び出しを観測する](inject-call-and-capture.md#helper-と-kernel-関数の呼び出しを観測する) を参照してください |
| `dispatch` | `HOOK` | すべての site について `HOOK_any` と同じです |

- [hooks file](#hooks-file-を読む) で `untrusted: true` の型付きの hook は、型付きの pointer の代わりに `const void *key` と `const void *value` を取ります。byte が単純な data のときは、その大きさが BTF の decl tag に入ります。`value->action` のような member の filter には `untrusted: false` が必要です。大きさの分かる pointer は `struct { u8 bytes[N]; }` として読めるので、BTF のない map の static な hook と同じく、`value->bytes[0]` で先頭の byte を選べます。
- devmap と devmap hash の lookup には、`BPF_F_RDONLY_PROG` の map と同じ型付きの hook が付きます。kernel がこれらの map をプログラムから読み取り専用にするためです。hook は untrusted になるか、`static_untrusted` で static になるか、`copy_read_only` で写しを受け取ります。value は転送先の ifindex で、value が 8 byte のときはその後に attach されたプログラムの ID が続きます。
- sockmap と sockhash に対する update と delete は、value が socket なので `HOOK_any_update` と `HOOK_any_delete` に届きます。
- `HOOK_any` の hook では、lookup の miss と delete のときに `value` が NULL になり、push、pop、peek のときに `key` が NULL になります。

rule が付ける最も長い suffix が、`hook` の長さの上限を決めます。

| rule にあるもの | 最も長い suffix | `hook` の長さ |
|---|---|---|
| `dispatch` (ほかの key があってもよい)、または miss のない `map` | なし | 127 byte まで |
| `auto` | `_0` | 125 まで |
| `lookup:miss` か `lookup:any` のある `map` | `_miss` | 122 まで |
| `entry`、または `auto` と `pop` | `_entry`、`_0_pop` | 121 まで |
| `auto` と、`push`、`peek`、`lookup:miss`、`lookup:any` のいずれか | `_0_push`、`_0_peek`、`_0_miss` | 120 まで |
| `update` か `delete` | `_0_update`、`_0_delete` | 118 まで |
| `tail_calls` | `_tail_call` | 117 まで |

`calls` の名前は数えません。hook の名前が 127 byte を超える呼び出し先は skip します。
`info` の bit を含む hook の ABI の全体は、[pkg/inject がプログラムを書き換える手順](internals/inject-pipeline-and-abi.md#hook-の種類と引数を知る) にあります。

## hooks file を読む

`--hooks-json FILE` は、hook を加えたプログラムとその hook を一覧にします。tracer はこれを見て attach 先を決めます。
file は target の起動前に、空の `programs` の一覧で作られます。書き込めない path を渡すと、`inject-run` は起動前に止まります。
hook を加えたロードのたびに、`inject-run` は一時 file と rename で file 全体を書き直します。
これは target が新しいプログラムの fd を受け取る前に行うので、target が attach または実行できるプログラムは、すべて一覧に載っています。
`inject-run` は、生成したそれぞれの hook をそのロードの `func_info` とも比べます。
verifier が到達できない hook を取り除いたときは、後の attach の拒否を attach の失敗として示す代わりに、file でその hook に印を付けます。
書き換えに失敗したときは、`inject-run` はそれを stderr に報告し、target の実行を続けます。

```json
{
  "version": 3,
  "programs": [
    {
      "program": "entry",
      "func": "entry",
      "type": "XDP",
      "prog_id": 8,
      "build": "sha256:88cc580b465df233df46acce75e98334a89bd256c1deccee048ffd5cb8827d85",
      "tag": "6865ec94df438983",
      "ctx_type": "xdp_md",
      "hook_form": {"form": "global", "reason": "probe_arg_untrusted_supported"},
      "hooks": [
        {"name": "ninja_seen_peek", "kind": "typed", "when": "error", "map": "seen", "sites": [{"kind": "peek", "pc": 11, "map": "seen", "func": "entry", "file": "prog.c", "line": 33, "label": "seen/peek@entry:33", "ctx_source": "entry", "frame": "entry", "floor": -24}], "untrusted": false, "copied": false, "static": false, "read_only": false, "site_param": true}
      ],
      "skipped": [],
      "stack": {"source": "verifier", "kernel": "7.0.13", "frame_rounding": 16, "functions": [{"name": "entry", "verified_depth": 24, "text_depth": 24, "text_exact": false, "floor": -24, "source": "verifier", "slots": {"ctx": -32, "key": -40, "result": -48, "map": -56, "value": -64}, "deepest_text_access": {"pc": 6, "file": "prog.c", "line": 30, "offset": -20}}]}
    }
  ]
}
```

| Field | 意味 |
|---|---|
| `version` | 3 です。field の意味が変わるか field を取り除くときだけ変わり、新しい field は加わることがあります。capture の `--site` は version 3 だけを読みます。version 2 の file には `site_param` がないので、書き直す必要があります。 |
| `programs` | hook を加えたロードごとに 1 つの項目で、ロードの順に並びます。2 回ロードされたプログラムは 2 回載ります。元のプログラムに戻ったロードと拒否されたロードは載りません。 |
| `refused` | rule が一致したのに hook なしで終わったロードで、それぞれ `program`、`func`、`reason`、`cause`、`outcome` を持ちます。`cause` は、`sites` (rule の [`sites`](inject-run-guide.md#一覧から-site-を選ぶ) がロードを拒否した)、`stack` ([stack の監査](#stack-の床を知る) を得られなかった)、`analysis` (stack の解析がそのプログラムを扱えない)、`verifier` (verifier が元のプログラムの試行ロードを拒否した)、`checker` ([ロード直前の検査](inject-operations.md#ロード直前の検査の範囲を知る) が書き換えを拒否した)、`retry` (kernel が書き換えを拒否し、[再試行](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) でもロードできる書き換えがなかった)、`loader_log` (書き換えは `inject-run` 自身の log では通るが、loader の log buffer では通らない)、`selector` (複数の rule がそのロードに一致する)、`transform` (ロードを書き換えられなかった) のいずれかです。`outcome` はそのロードがどうなったかで、`original_loaded`、`original_refused` (kernel が元のプログラムも拒否した)、`load_refused` (`--fail-closed` があるとき、または kernel が stack の監査を出せない `map` の rule のときに、`inject-run` が拒否した) のいずれかです。そのような `BPF_PROG_LOAD` はそれぞれ 1 回載るので、拒否されたロードを繰り返す loader は 2 回載ります。該当するものがないときはありません。 |
| `program`、`func` | kernel のプログラム名と entry 関数です。 |
| `type` | `XDP`、`SchedCLS`、`SchedACT`、`CGroupSKB`、`Netfilter` のいずれかです。 |
| `prog_id` | ロードされたプログラムの kernel の ID で、`-p` か `BPF_PROG_GET_FD_BY_ID` に使います。`inject-run` が問い合わせられなかったときは 0 で、診断に理由が出ます。 |
| `tag` | ロードされたプログラムの kernel の tag を、`bpftool prog` と同じ 16 進数で示します。capture の `--site` は、これを attach 先のプログラムと比べます。`prog_id` が 0 のときはありません。 |
| `build` | 元のプログラムの一覧の fingerprint で、同じロードの [lookups file](#lookups-file-を読む) が示す値と同じです。一覧に失敗したときはありません。 |
| `ctx_type` | hook の `ctx` が指す構造体で、`xdp_md`、`__sk_buff`、`bpf_nf_ctx` のいずれかです。 |
| `hook_form.form` | `global` か `static` です。untrusted な pointer を取ることになる hook に対する選択で、プログラムにそのような hook がなくても載ります。 |
| `hook_form.reason` | `probe_arg_untrusted_supported`、`probe_arg_untrusted_unsupported`、`probe_inconclusive`、`config_static_untrusted_true` のいずれかです。 |
| `hooks[].name` | attach する関数です。 |
| `hooks[].kind` | `typed` (1 つの map の hook。`untrusted` が立っていなければ key と value に map の型が付きます)、`generic` (`HOOK_any` の hook)、`entry`、`tail_call`、`call`、`dispatch` のいずれかです。 |
| `hooks[].when` | hook を呼ぶ結果です。lookup では `hit`、`miss`、`any`、ほかの map の呼び出しでは `error` か `any`、call hook では `any` です。dispatch hook の `when` はその lookup のもので、ほかの map の呼び出しの site はそれぞれ自分の `when` を持ちます。 |
| `hooks[].map` | `typed` の hook の map です。generic と dispatch の hook では、各 site が map を示します。 |
| `hooks[].call` | `call` の hook の呼び出し先です。たとえば `bpf_fib_lookup` です。 |
| `hooks[].arg_reg`、`arg_type`、`arg_size` | `call` の hook の `arg` 引数です。呼び出し先の引数のレジスタ (1 から 5)、`arg` が指すものの構造体の名前、その大きさの byte 数です。`arg` が単純な byte 列のときは `arg_type` がありません。hook に `arg` がないときは 3 つともありません。`untrusted: true` のときは、`arg_type` が `bpf_ct_opts` のような呼び出し先の構造体を示し、hook の `arg` は `const void *` です。capture はこれを byte として読みます。 |
| `hooks[].ret` | `call` の hook で、`scalar` (`u64 ret`) か `pointer` (`const void *ret`) です。 |
| `hooks[].ret_type` | `pointer` の call hook で、`ret` が指す kernel の構造体か共用体です。たとえば `nf_conn` です。capture はこれを通して `ret->member` を読みます。`ret` に型がなく NULL とだけ比べられるときはありません。 |
| `hooks[].arg_reason` | 呼び出しの表に行のある呼び出し先の `call` の hook で、このプログラムでは `arg` がないときの理由です。site の間で引数の大きさが複数あるか、大きさが呼び出しの basic block で設定した定数でないかのどちらかです。それ以外ではありません。 |
| `hooks[].ret_size` | 整数の結果が 8 byte より狭い kernel 関数の `scalar` の call hook で、結果の幅の byte 数です。`ret` の下位 `ret_size` byte だけが結果です。 |
| `hooks[].ret_signed` | その狭い結果が符号付きのとき `true` です。それ以外ではありません。 |
| `stack` | 試行ロードでの verifier の計算と、この injection が使った関数ごとの正確な床です。 |
| `hooks[].sites` | hook を呼ぶ呼び出しで、命令の順に並びます。`kind` (`lookup`、`update`、`delete`、`push`、`pop`、`peek`、`tail_call`、`call`、`entry`)、`pc` (`site` 引数、または `info` の下位 32 bit)、分かっていれば `map`、`call` (`call` の site の呼び出し先)、`func`、`file`、`line`、`ctx_source`、`frame`、`floor`、[lookups file](#lookups-file-を読む) での site の label である `label`、`wrapper` ([stack の床を知る](#stack-の床を知る) を参照) を持ちます。`ctx_source` は `entry`、`r6` から `r9`、または `fp-80` のような整列した frame の slot です。`frame` は stack の slot を持つ frame で、`floor` はその slot に使った値です。dispatch hook では entry の呼び出しが最初に、`pc` 4294967295 として載ります。 |
| `hooks[].untrusted` | hook が `arg:untrusted` の pointer を取ります。key と value は `const void *` です。 |
| `hooks[].copied` | value が stack の写しです。 |
| `hooks[].static` | hook が static です。すべての引数を `u64` として読みます。 |
| `hooks[].read_only` | `BPF_F_RDONLY_PROG` の map に対する型付きの lookup の hook です。 |
| `hooks[].site_param` | hook が `u32 site` 引数を持つとき `true` です。capture の `--site` はこの引数で絞り込みます。`call` と `tail_call` の hook と、`auto` の rule にある `typed` の hook が該当します。site を `info` で渡す `entry`、`generic`、`dispatch` の hook と、`auto` のない `map` の rule にある `typed` の hook にはありません。 |
| `hooks[].dead_in_this_load` | 生成したこの hook が、ロードされたプログラムの `func_info` にないとき `true` です。このロードでは attach しないでください。 |
| `hooks[].dead_cause` | 到達できない hook に印を付けた理由です。今は、verifier がこのロードで到達できない生成 hook を取り除いたことを示します。 |
| `hooks[].sites[].dead_in_this_load`、`dead_cause` | site が到達できないとするのは、その site を報告する生成 hook がすべてないときだけです。たとえば hit の hook が残っている間は、miss の hook がなくても site に印を付けません。 |
| `skipped` | `auto` が hook を付けなかった map の呼び出し、`calls` の hook を付けられなかった呼び出しの site (理由は `call:` で始まる)、rule の `sites` が外した site (`not selected by the rule's sites`)、[再試行](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) で外した site (理由は `load:` で始まる) を、site の field と `reason` とともに載せます。再試行したロードで求めた site は、`hooks` の site と外した site を合わせたものです。 |
| `skipped_maps` | `hook_prefix` の rule にある `maps` の名前のうち、rule が観測する呼び出しに一致しないもので、それぞれ `map` と `reason` を持ちます。該当するものがないときはありません。 |
| `skipped_calls` | rule の `calls` にある名前のうち、そのロードの helper でも kernel 関数でもないもので、それぞれ `name` と `reason` を持ちます。知られた名前でプログラムが呼んでいないものは載りません。該当するものがないときはありません。 |
| `kernel_added_calls` | rule の `calls` にある名前のうち、書き換えの後のロードで kernel がプログラムに加える命令からも呼ぶことがあるもので、それぞれ `name` と `reason` を持ちます。そのような呼び出しには `pc` も hook もないので、プログラム自身の呼び出しの site で動く rule の call hook は、その呼び出し先のすべての呼び出しを見るわけではありません。該当するのは、packet data を直接書き込む可能性のある tc プログラムでの `bpf_skb_pull_data` だけです。verifier はそのようなプログラムの先頭に `bpf_skb_pull_data(skb, 0)` を置き、skb が clone されているとき、たとえば送信元が再送のために持っている TCP の segment のときに動きます。プログラム自身の呼び出しには hook が付いたままです。該当するものがないときはありません。 |
| `outside_premise` | `calls NAME, ...` の形で、[等価性の主張の前提](inject-operations.md#等価性の主張とその前提を確かめる) から外れる元のプログラムの呼び出しを示します。前提が名指しする helper と kernel 関数、および callback を取る kernel 関数です。このロードでは主張が成り立ちません。ほかの呼び出しの hook は通常どおり動きます。名前を特定できなかった kernel 関数の呼び出しは、それらのどれかである可能性があるので、`a kernel function that could not be named` として載ります。プログラムがそのどれも呼ばないときはありません。 |
| `not_reviewed` | `calls NAME, ...` の形で、元のプログラムが呼ぶ kernel 関数のうち、実装を前提と照らして確認していないものを、呼び出しの順に示します。名前を特定できなかった呼び出しは `a kernel function that could not be named` として載ります。受信 metadata の関数は、たとえば `bpf_xdp_metadata_rx_hash (the device's driver supplies the implementation)` として載ります。確認した場所と違う場所で定義された確認済みの関数は `NAME (in MODULE)` として、module の名前を読めなかったときは `NAME (in a module not named)` として載ります。主張は、この field のないロードについてだけ述べています。hook はほかのロードと同じように置きます。プログラムが呼ぶ kernel 関数がすべて確認済みのとき、または kernel 関数を呼ばないときはありません。`bpf_rcu_read_lock` や名前を特定できなかった呼び出しのように、1 つの kernel 関数が両方の field に載ることがあります。どちらの field もロードの前には読めず、[lookups file](#lookups-file-を読む) にはありません。 |
| `dead_check_error` | hook の比較が 1 つ以上失敗したときにあります。影響を受けた hook と、それが報告しうる site には印が付きません。独立に存在しないと確かめた hook と site には、印が付くことがあります。印のない結果から推測しないでください。 |

印の付いた site は、attach の失敗ではなく、このロードでは生きた観測点がないものとして扱います。
印はこのプログラムのロードだけを表します。設定を変えると、同じ生成 hook が次のロードでは生きていることがあります。

## lookups file を読む

`--lookups-json FILE` は、target が BTF とともにロードするすべての XDP、tc、cgroup_skb、netfilter のプログラムを、rule が選ぶかどうかに関係なく一覧にします。
hook を加える実行の rule を書くのに使います。[呼び出しを一覧して既製の rule でロードする](inject-run-guide.md#呼び出しを一覧して既製の-rule-でロードする) を参照してください。
一覧はどの変換よりも前に行い、ロードを変えません。
`inject-run` は、BTF か `func_info` のないプログラムと、呼び出しを一覧にできないプログラムを除き、診断で報告します。
file は hooks file と同じように書きます。target の起動前に file を作り、一覧にしたロードのたびに書き直します。

次のプログラムは、`sessions` を lookup し、時計を 2 回読み、NUMA node を読み、spin lock を取ります。line info がないので、label には命令の slot が入ります。

```json
{
  "version": 4,
  "programs": [
    {
      "program": "xdp_ingress",
      "func": "xdp_ingress",
      "type": "XDP",
      "ctx_type": "xdp_md",
      "build": "sha256:4b0be69f3c9ac833a3909e5143b404cc6323dec2d7a024a829fc36c6645e5580",
      "maps": [{"name": "sessions", "type": "Hash", "sites": [6], "ops": ["lookup"]}],
      "lookups": [{"kind": "lookup", "pc": 6, "map": "sessions", "func": "xdp_ingress", "label": "sessions@xdp_ingress+6", "ctx_source": "entry"}],
      "calls": [{"kind": "lookup", "pc": 6, "map": "sessions", "func": "xdp_ingress", "label": "sessions@xdp_ingress+6", "ctx_source": "entry"}],
      "callees": [
        {"name": "bpf_ktime_get_ns", "kind": "helper", "ret": "scalar", "typed": false, "sites": [8, 12]},
        {"name": "bpf_get_numa_node_id", "kind": "helper", "ret": "scalar", "typed": false, "sites": [10]},
        {"name": "bpf_spin_lock", "kind": "helper", "ret": "void", "typed": false, "sites": [14],
         "reason": "takes or releases a lock or a critical section"}
      ],
      "call_sites": [
        {"kind": "call", "pc": 8, "call": "bpf_ktime_get_ns", "func": "xdp_ingress", "label": "bpf_ktime_get_ns@xdp_ingress+8", "ctx_source": "entry"},
        {"kind": "call", "pc": 10, "call": "bpf_get_numa_node_id", "func": "xdp_ingress", "label": "bpf_get_numa_node_id@xdp_ingress+10", "ctx_source": "entry"},
        {"kind": "call", "pc": 12, "call": "bpf_ktime_get_ns", "func": "xdp_ingress", "label": "bpf_ktime_get_ns@xdp_ingress+12", "ctx_source": "entry"},
        {"kind": "call", "pc": 14, "call": "bpf_spin_lock", "func": "xdp_ingress", "label": "bpf_spin_lock@xdp_ingress+14",
         "reason": "takes or releases a lock or a critical section"}
      ],
      "rule": {"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "entry": true,
        "calls": ["bpf_ktime_get_ns", "bpf_get_numa_node_id"], "ops": ["lookup:any"], "hook_prefix": "ninja"}
    }
  ]
}
```

`inject-run` の下では、各プログラムに hooks file と同じ `stack` block も付き、各 site に `frame` と `floor` も付きます。

| Field | 意味 |
|---|---|
| `version` | 4 です。field の意味が変わるか field を取り除くときだけ変わり、新しい field は加わることがあります。`--list-maps --lookups-json` は version 1 から 4 を読みます。 |
| `build` | 一覧の fingerprint です。loader が渡した命令列 (map の fd は 0 にし、map value の offset は残す)、各 map への参照の名前と型、label 付きのすべての site、BTF 関数とその命令の範囲から計算した SHA-256 です。プログラムを build し直したとき、別の kernel、ロードごとに relocation の違う loader、別の version の bpf-ninja での一覧では、別の fingerprint になります。 |
| `maps` | プログラムが参照するすべての map です。lookup のある map が先に、最初の lookup の順に並び、それぞれの lookup の `pc` が `sites` に入ります。ほかの map はその後に名前の順で並びます。`ops` は、それぞれの map に対して呼ばれる操作です。 |
| `lookups` | lookup の呼び出しで、hooks file の site と同じ field を持ちます。 |
| `calls` | lookup、per-CPU の lookup、update、delete、push、pop、peek のすべての呼び出しで、操作が `kind` に入ります。 |
| `callees` | map の helper と `bpf_tail_call` を除く、プログラムが呼ぶすべての helper と kernel 関数です。`kind` は `helper` か `kfunc`、`module` は module の kernel 関数の fd array での offset、`ret` は結果 (`scalar`、`pointer`、`void`)、`ret_type` は pointer の結果が指す構造体か共用体が分かるときのその名前、`sites` は各呼び出しの `pc` です。`reason` のない呼び出し先は `calls` に書けます。`typed` は、そのプログラムで hook が型付きの `arg` を取るとき true です。`arg` と整数の結果を持つ表の行があり、その site が 1 つの定数の大きさで一致する場合です。これは rule の `sites` や stack の上限より前に、すべての site について求めます。ほかの呼び出し先は結果だけの hook か、pointer の結果とともに `const void *arg` を受け取ります。それ以外の呼び出し先には、hook を付けない理由を示す `reason` が付きます。callback、lock、戻らない呼び出しか何も返さない呼び出し、verifier が書き換える呼び出し、kernel での test のない pointer の種類、手元の kernel BTF に prototype のない kernel 関数などです。 |
| `call_sites` | `callees` の呼び出しで、`kind` は `call`、呼び出し先は `call` に入ります。`calls` に書ける呼び出し先の site には、それを名指しする rule が受け取る `reason` が付きます。 |
| `tail_calls` | `bpf_tail_call` の site です。 |
| すべての site の `label` | site の名前です。`NAME@FUNC:LINE`、または line info がないときは `NAME@FUNC+SLOT` です。SLOT は関数の最初の命令から数えた命令の slot です。NAME は、lookup では map (実行時にだけ分かる map では `(any)`)、ほかの map の呼び出しでは `flows/update` のような `MAP/OP`、呼び出しでは呼び出し先、tail call では `tail_call` です。複数の site が同じ label を持つときは、`pc` の順にそれぞれ `#1`、`#2` といった suffix が付くので、suffix のない label はそのすべてを指します。 |
| lookup か呼び出しの `reason` | `auto` がその site を skip することを示します。`"generic": true` も付いているときは、`auto` がその site を generic hook に送ることを示します。reason のない site は探索を通り、使える frame の床を持っています。その slot が収まるかは、`auto` が選ぶときに初めて決まります。[ロード済みのプログラムの map の一覧を読む](#ロード済みのプログラムの-map-の一覧を読む) を参照してください。 |
| lookup か呼び出しの `ctx_source` | site の frame を初期化するのに使う、証明できた出所です。`entry`、`r6` から `r9`、または `fp-80` のような整列した slot です。出所を証明できなかったときはありません。 |
| lookup か呼び出しの `frame`、`floor` | site を持つ関数の frame と、その退避用の slot を置くのに使った床です。 |
| `stack` | 試行ロードでの verifier の計算です。`skip_reason` のある関数には hook を付けません。それが entry 関数のときは、プログラム全体に hook を付けません。[stack の床を知る](#stack-の床を知る) を参照してください。`dead` は、verifier がこのロードからその関数を省いたことを示します。`source` が `verifier` のとき、どちらかの印のある関数の中の lookup と呼び出し、および `functions` にない関数の中のものには、理由 `stack floor unavailable for this function` が付き、`generic` は付きません。generic hook が受け取れる場所でも、`auto` はそれを skip します。stack の監査が失敗したとき (offload したプログラム、間接 jump、試行ロードの失敗、解析のエラー) は、`source` が `unavailable` になり、`error` に原因が入ります。原因に関係なく、すべての lookup と呼び出しに理由 `stack audit unavailable` が付き、`generic` は付きません。そのロードは [kernel が書き換えを拒否したときの動作を知る](inject-run-guide.md#kernel-が書き換えを拒否したときの動作を知る) のとおりに終わり、hooks file の `refused` がその `cause` (`stack`、`analysis`、`verifier`) を示します。 |
| `rule` | `hook_prefix` で書いた既製の rule で、`program` は entry 関数の名前です。`--lookups-kinds lookups` だけのときは、表の下に書いたとおり `hook` の rule になります。この selector が一致しない場合は [制約を確かめる](inject-operations.md#制約を確かめる) を参照してください。何にも一致しない rule は何も出力しません。一覧にした操作の呼び出しのある名前付きの map をすべて、それぞれの操作を `op:any` として、`reason` のない呼び出し先を `calls` に、`entry` を、プログラムが `bpf_tail_call` を呼ぶときは `tail_calls` を挙げます。`dispatch` は設定しません。何も挙げるものがないときはありません。名前を消すと観測が減ります。一覧がないか空なら、その種類には hook を付けません。 |

`--lookups-kinds` は、`callees`、`call_sites`、`tail_calls`、`rule` が対象にする種類を選びます。種類は `lookups` (lookup の操作)、`map_calls` (ほかの map の操作)、`helpers`、`kfuncs`、`tail_calls`、`entry` です。
`maps`、`lookups`、`calls` は常に書きます。
`--lookups-kinds lookups` だけのときは、`rule` は名前付きのすべての map の lookup に hook を付ける `hook` の rule になり、`callees`、`call_sites`、`tail_calls` は書きません。

2 回ロードされたプログラムは 2 回載ります。

## ロード済みのプログラムの map の一覧を読む

`bpf-ninja -p ID --list-progs --list-maps` は、ロード済みのプログラムの関数、それぞれの関数が呼ぶ関数、使うすべての map を、操作と source の行とともに表示します。
`--lookups-json` を付けると、同じロードについて `inject-run` が書いた file も読み、それぞれの呼び出しについて、stack の容量を確かめる前に `auto` がそれを skip するかどうかを示します。

```sh
bpf-ninja inject-run --lookups-json lookups.json -- ./loader &
bpf-ninja -p "$PROG_ID" --list-progs --list-maps --lookups-json lookups.json
```

```text
prog 2  entry
├─ func entry  (calls: classify, global_sub)
│  ├─ map stats   Array         lookup     prog.c:29  ✓ injectable  (inlined, pc 7)
│  ├─ map flows   Hash          delete     prog.c:33  ✓ injectable  (pc 18)
│  └─ map jmp     ProgramArray  tail_call  prog.c:35  → prog 3
├─ func classify
│  ├─ map flows   Hash          lookup     prog.c:11  ✗ function has no context parameter  (pc 33)
│  └─ map flows   Hash          update     prog.c:14  ✗ context is not held in a callee-saved register or an 8-byte slot at the site  (pc 45)
├─ func global_sub
│  └─ map routes  LPMTrie       lookup     prog.c:21  ✗ a caller does not pass the context (entry@42)  (pc 56)
└─ prog 3  next_stage  (tail call: jmp[0])
   └─ func next_stage
      └─ map flows  Hash  update  prog.c:45  ✓ injectable  (pc 11)
```

- それぞれの `map` の行は、map の名前と型、操作、呼び出しの source の行を示します。操作が分からないときは、map を読み込む命令の行です。
- `✓ injectable` は、探索でも床がないことでも `auto` が skip しない呼び出しを示し、generic hook に送るときは `(generic hook)` が付きます。
  `✗` は `auto` が skip する理由を示します。たとえば、試行ロードで使える床が得られない関数の中の呼び出しには `✗ stack floor unavailable for this function` が、試行ロードが失敗したときは `✗ stack audit unavailable` が出ます。`? not in the lookups file` は、一致するロード時の呼び出しがなかったことを示します。
  `--lookups-json` がないときは、状態の列と `pc` は出ません。
- 状態は、探索と試行ロードの frame の床を示します。site の退避用の slot や entry の context の slot が床の下に収まるかといった stack の容量は確かめないので、`✓ injectable` は約束ではありません。
  最終的な選択は `auto` が行い、stack の容量のために site を skip して hooks file の `skipped` に載せることも、プログラム全体を拒否して `injection skipped` と記録することもあります。
- 括弧の中の `inlined` は verifier が inline 展開した array の lookup を示し、`pc` は lookups file と hooks file が使うロード時の index です。
- tail call と redirect には、`→ prog 3` のように到達するプログラムが出ます。`--lookups-json` の有無は関係ありません。
  到達したプログラムの行には、`(tail call: jmp[0-1], alt[7])` のように、そこへ到達する map と key が出ます。

この一覧は kernel が保持する変換後の命令を読むので、root が必要です。
そこでは verifier が map の helper を map 自身の関数の呼び出しに置き換えており、その kernel の symbol から操作が分かります。
kernel の address を読めないとき (`kptr_restrict`) は、操作が `ref` と出ます。
それぞれの使用を、操作、map、関数、file、行が同じロード時の呼び出しに、順に対応付けます。
プログラムは entry 関数で探します。2 回以上ロードされたプログラムでは、最後のロードを使います。
`--json` を付けると、各プログラムに、関数の一覧と、それぞれの `calls`、`callbacks`、`uses` を持つ `maps` の一覧が付きます。
そこでの使用の `pc` は変換後の命令の index で、`site` と `reason` は lookups file から取ります。
