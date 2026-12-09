# 生成した hook で packet を取る

`inject-run` が加えた hook は、プログラムの `ctx` を第 1 引数に取ります。
そのため bpf-ninja の capture は、プログラムのほかの関数と同じように hook に attach できます。hook が呼ばれるたびにその packet を pcap に書きます。
このページでは、hook に capture を付ける手順と、1 つの site だけで取る方法を説明します。判断材料を packet と一緒に記録する方法と、reload 後のプログラムを追う動作も説明します。
hook の作り方は [inject-run でロード時に hook を追加する](inject-run-guide.md) を参照してください。call hook の引数は [プログラムの入口と helper、kernel 関数の呼び出しを観測する](inject-call-and-capture.md) を参照してください。
例にある `$PROG_ID` は、`inject-run --hooks-json` が書いた file の `prog_id` です。

## 最小の例を試す

```sh
bpf-ninja -p "$PROG_ID" --func ninja_sessions -w sessions.pcap
bpf-ninja -p "$PROG_ID" --func ninja_sessions --list-params --members
bpf-ninja -p "$PROG_ID" --func ninja_sessions --arg-filter 'value->action==2' -w action2.pcap
```

1 行目は hook `ninja_sessions` に届いた packet をすべて取ります。
2 行目は hook の引数を一覧にし、3 行目は value の member で絞り込みます。

## hook に capture を付ける

hook を `--func` で指定すると、hook が呼ばれたときの packet だけを取れます。

- capture が packet を受け取るのは、プログラムが hook を呼んだときだけです。何が取れるかは rule で決まります。
- `--list-params` は hook の整数引数と pointer 引数を一覧にし、`--members` は member と scalar の参照先の式を表示します。
- `--arg-filter` では、key と value の member を選べます。hook が持っていれば `site` と `status` も選べます。call hook では `arg` と `ret` を選べ、型のある pointer の結果ではその先の field も選べます。読み方は [`ret` と `arg` の読み方を確かめる](inject-call-and-capture.md#ret-と-arg-の読み方を確かめる) にあります。
- `status.ret` と `status.flags` は、`status` の半分ずつを選びます。`status` と書くと `(u32)ret | flags << 32` の全体を比較するため、`status=0` は `BPF_EXIST` 付きの push のような flag 付きの成功には一致しません。詳細は [ヘルパーの結果で選ぶ](arg-member-filter.md#ヘルパーの結果で選ぶ) を参照してください。
- `--mode exit` を付けると、capture は hook から戻るときに動きます。記録される戻り値は hook のもので常に 0 であり、プログラムの action ではありません。記録する capture は、各コメントの先頭にこれを `return=0x00000000` と書きます。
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

capture は `3 packets captured` を報告します。tcpdump の 3 行はすべて宛先 port が 443 です。
最初の行は次のとおりです。

```text
20:31:00.340572 IP 10.0.0.1.40000 > 10.0.0.2.443: Flags [S], seq 0:10, win 0, length 10
```

- `value->action!=2` は port 80 を選びます。
- `value->port==be16(443)` は port 443 を選びます。`port` には network byte order の byte 列が入っているためです。記録された `value->port` は、格納された byte 列を host byte order の整数として表示し、`be16` の literal の形にはなりません。
- set も使えます。`--set 'ports=/sys/fs/bpf/ports,key(dport=arg:key->dport)' --arg-filter '@ports'` のように書きます。
- 比較、set の対応付け、読み取りの失敗については [関数の引数とメンバーで絞り込む](arg-member-filter.md) を参照してください。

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

### static な hook での読み取りを確かめる

XDP、tc、cgroup_skb、netfilter の static な hook では、kernel が context の直接の読み取りを拒否することがあります。
そのとき capture は、[static 関数を対象にする](cli/capture.md#static-関数を対象にする) と同じ経路で、`bpf_probe_read_kernel` を使って context と packet を読みます。
直接の読み取りが通る static 関数は、そのまま直接読みます。
この経路を使う前に、capture は static 関数のすべての呼び出しが第 1 引数にプログラムの context を渡していることを確かめます。
検査が拒否する場合は [呼び出し元が context を渡しているかを確かめる](cli/capture.md#呼び出し元が-context-を渡しているかを確かめる) にあります。
`inject-run` が生成し、`bpf-ninja:hook` の tag が付いた hook では、この検査を省きます。第 1 引数は、保存済みのプログラムの context です。
この経路では、tc、cgroup_skb、netfilter の hook は packet の線形ヘッドだけを取ります。tc の hook では、filter の式と `--tc-vlan-reinsert` を一緒に指定すると拒否されます。

## site を 1 つ選んで取る

`inject-run` が生成した hook は、複数の site (呼び出し箇所) から呼ばれることがあります。
`--site` は、そのうち 1 か所から呼ばれたときの packet だけを取ります。

```sh
sudo bpf-ninja -p "$PROG_ID" --hooks-json hooks.json \
  --site 'bpf_fib_lookup@xdp_fwd_main:41#2' -w fib.pcap
```

- `--hooks-json` には、`inject-run --hooks-json` が書いたファイルを指定します。`--site` には、そのファイルにある site の label か `pc` を指定します。
- `-p` は 1 つだけ指定し、`--func` は指定しません。bpf-ninja はその site を報告する hook を選び、`--arg-filter site==PC` を加えます。自分で指定した `--arg-filter` とは AND になります。
- ファイルにある `-p` のプログラムの `tag` が、ロード済みのプログラムの tag と一致するかを確かめます。一致しないときは、別のロードで書かれたファイルとしてエラーにします。
- `pc` はそのロードの中でだけ site を指します。そのため `--site` の capture は、`--no-follow` と同じく reload 後のプログラムを追いません。
- `#N` の付かない label が複数の site を指すときは、候補を表示してエラーにします。条件は AND でつながるので、1 回の capture で複数の site は選べません。
- `site` 引数を持たない hook はエラーになります。その hook は `--func` で指定してください。
- `--dump-asm` と `--mode xdp` では使用できません。

label の付け方と site の選び方は [一覧から site を選ぶ](inject-run-guide.md#一覧から-site-を選ぶ) を、hooks file の形式は [hooks file を読む](inject-reference.md#hooks-file-を読む) を参照してください。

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

## 判断材料を packet と一緒に記録する

inject した hook で取得するとき、その hook がどのような値で呼ばれたかを各 packet の pcapng コメントに記録します。
記録する内容は `--record` で選びます。

| 値 | 記録する内容 |
|---|---|
| `filter` (既定) | `--arg-filter` と `--set` のキーが読む引数とメンバー |
| `entry` | `site`、`status`、キー、値のうち hook にあるものです。キーと値はそれぞれ最大 `--record-max` バイトです。generic と dispatch の hook では `site` と `info` だけです |
| `none` | 記録しません。通常の pcap の形のままになります |

### どこで記録するか

- 既定では、`inject-run` が生成した hook だけで記録します。
  生成された hook には BTF の decl tag `bpf-ninja:hook` が付いているため、引数名が同じだけの通常の関数は通常の形のままになります。
- `--record filter` または `--record entry` を明示すると、すべての `--func` の対象で記録します。
- `-v` を付けると、記録する対象を表示します。
- gated capture、`--raw-dump`、`--arg-echo`、`--mode xdp`、`--dump-asm` では使用できません。
  明示するとエラーになり、既定値は自動で無効になります。
- 記録する対象は 255 個までです。これを超えると、明示した `--record` はエラーになり、既定値は無効になります。

### `filter` で記録する

- 各フィールドは 1 回だけ読み取り、その値ですべての条件を判定して記録します。記録された値は必ず条件を満たしています。
- 読み取るフィールドがなければ記録せず、通常の pcap の形のままになります。
- `bpf_*` 構造体に含まれるメンバーは、絞り込みには使えますが記録されません。`struct bpf_sock_tuple` の `tuple->ipv4.dport` がその例です。LPM trie のキー構造体と、引数の構造体の `bpf_fib_lookup` と `bpf_ct_opts` は例外で、記録されます。
  既定ではそのフィールドを記録対象から外し、`-v` で名前を表示します。`--record filter` を明示した場合はエラーになります。

### `entry` で記録する

- キーと値はマップの BTF を使って復号します。無名の構造体や共用体のメンバーは `--arg-filter` と同じ名前で出力します。
- 配列と名前付きの共用体は 16 進数で出力します。
- マップに BTF がないときは、generic hook と dispatch hook を除き、`key=` と `value=` に生のバイト列を 16 進数で出力します。
- `--record-max N` (既定 256、0 から 4096) は、キーと値それぞれの記録バイト数の上限です。
  `--record entry` のときだけ指定できます。
- 値渡しの整数は、全体を記録するか、まったく記録しないかのどちらかになります。
- ポインター、`bpf_*` 構造体 (`bpf_timer`、ロック、kptr を持つ構造体など)、およびそれらを含む配列や共用体は記録されません。
  uapi の LPM trie キー構造体である `bpf_lpm_trie_key`、`bpf_lpm_trie_key_hdr`、`bpf_lpm_trie_key_u8` と、引数の構造体の `bpf_fib_lookup` と `bpf_ct_opts` は記録されます。`bpf_ct_opts___local` のように `___` の付いた名前も同じです。
  プログラムが通常の整数フィールドに入れたアドレスは、整数として記録されます。
- untrusted な per-map hook の `const void *` のキーと値には、`inject-run` がマップから `bpf-ninja:key_size` と `bpf-ninja:value_size` の decl tag を付けます。
  `entry` はこれを読んで生のバイト列を 16 進数で記録します。
  タグが付くのは、全バイトが単純なデータであるか、その側にマップの BTF がないときだけです。ポインターや `bpf_*` フィールドを含むキーや値は記録されません。
- generic hook と dispatch hook は複数のマップを扱うため、サイズのタグがありません。
  `entry` は `site` (`info` の下位 32 ビット) と `info` 全体だけを `site=N info=0x...` として記録します。

### コメントの書式を読む

- 空白区切りの `名前=値` の並びです。
- 名前は `value->action`、`key->hdr.prefixlen`、`value[0]` のように、`--arg-filter` と同じ書き方です。
- 整数は 10 進数で出力します。符号付き整数は符号拡張されます。
- `status` は `(u32)ret | flags << 32` であるため、`--record entry` では `status=0x00000002fffffffe` のように `0x%016x` で出力します。`info` も `0x%016x` で出力します。どちらの値もそのまま `--arg-filter` に渡せます。`--record filter` では `status` と `info` もほかの整数と同じ 10 進数です。
- `status` 全体を比較するとフラグも比較されるため、`status==0` ではフラグ付きの成功を選べません。成功だけを選ぶには `:any` の操作で `status.ret==0` を使います。詳しくは [ヘルパーの結果で選ぶ](arg-member-filter.md#ヘルパーの結果で選ぶ) を参照してください。
- 読み取りに失敗したフィールドは `名前=?` になります。
- NULL 判定の対象は `value=null` または `value!=null` になります。
- `--record-max` で切り詰められた値は `value_bytes=4/8` (8 バイト中 4 バイトを記録) と出力されます。

### pcapng の interface を確かめる

- (プログラム, 関数) の組ごとに 1 つの pcapng interface を作ります。
  interface 名は関数名です。同じ関数名が複数のプログラムにあるときは `func@progid` になります。
- `epb_packetid` は付きません。
- 判定ごとの interface がないため、`--mode exit` では各コメントの先頭に関数の戻り値を `return=0x%08x` として出力します。
- コメントの最大長が `return=` を含めて pcapng の option 1 つ分 (65535 バイト) に収まらない場合、明示した `--record` はエラーになります。
  `entry` なら `--record-max` を下げ、`filter` なら条件のフィールドを減らしてください。既定値の場合は自動で無効になります。

### 記録の例を見る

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

## reload 後のプログラムを追う

loader が datapath を reload すると新しいプログラムがロードされますが、capture の observer は古いプログラムに付いたままです。
そこで、`inject-run` が生成した hook (`bpf-ninja:hook` の decl tag が付いた関数) への capture は、開始後にロードされた同じ種類 (XDP、tc、cgroup-skb、netfilter) のプログラムを追います。

- 開始時には、利用者が指定したプログラムだけに observer を attach します。
  その時点ですでに存在し、同じ hook を持つほかのプログラムには attach せず、gap も報告しません。
  開始後は、capture の target と同じ種類で同じ hook を持つすべての新しいプログラムを追います。`inject-run` のセッションや interface では区別しません。
  別の種類のプログラムが同じ名前の hook を持っていても、追跡も gap の報告も行いません。
- 新しいプログラムは 2 つの方法で見つけます。
  - `inject-run` から通知を受けます。capture は、開始時とその後 2 秒ごとに、同じ network namespace にあるすべての `inject-run` に接続します。`inject-run` は hook の追加に成功したプログラムを capture へ通知し、capture が attach を終えるまで loader を止めます。このプログラムは、observer が付く前には動きません。
    `--fail-closed` を付けない場合、変換に失敗して元のプログラムへ戻したロードには生成 hook がなく、通知も行われません。一致したすべてのロードへ hook を加えるかロードを拒否する必要がある場合は、`--fail-closed` を付けます。
    `inject-run` が待つのは、1 回のロードにつき全 capture の合計で 1 秒までです。1 秒を過ぎるとロードを先に進め、capture はその attach を遅れとして報告します。
    この待機は `inject-run` の単一の tracing thread 上で直列に実行されます。
    target のほかの thread は、supervisor が処理する停止点 (program または BTF のロード、signal、`--stop-every-syscall` での任意の system call) に達するまでは動き続け、その後は保持中のロードが解放されるまで待ちます。複数のロードが続くと、ロードごとの待機時間が累積します。
    timeout の後は接続を閉じ、capture は 2 秒ごとの走査で再接続します。
    再接続後の次のロードでは、その capture を再び 1 秒まで待ちます。
  - 20 ms ごとに program ID を監視します。別の network namespace にある `inject-run` や、32 個の socket がすべて使われていた `inject-run` のプログラムは、この方法で見つけます。
    開始時に接続できる `inject-run` がなければ、capture は `following N generated hook(s) by polling: no inject-run is reachable in this network namespace, ...` を出力します。
- 新しいプログラムの record は、その hook 名を持つ最初の `-p` target と同じ pcapng interface、counter、ring に入ります。
  `--arg-filter`、`--set`、`--record` は新しいプログラムの BTF に対して解決し直します。
- 対象は、`--mode` を 1 つだけ使う capture です。入口と出口の両方に一致させる capture と、hook と同じ名前を持つだけの関数は追いません。
- `--no-follow` を付けると、開始時に指定したプログラムだけに観測範囲を制限します。
- `--site` を付けた capture も、reload 後のプログラムを追いません。

### 別の observer と排他にする

follower を attach できるのは、プログラム上の tracing link がすべて同じ capture の所有物である場合だけです。
link の一覧を完全に読み取れない場合は、別の observer があるものとして扱います。
capture は link を読む前に `/run/bpf-ninja/follow.lock` の排他 advisory lock を取り、そのプログラムに対する同じ capture の attach がすべて終わるまで保持します。
following には書き込み可能な `/run/bpf-ninja` directory が必要です。
lock の待機上限は 1 秒です。取得できなければ何も attach せず、`observed_by_other` の gap を報告します。
異なる mount namespace の capture はこの lock を共有しません。
別のツールは advisory lock に従わない場合がありますが、すでに付いている tracing link は follower を拒否する理由になります。

同じプログラムの hook を追う 2 つの capture は、同じ hook でも異なる hook でも、reload 後の新しいプログラムでは互いに排他となります。
先に到着した capture だけが attach し、もう一方は `observed_by_other` を報告して `incomplete` で終わります。
先着した capture が終了しても、後着の capture はそのプログラムを引き継ぎません。
1 つのプログラムの全 hook は、1 つの capture でまとめて追います。

### 追えなかったプログラムを知る

ID の監視では loader を止められないため、この方法で見つけたプログラムは observer が付く前に動くことがあります。
2 回の監視の間にロードと解放が終わった短命なプログラムも見つけられず、この場合を観測できるのは supervisor がロードを保持したときだけです。
capture は、遅れた attach と下の表の理由で観測できないプログラムを stderr に 1 行ずつ報告し、終了時の `capture status` は `incomplete` になります。

```
warning: FOLLOW GAP: prog=412 func=ninja_sessions reason=late unobserved_ms=23
```

| `reason` | 意味 |
|---|---|
| `late` | ロードから `unobserved_ms` ミリ秒後に observer が付き、その間 loader は止まっていませんでした。ID の監視で見つけた場合と、`inject-run` が待つのをやめた場合です。その間の hook の呼び出しは capture に入りません。 |
| `attach_failed` | プログラムを読み取れない、observer をロードまたは attach できない、または follower lock を準備できませんでした。直前の行にエラーが出ます。読み取れないプログラムは、後続 ID の走査を止めずに再試行します。再試行で observer を attach できた場合は、ロードからの時間を含む `late` gap を報告します。先にプログラムが消えた場合と、capture の終了時にも読み取れない場合は、`func=unknown` として 1 回だけ報告します。 |
| `filter_unresolved` | `--arg-filter` や `--set` のキーが指す引数やメンバーが、新しいプログラムの hook にありません。このプログラムは観測されません。 |
| `layout_changed` | 新しいプログラムの hook の `--record` の内容が、合流先の interface を持つ最初の target と異なる形に復号されます。このプログラムは観測されません。 |
| `observed_by_other` | 別の capture またはツールの tracing link がある、link の一覧を完全に読み取れない、または follower lock を 1 秒以内に取得できませんでした。この capture はプログラムへ何も attach しません。 |

観測されないプログラムの `unobserved_ms` は、ロードから報告までの時間になります。ロード時刻も読み取れない場合は、最初の読み取り失敗から報告までの時間になります。
gap があっても capture と loader は止まらず、終了コードは 0 のままです。
observer を attach できなくても、`--fail-closed` の有無にかかわらずロードは拒否されません。
開始時の attach がすべて成功し、後からロードされたプログラムがすべて loader の停止中に attach できた capture は、`complete` かつ `follow_gaps=0` で終わります。
hook を追う capture の `capture status` の行には、末尾に `follow_attached`、`follow_held`、`follow_gaps`、`follow_gap_ms` が付きます。各 field の意味は [キャプチャの完了と損失の指標](capture-lifecycle.md) を参照してください。
`follow_attached` は現在 attach されている follower observer の数です。reload に伴う増加を確認できます。

### 長い capture で使う資源を見積もる

observer は target program をロードされたままにします。
そのため、target が置き換えたプログラムを含め、capture が観測したすべてのプログラムは capture の終了まで残ります。
それらのプログラムだけが参照する map も残ります。
多数の reload をまたぐ長時間の capture では、再起動して古い observer を detach し、プログラムと map を解放できるようにする必要があります。
follow が有効な filter 記録では follower 用の snapshot key を 1,024 個使えます。`--no-follow` ではこの領域を予約しません。
key 1 個の per-CPU map value は `8 × 記録する field 数 × possible CPU 数` byte です。これに kernel の map 管理領域が加わります。
field 数が上限の 32 個なら、1,024 個の key を合わせた follower 用領域は possible CPU 当たり 256 KiB です。16 CPU では 4 MiB、192 CPU では 48 MiB になります。field が 1 個なら possible CPU 当たり 8 KiB になります。
追跡するプログラムが増えて key を使い切ると、次の attach は失敗します。`attach_failed` の gap が報告され、status は `incomplete` になります。

[scripts/test/follow](../../scripts/test/follow/README.md) は、traffic を流している間にプログラムを置き換えます。ロードを止める場合、監視で見つける場合、filter を解決できない場合、2 つの capture が競合する場合を確かめます。

ロードを止めて capture を待つ `inject-run` 側の診断は [stderr の診断を読む](inject-operations.md#stderr-の診断を読む) にあります。
