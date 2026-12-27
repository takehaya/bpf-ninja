# 生成したフックでパケットを取得する

<a id="生成した-hook-で-packet-を取る"></a>`inject-run` が加えた hook はプログラムの `ctx` を第 1 引数に取ります。
そのため bpf-ninja の capture はプログラムのほかの関数と同じように hook に attach でき、hook が呼ばれるたびにそのパケットを pcap に書きます。
このページでは hook に capture を付ける手順、1 つの site だけで取る方法、判断材料をパケットと一緒に記録する方法、reload 後のプログラムを追う動作を説明します。

hook の作り方は [inject-run でロード時に hook を追加する](inject-run-guide.md) を、call hook の引数は [プログラムの入口と helper、kernel 関数の呼び出しを観測する](inject-call-and-capture.md) を参照してください。
例にある `$PROG_ID` は `inject-run --hooks-json` が書いたファイルの `prog_id` です。

## 最小の例を試す

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_sessions -w sessions.pcap
sudo bpf-ninja -p "$PROG_ID" --func ninja_sessions --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func ninja_sessions --arg-filter 'value->action==2' -w action2.pcap
```

`ninja_sessions` は `sessions` マップに対して生成された hook の例です。チュートリアルの例で生成される `ninja_recent_push` を使うコマンドは下の節にあります。
1 行目は hook `ninja_sessions` に届いたパケットをすべて取り、2 行目は引数を一覧にし、3 行目は value のメンバーで絞り込みます。

## hook に capture を付ける

hook を `--func` で指定すると、プログラムが hook を呼んだときのパケットだけを取れます。
何が取れるかは rule で決まります。
L3 開始のプログラム (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) の `--func` レコードには Ethernet ヘッダがありません。
`sk-skb` と `sk-msg` の `--func` レコードは `DLT_USER0` (147) の L7 ペイロードバイト列です。

capture で使う主なオプションと指定は次のとおりです。

| 指定 | 動作 |
|---|---|
| `--list-params`、`--members` | `--list-params` は hook の整数引数とポインター引数を一覧にし、`--members` はメンバーと scalar の参照先の式を表示します。 |
| `--arg-filter` | key と value のメンバー、hook が持っていれば `site` と `status` を選べます。call hook では `arg` と `ret`、型のあるポインターの結果ではその先のフィールドも選べます。読み方は [`ret` と `arg` の読み方を確かめる](inject-call-and-capture.md#ret-と-arg-の読み方を確かめる) にあります。 |
| `status.ret`、`status.flags` | `status` の半分ずつを選びます。`status` と書くと `(u32)ret \| flags << 32` の全体を比較するため、`status=0` は `BPF_EXIST` 付きの push のようなフラグ付きの成功には一致しません。詳細は [ヘルパーの結果で選ぶ](arg-member-filter.md#ヘルパーの結果で選ぶ) を参照してください。 |
| `--mode exit` | hook から戻るときに動きます。記録される戻り値は hook のもので常に 0 であり、プログラムの action ではありません。記録を行う capture は各コメントの先頭に `return=0x00000000` と書きます。 |

[例で一通りの流れを確かめる](inject-run-guide.md#例で一通りの流れを確かめる) でロードしたプログラムでは、次のようになります。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_recent_push -v -c 3 -w push.pcap
```

```
attach target: prog id=2 func="ninja_recent_push"
capturing (prog "ninja_recent_push" id=2, mode=entry, sharded, 2 shards via ringbuf.Reader)...

3 packets captured
```

- この例の rule は `peek` なので、`ninja_seen_peek` で取れるのは bloom filter がまだ見ていない長さのパケットだけです。4 つの長さがすべて入った後は何も取れません。すべての peek を取るには `peek:any` を使います。
- `--arg-filter site=24` は pc 24 の push を残し、`--arg-filter status.ret==0` は成功した呼び出しを残します。
- この loader のパケットは 0 で埋められているため、`tcpdump` は切り詰められたフレームとして表示します。

### key と value で絞り込む

value が `struct pol { __u32 action; __u16 port; }` である hash map を例にします。
生成された型付きの hook の引数を調べてから、value で絞り込みます。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_policies --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func ninja_policies \
  --arg-filter 'value->action==2' -c 3 -w action2.pcap
```

リポジトリ内の [引数メンバー絞り込み用テストフィクスチャ](../../scripts/test/argmember/) はこのようなマップを `inject-run` の下でロードし、`BPF_PROG_TEST_RUN` でポート 443、80、22 宛ての TCP パケットを送ります。
ポート 443 と 80 には action が 2 と 1 のエントリがあり、ポート 22 は見つかりません。
カーネル 7.0.13 では、引数の一覧に次の行が含まれます。

```text
  value: const struct pol * (arg index 3)
    value->action  __u32  off 0  size 4  unsigned  filterable
    value->port  __u16  off 4  size 2  unsigned  filterable
```

capture は `3 packets captured` を報告し、tcpdump の 3 行はすべて宛先ポートが 443 です。
最初の行は次のとおりです。

```text
20:31:00.340572 IP 10.0.0.1.40000 > 10.0.0.2.443: Flags [S], seq 0:10, win 0, length 10
```

- `value->action!=2` はポート 80 を選びます。
- `value->port==be16(443)` はポート 443 を選びます。`port` には network byte order のバイト列が入っているためです。記録された `value->port` は格納されたバイト列を host byte order の整数として表示し、`be16` のリテラルの形にはなりません。
- pin 済みの eBPF Map を `--set` で参照して絞り込むこともできます。
- 比較、set の対応付け、読み取りの失敗については [関数の引数とメンバーで絞り込む](arg-member-filter.md) を参照してください。

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_policies \
  --set 'ports=/sys/fs/bpf/ports,key(dport=arg:key->dport)' --arg-filter '@ports' -w ports.pcap
```

bloom filter と queue のように scalar へのポインターを取る hook では、添字 0 で値を読みます。
`ninja_seen_peek` や `ninja_recent_push` では `--arg-filter 'value[0]==64'` を使い、すべての長さが bloom filter に入った後も値の検査を続けるには `peek:any` を使います。
例の loader は queue に大きさ 0 の BTF の key を与えているため、queue の value の型 `__u64` がマップの作成後も残ります。
この key がないと loader は BTF なしで queue の作成をやり直し、hook は value を型のないバイト列として表すため `[0]` を使えません。

lookup の miss を取るには hook の形に注意します。
型付きの lookup hook は hit のときだけ呼ばれ、`_miss` の hook には `value` 引数がありません。
`--arg-filter 'value==null'` で miss を取るには `lookup:any` を指定した dispatch hook を使い、hit だけを value を参照せずに選ぶには `value!=null` を使います。

global な hook の `arg:untrusted` のポインターを拒否するカーネルでは、`inject-run` がその hook を自動で static にします。
test matrix の中では 6.1、6.6、6.12、6.15 がこれに当たり、`"static_untrusted": true` を書くと常に static になります。

### static な hook での読み取りを確かめる

対応する全 11 種の static な hook では、カーネルが context の直接の読み取りを拒否することがあります。
そのとき capture は [static 関数を対象にする](cli/capture.md#static-関数を対象にする) と同じ経路で、`bpf_probe_read_kernel` を使って context とパケットを読みます。
直接の読み取りが通る static 関数はそのまま直接読みます。

この経路を使う前に、capture は static 関数のすべての呼び出しが第 1 引数にプログラムの context を渡していることを確かめます。
検査が拒否する場合は [呼び出し元が context を渡しているかを確かめる](cli/capture.md#呼び出し元が-context-を渡しているかを確かめる) にあります。
`inject-run` が生成し、`bpf-ninja:hook` のタグが付いた hook では、第 1 引数が保存済みのプログラムの context であるためこの検査を省きます。
この経路では、`sk_buff` 系の hook はパケットの線形ヘッドだけを取ります。tc と socket-filter の hook では、フィルタの式と `--tc-vlan-reinsert` を一緒に指定すると拒否されます。

## site を 1 つ選んで取る

`inject-run` が生成した hook は、複数の site (呼び出し箇所) から呼ばれることがあります。
`--site` はそのうち 1 か所から呼ばれたときのパケットだけを取ります。

```sh
sudo bpf-ninja -p "$PROG_ID" --hooks-json hooks.json \
  --site 'bpf_fib_lookup@xdp_fwd_main:41#2' -w fib.pcap
```

- `--hooks-json` には `inject-run --hooks-json` が書いたファイルを指定します。`--site` にはそのファイルにある site のラベルか `pc` を指定します。
- `-p` は 1 つだけ指定し、`--func` は指定しません。bpf-ninja はその site を報告する hook を選び、`--arg-filter site==PC` を加えます。自分で指定した `--arg-filter` とは AND になります。
- ファイルにある `-p` のプログラムの `tag` が、ロード済みのプログラムの tag と一致するかを確かめます。一致しないときは、別のロードで書かれたファイルとしてエラーにします。
- `pc` はそのロードの中でだけ site を指します。そのため `--site` の capture は `--no-follow` と同じく reload 後のプログラムを追いません。
- `#N` の付かないラベルが複数の site を指すときは、候補を表示してエラーにします。条件は AND でつながるので、1 回の capture で複数の site は選べません。
- `site` 引数を持たない hook はエラーになります。その hook は `--func` で指定してください。
- `--dump-asm` と `--mode xdp` では使用できません。

ラベルの付け方と site の選び方は [一覧から site を選ぶ](inject-run-guide.md#一覧から-site-を選ぶ) を、hooks ファイルの形式は [hooks file を読む](inject-reference.md#hooks-file-を読む) を参照してください。

`--site` が拒否したときの診断は次のとおりです。

| 診断 | 原因 |
|---|---|
| `--site: FILE has no program with prog_id N` | hooks ファイルに `-p` のプログラムがありません |
| `--site: FILE lists prog_id N with tag X but the loaded program has tag Y; the file is from another load` | hooks ファイルの `tag` がロード済みのプログラムの tag と違います。ファイルは別のロードのものです |
| `--site: no site "L" in program N` | そのラベルまたは `pc` の site がプログラムにありません |
| `--site: "L" names N sites; give one of L#1 L#2 ...` | suffix のないラベルが複数の site を指しています。引数のフィルタは AND でつながり、`site==A \|\| site==B` を表せません |
| `--site: "L" names one site; give L#N` | suffix のないラベルが、hook の付いた 1 つの site だけを指しています。[一覧から site を選ぶ](inject-run-guide.md#一覧から-site-を選ぶ) の rule での `bpf_fib_lookup@xdp_fwd_main:41` がその例です |
| `--site: hook "H" is a KIND hook, which has no site parameter; capture it with --func H` | hook に `site` 引数がありません。hooks ファイルにその hook の `site_param` が含まれていません |
| `--site: FILE is a version N hooks file, written by an older build without site_param; write it again with this build's inject-run --hooks-json` | hooks ファイルのバージョンが 2 か 1 であるか、`version` がなく 0 として読まれました |
| `--site: FILE: unsupported version N` | hooks ファイルのバージョンが対応しているものより新しいです |

## 判断材料を packet と一緒に記録する

inject した hook で取得するとき、その hook がどのような値で呼ばれたかを各パケットの pcapng コメントに記録します。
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
  通常の static 関数で [引数の位置](arg-member-filter.md#引数がレジスターから落ちていないか確かめる) を確認できない場合は、attach 前にエラーになります。
- `-v` を付けると、記録する対象を表示します。
- gated capture、`--raw-dump`、`--arg-echo`、`--mode xdp`、`--dump-asm` では使用できません。
  明示するとエラーになり、既定値は自動で無効になります。
- 記録する対象は 255 個までです。これを超えると、明示した `--record` はエラーになり、既定値は無効になります。

### `filter` で記録する

- 各フィールドは 1 回だけ読み取り、その値ですべての条件を判定して記録します。記録された値は必ず条件を満たしています。
- 読み取るフィールドがなければ記録せず、通常の pcap の形のままになります。
- `struct bpf_sock_tuple` の `tuple->ipv4.dport` のように `bpf_*` 構造体に含まれるメンバーは、絞り込みには使えますが記録されません。LPM trie のキー構造体と、引数の構造体の `bpf_fib_lookup` と `bpf_ct_opts` は例外で、記録されます。既定ではそのフィールドを記録対象から外し、`-v` で名前を表示します。`--record filter` を明示した場合はエラーになります。

### `entry` で記録する

キーと値はマップの BTF を使って復号します。
無名の構造体や共用体のメンバーは `--arg-filter` と同じ名前で出力し、配列と名前付きの共用体は 16 進数で出力します。
マップに BTF がないときは、generic hook と dispatch hook を除き、`key=` と `value=` に生のバイト列を 16 進数で出力します。
`--record-max N` (既定 256、0 から 4096) はキーと値それぞれの記録バイト数の上限であり、`--record entry` のときだけ指定できます。
値渡しの整数は、全体を記録するか、まったく記録しないかのどちらかになります。

ポインター、`bpf_*` 構造体 (`bpf_timer`、ロック、kptr を持つ構造体など)、およびそれらを含む配列や共用体は記録されません。
ただし、uapi の LPM trie キー構造体である `bpf_lpm_trie_key`、`bpf_lpm_trie_key_hdr`、`bpf_lpm_trie_key_u8` と、引数の構造体の `bpf_fib_lookup` と `bpf_ct_opts` は記録されます。
`bpf_ct_opts___local` のように `___` の付いた名前も同じです。
プログラムが通常の整数フィールドに入れたアドレスは整数として記録されます。

untrusted な per-map hook の `const void *` のキーと値には、`inject-run` がマップから `bpf-ninja:key_size` と `bpf-ninja:value_size` の decl tag を付け、`entry` はこれを読んで生のバイト列を 16 進数で記録します。
これらのタグが付くのは全バイトが単純なデータであるか、その側にマップの BTF がないときだけであり、ポインターや `bpf_*` フィールドを含むキーや値は記録されません。
generic hook と dispatch hook は複数のマップを扱うためサイズのタグがなく、`entry` は `site` (`info` の下位 32 ビット) と `info` 全体だけを `site=N info=0x...` として記録します。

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

次はリポジトリ内の [記録機能テストフィクスチャ](../../internal/program/record_kernel_test.go) での例です。
この fixture のプログラムは `pols` を lookup して update し、読み取り専用のマップ `ro` を lookup します。
`ro` の hook は static です。
出力はカーネル 7.0.13 のものです。

```sh
sudo bpf-ninja -p "$PROG_ID" --func rec_pols --arg-filter 'value->pol_rc>=3' \
  --arg-filter 'key->policy_index<=9' -c 2 -w filter.pcapng
sudo bpf-ninja -p "$PROG_ID" --func rec_pols --func rec_pols_update --func rec_ro \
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
- 値でパケットを選ぶには `-Y 'frame.comment matches "value->pol_rc=3( |$)"'` を使います。`contains` では `value->pol_rc=30` にも一致します。
- `filter` は条件が検査した値を記録します。`entry` は hook でフィールドを読むため、filter が検査していないフィールドは、並行して変わるマップのエントリと食い違うことがあります。
- `entry` はマップの value 全体をファイルに書きます。value にホストの外へ出したくないデータがあるときは、`filter` を使うか `--record-max` を小さくしてください。

## reload 後のプログラムを追う

loader が datapath を reload すると新しいプログラムがロードされますが、capture の observer は古いプログラムに付いたままです。
そのため、`inject-run` が生成した `bpf-ninja:hook` 付き hook への capture は、開始後にロードされた同じ hook 種別のプログラムを追います。

開始時は利用者が指定したプログラムだけに observer を attach し、同じ hook を持つ既存の他プログラムには attach せず gap も報告しません。
開始後は、`inject-run` のセッションや interface に関係なく、target と同じ種類で同じ hook を持つすべての新しいプログラムを追います。
別の種類のプログラムが同じ名前の hook を持っていても、追跡も gap の報告も行いません。

新しいプログラムは次の 2 つの方法で見つけます。

| 見つけ方 | 動作 |
|---|---|
| `inject-run` からの通知 | capture は開始時とその後 2 秒ごとに、同じ network namespace のすべての `inject-run` に接続します。`inject-run` は hook を追加したプログラムを通知し、capture とカウンタの attach を待つ間、最長 1 秒間 loader を止めます。`--fail-closed` なしで元のプログラムへ戻したロードは通知されないため、拒否が必要なら `--fail-closed` を付けます。 |
| 20 ms ごとのプログラム ID の監視 | 別の network namespace にある `inject-run` や、32 個のソケットがすべて使われていた `inject-run` のプログラムはこの方法で見つけます。開始時に接続できる `inject-run` がなければ、capture は `following N generated hook(s) by polling: no inject-run is reachable in this network namespace, ...` を出力します。 |

追跡の動作と対象範囲には次の決まりがあります。

- 新しいプログラムのレコードは、その hook 名を持つ最初の `-p` target と同じ pcapng interface、カウンタ、ring に入ります。`--arg-filter`、`--set`、`--record` は新しいプログラムの BTF に対して解決し直します。
- 対象は `--mode` を 1 つだけ使う capture です。入口と出口の両方に一致させる capture と、hook と同じ名前を持つだけの関数は追いません。
- `--no-follow` を付けると、開始時に指定したプログラムだけに観測範囲を制限します。
- `--site` を付けた capture も、reload 後のプログラムを追いません。

`inject-run` がロードを保持するのは、1 回のロードにつきすべての capture とカウンタを合わせて 1 秒までです。1 秒を過ぎるとロードを先に進め、capture はその attach を遅れとして報告します。タイムアウトの後は接続を閉じ、capture は 2 秒ごとの走査で再接続します。再接続後の次のロードでは、その capture を再び 1 秒まで待ちます。

この待機は `inject-run` の単一の tracing スレッド上で直列に実行されます。target の他スレッドは、停止点 (program または BTF のロード、signal、`--stop-every-syscall` でのシステムコール) まで動き続けます。そこに達すると、保持中のロードが解放されるまで待ちます。複数のロードが続くと、ロードごとの待機時間が累積します。

### 別の observer と排他にする

capture もフォアグラウンドの `--stat` も、新しいプログラムごとに tracing link を調べます。
接続できた `inject-run` が自分の[カウンタ](cli/stat.md)のものとして返した ID の link を除きます。
残りがすべて自分の link である場合だけ、そのプログラムに追従します。
link の一覧を完全に読み取れない場合は、別の observer があるものとして扱います。
capture は link を読む前に `/run/bpf-ninja/follow.lock` の排他 advisory lock を取り、そのプログラムに対する同じ capture の attach がすべて終わるまで保持します。

カーネル 6.19 から 7.2.5 では、tail call を使うプログラムに対して、関数ごとの検査も行います。
`inject-run` のカウンタは入口だけを観測するので（fentry）、同じ hook で capture できます。
`--mode exit` の capture がその hook の出口を観測している間は、`stat reattach` も `stat add --replace` もその hook のカウンタを外しません。

following には書き込み可能な `/run/bpf-ninja` ディレクトリが必要です。
ロックの待機上限は 1 秒であり、取得できなければ何も attach せず、`observed_by_other` の gap を報告します。
異なる mount namespace の capture はこのロックを共有しません。
別のツールは advisory lock に従わない場合がありますが、すでに付いている tracing link は follower を拒否する理由になります。

同じプログラムの hook を追う 2 つの capture は、同じ hook でも異なる hook でも、reload 後の新しいプログラムでは互いに排他となります。
先に到着した capture だけが attach し、もう一方は `observed_by_other` を報告して `incomplete` で終わります。
先着した capture が終了しても、後着の capture はそのプログラムを引き継ぎません。
1 つのプログラムの全 hook は 1 つの capture でまとめて追います。

### 追えなかったプログラムを知る

ID の監視では loader を止められないため、この方法で見つけたプログラムは observer が付く前に動くことがあります。
2 回の監視の間にロードと解放が終わった短命なプログラムも見つけられず、この場合を観測できるのは `inject-run` がロードを保持したときだけです。
capture は、遅れた attach と下の表の理由で観測できないプログラムを stderr に 1 行ずつ報告し、終了時の `capture status` は `incomplete` になります。

```
warning: FOLLOW GAP: prog=412 func=ninja_sessions reason=late unobserved_ms=23
```

| `reason` | 意味 |
|---|---|
| `late` | ロードから `unobserved_ms` ミリ秒後に observer が付き、その間 loader は止まっていませんでした。ID の監視で見つけたときや、`inject-run` が待つのをやめたときに起きます。その間の hook の呼び出しは capture に入りません。 |
| `attach_failed` | プログラムの読み取り、observer のロードまたは attach、あるいは follower lock の準備に失敗し、直前の行にエラーが出ます。読み取れないプログラムは後続 ID の走査を止めずに再試行します。再試行で observer を attach できた場合は、ロードからの時間を含む `late` gap を報告します。先に消えた場合や終了時にも読み取れない場合は `func=unknown` として 1 回だけ報告します。 |
| `filter_unresolved` | `--arg-filter` や `--set` のキーが指す引数やメンバーが、新しいプログラムの hook にありません。このプログラムは観測されません。 |
| `layout_changed` | 新しいプログラムの hook の `--record` の内容が、合流先の interface を持つ最初の target と異なる形に復号されます。このプログラムは観測されません。 |
| `observed_by_other` | 別の capture またはツールの tracing link がある、link の一覧を完全に読み取れない、または follower lock を 1 秒以内に取得できませんでした。この capture はプログラムへ何も attach しません。 |

観測されないプログラムの `unobserved_ms` は、ロードから報告までの時間になります。ロード時刻も読み取れない場合は、最初の読み取り失敗から報告までの時間になります。
gap があっても capture と loader は止まらず、終了コードは 0 のままです。
observer を attach できなくても、`--fail-closed` の有無にかかわらずロードは拒否されません。

開始時の attach がすべて成功し、後からロードされたプログラムがすべて loader の停止中に attach できた capture は、`complete` かつ `follow_gaps=0` で終わります。
hook を追う capture の `capture status` の行には末尾に `follow_attached`、`follow_held`、`follow_gaps`、`follow_gap_ms` が付きます。各フィールドの意味は [キャプチャの完了と損失の指標](capture-lifecycle.md) を参照してください。
`follow_attached` は現在 attach されている follower observer の数であり、reload に伴う増加を確認できます。

### 長い capture で使う資源を見積もる

observer は対象プログラムをロード済みの状態に保ちます。
そのため、対象プログラムが置き換えたプログラムを含め、capture が観測したすべてのプログラムは capture が終了するまで残ります。
それらのプログラムだけが参照しているマップも残ります。
多数の reload をまたぐ長時間の capture では、再起動して古い observer を detach し、プログラムとマップを解放できるようにする必要があります。

follow が有効な filter 記録では follower 用に 1,024 個の snapshot key を予約し、`--no-follow` では予約しません。
key 1 個当たりの per-CPU map value は `8 × 記録する field 数 × possible CPU 数` バイトで、カーネルのマップ管理領域が加わります。
上限の 32 フィールドでは 1,024 個で possible CPU 当たり 256 KiB (16 CPU で 4 MiB、192 CPU で 48 MiB)、1 フィールドでは 8 KiB です。
追跡対象が増えて key を使い切ると次の attach は失敗し、`attach_failed` の gap が報告されて status は `incomplete` になります。

リポジトリ内の [reload 追跡テストフィクスチャ](../../scripts/test/follow/README.md) は、トラフィックを流している間にプログラムを置き換えます。ロードを止める場合、監視で検出する場合、filter を解決できない場合、2 つの capture が競合する場合を確かめます。

ロードを止めて capture を待つ場合の `inject-run` 側の診断は [stderr の診断を読む](inject-operations.md#stderr-の診断を読む) にあります。
