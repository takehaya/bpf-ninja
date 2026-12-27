# inject-run でロード時に hook を追加する

`bpf-ninja inject-run` は BPF ローダーを ptrace の下で起動し、ルールで選んだネットワーク BPF プログラムをロード時に書き換えます。
対応するのは全 11 種類の hook (15 の `ebpf.ProgramType`) です。
対象は `XDP`、`SCHED_CLS`/`SCHED_ACT` (tc)、`CGROUP_SKB`、`NETFILTER`、`LWT_IN`/`LWT_OUT`/`LWT_XMIT`/`LWT_SEG6LOCAL` です。
さらに `FLOW_DISSECTOR`、`SK_REUSEPORT`、`SOCKET_FILTER`、`SOCK_OPS`、`SK_SKB`、`SK_MSG` にも対応します。
書き換えたプログラムは、ルールが選んだ場所で hook 関数を呼び出します。

| hook を置く場所 | rule の key |
|---|---|
| map の呼び出しの直後 | `map`、`auto` |
| プログラムの入口 | `entry` |
| 失敗した tail call の直後 | `tail_calls` |
| 選んだ helper と kernel 関数の呼び出しの直後 | `calls` |

hook では [呼び出しを数える](cli/stat.md#inject-run-でロード時から数える) ほか、`--func` でパケットを取得したり、自作の fentry observer を付けたりできます。
lookup が使った key、失敗した update、route lookup の結果など、プログラムが map と呼び出しで何をしているかを確認できます。
ローダーやそのソース、オブジェクトファイルを変更する必要はありません。
ローダーは `bpf(2)` を直接呼ぶ Go プログラムでも、C のローダーでも構いません。

`inject-run` は実験的な機能であり、Linux x86-64 でのみ動作します。
置き換える命令列のすべての呼び出しをその対象と対応付けできる場合、`pkg/injectcheck` のチェッカはその命令列を渡す `BPF_PROG_LOAD` の実行前に命令列を検査します。
対応付けできない `callx` の扱いは [ロード直前の検査の範囲を知る](inject-operations.md#ロード直前の検査の範囲を知る) を参照してください。

このページでは呼び出しの一覧からルールを作り、hook を付けてロードするまでを説明します。
その先の作業は次のページにあります。

| 目的 | ページ |
|---|---|
| プログラムの入口、失敗した tail call、helper と kernel 関数の呼び出しを観測する | [プログラムの入口と helper、kernel 関数の呼び出しを観測する](inject-call-and-capture.md) |
| hook に届いた packet を取り、判断材料を記録し、reload 後も追う | [生成したフックでパケットを取得する](inject-hook-capture.md) |
| 集計、CPU ID、経過時間を自作の observer で取る | [自作の observer を付ける](inject-observers.md) |
| 診断を読み、失敗時の動作、検証、制約、kernel の要件を確かめる | [失敗を診断し、検証と制約を確かめる](inject-operations.md) |
| BTF のない map の hook 引数に型を補う | [Loader の ELF から map の型を補う](inject-map-types.md) |
| flag、rule の key、hooks file、lookups file の全項目を調べる | [inject-run のリファレンスを引く](inject-reference.md) |

## なぜ hook を挿入するのか

fentry は関数の入口に、fexit は出口にしか付けられません。
関数の途中の 1 行や、特定の呼び出しだけを選んで付けることはできません。
そこで `inject-run` は、選んだ呼び出しの直後に、空の関数と同じ働きをする hook の呼び出しを挿入します。
その hook の入口に observer を付けると、直前の呼び出しの結果を引数から読めます。

たとえば `auto` で名前の先頭を `ninja` にしたとき、lookup が hit した場合の処理を C で表すと次のようになります。

```c
// 挿入前
value = bpf_map_lookup_elem(&sessions, &key);

// 挿入後
value = bpf_map_lookup_elem(&sessions, &key);
if (value)
    ninja_sessions(ctx, 42, &key, value);
```

`42` は元の呼び出しの命令番号で、引数 `site` に渡します。
2 か所で `sessions` を lookup すると、hit したときにどちらも `ninja_sessions` を呼び、`site` の値で場所を区別できます。
通常、`auto` では map と操作の組ごとに、`calls` では呼び出し先ごとに hook に名前が付きます。
miss 専用の hook や複数の操作で共有する hook は [hook の名前と引数](inject-reference.md#hook-の名前と引数を知る) を参照してください。

## hook とカウンタはいつまで残るか

`inject-run` は、起動したローダーと追跡中の子プロセスがすべて終了するまで動きます。
ロード直後にローダーが終了すると、`inject-run` に指定した [カウンタ](cli/stat.md#inject-run-でロード時から数える) も `inject-run` の終了とともに消えます。
プログラムがカーネルに残っている間は、挿入した hook も残ります。
その hook で新たに数え始めるには `sudo bpf-ninja -p ID --func HOOK --stat calls --no-follow` を使います。

ローダーが動き続けてプログラムを入れ替える場合、カウンタが付いている間は古いプログラムも map とともにカーネルに残ります。
[`sudo bpf-ninja stat reattach`](cli/stat.md#使われなくなったプログラムを解放する) を使うと、それまでの数を残したまま、使われなくなったプログラムを解放できます。
使用中のプログラムでは、カウンタを付け直す間だけ数えられません。
`sudo bpf-ninja stat del HOOK@PROGRAM` で最後の数を読むと、そのカウンタが保持していた全世代のプログラムへの参照が外れます。
ほかに参照がなくなれば、カーネルはプログラムと map を解放できます。

## 3 つの手順で始める

root で実行します。

```sh
# 1. ローダーがロードするプログラムと、すべての map、helper、カーネル関数、tail call の呼び出しを一覧にする。何も書き換えない。
sudo bpf-ninja inject-run --lookups-json lookups.json -- ./loader

# 2. 生成されたルールを取り出し、不要な名前を消してから hook 付きでロードする。
jq '[.programs[].rule | values]' lookups.json > rules.json
sudo bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ./loader

# 3. ローダーの実行中に別のターミナルから、hook に届いたパケットを取得する。
PROG_ID=$(jq '.programs[0].prog_id' hooks.json)
HOOK=$(jq -r '.programs[0].hooks[0].name' hooks.json)
sudo bpf-ninja -p "$PROG_ID" --func "$HOOK" -c 10 -w hook.pcap
```

- 手順 1 はローダーがロードするプログラムと、その map、helper、カーネル関数、tail call の呼び出しを一覧にします。何も書き換えません。
- 手順 2 は一覧に含まれる生成されたルールを取り出し、hook を付けてロードします。観測しない名前はルールから消します。
- 手順 3 はローダーの実行中に別のターミナルから、hook に届いたパケットを取得します。

生成されたルールは entry 関数の名前でプログラムを選びます。
この名前は [制約](inject-operations.md#制約を確かめる) に挙げる場合に一致しないことがあります。
どのロードにも一致しないルールは hook を追加せず、何も出力しません。そのとき hooks ファイルにはプログラムが 1 つも載りません。

## 例で一通りの流れを確かめる

小さな XDP プログラムを使い、map の呼び出しの一覧から hook 付きのロードまでを順に実行します。
プログラム、ローダー、observer、ルールは [examples/inject-walkthrough](../../examples/inject-walkthrough) にあり、ビルドと実行のコマンドもそこにあります。
インターフェースには何もアタッチしません。ローダーは `BPF_PROG_TEST_RUN` でプログラムを実行します。
この節の出力はカーネル 7.0 のホストで記録したもので、長いファイルパスは `prog.c` に縮めています。

`prog.c` は最近のパケット長を 2 要素のキューに覚え、新しい長さをブルームフィルタに記録し、per-CPU カウンタを読みます。

```c
#include <linux/bpf.h>

#include <bpf/bpf_helpers.h>

struct {
  __uint(type, BPF_MAP_TYPE_QUEUE);
  __uint(max_entries, 2);
  __type(value, __u64);
} recent SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_BLOOM_FILTER);
  __uint(max_entries, 16);
  __type(value, __u32);
} seen SEC(".maps");
struct stat {
  __u64 pkts;
  __u64 bytes;
};
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct stat);
} stats SEC(".maps");

SEC("xdp")
int entry(struct xdp_md *ctx) {
  __u32 len = ctx->data_end - ctx->data;
  __u64 v = len;
  __u32 k = 0;
  struct stat *st;

  if (bpf_map_peek_elem(&seen, &len))
    bpf_map_push_elem(&seen, &len, BPF_ANY);
  if (bpf_map_push_elem(&recent, &v, BPF_ANY))
    bpf_map_pop_elem(&recent, &v);
  st = bpf_map_lookup_percpu_elem(&stats, &k, 0);
  if (st)
    return st->pkts ? XDP_DROP : XDP_PASS;
  return XDP_ABORTED;
}
char LICENSE[] SEC("license") = "GPL";
```

ローダーは通常の cilium/ebpf プログラムです。
`prog.o` をロードしてプログラムの ID を表示し、64、80、96、112 byte のパケットを順に使って、1 秒に 1 回プログラムを実行します。
第 2 引数を渡すと、その名前のファイルが現れるまでワークロードの開始を待ちます。
`inject-run` のためにローダーを変更する必要はありません。

### 1. map の呼び出しを一覧する

`--lookups-json` だけを付けて、ローダーを `inject-run` の下で実行します。
何も変換せず、ローダーがロードするものをファイルに書き出します。

```sh
sudo bpf-ninja inject-run --lookups-json lookups.json -- ./loader prog.o
```

別のターミナルで `./loader` が表示したプログラム ID を `PROG_ID` に設定し、ローダーの実行中に `--list-maps` を使うと、ロード済みのプログラムの map 呼び出しを表示できます。
同じファイルを渡すと、それぞれの呼び出しに `auto` が hook を付けられるかも表示します。

```sh
PROG_ID=<loader が表示したプログラム ID>
sudo bpf-ninja -p "$PROG_ID" --list-progs --list-maps --lookups-json lookups.json
```

```
prog 464334  entry
└─ func entry
   ├─ map seen    BloomFilter  peek    prog.c:33  ✓ injectable  (pc 11)
   ├─ map seen    BloomFilter  push    prog.c:34  ✓ injectable  (pc 18)
   ├─ map recent  Queue        push    prog.c:35  ✓ injectable  (pc 24)
   ├─ map recent  Queue        pop     prog.c:36  ✓ injectable  (pc 30)
   └─ map stats   PerCPUArray  lookup  prog.c:37  ✓ injectable  (pc 37)
```

`lookups.json` には、同じ呼び出しがロード時の `pc` とともに載り、出発点になるルールも載ります。

```json
"calls": [
  {"kind": "peek", "pc": 11, "map": "seen", "func": "entry", "file": "prog.c", "line": 33, "label": "seen/peek@entry:33", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "push", "pc": 18, "map": "seen", "func": "entry", "file": "prog.c", "line": 34, "label": "seen/push@entry:34", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "push", "pc": 24, "map": "recent", "func": "entry", "file": "prog.c", "line": 35, "label": "recent/push@entry:35", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "pop", "pc": 30, "map": "recent", "func": "entry", "file": "prog.c", "line": 36, "label": "recent/pop@entry:36", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "lookup", "pc": 37, "map": "stats", "func": "entry", "file": "prog.c", "line": 37, "label": "stats@entry:37", "ctx_source": "entry", "frame": "entry", "floor": -24}
],
"rule": {"program": "entry", "auto": true, "maps": ["stats", "recent", "seen"], "entry": true,
         "ops": ["lookup:any", "push:any", "pop:any", "peek:any"], "hook_prefix": "ninja"}
```

生成されたルールは呼び出しのある名前付き map をすべて挙げ、それぞれの操作を `op:any` として挙げ、entry も指定します。
そのままロードすると、これらすべてに hook が付きます。
名前や `entry` を消すと hook は減り、増えることはありません。

`--list-maps` の表示の読み方は [ロード済みのプログラムの map の一覧を読む](inject-reference.md#ロード済みのプログラムの-map-の一覧を読む) を参照してください。

### 2. rule を書く

すべての push と pop、そして失敗した peek を観測し、lookup は対象にしないルールを書きます。

```json
[{"program": "entry", "auto": true, "ops": ["push:any", "pop:any", "peek"], "hook": "ninja"}]
```

- `push:any` と `pop:any` は呼び出しのたびに hook を呼びます。`peek` は `peek:error` と同じ意味で、peek が失敗したときだけ hook を呼びます。この例では、長さが新しいときに peek が失敗します。
- `inject-run` は verifier の試行ロードを 1 回行い、各 hook の退避用の slot を、site を持つ関数のスタック下限より下に置きます。`lookups.json` の `stack` には、スタック下限と予約した slot が記録されます。
- `maps` がないので、`auto` はすべての map を対象にします。`ops` に `lookup` がないので、`stats` の lookup には hook を付けません。

### 3. hook を付けてロードする

```sh
sudo bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ./loader prog.o
```

診断にはそれぞれの hook と、その操作、map、site が出ます。

```
inject-run: program "entry": untrusted hook form global (probe_arg_untrusted_supported)
inject-run: program "entry": injected hook "ninja_seen_peek" (peek map "seen", site pc 11), hook "ninja_seen_push" (push map "seen", site pc 18), hook "ninja_recent_push" (push map "recent", site pc 24), hook "ninja_recent_pop" (pop map "recent", site pc 30), tracee fd 11
```

`hooks.json` には変換後のプログラムのカーネル ID と、それぞれの hook と site が載ります。

```json
{"program": "entry", "func": "entry", "type": "XDP", "prog_id": 8, "build": "sha256:88cc580b465df233df46acce75e98334a89bd256c1deccee048ffd5cb8827d85", "tag": "6865ec94df438983", "ctx_type": "xdp_md",
 "hook_form": {"form": "global", "reason": "probe_arg_untrusted_supported"}, "skipped": [],
 "hooks": [
  {"name": "ninja_seen_peek", "kind": "typed", "when": "error", "map": "seen",
   "sites": [{"kind": "peek", "pc": 11, "map": "seen", "func": "entry", "file": "prog.c", "line": 33, "label": "seen/peek@entry:33", "ctx_source": "entry", "frame": "entry", "floor": -24}],
   "untrusted": false, "copied": false, "static": false, "read_only": false, "site_param": true},
  ...
 ]}
```

それぞれの hook は変換後のプログラムの global 関数です。

```c
int ninja_recent_push(struct xdp_md *ctx, u32 site, const __u64 *value, u64 status);
int ninja_recent_pop(struct xdp_md *ctx, u32 site, const __u64 *value, u64 status);
int ninja_seen_peek(struct xdp_md *ctx, u32 site, const __u32 *value, u64 status);
```

`site` は呼び出しの `pc` です。
`status` の下位 32 bit には helper の結果が入り、push ではその上にフラグが入ります。pop と peek では上位 32 bit は 0 です。
pop の hook は helper の後に動くので、helper が書き込んだ値を受け取ります。

この hook でパケットを取る手順は [生成したフックでパケットを取得する](inject-hook-capture.md) に、observer を付けてトレースを読む手順は [observer を hook に attach する](inject-observers.md#observer-を-hook-に-attach-する) にあります。

## rule file の基本を押さえる

ルールファイルはルールを並べた JSON の配列です。
`--config FILE` で渡します。
`--config` がなければ、環境変数 `BPF_NINJA_INJECT_CONFIG` に入れた JSON そのものを読み込みます。
両方あるときは `--config` を使います。
どちらもないときは `--lookups-json` が必要です。

`--` より前のフラグは `inject-run` のもので、`--` より後のコマンドと引数は対象のものです。

1 つのルールには次の key が必要です。

- `program` で、書き換えるプログラムをカーネルのプログラム名か entry 関数名で指定します。カーネルのプログラム名は 15 文字までで、関数名はそれより長くても構いません。
- `hook_prefix` または `hook` で、hook の名前を決めます。
- `map`、`auto`、`entry`、`tail_calls`、`calls` のうち少なくとも 1 つで、hook を置く場所を選びます。

`inject-run` は次のルールファイルを対象の起動前に拒否します。

- 未知の key を含むファイル
- 配列の後ろに余分なデータが続くファイル
- 空の配列
- 同じ `program` に内容の違うルールが 2 つあるファイル
- 1 MiB を超えるファイル

同じ `program` に対して内容が同じルールが複数ある場合は 1 つとして扱います。
key の組み合わせの誤りも、ほとんどはこの時点で見つかります。
どの呼び出しにも一致しない指定などの残りの誤りは、プログラムがロードされるときに初めて分かり、そのロードの injection が失敗します。
`program` が一度もロードされないルールについては、診断は何も出ません。

`hook_prefix` と `hook` では省略した key の扱いが違います。

| | `hook_prefix` で書いたルール | `hook` で書いたルール |
|---|---|---|
| `maps` がない、または空 | map の呼び出しに hook を付けません | すべての map が対象です |
| `ops` がない、または空 | map の呼び出しに hook を付けません | `["lookup"]` として扱います |
| `calls` がない、または空 | 呼び出し先に hook を付けません | 呼び出し先に hook を付けません |
| `maps` の名前に、ルールが観測する呼び出しがない | その名前に hook を付けず、理由とともに `skipped_maps` に載せます | injection が `Maps name "NAME" matches no lookup` または `Maps name "NAME" matches no map call` で失敗します |

- `hook_prefix` で書いたルールでは名前を消しても hook が増えることはありません。生成されたルールはこの書き方です。
- `map` を使うルールは site を自分で 1 つ指定します。このルールは `hook_prefix` で書いても `ops` なしでその lookup を観測します。
- 両方を書くときは同じ値にする必要があります。空の `hook_prefix` は拒否します。
- 名前は C の識別子にします。hook の名前は 127 byte までで、ルールが付ける最も長い suffix の分を残す必要があります。suffix の一覧と hook の引数は [hook の名前と引数を知る](inject-reference.md#hook-の名前と引数を知る) を参照してください。

すべての key と制約は [rule の key を書く](inject-reference.md#rule-の-key-を書く) に、フラグの一覧は [コマンドラインを指定する](inject-reference.md#コマンドラインを指定する) にあります。

## 呼び出しを一覧して既製の rule でロードする

`--lookups-json` は、ローダーがロードするすべてのプログラムを、その呼び出しと生成されたルールとともに一覧にします。
ロードの内容は変えません。
ファイルの形式は [lookups file を読む](inject-reference.md#lookups-file-を読む) を参照してください。

生成されたルールは `auto` を使い、hook のプレフィックスを `ninja` にします。
たとえば map `sessions` の lookup には hook `ninja_sessions` が付き、miss は `ninja_sessions_miss` に届きます。
ルールには呼び出しのある名前付き map、プログラムが呼ぶ各操作の `op:any`、entry、hook を付けられるすべての呼び出し先が含まれ、tail call があればそれも指定されます。
観測を減らすには `maps`、`ops`、`calls` から名前を消すか、`entry` や `tail_calls` を消します。
個々の呼び出しまで絞るには [`sites`](#一覧から-site-を選ぶ) を使います。

一致したロードのたびに、`inject-run` はまず試行ロードで各関数のスタック下限を求めます。
詳細は [スタック下限を知る](inject-reference.md#スタック下限を知る) を参照してください。

ロード時の結果は stderr の診断と [hooks ファイル](inject-reference.md#hooks-file-を読む) に記録されます。
stderr には injection ごとに 1 行が出ます。
たとえば `inject-run: program "xdp_ingress": injected hook "ninja_sessions" (lookup map "sessions", site pc 6), tracee fd 9` です。
ルールがスキップした site があると、hook の並びの後ろ、`tracee fd` の前にその site と理由が入り、hooks ファイルの `skipped` にも同じ内容が載ります。

`calls` に書いた名前がそのロードの helper でもカーネル関数でもない場合 (綴りの誤りなど) は、その名前に site はありません。
その名前は hooks ファイルの `skipped_calls` に載り、stderr の injection 行に `; skipped call "NAME" (Calls name "NAME" is neither a helper nor a kernel function of this load)` が付きます。
ほかに hook を付けるものが残らないときは、ロードを書き換えず、`no call site is instrumented (N skipped); Calls names that are neither a helper nor a kernel function of this load: "NAME"` を出します。
ロード自体を書き換えられないとき、`inject-run` は原因とともに `injection skipped` を出し、元のプログラムをロードさせます。
詳細は [kernel が書き換えを拒否したときの動作を知る](#kernel-が書き換えを拒否したときの動作を知る) を参照してください。

## 一覧から site を選ぶ

名前を消す方法では map ごと、または呼び出し先ごとにルールを絞ります。
1 つの呼び出し先について、一部の呼び出しだけに hook を残すには、[lookups ファイル](inject-reference.md#lookups-file-を読む) にあるラベルか `pc` の値を `sites` にコピーします。

次の例では、`route()` がインライン展開される関数で、`fwd.c` の 41 行目で `bpf_fib_lookup` を呼びます。
プログラムは `route()` を 2 回呼び、時計も 2 回読みます。

```json
"build": "sha256:5d0c9e0f41aa...",
"call_sites": [
  {"kind": "call", "pc": 20, "call": "bpf_ktime_get_ns", "func": "xdp_fwd_main", "file": "fwd.c", "line": 30, "label": "bpf_ktime_get_ns@xdp_fwd_main:30"},
  {"kind": "call", "pc": 61, "call": "bpf_fib_lookup", "func": "xdp_fwd_main", "file": "fwd.c", "line": 41, "label": "bpf_fib_lookup@xdp_fwd_main:41#1"},
  {"kind": "call", "pc": 97, "call": "bpf_fib_lookup", "func": "xdp_fwd_main", "file": "fwd.c", "line": 41, "label": "bpf_fib_lookup@xdp_fwd_main:41#2"},
  {"kind": "call", "pc": 130, "call": "bpf_ktime_get_ns", "func": "xdp_fwd_main", "file": "fwd.c", "line": 77, "label": "bpf_ktime_get_ns@xdp_fwd_main:77"}
]
```

インライン展開された 2 つの呼び出しは同じラベル `bpf_fib_lookup@xdp_fwd_main:41` を持つため、それぞれに suffix が付きます。
2 回目の lookup と 2 回目の時計の読み出しだけに hook を付けるには、生成されたルールに次の key を加えます。

```json
"sites": {"build": "sha256:5d0c9e0f41aa...", "only": ["bpf_fib_lookup@xdp_fwd_main:41#2", 130]}
```

`sites` の各項目には、一覧にあるラベルか site の `pc` を JSON の数値で書きます。
`#N` の suffix を除いたラベルはそのラベルを持つすべての site を指します。
たとえば `"except": ["bpf_fib_lookup@xdp_fwd_main:41"]` は両方の lookup を外します。

| key | 動作 |
|---|---|
| `only` | hook ごとに絞り込みます。hook の単位は 1 つの呼び出し先、1 つの map の 1 つの操作、tail call のいずれかです。選んだ site を持つ hook は選んだ site だけを残し、それ以外の hook はすべての site を残します。 |
| `except` | 指定した site を外し、残りを保ちます。 |

上の例では、map、entry、ほかの呼び出し先の hook はそのまま残ります。
`bpf_fib_lookup` は pc 97 だけに、`bpf_ktime_get_ns` は pc 130 だけに hook が付きます。
ある map の update を選んでも、その map の lookup はそのまま残り、ある hook の `only` の項目をすべて消すとその hook の site はすべて元に戻ります。
`sites` はそれがないルールで付かない hook を加えることはなく、外された site は hooks ファイルの `skipped` に理由 `not selected by the rule's sites` とともに載ります。

`sites` には次の制約があります。

- `hook_prefix` で書いたルールが必要です。
- `only` と `except` はどちらか一方だけを書きます。空の `only`、空の `except`、空のラベルは拒否します。
- `map`、`func`、`line`、`all_matches`、`site_pcs` とは併用できません。
- コンパイラが複数の行の呼び出しを 1 つの命令にまとめた場合、それらは 1 つのラベルを持つ 1 つの site になり、別々には選べません。

### `build` の fingerprint を確かめる

`build` は一覧の fingerprint であり、`sites` はその一覧に結び付きます。
fingerprint は、ローダーが渡した命令列、map 参照の名前と型、ラベル付きのすべての site、BTF 関数とその命令の範囲から計算した SHA-256 です。

プログラムをビルドし直すと fingerprint が変わります。
別のカーネルでのロード、ロードごとにリロケーションが変わるローダー、別のバージョンの bpf-ninja での一覧でも、これらの内容が変われば fingerprint が変わります。
fingerprint が違うロードでは、同じ指定が同じ呼び出しを指すとは限りません。

fingerprint が一致しないとき、`inject-run` は hook なしでプログラムをロードし、hooks ファイルの `refused` にそのロードを記録します。
別のプログラムのラベルのように、そのプログラムのどの site も指さない項目も同じ扱いです。
`--fail-closed` を付けていると、これらのロードは拒否されます。

| 原因 | stderr の診断 |
|---|---|
| fingerprint の不一致 | `program "xdp_fwd_main": injection skipped: rule sites were listed from build sha256:5d0c... but this load is build sha256:9b77...; list again with --lookups-json and copy the sites from the new file` |
| どの site も指さない項目 | `rule sites: "L" names no site of this program` |

1 つの site だけでパケットを取る方法は [site を 1 つ選んで取る](inject-hook-capture.md#site-を-1-つ選んで取る) を参照してください。

## 観測する map と操作を選ぶ

```json
[{"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "ops": ["lookup:any", "update"],
  "hook": "obs"}]
```

`auto` は観測する操作の呼び出しのうち対応しているものすべてに hook を付け、map と操作の組ごとに 1 つの hook を作ります。
観測する操作は `ops` に書いたものだけです。この例のように `hook` で書いたルールでは、`ops` がなければ lookup を観測します。
`maps` は対象を指定した map に限り、ほかの map の呼び出しはそのまま動きます。
`ops` はどの呼び出しのどの結果で hook を呼ぶかを選びます。

| 操作 | hook が動くとき |
|---|---|
| `lookup` または `lookup:hit` | entry が見つかった lookup の後に動きます。これが既定です |
| `lookup:miss` | 何も見つからなかった lookup の後に動きます。`_miss` の hook は key だけを受け取ります |
| `lookup:any` | すべての lookup の後に動きます |
| `update` または `update:error` | 失敗した `bpf_map_update_elem` の後に動きます |
| `update:any` | すべての update の後に動きます |
| `delete`、`push`、`pop`、`peek` | `update` と同じです。既定は `:error` で、`:any` も指定できます |

`ops` の項目は操作の名前で、コロンの後ろに hook を呼ぶ結果を書きます。

- それぞれの操作は 1 回だけ書けます。`lookup:hit` と `lookup:miss` を並べる代わりに `lookup:any` を使います。
- `ops` のあるルールはそこに書いた操作だけを観測します。`"ops": ["update"]` は lookup を対象にしません。
- `bpf_map_lookup_percpu_elem` は lookup として数えます。
- `lookup` 以外の操作には `auto` が必要です。
- `push`、`pop`、`peek` は queue、stack、bloom filter で使えます。queue と stack では、pop と peek の hook は helper が書き込んだ値を受け取ります。bloom filter の peek の hook は検査した値を受け取ります。
- ルールが観測しない操作の map の呼び出しはそのまま残り、`skipped` にも載りません。

### `auto` が skip する site を確かめる

`auto` は hook を付けられない site をスキップしてそのまま残します。
スキップした site は理由とともに stderr の診断と [hooks ファイル](inject-reference.md#hooks-file-を読む) の `skipped` に載ります。

| スキップする site | 理由と詳細 |
|---|---|
| context のない関数や context が残っていない site | context 引数や呼び出し元からの context がない関数、または callee-saved レジスタにも整列したスタック slot にも context が残っていない site です。関数まで context を渡せる場合は対象になります。渡せないときは理由の末尾に `; ctx pass:` と原因 (非 static 関数、callback 利用、引数レジスタの全読み込み、呼び出し元が渡せないなど) が付きます。 |
| スタック下限のない関数の site | 理由は `stack floor unavailable for this function` です。 |
| 下限未確認の関数を通る context 引き継ぎ | スタック下限を確かめられていない関数を通して context を渡す site と、context の slot がその下限の下に収まらない site です。 |
| context を証明できない callback 内の site | 呼び出し元をたどって context を証明できる callback は対象になります。timer やほかの helper・kfunc に渡した callback、非 static の callback、entry 以外が渡した callback、直接呼び出しもされる callback は証明できません。 |
| `callback_ctx` や命令列の条件を満たさない callback 内の site | `callback_ctx` が NULL、スタック以外を指す、entry のスタック下限より下にある、呼び出しごとに値が違う場合です。関数ポインターまたは `callback_ctx` と helper 呼び出しの間に atomic 命令、legacy のパケットロード、分岐がある場合も同様です。 |
| 読み取り専用の可能性がある callback 内の site | key または value が読み取り専用のメモリを指す可能性があり、callback の外にあって型付きのままにできる site と hook を共有する場合に限ります。 |
| `maps` に名前のない map の呼び出し | 理由は `map not selected by Maps` です。 |
| hook のない種類の map の呼び出し | その種類の map は hook に対応していません。 |
| hook 名が 127 byte を超える site | 生成される hook の名前が上限を超えます。 |
| 退避用の slot が収まらない site | 退避用の slot が関数のスタック下限の下に収まらない site です。ただし [wrapper](inject-reference.md#スタック下限を知る) が slot を持てる場合は対象になります。 |
| call chain のスタック上限を超える site | 書き換え後のプログラムがカーネルの call chain のスタック上限を超える原因になる site です。 |

スタック上限を超えるときに外す順序は決まっています。
どのルールでも最初に call hook を外します。
`auto` はその後、呼び出し元から context を渡される site、callback の中の site、基本の 3 つより下の slot を必要とする site の順に外します。
最後の種類には generic hook、update の hook、読み取り専用の value のコピーが当たります。

それでも上限を超えるときは、map の呼び出しの site をすべて外します。
`dispatch` を使うルールでは、map の呼び出しの site がどれも基本の 3 つより下の slot を必要とするため、その段階で一度にすべて外れます。

`auto` は `entry` と `tail_calls` の hook を残します。
hook を付けるものが何も残らないときは、injection が失敗します。
context を渡せる条件と callback の条件は [制約](inject-operations.md#制約を確かめる) にあります。

## lookup を 1 つだけ観測する

```json
[{"program": "xdp_ingress", "map": "sessions", "func": "xdp_ingress", "line": 42,
  "hook": "lookup_hook"}]
```

このルールは対応している lookup のちょうど 1 つに一致する必要があります。
複数に一致すると、injection は失敗します。

- コンパイラは 1 つの lookup を同じ行番号のまま複数の場所へインライン展開することがあります。そのすべてを対象にするには `"all_matches": true` を加えます。
- 一部だけを対象にするには、ロード時の命令インデックスを `"site_pcs": [293, 1942]` のように並べます。インデックスは [lookups ファイル](inject-reference.md#lookups-file-を読む) と [`--list-maps --lookups-json`](inject-reference.md#ロード済みのプログラムの-map-の一覧を読む) で確認できます。
- `func` と `line` は lookup をその BTF 関数とその行に限ります。どちらも `map` が必要です。
- この hook には `site` 引数がなく、形は `lookup_hook(ctx, key, value)` です。

## すべての site を 1 つの hook で見る

`"dispatch": true` は hook を付けたすべての site を、`hook` に書いた名前の 1 つの hook に送ります。
entry の呼び出しと失敗した tail call もこの hook に届きます。
observer を 1 回アタッチするだけで、すべてを観測できます。

- hook の形式は generic で、`hook(ctx, u64 info, const void *key, const void *value, const void *map)` です。
- `info` の下位 32 bit が site です。残りの bit と、呼び出し元ごとに渡す値については [pkg/inject がプログラムを書き換える手順](internals/inject-pipeline-and-abi.md#hook-の種類と引数を知る) を参照してください。
- `dispatch` はスタックの slot をもう 1 つ使います。
- `copy_read_only`、`map_btf`、`calls` とは併用できません。

## kernel が書き換えを拒否したときの動作を知る

書き換え後のプログラムをカーネルが拒否すると、`inject-run` は試行ロードを繰り返し、ロードできる書き換えが見つかるまで site を減らします。
外した site は `load:` で始まる理由とともに `skipped` に記録され、そのプログラムのほかの site の hook は残ります。

ロードできる書き換えが 1 つもないとき、またはどのロードも書き換えられないときは、元のプログラムが hook なしでロードされます。
ローダーのほかのプログラムは引き続きルールと照合されます。
ただし、次のロードでは元のプログラムに戻さず、`EPERM` で拒否します。

- `--fail-closed` を付けているときは、そのようなロードをすべて拒否します。
- `map` で site を指定したルールについて、カーネルからスタックの監査を得られないロードを拒否します。`all_matches` や `site_pcs` で複数の site に広げたルールも同じです。

ルールに一致して hook なしで終わったロードは hooks ファイルの `refused` に `cause` と `outcome` とともに記録されます。
対象が正常に終了しても、injection が行われたとは限りません。診断か hooks ファイルで確認してください。

再試行の手順は [拒否された書き換えを site を減らして再試行する](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) にあります。`EPERM` になる条件の詳細は [元のプログラムに戻る場合と EPERM になる場合を見分ける](inject-operations.md#元のプログラムに戻る場合と-eperm-になる場合を見分ける) にあります。
