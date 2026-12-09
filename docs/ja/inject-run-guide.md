# inject-run でロード時に hook を追加する

`bpf-ninja inject-run` は、BPF loader を ptrace の下で起動します。loader がロードする XDP、tc、cgroup_skb、netfilter のプログラムのうち rule で選んだものを、ロードの時点で書き換えます。
書き換えたプログラムは、rule が選んだ場所で hook 関数を呼びます。

| hook を置く場所 | rule の key |
|---|---|
| map の呼び出しの直後 | `map`、`auto` |
| プログラムの入口 | `entry` |
| 失敗した tail call の直後 | `tail_calls` |
| 選んだ helper と kernel 関数の呼び出しの直後 | `calls` |

hook には、bpf-ninja の capture を `--func` で付けるか、自作の fentry observer を attach します。
lookup が使った key、失敗した update、route lookup の結果など、プログラムが map と呼び出しで何をしているかを確認できます。
loader、そのソース、object file を変更する必要はありません。
loader は、`bpf(2)` を直接呼ぶ Go のプログラムでも、C の loader でも構いません。

`inject-run` は実験的な機能であり、Linux x86-64 でのみ動作します。
`pkg/injectcheck` の checker は、置き換える命令列のすべての呼び出しをその対象と対応付けできる場合、その命令列を、それを渡す `BPF_PROG_LOAD` の実行前に検査します。
対応付けできない `callx` の扱いは [ロード直前の検査の範囲を知る](inject-operations.md#ロード直前の検査の範囲を知る) を参照してください。

このページでは、呼び出しの一覧から rule を作り、hook を付けてロードするまでを説明します。
その先の作業は次のページにあります。

| 目的 | ページ |
|---|---|
| プログラムの入口、失敗した tail call、helper と kernel 関数の呼び出しを観測する | [プログラムの入口と helper、kernel 関数の呼び出しを観測する](inject-call-and-capture.md) |
| hook に届いた packet を取り、判断材料を記録し、reload 後も追う | [生成した hook で packet を取る](inject-hook-capture.md) |
| 集計、CPU ID、経過時間を自作の observer で取る | [自作の observer を付ける](inject-observers.md) |
| 診断を読み、失敗時の動作、検証、制約、kernel の要件を確かめる | [失敗を診断し、検証と制約を確かめる](inject-operations.md) |
| BTF のない map の hook 引数に型を補う | [Loader の ELF から map の型を補う](inject-map-types.md) |
| flag、rule の key、hooks file、lookups file の全項目を調べる | [inject-run のリファレンスを引く](inject-reference.md) |

## 3 つの手順で始める

root で実行します。

```sh
# 1. List the programs the loader loads, with every map, helper, kernel-function and tail call. Nothing is rewritten.
bpf-ninja inject-run --lookups-json lookups.json -- ./loader

# 2. Take the ready rules, delete the names you do not want, and load with hooks.
jq '[.programs[].rule | values]' lookups.json > rules.json
bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ./loader

# 3. In another terminal, while the loader runs, capture the packets that reach a hook.
PROG_ID=$(jq '.programs[0].prog_id' hooks.json)
HOOK=$(jq -r '.programs[0].hooks[0].name' hooks.json)
bpf-ninja -p "$PROG_ID" --func "$HOOK" -c 10 -w hook.pcap
```

- 手順 1 は、loader がロードするプログラムと、その map、helper、kernel 関数、tail call の呼び出しを一覧にします。何も書き換えません。
- 手順 2 は、一覧に含まれる既製の rule を取り出し、hook を付けてロードします。観測しない名前は rule から消します。
- 手順 3 は、loader の実行中に別の terminal から、hook に届いた packet を取ります。

既製の rule は、entry 関数の名前でプログラムを選びます。
この名前は [制約](inject-operations.md#制約を確かめる) に挙げる場合に一致しないことがあります。
どのロードにも一致しない rule は hook を追加せず、何も出力しません。そのとき hooks file にはプログラムが 1 つも載りません。

## 例で一通りの流れを確かめる

小さな XDP プログラムを使い、map の呼び出しの一覧から hook 付きのロードまでを順に実行します。
プログラム、loader、observer、rule は [examples/inject-walkthrough](../../examples/inject-walkthrough) にあります。build と実行の command もそこにあります。
interface には何も attach しません。loader は `BPF_PROG_TEST_RUN` でプログラムを実行します。
この節の出力は kernel 7.0 の host で記録したもので、長い file path は `prog.c` に縮めています。

`prog.c` は、最近の packet の長さを 2 要素の queue に覚え、新しい長さを bloom filter に記録し、per-CPU の counter を読みます。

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

loader は通常の cilium/ebpf のプログラムです。
`prog.o` をロードしてプログラムの ID を表示します。64、80、96、112 byte の packet を順に使って、1 秒に 1 回プログラムを実行します。
第 2 引数を渡すと、その名前の file が現れるまで workload の開始を待ちます。
`inject-run` のために loader を変更する必要はありません。

### 1. map の呼び出しを一覧する

`--lookups-json` だけを付けて、loader を `inject-run` の下で実行します。
何も変換せず、loader がロードするものを file に書き出します。

```sh
bpf-ninja inject-run --lookups-json lookups.json -- ./loader prog.o
```

loader の実行中に `--list-maps` を使うと、ロード済みのプログラムの map の呼び出しを表示できます。
同じ file を渡すと、それぞれの呼び出しに `auto` が hook を付けられるかも表示します。

```sh
bpf-ninja -p "$PROG_ID" --list-progs --list-maps --lookups-json lookups.json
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

`lookups.json` には、同じ呼び出しがロード時の `pc` とともに載り、出発点になる rule も載ります。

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

既製の rule は、呼び出しのある名前付きの map をすべて挙げ、それぞれの操作を `op:any` として挙げ、entry も指定します。
そのままロードすると、これらすべてに hook が付きます。
名前や `entry` を消すと hook は減り、増えることはありません。

`--list-maps` の表示の読み方は [ロード済みのプログラムの map の一覧を読む](inject-reference.md#ロード済みのプログラムの-map-の一覧を読む) を参照してください。

### 2. rule を書く

すべての push と pop、そして失敗した peek を観測し、lookup には手を付けない rule を書きます。

```json
[{"program": "entry", "auto": true, "ops": ["push:any", "pop:any", "peek"], "hook": "ninja"}]
```

- `push:any` と `pop:any` は、呼び出しのたびに hook を呼びます。`peek` は `peek:error` と同じ意味で、peek が失敗したときだけ hook を呼びます。この例では、長さが新しいときに peek が失敗します。
- `inject-run` は verifier の試行ロードを 1 回行い、各 hook の退避用の slot を、site を持つ関数の stack の床より下に置きます。`lookups.json` の `stack` には、床と予約した slot が記録されます。
- `maps` がないので、`auto` はすべての map を対象にします。`ops` に `lookup` がないので、`stats` の lookup には hook を付けません。

### 3. hook を付けてロードする

```sh
bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ./loader prog.o
```

診断には、それぞれの hook と、その操作、map、site が出ます。

```
inject-run: program "entry": untrusted hook form global (probe_arg_untrusted_supported)
inject-run: program "entry": injected hook "ninja_seen_peek" (peek map "seen", site pc 11), hook "ninja_seen_push" (push map "seen", site pc 18), hook "ninja_recent_push" (push map "recent", site pc 24), hook "ninja_recent_pop" (pop map "recent", site pc 30), tracee fd 11
```

`hooks.json` には、変換後のプログラムの kernel ID と、それぞれの hook と site が載ります。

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

それぞれの hook は、変換後のプログラムの global 関数です。

```c
int ninja_recent_push(struct xdp_md *ctx, u32 site, const __u64 *value, u64 status);
int ninja_recent_pop(struct xdp_md *ctx, u32 site, const __u64 *value, u64 status);
int ninja_seen_peek(struct xdp_md *ctx, u32 site, const __u32 *value, u64 status);
```

`site` は呼び出しの `pc` です。
`status` の下位 32 bit には helper の結果が入り、push ではその上に flag が入ります。pop と peek では上位 32 bit は 0 です。
pop の hook は helper の後に動くので、helper が書き込んだ値を受け取ります。

この hook で packet を取る手順は [生成した hook で packet を取る](inject-hook-capture.md) にあります。observer を付けて trace を読む手順は [observer を hook に attach する](inject-observers.md#observer-を-hook-に-attach-する) にあります。

## rule file の基本を押さえる

rule file は、rule を並べた JSON の配列です。
`--config FILE` で渡します。
`--config` がなければ、環境変数 `BPF_NINJA_INJECT_CONFIG` に入れた JSON そのものを読みます。
両方あるときは `--config` を使います。
どちらもないときは `--lookups-json` が必要です。

`--` より前の flag は `inject-run` のもので、`--` より後の command と引数は target のものです。

1 つの rule には、次の key が必要です。

- `program` で、書き換えるプログラムを kernel のプログラム名か entry 関数名で指定します。kernel のプログラム名は 15 文字までで、関数名はそれより長くても構いません。
- `hook_prefix` または `hook` で、hook の名前を決めます。
- `map`、`auto`、`entry`、`tail_calls`、`calls` のうち少なくとも 1 つで、hook を置く場所を選びます。

`inject-run` は、次の rule file を target の起動前に拒否します。

- 未知の key を含むものを拒否します。
- 配列の後ろに余分なデータが続くものを拒否します。
- 配列が空のものを拒否します。
- 同じ `program` に内容の違う rule が 2 つあるものを拒否します。内容が同じ rule は 1 つとして扱います。
- 1 MiB を超えるものを拒否します。

key の組み合わせの誤りも、ほとんどはこの時点で見つかります。
どの呼び出しにも一致しない指定などの残りの誤りは、プログラムがロードされるときに初めて分かります。そのロードの injection が失敗します。
`program` が一度もロードされない rule については、診断は何も出ません。

`hook_prefix` と `hook` では、省略した key の扱いが違います。

| | `hook_prefix` で書いた rule | `hook` で書いた rule |
|---|---|---|
| `maps` がない、または空 | map の呼び出しに hook を付けません | すべての map が対象です |
| `ops` がない、または空 | map の呼び出しに hook を付けません | `["lookup"]` として扱います |
| `calls` がない、または空 | 呼び出し先に hook を付けません | 呼び出し先に hook を付けません |
| `maps` の名前に、rule が観測する呼び出しがない | その名前に hook を付けず、理由とともに `skipped_maps` に載せます | injection が `Maps name "NAME" matches no lookup` または `Maps name "NAME" matches no map call` で失敗します |

- `hook_prefix` で書いた rule では、名前を消しても hook が増えることはありません。既製の rule はこの書き方です。
- `map` を使う rule は、site を自分で 1 つ指定します。この rule は、`hook_prefix` で書いても `ops` なしでその lookup を観測します。
- 両方を書くときは、同じ値にする必要があります。空の `hook_prefix` は拒否します。
- 名前は C の識別子にします。hook の名前は 127 byte までで、rule が付ける最も長い suffix の分を残す必要があります。suffix の一覧と hook の引数は [hook の名前と引数を知る](inject-reference.md#hook-の名前と引数を知る) を参照してください。

すべての key と制約は [rule の key を書く](inject-reference.md#rule-の-key-を書く) に、flag の一覧は [コマンドラインを指定する](inject-reference.md#コマンドラインを指定する) にあります。

## 呼び出しを一覧して既製の rule でロードする

`--lookups-json` は、loader がロードするすべてのプログラムを、その呼び出しと既製の rule とともに一覧にします。
ロードの内容は変えません。
file の形式は [lookups file を読む](inject-reference.md#lookups-file-を読む) を参照してください。

- 既製の rule は `auto` を使い、hook の prefix は `ninja` です。map `sessions` の lookup には hook `ninja_sessions` が付き、miss は `ninja_sessions_miss` に届きます。
- 既製の rule は、呼び出しのある名前付きの map をすべて挙げます。プログラムが呼ぶ操作はそれぞれ `op:any` として挙げます。entry と、hook を付けられるすべての呼び出し先も挙げます。プログラムに tail call があれば、それも指定します。
- 観測を減らすには、`maps`、`ops`、`calls` から名前を消すか、`entry` や `tail_calls` を消します。
- 個々の呼び出しまで絞るには [`sites`](#一覧から-site-を選ぶ) を使います。
- 一致したロードのたびに、`inject-run` はまず試行ロードで各関数の stack の床を求めます。詳細は [stack の床を知る](inject-reference.md#stack-の床を知る) を参照してください。
- stderr には injection ごとに 1 行が出ます。たとえば `inject-run: program "xdp_ingress": injected hook "ninja_sessions" (lookup map "sessions", site pc 6), tracee fd 9` です。rule が skip した site があると、hook の並びの後ろ、`tracee fd` の前に、その site と理由が入ります。[hooks file](inject-reference.md#hooks-file-を読む) にも同じ内容が載ります。
- `calls` に書いた名前が、そのロードの helper でも kernel 関数でもない場合、たとえば綴りを誤った場合は、その名前に site はありません。injection の行に `; skipped call "NAME" (Calls name "NAME" is neither a helper nor a kernel function of this load)` が付き、hooks file の `skipped_calls` に載ります。ほかに hook を付けるものが残らないときは、ロードを書き換えず、`no call site is instrumented (N skipped); Calls names that are neither a helper nor a kernel function of this load: "NAME"` を出します。
- ロードを書き換えられないとき、`inject-run` は原因とともに `injection skipped` を出し、元のプログラムをロードさせます。詳細は [kernel が書き換えを拒否したときの動作を知る](#kernel-が書き換えを拒否したときの動作を知る) を参照してください。

## 一覧から site を選ぶ

名前を消す方法では、map ごと、または呼び出し先ごとに rule を絞ります。
1 つの呼び出し先への呼び出しのうち一部だけを残すには、[lookups file](inject-reference.md#lookups-file-を読む) にある label か `pc` の値を `sites` に写します。

次の例では、`route()` は inline 展開される関数で、`fwd.c` の 41 行目で `bpf_fib_lookup` を呼びます。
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

inline 展開された 2 つの呼び出しは、同じ label `bpf_fib_lookup@xdp_fwd_main:41` を持つため、それぞれに suffix が付きます。
2 回目の lookup と 2 回目の時計の読み出しだけに hook を付けるには、既製の rule に次の key を加えます。

```json
"sites": {"build": "sha256:5d0c9e0f41aa...", "only": ["bpf_fib_lookup@xdp_fwd_main:41#2", 130]}
```

`sites` の書き方は次のとおりです。

- 項目には、一覧にある label か、site の `pc` を JSON の数値で書きます。
- `#N` の suffix を除いた label は、その label を持つすべての site を指します。`"except": ["bpf_fib_lookup@xdp_fwd_main:41"]` は、両方の lookup を外します。
- `only` は hook ごとに絞り込みます。hook の単位は、1 つの呼び出し先、1 つの map の 1 つの操作、tail call のいずれかです。選んだ site を持つ hook は選んだ site だけを残し、それ以外の hook はすべての site を残します。そのため、ある map の update を選んでも、その map の lookup はそのまま残ります。
- 上の例では、map、entry、ほかの呼び出し先の hook は残ります。`bpf_fib_lookup` は pc 97 だけに、`bpf_ktime_get_ns` は pc 130 だけに hook が付きます。
- ある hook について `only` の項目をすべて消すと、その hook の site はすべて元に戻ります。
- `except` は、指定した site を外し、残りを保ちます。
- `sites` は、それがない rule では付かない hook を加えません。外された site は、理由 `not selected by the rule's sites` とともに `skipped` に載ります。

`sites` には次の制約があります。

- `hook_prefix` で書いた rule が必要です。
- `only` と `except` はどちらか一方だけを書きます。空の `only`、空の `except`、空の label は拒否します。
- `map`、`func`、`line`、`all_matches`、`site_pcs` とは併用できません。
- compiler が複数の行の呼び出しを 1 つの命令にまとめた場合、それらは 1 つの label を持つ 1 つの site になり、別々には選べません。

`build` は一覧の fingerprint であり、`sites` はその一覧に結び付きます。

- fingerprint は、loader が渡した命令列、map の参照の名前と型、label 付きのすべての site、BTF 関数とその命令の範囲から計算した SHA-256 です。
- プログラムを build し直すと fingerprint が変わります。別の kernel でのロード、ロードごとに relocation が違う loader、別の version の bpf-ninja での一覧でも、これらの内容が変われば fingerprint が変わります。fingerprint が違うロードでは、同じ指定が同じ呼び出しを指すとは限りません。
- fingerprint が一致しないとき、`inject-run` は hook なしでプログラムをロードし、`program "xdp_fwd_main": injection skipped: rule sites were listed from build sha256:5d0c... but this load is build sha256:9b77...; list again with --lookups-json and copy the sites from the new file` を出します。hooks file の `refused` にもそのロードが載ります。
- `--fail-closed` を付けていると、そのロードは拒否されます。
- 別のプログラムの label のように、そのプログラムのどの site も指さない項目も、同じ扱いで拒否します。診断は `rule sites: "L" names no site of this program` です。

1 つの site だけで packet を取る方法は [site を 1 つ選んで取る](inject-hook-capture.md#site-を-1-つ選んで取る) を参照してください。

## 観測する map と操作を選ぶ

```json
[{"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "ops": ["lookup:any", "update"],
  "hook": "obs"}]
```

`auto` は、観測する操作の呼び出しのうち対応しているものすべてに hook を付け、map と操作の組ごとに 1 つの hook を作ります。
観測する操作は `ops` に書いたものだけです。この例のように `hook` で書いた rule では、`ops` がなければ lookup を観測します。
`maps` は対象を指定した map に限り、ほかの map の呼び出しはそのまま動きます。
`ops` は、どの呼び出しのどの結果で hook を呼ぶかを選びます。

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
- `ops` のある rule は、そこに書いた操作だけを観測します。`"ops": ["update"]` は lookup に手を付けません。
- `bpf_map_lookup_percpu_elem` は lookup として数えます。
- `lookup` 以外の操作には `auto` が必要です。
- `push`、`pop`、`peek` は、queue、stack、bloom filter で使えます。queue と stack では、pop と peek の hook は helper が書き込んだ値を受け取ります。bloom filter の peek の hook は、検査した値を受け取ります。
- rule が観測しない操作の map の呼び出しはそのまま残り、`skipped` にも載りません。

### `auto` が skip する site を確かめる

`auto` は、hook を付けられない site を skip してそのまま残します。
skip した site は、理由とともに診断と [hooks file](inject-reference.md#hooks-file-を読む) の `skipped` に載ります。
skip するのは次の site です。

- context 引数を持たない関数にある site、呼び出し元が context を渡さない関数にある site、callee-saved register にも整列した stack slot にも context が残っていない site を skip します。ただし、その関数まで context を渡せる場合は対象になります。渡せないときは、理由の末尾に `; ctx pass:` とその原因が付きます。原因には、関数が static でない、callback として使われている、どの引数 register も書き込む前に読んでいる、呼び出し元も context を渡せない、などがあります。
- stack の床を得られない関数にある site を skip します。理由は `stack floor unavailable for this function` です。
- stack の床を確かめられていない関数を通して context を渡すことになる site と、context の slot がその床の下に収まらない site を skip します。
- callback の中の site を skip します。ただし、呼び出し元をたどって context を証明できる callback は対象になります。証明できない例には、timer の callback、ほかの helper や kfunc に渡した callback、static でない callback、entry 以外の関数が渡した callback、直接呼び出しもされる callback があります。`callback_ctx` が NULL である場合、stack 以外を指す場合、entry の stack の床より下にある場合、呼び出しごとに値が違う場合も証明できません。関数ポインターまたは `callback_ctx` と helper の呼び出しとの間に、atomic 命令、legacy の packet load、分岐がある場合も同じです。
- key または value が読み取り専用のメモリを指す可能性のある callback 内の site を skip します。これは、callback の外にあって型付きのままにできる site と hook を共有する場合に限ります。
- `maps` に名前のない map の呼び出しを skip します。理由は `map not selected by Maps` です。
- hook のない種類の map の呼び出しを skip します。
- hook の名前が 127 byte を超える site を skip します。
- 退避用の slot が関数の stack の床の下に収まらない site を skip します。ただし、[wrapper](inject-reference.md#stack-の床を知る) が slot を持てる場合は対象になります。
- 書き換え後のプログラムが kernel の call chain の stack 上限を超える原因になる site を skip します。

stack 上限を超えるときに外す順序は決まっています。
どの rule でも、最初に call hook を外します。
`auto` はその後、site を次の順に外します。呼び出し元から context を渡される site、callback の中の site、基本の 3 つより下の slot を必要とする site です。
最後の種類には、generic hook、update の hook、読み取り専用の value のコピーが当たります。
それでも上限を超えるときは、map の呼び出しの site をすべて外します。
`dispatch` を使う rule では、map の呼び出しの site がどれも基本の 3 つより下の slot を必要とするため、その段階で一度にすべて外れます。

`auto` は `entry` と `tail_calls` の hook を残します。
hook を付けるものが何も残らないときは、injection が失敗します。
context を渡せる条件と callback の条件は [制約](inject-operations.md#制約を確かめる) にあります。

## lookup を 1 つだけ観測する

```json
[{"program": "xdp_ingress", "map": "sessions", "func": "xdp_ingress", "line": 42,
  "hook": "lookup_hook"}]
```

この rule は、対応している lookup のちょうど 1 つに一致する必要があります。
複数に一致すると、injection は失敗します。

- compiler は、1 つの lookup を同じ行番号のまま複数の場所へ inline 展開することがあります。そのすべてを対象にするには `"all_matches": true` を加えます。
- 一部だけを対象にするには、ロード時の命令 index を `"site_pcs": [293, 1942]` のように並べます。index は [lookups file](inject-reference.md#lookups-file-を読む) と [`--list-maps --lookups-json`](inject-reference.md#ロード済みのプログラムの-map-の一覧を読む) で確認できます。
- `func` と `line` は、lookup をその BTF 関数とその行に限ります。どちらも `map` が必要です。
- この hook には `site` 引数がなく、形は `lookup_hook(ctx, key, value)` です。

## すべての site を 1 つの hook で見る

`"dispatch": true` は、hook を付けたすべての site を、`hook` に書いた名前の 1 つの hook に送ります。
entry の呼び出しと失敗した tail call もこの hook に届きます。
observer を 1 回 attach するだけで、すべてを観測できます。

- kernel 7.0 以上 7.2.5 以下では、tail call を使うプログラムは tracing の attach を 1 つしか受け付けません。この kernel では `dispatch` が役に立ちます。
- hook の形は generic で、`hook(ctx, u64 info, const void *key, const void *value, const void *map)` です。
- `info` の下位 32 bit が site です。残りの bit と、呼び出し元ごとに渡す値は [pkg/inject がプログラムを書き換える手順](internals/inject-pipeline-and-abi.md#hook-の種類と引数を知る) を参照してください。
- `dispatch` は stack の slot をもう 1 つ使います。
- `copy_read_only`、`map_btf`、`calls` とは併用できません。

## kernel が書き換えを拒否したときの動作を知る

kernel が書き換え後のプログラムを拒否すると、`inject-run` は試行ロードを繰り返し、ロードできる書き換えが見つかるまで site を減らします。
外した site は、`load:` で始まる理由とともに `skipped` に載ります。そのプログラムでほかの site に付けた hook は残ります。

ロードできる書き換えが 1 つもないとき、またはロードをまったく書き換えられないときは、元のプログラムが hook なしでロードされます。
loader のほかのプログラムは、引き続き rule と照合されます。
ただし、次のロードは元のプログラムに戻さず、`EPERM` で拒否します。

- `--fail-closed` を付けているときは、そのようなロードをすべて拒否します。
- `map` で site を指定した rule のロードのうち、kernel から stack の監査を得られないものを拒否します。`all_matches` や `site_pcs` で複数の site に広げた rule も同じです。

rule に一致して hook なしで終わったロードは、hooks file の `refused` に `cause` と `outcome` とともに載ります。
target が正常に終了しても、injection が行われたとは限りません。診断か hooks file で確かめてください。

再試行の手順は [拒否された書き換えを site を減らして再試行する](inject-operations.md#拒否された書き換えを-site-を減らして再試行する) にあります。`EPERM` になる条件の詳細は [元のプログラムに戻る場合と EPERM になる場合を見分ける](inject-operations.md#元のプログラムに戻る場合と-eperm-になる場合を見分ける) にあります。
