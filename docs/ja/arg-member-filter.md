# 関数の引数とメンバーで絞り込む

<div class="guide-body wrap-commands">

`--arg-filter` は、`--func` で選んだ BPF 関数がどのような引数で呼ばれたかで、キャプチャする呼び出しを選びます。
整数の引数はそのまま比べられます。構造体や共用体へのポインター引数は、参照先のメンバーまでたどって比べられます。
先に `--arg-echo` で実際の値を確認してから、条件を書く流れが基本です。
どちらも `--mode entry` と `--mode exit` で使えます。
引数フィルタは entry と exit の両方で条件を満たす gated キャプチャでも使えます。

## 最小の例を試す

UPF の上り方向の capture point が IMSI と TEID を整数の引数として受け取る例です。

```bash
# 絞り込みに使える引数を確認する
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --list-params
#   imsi  [8 bytes, unsigned, arg index 1]
#   teid  [4 bytes, unsigned, arg index 2]

# 1 回だけ表示して終了する
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --arg-echo -c 1
#   upf_capture_point_ul: imsi=999990000000001 (0x38d7c50ba9c01) teid=12345 (0x3039)

# この IMSI で呼ばれたときのパケットだけを取得する
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --arg-filter "imsi=999990000000001" -w subscriber.pcapng
```

`--arg-filter "imsi=999990000000001"` を付けると、この IMSI で呼ばれたときのパケットだけを取得します。

## 対象の関数を選ぶ

対象は関数や型の情報を持つ BTF とともにロード済みの BPF プログラムです。
`-p <ID>` でプログラムを、`--func classify` でコンパイル後も残っているサブ関数を指定します。
先頭のコンテキスト引数はパラメーター一覧に含まれません。
EXT の置換関数など、対応する引数を持つエントリ関数では `--func` を省略できます。
エントリ関数にコンテキスト引数しかない場合は、`--func` でサブ関数を選びます。

アタッチの前提は [attach するサブ関数を用意する](cli/capture.md#attach-するサブ関数を用意する) を参照してください。
static 関数を選んだときの読み取りの条件は [static 関数を対象にする](cli/capture.md#static-関数を対象にする) にあります。

`-p <ID> --list-funcs` はプログラムの BTF 関数と、それぞれに attach できるかを一覧表示します。
`--func NAME --list-params` は、選んだ関数の引数のうち絞り込みに使えるものを、幅、符号、引数の位置とともに標準エラー出力に表示します。

## 整数の引数で絞り込む

`--list-params` に出た引数の名前に、比較演算子と数値を続けて書きます。
シェルが `<` や `>` をリダイレクトとして解釈しないよう、式全体を引用符で囲んでください。
引数フィルタはパケット用 DSL とは別の構文です。

| 式 | 条件 |
|---|---|
| `teid=3` | 3 と等しい。`==` も同じ意味です |
| `teid!=3` | 3 と等しくない |
| `teid>=3` | 3 以上 |
| `ret<0` | 0 未満 |
| `teid<=9` | 9 以下 |
| `teid=3..9` | 3 以上 9 以下 |

数値は 10 進数か `0x` 付きの 16 進数で指定します。
符号付きの引数とメンバーには、負の 10 進数も使えます。
列挙型には列挙子の名前ではなく数値を指定し、型の幅と符号に収まる値を使います。
`--arg-filter` を繰り返すと、すべての条件を満たす呼び出しが対象になります。
3 より大きい値を選ぶには `teid>=4` と書きます。
同じ演算子はこの後で説明するメンバー、配列の要素、`status.ret` にも使えます。

## 引数の値を表示して確かめる

`--arg-echo` は、`--func` で選んだ関数がどのような引数で呼ばれているかを表示します。
パケットの取得は行いません。
`--arg-filter "imsi=..."` が一致しないときに、IMSI が 10 進数か TBCD かなどを確かめるのに使えます。
表示の例は [最小の例を試す](#最小の例を試す) にあります。

- `--func` の指定、または絞り込める引数を持つ entry 関数が必要です。
- 既定では `--list-params` が挙げる整数引数を 10 進数と 16 進数で表示します。
  位置引数に `'q->imsi'` や `'value[0]'` のような式を書くと、その値を表示します。
- `--arg-filter` と組み合わせると、条件に一致した呼び出しだけを表示します。
- 同じ値の組が連続すると、1 行にまとめて `(xN)` と表示します。
- `-c N` で N 件表示して終了します。指定しないと Ctrl-C で止めるまで続きます。
- 対象にできるのは (プログラム, 関数) の 1 組だけです。
- `--set` と `--arg-filter @NAME` は使用できません。指定できる `--mode` も 1 つだけです。

## ポインター引数のメンバーを調べる

ポインター引数の参照先にある値で絞り込むときは、先にメンバーの一覧を確認します。
メンバーのフィルタと echo、スカラーポインターの `[0]` 読み取り、ポインターの NULL 比較、メンバーからのセットキー生成には、`bpf_get_func_arg` ヘルパーが必要です。このヘルパーは upstream Linux 5.17 以降にあります。
これらの機能の実測範囲はテストマトリクスの 6.1 以降であり、ディストリビューションのバックポート状況によって異なります。
[パケットを取得するための条件](getting-started.md#パケットを取得するための条件を確認する) にある共通の前提、Linux 5.8 以降という条件だけでは、このヘルパーは使えません。

`--list-params` に `--members` を追加すると、構造体または共用体へのポインター引数ごとに、参照先のメンバーがツリー表示されます。
対応するスカラーポインターには `[0]` の式も表示されます。配列へのポインターは先頭要素で表示されます。

```sh
sudo bpf-ninja -p <ID> --list-funcs
sudo bpf-ninja -p <ID> --func classify --list-params
sudo bpf-ninja -p <ID> --func classify --list-params --members
```

次は、`struct query` に `struct target` を埋め込んだ例です。
型名やオフセットは対象プログラムの BTF によって変わります。

```text
Filterable parameters for classify (id=42):
  q: struct query * (arg index 1)
    q->imsi  u64  off 0  size 8  unsigned  filterable
    q->target  struct target  off 8  size 4  (not filterable: final member must be an integer or enum, got struct (select one of its members))
      q->target.pdr_id  __u32  off 8  size 4  unsigned  filterable
    q->flags  __u32:3  off 12  size 4  unsigned  (not filterable: bitfield member "flags" is not supported)
```

### 出力を読み取る

各メンバー行の先頭がそのまま入力できる式です。
`off` は元のポインター `q` からのバイトオフセットで、親の行からの相対位置ではありません。
`size` は BTF 上の型の格納サイズをバイト単位で示します。
ビットフィールドでは型名の後の `:3` がビット幅を表し、`size` は引き続き型の格納サイズを示します。
バイト境界にないメンバーには端数のビットオフセットも表示されます。

`__u32` などの typedef 名は維持され、整数と列挙型には符号の有無が表示されます。
構造体や共用体そのものはフィルタに使えませんが、その子の整数メンバーは使える場合があります。

`filterable` は、フィルタと echo が使うものと同じ解決処理を通ったことを示します。
実行時にポインターを読めることや、どの呼び出しでも意味のある値が入っていることまでは保証しません。
無名の構造体や共用体のメンバーは、外側のスコープに公開された名前で表示されます。
式に無名部分の名前を補う必要はありません。
同じ名前が複数のメンバーに対応する場合は、各行に `ambiguous` と表示され、式としては使えません。
それぞれの型とオフセットは表示されるため、名前が衝突している箇所を確認できます。

### 深さと制限を確認する

表示の深さはデフォルトで 3 段です。
`q->target.pdr_id` は 2 段目に当たり、無名のコンテナーは段数に数えません。
最初は `--members-depth 1` で全体を見渡し、必要に応じて最大 32 まで増やせます。

```sh
sudo bpf-ninja -p <ID> --func classify --list-params --members --members-depth 5
```

省略した枝には理由が表示されます。
循環する型を検出した場合、無名メンバーの入れ子が 32 段を超えた場合、または引数ごとの表示が 4096 行に達した場合にも探索を止めます。
`--members-depth` は一覧表示の設定であり、フィルタ式を解決する規則は変えません。
`--members` には `--list-params` が、`--members-depth` にはその両方が必要です。
`--list-funcs`、`--list-progs`、`--dump-asm` とは併用できません。
テキストは通常の引数一覧と同じく標準エラー出力に書き込まれます。

## JSON をスクリプトで扱う

`--json` を付けると、同じ内容が標準出力に JSON で出力されます。
次の例では利用可能な式だけを `jq` で取り出しています。

```sh
sudo bpf-ninja -p <ID> --func classify --list-params --members --json > params.json
jq '.. | objects | select(.filterable? == true) | .expression' params.json
```

既存の最上位の配列、`func`、`id`、引数の各フィールドは変わりません。
生成されたフックの `status` の項目には常に `fields` 配列があり、引数と同じ形で `status.ret` と `status.flags` を持ちます。この 2 つは別々の引数ではなく、どちらも 1 つの引数 `status` の一部です。
ポインター引数には常に `kind` と `type_name` が付きます。`kind` は `ptr-struct`、`ptr-union`、`ptr` のいずれかで、`type_name` は指す先の型の名前です。

`--members` を付けた場合だけ、ポインター引数に `type` と `members` 配列が追加されます。
参照先にメンバーがなければ空配列になります。
個々のメンバーは次の形式です。

```json
{
  "expression": "q->target.pdr_id",
  "type": "__u32",
  "offset": 8,
  "size": 4,
  "signed": false,
  "filterable": true
}
```

入れ子の構造体や共用体には、さらに `members` 配列が付きます。
使えない式には `reason` が付き、整数と列挙型の `signed` は false の場合も出力されます。
`bitfield_size` はビット幅、`bit_offset` はバイト単位の `offset` に加算する 1〜7 ビットの端数です。
これらはゼロの場合に省略されます。
BTF から格納サイズを求められない型の `size` は null になります。
引数またはメンバーの `members_truncated` は、その下の表示を省略した理由です。

## メンバーの式を書く

`pdr_id` が 3 以上 9 以下の呼び出しを選ぶには、`q->target.pdr_id=3..9` と書きます。
`q->target` でポインターを 1 回たどり、`.pdr_id` で `target` の中のメンバーを指定します。

```sh
sudo bpf-ninja -p <ID> --func classify \
  --arg-filter 'q->target.pdr_id=3..9'
```

[メンバーの一覧](#ポインター引数のメンバーを調べる)では、`target` も `pdr_id` も `off 8` です。
どちらも `q` が指す先頭から数えた位置なので、8 を 2 回足す必要はありません。
プローブは BTF から求めた位置（8 バイト先）から 4 バイトを読みます。図[-@fig:arg-member-filter] のように値が 5 なら、条件に一致します。

![`q` の 8 バイト先にある `pdr_id` を読み、3〜9 の範囲と比べる](../figures/svg/arg-member-filter-ja.svg){#fig:arg-member-filter width=145mm}

入れ子の構造体や共用体には `.` を使います。2 回目の `->` や変数の添字は使えません。
比較の書き方は[整数の引数](#整数の引数で絞り込む)と同じです。たとえば、IMSI を 1 つ指定するなら `q->imsi=262010000000001` と書けます。

実際の値を確かめるには、比較演算子を省いてメンバーの式を `--arg-echo` に渡します。

```sh
sudo bpf-ninja -p <ID> --func classify \
  --arg-echo -c 10 \
  'q->imsi' 'q->target.pdr_id'
```

式を省くと、`--arg-echo` は整数の引数だけを表示します。
対象は 1 つの関数と 1 つのモードに限られます。`--arg-filter` を併用すると、条件に一致した呼び出しだけを表示できます。
`q` が NULL のときや[読み取りに失敗したとき](#読み取りの仕組みと制限を知る)は条件に一致せず、echo もその呼び出しを表示しません。

## 配列の要素を選ぶ

固定長の配列メンバーには経路のどこでも定数の添字を付けられます。
入れ子の配列には次元ごとに添字を付けます。

```sh
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'value->rules[0].action==2'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'value->counts[3]==1'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'value->grid[1][2]>=7'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-echo 'value->rules[1].action'
```

オフセットは BTF から求めます。添字と要素サイズの積を、メンバーのオフセットに足します。
`value` が配列へのポインターのとき（値の型が `__u32[4]` や `struct rule[4]` のマップのフックなど）は、`[0]` から始めて `value[0][2]` や `value[0][1].action` と書きます。
添字は 10 進数の定数で、先頭に 0 を付けません。
負の添字、変数の添字、配列の長さ以上の添字、配列以外への添字、長さ 0 の配列への添字は、フィルタの解決時に拒否します。

`--list-params --members` は配列を先頭要素で `value->rules[0].action`、`value->counts[0]`、`value[0][0]` のように表示します。ほかの要素は `0` を置き換えて指定します。
セットのキーと `--record filter` も同じ式を受け付け、コメントには `value->rules[0].action=2` のように要素名が表示されます。

## ヘルパーの結果で選ぶ

eBPF Map の更新に成功した呼び出しだけを選ぶには、まず `inject-run` の[操作一覧](inject-run-guide.md#観測する-map-と操作を選ぶ)（`ops`）に `update:any` を指定します。
そのうえで `status.ret==0` を条件にします。
`update` だけを指定すると、失敗したときにしかフックが呼ばれません。

```sh
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-filter 'status.ret==0'
```

### 成功しても `status` が 0 にならない理由

`status` はヘルパーに渡したフラグと戻り値をまとめた 64 ビットの引数です。
たとえば `BPF_NOEXIST` を指定して更新に成功すると、フラグは 1、戻り値は 0 です。
`status.ret==0` は図[-@fig:arg-hook-status] の右半分にある戻り値だけを比べるので、この更新に一致します。
全体は `0x0000000100000000` なので、`status==0` には一致しません。

![`BPF_NOEXIST` で更新に成功したときの `status.flags` と `status.ret`](../figures/svg/arg-hook-status.svg){#fig:arg-hook-status width=145mm}

`status` 全体を式で表すと `(u32)ret | flags << 32` です。
`--list-params` では、`status` の下に 2 つのフィールドが並びます。

- `status.ret` は符号付きの戻り値です。プローブが符号を拡張してから比較するので、`-17` のような負の値も指定できます。
- `status.flags` は符号なしのフラグです。プローブが上位 32 ビットを右にシフトして比較します。`delete`、`pop`、`peek` では常に 0 です。

```sh
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-filter 'status.ret==-17'
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-filter 'status.flags==1'
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-echo 'status.ret' 'status.flags'
```

この 2 つのフィールドを使えるのは、`inject-run` が生成した `update`、`delete`、`push`、`pop`、`peek` のフックだけです。
ほかの関数に `status` という引数があっても、`status.ret` や `status.flags` は使えません。

## 呼び出しフックが返すポインターの先を読む

ヘルパーやカーネル関数の呼び出しに付けた[フック](inject-call-and-capture.md#pointer-の結果の先にある-field-を読む)のうち、呼び出し先が型の分かるポインターを返すものは、その型を decl tag の `ret_type` に持ちます。
キャプチャはこのタグをもとに、`ret` にカーネルの構造体または共用体の型を与えます。型は vmlinux の BTF か、その型を定義するモジュールから取ります。
`ret->member` はポインター引数のメンバーと同じように使えます。対象は整数と列挙型で、入れ子のメンバーと定数の配列添字を書けます。ビットフィールドは使えず、`->` は 1 回だけです。

bpf-ninja は条件に書かれたフィールドを読むだけで、値の意味は解釈しません。オブジェクトをコピーすることはなく、`--record entry` は `ret` を記録しません。
読み取り中のフォールトは処理されます。読み取りに失敗した呼び出しは、[読み取りの仕組みと制限を知る](#読み取りの仕組みと制限を知る)で説明するとおり条件を通りません。参照が見つからなかった場合など、`ret` が NULL のときは、メンバーの条件がすべて不成立になり、値は書かれません。

conntrack エントリーの status を使うと、その status を持つコネクションのパケットを選べます。

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --list-params --members
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --arg-filter 'ret->status==14' --record filter -w ct.pcapng
```

ソケットの共通部分にある family を使うと、ソケットの参照のうち IPv4 で見つかったものを選べます。

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_skc_lookup_tcp --arg-filter 'ret->skc_family==2' --arg-echo 'ret->skc_num'
```

型が付くのは次の結果です。

- 構造体または共用体へのポインターを返すカーネル関数の結果です。`bpf_xdp_ct_lookup` と `bpf_skb_ct_lookup` では `nf_conn` になります。
- ソケットのヘルパーの結果です。その背後にあるカーネル構造体の型になります。`sock` のほか、`bpf_skc_lookup_tcp` では `sock_common`、`bpf_tcp_sock` では `tcp_sock` です。
- プロトタイプが BTF の型を名指しするヘルパーの結果です。`bpf_skc_to_*` のキャスト、`bpf_get_current_task_btf`、`bpf_task_pt_regs` が該当します。

マップの値、メモリ、dynptr のデータ、kptr、`void *` の結果には型が付きません。このとき `ret` に使えるのは `ret=null`、`ret==null`、`ret!=null` だけです。
ソケットの結果はカーネルの `struct sock` の系統であり、プログラムが読む `struct bpf_sock` とは別のものです。

## ネットワークバイトオーダーの値を比較する

ネットワークバイトオーダーで格納された引数やメンバーには、`be16(...)`、`be32(...)`、`be64(...)` を使います。

```sh
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'key->dport==be16(443)'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'key->addr!=be32(0x0a000001)'
```

括弧内の符号なし整数をネットワークバイトオーダーに変換してから比較します。
幅は BTF の引数やメンバーと一致する必要があり、16 ビットのポートに `be32(443)` を指定するとエラーになります。
符号付きの末端では、格納されたビット列を符号拡張してから比較します。
対応する演算子は `=`、`==`、`!=` だけです。
バイトオーダーの変換では数値の大小関係が保たれないため、`be16(1000)..be16(2000)` や `1000..be16(2000)` の範囲、`beNN` を含む大小比較は拒否します。
通常の数値は、メモリーからネイティブの整数として読み取った値を表します。

## NULL を調べてスカラーポインターを読む

ポインター引数そのものには `value=null`、`value==null`、`value!=null` を指定できます。
構造体、共用体、スカラー、`const void *` へのポインターに対応し、参照先は読みません。
`value->action!=2` を含むメンバー比較では、NULL や読み取り失敗は常に不一致になります。
読み取れなかった値をゼロとして扱うことはありません。
NULL の比較対象はポインター引数なので、`value->action==null` はエラーになります。

`const __u32 *value` や `const __u64 *value` には `value[0]` を使います。

```sh
sudo bpf-ninja -p <ID> --func ninja_seen_peek --list-params --members
sudo bpf-ninja -p <ID> --func ninja_seen_peek --arg-filter 'value[0]==64'
sudo bpf-ninja -p <ID> --func ninja_seen_peek --arg-echo 'value[0]'
```

一覧にも型、サイズ、符号とともに `value[0]` が表示されます。
対応するのは、整数または列挙型へのポインターに対する添字 0 だけで、構造体全体や型が不明な `void` の参照先は読めません。
対象フックの BTF にスカラー型が残っている必要があります。
マップを BTF なしでロードすると、フックの参照先が型不明のバイト列構造体になり、`[0]` を使えない場合があります。
queue の BTF と、typed lookup がミスしたときの引数については、[key と value で絞り込む](inject-hook-capture.md#key-と-value-で絞り込む) を参照してください。

## メンバーからセットのキーを組み立てる

セットのキーへの明示的な対応付けにもメンバー式やスカラーの参照先を使えます。

```sh
sudo bpf-ninja -p <ID> --func lookup_hook \
  --set 'ports=/sys/fs/bpf/ports,key(dport=arg:key->dport)' \
  --arg-filter '@ports'
```

すべてのキーフィールドに値を対応付ける必要があり、対応先よりも幅の広い値は拒否します。
幅の狭い符号付きの値は幅の広いフィールドに符号拡張して格納します。
読み取り元が NULL または読み取り不能なら、そのセットには一致しません。
複数のセット参照と通常の引数比較は AND 条件になり、タグや実行中のエントリー更新は整数引数の場合と同じように使えます。
メンバーのバイト列はネイティブの整数表現としてキーに入るため、セットにも対応するキーを登録してください。
`beNN` は比較値の構文であり、セットの対応付けに変換を追加するものではありません。

`key(...)` を省略すると、まずフィールドと同名の整数引数を使います。
なければポインター引数から同名のメンバーを探し、一意に決まる場合に使います。
たとえば、セットの `dport` は `key->dport` に自動で対応付けられます。
フィールドと同名のスカラーポインターは `[0]` の値を使います。
候補が複数あればエラーになるため、明示的に対応付けてください。
入れ子のメンバーには明示的なパスが必要で、`@NAME` は常にセット自体の名前を表します。

## 値をパケットと一緒に記録する

生成されたフックでキャプチャすると、これらのフィルタとセットのキーが読む値を、各パケットの pcapng コメントとして書き込みます。
たとえば `value->action=2 key->dport=443` のようになります。
`filter` は各フィールドを 1 回読み、その読み取り値ですべての条件を判定して記録するため、記録値はその条件を満たします。
記録する内容の選び方、記録しないメンバー、コメントの書式、出力例は [判断材料を packet と一緒に記録する](inject-hook-capture.md#判断材料を-packet-と一緒に記録する) にあります。

## IMSI を確認してからキャプチャする

UPF にあるような分類関数を、次の単純化した宣言で考えます。

```c
struct target { __u32 pdr_id; };
struct query {
    __u64 imsi;
    struct target target;
    __u32 flags : 3;
};

__attribute__((noinline))
int classify(struct xdp_md *ctx, struct query *q);
```

まず一覧で `q->imsi` を確認し、フィルタを置く位置と同じモードで echo を試します。
観測値が期待した IMSI であることを確認できたら、キャプチャ条件を指定します。

```sh
sudo bpf-ninja -p <ID> --func classify --list-params --members
sudo bpf-ninja -p <ID> --func classify --mode entry --arg-echo -c 10 'q->imsi'
sudo bpf-ninja -p <ID> --func classify --mode entry \
  --arg-filter 'q->imsi=262010000000001' -w subscriber.pcap
```

Entry で見える `q->imsi` はその時点までに呼び出し元がオブジェクトへ格納した値です。
query を使い回していれば前のパケットの IMSI が残っていることがあり、実行経路によっては一度も値が設定されない場合もあります。
メンバーに `filterable` と表示されても、呼び出し元が毎回そこへ値を設定するとは限りません。
Echo の結果は実際のトラフィックと呼び出し側の代入処理に照らして確認してください。
Echo が何も出力しない場合も、IMSI がゼロとは限りません。関数が呼ばれていない場合や読み取りに失敗している場合があります。

`classify` の内部で `imsi` を書き込むなら、`--mode exit` か、初期化後に呼ばれる別の関数を選びます。
位置を変えたら、そこで再び echo を確認してから絞り込みます。

```sh
sudo bpf-ninja -p <ID> --func classify --mode exit --arg-echo -c 10 'q->imsi'
sudo bpf-ninja -p <ID> --func classify --mode exit \
  --arg-filter 'q->imsi=262010000000001' -w subscriber-exit.pcap
```

Exit では終了時のオブジェクトを読みます。
Entry 時点のスナップショットではありません。
Gated キャプチャでは exit で引数比較とセットのキーを再評価し、両方の時点で一致する必要があります。
その間に関数本体や別の CPU が値を変更すると、キャプチャされないことがあります。
その時点でもポインターが読めること、および調べたい経路でメンバーが初期化されていることを確認します。

## 引数がレジスターから落ちていないか確かめる

static 関数 `classify(ctx, unused, value)` を例にします。
関数本体で `unused` を使わないと、Clang は BTF に元の宣言を残したまま、R2 に `value` を渡すことがあります。
この場合、`--list-params` では第 2 引数が `unused` でも、R2 を調べると `value` を比較してしまいます。

bpf-ninja は entry と exit のどちらでも、attach 前に、引数が 2〜5 個の static 関数で最後の引数のレジスター (この例では R3) を読む命令を探します。
Clang が引数を省いて残りを前に詰めるだけなら、呼び出し元がこのレジスターに渡す引数はありません。
関数の先頭からその命令までの経路のうち、一度も読まないうちにこのレジスターに書き込む経路が 1 つでもあれば、その読み取りは根拠にしません。
一部の経路でしか読まなくても構いません。`hash ^= x` を繰り返すループのように、読んだあとで引数を更新しても構いません。

同じレジスターのまま引数を渡す場合は、呼び出し先の BPF 関数で同じ条件を満たす読み取りがあるか、引数の数が固定で特定できるヘルパーがその引数を受け取れば、読んだものとみなします。
遠くの呼び出し先をカーネルの出力から特定できない場合、その呼び出しは根拠にしません。呼び出しより前の読み取りは使えます。

static 関数でも global 関数でも、すべての引数の大きさが BTF から分かり、各引数が 1〜8 バイトに収まる必要があります。
`__int128` などの大きな値はレジスターを 2 つ使い、それ以降の引数の位置をずらすことがあります。
また、BTF で配列として表される引数はすべて拒否します。Clang が配列として表すベクトル (`vector_size`) は、4 バイトでも複数のレジスターを使うことがあるためです。

`--arg-filter` (メンバーやセットのキーを含む)、`--arg-echo`、`--record` で引数を読むときに検査します。
`inject-run` が生成したフックでは引数の位置が決まっているため、この検査を省きます。

### 引数の位置を確認できないとき

`cannot verify argument position` と表示されたら、`__noinline` を残して関数を global にするか、パケットのフィールドで絞り込んでください。
ベクトルと 8 バイトを超える引数はポインターで渡してください。
引数が正しい位置にあっても、検査に通らないことがあります。
`if (mode == 0) value = 5;` のように、引数を一度も読まないうちに一部の経路で書き換える場合と、空のインラインアセンブリでしか使わない場合です。
たとえば `include/keep_args.h` の `KEEP_ARGS` は Clang に引数を残すよう指示しますが、レジスターを読む命令が残るとは限りません。
次の例では global 関数を使います。

```c
#include "keep_args.h"

__attribute__((noinline))
int upf_capture_point_ul(struct xdp_md *ctx, __u64 imsi, __u32 teid) {
    KEEP_ARGS(ctx, imsi, teid);
    return 0;
}
```

`KEEP_ARGS` には `q->imsi` のようなメンバーを初期化する効果はありません。
検査に通ったら、`--arg-echo` で実際の値を確かめます。

この検査は、Clang による変更をすべて検出するわけではありません。
`-O3` では、static 関数のポインター引数の代わりに、その参照先の値が渡されることがあります。
`-O2` でコンパイルするか、関数を global にしてください。
複数の関数から呼ばれる BPF 関数が、特定の呼び出し元のときだけレジスターを読むことがあります。
別の呼び出し元が、未初期化の変数や、空のメンバーだけを設定した union を渡すなどしてレジスターに値を入れなくても、その読み取りを根拠にして引数のずれを見逃すことがあります。

## 読み取りの仕組みと制限を知る

bpf-ninja は対象プログラムの BTF から、選択した関数のプロトタイプを探します。
引数の位置を特定し、typedef や修飾子を外してポインターの参照先を調べ、メンバーを名前でたどります。
無名メンバーの子は外側のスコープで解決します。
オフセットは元の参照先から累積し、最後の整数または列挙型から幅と符号を決定します。
引数についてはロード済みのプログラムの型を使います。C のレイアウトを推測したり、同名のカーネル型を代用したりはしません。

型の付いた呼び出しフックの `ret` は例外です。その型はフックの `ret_type` タグが名指しするカーネルの構造体または共用体です。動作中のカーネルの BTF から名前で探し、vmlinux になければ、その型を定義するただ 1 つのモジュールを使います。詳しくは[呼び出しフックが返すポインターの先を読む](#呼び出しフックが返すポインターの先を読む)を参照してください。

生成した entry/exit プローブは引数のポインターを取得し、null でないことを確認してからオフセットを加算します。
値の読み取りにはカーネルの `bpf_probe_read_kernel` ヘルパーを使います。
1、2、4、8 バイトのいずれかを読み、符号付きなら符号拡張、符号なしならゼロ拡張して比較や echo に使います。
メンバーの読み取り用に別のプローブを追加することはありません。

引数を取得できない、ポインターが null、カーネル読み取りに失敗した、のいずれかに該当すると、その呼び出しは引数フィルタを通りません。
Echo の読み取りに失敗した場合は、ゼロを表示するのではなくレコード全体を破棄します。
この処理は対象プログラムの戻り値を変更せず、対象のパケットもドロップしません。

使える末端の型はバイト境界にある 1、2、4、8 バイトの整数か列挙型です。
選択した経路にビットフィールドが含まれていても使えません。
配列全体、構造体や共用体全体、ポインター値も対象外です。配列の要素はほかのメンバーと同じように扱います。
ポインター型のメンバーは表示されますが、同じ構造体へのポインターも含めて参照先には進みません。

共用体の一覧はレイアウトを示すもので、呼び出し側が現在どのメンバーを使っているかは判定しません。
無名メンバー由来の名前が曖昧な場合や、累積オフセットが対応範囲を超えた場合も拒否します。
`--arg-echo` 自体はセットに対応していません。

</div>
