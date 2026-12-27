# 呼び出しとバイト数を数える

`--stat` はパケットを保存せずに、フィルタに一致した呼び出しの回数をカーネル内の BPF map に集計します。
パケットのフィールドや関数の引数も合計できます。
一致したパケットも保存するには `-w PATH` を付けます。
目的別のコマンドと出力は[定番カウントレシピ](../examples/stat-recipes.md)で探せます。

対象は、型情報（BTF）を持つロード済みの BPF プログラムです。
`-i eth0` は `eth0` に付いている XDP プログラムを選びます。
tc では `-p ID` で指定します（[ほかの選び方](capture.md)）。
[Kunai のフィルタ](../dsl-usage.md)は、XDP や tc では `eth` から、`--cgroup` のように IP ヘッダーから読み始める場合は `ipv4` か `ipv6` から書きます。
`bpf-ninja --dsl-help` でプロトコルの一覧を、`bpf-ninja --dsl-help ipv4` で IPv4 のフィールドを確認できます。

## 最小の例を試す

```bash
# XDP プログラムの入口で、宛先ポートが 443 の TCP パケットの数とバイト数を数える
sudo bpf-ninja -i eth0 --stat '(calls, bytes)' "eth/ipv4/tcp[dport==443]"
```

表を 1 秒ごとに stdout へ出し、Ctrl-C で止めたときに最後の表を出します。

```
POINT  PROG  FUNC      STATE     CALLS  DELTA    bytes  DELTA  RMISS  DELTA
1      42    xdp_main  nofollow   5021      -  4110222      -      0      -

POINT  PROG  FUNC      STATE     CALLS  DELTA    bytes    DELTA  RMISS  DELTA
1      42    xdp_main  nofollow   9804   4783  8020118  3909896      0      0
```

観測点（`POINT`）1 はプログラム 42 の関数 `xdp_main` です。
`CALLS` と `bytes` は開始からの累計、`DELTA` は前の表からの増分で、初回は `-` です。
`STATE` が `nofollow` なので、プログラムを入れ替えてもこのカウンタは元の 42 だけを数えます。
`RMISS`（`recursion_misses`）は、同じ CPU で集計用の BPF プログラム（observer）がすでに動いていて、カーネルが再実行を見送った回数です。

テキスト出力では、通知、警告、終了時の status は stderr に出ます。
この例の `complete` は、数え漏れや更新の失敗が検出されなかったことを示します。

```
stat: point 1: prog 42 func xdp_main: not following reloads; if the program is replaced, counting stops
stat status=complete recursion_misses=0
```

画面が狭いときは、次のように `jq` を使うと、読み取りごとに `[呼び出し回数, バイト数]` が、最後の行に status が表示されます。

```bash
sudo bpf-ninja -i eth0 --json --stat '(calls, bytes)' |
  jq -c '.status // [.calls.total, .values[0].total]'
```

1 つ目のコマンドはプログラムの出口で破棄したパケットを数え、2 つ目は 2 つの hook で map の検索結果を数えます。
hook は [inject-run](../inject-run-guide.md) がロード時に挿入する観測用の関数です。

```bash
# プログラムが破棄したパケットの数とバイト数を数え、終了時にだけ表示する
sudo bpf-ninja -i eth0 --mode exit --stat '(calls, bytes)' --interval 0 \
  "eth where action == XDP_DROP"

# inject-run で追加した 2 つの hook で、map の lookup の hit と miss を数える
sudo bpf-ninja -p 42 --func ninja_sessions --func ninja_sessions_miss --stat calls
```

## 数えるものを選ぶ

`--stat` には、列を 1 つ、または丸括弧で囲んだ複数の列を渡します。
丸括弧をシェルに解釈させないよう、引用符で囲んでください。
1 パケットで何回も呼び出される場合や、`bytes` が回線上のバイト数と異なる場合があります。
詳しくは[1 回の数え方を知る](#1-回の数え方を知る)を参照してください。

| 列 | 数えるもの |
|---|---|
| `calls` | 一致した呼び出しの回数です。書かなくても必ず数えます |
| `bytes` | 一致した呼び出しのパケット長の合計です。`sum(pkt_len())` の短い書き方です |
| `sum(pkt_len())` | 同じ合計を `sum_pkt_len` という名前の列に入れます |
| `名前=sum(pkt_len())` | 同じ合計を、指定した名前の列に入れます |
| `sum(arg:site)` | 引数 `site` の合計を `sum_arg_site` という名前の列に入れます |
| `ports=sum(be16(arg:value->port))` | 16 bit のポート番号をネットワークバイト順から変換して合計します |

- 1 つの `--stat` が 1 つの表になります。複数の列は丸括弧の中に並べてください。
  値の列は `bytes` を含めて 8 個まで指定できます。
- 名前に使えるのは英数字と `_` で、数字からは始められません。
  `calls`、`bytes` と、`_missing` または `_lost` で終わる名前は使えません。
- `--interval N` は、`N` 秒ごとに数を表示します。先頭に 0 があっても 10 進数で読み、`010` は 10 秒です。既定は 1 です。0 では終了時にだけ表示します。
- `--mode` は `entry` か `exit` を 1 つだけ指定できます。`--mode xdp` とは併用できません。
- 次の指定とは併用できません。`-c`、`--emit`、`--snaplen`、`--raw-dump`、`--split-by-tag`、`--max-bytes`、`--null-output`、`--arg-echo`、`--dump-asm` が該当します。
- `capture` 句は使えません。共通の条件は `where` に書いてください。

`-w` がなく、列もキーもフィルタもパケットを読まないときは、軽い observer を使います。

### 一致したパケットも保存する

```bash
sudo bpf-ninja -i eth0 --stat '(bytes,hist(pkt_len()))' --json -w hits.pcapng 'eth/ipv4/tcp[dport==443]'
```

1 本の observer が同じ条件で集計とキャプチャを行います。
すべての表を更新してからリングに記録用の領域を確保するので、リングが満杯でも呼び出しを数えます。
最初から最後まで記録した場合、終了時に表を 1 つ 選び、全観測点の `calls` を合計してください。
stderr のキャプチャ報告にある `exported + ringbuf_reserve_fail + lookup_miss + copy_fail` と一致します。
集計とキャプチャの両方の status を確認してください。

- `-w` にはファイルのパスを渡してください。stdout には表か JSON Lines を出すため、`-w -` は使えません。
  stdout を `PATH`、CPU ごとの `PATH.cpuN`、結合用の一時ファイル `PATH.merging` にリダイレクトしないでください。
- 生成した hook で `-w` を使うと、既定の `--record filter` が絞り込みに使った引数の値をパケットのコメントに記録します。
  記録しない場合は `--record none` を指定します。
- [pcapng のセクションコメント](output.md) には、時刻の計測に使った時計と、開始時に attach した対象が残ります。
  `--record-ident` を付けると、`--record none` でも各パケットのコメントにバッファのカーネルアドレスがそのまま入ります。
  このファイルは公開しないでください。`--stat` と一緒に `--record` や `--record-ident` を使うには `-w PATH` が必要です。
- 集計結果を書き込めない場合も、キャプチャを止めてリングに残ったパケットを読み出し、保存に成功すればファイルを結合します。
  パイプが閉じると、最後の JSON の status が届かないことがあります。
- 記録するタグは最後に引いた集合のものです。その集合と `by @名前` に使う集合は合わせて 2 つまでです。
- パケットのない呼び出しは `--stat calls` でも `NOPKT` に入ります。

### 複数の表を出す

```bash
sudo bpf-ninja -i eth0 --mode exit --stat 'bytes by action' --stat 'calls by ipv4.protocol' 'eth/ipv4'
```

1 本の observer が条件を 1 回だけ調べ、指定した順に表ごとの map を更新します。
表は `STAT 1`、`STAT 2` の順に出ます。
起動済みのプログラムを `bpf-ninja --stat` で数える場合、どれかの表に `by arg:site` があれば、すべての表で開始時に選んだプログラムだけを数えます。
[inject-run で数える場合](#inject-run-でロード時から数える)は、このキーを使ってもロードし直したプログラムに追従します。
どれかの表がパケットを読む場合、パケットのない呼び出しはすべての表で `NOPKT` に入ります。

パケットの式とキーには、すべての表で合わせて 8 枠を使えます。
それぞれ 1 枠を使い、64 bit を超えるキーだけは 2 枠を使います。
`pkt_len()` 単独の列や `bytes`、引数はこの枠を使いません。
`sum(pkt_len() - 14)` のような計算式は 1 枠使います。
タグをキーに使える集合は 2 つまでです。

### 値の分布を見る

```bash
sudo bpf-ninja -i eth0 --stat '(bytes, size=hist(pkt_len())) by ipv4.protocol' 'eth/ipv4'
```

`hist` には `sum` と同じ式を指定できます。
表の下に、観測点とキーごとに、件数が 1 以上の区間の累計と差を表示します。
区間は 0、1、2〜3、4〜7 と続きます。
符号付きの引数や、引き算や負の定数を含む式で値が負になった場合は、負の件数を別に数えます。
読めない値は `missing` だけを増やします。

JSON では `form` が `hist` になり、`buckets` 配列の 66 要素に累計と差が入ります。
添字 0 は値 0、添字 k（1〜64）は 2^(k−1) 以上 2^k 未満、添字 65 は負の値の件数です。
終了時の全区間の件数の合計は `calls - missing` です。

ヒストグラム 1 列は CPU 1 個、1 行あたり 528 バイトを使います。
ヒストグラムを 1 列でも含む表では、キーに使える行数の既定値は表全体で 1,024 行です。
前面でキーなしの hook を追うと、さらに 1,024 行を予約します。CPU が 128 個なら 1 列あたり約 66 MiB です。

### 最小値と最大値を見る

```bash
sudo bpf-ninja -i eth0 --stat '(lo=min(ipv4.ttl), hi=max(ipv4.ttl))' 'eth/ipv4'
```

`min` と `max` には `sum` と同じ式を指定できます。
取り付けてからの 0 以上の値のうち、最小値と最大値を表示します。前回との差は出しません。
該当する値がないとき、表では `-` を表示し、JSON では `total` を省きます。
キー全体の行や `--sum-progs` でも同じ規則で最小値と最大値を求めます。

- 読めなかった値は `missing` に、負の値は `lo_negative` や `hi_negative`（JSON では `negative`）に数えます。
- 更新を 4 回試みても反映できなかった件数を `lo_lost` や `hi_lost`（JSON では `lost_updates`）に出します。
  この場合、実際の最小値は表示より小さく、最大値は表示より大きいことがあり、終了時の状態は `incomplete` になります。
- これらの件数には累計と差があります。負の値や更新の失敗で `missing` は増えません。

### パケットの値を合計する

IPv4 のペイロード長を合計するには、IPv4 の全長からヘッダー長をバイト単位で引きます。
これで Ethernet のパディングを除けます。

```bash
sudo bpf-ninja -i eth0 --stat 'payload=sum(ipv4.total_length - ipv4.ihl * 4)' 'eth/ipv4'
```

[Kunai のフィルタ](../dsl-semantics.md) と同じ整数の式で、フィルタにあるレイヤーやラベルを参照できます。
64 bit を超えるフィールドは `ipv6.src[64:128]` のようにスライスしてください。
パケットの式には DSL が必要です。`arg:` は別の列に書いてください。

先頭 512 バイトからはみ出したフィールドや、省略されたレイヤーの値は、その列だけで `missing` に数えます。
呼び出しは `CALLS` に入ります。
引き算や負の定数を含む式の合計は符号付きで表示します。
読み取りの間の CPU ごとの増減は 64 bit に収まる必要があります。64 bit のフィールドを選ぶと桁あふれの警告が出ます。

### 引数やメンバを合計する

`--func` で関数を選び、[引数の式](../arg-member-filter.md)の先頭に `arg:` を付けます。
たとえば、次の例で update が 2 回とも `-17` を返すと、`ret` の合計は `-34` になります。

```bash
sudo bpf-ninja -p 42 --func ninja_sessions_update --stat 'ret=sum(arg:status.ret)'
```

- 1、2、4、8 バイトの整数か enum を指定します。
  enum 型の引数は `--list-params` に表示されず、`--arg-filter` や `--arg-echo` では使えませんが、`--stat` では直接指定できます。
  `arg:key[0]` や `arg:value->items[2].size` のように、ポインタを 1 回たどってメンバや配列の要素を指定できます。
  真偽値、ビットフィールド、配列や構造体の全体は指定できません。
- 既定ではホストのバイト順で読みます。
  ネットワークバイト順の値は、ビット幅に合わせて引数を `be16`、`be32`、`be64` のいずれかで囲んでください。
  変換後も、符号の有無は BTF の型に従います。
- 起動時に選んだ関数すべてに、指定した引数やメンバが必要です。
  追従先にない場合は、その行が `skipped` になり、理由に `filter_unresolved` と出ます。
  通常の static 関数では、`--stat` はコンパイラの最適化後に引数の位置を確認します。
  確認できない場合、引数を使う列やキー、`--arg-filter` を断ります。
- `--mode exit` では、関数が戻る時点でポインタの先を読みます。
  フィルタと合計に同じメンバを指定すると、それぞれ別に読みます。
  その間に別の CPU が map を更新すると、値が異なることがあります。

ポインタが NULL の場合や読み取りに失敗した場合も、呼び出しは `CALLS` に数えます。
読めなかった列だけは値を足さずに、表の `ports_missing` などの列と JSON の各値の `missing` に回数を記録します。
`calls - missing` が正なら、合計をこの数で割ると、読めた値の平均が出ます。

読み取りの間に CPU ごとに加算する値の合計は、引数と同じ符号の有無で 64 bit に収まる必要があります。
この間の桁あふれは検出できないため、64 bit の引数を合計すると警告が出ます。
`--interval 0` では、起動から終了までが 1 区間です。

## 1 回の数え方を知る

- 1 個のパケットが hook を何回も呼ぶことがあります。プログラムが map を 2 つ引く場合やループする場合です。hook の `bytes` は呼び出しのたびにパケット長を足すため、通信量とは一致しません。
- プログラムの入口と出口では、1 回の呼び出しが 1 個のパケットを処理します。カーネルが 1 つの `sk_buff` にまとめた GSO や GRO のパケットは 1 回と数えます。
- `pkt_len()` は、その hook のフィルタが読める先頭からの長さです。IP ヘッダーから始まる hook では Ethernet ヘッダーを含みません。
- `--mode exit` では、プログラムがパケットを変更した後の長さになります。
- multi-buffer の XDP プログラムでは、パケットの先頭の連続した部分だけの長さになります。
- `--tc-vlan-reinsert` を付けると、戻した VLAN タグ 1 つにつき 4 バイトを足します。このとき、カーネルがコンテキストの型を失う static な tc 関数では `bytes` を使えません。

### パケットのない呼び出し

`sock-ops` のように、パケットがなくても呼ばれる種類の hook があります。
`-w` がある場合や、列、キー、フィルタのどれかがパケットを読む場合、そのような呼び出しは一致したかどうかを判定できません。
`CALLS` には入れず、`NOPKT` という列で別に数えます。
`-w` がなく、列もキーもフィルタもパケットを読まない場合は、通常の呼び出しとして `CALLS` に入ります。
static な関数のコンテキストを読めなかった場合や、フィルタや集計に必要なパケットのコピーに失敗した場合も `NOPKT` に入ります。

## キーごとに数える

`--stat` の列のあとに `by` を 1 回書きます。
`by` のあとが表のキーです。すべての列をこのキーごとに分けます。
起動済みのプログラムを `bpf-ninja --stat` で数える場合、`by arg:site` や `--no-follow` を指定しない限り、生成した hook に追従します。
新しい観測点では、直近に集合から読んだタグなど、分かっているキーの行を用意してから数え始めます。

キーのあとに `max_entries N` を書くと、キーに使える行数を指定できます。
たとえば次のコマンドは、宛先別に呼び出しを数え、最大 50,000 行まで保持します。

```bash
sudo bpf-ninja -i eth0 --stat 'calls by ipv4.dst max_entries 50000' 'eth/ipv4'
```

- 1 から 1,000,000 までの整数を 10 進数で指定します。`by` がないときは `max_entries` を指定できません。
- `--stat` ごとに map が 1 つあり、行数の上限も別々です。既定値は 16,384 行で、`hist` を含む表では 1,024 行です。
- 同じ表で数える全関数、全プログラム、再ロード後のプログラムでこの行数を共有します。
  同じ宛先でも観測点が 2 つなら 2 行を使います。各観測点の `other` は別枠です。
- 一度行を確保したキーは、集計が終わるまで入れ替わりません。
  表が埋まると、後から現れたキーは呼び出しがいくら多くても `other` に入り、合計の `(all)` にも含まれます。
  再ロード後のプログラムで既知のキーが入りきらないときは、その表に限り、新しい観測点では `other` だけに数えます。

8 ビット以下のパケットフィールドでは、実際に現れない値も含めて 0 から数値順に行を確保します。
`by ipv4.protocol max_entries 2` で行があるのはプロトコル番号 0 と 1 だけなので、すべてのパケットが `other` に入ることもあります。
IPv4 の全プロトコルを区別するには、観測点ごとに 256 行が必要です。
`by action` では verdict の値が小さい順に行を確保します。
最初の値は XDP では 0、tc では −1 です。

表が埋まると stderr に通知が出ます。
行を増やすには、`max_entries` を大きくして数え直してください。

### 呼び出し回数が多いキーを表示する

`--stat` と `stat HOOK` のテキスト出力では、開始からの呼び出し回数が多いキーを既定で 20 件表示します。
`stat del` と `stat add --replace` では、古い集計結果が消えるため、既定ですべてのキーを表示します。
表ごとに、観測点別に順位を付けます。
`--sum-progs` を使うと関数別になります。
同じ回数ならキーの数値順です。

どちらも `--top N` で表示件数を変えられます。
次は `sudo bpf-ninja stat rec_pols@ingress --top 1` で最も呼び出し回数が多いポリシーを表示した例です（一部の列を抜粋）。

```text
arg:key->policy_index  CALLS  DELTA  bytes
                (all)      6      -    384
                    3      3      -    192
             (2 more)      3      -    192
                other      0      -      0
```

- `(2 more)` は、個別に記録した残り 2 件（1 回と 2 回）の合計です。
  差分とヒストグラムも合計し、最小値と最大値は残りのキー全体から求めます。
  残りが 1 件なら、そのキーを表示します。
- `other` は、表が満杯になるなどしてキー別に記録できなかった呼び出しの合計です。
  `--top 0` で記録済みの全キーを表示しても、`other` の内訳は分かりません。

表示件数を変えても、`max_entries` やカウンタの一覧は変わりません。
`--json` は常に全行を出力するため、`--top` と併用できません。

### メモリ使用量を見積もる

`other` を含む行数に、カーネルが使える CPU の総数（possible CPUs）と値のサイズを掛けます。
上の例で観測点が 1 つ、CPU が 128 個なら、件数に 50,001 × 128 × 8 = 51,201,024 バイト（約 49 MiB）を使います。
`hist(pkt_len())` を加えると、値のサイズは 8 バイトから 536 バイトになり、合計は約 3.2 GiB です。
このほかにハッシュの管理や、行の読み取り、並べ替え、表示にもメモリを使います。

観測点が固定なら、カーネルは map のメモリをあらかじめ確保します。verdict などキーが決まっている表では、必要な行だけを確保します。
hook に追従するときは、行を追加するたびにメモリを確保します。見積もりには、後から追加する観測点の分も含めます。

bpf-ninja は map を作る前に最大使用量を確認し、大きい場合は stderr に表示します。
CPU ごとの値が 32 KiB を超える場合や、表の見積もりがメモリの 4 分の 1 を超える場合は作成を断ります。
確認できる cgroup の上限も考慮し、map の作成と表全体の読み取りに必要な空きメモリも確認します。
cgroup のファイルキャッシュは空きとして数えます。

### verdict や呼び出し位置で分ける

```bash
sudo bpf-ninja -i eth0 --mode exit --stat 'bytes by action'
sudo bpf-ninja -p 42 --func ninja_sessions --hooks-json hooks.json --stat 'calls by arg:site'
```

- `by action` はプログラムの出口で verdict ごとに分けます。
  `--mode exit` を指定し、`--func` と `--site` は付けません。
  名前と 0 以外の値の扱いは Kunai の `action` と同じです。
- `by arg:site` は生成した hook の引数 `site` が示す呼び出し位置ごとに分けます。
  起動済みのプログラムを `bpf-ninja --stat` で数える場合は、ロード時の [hooks ファイル](../inject-hook-capture.md) を渡してください。
  プログラム ID とカーネルのタグが一致する必要があります。ロードし直すと位置が変わることがあります。

```text
POINT  PROG  FUNC      STATE           action  CALLS  DELTA  bytes  DELTA  RMISS  DELTA
1      42    xdp_main  nofollow         (all)      5      -    320      -      0      -
1      42    xdp_main  nofollow  XDP_PASS (2)      3      -    192      -      -      -
1      42    xdp_main  nofollow  XDP_DROP (1)      2      -    128      -      -      -
1      42    xdp_main  nofollow         other      0      -      0      -      -      -
```

観測点ごとに、キーの行と `other` の合計を `(all)` に表示します。
呼び出しが 0 回のキーは省きますが、`other` は 0 回でも表示します。
名前のない verdict や表の上限を超えたキーは `other` に入ります。
`RMISS`、`NOPKT`、追従の欠けは `(all)` にだけ表示します。

### 引数やパケットのフィールドで分ける

```bash
sudo bpf-ninja -p 42 --func ninja_sessions_update --stat 'calls by arg:status.ret'
sudo bpf-ninja -p 42 --func ninja_bpf_fib_lookup --stat 'calls by arg:ret'
sudo bpf-ninja -i eth0 --stat 'bytes by ipv4.protocol' 'eth/ipv4'
sudo bpf-ninja -i eth0 --stat 'calls by ipv4.dst' 'eth/ipv4'
sudo bpf-ninja -i eth0 --stat 'bytes by ipv6.src' 'eth/ipv6'
sudo bpf-ninja -p 42 --func rec_pols --stat 'calls by arg:value->port'
```

- `arg:status.ret` は生成した hook に渡された結果を入口で読めます。
  既知のエラーは `-17 (EEXIST)` や `-524 (ENOTSUPP)` のように名前付きで表示します。
  行に空きがある限り、0、−1 から −133、−524 を個別に数えます。
  残りは `other` に入れます。
- [呼び出しの hook](../inject-call-and-capture.md) では、`arg:ret` を hook の BTF タグが示す幅と符号で読みます。
  符号付きの結果が既知の errno の負の値に一致すると、キーを表では `-22 (EINVAL)`、JSON では `{"value":-22,"name":"EINVAL"}` と表示します。
  この値がエラーを表すかどうかは呼び出し先の戻り値の仕様を確認してください。
  負の値はそのまま合計に加え、ヒストグラムでは区間 65 に入れ、最小値と最大値では別に数えます。
- `bpf_fib_lookup` では負のエラーと正の結果コードが別々の行に出ます。
  `bpf_ktime_get_ns` など符号のタグがないヘルパーの戻り値と、カーネル関数の 8 バイトの戻り値は符号なしです。
  ポインタはそのままキーや集計の値には使えません。
- ほかの整数の引数やメンバーは `sum(arg:...)` と同じ規則で指定します。キーには `arg:` の式を 1 つ書き、ホストのバイト順で読みます。
  ポインタが NULL の場合やメンバーを読めない場合は、呼び出しを `other` に入れます。値が 0 のキーには専用の行があります。
- パケットのキーには、DSL フィルタの 128 bit までのフィールドやスライスを指定できます。ラベルも使えます。
  IPv4、IPv6、MAC のアドレス全体を指定すると、アドレスの形式で表示します。フィールドを読めない場合は `other` に入れます。

8 bit を超えるパケットのキーと、`site`、`status.ret` 以外の引数では、observer が初めて値を読んだときに行を追加します。

最後の行をほかの CPU が予約中の場合やメモリを確保できない場合に、キーが表になければ `other` に数えます。
表が満杯になると、新しいキーを検索して見つからなければ、空きを 1 回確認し、行を追加せずに `other` を検索します。
読み取り中に追加したキーは、次の表示で初めて現れることがあります。

読み取りや表示に時間がかかっても、集計は続きます。指定した間隔で表示できない回は飛ばします。
表が大きいときは `--interval` を長くするか、`--interval 0` で終了時にだけ表示してください。

### 集合のタグごとに数える

```bash
sudo bpf-ninja -i eth0 --set "ports=$PIN" --stat 'bytes by @ports' 'eth/ipv4/tcp[dport in @ports]'
```

[集合](sets.md) の名前には識別子を使います。
パケットのフィルタか `--arg-filter @ports` で、その集合を 1 回だけ引いてください。
すべての集合に一致した呼び出しを、指定した集合のタグで分けます。
同じタグのエントリーは 1 行にまとまります。タグの既定値は 1 です。

読み取りのたびに新しいタグをカウンタの map に加えます。
それまでの分は `other` に残ります。`--interval 0` では起動後に追加したタグの分はすべて `other` に入ります。
エントリーを削除しても数は残り、キーの枠は空きません。
状態が `capped` か `finalized` になると、そのエントリーは一致しなくなります。タグごとに 1 回警告を出します。

## 表を読む

プログラムと関数の組が 1 つの観測点で、それぞれに合計の行があります。
2 つのプログラムに同じ名前の関数があれば、2 行になります。

| 列 | 意味 |
|---|---|
| `POINT` | 観測点の番号です。順に割り当て、同じ実行の中では使い回しません |
| `PROG`、`FUNC` | プログラムの ID と関数名です |
| `STATE` | 行の状態です。次の節で説明します |
| `CALLS` と名前の付いた列 | observer を付けてからの累計です |
| `RMISS` | カーネルが observer を動かさなかった呼び出しの回数 (`recursion_misses`) です |
| `GAPS`、`GAP_MS` | その関数を追えなかった回数と、その時間（ミリ秒）です。hook を追う実行にだけあります |
| `NOPKT` | パケットがないか、読み取れなかった呼び出しの回数です。起こりうるときだけ表示します |
| `DELTA` | 左隣の列の、前の表からの増分です |

`-` は値がないことを表します。最初の表の `DELTA` はすべて `-` です。
observer が動いている間は、表の数を同じ瞬間に読めません。そのため、`CALLS` と `bytes` は処理中の呼び出しの分だけずれることがあります。
最後の表は observer を外してから読みます。数え漏れや更新の失敗がなかったか、終了時の status を確認してください。

`--sum-progs` を付けると、同名の関数の行をプログラムをまたいで足します。
観測点の番号とプログラム ID を並べ、状態はいちばん悪いものを表示します。
`skipped*` は合計に入らなかった観測点があるという意味です。
JSON の行はプログラムごとに分かれたままです。

## map の lookup の hit と miss を数える

[inject-run](../inject-run-guide.md) の rule の `ops` に `lookup:any` を指定すると、hit と miss に別々の hook が付きます。
既定の接頭辞で `sessions` という map を調べる場合は、次のように両方の hook を選びます。

```bash
sudo bpf-ninja -p 42 --func ninja_sessions --func ninja_sessions_miss --stat calls
```

`ninja_sessions` の行の `CALLS` が hit の回数、`ninja_sessions_miss` の行の `CALLS` が miss の回数です。
hook 名を変えた場合は、`--list-funcs` に表示される名前を使います。

## reload 後のプログラムを数える

`STATE` は、その行が何を数えているかを表します。

| 状態 | 意味 |
|---|---|
| `follow` | `inject-run` が生成した hook です。後からロードされた、同じ hook を持つプログラムも、それぞれ別の行で数えます |
| `nofollow` | このプログラムだけに observer が付いています。プログラムが置き換わると数は増えなくなります |
| `replaced` | `--prog-name` なしで `-i` を指定したときだけの状態です。インターフェースの XDP プログラムが替わり、交代後のプログラムではこの関数を観測できませんでした |
| `stopped` | 最後の数が届かなかったため、次の `stat del` で受け取れるように残しています |
| `gone` | `stat reattach` でカーネルがプログラムを解放しました。行には最後の数が残ります |
| `skipped` | observer を付けられませんでした。理由は stderr と JSON の `skip_reason` に出ます。付け直しに失敗した場合は、それまでの数が残ります |

`-i` では読み取りのたびにインターフェースを確認します。
開始前にロード済みのプログラムに替わると、追従する hook でも観測できないことがあります。
開始後にロードされたプログラムについては、追従の処理が終わった後の最後の読み取りで hook ごとに確認します。
観測できた hook は `follow` のままです。`replaced` の行にも元の数は残り、終了時の状態は `incomplete` になります。

状態の種類は、今後のバージョンで増えることがあります。

プログラム 42 の 2 つの hook が、プログラム 57 としてロードし直されると、表は次のようになります。

```
POINT  PROG  FUNC                 STATE    CALLS  DELTA  RMISS  DELTA  GAPS  DELTA  GAP_MS
1      42    ninja_sessions       follow  118000      0      0      0     0      0       0
2      42    ninja_sessions_miss  follow     312      0      0      0     0      0       0
3      57    ninja_sessions       follow   30000   5021      0      0     1      0      23
4      57    ninja_sessions_miss  follow      75     12      0      0     1      0      23
```

- 新しいプログラムの行は、すべての hook について、observer を付けられたか、取り付けが遅れたかが分かってから、まとめて現れます。
- このとき stderr に `now also counting prog 57` と出ます。プログラム 42 の行は残ります。そのプログラムがまだ動いているかどうかは表示しません。
- 新しいプログラムに別の observer が付いていると、どの hook も数えません。行はすべて `skipped` になります。
- hook の追い方と追えなかった理由は、キャプチャと同じです。[reload 後のプログラムを追う](../inject-hook-capture.md#reload-後のプログラムを追う) を参照してください。`--no-follow` を付けると、開始時に指定したプログラムだけを数えます。

## 数がそろっているかを確かめる

集計終了時の status は、テキスト出力では stderr に、`--json` では stdout の最後のオブジェクトに出ます。
キャプチャ報告はどちらでも stderr に出ます。
hook を追う実行では、[capture status](../capture-lifecycle.md) と同じ follow のフィールドが付きます。

```
stat status=incomplete recursion_misses=0 follow_attached=2 follow_held=0 follow_gaps=2 follow_gap_ms=46
```

次のどれかに当てはまると、status は `incomplete` になります。

- `recursion_misses` が 0 ではありません。表の `RMISS` で確認できます。
- 追えなかった期間があります。後からロードされたプログラムが、observer のない状態で動いたか、動いた可能性があります。
- 最小値か最大値の `lost_updates` が 0 ではありません。
- `replaced` の行があります。
- 追える数を超えるプログラムがロードされました。このときは `follow_over_limit=N` が付き、数えなかった関数の数を示します。
- 最後の読み取りか、集計結果の書き込みに失敗しました。どちらも終了コードは 1 です。集計が `incomplete` というだけなら 0 で終わります。

observer が付いていた期間に一致した呼び出しの本当の回数は、`calls` 以上、`calls + recursion_misses` 以下です。
この範囲に `NOPKT` の呼び出しは含みません。合計の列については、このような範囲を示せません。

途中の読み取りに失敗すると、その回は表示せずに警告を出し、次の回が長い間隔の分を示します。

## JSON Lines で出力する

`--json` を付けると、stdout には 1 行に 1 つの JSON だけを出力します。
読み取るたびに行ごとの `stat` を出し、最後に `status` を 1 行出します。

```json
{"type":"stat","stat":1,"time":"2026-12-25T10:00:02Z","interval_ms":1000,"point":1,"slot":0,"prog_id":42,"func":"xdp_main","mode":"entry","state":"nofollow","calls":{"total":9804,"delta":4783},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":8020118,"delta":3909896,"missing":{"total":0,"delta":0}}],"recursion_misses":{"total":0,"delta":0}}
{"type":"stat","stat":1,"time":"2026-12-25T10:00:02Z","interval_ms":1000,"point":2,"prog_id":43,"func":"classify","mode":"entry","state":"skipped","skip_reason":"program (id=43) function \"classify\": observer_load_failed: ..."}
{"type":"status","status":"complete","recursion_misses":0}
```

| `stat` のフィールド | 意味 |
|---|---|
| `time` | 読み取った時刻 (UTC) です |
| `interval_ms` | 前の読み取りからの時間（ミリ秒）です。最初の読み取りにはありません |
| `point`、`prog_id`、`func`、`state` | 表の `POINT`、`PROG`、`FUNC`、`STATE` と同じです |
| `by` | 指定したキーです。全体の行には `key` も `other` もありません |
| `key` | キーごとの行に整数の `value` と、名前が分かれば `name` が入ります |
| `key.address` | IPv4、IPv6、MAC のアドレスの文字列です。数値も残ります |
| `key.value_hi` | 64 bit を超えるキーの上位の値です。0 でも入ります。上下を丸めずに符号なし整数として読み、`value_hi × 2⁶⁴ + value` で元の値を求めます |
| `other` | `other` の行だけに `true` が入ります |
| `stat` | 指定順に 1 から始まる表の番号です |
| `slot` | 表 N の BPF map `ninja_table_N` での付け先の番号です。`bpftool map dump` の表示と対応します |
| `mode` | `entry` か `exit` です |
| `skip_reason` | `skipped` になった理由です |
| `calls` | 一致した呼び出しの回数です |
| `values` | そのほかの列を、書いた順に並べたものです。`calls` だけのときは空の配列です |
| `no_packet` | パケットがないか、読み取れなかった呼び出しの回数です。起こりえないときはありません |
| `recursion_misses` | 表の `RMISS` と同じです |
| `follow_gaps`、`follow_gap_ms` | 追っている関数の `GAPS` と `GAP_MS` です。`skipped` の行の時間は報告した時点までなので、実際に観測していない時間はこれより長くなります |

### 値を読む

- `calls`、`no_packet`、`recursion_misses`、follow の 2 つのフィールドは、`total` と `delta` を持つオブジェクトです。最初の読み取りに `delta` はありません。
- `values` の合計の要素には、同じ 2 つのフィールドのほかに、`name`、`form` (`sum`)、合計した式の `expr` があります。`missing` は値を読めなかった呼び出しの回数で、`pkt_len()` では常に 0 です。
- 最初から数えられなかった `skipped` の行には、`slot`、`calls`、`values`、`no_packet`、`recursion_misses` がありません。
- `status` の行には `status` と `recursion_misses` があります。hook を追った実行では `follow_attached`、`follow_held`、`follow_gaps`、`follow_gap_ms` も付きます。`follow_over_limit` は 0 でないときだけ付きます。

### 変わらないこと

- フィールドの名前と意味は変えません。今後のバージョンではフィールドと `state` の値を足すだけなので、知らないものは無視してください。
- `interval_ms` と `delta` があるのは、同じ出力に前の読み取りがあるときだけです。
- フォアグラウンドで行を出すのは observer を付けている間と、外した後の最後の 1 回だけです。
- `point` は 1 回の実行の中で観測点を識別します。`slot` は、今後のバージョンで別の行に使い回すことがあります。map について、このほかの約束はありません。
- 数は 10 進数で書き、2^53 を超えることがあります。大きな整数を正確に扱えるパーサーで読んでください。

## 制限を知る

- tail call で入った実行では、呼ばれたプログラムの入口と出口の observer が動かないため、そこでは数えられません。`inject-run` の `entry` の hook で数えてください。[プログラムの入口と呼び出しの観測](../inject-call-and-capture.md) で説明しています。
- ほかのツールが同じ関数に attach または detach すると、そのとき実行中の呼び出しで出口の observer が動かないことがあります。`recursion_misses` には表れません。
- フォアグラウンドでは、置き換えられたプログラムの行は出力に残り、プログラムと map も終了までロードされたままです。`inject-run` のカウンタについては[使われなくなったプログラムを解放する](#使われなくなったプログラムを解放する)を参照してください。
- 後からロードされたプログラムで追えるのは、1,024 個の関数までです。それを超えた関数は数えず、行もありません。
- 数は実行のたびに 0 から始まります。map は終了時に解放されます。
- カーネル 6.19 から 7.2.5 では、tail call を使うプログラムの関数の出口を別のツールが観測していると、observer を付けません。行は `skipped` になり、target が 1 つだけなら実行を中止します。[使えない組み合わせを確かめる](gated-capture.md#使えない組み合わせを確かめる) を参照してください。

## inject-run でロード時から数える

ローダーが動いている間に、別の端末で `sudo bpf-ninja stat` を実行します。
同じ network namespace の全 `inject-run` について、カウンタと利用できる hook を一覧にします。
どちらのコマンドにも root 権限が必要です。

```text
PID  COMMAND   PROGRAM  FUNC      COUNT  LOADED  CALLS     STATE
60   ./loader  egress   rec_pols  calls       1      2  counting
60   ./loader  ingress  rec_pols  bytes       1      3  counting
60   ./loader  later*   rec_*     calls       0      -   waiting
```

`counting` の各行は、あるルールの 1 つの hook で集計している表です。
`LOADED` は今カウンタが付いているプログラムの数、`CALLS` はすでに解放された分も含む全世代の合計です。
`COUNT` の `-` はカウンタがないことを、`CALLS` の `-` は測定値がないことを示します。

- `uncounted` の hook には `stat add` でカウンタを付けられます。
  `deleted` は `stat del` で止めたものです。
  カウンタを付ける要求が拒否されると `refused`、ロード済みのプログラムに関数がなければ `unavailable`、プログラムを確認できなければ `unknown` です。
- `waiting` は条件に合うロードを待っています。
  そのルールで hook なしのプログラムが動くと `incomplete` になり、ロード 1 回につき `follow_gaps` が 1 増えます。
- `gone` は `stat reattach` で最後の世代まで解放した状態です。
  `stopped` のカウンタにはまだ受け取っていない集計結果が残っています。

### 表を選んで読む

```text
$ sudo bpf-ninja stat rec_pols@ingress
PID 60  rec_pols@ingress
POINT  PROG  FUNC      STATE   CALLS  DELTA  bytes  DELTA  RMISS  DELTA  GAPS  DELTA  GAP_MS
1      97    rec_pols  follow      3      -    192      -      0      -     0      -       0
```

`HOOK@PROGRAM` の `PROGRAM` には[ルール](../inject-reference.md)の `program` の値をそのまま書きます。
複数の入口関数がカーネル上で同じ短い名前を持つ場合も、その名前のルールに一致したロードをすべて選びます。
個別に操作するには、入口関数の名前ごとにルールを分けます。
カーネル上の名前か入口関数名がルールの名前と違う場合は、表の前の `POINT` 行でプログラムを確認できます。

- `stat rec_pols` は各プログラムの表を別々に出します。
  `stat '*@ingress'` や `stat 'rec_*'` のようにパターンは引用符で囲みます。
  特殊文字は `*` だけで、両側で 0 文字以上に一致します。
- コマンド名と同じ hook は `stat 'add@*'` や `stat 'h@*'`（ヘルプの別名）のように指定します。
  一致するものがなければ標準エラーに一覧を出します。
- `stat --pid 60` で対象の `inject-run` を 1 つに絞れます。
  1 つの `inject-run` が同時に受け付ける読み取りは 2 件までで、3 件目は再試行を求められます。
  5 秒間何も送ってこないプロセスがあると、ほかの結果を表示して終了コード 1 で終わります。

### カウンタを追加、削除する

`inject-run` が複数あるときは、変更のたびに一覧の PID を `--pid` で指定します。

```bash
sudo bpf-ninja stat --pid 60 add --func 'rec_*@later*' --stat calls
sudo bpf-ninja stat --pid 60 del 'rec_*@later*'
```

`inject-run` は、ルールの `stat` の項目、`--func`、実行した `stat add` と `stat del` を、この順に覚えます。
カウンタのない hook は、今後のロードでも、一致する最後の要求に従って数え、それが `del` なら数えません。
動き始めたカウンタの表は、`stat del` か `stat add --replace` が最後の数を表示して終わらせるまで変わりません。

- `HOOK` だけなら、ロード前も含む全プログラムが対象です。
  `waiting` の行は、その全体を含む後の要求で置き換わります。
  範囲を絞って `add` したとき、一致するカウンタがなければ、広いパターンで同じ集計を頼んでいても、別の `waiting` 行ができます。
- カウンタと定義の違う `add` は、要求全体を断ります。
  `--skip-existing` は、以前の要求に一致しない hook だけを数えます。
  `stat: keeps` の行には、別のプログラムにすでに一致したパターンも含め、引き続き適用する要求が出ます。
- `--replace` は、いま数えている各プログラムを検査してから、定義の違うカウンタを終わらせて 0 から数えます。
  最後の数を送る間にプログラムがロードされ、取り付けが遅れた場合は、欠けが 1 回増え、その集計は `incomplete` になります。
- ロード済みのプログラムは、カウンタを付けた時点から数えます。
  1 つも数えられなければ終了コード 1 で終わり、今後のロードは数えます。
- `stat` が最後の集計結果を一時ファイルに受け取り終えないと、カウンタは `stopped` になり、`--replace` は何も追加しません。
  `stat del` で同じ数を表示して解放するまで、その hook への `add` は断ります。
- `stat` は集計結果を受け取ると、標準出力に書き出す前に受信を `inject-run` に知らせます。
  書き出しに失敗しても削除や置き換えは進むことがあり、元の集計結果は取り戻せません。
  標準エラーを確認し、`bpf-ninja stat` で残っているカウンタを調べてください。

### 使われなくなったプログラムを解放する

ステータス行の `pid` は `inject-run` のプロセス ID、`retained_programs` は選んだカウンタがロードしたまま保持しているプログラムの世代数です。
ロードし直した後も古い世代が残っていたら、`sudo bpf-ninja stat --pid 60 reattach rec_pols@ingress` を実行します。
複数の hook が同じ世代を保持している場合、その世代を解放するには該当する hook をすべて同時に指定します。
`sudo bpf-ninja stat --pid 60 reattach` のように名前を省くと、全カウンタが対象になります。
プログラムごとに選んだリンクをまとめて外し、ほかに参照が残っていれば付け直します。
その間の呼び出しは数えられません。

```text
$ sudo bpf-ninja stat rec_pols@ingress
PID 60  rec_pols@ingress
POINT  PROG  FUNC      STATE   CALLS  DELTA  bytes  DELTA  RMISS  DELTA  GAPS  DELTA  GAP_MS
1      97    rec_pols  gone        3      -    192      -      0      -     0      -       0
3      101   rec_pols  follow      2      -    128      -      0      -     1      -       1
```

一覧では `LOADED` が 1、`CALLS` が 5 になります。
`gone` の行には最後の数が残ります。
結果は hook とプログラムごとに `freed`、`reattached`、`left_alone`、`skipped` に分けて表示します。

付け直せなかった行は、それまでの数を残して `skipped` になります。
もう一度 `reattach` を実行すると、付け直しをやり直します。
ほかのプロセスが古いリンクを開いたままにしていると、付け直せません。
その間は古い observer が数え続けるので、`skipped` の行の数は増えることがあります。

### ローダーの起動時に指定する

ルールにカウンタを書くか、`inject-run` に `--func 'rec_pols@ingress' --stat bytes` を渡します。
ルールの `func` には hook のパターンだけを書きます。
一致した項目ごとに配列の順に表が増えます。
同じ hook 名に一致しうる項目では、`filter` と `arg_filter` を順序も含めて揃えます。
実際に両方に一致する hook がなくても、パターンが重なり、条件が異なると、`inject-run` はローダーの起動前にそのルールを拒否します。
ルールと `--func` の両方に一致する hook は、`--func` の指定だけに従います。

```json
[{"program":"ingress","auto":true,"hook":"rec","stat":[{"func":"rec_pols","count":"bytes"}]},
 {"program":"egress","auto":true,"hook":"rec","stat":[{"func":"rec_pols","count":"calls"}]}]
```

```bash
sudo bpf-ninja inject-run --config rules.json -- ./loader
```

入力ルールと `--func` を省いて `--lookups-json FILE --stat calls` を指定すると、各ルール案にカウンタのひな形が入ります。
そのルールでローダーを起動して数えます。

ローダーと追跡中の子プロセスが終了すると、`inject-run` は全キー、全世代の呼び出し回数の合計をカウンタごとに 1 行ずつ標準エラーに出します。
一度もアタッチできなかったカウンタでは、最後にスキップした理由を表示します。
最後の読み取りに失敗したときは、合計の代わりにエラーを表示します。
どちらの場合も終了コードは変わりません。

```text
stat: rec_pols@ingress ended with inject-run, calls=1234
```

ロード直後にローダーが終了すると、後から `bpf-ninja stat` で読めるカウンタは残りません。
プログラムがロードされたままなら、`sudo bpf-ninja -p 97 --func rec_pols --stat calls` をフォアグラウンドで実行します。
カウンタを付けた時点から数えます。

- hook の入口では `--filter` と、繰り返し指定できる `--arg-filter`、`--stat` を使えます。
  `site` 引数があれば `by arg:site` で分けられます。
  呼び出し位置はロードごとに変わり得ます。
  判定結果、pin した集合、パケットの取得は使えません。
- 1 回のロードだけを対象にするには `sudo bpf-ninja -p 97 --func rec_pols --stat calls --no-follow` を使います。
  前面で追従すると、ほかの実行でプログラムの種類と hook 名が同じものにも付きます。

### JSON Lines で一覧と表を読む

`stat --json` は表と hook の一覧、`stat --json '*'` は測定した行と飛ばした行をすべて出します。
どちらも数をリセットせず、間隔や差分も出しません。
`stat del` と `stat add --replace` も `--json` で最後の集計結果を出せます。
`stat reattach --json` はカウンタごとの要約だけを出し、`type` も末尾の `status` も付きません。

- `table` には `pid`、`command`、`program`、`func`、`state`、`loaded`、1 から始まる `stat`、元の式 `count` が入ります。
  hook が決まると、カウンタの番号 `counter` が付きます。
  測定値があれば整数の `calls`、キーがあれば実際の上限 `max_entries` が入ります。
  指定した条件は `filter` と `arg_filter` に入ります。
- カウンタのない hook の型は `hook` で、`loaded` は 0 です。
- 表と `stat` の行は `pid`、`counter`、`stat` で対応します。
  行を追うには `point` を加え、合計、`other`、`key.value`（あれば `key.value_hi` も）を区別します。
  行には `program`、`func`、`prog_id` と、取得できた場合は `kernel_name`、`entry`、`program_type`、起動後のロード時刻 `load_ns` が入ります。
- 付け直しても番号は変わりません。
  削除して追加すると、カウンタと観測点に新しい番号が付きます。
  PID は再利用されるので、再起動をまたいで比較しません。
  一致した各 `inject-run` プロセスの出力は `retained_programs` を含む `status` で終わります。

### 上限と数え漏れ

`inject-run` ごとに、停止したカウンタと、ロード待ちの各 `add` と `--func` の最初の 1 組を含めて 256 表まで登録できます。
メモリ使用量は 1 つの `inject-run` が持つ全カウンタの合計で検査します。
キーなしの表はロードごとに値の領域を確保します。
キーがある表の `max_entries` は、ルール、hook、プログラムの種類が同じ全世代で共有します。

- この組ごとに、失敗を含めて 1,025 回まで試みます。
  以降は `follow_over_limit` が増えます。
  記録した hook が延べ 65,536 個を超えると一覧に漏れが生じ、追加には再起動が必要です。
- 要求は JSON のエスケープと末尾の改行を含めて 65,536 バイトまでです。
  要求の上限は 1,024 件です。ルールと、後の要求で置き換わったものは数えません。
  上限に達しても、`stat del` でカウンタを止めたり、最後の数を受け取ったり、拒否の記録を消したりできます。
- `stat`、`stat del`、`stat add --replace` の出力は、`$TMPDIR` か `/tmp` の下に作る名前のないファイルにためてから表示します。
- カウンタの拒否、hook の欠落、取り付けの遅れがあってもロードは続き、影響を受けた数は `incomplete` になります。
  ID が不明な場合や元のプログラムをロードした場合はプログラム ID が 0 になります。
  理由は標準エラーで確認します。
