# 呼び出しとバイト数を数える

`--stat` はフィルタに一致した呼び出しの回数を数えます。
パケットの値や関数の引数も合計できます。
カーネル内の BPF map に集計します。`-w PATH` を付けると、一致したパケットも保存できます。
target とフィルタの指定はキャプチャと同じです。[観測点と対象を選ぶ](capture.md) を参照してください。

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

通知、警告、終了時の status は stderr に出ます。

```
stat: point 1: prog 42 func xdp_main: not following reloads; if the program is replaced, counting stops
stat status=complete recursion_misses=0
```

ほかによく使う形は次の 2 つです。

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
- 次の指定とは併用できません。`-c`、`--emit`、`--record`、`--snaplen`、`--raw-dump`、`--split-by-tag`、`--max-bytes`、`--null-output`、`--arg-echo`、`--dump-asm` が該当します。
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
キーなしで hook を追うと、さらに 1,024 行を予約します。CPU が 128 個なら 1 列あたり約 66 MiB です。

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

[引数の式](../arg-member-filter.md) の先頭に `arg:` を付けます。
たとえば、次の例で update が 2 回とも `-17` を返すと、`ret` の合計は `-34` になります。

```bash
sudo bpf-ninja -p 42 --func ninja_sessions_update --stat 'ret=sum(arg:status.ret)'
```

- 1、2、4、8 バイトの整数か enum を指定します。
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

数える単位は、target の関数の呼び出し 1 回です。パケット 1 個ではありません。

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
- 表が満杯になると、新しいキーは `other` に入ります。既存の行は残り、合計にはすべての一致が含まれます。
  再ロード後のプログラムで既知のキーが入りきらないときは、その表に限り、新しい観測点では `other` だけに数えます。

stderr に通知が出ます。行を増やすには、`max_entries` を大きくして数え直してください。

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
POINT  PROG  FUNC      STATE     action        CALLS  DELTA  bytes  DELTA  RMISS  DELTA
1      42    xdp_main  nofollow  (all)             5      -    320      -      0      -
1      42    xdp_main  nofollow  XDP_DROP (1)      2      -    128      -      -      -
1      42    xdp_main  nofollow  XDP_PASS (2)      3      -    192      -      -      -
1      42    xdp_main  nofollow  other             0      -      0      -      -      -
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
`(all)` の次に、呼び出しの累計が多い順に並べます。同数ならキーの数値が小さい順です。最後は `other` です。
あとからもっと頻繁に現れるキーがあっても、先に確保した行は残ります。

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

[inject-run](../inject-run.md) の rule の `ops` に `lookup:any` を指定すると、hit と miss に別々の hook が付きます。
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

終了時に status の行を stderr に出します。
hook を追う実行では、[capture status](../capture-lifecycle.md) と同じ follow のフィールドが付きます。

```
stat status=incomplete recursion_misses=0 follow_attached=2 follow_held=0 follow_gaps=2 follow_gap_ms=46
```

次のどれかに当てはまると、status は `incomplete` になります。

- `recursion_misses` が 0 ではありません。同じ CPU ですでに動いている observer を、カーネルは重ねて動かしません。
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
- カーネル 7.0 から 7.2.5 では、tail call を使うプログラムの関数に別の tracing プログラムが付いていると、observer を付けません。行は `skipped` になり、target が 1 つだけなら実行を中止します。[使えない組み合わせを確かめる](gated-capture.md#使えない組み合わせを確かめる) を参照してください。

## inject-run でロード時から数える

動き続けるローダーでは、[ルールファイル](../inject-reference.md#rule-の-key-を書く) の `stat` に何を数えるかを書きます。
次の例を `rules.json` に保存すると、lookup の hit と miss、update を最初の呼び出しからそれぞれ数えられます。
update の hook にはもう 1 つ表を作り、戻り値ごとの回数も出します。

```json
[{"program": "xdp_main", "auto": true, "ops": ["lookup:any", "update:any"], "hook": "ninja",
  "stat": [
    {"func": "*",        "count": "calls"},
    {"func": "*_update", "count": "calls by arg:status.ret"}
  ]}]
```

```bash
sudo bpf-ninja inject-run --config rules.json -- ./my-loader

# 別の端末で読む
sudo bpf-ninja stat
sudo bpf-ninja stat --json
```

- `func` は、このルールが生成した hook の名前全体と照合します。
  特別な意味を持つのは `*` だけで、空文字を含む任意の文字列に一致します。
  どの hook にも一致しなかった項目は、ロードごとに 1 回ずつ警告します。
- 一致した項目ごとに、配列の順に表を 1 つ作ります。
  `count` には `--stat` の式を 1 つ書きます。
  省略できる `filter` は `--filter` と同じ文字列、`arg_filter` は `--arg-filter` に渡す文字列の配列です。
  同じ hook に一致する項目では、フィルタの文字列と引数の条件を並び順まで揃えてください。
- 一致する hook を初めてロードしたときにカウンタを作ります。
  複数のルールが同じ名前の hook を選ぶと、表とフィルタが同じならカウンタを共有し、行はプログラムごとに分けます。
  その hook を数える指定のないルールでは、同名の hook があっても数えません。

### カウンタ付きのルールを生成する

`--config` も `BPF_NINJA_INJECT_CONFIG` も使わずに呼び出しを一覧にするとき、`--func` を省いて `--stat` を指定すると、生成する各ルールに式が入ります。
この実行では一覧を作るだけです。
上の例のように、できた `rules.json` を指定してローダーを起動すると集計が始まります。

```bash
sudo bpf-ninja inject-run --lookups-json lookups.json --stat calls --stat bytes -- ./my-loader
jq '[.programs[].rule | values]' lookups.json > rules.json
```

各ルールの `stat` に `{"func":"*","count":"calls"}` と `{"func":"*","count":"bytes"}` が入ります。

### 名前で hook を選ぶ

ルールの `stat` の有無にかかわらず、hook ごとに `--func` で名前を指定することもできます。
たとえばルールで `ninja_sessions` を作り、`stat` では選んでいないとき、次のコマンドで lookup の hit を数えます。

```bash
sudo bpf-ninja inject-run --config rules.json --func ninja_sessions --stat calls -- ./my-loader
```

どのルールで生成したかにかかわらず、`--func` で選んだ各 hook に `--stat` の数だけ表を作ります。
同じ hook をルールでも指定すると、`--func` のカウンタが動き、ルールの要求は拒否されます。
IPv4 の宛先ごとのパケット長と全体の TTL の範囲を調べるには、上の `--stat calls` を
`--filter 'eth/ipv4' --stat '(bytes, hist(pkt_len())) by ipv4.dst' --stat '(min(ipv4.ttl), max(ipv4.ttl))'` に替えます。

### 表の読み方

値は 1 つの表に 8 列までです。パケットの式とキーは hook ごとに全表で 8 枠を共有します。
64 bit を超えるキーは 2 枠を使います。
JSON の `stat` は hook ごとに 1 から始まる表の番号です。

追加した `entry` の hook も含め、hook の入口で数えます。
条件は `--arg-filter 'site==42'` や Kunai の `--filter 'eth/ipv4'` で絞れます。
1 パケットが同じ hook を何度も呼ぶことがあります。

- パケットのフィールド、整数の引数、`arg:status.ret` などのメンバーごとに数えられます。
- 引数 `site` がある hook では、`by arg:site` でロードごとの呼び出し位置に分けて数えます。
  `stat add` でも `--hooks-json` は不要です。
  位置が変わっても条件 `site==42` は常に番号 42 を選びます。
- hook の入口では verdict が分からないため、`by action` は使えません。
  `by @NAME` を含めて pin した集合は使えません。`-w` とフィルタの `capture` 節も指定できません。

両方のコマンドを同じ network namespace で root として実行してください。
複数の `inject-run` が動いているときは `stat --pid PID` で `inject-run` の PID を指定します。
何人で読んでも、各コマンドは累計を 1 回だけ読み、数はリセットしません。
JSON の `by`、`key`、`other` は `bpf-ninja --stat` と同じです。差と間隔は付きません。

stdout はローダーが使います。
ローダーと追跡中の子プロセスがすべて終了すると、カウンタも消えます。

- 再ロード時に、指定した hook があれば観測点が増えます。
  カウンタと追従する capture を合わせて最長 1 秒待ちます。
  attach が遅れると gap が付き、失敗すると行は `skipped` になります。
  どちらもロードを拒否しません。
- ルールに一致しても元のプログラムをロードした場合は、指定した hook の行を ID 0 で `skipped` とします。
  ID を読めなかったときも 0 です。
  カウンタの追加時に、以前のロードで ID を読めなかった hook も `skipped` で知らせます。
  ロードを待っている hook は stderr に出ます。
- status の `retained_programs` は、カウンタが保持するプログラムの数です。
  古いプログラムも再び動くことがあるため、map とともに残ります。
- [追従する capture](../inject-hook-capture.md) も同じプログラムに付けられます。
  カーネル 7.0 から 7.2.5 で tail call を使うプログラムでは、別の関数に付けられますが、同じ関数への 2 本目は拒否します。

### 使われなくなったプログラムを解放する

ロードし直した後に `sudo bpf-ninja stat reattach` を実行すると、カウンタだけが保持しているプログラムをカーネルが解放できます。
それまでの数は 0 に戻りません。
プログラムを 1 つずつ処理し、指定したカウンタを外した後もプログラムが残っていれば、同じカウンタを付け直します。
外れている間の呼び出しは数に入りません。

たとえば、インターフェースのプログラムが 42 から 57 に替わり、42 を保持しているのは `ninja_sessions` のカウンタだけだとします。
実行前後の表から関係する列を抜き出すと、次のようになります。

```text
$ sudo bpf-ninja stat
POINT  PROG  FUNC            STATE   CALLS  GAPS  GAP_MS
1      42    ninja_sessions  follow    120     0       0
2      57    ninja_sessions  follow     30     0       0

$ sudo bpf-ninja stat reattach ninja_sessions
ninja_sessions freed=1 reattached=1 left_alone=0 skipped=0

$ sudo bpf-ninja stat
POINT  PROG  FUNC            STATE   CALLS  GAPS  GAP_MS
1      42    ninja_sessions  gone      120     0       0
2      57    ninja_sessions  follow     35     1       2
```

プログラム 42 と、それだけが使っていた map は解放できます。
42 の行には 120 回という数が残り、`retained_programs` は 2 から 1 に減ります。
57 では同じ行と map の同じスロットで、さらに 5 回を数えました。
付け直すと `GAPS` が 1 増え、外れていた時間をミリ秒単位で切り上げて `GAP_MS` に加えます。
このため status は `incomplete` になります。

- hook 名を省くと、その `inject-run` の全カウンタが対象になります。
  複数の名前は空白で区切ります。
  `--pid PID` で `inject-run` を選び、`--json` で hook ごとに 1 行の JSON を出せます。
  指定しなかったカウンタ、キャプチャ、インターフェース、プログラム配列もプログラムを保持することがあります。
- `left_alone` は、カウンタを外さずに数え続けたプログラムの数です。
  カーネル 7.0 から 7.2.5 では、tail call を使うプログラムの同じ関数に別の tracing プログラムが付いている場合などが該当します。
  理由は stderr に出ます。
- プログラムが残っているのに付け直せないときは、もう一度試します。
  2 回とも失敗すると行は `skipped` になり、それまでの数と理由が残ります。
  次の `reattach` でも、対象はカウンタが付いているプログラムだけです。
  行のスロットを解放したり、新たに使ったりすることはありません。

### ローダーの実行中に使える表と行の数

- hook 名とプログラムの型の組ごとに、各表の[キーの行数](#キーごとに数える)を全ロードで共有します。
  `--stat`、ルールの `count`、`stat add` のいずれでも、キーのあとに `max_entries N` を書けます。
  たとえば `"count": "calls by arg:site max_entries 50000"` と指定します。
- 大きな表は分割して受信します。読み取り中は次の 1 件まで待てます。
  さらに読み取るには、先の読み取りが終わってから再試行してください。読み取り中も新しいプログラムに追従できます。
- hook 名とプログラムの型の組ごとに、観測点は attach に失敗した分も含めて 1,025 個までです。
  それ以降のロードには行を作りません。`follow_over_limit` と status の `incomplete` で確認できます。
- 1 つの `inject-run` に登録できる表は、ロード待ちの hook も含めて全 hook で 32 個までです。
  既存のカウンタと定義が異なる場合や上限を超える場合、その hook に新しい表を 1 つも追加せずにロードを続けます。
  `inject-run` の診断と `stat` の status の `incomplete` で確認できます。
  attach 時に引数が見つからない場合、その hook の各表で該当プログラムの行が `skipped` になります。
- `stat add` のために、過去のロード分も含めて hook を延べ 65,536 個まで記録します。
  上限を超えても既存のカウンタは動き続けます。新しく追加するには `inject-run` を再起動してください。

### ローダーの実行中にカウンタを追加・削除する

カウンタを指定せずに `inject-run` を起動しても、あとから追加できます。
数えたい hook はルールで入れておきます。
たとえば引数 `site` を持つ miss の hook を追加するルールなら、別の端末で次のように実行します。

```bash
sudo bpf-ninja stat add --func ninja_sessions_miss --filter 'eth/ipv4' \
  --stat '(bytes, hist(pkt_len())) by arg:site' --stat '(lo=min(ipv4.ttl), hi=max(ipv4.ttl))'
sudo bpf-ninja stat --json
sudo bpf-ninja stat del ninja_sessions_miss
```

- `add` に hook 名を 1 つ、`--stat` を 1 つ以上渡します。フィルタは `inject-run` と同じです。
  この `inject-run` がロードして今も対象の hook があるプログラムと、今後ロードするプログラムで数えます。
- リクエスト全体の上限は、JSON のエスケープと末尾の改行を含めて 65,536 バイトです。
  上限を超えると表は 1 つも追加されません。フィルタを短くするか、表の数を減らしてください。
- 既存のプログラムでは、attach した時点から数えます。それ以前の分は入りません。
  `stat` で各行の状態を確認してください。
- 同じ指定を繰り返しても数と対象のルールはそのままです。
  `max_entries`、表の数や順序、列、フィルタを変えるには、まず削除します。
  再び追加すると全ルールが対象になり、新しい観測点の番号で 0 から数えます。
- `del` はキーの追加と加算を止め、実行中の呼び出しを待ちます。
  最後の数を出し、同名の hook の observer と表を全プログラム分解放します。
  再ロードしてもカウンタは復活しません。
- 最後の出力にはすべての表が並び、指定したヒストグラムや最小値、最大値も含まれます。
  JSON Lines で読むには `stat del --json HOOK` を使います。
  最後の読み取りや出力に失敗しても削除します。
  ほかのカウンタは数え続けます。
- どちらのコマンドも `--pid PID` で `inject-run` を選べます。
  変更できるのは、同じ network namespace の root だけです。
  `inject-run` は attach の前にプログラムの ID、ロード時刻、型、tag、生成した hook を確認します。
