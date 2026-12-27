# 失敗を診断し、検証と制約を確かめる

`inject-run` は書き換えに失敗しても loader を止めないことを既定にしています。
このページでは、hook が付かなかった原因を調べる方法、失敗時の動作を選ぶ flag、書き換えの検証、制約を説明します。

| 目的 | 節 |
|---|---|
| 失敗したときにロードがどうなるかを知り、`--fail-closed` を使う | [失敗したときの既定の動作を知る](#失敗したときの既定の動作を知る) |
| stderr の行から原因を調べる | [stderr の診断を読む](#stderr-の診断を読む) |
| hooks ファイルの `refused` を読む | [元のプログラムに戻る場合と EPERM になる場合を見分ける](#元のプログラムに戻る場合と-eperm-になる場合を見分ける) |
| カーネルが書き換えを拒否した後の再試行を理解する | [拒否された書き換えを site を減らして再試行する](#拒否された書き換えを-site-を減らして再試行する) |
| 書き換えを検査し、`--validate-regions` を使う | [ロード直前の検査の範囲を知る](#ロード直前の検査の範囲を知る)、[region validator で書き換えを検査する](#region-validator-で書き換えを検査する) |
| target の止め方を選び、子プロセスの扱いを知る | [syscall での止め方を選ぶ](#syscall-での止め方を選ぶ) |
| 書き換えの等価性の主張と前提を確認する | [等価性の主張とその前提を確かめる](#等価性の主張とその前提を確かめる) |
| 対象にできないプログラムと loader を確かめる | [制約を確かめる](#制約を確かめる)、[kernel の要件を確かめる](#kernel-の要件を確かめる) |

ルールの書き方は [inject-run でロード時に hook を追加する](inject-run-guide.md) を参照してください。
flag の形は次のとおりです。

```text
bpf-ninja inject-run [--config FILE] [--fail-closed] [--hooks-json FILE] [--lookups-json FILE [--lookups-kinds KINDS]] [--stop-every-syscall] [--validate-regions] -- TARGET [ARGS...]
```

## 失敗したときの既定の動作を知る

既定では変換、metadata、BTF のロード、置き換えたプログラムのロード、checker のいずれかが失敗すると、元のプログラムが変更なしでロードされます。
このページではこれを fail open と呼びます。

- ロードできる書き換えがないとき、`inject-run` は元の syscall を元の引数でやり直します。checker が命令列を読めない、decode できない、検証できないときも同じです。
- 別の hook の形で書き換え直すことはありません。ほかに試す書き換えは [jump の上限に当たったときの再試行](#jump-の上限に当たったときの再試行を知る) と [site を減らした再試行](#拒否された書き換えを-site-を減らして再試行する) だけです。
- checker を適用できない命令列は、既定では検査なしでロードされます。詳細は [ロード直前の検査の範囲を知る](#ロード直前の検査の範囲を知る) を参照してください。
- `map` で site を指定したルールには既定でも `EPERM` で拒否するロードがあります。条件は [元のプログラムに戻る場合と EPERM になる場合を見分ける](#元のプログラムに戻る場合と-eperm-になる場合を見分ける) にあります。
- loader の verifier log の buffer には、試みたロードの log が残っていることがあります。
- target が正常に終了しても、injection が行われたとは限りません。診断か hooks ファイルで確かめてください。

`arg:untrusted` の probe が結論を出せなかった後で、untrusted な hook を持つプログラムが `EINVAL`、`EOPNOTSUPP`、`EACCES` のいずれかで拒否されると、診断に hint が加わります。
hint は常に `"static_untrusted": true` を勧めます。
読み取り専用の map の lookup hook については、代わりの方法として `"copy_read_only": true` も示します。

### `--fail-closed` で hook のないロードを拒否する

一致したすべてのロードについて、hook を付けるかロードを拒否するかのどちらかにするには、`--fail-closed` を付けます。

```sh
sudo bpf-ninja inject-run --fail-closed --config rules.json --hooks-json hooks.json -- ./loader
```

- ルールに一致したプログラムに injection を行えないとき、そのロードは `EPERM` になります。変換、metadata、BTF のロード、置き換えたプログラムのロード、checker のいずれかが失敗した場合と、checker を適用できない場合がこれに当たります。
- `inject-run` が引数を読めない `BPF_BTF_LOAD` と `BPF_PROG_LOAD` も `EPERM` になります。その呼び出しがルールに一致するかを判定できないためです。
- ルールに一致しないプログラムは、変更なしでロードされます。
- ロードを拒否するのは、ロードできる書き換えが 1 つもないときだけです。再試行で外した site は skip した site と同じように受け入れます。

### 終了 status と中断の扱いを知る

- 終了 status は target のものです。target が signal で終了したときは、128 に signal 番号を足した値です。0 以外の status では `target exited with status N` も出ます。
- `inject-run` 自身は status 1 と `error: ...` の行で終了することがあります。設定が不正なとき、`inject-run` が失敗したとき、SIGINT または SIGTERM で止められたとき、target は成功したが hooks ファイルまたは lookups ファイルの書き込みに失敗したときです。
- target は stdin、stdout、stderr を引き継ぎます。`inject-run` の診断は stderr に出て、先頭に `inject-run:` が付きます。
- 不正な設定は target の起動前に失敗します。
- ptrace の停止の順序が崩れたとき、register の復元に失敗したとき、作業用の領域の片付けに失敗したときは致命的なエラーになり、`inject-run` は target を kill して回収します。
- `inject-run` に送った SIGINT と SIGTERM は target へ転送されず、target を kill します。
- tracing thread が死ぬと、カーネルが target を kill します。これは `PTRACE_O_EXITKILL` によるものです。

## stderr の診断を読む

次の行はどれも先頭に `inject-run:` が付きます。

injection が成功したロードでは、次の行が出ます。

| 診断 | 意味 |
|---|---|
| `program "P": untrusted hook form F (REASON)` | 一致したロードについて選んだ hook の形です |
| `program "P": checker accepted sites=N hooks=N floor=N` | 組み立てた置き換え後の命令列が、ロード直前の検査を通りました |
| `program "P": region validator validated windows=N time=Tus` | `--validate-regions` を付けたとき、checker の行に続きます。[region validator](#region-validator-で書き換えを検査する) が書き換えの N 個の window を T マイクロ秒で検証しました |
| `program "P": injected hook "H" (...), tracee fd N` | 書き換えたプログラムがロードされました。hook ごとに map と site の PC が並び、その後ろに skip した site、`maps` の名前、`calls` の名前とその理由が続きます。[jump の上限](#jump-の上限に当たったときの再試行を知る) の再試行の後は、行の末尾が `, lookup branches miss-first` になります |
| `program "P": hook "H" observes only the result of C: REASON` | injected の行に続きます。表に `arg` の行がある呼び出し先が、このプログラムでは結果だけの hook になった場合に、call hook ごとに出ます。REASON は [hooks ファイル](inject-reference.md#hooks-file-を読む) の `arg_reason` です |
| `program "P": outside the theorem's premise: calls NAME, ...` | injected の行に続きます。hooks ファイルに `outside_premise` があるロードです |
| `program "P": kernel functions without a review record: calls NAME, ...` | injected の行に続きます。hooks ファイルに `not_reviewed` があるロードです |
| `site pc N (map M) is dead in this load: CAUSE` | 直前に出たロードで、verifier がこの site の hook をすべて取り除きました。`--hooks-json` を付けたときに出ます。hooks ファイルの `dead_in_this_load` を参照してください |
| `program "P": map "M" types from ELF sha256 ...: key "K", value "V"` | `map_btf` がこれらの型を補いました |

検査と再試行では、次の行が出ます。

| 診断 | 意味 |
|---|---|
| `program "P": checker not applicable: REASON; load not validated` | checker がこの命令列を対応付けできません。既定では、置き換え後のロードを検査なしで進めます。`--fail-closed` では `EPERM` を返します。`--validate-regions` では、checker が拒否したときと同じ結果になります |
| `program "P": injection skipped: checker rejected the transform: ERR; probe was not installed; attempted ...` | 命令列を読めないか decode できない、または checker が拒否しました。既定では元のプログラムをロードし直します。`--fail-closed` では `EPERM` を返します |
| `program "P": injection skipped: region validator rejected the transform: ERR; probe was not installed; attempted ...` | region validator が書き換えを検証しなかった、失敗した、時間切れになった、checker を書き換えに適用できなかった、検証の間に tracee の命令列が変わった、のいずれかです。ERR には、失敗した段階、または window とそのルールと理由、またはそれ以外の原因が出ます。ロードは checker が拒否したときと同じ結果になります |
| `program "P": stack depth unavailable: ERR` | stack の監査が失敗しました。ロードの結果は [元のプログラムに戻る場合と EPERM になる場合を見分ける](#元のプログラムに戻る場合と-eperm-になる場合を見分ける) のとおりです |
| `program "P": ...: verifier jump sequence limit: ...; retrying with lookup misses first` | verifier が、書き換えたプログラムを `The sequence of N jumps is too complex` で拒否しました。[jump の上限に当たったときの再試行を知る](#jump-の上限に当たったときの再試行を知る) を参照してください |
| `program "P": ERR with the loader's verifier log; trying the rewrite with a log of its own` | loader の verifier log を書いている間に、カーネルが書き換えたプログラムに `ENOSPC` を返しました。カーネルは log だけが入りきらないときにもこの errno を返します。どちらなのかを見分けるため、`inject-run` は自身の log で書き換えをもう一度ロードします |
| `program "P": transformed PROG_LOAD: ERR; retrying with fewer sites` | カーネルが書き換えたプログラムを拒否しました。自身の log でのロードが拒否された後では、`transformed PROG_LOAD:` の部分が `trial PROG_LOAD:` になります。[拒否された書き換えを site を減らして再試行する](#拒否された書き換えを-site-を減らして再試行する) を参照してください |
| `program "P": N sites requested, K kept after T trial loads (budget 24, U used before); dropped pc A: REASON; ...` | 再試行の結果です。N は最初の書き換えが hook を付けた site のうち再試行が外せるものの数、K はロードされた書き換えに残った数です。ルールが `map` で選んだ lookup と dispatch の入口は、N に含まれません。外した site ごとに理由が続きます |
| `program "P": N sites requested, no rewrite loaded after T trial loads (budget 24, U used before); the original program loads` | 再試行でカーネルが受け付ける書き換えが見つからないか、残した書き換えがロード時に拒否されました。元のプログラムがロードされます。`--fail-closed` では、行の末尾が `the load is refused (--fail-closed)` になります |

injection を行わなかったロードでは、次の行が出ます。

| 診断 | 意味 |
|---|---|
| `program "P": injection skipped: ERR[; attempted ...]` | 読み取り、metadata、変換、BTF のロードのエラーです。または、再試行の後もロードできる書き換えがありませんでした。拒否の後では、試みた hook の名前が行に出ます |
| `bpf command N: injection skipped: ERR` | `BPF_BTF_LOAD` または `BPF_PROG_LOAD` の引数を、`inject-run` が読めないか受け付けられません。BTF のない一致したロードがその例です。2 つのルールが同じロードに一致したときは `ambiguous program selectors` が出ます |
| `global arg:untrusted probe inconclusive: ERR` | probe が tag 以外の理由で失敗しました。global の形を保ちます |
| `program "P": lookup discovery skipped: ERR` または `failed: ERR` | `--lookups-json` がこのプログラムを一覧にできませんでした |
| `program "P": cannot query program ID: ERR` | hooks ファイルはこのプログラムを `prog_id` 0 で載せます。capture にはこのロードが通知されません |

hook を追う capture については、次の行が出ます。

| 診断 | 意味 |
|---|---|
| `capture pid N follows [HOOKS]`、`capture pid N disconnected` | これらの hook を追う capture が、この実行のロードの通知に登録した、または離れました |
| `program "P" (id=N): held the load T for H of C following captures` | hook のどれかを追う C 個の capture にロードを通知し、loader を再開する前に H 個が observer の attach を確認しました。`T` は `42ms` や `1.001s` のような Go の duration の書式です |
| `capture pid N did not confirm its observers on program id=M within 1s; ...` | 期限でロードを先に進め、接続を閉じました。capture が接続し直すと、次のロードでは再び 1 秒まで待ちます |
| `refused a capture: ERR`、`refused capture pid N: ERR` | 相手が root で動いていないか、別の protocol version を使っています |
| `captures cannot follow this run's loads: ERR` | この network namespace の 32 個の socket が、すべてほかの `inject-run` に使われています。capture は、この実行のプログラムを ID の監視で見つけます |

capture の側の動作は [reload 後のプログラムを追う](inject-hook-capture.md#reload-後のプログラムを追う) を参照してください。

## 元のプログラムに戻る場合と EPERM になる場合を見分ける

ロードできる書き換えがないとき、またはロードをまったく書き換えられないとき、既定では元のプログラムが hook なしでロードされます。
loader のほかのプログラムは引き続きルールと照合されます。
`--fail-closed` を付けていると、そのようなロードはすべて `EPERM` で拒否されます。

`map` で site を指定したルールでは `--fail-closed` がなくても、カーネルから [stack の監査](inject-reference.md#スタック下限を知る) を得られないロードを `EPERM` で拒否します。`all_matches` や `site_pcs` でルールを複数の site に広げた場合も同じです。
該当するのは次の状況です。

- プログラムが offload されています。
- 元のプログラムの試行ロードがプログラムについての判定なしに失敗します。errno が `ENOSPC`、`EFAULT`、`ENOMEM`、`EAGAIN`、`EBUSY` のいずれかなら、log の内容によらず該当します。log が統計だけのときと、log が空で errno が `EACCES` でも `EINVAL` でもないときも該当します。このとき `stack depth unavailable` の行に `trial PROG_LOAD ended without a verdict on the program with ERRNO` が出ます。
- ロードできた試行について、カーネルが関数の情報を返しません。カーネルは `CAP_BPF` も `CAP_SYS_ADMIN` も持たない loader には `func_info` を返しません。

ほかのルールでは同じ場合に元のプログラムがロードされます。
`auto` のルールと、`auto` なしで `calls`、`entry`、`tail_calls` を使うルールがこれに当たります。

次のロードは `--fail-closed` がなければ、`map` のルールを含むどのルールでも変更なしでロードされます。loader はカーネル自身のエラーと log を受け取ります。

- verifier がプログラムを拒否します。試行の log に理由があり errno が上の 5 つ以外のときと、log が空で errno が `EACCES` または `EINVAL` のときが該当します。
- stack の解析がプログラムを扱えません。
- プログラムが [indirect jump](#ロード直前の検査の範囲を知る) を持ちます。
- loader の側で監査が失敗します。loader の memory または descriptor を読み書きできなかったときがこれに当たり、`cause` は `stack` です。カーネルが答えを返した問い合わせは、この失敗に当たりません。

hooks ファイルの `refused` にはルールに一致して hook なしで終わったロードが、`program`、`func`、`reason`、`cause`、`outcome` とともに載ります。
該当するロードがなければ `refused` はありません。
`BPF_PROG_LOAD` の呼び出し 1 回につき 1 つ載るので、拒否されたロードを loader が繰り返すと 2 つ載ります。

| `cause` | 意味 |
|---|---|
| `sites` | ルールの `sites` がロードを拒否しました |
| `stack` | stack の監査を得られませんでした |
| `analysis` | stack の解析がプログラムを扱えません |
| `verifier` | verifier が元のプログラムの試行ロードを拒否しました |
| `checker` | ロード直前の検査、または region validator が書き換えを拒否しました |
| `retry` | カーネルが書き換えを拒否し、再試行でもロードできる書き換えがありませんでした |
| `loader_log` | 書き換えは `inject-run` 自身の log では通りますが、loader の log buffer では通りません |
| `selector` | 複数のルールがそのロードに一致しました |
| `transform` | ロードを書き換えられませんでした |

| `outcome` | 意味 |
|---|---|
| `original_loaded` | 元のプログラムがロードされました |
| `original_refused` | カーネルが元のプログラムも拒否しました |
| `load_refused` | `inject-run` がロードを拒否しました。`--fail-closed` を付けた場合と、`map` のルールでカーネルから stack の監査を得られない場合です |

## jump の上限に当たったときの再試行を知る

verifier は 1 つの path で保留にできる分岐を 8192 個までにしています。
書き換えは hook の前でそれぞれの lookup の結果を検査します。
この検査は verifier がそこへ戻るまで保留の分岐を 1 つ増やします。

- 既定の配置では検査の直後に hit の側が続き、miss の側が保留になります。miss の後にプログラムが続く場所では負担がありません。hit の後にプログラムが続く場所では、site ごと、loop の反復ごとに、保留の分岐が 1 つ増えます。
- 上限に近いプログラムは `The sequence of 8193 jumps is too complex` で失敗します。LoxiLB の `tc_packet_func_fw` がその例です。

hit または `any` の lookup hook を持つプログラムの書き換えたロードが失敗すると、`inject-run` は次のように再試行します。

1. 理由を読むために、loader の log には触れず、自身の verifier log でもう一度ロードします。
2. 理由がこの上限なら、すべての lookup で miss の側が検査の直後に続き、hit の側が保留になる配置でプログラムを書き換え、それをロードします。このとき loader の log buffer には、そのロードの log が入ります。
3. 2 つ目の配置も失敗したときは、拒否されたほかの書き換えと同じように [site を減らして再試行](#拒否された書き換えを-site-を減らして再試行する) します。

miss を先にする配置は逆の負担を持つので、代替としてだけ使います。
拒否されたロードは map を bind しないので、先の試行は何も残しません。

## 拒否された書き換えを site を減らして再試行する

カーネルが書き換えたプログラムを拒否すると、`inject-run` は、ロードできるより小さい書き換えを探します。
探索には試行ロードを使います。
試行ロードは自身の verifier log を持ち、ロードしたプログラムをすぐに閉じます。
これは回数に上限のある heuristic であり、原因になった 1 つの site を突き止める探索ではありません。
カーネルは 2 つの site を一緒では拒否し、それぞれ単独では受け付けることがあります。

### 探索の手順

外す候補は拒否された書き換えが hook を付けた site です。ルールが `map` で明示した lookup と dispatch の入口は候補になりません。entry hook は外しません。

候補は lookup、ほかの map の呼び出し、tail call、表に型付きの行がある呼び出し先、helper の結果だけの hook、カーネル関数の結果だけの hook の順に並びます。結果だけの hook では scalar が pointer より先で、それぞれの種類の中では pc の順です。

探索は次の手順で進みます。

1. 最初に、候補を 1 つも含まない書き換えをロードします。これを base と呼びます。カーネルが base を拒否すると元のプログラムがロードされ、`--fail-closed` では `EPERM` で失敗します。
2. base が何にも hook を付けない場合、base は元のプログラムそのものです。`entry` も `map` の lookup もないルールがこれに当たります。この base はロードせず、回数にも数えず、そこから探索を始めます。
3. 残した site と一緒にロードできる候補の最も長い先頭部分を二分探索で求めて残し、その次の site を外します。続いて、外した site と同じ hook のほかの site をまとめて試し、次に 1 つずつ試します。その後、残した site に残りの候補を加えて試します。これを候補がなくなるまで繰り返します。
4. 最後に、試行が受け付けた最後の書き換えを、試したとおりの内容でロードします。site、命令列、metadata は同じで、どの試行もロードしていない組み合わせは使いません。カーネルがそれでも拒否すると元のプログラムがロードされ、`--fail-closed` では `EPERM` で失敗します。

### 外した site と試行回数の予算を確かめる

- site を外すのは、ロードできた site にその site だけを加えた試行が拒否された後に限ります。理由は `load: refused in this combination (the kept sites plus this one): MESSAGE` です。MESSAGE は verifier の最後の message で、log を読めなかったときは errno です。この理由はその site 単独については何も示しません。
- 変換そのものが書き換えを拒否した試行は、拒否として数えます。カーネルの 256 関数を超える場合がその例です。
- 試行と、[jump の上限](#jump-の上限に当たったときの再試行を知る) の節でやり直すロードは、プログラムのロード 1 回につき 24 回の検証という予算に数えます。miss を先にする書き換えのロードと、残した書き換えの最後のロードは数えません。そのため、拒否されたロードが最初の書き換えの後に行う検証は、最大 26 回です。
- 予算を使い切ると、その時点で残していない site は `load: not kept: the budget of 24 trial loads was used up` として外れます。
- カーネルの拒否以外の理由で試行が失敗すると、それより前に通った試行があっても、再試行はそこで終わります。元のプログラムがロードされ、`--fail-closed` では `EPERM` で失敗します。ロード時の checker が試行の書き換えを拒否した場合がその例です。
- stderr には求めた site の数、残した site の数、外した site ごとの理由が出ます。hooks ファイルは外した site を `skipped` に載せます。

### loader の log が ENOSPC になったときの扱いを確かめる

loader が verifier log を求めていて、書き換えが `ENOSPC` で失敗したときは、扱いが変わります。
カーネルが verifier の拒否の代わりにこの errno を返した可能性があるためです。

- `inject-run` は、自身の log で書き換えをもう一度ロードします。このロードは予算に数えます。
- そのロードが拒否されると、その拒否について再試行します。
- そのロードが通ると、loader の log buffer が書き換えには小さすぎることが分かります。元のプログラムが loader の log でロードされ、`refused` の `cause` は `loader_log` になります。カーネル 6.4 以降では、カーネルがそのロードも `ENOSPC` で拒否することがあります。
- loader が共通の attribute だけで求めた log は読みません。共通の attribute は Linux 7.3 の `BPF_COMMON_ATTRS` flag が呼び出しに加えるものです。

## ロード直前の検査の範囲を知る

`inject-run` は、置き換える命令列を `BPF_PROG_LOAD` の直前に検査します。
この検査に option は要りません。

- `inject-run` は、decode した元の命令列に label を付け、変換の後に hook の範囲と plan に基づく site の対象を求め、結果を命令列にします。
- 置き換え用の `bpf_attr` と命令列の buffer を tracee の中に確保した後、`attr.insns` と `insn_cnt` が示す byte の範囲をそのまま読み戻します。
- 停止中の thread を `BPF_PROG_LOAD` のために再開する直前に、その byte の範囲を decode して検査します。

検査が示すのは、その時点で読んだ byte 列が試行ロードで得た関数ごとのスタック下限と plan に基づく site の対象の下で `pkg/injectcheck` の条件を満たすことです。
次のことは示しません。

- 検査は tracee の memory を固定しません。読み取りの後、カーネルが buffer をコピーする前に、兄弟 thread が命令列の buffer を書き換えられます。
- カーネルがプログラムを受け付けること、BTF の意味、fd の同一性、verifier の正しさ、JIT の正しさ、外から attach した observer の動作は示しません。

checker は間接呼び出しの `callx` 命令をその対象と対応付けできません。
そのため `inject.BuildLookupTargets` は `callx` を含む一致した変換後の命令列に対して `inject.ErrCheckerNotApplicable` を返します。
`callx` を含む一致したロードは次のように扱います。

| flag | 結果 |
|---|---|
| なし | `checker not applicable: cannot pair indirect callx at instruction N; load not validated` を出し、置き換えた命令列を検査なしでロードします。Kmesh のように間接的な BPF 呼び出しを使うプログラムも、これでロードできます |
| `--fail-closed` | そのロードを `EPERM` で拒否します |
| `--validate-regions` だけ | 書き換えを検証できないので、元のプログラムをロードします |

indirect jump の `BPF_JA|BPF_X` を持つプログラムは書き換えません。

- jump table は元のプログラムの命令 index を持ち、ロードの前に freeze されます。命令を挿入すると、jump が誤った場所へ飛びます。
- 成功したロードは table を恒久的に bind するので、`inject-run` は試行ロードも行いません。
- `map` で site を指定したルールであっても元のプログラムをロードします。`--fail-closed` では `EPERM` で拒否します。

## region validator で書き換えを検査する

`--validate-regions` はロード直前の検査が受け付けた書き換えに、2 つ目の検査を加えます。
検査を行うのは [`tools/regionval`](../../tools/regionval/README.md) の region validator で、`bpf-ninja` の binary に `bpf-ninja regionval` として含まれています。
validator は挿入した命令の window ごとに、元のプログラムの動作を保つかを判定します。map の lookup の hook については、lookup の key と value を受け取るかも確かめます。

```sh
sudo bpf-ninja inject-run --validate-regions --config rules.json --hooks-json hooks.json -- ./loader
```

図[-@fig:inject-ops-symbolic-window] は lookup の `site` window を記号実行で検証する流れを示します。挿入した命令がスタック下限より下だけを使い、元の呼び出しの引数・戻り値・callee-saved レジスタ・元のスタック領域をすべての経路で保つことを確かめます。規則と証明の詳細は [書き換えの検査の構造](internals/injection-verification.md#window-を記号的に実行する) を参照してください。

![lookup の site window で記号実行が確かめる非干渉条件と hook 引数の束縛](../figures/svg/regionval-symbolic-window.svg){#fig:inject-ops-symbolic-window width=155mm}

### 検証の実行手順

検証は次の手順で進みます。

- 書き換えをロードする直前に、`inject-run` は capture file を新しい専用の一時 directory に書きます。内容は検査した元の命令列と書き換え後の命令列、両方のプログラムの関数の record、書き換えの BTF、書き換えが使ったスタック下限、命令の対応です。
- 実行中の `bpf-ninja` の image である `/proc/self/exe` を、`regionval --no-async-preempt-off FILE` の引数で実行し、その後 directory を削除します。
- その directory を読み書きできるのは `inject-run` を実行している user だけです。
- 実行中に `bpf-ninja` の file が置き換えられても validator は変わりません。
- validator は書き換えを行う code とも checker とも code を共有しません。
- validator が戻った後、`inject-run` は tracee から命令列を読み直し、変わっていれば書き換えを拒否します。その読み取りの後に loader の thread が命令列を変えることは防げません。関数と行の record は読み直しません。

### 検証の結果と所要時間

検証の結果は次のように扱われます。

- 検証された書き換えはロードされ、stderr の checker の行の後に `region validator validated windows=N time=Tus` が出ます。
- validator が検証しなかった書き換えは、checker が拒否したときと同じ結果になります。元のプログラムがロードされ、`--fail-closed` ではロードが `EPERM` で拒否されます。validator がエラーで終了したとき、結果以外のものを出力したとき、5 秒を超えて動いたときも同じです。hooks ファイルはそのロードを `cause` が `checker` の `refused` に載せます。
- validator は健全ですが完全ではありません。正しい書き換えを検証できないことがあります。挿入した code を window に分けられない書き換えがその例です。そのロードも元のプログラムに戻ります。
- 検証するのはカーネルに送る書き換えだけです。[jump の上限](#jump-の上限に当たったときの再試行を知る) の再試行の後と [site を減らした再試行](#拒否された書き換えを-site-を減らして再試行する) の後の書き換えも検証します。試行ロードは検証しません。
- checker を適用できない書き換え、つまり `callx` を持つ書き換えは検証できず、checker が拒否したときと同じ結果になります。

検証するロード 1 回につき、validator を 1 回実行します。
時間は window の数とともに増えます。
4 から 9 個の window を持つ XDP と tc のプログラムの書き換え 20 個をロードだけで試すと、ロード 1 回の中央値は 9 から 10 ms、最大は 20 ms です。
保存した書き換えで window が最大 149 個のものでは、検証そのものの時間は最大で約 130 ms です。

## syscall での止め方を選ぶ

既定では `inject-run` は target に seccomp filter を入れます。
入れるのは target が最初の syscall を終えたときで、`execve`、`execveat`、`rt_sigreturn` は最初の syscall に数えません。

- filter があると target が止まるのは、native の `bpf(2)` の `BPF_PROG_LOAD` と `BPF_BTF_LOAD` だけです。command に Linux 7.3 の `BPF_COMMON_ATTRS` flag が付いていても止まります。
- map の操作などほかの `bpf(2)` の command と、ほかのすべての syscall は止まらずに動きます。
- `--stop-every-syscall` を付けたときと、filter を使えないときは、target のすべての thread がすべての syscall の入口と出口で止まります。
- その停止 1 回につき、target は約 12 から 14 µs を費やします。map を loop で更新する target のように syscall の多い target は大きく遅くなります。
- どちらの方法でも injection の内容は同じです。

```sh
sudo bpf-ninja inject-run --stop-every-syscall --config rules.json --hooks-json hooks.json -- ./loader
```

### すべての syscall で止める条件を知る

filter を入れたとき、`inject-run` は stderr に `inject-run: stopping only on bpf()` を出します。
次の状況ではすべての syscall で止める方法に切り替え、stderr に `inject-run: stopping on every syscall: REASON` を出します。

- target がすでに seccomp の下で動いています。`/proc/PID/status` の `Seccomp` が 0 でないときが該当します。container runtime や systemd unit から引き継いだ filter は、filter を加える呼び出しを kill または拒否する可能性があります。
- `seccomp(2)` が filter を拒否します。target が `CAP_SYS_ADMIN` を持たないときの `EACCES` がその例です。`inject-run` は `no_new_privs` を設定しません。seccomp filter に対応していないカーネルでの `EINVAL` と `ENOSYS` も該当します。
- target の seccomp の mode を `/proc/PID/status` から読めません。
- target の最初の syscall が native の x86-64 でないプロセスから来るか、thread が 1 つだけでないプロセスから来ます。

### 子プロセスの扱いと 2 つの方式の違い

filter は取り外されず、子プロセスが引き継ぎます。
tracer のいない `SECCOMP_RET_TRACE` は `bpf(2)` を `ENOSYS` で失敗させます。
そのため、filter を使う方法には次の動作があります。

- `inject-run` はすべての子プロセスを終了するまで trace します。instrument は行いません。target が終了した後も trace を続けます。
- `inject-run` は最後の子プロセスが終了したときに target の status で戻ります。これは `strace -f` と同じです。
- target の終了時に動いている子プロセスがあると、stderr に `inject-run: target exited with status N; waiting for M child processes (PIDs ...); interrupt to kill them` を出します。
- daemon を残す loader では `inject-run` が待ち続けます。daemon を `inject-run` より長く動かすには、`--stop-every-syscall` を使います。
- `clone(CLONE_UNTRACED)` で作った子プロセスは trace されません。その子は tracer なしで filter を持つため、そのプログラムと BTF のロードは `ENOSYS` で失敗します。その子が exec したものも同じです。

target から見た違いは次のとおりです。

| | filter を使う既定の方法 | すべての syscall で止める方法 |
|---|---|---|
| 止まる場所 | プログラムと BTF のロード | すべての syscall の入口と出口 |
| fork、vfork、`CLONE_THREAD` のない clone で作った子プロセス | trace して動かし続けます。instrument は行いません | trace しません。`CLONE_THREAD` のない clone は、最初の停止で切り離します |
| target のプロセスの終了時に動いている子プロセス | trace を続けます。最後の子が終了したときに、`inject-run` は target の status で戻ります | 動き続けます。`inject-run` はすぐに戻ります |
| `CLONE_UNTRACED` で作った子プロセス | プログラムと BTF のロードが `ENOSYS` で失敗します | 変わりません |
| `strace` と `gdb` の attach | target と子プロセスで拒否されます | target で拒否されます |
| `SIGSTOP` | target と子プロセスは、`SIGCONT` まで止まったままです。`State` は `t` です | target は `SIGCONT` まで止まったままで、`State` は `t` です。子プロセスは通常どおり止まります |
| `/proc/self/status` の `Seccomp` | 2 になります。`prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)` は `EINVAL` で失敗します。`no_new_privs` は設定されません | 変わりません |
| target 自身の seccomp filter が拒否する、または listener に送るロード | `inject-run` からは見えません。log も injection もありません | filter が動く前に見えます |

どちらの方法でも、`inject-run` を中断または kill すると target が kill されます。
filter を使う方法では子プロセスも kill されます。target の終了後に動いている子プロセスも含みます。

## 等価性の主張とその前提を確かめる

カーネルが受け付けた書き換え後のプログラムは、同じ入力と状態に対して元のプログラムと同じ戻り値を返し、パケットと map にも同じ作用を及ぼします。
この主張は、元のプログラムの動作が自身のコンパイル後の code、挿入した命令が進める counter、呼び出し先が実行または登録するプログラムの code、時刻のどれにも依存しないことを前提にします。

図[-@fig:inject-ops-segment-preservation] は、検証済みの各 window が同期点ごとの対応関係 `Corr` を保つ仕組みを示します。これにより元のプログラムと書き換え後のプログラムは、戻り値や tail call、パケットと context の memory、map の最終状態、元のイベント列まで同じ観測で終わります。定理の詳細は [書き換えの検査の構造](internals/injection-verification.md#window-から実行全体への定理を読む) にあります。

![元のプログラム O と書き換え後のプログラム T が window をまたいで同じ観測に至る対応](../figures/svg/regionval-segment-preservation.svg){#fig:inject-ops-segment-preservation width=155mm}

### 呼び出しとメモリ参照の前提

元のプログラムは、次の表にある helper とカーネル関数を呼ばないことを前提にします。

| 区分 | 対象外の呼び出し |
|---|---|
| code・stack・branch・perf を返す helper | `bpf_get_stack`、`bpf_get_stackid`、`bpf_get_task_stack`、`bpf_get_branch_snapshot`、`bpf_get_func_ip`、`bpf_read_branch_records`、perf counter を返す `bpf_perf_event_read`、`bpf_perf_event_read_value`、`bpf_perf_prog_read_value` |
| subprogram の callback と lock の helper | 同じプログラムの subprogram を callback として呼ぶか登録する `bpf_for_each_map_elem`、`bpf_loop`、`bpf_find_vma`、`bpf_user_ringbuf_drain`、`bpf_timer_set_callback`、verifier が追跡する lock を取得・解放する `bpf_spin_lock`、`bpf_spin_unlock` |
| callback と例外のカーネル関数 | 関数の prototype を指す引数を持つカーネル関数、`bpf_rbtree_add_impl`、`bpf_wq_set_callback`、`bpf_wq_set_callback_impl`、`bpf_task_work_schedule_signal`、`bpf_task_work_schedule_resume` と後の 2 つの `_impl`、`bpf_throw` |
| lock と critical section のカーネル関数 | `bpf_res_spin_lock*`、`bpf_res_spin_unlock*`、`bpf_preempt_disable`、`bpf_preempt_enable`、`bpf_rcu_read_lock`、`bpf_rcu_read_unlock`、`bpf_local_irq_save`、`bpf_local_irq_restore` |
| iterator と lock 保持下で動くカーネル関数 | `bpf_iter_*_new`、`_next`、`_destroy`、verifier が lock を保持したままの実行を許す `bpf_list_*`、`bpf_rbtree_*`、`bpf_refcount_acquire_impl`、`bpf_stream_*`、`bpf_arena_*_pages` |
| 割り当て・cast・その他のカーネル関数 | `bpf_obj_new_impl`、`bpf_percpu_obj_new_impl`、`bpf_obj_drop_impl`、`bpf_percpu_obj_drop_impl`、`bpf_cast_to_kern_ctx`、`bpf_rdonly_cast`、`bpf_session_cookie`、`bpf_session_is_return`、`__bpf_trap` |

`bpf_tail_call` や sockmap の update のようにほかのプログラムを動かすだけの helper と、呼び出しの中で lock を取って放す helper は前提の範囲内です。`bpf_ct_release` のように何も返さないカーネル関数も、`calls` で hook を付けられませんが前提の範囲内です。

`bpf_probe_read_kernel`、`bpf_probe_read_kernel_str`、`bpf_snprintf`、`bpf_snprintf_btf`、`bpf_trace_printk`、`bpf_trace_vprintk`、`bpf_perf_event_output` の 7 つの helper は使い方によってだけ code や counter に依存します。プログラムは最初の 6 つに自身の code やカーネルの stack の address を渡しません。`bpf_perf_event_output`、`bpf_trace_printk`、`bpf_trace_vprintk` で送る record は、consumer が加える stack、counter、時刻の field を除いて比較します。

プログラムは型付きの task の pointer や per-CPU の pointer を通して自身の stack や task の memory を観測しません。また自身の code や stack への pointer を map、パケット、出力の record に格納しません。関数を指す `ld_imm64` で得る subprogram の address と、subprogram の中での自身の frame から呼び出し元の frame までの距離がこれに当たります。予約した slot はこの距離を変え、どちらにも `CAP_PERFMON` が必要です。

### 実行環境と確認済み kernel 関数の前提

ツールが予約する stack の slot は元のプログラムのどの access よりも下にあり、書き換えのたびに stack の監査がこれを確かめます。同じ入力と状態にはほかのプログラムとユーザー空間による並行した更新と乱数の列が含まれますが、時刻は含まれません。時計の helper は呼べますが別の値を返すことがあります。また verifier は fast-call の pattern や隠れた引数のように呼び出しを書き換える箇所で、両方のプログラムを同じように扱います。

プログラムが呼ぶすべてのカーネル関数は前提に照らして確認済みである必要があります。確認済みのものは vmlinux と `nf_conntrack` module にある `bpf_xdp_ct_lookup`、`bpf_skb_ct_lookup`、`bpf_ct_release` です。確認の記録は関数名とそれを定義するカーネルの BTF (vmlinux またはロードが渡す module のカーネル名) の組で照合し、両方が一致した呼び出しだけを確認済みとします。

上記の照合が決めるのは呼び出しが指す BTF の定義であり、実行される code ではありません。カーネルは呼び出しをその BTF で検査した後、関数の address を vmlinux とロード済みの module から global な名前で探します。そのため前提には、ロード済みのほかの module が同じ名前の symbol を定義していないことも含まれます。なお XDP の受信 metadata の関数は、verifier がそれらを driver 自身の関数に置き換えてほかの code を実行できるため確認済みではありません。`inject-run` は driver の名前を示しません。

### 前提から外れたロードの記録を読む

前提の外にあるロードは [hooks ファイル](inject-reference.md#hooks-file-を読む) の 2 つの field と、それぞれの log の行で分かります。

| field | log の行 | 意味 |
|---|---|---|
| `outside_premise` | `program "P": outside the theorem's premise: calls NAME, ...` | 前提が除外する呼び出しの名前です。このロードには主張が成り立ちません |
| `not_reviewed` | `program "P": kernel functions without a review record: calls NAME, ...` | 前提に照らして確認していないカーネル関数の名前です。このロードについては主張を述べません |

- どちらの field も hook を置く場所を変えません。前提の外にあるプログラムでも、ほかの呼び出しには通常どおり hook が付きます。
- 名前を特定できなかったカーネル関数の呼び出しは、`a kernel function that could not be named` として載ります。
- 検出しない前提もあります。上の 7 つの helper の使い方と、code または stack の address の格納は検出しません。
- どちらの field もロードの前には分かりません。lookups ファイルにはこれらの field がありません。

## 制約を確かめる

### プロセスと loader の制約

| 項目 | 制約 |
|---|---|
| 対象プロセスと attach | `inject-run` が instrument するのは起動したプロセスとその thread だけです。動作中のプロセスには attach できません。子プロセスの扱いは [syscall での止め方を選ぶ](#syscall-での止め方を選ぶ) のとおりです。 |
| 兄弟 thread と並行操作 | ロードする thread が止まっている間も兄弟 thread は動き続けます。checker は再開直前に命令列を読みますが、その後に兄弟 thread が buffer を変えることは止めません。別の thread がロード中に buffer の変更、参照中 fd の差し替え、fd table の unshare、exec を行う loader には使わないでください。 |
| 通常の signal | syscall の replay の外では通常の signal を転送します。target と追っている子プロセスは `SIGSTOP` で `SIGCONT` まで止まったままになり、`State` は tracing stop の `t` を示します。syscall の replay の途中の thread は例外で、replay を終えて動き続けます。 |
| seccomp と replay 中の停止 | seccomp の tracing と notification、および replay の途中の捕捉できない signal には完全には対応していません。replay の途中に別の予期しない停止があると監督を終了します。 |
| ABI と loader のテスト | 扱うのは native の x86-64 の `bpf(2)` の呼び出しだけで、compat と x32 の呼び出しは injection なしで通します。結合テストは cilium/ebpf を使う Go の loader で行っています。C と libbpf の loader は同じ syscall の経路を通りますが結合テストはありません。 |

### プログラムの制約

| 項目 | 制約と動作 |
|---|---|
| プログラムの型と BTF | 書き換えられるのは BTF と `func_info` 付きでロードされる全 11 種別 (15 型) のネットワーク・トンネル系プログラムです。`CAP_BPF` のない loader は BTF をロードできないため cgroup_skb を skip し、変更なしでロードするか一致時に `--fail-closed` で拒否します。1 プログラムに適用されるルールは 1 つです。 |
| record と buffer の大きさ | ロードが 8 byte の `func_info` の record と 16 byte の `line_info` の record を使っている必要があります。入力の buffer はそれぞれ 16 MiB まで、attr は 4096 byte までです。 |
| 非対応の拡張機能 | カーネル側の CO-RE の record、fd array の index による map の参照、token、signature、未知の拡張を持つロードは書き換えません。ルールに一致したときは元のプログラムをロードするか `--fail-closed` で拒否します。カーネル関数の呼び出しのための module BTF の fd array は変更なしで通します。 |
| offload された XDP | `prog_ifindex` を指定し `BPF_F_XDP_DEV_BOUND_ONLY` を付けないロードには hook が付きません。試行ロードが stack の深さを報告しないため全 site の理由が `stack audit unavailable` になります。host が実行する device-bound のプログラムには通常どおり hook が付きます。 |
| indirect jump | `BPF_JA|BPF_X` を持つプログラムは書き換えません。その site は観測できず、`--lookups-json` にも載りません。 |
| `BPF_MAP_TYPE_INSN_ARRAY` | この map を参照し indirect jump を持たないプログラムは、ルールに一致するか `--lookups-json` が検出すると fail open でもロードに失敗します。成功した試行ロードが array を bind するため後続のロードが `EBUSY` になり、loader はやり直し後に別の最終エラーを報告することがあります。 |

### rule と selector の制約

- 関数名による selector は、loader がロードするのを `inject-run` が見た BTF を使います。BTF の fd が複製された場合、引き継がれた場合、外から渡された場合、64 MiB の cache から追い出された場合は、一致しないことがあります。そのときはカーネルのプログラム名を使ってください。
- ルールの `sites` は 1 つの一覧の fingerprint に結び付きます。1 つの名前で複数の build がロードされるプログラムは、site ではなく名前で絞ります。
- compiler が 1 つの命令にまとめたソース上の複数の呼び出しは、1 つの site です。

### hook の配置場所の制約

map の呼び出しに hook を付けられる場所と、hooks ファイル・lookups ファイルの `ctx_source` に記録される形は次のとおりです。

| 配置先 | 条件と `ctx_source` |
|---|---|
| entry 関数と呼び出される subprogram | entry 関数の中と呼び出される subprogram の中に付けられます。subprogram では BTF の引数、呼び出し元、保持されている context の値をすべて証明できる必要があります。 |
| `bpf_loop` と `bpf_for_each_map_elem` の callback | entry 関数が自身の frame 内を指す pointer を毎回同じ offset で渡すときに付けられます。callback は入口でその pointer から entry の slot の context を読みます。`ctx_source` は `callback:r2:fp-104` のように受け取り register と entry frame 内の offset を示します。 |
| context を保持していない static 関数 | entry から context を渡し、先頭で自身の slot に保存します。値は証明済みの context 引数か引数 register です。後者は書く前に読まず、全直接呼び出しが先に呼び出し元 (entry か同条件の関数) の slot から読むことが条件です。`ctx_source` は `pass:r5@120,saved-r1@40` のように各関数の register と開始 index を示します (`saved-` は引数を保存する関数です)。 |

callback の site の hook は untrusted な pointer を取ります。key が callback 自身の stack にあり、update では value も callback 自身の stack にあるときは例外です。詳細は [arg:untrusted のない kernel でロードする](inject-observers.md#arguntrusted-のない-kernel-でロードする) を参照してください。

そのほかの callback と証明できない site は skip されます。生成された static な hook が受け取る context をカーネルは検査しないため、その正しさを支えるのはこれらの証明と checker です。

### 呼び出しの hook の制約

- hook が付かない呼び出しはそれぞれ理由とともに一覧に載ります。[指定できる名前を確かめる](inject-call-and-capture.md#指定できる名前を確かめる) にある呼び出し先は、挿入した code が報告内容を変えるか、verifier が特別に扱うため対象になりません。
- 別の呼び出しの直前または直後の呼び出しと、関数の先頭の呼び出しは、validator が挿入した code と元の code を区別できないため対象になりません。カーネルまたは module の BTF で名前を特定できないカーネル関数の呼び出しと、成功して戻らない tail call も対象になりません。
- 結果だけの call hook は引数を受け取りません。引数を取得できるのは、表に行のある呼び出し先だけです。
- その pointer の結果は NULL かどうかだけが分かります。hook に `ret_type` があるときは、capture が条件に書かれた field をその先から読みます。pointer そのものは記録しません。
- カーネル関数の戻り値が 8 バイト未満なら、`ret` の下位 `ret_size` バイトに入ります。
  この場合とヘルパーの戻り値では、`ret_signed` で符号の有無を判断します。
  カーネル関数の戻り値が 8 バイトなら、符号なしで比較します。
- region validator はカーネル関数の呼び出しを r1 から r5 を読むものとして扱います。ロード時の checker はカーネル関数の名前を見ません。カーネル関数の deny list を守らせているのは変換だけです。
- 書き換えと元のプログラムの等価性は [等価性の主張とその前提を確かめる](#等価性の主張とその前提を確かめる) の前提の下で成り立ちます。

### packet 取得の制約

- L3 開始のプログラム (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) の `--func` record には Ethernet header がありません。`sk-skb` と `sk-msg` では `DLT_USER0` (147) の L7 ペイロードバイト列を記録します。

## kernel の要件を確かめる

| 必要なもの | 用途 | カーネル |
|---|---|---|
| `PTRACE_GET_SYSCALL_INFO` | `inject-run` そのもの | 5.3 以降です |
| seccomp filter。`CONFIG_SECCOMP_FILTER` です | ロードだけで止める方法 | ないときは、すべての syscall で止めます |
| global 関数の `arg:untrusted` | untrusted な hook の global の形 | CI では 6.18 以降です。それより古いカーネルでは、自動で static な hook になります |
| static な BPF 関数 | static な hook | CI では 6.1 以降です |
| 有効な BPF JIT | `bpf_tail_call` を呼ぶプログラムのすべての hook | x86-64 の JIT が有効である必要があります。無効なときは、書き換えたロードが失敗します |
| fentry とカーネルの BTF | hook での `--func` の capture と observer | カーネルの BTF として `/sys/kernel/btf/vmlinux` が必要です |
| `bpf_get_func_arg` | hook での pointer の member に対する `--arg-filter` | 5.17 以降です |
| `bpf_get_func_ret` | `bpf_probe_read_kernel` で ctx を読む static な hook での exit の capture と gated capture | 5.17 以降です |
| tail call を使うプログラムで、すでに fexit がある関数への observer の追加 | 1 つの hook での複数の出口の observer や capture | 6.19 以上 7.2.5 以下を除くカーネルです。その範囲では、2 つ目の observer をロードするとマシンがクラッシュすることがあります。bpf-ninja はそのような関数を capture しませんが、自作の observer やほかのツールは止められません。複数の fentry の observer、1 つの gated capture、別の hook の observer は使えます |

CI は `pkg/inject` の hook の test を 6.1、6.6、6.12、6.15、6.18、7.0、7.1、7.2、7.3-rc4 で実行します。
