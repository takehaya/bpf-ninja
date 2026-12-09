# キャプチャの問題を切り分ける

最初に、実行した commit または release、kernel、command、stderr、終了コードを記録します。
pcap の payload に機密情報が含まれる場合は、そのまま公開 issue に添付せず、再現用の fixture を用意してください。

| 症状 | 最初に確認すること | 次の資料 |
|---|---|---|
| 式の解析に失敗する | tcpdump 構文には `--cbpf` が必要で、libpcap 付きの build でのみ使えます。DSL では、packet の開始位置である L2 か L3 に合う chain を書きます | [DSL](dsl-usage.md) |
| target が見つからない | XDP は `-i` か `-p`、tc と netfilter は `-p`、cgroup-skb は `--cgroup` か `-p` を指定します。BTF、権限、現在の ID、関数名を確認します | [capture guide](cli/capture.md) |
| xdp mode が既存の XDP を拒否する | 既存の program を観測するには entry/exit を使います。観測のために無条件で detach しないでください | [mode 選択](cli/capture.md) |
| 0 件のまま終わらない | count は一致した記録でのみ増えます。一致しない場合は Ctrl-C で止めます | [一致と不一致](examples/capture-recipes.md) |
| `capturing (...)...` が出ない | 起動の失敗と setup の待ちを区別します。終了 summary が出ていない状態を、0 件で成功したとみなさないでください | [高負荷 attach の過去の調査](attach-under-load-rcu-finding.md) |
| set の更新が反映されない | 同じ pin/key を参照しているか確認します。resize の後は attach し直します。capped/finalized の state と tag の再利用も確認します | [set guide](cli/sets.md) |
| tag の完成ファイルがない | live shard と ack を区別します。全 entry の削除、stderr、drain、出力エラーを確認します。決まった秒数が過ぎたことだけで成功とみなさないでください | [output guide](cli/output.md) |
| convert が拒否する | 入力が raw V3 か V2 かを確認します。pcap-ng shard や raw V1 を渡していないかも確認します | [offline 出力](examples/offline-output.md) |
| `FOLLOW GAP` が出て `capture status=incomplete` になる | 生成 hook への capture は、reload 後のプログラムを追います。`reason=late` は、observer が付く前に新しいプログラムが動いた可能性を示します。同じ network namespace でも、1 秒の期限切れ、再接続までの間、まだ接続していない別の `inject-run` からのロードでは `late` になることがあります。`reason=observed_by_other` は、別の capture またはツールがすでに観測しているか、follower lock を 1 秒以内に取得できなかったことを示します。`reason=attach_failed` と follower lock のエラーが出た場合は、`/run/bpf-ninja` に書き込めるか確認します。それ以外の `reason` でも、そのプログラムは観測されていません | [reload 後のプログラムを追う](inject-hook-capture.md#reload-後のプログラムを追う) |
| 件数が少ない | filter、NIC、ring、hold、writer の計数を分けて確認します。終了コードだけで損失がないと判断しないでください | [lifecycle](capture-lifecycle.md)、[tuning](tuning.md) |

kernel へのロードや attach の問題は、実際の kernel と必要な権限がある環境で再現します。
`--dump-asm` が成功しても、分かるのはコンパイルが通ったことだけです。

`inject-run` の stack frame の計算は、Linux 6.9 以降で `net.core.bpf_jit_enable` が `1` または `2` の場合に 16 byte の丸めを使います。
それ以外の場合と、kernel release や sysctl を確認できない場合は、32 byte の丸めを使います。
rule からこの検出結果を上書きすることはできません。
廃止された `frame_rounding` を含む rule は、そのフィールドの削除を求めるエラーになります。

## fentry/fexit の Subprog エラーを調べる

`Subprog <name> doesn't exist` が出た場合は、program ID と、完全に一致する BTF 関数名を確認します。
bpf-ninja のエラーメッセージは、同じ内容を扱う[ロード済みの program にない関数](attach-troubleshooting.md)のページを案内します。

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

BTF に名前があるだけでは、attach できるとは限りません。
`--list-funcs` は、関数ごとに availability の理由を示します。

| 理由 | 意味 |
|---|---|
| `present` | BTF type ID がロード済みの `func_info` にあります。attach の時には、カーネルによるほかの検査も受けます |
| `absent_from_loaded_func_info` | BTF FUNC はありますが、この program の `func_info` にはありません。[次の節](#func_info-にない関数)を参照してください |
| `missing_btf_func` | 名前が完全に一致する BTF FUNC がありません |
| `not_in_target_program` | BTF にあるのは外部宣言だけで、この target に関数の本体がありません |
| `unknown` | 読み取りが拒否された、または対応していないなどの理由で、`func_info` に含まれるかを確認できません |

`func_info` の件数が 0 の場合は、loader が `func_info` を渡していないか、呼び出し元の `CAP_BPF` が足りません。
`unknown` の対象も、カーネルが検証します。ロードに失敗した場合は、元の verifier error とログ全体を残してください。
bpf-ninja は、似た名前を推測したり、別の program に付け替えたりしません。

一部のカーネルでは、static または global の BPF subprogram が `bpf_tail_call` と別の BPF subprogram の呼び出しを含むと、tail call の到達可能性を示す情報が失われます。その場合、ロードに成功しても、attach の後に JIT code がクラッシュします。
`inject-run` が hook の呼び出しを加えると、この命令の構造ができることがあります。
元の program になかったこの構造を rewrite が作る場合に限り、`inject-run` は検査用の native program を attach せずに `BPF_PROG_TEST_RUN` で一度実行します。問題を検出した場合や結果を判定できない場合は、該当する hook site を拒否します。
ほかの site は残します。一つも残らなければ、通常の失敗時の方針に従います。

### func_info にない関数

理由だけでは、次の二つの原因を区別できません。

- verifier が今回のロードで到達できないと判断し、関数を除去した。設定で機能を無効にした場合などに起きます。
  除去された関数の処理は、今回のロードでは実行されません。
  該当する機能を有効にして program をロードし直すと、観測できます。
  到達できない static 関数は、どのカーネルでも除去されることがあります。
  到達できない global 関数が除去されるのは、global subprog の遅延検証に対応するカーネルだけです。
  この仕組みは Linux 6.8 の [commit 2afae08c9dcb8ac648414277cec70c2fe6a34d9e](https://github.com/torvalds/linux/commit/2afae08c9dcb8ac648414277cec70c2fe6a34d9e) で入りました。古いカーネルに含まれるかは、バックポートの有無によります。
- 共有 BTF が、別の program に本体のある関数を記述している。
  この場合は、その program を対象にしてください。

ただし、bpf-ninja が前者を証明できる限られた場合があります。
`inject-run` は生成した hook を同じロードの `func_info` と照合し、hook がなければ `--hooks-json` に `dead_in_this_load` と `dead_cause` を記録します。
同じ site を報告する生成 hook がすべてない場合に限り、その site も dead とします。
照合できない場合は `dead_check_error` を記録し、dead だとは推測しません。

### 複数の関数や program を指定した場合

- program と関数の組を一つだけ指定した場合、その関数が使えなければ、詳しい説明を出して失敗します。同じ `--func` を繰り返した場合も同じです。
- 異なる複数の `--func` や複数の program を指定した場合は、使えない対象をスキップします。
  static context の証明が拒否した対象と、対象ごとの observer をカーネルが拒否した対象も、その対象だけをスキップします。すでに別の対象へ attach できた observer は残します。
  対象ごとに短い理由を警告します。さらに、`func_info` にない関数、外部宣言、static context の拒否、observer のロード失敗に分けて、スキップした件数を `Skipped N target(s):` で始まる行で stderr に出します。
  load の時に対象をスキップした場合は、`warning: PARTIAL COVERAGE: coverage=partial requested=N attached=N skipped=N` も出します。スクリプトで読める、安定した key/value 形式の行です。
  続く `capturing (...)` の行には、attach した対象だけを表示します。
  `--record` では、後に続く site ID を変えないように拒否した対象の interface slot を残し、その pcapng interface 名に `SKIPPED:` を付けます。
- 一部の program の BTF にない関数名は、警告なしでスキップします。
  どの program にもない関数名はエラーになります。
- 一つも attach できない場合は失敗します。拒否された context を安全だと推測したり、observer の検査を弱めたりはしません。
- `--list-params --json` は、attach できる対象の配列を出します。各要素は `func`、`id`、`params` を持ちます。
  スキップした対象は、stderr の警告にだけ出ます。
- `--json` は一覧の表示だけに効きます。capture の出力は packet data のままです。

### --list-funcs の一覧

- `--list-funcs` は、`func_info` にない関数や外部宣言も含めて、すべての BTF FUNC を一覧に出します。
- object の BTF を共有する別の program の関数も `absent_from_loaded_func_info` になります。そのため、この理由だけでは verifier が除去したとは判断できません。
- 各行は、完全に一致する BTF type ID で判定します。同じ名前の関数も、それぞれ固有の availability を持ちます。
- テキストの出力は、短い理由だけを示します。
  JSON では、`availability` に `reason` と `btf_func_present` を含めます。さらに、分かっている場合は `func_type_id` を、判定できなかった場合は `detail` を含めます。
- availability が `unknown` の場合、テキストの出力は、最初に得られた詳細を program ごとに一度表示します。
- `--list-progs --list-funcs` でも同じ情報を出します。
