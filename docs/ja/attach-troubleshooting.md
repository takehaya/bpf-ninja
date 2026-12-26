# 関数が見つからない原因を調べる

<a id="ロード済みの-program-にない関数を調べる"></a>fentry や fexit が `Subprog <name> doesn't exist` を報告した場合は、program ID と、完全に一致する BTF 関数名を確認します。

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

BTF に名前があるだけでは、attach できるとは限りません。
`--list-funcs` は関数ごとに availability の理由を表示します。

## availability の理由を読む

| 理由 | 意味 |
|---|---|
| `present` | BTF type ID がロード済みの program の `func_info` にあります。attach 時にはカーネルによるほかの検査も受けます。 |
| `absent_from_loaded_func_info` | BTF FUNC はありますが、この program の `func_info` にはありません。[後の節](#func_info-にない関数の原因を分ける)を参照してください。 |
| `missing_btf_func` | 名前が完全に一致する BTF FUNC がありません。 |
| `not_in_target_program` | BTF にあるのは外部宣言だけで、この対象 program に本体がありません。 |
| `unknown` | `func_info` の読み取りが拒否された、または対応していないなどの理由で、bpf-ninja は含まれるかどうかを確認できませんでした。 |

`func_info` の件数が 0 の場合は、loader が `func_info` を渡していないか、呼び出し元の `CAP_BPF` が足りません。
`unknown` の対象もカーネルの検証を受けます。ロードに失敗した場合は、verifier error とログ全体がそのまま残ります。
bpf-ninja は名前を推測したり、要求を別の program に向け直したりしません。

一部のカーネルでは、static または global の BPF subprogram が `bpf_tail_call` を含み、さらに別の BPF subprogram を呼ぶと、tail call の到達可能性を示す情報が失われます。その結果、program のロードに成功しても、attach した JIT code がクラッシュすることがあります。
`inject-run` で hook の呼び出しを加えると、この形が生じることがあります。

この形を持たない program に rewrite がこの形を持ち込む場合、`inject-run` は検査用の native program を attach せずに `BPF_PROG_TEST_RUN` で一度実行します。カーネルがこの検査に失敗した場合や、結果を判定できない場合は、該当する hook site を拒否します。ほかの site は使えるまま残ります。一つも残らない場合は、通常の失敗時の方針に従います。

`bpf-ninja:hook` の tag を持つ生成した static hook に対して、bpf-ninja は変換後の命令列を調べる通常の context の証明を行いません。
その hook の最初の引数は元の関数のスタック下限より下に確保した context の slot から来ます。そのため capture は通常の証明の代わりに `N generated hook(s): context check rests on the stack floor.` を表示します。
tag のない static 関数には通常の証明と拒否の扱いがそのまま適用されます。

## 引数の位置を確認できないとき

`cannot verify argument position` は、指定の引数がどのレジスターにあるかを確認できない場合に表示されます。
`--list-params` に引数が表示されても、Clang が static 関数の未使用の引数を省くことがあります。また、ベクトルや 8 バイトを超える引数を値で渡すと、それ以降の引数の位置がずれることがあります。
キャプチャの開始時は、複数の対象を指定していても、どの対象にも attach せずに中止します。
実行中のキャプチャに後から加わるプログラムでは、[gap](inject-hook-capture.md#追えなかったプログラムを知る) として報告し、キャプチャを続けます。

メッセージに示された対処に従い、関数を global にする、ベクトルや大きい引数をポインターで渡す、引数の読み取りをやめてパケットで絞り込む、のいずれかを行ってください。
詳しくは [引数がレジスターから落ちていないか確かめる](arg-member-filter.md#引数がレジスターから落ちていないか確かめる) を参照してください。

## __int128 の引数を持つ関数に attach できないとき

一部の x86 カーネルでは、`__int128` を値で受け取る関数に fentry や fexit を attach すると、動作中の program が壊れたり、カーネルがパニックしたりします。
bpf-ninja はこの問題があるカーネルではその関数に attach せず、対象が複数ならその関数だけをスキップします。
6.6 より前のカーネルで問題になるのは static 関数だけです。

[修正](https://github.com/torvalds/linux/commit/814cba835ef648e0c5eb79505c96c0493b29eea6)は 6.1.191、6.6.160、6.12.110、6.18.52、7.2.6、7.3 に入っています。
`uname -r` のバージョンで判定するため、古いバージョンのまま修正を取り込んだディストリビューションのカーネルでも拒否します。
引数をポインターで渡す、呼び出し元の関数でキャプチャする、カーネルを更新する、のいずれかを行ってください。

## func_info にない関数の原因を分ける

理由だけでは次の二つの原因を区別できません。

- verifier が今回のロードで到達できない関数として除去しました。設定で機能を無効にした場合などに起き、その関数の処理は今は実行されません。観測するにはその機能を有効にして program をロードし直します。
- 共有 BTF が、本体が別の program にある関数を記述しています。
  その場合はその program を対象にしてください。

到達できない static 関数はどのカーネルでも除去されることがあります。
到達できない global 関数を除去するのは、global subprogram の遅延検証を持つカーネルだけです。
この仕組みは Linux 6.8 の [commit 2afae08c9dcb8ac648414277cec70c2fe6a34d9e](https://github.com/torvalds/linux/commit/2afae08c9dcb8ac648414277cec70c2fe6a34d9e) で入りました。古いカーネルが持つかどうかは、バックポートによります。

verifier が関数を除去したことを bpf-ninja が証明できる、限定された場合が一つあります。
`inject-run` は hook を作った後、生成した hook を同じロードの `func_info` と照合します。hook が `func_info` になければ、`--hooks-json` に `dead_in_this_load` と `dead_cause` を書きます。
site を dead とするのは、その site の生成 hook がすべてない場合だけです。
照合を終えられない場合は `dead_check_error` を記録し、dead として推測で記録することはしません。

## 複数の関数や program を指定する

program と関数の組を一つだけ指定した要求は、その関数が使えなければ詳しい診断を出して失敗します。同じ `--func` の名前を繰り返しても同様に失敗します。異なる複数の `--func` の名前や複数の program を指定した場合、bpf-ninja は使えない対象をスキップします。static context の証明、tail call の guard、カーネルが拒否した対象も個別にスキップし、ほかの対象へすでに attach した observer は残します。ただし、[引数の位置を確認できない](#引数の位置を確認できないとき)対象はスキップせず、どの対象にも attach せずにキャプチャ全体を中止します。

選んだ program の一部で BTF にない名前 (`missing_btf_func`) は警告なしでスキップし、後述の stderr の集計行にも含めません。選んだどの program にもない名前はエラーになります。どの対象も attach できない場合もコマンドは失敗し、observer の検査を弱めたり、拒否された context を安全だと推測したりはしません。

対象をスキップしたときは、対象ごとに短い理由を stderr に警告として出したうえで、次の出力で結果を知らせます。

| 出力先と表示 | 内容 |
|---|---|
| stderr の集計行 (`Skipped N target(s): ...`) | `func_info` にない関数 (`absent_from_loaded_func_info`)、外部宣言 (`not_in_target_program`)、static context の拒否、tail call の guard の拒否 ([`tail_call_guard_refused`](cli/gated-capture.md#使えない組み合わせを確かめる))、observer のロード失敗に分けた件数を示します。 |
| stderr の coverage 警告 (`warning: PARTIAL COVERAGE: coverage=partial requested=N attached=N skipped=N`) | static context の証明、tail call の guard、またはカーネルがロード時に対象を拒否したときに出します。スクリプトで読める安定した key/value の行で、続く `capturing (...)` の行には attach した対象だけが並びます。 |
| `--record` の pcapng interface 名 (`SKIPPED:` で始まる名前) | 拒否した対象も pcapng の interface slot を残し、後の対象の site ID が変わらないようにします。 |

`--list-params --json` は attach できる対象の配列を出力し、各要素は `func`、`id`、`params` を持ちます。スキップした対象は stderr の警告にだけ出ます。`--json` は一覧の表示だけに適用され、capture の出力はパケットデータのままです。

## --list-funcs の一覧を読む

- `--list-funcs` は、`func_info` にない関数や外部宣言も含めて、すべての BTF FUNC を一覧に出します。
- object の BTF を共有するほかの program の関数も `absent_from_loaded_func_info` になります。そのため、この理由だけでは verifier が関数を除去したとは言えません。
- 各行は完全に一致する BTF type ID で照合します。そのため、同じ名前の関数もそれぞれの availability を持ちます。
- テキストの行は短い理由を示します。
  JSON では `availability` の object が加わり、`reason`、`btf_func_present`、分かっている場合は `func_type_id`、判定できなかった場合は `detail` を持ちます。
- availability が `unknown` の場合、テキストの表示では最初の詳細を program ごとに一度出します。
- `--list-progs --list-funcs` でも、program ごとに `--list-funcs` と同じ availability の項目を出します。
