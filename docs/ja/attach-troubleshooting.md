# ロード済みの program にない関数を調べる

fentry や fexit が `Subprog <name> doesn't exist` を報告した場合は、program ID と、完全に一致する BTF 関数名を確認します。

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

BTF に名前があるだけでは、attach できるとは限りません。
`--list-funcs` は、関数ごとに availability の理由を表示します。

## availability の理由を読む

| 理由 | 意味 |
|---|---|
| `present` | BTF type ID が、ロード済みの program の `func_info` にあります。attach 時には、カーネルによるほかの検査も受けます。 |
| `absent_from_loaded_func_info` | BTF FUNC はありますが、この program の `func_info` にはありません。[後の節](#func_info-にない関数の原因を分ける)を参照してください。 |
| `missing_btf_func` | 名前が完全に一致する BTF FUNC がありません。 |
| `not_in_target_program` | BTF にあるのは外部宣言だけで、この対象 program に本体がありません。 |
| `unknown` | `func_info` の読み取りが拒否された、または対応していないなどの理由で、bpf-ninja は含まれるかどうかを確認できませんでした。 |

`func_info` の件数が 0 の場合は、loader が `func_info` を渡していないか、呼び出し元の `CAP_BPF` が足りません。
`unknown` の対象もカーネルの検証を受けます。ロードに失敗した場合は、verifier error とログ全体がそのまま残ります。
bpf-ninja は、名前を推測したり、要求を別の program に向け直したりしません。

一部のカーネルでは、static または global の BPF subprogram が `bpf_tail_call` を含み、さらに別の BPF subprogram を呼ぶと、tail call の到達可能性を示す情報が失われます。その結果、program のロードに成功しても、attach した JIT code がクラッシュすることがあります。
`inject-run` で hook の呼び出しを加えると、この形が生じることがあります。
この形を持たない program に rewrite がこの形を持ち込む場合、`inject-run` は検査用の native program を attach せずに `BPF_PROG_TEST_RUN` で一度実行します。カーネルがこの検査に失敗した場合や、結果を判定できない場合は、該当する hook site を拒否します。ほかの site は使えるまま残ります。一つも残らない場合は、通常の失敗時の方針に従います。

`bpf-ninja:hook` の tag を持つ生成した static hook に対して、bpf-ninja は変換後の命令列を調べる通常の context の証明を行いません。
その hook の最初の引数は、元の関数のスタック下限より下に確保した context の slot から来ます。そのため capture は、通常の証明の代わりに `N generated hook(s): context check rests on the stack floor.` を表示します。
tag のない static 関数には、通常の証明と拒否の扱いがそのまま適用されます。

## func_info にない関数の原因を分ける

理由だけでは、次の二つの原因を区別できません。

- verifier が、今回のロードで到達できない関数として除去した場合です。設定で機能を無効にした場合などに起きます。
  その関数の処理は、今は実行されません。
  観測するには、その機能を有効にして program をロードし直します。
  到達できない static 関数は、どのカーネルでも除去されることがあります。
  到達できない global 関数を除去するのは、global subprogram の遅延検証を持つカーネルだけです。
  この仕組みは Linux 6.8 の [commit 2afae08c9dcb8ac648414277cec70c2fe6a34d9e](https://github.com/torvalds/linux/commit/2afae08c9dcb8ac648414277cec70c2fe6a34d9e) で入りました。古いカーネルが持つかどうかは、バックポートによります。
- 共有 BTF が、本体が別の program にある関数を記述している場合です。
  その場合は、その program を対象にしてください。

verifier が関数を除去したことを bpf-ninja が証明できる、限定された場合が一つあります。
`inject-run` は hook を作った後、生成した hook を同じロードの `func_info` と照合します。hook が `func_info` になければ、`--hooks-json` に `dead_in_this_load` と `dead_cause` を書きます。
site を dead とするのは、その site の生成 hook がすべてない場合だけです。
照合を終えられない場合は `dead_check_error` を記録し、dead の印を推測で付けることはしません。

## 複数の関数や program を指定する

- program と関数の組を一つだけ指定した要求は、その関数が使えなければ、詳しい診断を出して失敗します。同じ `--func` の名前を繰り返しても、同様に失敗します。
- 異なる複数の `--func` の名前を指定した場合や、複数の program を指定した場合、bpf-ninja は使えない対象をスキップします。
  static context の証明が拒否した対象や、その対象の observer をカーネルが拒否した対象も個別にスキップします。すでにほかの対象へ attach した observer は残します。
  対象ごとに短い理由を警告として表示します。`func_info` にない関数 (`absent_from_loaded_func_info`)、外部宣言 (`not_in_target_program`)、static context の拒否、observer のロード失敗に分けた件数を、`Skipped N target(s):` で始まる行で stderr に出します。
  ロード時に対象をスキップした場合、つまり static context の証明かカーネルが対象を拒否した場合は、`warning: PARTIAL COVERAGE: coverage=partial requested=N attached=N skipped=N` も出します。スクリプトで読める coverage の状態を示す、安定した key/value の行です。続く `capturing (...)` の行には、attach した対象だけが並びます。
  `--record` では、拒否した対象も pcapng の interface slot を残し、後の対象の site ID が変わらないようにします。その interface 名は `SKIPPED:` で始まります。
- 選んだ program の一部で BTF にない名前 (`missing_btf_func`) は、警告なしでスキップし、`Skipped N target(s):` の件数にも含めません。
  選んだどの program にもない名前はエラーになります。
- どの対象も attach できない場合、コマンドは失敗します。observer の検査を弱めたり、拒否された context を安全だと推測したりはしません。
- `--list-params --json` は、attach できる対象の配列を出します。各要素は `func`、`id`、`params` を持ちます。
  スキップした対象は、stderr の警告にだけ出ます。
- `--json` は一覧の表示だけに効きます。capture の出力はパケットデータのままです。

## --list-funcs の一覧を読む

- `--list-funcs` は、`func_info` にない関数や外部宣言も含めて、すべての BTF FUNC を一覧に出します。
- object の BTF を共有するほかの program の関数も `absent_from_loaded_func_info` になります。そのため、この理由だけでは verifier が関数を除去したとは言えません。
- 各行は完全に一致する BTF type ID で照合します。そのため、同じ名前の関数もそれぞれの availability を持ちます。
- テキストの行は短い理由を示します。
  JSON では `availability` の object が加わり、`reason`、`btf_func_present`、分かっている場合は `func_type_id`、判定できなかった場合は `detail` を持ちます。
- availability が `unknown` の場合、テキストの表示では最初の詳細を program ごとに一度出します。
- `--list-progs --list-funcs` でも、program ごとに `--list-funcs` と同じ availability の項目を出します。
