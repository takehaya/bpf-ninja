# inject-run の書き換えを検査する仕組みを知る

このページは、`inject-run` が書き換えたプログラムについて何を主張し、その主張のどの部分をどの検査が確かめるかを説明します。
検査は 3 つあります。
indirect call の `callx` を含まないすべての書き換えに対して動く `pkg/injectcheck`、`--validate-regions` のときに動く `tools/regionval`、ロード時に動く kernel の verifier です。
`tools/regionval` の判定の中核は Dafny で書かれており、健全であることが証明されています。

検査を変更する開発者と、検査の結果を読む開発者が、証明された部分、実際に動く Go のコード、証明なしで信頼する部分の境界を確かめるために使います。
利用者向けの説明は [ロード直前の検査の範囲を知る](../inject-operations.md#ロード直前の検査の範囲を知る) と [region validator で書き換えを検査する](../inject-operations.md#region-validator-で書き換えを検査する) にあります。

## 全体の構造をつかむ

主張と検査の関係を先にまとめます。
図[-@fig:inject-verification-structure] の上段は、`--validate-regions` を指定したときに、各検査が何を読むかを示します。
下段は CI で確認する 2 つの証明です。

![ロード時の 3 つの検査と、Dafny で証明する範囲](../../figures/svg/inject-verification-structure.svg){#fig:inject-verification-structure width=140mm}

1. 主張は、kernel が受け付けた書き換え後のプログラムが、前提の下で、同じ入力と状態に対して元のプログラムと同じ戻り値、パケットへの作用、map への作用を持つことです。
2. `pkg/injectcheck` は、元の命令が順序どおりに変わらず残ること、分岐が正しく付け直されていること、挿入した命令が既知の形に当てはまり、どの経路でも元の状態を壊さないことを確かめます。Go のコードで、証明はありません。
3. `tools/regionval` は、挿入した命令を window に分け、window ごとに元の動作を保つ条件を記号実行で検証します。判定は Dafny の `Checker.Validate` から Go に翻訳したコードが行い、`Soundness.Soundness` がその判定の健全性を証明しています。
4. window から実行全体への一歩は、`dafny/sim` の `SegmentPreservation` が証明しています。この証明は実行時には動かず、CI で検証します。
5. kernel の verifier は kernel 自身の規則で書き換え後のプログラムを検査します。
6. 主張はここに挙げた証明と検査に加えて、前提、検査の入力、証明の外のコードを信頼して成り立ちます。

| 検査 | 動くとき | 読むもの | 証明 | 拒否したとき |
|---|---|---|---|---|
| `pkg/injectcheck` | `callx` を含まないすべての書き換えの `BPF_PROG_LOAD` の直前 | 元の命令列、tracee から読み戻した命令列、certificate、スタック下限、plan の対象 | なし | 元のプログラムをロードします。`--fail-closed` では `EPERM` です |
| `tools/regionval` | `--validate-regions` のとき、kernel に送る書き換えだけ | capture ファイル | window の判定は `Soundness.Soundness`、実行全体は `SegmentPreservation` | `pkg/injectcheck` の拒否と同じです |
| kernel の verifier | 書き換えの `BPF_PROG_LOAD` | 書き換え後の命令列と BTF | なし | site を減らして再試行し、ロードできなければ元のプログラムをロードします |

## 何を主張するかを確かめる

主張とその前提を、コードと証明の両方から示します。

### 主張の中身を知る

`SegmentPreservation` は、元のプログラム P と書き換え後のプログラム P' について、同じ許容される入力と oracle の応答のもとで、両方の実行が終了し、同じ観測を与えることを示します。
観測は `SimModel.Observation` で、次の 4 つの組です。

- 実行の終わり方です。戻り値 `v` で終わるか、`bpf_tail_call` によって prog array と index に移ります。
- segment に局所的な memory のすべてです。パケット、metadata、context などが含まれます。segment は、プログラムが戻るか tail call するまでの 1 回の実行です。
- 実行の履歴から求めた map の最終状態です。
- 元の命令が起こした event の列で、helper の呼び出しと map の load や store を含みます。

oracle は、helper、kfunc、共有 memory が返す値を、それまでの履歴から決める関数です。
hook に attach した observer の状態は観測に含めません。

### 前提を確かめる

前提は 3 か所に分かれています。

1. 定理の仮定です。`SimPremises` が名前を付け、`SimTheorem.Hyp` がまとめます。
2. 定理の外で、`pkg/inject` の [premise.go](../../../pkg/inject/premise.go) と `denyReason` が述べる前提です。
3. 検査の入力として信頼する前提です。下の [証明なしで信頼するもの](#証明なしで信頼するものを知る) で扱います。

定理の仮定は次のとおりです。

| 名前 | 内容 |
|---|---|
| `E0Shape` | P の形が verifier の受け付ける範囲にあります。register の番号、関数内に収まる分岐、関数の境界をまたがない fall through を含みます |
| `E0`、`A1b` | 許容される P の実行は終了し、読めない stack の byte を読みません |
| `A1a` | P の stack へのアクセスは、helper の footprint と書き込みを含めて、その frame のスタック下限より上にあります |
| `A3b` | helper が読む引数の register は、検査側の表に収まります。kfunc は `r1` から `r5` までを読み、lookup は `r4` を読みません |
| `A5` | observer は自分の状態だけを変えます |
| `A8` | lookup の応答は、frame の深さと wrapper の中かどうかに依存しません |
| `S0` | P の callback は `bpf_loop` と `bpf_for_each_map_elem` だけで、ほかの callback を取る helper と `bpf_tail_call` は普通の helper 呼び出しとしては現れません |
| `Loadable` | P' は kernel の命令数の上限 1000000 に収まります |
| `Structure`、`AllValidated` | 構造の条件と、すべての window が検証されていることです。検査が確かめる条件です |

定理の外の前提は、`inject-run` が主張を述べる範囲を狭めます。

- `helperPremise` は、code の address や branch record を返す helper、perf counter を返す helper を前提の外にします。verifier が追跡する lock を取る helper や、同じプログラムの subprogram を callback として呼ぶか登録する helper も外です。`bpf_loop` と `bpf_for_each_map_elem` もここに入ります。
- `denyReason` は、lock と critical section の kernel 関数、callback を登録する関数、`bpf_throw`、iterator などを前提の外にします。callback を取る prototype の kernel 関数も外になります。
- `PremiseCalls` は、元のプログラムがこれらを呼ぶかを求め、hooks ファイルの `outside_premise` に名前を載せます。そのロードには主張が成り立ちません。
- `NotReviewed` は、確認の記録 `reviewedKfuncs` を持たない kernel 関数の呼び出しを求め、`not_reviewed` に載せます。そのロードについては主張を述べません。

どちらのフィールドも hook の配置を変えません。
自身の code の address を出力する使い方のように、命令の形から検出できない前提もあります。
定理の `S0` は `bpf_loop` と `bpf_for_each_map_elem` の callback を許しますが、`helperPremise` はこの 2 つも前提の外にします。
そのため、`inject-run` が主張を述べる範囲は、定理が扱う範囲より狭くなります。
前提の一覧は [等価性の主張とその前提を確かめる](../inject-operations.md#等価性の主張とその前提を確かめる) にあります。

## pkg/injectcheck の入力を知る

`pkg/injectcheck` の `Check` は 2 つの命令列、信頼しないヒント、信頼する入力を受け取ります。
実装は [pkg/injectcheck](../../../pkg/injectcheck/) にあり、英語と日本語の [README](../../../pkg/injectcheck/README.ja.md) が形式の詳細を示します。

```go
func Check(in, out asm.Instructions, c Certificate, premises Premises) (Counts, error)
```

| 引数 | 信頼 | 内容 |
|---|---|---|
| `in` | 検査の対象 | 元の命令列です |
| `out` | 検査の対象 | 書き換え後の命令列です。`inject-run` は tracee から読み戻したバイト列をデコードして渡します |
| `Certificate.Original` | 信頼しないヒント | 元の命令 i が `out` のどこにあるかです |
| `Certificate.Hooks`、`Certificate.Wrappers` | 信頼しないヒント | 挿入した関数の本体の範囲です |
| `Premises.Frames`、`Premises.LowestOffset` | 信頼する入力 | 関数ごとのスタック下限です |
| `Premises.Targets` | 信頼する入力 | plan から作った `SiteTarget` の列です |

命令の形だけでは、どの site がどの hook を呼ぶべきかが分かりません。
そのため、この対応は plan から作った `SiteTarget` として信頼し、入力として受け取ります。

| フィールド | 内容 |
|---|---|
| `Site` | 元の命令 index です。entry hook では -1 です |
| `When` | hook を呼ぶ結果の条件です。`hit`、`miss`、`any`、`error` のどれかです |
| `Hook` | hook の本体の開始 index です |
| `Ctx` | callee の frame における context の所在です。register、slot、callback の `{param, arg}`、引き渡しの `pass` の列のいずれかです |
| `Args` | hook が `r1` から順に受け取る役割です |
| `SitePC` | `site` 引数の即値です |
| `ArgReg` | call hook の `arg` の register です |

`inject-run` は `loadCheckInputs` でこれらを作ります。

1. 変換の前に `injectcheck.Label` で元の命令に label を付け、変換の後に `injectcheck.FromLabels` で `Original` を取り出します。label は metadata として命令とともに移動します。
2. 書き換え後の命令の関数の metadata から、hook と wrapper の範囲を求めます。
3. `inject.BuildLookupTargets` が変換後の呼び出しの対象ではなく plan の hook と site から `Targets` を作ります。
4. 試行ロードで得たスタック下限から `Frames` を作ります。

`checkLoad` は、tracee から読み戻したバイト列を `asm.AppendInstructions` でデコードし、format 7 の `Pair` にして `Validate` を呼びます。

## pkg/injectcheck が確かめることを知る

`Check` の段階を順に示し、それぞれが確かめることを説明します。
段階は [check.go](../../../pkg/injectcheck/check.go) の `checker.run` にあり、最初のエラーで終わります。

| 順 | 段階 | 確かめること |
|---:|---|---|
| 1 | `checkInputs` | 元の命令列と certificate が空ではなく、長さが一致します。どちらの命令列にも indirect jump がありません。スタック下限は [-512, 0] の範囲で、`Frames` は命令 0 から増加順に始まります。register は `r10` 以下で、map が関連付けられていません |
| 2 | `claimOwners` | `Original` が増加順で、hook と wrapper の範囲がほかと重なりません。hook の本体を `checkHook` で検査します |
| 3 | `bindTargets` | 対象を作り、呼び出し対象が置かれる位置を検査します |
| 4 | `checkInserted` | 挿入した命令が load 時の metadata を持たず、hook と wrapper に fall through で入る命令がありません |
| 5 | `findGaps` | 挿入した命令を、直後の元の命令ごとの gap にまとめます。hook が gap を分けることはありません |
| 6 | `contextPremises` | callback と引き渡しの前提を元の命令列から導き直し、スタック下限が合うことを確かめます |
| 7 | `claimContextCode` | 引き渡しの関数の先頭の store、呼び出しの前の load、callback の先頭の load と store を、前提どおりの形で gap から取ります |
| 8 | `claimPreludes` | wrapper の site にある 1 命令の prelude と、helper の site の prelude を gap の末尾から取ります。helper の site の prelude は、許される spill の形のどれかと完全に一致する必要があります |
| 9 | `liveness` | 元の CFG で register の liveness を求めます |
| 10 | `compareOriginals` | すべての元の命令が、分岐の offset を除いて変わらず残ります。分岐は元の対象の prelude か関数の先頭に着地し、直接の stack 参照はスタック下限より下にありません。CO-RE、kconfig、kfunc、ksym の metadata の同一性も変わりません |
| 11 | `checkRegions` | entry の領域と、元の命令ごとの postlude を検査します |
| 12 | `checkUsed` | plan のすべての対象が呼ばれています |

`compareOriginals` では、opcode、register、offset、即値と、分岐以外の参照を比較します。
元の命令 i が wrapper に移った場合は、wrapper の中の helper 呼び出しを元の命令と比べます。

### 挿入の形を名前で知る

検査が受け付ける挿入の形には、名前が付いています。
名前は README とコードのコメントで使い、P6 を除いて `tools/regionval` の window の種類とも対応します。

| 名前 | 形 | `pkg/injectcheck` | `tools/regionval` |
|---|---|---|---|
| P1 | entry の context spill、entry hook と dispatch の引数、`r1` の復元 | `checkEntry` | `prologue-P1` |
| P1b | 同期 callback の先頭での context の load と store | `callbackFrames`、`claimCallbackPrologues` | `prologue-P1b` |
| P1c | callee の frame にある context の初期化と、context を引き渡す関数の先頭の store と呼び出しの前の load | `prelude.withCtx`、`passFrames`、`claimPassStores`、`claimPassLoads` | `site`、`prologue-P9`、`passload-P9` |
| P2 | lookup の spill と、結果で分岐する postlude | `checkBefore`、`checkAfter` | `site` |
| P3 | update と delete の spill と postlude | `checkBefore`、`checkAfter` | `site` |
| P4 | tail call の spill と、失敗したときの postlude | `prelude.tailCallVariants`、`checkAfter` | `site-P4` |
| P5 | push、pop、peek の spill と postlude | `checkBefore`、`checkAfter` | `site` |
| P6 | `ldxw r2, [r0+off]` の後の u32 hook | `checkU32` | なし |
| P7 | hook の本体 | `checkHook` | `hook-P7` |
| P8 | lookup の helper を移した wrapper | `checkWrapperPrelude`、`checkWrapper` | `site-P8` |

`Calls` の hook は呼び出し対象として扱います。
`checkCallTarget` は、呼び出し対象が map helper と `bpf_tail_call` 以外の helper か kernel 関数の直後にあることを検証します。
さらに、callback を取る helper の直後ではないこと、前後に呼び出しがないこと、関数の先頭でもないことを検証します。
P6 は `inject-run` が使わないライブラリ API である `Transform` の形です。

### 経路ごとに挿入した命令の作用を追う

`checkAfter` は、site の postlude にあるすべての経路を記号的にたどります。
実装は [effects.go](../../../pkg/injectcheck/effects.go) にあります。
状態は、register と stack の slot が持つ値に付けた名前で表し、helper の結果、context、entry の値を区別します。

| 対象 | 検証する内容 |
|---|---|
| `r0` の保存と復元 | `checkSaveRestore` が postlude の最初で `r0` を result slot に保存し、最後に戻す形を検証します。tail call は例外で、`RET_VOID` の規約により `r0` は読めません。 |
| 分岐と呼び出しの数 | `checkStructure` が検証します。lookup は結果の分岐が 1 つで、hook の呼び出しが 1 つか 2 つです。ほかの helper は呼び出しが 1 つで、分岐は 1 つまでです。tail call と呼び出し対象の postlude は分岐を持ちません。 |
| store | result slot への保存か、lookup の値のコピーの組だけで、スタック下限より下に収まる必要があります。 |
| load | 宛先は `r0` から `r5` までで、`r0` への load は最後の復元だけです。 |
| ALU | `r1` から `r5` にだけ書き、mov、and、lsh、or、スタック下限より下を指す frame pointer の加算だけを許します。 |
| 分岐 | 前方へ向かい postlude の中で着地し、guard は `r0` と 0 の比較だけです。lookup は 64 bit の `==` か `!=`、ほかの helper は 32 bit の `s>=` です。 |
| hook の呼び出し | 経路ごとに 1 つまでで、`r1` は保存した context です。`Args` があれば、引数の register が plan の役割と一致し、最後の引数より後の register は未設定です。 |
| 経路の終わり | plan がその結果の arm に hook を置いていれば hook が呼ばれており、`r0` は helper の結果に戻っています。 |
| 探索の段数 | すべての経路を合わせて 4096 段までとし、超えると拒否します。 |

### 呼び出し規約に頼る部分を知る

検査は、元のプログラムが verifier を通る BPF であることを前提にします。
helper の後で、元のプログラムは `r1` から `r5` を書き直す前に読みません。
そのため、postlude がこれらの register を変えても、元の動作は変わりません。
u32 の site は helper の呼び出しではないので、P6 は元の CFG の liveness で `r1` と `r3` から `r5` が読まれないことを要求します。

呼び出し対象の hook の安全性は、kernel がロードを拒否することには頼りません。
hook の本体がロードしかしないこと、postlude が `r0` を戻し、`r6` から `r9` とスタック下限より上の stack を保つことに頼ります。
kernel 関数が callback を取らない、lock を取らない、1 回だけ戻るという前提は、kernel 関数を名前で照合する `pkg/inject` の deny-list が保証します。
検査は kernel 関数の BTF id しか見ず、名前を見ないので、この前提を自分では確かめられません。

## pkg/injectcheck が transform と共有するものを知る

`pkg/injectcheck` は変換から独立していますが、共有するものもあります。
`pkg/injectcheck` は `pkg/inject` を import しません。
依存関係のテストが checker と `cmd/inject-check` から `pkg/inject` への直接・間接の依存を拒否します。

共有するものは次のとおりです。

- `internal/ctxflow` の `CallbackCall` です。callback の site の前提を、元の命令列から導き直すときに使います。`pkg/inject` は同じ package の `Prove` で callback の site を見つけます。
- `SiteTarget` などの型です。型は `pkg/injectcheck` が定義し、`pkg/inject` の `BuildLookupTargets` が値を作ります。
- `Premises.Targets` の内容です。plan から作るので、plan の誤りは検査で見つかりません。
- `Premises.Frames` のスタック下限です。変換と同じ試行ロードの結果を使います。
- certificate の元になるラベルです。ただし certificate は信頼しないヒントで、`Check` がすべての対応を検証します。

共有しないものは次のとおりです。

- 分岐と参照を付け直す計算です。`Check` は元と書き換え後の両方の対象を独自に解決します。
- slot の配置です。[constants.go](../../../pkg/injectcheck/constants.go) が独自に定めます。
- liveness と、helper ごとの引数の数の表 `helperReads` です。引き渡しの前提も自身の liveness で導き直します。

## 証明書と JSON の形式を知る

`pkg/injectcheck` の入力は JSON ファイルに保存できます。
ここでは、その形式と、開発用の CLI を説明します。

`Pair` は、`format`、`original`、`transformed`、`certificate`、`premises` の 5 つのフィールドを必須とする JSON です。
現在の `FormatVersion` は 7 で、読み取り側は 2 から 7 を受け付けます。
命令は `injectcheck.Instructions` で、`opcode`、`dst`、`src`、`offset`、`constant`、`symbol`、`reference` のフィールドを持ちます。
未知のフィールドと、大文字と小文字だけが違う重複したキーは入力エラーです。

書き出し側は関連付け済みの map とロード時のメタデータを持つ命令を書き出しません。
JSON はメタデータを持たないので、JSON からメタデータの同一性を検査することは再現できません。
`cmd/inject-check` は `pkg/inject` を含めずにビルドする CLI で、`Pair` を読んで判定を出力します。

```sh
go build -o inject-check ./cmd/inject-check
./inject-check pair.json
```

`pkg/injectcheck/testdata/characterization/wrapper.json` を読むと、次の判定を出力して 0 で終わります。

```json
{"accepted":true,"kind":"","counts":{"instructions":13,"sites":1,"hooks":1},"premises":{"lowest_offset":0,"frames":[{"start":0,"lowest_offset":0},{"start":4,"lowest_offset":-496}],"targets":[{"site":10,"when":"hit","hook":5,"ctx":{"reg":6},"args":["ctx","site","key","value"],"site_pc":11}]},"reason":""}
```

エラーは 2 種類です。
`*Rejection` は、形の整った書き換えが規則に反したことを示し、CLI は 1 で終わります。
`*InputError` は、入力を直す必要があることを示し、CLI は 2 で終わります。
どちらも安定した `Kind` を持ち、`original_changed`、`edge_target`、`result_save_restore` のような値で拒否の種類が分かります。

## pkg/injectcheck を適用できない場合を知る

検査が判定を出さない入力と、そのときの `inject-run` の扱いをまとめます。

- indirect call の `callx` を含む書き換えでは、`BuildLookupTargets` が `ErrCheckerNotApplicable` を返します。既定では検査せずにロードし、`--fail-closed` では拒否し、`--validate-regions` では元のプログラムをロードします。
- indirect jump を含むプログラムは、`inject-run` が書き換えません。jump table の対象が命令列の外にあるためです。
- 関連付け済みの map を持つ命令列は拒否します。検査は map を関連付ける前の命令列に対して行います。
- 命令を読み戻せないとき、またはデコードできないときは、検査の拒否と同じに扱います。

## tools/regionval が確かめることを知る

region validator は、capture ファイルを受け取り、load ごとに検証したかどうかを出力します。
実装は [tools/regionval](../../../tools/regionval/) にあり、[README](../../../tools/regionval/README.md) が規則の一覧を示します。
regionval の package は module のほかの package を import せず、`TestIndependentOfTheRewriter` がこれを検証します。

### capture file を作る

`inject-run` は `regionCapture` で format 1 の capture ファイルを作ります。

| フィールド | 内容 | 信頼 |
|---|---|---|
| `original_insns_hex`、`transformed_insns_hex` | 元の命令列と、tracee から読み戻した書き換え後の命令列です | 検査の対象です |
| `original_func_info_hex`、`transformed_func_info_hex` | 両方の func_info です | 構造の検査で使います |
| `transformed_btf_hex` | 書き換えの BTF です。関数の名前と hook の引数の名前をここから読みます | 信頼します |
| `floors` | 書き換えが使った関数ごとのスタック下限です | 信頼します |
| `hints.certificate.original` | 元の命令の位置です | 信頼しないヒントで、`kappa` の段階が検証します |

### 命令列を window に分ける

`Analyze` は構造を検査し、書き換え後の命令列 T を window に分割します。
実装は [layout.go](../../../tools/regionval/layout.go) にあります。
どの段階で失敗しても、ロードは検証されず、`structure.failed_stage` に段階の名前が入ります。

| 段階 | 検証する内容 |
|---|---|
| `decode` | 両方の命令列を decode できます |
| `funcs` | func_info と BTF から両方の関数の境界を特定でき、元の関数が順に残ります。元に名前がない関数は、挿入した関数です |
| `floors` | スタック下限が重複せず、[-512, 0] の範囲にあります。スタック下限は 8 の倍数に切り下げて使います |
| `kappa` | 元の命令が T に順に、同じ opcode、register、offset、即値で現れます。wrapper に移った helper 呼び出しは `call W` として現れ、W は元の呼び出しをちょうど 1 つ含みます |
| `edges` | 元の分岐と関数の参照が、付け替えた先の対象に着地します |
| `windows` | 元の命令の間に挿入した命令を window に分割できます |
| `calls` | 挿入した関数への呼び出しは関数の先頭に向かい、許された場所から出ます。挿入した命令は、ちょうど 1 つの window に属します |

図[-@fig:regionval-windows]は、T を window に分割する様子と、隣り合う helper 呼び出しの間に挿入した命令をどう分けるかを示します。

![T を window に分ける様子と、隣り合う呼び出しの間の分け方](../../figures/svg/regionval-windows.svg){#fig:regionval-windows width=130mm}

window の種類は `windowKind` が決め、種類ごとに検証する条件が決まります。

| `core_kind` | window |
|---|---|
| `site` | helper または kfunc の呼び出しの前後に挿入した命令と、その呼び出しです |
| `site-P4` | `bpf_tail_call` の前後です。`r0` の条件はありません |
| `site-P8` | `call W` の前の命令と `call W` です。W の本体を 2 つ目の frame として含めます |
| `prologue-P1` | プログラムの入口の prologue です |
| `prologue-P1b` | callback の prologue です |
| `prologue-P9` | 呼び出し元から context を受け取る関数の prologue です |
| `passload-P9` | そのような関数を呼ぶ前に context を渡す命令です |
| `hook-P7` | 挿入した hook の本体です |

隣り合う 2 つの helper 呼び出しの間に挿入した命令は、前の呼び出しの postlude と次の呼び出しの prelude を兼ねます。
関数の先頭にある呼び出しの前に挿入した命令も、prologue と prelude を兼ねます。
T の中にはその境目を示す情報がないので、`splitShared` が境目 b を後ろから前へ順に試します。
b を残す条件は次のとおりです。

- 元の命令 i への分岐が、すべて b に着地します。そのような分岐がある場合は、その位置だけを試します。
- lookup の site で、hook の引数 `key` / `value` を束縛する規則 `RB`（role binding）の対象となる呼び出しが lookup の window から外れません。
- 境目で変わる 2 つの window を、Dafny の core が検証します。

3 つ以上の呼び出しが隣り合う場合は、間にある挿入した命令の並びが鎖になり、最初の並びから最後へ切り、それで切れなければ最後から最初へ切ります。
どの境目も残らなければ、段階 `windows` で失敗します。
境目の選び方は証明の外ですが、実行全体の定理は、条件を満たすどの分け方にも成り立ちます。

### window を記号的に実行する

window ごとに、2 つの core が判定を下します。
判定は Dafny の core によるもので、Go の core は規則の名前と理由を出力します。

図[-@fig:regionval-symbolic-window] は、lookup の成功時と失敗時に別々のフックを呼ぶ例です。
どちらにも検索キーを渡し、成功時だけ値を渡します。
どちらの経路でも、フックの呼び出し後に lookup の結果を `r0` に戻します。

![lookup の成功時と失敗時に渡す引数と、両経路で保つ状態](../../figures/svg/regionval-symbolic-window.svg){#fig:regionval-symbolic-window width=155mm}

Go の core は [core](../../../tools/regionval/core/) にあります。
`Explore` は、window のすべての構文上の経路を、分岐の条件が成り立つかどうかに関係なくたどります。
値は記号的な項で、項の比較は構造の一致で行います。
同じ値でも書き方が違う項は等しくないと判定するため、その場合は検証しない側に倒れます。
経路は 1024 本まで、1 本の経路は 4096 命令までです。
各経路の終わりで、[oblig.go](../../../tools/regionval/core/oblig.go) が次の条件を検証します。

| 規則 | 条件 |
|---|---|
| `C1` | store は `r10 + c` に向かって行われ、スタック下限より下にあります |
| `C2` | window の出口で `r6` から `r10` が入口の値です |
| `C3` | window の出口で、スタック下限より上の stack が入口の値です |
| `C4` | 分岐は前向きで、window の中か直後に着地します |
| `C5` | 呼び出しは hook、wrapper、window の元の helper だけで、経路ごとに hook は 1 つまでです |
| `C6` | 命令が許可された命令の一覧に含まれます |
| `site` | 元の helper 呼び出しを、どの経路でもちょうど 1 回実行します |
| `R15` | helper の呼び出しで、`r1` から `r5` が入口の値です |
| `R0` | site と wrapper の window の出口で、`r0` が helper の結果です |
| `P1` | entry の prologue は `r1` を入口の値のまま残します |
| `P1b` | callback の prologue は `r0` 以外の register に書きません |
| `P9` | 引き渡しの prologue は、`r1` から `r5` のうち 1 つをスタック下限より下に 1 回だけ保存し、register には書きません。呼び出しの前のロードはその register だけに書き、その register は元のプログラムでは callee の入口で live ではありません |
| `P7` | hook の本体は store も呼び出しも含まず、`r0` から `r5` にだけ load し、0 を返します |
| `P8` | `call W` の前の命令は `r4` だけに書き、store を含みません。W は store を含まず、`r10` を使わず、元の helper 呼び出しを 1 回だけ実行してその結果を返します |
| `RB` | lookup の site で、`key` という名前の hook の引数が helper の key で、`value` が helper の結果です |
| `HS` | hit/miss の分岐規則（hit/miss split）です。hit の hook は結果が NULL でない経路でだけ、miss の hook は NULL の経路でだけ呼ばれます |
| `model`、`limit` | 記号的な機械が扱えない経路と、経路数と段数の上限です |

Dafny の core は [dafny/src](../../../tools/regionval/dafny/src/) にあります。
`Checker.Validate` は、window のバイト列と、window の種類ごとの `Spec` を受け取り、`Validated` か理由付きの `NotValidated` を返します。
`Api.dfy` の `SiteSpec`、`TailSiteSpec`、`WrapSiteSpec`、`EntryPrologueSpec`、`CallbackPrologueSpec`、`PassPrologueSpec`、`PassLoadSpec`、`HookBodySpec` が、種類ごとの `Spec` です。

`dafny/contract` の `Validate` は `Checker.Validate` 外の条件を先に検証し、種類に合う `Spec` を選びます。
条件は、window 内の呼び出し先が hook、W、中心 helper のいずれかであることと、`site-P4` の中心が `bpf_tail_call` であることです。
`P9` の register と `S10`（callee 入口での非 live 条件）、register の書き込み規則も確認します。
Dafny の core は window ごとに 10 分岐までとし、`call W` 前の書き込みを `r4` に限ります。
Go の core だけが検証した window は検証されず、規則は `dafny` になります。

`result.go` の `merge` は 2 つの core の判定を 1 つの結果にまとめます。
window の `validated` は Dafny の core の判定で、`go_validated` は Go の core の判定、`disagree` は 2 つが違うことを示します。
ロードの `validated` は構造の検査が通り、すべての window が検証されたときだけ真です。
`xsk_def_prog` の capture では次の結果になります。

```json
{"load":"xdp-tools--xdp-tools--xsk_def_xdp_prog_5.3.o--xsk_def_prog.json","validated":true,"structure":{"kappa_ok":true,"edges_ok":true,"ok":true},"windows":[{"kind":"prologue","core_kind":"prologue-P1","func":"xsk_def_prog","start":0,"end":1,"validated":true,"reason":"","paths":1,"go_validated":true,"disagree":false},{"kind":"site","core_kind":"site","func":"xsk_def_prog","start":10,"end":29,"validated":true,"reason":"","paths":2,"go_validated":true,"disagree":false},{"kind":"hook","core_kind":"hook-P7","func":"ninja_any","start":39,"end":41,"validated":true,"reason":"","paths":1,"go_validated":true,"disagree":false}],"counts":{"windows":3,"validated":3,"not_validated":0,"disagree":0,"by_kind":{"hook":1,"prologue":1,"site":1}},"time_ms":1,"time_us":1438}
```

`r0` を戻さない書き換えを加えた `testdata/export/planted/PL-R0-a.json` では、site の window が検証されず、`rule` は `R0`、`dafny_reason` は `insn 14: r0 not restored to the helper result` になります。

### region validator を inject-run から呼ぶ

`--validate-regions` を付けると、`inject-run` は検査が受け付けた書き換えのうち、kernel に送るものだけを検証します。
site を減らす再試行での試行ロードは検証しませんが、再試行が残した書き換えの最後のロードは検証します。

1. `validateRegions` が、`os.MkdirTemp` で作った 0700 のディレクトリに capture ファイルを書き込みます。
2. 実行中のイメージの `/proc/self/exe` を、`regionval --no-async-preempt-off` とファイルのパスを引数にして実行します。`--no-async-preempt-off` は、子プロセスが `GODEBUG` のために自分自身を exec し直すのを止めます。
3. 5 秒を超えた実行、0 以外の終了、読めない出力は、検証の失敗です。出力を閉じない子孫プロセスがいても、validator が終了してから 1 秒たつと、待つのをやめます。
4. 結果の `validated` が真なら window の数を返し、偽なら失敗した段階か、最初に検証されなかった window の種類、位置、規則、理由をエラーにします。
5. `validateSubstituted` が tracee の命令列を読み直し、検査したバイト列と違えば拒否します。

拒否は checker の拒否と同じ `checkerRejection` で、hooks ファイルの `refused` の `cause` は `checker` です。

## Dafny の証明を読む

Dafny の 2 つの定理と、それらが Go のコードとどう関係するかを説明します。
証明のファイルは `dafny/src` と `dafny/sim` にあります。

### window の健全性の定理を読む

`Soundness.Soundness` は、`Checker.Validate(raw, sp)` が `Validated` を返すなら、どの入口の register、どの stack、どの oracle の値についても、十分な fuel があれば、window の実行が `ObligationsHold` を満たすことを示します。
`sp` が wrapper の site なら、実行は W の本体を 2 つ目の frame として含む `RunWrap` です。
条件は `Obligations.dfy` が述べます。

- `EventOk` は、store がスタック下限より下にあり、`r10` から 512 byte の範囲に収まること、helper の引数が入口の値であること、wrapper の helper が元の呼び出しであることを述べます。
- `FinalOk` は、helper を 1 回だけ実行すること、hook を 1 回までにすること、`r0` を helper の結果にすることを述べます。あわせて、`r6` から `r10` と宣言した以外の register、およびスタック下限より上の stack を保つことも述べます。
- `BindOk` は、`RB` と `HS` の束縛が hook の呼び出しで成り立つことを述べます。

証明は、記号の状態が具体的な状態を表すという関係 `Sim` を、1 命令ごとの `StepSim` で保ち、`ExecSound` で具体的な実行が列挙した経路のどれかをたどることを示します。
経路の条件は使わないので、すべての構文上の経路を検証したことになります。
decode できない命令に着いた実行は window の外に出たことになり、条件を満たさないので、そのような window は検証されません。

### window から実行全体への定理を読む

`SimMain.SegmentPreservation` は、次の仮定の下で P' が P と同じ観測で終わることを示します。

- すべての window が種類に合う `Spec` で検証されています。これが `SimRewrite.AllValidated` です。
- P' が P に分け方 D の挿入命令を置いたものです。これが `SimPremises.Structure` で、構造の検査の段階に対応します。
- 上の [前提](#前提を確かめる) の表の仮定が成り立ちます。

証明は P の 1 歩を P' の有限の歩みで追う関係 `SimTheorem.Corr` を、`SimInit` と `SimStep` で保ちます。
window の部分では `Soundness.Soundness` の結論を使います。

図[-@fig:regionval-segment-preservation] は、元のプログラムの命令 `i` がヘルパーを呼び出す例です。
書き換え後は、引数の退避からフックの呼び出しと結果の復元までが 1 つの window になります。
その前後の同期点で、元のプログラムとの対応関係 `Corr` が成り立ちます。

![元のヘルパー呼び出し 1 回と書き換え後の命令列の対応](../../figures/svg/regionval-segment-preservation.svg){#fig:regionval-segment-preservation width=155mm}

[`Corr` の定義](../../../tools/regionval/dafny/sim/Theorem.dfy)では、同期点で次の状態を比較します。

| 条件 | 同期点での対応 |
|---|---|
| R1、R2 | フレームの数と種類が同じで、フックやラッパーのフレームは残りません。実行中の命令位置 `i` は書き換え後の `e(i)` に、呼び出し元の待機位置 `j` は `K(D, j)` に対応します |
| R3 | 実行中のフレームで値が異なってよいのは、`r1` から `r5` のうち、後続の処理が値を使わない `er` 内のレジスタだけです。呼び出し元では `r6` から `r10` を照合します |
| R4 | 各フレームのスタック下限から `r10` の直前までのバイトが対応します |
| R5、R6 | パケットやコンテキストを含むメモリ `L` と元のイベント履歴 `h` が一致します |

`Witness.dfy` から `Witness5.dfy` は仮定をすべて満たす小さな例を作り、定理の仮定が矛盾していないことを示します。
P と P' の実行の意味は `Model.dfy` が定め、これは証明なしで信頼する仕様です。
kernel についての前提のうち、実行についての命題でないものは、`Model.dfy` の意味そのものに入っています。

### 証明と実際に動く Go のコードを対応付ける

実際に動くのは、次の Go のコードです。

| 順 | コード | 証明との関係 |
|---:|---|---|
| 1 | `layout.go` の構造の検査と window の分割 | 証明の外です。定理は分け方を仮定として受け取ります |
| 2 | `core.Check` の Go の core | 判定に使いません。誤りがあっても window を検証済みにはできません |
| 3 | `dafny/contract` の `Validate` | 証明の外です。`Checker.Validate` の外の条件と `Spec` の選択を受け持ちます |
| 4 | `dafny/regionvaldafny` | Go の値と Dafny の runtime の値を変換するだけです |
| 5 | `dafny/gen-go` の `Checker.Validate` | `dafny translate go` が `dafny/src` から生成した Go コードです。証明された Dafny の関数の翻訳です |
| 6 | `result.go` の `merge` | 証明の外です。判定を Dafny の core から取ります |

証明の対象は Dafny の関数 `Checker.Validate` です。
Go で動くのはその翻訳なので、翻訳が意味を保つこと、Dafny の Go の runtime が正しいことを信頼します。
`make dafny-check-gen` は、commit した `gen-go` が新しい翻訳と一致することを確かめますが、翻訳の正しさは確かめません。
`dafny/sim` の証明は Go に翻訳せず、実行時には動きません。

記号的な解釈器が Go の core と Dafny の core の 2 つ、具体的な解釈器が Dafny の具体の意味と `interp` の 2 つあり、test で互いを照合します。

- `dafny/xcheck` は、手で書いた window と `testdata` のすべての window で 2 つの core の判定が一致することを要求し、Dafny の具体的な意味と `interp` をランダムな入力で比べます。
- `interp` は、RFC 9669 から独立に書いた具体的な解釈器です。ランダムな window と `testdata` の window を記号的・具体的の両方で実行し、経路、register、stack、未知の値の数が一致することを要求します。
- どちらの比較も同じ命令の一覧に従うので、一覧そのものが kernel と一致することは確かめません。

CI では、`regionval` の workflow が `tools/regionval`、`go.mod`、または `go.sum` が変更されたときに、`check-trust`、`dafny-verify`、`dafny-check-gen`、Go の test、lint を実行します。
`regionval-sim` の workflow は、`dafny/` または Makefile が変更されたときに `make verify-sim` を実行します。
`check-trust` は、`assume`、許可しない attribute、`replaceable` と `abstract` の module、一覧にないファイルを拒否します。

## 証明なしで信頼するものを知る

主張が成り立つために、証明も検査もなしで正しいと仮定するものを一覧にします。
どれかが誤っていると、検証済みや受理の判定が誤ることがあります。

| 分類 | 信頼するもの |
|---|---|
| 検査の入力 | 試行ロードの verifier による stack 報告から求めたスタック下限です。capture の BTF から読む元の関数の名前です。hook の引数の名前 `key` と `value`、および `value` が指す型の大きさです。`pkg/injectcheck` の plan の対象です |
| 元のプログラム | verifier を通る BPF で、helper の後で `r1` から `r5` を書き直す前に読みません。定理の前提を満たします |
| 仕様 | `Semantics.dfy` と `Bits.dfy` の命令の意味と decoder、`Obligations.dfy` の条件、`Model.dfy` の実行の意味、`Api.dfy` の種類ごとの `Spec` です。`Spec` が種類にとって十分かは証明の外です |
| 呼び出し規約 | helper は `r0` に結果を入れ、`r1` から `r5` を未定義にし、`r6` から `r10` を保ち、スタック下限より上の stack だけに書きます。lookup は `r4` を読みません。hook と wrapper の呼び出しは呼び出し元の `r6` から `r10` と stack を保ちます |
| site の中心にある kfunc | site の中心の kfunc 呼び出しは helper 呼び出しのように振る舞い、元と同じ kernel 関数に解決されます |
| helper の引数の表 | `core/helperargs_gen.go` の表です。`tools/helpergen` が Linux 7.0.13 から生成し、`pkg/injectcheck` の `helperReads` と test で比べます |
| 証明の外のコード | wire の decoder、命令の分類、func_info と BTF の parser、window の分割と種類の決定がここに当たります。`dafny/contract`、値のコピーの形を確かめる `copyBlock`、境目が `RB` の hook 呼び出しを window 外へ出さないことを確かめる `rbKept`、`result.go` の判定のまとめ、`regionvaldafny` の変換、および `pkg/injectcheck` 全体も含みます |
| 翻訳とツール | `dafny translate go` の翻訳、`DafnyRuntimeGo` v4.11.3、Dafny 4.11.0 と同梱の Z3 4.12.1、Go の toolchain です |
| 実行環境 | 検査したバイト列が kernel の読むバイト列と同じであることです。`inject-run` は validator の実行後に読み直しますが、その後の兄弟スレッドによる書き込みと、関数の record は確かめません |
| kernel | verifier と JIT の正しさです。fast-call の pattern と隠れた引数で、verifier が両方のプログラムを同じように扱うことも含みます |

Dafny の検証は `smt.case_split=0` と `/normalizeDeclarationOrder:0` を Z3 と Boogie に渡します。
どちらも探索の仕方を変えるだけで、何を証明と認めるかは変えません。

## 性質と検査の対応を引く

主張を支える性質ごとに、どれが確かめ、いつ動き、失敗したらどうなるかを一覧にします。
`pkg/injectcheck` と region validator が拒否したロードは、元のプログラムをロードし、`--fail-closed` では `EPERM` で拒否します。

| 性質 | 確かめるもの | いつ | 失敗したとき |
|---|---|---|---|
| 予約する slot が元の stack の access より下にある | 試行ロードと `FrameFloors`、`checkStackBounds` | 変換前と変換中 | スタック下限のない関数の site はスキップします。entry にスタック下限がなければ変換を拒否します |
| 呼び出しの連鎖が kernel の stack の上限と関数数の上限に収まる | `stackLimitsBroken`、`funcCount` | 変換中 | site を外し、外せなければ変換を拒否します |
| tail call への到達の印を失わない | `introducesTailCallReachabilityLoss` と probe | 変換中 | 印を失わせる site をスキップします |
| 元の命令が順序どおりに変わらず残る | `compareOriginals`、`kappa` | ロードの直前 | 検査の拒否です |
| 元の分岐と関数の参照が正しく着地する | `checkEdge`、`edges` | ロードの直前 | 検査の拒否です |
| load 時の metadata が変わらず、挿入した命令は持たない | `compareMetadata`、`noLoadMetadata` | ロードの直前 | 検査の拒否です |
| 挿入した命令は既知の形と許可された命令だけからなる | `checkBefore`、`checkAfter`、`checkHook`、`C6` | ロードの直前 | 検査の拒否です |
| 挿入した store がスタック下限より下に収まる | `checkAfter` の store の規則、`C1` | ロードの直前 | 検査の拒否です |
| window の出口で `r6` から `r10` とスタック下限より上の stack が入口の値 | `checkAfter`、`C2`、`C3`、`Soundness.Soundness` | ロードの直前 | 検査の拒否です |
| helper の引数が入口の値で、helper を 1 回だけ実行する | prelude の形の一致、`R15`、`site` | ロードの直前 | 検査の拒否です |
| `r0` がどの経路でも helper の結果に戻る | `checkSaveRestore`、`ResultPath`、`R0` | ロードの直前 | 検査の拒否です |
| plan どおりの結果で plan どおりの hook を 1 回呼ぶ | target の照合、`HS`、`C5` | ロードの直前 | 検査の拒否です |
| hook が plan どおりの引数を受け取る | `plannedArgs`、`RB` | ロードの直前 | 検査の拒否です |
| context の初期化が前提どおりで、前提が元の命令列から導ける | `contextPremises`、`P1b`、`P9`、`S10` | ロードの直前 | 検査の拒否です |
| wrapper が元の helper を同じ引数で 1 回呼び、結果を返す | `checkWrapper`、`P8` | ロードの直前 | 検査の拒否です |
| 検査した命令列とロードする命令列が同じ | 読み戻しと読み直し | ロードの直前と validator の実行後 | 検査の拒否です。その後の変更は検出しません |
| すべての window が検証されれば実行全体で同じ観測 | `SegmentPreservation` | CI | 定理の検証が失敗すると CI が失敗します |
| 前提の外の呼び出しがない | `PremiseCalls`、`NotReviewed` | 変換後 | 拒否しません。hooks ファイルの `outside_premise` と `not_reviewed` に名前を載せます |
| kernel の規則を満たす | kernel の verifier | ロード時 | miss を先にする配置、自身のログでの試行、site を減らした再試行のどれかに進みます |

## 関連する文書を読む

- [pkg/inject がプログラムを書き換える手順](inject-pipeline-and-abi.md) は検査される書き換えを扱います。
- [pkg/syscallhook がロードを横取りする仕組み](syscallhook-supervisor.md) は検査を呼ぶ順を扱います。
- [pkg/injectcheck の README](../../../pkg/injectcheck/README.ja.md) は検査の形と JSON の形式の詳細を示します。
- [tools/regionval の README](../../../tools/regionval/README.md) は region validator の規則、許可された命令、信頼するものの一覧を英語で示します。
- [診断・検証・制約](../inject-operations.md) は検査の結果を利用者の側から扱います。
