# 注入後の命令列を独立に検査する

[English](README.md)

`pkg/injectcheck` は `pkg/inject` の変換結果を独立に検査します。
`pkg/inject` の通常のコードもこの package の target binding の型を使います。
`cmd/inject-check` は開発用のツールで、変換器に依存しないように個別にビルドします。
`inject-run` もこの package を使い、置換する `BPF_PROG_LOAD` を再開する直前に、assemble 済みの命令列を検査します。
検査する時点と保証の範囲は [ロード直前の検査の範囲を知る](../../docs/ja/inject-operations.md#ロード直前の検査の範囲を知る) で説明しています。

`Check` は元命令の比較、制御フロー辺の解決、挿入領域の導出、挿入されたすべての命令の検査を独立に行います。
変換器の再配置と liveness の判定は再利用しません。
命令の形だけでは site の意図を識別できないため、plan の site、結果、hook の対応は信頼済みの入力である `Premises.Targets` で渡します。

```go
plannedSiteTargets, err := inject.BuildLookupTargets(transformed, result.Hooks)
if err != nil {
    if errors.Is(err, inject.ErrCheckerNotApplicable) {
        // checker が対応づけられない場合の方針を caller 側で適用します。
    }
    return err
}
counts, err := injectcheck.Check(original, transformed, injectcheck.Certificate{
    Original: originalIndices,
    Hooks: hookRanges,
}, injectcheck.Premises{
    Frames: verifierFloors,
    Targets: plannedSiteTargets,
})
```

## certificate と premises を渡す

certificate は対応の情報を渡します。
`Original[i]` は元命令 i に対応する変換後の decoded index を、`Hooks` は挿入した関数の本体の半開区間を表します。
どちらも未信頼のヒントで、`Check` が内容を独立に検査します。
`LDIMM64` は、decoded instruction では 1 要素、再配置の計算では raw slot 2 個として数えます。
変換前の `Label` と変換後の `FromLabels` を使うと、保持された metadata からヒントを取り出せます。その内容も `Check` が別に検査します。

別の引数で渡す premises は呼び出し側が与える信頼済みの入力です。
`Frames` は各関数の開始位置と、信頼済みのスタック下限を渡します。
指定する場合は各要素に両方の field を持たせ、元命令 0 から始めて開始位置の昇順で元の命令列全体を覆う必要があります。
`inject-run` は、試行ロードで verifier が subprogram ごとに計上した値からこれを作り、より深い位置への直接の参照があればそちらを使います。
`Frames` が空の場合はライブラリ API の fallback として、単一の下限を表す `LowestOffset` を使います。

`Targets` は plan の用語で `{Site, When, Hook, Ctx}` を対応づけます。
それぞれ、元命令の index、`hit`、`miss`、`any`、`error` のいずれか、生成した hook の decoded 開始 index、任意で指定する callee-frame 側の context 由来を表します。
`Ctx` は次のいずれかを指します。

- R6-R9、または audit 済みの frame 内の整列した slot です。
- 同期 callback 内の site では `{param, arg}` です。`param` は callback が `callback_ctx` を受け取る register で R2 か R4 であり、`arg` は entry frame 内でのそのポインタの offset です。
- entry から context を受け渡される site では、`{start, reg, saved}` の列である `pass` です。列の先頭は site の関数で、その後に上位で context を受け渡す各関数が続きます。各要素は元命令での decoded 開始 index と、入口で context slot に保存する R1-R5 の register を持ちます。

チェッカーは prelude が指定された由来をコピーすることを検査します。その由来が意味のうえで context を保持していることまでは証明しません。
map call で `Ctx` を省略すると既存の entry-frame 経路を使います。従来の P4 の tail-call の形では helper の R1 から callee frame を直接初期化することもあります。
lookup の `any` は hit と miss の両方の経路で hook を呼ぶことを要求します。

## lookup の引数と適用外を扱う

lookup site の `Args` は、計画した hook が R1 から順に受け取るものを表します。
先頭は `ctx` で、続いて hook が持つ順に `site`、`key`、`value`、`map` が並びます。`SitePC` は `site` 引数の即値を表します。
有効なのは、lookup hook が持ちうる 5 通りの列だけです。

- `site` の有無で分かれる typed の 2 通りです。
- `value` を持たず `site` の有無で分かれる typed miss の 2 通りです。
- generic の `ctx, site, key, value, map` です。

lookup hook の各 call はこれらの役割をこの順で渡し、最後の引数より後の引数 register を設定してはいけません。`inject.BuildLookupTargets` は plan からこれらを埋めます。

wrapper ではすべての役割を厳密に束縛し、`value` は helper の R0 に束縛します。
wrapper を使わない site では `value` の束縛が緩く、helper の R0 か、site の map slot より下を指す任意の stack pointer であれば受理します。plan が作ったコピーそのものとは限りません。

wrapper を使う site には `Args` が必須です。`Args` のないほかの site には後で述べる由来の規則だけを適用します。
caller は `inject.BuildLookupTargets` を使うか、同じ情報を plan から作る必要があります。変換後の call の reference から作ってはいけません。

`BuildLookupTargets` は宛先を対応づけられない indirect `callx` に `inject.ErrCheckerNotApplicable` を返します。
この場合、`inject-run` は既定では置換後の stream を検査しないままロードし、`--fail-closed` を指定したときだけ拒否します。
`--validate-regions` を指定した場合は検証しないままロードすることになるため、checker の拒否と同じに扱います。このときは元のプログラムをロードし、`--fail-closed` も指定していればロードを拒否します。

チェッカーは値の範囲と RFP への直接のアクセスを検査しますが、命令の projection からは alias audit の正しさを確かめられません。
どちらかの stream に indirect jump の `BPF_JA|BPF_X` があれば `indirect_jump` で拒否します。その宛先は両方の stream の外にある map に入っているからです。

## 挿入の形ごとに検査する

コードのコメントにあるパターン名は次の表の挿入の形を指します。
元プログラムという語は変換の対象となるプログラムを指します。

| 名前 | 形式 | 検査する内容 |
| --- | --- | --- |
| P1 | 入口の context spill、任意の entry/dispatch hook と R1 復元 | スロット、dispatch 引数、hook 宛先、復元の一致を検査します。 |
| P1b | site を持つ同期 callback の入口での context load | plan が指名した register を通る load と、entry 下限と `arg` から導いた offset、store の完全一致を検査します。関数辺はここに入り、分岐は飛ばします。元の参照から premise を導き直します。 |
| P1c | map helper 前の callee-frame context 初期化と、context を受け渡す関数の入口での store、その関数への各 call 直前の load | 初期化では R6-R9 からの store、または audit 済み slot から R0 経由の load と store を検査します。受渡し関数では context slot への store を検査し、関数辺が入り分岐は飛ばします。`saved` 以外は各 call 直前の load を検査し、分岐はここに着地します。元命令から premise を導き直します。 |
| P2 | lookup/per-CPU lookup の spill と条件付き observer postlude | 結果分岐 1 個、経路ごとに 1 回の call（分岐先を含め最大 2 個）、plan の結果経路別宛先を検査します。R1 context、generic/dispatch の R3-R5 の由来と順序、値コピー対、全経路での 64-bit R0 復元も検査します。 |
| P3 | map update/delete の spill と observer postlude | helper 引数 spill、任意の符号付き結果分岐、plan の結果別宛先、R1 context を検査します。generic/dispatch の R3-R5 の由来と順序、1 回の call、64-bit R0 復元も検査します。 |
| P4 | tail call 前の spill と失敗時の postlude | helper 引数と宛先の保存、plan の hook、R1 context、dispatch の R4/R5 の由来、local または入口 frame での context 初期化を検査します。 |
| P5 | queue/stack の push/pop/peek の spill と observer postlude | helper ごとの spill、plan の結果別宛先、R1 context、generic/dispatch の R3-R5 の由来と順序、1 回の hook、64-bit R0 復元を検査します。 |
| P6 | `ldxw R2, [R0+offset]` の後の u32 hook | 保存・call・復元の 6 命令、u32 hook 本体、元の継続位置での R1/R3–R5 の死を検査します。 |
| P8 | helper を wrapper 関数へ移した lookup site（`Certificate.Wrappers`） | 計画どおりの ctx を R4 へ読む 1 命令の prelude、wrapper と site の 1 対 1、結果経路ごとの計画した宛先と `Args` から組み立てた本体との完全一致を検査します。hit 先と miss 先のどちらを先に置く配置も受け付けます。 |
| P7 | observer 関数 | no-op return、u32 XOR return、または許可された context/pointer 読み出しとゼロ return です。store と call を拒否します。 |

### スタックスロットと引数を検査する

スタックスロットの定義は変換器の実装から独立しています。
以下では、命令を所有する関数のスタック下限を 8 byte 単位で切り下げた値を `f` と書きます。
`f` からの相対位置で、context は `f-8`、key または tail index は `f-16`、helper の結果は `f-24`、map は `f-32` に置きます。update の value は `f-40` に置き、map の spill がなければ `f-32` に置きます。

`f-24` には update の R4 や push の R3 の flags を意図して先に置き、postlude がそれを読み出した後に R0 で上書きします。
u32 領域は R0 を `f-8` に、R2 を `f-16` に保存するので、入口の context と key のスロットに重なります。

helper hook の call では保存済みの context が R1 に入っている必要があります。
generic と dispatch の map call では、helper ごとに決まる R3-R5 の役割を、NULL の役の定数 0 も含めて検査します。dispatch の tail call では R3-R5 を検査します。

`Args` がなければ、site tag を持つすべての hook で、R2 の site id または info word を検査しません。typed hook と static non-generic hook の key と value の役割も受理の条件に含みません。
`Args` があれば lookup hook の役割と site の即値を検査します。update、delete、push、pop、peek、tail call、u32 の hook には `Args` がないので、それらの site id と info word は検査しないままです。

u32 と helper が混在する stream では、後に続く observer が元の context を受け取ることまでは確かめません。
u32 領域は後に続く helper hook が R1 を reload する slot と同じ場所に R0 を保存するからです。
挿入する store はすべて `f` より下で、512-byte frame の中に収まる必要があります。
P1c が読めるのは、premise が指名した整列 slot のうち、その関数の下限以上にあるものだけです。

### 元命令と wrapper を照合する

各元命令は順序を保って 1 回ずつ現れ、opcode、register、offset、constant、辺以外の reference が一致する必要があります。
不一致の診断は異なるフィールドの名前を示します。
分岐、BPF call、callback の宛先は、対応する元命令か、その helper prelude の先頭へ再配置されている必要があります。
元の入口への後退辺は一度だけ実行する入口の spill を飛ばします。

hook が元命令と重なるもの、挿入領域を分断するもの、hook へ fall-through するものは拒否します。
挿入命令は R6–R10 と元のスタックを保存します。map の値のコピーに使えるのは、R0 から R1 を介して予約領域へ書く load と store の対だけです。

wrapper は callee の中に置いた元の helper call として受理します。
prelude が書くのは R4 だけです。lookup は R4 を読まず、helper の後では R4 を読めません。
wrapper の本体は許容するテンプレートとの照合では検査しません。site の target から組み立てた 1 つの本体と完全に一致するかを検査します。

本体は R4 と R2 を自分の R6 と R7 へコピーし、map を受け取る hook が計画されている場合は R1 も R9 へコピーします。
続いて元の引数のまま元の helper を実行し、R0 を R8 へコピーします。
結果経路ごとに、計画した hook を計画した `Args` と site の即値で呼びます。計画にない経路では何も呼びません。最後に R8 を R0 に戻して返ります。

R10 を使わないので caller の stack は変わらず、caller の R6-R9 も BPF の呼び出し規約によって保たれます。
元命令が元の位置を離れるのは、この場合だけです。このとき `Original[i]` は wrapper への call を指し、チェッカーは wrapper 内の helper と元命令 i を比べます。
`Certificate.Wrappers` も `Hooks` と同じくヒントです。どの site からも呼ばれない wrapper と、2 つの site から呼ばれる wrapper は拒否します。

## 呼び出し規約と保証の範囲を知る

helper の後の処理を検査するときは、元の BPF が verifier-valid であることを前提とします。
つまり実行可能な経路では R1–R5 を再定義する前に読むことはありません。
tail call が失敗したときは、`RET_VOID` の規約により R0 も読めません。

挿入命令は通常の helper の R0 をすべての経路で 64-bit のまま復元し、元命令が読める値と分岐の条件を保存します。
そのため、読めない scratch register を変えても、元の実行不能な経路が実行可能になることはありません。
構文上の liveness は実行不能な経路も含むので、helper の後の拒否の条件には使いません。
tail call が成功したときは、保存された helper の引数によって、postlude より前に制御が移ります。

u32 load の後では caller-saved register を読めるので、元の CFG の固定点解析で R1/R3–R5 が死んでいることを要求します。
解析では、既知の helper は引数の数を、元の BPF の callee は live-in の register を使います。未知の helper、kfunc、可変引数の helper は R1–R5 をすべて読むものとして扱います。
この解析は保守的なので、安全な u32 site を拒否することがあります。
helper の後の経路の検査は最大 4096 ステップまでで、超えると拒否します。

### callback の context を検証する

入口の context spill が初期化するのは入口 frame だけです。入口 frame の範囲は function-reference の subprogram/callback の宛先で区切ります。
callee-frame の site では helper prelude の中で context slot を初期化する必要があります。コピー元は信頼済みの target premise が指名した register または slot です。

callback の site では、その関数の先頭が `ldx r0, [param + entry_floor - 8 - arg]; stx [floor - 8], r0` である必要があります。関数の参照は load に、分岐は store の次に着地する必要があります。
この関数について、チェッカーは元の命令列から premise を導き直します。

チェッカーは、site に関数の先頭から call を経ずに到達できること、direct call がないこと、すべての参照に命令 0 から到達できることを確かめます。
さらに、参照が R2 に load され、次の call が同じ `bpf_loop` または `bpf_for_each_map_elem` であることを確かめます。
R3 が直線のコードで `arg` として作られ、その間に atomic や legacy packet load を含めて R3 を書く命令がなく、分岐も入ってこないことも確かめます。

callback では、site と関数の先頭は同じフレーム下限を持つ必要があります。
フレーム下限が entry の途中や callback の先頭より後で始まってはいけません。`arg` が entry の下限より下にあってもいけません。
entry の site は context の由来を指定できません。program に u32 region があってもいけません。u32 region は R0 を context slot に保存するからです。

関数が static であることと、entry の slot が context を保持していることは、変換側の証明とスタック下限に依存します。
スタック下限は callback が `callback_ctx` を通して entry frame に書く範囲も含んでいる必要があります。
参照辺を持たない例外 callback は、この frame の識別の前提に含みません。

### 受け渡し関数の context を検証する

`pass` の premise を持つ site の prelude は context を初期化しません。列の各関数の先頭は `stx [floor - 8], reg` である必要があります。
`saved` でない関数では、元の各 call の直前が `ldx reg, [caller_floor - 8]` である必要があります。caller は entry か、`pass` の列にある別の関数です。
チェッカーは premise を導き直し、site に先頭の関数の開始から到達できること、各関数が直接 call され callback として参照されないこと、どの経路も `reg` を書く前に読まないことを確かめます。

最後の判定には transformer の解析を使わず、チェッカー自身の liveness を使います。
この liveness では、helper は引数の register を、未知の helper と kfunc は R1-R5 を読むとみなします。
legacy packet load はすべての register を、subprogram call は callee が読むものを読むとみなします。

`saved` の関数の register はその関数自身の context 引数です。これは `Reg` や `Slot` と同じく、変換側の証明に依存します。
site、call、その caller は同じフレーム下限を持つ必要があります。フレーム下限がそうした関数の先頭より後で始まってはいけません。entry が context を渡すときは、entry の途中で始まってもいけません。program に u32 region があってもいけません。

### metadata と call target の範囲を定める

受理が対象とするのは比較 projection で、decoded instruction のフィールド、reference、解決した辺、検査済みの挿入規則から成ります。
メモリ上の元命令とその対応先では、CO-RE、kconfig、kfunc、ksym の metadata の pointer identity も一致している必要があります。これらの metadata は hook を含む挿入領域には置けません。

これは同一性の検査で、relocation の意味は検査しません。共有する metadata object が検査中やロード中に変更されないことを前提とします。
固定したバージョンの cilium/ebpf にはこれらの public iterator がないので、private な metadata key を読みます。この読み方は種類ごとの ELF fixture で検査しています。

nil の metadata key はロード時の意味を持たないので、checker と命令の encoder の両方で無視します。想定外の metadata layout は型付きの `MetadataUnsupported` の拒否として返します。
関連付け済みの map は、両方の命令列が同じ関連付けを持っていても拒否します。
検査は map を関連付ける前に、両方の命令列で共有する、変化しない外部の symbol/FD 対応表のもとで行います。
数値の FD はその名前空間での識別子です。プロセスをまたいで実際の map を受け渡す形式にはなりません。

call target は、`Args` が call hook の引数列である target です。
受理するのは、map helper、tail call、callback 系の helper のいずれでもない helper の直後か、kernel function の呼び出しの直後だけです。
callback を実行または登録する helper の id は 164、170、180、181、209 です。

call hook の引数列は `ctx, site, ret` か `ctx, site, arg, ret` です。`ret` は callee の R0 です。
`arg` は、target の `arg_reg` が示す R1 から R5 のいずれかの引数 register で、call の前に key slot へ保存した値を渡します。
`arg_reg` は引数列が `arg` を含むときにだけ指定し、helper の場合はその helper が読む register でなければなりません。

kernel function が callback を取らないこと、lock を取らないこと、一度だけ戻ることは、transformer の deny-list が保証します。checker は BTF id を見ますが、kernel function の名前は見ないからです。
受理した call hook の安全性は、kernel がロードを拒否することには依存しません。hook の本体の検査と postlude の検査に依存します。
本体の検査は P7 で、本体がロードだけを行うことを確かめます。postlude の検査は R0 を戻し、R6-R9 と下限より上の stack を保つことを確かめます。

受理は元プログラムと変換後のプログラムが BPF として valid であること、呼び出し規約、信頼済みの関数ごとのスタック下限、plan から作った信頼済みの Targets を前提とします。
kernel の受理、BTF/CO-RE の意味、JIT の正しさ、observer noninterference、明記した検査以外の観測引数、並行実行、時刻、乱数は証明しません。
検査では BPF のロード、attach、pin を行いません。

## JSON の形式とエラーの分類を知る

```sh
go build -o inject-check ./cmd/inject-check
./inject-check pair.json
```

writer と reader はタグ付きの `injectcheck.Pair` 型を共有し、reader は format 2 から 7 を受理します。

- format 3 は format 2 の decoded `asm.OpCode` の表現を保ったまま、任意で指定する callee context の由来として target のフィールド `ctx` を加えます。
- format 4 は `premises.frames` に関数ごとの下限を加えます。
- format 5 は `ctx` に `param` と `arg` を加えます。
- format 6 は `certificate.wrappers` と、target のフィールド `args`、`site_pc` を加えます。
- format 7 は `ctx` に `pass` を加えます。

命令の `opcode` は、`go.mod` が指定する cilium/ebpf v0.22.0 の `asm.OpCode` の値です。kernel の opcode byte とは 1 対 1 に対応しません。

必須のトップレベルのキーは `format`、`original`、`transformed`、`certificate`、`premises` で、大文字と小文字を区別します。
`certificate.original`、`premises.lowest_offset`、`premises.targets` も必須です。format 4 では、`start` と `lowest_offset` の両方を持つ要素からなり、0 から始まる `premises.frames` も指定できます。
`certificate.hooks` と `certificate.wrappers` は空でも省略してもかまいません。`premises.targets` を空にできるのは挿入した call がない場合だけです。

Span のフィールドは `start` と `end` です。target のフィールドは `site`、`when`、`hook` と、任意の `ctx`、`args`、`site_pc` です。
`ctx` には、6 から 9 の `reg`、整列した負の frame offset である `slot`、`{start, reg, saved}` の列である `pass` のいずれかを入れます。
2 か 4 の `param` と entry frame 内の負の offset である `arg` の組も入れられます。

命令のフィールドは `opcode`、`dst`、`src`、`offset`、`constant`、`symbol`、`reference` です。
`PseudoMapValue` の offset は `constant` の上位 32-bit に、pseudo kind は `src` に保持します。

未知のフィールドと、規定と異なる大文字小文字の表記は入力エラーになります。
重複したキーは、大文字小文字だけが違うものも含めて、任意の証拠 object を含むすべての階層で拒否します。
トップレベルの任意のキー `request`、`result`、`reason` は明示的に許可しますが、判定には使いません。

### 直列化の制約とエラー分類を知る

`Pair` の命令には `injectcheck.Instructions` を使います。`asm.Instructions` をそのまま直列化すると metadata が気づかないうちに失われるので使いません。
専用の encoder は関連付け済みの map と、上で挙げた 4 種類の load-time metadata を拒否します。
projection を明示的に保存する producer は、先にメモリ上の metadata identity を検査し、JSON の再検査が projection だけを対象とすることを記録する必要があります。
local census harness はこの方式を使うので、その JSON からは metadata identity の検査を再現できません。

CLI は `accepted`、`kind`、`counts`、`premises`、`reason` を出力します。
`counts.sites` は検査した site の数で、拒否したときは途中までの値になります。
判定に使った premises も Targets を含めて出力します。
API のエラーは `errors.As` で次の表のように区別できます。どちらの型も安定した `Kind` と診断用の `Detail` を持ちます。

| 結果 | 型 | CLI 終了コード | 例 |
| --- | --- | --- | --- |
| 受理 | nil | 0 | 検査規則をすべて満たす |
| 入力エラー | `*InputError` | 2 | JSON 不正、必須フィールドの欠落・null、元命令列や対応表の空値・長さ・順序不正、hook 範囲の不正・重なり、target plan の欠落・不正・重複。計画外の call target（callback や受渡し関数の先頭、call の前後、callback helper、未読 register）。[-512,0] 外の下限、不正な register・CFG、未対応 format |
| 変換の拒否 | `*Rejection` | 1 | 命令・reference・辺の変更、計画外の call または計画済み call の欠落、挿入 store・分岐・register effect・hook の違反、metadata の変更、関連付け済み map |

decode、file、usage のエラーは stderr に出します。validation が見つけた構造上の入力エラーには JSON の verdict も返します。
元命令列の空値、対応表の空値、長さの不一致、下限の不正には、それぞれ別の kind があります。

## テストと local corpus で確かめる

通常のテストは `go test ./pkg/injectcheck ./pkg/inject ./cmd/inject-check` で実行します。
`TestPairCorpus` は CLI をビルドし、コミット済みの format 2 の命令対について、期待値 `{accepted, kind}`、API、CLI の verdict 全体を比べます。
対象は受理される 7 つの設定と 11 の変異です。コミット済みのテストで CLI と API の一致を示せるのは、この範囲だけです。

`TestTranslationValidationSubprogramContextPairCorpus` は、受理される register と slot の premise を現行の `injectcheck.FormatVersion` の format で round-trip します。別の register、別の slot、対応する初期化の欠落は拒否します。
`TestTranslationValidationEquivalence` は、検査した site の数と certificate の hook の名前を計画と照合します。site を持たない entry hook も対象に含め、site がある fixture とゼロの fixture を分けて記録します。
依存のテストは checker と CLI から `pkg/inject` への直接または間接の依存を拒否します。

privileged な `TestBpf*` の fixture はロードと `BPF_PROG_TEST_RUN` だけを使います。これらは `scripts/test/privileged.py` に登録しています。
適切なテスト VM で、root として `go test ./pkg/injectcheck -run '^TestBpf' -v` を実行します。
これらは map identity と、lookup、delete、tail call の postlude が前提とする verifier の挙動を検査します。

local だけで動かす census には `BPF_NINJA_VALIDATE_OBJECTS`、`BPF_NINJA_VALIDATE_CENSUS`、`BPF_NINJA_VALIDATE_OUTPUT` を指定します。
census の結果の `<object>--<program>/plain/load.json` には外部の stack-audit ツールが出す `Bound` が必要です。このリポジトリはその audit を生成しません。

下限のファイルがない program は、4 つの形式すべてを `INPUT_REFUSED` として記録し、受理の数に含めません。
raw 形式の数と plan は独立に計算します。typed 形式の変換が拒否されて raw を実行しなかった場合は、`RAW_NOT_RUN` と明記します。
4 つの形式は同じ program の繰り返しなので、独立な標本ではありません。
