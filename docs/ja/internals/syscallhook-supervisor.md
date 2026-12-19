# pkg/syscallhook がロードを横取りする仕組みを追う

このページは、`inject-run` の supervisor が loader の `BPF_PROG_LOAD` を止め、書き換えたプログラムを loader の代わりにロードするまでを、段階ごとに説明します。
`pkg/syscallhook` を変更する開発者が各段階のコードの場所と、失敗したときにどの経路へ進むかを調べるために使います。
利用者向けの操作は [inject-run でロード時に hook を追加する](../inject-run-guide.md) に、診断と失敗時の動作は [診断・検証・制約](../inject-operations.md) にあります。
命令列の書き換えそのものは [pkg/inject がプログラムを書き換える手順](inject-pipeline-and-abi.md) で、書き換えの検査は [書き換えの検査の構造](injection-verification.md) で説明します。

## 全体の流れをつかむ

1 回の `BPF_PROG_LOAD` で supervisor が行うことを順に示します。
図[-@fig:inject-load-sequence] は `--validate-regions` を指定し、書き換え後のプログラムが最初の試行でロードできた例です。
番号は下の表に対応します。
手順 9 は[カーネルがロードを拒否した場合](#拒否されたロードをやり直す)にだけ実行します。

![ロードを止めてから書き換えたプログラムのファイル記述子を返すまで](../../figures/svg/inject-load-sequence.svg){#fig:inject-load-sequence width=150mm}

| 順 | 処理 | 関数 |
|---:|---|---|
| 1 | 止まった thread の attr を読み、ルールを選び、元の syscall を飛ばします | `entry`、`progLoadEntry`、`beginRemote` |
| 2 | 元のプログラムを試行ロードし、関数ごとのスタック下限を求めます。`--lookups-json` の一覧もここで作ります | `stackAudit`、`preloadDepths`、`discover` |
| 3 | untrusted になる hook の形を決めます | `chooseHookForm` |
| 4 | 命令列と metadata を読み、`pkg/inject` で書き換えます | `transform`、`rewriteLoad` |
| 5 | 書き換えの BTF を tracee の中でロードします | `loadRewriteBTF` |
| 6 | 置き換える buffer を tracee に書き、命令列を読み戻して `pkg/injectcheck` で検査します | `substituteLoad`、`checkSubstituted`、`checkLoad` |
| 7 | `--validate-regions` のとき、region validator を実行し、命令列を読み直します | `validateSubstituted`、`validateRegions` |
| 8 | 置き換えた attr で `BPF_PROG_LOAD` を発行します | `load` |
| 9 | 拒否されたときは、miss を先にする配置、自身の log での試行、site を減らした再試行のどれかに進みます | `rewriteMatched`、`afterFailedRewrite`、`retryLoad` |
| 10 | 成功したロードを capture に知らせ、確認を待ちます | `reportInjection`、`announceInjections` |
| 11 | hooks ファイルを書き直し、loader の thread を戻り値とともに再開します | `hooksWriter.add`、`remote.finish` |

実装は [run_linux_amd64.go](../../../pkg/syscallhook/run_linux_amd64.go) を中心に、次のファイルに分かれています。

| ファイル | 内容 |
|---|---|
| [runloop_linux_amd64.go](../../../pkg/syscallhook/runloop_linux_amd64.go) | wait の loop と、停止の種類ごとの処理です |
| [remote_linux_amd64.go](../../../pkg/syscallhook/remote_linux_amd64.go) | tracee の中で syscall を発行する仕組みです |
| [check_linux_amd64.go](../../../pkg/syscallhook/check_linux_amd64.go) | `pkg/injectcheck` の入力の組み立てと検査です |
| [regionval_linux_amd64.go](../../../pkg/syscallhook/regionval_linux_amd64.go) | region validator の capture ファイルと実行です |
| [degrade.go](../../../pkg/syscallhook/degrade.go) | site を減らす再試行の探索です |
| [form_linux_amd64.go](../../../pkg/syscallhook/form_linux_amd64.go)、[tailcall_guard_linux_amd64.go](../../../pkg/syscallhook/tailcall_guard_linux_amd64.go) | `arg:untrusted` の probe と、tail call の probe です |
| [config.go](../../../pkg/syscallhook/config.go)、[sites.go](../../../pkg/syscallhook/sites.go)、[map_types.go](../../../pkg/syscallhook/map_types.go) | ルールの解析、`sites` の選択、`map_btf` の型の補完です |
| [attr.go](../../../pkg/syscallhook/attr.go) | `bpf_attr` の offset と大きさの検査です |

## target を ptrace の下で起動する

`Run` は target を起動し、最初の停止で `PTRACE_SEIZE` に移ります。

`run` は、ptrace の操作をすべて 1 つの OS thread で行うために `runtime.LockOSThread` を呼びます。
target は `exec.Command` で `SysProcAttr.Ptrace` を付けて起動するので、`PTRACE_TRACEME` で exec の直後に止まります。
`seize` は、group stop を扱えるように、target を `PTRACE_SEIZE` に移します。

1. `PTRACE_DETACH` に `SIGSTOP` を付けて切り離し、group stop で止まるのを待ちます。
2. `PTRACE_SEIZE` で付け直し、`SIGCONT` を送ります。
3. `SIGCONT` の signal 配送の停止まで target を進め、その signal を渡さずに再開します。途中で届いたほかの signal は後で送り直します。

付ける option は `PTRACE_O_TRACESYSGOOD`、`PTRACE_O_TRACECLONE`、`PTRACE_O_TRACEEXEC`、`PTRACE_O_EXITKILL` です。
supervisor が死ぬと、`PTRACE_O_EXITKILL` によって kernel が target を kill します。
target と追跡する子プロセスは、`procSet` が pidfd として保持します。
中断時はこの pidfd で `SIGKILL` を送るので、pid が再利用された別のプロセスではなく確実に同じプロセスを kill できます。

`tracing.loop` は、どの子プロセスに対しても `wait4` で停止を受け取り、`onStop` が停止の種類で処理を分けます。
clone、fork、vfork、exec、seccomp の event と、syscall の停止を扱います。
group stop は停止を保つ `PTRACE_LISTEN` で再開し、syscall の入口と出口は `PTRACE_GET_SYSCALL_INFO` で見分けます。
wait の loop はどの子プロセスの status も受け取ってしまうので、自身が wait するほかの子プロセスを持つプロセスから `Run` を呼んではいけません。

## seccomp filter で `bpf()` だけを止める

既定では、target は `bpf(2)` のロードだけで止まります。
ここでは、この方法と、すべての syscall で止める方法の違いを説明します。
利用者から見た違いは [syscall での止め方を選ぶ](../inject-operations.md#syscall-での止め方を選ぶ) にあります。

最初は target のすべての syscall の入口と出口で止まります。
target の最初の syscall の出口で、`installFilter` が target の中で `seccomp(2)` を発行し、`bpfStopFilter` を入れます。
`execve`、`execveat`、`rt_sigreturn` は、`SYSCALL` 命令の直後に戻らないので、最初の syscall に数えません。
filter は次の条件の呼び出しだけを `SECCOMP_RET_TRACE` で止め、ほかを通します。

- arch が `AUDIT_ARCH_X86_64` です。
- syscall の番号が `SYS_bpf` です。
- command の下位 32 bit から `BPF_COMMON_ATTRS` の bit を除いた値が、`BPF_PROG_LOAD` か `BPF_BTF_LOAD` です。

止める呼び出しの action の data は `0x4250` です。
`seccompStop` は、data がこの値でない停止を target 自身の filter のものとして扱い、kernel と同じように `ENOSYS` で失敗させます。
filter を入れると、`PTRACE_O_TRACESECCOMP`、`PTRACE_O_TRACEFORK`、`PTRACE_O_TRACEVFORK` を加えます。
filter は子プロセスに引き継がれるので、子プロセスも追跡します。
子プロセスの `bpf(2)` は書き換えずに通します。target が先に終了したときは、残りの子プロセスの終了を待ちます。

`filterUnusable` は次のいずれかに当たるとき filter を使わず、すべての syscall で止め続けます。

- `/proc/PID/status` の `Seccomp` を読めない、または値が 0 でないとき
- target がネイティブの x86-64 プロセスでないとき
- 最初の syscall の時点で、target の thread が 1 つでないとき

`seccomp(2)` が失敗したときもすべての syscall で止める方式のままにします。
`--stop-every-syscall` を付けたときは filter を入れません。
filter があるとき、`resume` は `PtraceCont` で再開し、出口の停止が要る `bpf(2)` だけを `PtraceSyscall` で再開します。
出口の停止が要るのは、`BPF_BTF_LOAD` と、ルールに一致したが書き換えずに通すロードです。
後者は出口で kernel の結果を `refused` に記録します。

## tracee の中で syscall を発行する

supervisor は止まった thread の中から自分の syscall を発行します。
この仕組みが `remote` です。
試行ロード、BTF のロード、map の情報の照会、置き換えたロードは、すべてこの仕組みで tracee の中から発行します。
fd の番号は tracee の中でしか意味を持たず、ロードは target の権限と制限の下で行う必要があるためです。

- `beginRemote` は、停止した位置の 2 byte 前が x86-64 の `SYSCALL` 命令であることを確かめ、catch できる signal をすべて block します。入口の停止では `orig_rax` を -1 にして元の syscall を飛ばし、出口の停止まで進めます。
- `call` は、保存した register の `rip` を 2 戻し、syscall の番号と引数を入れて、入口と出口の停止まで進めます。実行可能な memory と target の stack には書き込みません。
- `alloc` は、最初の呼び出しで tracee の中に 64 MiB の匿名 memory を `mmap` し、buffer をそこに書きます。
- `bpf` と `info` はその memory に attr を置いて `bpf(2)` を発行します。`info` は `BPF_OBJ_GET_INFO_BY_FD` です。
- `finish` は、memory を `munmap` し、戻り値を `rax` に入れて register を復元し、元の signal mask も戻します。

ptrace の操作が途中で失敗すると、`remote.broken` に記録し、以後の呼び出しをすべて失敗させます。
register と memory が不確かなまま target を再開しないように、supervisor はこのエラーで target を kill して終わります。

## 1 回の BPF_PROG_LOAD を処理する

ルールに一致したロードを、図[-@fig:inject-load-sequence]の順に追います。

### attr を読み rule を選ぶ

`entry` は、command が `BPF_PROG_LOAD` か `BPF_BTF_LOAD` の呼び出しだけを扱います。
attr は 4096 byte までです。
これを超える呼び出しと attr を読めない呼び出しは書き換えずに通し、`--fail-closed` では `EPERM` を返します。
`progLoadEntry` は次の順に処理します。

1. `loadNames` が、attr のプログラム名と、覚えている BTF から entry 関数の名前を読みます。
2. `selectRule` がルールを選びます。2 つのルールが一致すると、`selector` の理由で書き換えません。
3. `loadAttrError` が、`parseProgAttr` で attr を検査します。対象外の attr であっても、ルールが一致していれば元のまま通すか、`--fail-closed` で `EPERM` を返します。
4. `beginRemote` で元の syscall を飛ばし、以後の処理はすべて tracee の中から行います。

`parseProgAttr` は、BTF と func_info を持たないロードや record の大きさが 8 と 16 byte でないロードを書き換えません。
未知の拡張を持つロードと、fd_array の index で map を参照する命令を持つロードも書き換えません。
`checkProgExtensions` は、kernel 側の CO-RE の record、token、元の命令列に対する署名など、命令の offset を含む拡張の field を拒否します。
`fd_array` は変えずに通します。書き換えは map も kfunc の呼び出しも加えないので、fd_array 内の index の意味は変わりません。

一致するルールがなく、`--lookups-json` も指定していないロードは、何もせずに通します。

### 試行ロードでスタック下限を求める

`preloadDepths` は、元のプログラムをそのまま試行ロードし、関数ごとの stack の深さを読みます。

1. `offloadAudit` は、device に offload するロードを除きます。offload するプログラムでは、host の verifier が stack の深さを報告しないためです。
2. `programBTF` と `extractRaw` が命令列、func_info、line_info、map の情報を tracee から読みます。
3. indirect jump の `BPF_JA|BPF_X` があれば、試行ロードをせずに終わります。成功したロードは命令の表を恒久的に bind し、元のロードが失敗するようになるためです。
4. attr を複製し、log を `BPF_LOG_STATS` の 64 KiB の buffer に向けて `BPF_PROG_LOAD` を発行します。
5. `ParseStackDepths` が log の深さを読み、`loadedFunctions` が読み込まれた関数の順を func_info の照会で求めます。
6. `FrameFloorsRaw` が関数ごとのスタック下限を求め、試行で得た fd を閉じます。

`trialLoadError` は、試行が失敗した理由を 2 つに分けます。
verifier がプログラムを拒否した場合は `errTrialVerifier` です。`ENOSPC` や `EBUSY` のようにプログラムについて何も示さない errno の場合は `errAuditUnavailable` です。
`--lookups-json` を指定したときは、この後で `discover` がプログラムの呼び出しを一覧にして `OnDiscover` に渡します。

### hook の形を決める

`chooseHookForm` は、untrusted になる hook を global にするか static にするかを決めます。
rule が `static_untrusted` を指定すれば static にします。
指定しなければ、`probeGlobalUntrusted` が supervisor のプロセスから小さなプログラムをロードし、global 関数の `arg:untrusted` を kernel が受け付けるかを確かめます。
probe は 1 回の実行で 1 回だけ動き、結果を以後のロードで使います。

| 結果 | 形 | `hook_form.reason` |
|---|---|---|
| probe が通った | global | `probe_arg_untrusted_supported` |
| verifier の log が tag を拒否した | static | `probe_arg_untrusted_unsupported` |
| ほかの理由で失敗した | global | `probe_inconclusive` |
| rule の指定 | static | `config_static_untrusted_true` |

### 書き換える

`transform` は変換の入力を tracee から読み直してから `rewriteLoad` を呼びます。

#### tracee から入力を読み直す

1. `programBTF` が BTF を読みます。覚えている BTF の ID が live の fd の ID と一致すればそれを使い、そうでなければ kernel から ID で読みます。
2. `readEntryName` で entry 関数の名前を読み直し、ルールがまだ一致することを確かめます。
3. `extractRaw` が命令列、func_info、line_info を読み、map ごとに tracee の中で `BPF_OBJ_GET_INFO_BY_FD` を発行し、map の BTF を kernel から ID で開きます。kernel は inner map の template の flag を報告しないので、inner map はすべて `BPF_F_RDONLY_PROG` として扱います。
4. `programModules` が、kfunc の呼び出しの fd_array から module の BTF を開きます。

#### rewriteLoad で命令列を書き換える

`rewriteLoad` は、panic をエラーに変える `guard` の中で次を行います。

1. `listing` で map の呼び出しと call site を一覧にし、label と fingerprint を求めます。ルールの `sites` はこの一覧で `Drop` を作ります。一覧の fingerprint が `sites` の項目をコピーした元の fingerprint と異なるロードには hook を付けません。
2. `supplyMapTypes` が、`map_btf` の ELF から BTF のない map の型を補います。変えるのは hook の metadata だけで、live の map は変えません。既に BTF を持つ live の map や、type、サイズ、flag が ELF と異なる map を拒否します。`CheckSuppliedMapTypes` を通して、data でない型と特殊な field を含む型も拒否します。
3. ルールから `LookupRequestRaw` を作り、スタック下限、hook の形、`MissFirst` を入れます。
4. `injectcheck.Label` で元の命令に label を付けます。
5. `TransformLookupRawGuarded` で書き換えます。tail call の probe もここから呼びます。
6. `PremiseCalls` と `NotReviewed` で、等価性の前提の外にある呼び出しを記録します。
7. `loadCheckInputs` で、`pkg/injectcheck` の certificate と premises を組み立てます。
8. 命令列を wire 形式に marshal します。

`loadCheckPolicy` は、checker を適用できない書き換えの扱いを決めます。
`callx` を含む書き換えは既定では検査せずにロードし、`--fail-closed` では拒否します。
`--validate-regions` では検証できないので、checker の拒否と同様に扱います。

### 置き換えた命令列を検査してロードする

`load` は、書き換えを loader の代わりにロードします。

1. `loadRewriteBTF` が、書き換えの BTF を tracee の中で `BPF_BTF_LOAD` します。supervisor が持つ fd は `prog_btf_fd` に使えないためです。
2. `substituteLoad` が、命令列、func_info、line_info を scratch の memory に書き、それを指す attr の複製を作ります。
3. `checkSubstituted` が、attr の `insns` と `insn_cnt` が示す範囲を tracee から読み戻し、`checkLoad` で decode して `pkg/injectcheck` で検査します。
4. `--validate-regions` のときは、`validateSubstituted` が region validator を実行し、終わった後で命令列をもう一度読みます。読んだ byte が変わっていれば拒否します。
5. 置き換えた attr で `BPF_PROG_LOAD` を発行します。loader の command と、Linux 7.3 の loader が `BPF_COMMON_ATTRS` の bit を付けて 4 番目と 5 番目の引数で渡す共通の attr はそのまま保ちます。
6. `copyOutputFields` が、kernel が書いた `log_true_size` を loader の attr にコピーします。
7. 書き換えの BTF の fd を閉じます。

検査は、kernel が buffer をコピーする直前の byte を見ます。
ただし、検査の後で兄弟の thread が buffer を書き換えることは防げません。
region validator の実行については [region validator を inject-run から呼ぶ](injection-verification.md#region-validator-を-inject-run-から呼ぶ) で説明します。

### 拒否されたロードをやり直す

kernel が書き換えを拒否すると、`rewriteRefusal` がまず理由を調べます。
miss を先にする配置で結果が変わる書き換えなら、`hitJumpLimit` が自身の log でもう一度ロードし、log に `jumps is too complex` があるかを確かめます。
この上限に当たったときは、`rewriteMatched` が `MissFirst` を付けて書き換え直し、[全体の流れをつかむ](#全体の流れをつかむ) の表の手順 4 からやり直します。

それでも拒否されたときは、`failedLoad` が次に進む先を決めます。

| 状況 | 次の段階 |
|---|---|
| loader が verifier log を求め、`ENOSPC` で拒否された | `stepLogTrial` です。自身の log で 1 回試します。通れば loader の log buffer が小さすぎると判断して元のプログラムをロードし、拒否されればその理由で再試行します |
| kernel が拒否した | `stepRetry` です。`retryLoad` が site を減らして探します |
| 検査が拒否した、変換が失敗した、stack の監査ができない | 元のプログラムをロードします。`--fail-closed` では `EPERM` で拒否し、`map` で site を明示したルールで kernel が stack の監査を出せないときも拒否します |

`retryLoad` は `degrade` で、ロードできる小さい書き換えを試行ロードで探します。
候補の site は `RetryRank` と pc の順に並べ、`map` で明示した lookup と dispatch の entry の呼び出しは候補にしません。
試行、jump 上限を調べるロード、自身の log での試行は、合わせて 24 回の `trialBudget` に数えます。
探索の手順と理由の文字列は [拒否された書き換えを site を減らして再試行する](../inject-operations.md#拒否された書き換えを-site-を減らして再試行する) にあります。
試行が受け付けた最後の書き換えを、試したとおりの内容でロードします。

どの書き換えもロードできなかったときは、`loadWithoutHooks` が元の register で元の syscall をやり直すか、`--fail-closed` では `EPERM` を返します。
置き換えた attr と buffer は scratch の memory にあるので、元の attr と buffer は変わっていません。
結果は `OnRefuse` で hooks ファイルの `refused` に記録します。
`cause` は `refusalCause` が決め、`outcome` は `refusalOutcome` が決めます。

### ロードを報告して再開する

ロードが成功すると、`reportInjection` が `info` で program ID と tag を読み、`OnInject` を呼びます。
`inject-run` の `OnInject` は capture への通知、hooks ファイルの書き直しの順に動きます。
どちらも loader の thread を止めたまま実行し、終わった後で `finish` が thread を再開します。
loader が新しい fd を受け取るのはこの後なので、loader がプログラムを attach したり実行したりする前に、capture は observer を attach できます。hooks ファイルにもそのプログラムが載っています。

## 失敗の種類と扱いを知る

ロードが hook なしで終わる理由と、元のプログラムに戻すか拒否するかの規則をまとめます。

`refusalCause` は、hooks ファイルの `refused` の `cause` を次の値に決めます。

| `cause` | 状況 |
|---|---|
| `sites` | ルールの `sites` がロードを拒否しました |
| `analysis` | stack の解析がプログラムを扱えません。panic と indirect jump もここに入ります |
| `verifier` | verifier が元のプログラムの試行ロードを拒否しました |
| `stack` | kernel が stack の監査を出せないか、tracee の側の操作が失敗しました |
| `checker` | load 時の checker か region validator が書き換えを拒否したか、checker を適用できません |
| `retry` | kernel が書き換えを拒否し、再試行でもロードできませんでした |
| `loader_log` | 書き換えは自身の log では通り、loader の log buffer では通りません |
| `selector` | 2 つ以上のルールがロードに一致しました |
| `transform` | ロードを書き換えられませんでした |

`refuseOriginal` は、hook なしで終わるロードを拒否するかを決めます。
`--fail-closed` のときと、`map` で site を明示したルールで kernel が stack の監査を出せないときに拒否します。
それ以外は元のプログラムをロードします。
analysis の段階の panic は `guard` がエラーに変えるので、supervisor は終わらずに、このロードだけが hook なしで終わります。
一方、ptrace の停止の順序が崩れたとき、register の復元に失敗したとき、scratch の片付けに失敗したときは致命的で、target を kill します。

## BPF_BTF_LOAD を覚えておく

supervisor は `BPF_BTF_LOAD` も止め、読み込まれた BTF を記憶します。
`BPF_PROG_LOAD` は BTF を fd で参照するだけなので、entry 関数の名前でルールを選ぶには、先に読み込まれた BTF の中身が必要です。

- `btfLoadEntry` は、入口での停止時に BTF の blob を tracee から読み、thread に持たせます。
- `exit` は、出口での停止時に呼び出しが成功していれば、tracee の中で `BPF_OBJ_GET_INFO_BY_FD` を発行して BTF の ID を読み、blob を fd ごとに記憶します。
- 記憶する量は合計 64 MiB までで、超えるとすべてを破棄します。target が exec したときも破棄します。
- `loadNames` は、ロードの `prog_btf_fd` が記憶している fd であれば、その blob から entry 関数の名前を読みます。
- `programBTF` は、記憶している ID が live の fd の ID と一致するときだけ blob を使います。使い回された fd が別の BTF を指す場合を除くためです。

fd を複製した BTF、引き継いだ BTF、外部から渡された BTF、破棄した BTF では、関数名のルールが一致しないことがあります。
その場合は kernel のプログラム名でルールを書きます。

## hooks file と lookups file を書く

`--hooks-json` と `--lookups-json` のファイルは、`cmd/bpf-ninja` が書きます。
ファイルの形式は [hooks ファイル](../inject-reference.md#hooks-file-を読む) と [lookups ファイル](../inject-reference.md#lookups-file-を読む) の節にあります。

どちらのファイルも target の起動前に空の一覧として作ります。
書き込みは `writeJSONFile` で行い、同じディレクトリの一時ファイルに書き込んでから rename します。
読む側はいつでも完全な版を読めます。
一時ファイルは 0644 にするので、権限のない読み手も読めます。

- hooks ファイルは [inject_run_json.go](../../../cmd/bpf-ninja/inject_run_json.go) の `hooksWriter` が書きます。`add` は成功したロードを、`refuse` は hook なしで終わったロードを追加し、そのたびに全体を書き直します。
- `add` は、生成した hook がロードされたプログラムの func_info に含まれているかを確認します。verifier が到達しない hook を削除したときは、hook と site に `dead_in_this_load` を付けます。
- lookups ファイルは [inject_run_lookups.go](../../../cmd/bpf-ninja/inject_run_lookups.go) の `lookupsWriter` が、`OnDiscover` で受け取った一覧から書きます。

ファイルの書き込みに失敗しても、target は止めません。
エラーは stderr に出し、target が成功したときは `inject-run` の終了ステータスを 1 にします。

## capture が attach するまでロードを止める

`inject-run` は成功したロードを capture に知らせ、capture が observer を attach するまで loader を止めます。
プロトコルは [internal/follow](../../../internal/follow/follow.go) にあります。
capture 側の処理は [capture datapath](../capture-datapath.md#reload-後のプログラムへ-observer-を付ける) で説明します。

- supervisor は `follow.Listen` で、abstract namespace の UNIX ソケット `@bpf-ninja/inject-run/<slot>` のうち、空いている最初の slot を bind します。slot は 0 から 31 までです。
- capture はすべての slot に接続し、追う hook の名前を `hello` で送ります。どちらの側も、相手が root で動いていることを `SO_PEERCRED` で確認します。
- `announceInjections` は、ロードごとに `Server.Announce` を呼びます。`Announce` は、そのプログラムの hook のいずれかを追う capture に `load` を送り、すべての `ack`、または 1 秒の `HoldDeadline` を待ちます。
- capture は observer を attach してから `ack` を返します。capture 同士は、follower の受け入れと attach をロックファイル `/run/bpf-ninja/follow.lock` で順番に行い、ロックは最大 1 秒待ちます。capture は、自身が持たない tracing link が既に存在するプログラムは追いません。`HoldDeadline` に間に合わなかった capture の接続は閉じ、ロードはそのまま続けます。

observer の attach の失敗や遅延は、`--fail-closed` を指定していてもロードを拒否しません。
abstract ソケットは network namespace ごとに存在するので、別の namespace の capture は通知を受け取りません。プログラム ID の監視でプログラムを見つけます。

## 制約を知る

supervisor の設計に由来する制約をまとめます。
利用者向けの一覧は [制約を確かめる](../inject-operations.md#制約を確かめる) にあります。

- instrument する対象は起動したプロセスとその thread だけです。子プロセスは追跡しますが、書き換えません。
- 停止するのはロードを行う thread だけです。兄弟の thread は動き続けます。読み戻しと検査の後に buffer を変更する loader には対応しません。
- x86-64 ネイティブの `bpf(2)` だけを扱います。compat と x32 の呼び出しは書き換えずに通します。
- syscall の replay の途中で予期しない停止が起きると、supervisor は終了します。

## 関連する文書を読む

- [pkg/inject がプログラムを書き換える手順](inject-pipeline-and-abi.md) は手順 4 の変換を扱います。
- [書き換えの検査の構造](injection-verification.md) は手順 6 と 7 の検査を扱います。
- [実装の案内](../architecture/README.md) は inject-run 全体の構造を示します。
- [診断・検証・制約](../inject-operations.md) は stderr の診断と失敗時の動作を利用者側から扱います。
