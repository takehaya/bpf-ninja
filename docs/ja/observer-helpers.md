# 生成する observer が呼べる helper を知る

bpf-ninja は capture、`--stat`、`--arg-echo` のために fentry と fexit のプログラムを生成します。
ロードの前に、[observer_helpers.go](../../internal/program/observer_helpers.go) の `checkObserverHelpers` が、命令列に含まれる BPF-to-BPF 以外のすべての呼び出しを、許可した helper の一覧と照合します。
このページでは、許可した helper の一覧、この検査が防ぐことと防がないこと、生成する側で新しい helper が必要になったときに変更する箇所を説明します。

## 検査が行われる場所を知る

検査は、`tryAttachTracingProbe` が tracing のプログラムをロードする前に行います。
bpf-ninja が attach する tracing のプログラムはすべてここを通ります。

- `--mode entry` と `--mode exit` の capture のプログラムと、gated capture、記録、[reload 後のプログラム](inject-hook-capture.md#reload-後のプログラムを追う) に capture が付ける observer
- `--stat` と `--arg-echo` のプログラム

生成したコールバックの subprogram も同じ命令列の一部であるため、検査の対象になります。
その命令列内の BPF-to-BPF の呼び出しは許可します。
一覧にない helper、間接呼び出し、kfunc の呼び出しは拒否し、プログラムをロードしません。
エラーは `observer call at instruction N is not allowed: INSTRUCTION` の形です。
`--mode xdp` の native XDP の capture は、tracing の observer ではなく XDP のプログラムをロードするため、検査の対象外です。

## 許可した helper を確かめる

| 許可した helper | 生成するプログラムでの用途 |
|---|---|
| `bpf_map_lookup_elem` | observer の map から、filter、gate、counter、作業用の領域、ring の shard を読み出します |
| `bpf_map_update_elem` | 実行中に見つけたキーを `BPF_NOEXIST` で observer 自身のカウンタの表に追加します |
| `bpf_probe_read_kernel` | パケット、コンテキスト、引数のバイトを、observer が持つメモリにコピーします |
| `bpf_ktime_get_ns`、`bpf_jiffies64`、`bpf_get_smp_processor_id` | それぞれ、時刻の取得、古くなった gated フレームの検出、shard の選択に使います |
| `bpf_get_func_arg`、`bpf_get_func_ret` | trampoline から引数と戻り値を読み取ります |
| `bpf_loop` | DSL のコンパイラが生成する、回数に上限のあるコールバックを実行します |
| `bpf_ringbuf_reserve`、`bpf_ringbuf_query`、`bpf_ringbuf_submit`、`bpf_ringbuf_discard` | 出力の領域を確保し、まとめて起こすためのフラグを取得し、observer の ring のレコードを確定または破棄します |

## 検査が防ぐことを知る

この一覧があるため、生成処理の変更で一覧外の helper が誤って紛れ込むのを防げます。
たとえば、map の既存の値の置き換え、ユーザーメモリへの書き込み、パケットの redirect、戻り値の上書き、別のプログラムへの tail call を行う helper を防げます。
`TestObserverHelpersRejectStateChangingAndUnknownCalls` は、カウンタがない場合に `bpf_map_update_elem` が拒否されることを検証します。`bpf_map_delete_elem`、`bpf_tail_call`、`bpf_redirect`、`bpf_override_return`、`bpf_probe_write_user`、`bpf_get_prandom_u32`、未知の helper の番号、kfunc の呼び出しが拒否されることを検証します。

キーを追加する場合は、helper の呼び出しの直前にフラグと表のファイル記述子を指定する命令が必要です。
この命令列の途中への分岐も拒否します。`TestObserverInsertOnlyIntoOwnTable` がこれらの制約を検証します。

検査は次のことを示しません。

- プログラムが読める map が observer のものであること
- observer が書き込む先が対象プログラムのメモリと重ならないこと
- コールバックが終了すること
- 観測が時間、スケジューリング、メモリの逼迫、キャッシュに影響しないこと

型、範囲、制御の流れを検査するのはカーネルの verifier です。
[自作の observer を付ける](inject-observers.md) のように、利用者が自分でロードする observer はこの検査を通りません。

## helper を加える

生成する側が一覧にない helper を呼び出すようになると、その生成を使う capture はすべてロードに失敗します。
次の変更を併せて行います。

1. `checkObserverHelpers` の `switch` に helper を追加します。
2. `TestObserverFormsUseAllowedHelpers` の末尾の一覧に追加します。このテストは、entry、exit、gated の entry、gated の exit、static の exit、記録、`--stat`、`--arg-echo` の各形式を組み立てて一覧と照合します。一覧にある helper のうち、どの形式も出力しないものが 1 つでもあると失敗します。
3. このページの表に行を追加します。

## 関連する文書を読む

- [capture datapath を kernel の hook から出力ファイルまで追う](capture-datapath.md) は、capture が observer を組み立てて attach する手順を説明します。
- [自作の observer を付ける](inject-observers.md) は、生成した hook に自作の observer を付ける方法を説明します。
