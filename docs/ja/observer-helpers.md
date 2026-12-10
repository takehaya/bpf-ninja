# 生成する observer が呼べる helper を知る

bpf-ninja は、capture と `--arg-echo` のために fentry と fexit のプログラムを生成します。
ロードの前に、[observer_helpers.go](../../internal/program/observer_helpers.go) の `checkObserverHelpers` が、命令列にある BPF-to-BPF 以外のすべての呼び出しを、許可した helper の一覧と照合します。
このページでは、許可した helper の一覧、この検査が防ぐことと防がないこと、生成する側で新しい helper が必要になったときに変える箇所を説明します。

## 検査が行われる場所を知る

検査は、`tryAttachTracingProbe` が tracing のプログラムをロードする前に行います。
bpf-ninja が attach する tracing のプログラムは、すべてここを通ります。

- `--mode entry` と `--mode exit` の capture のプログラムです。gated capture、記録、[reload 後のプログラム](inject-hook-capture.md#reload-後のプログラムを追う) に capture が付ける observer も含みます
- `--arg-echo` のプログラム

生成した callback の subprogram も同じ命令列の一部なので、検査の対象になります。
その命令列の中の BPF-to-BPF の呼び出しは許可します。
一覧にない helper、間接呼び出し、kfunc の呼び出しは拒否し、プログラムをロードしません。
エラーは `observer call at instruction N is not allowed: INSTRUCTION` の形です。
`--mode xdp` の native XDP の capture は、tracing の observer ではなく XDP のプログラムをロードするので、検査の対象外です。

## 許可した helper を確かめる

| 許可した helper | 生成するプログラムでの用途 |
|---|---|
| `bpf_map_lookup_elem` | observer の map から、filter、gate、counter、作業用の領域、ring の shard を読みます |
| `bpf_probe_read_kernel` | packet、context、引数の byte を、observer が持つ memory に写します |
| `bpf_ktime_get_ns`、`bpf_jiffies64`、`bpf_get_smp_processor_id` | この順に、時刻を取り、古くなった gated の frame を見つけ、shard を選びます |
| `bpf_get_func_arg`、`bpf_get_func_ret` | trampoline から引数と戻り値を読みます |
| `bpf_loop` | DSL の compiler が生成する、回数に上限のある callback を実行します |
| `bpf_ringbuf_reserve`、`bpf_ringbuf_query`、`bpf_ringbuf_submit`、`bpf_ringbuf_discard` | 出力の領域を確保し、まとめて起こすための flag を求め、observer の ring の record を確定または破棄します |

## 検査が防ぐことを知る

この一覧があるので、生成する側の変更が、map を更新する helper、user の memory に書く helper、packet を redirect する helper、戻り値を上書きする helper、別のプログラムに tail call する helper を気づかれないまま加えることはありません。
`TestObserverHelpersRejectStateChangingAndUnknownCalls` は、`bpf_map_update_elem`、`bpf_map_delete_elem`、`bpf_tail_call`、`bpf_redirect`、`bpf_override_return`、`bpf_probe_write_user`、`bpf_get_prandom_u32`、未知の helper の番号、kfunc の呼び出しが拒否されることを確かめます。

検査は次のことを示しません。

- プログラムが読める map が observer のものであること
- プログラムが書く先に、target の中の別名がないこと
- callback が終わること
- 観測が、時間、scheduling、memory の逼迫、cache に影響しないこと

型、範囲、制御の流れを検査するのは kernel の verifier です。
[自作の observer を付ける](inject-observers.md) のように利用者が自分でロードする observer は、この検査を通りません。

## helper を加える

生成する側が一覧にない helper を呼び始めると、その生成を使う capture はすべてロードに失敗します。
次の変更を一緒に加えます。

1. `checkObserverHelpers` の `switch` に helper を加えます。
2. `TestObserverFormsUseAllowedHelpers` の末尾の一覧に加えます。このテストは、entry、exit、gated の entry、gated の exit、static の exit、記録、`--arg-echo` の各形を組み立てて一覧と照合します。一覧の helper のうち、どの形も出さないものが 1 つでもあると失敗します。
3. このページの表に行を加えます。

## 関連する文書を読む

- [capture datapath を kernel の hook から出力ファイルまで追う](capture-datapath.md) は、capture が observer を組み立てて attach する手順を説明します。
- [自作の observer を付ける](inject-observers.md) は、生成した hook に自作の observer を付ける方法を説明します。
