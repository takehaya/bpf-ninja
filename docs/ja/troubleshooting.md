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

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

BTF に名前があるだけでは、attach できるとは限りません。
`--list-funcs` は、関数ごとに availability の理由を示します。
理由の読み方、`func_info` にない関数の原因、複数の関数や program を指定したときの扱いは、[ロード済みの program にない関数を調べる](attach-troubleshooting.md) にあります。
bpf-ninja のエラーメッセージも、このページを案内します。
