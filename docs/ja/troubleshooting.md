# キャプチャの問題を切り分ける

最初に、実行したコミットまたはリリース、カーネル、コマンド、stderr、終了コードを記録します。
pcap のペイロードに機密情報が含まれる場合は、そのまま公開 issue に添付せず、再現用のフィクスチャを用意してください。

| 症状 | 最初に確認すること | 次の資料 |
|---|---|---|
| 式の解析に失敗する | tcpdump 構文には `--cbpf` が必要で、libpcap 付きのビルドでのみ使えます。DSL では、パケットの開始位置である L2 か L3 に合うチェーンを書きます | [DSL](dsl-usage.md) |
| ターゲットが見つからない | XDP は `-i` か `-p`、tc と netfilter は `-p`、cgroup-skb は `--cgroup` か `-p` を指定します。BTF、権限、現在の ID、関数名を確認します | [キャプチャガイド](cli/capture.md) |
| xdp モードが既存の XDP を拒否する | 既存のプログラムを観測するには entry/exit を使います。観測のために無条件でデタッチしないでください | [モード選択](cli/capture.md) |
| 0 件のまま終わらない | カウントは一致した記録でのみ増えます。一致しない場合は Ctrl-C で止めます | [一致と不一致](examples/capture-recipes.md) |
| `capturing (...)...` が出ない | 起動の失敗とセットアップ待ちを区別します。終了サマリーが出ていない状態を、0 件で成功したとみなさないでください | [高負荷アタッチの過去の調査](attach-under-load-rcu-finding.md) |
| set の更新が反映されない | 同じ pin/key を参照しているか確認します。リサイズの後はアタッチし直します。capped/finalized の状態と tag の再利用も確認します | [set ガイド](cli/sets.md) |
| tag の完成ファイルがない | live shard と ack を区別します。全エントリの削除、stderr、drain、出力エラーを確認します。決まった秒数が過ぎたことだけで成功とみなさないでください | [出力ガイド](cli/output.md) |
| convert が拒否する | 入力が raw V3 か V2 かを確認します。pcap-ng shard や raw V1 を渡していないかも確認します | [オフライン出力](examples/offline-output.md) |
| `FOLLOW GAP` が出て `capture status=incomplete` になる | 生成フックへのキャプチャはリロード後のプログラムを追いますが、観測できない期間があると表示されます。下の `reason` の一覧を確認します | [reload 後のプログラムを追う](inject-hook-capture.md#reload-後のプログラムを追う) |
| 件数が少ない | フィルタ、NIC、ring、hold、writer の計数を分けて確認します。終了コードだけで損失がないと判断しないでください | [ライフサイクル](capture-lifecycle.md)、[チューニング](tuning.md) |

`FOLLOW GAP` の `reason` はそれぞれ次の状態です。

- `reason=late` は、observer が付く前に新しいプログラムが動いた可能性を示します。同じネットワーク名前空間でも、1 秒の期限切れ、再接続までの間、まだ接続していない別の `inject-run` からのロードで起きます。
- `reason=observed_by_other` は、別のキャプチャまたはツールがすでに観測しているか、follower lock を 1 秒以内に取得できなかったことを示します。
- `reason=attach_failed` と follower lock のエラーが出た場合は、`/run/bpf-ninja` に書き込めるか確認します。
- それ以外の `reason` でも、そのプログラムは観測されていません。

カーネルへのロードやアタッチの問題は、実際のカーネルと必要な権限がある環境で再現します。
`--dump-asm` が成功しても、分かるのはコンパイルが通ったことだけです。

`inject-run` のスタックフレームの計算は、Linux 6.9 以降で `net.core.bpf_jit_enable` が `1` または `2` の場合に 16 バイトの丸めを使います。
それ以外の場合と、カーネルリリースや sysctl を確認できない場合は、32 バイトの丸めを使います。
ルールからこの検出結果を上書きすることはできません。
廃止された `frame_rounding` を含むルールは、そのフィールドの削除を求めるエラーになります。

## fentry/fexit の Subprog エラーを調べる

`Subprog <name> doesn't exist` が出た場合は、プログラム ID と、完全に一致する BTF 関数名を確認します。

```sh
sudo bpf-ninja -p "$PROG_ID" --list-funcs --json
sudo bpf-ninja -p "$PROG_ID" --func "$FUNC" --list-params
```

BTF に名前があるだけでは、アタッチできるとは限りません。
`--list-funcs` は、関数ごとに利用可否の理由を示します。
理由の読み方、`func_info` にない関数の原因、複数の関数やプログラムを指定したときの扱いは、[ロード済みの program にない関数を調べる](attach-troubleshooting.md) にあります。
bpf-ninja のエラーメッセージも、そのページを案内します。
