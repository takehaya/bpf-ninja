# キャプチャの完了と損失の指標

このページでは、終了時に表示される `capture status` の読み方と、capture が止まるときの処理を説明します。
出力ファイルの種類と使い分けは [出力とキャプチャの完了](cli/output.md) を参照してください。

## 終了時の状態を読む

停止と合算が終わると、bpf-ninja は 1 回の capture 全体の集計を `capture status=...` の 1 行で表示します。
次は表示の例です。

```
capture status=complete selected=120 exported=120 ringbuf_reserve_fail=0 lookup_miss=0 copy_fail=0 hold_overwrite=0 hold_unpaired=0 hold_depth_overflow=0 hold_depth_resync=0 consumed=120 written=120 intentional_limit=0 null_discard=0 malformed=0 persistence_unconfirmed=0 drained_at_stop=3 affinity_failures=0 filtered_or_parse_rejected=unmeasured
```

`status` の値は次の 4 つです。

| 値 | 意味 |
| --- | --- |
| `complete` | export されたすべての record が読み出され、成功した writer に渡りました。計測された producer 側の損失はありません。最後の flush、close、合算も成功しています |
| `limited` | count、byte、tag の上限によって、意図して record を省きました |
| `discarded` | record を null 出力に送りました |
| `incomplete` | 想定外の損失、不正な record、保存を確認できない record、capture または保存のエラー、follow gap のいずれかがありました。ほかの値より優先されます |

- kernel にある producer 側の計数を読み取れなかったときは、`selected` から `hold_depth_resync` までの 9 つの field に、0 ではなく `unknown` を表示します。
- ring での損失は診断のための情報です。それだけでは終了コードは 0 以外になりません。I/O、metadata、同期のエラーは 0 以外の終了コードになります。
- reader が起動しなかった場合は、`capture status=incomplete transport=unavailable (reader did not start)` だけを表示します。

## 各 field の意味

| Field | 単位と意味 |
| --- | --- |
| `selected` | filter、set の照合、tag の gate を通った後に export を試みた回数です。下にある 4 つの producer の結果を合計したものです。`hold_` で始まる 4 つは含みません。これらが数えるのは、保持されなかったか同じ実行の出口と組にならなかったために export を試みなかった入口の内容と、入れ子の深さを数え直した回数です |
| `exported` | ring に submit した record の数です |
| `ringbuf_reserve_fail` | reserve が NULL を返したために失われた record の数です |
| `lookup_miss` | その CPU の ring map が見つからなかった record の数です |
| `copy_fail` | reserve の後、packet をコピーする helper が失敗して破棄した record の数です |
| `hold_overwrite` | gated capture で、入口の条件に一致した実行のうち、出口が動く前に hold を上書きされたものの数です。trampoline の書き換えで probe が飛ばされたときに起きます |
| `hold_unpaired` | gated capture で、入口で保持した内容のうち、同じ実行の出口が使わなかったものの数です。別の実行の出口が使った場合と、capture の終了までどの出口も使わなかった場合があります |
| `hold_depth_overflow` | gated capture で、入口の条件に一致した実行のうち、1 つの CPU で hold の段数 (10) より深く入れ子になり、保持されなかったものの数です |
| `hold_depth_resync` | gated capture で、fexit が飛ばされて古くなった CPU ごとの入れ子の深さを数え直した回数です。このとき上書きした hold は `hold_overwrite` に数えます |
| `consumed` | すべての shard で読み出した、破棄扱いでない ring record の数です |
| `written` | 成功した writer の呼び出しに含まれる record の数です。最終的な状態は flush、close、合算の結果も見て決まります |
| `intentional_limit` | 読み出した record のうち、count、byte、tag の上限によって省いたものの数です |
| `null_discard` | 意図して null 出力に送った record の数です |
| `malformed` | 読み出した record のうち、metadata または caplen が不正だったものの数です。capture のエラーにもなります |
| `persistence_unconfirmed` | 読み出した record のうち、成功した書き込み、上限、null 出力、不正な record のどれにも当たらないものの数です |
| `drained_at_stop` | producer の barrier の後、最後の drain で読み出した record の数です。これらは `consumed` にも数えます。すでに書き込み中だった batch は含みません |
| `affinity_failures` | この capture で reader の CPU への固定に失敗した回数です |
| `filtered_or_parse_rejected` | 常に `unmeasured` です。filter と parse で落ちた分は数えていません |
| `follow_attached` | capture の間に、開始後にロードされたプログラムへ attach した follower observer の数です。`follow_` で始まる 4 つは、[生成された hook を追う](inject-hook-capture.md#reload-後のプログラムを追う) capture だけが表示します |
| `follow_held` | `inject-run` が loader を止めている間に、後からロードされたプログラムへ attach した observer の数です。この場合、プログラムが動く前に observer が付いています |
| `follow_gaps` | `FOLLOW GAP` の報告の数です。開始後にロードされたプログラムの hook が、この capture の observer なしで動いた、または動いた可能性があることを表します |
| `follow_gap_ms` | ロードから observer の attach までの時間を、gap について合計した値です。単位はミリ秒です。観測されないプログラムでは、ロードから報告までの時間を使います |

## 集計が表す範囲を知る

- 集計は observer の event の数であり、ネットワーク上の packet の数ではありません。複数の関数に attach すると、1 つの packet から複数の event が出ます。
- 対象は、attach した hook と、起動時に作った possible CPU ごとの shard だけです。
- filter と parse で落ちた分は別に数えていません。そのことを `filtered_or_parse_rejected=unmeasured` で明示します。
- snapshot と capture の上限はそのまま適用されます。tracing filter が読める 512 byte の scratch、各 protocol が [`<SELF>_MAX_DEPTH`](dsl-vocab-authoring.md#5-const-宣言の名前で意味を決める) で決める繰り返しの上限、DSL の capture 長または snaplen がこれに当たります。
- `complete` は、回線上の payload 全体、すべてのネットワークトラフィック、fsync による永続性、kill されたプロセスからの回復を約束するものではありません。
- tag の ack は、barrier までに commit された record が保存されたことを確認するものです。producer 側の損失は、capture 全体の集計に残ります。
- `-c` (`--count`、packet 数の上限) は、並行する shard 全体での厳密な上限です。byte の上限は batch の境界で判定するため、並行する batch の分だけ超えることがあります。
- 失敗した batch は一部が writer に届いている場合があるため、その byte を確認済みの record としては扱いません。状態が `incomplete` のとき、`written` の数だけでは保存できたことの根拠になりません。

## 停止の順序

停止は次の順に進みます。

1. すべての observer を detach します。
2. 実行中の non-sleepable な BPF の呼び出しが終わるのを待ちます。
3. 各 ring の producer の位置を記録します。
4. その位置までの record が sink に届いてから、reader を終了させます。
5. writer を flush して close します。
6. CLI がファイルを合算し、その後で map を解放します。

- `stop` と probe の `Close` は、何度呼んでも同じ結果になります。
- count や byte の上限がある場合、drain した backlog の record を意図して省くことがあります。
- 出力のエラーは、停止の処理が終わってもエラーのままです。drain によって解消されることはありません。

完了が意味するのは、write、flush、close、最終ファイルへの rename が成功したことです。
電源断に耐える `fsync` の永続性は含みません。
壊れた shard が残っている場合や出力に失敗した場合は、最終ファイルも ack も成功になりません。
完了しても、packet の選択、parse の上限、意図した出力の上限が capture の範囲を決めることは変わりません。

## tag の出力を完成させるときの処理を知る

[`--finalize-on-del`](cli/output.md#set-del-で-tag-の出力を完成させる---finalize-on-del) で tag の出力を完成させるときは、停止の順序に加えて次の処理を行います。

- BPF の呼び出しを待つ前に、その capture だけが使う tombstone を入れます。これにより、並行して set に同じ entry が再び追加されても、tag は再開されません。
- kernel の barrier の後、すべての shard が、記録した producer の位置まで処理したことを ack します。ack するのは、writer の登録と batch の書き込みが返った後です。
- coordinator は ack を polling で確認するので、遅い sink があっても止まりません。進まない shard があると完了が遅れますが、その backlog は失われません。
- tombstone は capture の終了まで保持します。上限は 65,536 tag です。tombstone の割り当てや更新に失敗すると、ack は行われません。

kernel の barrier には、map-in-map の既存の slot を同じ inner map で更新する方法を使います。
Linux の `maybe_wait_bpf_programs` は、map-in-map の更新で RCU の grace period を待ちます。そのため syscall が返った時点で、それ以前に始まっていた BPF の呼び出しは終わっています。
該当する処理は [Linux の実装](https://github.com/torvalds/linux/blob/v6.1/kernel/bpf/syscall.c#L156-L165) にあります。
この方法は、bpf-ninja がロードする tracing と XDP のプログラムが non-sleepable であることに依存しています。sleepable な observer を追加するときは、先にこの方法を見直す必要があります。

## コストの比較を再現する

export の計数と読み出し範囲のコストの比較は、次のコマンドで手元で再現できます。

```bash
sudo go test ./internal/program -run '^$' \
  -bench 'Benchmark(ExportAccounting|TracingReadWindow)$' -benchtime=10000x -count=5
```

結果には syscall の時間と、ならした ring の drain の時間が含まれます。
これは比較のための測定です。NIC の throughput の測定でも、性能の保証でもありません。
