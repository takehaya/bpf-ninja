# 0001 fast-reader の flush のゼロコピー化を見送る

- 状態：却下
- 日付：2026-07-07

## 律速の場所を絞り込む

高レートにおける捕捉スループットの上限を切り分けたところ、律速はストレージでもシリアライズでも `write(2)` でもありませんでした。条件はおよそ 1.6〜1.8 Mpps、64 論理 CPU、Intel E810 です。
出力を `--null-output` にしてもスループットは変わらず、`-w` で pcap-ng をディスクへ書く場合とほぼ同じでした。
律速はユーザ空間の reader における per-record 処理にあると分かりました。

その per-record 処理の中に、削れそうに見えるコピーがありました。
`internal/capture/capture.go` の `batchBuilder.add` は、`b.arena = append(b.arena, pkt.Data...)` で、各パケットのペイロードを per-shard の arena へコピーしています。
このコピーをなくして、mmap した ring から直接 pcap へ書けば、per-record のコストが下がるのではないかという仮説を立てました。

## コピーが要る理由を知る

このコピーは意図して入れたものです。コミット #43 の copy packet payload into a per-shard arena to stop batch aliasing で入っています。
fast-reader の `fastrb.Reader.ReadBatch` は、レコードを走査するループの末尾で consumer position をまとめて進めます。
呼び出し側の `RunShardsFast` は、`ReadBatch` が返ってから pcap に書き込む `flush` を行います。
つまり consumer position は flush より前に進むため、position が進んだ時点でカーネルからはそのスロットが空いているように見え、producer である BPF が上書きできます。
`add` がコピーせずに `Packet.Data` を ring への参照のまま持つと、flush の時点ではすでに上書きされています。
そのため、ペイロードを arena へ退避しています。

## ゼロコピーを実装して試す

consumer position を遅れてコミットする方法で、ゼロコピーにしました。

- `fastrb.Reader` に、position を進めずに最大 N 件を走査する `ReadBatchPeek` と、position を publish する `Commit` を足しました。
- `RunShardsFast` を、`ReadBatchPeek` でコピーせずに ring への参照のまま batch へ入れ、`flush` してから `Commit` するループに変えました。
- N を既存のバッチ幅である 256 record に固定しました。これで producer から見て未消費のスロットは常に 1 バッチぶんに収まり、flush の間も producer を枯渇させません。
- 遅い sink ではバースト耐性が下がるというトレードオフがあるため、`--fast-reader` を前提とする `--zero-copy` を指定したときだけ使うようにしました。

健全性も確認しました。
`--zero-copy` で撮った pcap は正しく読め、破損は 0 で、既存の aliasing の回帰テストも通ったままでした。

## スループットを比べる

同じ負荷で、arena にコピーする `--fast-reader` と `--fast-reader --zero-copy` を交互に測りました。実効の時間窓は 12 秒です。
バーストの長さと、時間窓の切り出し方は記録に残っていません。
表には、観測した値の幅か、1 つだけ観測した値を載せています。
測った回数と各回の値は記録に残っていません。

| パケット長 | fast-reader（arena copy） | fast-reader --zero-copy |
|---|---|---|
| 128B | 1.21〜1.25 Mpps | 1.26 Mpps |
| 64B | 1.22〜1.24 Mpps | 1.16 Mpps |

差は測定のノイズと同じ程度で、有意な向上はありませんでした。
64B では、むしろわずかに下がりました。

## 採用しないと決める

ゼロコピー化は採用しません。

律速は per-record のペイロードのコピーではありませんでした。
128B のコピーは L1 キャッシュの中で数 ns に収まり、per-record のほかの固定処理に埋もれます。その処理とは、`ParseRawSample` の各フィールドの読み出し、`time.Unix` の呼び出し、`Packet` 値の append、バッチと flush のループです。
per-record 処理が律速だという切り分けは正しかったものの、その内訳でコピーが占める割合は小さいものでした。
パケットが小さいほどコピーする量も減るので、64B で 128B より効くこともありませんでした。

得られるのは数%であり、`--zero-copy` の複雑さには見合いません。その複雑さとは、peek と commit の 2 段の API と、ring の解放を sink の速度に結びつける副作用です。

## 次に測るものを選ぶ

per-record のスループットをさらに上げるなら、コピーではなく次のものを測ります。

- per-record の固定処理そのものを軽くすること。たとえば、`ParseRawSample` のフィールドの読み出しと `time.Unix` の変換をバッチ単位に寄せることや、`Packet` 値のコピーを減らすことです。
- drain と parse/write をパイプラインに分けること。mmap の drain を producer のコアに、パースと書き込みを別のコアに置き、SPSC で受け渡します。[ADR 0002](0002-split-core-capture-optimal-width.md) の、reader を別のコアへ逃がすという議論は、ここで生きてきます。

## 関連する資料を読む

- 律速を切り分けるための診断用の flag は、[../tuning.md](../tuning.md#診断用の-flag-で原因を分ける) にあります。
- map-in-map の構成は、[../capture-datapath.md](../capture-datapath.md) にあります。
- コピーを入れたコミットは、#43 の copy packet payload into a per-shard arena to stop batch aliasing です。
