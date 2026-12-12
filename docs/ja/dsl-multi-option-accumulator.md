# 複数の TCP option を読むフィルタを bit accumulator と forget で生成する

このページは codegen の実装を説明します。verifier への対処をどう決めたかは、[ADR 0003](adr/0003-mask-bpf-loop-cursor.md) と併せて読んでください。
[実装の案内](architecture/README.md) · [ADR 一覧](adr/README.md)

`eth/ipv4/tcp where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7` や `eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]` のように、同じ TLV リストである TCP options から複数の option を問い合わせるフィルタを eBPF 命令へどう変換するかを扱います。
この変換は TLV options walk の Mechanism 7 に基づく codegen の技法です。Mechanism 7 は [Kunai コンパイラのパイプラインを読む §6.5](dsl-internals.md#65-vocab-の-8-つの機構を生成側から見る) で説明しています。

複数の option を 1 個の bit accumulator に畳み、1 本の bpf_loop で評価します。素直に書くと verifier に拒否されるため、ループの中で cursor と accumulator の状態を毎周 verifier に忘れさせます。この forget によってループが収束します。

## 1. 何が難しいか

TCP options は kind、length、payload が並ぶ可変長の TLV です。そのため parser machine の self-loop、つまり `bpf_loop` で走査します。素直に実装すると次のようになります。

- 問い合わせた option ごとに、パケット内におけるその option のオフセットを専用の stack slot に記録します。
- ループの後で、各 slot からオフセットを取り出してフィールドを読み、比較します。

この形は option が 1 種類なら通りますが、2 種類以上を問い合わせると、verifier が 100 万命令の上限を超えて `processed 1000001 insns` で拒否します。記録する slot が N 個になると、verifier はどの slot にどの値が入っているかの組み合わせを追います。
さらに、後で述べる cursor の非収束も重なり、状態の数が急増します。

## 2. bit accumulator で解決する

N 個の位置を記録する代わりに、評価結果の bit を 1 個の slot に畳みます。

- ループの中で、各 option を live cursor の位置でそのまま評価します。
- `option.field == const` が成り立ったら、その atom に割り当てた bit を accumulator の slot に OR します。
- ループの後の `where` の判定は `(acc & mask) == mask` の 1 回だけになります。mask は全 atom の bit の OR です。option が 1 個でも欠けると、その bit が 0 のままなので全体の AND が成り立ちません。

記録する slot が 1 個に減るので、N 個の slot から来る状態の急増がなくなります。

atom は `<option>.<field> == <const>` の等式 1 個を指します。`MSS.value == 1460` は 1 atom で、`MSS.length == 4` を足すと 2 atom になります。同じ MSS でも、フィールドが違えば別の atom です。

## 3. ループが収束しない理由と forget を知る

accumulator にしただけではまだ verifier を通りません。`bpf_loop` は、今回のループ先頭の状態が前回の状態に含まれる RANGE_WITHIN の関係を判定できたときに探索を打ち切ります。これが収束です。
ところが、先頭で生存している可変スカラーが収束を妨げます。

- cursor は options 領域の中のバイトオフセットで、毎周、実行時の長さの分だけ進みます。そのため、verifier が追う範囲の下限 smin が少しずつ上がり、前回の状態に含まれません。収束しないので、verifier は状態ごとに callback を探索し直します。
- accumulator はループの中で bit を OR していくので、verifier はその bit の組み合わせの履歴を精密に追います。option が D 種類あると、2^D 通りに枝分かれします。

どちらも forget で畳みます。forget は XOR を使った恒等変換です。

```
forget(x, width):
    salt = read(scratch[0], width)   # verifier 的に width bit ぶん不定の値
    x ^= salt
    x ^= salt                        # x ^ s ^ s == x (ランタイム値は不変)
```

実行時には同じ salt で 2 回 XOR するので `x` は変わりません。一方 verifier は `s ^ s == 0` を畳まないため、`x` の bit が unknown になり、範囲の履歴が消えます。
次のループ先頭で `x` は毎周まったく同じ不定の状態になり、ループが収束します。

salt の幅 `width` は変わりうる bit をすべて覆う幅にします。

- 0 から 511 の 9 bit に収まる cursor には、実運用上 `byte` を使います。下位 8 bit を消せば下限の上昇が十分に畳まれて収束するためです。Linux 6.10 以降では bit 8 の情報が残りますが、8 byte の salt にすると複数 option のフィルタがかえって重くなるため採用していません。経緯は [ADR 0003](adr/0003-mask-bpf-loop-cursor.md) にあります。
- atom の数だけ bit フラグを持つ accumulator には、`u64` が必要です。`byte` では下位 8 bit しか忘れないので、9 個目以降の bit が履歴を持ったまま 2^(N-8) 通りに枝分かれします。そのため、`byte` の salt では 8 atom 前後が上限になります。

## 4. 最終形の疑似コード

```
compile(where = AND of "opt.field == const"):
    atoms = [(MSS, value, 1460, bit0), (WS, shift, 7, bit1), ...]
    mask  = (1<<bit0) | (1<<bit1) | ...

    acc = 0
    cursor = options_start

    bpf_loop(MAX_DEPTH):                       # 1 本のループで全 option を評価
        cursor = forget(cursor, byte)          # 毎周 cursor を収束
        kind = packet[cursor]
        for atom in atoms:                     # 全 atom をインライン評価
            if kind == atom.option_kind:
                acc &= ~(1 << atom.bit)        # 同じ option が再び現れたら最後のものが決める
                if packet[cursor + atom.field_off] == atom.cmpval:
                    acc |= (1 << atom.bit)
        acc = forget(acc, u64)                 # 毎周 acc を収束 (1 ループ化の鍵)
        cursor += option_length(packet, cursor)

    if never:                                  # field に収まらない定数の葉があった
        mask |= NEVER_BIT                      # 誰も立てない bit を要求して必ず reject
    if (acc & mask) != mask:                   # 全 option が一致したときだけ通す
        reject
    if not where(rest):                        # 畳まなかった where の項
        reject                                 # (不在の layer の atom は false, D-003)
```

要点は、ループが運ぶ可変スカラーである cursor と acc を両方とも forget することです。
両方を畳むと先頭の状態が毎周同じになり、option をいくつ積んでも 1 反復分で収束します。cursor だけを忘れて acc を忘れないと、acc が 2^D 通りに枝分かれして verifier が先に進めなくなります。

## 5. 分岐数ガードの免除

codegen には別に、callback の分岐命令の数を静的に数える tripwire があり、`callback_lint.go` で閾値を 64 にしています。分岐の数と MAX_DEPTH の積に応じて scalar-ID が膨らむ種類の回帰を、compile の時点で検出するためのものです。

全 option の dispatch を 1 個の callback に詰めると、option が 5 種類ほどで 64 を超えます。しかし forget で収束する accumulator の callback では、MAX_DEPTH 倍の膨張が起きないため、このガードの前提が当てはまりません。そのため accumulator のときだけガードを免除しています。免除は `emitMultiStateCallback` で行います。代わりに、そのロードが通ることをカーネルの matrix テストで直接確かめています。テストは §7 に挙げます。

## 6. 制限とパラメータ

`acc.go` の `accMaxAtoms = 16` は、accumulator が畳む atom の数の上限です。これは方針として決めた値であり、技術的な制約ではありません。TCP で作れる atom は全 option の全フィールドを合わせて最大 14 個なので、TCP で書けるものは実質すべて通ります。同じ field の `==` を繰り返すと上限を超えることがあり、その場合は等式の数を挙げたエラーで拒否します。

構造上の上限は約 31 です。`where` の後の `(acc & mask) == mask` を `emitAccMaskCheck` が 32 bit の即値で組み立てているためです。32 個以上の bit を使うには、mask をレジスタに載せる変更が必要です。

### 適用条件と計画の組み立て

accumulator を使うのは、length-byte の TLV walk を持ち、異なる option を 2 種類以上読む layer がちょうど 1 つあるときです。このとき alternation の各 member も 1 つの layer として数え、判定は `accCandidates` が行います。そうした layer が 2 つ以上あると、それぞれの名前と位置を挙げて拒否します。同梱の語彙で該当するのは TCP だけなので、2 つになるのは alternation に tcp を 2 回書いたときに限られます。

alternation は親の dispatch が一致した最初の member を採用し、残りを試さないため、2 つ目以降の tcp は一致しません。拒否の理由には resolver の warning と同じ説明である `ir.AlternationShadowText` を使います。option を 1 種類しか読まない先頭の tcp も含めて同じ protocol の member をすべて挙げ、1 つだけ残すよう勧めます。warning が勧める `where` の `or` は、ここでは使えません。`or` の下で option を読む項は walk が畳めないためです。

さらに、その layer の option の読み出しがすべて `<option>.<field> == <const>` の形である必要があります。この判定は `buildAccPlan` が行います。読み出しは bracket の predicate を変換する `predToAtom` の経路でも、`where` の一番外側の AND の項を変換する `eqLeafToAtom` の経路でも構いません。畳んだ bracket の predicate は `accPlan.folded` に入り、`splitPredicates` はそれを飛ばします。同じ layer の `<layer>.options.valid` は、`emitAccMaskCheck` が mask の後で確かめます。

`where` の残りの項は `accPlan.rest` にまとめ、mask check の後に通常の where の条件として出力します。option を読まない atom、別の layer の `options.valid`、`or` や `not` を含む部分木がこれに当たります。不在になりうる layer の項には、通常どおり不在のガードが付きます。

`rest`、capture の条件、capture の field のどれかが対象の layer の option を読む場合は、位置の slot が必要になるので plan を作りません。`!=`、大小比較、`in`、`.exists` などで option を読む bracket の predicate があるときも同じです。

### 不在の layer と細部の挙動

bracket の predicate は layer が不在なら評価されません。これは [D-003](../../spec/lean/DECISIONS.md) の規則です。一方、chain の後の mask check は畳んだ条件を偽として扱います。そこで、layer が不在になりうるうえに `where` に同じ layer の atom がないときは、mask check を chain の後ではなく done landing に置きます。done landing は layer の walk の直後にあります。これを示すのが `accPlan.inLayer` です。

不在になりうる layer とは、min が 0 の layer と alternation の member です。layer がない経路はこの check を通りません。`where` に同じ layer の atom があるときは、[D-003](../../spec/lean/DECISIONS.md) により layer が不在なら verdict を偽にする必要があります。walk が実行されなければ accumulator は初期値の 0 のままなので、chain の後の mask check が不在の layer を拒否し、正しい verdict になります。layer が必ず存在する場合も chain の後で check します。この判定は `accLayerAlwaysPresent` が行います。

- 繰り返す layer は instance ごとに accumulator を 0 に戻す必要があるので拒否します。
- 同じ option が 2 回以上現れたときは、最後のものの値で判定します。仕様の `latestView` と、位置の slot を使う経路に合わせるためです。kind が一致した時点で atom の bit を消してから比べ直します。
- 定数は field の幅に収まる値として比べます。`int<128>(n)` で field に収まらない値を書いた葉はどの packet でも偽になるため、plan を `never` にし、mask check が必ず拒否するようにします。32 bit の field の上位 bit が立った定数は、レジスタを経由して比べます。
- option を 1 種類だけ読むフィルタは別の経路をたどります。plan を作れないときは、`emitStateBody` が 2 種類以上の option を拒否する `ErrNotImplemented` に、`buildAccPlan` が返した理由である `predCtx.accWhy` を付けます。理由がないときだけ、畳める形の一般的な説明を出します。
- 対象の layer は length-byte で進む TLV walk である TCP options です。TCP の領域 counter は対象に含みます。それ以外の counter で進む walk である Geneve と IPv4 の options は native の経路のままです。この振り分けは `buildAccPlan` が行います。

alternation の中の TCP の複数 option にも対応しています。`eth/ipv4/(tcp|udp) where tcp.options.MSS.value == .. and ..` がその例です。`genAlternation` が plan を該当する alternation の member に渡し、acc の slot を alternation の前で 0 に初期化します。`where` に tcp の atom があるとき、一致しない枝である udp では walk が実行されず acc が 0 のままなので、mask check で拒否されます。bracket だけを畳むときは check が tcp の member の中で実行されるため、udp の経路は check を通りません。

## 7. 関連するファイルとテストを見る

- `pkg/kunai/codegen/acc.go` には `buildAccPlan`、`accMaxAtoms`、`emitAccMaskCheck` があります。`buildAccPlan` は、どの bracket と `where` の項を accumulator にするかを判定し、`never`、`folded`、`rest` に振り分けて、拒否の理由を返します。
- `pkg/kunai/codegen/parser_loop.go` には cursor の forget と分岐ガードの免除を行う `emitMultiStateCallback` と、atom の評価と acc の forget を行う `emitAccPrelude` があります。
- `internal/program/tcp_accumulator_load_test.go` の `TestBpfTCPAccumulator{XDP,TC}` は、2、3、4、8、14 atom が 6.1 から 7.3-rc4 のすべてのカーネルでロードできることを vimto の matrix で検証します。
- `pkg/kunai/dsltest/acc_correctness_test.go` は forget が実行時の判定結果を壊していないことを検証します。すべて一致すれば match となり、欠けや不一致があれば reject になります。
- `pkg/kunai/dsltest/option_bracket_test.go` の `TestBracketTwoOptionAccumulator` は bracket の `==` を畳んだフィルタを、stack を 0x00 で埋めた場合と 0xff で埋めた場合で検証します。
- `pkg/kunai/compile_test.go` の `TestCompileBracketOptionsFoldIntoAccumulator` は畳んだ形では walk の後に slot の読み出しがないこと、mask の bit 数、拒否の理由を検証します。
