# 4. コード生成の骨格を読む

<div class="guide-body">

[コンパイラの全体図に戻る](dsl-internals.md)

この節は、`codegen.Gen` の処理順、1 つの層の命令列、レジスタと stack の規約を説明します。

## 4.1 codegen.Gen の処理順をたどる

`Gen` は次の順に処理します。

1. `checkHostLayerSupport` が、host の `HostLayout` と一致し得ない層を `ErrVlanInMetadata` として拒否します。型のエラーなので、生成の上限より先に報告します。
2. `checkUnsupported` が、`Unsupported` の立った層と未対応の量化子を拒否します。
3. `computeCapture` が `CaptureInfo` を求め、各 capture 節の `where` を全体の where 節に `and` で合わせます。[§8](dsl-limits.md#8-capture-の長さを推定する) で説明します。
4. `foldBooleanConstants` が where 節の定数を畳みます。結果が定数の偽なら、`R2 = 0` と `Ja filter_result` だけの命令列を返します。
5. `Mov R4, 0` で層の位置を 0 にします。
6. `collectQueriedOptions` が、where 節、capture、角括弧の述語が読む option と stack の要素を集めます。続いて `planStack` が stack plan を作ります。§4.4 で説明します。
7. `buildAccPlan` が、1 つの TLV の層で 2 つ以上の option を等値比較する形を、1 bit の累積に畳めるかどうかを決めます。仕組みは [複数の TCP option を読むフィルタを bit accumulator と forget で生成する](dsl-multi-option-accumulator.md) にあります。
8. 層ごとに `genLayer` を呼び、命令列と callback を集めます。
9. 累積の計画があれば `emitAccMaskCheck` を出力し、残った where 節は `genCondition` で出力します。
10. 受理の `Mov R2, 1` と `Ja filter_result`、拒否の `dsl_reject` の `Mov R2, 0` を末尾に置きます。
11. `Output` を組み立て、`Instructions().SymbolOffsets()` で同じ label が 2 回置かれていないことを検証します。

label は `labeler` が `dsl_<prefix>_<n>` の形で付けます。
番号は 1 回の `Gen` の中でだけ数えるので、同じ式からは同じ命令列ができます。

## 4.2 1 つの層の命令列を組み立てる

`genLayer` は `genLayerInner` を呼び、エラーに層の位置を付けます。
`genLayerInner` は層の形に応じて呼び出す関数を選びます。

| 層の形 | 関数 |
|---|---|
| alternation | `genAlternation` |
| 量化子なしで parser machine あり | `genParserMachine` |
| 量化子なしで parser machine なし | `genStaticLayer` |
| `?` で parser machine あり | `genOptionalMachineLayer` |
| `?` で parser machine なし | `{0,1}` として `genStaticChain` |
| `{n,1}`、つまり範囲の形で書いた `{0,1}` か `{1,1}` で parser machine あり | `{1,1}` なら `genParserMachine`、`{0,1}` なら `genOptionalMachineLayer` |
| 繰り返す量化子で parser machine あり | `genStaticMachineChain` |
| `{n,m}` で m が `staticChainCap` 以下 | `genStaticChain` |
| それ以外の `{n,m}`、`+`、`*` | `genBpfLoopChain` |

`genStaticLayer` は、次の順に命令を並べます。

1. `emitBounds` が `R0 + R4 + hs > R1` なら `dsl_reject` へ跳ぶ検査を生成します。`hs` は primary header の byte 数です。
2. 先頭以外の層では、`genParentDispatch` が親からの dispatch を生成します。
3. `dispatchJoin` が、直前の optional な層が無かったときの経路の合流点を置きます。
4. `emitPredicates` が角括弧の述語を順に生成します。
5. `emitStaticLayerTail` が、層の位置の保存、`Add R4, hs`、flag で決まる optional field の advance を生成します。

dispatch の命令は親の層をすでに通り過ぎた位置で親の field を読みます。
R4 は子の層の先頭を指しているので、親の field は `fieldOff - parentHS` の負の offset で読みます。
親の長さが実行時に決まる場合は、親が保存した layer-entry slot から親の先頭を読みます。
省略された層を挟んだ先の親は、その前に固定長の層しかなければ、定数の offset で読みます。
間の層も同じ slot を使うので、verifier には、省略された層が slot を書き換えていないことが分かりません。

alternation は、選択肢ごとに自分の dispatch をガードとして置き、外れたら次の選択肢へ進みます。
一致した選択肢の番号を参照する層があれば、各選択肢はその番号を stack plan の matched-member slot に書き込みます。

## 4.3 レジスタの役割を守る

レジスタの規約は `codegen/codegen.go` のパッケージ doc にあります。
host から見た規約は [host ABI リファレンス](host-abi-reference.md#6-filter-の境界でレジスタを守る) にまとめてあり、ここでは生成側の使い方を示します。

| レジスタ | main の命令列での役割 |
|---|---|
| R0 | scratch の先頭です。bpf_loop の呼び出し後は ctx から読み直します。 |
| R1 | scratch の末尾で、bounds 検査の上限です。bpf_loop の呼び出し後は ctx から読み直します。 |
| R2 | 最後に結果の 1 または 0 を置きます。途中では述語の定数の格納先にも使います。 |
| R3 | 作業用です。field の load と比較に使います。 |
| R4 | `offsetBase` で、現在の層の先頭を指す scratch 内の位置です。 |
| R5 | 作業用です。alternation の選択肢の番号を読むときは `matchedAltReg` として使います。 |
| R6 から R9 | 読み書きしません。main の命令列は bpf2bpf の関数を呼ばず、helper は `bpf_loop` だけを呼びます。 |
| R10 | stack です。§4.4 の配置に従います。 |

bpf_loop の callback は別の frame で動き、レジスタの意味が変わります。

| レジスタ | callback での役割 |
|---|---|
| R1 | bpf_loop が渡す反復の番号です。読み込み後は作業用になります。 |
| R2 | ctx への pointer で、main の `R10 - 208` を指します。 |
| R3 | ctx の `offset` から読んだ cursor です。 |
| R4 | ctx の `scratchStart` から読んだ scratch の先頭です。 |
| R5 | ctx の `scratchEnd` から読んだ scratch の末尾です。 |
| R0 | 作業用で、最後に callback の戻り値を置きます。 |
| R6、R7 | callback の中だけで使うことがあります。BPF の呼び出し規約で、呼び出し側の値は保たれます。 |

main の frame の slot を callback から読むときは、`mainStackOffsetFromCb(slot)` で R2 からの offset に変換します。

## 4.4 stack の配置を確かめる

kunai が使う stack は、`KunaiStackTop` の -56 から BPF stack の下限である -512 までです。
host はそれより浅い領域を使います。
kunai がその領域にアクセスするのは、host が渡した `ActionFetcher` の命令と、`SetSlotResolver` が返した slot だけです。
次の表の offset は R10 からの値で、各 slot はその offset から 8 byte を使います。

| offset | 定数 | 内容 |
|---|---|---|
| -56 から -176 | `arithStackBase`、`maxArithDepth`、`arithStackSlot` | 算術の左辺を退避する 16 個の slot です。深さ d の slot は `-56 - 8*d` です。 |
| -208 | `bpfLoopCtxOffsetSlot`、`bpfLoopCtxBaseOffset` | bpf_loop の ctx の `offset` です。callback からは R2 + 0 です。 |
| -200 | `bpfLoopCtxScratchStartSlot` | ctx の `scratchStart` です。callback からは R2 + 8 です。 |
| -192 | `bpfLoopCtxScratchEndSlot` | ctx の `scratchEnd` です。callback からは R2 + 16 です。 |
| -184 | `bpfLoopCtxLayerEntrySlot` | ctx の `layerEntry` で、layer-entry slot とも呼びます。callback からは R2 + 24 です。 |
| -216、-224 | `parserCounterSlotsBase`、`parserCounterMaxSlots` | ParserCounter の slot が 2 つです。 |
| -232 から -512 | `stackPlanTop`、`bpfStackBottom` | stack plan です。36 個の slot があります。 |

算術の slot の使い方は `codegen/where.go` の `arithStackBase` の説明にあります。
128 bit の経路は slot 0 から 4 の 5 個を `arith128ReservedSlots` として使い、`Bool == Bool` は左辺の値を slot 15 から下へ順に置きます。
parser machine は select のキーを `parser_select.go` の `stashKeySlots` に退避し、その offset は -56、-64、-72 です。
これらの offset は算術の slot 0 から 2 と同じ場所ですが、使う時期が重なりません。parser machine は層の命令列の中で動き、算術は where 節に属します。where 節は `genCondition` がすべての層の後に出します。

layer-entry slot は、長さが実行時に決まる層の先頭位置を保持します。
`emitStaticLayerTail` と parser machine の入口はその層の先頭の R4 をここに書き込みます。
次の層の dispatch はここから親の先頭を読み出し、そのあとで自分の先頭を書き込みます。
読む前に上書きしないよう、`parser_state.go` の `emitState` は dispatch のあとに slot へ書き込みます。

stack plan は式によって数の変わる slot を `stackPlanTop` から下へ順に詰めます。
`planStack` は次の 6 種類を、この順に置きます。

1. `NeedsRuntimeOffset` の立った層の entry slot です。`LayerPos` ごとに 1 つで、alternation の選択肢は同じ slot を共有します。
2. 層ごとの dynamic aux slot です。walk が見つけた option の位置や、push した要素の数を持ちます。数は `collectQueriedOptions` が集めた必要数で決まります。
3. 一致した選択肢の番号が参照される alternation の matched-member slot です。
4. `.options.valid` が読む層の option-validity slot です。
5. `@kunai_writeback` を宣言した protocol の層の write-back slot です。
6. 層ごとの recorded position slot です。式や walk 自身が読む header のうち、定数の offset で決まらないものについて、parser が extract した位置を持ちます (`recordedNames`、`ParseStateMachine.PositionReads`)。header stack は先頭の要素の分を 1 個使い、要素が要素長の間隔で並ばないときは要素ごとに 1 個使います。`emitRecordedAuxInit` が walk の前に未記録の値で埋め、`emitRecordAux` が extract のたびにカーソルを書き込みます。

必要な分だけ slot を確保するため、層の数そのものに上限はありません。
合計が 36 個を超えると、`stackPlanner.take` が `ErrNotImplemented` を返します。

## 4.5 verifier を通すための書き方を知る

codegen は、verifier が範囲を証明できる形で命令を生成します。
次の書き方が繰り返し現れます。

- 定数を byte 反転して埋め込みます。LDX はパケットの network order の byte を little-endian として読みます。`byteSwap` で定数の byte を逆にしておけば、`==` と `!=` は実行時の byte swap なしで比較できます。`tcp[dport==443]` は `JNE R3, 0xBB01` になります。
- 順序の比較では `asm.HostTo(asm.BE, ...)` で値を数値に直してから比較します。
- 負の offset は `foldOffsetIntoScalar` で負でない scalar に畳んでから pointer に足します。定数の負の offset で進めた pointer からの load を verifier が拒否するためです。
- `boundedScalarLoad` は、pointer の比較の前に scalar を `ScratchBufSize - size` と比較します。scratch が map value のとき、verifier は pointer の比較から scalar の上限を狭めないためです。
- 動的な添字は load の直後に `JGE R3, Capacity` で stack の容量と比較します。
- label だけを置く命令には `Mov R3, R3` を使います。bpf_loop の呼び出し後に合流する label では、helper が R3 を上書きするため `Mov R0, R0` を使います。
- bpf_loop の callback が ctx に書き戻す cursor は mask します。[§6.3](dsl-walk.md#63-callback-が書き戻す-cursor-を-mask-する) で説明します。
- callback の分岐の数は `assertCallbackComplexity` が数え、`callbackBranchThreshold` を超えるとコンパイルを中止します。

</div>
