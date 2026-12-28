# 6. 可変長の層を walk する

<div class="guide-body">

[コンパイラの全体図に戻る](dsl-internals.md)

この節では、繰り返す層と、長さが中身で決まる層の生成方法を説明します。
可変長の構造は 2 つに分けて扱います。
外側に同じ形の header が並ぶ VLAN や MPLS は、別の層として量化子で繰り返します。
1 つの header の中に要素が並ぶ SRv6 の segment や TCP の option は、protocol の parser block が aux header として読みます。

図[-@fig:kunai-walk]では、MPLS は 3 枚目のラベルで終端が分かります。
SRv6 ではセグメントを読む前に個数が分かります。

![MPLS は終端ビットで反復を止め、SRv6 はヘッダー内の個数からセグメント列の長さを求める](../figures/svg/kunai-walk-ja.svg){#fig:kunai-walk width=140mm}

## 6.1 固定長 layer の chain を静的に展開する

固定長の層の `{n,m}` で m が `staticChainCap` の 4 以下なら、`chain.go` の `genStaticChain` が m 回分の命令を並べます。
`?` も `{0,1}` としてここを通ります。

- 1 回目は、n が 1 以上なら通常の層と同じです。n が 0 なら `emitPeekedIterZero` が親の dispatch を先読みして確認し、外れたら chain 全体を飛ばします。
- 2 回目以降は、前の header から自分自身への dispatch を先読みして確認します。そのため、繰り返す protocol には `KUNAI_<SELF>_<SELF>_*` の const が要ります。
- header が n 個そろう前の失敗は拒否になり、n 個そろったあとの確認の失敗は chain の終わりとして `dsl_chain_done_<index>` へ進みます。
- MPLS のように `<SELF>_CHAIN_END_<FIELD>` を持つ protocol は、終端の bit で chain を終えます。上限で終端していなければ、`chainEndRequire` が拒否します。

## 6.2 bpf_loop で chain を回す

固定長の層の `+`、`*`、`{n,}`、m が 4 を超える `{n,m}` は、`bpfloop.go` の `genBpfLoopChain` が生成します。
1 回目は main の命令列に置き、2 回目以降を bpf2bpf の callback にして `bpf_loop` で呼びます。

1. 1 回目を `genStaticLayer` か、optional なら `emitPeekedIterZero` で生成します。
2. 1 回目の header がすでに終端を示していれば、loop を呼ばずに chain を終えます。n が 2 以上ならその場合は拒否します。
3. ctx の `offset`、`layerEntry`、`scratchStart`、`scratchEnd` に R4、R4、R0、R1 を書き込みます。
4. `bpf_loop(maxIter - 1, &callback, &ctx, 0)` を呼びます。`maxIter` は `chainMaxIter` が返す反復の上限で、上限の無い量化子には protocol の `MAX_DEPTH` を使います。
5. 呼び出しのあと、R4、R0、R1 を ctx から読み直し、R4 が `ScratchBufSize` を超えていれば拒否します。
6. n が 2 以上なら、進んだバイト数を header の大きさで割った数が足りているかを確認します。
7. 最後の header が終端を示していなければ、`chainEndRequire` が拒否します。

callback は `genBpfLoopCallback` が作ります。
入口で ctx から R3、R4、R5 を読み、自分自身への dispatch を先読みして確認し、外れたら 1 を返して loop を終えます。
dispatch が通ったあとの bounds 検査や述語の失敗は、chain の終わりではなくパケットの拒否です。
callback は拒否のとき ctx の `offset` に -1 を書いてから 1 を返します。
main の命令列の `JGT R4, ScratchBufSize` は符号なしの比較なので、-1 を拒否として扱います。

callback の先頭の命令には `btf.WithFuncMetadata` で `chainCallbackFunc` の BTF を付けます。
host は callback を自分の最後の `Return` の後ろに置き、main の先頭に `MainFilterFuncBTF` を付けます。

反復回数の上限が `ChainCap` の 32 を超える量化子は、コード生成の前に resolver が拒否します。
長さの変わる層は callback で固定の大きさしか進められないので、parser machine を持たない可変長の層の繰り返しは `ErrNotImplemented` です。

## 6.3 callback が書き戻す cursor を mask する

callback が cursor を ctx に書き戻すときは、`bpfloop.go` の `storeCallbackCursor` を使います。
この関数は cursor の複製に `callbackCursorMask` の `0x3ff` を AND し、その複製を書き込みます。
書き戻す前の cursor はどの場所でも `ScratchBufSize` 以下であることを確認してあるので、値は変わりません。
verifier から見ると、AND した値は register の id、他の register との定数差、下限を持ちません。
そのため、option の種類や反復の回数だけが違う状態が合流し、verifier の処理量が増えません。

判断の背景と測定は [ADR 0003](adr/0003-mask-bpf-loop-cursor.md) にあります。
CI の各 kernel では、`pkg/kunai/dsltest` の `TestVerifierStats` が処理量を見張ります。

## 6.4 parser machine を命令に下ろす

parser block が 1 つの state で primary を取り出して accept するだけではない場合、loader は `vocab.ParseStateMachine` を作ります。
`parser_state.go` の `genParserMachine` は state ごとに基本ブロックを生成します。

| 遷移 | 命令 |
|---|---|
| `accept` | 層の done landing へ飛ぶ `Ja` です。 |
| `reject` | `dsl_reject` へ飛ぶ `Ja` です。 |
| 別の state への直接の遷移 | その state の label へ飛ぶ `Ja` です。 |
| `transition select` | キーを読み、case ごとに比較して分岐する命令列です。キーの読み方は `parser_select.go` の `selectAddr` が決めます。 |
| 自分自身に戻る遷移 | `emitSelfLoop` が bpf_loop の callback に変換します。 |
| 複数の state を回って戻る loop | `emitMultiStateSelfLoop` が bpf_loop の callback に変換します。 |

入口の state は次の順に命令を生成します。

1. 親からの dispatch を `emitEntryDispatch` で生成します。
2. layer-entry slot に R4 を書き込みます。
3. `@kunai_writeback` がある場合は write-back slot を、`NeedsRuntimeOffset` がある場合は entry slot を書き込みます。
4. `emitDynamicAuxSentinelInit` が、option の位置の slot を -1 に、push の数と累積の slot を 0 にします。option-validity slot は 1 にします。
5. `emitCounterSlotInit` が ParserCounter の slot を 0 にします。
6. state の本体を生成します。

optional な層では、手順 4 の初期化と write-back slot への 0 の書き込みを dispatch より前に生成します。
層が無かった経路でも、slot を読む命令が定義済みの値を見るためです。

自分自身に戻る state は 1 回目の反復を main の命令列で state の本体として実行します。
遷移が自分自身を指すときは loop の入口へ進み、`emitSelfLoop` が残りの反復を callback にして bpf_loop を呼びます。
反復の上限は protocol の `MAX_DEPTH` で、`bpfLoopChainCap` を超えると `ErrNotImplemented` になります。
IPv6 の拡張ヘッダや GTP の拡張ヘッダがこの形です。

parser machine を持つ層の繰り返しでは、`genStaticMachineChain` が instance ごとに 1 つの machine を並べます。
上限の無い量化子は `MAX_DEPTH` の数の instance に置き換え、上限は `staticMachineChainCap` の 8 です。

2 個目以降の instance は、前の instance が layer-entry slot に残した先頭から、自分自身への dispatch を確認します。
外れた場合は chain の終わりとなり、slot は最後に一致した instance の値のまま残ります。
各 instance の option の walk は自分の bpf_loop を持つので、bpf_loop は入れ子になりません。

machine の最後には done landing を置き、すべての経路がここで合流します。
SRv6 のように要素の数を数える walk では、`emitAuxWalkTailReanchor` が done landing のあとで R4 を次の header の位置に置き直します。

## 6.5 vocab の 8 つの機構を生成側から見る

vocab が可変長の構造を宣言する機構は 8 つあります。
次の表は、各機構の宣言と、それが生成する関数を示します。
宣言の書き方は [P4 で新しいプロトコルを追加する §7](dsl-vocab-authoring.md#7-可変長構造でどの機構を選ぶか) にあります。

| 機構 | 宣言 | 同梱の例 | 生成の入口 |
|---|---|---|---|
| 1 | state の `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` | nsh | `parser_trail.go` の `emitVariableTrail` |
| 2 | `<SELF>_CHAIN_END_<FIELD>` と `<SELF>_MAX_DEPTH` | mpls | `bpfloop.go` の `chainEndCheck` と `chainEndRequire` |
| 3 | state が自分自身へ遷移する parser block | ipv6、gtp の拡張ヘッダ | `parser_loop.go` の `emitSelfLoop` |
| 4 | `out h_t[N] name` のスタックと、push する state | srv6 の segment | `codegen.go` の `emitStackEntryAddress` と `emitAuxWalkTailReanchor` |
| 5 | `out h_t name` と、select による gating | gtp の opt | `codegen.go` の `emitAuxGating` |
| 6 | `<SELF>_OPT_FLAGS_BYTE_OFFSET`、`<SELF>_OPT_TRIGGER_<NAME>`、`<SELF>_OPT_LEN_<NAME>` | gre | `codegen.go` の `emitFlagTriggers` |
| 7 | lookahead の kind で分岐して戻る multi-state loop | tcp の option | `parser_loop.go` の `emitMultiStateSelfLoop` |
| 8 | `ParserCounter` で残りを数える loop | ipv4 と geneve の option、srv6 の segment | `parser_counter.go` と `parser_loop.go` |

### Mechanism 1 で primary header の後ろの trailer を飛ばす

primary の field から長さを求める `pkt.advance` は、`parser_trail.go` の `emitVariableTrail` が展開します。
loader が field のバイト位置、mask、shift、倍率、引く値を求め、codegen は `((byte & mask) >> shift) * scale` から引く値を引いて R4 に足します。
値が引く値を下回るときは失敗とし、足したあとの R4 を `ScratchBufSize` と scratch の末尾の両方と比較します。
同じ計算を、inline では `emitVariableTrailInline`、callback の中では `emitVariableTrailCallback` が生成します。
trailer の中身は field として読めません。

### Mechanism 2 で同じ header の chain を終える

`<SELF>_CHAIN_END_<FIELD>` は、取り出した header の field が値と等しいときに chain を終えます。
静的な展開でも bpf_loop の callback でも、`chainEndCheck` が終端の検査を生成し、量化子の上限で終端していなければ `chainEndRequire` が拒否します。
`<SELF>_MAX_DEPTH` は上限の無い量化子の反復の上限です。

### Mechanism 3 で 1 つの state が自分に戻る loop を回す

1 回目の反復は main の命令列にあり、`emitSelfLoop` が残りの反復の callback を作ります。
callback は state の extract と遷移を生成します。
自分に戻る遷移では 0 を返して継続し、accept では 1 を返します。
reject、パケットの末尾で切れた header、不正な長さでは、ctx の `offset` に -1 を書いて 1 を返します。

loop の後ろでは、cursor が `ScratchBufSize` を超えていれば main の命令列がパケットを reject し、そうでなければ done landing へ跳びます。
ほかの state へも遷移する self-loop、counter 操作や `pkt.advance` を持つ self-loop はコンパイルできません (`ErrNotImplemented`)。

### Mechanism 4 で aux header の stack を読む

スタックの要素の位置は、静的な添字なら `emitStaticStackEntryAddress`、実行時の添字なら `emitStackEntryAddress` が求めます。
実行時の添字は、読んだ値をスタックの容量と要素の数の両方と比較してから使います。

SRv6 の segment は `pc.set((bit<8>)(hdr.last_entry + 1))` で要素の数を数え、`consume_seg` が 1 つずつ push します。
loader の `countedPushWalk` が、counter の値とちょうど同じ数の要素を push する walk としてこの形を見分けるので、`any` と `all` は `last_entry + 1` を要素の数として使います。
walk のあと、`emitAuxWalkTailReanchor` が R4 を `layer_entry + 8 + (last_entry + 1) * 16` に置き直します。
TLV を持つ SRH では segment の列の末尾が次の header にならないので、その後ろの層には届きません。

### Mechanism 5 で flag に gate された単発の aux を読む

loader の `computeAuxLayouts` が、aux を取り出す state に至る select の条件を `AuxGating` として求めます。
`emitAuxGating` は、field を読む前に primary のフラグを読んでこの条件を検証し、満たさなければ atom を偽にします。
`gtp.opt.exists` は、この条件そのものを検証します。

### Mechanism 6 で flag ごとの optional field を飛ばす

`emitFlagTriggers` は、primary を進めたあとでフラグのバイトを R5 に 1 回読みます。
trigger ごとにビットを調べ、立っていれば bounds を確認して `OPT_LEN_<NAME>` のバイト数だけ R4 を進めます。
この機構と自明でない parser block は、loader の `validateLayoutExclusivity` が同じ protocol で使わせません。

### Mechanism 7 で TLV の option を walk する

entry の state が lookahead の kind で分岐し、各 sibling の state が option を取り出して entry に戻る形です。
`vocab.IsMultiStateLoopEntry` がこの形を見つけ、`vocab.MultiStateLoopAbsorbedStates` が sibling を entry の callback に取り込みます。
`emitMultiStateSelfLoop` は bpf_loop を呼び、`emitMultiStateCallback` が callback を作ります。

`emitKindLoad` は kind のバイト数だけをパケットの末尾まで読み、収まらない kind はほかの kind と同じ分岐に進みます。
inline の 1 回目が無いので、反復の上限は `MAX_DEPTH + 1` で、`parserTLVLoopCap` の 64 を超えると `ErrNotImplemented` になります。
同梱の tcp.p4 の entry は `pc.is_zero()` と lookahead の組で分岐するので、Mechanism 8 の counter の扱いも当てはまります。

callback は kind で分岐する前に `emitDynamicAuxSlotPrelude` を置きます。
この prelude は kind のバイトを読み、読まれる option の kind と一致すれば、その option の dynamic aux slot に現在の cursor を書き込みます。
slot に書く値が kind のバイトだけで決まるので、verifier はどの case を通ったかと、どの slot を書いたかの組み合わせを反復ごとに追いません。
2 つ以上の option を等値で比べる形では、prelude の代わりに `emitAccPrelude` が結果のビットを 1 つの slot に集めます。

walk の中で長さの不正を見つけると、callback は拒否の値を書いて終了します。
header が長さを宣言する領域の walk では、拒否を `<layer>_malformed_<state>` の landing で受け取ります。
この landing は option の slot を -1 に戻し、option-validity slot を 0 にして、R4 を領域の終わりに置きます。
領域はパケットが loop に入った位置から始まり、そのときの counter の値だけ続きます (`emitRegionEnd`)。パケットに収まるかどうかの検査は walk の前に残るので、そちらの失敗は拒否です。

### Mechanism 8 で ParserCounter が数える領域を walk する

`ParserCounter` は parser block が宣言する残りの数です。
`parser_counter.go` が、counter の操作を次のように変換します。

| 操作 | 命令 |
|---|---|
| machine の入口 | `emitCounterSlotInit` が counter の slot を 0 にします。 |
| `pc.set(...)` | `emitCounterSetValue` が primary のバイトから値を計算し、slot に書きます。 |
| `pc.decrement(N)` | slot を読み、N を下回れば失敗し、N を引いて書き戻します。aux の field や lookahead のバイトを引く形もあります。 |
| `select(pc.is_zero())` | slot が 0 かどうかで分岐します。 |

entry の select のキーは、`pc.is_zero()` だけか、`pc.is_zero()` と lookahead の組です。
`emitMultiStateDispatch` は、前者を `emitMultiStateCounterDispatch` に、後者を `emitMultiStateCounterKindDispatch` に振り分けます。

counter をキーに持つ walk で、その層の option を読む式が 1 つもなければ、`canFallbackToBulkAdvance` が真になります。
このとき `emitCounterDrivenBulkAdvance` は bpf_loop を呼ばずに、`pc.set` と同じ式で計算した長さだけ R4 を進めます。
parser が `pc.set` と loop の間で extract、読み飛ばし、decrement のいずれかをする場合は、counter の値だけ進めます。
`.options.valid` を読む層と、失敗を拒否にする領域を持つ層では、walk の結果が必要なのでこの置き換えをしません。
要素の数を数える SRv6 の walk は例外で、置き換えたうえで `emitAuxWalkTailReanchor` が R4 を決めます。

次の 2 つの式では、前者は bpf_loop を呼ばず、後者は TCP の option の walk に bpf_loop を使います。

```
eth/ipv4/tcp[dport==443]  # compile できる
eth/ipv4/tcp where tcp.options.MSS.value == 1460  # compile できる
```

## 6.6 反復の上限を一覧する

walk と展開の上限は次の定数で決まります。

| 定数 | 値 | 場所 | 意味 |
|---|---|---|---|
| `staticChainCap` | 4 | `codegen/chain.go` | 固定長の層を静的に展開する `{n,m}` における m の上限です。 |
| `staticMachineChainCap` | 8 | `codegen/chain.go` | parser machine の層を展開するときの instance 数の上限です。 |
| `bpfLoopChainCap` | 32 | `codegen/bpfloop.go` | bpf_loop の chain の反復回数、1 つの state の self-loop の深さ、`any` と `all` の bpf_loop の容量の上限です。 |
| `parserTLVLoopCap` | 64 | `codegen/parser_loop.go` | multi-state loop の反復回数の上限で、`MAX_DEPTH + 1` と比較します。 |
| `staticAuxCap` | 2 | `codegen/where_auxloop.go` | `any` と `all` を常に静的に展開するときの容量の上限です。 |
| `DefaultMaxDepth` | 8 | `vocab/model.go` | `<SELF>_MAX_DEPTH` を宣言しない protocol の反復回数の上限です。 |
| `maxDepthCap` | 64 | `vocab/loader.go` | loader が受け付ける `<SELF>_MAX_DEPTH` の上限です。 |

loader は `MAX_DEPTH` を 64 まで受け付けますが、codegen は使う場所ごとに上記の上限で拒否します。

</div>
