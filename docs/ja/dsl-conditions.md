# 5. 条件式を命令に下ろす

<div class="guide-body">

[コンパイラの全体図に戻る](dsl-internals.md)

この節では、角括弧の述語、where 節、`any` と `all`、action atom の生成方法を説明します。

## 5.1 角括弧の述語を生成する

角括弧の述語は `codegen/predicate.go` の `genPredicate` が生成します。
述語は層の検査の一部で、失敗すると `dsl_reject` へ跳びます。
`genPredicate` は、stack の静的な添字が取り出した要素の数を超えていないかの検査を先に置き、`PredKind` に応じて次の関数を選びます。

| 述語 | 関数 | 生成の要点 |
|---|---|---|
| 整数との比較 | `emitIntPredicate` | `==` と `!=` は byte 反転した定数と比較します。順序の比較は値を数値に直して比較します。 |
| IPv4 | `emitIPv4Predicate` | 4 byte を 1 回読んで比較します。順序の比較は `emitOrderedWireCmp` が値を host order に直してから比較します。 |
| IPv4 の CIDR | `emitIPv4CIDRPredicate` | 読んだ値に byte 反転した mask を AND し、byte 反転した prefix と比較します。 |
| IPv6 | `emitIPv6Predicate` | 8 byte ずつ 2 回読んで比較します。順序の比較は上位の 8 byte で決まらなければ下位の 8 byte を比較します。 |
| IPv6 の CIDR | `emitIPv6CIDRPredicate` | 8 byte の半分ごとに mask して比較します。 |
| MAC | `emitMACPredicate` | 4 byte と 2 byte に分けて比較します。順序の比較も同じ 2 つに分けて比較します。 |
| `in [...]` | `emitInPredicate` | 整数、範囲、IPv4、CIDR は 1 回読んで比較を並べます。IPv6 と MAC は `emitInAddrList` が要素ごとに読みます。 |
| `in @set` | `emitInSetPredicate` | field を host の slot に書き込むだけで、判定には影響しません。[host ABI リファレンス](host-abi-reference.md#53-extractions-で-set-の-key-を受け取る) で説明します。 |
| `options.valid` | `genPredicate` の中 | option-validity slot が 0 なら拒否します。 |

`ipv4[src==10.0.0.0/8]` の比較は、`And R3, 0xff` と、10 を置いたレジスタとの比較になります。
どちらも byte 反転した値です。

parser machine を持つ層では、`splitPredicates` が述語を walk の前と後ろに分けます。
walk が見つける option を読む述語は、位置が決まってから評価するため walk の後ろに回します。

## 5.2 where 節を短絡評価する

where 節は `codegen/where.go` の `genCondition` が生成します。
各ノードは、真なら次の命令へ進み、偽なら渡された失敗の label へ跳ぶ形で生成します。

- `genAnd` は左辺と右辺を同じ失敗の label で続けて生成します。
- `genOr` は左辺の失敗の label を右辺の入口にし、左辺が真なら `Ja` で右辺を飛ばします。
- `genNot` は内側を専用の成功の label で生成し、内側が真なら失敗の label へ跳びます。

label は `dsl_or_right_<n>` のように番号付きで振るので、同じ形が何度現れても衝突しません。
absent になりうる層の field を読む atom は、層の存在を先に確認し、無ければ atom を偽にします。

## 5.3 算術の途中結果を退避する

算術式は構文木を下から評価し、結果を R3 に残します。
2 項演算は左辺を評価して `arithStackSlot(depth)` に退避し、右辺を評価してから左辺を R5 に読み戻して計算します。
深さは `maxArithDepth` の 16 までで、超えると `ErrNotImplemented` になります。
`Bool == Bool` は入れ子ごとに 1 段を使うので、その中の算術はその分だけ浅くなります。
128 bit の値は 2 つの 64 bit に分けて扱い、`genArithCompare128` などが stack を介して上位と下位を受け渡します。

## 5.4 実行時の位置から field を読む

where 節は層の先頭を `layerAnchorFor` で求めてから field を読みます。

| anchor | 使う場面 | 読み方 |
|---|---|---|
| `absAnchor` | 層の位置が静的に決まるとき | R0 に静的な prefix の長さを足して読みます。 |
| `slotAnchor` | 層に `NeedsRuntimeOffset` が立っているとき | entry slot から先頭の位置を読み、R0 に足して読みます。 |
| `r4Anchor` | 層を処理している最中の述語 | R4 からの相対で読みます。 |

長さの変わる層が無い式は、すべて `absAnchor` で読むので slot を使いません。

walk が見つけた option の field は、`genArithFieldLoad` から `emitScalarFieldLoad` を通して読みます。
`dynamicOffsetSlotFor` が option の位置を持つ slot を返し、読み出し側では slot の値を R3 に読み込み、`dynamicAuxSentinel` の -1 なら atom を偽にします。
-1 でなければ、その位置に field の offset を足して `boundedScalarLoad` で読みます。
slot は parser machine の入口で `emitDynamicAuxSentinelInit` が -1 にし、walk が option を見つけたときにその位置で上書きします。

## 5.5 any と all を展開する

図[-@fig:kunai-quantifiers]では、3 個のセグメントのうち 2 個目だけが `fc00::1` に一致します。
`any` は最初の一致で真に、`all` は最初の不一致で偽になります。
どちらも 3 個目のアドレスを比較しません。

![同じ SRv6 セグメント列で any は 2 要素目、all は 1 要素目で判定が決まる](../figures/svg/kunai-quantifiers-ja.svg){#fig:kunai-quantifiers width=140mm}

`any(...)` と `all(...)` は aux header の stack の要素ごとに中の条件を評価します。
対象の stack は resolver の `findQuantTarget` が決め、`Condition.QuantTarget` に入ります。
生成の方法は 2 つあり、`where_auxloop.go` の `useBpfLoopAuxWalk` が条件の形に応じて選びます。

| 方法 | 関数 | 選ばれる形 |
|---|---|---|
| 静的な展開 | `genQuantUnroll` | 下の bpf_loop の条件に当てはまらないすべての形です。 |
| bpf_loop | `genQuantBpfLoop` | stack の容量が `staticAuxCap` の 2 を超え `bpfLoopChainCap` の 32 以下で、中の条件が反復の要素の field と network literal の `==` 1 つだけの形です。さらに、その field が byte の境界にあり、要素の数を実行時に読めて、push の数で数える stack ではないことが条件です。 |

静的な展開は、実行時に取りうる要素数の上限 (`quantUnrollBound`) と容量の小さい方の数だけ中の条件を複製し、各回の要素の添字を `rebindIterator` で固定します。
要素の数を実行時に読める stack では、各回の前に `emitCountGuard` が添字と要素の数を比較し、範囲外の回を飛ばします。
push の数で数える stack は `StackPushBound` まで、option の長さや primary header の byte で数える stack はその 1 byte の表現上限までに複製の数を絞ります。
`any` は中の条件が真になった回で成功の label へ跳び、`all` は偽になった回で失敗の label へ跳びます。

bpf_loop には反復回数の上限としてスタックの容量を渡します。
ctx の `offset` を結果の flag に使い、main の命令列が 0 にしてから呼びます。
callback は、`any` では一致した要素で、`all` では一致しない要素で flag を 1 にします。
要素やスタックの個数の byte がパケットの外なら 2 にし、main の命令列がパケットを reject します。
option の長さの byte が外なら空のスタックです。
呼び出しのあと、`any` は flag が 0 なら、`all` は flag が 1 なら失敗の label へ跳びます。

容量が `bpfLoopChainCap` の 32 を超える stack は静的な展開になり、実行時に取りうる要素数の上限までに絞られます。
option の中の stack では、option の位置を main の命令列で確認し、option が無ければ loop を呼ばずに flag を 0 のままにします。

`all` は、header が宣言する要素の数が stack の容量を超えると偽になります。
`truncatedStackGuard` がこの比較を生成します。
absent になりうる層の stack では、`withQuantLayerGuard` が層の存在を 1 回確認し、無ければ `any` も `all` も偽にします。

次の 2 つの式はそれぞれ bpf_loop と静的な展開になります。

```
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr == fc00::1)  # compile できる
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr[0:16] == 0xfc00)  # compile できる
```

## 5.6 action atom を読む

`action == NAME` は `genActionAtom` が生成します。
host の `ActionFetcher.EmitFetch(R3)` が出力する命令列で action の値を R3 に読み込み、`JNE.Imm32` で `Lang.Action[NAME]` と比較します。
32 bit の比較なので、`TC_ACT_UNSPEC` の -1 のような負の値も R3 の下位 32 bit と一致します。
host がどの命令を返すかは [host ABI リファレンス](host-abi-reference.md#22-langcaps-で-action-と-set-を渡す) にあります。

</div>
