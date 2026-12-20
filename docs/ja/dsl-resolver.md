# 3. 名前を解決して IR を作る

<div class="guide-body">

[コンパイラの全体図に戻る](dsl-internals.md)

ここでは、`resolve` が AST を vocab に束ね、codegen がそのまま使える IR を作る流れを説明します。
型の規則そのものは [Kunai DSL の型と演算の規則を引く](dsl-types.md) にあり、ここでは関数の分担を示します。

## 3.1 resolver の入口と Options を知る

`resolve.Resolve(f, vocab, allowedActions)` は、`Options` を空にして `ResolveWithOptions` を呼びます。
`Compile` から呼ばれる `CompileWithVocab` は `ResolveWithOptions` を直接呼び、`allowedActions` に `caps.Lang.Action` を渡します。

| 引数 | 意味 |
|---|---|
| `allowedActions` | `where action == NAME` で使える名前です。nil なら action atom はすべてエラーになります。 |
| `Options.StrictArithLint` | 既定では報告しない桁あふれの疑いを、エラーにします。`Compile` は使いません。 |
| `Options.PacketStartsAtL3` | パケットが L3 から始まるホストであることを示し、chain の根に関する警告の向きを変えます。 |

## 3.2 resolveFilter の処理順をたどる

`resolveFilter` は次の順に処理します。

1. 層を先頭から `resolveLayer` で解決します。各層には直前の層を親として渡します。
2. `checkChainShape` が、型の規則が除外する chain の形を拒みます。先頭の alternation や optional な層、親との dispatch が無い alternative などです。
3. 1 つの protocol に付いた label が `MaxLabelInstancesPerProto` の 2 を超えないかを検証します。
4. `resolveWhere` が where 節を、`resolveCapture` が各 capture 節を解決します。
5. `ir.Program` を組み立て、`addChainRootWarning` が chain の根について警告を加えます。
6. `checkRuntimeParents` が、実行時に親になりうるすべての層から dispatch があることを検証します。
7. `dropEmptyLayers` が `{0,0}` の層を取り除き、後ろの層の dispatch を選び直します。
8. `addUnreachableChainWarning` と `addShadowedAlternativeWarning` が警告を加えます。
9. `markRuntimeOffsetLayers` が `LayerPos` を振り、実行時の位置を保存すべき層に `NeedsRuntimeOffset` を立てます。
10. `markCascadeParents` が、dispatch を決めるために存在を確認する optional な層にも `NeedsRuntimeOffset` を立てます。

警告は `Program.Warnings` に入り、codegen が `Output.Warnings` にコピーします。

## 3.3 層を vocab に束ねて dispatch を選ぶ

`resolveLayer` は `r.vocab[al.ProtoName]` で `ProtocolSpec` を引き、無ければ `unknown protocol` のエラーにします。
続けて角括弧の述語を `resolveBracketPredicate` で解決し、親があれば dispatch を選びます。

dispatch は親の層から子の層へ移るときの検査です。
`selectDispatch` は子の `SelectDispatchConst(parentName)` を呼び、親の名前を持つ const を探します。
`SelectDispatchConst` は Field dispatch を NoCheck dispatch より優先します。
const が無く、子の `IsSelfValidating` が真なら、`DispatchSelfValidating` を合成します。
どれも無ければ `no dispatch constant for` のエラーにします。

| `vocab.DispatchType` | 意味 | 境界で出す命令 |
|---|---|---|
| `DispatchField` | 親の field が const の値と等しいことを検証します。 | 親の field を load して比較します。 |
| `DispatchNoCheck` | 検査せずに次の層とみなします。 | 出しません。 |
| `DispatchSelfValidating` | 子の parser block の select が自分で検証します。 | 必須の層では出しません。optional な層では `emitSelfValidationProbe` が検証の field を先に調べます。 |

親が alternation のときは `selectAltParentDispatch` が、選択肢ごとの const を集めます。
種類、field、値、幅、`AltValues`、`RequiredMask` がすべて一致すれば、1 つの検査で済む選択になり、`IsAltDiverged` は偽になります。
一致しなければ `IsAltDiverged` を立て、codegen は一致した選択肢の番号で検査を選びます。
このとき、Field dispatch 以外の選択肢が混じると、`alternation alts disagree on dispatch` のエラーになります。

alternation の入れ子は `flattenAltMembers` が平らにします。
量化子の付いた内側の alternation は平らにせず、`checkChainShape` が拒みます。
alternation の選択肢に `in @set` があると、`resolveAlternation` がエラーにします。

## 3.4 ラベルと自動番号を登録する

`resolveLayer` は、同じ protocol の中で何番目の層かに `Index` を振ります。
`@label` が付いていれば、その名前で `labels` に登録します。
protocol 名と同じ label と、同じ label の重複はエラーです。
すべての層は label の有無にかかわらず `autoKey` の `<proto>#<Index>` でも登録されます。
この表が `Program.LabelTable` になります。

lexer は `#` を受け付けないので、式から `<proto>#<Index>` は書けません。
where 節の field path の先頭は `lookupByQualifier` が解決します。
`labels` にある名前ならその層を返します。protocol 名の場合は、chain にその protocol が 1 つしかなく、繰り返さない量化子のときに限り、その層を返します。
2 つ以上ある場合や繰り返しうる場合は、label を付けるよう促すエラーになります。

## 3.5 フィールド参照を解決して型を検査する

where 節の field path は、`resolveQualifiedField` が `ir.FieldRef` に変換します。
末尾の bit-slice はいったん `detachTrailingSlice` で外してから解決し、`attachSlice` で付け直します。
path は `.` で区切られた 2 個から 5 個の部分からなり、その形によって次のように分かれます。

| path | 解決する関数 | 対象 |
|---|---|---|
| `<layer>.<field>` | `resolvePrimaryField` | primary header の field です。 |
| `<layer>.<aux>.<field>` | `resolveAuxField` | 単発の aux header の field です。 |
| `<layer>.<aux>[i].<field>` | `resolveAuxStackField` | aux header の stack の要素です。添字は静的な整数か、同じ層の field です。 |
| `<layer>.<aux>.<field>` を `any` や `all` の中で書く形 | `resolveAuxStackIterField` | 添字を書かない stack の要素で、反復の対象になります。 |
| `<layer>.<option セグメント>.<NAME>.<field>` | `resolveOptionField` | TLV の walk が見つけた option の field です。`<field>` が `exists` なら存在の判定になります。 |
| `<layer>.<option セグメント>.<NAME>.<stack>[i].<field>` | `resolveOptionStackField` | option の中の stack の要素です。 |

`<option セグメント>` の既定は `options` で、`@kunai_option_segment` で変えられます。
`<NAME>` は小文字に変換して parser block の out parameter と照合します。

`FieldRef` は `Layer`、primary の `Field`、aux の場合の `Aux`、bit-slice の `Slice` を持ちます。
`AuxRef` は、out parameter の名前、header の名前、層の先頭からの位置、大きさ、gating、field の bit 位置を持ちます。stack の添字を表す `StackIndex` と、option の中の stack の場合の `OwnerOption` も持ちます。

型の検査は `resolve/typing.go` にあります。
`checkLiteralWidthShape` は network literal と field の幅が一致することを、`checkBracketIntFit` は整数の値が field の幅に収まることを検証します。
`checkArithCondition` は算術式の幅を検査します。`tryDesugarMultiLDXSliceCmp` は、1 回の load では読めない幅の slice の比較を、load の幅ごとの比較の `and` と `or` に書き換えます。
`lintArithCondition` は、`Options.StrictArithLint` のときに桁あふれの疑いをエラーにします。
型のエラーの文面は `resolve/typing_errors.go` に集めてあり、`typing_errors_test.go` が [Kunai DSL の型と演算の規則 §8](dsl-types.md#8-型エラー一覧) の一覧と照合します。

名前付き定数は、型の検査の前に整数へ置き換えます。
定数の表は `vocab.Field.Enum` にあり、`vocab.FieldFromP4` が primary、aux、stack、option のどの field にも同じ表を付けます。

角括弧の値は `namedConstValue` が置き換えます。IR には整数の `ast.Value` を新しく作って入れ、AST の識別子は書き換えません。
where 節は比較 1 つが単位で、`resolveArith` が修飾つきの field と修飾の無い名前を `constScope` に集め、`bindNamedConsts` が値を入れます。
比較の中の field は、bit-slice が無く、同じ定数の表を持つ必要があります。規則は [Kunai DSL の型と演算の規則 §4.8](dsl-types.md#48-名前付き定数) にあります。

parser と resolver は文法としては正しいものの生成できない形に対して `Unsupported` を立てます。
field の列を取る capture の文面は `resolveCapture` が入れます。
codegen の `checkUnsupported`、`genPredicate`、`computeCapture` がその文面を `ErrNotImplemented` で包んで返します。

## 3.6 IR の形を例で確かめる

IR は `pkg/kunai/ir/ir.go` で定義されています。
`Program` は `Layers`、`Where`、`Captures`、`LabelTable`、`Warnings`、`Pos` を持ちます。
`LayerInstance` は `Spec`、`Label`、`Index`、`LayerPos`、`Predicates`、量化子の `Quant`、`RangeMin`、`RangeMax`、`Dispatch`、`Alternation`、`Unsupported`、`NeedsRuntimeOffset`、`Pos` を持ちます。
alternation の層は `Spec` を持たず、選択肢を `Alternation` に並べます。

次の式を例にします。

```
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp[dport==443] where outer.dst == inner.src
```

図[-@fig:kunai-resolve]の番号は `Program.Layers` の添字です。
`outer` は 1 番、`inner` は 4 番の層を指します。

![外側と内側の IPv4 を層番号で区別し、宛先と送信元を比較する](../figures/svg/kunai-resolve-ja.svg){#fig:kunai-resolve width=140mm}

resolver が作る IR の要点は次のとおりです。

```
Program
├─ Layers
│   [0] eth   Index=0 LayerPos=0 Dispatch=nil
│   [1] ipv4  Index=0 LayerPos=1 Label="outer" Dispatch=DispatchField(KUNAI_IPV4_ETH_ETHERTYPE)
│   [2] udp   Index=0 LayerPos=2 Dispatch=DispatchField(KUNAI_UDP_IPV4_PROTOCOL)
│   [3] gtp   Index=0 LayerPos=3 Dispatch=DispatchField(KUNAI_GTP_UDP_DPORT)
│   [4] ipv4  Index=1 LayerPos=4 Label="inner" Dispatch=DispatchSelfValidating
│             NeedsRuntimeOffset=true
│   [5] tcp   Index=0 LayerPos=5 Dispatch=DispatchField(KUNAI_TCP_IPV4_PROTOCOL)
│             Predicates=[PredCmp dport == 443]
├─ Where  WAtomArith  ArithL=FieldRef{Layer=[1], Field=dst}  Op=CmpEq
│                     ArithR=FieldRef{Layer=[4], Field=src}
└─ LabelTable  outer, inner, eth#0, ipv4#0, ipv4#1, udp#0, gtp#0, tcp#0
```

gtp は ipv4 を指す const を持たないので、内側の ipv4 は parser block の `transition select(hdr.version)` による `DispatchSelfValidating` になります。
外側の ipv4 と gtp は parser machine を持ち、長さは実行時に決まります。
そのため where 節が読む内側の ipv4 には `NeedsRuntimeOffset` が立ち、codegen はこの層の先頭位置を stack の slot に保存します。
外側の ipv4 は位置が静的に決まるので、印は立ちません。

## 3.7 エラーの型と典型的なメッセージを知る

ここでは、各段が返すエラーの型、位置の付け方、利用者がよく見るメッセージをまとめます。
`.p4` の読み込みで出るエラーは [P4 で新しいプロトコルを追加する §9](dsl-vocab-authoring.md#9-loader-と-codegen-が-reject-するものを知る) にあります。

| 型 | 返す段 | 位置 |
|---|---|---|
| `*lexer.SyntaxError` | lexer、parser | `File`、`Pos`、`Message`、`Hint` を持ちます。`parser.SyntaxError` は同じ型の別名です。 |
| `*resolve.ResolveError` | resolver | `lexer.SyntaxError` の別名で、同じ形の位置情報を持ちます。 |
| `*codegen.PositionedError` | codegen | `Pos` と `Wrapped` を持ち、`Unwrap` で中のエラーを返します。 |
| `codegen.ErrNotImplemented` | codegen | 型は正しいものの codegen が扱わない形です。理由を付けて包まれます。 |
| `codegen.ErrVlanInMetadata` | codegen | VLAN tag を metadata に持つ host で、外側の vlan か qinq の層を必須にした型エラーです。`ErrNotImplemented` を包みません。 |

位置は `ast.Position` の行と列で、`Error` は `1:29: ...` のように先頭に付けます。
`SyntaxError.Error` は `Hint` を含めないので、表示する側が別に出します。

codegen は `withPos` で位置を付けます。
`withPos` は、エラーの連鎖にすでに `PositionedError` があれば何もしません。
そのため、述語ごとに付けた位置が `genLayer` や `genCondition` の外側の位置で上書きされず、最も内側の位置が残ります。
`Pos` の行が 0 の `PositionedError` は、メッセージだけを表示します。
呼び出し側は `errors.Is(err, codegen.ErrNotImplemented)` で実装の上限を見分けられます。

resolver が返す典型的なメッセージは次のとおりです。

| メッセージの要旨 | 意味 |
|---|---|
| `unknown protocol "foo"` | vocab に無い protocol 名です。 |
| `no dispatch constant for "foo" under "udp"` | 親から子への Field と NoCheck の const がなく、子の自己検証もありません。親が alternation なら `under alternative "..."` になります。 |
| `repeated foo needs a dispatch constant under itself` | 2 回以上繰り返せる量化子に、自分自身への dispatch がありません。 |
| `alternation alts disagree on dispatch for "tcp" and at least one alt uses ... dispatch` | 選択肢ごとの dispatch が揃わず、Field dispatch 以外が混じっています。 |
| `label "x" collides with protocol name`、`duplicate label "x"` | label の名前が protocol 名と同じか、重複しています。 |
| `protocol "ipv4" has 3 labeled instances; MVP supports up to 2` | 1 つの protocol に付けた label が多すぎます。 |
| `unknown label or protocol "x"`、`protocol "x" is ambiguous` | where 節の field path の先頭を 1 つの層に特定できません。 |
| `` `action == X` is not available on this host `` | host が `Lang.Action` を渡していません。 |
| `tcp.flags has no named constant "X" (enum tcp_flags_t declares: ...)` | field の enum にその名前がありません。宣言された名前が続きます。 |
| `tcp.dport has no named constants, so "X" is not a predicate value for it` | 角括弧で、型が enum ではない field の値に名前を書きました。 |
| `"dport" is not a field reference (a field in a where clause is qualified: ...), and tcp.sport has no named constants it could stand for` | where 節の比較で、型が enum ではない field の隣に修飾の無い名前を書きました。多くは field の修飾を忘れたものなので、`tcp.dport` と書きます。 |
| `named constant "X" cannot be used with the bit-slice tcp.flags[0:4]` | bit-slice と名前付き定数を比べました。整数で書きます。 |
| `named constant "X" is ambiguous: tcp.flags and icmp.type ...` | where 節の 1 つの比較に、定数の表が異なる field があります。 |

parser が返す典型的なメッセージは次のとおりです。

| メッセージの要旨 | 意味 |
|---|---|
| `'in' is only valid in bracket predicates` | where 節に `in` を書きました。 |
| `chained comparison not supported; use 'and' to combine` | 整数の比較を続けて書きました。 |
| `ordered comparison < not allowed for network literals` | network literal に順序の比較を使いました。 |
| `label "X" collides with a reserved action symbol` | host の action 名と同じ label です。 |

codegen が `ErrNotImplemented` で返す典型的なメッセージは次のとおりです。
上限の値は [§7.1](dsl-limits.md#71-上限と-errnotimplemented-の一覧を引く) の表にあります。

| メッセージの要旨 | 意味 |
|---|---|
| `alternation with N alts exceeds MVP cap 4` | 選択肢が `altCountCap` を超えました。 |
| `{1,9} on "ipv4" unrolls to 9 parser machines, more than the 8 supported` | parser machine の層の繰り返しが `staticMachineChainCap` を超えました。 |
| `chain "vlan" max iterations N exceeds verifier-safe cap 32` | 固定長の層の繰り返しが `bpfLoopChainCap` を超えました。 |
| `parser machine P self-loop depth N exceeds cap M`、`multi-state self-loop depth N exceeds cap M` | parser machine の loop の反復が上限を超えました。 |
| `callback "..." has N branch instructions (threshold 64)` | bpf_loop の callback の分岐が `callbackBranchThreshold` を超えました。 |
| `select key ... is N bits; MVP supports up to 8` | parser machine の select の field のキーが 8 bit を超えます。 |
| `variable-trail select with N keys exceeds stash slots` | 退避する select のキーが `stashKeySlots` の 3 つを超えます。 |
| `variable-trail scale N is not a power of two` | 可変長の tail の倍率が 2 の冪ではありません。 |
| `... end N bytes past the 512-byte BPF stack` | stack plan の slot が BPF stack に収まりません。 |
| `field-list capture is not yet implemented` | `Unsupported` が立った形です。 |
| `` `in @x` needs a host that supports set matching `` | host が `Lang.SetSlots` を渡していません。 |

型のエラーの一覧は [Kunai DSL の型と演算の規則 §8](dsl-types.md#8-型エラー一覧) にあります。

</div>
