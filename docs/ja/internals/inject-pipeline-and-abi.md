# pkg/inject がプログラムを書き換える手順を追う

このページでは、`pkg/inject` が BPF プログラムの命令列に観測 hook を加える手順を、site の発見から命令の配置まで順に説明します。
`pkg/inject` を変更する開発者が、各段階のコードの場所と、変更の影響が及ぶ範囲を調べるために使います。
ルールの書き方は [inject-run でロード時に hook を追加する](../inject-run-guide.md) に、hook での capture は [呼び出しの観測と hook での capture](../inject-call-and-capture.md) にあります。
ロードの横取りは [pkg/syscallhook がロードを横取りする仕組み](syscallhook-supervisor.md) で、書き換えの検査は [書き換えの検査の構造](injection-verification.md) で説明します。

## 全体の流れをつかむ

1 回の変換で呼ばれる関数を順に示します。
`inject-run` は `TransformLookupRawGuarded` を呼び、ELF を入力にするライブラリの利用者は `TransformLookup` を呼びます。
どちらも `lookupTransform.run` で次の段階を順に実行します。最初に拒否した段階で終わります。
実装は [lookup_transform.go](../../../pkg/inject/lookup_transform.go) にあります。

| 順 | 段階 | 内容 |
|---:|---|---|
| 1 | `discover` | `checkExtInfo` で関数と行の metadata を確かめ、`discoverSites` で site を列挙し、site ごとに frame のスタック下限を付けます |
| 2 | `checkRequest` | 組み合わせられない option と、entry 関数にスタック下限がない要求を拒否し、entry hook と tail-call hook の名前を決めます |
| 3 | `selectGroups` | site を hook ごとの group にまとめます。`Calls` の site は `selectCalls` が別にまとめます |
| 4 | `fitSiteFrames` | spill slot が frame に収まらない group を、wrapper に移すか、skip するか、拒否します |
| 5 | `selectTailCalls` | hook を付ける `bpf_tail_call` を選びます |
| 6 | `checkHookNames` | 生成する名前の重複や、プログラム名との衝突を拒否し、`checkStackBounds` で直接の stack 参照がスタック下限より下にないことを確かめます |
| 7 | `prepareEmitter` | entry 関数の BTF から context の型を取ります |
| 8 | `spliceWithinBranchRange` | 最初の splice を行います。分岐の offset が範囲を超えたときは、call site を外してやり直します |
| 9 | `guardTailCallReachability` | tail call への到達を失う形を作るときに、kernel の probe を実行します |
| 10 | `fitStackLimits` | 呼び出しの連鎖が stack 上限を超えないように site を外します |
| 11 | `fitFuncLimit` | 関数の数が kernel の上限 256 を超えないように group を外します |
| 12 | `finish` | 残った site と hook を plan にまとめます |

splice は純粋な関数で、元の命令列を変えません。
site を外す段階はそのたびに元の命令列から splice をやり直します。
拒否はすべて `ErrRefused` を包んだエラーとして返り、入力は変わりません。

## 1 つの lookup の書き換えを見る

lookup を 1 つ持つ XDP プログラムを例に、変換の前後の命令列を比べます。
例のプログラムは次の関数を持ちます。

```c
SEC("xdp") int ingress(struct xdp_md *ctx) {
    u32 key = ctx->data;
    struct session *a = lookup(&sessions, &key);
    if (!a) return 1;
    return 2;
}
```

`TransformLookup` に、`Site: inject.LookupSelector{MapName: "sessions"}`、`HookName: "ninja"`、`Stack: inject.StackAudit{LowestOffset: -4}` を与えると、命令列は次のようになります。
`asm.Instructions` をそのまま表示したものです。

```text
ingress:
	  ; u32 key = ctx->data;
	 0: StXMemDW dst: rfp src: r1 off: -16 imm: 0
	  ; u32 key = ctx->data;
	 1: LdXMemW dst: r1 src: r1 off: 0 imm: 0
	  ; u32 key = ctx->data;
	 2: StXMemW dst: rfp src: r1 off: -4 imm: 0
	 3: MovReg dst: r2 src: rfp
	 4: AddImm dst: r2 imm: -4
	  ; struct session *a = lookup(&sessions, &key);
	 5: LoadMapPtr dst: r1 fd: 0 <sessions>
	 7: StXMemDW dst: rfp src: r2 off: -24 imm: 0
	 8: Call FnMapLookupElem
	 9: StXMemDW dst: rfp src: r0 off: -32 imm: 0
	10: JEqImm dst: r0 off: 4 imm: 0
	11: LdXMemDW dst: r1 src: rfp off: -16 imm: 0
	12: LdXMemDW dst: r2 src: rfp off: -24 imm: 0
	13: MovReg dst: r3 src: r0
	14: Call -1 <ninja>
	15: LdXMemDW dst: r0 src: rfp off: -32 imm: 0
	16: MovReg dst: r1 src: r0
	17: MovImm32 dst: r0 imm: 1
	18: JEqImm dst: r1 off: 1 imm: 0
	19: MovImm32 dst: r0 imm: 2
	  ; }
	20: Exit
ninja:
	  ; generated lookup observation hook ninja
	21: LdXMemW dst: r0 src: r1 off: 0 imm: 0
	22: JEqImm dst: r2 off: 1 imm: 0
	23: LdXMemB dst: r0 src: r2 off: 0 imm: 0
	24: JEqImm dst: r3 off: 1 imm: 0
	25: LdXMemB dst: r0 src: r3 off: 0 imm: 0
	26: MovImm dst: r0 imm: 0
	27: Exit
```

挿入した命令は次のとおりです。

- 0 は entry の context spill です。スタック下限 -4 を 8 の倍数に切り下げた -8 より下の -16 に、`r1` を保存します。
- 7 は prelude で、helper の key が入った `r2` を key slot の -24 に保存します。
- 9 から 15 は postlude です。`r0` を result slot の -32 に保存し、`r0` が 0 なら hook を飛ばし、hook を呼び、最後に `r0` を戻します。
- 21 から 27 は生成した hook です。entry 関数の直後に置きます。

元の命令は順に残り、この例では分岐の offset も変わりません。
変換前の lookup の位置は raw slot 6 で、これが site の `SitePC` です。

## site を見つける

次の関数が変換の対象になる呼び出しを列挙します。
発見は BPF をロードせず、stack の監査も要りません。

### map の呼び出しを列挙する

`DiscoverMapCallsRaw` は、1 回の `BPF_PROG_LOAD` の入力を表す `RawProgram` から、map helper の呼び出しを命令の順に列挙します。
対象は lookup、per-CPU lookup、update、delete、push、pop、peek です。`LookupSite.Op` がこれらを区別します。
`DiscoverLookupsRaw` は lookup だけを返します。
ELF を入力にする `DiscoverMapCalls` と `DiscoverLookups` も同じ処理を呼びます。

`RawProgram` の field は次のとおりです。

| field | 内容 |
|---|---|
| `Instructions` | flatten 済みで、CO-RE の relocation も済んだ命令列です |
| `Type` | プログラムの種類です。`lookupContext` (`pkg/inject/lookup.go`) が定義する 15 種のネットワーク・トンネル型を受け付けます |
| `BTF` | `prog_btf_fd` が指す BTF です |
| `FuncInfo`、`LineInfo` | kernel の wire 形式による 8 byte と 16 byte の record です。offset は raw slot で数えます |
| `Maps` | map を load する命令の即値にある fd を key にした `RawMap` です。名前、種類、key と value の大きさ、フラグ、BTF の型を持ちます |
| `Kernel`、`Modules` | kernel の BTF と、kfunc 呼び出しの fd_array の offset ごとに対応する module の BTF です。kfunc の名前と引数の型を引くために使います |

`prepareRawLookup` は、`FuncInfo` と `LineInfo` から命令に関数と行の metadata を付け直します。`r10` を超える レジスタ を持つ命令は拒否します。
`discoverSites` は、次の順に site の性質を決めます。

1. `discoverBlockStarts` が basic block の先頭を求めます。関数の先頭、分岐と呼び出しの対象、jump の次の命令が先頭になります。
2. `readOnlyPointers` が、`BPF_F_RDONLY_PROG` の map の value を指しうる レジスタ を entry 関数と subprogram 全体で追います。
3. `ctxflow.Prove` が、関数ごとに context の在りかを証明します。
4. 命令ごとに、同じ block の中で `r1` に入った `ld_imm64` の map 参照から map を特定し、site の `CtxSource`、`Reason`、`Generic` を決めます。

`CtxSource` は、hook が受け取る context の在りかです。

| 値 | 意味 |
|---|---|
| `entry` | entry 関数の site です。entry の context spill を読みます |
| `r6` から `r9` | その site で context を保持している callee-saved レジスタ です |
| `fp-N` | その site で context を保持している 8 byte の stack slot です |
| `callback:r2:fp-104` の形 | `bpf_loop` または `bpf_for_each_map_elem` の callback の site です。callback が受け取る pointer の レジスタ と、その pointer の entry frame における offset を示します |
| `pass:r5@120,saved-r1@40` の形 | context を entry から引き渡す関数の site です。site の関数から entry に向かって、関数ごとの レジスタ と開始 index を並べます |

`Reason` が空でない site は hook を付けられない理由を持ちます。
`Generic` は、`Reason` を持っていても `auto` が generic hook に送る site を示します。
`r1` が同じ block の直接の map 参照でない呼び出しと、map-in-map の lookup がこれに当たります。ほかに、XSK map、sockmap、sockhash の lookup と、sockmap、sockhash の update と delete も含まれます。

### helper と kernel 関数の呼び出しを列挙する

`DiscoverCallSitesRaw` は、map helper 以外の helper、kernel 関数、`bpf_tail_call` の呼び出しを列挙します。map の呼び出しと合わせて label と fingerprint を付けます。
戻り値の `CallDiscovery` は次の field を持ちます。

| field | 内容 |
|---|---|
| `Sites` | `HookCall` の site です。呼び出し先の表に行がある site は、変換が出す `Reason` と `CtxSource` を持ちます |
| `TailCalls` | `bpf_tail_call` の site です |
| `Callees` | 呼び出し先ごとの名前、種類、戻り値の種類、site の一覧、hook を付けられない理由です |
| `Funcs` | BTF の関数と、その raw slot の範囲です |
| `Labels` | `SiteLabels` が付けた site の label です。`NAME@FUNC:LINE` の形で、行の情報がなければ `NAME@FUNC+SLOT` です |
| `Fingerprint` | `ListingFingerprint` の値です。map の fd を 0 にした命令列、map の名前と種類、site、関数の範囲から SHA-256 を求めます |

`callReason` は、前後の命令が呼び出しである call site と、関数の先頭にある call site に理由を付けます。
検査側では、挿入した命令と元の命令を区別できない位置だからです。

## site を選ぶ

変換の要求 `LookupRequest` がどの site に hook を付けるかを決めます。
ここでは、要求の field と、site を hook ごとの group にまとめる処理を説明します。
`inject-run` はルールから `LookupRequestRaw` を作り、`Request` で `LookupRequest` に変換します。

### LookupRequest の field を知る

要求の field は次のとおりです。

| field | 内容 |
|---|---|
| `Site` | `LookupSelector` です。`MapName`、`FuncName`、`Line` で lookup を絞り、既定では 1 つだけに一致する必要があります。`SitePCs` で raw slot を指定するか、`AllMatches` ですべての一致を選びます |
| `Auto` | 対応するすべての site を選びます。`HookName` は接頭辞になります |
| `Maps` | `Auto` の対象を、指定した名前の map に限ります。どの site にも一致しない名前は拒否します |
| `SkipUnmatchedMaps` | 一致しない `Maps` の名前を、拒否せずに skip として記録します |
| `Lookups` | lookup のどの結果で hook を呼ぶかの指定です。`hit`、`miss`、`any`、`none` のいずれかで、空の場合は `hit` になります |
| `MissFirst` | lookup の guard を、miss が fall through する配置にします |
| `Updates`、`Deletes`、`Pushes`、`Pops`、`Peeks` | lookup 以外の map 呼び出しで hook を呼ぶ条件となる結果です。`error` か `any` を指定し、`Auto` が必要です |
| `Entry` | プログラムの入口で `HOOK_entry` を呼びます |
| `TailCalls` | 失敗した `bpf_tail_call` の後で `HOOK_tail_call` を呼びます |
| `Calls` | hook を付ける helper と kernel 関数の名前です。`Dispatch` とは組み合わせられません |
| `Kernel`、`Modules` | kfunc の名前と型を引く BTF です。raw の経路では `RawProgram` からコピーします |
| `Dispatch` | すべての site を、`HookName` の 1 つの hook に送ります。`CopyReadOnly` とは組み合わせられません |
| `CopyReadOnly` | `BPF_F_RDONLY_PROG` の map の value を stack にコピーし、typed hook に渡します |
| `StaticUntrusted` | untrusted になる hook を static にします |
| `HookName` | hook の名前、または接頭辞です。127 byte までの C の識別子です |
| `Stack` | `StackAudit` です。下の [スタック下限と spill slot を決める](#スタック下限と-spill-slot-を決める) で説明します |
| `Drop` | `SitePC` をキー、理由を値とする map です。指定した site を skip として記録します。`map` で明示した lookup は拒否します |

ELF の経路では `ELFSHA256` と `ProgramName` も必要です。
`TransformLookup` は、ELF の byte をコピーして SHA-256 を照合してから parse します。
`ValidateRaw` は、プログラムに依存しない検査だけを行います。
検証内容は hook 名と接尾辞の長さ、option の組み合わせ、`CheckLookupStack` であり、`inject-run` は設定を読み込む時点でこれを呼び出します。

### auto で map と操作ごとに group を作る

`selectAutoLookups` は、site を map の同一性と操作の組み合わせごとに 1 つの group にまとめます。
generic hook に送る site は操作ごとに 1 つの generic group になります。
`Reason` を持つ site と、frame にスタック下限がない site は skip として記録します。

hook の名前は `autoHookName` が決めます。
基本の名前は `PREFIX_MAP` で、map 名にある `[A-Za-z0-9_]` 以外の文字を `_` に置き換えて作ります。
名前が空、識別子として不正、または使用済みのときは、`PREFIX_<n>` を使います。
n はそれまでに名前を付けた map の数です。
lookup 以外の操作には `_update`、`_delete`、`_push`、`_pop`、`_peek` を、miss の hook には `_miss` を付けます。
名前が 127 byte を超える group は skip になります。

`skipReadOnlyCallbacks` は、読み取り専用の memory を渡しうる callback の site を、typed hook を共有するほかの site から外します。
その site が残ると、共有する hook 全体が untrusted になるためです。

### map rule で site を 1 つ選ぶ

`Auto` を使わない要求は `selectSiteLookups` を通ります。
`MapName` に一致する site のうち、`FuncName`、`Line`、`SitePCs` の条件をすべて満たすものを選びます。
`SitePCs` も `AllMatches` もなければ、ちょうど 1 つが一致する必要があります。
選んだ site が `Reason` を持つときや、site ごとに map の同一性が異なるときは拒否します。
group の hook 名は `HookName` そのものになり、miss を観測するときは `HookName_miss` も作ります。

### calls の site を選ぶ

`selectCalls` は、`Calls` の呼び出し先ごとに `PREFIX_<name>` の group を作ります。
site は 1 つずつ扱い、hook を付けられない site はほかの site に影響せずに skip になります。
呼び出し先の表の行が引数を持つときは、`fitCallArg` が引数の大きさと型を決めます。

大きさを レジスタ で渡す呼び出し先では、すべての site が同じ block 内で設定された同じ定数を渡すときだけ、hook が `arg` を受け取ります。
大きさを レジスタ で渡さない kernel 関数では、prototype の引数の型から大きさを取ります。
大きさが決まらないときは結果だけを受け取る hook になり、理由が `ArgReason` に入ります。

## 命令を挿入する

選んだ group から命令列を組み立てるのは `spliceLookupCalls` です。
実装は [lookup_splice.go](../../../pkg/inject/lookup_splice.go) と [lookup.go](../../../pkg/inject/lookup.go) にあります。

`lookupEmitter.splice` は、group ごとに hook を生成し、site ごとの `siteCall` を作ります。
`spliceRewrite` は、次の順に出力を組み立てます。

1. `planSiteCode` が、site ごとの postlude と、entry の context spill の後に続く entry hook の呼び出しを用意します。
2. `planCtxPasses` が、callback の先頭で context を読む命令と、context を引き渡す関数の先頭での store と、その関数を呼ぶ前の load を用意します。
3. `layout` が、出力における元の命令ごとの位置を決めます。
4. `emit` が、entry の context spill、entry hook の呼び出し、元の命令、挿入した命令の順に書き、2 つ目の関数の直前に hook を置きます。関数が 1 つなら、hook は最後に置きます。

元の命令の分岐と呼び出しは `relocate` で付け直します。

- helper への分岐はその site の prelude に着地します。
- 元の命令 0 への後方分岐は 1 回だけ実行する entry の context spill を飛ばします。
- 関数の参照はその関数の先頭に挿入した命令に着地します。
- プログラムの entry を呼ぶ命令は拒否します。

挿入した命令の形は site の種類で決まります。

| site | prelude | postlude |
|---|---|---|
| lookup | key slot に `r2` を保存します。generic と dispatch では map slot に `r1` も保存します | `r0` を result slot に保存し、結果を検査し、結果ごとの hook を呼び、`r0` を戻します |
| update | key slot に `r2`、result slot に flag である `r4`、value の pointer である `r3` を保存します | flag を読み、`r0` を保存し、status か `info` を作って hook を呼び、`r0` を戻します。`CallError` のときは `r0` ではなく `w0` の符号で分岐します。6.1 の kernel では helper が map 自身の `int` を返す操作に置き換わり、error のときも `r0` の上位半分が 0 になるためです |
| delete、push、pop、peek | key slot に `r2` を保存します。push は result slot に flag である `r3` も保存します | update と同じ形です。flag のない操作の status は結果だけです |
| tail call | key slot に index である `r3` を保存します。dispatch では map slot に `r2`、entry 以外の関数では context slot に `r1` も保存します | context、site、index で hook を呼びます。`r0` から `r5` は読めないので戻しません |
| call | 引数を持つ hook では key slot に引数の レジスタ を保存します | `r0` を保存し、context、site、引数、結果で hook を呼び、`r0` を戻します。分岐はありません |
| entry | なし | entry の context spill の後に hook を呼び、`r1` を context slot から読み直します |

context slot を初期化する命令は、site の `CtxSource` で決まります。
レジスタ の場合は `*(u64 *)(r10 + ctx) = rN` で、stack slot の場合は `r0` を通してコピーします。
callback の site では callback の先頭で entry の context slot を pointer 経由で読みます。
引き渡しの場合は、関数の先頭で レジスタ を context slot に保存し、その関数を呼ぶ前に呼び出し元の context slot から レジスタ に読みます。

raw の経路の `TransformLookupRaw` は、変換後の命令列に加えて、hook の型を足した BTF を返します。
`rawBTFBuilder` は元の型の ID を保ち、`btf.MarshalExtInfos` が新しい func_info と line_info を作ります。
`LookupResultRaw` の `BTFBytes`、`FuncInfo`、`LineInfo` は組で使う必要があります。
BTF の文字列表を作り直すためです。

## hook の種類と引数を知る

生成する hook の種類と prototype を一覧にします。
表の prototype は XDP の場合です。`ctx` は tc・cgroup_skb・LWT・flow_dissector・socket_filter・sk_skb で `struct __sk_buff *` です。netfilter は `struct bpf_nf_ctx *`、sk_reuseport は `struct sk_reuseport_md *`、sock_ops は `struct bpf_sock_ops *`、sk_msg は `struct sk_msg_md *` になります。

| `HookKind` | 名前 | prototype | 呼ぶ場所 |
|---|---|---|---|
| `lookup` | `HOOK` | `int HOOK(struct xdp_md *ctx, const KEY *key, const VALUE *value)` | `map` ルールの lookup の hit |
| `lookup` | `HOOK_miss` | `int HOOK_miss(struct xdp_md *ctx, const KEY *key)` | `map` ルールの lookup の miss |
| `lookup` | `PREFIX_MAP` | `int PREFIX_MAP(struct xdp_md *ctx, u32 site, const KEY *key, const VALUE *value)` | `Auto` の lookup の hit |
| `lookup` | `PREFIX_MAP_miss` | `int PREFIX_MAP_miss(struct xdp_md *ctx, u32 site, const KEY *key)` | `Auto` の lookup の miss |
| `update` | `PREFIX_MAP_update` | `int PREFIX_MAP_update(struct xdp_md *ctx, u32 site, const KEY *key, const VALUE *value, u64 status)` | update の後 |
| `delete` | `PREFIX_MAP_delete` | `int PREFIX_MAP_delete(struct xdp_md *ctx, u32 site, const KEY *key, u64 status)` | delete の後 |
| `push`、`pop`、`peek` | `PREFIX_MAP_push` など | `int PREFIX_MAP_push(struct xdp_md *ctx, u32 site, const VALUE *value, u64 status)` | push、pop、peek の後 |
| 各操作 | `PREFIX_any`、`PREFIX_any_update` など | `int PREFIX_any(struct xdp_md *ctx, u64 info, const void *key, const void *value, const void *map)` | 実行時にしか map が分からない site と、generic な種類の map |
| 各操作 | `HookName` | generic hook と同じ形です | `Dispatch` のすべての site |
| `entry` | `HOOK_entry` | `int HOOK_entry(struct xdp_md *ctx)` | プログラムの入口 |
| `tail_call` | `HOOK_tail_call` | `int HOOK_tail_call(struct xdp_md *ctx, u32 site, u32 index)` | 失敗した `bpf_tail_call` の後 |
| `call` | `PREFIX_<name>` | `(ctx, u32 site, u64 ret)` または `(ctx, u32 site, const void *ret)`、引数を持つときは `ret` の前に `arg` | `Calls` の呼び出しの後 |

`status` は、下位 32 bit が helper の結果で、update と push では上位 32 bit が flag です。
generic hook と dispatch hook の `info` は、次の bit を持ちます。

| bit | 内容 |
|---|---|
| 0 から 31 | site の `SitePC` です。dispatch の entry の呼び出しでは `DispatchEntrySite` です |
| 32 から 35 | lookup、entry、tail call では 0 で、ほかは `InfoOpUpdate` から `InfoOpPeek` の 1 から 5 です |
| 36 から 43 | update と push の flag の下位 8 bit です |
| 48 から 63 | helper の結果の下位 16 bit です。符号付きで読むと error の値になります |

lookup 時の dispatch hook は generic hook と同じく site、key、value、map を引数として受け取ります。
失敗した tail call の後では、`key` は退避した index 用 レジスタ を指します。これは `u64` で、helper が使ったのは下位 32 bit です。`value` は NULL で、`map` は prog array です。
entry の呼び出しでは、`info` が `DispatchEntrySite` で、pointer はすべて NULL です。

`LookupHook` は hook ごとの plan で、`Kind`、`When`、`MapName`、`Sites` と、次の flag を持ちます。
`SiteArg` は `site` 引数があること、`Generic` は generic hook であること、`Dispatch` は dispatch の要求であることを示します。
`Untrusted`、`Static`、`Copied`、`ReadOnly` は、次の節で説明する hook の形を示します。
call hook では、`Call`、`ArgReg`、`ArgType`、`ArgSize`、`RetPtr`、`RetSize`、`RetSigned`、`RetType`、`ArgReason` が呼び出し先と引数を示します。

## hook の ABI と decl tag を知る

生成する hook の BTF には、capture が引数を読むための decl tag を付けます。
規約は [internal/hookabi](../../../internal/hookabi/hookabi.go) にまとめてあり、`inject-run` が書き、capture が読みます。

| tag | 付ける hook | 意味 |
|---|---|---|
| `bpf-ninja:hook` | 生成するすべての hook | 生成した hook であることを示します。ライブラリ API の `Transform` が作る hook には付けません |
| `bpf-ninja:key_size=N`、`bpf-ninja:value_size=N` | untrusted の map ごとの hook | key と value の byte 数です。generic hook と dispatch hook には付けません |
| `bpf-ninja:arg_size=N` | untrusted の `arg` を受け取る call hook | 引数の byte 数です |
| `bpf-ninja:ret_size=N` | 8 byte より狭い整数を返す kernel 関数の call hook | `ret` の下位 N byte だけが結果です |
| `bpf-ninja:ret_signed` | helper の符号付きの結果と、kernel 関数の幅の狭い符号付きの結果を受け取る call hook | `ret` を符号付きで読みます。幅のタグがなければ 8 byte です |
| `bpf-ninja:ret_type=NAME` | pointer の結果の型が分かる call hook | `ret` が指す kernel の struct か union の名前です |

大きさの tag を付けるのは、型のすべての byte が `hookabi.Plain` の意味で単純なデータのときだけです。
整数、enum、それらの配列、struct、union が単純なデータで、pointer と `bpf_` で始まる struct は含みません。
LPM trie の key の struct、`bpf_fib_lookup`、`bpf_ct_opts` は単純なデータとして扱います。
BTF を持たない側の型はその大きさの `struct { u8 bytes[N]; }` として渡し、大きさの tag も付けます。

これらの tag は verifier が解釈しない func の decl tag です。
verifier が解釈するのは引数の `arg:untrusted` の tag だけです。
tag を読むのは、`internal/attach`、`internal/record`、`internal/recordbuild` です。

## typed、untrusted、static の hook を使い分ける

hook には 3 つの形があり、map と引数の性質で形が決まります。
verifier は global 関数の memory 引数を、`const` の pointer でも書き込みと読み込みの両方で検査します。
そのため、プログラムが書けない、または読めない value は、typed hook に渡せません。

| 形 | 関数 | 本体 | 条件 |
|---|---|---|---|
| typed | global、型付きの `const KEY *` と `const VALUE *` | context の先頭の field を `ctxRead` で読み、pointer ごとに NULL を検査して 1 byte を読み、0 を返します。`ctxRead` は、verifier が 8 byte の読み取りしか許さない `bpf_nf_ctx` では 8 byte、ほかの context では 4 byte を読みます | 既定の形です |
| untrusted | global、`arg:untrusted` を付けた `const void *` | context を読み、pointer ごとに 1 byte を読み、0 を返します。untrusted の pointer は nullable ではないので、0 との比較は pointer の比較になり、`CAP_PERFMON` のない loader には許されません。そのため NULL 検査は行わず、fault を処理する load が NULL pointer から 0 を読みます | 下の条件に当たる lookup hook、generic hook、dispatch hook、型付きでない引数を持つ call hook、結果が pointer の call hook |
| static | static、prototype は元の形 | `r0 = 0` と `exit` だけです | `StaticUntrusted` のとき、untrusted になる hook の代わりに使います |

typed の lookup hook が受け取れる map は、`checkLookupMap` が決めます。
対象は hash、array、per-CPU hash、per-CPU array、LRU hash、LRU per-CPU hash、LPM trie、devmap、devmap hash です。ほかの種類は、map-in-map の内側の map のような特別な object を返すことがあるため除外します。

`checkMapField` は、BTF を持つ key と value の型に大きさを求めます。その大きさは 0 でなく、map の key と value の大きさに等しい必要があります。
`struct xdp_md`、`struct __sk_buff`、`struct bpf_nf_ctx`、`struct bpf_dynptr` は、global 関数の引数として特別な pointer の ABI を持つので拒否します。
LPM trie の hook が受け取る key は、一致した prefix ではなく、問い合わせの key です。

lookup hook が untrusted になる条件は次のとおりです。

- map が `BPF_F_RDONLY_PROG` か `BPF_F_WRONLY_PROG` を持ちます。devmap と devmap hash には kernel が作成時に `BPF_F_RDONLY_PROG` を付けるため、これに該当します。
- value の BTF が、`bpf_spin_lock`、`bpf_timer`、kptr のように helper と kfunc からだけ操作できる field を持ちます。`specialField` は、入れ子の struct、union、配列、typedef をたどって探します。
  対象は `bpf_spin_lock`、`bpf_res_spin_lock`、`bpf_timer`、`bpf_wq`、`bpf_task_work`、`bpf_list_head`、`bpf_list_node`、`bpf_rb_root`、`bpf_rb_node`、`bpf_refcount` と、`kptr`、`kptr_untrusted`、`kptr_ref`、`percpu_kptr`、`uptr` の tag を付けた pointer です。
- key か value が読み取り専用の map の value を指す可能性があります。`readOnlyPointers` がこれを判定します。

miss、update、delete、push、pop、peek の hook は、key と value が通常はプログラム自身の memory なので typed のままです。
読み取り専用の map の value を指す可能性があるときだけ、untrusted か static になります。
`CopyReadOnly` を指定すると、`BPF_F_RDONLY_PROG` の map の hit 用 lookup hook は typed のままで、stack にコピーした value を受け取ります。ただし miss のみの hook ではコピーを行わず、group 内のいずれかの site が読み取り専用引数を渡しうる場合もコピーは行いません。

`inject-run` は、ロードのたびに `chooseHookForm` で untrusted になる hook の形を決めます。
ルールで `static_untrusted` を指定すればその形を使い、指定しなければ global 関数の `arg:untrusted` を受け付けるかを probe で 1 回だけ確かめます。
詳細は [pkg/syscallhook がロードを横取りする仕組み](syscallhook-supervisor.md#1-回の-bpf_prog_load-を処理する) にあります。

## スタック下限と spill slot を決める

hook のために予約する stack の slot は、関数ごとのスタック下限より下に並びます。
図[-@fig:inject-frame-layout] では、entry 関数で eBPF Map をフックに渡す lookup を例にします。
左は 4 個のスロットを使う場合、右は呼び出し元にコンテキスト用のスロットだけを残して `HOOK__siteN` のレジスタを使う場合です。

![lookup の値を退避するスタックの位置とラッパーのレジスタ](../../figures/svg/inject-frame-layout.svg){#fig:inject-frame-layout width=140mm}

`StackAudit` はスタック下限を渡す型で、次の field を持ちます。

| field | 内容 |
|---|---|
| `LowestOffset` | ライブラリ API で使う、プログラム全体のスタック下限です。[-512, 0] の範囲です |
| `Frames` | 関数名ごとのスタック下限です。`inject-run` は試行ロードで得た値を入れます |
| `Source` | スタック下限の出どころです。`inject-run` は `verifier` を入れます |
| `FrameRounding` | kernel が frame の大きさを丸める単位です。16 は Linux 6.9 以降の JIT の規則で、0 と 32 は 32 byte の規則です |

`inject-run` のスタック下限は、`FrameFloors` が関数ごとに決めます。
verifier が報告した stack の深さと、命令が直接参照する最も深い offset のうち、深いほうを使います。
こうすることで、verifier が fastcall の spill を取り除いても、スタック下限が元の命令より浅くなりません。
Linux 6.8 より前の kernel では、命令の走査が正確でない関数にスタック下限を付けません。
その kernel は可変の offset の access を深さに数えないためです。

`lookupSlots` は、スタック下限を 8 の倍数に切り下げた値 f より下に slot を並べます。

| slot | 位置 | 使う site |
|---|---|---|
| context | f-8 | すべての site です。entry では context spill、callee では site か関数の先頭で初期化します |
| key | f-16 | lookup、update、delete の key、push、pop、peek の value、tail call の index、call hook の引数です |
| result | f-24 | hook の呼び出しをまたいで `r0` を保存します。update と push では、helper の前に flag を置きます |
| map | f-32 | generic と dispatch の site の `r1` です。typed の update では value の pointer、dispatch の tail call では prog array を置きます |
| 5 つ目 | f-40 | generic か dispatch の update の value の pointer です |
| value のコピー | f-32 の下 | `CopyReadOnly` の lookup の value です。大きさを 8 の倍数に切り上げます |

site は 1 つずつ実行されるので、同じ frame のすべての site が slot を共有します。
slot を置く frame は hook も呼ぶので、slot は site の frame の上限に収まる必要があります。
上限は `siteFrameLimit` が決め、32 byte の規則では 480 byte、16 byte の規則では 512 byte です。
`inject-run` は `RunningKernelFrameRounding` で、`uname` の release と `net.core.bpf_jit_enable` から規則を選びます。
6.9 以降で JIT が有効なときだけ 16 を選び、読めないときは 32 を選びます。

### slot が収まらない lookup を wrapper に移す

slot が上限を超える lookup の site は、`wrapSites` が wrapper の関数に移します。
wrapper の名前は `HOOK__siteN` で、N は site の `SitePC` です。
次の条件をすべて満たす site だけを移します。

- 操作が lookup で、`FrameRounding` が 16 です。32 byte の規則では wrapper も 32 byte に数えられるためです。
- value のコピーが不要です。
- callback の site でも、context を引き渡す関数の site でもありません。
- entry frame の site では、context slot が frame の上限に収まります。

site の helper 呼び出しは `call HOOK__siteN` に置き換わり、その直前に context を `r4` に読む 1 命令が入ります。
wrapper は `lookupWrapper` が作る static 関数です。

`r4` の context を `r6` に、key を `r7` に、hook が map を受け取るときは `r1` を `r9` にコピーし、元の helper を呼び、結果を `r8` に保存します。
結果ごとの hook を呼んだ後、`r8` を `r0` に戻して返ります。
wrapper は stack を使わないので、16 byte の規則では 0 byte に数えられ、呼び出しの連鎖に frame を 1 つ加えます。

### 呼び出しの連鎖の上限と関数の数を守る

`stackLimitsBroken` は、変換後のプログラムで呼び出しの連鎖が kernel の `check_max_stack_depth` の上限を守るかを確かめます。
上限は次の 3 つです。

- tail call を行う entry 以外の関数は、呼び出された時点の呼び出し元の frame の合計が 256 byte 未満である必要があります。
- 連鎖の frame の合計は 512 byte 以下です。
- 連鎖の関数は entry を含めて 8 つまでです。

深さは命令から求め、関数ごとに選んだ丸めの規則を当てます。
変換が深くした連鎖が上限を超えるときは、site を次の順に外します。

1. `Calls` の site をすべて外します。
2. `Auto` では、context を引き渡す関数の site を外し、次に callback の site を外します。
3. `Auto` では、context、key、result の 3 つの slot より下にある slot を使う group を外し、次にすべての map の group を外します。entry hook と tail-call hook は残します。

それでも上限を超えるときは拒否します。
関数の数が 256 を超えるときは、`RetryRank` の順の最後から group を外します。

## hit を先にする配置と miss を先にする配置を選ぶ

lookup の結果を検査する分岐には、2 つの配置があります。
図[-@fig:inject-site-layout]は、`Auto` で `Lookups` が `any` の typed hook の site を、2 つの配置で並べたものです。

![lookup の site の命令の配置。左が hit を先にする配置、右が miss を先にする配置](../../figures/svg/inject-site-layout.svg){#fig:inject-site-layout width=140mm}

`lookupRegion` が postlude を組み立てます。
既定の配置では、`if r0 == 0` の後に hit の arm が続き、miss の arm は分岐の先にあります。
`MissFirst` では、`if r0 != 0` の後に miss の arm が続き、hit の arm が分岐の先にあります。
hit だけを観測する site を、miss を先にした配置にすると、`if r0 != 0 goto +1` の後に hit の arm を飛ばす `goto` が入ります。
miss だけを観測する site は `MissFirst` に関係なく miss を先に置く配置になります。

verifier は fall through の経路を先に調べ、分岐の先の状態は保留します。
既定の配置では、hit の後にプログラムが続く場所で、site ごとに、loop の反復ごとに保留の分岐が 1 つ増えます。
`inject-run` は、書き換えのロードが `jumps is too complex` で拒否されたときだけ、`MissFirst` で書き換え直します。

## 呼び出し先の表と tools/helpergen を更新する

`Calls` で名前を指定できる呼び出し先は表で決まります。
ここでは、その表と、表を生成する道具を説明します。
実装は [calltable.go](../../../pkg/inject/calltable.go)、[helpers_gen.go](../../../pkg/inject/helpers_gen.go)、[callees.go](../../../pkg/inject/callees.go) にあります。

`callTable` は、kernel の test と合わせて加えた呼び出し先の行です。
`bpf_ktime_get_ns` のように結果だけを受け取る helper、`bpf_skb_load_bytes` や `bpf_fib_lookup` のように引数も受け取る helper、`bpf_xdp_ct_lookup` や XDP の受信 metadata の kernel 関数があります。
行を持たない helper については、`helperCall` が結果だけを受け取る hook の行を作ります。
次の helper には行を作りません。

- helper の表の範囲外の id、および id 0
- ルールの `maps`、`ops`、`tail_calls` で観測する map helper と `bpf_tail_call`
- `denyReason` が理由を返す helper
- 何も返さない helper
- pointer を返す helper のうち、`pointerResults` にない helper

kernel 関数は `kfuncRow` が行を作ります。
`denyReason` が理由を返す関数、callback を取る関数、何も返さない関数、prototype を読めない関数は行を持ちません。
`RetryRank` は hook を信頼の度合いで並べ、ロードの再試行と関数の数の上限で外す順序に使います。

helper の id、名前、結果の種類をまとめた表 `helperTable` は、[tools/helpergen](../../../tools/helpergen/main.go) が Linux の source tree から生成します。
`helpergen` は、`tools/regionval/core/helperargs_gen.go` の helper ごとの引数の数をまとめた表も生成します。
生成の規則は次のとおりです。

- id と名前は `include/uapi/linux/bpf.h` の `___BPF_FUNC_MAPPER` から取ります。
- 結果の種類と引数の数は、すべての `struct bpf_func_proto` の初期化子から取り、`case BPF_FUNC_x: return &proto;` で id と結び付けます。
- 結び付かない id と、prototype の宣言より多くの レジスタ を読む helper は、`overrides.txt` と `argoverrides.txt` で補います。

表を kernel の tree と比べるには、次を実行します。

```sh
make helpergen-check KSRC=<linux source tree>
```

## context の証明を capture と共有する

hook が受け取る context がプログラムの context であることは、証明で確かめます。
ここでは、その証明と、それを使う場所を説明します。
証明は [internal/ctxflow](../../../internal/ctxflow/) にあります。

`ctxflow.Prove` は、BTF の関数ごとに `Proof` を返します。
`Proven` は関数の入口で context が証明されていることを、`States` は命令ごとの context の所在を表します。
global 関数は BTF の context 引数から独立に始め、static 関数はすべての直接の呼び出し元が context を渡すときだけ証明します。

`Callback` は、同期 callback が entry frame を通して context に届くことを示します。
`Pass` は、context を entry から引き渡せる関数の連鎖です。
証明は、stack の引数、indirect jump、不正な呼び出し、関数の外への制御の移動があると失敗します。

`ctxflow` を使うのは次の 3 か所です。

| 使う側 | 関数 | 目的 |
|---|---|---|
| `pkg/inject` | `Prove`、`HeldAt` | site の `CtxSource` を決めます |
| `pkg/injectcheck` | `CallbackCall` | callback の site の前提を元の命令列から導き直します |
| `internal/program` | `CallsRefusal` | capture が利用者の static 関数に attach するとき、すべての呼び出しが context を `r1` で渡すことを確かめます |

capture は、`bpf-ninja:hook` の tag を持つ生成した hook には、この証明を繰り返しません。
hook の最初の引数は verifier のスタック下限より下に置いた context slot から来るためです。
詳細は [capture datapath](../capture-datapath.md#static-関数の-context-を-helper-で読む) にあります。

## tail call への到達を失う書き換えを止める

hook の呼び出しを加えると、kernel が tail call への到達を見失う形になることがあります。
その場合の扱いを説明します。
実装は [tailcall_guard.go](../../../pkg/inject/tailcall_guard.go) にあります。

`losesTailCallReachability` は、kernel の `check_max_stack_depth_subprog` の walk を模して、到達可能な関数のいずれかで tail call に到達するという記録が失われるかを判定します。
この walk は callee に入るときに局所の記録を置き換え、戻るときに元に戻しません。
`introducesTailCallReachabilityLoss` は関数ごとに記録の喪失を比べ、変換が元のプログラムにはなかった喪失を生むときだけ真を返します。

`guardTailCallReachability` は、喪失を作るときに `TransformLookupRawGuarded` に渡された probe を呼びます。
`inject-run` の probe は `pkg/syscallhook` の `probeTailCallReachability` です。
同じ形の小さなプログラムを `BPF_PROG_TEST_RUN` で実行し、subprogram からの tail call が fall through しないかを確かめます。
probe が失敗したときは、call site を外し、`Auto` では引き渡しと callback の site を外します。
続いて、喪失を作らない group だけを順に残し、tail-call hook も喪失を作らないときだけ戻します。
何も残らないときは拒否します。

## u32 の値を観測するライブラリ API を知る

`pkg/inject` には別の変換 `Transform` もあります。
`Transform` はライブラリ API で、`inject-run` もほかのコマンドも呼びません。

`Transform` は、ELF の XDP プログラムの 1 つの site に、`int HOOK(u32 site, u32 value)` の呼び出しを加えます。
site は `R2 = *(u32 *)(R0 + Offset)` の load です。次の命令が `r1` を定義し直す必要があります。挿入する呼び出しは `r1` に site を入れます。この定義し直しは、site の後で `r1` の元の値が使われないことを示します。

`r0` と `r2` をスタック下限より下の 2 つの slot に保存し、`r1` に site を入れて hook を呼び、2 つを戻します。
呼び出し元は、`r1`、`r3`、`r4`、`r5` が site の後で読まれないことを保証する必要があります。
生成する hook の本体は `w0 = w1`、`w0 ^= w2`、`exit` で、`bpf-ninja:hook` の tag を持ちません。
`pkg/injectcheck` はこの形を [P6](injection-verification.md#挿入の形を名前で知る) として検査します。
API の詳細は [ライブラリ API で u32 の値を観測する](../typed-injection.md) にあります。

## 拒否と制約を知る

変換が拒否する主な入力をまとめます。
どの拒否も `ErrRefused` を包み、入力を変えません。

- entry 関数の先頭に BTF の関数 metadata がないプログラムと、行の情報を持たない関数を含むプログラムは拒否します。
- `lookupContext` が対応する 15 種のネットワーク・トンネル型以外のプログラムは拒否します。
- entry 関数の BTF はプログラムの種類の context を指す引数を 1 つだけ持つ必要があります。
- 直接の stack 参照がスタック下限より下にあるプログラムは拒否します。
- 分岐の offset が int16 に収まらなくなるときは、call site を外してやり直し、それでも収まらなければ拒否します。
- プログラムの entry を呼ぶ命令、未知の参照、すでに解決済みの関数の参照は拒否します。
- `bpf_tail_call` のないプログラムへの `TailCalls` の要求は拒否します。生成する hook が 1 つも残らない変換も拒否します。
- indirect jump の `BPF_JA|BPF_X` を持つプログラムは、`inject-run` が試行ロードの前に除外します。
- `BuildLookupTargets` は、indirect call の `callx` を持つ命令列に `ErrCheckerNotApplicable` を返します。検査側で対象を対応付けられないためです。

## 関連する文書を読む

- [pkg/syscallhook がロードを横取りする仕組み](syscallhook-supervisor.md) は、この変換を呼び出す supervisor を扱います。
- [書き換えの検査の構造](injection-verification.md) は、変換の結果を検査する仕組みを扱います。
- [実装の案内](../architecture/README.md) は、inject-run 全体の構造とコードの対応を示します。
- [inject-run でロード時に hook を追加する](../inject-run-guide.md) と [診断・検証・制約](../inject-operations.md) は、利用者向けの操作を扱います。
