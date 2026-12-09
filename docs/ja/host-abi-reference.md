# Kunai の host ABI を引く

このページは、Kunai のフィルタを自分の BPF プログラムに組み込む host が、コンパイラに渡すものと受け取るものをまとめたリファレンスです。
新しい host の adapter を書く開発者と、bpf-ninja の `internal/program` や `internal/hook` を変更する開発者が使います。
コンパイラの内部の処理は [Kunai コンパイラのパイプラインを読む](dsl-internals.md) に、Go ライブラリとしての使い方は [Kunai Go ライブラリ API](../../pkg/kunai/README.ja.md) にあります。

## 1. 全体の約束をつかむ

host とコンパイラの間の約束は、コンパイル時の値と、実行時のレジスタと stack の 2 つに分かれます。
図[-@fig:kunai-host-abi]は、コンパイル時に行き来する値と、受け取った命令列を wrapper に置く位置を示します。

![host が kunai.Compile に渡すもの、受け取るもの、wrapper の中の配置](../figures/svg/kunai-host-abi.svg){#fig:kunai-host-abi width=140mm}

host は `codegen.Capabilities` の `Lex`、`Lang`、`Host` を組み立て、式と一緒に `kunai.Compile` に渡します。
`kunai.Compile` は `codegen.Output` を返します。
host は wrapper の命令列を、図の上から下の順に並べます。

| 図の部分 | 出す側 | 内容 |
|---|---|---|
| packet window | host | filter が読む byte の範囲を用意します。R0 に先頭を、R1 に読める最後の byte の次を置きます。 |
| `Main` | kunai | filter の本体です。結果を R2 に置き、`filter_result` の label に着きます。 |
| `filter_result` | host | R2 で分岐します。R2 は受理なら 1、拒否なら 0 です。 |
| set lookups, capture | host | set を lookup し、capture します。 |
| last `Return` | host | host の最後の `Return` です。 |
| `Callbacks` | kunai | host が最後の `Return` の後ろに置きます。 |

`Capture`、`Extractions`、`Warnings`、`WireFrame` は命令列ではない値で、host が wrapper を組み立てるときに読みます。
bpf-ninja の tracing の wrapper は packet の先頭を scratch に写してから R0 と R1 を置きます。XDP native の wrapper は packet の memory をそのまま指します。

| 約束 | 内容 | 節 |
|---|---|---|
| `codegen.Capabilities` | host が使える atom と、packet の形を伝えます。 | §2 |
| `pkg/kunai/host` の adapter | 4 種類の hook 向けの `Capabilities` を返します。 | §3 |
| `codegen.ErrVlanInMetadata` | VLAN tag を metadata に持つ host での型エラーです。 | §4 |
| `codegen.Output` | 命令列と、host が実行時に使う値を返します。 | §5 |
| レジスタ | filter の入口と出口でのレジスタの意味です。 | §6 |
| stack | host と kunai が使う stack の範囲です。 | §7 |
| scratch window | filter が読める packet の長さの上限です。 | §8 |

adapter は `Capabilities` を返すだけで、wrapper のどの部分も組み立てません。adapter が渡す命令は `FexitFetcher` の命令だけで、codegen がそれを `Main` の中に置きます。
packet を写す wrapper は host の側にあり、bpf-ninja では `internal/program` と `internal/hook` が持ちます。
§9 でその場所を示します。

## 2. Capabilities を組み立てる

この節は、`codegen/caps.go` の `Capabilities` の各項目を説明します。
`Capabilities` は 3 つの group を持ち、それぞれを 1 つの段が読みます。

| group | 型 | 読む段 |
|---|---|---|
| `Lex` | `LexCaps` | parser |
| `Lang` | `LangCaps` | resolver と codegen |
| `Host` | `HostLayout` | resolver と codegen |

zero 値の `Capabilities` は、action atom も set も使わない filter を作ります。VLAN tag が packet の byte にあり、Ethernet から始まる packet を前提にします。
コンパイラは `Action` と `ReservedLabels` の map を読み、`ActionFetcher` と `SetSlots` の method を呼ぶだけなので、map を変更せず、これらの実装が並行呼び出しに対して安全であれば、1 つの値を複数の goroutine で共有できます。

### 2.1 LexCaps でラベルを予約する

`LexCaps.ReservedLabels` は、式の `@label` に使えない名前の集合です。
nil なら、`kunai.Compile` が `Lang.Action` のキーから集合を作ります。
そのため、`XDP_DROP` を action に持つ host では `@XDP_DROP` という label が使えません。
`Lang.Action` も nil なら予約はありません。

### 2.2 LangCaps で action と set を渡す

`LangCaps` は、host が提供する式の部品を渡します。

| field | 型 | 意味 |
|---|---|---|
| `Action` | `map[string]int32` | `where action == NAME` の NAME と、比べる整数です。nil なら resolver が action atom を拒みます。 |
| `ActionFetcher` | `ActionFetcher` | action の値を R3 に読む命令列を返します。`Action` が nil でなければ必須です。 |
| `SetSlots` | `SetSlotResolver` | `field in @set` の field を書く stack slot を返します。nil なら codegen が `in @set` を `ErrNotImplemented` で拒みます。 |

`HasActionAtoms` は `Action` と `ActionFetcher` の両方が nil でないときに、`HasSetAtoms` は `SetSlots` が nil でないときに真を返します。

`ActionFetcher` の `EmitFetch(dst)` は、`dst` に action の値を u32 として読む命令列を返します。
codegen は `EmitFetch(asm.R3)` を呼び、続けて `JNE.Imm32` で `Action[NAME]` と比べます。
32 bit の比較なので、負の値の action も下位 32 bit で一致します。

`SetSlotResolver` は次の 2 つの method を持ちます。

| method | 意味 |
|---|---|
| `HasSet(setName)` | その名前の set を host が持つかを返します。 |
| `SlotFor(setName, fieldName)` | key の field を書く R10 からの offset と、byte 数を返します。set か field が無ければ `ok` が偽です。 |

`SlotFor` が返す offset は `KunaiStackTop` より 0 に近くなければなりません。
filter の実行中に書き、filter のあとで host が読むためです。kunai の領域を返すと codegen がエラーにします。
返す大きさは packet の field の幅と一致しなければなりません。
§5.3 で、codegen が slot に書く値を説明します。

### 2.3 HostLayout で packet の形を伝える

`HostLayout` は、host が filter に見せる packet の byte の形を伝えます。

| field | 意味 |
|---|---|
| `VlanInMetadata` | kernel が外側の VLAN tag を skb の metadata に移し、filter が読む byte に tag が無いことを示します。真なら、外側の vlan か qinq の層を必須にした式が `ErrVlanInMetadata` になります。 |
| `PacketStartsAtL3` | packet の byte が L3 の header から始まることを示します。生成する offset は変わらず、resolver の警告の向きだけが変わります。 |

`PacketStartsAtL3` が偽なら、`eth` 以外で始まる chain に警告が付きます。
真なら、`eth` で始まる chain に警告が付きます。
警告は `Output.Warnings` に入り、コンパイルは失敗しません。

## 3. 4 つの adapter を比べる

この節は、`pkg/kunai/host` の下にある 4 つの adapter を比べます。
どの adapter も `Actions`、`FexitFetcher`、`Capabilities` を返す関数を持ちます。

| package | hook | `Actions` | 関数 | `Lang` | `HostLayout` |
|---|---|---|---|---|---|
| `host/xdp` | XDP の fentry と fexit | `XDP_ABORTED` 0、`XDP_DROP` 1、`XDP_PASS` 2、`XDP_TX` 3、`XDP_REDIRECT` 4 | `FexitCapabilities` | `Actions` と `FexitFetcher` | zero 値 |
| `host/tc` | tc clsact の fentry と fexit | `TC_ACT_UNSPEC` -1、`TC_ACT_OK` 0 から `TC_ACT_TRAP` 8 | `FexitCapabilities` | `Actions` と `FexitFetcher` | `VlanInMetadata` |
| | | | `EntryCapabilities` | 空 | `VlanInMetadata` |
| | | | `WireFexitCapabilities` | `Actions` と `FexitFetcher` | zero 値 |
| | | | `WireEntryCapabilities` | 空 | zero 値 |
| `host/cgroupskb` | cgroup-skb の fentry と fexit | `SK_DROP` 0、`SK_PASS` 1 | `FexitCapabilities` | `Actions` と `FexitFetcher` | `VlanInMetadata`、`PacketStartsAtL3` |
| | | | `EntryCapabilities` | 空 | `VlanInMetadata`、`PacketStartsAtL3` |
| `host/netfilter` | netfilter の fentry と fexit | `NF_DROP` 0、`NF_ACCEPT` 1 | `FexitCapabilities` | `Actions` と `FexitFetcher` | `VlanInMetadata`、`PacketStartsAtL3` |
| | | | `EntryCapabilities` | 空 | `VlanInMetadata`、`PacketStartsAtL3` |

fentry では観測した action がまだ無いので、`EntryCapabilities` は `Lang` を空にします。
`host/xdp` は `EntryCapabilities` を持たず、bpf-ninja の `internal/hook` は XDP の fentry に zero 値の `Capabilities` を使います。

4 つの `FexitFetcher` は同じ命令列を返します。
stack の -48 から tracing の引数配列への pointer を読み、その offset 8 から u32 を読みます。
これは引数が 1 つの関数の fexit で、戻り値が引数配列の 2 番目にあるという前提です。
引数の数が違う関数に attach する host は、自分の `ActionFetcher` を渡します。

tc の `Wire*Capabilities` は、外側の VLAN tag を metadata から filter の byte に戻す host 向けです。
`VlanInMetadata` を偽にするので、vlan と qinq の層は他の host と同じように読めます。
その場合、host は MAC address の直後に tag を戻した byte を filter に渡す必要があります。

bpf-ninja は adapter を直接選ばず、`internal/hook` の `Hook` が持つ `EntryCaps` と `FexitCaps` を使います。
`internal/program/program.go` の `compileFilterWithSlots` は、次のように `Capabilities` を仕上げてから `kunai.Compile` を呼びます。

1. target のプログラムの型から `hook.ByProgramType` で `Hook` を引き、fexit なら `FexitCaps`、fentry なら `EntryCaps` を呼びます。
2. fexit では `Lang.ActionFetcher` を `savedReturnFetcher` に替えます。この fetcher は stack の -12 から u32 を読み、prologue が BTF の prototype から求めて写した戻り値を使います。
3. `--tc-vlan-reinsert` で `TCVlanReinsert` が真で、hook が `OuterVlanTag` を持てば、`Host.VlanInMetadata` を偽にします。
4. packet の set を使う capture では、`Lang.SetSlots` に `pktSetSlots` を入れます。

`--mode xdp` の XDP native の経路も fentry と同じ形で、zero 値の `Capabilities` でコンパイルします。

## 4. ErrVlanInMetadata を扱う

この節は、VLAN tag を metadata に持つ host で、どの式が型エラーになるかを示します。
`codegen.ErrVlanInMetadata` は、`HostLayout.VlanInMetadata` が真の host で、外側の VLAN tag の層を必須にした式に返る型エラーです。
`codegen.Gen` の最初の検査で、`checkHostLayerSupport` が返します。
`ErrNotImplemented` を包まないので、`errors.Is` で区別できます。

外側の tag の層とは、根の `eth` の直後にあり、間に tag の層しか無い vlan か qinq の層です。
トンネルの中の tag は packet の byte にあるので、この規則の対象ではありません。
cgroup-skb や netfilter での `ipv4/...` の chain のように根が `eth` でない chain には外側の tag の層が無く、このエラーになりません。

| 式 | `VlanInMetadata` が真の host での結果 |
|---|---|
| `eth/vlan/ipv4/tcp` | `ErrVlanInMetadata` です。 |
| `eth/qinq/vlan?/ipv4` | qinq が必須なので `ErrVlanInMetadata` です。 |
| `eth/(vlan\|qinq)/ipv4` | alternation の選択肢は飛ばせないので `ErrVlanInMetadata` です。 |
| `eth/vlan?/ipv4/tcp`、`eth/vlan*/ipv4` | コンパイルできます。1 つの tag の frame では vlan の層が無いものとして読みます。 |
| `eth/ipv4/udp/vxlan/eth/vlan/ipv4` | コンパイルできます。 |

エラーのメッセージには、層の名前と、optional にするか tag を戻す host を使うという対処が含まれます。
bpf-ninja はこのエラーのとき、`--tc-vlan-reinsert` を案内する hint を付けます。

## 5. Output を受け取る

この節は、`codegen.Output` の各 field と、host がそれをどう使うかを説明します。

| field | 型 | 内容 |
|---|---|---|
| `Main` | `asm.Instructions` | filter の本体です。host の wrapper の中に置きます。 |
| `Callbacks` | `asm.Instructions` | bpf_loop が呼ぶ bpf2bpf の subprogram です。無ければ空です。 |
| `Capture` | `CaptureInfo` | 写す長さと、filter が読む長さです。 |
| `Extractions` | `[]ExtractSlot` | `in @set` のために field を書いた slot の一覧です。 |
| `Warnings` | `[]string` | resolver と codegen の警告です。 |
| `WireFrame` | `bool` | filter が wire 上の frame の byte を前提にしているかを示します。 |

`Output.Instructions()` は method で、`Main` と `Callbacks` をつないだ列を返します。
wrapper を使わずに読み込む場合は、この列をそのまま使えます。

### 5.1 Main と Callbacks をつなぐ

`Main` は、`filter_result` という label に着いた時点で R2 に結果を置きます。
`filter_result` の label は host が自分の命令に付けます。
bpf-ninja の `runFilter` は、`Main` の直後に `JEq R2, 0, exit` を置き、そこに `filter_result` を付けます。

`Callbacks` は main の制御の流れの外に置く必要があります。
host は自分の最後の `Return` の後ろに `Callbacks` を並べます。
`Callbacks` が空でなければ、kernel は外側のプログラムにも BTF の func_info を求めます。host は自分の最初の命令に `codegen.MainFilterFuncBTF(name)` の `btf.Func` を付けます。
bpf-ninja の `finishProgram` は、`exit` の label と `Return` を置いたあとに、名前を `bpf_ninja_filter` とした `btf.Func` を付け、`Callbacks` を後ろに並べます。
callback の最初の命令には、codegen が自分の `btf.Func` を付けています。

### 5.2 CaptureInfo を読む

`CaptureInfo` は次の 2 つの値を持ちます。
求め方は [Kunai コンパイラのパイプラインを読む §8](dsl-internals.md#8-capture-の長さを推定する) にあります。

| field | 意味 | 0 のとき |
|---|---|---|
| `MaxCapLen` | packet から写して出力する長さです。capture 節から求めます。 | capture 節が無いか `capture all` です。host は自分の既定値を使います。 |
| `FilterMinPrefix` | filter が判定のために読む packet の先頭の長さです。 | 解析を断念しました。host は scratch window の全体を写します。 |

bpf-ninja は `MaxCapLen` が 0 なら `DefaultCapLen` の 1500 byte を使い、`--snaplen` の `SnaplenOverride` があればそれを優先します。
`FilterMinPrefix` は tracing の経路の `filterScanLen` が使い、1 から 512 の範囲にあれば写す長さにし、そうでなければ 512 byte を写します。
`--observer-prefetch` の `ObserverPrefetch` が真なら、常に 512 byte を写します。
XDP native の経路は packet を写さないので、`FilterMinPrefix` を使いません。

### 5.3 Extractions で set の key を受け取る

`field in @set` は、filter の中で map を引きません。
codegen は field を `SetSlotResolver.SlotFor` が返した slot に書くだけです。host が filter のあとに map を引いて判定します。
そのため Kunai は map、FD、BTF を知りません。

`ExtractSlot` は、書いた slot ごとに次の値を持ちます。

| field | 意味 |
|---|---|
| `SetName` | set の名前です。 |
| `FieldName` | key の field の名前で、式の field 名と同じです。 |
| `StackOff` | 書いた R10 からの offset です。 |
| `StoreSize` | 書いた byte 数です。 |

slot に書く値は field の幅で変わります。

- 1、2、4、8 byte の field は、packet の network order の byte を読み、`asm.HostTo(asm.BE, ...)` で数値に直し、host の byte order で書きます。`setmap.BuildKey` が key を `binary.NativeEndian` で作るので、両者が一致します。
- 3、5、6、7 byte の primary の field は、覆う幅で読んでから数値に直し、余分な byte を shift で落として書きます。
- 16 byte の field は、wire 上の byte をそのまま 8 byte ずつ 2 回に分けて書きます。

次の場合はエラーになります。

- host が `SetSlots` を渡していません。`ErrNotImplemented` です。
- `HasSet` が偽か、`SlotFor` の `ok` が偽です。
- slot が kunai の領域にあるか、大きさが field の幅と違います。
- 同じ set で同じ key の field を 2 回書いています。
- alternation の選択肢の中に `in @set` があります。これは resolver のエラーです。

bpf-ninja の `internal/program/setslots.go` の `pktSetSlots` は、key を -24 から -40 までの 16 byte に割り当てます。
wrapper は filter の前に `emitPktSetKeyZeroing` で領域を 0 にし、filter のあとに `emitPktSetLookups` で各 set を引きます。
lookup が外れると capture しません。

### 5.4 Warnings と WireFrame を読む

`Warnings` は致命的でない注意の一覧で、bpf-ninja は標準エラーに表示します。
chain の根についての警告や、到達しない層や選択肢についての警告が入ります。
文面は固定されていないので、プログラムで解釈しないでください。

`WireFrame` は `!caps.Host.VlanInMetadata` です。
真なら、filter は外側の VLAN tag が byte にある frame を前提にしています。
VLAN tag を metadata に持つ host は、`WireFrame` が真の filter にだけ tag を戻した byte を渡します。
bpf-ninja の tc の経路では、`buildFilterBody` が `WireFrame` を見て `wireFrameCopy` を使います。

## 6. filter の境界でレジスタを守る

この節は、`Main` の入口と出口でのレジスタの約束を示します。
原典は `codegen/codegen.go` のパッケージ doc です。

| レジスタ | 入口 | `Main` の中 | 出口 |
|---|---|---|---|
| R0 | packet window の先頭です。tracing の host では scratch の先頭、XDP native では packet の memory を指します。 | kunai が使います。 | 不定です。 |
| R1 | 読める最後の byte の次を指します。 | bounds 検査の上限です。 | 不定です。 |
| R2 | 不要です。 | 定数の置き場にも使います。 | 受理なら 1、拒否なら 0 です。 |
| R3、R4、R5 | 不要です。 | kunai が使います。 | 不定です。 |
| R6、R7、R8 | host の値です。 | 読み書きしません。 | 入口と同じです。 |
| R9 | 読める packet の長さです。 | 読み書きしません。 | 入口と同じです。 |
| R10 | stack です。 | §7 の範囲を使います。 | 変わりません。 |

`Main` は bpf2bpf の関数を呼びません。
helper は `bpf_loop` だけを呼ぶことがあります。呼び出しのあとで R0 と R1 を、層の walk では R4 も、stack の ctx から読み直します。
`pkg/kunai/dsltest` の `TestGolden` は、golden の全 filter について、`Main` が R6 から R9 を書かず、bpf2bpf の関数を呼ばないことを確かめます。
`pkg/kunai` の `TestZeroCapsIsHostAgnostic` は、zero 値の `Capabilities` でコンパイルした filter が R6 から R9 を参照せず、`KunaiStackTop` より浅い slot に触れないことを確かめます。

`Callbacks` は bpf_loop が別の frame で呼びます。
callback は R6 と R7 を自分の中で使うことがありますが、BPF の呼び出し規約で呼び出し側の値は保たれます。

bpf-ninja の tracing の wrapper は、R6 に context、R7 に packet の先頭、R8 に `orig_len`、R9 に読める packet の長さを置きます。そのあとで filter を実行します。
R8 の `orig_len` は filter をまたいで capture の metadata に書かれます。
この約束は `internal/hook` の `Hook.PacketPrologue` の契約で、[capture datapath](capture-datapath.md#capture-を組み立てて-attach-する) にも表があります。

## 7. stack を分け合う

この節は、host と kunai が stack をどう分けるかを示します。
境界は `codegen.KunaiStackTop` の -56 です。

| 範囲 | 持ち主 | 使い方 |
|---|---|---|
| -56 より 0 に近い slot | host | filter の実行中も host の値が残ります。kunai が触れるのは、host が渡した `ActionFetcher` の命令と、`SetSlotResolver` が返した slot だけです。 |
| -56 から -512 | kunai | filter の実行中は kunai が使います。配置は [Kunai コンパイラのパイプラインを読む §4.4](dsl-internals.md#44-stack-の配置を確かめる) にあります。 |

host は、filter を実行する前に限って、-56 より深い slot を一時的に使えます。
filter が始まればその値は上書きされます。
bpf-ninja は引数から作る set の key を -120 から始まる領域に組み立て、filter の前に lookup を終えます。

bpf-ninja が filter をまたいで使う host の slot は、-8 の tag、-12 の fexit の戻り値、-48 の引数配列への pointer です。
packet の set の key は -24 から -40 の範囲に置きます。
全体の表は [capture datapath](capture-datapath.md#capture-を組み立てて-attach-する) と、`internal/program/program.go` の eBPF program generation のコメントにあります。

`--cbpf` の cBPF の filter も同じ境界に従います。
`internal/program/filter_pcap.go` は cbpfc の `StackOffset` を `KunaiStackTop` から決め、scratch memory を -56 より深い位置に置きます。

## 8. 512 byte の scratch window を用意する

この節は、filter が読める packet の長さの上限と、host が用意する scratch の大きさを示します。
`codegen.ScratchBufSize` は 512 です。
tracing の host は、filter に入る前に packet の先頭を per-CPU の scratch buffer に写し、R0 と R1 でその範囲を渡します。
bpf-ninja の `runFilter` が写す長さは、R9 と scan の長さの小さいほうです。
scan の長さは、`FilterMinPrefix` が 1 から 512 の範囲にあればその値、そうでなければ 512 です。

可変長の walk は、どの host でも cursor をこの値で打ち切ります。
walk や、その後ろの読み出しが 512 byte を越える packet は拒否されます。
scratch に写す host では、512 byte を越える固定長の層も R1 との bounds 検査で失敗します。
仕様にはこの上限が無いので、spec の vector `srv6-past-scratch-window` が既知の差として記録しています。

bpf-ninja の scratch buffer は、`createScratch` が作る `ninja_<label>_sc` という PerCPUArray の map で、value の大きさは 512 byte です。
試験の `pkg/kunai/dsltest` も、同じ `ScratchBufSize` の大きさの map を使います。

## 9. packet を写す wrapper の場所を知る

この節は、bpf-ninja の wrapper のうち、filter の前後を受け持つ関数を示します。
adapter は `Capabilities` を返すだけなので、次の処理はすべて host の側にあります。

| 処理 | 場所 |
|---|---|
| context から R6 から R9 と stack の -48 を用意します。 | `internal/hook` の `Hook.PacketPrologue` |
| 外側の VLAN tag を metadata から読みます。 | `internal/hook` の `Hook.OuterVlanTag` |
| hook ごとの `Capabilities` を返します。 | `internal/hook` の `Hook.EntryCaps` と `Hook.FexitCaps` |
| `Capabilities` を仕上げて `kunai.Compile` を呼びます。 | `internal/program/program.go` の `compileFilterWithSlots` |
| tag、引数の条件、set、filter、packet の set の lookup を並べます。 | `internal/program/program.go` の `buildFilterBody` |
| scratch を引き、packet の先頭を `bpf_probe_read_kernel` で写し、R0 と R1 を用意して `Main` を置きます。 | `internal/program/program.go` の `runFilter` |
| 外側の VLAN tag を戻して写します。 | `internal/program/program.go` の `wireFrameCopy` |
| XDP native で packet の memory を直接 R0 と R1 にして `Main` を置きます。 | `internal/program/program_xdp.go` の `runFilterDirect` |
| `exit` を置き、`Callbacks` を後ろに並べ、BTF を付けます。 | `internal/program/program.go` の `finishProgram` |
| packet の set の slot を割り当てて lookup します。 | `internal/program/setslots.go` の `pktSetSlots` |

試験に使う最小の wrapper は、`pkg/kunai/dsltest/runner.go` の `buildXDPWrapper` です。
XDP のプログラムとして `bpf_xdp_load_bytes` で packet を scratch に写し、同じレジスタの約束で filter を実行します。
仕組みは [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md#32-dsltest-の-runner-で-packet-を流す) にあります。

## 関連する文書を読む

- [Kunai コンパイラのパイプラインを読む](dsl-internals.md) は、`Output` を作るまでの処理を説明します。
- [Kunai Go ライブラリ API](../../pkg/kunai/README.ja.md) は、`Compile` の使い方を説明します。
- [capture datapath](capture-datapath.md) は、bpf-ninja の wrapper が filter の前後で行う処理を説明します。
- [`codegen/caps.go`](../../pkg/kunai/codegen/caps.go) と [`codegen/codegen.go`](../../pkg/kunai/codegen/codegen.go) は、約束の原典です。
