# Kunai の host ABI を引く

このページは Kunai のフィルタを自分の BPF プログラムに組み込むホストが、コンパイラに渡すものと受け取るものをまとめたリファレンスです。
新しいホストのアダプタを書く開発者と、bpf-ninja の `internal/program` や `internal/hook` を変更する開発者が使います。
コンパイラの内部の処理は [Kunai コンパイラのパイプラインを読む](dsl-internals.md) に、Go ライブラリとしての使い方は [Kunai Go ライブラリ API](../../pkg/kunai/README.ja.md) にあります。

## 1. 全体の約束をつかむ

ホストとコンパイラの間の規約は、コンパイル時の値と、実行時のレジスタとスタックの 2 つに分かれます。
図[-@fig:kunai-host-abi]は、コンパイル時に行き来する値と、受け取った命令列をラッパーに置く位置を示します。

![host が kunai.Compile に渡すもの、受け取るもの、wrapper の中の配置](../figures/svg/kunai-host-abi.svg){#fig:kunai-host-abi width=140mm}

ホストは `codegen.Capabilities` の `Lex`、`Lang`、`Host` を組み立て、式と一緒に `kunai.Compile` に渡します。
`kunai.Compile` は `codegen.Output` を返します。
ホストはラッパーの命令列を、図の上から下の順に並べます。

| 図の部分 | 出す側 | 内容 |
|---|---|---|
| packet window | ホスト | フィルタが読むバイトの範囲を用意します。R0 に先頭を、R1 に読める最後のバイトの次を置きます。 |
| `Main` | kunai | フィルタの本体です。結果を R2 に置き、`filter_result` のラベルに到達します。 |
| `filter_result` | ホスト | R2 で分岐します。R2 は受理なら 1、拒否なら 0 です。 |
| set lookups, capture | ホスト | set を lookup し、capture します。 |
| last `Return` | ホスト | ホストの最後の `Return` です。 |
| `Callbacks` | kunai | ホストが最後の `Return` の後ろに置きます。 |

`Capture`、`Extractions`、`Warnings`、`WireFrame` は命令列ではない値で、ホストがラッパーを組み立てるときに読みます。
bpf-ninja の tracing 用ラッパーは、パケットの先頭を scratch にコピーしてから R0 と R1 を置きます。XDP native のラッパーはパケットのメモリをそのまま指します。

| 規約 | 内容 | 節 |
|---|---|---|
| `codegen.Capabilities` | ホストが使える atom と、パケットの形を伝えます。 | §2 |
| `pkg/kunai/host` のアダプタ | 11 種類の hook 向けの `Capabilities` を返します。 | §3 |
| `codegen.ErrVlanInMetadata` | VLAN タグをメタデータに持つホストでの型エラーです。 | §4 |
| `codegen.Output` | 命令列と、ホストが実行時に使う値を返します。 | §5 |
| レジスタ | フィルタの入口と出口でのレジスタの意味です。 | §6 |
| スタック | ホストと kunai が使うスタックの範囲です。 | §7 |
| scratch window | フィルタが読めるパケットの長さの上限です。 | §8 |

アダプタは `Capabilities` を返すだけで、ラッパーのどの部分も組み立てません。アダプタが渡す命令は `FexitFetcher` の命令だけで、codegen がそれを `Main` の中に置きます。
パケットをコピーするラッパーはホスト側にあり、bpf-ninja では `internal/program` と `internal/hook` が持ちます。
§9 でその場所を示します。

## 2. Capabilities を組み立てる

この節では `codegen/caps.go` の `Capabilities` の各項目を説明します。
`Capabilities` は 3 つのグループを持ち、それぞれを 1 つの段が読みます。

| グループ | 型 | 読む段 |
|---|---|---|
| `Lex` | `LexCaps` | parser |
| `Lang` | `LangCaps` | resolver と codegen |
| `Host` | `HostLayout` | resolver と codegen |

ゼロ値の `Capabilities` は action atom も set も使わず、VLAN タグがパケットのバイト列にあり、Ethernet から始まるパケットを前提にしたフィルタを作ります。
コンパイラは `Action` と `ReservedLabels` の map を読み、`ActionFetcher`、`PacketLenFetcher`、`SetSlots` の method を呼ぶだけです。
そのため、map を変更せず、これらの実装が並行呼び出しに対して安全であれば、1 つの値を複数の goroutine で共有できます。

### 2.1 LexCaps でラベルを予約する

`LexCaps.ReservedLabels` は、式の `@label` に使えない名前の集合です。
nil なら、`kunai.Compile` が `Lang.Action` のキーから集合を作ります。
そのため、`XDP_DROP` を action に持つホストでは `@XDP_DROP` というラベルが使えません。
`Lang.Action` も nil なら予約はありません。

### 2.2 LangCaps で action と set を渡す

`LangCaps` は、ホストが提供する式の部品を渡します。

| フィールド | 型 | 意味 |
|---|---|---|
| `Action` | `map[string]int32` | `where action == NAME` の NAME と、比べる整数です。nil なら resolver が action atom を拒みます。 |
| `ActionFetcher` | `ActionFetcher` | action の値を R3 に読む命令列を返します。`Action` が nil でなければ必須です。 |
| `PacketLenFetcher` | `PacketLenFetcher` | `pkt_len()` のパケット長を u32 で `dst` に読む命令列を返します。nil なら入口 ABI の R9 を `Mov32` で読みます。 |
| `SetSlots` | `SetSlotResolver` | `field in @set` のフィールドを書くスタック slot を返します。nil なら codegen が `in @set` を `ErrNotImplemented` で拒みます。 |

`HasActionAtoms` は `Action` と `ActionFetcher` の両方が nil でないときに、`HasSetAtoms` は `SetSlots` が nil でないときに真を返します。

`ActionFetcher` の `EmitFetch(dst)` は `dst` に action の値を u32 として読む命令列を返します。
codegen は `EmitFetch(asm.R3)` を呼び、続けて `JNE.Imm32` で `Action[NAME]` と比べます。
32 ビットの比較なので、負の値の action も下位 32 ビットで一致します。

`PacketLenFetcher` の `EmitFetch(dst)` は `dst` にパケット長をゼロ拡張された u32 として読む命令列を返します。
算術評価の途中で複数回埋め込まれるため、`dst` (`R3`) と一時レジスタ `R2` 以外は書き換えず、分岐には名前付きラベルではなく相対オフセットを使います。

`SetSlotResolver` は次の 2 つのメソッドを持ちます。

| メソッド | 意味 |
|---|---|
| `HasSet(setName)` | その名前の set をホストが持つかを返します。 |
| `SlotFor(setName, fieldName)` | key のフィールドを書く R10 からのオフセットと、バイト数を返します。set かフィールドが無ければ `ok` が偽です。 |

`SlotFor` が返すオフセットから、返す大きさの分の slot は、-48 から 0 までのホストの範囲に収まらなければなりません。
slot は大きさ（16 バイトのフィールドなら 8 バイト）の境界にそろえ、ほかのキーフィールドの slot とバイトを共有してはいけません。
フィルタの実行中に書き、フィルタのあとでホストが読むためで、それ以外の slot を返すと codegen がエラーにします。
返す大きさはパケットのフィールドの幅と一致しなければなりません。
§5.3 で、codegen が slot に書く値を説明します。

### 2.3 HostLayout で packet の形を伝える

`HostLayout` は、ホストがフィルタに見せるパケットのバイト列の形を伝えます。

| フィールド | 意味 |
|---|---|
| `VlanInMetadata` | カーネルが外側の VLAN タグを skb のメタデータに移し、フィルタが読むバイト列にタグが無いことを示します。真なら、外側の vlan か qinq の層を必須にした式が `ErrVlanInMetadata` になります。 |
| `PacketStartsAtL3` | パケットのバイト列が L3 のヘッダから始まることを示します。生成するオフセットは変わらず、resolver の警告の向きだけが変わります。 |
| `PacketStartsAtPayload` | キャプチャ対象が L2/L3 ヘッダを持たない L7 ストリームペイロード (`DLT_USER0`) であることを示します。パケット層のチェインは拒否され、層を持たない `where` / `capture` 句のみ受理されます。 |

`PacketStartsAtL3` が偽なら、`eth` 以外で始まる chain に警告が付きます。
真なら、`eth` で始まる chain に警告が付きます。
警告は `Output.Warnings` に入り、コンパイルは失敗しません。

## 3. 11 個の adapter を比べる

この節では `pkg/kunai/host` の下にある 11 個のアダプタ (15 の `ebpf.ProgramType` に対応) を比べます。
どのアダプタも `Actions`、`FexitFetcher`、`Capabilities` を返す関数を持ちます。

| package | hook (コンテキスト構造体 / Link type) | `Actions` | 関数 | `Lang` | `HostLayout` |
|---|---|---|---|---|---|
| `host/xdp` | `xdp` (`struct xdp_buff *` / `LINKTYPE_ETHERNET` 1) | `XDP_ABORTED` 0、`XDP_DROP` 1、`XDP_PASS` 2、`XDP_TX` 3、`XDP_REDIRECT` 4 | `FexitCapabilities` | `Actions` と `FexitFetcher` | ゼロ値 |
| `host/tc` | `tc` (`struct sk_buff *` / `LINKTYPE_ETHERNET` 1) | `TC_ACT_UNSPEC` -1、`TC_ACT_OK` 0 から `TC_ACT_TRAP` 8 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata` |
| | | | `WireFexitCapabilities` / `WireEntryCapabilities` | `Actions`+`FexitFetcher` / 空 | ゼロ値 |
| `host/cgroupskb` | `cgroup-skb` (`struct sk_buff *` / `LINKTYPE_RAW` 101) | `SK_DROP` 0、`SK_PASS` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata`、`PacketStartsAtL3` |
| `host/netfilter` | `netfilter` (`struct bpf_nf_ctx *` / `LINKTYPE_RAW` 101) | `NF_DROP` 0、`NF_ACCEPT` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata`、`PacketStartsAtL3` |
| `host/lwt` | `lwt` (`struct sk_buff *` / `LINKTYPE_RAW` 101; `LWTIn`、`LWTOut`、`LWTXmit`、`LWTSeg6Local`) | `BPF_OK` 0、`BPF_DROP` 2、`BPF_REDIRECT` 7、`BPF_LWT_REROUTE` 128 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata`、`PacketStartsAtL3` |
| `host/flowdissector` | `flow-dissector` (`struct bpf_flow_dissector *` / `LINKTYPE_RAW` 101) | `BPF_OK` 0、`BPF_DROP` 2、`BPF_FLOW_DISSECTOR_CONTINUE` 129 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata`、`PacketStartsAtL3` |
| `host/skreuseport` | `sk-reuseport` (`struct sk_reuseport_kern *` / `LINKTYPE_RAW` 101) | `SK_DROP` 0、`SK_PASS` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata`、`PacketStartsAtL3` |
| `host/socketfilter` | `socket-filter` (`struct sk_buff *` / `LINKTYPE_ETHERNET` 1) | `SKF_DROP` 0、`SKF_PASS` 1 (非 0 を正規化) | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata` |
| `host/sockops` | `sock-ops` (`struct bpf_sock_ops_kern *` / `LINKTYPE_RAW` 101) | `SOCK_OPS_ZERO` 0、`SOCK_OPS_NONZERO` 1 (非 0 を正規化) | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `VlanInMetadata`、`PacketStartsAtL3` |
| `host/skskb` | `sk-skb` (`struct sk_buff *` / `DLT_USER0` 147) | `SK_DROP` 0、`SK_PASS` 1 (非 0 を正規化) | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `PacketStartsAtPayload` |
| `host/skmsg` | `sk-msg` (`struct sk_msg *` / `DLT_USER0` 147) | `SK_DROP` 0、`SK_PASS` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / 空 | `PacketStartsAtPayload` |

### 3.1 hook の対象範囲と注意点

`SK_LOOKUP`、`CGROUP_SOCK`、`CGROUP_SOCK_ADDR`、`CGROUP_SOCKOPT` はパケットバッファを持たず、ソケットやタプルのメタデータのみを扱います。
そのため、パケットキャプチャ hook には登録していません。

`socket-filter` は、`skb->data` が L2 から始まる `AF_PACKET`/`SOCK_RAW` ソケットを前提に既定で `LINKTYPE_ETHERNET` (1) を使います。
`AF_PACKET`/`SOCK_DGRAM` や `AF_INET` ソケットでは `skb->data` が L3/L4 から始まるため、Ethernet ヘッダは含まれません。

`sock-ops` では、パケットを伴う受信・確立後のコールバック (`PARSE_HDR_OPT_CB` など) が有効な `skb` と `network_header` を持ち、L3 (`skb->head + skb->network_header`) からキャプチャされます。
パケットを持たないコールバック (`STATE_CB`、`RTT_CB` など) や IP ヘッダ構築前の送信コールバック (`HDR_OPT_LEN_CB`、`WRITE_HDR_OPT_CB`) は prologue (`PrologueCanExit`) でスキップされます。

`sk-msg` では、対象プログラムが `bpf_msg_pull_data` を呼ぶ前は `msg->data == msg->data_end` (`caplen == 0`、`orig_len == msg->sg.size`) になります。
`fentry` は長さ 0 のレコードをそのまま出力し、`bpf_msg_pull_data` 後の `fexit` で pull 済みのペイロード全体を取得します。

`socket-filter`、`sock-ops`、`sk-skb` では `CollapseNonZeroAction` により entry の非 0 戻り値を `1` (`SKF_PASS`、`SOCK_OPS_NONZERO`、`SK_PASS`) にまとめます。
これにより pcap-ng インターフェースを最大 2 つに抑えます。
`--func` でサブ関数を対象にした場合は正規化を無効化し、生の戻り値を保持します。

### 3.2 Capabilities と ActionFetcher の扱い

fentry では観測した action がまだ無いので、`EntryCapabilities` は `Lang` を空にします。
`host/xdp` は `EntryCapabilities` を持たず、bpf-ninja の `internal/hook` は XDP の fentry にゼロ値の `Capabilities` を使います。

11 個の `FexitFetcher` は同じ命令列を返します。
スタックの -48 から tracing の引数配列へのポインターを読み、そのオフセット 8 から u32 を読みます。
これは引数が 1 つの関数の fexit で、戻り値が引数配列の 2 番目にあるという前提です。
引数の数が違う関数に attach するホストは、自身の `ActionFetcher` を渡します。

tc の `Wire*Capabilities` は外側の VLAN タグをメタデータからフィルタのバイト列に戻すホスト向けです。
`VlanInMetadata` を偽にするので、vlan と qinq の層は他のホストと同じように読めます。
その場合、ホストは MAC アドレスの直後にタグを戻したバイト列をフィルタに渡す必要があります。

bpf-ninja はアダプタを直接選ばず、`internal/hook` の `Hook` が持つ `EntryCaps` と `FexitCaps` を使います。
`internal/program/program.go` の `compileFilterWithSlots` は次のように `Capabilities` を仕上げてから `kunai.Compile` を呼びます。

1. target のプログラムの型から `hook.ByProgramType` で `Hook` を引き、fexit なら `FexitCaps`、fentry なら `EntryCaps` を呼びます。
2. fexit では `Lang.ActionFetcher` を `savedReturnFetcher` に替えます。この fetcher はスタックの -12 から u32 を読み、prologue が BTF の prototype から求めてコピーした戻り値を使います。
3. `--tc-vlan-reinsert` で `TCVlanReinsert` が真で、hook が `OuterVlanTag` を持てば、`Host.VlanInMetadata` を偽にします。
4. パケットの set を使う capture では `Lang.SetSlots` に `pktSetSlots` を入れます。

`--mode xdp` の XDP native の経路も fentry と同じ形で、ゼロ値の `Capabilities` でコンパイルします。

## 4. ErrVlanInMetadata を扱う

この節では VLAN タグをメタデータに持つホストで、どの式が型エラーになるかを示します。
`codegen.ErrVlanInMetadata` は、`HostLayout.VlanInMetadata` が真のホストで、外側の VLAN タグの層を必須にした式に対して返される型エラーです。
`codegen.Gen` の最初の検査で、`checkHostLayerSupport` がこれを返します。
`ErrNotImplemented` を包まないため、`errors.Is` で区別できます。

外側のタグの層とは、根の `eth` の直後にあり、その間にタグの層しか無い vlan または qinq の層を指します。
トンネルの中のタグはパケットのバイト列にあるため、この規則の対象ではありません。
cgroup-skb や netfilter での `ipv4/...` の chain のように根が `eth` でない chain には外側のタグの層が無く、このエラーになりません。

| 式 | `VlanInMetadata` が真のホストでの結果 |
|---|---|
| `eth/vlan/ipv4/tcp` | `ErrVlanInMetadata` です。 |
| `eth/qinq/vlan?/ipv4` | qinq が必須なので `ErrVlanInMetadata` です。 |
| `eth/(vlan\|qinq)/ipv4` | alternation の選択肢は飛ばせないため `ErrVlanInMetadata` です。 |
| `eth/vlan?/ipv4/tcp`、`eth/vlan*/ipv4` | コンパイルできます。1 つのタグを持つフレームでは vlan の層が無いものとして読みます。 |
| `eth/ipv4/udp/vxlan/eth/vlan/ipv4` | コンパイルできます。 |

エラーメッセージには層の名前と、optional にするかタグを戻すホストを使うという対処が含まれます。
このエラーが起きたとき、bpf-ninja は `--tc-vlan-reinsert` を案内するヒントを付けます。

## 5. Output を受け取る

この節では `codegen.Output` の各フィールドと、ホストがそれをどう使うかを説明します。

| フィールド | 型 | 内容 |
|---|---|---|
| `Main` | `asm.Instructions` | フィルタの本体です。ホストのラッパーの中に置きます。 |
| `Callbacks` | `asm.Instructions` | bpf_loop が呼ぶ bpf2bpf の subprogram です。無ければ空です。 |
| `Capture` | `CaptureInfo` | コピーする長さと、フィルタが読む長さです。 |
| `Extractions` | `[]ExtractSlot` | `in @set` のためにフィールドを書いた slot の一覧です。 |
| `Warnings` | `[]string` | resolver と codegen の警告です。 |
| `WireFrame` | `bool` | フィルタが wire 上のフレームのバイト列を前提にしているかを示します。 |

`Output.Instructions()` は method で、`Main` と `Callbacks` をつないだ列を返します。
ラッパーを使わずに読み込む場合は、この列をそのまま使えます。

### 5.1 Main と Callbacks をつなぐ

`Main` は、`filter_result` というラベルに到達した時点で R2 に結果を置きます。
`filter_result` のラベルはホストが自身の命令に付けます。
bpf-ninja の `runFilter` は `Main` の直後に `JEq R2, 0, exit` を置き、そこに `filter_result` を付けます。

`Callbacks` は main の制御フローの外に置く必要があります。
ホストは自身の最後の `Return` の後ろに `Callbacks` を並べます。
`Callbacks` が空でなければ、カーネルは外側のプログラムにも BTF の func_info を求めるため、ホストは自身の最初の命令に `codegen.MainFilterFuncBTF(name)` の `btf.Func` を付けます。
bpf-ninja の `finishProgram` は `exit` のラベルと `Return` を置いたあとに、名前を `bpf_ninja_filter` とした `btf.Func` を付け、`Callbacks` を後ろに並べます。
コールバックの最初の命令には、codegen が自身の `btf.Func` を付けています。

### 5.2 CaptureInfo を読む

`CaptureInfo` は次の値を持ちます。
求め方は [Kunai コンパイラのパイプラインを読む §8](dsl-limits.md#8-capture-の長さを推定する) にあります。

| フィールド | 意味 | 0 のとき |
|---|---|---|
| `MaxCapLen` | パケットからコピーして出力する長さです。capture 節から求めます。 | capture 節が無いか `capture all` です。ホストは自身の既定値を使います。 |
| `FilterMinPrefix` | フィルタが判定のために読むパケットの先頭の長さです。 | 解析を断念しました。ホストは scratch window の全体をコピーします。 |
| `CaptureAll` | `capture all` 節があります。ホストはパケット全体を capture し、自身の既定値か、それより長ければ `MaxCapLen` を使います。 | false で、`capture all` 節はありません。 |

bpf-ninja は `MaxCapLen` が 0 なら `DefaultCapLen` の 1500 バイトを使い、`--snaplen` の `SnaplenOverride` があればそれを優先します。
`CaptureAll` のときは、`MaxCapLen` のほうが長くなければ `DefaultCapLen` を使います。
`FilterMinPrefix` は tracing の経路で `filterScanLen` が使い、1 から 512 の範囲にあればコピーする長さにし、そうでなければ 512 バイトをコピーします。
`--observer-prefetch` の `ObserverPrefetch` が真なら、常に 512 バイトをコピーします。
XDP native の経路はパケットをコピーしないため、`FilterMinPrefix` を使いません。

### 5.3 Extractions で set の key を受け取る

`field in @set` は、フィルタの中で map を引くことはありません。
codegen はフィールドを `SetSlotResolver.SlotFor` が返した slot に書くだけで、判定はホストがフィルタのあとで map を引いて行います。
そのため Kunai は map、FD、BTF を知りません。

`ExtractSlot` は、書き込んだ slot ごとに次の値を持ちます。

| フィールド | 意味 |
|---|---|
| `SetName` | set の名前です。 |
| `FieldName` | key のフィールド名で、式のフィールド名と同じです。 |
| `StackOff` | 書いた R10 からのオフセットです。 |
| `StoreSize` | 書いたバイト数です。 |

slot に書く値はフィールドの幅で変わります。

- 1、2、4、8 バイトのフィールドはパケットの network order のバイト列を読み、`asm.HostTo(asm.BE, ...)` で数値に変換し、ホストの byte order で書き込みます。`setmap.BuildKey` が key を `binary.NativeEndian` で作るため、両者が一致します。
- 3、5、6、7 バイトのフィールドや、同じバイト数にまたがる bit-slice は、4 または 8 バイトへ zero-extend してホストの byte order で書きます（`StoreSize` は 4 または 8）。header にその幅が残る primary フィールドは 1 回で読んで shift します。header 末尾や aux、bit-slice は比較と同じく 2 回に分けて読み、外側のバイトには触れません。
- 16 バイトのフィールドは wire 上のバイト列をそのまま 8 バイトずつ 2 回に分けて書きます。

次の場合はエラーになります。

- ホストが `SetSlots` を渡していません。`ErrNotImplemented` です。
- `HasSet` が偽か、`SlotFor` の `ok` が偽です。
- slot が kunai の領域にある、または大きさが key の幅と異なります。
- 同じ set の同じ key のフィールドを 2 回書いています。
- alternation の選択肢の中に `in @set` があります。これは resolver のエラーです。

bpf-ninja の `internal/program/setslots.go` の `pktSetSlots` は key を -24 から -40 までの 16 バイトに割り当てます。
ラッパーはフィルタの前に `emitPktSetKeyZeroing` で領域を 0 にし、フィルタのあとで `emitPktSetLookups` で各 set を引きます。
lookup が外れると capture しません。

### 5.4 Warnings と WireFrame を読む

`Warnings` は致命的でない注意の一覧で、bpf-ninja は標準エラーに出力します。
chain の根に関する警告や、到達しない層・選択肢に関する警告が含まれます。
文面は固定されていないため、プログラムで解釈しないでください。

`WireFrame` は `!caps.Host.VlanInMetadata` です。
真なら、フィルタは外側の VLAN タグがバイト列上にあるフレームを前提にしています。
VLAN タグをメタデータに持つホストは、`WireFrame` が真のフィルタにのみ、タグを戻したバイト列を渡します。
bpf-ninja の tc の経路では `buildFilterBody` が `WireFrame` を参照し、`wireFrameCopy` を使います。

## 6. filter の境界でレジスタを守る

この節では `Main` の入口と出口におけるレジスタの規約を示します。
原典は `codegen/codegen.go` のパッケージ doc です。

| レジスタ | 入口 | `Main` の中 | 出口 |
|---|---|---|---|
| R0 | packet window の先頭です。tracing のホストでは scratch の先頭、XDP native ではパケットのメモリを指します。 | kunai が使います。 | 不定です。 |
| R1 | 読める最後のバイトの次を指します。 | bounds 検査の上限です。 | 不定です。 |
| R2 | 不要です。 | 定数の置き場にも使います。 | 受理なら 1、拒否なら 0 です。 |
| R3、R4、R5 | 不要です。 | kunai が使います。 | 不定です。 |
| R6、R7、R8 | ホストの値です。 | 読み書きしません。 | 入口と同じです。 |
| R9 | 読めるパケットの長さです。 | `PacketLenFetcher` が nil のとき `pkt_len()` が読みます。書き込みません。 | 入口と同じです。 |
| R10 | スタックです。 | §7 の範囲を使います。 | 変わりません。 |

`Main` は bpf2bpf の関数を呼びません。
helper は `bpf_loop` だけを呼ぶことがあり、呼び出しのあとで R0 と R1 を、層の walk では R4 もスタックの ctx から読み直します。
`pkg/kunai/dsltest` の `TestGolden` は golden の全フィルタについて、`Main` が R6 から R9 を書かず、bpf2bpf の関数を呼ばないことを確かめます。
`pkg/kunai` の `TestZeroCapsIsHostAgnostic` はゼロ値の `Capabilities` でコンパイルしたフィルタが R6 から R9 を参照せず、`KunaiStackTop` より浅い slot に触れないことを確かめます。

`Callbacks` は bpf_loop が別のフレームで呼びます。
コールバックは R6 と R7 を自身の中で使うことがありますが、BPF の呼び出し規約により呼び出し側の値は保たれます。

bpf-ninja の tracing 用ラッパーは、R6 に context、R7 にパケットの先頭、R8 に `orig_len`、R9 に読めるパケットの長さを置いてからフィルタを実行します。
R8 の `orig_len` はフィルタをまたいで capture のメタデータに書き込まれます。
この規約は `internal/hook` の `Hook.PacketPrologue` の規約と一致し、[キャプチャの datapath](capture-datapath.md#capture-を組み立てて-attach-する) にも表があります。

## 7. stack を分け合う

この節では、ホストと kunai がスタックをどのように分けるかを示します。
境界は `codegen.KunaiStackTop` の -56 です。
kunai のいちばん浅い slot は -56 からの 8 バイトなので、ホストの範囲は -48 から始まります。

| 範囲 | 持ち主 | 使い方 |
|---|---|---|
| -48 から 0 | ホスト | フィルタの実行中もホストの値が残ります。kunai が触れるのは、ホストが渡した `ActionFetcher` の命令と、`SetSlotResolver` が返した slot だけです。 |
| -56 から -512 | kunai | フィルタの実行中は kunai が使います。配置は [Kunai コンパイラのパイプラインを読む §4.4](dsl-codegen.md#44-stack-の配置を確かめる) にあります。 |

ホストはフィルタを実行する前に限り、-56 より深い slot を一時的に使えます。
フィルタが始まると、その値は上書きされます。
bpf-ninja は引数から作る set の key を -120 から始まる領域に組み立て、フィルタの前に lookup を終えます。

bpf-ninja がフィルタをまたいで使うホストの slot は、-8 のタグ、-12 の fexit の戻り値、-48 の引数配列へのポインターです。
パケットの set の key は -24 から -40 の範囲に置きます。
表全体は [キャプチャの datapath](capture-datapath.md#capture-を組み立てて-attach-する) と、`internal/program/program.go` の eBPF program generation のコメントにあります。

`--cbpf` の cBPF フィルタも同じ境界に従います。
`internal/program/filter_pcap.go` は、cbpfc の `StackOffset` を `KunaiStackTop` から決め、scratch メモリを -56 より深い位置に置きます。

## 8. 512 byte の scratch window を用意する

この節では、フィルタが読めるパケットの長さの上限と、ホストが用意する scratch の大きさを示します。
`codegen.ScratchBufSize` は 512 です。
tracing のホストはフィルタに入る前にパケットの先頭を per-CPU の scratch バッファにコピーし、R0 と R1 でその範囲を渡します。
bpf-ninja の `runFilter` がコピーする長さは、R9 と scan の長さの小さいほうです。
scan の長さは `FilterMinPrefix` が 1 から 512 の範囲にあればその値、そうでなければ 512 です。

可変長の walk はどのホストでもカーソルをこの値で打ち切ります。
walk や、その後ろの読み出しが 512 バイトを越えるパケットは拒否されます。
scratch にコピーするホストでは、512 バイトを越える固定長の層も R1 との bounds 検査で失敗します。
[BPF と照合するテスト](dsl-semantics.md#srv6-で読み取り上限を確かめる)では、Lean の `Host.filterBytes` に `codegen.ScratchBufSize` を設定します。

bpf-ninja の scratch バッファは、`createScratch` が作る `ninja_<label>_sc` という PerCPUArray の map で、value の大きさは 512 バイトです。
試験の `pkg/kunai/dsltest` も同じ `ScratchBufSize` の大きさの map を使います。

## 9. packet を写す wrapper の場所を知る

この節では bpf-ninja のラッパーのうち、フィルタの前後を受け持つ関数を示します。
アダプタは `Capabilities` を返すだけなので、次の処理はすべてホスト側にあります。

| 処理 | 場所 |
|---|---|
| コンテキストから R6〜R9 とスタックの -48 を用意します。 | `internal/hook` の `Hook.PacketPrologue` |
| 外側の VLAN タグをメタデータから読みます。 | `internal/hook` の `Hook.OuterVlanTag` |
| hook ごとの `Capabilities` を返します。 | `internal/hook` の `Hook.EntryCaps` と `Hook.FexitCaps` |
| `Capabilities` を仕上げて `kunai.Compile` を呼びます。 | `internal/program/program.go` の `compileFilterWithSlots` |
| タグ、引数の条件、set、フィルタ、パケットの set の lookup を並べます。 | `internal/program/program.go` の `buildFilterBody` |
| scratch を取得し、パケットの先頭を `bpf_probe_read_kernel` でコピーし、R0 と R1 を用意して `Main` を置きます。 | `internal/program/program.go` の `runFilter` |
| 外側の VLAN タグを戻してコピーします。 | `internal/program/program.go` の `wireFrameCopy` |
| XDP native では、パケットのメモリを直接 R0 と R1 に設定して `Main` を置きます。 | `internal/program/program_xdp.go` の `runFilterDirect` |
| `exit` を置き、`Callbacks` をその後ろに並べ、BTF を付けます。 | `internal/program/program.go` の `finishProgram` |
| パケットの set の slot を割り当てて lookup します。 | `internal/program/setslots.go` の `pktSetSlots` |

試験用の最小のラッパーは `pkg/kunai/dsltest/runner.go` の `buildXDPWrapper` です。
XDP のプログラムとして `bpf_xdp_load_bytes` でパケットを scratch にコピーし、同じレジスタの規約でフィルタを実行します。
仕組みは [vocab loader と試験の仕組み](internals/kunai-vocab-and-testing.md#32-dsltest-の-runner-で-packet-を流す) にあります。

## 関連する文書を読む

- [Kunai コンパイラのパイプラインを読む](dsl-internals.md) は、`Output` を作るまでの処理を説明します。
- [Kunai Go ライブラリ API](../../pkg/kunai/README.ja.md) は、`Compile` の使い方を説明します。
- [キャプチャの datapath](capture-datapath.md) は、bpf-ninja のラッパーがフィルタの前後で行う処理を説明します。
- [`codegen/caps.go`](../../pkg/kunai/codegen/caps.go) と [`codegen/codegen.go`](../../pkg/kunai/codegen/codegen.go) は、規約の原典です。
