# capture datapath を kernel の hook から出力ファイルまで追う

このページは、パケットが kernel の hook で選ばれてから出力ファイルに書かれるまでの実装を段階ごとに説明します。
capture の経路を変更する開発者が、各段階の処理とコードの場所を調べるために使います。
利用者向けの操作は [観測点と対象を選ぶ](cli/capture.md) と [出力の説明](cli/output.md) に、コード全体の案内は [実装の案内](architecture/README.md) にあります。

## 全体の流れをつかむ

1 つのパケットは 5 つのステージを順に通ります。
図[-@fig:capture-datapath-stages]は、hook から出力までの経路をステージの番号とともに示します。

![packet が hook から出力に届くまでの 5 つのステージ](../figures/svg/capture-datapath-stages.svg){#fig:capture-datapath-stages width=150mm}

| ステージ | 名前 | 処理 |
|---:|---|---|
| 1 | フィルタ | 引数の条件、set の lookup、kunai または cBPF の式を評価します。 |
| 2 | ring への書き込み | reserve、metadata と record block とパケットの書き込み、submit を行います。 |
| 3 | CPU ごとの ring | `ARRAY_OF_MAPS` から CPU の枠ごとの `RingBuf` を lookup します。 |
| 4 | reader | shard ごとの goroutine が読み、batch にして sink へ渡します。 |
| 5 | writer | pcap-ng の shard ファイル、標準出力、raw-dump のファイルのいずれかに書きます。 |

経路は target プログラムの関数か `--mode xdp` の netdev から始まります。
関数では fentry と fexit の observer が動き、netdev では XDP プログラムが動きます。
ステージ 5 には `--split-by-tag` と `--null-output` の経路もあり、[ステージ 5 で出力を書く](#ステージ-5-で出力を書く) の表に並べています。

単一モードの capture では、ステージ 1 と 2 は kernel の中で動く 1 本の BPF プログラムです。
`pkg/kunai` が生成するのは、ステージ 1 の式の命令列だけです。
context の読み出し、set の lookup、ステージ 2 の書き込みは、`internal/program` がその前後に付けます。
ステージ 3 は eBPF Map で、ステージ 4 と 5 は user space の処理です。

target の関数の入口と出口の両方で判定する capture を、コードでは gated capture と呼びます。
gated capture はステージ 1 と 2 を fentry と fexit の 2 本のプログラムに分けます。

次の表は仕組みごとのコードの場所とこのページの節を示します。

| 仕組み | コード | 節 |
|---|---|---|
| CLI から probe のロードまで | [observer.go](../../cmd/bpf-ninja/observer.go)、[program.go](../../internal/program/program.go) | [capture を組み立てて attach する](#capture-を組み立てて-attach-する) |
| hook の種類ごとの context と verdict | [internal/hook](../../internal/hook/) | [hook の種類ごとに packet を読む](#hook-の種類ごとに-packet-を読む) |
| static 関数の context と証明 | [static_ctx.go](../../internal/program/static_ctx.go)、[static_xdp.go](../../internal/program/static_xdp.go)、[internal/ctxflow](../../internal/ctxflow/) | [static 関数の context を helper で読む](#static-関数の-context-を-helper-で読む) |
| フィルタの gate | [program.go](../../internal/program/program.go)、[program_xdp.go](../../internal/program/program_xdp.go) | [ステージ 1 でフィルターを評価する](#ステージ-1-でフィルターを評価する) |
| set の key と tag | [setslots.go](../../internal/program/setslots.go)、[program.go](../../internal/program/program.go) | [set の key を組み立てて tag を運ぶ](#set-の-key-を組み立てて-tag-を運ぶ) |
| ring への書き込みと `RawSample` | [program.go](../../internal/program/program.go)、[capture.go](../../internal/capture/capture.go) | [ステージ 2 で record を ring に書く](#ステージ-2-で-record-を-ring-に書く) |
| record block | [internal/record](../../internal/record/)、[internal/recordbuild](../../internal/recordbuild/)、[record.go](../../internal/program/record.go) | [record block に判断材料を書く](#record-block-に判断材料を書く) |
| gated capture | [gated.go](../../internal/program/gated.go) | [入口と出口の両方で判定する](#入口と出口の両方で判定する) |
| CPU ごとの ring | [sharded_ringbuf.go](../../internal/program/sharded_ringbuf.go)、[cpu.go](../../internal/program/cpu.go) | [ステージ 3 で CPU ごとの ring に分ける](#ステージ-3-で-cpu-ごとの-ring-に分ける) |
| reader | [internal/capture](../../internal/capture/)、[fastrb](../../internal/capture/fastrb/) | [ステージ 4 で ring を読む](#ステージ-4-で-ring-を読む) |
| writer と layout | [output.go](../../internal/output/output.go)、[fastpcapng.go](../../internal/output/fastpcapng.go) | [ステージ 5 で出力を書く](#ステージ-5-で出力を書く) |
| split writer と byte cap | [split_shards.go](../../cmd/bpf-ninja/split_shards.go)、[bytecap.go](../../cmd/bpf-ninja/bytecap.go)、[lifecycle.go](../../cmd/bpf-ninja/lifecycle.go) | [tag ごとに file を分ける](#tag-ごとに-file-を分ける) |
| merge | [merge.go](../../internal/output/merge.go)、[hookmerge.go](../../internal/output/hookmerge.go)、[splitpath.go](../../internal/output/splitpath.go) | [shard file を合算する](#shard-file-を合算する) |
| raw-dump | [raw_dump.go](../../internal/output/raw_dump.go)、[raw_dump_inmem.go](../../internal/output/raw_dump_inmem.go)、[convert.go](../../cmd/bpf-ninja/convert.go) | [raw-dump で record をそのまま書く](#raw-dump-で-record-をそのまま書く) |
| 計数と status | [export_stats.go](../../internal/program/export_stats.go)、[accounting.go](../../cmd/bpf-ninja/accounting.go) | [計数を capture status にまとめる](#計数を-capture-status-にまとめる) |
| 停止と tag barrier | [program.go](../../internal/program/program.go)、[tag_barrier.go](../../internal/program/tag_barrier.go)、[session.go](../../internal/capture/session.go)、[finalize.go](../../cmd/bpf-ninja/finalize.go) | [停止の順序を守る](#停止の順序を守る) |
| reload 後のプログラムの追跡 | [follow.go](../../internal/program/follow.go)、[follower_lock.go](../../internal/program/follower_lock.go)、[cmd の follow.go](../../cmd/bpf-ninja/follow.go)、[internal/follow](../../internal/follow/) | [reload 後のプログラムへ observer を付ける](#reload-後のプログラムへ-observer-を付ける) |
| tail call の guard | [tailcall_guard.go](../../internal/program/tailcall_guard.go)、[pkg/inject の tailcall_guard.go](../../pkg/inject/tailcall_guard.go) | [tail call の guard を確かめる](#tail-call-の-guard-を確かめる) |

## capture を組み立てて attach する

この節は CLI の引数から BPF プログラムと map ができるまでの呼び出し順を示します。

tracing の capture は、通常は `observerRun.capture` から、[`--stat`](cli/stat.md) と `-w PATH` を併用するときは `observerRun.stat` から始まります。
どちらも `captureStages` で `--mode` ごとの `program.Stage` を作り、`captureLoadProbe` が選んだ loader を呼びます。
loader は `program.LoadMultiPointRecord` か `program.LoadMultiPointRecordFollow` です。
後者は follow が有効な capture で選ばれ、follower 用の snapshot key を予約します。
`--mode xdp` では、`runXDPNative` が `program.LoadXDPNative` を呼びます。
どの経路も得られた `*program.Probe` を `runCaptureLoop` に渡します。

### loader の呼び出し順と builder を選ぶ

2 つの loader は `loadMultiPointRecord` を呼び、この関数が次の順で処理します。

1. `checkCaptureShape` が target、stage、フィルタ、record layout の組み合わせを検査します。stage が 2 つあれば gated capture とし、`gatedStages` が入口、出口の順に並べます。
2. `sharedTargetHook` が全 target に共通の `*hook.Hook` を求めます。パケットの buffer を識別できない hook では `checkIdentHook` が `--record-ident` を拒否します。
3. `compileStages` が stage ごとに 1 回フィルタをコンパイルします。結果は全 target で共有します。
4. `createShardedRingbuf` が ring を作り、`initExportStats` が計数の map を作ります。
5. `createGatedHold`、`createScratch`、`createRecordSnapshot`、`createSetGate` が、必要な補助 map だけを作ります。
6. `attachTargets` は全 target の引数の位置を確認してから、target ごとに `attachTarget` を呼びます。`attachTarget` は stage ごとに `attachPlan.observerInsns` で命令列を作り、`loadTracingProbe` でロードします。全 stage のロードが済むと、`attachLoadedProbe` で順に attach します。

`observerInsns` は次の表のとおり builder を選びます。

| 条件 | builder |
|---|---|
| `--stat` | `buildStatInsns` |
| gated capture の入口 | `buildGatedEntryInsns` |
| gated capture の出口 | `buildGatedExitInsns` |
| record layout を持つ capture | `buildRecordingInsns` |
| それ以外 | `buildTracingInsnsForHook` |

`buildTracingInsnsForHook` は record layout を nil にして `buildRecordingInsns` を呼びます。
`--stat -w PATH` では、[`buildStatInsns`](../../internal/program/stat.go) が作る命令列が全表を更新したあと、`emitStatCapture` の命令列が `ninja_capture_on` を調べ、`captureWithRecord` で record を書きます。
`-w` がなければ `observerRun.stat` は `LoadStat` を使い、observer は集計を終えると終了します。
フィルタと map は全 target で共有し、命令列だけを target ごとに作ります。
target ごとに変わるのは、引数の offset、static 関数の context の読み方、fexit の戻り値の位置です。

`loadTracingProbe` はロードの前に `checkObserverHelpers` で命令列の helper 呼び出しを検査します。
observer が呼べる helper はこの関数の一覧にあるものだけなので、新しい helper を使う変更では一覧も更新します。一覧と検査の範囲は [生成する observer が呼べる helper を知る](observer-helpers.md) にあります。
プログラム名は `bpf_ninja_entry` と `bpf_ninja_exit` です。

`attachTarget` は、target のプログラムをロードする前に `checkTracedTailCallTarget` を呼びます。この検査は [tail call の guard を確かめる](#tail-call-の-guard-を確かめる) にあります。
`attachTarget` が reason を付けて返した target は skip され、capture は残りの target で続きます。
reason のない error が返ると、ロード全体が失敗します。
1 つも attach できなければ、`no target attached` で失敗します。
結果は `Probe.TargetDiagnostics` と `Probe.AttachedTargetIndices` に入ります。

flow-dissector の `--mode exit` では、`attachFlowDissectorNhoffEntry` が companion の fentry `bpf_ninja_nhoff` を、stage の fexit より先に同じ関数へ attach します。
この fentry は、target が `flow_keys->nhoff` を書き換える前の L3 offset を map `ninja_fd_nhoff` に保存し、fexit がその値を使います。
fentry を先にするのは、tail call を行うプログラムの関数には、fexit を attach したあとに何もロードできないためです。理由は [tail call の guard を確かめる](#tail-call-の-guard-を確かめる) にあります。

保存した値は attach の順序に依存しません。
fentry は `valid` を 0 にしてから、ctx の pointer、L3 offset、`valid = 1` を書きます。
fexit は ctx の pointer が一致して `valid` が 1 のときだけ値を使い、`valid` を 0 に戻します。
値を使えないときは、skb の network header から L3 offset を求めます。

### 作成する map とレジスタ、stack の規約を知る

capture が作る map は次のとおりです。
`<label>` は `entry`、`exit`、`gated`、`xdp` のいずれかです。

| map の名前 | 型 | 作る関数 | 用途 |
|---|---|---|---|
| `ninja_<label>_rb_outer` | `ArrayOfMaps` | `createShardedRingbuf` | CPU 番号から inner の ring を lookup します。 |
| `ninja_<label>_rb_in` | `RingBuf` | `createShardedRingbuf` | shard ごとの ring です。 |
| `ninja_stats` | `PerCPUArray` | `initExportStats` | export の計数を持ちます。 |
| `ninja_<label>_sc` | `PerCPUArray` | `createScratch` | フィルタが読むパケット先頭のコピーを置きます。value は `scratchBufSize` の 512 byte です。 |
| `ninja_<label>_rec` | `PerCPUArray` | `createRecordSnapshot` | `--record filter` が比較した値の snapshot を置きます。 |
| `ninja_closed` | `Hash` | `initTagBarrier` | 閉じた tag の tombstone を持ちます。 |
| `ninja_gated_hold` | `PerCPUArray` | `createGatedHold` | gated capture の hold slot です。 |
| `ninja_hold_stop` | `Array` | `createGatedHold` | fentry に hold の書き込みをやめさせるフラグです。 |

tracing の命令列は次のレジスタの規約を共有します。
この規約は `hook.Hook.PacketPrologue` の契約として定義されています。

| レジスタ | 内容 |
|---|---|
| R6 | context への pointer です。 |
| R7 | パケットの先頭です。 |
| R8 | `orig_len` です。XDP native では `data_end` です。 |
| R9 | 読めるパケットの長さです。`sk_buff` を見る hook では linear head の長さです。 |

名前の付いた stack slot は次のとおりです。
同じ offset を時期によって使い分ける slot があるので、変更するときは `program.go` の eBPF program generation のコメントで生存区間を確かめてください。

| 定数 | offset | 用途 |
|---|---|---|
| `tagSlot` | -8 | 一致した set の tag を持ちます。 |
| `savedReturnSlot` | -12 | fexit で読んだ戻り値を持ちます。 |
| `wakeFlagSlot` | -24 | submit に渡すフラグを持ちます。 |
| `reservedSlot` | -32 | reserve した領域への pointer を持ちます。 |
| `pktSetKeyFloor` から `pktSetKeyTop` | -40 から -24 | パケットから取り出した set の key を置きます。 |
| `codegen.KunaiStackTop` | -56 | これより下は、式の実行中に kunai が使います。 |
| `recordValidSlot` | -64 | entry の record block の valid bit を集めます。 |
| `gatedOrigLenStash` | -72 | gated capture の入口で `orig_len` を退避します。 |
| `identSlots` | -96 から -80 | `--record-ident` のとき、ident block の 2 語を、予約した領域に書くまで持ちます。 |
| `setKeyBase` | -120 | 引数から作る set の key を置きます。 |
| `argMemberTmp` | -128 | pointer 引数の読み出しに使う一時領域です。 |

tracing の引数配列への pointer は -48 に退避します。

## hook の種類ごとに packet を読む

hook registry は target プログラムの種類ごとの違いを 1 つの `hook.Hook` にまとめます。
呼び出し側は `hook.ByProgramType` か `hook.ByName` で hook を取得し、プログラムの種類による分岐を各所に書きません。

`Hook` は次の項目を持ちます。

| field | 内容 |
|---|---|
| `Kind`、`ProgTypes` | hook の名前と、対応する `ebpf.ProgramType` です。 |
| `PacketPrologue` | context をもとに R6 から R9 を用意する命令列を返します。 |
| `OuterVlanTag` | `sk_buff` の metadata にある外側の VLAN tag を読む命令列を返します。tc だけが持ちます。 |
| `EntryCaps`、`FexitCaps` | fentry と fexit のコンパイルに渡す kunai の capability を返します。 |
| `Identity` | packet identity を読む命令列を返します。 |
| `Actions` | verdict の値と pcap-ng の interface 名の対応です。 |
| `LinkType` | pcap-ng の link type です。 |

11 種の hook の違いを次の表に示します。

| `Kind` | `ProgTypes` | `args[0]` | パケットの範囲 | identity | `LinkType` |
|---|---|---|---|---|---|
| `xdp` | `XDP` | `struct xdp_buff *` | offset 0 の `data` と offset 8 の `data_end` | offset 24 の `data_hard_start` | `LinkTypeEthernet` |
| `tc` | `SchedCLS`、`SchedACT` | `struct sk_buff *` | BTF で求めた `data`、`len`、`data_len` | `sk_buff` の pointer | `LinkTypeEthernet` |
| `cgroup-skb` | `CGroupSKB` | `struct sk_buff *` | tc と同じ | `sk_buff` の pointer | `LinkTypeRaw` |
| `netfilter` | `Netfilter` | `struct bpf_nf_ctx *` | `ctx->skb` を読み、あとは tc と同じ | `ctx->skb` の pointer | `LinkTypeRaw` |
| `lwt` | `LWTIn`、`LWTOut`、`LWTXmit`、`LWTSeg6Local` | `struct sk_buff *` | tc と同じ | `sk_buff` の pointer | `LinkTypeRaw` |
| `flow-dissector` | `FlowDissector` | `struct bpf_flow_dissector *` | `skb` または `[data + nhoff, data_end)` の L3 窓 | `ctx->data` | `LinkTypeRaw` |
| `sk-reuseport` | `SkReuseport` | `struct sk_reuseport_kern *` | `ctx->skb` を読み (NULL/空を skip)、L3 復元 | `ctx->skb` の pointer | `LinkTypeRaw` |
| `socket-filter` | `SocketFilter` | `struct sk_buff *` | tc と同じ | `sk_buff` の pointer | `LinkTypeEthernet` |
| `sock-ops` | `SockOps` | `struct bpf_sock_ops_kern *` | `skb`/`syn_skb` を読み (TX/空を skip)、L3 復元 | context の pointer | `LinkTypeRaw` |
| `sk-skb` | `SkSKB` | `struct sk_buff *` | tc と同じ | `sk_buff` の pointer | `LinkType(147)` |
| `sk-msg` | `SkMsg` | `struct sk_msg *` | BTF で求めた `data`、`data_end`、`sg.size` | context の pointer | `LinkType(147)` |

`xdp_buff` の offset は命令列に直接書いてあります。
`sk_buff` や各ラッパー構造体 (`bpf_nf_ctx`、`bpf_flow_dissector`、`sk_reuseport_kern`、`bpf_sock_ops_kern`、`sk_msg`) の offset は kernel バージョンで変わるため、実行時に kernel BTF から求めます。
[skbuff_btf.go](../../internal/hook/skbuff_btf.go) の `SkBuffPacketOffsets` と `SkBuffL3Offsets`、および各 hook の BTF 解決関数は結果を `sync.Once` で保持します。
VLAN の member は `skBuffVlanOffsets` が求めます。
`findMember` が無名の union と struct をたどり、`vlan_present` の bit がある kernel ではその位置も記録します。

`sk_buff` を見る hook では、R9 は linear head の長さ `len - data_len` になります。
frag にある byte は capture に入りませんが、R8 の `orig_len` には `len` が入るので長さには数えられます。
XDP の tracing hook では R8 は `data_end - data` で、multi-buffer の frag を数えません。
L3 開始の hook (`cgroup-skb`、`netfilter`、`lwt`、`flow-dissector`、`sk-reuseport`、`sock-ops`) は `LinkTypeRaw` (101)、L7 sockmap 系 (`sk-skb`、`sk-msg`) は `DLT_USER0` (147) です。

### verdict と hook の一致を扱う

`Actions` は exit の出力で verdict ごとの interface 名になります。
符号付きの verdict は u32 の bit pattern で持つので、`TC_ACT_UNSPEC` は `0xffffffff` です。

| hook | verdict の値と interface 名 |
|---|---|
| xdp | 0 から 4 は順に `xdp:ABORTED`、`xdp:DROP`、`xdp:PASS`、`xdp:TX`、`xdp:REDIRECT` です。 |
| tc | -1 は `tc:TC_ACT_UNSPEC` です。0 から 4 は順に `tc:TC_ACT_OK`、`tc:TC_ACT_RECLASSIFY`、`tc:TC_ACT_SHOT`、`tc:TC_ACT_PIPE`、`tc:TC_ACT_STOLEN` です。5 から 8 は順に `tc:TC_ACT_QUEUED`、`tc:TC_ACT_REPEAT`、`tc:TC_ACT_REDIRECT`、`tc:TC_ACT_TRAP` です。 |
| cgroup-skb | 0 は `cgroup-skb:SK_DROP`、1 は `cgroup-skb:SK_PASS` です。 |
| netfilter | 0 は `netfilter:NF_DROP`、1 は `netfilter:NF_ACCEPT` です。 |
| lwt | 0、2、7、128 は順に `lwt:BPF_OK`、`lwt:BPF_DROP`、`lwt:BPF_REDIRECT`、`lwt:BPF_LWT_REROUTE` です。 |
| flow-dissector | 0、2、129 は順に `flow-dissector:BPF_OK`、`flow-dissector:BPF_DROP`、`flow-dissector:BPF_FLOW_DISSECTOR_CONTINUE` です。 |
| sk-reuseport | 0 は `sk-reuseport:SK_DROP`、1 は `sk-reuseport:SK_PASS` です。 |
| socket-filter | 0 は `socket-filter:SKF_DROP`、非ゼロは `socket-filter:SKF_PASS` に集約されます (`--func` の生 return を除く)。 |
| sock-ops | 0 は `sock-ops:SOCK_OPS_ZERO`、非ゼロは `sock-ops:SOCK_OPS_NONZERO` に集約されます (`--func` の生 return を除く)。 |
| sk-skb、sk-msg | 0/1 は `SK_DROP`/`SK_PASS` に対応し、`sk-skb` では `stream_parser` の非ゼロ返却も 1 に集約します。 |

`sharedTargetHook` は全 target が同じ `*Hook` に属することを求めます。
`SchedCLS` と `SchedACT` は同じ tc の hook なので混在できます。
異なる hook が混じると `mixed target hooks` で失敗します。
target の hook の種類は `attach.Target.EffectiveHookType` が返します。

`--mode xdp` は registry の prologue を使いません。
`loadXDPPacketPointers` が `xdp_md` の `data` と `data_end` を読み、verifier が packet pointer として扱う値をそのまま使います。
出力の設定には `hook.ByName(hook.KindXDP)` の hook を使います。

## static 関数の context を helper で読む

static 関数に attach すると、kernel がその関数の prototype を捨て、`args[0]` が scalar として扱われる場合があります。
この節の仕組みは、その場合に context を `bpf_probe_read_kernel` で読み、読んでいる値が本当に context であることを別に確かめます。

`Probe.staticTarget` は target の関数について BTF linkage が `btf.StaticFunc` かどうかを調べます。
static であれば、`staticNeedsProbeRead` が hook の `PacketPrologue` だけを持つ小さな tracing プログラムを attach せずにロードします。
verifier の log に `R6 invalid mem access 'scalar'` があれば、直接の読み出しはできないと判定します。
この判定は kernel のバージョンごとではなく target ごとに行います。

直接読めない target では、`staticProbeReadHook` が hook のコピーを作り、prologue と identity を差し替えます。

| hook | 差し替える関数 | 読み方 |
|---|---|---|
| xdp | `staticXDPHook` | `xdp_buff` の先頭 16 byte を stack にコピーし、`data` と `data_end` を取り出します。identity は `probeReadIdentity` で offset 24 を読みます。 |
| tc、cgroup-skb、lwt、socket-filter、sk-skb | `staticTCHook` | `staticSkbPrologue` が `data`、`len`、`data_len` をアライン済みスパンで一括読み込みします。identity は `sk_buff` の pointer のままです。 |
| netfilter | `staticNFHook` | 先に `bpf_nf_ctx` の `skb` を読み、あとは tc と同じです。identity も helper で読みます。 |
| flow-dissector | `staticFlowDissectorHook` | `data`、`data_end`、`skb`、`flow_keys->nhoff` を helper で読み、L3 先頭へ正規化します。 |
| sk-reuseport | `staticSkReuseportHook` | `ctx->skb` (NULL や空 skb は skip) を読み、`head + network_header` で L3 を復元します。 |
| sock-ops | `staticSockOpsHook` | pre-IP TX コールバックを skip し、`skb`/`syn_skb` から `head + network_header` で L3 を復元します。 |
| sk-msg | `staticSkMsgHook` | `sk_msg` から `data`、`data_end`、`sg.size` を helper で読みます。 |

helper が失敗した呼び出しは `exit` へジャンプし、何も書きません。
この経路の fexit は戻り値の位置を BTF から決められないため、`stageReturnOffset` が `fexitReturnViaHelper` を返し、`loadSavedReturn` が `bpf_get_func_ret` で戻り値を読みます。
`staticTCHook` の `OuterVlanTag` は error を返すので、この経路で `--tc-vlan-reinsert` のフィルタは使えません。
gated capture の出口は失敗しうる prologue より先に深さを戻して hold を消費します。
`buildGatedExitInsns` の `deferPrologue` がこの順序を選びます。

kernel が prototype を捨てたあとは、`args[0]` の中身を verifier が検査しません。
別の pointer を context として読むと無関係な kernel memory をパケットとして書いてしまうため、`staticCtxProbeRead` は `checkStaticCtxArgForTarget` で context の証明を求めます。

- `checkStaticCtxArg` は、target の translated instructions を `target.Info()` と `info.Instructions()` で読みます。読めなければ target を拒否します。
- `hidesHelperIDs` は、amd64 以外の host で helper の ID が 0 に隠されている dump を拒否します。
- `ctxflow.CallsRefusal` は、target の関数へのすべての呼び出しが第 1 引数に context を渡すことを確かめ、示せない理由を文字列で返します。

`internal/ctxflow` の `Prove` は BTF の関数ごとに context の所在を追います。
状態は R0 から R9 と、fp-8 から fp-512 までの 8 byte の stack slot ごとに持ちます。
entry 関数と global 関数は BTF の context 引数から追い始めます。
static 関数は、直接の呼び出し元がすべて証明済みで、呼び出しの時点で context 引数のレジスタに context がある場合だけ証明されます。
stack 渡しの引数、間接 jump、関数の先頭に届かない call、関数の外へ出る制御があれば、証明を打ち切ります。

`inject-run` が生成した hook である `Generated` の target では、`skipGeneratedCtxProof` によってこの証明を省きます。
その場合は reason が `attach.TargetStaticCtxUnchecked` の診断を 1 件残します。
証明や判定に失敗した target は reason が `attach.TargetStaticCtxRefused` になり、その target だけが skip されます。

## ステージ 1 でフィルターを評価する

ステージ 1 はパケットを書くかどうかを決めます。
どの条件でも、一致しなければ `exit` label へジャンプし、何も書かずにプログラムを終えます。

`buildFilterGate` は hook の `PacketPrologue` を置きます。
fexit では続けて `loadSavedReturn` が戻り値を `savedReturnSlot` に保存します。
そのあとに `buildFilterBody` が次の順で命令を並べます。

1. `emitTagSlotZero` が `tagSlot` を 0 にします。
2. `buildArgFilter` が `--arg-filter` の条件を引数の配列から評価します。
3. `emitSetFilters` が引数から set の key を作り、lookup します。
4. `emitPktSetKeyZeroing` がパケット用の key buffer を 0 にします。
5. `runFilter` がパケットの先頭を scratch にコピーし、式の命令列を実行します。
6. `emitPktSetLookups` が、式が key buffer に書いた値で set を lookup します。

tracing プログラムはパケットの memory を scalar として読めないため、`runFilter` は `bpf_probe_read_kernel` でパケットの先頭を scratch map の value にコピーします。
コピーする長さは R9 と `scanLen` の小さいほうです。
`scanLen` は `filterScanLen` が決めます。
`codegen.Output.Capture.FilterMinPrefix` が 1 から `scratchBufSize` の範囲にあればその値を使い、そうでなければ `scratchBufSize` を使います。
`--observer-prefetch` は `ObserverPrefetch` を立て、常に `scratchBufSize` を読むようにします。

式の命令列は R0 に scratch の先頭、R1 に scratch の末尾を受け取り、R2 に結果を置いて `filter_result` label に到達します。
R2 が 0 なら `exit` へジャンプします。
式が空の stage では `runFilter` は命令を生成せず、どの stage にも式がなければ scratch map も作りません。

### 式のコンパイルと hook ごとの差分

式のコンパイルは `compileFilterWithSlots` が行います。
DSL では hook の `EntryCaps` か `FexitCaps` を `kunai.Compile` に渡します。
fexit では `savedReturnFetcher` を `ActionFetcher` に入れるので、式の `action` は `savedReturnSlot` を読みます。
`--cbpf` は `compileCBPF` を使い、この経路は `enable_libpcap` の build tag を付けた build にだけあります。

fexit の戻り値の位置は `fexitPrototypeOffset` が BTF の prototype から求めます。
引数は 1 個から 5 個の整数か pointer で、先頭は pointer、戻り値は 32 bit の整数である必要があります。
位置は tracing の引数配列の中で、引数の個数に 8 を掛けた offset です。

`--tc-vlan-reinsert` は `TCVlanReinsert` を立てます。
このとき式は wire 上の frame に対してコンパイルされ、`wireFrameCopy` が MAC address のあとに 4 byte の VLAN tag を挟んだコピーを scratch に作ります。
書き出すパケットの byte は変わりません。

`--mode xdp` では `runFilterDirect` が R0 に R7、R1 に R8 を入れ、式をパケットの memory の上で直接実行します。

### set の key を組み立てて tag を運ぶ

set の lookup では、key を stack に組み立ててから、その key で pinned map を調べます。
key の作り方は値の出どころによって 2 つあります。

#### 引数から key を組み立てる

引数から作る key は `emitSetFilters` が扱います。

- key buffer は `setKeyBase` から始まる 64 byte で、大きさは `setmap.MaxKeySize` です。この領域は `runFilter` より前にだけ使います。
- `keyHasGaps` が真の set では、field が覆わない padding があるので、先に buffer を 0 にします。
- 整数の引数は `emitIntArgLoad` で読み、pointer の先の member は `emitArgMemberLoad` で読みます。後者は `bpf_get_func_arg` で pointer を得て、`bpf_probe_read_kernel` で member を読みます。
- 読んだ値は `setKeyBase + FieldOff` に `FieldSize` の幅で書きます。

#### パケットから key を組み立てる

パケットから作る key は [setslots.go](../../internal/program/setslots.go) の `pktSetSlots` が扱います。
この型は `codegen.SetSlotResolver` を実装し、kunai に stack の offset だけを渡します。

- DSL の `layer[field in @NAME]` をコンパイルするとき、kunai は `SlotFor` を呼びます。
- `SlotFor` は、その set を初めて見たときに key buffer を割り当てます。`pktSetKeyTop` の -24 から下へ、`keyAlign` が返す alignment に揃えて確保します。
- 領域の下限は `pktSetKeyFloor` の -40 なので、全 set の key の合計は 16 byte までです。超えると `allocErr` が error を返します。
- scalar の set は key が 1 field なので、DSL の field 名と key の field 名が違っていても一致させます。
- 式の命令列は、取り出した field をその offset に書きます。式のあとで `emitPktSetLookups` が `referencedSets` の順に各 set を lookup します。

#### lookup を実行して tag を運ぶ

どちらの経路も、lookup の本体は `emitSetLookup` です。

1. `bpf_map_lookup_elem` を呼び、NULL なら `exit` へジャンプします。
2. value が state の field を持つ set では、state が 0 以外の entry を不一致として扱います。0 は `setmap.StateActive` です。
3. value の offset 0 から tag を読み、`tagSlot` に書きます。読む幅は 1、2、4、8 byte のいずれかで、それ以外の幅の value では 0 を書きます。

複数の lookup は AND で結ばれます。
一致した lookup は必ず `tagSlot` を上書きするので、最後に実行した lookup の tag が残ります。
実行順は、引数の set が `TargetFilters.Sets` の順で、そのあとにパケットの set が式に現れた順で続きます。

tag は次の経路で metadata に届きます。

```
set の value の先頭  →  tagSlot (stack -8)  →  metadata の offset 16 (u32)  →  capture.Packet.Tag
```

epilogue は `tagSlot` の下位 32 bit を metadata に書きます。
gated capture の入口は tag を hold の `holdTag` にコピーし、`captureFromHold` が入口の record にその値を書きます。
出口の record には、出口の stage の `tagSlot` が入ります。
user space では `--split-by-tag` がこの値で出力先を分けます。

## ステージ 2 で record を ring に書く

ステージ 2 は、フィルタを通過したパケットを 1 件の record として ring に書きます。
tracing では `captureWithRecord` が、`--mode xdp` では `captureXDPNative` がこの epilogue を作ります。
`captureWithRingbuf` は、record block なしで `captureWithRecord` を呼びます。

epilogue は次の順で動きます。

1. `bpf_ktime_get_ns` で時刻を取得し、stack に退避します。XDP native では、`--rx-hwts` で `HWTimestampKfuncID` が解決済みなら `bpf_xdp_metadata_rx_timestamp` を先に呼び、0 以外が返ったときだけ `bpf_ktime_get_ns` に進みます。
2. `bpf_get_smp_processor_id` で CPU 番号を取得し、`emitShardedRBReserve` がその番号で outer map から inner の ring を lookup します。
3. `emitWakeFlag` が submit に渡すフラグを決めます。
4. `bpf_ringbuf_reserve` で固定長の領域を予約します。長さは `metadataSize`、`identSize()`、record block の大きさ、`maxCapLen` の和です。`--record-ident` を指定すると ident block の分だけ 16 バイト増えます。
5. `--record` の capture では `emitRecordBlock` が record block を書きます。
6. metadata の各 field を書きます。
7. パケットを `min(R9, maxCapLen)` byte だけ領域にコピーします。tracing は `bpf_probe_read_kernel` を、XDP native は `bpf_xdp_load_bytes` を使います。
8. `bpf_ringbuf_submit` で、領域を reader から読めるようにします。

reserve の長さは即値で渡します。
実際にコピーした長さは metadata の `caplen` で伝えます。
reserve と submit を使うのは、`bpf_ringbuf_output` が行う内部の memcpy を 1 回省くためです。

`maxCapLen` は `codegen.Output.Capture.MaxCapLen` です。
DSL の `capture` 句があればその長さになり、なければ 0 が返って `DefaultCapLen` の 1500 を使います。
`--snaplen` は `SnaplenOverride` を通じてこの値を上書きします。
gated capture の入口の長さは、入口の stage の値から `createGatedHold` が決めます。

submit のフラグは `ringbufSubmitFlag` が読み込みます。
`emitWakeFlag` は `bpf_ringbuf_query` で ring の大きさと溜まった量を読みます。
この record で溜まった量が ring の 4 分の 1 の倍数を越えるときは `BPF_RB_FORCE_WAKEUP` を、越えないときは `BPF_RB_NO_WAKEUP` を `wakeFlagSlot` に置きます。
`--no-wakeup` は `capture.NoWakeup` を立て、query を省いて常に `BPF_RB_NO_WAKEUP` を渡します。
フラグに 0 は使いません。
0 を渡すと、reader が追いついているたびに kernel が wakeup を発行するからです。

失敗した経路は計数の label へジャンプします。
outer map の lookup が NULL なら `rb_lookup_fail`、reserve が NULL なら `rb_fail`、パケットのコピーが失敗すれば `rb_copy_fail` です。
`rb_copy_fail` は `bpf_ringbuf_discard` で領域を破棄し、続けて `rb_copy_count` で失敗を数えます。
これらの label は `emitExportTerminals` が置きます。

`--mode xdp` のプログラムは、書いたあと `XDP_PASS` を返します。
`--bench-drop` は `XDPNativeBenchDrop` を立て、戻り値を `XDP_DROP` に変えます。

### RawSample の layout を読む

ring に書く 1 件の record を `RawSample` と呼びます。
定義は [capture.go](../../internal/capture/capture.go) にあり、`ParseRawSample` が `capture.Packet` に変換します。

```
RawSample = [ metadata 32 byte ] [ ident block 16 byte ] [ record block ] [ packet (caplen byte) ] [ 使わない残り ]
```

metadata の field は次のとおりです。
複数 byte の field はすべて host の byte order で、reader は `binary.NativeEndian` で読みます。

| offset | size | field | 内容 |
|:------:|:----:|:------|:-----|
| 0 | 8 | `kernel_ts_ns` | `bpf_ktime_get_ns` の値です。gated capture の入口の record では、hold に保存した入口の時刻です。 |
| 8 | 4 | `action` | fexit では target の戻り値です。単独の fentry は 0、XDP native は `XDP_PASS` の 2 を書きます。 |
| 12 | 1 | `mode` | 下位 6 bit は 0 が入口、1 が出口、2 が XDP native です。`ModeRecordFlag` の `0x80` は record block が、`ModeIdentFlag` の `0x40` は ident block が続くことを表します。 |
| 13 | 1 | `site_id` | `--record` の capture で target ごとに振る 1 から 255 の番号です。それ以外では 0 です。 |
| 14 | 2 | `caplen` | 続くパケットの有効な byte 数です。 |
| 16 | 4 | `tag` | 一致した set の tag です。一致した set がなければ 0 です。 |
| 20 | 8 | `packet_id` | gated capture で入口と出口の record を対応付ける ID です。それ以外では 0 です。 |
| 28 | 4 | `orig_len` | snaplen で切る前のパケットの長さです。 |

- `capture.MetadataSize` と `internal/program` の `metadataSize` は同じ 32 です。`TestMetadataSizeMatchesCapture` がこの一致を検査します。
- 予約した領域のうち、producer が書くのは metadata、ident block、record block、`caplen` byte のパケットだけです。`ParseRawSample` は `caplen` の範囲だけを `Packet.Data` にします。
- `ParseRawSample` は、長さが足りない record と `mode` が 2 を超える record を error にします。reader はこれを `Malformed` に数えます。
- gated capture では、入口の record は出口の判定のあとに書かれるので、`action` に最終の戻り値を持ちます。

### ident block にパケットの識別子を書く

`--record-ident` を付けると、すべての record が ident block を持ちます。
ident block は 64 bit の 2 語で、パケットの buffer を識別するカーネルのアドレスです。
[ident.go](../../internal/program/ident.go) が書きます。

| `Hook.IdentNames` | 1 語目 | 2 語目 |
|---|---|---|
| `data_hard_start`（xdp） | `xdp_buff->data_hard_start` | 0 |
| `skb`、`head`（`sk_buff` の hook） | `sk_buff` のアドレス | `skb->head`。読めなければ 0 |

- `emitIdentStash` は、フィルタのあと、予約の前に、2 語を `identSlots` へ読み出します。`emitIdentCopy` がそれを record に書きます。gated capture の入口では hold に書きます。
- `--stat -w PATH` では、パケットから得た値もスタックの同じ 2 か所（-96 と -88）を使うことがあります。全表が値を読み終え、記録が有効だと確認してから、observer が識別子を読み出します。
- writer は各 EPB の `opt_comment` に、`data_hard_start=0x...` または `skb=0x... head=0x...` として書きます。
- `IdentNames` が nil の hook は、この flag を拒否します。flow-dissector、sock-ops、sk-msg などです。
- flag を付けなければ、この命令はどのプログラムにも入らず、record にも block は付きません。

### record block に判断材料を書く

record block は、パケットと一緒に hook の引数や member の値を記録する領域です。
`--record` が有効な target の record だけが持ち、writer が pcap-ng のコメントに変換します。

#### layout を決めて block の形を定める

layout は probe のロード時に target ごとに決まります。
`recordRequest.layouts` が target ごとに `recordbuild.Build` を呼び、`record.Layout` を作ります。

- `--record` の既定値は `filter` です。明示しない場合は、`inject-run` が生成した hook である `Generated` の target だけが記録します。
- `buildFilter` は、`--arg-filter` の条件と set の key の field を重複なく並べます。field は `record.MaxFields` の 32 個までです。
- `buildEntry` は、hook の引数のうち `site`、`info`、`status`、`ret`、`key`、`arg`、`value` という名前のものを記録の対象にします。key と value は `--record-max` の byte 数で切ります。
- コメントの最大長が `record.MaxCommentBytes` を超える layout は使いません。明示した `--record` では error になります。
- `--mode xdp`、`--arg-echo`、gated capture、`--raw-dump`、`--dump-asm` では記録しません。明示した `--record` は `recordRequest.unsupported` が拒否します。

block の形は [internal/record](../../internal/record/) が定義します。

```
共通の header (record.HeaderSize = 8 byte)
  0  u16  len       header を含む block 全体の長さ
  2  u8   version   record.BlockVersion
  3  u8   kind      record.KindFilter または record.KindEntry
  4  u32  valid     field を読めたことを表す bit

KindFilter   8 から、field ごとに u64 を Layout.Fields の順に置く
KindEntry    8  u32  site
            12  u16  key_len
            14  u16  value_len
            16  u64  status
            24  key の byte、続けて value の byte
```

#### kernel 側で block を書く

kernel 側では、[record.go](../../internal/program/record.go) の `emitRecordBlock` が block を書きます。

- `captureWithRecord` は、block の大きさを reserve の長さに加え、`recordMode` で `mode` に `capture.ModeRecordFlag` を立てます。
- filter の block は、フィルタが比較した値そのものを記録します。`emitSnapStore` が比較の時点で値を `ninja_<label>_rec` に保存し、`emitRecordBlock` がそこから block にコピーします。同じ field は 1 回だけ読み、条件と set の key の両方がその値を使います。
- entry の block は、reserve のあとに引数を読みます。pointer の先は `bpf_probe_read_kernel` で読み、読めた field の bit を `recordValidSlot` に集めて `valid` に書きます。

site id は capture の中だけで通用する番号です。
target の index に 1 を足した値で、`checkCaptureShape` が target を 255 個までに制限します。
`inject-run` の `--site` が扱う pc とは別の値です。
記録する capture では、layout を持たない target も自分の site id を書きます。

#### user space でコメントに変換する

user space では次の順で処理します。

1. `ModeIdentFlag` が立っていれば、`ParseRawSample` は metadata の直後の 16 バイトを `Packet.Ident` に読み込みます。`ModeRecordFlag` が立っていれば、次の u16 が `Packet.Record` に入る block の長さを表します。パケットはそのあとから始まります。
2. `recordOutput` が出力を hook layout に切り替え、target ごとに 1 つの interface を作ります。
3. `Writer.recordComment` が `SiteID` で layout を選び、`Layout.AppendComment` が block を `NAME=VALUE` の並びに変換します。
4. `FastNgWriter.WriteHookPacket` が、その文字列を EPB の `opt_comment` として書きます。

exit の capture では `Config.RecordReturn` が立ち、コメントの先頭に `return=0x` と 8 桁の戻り値が付きます。
コメントの書式は [hook での capture の記録の節](inject-hook-capture.md#判断材料を-packet-と一緒に記録する) にあります。

## 入口と出口の両方で判定する

gated capture は、入口の式と出口の式の両方に一致したパケットだけを書きます。
入口のパケットは判定が出るまで ring に書けないので、fentry が CPU ごとの hold slot に保持し、fexit が判定してから書きます。

`gatedStages` は次の条件を検査します。

- stage は入口と出口の 1 つずつです。
- target は 1 つの関数です。

gated capture では、`attachTarget` は両方のプログラムをロードしてから、fexit を先に attach します。
hold を消費するプログラムがないうちに、fentry が深さを取ったり hold を書いたりしないようにするためです。
fentry を先に attach すると、実行の多い target では開始時に記録を失い、capture の status が `incomplete` になります。

### hold map の構造と fentry、fexit の手順

hold は `ninja_gated_hold` という `PerCPUArray` です。
entry は `holdSlots` 個です。`holdSlots` は定数 `maxHoldSlots` (10) で初期化する変数で、テストから上限を下げられます。
index は、その CPU で入れ子になった呼び出しの深さです。

各 slot の先頭には `holdHdr`（232 バイト）があり、`--record-ident` を指定すると、その直後に 16 バイトの ident block が続きます。
`holdBytes()` はこの合計を返します。
`--emit exit` 以外では、そのあとに入口のパケットを保存します。

slot の主な field は次のとおりです。

| 定数 | 内容 |
|---|---|
| `holdTs` | 入口の時刻です。入口の record の時刻になります。 |
| `holdFrame` | 入口で読んだ packet identity です。 |
| `holdCapLen`、`holdOrigLen` | コピーした byte 数と、入口でのパケットの長さです。 |
| `holdValid` | fentry が書き、fexit がまだ消費していないことを表します。 |
| `holdTag` | 入口の stage で一致した set の tag です。 |
| `holdSeq` | packet id の下位になる、CPU ごとの通し番号です。 |
| `holdCopyErr` | 入口のパケットをコピーした helper の戻り値です。 |
| `holdInv` | この hold を書いた呼び出しの番号です。 |
| `holdExitLen` | 出口でのパケットの長さです。 |
| `holdDepth`、`holdNextSeq`、`holdNextInv`、`holdEnterJ`、`holdEnterI` | slot 0 だけが使う、深さ、通し番号、深さごとの入口の jiffies と呼び出し番号です。 |

#### fentry で hold に保存する

fentry の `buildGatedEntryInsns` は次の順で動きます。

1. いちばん内側の開いた深さで、入口の jiffies が 1 jiffy より前なら、深さを 0 に戻して `statHoldResync` を数えます。fexit が skip されて深さが戻らなかった場合に備える処理です。
2. 一致するかどうかにかかわらず、フィルタの前に深さを 1 つ進めます。呼び出しに番号を振り、入口の jiffies と番号を `holdEnterJ` と `holdEnterI` に記録します。
3. `buildFilterGate` と `emitTagBarrier` を実行します。
4. `ninja_hold_stop` のフラグが立っていれば、何も書かずに終わります。
5. 深さが `holdSlots` を超えていれば、`statHoldOverflow` を数えて終わります。
6. slot がまだ valid なら `statHoldOverwrite` を数え、そのうえで上書きします。
7. 時刻、identity、長さ、tag、番号を書き、`--emit exit` でなければパケットを `bpf_probe_read_kernel` でコピーします。

#### fexit で照合して record を書く

fexit の `buildGatedExitInsns` は次の順で動きます。

1. 深さを 1 つ戻します。深さが 0 なら fentry が動いていないので終わります。
2. その深さの slot を lookup し、`holdValid` が 0 なら終わります。0 でなければ、まず 0 にして消費します。
3. `holdInv` が自分の呼び出し番号と違うか、`holdFrame` が自分の identity と違えば、`hold_unpaired` へジャンプして `statHoldUnpaired` を数えます。
4. `buildFilterBody` で出口の式を評価します。
5. `emitTagBarrier` で出口の tag を調べ、続けて hold の tag も同じ map で調べます。
6. `--emit exit` でなければ `holdCopyErr` を調べ、0 以外なら `copy_fail` に数えます。
7. packet id を `cpu << packetIDCPUShift | seq` として作ります。`cpu` は CPU 番号、`seq` は hold slot の `holdSeq` の位置にある通し番号で、`packetIDCPUShift` は 48 です。
8. `--emit` に従って record を書きます。`captureFromHold` が hold から `mode` 0 の入口の record を書き、`captureWithRingbuf` が `mode` 1 の出口の record を書きます。

identity は `Hook.Identity` が読む値で、同じ呼び出しの入口と出口で変わりません。
既定では kernel 内の照合にだけ使います。
`--record-ident` を指定すると、ident block の 1 語目にも書き込みます。

入口の record と出口の record は、同じ `packet_id` と同じ `action` を持ち、同じ shard に入口、出口の順で入ります。
`--emit` は `ParseEmit` が `EmitBoth`、`EmitEntry`、`EmitExit` に変換します。

### hold の計数を確認する

hold に関する計数は 4 つあります。

| status の field | 定数 | 数える場面 |
|---|---|---|
| `hold_overwrite` | `statHoldOverwrite` | fentry がまだ valid な slot を上書きしました。 |
| `hold_unpaired` | `statHoldUnpaired` | fexit が別の呼び出しの書いた hold を消費しました。停止後に valid のまま残った hold も加えます。 |
| `hold_depth_overflow` | `statHoldOverflow` | 入口に一致した呼び出しの深さが `holdSlots` を超えました。 |
| `hold_depth_resync` | `statHoldResync` | fentry が古い深さを 0 から数え直しました。 |

停止後に残った hold は `Probe.residualHolds` が数えます。
利用者から見た意味は [gated capture の取り置きの節](cli/gated-capture.md#取り置きと取りこぼしを知る) にあります。

## ステージ 3 で CPU ごとの ring に分ける

ring は 1 本ではなく、CPU の枠ごとに 1 本あります。
BPF プログラムは実行中の CPU の shard にだけ書き、reader は shard ごとに 1 つ動きます。

`createShardedRingbuf` は次の構成を作ります。

- outer は `ArrayOfMaps` で、entry の数は `possibleCPUSlots` の値です。
- `possibleCPUSlots` は `/sys/devices/system/cpu/possible` を読み、最大の CPU ID に 1 を足した値を返します。ID の抜けと offline の CPU の分も含むので、capture 中に online になった CPU にも shard があります。
- inner は `RingBuf` で、枠ごとに 1 本です。大きさは `shardRingbufSize` が決めます。`RingbufSize` を枠の数で割り、64 KiB を下限として、2 の冪に切り下げます。
- `RingbufSize` は `--ringbuf-size` の MiB から決まり、既定値は 64 MiB です。

BPF プログラムは `bpf_get_smp_processor_id` の値を key にして outer を lookup し、得た inner に reserve と submit を行います。
この lookup は `emitShardedRBReserve` が生成します。

inner の作成と outer への `Put` は、どちらも枠ごとの goroutine で並列に行います。
map を値に持つ map を更新すると、syscall が戻る前に kernel が RCU の grace period を待ちます。
並列に発行すると、この待ちが重なって短くなります。
測定の記録は [高負荷下 attach と RCU 調査記録](attach-under-load-rcu-finding.md) にあります。

セットアップのあと、BPF プログラムは outer を lookup するだけで書き換えません。
user space が outer を更新するのは `Probe.Barrier` だけです。
`Barrier` は slot 0 に同じ inner を入れ直し、更新に伴う grace period の待ちを、実行中の BPF プログラムの終了待ちとして使います。
中身と経路は変わりません。

`--arg-echo` はこの ring を使いません。
`LoadArgEcho` が専用の ring を 1 本だけ作ります。

## ステージ 4 で ring を読む

reader は shard ごとに goroutine を 1 つ起動し、record を `capture.Packet` の batch にして sink へ渡します。
実装は 2 つあり、`captureControl.startShardReader` が `--fast-reader` の有無で選びます。

| 項目 | 既定の reader | fast reader |
|---|---|---|
| 型 | `capture.Reader` | `capture.FastShardedReader` |
| 開始 | `NewShardedReader`、`RunShards` | `NewFastShardedReader`、`RunShardsFast` |
| 読み方 | `cilium/ebpf` の `ringbuf.Reader.ReadInto` | [fastrb](../../internal/capture/fastrb/) が ring を直接 mmap して読みます。 |
| 待ち方 | 2 ms の deadline | `epoll_wait` で最大 50 ms |
| 1 回の batch | 最大 `batchSize` の 256 件 | commit 済みの record すべて |

既定の reader は、1 件読むたびに deadline を過去の時刻にし、待たずに読み続けます。
ring が空になるか 256 件に達すると、batch を sink へ渡します。

fast reader の `fastrb.Reader.ReadBatch` は、consumer の位置から producer の位置までの record をまとめて処理します。
busy bit が立った record で止まり、discard の record は skip し、最後に consumer の位置を 1 回だけ書きます。
待ち方は次の 3 つです。

- 通常は `shardWaitMs` の 50 ms を上限に `epoll_wait` で待ちます。producer は ring の 4 分の 1 ごとにしか reader を起こさないので、それより少ない record はこの上限までに読まれます。
- `--no-wakeup` では producer が reader を起こさないので、`shardPollTimeoutMs` の 1 ms ごとに ring を調べます。
- `--busy-poll` では待たずに `ReadBatch` を繰り返します。

停止するときは、eventfd への書き込みで全 shard を起こします。
`--no-wakeup`、`--busy-poll`、`--rx-cores` は `--fast-reader` を必要とし、`applyReaderFlags` が検査します。

### CPU の割り当て、時刻、buffer を管理する

reader の CPU は `readerCPUs` と `planReaderCPUs` が決めます。

- shard の番号がプロセスに許可された CPU にあれば、その CPU に pin します。なければ、許可された CPU へ順に割り当てます。
- `--rx-cores N` は `SplitCoreRX` を設定し、許可された CPU のうち ID が N 以上のものだけを使います。該当する CPU がなければ起動時に error になります。
- pin に失敗した reader は、継承した affinity のまま読み続けます。`SessionStats.AffinityFailures` を増やし、警告を 1 回出します。
- `--no-cpu-affinity` は `DisableCPUAffinity` を立て、pin を行いません。

どの shard も必ず 1 つの reader が読むので、想定外の CPU に届いたパケットも読まれます。

時刻は `ParseRawSample` が `kernel_ts_ns` に `WallOffsetNs` を足して作ります。
`WallOffsetNs` は、package の初期化で 1 回測った wall clock と `CLOCK_MONOTONIC` の差です。
`--legacy-timestamp` では、reader が record を読んだ時点の `time.Now()` で置き換えます。
`--rx-hwts` で kfunc を解決できたときは、`WallOffsetNs` を 0 にします。
そのため、`clock=rx-hwts` のファイルには、NIC の受信時刻と、受信時刻が取れなかったパケットの `bpf_ktime_get_ns` の値が混在することがあります。
どちらの時刻を使ったかはパケットごとには記録しません。

`ParseRawSample` が返す `Packet.Data` と `Packet.Record` は、読み出し元の buffer を指しています。
この buffer は次の読み出しで上書きされます。
そこで `batchBuilder.add` が shard ごとの arena に byte をコピーし、slice を arena に付け替えてから batch に追加します。
`batchBuilder.flush` は sink を呼んだあと arena を先頭に戻して再利用します。
sink は呼び出しの中で、`Data` を書くかコピーするかして使い終える必要があります。

reader は ring の位置も公開します。
`fastrb.Cursor` は ring の consumer と producer の page を読み取り専用で mmap します。
shard は sink が戻ったあとに `shardSession.acknowledge` で consumer の位置を記録します。
`shardSession.Barrier` はこの記録を使い、ある時点までの record が sink を通過したかを答えます。
使い方は [停止の順序を守る](#停止の順序を守る) にあります。

`ensureAsyncPreemptDisabled` は、プロセスの開始時に `GODEBUG=asyncpreemptoff=1` を付けて自分を exec し直します。
reader の loop が非同期の preemption に時間を取られないようにするためです。
`--no-async-preempt-off` を指定すると、これを行いません。

## ステージ 5 で出力を書く

sink は batch を出力先に書きます。
出力先の選択は `captureLoopSharded` にあり、pcap-ng の writer は [internal/output](../../internal/output/) にあります。

`captureLoopSharded` は次の表のとおり経路を選びます。

| 条件 | 経路 | 書き方 |
|---|---|---|
| `--raw-dump` | `captureLoopShardedRaw` | shard ごとの raw ファイルに record の byte を書きます。 |
| `--split-by-tag` | `captureLoopShardedSplit` | shard と tag の組ごとの pcap-ng に書きます。 |
| `--null-output` | `pumpShards` | 書かずに `nullRecords` を数えます。 |
| `-w` なし | `pumpShards` | 全 shard が 1 つの writer を `sharedMu` で直列にして標準出力へ書きます。 |
| `-w path` | `pumpShards` | shard ごとの `path.cpu<N>` に、lock なしで書きます。 |

`pumpShards` の sink は、書く前に `-c` と `--max-bytes` を調べます。
`claimPackets` が `-c` の残りを shard の間で分け、超えた分は `captureControl.limited` に数えます。
書き込みが最初に失敗すると、その失敗を `outputFailure` に記録して capture を止めます。

### pcap-ng の layout と writer を選ぶ

`output.NewWriter` は `output.Config` から layout を決め、layout に合う writer を作ります。
layout は 4 つあります。

| layout | `Config` の条件 | interface | EPB の option | 初期化 |
|---|---|---|---|---|
| plain | どれにも当たらない | 1 つ | なし (`--record-ident` では `opt_comment`) | `NewFastNgWriter` または `pcapgo.NewNgWriter` |
| verdict ごと | `IsFexit` | `Actions` の verdict ごとに 1 つ | なし (`--record-ident` では `opt_comment`) | `initExitMode`。EPB に option が付きうるときは `initVerdicts` |
| multi-point | `MultiPoint` | verdict ごとの interface と `<HookName>:entry` | `epb_packetid` (`--record-ident` では `opt_comment` も) | `initVerdicts` |
| hook | `Hooks` が空でない | site ごとに 1 つ | `opt_comment` | `initHooks` |

既定の writer は layout によって変わります。

- plain は `FastNgWriter` を使います。環境変数 `BPF_NINJA_FAST_PCAPNG=0` を設定すると、gopacket の `pcapgo.NgWriter` を使います。
- verdict ごとの layout は、`pcapgo.NgWriter` を使います。
- multi-point と hook は、常に `FastNgWriter` を使います。EPB の option を書けるのがこの writer だけだからです。残りの 2 つも、`--record-ident` のときと合算のときは、同じ理由で `FastNgWriter` を使います。

どの layout でも、`Config.SessionComment` を section header のコメントに書きます。
`observerRun.sessionComment` が、時刻に使った時計と、開始時に attach した target から作ります。形は [session.go](../../internal/output/session.go) が決めます。

`Config` は `observerRun.outputConfig` が作ります。
`outputConfigFor` が hook の `LinkType` と `Actions` をコピーします。
gated capture では `MultiPoint` を立て、`--record` の layout があれば `recordOutput` が hook layout に切り替えます。
`--func` を指定した exit では `RawReturn` を立て、interface 名を `return:0x` と 8 桁の値にします。

各 layout の振り分けは次のとおりです。

- verdict ごとの layout では、`ifaceIDForAction` が `Packet.Action` から interface を選びます。`Actions` にない値には、`<HookName>:UNKNOWN(<n>)` という interface をその場で追加します。
- multi-point では、`ifaceIDForPacket` が `Packet.Mode` を見て、入口の record を entry の interface に書きます。それ以外は verdict で選びます。全 EPB に `Packet.PacketID` を `epb_packetid` として付けます。
- hook は `Packet.SiteID - 1` を interface の番号にします。interface の `if_description` は `bpf-ninja capture site_id=<n>` です。`recordOutput` は `NoRunIDs` を立てるので、packet id が 0 の record は `epb_packetid` なしで書きます。

`FastNgWriter` は EPB を自分で組み立てます。
`WritePacket` は header、パケット、padding、trailer の順に `Write` を呼びます。
`-w` のファイルには 1 MiB の `bufio.Writer` を挟むので、これらの `Write` はまとめて書かれます。
EPB の Original Packet Length は `origLength` が決め、`orig_len` と captured length の大きいほうになります。

標準出力の writer は、`stdoutFlushInterval` の 1 ms ごとに `Flush` を呼ぶ goroutine を持ちます。
ファイルの writer は `EnablePeriodicFlush` を呼んだときだけ定期的に flush します。
書き込みか flush の最初の失敗は `Writer.remember` が保持し、以後の書き込みは同じ error を返します。

### tag ごとに file を分ける

`--split-by-tag` は、metadata の tag ごとに別の pcap-ng へ書きます。
実装は [split_shards.go](../../cmd/bpf-ninja/split_shards.go) の `splitShards` です。

- `writeShard` は batch を同じ tag が続く区間に分け、区間ごとに `writeRun` を呼びます。
- shard ごとに tag から `tagShard` への map を持ち、その shard の goroutine だけがアクセスします。書き込みの経路に lock はありません。
- ファイルは tag を初めて見たときに開きます。名前は `output.TagShardPath` が作る `<stem>.cpu<shard>.<tag><ext>` です。
- 開いた writer には `EnablePeriodicFlush(time.Second)` を設定します。
- finalize 済みの tag と cap に達した tag の区間は書かず、`limited` に数えます。

`--split-by-tag` は `--mode` が 1 つの capture でだけ使え、`validateModeCombination` が検査します。

### 出力の byte 数を制限する

byte cap は、書いた pcap-ng の byte 数で出力を止めます。
状態は [bytecap.go](../../cmd/bpf-ninja/bytecap.go) の `byteCaps` が持ちます。

- 数える値は `Writer.LastBatchBytes` です。writer が `EPBSize`、`EPBSizeID`、`HookEPBSize` で batch の大きさを求めます。
- `--max-bytes` は `totalLimit` になります。`addTotal` が合計を足し、`totalReached` が真になると sink は書くのをやめ、poll の loop が capture を止めます。
- tag ごとの上限は、set の value の `max_bytes` から読みます。`--split-by-tag` を付け、かつ value がこの field を持つ set があるときだけ有効です。
- `effectiveLimits` は、同じ tag を持つ entry を 1 つの上限にまとめます。上限のない entry が 1 つでもあればその tag は無制限になり、そうでなければ最大の値を使います。
- `addTag` が上限に達した tag の `capped` を立てます。`capped` は元に戻りません。`capReached` がその shard の writer を閉じます。
- 加算は書き込みが成功したあとに区間ごとに行うので、上限を batch 1 つ分まで超えることがあります。

上限の更新と後始末は [lifecycle.go](../../cmd/bpf-ninja/lifecycle.go) の `capLifecycle.tick` が行います。
`pumpShards` の loop は 10 ms ごとに回り、100 回に 1 回 `tick` を呼びます。
`tick` は次の順で処理します。

1. `refreshLimits` が set の entry から上限を読み直します。
2. `parkCapped` が、cap に達した tag について entry の state を `setmap.StateCapped` にします。
3. `finalizeQuiesced` が tag の finalizer を進めます。
4. `exitReady` が `--exit-when-capped` の終了条件を判定します。

`--max-bytes` は `--raw-dump` と `--null-output` では使えず、`validateOutputFlags` が拒否します。
利用者向けの説明は [出力の説明](cli/output.md) にあります。

### shard file を合算する

`-w` の capture は、停止後に shard ファイルを時刻順の 1 つのファイルに合算します。
この合算は、`runCaptureLoop` が capture の loop のあとで呼び出します。
合算の経路は 3 つあります。

| 経路 | 起点の関数 | 対象 | 読み方 |
|---|---|---|---|
| gopacket による合算 | `MergeShardFiles` | plain、verdict ごと、multi-point の layout の `path.cpu<N>` | `pcapgo.NgReader` でパケットを、`epbOptions` で option を読み直します。 |
| block を保つ合算 | `mergeHookFiles` | hook layout の shard | EPB を block のままコピーします。 |
| tag ごとの合算 | `MergeTagShards`、`MergeOneTagShards` | `--split-by-tag` の shard | tag ごとに上の 2 つのどちらかを使います。 |

3 つとも `mergeFiles` を経由します。
呼び出し元から hook の一覧が渡されなければ、`detectHookLayout` が各 shard の先頭の interface を調べます。
`if_description` が `hookDescriptionPrefix` で始まれば hook layout とみなし、`mergeHookFiles` に進みます。

共通の性質は次のとおりです。

- shard はそれぞれ時刻順なので、`mergeHeap` による k-way merge で全体を時刻順にします。
- hook の一覧があれば、コピーしながら各 block を検査します。それ以外は layout の判定前に `validatePcapBlocks` で枠組みを検査します。存在しない shard は読み飛ばします。
- 出力は `<出力先>.merging` に書き、成功したら rename します。失敗したときに途中までのファイルを残しません。
- 各 shard の section が 1 つで、すべてに同じ bpf-ninja の capture コメントがあれば、合算したファイルにもそのコメントを書きます。
- shard ファイルは残します。

#### 経路ごとの合算処理

gopacket による合算は、パケットを `shardMerge` で読み直して `Writer.writeMerged` で書きます。

- `NgReader` は EPB の option を返しません。[epbOptions](../../internal/output/epb_options.go) が同じファイルからパケットごとに読み取ります。リトルエンディアンの EPB では、`epb_packetid` や `opt_comment` を含む option を 1 MiB までそのままコピーします。リンクタイプが混在するか、パケットより先に option が尽きると、合算は失敗します。
- verdict ごとの layout と multi-point の layout では、interface を番号ではなく名前で対応させます。shard ごとに追加した interface の番号が異なりうるためです。対応は `ifaceIDByName` が行います。
- `Actions` が空の exit の合算では、`seedExitLayout` が先頭の shard の interface 表を使います。`bpf-ninja merge --fexit` がこれに当たります。

block を保つ合算は、hook layout の `opt_comment` と `epb_packetid` を残します。

- 各 shard の interface 表は、`initHooks` が同じ `Config` から作るものと byte 単位で一致する必要があります。
- `readHookBlock` が block を読み、`checkHookOptions` が option の並びを検査します。
- `epb_packetid` の有無は、合算する全 EPB で一致している必要があります。

tag ごとの合算は [splitpath.go](../../internal/output/splitpath.go) にあります。

- `MergeTagShards` は、出力の directory から `<stem>.cpu<N>.<tag><ext>` に合うファイルを正規表現で探し、tag ごとに `TagMergedPath` の `<stem>.<tag><ext>` へ合算します。停止時の合算と `bpf-ninja merge` が使います。
- `MergeOneTagShards` は 1 つの tag だけを合算します。`--finalize-on-del` が capture の実行中に使います。
- 停止時の `MergeTagShards` は、実行中に合算を終えた tag を `skip` で除外します。

標準出力、`--raw-dump`、`--null-output` では合算を行いません。

### raw-dump で record をそのまま書く

`--raw-dump` は、pcap-ng に変換せずに record の byte を shard ごとのファイルに書きます。
変換は `bpf-ninja convert` があとで行います。

reader は `RunRawShards` か `RunRawShardsFast` です。
どちらも record を `ParseRawSample` で検査してから、元の byte 列を sink に渡します。
batch は作りません。

ファイルの形式は V3 で、[raw_dump.go](../../internal/output/raw_dump.go) が定義します。

```
file 名   <base>.W<wall_offset_ns>.cpu<N>.raw

header (RawDumpHeaderSize = 32 byte)
   0  16 byte  magic "XNINJA-RAW-V3" と 0 の 3 byte
  16  u32      RawDumpEndianMagic 0x12345678、big endian
  20  u64      wall_offset_ns、little endian
  28  u32      予約

record   metadata 32 byte と caplen byte の packet を、padding なしで並べる
```

`rawRecordPayloadLen` が、予約した領域の使わない残りを切り捨てます。
raw-dump は record block を持たないので、record の長さは metadata の `caplen` だけで決まります。

writer は 2 つあり、どちらも `output.Sink` を実装します。

- `RawDumpWriter` は 1 MiB の `bufio.Writer` を通してファイルに書きます。
- `InMemoryRawDumpWriter` は `--in-memory-buffer` で選ばれます。shard ごとに指定した MiB の無名 mmap を `MAP_POPULATE` で確保し、record をそこへコピーします。ファイルに書くのは、buffer が埋まったときと `Close` のときです。
- `InMemoryRawDumpWriter` は書き込みの異常を `WriteAnomalies` に数えます。異常があれば、`captureLoopShardedRaw` は `raw output lost data` の error を返します。

`convert` の `convertFile` は header の magic を調べます。
V3 に加えて、metadata が 28 byte の V2 を読み、V1 は拒否します。
record はファイルの順に `FastNgWriter.WritePacket` で書き、link type は常に Ethernet です。
ファイルをまたぐ並べ替えは行いません。

## 計数を capture status にまとめる

capture は終了時に `capture status=` で始まる 1 行を stderr に出します。
この行は、kernel の計数と user space の計数を `captureReport` が突き合わせて作ります。
各 field の利用者向けの意味は [キャプチャの完了と損失の指標](capture-lifecycle.md) の表にあります。
この節は、数がどこで増えるかだけを示します。

kernel の計数は `ninja_stats` にあります。
この map は `PerCPUArray` で、key は [export_stats.go](../../internal/program/export_stats.go) の `stat` で始まる定数です。
BPF プログラムは `emitExportCounter` か `emitCounterInc` で 1 を足します。
加算は atomic なので、同じ CPU で実行が入れ子になっても数は失われません。

| `ExportStats` の field | 定数 | 増える場所 |
|---|---|---|
| `Submitted` | `statSubmitted` | `bpf_ringbuf_submit` のあとの `rb_submitted` です。gated capture の `EmitBoth` では、入口の record のあとにも数えます。 |
| `ReserveFail` | `statReserveFail` | `bpf_ringbuf_reserve` が NULL を返したときの `rb_fail` です。 |
| `LookupMiss` | `statLookupMiss` | outer map の lookup が NULL を返したときの `rb_lookup_fail` です。 |
| `CopyFail` | `statCopyFail` | discard のあとの `rb_copy_count` です。gated capture での入口のコピー失敗や、`--stat -w PATH` での予約前の識別子の読み出し失敗もここに数えます。 |
| `HoldOverwrite`、`HoldUnpaired`、`HoldOverflow`、`HoldResync` | `statHoldOverwrite` ほか | [入口と出口の両方で判定する](#入口と出口の両方で判定する) の表の場面です。 |

`Probe.ExportStats` は key ごとに全 CPU の値を足します。
gated capture では、link を外したあとに `residualHolds` の数を `HoldUnpaired` に加えます。

user space の計数は 3 か所にあります。

| 持ち主 | field | 増える場所 |
|---|---|---|
| `capture.SessionStats` | `Consumed`、`DrainedAtStop` | reader の loop が record を読むたびに数えます。停止の合図のあとに読んだ分は `DrainedAtStop` にも数えます。 |
| `capture.SessionStats` | `Malformed` | `ParseRawSample` が error を返したときです。 |
| `capture.SessionStats` | `AffinityFailures` | `pinReaderToCPU` が失敗したときです。 |
| `captureControl` | `written` | writer の呼び出しが成功した record の数です。 |
| `captureControl` | `limited` | `-c`、`--max-bytes`、tag の cap、finalize 済みの tag によって書かなかった record の数です。 |
| `captureControl` | `nullRecords` | `--null-output` で捨てた record の数です。 |
| `followStats` | `attached`、`held`、`gaps`、`gapMs` | [reload 後のプログラムへ observer を付ける](#reload-後のプログラムへ-observer-を付ける) の処理です。 |

### captureReport で status を決める

`captureReport` はこれらを次の式で status の行にします。

- `selected` は `Submitted + ReserveFail + LookupMiss + CopyFail` です。hold の 4 つは含みません。
- `exported` は `Submitted` です。
- `hold_depth_overflow` は `HoldOverflow`、`hold_depth_resync` は `HoldResync` です。
- `consumed` は `Consumed`、`intentional_limit` は `limited`、`null_discard` は `nullRecords` です。
- `persistence_unconfirmed` は、`consumed` から `written`、`intentional_limit`、`null_discard`、`malformed` を引いた残りです。負になる場合は 0 にします。
- `filtered_or_parse_rejected` は常に `unmeasured` という文字列です。フィルタで除外したパケットは数えていません。

`status` は次の順で決まります。

1. 初めは `complete` です。
2. `limited` が 1 以上なら `limited` にします。
3. `nullRecords` が 1 以上なら `discarded` にします。
4. 計数の読み出しか capture が error を返した場合、または `malformed` か `persistence_unconfirmed` が 1 以上なら `incomplete` にします。書いた数の合計が `consumed` を超える場合、kernel の失敗と hold の計数のどれかが 1 以上の場合、`Submitted` が `consumed` と一致しない場合も同様です。
5. follow の `gaps` が 1 以上なら `incomplete` にします。

reader が始まらなかった capture は `captureControl.stats` が nil なので、`transport=unavailable` の行を出します。
計数を読めなかった capture は、kernel の field をすべて `unknown` にします。

この行は `runCaptureLoop` の defer が出します。
合算のあとで、`Probe.Quiesce`、`Probe.ExportStats`、`Probe.Close` を順に呼んでから出力します。

## 停止の順序を守る

停止では、producer を止めてから reader に残りを読ませ、そのあとで writer を閉じます。
この順序が崩れると、ring に残った record を失うか、計数が合わなくなります。

capture を終わらせるのは、signal、`-c` と byte cap、reader の失敗、最初の出力失敗です。
`captureWait` と `captureLimits` がこれらを調べます。
終わると `pumpShards` が `captureControl.stopBeforeDrain` の返した関数を呼び、次の順で進みます。

1. `followManager.stop` が新しい observer を付けるのをやめます。
2. `Probe.Quiesce` が producer を止めます。
   1. gated capture では、`ninja_hold_stop` に 1 を書き、`Barrier` を待ちます。
   2. link を逆順に閉じ、`detached` を立てます。
   3. `Barrier` を待ちます。
3. `shardSession.stop` が reader を終わらせます。
   1. 各 shard の producer の位置を `final` に記録します。
   2. `stopCh` を閉じ、全 shard を起こします。
   3. 各 shard が consumer の位置を `final` まで進めて終わるのを待ちます。
4. `captureLoopSharded` など capture の loop の defer が writer を閉じます。
5. `runCaptureLoop` が shard ファイルを合算します。
6. `runCaptureLoop` の defer が `followManager.stop`、`Probe.Quiesce` (手順 2 で実行済みなら何もしません)、`Probe.ExportStats`、`Probe.Close` を呼び、`capture status` の行を出します。

`Probe.Quiesce` は producer を止める処理で、`sync.Once` によって 1 回だけ実行されます。
link を閉じたあとも map は開いたままなので、reader は残りを読めます。

- gated capture では、link を外す前に hold の書き込みを止めます。link を外すと trampoline が書き換わり、実行中の呼び出しが fexit を skip することがあるためです。fentry は `ninja_hold_stop` の値を見て hold を書かなくなります。
- `detached` を立てたあとは、`AttachFollower` が `ErrProbeStopped` を返します。

`Probe.Barrier` は、すでに始まっていた BPF プログラムの実行が終わるのを待ちます。
outer map の slot 0 に同じ inner を入れ直し、その更新の syscall が待つ RCU の grace period を利用します。
capture がロードするプログラムはどれも sleepable ではないので、syscall が戻った時点で、更新より前に始まった実行は終わっています。
sleepable な observer を加える変更では、この前提を見直す必要があります。

`shardSession.stop` は、producer が止まったあとで producer の位置を記録します。
ring に残る量はこの時点で有限になるので、各 shard は consumer の位置がその値に届いた時点で終わります。

### tag ごとの出力を閉じる

`--finalize-on-del` は、set から消えた tag の出力を capture の実行中に完成させます。
その tag の record がこれ以上増えないことを、tag barrier で保証します。

#### tag barrier で新しい record を止める

tag barrier は [tag_barrier.go](../../internal/program/tag_barrier.go) にあります。

- `initTagBarrier` が `ninja_closed` を作ります。`Hash` で、entry は 65,536 個までです。`createSetGate` は、capture か target のフィルタが set を使うときだけこれを呼びます。
- `emitTagBarrier` は、フィルタと set の lookup のあと、ring への書き込みの前に置かれます。`tagSlot` の値で `ninja_closed` を lookup し、entry があれば `exit` へジャンプします。
- `Probe.BlockTag` は tag の tombstone を入れ、続けて `Probe.Barrier` を待ちます。戻った時点で、その tag を通過させた実行は reserve から submit までを終えています。
- tombstone は capture の終了まで残ります。set に同じ tag の entry を入れ直しても、その tag の record は書かれません。

#### tagFinalizer で出力を閉じて合算する

finalizer は [finalize.go](../../cmd/bpf-ninja/finalize.go) の `tagFinalizer` です。
`capLifecycle.tick` が約 1 秒ごとに `step` を呼びます。

1. `step` は、set の active な entry にない tag を見つけると `begin` を呼びます。`begin` は `Probe.BlockTag` を実行し、`shardSession.Barrier` の返す関数を保持します。
2. `shardSession.Barrier` は、呼ばれた時点の全 shard の producer の位置を記録します。返した関数は、全 shard の `acknowledged` がその位置に届いたかを待たずに答えます。
3. 全 shard が届くと、`step` は tag の `finalized` を立てます。以後、`splitShards.writeRun` はその tag の区間を書きません。
4. `finalize` がその tag の writer を閉じ、`MergeOneTagShards` で合算します。成功すると `markMerged` が記録します。
5. `finalizeQuiesced` が set の entry の state を `setmap.StateFinalized` にします。

writer の close に失敗した tag は `failed` に入り、合算したファイルを作りません。
合算の失敗は次の `tick` で再試行します。
利用者向けの契約は [キャプチャの完了と損失の指標](capture-lifecycle.md) と [出力の説明の finalize の節](cli/output.md#set-del-で-tag-の出力を完成させる---finalize-on-del) にあります。

## reload 後のプログラムへ observer を付ける

`inject-run` が生成した hook への capture は、開始後にロードされたプログラムのうち、同じ hook を持つものにも observer を付けます。
この処理を follow と呼び、付けた observer を follower と呼びます。
利用者向けの説明は [hook での capture の follow の節](inject-hook-capture.md#reload-後のプログラムを追う) にあります。

follow は `--no-follow` がなく、`--mode` が 1 つの capture で有効です。
`observerRun.follower` が `followManager` を作ります。
`newFollowManager` は、attach できた target に `Generated` のものがなければ nil を返します。
開始の基準は `followBoundaryID` が返す program ID で、起動時にいちばん新しかったプログラムの ID です。

`followManager` は、新しいプログラムを 2 つの方法で検出します。

- `inject-run` からの通知です。`follow.Client` が、接続できる範囲のすべての `inject-run` に接続し、load の通知を受けます。通知が届いた時点で、そのプログラムの loader は止まっています。
- program ID の poll です。`followPollInterval` の 20 ms ごとに、`kernelFollowSource.NextID` で新しい ID を調べます。

どちらで検出しても、`examine` が 1 つのプログラムを 1 回だけ調べます。
`kernelFollowSource.Open` は、hook の種類が同じで、`attach.IsGeneratedHook` が真になる関数を持つプログラムだけを対象にします。

### socket で load の通知を受ける

通知の protocol は [internal/follow](../../internal/follow/) にあります。

- 通信路は abstract namespace の unix stream socket です。名前は `@bpf-ninja/inject-run/<slot>` で、slot は 0 から 31 です。`follow.Slots` が 32 です。
- `inject-run` の `follow.Listen` は、空いている最初の slot を bind します。capture の `Client.Dial` は全 slot に接続を試みます。
- 両側とも、接続の直後に `Options.checkPeer` を呼びます。`SO_PEERCRED` で相手の uid を調べ、既定では root でない相手を拒否します。
- message は 1 行に 1 つの JSON object です。`type` は `hello`、`load`、`ack`、`resume` のいずれかです。
- `hello` の `version` が `follow.Version` と違う相手とは通信しません。

図[-@fig:follow-load-sequence]は、1 つの capture と 1 つの `inject-run` が交わす message を、番号の順に示します。

![capture と inject-run が load の通知を交わす順序](../figures/svg/follow-load-sequence.svg){#fig:follow-load-sequence width=140mm}

| 番号 | 動く側 | 内容 |
|---:|---|---|
| 1 | capture | 接続の直後に `hello` を送り、`version` と、追う hook 名の `hooks` を伝えます。 |
| 2 | `inject-run` | `hello` で自分の `version` を返します。 |
| 3 | `inject-run` | hook を持つプログラムのロード時に loader を止めます。 |
| 4 | `inject-run` | `load` で `seq`、`prog_id`、`hooks` を知らせます。 |
| 5 | capture | 知らされたプログラムに observer を attach します。 |
| 6 | capture | `ack` を同じ `seq` で返します。 |
| 7 | `inject-run` | `resume` を同じ `seq` で送り、loader が `ack` まで止まっていたかを `held` で伝えます。 |
| 8 | `inject-run` | 全 capture の応答か期限のあとで loader を進めます。 |

`inject-run` の側では、`announceInjections` が `syscallhook.Options.OnInject` をラップし、load ごとに `Server.Announce` を呼びます。

- `Announce` は、通知する hook 名を 1 つでも購読している capture にだけ `load` を送ります。
- 待つ時間は、1 回の load につき全 capture を合わせて `follow.HoldDeadline` の 1 秒までです。
- `ack` が届くと、その capture に `resume` を `held` が true の状態で送ります。期限までに届かなかった capture の接続は閉じます。
- `ack` は capture が処理を終えたことだけを表します。attach の失敗は capture が自分で報告し、load を遅らせたり拒否したりしません。

capture の側では、`Client.serve` が `load` を受けて `followManager.announced` を呼びます。
`announced` は `examine` で observer を付け、`ack` のあとに届く `resume` の `held` で結果を確定します。
`followManager` は `followRedialInterval` の 2 秒ごとに `Dial` をやり直し、あとから始まった `inject-run` にも接続します。

### follower を attach する

attach は `followManager.observe` が行い、`Probe.AttachFollower` を呼びます。

- 先に `program.LockFollowers` で `/run/bpf-ninja/follow.lock` の排他 lock を取得します。`unix.Flock` を非 blocking で繰り返し試み、`followerLockWait` の 1 秒で打ち切ります。lock は、そのプログラムへの attach がすべて終わるまで保持します。
- `AttachFollower` は `tracingLinksOn` で、そのプログラムを対象にする tracing link を数えます。自分の link 以外があれば `ErrObservedByOther` を返します。link の一覧を読めない場合も同じです。
- follower は、同じ関数名を持つ最初の target の site に合流します。map と site id は初めの target と同じなので、record は同じ ring、計数、interface に入ります。
- `--arg-filter` と record layout は、新しいプログラムの BTF に対して解決し直します。layout は `record.SameComment` で合流先と比べ、コメントの形が変わるなら `ErrLayoutChanged` を返します。
- filter の record を持つ follower は、`snapFree` から自分用の snapshot key を取得します。`followerSnapKeys` の 1,024 個を `LoadMultiPointRecordFollow` が予約しています。
- `AttachFollower` は gated capture の probe への呼び出しを拒否します。gated capture は `--mode` が 2 つあるため、`observerRun.capture` の時点で follow を無効にしています。

attach の結果は `settle` が数えます。
loader が止まっている間に付いた observer は `held` に数えます。
poll だけで見つけた attach は、`followAnnounceGrace` の間に通知が来なければ `late` の gap になります。

gap は、hook が observer なしで動いたか、動いた可能性があることを表します。
`reportGap` が `gaps` と `gapMs` を増やし、stderr に `FOLLOW GAP` の行を出します。
理由は `late`、`attach_failed`、`filter_unresolved`、`layout_changed`、`observed_by_other` の 5 つです。
gap は capture を止めませんが、status を `incomplete` にします。

observer の link は target のプログラムへの参照を持ちます。
そのため、capture が観測したプログラムは capture の終了までロードされたままです。

## tail call の guard を確かめる

tail call に関する guard は 2 つあり、どちらも capture が attach できる場所を狭めます。

1 つ目は `inject-run` の書き換えにあります。
[pkg/inject の tailcall_guard.go](../../pkg/inject/tailcall_guard.go) の `introducesTailCallReachabilityLoss` は、hook の呼び出しを加えた結果、tail call への到達を示す情報が失われる形になるかを判定します。
元のプログラムになかったその形を書き換えが作る場合、`lookupTransform.guardTailCallReachability` が kernel の probe を実行します。
probe が安全を確認できなければ、その形を作る hook site を skip します。

skip された site には生成 hook の関数がないので、capture はそこに attach できません。
残った site の hook には attach できます。
実装は [lookup_transform.go](../../pkg/inject/lookup_transform.go) にあり、利用者向けの説明は [関数が見つからない原因を調べる](attach-troubleshooting.md) にあります。

2 つ目は [internal/program の tailcall_guard.go](../../internal/program/tailcall_guard.go) にあり、次の 2 つがともに真のときだけ働きます。

- `kernelHasTailCallAttachBug` が真です。kernel が 6.19 以上 7.2.6 未満のとき、または release を読み取れないときに真になります。
- `performsTailCall` が真です。target の translated instructions に `bpf_tail_call` の呼び出しがあるとき、またはプログラムが `PROG_ARRAY` の map を持つときに真になります。呼び出しが見つからなくても map を確かめるのは、verifier が使われない tail call を取り除く前に、kernel がプログラムを tail call を行うものとして扱うと決めるためです。

### fexit を attach する前にすべての observer をロードする

この範囲の kernel には CVE-2026-92485 があります。
関数は、fexit があるあいだは `jmp` で、fentry の link だけのあいだは `call` で trampoline に入ります。
tail call を行うプログラムの関数に向けて tracing プログラムをロードすると、kernel はどちらを使っているかを示すフラグを失い、`call` だとみなします。

そのとき fexit があると、次の attach や detach が `EBUSY` で失敗します。
detach が失敗すると、関数が trampoline へ `jmp` したまま kernel が trampoline を解放し、target の次の実行でマシンがパニックすることがあります。

- ロードするだけで壊れます。attach しなくても、verifier が拒否しても同じです。
- fentry の link だけなら、ロードも attach も detach も成功します。
- fexit を attach する前にロードしたプログラムは、どの順序でも attach と detach ができます。
- 同じプログラムの別の関数には影響しません。

そのため `attachTarget` は、どの kernel でも、target のすべての observer をロードしてから fexit を attach します。
該当する kernel では、link の検査から最後の attach まで `/run/bpf-ninja/tailcall.lock` のロックも保持します。そのため、2 つの bpf-ninja が同じ時にこのような関数の検査とロードを行うことはありません。
gated capture と flow-dissector の `--mode exit` は、該当する kernel でもこの順序で動きます。

### fexit がある関数を拒否する

この guard は、すべての capture の target ごとにあります。
`attachTarget` は target のプログラムをロードする前に `checkTracedTailCallTarget` を呼びます。
上の 2 つが真で、target の関数に fentry 以外の tracing link があれば、target を reason `tail_call_guard_refused` で拒否します。
`--arg-echo` の `LoadArgEcho` も、ロードの前に同じ検査をします。

- 5 秒以内にロックを取れないときも拒否します。
- 数える link は、target object がそのプログラムの ID で、target の BTF ID がそのプログラムの BTF での関数の ID であるものです。別の関数の link は数えません。
- attach type が `BPF_TRACE_FENTRY` の link を fentry とみなします。ほかの種類の link があるときと、link の一覧を読めないときは拒否します。
- この capture 自身の link も数えます。exit mode で同じ関数を 2 回 follow すると拒否します。
- freplace のプログラムに置き換えられた関数では、extension の検査のメッセージ (`replaced by EXT program`) と reason `observer_load_failed` をそのまま返します。
- target が 1 つなら capture は失敗し、複数なら残りの target で続きます。
- follow の target では、プログラムにほかのツールの link があると、先に行うプログラム単位の検査が `observed_by_other` と報告します。`attach_failed` の gap になるのは、2 回の検査のあいだに link が増えたか、読み取りが失敗したときだけです。

### tail call の guard が防げないことを知る

- この capture の fexit があるあいだに、別のツールが同じ関数に向けてプログラムをロードすることは防げません。そのあとの fexit の detach は失敗します。
- kernel は、ロードと同じ瞬間に進む attach や detach を保護しません。ロックが守るのは bpf-ninja の attach だけで、detach とほかのツールは守れません。
- loader が使われない tail call を取り除き、使われない prog array の map の読み込みも置き換えると、プログラムは `PROG_ARRAY` を持ちません。kernel がそのプログラムを tail call を行うものとして扱うことは program info に出ないので、guard はそのプログラムを通します。
- この範囲の kernel で、tail call を行うプログラムの関数への attach が `EBUSY` で失敗すると、error に次のことを加えます。たいていは、ほかのプログラムが出口に付いているあいだに、この関数に向けて何かがロードされています。出口に付いているツールが止まるとマシンがパニックすることがあるので、そのツールを動かしたまま再起動するよう案内します。

## 関係する flag を引く

次の表は、datapath の動きを変えるフラグと、それが設定する変数を示します。

| フラグ | 設定する変数や型 | ステージ | 働き |
|---|---|:--:|---|
| `--snaplen N` | `program.SnaplenOverride` | 2 | `maxCapLen` を上書きします。 |
| `--tc-vlan-reinsert` | `program.TCVlanReinsert` | 1 | tc で、式が読むコピーに VLAN tag を戻します。 |
| `--observer-prefetch` | `program.ObserverPrefetch` | 1 | scratch へ常に 512 byte をコピーします。 |
| `--emit` | `program.Emit` | 2 | gated capture が書く record を選びます。 |
| `--record`、`--record-max` | `recordbuild.Options` | 2 | record block の layout を決めます。 |
| `--rx-hwts` | `program.HWTimestampKfuncID` | 2 | `--mode xdp` で NIC の時刻を使い、取得できないパケットには `bpf_ktime_get_ns` を使います。 |
| `--ringbuf-size N` | `program.RingbufSize` | 3 | ring の合計の大きさを MiB で決めます。 |
| `--fast-reader` | reader の選択 | 4 | `FastShardedReader` を使います。 |
| `--no-wakeup` | `capture.NoWakeup` | 2、4 | producer が reader を起こさず、reader が 1 ms ごとに読みます。 |
| `--busy-poll` | `capture.BusyPoll` | 4 | reader が待たずに読み続けます。 |
| `--rx-cores N` | `capture.SplitCoreRX` | 4 | reader を ID が N 以上の CPU に置きます。 |
| `--no-cpu-affinity` | `capture.DisableCPUAffinity` | 4 | reader を pin しません。 |
| `--legacy-timestamp` | `capture.LegacyTimestamp` | 4 | 時刻を読み出し時の `time.Now()` にします。 |
| `-c N` | `claimPackets` の上限 | 5 | N 件を書いたら止めます。 |
| `--max-bytes N` | `byteCaps.totalLimit` | 5 | 書いた pcap-ng が N byte に達したら止めます。 |
| `--split-by-tag` | `splitShards` | 5 | tag ごとのファイルに書きます。 |
| `--finalize-on-del` | `tagFinalizer` | 5 | set から消えた tag のファイルを実行中に完成させます。 |
| `--exit-when-capped` | `capLifecycle.exitWhenCapped` | 5 | 上限を持つ tag がすべて上限に達したら止めます。 |
| `--raw-dump` | `captureLoopShardedRaw` | 5 | record の byte をそのまま書きます。 |
| `--in-memory-buffer N` | `InMemoryRawDumpWriter` | 5 | raw-dump を shard ごとに N MiB の memory に溜めます。 |
| `--null-output` | `captureControl.nullRecords` | 5 | 書かずに数えます。 |
| `--no-follow` | `followEnabled` | attach | reload 後のプログラムを追いません。 |

## 関連する文書を読む

- [実装の案内](architecture/README.md) は、コード全体の構造と文書の対応を示します。
- [Kunai コンパイラのパイプラインを読む](dsl-internals.md) は、ステージ 1 の式について命令列の生成を扱います。
- [Kunai の host ABI を引く](host-abi-reference.md) は、式の命令列と wrapper の間で守るレジスタと stack の規約を扱います。
- [観測点と対象を選ぶ](cli/capture.md) は観測点と target の選び方を扱います。[入口と出口の両方で絞り込む](cli/gated-capture.md) は入口と出口の組を、[生成した hook での capture](inject-hook-capture.md) は `--site`、`--record`、follow の使い方を扱います。
- [出力の説明](cli/output.md) は、shard、合算、`--split-by-tag`、byte cap の使い方を扱います。
- [set の説明](cli/sets.md) は、set の key と value の作り方を扱います。
- [キャプチャの完了と損失の指標](capture-lifecycle.md) は、停止の契約と `capture status` の field の意味を扱います。
- [性能チューニングガイド](tuning.md) は、reader と ring の設定の選び方を扱います。
- [高負荷下 attach と RCU 調査記録](attach-under-load-rcu-finding.md) は、outer map の更新を並列にした理由の測定を扱います。
