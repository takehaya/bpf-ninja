[English version is available](./README.md).

# kunai

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="../../docs/icons/kunai/logo-b.svg">
    <img src="../../docs/icons/kunai/logo-w.svg" width="280" alt="kunai">
  </picture>
</p>

`kunai` は、一行のパケットフィルタ DSL を target-portable な eBPF 命令列にコンパイルする小さな Go ライブラリです。プロトコルヘッダの記述には P4 風の vocabulary ファイルを使います。

[bpf-ninja](https://github.com/takehaya/bpf-ninja) から切り出されたライブラリで、bpf-ninja のデフォルト DSL フィルタモードの実体です。コアの `pkg/kunai` パッケージ自体は自己完結しており、XDP 固有の依存を持ちません。XDP 向けの adapter は別個のサブパッケージ `host/xdp` に分けてあります。連続したパケットバイト列のウィンドウを見せられるホストであれば、tracing、fentry/fexit、tc、userspace BPF のどれにでも組み込めます。

> ステータスは pre-1.0 です。public API は `Compile` を中心に、ABI 型、help 関数、host adapter などの小さな範囲に収めています。一覧は後述のバージョニングと安定性にあります。surface が安定するまでは変わる可能性があり、1.0 までは minor バージョン間で breaking change が起こり得ます。

## 何をするか

次のような式を `kunai.Compile` に渡します。

```text
eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443]
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.dst == 0xc0a80101
eth/mpls{1,8}/ipv4/tcp where tcp.dport == 80 capture absolute 128
eth/ipv4/udp/gtp[opt.next_ext == 0]/ipv4/tcp                            # auxiliary header field
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)              # aux header stack quantifier
eth/ipv4/tcp where tcp.options.MSS.value == 1460                        # TCP option lookup
```

すると以下が返ります。

- main eBPF 命令列です。`R2` に accept なら `1`、reject なら `0` を書き込みます。
- bpf2bpf callback subprogram です。固定長 layer に付けた `+`/`*`/`{n,m>4}` の quantifier、parser machine の self-loop、`staticAuxCap` を超える `any`/`all` の walk が `bpf_loop` に lower されるときに内部で使われます。無ければ空です。
- `CaptureInfo` です。各パケットのうち何バイトを perf-buffer / ring-buffer 出力に渡すべきかを示します。
- `Extractions` と `Warnings` です。前者は `field in @set` 述語のためにフィルタが stack slot へ書き出したフィールドの一覧です。後者は非致命的なコンパイル時の注意です。

出力は target-agnostic です。2 つのレジスタで挟まれた連続パケットウィンドウと、少数のワーキングレジスタだけを仮定します。呼び出し側は、パケットポインタのロードや scratch buffer へのコピーといったホスト固有の prologue で出力を包みます。正確な ABI は [`codegen/codegen.go`](./codegen/codegen.go) のパッケージ doc を参照してください。

## インストール

```bash
go get github.com/takehaya/bpf-ninja/pkg/kunai
```

Go 1.25 以上が必要です。

## クイックスタート

```go
package main

import (
    "fmt"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/asm"
    "github.com/takehaya/bpf-ninja/pkg/kunai"
    "github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

func main() {
    // 0 値の Capabilities = target-agnostic (action atom 不可)。
    // XDP fexit attach では pkg/kunai/host/xdp を import して
    // xdp.FexitCapabilities() を渡す。
    out, err := kunai.Compile("eth/ipv4/tcp[dport==443]", codegen.Capabilities{})
    if err != nil {
        panic(err)
    }

    // out.Main がフィルタ本体。ホスト側の prologue で wrap する
    // (R0=packet_start, R1=packet_end, R9=pkt_len をロードしてから jump in)
    // 末尾には BPF プログラム用の `Mov.Imm(R0, 0); Return()` を付ける。
    prog := asm.Instructions{
        // ... R0/R1/R9 を設定するホスト固有 prologue ...
    }
    prog = append(prog, out.Main...)
    prog = append(prog, out.Callbacks...) // bpf_loop callback (BTF tag 付き)

    fmt.Printf("filter is %d insns + %d callback insns; capture cap = %d bytes\n",
        len(out.Main), len(out.Callbacks), out.Capture.MaxCapLen)

    _ = ebpf.ProgramSpec{}.Type
}
```

XDP fentry/fexit attach と perf-event capture を含む完全な動作例は、親リポジトリ bpf-ninja の [`internal/program/program.go`](https://github.com/takehaya/bpf-ninja/blob/main/internal/program/program.go) を参照してください。

## アーキテクチャ

パイプラインは `expr → AST → IR → asm.Instructions` です。AST は手書きの再帰下降パーサが構築します。IR は vocab 解決済みの layer instance を保持し、すべてのフィールド参照を具体的な `*vocab.ProtocolSpec` にバインドします。codegen は IR を [cilium/ebpf](https://github.com/cilium/ebpf) の `asm.Instructions` に lower します。各 layer 境界で verifier-safe な bounds check を emit します。固定長 layer に付けた `+`、`*`、`{n,m>4}` の quantifier と parser machine の self-loop は bpf2bpf subprogram への `bpf_loop` 呼び出しに落ちるため、Linux 5.17 以上が必要です。可変長 layer の繰り返し (`ipv4+`、`ipv6*`) は bpf_loop の chain ではなく `MAX_DEPTH` 個の parser machine に展開します。各 machine の option や拡張ヘッダの walk は引き続き bpf_loop を使うので、その部分の 5.17 要件は変わりません。predicate codegen は BPF_END 系の byte-swap を使うので、6.6 で入った BSWAP 命令 `0xd7` には依存しません。CI は `vimto` で 6.1 / 6.6 / 6.12 / 6.15 / 6.18 / 7.0 / 7.1 / 7.2 / 7.3-rc4 の matrix を検証します。quantifier も parser machine の self-loop も含まない chain なら、さらに古い kernel でも動きます。

formal な EBNF は [`docs/ja/dsl-grammar.md`](https://github.com/takehaya/bpf-ninja/blob/main/docs/ja/dsl-grammar.md) にあります。コード側のエントリポイントは、compile pipeline と ABI を記述した `pkg/kunai/codegen/codegen.go`、P4-16 strict subset パーサの `pkg/kunai/vocab/p4lite/`、そして可変長 header codegen を担う `pkg/kunai/codegen/` の `parser_state.go` / `parser_trail.go` / `parser_select.go` / `parser_loop.go` の 4 ファイルです。4 ファイルへの分割はレビューしやすさのためです。

## API

public surface は意図的に小さく保っています。公開 API に含めるのは `kunai` のコンパイル関数と help 関数、`codegen` / `lexer` / `resolve` の ABI 型とエラー型、`host/` 以下の adapter パッケージで、一覧は後述のバージョニングと安定性にあります。それ以外の `ast`、`ir`、`parser`、`vocab` などのサブパッケージは export されていますが semi-internal 扱いで、内部の段の型付けや実行時に独自 vocabulary ファイルを与える用途のために公開しており、一般のプログラミングインタフェースとしての利用は想定していません。

```go
// kunai
func Compile(expr string, caps codegen.Capabilities) (codegen.Output, error)

// codegen: フェーズ別の 3 グループを束ねる薄い集約体。
type Capabilities struct {
    Lex  LexCaps    // parser: label の予約
    Lang LangCaps   // resolver + codegen: action / set atom
    Host HostLayout // codegen: ホストのパケットレイアウト
}

type LexCaps struct {
    // ReservedLabels: @label が衝突してはならない symbol 名の集合。
    // nil なら Compile が Lang.Action のキーから導出する。
    ReservedLabels map[string]bool
}

type LangCaps struct {
    // Action: `where action == NAME` 用の symbolic 名 → 整数。
    // nil で action atom を無効化 (resolver が拒否する)。
    Action map[string]int32
    // ActionFetcher: action の u32 を R3 にロードする命令列を emit する。
    // Action が non-nil のとき必須。
    ActionFetcher ActionFetcher
    // SetSlots: `field in @set` 述語を、抽出フィールドを格納する
    // R10 stack slot に解決する。nil で `in @set` を無効化。
    SetSlots SetSlotResolver
}

type HostLayout struct {
    // VlanInMetadata: kernel が outer VLAN tag を skb metadata へ
    // 抜き出し済み (tc)。true なら必須の outer vlan/qinq layer は型エラー。
    // optional なら通り、byte 列に残っている tag を読む。
    VlanInMetadata bool
    // PacketStartsAtL3: パケットウィンドウが L3 ヘッダから始まる
    // (cgroup-skb)。true なら resolver は eth root の chain に警告する。
    PacketStartsAtL3 bool
}

type ActionFetcher interface {
    EmitFetch(dst asm.Register) asm.Instructions
}

type Output struct {
    Main        asm.Instructions
    Callbacks   asm.Instructions // bpf2bpf subprogram (あれば)
    Capture     CaptureInfo
    Extractions []ExtractSlot    // `in @set` の map lookup 用に埋めた stack slot
    Warnings    []string         // 非致命的な resolver / codegen の注意
    WireFrame   bool             // filter が回線上のフレームどおりに読む (host が外側の VLAN tag を metadata に持つときは false)
}
type CaptureInfo struct {
    MaxCapLen       int // 0 = caller default (ホストの DefaultCapLen に fallback)
    FilterMinPrefix int // フィルタが実際に読むバイト数 (0 = caller fallback)
}
```

`MaxCapLen` は、ホストが ringbuf に確保しパケットからコピーすべき payload バイト数です。非ゼロの値は明示的な `capture` 節に由来します。たとえば `eth/ipv4/tcp` では `capture headers` が 54 B、`capture headers+64` が 118 B、`capture absolute 96` が 96 B になります。DSL に `capture` 節が無い場合は 0 のままで、ホストは自身のデフォルトに fallback します。bpf-ninja は `DefaultCapLen = 1500` を使い、1500 byte までのフレームは全体を取得し、それより長いフレームは 1500 byte で切り詰めます。節の省略は `capture all` の糖衣です。ringbuf 確保量を絞って throughput を稼ぎたい場合は、`capture headers` で明示的に opt-in するか、ホスト CLI の `--snaplen` で縮めます。

`FilterMinPrefix` は、コンパイル済みフィルタがパケットから読む最大バイトオフセットです。chain の自然なヘッダ prefix 長と、マージ済み where 節の最右フィールド末尾を合成した値になります。bpf-ninja の tracing ホスト (`internal/program/program.go` の `filterScanLen`) はこれを使って per-CPU scratch map への `bpf_probe_read_kernel` の読み取り量を決めます。`eth/vlan[tci==100]` のようにすべての layer が固定長のフィルタは 18 B だけを読み、保守的な `ScratchBufSize` 分のコピーを避けられます。0 は解析を断念したことを意味し、ホストは scratch 全読みに fallback します。quantifier の付いた layer があるとき、値は 0 になります。実行時に位置が決まる layer や、parser machine か flag で決まる optional field を持つ layer があるときも 0 になります。同梱の `ipv4`、`ipv6`、`tcp` は parser machine を持つので、`eth/ipv4/tcp where tcp.dport == 443` の値は 0 です。`FilterMinPrefix` は `MaxCapLen` から独立です。scratch 読みの最適化は、ユーザーが `capture headers` で ringbuf 側の最適化に opt-in したかどうかに関わらず常に効きます。

ホストは `Capabilities` 値を構築して、kunai を自分の BPF attach point に接続します。kunai コアはホスト固有の helper を持たず、canonical adapter は [`host/`](./host/) 以下のサブパッケージにあります。現在は `host/xdp`、`host/tc`、`host/cgroupskb`、`host/netfilter` の 4 つです。XDP fexit の場合は次のように書きます。

```go
import xdphost "github.com/takehaya/bpf-ninja/pkg/kunai/host/xdp"

caps := xdphost.FexitCapabilities()
out, err := kunai.Compile(expr, caps)
```

tc の attach point では、kernel が外側の VLAN tag を既に skb metadata に移しています。`tc.EntryCapabilities` / `tc.FexitCapabilities` は `HostLayout.VlanInMetadata` を宣言するので、filter は kernel が持つ byte 列を読みます。外側の `vlan` / `qinq` を必須にした layer は `ErrVlanInMetadata` になります。filter に渡す byte 列の MAC アドレスの直後へ tag を戻すホストは、代わりに `tc.WireEntryCapabilities` / `tc.WireFexitCapabilities` を使います。このときコンパイル結果の `Output.WireFrame` が真になり、ホストに tag を戻すよう伝えます。bpf-ninja では `--tc-vlan-reinsert` がこれにあたります。

userspace の `BPF_PROG_TEST_RUN` や独自 tracing のような他のホストは、`host/xdp/` と並ぶ形で `host/<name>/` パッケージを追加し、独自の `ActionFetcher` と symbol map を提供します。`Capabilities` / `ActionFetcher` の契約は [`codegen/caps.go`](./codegen/caps.go) を、ホストが wrap すべき runFilter ABI は [`codegen/codegen.go`](./codegen/codegen.go) のパッケージ doc を参照してください。

エラーは各フェーズからそのまま返ります。`errors.As` / `errors.Is` で識別します。

- lexer / parser のエラーは `*lexer.SyntaxError` です。
- resolver のエラーは `*resolve.ResolveError` です。`lexer.SyntaxError` のエイリアスで、file / line / col を保持します。
- codegen のエラーには `codegen.ErrNotImplemented` が含まれます。これは MVP codegen がまだ emit していない有効な DSL に対するエラーです。本物のバグと区別するには `errors.Is(err, codegen.ErrNotImplemented)` を使います。`codegen.ErrVlanInMetadata` は、VLAN tag を skb metadata に持つ host (tc, cgroup-skb, netfilter) で必須の `vlan` / `qinq` layer を書いたときの型エラーです。`ErrNotImplemented` を wrap しません。

## 同梱 vocabulary

ライブラリは `eth`, `vlan`, `qinq`, `cw`, `mpls`, `ipv4`, `ipv6`, `tcp`, `udp`, `icmp`, `icmp6`, `gre`, `esp`, `vxlan`, `geneve`, `gtp`, `srv6`, `pfcp`, `sctp`, `arp`, `nsh`, `erspan`, `igmp` の 23 プロトコル定義を同梱しています。[`protocols/`](./protocols/) 以下に `.p4` ファイルとして置かれ、ビルド時に `//go:embed` で埋め込まれます。

新しいプロトコルを追加するには、`<name>.p4` を `protocols/` に置き、dispatch 定数の命名規約に従います。命名規約の正規定義は [`pkg/kunai/vocab/loader.go`](./vocab/loader.go) の `classifyConsts` 周辺の regex 群です。loader は malformed な名前を起動時に reject します。

`.p4` ファイルは P4-16 構文の strict subset で、公式の `p4c --parse-only` を通ります。CI がすべての変更でこれを検証します。テストハーネスは親リポジトリの `docker/p4c-check/` にあります。

vocabulary のパース結果は、`pkg/kunai/dslvocab/` の `dslvocab.Bundled()` が `sync.Once` でキャッシュします。同一プロセスで `kunai.Compile()` を何度呼んでも、23 ファイルのパースは 1 回だけです。パースは microsecond オーダーで BPF プログラムのロードに比べて誤差の範囲内のため、on-disk やビルド時の永続キャッシュは持ちません。

## バージョニングと安定性

- public API は次のとおりです。`kunai.Compile`、カスタム vocab を受け入れる `kunai.CompileWithVocab`、bpf-ninja の `--dsl-help` が使う `kunai.SyntaxHelp` / `kunai.ExamplesHelp` / `kunai.WriteProtocolCatalogue` / `kunai.WriteProtocolHelp`、`codegen.Capabilities` とその構成要素 `LexCaps` / `LangCaps` / `HostLayout` / `SetSlotResolver`、`codegen.ActionFetcher`、`codegen.Output` と `CaptureInfo` / `ExtractSlot`、host wrapper 用の `codegen.MainFilterFuncBTF`、位置情報付きエラー型の `codegen.PositionedError`、`host/xdp` / `host/tc` / `host/cgroupskb` / `host/netfilter` の adapter パッケージ、上記のエラー型です。
- それ以外の AST node、IR 型、vocab loader 内部、parser 内部、`dslvocab.Bundled` キャッシュは、予告なく変わる可能性があります。
- gopacket ベースのパケットレベルハーネス `pkg/kunai/dsltest` は experimental です。1.0 までは `Runner` API と packet builder を予告なく変更する可能性があるので、下流のテストが依存する場合は tag を固定してください。
- プロトコル vocabulary は public surface の一部として扱います。新プロトコルの追加は非破壊変更です。リネームや削除は破壊変更です。

## 関連プロジェクト

- [bpf-ninja](https://github.com/takehaya/bpf-ninja) は、本パッケージのメイン consumer である非侵襲 BPF 観測ツールです。XDP / tc / cgroup-skb / netfilter のフックポイントを扱います。
- [cilium/ebpf](https://github.com/cilium/ebpf) は、codegen がターゲットにする BPF アセンブラ / ローダです。
- [cloudflare/cbpfc](https://github.com/cloudflare/cbpfc) は、tcpdump 構文の classical BPF を変換する代替コンパイラです。bpf-ninja は `--cbpf` 指定時の legacy 経路で使います。
- [p4lang/p4c](https://github.com/p4lang/p4c) は公式の P4 コンパイラです。`.p4` vocab ファイルが P4-16 に収まっていることを CI で検証するのに使います。

## ライセンス

親リポジトリ bpf-ninja と同じです。
