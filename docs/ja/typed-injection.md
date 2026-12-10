# ライブラリ API で u32 の値を観測する

`pkg/inject` の `inject.Transform` を使うと、自作の Go の loader が ELF の XDP プログラムをロードする前に、観測の呼び出しを 1 つ加えられます。
選んだ 1 つの site で、プログラムは生成した global 関数を呼びます。

```c
int HOOK(u32 site, u32 value);
```

`HOOK` に attach した fentry プログラムは、site の slot の位置を示す `site` と、プログラムがその site で読んだ u32 の `value` を受け取ります。
`inject-run` もほかのコマンドも `Transform` を呼びません。
`inject-run` が使うのは同じ package の lookup の変換で、stack の床を試行ロードから求めます。その変換は [pkg/inject がプログラムを書き換える手順を追う](internals/inject-pipeline-and-abi.md) で説明しています。
`Transform` は、利用者が ELF の build を監査した結果から、stack の床を `Request.Stack` で受け取ります。register の生存を渡す field はなく、その監査を前提にします。[利用者が保証することを知る](#利用者が保証することを知る) を参照してください。

| 目的 | 節 |
|---|---|
| loader の全体を見る | [最小の例を試す](#最小の例を試す) |
| 要求の各 field を埋める | [要求を埋める](#要求を埋める) |
| 変換が受け付ける site を選ぶ | [site を選ぶ](#site-を選ぶ) |
| 利用者が保証することと変換が検査することを知る | [利用者が保証することを知る](#利用者が保証することを知る) |
| 挿入する命令と出力を読む | [挿入する命令を読む](#挿入する命令を読む)、[出力を確かめる](#出力を確かめる) |
| 要求が拒否される理由を知る | [拒否される要求を知る](#拒否される要求を知る) |

## 最小の例を試す

[example_test.go](../../pkg/inject/example_test.go) の `Example_cooperativeLoader` は、すべての手順を行う loader です。

```go
func Example_cooperativeLoader() {
	// The operator audits a specific build and records its SHA-256, the program
	// and raw-slot site, the load shape, and the stack low-water mark. These are
	// synthetic placeholders; use the values from your own audited build.
	const auditedELF = "/run/pinned/target.elf.audited"
	const auditedSHA = "0000000000000000000000000000000000000000000000000000000000000000"

	elf, err := os.ReadFile(auditedELF)
	if err != nil {
		return // handle I/O error in real code
	}

	// Transform hashes exactly these bytes; there is no second read of the path,
	// so the audit cannot be invalidated between check and use.
	res, err := inject.Transform(elf, inject.Request{
		ELFSHA256:   auditedSHA,
		ProgramName: "ingress_prog",
		SitePC:      1234,
		HookName:    "obs_point",
		Load:        inject.LoadShape{PtrReg: asm.R0, Offset: 0},
		Stack:       inject.StackAudit{LowestOffset: -128},
	})
	if err != nil {
		// A refusal is terminal: do NOT load the unmodified ELF as a fallback.
		fmt.Println("transform refused:", err)
		return
	}

	// res.Spec is an independent clone; the parsed source was left untouched.
	// Pin res.TransformedChecksum alongside res.SourceChecksum to audit output.
	coll, err := ebpf.NewCollectionWithOptions(res.Spec, ebpf.CollectionOptions{})
	if err != nil {
		return // verifier / permission error
	}
	defer coll.Close()

	// Attach an fentry program to res.HookName to observe (site, value).
	_ = coll
}
```

- loader は ELF の byte 列を 1 回だけ読み、`Transform` に渡します。`Transform` は byte 列を複製し、その SHA-256 を `ELFSHA256` と照合してから、同じ byte 列を解析します。path を読むことはありません。
- `Transform` が拒否したときは、loader は止まります。代わりに変更前の ELF をロードすることはしません。
- `res.Spec` は `ebpf.NewCollectionWithOptions` に渡します。変換後のプログラムを kernel の verifier が受け付けるかは、そこで初めて決まります。
- 例の path とハッシュは仮の値なので、例は compile できますが、実行はできません。

`value` をコマンドラインで表示するには、`bpf-ninja -p PROG_ID --func HOOK --arg-echo` を実行します。
`--arg-echo` は関数の第 1 引数を飛ばすので、`site` は表示しません。
第 1 引数は packet の context ではなく site の番号なので、bpf-ninja はこの hook で packet を取れません。

## 要求を埋める

`Request` は 1 回の変換を表し、すべての field が必須です。

| field | 内容 |
|---|---|
| `ELFSHA256` | 監査した ELF の byte 列の SHA-256 を、64 桁の 16 進数で書きます |
| `ProgramName` | 変換するプログラムの ELF の symbol です。native の `ebpf.XDP` プログラムでなければなりません |
| `SitePC` | site の位置を、変換前の平坦化した `ProgramSpec.Instructions` にある raw slot の index で示します。`LdImm64` は 2 slot を使い、後ろに付いた subprogram も数えます。ELF の section の offset ではありません |
| `HookName` | 生成する関数の名前です。1 から 127 文字の C と BTF の識別子で、collection の命令の symbol、関数の metadata、BTF の `Func` のどれとも重なってはなりません |
| `Load` | site の命令の `LoadShape` です。`PtrReg` は `R0` で、`Offset` は load の offset です |
| `Stack` | プログラムの `StackAudit` です |

`Transform` が使う `StackAudit` の field は次の 2 つです。

- `LowestOffset` は、プログラムが使う `R10` からの最も負の offset です。pointer の別名を通した access と、呼び出す subprogram の access も含めます。[-512, 0] の範囲でなければなりません。
- `FrameRounding` は、実行中の kernel が Linux 6.9 以降の JIT で使う stack の規則に従うと分かっているときだけ 16 にします。0 と 32 は 32 byte の規則を選びます。ほかの値は拒否します。

`StackAudit` の残りの 2 つの field である `Frames` と `Source` は、`inject-run` が lookup の変換のために埋めます。

## site を選ぶ

site は、次の形そのままの load でなければなりません。

```text
R2 = *(u32 *)(R0 + Offset)
```

挿入する呼び出しが `R1` を site の番号で上書きするので、site の次の命令は `R1` を読まずに書く必要があります。
当てはまる命令は次のとおりです。

- 即値か、`R1` 以外の register の `mov`
- 64 bit の即値の load
- `R1` 以外の pointer を通した memory の load

`R1` も読む ALU の演算、`R1` を検査する jump、store、call は `R1` を生かしたままにするので、変換は拒否します。
`PtrReg` を `R0` に固定するのは、`R0` を通した正しい load があれば、site で `R0` が初期化済みだと分かるからです。挿入する命令は、これを前提に `R0` を保存して戻します。

## 利用者が保証することを知る

変換が検査するのは、bytecode から見えることだけです。
register の生存、pointer の別名、呼び出す subprogram の stack の使い方は見えないので、利用者が保証します。

| 変換が検査し、満たさなければ拒否すること | 利用者が保証すること |
|---|---|
| ELF の byte 列を複製し、解析の前に `ELFSHA256` と照合します。監査の対象は、解析した byte 列そのものになります | `ELFSHA256` が監査した build であること |
| プログラムが native の XDP で、`SitePC` の命令が `R2 = *(u32 *)(R0 + Offset)` そのものであること | この site に観測したい値があること |
| 次の命令が `R1` を読まずに書くこと | site の後で `R1`、`R3`、`R4`、`R5` が使われないか、使う前に書かれること |
| 最初の命令に BTF の関数の情報があり、すべての関数の先頭に source の行があること | BTF が監査した build を表すこと |
| `R10` の直接の参照がすべて `LowestOffset` 以上にあること。8 byte の spill slot 2 つはその下に置きます | `R10` の別名の pointer が spill slot に届かず、呼び出す subprogram が `LowestOffset` より下の stack を使わないこと |
| 付け直した分岐、呼び出し、callback の行き先が元の命令の境界にあり、分岐の offset が `int16` を、呼び出しと callback の offset が `int32` を超えないこと | なし |
| symbolic な関数の参照がプログラムの平坦化した命令列の symbol を 1 つだけ指し、map の load が collection の map を指すこと | なし |
| `HookName` が正しい識別子で、既存の名前と重ならず、どの命令もまだ参照していないこと | なし |

呼び出しの前後で保存して戻すのは、`R0` と `R2` だけです。

## 挿入する命令を読む

変換は、site のすぐ後ろ、load の fall-through の経路に 6 つの raw slot を挿入します。

```
*(u64 *)(r10 + spill0) = r0        ; save r0
*(u64 *)(r10 + spill1) = r2        ; save observed value
r1 = <SitePC>                      ; hook arg 1: site (zero-extended u32)
call HOOK                          ; hook arg 2 (r2) is the observed value
r0 = *(u64 *)(r10 + spill0)        ; restore r0
r2 = *(u64 *)(r10 + spill1)        ; restore value
```

- 生成した `HOOK` は、BTF の関数の metadata と生成した source の行を持つ global 関数として末尾に加えます。kernel はすべての関数に行の情報を求めるためです。本体は `w0 = w1`、`w0 ^= w2`、`exit` で、`bpf-ninja:hook` の tag は持ちません。
- spill slot は、`LowestOffset` を 8 の倍数に切り下げた位置の下に置きます。offset はより広い整数型で計算するので、非常に負の `LowestOffset` が回り込んで正の offset になることはありません。-512 より下に出る slot は拒否します。
- slot を置く frame からは hook も呼び出すので、その frame を通る呼び出しの連鎖に hook の frame が加わります。元のプログラムが守っていた verifier の stack の上限を、呼び出しの連鎖が超えることになるプログラムは拒否します。32 byte の規則では、hook の空の frame を合計 512 byte の上限のうち 32 byte と数えるので、site の frame に使えるのは 480 byte です。床の下に 8 byte の退避用の slot を 2 つ置くので、使える最も深い `LowestOffset` は -464 になります。16 byte の規則では、site の frame は 512 byte をすべて使えます。
- `pkg/injectcheck` は、この形を P6 として検査します。[独立チェッカ（pkg/injectcheck）](../../pkg/injectcheck/README.ja.md) を参照してください。

site より後の命令は 6 slot ずれるので、変換はそれらへの参照を付け直します。

- 数値の分岐の offset、呼び出しの定数、callback の load の定数を書き換えます。
- site の直後の命令への分岐は、挿入した slot の後ろに着地するので、これまでどおり hook を通りません。
- symbolic な BPF-to-BPF の呼び出しと callback の load は、loader が名前で解決するように残します。
- 元の命令の BTF、行、map、CO-RE の metadata を保ちます。

callback の load は、`BPF_PSEUDO_FUNC` の `LdImm64` です。
symbolic な callback の load は、定数が -1 で、一致する symbol が 1 つだけである必要があります。
数値の callback の load は、最初の raw slot の次から数えた符号付き `int32` の offset を持ちます。
どちらも、entry 以外で BTF の関数の metadata を持つ命令を指す必要があります。

## 出力を確かめる

`Result` は、変換が作ったものを示します。

| field | 内容 |
|---|---|
| `Spec` | 変換後の collection で、そのまま `ebpf.NewCollectionWithOptions` に渡せます。別の複製であり、解析した元の spec は変えません |
| `HookName` | 生成した関数の名前です |
| `SourceChecksum`、`TransformedChecksum` | 変換の前と後の、プログラムの命令の raw な encoding に対する SHA-256 です |
| `InsertedAt` | 挿入した最初の slot の raw slot の index で、`SitePC` + 1 です |
| `InsertedSlots` | 9 です。挿入した 6 slot と、生成した関数の 3 slot の合計です |
| `AddedBytes` | `InsertedSlots` × 8 です |

checksum の対象は opcode、register、offset、定数です。symbolic な呼び出しと callback の load の定数は -1 のまま数えます。
BTF、source の行、CO-RE の relocation、map と symbol の参照は対象に含みません。
そのため checksum は、hook の呼び出しが解決された先を固定せず、kernel がロードするプログラムも特定しません。
checksum は命令の変化に気づくために記録します。それ以外の source の内容を結び付けるのは `ELFSHA256` です。

## 拒否される要求を知る

拒否は、`inject.ErrRefused` を包んだ error と nil の `Result` を返し、どの入力も変えません。
ELF の解析の error は `ErrRefused` を包まずに返します。
`Transform` は次のものを拒否します。

- 空か不正な `ELFSHA256`、byte 列と一致しないハッシュ、空の `ProgramName`、不正な `HookName`、`R0` 以外の `PtrReg`、[-512, 0] の外の `LowestOffset`、0、16、32 以外の `FrameRounding`
- 存在しないプログラム、XDP 以外の種類のプログラム、命令のないプログラム、最初の命令に BTF の関数の情報がないプログラム、source の行のない関数を持つプログラム
- 既存の名前と重なる `HookName` と、命令が既に参照している `HookName`、symbol を指さないか複数の symbol を指す symbolic な関数の参照、未知の参照、collection にない map を指す map の load
- `LowestOffset` より下の直接の stack の access、-512 より下に出る spill slot、verifier の stack の上限を超えることになる呼び出しの連鎖
- 命令の境界にない `SitePC` と、次の命令がない `SitePC`、形の異なる site の命令と次の命令
- symbolic な分岐、`Jump32` の class の `Ja` である長い jump、`BPF_JA|BPF_X` の indirect jump、解決済みの symbolic な呼び出し
- 命令の境界にない分岐、呼び出し、callback の行き先、`int16` を超える分岐、`int32` を超える呼び出しと callback の offset
- 形の不正な callback の load、解決済みの symbolic な callback の load、ないか 2 回定義された callback の symbol、subprogram の先頭でない callback の行き先

## テストで確かめる

- package の unit test は、要求と形の検査、数値と symbolic の callback を含む付け直し、参照と metadata の検査、checksum を扱います。kernel も compiler も要りません。
- `TestTransformThroughELF` は、小さな fixture を clang で compile して `Transform` を実行し、ハッシュの照合と元の checksum も確かめます。BPF の権限は要りません。
- `TestBpfTypedInjectionObservesSiteAndValue` は、asm の fixture から作った小さな XDP プログラムを、変換しない形と変換した形で、値 0、1、0xffffffff についてロードします。生成した hook に fentry の observer を attach し、attach の前、attach の間、detach の後で、site、値、呼び出しの回数を読み戻します。

## 関連する文書を読む

- [pkg/inject がプログラムを書き換える手順を追う](internals/inject-pipeline-and-abi.md) は、`inject-run` が使う lookup の変換を説明します。
- [独立チェッカ（pkg/injectcheck）](../../pkg/injectcheck/README.ja.md) は、P6 の形の検査を説明します。
- [自作の observer を付ける](inject-observers.md) は、生成した hook に付ける fentry の observer の書き方を説明します。
