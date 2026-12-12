# ライブラリ API で u32 の値を観測する

`pkg/inject` の `inject.Transform` を使うと、自作の Go ローダーが ELF の XDP プログラムをロードする前に、観測用の呼び出しを 1 つ追加できます。
選択した 1 つの site で、プログラムは生成された global 関数を呼び出します。

```c
int HOOK(u32 site, u32 value);
```

`HOOK` にアタッチした fentry プログラムは、site の slot 位置を示す `site` と、プログラムがその site で読んだ u32 の `value` を受け取ります。
`inject-run` もほかのコマンドも `Transform` を呼びません。
`inject-run` が使うのは同じパッケージの lookup 変換で、スタック下限を試行ロードから求めます。その変換は [pkg/inject がプログラムを書き換える手順を追う](internals/inject-pipeline-and-abi.md) で説明しています。

`Transform` は、利用者が ELF のビルドを監査した結果から、スタック下限を `Request.Stack` で受け取ります。レジスタの生存を渡すフィールドはなく、その監査を前提にします。[利用者が保証することを知る](#利用者が保証することを知る) を参照してください。

| 目的 | 節 |
|---|---|
| loader の全体を見る | [最小の例を試す](#最小の例を試す) |
| 要求の各 field を埋める | [要求を埋める](#要求を埋める) |
| 変換が受け付ける site を選ぶ | [site を選ぶ](#site-を選ぶ) |
| 利用者が保証することと変換が検査することを知る | [利用者が保証することを知る](#利用者が保証することを知る) |
| 挿入する命令と出力を読む | [挿入する命令を読む](#挿入する命令を読む)、[出力を確かめる](#出力を確かめる) |
| 要求が拒否される理由を知る | [拒否される要求を知る](#拒否される要求を知る) |

## 最小の例を試す

[example_test.go](../../pkg/inject/example_test.go) の `Example_cooperativeLoader` は、すべての手順を行うローダーの例です。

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

- ローダーは ELF のバイト列を 1 回だけ読み込み、`Transform` に渡します。`Transform` はバイト列をコピーし、その SHA-256 を `ELFSHA256` と照合してから同じバイト列を解析します。パスを読み込むことはありません。
- `Transform` が拒否したときは、ローダーは止まります。代わりに変更前の ELF をロードすることはしません。
- `res.Spec` は `ebpf.NewCollectionWithOptions` に渡します。変換後のプログラムをカーネルの verifier が受け付けるかは、そこで初めて決まります。
- 例のパスとハッシュは仮の値なので、例はコンパイルできますが実行はできません。

`value` をコマンドラインで表示するには、次のコマンドを実行します。

```sh
sudo bpf-ninja -p "$PROG_ID" --func HOOK --arg-echo
```
`--arg-echo` は関数の第 1 引数を飛ばすので、`site` は表示しません。
第 1 引数はパケットのコンテキストではなく site の番号なので、bpf-ninja はこのフックでパケットを取れません。

## 要求を埋める

`Request` は 1 回の変換を表し、すべてのフィールドが必須です。

| field | 内容 |
|---|---|
| `ELFSHA256` | 監査した ELF のバイト列に対する SHA-256 を、64 桁の 16 進数で書きます |
| `ProgramName` | 変換するプログラムの ELF シンボルです。ネイティブの `ebpf.XDP` プログラムでなければなりません |
| `SitePC` | site の位置を、変換前の平坦化した `ProgramSpec.Instructions` の raw slot インデックスで示します。`LdImm64` は 2 slot を使い、後ろに付いたサブプログラムも数えます。ELF セクションのオフセットではありません |
| `HookName` | 生成する関数の名前です。1 から 127 文字の C と BTF の識別子で、コレクションの命令シンボル、関数メタデータ、BTF の `Func` のどれとも重なってはなりません |
| `Load` | site の命令の `LoadShape` です。`PtrReg` は `R0` で、`Offset` は load のオフセットです |
| `Stack` | プログラムの `StackAudit` です |

`Transform` が使う `StackAudit` のフィールドは次の 2 つです。

- `LowestOffset` は、プログラムが使う `R10` からの最も負のオフセットです。ポインターの別名を通じたアクセスと、呼び出すサブプログラムのアクセスも含めます。[-512, 0] の範囲でなければなりません。
- `FrameRounding` は、実行中のカーネルが Linux 6.9 以降の JIT スタック規則を使うと分かっているときだけ 16 にします。0 と 32 は 32 byte の規則を選びます。ほかの値は拒否します。

`StackAudit` の残りの 2 つのフィールドである `Frames` と `Source` は、`inject-run` が lookup 変換のために埋めます。

## site を選ぶ

site は次の形そのままの load でなければなりません。

```text
R2 = *(u32 *)(R0 + Offset)
```

挿入する呼び出しが `R1` を site の番号で上書きするため、site の次の命令は `R1` を読まずに書き込む必要があります。
当てはまる命令は次のとおりです。

- 即値か、`R1` 以外のレジスタからの `mov`
- 64 bit 即値のロード
- `R1` 以外のポインターを通じたメモリのロード

`R1` も読む ALU 演算、`R1` を検査する分岐（jump）、store、call は `R1` を生かしたままにするため、変換は拒否します。
`PtrReg` を `R0` に固定するのは、`R0` を通した正しい load があれば、site で `R0` が初期化済みだと分かるからです。挿入する命令はこれを前提に `R0` を保存して復元します。

## 利用者が保証することを知る

変換が検査するのは、バイトコードから見えることだけです。
レジスタの生存、ポインターの別名、呼び出すサブプログラムのスタックの使い方は見えないため、利用者が保証します。

| 変換が検査し、満たさなければ拒否すること | 利用者が保証すること |
|---|---|
| ELF のバイト列をコピーし、解析の前に `ELFSHA256` と照合します。監査の対象は解析したバイト列そのものになります | `ELFSHA256` が監査したビルドであること |
| プログラムがネイティブの XDP で、`SitePC` の命令が `R2 = *(u32 *)(R0 + Offset)` そのものであること | この site に観測したい値があること |
| 次の命令が `R1` を読まずに書き込むこと | site の後で `R1`、`R3`、`R4`、`R5` が使われないか、使う前に書き込まれること |
| 最初の命令に BTF の関数情報があり、すべての関数の先頭にソース行があること | BTF が監査したビルドを表すこと |
| `R10` の直接参照がすべて `LowestOffset` 以上にあること。8 byte の spill slot 2 つはその下に置きます | `R10` の別名ポインターが spill slot に届かず、呼び出すサブプログラムが `LowestOffset` より下のスタックを使わないこと |
| 付け直した分岐、呼び出し、callback の行き先が元の命令の境界にあり、分岐のオフセットが `int16` を、呼び出しと callback のオフセットが `int32` を超えないこと | なし |
| symbolic な関数参照がプログラムの平坦化した命令列のシンボルを 1 つだけ指し、map の load がコレクションの map を指すこと | なし |
| `HookName` が正しい識別子で、既存の名前と重ならず、どの命令もまだ参照していないこと | なし |

呼び出しの前後で保存して復元するのは `R0` と `R2` だけです。

## 挿入する命令を読む

変換は site のすぐ後ろ、load の fall-through の経路に 6 つの raw slot を挿入します。

```
*(u64 *)(r10 + spill0) = r0        ; save r0
*(u64 *)(r10 + spill1) = r2        ; save observed value
r1 = <SitePC>                      ; hook arg 1: site (zero-extended u32)
call HOOK                          ; hook arg 2 (r2) is the observed value
r0 = *(u64 *)(r10 + spill0)        ; restore r0
r2 = *(u64 *)(r10 + spill1)        ; restore value
```

### 生成した hook とスタックの制約を確かめる

- 生成した `HOOK` は BTF の関数メタデータと生成したソース行を持つ global 関数として末尾に追加します。カーネルがすべての関数に行情報を求めるためです。本体は `w0 = w1`、`w0 ^= w2`、`exit` で、`bpf-ninja:hook` のタグは持ちません。
- spill slot は `LowestOffset` を 8 の倍数に切り下げた位置の下に置きます。オフセットはより広い整数型で計算するため、非常に負の `LowestOffset` が回り込んで正のオフセットになることはありません。-512 より下に出る slot は拒否します。
- slot を置くフレームからは hook も呼び出すので、そのフレームを通る呼び出しの連鎖に hook のフレームが加わります。元のプログラムが守っていた verifier のスタック上限を、呼び出しの連鎖が超えることになるプログラムは拒否します。
- 32 byte の規則では、hook の空のフレームを合計 512 byte の上限のうち 32 byte と数えるので、site のフレームに使えるのは 480 byte です。下限より下に 8 byte の退避用の slot を 2 つ置くので、使える最も深い `LowestOffset` は -464 になります。16 byte の規則では site のフレームで 512 byte をすべて使えます。
- `pkg/injectcheck` はこの形を P6 として検査します。[独立チェッカ（pkg/injectcheck）](../../pkg/injectcheck/README.ja.md) を参照してください。

### site より後の参照を付け直す

site より後の命令は 6 slot ずれるため、変換はそれらへの参照を付け直します。

- 数値の分岐オフセット、呼び出しの定数、callback の load の定数を書き換えます。
- site 直後の命令への分岐は挿入した slot の後ろに着地するため、これまでどおり hook を通りません。
- symbolic な BPF-to-BPF 呼び出しと callback の load は、ローダーが名前で解決するように残します。
- 元の命令の BTF、行情報、map、CO-RE メタデータを保持します。

callback の load は `BPF_PSEUDO_FUNC` の `LdImm64` です。
symbolic な callback の load は、定数が -1 で、一致するシンボルが 1 つだけである必要があります。
数値の callback の load は最初の raw slot の次から数えた符号付き `int32` のオフセットを持ちます。
どちらも entry 以外の、BTF の関数メタデータを持つ命令を指す必要があります。

## 出力を確かめる

`Result` は変換が作ったものを示します。

| field | 内容 |
|---|---|
| `Spec` | 変換後のコレクションで、そのまま `ebpf.NewCollectionWithOptions` に渡せます。別のコピーであり、解析した元の spec は変更しません |
| `HookName` | 生成した関数の名前です |
| `SourceChecksum`、`TransformedChecksum` | 変換の前後の、プログラムの命令の raw エンコーディングに対する SHA-256 です |
| `InsertedAt` | 挿入した最初の slot の raw slot インデックスで、`SitePC` + 1 です |
| `InsertedSlots` | 9 です。挿入した 6 slot と、生成した関数の 3 slot の合計です |
| `AddedBytes` | `InsertedSlots` × 8 です |

checksum の対象は opcode、レジスタ、オフセット、定数で、symbolic な呼び出しと callback の load の定数は -1 のまま数えます。
BTF、ソース行、CO-RE のリロケーション、map とシンボルの参照は対象に含みません。
そのため checksum は hook 呼び出しの解決先を固定せず、カーネルがロードするプログラムも特定しません。
checksum は命令の変化に気づくために記録します。それ以外のソース内容を結び付けるのは `ELFSHA256` です。

## 拒否される要求を知る

拒否した場合、`inject.ErrRefused` を包んだエラーと nil の `Result` を返し、入力は一切変更しません。
ELF の解析エラーは `ErrRefused` を包まずに返します。
`Transform` は次のものを拒否します。

- 空または不正な `ELFSHA256`、バイト列と一致しないハッシュ、空の `ProgramName`、不正な `HookName`
- `R0` 以外の `PtrReg`、[-512, 0] の範囲外の `LowestOffset`、0、16、32 以外の `FrameRounding`
- 存在しないプログラム、XDP 以外の種類のプログラム、命令を持たないプログラム、最初の命令に BTF の関数情報がないプログラム、ソース行のない関数を持つプログラム
- 既存の名前と重なる `HookName`、命令がすでに参照している `HookName`
- シンボルを指さないか複数のシンボルを指す symbolic な関数参照、未知の参照、コレクションにない map を指す map の load
- `LowestOffset` より下のスタックへの直接アクセス、-512 より下に出る spill slot、verifier のスタック上限を超える呼び出しの連鎖
- 命令の境界にない `SitePC`、次の命令がない `SitePC`、site の命令または次の命令が所定の形でないもの
- symbolic な分岐、`Jump32` の class が `Ja` である長い jump、`BPF_JA|BPF_X` の indirect jump、解決済みの symbolic な呼び出し
- 命令の境界にない分岐、呼び出し、callback の行き先、`int16` を超える分岐、`int32` を超える呼び出しと callback のオフセット
- 形が不正な callback の load、解決済みの symbolic な callback の load
- 存在しないか 2 回定義された callback のシンボル、サブプログラムの先頭でない callback の行き先

## テストで確かめる

- パッケージの単体テストは、要求と形の検査、数値と symbolic の callback を含む付け直し、参照とメタデータの検査、checksum を扱います。カーネルもコンパイラも要りません。
- `TestTransformThroughELF` は、小さな fixture を clang でコンパイルして `Transform` を実行し、ハッシュの照合と元の checksum も確認します。BPF の権限は要りません。
- `TestBpfTypedInjectionObservesSiteAndValue` は、asm の fixture から作った小さな XDP プログラムを、変換しない形と変換した形のそれぞれで、値 0、1、0xffffffff についてロードします。生成した hook に fentry の observer を attach し、attach の前、attach の間、detach の後に、site、値、呼び出しの回数を読み戻します。

## 関連する文書を読む

- [pkg/inject がプログラムを書き換える手順を追う](internals/inject-pipeline-and-abi.md) は、`inject-run` が使う lookup の変換を説明します。
- [独立チェッカ（pkg/injectcheck）](../../pkg/injectcheck/README.ja.md) は、P6 の形の検査を説明します。
- [自作の observer を付ける](inject-observers.md) は、生成した hook に付ける fentry の observer の書き方を説明します。
