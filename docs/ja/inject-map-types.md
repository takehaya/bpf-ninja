# Loader の ELF から map の型を補う

loader が BTF なしで map を作成しても、loader の ELF に key と value の型が残っていれば、`inject-run` の rule で hook の型を補えます。
単一の map を `map` で指定する rule に、`map_btf.elf` と必須の `map_btf.sha256` を書きます。

```json
[
  {
    "program": "ingress",
    "map": "sessions",
    "hook": "observe",
    "map_btf": {
      "elf": "/path/to/loader-generated.o",
      "sha256": "REPLACE_WITH_64_HEXADECIMAL_DIGITS"
    }
  }
]
```

`map_btf` を書く場合、`elf` と `sha256` は必須で、`key_type` と `value_type` は任意です。
`map_btf` がないか `null` の場合、`inject-run` は map の型を補いません。
空のオブジェクトと、その中の未知の key は拒否します。

`REPLACE_WITH_64_HEXADECIMAL_DIGITS` は、`sha256sum /path/to/loader-generated.o` が出す 64 桁のハッシュに置き換えます。
大文字と小文字はどちらも受け付けます。
相対パスは supervisor の作業ディレクトリを基準にします。
supervisor は、対象のプログラムがロードされるたびに、自身の filesystem からファイルを読みます。
ハッシュを照合したのと同じ byte 列を、ELF として解析します。

補うのは、生成した hook の BTF です。
補う型は、typedef や修飾子の内側まで含めて data の型に限ります。
spin lock、timer、kptr などの特殊な field を持つ型と、特殊な pointer の ABI を持つ `xdp_md`、`__sk_buff`、`bpf_nf_ctx`、`bpf_dynptr` は拒否します。
この制約により、補った型が変えるのは hook の metadata だけです。生成する命令、pointer の信頼、value をコピーするかどうかの判断は変わりません。
`inject-run` は ELF の命令や map をロードせず、live の map も、その内容と BTF も変更しません。
生成したプログラムの BTF に型が加わるので、`--list-params --members` と `--arg-filter` で member を使えます。

`inject-run` はロードのたびに、まず live の map があるか、既に BTF を持つかを確かめ、その後で ELF を読みます。
ELF は 64 MiB 以下の通常のファイルに限ります。読み込む量にも上限があります。
`inject-run` の起動時にファイルを先に読むことはなく、cache もしません。
そのため、ファイルがない場合や誤っている場合は、設定のエラーではなく、注入の失敗として現れます。

## 照合の条件と拒否を確かめる

ELF の map と live の map を照合する条件と、条件を満たさないときの結果を示します。
`map` には 15 bytes 以下の kernel の map 名を書きます。この rule では `auto` と `dispatch` を使えません。
型を補えるのは、型付きの lookup の hook が扱える通常の memory の map kind に限ります。
対象は Hash、Array、PerCPUHash、PerCPUArray、LRUHash、LRUCPUHash、LPMTrie です。
ほかの map kind と、update、delete、push、pop、peek の操作は拒否します。
`ops: ["lookup:miss"]` の hook が渡すのは key だけですが、map の定義全体を検査するため、value の型も必要です。
ELF の map 名を 15 bytes に切り詰めて一致する定義が 1 つだけあり、対象のプログラムが参照する同じ名前の live の map も 1 つだけある必要があります。
map type、key の size、value の size、flags は完全に一致する必要があります。補う key と value の BTF の型も、それぞれ対応する size でなければなりません。

| 条件 | 結果 |
|---|---|
| ELF が通常のファイルでない、64 MiB より大きい、読めない、解析できない、byte order が異なる | 注入を拒否します |
| SHA-256 が一致しない | 注入を拒否します |
| 設定した `sha256` が 64 桁の 16 進数でない | 設定を拒否します |
| ELF または live のプログラムに map がない、同じ名前の候補が複数ある | 注入を拒否します |
| map type、key と value の size、flags のいずれかが異なる | 注入を拒否します |
| 必要な BTF の型がない、指定した名前が曖昧、BTF の size が異なる | 注入を拒否します |
| live の map が既に BTF を持つ | 型を置き換えず、注入を拒否します |

live の map が BTF を持てば、既存の value が匿名の byte 配列であっても型を補いません。
エラーのときは、通常の `inject-run` と同じ方針に従います。
`--fail-closed` がなければ元のプログラムがそのままロードされることがあるので、型の補完を必須にするときはこの flag を付けます。

## Legacy map の型名を指定する

型ではなく size だけを宣言する legacy map の定義には、任意の `map_btf.key_type` と `map_btf.value_type` で、同じ ELF の BTF にある型の名前を指定できます。
たとえば `map_btf` の中の `"key_type": "u32", "value_type": "record"` は、それぞれの名前が正しい size の layout を 1 つだけ指す場合に使えます。
型名の指定は、size だけを宣言した側を埋めるだけです。
ELF にある map の定義が既に型を持つ側では、その型と同じ型を指す名前だけを受け付けます。
別の型の名前は、size が同じでも拒否します。
名前は完全一致で照合します。
そのため、一意な `record` は `record___old` や `record___other` があっても選ばれますが、これらの flavor しかなければ `record` を拒否します。
struct の名前には C の `struct ` prefix を付けません。
前方宣言のような size のない候補は除き、同じ underlying type を指す typedef は 1 つの layout として扱います。
同じ名前で layout が異なるもの、同じ名前の struct と union は曖昧として拒否します。
名前を省いた側は、ELF の map が定義する型を使うので、key と value の型を持たない定義には両方の名前が必要です。
source から型を推測することも、ない型を作ることもしません。

size が一致しても、選んだ型の意味、各 member の byte order、loader が relocation した後の layout が正しいとは限りません。
member の順序だけが異なる同じ size の型は、これらの検査を通ります。
CO-RE を含む loader 側の調整も踏まえて、live の map に合う ELF と型を選ぶのは利用者です。
ハッシュで固定できるのは、選んだ artifact だけです。live の map がその artifact から作られたかどうかは、ハッシュからは分かりません。

## Member を表示して capture する

型を補った hook の member を確かめ、その member で packet を選ぶ手順です。

```sh
bpf-ninja inject-run --fail-closed --config rules.json --hooks-json hooks.json -- ./loader
bpf-ninja -p "$PROG_ID" --func observe --list-params --members
bpf-ninja -p "$PROG_ID" --func observe --arg-filter 'value->identity==7' -w selected.pcapng
```

`PROG_ID` には `hooks.json` に記録されたプログラムの ID を使います。
loader を動かしたまま、別の terminal で member を表示して capture します。
型を補わない場合、BTF のない map では、hook の引数は中身の分からない byte 配列のままで、元の struct の member に対する条件は失敗します。
[CLI の統合テスト](../../scripts/test/map-types.py)は、BTF のない map を作る loader を動かし、型を補った場合と補わない場合の hook を比べます。
選ばれた packet の byte と、既に BTF を持つ map の拒否も確かめます。

rule が `static_untrusted` を省くか false にした場合、`inject-run` は実行中の kernel で global 関数が `arg:untrusted` の引数を受け付けるかを確かめます。受け付けなければ、該当する hook を static にします。
`true` は static の形を強制します。
`copy_read_only` のコピーと型の補完の判断は変わりません。コピーの後も、untrusted の引数を必要とする hook だけが自動の選択の対象になります。
`--hooks-json` の `hook_form.form` と `hook_form.reason` が選択とその理由を記録し、hook ごとの `static`、`untrusted`、`copied` が実際の形を示します。
hook の形の詳細は [arg:untrusted のない kernel でロードする](inject-observers.md#arguntrusted-のない-kernel-でロードする)を参照してください。
