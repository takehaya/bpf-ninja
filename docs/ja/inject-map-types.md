# Loader の ELF から map の型を補う

loader が BTF なしで map を作成しても、loader の ELF に key と value の型が残っていれば、`inject-run` のルールで hook の型を補えます。
単一の map を `map` で指定するルールに、`map_btf.elf` と必須の `map_btf.sha256` を書きます。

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
空のオブジェクトと、その中の未知のキーは拒否します。

`REPLACE_WITH_64_HEXADECIMAL_DIGITS` は `sha256sum /path/to/loader-generated.o` が出す 64 桁のハッシュに置き換えます。
大文字と小文字はどちらも受け付けます。
相対パスは supervisor の作業ディレクトリを基準にします。
supervisor は、対象のプログラムがロードされるたびに、自身のファイルシステムからファイルを読みます。
ハッシュを照合したのと同じバイト列を、ELF として解析します。

補うのは生成した hook の BTF です。
補う型は typedef や修飾子の内側まで含めたデータ型に限ります。
スピンロック、タイマー、kptr などの特殊なフィールドを持つ型と、特殊なポインターの ABI を持つ `xdp_md`、`__sk_buff`、`bpf_nf_ctx`、`bpf_dynptr` は拒否します。

この制約により、補った型が変えるのは hook のメタデータだけです。生成する命令、ポインターの信頼、value をコピーするかどうかの判断は変わりません。
`inject-run` は ELF の命令や map をロードせず、live の map も、その内容と BTF も変更しません。
生成したプログラムの BTF に型が加わるので、`--list-params --members` と `--arg-filter` でメンバーを使えます。

`inject-run` はロードのたびに、まず live の map があるか、既に BTF を持つかを確かめ、その後で ELF を読みます。
ELF は 64 MiB 以下の通常のファイルに限り、読み込む量にも上限があります。
`inject-run` の起動時にファイルを先に読むことはなく、キャッシュもしません。
そのため、ファイルがない場合や誤っている場合は、設定のエラーではなく、注入の失敗として現れます。

## 照合の条件と拒否を確かめる

`map` には 15 バイト以下のカーネル側の map 名を書き、このルールでは `auto` と `dispatch` を使えません。
型を補えるのは、型付き lookup の hook が扱える通常のメモリの map kind に限ります。
対象は Hash、Array、PerCPUHash、PerCPUArray、LRUHash、LRUCPUHash、LPMTrie です。
ほかの map kind と、update、delete、push、pop、peek の操作は拒否します。

`ops: ["lookup:miss"]` の hook が渡すのは key だけですが、map の定義全体を検査するため、value の型も必要です。
ELF の map 名を 15 バイトに切り詰めたうえで一致する定義が 1 つだけあり、対象のプログラムが参照する同じ名前の live の map も 1 つだけである必要があります。
map type、key のサイズ、value のサイズ、flags は完全に一致する必要があり、補う key と value の BTF の型も、それぞれ対応するサイズでなければなりません。

| 条件 | 結果 |
|---|---|
| ELF が通常のファイルでない、64 MiB より大きい、読めない、解析できない、バイトオーダーが異なる | 注入を拒否します |
| SHA-256 が一致しない | 注入を拒否します |
| 設定した `sha256` が 64 桁の 16 進数でない | 設定を拒否します |
| ELF または live のプログラムに map がない、同じ名前の候補が複数ある | 注入を拒否します |
| map type、key と value のサイズ、flags のいずれかが異なる | 注入を拒否します |
| 必要な BTF の型がない、指定した名前が曖昧、BTF のサイズが異なる | 注入を拒否します |
| live の map が既に BTF を持つ | 型を置き換えず、注入を拒否します |

live の map が BTF を持っていれば、既存の value が匿名のバイト配列であっても型を補いません。
エラーのときは通常の `inject-run` と同じ方針に従います。
`--fail-closed` がなければ元のプログラムがそのままロードされることがあるので、型の補完を必須にするときはこのフラグを付けます。

## Legacy map の型名を指定する

型ではなくサイズだけを宣言するレガシーな map の定義では、任意の `map_btf.key_type` と `map_btf.value_type` に、同じ ELF の BTF にある型の名前を指定できます。たとえば `map_btf` の中の `"key_type": "u32", "value_type": "record"` は、それぞれの名前が正しいサイズのレイアウトを 1 つだけ指す場合に使えます。

- 型名の指定はサイズだけを宣言した側を埋めるだけです。ELF の map 定義が既に型を持つ側では同じ型を指す名前だけを受け付け、別の型はサイズが同じでも拒否します。
- 名前は完全一致で照合します。一意な `record` は `record___old` や `record___other` があっても選ばれますが、これらのフレーバーしかない場合は `record` を拒否します。
- struct の名前には C の `struct ` 接頭辞を付けません。前方宣言のようなサイズのない候補は除外し、同じ基底型を指す typedef は 1 つのレイアウトとして扱います。
- 同じ名前でレイアウトが異なるもの、同じ名前の struct と union は曖昧として拒否します。
- 名前を省いた側は ELF の map 定義の型を使うため、key と value の型を持たない定義には両方の名前が必要です。ソースから型を推測することも、存在しない型を作ることもしません。

サイズが一致しても、選んだ型の意味、各メンバーのバイトオーダー、loader のリロケーション後のレイアウトが正しいとは限りません。
メンバーの順序だけが異なる同じサイズの型はこれらの検査を通ります。
CO-RE を含む loader 側の調整も踏まえ、live の map に合う ELF と型を選ぶのは利用者です。
ハッシュで固定できるのは選んだアーティファクトだけです。live の map がそのアーティファクトから作られたかどうかは、ハッシュからは分かりません。

## Member を表示して capture する

型を補った hook のメンバーを確認し、そのメンバーでパケットを選ぶ手順です。

```sh
# ターミナル 1: 型を補ってロードする
sudo bpf-ninja inject-run --fail-closed --config rules.json --hooks-json hooks.json -- ./loader

# ターミナル 2: ロードしたプログラムの hook メンバーを確認してキャプチャする
PROG_ID=$(jq '.programs[0].prog_id' hooks.json)
sudo bpf-ninja -p "$PROG_ID" --func observe --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func observe --arg-filter 'value->identity==7' -w selected.pcapng
```

`PROG_ID` には `hooks.json` に記録されたプログラムの ID を使います。
loader を動かしたまま、別のターミナルでメンバーの表示とキャプチャを行います。
型を補わない場合、BTF を持たない map の hook では、引数が中身の分からないバイト配列のままで、元の struct のメンバーに対する条件は失敗します。
[CLI の統合テスト](../../scripts/test/map-types.py)は、BTF のない map を作る loader を動かし、型を補った場合と補わない場合の hook を比べます。
選ばれたパケットのバイトと、既に BTF を持つ map の拒否も確かめます。

ルールで `static_untrusted` を省くか false にした場合、`inject-run` は実行中のカーネルでグローバル関数が `arg:untrusted` の引数を受け付けるかを確かめます。受け付けなければ該当する hook を static にします。`true` は static の形式を強制します。
`copy_read_only` のコピーと型の補完の判断は変わらず、コピーの後も untrusted の引数を必要とする hook だけが自動選択の対象になります。

`--hooks-json` の `hook_form.form` と `hook_form.reason` が選択とその理由を記録し、hook ごとの `static`、`untrusted`、`copied` が実際の形式を示します。
hook の形式の詳細は [arg:untrusted のない kernel でロードする](inject-observers.md#arguntrusted-のない-kernel-でロードする) を参照してください。
