# Kunai の意味論に関する設計判断

<a id="decisions"></a>現在の対応範囲と制限は [Kunai でできることと制限](../../docs/ja/dsl-support.md) にまとめています。
この台帳には、[形式仕様](../../docs/ja/dsl-semantics.md)の規則を決めた理由と、検討した選択肢を残しています。

各項目の「現行 Go 実装の挙動」は決定当時の観測です。
初回の測定は 2026-10-01 に、このファイルを追加したコミットで、root 権限で `kunai.Compile` / `dsltest.Runner` を用いて行いました（XDP、`Capabilities` はゼロ）。
vector id は `Kunai/Vectors/*.lean` を指します。

状態の値: 提案中 (推奨どおり実装済み、承認待ち) / 承認済 (日付)。

未解決の論点ごとに 1 エントリを置き、`D-NNN` の番号を付ける。各エントリには、問い、候補、Go 実装の現在の挙動 (それを示すテストまたはコード付き)、推奨、状態、決定の反映先を記録する。エントリは決して削除しない。却下した候補もログに残す。

## D-001: quantifier 途中の predicate 失敗
- 論点: `mpls[label==5]{1,8}` で、2 回目の反復の predicate が false になったとき、(a) その時点で反復を止めて k=1 で成功とするか、(b) layer 全体を ✗ とするか。§13.5 [E-Quant-Range-Step] の停止条件は dispatch miss と bounds だけで、predicate の失敗は含んでいない。
- 候補: (a) 停止して k 反復で成功 / (b) ✗
- 現行 Go 実装の挙動: **経路によって異なる。** 静的 unroll (`{1,3}`, m ≤ 4) は (b) である: `eth/mpls[label == 5]{1,3}/ipv4/tcp` にラベル 5,6,7 を与えると reject。bpf_loop 経路 (`{1,8}`, `+`) は predicate を **初回の反復にしか適用しない**: 同じパケットで `{1,8}` は accept、`[label == 6]{1,8}` は reject、`[label == 7]{1,8}` は reject となる。(a) でも (b) でもない。`codegen/chain.go:83-133` 対 `codegen/bpfloop.go`。
- 推奨: (b)。predicate は「その layer のすべてのインスタンスが満たすべき条件」と読むのが、`vlan[tci==100]?` の既存挙動 (`vlan_tagflex_test.go:42-54`) と整合する。bpf_loop 経路は issue として報告する (Go の挙動は変えない)。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Layer.lean` `iterate` (`.error .pred => throw e`), vectors `quant-pred-mid-fail`, `quant-pred-mid-fail-static`, `quant-pred-first-fail`, `quant-pred-all-hold`

## D-002: greedy / バックトラック無し
- 論点: `eth/mpls{1,8}/mpls/ipv4` は greedy に解釈すると決してマッチしない。これを仕様として確定してよいか。
- 候補: (a) greedy で確定 / (b) バックトラック
- 現行 Go 実装の挙動: greedy。`eth/mpls{1,8}/mpls/ipv4/tcp` (3 ラベル) は reject、`eth/mpls{1,2}/ipv4/tcp` (3 ラベル) も reject (2 個消費した後、3 個目のラベルを ipv4 として parse して version 不一致)。
- 推奨: (a)。BPF で backtracking は現実的でなく、§13.5 の k の決め方 (最初の失敗で停止) も greedy を含意する。resolver に到達不能警告を出す issue を起票する。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Layer.lean` `iterate`, vectors `quant-greedy-unreachable`, `quant-range-greedy-overrun`

## D-003: 不在レイヤの field 参照
- 論点: `eth/vlan?/ipv4 where vlan.tci == 10` で vlan が存在しないとき。
- 候補: (a) 比較 (atom) は false / (b) filter は reject / (c) 型エラー
- 現行 Go 実装の挙動 (2026-10-01 時点): **コンパイル時に `ErrNotImplemented`** ("where-clause field on quantified layer" / "past quantified layer")。→ PR #126 で実装 (`TestCompileWhereOnQuantifiedLayers`、`dsltest/absent_layer_test.go`): 量化 layer は entry slot に「不在」または最後の instance の開始を記録し、where の atom は slot が不在なら false へ飛ぶ。`eth/vlan?/ipv4/tcp where tcp.dport == 80` は通る (ipv4 が可変長 slot 境界になるため)。`README.ja.md:18` の例 `eth/mpls{1,8}/ipv4/tcp where ipv4.total_length > 100` は当初コンパイルできなかった (例は差し替え済み) が、この実装で通るようになった (`TestCompileWhereOnQuantifiedLayers`)。
- 推奨: (a)。atom 単位で false にする。(b) は `not (vlan.tci == 1)` を書けなくし、(c) は実装の制限を仕様に昇格させてしまう。ユーザー決定 (2026-10-01): 仕様は純粋に書き、Go の制限は vector の `goStatus: notImplemented` で表す。注意: `not (vlan.tci == 1)` は不在時に true になる。
- 状態: 承認済 (2026-10-01)。不在時の真理値表:

  | パケット | `vlan.tci == 10` | `vlan.tci != 10` | `not (vlan.tci == 10)` |
  |---|---|---|---|
  | vlan あり、tci=10 | true | false | false |
  | vlan あり、tci=20 | false | true | true |
  | vlan なし | false | false | true |

  存在しない layer への比較は、どの演算子でも false になる。「存在して tci≠10」は `!=`、「存在しないか、存在しても tci≠10」は `not (==)` と書き分ける。
- 反映先: `Eval/Where.lean` `loadField` (`none`), `evalWhere` `.arith`/`.litCmp` (`| pure false`), vectors `where-absent-layer-false`, `where-absent-layer-not`, `where-past-quantified-ok`

## D-004: alternation の順序と重なり
- 論点: `(vlan|qinq)` で両方の dispatch が一致する場合に先勝ちとするか。alt 枝の同サイズ制約 (§11, T-LayerAlt) が何を保証するのか。
- 候補: (a) 先勝ちで commit (後続の枝は試さない) / (b) 一意一致を要求 / (c) 失敗時に次の枝を試す
- 現行 Go 実装の挙動: (a)。`eth/(vlan|qinq)/ipv4/tcp` と `(qinq|vlan)` はどちらも vlan パケットに accept し、`(vlan[tci == 200]|qinq)` は tci=100 で reject する (predicate 失敗後に qinq を試さない)。同一 proto を 2 枝に書く `(ipv4[ttl == 1]|ipv4[ttl == 255])` は **ロード時に "duplicate symbol" で失敗** する (Go の bug、issue)。同サイズ制約は `codegen/alternation.go` に無く、`dsl-grammar.md:56` / `dsl-usage.md:257` もサイズ差を許している。
- 推奨: (a)。§13 に [E-Layer-Alt-First] を追加し、T-LayerAlt の uniform-size 制約は削除する (dsl-types.md 修正提案)。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Layer.lean` `evalAlt`, vectors `alt-first`, `alt-second`, `alt-none`, `alt-first-pred-fails` (Go のラベル衝突は `fix/kunai-spec-conformance` で修正済)

## D-005: `?` の skip 条件と Range-Step の停止条件
- 論点: [E-Quant-Optional] の case B は dispatch miss だけを skip としている。dispatch は一致するが bounds により L(1) が失敗する場合は skip か ✗ か。また、[E-Quant-Range-Step] は bounds の失敗を停止条件に含めているため、文字どおりに読むと `?` ≢ `{0,1}` になる。
- 候補: (1) 仕様書どおり非対称のまま (`?` は ✗、`{0,1}` / `*` は k=0 で ✓) / (2) Range-Step の停止条件から bounds を外し、すべての quantifier で「skip / 停止は dispatch miss のみ、bounds 失敗は ✗」に揃える
- 現行 Go 実装の挙動: **経路によって異なる。** `eth/vlan?` も `eth/vlan*` も、eth + vlan の 2 バイトのパケットを reject する (`codegen.go:1040-1062` は親の dispatch field だけを peek し、以降の bounded load の失敗は `dslReject`)。一方、bpf_loop 経路は反復途中の bounds 失敗を「そこで停止」と扱う: `eth/mpls{1,8}` に 2 個目のラベルが 2 バイトで切れたパケット → accept (k=1)。`{0,1}` は `ErrNotImplemented`。案 1 でも案 2 でも、Go のどちらかの経路とは食い違う。
- 推奨: (2)。dispatch が一致しているのにヘッダが壊れているパケットを accept するのは説明できず、Go の実測とも一致し、`?` ≡ `{0,1}` が定理になる。
- 状態: 承認済 (2026-10-01、案 2)
- 反映先: `Eval/Layer.lean` `iterate` (bounds は `throw`), `Laws.lean: opt_eq_range`, vectors `quant-opt-bounds-reject`, `quant-range01-bounds-skip`, `quant-star-bounds-skip`, `quant-range-truncated-mid-chain`, `dsl-types.md` §13.5

## D-006: 切り詰めパケットと where
- 論点: chain は通ったが、where の field がパケットの末尾を越える場合。
- 候補: (a) reject / (b) false
- 現行 Go 実装の挙動: reject (`ranged_predicate_test.go:20` "truncated TCP predicate field")。Phase 2 の範囲 (primary field のみ) では chain の bounds 検査が先に効くため到達不能。
- 推奨: (a)。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Where.lean` `loadField` (`throw .reject`)。vector は Phase 5 (aux field) で追加

## D-007: `any` / `all` の空 stack
- 論点: §13.8 の注記どおり、any → false、all → true とする。
- 現行 Go 実装の挙動: 同じ (`dsl-types.md:1136`, §6.5)。
- 推奨: 採用。空のスタックは「layer はあるが要素が 0」の場合を指す。layer 自体が無い (skip された optional) 場合は、D-003 と同じく `any` も `all` も false になる (vector `srv6-all-absent-layer`)。
- 状態: 承認済 (2026-10-01、一括) (実装は Phase 5)
- 反映先: `Eval/Where.lean` `evalWhere` `.any`/`.all`

## D-008: host により意味が変わる箇所
- 論点: `packetStartsAtL3` のとき、`eth` root は警告になるが reject にはならない。Lean ではこれをどう扱うか。
- 候補: (a) illTyped / (b) バイト列上で評価して結果に任せる
- 現行 Go 実装の挙動: 警告のみ。`Compile("eth/ipv4", {PacketStartsAtL3: true})` はエラーなし。
- 推奨: (b)。警告は意味論の外。cursor 0 から評価し、L3 パケットに `eth` を当てれば普通に reject される。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval.lean` (host は dispatch に関与しない), vectors `host-l3-ipv4-root`, `host-l3-eth-root`
- 追記 (2026-10-03): `vlanInMetadata` の host で必須の `vlan` layer (alternation の枝を含む) は illTyped。Go も `ErrNotImplemented` ではなく型エラーを返すようにした (`codegen.ErrVlanInMetadata`、vectors `host-tc-vlan-mandatory`, `host-tc-vlan-alt*`, `host-tc-qinq-vlan`)。追記 2 (2026-10-05): 規則を `qinq` にも広げた (`Host.tagInMetadata`)。kernel の `skb_vlan_untag` は 802.1Q と 802.1ad の外側 tag を同じように metadata に移すので、バイト列に無い理由は両者で同じ。Go も必須の `qinq` を `ErrVlanInMetadata` にした (vectors `host-tc-qinq-mandatory`, `host-tc-qinq-optional`)。
- 追記 3 (2026-10-07、ユーザー決定): kernel が metadata に移すのは外側の tag だけなので、規則を位置で絞った。対象は、root の `eth` の直後に tag (vlan / qinq、tag だけの alternation を含む) だけが続く位置にある tag である。トンネルの内側 (`eth/ipv4/udp/vxlan/eth/vlan/...`) の tag はパケットのバイト列にあるため、必須としても、bracket / where / capture で読んでもよい。`eth/qinq?/vlan` の vlan は間に tag しか無いため外側のままで (型エラー)。spec: `Check.outerTagPos` (chain の protocol 名だけを見る静的な規則)。レビューを受けて、`evalProtoLayer` にあった実行時の同じ判定は外した (`check` を通った filter では到達せず、利用者の vocab では optional な非 tag layer が不在のときに静的な規則と食い違い得るため)。root が `eth` でない chain (tc の `vlan/...`、L3 から始まる host) には規則を当てない。Go: `checkHostLayerSupport` の全規則 (型エラー、tag の predicate、where / capture での読み取り) を外側の tag に限った。vectors `host-tc-inner-vlan*`, `host-tc-qinq-opt-then-vlan`。
- 追記 4 (2026-10-07、ユーザー決定): bpf-ninja の tc host は、kernel が skb metadata に移した外側の tag を、filter に渡すバイト列へ戻す (MAC アドレスの直後に TPID と TCI の 4 バイト)。filter は回線上のフレームを見るので、tc でも vlan / qinq はほかの host と同じ意味になる (`eth/vlan[tci==100]/...` は普通の 802.1Q フレームに、`eth/qinq/vlan/...` は QinQ にマッチする)。metadata から戻すのは 1 枚だけで、kernel が外すのも 1 枚だけ (2 枚目はバイト列に残る)。spec: `HostKind.tc_entry` / `tc_exit` は `vlanInMetadata := false`。追記 1〜3 の規則は、tag を戻さない tc host (kunai library の `host/tc` の `EntryCapabilities`、spec の `tc_raw_entry`) と cgroup-skb / netfilter に残る。Go: `hook.Hook.OuterVlanTag` (tc は `struct sk_buff` の `vlan_proto` / `vlan_tci` を BTF で読む。6.1 までは `vlan_present` bit を見る) と `program.wireFrameCopy`、caps は `tc.WireEntryCapabilities` / `WireFexitCapabilities`。tag を戻すのは DSL の filter だけで (`codegen.Output.WireFrame`)、pcap 形式の filter は従来どおり kernel が持つバイト列に当てる。capture するバイト列は kernel が持つもののまま (tag 無し)。vectors `host-tc-*` (wire)、`host-tc-raw-*` (旧規則)、veth 上の `TestVlanWireFrameAtTC`。
- 追記 5 (2026-10-07、ユーザー決定): tag を戻すのはオプション (`--tc-vlan-reinsert`) を付けたときだけにした。既定は追記 4 以前と同じで、filter は kernel が持つバイト列に当たる (`eth/ipv4/tcp` が tag 付きのフレームにもマッチし、外側の tag を読む形は追記 1〜3 の規則で拒否)。spec: `tc_entry` / `tc_exit` は `vlanInMetadata := true` に戻し、オプション付きを `tc_wire_entry` / `tc_wire_exit` とした (vectors `host-tc-wire-*`)。Go: `program.TCVlanReinsert` が立っているとき、`hook.Hook.OuterVlanTag` を持つ host のコンパイルで `VlanInMetadata` を外す。capture するバイト列はどちらでも kernel が持つもの。
- 追記 6 (2026-10-10、ユーザー決定): Go が独自に持っていた「optional な外側 tag の bracket predicate と where / capture での読み取りは `ErrNotImplemented`」という規則を外し、Lean と同じくバイト列で評価する。1 枚だけ tag の付いたフレームでは optional な tag layer は不在 (predicate は評価されず、where の参照は false、D-003)、QinQ ではバイト列に残る C-tag が `vlan` として読める。残る規則は必須の外側 tag の型エラーだけ (Lean `checkProtoShape` と同じ)。vector `host-tc-outer-labelled-where` は ok。Go: `checkHostLayerSupport`、veth 上の `TestBpfVlanWireFrameAtTC` の既定のケース。

## D-009: 算術の幅 (定数同士)
- 論点: `mod 2^max(width(e₁), width(e₂))` の width が定数に由来するとき。
- 候補: (a) 64 / (b) 文脈 (兄弟 operand) の幅、無ければ 64
- 現行 Go 実装の挙動: 定数は兄弟 field の幅で fit-check される ("value 256 does not fit in bit<8> (in arithmetic context)")。定数同士は fold (`300 > 200` → true)。`-1 == 255` は `ErrNotImplemented` (int32 immediate)。
- 推奨: (b) を narrow (fit check) に用い、演算自体は D-015 により 64 bit とする。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Where.lean` `sideWidths`, `evalArith` `.const`, vectors `typ-literal-fit`, `typ-literal-fit-arith`, `where-const-fold`

## D-010: alternation の評価規則が §13 に無い
- 論点: §13 には `alt(L̄)` の E-rule が無い (T-LayerAlt のみ)。
- 推奨: [E-Layer-Alt-First] を追加 (D-004)。枝は field dispatch 必須 (NO_CHECK / self-validating 枝は illTyped)、quantifier 不可、root 不可 (いずれも Go の `validateAlternatives` と同じ)。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Layer.lean` `evalAlt`, vector `alt-root-illtyped`

## D-011: bracket `in` の規則が §13 に無い
- 論点: §13.7 は [E-Pred-Cmp] のみ。`in [v…]`, `in @set`, `range` の規則が無い。
- 現行 Go 実装の挙動: `in [80, 8000..8080]` は `ErrNotImplemented` (range) だった → PR #130 で実装 (host order に揃えて `lo ≤ v ≤ hi`、両端は resolver が field 幅で fit-check)。`in @set` は SetSlots が要る。
- 推奨: `in [v…]` = いずれかの v と `==`。range は `lo ≤ n ≤ hi`。`in @set` は D-036。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Layer.lean` `evalPred`, `Eval/Check.lean` (range の両端が field 幅に収まる、lo ≤ hi), vectors `pred-in-list`, `pred-in-range`, `pred-in-range-miss`, `typ-pred-in-range-wide`

## D-012: Phase 2 のプロトコル簡略化
- 論点: vocab を手で写す際に省いたもの。
- 内容: ipv6 拡張ヘッダ (next_header ∈ {0,44,60} で Go は `ipv6_ext_h` を walk し cursor が進む)、ipv4 options の kind 検査 (Go は EOL/NOP/RR/RA 以外を reject; Lean は IHL 分を読み飛ばすだけ)、tcp options の walk (Go は MSS/WS/SACK/TS の length 検査で reject しうる)、srv6/gre/gtp/geneve/qinq/esp/icmp。vector はこれらの経路を踏まないパケットだけを用いる (ipv4 options は NOP、tcp options は NOP)。
- 状態: 承認済 (2026-10-01、一括) (Phase 5 で解消)
- 反映先: `Vocab.lean`
- Geneve 直下の IP の識別は D-070 を参照。

## D-013: 同一 proto が複数ある chain での無ラベル参照
- 論点: `eth/ipv4/ipv4/tcp where ipv4.ttl` や `eth/mpls{1,8}/… where mpls.label` の解決。
- 現行 Go 実装の挙動: 静的重複は "protocol is ambiguous (2 instances); qualify with an @label"。量化 layer は D-003 の `ErrNotImplemented` だった → PR #126 で `lookupByQualifier` が上限 ≠ 1 の量化 layer を複数扱いにし、同じ ambiguous エラー (vector `where-repeated-unlabelled`)。
- 推奨: 静的に 2 個以上になりうる (重複、または上限 ≠ 1 の quantifier) なら illTyped。ラベルは `Λ ⊕ {ℓ ↦ inst}` どおり最後の束縛が勝つ。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Where.lean` `staticCount`, `resolveRef`, vectors `where-ambiguous`, `where-label-inner-outer`

## D-014: shift 量
- 論点: `<<` / `>>` の RHS が 64 以上のとき。
- 現行 Go 実装の挙動: BPF の masked shift (64 bit ALU なので `& 63`)。`ipv4.ttl << 65 == 0` → false (= `<< 1`)。
- 推奨: `b % 64`。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Where.lean` `binop`

## D-015: 算術の wrap 幅 (§13.9 と実装の食い違い)
- 論点: §13.9 は `+ − *` を `mod 2^max(width(e₁), width(e₂))` で wrap すると書く。
- 現行 Go 実装の挙動: **wrap しない。** 64 bit レジスタで計算し定数だけ narrow する。`eth/ipv4/tcp where ipv4.ttl + 1 > 200` は ttl=255 で **true** (§13.9 では (255+1) mod 256 = 0 で false)。`ipv4.ttl + 1 == 0` → false。
- 推奨: 実装に合わせて §13.9 を「Int<64> で計算、定数は文脈幅で fit-check」に改める。BPF の自然な挙動で、per-node wrap をコード生成する利点が無い。64 bit を超える field (ipv6 src/dst) を含む算術は D-035。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Where.lean` `binop` (64 bit), vectors `where-arith-no-wrap`, `where-arith-ops`

## D-016: 宣言ヘッダ長が固定部より短い
- 論点: ipv4 `ihl < 5`, tcp `data_offset < 5`。
- 現行 Go 実装の挙動: reject (`ihl=4` → reject、`tcp_boundary_test.go:75` n<5 reject)。
- 推奨: reject (Fail-Pred 系統)。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Layer.lean` `extract` (`if l < spec.fixedLen then throw .pred`), vectors `chain-ipv4-ihl4`, `chain-tcp-dataoffset4`

## D-017: self-validation (parser-block reject) の失敗種別
- 論点: `select(version) { 4: …; default: reject }` の ⊥ を dispatch miss と見るか predicate 失敗と見るか (`ipv4?` の skip 判定に影響)。
- 候補: (a) 常に Fail-Pred (§14.4 の記述) / (b) 常に dispatch miss (skip) / (c) 親 const が無く自己検証が唯一の dispatch のときだけ miss、親 const があるときは Fail-Pred
- 現行 Go 実装の挙動: `eth/ipv4/tcp` に version=5 → reject。`eth/ipv4?/tcp` は **verifier で load 失敗** ("math between map_value pointer and register with unbounded min value")、issue 4。`eth/mpls/ipv4?/tcp` はコンパイルできる。
- 推奨: (c)。`mpls/ipv4?` では version が「次は ipv4 か」を判定する唯一の材料なので miss (skip) が自然。`eth/ipv4?` では ethertype がすでに ipv4 を示しているので、version≠4 は破損であり D-005 と同じく ✗。
- 状態: 承認済 (2026-10-01、案 c)
- 反映先: `Eval/Layer.lean` `dispatch` (edge 無し + `requires` を dispatch 段階で検査), `extract` (`requires`), vectors `quant-selfvalidating-skip`, `quant-selfvalidating-present`, `quant-selfvalidating-short-v4` / `-short-v6` / `-empty`, `quant-selfvalidating-cascade`, `quant-selfvalidating-broken`, `typ-no-dispatch-after-skip` (Go は親定数の無い場合、parser の entry select が要求する field を probe する), `dsl-types.md` §13.5
- 自己検証を使う分岐は D-070 で別の親からの `NO_CHECK` に限定した。

## D-018: quantified layer のラベル再束縛
- 論点: `mpls@m{1,8}` は反復ごとに `m` を束縛し直す。
- 現行 Go 実装の挙動: `where m.label` は `ErrNotImplemented` だった → PR #126 で実装: 静的 unroll の各反復と bpf_loop callback が entry slot を上書きし、最後の instance が残る (vectors `where-label-repeated-last`, `-first-miss`)。
- 推奨: `Λ ⊕` どおり最後の束縛が勝つ (D-013)。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Layer.lean` `extract` (labels に cons), `Eval/Where.lean` `resolveRef`

## D-019: `and` / `or` の評価順
- 論点: §6.3 は short-circuit、§13.8 [E-W-And]/[E-W-Or] は両辺評価。差が出るのは第 2 項が reject (D-006) するとき。
- 現行 Go 実装の挙動: codegen は jump による short-circuit。Phase 2 の範囲では観測不能 (primary field は chain で bounds 済)。
- 推奨: 両辺を評価するが、第 1 項で結果が決まるなら第 2 項の動的 reject は無視する (short-circuit と同じ結果)。型エラーは隠さない。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Where.lean` `logic`

## D-020: capture の対象 layer が不在
- 論点: `eth/vlan?/ipv4 capture vlan` で vlan が無いとき。
- 候補: (a) その capture 句だけ省く / (b) reject (D-021 と揃える)
- 推奨: (a)。`capture vlan+8 capture ipv4+8` のように複数句を並べれば「vlan があれば vlan+8、無ければ ipv4+8」が書けるので、省く方が表現力がある。Go は `?` 以降の `capture <layer>` が `ErrNotImplemented` で、実装時に再確認する。
- 状態: 承認済 (2026-10-01、案 a)
- 反映先: `Eval/Where.lean` `evalCapture` `.toLayer`
- Go (PR #126): capture 長は compile 時の上限 (全 instance がある場合、`prefixHeaderSizeUpper`)。対象 layer が無いときは句を省けず上限分を capture する (verdict は一致、vectors `cap-absent-layer`, `cap-present-layer`)。
- 追記 (2026-10-05): alternation の member を対象にした capture (`(ipv4@a|ipv6) capture a`) も同じ規則: 別の member がマッチした packet では `a` は不在で句は省かれる。Go はここでも compile 時の上限 (その member のサイズ) を capture する。where の atom (#146 で matched-member slot を確かめるようにした) と違い capture 長は immediate なので、host 側に長さを渡す経路を変えない限り揃えられない (vectors `cap-alt-member-*`)。

## D-021: per-capture `where` の合成
- 論点: §13.6 は `gate(c, σ) = false` なら capture 句を省くだけ (verdict は変えない) と読める。`dsl-grammar.md:219` / `dsl-usage.md:217` は「filter 全体の where と AND 合成」。
- 候補: (a) gate (句を省く) / (b) AND (false なら reject)
- 現行 Go 実装の挙動: (b)。`eth/ipv4/tcp capture all where tcp.dport == 1` は dport=80 のパケットを reject。
- 推奨: (b)。grammar / usage と実装が一致しており、§13.6 の `eval-captures` を「すべての gate が true のときのみ accept」に直す。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Where.lean` `evalCapture` (`throw .reject`), vectors `cap-where-false-rejects`, `cap-where-true`, `syn-capture`

## D-022: `%` の 0 除算
- 論点: §13.9 は `%` の n₂ = 0 で 0 を返すとする。
- 現行 Go 実装の挙動: BPF の `MOD` 定義どおり **被除数を返す** (`tcp.dport % ipv4.ttl == 0` は ttl=0, dport=80 で false)。`/` の 0 除算は 0 (一致)。
- 推奨: BPF に合わせ `n₁` を返す。§13.9 を修正。
- 状態: 承認済 (2026-10-01)
- 反映先: `Eval/Where.lean` `binop` `.mod`, vector `where-mod-by-zero-dynamic`
- 追記（2026-12-14） `checkArith` は除数がリテラルのゼロなら `/` と `%` を型エラーにする。除数の評価結果が実行時にゼロになったときは、上記の計算規則を適用する。

## D-023: 証明できなかった等式 (Phase 4)
- `opt_eq_range` (`L?` ≡ `L{0,1}`): D-005 案 2 の採用後に **成立** (`Laws.lean: opt_eq_range`)。案 1 のままなら不成立だった。
- `alt_comm`: **不成立** (先勝ち)。`Laws.lean: alt_order_matters`。
- `and_comm_where` / `or_comm_where`: 両辺が Stop しない (reject / illTyped を投げない) という仮定付きで成立 (`Laws.lean`)。仮定なしでは D-019 の short-circuit により非対称。
- `bracket_eq_where` (`…/p[f op v]` ≡ `…/p where p.f op v`): **未証明**。両者は `cmpValue` / `narrowInt` を共有するので p が chain 内で一意・非量化・root 以外なら一致するはずだが、`extract` の Fail-Pred と `evalWhere` の false を `eval` の reject に結び付ける証明が長く、Phase 4 では見送った。vector `pred-cmp` / `where-cmp-ops` などで個別に一致を確認している。 (→ 下の追記 2026-10-03 で証明。条件はそちらが正)
- `prefix_independence` / `filterMinPrefix`: 未着手。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Laws.lean`
- 追記 (2026-10-03): `bracket_eq_where` を `Laws.lean` で証明した。主張は `evalChain` / `evalWhere` の水準で、文脈 `c` は共通: p は量化なし・他の predicate 無しで、bracket 無しの chain が `stF` で match し、p の名前が `stF` でその layer が抽出した instance を指す (chain 内で一意、label に隠されない) とき、`[f op v]` 付きの chain は where の atom `p.f op v` が `stF` で true なら同じ `stF` で match、false なら Fail-Pred。root 以外という条件は不要だった。atom が評価できない場合の報告だけが違う (bracket は自分の layer で chain を止めるので packet 末尾を越える field はその場の bounds 失敗、where は chain 全体の後)。対象は cmp predicate 1 つ。filter 全体の `eval` の等式 (2 つの filter で `c.layers` と `check` が違う) までは示していない: `staticProto` / `check` が preds に依らないことと、`staticCount = 1` から名前がその instance を指すことの補題が要る。証明のため `extract` を `extractInst` / `checkPreds` / `State.push` に分け、`resolveRest` は head と path を取らず `RefBody` (`Ref` が extends) を返す形にした。この変更で ill-typed の文言が 1 つ変わる: `unsupported: field path` は、head が label でも bracket の path (head 無し) でも protocol 名から始まる (vectors `typ-path-unsupported-deep`, `-label`, `-bracket`)。補題: `evalChain_append`, `evalChain_proto_inv`, `extract_cmp`, `litCmp_eq_evalPred`, `bracket_eq_where_at` (chain を分解した形)。
- 追記 2 (2026-10-03): filter 全体の `eval` の水準まで伸ばした (`Laws.lean: bracket_iff_where_eval`)。p は量化なし・他の predicate 無し、chain の中でその protocol の最初の layer で、p の名前を label に持つ layer が無く、名前が静的に protocol 自身に解決され (`staticProto`)、bracket の path が解決でき、両方の filter が `check` を通るとき、`…/p[f op v]/…` が accept する ⇔ `…/p/… where p.f op v` が accept する。関係付けるのは accept だけ: どちらも accept しない packet では、bracket が chain を自分の layer で止めるぶん報告 (reject / illTyped) が食い違いうる。「名前がその layer の instance を指す」は仮定ではなく導いた: chain の評価は自分の layer の protocol の instance と自分の layer の label しか状態に足さない (`evalChain_grows`)。2 つの filter の文脈を等しくするため、`Ctx.layers` を chain の shape (`Layer.shape`: bracket predicate を落としたもの) にし、`check` の predicate を見る部分は `F.layers` を受け取る形にした。仮定は全部静的で、具体的な filter では評価で閉じる (`tcp_dport_bracket_iff_where`: 任意の packet について)。残り: 片方の `check` 成功からもう片方を導くこと、reject ⇒ reject。
- 追記 3 (2026-10-03): 静的な側を証明した (`Eval/Check.lean: check_bracket_where`): bracket 形が `check` を通るなら where 形も通り、bracket の path は解決できる。これで `bracket_iff_where_eval` の仮定から「where 形の `check`」「bracket path の解決」「p がその protocol の最初の layer」が消えた (最後のものは `staticProto` が名前自身を返すことから従う: `Eval/Where.lean: staticProto_unique`)。「p の名前を label に持つ layer が無い」も仮定から外れた: `check` を通る filter の label は protocol 名ではない (`check_labels`)。残る仮定は p が量化なし・他の predicate 無し、名前が protocol 自身に解決される、bracket 形が `check` を通る、の 3 つ。証明のため `check` の loop を構造的再帰の `allOk` に書き直した (最初のエラーで止まる順序は同じ。vector は不変)。reject ⇒ reject は未着手: bracket が false のとき where 形は後続 layer の失敗に進むので、一般には成り立たない。
- 気づき: `labelProto` (静的) は alternation の member の label を見ないが、`evalAlt` は member の label を束縛し、`resolveRef` (動的) は `st.labels` を先に見る。label が protocol 名と同じだと (`eth/ipv4/(tcp@ipv4|udp) where ipv4.src == …`) 静的には ipv4、実行時には tcp の instance を読んでしまう。Go の resolver は label と protocol 名の衝突を型エラーにしているので、Lean の `check` にも同じ規則を入れて塞いだ。label の重複 (Go は `duplicate label`) も同様に型エラーにした (vectors `typ-label-collides`, `typ-label-collides-alt`, `typ-label-duplicate`)。member の label を where から参照する形 (`(tcp@x|udp) where x.dport …`) は当初 Lean では未知の名前として illTyped だった。追記 (2026-10-03): `labelProto` が alternation の member の label も見るようにした (Go の resolver は元から受け付ける)。意味は D-003 のまま: その member がマッチしなかった packet では label は束縛されず、atom は false。protocol 名で member を指す形 (`(vlan|qinq) where vlan.tci == 100`) も同じ。Go はここで食い違っていた: 同じサイズの alternation ではどの member がマッチしたかを見ずに同じ offset を読み (qinq の packet で `vlan.tci` が qinq の tci を読んで accept)、サイズの違う alternation は `ErrNotImplemented` だった。alternation がマッチした member の番号を stack slot に記録し、member を読む atom がそれを先に確かめる形に直し、サイズの違う alternation も通るようにした (vectors `where-alt-*`)。capture の対象が member の形は未対応のまま。同じ protocol の member が 2 つある alternation (`(ipv4@a|ipv4@b) where ipv4.ttl …`) を protocol 名で指すのは曖昧として illTyped (`staticCount` が member を数える。Go の resolver と同じ)。あわせて直した Go の不具合 2 件: alternation が 2 つ続く形 (`eth/(ipv4|ipv6)/(tcp|udp)`) は verifier に拒否されていた (2 つ目の group の member が、match した member の番号を初期化されない register から読んでいた。番号は slot から読むようにした。vectors `alt-two-groups*`)。`any` / `all` の body が stack の持ち主以外の不在 layer を読むと quantifier 全体が false になっていた (`all(x.f == 1 or vlan.tci == 5)`。不在はその atom だけを false にする。vectors `where-quant-other-*`)。上の定理は「p の名前を label に持つ layer が無い」を仮定に置いている。
- 追記（2026-12-14） `litCmp_int_eq_arith` は定理の中間表現と整数比較の評価が一致することを示す。`tcp_dport_bracket_iff_where` で Go パーサーが作る `arith` を使い、読み取り上限を任意にした。

## D-024: 上限 m に達したときの over-run
- 論点: `mpls{1,2}` に 3 段のスタック。§13.5 の Range-Step は「k = m で停止 ✓」とだけ定めるが、3 段目が残ったまま次の layer (無ければ accept) に進むのは「深さ 1〜2 のスタック」という読みに反する。
- 候補: (a) k = m で無条件に ✓ / (b) chain-end を宣言する proto では m 個目のヘッダが end 信号 (MPLS s=1) を持たなければ ✗
- 現行 Go 実装の挙動: 静的 unroll (`chainEndRequire`) は (b)、bpf_loop 経路 (`+`, `{n,m>4}`) は (a) (既知の gap、`bpfloop.go` のコメント)。
- 推奨: (b)。`{n,m}` と `+`/`*` (m = MAX_DEPTH) を同じ規則にし、「サポートする深さを超えたスタックは reject」と読む。bpf_loop 側は issue。
- 帰結: `{1,1}` ≡ `1` は chain-end を持たない proto に限って成立 (`Laws.lean: one_eq_range_layer` に仮定を追加)。mpls では `{1,1}` が「スタックはここで終わる」を含意するので `mpls` と異なる (Go も同じ)。`?` ≡ `{0,1}` は `?` にも同じ要求を課して維持。
- 状態: 承認済 (2026-10-07、(b))
- 反映先: `Eval/Layer.lean` `chainEnded` / `iterate` / `extractOpt`, `Laws.lean`, vectors `quant-overrun-bounded`, `quant-overrun-open` (goStatus mismatch), `quant-exact-bound`

## D-025: 可変長 layer の長さ
- 論点: §13.4 の `total_bytes(p, P, π)` は「primary + 抽出した aux の合計」だが、tcp は EOL で walk を止めても Go は data_offset×4 まで進む。
- 推奨: `len = max(宣言長, parser machine が消費した長さ)`。宣言長は ipv4 IHL / tcp data_offset / geneve opt_len (`vocab.HeaderLength` 由来)。srv6 は machine の消費量 (= 8 + 16×(last_entry+1)) と一致。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Layer.lean` `extract`, `gen/vocab2lean` `declaredLength`

## D-026: parser machine の反復上限
- 論点: §14 は `MAX_DEPTH` の役割を定義しない。Go は bpf_loop の max_iter (self-loop は inline 1 回 + MAX_DEPTH 回) として使い、上限到達で accept する。
- 推奨: 「同じか手前の状態への遷移」を 1 反復と数え、`MAX_DEPTH` 回で accept (状態はそのまま)。ipv6 (MAX_DEPTH=4) は 5 個目まで拡張ヘッダを読み、6 個目は読まずに accept → 後続の dispatch が miss。
- 現行 Go 実装の挙動: 同じ (vector `ipv6-ext-five-at-depth`, `ipv6-ext-six-exceeds-depth`)。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Machine.lean` `run`
- 追記 (2026-10-06): Go の TLV walk (`emitMultiStateSelfLoop`: ipv4 / tcp / geneve の option) は inline の初回反復が無く、bpf_loop を `MAX_DEPTH` 回しか回していなかった (dispatch が 1 回少ない)。`MAX_DEPTH + 1` 回に直した (vectors `ipv4-opt-depth-last-dispatch-*`)。

## D-027: 抽出されなかった option / aux の field
- 論点: `tcp.options.MSS.value == 1460` で MSS が無いとき。
- 候補: (a) atom は false (D-003 と同じ) / (b) filter を reject
- 現行 Go 実装の挙動: (b)。sentinel -1 を見て `dslReject` に飛ぶため `not (tcp.options.MSS.value == 1460)` も reject。
- 推奨: (a)。D-003 と同じ理由。`.exists` で明示的に問える。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Where.lean` `loadRef`, vectors `tcp-opt-mss-absent`, `tcp-opt-mss-absent-not` (goStatus mismatch), `gtp-opt-field-absent`

## D-028: TLV walk の非前進
- 論点: unknown option の length が 0 / 1 のとき、`advance(len)` が読んだバイトを越えない。
- 現行 Go 実装の挙動: reject (`parser_region.go` の `JLT len, off+1`)。
- 推奨: lookahead 駆動の advance は「読んだバイトの先」まで進まなければ ⊥。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Machine.lean` `doAdvance`, vectors `tcp-opt-unknown-len0`, `tcp-opt-unknown-len1`

## D-029: 壊れた option 領域
- 論点: `eth/ipv4/tcp` に壊れた option (kind 不明、長さ 0、領域末尾をまたぐ) を持つパケット。
- 当初の決定 (2026-10-01): 仕様では parser machine は常に走り、⊥ なら reject。Go は option を参照しない filter では walk を省く (demand-driven) ので accept し、意図的な逸脱として mismatch のまま維持していた。
- 改訂 (2026-10-05、ユーザー決定): Go の demand-driven な扱いをそのまま仕様にすると、`where tcp.dport == 80 or tcp.options.MSS.exists` が左辺 true でも reject になる (option を「書いたかどうか」で verdict が変わる) ので採らない。代わりに、宣言された option 領域 (`lenRule` のある layer: ipv4 の IHL、tcp の data_offset、geneve の opt_len) の中で walk が ⊥ になったら、その layer は option を 1 つも持たないものとし、chain は宣言長の先へ進む。option を読む atom は D-003 / D-027 の不在と同じく false (`not (…)` は true、`any` は false、`all` は true)。途中まで見えた option も含めて全部を捨てる。宣言長そのものが不正な場合と、領域が packet に収まらない場合は従来どおり reject。
- 性質: verdict は atom が読むものだけで決まり局所的。`or` / `and` の交換則などの law はそのまま。壊れた option を弾く手段として `<layer>.options.valid` (Bool) を足した (2026-10-06、`Where.optionsValid`、`Inst.optsValid`): 宣言された option 領域を持つ layer にだけ書け (それ以外は illTyped)、layer が無ければ false。Go はこの atom があると、その layer の option を参照していなくても walk を走らせ、結果を slot に残す (vectors `tcp-opts-valid*`, `ipv4-opts-valid-malformed`, `typ-opts-valid-no-region`)。
- 反映先: `Eval/Layer.lean` `extractBody`。Go: `parser_loop.go` `emitMultiStateSelfLoop` (callback の reject を `_malformed_` landing へ: R4 を walk 入口に戻し、option slot を不在に、bulk advance で宣言長だけ進む)、`skipsRegionFaultAt` (旧 `hasDeclaredOptionRegion`)。srv6 の segment walk は宣言長を持たないので対象外 (従来どおり reject)。F10 pin 257→283。vectors `tcp-opt-malformed-*`, `ipv4-opt-malformed*`。mismatch は 0 になった。Go と仕様で option 領域を何回 dispatch するかがずれていた件 (D-026 追記) もあわせて直した。
- 追記 (2026-10-06、ユーザー決定): 「宣言された領域」を protocol 名でなく P4 の構造と annotation だけで決めるようにした。**境界が宣言された領域** = parser の loop 状態が、header から設定した counter の `is_zero()` で終わる walk (ipv4 / tcp / geneve の option、srv6 の segment)。**自己終端の chain** (ipv6 / gtp の拡張ヘッダ) は終端が歩くまで分からないので、失敗は常に reject。領域の中の失敗の扱いは parser の `@kunai_option_region[on_fault=skip|fail]` で宣言し、既定は `skip` (layer はその walk の aux を持たず宣言長の先へ進む、`.valid` で読める)。`fail` は packet を reject する。srv6.p4 は `fail` を宣言する (segment が読めない SRH は SRH として成り立たない。RFC 8754 は segment を 1 個以上要求する)。`skip` は今の実装では領域が byte 単位で数えられている (loop から出る各経路が消費した byte 数だけ counter を減らす) walk にだけ書け、そうでない walk に既定の `skip` が当たると loader がエラーで `fail` の明示を求める。判定は Go の `vocab.ProtocolSpec.SkipsRegionFault` 1 箇所にまとめ、resolver (`.valid`)、codegen (malformed landing)、spec の語彙生成 (`ProtoSpec.regionLoop`) がそこを参照する。Lean では machine の実行中に loop 状態へ入った後の reject を `MFail.regionFault` として区別し、`extractBody` はそれだけを「aux 無し」にする (header 自体の失敗はこれまでどおり reject)。annotation の値は P4 の予約語 `reject` を避けて `fail` にした。`fail` の領域は、filter がその領域を読まなくても Go は walk を走らせる (省くと壊れた領域を見落として accept し、verdict が filter の書き方に依存してしまうため。そのぶん命令数と verifier の探索は増える。aux stack の walk は再 anchor の検査が同じ失敗を reject するので省いたまま)。領域として認識するのは「select が `counter.is_zero()` で終わり、他の枝がすべて loop に戻る」multi-state loop だけで、1 状態の counter loop は今は領域ではない (失敗は常に reject)。領域の無い parser への annotation と、annotation の重複は loader エラー。spec の宣言長 (`lenRule`) は byte 単位で数えられた領域の counter の設定式からだけ作る (Go が領域の先へ進む位置と同じ式)。byte 単位でない領域のうち、要素数の counter で固定長の要素を push する walk (srv6) は「要素数 × 要素長」を `lenRule` に持つ (追記 2 参照。Go の再 anchor と同じ式)。それ以外 (field 長の walk など) は `lenRule` が無く、layer は machine が消費した所までになる。Go もその場合は walk の終わった位置から次へ進む。vectors `srv6-segments-truncated-fails`, `typ-srv6-segments-valid`, `geneve-version-one`。後続: srv6 の segment が stack 容量 (8) を超える正当な SRH は、入る分だけ読み、切り詰めた印を残して先へ進む予定 (stack 一般の規則として)。
- 追記 2 (2026-10-07、ユーザー決定): 宣言された領域の中で stack が容量に達したら、P-Extract-Stack-Full (⊥) ではなく、その要素を積まずに読み飛ばし (cursor と counter は進む)、instance に「切り詰め」の印を付ける (`MState.truncated` → `Inst.truncated`)。`all` は切り詰められた stack に対して false (見ていない要素を確かめられない)、`any` と index 参照は残った要素だけを見る。領域の外 (自己終端の chain) では従来どおり ⊥。動機は 9 個以上の segment を持つ RFC 上正当な SRH (容量 8)。on_fault とは独立 (容量超過は壊れた領域ではない)。そのため spec は「宣言された領域の loop」(`ProtoSpec.regionLoop`、方針によらない) とその失敗を skip するか (`regionSkips`) を分けて持つ。Go: srv6 の次 header への再 anchor は last_entry を容量で reject せず (mask もせず) そのまま使い、scratch 範囲の検査で止める。`all` は header 由来の個数が容量を超えると false (`truncatedStackGuard`)。F8 pin 333→332。 レビュー後の追加: (1) srv6 のような要素数で数える領域にも spec の宣言長を持たせた (`lenRule` = count × 要素長、Go の再 anchor と同じ式)。これが無いと walk が MAX_DEPTH で止まった位置を次の header としてしまい、10 個以上の segment で Go と食い違った。(2) Go の定数畳み込みは本体が true の `any` / `all` を畳まない (不在 layer の D-003、切り詰めの D-029 は実行時に決まる)。(3) 領域の外の stack は、walk が push しうる数 (1 + MAX_DEPTH) をすべて保持できなければ loader エラー (push が満杯の stack に当たると reject のはずだが、生成コードは数えていないため、到達しないことで保証する)。gtp.p4 の `exts` を 9 にした (以前は 9 個目の拡張ヘッダで Go accept / spec reject が食い違っていた)。(4) 2026-12-14 更新。ホストの読み取り上限 `Host.filterBytes` に `codegen.ScratchBufSize` を指定して照合する。`eth/ipv6/srv6/tcp` では 26 セグメントなら 498 バイトで TCP ヘッダーが収まり、27 セグメントでは 514 バイト必要になる。512 バイトの上限では後者を拒否する。30 セグメントの `srv6-past-scratch-window` も照合対象に含める。 (5) loader の容量規則の例外は、領域の中で push され、かつ個数を header から読む stack (Go が切り詰めを判定できるもの、`AuxWalkSegmentTail`) に限る。gtp の容量を 9 にしたので `gtp.exts[8]` が書けるようになり、`any` / `all` の展開は 9 回になった。owner-bound stack (ipv4 RR の addrs、tcp SACK の blocks) は option 領域の最大長 (40 byte) の中では容量を超えない。vectors `srv6-over-capacity*`。 (1) の宣言長が当てはまるのは D-031 の追記 2 が条件を定める形の parser だけで、要素数で数えるすべての領域ではない。

- 追記 3 (2026-12-28): byte で数える領域がどこから始まるか。`lenRule` は primary header の末尾から測っていたが、これが正しいのは、parser が counter を設定してからそのまま loop に入る場合だけである。間に header や読み飛ばしがあるとき、領域は walk が loop に入った位置から始まり、そのときの counter の値だけ続く (`ProtoSpec.regionCounter`, `MState.regionEnd`)。宣言長が option の前の header を含む形式では、parser がその分を counter から引く。領域の終わりがパケットを越えるときは、loop に入る時点で reject する。layer の長さは、消費した長さとこの終わりの大きいほうとする。ipv4、tcp、geneve では間に何もないので、vector は変わらない。Go: `RegionByteCounter`、`emitRegionEnd`。bulk advance、walk の前の検査、malformed landing が同じ終わりを使う。
- Geneve 直下の IP の識別は D-070 を参照。

## D-030: option の「視認」と重複
- 論点: `parse_sack` / `parse_rr` は `extract` せず lookahead で長さ分 advance するため、§14 の α には SACK / RR の view が入らない。しかし `tcp.options.SACK.blocks[0]` は参照できる。
- 現行 Go 実装の挙動: kind byte が一致した位置を記録する (prelude)。同じ option が複数あれば最後が勝つ。
- 推奨: lookahead key が option の kind byte のどれかと一致した時点でその option の view を cursor に置く (`OptionDecl.kinds`)。重複は最後が勝つ。owner-bound stack (blocks, addrs) は owner の length byte から要素数を得る。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Machine.lean` `sightOptions`, `Eval/Where.lean` `stackEntries`, vectors `tcp-opt-sack-*`, `ipv4-rr-*`, `tcp-opt-mss-duplicate-last-wins`
- 追記 (2026-12-28): 複数の kind byte から進む option は、そのどれでも視認する。`OptionDecl` は kind を 1 つしか持てず、このような option は kind 無しになって視認されなかった。kind は dispatch の case が名指しするものに限り、default だけを通って state に進む kind はその option としない。`<proto>.options.NAME` は、state が extract するかどうかに関わらず、kind を持つ aux を指す。bundled の option は kind が 1 つずつなので vectors は変わらない。Go は `AuxLayout.Kinds`。kind を名指しする case は、その option の state に進むものに限る (`OptionDecl.state`、Go は `AuxLayout.State`)。parser の別の loop に同じ kind があっても、その option とはしない。

## D-031: stack の要素数と範囲外 index
- 論点: `ipv6.exts[1]` で 1 個しか抽出していないとき、`any`/`all` の反復範囲。
- 候補: (a) 抽出した要素数 (`count(stack(σ))`) / (b) capacity
- 現行 Go 実装の挙動: count source が無い stack (ipv6.exts, gtp.exts) は capacity 8 を unroll し、静的 index は count を見ずにバイトを読む。`srv6.segments[2] != …` は範囲外で true。
- 推奨: (a)。範囲外 index は不在 → atom false (D-027)。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Where.lean` `stackEntries` / `refView`, `Eval/Layer.lean` `evalPred` (bracket も同じ規則), vectors `ipv6-exts-index-absent`, `ipv6-exts-all`, `srv6-segments-index-absent`, `ipv6-exts-bracket-index-absent`, `gtp-exts-bracket-absent` (Go は #120/#121/conformance-4 で一致)
- 追記 (2026-10-10): count field を持つ stack (srv6.segments) の動的 index (`segments[srv6.segments_left]`) と bracket の静的 index (`srv6[segments[1].addr != …]`) は Go が count を見ておらず、count 以上の index で後続 byte (tcp header) を読んで比較していた。where 側は `emitDynamicIndexRead` が count byte (`last_entry + 1`) で、bracket 側は `genPredicate` が同じ byte で guard するよう修正。vectors `srv6-segments-dynamic-at-count`, `srv6-segments-dynamic-last`, `srv6-segments-bracket-index-absent`, `srv6-segments-bracket-index`。
- 追記 2 (2026-12-28): push される stack の要素数をどこから取るか。原則は walk が実際に push した個数で、layer は walk が終わった位置で終わる (byte 数で数える領域では領域の終端、D-029)。要素数と layer の終端を primary header の field から取るのは、その field の値と同じ個数を push するだけの parser、つまり srv6 の形に限る。次をすべて満たすことが条件になる。
  - 状態は entry、loop、push する状態の 3 つだけ。どの header にも tail と write-back がない。
  - entry は primary header を抽出し、`pc.set((bit<N>)(hdr.<F> + K))` で counter を設定する以外のことをせず、loop へ進むか reject する。entry から直接 accept へ進む経路があれば、この形には当たらない。
  - loop は `pc.is_zero()` だけで分岐する。true は accept、false は push する状態へ進む。
  - push する状態は要素を 1 個 push し、counter をリテラル 1 だけ減らし、無条件で loop へ戻る。
  - `MAX_DEPTH` は stack の capacity 以上。capacity を超える個数は切り詰められた stack (D-029) として扱われ、それ以下の個数が途中で切れることはない。

  このとき要素数は `hdr.<F> + K` で、layer は primary header の後ろにその個数分の要素を置いた位置で終わる。個数が capacity を超え、walk が `MAX_DEPTH` で先に止まった場合も同じで、2 つの数え方に差が出るのはその場合だけである。この形で、`@kunai_stack_count` の field か加算値がこれと異なれば、エラーにする。ほかの parser が push する stack では、この注釈は効かない。そうした parser では、loop を通らない経路、loop を途中で終える arm、header より長い要素のどれかがあると、field から読んだ個数や終端は誤りになる。

## D-032: bracket predicate と write-back
- 論点: `ipv6[next_header == 6]/tcp` で拡張ヘッダがあるとき、predicate は write-back 前後どちらの値を見るか。
- 現行 Go 実装の挙動: 最初の extract 直後に評価するため元の値 (0)。`where ipv6.next_header` は write-back 後の値。
- 推奨: §13.4 [E-Layer-Proto-1] の `∀ ρ ∈ π̄. ⟨ρ, σ'⟩` どおり aux-extract 後 (write-back 後) の値。bracket と where が同じ値を見る。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Layer.lean` `extract` (predicates は `inst` の patches 込みで評価), vector `ipv6-next-header-writeback-bracket` (goStatus mismatch)
- 追記 (2026-10-11): Go は write-back を packet への store で実装していたため、filter を live packet の上で動かす native XDP では拡張ヘッダ付き IPv6 frame の next_header を内側 protocol で上書きしたまま XDP_PASS していた (tracing host は scratch copy に書くので無害)。store は entry が range の ipv6 では verifier でも失敗していた。Lean の patches と同じ overlay として、値を layer instance ごとの stack slot に持ち、後続 layer の dispatch、where、bracket がその slot を読む形に変更。capture は `evalCapture` と同じく wire の byte を返す。
- 追記 (2026-12-20): 実行時の index が write-back される byte を指す形 (`ipv6.exts[ipv6.next_header]`) で、Go は index を wire から読んでいた (`emitDynamicIndexRead`)。Hop-by-Hop 付きのフレームでは仕様の index が 6、Go の index が 0 になり、存在しない entry 6 の代わりに entry 0 を読んで match していた。index もこの byte のほかの読み方と同じく layer の slot から読むようにした。vectors `ipv6-exts-index-writeback*`。

## D-033: 読めない lookahead key
- 論点: counter が 0 でちょうどパケット末尾にいるとき、`select(pc.is_zero(), lookahead<8>)` の lookahead は読めない。`(true, _)` で accept すべきか ⊥ か。
- 現行 Go 実装の挙動: accept (`eth/vlan?/ipv4` に eth + ipv4 ちょうど 34 バイト)。
- 推奨: 読めない key は wildcard にだけ一致する (遅延評価と同じ結果)。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Machine.lean` `evalKey` / `valMatches`, generated vectors `*/trunc34`

## D-034: skip された chain の後の dispatch 親
- 論点: `eth/mpls*/ipv4` で mpls が 0 個のとき、ipv4 の `parent_dispatch` は eth (実行時の直前 layer) か mpls (静的な直前 layer) か。
- 現行 Go 実装の挙動: 静的 (mpls)。mpls→ipv4 は const 無しで self-validating 扱いになり、さらに option を参照しない filter は parser machine を走らせない (D-029) ため version も見ない。結果 **ethertype 0x0806 (ARP) のフレームを `eth/mpls*/ipv4/tcp` が accept する**。`eth/vlan*/ipv4/tcp` は vlan→ipv4 に ethertype const があるので正しく reject。
- 推奨: 実行時の直前 layer (σ の最後の instance)。§13.4 の `parent_dispatch(p, σ, P)` は σ に依存する関数として書かれており、Lean もそう実装している。Go は issue。
- 状態: 承認済 (2026-10-01、一括)
- 反映先: `Eval/Layer.lean` `dispatch`, generated vectors `quant-mpls-star-zero/flip12`, `/flip13` (`fix/kunai-spec-conformance-2` で Go も一致)。Go 側の grandparent dispatch は「optional layer が 1 つ、その親が optional でなく、次の layer が量化なし」の形。optional が連続する形は静的な親に対する dispatch をそのまま使い、それが実行時のどの親でも同じ読み (同じ定数、親末尾からの同じ位置) になる場合だけ受け付ける (`eth/qinq?/vlan?/ipv4`: ethertype は eth/qinq/vlan いずれも末尾 2 byte)。そうでない形 (`eth/vlan?/mpls?/ipv4`: ipv4 は mpls の下では self-validating、vlan の下では ethertype) は `ErrNotImplemented` (vectors `absent-consecutive-*`)。
- D-070 では MPLS を含むすべての親に対して宣言を要求する。

## D-035: 64 bit を超える算術
- 論点: §13.9 は Int<64> で計算すると書き (D-015)、Int<128> (ipv6 src/dst) を含む算術は Lean では illTyped にしていた。Go は `+` `-` を 128 bit (64 bit 2 つ、桁上がり・借り付き) で計算し、比較も 128 bit で行う。`*` は dsl-types §9.1 で廃止 (bit slice で代替)、`/` `%` bitwise shift は codegen 無し (`ErrNotImplemented`)。
- 推奨: Go の実装範囲を仕様にする。operand の幅が 64 を超えるとき、`+` `-` は `mod 2^w` (w = max 幅、実質 128)、それ以外の演算子は illTyped。比較は幅に関係なく値の比較。定数は文脈幅 (128) で fit-check。Go 側は `*` 等を resolver で型エラーにする (ErrNotImplemented ではなく)。
- 状態: 承認済 (2026-10-02)
- 反映先: `Eval/Where.lean` `wideArithWidth` / `binop (w := …)`, `Eval/Check.lean` `checkArith`, vectors `arith-128-*`, `typ-arith-128-mul`, `typ-arith-128-band`; Go `resolve/typing.go` `checkArithExpr`
- 追記 (2026-10-03): 幅の混在 (`ipv6.src + tcp.dport`, `ipv6.src == tcp.dport * 2`) を Go も実装した。64 bit 以下の部分式は 64 bit pipeline で計算して zero-extend する。その部分式の中のリテラルは部分式の幅で fit-check する (`ipv6.src == tcp.dport * 70000` は型エラー)。あわせて D-009 (リテラルは隣の operand の幅を取る) を Go の 64 bit 経路にも揃えた: resolver は binop ごとに隣の幅で fit-check し (`ipv4.ttl + 300 == tcp.dport` は型エラー)、codegen は負のリテラルを隣の幅の 2 の補数で読む (`tcp.dport + -1` は 0xffff を足す)。Go に残る未実装: 65〜127 bit の slice (128 bit 式が `±` の右側に来る形は #143、両側に来る形 (`(a + b) - (c + d)`) は 2026-10-06 に実装した: 左の結果を予約 slot の上に退避して右を計算する。この形だけが slot を余分に使うので、他の式の入れ子上限は変わらない。vectors `arith-128-wide-right*`, `arith-128-wide-both*`) (vectors `arith-128-mixed-width-*`, `arith-128-const-binop`, `typ-arith-128-narrow-fit*`, `typ-literal-fit-arith-sibling`, `where-negative-literal-sibling`)。

## D-036: `in @set` の意味
- 論点: `field in @name` は filter 内では key の抽出だけで、membership の lookup は host が filter の後に行い verdict に AND する (`internal/program` の `emitPktSetLookups`)。Lean は Phase 2 で illTyped にしていた。
- 現行 Go 実装の挙動: SetSlots を持たない host は `ErrNotImplemented`、宣言の無い set は型エラー、key 幅と field 幅は一致必須、量化 layer と alternation member では reject (key が書かれない経路があるため)。
- 推奨: Host に宣言済 set (名前、key 幅、要素) を持たせ、`in @name` は「宣言されていれば field の値が要素に含まれるか、未宣言なら illTyped」。key 幅は filter が field のために読む load 窓 (bit 範囲を覆う最小の 1/2/4/8 byte、Int<128> は 16; 4 bit の `ihl` は bit<8>、bit 4 から始まる 8 bit の `traffic_class` は bit<16>) と一致、量化 layer と alternation member は不可、同じ set は filter 内で 1 回 (host は set ごとに key を 1 つ持ち 1 回 lookup する; Go codegen は同じ key slot への 2 度目の書き込みを拒否し、複合 key の別 field は別 slot なので書ける)、参照された key を chain 順に各 key の幅 (最大 8) で align して並べたとき host の key buffer 16 byte 以内 (いずれも illTyped、Go では resolver / codegen の通常エラー)。set の宣言自体 (重複、要素の範囲) は host 側の問題で、仕様は見ない。scalar set のみを対象とし、複合 key (複数 field、未書込 field は host が zero-fill) は仕様外。end-to-end の verdict (filter ∧ lookup) を仕様にする。Go runner は set を持つ vector のうち accept を kernel で照合し (filter 単体でも accept になる)、reject は lookup 由来かもしれないので compile-only。追記 (2026-10-11): runner は filter が key 領域に書いた key を読み戻し、vector の members で lookup して filter の verdict と AND する。reject の vector も kernel で照合する (vectors `pred-inset-ipv6*`, `pred-inset-two-sets*`, `pred-inset-unused-set`, `pred-inset-window-miss`)。
- 状態: 承認済 (2026-10-02)
- 反映先: `Host.lean` `SetDecl` / `Host.sets`, `Eval/Layer.lean` `evalPred`, `Eval/Check.lean` `checkPred` / `checkProtoLayer`, vectors `pred-inset-*`, `typ-pred-inset-*`, `syn-pred-inset`; Go `dsltest` `specSetSlots`; Go `emitInSetPredicate` は可変長 entry への定数 index (`ipv6[exts[1].next_header in @nh]`) を walk 経由で読む (2026-10-11、vectors `pred-inset-exts-*`, `typ-pred-inset-exts-width`)
- 追記 (2026-10-16、ユーザー決定): key 幅の規則を 3 点で確定した。(1) Int<128> の field 全体を指す `[0:128]` は field と同じで、key は 16 byte。65〜127 bit の slice は宣言できる key の型が無いので illTyped (Go は resolver の型エラー)。以前の `keyBytes` は `[0:128]` を bit<64> として扱っていた。(2) byte 境界に揃っていて幅が 1/2/4/8 byte でない field (24 bit の `vxlan.vni` / `geneve.vni`、48 bit の `eth.src` / `eth.dst`) も、それを覆う最小の load 窓 (4 / 8 byte) が key で、値は field の数をゼロ拡張したもの。以前の `keyBytes` は bit<24> / bit<48> を要求していたが、`set create` に該当する型は無かった。`set add` は u64 field に `aa:bb:cc:dd:ee:ff` も受け付ける。Go は 3〜7 byte の aux field (ipv6 ext の `_opts` だけ) と、header の固定長を越える窓を `ErrNotImplemented` にする。(3) byte 境界で始まらない field の slice (`ipv6[traffic_class[0:4]]`, `ipv4[ihl[2:4]]`) は仕様では well-typed のまま、Go は `ErrNotImplemented` (`==` と同じ)。
- 反映先 (追記分): `Eval/Check.lean` `keyBytes` / `checkPred`、vectors `pred-inset-vxlan-vni*`, `pred-inset-geneve-vni`, `pred-inset-mac-*`, `typ-pred-inset-vni-width`, `typ-pred-inset-mac-width`, `pred-inset-ipv6-full-slice*`, `typ-pred-inset-slice-96`, `typ-pred-inset-slice-72-unaligned`, `pred-inset-subbyte-field-slice`, `pred-inset-ihl-slice`; Go `resolve/predicate.go`, `codegen/predicate.go` `emitInSetPredicate` / `field128RawOffset`, `internal/setmap/ops.go` `parseKeyValue`; `dsl-types.md` §13.7、`dsl-usage.md` の集合の節 (#239, #241)
- 追記 (2026-10-16、ユーザー決定): 上の (3) を Go に実装した。byte 境界で始まらない primary field の slice は、field の bit 位置を足した header 上の bit 範囲 `[bitOff+lo, bitOff+hi)` を覆う最小の窓で読み、shift と mask で取り出す (`codegen` `sliceBits`)。窓は field の byte floor から取り、byte 境界に揃った field と違って field の末尾へ寄せない。key 幅は `keyBytes` と一致し、`traffic_class[0:4]` は 1 byte、DSCP の `traffic_class[0:6]` は 2 byte。bracket の比較と `in [..]` と `in @set`、where の比較と算術で使える。byte 境界で始まらない aux field (geneve OVN option の `rsv` / `ingress_port`) は slice しない読み出しも未実装のまま。
- 反映先 (追記分): vectors `pred-inset-subbyte-field-slice` / `pred-inset-ihl-slice` を ok に変更し、`pred-ipv6-dscp*`, `where-ipv6-dscp*`, `where-ipv6-ecn`, `where-ipv6-flow-label-slice`, `pred-inset-dscp`, `typ-pred-inset-dscp-width` を追加、`Packets.lean` `ipv6` に `tc` / `flowLabel`; Go `codegen.go` `fieldIntraByteBit` / `sliceBits` と slice の helper、`capture.go` の snaplen 推定; `dsl-types.md` §3.4 と §8.8、`dsl-usage.md`
- 追記 (2026-10-17、ユーザー決定): byte 境界で始まらない aux field と、1 byte に満たない aux field を Go に実装した。geneve OVN option の `rsv` (option の bit 32、1 bit) と `ingress_port` (bit 33〜48) が該当する。primary field と同じく、field の byte floor から bit 範囲を覆う最小の窓で読み、shift と mask で取り出す。slice もこの byte floor から数える。定数 offset、parser が記録した option の位置、実行時の index の 3 つの読み方で同じ窓を使う (`codegen` `auxFieldWindow`)。窓は entry の中に収まる必要があり、越える形は `ErrNotImplemented` とする。walk が確かめたのは entry の byte までで、その先はパケットの外かもしれないからである。同梱の vocab にこれに当たる field は無い。network literal と比べる経路と 128 bit の経路は、今までどおり byte 境界を要求する。仕様の `loadRefOn` は最初から bit 単位で読むので、Lean の変更は vector の追加だけである。
- 反映先 (追記分): vectors `geneve-opt-ovn-ingress*`, `geneve-opt-ovn-rsv*`, `bracket-geneve-ovn-*` を追加; Go `codegen.go` `auxFieldWindow` / `bareSubByteField`、`where.go` `dynamicOffsetAuxEntryOff`、`capture.go` の snaplen 推定; `geneve.p4` の注釈、`dsl-types.md` §8.8、`dsl-usage.md`
- 追記 (2026-12-19): byte 境界に揃った 3 / 5 / 6 / 7 byte の field を、Go が整数として読むようにした。この幅の LDX は無く、覆う 4 / 8 byte の窓は header や entry の末尾にある field ではパケットの外に出る。そこで field の byte だけを読む。field の範囲を 1 回だけ境界検査し、先頭側と末尾側の 2 回の load を合成する (2+1、4+1、4+2。7 byte は 4 byte 目を共有する 4+4)。primary field、gate された aux、stack の entry (静的 index、実行時の index、可変長 entry の後ろ)、walk が見つける option のどれでも同じ読み方をする (`codegen` `emitScalarFieldLoad` / `fieldLoadChunks` / `emitFieldValue`)。これで bracket の比較と `in [...]`、`where` の比較と算術が書ける。slice の付かない 48 bit の field は、bracket の比較と `in [...]` では今までどおり MAC アドレスとして比べる (`emitMACPredicate` / `emitInAddrList`)。この幅で 2 回の load を使うのは、`where` の比較と算術、`any` / `all`、実行時の index、`in @set` である。`in @set` では、2026-10-16 の追記 (2) で `ErrNotImplemented` としていた 3〜7 byte の aux field と、窓が header の固定長を越える primary field を、field の byte で読んで 4 / 8 byte の key にゼロ拡張する。窓が header に収まる primary field (`vxlan.vni`, `eth.dst`) は今までどおり 1 回の load で読む。byte 境界に揃わない field の窓が entry を越える形 (D-044 の `erspan.v2.index`) は変えていない。仕様の `loadRefOn` と `keyBytes` は変わらず、Lean の変更は vector の追加だけである。同梱の vocab に 5 byte と 7 byte の field は無いので、この 2 つの幅は Go のテスト用 vocab で確かめる (`dsltest` `TestMultiChunk*`)。
- 反映先 (追記分): vectors `pfcp-node-seq`, `pfcp-sess-seq`, `arp-where-tha-int`, `nsh-where-spi` を ok に変更し、`vxlan-pred-vni*`, `vxlan-where-vni-*`, `geneve-pred-vni*`, `nsh-pred-spi*`, `nsh-where-spi-le`, `pfcp-pred-*-seq*`, `pfcp-where-seq-or-*`, `pfcp-where-not-node-seq*`, `pfcp-where-sess-seq-ne-absent`, `rarp-where-tha-int*`, `eth-where-src-*`, `eth-where-dst-negative*`, `ipv6-where-src-plus-mac*`, `pred-inset-ipv6-exts-opts*`, `ipv6-exts-walked-opts*` を追加; Go `codegen.go` `emitScalarFieldLoad` / `fieldLoadChunks` / `emitFieldValue` / `emitFieldEnd`、`predicate.go` `emitIntPredicate` / `emitInPredicate` / `inSetKey`、`where.go` `emitDynamicAuxEnd`; `dsl-types.md` §3.2 / §8.8 / §9
- 追記 (2026-12-20): byte 境界に揃った 3 / 5 / 6 / 7 byte の slice も、覆う 4 / 8 byte の窓が field に収まらないとき (`vxlan.vni[0:24]`, `ipv6.exts[i]._opts[0:48]`) は、slice の byte だけを同じ 2 回の load で読む (`applySliceToOffset`)。それまでは窓が field を越え、`_opts[0:48]` は 8 byte の entry の 2 byte 先まで読んでいた。entry で終わるフレームを仕様は accept し Go は reject し、walk した entry では PTR_TO_PACKET の verifier が load を拒んだ。field に収まる窓 (`ipv6.dst[80:128]`) と byte 境界に揃わない slice (`eth.src[4:36]`) の読み方は変えていない。`in @set` の slice は slice の byte で読み、4 / 8 byte の key にゼロ拡張する。
- 反映先 (2026-12-20 の追記分): vectors `ipv6-exts-opts-slice*`, `ipv6-exts-walked-opts-slice*`, `ipv6-exts-bracket-walked-opts-slice*`, `pred-inset-ipv6-exts-opts-slice`, `vxlan-pred-vni-slice*`; Go `codegen.go` `applySliceToOffset` / `alignedFieldBytes`、`predicate.go` `inSetKey.sizeKey`、`dsltest` `TestMultiChunk*`

## D-037: 繰り返す layer の self edge
- 論点: `{n,m}` (m > 1), `*`, `+` の 2 個目以降の instance は自分自身の protocol を親に dispatch する。`check` は `possibleParents` に自分を含めないので self edge を見ておらず、`srv6{0,2}` は静的に通って実行時に 2 個目が D-017 の probe (routing_type == 4) に落ちる (tcp の sport の下位 byte が 4 だと 2 個目の srv6 とみなして reject)。`gre{0,2}` は gre が 1 個 match した後で初めて illTyped になり、「illTyped は packet に依らない」に反する。
- 現行 Go 実装の挙動: codegen が `chained X has no self-dispatch const` の `ErrNotImplemented`。
- 推奨: 2 個目の header を抽出しうる layer (`*`, `+`, `{n,}`, m > 1 の `{n,m}`; 量化子の形で決め、`MAX_DEPTH` の値には依らない) には宣言された self edge を要求し、無ければ illTyped。self-validation の probe は chain の連結には使わない。Go は resolver (`checkChainShape`) で同じ型エラーにする。`?` / `{0,1}` は self edge 不要。
- 付記: `*` / `+` の反復上限は `<PROTO>_MAX_DEPTH`。ipv6 ではこの定数が拡張ヘッダ walk の上限 (4) と兼用で、入れ子の深さの意味ではない。可変長 layer の繰り返しを実装するときに分ける。
- 追記 (2026-10-11): 可変長 layer の `*` / `+` / `{n,}` と `{n,m>4}` を Go に実装した。方式は instance ごとの parser machine の展開 (`genStaticMachineChain`) で、open bound は Lean の `evalProtoLayer` と同じく `<PROTO>_MAX_DEPTH` 個の instance (ipv4 は既定の 8、ipv6 は 4) に置き換える。MAX_DEPTH は walk の深さと chain の深さを兼ねる単一の定数のままにする (分けるには新しい vocab 定数と spec の変更が要るので、別の protocol で値を分けたくなったときに新しい決定として扱う)。実装上限は 8 instance で、それを超える明示の `{n,m}` や MAX_DEPTH は ErrNotImplemented (Lean は `chainCap` 32 まで well-typed なので、`ipv4{1,9}` のような vector を足すときは `goStatus := .notImplemented` が要る)。`{n,}` の n が MAX_DEPTH を超える形は Lean の `iterate` が fuel 切れで illTyped にするのに合わせ、Go も resolver の型エラーにした (vector `typ-quant-open-min-above-depth`)。
- 状態: 承認済 (2026-10-03)
- 反映先: `Eval/Check.lean` `checkProtoShape`, vectors `typ-repeat-no-self-edge`, `typ-repeat-no-self-edge-star`, `quant-machine-plus-*`, `quant-machine-open-*`, `quant-machine-star-*`, `quant-machine-ipv6-*`, `cap-headers-machine-plus`, `bracket-opts-valid-plus`; Go `resolve/resolve.go` `checkChainShape`, `codegen/chain.go` `machineChainBounds`

## D-038: 64 bit を超える整数リテラル
- 論点: §11.2 / dsl-types §4.1 は整数リテラルの値域を [−2⁶³, 2⁶⁴) としていたが、Lean の `Arith.const` は任意の `Int` を持ち、`Int<128>` 文脈では 2⁶⁴ 以上の定数を受け付けていた。Go の lexer は 64 bit を超えるリテラルを読めない。一方で `ipv6.src + 2^64` のように 128 bit の定数を足したい場面はある。
- 決定 (ユーザー決定、2026-10-07): 素の整数リテラルは [−2⁶³, 2⁶⁴) のまま (`Int<128>` 文脈でも、超えれば illTyped)。2⁶⁴ 以上は型付きリテラル `int<128>(n)` (10 進、[0, 2¹²⁸)) で書く。`int<128>(n)` は文脈から幅を取らず常に `Int<128>` で、小さい値も書ける。それを含む算術は 128 bit で計算する (D-035、`+` `-` のみ)。where 式の中だけで、bracket predicate の値には書けない。
- 反映先: `Syntax.lean` `Arith.wide`, `Eval/Core.lean` `narrowInt` (64 bit の範囲) / `wideLit`, `Eval/Where.lean` `arithWidth` / `evalArith`, `Eval/Check.lean` `checkArith`, `Print.lean`, `Json.lean`, vectors `arith-128-wide-lit*`, `tcp-opt-mss-wide`, `typ-arith-128-wide-mul`, `typ-arith-128-plain-too-wide`; Go lexer `TokWide`, `ast/ir.ArithExpr.Wide` / `ConstHi`, resolver と codegen は `int<128>(n)` を Int<128> の operand として扱う

## D-039: `capture headers` の長さ
- 論点: §13.6 は `capture headers` を chain 終了時の cursor (`π_now`) までとしていた。Go の `captureLength` は chain の形から compile 時に決まる定数 (各 layer の固定ヘッダ長、quantifier は上限の個数、alternation は最大の member) を `MaxCapLen` とし、host が `min(pkt_len, MaxCapLen)` を capture する。`eth/ipv6/tcp capture headers` に 8 byte の Hop-by-Hop が付いたフレームでは、仕様は 82 byte、Go は 74 byte で、IPv4 option や TCP option でも同じ差が出る (#180 の review で判明)。
- 候補: (a) Go を cursor に揃える (filter が chain 終了時の cursor を slot に保存して accept 時に返し、xdp native / tracing / gated の 3 host が caplen を clamp する。ringbuf の reserve は定数が要るので、可変長 layer を含む chain では host 既定の 1500 まで広がる) / (b) 仕様を Go の静的な上限に揃える。
- 決定 (ユーザー決定、2026-10-11): (b)。長さは ringbuf reserve の定数として host に渡るものであり (D-020 追記と同じ経路の制約)、dsl-usage / dsl-grammar は元から固定ヘッダ合計の意味で書かれている。option や拡張ヘッダまで欲しければ `headers+N` か `capture all` を使う。`capture <layer>` は D-020 のまま (仕様は instance の範囲、Go は静的な上限)。
- 反映先: `Eval/Where.lean` `maxInstances` / `headersBound` / `evalCapture`、vectors `cap-headers-ipv4-options`, `cap-headers-tcp-options`, `cap-headers-quant-opt`, `cap-headers-quant-range`, `cap-headers-quant-plus`, `cap-headers-quant-open`, `cap-headers-quant-plus-clamped`, `cap-headers-alt-ipv6`, `cap-headers-alt-ipv4`, `cap-headers-plus-ipv4-options`, `cap-headers-ipv6-ext`, `cap-headers-plus-ipv6-ext`, `cap-headers-srv6`, `cap-headers-vxlan`; Go runner (`pkg/kunai/dsltest/spec_capture_test.go`) は `headers` / `absolute` 句だけの vector で `min(MaxCapLen, |P|)` と Lean の終端の最大を比べる; `dsl-types.md` §13.6、`dsl-usage.md` の capture 節、`spec/lean/README.md`

## D-040: PFCP の vocab
- 論点: PFCP (3GPP TS 29.244 §7.2.2、UDP 8805) を header だけ追加する。S flag で header の後半 (node 形式 / session 形式) の形が変わる。IE は解析するか。
- 決定: 固定 4 byte (`version`, `spare`, `fo`, `mp`, `s`, `msg_type`, `length`) を primary とし、後半を s で gate された 2 つの aux にする: s = 0 は `node` (`seq` 24 bit + spare)、s = 1 は `sess` (`seid` 64 bit、`seq` 24 bit、`priority` 4 bit + spare)。2 つの aux は互いに排他で、不在の aux への比較は D-003 / D-027 どおり false。s が後半の形を決めるので、後半が packet に収まらなければ reject (node 形式なら足りる長さでも s = 1 なら reject)。dispatch は `udp.dport == 8805` だけ (応答の宛先 port は要求元の source port で、TS 29.244 は 8805 に固定しないため。GTP-U と同じ扱い)。
- 省いたもの: IE (TLV 列) の walk。pfcp は終端 layer で、子 layer への edge は無い。IE の type は 16 bit で、p4lite の TLV walk が select key に使える lookahead は 8/16/24 bit だが、IE の長さは 16 bit で `pkt.advance` の lookahead は 1 byte の slice しか取れないため、IE を長さで読み飛ばす walk が書けない。
- 現行 Go 実装の挙動: すべての vector が compile できる。3 byte の aux field (`pfcp.node.seq`, `pfcp.sess.seq`) は D-036 の 2026-12-19 の追記のとおり field の byte だけを読む。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/pfcp.p4`, `Vectors/Protocols.lean` の vectors `pfcp-*`

## D-041: SCTP の vocab
- 論点: SCTP (RFC 9260) の共通ヘッダと chunk header をどこまで表すか。
- 決定: 共通ヘッダ 12 byte (`sport`, `dport`, `vtag`, `checksum`) を primary、最初の chunk の header (`type`, `flags`, `length`) を無条件に抽出する aux `chunk` とする。RFC 9260 §3 は chunk を 1 つ以上要求するので、共通ヘッダだけで終わる packet は reject (vector `sctp-no-chunk`)。dispatch は `ipv4.protocol` / `ipv6.next_header` / `srv6.next_header` == 132 (tcp / udp と同じ親)。
- 省いたもの: 2 つ目以降の chunk と chunk の中身 (DATA の TSN、INIT の initiate tag など)。chunk は 16 bit の length を 4 の倍数に切り上げた分だけ読み飛ばすが、p4lite の `pkt.advance` が長さとして読めるのは 1 byte の field か lookahead の 1 byte の slice だけで、切り上げも書けない。sctp は終端 layer。
- 現行 Go 実装の挙動: すべての vector が compile できる (Runner.Match は root が要るので CI)。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/sctp.p4`, vectors `sctp-*`

## D-042: ARP の vocab
- 論点: ARP (RFC 826) は hardware / protocol address の長さを header 自身が持つ。Ethernet / IPv4 の形 (28 byte) だけを表すとき、何を検査するか。
- 決定: `htype`, `ptype`, `hlen`, `plen`, `oper`, `sha` (48 bit), `spa`, `tha` (48 bit), `tpa` の固定 28 byte。start state が `(hlen, plen) == (6, 4)` 以外を reject する。field の位置を決めるのはこの 2 つだけなので、`htype` (Ethernet = 1 と IEEE 802 = 6 は同じ形) と `ptype` は検査しない。IPv4 の ARP に限りたいときは `arp[ptype == 0x0800]` と書く。dispatch は eth / vlan / qinq の ethertype 0x0806。
- 帰結: start state の select の default が reject なので、arp は ipv4 と同じく self-validating になり、edge の無い親の後にも書ける (`eth/mpls/arp` は well-typed で、label の後ろが hlen 6 / plen 4 なら accept、vector `arp-under-mpls-selfvalidating`)。親に定数がある `eth/arp?` で長さが違えば skip ではなく reject (D-017 (c)、vector `arp-opt-broken`)。
- 省いたもの: 6 / 4 以外の address 長の ARP (IPv6 の前の ATM ARP など) と RARP (ethertype 0x8035、D-049 で別の protocol `rarp` にした)。`ptype == 0x0800` も検査に入れる案は、Go の codegen が parser の select key に 1 byte を越える field (`select key arp_h.ptype straddles byte boundary`) を使えないため採らなかった。layout の正しさには不要なので失うものは無い。
- 現行 Go 実装の挙動: すべての vector が compile できる。48 bit の `sha` / `tha` は MAC リテラルのほか、整数や別の field との比較と算術にも使える (D-036 の 2026-12-19 の追記)。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/arp.p4`, vectors `arp-*`
- D-070 により `mpls/arp` は型エラーになる。宣言した親の下では引き続きヘッダーを検査する。

## D-043: NSH の vocab
- 論点: NSH (RFC 8300) は MD type により context header の形が違う (type 1 は固定 16 byte、type 2 は可変長 TLV)。どこまで表すか。
- 決定: base header と service path header の 8 byte (`version`, `o`, `u1`, `ttl`, `length`, `u2`, `md_type`, `next_proto`, `spi`, `si`) を primary とする。`md_type == 1` は 16 byte の context を aux `md1` (`ctx1`〜`ctx4`) として抽出し、`md_type == 2` は `length` (NSH 全体の 4 byte 単位の長さ) から 8 byte を引いた分を読み飛ばす。それ以外の MD type は reject。`length < 2` は reject (vector `nsh-md2-length-below-2`)。dispatch は eth / vlan / qinq の ethertype と gre の protocol_type の 0x894F。子は `next_proto` で ipv4 (1)、ipv6 (2)、eth (3)、mpls (5) (定数は子の .p4 に置く)。
- 帰結: start state の select の default が reject なので nsh は self-validating (`requires md_type ∈ {1, 2}`)。親定数のある `eth/nsh?` で MD type が不正なら skip ではなく reject (D-017 (c))。
- 省いたもの: MD type 2 の TLV の中身。TLV の長さは 4 byte 目の下位 7 bit (byte 単位で、値は 4 の倍数まで padding される) で、p4lite の lookahead による advance / counter decrement は 1 byte をそのまま (または shift して) 使うだけなので、U bit の mask と 4 の倍数への切り上げが書けず、TLV を 1 つずつ walk できない。MD type 1 で `length != 6` の packet も検査しない (16 byte の context を読んで先へ進む)。next_proto 4 (NSH in NSH) と 6〜8 (実験用) は子 protocol への edge を持たない。
- 現行 Go 実装の挙動: すべての vector が compile できる。24 bit の `spi` は bracket でも where でもそのまま読める (D-036 の 2026-12-19 の追記)。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/nsh.p4` と `eth.p4` / `ipv4.p4` / `ipv6.p4` / `mpls.p4` の `KUNAI_*_NSH_NEXT_PROTO`, vectors `nsh-*`
- D-070 でも宣言した組み合わせで MD type を検査する。この検査だけではほかの親を許可できない。
- `geneve/nsh` と `nsh/nsh` は D-072 を参照。

## D-044: ERSPAN の vocab
- 論点: ERSPAN type II と type III (GRE 上) を 1 つの protocol にするか 2 つにするか。type III の platform-specific subheader (O bit) をどう扱うか。
- 決定: 1 つの protocol `erspan` にする。先頭 4 byte (`version`, `vlan`, `cos`, `en`, `t`, `session_id`) は両者で同じ位置なので primary とし、`version` で後半を選ぶ: 1 (type II) は aux `v2` (`reserved`, `index`)、2 (type III) は aux `v3` (`timestamp`, `sgt`, `p`, `ft`, `hw_id`, `d`, `gra`, `o`)。それ以外の version は reject。dispatch は gre の protocol_type 0x88BE (type II) と `_ALT_TYPE3` の 0x22EB (type III) に加えて、GRE の sequence-number bit を要求する。type III は FT = 0 の Ethernet payload だけを許す。子は `eth` (`KUNAI_ETH_ERSPAN_NO_CHECK`)。type II の `en` は type III では BSO で、同じ bit を同じ名前で読む。
- 帰結: GRE の sequence-number bit により、同じ protocol type 0x88BE の type I と type II を packet から識別する。layout を決めるのは GRE の protocol type ではなく version で、0x88BE に version 2 が載っていれば type III として読む (vector `erspan-version-over-gre-type`)。start state の default が reject なので erspan は self-validating (`requires version ∈ {1, 2}`)。
- 省いたもの: type III の platform-specific subheader の中身。O = 1 のとき 8 byte を `pkt.advance(64)` で読み飛ばすだけで抽出しない。subheader は v3 の O bit の先、entry state から select 2 回の位置にあり、決定の時点の loader はこの形を扱えなかったため。type I (ERSPAN header 無し、GRE 0x88BE で sequence-number bit 無し) と type III の FT が 0 以外の payload も表さない。
- 現行 Go 実装の挙動: `v2.index` (bit 12 から 20 bit) を読む式は `ErrNotImplemented` ("read through bytes [1,5), past its 4-byte entry"、D-036 追記の「窓が entry を越える aux field」)。他の field と O = 1 の skip は compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/erspan.p4`, `eth.p4` の `KUNAI_ETH_ERSPAN_NO_CHECK`, vectors `erspan*` (`erspan2-index` は goStatus notImplemented)

## D-045: IGMP の vocab
- 論点: IGMP v2 (RFC 2236) と v3 (RFC 9776) は先頭 8 byte の形を共有するが、v3 report では後半 4 byte の意味が違い、v3 query は v2 query と同じ type で後ろに拡張部を持つ。何を表すか。
- 決定: 共通の 8 byte (`type`, `max_resp_code`, `checksum`, `group`) だけを primary とする。v3 report (type 0x22) では `max_resp_code` は RFC 9776 section 4.2.3 の Flags を読み、`group` は Reserved (16) + Number of Group Records (16) を読む。dispatch は `ipv4.protocol == 2`。group record は抽出しない。
- 帰結: record 数が 0 の v3 report は padding の有無にかかわらず共通 header として accept する (vectors `igmp-v3-report-no-records`, `igmp-v3-report-no-records-padding`)。padding を存在しない record として公開しない。
- 省いたもの: v3 query の拡張部 (S, QRV, QQIC, source 数, source list) と v3 report の group record。v3 query は v2 query と同じ type 0x11 で、区別は IP payload の長さ (12 byte 以上) だけで、parser の select からは見えない。group record は record 数が 16 bit で、決定の時点の loader は aux の gate として primary の 1 byte の mask しか扱えなかったため、存在を正しく判定できない。v1 (RFC 1112) の type 0x12 は v2 と同じ 8 byte として読める。
- 現行 Go 実装の挙動: すべての vector が compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/igmp.p4`, vectors `igmp-*`

## D-046: AH の vocab
- 論点: AH (RFC 4302、IP protocol 51) は暗号化しないので、後ろの header をそのまま読める。ICV の長さは algorithm で変わる。何を読み、どこまで chain を続けるか。
- 決定: 固定 12 byte (`next_header`, `payload_len`, `reserved`, `spi`, `seq`) を primary とする。`payload_len` は AH 全体の長さを 4 byte 単位で数えて 2 を引いた値 (RFC 4302 §2.2) なので、固定部の後の ICV と padding は `(payload_len - 1) * 4` byte で、parser の 2 つ目の state がこの分を読み飛ばす。構造上 `payload_len == 1` (0 byte ICV の 12 byte、RFC 8221 §6 は NULL 認証を非推奨) と IPv6 下の奇数 `payload_len` (RFC 4302 §2.2 の 8 byte 整列は強制せず 4 byte 単位で受理、vector `ah-ipv6-odd-payload-len`) も受け入れる。`payload_len == 4` は 96 bit の ICV を持つ 24 byte。`payload_len == 0` は固定部より短いので reject (vector `ah-payload-len-0-reject`)。dispatch は `ipv4.protocol` / `ipv6.next_header` / `srv6.next_header` == 51。子は `next_header` で tcp (6)、udp (17)、sctp (132)、esp (50)、icmp (1)、icmp6 (58)、igmp (2)、gre (47)、pim (103)、vrrp (112) と、tunnel mode の ipv4 (4)、ipv6 (41) (定数は子の .p4 に置く)。
- 帰結: ICV が packet や 512 byte の作業窓に収まらなければ reject (vectors `ah-truncated-icv`, `ah-past-scratch-window`)。`payload_len` が実際の ICV より短ければ、次の layer は ICV の途中から読まれる (vectors `ah-payload-len-short-of-icv`, `ah-payload-len-short-of-icv-miss`)。可変長だが親に定数があるので `ipv4/ah?/tcp` や `ipv6/ah?/tcp` と書け、親定数が一致して `payload_len == 0` なら skip ではなく reject (D-017 (c)、vectors `ah-opt-absent`, `ah-opt-present`, `ah-opt-broken`, `ah-ipv6-opt-present`, `ah-ipv6-opt-absent`)。IPv6 では AH の前の拡張ヘッダの write-back の後で dispatch する (vector `ah-ipv6-hbh-tcp`)。`capture headers` は D-039 のとおり固定 12 byte だけを数え、ICV 分を含めない。
- 省いたもの: ICV の中身 (抽出しない)。AH の直後の AH (`KUNAI_AH_AH_NEXT_HEADER` は置かないので `ah/ah` は illTyped、vector `typ-ah-ah-no-edge`)。IPv6 で AH の後ろに来る拡張ヘッダ (Destination Options など、vector `ah-ipv6-post-ext-reject`) も読まない。ipv6 の拡張ヘッダの walk は ipv6 layer の中だけで走るため。
- 現行 Go 実装の挙動: すべての vector が compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/ah.p4` と `tcp.p4` / `udp.p4` / `sctp.p4` / `esp.p4` / `icmp.p4` / `icmp6.p4` / `igmp.p4` / `gre.p4` / `ipv4.p4` / `ipv6.p4` / `pim.p4` / `vrrp.p4` の `KUNAI_*_AH_NEXT_HEADER`, vectors `ah-*`, `typ-ah-ah-no-edge`

## D-047: PIM の vocab
- 論点: PIM version 2 (RFC 7761、IP protocol 103) は全 message が同じ 4 byte で始まり、その後ろは type ごとに形が違う。何を表すか。
- 決定: 共通の 4 byte (`version`, `type`, `reserved`, `checksum`) だけを primary とする。dispatch は `ipv4.protocol` / `ipv6.next_header` / `srv6.next_header` / `ah.next_header` == 103。`version` は検査しない (vector `pim-version-not-validated`)。version 2 に限りたいときは `pim[version == 2]` と書く。
- 省いたもの: message の本体 (Hello の option、Join/Prune の group と source の列、Register が運ぶ packet など)。本体は address family によって長さが変わる encoded address でできていて、固定の header として書けない。Register (type 1) の中の IP packet へも進まないので、pim は終端 layer。
- 現行 Go 実装の挙動: すべての vector が compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/pim.p4`, vectors `pim-*`

## D-048: VRRP と CARP の vocab
- 論点: IP protocol 112 は VRRPv2 (RFC 3768)、VRRPv3 (RFC 9568)、CARP の 3 つが使う。先頭 8 byte の field の境界は 4〜5 byte 目を除いて同じ。1 つの header で表せるか。
- 決定: 1 つの protocol `vrrp` にし、8 byte (`version`, `type`, `vrid`, `priority`, `count`, `adver_int`, `checksum`) を primary とする。4〜5 byte 目は protocol と version で分け方が違うので、1 つの 16 bit field `adver_int` のままにして slice で読む。VRRPv3 は `adver_int[0:4]` が rsvd、`adver_int[4:16]` が 12 bit の Max Advertise Interval であり、受信側は rsvd を無視する規則 (RFC 9568 §5.2.6) のため `adver_int[4:16]` を使う (vectors `vrrp-v3-max-adver-int`, `vrrp-v3-rsvd-nonzero`)。VRRPv2 は `adver_int[0:8]` が Auth Type、`adver_int[8:16]` が 8 bit の Advertisement Interval で、Auth Type が 0 なら `adver_int` をそのまま読んでもよい。OpenBSD CARP は vhid を `vrid`、advskew を `priority`、authlen を `count`、demotion を `adver_int[0:8]`、advbase を `adver_int[8:16]` で読む (vector `vrrp-carp-demotion`)。dispatch は `ipv4.protocol` / `ipv6.next_header` / `ah.next_header` == 112。
- 帰結: `version` は検査しないので、3 つとも `vrrp` として present になる。VRRPv2 と OpenBSD CARP はどちらも先頭 byte が 0x21 (version 2、type 1) で、header からは区別できない。Auth Type が 0 でない VRRPv2 や rsvd が 0 でない VRRPv3 では `adver_int` 全体は間隔にならない (vectors `vrrp-v2-auth-type-whole-field-miss`, `vrrp-v3-rsvd-nonzero-whole-miss`)。
- 省いたもの: virtual IP address の列 (`count` 個、IPv4 は 4 byte、IPv6 は 16 byte)、VRRPv2 の authentication data、CARP の counter と digest。header は 8 byte で終わり、vrrp は終端 layer。
- 現行 Go 実装の挙動: すべての vector が compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/vrrp.p4`, vectors `vrrp-*`

## D-049: RARP の vocab
- 論点: RARP (RFC 903、ethertype 0x8035) は ARP と同じ packet の形を別の ethertype で使う。D-042 は RARP を `arp` の対象外にした。`arp` に ethertype を足すか、別の protocol にするか。
- 決定: 別の protocol `rarp` にする。header は `arp` と同じ 28 byte (`htype`, `ptype`, `hlen`, `plen`, `oper`, `sha`, `spa`, `tha`, `tpa`) で、start state が `(hlen, plen) == (6, 4)` 以外を reject する。dispatch は eth / vlan / qinq の ethertype 0x8035。`oper` (3 = request reverse、4 = reply reverse) は検査しない (vector `rarp-oper-not-validated`)。`arp` に `_ALT_` で 0x8035 を足す案は、`arp` と書いた filter が RARP も拾うようになるので採らなかった。
- 帰結: `arp` と同じく self-validating で、edge の無い親の後にも書ける (vector `rarp-under-mpls-selfvalidating`)。その位置では `arp` と `rarp` は同じ byte 列を受け入れ、区別は親の ethertype がある所でだけ付く (vectors `rarp-arp-packet-reject`, `arp-rarp-packet-reject`)。親に定数がある `eth/rarp?` で長さが違えば skip ではなく reject (D-017 (c)、vector `rarp-opt-broken`)。
- 省いたもの: 6 / 4 以外の address 長。`htype` と `ptype` は D-042 と同じ理由で検査しない。
- 現行 Go 実装の挙動: すべての vector が compile できる。48 bit の `sha` / `tha` を整数と比べる式も D-042 と同じく compile できる (vectors `rarp-where-tha-int*`)。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/rarp.p4`, vectors `rarp-*`, `arp-rarp-packet-reject`
- D-070 により `mpls/rarp` は型エラーになる。宣言した親の下では引き続きヘッダーを検査する。

## D-050: PPPoE discovery と session の vocab
- 論点: PPPoE (RFC 2516) は discovery stage (ethertype 0x8863) と session stage (0x8864) が同じ 6 byte の header を使う。session stage はその後ろに PPP frame が続き、PPP の Protocol field が中身を決める。1 つの protocol にするか、PPP を別の layer にするか。
- 決定: 2 つの protocol にする。`pppoed` は 6 byte (`version`, `type`, `code`, `session_id`, `length`) で終端 layer。`pppoes` は同じ 6 byte に PPP の Protocol field を `ppp_proto` (16 bit) として足した 8 byte で、子は `ppp_proto` で ipv4 (0x0021)、ipv6 (0x0057)、mpls (0x0281) (定数は子の .p4 に置く)。dispatch はどちらも eth / vlan / qinq の ethertype。PPP を別の layer にしなかったのは、PPPoE では PPP frame が Protocol field から始まり (RFC 2516 §6、Address と Control は無い)、layer に固有の field が `ppp_proto` しか無いため。libpcap の `pppoes` も Protocol field を 6 byte 目からの 16 bit として読み、その先の layer を 8 byte 目に置く。
- 帰結: `pppoes` は固定長で親に定数があるので `eth/pppoes?/ipv4/tcp` と書ける。absent なら ipv4 は `eth.ethertype`、present なら `pppoes.ppp_proto` で dispatch する (D-034、vectors `pppoes-opt-absent`, `pppoes-opt-present`)。LCP (0xc021) や IPCP (0x8021) などの制御 protocol は子 layer を持たないので、`pppoes[ppp_proto == 0xc021]` と書く (vector `pppoes-pred-ppp-proto-lcp`)。`pppoed` も `pppoes` も start state に reject の枝は無く、どちらも self-validating ではない (vector `typ-pppoed-not-selfvalidating`)。
- 省いたもの: `pppoed` の tag (16 bit の type、16 bit の length、値) の walk。tag は 16 bit の length で読み飛ばすが、p4lite の `pkt.advance` が長さとして読めるのは 1 byte だけ (D-040 の IE と同じ)。Protocol-Field-Compression で 1 byte に縮めた `ppp_proto` は、終端の `eth/pppoes` では payload 先頭 1 byte と合わせて 2 byte として読まれ (vector `pppoes-compressed-ppp-proto-terminal`)、子 layer への dispatch には一致しない (RFC 2516 §7 は PFC を推奨しない、vector `pppoes-compressed-ppp-proto-reject`)。`version` と `type` (どちらも 1) は検査しない (vector `pppoed-version-not-validated`)。`length` と実際の packet 長の照合もしない (vector `pppoes-length-not-validated`)。
- 現行 Go 実装の挙動: すべての vector が compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/pppoed.p4`, `pppoes.p4` と `ipv4.p4` / `ipv6.p4` / `mpls.p4` の `KUNAI_*_PPPOES_PPP_PROTO`, vectors `pppoed-*`, `pppoes-*`, `typ-pppoed-terminal`

## D-051: `enum bit<N>` による field の名前付き定数
- 論点: `tcp.flags` の SYN や `icmp.type` の ECHO_REQUEST を、数ではなく名前で書けるようにしたい。名前をどこで宣言し、filter のどの位置で、どの field の定数として読むか。parser だけが受け付けていた `field has FLAG` (`PredHas`) の扱いも決める。
- 決定: 名前は vocab の `.p4` に P4-16 の serializable enum (`enum bit<N> E { A = 1, ... }`、P4-16 v1.2.5 §7.2.1) で宣言し、header の field をその型で宣言する。独自の annotation は足さない。field は enum の幅の整数のままで、名前は「その field に書ける整数の別名」である (`FieldSpec.consts`)。名前は大文字と小文字を区別して完全一致で引く。
  - bracket: `p[f == NAME]` と `p[f in [NAME, ...]]` の `NAME` は `f` の定数である (`liftValue` の `.ident`)。`f` に定数が無い、その名前が無い、`f` に bit slice が付いている、のいずれも型エラー。slice は field の一部であって、定数は field 全体の値だからである (`Ref.valueField`)。
  - where: 比較 `l op r` の 1 セグメントで添字の無い path は field ではなく定数の名前である (修飾の無い field path は元から書けない)。スコープは比較 1 つで、その比較に現れる修飾つきの field を左から順に解決し、(1) 1 つも無ければ従来どおり「修飾が必要」のエラー、(2) どれかに bit slice があれば型エラー、(3) field どうしで定数の表 (名前と値の列) が同じでなければ「あいまい」の型エラー、(4) 表が空なら型エラー、とする。通れば、その表で名前を整数に置き換えてから、整数の比較として型を検査し評価する (`substArithConsts`)。同じ field を 2 回参照する `tcp.flags & SYN == tcp.flags & ACK` や、同じ protocol の 2 つの instance を比べる `outer.flags == inner.flags | DF` は表が同じなので通る。`any` / `all` が反復する stack を探すときも、先に名前を置き換える (`quantStack`)。
  - `has` は文法から外す。flag の検査は `where tcp.flags & SYN != 0`、複数の flag は `where tcp.flags & (SYN | ACK) == SYN` と書く。
- 帰結: 名前を使った filter は、整数で書いた filter と同じ述語になる (vectors `const-pred-*`, `const-where-*`、Go の `TestCompileNamedConstEqualsInteger` は命令列が一致することを確かめる)。`tcp[flags == SYN]` は flags が SYN だけのときに一致し、SYN+ACK には一致しない (vector `const-pred-tcp-syn-miss`)。`eth/ipv4/tcp[flags == SYN]` と、parser が書く形の `eth/ipv4/tcp where tcp.flags == SYN` (名前は 1 セグメントの path) は、どの packet でも受理が一致する (Laws.lean `tcp_flags_syn_bracket_iff_where`。この filter 1 つについての定理である)。一般の field、演算子、名前について証明しているのは `evalWhere` の段階の等式までである (`litCmp_ident_eq_arith`: path が slice 無しで解決し、その field が名前を宣言していて、反復の環境が空のとき、literal の比較と parser が書く算術の比較は `evalWhere` の値が等しい)。filter 全体の `eval` についての一般形は証明していない。解決できる path は必ず修飾つきなので、定数の名前が field の参照を横取りすることは無い (`bareConst?_of_resolvePath`)。`where tcp.dport == XDP_DROP` のエラーは「修飾が必要」から「XDP_DROP は field の参照ではなく、tcp.dport に名前付き定数は無い」に変わる。
- 省いたもの: 定数どうしだけの比較 (`where SYN == 2`、field が無いので表が決まらない)。bit slice に対する定数。定数の表が異なる field どうしの比較 (`where (tcp.flags & SYN) == icmp.type`)。見るのは enum の名前ではなく表 (名前と値の列) なので、表が同じ 2 つの enum の field は 1 つの比較に書ける。plain な `enum E { A, B }` (wire 上の値が無い)。enum への annotation。値から名前への逆引き (表示) は扱わない。
- 現行 Go 実装の挙動: 正例の vector 48 件 (`const-*`) は compile でき、負例の vector 13 件 (`typ-const-*`) と `typ-pred-ident` は `illTyped` として拒否される。packet に対する判定は、CI の privileged suite (`make test-bpf`) が root で vector を実行して確かめる。resolver は名前を IR の整数に置き換え、AST には名前を残す (`ast.ValIdent` と 1 セグメントの `ArithField`)。Go と Lean が一致するのは判定の種類 (受理、拒否、`illTyped`) である。エラーの文言と、1 つの入力に複数のエラーがあるときにどれを報告するかは固定しない。
- 状態: 承認済 (2026-12-20)
- 反映先: `Kunai/Machine.lean` (`FieldSpec.consts`, `const?`), `Kunai/Eval/Core.lean` (`liftValue`), `Kunai/Eval/Where.lean` (`Ref.valueField`, `substArithConsts`, `substWhereConsts`, `quantStack`), `Kunai/Eval/Check.lean`, `Kunai/Laws.lean`, vectors `const-*`, `typ-const-*`, `typ-pred-ident`; Go は `vocab/p4lite` (`Enum`), `vocab` (`Field.Enum`, `FieldFromP4`), `resolve/predicate.go` (`namedConstValue`), `resolve/where.go` (`bindNamedConsts`)

## D-052: LLC の vocab
- 論点: IEEE 802.2 LLC は IEEE 802.3 長さフレーム (ethertype <= 0x05DC) に載る。U-format は 3 byte、I/S-format は 4 byte である。Novell raw 802.3 (0xFFFF) をどう扱うか。
- 決定: 共通の 3 byte (`dsap`、`ssap`、`ctrl`) を primary とし、eth / vlan / qinq の `ethertype <= 0x05DC` で dispatch する。`LlcParser` は `(0xFF, 0xFF)` を reject し default で accept する。
- 帰結: default が accept のため `llc` は self-validating ではない (`typ-llc-not-selfvalidating`)。`eth/llc?` で 0xFFFF が来ると D-017 (c) により reject する。U / S / I 判定は `ctrl` の bit mask で書く。
- 省いたもの: I-format と S-format の 2 byte 目制御フィールド。同梱の子 protocol (`snap`、`stp`、`isis`) はすべて UI (`ctrl == 0x03`) のため 3 byte で境界が揃う。
- 現行 Go 実装の挙動: すべての vector が compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/llc.p4`, vectors `llc-*`, `typ-llc-not-selfvalidating`
- LLC 直下の IPv4 を識別する SAP と制御値は D-070 を参照。

## D-053: SNAP の vocab と子 edge
- 論点: IEEE 802.2 SNAP (5 byte: 24 bit OUI + 16 bit PID) を独立 layer にするか `llc` に含めるか。OUI 0x000000 の EtherType をどこまで子 edge に繋ぐか。
- 決定: 5 byte (`oui`、`pid`) の独立 protocol `snap` とし、`llc.dsap == 0xaa && llc.ssap == 0xaa && llc.ctrl == 0x03` で dispatch する。子 edge は `snap.oui == 0x000000 && snap.pid == ...` で ipv4 / ipv6 / arp / rarp / vlan を繋ぐ。
- 帰結: 非ゼロ OUI (Cisco 0x00000c など) は `pid` が 0x0800 でも ipv4 へ進まない (`snap-ipv4-oui-miss`)。`eth/llc/snap/vlan` の `vlan` は外側 tag でないため tc でも通る。`eth/llc?/snap?` は `eth` 下に edge が無いため型エラー (`typ-snap-after-opt-llc`)。
- 省いたもの: Cisco CDP や AppleTalk など OUI 0x000000 以外の子 protocol。`snap[oui == CISCO, pid == 0x2000]` のように predicate で読む。`snap` は trivial parser のため self-validating ではない。
- 現行 Go 実装の挙動: すべての vector が compile できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/snap.p4` と `ipv4.p4` / `ipv6.p4` / `arp.p4` / `rarp.p4` / `vlan.p4` の `KUNAI_*_SNAP`, vectors `snap-*`, `typ-snap-not-selfvalidating`, `typ-snap-after-opt-llc`

## D-054: STP の vocab
- 論点: IEEE 802.1D / 802.1Q BPDU は Config (35 byte)、RST/MST (36 byte)、TCN (4 byte) で長さが違う。4 byte の TCN を落としすぎず主要フィールドをどう公開するか。
- 決定: 共通 4 byte (`protocol_id`、`version`、`bpdu_type`) を primary とする。`bpdu_type` が CONFIG (0x00) なら 31 byte の aux `cfg`、RST (0x02) なら 32 byte の aux `rst` を抽出し、TCN とその他は default で accept する。
- 帰結: default が accept のため `stp` は self-validating ではない (`typ-stp-not-selfvalidating`)。TCN は 4 byte で受理され、`cfg` / `rst` は不在として扱われる (D-003 / D-027)。`llc` から `dsap == 0x42 && ssap == 0x42 && ctrl == 0x03` で dispatch する。
- 省いたもの: MSTP の 36 byte を超える拡張領域と Cisco PVST+ の SNAP 経路。`protocol_id == 0` の検証は行わない。`stp` は終端 layer である (`typ-stp-terminal`)。
- 現行 Go 実装の挙動: すべての vector が compile できる。48 bit の `root_mac` / `bridge_mac` も MAC リテラルで比較できる。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/stp.p4`, vectors `stp-*`, `typ-stp-terminal`, `typ-stp-not-selfvalidating`

## D-055: IS-IS の vocab
- 論点: OSI protocol (CLNP 0x81、ES-IS 0x82、IS-IS 0x83) はすべて LLC の SAP 0xFE / 0xFE / 0x03 を共有し、先頭 1 byte の NLPID で分かれる。IS-IS をどう識別し、どこまで読むか。
- 決定: ISO/IEC 10589 の共通 8 byte (`nlpid`、`hdr_len`、`version`、`id_len`、`reserved`、`pdu_type`、`pdu_version`、`reserved2`、`max_area_addrs`) を primary とする。`llc` から SAP 0xFE で dispatch し、parser が `nlpid == 0x83` 以外を reject する。
- 帰結: `nlpid` 検証により `isis` は self-validating になり、edge の無い親の後にも書ける (`isis-under-mpls-selfvalidating`)。一方 `llc` 下の `eth/llc/isis?` は SAP 0xFE で確定するため CLNP / ES-IS を D-017 (c) により reject する。
- 省いたもの: PDU 種別ごとの固定部と TLV 列、および CLNP / ES-IS の個別 vocab。OSI SAP 全体の一致には `eth/llc[dsap == OSI, ssap == OSI]` を使う。`isis` は終端 layer である (`typ-isis-terminal`)。
- 現行 Go 実装の挙動: すべての vector が compile できる。5 bit の `pdu_type` は名前付き定数の `in [...]` で L1 / L2 / IIH / LSP / SNP を書ける。
- 状態: 提案中
- 反映先: `pkg/kunai/protocols/isis.p4`, vectors `isis-*`, `llc-alt-snap-stp-isis-*`, `typ-isis-terminal`
- D-070 により `mpls/isis` は型エラーになる。宣言した親の下では引き続きヘッダーを検査する。

## D-056: `pkt_len()` 組み込み関数 (パケット長)
- 論点: pcap-filter の `len` / `less` / `greater` 相当としてパケット長を `where` 式で扱いたい。名前がプロトコル側のフィールド名 (`pkt_len`、`len`) と衝突せず、512 byte の scratch 窓や線形ヘッド長で切り詰められない値をどう定義するか。
- 決定: レキサ予約語を増やさず、0 引数の組み込み関数 `pkt_len()` を `where` 算術式の項 (`Arith.pktLen`) として導入する。型は `Int<32>`、値は host の 512 byte scratch 窓や `skb_headlen()` で切る前のパケット全長 (`P.length mod 2³²`) とする。
- 帰結: レイヤ無しの `where pkt_len() > 1500` は `NoPacketRead = true` のまま scratch コピー無しで動く。`ipv4.total_length + 14 == pkt_len()` のように幅の違うフィールドとも通常どおり拡張して比較でき、`Int<128>` との `+` / `-` でもゼロ拡張される。プロトコル側の `proto[pkt_len == ...]` や `proto.pkt_len` とは衝突しない。
- ABI: `LangCaps.PacketLenFetcher` が nil のときは入口 ABI の `R9` を `Mov32` で読む。`bpf-ninja` の tracing 経路では `orig_len` (`R8`、gated exit は `hold + holdExitLen`) を読み、`--tc-vlan-reinsert` 有効時は外側 VLAN タグが再挿入されたフレームに `+4` を加える。XDP native は既定の `R9` を使う。なお multi-buffer XDP (`BPF_F_XDP_HAS_FRAGS`) の tracing 対象では `orig_len` と同じく線形部の長さだけを数える（既知の制限、`TestBpfOrigLenXDPFrags`）。
- 省いたもの: bracket predicate 内での `pkt_len()` と引数付きの呼び出し。
- 状態: 決定
- 反映先: `Syntax.lean` `Arith.pktLen`, `Print.lean`, `Json.lean`, `Eval/Core.lean` `Ctx.packetLen`, `Eval.lean`, `Eval/Where.lean`, `Eval/Check.lean`, vectors `where-pkt-len-*`, `typ-pkt-len-overflow`; Go `ast.ArithPktLen`, `parser/where.go`, `resolve/where.go`, `resolve/typing.go`, `codegen/caps.go` `PacketLenFetcher`, `codegen/where.go`, `internal/hook/hook.go` `OuterVlanLenAdjust`, `internal/hook/{tc,socketfilter}.go`, `internal/program/{program,program_xdp,dump}.go`

## D-057: SRv6 / GRE の層間 dispatch edge 補完
- 論点: 既存の SRv6 (`srv6.next_header`) と GRE (`gre.protocol_type`) には、標準プロトコルへの dispatch 定数が一部欠けていた (SRv6 上の ICMPv6 / ESP / GRE、GRE 上の Transparent Ethernet Bridging 0x6558 と MPLS 0x8847)。
- 決定: 既存 `.p4` に `KUNAI_ICMP6_SRV6_NEXT_HEADER = 58`、`KUNAI_ESP_SRV6_NEXT_HEADER = 50`、`KUNAI_GRE_SRV6_NEXT_HEADER = 47`、`KUNAI_ETH_GRE_PROTOCOL_TYPE = 0x6558` (RFC 1701 / 2784)、`KUNAI_MPLS_GRE_PROTOCOL_TYPE = 0x8847` (RFC 4023) の 5 edge を追加する。
- 帰結: GRE の optional flag (C / K / S) による cursor 進行後の inner `eth` / `mpls+` や、SRv6 segment list 後ろの `icmp6` / `esp` / `gre` が既存コンパイラのまま書ける。`erspan` (0x88BE / 0x22EB) とは `protocol_type` が互いに排他である。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/{icmp6,esp,gre,eth,mpls}.p4`, vectors `srv6-icmp6*`, `srv6-esp`, `srv6-gre-ipv4-tcp`, `gre-eth-*`, `gre-mpls-*`

## D-058: LLDP の vocab
- 論点: IEEE 802.1AB LLDPDU は 7 bit type + 9 bit length の TLV 列で、9 bit length による走査は p4lite の単一 byte 長走査 (D-050) で表現できない。どこまでモデル化するか。
- 決定: 先頭 TLV の 2 byte ヘッダ (`tlv_type` 7 bit、`tlv_len` 9 bit) のみを primary `lldp_h` とし、`eth` / `vlan` / `qinq` の EtherType 0x88CC と `snap` (`oui == 0x000000 && pid == 0x88cc`) から dispatch する。
- 帰結: parser は無条件 accept のため `lldp` は self-validating ではなく (`typ-lldp-not-selfvalidating`)、終端 layer である (`typ-lldp-terminal`)。`eth/lldp` の `FilterMinPrefix` は 16 byte に保たれる。
- 省いたもの: 2 つ目以降の TLV 走査と TLV 値の解析。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/lldp.p4`, vectors `lldp-*`, `typ-lldp-*`

## D-059: LACP の vocab
- 論点: IEEE 802.3 Slow Protocols は EtherType 0x8809 を共有し、先頭 1 byte の `subtype` (0x01 LACP、0x02 Marker、0x03 OAM、0x0A ESMC) で分かれる。LACP をどう識別しどこまで読むか。
- 決定: LACP v1 / v2 共通の先頭 46 byte (`subtype`、`version`、Actor TLV 20 byte、Partner TLV 20 byte、Collector TLV の先頭 4 byte) を primary `lacp_h` とし、0x8809 (`eth` / `vlan` / `qinq` / `snap`) から dispatch した上で `LacpParser` が `subtype == 0x01` 以外を reject する。
- 帰結: `subtype` 検証により `lacp` は self-validating になる (`lacp-under-mpls-selfvalidating`)。48 bit の `actor_sys` / `partner_sys` は MAC リテラルで、8 bit の `actor_state` / `partner_state` は `lacp_state_t` の名前付き定数で検査できる。
- 省いたもの: Collector reserved 12 byte、Terminator / v2 追加 TLV、Marker / OAM / ESMC の個別 vocab。`lacp` は終端 layer である (`typ-lacp-terminal`)。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/lacp.p4`, vectors `lacp-*`, `typ-lacp-terminal`
- D-070 により `mpls/lacp` は型エラーになる。宣言した親の下では引き続きヘッダーを検査する。

## D-060: BFD の vocab
- 論点: BFD Control (RFC 5880) は Single-Hop が UDP 3784 (RFC 5881)、Multihop が UDP 4784 (RFC 5883) を使う一方、UDP 3785 の BFD Echo は payload 形式が実装依存である。どう dispatch しどこまで読むか。
- 決定: 必須 24 byte の BFD Control ヘッダ (`version`、`diag`、`sta`、`flags`、`detect_mult`、`length`、`my_disc`、`your_disc`、`desired_min_tx`、`required_min_rx`、`required_min_echo_rx`) を primary `bfd_h` とし、`udp.dport == 3784 || udp.dport == 4784` で dispatch する。
- 帰結: UDP 3785 (BFD Echo) は一致しない (`bfd-echo-3785-reject`)。parser は無条件 accept のため `bfd` は self-validating ではなく (`typ-bfd-not-selfvalidating`)、終端 layer である (`typ-bfd-terminal`)。
- 省いたもの: `flags & AUTH != 0` のときの可変長 Authentication 領域と BFD Echo (UDP 3785)。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/bfd.p4`, vectors `bfd-*`, `typ-bfd-*`

## D-061: ICMPv4 の aux ヘッダ
- 論点: 既存の `icmp` は先頭 4 byte (`type`、`code`、`checksum`) のみを読み、Echo の `id`/`seq` や Destination Unreachable の `next_hop_mtu` (RFC 1191)、Redirect の `gateway` が参照できなかった。
- 決定: `IcmpParser` に `type` ごとの 1 hop 分岐を追加し、4 つの 4 byte aux ヘッダ (`echo_req`、 `echo_rep`、`unreach`、`redirect`) を抽出する。それ以外の `type` は `default: accept` とする。
- 帰結: `icmp` は non-self-validating のまま (`icmp-default-other-type-4b`)、対象 type のときだけ aux 領域を含めた境界検査 (8 byte) と gating を行う (`icmp-aux-*`)。`ECHO_REQUEST` と `ECHO_REPLY` で `gatingFromSelect` の 1 case 制約に沿うよう `echo_req` / `echo_rep` を分けている。
- 省いたもの: Destination Unreachable / Time Exceeded に続く内側 IP パケットや ICMP 拡張。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/icmp.p4`, vectors `icmp-aux-*`, `icmp-default-other-type-4b`
- タイプ 3 と 5 に続く引用 IPv4 パケットは D-070 を参照。
- 引用パケットを読むほかのエラーのタイプは D-073 を参照。

## D-062: ICMPv6 の aux ヘッダ
- 論点: 既存の `icmp6` は先頭 4 byte のみで、Echo の `id`/`seq`、Packet Too Big の `mtu`、NDP (NS / NA / RA) の `target` (128 bit) やフラグが参照できなかった。
- 決定: `Icmp6Parser` に `type` ごとの 1 hop 分岐を追加し、`echo_req` (`id`, `seq`)、`echo_rep` (`id`, `seq`)、`ptb` (`mtu`)、`ns` (`reserved`, `target`)、`na` (`flags`, `reserved`, `target`)、`ra` (`cur_hop_limit`, `flags`, ..., `retrans_timer`) を抽出する。その他の `type` は `default: accept` とする。
- 帰結: `icmp6` は non-self-validating のまま、NDP NS/NA の `target` IPv6 アドレス一致や CIDR 比較、`na.flags` / `ra.flags` のビットマスク検査ができる (`icmp6-aux-*`)。
- 省いたもの: 固定ヘッダ以降の可変長 NDP Option TLV (Source/Target Link-Layer Address 等) と RS / Redirect の個別 body。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/icmp6.p4`, vectors `icmp6-aux-*`, `icmp6-default-other-type-4b`
- Packet Too Big に続く引用 IPv6 パケットは D-070 を参照。
- 引用パケットを読むほかのエラーのタイプは D-073 を参照。

## D-063: UDP 上の IPsec NAT-T (`udp` → `esp`)
- 論点: RFC 3948 の IPsec NAT-Traversal は UDP port 4500 上で ESP と IKEv2 (先頭 4 byte が 0 の Non-ESP Marker) を多重化する。
- 決定: `esp.p4` に `const bool KUNAI_ESP_UDP = udp.dport == 4500 || udp.sport == 4500;` を追加し、`EspParser` 自体は従来どおり無条件 `accept` とする。
- 帰結: 双方向の UDP/4500 トラフィックで `eth/ipv4/udp/esp` や `eth/ipv6/udp/esp` が書け、IKEv2 Non-ESP Marker (`spi == 0`) を除外したい場合は `esp[spi != 0]` で絞り込める (`esp-udp-natt-*`)。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/esp.p4`, vectors `esp-udp-natt-*`

## D-064: DNS の vocab (UDP 53)
- 論点: DNS-over-UDP は固定 12 byte ヘッダ直後に Question 名が始まる一方、DNS-over-TCP (RFC 1035 §4.2.2) は先頭に 2 byte 長プレフィックスが付く。どう範囲を切るか。
- 決定: 固定 12 byte ヘッダ (`id`, `qr`, `opcode`, `aa`, `tc`, `rd`, `ra`, `z`, `ad`, `cd`, `rcode`, 4 つの RR 数) を primary `dns_h` とし、`udp.dport == 53 || udp.sport == 53` のみから dispatch する。
- 帰結: UDP/53 のクエリ・応答を双方で検査できる。TCP/53 からの自動 dispatch は行わない (`dns` は non-self-validating、終端 layer)。
- 省いたもの: TCP 長プレフィックス付き DNS、ラベル圧縮付き Question / Resource Record 列、EDNS0 / DNSSEC 拡張。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/dns.p4`, vectors `dns-*`, `typ-dns-*`

## D-065: WireGuard の vocab
- 論点: WireGuard (UDP 51820) は先頭 4 byte (`type` + `reserved`) の後ろにメッセージ種別ごとの平文インデックス・カウンタを持つ。どこまでモデル化するか。
- 決定: 先頭 4 byte を primary `wireguard_h` とし、`WireguardParser` が `type` (1..4) に応じて aux `init` (`sender_index`)、`resp` (`sender_index`, `receiver_index`)、`cookie` (`receiver_index`)、`data` (`receiver_index`, `counter`) を抽出し、それ以外を `reject` する。
- 帰結: `wireguard` は `type` により self-validating になる (`wireguard-under-mpls-selfvalidating`)。WireGuard の index / counter は wire 上 little-endian であるのに対し Kunai は big-endian ロードを行う点に留意する (完全一致比較やドキュメントで明記)。
- 省いたもの: 暗号化された Noise payload、ephemeral 公開鍵・MAC 領域、終端より先の下位層。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/wireguard.p4`, vectors `wireguard-*`, `typ-wireguard-terminal`
- D-070 により `mpls/wireguard` は型エラーになる。宣言した親の下では引き続きヘッダーを検査する。

## D-066: OSPF (OSPFv2 / OSPFv3) の vocab
- 論点: OSPFv2 (RFC 2328, 24 B) と OSPFv3 (RFC 5340, 16 B) はともに IP protocol 89 を使い、先頭 14 byte (`version`..`checksum`) を共有し後半だけが異なる。
- 決定: 共通 14 byte を primary `ospf_h` とし、`OspfParser` が `version` 2 (`v2`: `au_type`, `auth` 10 B) と 3 (`v3`: `instance_id`, `zero` 2 B) に分岐してそれ以外を `reject` する。IPv4 / IPv6 / AH / SRv6 から `protocol == 89` で dispatch する。
- 帰結: 1 つの `ospf` vocab で OSPFv2 / OSPFv3 の双方を扱い、かつ `version` による self-validating を満たす (`ospf-v2-hello`, `ospf-v3-instance`, `ospf-srv6`)。
- 省いたもの: Hello / DBD / LSR / LSU / LSAck の本文および LSA 列 (`ospf` は終端 layer)。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/ospf.p4`, vectors `ospf-*`, `typ-ospf-terminal`

## D-067: DHCPv4 / BOOTP の vocab
- 論点: DHCPv4 (RFC 2131) の固定部は 236 byte に達し、`sname` (64 B) / `file` (128 B) を必須抽出すると `FilterMinPrefix` と最小一致パケット長が膨らむ。どこまでを primary とするか。
- 決定: `op` から `chaddr` 末尾までの 44 byte (`op`, `htype`, `hlen`, `hops`, `xid`, `secs`, `flags`, `ciaddr`, `yiaddr`, `siaddr`, `giaddr`, `chaddr_mac` 48 bit + padding 80 bit) のみを primary `dhcp_h` とし、`udp.dport == 67 || udp.dport == 68` から dispatch する。
- 帰結: クライアント要求 (67)・サーバ応答 (68) のアドレス (`ciaddr`/`yiaddr`/`siaddr`/`giaddr`)、MAC (`chaddr_mac`)、`flags & BROADCAST` を軽量に検査できる。parser は無条件 `accept` で non-self-validating、終端 layer である。
- 省いたもの: `sname` / `file` / magic cookie / DHCP Option TLV 列 (Option 53 DHCP Message Type を含む) と DHCPv6。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/dhcp.p4`, vectors `dhcp-*`, `typ-dhcp-*`

## D-068: BGP-4 の vocab
- 論点: BGP-4 (RFC 4271) は TCP port 179 上を流れ、TCP オプション (MSS / TS 等) 歩行後の R4 から直接ディスパッチされる初のバンドルプロトコルとなる。
- 決定: 19 byte 共通ヘッダ (`marker` 128 bit, `length` 16 bit, `type` 8 bit) を primary `bgp_h` とし、`BgpParser` が `type` 1..5 (`OPEN`, `UPDATE`, `NOTIFICATION`, `KEEPALIVE`, `ROUTE_REFRESH`) を受理して `OPEN` (`bgp.open` 10 B) と `NOTIFICATION` (`bgp.notif` 2 B) の aux を抽出し、他を `reject` する。`tcp.dport == 179 || tcp.sport == 179` で dispatch する。
- 帰結: `bgp` は self-validating で終端 layer である。TCP ストリーム再構築は行わないステートレスセグメント検査であるため、セグメント境界と BGP メッセージ先頭が揃っていることを前提とする (`bgp[marker == ffff:...]` でマーカー検査を併用できる)。`eth/ipv4/tcp/bgp` + `tcp.options.MSS` の連携も既存再アンカー機構で動作する (`bgp-after-tcp-options-mss`)。
- 省いたもの: TCP ストリーム再構築、OPEN Optional Parameters、UPDATE Path Attributes / NLRI 列。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/bgp.p4`, vectors `bgp-*`, `typ-bgp-terminal`

## D-069: QUIC の vocab
- 論点: QUIC の long header (RFC 8999) では、送信元 connection ID の長さが 0〜255 byte の宛先 connection ID の後ろにある。short header は長さを持たない。filter から何を読めるようにするか。
- 決定: 先頭 1 byte を primary `quic_h` (`form`, `fixed`, `long_type`, `protected`) とし、`udp.dport == 443 || udp.sport == 443` で dispatch する。`form` が 1 なら aux `long` (`version`, `dcid_len`) を抽出する。宛先 connection ID は、8 byte なら aux `dcid` (`id`) として抽出し、ほかの長さなら読み飛ばす。続けて aux `scid` (`len`) を抽出する。
- 帰結: 仕様は machine が抽出した位置の `scid` を読む。Go は walk の途中でその位置を stack slot に記録する (`quic-scid-len-behind-dcid`, `quic-scid-len-255-byte-dcid`)。`dcid.id` を読む atom は、ほかの長さでは false になる (`quic-dcid-id-20-bytes`)。`long_type` と `protected` は生の bit とする。QUIC v1 と v2 (RFC 9369) で packet type の番号が違い、Version Negotiation には type がなく、Version Negotiation と Retry には header protection がないためである。`fixed` bit は検査しない (RFC 9287) ので、`quic` は self-validating ではない。
- 省いたもの: 送信元 connection ID。8 byte のものを抽出すると、その途中で切れたパケットが、それを読まない filter でも `quic` に一致しなくなる (`quic-scid-truncated`)。8 byte 以外の宛先 connection ID、token、packet number、暗号化された部分も扱わない。
- 状態: 決定
- 反映先: `pkg/kunai/protocols/quic.p4`, vectors `quic-*`, `typ-quic-*`

## D-070: 親ごとの宣言と自己検証
- **論点** 一部のヘッダーを拒否する parser なら、任意の親の下でそのプロトコルを識別できるか。
- **決定** 子の側に、親になりうる層ごとの定数を要求する。選択肢の各層と、途中の層を省略したときの親も含める。Field を優先し、異なる親からの `NO_CHECK` では子の `requires` が空でなければその検査を使う。読めた値が条件から外れれば optional な子を読み飛ばす。Field で選んだ子のヘッダーに誤りがあればパケットを拒否する。自己辺は NoCheck のままで、終端の印を使える。
- **理由** parser だけで親子関係を推定すると、TCP の送信元ポートを内側の IP バージョンと誤認し、`tcp/geneve` なども許してしまう。組み合わせの宣言とパケットの識別方法を分ける。
- **帰結** IP と SRv6 はプロトコル番号 4 と 41、LLC は両 SAP と UI の制御値、Geneve は `protocol_type` で内側の IP を識別する。LLC 直下は IPv4 だけを扱う。MPLS、GTP-U、UDP 直下の IPv4 と IPv6 には `NO_CHECK` を宣言する。引用した IP の直前まで 2 語目を読むのは ICMP のタイプ 3 と 5、ICMPv6 のタイプ 2 だけである。VXLAN は Ethernet を運ぶ。
- **状態** 決定
- **反映先** `ProtocolSpec.SelectDispatch`、`Eval/Check.lean` の `checkEdge`、`Eval/Layer.lean` の `dispatch`、vectors `edge-*`、`*-under-mpls-*`。
- 引用パケットを読むほかのエラーのタイプは D-073 を参照。
- Geneve 直下の Ethernet は D-074 を参照。

## D-071: 暗号化しない ESP の中の IP (`esp` → `ipv4` / `ipv6`)
- **論点** NULL encryption (RFC 2410) の ESP は、トンネルモードなら内側のパケットを読める。しかし ESP のヘッダーには暗号の種類も中身のプロトコルも書かれていない。`next_header` は末尾にあり、その後ろの ICV の長さも分からない。
- **決定** UDP 直下と同じく、IPv4 と IPv6 に `NO_CHECK` を宣言する。内側の IP の parser が version を検査する。トランスポートモードの中身には宣言しない。TCP と UDP のヘッダーには識別できる値がない。
- **帰結** 暗号文の先頭 1 byte が version 4、IHL 5 以上と読めれば `esp/ipv4` に一致する (256 通りのうち 11)。`esp/ipv6` は 256 通りのうち 16 である。IV が乱数の AES-CBC では、これはパケットごとの確率になる。Linux の AES-GCM の IV は SA ごとの salt と sequence number の XOR なので、先頭の byte が変わらず、SA の全パケットが一致するか、1 つも一致しないかになる。`esp[spi == N]` でセキュリティアソシエーションを絞れる。SPI が分からなければ `where outer.total_length - inner.total_length < 80` で大半を除ける。ENCR_NULL_AUTH_AES_GMAC (RFC 4543) の 8 byte の IV は読み飛ばさない。
- **状態** 決定
- **反映先** `pkg/kunai/protocols/{esp,ipv4,ipv6}.p4`, vectors `edge-esp*`, `typ-esp-tcp`。

## D-072: NSH、MPLS、GRE のカプセル化
- **論点** NSH、MPLS、GRE を親のどのフィールドで識別するか。
- **決定** Geneve では EtherType で NSH (0x894F) と MPLS (0x8847) を識別する。NSH の `next_proto` が 4 なら次の NSH に進む (RFC 8300 §2.2)。IPv4、IPv6、SRv6、AH の直後ではプロトコル番号 137 が MPLS を表す (RFC 4023)。UDP の宛先ポートが 6635 なら MPLS (RFC 7510)、4754 なら GRE (RFC 8086) に進む。
- **帰結** 組み合わせごとに子に定数を 1 つ宣言する (D-070)。NSH の繰り返しでも、コンテキストを読んだ後に同じフィールドを検査する (D-037)。
- **状態** 決定
- **反映先** `pkg/kunai/protocols/{nsh,mpls,gre}.p4`、vectors `tunnelEdgeVectors`。

## D-073: ICMP エラーが引用するパケット
- **論点** Time Exceeded、Parameter Problem、ICMPv6 の Destination Unreachable では共通ヘッダーまでしか読んでいなかった。引用された IP パケットはその 4 バイト後に始まる。
- **決定** `icmp/ipv4` はタイプ 3、5、11、12 (RFC 792)、`icmp6/ipv6` はタイプ 1〜4 (RFC 4443 §3) で 2 語目まで読んでから IP に進む。未使用の語は ERSPAN の固定長部分と同様に `pkt.advance(32)` で読み飛ばす。Parameter Problem では `param.pointer` を ICMPv4 は 8 ビット、ICMPv6 は 32 ビットで読む。
- **帰結** ICMPv4 のタイプ 11、12 と ICMPv6 のタイプ 1、3、4 では、`icmp[type == 11]` のようなフィルタでも、キャプチャしたパケットに ICMP メッセージの先頭から 8 バイトが必要になる。
  IPv4 の全長や IPv6 のペイロード長を参照しないため、リンク層のパディングも数える。
  ICMP で終わるフィルタならヘッダーだけで一致する。既定の分岐は引き続き 4 バイトで受理する。
  これらのタイプでは、`icmp/ipv4[...]?` と `icmp6/ipv6[...]?` が、従来は不在とみなしていた引用パケットを読み取る。
  そのため、内側の IP ヘッダーが条件を満たさないとフィルタはパケットを拒否する。
- **状態** 決定
- **反映先** `pkg/kunai/protocols/{icmp,icmp6,ipv4,ipv6}.p4`、vectors `quoteVectors`、`icmp-default-other-type-4b`、`icmp6-default-other-type-4b`。

## D-074: Geneve 直下の Ethernet
- **論点** Geneve にはペイロードの種類を表す `protocol_type` があるにもかかわらず、`geneve/eth` は `NO_CHECK` を使っていた。
- **決定** 親にペイロードの種類を表すフィールドがあるときは常に子でそれを検査し、`NO_CHECK` はそのようなフィールドを持たない親だけに残す。`geneve/eth` には `geneve.protocol_type == 0x6558` (Transparent Ethernet Bridging、RFC 8926 §3.4) を要求し、`vxlan/eth` は `NO_CHECK` のままとする。
- **帰結** `protocol_type` が 0x6558 でない Geneve パケットは、IP を直接運ぶものやフィールドを 0 のまま送る実装を含め、`geneve/eth` に一致しなくなる。`udp/(vxlan|geneve)/eth` のように alternation の直後で検査が分岐する dispatch にも、`NO_CHECK` の選択肢を含められる。
- **状態** 決定
- **反映先** `pkg/kunai/protocols/eth.p4`、`pkg/kunai/resolve/layer.go`、`pkg/kunai/codegen/codegen.go`、vectors `edge-geneve-eth*`、`edge-alt-*geneve*eth*`。

## Go 側への issue 候補 (この作業では変更しない)

`fix/kunai-spec-conformance` で対応済みのものは ✅、残りは `issues/` に本文がある。

1. ✅ bpf_loop 経路の quantifier predicate が初回反復にしか適用されない (D-001): callback が毎反復 predicate を replay。
2. ✅ `README.ja.md:18` の例がコンパイルできない (D-003): 例を差し替え。量化 layer 以降の where field 参照自体は未実装のまま。
3. ✅ 同一 proto を含む alternation がロード時 "duplicate symbol" (D-004): ラベル名に layer Index を含めた。
4. ✅ `eth/ipv4?/tcp` が verifier で失敗する (D-017): 可変長 / self-validating な optional layer は `ErrNotImplemented` に。その後、親に dispatch 定数がある可変長 layer の `?` / `{0,1}` (`ipv6/srv6?`, `eth/ipv4?`, `ipv4/gre?`) は実装: parser machine の entry dispatch の失敗先を absent ラベルにし、dispatch は bounds / slot store / advance より前なので absent 経路は R4 と slot を触らない (vectors `quant-selfvalidating-broken`, `quant-opt-*`, `srv6-opt-*`, `gre-opt-*`, `srv6-all-absent-layer`)。親定数の無い self-validating layer の `?` (`mpls/ipv4?`、cascade の中で定数の無い runtime parent に当たる `ipv6/srv6?/ipv4?` も) は、parser の entry select が要求する primary field (`vocab.Requires`、Lean の `requires` と同じ出所) を layer を消費する前に probe する: select が reject する値なら miss で skip、読めなければ miss ではなく layer 自身の bounds check が reject (vectors `quant-selfvalidating-*`, `srv6-opt-then-ipv4-opt`)。可変長 layer の繰り返し (`{0,m>1}`, `*`) は未実装。
5. ✅ `{0,1}` が `ErrNotImplemented` (D-005): `{0,m}` (m ≤ 4) は `?` の peek 経路 + 静的 unroll。
6. ✅ 到達不能 chain `mpls{1,8}/mpls` に警告が無い (D-002): resolver が警告を出す。
7. ✅ `dsl-types.md` の記述 (D-004, D-015, D-021, D-022): `feat/lean-spec` で修正済。
8. ✅ bpf_loop 経路が反復途中の bounds 失敗を「停止」と扱う (D-005): dispatch 一致後の bounds 失敗は reject。
9. bpf_loop 経路の RangeMin 判定が VLAN (self-dispatch で停止) で 1 つずれていた (8 と同時に修正済 ✅)。

10. ✅ bpf_loop 経路が反復上限で chain-end 信号を要求しない (D-024): ループ後に最後の header の end 信号を要求 (`fix/kunai-spec-conformance-3`)。

11. ✅ 抽出されなかった option の field 参照が filter 全体を reject する (D-027): atom が false になるよう fail label を通した (`fix/kunai-spec-conformance-2`)。
12. ✅ 壊れた option 領域 (D-029): 2026-10-05 に仕様を改訂して解消: 宣言された option 領域の中で walk が失敗したら、その layer は option を持たないものとし chain は続く。Go も option を参照する filter で同じ扱いにした (mismatch 0)。
13. ✅ 静的 index が count を見ない・`!=` が範囲外で true (D-031): count source のある stack (srv6, SACK, RR) は #120、parser machine が push する stack (ipv6.exts, gtp.exts) は push 数を数える demand slot で #121。可変長 ext header の `exts[i]` は読む側で手前の entry を辿って位置を出す (`fix/kunai-spec-conformance-4`, vectors `ipv6-exts-index-after-long-ext`, `ipv6-exts-any-after-long-ext`)。可変長 entry への動的 index も、push 上限まで展開した walk を index の段で止めて読む (PR #131, vectors `ipv6-exts-dynamic-index-var-len*`, `gtp-ext-dynamic-index`)。 count field を持つ stack の動的 index と bracket の静的 index は 2026-10-10 の追記のとおり同じ guard に揃えた。
14. ✅ bracket predicate が write-back 前の値を見る (D-032): write-back を持つ proto は walk 後に評価。
15. ✅ `tcp.options.X.exists` を実装。
16. ✅ `eth/mpls*/ipv4/tcp` が ARP を accept する (D-034): skip された layer の後の dispatch は実行時の親に対して行う。1 つの optional は absent edge で grandparent に dispatch (#120)、連続する optional は各 optional の entry slot (不在 sentinel) を近い順に試す cascade で実行時の親を選ぶ (`fix/kunai-consecutive-optionals`, vectors `absent-consecutive-*`)。全候補で dispatch が同じ読みになる形 (`eth/qinq?/vlan?/ipv4`) は従来どおり静的 1 回。
17. ✅ (spec 側) Lean の bracket predicate が primary header の field しか型付けしなかった: `resolveBracket` で where と同じ規則 (T-FieldAux / T-FieldStackStatic、不在なら false、write-back 後の値) に拡張 (`fix/kunai-spec-conformance-4`, vectors `ipv6-exts-bracket-*`, `gtp-exts-bracket`)。Go は push 数で数える stack を index する bracket predicate を walk 後に評価し push count で guard する (write-back を持つ ipv6 は全 predicate を walk 後、持たない gtp はその predicate だけを walk 後に回し、他は walk 前のまま; vectors `gtp-exts-bracket`, `gtp-exts-bracket-absent`, `gtp-exts-bracket-mixed`)。固定長 layer の量化 (vlan, mpls) は反復ごとの replay で count が確定しないため `ErrNotImplemented` のまま (push-counted stack を持つのは可変長 layer だけなので、実際には当たらない)。可変長 layer の `{n,m}` は instance ごとに machine が走るので、instance ごとの count で guard する (19)。
18. ✅ 自己 edge の dispatch が前 header の chain-end 信号を見ない: `eth/mpls/mpls` が 1 label の stack で 2 枚目を ipv4 の先頭 4 byte から読んでいた。`genDispatch` が同一 proto の親に対して先に end 信号を検査する (PR #128, vectors `chain-mpls-self-edge-miss`, `quant-self-edge-opt`, `quant-self-edge-star`)。

19. ✅ self edge を持つ可変長 layer の繰り返し (`ipv4{1,2}`, `ipv4{0,2}`、m ≤ 4): instance ごとに parser machine を 1 つずつ出し、2 個目以降は前の instance の entry から self edge を dispatch する (`genStaticMachineChain`、PR の vector `bracket-opts-valid-repeated`)。bracket predicate は instance ごとに走り、where の参照は最後の instance を指す。`ipv4*` / `ipv4+` / `{n,}` と `{n,m}` (m ≤ 8) も同じ展開で実装した (2026-10-11、D-037 の追記)。

残: self edge の無い protocol の繰り返し (`srv6{0,2}`, `gre*`) は型エラー (D-037)。可変長 layer の繰り返しは 8 instance が実装上限。
