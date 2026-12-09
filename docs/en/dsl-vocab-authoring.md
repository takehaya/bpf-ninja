# Add a new protocol in P4: vocabulary authoring guide

Add one protocol definition file in p4lite, a strict subset of P4-16, to `pkg/kunai/protocols/*.p4`, and the protocol becomes usable as a layer name in the DSL. This is a hands-on guide, based on the implementation in `pkg/kunai/vocab/loader.go` and `pkg/kunai/vocab/parser_machine.go`, that covers how to write the file, every convention for consts, parser blocks and annotations, what the loader rejects, and how to test.

For how the loader reads these forms, see [The vocabulary loader and the test infrastructure](./internals/kunai-vocab-and-testing.md); for how the codegen handles the eight mechanisms for variable-length structures, see [`dsl-internals.md` §6](./dsl-internals.md); for the formal EBNF of p4lite, see [`dsl-grammar.md`](./dsl-grammar.md).

## Contents

1. [Quick start](#1-quick-start)
2. [File conventions](#2-file-conventions)
3. [What p4lite accepts and rejects](#3-what-p4lite-accepts-and-rejects)
4. [Header declarations](#4-header-declarations)
5. [Const declarations whose names carry meaning](#5-const-declarations-whose-names-carry-meaning)
6. [Parser blocks become running code](#6-parser-blocks-become-running-code)
7. [Choose a mechanism for a variable-length structure](#7-choose-a-mechanism-for-a-variable-length-structure)
8. [@kunai_* annotations](#8-kunai_-annotations)
9. [What the loader and the codegen reject](#9-what-the-loader-and-the-codegen-reject)
10. [Tests and checklist](#10-tests-and-checklist)
11. [Example: adding WireGuard](#11-example-adding-wireguard)

## 1. Quick start

A protocol with a fixed-length header that its parent identifies by a field takes these five steps.

```p4
// pkg/kunai/protocols/foo.p4
header foo_h {              // ← primary header 名は <ファイル名>_h 固定
    bit<8>  version;
    bit<8>  flags;
    bit<16> reserved;
}

// foo は UDP dport==4444 で識別 (Field dispatch)
const bit<16> KUNAI_FOO_UDP_DPORT = 4444;

parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

The primary header must be named `<file name>_h`, and `foo` is identified by UDP `dport==4444` (a Field dispatch).

1. Put the file above at `pkg/kunai/protocols/foo.p4`. `//go:embed *.p4` picks it up, so a rebuild is all it takes to load it.
2. Run `go test ./pkg/kunai/...` and check that the vocabulary loads and the existing tests still pass.
3. Run `make p4c-check` and check that the real p4c can parse it too. CI runs the same check.
4. Add one expression to `dslEntryExprs` in `internal/program/load_dsl_test.go`, and check with `make test-bpf` that it passes the real verifier.
5. Run `make lean-vocab` and `make docs-update`, and commit the updated `spec/lean/Kunai/VocabData.lean` and `docs/ja/cli/generated/protocols.md` with it. Both are generated from the `.p4` files, and CI checks that they match the generated output.

You can now write `eth/ipv4/udp/foo` in the DSL. The `dport==4444` check is emitted automatically from the dispatch const.

## 2. File conventions

| Item | Convention |
|---|---|
| Location | `pkg/kunai/protocols/<name>.p4`. One protocol per file; subdirectories are not read |
| Protocol name | The file name without `.p4`, in lowercase. It becomes the DSL layer name: for `mpls.p4`, you write `eth/mpls/ipv4` |
| Primary header | A header declaration named `<name>_h` is required. Without it the loader rejects the file |
| Auxiliary headers | Any number can be written in the same file, for options, extension headers and stack elements. Duplicate names are rejected |
| Const prefix | Every const is self-prefixed, that is, starts with `<NAME in uppercase>_`. Violations are rejected |
| Inclusion | `//go:embed *.p4` in `protocols/embed.go` adds the file to the build automatically |
| P4-16 compatibility | The file must pass `p4c --parse-only`. `make p4c-check` verifies this, and CI gates on it. The only kunai extensions are annotations and `extern ParserCounter`, both within standard P4-16 |

## 3. What p4lite accepts and rejects

p4lite is a hand-written parser for a strict subset of P4-16, in `pkg/kunai/vocab/p4lite/`. It accepts these constructs:

- `header H { bit<N> f; ... }`, where N is 1..2048
- `const bit<N> X = <int>;` and `const bool X = true;`
- `parser P(packet_in pkt, out H hdr, out H2[N] stack) { state ... }`. At most one parser block per file
- Statements inside a state: `pkt.extract(<out>)`, `pkt.extract(<stack>.next)`, the three templates of `pkt.advance(...)` (§7.1), and `set` and `decrement` of a ParserCounter
- `transition accept;`, `transition reject;`, `transition <state>;` and `transition select(...) { ... }`. A select tuple has at most 3 keys
- The declaration `extern ParserCounter { ... }`, and instantiation inside a parser with `ParserCounter() pc;`
- Structured annotations `@name[k=v, ...]`, on headers, parsers and parser parameters

These constructs are rejected even though they are valid P4-16:

- `action` / `table` / `control` / `apply`, and any `extern` other than ParserCounter
- Positional annotations `@name(arg, arg)`. Only the structured key-value form is accepted
- Arbitrary expressions, assignments and `verify()`. Statements are limited to the templates above

For the full list of differences from P4-16, see [The vocabulary loader and the test infrastructure](./internals/kunai-vocab-and-testing.md).

## 4. Header declarations

```p4
header mpls_h {
    bit<20> label;
    bit<3>  tc;
    bit<1>  s;
    bit<8>  ttl;
}
```

- Fields are a list of `bit<N> name;`, with names made of lowercase letters, underscores and digits.
- The bits of all fields must add up to a multiple of 8, that is, the header must be byte-aligned. This applies not only to the primary header but also to auxiliary headers that are extracted or used as stack elements.
- DSL predicates such as `mpls[label==100]` and `where ipv4.ttl < 5` use the field names declared here as they are. The codegen handles the masks and shifts of sub-byte fields such as `bit<20> label`, so write the fields plainly, following the wire layout.

Auxiliary headers come in three kinds: a single aux such as GTP's `gtp_opt_h`, a stack element such as IPv6's `ipv6_ext_h` or SRv6's `srv6_seg_h`, and a TLV option such as TCP's `tcp_opt_mss_h`. §7 explains how to use each.

## 5. Const declarations whose names carry meaning

The loader's `vocab/loader.go::classifyConsts` classifies consts by the pattern of their names. `<SELF>` is the file name in uppercase; `<PARENT>` is the parent protocol name in uppercase, a single token without underscores; `<FIELD>` is the name of a field of the parent's primary header in uppercase, which may contain underscores.

`KUNAI_` marks an inter-layer dispatch. Put `KUNAI_` on dispatch consts that move from a parent layer to this one (Field / NoCheck / self-dispatch), and not on value-only consts or structural consts. A value-only const is the value of a select match itself, such as a routing_type, an option kind or a next-header type, whose parent is a phantom parent rather than a real protocol. Examples are `SRV6_ROUTING_TYPE`, `IPV4_OPT_RR` and `IPV6_NH_FRAGMENT`. They are only folded into the select arms of the parser block and are not dispatch edges, so they carry no prefix. Structural consts such as `<SELF>_MAX_DEPTH` / `<SELF>_CHAIN_END_<FIELD>` / `<SELF>_OPT_*` carry no prefix either. The loader enforces this convention: a const with the shape of a dispatch (Field / NO_CHECK to a real parent) but without `KUNAI_` is an error, and so is a const with `KUNAI_` whose parent is not a protocol.

| Pattern | Type | Meaning |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `bit<N>` | Field dispatch. When the parent's `field` has this value, expand as this protocol |
| `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT[_NAME]` | `bit<N>`, same width as the base | An additional accepted value for the same edge. It is merged into the base's `AltValues`, and matching any of them expands the layer. `<NAME>` describes where the value comes from; when there are several, tell them apart by name. A missing base, a different width, a duplicate value or the numbered form `_ALT<n>` is a load error. Example: `KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY = 8472` (the legacy Linux port used by Cilium / flannel) |
| `KUNAI_<SELF>_<PARENT>_NO_CHECK` | `bool`, always true | NoCheck dispatch. A blind cast without a check |
| `<SELF>_MAX_DEPTH` | `bit<N>`, 1..64 | The iteration limit of bpf_loop-based constructs such as chain quantifiers and parser self-loops. 8 if not declared |
| `<SELF>_CHAIN_END_<FIELD>` | `bit<N>` | The chain end condition. At most one per protocol. `<FIELD>` must exist in the primary header |
| `<SELF>_OPT_FLAGS_BYTE_OFFSET` | `bit<N>` | The position of the flag byte for a flag-triggered optional (§7.6). Must be within the primary header |
| `<SELF>_OPT_TRIGGER_<NAME>` | `bit<N>`, range (0, 0xFF] | A flag bit mask. Always paired with `OPT_LEN_<NAME>` |
| `<SELF>_OPT_LEN_<NAME>` | `bit<N>`, greater than 0 | The number of bytes to advance when the trigger is set |

A child can declare only one Field dispatch under a given parent. Write other values of the same field as `_ALT_<NAME>`.

If another child declares the same value of the same field of the same parent, it is a load error. Packets with that value would match both children, so in an alternation or an optional layer only the child written first would be taken, and the later child would be hidden without notice. Values, including `_ALT_` values, are compared regardless of their declared width. Self edges to the parent itself are compared too; NO_CHECK dispatches, which have no value, are not. Two protocols that you want to tell apart under the same value should be merged into one protocol and distinguished by predicates.

The following families have been removed, and the loader rejects them with an error:

- Replace the `*_SANITY_*` family with self-validation in the parser block, `transition select(<field>) { ...; default: reject; }` (§6.2).
- Replace the `<SELF>_HDRLEN_*` family with `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` in the parser block (§7.1).

### 5.1 Field dispatch

```p4
// ipv4 は eth または vlan 経由で来るとき、親の ethertype が 0x0800
const bit<16> KUNAI_IPV4_ETH_ETHERTYPE  = 0x0800;
const bit<16> KUNAI_IPV4_VLAN_ETHERTYPE = 0x0800;
const bit<16> KUNAI_IPV4_QINQ_ETHERTYPE = 0x0800;
```

When ipv4 comes after eth or vlan, the parent's ethertype is 0x0800.

- Make the bit width match the declared width of the parent field: `bit<16>` for `ethertype`.
- Write the value as you read it, without byte-swapping. Converting to network order is the codegen's job.
- With several parents, declare a separate const for each parent, one per line as above, even when the value is the same.
- A layer right after an alternation such as `(ipv4|ipv6)/tcp` needs one dispatch const for each alternative. If the consts agree across the alternatives, the codegen emits a single check; if the field or the value differs but every alternative is a Field dispatch, it emits a per-alternative diverged dispatch.

### 5.2 NoCheck dispatch

```p4
const bool KUNAI_ETH_VXLAN_NO_CHECK = true;   // VXLAN inner Ethernet
const bool KUNAI_MPLS_MPLS_NO_CHECK = true;   // MPLS label stack (区切り無し)
```

The MPLS label stack has no separator.

This is the last resort when there is no identifying field at the boundary with the parent. It trusts only the order the user wrote in the one-liner and casts blindly. Only `= true` is valid; declaring `false` is not allowed.

### 5.3 Self-dispatch for chain quantifiers

`KUNAI_<SELF>_<SELF>_*` is read from the second iteration of `+` / `*` / `{n,m}` onward. Self-dispatch is also an inter-layer dispatch edge, so it takes `KUNAI_`.

```p4
const bit<16> KUNAI_VLAN_VLAN_ETHERTYPE = 0x8100;  // inner VLAN は ethertype 再一致で識別
const bool    KUNAI_MPLS_MPLS_NO_CHECK  = true;    // label に区切りが無いので blind
```

An inner VLAN is identified by matching the ethertype again; MPLS labels have no separator, so the dispatch is blind.

A protocol without a self-dispatch cannot be chained with a quantifier. When a field value can signal the end of the chain, also declare `CHAIN_END`, like this.

```p4
const bit<1> MPLS_CHAIN_END_S = 1;   // bottom-of-stack ビット
```

### 5.4 Choose a dispatch type

The order of preference is Field > NoCheck > SelfValidating. The resolver prefers the const-based forms over self-validation in the parser block.

1. If the parent has a field that names the next protocol, use Field.
2. If the parent has none but your own primary header has an identifying field, such as the version of IPv4 / IPv6, the routing_type of SRv6 or the msg_type of WireGuard, self-validate in the parser block (§6.2). No const is needed.
3. If there is neither, as with the inner Ethernet of an encapsulation, use NO_CHECK.

Without any of these forms, the resolver rejects the expression with `no dispatch constant for ...`.

## 6. Parser blocks become running code

A parser block is not just a declaration. The loader's `vocab/parser_machine.go::buildParseStateMachine` lowers it to a state machine, and the codegen turns that into eBPF that actually runs. The only exception is the minimal form below.

### 6.1 The trivial fixed-length form without validation

```p4
parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

A form with one state that extracts the primary header and accepts is classified as trivial. No parser machine is built, and the layer takes the fast fixed-length path with only a bounds check and a fixed advance. Always write fixed-length protocols in this form.

### 6.2 Self-validation

```p4
parser SRv6Parser(packet_in pkt, out srv6_h hdr, ...) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.routing_type) {
            SRV6_ROUTING_TYPE: walk;     // routing_type 4 で SRH 確定
            default:           reject;   // それ以外は不一致
        }
    }
    ...
}
```

Routing type 4 confirms an SRH; anything else does not match.

When the `transition select(<primary field>)` of the start state has `default: reject`, the resolver synthesizes `DispatchSelfValidating` and allows the chain even without a dispatch const on the parent side. The reject check runs at run time. To accept several values, list the cases, as in `1: accept; 2: accept; ...`.

A `transition select` without `default` also rejects implicitly. The P4-16 spec leaves this case unspecified, but the codegen fixes it to reject for determinism.

### 6.3 Statements in a state body

| Statement | Meaning | Restrictions |
|---|---|---|
| `pkt.extract(<out>)` | Takes in an aux or the primary header and advances R4 | The header must be byte-aligned. The same aux cannot be extracted in several states |
| `pkt.extract(<stack>.next)` | Pushes one element onto a stack | At most one push per state |
| `pkt.advance(...)` | Skips bytes. The three templates are in §7.1 | An advance driven by a primary field cannot share a state with an extract, so put it in its own state. Advances driven by an aux, a lookahead or a literal can share it |
| `pc.set(...)` / `pc.decrement(...)` | ParserCounter operations (§7.8) | The field that `set` reads must be in the primary header |

Within one state, write `extract`, then counter operations, then `advance`, as a rule.

- A constant `decrement` does not depend on order, so it can also come after `advance`.
- A counter operation that reads a `lookahead` or a header field is evaluated before the cursor moves. This is the same in inline states and in loop callbacks.
- The following are rejected as unsupported. Split the state when you need them.
  - An `extract` after an `advance` or a counter operation
  - A field-dependent counter operation after an `advance`
  - A field-dependent `advance` in the same state as another `advance`
- Even in a parser with a single state, extra counter operations and `advance` are not dropped.

### 6.4 Keys of transition select

The keys are a tuple of at most 3. A key can be one of three kinds:

- A field of an extracted header, `hdr.<field>` or `<stack>.last.<field>`. When it is used for aux gating, it must fit within a single byte.
- `pkt.lookahead<bit<N>>()`, which peeks at the first N unconsumed bits. N is 8, 16 or 24.
- `<counter>.is_zero()`, which tests whether a ParserCounter is used up. Its case values are `true` or `false`.

A case value is an integer literal, a named const declared in the same file, the wildcard `_`, or a bool. Range matches cannot be written. A named const gives the identifying value a name, so you can define a value-only const (§5) and write, as srv6.p4 does, `SRV6_ROUTING_TYPE: walk;` with a comment that cites the RFC. When you write an integer literal inline, leave a comment that gives the source of the value.

## 7. Choose a mechanism for a variable-length structure

For a variable-length or polymorphic protocol, choose a mechanism from the table below. Their handling in the codegen is described as Mechanisms 1 to 8 in [`dsl-internals.md` §6.5](./dsl-internals.md). This section shows only what to write in the vocabulary.

| Structure | Mechanism | Example |
|---|---|---|
| A fixed header and an opaque trailer whose length comes from a length field | §7.1 variable trailer | The length of nsh. The data_offset of tcp and the ihl of ipv4 do not use this mechanism; they put the length of the option area into the ParserCounter of §7.7 and §7.8 |
| A sequence of identical headers without separators, made explicit by the user with `+` | §7.2 chain self-loop | mpls |
| A chain of extension headers of the same shape that steps itself by a next field | §7.3 parser self-loop | ipv6 ext, gtp ext |
| A list of evenly spaced elements, pushed one at a time while a ParserCounter counts them | §7.4 element-driven stack walk | srv6 segments |
| A single optional gated by flags | §7.5 gated single aux | gtp opt |
| A list of optionals whose lengths are set per flag bit | §7.6 flag-triggered | gre |
| A list of TLV options dispatched by a kind byte | §7.7 TLV options walk | tcp options |
| A TLV walk that ends when a byte counter runs out | §7.8 ParserCounter walk | ipv4 options |

As an exclusivity rule, the OPT_* const family (§7.6) and a non-trivial parser block cannot be used in the same file. The loader's `validateLayoutExclusivity` rejects the combination. The codegen gives priority to the parser machine, and the rule prevents OPT_* from being silently ignored.

Mind the minimum kernel too. The self-loops and chain quantifiers of §7.2 / §7.3 / §7.7 / §7.8 compile to `bpf_loop`, so they need Linux 5.17 or later. A chain of trivial layers and §7.1 / §7.5 / §7.6 only also runs on older kernels.

### 7.1 The three `pkt.advance` templates for a variable trailer

Only these three forms of advance can be written as statements; arbitrary expressions are not parsed.

```p4
pkt.advance(64);                                            // (a) literal: 固定 bit 数 (8 の倍数、> 0)
pkt.advance(((bit<32>)(hdr.ihl - 5)) << 5);                 // (b) field 減算形: (F - K) * 2^(S-3) byte
pkt.advance(((bit<32>)(hdr.hdr_ext_len & 0x0F)) << 6);      // (b') field mask 形: (F & MASK) * 2^(S-3) byte
pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); // (c) lookahead 形: 覗いた byte 値 * 2^(S-3) byte
```

The forms are: (a) a literal, a fixed number of bits (a multiple of 8, greater than 0); (b) field subtraction, (F - K) * 2^(S-3) bytes; (b') a field mask, (F & MASK) * 2^(S-3) bytes; and (c) a lookahead, the peeked byte value * 2^(S-3) bytes.

The restrictions are in `buildAdvance*` in `parser_machine.go`.

- In (b) and (b'), `F` must be a field within one byte; it cannot cross a byte boundary. `-K` and `&MASK` cannot be combined.
- The codegen can advance only by whole bytes, so the shift needs `S >= 3`.
- In (c), the lookahead width M is a multiple of 8, and the slice `[hi:lo]` must be exactly 8 bits and start on a byte boundary.
- The mask also serves the verifier. Capping the value, as with `& 0x0F`, lets the verifier prove a static bound. ipv6.p4 uses a cap for the same purpose in `@kunai_variable_tail[..., mask=0xff]` (§8). For examples of raw advances, see the comments in ipv4.p4 / tcp.p4.
- An advance of form (b) on the primary header assumes that R4 is fixed at the end of the primary header, so it cannot be in the same state as the extract. Put it in its own state.

### 7.2 MPLS-style chain self-loop

The vocabulary needs only consts, and the parser block stays trivial. Declare the self-dispatch `KUNAI_MPLS_MPLS_NO_CHECK` and the structural consts `MPLS_MAX_DEPTH` and `MPLS_CHAIN_END_S` as in §5. Only when the user writes a quantifier without an upper bound or with one above 4, such as `mpls+` or `mpls{1,8}`, does the codegen fall back to bpf_loop. With an upper bound of 4 or less, as in `mpls{1,3}`, it unrolls statically.

### 7.3 IPv6-ext-style parser self-loop

This form pushes one element with `extract(<stack>.next)` and steps itself by referring to the previous element with `<stack>.last`.

```p4
parser IPv6Parser(packet_in pkt, out ipv6_h hdr, out ipv6_ext_h[8] exts) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.version, hdr.next_header) {
            (6,  0): parse_ext;
            (6, 44): parse_ext;
            (6, 60): parse_ext;
            (6,  _): accept;
            default: reject;
        }
    }
    state parse_ext {
        pkt.extract(exts.next);                  // push (1 state 1 push)
        transition select(exts.last.next_header) {
            0:  parse_ext;                       // self-loop
            44: parse_ext;
            60: parse_ext;
            default: accept;
        }
    }
}
```

- The loop limit is `<SELF>_MAX_DEPTH`; the stack capacity does not double as the limit. The loader requires the capacity to be at least "the number of states that push × (1 + `<SELF>_MAX_DEPTH`)", and otherwise fails to load with `the parser can push N entries onto X but it holds M`. Without a `<SELF>_MAX_DEPTH` declaration the default of 8 applies, so even with a single push the capacity must be 9. ipv6.p4 declares `IPV6_MAX_DEPTH = 4`, so the required capacity is 5, which fits in `[8]`.
- If the element header has a variable-length tail, put `@kunai_variable_tail` on the header (§8).
- To make the last next_header of the chain count for the parent's dispatch, use `@kunai_writeback` (§8).

### 7.4 SRv6-style element-driven stack walk

The SRv6 segment list is expressed as an element-driven walk that seeds a ParserCounter with the number of segments and pushes one element at a time. The bundled srv6.p4 uses none of `@kunai_layout` / `@kunai_stack_count` / `@kunai_variable_tail`. The loader and the codegen derive both the number of elements and the position of the next header from the shape of this walk.

```p4
parser SRv6Parser(packet_in pkt,
                    out srv6_h        hdr,
                    out srv6_seg_h[8] segments) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        // セグメント数 = last_entry + 1 で counter を seed
        // (RFC 8754: last_entry は最後のセグメントの index)
        pc.set((bit<8>)(hdr.last_entry + 1));
        transition select(hdr.routing_type) {
            SRV6_ROUTING_TYPE: walk;     // routing_type 4 で SRH 確定
            default:           reject;
        }
    }
    state walk {
        transition select(pc.is_zero()) {
            true:  accept;
            false: consume_seg;
        }
    }
    state consume_seg {
        pkt.extract(segments.next);      // 16 byte を 1 個 push
        pc.decrement(1);                 // 1 要素ぶん減らす
        transition walk;
    }
}
```

The counter is seeded with the number of segments, `last_entry + 1` (in RFC 8754, `last_entry` is the index of the last segment). Each `consume_seg` pushes one 16-byte segment and decrements the counter by one element.

- The bare-cast add form `pc.set((bit<8>)(hdr.<F> + K))` (scale=1) makes the walk element-driven. The counter drops by 1 for each pushed segment, so the loader derives the number of elements for `any` / `all` from the seed field `last_entry` and the addend `+1`. `@kunai_stack_count` is not needed.
- The same count also determines the position of the next header. After the walk converges, the codegen re-anchors R4 at `layer_entry + 8 + (last_entry+1)*16`. This uses the property that, in an SRH without TLVs, the end of the segment list is the start of the next header (RFC 8754).
- `consume_seg` pushes onto the stack, so `@kunai_layout` is not needed either. The base of the stack follows from the layer-entry offset of the push state (= `sizeof(srv6_h)` = 8).
- Chaining past an SRH with TLVs is not supported. R4 stops at the end of the segment list, so if you chain another layer after an SRH with trailing TLVs such as Padding or HMAC, as in `eth/ipv6/srv6/tcp`, the next header is not reached. TLV support is optional in RFC 8754 Section 2, so this limit conforms to the standard. Segment references such as `srv6.segments[N]` and `any` / `all` work correctly with or without trailing TLVs.
- `routing_type 4` is named by the value-only const `SRV6_ROUTING_TYPE`. Its parent, `ROUTING`, is a phantom parent, so it has no `KUNAI_`. See §5 for details. The loader only folds it into the select arm and does not treat it as a dispatch edge.

### 7.5 GTP-style gated single aux

```p4
state start {
    pkt.extract(gtp);
    transition select(gtp.e, gtp.s, gtp.pn) {
        (0, 0, 0): accept;        // 全 bit 0 → optional 無し
        default:   parse_opt;     // どれか立っていれば aux あり
    }
}
state parse_opt {
    pkt.extract(opt);
    ...
}
```

If all bits are 0 there is no optional part; if any is set, the aux is present.

In the MVP, the loader's `computeAuxLayouts` and `computeAuxGating` recognize only two gating forms:

1. The default→aux form. As in the GTP example above, there is exactly one explicit case, with all values 0, and default points to the aux state.
2. The explicit form. The only explicit case points to the aux state, with a single key and a concrete value.

The gating keys are fields of the primary header, and all keys must fit within the same byte. Any other form is an error, rather than being silently accepted as an aux that is always present.

### 7.6 GRE-style flag-triggered optional

Keep the parser block trivial and declare the layout with the OPT_* consts of the table in §5. P4-16 `select` can only match on equality and cannot express a bit test, which is why only this family is driven by consts. See also the comments in gre.p4.

```p4
const bit<8> GRE_OPT_FLAGS_BYTE_OFFSET = 0;     // flag byte の位置 (primary 内)
const bit<8> GRE_OPT_TRIGGER_C         = 0x80;  // bit mask
const bit<8> GRE_OPT_LEN_C             = 4;     // 立っていたら 4 byte 進む
const bit<8> GRE_OPT_TRIGGER_K         = 0x20;
const bit<8> GRE_OPT_LEN_K             = 4;
```

The first const is the position of the flag byte (within the primary header); a set bit advances 4 bytes.

The declaration order is the order of appearance on the wire, and the codegen advances in this order. Always pair TRIGGER and LEN by NAME.

### 7.7 TCP-style TLV options walk

This is a list of TLVs dispatched by a kind byte. `IsMultiStateLoopEntry` defines the requirements of the shape:

- The entry state, such as `parse_options`, has an empty body and only a `transition select`.
- The select key is `pkt.lookahead<bit<N>>()` alone, `<counter>.is_zero()` alone, or a tuple of the two. N is 8, 16 or 24.
- Each case leads to accept / reject or to a sibling state that returns to the entry. A sibling either returns directly, or validates a field of the header it extracted with a `select`, going to the entry when it is valid and to `default: reject;` when it is not.

Siblings are written in three patterns. The following is an excerpt of `tcp.p4`; `pc` is the ParserCounter that tracks the remaining bytes of the TCP options (§7.8). `pkt.extract(mss)` advances by the declared header length (4 bytes) but does not guarantee that `mss.length` in the packet is 4, so the `select` that follows validates it.

```p4
state parse_mss {                             // (1) extract + 長さ検証
    pkt.extract(mss);
    pc.decrement(4);
    transition select(mss.length) {
        4: parse_options;
        default: reject;
    }
}
state parse_nop {                             // (2) 固定スキップ形
    pkt.advance(8);
    pc.decrement(1);
    transition parse_options;
}
state parse_sack {                            // (3) advance-only 形
    pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]);
    pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3);
    transition parse_options;
}
```

The three patterns are (1) extract plus length validation, (2) a fixed skip, and (3) advance only.

(3) is the dispatched-but-not-extracted form. If you name the state `parse_<aux name>`, the loader associates the kind value of the dispatch case with an out parameter such as `out tcp_opt_sack_h sack`, and the DSL can refer to `tcp.options.SACK.kind` and the like even without an extract. A slot prelude records R3 on entry to the state as the option base. This form is easier on the verifier than an extract paired with a field-driven advance. For details, see the comment on `parse_sack` in tcp.p4.

For an option followed by an array of fixed-length elements, such as SACK blocks or IPv4 RR addresses, declare a stack that is only declared, such as `out tcp_sack_block_h[4] blocks`. The loader's `resolveOwnedStacks` automatically binds it to its owner: a state with one extract and one advance driven by that aux, or an advance-only `parse_<aux>` state. The DSL reaches it with a five-part path such as `tcp.options.SACK.blocks[0].left`.

The DSL reference name is `<proto>.options.<OUT_PARAM name>.<field>`. `@kunai_option_segment` changes the segment name `options`. Out parameter names are resolved case-insensitively, so the DSL can use uppercase names such as `MSS` and `SACK`.

### 7.8 IPv4-style ParserCounter walk

This form, compatible with Tofino TNA, ends the walk by the number of remaining trailer bytes. The vocabulary needs the following extern declaration.

```p4
extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser IPv4Parser(packet_in pkt, out ipv4_h hdr, ...) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set(((bit<8>)(hdr.ihl - 5)) << 5);   // 残 trailer byte 数 (§7.1 と同じ cast-shift 形)
        transition select(hdr.version) {
            4:       walk;
            default: reject;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _):   accept;          // counter 枯渇 → 終了
            (false, 0):   accept;          // EOL
            (false, 1):   parse_nop;
            (false, 148): parse_router_alert;
            (false, _):   reject;
        }
    }
    state parse_nop { pkt.advance(8); pc.decrement(1); transition walk; }
    ...
}
```

`pc.set` takes the number of remaining trailer bytes, in the same cast-shift form as §7.1. When the counter runs out, the walk ends.

The argument of `decrement` has three forms: a literal, `pc.decrement(4)`; an aux field, `pc.decrement(opt.length)`; and a lookahead slice, `pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0])`. The aux field form is limited to byte-aligned 8-bit fields, and the primary header cannot be used. `set` reads only fields of the primary header.

## 8. @kunai_* annotations

All annotations are written in the structured form `@name[k=v, ...]`. Unknown annotation names are ignored as reserved for the future, but unknown keys of a known annotation are rejected, so that a typo does not silently become a no-op. The header and parser annotations are defined in `vocab/header_annotations.go`.

| Annotation | Where | Keys | Use |
|---|---|---|---|
| `@kunai_variable_tail` | header | `len_field` required, `scale` required and a power of 2, `mask`, `shift`, `base`, `min_total` | A variable tail: after the extract, advance a further `(field value [& mask] [>> shift]) * scale - min_total + base` bytes. `min_total` subtracts the fixed part when the length field gives the total length including it (`ext_length` × 4 of gtp_ext_h). If the scaled value is less than `min_total`, the header is malformed and is rejected. `len_field` is a field within one byte |
| `@kunai_writeback` | header | `source` required, `parent=proto.field` required | Shows the `source` byte of a stack element as the value of a field of the parent header to later dispatch, where clauses and bracket predicates, so that dispatch uses the final value of the chain, as with the next_header of ipv6 ext. The value is kept in a per-layer stack slot; the packet is not modified. Both fields are byte-aligned 8-bit fields |
| `@kunai_option_segment` | parser | `name` required | Changes the DSL option segment name from `options` |
| `@kunai_option_region` | parser | `on_fault` required (`skip` / `fail`) | What happens when parsing fails inside a region whose length the header declares (a walk bounded by a counter). A region without the annotation is treated as `skip`, except that a region not counted in bytes is a loader error, as described below. `skip`: the layer has no aux from that walk and moves past the declared length; `<proto>.<option segment>.valid` reads the failure. `fail`: the packet is rejected. A walk whose region is not declared in bytes (a counter of elements) cannot be `skip` in the current implementation and needs an explicit `fail` (spec D-029). A region is recognized as a multi-state loop whose select ends with `counter.is_zero()` and whose other branches all return to the loop (the counter is set from a header field in the entry state); a single-state counter loop is not a region. Putting the annotation on a parser without a region, writing it twice, or using an unknown key is a loader error. A `fail` region is walked even when the filter does not read it, which adds instructions |
| `@kunai_layout` | parser parameter `out X[N]` | `after` required; the value is `primary` or the name of another stack | Anchors the base offset of a declare-only stack. Required for a top-level stack that is never pushed. Not used by the bundled vocabulary at present (SRv6 moved to the element-driven walk of §7.4, where the base follows from the push state), but the loader still supports it |
| `@kunai_stack_count` | parser parameter `out X[N]` | `field` required, `offset` | Gives the run-time number of elements for `any` / `all` quantifiers as the value of the primary `field` plus `offset`. `field` is a byte-aligned 8-bit field. Not used by the bundled vocabulary at present (SRv6 moved to deriving the number of elements from the parser counter), but the loader still supports it, and an explicit declaration takes precedence over the count derived from a counter |
| `@kunai_dispatch_require` | A base Field dispatch const | `field` required, `mask` required and non-zero | In addition to the dispatch value matching, requires every bit of `mask` to be set in the `field` of the parent's primary header (`field & mask == mask`). Use it to tell apart two formats that the value alone cannot distinguish, by a flag of the parent. The requirement applies to the `_ALT_` values too. `field` must be byte-aligned and 32 bits or less (the codegen can read 8, 16 and 32 bits), and `mask` must fit the width of the field. Putting it on an `_ALT_` const, a NO_CHECK or an unprefixed const is a loader error. It is defined by `dispatchRequiredMask` in `vocab/loader.go` |

For usage examples, see ipv6.p4, which uses `variable_tail` and `writeback`. An example of `@kunai_dispatch_require` is in erspan.p4: it requires `mask=0x1000` (the sequence-number bit) in the GRE `flags`, which excludes type I, which uses the same protocol type 0x88BE. `@kunai_layout` / `@kunai_stack_count` have no users in the bundled vocabulary at present, but the loader still interprets both annotations.

## 9. What the loader and the codegen reject

After you write a vocabulary, `go test ./pkg/kunai/vocab/...` is the first gate. The tables below list typical errors and how to fix them. First, the errors from the loader in `vocab/loader.go`.

| Gist of the error | Cause and fix |
|---|---|
| `missing primary header "<name>_h"` | The primary header name does not match the file name |
| `const "X" must begin with "<SELF>_"` | The self-prefix is missing |
| `const "X" does not match <SELF>_{...} or KUNAI_<SELF>_{...}` | The name does not match any pattern. A typical cause is an underscore in `<PARENT>` |
| `... is an inter-layer dispatch edge — prefix it with KUNAI_` / `... is an inter-layer dispatch edge, prefix it with KUNAI_` | A dispatch shape (Field / NO_CHECK to a real parent) without the prefix. Add `KUNAI_` (§5) |
| `KUNAI_ marks an inter-layer dispatch edge ... drop the KUNAI_ prefix for a value-only select-match const` | A const with `KUNAI_` whose parent is not a protocol (routing_type, option kind and so on). Remove `KUNAI_` (§5) |
| `uses the SANITY family, which has been removed` | Rewrite it as self-validation in the parser block (§6.2) |
| `HDRLEN_* const family is no longer supported` | Rewrite it with a `pkt.advance` template (§7.1) |
| `duplicate const "X"` / `duplicate header "X"` / `duplicate protocol "X"` | A duplicate declaration. It is gated twice so that it also fails in a vendored environment without p4c |
| `dispatch consts "X" and "Y" both dispatch under "p"` | One child declared two Field dispatches under the same parent. Keep one; write other values of the same field as `_ALT_<NAME>` (§5) |
| `dispatch const "X" claims p.f == v, which "Y" in ... already claims` | Another child declares the same value of the same parent field. Change one of the values, or merge them into one protocol and tell them apart with predicates (§5) |
| `@kunai_dispatch_require is valid only on a base field dispatch const, not "X"` | The annotation is on an `_ALT_` const, a NO_CHECK or an unprefixed const. Move it to the base Field dispatch const (§8) |
| `dispatch requirement on "X" references unknown field` / `needs a byte-aligned parent field of at most 32 bits` / `dispatch requirement mask ... does not fit` | The `field` of `@kunai_dispatch_require` is not in the parent's primary header, is not byte-aligned or is wider than 32 bits, or the `mask` exceeds the width of the field (§8) |
| `declares both a non-trivial parser block and OPT_TRIGGER_*` | §7.6 and a parser machine are mutually exclusive. Use one of them |
| `OPT_TRIGGER_X declared without matching OPT_LEN_X` | TRIGGER and LEN must be paired. The reverse is checked too |
| `MAX_DEPTH ... exceeds cap 64` | The loader's limit is 64. The codegen handles chain iterations and single-state self-loops only up to 32, so see also the table further below. Considering the verifier's instruction budget, a single-digit value is recommended |
| `top-level declare-only aux stack "X" has no @kunai_layout` | Appears when you use a top-level stack that is never pushed. Add `@kunai_layout[after=primary]` (§8). A form that pushes with `consume_seg`, like SRv6 (§7.4), never gets this error |
| `CHAIN_END const "X" references unknown field` | `<FIELD>` is not in the primary header |
| `@kunai_option_region is missing required key on_fault` / `on_fault must be skip or fail` / `given twice` | As §8 says, write `on_fault=skip` or `on_fault=fail` in the annotation, exactly once |
| `@kunai_option_region on a parser with no header-bounded region` | The annotation is on a parser without a region. Remove it, as §8 explains |
| `the region walked by state "X" is not counted in bytes` / `the counter "C" that ends the region ... is not set in the parser's entry state` | A region whose failures cannot be `skip`. As §8 and spec D-029 describe, decrement the counter in bytes and set it in the entry state, or add `@kunai_option_region[on_fault=fail]` |

Next, the errors from the parser machine in `vocab/parser_machine.go`.

| Gist of the error | Cause and fix |
|---|---|
| `parser blocks declared; MVP supports at most one` | At most one parser block |
| `parser "P" has N states; MVP cap is 16` | The limit on the number of states |
| `transition select has N keys; MVP cap is 3` | At most 3 keys. Split the tuple |
| `` `pkt.lookahead<bit<N>>()` select keys must be 8, 16, or 24 bits `` | A lookahead key is 8, 16 or 24 bits. For other widths, slice in the argument of `pkt.advance`, or extract a header first |
| `state "X" pushes N stack entries; MVP allows at most one` | One push per state |
| `state "X" mixes pkt.extract with primary-targeted pkt.advance` | Move the primary-driven advance to its own state |
| `aux "X" extracted by multiple states` | Extract each aux in exactly one state |
| `state "X" is reachable at two distinct byte offsets` | The static offset is ambiguous. Review the state graph |
| `aux gating shape unsupported` / `keys span multiple bytes` | Use one of the two MVP forms of §7.5 |
| `has no start state` | The `state start` that P4-16 requires is missing |

Finally, the errors from the resolver and the codegen when a DSL expression is compiled.

| Gist of the error | Cause and fix |
|---|---|
| `no dispatch constant for "foo" under "udp"` | Declare one of the forms of §5.4. As a const, `KUNAI_FOO_UDP_<FIELD\|NO_CHECK>` |
| `repeated foo needs a dispatch constant under itself` | A quantifier that can repeat two or more times (`+`, `*`, `{n,m}` with an upper bound of 2 or more) needs a self-dispatch. Declare `KUNAI_FOO_FOO_*` as §5.3 and spec D-037 describe. A protocol without a self-dispatch can take at most `?` |
| `alternation alts disagree on dispatch for "tcp"` | Dispatches that differ between alternatives are allowed in themselves. The error appears when an alternative that is not a Field dispatch is mixed in, so declare a Field const for every alternative |
| `parser machine P self-loop depth N exceeds cap M` / `multi-state self-loop depth N exceeds cap M` | Lower `<SELF>_MAX_DEPTH`. The default is 8; a single-state self-loop allows up to 32, and a multi-state loop such as a TLV walk, which iterates `MAX_DEPTH` + 1 times, allows up to 63 |
| `chain "foo" max iterations N exceeds verifier-safe cap 32` | `foo+` / `foo*` iterate `<SELF>_MAX_DEPTH` times, and the limit is 32. Lower `<SELF>_MAX_DEPTH`, or make the bound explicit with `foo{n,m}` |

## 10. Tests and checklist

```bash
# 1. vocab がロードでき、resolver / codegen の既存テストが緑のまま (root 不要)
go test ./pkg/kunai/...

# 2. packet-level の意味検証 (root 必要、BPF_PROG_TEST_RUN)
#    gopacket でフレームを組み、DSL が accept/reject を正しく出すかを実カーネルで確認
sudo env "PATH=$PATH" "HOME=$HOME" "GOPATH=$(go env GOPATH)" "GOMODCACHE=$(go env GOMODCACHE)" \
    go test -v ./pkg/kunai/dsltest/

# 3. 実 verifier 通過 (host 込み)。新プロトコルの式を
#    internal/program/load_dsl_test.go の dslEntryExprs に足してから:
make test-bpf

# 4. カーネル matrix (CI は 6.1 / 6.6 / 6.12 / 6.15 / 6.18 / 7.0 / 7.1 / 7.2 / 7.3-rc4)。特に bpf_loop を使う形
#    (§7.3 / §7.7 / §7.8) は古いカーネルの 1M insn 予算に当たりやすいので必須
vimto -kernel :6.6 exec -- go test -v -count 1 -timeout 5m ./internal/program/ -run TestBpf

# 5. 本物の p4c で parse できるか (docker 必要、CI ゲート)
make p4c-check

# 6. .p4 から生成するファイルを更新する (CI ゲート)
#    spec/lean/Kunai/VocabData.lean と docs/ja/cli/generated/protocols.md
make lean-vocab
make docs-update
```

The steps are:

1. Check that the vocabulary loads and the existing resolver and codegen tests still pass (no root needed).
2. Check the meaning at the packet level (root needed, `BPF_PROG_TEST_RUN`): build frames with gopacket and check on a real kernel that the DSL accepts and rejects correctly.
3. Check that it passes the real verifier, including the host, after adding expressions for the new protocol to `dslEntryExprs` in `internal/program/load_dsl_test.go`.
4. Run the kernel matrix (CI uses 6.1 / 6.6 / 6.12 / 6.15 / 6.18 / 7.0 / 7.1 / 7.2 / 7.3-rc4). This is required in particular for forms that use bpf_loop (§7.3 / §7.7 / §7.8), which easily hit the 1M instruction budget of older kernels.
5. Check that the real p4c can parse it (needs Docker; a CI gate).
6. Update the files generated from the `.p4` files, `spec/lean/Kunai/VocabData.lean` and `docs/ja/cli/generated/protocols.md` (a CI gate).

Here is the checklist before release:

- [ ] The primary header is named `<file name>_h`, and every header is byte-aligned
- [ ] A dispatch const with `KUNAI_` is declared for each parent. A self-validating parser or NO_CHECK also works, but NO_CHECK is the last resort
- [ ] If quantifiers must work, a self-dispatch is declared, with CHAIN_END and MAX_DEPTH as needed
- [ ] Variable-length parts use one of the eight mechanisms of §7, without mixing OPT_* and a parser machine
- [ ] The mask of `pkt.advance` gives the verifier a static bound (§7.1)
- [ ] Expressions are added to `dslEntryExprs`, and both accept and reject cases are added to dsltest
- [ ] `make p4c-check` passes
- [ ] `make lean-vocab` and `make docs-update` have been run, and the generated diff is committed
- [ ] Following the style of the existing .p4 files, comments cite the RFCs or 3GPP documents that are the sources of the identifying values and the layout
- [ ] The protocol is added to the protocol list in `docs/ja/dsl-usage.md`

`WantInsns` in `internal/program/filterset_test.go` pins instruction counts and is updated only when the codegen itself changes. If adding a vocabulary alone moves an existing pin, it is an unintended side effect; find out why.

## 11. Example: adding WireGuard

This example adds a protocol over UDP that also self-validates that msg_type is one of 1..4.

```p4
// pkg/kunai/protocols/wg.p4
//
// WireGuard transport (https://www.wireguard.com/protocol/).
// 全 message type 共通の先頭 4 byte: type (1 byte) + reserved (3 byte)。
header wg_h {
    bit<8>  msg_type;
    bit<24> reserved;
}

// 慣習的な listen port で識別する Field dispatch。この検査は
// eth/ipv4/udp/wg と書いたとき必ず emit される点に注意。WireGuard の
// ように port が運用で変わるプロトコルでは、Field dispatch を宣言せず
// 自己検証 (下記 parser block) だけに頼る選択もある。
const bit<16> KUNAI_WG_UDP_DPORT = 51820;

// 自己検証: msg_type 1..4 (handshake init / response / cookie / data)
// 以外は reject。これにより資格のある親の下なら dispatch const 無し
// でも chain を許可される (DispatchSelfValidating)。
parser WgParser(packet_in pkt, out wg_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.msg_type) {
            1:       accept;
            2:       accept;
            3:       accept;
            4:       accept;
            default: reject;
        }
    }
}
```

The comments in the file say:

- Every message type starts with the same 4 bytes: type (1 byte) and reserved (3 bytes).
- The Field dispatch identifies WireGuard by its customary listen port. This check is always emitted when you write `eth/ipv4/udp/wg`. For a protocol such as WireGuard, whose port changes with the deployment, you can also choose to declare no Field dispatch and rely only on the self-validation in the parser block.
- The self-validation rejects anything but msg_type 1..4 (handshake init / response / cookie / data). Under an eligible parent, this allows the chain even without a dispatch const (`DispatchSelfValidating`).

Check it as follows.

```bash
go test ./pkg/kunai/vocab/... ./pkg/kunai/resolve/...   # ロード + 解決
make p4c-check                                          # P4-16 互換
```

The first command checks loading and resolution; the second checks P4-16 compatibility.

Add the following to `dslEntryExprs` in `internal/program/load_dsl_test.go`.

```go
"eth/ipv4/udp/wg",
"eth/ipv4/udp/wg where wg.msg_type == 4",
```

Pass the verifier with `make test-bpf`, and add accept / reject tests that build frames with gopacket to `pkg/kunai/dsltest/`. Follow the pattern of the existing `runner_test.go`. You can then write `bpf-ninja -i eth0 'eth/ipv4/udp/wg where wg.msg_type == 1'`.

## Related documents

- [The vocabulary loader and the test infrastructure](./internals/kunai-vocab-and-testing.md): the processing order of the loader, the classification of consts, the differences between p4lite and P4-16, and `make p4c-check`
- [`dsl-internals.md` §6](./dsl-internals.md): how the codegen handles the eight mechanisms for variable-length structures
- [`dsl-grammar.md`](./dsl-grammar.md): the formal EBNF of filter expressions and p4lite
- [`dsl-usage.md`](./dsl-usage.md): the CLI guide for users, including the list of supported protocols
