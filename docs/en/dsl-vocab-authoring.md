# Add a new protocol in P4: vocabulary authoring guide

Add a single protocol definition file in p4lite, a strict subset of P4-16, to `pkg/kunai/protocols/*.p4`. The protocol then becomes available as a layer name in the DSL. This hands-on guide is based on the implementation in `pkg/kunai/vocab/loader.go` and `pkg/kunai/vocab/parser_machine.go`. It covers how to write the file, all the conventions for consts, parser blocks, and annotations, what the loader, resolver, and codegen reject, and how to test.

For how the loader reads these forms, see [The vocabulary loader and the test infrastructure](./internals/kunai-vocab-and-testing.md). For how the codegen handles the eight mechanisms for variable-length structures, see [Read the Kunai compiler pipeline (§6)](./dsl-walk.md#6-walk-variable-length-layers). For p4lite's formal EBNF, see [DSL grammar](./dsl-grammar.md).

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

To add a protocol with a fixed-length header that its parent identifies by a field, follow these five steps.

```p4
// pkg/kunai/protocols/foo.p4
header foo_h {              // ← the primary header must be named <file name>_h
    bit<8>  version;
    bit<8>  flags;
    bit<16> reserved;
}

// foo is identified by UDP dport==4444 (Field dispatch)
const bit<16> KUNAI_FOO_UDP_DPORT = 4444;

parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

1. Place the file shown above at `pkg/kunai/protocols/foo.p4`. `//go:embed *.p4` picks it up, so a rebuild is all it takes to load it.
2. Run `go test ./pkg/kunai/...` and confirm that the vocabulary loads and the existing tests still pass.
3. Run `make p4c-check` and confirm that the real p4c can parse it too. CI runs the same check.
4. Add an expression to `dslEntryExprs` in `internal/program/load_dsl_test.go`, and use `make test-bpf` to confirm that it passes the real verifier.
5. Run `make lean-vocab` and `make docs-update`, and commit the updated `spec/lean/Kunai/VocabData.lean`, `docs/ja/cli/generated/protocols.md` and `docs/en/cli/generated/protocols.md` with it. All of them are generated from the `.p4` files, and CI checks that they match the generator's output.

You can now write `eth/ipv4/udp/foo` in the DSL. The `dport==4444` check is emitted automatically from the dispatch const.

## 2. File conventions

| Item | Convention |
|---|---|
| Location | `pkg/kunai/protocols/<name>.p4`. One protocol per file; subdirectories are not read |
| Protocol name | The file name without `.p4`, in lowercase. It becomes the DSL layer name: for `mpls.p4`, you write `eth/mpls/ipv4` |
| Primary header | A header declaration named `<name>_h` is required. Without it, the loader rejects the file |
| Auxiliary headers | You can write any number of them in the same file, for options, extension headers, and stack elements. The loader rejects duplicate names |
| Const prefix | Every const is self-prefixed, that is, starts with `<NAME in uppercase>_`. The loader rejects violations |
| Inclusion | `//go:embed *.p4` in `protocols/embed.go` adds the file to the build automatically |
| P4-16 compatibility | The file must pass `p4c --parse-only`. `make p4c-check` verifies this, and CI gates on it. The only kunai extensions are annotations and `extern ParserCounter`, both of which are within standard P4-16 |

## 3. What p4lite accepts and rejects

p4lite is a hand-written parser for a strict subset of P4-16 and lives in `pkg/kunai/vocab/p4lite/`. It accepts these constructs:

- `header H { bit<N> f; ... }`, where N is 1..2048
- `enum bit<N> E { A = <int>, ... }`, the P4-16 serializable enum, where N is 1..64. It can be the type of a header field (§4)
- `const bit<N> X = <int>;`, `const bool X = true;` / `false;`, general tuple constants `const tuple<T1, ...> X = { v1, ... };` (where each `T` is `bool`, `bit<N>`, or a declared `enum`), and parent-field dispatch expressions `const bool KUNAI_<SELF>_<PARENT> = <expr>;` (§5.1)
- `parser P(packet_in pkt, out H hdr, out H2[N] stack) { state ... }`. A file may contain at most one parser block
- Statements inside a state: `pkt.extract(<out>)`, `pkt.extract(<stack>.next)`, the three templates of `pkt.advance(...)` (§7.1), and `set` and `decrement` of a ParserCounter
- `transition accept;`, `transition reject;`, `transition <state>;` and `transition select(...) { ... }`. A select tuple holds at most 3 keys
- The declaration `extern ParserCounter { ... }` and instantiation inside a parser as `ParserCounter() pc;`
- Structured annotations `@name[k=v, ...]` on headers, parsers and parser parameters

These constructs are rejected even though they are valid P4-16:

- `action` / `table` / `control` / `apply`, and instantiating any `extern` other than `ParserCounter` inside a parser block. Top-level `extern` declarations are accepted with any name and their bodies are skipped
- Positional annotations `@name(arg, arg)`; only the structured key-value form is accepted
- Arbitrary expressions, assignments and `verify()`. Statements are limited to the templates above

For the full list of differences from P4-16, see [The vocabulary loader and the test infrastructure (§2.9)](./internals/kunai-vocab-and-testing.md#29-check-the-relation-to-p4-16).

## 4. Header declarations

```p4
header mpls_h {
    bit<20> label;
    bit<3>  tc;
    bit<1>  s;
    bit<8>  ttl;
}
```

- Fields are written as `bit<N> name;`, and names use lowercase letters, underscores and digits.
- The bits of all fields must add up to a multiple of 8, so the header must be byte-aligned. This holds for the primary header and for auxiliary headers that are extracted or used as stack elements.
- DSL predicates such as `mpls[label==100]` and `where ipv4.ttl < 5` use the field names declared here directly. The codegen handles the masks and shifts for sub-byte fields such as `bit<20> label`, so write fields plainly to match the wire layout.

To name the values of a field, declare a P4-16 serializable enum above the header and use it as the field's type. No annotation of our own is needed.

```p4
enum bit<8> icmp_type_t {
    ECHO_REPLY   = 0,
    DEST_UNREACH = 3,
    ECHO_REQUEST = 8,
}

header icmp_h {
    icmp_type_t type;
    bit<8>      code;
    bit<16>     checksum;
}
```

- The field takes the enum's width, and the wire layout is the same as with `bit<N>`.
- In the DSL the member names are the named constants of that field: `icmp[type == ECHO_REQUEST]`, `where tcp.flags & SYN != 0`.
- The names belong only to fields of that enum type. Another field, or the enum of another protocol, can use the same name.
- For a flags field, make each member's value a bit mask. `tcp_flags_t` in `tcp.p4` declares `SYN = 0x002`.
- Every member needs a value. The valueless `enum E { A, B }`, an empty enum, two members of one name and a value too wide for the enum are rejected.
- One enum can type several fields. `gtp.p4` uses `gtp_ext_type_t` for `gtp_opt_h.next_ext` and `gtp_ext_h.next_ext`.

A member name cannot be `_`, a P4-16 keyword such as `in` and `int`, or a word of the Kunai filter language.
The words of the filter language are `and`, `or`, `not`, `in`, `any`, `all`, `where`, `capture`, `headers`, `action`, `true`, `false`, `exists` and `valid`.
A where clause would read such a word as syntax.

The name of an enum is unique among the headers, enums, consts, externs and parsers of the file.

Take the values from the RFC or the IANA registry, and cite the source in the comment above the enum.

Auxiliary headers come in three kinds: single aux headers, stack elements, and TLV options. Examples are GTP's `gtp_opt_h`, IPv6's `ipv6_ext_h` or SRv6's `srv6_seg_h`, and TCP's `tcp_opt_mss_h`. §7 explains how to use each kind.

## 5. Const declarations whose names carry meaning

The loader's `vocab/loader.go::classifyConsts` classifies consts by the pattern of their names. `<SELF>` is the file name in uppercase. `<PARENT>` is the parent protocol name in uppercase, a single token without underscores. `<FIELD>` is the name of a field in the parent's primary header, in uppercase, and may contain underscores.

`KUNAI_` marks an inter-layer dispatch. Put `KUNAI_` on dispatch consts that move from a parent layer to this one (Field / NoCheck / self-dispatch). Do not put it on value-only or structural consts.

A value-only const is the value of a select match itself, such as a routing_type, an option kind, or a next-header type. Its parent is a phantom parent rather than a real protocol. Examples are `SRV6_ROUTING_TYPE`, `IPV4_OPT_RR`, and `IPV6_NH_FRAGMENT`. They are only folded into parser select arms, not turned into dispatch edges, so they carry no prefix. Structural consts such as `<SELF>_MAX_DEPTH`, `<SELF>_CHAIN_END_<FIELD>`, and `<SELF>_OPT_*` carry no prefix either.

The loader enforces this convention. A const shaped like a dispatch to a real parent (Field / NO_CHECK) without `KUNAI_` is an error. A const with `KUNAI_` whose parent is not a protocol is also an error.

| Pattern | Type | Meaning |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `bit<N>` | Single-value Field dispatch. When the parent's `field` has this value, expand as this protocol |
| `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT[_NAME]` | `bit<N>`, same width as the base | An extra accepted value for the same edge, merged into the base's `AltValues` so matching any of them expands the layer. `<NAME>` says where the value comes from and keeps multiple entries distinct. A missing base, a different width, a duplicate value, or the numbered form `_ALT<n>` is a load error. For example, `KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY = 8472` is the legacy Linux port used by Cilium / flannel |
| `KUNAI_<SELF>_<PARENT>` | `bool` (expression) | Expression-based Field dispatch. Write comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`), bit masks (`&`), and boolean operators (`&&`, `||`, `!`, `()`) against the parent's primary header fields. Ranges, multi-field AND, OR branches, and masked checks fit in one declaration (§5.1) |
| `KUNAI_<SELF>_<PARENT>_NO_CHECK` | `bool`, always true | Skip the parent field check. The child may identify itself (§5.2) |
| `<SELF>_MAX_DEPTH` | `bit<N>`, 1..64 | The iteration limit for bpf_loop-based constructs such as chain quantifiers and parser self-loops. Defaults to 8 when not declared |
| `<SELF>_CHAIN_END_<FIELD>` | `bit<N>` | The chain end condition. At most one per protocol, and `<FIELD>` must exist in the primary header |
| `<SELF>_OPT_FLAGS_BYTE_OFFSET` | `bit<N>` | The position of the flag byte for a flag-triggered optional (§7.6). It must lie within the primary header |
| `<SELF>_OPT_TRIGGER_<NAME>` | `bit<N>`, range (0, 0xFF] | A flag bit mask. Always paired with `OPT_LEN_<NAME>` |
| `<SELF>_OPT_LEN_<NAME>` | `bit<N>`, greater than 0 | The number of bytes to advance when the trigger is set |
| `<SELF>_<NAME>` | `tuple<T1, ...>` | An unprefixed value-only tuple constant. It can be named directly in a multi-key `transition select(k1, k2, ...)` case arm |

A child may declare only one Field dispatch under a given parent. Write other values of a single field as `_ALT_<NAME>`, or use `const bool KUNAI_<SELF>_<PARENT> = <expr>;` when the edge needs ranges, multiple fields, masks, or OR branches.

Two children under the same parent cannot have overlapping Field dispatches. If both can match the same packet (including `_ALT_` values, ranges, or masks), loading fails. A packet matching both children would silently pick only the first in an alternation or optional layer. Self edges to the parent itself are compared too; NO_CHECK dispatches carry no condition and are not. To tell two protocols apart under the same parent condition, merge them into one protocol and distinguish them by predicates.

The following families and annotations have been removed, and the loader rejects them:

- Replace the `*_SANITY_*` family with self-validation in the parser block, `transition select(<field>) { ...; default: reject; }` (§6.2).
- Replace the `<SELF>_HDRLEN_*` family with `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` in the parser block (§7.1).
- Replace `@kunai_dispatch_require` with a boolean dispatch expression `const bool KUNAI_<SELF>_<PARENT> = <expr>;` (§5.1).

### 5.1 Field dispatch

```p4
// When ipv4 comes after eth or vlan, the parent's ethertype is 0x0800
const bit<16> KUNAI_IPV4_ETH_ETHERTYPE  = 0x0800;
const bit<16> KUNAI_IPV4_VLAN_ETHERTYPE = 0x0800;
const bit<16> KUNAI_IPV4_QINQ_ETHERTYPE = 0x0800;

// Ranges, multi-field checks, masks, and OR use a boolean const expression (erspan.p4)
const bool KUNAI_ERSPAN_GRE = (gre.flags & 0x1000) == 0x1000
                           && (gre.protocol_type == 0x88BE || gre.protocol_type == 0x22EB);
```

- For a single-value `const bit<N>`, match the bit width to the declared width of the parent field: `bit<16>` for `ethertype`.
- Write values as you read them, without byte-swapping. Converting to network order is the codegen's job.
- In `const bool KUNAI_<SELF>_<PARENT> = <expr>;`, you can use `==`, `!=`, `<`, `<=`, `>`, `>=`, `&`, `&&`, `||`, `!`, and `()`. It supports byte-aligned 8/16/24/32-bit parent primary fields and sub-byte fields inside a 4-byte window.
- Operator precedence follows P4-16, where `&` binds tighter than comparisons. The loader normalizes expressions to DNF (at most 64 clauses) and rejects unsatisfiable or always-true expressions. Use `NO_CHECK` for an unconditional edge.
- With several parents, declare a separate const for each parent, one per line as above, even when the condition is the same.
- A layer right after an alternation such as `(ipv4|ipv6)/tcp` needs one dispatch const for each alternative. If the clauses and parent-tail bit positions and widths agree across alternatives, the codegen emits a single check. If the checks differ, the matched alternative selects a parent field check, a probe of the child, or no check (§5.2).

### 5.2 NoCheck dispatch

```p4
const bool KUNAI_IPV4_MPLS_NO_CHECK = true;   // IPv4 version
const bool KUNAI_ETH_VXLAN_NO_CHECK = true;   // VXLAN inner Ethernet
const bool KUNAI_MPLS_MPLS_NO_CHECK = true;   // MPLS label stack (no separator)
```

Use `NO_CHECK = true` when the payload can follow this parent but no parent field identifies it.
The loader rejects `false`.
For `mpls/ipv4?`, the IPv4 parser requires version 4, so a different version skips the optional layer.
In `vxlan/eth`, Ethernet has no such check and the filter trusts the declared order.
That makes `vxlan/eth?` a type error.

A self edge keeps plain NoCheck dispatch even if the parser validates its header.
For `mpls/mpls?`, the previous label's end bit tells the filter when to stop.

### 5.3 Self-dispatch for chain quantifiers

`KUNAI_<SELF>_<SELF>_*` is read from the second iteration of `+` / `*` / `{n,m}` onward. Self-dispatch is also an inter-layer dispatch edge, so it takes `KUNAI_`.

```p4
const bit<16> KUNAI_VLAN_VLAN_ETHERTYPE = 0x8100;  // inner VLAN: matched by the ethertype again
const bool    KUNAI_MPLS_MPLS_NO_CHECK  = true;    // labels have no separator, so blind
```

A protocol without a self-dispatch cannot be chained with a quantifier. When a field value can signal the end of the chain, also declare `CHAIN_END`, like this.

```p4
const bit<1> MPLS_CHAIN_END_S = 1;   // bottom-of-stack bit
```

### 5.4 Choose a dispatch type

Declare a constant in the child's file for every allowed parent, including each possible parent when a layer is optional.
For example, `udp/gtp?/ipv4` needs both `KUNAI_IPV4_GTP_NO_CHECK` and `KUNAI_IPV4_UDP_NO_CHECK`.
A missing declaration produces `no dispatch constant for ...`.

1. Use Field when the parent identifies the payload, as with Geneve's `protocol_type`. Field takes precedence over NoCheck.
2. Otherwise, declare `NO_CHECK` and use the child's parser to check an identifying field when available (§6.2).
3. Without either check, reserve `NO_CHECK` for a known payload such as Ethernet inside VXLAN.

## 6. Parser blocks become running code

The loader's `vocab/parser_machine.go::buildParseStateMachine` lowers a parser block to a state machine, and the codegen turns that into eBPF that runs. The only exception is the minimal form below.

### 6.1 The trivial fixed-length form without validation

```p4
parser FooParser(packet_in pkt, out foo_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

A form with one state that extracts the primary header and accepts is classified as trivial. No parser machine is built; the layer takes the fast fixed-length path with only a bounds check and a fixed advance. Always write fixed-length protocols in this form.

### 6.2 Self-validation

```p4
parser SRv6Parser(packet_in pkt, out srv6_h hdr, ...) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.routing_type) {
            SRV6_ROUTING_TYPE: walk;     // routing_type 4 confirms an SRH
            default:           reject;   // anything else does not match
        }
    }
    ...
}
```

The start state's `transition select` can require one or more values of a primary field.
For example, list the accepted cases and end with `default: reject`.
On a declared `NO_CHECK` edge from a different protocol, this yields `DispatchSelfValidating`.
An optional layer skips a readable value outside that set.
If a Field dispatch already selected the header, the same failure rejects the packet, even for `srv6?`.

At least one primary field must be constrained in every non-rejecting case.
The cases `(1, _): accept;` and `(_, 1): accept;` constrain no common field, so they cannot detect absence.
A field overwritten in the start state does not count.

A `transition select` without `default` also rejects implicitly. The P4-16 spec leaves this case unspecified, but the codegen fixes it to reject for determinism.

### 6.3 Statements in a state body

| Statement | Meaning | Restrictions |
|---|---|---|
| `pkt.extract(<out>)` | Consumes an aux or the primary header and advances R4 | The header must be byte-aligned. When several states extract the same aux, a filter reads the last one the packet reached |
| `pkt.extract(<stack>.next)` | Pushes one element onto a stack | At most one push per state |
| `pkt.advance(...)` | Skips bytes. The three templates are in §7.1 | An advance driven by a primary field cannot share a state with an extract, so put it in its own state. Advances driven by an aux, a lookahead or a literal can share it |
| `pc.set(...)` / `pc.decrement(...)` | ParserCounter operations (§7.8) | `set` reads a field of at most one byte. Every path to the state must have extracted its header |

Within one state, the rule is to write `extract`, then counter operations, then `advance`.

- A constant `decrement` does not depend on order, so it can also come after `advance`.
- A counter operation that reads a `lookahead` or a header field is evaluated before the cursor moves. The same holds in inline states and in loop callbacks.
- The following are rejected as unsupported. Split the state when you need them.
  - An `extract` after an `advance` or a counter operation
  - A field-dependent counter operation after an `advance`
  - A field-dependent `advance` in the same state as another `advance`
- Even in a parser with a single state, extra counter operations and `advance` are not dropped.

### 6.4 Keys of transition select

The keys form a tuple of at most 3. A key is one of three kinds:

- A field of an extracted header, `hdr.<field>` or `<stack>.last.<field>`. For aux gating, it must fit within a single byte.
- `pkt.lookahead<bit<N>>()`, which peeks at the first N unconsumed bits. N is 8, 16 or 24.
- `<counter>.is_zero()`, which tests whether a ParserCounter is exhausted. Its case values are `true` or `false`.

The first case that matches is taken. `default` matches everything, so a case behind it has no effect.

A `<counter>.is_zero()` key must be the only key of its select. The one exception is the entry state of a TLV loop (§7.7), where one lookahead key can follow it. To test a counter and a field, use two states.

A case value is an integer literal, a named const declared in the same file, an enum member of the form `<enum>.<MEMBER>`, the wildcard `_`, or a bool. When the key field has an enum type, write the member, as `gtp.p4` does with `gtp_ext_type_t.NONE: accept;`. You cannot write range matches. A named const gives the identifying value a name: define a value-only const (§5) and write `SRV6_ROUTING_TYPE: walk;`, as srv6.p4 does, with a comment that cites the RFC. When you write an integer literal inline, leave a comment that gives the source of the value.

An enum member fits a key of its own enum, or a `bit<N>` key of the enum's width.
On any other key, and on a `<counter>.is_zero()` key, the loader rejects it.
A number must fit the key's width, and `true` or `false` goes only with a `<counter>.is_zero()` key, which otherwise takes only the wildcard `_`; the loader rejects other arms.

## 7. Choose a mechanism for a variable-length structure

For a variable-length or polymorphic protocol, choose a mechanism from the table below. The codegen handles them as described under Mechanisms 1 to 8 in [Read the Kunai compiler pipeline (§6.5)](./dsl-walk.md#65-the-eight-vocabulary-mechanisms-from-the-generators-side). This section shows only what to write in the vocabulary.

| Structure | Mechanism | Example |
|---|---|---|
| A fixed header and an opaque trailer whose length comes from a length field | §7.1 variable trailer | The length of nsh. The data_offset of tcp and the ihl of ipv4 do not use this mechanism; they put the length of the option area into the ParserCounter of §7.7 and §7.8 |
| A sequence of identical headers without separators, made explicit by the user with `+` | §7.2 chain self-loop | mpls |
| A chain of extension headers of the same shape that advances itself through a next field | §7.3 parser self-loop | ipv6 ext, gtp ext |
| A list of evenly spaced elements, pushed one at a time while a ParserCounter counts them | §7.4 element-driven stack walk | srv6 segments |
| A single optional gated by flags | §7.5 gated single aux | gtp opt |
| A list of optionals whose lengths are set per flag bit | §7.6 flag-triggered | gre |
| A list of TLV options dispatched by a kind byte | §7.7 TLV options walk | tcp options |
| A TLV walk that ends when a byte counter runs out | §7.8 ParserCounter walk | ipv4 options |

The OPT_* const family (§7.6) and a non-trivial parser block are mutually exclusive within a file. The loader's `validateLayoutExclusivity` rejects the combination. The codegen gives the parser machine priority, so the rule keeps OPT_* from being silently ignored.

Keep the minimum kernel in mind as well. The self-loops and chain quantifiers of §7.2 / §7.3 / §7.7 / §7.8 compile to `bpf_loop`, so they need Linux 5.17 or later. A chain of trivial layers, or §7.1 / §7.5 / §7.6 alone, also runs on older kernels.

### 7.1 The three `pkt.advance` templates for a variable trailer

Only these three advance forms can be written as statements; the parser does not accept arbitrary expressions.

```p4
pkt.advance(64);                                            // (a) literal: fixed bit count (multiple of 8, > 0)
pkt.advance(((bit<32>)(hdr.ihl - 5)) << 5);                 // (b) field subtraction: (F - K) * 2^(S-3) bytes
pkt.advance(((bit<32>)(hdr.hdr_ext_len & 0x0F)) << 6);      // (b') field mask: (F & MASK) * 2^(S-3) bytes
pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); // (c) lookahead: peeked byte value * 2^(S-3) bytes
```

The restrictions are in `buildAdvance*` in `parser_machine.go`.

- In (b) and (b'), `F` must be a field within one byte; it cannot cross a byte boundary. `-K` and `&MASK` cannot be combined.
- The codegen can advance only by whole bytes, so the shift needs `S >= 3`. A step can be at most 512 bytes, so `S <= 12`.
- In (c), the lookahead width M is a multiple of 8 and at most 4096 (the 512-byte window a filter reads). The slice `[hi:lo]` must be exactly 8 bits and start on a byte boundary.
- The mask also helps the verifier. Capping the value, as with `& 0x0F`, lets the verifier prove a static bound. ipv6.p4 uses a cap for the same purpose in `@kunai_variable_tail[..., mask=0xff]` (§8). For examples of raw advances, see the comments in ipv4.p4 / tcp.p4.
- An advance of form (b) on the primary header cannot share a state with an extract. Put it in its own state. It may follow another variable-length skip. The field may also belong to an aux header extracted earlier (`target` is then the aux).

### 7.2 MPLS-style chain self-loop

The vocabulary needs only consts, and the parser block stays trivial. Declare the self-dispatch `KUNAI_MPLS_MPLS_NO_CHECK` and the structural consts `MPLS_MAX_DEPTH` and `MPLS_CHAIN_END_S` as in §5. The codegen falls back to bpf_loop only when the user writes a quantifier with no upper bound or one above 4, such as `mpls+` or `mpls{1,8}`. With an upper bound of 4 or less, as in `mpls{1,3}`, it unrolls statically.

### 7.3 IPv6-ext-style parser self-loop

This form pushes one element with `extract(<stack>.next)` and advances by referring to the previous element with `<stack>.last`.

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

- The loop limit is `<SELF>_MAX_DEPTH`; the stack capacity is not the limit. The loader requires the capacity to be at least "the number of states that push × (1 + `<SELF>_MAX_DEPTH`)", and otherwise fails to load with `the parser can push N entries onto X but it holds M`. Without a `<SELF>_MAX_DEPTH` declaration, the default of 8 applies, so even with a single push the capacity must be 9. ipv6.p4 declares `IPV6_MAX_DEPTH = 4`, so the required capacity is 5, which fits in `[8]`.
- If the element header has a variable-length tail, put `@kunai_variable_tail` on the header (§8).
- To make the last next_header of the chain count for the parent's dispatch, use `@kunai_writeback` (§8).

### 7.4 SRv6-style element-driven stack walk

The SRv6 segment list is an element-driven walk that seeds a ParserCounter with the number of segments and pushes one element at a time. The bundled srv6.p4 uses none of `@kunai_layout` / `@kunai_stack_count` / `@kunai_variable_tail`. The loader and the codegen derive both the number of elements and the position of the next header from the shape of this walk.

```p4
@kunai_option_region[on_fault=fail]      // required for a count of elements (§8)
parser SRv6Parser(packet_in pkt,
                    out srv6_h        hdr,
                    out srv6_seg_h[8] segments) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        // Seed the counter with the segment count, last_entry + 1
        // (RFC 8754: last_entry is the index of the last segment)
        pc.set((bit<8>)(hdr.last_entry + 1));
        transition select(hdr.routing_type) {
            SRV6_ROUTING_TYPE: walk;     // routing_type 4 confirms an SRH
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
        pkt.extract(segments.next);      // push one 16-byte segment
        pc.decrement(1);                 // count down one element
        transition walk;
    }
}
```

The bare-cast add form `pc.set((bit<8>)(hdr.<F> + K))` (scale=1) makes the walk element-driven. Because the counter drops by 1 for each pushed segment, the loader derives the element count for `any` / `all` from `last_entry` and `+1`, so `@kunai_stack_count` is not needed. Because `consume_seg` pushes onto the stack, `@kunai_layout` is not needed either; the stack base follows from the push state's layer-entry offset (`sizeof(srv6_h)` = 8).

In another walk the seed and the number of pushes can differ. The following one may stop at an end marker before the counter reaches zero:

```p4
state walk {
    transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
        (true,  _): accept;
        (false, 0): accept;        // an end marker
        (false, _): consume_seg;
    }
}
```

For such a walk the filter counts the pushes at run time, and the layer ends where the walk ends. The stack must hold every element the walk can push, `<SELF>_MAX_DEPTH` + 1.

The filter takes the count from the seed only when the parser has the shape of srv6.p4:

- The entry state extracts the primary header, sets the counter, and goes to the loop or rejects.
- The loop ends on the counter alone.
- The one sibling pushes one element, decrements by 1 and goes back.
- Neither the primary header nor the element has a variable tail or a write-back.
- `<SELF>_MAX_DEPTH` is at least the capacity of the stack.

The same count determines where the next header starts. After the walk converges, codegen re-anchors R4 at `layer_entry + 8 + (last_entry+1)*16`, using the RFC 8754 property that in an SRH without TLVs the end of the segment list is the next header. Chaining past an SRH with trailing TLVs such as Padding or HMAC is unsupported because R4 stops at the end of the segment list, so `eth/ipv6/srv6/tcp` misses the next header. Because TLVs are optional in RFC 8754 Section 2, this limit conforms to the standard, and `srv6.segments[N]` and `any` / `all` work regardless of trailing TLVs.

`routing_type 4` is named by the value-only const `SRV6_ROUTING_TYPE`. Because its parent `ROUTING` is a phantom parent, it has no `KUNAI_` prefix (see §5). The loader folds it into the select arm and does not treat it as a dispatch edge.

### 7.5 GTP-style gated single aux

```p4
state start {
    pkt.extract(gtp);
    transition select(gtp.e, gtp.s, gtp.pn) {
        (0, 0, 0): accept;        // all bits 0 → no optional part
        default:   parse_opt;     // any bit set → aux present
    }
}
state parse_opt {
    pkt.extract(opt);
    ...
}
```

A filter that reads the aux checks whether the packet has it. In two forms, one compare on the primary header is enough:

1. The default→aux form, as in the GTP example above. There is exactly one explicit case, with all values 0, and default points to the aux state.
2. The explicit form. One explicit case with a single key and a concrete value points to the aux state. quic.p4 reaches `long` this way:

   ```p4
   transition select(hdr.form) {
       quic_form_t.LONG: parse_long;
       default:          accept;
   }
   ```

The gating keys are fields of the primary header, and all keys must fit within the same byte. The aux must lie at the same offset on every path. A state that every packet reaches needs no check.

#### An aux whose position the walk records

```p4
state skip_dcid {
    pkt.advance(((bit<32>)(long.dcid_len - 0)) << 3);
    transition parse_scid;
}
state parse_scid {
    pkt.extract(scid);             // its position differs from packet to packet
    transition accept;
}
```

In quic.p4, `scid` lies behind a connection ID whose length the packet decides. The filter keeps the position of such an aux in a stack slot, which the walk fills at the extract. The aux is absent when no extract ran.

The vocabulary declares nothing for this. Outside the options of §7.7, the filter records every aux that the two forms above do not cover, for example:

- one behind a variable-length `pkt.advance` or a `@kunai_variable_tail`;
- one that is two or more selects away from the entry;
- one that paths of different length lead to;
- one that several states extract.

Each recorded aux takes one of the 36 8-byte slots of the stack, and only when the filter reads it.

#### A stack whose entries differ in length

```p4
@kunai_variable_tail[len_field=ext_length, scale=4, min_total=4]
header gtp_ext_h { bit<8> ext_length; bit<16> ext_type; gtp_ext_type_t next_ext; }

state parse_ext {
    pkt.extract(exts.next);        // the next entry starts behind the tail of this one
    transition select(exts.last.next_ext) {
        gtp_ext_type_t.NONE: accept;
        _:                   parse_ext;
    }
}
```

The extension headers of gtp.p4 have a variable tail, so nothing fixes the distance between two entries. Each entry that the filter reads then needs a slot of its own. The same holds when the loop consumes other bytes between two entries.

- A constant index takes one slot.
- `s[h.i]`, `any` and `all` take one slot per entry that the walk can push.

Entries of a fixed length may also start behind a variable-length skip, or on paths of different length. One slot then holds the position of entry 0, and one more the number of entries.

### 7.6 GRE-style flag-triggered optional

Keep the parser block trivial, and declare the layout with the OPT_* consts from the table in §5. P4-16 `select` matches on equality only and cannot express a bit test, which is why consts drive only this family. See also the comments in gre.p4.

```p4
const bit<8> GRE_OPT_FLAGS_BYTE_OFFSET = 0;     // position of the flag byte (in primary)
const bit<8> GRE_OPT_TRIGGER_C         = 0x80;  // bit mask
const bit<8> GRE_OPT_LEN_C             = 4;     // if set, advance 4 bytes
const bit<8> GRE_OPT_TRIGGER_K         = 0x20;
const bit<8> GRE_OPT_LEN_K             = 4;
```

The declaration order follows the order of appearance on the wire, and the codegen advances in that order. Always pair TRIGGER and LEN by NAME.

### 7.7 TCP-style TLV options walk

This is a list of TLVs dispatched by a kind byte. The entry state of `tcp.p4` looks like this, with most kinds left out:

```p4
state parse_options {
    transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
        (true,  _): accept;               // no bytes of the options left
        (false, 1): parse_nop;
        (false, 2): parse_mss;
        (false, _): parse_unknown_opt;
    }
}
```

`IsMultiStateLoopEntry` defines what the shape requires:

- The entry state, such as `parse_options`, has an empty body and only a `transition select`.
- The select key is `pkt.lookahead<bit<N>>()` alone, `<counter>.is_zero()` alone, or a tuple of the two. N is 8, 16 or 24. A kind that the end of the packet cuts short takes the case of any other kind.
- Each case leads to accept / reject or to a sibling state that returns to the entry. A sibling either returns directly or validates an extracted header field with a `select`. When valid, it returns to the entry; otherwise it goes to `default: reject;`.
- Only the entry state leads to a sibling. When another state needs the same body, write a copy of the sibling for it. The parser's `start` cannot be a sibling either.

The first case that matches is taken, as in P4: a case behind `(false, _)` for the same counter state, or a second case for the same kind, has no effect. Cases for a counter that has reached zero can name a kind too, such as `(true, 5): reject`; they compare the byte behind the region and lead to accept or reject only.

Siblings are written in three patterns. The following is an excerpt of `tcp.p4`; `pc` is the ParserCounter that tracks the remaining bytes of the TCP options (§7.8). `pkt.extract(mss)` advances by the declared header length (4 bytes) but does not guarantee that `mss.length` in the packet is 4, so the `select` that follows checks it.

```p4
state parse_mss {                             // (1) extract + length check
    pkt.extract(mss);
    pc.decrement(4);
    transition select(mss.length) {
        4: parse_options;
        default: reject;
    }
}
state parse_nop {                             // (2) fixed skip
    pkt.advance(8);
    pc.decrement(1);
    transition parse_options;
}
state parse_sack {                            // (3) advance only
    pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]);
    pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3);
    transition parse_options;
}
```

(3) is the dispatched-but-not-extracted form. When you name the state `parse_<aux>`, the loader binds the kind values of the dispatch cases that lead to it to an out parameter such as `out tcp_opt_sack_h sack`. The DSL can then refer to `tcp.options.SACK.kind` and similar fields even without an extract. A kind that reaches the state only through the default is not that option.

Before the loop callback's kind dispatch, codegen emits a short sequence called the slot prelude. It checks the kind byte and records R3 in a stack slot as the option base. This form is easier for the verifier than an extract paired with a field-driven advance. For details, see the comment on `parse_sack` in tcp.p4.

#### An option header with a variable tail

```p4
@kunai_variable_tail[len_field=length, scale=1, min_total=2]
header tcp_opt_tfo_h { bit<8> kind; bit<8> length; }

state parse_tfo {
    pkt.extract(tfo);              // 2 bytes, then the tail
    pc.decrement(tfo.length);      // the length of the whole option
    transition parse_options;
}
```

The example is the TCP Fast Open option (kind 34), which the bundled tcp.p4 does not have. With a `@kunai_variable_tail` on the header, the walk skips the tail after the extract. Here `length` is the size of the whole option, so `min_total` subtracts the 2 bytes of the header. The counter goes down by the same `length`. Without such a byte, the region does not count in bytes.

Several kind bytes or several states may lead to one extracted option. The filter then records its position at the extract, not in the prelude.

#### Arrays behind an option

For an option followed by an array of fixed-length elements, such as SACK blocks or IPv4 RR addresses, use a declare-only stack such as `out tcp_sack_block_h[4] blocks`. The loader's `resolveOwnedStacks` binds it automatically to its owner: a state with one extract and one advance driven by that aux, or an advance-only `parse_<aux>` state. The DSL reaches it with a five-part path such as `tcp.options.SACK.blocks[0].left`.

The owner's header must have a byte-aligned `bit<8> length` field that counts the bytes of the whole option, its own header included. The number of elements is computed from it.

The DSL reference name is `<proto>.options.<OUT_PARAM name>.<field>`. `@kunai_option_segment` changes the segment name `options`. Out parameter names resolve case-insensitively, so the DSL can use uppercase names such as `MSS` and `SACK`.

### 7.8 IPv4-style ParserCounter walk

This form is compatible with Tofino TNA and ends the walk by the number of remaining trailer bytes. The vocabulary needs the following extern declaration.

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
        pc.set(((bit<8>)(hdr.ihl - 5)) << 5);   // remaining trailer bytes (cast-shift form of §7.1)
        transition select(hdr.version) {
            4:       walk;
            default: reject;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _):   accept;          // counter exhausted → done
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

The argument to `decrement` has three forms: a literal, `pc.decrement(4)`; an aux field, `pc.decrement(opt.length)`; and a lookahead slice, `pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0])`. The aux field form is limited to byte-aligned 8-bit fields and cannot use the primary header. `set` reads a field of at most one byte, of the primary header or of an aux header that every path to the state has extracted.

A decrement may read any value up to what the counter holds, including 0. An advance by a peeked length must move past the byte it reads, so the packet is refused, or the region is malformed, when that length is too small.

## 8. @kunai_* annotations

All annotations use the structured form `@name[k=v, ...]`. Unknown annotation names are ignored as reserved for future use, but unknown keys of a known annotation are rejected, so that a typo does not silently become a no-op. The header and parser annotations are defined in `vocab/header_annotations.go`.

| Annotation | Where | Keys | Use |
|---|---|---|---|
| `@kunai_variable_tail` | header | `len_field` required, `scale` required and a power of 2, `mask`, `shift`, `base`, `min_total` | A variable tail: after the extract, advance a further `(field value [& mask] [>> shift]) * scale - min_total + base` bytes. `min_total` subtracts the fixed part when the length field gives the total length including it (`ext_length` × 4 of gtp_ext_h). If the scaled value is less than `min_total`, the header is malformed and is rejected. `len_field` is a field within one byte |
| `@kunai_writeback` | header | `source` required, `parent=proto.field` required | Exposes a stack element's `source` byte as the parent header's field value. Later dispatch, where clauses, and bracket predicates then see the final value of the chain, as with ipv6 ext's next_header. The value is kept in a per-layer stack slot, and the packet is not modified. Both fields must be byte-aligned 8-bit fields |
| `@kunai_option_segment` | parser | `name` required | Changes the DSL option segment name from `options` |
| `@kunai_option_region` | parser | `on_fault` required (`skip` / `fail`) | Sets what happens when parsing fails inside a header-bounded walk delimited by a counter: `skip` or `fail`. Omitting it defaults to `skip`, except that regions not counted in bytes require an explicit `fail` (spec D-029). See below the table for recognition rules and details |
| `@kunai_layout` | parser parameter `out X[N]` | `after` required; the value is `primary` or the name of another stack | Anchors the base offset of a declare-only stack. Required for a top-level stack that is never pushed. Not used by the bundled vocabulary at present (SRv6 moved to the element-driven walk of §7.4, where the base follows from the push state), but the loader still supports it |
| `@kunai_stack_count` | parser parameter `out X[N]` | `field` required, `offset` | Gives the run-time element count for `any` / `all` quantifiers as the primary `field` value plus `offset`. `field` must be a byte-aligned 8-bit field. For a stack whose count comes from the counter (§7.4), a declaration that differs from the seed is an error. It has no effect on any other stack the parser pushes onto, whose entries the walk counts |

`@kunai_option_region` follows these rules:

- Under `skip`, the layer has no aux from that walk and moves past the declared length, and `<proto>.<option segment>.valid` reads the failure. Under `fail`, the packet is rejected, and the region is walked even when the filter does not read it, which adds instructions.
- A region is a multi-state loop whose select ends with `counter.is_zero()` and whose other branches all return to the loop. The counter is set from a header field before the loop. A single-state counter loop is not a region.
- A region counted in bytes starts where the packet enters the loop and holds as many bytes as the counter then says. What was extracted, skipped or decremented before does not matter. When a header lies between the length field and the options and the declared length covers it, decrement the counter by its size.
- A walk whose region is not declared in bytes, such as an element counter, cannot be `skip` in the current implementation and needs an explicit `fail` (spec D-029). Putting the annotation on a parser without a region, writing it twice, or using an unknown key is a loader error.

For usage examples, see ipv6.p4, which uses `variable_tail` and `writeback`. The former `@kunai_dispatch_require` annotation used by erspan.p4 has been removed in favor of `const bool KUNAI_ERSPAN_GRE = ...;` (§5.1). `@kunai_layout` / `@kunai_stack_count` have no users in the bundled vocabulary at present, but the loader still interprets both annotations.

## 9. What the loader and the codegen reject

After you write a vocabulary, `go test ./pkg/kunai/vocab/...` is your first gate. The tables below list the typical errors and how to fix them. First, the errors from the loader in `vocab/loader.go`.

| Gist of the error | Cause and fix |
|---|---|
| `missing primary header "<name>_h"` | The primary header name does not match the file name |
| ``only a serializable `enum bit<N> <Name> { A = 1, ... }` is supported`` | An enum without values, or an `enum int<N>`: `bit<N>` is the only underlying type accepted. Make it an `enum bit<N>` and give every member a value (§4) |
| `unknown field type "X"` | The field type is neither `bit<N>` nor an enum declared above. Declare the enum before the header |
| `value N of E.A does not fit in bit<W>`, `enum "E" declares member "A" twice` | An enum member's value is wider than the enum, or a name is used twice |
| `"in" cannot be an enum member name`, `declares member "any", which is a word of the Kunai filter language` | The member name is `_`, a P4-16 keyword or a word of the filter language. Rename it (§4) |
| `const expression has more than 1024 terms` | A limit that stops a crafted file. Each operand, `!` and parenthesised group is one term. Remove redundant parentheses and `!` |
| `pkt.lookahead<bit<N>>() is wider than 4096 bits`, `shift S=N is larger than 12`, `array size N must be between 1 and 65535`, `@kunai_variable_tail.base=N is larger than 65535` | Limits that stop a crafted file. A lookahead or an advance step cannot leave the 512-byte window a filter reads, and larger sizes would wrap the 32-bit values codegen emits (§7.1) |
| `select arm E.A is a bit<8> enum value but key h.f is bit<4>`, `select arm E.A does not match key h.f, whose type is enum F` | An enum member is the case value of a key of another width or another enum. A key whose type is an enum takes members of that same enum only. A `bit<N>` key takes a member of an enum of the same width, or an integer (§6) |
| `const "X" must begin with "<SELF>_"` | The self-prefix is missing |
| `const "X" does not match <SELF>_{...} or KUNAI_<SELF>_{...}` | The name matches no pattern. A typical cause is an underscore in `<PARENT>` |
| `... is an inter-layer dispatch edge — prefix it with KUNAI_` / `... is an inter-layer dispatch edge, prefix it with KUNAI_` | A dispatch shape (Field / NO_CHECK to a real parent) with no prefix. Add `KUNAI_` (§5) |
| `KUNAI_ marks an inter-layer dispatch edge ... drop the KUNAI_ prefix for a value-only select-match const` | A `KUNAI_` const whose parent is not a protocol (routing_type, option kind and so on). Remove `KUNAI_` (§5) |
| `uses the SANITY family, which has been removed` | Rewrite it as self-validation in the parser block (§6.2) |
| `HDRLEN_* const family is no longer supported` | Rewrite it with a `pkt.advance` template (§7.1) |
| `duplicate const "X"` / `duplicate header "X"` / `duplicate enum "X"` / `enum "X" has the name of a const declared above` / `duplicate protocol "X"` | A duplicate declaration. Headers, enums, consts, externs and parsers share one namespace in a file. The check is in the loader too, so it also fails in a vendored environment without p4c |
| `dispatch consts "X" and "Y" both dispatch under "p"` | One child declared two Field dispatches under the same parent. Keep one and write the other values of the same field as `_ALT_<NAME>` (§5) |
| `dispatch const "X" claims p.f == v, which "Y" in ... already claims` | Another child declares the same value of the same parent field. Change one of the values, or merge them into one protocol and tell them apart with predicates (§5) |
| `@kunai_dispatch_require on "X" has been removed` | Uses the removed `@kunai_dispatch_require` annotation. Rewrite it as `const bool KUNAI_<SELF>_<PARENT> = <expr>;` (§5.1) |
| `dispatch expression "X" ...` | A `const bool KUNAI_<SELF>_<PARENT> = <expr>;` violates parent-name, field-name, width (at most 32 bits / 4-byte window), mask, value-range, or satisfiability rules (§5.1) |
| `declares both a non-trivial parser block and OPT_TRIGGER_*` | §7.6 and a parser machine are mutually exclusive. Use one of them |
| `OPT_TRIGGER_X declared without matching OPT_LEN_X` | TRIGGER and LEN must be paired. The reverse is checked too |
| `MAX_DEPTH ... exceeds cap 64` | The loader's limit is 64. The codegen handles chain iterations and single-state self-loops only up to 32, so see also the table further below. Given the verifier's instruction budget, a single-digit value is recommended |
| `top-level declare-only aux stack "X" has no @kunai_layout` | Appears when you use a top-level stack that is never pushed. Add `@kunai_layout[after=primary]` (§8). A form that pushes with `consume_seg`, like SRv6 (§7.4), never gets this error |
| `CHAIN_END const "X" references unknown field` | `<FIELD>` is not in the primary header |
| `@kunai_option_region is missing required key on_fault` / `on_fault must be skip or fail` / `given twice` | As §8 says, write `on_fault=skip` or `on_fault=fail` in the annotation, exactly once |
| `@kunai_option_region on a parser with no header-bounded region` | The annotation sits on a parser without a region. Remove it, as §8 explains |
| `the region walked by state "X" is not counted in bytes` | A region whose failures cannot be `skip`. As §8 and spec D-029 describe, decrement the counter in bytes on every path of the loop, or add `@kunai_option_region[on_fault=fail]` |

Next, the errors from the parser machine in `vocab/parser_machine.go`.

| Gist of the error | Cause and fix |
|---|---|
| `parser blocks declared; MVP supports at most one` | At most one parser block |
| `parser "P" has N states; MVP cap is 16` | The state-count limit |
| `transition select has N keys; MVP cap is 3` | At most 3 keys. Split the tuple |
| `` `pkt.lookahead<bit<N>>()` select keys must be 8, 16, or 24 bits `` | A lookahead key is 8, 16 or 24 bits. For other widths, slice in the argument of `pkt.advance`, or extract a header first |
| `select arm N does not fit key K, which is bit<W>` / `select arm true for key K` / `select arm N for a <counter>.is_zero() key` | A number must fit the key, and `true` / `false` go only with a `<counter>.is_zero()` key (§6.4) |
| `state "X" pushes N stack entries; MVP allows at most one` | One push per state |
| `state "X" mixes pkt.extract with primary-targeted pkt.advance` | Move the primary-driven advance to its own state |
| `has no start state` | The `state start` that P4-16 requires is missing |
| `no packet leads parser "P" to accept` | Every path ends in reject, so no filter could match. A loop that can end at the depth limit and a region with `on_fault=skip` count as accepting. Look for a case that an earlier `_` hides |
| `parser "P" can end in state "S" after N bytes, but foo_h has M` | A layer is at least as long as its primary header. Extract the primary header on every path that does not end in reject, and before any loop or region |
| `@kunai_stack_count gives stack "X" F + K entries, but the parser pushes G + L of them` | The annotation and `pc.set` disagree on the number of entries (§7.4). Drop the annotation |
| `state "S" belongs to the loop of state "L" and is also entered from state "T"` | A state of a TLV loop runs inside the loop only (§7.7). Give the path from `T` a copy of the state |
| `the parser starts in state "S", which the loop of state "L" also runs` | The start state cannot be part of a loop. Give the loop a state of its own |
| `` stack "X" lies behind option "Y", whose header "Y_h" has no byte-aligned `bit<8> length` field `` | The number of elements behind an option comes from its `length` field (§7.7). Declare the length byte under that name |
| `state "S" extracts option "Y" without skipping the entries of stack "X" behind it, as state "T" does` | Every state that extracts the option must advance past its entries. Send the kind to `T` |

Finally, the errors from the resolver and codegen when a DSL expression is compiled.

| Gist of the error | Cause and fix |
|---|---|
| `no dispatch constant for "foo" under "udp"` | Check which parents `foo` can follow, including when an optional layer is absent. To allow `udp/foo`, declare `KUNAI_FOO_UDP_<FIELD>`, `KUNAI_FOO_UDP` or `KUNAI_FOO_UDP_NO_CHECK` in `foo.p4` (§5.4). |
| `repeated foo needs a dispatch constant under itself` | A quantifier that can repeat two or more times (`+`, `*`, `{n,m}` with an upper bound of 2 or more) needs a self-dispatch. Declare `KUNAI_FOO_FOO_*` as §5.3 and spec D-037 describe. A protocol without a self-dispatch can take at most `?` |
| `"mpls" after the alternation (vlan\|mpls) mixes a self edge with other parents` | A protocol with `CHAIN_END` follows an alternation that mixes the same protocol with another parent. Write one filter per alternative. |
| `parser machine P self-loop depth N exceeds cap M` / `multi-state self-loop depth N exceeds cap M` | Lower `<SELF>_MAX_DEPTH` (default 8). A single-state self-loop allows up to 32. A multi-state loop such as a TLV walk iterates `MAX_DEPTH` + 1 times against a cap of 64, so `MAX_DEPTH` can be at most 63 |
| `state "S" of P loops on itself and also transitions to state "T"` / `loops on itself with counter operations or pkt.advance` | The bpf_loop walk of a single-state self-loop replays only the extracts and the transition. Limit the state to extracts and a select on an extracted field or on `pkt.lookahead`, targeting itself, accept or reject; the next layer dispatches after accept. No loop form exits to another state. For a counter or `pkt.advance`, use the TLV walk of §7.7 or the ParserCounter walk of §7.8 |
| `chain "foo" max iterations N exceeds verifier-safe cap 32` | `foo+` / `foo*` iterate `<SELF>_MAX_DEPTH` times, and the limit is 32. Lower `<SELF>_MAX_DEPTH`, or make the bound explicit with `foo{n,m}` |
| `select key h.f at L:C: the distance from h to the cursor is not fixed in this state` | The key names a header from an earlier state, and a variable-length skip lies in between, or the paths into the state (a loop included) differ. Move the select into the state that extracts the header |
| `state "S" reads a field of h, which some path to it does not extract` | `pkt.advance`, or a counter operation, uses a header that some path into the state does not extract. Extract it on every path, or give the paths that extract it a state of their own |
| `select key pc.is_zero() at L:C: a select tests a counter alone, or together with one pkt.lookahead key where a TLV loop starts` | The select tests a counter and another key (§6.4). Test the counter in one state and the other keys in the next |
| `select key h.f at L:C: no state on the way here extracts h` | The key names a header that is not extracted before the select. Extract it first |
| `select key h.f at L:C: @kunai_writeback replaces this field, and codegen does not keep the new value here` | Some path extracts `h` again or does not extract it. Select on the `source` field of the header that replaces `h.f` |
| `@kunai_writeback on "X" targets P.F, but another header of the protocol writes back to P.G; a protocol may write back to one field only` | A layer keeps one write-back byte. Write back to one field of the parent only |

## 10. Tests and checklist

```bash
# 1. The vocab loads; existing resolver / codegen tests stay green (no root)
go test ./pkg/kunai/...

# 2. Packet-level semantics (needs root, BPF_PROG_TEST_RUN)
#    Build frames with gopacket; check DSL accept/reject on a real kernel
sudo env "PATH=$PATH" "HOME=$HOME" "GOPATH=$(go env GOPATH)" "GOMODCACHE=$(go env GOMODCACHE)" \
    go test -v ./pkg/kunai/dsltest/

# 3. Pass the real verifier (with the host), after adding expressions
#    for the new protocol to dslEntryExprs in internal/program/load_dsl_test.go:
make test-bpf

# 4. Kernel matrix (CI: 6.1 / 6.6 / 6.12 / 6.15 / 6.18 / 7.0 / 7.1 / 7.2 / 7.3-rc4). Required for
#    bpf_loop forms (§7.3 / §7.7 / §7.8), which easily hit the 1M insn budget of old kernels
vimto -kernel :6.6 exec -- go test -v -count 1 -timeout 5m ./internal/program/ -run TestBpf

# 5. The real p4c can parse it (needs Docker; CI gate)
make p4c-check

# 6. Update the files generated from .p4 (CI gate)
#    spec/lean/Kunai/VocabData.lean and docs/{ja,en}/cli/generated/protocols.md
make lean-vocab
make docs-update
```

In step 4, `vimto` is the VM test runner documented in [privileged tests](../privileged-tests.md).

Use this checklist before release:

- [ ] The primary header is named `<file name>_h`, and every header is byte-aligned
- [ ] Declare a `KUNAI_` constant for each parent, even when the parser validates the child. Test each edge with a match and a miss where the header can be identified.
- [ ] If you need quantifiers to work, declare a self-dispatch, with CHAIN_END and MAX_DEPTH as needed
- [ ] For variable-length parts, use one of the eight mechanisms in §7, and do not mix OPT_* with a parser machine
- [ ] The mask of `pkt.advance` gives the verifier a static bound (§7.1)
- [ ] Add the expressions to `dslEntryExprs`, and add both accept and reject cases to dsltest
- [ ] `make p4c-check` passes
- [ ] Run `make lean-vocab` and `make docs-update`, and commit the generated diff
- [ ] Comments follow the style of the existing .p4 files and cite the RFCs or 3GPP documents that are the sources of the identifying values and the layout
- [ ] Add the protocol to the protocol lists in `docs/ja/dsl-usage.md` and `docs/en/dsl-usage.md`

`WantInsns` in `internal/program/filterset_test.go` pins instruction counts; update it only when the codegen itself changes. If adding only a vocabulary moves an existing pin, it is an unintended side effect; find out why.

## 11. Example: adding WireGuard

This example adds a protocol over UDP that also self-validates msg_type as one of 1..4.
The bundled `wireguard.p4` already covers WireGuard on port 51820, so this shorter version has a name and a port of its own.

```p4
// pkg/kunai/protocols/mywg.p4
//
// WireGuard transport (https://www.wireguard.com/protocol/).
// The first 4 bytes of every message type: type (1 byte) + reserved (3 bytes).
header mywg_h {
    bit<8>  msg_type;
    bit<24> reserved;
}

// Match the listening port. For deployments without a fixed port,
// replace this declaration with the following one.
// const bool KUNAI_MYWG_UDP_NO_CHECK = true;
const bit<16> KUNAI_MYWG_UDP_DPORT = 51821;

// Only message types 1..4 are valid. With NO_CHECK this test also
// detects whether an optional mywg header is present.
parser MyWgParser(packet_in pkt, out mywg_h hdr) {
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

Check it as follows.

```bash
go test ./pkg/kunai/vocab/... ./pkg/kunai/resolve/...   # load + resolve
make p4c-check                                          # P4-16 compatibility
```

Add the following to `dslEntryExprs` in `internal/program/load_dsl_test.go`.

```go
"eth/ipv4/udp/mywg",
"eth/ipv4/udp/mywg where mywg.msg_type == 4",
```

Pass the verifier with `make test-bpf`, and add accept/reject tests that build frames with gopacket to `pkg/kunai/dsltest/`. Follow the pattern in the existing `runner_test.go`. You can then filter WireGuard packets as follows:

```sh
sudo bpf-ninja -i eth0 'eth/ipv4/udp/mywg where mywg.msg_type == 1'
```

## Related documents

- [The vocabulary loader and the test infrastructure](./internals/kunai-vocab-and-testing.md): the loader's processing order, how consts are classified, how p4lite and P4-16 differ, and `make p4c-check`
- [Read the Kunai compiler pipeline (§6)](./dsl-walk.md#6-walk-variable-length-layers): how the codegen handles the eight mechanisms for variable-length structures
- [DSL grammar](./dsl-grammar.md): the formal EBNF of filter expressions and p4lite
- [Writing filter expressions with examples](./dsl-usage.md): the user-facing CLI guide, including the supported protocols
