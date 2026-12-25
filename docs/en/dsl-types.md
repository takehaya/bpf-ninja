# Kunai DSL types and operations

This language specification defines the types, literals, implicit conversions, operations, fit checks, type errors, and implementation coverage of DSL filter expressions. The resolver checks expressions against these rules and rejects any violation as a type error. The code generator cannot yet emit some well-typed forms; §9 lists them.

`dsl-grammar.md` covers the concrete syntax, the notation the parser accepts. This page covers the type and operation rules, and [Formal semantics of the Kunai DSL](./dsl-semantics.md) covers the abstract syntax, typing rules, and operational semantics. Roughly, the relationship is EBNF (concrete) → AST (abstract syntax) → typing rules → operational semantics. `dsl-internals.md` describes the compiler implementation, and `dsl-vocab-authoring.md` explains how to write a vocabulary. Section numbers continue across the two specification pages; §11 and later are in `dsl-semantics.md`.

## Contents

### Part I. Type system

1. [Introduction](#1-introduction)
2. [Notation](#2-notation)
3. [Types τ](#3-types-τ)
4. [Literals](#4-literals)
5. [Implicit conversion and widening](#5-implicit-conversion-and-widening)
6. [Operations](#6-operations)
7. [Fit check](#7-fit-check)
8. [Type errors](#8-type-errors)
9. [Code generator coverage](#9-code-generator-coverage)
10. [Related documents](#10-related-documents)

### Part II. Formal specification (syntax and operational semantics)

Part II is in [Formal semantics of the Kunai DSL](./dsl-semantics.md).

11. [Abstract syntax](./dsl-semantics.md#11-abstract-syntax)
12. [Typing judgments](./dsl-semantics.md#12-typing-judgments)
13. [Operational semantics](./dsl-semantics.md#13-operational-semantics)
14. [Semantics of the p4lite parser machine](./dsl-semantics.md#14-semantics-of-the-p4lite-parser-machine)
15. [Correspondence with the implementation (soundness sketch)](./dsl-semantics.md#15-correspondence-with-the-implementation-soundness-sketch)

## 1. Introduction

### 1.1 Motivation

The DSL compiler has three stages: parser, resolver, and code generator. Besides structural checks (whether a field is declared, whether a dispatch can be resolved), the resolver checks the types and widths of values. This page gives every expression an explicit type and coercion rules, and the resolver statically rejects any expression that breaks them. The rules cover expressions such as these:

- The bracket predicate `[dport == 99999]` and the where arithmetic `tcp.dport > 99999` are both rejected, because 99999 does not fit in a 16-bit field (§7).
- A comparison of different widths, such as `tcp.dport == ipv4.ttl` (16 bits and 8 bits), zero-extends the narrower side and compares at the wider width (§5.2).
- Using a Bool in arithmetic, such as `gtp.opt.exists + 1`, is a type error (§6.1, §8.4).

### 1.2 Scope

- The rules cover the entire structure of a DSL filter expression: layer chain, predicates, where, and capture.
- The p4lite vocabulary language (`.p4` files) has its own type system and is out of scope. This page takes as input the bit widths that a vocabulary declares for its fields.
- The operational semantics, including reduction and packet evaluation rules, are formalized in §13 and §14 of [Formal semantics of the Kunai DSL](./dsl-semantics.md).

### 1.3 Priorities

1. Catch mistakes early. The resolver rejects typos, mixed widths, and kind violations.
2. Keep expressions intuitive. tcpdump-style expressions (`tcp.dport == 443`) work as written.
3. Extend uniformly. IPv4, IPv6, and MAC are absorbed into `Int<N>` instead of being separate kinds, which keeps the structure simple.

## 2. Notation

| Symbol | Meaning |
|---|---|
| `e : τ` | expression e has type τ |
| `Γ ⊢ e : τ` | under environment Γ (vocabulary + label table), e has type τ |
| `τ₁ ⊓ τ₂` | greatest common type of two types (the result of widening) |
| `v ⤳ Int<N>` | value v is narrowed to Int<N> (with a fit check) |
| `Int<N>` | N-bit unsigned integer type (1 ≤ N ≤ 128) |
| `2ⁿ` | 2 to the power n |

The EBNF uses the notation of `dsl-grammar.md`.

## 3. Types τ

### 3.1 The set of types

```
τ ::= Int<N>          N ∈ {1, 2, ..., 128}
    | CIDR4
    | CIDR6
    | Bool
    | Action
```

Each type plays this role:

| Type | Role | Source |
|---|---|---|
| `Int<N>` | Any integer value (field values, narrowed literals, arithmetic results) | a `bit<N>` field declaration in the vocabulary |
| `CIDR4` | IPv4 subnet (used as a range) | literal `<addr>/<prefix>` (AF=4) |
| `CIDR6` | IPv6 subnet | same (AF=6) |
| `Bool` | truth value | comparison result / `<aux>.exists` / `<layer>.options.valid` / quantifier result / Bool literal |
| `Action` | symbolic value such as an XDP action | literals such as `XDP_DROP` |

### 3.2 IPv4, IPv6 and MAC are shaped Int<N>, not types

IPv4, IPv6 and MAC are not separate types. Each is a particular width of Int<N>.

| Concept | Type |
|---|---|
| IPv4 address value | `Int<32>` |
| IPv6 address value | `Int<128>` |
| MAC address value | `Int<48>` |

The literal parser tells `ValIPv4`, `ValIPv6`, and `ValMAC` apart, but the type system treats them as plain Int<N>. The parser uses the distinction only in diagnostics, such as error messages.

This approach has three benefits:

- Both sides are Int<32>, so ordered address comparisons are natural: `ipv4[dst < 10.0.0.10]` in a bracket predicate, or `ipv4.dst < 0x0a00000a` in a where clause. In a where clause, the parser rejects an ordered comparison with an address literal (§8.3).
- MAC, as Int<48>, follows the same type rules as integers. In `where`, besides `==` / `!=` with a MAC literal, you can compare a MAC field with an integer literal or another field and use it in arithmetic (§8.8).
- Describing IPv4 as Int<32> and MAC as Int<48> reduces the number of sorts in the type system.

### 3.3 Subtyping

There is no subtype relation. Implicit widening such as `Int<8> ⊑ Int<16>` is not subtyping; it is the explicit widening operation of §5. Two consequences follow:

- Comparisons of different widths no longer pass by accident; they go through a defined widening.
- Type inference stays simple because there is no subtype search.

### 3.4 Bit-slice

This bit-slice syntax selects a bit range of a field:

```
field[lo:hi]                    ; half-open bit range, lo inclusive / hi exclusive
                                ; bit 0 = network-order MSB (IETF convention)
                                ; result type = Int<hi - lo>
```

| Expression | Result type | Meaning |
|---|---|---|
| `ipv6.src[0:32]` | `Int<32>` | The first 4 octets of an IPv6 address (the `/32` prefix as a number) |
| `ipv6.src[96:128]` | `Int<32>` | The last 4 octets (for example, to check IPv4-compatible IPv6 addresses) |
| `ipv6.src[64:128]` | `Int<64>` | The lower half (the interface ID when the prefix is /64) |
| `ipv4.dst[0:8]` | `Int<8>` | The most significant octet of an IPv4 address (such as a Class A network number) |
| `ipv6.traffic_class[0:6]` | `Int<6>` | The IPv6 DSCP. `traffic_class` starts at bit 4 of the header, so this reads header bits 4..10 |

#### Support by result width

What each result width supports (§9):

| Range | cmp (`==`/`!=`) | arith binop / bitwise | non-aligned endpoints |
|---|---|---|---|
| `≤ 64` | Yes: a single LDX | Yes: a single register | Yes: the code generator uses a `pow2 ≥ cover` LDX, bswap, and shift+mask. See below the table for 9-byte spans and non-byte-aligned fields |
| `(64, 128)` | Yes: when both sides are slices of the same width, the resolver desugars the comparison into an AND/OR chain of LDX-aligned chunks (for example `[0:96]` → `[0:64]` AND `[64:96]`). It cannot be compared with a constant or an operand of a different width | No: not supported, because the value does not fit in a single register | No: requires byte-aligned endpoints |
| `= 128` | Yes: `[0:128]` of a 128-bit field is the field itself; it compares with constants, `int<128>`, and fields, and it supports ordered comparisons | Yes: the same 128-bit `+` / `-` as the field | Does not apply |

A slice of 64 bits or less that spans 9 bytes is assembled from a load of the first 8 bytes and a load of the 9th byte. A slice of a field that does not start on a byte boundary is read through a window covering its bit range in the header. For example, `traffic_class[0:6]` is bits 4..10, so it reads 2 bytes. An unsliced field whose bits span 9 bytes, such as a 64-bit field starting at bit 1, is read like the slice `[0:width]`.

A `!=` chain uses OR and an `==` chain uses AND. When an endpoint crosses a 64-bit boundary, both ends must be byte-aligned; slices wider than 64 bits with sub-byte endpoints are out of scope.

#### Type rule and semantics

The type rule:

```
[T-FieldSlice]
Γ ⊢ field(f) : Int<W>     0 ≤ lo < hi ≤ W
─────────────────────────────────────────
Γ ⊢ field(f)[lo:hi] : Int<hi - lo>
```

The semantics:

```
⟨field(f)[lo:hi], σ⟩ ⇓_P n
  where n = (bits lo..hi-1 of load(f, σ, P), concatenated in host order)
```

Slices work in both bracket predicates and where arithmetic:

```
eth/ipv6[src[0:32]==0x20010db8]/tcp                        # bracket
where ipv6.src[64:128] == ipv6.dst[64:128]                  # where-arith
where (ipv6.src[0:32] & 0xff000000) != 0                    # combined with arith / bitwise
```

The implementation is TokColon in `lexer/lexer.go`, the slice branch of `parser/predicate.go::tryParseIndexExpr`, `resolve/typing.go::detachTrailingSlice` + `attachSlice`, and `codegen/codegen.go::applySliceToOffset`.

## 4. Literals

### 4.1 Integer literals

| Notation | Example |
|---|---|
| Decimal | `443`, `1024` |
| Hexadecimal (`0x` prefix) | `0xff`, `0xc0a80101` |
| Octal (`0o` prefix) | `0o17`, `0o777` |
| Negative (`-` prefix) | `-1`, `-128` |

You can also write the prefixes as `0X` and `0O`. A decimal number with a leading zero, such as `010`, is an error: write `10`, or `0o10` for octal.

At parse time the range is `[-2⁶³, 2⁶⁴)`. A numeric literal outside it is a parser error. The same applies in an `Int<128>` context, such as `ipv6.src`.

Write a value of 2⁶⁴ or more as the typed literal `int<128>(n)` (D-038). `n` is decimal in `[0, 2¹²⁸)`, written without spaces.

```
eth/ipv6/tcp where ipv6.src + int<128>(18446744073709551616) == ipv6.dst   # adds 2⁶⁴
eth/ipv6/tcp where ipv6.dst - ipv6.src == int<128>(1)                      # small values work too
```

`int<128>(n)` does not take its width from the context; it is always `Int<128>`. Arithmetic that contains it is therefore computed in 128 bits (§13.9, `+` and `-` only), and `tcp.dport - int<128>(100)` wraps modulo 2¹²⁸ (not 64 bits). It can appear only inside a where expression, not as the value of a bracket predicate. Write `ipv6[src == …]` with an IPv6 literal or a CIDR.

A negative number such as `-1` is narrowed to the context type `Int<N>` in two's complement. In an `Int<16>` context, for example, `-1` ⤳ `0xffff`.

The zero-argument builtin `pkt_len()` is an arithmetic operand in `where` clauses with fixed type `Int<32>` (D-056). It returns the full packet length (`mod 2³²`) before scratch-window truncation.

### 4.2 IPv4 literals

```
ipv4 := octet '.' octet '.' octet '.' octet
octet := 0..255
```

Examples: `10.0.0.1`, `192.168.1.1`

Parse-time constraints:

- Each octet must be in 0..255.
- An octet with a leading zero, as in `010.0.0.1`, is rejected.
- A trailing dot, as in `10.0.0.1.`, is rejected.

The type is `Int<32>`. See §3.2.

### 4.3 IPv6 literals

The literal follows RFC 4291.

```
ipv6 := full-form | shortened-form | ipv4-mapped-form
```

Examples: `fe80::1`, `2001:db8::1`, `::ffff:1.2.3.4`

Parse-time constraints:

- The form follows RFC 4291.
- A zone id (`%eth0`) is rejected because it is not part of the packet bytes.
- The bracket form (`[fe80::1]`) is rejected to avoid confusion with URL notation.

The type is `Int<128>`.

### 4.4 MAC literals

```
mac := octet ':' octet ':' octet ':' octet ':' octet ':' octet   (hex)
```

Examples: `aa:bb:cc:dd:ee:ff`, `AA:BB:CC:DD:EE:FF`

Parse-time constraints:

- Only 6 colon-separated octets are accepted.
- Both upper and lower case are allowed.
- The dash form (`aa-bb-..`) and the Cisco dot form (`aabb.ccdd.eeff`) are rejected.

The type is `Int<48>`.

### 4.4.1 Why MAC addresses have one notation

Three notations for MAC addresses are in common use. IEEE, ifconfig, and ip-link use the colon form (`aa:bb:cc:dd:ee:ff`). Windows and some syslog formats use dashes (`aa-bb-cc-dd-ee-ff`), and Cisco IOS uses Cisco dot (`aabb.ccdd.eeff`). The DSL accepts only the colon form, for these reasons:

1. It avoids an ambiguity in the lexer's value mode. Both the Cisco dot form (`aabb.ccdd.eeff`) and IPv4 literals (`10.0.0.1`) use `.` as a separator. If `.` served two purposes in one token, distinguishing `aabb.ccdd.eeff` from the invalid 5-octet `10.0.0.1.5` would require costly lookahead. Even a regular-expression approach leaves edge cases.
2. The dash form collides with value bytes. As §4.1 says, `-` already prefixes a negative literal in value mode. Treating a token that starts with `-`, such as `-aa-bb-..`, as a MAC address would conflict with negative number detection.
3. It gives one canonical form. With a single notation, comparing, caching, and diffing filter strings stays simple.
4. An IDE or wrapper layer can convert when needed. Normalizing the dash or dot form to colons is a one-line substitution, so it is left to library users.

### 4.5 CIDR literals

```
cidr4 := ipv4 '/' prefix4   (prefix4: 0..32)
cidr6 := ipv6 '/' prefix6   (prefix6: 0..128)
```

Examples: `10.0.0.0/24`, `fe80::/64`

Parse-time constraints:

- The prefix must be in the range of its address family (`/0` to `/32`, or `/0` to `/128`).
- Nonzero host bits are rejected. `10.0.0.5/24`, for example, is rejected; write `10.0.0.0/24`.
  - The error message says `network would be 10.0.0.0/24` and suggests both forms: `(suggestion: 10.0.0.0/24 for the subnet, or 10.0.0.5/32 for the single host)`. The full message is in §8.5.
- Both `/0`, which matches every address, and the host matches `/32` and `/128` are allowed.

The type is `CIDR4` / `CIDR6`.

### 4.6 Bool literals

```
bool-lit := 'true' | 'false'
```

The type is `Bool`.

Bool literals fold as constants: `where true` ≡ no `where`, and `where false` ≡ reject everything.

### 4.7 Action literals

An action literal is an upper-case identifier:

```
action-lit := upper-case-ident
```

Examples: `XDP_DROP`, `XDP_PASS`, `XDP_TX`, `XDP_REDIRECT`, `XDP_ABORTED`

Resolve-time constraints:

- Only identifiers registered in the `caps.Lang.Action` map are valid.
- The resolver rejects an unregistered identifier such as `XDP_FOO`.

The type is `Action`.

### 4.8 Named constants

When the type of a field is an `enum bit<N>` of the vocabulary, a name the enum declares can be written in place of an integer.
The names belong to the field, and `bpf-ninja --dsl-help <proto>` lists them.

```
eth/ipv4/tcp[flags == SYN]                          # compiles
eth/ipv4/icmp[type in [ECHO_REQUEST, ECHO_REPLY]]   # compiles
eth/ipv4/icmp where icmp.type == ECHO_REQUEST       # compiles
eth/ipv4/tcp where tcp.flags & SYN != 0             # compiles
eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN   # compiles
eth/ipv4/udp/gtp[opt.next_ext == PDU_SESSION_CONTAINER]                  # compiles
eth/ipv4/udp/gtp where any(gtp.exts.next_ext == PDU_SESSION_CONTAINER)   # compiles
```

In GTP-U the type of an extension header is written in the `next_ext` of what comes before it.
`gtp.opt.next_ext` therefore names the first extension header, and `gtp.exts.next_ext` the one after each extension header.
Of the last two examples above, `gtp[opt.next_ext == ...]` tests the first extension header, and `any(gtp.exts.next_ext == ...)` tests the second and later ones.

Rules:

- A name is another spelling of an integer. `tcp[flags == SYN]` is the same predicate as `tcp[flags == 2]`.
- The type is the `Int<N>` of the field, and the fit check (§7) is that of the integer.
- Names are case-sensitive, and only an exact match is found.
- In a bracket, the name is a constant of the field on the left. It can be the right side of a comparison and an element of `in [...]`.
- In a where clause, an unqualified name is resolved within one comparison. All fields of that comparison must have the same table of constants.
- A comparison with no field cannot resolve a name. `where SYN == 2` gives a field path error.
- A field with a bit-slice takes no named constant, because a constant is a value of the whole field.
- A name also works in a Bool context (§5.4), as in `where tcp.flags & SYN`.
- A name cannot be an end of a range (`a..b`) and cannot follow a unary `-`. Write the integer there.

`tcp.flags & SYN == tcp.flags & ACK`, which names one field twice, passes.
`outer.flags == inner.flags | DF`, which compares two layers of one protocol, passes too.
`(tcp.flags & SYN) == icmp.type` is a type error, because the two fields have different tables of constants.

`tcp[flags == SYN]` matches when the flags are SYN alone, and does not match a SYN+ACK packet.
Use the `&` of §6.1 to test whether a flag is set.

## 5. Implicit conversion and widening

Implicit conversions take place when literals and integers of different widths are compared or combined.

### 5.1 Principal typing of literals

Immediately after parsing, an integer literal `v` is a value without a type. When its context determines the type it needs, it is narrowed to that type. This narrowing is the fit check.

In detail:

| Context | Narrowed to | Behavior |
|---|---|---|
| cmp with an `Int<N>` field | `Int<N>` | narrow `v` to Int<N>, fit check (§7) |
| arith with an `Int<N>` field | `Int<N>` | same as above |
| Bool context (`where v`) | `Bool` | coerce as `v != 0` (§5.4) |
| bare `where v` (literal-Bool fold) | `Bool` | fold to `true` / `false` |

`int<128>(n)` is the exception: it is `Int<128>` from the moment it is parsed (§4.1).

The specification does not introduce a dedicated type such as `UInt`. A literal is a value, not a type, much like an untyped constant in Go.

### 5.2 Integer widening (`Int<N>` × `Int<M>`)

When integers of different widths meet in a binary cmp or arith operation:

```
Int<N> ⊓ Int<M> = Int<max(N, M)>           (the shorter one is zero-extended)
```

Examples:

- `tcp.dport (Int<16>) == ipv4.ttl (Int<8>)` → both are lifted to `Int<16>` and compared. The upper byte is filled with 0.
- `ipv4.dst (Int<32>) < 0x0a000100 (literal)` → the literal is narrowed to `Int<32>`, and the ordered comparison runs in `Int<32>`.
- `ipv6.src (Int<128>) == ipv4.dst (Int<32>)` → the `Int<32>` operand is zero-extended and lifted to `Int<128>`.

All DSL integers are unsigned, so there is no sign extension.

### 5.3 Where widening applies

Widening applies to both operands in a comparison and in an arithmetic operation. The result type of an arithmetic operation is `Int<max(N, M)>`, as in §6.1.

### 5.4 `Int<N>` → `Bool` coercion (Bool context)

The DSL uses a C-style non-zero check to coerce an `Int<N>` value to Bool where a Bool is required:

```
v ∈ Int<N> → (v != 0) ∈ Bool         (applies in a context that requires Bool)
```

Contexts that require a Bool:

- `where atom` (`where mpls.s`)
- the operand of `not` (`not mpls.s`)
- the operands of `and` / `or` (`mpls.s and ipv4.ttl`)
- the inner expression of `any(...)` / `all(...)`
- the operands of `Bool == Bool` / `Bool != Bool`; when one side is Bool, the other side is coerced to Bool as well

Examples:

| Expression | Reading |
|---|---|
| `where mpls.s` | `mpls.s != 0` (Int<1> → Bool) |
| `where ipv4.ttl` | `ipv4.ttl != 0` (almost always true, but well-typed) |
| `where tcp.dport - 80` | `(tcp.dport - 80) != 0` ≡ `tcp.dport != 80` |
| `where 0` | `false` (literal-Bool fold) |
| `where 1` | `true` (literal-Bool fold) |

There is no coercion in the other direction (`Bool` → `Int`). `true + 1` is a type error.

### 5.5 Explicit cast syntax

The DSL has no explicit cast syntax, and the parser rejects forms such as `(bit<32>) tcp.dport`. Widening (§5.2) brings operands of different widths to a common width, and the bit-slice of §3.4 extracts bits from a field.

## 6. Operations

### 6.1 Arithmetic operators (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `<<`, `>>`)

Operand constraints:

- Both operands must be `Int<N>`, including narrowed literals.
- `Bool`, `Action`, `CIDR4`, and `CIDR6` are not allowed and produce a type error.

The result type is `Int<max(N, M)>`. This width only matters for the literal fit check (§7.3); the value does not wrap at this width. Arithmetic up to 64 bits runs in 64 bits regardless of the operands' declared widths, and wraps only past 2^64. When `+` or `-` involves a field wider than 64 bits, the result wraps at 2^128 (§13.9).

Precedence (binding strength in the concrete syntax):

| Precedence | Operators |
|---|---|
| High | `*` `/` `%` `&` `<<` `>>` (mul-class) |
| Low | `+` `-` `\|` `^` (add-class) |

As in C, bitwise `&` belongs to the mul class, while `|` and `^` belong to the add class. `tcp.flags & 0x12 == 0x12` therefore parses as `(tcp.flags & 0x12) == 0x12`.

Use this bitwise `&` to test flags. A flag can be written by its named constant (§4.8), so `tcp.flags & SYN != 0` matches packets with SYN set. `tcp.flags & (SYN | ACK) == SYN` matches packets with SYN set and ACK clear.

#### Examples and edge cases

Examples:

| Expression | Result type | Value (example) |
|---|---|---|
| `tcp.dport + 1` | `Int<16>` | 65536 when dport=65535 (does not wrap) |
| `tcp.dport + ipv4.ttl` | `Int<16>` (widen) | |
| `ipv6.src + 1` | `Int<128>` mod 2¹²⁸ | above 64 bits, only `+` `-` (§13.9) |
| `ipv4.total_length - 20` | `Int<16>` | 2⁶⁴ − 10 when total=10 (wraps at 64 bits) |
| `tcp.window * 2` | `Int<16>` | 131070 when window=65535 (does not wrap) |
| `tcp.flags & 0x12` | `Int<9>` (TCP flags are 9 bits) | bitwise AND |
| `tcp.dport >> 4` | `Int<16>` | logical right shift |

A literal on the other side of a comparison is fit-checked against the declared width. `tcp.dport + 1 == 65536` is a type error, because 65536 does not fit in `Int<16>`. To test values beyond the declared width, use an ordered comparison such as `tcp.dport + 1 > 65535`.

The resolver rejects a static `/0` or `%0`, where the right-hand side is the literal `0`.

At run time, division by zero follows the BPF default: `/` returns 0, and `%` returns the dividend unchanged (§13.9). When TTL=0, `tcp.dport / ipv4.ttl` is 0 and `tcp.dport % ipv4.ttl` is the value of `tcp.dport`.

For the shift amount, a static literal in `[0, 64)` is recommended for the right operand of `<<` / `>>`. Static checking does not reject out-of-range values; they follow the masked shift behavior BPF defines.

### 6.2 Comparison operators (`==`, `!=`, `<`, `≤`, `>`, `≥`)

#### Typing matrix

| LHS | RHS | `==` `!=` | `<` `≤` `>` `≥` |
|---|---|---|---|
| `Int<N>` | `Int<M>` | Yes: widen to `Int<max(N,M)>` (codegen ≤128; bracket uses dual LDX, where-arith compares the upper and then the lower 64 bits) | Yes: same |
| `Int<N>` | literal `v` | Yes: `v ⤳ Int<N>` (fit check, codegen ≤128) | Yes: same |
| literal `v` | `Int<N>` | Yes: symmetric | Yes: symmetric |
| literal `v` | literal `w` | Yes: folded at compile time | Yes: same |
| `Int<32>` | `CIDR4` | Yes: subnet membership | No |
| `Int<128>` | `CIDR6` | Yes: subnet membership | No |
| `Int<N>` (N≠32, ≠128) | `CIDR4` / `CIDR6` | No: width mismatch | No |
| `action` | `Action` literal | Yes, `==` only (`!=` is a parse error) | No |
| `Action` literal | `action` | No: parse error (`action` can only be on the left) | No |
| `Bool` | `Bool` | Yes: iff / xor | No |
| `CIDR4/6` | `CIDR4/6` | No | No |
| different kinds (`Int<32>` × `CIDR6`, `Int<N>` × `Action`, ...) | | No | No |

#### LHS / RHS symmetry

Swapping the operands of a comparison gives the same result, except for `action`. For example:

- `tcp.dport == 443` ≡ `443 == tcp.dport`
- `ipv4.dst == 10.0.0.0/24` ≡ `10.0.0.0/24 == ipv4.dst`
- An ordered comparison flips its operator, as in `tcp.dport < 1024` ≡ `1024 > tcp.dport`.

The parser accepts a literal on either side.

A comparison with `action` must use the form `action == NAME`. `action != NAME` and `NAME == action` are parse errors. To require a mismatch, write `not (action == NAME)`.

### 6.3 Logical operators (`not`, `and`, `or`)

The operands must be `Bool`. An Int<N> can appear through the Int<N> → Bool coercion.

```
not  : Bool → Bool
and  : Bool × Bool → Bool
or   : Bool × Bool → Bool
```

Evaluation short-circuits: `and` skips the right side when the left is false, and `or` skips it when the left is true.

### 6.4 CIDR membership

```
== : Int<32> × CIDR4 → Bool       (Int<32> ∈ CIDR4)
== : Int<128> × CIDR6 → Bool      (Int<128> ∈ CIDR6)
!= : negation of the above
```

As §6.2 says, ordered comparisons are not allowed. To compare against the bounds of a CIDR, use `<` and `>` on `Int<N>`:

- Write the bounds of the range explicitly: `ipv4[dst >= 10.0.0.0, dst <= 10.0.0.255]` in a bracket predicate, or `ipv4.dst >= 0x0a000000 and ipv4.dst <= 0x0a0000ff` in a where clause.

### 6.5 Quantifiers (`any`, `all`)

```
any : Bool → Bool         (∃ over aux header stack)
all : Bool → Bool         (∀ over aux header stack)
```

`any` and `all` infer one stack to iterate from unindexed references.
The body can refer to that stack more than once. Each reference denotes the same entry.
The resolver rejects expressions that have no iteration target or iterate more than one stack at once.

On an empty stack:
- `any({}) = false`
- `all({}) = true`

Both return false when the layer is absent. If the parser drops entries because the stack is full, `all` returns false and `any` checks only the retained entries.
See [the evaluation rules in §13.8](./dsl-semantics.md#138-where-expressions).

## 7. Fit check

### 7.1 Overview

Wherever a literal is narrowed, the compiler checks that the value fits in the target width.

### 7.2 Where the fit check applies

| Situation | Example |
|---|---|
| Bracket predicate | `tcp[dport == 443]` |
| Where literal cmp | `tcp.dport == 443` |
| Where arith cmp | `tcp.dport + 1 > 1000` |
| Arith binop operand | `tcp.dport + 99999` |
| Symmetric form (literal on the left) | `443 == tcp.dport` |
| Literal in a Bool context | `where 0` (= `false`) |

### 7.3 What fits

A value narrowed to `Int<N>` must be in the range `[-2^(N-1), 2^N)`.

- The upper bound on the non-negative side is `2^N` (unsigned max + 1).
- The lower bound on the negative side is `-2^(N-1)` (signed min).

So `-1`, the value with all bits set, is allowed for any N. `-129` is outside the signed range `[-128, 256)` and does not fit in `Int<8>`, but it fits in `Int<9>` and wider.

Examples:

| Literal | Target | Result |
|---|---|---|
| `443` | `Int<16>` | Yes (443 < 65536) |
| `99999` | `Int<16>` | No (99999 ≥ 65536) |
| `-1` | `Int<8>` | Yes (`-1 ⤳ 0xff`) |
| `-129` | `Int<8>` | No (`-129 < -128`) |
| `-129` | `Int<16>` | Yes (`-129 ⤳ 0xff7f`) |

### 7.4 Parse time and resolve time

| Check | When | Where |
|---|---|---|
| Integer literal range (`[-2⁶³, 2⁶⁴)`) | parse time | lexer / parser |
| IPv4 octet 0..255 | parse time | parser |
| MAC octet count / form | parse time | parser |
| IPv6 RFC 4291 form | parse time | parser |
| CIDR prefix range / zero host bits | parse time | parser |
| Narrowing fit to `Int<N>` | resolve time | resolver typing pass |
| Width-shape mismatch (kind violation) | resolve time | resolver typing pass |
| Action identifier registered in the key set | resolve time | resolver |

### 7.5 Width-shape mismatch (kind violation)

A literal whose implicit width differs from the width of the field is rejected.

| Example | Result |
|---|---|
| `tcp.dport == 10.0.0.1` | No: the IPv4 literal is Int<32>, tcp.dport is Int<16> → width mismatch |
| `ipv4.dst == fe80::1` | No: the IPv6 literal is Int<128>, ipv4.dst is Int<32> → width mismatch |
| `tcp.dport == aa:bb:cc:dd:ee:ff` | No: the MAC literal is Int<48>, tcp.dport is Int<16> → width mismatch |
| `ipv4.dst == fe80::/64` | No: CIDR6 (for Int<128>), ipv4.dst is Int<32> → AF mismatch |
| `tcp.dport == XDP_DROP` | No: `XDP_DROP` in a value position is not read as an Action literal. `tcp.dport` has no named constants, so the resolver rejects it |
| `ipv6.dst[64:128] == fc00::2` | No: the IPv6 literal is Int<128>, the sliced ipv6.dst[64:128] is Int<64> → width mismatch |
| `ipv6.dst[96:128] == 10.0.0.1` | Yes: the sliced width Int<32> matches the IPv4 literal |

The width of a field is its width after the slice of §3.4 is applied (T-FieldSlice). The `==` of a bracket predicate and each element of `in [...]` follow the same rule: `ipv6[dst[64:128] == fc00::2]` is rejected, and `ipv6[dst[96:128] == 10.0.0.1]` passes.

An Action literal can be written only in the form `action == NAME`. A name in a value position is read as a named constant of the field (§4.8). The two forms give different errors. `tcp[dport == XDP_DROP]` in a bracket predicate gives `tcp.dport has no named constants, so "XDP_DROP" is not a predicate value for it. ...`. `tcp.dport == XDP_DROP` in a where clause gives `"XDP_DROP" is not a field reference (a field in a where clause is qualified: ...), and tcp.dport has no named constants it could stand for`.

Since §3.2 absorbs IP and MAC into Int<N>, the rule could simply say that equal widths are fine. The resolver instead uses the kind that the literal parser recognized (IPv4, IPv6, or MAC) to give a more helpful error message, such as `IPv4 address literal needs a bit<32> field; tcp.dport is bit<16>`.

## 8. Type errors

This is the catalogue of error messages from the resolver and the parser. Each starts with a `<position> ` prefix and has no trailing period.

### 8.1 Fit check

These match the helpers in the implementation (`resolve/typing_errors.go`); `resolve/typing_errors_test.go` catches drift.

```
value 99999 does not fit in 16-bit field tcp.dport                       # bracket / where literal cmp (errFitInField)
value 99999 does not fit in bit<16> (in arithmetic context)              # where arithmetic (errFitInArith)
integer literal 99999999999999999999999 exceeds the supported range [-2^63, 2^64)   # parser-level
```

### 8.2 Width and shape mismatch

```
IPv4 address literal needs a bit<32> field; tcp.dport is bit<16>         # errLiteralFieldShape
IPv6 address literal needs a bit<128> field; ipv4.dst is bit<32>
MAC address literal needs a bit<48> field; tcp.dport is bit<16>
IPv4 CIDR literal needs a bit<32> field; tcp.dport is bit<16>
IPv6 CIDR literal needs a bit<128> field; ipv4.dst is bit<32>
IPv6 address literal needs a bit<128> field; ipv6.dst[64:128] is bit<64>   # compared with the width after slicing
```

### 8.3 Operator errors

```
ordered comparison < not allowed for Bool (Bool supports only == and !=)                                 # parser & resolver
ordered comparison < not allowed for CIDR (CIDR supports only == and !=)                                 # resolver (errOrderedNotAllowed)
ordered comparison < not allowed for address (address supports only == and !=)                           # resolver (network literal in where; bracket allows ordered cmp on address literals)
```

The parser rejects early on the literal-on-the-left and Bool paths, and the resolver rejects again at the IR boundary as defense in depth. For an ordered comparison with a network literal in a where clause, the parser reports `ordered comparison < not allowed for network literals` before the resolver sees it.

### 8.4 Coercion and kind mismatch

A Bool, CIDR, or address literal used as an arithmetic operand is rejected by the parser with the error below. `action` can only be written as `action == NAME`, so using it in arithmetic is a parse error.

```
arithmetic operator '+' requires integer operands                        # parser (gtp.opt.exists + 1, ipv4.dst + 10.0.0.0/24, ...)
expected '==' after 'action', got '+'                                    # parser
```

The resolver (`resolve/typing.go`) also checks operand kinds, but the parser rejects these expressions first, so they never reach the resolver.

The resolver rejects a wrong named constant (§4.8) with the errors below. A hint on how to rewrite the filter follows at `...`.

```
tcp.flags has no named constant "NO_SUCH_FLAG" (enum tcp_flags_t declares: FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, AE)   # errUnknownNamedConst
tcp.dport has no named constants, so "SYN" is not a predicate value for it. ...   # errNoNamedConsts (bracket)
"dport" is not a field reference (a field in a where clause is qualified: ...), and tcp.sport has no named constants it could stand for   # errWhereNoNamedConsts (where)
named constant "SYN" cannot be used with the bit-slice tcp.flags[0:4]: ...   # errNamedConstOnSlice
named constant "SYN" is ambiguous: tcp.flags and icmp.type in this comparison do not have the same named constants. ...   # errAmbiguousNamedConst
```

### 8.5 CIDR

```
CIDR "10.0.0.5/24" has host bits set; network would be 10.0.0.0/24 (suggestion: 10.0.0.0/24 for the subnet, or 10.0.0.5/32 for the single host)   # lexer
CIDR "10.0.0.0/33": invalid CIDR address: ...                                         # from net.ParseCIDR
```

### 8.6 Action

```
unknown action "XDP_FOO" (host accepts 5 symbols)                                     # errUnknownActionLiteral
action can only be compared with a symbolic action literal; got integer 1
```

In a filter expression, the parser rejects an integer after `action ==` first, with `expected identifier, got integer ("1")`.

### 8.7 Division and modulo

```
division by zero                                                                       # errStaticDivZero
modulo by zero
```

### 8.7a Suspected overflow and underflow (opt-in `StrictArithLint`)

When `resolve.Options.StrictArithLint` is enabled, the resolver rejects conservatively detected overflow and underflow patterns as type errors, as shown below. Only code that calls `resolve.ResolveWithOptions` directly can pass this option; `kunai.Compile` and the CLI cannot enable it.

```
arith + on two field operands likely overflows the result width (StrictArithLint); cast or rewrite to make the wrap intent explicit    # errArithOverflowSuspect
arith - on two field operands (LHS bit<16>, RHS bit<16>) likely underflows: RHS is at least as wide as LHS (StrictArithLint)           # errArithUnderflowSuspect
```

The detected patterns are conservative, to avoid false positives:
- `field + field` / `field * field` (addition and multiplication of two fields)
- `field - field` where the RHS field is at least as wide as the LHS field

General patterns such as `field + const` pass.

### 8.8 Forms the code generator rejects (accepted by the resolver)

These appear as the wrapped reason of `ErrNotImplemented`. When you use a slice of 65 to 127 bits in arithmetic, as in `ipv6.dst[0:72] + 1 == 1`, the message explains why the code generator cannot handle it. `[0:128]` covers a whole 128-bit field and is the same as the field, so it does not produce `ErrNotImplemented`.

```
eth/ipv6/tcp where ipv6.dst[0:72] + 1 == 1          # ErrNotImplemented
eth/ipv6/tcp where ipv6.src[0:96] + ipv6.dst == 1   # ErrNotImplemented
eth/ipv6/tcp where ipv6.src[0:128] + 1 == 1         # compiles
eth/ipv6/tcp where ipv6.src[0:128] == 1             # compiles
eth/ipv6[traffic_class[0:6] == 46]/tcp              # compiles
eth/ipv4/udp/geneve[ovn.ingress_port == 7]          # compiles
```

No load instruction has the width of a 3-, 5-, 6- or 7-byte field (`vxlan.vni`, `pfcp.node.seq`, `eth.src`). The code generator reads such a field as an integer with two loads that cover only its bytes. Even when the field ends its header or aux entry, no byte outside it is read. You can use these fields without a bit-slice in bracket and `where` comparisons, in arithmetic, in `in [...]`, and in `in @set`. A slice that covers 3, 5, 6, or 7 bytes uses the same path when a 4- or 8-byte load would pass its field (`vxlan.vni[0:24]`, `ipv6.exts[0]._opts[0:48]`). A slice whose ends are off byte boundaries is then shifted and masked (`ipv6.exts[0]._opts[0:44]`, `eth.src[12:44]`).

Two forms are read differently, with the same result. `in @set` on a primary field takes one 4- or 8-byte load when that window fits in the header (`vxlan.vni`, `eth.dst`). A 48-bit field without a bit-slice is compared as a MAC address in a bracket comparison and in `in [...]`.

```
eth where eth.src + 1 == eth.dst                    # compiles
eth where eth.src == eth.dst                        # compiles
eth where eth.src == aa:bb:cc:dd:ee:ff              # compiles
eth[src < aa:bb:cc:dd:ee:ff]                        # compiles
eth/ipv4/udp/vxlan[vni == 100]                      # compiles
eth/ipv4/udp/vxlan where vxlan.vni + 1 == 101       # compiles
eth/ipv4/udp/pfcp where pfcp.node.seq == 7          # compiles
eth/ipv4/udp/vxlan[vni[0:24] == 100]                # compiles
```

A field off a byte boundary is read through a window that covers its bits (§3.4). A field whose window leaves its aux entry cannot be read. `erspan.v2.index` is a 20-bit field starting at bit 12 of a 4-byte entry; its window is the 4 bytes from byte 1, so the filter gives `ErrNotImplemented`.

```
eth/ipv4/gre/erspan where erspan.v2.index == 7      # ErrNotImplemented
```

An integer literal in a bracket predicate can be compared up to 64 bits. For `tcp[seq > 0x80000000]`, or `tcp[seq == 128]`, which becomes 2^31 or more after the byte swap, the constant is placed in a register for the comparison.

## 9. Code generator coverage

The type system applies the same rules at every width, but which operations the code generator can emit depends on the width of the operands:

| Operation | N ≤ 64 | 64 < N ≤ 128 |
|---|---|---|
| `==`, `!=` | Yes: single load; a 3-, 5-, 6- or 7-byte field takes two loads, except for the two forms in §8.8 | Yes: dual load |
| `<`, `≤`, `>`, `≥` | Yes | Yes: both bracket and where-arith (`emitOrderedWireCmp`, the ordered branch of `genArithCompare128`; a lexicographic compare of a register pair from the upper half down) |
| `+`, `-` | Yes | Yes: where path (both `field op const` and `field op field`; carry / borrow passed through the stack) |
| `*` | Yes | No: type error (D-035; write a bit-slice) |
| `/`, `%`, `&`, `\|`, `^`, `<<`, `>>` | Yes | No: type error (D-035; write a bit slice or a CIDR literal) |
| bit-slice `field[lo:hi]` | Yes: any bit range (single LDX + bswap + shift+mask; two LDX when the range spans 9 bytes). A slice covering 3, 5, 6, or 7 bytes uses two exact LDX when a 4- or 8-byte load would pass its field (§8.8). With its ends off byte boundaries it is then shifted and masked | Yes: cmp only, with byte-aligned endpoints (the resolver desugars it into an AND/OR chain) |

A cell that says No in the table above is a type error (the resolver rejects it). A well-typed form that the code generator does not wire up (a slice of 65 to 127 bits) returns `ErrNotImplemented`. `Int<128>` arithmetic on an aux field (`srv6.segments[i].addr`) is handled like a primary field. Subexpressions of 64 bits or less (narrow fields, slices up to 64 bits, `tcp.dport * 2`) are computed in 64 bits and zero-extended when they join a 128-bit operand (`ipv6.src + tcp.dport`).

For literal narrowing (§4.1 / §7.3), the code generator masks an integer literal to the target field's width N just before emitting it. This includes a negative number converted to uint64 in two's complement. For `tcp.dport == -1`, the comparison immediate is `0xffff` (Int<16> narrow), and the comparison uses this field-width bit pattern. A value that fits in an int32 immediate is compared as an immediate; a larger value goes into a register first. Masking happens in two places: bracket predicates (`codegen/predicate.go::emitIntPredicate`) and where arith comparisons (`codegen/where.go::genArithWithBits`). In where arith comparisons, the target width comes from the widest field of both operands.

A literal in a binary operation is fit-checked against its neighboring operand's width, not the whole comparison's width, and narrowed to that width. When the neighbor consists only of literals, the width is 64 bits per D-009. `ipv4.ttl + 300 == tcp.dport` is a type error because 300 does not fit in `Int<8>`. The `-1` in `tcp.seq == tcp.dport + -1` narrows to `0xffff`.

## 10. Related documents

- [Introduction to the Kunai filter DSL](./dsl-introduction.md) (an overview of Kunai and a guide to the other pages)
- [DSL grammar](./dsl-grammar.md) (formal EBNF and examples; the concrete syntax side of this page)
- [Formal semantics of the Kunai DSL](./dsl-semantics.md) (Part II: abstract syntax, typing rules, operational semantics)
- [Read the Kunai compiler pipeline](./dsl-internals.md) (the compiler implementation)
- [Add a new protocol in P4: vocabulary authoring guide](./dsl-vocab-authoring.md) (how to write a vocabulary)
- [Writing filter expressions with examples](./dsl-usage.md) (the CLI guide for users)

The formal specification from §11 on is in [Formal semantics of the Kunai DSL](./dsl-semantics.md).
