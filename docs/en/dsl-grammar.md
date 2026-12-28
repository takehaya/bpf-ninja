# DSL grammar

The bpf-ninja DSL has two languages: the filter expression DSL and the p4lite vocabulary DSL. This page gives the formal EBNF for both, with the parser function and example expressions for each production rule.

When you change the grammar, update this page and the parser code together.

The notation follows W3C-style EBNF:
- `A ::= B` definition
- `A | B` choice
- `A?` zero or one
- `A*` zero or more
- `A+` one or more
- `(A B)` group
- `'literal'` literal
- `[...]` character class

## 1. Filter expression DSL

A filter expression is a one-line expression that you pass to the CLI as the positional argument `<expr>`. The DSL is the default; `--cbpf` selects the legacy tcpdump syntax.

### 1.1 Top level

```ebnf
filter         ::= layer-chain where-clause? capture-clause*
layer-chain    ::= layer ('/' layer)*
where-clause   ::= 'where' or-expr
capture-clause ::= 'capture' capture-spec ('where' or-expr)?
```

| Production | Parser | Accepted example | Rejected example |
|---|---|---|---|
| `filter` | `parser.go::parseFilter` | `eth/ipv4/tcp` | `(empty string)` |
| `layer-chain` | `layer.go::parseLayerChain` | `eth/ipv4/tcp` | `eth//tcp` (empty layer) |
| `where-clause` | `where.go::parseWhereClause` | `... where tcp.dport == 443` | `... where` (empty expression) |
| `capture-clause` | `capture.go::parseCaptureClause` | `... capture headers+64` | `... capture` (empty spec) |

### 1.2 Layers

```ebnf
layer          ::= layer-atom quantifier?
layer-atom     ::= proto-name ('@' label)? predicate-list?
                 | '(' layer ('|' layer)+ ')'        (* alternation *)
proto-name     ::= [a-z] [a-z0-9_]*
label          ::= [a-zA-Z_] [a-zA-Z0-9_]*
quantifier     ::= '?' | '+' | '*' | '{' INT '}' | '{' INT ',' INT? '}'
```

| Production | Parser | Example |
|---|---|---|
| `layer` | `layer.go::parseLayerItem` | `ipv4@outer[ttl==64]` / `vlan[tci==100]+` |
| `layer-atom` (proto) | `layer.go::parseProtoLeaf` | `ipv4@outer` |
| `layer-atom` (alt) | `layer.go::parseLayerAltGroup` | `(vlan\|qinq)` |
| `quantifier` | `layer.go::parseQuantifier` / `parseQuantRange` | `?` / `+` / `{1,4}` |

Write the predicate before the quantifier. `vlan[tci==100]+` is accepted; `vlan+[tci==100]` is a syntax error. A layer accepts only one `[...]`; separate several conditions inside it with commas, as in `[a==1, b==2]`.

The resolver and the code generator enforce these limits:
- An alternation has 2 to 4 alternatives, cannot be the first layer, and cannot take a quantifier. Each alternative needs a Field dispatch from the parent. NoCheck is not allowed. Nested groups are flattened, and the alternatives may have different header sizes.
- `?` and `*` cannot be the first layer, because they must peek at the parent's dispatch.
- A protocol can have at most 2 labels.

### 1.3 Predicates

```ebnf
predicate-list ::= '[' predicate (',' predicate)* ']'     (* a comma means AND *)
predicate      ::= field-path op value
                 | option-segment '.valid'                (* tcp[options.valid]: the option region is intact (D-029) *)
                 | field-path 'in' value-list             (* OR-chain of value / integer '..' integer; addresses and CIDRs allowed *)
                 | field-path 'in' '@' set-name           (* pinned-map set lookup *)
field-path     ::= field-name ('.' field-name)*            (* aux access: <aux>.<field>; options also as options.<NAME>.<field> *)
field-name     ::= [a-z] [a-z0-9_]*
op             ::= '==' | '!=' | '<' | '<=' | '>' | '>='
value          ::= integer | ipv4 | ipv4-cidr | ipv6 | ipv6-cidr | mac
                 | const-name                            (* a named constant declared by the field's enum bit<N> *)
value-list     ::= '[' alternative (',' alternative)* ']'
alternative    ::= value | integer '..' integer              (* range includes both ends; `in` only *)
set-name       ::= [a-z] [a-z0-9_]*                        (* a set declared with --set NAME= *)
const-name     ::= [A-Za-z_] [A-Za-z0-9_]*               (* case-sensitive; e.g. SYN, ECHO_REQUEST *)
integer        ::= '-'? ('0' [xX] [0-9a-fA-F]+ | '0' [oO] [0-7]+ | [0-9]+)    (* range: [-2^63, 2^64); no 0 before other decimal digits *)
ipv4           ::= INT '.' INT '.' INT '.' INT              (* each INT: 0..255, no leading zeros *)
ipv4-cidr      ::= ipv4 '/' INT                             (* INT: 0..32, host bits must be zero *)
ipv6           ::= (* RFC 4291 form; zone id (%xxx) and brackets rejected *)
ipv6-cidr      ::= ipv6 '/' INT                             (* INT: 0..128, host bits must be zero *)
mac            ::= [0-9a-fA-F]{2} (':' [0-9a-fA-F]{2}){5}   (* 6 colon-separated octets *)
```

| Production | Parser | Example |
|---|---|---|
| `predicate` (cmp) | `predicate.go::parsePredicate` | `[dport==443]`, `[src!=fe80::1]`, `[opt.next_ext == 0]` |
| `predicate` (in) | `predicate.go::parsePredicate` (`PredIn` branch) | `[dport in [80, 443]]`, `[dport in [80, 1000..2000]]` |
| `predicate` (in @set) | `predicate.go::parsePredicate` (`PredInSet` branch) | `gtp[teid in @teids]`; for a composite key, `gtp[teid in @f, msg_type in @f]`, which names the same set once per key field and matches when the pair of values is one entry of `@f`. [Create and update set maps](cli/sets.md) describes composite keys |
| `predicate` (named constant) | `predicate.go::parsePredicate` | `tcp[flags == SYN]`, `icmp[type in [ECHO_REQUEST, ECHO_REPLY]]` |
| `field-path` (1-part) | `predicate.go::parseFieldPath` | `dport` / `src` |
| `field-path` (2-part = aux) | `predicate.go::parseFieldPath` | `opt.next_ext` (a field of the GTP auxiliary header) |
| `field-path` (3/4-part = option) | `predicate.go::parseFieldPath` | `options.MSS.value`, `options.SACK.blocks[0].left`; a stack inside an option is reached through the option |

`==` and `!=` work on every value type. `<`, `<=`, `>`, and `>=` work on integers and on IPv4, IPv6, and MAC address literals, comparing wire bytes as unsigned integers. CIDRs accept only `==` and `!=`.

`field in [...]` is true when the field matches any alternative. Alternatives can mix values (integers, IPv4, IPv6, MAC, CIDR) and inclusive ranges `lo..hi`. Both range ends must be integers from 0 to below 2^64, and negative numbers and addresses are rejected. A 128-bit field therefore cannot use a range containing values of 2^64 or more.

Octal uses the `0o` prefix, and a decimal with a leading zero such as `010` is an error because readers disagree on 10 versus 8. Besides the `integer` spellings, range ends also accept `0b` binary and `_` between digits, as in `[dport in [1_000..0x7d0]]` for 1000 to 2000.

A `const-name` is a name declared by the vocabulary's `enum bit<N>` when the field has that type. `tcp[flags == SYN]` is the same predicate as `tcp[flags == 2]`. `bpf-ninja --dsl-help <proto>` lists the names of each field. The rules are in [Kunai DSL types and operations (§4.8)](./dsl-types.md#48-named-constants).

There is no predicate that tests a flag. Test flags in the where clause with bitwise `&`, as in `tcp.flags & SYN != 0`. Write `tcp.flags & (SYN | ACK) == SYN` for SYN set and ACK clear ([Kunai DSL types and operations (§6.1)](./dsl-types.md#61-arithmetic-operators-----------)).

CIDR special cases are listed below (see [Kunai DSL types and operations (§4.5)](./dsl-types.md#45-cidr-literals) for the type rules).

| CIDR form | Behavior |
|---|---|
| `/0 ==` | Compiles to no instructions and always matches |
| `/0 !=` | Compiles to `Ja dsl_reject` and never matches |
| v4 `/32`, v6 `/128` | Collapses to a host match |
| Nonzero host bits | Rejected at parse time; `10.0.0.5/24` requires `10.0.0.0/24`, and boundary mismatches like `10.0.0.5/30` fail with `network would be 10.0.0.4/30` |

A bracket aux predicate `proto[<aux>.<field> op value]` reads an auxiliary header field, such as `gtp[opt.next_ext == 0]` for `next_ext == 0` in the GTP-U opt block. For a gated aux header like GTP's `opt`, the resolver derives the extraction condition from the parser machine's state graph and codegen emits the gate. When the gate fails (aux not extracted), the predicate is false and the packet is rejected. Aux header stacks such as `gtp.exts` or `srv6.segments` require an index inside brackets, or `where any/all(...)`.

### 1.4 Where clause

```ebnf
or-expr        ::= and-expr (('or' | '||') and-expr)*
and-expr       ::= not-expr (('and' | '&&') not-expr)*
not-expr       ::= ('not' | '!') not-expr | atom
atom           ::= '(' or-expr ')'
                 | bool-atom                                  (* bare Bool: tcp.syn / gtp.opt.exists / tcp.options.valid / true *)
                 | action-atom
                 | quant-atom
                 | cmp-expr                                   (* literal allowed on either side *)
bool-atom      ::= bool-literal | aux-exists | field-ref      (* Int<N> field also coerces to Bool here *)
bool-literal   ::= 'true' | 'false'
aux-exists     ::= field-ref '.' 'exists'
action-atom    ::= 'action' '==' action-value                 (* only this form: no '!=', no swapped operands *)
action-value   ::= ident                                      (* host-registered action name; see below *)
quant-atom     ::= ('any' | 'all') '(' or-expr ')'
cmp-expr       ::= cmp-operand op cmp-operand
cmp-operand    ::= arith-expr | network-literal
arith-expr     ::= arith-term (('+' | '-' | '|' | '^') arith-term)*
arith-term     ::= arith-factor (('*' | '/' | '%' | '&' | '<<' | '>>') arith-factor)*
arith-factor   ::= ('-')? integer | wide-integer | builtin-call | field-ref | const-name | '(' arith-expr ')'
                                                                (* const-name = a named constant of the enum of the fields in the same comparison (dsl-types.md §4.8) *)
builtin-call   ::= 'pkt_len' '(' ')'                          (* packet length in bytes, type Int<32> (D-056); not a reserved keyword *)
wide-integer   ::= 'int<128>(' [0-9]+ ')'                    (* no spaces; range [0, 2^128); type Int<128> (D-038) *)
field-ref      ::= ident index? ('.' ident index?)*           (* see field-ref shapes below *)
index          ::= '[' (integer (':' integer)? | field-ref) ']'
                                                                (* `[N]` = aux stack static index *)
                                                                (* `[lo:hi]` = bit-slice; half-open, bit 0 = MSB; see dsl-types.md §3.4 *)
                                                                (* `[<field-ref>]` = aux stack dynamic index *)
network-literal ::= ipv4 | ipv4-cidr | ipv6 | ipv6-cidr | mac
```

#### action and comparisons

The `action` keyword is an atom reserved at the DSL level. A host can register a single register that holds the packet's completion state, and a filter can test it. The XDP host (`--mode exit`) exposes the XDP return value, and the tc host adapter exposes the TC verdict, as the completion-state register through `Capabilities.Lang.Action`.

The resolver looks up the `ident` on the right in the name → int32 mapping that the host registered, so the host, not the DSL, decides which names are valid. The bundled XDP host adapter registers `XDP_ABORTED`, `XDP_DROP`, `XDP_PASS`, `XDP_TX`, and `XDP_REDIRECT`.

The left and right operands are symmetric. `cmp-expr` allows an IPv4, IPv6, MAC, or CIDR network literal on either side, so you can write `443 == tcp.dport`, `10.0.0.0/24 == ipv4.dst`, and `fe80::1 == ipv6.src`. The lexer reads the start of each operand in value mode to find a network literal, and the comparison checks that the other side is a single field-ref. Ordered comparisons with a network literal are rejected. For the type rules, see [Kunai DSL types and operations (§6.2)](./dsl-types.md#62-comparison-operators------).

#### Bool context and parentheses

When a `field-ref` stands in the `bool-atom` position and the field has type `Int<N>`, it is coerced to Bool as `!= 0`, as in C. See [Kunai DSL types and operations (§5.4)](./dsl-types.md#54-intn--bool-coercion-bool-context).

A `bool-atom` takes one of three forms, shown in the first three lines below. The fourth line joins a parenthesized comparison and a `bool-atom` with `==`, a form described after the next paragraph.

```
where true                              # bool-literal
where gtp.opt.exists                    # aux-exists (whether the aux header was extracted)
where tcp.dport                         # field-ref → Int<16>→Bool decay (`!= 0`)
where (tcp.dport == 443) == gtp.opt.exists   # bool-eq (iff) through parentheses
```

Parentheses keep the type of the expression inside them. `(tcp.dport) == 443` is the same integer comparison as `tcp.dport == 443`, and `(tcp.dport + 1) > 444` is an ordered integer comparison too. The `!= 0` conversion to Bool happens only in a Bool context, such as a whole `where` or the operand of a logical operator. `gtp.opt.exists == true` and `true == gtp.opt.exists` both compare two Bools.

A form that joins `bool-atom`s with `==` or `!=` is handled as `WAtomBoolEq` (iff / xor) ([Kunai DSL types and operations (§6.2)](./dsl-types.md#62-comparison-operators------)).

#### field-ref shapes and precedence

The field-ref shapes, that is, the field accesses you can use in a where clause:

| Shape | Example | Meaning |
|---|---|---|
| `proto.field` | `tcp.dport` | A field of the primary header |
| `@label.field` | `outer.src` | Selects one instance by label when the protocol occurs more than once |
| `proto.aux.field` | `gtp.opt.next_ext` | A field of a single aux header (gated automatically) |
| `proto.aux.exists` | `gtp.opt.exists` | Bool: whether the aux header was extracted. Can stand alone as a bool atom, as in `where gtp.opt.exists` |
| `proto.options.valid` / `proto[options.valid]` | `tcp.options.valid`, `tcp[options.valid]` | Bool: whether the declared option region (the IHL of ipv4, the data_offset of tcp, the opt_len of geneve) could be read intact. A broken region does not reject the packet; the layer is treated as having no options (D-029), so use this to drop broken packets. False when the layer is absent |
| `proto.stack[N].field` | `srv6.segments[0].addr` | The Nth entry of an aux header stack (static index) |
| `proto.stack[proto.f].field` | `srv6.segments[srv6.last_entry].addr` | Dynamic index (taken from a field of the parent header) |
| `proto.options.NAME.field` | `tcp.options.MSS.value` | TCP/IPv4 option lookup; `<NAME>` is a declared option |

| Production | Parser | Example |
|---|---|---|
| `or-expr` | `where.go::parseOrExpr` | `tcp.dport == 443 or tcp.dport == 80` |
| `and-expr` / `cmp-expr` / `arith-expr` | `where.go::parseWhereExpr` | `... and ipv4.ttl > 64` / `ipv4.total_length > 100` / `ipv4.total_length - 20` |
| `not-expr` | `where.go::parseWhereNot` | `not action == XDP_DROP` |
| `action-atom` | `where.go::parseActionAtom` | `action == XDP_DROP` (fexit only) |
| `quant-atom` | `where.go::parseWhereQuantifier` | `any(srv6.segments.addr == fc00::1)` |
| `atom` | `where.go::parseWherePrimary` | `outer.dst` / `0xc0a80101` / `tcp.options.MSS.value` |

`parseWhereExpr` handles all binary operators in one function by precedence climbing. From weakest to strongest, there are five levels: `or`, `and`, comparison, the add class (`+` `-` `|` `^`), and the mul class (`*` `/` `%` `&` `<<` `>>`).

#### Quantifiers and limits

`any(EXPR)` is true if an entry in the auxiliary header stack satisfies `EXPR`.
`all(EXPR)` is true if the parser retained every entry and each satisfies `EXPR`.
The body may refer to the same stack several times without an index. The resolver requires exactly one stack to iterate.

The loop is unrolled statically for the stack capacity unless the expression meets the `bpf_loop` condition in [Read the Kunai compiler pipeline (§5.5)](./dsl-conditions.md#55-expand-any-and-all). Parent-counted stacks such as SRv6 segments add an `iter < parent.last_entry+1` guard per iteration so entries past the real count do not match. For example, `where any(srv6.segments.addr == fc00::1)` checks whether the path contains that segment. `any` and `all` range only over aux header stacks, not quantified layers such as `vlan+`, so `eth/vlan@v+/ipv4/tcp where all(v.tci < 4096)` is a type error.

Key limits of the where clause:

| Item | Limit |
|---|---|
| Arithmetic nesting | Up to 16 levels (`maxArithDepth`); 17 or more is `ErrNotImplemented`. Cases where both sides nest 16 levels or where the limit drops inside `Bool == Bool` are covered in [the operators section of the bpf-ninja DSL usage guide](./dsl-usage.md#operators). |
| `action == NAME` | Works only when the host provides `Action` and `ActionFetcher` in `Capabilities.Lang`. For XDP, fexit attach (`--mode exit`) enables it via `pkg/kunai/host/xdp.FexitCapabilities()`. |
| Repeated protocols | When a protocol occurs at two or more levels, `proto.field` is ambiguous and `@label.field` is required. |
| Aux / stack / options | Look inside a wrapper protocol, so the protocol must declare an `out` parameter ([§6 Variable-length headers](dsl-walk.md)). |
| Bracket and where forms | Aux helpers and stack walks work in both `proto[...]` and `where`. Aux fields compare with integers, addresses, and CIDRs, as in `srv6[segments[0].addr == fc00::/16]` or `where any(srv6.segments.addr == fc00::/16)`. |

### 1.5 Capture clause

```ebnf
capture-spec   ::= 'all'
                 | 'headers' ('+' INT)?
                 | 'absolute' INT
                 | IDENT ('+' INT)?                 (* layer label or protocol name *)
                 | field-ref (',' field-ref)*       (* parser only, codegen reject *)
```

| Production | Parser | Example |
|---|---|---|
| `capture-spec` | `capture.go::parseCaptureSpec` | `all` / `headers` / `headers+64` / `inner+64` / `ipv4` / `absolute 96` |
| `CapToLayer` | `capture.go::parseCaptureIdent` | `inner` (label) / `ipv4` (protocol, when it occurs once in the chain) |
| `CapAbsolute` | `capture.go::parseCaptureIdent` (`text == "absolute"`) | `absolute 96` |
| (CapFields) | `capture.go::parseCaptureSpec` (`CapFields` branch) | `tcp.flags, ipv4.dst` *(codegen reject)* |

Semantics:
- `headers (+N)?` captures the sum of the fixed header sizes of every layer in the chain, plus N bytes when given.
- `<label_or_proto> (+N)?` captures up to the end of the named layer, plus N bytes when given. A protocol name that matches more than one candidate is an ambiguous error, and a name that is not in the chain is an unknown error.
- `absolute N` captures a fixed N bytes from the start. It does not depend on the shape of the chain and has no quantifier limits; the resolved capture length must stay within `65535` bytes (16-bit `caplen` limit).

Limits:
- In a filter with a quantified layer (`?`/`+`/`*`/`{n,m}`), `headers (+N)?` and `<label_or_proto> (+N)?` capture up to the length reached when the quantified layer matches its maximum count. A packet with fewer layers gets that many extra bytes. See the capture section of [Writing filter expressions with examples](./dsl-usage.md).
- A per-capture `where` is ANDed with the `where` of the whole filter.
- `absolute` is a contextual keyword inside capture. In the rare case where a label is named `absolute`, write `absolute+0` to force the label reading.

## 2. p4lite vocabulary DSL

This language describes the contents of `pkg/kunai/protocols/*.p4`. It is a strict subset of the [P4-16 specification](https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html).

### 2.1 Top level

```ebnf
file           ::= top-decl*
top-decl       ::= header-decl | enum-decl | const-decl | extern-decl | parser-decl
extern-decl    ::= 'extern' ident '{' opaque-body '}'        (* body skipped; the vocab loader does not read it *)
```

| Production | Parser | Example |
|---|---|---|
| `file` | `vocab/p4lite/parser.go::Parse` | (a whole protocol file) |

The rejected keywords (`vocab/p4lite/lexer.go::rejectedKeywords`) are `action`, `table`, `control`, and `apply`. `extern` is accepted with any name, its body is skipped as opaque, and the vocabulary loader does not read the declaration. The only extern a parser block can instantiate is `ParserCounter`, which mechanism 8 uses.

### 2.2 Header

```ebnf
header-decl    ::= 'header' ident '{' field+ '}'
field          ::= field-type ident ';'
field-type     ::= 'bit' '<' INT '>' | ident                 (* ident = the name of an enum declared above *)
enum-decl      ::= 'enum' 'bit' '<' INT '>' ident '{' enum-member (',' enum-member)* ','? '}'
enum-member    ::= ident '=' integer
```

| Production | Parser | Example |
|---|---|---|
| `header-decl` | `vocab/p4lite/parser.go::parseHeader` | `header eth_h { bit<48> dst; ... }` |
| `enum-decl` | `vocab/p4lite/parser.go::parseEnum` | `enum bit<8> icmp_type_t { ECHO_REPLY = 0, ECHO_REQUEST = 8, }` |

Limits:
- N in `bit<N>` is 1..2048.
- The bits of all fields add up to a whole number of bytes; the loader enforces this.
- The primary header is named `<filename>_h`; for example, `mpls.p4` declares `mpls_h`.
- A field type is `bit<N>` or the name of an `enum bit<N>` declared above. `int<N>`, `varbit<N>`, and `bool` fields are valid P4, but p4lite leaves them out and does not support them.
- `enum` is only the P4-16 serializable enum (`enum bit<N>`, N in 1..64). Every member needs a value, and the value must fit in `bit<N>`. The valueless `enum E { A, B }` and annotations on an enum are rejected.
- A top-level name is unique in the file across headers, enums, consts, externs and parsers. An empty enum and two members of one name are rejected too. So is a member named `_`, a P4-16 keyword, or a word of the Kunai filter language such as `and`, `any` and `exists`.

### 2.3 Const

```ebnf
const-decl     ::= 'const' const-type ident '=' literal ';'
const-type     ::= 'bit' '<' INT '>' | 'bool'
literal        ::= integer | 'true' | 'false'
```

| Production | Parser | Example |
|---|---|---|
| `const-decl` | `vocab/p4lite/parser.go::parseConst` | `const bit<16> KUNAI_IPV4_ETH_ETHERTYPE = 0x0800;` |

The loader classifies dispatch constants by name, using the regexes in `vocab/loader.go`. A constant for an inter-layer dispatch must have the `KUNAI_` prefix; the loader strips the prefix before applying the regexes. Value-only constants such as routing_type or option kind values, and structural constants such as `MAX_DEPTH` and `CHAIN_END`, have no prefix.

| Name pattern | Regex | Meaning |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `reField` | Dispatch to this protocol when the parent's `field` has this value |
| `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT[_NAME]` | `reField` + `reAltDispatch` | Another accepted value for the same edge. The loader merges it into the `AltValues` of the base constant, and the dispatch fires on any of the values. `<NAME>` records where the value comes from, such as `KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY = 8472`. The numbered form `_ALT<n>` is an error, and `_alt` is reserved at the end of a field name |
| `KUNAI_<SELF>_<PARENT>_NO_CHECK = true` | `reNoCheck` | Declares the pair without testing a parent field. A different child protocol can supply its own check. |
| `<SELF>_MAX_DEPTH = N` | `reMaxDepth` | The number of instances an open quantifier (`+`, `*`, `{n,}`) stands for, and the iteration bound of the protocol's parser loops. The default is 8. The loader accepts at most 64, and the code generator sets lower limits for each use, listed in [Read the Kunai compiler pipeline (§6.6)](./dsl-walk.md#66-iteration-limits) |
| `<SELF>_CHAIN_END_<FIELD> = V` | `reChainEnd` | Condition that ends the chain (for example the MPLS s-bit) |

A constant named `<SELF>_<PARENT>_SANITY_<TYPE>` cannot be used. Declare the value check as a self-validating dispatch in the parser block instead, in the form `transition select(field) { v: accept; default: reject; }`. When the `reSanityName` regex matches a name of that form, the loader rejects it with an explicit error.

Limits:
- The bit width is 1..64, and the value is held as a uint64.
- Integer literals are decimal or `0x` hexadecimal only. `0b` binary, `0o` octal, and sized literals such as `8w0xff` are not supported.
- Expressions such as `A + 1` and references to other names are not allowed.

### 2.4 Parser fragment

```ebnf
parser-decl    ::= 'parser' ident '(' params ')' '{' counter-decl? state+ '}'
params         ::= param (',' param)*
param          ::= 'packet_in' ident
                 | 'out' type-ref ident
type-ref       ::= ident ('[' INT ']')?              (* header stack *)
counter-decl   ::= 'ParserCounter' '(' ')' ident ';'  (* mechanism 8: pc; declared once, scoped to the parser block *)
state          ::= 'state' ident '{' stmt* transition '}'
stmt           ::= ident '.' 'extract' '(' arg ')' ';'                                   (* primary / aux header extract *)
                 | 'pkt' '.' 'advance' '(' advance-arg ')' ';'                           (* mechanism 1 / 8 trailer skip *)
                 | ident '.' counter-op ';'                                              (* mechanism 8 ParserCounter ops: pc.set / pc.decrement *)
arg            ::= ident ('.' ident)?                (* ident or ident.next *)
advance-arg    ::= integer                                                               (* template C: literal byte count *)
                 | '(' '(' 'bit' '<' INT '>' ')' field-operand ')' '<<' integer
                                                                                          (* template A: ((bit<N>)(hdr.<F> - K)) << S or ((bit<N>)(hdr.<F> & MASK)) << S *)
                 | '(' '(' 'bit' '<' INT '>' ')' lookahead-slice ')' '<<' integer
                                                                                          (* template B: lookahead-driven trailer (TCP TLV options length byte) *)
field-operand  ::= '(' ident '.' ident ('-' integer | '&' integer) ')'                   (* subtract form (IPv4 IHL / TCP data_offset) or mask form (IPv6 / SRH hdr_ext_len) *)
lookahead-expr ::= 'pkt' '.' 'lookahead' '<' 'bit' '<' INT '>' '>' '(' ')'
lookahead-slice ::= lookahead-expr '[' INT ':' INT ']'                                   (* required slice, written [hi:lo]: inclusive, bit 0 = LSB, hi >= lo *)
counter-op     ::= 'set' '(' counter-set-arg ')'
                 | 'decrement' '(' counter-decrement-arg ')'
counter-set-arg ::= '(' '(' 'bit' '<' INT '>' ')' field-operand ')' '<<' integer         (* shifted form, same shape as template A: pc.set(((bit<N>)(hdr.<F> - K)) << S) *)
                 | '(' 'bit' '<' INT '>' ')' '(' ident '.' ident ('+' integer)? ')'       (* bare-cast form, an element count without a shift: pc.set((bit<N>)(hdr.<F> + K)) *)
counter-decrement-arg ::= integer                                                         (* pc.decrement(<INT>) *)
                 | ident '.' ident                                                        (* pc.decrement(<aux>.<field>) *)
                 | '(' 'bit' '<' INT '>' ')' lookahead-slice                              (* pc.decrement((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) *)
transition     ::= 'transition' transition-target ';'
transition-target ::= 'accept' | 'reject' | ident
                 | 'select' '(' key-list ')' '{' case+ '}'
key-list       ::= key (',' key)*
key            ::= ident ('.' ident)*                                                    (* dotted field path *)
                 | lookahead-expr                                                         (* pkt.lookahead<bit<N>>() as a select key; a bit-slice is not accepted here *)
                 | ident '.' 'is_zero' '(' ')'                                            (* pc.is_zero() — bool match-key, paired with `true` / `false` cases *)
case           ::= case-keyset ':' transition-target ';'
case-keyset    ::= integer | 'true' | 'false' | '_' | 'default'
                 | ident                                                                 (* the name of a bit<N> const *)
                 | ident '.' ident                                                       (* an enum member: gtp_ext_type_t.NONE *)
                 | '(' case-keyset (',' case-keyset)* ')'
```

| Production | Parser | Example |
|---|---|---|
| `parser-decl` | `vocab/p4lite/parser.go::parseParser` | `parser EthParser(packet_in pkt, out eth_h hdr) {...}` |
| `state` | `vocab/p4lite/parser.go::parseState` | `state start { pkt.extract(hdr); transition accept; }` |
| `transition` | `vocab/p4lite/parser.go::parseTransition` | `transition select(eth.ethertype) { 0x0800: ipv4; default: reject; }` |

Parameter directions are `packet_in` and `out` only; `in` and `inout` are not supported. Statements are limited to `obj.extract(target)`, `obj.extract(target.next)`, `pkt.advance(...)`, `pc.set(...)`, and `pc.decrement(...)`. `verify`, assignments, `if`, and `else` are not supported (see `vocab/p4lite/conformance_test.go::TestSubsetRejectsParserStatementsBeyondExtract`).

`pkt.advance` accepts three templates:

| Template | Form and use |
|---|---|
| A | `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` sets trailer length from a primary-header field times a scale (IPv4 IHL, TCP `data_offset`). A mask form uses `& MASK` instead of `- K` (internals §6.5 mechanism 1). |
| B | `pkt.advance(((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) << S)` peeks at a wire length byte (TCP TLV options). The slice is required in inclusive `[hi:lo]` order (bit 0 = LSB); reversed `[0:7]` fails with `use [hi:lo] convention` (§6.5 mechanism 7). |
| C | `pkt.advance(<INT>)` skips a fixed number of bytes, as in `pkt.advance(8)`. |

`pc.set(...)` can be called only in the start state of a parser block. The counter resets to 0 at each parser invocation and can change only once. Its shift form sets byte counts using `pc.set(((bit<N>)(hdr.<F> - K)) << S)` or its mask form, as in template A. Its bare-cast form sets element counts with `pc.set((bit<N>)(hdr.<F> + K))`, with no shift and an optional `+ K`. Passing only a field name such as `pc.set(hdr.<F>)` is not supported.

`pc.decrement(N)`, `pc.decrement(<aux>.<field>)`, and `pc.decrement((bit<N>)pkt.lookahead<bit<M>>()[hi:lo])` run on each self-loop iteration, and reaching zero fires the `true` case of `select(pc.is_zero())`. A `pkt.lookahead<bit<N>>()` used as a `select` key cannot take a slice. `select` cases accept integers, `true`/`false` for a one-key bool match, `_`, `default`, tuples, and named integer constants declared in the same file; masks (`val &&& mask`) and ranges (`a..b`) are not supported.

By convention, the bundled vocabulary declares the trivial block `parser <Proto>Parser(...) { state start { pkt.extract(hdr); transition accept; } }` even for fixed-size protocols such as vlan, udp, and icmp. The loader detects this shape with `isTrivialMachine` and folds it into the fixed-size code path, `ParseStateMachine = nil`. The block does not change the generated BPF, but it gives every vocabulary file the same three parts (header, constants, parser block) and lets `make p4c-check` pass without special cases.

### 2.5 Example file

The smallest vocabulary example is this excerpt from `pkg/kunai/protocols/eth.p4`:

```p4
header eth_h {
    bit<48> dst;
    bit<48> src;
    bit<16> ethertype;
}

const bool KUNAI_ETH_MPLS_NO_CHECK = true;

parser EthParser(packet_in pkt, out eth_h hdr) {
    state start {
        pkt.extract(hdr);
        transition accept;
    }
}
```

## 3. Maintenance rules

A grammar change requires these updates in the same pull request:

1. The EBNF rule on this page
2. The parser function in `pkg/kunai/parser/` or `pkg/kunai/vocab/p4lite/`
3. The example columns of the tables on this page
4. [Kunai DSL types and operations](./dsl-types.md), if the change affects types

No automated test catches a mismatch between this page and the parser; review keeps them in step. `TestDocMarkedDSLExamples` compiles and checks only the examples in code blocks marked `# compiles` or `# ErrNotImplemented`, reading the marked examples of the Japanese pages.

## 4. Chain root convention

The grammar does not restrict the root of a `layer-chain`, but in practice:

- For packets that arrive over Ethernet at XDP or tc, start the chain with `eth/...`. At tc clsact the packet the filter reads also starts at the Ethernet header.
- For VLAN/QinQ stacking, write `eth/(vlan|qinq)/...`.
- For the inner packet of VXLAN, write the outer and inner chain as `eth/ipv4/udp/vxlan/eth/...`.

Exceptions:

- At L3-start targets (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`), the packet starts at L3, so start with `ipv4/...` or `ipv6/...`. An `eth` root gives a warning and reads the wrong offsets.
- At L7 payload targets (`sk-skb`, `sk-msg`, `PacketStartsAtPayload`), omit the layer chain (for example `where action == SK_PASS`). Layer-less filters reject `capture headers` and `capture headers+N`.
- A short chain is valid when you want to check the generated code for one protocol, for example while you learn to write a vocabulary.

At L2 targets (`xdp`, `tc`, `socket-filter`), a root other than `eth` gives a resolver warning. At L3 targets, the warning is for a root other than `ipv4` or `ipv6`.

## 5. References

- [The official P4-16 v1.2.5 specification](https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html). Its BNF is the P4 grammar in Appendix G.
- [p4c parser grammar](https://github.com/p4lang/p4c/blob/main/frontends/parsers/p4/p4parser.ypp)
- [Writing filter expressions with examples](./dsl-usage.md) is the user-facing guide and a less formal version of this page.
- [`pkg/kunai/vocab/p4lite/conformance_test.go`](../../pkg/kunai/vocab/p4lite/conformance_test.go) pins the P4-16 syntax that p4lite rejects and is the normative definition of the subset boundary.
