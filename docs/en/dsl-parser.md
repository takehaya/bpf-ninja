# 2. Lexing and parsing

<div class="guide-body">

[Back to the compiler overview](dsl-internals.md)

This section describes how `lexer` and `parser` turn an expression into an AST.
The parser keeps protocol and field names as strings; the resolver checks whether they exist.

## 2.1 Token kinds

The token kinds are defined as `TokenKind` in `lexer/token.go`.
A `Token` has `Kind`, `Text`, `Int`, `IntHi`, `Value` and `Pos`.

| Group | `TokenKind` |
|---|---|
| End, identifiers, numbers | `TokEOF`, `TokIdent`, `TokInt`, `TokValue`, `TokWide` |
| Keywords | `TokWhere`, `TokCapture`, `TokAll`, `TokAny`, `TokHeaders`, `TokAnd`, `TokOr`, `TokNot`, `TokIn`, `TokAction`, `TokTrue`, `TokFalse` |
| Symbols | `TokSlash`, `TokAt`, `TokLBracket`, `TokRBracket`, `TokLParen`, `TokRParen`, `TokLBrace`, `TokRBrace`, `TokComma`, `TokDot`, `TokPipe`, `TokQuestion`, `TokPlus`, `TokStar`, `TokMinus`, `TokPercent`, `TokAmp`, `TokCaret`, `TokShl`, `TokShr`, `TokColon`, `TokEq` |
| Comparisons | `TokEqEq`, `TokNeq`, `TokLt`, `TokLe`, `TokGt`, `TokGe` |

The `keywords` table decides the keywords: an identifier whose spelling appears in the table gets the matching kind.
`absolute` is not in the table and is read as `TokIdent`.
Only the capture clause parser treats `absolute` specially, by looking at the integer that follows.

`TokInt` is decimal, hexadecimal with `0x`, or octal with `0o`; a value that does not fit in 64 bits is an error.
`parseUint` also refuses a decimal number with a leading zero, such as `010`.
`TokWide` is a single token of the form `int<128>(n)`, with the low 64 bits in `Int` and the high bits in `IntHi`.
`TokValue` is a literal read in value mode, with the classified `*ast.Value` in `Value`.

## 2.2 The two reading modes

The lexer has two modes: `Lexer.Next` reads structure, and `Lexer.NextValue` reads values.
This keeps the `/` in `10.0.0.0/8` and the `:` in IPv6 addresses from being mistaken for layer separators or bit-slice separators.

`NextValue` treats everything up to whitespace, `]`, `,`, `)` or `}` as a single value.
A value may contain letters, digits, `.`, `:`, `/`, `_`, `-` and `%`.
`classifyValue` classifies that string in this order:

1. If it contains `..`, it is a range.
2. If it contains `/`, it is a CIDR.
3. If it has three `.` characters and no `:`, it is IPv4.
4. If it contains `:`, it is a MAC if `isMACShape` is true and IPv6 otherwise.
5. If it has the shape of an integer, it is an integer; if it has the shape of an identifier, it is an identifier.

An identifier value stays in the AST as `ast.ValIdent`.
The resolver decides whether it is a named constant of the field ([§3.4](dsl-resolver.md#35-resolve-field-references-and-check-types)).

The parser calls `advanceValue` to switch to `NextValue` when it reads the right-hand side of a comparison inside brackets and when it reads the value list of `in [...]`.
After that value, the parser reads the next token with `Next` again.

The parser reads network literals in the where clause differently, inside `parseWherePrimary`.
The parser stores in `preCurSnap` a `Snapshot` of the position where it began reading the previous token.
`tryNetworkLiteral` returns to that position with `Restore`, reads again with `NextValue`, and accepts the result as a literal if it is IPv4, IPv6, MAC or CIDR.

Before that re-read, `Next` has already read the first digits of the literal with `readInt`. Digits that do not form an integer, such as the `08` of `08:00:27:00:00:01`, do not cause an error there when `atNetworkLiteral` finds a network literal at that position.
Otherwise, the parser goes back, reads again with `Next`, and continues with an integer, `int<128>(n)` or a field path.

## 2.3 Build the layer chain and the quantifiers

`parser/layer.go` reads the layer chain.
`parseLayerChain` collects the `parseLayerItem`s separated by `/`, and `parseLayerItem` reads a `parseLayerAtom` and a quantifier.

- `parseProtoLeaf` reads `proto`, `@label` and the list of bracket predicates. If a label is in `reservedLabels`, `parseProtoLeaf` rejects it with `label %q collides with a reserved action symbol`.
- `parseLayerAltGroup` reads `(a|b|...)`. It requires at least two alternatives and caps nesting at `maxAltDepth`, 16.
- `parseQuantifier` turns `?`, `+` and `*` into `QuantOpt`, `QuantPlus` and `QuantStar`.
- `parseQuantRange` turns `{n}`, `{n,m}` and `{n,}` into `QuantRange`. `{n}` sets `RangeMax` to n, and `{n,}` sets `RangeMax` to -1.
- Two quantifiers in a row are an error: `cannot chain quantifiers`.

## 2.4 Read bracket predicates

`parsePredicateList` in `parser/predicate.go` reads the contents of the brackets, split at `,`.
`parsePredicate` reads a field path, then decides the predicate kind from the next token.

| Form | `PredKind` | How the value is read |
|---|---|---|
| `field op value` | `PredCmp` | Reads one value with `advanceValue`. |
| `field in [v1, v2, ...]` | `PredIn` | `parseValueList` reads the list in value mode. |
| `field in @name` | `PredInSet` | The identifier after `@` is the set name. |
| `options.valid` | `PredValid` | Takes no value. |

`tryParseIndexExpr` reads the subscripts of a field path.
If a subscript starts with an integer, it is a static index or a `[lo:hi]` bit-slice; if it starts with an identifier, it is a dynamic index `[proto.field]`.

## 2.5 Precedence in the where clause

`parseWhereExpr` in `parser/where.go` reads the where clause by precedence climbing.
There are six levels; a higher number binds tighter.

| Level | Constant | Operators |
|---|---|---|
| 1 | `precOr` | `or` |
| 2 | `precAnd` | `and` |
| 3 | `precNot` | The extent of the operand of `not` |
| 4 | `precCmp` | `==`, `!=`, `<`, `<=`, `>`, `>=` |
| 5 | `precAdd` | `+`, `-`, `\|`, `^` |
| 6 | `precMul` | `*`, `/`, `%`, `&`, `<<`, `>>` |

`not` reads its operand at `precNot`, so `not tcp.dport == 80` negates the whole comparison.
`whereValue` holds intermediate values and distinguishes arithmetic expressions, booleans and network literals.
`combineWhere` builds the next node from the operator and the kinds of the operands:

- `and` and `or` convert both sides to booleans and become `WAnd` or `WOr`. An integer operand becomes a `!= 0` comparison.
- A comparison with a network literal on one side becomes `WAtomLiteralCmp`. Only `==` and `!=` are allowed, and the other side must be a single field path.
- A comparison with a boolean on one side becomes `WAtomBoolEq`, and only `==` and `!=` are allowed.
- Any other comparison is `WAtomArith`; arithmetic and bit operations become `ast.ArithExpr`.

Two integer comparisons in a row are an error: `chained comparison not supported`.
`in` is not allowed in the where clause; the error tells you to use it inside brackets.
`(` can nest up to `maxParenDepth`, 32, and `parseWhereExpr` can recurse up to four times that depth.

`parseWherePrimary` reads the basic terms.
It tries, in order: `(`, `not`, `true` and `false`, `action == NAME`, `any(...)` and `all(...)`, a negative integer, a network literal, an integer, `int<128>(n)`, and a field path.
A field path that ends in `.exists` becomes `WAtomBoolExists`, and `<layer>.<option segment>.valid` becomes `WAtomBoolValid`.
An unqualified name such as `SYN` is read as a one-segment field path (`ArithField`) too.
The parser does not tell named constants apart; the resolver replaces them by their values, one comparison at a time.

## 2.6 Read the capture clause

`parser/capture.go` parses capture clauses, and if you write several, they all go into `Filter.Captures`.
Each clause can have its own `where` after it.

| Form | `CaptureKind` |
|---|---|
| `capture all` | `CapAll` |
| `capture headers` | `CapHeaders` |
| `capture headers+N` | `CapHeadersPlus` |
| `capture absolute N` | `CapAbsolute` |
| `capture <label or protocol>`, with or without `+N` | `CapToLayer` |
| `capture f1, f2` | `CapFields` |

The parser reads `absolute` as a label name when you write `capture absolute+0`.
For `CapFields`, the parser sets `Unsupported`, and codegen refuses it with `ErrNotImplemented`.

</div>
