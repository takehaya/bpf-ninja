# Supply map types from a loader ELF

Some loaders create a map without BTF, even though their ELF still has the key and value types.
An `inject-run` rule can then supply those types to the hook.
In a rule that names a single map with `map`, give `map_btf.elf` and the required `map_btf.sha256`.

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

When `map_btf` is present, `elf` and `sha256` are required; `key_type` and `value_type` are optional.
When `map_btf` is missing or `null`, `inject-run` supplies no map types.
An empty object, and any unknown keys inside it, are refused.

Replace `REPLACE_WITH_64_HEXADECIMAL_DIGITS` with the 64-digit hash printed by `sha256sum /path/to/loader-generated.o`.
Both upper and lower case are accepted.
A relative path is resolved against the supervisor's working directory.
The supervisor reads the file from its own filesystem on every load of the target program.
It parses as ELF the same bytes it hashed.

What is supplied is the BTF of the generated hook.
A supplied type must be plain data; typedefs and qualifiers are looked through.
Types with a special field such as a spin lock, a timer, or a kptr are refused. `xdp_md`, `__sk_buff`, `bpf_nf_ctx`, and `bpf_dynptr` are also refused because they have a special pointer ABI.

Because of these limits, the supplied types change only the hook metadata: the generated instructions, the trust in pointers, and the decision to copy a value stay the same.
`inject-run` never loads the ELF's instructions or maps, and leaves the live map, its contents, and its BTF alone.
With the types added to the BTF of the generated program, `--list-params --members` and `--arg-filter` can use the members.

At each load, `inject-run` first checks that the live map exists and whether it already has BTF, then reads the ELF.
The ELF must be a regular file of at most 64 MiB, and the read is bounded too.
Nothing reads the file in advance when `inject-run` starts, and nothing is cached.
A missing or wrong file therefore shows up as a failed injection, not as a configuration error.

## Matching rules and refusals

`map` must give a kernel map name of at most 15 bytes, and the rule cannot use `auto` or `dispatch`.
Types are supplied only for the plain-memory map kinds that typed lookup hooks handle: Hash, Array, PerCPUHash, PerCPUArray, LRUHash, LRUCPUHash, and LPMTrie.
Other map kinds, and the update, delete, push, pop, and peek ops, are refused.

A hook with `ops: ["lookup:miss"]` passes only the key, but the value type is still required because the whole map definition is checked.
Exactly one ELF map definition must match the name after truncation to 15 bytes, and the target program must reference exactly one live map of that name.
The map type, key size, value size, and flags must be equal, and the supplied key and value BTF types must have matching sizes.

| Condition | Result |
|---|---|
| The ELF is not a regular file, is larger than 64 MiB, cannot be read or parsed, or has another byte order | The injection is refused |
| The SHA-256 does not match | The injection is refused |
| The configured `sha256` is not 64 hexadecimal digits | The configuration is refused |
| The map is missing from the ELF or from the live program, or there is more than one candidate of that name | The injection is refused |
| The map type, key or value size, or flags differ | The injection is refused |
| A required BTF type is missing, a given name is ambiguous, or a BTF size differs | The injection is refused |
| The live map already has BTF | The types are not replaced, and the injection is refused |

A live map that already has BTF gets no types, even when its value type is an anonymous byte array.
On error, the normal `inject-run` policy applies.
Without `--fail-closed`, the original program may load unchanged, so pass that flag when the types must be supplied.

## Name types for a legacy map

A legacy map definition declares sizes instead of types. For such a map, the optional `map_btf.key_type` and `map_btf.value_type` name BTF types in the same ELF. For example, `"key_type": "u32", "value_type": "record"` inside `map_btf` works when each name selects exactly one layout of the right size.

- A name fills only a side declared by size. Where the ELF map definition already has a type, only a name of that same type is accepted; another type is refused even if its size matches.
- Names match in full. A unique `record` is selected even when `record___old` or `record___other` also exist; if only those flavors exist, `record` is refused.
- Give a struct name without the C `struct ` prefix. Candidates without a size such as forward declarations are ignored, and typedefs of the same underlying type count as one layout.
- Different layouts with the same name, and a struct and a union with the same name, are ambiguous and refused.
- A side without a name uses the type from the ELF map definition, so a definition without key and value types needs both names. Nothing is guessed from the source, and no missing type is created.

A matching size does not prove that the chosen type has the right meaning or member byte order, or that its layout still matches after loader relocations.
Two types of the same size with their members in another order pass these checks.
Choosing an ELF and types that describe the live map, including CO-RE and other loader adjustments, is up to you.
The hash pins the artifact you chose; it does not prove that the artifact is where the live map came from.

## Show members and capture

These steps show the members of a hook with supplied types, then select packets by one of them.

```sh
# Terminal 1: load with supplied types
sudo bpf-ninja inject-run --fail-closed --config rules.json --hooks-json hooks.json -- ./loader

# Terminal 2: inspect the hook members and capture from the loaded program
PROG_ID=$(jq '.programs[0].prog_id' hooks.json)
sudo bpf-ninja -p "$PROG_ID" --func observe --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func observe --arg-filter 'value->identity==7' -w selected.pcapng
```

Use the program ID recorded in `hooks.json` as `PROG_ID`.
Keep the loader running, and inspect the members and the capture in another terminal.
Without supplied types, the hook arguments of a map without BTF stay opaque byte arrays, and conditions on the original struct members fail.
The [CLI integration test](../../scripts/test/map-types.py) runs a loader that creates a map without BTF and compares the hooks with and without supplied types.
It also checks the selected packet bytes and the refusal of a map that already has BTF.

When a rule omits `static_untrusted` or sets it to false, `inject-run` tests whether global functions accept `arg:untrusted` arguments on the running kernel. If they do not, it makes the affected hooks static. Setting it to `true` forces the static form.
The `copy_read_only` copy and type supplementation are decided the same way. Only hooks that still need untrusted arguments after the copy take part in the automatic choice.

`hook_form.form` and `hook_form.reason` in `--hooks-json` record the choice and its reason, while `static`, `untrusted`, and `copied` on each hook give its actual form.
[Load on kernels without `arg:untrusted`](inject-observers.md#load-on-kernels-without-arguntrusted) describes the hook forms in detail.
