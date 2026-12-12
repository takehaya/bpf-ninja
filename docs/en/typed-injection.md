# Observe a u32 value with the library API

`inject.Transform` in `pkg/inject` lets your own Go loader add one observation call to an XDP program in an ELF before your loader loads it.
At a site you choose, the program calls a generated global function:

```c
int HOOK(u32 site, u32 value);
```

An fentry program attached to `HOOK` then sees `site`, the site's slot index, and `value`, the u32 the program loaded at that site.
Neither `inject-run` nor any other command calls `Transform`.
`inject-run` uses the lookup transform of the same package, which finds its stack floors from a trial load; [How pkg/inject rewrites a program](internals/inject-pipeline-and-abi.md) describes it.

`Transform` takes the stack floor from your audit of the ELF build in `Request.Stack`. It relies on that audit for register liveness, which no field carries; see [Know what you certify](#know-what-you-certify).

| Goal | Section |
|---|---|
| See a whole loader | [Try the smallest example](#try-the-smallest-example) |
| Fill in each field of the request | [Fill in the request](#fill-in-the-request) |
| Choose a site that the transform accepts | [Choose a site](#choose-a-site) |
| Know what you certify and what the transform checks | [Know what you certify](#know-what-you-certify) |
| Read the inserted instructions and the output | [Read the inserted instructions](#read-the-inserted-instructions), [Check the output](#check-the-output) |
| Know why a request is refused | [Refusals](#refusals) |

## Try the smallest example

`Example_cooperativeLoader` in [example_test.go](../../pkg/inject/example_test.go) is a loader that walks through every step.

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

- The loader reads the ELF bytes once and passes them to `Transform`. `Transform` clones the bytes, checks their SHA-256 against `ELFSHA256`, and parses the same bytes. It never reads a path.
- When `Transform` refuses, the loader stops. It does not fall back to the unmodified ELF.
- `res.Spec` goes to `ebpf.NewCollectionWithOptions`. The kernel's verifier decides whether to accept the transformed program only at that point.
- The path and the hash in the example are placeholders, so the example compiles but does not run.

To print `value` from the command line, run:

```sh
sudo bpf-ninja -p "$PROG_ID" --func HOOK --arg-echo
```
`--arg-echo` skips the function's first parameter, so it does not print `site`.
The first argument is a site number, not a packet context, so bpf-ninja cannot capture packets at this hook.

## Fill in the request

`Request` describes one transformation, and every field is required.

| Field | Contents |
|---|---|
| `ELFSHA256` | The SHA-256 of the ELF bytes you audited, as 64 hexadecimal digits |
| `ProgramName` | The ELF symbol of the program to transform. It must be a native `ebpf.XDP` program |
| `SitePC` | The site, as a raw slot index into the flattened `ProgramSpec.Instructions` before the transform. An `LdImm64` takes two slots, and appended subprograms count too. It is not an offset into the ELF section |
| `HookName` | The name of the generated function. It must be a C and BTF identifier of 1 to 127 characters, and no instruction symbol, function metadata, or BTF `Func` of the collection may use it already |
| `Load` | The `LoadShape` of the instruction at the site. `PtrReg` must be `R0`, and `Offset` is the offset of the load |
| `Stack` | The `StackAudit` of the program |

`Transform` uses two fields of `StackAudit`:

- `LowestOffset` is the most negative offset from `R10` that the program uses, including accesses through pointer aliases and in called subprograms. It must be in [-512, 0].
- `FrameRounding` is 16 only when you know the running kernel uses the JIT stack rule of Linux 6.9 and later. 0 and 32 select the 32-byte rule. Other values are refused.

`inject-run` fills the other two fields of `StackAudit`, `Frames` and `Source`, for the lookup transform.

## Choose a site

The site must be a load of exactly this shape:

```text
R2 = *(u32 *)(R0 + Offset)
```

The instruction after the site must write `R1` without reading it, because the inserted call overwrites `R1` with the site number.
These instructions qualify:

- a `mov` of an immediate or of a register other than `R1`
- a 64-bit immediate load
- a memory load through a pointer other than `R1`

An ALU operation that also reads `R1`, a jump that tests `R1`, a store, and a call leave `R1` live, so the transform refuses them.
`PtrReg` is fixed to `R0` because a valid load through `R0` proves that `R0` is initialized at the site, and the inserted instructions must save and restore it.

## Know what you certify

The transform checks only what it can see in the bytecode.
It cannot see register liveness, pointer aliases, or the stack use of called subprograms, so you certify those.

| The transform checks, and refuses otherwise | You certify |
|---|---|
| The ELF bytes are cloned and hashed to `ELFSHA256` before parsing, so the audit covers the bytes that are parsed | That `ELFSHA256` is the build you audited |
| The program is native XDP, and the instruction at `SitePC` is exactly `R2 = *(u32 *)(R0 + Offset)` | That this site holds the value you want to observe |
| The next instruction writes `R1` without reading it | That `R1`, `R3`, `R4`, and `R5` are dead or written before use after the site |
| The program has BTF function info on its first instruction and a source line at the start of every function | That the BTF describes the build you audited |
| Every direct reference to `R10` is at or above `LowestOffset`. The two 8-byte spill slots sit below it | That no pointer alias of `R10` reaches the spill slots, and that no called subprogram uses stack below `LowestOffset` |
| Every relocated branch, call, and callback target is an original instruction boundary, no branch offset overflows `int16`, and no call or callback offset overflows `int32` | Nothing |
| Every symbolic function reference names exactly one symbol in the program's flattened instructions, and every map load names a map of the collection | Nothing |
| `HookName` is a valid identifier, collides with no existing name, and no instruction refers to it already | Nothing |

The transform saves and restores only `R0` and `R2` around the call.

## Read the inserted instructions

The transform inserts six raw slots right after the site, on the fall-through path of the load:

```
*(u64 *)(r10 + spill0) = r0        ; save r0
*(u64 *)(r10 + spill1) = r2        ; save observed value
r1 = <SitePC>                      ; hook arg 1: site (zero-extended u32)
call HOOK                          ; hook arg 2 (r2) is the observed value
r0 = *(u64 *)(r10 + spill0)        ; restore r0
r2 = *(u64 *)(r10 + spill1)        ; restore value
```

### Generated hook and stack constraints

- The generated `HOOK` is appended as a global function with BTF function metadata and a generated source line, because the kernel needs line info for every function. Its body is `w0 = w1`, `w0 ^= w2`, and `exit`. It carries no `bpf-ninja:hook` tag.
- The spill slots go below `LowestOffset` rounded down to a multiple of 8. The offsets are computed in a wider integer type, so a very negative `LowestOffset` cannot wrap around into a positive offset. Slots that would go below -512 are refused.
- The frame that holds the slots also calls the hook, so the hook's frame adds to the call chains through that frame. The transform refuses a program whose call chains would then exceed a verifier stack limit that the original program stayed within.
- Under the 32-byte rule, the hook's empty frame counts as 32 bytes of the 512-byte combined limit, leaving 480 bytes for the site frame. With the two 8-byte spill slots below the floor, -464 is the deepest usable `LowestOffset`. Under the 16-byte rule, the site frame can use all 512 bytes.
- `pkg/injectcheck` checks this shape as P6. See [Independent checker (pkg/injectcheck)](../../pkg/injectcheck/README.md).

### Relocate references after the site

Instructions after the site shift by six slots, and the transform fixes up references to them:

- It rewrites numeric branch offsets, call constants, and callback-load constants.
- A branch to the instruction right after the site lands after the inserted slots, so it still skips the hook.
- It leaves symbolic BPF-to-BPF calls and callback loads for the loader to resolve by name.
- It keeps the BTF, line, map, and CO-RE metadata of the original instructions.

A callback load is an `LdImm64` with `BPF_PSEUDO_FUNC`.
A symbolic callback load must have the constant -1 and exactly one matching symbol.
A numeric one holds a signed `int32` offset counted from its first raw slot plus one.
Both must point to an instruction other than the entry that carries BTF function metadata.

## Check the output

`Result` describes what the transform produced.

| Field | Contents |
|---|---|
| `Spec` | The transformed collection, ready for `ebpf.NewCollectionWithOptions`. It is a separate copy, and the parsed source is left untouched |
| `HookName` | The name of the generated function |
| `SourceChecksum`, `TransformedChecksum` | SHA-256 over the raw encoding of the program's instructions before and after the transform |
| `InsertedAt` | The raw slot index of the first inserted slot, `SitePC` + 1 |
| `InsertedSlots` | 9: the six inserted slots and the three slots of the generated function |
| `AddedBytes` | `InsertedSlots` × 8 |

The checksums cover opcodes, registers, offsets, and constants, with symbolic call and callback-load constants left at -1.
They do not cover BTF, source lines, CO-RE relocations, or map and symbol references.
So they do not pin the resolved target of the hook call or identify the program the kernel loads.
Pin them to notice changes in the instructions; `ELFSHA256` still binds the rest of the source.

## Refusals

Every refusal returns a nil `Result` and an error that wraps `inject.ErrRefused`, and leaves all inputs unchanged.
An ELF parse error is returned without `ErrRefused`.
`Transform` refuses:

- an empty or malformed `ELFSHA256`, a hash that does not match the bytes, an empty `ProgramName`, and an invalid `HookName`
- a `PtrReg` other than `R0`, a `LowestOffset` outside [-512, 0], and a `FrameRounding` that is not 0, 16, or 32
- a missing program, a program type other than XDP, a program with no instructions, no BTF function info on its first instruction, or a function with no source line
- a `HookName` that collides with an existing name or is already referenced by an instruction
- a symbolic function reference that names no symbol or more than one, an unknown reference, and a map load that names no map in the collection
- a direct stack access below `LowestOffset`, a spill slot below -512, and call chains that would exceed a verifier stack limit
- a `SitePC` that falls on no instruction boundary or has no next instruction, and a site or next instruction of any other shape
- a symbolic branch, a long jump (`Ja` of the `Jump32` class), an indirect jump (`BPF_JA|BPF_X`), and an already resolved symbolic call
- a branch, call, or callback target that is not an instruction boundary, a branch that overflows `int16`, and a call or callback offset that overflows `int32`
- a malformed callback load and an already resolved symbolic callback load
- a callback symbol that is missing or defined twice, and a callback target that is not the start of a subprogram

## Tests

- The package's unit tests cover the request and shape checks, relocation including numeric and symbolic callbacks, the reference and metadata checks, and the checksums. They need neither a kernel nor a compiler.
- `TestTransformThroughELF` compiles a small fixture with clang and runs `Transform` on it, covering the hash check and the source checksum. It needs no BPF privileges.
- `TestBpfTypedInjectionObservesSiteAndValue` loads a small XDP program built from asm fixtures, both plain and transformed, with the values 0, 1, and 0xffffffff. It attaches an fentry observer to the generated hook and reads back the site, the value, and a call counter before attach, while attached, and after detach.

## Related pages

- [How pkg/inject rewrites a program](internals/inject-pipeline-and-abi.md): the lookup transform that `inject-run` uses
- [Independent checker (pkg/injectcheck)](../../pkg/injectcheck/README.md): the independent check of the P6 shape
- [Attach your own observer](inject-observers.md): writing an fentry observer for a generated hook
