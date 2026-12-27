# Filter on arguments and members

<div class="guide-body wrap-commands">

`--arg-filter` selects which calls to capture by the arguments passed to the BPF function chosen by `--func`.
Integer arguments are compared directly. For a pointer argument to a struct or union, the comparison can follow the pointer to a member of the object.
The usual flow is to check the actual values with `--arg-echo` first, then write the condition.
Both work with `--mode entry` and `--mode exit`.
Argument filters also work in a gated capture, where the conditions must hold at both entry and exit.

## Try the smallest example

In this example, the uplink capture point of a UPF receives the IMSI and the TEID as integer arguments.

```bash
# Check which arguments you can filter on
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --list-params
#   imsi  [8 bytes, unsigned, arg index 1]
#   teid  [4 bytes, unsigned, arg index 2]

# Print once and exit
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --arg-echo -c 1
#   upf_capture_point_ul: imsi=999990000000001 (0x38d7c50ba9c01) teid=12345 (0x3039)

# Capture only the packets of calls made with this IMSI
sudo bpf-ninja -p 1661 --func upf_capture_point_ul --arg-filter "imsi=999990000000001" -w subscriber.pcapng
```

With `--arg-filter "imsi=999990000000001"`, bpf-ninja captures only the packets of calls made with this IMSI.

## Choose the target function

The target is a BPF program loaded with BTF, which describes its functions and types.
Select the program with `-p <ID>`, and select a subfunction that survived compilation with `--func classify`.
The leading context argument is not included in the parameter list.
An entry function with suitable arguments, such as the replacement function of an EXT, can omit `--func`.
If the entry function has only the context argument, select a subfunction with `--func`.

For the requirements for attaching, see [Prepare a subfunction to attach to](cli/capture.md#prepare-a-subfunction-to-attach-to).
The conditions for reading a static function are in [Target a static function](cli/capture.md#target-a-static-function).

`-p <ID> --list-funcs` lists the BTF functions of the program and whether each one can be attached.
`--func NAME --list-params` prints to standard error the arguments of the selected function that you can filter on, with their width, signedness and argument position.

## Filter on integer arguments

Write the name of an argument that `--list-params` printed, followed by a comparison operator and a number.
Quote the whole expression so that the shell does not take `<` or `>` as a redirection.
The argument filter has its own syntax, separate from the packet DSL.

| Expression | Condition |
|---|---|
| `teid=3` | Equal to 3. `==` means the same |
| `teid!=3` | Not equal to 3 |
| `teid>=3` | 3 or greater |
| `ret<0` | Less than zero |
| `teid<=9` | 9 or less |
| `teid=3..9` | From 3 to 9, inclusive |

Write numbers in decimal or in hexadecimal with `0x`.
Signed arguments and members also accept negative decimal numbers.
For an enum, give the number, not the enumerator name, and use a value that fits the width and signedness of the type.
When you repeat `--arg-filter`, a call must meet every condition.
For values greater than 3, write `teid>=4`.
The same operators work on the members, array elements and `status.ret` described below.

## Print argument values to check them

`--arg-echo` prints the arguments with which the function selected by `--func` is called.
It does not capture packets.
When `--arg-filter "imsi=..."` does not match, use it to check, for example, whether the IMSI is decimal or TBCD.
An example of the output is in [Try the smallest example](#try-the-smallest-example).

- It needs `--func`, or an entry function with arguments you can filter on.
- By default, it prints the integer arguments that `--list-params` lists, in decimal and hexadecimal.
  To print other values, give expressions such as `'q->imsi'` or `'value[0]'` as positional arguments.
- Combined with `--arg-filter`, it prints only the calls that match the condition.
- Consecutive identical sets of values are printed once, followed by `(xN)`.
- With `-c N`, it prints N lines and exits. Without it, it runs until you press Ctrl-C.
- It can target only one (program, function) pair.
- `--set` and `--arg-filter @NAME` cannot be used, and only one `--mode` can be given.

## Discover the members of pointer arguments

To filter on a value behind a pointer argument, list the members first.
Member filters and echo, `[0]` reads of scalar pointers, NULL comparisons of pointers and set keys built from members need the `bpf_get_func_arg` helper, available in upstream Linux 5.17 and later.
These features are tested on 6.1 and later in the test matrix; on distribution kernels it depends on what has been backported.
The common requirement of Linux 5.8 or later, listed in [Requirements for capturing packets](getting-started.md#requirements-for-capturing-packets), does not by itself provide this helper.

Add `--members` to `--list-params` to print, for each pointer argument to a struct or union, a tree of the members it points to.
For a supported scalar pointer, the `[0]` expression is also printed. A pointer to an array is shown through its first element.

```sh
sudo bpf-ninja -p <ID> --list-funcs
sudo bpf-ninja -p <ID> --func classify --list-params
sudo bpf-ninja -p <ID> --func classify --list-params --members
```

For a query struct with an embedded target, the output looks like this.
Type names and offsets depend on the BTF of the target program.

```text
Filterable parameters for classify (id=42):
  q: struct query * (arg index 1)
    q->imsi  u64  off 0  size 8  unsigned  filterable
    q->target  struct target  off 8  size 4  (not filterable: final member must be an integer or enum, got struct (select one of its members))
      q->target.pdr_id  __u32  off 8  size 4  unsigned  filterable
    q->flags  __u32:3  off 12  size 4  unsigned  (not filterable: bitfield member "flags" is not supported)
```

### Read the output

Each member row starts with an expression you can type as it is.
`off` is the byte offset from the original pointer `q`, not from the parent row.
`size` is the storage size in bytes of the type in BTF.
For a bitfield, the `:3` after the type name is the bit width, and `size` is still the storage size of the type.
A member that is not on a byte boundary also shows the remaining bit offset.

Typedef names such as `__u32` are kept, and integers and enums show whether they are signed.
A struct or union itself cannot be used in a filter, but its integer members can be.

`filterable` means that the expression passed the same resolution that filters and echo use.
It does not guarantee that the pointer can be read at run time, or that the member holds a meaningful value on every call.
Members of anonymous structs and unions are shown under the names they expose in the enclosing scope.
You do not need to add a name for the anonymous part to the expression.
When the same name refers to several members, each of those rows is marked `ambiguous` and cannot be used as an expression.
The type and offset of each are still shown, so you can see where the names collide.

### Check the depth and limits

The tree is 3 levels deep by default.
`q->target.pdr_id` is on the second level; anonymous containers do not count as a level.
Start with `--members-depth 1` for an overview, and increase it as needed, up to 32.

```sh
sudo bpf-ninja -p <ID> --func classify --list-params --members --members-depth 5
```

An omitted branch shows the reason.
The walk also stops when it finds a cyclic type, when anonymous members nest more than 32 levels deep, or when the output for one argument reaches 4096 lines.
`--members-depth` only sets how much of the list is shown; it does not change how filter expressions are resolved.
`--members` needs `--list-params`, and `--members-depth` needs both.
They cannot be combined with `--list-funcs`, `--list-progs` or `--dump-asm`.
The text goes to standard error, as the ordinary argument list does.

## Use JSON in scripts

With `--json`, the same content is written to standard output as JSON.
The following example uses `jq` to extract only the expressions you can use.

```sh
sudo bpf-ninja -p <ID> --func classify --list-params --members --json > params.json
jq '.. | objects | select(.filterable? == true) | .expression' params.json
```

The top-level array, `func`, `id` and the fields of each argument keep their shape.
The `status` entry of a generated hook always has a `fields` array, which holds `status.ret` and `status.flags` in the same shape as an argument. Both are parts of the one `status` argument, not separate arguments.
A pointer argument always has `kind`, which is `ptr-struct`, `ptr-union` or `ptr`, and `type_name`, the name of the pointee type.

Only with `--members` do pointer arguments get `type` and a `members` array.
If the pointee has no members, the array is empty.
Each member has this form.

```json
{
  "expression": "q->target.pdr_id",
  "type": "__u32",
  "offset": 8,
  "size": 4,
  "signed": false,
  "filterable": true
}
```

A nested struct or union has its own `members` array.
An expression that cannot be used has a `reason`, and integers and enums include `signed` even when it is false.
`bitfield_size` is the bit width, and `bit_offset` is the remaining 1 to 7 bits to add to the byte `offset`.
Both are omitted when they are zero.
`size` is null when BTF does not give the storage size of a type.
`members_truncated` on an argument or a member gives the reason the entries below it were omitted.

## Write member expressions

Use `q->target.pdr_id=3..9` to select calls where `pdr_id` is between 3 and 9, inclusive.
The `->` follows the pointer `q` once. The dot selects `pdr_id` inside the embedded struct `target`.

```sh
sudo bpf-ninja -p <ID> --func classify \
  --arg-filter 'q->target.pdr_id=3..9'
```

In the [member listing](#discover-the-members-of-pointer-arguments), both `target` and `pdr_id` have `off 8`.
Both offsets start at the address in `q`, so you count those 8 bytes only once.
The probe reads 4 bytes at the offset supplied by BTF. In Figure [-@fig:arg-member-filter], the value is 5, which falls within the range.

![Reading `pdr_id` at byte offset 8 and checking it against the range 3–9](../figures/svg/arg-member-filter-en.svg){#fig:arg-member-filter width=145mm}

Use `.` to step through embedded structs and unions. Variable indexes and a second `->` are unsupported.
The [integer comparison operators](#filter-on-integer-arguments) also work on members. For example, `q->imsi=262010000000001` selects a single IMSI.

To check the values, pass the member expressions to `--arg-echo` without comparison operators.

```sh
sudo bpf-ninja -p <ID> --func classify \
  --arg-echo -c 10 \
  'q->imsi' 'q->target.pdr_id'
```

Without expressions, `--arg-echo` prints only integer arguments.
Echo covers one function and one mode. Add `--arg-filter` to print only matching calls.
If `q` is NULL or the [read fails](#how-reads-work-and-their-limits), the filter rejects the call and echo skips the record.

## Select an array element

A fixed-length array member takes a constant index anywhere in the path.
A nested array takes one index per dimension.

```sh
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'value->rules[0].action==2'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'value->counts[3]==1'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'value->grid[1][2]>=7'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-echo 'value->rules[1].action'
```

The offset comes from BTF: the index times the element size, added to the member's offset.
When `value` points to an array, such as a map value of type `__u32[4]` or `struct rule[4]`, start with `[0]` and write `value[0][2]` or `value[0][1].action`.
An index is a decimal constant without leading zeros.
When resolving the filter, bpf-ninja rejects negative or variable indexes and indexes at or past the array length.
It also rejects indexing a non-array or a zero-length array.

`--list-params --members` shows an array through its first element, as in `value->rules[0].action`, `value->counts[0]` and `value[0][0]`. Replace the `0` to select another element.
Set keys and `--record filter` accept the same expressions, and the comment names the element, as in `value->rules[0].action=2`.

## Select on a helper's result

To capture successful eBPF map updates, choose `update:any` in the [operations to observe](inject-run.md#choose-the-maps-and-operations-to-observe) when running `inject-run`.
Then filter on `status.ret==0`. Plain `update` runs the hook only on failure.

```sh
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-filter 'status.ret==0'
```

### Why a successful update can have a nonzero `status`

The 64-bit argument `status` combines the flags passed to the helper and its return value.
For example, a successful update with `BPF_NOEXIST` has flags set to 1 and a return value of 0.
In Figure [-@fig:arg-hook-status], the low 32 bits match `status.ret==0`.
The full value is `0x0000000100000000`, so `status==0` misses this update.

![`status.flags` and `status.ret` after a successful update with `BPF_NOEXIST`](../figures/svg/arg-hook-status.svg){#fig:arg-hook-status width=145mm}

The full value of `status` is `(u32)ret | flags << 32`.
`--list-params` shows two fields under `status`.

- `status.ret` holds the signed return value. The probe sign-extends it before comparison, so you can match negative values such as `-17`.
- `status.flags` holds the unsigned flags. The probe shifts the high 32 bits to the right before comparison. For `delete`, `pop` and `peek`, the flags are always 0.

```sh
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-filter 'status.ret==-17'
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-filter 'status.flags==1'
sudo bpf-ninja -p <ID> \
  --func ninja_sessions_update \
  --arg-echo 'status.ret' 'status.flags'
```

These two fields are available only on `update`, `delete`, `push`, `pop` and `peek` hooks that `inject-run` generates.
Other functions cannot use `status.ret` or `status.flags`, even if they have an argument named `status`.

## Read fields behind a call hook's pointer result

A [hook](inject-call-and-capture.md#read-fields-behind-a-pointer-result) on a helper or kernel-function call whose callee returns a pointer of a known type carries that type in its `ret_type` decl tag.
From this tag, the capture gives `ret` the type of a kernel struct or union. The type comes from the vmlinux BTF or from the module that defines it.
You can use `ret->member` the same way as a member of a pointer argument: integers and enums, with nested members and constant array indexes. Bitfields cannot be used, and `->` appears only once.

bpf-ninja reads only the fields the condition names and does not interpret their values. It never copies the object, and `--record entry` does not record `ret`.
Read faults are handled: a read that fails does not pass the condition, as described in [How reads work and their limits](#how-reads-work-and-their-limits). When `ret` is NULL, for example because a lookup found nothing, every member condition fails and no value is written.

The status of a conntrack entry selects the packets of the connections that have that status.

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --list-params --members
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --arg-filter 'ret->status==14' --record filter -w ct.pcapng
```

The family in the common part of a socket selects the socket lookups that found an IPv4 socket.

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_skc_lookup_tcp --arg-filter 'ret->skc_family==2' --arg-echo 'ret->skc_num'
```

These results are typed:

- Results of kernel functions that return a pointer to a struct or union. `bpf_xdp_ct_lookup` and `bpf_skb_ct_lookup` give `nf_conn`.
- Results of socket helpers, typed as the kernel struct behind them: `sock`, `sock_common` for `bpf_skc_lookup_tcp`, and `tcp_sock` for `bpf_tcp_sock`.
- Results of helpers whose prototype names a BTF type: the `bpf_skc_to_*` casts, `bpf_get_current_task_btf` and `bpf_task_pt_regs`.

Map values, memory, dynptr data, kptrs and `void *` results are not typed. For these, `ret` accepts only `ret=null`, `ret==null` and `ret!=null`.
Socket results belong to the kernel's `struct sock` family, which is not the `struct bpf_sock` that a program reads.

## Compare values in network byte order

For arguments and members stored in network byte order, use `be16(...)`, `be32(...)` or `be64(...)`.

```sh
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'key->dport==be16(443)'
sudo bpf-ninja -p <ID> --func lookup_hook --arg-filter 'key->addr!=be32(0x0a000001)'
```

The unsigned integer in the parentheses is converted to network byte order before the comparison.
Its width must match the BTF argument or member, so `be32(443)` on a 16-bit port is an error.
For a signed leaf, the stored bits are sign-extended before the comparison.
Only `=`, `==` and `!=` are supported.
Byte-order conversion does not preserve numeric order, so bpf-ninja rejects ranges such as `be16(1000)..be16(2000)` and `1000..be16(2000)`, and ordering comparisons with `beNN`.
A plain number means the value read from memory as a native integer.

## Test for NULL and read scalar pointers

A pointer argument accepts `value=null`, `value==null` and `value!=null`.
This works for pointers to structs, unions, scalars and `const void *`, and does not read the pointee.
In a member comparison, including `value->action!=2`, a NULL pointer or a failed read never matches.
A value that could not be read is never treated as zero.
A NULL comparison applies to the pointer argument, so `value->action==null` is an error.

For `const __u32 *value` or `const __u64 *value`, use `value[0]`.

```sh
sudo bpf-ninja -p <ID> --func ninja_seen_peek --list-params --members
sudo bpf-ninja -p <ID> --func ninja_seen_peek --arg-filter 'value[0]==64'
sudo bpf-ninja -p <ID> --func ninja_seen_peek --arg-echo 'value[0]'
```

The list also shows `value[0]` with its type, size and signedness.
Only index 0 of a pointer to an integer or enum is supported. A whole struct, or a `void` pointee of unknown type, cannot be read.
The BTF of the target hook must keep the scalar type.
If a map is loaded without BTF, the hook's pointee becomes a byte-array struct of unknown type, and `[0]` may not be usable.
For the BTF of queues and the arguments of a typed lookup on a miss, see [Filter on the key and value](inject-hook-capture.md#filter-on-the-key-and-value).

## Build set keys from members

Member expressions and scalar pointees can also be used in an explicit mapping to a set key.

```sh
sudo bpf-ninja -p <ID> --func lookup_hook \
  --set 'ports=/sys/fs/bpf/ports,key(dport=arg:key->dport)' \
  --arg-filter '@ports'
```

Every key field must be given a value, and a value wider than its field is rejected.
A narrower signed value is sign-extended into a wider field.
If the source is NULL or cannot be read, the set does not match.
Several set references and ordinary argument comparisons combine with AND, and tags and run-time entry updates work as they do with integer arguments.
A member's bytes go into the key as a native integer, so insert a matching key into the set.
`beNN` is syntax for comparison values and adds no conversion to a set mapping.

Without `key(...)`, bpf-ninja first uses an integer argument with the same name as the field.
If there is none, it looks for a member with the same name in the pointer arguments and uses it if exactly one is found.
For example, bpf-ninja maps the set field `dport` to `key->dport` automatically.
A scalar pointer with the same name as the field supplies its `[0]` value.
If there are several candidates, it is an error; map the field explicitly.
A nested member needs an explicit path, and `@NAME` always means the name of the set itself.

## Record the values with each packet

When you capture at a generated hook, bpf-ninja writes the values these filters and set keys read into each packet's pcapng comment.
An example is `value->action=2 key->dport=443`.
`filter` reads each field once, evaluates every condition on that value and records it, so the recorded value satisfies the condition.
How to choose what is recorded, which members are not recorded, the comment format and example output are in [Record the decision state with each packet](inject-hook-capture.md#record-the-decision-state-with-each-packet).

## Check an IMSI before capturing

Consider a classifier function like those in a UPF, with this simplified declaration.

```c
struct target { __u32 pdr_id; };
struct query {
    __u64 imsi;
    struct target target;
    __u32 flags : 3;
};

__attribute__((noinline))
int classify(struct xdp_md *ctx, struct query *q);
```

First, find `q->imsi` in the list, and try echo in the same mode the filter will run in.
Once the observed value matches the IMSI you expect, add the capture condition.

```sh
sudo bpf-ninja -p <ID> --func classify --list-params --members
sudo bpf-ninja -p <ID> --func classify --mode entry --arg-echo -c 10 'q->imsi'
sudo bpf-ninja -p <ID> --func classify --mode entry \
  --arg-filter 'q->imsi=262010000000001' -w subscriber.pcap
```

At entry, `q->imsi` holds whatever the caller stored in the object by then.
If the query is reused, it may still hold the IMSI from the previous packet, and some paths may never set the value at all.
A member shown as `filterable` is not necessarily set by the caller on every call.
Check the echo output against the real traffic and against the assignments in the caller.
If echo prints nothing, the IMSI is not necessarily zero; the function may not be called, or the reads may fail.

If `classify` writes `imsi` itself, use `--mode exit`, or choose another function that runs after the initialization.
After you change the capture point, check again with echo there before you filter.

```sh
sudo bpf-ninja -p <ID> --func classify --mode exit --arg-echo -c 10 'q->imsi'
sudo bpf-ninja -p <ID> --func classify --mode exit \
  --arg-filter 'q->imsi=262010000000001' -w subscriber-exit.pcap
```

Exit reads the object as it is when the function returns.
It is not a snapshot taken at entry.
A gated capture evaluates the argument comparisons and set keys again at exit, and they must match at both points.
If the function body or another CPU changes the value in between, the packet may not be captured.
Check that the pointer can still be read at that point, and that the member is initialized on the paths you want to examine.

## Check that arguments stay in registers

Consider a static function declared as `classify(ctx, unused, value)`.
If the body ignores `unused`, Clang can pass `value` in R2 and leave the original prototype in BTF.
Then `--list-params` still lists `unused` in the second position, but testing R2 would compare `value`.

Before attaching at entry or exit, bpf-ninja checks static functions with two to five parameters for a read of the last declared argument register (R3 here).
If Clang simply drops a parameter and shifts the others down, the caller has no argument to pass in that register.
A read counts only if no path from the start of the function to that instruction writes the register before first reading it.
The read may be conditional, and the argument may be updated afterwards, as in a loop with `hash ^= x`.

Forwarding in the same register counts if the called BPF function passes the same read check or a recognized fixed-arity helper takes the argument.
If the kernel leaves the destination of a distant call ambiguous, the call supplies no evidence. An earlier read can still count.

For both static and global functions, every parameter must have a known size of 1 to 8 bytes in BTF.
A larger value, such as `__int128`, can occupy two registers and shift later arguments.
bpf-ninja also refuses any parameter described as an array in BTF. Clang uses this type for vectors (`vector_size`), which can take several registers even at 4 bytes.

This check applies to `--arg-filter`, including members and set keys, to `--arg-echo` and to arguments read by `--record`.
Hooks generated by `inject-run` have a fixed argument layout and skip this check.

### If the check fails

If bpf-ninja reports `cannot verify argument position`, make the function global and keep `__noinline`, or filter on packet fields.
Pass a vector or a parameter of more than 8 bytes by pointer.
Even a correctly passed argument can fail the check.
This happens if one path replaces it before anything reads it, as in `if (mode == 0) value = 5;`, or if the only use is an empty inline assembly statement.
For example, `KEEP_ARGS` from `include/keep_args.h` tells Clang to keep the arguments but can leave no visible register read.
The example below uses a global function.

```c
#include "keep_args.h"

__attribute__((noinline))
int upf_capture_point_ul(struct xdp_md *ctx, __u64 imsi, __u32 teid) {
    KEEP_ARGS(ctx, imsi, teid);
    return 0;
}
```

`KEEP_ARGS` does not initialize members such as `q->imsi`.
Once the function passes the checks, use `--arg-echo` to confirm the observed values.

The check does not detect every change that Clang makes.
At `-O3`, Clang can pass the values a pointer argument points to instead of the pointer in a static function.
Compile with `-O2`, or make the function global.
A shared BPF function may read a register only for some callers.
Another caller may leave it unset, for example when it passes an uninitialized variable or a union whose active member is empty.
The check can still count that read and miss a shifted argument.

## How reads work and their limits

bpf-ninja looks up the prototype of the selected function in the BTF of the target program.
It finds the position of the argument, strips typedefs and qualifiers to find the pointee, and walks the members by name.
Children of anonymous members are resolved in the enclosing scope.
Offsets accumulate from the original pointee, and the final integer or enum gives the width and signedness.
For arguments, bpf-ninja uses the types of the loaded program. It does not guess a C layout or substitute a kernel type with the same name.

The `ret` of a typed call hook is the exception. Its type is the kernel struct or union named by the hook's `ret_type` tag. bpf-ninja looks it up by name in the BTF of the running kernel and, if vmlinux does not have it, uses the one module that defines it. For details, see [Read fields behind a call hook's pointer result](#read-fields-behind-a-call-hooks-pointer-result).

The generated entry/exit probe gets the argument pointer, checks that it is not null, then adds the offset.
It reads the value with the kernel's `bpf_probe_read_kernel` helper.
It reads 1, 2, 4, or 8 bytes and sign-extends signed values or zero-extends unsigned values for comparison and echo.
Member reads add no separate probe.

If the argument cannot be retrieved, the pointer is null, or the kernel read fails, the call does not pass the argument filter.
If a read for echo fails, the whole record is discarded rather than printed as zero.
None of this changes the return value of the target program or drops its packet.

You can use integers or enums of 1, 2, 4, or 8 bytes on a byte boundary as leaf types.
A path that contains a bitfield cannot be used.
Whole arrays, whole structs or unions, and pointer values are not supported. Array elements are treated like any other member.
Pointer members are shown, but bpf-ninja never follows them, even a pointer to the same struct.

A union's member list shows its layout and does not tell which member the caller is currently using.
Ambiguous names from anonymous members, and accumulated offsets beyond the supported range, are also rejected.
`--arg-echo` itself does not support sets.

</div>
