# Capture packets at a generated hook

A hook that `inject-run` adds takes the program's `ctx` as its first argument.
bpf-ninja's capture attaches to a hook just like any other function of the program. Each time the hook runs, it writes the packet to a pcap file.
This page explains how to attach a capture to a hook and capture at one site only. It also covers recording decision state with each packet and following reloaded programs.

For how to create hooks, see [Add hooks at load time with inject-run](inject-run.md). For the arguments of call hooks, see [Observe program entry and helper and kernel-function calls](inject-call-and-capture.md).
`$PROG_ID` in the examples is the `prog_id` from the file that `inject-run --hooks-json` wrote.

## Try the smallest example

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_sessions -w sessions.pcap
sudo bpf-ninja -p "$PROG_ID" --func ninja_sessions --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func ninja_sessions --arg-filter 'value->action==2' -w action2.pcap
```

`ninja_sessions` is an example hook generated for a `sessions` map (see the walkthrough's `ninja_recent_push` in the section below).
The first command captures every packet that reaches `ninja_sessions`, the second lists the hook's arguments, and the third selects packets by a member of the value.

## Attach a capture to a hook

With a hook as `--func`, the capture takes only packets from runs where the program calls the hook, so your rule decides what is captured.
In L3-start programs (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`), `--func` records start at the IP header with no Ethernet header.
In `sk-skb` and `sk-msg`, `--func` records contain L7 payload bytes under `DLT_USER0` (147).

The main capture options work as follows:

| Option | Behavior |
|---|---|
| `--list-params`, `--members` | `--list-params` lists the hook's integer and pointer arguments, and `--members` shows the member and scalar-pointee expressions. |
| `--arg-filter` | Selects members of the key and value, and `site` and `status` where the hook has them. At a call hook it selects `arg`, `ret`, and fields behind a typed pointer result. [Read `ret` and `arg`](inject-call-and-capture.md#read-ret-and-arg) explains how they are read. |
| `status.ret`, `status.flags` | Select one half of `status` each. `status` alone compares the whole word, `(u32)ret \| flags << 32`, so `status=0` misses a success with flags, such as a push with `BPF_EXIST`. See [Filtering on arguments and struct members](arg-member-filter.md). |
| `--mode exit` | Runs when the hook returns. The recorded return value is the hook's, always 0, not the program's action. A recording capture writes it as `return=0x00000000` at the start of each comment. |

With the program loaded in [Walk through an example](inject-run.md#walk-through-an-example), a capture looks like this:

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_recent_push -v -c 3 -w push.pcap
```

```
attach target: prog id=2 func="ninja_recent_push"
capturing (prog "ninja_recent_push" id=2, mode=entry, sharded, 2 shards via ringbuf.Reader)...

3 packets captured
```

- The example rule has `peek`, so `ninja_seen_peek` captures only packets whose length the bloom filter has not seen. Once all four lengths are in it, it captures nothing. Use `peek:any` to capture every peek.
- `--arg-filter site=24` keeps the pushes at pc 24, and `--arg-filter status.ret==0` keeps the calls that succeeded.
- The loader's packets are zero-filled, so `tcpdump` prints them as truncated frames.

### Filter on the key and value

Take a hash map whose value is `struct pol { __u32 action; __u16 port; }`.
List the arguments of the generated typed hook, then filter on its value.

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_policies --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func ninja_policies \
  --arg-filter 'value->action==2' -c 3 -w action2.pcap
```

The [argument-member test fixture](../../scripts/test/argmember/) in the repository loads such a map under `inject-run` and sends TCP packets to ports 443, 80 and 22 with `BPF_PROG_TEST_RUN`.
Ports 443 and 80 have entries with actions 2 and 1; port 22 misses.
On kernel 7.0.13, the parameter list includes these lines:

```text
  value: const struct pol * (arg index 3)
    value->action  __u32  off 0  size 4  unsigned  filterable
    value->port  __u16  off 4  size 2  unsigned  filterable
```

The capture reports `3 packets captured`, and all three tcpdump rows have destination port 443.
The first row is:

```text
20:31:00.340572 IP 10.0.0.1.40000 > 10.0.0.2.443: Flags [S], seq 0:10, win 0, length 10
```

- `value->action!=2` selects port 80.
- `value->port==be16(443)` selects port 443, because `port` holds network-order bytes. A recorded `value->port` shows the stored bytes as a host-order integer, not as the `be16` literal.
- You can also filter against a pinned eBPF Map using `--set`, as shown below.
- For comparisons, set bindings and read failures, see [Filtering on arguments and struct members](arg-member-filter.md).

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_policies \
  --set 'ports=/sys/fs/bpf/ports,key(dport=arg:key->dport)' --arg-filter '@ports' -w ports.pcap
```

A hook that takes a pointer to a scalar, such as a bloom-filter or queue hook, is read at index 0.
At `ninja_seen_peek` or `ninja_recent_push`, use `--arg-filter 'value[0]==64'`, and use `peek:any` to keep testing values once every length is in the bloom filter.
The example loader gives the queue a zero-sized BTF key so the queue's value type `__u64` stays after map creation.
Without that key, the loader retries queue creation without BTF, the hook describes the value as untyped bytes, and `[0]` cannot be used.

To capture lookup misses, check the shape of the hook.
A typed lookup hook is called only on a hit, and its `_miss` hook has no `value` argument.
To capture misses with `--arg-filter 'value==null'`, use a dispatch hook with `lookup:any` (whose `const void *value` can be NULL); `value!=null` selects hits without reading the value.

On kernels that reject the `arg:untrusted` pointers of a global hook, `inject-run` makes that hook static automatically.
In the test matrix, these are 6.1, 6.6, 6.12 and 6.15, and `"static_untrusted": true` always makes it static.

### Check how a static hook is read

At a static hook in any of the 11 supported hook kinds, the kernel may refuse direct reads of the context.
The capture then reads the context and the packet with `bpf_probe_read_kernel`, on the same path as for any static function.
A static function that accepts direct reads keeps them.

Before taking that path, the capture checks that every call of the static function passes the program context as its first argument.
[Check that the callers pass the context](cli/capture.md#check-that-the-callers-pass-the-context) lists what the check refuses.
Hooks that `inject-run` generated carry the tag `bpf-ninja:hook` and skip that check because their first argument is the saved program context.
On this path, `sk_buff`-backed hooks capture only the linear packet head. At a tc or socket-filter hook, a filter expression together with `--tc-vlan-reinsert` is refused.

## Capture at one site

A hook that `inject-run` generated can be called from several sites (call locations).
`--site` captures only the packets from calls at one of them.

```sh
sudo bpf-ninja -p "$PROG_ID" --hooks-json hooks.json \
  --site 'bpf_fib_lookup@xdp_fwd_main:41#2' -w fib.pcap
```

- `--hooks-json` takes the file that `inject-run --hooks-json` wrote. `--site` takes the label or the `pc` of a site in that file.
- Give one `-p` and no `--func`. bpf-ninja picks the hooks that report the site and adds `--arg-filter site==PC`, ANDed with your own `--arg-filter`.
- bpf-ninja checks that the `tag` of the `-p` program in the file is the loaded program's tag. If it is not, the file comes from another load and the capture stops with an error.
- The `pc` names the site in this load only, so a `--site` capture does not follow the hook to reloaded programs, as with `--no-follow`.
- A label without its `#N` suffix that names several sites is refused, and the error lists the candidates. Argument filters are ANDed, so one capture cannot select several sites.
- A hook without a `site` parameter is refused. Capture it with `--func`.
- `--dump-asm` and `--mode xdp` refuse `--site`.

For how labels are made and how to choose sites, see [Choose sites from the listing](inject-run.md#choose-sites-from-the-listing). For the hooks file format, see [Hooks file](inject-reference.md#hooks-file).

`--site` refuses with these diagnostics:

| Diagnostic | Cause |
|---|---|
| `--site: FILE has no program with prog_id N` | The hooks file has no entry for the `-p` program |
| `--site: FILE lists prog_id N with tag X but the loaded program has tag Y; the file is from another load` | The hooks file's `tag` differs from the loaded program's tag. The file is from another load |
| `--site: no site "L" in program N` | The program has no site with that label or `pc` |
| `--site: "L" names N sites; give one of L#1 L#2 ...` | A label without a suffix names several sites. Argument filters are ANDed and cannot say `site==A \|\| site==B` |
| `--site: "L" names one site; give L#N` | A label without a suffix names only one hooked site. `bpf_fib_lookup@xdp_fwd_main:41` under the rule of [Choose sites from the listing](inject-run.md#choose-sites-from-the-listing) is an example |
| `--site: hook "H" is a KIND hook, which has no site parameter; capture it with --func H` | The hook has no `site` parameter; the hooks file gives no `site_param` for it |
| `--site: FILE is a version N hooks file, written by an older build without site_param; write it again with this build's inject-run --hooks-json` | The hooks file has version 2 or 1, or has no `version` and is read as 0 |
| `--site: FILE: unsupported version N` | The hooks file's version is newer than the supported one |

## Record the decision state with each packet

A capture at an injected hook writes the values that the hook's call was decided on as the pcapng comment of each packet.
`--record` selects what it writes.

| Value | What is recorded |
|---|---|
| `filter` (default) | The arguments and members that `--arg-filter` and `--set` keys read |
| `entry` | Whichever of `site`, `status`, the key and the value the hook has. The key and the value are each cut to `--record-max` bytes. At a generic or dispatch hook, only `site` and `info` |
| `none` | Nothing. The file keeps the plain pcap layout |

### Where recording is on

- By default, recording happens only at hooks that `inject-run` generated.
  Generated hooks carry the BTF decl tag `bpf-ninja:hook`, so an ordinary function keeps the plain layout even when its parameters have the same names.
- An explicit `--record filter` or `--record entry` records at every `--func` target.
  If bpf-ninja cannot [verify an argument position](arg-member-filter.md#check-that-arguments-stay-in-registers) at an ordinary static function, the capture fails before attachment.
- `-v` logs where recording is enabled.
- `--record` cannot be used with gated capture, `--raw-dump`, `--arg-echo`, `--mode xdp` or `--dump-asm`.
  An explicit `--record` is refused in those cases, and the default turns itself off.
- At most 255 targets can record. Beyond that, an explicit `--record` is refused and the default turns itself off.

### Record with `filter`

- Each field is read once, and all its conditions are tested on that read, so the recorded value is the value the conditions tested.
- Without a field to read, nothing is recorded and the file keeps the plain pcap layout.
- A member inside a `bpf_*` struct still filters but is not recorded. `tuple->ipv4.dport` in `struct bpf_sock_tuple` is an example. The LPM trie key structs and the argument structs `bpf_fib_lookup` and `bpf_ct_opts` are exceptions and are recorded.
  The default leaves that field out of the recording and `-v` names it; an explicit `--record filter` is refused.

### Record with `entry`

The key and value are decoded with the map's BTF.
Members of anonymous structs and unions are written under their `--arg-filter` names, and arrays and named unions are written in hex.
When the map has no BTF, the key and value are written as raw bytes in hex in `key=` and `value=`, except at generic and dispatch hooks.
`--record-max N` (default 256, from 0 to 4096) caps the recorded bytes of the key and of the value separately, and is accepted only with `--record entry`.
An integer passed by value is recorded whole or not at all.

Pointers, `bpf_*` structs (timers, locks, kptr holders and the like), and arrays or unions holding either are not recorded.
The uapi LPM trie key structs `bpf_lpm_trie_key`, `bpf_lpm_trie_key_hdr` and `bpf_lpm_trie_key_u8` are exceptions and are recorded.
The argument structs `bpf_fib_lookup` and `bpf_ct_opts` are recorded too, including names with a `___` suffix such as `bpf_ct_opts___local`.
An address that a program keeps in a plain integer field is recorded as an integer.

On the `const void *` key and value of an untrusted per-map hook, `inject-run` attaches the decl tags `bpf-ninja:key_size` and `bpf-ninja:value_size` from the map.
`entry` reads those tags and records the raw bytes in hex.
A size tag is attached only when every byte is plain data or the map has no BTF for that side.
A key or value holding a pointer or a `bpf_*` field is not recorded.
A generic or dispatch hook serves several maps and has no size tags.
`entry` therefore records only `site` (the low 32 bits of `info`) and the whole `info` as `site=N info=0x...`.

### Read the comment format

- A comment is a list of `name=value` pairs separated by spaces.
- The names are written as in `--arg-filter`, such as `value->action`, `key->hdr.prefixlen` or `value[0]`.
- Integers are written in decimal. Signed integers are sign-extended.
- `status` is `(u32)ret | flags << 32`, so `--record entry` writes it as `0x%016x`, as in `status=0x00000002fffffffe`. `info` is written as `0x%016x` too. Both values can be passed to `--arg-filter` as they are. `--record filter` writes `status` and `info` in decimal like other integers.
- Comparing the whole `status` compares the flags too, so `status==0` does not select a success with flags. To select only successes, use `status.ret==0` with an `:any` op. See [Filtering on arguments and struct members](arg-member-filter.md).
- A field whose read failed is written as `name=?`.
- A NULL check is written as `value=null` or `value!=null`.
- A value cut by `--record-max` is marked like `value_bytes=4/8`: 4 of its 8 bytes are recorded.

### Check the pcapng interfaces

- A recording capture writes one pcapng interface per (program, function) pair.
  The interface name is the function name, or `func@progid` when the same function name appears in several programs.
- There is no `epb_packetid`.
- There are no per-verdict interfaces, so with `--mode exit` every comment starts with the function's return value as `return=0x%08x`.
- An explicit `--record` is refused when its longest possible comment, with the `return=` prefix, does not fit one pcapng option (65535 bytes).
  Lower `--record-max` for `entry`, or filter on fewer fields for `filter`. The default turns itself off instead.

### See a recording example

This example uses the [recording test fixture](../../internal/program/record_kernel_test.go) in the repository.
The fixture's program looks up and updates `pols`, and looks up a read-only map `ro`.
The hook on `ro` is static.
The output is from kernel 7.0.13.

```sh
sudo bpf-ninja -p "$PROG_ID" --func rec_pols --arg-filter 'value->pol_rc>=3' \
  --arg-filter 'key->policy_index<=9' -c 2 -w filter.pcapng
sudo bpf-ninja -p "$PROG_ID" --func rec_pols --func rec_pols_update --func rec_ro \
  --record entry -c 10 -w entry.pcapng
tshark -r entry.pcapng -T fields -e frame.interface_name -e frame.comment
```

```text
rec_pols	site=13 key->policy_index=1 value->pol_rc=2 value->port=1001 value->pad=0
rec_pols_update	site=30 status=0x0000000200000000 key->policy_index=1 value->pol_rc=10 value->port=0 value->pad=0
rec_ro	site=35 key[0]=1 value[0]=7
...
rec_pols_update	site=30 status=0x00000002fffffffe key->policy_index=5 value->pol_rc=50 value->port=0 value->pad=0
```

- The comments of `filter.pcapng` are `value->pol_rc=3 key->policy_index=2` and `value->pol_rc=4 key->policy_index=3`.
- To select packets by a value, use `-Y 'frame.comment matches "value->pol_rc=3( |$)"'`. `contains` would also match `value->pol_rc=30`.
- `filter` records the value its conditions tested. `entry` reads the fields at the hook, so a field the filter did not test can differ from a map entry that changes concurrently.
- `entry` writes whole map values to the file. When the values hold data that should not leave the host, use `filter` or a small `--record-max`.

## Follow a hook across reloads

A loader that reloads its datapath loads new programs, while the capture's observers stay attached to the old ones.
A capture at an `inject-run` hook (`bpf-ninja:hook`) therefore follows the hook to programs of the same hook kind loaded after it started.

At start, the capture attaches observers only to the programs the user named; other existing programs carrying the same hook are neither attached nor reported as gaps.
After start, it follows every new program of the same kind as the capture's targets that carries the hook, from any `inject-run` session and for any interface.
A program of another kind with a hook of that name is neither followed nor reported.

The capture learns of a new program in two ways:

| Discovery method | How it works |
|---|---|
| Notification from `inject-run` | The capture subscribes to every `inject-run` in its network namespace at start and every two seconds after. `inject-run` announces each rewritten program and holds the loader for up to one second while subscribed captures and counters attach. Without `--fail-closed`, a fallback to the original program is not announced; use `--fail-closed` to require hooks or refusal. |
| Polling program IDs every 20 ms | Finds programs of an unreachable `inject-run`, such as one in another network namespace or one with all 32 sockets taken. If none is reachable at start, the capture prints `following N generated hook(s) by polling: no inject-run is reachable in this network namespace, ...`. |

Following behavior and scope:

- A new program's records go to the pcapng interface, counters and rings of the first `-p` target with that hook name. `--arg-filter`, `--set` and `--record` are resolved again against the new program's BTF.
- Following applies to a capture with a single `--mode`. A gated capture, which matches both entry and exit, is not followed, and neither is a function that only has the hook's name.
- `--no-follow` restricts the capture to the programs named at start.
- A capture with `--site` does not follow reloaded programs either.

`inject-run` holds that load for at most one second, shared by all captures and counters. After that, the load continues and the capture reports the attach as late. After a timeout, `inject-run` closes the connection, and the capture reconnects on its two-second scan. The next load after reconnection waits up to one second for the capture again.

The wait runs on `inject-run`'s single tracing thread. Another target thread keeps running until it reaches a stop that `inject-run` handles, such as a program or BTF load, a signal, or any syscall under `--stop-every-syscall`. It then waits until the held load is released, so a wave of loads can add up one hold per load.

### Exclude other observers

A capture or foreground `--stat` run checks the tracing links on each new program.
It ignores the exact link IDs that a reachable `inject-run` identifies as its own [counters](cli/stat.md).
It follows the program only if every remaining link belongs to the same run.
A link list that cannot be read completely counts as another observer.
Before reading the links, the capture takes an exclusive advisory lock on `/run/bpf-ninja/follow.lock`, and holds it through all of that capture's attaches to the program.

On kernels 6.19 through 7.2.5, bpf-ninja also checks each function of a program that uses tail calls.
The counters of `inject-run` observe entry only (fentry), so they allow a capture on that hook.
While a capture observes its exit with `--mode exit`, `stat reattach` and `stat add --replace` leave that hook alone.

Following requires a writable `/run/bpf-ninja` directory.
The capture waits at most one second for the lock; if it cannot take the lock, it attaches nothing and reports an `observed_by_other` gap.
Captures in different mount namespaces do not share this lock.
Other tools can ignore an advisory lock, but a tracing link they have already attached still keeps a follower off.

Two captures that follow hooks of the same program exclude each other on each new program, whether they follow the same hook or different hooks.
Only the first capture to arrive attaches; the other reports `observed_by_other` and ends `incomplete`.
When the first capture exits, the other does not take the program over.
Use one capture to follow all hooks of one program.

### Find the programs a capture missed

Polling cannot stop the loader, so a program found that way may run before its observer is attached.
Polling also misses a program loaded and removed between two polls. Only `inject-run` can hold that load for the capture.
The capture reports each late attach, and each program it cannot observe for the reasons below, on stderr, one line each, and its final `capture status` is `incomplete`.

```
warning: FOLLOW GAP: prog=412 func=ninja_sessions reason=late unobserved_ms=23
```

| `reason` | Meaning |
|---|---|
| `late` | The observer was attached `unobserved_ms` milliseconds after the program was loaded, and the loader was not held for it. The program was found by polling, or `inject-run` stopped waiting. Calls of the hook in that time are not in the capture. |
| `attach_failed` | The program could not be read, its observer could not be loaded or attached, or the follower lock failed; the line before gives the error. An unreadable program is retried without stopping the scan of later IDs. If a retry attaches the observer, the capture reports a `late` gap with the time since the load. If the program vanishes first or stays unreadable at exit, it is reported once with `func=unknown`. |
| `filter_unresolved` | An `--arg-filter` or `--set` key names a parameter or member that the new program's hook does not have. The program is not observed. |
| `layout_changed` | The `--record` layout of the new program's hook decodes differently from that of the first target, whose interface it would join. The program is not observed. |
| `observed_by_other` | Another capture or tool has a tracing link on the program, the link list could not be read completely, or the follower lock could not be taken within one second. This capture attaches nothing to the program. |

For an unobserved program, `unobserved_ms` is the time from its load to the report. If its load time cannot be read, it starts from the first failed read.
A gap never stops the capture or the loader, and the exit code stays 0.
An observer that cannot be attached never refuses a load either, with or without `--fail-closed`.

A capture whose startup attaches all succeeded, and whose later programs were all attached while the loader was held, ends with `complete` and `follow_gaps=0`.
The `capture status` line of a capture that follows a hook ends with `follow_attached`, `follow_held`, `follow_gaps` and `follow_gap_ms`. For the meaning of each field, see [Capture completion and loss counters](../capture-lifecycle.md).
`follow_attached` is the number of follower observers currently attached, so it shows their growth across reloads.

### Estimate what a long capture holds

An observer keeps its target program loaded.
The capture therefore retains every program it has observed, including programs the target replaced, until the capture exits.
Maps that only those programs reference also stay loaded.
After many reloads, restart a long capture so it detaches its old observers and lets the old programs and maps be freed.

When following is active, filter recording reserves 1,024 snapshot keys for followers; `--no-follow` does not reserve them.
Each key costs `8 × recorded fields × possible CPUs` bytes in the per-CPU map value, plus the kernel's map overhead.
At the maximum of 32 fields, the 1,024 keys cost 256 KiB per possible CPU: 4 MiB for 16 CPUs or 48 MiB for 192 CPUs. One field costs 8 KiB per possible CPU.
If the capture follows enough programs to use up the keys, the next attach fails, an `attach_failed` gap is reported, and the status is `incomplete`.

The [reload-following test fixture](../../scripts/test/follow/README.md) in the repository replaces a program during traffic. It checks the cases where the load is held, where the capture finds the program by polling, where the filter cannot be resolved, and where two captures contend.

For the diagnostics `inject-run` prints when it holds a load for a capture, see [Read the diagnostics on stderr](inject-operations.md#read-the-diagnostics-on-stderr).
