# Attach your own observer

You can attach your own fentry program, called an observer, to a hook that `inject-run` added.
The observer reads the hook's arguments and writes them to its own maps.
It cannot change the target program's verdict.

Reach for an observer when the CLI cannot give you the result.

| Goal | Section |
|---|---|
| Count calls and failures inside the kernel | [Count calls and failures](#count-calls-and-failures) |
| Add the CPU ID to selected events | [Add the CPU ID to failed calls](#add-the-cpu-id-to-failed-calls) |
| Keep state across hooks and measure elapsed time | [Measure entry-to-push time](#measure-entry-to-push-time) |
| Read the call hooks of helpers and kernel functions | [Read the arguments of a call hook](#read-the-arguments-of-a-call-hook) |
| Use hooks on a kernel that does not know `arg:untrusted` | [Load on kernels without `arg:untrusted`](#load-on-kernels-without-arguntrusted) |

For packet bytes and lengths, use bpf-ninja's capture.
The examples use the program and rule from [Walk through an example](inject-run.md#walk-through-an-example).
`$PROG_ID` in the examples is the `prog_id` from `hooks.json` written by `inject-run --hooks-json`.

## Check whether the CLI is enough

Try the CLI first.
`--func` selects a hook, `--arg-filter` selects calls by their integer arguments, `--arg-echo` prints those arguments, and `-w` saves packets.
To save only the failed pushes, add an argument filter to the capture:

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_recent_push \
  --arg-filter 'status.ret!=0' -w push.pcap
```

To print the arguments instead of the packets, run a separate command:

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_recent_push \
  --arg-filter 'status.ret!=0' --arg-echo
```

- `--arg-echo` selects argument output instead of packet capture. Use the first command to write `push.pcap`.
- `status.ret` is the helper's result as a signed integer, so this condition selects failed pushes regardless of their flags.
- The observers the CLI generates may call only the helpers listed in [Helpers that generated observers may call](observer-helpers.md). An observer you write yourself is not checked against that list.

For details on using the capture, see [Capture packets at a generated hook](inject-hook-capture.md).

## Attach an observer to a hook

`inject-run` does not attach observers.
The observer performs these steps itself:

1. Open the program by the `prog_id` in the [hooks file](inject-reference.md#hooks-file).
2. Attach an fentry program to a hook by its name.
3. Read the arguments with `bpf_get_func_arg` and the memory they point to with `bpf_probe_read_kernel`.

An fentry program attached to a hook of the `prog_id` program sees every call to that hook.
The observer below is `bpf/observer.c` in the example.
It reads the arguments with `bpf_get_func_arg` and sends them to user space through a ring buffer.

```c
struct event {
  __u32 op;
  __u32 site;
  __u64 value;
  __u64 status;
};
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} events SEC(".maps");

static int report(void *ctx, __u32 op) {
  __u64 site = 0, value = 0, status = 0;
  struct event *e;

  bpf_get_func_arg(ctx, 1, &site);
  bpf_get_func_arg(ctx, 2, &value);
  bpf_get_func_arg(ctx, 3, &status);
  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return 0;
  e->op = op;
  e->site = site;
  e->value = 0;
  /* The bloom filter holds __u32 values, the queue __u64 ones. */
  bpf_probe_read_kernel(&e->value, op == 2 ? sizeof(__u32) : sizeof(__u64),
                        (void *)value);
  e->status = status;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("fentry/ninja_recent_push")
int on_push(void *ctx) { return report(ctx, 0); }

SEC("fentry/ninja_recent_pop")
int on_pop(void *ctx) { return report(ctx, 1); }

SEC("fentry/ninja_seen_peek")
int on_peek(void *ctx) { return report(ctx, 2); }
```

The Go side is `observer/main.go` in the example.
It opens the transformed program by its ID, makes it the attach target, and prints each event.

```go
target, _ := ebpf.NewProgramFromID(ebpf.ProgramID(id))
spec, _ := ebpf.LoadCollectionSpec("observer.o")
for _, p := range spec.Programs {
	p.AttachTarget = target
}
coll, _ := ebpf.NewCollection(spec)
for _, name := range []string{"on_push", "on_pop", "on_peek"} {
	l, _ := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
	defer func() { _ = l.Close() }()
}
// read coll.Maps["events"] with ringbuf.NewReader and print each record
```

Keep these points in mind when reading the arguments:

- The observer receives each argument as a raw `u64` from `bpf_get_func_arg`.
- The low 32 bits of `status`, cast to a signed integer, are the helper's return value. The upper bits hold a push's flags.
- Reading the hook's pointer arguments directly from the fentry context was refused on kernel 7.0 with `invalid bpf_context access`. The refused form is a `BPF_PROG` program that takes `const __u64 *value` as a parameter.
- bpftrace 0.25 lists the hooks, as in `fentry:bpf:ID:ninja_recent_push`, but could not parse their arguments.
- An observer that uses a ring buffer drops an event when the reservation fails.

The commands to build and run the example are in [examples/inject-walkthrough](../../examples/inject-walkthrough).

### Read the trace

The trace below was taken with the observer started after the loader's first run.
That first run used a 64-byte packet, which filled the first slot of the queue.

```
peek site=11 value=80 ret=-2 flags=0
push site=24 value=80 ret=0 flags=0
peek site=11 value=96 ret=-2 flags=0
push site=24 value=96 ret=-7 flags=0
pop  site=30 value=64 ret=0 flags=0
peek site=11 value=112 ret=-2 flags=0
push site=24 value=112 ret=0 flags=0
push site=24 value=64 ret=-7 flags=0
pop  site=30 value=80 ret=0 flags=0
push site=24 value=80 ret=0 flags=0
push site=24 value=96 ret=-7 flags=0
pop  site=30 value=112 ret=0 flags=0
```

- A peek appears only for a length the bloom filter has not seen, with `ret=-2`, which is `ENOENT`. The rule observes only failed peeks.
- The third packet's push fails with `E2BIG`, as `ret=-7`: the queue holds 64 and 80. The pop that follows removes 64, so the queue keeps 80 and never receives 96.
- From then on, the 64-byte and 96-byte packets always find the queue full. Each one fails to push and merely pops the oldest length, so the queue never holds 64 or 96 again.
- When the queue is full, the program pops the oldest length to make room but never pushes the new length again. To keep the two most recent lengths, its push needed the flag `BPF_EXIST` instead of `BPF_ANY`. With `BPF_EXIST`, a push to a full queue drops the oldest element.

The program's behavior does not change.
Every run with the hooks returned `XDP_PASS`, just as it does when the loader runs without `inject-run`.

## Use the three examples

The three examples in [examples/inject-observers](../../examples/inject-observers) reuse the walkthrough's XDP program and loader.
Its [README](../../examples/inject-observers/README.md) has the commands to build, run, and verify them.

- In these examples, the loader prints its program ID and then waits for a start file before the workload begins. The observer creates that file after attaching and setting up its reader. So even when the observer starts late, it sees the first four bloom-filter pushes.
- Counts, CPU placement, and elapsed times can vary between runs.
- `site` is the position of the original instruction, and it changes with the compiler version. A program built with clang 18 has its pushes at sites 20 and 27; with clang 21, at 18 and 24.

### Count calls and failures

[count.c](../../examples/inject-observers/bpf/count.c) attaches to `ninja_recent_push`, `ninja_recent_pop`, and `ninja_seen_peek`.
It counts calls and failures by `(op, site)` in a per-CPU hash map with room for 128 keys.

```c
  __u64 site = 0, status = 0;
  bpf_get_func_arg(ctx, 1, &site);
  bpf_get_func_arg(ctx, 3, &status);
  struct key key = {.op = op, .site = site};
  struct counter zero = {}, *c = bpf_map_lookup_elem(&counters, &key);
  if (!c) {
    bpf_map_update_elem(&counters, &key, &zero, BPF_NOEXIST);
    c = bpf_map_lookup_elem(&counters, &key);
  }
  if (c) {
    c->calls++;
    /* The upper half holds push flags, not the helper's return value. */
    c->failures += (__s32)status != 0;
  }
```

- The Go command sums the per-CPU values and prints the cumulative totals every second.
- The BPF observer sends no per-call events, so user space does not have to receive every call to count it.
- The counts start when the observer attaches. Reading them does not give a snapshot taken at a single instant across all CPUs.
- The reused rule has `push:any` and `pop:any`, but only `peek:error`, so every counted peek is a failure. To count successful peeks too, copy the walkthrough's rule and change it to `peek:any`.

A snapshot from kernel 7.0.13:

```text
snapshot
hook=ninja_recent_push site=24 calls=6 failures=2
hook=ninja_recent_pop site=30 calls=2 failures=0
hook=ninja_seen_peek site=11 calls=4 failures=4
```

### Add the CPU ID to failed calls

[conditional.c](../../examples/inject-observers/bpf/conditional.c) attaches to the same three hooks and emits an event for each failed push, pop, and peek.
`--arg-filter` can already select the failures.
This observer adds the value of `bpf_get_smp_processor_id()` to each selected event, something `--arg-echo` cannot provide.
It checks the signed low 32 bits of `status` in the kernel before reserving ring-buffer space.

```c
  __u64 site = 0, value = 0, status = 0;
  bpf_get_func_arg(ctx, 3, &status);
  if ((__s32)status == 0)
    return 0;
  bpf_get_func_arg(ctx, 1, &site);
  bpf_get_func_arg(ctx, 2, &value);
  struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (!e)
    return 0;
  /* ... copy op, site, value and status into e ... */
  e->cpu = bpf_get_smp_processor_id();
  e->pad = 0;
  bpf_ringbuf_submit(e, 0);
```

- The rule already leaves out successful peeks. The observer also leaves out successful pushes and pops, whose ops are `:any` in the rule.
- The two-entry queue returns `-7`, which is `-E2BIG`, when it is full. A bloom-filter miss returns `-2`, which is `-ENOENT`.
- With live XDP traffic, the CPU ID shows where the hook ran. The program runs in softirq, so PID and comm cannot identify a packet's source.

The first events from kernel 7.0.13:

```text
hook=ninja_seen_peek site=11 value=64 ret=-2 cpu=0
hook=ninja_seen_peek site=11 value=80 ret=-2 cpu=0
hook=ninja_seen_peek site=11 value=96 ret=-2 cpu=1
hook=ninja_recent_push site=24 value=96 ret=-7 cpu=1
```

### Measure entry-to-push time

[latency.c](../../examples/inject-observers/bpf/latency.c) keeps state across hooks.
The CLI's argument filters cannot do that.
Its [rule](../../examples/inject-observers/latency-rules.json) adds `"entry": true` to the walkthrough's rule, which pulls in `ninja_entry(ctx)`.
The entry observer stores a timestamp in a one-element per-CPU array.
The observers on the queue and bloom-filter push hooks subtract that timestamp from the current time.

```c
SEC("fentry/ninja_entry")
int on_entry(void *ctx) {
  __u32 key = 0;
  __u64 *t = bpf_map_lookup_elem(&start, &key);
  if (t)
    *t = bpf_ktime_get_ns();
  return 0;
}

static int report(void *ctx, __u32 op) {
  __u64 now = bpf_ktime_get_ns(), site = 0, status = 0;
  __u32 key = 0;
  __u64 *t = bpf_map_lookup_elem(&start, &key);
  if (!t || !*t)
    return 0;
  __u64 elapsed = now - *t;
  /* ... emit op, site, status and elapsed through the ring buffer ... */
```

- The Go command attaches `on_entry` first and closes the links in reverse order, so the entry observer stays attached until both push observers detach. That keeps a remaining push observer from using an earlier run's timestamp during shutdown.
- Until the first entry timestamp arrives, `report` emits no event.
- The Go command rejects an object that does not match the requested example, with an error that explains why.
- A latency event names both the hook and `site`, the position of the original instruction.
- The time includes the map calls in between and the observer's overhead. It measures neither the push helper alone nor the program's whole run.
- The per-CPU slot fits this example, where each CPU runs one invocation at a time without nesting. Nested runs would need separate state. An entry hook reached through a tail call overwrites the timestamp.

A run on kernel 7.0.13 shows both the bloom-filter push and the queue push:

```text
hook=ninja_seen_push site=18 ret=0 ns=454
hook=ninja_recent_push site=24 ret=0 ns=3417
hook=ninja_seen_push site=18 ret=0 ns=1505
hook=ninja_recent_push site=24 ret=0 ns=18062
```

## Read the arguments of a call hook

A rule's `calls` adds one hook per named callee, `HOOK_<name>`, called right after each call to that callee.
An observer attaches to the hook by name, just as it does to a map hook.
For the rule syntax and the callees it accepts, see [Observe helper and kernel-function calls](inject-call-and-capture.md#observe-helper-and-kernel-function-calls).

The hook has one of three prototypes:

| Hook | Prototype | Callees |
|---|---|---|
| Typed argument | `ctx, u32 site, const T *arg, u64 ret` | `bpf_fib_lookup`, where `T` is `struct bpf_fib_lookup`. `bpf_skb_load_bytes`, `bpf_xdp_load_bytes` and `bpf_probe_read_kernel`, whose `arg` is `struct { u8 bytes[N]; }`. The XDP receive-metadata kernel functions `bpf_xdp_metadata_rx_timestamp`, `bpf_xdp_metadata_rx_hash` and `bpf_xdp_metadata_rx_vlan_tag`, where `T` is `u64`, `u32` or `u16` from the kernel prototype |
| Result-only scalar | `ctx, u32 site, u64 ret` | Every other helper and kernel function with an integer result, such as `bpf_ktime_get_ns` |
| Result-only pointer | `ctx, u32 site, const void *ret` | Helpers and kernel functions with a pointer result |

The socket and conntrack lookups have both a pointer result and an argument, so their prototype is `ctx, u32 site, const void *arg, const void *ret`.
The hooks file gives each call hook's `arg_reg`, `arg_type`, `arg_size`, `ret`, `ret_size`, `ret_signed` and `ret_type`.

An observer reads these fields as follows:

- Read each argument as a `u64` with `bpf_get_func_arg`. `site` is argument 1, then `arg` when the hook has one, then `ret`.
- `arg` is the address of the callee's argument as the call left it. Read `arg_size` bytes through it with `bpf_probe_read_kernel`.
- A scalar `ret` is the result itself. When the hooks file gives `ret_size`, use only that many low bytes.
  When `ret_signed` is true, read a signed integer of that width, or 8 bytes if `ret_size` is absent.
- A pointer `ret` is NULL when the call failed. It points to the kernel struct named by `ret_type`; read its fields with `bpf_probe_read_kernel`.
- A hook with a pointer, and a hook whose `arg` cannot be typed, take `const void *` pointers under `arg:untrusted`. On kernels that do not know that tag, and in a rule with `static_untrusted`, such a hook is static.

The CLI covers the common selections.
[Read `ret` and `arg`](inject-call-and-capture.md#read-ret-and-arg) gives the rules for comparing and recording them.

## Load on kernels without `arg:untrusted`

These hooks take `arg:untrusted` pointers:

- a lookup hook on a `BPF_F_RDONLY_PROG` or `BPF_F_WRONLY_PROG` map;
- a lookup hook on a map whose value holds a `bpf_spin_lock`, `bpf_timer`, kptr or similar field;
- a hook whose key or value may point into a read-only map's value;
- a hook with a site in a callback, when the key, or an update's value, is not on the callback's own stack;
- the generic `HOOK_any` hooks and the dispatch hook.

Kernels that do not know the tag reject these hooks in their global form.
`inject-run` chooses the form as follows:

- By default, it loads a minimal probe program once per run to test the tag.
- If the kernel accepts the probe, these hooks stay global.
- If the verifier rejects the probe as an unsupported tag or an unsized `UNKNOWN` reference, these hooks become static.
- The probe tests the ABI, not the kernel version, so it handles backports too.
- If the probe fails for another reason, such as permissions or resources, `inject-run` logs it and keeps the global form. If the kernel then rejects the hooks, the load is handled as described in [What happens when a rewrite fails](inject-operations.md#what-happens-when-a-rewrite-fails).
- `"static_untrusted": true` makes these hooks static without probing.
- The choice affects only these hooks. Ordinary typed hooks stay global.

An observer at a static hook reads every argument, `ctx` included, as a `u64` address, and reads memory with `bpf_probe_read_kernel`.

With `"copy_read_only": true`, typed hooks are kept for `BPF_F_RDONLY_PROG` maps instead.
Such a hook gets a pointer to a stack copy of the value.
Write-only maps and the generic hook still follow the global or static choice.
`copy_read_only` does not combine with `dispatch`, and the copy needs stack below the hook's stack slots, as [Stack floor](inject-reference.md#stack-floor) describes.

The [hooks file](inject-reference.md#hooks-file) reports the choice in `hook_form` and each hook's form in its boolean fields `untrusted`, `copied` and `static`.
[How pkg/inject rewrites a program](internals/inject-pipeline-and-abi.md#typed-untrusted-and-static-hooks) explains the verifier rules behind these forms.

## Supply types for a map without BTF

When a loader creates a map without BTF, the hook receives the key and value as untyped bytes, and member filters such as `value->identity` fail.
If the loader's ELF has the key and value types, the rule's `map_btf` supplies them to the hook.
For the configuration and the conditions under which it is refused, see [Supply map types from a loader ELF](inject-map-types.md).
