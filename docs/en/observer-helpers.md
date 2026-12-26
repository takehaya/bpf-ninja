# Helpers that generated observers may call

bpf-ninja generates fentry and fexit programs for capture, `--stat` and `--arg-echo`.
Before it loads one, `checkObserverHelpers` in [observer_helpers.go](../../internal/program/observer_helpers.go) checks every call in its instructions, other than a BPF-to-BPF call, against a list of allowed helpers.
This page lists those helpers, explains what the check rules out and what it does not, and shows what to change when a generator needs another helper.

## Where the check runs

`tryAttachTracingProbe` runs the check before it loads a tracing program.
Every tracing program that bpf-ninja attaches goes through it:

- the capture programs of `--mode entry` and `--mode exit`, including gated capture, recording, and the observers a capture attaches to [reloaded programs](inject-hook-capture.md#follow-a-hook-across-reloads)
- the `--stat` and `--arg-echo` programs

The check also covers the generated callback subprograms, since they are part of the same instructions.
BPF-to-BPF calls inside those instructions are allowed.
The check refuses a helper that is not on the list, an indirect call, and a kfunc call, and leaves the program unloaded.
The error reads `observer call at instruction N is not allowed: INSTRUCTION`.
Native XDP capture with `--mode xdp` loads an XDP program, not a tracing observer, so it is not checked.

## Allowed helpers

| Allowed helper | What generated programs use it for |
|---|---|
| `bpf_map_lookup_elem` | Read filters, gates, counters, scratch storage, and ring shards from the observer's maps |
| `bpf_map_update_elem` | Insert a new key with `BPF_NOEXIST` in the observer's own counter table for keys discovered at run time |
| `bpf_probe_read_kernel` | Copy packet, context, or argument bytes into memory the observer owns |
| `bpf_ktime_get_ns`, `bpf_jiffies64`, `bpf_get_smp_processor_id` | Take timestamps, detect stale gated frames, and select a shard, in that order |
| `bpf_get_func_arg`, `bpf_get_func_ret` | Read the arguments and the return value from the trampoline |
| `bpf_loop` | Run the bounded callbacks that the DSL compiler generates |
| `bpf_ringbuf_reserve`, `bpf_ringbuf_query`, `bpf_ringbuf_submit`, `bpf_ringbuf_discard` | Reserve output, compute the batched wake-up flag, and release records in the observer's rings |

## What the check rules out

The check blocks a new helper that replaces a map entry, writes user memory, redirects packets, overrides a return value, or tail-calls another program.
`TestObserverHelpersRejectStateChangingAndUnknownCalls` checks that an observer without counters cannot call `bpf_map_update_elem`. It also checks that `bpf_map_delete_elem`, `bpf_tail_call`, `bpf_redirect`, `bpf_override_return`, `bpf_probe_write_user`, `bpf_get_prandom_u32`, an unknown helper number, and a kfunc call are refused.

For insertion, the check requires the flag and table descriptor immediately before the helper call.
It rejects branches into the middle of that sequence. `TestObserverInsertOnlyIntoOwnTable` checks these restrictions.

The check does not establish these:

- that a map the program may read belongs to the observer
- that a destination the program writes has no alias in the target
- that callbacks terminate
- that observation has no effect on timing, scheduling, memory pressure, or caches

The kernel's verifier checks types, bounds, and control flow.
An observer that you write and load yourself, as in [Attach your own observer](inject-observers.md), does not go through this check.

## Add a helper

When a generator starts to call a helper that is not on the list, every capture that uses that generator fails to load.
Make these changes together:

1. Add the helper to the `switch` in `checkObserverHelpers`.
2. Add it to the list at the end of `TestObserverFormsUseAllowedHelpers`. That test builds the entry, exit, gated entry, gated exit, static exit, recording, `--stat` and `--arg-echo` observer forms and checks each against the allow-list. It fails when none of those forms emits a listed helper.
3. Add a row to the table on this page.

## Related pages

- [Capture data path and ringbuf output](capture-datapath.md): how capture builds and attaches its observers
- [Attach your own observer](inject-observers.md): writing an observer of your own for a generated hook
