# Privileged test coverage

`make test-bpf` runs the host profile in `scripts/test/privileged.py`. It requires
root, clang with the BPF target, libbpf headers, libpcap, writable bpffs and
cgroup v2, veth, and a kernel with tcx support. The integration CI job provisions
these dependencies and runs the same command before the shell capture suite.
The Go suites run sequentially so that fixtures using fixed interface names do not
collide. Do not run another host suite or integration setup concurrently.

| Profile | Required selection | Environment |
|---|---|---|
| Host | Every `Test*` in internal/program, internal/attach, internal/capture/..., cmd/bpf-ninja, and pkg/kunai/dsltest | Integration job, Ubuntu 26.04 runner |
| Kernel matrix | Every `TestBpf*` in internal/program and cmd/bpf-ninja; all tests in internal/attach, internal/capture/..., and pkg/kunai/dsltest | vimto, kernels 6.1/6.6/6.12/6.15/6.18/7.0/7.1/7.2/7.3-rc4 |

The host profile includes `TestLinearHeadClampAtCgroupSKB`,
`TestVlanUntagAtTCIngress` and `TestBpfVlanWireFrameAtTC`. These tests cover
tagged, untagged and QinQ frames over a veth pair, by default and with
`--tc-vlan-reinsert`. It also runs every attach discovery test. The matrix
covers literal/slice, grouping, IPv6 length, and TCP option tests through the
complete DSL suite, plus tracing read-window tests with variable headers.
`python3 scripts/test/privileged.py --kernel 6.12` runs a single matrix cell locally.
The matrix also sets `KUNAI_VERIFIER_STRICT=1`, so `TestVerifierStats` fails
when a probe's processed instruction count exceeds 1.5 times its per-kernel
baseline, or when the kernel has no baseline; the host profile only logs the
numbers. See `docs/en/adr/0003-mask-bpf-loop-cursor.md`.

After the Go suites and their audit, both profiles build and run the
[follow scenario](../scripts/test/follow/README.md). A loader under
`inject-run` replaces a program while a capture runs at its hook, once with
the load held for the capture, once with polling, and once with a held load
whose new hook cannot resolve the requested filter member. A fourth case starts
two captures at the same hook and requires exactly one tracing link on the new
program, with `observed_by_other` and status `incomplete` from the losing capture.
Any failing case fails the run.

The runner enumerates the selected tests itself, captures Go JSON events,
and rejects missing completions, package failures, and unexpected skips,
including skipped children of passing parent tests. The only skip exceptions
are the exact TC corpus cases that document mandatory VLAN matching, which the
default tc host rejects (`TestBpfVlanTCWireLoads` loads them with
`--tc-vlan-reinsert`), netfilter on kernel 6.1, and the tail-call and VLAN
wire-frame veth fixtures in the matrix images without a veth driver. Each
exception also checks the diagnostic reason. Unlike the matrix cells, the host
job has no skip exception for the veth and netfilter cases and must execute
them. Missing clang or BTF fixture parameters are errors. The
shell integration suite rejects all skips in CI.

The JSON report defaults to `/tmp/bpf-ninja-privileged.jsonl`; use `--log` to
retain another path. Matrix jobs publish both JSON and readable logs. Each Go
suite has a fifteen-minute timeout; the matrix job has a twenty-minute timeout.
The program suite contains bounded three-second negative argument-filter waits,
so its runtime dominates the smaller attach, capture, and DSL suites.

Shell capture tests inspect the final merged pcap-ng using the independent
Python reader in `scripts/test/assert_pcap.py`. Packet counts are checked against
the shutdown summary for unsplit captures; split/capped captures must contain
packets with the expected length. Action interface names, Ethernet versus raw
IP link types, and explicit capture lengths are checked directly, with no
optional tshark fallback. Missing, header-only, or truncated files fail. The
reader and privileged audit both have fault-injection tests under `scripts/tests`.

`TestBpfPrunedSubprog` in internal/program and `TestBpfPrunedSubprogCLI` in
cmd/bpf-ninja cover diagnostics for loaded `func_info` using
`internal/program/testdata/pruned_subprog.c`.
The tests check fentry/fexit, explicit requests, function and parameter lists,
multiple programs, and JSON exclusion of skipped targets.
On 7.0, the disabled global call is removed; on 6.1, that global function
remains, while the disabled static functions are removed.
The CLI test uses two distinct disabled static functions for all-skipped selections
and checks that repeating one absent name retains the single-target explanation.
For a VM without clang, compile the fixture with
`clang -target bpf -O2 -g -c internal/program/testdata/pruned_subprog.c -o hooks.o`
and set `BPF_NINJA_SUBPROG_OBJECT` to that object's path when running the test
binaries.
Without that variable, the tests compile the fixture with the usual test helper.

`TestBpfFollowerAttach` and `TestBpfFollowerRecordSite` in internal/program add
a later program's observers to a running probe and check that its records share
the first program's rings, site ids and comments. `TestBpfFollowPollCLI` and
`TestBpfFollowGapCLI` in cmd/bpf-ninja load a second generation of an injected
program while a capture runs: the capture attaches to the new generation and
reports the late attach, stays on the first generation with `--no-follow`, and
reports `filter_unresolved` when the new generation lacks the filtered member.
`TestBpfFollowHeldCLI` announces the second generation through a follow server
in the test process, as `inject-run` does, and requires a held attach and
status `complete`.
For a VM without clang, compile the two generations of `followFixture` in
`cmd/bpf-ninja/follow_kernel_test.go` and set `BPF_NINJA_FOLLOW_OBJECT_1` and
`BPF_NINJA_FOLLOW_OBJECT_2` to the objects' paths.

`TestBpfStat*` in internal/program compare the counts of `--stat` with a known
number of `BPF_PROG_TEST_RUN` calls. They cover several hook kinds, all CPUs at
once, a detach while the program runs, programs added later, and sock-ops
callbacks without a packet. `TestBpfStatReloadCLI` and
`TestBpfStatInterfaceReplacedCLI` in cmd/bpf-ninja check the row state after the
target was loaded again and after the interface got another program.

`TestIntegrationInjectHold` in pkg/syscallhook (build tag `integration`, run by
`--syscallhook-binary`) checks that a load does not return to the loader while
`OnInject` runs, and that the injected program can already be opened by ID.
