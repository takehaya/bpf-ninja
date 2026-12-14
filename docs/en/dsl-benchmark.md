# DSL benchmark methodology

This page describes a comparison methodology. The example output and past measurements here are not current performance figures.
[Overall structure and module map](architecture/README.md) · [ADR index](adr/README.md)

This is the procedure for comparing bpf-ninja's default DSL with legacy cbpfc, the tcpdump syntax behind `--cbpf`.
The example output on this page is reference data from when it was taken, not a measurement of the current environment.

Measuring the cbpfc side requires a build with `enable_libpcap`. The default build rejects `--cbpf` with an error and prints no `cbpfc/` lines in the Go benchmarks. Both require a C compiler and libpcap-dev. Build the binary with the following command and pass `-tags enable_libpcap` to the Go benchmarks:

```sh
make build-libpcap
```

## What to measure

Measure the three axes separately. Mixing them makes it hard to see where a cost comes from.

| Axis | What it gives | What it is for |
|---|---|---|
| Compile time | μs for `kunai.Compile` / cbpfc to turn one filter expression into eBPF instructions | Startup latency (not the hot path) |
| Emitted instructions | The number of instructions the filter emits (broken down into main + bpf2bpf callbacks) | Verifier time and the warm-up before pcap capture starts |
| Per-packet PPS | Packets per second while the filter runs in the kernel | The hot path, and the figure that matters |

Axes A and B, compile time and emitted instructions, come from `go test -bench` (`internal/program/bench_test.go`). Axis C, per-packet PPS, needs a kernel and a network load generator, so set it up separately.

## Axes A and B (Go benchmarks)

```bash
go test -tags enable_libpcap -bench=BenchmarkCompile -benchmem -benchtime=1s ./internal/program/...
```

Without `-tags enable_libpcap`, only the `dsl/` lines appear.

For reference, here is example output from a Xeon 8362 running Linux 6.x:

```
BenchmarkCompile/cbpfc/ICMP-64         17140   13939 ns/op   14.00 insns/op
BenchmarkCompile/dsl/ICMP-64           62308    3679 ns/op   27.00 insns/op
BenchmarkCompile/cbpfc/TCP_443-64       4726   48349 ns/op   60.00 insns/op
BenchmarkCompile/dsl/TCP_443-64        49881    4615 ns/op   32.00 insns/op
```

The instruction count is reported as `insns/op` through `b.ReportMetric`, so each `go test -bench` line shows both the time and the emitted size.

### Per-pattern microbenchmarks (one codegen path each)

One `BenchmarkCompile` case conflates 7 codegen paths, so it cannot catch a regression in a single path. `internal/program/bench_test.go` has 9 microbenchmarks that isolate each codegen path:

| Bench | What it measures | Example expression |
|---|---|---|
| `BenchmarkCompileBaseline` | Minimal chain (regression baseline) | `eth/ipv4/tcp` |
| `BenchmarkPredicateOnly` | bracket predicate (`predicate.go`) | `eth/ipv4[src==10.0.0.1]/tcp` |
| `BenchmarkWhereOnly` | where clause (`where.go`) | `eth/ipv4/tcp where tcp.dport == 443` |
| `BenchmarkCaptureOnly` | capture metadata (`capture.go`) | `eth/ipv4/tcp capture headers+64` |
| `BenchmarkChainStatic` | static unrolling (`chain.go`) | `eth/vlan{1,3}/ipv4/tcp` |
| `BenchmarkChainBpfLoop` | bpf_loop callback (`bpfloop.go`) | `eth/vlan+/ipv4/tcp` |
| `BenchmarkAlternationSimple` | het-alt (`alternation.go`) | `eth/(vlan\|qinq)/ipv4/tcp` |
| `BenchmarkDynamicAuxLookup` | option slot allocation (`option_demand.go` + parser-machine TLV) | `eth/ipv4/tcp where tcp.options.MSS.value == 1460` |
| `BenchmarkVocabLoad` | vocab init (`dslvocab.Bundled` cache miss) | (first compile baseline) |

When you add a codegen path, add a matching microbenchmark so regressions show up early. Run them all at once with:

```sh
go test -bench=. -benchtime=1s ./internal/program/...
```

The trends are:

- The DSL compiles faster. cbpfc is a pure cBPF-to-eBPF transpiler with more stages: libpcap parsing, cBPF bytecode, then conversion to eBPF instructions, so its startup cost shows. The DSL has three lightweight stages: AST, IR, and codegen.
- Which side emits fewer instructions depends on the expression. For a simple `icmp` filter that touches only L2 and L3, cbpfc is shorter. For an expression such as `tcp port 443`, which expands every L2/L3/L4 bounds check and dispatch, cbpfc tends to be more verbose, because it maps cBPF's absolute-offset accesses 1:1 into eBPF.
- None of these figures are on the kernel hot path. A filter is compiled only once, at load time, so differences in μs do not matter in practice. Axis C (per-packet PPS) is the one that matters.

Expressions that cbpfc cannot read (MPLS+, VXLAN inner and so on) can be measured only with the DSL. Conversely, expressions the DSL cannot read (tcpdump's `dst host net 10.0.0.0/24`) can be measured only with cbpfc. An A/B comparison means something only when both can express the same filter.

These representative pairs compare like with like:

| Intent | tcpdump (cbpfc) | DSL |
|---|---|---|
| ICMP | `icmp` | `eth/ipv4/icmp` |
| TCP/443 | `ip and tcp dst port 443` | `eth/ipv4/tcp[dport==443]` |
| Host | `ip host 10.0.0.1` | `eth/ipv4 where ipv4.src == 10.0.0.1 or ipv4.dst == 10.0.0.1` |
| TCP and host | `tcp and ip host 10.0.0.1` | `eth/ipv4/tcp where ipv4.src == 10.0.0.1 or ipv4.dst == 10.0.0.1` |

## Axis C (kernel PPS)

This is the measurement that matters. The steps are:

### 1. Receiving host (capture)

```bash
sudo ip netns add testns
sudo ip link add veth0 type veth peer name veth1
sudo ip link set veth1 netns testns
sudo ip addr add 10.0.0.1/24 dev veth0
sudo ip netns exec testns ip addr add 10.0.0.2/24 dev veth1
sudo ip link set veth0 up
sudo ip netns exec testns ip link set veth1 up
sudo ip netns exec testns ip link set lo up

# Dummy XDP_PASS attachment (xdp_pass.o is not in the repository, so build it first)
clang -O2 -g -target bpf -c scripts/test/xdp_pass.c -o scripts/test/xdp_pass.o
sudo ip link set dev veth0 xdp obj scripts/test/xdp_pass.o sec xdp
```

### 2. Sending side (pktgen / iperf3 / traffic generation)

```bash
# pktgen (kernel module, lower level)
sudo modprobe pktgen
# write the send profile under /proc/net/pktgen/* (see the manual page for the steps)

# simpler (run iperf3 inside the netns)
sudo ip netns exec testns iperf3 -s &
sudo iperf3 -c 10.0.0.2 -t 30 -P 4
```

### 3. Run bpf-ninja and measure pps

Compare three patterns under the same conditions.

```bash
# (A) no filter (every packet is captured)
sudo perf stat -e cycles,instructions,cache-misses,task-clock -- \
  timeout 30 ./bpf-ninja -i veth0 --null-output

# (B) through a cbpfc filter (--cbpf switches to the legacy syntax; needs the binary built with make build-libpcap)
sudo perf stat -e cycles,instructions,cache-misses,task-clock -- \
  timeout 30 ./bpf-ninja --cbpf -i veth0 --null-output "tcp port 443"

# (C) through a DSL filter
sudo perf stat -e cycles,instructions,cache-misses,task-clock -- \
  timeout 30 ./bpf-ninja -i veth0 --null-output "eth/ipv4/tcp[dport==443]"
```

`bpf-ninja` prints `N packets captured` on stderr. Run for 30 seconds; N/30 is the effective pps. The `cycles` / `instructions` counters from `perf stat` give a rough idea of kernel-side overhead.

### 4. Interpretation

The expected trends are:

| Pattern | Expected pps (relative) | Comment |
|---|---|---|
| No filter (A) | 100% | Baseline (XDP_PASS + copy into the ringbuf) |
| cbpfc (B) | 95-99% | Filter evaluation is linear, a dozen or so instructions |
| DSL (C, simple chain) | 90-98% | Bounds checks and dispatch for each layer mean more instructions than cbpfc, but the verifier applies comparable optimizations |
| DSL (C, bpf_loop chain) | 70-90% | ~15 instructions per bpf_loop callback plus the helper call overhead, about 80 instructions of overhead in total for 4 MPLS labels |

Look at the values relative to the baseline. Absolute pps can easily differ by a factor of two with the CPU, NIC, kernel version and the optimization level of the XDP target.

### 5. Relative overhead of fexit

Adding `--mode exit` also observes the XDP return value through the trampoline. It is slightly heavier than fentry, but it does not change how the filters compare.

```bash
sudo ./bpf-ninja -i veth0 --mode exit --null-output \
  "eth/ipv4/tcp where action == XDP_DROP"
```

## Known DSL cost factors

These are the typical cases where the DSL looks heavier than cbpfc on axis C:

1. Capture `headers+N` helps when it is smaller than bpf-ninja's default capture length `DefaultCapLen` (1500): it reduces the ringbuf reservation and the bytes copied into it. It never costs more.
2. A layered chain (`mpls+`, `vlan*`) adds one bpf_loop helper call. The per-iteration callback barely shows in a line-rate benchmark, but its cost grows linearly with iterations multiplied by the callback's instruction count.
3. `where` arithmetic: a comparison such as `ipv4.total_length > 100` costs only an LDX, a BSwap, and a compare, about the same as cbpfc.
4. An alternation `(a|b)` tries each alternative's dispatch in turn, so the cost is linear in the number of alternatives. `(a|b|c|d)` costs 4 times as much in the worst case, but altCountCap=4 bounds it.

## Common benchmark pitfalls

- Do not mix environments with different uname -r. bpf_loop needs 5.17+; on older kernels, loading a DSL chain that uses bpf_loop fails outright.
- A filter reads only the first `ScratchBufSize` (512 bytes) of the packet. See the [Writing filter expressions with examples](./dsl-usage.md#only-the-first-512-bytes-of-a-packet-can-be-read) for how each host handles this. The capture size and the range the filter evaluates are separate. The number of bytes copied into each ringbuf record is another setting, controlled by `MaxCapLen`.
- veth environments are sensitive to GRO/GSO, so make their offload settings uniform:

```sh
sudo ethtool -K vethX gso off tso off gro off
```

- Use `mpstat` to check that the load source (pktgen/iperf3) is limited by the NIC, not the CPU.
- Check that writing to the same pcap file is not the IO bottleneck. Use `--null-output`, or cut it short with `-c 100` or similar. Never pass `/dev/null` to `-w` under `sudo`, because `-w` merges into the target path by renaming over it.

## Writing results up for publication

When writing a report with numbers under `docs/benchmarks/`, follow these guidelines:

- Record the environment (kernel uname -r, CPU, NIC, bpf-ninja commit) at the top.
- On the same hardware, interleave the cbpfc, DSL, and baseline measurements rather than running them in sequence. This reduces thermal drift.
- Report the standard deviation and 95% CI. A single run is not reliable.
- List only equivalent filter expressions side by side; expressions that only the DSL can write go in a separate table.

The numbers depend on the environment, so this document covers only the procedure; measured reports are easier to maintain in separate files (`docs/benchmarks/<date>-<hwtag>.md`).

## References

- [Writing filter expressions with examples](./dsl-usage.md): how to write filters
- [`pkg/kunai/protocols/`](../../pkg/kunai/protocols/): use the existing .p4 files as a model when extending the vocabulary
- `internal/program/bench_test.go`: the Go benchmark implementation
- `scripts/test/setup.sh`: a reference for setting up the veth environment
