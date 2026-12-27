# Test XDP capture manually

<a id="manual-test-bpf-ninja-packet-capture"></a>Build a small XDP program in a disposable Linux VM and send pings to compare packets before and after processing.
For a first run, build bpf-ninja and complete [Part 1](#part-1-fentry-and-fexit-on-the-entry-function).
You will check matching and non-matching filters, read a pcap file, count matching packets and clean up the test environment.

- [Part 2](#part-2-subfunction-probes-with---func) selects a subprogram with `--func`.
- [Part 3](#part-3-subfunction-probes-with-tail-calls) observes the target of a tail call.
- [Part 4](#part-4-argument-filters-with---arg-filter) filters on argument values with `--arg-filter`.

To look up a command, see [Common capture recipes](examples/capture-recipes.md).
To run a script instead, use the [automated checks in isolated namespaces](examples/netns-capture.md).

## Prerequisites

Open two terminals.
Set up the environment and start the capture in terminal 1.
Once `capturing (...)...` appears, send pings from terminal 2.
Stop each capture with Ctrl-C.
At the end of each part, remove only the resources you created.

Each part uses the same names.
Stop if `nstest`, `vtest0` or `vtest1` already exists.
Part 3 also requires bpffs mounted at `/sys/fs/bpf`.

- Linux kernel 6.x or later (bpf2bpf call + tail call coexistence support)
- Root privileges
- clang, Linux and libbpf development headers, bpftool, tcpdump, ip (iproute2), ping (iputils), awk, and GNU grep with `-P` support
- A C compiler (cgo uses gcc by default), libpcap development files (Debian/Ubuntu: `libpcap-dev`) and its runtime
- An `enable_libpcap` build, because section 1.5 exercises legacy `--cbpf` filters

## 0. Build

```bash
cd /path/to/bpf-ninja
CGO_ENABLED=1 go build -tags enable_libpcap -o bpf-ninja ./cmd/bpf-ninja/
```

---

## Part 1: fentry and fexit on the entry function

The simplest case: attach to the XDP program's entry function and capture packets.

### 1.1 Create the test program

```bash
cat > /tmp/xdp_simple.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_pass(struct xdp_md *ctx) {
    return 2; /* XDP_PASS */
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_simple.c -o /tmp/xdp_simple.o
```

### 1.2 Set up the environment

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

# Attach XDP program
sudo ip link set dev vtest0 xdp obj /tmp/xdp_simple.o sec xdp
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 1.3 fentry (capture before XDP processing)

Terminal 1:

```bash
sudo ./bpf-ninja -i vtest0 -v | tcpdump -n -r -
```

Terminal 2:

```bash
sudo ip netns exec nstest ping -c 5 10.77.0.1
```

Expected: ICMP packets are captured.

### 1.4 fexit (capture after XDP processing)

```bash
sudo ./bpf-ninja -i vtest0 --mode exit -v | tcpdump -n -r -
```

After `capturing (...)...` appears, send ping from terminal 2 as in section 1.3.

Expected: ICMP packets are captured.

### 1.5 With filters

```bash
# Matching filter
sudo ./bpf-ninja -i vtest0 "eth/ipv4/icmp" -v | tcpdump -n -r -

# Non-matching filter
sudo ./bpf-ninja -i vtest0 --cbpf "tcp port 80" -v | tcpdump -n -r -
```

Run each command separately.
Wait for `capturing (...)...`, then send a ping from terminal 2.
After sending, press Ctrl-C in terminal 1 and inspect the shutdown summary.
The DSL chain `eth/ipv4/icmp` records ICMP; legacy `--cbpf "tcp port 80"` reports `0 packets captured`.
Do not use `-c 3` to stop the negative case: no matching packets will advance the count.
If startup fails or the shutdown summary is missing, the test has not confirmed a zero-packet result.

### 1.6 Write a pcap file

```bash
sudo ./bpf-ninja -i vtest0 "eth/ipv4/icmp" -w /tmp/capture.pcap -c 5
# In another terminal, after capturing (...)... appears:
# sudo ip netns exec nstest ping -c 5 10.77.0.1
# After capture exits successfully:
tcpdump -n -r /tmp/capture.pcap
```

Expected: A pcap-ng file is generated and tcpdump can read it (`-w` always writes pcap-ng regardless of the filename extension).

### 1.7 Count only

Count matching calls and bytes in a kernel BPF map without saving packets.

```bash
sudo ./bpf-ninja -i vtest0 --stat '(calls, bytes)' "eth/ipv4/icmp"
# In another terminal, after the first table appears:
# sudo ip netns exec nstest ping -c 5 10.77.0.1
```

After sending, press Ctrl-C in terminal 1.
Expected: The XDP program on `vtest0` sees the 5 incoming echo requests from `nstest`, so `CALLS` is `5`, `bytes` is `490` and stderr shows `stat status=complete`.
See [Count calls and bytes](cli/stat.md) for the meaning of `RMISS`, `NOPKT` and the other columns.

### 1.8 Clean up

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

---

## Part 2: Subfunction probes with `--func`

Attach to `__noinline` subfunctions and capture packets.
The test program includes both global and static subfunctions.

### 2.1 Create the test program

```
xdp_main
  └─ classify_packet  [global __noinline]
      └─ parse_headers  [static __noinline]
```

```bash
cat > /tmp/xdp_subfunc.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP 0x0800

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16        h_proto;
} __attribute__((packed));

struct iphdr {
    __u8   ihl_ver;
    __u8   tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8   ttl;
    __u8   protocol;
    __be16 check;
    __be32 saddr;
    __be32 daddr;
} __attribute__((packed));

/* static __noinline: verified in the caller's context */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;

    return ip->protocol;
}

/* global __noinline: verified independently by the verifier */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    volatile int proto = parse_headers(ctx);
    (void)proto;
    return 2; /* XDP_PASS */
}

SEC("xdp")
int xdp_main(struct xdp_md *ctx) {
    return classify_packet(ctx);
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_subfunc.c -o /tmp/xdp_subfunc.o
```

> The body of a `__noinline` subfunction must do something non-trivial, such as reading `ctx->data`.
> `clang -O2` constant-folds a trivial body such as `return 2;`, and the bpf2bpf call disappears with it.

### 2.2 Set up the environment

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

sudo ip link set dev vtest0 xdp obj /tmp/xdp_subfunc.o sec xdp
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 2.3 List the functions with `--list-funcs`

```bash
sudo ./bpf-ninja -i vtest0 --list-funcs
```

Expected output:

```
BTF functions in program (id=XXXX):
  parse_headers                            [static] present
  classify_packet                          [global] present
  xdp_main                                 [global] present
```

### 2.4 fentry on `classify_packet` (global)

For sections 2.4 through 2.6, wait for `capturing (...)...`, send ping from terminal 2 as in section 1.3, then stop with Ctrl-C.

```bash
sudo ./bpf-ninja -i vtest0 --func classify_packet -v | tcpdump -n -r -
```

Expected: ICMP packets are captured.

### 2.5 fentry on `parse_headers` (static)

```bash
sudo ./bpf-ninja -i vtest0 --func parse_headers -v | tcpdump -n -r -
```

Expected: Packets are captured as well.

### 2.6 fexit on a subfunction

```bash
sudo ./bpf-ninja -i vtest0 --func classify_packet --mode exit -v | tcpdump -n -r -
```

Expected: Packets are captured.

### 2.7 A function name that does not exist (error)

```bash
sudo ./bpf-ninja -i vtest0 --func no_such_func
```

Expected: An error message that lists the available functions.

### 2.8 Clean up

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

---

## Part 3: Subfunction probes with tail calls

Verify that fentry/fexit on subfunctions works when a dispatcher reaches the parent program through a tail call.

### 3.1 Create the test program

```
xdp_dispatcher
  └─ tail call ─→ xdp_leaf
                    └─ classify_packet  [global]
                        └─ parse_headers  [static]
```

```bash
cat > /tmp/xdp_tc_subfunc.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP 0x0800

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16        h_proto;
} __attribute__((packed));

struct iphdr {
    __u8   ihl_ver;
    __u8   tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8   ttl;
    __u8   protocol;
    __be16 check;
    __be32 saddr;
    __be32 daddr;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} prog_array SEC(".maps");

/* static __noinline */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;

    return ip->protocol;
}

/* global __noinline */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    volatile int proto = parse_headers(ctx);
    (void)proto;
    return 2;
}

SEC("xdp")
int xdp_leaf(struct xdp_md *ctx) {
    return classify_packet(ctx);
}

SEC("xdp")
int xdp_dispatcher(struct xdp_md *ctx) {
    bpf_tail_call(ctx, &prog_array, 0);
    return 2;
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_tc_subfunc.c -o /tmp/xdp_tc_subfunc.o
```

### 3.2 Set up the environment

Create a fresh directory for the pins.
Use the same terminal through cleanup in section 3.8 so that `PIN_DIR` stays set.

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

# Load with bpftool (dispatcher and leaf as separate programs)
PIN_DIR=$(sudo mktemp -d /sys/fs/bpf/tctest-XXXXXX)
sudo bpftool prog loadall /tmp/xdp_tc_subfunc.o "${PIN_DIR:?}"

# Get program IDs
DISP_ID=$(sudo bpftool prog show pinned "$PIN_DIR/xdp_dispatcher" | head -1 | awk '{print $1}' | tr -d ':')
LEAF_ID=$(sudo bpftool prog show pinned "$PIN_DIR/xdp_leaf" | head -1 | awk '{print $1}' | tr -d ':')
echo "DISP_ID=$DISP_ID LEAF_ID=$LEAF_ID"

# Attach dispatcher to interface
sudo bpftool net attach xdp id "$DISP_ID" dev vtest0

# Pin prog_array and set up the tail call
MAP_ID=$(sudo bpftool prog show id "$DISP_ID" | grep -oP 'map_ids \K\d+')
sudo bpftool map pin id "$MAP_ID" "$PIN_DIR/prog_array"
sudo bpftool map update pinned "$PIN_DIR/prog_array" key 0 0 0 0 value id "$LEAF_ID"
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 3.3 Check the tail call tree with `--list-progs`

```bash
sudo ./bpf-ninja -i vtest0 --list-progs
```

Expected output:

```
id=XXXX   xdp_dispatcher
id=YYYY   xdp_leaf (tailcall[0])
```

Add `--list-maps` to show the same programs as a tree of their functions, along with the functions each one calls and the maps it uses.
Each map line gives the map name and type, operations such as `lookup`, `update`, `delete`, or `tail_call`, and the source line.
The dispatcher's program array appears as `tail_call` with `→` and the leaf's program ID.

```bash
sudo ./bpf-ninja -i vtest0 --list-progs --list-maps
```

### 3.4 List the leaf's subfunctions

Run sections 3.4 through 3.7 in the same shell where you set `$LEAF_ID` in section 3.2, or replace `$LEAF_ID` with the printed ID.

```bash
sudo ./bpf-ninja -p $LEAF_ID --list-funcs
```

Expected output, with the function order depending on the compiler:

```
BTF functions in program (id=YYYY):
  classify_packet                          [global] present
  parse_headers                            [static] present
  xdp_leaf                                 [global] present
  xdp_dispatcher                           [global] absent_from_loaded_func_info
```

`xdp_dispatcher` appears as `absent_from_loaded_func_info` because both programs share the object's BTF.

### 3.5 fentry on a subfunction (does it fire through a tail call)

For sections 3.5 and 3.6, wait for `capturing (...)...`, send ping from terminal 2 as in section 1.3, then stop with Ctrl-C.

```bash
sudo ./bpf-ninja -p $LEAF_ID --func classify_packet -v | tcpdump -n -r -
```

Expected: ICMP packets are captured.
The bpf2bpf call inside the tail-called program goes through its trampoline normally.

### 3.6 fexit on a subfunction

```bash
sudo ./bpf-ninja -p $LEAF_ID --func classify_packet --mode exit -v | tcpdump -n -r -
```

Expected: Packets are captured.

### 3.7 Attach directly to the entry of the tail call target (does not fire)

```bash
sudo ./bpf-ninja -p $LEAF_ID -v | tcpdump -n -r -
```

Expected: `0 packets captured`.
As in section 1.5, send ping after the capture starts, then stop with Ctrl-C and check the shutdown summary.
Tail calls use `jmp` to bypass the entry function's trampoline, so fentry on the entry function does not fire.
However, internal bpf2bpf calls are regular function calls, and their trampolines work correctly.

### 3.8 Clean up

```bash
sudo bpftool net detach xdp dev vtest0
sudo rm -- "${PIN_DIR:?}/prog_array" "$PIN_DIR/xdp_dispatcher" "$PIN_DIR/xdp_leaf"
sudo rmdir -- "$PIN_DIR"
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

---

## Part 4: Argument filters with `--arg-filter`

Filter on the values of function arguments specified with `--func`.
This part tests integer parameters, excluding the first `xdp_md` context pointer. For pointer arguments and struct members, see [Filter on arguments and members](arg-member-filter.md).
Entry functions with filterable integer parameters also support these options without `--func`; this fixture's entry has only `ctx`.

### 4.1 Create the test program

```
xdp_entry
  └─ process_packet(ctx, tunnel_id)  [global __noinline, with u32 arg]
```

```bash
cat > /tmp/xdp_argfilter.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

__attribute__((noinline))
int process_packet(struct xdp_md *ctx, __u32 tunnel_id) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 1 > data_end)
        return 1;
    volatile __u32 id = tunnel_id; /* prevent clang from optimizing away the arg */
    return (id > 0) ? 2 : 1;
}

SEC("xdp")
int xdp_entry(struct xdp_md *ctx) {
    return process_packet(ctx, 42);
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_argfilter.c -o /tmp/xdp_argfilter.o
```

### 4.2 Set up the environment

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

sudo ip link set dev vtest0 xdp obj /tmp/xdp_argfilter.o sec xdp
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 4.3 List the filterable parameters with `--list-params`

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --list-params
```

Expected output:

```
Filterable parameters for process_packet (id=XXXX):
  tunnel_id            [4 bytes, unsigned, arg index 1]
```

### 4.4 `--list-params` without `--func` (error)

```bash
sudo ./bpf-ninja -i vtest0 --list-params
```

Expected: An error containing `--list-params requires --func or an entry function with filterable parameters`, since this XDP entry has no filterable parameters.

### 4.5 Exact match filter (match)

For sections 4.5 through 4.10, run each command separately, wait for `capturing (...)...`, send ping from terminal 2 as in section 1.3, then stop with Ctrl-C and inspect the shutdown summary.

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=42" -v | tcpdump -n -r -
```

Expected: Packets are captured because tunnel_id=42.

### 4.6 Exact match filter (no match)

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=99" -v | tcpdump -n -r -
```

Expected: `0 packets captured`.
As in section 1.5, stop with Ctrl-C after sending ping and check the shutdown summary.

### 4.7 Range filter

```bash
# Hit (42 is within 40..50)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=40..50" -v | tcpdump -n -r -

# Miss (42 is outside 100..200)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=100..200" -v | tcpdump -n -r -
```

### 4.8 Comparison filters

```bash
# >= (42 >= 40 → hit)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id>=40" -v | tcpdump -n -r -

# <= (42 <= 50 → hit)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id<=50" -v | tcpdump -n -r -

# >= (42 >= 100 → miss)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id>=100" -v | tcpdump -n -r -
```

### 4.9 Hexadecimal values

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=0x2a" -v | tcpdump -n -r -
```

Expected: Packets are captured because 0x2a = 42.

### 4.10 Together with a packet filter

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=42" "eth/ipv4/icmp" -v | tcpdump -n -r -
```

Expected: Only packets that match both the argument filter and the packet filter are captured.

### 4.11 A parameter name that does not exist (error)

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "no_such=42"
```

Expected: An error message that lists the available parameter names.

### 4.12 `--arg-filter` without `--func` (error)

```bash
sudo ./bpf-ninja -i vtest0 --arg-filter "tunnel_id=42"
```

Expected: An error containing `--arg-filter requires --func or an entry function with filterable parameters`, because this XDP entry has no filterable parameters.

### 4.13 Clean up

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

## Related guides

If a function is not found or you get a `Subprog` error, see [Subprog errors](troubleshooting.md#investigate-fentryfexit-subprog-errors) and [missing functions](attach-troubleshooting.md).
To add hooks at load time with the experimental `inject-run`, see [Add hooks at load time with inject-run](inject-run.md).
Return to the [documentation home](README.md).
