#!/bin/bash
# Small, isolated end-to-end test for documented --stat and inject-run counting commands.
# Run only in a disposable Linux VM.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
export BN_DOCS_BINARY="$ROOT/bpf-ninja"
[[ $(id -u) == 0 ]] || { echo 'root required' >&2; exit 1; }
[[ -x $BN_DOCS_BINARY && -r /sys/kernel/btf/vmlinux ]] || { echo 'build binary and provide kernel BTF' >&2; exit 1; }
[[ $(stat -f -c %T /sys/fs/bpf) == bpf_fs ]] || { echo 'mount bpffs before running this example' >&2; exit 1; }
for tool in clang ip ping tcpdump timeout nsenter taskset python3; do
    command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
done

OUT=$(mktemp -d /tmp/bpf-ninja-stat-docs.XXXXXX)
export BN_DOCS_NS="bn-stat-a-$$"
PEER="bn-stat-b-$$"
owned_a=0 owned_b=0
INJECT_PID=""
cleanup() {
    local ns pid
    exec 9>&- 2>/dev/null || true
    if [[ -n $INJECT_PID ]] && kill -0 "$INJECT_PID" 2>/dev/null; then
        kill -TERM "$INJECT_PID" 2>/dev/null || true
    fi
    for ns in "$BN_DOCS_NS" "$PEER"; do
        if [[ $ns == "$BN_DOCS_NS" && $owned_a == 0 ]] || [[ $ns == "$PEER" && $owned_b == 0 ]]; then
            continue
        fi
        for pid in $(ip netns pids "$ns"); do kill -TERM "$pid" 2>/dev/null || true; done
        for _ in {1..40}; do
            [[ -z $(ip netns pids "$ns") ]] && break
            sleep 0.05
        done
        for pid in $(ip netns pids "$ns"); do kill -KILL "$pid" 2>/dev/null || true; done
        ip netns del "$ns"
    done
    echo "Evidence retained in $OUT"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

arch_inc=()
if [[ -d "/usr/include/$(uname -m)-linux-gnu" ]]; then
    arch_inc=(-I "/usr/include/$(uname -m)-linux-gnu")
fi
clang -O2 -g -target bpf "${arch_inc[@]}" -c "$ROOT/scripts/test/stat_demo.c" -o "$OUT/stat_demo.o"

ip netns add "$BN_DOCS_NS"; owned_a=1
ip netns add "$PEER"; owned_b=1
ip -n "$BN_DOCS_NS" link add doc0 type veth peer name doc1
ip -n "$BN_DOCS_NS" link set doc1 netns "$PEER"
ip -n "$BN_DOCS_NS" addr add 192.0.2.1/30 dev doc0
ip -n "$PEER" addr add 192.0.2.2/30 dev doc1
ip -n "$BN_DOCS_NS" link set lo up
ip -n "$PEER" link set lo up
ip -n "$BN_DOCS_NS" link set doc0 up
ip -n "$PEER" link set doc1 up
ip -n "$BN_DOCS_NS" link set dev doc0 xdp obj "$OUT/stat_demo.o" sec xdp

cat > "$OUT/bn" <<'WRAPPER'
#!/bin/bash
exec nsenter --net="/var/run/netns/$BN_DOCS_NS" -- "$BN_DOCS_BINARY" "$@"
WRAPPER
chmod +x "$OUT/bn"
BINARY="$OUT/bn"
# shellcheck source=scripts/test/capture_helpers.sh
source "$ROOT/scripts/test/capture_helpers.sh"

# Pin senders to one CPU so UDP datagrams and the trailing round-trip ping
# drain through the same veth queue before the sender returns.
send_ping() {
    taskset -c 0 ip netns exec "$PEER" ping -q -c "$1" -i 0.05 -W 2 192.0.2.1 >/dev/null
}
send_udp() {
    local port=$1 count=$2
    # shellcheck disable=SC2016
    taskset -c 0 ip netns exec "$PEER" bash -c '
        for ((i=0; i<$2; i++)); do
            printf "hello" > "/dev/udp/192.0.2.1/$1"
        done
    ' udp-sender "$port" "$count"
}

traffic_ping5() { send_ping 5; }
traffic_mix_ipv4() {
    send_udp 53 3 || return 1
    send_udp 5000 2 || return 1
    send_ping 5
}
traffic_udp_only() {
    send_udp 53 3 || return 1
    send_udp 5000 2 || return 1
    send_ping 1
}
traffic_udp_for_capture() {
    traffic_udp_only
}

# Warm up ARP resolution before attaching counters.
send_ping 1

# stat_run <prefix> <json|text|capture|capture_json> <sender-fn> <bpf-ninja-args...>
# With --stat alone there is no "capturing (...)" line; at --interval 1 (default),
# the first flushed JSON reading or text table header on stdout confirms that the
# observer is attached and signal handling is active in the wait loop.
stat_run() {
    local prefix=$1 ready_kind=$2 sender=$3
    shift 3
    local out="$prefix.out" err="$prefix.err"
    local pid child attempt pidfile rc=0 ready=0 failed=0
    pidfile=$(mktemp "$OUT/pid.XXXXXX")
    # shellcheck disable=SC2016
    timeout --kill-after=2s "${STAT_TIMEOUT:-30}s" bash -c '
        printf "%s\n" "$BASHPID" > "$1"
        shift
        exec "$@"
    ' stat-child "$pidfile" "$BINARY" "$@" >"$out" 2>"$err" &
    pid=$!
    for ((attempt=0; attempt<${STAT_READY_POLLS:-300}; attempt++)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        case $ready_kind in
            json)
                grep -q '"type":"stat"' "$out" && { ready=1; break; }
                ;;
            text)
                grep -qE '^POINT +PROG +FUNC' "$out" && { ready=1; break; }
                ;;
            capture)
                grep -q '^capturing (.*)\.\.\.$' "$err" && { ready=1; break; }
                ;;
            capture_json)
                if grep -q '^capturing (.*)\.\.\.$' "$err" && grep -q '"type":"stat"' "$out"; then
                    ready=1
                    break
                fi
                ;;
            *)
                echo "unknown readiness mode: $ready_kind" >&2
                failed=1
                break
                ;;
        esac
        sleep 0.05
    done
    child=$(cat "$pidfile")
    [[ $child =~ ^[0-9]+$ ]] || child=$pid
    if [[ $ready -ne 1 ]]; then
        echo "stat process did not become ready ($prefix, $ready_kind)" >&2
        failed=1
    elif ! "$sender"; then
        echo "test traffic failed ($prefix)" >&2
        failed=1
    fi
    if [[ $failed -eq 1 ]]; then
        kill -TERM "$child" 2>/dev/null || true
    elif ! kill -INT "$child" 2>/dev/null; then
        echo "stat process exited before requested stop ($prefix)" >&2
        failed=1
    fi
    wait "$pid" 2>/dev/null || rc=$?
    rm -f "$pidfile"
    if [[ $rc -ne 0 ]]; then
        echo "stat process exited with status $rc ($prefix)" >&2
        failed=1
    fi
    if [[ $failed -ne 0 ]]; then
        echo "--- $out ---" >&2
        cat "$out" >&2 || true
        echo "--- $err ---" >&2
        cat "$err" >&2 || true
        return 1
    fi
}

check_json() {
    python3 - "$@" <<'PY'
import json
import sys

case_name = sys.argv[1]
path = sys.argv[2]
args = sys.argv[3:]

with open(path, encoding="utf-8") as fh:
    raw_lines = [line.strip() for line in fh if line.strip()]

if not raw_lines:
    raise SystemExit(f"{case_name}: empty JSON output in {path}")

objs = [json.loads(line) for line in raw_lines]
statuses = [i for i, o in enumerate(objs) if o.get("type") == "status"]
if statuses != [len(objs) - 1]:
    raise SystemExit(f"{case_name}: expected exactly one final status line, got indices {statuses}")

st = objs[-1]
if st.get("status") != "complete":
    raise SystemExit(f"{case_name}: expected status=complete, got {st!r}")
if st.get("recursion_misses") != 0:
    raise SystemExit(f"{case_name}: expected recursion_misses=0, got {st!r}")
if st.get("follow_gaps", 0) != 0 or st.get("follow_over_limit", 0) != 0:
    raise SystemExit(f"{case_name}: unexpected follow gaps in {st!r}")

# Group each point's most recent reading: every reading of a point starts with
# its total row (no key and not other), followed by any key rows and other.
by_point = {}
for o in objs[:-1]:
    if o.get("type") != "stat":
        continue
    pt = o["point"]
    if "key" not in o and not o.get("other", False):
        by_point[pt] = [o]
    else:
        by_point.setdefault(pt, []).append(o)

def require(cond, msg):
    if not cond:
        raise SystemExit(f"{case_name}: {msg}")

if case_name in ("case1", "case6_json"):
    rows = by_point.get(1, [])
    require(len(rows) == 1, f"expected 1 row, got {rows!r}")
    r = rows[0]
    exp_calls, exp_bytes = int(args[0]), int(args[1])
    require(r["func"] == "stat_demo" and r["state"] == "nofollow", f"bad row metadata: {r!r}")
    require(r["calls"]["total"] == exp_calls, f"calls {r['calls']['total']} != {exp_calls}")
    vals = r["values"]
    require(len(vals) == 1 and vals[0]["name"] == "bytes", f"bad values: {vals!r}")
    require(vals[0]["total"] == exp_bytes and vals[0]["missing"]["total"] == 0, f"bytes {vals[0]!r} != {exp_bytes}")

elif case_name == "case2":
    rows = by_point.get(1, [])
    require(len(rows) == 1, f"expected 1 row, got {rows!r}")
    r = rows[0]
    exp_calls = int(args[0])
    require(r["calls"]["total"] == exp_calls, f"calls {r['calls']['total']} != {exp_calls}")
    require(r["values"] == [], f"expected empty values, got {r['values']!r}")

elif case_name == "case3":
    rows = by_point.get(1, [])
    total = rows[0]
    keys = {r["key"]["name"]: r for r in rows[1:] if "key" in r}
    others = [r for r in rows[1:] if r.get("other")]
    require(total["calls"]["total"] == 10 and total["values"][0]["total"] == 725, f"bad total: {total!r}")
    require(set(keys) == {"XDP_PASS", "XDP_DROP"}, f"unexpected verdict keys: {set(keys)!r}")
    require(keys["XDP_PASS"]["calls"]["total"] == 8 and keys["XDP_PASS"]["values"][0]["total"] == 631, f"bad XDP_PASS: {keys['XDP_PASS']!r}")
    require(keys["XDP_DROP"]["calls"]["total"] == 2 and keys["XDP_DROP"]["values"][0]["total"] == 94, f"bad XDP_DROP: {keys['XDP_DROP']!r}")
    require(len(others) == 1 and others[0]["calls"]["total"] == 0 and others[0]["values"][0]["total"] == 0, f"bad other: {others!r}")

elif case_name == "case4":
    rows = by_point.get(1, [])
    total = rows[0]
    keys = {r["key"]["value"]: r["calls"]["total"] for r in rows[1:] if "key" in r}
    others = [r for r in rows[1:] if r.get("other")]
    require(total["calls"]["total"] == 5, f"total calls {total['calls']['total']} != 5")
    require(keys == {53: 3, 5000: 2}, f"dport counts {keys!r} != {{53: 3, 5000: 2}}")
    require(len(others) == 1 and others[0]["calls"]["total"] == 0, f"bad other: {others!r}")

elif case_name == "case5":
    rows = by_point.get(1, [])
    require(len(rows) == 1, f"expected 1 row, got {rows!r}")
    r = rows[0]
    require(r["calls"]["total"] == 5, f"calls {r['calls']['total']} != 5")
    hist = r["values"][0]
    require(hist["form"] == "hist" and hist["missing"]["total"] == 0, f"bad hist header: {hist!r}")
    non_zero = {i: b["total"] for i, b in enumerate(hist["buckets"]) if b.get("total", 0) != 0}
    # 98-byte ICMP Ethernet frames fall into bucket 7 (64..127).
    require(non_zero == {7: 5}, f"hist buckets {non_zero!r} != {{7: 5}}")

elif case_name == "worked_drop_ports":
    rows = by_point.get(1, [])
    total = rows[0]
    keys = {r["key"]["value"]: r["calls"]["total"] for r in rows[1:] if "key" in r}
    others = [r for r in rows[1:] if r.get("other")]
    require(total["calls"]["total"] == 2, f"total calls {total['calls']['total']} != 2")
    require(keys == {5000: 2}, f"dropped dport counts {keys!r} != {{5000: 2}}")
    require(len(others) == 1 and others[0]["calls"]["total"] == 0, f"bad other: {others!r}")

elif case_name == "inject_all":
    exp_hit, exp_miss = int(args[0]), int(args[1])
    by_func = {rows[0]["func"]: rows[0] for rows in by_point.values() if rows}
    require(set(by_func) == {"ninja_ports", "ninja_ports_miss"}, f"unexpected funcs: {set(by_func)!r}")
    require(by_func["ninja_ports"]["state"] == "follow", f"bad hit state: {by_func['ninja_ports']!r}")
    require(by_func["ninja_ports"]["calls"]["total"] == exp_hit, f"hit calls {by_func['ninja_ports']['calls']['total']} != {exp_hit}")
    require(by_func["ninja_ports"]["values"][0]["total"] == exp_hit * 47, f"hit bytes != {exp_hit * 47}")
    require(by_func["ninja_ports_miss"]["state"] == "follow", f"bad miss state: {by_func['ninja_ports_miss']!r}")
    require(by_func["ninja_ports_miss"]["calls"]["total"] == exp_miss, f"miss calls {by_func['ninja_ports_miss']['calls']['total']} != {exp_miss}")

elif case_name == "inject_del":
    exp_miss = int(args[0])
    rows = [rows[0] for rows in by_point.values() if rows]
    require(len(rows) == 1 and rows[0]["func"] == "ninja_ports_miss", f"unexpected del rows: {rows!r}")
    require(rows[0]["calls"]["total"] == exp_miss, f"del calls {rows[0]['calls']['total']} != {exp_miss}")
    require(rows[0]["values"][0]["total"] == exp_miss * 47, f"del bytes != {exp_miss * 47}")

elif case_name == "inject_list":
    want = dict(item.split("=", 1) for item in args)
    tables = {o["func"]: o for o in objs[:-1] if o.get("type") in ("table", "hook")}
    for fn, spec in want.items():
        state, calls = spec.split(":", 1)
        require(fn in tables, f"missing {fn} in {tables!r}")
        require(tables[fn]["state"] == state, f"{fn} state {tables[fn]['state']!r} != {state!r}")
        if calls == "-":
            require("calls" not in tables[fn], f"{fn} expected no calls, got {tables[fn]!r}")
        else:
            require(tables[fn].get("calls") == int(calls), f"{fn} calls {tables[fn].get('calls')!r} != {int(calls)}")
else:
    raise SystemExit(f"unknown case {case_name}")
PY
}

# (1) Calls and bytes (5 ICMP echo requests = 5 calls, 490 bytes).
stat_run "$OUT/case1" json traffic_ping5 -i doc0 --stat '(calls, bytes)' --json 'eth/ipv4/icmp[type==ECHO_REQUEST]'
check_json case1 "$OUT/case1.out" 5 490

# (2) Non-matching filter gives calls=0 and status=complete.
stat_run "$OUT/case2" json traffic_ping5 -i doc0 --stat calls --json 'eth/ipv4/tcp[dport==80]'
check_json case2 "$OUT/case2.out" 0

# (3) Group by verdict at exit (8 XDP_PASS = 631 bytes, 2 XDP_DROP = 94 bytes).
stat_run "$OUT/case3" json traffic_mix_ipv4 -i doc0 --mode exit --stat '(calls, bytes) by action' --json 'eth/ipv4'
check_json case3 "$OUT/case3.out"

# (4) Group by UDP destination port (3 to 53, 2 to 5000).
stat_run "$OUT/case4" json traffic_udp_only -i doc0 --stat 'calls by udp.dport' --json 'eth/ipv4/udp'
check_json case4 "$OUT/case4.out"

# (5) Packet-length histogram (5 frames of 98 bytes in range 64..127).
stat_run "$OUT/case5" json traffic_ping5 -i doc0 --stat 'hist(pkt_len())' --json 'eth/ipv4/icmp[type==ECHO_REQUEST]'
check_json case5 "$OUT/case5.out"

# (6) Count while saving packets (-w): check both that the text table is printed
# once (with --interval 0) and that --json calls equal the packets in the file.
stat_run "$OUT/case6_text" capture traffic_ping5 -i doc0 --stat '(calls, bytes)' --interval 0 -w "$OUT/hits.pcapng" 'eth/ipv4/icmp[type==ECHO_REQUEST]'
[[ $(grep -cE '^POINT +PROG +FUNC' "$OUT/case6_text.out") -eq 1 ]] || {
    echo "expected text table header exactly once in $OUT/case6_text.out" >&2
    cat "$OUT/case6_text.out" >&2
    exit 1
}
grep -q '^stat status=complete recursion_misses=0$' "$OUT/case6_text.err"
[[ $(capture_count "$OUT/case6_text.err") -eq 5 ]]
grep -q '^capture status=complete ' "$OUT/case6_text.err"
tcpdump -n -r "$OUT/hits.pcapng" 'icmp and icmp[0] == 8' > "$OUT/hits.txt"
pcap_packets=$(wc -l < "$OUT/hits.txt")
table_calls=$(awk 'NR == 2 { print $5 }' "$OUT/case6_text.out")
table_bytes=$(awk 'NR == 2 { print $7 }' "$OUT/case6_text.out")
[[ $table_calls -eq 5 && $table_bytes -eq 490 && $pcap_packets -eq $table_calls ]] || {
    echo "case6 text mismatch: calls=$table_calls bytes=$table_bytes pcap=$pcap_packets" >&2
    exit 1
}

stat_run "$OUT/case6_json" capture_json traffic_ping5 -i doc0 --stat '(calls, bytes)' --json -w "$OUT/hits_json.pcapng" 'eth/ipv4/icmp[type==ECHO_REQUEST]'
check_json case6_json "$OUT/case6_json.out" 5 490
[[ $(capture_count "$OUT/case6_json.err") -eq 5 ]]
grep -q '^capture status=complete ' "$OUT/case6_json.err"
tcpdump -n -r "$OUT/hits_json.pcapng" 'icmp and icmp[0] == 8' > "$OUT/hits_json.txt"
[[ $(wc -l < "$OUT/hits_json.txt") -eq 5 ]]

# Worked example: after by action shows XDP_DROP (case 3), find which UDP port
# is dropped at exit, then capture only those dropped packets.
stat_run "$OUT/worked_drop_ports" json traffic_udp_only -i doc0 --mode exit --stat 'calls by udp.dport' --json 'eth/ipv4/udp where action == XDP_DROP'
check_json worked_drop_ports "$OUT/worked_drop_ports.out"
stat_run "$OUT/worked_drop_ports_text" text traffic_udp_only -i doc0 --mode exit --stat 'calls by udp.dport' 'eth/ipv4/udp where action == XDP_DROP'
grep -q '^stat status=complete recursion_misses=0$' "$OUT/worked_drop_ports_text.err"

capture_run "$OUT/worked_capture.err" count traffic_udp_for_capture 2 -i doc0 --mode exit -c 2 -w "$OUT/drop5000.pcapng" 'eth/ipv4/udp[dport==5000] where action == XDP_DROP'
[[ $(capture_count "$OUT/worked_capture.err") -eq 2 ]]
grep -q '^capture status=complete ' "$OUT/worked_capture.err"
tcpdump -n -r "$OUT/drop5000.pcapng" > "$OUT/drop5000_all.txt" 2>"$OUT/drop5000_tcpdump.err"
tcpdump -n -r "$OUT/drop5000.pcapng" 'udp and dst port 5000' > "$OUT/drop5000.txt"
[[ $(wc -l < "$OUT/drop5000_all.txt") -eq 2 && $(wc -l < "$OUT/drop5000.txt") -eq 2 ]] || {
    echo "worked capture expected 2 UDP packets to port 5000" >&2
    cat "$OUT/drop5000_all.txt" >&2
    exit 1
}
echo "--- worked example: calls by udp.dport where action == XDP_DROP ---"
cat "$OUT/worked_drop_ports_text.out"
cat "$OUT/worked_drop_ports_text.err"
echo "--- worked example: capture udp[dport==5000] where action == XDP_DROP ---"
cat "$OUT/worked_capture.err"
cat "$OUT/drop5000_tcpdump.err"
cat "$OUT/drop5000_all.txt"

# (7) inject-run with a rule stat entry and ip -batch - as the loader (x86_64 only).
if [[ $(uname -m) != x86_64 ]]; then
    echo "SKIP: inject-run stat case skipped on $(uname -m) (requires x86_64)"
else
    ip -n "$BN_DOCS_NS" link set dev doc0 xdp off
    cat > "$OUT/rules.json" <<'RULES'
[{"program": "stat_demo", "auto": true, "maps": ["ports"], "ops": ["lookup:any"], "hook_prefix": "ninja",
  "stat": [{"func": "ninja_*", "count": "(calls, bytes)"}]}]
RULES
    mkfifo "$OUT/loader.fifo"
    "$BINARY" inject-run --config "$OUT/rules.json" --hooks-json "$OUT/hooks.json" -- ip -batch - <"$OUT/loader.fifo" >"$OUT/inject.out" 2>"$OUT/inject.err" &
    INJECT_PID=$!
    exec 9>"$OUT/loader.fifo"
    printf 'link set dev doc0 xdp obj %s sec xdp\n' "$OUT/stat_demo.o" >&9

    inject_ready=0
    for ((attempt=0; attempt<${STAT_READY_POLLS:-300}; attempt++)); do
        if ! kill -0 "$INJECT_PID" 2>/dev/null; then
            echo "inject-run exited prematurely" >&2
            cat "$OUT/inject.err" >&2 || true
            exit 1
        fi
        if ip -n "$BN_DOCS_NS" link show dev doc0 | grep -q 'xdp' && \
           "$BINARY" stat --json >"$OUT/inject_ready.json" 2>/dev/null && \
           python3 - "$OUT/inject_ready.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    objs = [json.loads(line) for line in fh if line.strip()]
tables = {o.get("func"): o for o in objs if o.get("type") == "table"}
ok = (
    set(tables) == {"ninja_ports", "ninja_ports_miss"}
    and all(t.get("state") == "counting" and t.get("loaded") == 1 for t in tables.values())
    and bool(objs)
    and objs[-1].get("type") == "status"
    and objs[-1].get("status") == "complete"
)
raise SystemExit(0 if ok else 1)
PY
        then
            inject_ready=1
            break
        fi
        sleep 0.05
    done
    [[ $inject_ready -eq 1 ]] || {
        echo "inject-run counters did not become ready" >&2
        cat "$OUT/inject.err" >&2 || true
        exit 1
    }

    traffic_udp_only
    "$BINARY" stat >"$OUT/inject_stat.txt" 2>"$OUT/inject_stat.err"
    grep -q '^stat status=complete ' "$OUT/inject_stat.err"
    "$BINARY" stat --json >"$OUT/inject_list1.json" 2>"$OUT/inject_list1.err"
    check_json inject_list "$OUT/inject_list1.json" "ninja_ports=counting:3" "ninja_ports_miss=counting:2"
    "$BINARY" stat --json '*' >"$OUT/inject_all1.json" 2>"$OUT/inject_all1.err"
    check_json inject_all "$OUT/inject_all1.json" 3 2

    "$BINARY" stat --json del 'ninja_ports_miss@stat_demo' >"$OUT/inject_del.json" 2>"$OUT/inject_del.err"
    check_json inject_del "$OUT/inject_del.json" 2
    "$BINARY" stat --json >"$OUT/inject_list2.json" 2>"$OUT/inject_list2.err"
    check_json inject_list "$OUT/inject_list2.json" "ninja_ports=counting:3" "ninja_ports_miss=deleted:-"

    "$BINARY" stat add --func 'ninja_ports_miss@stat_demo' --stat calls >"$OUT/inject_add.txt" 2>"$OUT/inject_add.err"
    send_udp 5000 4
    send_ping 1
    "$BINARY" stat --json >"$OUT/inject_list3.json" 2>"$OUT/inject_list3.err"
    check_json inject_list "$OUT/inject_list3.json" "ninja_ports=counting:3" "ninja_ports_miss=counting:4"
    "$BINARY" stat --json '*' >"$OUT/inject_all2.json" 2>"$OUT/inject_all2.err"
    check_json inject_all "$OUT/inject_all2.json" 3 4

    exec 9>&-
    wait "$INJECT_PID"
    INJECT_PID=""
fi

echo 'Documentation stat examples passed'
