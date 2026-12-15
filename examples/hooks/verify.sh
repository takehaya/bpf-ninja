#!/bin/bash
# Verify hook capture examples end-to-end as root.
# Usage: ./examples/hooks/verify.sh [<hook>...]
set -euo pipefail

HOOKS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$HOOKS_DIR/../.." && pwd)"
BINARY="${BINARY:-$PROJECT_DIR/bpf-ninja}"
ASSERT_PCAP="$PROJECT_DIR/scripts/test/assert_pcap.py"

source "$PROJECT_DIR/scripts/test/capture_helpers.sh"

ALL_HOOKS=(lwt)
SELECTED=()
if [[ $# -eq 0 ]]; then
    SELECTED=("${ALL_HOOKS[@]}")
else
    SELECTED=("$@")
fi

if [[ ! -x "$BINARY" ]]; then
    echo "bpf-ninja binary not found or not executable: $BINARY" >&2
    echo "Run 'make build' from the repository root first." >&2
    exit 1
fi

if ! command -v bpftool >/dev/null 2>&1; then
    echo "bpftool is required" >&2
    exit 1
fi

CLEANUP_CMDS=()
cleanup() {
    local i
    for ((i=${#CLEANUP_CMDS[@]}-1; i>=0; i--)); do
        eval "${CLEANUP_CMDS[$i]}" 2>/dev/null || true
    done
}
trap cleanup EXIT
trap 'exit 1' INT TERM

prog_id_by_name() {
    bpftool prog show name "$1" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':'
}

verify_lwt() {
    local obj="$HOOKS_DIR/build/lwt_prog.o"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local ns_a="bpfninja-lwta-${suffix}"
    local ns_b="bpfninja-lwtb-${suffix}"
    local veth_a="lwta${suffix}"
    local veth_b="lwtb${suffix}"
    local pcap_entry pcap_exit pcap_drop err_entry err_exit err_drop

    pcap_entry=$(mktemp --suffix=.pcapng)
    pcap_exit=$(mktemp --suffix=.pcapng)
    pcap_drop=$(mktemp --suffix=.pcapng)
    err_entry=$(mktemp)
    err_exit=$(mktemp)
    err_drop=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$pcap_entry' '$pcap_entry'.cpu* '$pcap_exit' '$pcap_exit'.cpu* '$pcap_drop' '$pcap_drop'.cpu* '$err_entry' '$err_exit' '$err_drop'"
        "ip netns del '$ns_a'"
        "ip netns del '$ns_b'"
    )

    ip netns add "$ns_a"
    ip netns add "$ns_b"
    ip link add "$veth_a" type veth peer name "$veth_b"
    ip link set "$veth_a" netns "$ns_a"
    ip link set "$veth_b" netns "$ns_b"

    ip netns exec "$ns_a" ip link set lo up
    ip netns exec "$ns_b" ip link set lo up
    ip netns exec "$ns_a" ip link set "$veth_a" up
    ip netns exec "$ns_b" ip link set "$veth_b" up
    ip netns exec "$ns_a" ip addr add 198.19.10.1/24 dev "$veth_a"
    ip netns exec "$ns_b" ip addr add 198.19.10.2/24 dev "$veth_b"
    ip netns exec "$ns_b" ip addr add 198.19.20.2/32 dev lo
    ip netns exec "$ns_b" ip addr add 198.19.20.3/32 dev lo

    # Attach lwt_xmit on egress in ns_a and lwt_in (ok + drop) on local delivery in ns_b.
    ip netns exec "$ns_a" ip route add 198.19.20.2/32 via 198.19.10.2 dev "$veth_a" \
        encap bpf xmit obj "$obj" sec lwt_xmit
    ip netns exec "$ns_a" ip route add 198.19.20.3/32 via 198.19.10.2 dev "$veth_a"
    ip netns exec "$ns_b" ip route replace local 198.19.20.2/32 dev lo \
        encap bpf in obj "$obj" sec lwt_in
    ip netns exec "$ns_b" ip route replace local 198.19.20.3/32 dev lo \
        encap bpf in obj "$obj" sec lwt_in/drop

    local in_id drop_id xmit_id
    in_id=$(prog_id_by_name lwt_in_ok)
    drop_id=$(prog_id_by_name lwt_in_drop)
    xmit_id=$(prog_id_by_name lwt_xmit_ok)
    if [[ -z "$in_id" || -z "$drop_id" || -z "$xmit_id" ]]; then
        echo "failed to resolve attached LWT program IDs (in=$in_id drop=$drop_id xmit=$xmit_id)" >&2
        return 1
    fi

    send_lwt_icmp() {
        ip netns exec "$ns_a" ping -c "$1" -i 0.1 -W 1 198.19.20.2 >/dev/null 2>&1
    }

    send_lwt_drop_icmp() {
        ip netns exec "$ns_a" ping -c "$1" -i 0.1 -W 1 198.19.20.3 >/dev/null 2>&1 || true
    }

    # Entry capture on lwt_in (L3 raw IPv4/ICMP).
    capture_run "$err_entry" count send_lwt_icmp 5 -p "$in_id" -c 3 -w "$pcap_entry" "ipv4/icmp"
    python3 "$ASSERT_PCAP" "$pcap_entry" \
        --count "$(capture_count "$err_entry")" --min-count 3 --linktype 101

    # Exit capture on lwt_xmit with verdict filter (lwt:BPF_OK).
    capture_run "$err_exit" count send_lwt_icmp 5 --mode exit -p "$xmit_id" -c 3 -w "$pcap_exit" \
        "ipv4/icmp where action == BPF_OK"
    python3 "$ASSERT_PCAP" "$pcap_exit" \
        --count "$(capture_count "$err_exit")" --min-count 3 --linktype 101 --interface lwt:BPF_OK

    # Exit capture on lwt_in_drop with verdict filter (lwt:BPF_DROP).
    capture_run "$err_drop" count send_lwt_drop_icmp 5 --mode exit -p "$drop_id" -c 3 -w "$pcap_drop" \
        "ipv4/icmp where action == BPF_DROP"
    python3 "$ASSERT_PCAP" "$pcap_drop" \
        --count "$(capture_count "$err_drop")" --min-count 3 --linktype 101 --interface lwt:BPF_DROP

    echo "lwt: PASS (lwt_in=$in_id lwt_in_drop=$drop_id lwt_xmit=$xmit_id)"
}

for hook in "${SELECTED[@]}"; do
    case "$hook" in
        lwt) verify_lwt ;;
        *)
            echo "unknown hook: $hook (supported: ${ALL_HOOKS[*]})" >&2
            exit 2
            ;;
    esac
done
