#!/usr/bin/env bash
# Run as root inside a disposable VM. Uses only BPF_PROG_TEST_RUN.
set -euo pipefail
# The cases poll files that other processes are writing. In a VM the current
# directory is shared with the host over 9p, which can lose such writes, so the
# files stay in /tmp until the end.
work=$(mktemp -d /tmp/follow-results.XXXXXX)
pids=()
cleanup() {
  local rc=$?
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  cp -r "$work" "$PWD/" && rm -rf "$work"
  echo "Artifacts retained in $PWD/${work##*/} (exit=$rc)"
  return "$rc"
}
trap cleanup EXIT
echo "kernel=$(uname -r)"
rules='[{"program":"entry","auto":true,"ops":["lookup:any"],"hook":"ninja"}]'
# output_args NAME FILE sets output to the arguments that make a case count
# (stat-*) or write its packets to FILE.
output_args() {
  if [[ $1 == stat-* ]]; then
    output=(--stat '(calls, bytes)' --json)
  else
    output=(-w "$2")
  fi
}
# A capture says on stderr that it runs; a counting run prints its first
# counts on stdout.
running() {
  grep -q 'capturing (' "$1.err" || [[ -s "$1.out" ]]
}
# run_case NAME GEN2_OBJECT CAPTURE_PREFIX... -- CAPTURE_ARGS...
# Starts the loader under inject-run, captures or counts at generation 1's
# hook, lets the loader send its packets and replace the program, then stops
# the capture and checks the result.
run_case() {
  local name=$1 gen2=$2
  shift 2
  local prefix=()
  while [[ $1 != -- ]]; do prefix+=("$1"); shift; done
  shift
  local dir=$work/$name
  mkdir -p "$dir"
  printf '%s\n' "$rules" > "$dir/rules.json"
  ./bpf-ninja inject-run --fail-closed --config "$dir/rules.json" -- \
    ./loader "$dir" policies.o "$gen2" 400 100 > "$dir/id" 2> "$dir/inject.err" &
  local inject=$!
  pids+=("$inject")
  for ((i=0;i<100;i++)); do
    [[ -s "$dir/id" ]] && break
    kill -0 "$inject" 2>/dev/null || { cat "$dir/inject.err"; return 1; }
    sleep 0.1
  done
  local id
  id=$(cat "$dir/id")
  [[ "$id" =~ ^[0-9]+$ ]]
  local output
  output_args "$name" "$dir/cap.pcap"
  "${prefix[@]}" ./bpf-ninja -p "$id" --func ninja_policies -v "${output[@]}" "$@" > "$dir/cap.out" 2> "$dir/cap.err" &
  local cap=$!
  pids+=("$cap")
  for ((i=0;i<100;i++)); do
    running "$dir/cap" && break
    kill -0 "$cap" 2>/dev/null || { cat "$dir/cap.err"; return 1; }
    sleep 0.1
  done
  touch "$dir/go"
  for ((i=0;i<300;i++)); do
    [[ -s "$dir/done" ]] && break
    kill -0 "$inject" 2>/dev/null || { cat "$dir/inject.err"; return 1; }
    sleep 0.1
  done
  [[ -s "$dir/done" ]]
  # Give the capture a final polling pass after the swap, then stop it.
  sleep 3
  # The capture may run under a wrapper; signal the capture itself.
  pkill -INT -f "bpf-ninja -p $id --func ninja_policies" || true
  wait "$cap" || { cat "$dir/cap.err"; return 1; }
  kill "$inject" 2>/dev/null || true
  wait "$inject" 2>/dev/null || true
  python3 check.py "$name" "$dir"
}
# The capture reaches inject-run, which holds generation 2's load for it.
run_case held policies.o -- --arg-filter 'value->port!=0'
# The capture runs in its own network namespace, where it cannot reach
# inject-run and finds new programs only by polling program IDs.
run_case polling policies.o unshare -n -- --arg-filter 'value->port!=0'
run_case unresolved policies_noport.o -- --arg-filter 'value->port!=0'
# The same two ways to find generation 2, counting instead of capturing.
run_case stat-held policies.o -- --arg-filter 'value->port!=0'
run_case stat-polling policies.o unshare -n -- --arg-filter 'value->port!=0'

# Two captures may both observe the named generation 1, but only one may
# attach to generation 2. The other reports that another observer won.
run_contended() {
  local name=$1 dir=$work/$1
  mkdir -p "$dir"
  printf '%s\n' "$rules" > "$dir/rules.json"
  ./bpf-ninja inject-run --fail-closed --config "$dir/rules.json" -- \
    ./loader "$dir" policies.o policies.o 400 100 > "$dir/id" 2> "$dir/inject.err" &
  local inject=$!
  pids+=("$inject")
  for ((i=0;i<100;i++)); do
    [[ -s "$dir/id" ]] && break
    kill -0 "$inject" 2>/dev/null || { cat "$dir/inject.err"; return 1; }
    sleep 0.1
  done
  local id
  id=$(cat "$dir/id")
  [[ "$id" =~ ^[0-9]+$ ]]
  local captures=() output
  for label in a b; do
    output_args "$name" "$dir/cap-$label.pcap"
    ./bpf-ninja -p "$id" --func ninja_policies -v "${output[@]}" \
      > "$dir/cap-$label.out" 2> "$dir/cap-$label.err" &
    captures+=("$!")
    pids+=("$!")
  done
  for label in a b; do
    for ((i=0;i<100;i++)); do
      running "$dir/cap-$label" && \
        grep -q 'subscribed to 1 inject-run process' "$dir/cap-$label.err" && break
      sleep 0.1
    done
    running "$dir/cap-$label"
    grep -q 'subscribed to 1 inject-run process' "$dir/cap-$label.err"
  done
  touch "$dir/go"
  for ((i=0;i<300;i++)); do
    [[ -s "$dir/done" ]] && break
    kill -0 "$inject" 2>/dev/null || { cat "$dir/inject.err"; return 1; }
    sleep 0.1
  done
  [[ -s "$dir/done" ]]
  sleep 3
  kill -INT "${captures[@]}" 2>/dev/null || true
  for cap in "${captures[@]}"; do
    wait "$cap" || { cat "$dir"/cap-*.err; return 1; }
  done
  kill "$inject" 2>/dev/null || true
  wait "$inject" 2>/dev/null || true
  python3 check.py "$name" "$dir"
}

run_contended contended
run_contended stat-contended
echo "PASS cases=7"
