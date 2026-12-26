#!/usr/bin/env python3
"""Check one case of the follow scenario: the capture's pcap and stderr, or
the counts of a --stat run, against what the loader sent on each generation."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assert_pcap  # noqa: E402


PACKET_SIZE = 64  # of every packet the loader sends


def read_counts(path):
    """The last row of each program, by program ID, and the status of a
    --stat --json run."""
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    rows = {line["prog_id"]: line for line in lines if line["type"] == "stat"}
    status = [line for line in lines if line["type"] == "status"]
    if status != lines[-1:]:
        raise ValueError(f"{path.name}: want one status, as the last line")
    return rows, status[0]


def counts(row):
    """The calls, bytes and state of a row."""
    values = {value["name"]: value["total"] for value in row.get("values", [])}
    return row.get("calls", {}).get("total"), values.get("bytes"), row["state"]


def follow_fields(status):
    return tuple(status[f"follow_{name}"] for name in ("attached", "held", "gaps"))


def check_stat(case, directory, done):
    """Check a stat-* case and return its failures."""
    total, first2, id2 = int(done["total"]), int(done["first_gen2_seq"]), int(done["id2"])
    failures = []

    def expect(got, want, what):
        if got != want:
            failures.append(f"{what}: got {got}, want {want}")

    # Generation 1 was observed from before the first packet to after the
    # last, so its row has exactly its packets, however many readings and
    # packets of generation 2 came later.
    all_gen1 = (first2, first2 * PACKET_SIZE, "follow")
    all_gen2 = (total - first2, (total - first2) * PACKET_SIZE, "follow")
    runs = [read_counts(path) for path in sorted(directory.glob("cap*.out"))]
    for rows, _ in runs:
        expect(len(rows), 2, "programs with a row")
        expect(counts(rows[min(rows)]), all_gen1, "calls, bytes and state of generation 1")
        expect(rows[min(rows)]["follow_gaps"]["total"], 0, "gaps of generation 1")
        if id2 not in rows or min(rows) == id2:
            return failures + [f"no row for generation 2 beside generation 1: {sorted(rows)}"]
    if case == "stat-contended":
        expect(done.get("links2"), "1", "tracing links on generation 2")
        runs.sort(key=lambda run: run[1]["status"])
        (winner, won), (loser, lost) = runs
        expect((won["status"], *follow_fields(won)), ("complete", 1, 1, 0), "status of one run")
        expect(counts(winner[id2]), all_gen2, "generation 2 in that run")
        expect((lost["status"], *follow_fields(lost)), ("incomplete", 0, 0, 1), "status of the other run")
        expect(counts(loser[id2]), (None, None, "skipped"), "generation 2 in the other run")
        expect(loser[id2].get("skip_reason", "").split(":")[0], "observed_by_other", "its reason")
        return failures
    rows, status = runs[0]
    gen2 = rows[id2]
    if case == "stat-held":
        expect(counts(gen2), all_gen2, "calls, bytes and state of generation 2")
        expect(gen2["follow_gaps"]["total"], 0, "gaps of generation 2")
        expect((status["status"], *follow_fields(status)), ("complete", 1, 1, 0), "status")
        return failures
    # Found by polling: the first packets of generation 2 may be missing, and
    # the row says so.
    calls, size, state = counts(gen2)
    if not 0 < calls <= total - first2 or size != calls * PACKET_SIZE or state != "follow":
        failures.append(f"generation 2 has {calls} calls and {size} bytes, {state}; it handled {total - first2} packets")
    expect(gen2["follow_gaps"]["total"], 1, "gaps of generation 2")
    if gen2["follow_gap_ms"]["total"] == 0:
        failures.append("the gap of generation 2 has no length")
    expect((status["status"], *follow_fields(status)), ("incomplete", 1, 0, 1), "status")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=["held", "polling", "unresolved", "contended",
                                         "stat-held", "stat-polling", "stat-contended"])
    parser.add_argument("dir", type=Path)
    args = parser.parse_args()
    done = dict(field.split("=") for field in (args.dir / "done").read_text().split())
    if args.case.startswith("stat-"):
        failures = check_stat(args.case, args.dir, done)
        for path in sorted(args.dir.glob("cap*.out")):
            print(f"{args.case}: {' '.join(f'{k}={v}' for k, v in done.items())} last lines of {path.name}:")
            print("\n".join(path.read_text().splitlines()[-3:]))
        for failure in failures:
            print(f"FAIL {args.case}: {failure}", file=sys.stderr)
        if failures:
            print("\n".join(path.read_text() for path in sorted(args.dir.glob("cap*.err"))), file=sys.stderr)
            return 1
        print(f"PASS {args.case}")
        return 0
    if args.case == "contended":
        errors = [(args.dir / f"cap-{label}.err").read_text() for label in ("a", "b")]
        statuses = [[line for line in stderr.splitlines() if line.startswith("capture status=")] for stderr in errors]
        complete = [status for status in statuses if len(status) == 1 and status[0].startswith("capture status=complete ")]
        incomplete = [status for status in statuses if len(status) == 1 and status[0].startswith("capture status=incomplete ")]
        combined = "\n".join(errors)
        gaps = re.findall(r"FOLLOW GAP: prog=(\d+) func=(\S+) reason=(\S+) unobserved_ms=(\d+)", combined)
        failures = []
        if done.get("links2") != "1":
            failures.append(f"generation 2 has {done.get('links2')} tracing links, want 1")
        if len(complete) != 1 or "follow_attached=1 follow_held=1 follow_gaps=0" not in complete[0][0]:
            failures.append(f"one complete winner, got {statuses}")
        if len(incomplete) != 1 or "follow_attached=0 follow_held=0 follow_gaps=1" not in incomplete[0][0]:
            failures.append(f"one incomplete loser, got {statuses}")
        id2 = done["id2"]
        if len(gaps) != 1 or gaps[0][0:3] != (id2, "ninja_policies", "observed_by_other"):
            failures.append(f"one observed_by_other gap for generation 2, got {gaps}")
        for failure in failures:
            print(f"FAIL contended: {failure}", file=sys.stderr)
        if failures:
            print(combined, file=sys.stderr)
            return 1
        print(f"PASS contended: id2={id2} links2=1")
        return 0
    total, first2, id2 = int(done["total"]), int(done["first_gen2_seq"]), int(done["id2"])
    stderr = (args.dir / "cap.err").read_text()
    packets = list(assert_pcap.packets(args.dir / "cap.pcap"))
    seqs = [struct.unpack_from(">H", p["data"], 18)[0] for p in packets]
    interfaces = {p["interface"] for p in packets}
    status = [line for line in stderr.splitlines() if line.startswith("capture status=")]
    gaps = re.findall(r"FOLLOW GAP: prog=(\d+) func=(\S+) reason=(\S+) unobserved_ms=(\d+)", stderr)
    missing = sorted(set(range(total)) - set(seqs))
    span = f"{missing[0]}..{missing[-1]}" if missing else "none"
    print(f"{args.case}: sent={total} first_gen2_seq={first2} id2={id2} captured={len(seqs)} "
          f"missing={len(missing)} ({span}) gaps={gaps}")
    print(status[-1] if status else "no status line")
    failures = []

    def expect(ok, message):
        if not ok:
            failures.append(message)

    expect(len(status) == 1, "exactly one status line")
    expect(len(seqs) == len(set(seqs)), "no packet is captured twice")
    expect(all(seq < total for seq in seqs), "only sent packets are captured")
    expect(len(interfaces) == 1, f"one pcapng interface, got {sorted(interfaces)}")
    # Generation 1 was observed from before the first packet.
    expect(all(seq >= first2 for seq in missing), "no generation 1 packet is missing")
    expect(status and status[0].startswith("capture status=incomplete "), "status is incomplete")
    field = dict(f.split("=", 1) for f in status[0].split()[1:]) if status else {}
    if args.case == "held":
        # inject-run kept the loader stopped until the capture had attached
        # to generation 2, so nothing is missing and nothing is reported.
        failures.clear()
        expect(len(status) == 1 and status[0].startswith("capture status=complete "), "status is complete")
        expect(not missing, "no packet is missing")
        expect(not gaps, "no gap is reported")
        expect(len(seqs) == len(set(seqs)) == total, "every packet is captured once")
        expect(len(interfaces) == 1, f"one pcapng interface, got {sorted(interfaces)}")
        expect(field.get("follow_attached") == "1" and field.get("follow_held") == "1" and field.get("follow_gaps") == "0",
               "follow_attached=1 follow_held=1 follow_gaps=0")
        inject = (args.dir / "inject.err").read_text()
        expect(f"(id={id2}): held the load" in inject and "for 1 of 1 following captures" in inject,
               "inject-run held generation 2's load for the capture")
    elif args.case == "polling":
        # The capture finds generation 2 by polling, so the attach is late:
        # generation 2 packets before it may be missing, and it must say so.
        expect(gaps == [(str(id2), "ninja_policies", "late", gaps[0][3])] if gaps else False,
               "one late gap for generation 2")
        expect(total - 1 in seqs, "the last packet, on generation 2, is captured")
        expect(field.get("follow_attached") == "1" and field.get("follow_gaps") == "1",
               "follow_attached=1 follow_gaps=1")
    else:
        # Generation 2 has no value->port, so it cannot be observed.
        expect(gaps == [(str(id2), "ninja_policies", "filter_unresolved", gaps[0][3])] if gaps else False,
               "one filter_unresolved gap for generation 2")
        expect(sorted(seqs) == list(range(first2)), "exactly the generation 1 packets are captured")
        expect(field.get("follow_attached") == "0" and field.get("follow_gaps") == "1",
               "follow_attached=0 follow_gaps=1")
    for failure in failures:
        print(f"FAIL {args.case}: {failure}", file=sys.stderr)
    if failures:
        print(stderr, file=sys.stderr)
        return 1
    print(f"PASS {args.case}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
