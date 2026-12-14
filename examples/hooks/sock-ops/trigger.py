#!/usr/bin/env python3
"""Run 127.0.0.1 loopback TCP exchanges inside a target cgroup v2 directory.

Usage:
  trigger.py exchange <cgroup-path> <count>
      Moves this process into <cgroup-path>/cgroup.procs and performs <count>
      loopback TCP connect/send/recv/close cycles so both packet-carrying
      (PARSE_HDR_OPT_CB) and packetless (STATE_CB) SOCK_OPS callbacks fire.
"""

import os
import socket
import sys
import threading
import time


def run_one_exchange() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    err = []

    def _accept():
        try:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(64)
                if data:
                    conn.sendall(data)
        except OSError as exc:
            err.append(exc)

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    try:
        cli = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        with cli:
            cli.sendall(b"sock-ops-example")
            cli.recv(64)
    finally:
        t.join(timeout=2.0)
        srv.close()
    if err:
        raise err[0]


def cmd_exchange(cgroup_path: str, count: int) -> None:
    procs_file = os.path.join(cgroup_path, "cgroup.procs")
    with open(procs_file, "w", encoding="utf-8") as f:
        f.write(f"{os.getpid()}\n")
    for _ in range(count):
        run_one_exchange()
        time.sleep(0.05)


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "exchange":
        cmd_exchange(sys.argv[2], int(sys.argv[3]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
