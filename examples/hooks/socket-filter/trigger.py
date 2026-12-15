#!/usr/bin/env python3
"""Attach a pinned SOCKET_FILTER program to a loopback AF_PACKET SOCK_RAW socket.

Usage:
  trigger.py hold <pinned-prog-path> <ready-file>
      Opens the pinned socket_filter BPF program via BPF_OBJ_GET, binds an
      AF_PACKET SOCK_RAW socket to lo (ETH_P_IP), attaches the program via
      SO_ATTACH_BPF, atomically writes "ready" to <ready-file>, and waits until
      SIGTERM/SIGINT.
  trigger.py send <port> <count>
      Sends <count> alternating small (60B wire) and large (128B wire) UDP
      datagrams to 127.0.0.1:<port>.
"""

import ctypes
import os
import platform
import signal
import socket
import struct
import sys
import tempfile
import time

BPF_OBJ_GET = 7
SO_ATTACH_BPF = 50
ETH_P_IP = 0x0800
SYS_BPF = {
    "x86_64": 321,
    "aarch64": 280,
    "arm64": 280,
}


def bpf_obj_get(pin_path: str) -> int:
    arch = platform.machine()
    nr = SYS_BPF.get(arch)
    if nr is None:
        raise RuntimeError(f"unsupported architecture for SYS_bpf: {arch}")
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    path_buf = ctypes.create_string_buffer(pin_path.encode("utf-8"))
    attr = (ctypes.c_ubyte * 128)()
    struct.pack_into("<QII", attr, 0, ctypes.addressof(path_buf), 0, 0)
    fd = libc.syscall(nr, BPF_OBJ_GET, ctypes.byref(attr), ctypes.sizeof(attr))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"bpf(BPF_OBJ_GET, {pin_path}): {os.strerror(err)}")
    return fd


def atomic_write(path: str, content: str) -> None:
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=os.path.dirname(os.path.abspath(path)),
            prefix=".socket-filter-",
            mode="w",
            encoding="utf-8",
            delete=False,
        ) as f:
            tmp_path = f.name
            f.write(content)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def cmd_hold(pin_path: str, ready_file: str) -> None:
    prog_fd = bpf_obj_get(pin_path)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    try:
        sock.bind(("lo", ETH_P_IP))
        sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_BPF, struct.pack("i", prog_fd))
        atomic_write(ready_file, "ready\n")

        stop = False

        def _handle(_signum, _frame):
            nonlocal stop
            stop = True

        signal.signal(signal.SIGTERM, _handle)
        signal.signal(signal.SIGINT, _handle)
        while not stop:
            time.sleep(0.1)
    finally:
        sock.close()
        os.close(prog_fd)


def cmd_send(port: int, count: int) -> None:
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sink.bind(("127.0.0.1", port))
        small = b"SF60" + b"a" * (60 - 42 - 4)
        large = b"SF128" + b"b" * (128 - 42 - 5)
        for i in range(count):
            payload = small if i % 2 == 0 else large
            sender.sendto(payload, ("127.0.0.1", port))
            time.sleep(0.05)
    finally:
        sender.close()
        sink.close()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = sys.argv[1]
    if cmd == "hold" and len(sys.argv) == 4:
        cmd_hold(sys.argv[2], sys.argv[3])
        return 0
    if cmd == "send" and len(sys.argv) == 4:
        cmd_send(int(sys.argv[2]), int(sys.argv[3]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
