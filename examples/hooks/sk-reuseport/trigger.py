#!/usr/bin/env python3
"""Hold a 127.0.0.1 SO_REUSEPORT UDP socket pair with an attached BPF program.

Usage:
  trigger.py hold <pinned-prog-path> <port-file>
      Opens the pinned sk_reuseport BPF program via BPF_OBJ_GET, binds a pair
      of SO_REUSEPORT UDP sockets on 127.0.0.1:0, attaches the program via
      SO_ATTACH_REUSEPORT_EBPF, writes the chosen UDP port to <port-file>, and
      waits until SIGTERM/SIGINT.
  trigger.py send <port> <count>
      Sends <count> UDP datagrams to 127.0.0.1:<port>.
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
SO_ATTACH_REUSEPORT_EBPF = 52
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
    # struct bpf_attr { __aligned_u64 pathname; __u32 bpf_fd; __u32 file_flags; }
    attr = (ctypes.c_ubyte * 128)()
    struct.pack_into("<QII", attr, 0, ctypes.addressof(path_buf), 0, 0)
    fd = libc.syscall(nr, BPF_OBJ_GET, ctypes.byref(attr), ctypes.sizeof(attr))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"bpf(BPF_OBJ_GET, {pin_path}): {os.strerror(err)}")
    return fd


def cmd_hold(pin_path: str, port_file: str) -> None:
    prog_fd = bpf_obj_get(pin_path)
    socks = []
    try:
        for i in range(2):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            port = 0 if i == 0 else socks[0].getsockname()[1]
            s.bind(("127.0.0.1", port))
            socks.append(s)

        socks[0].setsockopt(
            socket.SOL_SOCKET,
            SO_ATTACH_REUSEPORT_EBPF,
            struct.pack("i", prog_fd),
        )
        bound_port = socks[0].getsockname()[1]

        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=os.path.dirname(os.path.abspath(port_file)),
                prefix=".sk-reuseport-",
                mode="w",
                encoding="utf-8",
                delete=False,
            ) as f:
                tmp_path = f.name
                f.write(f"{bound_port}\n")
            os.replace(tmp_path, port_file)
            tmp_path = None
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        stop = False

        def _handle(_signum, _frame):
            nonlocal stop
            stop = True

        signal.signal(signal.SIGTERM, _handle)
        signal.signal(signal.SIGINT, _handle)
        while not stop:
            time.sleep(0.1)
    finally:
        for s in socks:
            s.close()
        os.close(prog_fd)


def cmd_send(port: int, count: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for i in range(count):
            s.sendto(f"sk-reuseport-{i}".encode("ascii"), ("127.0.0.1", port))
            time.sleep(0.05)
    finally:
        s.close()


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
