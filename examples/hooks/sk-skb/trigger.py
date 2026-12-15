#!/usr/bin/env python3
"""Attach pinned SK_SKB parser + verdict programs to a SOCKMAP and send TCP payloads.

Usage:
  trigger.py send <pinned-parser-prog> <pinned-verdict-prog> <count>
      Creates a BPF_MAP_TYPE_SOCKMAP, attaches both pinned programs, inserts a
      127.0.0.1 loopback TCP server socket into the map, and sends <count>
      HTTP health-check payloads from the client to the server.
"""

import ctypes
import os
import platform
import socket
import struct
import sys
import time

BPF_MAP_CREATE = 0
BPF_MAP_UPDATE_ELEM = 2
BPF_OBJ_GET = 7
BPF_PROG_ATTACH = 8
BPF_PROG_DETACH = 9
BPF_MAP_TYPE_SOCKMAP = 15
BPF_SK_SKB_STREAM_PARSER = 4
BPF_SK_SKB_STREAM_VERDICT = 5

PAYLOAD = b"GET /health HTTP/1.1\r\n\r\n"

SYS_BPF = {
    "x86_64": 321,
    "aarch64": 280,
    "arm64": 280,
}


def _bpf(cmd: int, attr: ctypes.Array) -> int:
    arch = platform.machine()
    nr = SYS_BPF.get(arch)
    if nr is None:
        raise RuntimeError(f"unsupported architecture for SYS_bpf: {arch}")
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    rc = libc.syscall(nr, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"bpf(cmd={cmd}): {os.strerror(err)}")
    return rc


def bpf_obj_get(pin_path: str) -> int:
    path_buf = ctypes.create_string_buffer(pin_path.encode("utf-8"))
    attr = (ctypes.c_ubyte * 128)()
    struct.pack_into("<QII", attr, 0, ctypes.addressof(path_buf), 0, 0)
    return _bpf(BPF_OBJ_GET, attr)


def bpf_create_sockmap() -> int:
    attr = (ctypes.c_ubyte * 128)()
    struct.pack_into("<IIII", attr, 0, BPF_MAP_TYPE_SOCKMAP, 4, 4, 4)
    return _bpf(BPF_MAP_CREATE, attr)


def bpf_prog_attach(map_fd: int, prog_fd: int, attach_type: int) -> None:
    attr = (ctypes.c_ubyte * 128)()
    struct.pack_into("<IIII", attr, 0, map_fd, prog_fd, attach_type, 0)
    _bpf(BPF_PROG_ATTACH, attr)


def bpf_prog_detach(map_fd: int, prog_fd: int, attach_type: int) -> None:
    attr = (ctypes.c_ubyte * 128)()
    struct.pack_into("<IIII", attr, 0, map_fd, prog_fd, attach_type, 0)
    _bpf(BPF_PROG_DETACH, attr)


def bpf_sockmap_put(map_fd: int, key: int, sock_fd: int) -> None:
    key_buf = ctypes.c_uint32(key)
    val_buf = ctypes.c_uint32(sock_fd)
    attr = (ctypes.c_ubyte * 128)()
    struct.pack_into(
        "<I4xQQQ",
        attr,
        0,
        map_fd,
        ctypes.addressof(key_buf),
        ctypes.addressof(val_buf),
        0,
    )
    _bpf(BPF_MAP_UPDATE_ELEM, attr)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def cmd_send(parser_pin: str, verdict_pin: str, count: int) -> None:
    parser_fd = bpf_obj_get(parser_pin)
    verdict_fd = bpf_obj_get(verdict_pin)
    map_fd = bpf_create_sockmap()
    ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli = None
    srv = None
    try:
        bpf_prog_attach(map_fd, parser_fd, BPF_SK_SKB_STREAM_PARSER)
        bpf_prog_attach(map_fd, verdict_fd, BPF_SK_SKB_STREAM_VERDICT)

        ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ln.bind(("127.0.0.1", 0))
        ln.listen(4)
        port = ln.getsockname()[1]

        cli = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        srv, _ = ln.accept()
        srv.settimeout(2.0)
        bpf_sockmap_put(map_fd, 0, srv.fileno())

        for _ in range(count):
            cli.sendall(PAYLOAD)
            got = recv_exact(srv, len(PAYLOAD))
            if got != PAYLOAD:
                raise RuntimeError(f"server received {got!r}, want {PAYLOAD!r}")
            time.sleep(0.05)
    finally:
        if srv is not None:
            srv.close()
        if cli is not None:
            cli.close()
        ln.close()
        try:
            bpf_prog_detach(map_fd, verdict_fd, BPF_SK_SKB_STREAM_VERDICT)
        except OSError:
            pass
        try:
            bpf_prog_detach(map_fd, parser_fd, BPF_SK_SKB_STREAM_PARSER)
        except OSError:
            pass
        os.close(map_fd)
        os.close(verdict_fd)
        os.close(parser_fd)


def cmd_send_map(sockmap_pin: str, count: int) -> None:
    map_fd = bpf_obj_get(sockmap_pin)
    ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli = None
    srv = None
    try:
        ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ln.bind(("127.0.0.1", 0))
        ln.listen(4)
        port = ln.getsockname()[1]

        cli = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        srv, _ = ln.accept()
        srv.settimeout(2.0)
        bpf_sockmap_put(map_fd, 0, srv.fileno())

        for _ in range(count):
            cli.sendall(PAYLOAD)
            got = recv_exact(srv, len(PAYLOAD))
            if got != PAYLOAD:
                raise RuntimeError(f"server received {got!r}, want {PAYLOAD!r}")
            time.sleep(0.05)
    finally:
        if srv is not None:
            srv.close()
        if cli is not None:
            cli.close()
        ln.close()
        os.close(map_fd)


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "send":
        cmd_send(sys.argv[2], sys.argv[3], int(sys.argv[4]))
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "send-map":
        cmd_send_map(sys.argv[2], int(sys.argv[3]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
