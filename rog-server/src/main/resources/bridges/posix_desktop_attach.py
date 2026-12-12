#!/usr/bin/env python3
"""Zero-dependency POSIX desktop terminal attach client for DesktopConsoleMirrorServer (ROGDM1)."""

import errno
import fcntl
import os
import select
import signal
import socket
import struct
import sys
import termios
import tty

OP_DATA = 0x01
OP_RESIZE = 0x02
OP_EXIT = 0x03
OP_PING = 0x04
OP_PONG = 0x05
OP_WINDOW_CLOSED = 0x06

MAX_PAYLOAD = 1_048_576


def clamp(val, lo, hi):
    return lo if val < lo else (hi if val > hi else val)


def query_tty_size(fd):
    try:
        packed = fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\x00" * 8)
        rows, cols, _, _ = struct.unpack("HHHH", packed)
        return clamp(cols if cols > 0 else 80, 20, 240), clamp(rows if rows > 0 else 24, 5, 200)
    except Exception:
        return 80, 24


def recv_exact(sock, length):
    chunks = bytearray()
    while len(chunks) < length:
        piece = sock.recv(length - len(chunks))
        if not piece:
            raise EOFError("ROGDM1 socket EOF")
        chunks.extend(piece)
    return bytes(chunks)


def send_frame(sock, opcode, payload=b""):
    hdr = struct.pack(">BI", opcode, len(payload))
    sock.sendall(hdr + payload)


def write_all_fd(fd, data):
    view = memoryview(data)
    off = 0
    total = len(data)
    while off < total:
        try:
            n = os.write(fd, view[off:])
            if n <= 0:
                break
            off += n
        except InterruptedError:
            continue
        except BlockingIOError:
            select.select([], [fd], [], 0.1)


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: posix_desktop_attach.py <port> [safe_title]\n")
        return 2

    port = int(sys.argv[1])
    safe_title = sys.argv[2] if len(sys.argv) >= 3 else ""

    tok_path = os.environ.pop("ROG_DESKTOP_ATTACH_TOKEN_FILE", "")
    if not tok_path or not os.path.isfile(tok_path):
        sys.stderr.write("Missing ROG_DESKTOP_ATTACH_TOKEN_FILE capability grant.\n")
        return 78

    try:
        with open(tok_path, "r", encoding="ascii") as tf:
            token_hex = tf.read().strip()
    finally:
        try:
            os.unlink(tok_path)
        except OSError:
            pass

    if len(token_hex) != 64:
        sys.stderr.write("Invalid desktop capability token length.\n")
        return 78

    is_tty = os.isatty(0)
    cols, rows = query_tty_size(0) if is_tty else (80, 24)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.connect(("127.0.0.1", port))

    sig_r, sig_w = os.pipe()
    os.set_blocking(sig_r, False)
    os.set_blocking(sig_w, False)
    pending_events = []

    def on_winch(_signum, _frame):
        pending_events.append("WINCH")
        try:
            os.write(sig_w, b"W")
        except OSError:
            pass

    def on_close_sig(_signum, _frame):
        pending_events.append("CLOSE")
        try:
            os.write(sig_w, b"C")
        except OSError:
            pass

    saved_termios = None
    exit_code = 0
    try:
        hs = b"ROGDM1" + token_hex.encode("ascii") + struct.pack(">HH", cols, rows)
        sock.sendall(hs)
        ack = recv_exact(sock, 8)
        if ack[:6] != b"ROGDOK" or ack[6] != 0:
            return 78

        if is_tty and safe_title:
            safe_clean = "".join(ch for ch in safe_title if 0x20 <= ord(ch) < 0x7F and ch not in "\x1b\x07")
            write_all_fd(1, f"\x1b]0;{safe_clean}\x07".encode("utf-8"))

        if is_tty:
            saved_termios = termios.tcgetattr(0)
            tty.setraw(0)
            signal.signal(signal.SIGWINCH, on_winch)
        signal.signal(signal.SIGHUP, on_close_sig)
        signal.signal(signal.SIGTERM, on_close_sig)

        stdin_open = True
        rx_buf = bytearray()
        sock.setblocking(False)

        while True:
            watch_r = [sock, sig_r]
            if stdin_open:
                watch_r.append(0)
            try:
                readable, _, _ = select.select(watch_r, [], [], 10.0)
            except InterruptedError:
                continue

            if sig_r in readable:
                try:
                    os.read(sig_r, 64)
                except OSError:
                    pass
                while pending_events:
                    ev = pending_events.pop(0)
                    if ev == "CLOSE":
                        sock.setblocking(True)
                        try:
                            send_frame(sock, OP_WINDOW_CLOSED)
                        except OSError:
                            pass
                        return 0
                    if ev == "WINCH" and is_tty:
                        nc, nr = query_tty_size(0)
                        sock.setblocking(True)
                        send_frame(sock, OP_RESIZE, struct.pack(">HH", nc, nr))
                        sock.setblocking(False)

            if 0 in readable:
                try:
                    user_bytes = os.read(0, 4096)
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        user_bytes = b""
                    else:
                        stdin_open = False
                        user_bytes = b""
                if not user_bytes:
                    stdin_open = False
                else:
                    sock.setblocking(True)
                    send_frame(sock, OP_DATA, user_bytes)
                    sock.setblocking(False)

            if sock in readable:
                try:
                    chunk = sock.recv(32768)
                except BlockingIOError:
                    chunk = None
                if chunk is not None:
                    if not chunk:
                        break
                    rx_buf.extend(chunk)
                    while len(rx_buf) >= 5:
                        op = rx_buf[0]
                        plen = struct.unpack(">I", rx_buf[1:5])[0]
                        if plen > MAX_PAYLOAD:
                            return 1
                        if len(rx_buf) < 5 + plen:
                            break
                        payload = bytes(rx_buf[5 : 5 + plen])
                        del rx_buf[: 5 + plen]
                        if op == OP_DATA and payload:
                            write_all_fd(1, payload)
                        elif op == OP_PING:
                            sock.setblocking(True)
                            send_frame(sock, OP_PONG, payload[:8])
                            sock.setblocking(False)
                        elif op == OP_EXIT and plen == 4:
                            raw_rc = struct.unpack(">i", payload)[0]
                            exit_code = raw_rc & 0xFF
                            return exit_code
    except (EOFError, OSError):
        pass
    finally:
        if saved_termios is not None:
            try:
                termios.tcsetattr(0, termios.TCSADRAIN, saved_termios)
            except Exception:
                pass
        for fd in (sig_r, sig_w):
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
