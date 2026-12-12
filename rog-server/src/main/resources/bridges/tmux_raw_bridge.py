#!/usr/bin/env python3
import atexit
import collections
import errno
import fcntl
import os
import pty
import select
import shlex
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
import uuid

cols = max(1, int(sys.argv[1]))
rows = max(1, int(sys.argv[2]))
cwd = sys.argv[3]
tmux_sock = sys.argv[4]
tmux_target = sys.argv[5]
session_kind = sys.argv[6] if len(sys.argv) > 6 else "external"
pre_armed_roe = (len(sys.argv) > 7 and sys.argv[7] == "1")


def tmux_cmd(*args):
    base = ["tmux"]
    if tmux_sock:
        base.extend(["-L", tmux_sock])
    base.extend(args)
    return base


uid = os.getuid() if hasattr(os, "getuid") else 0
fifo_prefix = f"rogterm-tmux-{uid}-"
def _cleanup_stale_fifos():
    try:
        for fname in os.listdir("/tmp"):
            if fname.startswith(fifo_prefix) and fname.endswith(".fifo"):
                rem = fname[len(fifo_prefix) : -5]
                dpid_str = rem.split("-", 1)[0]
                if dpid_str.isdigit():
                    dpid = int(dpid_str)
                    if dpid != os.getpid():
                        try:
                            os.kill(dpid, 0)
                        except ProcessLookupError:
                            try:
                                os.unlink(os.path.join("/tmp", fname))
                            except Exception:
                                pass
                        except PermissionError:
                            pass
    except Exception:
        pass


threading.Thread(target=_cleanup_stale_fifos, daemon=True).start()

run_token = f"{uid}-{os.getpid()}-{uuid.uuid4().hex[:10]}"
fifo_path = f"/tmp/rogterm-tmux-{run_token}.fifo"
exit_status_path = f"/tmp/rogterm-tmux-{run_token}.exit"
os.mkfifo(fifo_path, 0o600)
os.chmod(fifo_path, 0o600)
fifo_fd = os.open(fifo_path, os.O_RDONLY | os.O_NONBLOCK)

root_pane_id = ""
alt_on = False
decckm_on = False
cursor_hidden = False
pane_cmd_name = ""
try:
    lp = subprocess.run(
        tmux_cmd(
            "list-panes",
            "-t",
            tmux_target,
            "-F",
            "#{pane_id}\t#{alternate_on}\t#{keypad_cursor_flag}\t#{cursor_flag}\t#{pane_current_command}",
        ),
        capture_output=True,
        text=True,
        timeout=2.0,
    )
    if lp.returncode == 0 and lp.stdout:
        best_num = None
        best_parts = None
        for pln in lp.stdout.splitlines():
            pp = pln.rstrip("\r\n").split("\t", 4)
            if len(pp) >= 5 and pp[0].strip().startswith("%"):
                raw_id = pp[0].strip()[1:]
                pnum = int(raw_id) if raw_id.isdigit() else 999999999
                if best_num is None or pnum < best_num:
                    best_num = pnum
                    best_parts = pp
        if best_parts is not None:
            root_pane_id = best_parts[0].strip()
            alt_on = best_parts[1].strip() == "1"
            decckm_on = best_parts[2].strip() == "1"
            cursor_hidden = best_parts[3].strip() == "0"
            pane_cmd_name = os.path.basename(best_parts[4].strip()).lstrip("-").lower()
except Exception:
    pass

pane_target = root_pane_id if root_pane_id else tmux_target
managed_remain_on_exit = pre_armed_roe
exit_opts_restored = [False]
captured_exit_code = [None]
reap_lock = threading.Lock()
try:
    roe_args = (
        ["show-options", "-p", "-v", "-t", root_pane_id, "remain-on-exit"]
        if root_pane_id
        else ["show-options", "-v", "-t", tmux_target, "remain-on-exit"]
    )
    roe_q = subprocess.run(tmux_cmd(*roe_args), capture_output=True, text=True, timeout=2.0)
    prev_roe = roe_q.stdout.strip().lower() if roe_q.returncode == 0 else ""
    if prev_roe not in ("on", "1", "true", "failed"):
        set_args = (
            ["set-option", "-p", "-t", root_pane_id, "remain-on-exit", "on"]
            if root_pane_id
            else ["set-option", "-t", tmux_target, "remain-on-exit", "on"]
        )
        subprocess.run(tmux_cmd(*set_args), capture_output=True, timeout=2.0)
        managed_remain_on_exit = True
    if managed_remain_on_exit:
        fmt_args = (
            ["set-option", "-p", "-t", root_pane_id, "remain-on-exit-format", ""]
            if root_pane_id
            else ["set-option", "-t", tmux_target, "remain-on-exit-format", ""]
        )
        subprocess.run(tmux_cmd(*fmt_args), capture_output=True, timeout=1.5)
except Exception:
    pass


def check_and_reap_dead_pane(kill_when_dead=True):
    with reap_lock:
        if captured_exit_code[0] is not None:
            return True
        code = None
        pid_cur = ""
        for _ in range(80):
            dp = subprocess.run(
                tmux_cmd(
                    "display-message",
                    "-p",
                    "-t",
                    pane_target,
                    "#{pane_dead}\t#{pane_dead_status}\t#{pane_dead_signal}\t#{pane_id}",
                ),
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if dp.returncode != 0 or not dp.stdout:
                return False
            parts = dp.stdout.rstrip("\r\n").split("\t")
            if not parts or parts[0].strip() != "1":
                return False
            pid_cur = parts[3].strip() if len(parts) > 3 else ""
            if root_pane_id and pid_cur and pid_cur != root_pane_id:
                return False
            ds = parts[1].strip() if len(parts) > 1 else ""
            dsig = parts[2].strip() if len(parts) > 2 else ""
            if ds and (ds.isdigit() or (ds.startswith("-") and ds[1:].isdigit())):
                code = int(ds) & 0xFF
                break
            if dsig and dsig.isdigit():
                code = (128 + int(dsig)) & 0xFF
                break
            try:
                subprocess.run(tmux_cmd("run-shell", "true"), capture_output=True, timeout=1.5)
            except Exception:
                pass
            time.sleep(0.015)
        captured_exit_code[0] = 0 if code is None else code
        if kill_when_dead:
            kill_target = pid_cur if pid_cur else pane_target
            try:
                subprocess.run(tmux_cmd("pipe-pane", "-t", kill_target), capture_output=True, timeout=1.5)
            except Exception:
                pass
            close_fifo_writer_hold()
            subprocess.run(tmux_cmd("kill-pane", "-t", kill_target), capture_output=True, timeout=2.0)
        return True

def restore_tmux_exit_options():
    if exit_opts_restored[0]:
        return
    exit_opts_restored[0] = True
    if managed_remain_on_exit:
        try:
            if root_pane_id:
                subprocess.run(
                    tmux_cmd("set-option", "-p", "-u", "-t", root_pane_id, "remain-on-exit"),
                    capture_output=True,
                    timeout=1.5,
                )
                subprocess.run(
                    tmux_cmd("set-option", "-p", "-u", "-t", root_pane_id, "remain-on-exit-format"),
                    capture_output=True,
                    timeout=1.5,
                )
            subprocess.run(
                tmux_cmd("set-option", "-u", "-t", tmux_target, "remain-on-exit"),
                capture_output=True,
                timeout=1.5,
            )
            subprocess.run(
                tmux_cmd("set-option", "-u", "-t", tmux_target, "remain-on-exit-format"),
                capture_output=True,
                timeout=1.5,
            )
        except Exception:
            pass


def unlink_fifo_quietly():
    for p in (fifo_path, exit_status_path):
        try:
            if os.path.exists(p):
                os.unlink(p)
        except Exception:
            pass


atexit.register(unlink_fifo_quietly)


def write_all(fd, data):
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        n = os.write(fd, view[sent:])
        if n <= 0:
            raise OSError("short write")
        sent += n


def read_exact(fd, count):
    buf = bytearray()
    while len(buf) < count:
        chunk = os.read(fd, count - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def drain_nonblocking(fd):
    while True:
        try:
            c = os.read(fd, 65536)
            if not c:
                break
        except BlockingIOError:
            break
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                break
            raise


def query_tmux_window_size():
    res = subprocess.run(
        tmux_cmd("display-message", "-p", "-t", tmux_target, "#{window_width},#{window_height}"),
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        parts = res.stdout.strip().split(",")
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            return int(parts[0]), int(parts[1])
    return None, None


def capture_existing_history():
    end_line = None
    info = subprocess.run(
        tmux_cmd("display-message", "-p", "-t", pane_target, "#{cursor_y}"),
        capture_output=True,
        text=True,
    )
    if info.returncode == 0:
        cy = info.stdout.strip()
        if cy.isdigit():
            end_line = cy
    cap = ["capture-pane", "-e", "-J", "-p", "-S", "-20000"]
    if (not alt_on) and (end_line is not None):
        cap.extend(["-E", end_line])
    cap.extend(["-t", pane_target])
    res = subprocess.run(tmux_cmd(*cap), capture_output=True)
    if res.returncode != 0 or not res.stdout:
        return b""
    raw = res.stdout
    lf = bytes([10])
    crlf = bytes([13, 10])
    if raw.endswith(lf):
        raw = raw[:-1]
    if not raw:
        return b""
    return raw.replace(lf, crlf)


subprocess.run(
    tmux_cmd("pipe-pane", "-O", "-t", pane_target, f"cat >> {shlex.quote(fifo_path)}"),
    capture_output=True,
)
raw_history = capture_existing_history()
drain_nonblocking(fifo_fd)
fl = fcntl.fcntl(fifo_fd, fcntl.F_GETFL)
fcntl.fcntl(fifo_fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)

live_w, live_h = query_tmux_window_size()
init_pty_cols = live_w if (live_w and live_w > 0) else cols
init_pty_rows = live_h if (live_h and live_h > 0) else rows

master_fd, slave_fd = pty.openpty()
client_tty = ""
try:
    client_tty = os.ttyname(slave_fd)
except Exception:
    client_tty = ""
winsz = struct.pack("HHHH", init_pty_rows, init_pty_cols, 0, 0)
fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsz)
attach_argv = tmux_cmd("attach-session", "-f", "ignore-size", "-t", tmux_target)

pid = os.fork()
if pid == 0:
    try:
        os.close(master_fd)
        os.close(fifo_fd)
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        os.dup2(slave_fd, 0)
        os.dup2(slave_fd, 1)
        os.dup2(slave_fd, 2)
        if slave_fd > 2:
            os.close(slave_fd)
        os.environ["TERM"] = "xterm-256color"
        os.environ["COLORTERM"] = "truecolor"
        os.environ["ROGTERM_MANAGED_PTY"] = "1"
        if cwd and os.path.isdir(cwd):
            os.chdir(cwd)
        os.execvp(attach_argv[0], attach_argv)
    except Exception:
        os._exit(127)

os.close(slave_fd)
_mfl = fcntl.fcntl(master_fd, fcntl.F_GETFL)
fcntl.fcntl(master_fd, fcntl.F_SETFL, _mfl | os.O_NONBLOCK)
stop_event = threading.Event()
attached_ready = threading.Event()

handshake_buf = bytearray()
hs_deadline = time.monotonic() + 0.220
seq_2004h = bytes([27]) + b"[?2004h"
seq_2004l = bytes([27]) + b"[?2004l"
seq_1049h = bytes([27]) + b"[?1049h"
seq_1h = bytes([27]) + b"[?1h"
seq_25l = bytes([27]) + b"[?25l"
while True:
    rem_hs = hs_deadline - time.monotonic()
    if rem_hs <= 0:
        break
    wait_slice = min(rem_hs, 0.050 if handshake_buf else rem_hs)
    try:
        r_hs, _, _ = select.select([master_fd], [], [], wait_slice)
    except Exception:
        break
    if not r_hs:
        if handshake_buf and (seq_2004h in handshake_buf or seq_2004l in handshake_buf):
            break
        if handshake_buf and (hs_deadline - time.monotonic()) < 0.200:
            break
        continue
    try:
        c_hs = os.read(master_fd, 32768)
        if not c_hs:
            break
        handshake_buf.extend(c_hs)
        attached_ready.set()
        if handshake_buf.rfind(seq_2004h) > handshake_buf.rfind(seq_2004l):
            break
    except BlockingIOError:
        continue
    except OSError:
        break

idx_bp_on = handshake_buf.rfind(seq_2004h)
idx_bp_off = handshake_buf.rfind(seq_2004l)
default_bp_cmds = ("agy", "antigravity", "claude", "codex", "node", "bash", "zsh", "fish")
if idx_bp_on > idx_bp_off:
    bp_on = True
elif (pane_cmd_name in default_bp_cmds) or pane_cmd_name.startswith(
    ("agy", "antigravity", "claude", "codex")
):
    bp_on = True
else:
    bp_on = False

mode_parts = []
if alt_on:
    mode_parts.append(seq_1049h)
if decckm_on:
    mode_parts.append(seq_1h)
if bp_on:
    mode_parts.append(seq_2004h)
if cursor_hidden:
    mode_parts.append(seq_25l)
mode_prefix = b"".join(mode_parts)

MAX_BOOTSTRAP_BYTES = 2 * 1024 * 1024
sync_reset = bytes([27, 92, 27]) + b"[0m"
if len(mode_prefix) + len(raw_history) > MAX_BOOTSTRAP_BYTES:
    budget = max(0, MAX_BOOTSTRAP_BYTES - len(mode_prefix) - len(sync_reset))
    tail_hist = raw_history[len(raw_history) - budget :] if budget > 0 else b""
    u_idx = 0
    while u_idx < len(tail_hist) and (tail_hist[u_idx] & 0xC0) == 0x80:
        u_idx += 1
    initial_bytes = mode_prefix + sync_reset + tail_hist[u_idx:]
else:
    initial_bytes = mode_prefix + raw_history

bootstrap_hdr = bytes([0]) + b"ROGHTM" + bytes([0]) + struct.pack(">I", len(initial_bytes))
write_all(1, bootstrap_hdr)
if initial_bytes:
    write_all(1, initial_bytes)

MAX_QUEUED_INPUT_BYTES = 1048576
PTY_WRITE_SLICE_BYTES = 2048
ICANON_VEOF_FLUSH_BYTES = 3072
input_cond = threading.Condition()
input_deque = collections.deque()
queued_input_bytes = [0]
abort_gen = [0]


def clear_pending_paste():
    with input_cond:
        input_deque.clear()
        queued_input_bytes[0] = 0
        abort_gen[0] += 1
        input_cond.notify_all()


def enqueue_pty_input(payload, clear_before=False):
    if not payload and not clear_before:
        return
    ctrl_c = bytes([3])
    if clear_before or (ctrl_c in payload):
        tail = payload[payload.rfind(ctrl_c) :] if (ctrl_c in payload) else payload
        with input_cond:
            input_deque.clear()
            queued_input_bytes[0] = len(tail)
            abort_gen[0] += 1
            if tail:
                input_deque.append(tail)
            input_cond.notify_all()
        return
    with input_cond:
        wait_deadline = time.monotonic() + 0.25
        while (
            not stop_event.is_set()
            and queued_input_bytes[0] + len(payload) > MAX_QUEUED_INPUT_BYTES
            and queued_input_bytes[0] > 0
        ):
            rem = wait_deadline - time.monotonic()
            if rem <= 0:
                break
            input_cond.wait(timeout=min(0.02, rem))
        while input_deque and queued_input_bytes[0] + len(payload) > MAX_QUEUED_INPUT_BYTES:
            old = input_deque.popleft()
            queued_input_bytes[0] = max(0, queued_input_bytes[0] - len(old))
        input_deque.append(payload)
        queued_input_bytes[0] += len(payload)
        input_cond.notify_all()


def write_nonblocking_slice(fd, slice_bytes, expected_gen):
    view = memoryview(slice_bytes)
    sent = 0
    stall_deadline = time.monotonic() + 5.0
    while sent < len(view) and not stop_event.is_set():
        if abort_gen[0] != expected_gen:
            return sent, True
        try:
            n = os.write(fd, view[sent:])
            if n > 0:
                sent += n
                stall_deadline = time.monotonic() + 5.0
                continue
        except BlockingIOError:
            pass
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise
        if time.monotonic() >= stall_deadline:
            return sent, True
        try:
            select.select([], [fd], [], 0.05)
        except Exception:
            break
    return sent, (abort_gen[0] != expected_gen)


def pty_input_flusher():
    canon_line_len = 0
    try:
        while not stop_event.is_set():
            with input_cond:
                while not input_deque and not stop_event.is_set():
                    input_cond.wait(timeout=1.5)
                if stop_event.is_set() and not input_deque:
                    break
                if not input_deque:
                    continue
                chunk = input_deque.popleft()
                queued_input_bytes[0] = max(0, queued_input_bytes[0] - len(chunk))
                my_gen = abort_gen[0]
                input_cond.notify_all()
            attached_ready.wait(timeout=1.5)
            pos = 0
            total_len = len(chunk)
            while pos < total_len and not stop_event.is_set():
                if abort_gen[0] != my_gen:
                    canon_line_len = 0
                    break
                rem_queued = queued_input_bytes[0] + (total_len - pos)
                icanon = False
                icrnl = True
                veof_val = 4
                try:
                    tattr = termios.tcgetattr(master_fd)
                    iflag = tattr[0]
                    lflag = tattr[3]
                    cc = tattr[6]
                    icanon = (lflag & termios.ICANON) != 0
                    icrnl = (iflag & termios.ICRNL) != 0
                    if len(cc) > termios.VEOF:
                        v = cc[termios.VEOF]
                        veof_val = v[0] if isinstance(v, (bytes, bytearray)) else int(v)
                        if veof_val in (0, 255):
                            veof_val = 0
                except Exception:
                    icanon = False
                if not icanon:
                    canon_line_len = 0
                    end = min(total_len, pos + PTY_WRITE_SLICE_BYTES)
                    sub = chunk[pos:end]
                    sent, aborted = write_nonblocking_slice(master_fd, sub, my_gen)
                    pos += sent
                    if aborted:
                        canon_line_len = 0
                        break
                else:
                    if canon_line_len >= ICANON_VEOF_FLUSH_BYTES and veof_val:
                        _, aborted = write_nonblocking_slice(master_fd, bytes([veof_val]), my_gen)
                        canon_line_len = 0
                        if aborted:
                            break
                        time.sleep(0.002)
                        continue
                    max_end = min(total_len, pos + PTY_WRITE_SLICE_BYTES)
                    sim_len = canon_line_len
                    idx = pos
                    while idx < max_end:
                        b = chunk[idx]
                        if b == 10 or (icrnl and b == 13) or (veof_val and b == veof_val):
                            sim_len = 0
                            idx += 1
                        else:
                            if sim_len >= ICANON_VEOF_FLUSH_BYTES:
                                break
                            sim_len += 1
                            idx += 1
                    sub = chunk[pos:idx]
                    sent, aborted = write_nonblocking_slice(master_fd, sub, my_gen)
                    for b in sub[:sent]:
                        if b == 10 or (icrnl and b == 13) or (veof_val and b == veof_val):
                            canon_line_len = 0
                        else:
                            canon_line_len += 1
                    pos += sent
                    if aborted:
                        canon_line_len = 0
                        break
                    if canon_line_len >= ICANON_VEOF_FLUSH_BYTES and veof_val:
                        _, aborted = write_nonblocking_slice(master_fd, bytes([veof_val]), my_gen)
                        canon_line_len = 0
                        if aborted:
                            break
                        time.sleep(0.002)
                if rem_queued > 4096 and not stop_event.is_set():
                    time.sleep(0.0015)
    except Exception:
        pass


def dead_pane_watchdog():
    time.sleep(0.015)
    while not stop_event.is_set():
        if stop_event.is_set():
            break
        try:
            if check_and_reap_dead_pane():
                break
        except Exception:
            pass
        time.sleep(0.04)


threading.Thread(target=dead_pane_watchdog, daemon=True).start()
_fifo_writer_hold_box = [os.open(fifo_path, os.O_WRONLY | os.O_NONBLOCK)]
_fifo_hold_lock = threading.Lock()


def close_fifo_writer_hold():
    with _fifo_hold_lock:
        wfd = _fifo_writer_hold_box[0]
        if wfd is not None:
            _fifo_writer_hold_box[0] = None
            try:
                os.close(wfd)
            except OSError:
                pass


def drain_tmux_screen_diffs():
    try:
        while True:
            try:
                r_ready, _, _ = select.select([master_fd], [], [], 0.5)
            except Exception:
                break
            if not r_ready:
                if stop_event.is_set():
                    break
                continue
            try:
                chunk = os.read(master_fd, 16384)
            except BlockingIOError:
                continue
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                if e.errno in (errno.EIO, errno.EBADF):
                    break
                raise
            if not chunk:
                break
            if not attached_ready.is_set():
                attached_ready.set()
    except Exception:
        pass
    finally:
        attached_ready.set()
        stop_event.set()
        with input_cond:
            input_cond.notify_all()
        try:
            close_fifo_writer_hold()
        except Exception:
            pass


def fifo_to_stdout():
    try:
        while True:
            try:
                chunk = os.read(fifo_fd, 16384)
            except OSError:
                break
            if not chunk:
                break
            write_all(1, chunk)
    except Exception:
        pass


def terminate_attach_client():
    for sig, wait_s in ((signal.SIGHUP, 0.10), (signal.SIGTERM, 0.12), (signal.SIGKILL, 0.05)):
        try:
            res_pid, _ = os.waitpid(pid, os.WNOHANG)
            if res_pid == pid:
                return
        except ChildProcessError:
            return
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return
        except Exception:
            try:
                os.kill(pid, sig)
            except Exception:
                return
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                res_pid, _ = os.waitpid(pid, os.WNOHANG)
                if res_pid == pid:
                    return
            except ChildProcessError:
                return
            time.sleep(0.02)


def _handle_bridge_shutdown(signum, frame):
    abort_gen[0] += 1
    stop_event.set()
    try:
        subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=1.5)
    except Exception:
        pass
    restore_tmux_exit_options()
    terminate_attach_client()
    unlink_fifo_quietly()


signal.signal(signal.SIGTERM, _handle_bridge_shutdown)
signal.signal(signal.SIGHUP, _handle_bridge_shutdown)


def send_pane_signal(sig_num):
    if sig_num == 2:
        enqueue_pty_input(bytes([3]), clear_before=True)
        return
    if sig_num == 3:
        enqueue_pty_input(bytes([28]), clear_before=True)
        return
    if sig_num == 20:
        enqueue_pty_input(bytes([26]), clear_before=False)
        return
    if sig_num in (9, 15):
        clear_pending_paste()
    info = subprocess.run(
        tmux_cmd("display-message", "-p", "-t", pane_target, "#{pane_pid}"),
        capture_output=True,
        text=True,
    )
    if info.returncode == 0 and info.stdout.strip().isdigit():
        pane_pid = int(info.stdout.strip())
        try:
            os.killpg(pane_pid, sig_num)
        except Exception:
            try:
                os.kill(pane_pid, sig_num)
            except Exception:
                pass


def count_external_clients():
    res = subprocess.run(
        tmux_cmd("list-clients", "-t", tmux_target, "-F", "#{client_tty}"),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return -1
    ext = 0
    for ln in res.stdout.splitlines():
        t = ln.strip()
        if t and t != client_tty:
            ext += 1
    return ext


def external_gui_watchdog():
    if session_kind not in ("desk", "headed"):
        return
    observed_external = count_external_clients() > 0
    zero_streak = 0
    while not stop_event.wait(0.25):
        ext = count_external_clients()
        if ext < 0:
            break
        if ext > 0:
            observed_external = True
            zero_streak = 0
        else:
            zero_streak += 1
            if observed_external or (session_kind == "desk" and zero_streak >= 4):
                try:
                    check_and_reap_dead_pane(kill_when_dead=False)
                except Exception:
                    pass
                try:
                    subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=1.5)
                except Exception:
                    pass
                restore_tmux_exit_options()
                try:
                    subprocess.run(tmux_cmd("kill-session", "-t", tmux_target), capture_output=True, timeout=1.0)
                except Exception:
                    pass
                terminate_attach_client()
                break


def stdin_to_pty():
    cur_cols, cur_rows = init_pty_cols, init_pty_rows
    ignore_size_active = True
    last_live_check_ts = 0.0
    try:
        while not stop_event.is_set():
            hdr = read_exact(0, 5)
            if hdr is None:
                terminate_attach_client()
                break
            op, length = struct.unpack(">BI", hdr)
            if length > 1048576:
                terminate_attach_client()
                break
            payload = read_exact(0, length) if length > 0 else b""
            if payload is None:
                terminate_attach_client()
                break
            if op == 1:
                if payload:
                    enqueue_pty_input(payload)
            elif op == 2 and len(payload) == 4:
                attached_ready.wait(timeout=1.5)
                new_cols, new_rows = struct.unpack(">HH", payload)
                r_cols, r_rows = max(1, new_cols), max(1, new_rows)
                size_changed = r_cols != cur_cols or r_rows != cur_rows
                need_apply = size_changed
                now_ts = time.monotonic()
                if not need_apply and (ignore_size_active or (now_ts - last_live_check_ts > 0.75)):
                    last_live_check_ts = now_ts
                    tw, th = query_tmux_window_size()
                    if (tw is not None and tw != r_cols) or (th is not None and th != r_rows):
                        need_apply = True
                if need_apply:
                    cur_cols, cur_rows = r_cols, r_rows
                    ws = struct.pack("HHHH", r_rows, r_cols, 0, 0)
                    fcntl.ioctl(master_fd, termios.TIOCSWINSZ, ws)
                    if ignore_size_active:
                        if client_tty:
                            subprocess.run(
                                tmux_cmd("refresh-client", "-t", client_tty, "-f", "!ignore-size"),
                                capture_output=True,
                            )
                        else:
                            subprocess.run(
                                tmux_cmd("resize-window", "-t", tmux_target, "-x", str(r_cols), "-y", str(r_rows)),
                                capture_output=True,
                            )
                        ignore_size_active = False
                    try:
                        os.kill(pid, signal.SIGWINCH)
                    except Exception:
                        pass
                    time.sleep(0.025)
                    last_live_check_ts = time.monotonic()
            elif op == 5:
                if not ignore_size_active and client_tty:
                    subprocess.run(
                        tmux_cmd("refresh-client", "-t", client_tty, "-f", "ignore-size"),
                        capture_output=True,
                    )
                    ignore_size_active = True
            elif op == 3 and len(payload) == 1:
                send_pane_signal(payload[0])
            elif op == 4:
                clear_pending_paste()
                terminate_attach_client()
                break
    except Exception:
        terminate_attach_client()
    finally:
        stop_event.set()
        with input_cond:
            input_cond.notify_all()


t_drain = threading.Thread(target=drain_tmux_screen_diffs, daemon=True)
t_fifo = threading.Thread(target=fifo_to_stdout, daemon=True)
t_flush = threading.Thread(target=pty_input_flusher, daemon=True)
t_in = threading.Thread(target=stdin_to_pty, daemon=True)
t_watch = threading.Thread(target=external_gui_watchdog, daemon=True)
t_drain.start()
t_fifo.start()
t_flush.start()
t_in.start()
t_watch.start()

exit_code = 0
try:
    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status):
        exit_code = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        exit_code = 128 + os.WTERMSIG(status)
except ChildProcessError:
    exit_code = 0

stop_event.set()
with input_cond:
    input_cond.notify_all()
if captured_exit_code[0] is None:
    try:
        check_and_reap_dead_pane(kill_when_dead=False)
    except Exception:
        pass
if captured_exit_code[0] is not None:
    exit_code = captured_exit_code[0]
try:
    subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=2.0)
except Exception:
    pass
close_fifo_writer_hold()
restore_tmux_exit_options()
try:
    close_fifo_writer_hold()
except Exception:
    pass
t_fifo.join(timeout=1.5)
try:
    os.close(fifo_fd)
except Exception:
    pass
try:
    os.close(master_fd)
except Exception:
    pass
unlink_fifo_quietly()
sys.exit(exit_code)
