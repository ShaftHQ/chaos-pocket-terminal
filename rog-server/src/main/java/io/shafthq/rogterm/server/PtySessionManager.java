package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.TerminalAgentStateDetector;
import io.shafthq.rogterm.core.WsEnvelope;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

/**
 * Real POSIX PTY terminal session multiplexer with embedded Python 3 {@code pty.openpty()} bridge,
 * 2 MiB per-session raw byte scrollback ring buffer, and size-neutral passive {@code tmux} session
 * discovery/attach (`-f ignore-size` until mobile explicitly resizes).
 */
public final class PtySessionManager implements AutoCloseable {

    public static final int SCROLLBACK_BUFFER_BYTES = 2 * 1024 * 1024;
    public static final int INITIAL_TAIL_REPLAY_BYTES = 256 * 1024;
    public static final int REPLAY_CHUNK_BYTES = 32 * 1024;
    public static final int BOOTSTRAP_DRAIN_CHUNK_BYTES = 16 * 1024;
    public static final int BRIDGE_DATA_SUBFRAME_BYTES = 8 * 1024;
    public static final int MAX_RECENT_EXITED_SESSIONS = 16;
    public static final long RECENT_EXITED_SCROLLBACK_TTL_MS = TimeUnit.MINUTES.toMillis(10);
    public static final long PROC_WALK_MIN_INTERVAL_MS = 200L;
    public static final long TMUX_POLL_INTERVAL_MS = 1_200L;
    public static final long DETECTOR_TICK_INTERVAL_MS = 500L;

    private static final byte BRIDGE_OP_DATA = 0x01;
    private static final byte BRIDGE_OP_RESIZE = 0x02;
    private static final byte BRIDGE_OP_SIGNAL = 0x03;
    private static final byte BRIDGE_OP_CLOSE = 0x04;
    private static final byte BRIDGE_OP_PASSIVE_SIZE = 0x05;

    /**
     * Zero-dependency Python 3 POSIX PTY bridge with non-blocking 2048-byte paced input flusher,
     * ICANON VEOF 3072-byte line-discipline deadlock prevention, and instant Ctrl+C queue abort.
     */
    private static final String PYTHON_POSIX_PTY_BRIDGE = """
            import collections, errno, fcntl, os, pty, select, signal, struct, sys, termios, threading, time

            cols = max(1, int(sys.argv[1]))
            rows = max(1, int(sys.argv[2]))
            cwd = sys.argv[3]
            cmd_argv = sys.argv[4:]

            master_fd, slave_fd = pty.openpty()
            winsz = struct.pack("HHHH", rows, cols, 0, 0)
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsz)

            pid = os.fork()
            if pid == 0:
                try:
                    os.close(master_fd)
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
                    os.execvp(cmd_argv[0], cmd_argv)
                except Exception as exc:
                    try:
                        os.write(2, f"rogterm pty exec error: {exc}".encode("utf-8") + bytes([13, 10]))
                    except Exception:
                        pass
                    os._exit(127)

            os.close(slave_fd)
            _mfl = fcntl.fcntl(master_fd, fcntl.F_GETFL)
            fcntl.fcntl(master_fd, fcntl.F_SETFL, _mfl | os.O_NONBLOCK)
            stop_event = threading.Event()

            MAX_QUEUED_INPUT_BYTES = 1048576
            PTY_WRITE_SLICE_BYTES = 2048
            ICANON_VEOF_FLUSH_BYTES = 3072
            input_cond = threading.Condition()
            input_deque = collections.deque()
            queued_input_bytes = [0]
            abort_gen = [0]

            def read_exact(fd, count):
                buf = bytearray()
                while len(buf) < count:
                    chunk = os.read(fd, count - len(buf))
                    if not chunk:
                        return None
                    buf.extend(chunk)
                return bytes(buf)

            def write_all(fd, data):
                view = memoryview(data)
                sent = 0
                while sent < len(view):
                    n = os.write(fd, view[sent:])
                    if n <= 0:
                        raise OSError("short write")
                    sent += n

            def terminate_child_group():
                for sig, wait_s in ((signal.SIGHUP, 0.12), (signal.SIGTERM, 0.15), (signal.SIGKILL, 0.05)):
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

            def _handle_bridge_term(signum, frame):
                abort_gen[0] += 1
                stop_event.set()
                terminate_child_group()

            signal.signal(signal.SIGTERM, _handle_bridge_term)
            signal.signal(signal.SIGHUP, _handle_bridge_term)

            def send_pty_signal(sig_num):
                target_pgid = pid
                try:
                    fg = os.tcgetpgrp(master_fd)
                    if fg > 0:
                        target_pgid = fg
                except Exception:
                    pass
                try:
                    os.killpg(target_pgid, sig_num)
                except Exception:
                    try:
                        os.kill(pid, sig_num)
                    except Exception:
                        pass

            def clear_pending_paste():
                with input_cond:
                    input_deque.clear()
                    queued_input_bytes[0] = 0
                    abort_gen[0] += 1
                    input_cond.notify_all()

            def enqueue_pty_input(payload):
                if not payload:
                    return
                ctrl_c = bytes([3])
                if ctrl_c in payload:
                    idx = payload.rfind(ctrl_c)
                    tail = payload[idx:]
                    with input_cond:
                        input_deque.clear()
                        queued_input_bytes[0] = len(tail)
                        abort_gen[0] += 1
                        input_deque.append(tail)
                        input_cond.notify_all()
                    return
                with input_cond:
                    wait_deadline = time.monotonic() + 0.25
                    while (not stop_event.is_set()
                           and queued_input_bytes[0] + len(payload) > MAX_QUEUED_INPUT_BYTES
                           and queued_input_bytes[0] > 0):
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

            def write_nonblocking_slice(fd, slice_bytes, expected_gen, is_isig_ctrl_c=False):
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
                    if is_isig_ctrl_c and sent == 0:
                        send_pty_signal(signal.SIGINT)
                        return len(view), False
                    if time.monotonic() >= stall_deadline:
                        return sent, True
                    try:
                        select.select([], [fd], [], 0.05)
                    except Exception:
                        break
                return sent, (abort_gen[0] != expected_gen)

            def pty_input_flusher():
                canon_line_len = 0
                ctrl_c = bytes([3])
                try:
                    while not stop_event.is_set():
                        with input_cond:
                            while not input_deque and not stop_event.is_set():
                                input_cond.wait(timeout=0.5)
                            if stop_event.is_set() and not input_deque:
                                break
                            if not input_deque:
                                continue
                            chunk = input_deque.popleft()
                            queued_input_bytes[0] = max(0, queued_input_bytes[0] - len(chunk))
                            my_gen = abort_gen[0]
                            input_cond.notify_all()
                        pos = 0
                        total_len = len(chunk)
                        while pos < total_len and not stop_event.is_set():
                            if abort_gen[0] != my_gen:
                                canon_line_len = 0
                                break
                            rem_queued = queued_input_bytes[0] + (total_len - pos)
                            icanon = False
                            isig = False
                            icrnl = True
                            veof_val = 4
                            try:
                                tattr = termios.tcgetattr(master_fd)
                                iflag = tattr[0]
                                lflag = tattr[3]
                                cc = tattr[6]
                                icanon = (lflag & termios.ICANON) != 0
                                isig = (lflag & termios.ISIG) != 0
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
                                sent, aborted = write_nonblocking_slice(
                                    master_fd, sub, my_gen, is_isig_ctrl_c=(isig and sub == ctrl_c))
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
                                sent, aborted = write_nonblocking_slice(
                                    master_fd, sub, my_gen, is_isig_ctrl_c=(isig and sub == ctrl_c))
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

            def pty_to_stdout():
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
                        write_all(1, chunk)
                except Exception:
                    pass
                finally:
                    stop_event.set()
                    with input_cond:
                        input_cond.notify_all()

            def stdin_to_pty():
                cur_cols, cur_rows = cols, rows
                try:
                    while not stop_event.is_set():
                        hdr = read_exact(0, 5)
                        if hdr is None:
                            terminate_child_group()
                            break
                        op, length = struct.unpack(">BI", hdr)
                        if length > 1048576:
                            terminate_child_group()
                            break
                        payload = read_exact(0, length) if length > 0 else b""
                        if payload is None:
                            terminate_child_group()
                            break
                        if op == 1:
                            if payload:
                                enqueue_pty_input(payload)
                        elif op == 2 and len(payload) == 4:
                            new_cols, new_rows = struct.unpack(">HH", payload)
                            r_cols, r_rows = max(1, new_cols), max(1, new_rows)
                            if r_cols != cur_cols or r_rows != cur_rows:
                                cur_cols, cur_rows = r_cols, r_rows
                                ws = struct.pack("HHHH", r_rows, r_cols, 0, 0)
                                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, ws)
                                try:
                                    os.kill(pid, signal.SIGWINCH)
                                except Exception:
                                    pass
                                time.sleep(0.015)
                        elif op == 3 and len(payload) == 1:
                            if payload[0] in (2, 3, 9, 15):
                                clear_pending_paste()
                            send_pty_signal(payload[0])
                        elif op == 4:
                            clear_pending_paste()
                            terminate_child_group()
                            break
                except Exception:
                    terminate_child_group()
                finally:
                    stop_event.set()
                    with input_cond:
                        input_cond.notify_all()

            t_out = threading.Thread(target=pty_to_stdout, daemon=True)
            t_flush = threading.Thread(target=pty_input_flusher, daemon=True)
            t_in = threading.Thread(target=stdin_to_pty, daemon=True)
            t_out.start()
            t_flush.start()
            t_in.start()

            exit_code = 0
            try:
                _, status = os.waitpid(pid, 0)
                if os.WIFEXITED(status):
                    exit_code = os.WEXITSTATUS(status)
                elif os.WIFSIGNALED(status):
                    exit_code = 128 + os.WTERMSIG(status)
            except ChildProcessError:
                exit_code = 0

            t_out.join(timeout=1.0)
            stop_event.set()
            with input_cond:
                input_cond.notify_all()
            try:
                os.close(master_fd)
            except Exception:
                pass
            sys.exit(exit_code)
            """;

    /**
     * Uncropped full-history {@code tmux} raw output stream bridge with passive {@code -f ignore-size}
     * background attach, live DECSET mode preservation, pane-scoped {@code remain-on-exit}, and
     * non-blocking 2048-byte paced PTY input flusher.
     */
    private static final String PYTHON_TMUX_RAW_BRIDGE = """
            import atexit, collections, errno, fcntl, os, pty, select, shlex, signal, struct, subprocess, sys, termios, threading, time, uuid

            cols = max(1, int(sys.argv[1]))
            rows = max(1, int(sys.argv[2]))
            cwd = sys.argv[3]
            tmux_sock = sys.argv[4]
            tmux_target = sys.argv[5]
            session_kind = sys.argv[6] if len(sys.argv) > 6 else "external"

            def tmux_cmd(*args):
                base = ["tmux"]
                if tmux_sock:
                    base.extend(["-L", tmux_sock])
                base.extend(args)
                return base

            uid = os.getuid() if hasattr(os, "getuid") else 0
            fifo_prefix = f"rogterm-tmux-{uid}-"
            try:
                for fname in os.listdir("/tmp"):
                    if fname.startswith(fifo_prefix) and fname.endswith(".fifo"):
                        rem = fname[len(fifo_prefix):-5]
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

            run_token = f"{uid}-{os.getpid()}-{uuid.uuid4().hex[:10]}"
            fifo_path = f"/tmp/rogterm-tmux-{run_token}.fifo"
            exit_status_path = f"/tmp/rogterm-tmux-{run_token}.exit"
            os.mkfifo(fifo_path, 0o600)
            os.chmod(fifo_path, 0o600)
            fifo_fd = os.open(fifo_path, os.O_RDWR | os.O_NONBLOCK)

            root_pane_id = ""
            alt_on = False
            decckm_on = False
            cursor_hidden = False
            pane_cmd_name = ""
            try:
                pinfo = subprocess.run(
                    tmux_cmd(
                        "display-message", "-p", "-t", tmux_target,
                        "#{pane_id},#{alternate_on},#{keypad_cursor_flag},#{cursor_flag},#{pane_current_command}"
                    ),
                    capture_output=True,
                    text=True,
                    timeout=0.8,
                )
                if pinfo.returncode == 0 and pinfo.stdout:
                    pp = pinfo.stdout.strip().split(",", 4)
                    if len(pp) >= 5:
                        root_pane_id = pp[0].strip()
                        alt_on = (pp[1].strip() == "1")
                        decckm_on = (pp[2].strip() == "1")
                        cursor_hidden = (pp[3].strip() == "0")
                        pane_cmd_name = os.path.basename(pp[4].strip()).lstrip("-").lower()
            except Exception:
                pass

            pane_target = root_pane_id if root_pane_id else tmux_target
            managed_remain_on_exit = False
            exit_opts_restored = [False]
            try:
                roe_args = (
                    ["show-options", "-p", "-v", "-t", root_pane_id, "remain-on-exit"]
                    if root_pane_id
                    else ["show-options", "-v", "-t", tmux_target, "remain-on-exit"]
                )
                roe_q = subprocess.run(tmux_cmd(*roe_args), capture_output=True, text=True, timeout=0.6)
                prev_roe = roe_q.stdout.strip().lower() if roe_q.returncode == 0 else ""
                if prev_roe not in ("on", "1", "true", "failed"):
                    set_args = (
                        ["set-option", "-p", "-t", root_pane_id, "remain-on-exit", "on"]
                        if root_pane_id
                        else ["set-option", "-t", tmux_target, "remain-on-exit", "on"]
                    )
                    subprocess.run(tmux_cmd(*set_args), capture_output=True, timeout=0.6)
                    managed_remain_on_exit = True
                dq = chr(34)
                q_exit = shlex.quote(exit_status_path)
                tmux_cli = ("tmux -L " + shlex.quote(tmux_sock)) if tmux_sock else "tmux"
                if root_pane_id:
                    q_pane = shlex.quote(root_pane_id)
                    sh_cmd = (
                        f"if [ '#{{pane_id}}' = {q_pane} ]; then "
                        f"printf '%s' '#{{pane_dead_status}}' > {q_exit}; "
                        f"{tmux_cli} kill-pane -t {q_pane}; "
                        f"fi"
                    )
                else:
                    sh_cmd = f"printf '%s' '#{{pane_dead_status}}' > {q_exit}; {tmux_cli} kill-pane -t '#{{pane_id}}'"
                hook_spec = "run-shell " + dq + sh_cmd + dq
                subprocess.run(
                    tmux_cmd("set-hook", "-t", tmux_target, "pane-died", hook_spec),
                    capture_output=True,
                    timeout=0.6,
                )
            except Exception:
                pass

            def restore_tmux_exit_options():
                if exit_opts_restored[0]:
                    return
                exit_opts_restored[0] = True
                try:
                    subprocess.run(tmux_cmd("set-hook", "-u", "-t", tmux_target, "pane-died"), capture_output=True, timeout=0.4)
                except Exception:
                    pass
                if managed_remain_on_exit:
                    try:
                        if root_pane_id:
                            subprocess.run(
                                tmux_cmd("set-option", "-p", "-u", "-t", root_pane_id, "remain-on-exit"),
                                capture_output=True,
                                timeout=0.4,
                            )
                        subprocess.run(
                            tmux_cmd("set-option", "-u", "-t", tmux_target, "remain-on-exit"),
                            capture_output=True,
                            timeout=0.4,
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

            # 1. Start raw pane output tap first, snapshot pre-existing history, and drain pre-snapshot FIFO bytes.
            subprocess.run(
                tmux_cmd("pipe-pane", "-O", "-t", pane_target, f"cat >> {shlex.quote(fifo_path)}"),
                capture_output=True,
            )
            raw_history = capture_existing_history()
            drain_nonblocking(fifo_fd)
            fl = fcntl.fcntl(fifo_fd, fcntl.F_GETFL)
            fcntl.fcntl(fifo_fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)

            # 2. Spawn silent PTY attached passively (-f ignore-size) BEFORE <NUL>ROGHTM<NUL> so we can
            #    inspect tmux attach-session's live DECSET mode handshake (up to 120ms) including ?2004h/?2004l.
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
                tail_hist = raw_history[len(raw_history) - budget:] if budget > 0 else b""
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
                    tail = payload[payload.rfind(ctrl_c):] if (ctrl_c in payload) else payload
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
                    while (not stop_event.is_set()
                           and queued_input_bytes[0] + len(payload) > MAX_QUEUED_INPUT_BYTES
                           and queued_input_bytes[0] > 0):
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
                                input_cond.wait(timeout=0.5)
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
                while not stop_event.is_set():
                    time.sleep(0.15)
                    if stop_event.is_set():
                        break
                    try:
                        dp = subprocess.run(
                            tmux_cmd("display-message", "-p", "-t", pane_target, "#{pane_dead},#{pane_dead_status},#{pane_id}"),
                            capture_output=True,
                            text=True,
                            timeout=0.6,
                        )
                        if dp.returncode != 0:
                            break
                        parts = dp.stdout.strip().split(",")
                        if len(parts) >= 3 and parts[0] == "1":
                            if root_pane_id and parts[2] != root_pane_id:
                                continue
                            if not os.path.exists(exit_status_path) and parts[1]:
                                with open(exit_status_path, "w", encoding="utf-8") as ef:
                                    ef.write(parts[1])
                            subprocess.run(tmux_cmd("kill-pane", "-t", parts[2]), capture_output=True, timeout=0.6)
                            break
                    except Exception:
                        pass

            threading.Thread(target=dead_pane_watchdog, daemon=True).start()
            fifo_writer_hold_fd = os.open(fifo_path, os.O_WRONLY | os.O_NONBLOCK)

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
                        os.close(fifo_writer_hold_fd)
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
                    subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=0.4)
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
                observed_external = (count_external_clients() > 0)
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
                        # Reap immediately once an external desktop client was observed and disconnected;
                        # for brand-new desk sessions still mid-attach, allow 1.0s (4 ticks) startup grace.
                        if observed_external or (session_kind == "desk" and zero_streak >= 4):
                            try:
                                subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=0.4)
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
                            size_changed = (r_cols != cur_cols or r_rows != cur_rows)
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
            try:
                if os.path.exists(exit_status_path):
                    raw_st = open(exit_status_path, "r", encoding="utf-8", errors="ignore").read().strip()
                    if raw_st and (raw_st.isdigit() or (raw_st.startswith("-") and raw_st[1:].isdigit())):
                        exit_code = int(raw_st) & 0xFF
            except Exception:
                pass
            try:
                subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=0.6)
            except Exception:
                pass
            restore_tmux_exit_options()
            try:
                os.close(fifo_writer_hold_fd)
            except Exception:
                pass
            t_fifo.join(timeout=0.5)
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
            """;

    @FunctionalInterface
    public interface SessionOutputListener {
        void onOutput(String sessionId, byte[] chunk, boolean isReplay);

        default void onOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
            onOutput(sessionId, chunk, isReplay);
        }
    }

    @FunctionalInterface
    public interface SessionAlertListener {
        void onAlert(WsEnvelope alertEnvelope);
    }

    @FunctionalInterface
    public interface QuietResumeConsumer {
        void onCatchup(byte[] chunk, boolean isReplay, boolean partialReplay, boolean replayComplete);
    }

    public static final class SubscribeReplayOutcome {
        private final boolean subscribed;
        private final boolean truncated;

        public SubscribeReplayOutcome(boolean subscribed, boolean truncated) {
            this.subscribed = subscribed;
            this.truncated = truncated;
        }

        public boolean subscribed() {
            return subscribed;
        }

        public boolean truncated() {
            return truncated;
        }
    }

    private final boolean windowsFallbackMode;
    private final String tmuxSocketName;
    private final boolean enableTmuxDiscovery;
    private record ExitedScrollbackSnapshot(
            String sessionId,
            byte[] tailBytes,
            long totalBytesWritten,
            byte[] modeHealPrefix,
            long exitedAtMillis) {}

    private final ConcurrentHashMap<String, ManagedSession> sessionsById = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ExitedScrollbackSnapshot> recentlyExitedScrollbacks =
            new ConcurrentHashMap<>();
    private final java.util.ArrayDeque<String> recentlyExitedOrder = new java.util.ArrayDeque<>();
    private final Object exitedSnapshotLock = new Object();
    private final ConcurrentHashMap<String, String> attachedTmuxSessionIds = new ConcurrentHashMap<>();
    private final Set<String> detachedTmuxNames = ConcurrentHashMap.newKeySet();
    private final CopyOnWriteArrayList<Consumer<List<SessionSummary>>> sessionListListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Consumer<String>> newSessionListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<BiConsumer<String, Integer>> sessionExitListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<SessionAlertListener> sessionAlertListeners =
            new CopyOnWriteArrayList<>();
    private final LinuxProcTreeInspector procInspector;
    private final HookSignalReader hookSignalReader;
    private final AtomicLong alertSequenceGenerator = new AtomicLong(0L);
    private final Object discoveryLock = new Object();
    private final Object spawnLock = new Object();
    private final AtomicInteger deskOrdinalCounter = new AtomicInteger(0);
    private final ConcurrentHashMap<String, Integer> tmuxOrdinals = new ConcurrentHashMap<>();
    private final ScheduledExecutorService scheduler;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private volatile Boolean tmuxBinaryAvailable;
    private volatile boolean initialDiscoveryCompleted = false;
    private volatile long lastDiscoveryFinishNanos = 0L;

    public PtySessionManager() {
        this(true, null, new LinuxProcTreeInspector());
    }

    public PtySessionManager(boolean enableTmuxDiscovery, String tmuxSocketName) {
        this(enableTmuxDiscovery, tmuxSocketName, new LinuxProcTreeInspector());
    }

    public PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            LinuxProcTreeInspector procInspector) {
        this(enableTmuxDiscovery, tmuxSocketName, procInspector, HookSignalReader.fromEnvironment());
    }

    public PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader) {
        this.windowsFallbackMode = System.getProperty("os.name", "")
                .toLowerCase(Locale.ROOT)
                .contains("win");
        this.enableTmuxDiscovery = enableTmuxDiscovery && !this.windowsFallbackMode;
        this.tmuxSocketName = (tmuxSocketName == null || tmuxSocketName.isBlank())
                ? null
                : tmuxSocketName.trim();
        this.procInspector = Objects.requireNonNull(procInspector, "procInspector must not be null");
        this.hookSignalReader = Objects.requireNonNull(hookSignalReader, "hookSignalReader must not be null");
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "rogterm-tmux-poller");
            t.setDaemon(true);
            return t;
        });
        if (this.enableTmuxDiscovery) {
            this.scheduler.scheduleWithFixedDelay(
                    this::discoverAndAttachTmuxSessionsSafe,
                    0L,
                    TMUX_POLL_INTERVAL_MS,
                    TimeUnit.MILLISECONDS);
        }
        this.scheduler.scheduleWithFixedDelay(
                this::evaluateAllSessionsDetectorsSafe,
                DETECTOR_TICK_INTERVAL_MS,
                DETECTOR_TICK_INTERVAL_MS,
                TimeUnit.MILLISECONDS);
    }

    public void addSessionListListener(Consumer<List<SessionSummary>> listener) {
        sessionListListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionListListener(Consumer<List<SessionSummary>> listener) {
        sessionListListeners.remove(listener);
    }

    public void addNewSessionListener(Consumer<String> listener) {
        newSessionListeners.add(Objects.requireNonNull(listener));
    }

    public void removeNewSessionListener(Consumer<String> listener) {
        newSessionListeners.remove(listener);
    }

    public void addSessionExitListener(BiConsumer<String, Integer> listener) {
        sessionExitListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionExitListener(BiConsumer<String, Integer> listener) {
        sessionExitListeners.remove(listener);
    }

    public void addSessionAlertListener(SessionAlertListener listener) {
        sessionAlertListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionAlertListener(SessionAlertListener listener) {
        sessionAlertListeners.remove(listener);
    }

    /**
     * Spawns a new interactive terminal session backed by a real POSIX PTY on Linux
     * (or graceful pipe process fallback on Windows).
     */
    public SessionSummary startSession(String title, String cwd, int cols, int rows, String shell)
            throws IOException {
        return startSession(title, cwd, cols, rows, shell, "pty", Boolean.FALSE);
    }

    public SessionSummary startSession(
            String title,
            String cwd,
            int cols,
            int rows,
            String shell,
            String requestedBackend,
            Boolean headed) throws IOException {
        ensureOpen();
        int safeCols = Math.max(20, clampDimension(cols, 80, 1000));
        int safeRows = Math.max(5, clampDimension(rows, 24, 500));
        String resolvedCwd = resolveWorkingDirectory(cwd);
        List<String> commandArgv = resolveShellCommand(shell);
        String effectiveTitle = (title == null || title.isBlank())
                ? Path.of(commandArgv.get(0)).getFileName().toString()
                : title.trim();

        boolean wantHeaded = Boolean.TRUE.equals(headed);
        boolean wantTmux = wantHeaded
                || (requestedBackend != null && "tmux".equalsIgnoreCase(requestedBackend.trim()));

        if (!windowsFallbackMode && wantTmux && isTmuxAvailable()) {
            String shortId = UUID.randomUUID().toString().substring(0, 8);
            String cleanSlug = effectiveTitle.replaceAll("[^a-zA-Z0-9_-]", "");
            if (cleanSlug.isEmpty()) cleanSlug = "rog";
            if (cleanSlug.length() > 14) cleanSlug = cleanSlug.substring(0, 14);
            String tmuxName = (wantHeaded ? "headed-" : "headless-") + cleanSlug + "-" + shortId;

            ManagedSession session;
            synchronized (spawnLock) {
                List<String> createCmd = new ArrayList<>(buildTmuxCommand(
                        "new-session", "-d",
                        "-s", tmuxName,
                        "-c", resolvedCwd,
                        "-x", Integer.toString(safeCols),
                        "-y", Integer.toString(safeRows)));
                createCmd.addAll(commandArgv);
                ProcessBuilder createPb = new ProcessBuilder(createCmd);
                createPb.directory(Path.of(resolvedCwd).toFile());
                createPb.environment().put("TERM", "xterm-256color");
                createPb.environment().put("COLORTERM", "truecolor");
                createPb.environment().put("ROGTERM_MANAGED_PTY", "1");
                createPb.redirectErrorStream(true);
                Process createProc = createPb.start();
                boolean createdOk = false;
                try {
                    if (createProc.waitFor(3_000, TimeUnit.MILLISECONDS)) {
                        createdOk = (createProc.exitValue() == 0);
                    } else {
                        createProc.destroyForcibly();
                    }
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }

                if (createdOk) {
                    configureTmuxSessionErgonomicsQuietly(tmuxName, !wantHeaded);
                    List<String> attachCmd = buildTmuxCommand("attach-session", "-t", tmuxName);
                    String badge = wantHeaded ? "headed" : "headless";
                    String kind = wantHeaded ? "headed" : "headless";
                    session = spawnManagedSession(
                            effectiveTitle, effectiveTitle, resolvedCwd, safeCols, safeRows, badge, tmuxName, kind, attachCmd);
                    long panePid = queryTmuxPanePidQuietly(tmuxName);
                    if (panePid > 0L) {
                        session.updateRootShellPid(panePid);
                    }
                    attachedTmuxSessionIds.put(tmuxName, session.sessionId);
                } else {
                    session = null;
                }
            }

            if (session != null) {
                notifyNewSessionAndListChanged(session.sessionId);
                if (wantHeaded) {
                    launchDesktopGuiTerminalAsync(effectiveTitle, resolvedCwd, tmuxName);
                }
                return session.toSummary();
            }
        }

        // Fallback (or explicit raw headless PTY when tmux is not requested/installed)
        String fallbackBadge = wantHeaded ? "pty" : "headless";
        ManagedSession session = spawnManagedSession(
                effectiveTitle, effectiveTitle, resolvedCwd, safeCols, safeRows, fallbackBadge, null, "pty", commandArgv);
        notifyNewSessionAndListChanged(session.sessionId);
        return session.toSummary();
    }

    private void configureTmuxSessionErgonomicsQuietly(String tmuxName, boolean enableMouseForHeadless) {
        List<String[]> opts = new ArrayList<>(3);
        if (enableMouseForHeadless) {
            opts.add(new String[]{"set-option", "-t", tmuxName, "mouse", "on"});
        }
        opts.add(new String[]{"set-option", "-t", tmuxName, "window-size", "latest"});
        opts.add(new String[]{"set-option", "-t", tmuxName, "history-limit", "20000"});
        for (String[] opt : opts) {
            try {
                Process p = new ProcessBuilder(buildTmuxCommand(opt)).redirectErrorStream(true).start();
                p.waitFor(600, TimeUnit.MILLISECONDS);
            } catch (Exception ignored) {
            }
        }
    }

    private void launchDesktopGuiTerminalAsync(String title, String cwd, String tmuxName) {
        Thread launcher = new Thread(() -> {
            try {
                java.util.Map<String, String> guiEnv = discoverActiveDesktopSessionEnv();
                if (!guiEnv.containsKey("DISPLAY") && !guiEnv.containsKey("WAYLAND_DISPLAY")) {
                    return; // Desktop monitor currently logged out / headless boot
                }
                String windowTitle = title + " [ROG Pocket Term]";
                String[] attachArgv = buildTmuxCommand("attach-session", "-t", tmuxName).toArray(new String[0]);

                List<List<String>> candidates = new ArrayList<>();
                if (isBinaryOnPath("gnome-terminal")) {
                    List<String> c = new ArrayList<>(List.of(
                            "gnome-terminal", "--title=" + windowTitle, "--working-directory=" + cwd, "--"));
                    c.addAll(Arrays.asList(attachArgv));
                    candidates.add(c);
                }
                if (isBinaryOnPath("xfce4-terminal")) {
                    candidates.add(List.of(
                            "xfce4-terminal", "--title=" + windowTitle, "--working-directory=" + cwd,
                            "-x", "tmux", "attach-session", "-t", tmuxName));
                }
                if (isBinaryOnPath("mate-terminal")) {
                    candidates.add(List.of(
                            "mate-terminal", "--title=" + windowTitle, "--working-directory=" + cwd,
                            "-x", "tmux", "attach-session", "-t", tmuxName));
                }
                if (isBinaryOnPath("konsole")) {
                    List<String> c = new ArrayList<>(List.of("konsole", "--workdir", cwd, "-e"));
                    c.addAll(Arrays.asList(attachArgv));
                    candidates.add(c);
                }
                if (isBinaryOnPath("kitty")) {
                    List<String> c = new ArrayList<>(List.of("kitty", "--title", windowTitle, "--directory", cwd));
                    c.addAll(Arrays.asList(attachArgv));
                    candidates.add(c);
                }
                if (isBinaryOnPath("alacritty")) {
                    List<String> c = new ArrayList<>(List.of("alacritty", "--title", windowTitle, "--working-directory", cwd, "-e"));
                    c.addAll(Arrays.asList(attachArgv));
                    candidates.add(c);
                }
                if (isBinaryOnPath("x-terminal-emulator")) {
                    List<String> c = new ArrayList<>(List.of("x-terminal-emulator", "-e"));
                    c.addAll(Arrays.asList(attachArgv));
                    candidates.add(c);
                }
                if (isBinaryOnPath("xterm")) {
                    List<String> c = new ArrayList<>(List.of("xterm", "-T", windowTitle, "-e"));
                    c.addAll(Arrays.asList(attachArgv));
                    candidates.add(c);
                }

                for (List<String> cmd : candidates) {
                    try {
                        ProcessBuilder pb = new ProcessBuilder(cmd);
                        pb.directory(Path.of(cwd).toFile());
                        pb.environment().putAll(guiEnv);
                        pb.redirectErrorStream(true);
                        Process proc = pb.start();
                        boolean exitedQuick = proc.waitFor(600, TimeUnit.MILLISECONDS);
                        if (!exitedQuick || proc.exitValue() == 0) {
                            return;
                        }
                    } catch (Exception ignored) {
                    }
                }
            } catch (Exception ignored) {
            }
        }, "rogterm-gui-window-launcher");
        launcher.setDaemon(true);
        launcher.start();
    }

    private static boolean isBinaryOnPath(String bin) {
        String pathEnv = System.getenv("PATH");
        String search = (pathEnv == null || pathEnv.isBlank())
                ? "/usr/local/bin:/usr/bin:/bin"
                : pathEnv + ":/usr/local/bin:/usr/bin:/bin";
        for (String dir : search.split(":")) {
            if (!dir.isEmpty() && Files.isExecutable(Path.of(dir, bin))) {
                return true;
            }
        }
        return false;
    }

    private static java.util.Map<String, String> discoverActiveDesktopSessionEnv() {
        java.util.Map<String, String> result = new java.util.LinkedHashMap<>();
        for (String k : List.of("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")) {
            String v = System.getenv(k);
            if (v != null && !v.isBlank()) {
                result.put(k, v);
            }
        }

        List<String> desktopCommMarkers = List.of(
                "cinnamon", "gnome-shell", "xfce4-session", "plasmashell", "mate-session", "lxsession", "sway", "Hyprland");
        try (java.util.stream.Stream<Path> procDirs = Files.list(Path.of("/proc"))) {
            for (Path p : procDirs.toList()) {
                String pidStr = p.getFileName().toString();
                if (!pidStr.chars().allMatch(Character::isDigit)) continue;
                Path commPath = p.resolve("comm");
                Path envPath = p.resolve("environ");
                if (!Files.isReadable(commPath) || !Files.isReadable(envPath)) continue;
                String comm = Files.readString(commPath, StandardCharsets.UTF_8).trim();
                boolean match = false;
                for (String marker : desktopCommMarkers) {
                    if (comm.contains(marker)) {
                        match = true;
                        break;
                    }
                }
                if (!match) continue;
                byte[] rawEnv = Files.readAllBytes(envPath);
                int start = 0;
                for (int i = 0; i < rawEnv.length; i++) {
                    if (rawEnv[i] == 0) {
                        String entry = new String(rawEnv, start, i - start, StandardCharsets.UTF_8);
                        int eq = entry.indexOf('=');
                        if (eq > 0) {
                            String key = entry.substring(0, eq);
                            String val = entry.substring(eq + 1);
                            if (!val.isBlank() && List.of(
                                    "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
                                    "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "XDG_CURRENT_DESKTOP").contains(key)) {
                                result.putIfAbsent(key, val);
                            }
                        }
                        start = i + 1;
                    }
                }
                if (result.containsKey("DISPLAY") || result.containsKey("WAYLAND_DISPLAY")) {
                    break;
                }
            }
        } catch (Exception ignored) {
        }

        if (!result.containsKey("DISPLAY")) {
            for (String xnum : List.of("0", "1")) {
                if (Files.exists(Path.of("/tmp/.X11-unix/X" + xnum))) {
                    result.put("DISPLAY", ":" + xnum);
                    break;
                }
            }
        }
        String home = System.getProperty("user.home", "");
        if (!result.containsKey("XAUTHORITY") && !home.isBlank() && Files.isReadable(Path.of(home, ".Xauthority"))) {
            result.put("XAUTHORITY", Path.of(home, ".Xauthority").toString());
        }
        try {
            Process idProc = new ProcessBuilder("id", "-u").start();
            if (idProc.waitFor(500, TimeUnit.MILLISECONDS) && idProc.exitValue() == 0) {
                String uid = new String(idProc.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
                if (!uid.isEmpty()) {
                    Path runtimeDir = Path.of("/run/user", uid);
                    if (Files.isDirectory(runtimeDir)) {
                        result.putIfAbsent("XDG_RUNTIME_DIR", runtimeDir.toString());
                        Path busPath = runtimeDir.resolve("bus");
                        if (Files.exists(busPath)) {
                            result.putIfAbsent("DBUS_SESSION_BUS_ADDRESS", "unix:path=" + busPath);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return result;
    }

    /**
     * Terminates an active session cleanly (or forcefully when {@code force == true}).
     */
    public boolean stopSession(String id, boolean force) {
        Objects.requireNonNull(id, "id must not be null");
        ManagedSession session = sessionsById.remove(id);
        if (session == null) {
            return false;
        }
        session.markStopRequested();
        if (session.tmuxSessionName != null) {
            attachedTmuxSessionIds.remove(session.tmuxSessionName, id);
            if (force) {
                detachedTmuxNames.remove(session.tmuxSessionName);
                killTmuxServerSession(session.tmuxSessionName);
            } else {
                detachedTmuxNames.add(session.tmuxSessionName);
            }
        }
        session.terminate(force);
        broadcastSessionListChanged();
        return true;
    }

    /**
     * Sends raw terminal stdin bytes (including {@code \x03}, {@code \x04}, {@code \x1a}, ANSI escapes)
     * to the session's PTY master.
     */
    public void sendInput(String id, byte[] bytes) throws IOException {
        Objects.requireNonNull(bytes, "bytes must not be null");
        if (bytes.length == 0) {
            return;
        }
        ManagedSession session = requireActiveSession(id);
        session.writeInput(bytes);
    }

    /**
     * Delivers a named POSIX signal ({@code SIGINT}, {@code SIGTERM}, {@code SIGHUP}, {@code SIGKILL},
     * {@code SIGTSTP}, {@code SIGCONT}, {@code SIGQUIT}) to the foreground PTY process group.
     */
    public void sendSignal(String id, String signalName) throws IOException {
        ManagedSession session = requireActiveSession(id);
        int posixSignal = parsePosixSignalNumber(signalName);
        session.writeSignal(posixSignal);
    }

    /**
     * Resizes the session's kernel PTY window dimensions via {@code ioctl(TIOCSWINSZ)}.
     */
    public void resizeSession(String id, int cols, int rows) throws IOException {
        int safeCols = Math.max(20, clampDimension(cols, 80, 1000));
        int safeRows = Math.max(5, clampDimension(rows, 24, 500));
        ManagedSession session = requireActiveSession(id);
        if (session.resize(safeCols, safeRows)) {
            broadcastSessionListChanged();
        }
    }

    /**
     * Lists all active PTY and auto-attached {@code tmux} sessions (polling {@code tmux} immediately
     * if available).
     */
    public void releaseMobileSizeConstraint(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null && session.isAlive()) {
            if (session.releaseMobileSizeConstraint() && !closed.get()) {
                try {
                    scheduler.schedule(
                            () -> {
                                if (!closed.get()) {
                                    listSessions(true);
                                    broadcastSessionListChanged();
                                }
                            },
                            150L,
                            TimeUnit.MILLISECONDS);
                } catch (java.util.concurrent.RejectedExecutionException ignored) {
                }
            }
        }
    }

    private static final long DISCOVERY_MIN_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(350);

    public List<SessionSummary> listSessions() {
        return listSessions(false);
    }

    public List<SessionSummary> listSessions(boolean forceDiscovery) {
        if (enableTmuxDiscovery && !closed.get()) {
            long sinceLastNanos = System.nanoTime() - lastDiscoveryFinishNanos;
            if (forceDiscovery || !initialDiscoveryCompleted || sinceLastNanos > DISCOVERY_MIN_INTERVAL_NANOS) {
                discoverAndAttachTmuxSessionsSafe();
            }
        }
        return snapshotSummariesInternal();
    }

    public boolean subscribeWithReplay(String sessionId, SessionOutputListener listener) {
        return subscribeWithTailReplay(sessionId, SCROLLBACK_BUFFER_BYTES, listener);
    }

    public boolean subscribeWithTailReplay(String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        return subscribeWithTailReplayOutcome(sessionId, maxReplayBytes, listener).subscribed();
    }

    public SubscribeReplayOutcome subscribeWithTailReplayOutcome(
            String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false);
        }
        boolean truncated = session.subscribeAndReplay(listener, maxReplayBytes);
        return new SubscribeReplayOutcome(true, truncated);
    }

    /**
     * Replays the current 2 MiB scrollback buffer for {@code sessionId} to {@code listener}
     * without adding a duplicate live subscription.
     */
    public boolean replayScrollbackOnly(String sessionId, SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return false;
        }
        session.replayOnly(listener);
        return true;
    }

    public void unsubscribeAll(SessionOutputListener listener) {
        if (listener == null) {
            return;
        }
        for (ManagedSession session : sessionsById.values()) {
            session.unsubscribe(listener);
        }
    }

    public byte[] snapshotScrollback(String sessionId) {
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new byte[0];
        }
        return session.snapshotScrollback();
    }

    public List<String> listSessionIds() {
        return List.copyOf(sessionsById.keySet());
    }

    public long currentOutputWatermark(String sessionId) {
        if (sessionId == null) {
            return 0L;
        }
        ManagedSession session = sessionsById.get(sessionId);
        return session == null ? 0L : session.currentOutputWatermark();
    }

    void captureQuietWatermarkAtomically(String sessionId, LongConsumer underOutputLock) {
        if (sessionId == null || underOutputLock == null) {
            return;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            session.captureQuietWatermark(underOutputLock);
        }
    }

    public boolean subscribeQuietWithoutReplay(String sessionId, SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return false;
        }
        session.subscribeWithoutReplay(listener);
        return true;
    }

    public void resumeClientFromQuietWatermark(
            String sessionId,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        resumeClientFromQuietWatermark(sessionId, watermark, maxTailBytes, null, consumer);
    }

    boolean isSessionAliveOrRetained(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return false;
        }
        if (sessionsById.containsKey(sessionId)) {
            return true;
        }
        return getRecentExitedScrollback(sessionId, System.currentTimeMillis()) != null;
    }

    private void recordExitedSessionScrollback(
            String sessionId,
            byte[] tailBytes,
            long totalBytesWritten,
            byte[] modeHealPrefix,
            long nowMillis) {
        if (closed.get() || sessionId == null) {
            return;
        }
        synchronized (exitedSnapshotLock) {
            pruneExpiredExitedScrollbacksLocked(nowMillis);
            ExitedScrollbackSnapshot snap = new ExitedScrollbackSnapshot(
                    sessionId,
                    tailBytes != null ? tailBytes : new byte[0],
                    totalBytesWritten,
                    modeHealPrefix != null ? modeHealPrefix : new byte[0],
                    nowMillis);
            recentlyExitedScrollbacks.put(sessionId, snap);
            recentlyExitedOrder.remove(sessionId);
            recentlyExitedOrder.addLast(sessionId);
            while (recentlyExitedOrder.size() > MAX_RECENT_EXITED_SESSIONS) {
                String oldest = recentlyExitedOrder.pollFirst();
                if (oldest != null) {
                    recentlyExitedScrollbacks.remove(oldest);
                }
            }
        }
    }

    private ExitedScrollbackSnapshot getRecentExitedScrollback(String sessionId, long nowMillis) {
        ExitedScrollbackSnapshot snap = recentlyExitedScrollbacks.get(sessionId);
        if (snap == null) {
            return null;
        }
        if ((nowMillis - snap.exitedAtMillis()) > RECENT_EXITED_SCROLLBACK_TTL_MS) {
            synchronized (exitedSnapshotLock) {
                pruneExpiredExitedScrollbacksLocked(nowMillis);
            }
            return null;
        }
        return snap;
    }

    private void pruneExpiredExitedScrollbacksLocked(long nowMillis) {
        java.util.Iterator<String> it = recentlyExitedOrder.iterator();
        while (it.hasNext()) {
            String sid = it.next();
            ExitedScrollbackSnapshot s = recentlyExitedScrollbacks.get(sid);
            if (s == null || (nowMillis - s.exitedAtMillis()) > RECENT_EXITED_SCROLLBACK_TTL_MS) {
                it.remove();
                recentlyExitedScrollbacks.remove(sid);
            }
        }
    }

    private static void resumeFromExitedSnapshot(
            ExitedScrollbackSnapshot snap,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        long currentTotal = snap.totalBytesWritten();
        byte[] retained = snap.tailBytes();
        int retainedSize = retained.length;
        long earliestRetained = currentTotal - retainedSize;
        int safeCap = maxTailBytes > 0 ? maxTailBytes : INITIAL_TAIL_REPLAY_BYTES;

        if (watermark >= 0L && currentTotal == watermark) {
            consumer.onCatchup(new byte[0], false, false, true);
            return;
        }
        if (watermark >= 0L && watermark >= earliestRetained && (currentTotal - watermark) <= safeCap) {
            int deltaLen = (int) (currentTotal - watermark);
            int sliceStart = (int) (watermark - earliestRetained);
            for (int off = 0; off < deltaLen; off += REPLAY_CHUNK_BYTES) {
                int end = Math.min(deltaLen, off + REPLAY_CHUNK_BYTES);
                consumer.onCatchup(
                        Arrays.copyOfRange(retained, sliceStart + off, sliceStart + end),
                        false,
                        false,
                        false);
            }
            consumer.onCatchup(new byte[0], false, false, true);
            return;
        }
        if (retainedSize == 0) {
            consumer.onCatchup(new byte[0], false, false, true);
            return;
        }
        boolean truncated = (watermark >= 0L)
                ? ((currentTotal - watermark) > safeCap || watermark < earliestRetained)
                : (retainedSize > safeCap);
        byte[] healPrefix = truncated ? snap.modeHealPrefix() : new byte[0];
        int tailBudget = truncated ? Math.max(1, safeCap - healPrefix.length) : safeCap;
        int rawStartIdx = (retainedSize > tailBudget) ? (retainedSize - tailBudget) : 0;
        if (truncated) {
            while (rawStartIdx < retainedSize && (retained[rawStartIdx] & 0xC0) == 0x80) {
                rawStartIdx++;
            }
        }
        int payloadLen = Math.max(0, retainedSize - rawStartIdx);
        byte[] replayBuf = new byte[healPrefix.length + payloadLen];
        if (healPrefix.length > 0) {
            System.arraycopy(healPrefix, 0, replayBuf, 0, healPrefix.length);
        }
        if (payloadLen > 0) {
            System.arraycopy(retained, rawStartIdx, replayBuf, healPrefix.length, payloadLen);
        }
        for (int off = 0; off < replayBuf.length; off += REPLAY_CHUNK_BYTES) {
            int end = Math.min(replayBuf.length, off + REPLAY_CHUNK_BYTES);
            consumer.onCatchup(Arrays.copyOfRange(replayBuf, off, end), true, truncated, false);
        }
        consumer.onCatchup(new byte[0], false, truncated, true);
    }

    boolean resumeClientFromQuietWatermark(
            String sessionId,
            long watermark,
            int maxTailBytes,
            SessionOutputListener ensureSubscribedListener,
            QuietResumeConsumer consumer) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(consumer, "consumer must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            session.resumeFromQuietWatermark(watermark, maxTailBytes, ensureSubscribedListener, consumer);
            return true;
        }
        ExitedScrollbackSnapshot exited = getRecentExitedScrollback(sessionId, System.currentTimeMillis());
        if (exited == null) {
            return false;
        }
        resumeFromExitedSnapshot(exited, watermark, maxTailBytes, consumer);
        return true;
    }

    public void evaluateAllSessionsDetectorsSafe() {
        if (closed.get()) {
            return;
        }
        long now = System.currentTimeMillis();
        boolean anyStateChanged = false;
        List<WsEnvelope> alerts = null;

        for (ManagedSession session : sessionsById.values()) {
            if (!session.isAlive()) {
                continue;
            }
            try {
                WsEnvelope maybeAlert = session.evaluateStateDetectorTick(now);
                if (session.consumeSummaryDirtyFlag()) {
                    anyStateChanged = true;
                }
                if (maybeAlert != null) {
                    if (alerts == null) {
                        alerts = new ArrayList<>(2);
                    }
                    alerts.add(maybeAlert);
                }
            } catch (Exception ignored) {
            }
        }

        if (anyStateChanged) {
            broadcastSessionListChanged();
        }
        if (alerts != null && !sessionAlertListeners.isEmpty()) {
            for (WsEnvelope alert : alerts) {
                for (SessionAlertListener listener : sessionAlertListeners) {
                    listener.onAlert(alert);
                }
            }
        }
    }

    boolean updateSessionTitleForTesting(String sessionId, String newTitle) {
        ManagedSession s = sessionsById.get(sessionId);
        if (s == null) {
            return false;
        }
        s.title = newTitle;
        broadcastSessionListChanged();
        return true;
    }

    boolean forceActivityStateTransitionForTesting(String sessionId, String newActivityState, String activeCmd) {
        ManagedSession s = sessionsById.get(sessionId);
        if (s == null) {
            return false;
        }
        s.activityState = newActivityState;
        if (activeCmd != null) {
            s.activeCommand = activeCmd;
        }
        broadcastSessionListChanged();
        return true;
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        scheduler.shutdownNow();
        List<String> ids = new ArrayList<>(sessionsById.keySet());
        for (String id : ids) {
            ManagedSession s = sessionsById.remove(id);
            if (s != null) {
                s.terminate(true);
            }
        }
        attachedTmuxSessionIds.clear();
        synchronized (exitedSnapshotLock) {
            recentlyExitedScrollbacks.clear();
            recentlyExitedOrder.clear();
        }
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("PtySessionManager is closed");
        }
    }

    private ManagedSession requireActiveSession(String id) {
        Objects.requireNonNull(id, "sessionId must not be null");
        ManagedSession session = sessionsById.get(id);
        if (session == null || !session.isAlive()) {
            throw new NoSuchElementException("Unknown or terminated PTY session: " + id);
        }
        return session;
    }

    private ManagedSession spawnManagedSession(
            String baseTitle,
            String initialDisplayTitle,
            String resolvedCwd,
            int cols,
            int rows,
            String backend,
            String tmuxSessionName,
            String sessionKind,
            List<String> targetCommandArgv) throws IOException {
        String sessionId = UUID.randomUUID().toString();
        List<String> launchArgv;
        boolean usesFramedBridge;

        if (!windowsFallbackMode && tmuxSessionName != null) {
            launchArgv = new ArrayList<>(10);
            launchArgv.add("python3");
            launchArgv.add("-u");
            launchArgv.add("-c");
            launchArgv.add(PYTHON_TMUX_RAW_BRIDGE);
            launchArgv.add(Integer.toString(cols));
            launchArgv.add(Integer.toString(rows));
            launchArgv.add(resolvedCwd);
            launchArgv.add(tmuxSocketName == null ? "" : tmuxSocketName);
            launchArgv.add(tmuxSessionName);
            launchArgv.add(sessionKind == null ? "external" : sessionKind);
            usesFramedBridge = true;
        } else if (!windowsFallbackMode) {
            launchArgv = new ArrayList<>(5 + targetCommandArgv.size());
            launchArgv.add("python3");
            launchArgv.add("-u");
            launchArgv.add("-c");
            launchArgv.add(PYTHON_POSIX_PTY_BRIDGE);
            launchArgv.add(Integer.toString(cols));
            launchArgv.add(Integer.toString(rows));
            launchArgv.add(resolvedCwd);
            launchArgv.addAll(targetCommandArgv);
            usesFramedBridge = true;
        } else {
            launchArgv = new ArrayList<>(targetCommandArgv);
            usesFramedBridge = false;
        }

        ProcessBuilder pb = new ProcessBuilder(launchArgv);
        pb.directory(Path.of(resolvedCwd).toFile());
        Map<String, String> env = pb.environment();
        env.put("TERM", "xterm-256color");
        env.put("COLORTERM", "truecolor");
        env.put("CHAOS_TERM_SESSION_ID", sessionId);
        env.put(HookSignalReader.ENV_SIGNALS_DIR, hookSignalReader.signalsDirectory().toString());
        if (windowsFallbackMode) {
            pb.redirectErrorStream(true);
        }

        Process process = pb.start();
        ManagedSession managed = new ManagedSession(
                sessionId,
                baseTitle,
                initialDisplayTitle,
                resolvedCwd,
                cols,
                rows,
                backend,
                tmuxSessionName,
                process,
                usesFramedBridge);
        sessionsById.put(sessionId, managed);
        managed.startOutputPump();
        return managed;
    }

    private static String classifyTmuxSessionKind(String sessionName) {
        if (sessionName.startsWith("rog-desk-")) {
            return "desk";
        }
        if (sessionName.startsWith("headed-")) {
            return "headed";
        }
        if (sessionName.startsWith("headless-")) {
            return "headless";
        }
        return "external";
    }

    private static String folderBasename(String cwdPath) {
        if (cwdPath == null || cwdPath.isBlank()) {
            return "~";
        }
        String norm = cwdPath.trim();
        if ("/".equals(norm)) {
            return "/";
        }
        try {
            Path p = Path.of(norm);
            Path fn = p.getFileName();
            if (fn != null && !fn.toString().isBlank()) {
                return fn.toString();
            }
        } catch (Exception ignored) {
        }
        int slash = norm.lastIndexOf('/');
        return (slash >= 0 && slash + 1 < norm.length()) ? norm.substring(slash + 1) : norm;
    }

    private static String parseDeskTimestampLabel(String sessionName, long createdEpochSec) {
        if (sessionName.startsWith("rog-desk-")) {
            String rest = sessionName.substring("rog-desk-".length());
            if (rest.length() >= 6
                    && Character.isDigit(rest.charAt(0))
                    && Character.isDigit(rest.charAt(1))
                    && Character.isDigit(rest.charAt(2))
                    && Character.isDigit(rest.charAt(3))) {
                return rest.substring(0, 2) + ":" + rest.substring(2, 4);
            }
        }
        if (createdEpochSec > 0L) {
            try {
                return DateTimeFormatter.ofPattern("HH:mm")
                        .withZone(ZoneId.systemDefault())
                        .format(Instant.ofEpochSecond(createdEpochSec));
            } catch (Exception ignored) {
            }
        }
        return "";
    }

    private String formatTmuxDisplayTitle(
            String sessionName,
            String baseTitle,
            String paneCommand,
            String resolvedCwd,
            long createdEpochSec) {
        String cmd = (paneCommand == null || paneCommand.isBlank()) ? "bash" : paneCommand.trim();
        String folder = folderBasename(resolvedCwd);
        if (sessionName.startsWith("rog-desk-")) {
            int ord = tmuxOrdinals.computeIfAbsent(sessionName, k -> deskOrdinalCounter.incrementAndGet());
            String hm = parseDeskTimestampLabel(sessionName, createdEpochSec);
            String suffix = hm.isEmpty() ? "" : (" (" + hm + ")");
            return "desk #" + ord + " · " + cmd + " — " + folder + suffix;
        }
        if (sessionName.startsWith("headed-") || sessionName.startsWith("headless-")) {
            String cleanBase = (baseTitle == null || baseTitle.isBlank()) ? sessionName : baseTitle.trim();
            return cleanBase + " · " + cmd + " — " + folder;
        }
        return sessionName + " · " + cmd + " — " + folder;
    }

    private void discoverAndAttachTmuxSessionsSafe() {
        if (closed.get() || !enableTmuxDiscovery || !isTmuxAvailable()) {
            return;
        }
        synchronized (discoveryLock) {
            if (closed.get()) {
                return;
            }
            List<String> listCmd = buildTmuxCommand(
                    "list-sessions",
                    "-F",
                    "#{session_name}\t#{pane_current_path}\t#{pane_current_command}\t#{window_width}\t#{window_height}\t#{session_attached}\t#{session_created}\t#{session_path}\t#{pane_pid}");
            ProcessBuilder pb = new ProcessBuilder(listCmd);
            pb.redirectErrorStream(true);
            final String output;
            try {
                Process proc = pb.start();
                byte[] raw;
                try (InputStream in = proc.getInputStream()) {
                    if (!proc.waitFor(1500, TimeUnit.MILLISECONDS)) {
                        proc.destroyForcibly();
                        return;
                    }
                    raw = in.readAllBytes();
                }
                if (proc.exitValue() != 0) {
                    detachedTmuxNames.clear();
                    initialDiscoveryCompleted = true;
                    lastDiscoveryFinishNanos = System.nanoTime();
                    return;
                }
                output = new String(raw, StandardCharsets.UTF_8);
            } catch (IOException | InterruptedException e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                return;
            }

            List<String> liveTmuxNames = new ArrayList<>();
            List<String> newlyAttachedIds = new ArrayList<>();
            boolean anyMetadataUpdated = false;

            for (String line : output.split("\\R")) {
                if (line.isBlank()) {
                    continue;
                }
                String[] parts = line.split("\t", -1);
                String sessionName = parts[0].trim();
                if (sessionName.isEmpty() || !isSafeTmuxSessionName(sessionName)) {
                    continue;
                }
                liveTmuxNames.add(sessionName);
                if (detachedTmuxNames.contains(sessionName)) {
                    continue;
                }
                String panePath = (parts.length >= 2) ? parts[1].trim() : "";
                String fallbackSessPath = (parts.length >= 8) ? parts[7].trim() : "";
                String rawPath = !panePath.isEmpty() ? panePath : fallbackSessPath;
                String paneCmd = (parts.length >= 3) ? parts[2].trim() : "bash";
                int liveCols = (parts.length >= 4) ? parsePositiveIntOrDefault(parts[3].trim(), 100) : 100;
                int liveRows = (parts.length >= 5) ? parsePositiveIntOrDefault(parts[4].trim(), 32) : 32;
                long createdSec = (parts.length >= 7) ? parsePositiveLongOrDefault(parts[6].trim(), 0L) : 0L;
                long panePid = (parts.length >= 9) ? parsePositiveLongOrDefault(parts[8].trim(), 0L) : 0L;

                int safeCols = Math.max(20, clampDimension(liveCols, 100, 1000));
                int safeRows = Math.max(5, clampDimension(liveRows, 32, 500));
                String resolvedCwd = resolveWorkingDirectory(rawPath);

                String existingId = attachedTmuxSessionIds.get(sessionName);
                if (existingId != null) {
                    ManagedSession existing = sessionsById.get(existingId);
                    if (existing != null && existing.isAlive()) {
                        if (panePid > 0L) {
                            existing.updateRootShellPid(panePid);
                        }
                        String nextTitle = formatTmuxDisplayTitle(
                                sessionName, existing.baseTitle, paneCmd, resolvedCwd, createdSec);
                        if (existing.updateLiveTmuxMetadata(nextTitle, resolvedCwd, safeCols, safeRows)) {
                            anyMetadataUpdated = true;
                        }
                        continue;
                    }
                    attachedTmuxSessionIds.remove(sessionName, existingId);
                }

                String kind = classifyTmuxSessionKind(sessionName);
                configureTmuxSessionErgonomicsQuietly(sessionName, "headless".equals(kind));
                String displayTitle = formatTmuxDisplayTitle(
                        sessionName, sessionName, paneCmd, resolvedCwd, createdSec);
                String badge = "desk".equals(kind) ? "desk" : ("headed".equals(kind) ? "headed" : ("headless".equals(kind) ? "headless" : "tmux"));
                List<String> attachCmd = buildTmuxCommand("attach-session", "-f", "ignore-size", "-t", sessionName);
                try {
                    ManagedSession attached = spawnManagedSession(
                            sessionName,
                            displayTitle,
                            resolvedCwd,
                            safeCols,
                            safeRows,
                            badge,
                            sessionName,
                            kind,
                            attachCmd);
                    if (panePid > 0L) {
                        attached.updateRootShellPid(panePid);
                    }
                    attachedTmuxSessionIds.put(sessionName, attached.sessionId);
                    newlyAttachedIds.add(attached.sessionId);
                } catch (IOException ignored) {
                }
            }

            detachedTmuxNames.retainAll(liveTmuxNames);
            tmuxOrdinals.keySet().retainAll(liveTmuxNames);
            initialDiscoveryCompleted = true;
            lastDiscoveryFinishNanos = System.nanoTime();

            if (!newlyAttachedIds.isEmpty() || anyMetadataUpdated) {
                broadcastSessionListChanged();
                for (String newId : newlyAttachedIds) {
                    for (Consumer<String> listener : newSessionListeners) {
                        listener.accept(newId);
                    }
                }
            }
        }
    }

    private long queryTmuxPanePidQuietly(String tmuxName) {
        if (tmuxName == null || windowsFallbackMode || !isTmuxAvailable()) {
            return 0L;
        }
        try {
            Process proc = new ProcessBuilder(buildTmuxCommand("display-message", "-p", "-t", tmuxName, "#{pane_pid}"))
                    .redirectErrorStream(true)
                    .start();
            byte[] raw;
            try (InputStream in = proc.getInputStream()) {
                if (!proc.waitFor(800, TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly();
                    return 0L;
                }
                raw = in.readAllBytes();
            }
            if (proc.exitValue() == 0) {
                return parsePositiveLongOrDefault(new String(raw, StandardCharsets.UTF_8).trim(), 0L);
            }
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
        return 0L;
    }

    private static long parsePositiveLongOrDefault(String s, long fallback) {
        if (s == null || s.isEmpty()) {
            return fallback;
        }
        try {
            long val = Long.parseLong(s);
            return val > 0L ? val : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parsePositiveIntOrDefault(String s, int fallback) {
        if (s == null || s.isEmpty()) {
            return fallback;
        }
        try {
            int val = Integer.parseInt(s);
            return val > 0 ? val : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private void runShortTmuxCleanupCommandQuietly(String... args) {
        try {
            Process proc = new ProcessBuilder(buildTmuxCommand(args))
                    .redirectErrorStream(true)
                    .start();
            try (InputStream in = proc.getInputStream()) {
                if (!proc.waitFor(500, TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly();
                    return;
                }
                in.readAllBytes();
            }
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void detachTmuxPipePaneQuietly(String tmuxName) {
        if (tmuxName == null || windowsFallbackMode || !isTmuxAvailable()) {
            return;
        }
        try {
            Process hasProc = new ProcessBuilder(buildTmuxCommand("has-session", "-t", tmuxName))
                    .redirectErrorStream(true)
                    .start();
            try (InputStream in = hasProc.getInputStream()) {
                if (!hasProc.waitFor(500, TimeUnit.MILLISECONDS)) {
                    hasProc.destroyForcibly();
                    return;
                }
                in.readAllBytes();
            }
            if (hasProc.exitValue() != 0) {
                return;
            }
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return;
        }

        runShortTmuxCleanupCommandQuietly("pipe-pane", "-t", tmuxName);
        runShortTmuxCleanupCommandQuietly("set-hook", "-u", "-t", tmuxName, "pane-died");
        runShortTmuxCleanupCommandQuietly("set-option", "-u", "-t", tmuxName, "remain-on-exit");
        runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", tmuxName, "remain-on-exit");

        try {
            Process lp = new ProcessBuilder(buildTmuxCommand("list-panes", "-s", "-t", tmuxName, "-F", "#{pane_id}"))
                    .redirectErrorStream(true)
                    .start();
            byte[] raw;
            try (InputStream in = lp.getInputStream()) {
                if (!lp.waitFor(500, TimeUnit.MILLISECONDS)) {
                    lp.destroyForcibly();
                    return;
                }
                raw = in.readAllBytes();
            }
            if (lp.exitValue() == 0) {
                for (String ln : new String(raw, StandardCharsets.UTF_8).split("\\R")) {
                    String pid = ln.trim();
                    if (pid.startsWith("%")) {
                        runShortTmuxCleanupCommandQuietly("pipe-pane", "-t", pid);
                        runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", pid, "remain-on-exit");
                    }
                }
            }
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void killTmuxServerSession(String tmuxName) {
        if (windowsFallbackMode || !isTmuxAvailable()) {
            return;
        }
        ProcessBuilder pb = new ProcessBuilder(buildTmuxCommand("kill-session", "-t", tmuxName));
        pb.redirectErrorStream(true);
        try {
            Process proc = pb.start();
            if (!proc.waitFor(1500, TimeUnit.MILLISECONDS)) {
                proc.destroyForcibly();
            }
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private List<String> buildTmuxCommand(String... args) {
        List<String> cmd = new ArrayList<>(args.length + 3);
        cmd.add("tmux");
        if (tmuxSocketName != null) {
            cmd.add("-L");
            cmd.add(tmuxSocketName);
        }
        cmd.addAll(Arrays.asList(args));
        return cmd;
    }

    private boolean isTmuxAvailable() {
        if (Boolean.TRUE.equals(tmuxBinaryAvailable)) {
            return true;
        }
        ProcessBuilder pb = new ProcessBuilder(List.of("tmux", "-V"));
        pb.redirectErrorStream(true);
        try {
            Process proc = pb.start();
            try (InputStream in = proc.getInputStream()) {
                if (!proc.waitFor(1500, TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly();
                    tmuxBinaryAvailable = Boolean.FALSE;
                    return false;
                }
                in.readAllBytes();
            }
            boolean ok = (proc.exitValue() == 0);
            tmuxBinaryAvailable = ok;
            return ok;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            tmuxBinaryAvailable = Boolean.FALSE;
            return false;
        }
    }

    static boolean isSafeTmuxSessionName(String name) {
        if (name == null || name.isBlank() || name.length() > 128 || name.charAt(0) == '-') {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return false;
            }
            if (c == '"' || c == '\'' || c == '`' || c == '$' || c == ';'
                    || c == '|' || c == '&' || c == '\\' || c == '<' || c == '>') {
                return false;
            }
        }
        return true;
    }

    private List<SessionSummary> snapshotSummariesInternal() {
        List<SessionSummary> list = new ArrayList<>(sessionsById.size());
        for (ManagedSession s : sessionsById.values()) {
            list.add(s.toSummary());
        }
        list.sort(Comparator.comparingLong(SessionSummary::createdEpochMillis)
                .thenComparing(SessionSummary::sessionId));
        return List.copyOf(list);
    }

    private void notifyNewSessionAndListChanged(String sessionId) {
        broadcastSessionListChanged();
        for (Consumer<String> listener : newSessionListeners) {
            listener.accept(sessionId);
        }
    }

    private void broadcastSessionListChanged() {
        if (closed.get() || sessionListListeners.isEmpty()) {
            return;
        }
        List<SessionSummary> snapshot = snapshotSummariesInternal();
        for (Consumer<List<SessionSummary>> listener : sessionListListeners) {
            listener.accept(snapshot);
        }
    }

    private List<String> resolveShellCommand(String requestedShell) {
        if (requestedShell != null && !requestedShell.isBlank()) {
            String trimmed = requestedShell.trim();
            if (!windowsFallbackMode && (trimmed.endsWith("/bash") || "bash".equals(trimmed))) {
                return List.of(trimmed, "--login", "-i");
            }
            return List.of(trimmed);
        }
        if (windowsFallbackMode) {
            return List.of("cmd.exe");
        }
        if (Files.isExecutable(Path.of("/bin/bash"))) {
            return List.of("/bin/bash", "--login", "-i");
        }
        return List.of("bash", "--login", "-i");
    }

    private static String resolveWorkingDirectory(String requestedCwd) {
        if (requestedCwd != null && !requestedCwd.isBlank()) {
            Path candidate = Path.of(requestedCwd.trim()).toAbsolutePath().normalize();
            if (Files.isDirectory(candidate)) {
                return candidate.toString();
            }
        }
        String home = System.getProperty("user.home", ".");
        Path homePath = Path.of(home).toAbsolutePath().normalize();
        if (Files.isDirectory(homePath)) {
            return homePath.toString();
        }
        return Path.of(".").toAbsolutePath().normalize().toString();
    }

    private static int clampDimension(int value, int defaultVal, int maxVal) {
        if (value <= 0) {
            return defaultVal;
        }
        return Math.min(value, maxVal);
    }

    private static int parsePosixSignalNumber(String signalName) {
        if (signalName == null || signalName.isBlank()) {
            throw new IllegalArgumentException("signalName must not be blank");
        }
        String norm = signalName.trim().toUpperCase(Locale.ROOT);
        if (!norm.startsWith("SIG")) {
            norm = "SIG" + norm;
        }
        return switch (norm) {
            case "SIGHUP" -> 1;
            case "SIGINT" -> 2;
            case "SIGQUIT" -> 3;
            case "SIGKILL" -> 9;
            case "SIGTERM" -> 15;
            case "SIGCONT" -> 18;
            case "SIGSTOP" -> 19;
            case "SIGTSTP" -> 20;
            case "SIGWINCH" -> 28;
            default -> throw new IllegalArgumentException("Unsupported POSIX signal: " + signalName);
        };
    }

    /**
     * Per-session state, process handle, 2 MiB ring buffer, and subscriber list.
     */
    private final class ManagedSession {
        final String sessionId;
        final String baseTitle;
        volatile String title;
        volatile String cwd;
        final String backend;
        final String tmuxSessionName;
        final long createdEpochMillis;
        final Process process;
        final boolean usesFramedBridge;

        private final Object inputWriteLock = new Object();
        private final Object writeLock = new Object();
        private final Object outputLock = new Object();
        private final java.util.concurrent.CountDownLatch tmuxBootstrapLatch;
        private final DataOutputStream bridgeOut;
        private final ByteRingBuffer scrollback = new ByteRingBuffer(SCROLLBACK_BUFFER_BYTES);
        private final List<SessionOutputListener> subscribers = new ArrayList<>();
        private final AnsiTerminalBuffer shadowBuffer;
        private final TerminalAgentStateDetector stateDetector;
        private volatile int cols;
        private volatile int rows;
        private volatile long rootShellPid = 0L;
        private volatile String activityState = SessionSummary.STATE_IDLE;
        private volatile String activeCommand = "";
        private volatile long lastOutputAtMillis = 0L;
        private volatile long lastProcWalkMillis = 0L;
        private volatile TerminalAgentStateDetector.ProcSnapshot cachedProcSnapshot =
                TerminalAgentStateDetector.ProcSnapshot.empty(0L);
        private volatile boolean summaryDirty = false;
        private volatile boolean tmuxIgnoreSizeLifted = false;
        private volatile boolean stopRequested = false;

        private ManagedSession(
                String sessionId,
                String baseTitle,
                String title,
                String cwd,
                int cols,
                int rows,
                String backend,
                String tmuxSessionName,
                Process process,
                boolean usesFramedBridge) {
            this.sessionId = sessionId;
            this.baseTitle = baseTitle;
            this.title = title;
            this.cwd = cwd;
            this.cols = cols;
            this.rows = rows;
            this.backend = backend;
            this.tmuxSessionName = tmuxSessionName;
            this.createdEpochMillis = System.currentTimeMillis();
            this.process = process;
            this.usesFramedBridge = usesFramedBridge;
            this.tmuxBootstrapLatch = new java.util.concurrent.CountDownLatch(
                    (tmuxSessionName != null && !windowsFallbackMode) ? 1 : 0);
            this.bridgeOut = new DataOutputStream(process.getOutputStream());
            this.shadowBuffer = new AnsiTerminalBuffer(cols, rows, 64);
            this.stateDetector = new TerminalAgentStateDetector(this.shadowBuffer);
            if (!usesFramedBridge) {
                try {
                    this.rootShellPid = process.pid();
                } catch (UnsupportedOperationException ignored) {
                }
            }
        }

        void updateRootShellPid(long pid) {
            if (pid > 0L) {
                this.rootShellPid = pid;
            }
        }

        long resolveRootShellPid() {
            long cur = this.rootShellPid;
            if (cur > 0L) {
                return cur;
            }
            if (!windowsFallbackMode && tmuxSessionName == null && process.isAlive()) {
                try {
                    long childPid = procInspector.resolveDirectPtyShellChildPid(process.pid());
                    if (childPid > 0L) {
                        this.rootShellPid = childPid;
                        return childPid;
                    }
                } catch (Exception ignored) {
                }
            }
            return 0L;
        }

        boolean consumeSummaryDirtyFlag() {
            if (summaryDirty) {
                summaryDirty = false;
                return true;
            }
            return false;
        }

        WsEnvelope evaluateStateDetectorTick(long nowMillis) {
            TerminalAgentStateDetector.HookSignal hookSignal = hookSignalReader.readSignal(this.sessionId, nowMillis);
            if (!hookSignal.isPresent() && this.tmuxSessionName != null) {
                hookSignal = hookSignalReader.readSignal(this.tmuxSessionName, nowMillis);
            }
            long shellPid = resolveRootShellPid();
            boolean recentWalkThrottle = this.lastProcWalkMillis > 0L
                    && (nowMillis - this.lastProcWalkMillis) >= 0L
                    && (nowMillis - this.lastProcWalkMillis) < PROC_WALK_MIN_INTERVAL_MS;
            boolean idleThrottle = !hookSignal.isPresent()
                    && SessionSummary.STATE_IDLE.equals(this.activityState)
                    && (nowMillis - this.lastOutputAtMillis) > 2_000L
                    && this.lastProcWalkMillis > 0L
                    && (nowMillis - this.lastProcWalkMillis) < 2_000L;
            TerminalAgentStateDetector.ProcSnapshot procSnap;
            if (recentWalkThrottle || idleThrottle) {
                procSnap = this.cachedProcSnapshot;
            } else {
                procSnap = procInspector.inspectSessionTree(this.sessionId, shellPid, nowMillis);
                this.cachedProcSnapshot = procSnap;
                this.lastProcWalkMillis = nowMillis;
            }

            TerminalAgentStateDetector.StepEvaluation step = stateDetector.evaluate(procSnap, hookSignal, nowMillis);
            String nextState = step.currentState().name();
            String nextCmd = step.activeCommand();
            if (!Objects.equals(this.activityState, nextState)) {
                this.activityState = nextState;
                this.summaryDirty = true;
            }
            if (!Objects.equals(this.activeCommand, nextCmd)) {
                this.activeCommand = nextCmd;
                if (step.stateChanged()) {
                    this.summaryDirty = true;
                }
            }
            if (step.alert() != null) {
                TerminalAgentStateDetector.AlertEmission em = step.alert();
                long seq = alertSequenceGenerator.incrementAndGet();
                return WsEnvelope.sessionAlert(
                        this.sessionId,
                        this.title,
                        em.alertKind().name(),
                        em.message(),
                        em.timestampMs(),
                        seq,
                        em.state().name(),
                        em.activeCommand(),
                        null);
            }
            return null;
        }

        void markStopRequested() {
            this.stopRequested = true;
        }

        boolean updateLiveTmuxMetadata(String nextTitle, String nextCwd, int liveCols, int liveRows) {
            boolean changed = false;
            if (nextTitle != null && !nextTitle.isBlank() && !Objects.equals(this.title, nextTitle)) {
                this.title = nextTitle;
                changed = true;
            }
            if (nextCwd != null && !nextCwd.isBlank() && !Objects.equals(this.cwd, nextCwd)) {
                this.cwd = nextCwd;
                changed = true;
            }
            if (!this.tmuxIgnoreSizeLifted && liveCols > 0 && liveRows > 0) {
                if (this.cols != liveCols || this.rows != liveRows) {
                    this.cols = liveCols;
                    this.rows = liveRows;
                    this.stateDetector.onResize(liveCols, liveRows, System.currentTimeMillis());
                    changed = true;
                }
            }
            return changed;
        }

        boolean releaseMobileSizeConstraint() {
            if (tmuxSessionName == null || !usesFramedBridge || !tmuxIgnoreSizeLifted || !process.isAlive()) {
                return false;
            }
            this.tmuxIgnoreSizeLifted = false;
            synchronized (writeLock) {
                try {
                    bridgeOut.writeByte(BRIDGE_OP_PASSIVE_SIZE);
                    bridgeOut.writeInt(0);
                    bridgeOut.flush();
                    return true;
                } catch (IOException ignored) {
                    return false;
                }
            }
        }

        void startOutputPump() {
            Thread pump = new Thread(this::pumpStdoutLoop, "rogterm-pty-out-" + sessionId.substring(0, 8));
            pump.setDaemon(true);
            pump.start();
        }

        private void awaitTmuxBootstrapQuietly() {
            if (tmuxBootstrapLatch.getCount() == 0L) {
                return;
            }
            try {
                tmuxBootstrapLatch.await(1_500L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        private boolean consumeInitialTmuxBootstrapIfPresent(InputStream in) throws IOException {
            try {
                if (tmuxSessionName == null || windowsFallbackMode) {
                    return true;
                }
                return consumeTmuxBootstrapStream(
                        in,
                        sessionId,
                        outputLock,
                        scrollback,
                        subscribers,
                        stateDetector,
                        (raw, ts) -> {
                            this.lastOutputAtMillis = ts;
                            stateDetector.onPtyOutput(raw, 0, raw.length, ts);
                        });
            } finally {
                tmuxBootstrapLatch.countDown();
            }
        }

        private void pumpStdoutLoop() {
            byte[] buf = new byte[16 * 1024];
            try (InputStream in = process.getInputStream()) {
                if (!consumeInitialTmuxBootstrapIfPresent(in)) {
                    return;
                }
                int n;
                while ((n = in.read(buf)) != -1) {
                    if (n == 0) {
                        continue;
                    }
                    byte[] chunk = Arrays.copyOf(buf, n);
                    long now = System.currentTimeMillis();
                    this.lastOutputAtMillis = now;
                    long oscSeqBefore = shadowBuffer.latestOscNotificationSequence();
                    long oscMarkBefore = shadowBuffer.latestOscShellMarkSequence();
                    synchronized (outputLock) {
                        scrollback.append(chunk);
                        for (SessionOutputListener sub : subscribers) {
                            sub.onOutput(sessionId, chunk, false);
                        }
                    }
                    stateDetector.onPtyOutput(chunk, 0, chunk.length, now);
                    long oscSeqAfter = shadowBuffer.latestOscNotificationSequence();
                    long oscMarkAfter = shadowBuffer.latestOscShellMarkSequence();
                    if (oscSeqAfter > oscSeqBefore || oscMarkAfter > oscMarkBefore) {
                        for (int oscStep = 0; oscStep < AnsiTerminalBuffer.MAX_RECENT_OSC_NOTIFICATIONS; oscStep++) {
                            WsEnvelope immediateOscAlert = evaluateStateDetectorTick(now);
                            if (consumeSummaryDirtyFlag()) {
                                broadcastSessionListChanged();
                            }
                            if (immediateOscAlert != null && !sessionAlertListeners.isEmpty()) {
                                for (SessionAlertListener listener : sessionAlertListeners) {
                                    listener.onAlert(immediateOscAlert);
                                }
                            }
                            if (!stateDetector.hasUnprocessedOscNotifications()) {
                                break;
                            }
                        }
                    }
                }
            } catch (IOException ignored) {
            } finally {
                tmuxBootstrapLatch.countDown();
                int exitCode = 0;
                try {
                    if (process.waitFor(500, TimeUnit.MILLISECONDS)) {
                        exitCode = process.exitValue();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (IllegalThreadStateException ignored) {
                }
                procInspector.forgetSession(sessionId);
                hookSignalReader.forgetSession(sessionId);
                if (tmuxSessionName != null) {
                    attachedTmuxSessionIds.remove(tmuxSessionName, sessionId);
                    detachTmuxPipePaneQuietly(tmuxSessionName);
                }
                byte[] finalTail;
                long finalTotalWritten;
                byte[] finalHealPrefix;
                synchronized (outputLock) {
                    finalTotalWritten = scrollback.totalBytesWritten();
                    int retained = scrollback.size();
                    int keepLen = Math.min(retained, INITIAL_TAIL_REPLAY_BYTES);
                    finalTail = (keepLen > 0)
                            ? scrollback.sliceFromTotalOffset(finalTotalWritten - keepLen, keepLen)
                            : new byte[0];
                    finalHealPrefix = buildTerminalModeHealPrefixLocked();
                }
                recordExitedSessionScrollback(
                        sessionId, finalTail, finalTotalWritten, finalHealPrefix, System.currentTimeMillis());
                boolean wasActive = sessionsById.remove(sessionId, this);
                if (wasActive && !stopRequested && !closed.get()) {
                    long exitNow = System.currentTimeMillis();
                    TerminalAgentStateDetector.AlertEmission exitEm =
                            stateDetector.onSessionExited(exitCode, exitNow);
                    this.activityState = SessionSummary.STATE_IDLE;
                    long seq = alertSequenceGenerator.incrementAndGet();
                    WsEnvelope exitAlert = WsEnvelope.sessionAlert(
                            sessionId,
                            title,
                            WsEnvelope.ALERT_SESSION_EXITED,
                            exitEm.message(),
                            exitNow,
                            seq,
                            SessionSummary.STATE_IDLE,
                            this.activeCommand,
                            exitCode);
                    for (SessionAlertListener alertListener : sessionAlertListeners) {
                        alertListener.onAlert(exitAlert);
                    }
                    for (BiConsumer<String, Integer> exitListener : sessionExitListeners) {
                        exitListener.accept(sessionId, exitCode);
                    }
                }
                broadcastSessionListChanged();
            }
        }

        boolean subscribeAndReplay(SessionOutputListener listener, int maxReplayBytes) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                boolean truncated = deliverReplayLocked(listener, maxReplayBytes);
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
                return truncated;
            }
        }

        void replayOnly(SessionOutputListener listener) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                deliverReplayLocked(listener, SCROLLBACK_BUFFER_BYTES);
            }
        }

        private byte[] buildTerminalModeHealPrefixLocked() {
            StringBuilder sb = new StringBuilder(48);
            sb.append("\u001B\\\u001B[0m");
            if (shadowBuffer.isInAltScreen()) {
                sb.append("\u001B[?1049h");
            }
            if (shadowBuffer.applicationCursorKeys()) {
                sb.append("\u001B[?1h");
            }
            TerminalAgentStateDetector.ProcSnapshot procSnap = this.cachedProcSnapshot;
            boolean bp = shadowBuffer.bracketedPasteMode()
                    || (procSnap != null
                            && !procSnap.manualAltTuiActive()
                            && procSnap.agentKind() != TerminalAgentStateDetector.AgentKind.NONE);
            if (bp) {
                sb.append("\u001B[?2004h");
            }
            if (!shadowBuffer.cursorVisible()) {
                sb.append("\u001B[?25l");
            }
            return sb.toString().getBytes(StandardCharsets.US_ASCII);
        }

        private boolean deliverReplayLocked(SessionOutputListener listener, int maxReplayBytes) {
            byte[] history = scrollback.snapshot();
            long totalWritten = scrollback.totalBytesWritten();
            if (history.length == 0 || maxReplayBytes <= 0) {
                return false;
            }
            int startOffset = 0;
            boolean truncated = history.length > maxReplayBytes;
            boolean ringWrapped = totalWritten > history.length;
            boolean needModeHeal = truncated || ringWrapped;
            byte[] healPrefix = needModeHeal ? buildTerminalModeHealPrefixLocked() : new byte[0];
            if (truncated) {
                int tailBudget = Math.max(1, maxReplayBytes - healPrefix.length);
                startOffset = Math.max(0, history.length - tailBudget);
                while (startOffset < history.length && (history[startOffset] & 0xC0) == 0x80) {
                    startOffset++;
                }
            } else if (ringWrapped) {
                while (startOffset < history.length && (history[startOffset] & 0xC0) == 0x80) {
                    startOffset++;
                }
            }
            boolean partialFlag = truncated || ringWrapped;
            if (healPrefix.length > 0) {
                int firstPayloadEnd = Math.min(
                        history.length,
                        startOffset + Math.max(1, REPLAY_CHUNK_BYTES - healPrefix.length));
                int firstPayloadLen = Math.max(0, firstPayloadEnd - startOffset);
                byte[] firstChunk = new byte[healPrefix.length + firstPayloadLen];
                System.arraycopy(healPrefix, 0, firstChunk, 0, healPrefix.length);
                if (firstPayloadLen > 0) {
                    System.arraycopy(history, startOffset, firstChunk, healPrefix.length, firstPayloadLen);
                }
                listener.onOutput(sessionId, firstChunk, true, partialFlag);
                startOffset = firstPayloadEnd;
            }
            for (int offset = startOffset; offset < history.length; offset += REPLAY_CHUNK_BYTES) {
                int end = Math.min(history.length, offset + REPLAY_CHUNK_BYTES);
                listener.onOutput(sessionId, Arrays.copyOfRange(history, offset, end), true, partialFlag);
            }
            return partialFlag;
        }

        void subscribeWithoutReplay(SessionOutputListener listener) {
            synchronized (outputLock) {
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
            }
        }

        long currentOutputWatermark() {
            synchronized (outputLock) {
                return scrollback.totalBytesWritten();
            }
        }

        void captureQuietWatermark(LongConsumer underOutputLock) {
            synchronized (outputLock) {
                underOutputLock.accept(scrollback.totalBytesWritten());
            }
        }

        void resumeFromQuietWatermark(
                long watermark,
                int maxTailBytes,
                SessionOutputListener ensureSubscribedListener,
                QuietResumeConsumer consumer) {
            synchronized (outputLock) {
                if (ensureSubscribedListener != null && !subscribers.contains(ensureSubscribedListener)) {
                    subscribers.add(ensureSubscribedListener);
                }
                long currentTotal = scrollback.totalBytesWritten();
                int retainedSize = scrollback.size();
                long earliestRetained = currentTotal - retainedSize;
                int safeCap = maxTailBytes > 0 ? maxTailBytes : INITIAL_TAIL_REPLAY_BYTES;

                if (watermark >= 0L && currentTotal == watermark) {
                    consumer.onCatchup(new byte[0], false, false, true);
                    return;
                }

                if (watermark >= 0L && watermark >= earliestRetained && (currentTotal - watermark) <= safeCap) {
                    int deltaLen = (int) (currentTotal - watermark);
                    byte[] delta = scrollback.sliceFromTotalOffset(watermark, deltaLen);
                    for (int off = 0; off < delta.length; off += REPLAY_CHUNK_BYTES) {
                        int end = Math.min(delta.length, off + REPLAY_CHUNK_BYTES);
                        consumer.onCatchup(Arrays.copyOfRange(delta, off, end), false, false, false);
                    }
                    consumer.onCatchup(new byte[0], false, false, true);
                    return;
                }

                if (retainedSize == 0) {
                    consumer.onCatchup(new byte[0], false, false, true);
                    return;
                }
                boolean truncated = (watermark >= 0L)
                        ? ((currentTotal - watermark) > safeCap || watermark < earliestRetained)
                        : (retainedSize > safeCap);
                byte[] healPrefix = truncated ? buildTerminalModeHealPrefixLocked() : new byte[0];
                int tailBudget = truncated ? Math.max(1, safeCap - healPrefix.length) : safeCap;
                long rawStart = (retainedSize > tailBudget) ? (currentTotal - tailBudget) : earliestRetained;
                byte[] tail = scrollback.sliceFromTotalOffset(rawStart, (int) (currentTotal - rawStart));
                int startIdx = 0;
                if (truncated) {
                    while (startIdx < tail.length && (tail[startIdx] & 0xC0) == 0x80) {
                        startIdx++;
                    }
                }
                int payloadLen = Math.max(0, tail.length - startIdx);
                byte[] replayBuf = new byte[healPrefix.length + payloadLen];
                if (healPrefix.length > 0) {
                    System.arraycopy(healPrefix, 0, replayBuf, 0, healPrefix.length);
                }
                if (payloadLen > 0) {
                    System.arraycopy(tail, startIdx, replayBuf, healPrefix.length, payloadLen);
                }
                for (int off = 0; off < replayBuf.length; off += REPLAY_CHUNK_BYTES) {
                    int end = Math.min(replayBuf.length, off + REPLAY_CHUNK_BYTES);
                    consumer.onCatchup(Arrays.copyOfRange(replayBuf, off, end), true, truncated, false);
                }
                consumer.onCatchup(new byte[0], false, truncated, true);
            }
        }

        void unsubscribe(SessionOutputListener listener) {
            synchronized (outputLock) {
                subscribers.remove(listener);
            }
        }

        byte[] snapshotScrollback() {
            synchronized (outputLock) {
                return scrollback.snapshot();
            }
        }

        void writeInput(byte[] data) throws IOException {
            String prevState = this.activityState;
            stateDetector.onUserInput(data, System.currentTimeMillis());
            String nextState = stateDetector.currentState().name();
            if (!Objects.equals(prevState, nextState)) {
                this.activityState = nextState;
                broadcastSessionListChanged();
            }
            synchronized (inputWriteLock) {
                if (usesFramedBridge) {
                    int offset = 0;
                    while (offset < data.length) {
                        int chunkLen = Math.min(BRIDGE_DATA_SUBFRAME_BYTES, data.length - offset);
                        synchronized (writeLock) {
                            bridgeOut.writeByte(BRIDGE_OP_DATA);
                            bridgeOut.writeInt(chunkLen);
                            bridgeOut.write(data, offset, chunkLen);
                            bridgeOut.flush();
                        }
                        offset += chunkLen;
                    }
                } else {
                    synchronized (writeLock) {
                        OutputStream rawOut = process.getOutputStream();
                        rawOut.write(data);
                        rawOut.flush();
                    }
                }
            }
        }

        boolean resize(int newCols, int newRows) throws IOException {
            boolean changed = (this.cols != newCols || this.rows != newRows);
            boolean firstTmuxMobileResize = (tmuxSessionName != null && !tmuxIgnoreSizeLifted);
            this.cols = newCols;
            this.rows = newRows;
            stateDetector.onResize(newCols, newRows, System.currentTimeMillis());
            if (!usesFramedBridge) {
                return changed;
            }
            if (!changed && !firstTmuxMobileResize && tmuxSessionName == null) {
                return false;
            }
            this.tmuxIgnoreSizeLifted = true;
            synchronized (writeLock) {
                bridgeOut.writeByte(BRIDGE_OP_RESIZE);
                bridgeOut.writeInt(4);
                bridgeOut.writeShort(newCols);
                bridgeOut.writeShort(newRows);
                bridgeOut.flush();
            }
            return changed;
        }

        void writeSignal(int posixSignal) throws IOException {
            if (!usesFramedBridge) {
                if (posixSignal == 2) {
                    writeInput(new byte[]{0x03});
                } else if (posixSignal == 9 || posixSignal == 15) {
                    process.destroy();
                }
                return;
            }
            synchronized (writeLock) {
                bridgeOut.writeByte(BRIDGE_OP_SIGNAL);
                bridgeOut.writeInt(1);
                bridgeOut.writeByte(posixSignal);
                bridgeOut.flush();
            }
        }

        void terminate(boolean force) {
            if (usesFramedBridge && process.isAlive()) {
                synchronized (writeLock) {
                    try {
                        bridgeOut.writeByte(BRIDGE_OP_CLOSE);
                        bridgeOut.writeInt(0);
                        bridgeOut.flush();
                        bridgeOut.close();
                    } catch (IOException ignored) {
                        // Process stdin already closed.
                    }
                }
            }
            boolean forciblyDestroyed = false;
            try {
                if (!process.waitFor(force ? 500 : 1200, TimeUnit.MILLISECONDS)) {
                    process.destroy();
                    if (!process.waitFor(300, TimeUnit.MILLISECONDS)) {
                        process.destroyForcibly();
                        forciblyDestroyed = true;
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
                forciblyDestroyed = true;
            }
            if (tmuxSessionName != null) {
                detachTmuxPipePaneQuietly(tmuxSessionName);
            }
        }

        boolean isAlive() {
            return process.isAlive();
        }

        SessionSummary toSummary() {
            return new SessionSummary(
                    sessionId,
                    title,
                    cwd,
                    cols,
                    rows,
                    backend,
                    process.isAlive(),
                    0,
                    shadowBuffer.lastNonEmptyPreviewLine(),
                    createdEpochMillis,
                    activityState,
                    activeCommand);
        }
    }

    static boolean consumeTmuxBootstrapStream(
            InputStream in,
            String sessionId,
            Object outputLock,
            ByteRingBuffer scrollback,
            List<SessionOutputListener> subscribers,
            TerminalAgentStateDetector stateDetector,
            BiConsumer<byte[], Long> fallbackLiveConsumer) throws IOException {
        byte[] hdr = in.readNBytes(12);
        if (hdr.length == 0) {
            return false;
        }
        if (hdr.length < 12) {
            if (hdr[0] == 0x00) {
                // Guard partial/truncated \0ROGHTM\0 header at EOF from leaking NUL/ROGHTM into terminal
                return false;
            }
            long now = System.currentTimeMillis();
            synchronized (outputLock) {
                scrollback.append(hdr);
                for (SessionOutputListener sub : subscribers) {
                    sub.onOutput(sessionId, hdr, false);
                }
            }
            if (fallbackLiveConsumer != null) {
                fallbackLiveConsumer.accept(hdr, now);
            }
            return true;
        }
        if (hdr[0] == 0x00 && hdr[1] == 'R' && hdr[2] == 'O' && hdr[3] == 'G'
                && hdr[4] == 'H' && hdr[5] == 'T' && hdr[6] == 'M' && hdr[7] == 0x00) {
            long bootLen = Integer.toUnsignedLong(
                    ((hdr[8] & 0xFF) << 24)
                            | ((hdr[9] & 0xFF) << 16)
                            | ((hdr[10] & 0xFF) << 8)
                            | (hdr[11] & 0xFF));
            if (bootLen == 0L) {
                return true;
            }
            ByteRingBuffer bootTail = new ByteRingBuffer(SCROLLBACK_BUFFER_BYTES);
            byte[] drainBuf = new byte[BOOTSTRAP_DRAIN_CHUNK_BYTES];
            byte[] leadingModes = new byte[0];
            boolean capturedLeading = false;
            long remaining = bootLen;
            while (remaining > 0L) {
                int toRead = (int) Math.min((long) BOOTSTRAP_DRAIN_CHUNK_BYTES, remaining);
                int r = in.read(drainBuf, 0, toRead);
                if (r < 0) {
                    return false;
                }
                if (r == 0) {
                    continue;
                }
                if (!capturedLeading) {
                    capturedLeading = true;
                    leadingModes = extractLeadingDecsetPrefix(drainBuf, r);
                }
                bootTail.append(Arrays.copyOf(drainBuf, r));
                remaining -= r;
            }
            byte[] retained = bootTail.snapshot();
            if (retained.length > 0) {
                boolean bootTruncated = bootLen > SCROLLBACK_BUFFER_BYTES;
                byte[] cleanBoot;
                if (bootTruncated) {
                    byte[] syncReset = "\u001B\\\u001B[0m".getBytes(StandardCharsets.US_ASCII);
                    int prefixLen = leadingModes.length + syncReset.length;
                    int tailBudget = Math.max(1, SCROLLBACK_BUFFER_BYTES - prefixLen);
                    int startIdx = Math.max(0, retained.length - tailBudget);
                    while (startIdx < retained.length && (retained[startIdx] & 0xC0) == 0x80) {
                        startIdx++;
                    }
                    int payloadLen = Math.max(0, retained.length - startIdx);
                    cleanBoot = new byte[prefixLen + payloadLen];
                    if (leadingModes.length > 0) {
                        System.arraycopy(leadingModes, 0, cleanBoot, 0, leadingModes.length);
                    }
                    System.arraycopy(syncReset, 0, cleanBoot, leadingModes.length, syncReset.length);
                    if (payloadLen > 0) {
                        System.arraycopy(retained, startIdx, cleanBoot, prefixLen, payloadLen);
                    }
                } else {
                    cleanBoot = retained;
                }
                if (cleanBoot.length > 0) {
                    if (stateDetector != null) {
                        stateDetector.seedHistoricalBootstrapBytes(cleanBoot, System.currentTimeMillis());
                    }
                    synchronized (outputLock) {
                        scrollback.append(cleanBoot);
                        for (int off = 0; off < cleanBoot.length; off += BOOTSTRAP_DRAIN_CHUNK_BYTES) {
                            int end = Math.min(cleanBoot.length, off + BOOTSTRAP_DRAIN_CHUNK_BYTES);
                            byte[] subChunk = Arrays.copyOfRange(cleanBoot, off, end);
                            for (SessionOutputListener sub : subscribers) {
                                sub.onOutput(sessionId, subChunk, true);
                            }
                        }
                    }
                }
            }
            return true;
        }
        if (hdr[0] == 0x00) {
            return false;
        }
        long now = System.currentTimeMillis();
        synchronized (outputLock) {
            scrollback.append(hdr);
            for (SessionOutputListener sub : subscribers) {
                sub.onOutput(sessionId, hdr, false);
            }
        }
        if (fallbackLiveConsumer != null) {
            fallbackLiveConsumer.accept(hdr, now);
        }
        return true;
    }

    private static byte[] extractLeadingDecsetPrefix(byte[] buf, int len) {
        int i = 0;
        int limit = Math.min(len, 64);
        while (i + 4 < limit && buf[i] == 0x1B && buf[i + 1] == '[' && buf[i + 2] == '?') {
            int j = i + 3;
            while (j < limit && buf[j] >= '0' && buf[j] <= '9') {
                j++;
            }
            if (j < limit && (buf[j] == 'h' || buf[j] == 'l') && j > i + 3) {
                i = j + 1;
            } else {
                break;
            }
        }
        return i > 0 ? Arrays.copyOf(buf, i) : new byte[0];
    }

    /**
     * Fixed-capacity circular byte buffer retaining the trailing {@code capacity} raw PTY bytes.
     */
    static final class ByteRingBuffer {
        private final byte[] ring;
        private int writePos = 0;
        private int size = 0;
        private long totalBytesWritten = 0L;

        ByteRingBuffer(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("capacity must be > 0");
            }
            this.ring = new byte[capacity];
        }

        int size() {
            return size;
        }

        long totalBytesWritten() {
            return totalBytesWritten;
        }

        void append(byte[] src) {
            if (src == null || src.length == 0) {
                return;
            }
            totalBytesWritten += src.length;
            int cap = ring.length;
            if (src.length >= cap) {
                System.arraycopy(src, src.length - cap, ring, 0, cap);
                writePos = 0;
                size = cap;
                return;
            }
            int firstCopy = Math.min(src.length, cap - writePos);
            System.arraycopy(src, 0, ring, writePos, firstCopy);
            int remaining = src.length - firstCopy;
            if (remaining > 0) {
                System.arraycopy(src, firstCopy, ring, 0, remaining);
            }
            writePos = (writePos + src.length) % cap;
            size = Math.min(cap, size + src.length);
        }

        byte[] sliceFromTotalOffset(long startTotalOffset, int len) {
            if (len <= 0) {
                return new byte[0];
            }
            long earliest = totalBytesWritten - size;
            if (startTotalOffset < earliest || startTotalOffset + len > totalBytesWritten) {
                throw new IllegalArgumentException(
                        "Requested slice [" + startTotalOffset + ", " + (startTotalOffset + len)
                                + ") outside retained ring [" + earliest + ", " + totalBytesWritten + ")");
            }
            byte[] out = new byte[len];
            int cap = ring.length;
            int baseIdx = (size < cap) ? 0 : writePos;
            int startRingIdx = (int) ((baseIdx + (startTotalOffset - earliest)) % cap);
            int firstPart = Math.min(len, cap - startRingIdx);
            System.arraycopy(ring, startRingIdx, out, 0, firstPart);
            int rem = len - firstPart;
            if (rem > 0) {
                System.arraycopy(ring, 0, out, firstPart, rem);
            }
            return out;
        }

        byte[] snapshot() {
            if (size == 0) {
                return new byte[0];
            }
            byte[] out = new byte[size];
            int cap = ring.length;
            if (size < cap) {
                System.arraycopy(ring, 0, out, 0, size);
            } else {
                int tailLen = cap - writePos;
                System.arraycopy(ring, writePos, out, 0, tailLen);
                if (writePos > 0) {
                    System.arraycopy(ring, 0, out, tailLen, writePos);
                }
            }
            return out;
        }
    }
}
