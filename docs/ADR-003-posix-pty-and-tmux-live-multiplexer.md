# ADR-003: Real POSIX PTY Allocation, Shell-Free `tmux` Live Multiplexing, and 512 KB Ring-Buffer Reconnect Replay

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** ShaftHQ Architecture & Security Audit Guild (`Chaos Pocket Terminal` / `ShaftHQ/chaos-pocket-terminal`)
- **Related Controls:** POSIX.1-2017 `pty(7)` / `termios(3)`, OWASP ASVS v5.0.0 (V5, V12), OWASP API4:2023, `CWE-78`

## Context and Problem Statement

Standard Java `ProcessBuilder` pipelines attach anonymous FIFO pipes (`pipe(2)`) to child `stdin`, `stdout`, and `stderr`. For **Chaos Pocket Terminal** (`Quantum Mandate UI`) driving AI coding agents (`agy`, `claude`, `codex`, `gemini`, `opencode`, `copilot`, `cursor`), editors (`nvim`), interactive monitors (`htop`, `nvtop`), and Git TUIs (`lazygit`, `fzf`) on a paired workstation, pipe-backed subprocesses fail fatally:

1. **Missing Controlling Terminal (`isatty(0) == 0`):** Programs detect non-TTY file descriptors via `tcgetattr(3)`, disable ANSI color / cursor addressing, buffer `stdout` in 4–8 KB libc stdio blocks instead of line/character-unbuffered mode, and refuse interactive prompts (`sudo`, `ssh`, `gpg`).
2. **Broken Window Geometry & Dynamic Android IME Reflow:** On a paired Android smartphone, opening or dismissing the soft keyboard (`WindowInsets.Type.ime()`) or rotating between portrait and landscape alters terminal rows and columns dynamically. Without kernel `struct winsize` (`TIOCSWINSZ`) updates and automatic `SIGWINCH` delivery to the foreground process group, full-screen TUIs corrupt line wrapping and status bars.
3. **Broken Job Control Signals:** Sending byte `0x03` (`Ctrl-C`) or `0x1A` (`Ctrl-Z`) over a plain pipe passes literal characters to `stdin` instead of triggering line-discipline `SIGINT` / `SIGTSTP` to the foreground process group.
4. **Mobile Wi-Fi Roam & Screen-Lock Disconnects:** Smartphone TCP sockets frequently drop when Android enters Doze/screen-off or roams between 5 GHz / 6 GHz mesh BSSIDs. If the shell child is tied 1-to-1 to socket lifetime without a persistent multiplexer and output ring buffer, running builds terminate or recent compiler output disappears upon reconnect.

## Decision

We architect `rog-server`'s `PTY Multiplexer` around three tightly integrated mechanisms:

### 1. Native POSIX Pseudo-Terminal (`PTY`) Allocation with `TIOCSWINSZ` & TrueColor
- `rog-server` allocates a real POSIX master/slave pseudo-terminal pair (`posix_openpt(O_RDWR | O_NOCTTY)` -> `grantpt` -> `unlockpt` -> `ptsname`, with child session leader initialization via `setsid()` + `ioctl(slave_fd, TIOCSCTTY, 0)`).
- The spawned child environment exports canonical terminal capability metadata without inheriting transient sensitive daemon variables:
  - `TERM=xterm-256color`
  - `COLORTERM=truecolor`
  - `LANG=en_US.UTF-8`
- **Out-of-Band Binary Resize Frames (`TIOCSWINSZ`):**
  - `protocol-core` separates raw UTF-8/ANSI terminal byte frames (`FRAME_PTY_DATA`) from typed control frames (`FRAME_PTY_RESIZE { uint16 cols, uint16 rows, uint16 width_px, uint16 height_px }`).
  - Bounds validation enforces `cols` $\in [20, 500]$ and `rows` $\in [5, 250]$ before invoking `ioctl(master_fd, TIOCSWINSZ, &ws)`, causing the Linux kernel TTY driver to update terminal dimensions atomically and deliver `SIGWINCH` to the active foreground process group.

### 2. Automatic `tmux` Live Session Discovery & Shell-Free Attachment (`CWE-78` Hardening)
To decouple long-running ROG coding tasks from mobile socket lifetimes and bridge desktop + pocket workflows:
- **Zero-Shell-Interpolation Session Discovery:** Upon authenticated connection, `rog-server` checks whether `tmux` is present via absolute binary resolution (`/usr/bin/tmux`) and queries active sessions using a fixed `execve` argument vector (`["/usr/bin/tmux", "list-sessions", "-F", "#{session_name}\t#{session_windows}\t#{session_attached}\t#{session_activity}"]`)—**never** invoking `/bin/sh -c` with client-supplied strings.
- **Strict Session Name Allowlist (`CWE-78` Mitigation):** When the user selects an existing desktop `tmux` session (or creates/attaches the default `rog-pocket` session) from the `Quantum Mandate UI` session switcher, `rog-server` validates the target session identifier against strict regex `^[A-Za-z0-9._-]{1,64}$` (rejecting leading dashes `-` that could be parsed as CLI flags, metacharacters, path separators, or NUL bytes) and spawns the PTY slave directly with fixed argv:
  `["/usr/bin/tmux", "new-session", "-A", "-s", validatedSessionName]`
- **Graceful Fallback:** If `tmux` is not installed on the host, `PTY Multiplexer` falls back transparently to the owner's login shell from `getpwuid(geteuid())->pw_shell` (validated against `/etc/shells`) while still preserving session continuity across brief disconnects via an in-server PTY lease timer.

### 3. Per-Session `512 KB` Circular Scrollback Ring-Buffer Delta Replay
To guarantee instant visual continuity when unlocking the paired phone or roaming across Wi-Fi APs:
- Each active PTY session maintains an in-memory **`524,288`-byte (`512 KiB`) circular ring buffer** paired with a monotonically increasing 64-bit cumulative byte sequence counter (`write_seq`).
- Every chunk read from the PTY master FD is appended atomically to the ring buffer before streaming over the active mTLS 1.3 connection alongside its sequence watermark.
- **`FRAME_SESSION_RESUME { session_id, client_last_rx_seq }`:**
  - When `android-app` reconnects over mTLS 1.3 + OIDC session proof and supplies `client_last_rx_seq`:
    1. **Exact Delta Replay:** If `write_seq - client_last_rx_seq <= 524_288`, `rog-server` transmits *only* the exact missing slice `[client_last_rx_seq, write_seq)`—zero duplicate prompt lines and zero lost build output.
    2. **Bounded Snapshot Tail Replay:** If more than 512 KiB of compiler/log output scrolled while the phone was offline (or on cold attach with `client_last_rx_seq == 0`), `rog-server` advances the replay start pointer to the first valid UTF-8 leading byte boundary (preventing `U+FFFD` replacement-character corruption on split multi-byte glyphs) and replays the latest 512 KiB window.
- **Memory & DoS Ceiling (`OWASP API4:2023`):** Ring-buffer memory is strictly pre-allocated/capped at `512 KiB` per session with a hard maximum of `4` concurrent managed PTY wrappers (`<= 2 MiB` worst-case heap footprint), and sensitive ring buffers are zero-filled (`Arrays.fill(buf, (byte) 0)`) immediately upon explicit session termination.

## Consequences

### Positive
- **Desktop-to-Pocket Seamlessness:** Start an `opencode` wave or Gradle/Rust build in `tmux` on the workstation keyboard, walk away with your Android phone, and attach live to the exact same `tmux` pane with full 24-bit TrueColor and instant 512 KB scrollback context.
- **Crisp Mobile TUI Reflow:** Soft-keyboard pop-up and dismissal cleanly resize `nvim`, `htop`, and `tmux` panes in `< 15 ms` over LAN without garbled escape sequences.
- **Eliminates OS Command Injection (`CWE-78`):** All PTY spawns and `tmux` control commands execute via shell-free fixed-argv vectors gated by strict `^[A-Za-z0-9._-]{1,64}$` allowlists.

### Negative / Operational Trade-offs
- **Smallest-Attached-Client `tmux` Sizing Behavior:** When both a wide 16:10 ROG desktop terminal and the narrower portrait Android phone are simultaneously attached to the same `tmux` window, `tmux` defaults to `window-size latest` (or `smallest` on older configs). Operators should keep `set -g window-size latest` in `~/.tmux.conf` so whichever device typed most recently dictates active pane geometry.
