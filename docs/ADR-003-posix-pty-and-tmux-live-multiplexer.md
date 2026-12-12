# ADR-003: Real POSIX PTY Allocation, Shell-Free `tmux` Live Multiplexing, and `2 MiB` Watermarked Ring-Buffer Replay

- **Navigation:** [Documentation Index](INDEX.md) | [Architecture](../ARCHITECTURE.md) | [Security](../SECURITY.md) | [Glossary](../GLOSSARY.md) | [ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md) | [ADR-002](ADR-002-google-oidc-pkce-native-auth.md)
- **Status:** Accepted (Updated `2026-12-12`)
- **Date:** 2026-12-10
- **Deciders:** ShaftHQ Architecture & Security Audit Guild (`Chaos Pocket Terminal` / `ShaftHQ/chaos-pocket-terminal`)
- **Related Controls:** POSIX.1-2017 `pty(7)` / `termios(3)`, Win32 ConPTY, OWASP ASVS v5.0.0 (V5, V12), OWASP API4:2023, `CWE-78`, `CWE-208`, `CWE-214`

## Context and Problem Statement

Standard Java `ProcessBuilder` pipelines attach anonymous FIFO pipes (`pipe(2)`) to child `stdin`, `stdout`, and
`stderr`. For **Chaos Pocket Terminal** driving AI coding agents (`agy`, `claude`, `codex`, `gemini`, `grok`,
`opencode`, `copilot`, `cursor`), editors (`nvim`), monitors (`htop`), and Git TUIs (`lazygit`, `fzf`) on a paired
workstation after clearing Gates 0–3 ([ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md),
[ADR-002](ADR-002-google-oidc-pkce-native-auth.md)), pipe-backed subprocesses fail fatally:

1. **Missing Controlling Terminal (`isatty(0) == 0`):** Programs disable ANSI color and cursor addressing, block-buffer
   `stdout`, and refuse interactive prompts on both POSIX and Windows (`cmd.exe` / PowerShell without ConPTY).
2. **Dynamic Mobile Viewport & Soft-IME Reflow:** Opening or dismissing the Android IME (`WindowInsets.Type.ime()`),
   pinch-zooming, or rotating alters terminal rows and columns dynamically, requiring kernel `TIOCSWINSZ` / `SIGWINCH`
   or Win32 `ResizePseudoConsole` updates.
3. **Job Control Signals:** Byte `0x03` (`Ctrl-C`) or `0x1A` (`Ctrl-Z`) over a plain pipe passes literal characters
   instead of delivering `SIGINT` / `SIGTSTP` or Win32 console control events to the foreground process group.
4. **Mobile Wi-Fi/5G Handoffs, Rapid Process Exit Races & Cross-OS Headed Windows:** Mobile sockets drop during
   screen-off or Wi-Fi-to-cellular transitions, rapid commands (`< 15 ms`) can exit before `tmux` hooks arm, and
   `headed = true` desktop terminal windows must work across Linux, Windows, and macOS even when `tmux` is absent.

## Decision

We architect `PtySessionManager`, `DesktopConsoleMirrorServer`, `DesktopTerminalLauncher`, and `MtlsWebSocketServer`
around five tightly integrated mechanisms:

### 1. Native POSIX PTY & Win32 ConPTY Allocation with Canonical Geometry & Extracted Bridges
- `PtySessionManager` materializes SHA-256-verified `0500` (POSIX `NOFOLLOW_LINKS`) or owner-only ACL (Windows) bridge
  helpers inside a `0700` runtime directory (eliminating `/proc/<pid>/cmdline` inline script bloat, `CWE-214`):
  `posix_pty_bridge.py` (`setsid()`, `TIOCSCTTY`), `tmux_raw_bridge.py`, and `windows_conpty_bridge.ps1` (pure
  PowerShell 5.1 / `pwsh` + inline C# `CreatePseudoConsole` / `ResizePseudoConsole` speaking the identical 5-byte
  `0x01..0x04` framed stdin protocol).
- **Canonical Geometry Clamping (`TIOCSWINSZ` / `ResizePseudoConsole`):** Both `AnsiTerminalBuffer` (`protocol-core`)
  and `ViewportMetricsCalculator` (`android-app`) enforce canonical bounds of **`cols` $\in [20, 240]$** and
  **`rows` $\in [5, 200]$**. Screen rows never auto-grow on out-of-range VT100 `CUP`/`VPA`/`DECSTBM` parameters; only
  explicit `resize(cols, rows)` changes dimensions.

### 2. Automatic `tmux` Live Session Discovery, Atomic Exit Capture & Shell-Free Attachment (`CWE-78`)
- **Zero-Shell-Interpolation Discovery & Pre-Armed `respawn-pane`:** `PtySessionManager` executes fixed-argv `tmux`
  vectors—never `/bin/sh -c`. New `tmux` sessions boot an inert `cat` placeholder, pre-arm pane-scoped
  `remain-on-exit on` and `remain-on-exit-format ""` before invoking `respawn-pane -k --` (escaping literal `";"`
  tokens), and `tmux_raw_bridge.py` opens its pipe FIFO `O_RDONLY` alongside a separate `O_WRONLY` hold descriptor so
  detaching `pipe-pane` delivers instant kernel `EOF` while reaping exact non-zero exit statuses (`#{pane_dead_status}`).
- **Strict Identifier Validation & Custom Title Persistence:** Session identifiers are validated against
  `^[A-Za-z0-9._-]{1,64}$` (no leading `-`), preserving desktop `tmux` width until mobile input/attach requires resize
  (`ADV1-03`) and never forcing `mouse on` onto desktop `rog-desk-*` sessions (`ADV2-03c`). User-assigned custom tab
  titles (`SESSION_RENAME`) set `customTitleLocked` so periodic `tmux` discovery polling never overwrites user names.

### 3. Per-Session `2 MiB` Circular Scrollback Ring & Sequence-Watermarked Delta Replay
To guarantee instant, zero-duplicate visual continuity across Wi-Fi and 5G reconnects:
- Each active session in `PtySessionManager` maintains an in-memory **`2 MiB` (`2,097,152`-byte) circular scrollback
  ring buffer** (`SCROLLBACK_BUFFER_BYTES = 2 * 1024 * 1024`, configurable `256 KiB..16 MiB`) paired with a monotonic
  64-bit cumulative byte sequence counter (`totalBytesWritten`).
- Every `SESSION_OUTPUT` and `SESSION_REPLAY_COMPLETE` frame carries `startOffset` and `endOffset` watermarks
  (`outputWatermark` on `SessionSummary`).
- **Three-Path Reconnect & Attach Catch-Up (`resumeWatermarks`):**
  1. **Zero-Byte Exact Match (`watermark == currentTotal`):** Emits `0` `SESSION_OUTPUT` frames and immediately
     confirms `SESSION_REPLAY_COMPLETE(partialReplay=false, endOffset=currentTotal)`.
  2. **Exact Delta Slice (`earliestRetained <= watermark < currentTotal`):** Streams *only* the missing byte range
     `[watermark, currentTotal)` (`isReplay=false, partialReplay=false`) with zero duplicate lines.
  3. **Cold Attach / Evicted Window Tail Replay:** Prepends a complete DEC/Kitty/mouse/focus mode-heal prefix
     (`?1049h`, `?2004h`, `?25l`, Kitty `CSI > flags u`, mouse `?1000/1002/1003h` + `?1006h`, focus `?1004h`), aligns
     to a clean UTF-8/escape boundary, streams the latest **`256 KiB` (`262,144`-byte) initial tail replay**
     (`INITIAL_TAIL_REPLAY_BYTES`), and propagates accurate `partialReplay` metadata.
- **Offline-Exited Session Catch-Up:** Recently exited sessions remain retained in `recentlyExitedScrollbacks`
  (`15-minute` default TTL, bounded count) so a reconnecting client supplying a prior `resumeWatermark` receives the
  final `[watermark, finalTotalWritten)` output delta followed deterministically by `SESSION_EXITED(exitCode)`.

### 4. Priority Keepalive Queue vs. Causal Output-Before-Exit Drain Barrier
- `MtlsWebSocketServer` separates high-priority control frames (`AUTH_OK`, `AUTH_ERROR`, `PING`, `PONG`,
  `SERVER_HEALTH`) from bulk `SESSION_OUTPUT` chunks so massive `> 6 MiB` stdout floods never starve `PING -> PONG`
  heartbeats or trigger `1008` slow-consumer disconnects (`ADV1-09`).
- Session-scoped terminal lifecycle frames (`SESSION_EXITED` and `SESSION_EXITED` alerts) always retain their causal
  `requiredOutputWatermark` on enqueue; `hasBlockingOutputForWatermarkLocked` bypasses paused output queues only while
  `quietWatchMode` is actively enabled, guaranteeing catch-up `SESSION_OUTPUT` chunks flush before `SESSION_EXITED`
  whenever exiting Quiet Watch.

### 5. Cross-OS Desktop Window Multiplexing (`headed = true`) & `--doctor` GUI Probe
- **Loopback `ROGDM1` Mirror & Zero-`argv` Single-Use Token (`DesktopConsoleMirrorServer`):** On Windows or non-`tmux`
  POSIX hosts, `DesktopConsoleMirrorServer` binds `127.0.0.1:0` (rejecting non-loopback peers, `maxSessions * 2` cap)
  and mints a 256-bit (`64`-hex) single-use token (`20 s` TTL) written to a `0600` (`NOFOLLOW_LINKS`) or Windows
  owner-only `AclFileAttributeView` file passed solely via `ROG_DESKTOP_ATTACH_TOKEN_FILE` (`CWE-214`). Clients
  immediately unlink the token file and complete a 74-byte `ROGDM1` handshake verified in constant time via
  `MessageDigest.isEqual` (`CWE-208`) before exchanging framed `DATA`, `RESIZE`, `EXIT`, `PING`/`PONG`, and
  `WINDOW_CLOSED` packets.
- **Per-OS Launcher Cascade (`DesktopTerminalLauncher`) & `ROG_DESKTOP_TERMINAL`:** Window titles are stripped of all
  shell/PowerShell/AppleScript metacharacters (`sanitizeWindowTitle`, `CWE-78`) and terminal overrides resolve via
  `defaults < daemon.properties (desktopTerminal / desktop.terminal) < ROG_DESKTOP_TERMINAL env < --desktop-terminal`:
  - **Windows:** Skips non-interactive Session 0 (`Services` / `NT AUTHORITY\SYSTEM`), cascading across `wt.exe`,
    `conhost.exe`, and `cmd.exe /d /c start` executing `windows_desktop_attach.ps1` (inline C# `kernel32.dll`
    `ReadConsoleW`/`WriteFile` under UTF-8 codepage `65001` with `ENABLE_VIRTUAL_TERMINAL_INPUT` and `CTRL_CLOSE_EVENT`).
  - **macOS:** Invokes parameterized `/usr/bin/osascript` (`on run argv` for `Terminal.app` or `iTerm2`, zero source
    interpolation) against a `0700` self-deleting launcher running `tmux` or `posix_desktop_attach.py`.
  - **Linux / BSD:** Cascades across active X11/Wayland terminal emulators attaching via `tmux` or
    `posix_desktop_attach.py`.
- **`--doctor` Capability Reporting:** `RogDaemonMain` `--doctor` and `--doctor --json` report `desktopGuiMode`
  (`linux-x11-wayland`, `windows-wt`, `windows-conhost`, `macos-osascript`, or `headless-only`) alongside
  `pty_and_tmux` detail without failing headless CI hosts (`EX_OK = 0`).

## Consequences

- **Positive:** Lossless desktop-to-pocket continuity across Linux, Windows ConPTY, and macOS, deterministic rapid
  exit-code propagation, zero-`argv` token security, and structural immunity to `CWE-78` shell/AppleScript injection.
- **Operational Trade-offs:** Operators sharing a session simultaneously between a widescreen desktop window and a
  portrait phone follow `last-actor-wins` viewport sizing (`set -g window-size latest` in `tmux` and `0x02 RESIZE`
  clamping in `DesktopConsoleMirrorServer`).
