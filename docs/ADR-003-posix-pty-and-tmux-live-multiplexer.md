# ADR-003: Real POSIX PTY Allocation, Shell-Free `tmux` Live Multiplexing, and `2 MiB` Watermarked Ring-Buffer Replay

- **Navigation:** [Documentation Index](INDEX.md) | [Architecture](../ARCHITECTURE.md) | [Security](../SECURITY.md) | [Glossary](../GLOSSARY.md) | [ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md) | [ADR-002](ADR-002-google-oidc-pkce-native-auth.md)
- **Status:** Accepted (Updated `2026-12-12`)
- **Date:** 2026-12-10
- **Deciders:** ShaftHQ Architecture & Security Audit Guild (`Chaos Pocket Terminal` / `ShaftHQ/chaos-pocket-terminal`)
- **Related Controls:** POSIX.1-2017 `pty(7)` / `termios(3)`, OWASP ASVS v5.0.0 (V5, V12), OWASP API4:2023, `CWE-78`, `CWE-214`

## Context and Problem Statement

Standard Java `ProcessBuilder` pipelines attach anonymous FIFO pipes (`pipe(2)`) to child `stdin`, `stdout`, and `stderr`. For **Chaos Pocket Terminal** driving AI coding agents (`agy`, `claude`, `codex`, `gemini`, `grok`, `opencode`, `copilot`, `cursor`), editors (`nvim`), monitors (`htop`), and Git TUIs (`lazygit`, `fzf`) on a paired workstation after clearing Gates 0–3 ([ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md), [ADR-002](ADR-002-google-oidc-pkce-native-auth.md)), pipe-backed subprocesses fail fatally:

1. **Missing Controlling Terminal (`isatty(0) == 0`):** Programs disable ANSI color and cursor addressing, block-buffer `stdout`, and refuse interactive prompts.
2. **Dynamic Mobile Viewport & Soft-IME Reflow:** Opening or dismissing the Android IME (`WindowInsets.Type.ime()`), pinch-zooming, or rotating alters terminal rows and columns dynamically, requiring kernel `TIOCSWINSZ` updates and `SIGWINCH` delivery.
3. **Job Control Signals:** Byte `0x03` (`Ctrl-C`) or `0x1A` (`Ctrl-Z`) over a plain pipe passes literal characters instead of delivering `SIGINT` / `SIGTSTP` to the foreground process group.
4. **Mobile Wi-Fi/5G Handoffs & Rapid Process Exit Races:** Mobile sockets drop during screen-off or Wi-Fi-to-cellular transitions, and short-lived commands can exit while output chunks are still queued in flight.

## Decision

We architect `PtySessionManager` and `MtlsWebSocketServer` around four tightly integrated mechanisms:

### 1. Native POSIX Pseudo-Terminal (`PTY`) Allocation with Canonical Geometry & Extracted Bridges
- `PtySessionManager` materializes SHA-256-verified `0500` Python PTY bridge helpers inside a `0700` runtime directory (eliminating `/proc/<pid>/cmdline` inline script bloat, `CWE-214`) to allocate real POSIX master/slave PTY pairs (`setsid()`, `TIOCSCTTY`) exporting `TERM=xterm-256color` and `COLORTERM=truecolor`.
- **Canonical Geometry Clamping (`TIOCSWINSZ`):** Both `AnsiTerminalBuffer` (`protocol-core`) and `ViewportMetricsCalculator` (`android-app`) enforce canonical bounds of **`cols` $\in [20, 240]$** and **`rows` $\in [5, 200]$** before `PtySessionManager` applies `TIOCSWINSZ` + `SIGWINCH`. Screen rows never auto-grow on out-of-range VT100 `CUP`/`VPA`/`DECSTBM` parameters; only explicit `resize(cols, rows)` changes dimensions.

### 2. Automatic `tmux` Live Session Discovery, Custom Title Locking & Shell-Free Attachment (`CWE-78`)
- **Zero-Shell-Interpolation Discovery:** `PtySessionManager` queries active `tmux` sessions via fixed-argv subprocess execution (draining stdout with a byte cap prior to `waitFor` so pipe buffers never deadlock)—**never** invoking `/bin/sh -c` with client-supplied strings.
- **Strict Identifier Validation & Custom Title Persistence:** Session identifiers are validated against `^[A-Za-z0-9._-]{1,64}$` (no leading `-`), preserving desktop `tmux` width until mobile input/attach requires resize (`ADV1-03`) and never forcing `mouse on` onto desktop `rog-desk-*` sessions (`ADV2-03c`). User-assigned custom tab titles (`SESSION_RENAME`) set `customTitleLocked` so periodic `tmux` discovery polling never overwrites user tab names.

### 3. Per-Session `2 MiB` Circular Scrollback Ring & Sequence-Watermarked Delta Replay
To guarantee instant, zero-duplicate visual continuity across Wi-Fi and 5G reconnects:
- Each active session in `PtySessionManager` maintains an in-memory **`2 MiB` (`2,097,152`-byte) circular scrollback ring buffer** (`SCROLLBACK_BUFFER_BYTES = 2 * 1024 * 1024`, configurable `256 KiB..16 MiB`) paired with a monotonic 64-bit cumulative byte sequence counter (`totalBytesWritten`).
- Every `SESSION_OUTPUT` and `SESSION_REPLAY_COMPLETE` frame carries `startOffset` and `endOffset` watermarks (`outputWatermark` on `SessionSummary`).
- **Three-Path Reconnect & Attach Catch-Up (`resumeWatermarks`):**
  1. **Zero-Byte Exact Match (`watermark == currentTotal`):** Emits `0` `SESSION_OUTPUT` frames and immediately confirms `SESSION_REPLAY_COMPLETE(partialReplay=false, endOffset=currentTotal)`.
  2. **Exact Delta Slice (`earliestRetained <= watermark < currentTotal`):** Streams *only* the missing byte range `[watermark, currentTotal)` (`isReplay=false, partialReplay=false`) with zero duplicate lines.
  3. **Cold Attach / Evicted Window Tail Replay:** Prepends a complete DEC/Kitty/mouse/focus mode-heal prefix (`?1049h`, `?2004h`, `?25l`, Kitty `CSI > flags u`, mouse `?1000/1002/1003h` + `?1006h`, focus `?1004h`), aligns to a clean UTF-8/escape boundary, streams the latest **`256 KiB` (`262,144`-byte) initial tail replay** (`INITIAL_TAIL_REPLAY_BYTES`), and propagates accurate `partialReplay` metadata.
- **Offline-Exited Session Catch-Up:** Recently exited sessions remain retained in `recentlyExitedScrollbacks` (`10-minute` default TTL, bounded count) so a reconnecting client supplying a prior `resumeWatermark` receives the final `[watermark, finalTotalWritten)` output delta followed deterministically by `SESSION_EXITED(exitCode)`.

### 4. Priority Keepalive Queue vs. Causal Output-Before-Exit Drain Barrier
- `MtlsWebSocketServer` separates high-priority control frames (`AUTH_OK`, `AUTH_ERROR`, `PING`, `PONG`, `SERVER_HEALTH`) from bulk `SESSION_OUTPUT` chunks so massive `> 6 MiB` stdout floods never starve `PING -> PONG` heartbeats or trigger `1008` slow-consumer disconnects (`ADV1-09`).
- Session-scoped terminal lifecycle frames (`SESSION_EXITED` and `SESSION_EXITED` alerts) carry a causal `requiredOutputWatermark` barrier, holding delivery until the writer loop has flushed every queued `SESSION_OUTPUT` chunk for that session up to `finalTotalWritten`.

## Consequences

- **Positive:** Lossless desktop-to-pocket continuity, zero-byte redundant traffic on brief network blips, guaranteed final stack-trace visibility before `SESSION_EXITED`, and structural immunity to `CWE-78` shell injection.
- **Operational Trade-offs:** Operators sharing a `tmux` window simultaneously between a widescreen desktop monitor and a portrait phone should keep `set -g window-size latest` in `~/.tmux.conf` so whichever client typed most recently controls active pane width.
