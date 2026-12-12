# Chaos Pocket Terminal — System Architecture

- **Canonical Governance:** [AGENTS.md](AGENTS.md) | **Documentation Hub:** [docs/INDEX.md](docs/INDEX.md)
- **Related Specs:** [SECURITY.md](SECURITY.md) | [GLOSSARY.md](GLOSSARY.md) | [README.md](README.md)

**Chaos Pocket Terminal** (`ShaftHQ/chaos-pocket-terminal`, release `3.5.0`) is a hardware-locked, zero-trust mobile
terminal control plane pairing a single owner-controlled workstation (`rog-server`) with a single owner-controlled
Android handheld (`android-app`, API `29..35`) over local Wi-Fi mTLS 1.3 or an outbound E2EE WebSocket tunnel.

## 1. Identity & Backward-Compatibility Naming Bridge

To guarantee **zero-relogin upgrades** without invalidating hardware-backed Android Keystore entries, Google Cloud
OAuth 2.0 Android Client bindings, or sealed local credentials, **Chaos Pocket Terminal** maps 1-to-1 to frozen
`rogterm` code and wire namespaces:

| External Surface / Concept | Frozen Internal Identifier | Stability Guarantee |
| :--- | :--- | :--- |
| Product & Repository | `Chaos Pocket Terminal` (`ShaftHQ/chaos-pocket-terminal`) | User-facing documentation & release artifacts |
| Java Packages | `io.shafthq.rogterm.{core,server,android}` | Binary & source compatibility across modules |
| Android Application ID | `io.shafthq.rogterm.android` (`versionCode=12`) | Frozen for APK signing SHA-1 & OAuth client attestation |
| OAuth Redirect Scheme | `com.googleusercontent.apps.<client_prefix>:/oauth2redirect` & `io.shafthq.rogterm.android:/oauth2redirect` | Staged into build manifest overlay during APK packaging |
| Keystore & Vault Storage | `MASTER_AES256_GCM` (`io.shafthq.rogterm.android`), `rogterm_keystore_vault`, `rogterm_app_prefs`, `session_cache_v3.json` | Preserves StrongBox/TEE keys and encrypted session state |
| Sealed Lock & WebSocket Path | `rogterm-lock.properties` (`210,000` PBKDF2 default & floor), `/rogterm/ws`, `ROGTERM_*` domain separators | Wire & cryptographic parity across Java 17 and Python 3.10+ |

## 2. Three-Module Topology

| Module | Build Target | Key Classes & Responsibilities |
| :--- | :--- | :--- |
| `protocol-core/` (Crypto & Wire) | `protocol-core-1.0.0.jar` (Maven, zero deps) | `LockHashEngine` (`PBKDF2-HMAC-SHA256`), `MacNormalizer`, `PinnedMtlsFactory`, `PinnedEcdhE2eeChannel`, `EncryptedRendezvousBeacon`, `StrictJson`, `WireCodec`, `WireFrame`, `WsEnvelope`, `WsEnvelopeCodec`. |
| `protocol-core/` (Terminal & UX) | `protocol-core-1.0.0.jar` (Maven, zero deps) | `AnsiTerminalBuffer` (`20..240` cols x `5..200` rows, TrueColor, `?1049h`, `?2026h`, Kitty keys), `TerminalAgentStateDetector`, `TerminalKeyEncoder`, `ModifierStateMachine`, `BottomLockStateMachine`, `SessionSummary`. |
| `rog-server/` (Admission & CLI) | `rog-server/target/rog-pocket-term-daemon.jar` | `RogDaemonMain` (CLI, `--doctor` `desktopGuiMode`, tunnel supervisor), `RuntimeDaemonConfig` (`ROG_DESKTOP_TERMINAL`), `BuildLockConfig`, `RogHardwareGuard`, `KernelArpMacGate`, `MtlsWebSocketServer`, `GoogleOidcVerifier`. |
| `rog-server/` (PTY & Desktop GUI) | `rog-server/target/rog-pocket-term-daemon.jar` | `PtySessionManager` (`2 MiB` ring, `256 KiB` tail replay, `tmux` & Win32 ConPTY), `DesktopConsoleMirrorServer` (`127.0.0.1:0` `ROGDM1` mirror), `DesktopTerminalLauncher`, `LinuxProcTreeInspector`, `HookSignalReader`. |
| `android-app/` (Auth & Transport) | `rogterm-android-release-signed.apk` (`build-apk.sh`) | `MainActivity`, `OAuthRedirectActivity`, `TerminalWatchService`, `TerminalWatchController`, `WatchLifecyclePolicy`, `PhoneDeviceGuard`, `AndroidLockConfig`, `GooglePkceAuthManager`, `MtlsWsClient`. |
| `android-app/` (Viewport & Cache) | `rogterm-android-release-signed.apk` (zero Gradle/AAR) | `TerminalSessionModel`, `TerminalSessionAdapter`, `TerminalSessionDiskCache`, `TerminalLineCopyHelper`, `SessionNameStore`, `ThemePalette`, `VerticalTabDrawerView`, `ViewportMetricsCalculator`. |

## 3. Four-Gate Zero-Trust Admission Pipeline

Every session must pass four independent fail-closed cryptographic checks before any shell I/O occurs (detailed in
[ADR-001](docs/ADR-001-defense-in-depth-mtls-and-mac-binding.md) and
[ADR-002](docs/ADR-002-google-oidc-pkce-native-auth.md)):

1. **Gate 0 — Workstation Startup Hardware Seal (`RogHardwareGuard`):** Computes
   `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, nic_mac|machine_id|product_name, iterations)` (`210,000` default/floor,
   configurable up to `2,000,000`) and verifies `ROG_HARDWARE_LOCK_HASH` in constant time (`MessageDigest.isEqual`)
   before binding any socket (`EX_CONFIG = 78` on mismatch).
2. **Gate 1 — Layer-2 Kernel Neighbor MAC Gate (`KernelArpMacGate`):** For direct LAN peers (IPv4 same-subnet and IPv6
   link-local/ULA via `/proc/net/arp` and `ip neigh`, optionally scoped to `ROG_NIC_INTERFACE`), verifies the
   kernel-observed Layer-2 MAC against `ALLOWED_PHONE_MAC_HASH`. Routed WAN/cellular peers enter rate-limited
   crypto-bound admission unless `--lan-only` is active.
3. **Gate 2 — Mutual Leaf SPKI Transport & Relay E2EE (`PinnedMtlsFactory` & `PinnedEcdhE2eeChannel`):**
   - **Direct Socket (`:9443`):** Enforces exclusive `TLSv1.3`, `chain.length == 1`, `BasicConstraints: CA:FALSE`, and
     constant-time leaf `SHA-256(SubjectPublicKeyInfo)` pinning (`PinnedMtlsFactory.SpkiPinnedTrustManager`).
   - **Outbound Relay (`127.0.0.1:9444` behind `cloudflared`):** Executes an application-layer mutual ECDSA-signed
     ephemeral `ECDH P-256` handshake (`±60s` skew + client-nonce replay cache) and encrypts every frame in
     monotonic-sequence `AES-256-GCM`.
4. **Gate 3 — OIDC `PKCE S256` Owner Proof & Device Seal (`GoogleOidcVerifier` & `PhoneDeviceGuard`):** Verifies the
   Google-signed `RS256` or `ES256` `id_token` (`±30s` clock skew, `aud`, optional `azp`, `email_verified`, and
   `PBKDF2(salt, sub|email) == ALLOWED_GOOGLE_IDENTITY_HASH`), verifies the StrongBox-sealed
   `ALLOWED_PHONE_DEVICE_HASH`, and returns `rogMacProofHmacHex` in `AUTH_OK` for mutual server attestation.
   Optionally, the daemon publishes an SPKI-signed `AES-256-GCM` zero-knowledge endpoint payload via
   `EncryptedRendezvousBeacon` (configurable or disabled with `--no-beacon`).

## 4. Multiplexing, Sequence Watermarks & Causal Replay

Detailed in [ADR-003](docs/ADR-003-posix-pty-and-tmux-live-multiplexer.md), `PtySessionManager`,
`DesktopConsoleMirrorServer`, and `MtlsWebSocketServer` decouple terminal lifetimes from mobile network transitions:

- **Bounded Per-Session Ring Buffer:** Each managed session maintains a `2 MiB` (`2,097,152 B`) circular byte ring with
  monotonic 64-bit cumulative byte offsets (`totalBytesWritten`), streaming `256 KiB` (`262,144 B`) on cold initial
  attach along with DEC/Kitty/mouse/focus mode-heal prefixes.
- **Lossless Reconnect Delta Catch-Up:** Clients report per-session byte watermarks (`resumeWatermarks`) on reconnect
  or attach; when the watermark equals `currentTotal`, zero duplicate output bytes are re-sent, and when within the
  retained `2 MiB` window, only `[watermark, currentTotal)` is streamed.
- **Priority Control vs. Causal Exit Barrier:** Keepalive `PING -> PONG` and `AUTH_OK` bypass heavy stdout floods
  (`> 6 MiB`) without triggering slow-consumer disconnects, while session-scoped `SESSION_EXITED` frames retain their
  `requiredOutputWatermark` across Quiet Watch transitions so all catch-up `SESSION_OUTPUT` chunks flush first.
- **Cross-OS Desktop Window (`headed = true`) & Win32 ConPTY:** Non-`tmux` and Windows headed sessions attach through
  `DesktopConsoleMirrorServer` (`127.0.0.1:0`, `ROGDM1` protocol) using a `20 s` single-use 256-bit token file (`0600`
  POSIX `NOFOLLOW_LINKS` or Windows owner-only ACL) passed solely via `ROG_DESKTOP_ATTACH_TOKEN_FILE` (zero-`argv`
  secrets). `DesktopTerminalLauncher` cascades across Windows `wt.exe` / `conhost.exe` (`windows_desktop_attach.ps1` +
  `windows_conpty_bridge.ps1` Win32 ConPTY), macOS parameterized `osascript` (`on run argv` + `posix_desktop_attach.py`),
  and Linux X11/Wayland terminals (`ROG_DESKTOP_TERMINAL` / `--desktop-terminal`), while `--doctor [--json]` reports
  `desktopGuiMode` (`linux-x11-wayland`, `windows-wt`, `windows-conhost`, `macos-osascript`, or `headless-only`).
