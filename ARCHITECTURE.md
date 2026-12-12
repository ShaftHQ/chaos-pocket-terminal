# Chaos Pocket Terminal — System Architecture

- **Canonical Governance:** [AGENTS.md](AGENTS.md) | **Documentation Hub:** [docs/INDEX.md](docs/INDEX.md)
- **Related Specs:** [SECURITY.md](SECURITY.md) | [GLOSSARY.md](GLOSSARY.md) | [README.md](README.md)

**Chaos Pocket Terminal** (`ShaftHQ/chaos-pocket-terminal`, release `3.5.0`) is a hardware-locked, zero-trust mobile terminal control plane pairing a single owner-controlled workstation (`rog-server`) with a single owner-controlled Android handheld (`android-app`, API `29..35`) over local Wi-Fi mTLS 1.3 or an outbound E2EE WebSocket tunnel.

## 1. Identity & Backward-Compatibility Naming Bridge

To guarantee **zero-relogin upgrades** without invalidating hardware-backed Android Keystore entries, Google Cloud OAuth 2.0 Android Client bindings, or sealed local credentials, the product name **Chaos Pocket Terminal** maps 1-to-1 to frozen `rogterm` code and wire namespaces:

| External Surface / Concept | Frozen Internal Identifier | Stability Guarantee |
| :--- | :--- | :--- |
| Product & Repository | `Chaos Pocket Terminal` (`ShaftHQ/chaos-pocket-terminal`) | User-facing documentation & release artifacts |
| Java Packages | `io.shafthq.rogterm.{core,server,android}` | Binary & source compatibility across modules |
| Android Application ID | `io.shafthq.rogterm.android` (`versionCode=12`) | Frozen for APK signing SHA-1 & OAuth client attestation |
| OAuth Redirect Scheme | `com.googleusercontent.apps.<client_prefix>:/oauth2redirect` & `io.shafthq.rogterm.android:/oauth2redirect` | Staged into build manifest overlay during APK packaging |
| Keystore & Vault Storage | `MASTER_AES256_GCM` (scoped to `io.shafthq.rogterm.android`), `rogterm_keystore_vault`, `rogterm_app_prefs`, `session_cache_v3.json` | Preserves StrongBox/TEE keys and encrypted session state |
| Sealed Lock & WebSocket Path | `rogterm-lock.properties` (`210,000` PBKDF2 default & floor), `/rogterm/ws`, `ROGTERM_*` domain separators | Wire & cryptographic parity across Java 17 and Python 3.10+ |

## 2. Three-Module Topology

| Module | Build Target | Key Classes & Responsibilities |
| :--- | :--- | :--- |
| `protocol-core/` | `protocol-core-1.0.0.jar` (Maven, zero runtime deps) | `LockHashEngine` (`PBKDF2-HMAC-SHA256`), `MacNormalizer`, `PinnedMtlsFactory` (`TLSv1.3` leaf SPKI pinning), `PinnedEcdhE2eeChannel` (`ECDH P-256` + `HKDF-SHA256` + `AES-256-GCM`), `EncryptedRendezvousBeacon`, `AnsiTerminalBuffer` (`20..240` cols x `5..200` rows, 24-bit TrueColor, `?1049h`, `?2026h`, Kitty keyboard), `TerminalAgentStateDetector`, `TerminalKeyEncoder`, `ModifierStateMachine`, `BottomLockStateMachine`, `SessionSummary`, `WireCodec`, `WireFrame`, `WsEnvelope`, `WsEnvelopeCodec`. |
| `rog-server/` | `rog-server/target/rog-pocket-term-daemon.jar` (Maven shaded JAR) | `RogDaemonMain` (CLI, tunnel lifecycle, health probes), `BuildLockConfig`, `RogHardwareGuard` (Gate 0 host seal), `KernelArpMacGate` (Gate 1 L2 ARP & IPv6 neighbor verification), `MtlsWebSocketServer` (Gate 2/3 admission, priority control queue, causal session drain), `GoogleOidcVerifier` (`RS256`/`ES256` JWKS + `±30s` skew + `30s` unknown-`kid` cooldown), `PtySessionManager` (`2 MiB` scrollback ring, `256 KiB` initial tail replay, `tmux` discovery), `LinuxProcTreeInspector`, `HookSignalReader`. |
| `android-app/` | `android-app/build/standalone/rogterm-android-release-signed.apk` (`build-apk.sh`, zero Gradle/zero AAR) | `MainActivity`, `OAuthRedirectActivity`, `TerminalWatchService`, `TerminalWatchController`, `WatchLifecyclePolicy`, `PhoneDeviceGuard` (Keystore/StrongBox `AES-256-GCM` vault), `AndroidLockConfig`, `GooglePkceAuthManager` (RFC 8252 + `PKCE S256`, `"openid email profile"`), `MtlsWsClient` (`1.1s` LAN race + `wss://` E2EE failover), `TerminalSessionModel`, `TerminalSessionAdapter`, `TerminalSessionDiskCache`, `TerminalLineCopyHelper`, `SessionNameStore`, `ThemePalette`, `VerticalTabDrawerView`, `ViewportMetricsCalculator`. |

## 3. Four-Gate Zero-Trust Admission Pipeline

Every session must pass four independent fail-closed cryptographic checks before any shell I/O occurs (detailed in [ADR-001](docs/ADR-001-defense-in-depth-mtls-and-mac-binding.md) and [ADR-002](docs/ADR-002-google-oidc-pkce-native-auth.md)):

1. **Gate 0 — Workstation Startup Hardware Seal (`RogHardwareGuard`):** Computes `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, nic_mac|machine_id|product_name, iterations)` (`210,000` default/floor, configurable up to `2,000,000`) and verifies `ROG_HARDWARE_LOCK_HASH` in constant time (`MessageDigest.isEqual`) before binding any socket (`EX_CONFIG = 78` on mismatch).
2. **Gate 1 — Layer-2 Kernel Neighbor MAC Gate (`KernelArpMacGate`):** For direct LAN peers (IPv4 same-subnet and IPv6 link-local/ULA via `/proc/net/arp` and `ip neigh`, optionally scoped to `ROG_NIC_INTERFACE`), verifies the kernel-observed Layer-2 MAC against `ALLOWED_PHONE_MAC_HASH`. Routed WAN/cellular peers enter rate-limited crypto-bound admission unless `--lan-only` is active.
3. **Gate 2 — Mutual Leaf SPKI Transport & Relay E2EE (`PinnedMtlsFactory` & `PinnedEcdhE2eeChannel`):**
   - **Direct Socket (`:9443`):** Enforces exclusive `TLSv1.3`, `chain.length == 1`, `BasicConstraints: CA:FALSE`, and constant-time leaf `SHA-256(SubjectPublicKeyInfo)` pinning (`PinnedMtlsFactory.SpkiPinnedTrustManager`).
   - **Outbound Relay (`127.0.0.1:9444` behind `cloudflared`):** Executes an application-layer mutual ECDSA-signed ephemeral `ECDH P-256` handshake (`±60s` skew + client-nonce replay cache) and encrypts every frame in monotonic-sequence `AES-256-GCM`.
4. **Gate 3 — OIDC `PKCE S256` Owner Proof & Device Seal (`GoogleOidcVerifier` & `PhoneDeviceGuard`):** Verifies the Google-signed `RS256` or `ES256` `id_token` (`±30s` clock skew, `aud`, optional `azp`, `email_verified`, and `PBKDF2(salt, sub|email) == ALLOWED_GOOGLE_IDENTITY_HASH`), verifies the StrongBox-sealed `ALLOWED_PHONE_DEVICE_HASH`, and returns `rogMacProofHmacHex` in `AUTH_OK` for mutual server attestation. Optionally, the daemon publishes an SPKI-signed `AES-256-GCM` zero-knowledge endpoint payload via `EncryptedRendezvousBeacon` (configurable or disabled with `--no-beacon`).

## 4. Multiplexing, Sequence Watermarks & Causal Replay

Detailed in [ADR-003](docs/ADR-003-posix-pty-and-tmux-live-multiplexer.md), `PtySessionManager` and `MtlsWebSocketServer` decouple POSIX PTY / `tmux` lifetimes from mobile network transitions:

- **Bounded Per-Session Ring Buffer:** Each managed session maintains a `2 MiB` (`2,097,152 B`) circular byte ring with monotonic 64-bit cumulative byte offsets (`totalBytesWritten`), streaming `256 KiB` (`262,144 B`) on cold initial attach along with DEC/Kitty/mouse/focus mode-heal prefixes.
- **Lossless Reconnect Delta Catch-Up:** Clients report per-session byte watermarks (`resumeWatermarks`) on reconnect or attach; when the watermark equals `currentTotal`, zero duplicate output bytes are re-sent, and when within the retained `2 MiB` window, only `[watermark, currentTotal)` is streamed.
- **Priority Control vs. Causal Exit Barrier:** Keepalive `PING -> PONG` and `AUTH_OK` bypass heavy stdout floods (`> 6 MiB`) without triggering slow-consumer disconnects, while session-scoped `SESSION_EXITED` frames wait until all preceding `SESSION_OUTPUT` chunks for that session have flushed.
