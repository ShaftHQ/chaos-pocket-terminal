# Canonical Glossary — Chaos Pocket Terminal

- **Canonical Governance:** [AGENTS.md](AGENTS.md) | **Architecture:** [ARCHITECTURE.md](ARCHITECTURE.md) | **Security:** [SECURITY.md](SECURITY.md) | **Docs Hub:** [docs/INDEX.md](docs/INDEX.md)
- **Architecture Decision Records:** [ADR-001](docs/ADR-001-defense-in-depth-mtls-and-mac-binding.md) | [ADR-002](docs/ADR-002-google-oidc-pkce-native-auth.md) | [ADR-003](docs/ADR-003-posix-pty-and-tmux-live-multiplexer.md)
- **Last Verified:** `2026-12-12`
- **Scope:** Shared cryptographic, networking, terminal multiplexing, context-governance, and mobile UX terminology across `protocol-core`, `rog-server`, `android-app` (`io.shafthq.rogterm.android`), and `scripts/`.

## Core Domain Terms

### 1. Workstation Hardware Seal (`RogHardwareGuard`)
- **Definition:** Startup hardware-attestation lock that cryptographically binds a `rog-server` daemon instance and its sealed `rogterm-lock.properties` exclusively to a single physical Linux, Windows, or macOS workstation.
- **Cryptographic Formula:**
  $$\text{ROG\_HARDWARE\_LOCK\_HASH} = \text{PBKDF2-HMAC-SHA256}\left(\text{salt}=\text{INSTALLATION\_SALT\_HEX},\ \text{payload}=\text{nic\_mac}\,\|\,\text{machine\_id}\,\|\,\text{product\_name},\ c=210{,}000,\ \text{dkLen}=32\right)$$
  *(Default and minimum iteration floor `c = 210,000`, configurable up to `2,000,000` via `PBKDF2_ITERATIONS` in `LockHashEngine`.)*
- **Canonical Inputs:**
  - `nic_mac`: Active physical Wi-Fi/Ethernet NIC hardware MAC normalized to lowercase `aa:bb:cc:dd:ee:ff` (ignoring virtual/tunnel interfaces).
  - `machine_id`: Trimmed lowercase OS installation anchor (`/etc/machine-id` on Linux, `MachineGuid` on Windows, `IOPlatformUUID` on macOS).
  - `product_name`: Trimmed SMBIOS/DMI or platform model identifier (e.g., `Workstation-14-Pro`).
- **Failure Mode:** Constant-time comparison (`MessageDigest.isEqual`) runs before opening any socket; any mismatch aborts server startup immediately (`Exit Code 78 / EX_CONFIG`).

### 2. Layer-2 Neighbor MAC Gate (`KernelArpMacGate`)
- **Definition:** Kernel-backed Layer-2 admission control enforced on `rog-server` for local LAN peers (same-subnet IPv4 plus IPv6 link-local `fe80::/10` and ULA `fc00::/7`).
- **Mechanism:** Resolves the peer IP against `/proc/net/arp` and `ip neigh` / `ip -6 neigh` (optionally scoped to `ROG_NIC_INTERFACE`), derives `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, peer_l2_mac, iterations)`, and verifies `ALLOWED_PHONE_MAC_HASH` in constant time (`ADR-001`).
- **Security Role:** Blocks unauthorized local LAN devices at Layer 2 while circumventing Android 10–16's userspace `02:00:00:00:00:00` MAC sandbox by inspecting the kernel neighbor table directly on the workstation.

### 3. Leaf `SPKI Pinning` & Relay E2EE (`PinnedMtlsFactory` & `PinnedEcdhE2eeChannel`)
- **Definition:** Ephemeral-CA-free, 1-to-1 mutual authentication pinning the SHA-256 digest of each endpoint's raw X.509 `SubjectPublicKeyInfo` (RFC 5280 ASN.1 DER bytes, `cert.getPublicKey().getEncoded()`).
- **Cryptographic Profile:**
  - **Direct Transport (`:9443`):** Exclusive `TLSv1.3` with self-signed **ECDSA NIST P-256 (`secp256r1`)** leaf certificates (`BasicConstraints: critical, CA:FALSE`, `chain.length == 1`) verified by `PinnedMtlsFactory.SpkiPinnedTrustManager`.
  - **Relay Transport (`127.0.0.1:9444`):** Mutual SPKI-pinned ECDSA-signed ephemeral `ECDH P-256` handshake (`E2EE_INIT` / `E2EE_REPLY`, `±60s` skew, client-nonce replay cache) deriving directional `HKDF-SHA256` keys for monotonic-sequence `AES-256-GCM` frames (`PinnedEcdhE2eeChannel`).

### 4. Native OIDC `PKCE S256` (`GooglePkceAuthManager` & `GoogleOidcVerifier`)
- **Definition:** RFC 7636 Proof Key for Code Exchange (`S256`) combined with RFC 8252 native Custom Tabs OAuth 2.0 / OpenID Connect authentication (`ADR-002`).
- **Mechanism:** `android-app` requests `"openid email profile"` scopes with a 256-bit `code_verifier` and exchanges the code via the reverse-DNS redirect bound to `io.shafthq.rogterm.android` + APK signing `SHA-1`. `rog-server` verifies the `RS256` or `ES256` JWT signature (`<= 16 KiB`) against Google's HTTPS JWKS (`±30s` clock skew, `30s` unknown-`kid` refresh cooldown, `aud` & `azp` checks) and validates `PBKDF2(salt, sub + "|" + email.lower()) == ALLOWED_GOOGLE_IDENTITY_HASH`.

### 5. PTY Multiplexer & `2 MiB` Watermarked Scrollback Ring (`PtySessionManager`)
- **Definition:** Server-side POSIX pseudo-terminal (`pty(7)`) session manager and shell-free `tmux` bridge (`ADR-003`).
- **Capabilities:**
  - Allocates real master/slave PTY descriptors (`setsid`, `TIOCSCTTY`) with `TERM=xterm-256color` and `COLORTERM=truecolor`.
  - Clamps mobile viewport geometry to `[20..240]` cols x `[5..200]` rows (`AnsiTerminalBuffer`, `ViewportMetricsCalculator`) before applying `TIOCSWINSZ` + `SIGWINCH`.
  - Maintains a **`2 MiB` (`2,097,152`-byte) per-session circular scrollback ring buffer** (`256 KiB` / `262,144`-byte cold initial tail replay) paired with monotonic 64-bit cumulative byte sequence watermarks.

### 6. Sequence Watermark (`outputWatermark` / `resumeWatermarks`)
- **Definition:** Monotonically increasing 64-bit cumulative byte counter (`totalBytesWritten`, carried via `startOffset`, `endOffset`, `outputWatermark`, and `resumeWatermarks` in `WsEnvelope`) identifying exact byte positions in a session's PTY output stream.
- **Role:** Enables lossless zero-duplicate reconnect delta catch-up (`[watermark, currentTotal)`) across Wi-Fi/5G handoffs and guarantees causal ordering so all pre-exit output bytes flush before `SESSION_EXITED` is delivered.

### 7. Progressive Agentic Context Tiers (`L0 / L1 / L2`)
- **Definition:** Machine-enforced context-budget hierarchy (`docs/governance/always-loaded-budget.json`) preventing prompt bloat while maintaining 10-host coding-agent parity:
  - **L0 (Always-Loaded Contract):** Canonical [AGENTS.md](AGENTS.md) (`<= 4,096 B`, `<= 95` lines) plus thin zero-duplication host shims (`<= 384 B` each, stamped with `GOVERNANCE-CONTRACT-SHA256`, `<= 4,480 B` single-host total).
  - **L1 (On-Demand Navigation & Digests):** [docs/INDEX.md](docs/INDEX.md), [llms.txt](llms.txt), [docs/retrospectives/ACTIVE_INVARIANTS.md](docs/retrospectives/ACTIVE_INVARIANTS.md) (`<= 2,560 B` each), and [ARCHITECTURE.md](ARCHITECTURE.md).
  - **L2 (Deep Domain Specs & ADRs):** [SECURITY.md](SECURITY.md), [GLOSSARY.md](GLOSSARY.md), [README.md](README.md), [docs/setup/AGENTIC-SETUP-PROMPT.md](docs/setup/AGENTIC-SETUP-PROMPT.md), and `docs/ADR-001..003`, loaded only when modifying those domains.

### 8. Quantum Mandate UI
- **Definition:** Mobile-first terminal design system for `io.shafthq.rogterm.android` (`MainActivity`, `ThemePalette`, `VerticalTabDrawerView`).
- **Core UX Invariants:** Adaptive AMOLED Dark & high-contrast Light palettes, 24-bit TrueColor rendering (`TerminalSessionAdapter`), chained 3-state `Ctrl`/`Alt`/`Shift` dock + 23-key `Fn` tray (`ModifierStateMachine`), `⏎ Line` vs. `⚡ Raw` modes, and `BottomLockStateMachine` `Auto-Follow` unread jump pill.

## Supporting Provisioning Vocabulary

| Term | Artifact / Key | Purpose |
| :--- | :--- | :--- |
| **`Installation Salt`** | `INSTALLATION_SALT_HEX` | Per-provisioning 32-byte (`64`-hex-char) CSPRNG salt shared across all PBKDF2 locks. |
| **`Lock Bundle`** | `lock-bundle.json` (`0600`) | Zero-PII JSON bundle emitted by `scripts/rog_phone_fingerprint.py` containing only the salt, salted PBKDF2 digests, and LAN parameters. |
| **`Phone Device Seal`** | `ALLOWED_PHONE_DEVICE_HASH` | Salted PBKDF2 digest of the handset serial / StrongBox seal verified by `PhoneDeviceGuard` and `MtlsWebSocketServer`. |
| **`Per-SSID Randomized MAC`** | IEEE 802 LAA bit (`octet[0] & 0x02 != 0`) | Android 10–16 per-SSID Locally Administered MAC mode; contrasts with factory `Phone MAC` mode. |
