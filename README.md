<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/lockup-light.svg">
    <img alt="Chaos Pocket Terminal Quantum Mandate lockup" src="docs/brand/lockup-light.svg" width="720">
  </picture>
</p>

<h1 align="center">Chaos Pocket Terminal</h1>

<p align="center">
  <strong>Manage All Your Agentic CLIs Remotely From Your Phone — Hardware-Locked, Zero-Trust.</strong><br>
  A mutually hardware-locked, mTLS 1.3 + SPKI-pinned mobile control plane for Linux, Windows, and macOS workstations and Android (API 29–35) over Local Wi-Fi or Cloudflare Quick Tunnel.
</p>

<p align="center">
  <a href="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/ci.yml"><img src="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/security-audit.yml"><img src="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/security-audit.yml/badge.svg" alt="Chaos Pocket Terminal Security Audit & CodeQL"></a>
  <a href="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/release.yml"><img src="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <a href="docs/brand/symbol-primary.svg"><img src="https://img.shields.io/badge/brand-Quantum%20Mandate-FF3B4D.svg" alt="Brand: Quantum Mandate"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="AGENTS.md">Agent Contract</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="SECURITY.md">Security & STRIDE</a> ·
  <a href="GLOSSARY.md">Glossary</a> ·
  <a href="docs/INDEX.md">Docs Index</a>
</p>

## The Problem

Running long-lived agentic CLIs — **`agy`**, **Claude Code**, **Codex**, **Gemini CLI**, **Grok CLI**, **OpenCode**, **GitHub Copilot CLI**, **Cursor**, **Cline**, and **Windsurf** — traps you at your desk. Stepping away means losing visibility into multi-step agent turns, missing interactive confirmations, and being unable to rename or steer concurrent terminal sessions from your phone without exposing SSH to the public internet or corrupting live TUI state.

## The Solution

**Chaos Pocket Terminal** (`v3.5.0`) is a hardware-locked, zero-trust mobile control plane built to **manage all your agentic CLIs remotely from your phone** over Local Wi-Fi or Cloudflare Quick Tunnel (`--internet-tunnel`).

- **Zero-Trust Security Pyramid:** Zero-CA `TLSv1.3` mTLS with leaf SPKI SHA-256 pinning, application-layer `ECDH P-256` + `AES-256-GCM` E2EE over outbound Cloudflare tunnels, server-observed Layer-2 kernel ARP / IPv6 neighbor MAC verification on home LAN, and native Google OIDC **PKCE (`S256`)** identity locking.
- **Built for Agentic Workflows:** Real POSIX PTY + live `tmux` multiplexing, `2 MiB` per-session scrollback ring with sequence-watermarked reconnect delta catch-up, turn-end & user-prompt notifications, custom tab naming, adaptive Light / Dark Mode, 24-bit TrueColor virtual scrollback, and chained `Ctrl`/`Alt`/`Shift` + 23-key `Fn` mobile controls.
- **Zero Analytics & Optional Zero-Knowledge Discovery:** Zero analytics SDKs and zero credentials stored in Git. For dynamic Quick Tunnel URL handoff across mobile networks, the daemon can optionally publish an SPKI-signed `AES-256-GCM` encrypted endpoint payload via `EncryptedRendezvousBeacon` (self-hostable via `--beacon-relay-url` or completely disabled via `--no-beacon`).

## One-Line Agentic Setup Prompt

Use the full copyable interactive provisioning prompt in **[docs/setup/AGENTIC-SETUP-PROMPT.md](docs/setup/AGENTIC-SETUP-PROMPT.md)** — or paste this compact bootstrap instruction into your local coding agent on the workstation:

```text
Read AGENTS.md and docs/setup/AGENTIC-SETUP-PROMPT.md in this repository (or clone https://github.com/ShaftHQ/chaos-pocket-terminal.git first), then execute Steps 1-7 interactively with me to collect my phone MAC, device serial, --google-email, and --google-sub, seal local 0600 credentials, build the signed API 35 APK via android-app/build-apk.sh, verify parity and --doctor health, configure user autostart, and confirm git status --short is clean.
```

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for full module boundaries and wire semantics. Chaos Pocket Terminal enforces a **Four-Layer Fail-Closed Defense-in-Depth Pyramid**:

| Security Layer | Workstation Daemon (`.jar`) | Android Client (`.apk`) | Cryptographic Primitive |
| :--- | :--- | :--- | :--- |
| **1. Hardware & Device Execution Lock** | `RogHardwareGuard` hashes `(nic_mac \| machine_id \| product_name)` before opening any socket; aborts (`EX_CONFIG = 78`) on mismatch. | `PhoneDeviceGuard` seals the device serial & hardware anchor inside **Android Keystore / StrongBox TEE** against `ALLOWED_PHONE_DEVICE_HASH`. | `PBKDF2-HMAC-SHA256` (`210,000` default & floor, configurable up to `2,000,000`, 256-bit salt) + `MessageDigest.isEqual` |
| **2. Dual-Mode Transport & SPKI-Pinned E2EE** | **Direct (`:9443`):** Zero-CA `TLSv1.3` mTLS (`PinnedMtlsFactory`). **Internet Tunnel (`127.0.0.1:9444`):** Mutual ECDSA-signed `ECDH P-256` + `AES-256-GCM` E2EE (`±60s` transcript skew). | `MtlsWsClient` probes **Local Wi-Fi (`1.1s` mTLS 1.3)** on Wi-Fi/VPN (bypassing LAN probe on cellular-only) and fails over to **Internet `wss://` E2EE**. | `TLSv1.3` (`CA:FALSE`, leaf SPKI SHA-256) + `PinnedEcdhE2eeChannel` (`secp256r1`, `HKDF-SHA256`, monotonic-seq `AES-256-GCM`) |
| **3. Layer-2 MAC Gate & Mutual Host MAC Proof** | `KernelArpMacGate` enforces live `/proc/net/arp` & `ip neigh` L2 MAC hash verification on LAN IPv4 and IPv6 link-local/ULA peers. | Verifies `rogMacProofHmacHex` in `AUTH_OK`, proving the remote server holds the sealed host hardware lock hash. | Challenge-bound `HMAC-SHA256` over `(AUTH_OK \| clientNonce \| serverNonce \| serverSpkiSha256)` |
| **4. Native OIDC PKCE Identity Lock** | `GoogleOidcVerifier` validates the OIDC `id_token` (`RS256` / `ES256` via JWKS, `aud` & `azp`) within a `±30s` clock-skew window against `ALLOWED_GOOGLE_IDENTITY_HASH`. | `GooglePkceAuthManager` runs RFC 8252 Custom Tabs OAuth 2.0 + **PKCE (`S256`)** (`"openid email profile"`) with zero third-party SDKs. | OAuth 2.0 PKCE `S256` + `RS256`/`ES256` JWKS signature + salted `PBKDF2-HMAC-SHA256` identity lock |

### Connectivity Modes

1. **Mode A — Outbound Cloudflare Quick Tunnel (`--internet-tunnel`, Recommended for 5G / CGNAT):** Opens a loopback listener (`127.0.0.1:9444`) and manages an outbound `cloudflared` WebSocket tunnel (`wss://<ephemeral>.trycloudflare.com` or static token via `--cloudflared-token-file` / `ROGTERM_CLOUDFLARED_TOKEN`). `PinnedEcdhE2eeChannel` seals every frame — including `AUTH_HELLO` and OIDC tokens — in `AES-256-GCM` before it touches the tunnel edge.
2. **Mode B — Tailscale Mesh or Public WAN IP (`:9443` Direct mTLS 1.3):** Point the Android client's endpoint to a Tailscale IP (`100.x.y.z:9443`) or static WAN/DDNS host for direct Zero-CA SPKI-pinned `TLSv1.3` mTLS.
3. **Mode C — Automatic Home Wi-Fi Fast-Path (`<LAN_IP>:9443`):** Dual LAN and Internet `wss://` endpoints are stored independently; on Wi-Fi, the Android app probes your local LAN endpoint for `1.1s` first for low-latency local mTLS 1.3 with live L2 ARP MAC verification (`--lan-only` restricts admission strictly to home LAN).

### Core Terminal & Mobile UX

- **Real POSIX PTY + `tmux` Multiplexer:** True `isatty=True` pseudo-terminals (`TERM=xterm-256color`, `COLORTERM=truecolor`, `TIOCSWINSZ` dynamic resize across `20..240` cols x `5..200` rows, `2 MiB` (`2,097,152 B`) per-session scrollback ring, `256 KiB` (`262,144 B`) initial tail replay, and zero-byte/delta sequence-watermarked reconnect catch-up).
- **Agentic Controls & Notifications:** Background turn-end & interactive user-prompt alerts (`TerminalAgentStateDetector`) with server clock-skew calibration (`WatchLifecyclePolicy`), custom session renaming, and adaptive Light / Dark Mode (`ThemePalette`).
- **24-Bit TrueColor Virtual Scrollback Engine:** Pure-Java VT100/ECMA-48 engine (`AnsiTerminalBuffer`, 20,000-line segmented block ring, `DECSTBM` sticky-HUD, `?2026h/?2026l` synchronized frames, `?1049h/?1049l` alternate screen, and fast two-phase reflow).
- **Zero-AAR Native Android Client:** Vertical session tab rail (`VerticalTabDrawerView`), chained 3-state `Ctrl`/`Alt`/`Shift` modifiers (`ModifierStateMachine`), `⏎ Line` and `⚡ Raw` modes, `Fn •••` 23-key tray, and zero third-party AAR dependencies.

### Verifiable Security Proof Matrix

| Security Claim | Cryptographic / Hardening Mechanism | Automated CI Proof Gate |
| :--- | :--- | :--- |
| **Zero-Trust mTLS 1.3 + SPKI Pinning** | Zero-CA single-leaf `ECDSA P-256` (`CA:FALSE`) mutual auth with constant-time `SHA-256(SPKI)` pinning (`PinnedMtlsFactory`). | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `test_provisioning_parity.py`) |
| **TLS 1.2 Downgrade Rejection** | Exclusive `TLSv1.3` AEAD enforcement (`setEnabledProtocols({"TLSv1.3"})`); `TLSv1.2` downgrade handshakes abort fail-closed. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`) |
| **Google OIDC RS256/ES256 + Anti-Replay** | Pure-Java `RS256`/`ES256` JWKS verification, `azp`/`aud` binding, `±30s` JWT clock skew, `±60s` `AUTH_HELLO` window, and bounded nonce replay cache. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `RogServerIntegrationTest`) |
| **Hardware-Lock Single-Bit Tamper Abort** | Constant-time (`MessageDigest.isEqual`) workstation seal and Android device seal checks; any 1-bit hash flip aborts fail-closed (`EX_CONFIG`). | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `ProtocolCoreVerificationTest`) |
| **PBKDF2-HMAC-SHA256 Key Stretching** | `PBKDF2-HMAC-SHA256` key derivation (`210,000`-iteration default & floor, configurable up to `2,000,000`) + 256-bit CSPRNG salt (`LockHashEngine`). | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `test_provisioning_parity.py`) |
| **Hook Signal Path / Symlink Hardening** | Atomic `NOFOLLOW_LINKS` private signal directory validation rejecting traversal (`..`) and symlinks (`HookSignalReader`). | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `Pdca3ServerVerificationTest`) |
| **Paste-Jacking Sanitization** | C0/ESC control-sequence neutralization in both bracketed (`ESC[200~`/`ESC[201~`) and raw paste modes (`TerminalKeyEncoder`). | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `TerminalUiCoreVerificationTest`) |
| **CodeQL + Trivy + CycloneDX + SLSA** | Continuous Java/Python/Actions CodeQL SAST, Trivy CVE & secret scan, CycloneDX SBOM, and SLSA build provenance attestations. | [`security-audit.yml`](.github/workflows/security-audit.yml) & [`release.yml`](.github/workflows/release.yml) |

## Manual Pairing & Setup

All personal identifiers, hardware anchors, and private keystores stay strictly on your local workstation (gitignored under `.rogterm-secrets/` and `lock-bundle.json`) and are **never** committed to Git.

### Prerequisites

- **Workstation (Linux / Windows / macOS):** Java 17+, Python 3.10+ (stdlib only), `tmux` (recommended), and `cloudflared` (optional, for `--internet-tunnel`).
- **Local Source Builds:** Apache Maven 3.8+ (`mvn`) and Android SDK Platform `android-35` + Build-Tools `35.0.0` (`aapt2`, `d8`, `zipalign`, `apksigner`).

### 1. Configure Google Cloud Android OAuth 2.0 Client ID

1. Open [Google Auth Platform — Personal Mode](https://console.cloud.google.com/auth/overview/personal) or configure **Audience -> Test users** at [Google Auth Platform Overview](https://console.cloud.google.com/auth/overview).
2. Open [Create OAuth Client ID](https://console.cloud.google.com/auth/clients/create) and select **Application type:** `Android`, **Package name:** `io.shafthq.rogterm.android`, and **SHA-1 certificate fingerprint:** the SHA-1 printed by `scripts/provision_and_lock.py`.
3. Under **Advanced settings**, check **Enable custom URI scheme** (required so `com.googleusercontent.apps.<id>:/oauth2redirect` does not fail with `Error 400: invalid_request`).
4. Copy the generated Client ID ending in `.apps.googleusercontent.com`.

### 2. Generate a Zero-PII Hardware & Device Lock Bundle

```bash
python3 scripts/rog_phone_fingerprint.py \
  --phone-mac "<YOUR_PHONE_WIFI_MAC>" \
  --phone-serial "<YOUR_PHONE_SERIAL_NUMBER>" \
  --google-email "<YOUR_GOOGLE_EMAIL>" \
  --google-sub "<YOUR_GOOGLE_NUMERIC_SUB>" \
  --oauth-client-id "<YOUR_CLIENT_ID>.apps.googleusercontent.com" \
  --json-out lock-bundle.json
```

### 3. Generate mTLS Keystores, Cross-Pin SPKI Digests & Seal Binaries

```bash
python3 scripts/provision_and_lock.py \
  --bundle lock-bundle.json \
  --oauth-client-id "<YOUR_CLIENT_ID>.apps.googleusercontent.com"
```

Outputs:
- **Sealed Workstation Daemon JAR:** `rog-server/target/rog-pocket-term-daemon.jar`
- **Signed Android APK:** `android-app/build/standalone/rogterm-android-release-signed.apk`

### 4. Verify Cryptographic Parity & Launch Daemon

```bash
# Verify Python <-> Java PBKDF2, SPKI, and live TLSv1.3 mTLS parity
python3 scripts/test_provisioning_parity.py

# Run zero-PII local gate diagnostics
java -jar rog-server/target/rog-pocket-term-daemon.jar --doctor

# Mode A: Outbound Cloudflare Quick Tunnel + Local Wi-Fi mTLS 1.3 (optional --no-beacon to disable relay discovery)
java -jar rog-server/target/rog-pocket-term-daemon.jar --internet-tunnel

# Mode A (Static Hostname): Pass permanent Cloudflare token via file or ROGTERM_CLOUDFLARED_TOKEN env (never CLI argv)
java -jar rog-server/target/rog-pocket-term-daemon.jar --cloudflared-token-file ~/.config/rog-pocket-term/cf.token

# Mode B/C: Direct mTLS 1.3 (Home Wi-Fi + Tailscale / Public WAN IP, or add --lan-only for strict LAN)
java -jar rog-server/target/rog-pocket-term-daemon.jar --port 9443
```

### Local Build & Test Commands

```bash
# 1. Run all Java 17 TestNG suites (-Werror) and package the shaded daemon JAR
mvn -B -ntp clean package

# 2. Smoke-test the packaged daemon CLI
java -jar rog-server/target/rog-pocket-term-daemon.jar --version

# 3. Run Python <-> Java PBKDF2, SPKI, and live TLSv1.3 mTLS parity tests
python3 scripts/test_provisioning_parity.py

# 4. Build and verify the native Android API 35 APK (zero Gradle / zero AAR dependencies)
ANDROID_SDK_ROOT="${ANDROID_HOME:-/path/to/android-sdk}" bash android-app/build-apk.sh

# 5. Query or verify the retrospective invariant ledger
python3 scripts/retro_ledger.py verify && python3 scripts/retro_ledger.py render --check
```

## Documentation & Directory Map

| Path | Description |
| :--- | :--- |
| [AGENTS.md](AGENTS.md) & [llms.txt](llms.txt) | Canonical L0 multi-agent contract (10-host parity) and structured `llmstxt.org` index |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Naming bridge (`Chaos Pocket Terminal` ↔ `io.shafthq.rogterm`), 4-gate pipeline, and watermarked replay |
| [docs/INDEX.md](docs/INDEX.md) | Central L1 hub linking [ADR-001](docs/ADR-001-defense-in-depth-mtls-and-mac-binding.md), [ADR-002](docs/ADR-002-google-oidc-pkce-native-auth.md), [ADR-003](docs/ADR-003-posix-pty-and-tmux-live-multiplexer.md), [Configurable Pairing Plan](docs/CONFIGURABLE-PAIRING-PLAN.md), [Active Invariants](docs/retrospectives/ACTIVE_INVARIANTS.md), and brand SVGs ([lockup-dark](docs/brand/lockup-dark.svg), [lockup-light](docs/brand/lockup-light.svg), [symbol-primary](docs/brand/symbol-primary.svg), [symbol-dark](docs/brand/symbol-dark.svg), [symbol-light](docs/brand/symbol-light.svg), [favicon](docs/brand/favicon.svg), [favicon-dark](docs/brand/favicon-dark.svg)) |
| [SECURITY.md](SECURITY.md) & [GLOSSARY.md](GLOSSARY.md) | STRIDE / OWASP ASVS 5.0.0 / MASVS v2.1.0 security matrix, rotation runbook, and ubiquitous domain glossary |
| `protocol-core/`, `rog-server/`, `android-app/`, `scripts/` | Java 17 core & server modules, native API 35 Android client (`build-apk.sh`), and Python 3.10+ stdlib tooling |

## License

MIT licensed. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
