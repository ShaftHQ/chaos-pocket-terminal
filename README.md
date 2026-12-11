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
  A mutually hardware-locked, mTLS 1.3 + SPKI-pinned mobile control plane for Linux/Windows workstations and Android (API 29–35) over Local Wi-Fi or Cloudflare Quick Tunnel.
</p>

<p align="center">
  <a href="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/ci.yml"><img src="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/security-audit.yml"><img src="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/security-audit.yml/badge.svg" alt="Chaos Pocket Terminal Security Audit & CodeQL"></a>
  <a href="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/release.yml"><img src="https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <a href="docs/brand/symbol-primary.svg"><img src="https://img.shields.io/badge/brand-Quantum%20Mandate-FF3B4D.svg" alt="Brand: Quantum Mandate"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

## The Problem

Running long-lived agentic CLIs — **`agy`**, **Claude Code**, **Codex**, **Gemini CLI**, **OpenCode**, **GitHub Copilot CLI**, and **Cursor** — traps you at your desk. The moment you step away, you lose visibility into multi-step agent turns, cannot approve interactive prompts or tool confirmations, cannot rename or organize concurrent terminal chats, and cannot intervene from your phone without exposing SSH to the public internet or corrupting live TUI state.

## The Solution

**Chaos Pocket Terminal** is a hardware-locked, zero-trust mobile control plane built to **manage all your agentic CLIs remotely from your phone** over Local Wi-Fi or Cloudflare Quick Tunnel (`--internet-tunnel`).

- **Zero-Trust Security Pyramid:** Zero-CA `TLSv1.3` mTLS with leaf SPKI SHA-256 pinning, application-layer `ECDH P-256` + `AES-256-GCM` E2EE over outbound Cloudflare tunnels, server-observed Layer-2 kernel ARP MAC verification on home LAN, and native Google OIDC **PKCE (`S256`)** identity locking.
- **Built for Agentic Workflows:** Real POSIX PTY + live `tmux` multiplexing, **turn-end & user-prompt notifications (with a master toggle)**, **custom chat naming**, **Light / Dark Mode**, 24-bit TrueColor virtual scrollback, and chained `Ctrl`/`Alt`/`Shift` + 23-key `Fn` mobile controls.
- **Zero Telemetry & Zero Secrets in Git:** No third-party cloud relays, no analytics, and no embedded credentials. Every hardware anchor, keystore, and OAuth client ID stays strictly on your local workstation.

## One-Line Agentic Setup Prompt

Paste this single minified line into your local AI coding agent (`agy`, Claude Code, Codex, Gemini CLI, OpenCode, Copilot CLI, or Cursor) on your workstation to automate inspection, interactive pairing, Google OAuth setup, mTLS sealing, APK signing, and daemon installation:

```text
You are setting up Chaos Pocket Terminal (https://github.com/ShaftHQ/chaos-pocket-terminal) on this workstation for my Android phone; execute this end-to-end safely and interactively: (1) Inspect this workstation (OS, hostname, LAN IPv4, active physical NIC, Java 17+, Maven, Python 3.10+, tmux, Android SDK android-35 + build-tools 35.0.0, and cloudflared), install or report any missing prerequisites, and clone/update https://github.com/ShaftHQ/chaos-pocket-terminal.git (or use the current checkout if already inside the repo); (2) Ask me interactively for my Android device model, Wi-Fi MAC address (or phone LAN IPv4 so you can resolve it via `python3 scripts/rog_phone_fingerprint.py --list-neighbors`), factory device serial number (Settings -> About phone -> Status information), Google account email and numeric OIDC `sub`, and preferred connectivity mode (Cloudflare Quick Tunnel `--internet-tunnel`, static `--cloudflared-token`, or LAN/Tailscale `--port 9443`); (3) Run `python3 scripts/rog_phone_fingerprint.py` with my answers to produce a zero-PII `lock-bundle.json` (0600), then run `python3 scripts/provision_and_lock.py --bundle lock-bundle.json --skip-build` first so it generates `.rogterm-secrets/` and prints my persistent Android release keystore SHA-1 fingerprint; (4) Guide me step-by-step to configure my Google Cloud OAuth 2.0 Android Client ID at https://console.cloud.google.com/auth/overview/personal and https://console.cloud.google.com/auth/clients/create (Application type: Android, Package name: `io.shafthq.rogterm.android`, SHA-1: the exact fingerprint printed in step 3), wait for me to paste back the `<id>.apps.googleusercontent.com` Client ID, and verify PKCE redirect setup; (5) Re-run `python3 scripts/provision_and_lock.py --bundle lock-bundle.json --oauth-client-id <CLIENT_ID>` to generate my unique 1-to-1 mTLS 1.3 ECDSA P-256 keystores, cross-pinned SPKI digests, sealed `rogterm-lock.properties`, shaded daemon JAR (`rog-server/target/rog-pocket-term-daemon.jar`), and signed hardware-locked APK (`android-app/build/standalone/rogterm-android-release-signed.apk`), then run `python3 scripts/test_provisioning_parity.py` to confirm byte-for-byte cryptographic parity; (6) Install, enable, and start the paired daemon on this workstation (`systemctl --user` on Linux or user login autostart on Windows/macOS), verify it is healthy and listening (and capture the active `wss://` tunnel URL if using `--internet-tunnel`), and hand me the exact path to the ready-to-install signed APK plus first-launch instructions; (7) HARD SECURITY RULE: Never commit, stage, or push `.rogterm-secrets/`, `lock-bundle.json`, `rogterm-lock.properties`, `pairing.yaml`, `devices.json`, `.p12`/`.jks`/`.keystore` files, raw MACs/serials, or OAuth Client IDs to Git, and run `git status` at the end to verify a clean working tree.
```

## Architecture

Chaos Pocket Terminal enforces a **Four-Layer Fail-Closed Defense-in-Depth Pyramid** so neither binary runs on unauthorized hardware and no third party — including an Internet relay or CGNAT edge — can inspect, inject, or replay terminal traffic:

| Security Layer | Workstation Daemon (`.jar`) | Android Client (`.apk`) | Cryptographic Primitive |
| :--- | :--- | :--- | :--- |
| **1. Hardware & Device Execution Lock** | Computes `(nic_mac \| /etc/machine-id \| dmi_product_name)` before opening any socket; aborts on mismatch. | Rejects debuggers/emulators; seals the device serial & hardware anchor inside **Android Keystore / StrongBox TEE** against `ALLOWED_PHONE_DEVICE_HASH`. | `PBKDF2-HMAC-SHA256` (`210,000` rounds, 256-bit salt) + constant-time `MessageDigest.isEqual` |
| **2. Dual-Mode Transport & SPKI-Pinned E2EE** | **Direct (`:9443`):** Zero-CA `TLSv1.3` mTLS with client leaf SPKI pin. **Internet Tunnel (`127.0.0.1:9444`):** Mutual ECDSA-signed `ECDH P-256` + `AES-256-GCM` E2EE. | Races **Local Wi-Fi (`1.1s` fast-path mTLS 1.3)** at home and falls back to **Internet `wss://` E2EE** or **WAN/Tailscale mTLS 1.3** anywhere. | `TLSv1.3` (`TLS_AES_256_GCM_SHA384`) + `PinnedEcdhE2eeChannel` (`secp256r1`, `HKDF-SHA256`, monotonic-seq `AES-256-GCM`) |
| **3. Layer-2 MAC Gate & Mutual Host MAC Proof** | `KernelArpMacGate` enforces live `/proc/net/arp` & `ip neigh` L2 Wi-Fi MAC hash verification on same-subnet LAN peers while routing WAN/5G peers into the SPKI crypto gate. | Verifies `rogMacProofHmacHex` in `AUTH_OK`, proving the remote server holds the exact host hardware lock hash. | Challenge-bound `HMAC-SHA256` over `(AUTH_OK \| clientNonce \| serverNonce \| serverSpkiSha256)` |
| **4. Native OIDC PKCE Identity Lock** | `GoogleOidcVerifier` validates the OIDC `id_token` (`RS256` / `ES256` via JWKS) within a `+-60s` anti-replay window against `ALLOWED_GOOGLE_IDENTITY_HASH`. | Native RFC 8252 Custom Tabs / system browser OAuth 2.0 Authorization Code + **PKCE (`S256`)** flow with zero third-party SDKs. | OAuth 2.0 PKCE `S256` + `RS256`/`ES256` JWKS signature + salted `PBKDF2-HMAC-SHA256` identity lock |

### Connectivity Modes

1. **Mode A — Outbound Cloudflare Quick Tunnel (`--internet-tunnel`, Recommended for 5G / CGNAT):** Opens a localhost-only listener (`127.0.0.1:9444`) and spawns an outbound `cloudflared` WebSocket tunnel (`wss://<ephemeral>.trycloudflare.com` or a permanent hostname via `--cloudflared-token`). `PinnedEcdhE2eeChannel` seals every frame — including `AUTH_HELLO` and OIDC tokens — in `AES-256-GCM` before it touches the tunnel edge.
2. **Mode B — Tailscale Mesh or Public WAN IP (`:9443` Direct mTLS 1.3):** Point the Android client's Internet Endpoint to a Tailscale IP (`100.x.y.z:9443`) or static WAN/DDNS host for direct Zero-CA SPKI-pinned `TLSv1.3` mTLS.
3. **Mode C — Automatic Home Wi-Fi Fast-Path (`<LAN_IP>:9443`):** Even with an Internet endpoint configured, the Android app probes your local LAN endpoint for `1.1s` first to connect directly over local Wi-Fi mTLS 1.3 with live Layer-2 kernel ARP MAC verification (`--lan-only` restricts admission strictly to home LAN).

### Core Terminal & Mobile UX

- **Real POSIX PTY + `tmux` Multiplexer:** True `isatty=True` pseudo-terminals (`TERM=xterm-256color`, `COLORTERM=truecolor`, `TIOCSWINSZ` dynamic resize, process-group signals, full alternate-screen `tmux` capture, and 512 KiB ring-buffer delta replay across 5G/Wi-Fi handoffs).
- **Agentic Controls & Notifications:** Background turn-end & interactive user-prompt alerts with a master toggle, custom chat naming for multi-agent sessions, and adaptive Light / Dark Mode.
- **24-Bit TrueColor Virtual Scrollback Engine:** Pure-Java VT100/ECMA-48 engine (`AnsiTerminalBuffer`, 20,000-line ring buffer, `DECSTBM` sticky-HUD, `?2026h/?2026l` synchronized frames, `?1049h/?1049l` alternate screen, and `< 1ms` two-phase reflow).
- **Zero-AAR Native Android Client:** Vertical session tab rail, TeamViewer-style chained 3-state `Ctrl`/`Alt`/`Shift` modifiers, `⏎ Line` and `⚡ Raw` modes, `Fn •••` 23-key tray, and hardware-accelerated Canvas rendering with zero third-party AAR dependencies.

### Verifiable Security Proof Matrix

Every security guarantee in Chaos Pocket Terminal is continuously verified by automated CI gates on every commit and release:

| Security Claim | Cryptographic / Hardening Mechanism | Automated CI Proof Gate |
| :--- | :--- | :--- |
| **Zero-Trust mTLS 1.3 + SPKI Pinning** | Zero-CA single-leaf `ECDSA P-256` (`CA:FALSE`) mutual authentication with constant-time `SHA-256(SPKI)` pinning and rogue-cert rejection. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `test_provisioning_parity.py`) |
| **TLS 1.2 Downgrade Rejection** | Exclusive `TLSv1.3` AEAD cipher enforcement (`setEnabledProtocols({"TLSv1.3"})`); active `TLSv1.2` downgrade handshakes abort fail-closed. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`) |
| **Google OIDC RS256 + Nonce Replay Protection** | Pure-Java `RS256` JWKS verification (`>= 2048`-bit RSA), `alg:none`/embedded-JWK rejection, `±60s` clock window, and single-use nonce anti-replay cache. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `RogServerIntegrationTest`) |
| **Hardware-Lock Single-Bit Tamper Abort** | Constant-time (`MessageDigest.isEqual`) workstation hardware seal and Android device seal checks; any 1-bit hash flip aborts fail-closed (`EX_CONFIG`). | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `ProtocolCoreVerificationTest`) |
| **PBKDF2-600k KDF** | High-iteration `PBKDF2-HMAC-SHA256` key derivation (`600,000` OWASP-recommended rounds with backward-compatible verification) + 256-bit CSPRNG salt. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `test_provisioning_parity.py`) |
| **Hook Signal Path / Symlink Hardening** | Canonicalized private signal directory validation rejecting path traversal (`..`), symlinks, and world-writable targets before consuming hook events. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `Pdca3ServerVerificationTest`) |
| **Paste-Jacking Sanitization** | Bracketed-paste (`ESC[200~` / `ESC[201~`) and control-sequence neutralization stripping dangerous terminal escape/newline injection payloads on paste. | [`ci.yml`](.github/workflows/ci.yml) (`SecurityProofVerificationTest`, `TerminalUiCoreVerificationTest`) |
| **CodeQL SAST + Trivy CVE + CycloneDX SBOM + SLSA Provenance** | Continuous Java/Python/Actions CodeQL SAST, Trivy filesystem & dependency CVE scanning, CycloneDX SBOM generation, and SLSA build provenance attestations. | [`security-audit.yml`](.github/workflows/security-audit.yml) & [`release.yml`](.github/workflows/release.yml) |

## Manual Pairing & Setup

Prefer to run the steps yourself instead of using the agentic setup prompt? All personal identifiers, hardware anchors, and private keystores stay strictly on your local machine (gitignored under `.rogterm-secrets/` and `lock-bundle.json`) and are **never** committed to Git.

### Prerequisites

- **Workstation (Linux / Windows):** Java 17+, Python 3.10+ (stdlib only), `tmux` (recommended), and `cloudflared` (optional, for `--internet-tunnel`).
- **Local Source Builds:** Apache Maven 3.8+ (`mvn`) and Android SDK Platform `android-35` + Build-Tools `35.0.0` (`aapt2`, `d8`, `zipalign`, `apksigner`).

### 1. Configure Google Cloud Android OAuth 2.0 Client ID (Recommended)

1. Open [Google Auth Platform — Personal Mode](https://console.cloud.google.com/auth/overview/personal) (recommended for single-user setups; avoids 7-day testing token expiry) or configure **Audience -> Test users** at [Google Auth Platform Overview](https://console.cloud.google.com/auth/overview).
2. Open [Create OAuth Client ID](https://console.cloud.google.com/auth/clients/create) and select **Application type:** `Android`, **Package name:** `io.shafthq.rogterm.android`, and **SHA-1 certificate fingerprint:** the SHA-1 printed by `scripts/provision_and_lock.py`.
3. Copy the generated Client ID ending in `.apps.googleusercontent.com`.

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

*Tip:* On Android 10+, set your home Wi-Fi network to **Phone MAC** / **Use device MAC** (*Settings -> Connections -> Wi-Fi -> [SSID Gear] -> View more -> MAC address type*) so your home LAN fast-path MAC stays stable across reconnects.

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

# Mode A: Outbound Cloudflare Quick Tunnel + Local Wi-Fi mTLS 1.3 (recommended behind CGNAT)
java -jar rog-server/target/rog-pocket-term-daemon.jar --internet-tunnel

# Mode A (Static Hostname): Permanent Cloudflare Zero-Trust tunnel token
java -jar rog-server/target/rog-pocket-term-daemon.jar --cloudflared-token "<YOUR_CF_TUNNEL_TOKEN>"

# Mode B/C: Direct mTLS 1.3 only (Home Wi-Fi + Tailscale / Public WAN IP)
java -jar rog-server/target/rog-pocket-term-daemon.jar --port 9443

# Strict Home Wi-Fi Only
java -jar rog-server/target/rog-pocket-term-daemon.jar --port 9443 --lan-only
```

Install the signed `.apk` on your Android device, complete the one-time **Keystore / StrongBox Hardware Activation** with your device serial, paste your `wss://` or Tailscale endpoint (your LAN IP is pre-filled), and tap **Sign in with Google**.

### Local Build & Test Commands

All unit, integration, PTY, mTLS 1.3, E2EE MITM-rejection, and Android compile checks run locally without private secrets:

```bash
# 1. Run all Java 17 TestNG suites (protocol-core + rog-server) and package the shaded daemon JAR
mvn -B clean test package

# 2. Smoke-test the packaged daemon CLI
java -jar rog-server/target/rog-pocket-term-daemon.jar --version

# 3. Run Python <-> Java PBKDF2, SPKI, and live TLSv1.3 mTLS parity tests
python3 scripts/test_provisioning_parity.py

# 4. Build and verify the native Android API 35 APK (zero Gradle / zero AAR dependencies)
ANDROID_SDK_ROOT="${ANDROID_HOME:-/path/to/android-sdk}" bash android-app/build-apk.sh
```

To sign locally with a persistent keystore instead of an ephemeral build keystore, export `ROGTERM_RELEASE_STORE_FILE`, `ROGTERM_RELEASE_STORE_PASSWORD`, `ROGTERM_RELEASE_KEY_ALIAS`, and `ROGTERM_RELEASE_KEY_PASSWORD`.

## Configurable Pairing Roadmap

For the upcoming runtime-configurable `pairing.yaml` loader, interactive QR/PAKE bootstrap wizard, dual-pin certificate rotation, multi-device allowlist, and pluggable OIDC providers (`google-oidc-pkce`, `custom-oidc`, `mtls-only`), see [`docs/CONFIGURABLE-PAIRING-PLAN.md`](docs/CONFIGURABLE-PAIRING-PLAN.md).

## CI/CD & GitHub Releases

`ShaftHQ/chaos-pocket-terminal` ships three hardened GitHub Actions workflows with 40-character commit-SHA action pinning and zero-PII enforcement:

- **Continuous Integration (`.github/workflows/ci.yml`):** Enforces 40-char Action SHA pinning and zero-PII/secret-leak hygiene on tracked files, runs `scripts/test_provisioning_parity.py`, executes `mvn -B clean test package` (including `SecurityProofVerificationTest`) on Java 17, compiles and verifies the Android API 35 APK without private secrets, and uploads `chaos-pocket-terminal-ci-verified-apk`.
- **Security Audit & CodeQL (`.github/workflows/security-audit.yml`):** Runs CodeQL SAST across Java, Python, and GitHub Actions, Trivy vulnerability and misconfiguration scanning, CycloneDX SBOM generation, and hardware/PII leak checks on every push, pull request, and weekly schedule.
- **Automated GitHub Releases (`.github/workflows/release.yml`):** Triggered on semantic version tags (`v*`) or manual `workflow_dispatch`. Publishes unsealed zero-PII template artifacts with `SHA256SUMS.txt`, CycloneDX SBOM, and SLSA build provenance attestations:
  - `chaos-pocket-terminal-vX.Y.Z-daemon-template.zip`
  - `chaos-pocket-terminal-vX.Y.Z-android-release-signed.apk` (when optional `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEY_ALIAS`, `ANDROID_KEYSTORE_PASSWORD`, and optional `ANDROID_KEY_PASSWORD` secrets are configured) or `chaos-pocket-terminal-vX.Y.Z-android-template-debug-signed.apk`

> **Security Safeguard:** GitHub Releases intentionally distribute **unsealed template artifacts** only. Private mTLS keystores (`.p12`), hardware lock hashes, and personal OAuth client IDs are never stored in GitHub Secrets or embedded in shared releases.

## Documentation & Directory Map

| Path | Description |
| :--- | :--- |
| `protocol-core/` | Zero-dependency Java 17 crypto & terminal engine (`LockHashEngine`, `PinnedMtlsFactory`, `PinnedEcdhE2eeChannel`, `AnsiTerminalBuffer`) |
| `rog-server/` | Standalone Java 17 workstation daemon (`RogDaemonMain`, `RogHardwareGuard`, `KernelArpMacGate`, `GoogleOidcVerifier`, `PtySessionManager`) |
| `android-app/` | Zero-AAR native Android API 29–35 client (`PhoneDeviceGuard`, `GooglePkceAuthManager`, `MtlsWsClient`, `MainActivity`, `build-apk.sh`) |
| `scripts/` | `rog_phone_fingerprint.py`, `provision_and_lock.py`, `test_provisioning_parity.py`, and `desktop-terminal-hook.sh` |
| `docs/` | Quantum Mandate brand assets (`docs/brand/`), ADRs ([ADR-001](docs/ADR-001-defense-in-depth-mtls-and-mac-binding.md), [ADR-002](docs/ADR-002-google-oidc-pkce-native-auth.md), [ADR-003](docs/ADR-003-posix-pty-and-tmux-live-multiplexer.md)), and [Configurable Pairing Plan](docs/CONFIGURABLE-PAIRING-PLAN.md) |
| `SECURITY.md` & `GLOSSARY.md` | STRIDE / OWASP ASVS 5.0.0 / MASVS v2.1.0 security matrix and project terminology |

## License

MIT licensed. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
