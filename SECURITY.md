# Security Architecture, STRIDE Threat Model & Compliance Matrix — Chaos Pocket Terminal

- **Canonical Governance:** [AGENTS.md](AGENTS.md) | **Architecture:** [ARCHITECTURE.md](ARCHITECTURE.md) | **Docs Hub:** [docs/INDEX.md](docs/INDEX.md) | **Glossary:** [GLOSSARY.md](GLOSSARY.md)
- **Architecture Decision Records:** [ADR-001](docs/ADR-001-defense-in-depth-mtls-and-mac-binding.md) | [ADR-002](docs/ADR-002-google-oidc-pkce-native-auth.md) | [ADR-003](docs/ADR-003-posix-pty-and-tmux-live-multiplexer.md)
- **Audit Standard:** ChaosEngine `security-audit` Governance Specification (Last Audited: `2026-12-12`)
- **Target Posture:** OWASP ASVS v5.0.0 Level 3, OWASP API Security Top 10 (2023), OWASP MASVS v2.1.0 Defense-in-Depth

**Chaos Pocket Terminal** (`ShaftHQ/chaos-pocket-terminal`, package namespace `io.shafthq.rogterm`) grants authenticated remote pseudo-terminal (`PTY`) access from a single owner-controlled Android handheld (`io.shafthq.rogterm.android`) to a single owner-controlled Linux, Windows, or macOS workstation over local Wi-Fi mTLS 1.3 or an outbound E2EE WebSocket tunnel. Because terminal access is equivalent to local user code execution, the system enforces a **Zero-Implicit-Trust, Four-Gate Cryptographic Chain** before spawning or attaching any shell process.

## 1. Four-Gate Admission Architecture

Every inbound connection must clear all four independent security gates sequentially; failure at any gate terminates the socket in constant time without diagnostic oracle leakage:

1. **Gate 0 — Workstation Startup Hardware Seal (`RogHardwareGuard`):** `rog-server` verifies `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, nic_mac|machine_id|product_name, iterations)` (`210,000` default & floor, configurable up to `2,000,000` via `LockHashEngine`) against `ROG_HARDWARE_LOCK_HASH` prior to binding any listener socket (`EX_CONFIG = 78` on mismatch).
2. **Gate 1 — Kernel Layer-2 Neighbor MAC Gate (`KernelArpMacGate`):** Post-`accept()` local LAN peer lookup in `/proc/net/arp` and `ip neigh` / `ip -6 neigh` (covering same-subnet IPv4 plus IPv6 link-local `fe80::/10` and ULA `fc00::/7`, optionally scoped to `ROG_NIC_INTERFACE`) verified via `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, peer_l2_mac, iterations) == ALLOWED_PHONE_MAC_HASH`. Routed WAN peers enter rate-limited crypto-bound admission unless `--lan-only` is active.
3. **Gate 2 — Ephemeral-CA-Free `TLSv1.3` Mutual Auth + Relay E2EE (`PinnedMtlsFactory` & `PinnedEcdhE2eeChannel`):** Direct listeners enforce symmetric `ECDSA P-256 (secp256r1)` mutual certificate verification (`chain.length == 1`, `BasicConstraints: CA:FALSE`) and constant-time `SHA-256(SubjectPublicKeyInfo)` equality (`PinnedMtlsFactory.SpkiPinnedTrustManager`). Loopback relay sockets (`--internet-tunnel`) enforce an SPKI-pinned signed ephemeral `ECDH P-256` + `HKDF-SHA256` + monotonic-sequence `AES-256-GCM` channel (`±60s` skew + client-nonce anti-replay).
4. **Gate 3 — Google OIDC `PKCE S256` + Pure-Java JWKS `RS256`/`ES256` Owner Proof + Device Seal (`GoogleOidcVerifier` & `PhoneDeviceGuard`):** Verifies the Google-signed `RS256` or `ES256` ID token (`<= 16 KiB`, `iss`, `aud`, `azp` when present, `exp`, `iat`, `nbf` within `±30s` clock skew, `email_verified == true`), constant-time `PBKDF2(salt, sub|email.lower()) == ALLOWED_GOOGLE_IDENTITY_HASH`, StrongBox-backed `ALLOWED_PHONE_DEVICE_HASH`, and locked-build `AUTH_HELLO` transcript HMAC + `>= 32`-hex single-use nonce.

## 2. STRIDE Threat Model

| STRIDE Category | Concrete Threat Scenario | Attack Vector | Primary & Secondary Mitigations | Residual Risk |
| :--- | :--- | :--- | :--- | :--- |
| **S — Spoofing** | Rogue device on shared Wi-Fi PSK sniffs 802.11 headers and clones the enrolled Android Wi-Fi MAC. | L2 MAC spoofing + ARP poisoning (`CWE-287`, `CWE-290`). | Attacker clears Gate 1 (`KernelArpMacGate`) but deterministically fails Gate 2 (`TLSv1.3` client `CertificateVerify` pinned to `CLIENT_SPKI_SHA256_HEX`) and Gate 3 (`GoogleOidcVerifier` bound to `ALLOWED_GOOGLE_IDENTITY_HASH`). | **Negligible** ($2^{128}$ P-256 ECDLP hardness). |
| **S — Spoofing** | Evil-Twin AP or relay MITM attempts to impersonate `rog-server` to intercept keystrokes from Android. | Active LAN or relay MITM presenting public-CA TLS cert (`CWE-295`). | `android-app` ignores system/user CAs on the terminal socket and enforces leaf SPKI pinning (`PinnedMtlsFactory` / `PinnedEcdhE2eeChannel`) pinned to `SERVER_SPKI_SHA256_HEX` before sending OIDC tokens or keystrokes. | **Negligible**. |
| **T — Tampering** | Active network attacker modifies, reorders, or replays shell frames in transit. | TCP/WebSocket injection or replay (`CWE-319`, `CWE-345`). | Exclusive `TLSv1.3` AEAD suites and `PinnedEcdhE2eeChannel` monotonic-sequence `AES-256-GCM` frames reject tampered or replayed sequence numbers immediately. | **Negligible**. |
| **T — Tampering** | Forged or alg-confused JWT (`alg: none`, `alg: HS256`, or injected `jwk` header) sent to bypass Gate 3. | JOSE header manipulation (`CWE-347`). | `GoogleOidcVerifier` enforces `alg` $\in$ `{"RS256", "ES256"}`, rejects `jwk`/`jku`/`x5u` headers, resolves `kid` exclusively from HTTPS-fetched Google JWKS (`>= 2048`-bit RSA or P-256 EC), and verifies `aud`, `azp`, `iss`, `exp`, `iat`, and salted `sub\|email` hash. | **Negligible**. |
| **R — Repudiation** | Ambiguity over when a session was admitted, rejected, or restarted. | Unlogged auth failures or raw PII leakage in logs (`CWE-778`, `CWE-532`). | Structured `0600` rolling security telemetry records UTC timestamps, gate outcomes, and redacted digest prefixes while excluding raw MACs, `/etc/machine-id`, OIDC tokens, and keystrokes. | **Low** (local host integrity assumed). |
| **I — Information Disclosure** | Passive sniffing, `/proc/<pid>/cmdline` `ps aux` exposure, or git commit leakage of private keys/hashes. | 802.11 sniffing (`CWE-319`), CLI `argv` leakage (`CWE-214`), or git leaks (`CWE-798`). | `TLSv1.3` / `AES-256-GCM` encrypts all transport; `rog_phone_fingerprint.py` emits only salted PBKDF2 digests (`>= 210,000` rounds); `provision_and_lock.py`, `android-app/build-apk.sh`, and `RogDaemonMain` pass passwords/tokens strictly via environment variables or `0600` files. | **Low**. |
| **D — Denial of Service** | Unauthenticated scanner floods TCP listener or busts JWKS `kid` cache / exhausts scrollback heap. | Connection flood, JWKS `kid` cache-busting, or unbounded scrollback (`OWASP API4:2023`). | Bounded handshake concurrency & deadlines, `4,096`-entry IP rate windows & nonce caches, bounded session cap (`maxSessions=32` default), fixed `2 MiB` (`2,097,152 B`) per-session ring buffer (`256 KiB` initial tail replay), and `30-second` unknown-`kid` JWKS refresh cooldown (`15s` error backoff + `24h` pinned-`kid` stale-if-error). | **Low** (L2 RF jamming remains inherent to Wi-Fi). |
| **E — Elevation of Privilege** | Malicious `tmux` session name or resize payload attempts OS command injection; or stolen `.jar` runs on foreign host. | Argument/shell injection (`CWE-78`) or binary exfiltration (`CWE-287`). | Zero `/bin/sh -c` or `shell=True` calls: `PtySessionManager` invokes fixed-argv vectors gated by `^[A-Za-z0-9._-]{1,64}$`; `RogHardwareGuard` aborts startup on foreign hardware; daemon runs as unprivileged user (never `root`). | **Low**. |

## 3. Standards & CWE Control Matrix

### 3.1 Explicit CWE Mitigation Traceability

| CWE ID | Weakness Title | Enforcement Component | Concrete Technical Control |
| :--- | :--- | :--- | :--- |
| **`CWE-287`** | Improper Authentication | `LockHashEngine`, `KernelArpMacGate`, `PinnedMtlsFactory`, `GoogleOidcVerifier`, `PhoneDeviceGuard` | Compositional 4-gate authentication requiring host hardware seal, kernel L2 neighbor MAC match on LAN, mutual `TLSv1.3` / `PinnedEcdhE2eeChannel` leaf SPKI proof, and Google OIDC `RS256`/`ES256` `sub\|email` + StrongBox device verification. |
| **`CWE-295`** | Improper Certificate Validation | `PinnedMtlsFactory.SpkiPinnedTrustManager`, `PinnedEcdhE2eeChannel`, `provision_and_lock.py` | Ephemeral-CA-free single-leaf chain enforcement (`chain.length == 1`, `BasicConstraints: critical, CA:FALSE`, `checkValidity()`), pinning exact `SHA-256(SubjectPublicKeyInfo)` DER digests via `MessageDigest.isEqual`. |
| **`CWE-319`** | Cleartext Transmission of Sensitive Information | `PinnedMtlsFactory`, `MtlsWebSocketServer`, `AndroidManifest.xml` | Plaintext HTTP/cleartext disabled (`android:usesCleartextTraffic="false"` in `AndroidManifest.xml`); exclusive `TLSv1.3` and `PinnedEcdhE2eeChannel` `AES-256-GCM` protect all OIDC tokens and PTY streams. |
| **`CWE-347`** | Improper Verification of Cryptographic Signature | `GoogleOidcVerifier`, `PinnedMtlsFactory.SpkiPinnedTrustManager` | Enforces `alg` $\in$ `{"RS256", "ES256"}`, rejects embedded `jwk`/`jku`/`x5u` headers, validates `>= 2048`-bit RSA or P-256 EC Google JWKS keys and `SHA256withECDSA` handshakes; verified by `SecurityProofVerificationTest` and `scripts/test_provisioning_parity.py`. |
| **`CWE-78`** | Improper Neutralization of Special Elements used in an OS Command | `PtySessionManager`, `KernelArpMacGate`, `RogHardwareGuard`, `scripts/*.py` | Zero shell concatenation (`Runtime.exec(String)` and `shell=True` banned); fixed `List<String>` argv after `^[A-Za-z0-9._-]{1,64}$` validation; terminal dimensions clamped to `[20..240] x [5..200]` (`AnsiTerminalBuffer`, `ViewportMetricsCalculator`). |
| **`CWE-208`** | Observable Timing Discrepancy | `LockHashEngine`, `PinnedMtlsFactory`, `GooglePkceAuthManager` | All PBKDF2 hash checks, SPKI SHA-256 comparisons, transcript HMACs, and OAuth `state`/`nonce` checks use constant-time `MessageDigest.isEqual` or `hmac.compare_digest`. |
| **`CWE-214`** | Invocation of Process Using Visible Sensitive Information | `scripts/provision_and_lock.py`, `android-app/build-apk.sh`, `RogDaemonMain` | Keystore, APK signing, and tunnel credentials never pass on CLI `argv`; `keytool` (`-storepass:env`), `apksigner` (`env:`), and `cloudflared` (`TUNNEL_TOKEN` env) receive secrets strictly via environment variables or `0600` files. |

### 3.2 OWASP ASVS v5.0.0 Mapping

| ASVS v5.0.0 Domain | Requirement Focus | Implementation |
| :--- | :--- | :--- |
| **V2 Authentication** | Multi-factor cryptographic resistance, key stretching (`>= 210,000` PBKDF2-HMAC-SHA256 iterations). | Combines possession factor (ECDSA P-256 client key + StrongBox device seal + LAN L2 MAC) with federated OIDC (`PKCE S256` Google `id_token`); stretched with 256-bit salt and `210,000` default/minimum PBKDF2 rounds (`LockHashEngine` (`PBKDF2_ITERATIONS`), configurable up to `2,000,000`). |
| **V3 Session Management** | Cryptographic session binding, bounded token freshness, replay resistance. | WebSocket sessions bind to peer SPKI + verified OIDC subject + single-use `AUTH_HELLO` nonce; per-session `2 MiB` circular scrollback ring buffers track monotonic sequence watermarks. |
| **V5 Input Validation & Execution** | OS command injection prevention and strict JSON/wire parsing. | Bounded frame & JSON depth/size limits across `WireCodec` and `WsEnvelopeCodec`; paste-jacking C0/ESC sanitization in `TerminalKeyEncoder`; fixed-argv PTY/`tmux` execution. |
| **V6 Cryptography at Rest** | Approved NIST curves, CSPRNG entropy, zero static keys in Git. | `secrets.token_hex(32)` / `SecureRandom` for salts & passwords; `secp256r1` (`ECDSA P-256`) for mTLS/E2EE; `RSA-4096` for APK signing; partitioned server vs. client secrets. |
| **V9 Communications Security** | `TLSv1.3` only, mutual authentication, leaf SPKI pinning. | `setEnabledProtocols(new String[]{"TLSv1.3"})`, `setNeedClientAuth(true)`, mutual leaf SPKI SHA-256 pinning with zero fallback to TLS 1.2 or public CAs on direct sockets, plus `PinnedEcdhE2eeChannel` over relays. |
| **V12 Configuration & Supply Chain** | Least-privilege file permissions, immutable manifest, SHA-pinned CI. | Secret files written atomically with `0600` inside `0700` directories (`NOFOLLOW_LINKS`); OAuth manifest scheme staged in `$BUILD_DIR` without mutating tracked `AndroidManifest.xml`; 40-char Action SHA pins. |

### 3.3 OWASP API Security Top 10 (2023) Mapping

| OWASP API 2023 ID | Risk Category | Architectural Control |
| :--- | :--- | :--- |
| **`API1:2023`** | Broken Object Level Authorization | Single-owner model: every session in `PtySessionManager` is accessible exclusively after clearing `CLIENT_SPKI_SHA256_HEX` + `ALLOWED_GOOGLE_IDENTITY_HASH` + `ALLOWED_PHONE_DEVICE_HASH`. |
| **`API2:2023`** | Broken Authentication | Mutual `TLSv1.3` / `PinnedEcdhE2eeChannel` SPKI pinning + RFC 8252 `PKCE S256` OIDC + pure-Java `RS256`/`ES256` JWKS verification ([ADR-001](docs/ADR-001-defense-in-depth-mtls-and-mac-binding.md), [ADR-002](docs/ADR-002-google-oidc-pkce-native-auth.md)). |
| **`API4:2023`** | Unrestricted Resource Consumption | Bounded upgrade headers (`32 KiB`), handshake deadlines, `maxSessions=32` default cap, `2 MiB` per-session circular scrollback ring (`256 KiB` initial tail replay), `256 KiB` JWKS/beacon HTTP body caps, and `30-second` unknown-`kid` JWKS refresh cooldown. |
| **`API5:2023`** | Broken Function Level Authorization | Provisioning (`rog_phone_fingerprint.py`, `provision_and_lock.py`) is strictly local CLI; wire protocol exposes zero privilege-escalation or remote configuration-mutation opcodes. |
| **`API7:2023`** | Server-Side Request Forgery (SSRF) | `GoogleOidcVerifier` fetches only the pinned `https://www.googleapis.com/oauth2/v3/certs` endpoint (ignoring any JWT `jku`/`x5u` URLs), and optional `EncryptedRendezvousBeacon` uses only the operator-configured HTTPS relay (`--no-beacon` disables it completely). |
| **`API8:2023`** | Security Misconfiguration | Fail-closed startup: missing, group/world-readable, symlinked, placeholder, or mismatched `rogterm-lock.properties` aborts immediately (`EX_CONFIG = 78`). |
| **`API10:2023`** | Unsafe Consumption of APIs | Google JWKS and rendezvous responses are byte-capped (`256 KiB`), depth-bounded, signature-verified, and fetched exclusively over HTTPS. |

### 3.4 OWASP MASVS v2.1.0 Mapping (`io.shafthq.rogterm.android`)

| MASVS v2.1.0 Control | Requirement | Android Implementation |
| :--- | :--- | :--- |
| **`MASVS-STORAGE-1 / 2`** | Secure private storage; prevent backup/log leakage. | `android:allowBackup="false"` in `AndroidManifest.xml`; `PhoneDeviceGuard` seals tokens and preferences under `AES-256-GCM` backed by Android Keystore / StrongBox; partitioned `rogterm-lock.properties` excludes `SERVER_KEYSTORE_PASSWORD`. |
| **`MASVS-CRYPTO-1 / 2`** | Strong cryptography and key lifecycle management. | Client `ECDSA P-256` keypair (`android-client-mtls.p12`) with 256-bit random password plus hardware-backed Keystore / StrongBox master key (Keystore alias `MASTER_AES256_GCM` (`io.shafthq.rogterm.android`)). |
| **`MASVS-AUTH-1 / 2`** | Standards-compliant native mobile authentication. | `GooglePkceAuthManager` runs RFC 8252 Custom Tabs OAuth 2.0 + `PKCE S256` (`"openid email profile"`, 128-bit `state` & `nonce`) bound to `io.shafthq.rogterm.android` + release APK signing `SHA-1`. |
| **`MASVS-NETWORK-1 / 2`** | Encrypted transport and public-key pinning bypassing rogue CAs. | `TLSv1.3` only, `android:usesCleartextTraffic="false"`, `PinnedMtlsFactory.SpkiPinnedTrustManager` and `PinnedEcdhE2eeChannel` pinning `SERVER_SPKI_SHA256_HEX` directly. |
| **`MASVS-PLATFORM-1`** | Safe IPC, WebView avoidance, and deep-link validation. | Zero embedded `WebView` OAuth bridges; `OAuthRedirectActivity` enforces `singleTask` launch mode, full configuration-change retention, and constant-time `state` validation. |
| **`MASVS-CODE-4`** | Input boundary validation & supply-chain reproducibility. | `-Xlint:all,-serial -Werror` compilation across Java 17 & Android API 35 (`build-apk.sh`), persistent `RSA-4096` APK v2/v3 signing, and SHA-pinned CI verification. |

## 4. Continuous Automated CI/CD Security Verification Pipeline

| Pipeline / Artifact | Workflow | Verified Security Controls |
| :--- | :--- | :--- |
| **`SecurityProofVerificationTest`, `ServerSecurityProofVerificationTest` & TestNG Suites** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Proves live `TLSv1.3` mTLS leaf SPKI pinning, `TLSv1.2` downgrade rejection, Google OIDC `RS256`/`ES256` + `±30s` skew + nonce anti-replay, single-bit hardware-lock tamper aborts, `PBKDF2-HMAC-SHA256` (`>= 210,000` rounds) derivation, `NOFOLLOW_LINKS` hook hardening, and paste-jacking C0/ESC sanitization. |
| **Python ↔ Java Provisioning Parity (`scripts/test_provisioning_parity.py`)** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Verifies byte-for-byte `PBKDF2-HMAC-SHA256` parity, RFC 5280 SPKI DER hashing, `0600` file permissions, staged manifest immutability, zero-PII lock bundle redaction, and live `TLSv1.3` mTLS handshakes. |
| **Governance, Budget, Ledger & Zero-AAR Android API 35 Gate** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Enforces 10-host agent parity, L0/L1 context budgets, retrospective ledger integrity (`scripts/retro_ledger.py verify`), `-Werror` API 35 compilation (`android-app/build-apk.sh`), and zero secret/hardware/PII leaks. |
| **CodeQL SAST & Trivy CVE / Secret Scan** | [`.github/workflows/security-audit.yml`](.github/workflows/security-audit.yml) | Runs GitHub CodeQL across Java, Python, and GitHub Actions plus Trivy vulnerability, secret, and misconfiguration scanning. |
| **CycloneDX SBOM & SLSA Build Provenance** | [`.github/workflows/security-audit.yml`](.github/workflows/security-audit.yml), [`.github/workflows/release.yml`](.github/workflows/release.yml) | Emits CycloneDX SBOMs, `SHA256SUMS.txt`, and SLSA build provenance attestations for unsealed release templates. |

## 5. Secret Hygiene, Key Rotation & Emergency Revocation Runbook

### 5.1 Mandatory Forbidden Git Globs
Aligned with [`docs/governance/canonical-facts.json`](docs/governance/canonical-facts.json), these paths hold per-installation secrets and **must never** be staged, committed, or indexed by coding agents:
- `.rogterm-secrets/**`
- `**/*.p12`, `**/*.pfx`, `**/*.jks`, `**/*.keystore`
- `**/rogterm-lock.properties`
- `lock-bundle*.json`, `pairing.yaml`, `devices.json`

### 5.2 Routine mTLS Key Rotation & Emergency Phone Revocation
If the enrolled Android handheld is lost, serviced, or its home Wi-Fi MAC changes:
1. **Immediate Revocation (< 5 seconds):** Stop `rog-server` or remove the active `rogterm-lock.properties` (from `~/.config/rog-pocket-term/` or local build resources). Without valid sealed properties, `rog-server` fails closed (`EX_CONFIG = 78`).
2. **Identity-Safe Cryptographic Re-Keying (< 30 seconds):** Always pass your explicit owner identity flags (`--google-email` and `--google-sub`, or `--reuse-identity-from <PREVIOUS_BUNDLE>`) so `ALLOWED_GOOGLE_IDENTITY_HASH` is never overwritten by a test placeholder:
   ```bash
   python3 scripts/rog_phone_fingerprint.py \
     --phone-ip "<NEW_OR_CURRENT_PHONE_LAN_IP>" \
     --phone-serial "<PHONE_SERIAL_NUMBER>" \
     --google-email "<OWNER_GOOGLE_EMAIL>" \
     --google-sub "<OWNER_GOOGLE_NUMERIC_SUB>" \
     --json-out lock-bundle.json

   python3 scripts/provision_and_lock.py \
     --bundle lock-bundle.json \
     --oauth-client-id "<YOUR_CLIENT_ID>.apps.googleusercontent.com"
   ```
   This mints a fresh `INSTALLATION_SALT_HEX` and fresh `ECDSA P-256` server and client keypairs with new SPKI SHA-256 pins (instantly invalidating any previously issued APK's client `.p12`), while preserving `.rogterm-secrets/android-release-signing.p12` so your Google Cloud Android OAuth Client ID (`SHA-1`) continues working without reconfiguration. Pass `--rotate-apk-keystore` only if `.rogterm-secrets/` itself is suspected of compromise.

## 6. Vulnerability Disclosure Policy

If you discover a cryptographic, framing, authentication, or command-isolation vulnerability in **Chaos Pocket Terminal**:
1. **Do not** open a public GitHub Issue containing exploit payloads or live hardware bundle data.
2. Report privately via **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) on `ShaftHQ/chaos-pocket-terminal`.
3. Include the affected module (`protocol-core`, `rog-server`, `android-app`, or `scripts/`), reproduction steps, and CWE classification. Target triage SLA is **48 hours**.
