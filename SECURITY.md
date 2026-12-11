# Security Architecture, STRIDE Threat Model & Compliance Matrix — `rog-pocket-term`

**Audit Standard:** ChaosEngine `security-audit` Governance Specification  
**Last Audited:** 2026-12-12  
**Target Posture:** OWASP ASVS v5.0.0 Level 3 (Cryptographic & Auth Controls), OWASP API Security Top 10 (2023), OWASP MASVS v2.1.0 Defense-in-Depth  

`rog-pocket-term` (Chaos Pocket Terminal) grants authenticated remote pseudo-terminal (`PTY`) access from a single owner-controlled Android handheld (`io.shafthq.rogterm.android`) to a single owner-controlled Linux or Windows workstation over a local Wi-Fi network or E2EE Internet tunnel. Because terminal access is equivalent to local user code execution, the system enforces a **Zero-Implicit-Trust, Four-Gate Cryptographic Chain** before spawning or attaching any shell process.

## 1. Four-Gate Admission Architecture

Every inbound connection must clear all four independent security gates sequentially; failure at any gate terminates the socket in constant time without diagnostic oracle leakage:

1. **Gate 0 — Host Startup `ROG Hardware Seal`:** `rog-server` verifies `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, rog_mac|machine_id|product_name, 210_000)` against `ROG_HARDWARE_LOCK_HASH` prior to binding `SSLServerSocket`.
2. **Gate 1 — Kernel `L2 ARP MAC Gate`:** Post-`accept()` peer IPv4 lookup in `/proc/net/arp` (scoped to `ROG_NIC_INTERFACE`, `ATF_COM = 0x2`) verified via `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, peer_l2_mac, 210_000) == ALLOWED_PHONE_MAC_HASH`.
3. **Gate 2 — Ephemeral-CA-Free `TLSv1.3` Mutual Auth + Leaf `SPKI Pinning`:** Symmetric `ECDSA P-256 (secp256r1)` mutual certificate verification requiring `chain.length == 1`, `BasicConstraints: CA:FALSE`, and constant-time `SHA-256(SubjectPublicKeyInfo)` equality against `CLIENT_SPKI_SHA256_HEX` and `SERVER_SPKI_SHA256_HEX`.
4. **Gate 3 — Google OIDC `PKCE S256` + Pure-Java JWKS `RS256` Owner Proof + `Phone Device Seal`:** Verifies Google-signed `RS256` ID token (`iss`, `aud`, `exp`, `iat`, `email_verified`, `nonce`), constant-time `PBKDF2(salt, sub|email.lower()) == ALLOWED_GOOGLE_IDENTITY_HASH`, and `PBKDF2(salt, phone_device_anchor) == ALLOWED_PHONE_DEVICE_HASH`.

## 2. STRIDE Threat Model

| STRIDE Category | Concrete Threat Scenario | Attack Vector | Primary & Secondary Mitigations | Residual Risk |
| :--- | :--- | :--- | :--- | :--- |
| **S — Spoofing** | Rogue device on shared Wi-Fi PSK sniffs 802.11 headers and clones the enrolled Android handheld Wi-Fi MAC (`macchanger`). | L2 MAC spoofing + ARP poisoning (`CWE-287`, `CWE-290`). | Attacker clears Gate 1 (`L2 ARP MAC Gate`) but deterministically fails Gate 2 (`TLSv1.3` client `CertificateVerify` pinned to `CLIENT_SPKI_SHA256_HEX`) and Gate 3 (`RS256` Google OIDC `id_token` bound to `ALLOWED_GOOGLE_IDENTITY_HASH`). | **Negligible** ($2^{128}$ P-256 ECDLP hardness). |
| **S — Spoofing** | Evil-Twin AP / ARP MITM attempts to impersonate `rog-server` to intercept keystrokes from the Android handheld. | Active LAN MITM presenting self-signed or public-CA TLS cert (`CWE-295`). | `android-app` ignores system/user CAs on the terminal socket and enforces strict leaf `SPKI Pinning` (`SERVER_SPKI_SHA256_HEX`) over `TLSv1.3` before sending OIDC tokens or keystrokes. | **Negligible**. |
| **T — Tampering** | Active LAN attacker modifies or injects shell frames (`rm -rf`, keystroke injection) in transit. | TCP stream injection / packet mangling (`CWE-319`, `CWE-345`). | Exclusive `TLSv1.3` AEAD cipher suites (`TLS_AES_256_GCM_SHA384` / `TLS_AES_128_GCM_SHA256` / `TLS_CHACHA20_POLY1305_SHA256`) authenticate every record with per-record sequence nonces. | **Negligible**. |
| **T — Tampering** | Forged or alg-confused JWT (`alg: none`, `alg: HS256` signed with public RSA key, or injected `jwk` header) sent to bypass Gate 3. | JOSE header manipulation (`CWE-347`). | Pure-Java verifier hard-enforces `alg == "RS256"`, rejects `jwk`/`jku`/`x5u` headers, resolves `kid` exclusively from HTTPS-fetched Google JWKS (`>= 2048`-bit RSA), and verifies `aud`, `iss`, `exp`, and salted `sub\|email` hash. | **Negligible**. |
| **R — Repudiation** | Ambiguity over when a PTY session was opened, resumed, resized, or rejected by an admission gate. | Unlogged auth failures or raw PII leakage in audit logs (`CWE-778`, `CWE-532`). | Structured security audit events record UTC ISO-8601 timestamps, gate stage (`GATE_0`..`GATE_3`), session UUID, and truncated 8-hex SPKI prefix while redacting raw MACs, tokens, and keystrokes. | **Low** (local host integrity assumed). |
| **I — Information Disclosure** | Passive Wi-Fi packet capture or chat/CI exposure of raw `/etc/machine-id`, hardware MACs, or keystore passwords. | 802.11 sniffing (`CWE-319`), CLI `ps aux` leakage (`CWE-214`), or git commit leaks (`CWE-798`). | `TLSv1.3` forward-secret ECDHE encrypts all transport; `rog_phone_fingerprint.py` emits *only* 210,000-iteration salted PBKDF2 hashes; `provision_and_lock.py` passes `keytool` & Gradle passwords via `env` (`-storepass:env`) and enforces `0600` file modes; CI blocks `.p12` / `rogterm-lock.properties` commits. | **Low**. |
| **D — Denial of Service** | Unauthenticated LAN scanner floods TCP port `9443` to exhaust PBKDF2 CPU, JWKS HTTP refreshes, or PTY descriptors / heap memory. | Connection flood, JWKS `kid` cache-busting, or unbounded scrollback allocation (`OWASP API4:2023`). | Pre-TLS `L2 ARP MAC Gate` drops unauthorized LAN peers immediately; handshake read timeouts (`5s`), bounded concurrent PTY cap (`<= 4`), fixed `512 KiB` ring buffer ceiling (`<= 2 MiB` total), and 5-minute JWKS refresh cooldown prevent resource exhaustion. | **Low** (L2 RF jamming remains inherent to Wi-Fi). |
| **E — Elevation of Privilege** | Malicious `tmux` session name or resize payload attempts OS command injection (`; sh -c ...`, `-S /tmp/evil`) when attaching multiplexer; or stolen `.jar` runs on attacker PC. | Argument/shell injection (`CWE-78`) or binary exfiltration (`CWE-287`). | Zero `/bin/sh -c` calls: `tmux` executes via fixed argv (`["/usr/bin/tmux", "new-session", "-A", "-s", name]`) gated by strict `^[A-Za-z0-9._-]{1,64}$` allowlist (no leading `-`); `ROG Hardware Seal` aborts startup on foreign hardware; server runs strictly as unprivileged desktop user (never `root`). | **Low**. |

## 3. Standards & CWE Control Matrix

### 3.1 Explicit CWE Mitigation Traceability

| CWE ID | Weakness Title | Enforcement Component | Concrete Technical Control |
| :--- | :--- | :--- | :--- |
| **`CWE-287`** | Improper Authentication | `LockHashEngine`, `L2ArpMacGate`, `MtlsContextFactory`, `GoogleOidcVerifier` | Compositional 4-gate authentication requiring host DMI/`machine-id` hardware seal, kernel ARP MAC match, mutual `TLSv1.3` ECDSA P-256 client certificate proof, and Google OIDC `RS256` `sub\|email` PBKDF2 verification. |
| **`CWE-295`** | Improper Certificate Validation | `LeafSpkiPinningTrustManager` (`rog-server` & `android-app`), `provision_and_lock.py` | Ephemeral-CA-free single-leaf chain enforcement (`chain.length == 1`, `BasicConstraints: critical, CA:FALSE`, `checkValidity()`), pinning exact `SHA-256(SubjectPublicKeyInfo)` DER digests via `MessageDigest.isEqual`. |
| **`CWE-319`** | Cleartext Transmission of Sensitive Information | `SSLServerSocket` / `SSLSocket`, Android `network_security_config.xml` | Plaintext TCP/HTTP disabled (`cleartextTrafficPermitted="false"`); only `TLSv1.3` forward-secret AEAD suites enabled; OIDC `id_token` and all PTY streams ride exclusively inside the pinned mTLS 1.3 tunnel. |
| **`CWE-347`** | Improper Verification of Cryptographic Signature | `GoogleOidcVerifier`, `LeafSpkiPinningTrustManager` | Rejects `alg != "RS256"`, rejects embedded JWK headers, enforces `>= 2048`-bit Google JWKS RSA keys and `SHA256withECDSA` (`secp256r1`) TLS handshakes; verified by automated negative rogue-cert handshake test in `scripts/test_provisioning_parity.py`. |
| **`CWE-78`** | Improper Neutralization of Special Elements used in an OS Command | `PtyMultiplexer`, `TmuxSessionBridge`, `scripts/*.py` | Zero shell command concatenation (`Runtime.exec(String)` and `shell=True` banned); `tmux` invoked via fixed `List<String>` argv after `^[A-Za-z0-9._-]{1,64}$` validation; resize dimensions constrained to integer `uint16` bounds `[20..500] x [5..250]` via `TIOCSWINSZ` ioctl. |
| **`CWE-208`** | Observable Timing Discrepancy | `LockHashEngine`, `LeafSpkiPinningTrustManager` | All PBKDF2 hash checks, SPKI SHA-256 comparisons, and OAuth `state`/`nonce` validations use constant-time `MessageDigest.isEqual`. |
| **`CWE-214`** | Invocation of Process Using Visible Sensitive Information | `scripts/provision_and_lock.py` | Keystore and APK signing passwords never pass on CLI `argv`; `keytool` uses `-storepass:env` / `-keypass:env` and Gradle receives signing credentials via process environment variables. |

### 3.2 OWASP ASVS v5.0.0 Mapping

| ASVS v5.0.0 Domain | Requirement Focus | `rog-pocket-term` Implementation |
| :--- | :--- | :--- |
| **V2 Authentication** | Hardware/multi-factor cryptographic resistance, key stretching (`>= 210,000` PBKDF2-HMAC-SHA256 iterations). | Combines possession factor (ECDSA P-256 client private key + L2 phone NIC) with federated OIDC identity factor (`PKCE S256` Google `id_token`); all stored anchors stretched with 256-bit salt and `210,000` iterations of `PBKDF2WithHmacSHA256`. |
| **V3 Session Management** | Cryptographic session binding, bounded token freshness, clean logout/revocation. | PTY sessions are cryptographically bound to the active `TLSv1.3` peer SPKI + verified OIDC subject; 512 KB scrollback ring buffer is zero-wiped upon explicit session close. |
| **V5 Input Validation & Execution** | OS command injection prevention and strict structured frame parsing. | Binary length-prefixed framing in `protocol-core` with max frame size guards; fixed-argv `tmux`/PTY execution (`CWE-78` immune). |
| **V6 Cryptography at Rest** | Approved NIST curves, CSPRNG entropy, no hardcoded static keys in source control. | `secrets.token_hex(32)` / `java.security.SecureRandom` for salts & keystore passwords; `secp256r1` (`ECDSA P-256`) for mTLS; `RSA-4096` for APK release signing; partitioned secrets (`rog-server` vs `android-app`). |
| **V9 Communications Security** | `TLSv1.3` only, mutual authentication, certificate/SPKI pinning. | `setEnabledProtocols(new String[]{"TLSv1.3"})`, `setNeedClientAuth(true)`, mutual leaf SPKI SHA-256 pinning with zero fallback to TLS 1.2 or public CAs. |
| **V12 Configuration & Supply Chain** | Least-privilege file permissions, reproducible CI, immutable action pinning. | Provisioned `.p12` and `rogterm-lock.properties` written with `0600` (`0700` on `.rogterm-secrets/`); `.github/workflows/ci.yml` pins every GitHub Action to an exact 40-character commit SHA. |

### 3.3 OWASP API Security Top 10 (2023) Mapping

| OWASP API 2023 ID | Risk Category | Architectural Control |
| :--- | :--- | :--- |
| **`API1:2023`** | Broken Object Level Authorization | Single-owner architecture: every `session_id` in `PtyMultiplexer` is owned exclusively by the single sealed `ALLOWED_GOOGLE_IDENTITY_HASH` + `CLIENT_SPKI_SHA256_HEX`. |
| **`API2:2023`** | Broken Authentication | Mutual `TLSv1.3` SPKI pinning + RFC 8252 `PKCE S256` OIDC + pure-Java `RS256` JWKS verification (ADR-001, ADR-002). |
| **`API4:2023`** | Unrestricted Resource Consumption | Pre-auth `L2 ARP MAC Gate`, `5s` handshake deadline, `<= 8 KiB` control frame limit, `<= 4` PTY session cap, `512 KiB` fixed circular scrollback buffer, and 5-minute JWKS refresh rate limit. |
| **`API5:2023`** | Broken Function Level Authorization | Administrative provisioning (`rog_phone_fingerprint.py`, `provision_and_lock.py`) is strictly offline/local CLI; wire protocol exposes zero dynamic configuration or privilege-escalation opcodes. |
| **`API7:2023`** | Server-Side Request Forgery (SSRF) | `rog-server` makes exactly one outbound HTTPS request to a hardcoded constant URL (`https://www.googleapis.com/oauth2/v3/certs`), ignoring any client-supplied URLs or `jku`/`x5u` JWT headers. |
| **`API8:2023`** | Security Misconfiguration | Fail-closed startup: missing, unreadable, placeholder, or mismatched `rogterm-lock.properties` causes immediate startup abort (`EX_CONFIG = 78`). |
| **`API10:2023`** | Unsafe Consumption of APIs | Google JWKS JSON responses are size-capped, schema-validated, `RS256` modulus-length checked (`>= 2048` bits), and fetched strictly over `TLSv1.3`. |

### 3.4 OWASP MASVS v2.1.0 Mapping (`io.shafthq.rogterm.android`)

| MASVS v2.1.0 Control | Requirement | Android Implementation |
| :--- | :--- | :--- |
| **`MASVS-STORAGE-1 / 2`** | Secure private storage; prevent sensitive leakage to backups/logs. | `android:allowBackup="false"`, `android:fullBackupContent="false"`; zero terminal scrollback written to flash disk; zero raw secrets in `Logcat`; partitioned `rogterm-lock.properties` excludes `SERVER_KEYSTORE_PASSWORD`. |
| **`MASVS-CRYPTO-1 / 2`** | Strong industry cryptography and lifecycle management. | Client `ECDSA P-256` keypair (`android-client-mtls.p12`) protected by 256-bit random password and importable into Android Keystore / StrongBox Keymaster on supported Android handsets. |
| **`MASVS-AUTH-1 / 2`** | Standards-compliant native mobile authentication. | RFC 8252 Android Custom Tabs OAuth 2.0 + `PKCE S256` (`S256` challenge, 128-bit `state` & `nonce`) bound to Android package `io.shafthq.rogterm.android` + release APK signing `SHA-1`. |
| **`MASVS-NETWORK-1 / 2`** | Encrypted transport and certificate/public-key pinning bypassing rogue user CAs. | `TLSv1.3` only, `cleartextTrafficPermitted="false"`, custom `X509ExtendedTrustManager` pinning `SERVER_SPKI_SHA256_HEX` directly (immune to user-installed Charles/mitmproxy CA certificates). |
| **`MASVS-PLATFORM-1`** | Safe IPC, WebView avoidance, and deep-link validation. | Zero embedded `WebView` JS bridges; OAuth redirect activity restricts scheme `com.googleusercontent.apps.<id>` with `android:launchMode="singleTask"` and immediate constant-time `state` verification. |
| **`MASVS-CODE-4`** | Memory & input boundary validation; supply-chain reproducibility. | Strict frame bounds decoding in `protocol-core`; release APK signed with persistent `RSA-4096` v2/v3 signature scheme and verified in SHA-pinned CI. |

## 4. Continuous Automated CI/CD Security Verification Pipeline

Every commit, pull request, and release in `ShaftHQ/chaos-pocket-terminal` is gated by three 40-character SHA-pinned GitHub Actions workflows that cryptographically and statically prove the controls in Sections 1–3:

| Pipeline / Artifact | Workflow | Verified Security Controls |
| :--- | :--- | :--- |
| **`SecurityProofVerificationTest` & TestNG Suites** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Proves live `TLSv1.3` mTLS leaf SPKI pinning and rogue-certificate rejection, active `TLSv1.2` downgrade rejection, Google OIDC `RS256` + nonce replay protection, single-bit hardware-lock tamper aborts, `PBKDF2-600k` KDF derivation, hook signal path/symlink hardening, and paste-jacking escape sanitization. |
| **Python ↔ Java Provisioning Parity (`scripts/test_provisioning_parity.py`)** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Verifies byte-for-byte PBKDF2-HMAC-SHA256 parity, RFC 5280 SPKI DER hashing, zero-PII lock bundle redaction, and live cross-runtime `TLSv1.3` mTLS handshakes. |
| **Zero-AAR Android API 35 Build & Secret-Leak Hygiene** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Compiles `android-app` with `javac --release 17 -Xlint:all,-serial -Werror` and blocks any tracked `.p12`, `.jks`, `.keystore`, `rogterm-lock.properties`, or personal hardware/PII identifiers. |
| **CodeQL SAST** | [`.github/workflows/security-audit.yml`](.github/workflows/security-audit.yml) | Runs GitHub CodeQL static analysis across Java, Python, and GitHub Actions workflows on every PR, push to `main`, and weekly schedule. |
| **Trivy CVE & Misconfiguration Scan** | [`.github/workflows/security-audit.yml`](.github/workflows/security-audit.yml) | Scans Maven dependencies, scripts, and repository manifests for HIGH/CRITICAL CVEs and IaC/workflow misconfigurations. |
| **CycloneDX SBOM & SLSA Provenance** | [`.github/workflows/security-audit.yml`](.github/workflows/security-audit.yml), [`.github/workflows/release.yml`](.github/workflows/release.yml) | Generates machine-readable CycloneDX Software Bill of Materials (SBOM) and cryptographically verifiable SLSA build provenance attestations (`SHA256SUMS.txt` + attestation bundles) for every published unsealed release artifact. |

## 5. Secret Hygiene, Key Rotation & Emergency Revocation Runbook

### 5.1 `.gitignore` Mandatory Exclusions
The following paths contain per-installation cryptographic material and **must never** be committed to version control (enforced automatically by `.github/workflows/ci.yml`):
- `.rogterm-secrets/`
- `**/rogterm-lock.properties`
- `**/*.p12` / `**/*.jks` / `**/*.keystore`
- `lock-bundle*.json`

### 5.2 Routine mTLS Key Rotation & Emergency Phone Revocation
If the enrolled Android handheld is lost, serviced, or its Wi-Fi SSID MAC changes:
1. **Immediate Revocation (< 5 seconds):** Stop `rog-server` or delete `rog-server/src/main/resources/rogterm-lock.properties`. Without valid sealed properties, `rog-server` fails closed on startup.
2. **Cryptographic Re-Keying (< 30 seconds):**
   ```bash
   python3 scripts/rog_phone_fingerprint.py --phone-ip <NEW_OR_CURRENT_PHONE_IP> \
     | python3 scripts/provision_and_lock.py --bundle -
   ```
   This mints a brand-new `INSTALLATION_SALT_HEX`, fresh `ECDSA P-256` server and client keypairs with new SPKI SHA-256 pins (instantly invalidating any previously issued APK's `android-client-mtls.p12`), while preserving `.rogterm-secrets/android-release-signing.p12` so your Google Cloud Console Android OAuth Client ID (`SHA-1`) continues working without reconfiguration. Pass `--rotate-apk-keystore` only if the workstation's `.rogterm-secrets/` directory itself is suspected of compromise.

## 6. Vulnerability Disclosure Policy

If you discover a cryptographic, framing, authentication, or command-isolation vulnerability in `rog-pocket-term`:
1. **Do not** open a public GitHub Issue containing exploit payloads or live hardware bundle data.
2. Report privately via **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) on the repository.
3. Include affected module (`protocol-core`, `rog-server`, `android-app`, or `scripts/`), reproduction steps, and CWE classification. Target triage response SLA is **48 hours**.
