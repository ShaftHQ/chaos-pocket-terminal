# Canonical Glossary — `rog-pocket-term`

**Document Standard:** ChaosEngine `product-discovery`, `architect`, & `security-audit` Ubiquitous Language Specification  
**Last Verified:** 2026-12-10  
**Scope:** Shared cryptographic, networking, terminal multiplexing, and mobile UX terminology across `protocol-core`, `rog-server`, `android-app` (`io.shafthq.rogterm.android`), and `scripts/`.

## Core Domain Terms

### 1. `ROG Hardware Seal`
- **Definition:** Startup hardware-attestation lock that cryptographically binds a compiled `rog-server` binary and its sealed `rogterm-lock.properties` exclusively to a single physical ASUS ROG Zephyrus G14 workstation.
- **Cryptographic Formula:**
  $$\text{ROG\_HARDWARE\_LOCK\_HASH} = \text{PBKDF2-HMAC-SHA256}\left(\text{salt}=\text{INSTALLATION\_SALT\_HEX},\ \text{payload}=\text{rog\_mac}\,\|\,\text{machine\_id}\,\|\,\text{product\_name},\ c=210{,}000,\ \text{dkLen}=32\right)$$
- **Canonical Inputs:**
  - `rog_mac`: Active physical Wi-Fi/Ethernet NIC hardware MAC normalized to lowercase `aa:bb:cc:dd:ee:ff` (read from `/sys/class/net/<iface>/address` on Linux or `Win32_NetworkAdapter` on Windows 11).
  - `machine_id`: Trimmed lowercase OS installation anchor (`/etc/machine-id` on Linux Mint; `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` on Windows 11).
  - `product_name`: Trimmed SMBIOS/DMI product identifier (`/sys/devices/virtual/dmi/id/product_name`, e.g., `ROG Zephyrus G14 GA403UI_GA403UI`).
- **Failure Mode:** Constant-time comparison (`MessageDigest.isEqual`) runs before `SSLServerSocket` binds the LAN interface; any mismatch aborts server startup immediately (`Exit Code 78 / EX_CONFIG`) so an exfiltrated `.jar` and `.p12` cannot run on any other machine.

### 2. `L2 ARP MAC Gate`
- **Definition:** Kernel-backed Layer-2 admission control enforced on `rog-server` immediately after TCP `accept()` and prior to dispatching an interactive PTY session.
- **Mechanism:** Resolves the accepted socket's remote IPv4 peer address against the host kernel's neighbor table (`/proc/net/arp` / `RTNETLINK` `NDA_LLADDR` scoped to `ROG_NIC_INTERFACE`), rejects incomplete/routed/off-link entries, derives `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, peer_l2_mac, 210_000)`, and compares it in constant time against `ALLOWED_PHONE_MAC_HASH`.
- **Security Role:** Blocks WAN port-forwarding mistakes, NATed container lateral movement, and unapproved LAN devices at Layer 2 while circumventing Android 10–16's userspace `02:00:00:00:00:00` MAC sandbox by reading the true 802.11 station address directly on the ROG host kernel.

### 3. `SPKI Pinning`
- **Definition:** Ephemeral-CA-free, 1-to-1 mutual TLS 1.3 (`TLSv1.3`) peer authentication that pins the SHA-256 digest of each endpoint's raw X.509 `SubjectPublicKeyInfo` (RFC 5280 ASN.1 DER bytes, identical to Java `cert.getPublicKey().getEncoded()`).
- **Cryptographic Profile:**
  - Curve & Signature: **ECDSA NIST P-256 (`secp256r1`)** with `SHA256withECDSA`.
  - Certificate Constraints: Self-signed leaf certificates with `BasicConstraints: critical, CA:FALSE`, single-purpose `ExtendedKeyUsage` (`serverAuth` on `rog-server-mtls.p12`; `clientAuth` on `android-client-mtls.p12`), and zero Root/Intermediate CA trust chains.
- **Security Role:** Eliminates public/private CA compromise, eliminates rogue sibling certificate issuance, avoids Android BouncyCastle mixed-PKCS#12 `trustedKeyUsage` bag incompatibilities, and defeats 802.11 MAC-spoofing attackers during TLS `CertificateVerify`.

### 4. `PKCE S256`
- **Definition:** RFC 7636 Proof Key for Code Exchange using SHA-256 (`code_challenge_method=S256`) combined with RFC 8252 native-browser OAuth 2.0 / OpenID Connect authentication on Android.
- **Mechanism:** `android-app` generates a 256-bit high-entropy `code_verifier`, sends `code_challenge = BASE64URL_NOPAD(SHA256(code_verifier))` via Android Custom Tabs to Google's authorization endpoint (`accounts.google.com`), receives the loopback/reverse-client-ID redirect bound to `io.shafthq.rogterm.android` + APK signing SHA-1, exchanges the authorization code for a Google-signed RS256 OIDC `id_token`, and forwards the `id_token` inside the established mTLS 1.3 channel. `rog-server` validates the RS256 JWT signature against Google's JWKS (`www.googleapis.com/oauth2/v3/certs`) in pure Java and checks `PBKDF2(salt, sub + "|" + email.lower()) == ALLOWED_GOOGLE_IDENTITY_HASH`.

### 5. `PTY Multiplexer`
- **Definition:** Server-side POSIX pseudo-terminal (`pty(7)`) session manager and live `tmux` bridge powering true interactive terminal semantics over framed mTLS streams.
- **Capabilities:**
  - Allocates real master/slave PTY file descriptors with controlling TTY semantics (`setsid`, `TIOCSCTTY`), exporting `TERM=xterm-256color` and `COLORTERM=truecolor`.
  - Translates mobile viewport and soft-keyboard resize frames into kernel `ioctl(master_fd, TIOCSWINSZ, winsize)` + `SIGWINCH` signals for full-screen TUIs (`nvim`, `htop`, `fzf`, `opencode`, `lazygit`).
  - Discovers and attaches to live `tmux` sessions via shell-free fixed-argv execution and maintains a **512 KB (`524,288`-byte) circular scrollback ring buffer** with monotonic byte offsets for instant lossless delta replay across Wi-Fi roam events.

### 6. `Quantum Mandate UI`
- **Definition:** Mobile-first terminal interface design system for `io.shafthq.rogterm.android`, calibrated specifically for Samsung Galaxy S26 Ultra high-DPI Dynamic AMOLED 2X displays and one-handed thumb operation.
- **Core UX Invariants:**
  - True-black (`#000000`) AMOLED terminal viewport with crisp high-contrast JetBrains Mono / monospace glyph rendering and 24-bit TrueColor ANSI fidelity.
  - Persistent single-thumb tactile modifier dock above the Android IME (`ESC`, `TAB`, `CTRL` sticky-latch, `ALT`, `tmux` prefix `Ctrl-b`, directional arrows, pipe/slash/tilde chords) synced to `WindowInsets.Type.ime()` so keyboard pop-up triggers immediate `TIOCSWINSZ` reflow without obscuring the cursor row.
  - Live four-gate cryptographic status pill displaying verified mTLS 1.3 SPKI pin, L2 MAC gate, OIDC owner lock, and `tmux` session heartbeat latency.

## Supporting Provisioning Vocabulary

| Term | Artifact / Key | Purpose |
| :--- | :--- | :--- |
| **`Installation Salt`** | `INSTALLATION_SALT_HEX` | Per-provisioning 32-byte (`64`-hex-char) CSPRNG salt shared across the 4 PBKDF2 locks to defeat precomputed rainbow tables across installations. |
| **`Lock Bundle`** | `=== ROG-POCKET-TERM LOCK BUNDLE ===` | Redacted JSON block emitted by `scripts/rog_phone_fingerprint.py` containing *only* the salt, salted PBKDF2 digests, LAN IPv4, and model label (zero raw MACs, zero `/etc/machine-id`, zero raw PII). |
| **`Phone Device Seal`** | `ALLOWED_PHONE_DEVICE_HASH` | Salted PBKDF2 digest of an app-generated StrongBox/Keystore seal secret (`--phone-seal`), `Settings.Secure.ANDROID_ID` (`--android-id`), or normalized Wi-Fi MAC fallback. |
| **`Per-SSID Randomized MAC`** | IEEE 802 LAA bit (`octet[0] & 0x02 != 0`) | Android 10–16 / One UI privacy default generating a deterministic locally-administered MAC per SSID; contrasts with One UI `Phone MAC` mode (globally unique Samsung OUI). |
