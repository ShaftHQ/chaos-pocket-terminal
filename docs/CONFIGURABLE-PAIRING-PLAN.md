# Configurable Client-Server Pairing Plan (`Chaos Pocket Terminal`)

- **Status:** Proposed Architecture & Implementation Roadmap
- **Date:** 2026-12-11
- **Scope:** Evolving **Chaos Pocket Terminal** (`ShaftHQ/chaos-pocket-terminal`) from static compile-time sealing (`rog_phone_fingerprint.py` + `provision_and_lock.py`) into a configurable, multi-device, zero-recompilation pairing workflow while preserving the four-layer fail-closed defense-in-depth security model (`ADR-001`, `ADR-002`, `ADR-003`).

---

## 1. Problem Statement & Goals

Today, pairing a workstation running `rog-server` with an Android client requires a static build-time pipeline:

1. Run `scripts/rog_phone_fingerprint.py` to hash host hardware, phone Wi-Fi MAC, phone serial, and Google OIDC identity into `lock-bundle.json`.
2. Run `scripts/provision_and_lock.py` to generate 1-to-1 ECDSA P-256 PKCS#12 keystores, cross-pin their leaf SPKI SHA-256 digests, and embed `rogterm-lock.properties` + `.p12` files directly inside the compiled `.jar` and `.apk`.
3. Rebuild and sideload both binaries whenever a certificate rotates, a LAN IP changes, a secondary device is added, or a user adopts the project on different hardware.

### Target Goals
- **Configurable Without Recompiling:** Separate immutable release binaries (`.jar` and `.apk`) from local runtime pairing configuration (`pairing.yaml` / environment variables / encrypted device store).
- **User-Friendly Bootstrap:** Provide an interactive CLI wizard (`rog-term pair`) with an ephemeral QR code / short-code handshake so users can pair a phone in under 60 seconds without manually copying `.p12` files or running `adb`.
- **Zero-Trust Security Parity:** Keep every security invariant intact—zero Root/Intermediate CAs, leaf ECDSA P-256 SPKI pinning, hardware-backed Android Keystore / StrongBox private keys, kernel L2 ARP MAC verification on home LAN, and optional OIDC PKCE `S256` identity locks.
- **Zero-PII Repository Hygiene:** Guarantee that no personal hardware anchors, LAN IPs, MAC addresses, OAuth client IDs, SPKI hashes, or private keys ever enter Git history or GitHub Release artifacts.
- **Backward Compatibility:** Retain `scripts/rog_phone_fingerprint.py` and `scripts/provision_and_lock.py` as an opt-in **Static Sealed Mode** for air-gapped or maximum-lockdown deployments.

---

## 2. Current vs. Target Pairing Architecture

| Capability | Current (Static Sealed Mode) | Target (Configurable Runtime Mode) |
| :--- | :--- | :--- |
| **Configuration Source** | Baked `rogterm-lock.properties` inside `.jar` resources and `.apk` assets | External `~/.config/rog-pocket-term/pairing.yaml` (`0600`) + `ROGTERM_*` env overrides + Android encrypted DataStore |
| **Client mTLS Private Key** | Generated on workstation, bundled into `.apk` assets as `.p12` | Generated directly inside Android Keystore / StrongBox (`ECDSA P-256`, non-exportable) during pairing |
| **Pairing Bootstrap** | Manual CLI + rebuild + sideload | `rog-term pair` CLI wizard + 90-second ephemeral QR / SPAKE2+ handshake |
| **Certificate & Pin Rotation** | Re-run provisioner + rebuild both binaries | Dual-pin overlap (`current` + `next` SPKI) via `rog-term rotate-cert` with zero downtime |
| **Device Allowlist** | Single paired phone (`ALLOWED_PHONE_*`) | Multi-device allowlist (`devices[]`) with per-device labels and instant revocation |
| **OIDC Authentication** | Hardcoded Google OIDC Client ID in manifest + properties | Configurable OIDC provider (`google-oidc-pkce`, `custom-oidc`, or explicit `mtls-only` LAN mode) |
| **GitHub Releases** | Manual local builds only | Automated unsealed template `.jar` + `.apk` releases via GitHub Actions (`v*` tags) |

---

## 3. Configuration Schema (`pairing.yaml` & Environment Variables)

The repository will ship only a sanitized `pairing.example.yaml` template. At runtime, `rog-server` loads configuration with strict precedence:

1. **CLI flags** (`--config`, `--port`, `--internet-tunnel`, `--lan-only`)
2. **Environment variables** (`ROGTERM_*`)
3. **Local config file** (`~/.config/rog-pocket-term/pairing.yaml`, enforced `0600` permissions; daemon refuses to start if group/world-readable)
4. **Embedded sealed properties fallback** (`classpath:rogterm-lock.properties`, preserving 100% backward compatibility with static sealed builds)

### Proposed `pairing.yaml` Schema (Sanitized Example)

```yaml
schema_version: "2.0"

server:
  label: "Workstation-Primary"
  bind_host: "0.0.0.0"
  mtls_port: 9443
  lan_interface: "auto" # or explicit NIC name, e.g. "wlan0"
  transport_mode: "hybrid" # "hybrid" | "lan-only" | "direct-mtls"
  internet_tunnel:
    enabled: true
    provider: "cloudflared" # "cloudflared" | "none"
    local_port: 9444
    # Supply permanent tunnel token via ROGTERM_CLOUDFLARED_TOKEN env var, never in Git

hardware_lock:
  enabled: true
  pbkdf2_iterations: 210000
  installation_salt_hex: "<64-hex-chars-generated-locally>"
  host_hardware_lock_hash: "<64-hex-chars-pbkdf2-sha256>"

mtls:
  tls_protocol: "TLSv1.3"
  server_keystore_path: "~/.config/rog-pocket-term/certs/server-mtls.p12"
  server_key_alias: "rog-server"
  # Keystore password loaded from ROGTERM_SERVER_KEYSTORE_PASS or OS keyring
  server_spki_sha256: "<64-hex-chars>"
  next_server_spki_sha256: "" # Populated only during active rotation overlap window

oidc:
  mode: "google-oidc-pkce" # "google-oidc-pkce" | "custom-oidc" | "mtls-only"
  issuer: "https://accounts.google.com"
  jwks_uri: "https://www.googleapis.com/oauth2/v3/certs"
  client_id: "<YOUR_CLIENT_ID>.apps.googleusercontent.com"
  allowed_identity_hashes:
    - label: "primary-owner"
      pbkdf2_sha256: "<64-hex-chars-salted-sub-pipe-email>"

allowlist_path: "~/.config/rog-pocket-term/devices.json"
```

### Key Environment Variable Overrides

| Environment Variable | Purpose |
| :--- | :--- |
| `ROGTERM_CONFIG` | Path to local `pairing.yaml` (default: `~/.config/rog-pocket-term/pairing.yaml`) |
| `ROGTERM_SERVER_KEYSTORE_PASS` | PKCS#12 password for `server-mtls.p12` (never logged or echoed) |
| `ROGTERM_CLOUDFLARED_TOKEN` | Optional static Cloudflare Zero-Trust tunnel token |
| `ROGTERM_OIDC_CLIENT_ID` | Overrides `oidc.client_id` without editing YAML |
| `ROGTERM_TRANSPORT_MODE` | Overrides `server.transport_mode` (`hybrid`, `lan-only`, `direct-mtls`) |

---

## 4. Interactive Pairing Bootstrap (`rog-term pair` + Ephemeral QR / Short Code)

To eliminate manual keystore copying while preserving zero-CA mutual pinning, Phase 2 introduces a time-boxed interactive pairing wizard:

```text
Workstation (`rog-term pair`)                          Android Client (`chaos-pocket-terminal.apk`)
─────────────────────────────                          ──────────────────────────────────────
1. Generate 90s single-use pairing token (128-bit)
   + ephemeral X25519/P-256 bootstrap keypair
   + 6-digit visual confirmation code (SAS).
2. Render terminal QR code containing:
   { version, lan_ip, port, wss_url,
     server_spki_sha256, pairing_nonce,
     ephemeral_pub_key, expires_at }
                                                       3. User scans QR code (or enters pairing URL
                                                          + 6-digit code manually).
                                                       4. App generates hardware-backed ECDSA P-256
                                                          keypair inside Android Keystore / StrongBox
                                                          (private key is non-exportable).
                                                       5. App connects over TLS 1.3 pinned to
                                                          `server_spki_sha256` and submits a PAKE-
                                                          authenticated PAIR_REQUEST containing:
                                                          - client leaf X.509 cert + SPKI SHA-256
                                                          - device label & StrongBox serial hash
                                                          - optional OIDC id_token proof
6. Daemon verifies pairing token + SAS,
   prompts operator on TTY:
   "Approve device 'Pixel-Work' (SPKI a1b2...)? [y/N]"
7. Operator confirms -> daemon appends device
   to `devices.json` (0600) and destroys the
   ephemeral pairing token immediately.                8. App stores server profile + pinned
                                                          `server_spki_sha256` in EncryptedSharedPreferences
                                                          and switches to normal mTLS 1.3 / E2EE mode.
```

### Security Properties of the Bootstrap Flow
- **Single-Use, 90-Second TTL:** Pairing tokens are held strictly in memory, rate-limited to 3 failed attempts, and invalidated immediately upon first success or timeout.
- **Explicit TTY Consent:** No device is admitted silently; the workstation operator must visually verify the 6-digit SAS and SPKI prefix and approve on the local terminal.
- **Non-Exportable Client Keys:** Because the Android client generates its own ECDSA P-256 keypair inside StrongBox / TEE Keystore, the private key never exists on the workstation disk or in any `.apk` archive.

---

## 5. mTLS Certificate & SPKI Pin Rotation

Leaf certificates are issued with an 825-day validity window (`CA:FALSE`, `secp256r1`). To rotate keys cleanly without breaking existing paired phones:

1. **Pre-Expiry Notification:** Starting 30 days before `notAfter`, `rog-server` emits a non-blocking banner in `AUTH_OK` metadata and startup logs.
2. **Stage New Keypair (`rog-term rotate-cert --stage`):**
   - Generates `server-mtls-next.p12` and writes its digest to `mtls.next_server_spki_sha256`.
   - On the next authenticated session, `rog-server` delivers a signed `PIN_ROTATION_NOTICE { next_spki_sha256, activate_after_utc }` over the already-authenticated mTLS/E2EE channel.
   - Each connected Android client persists `{ current_pin, next_pin }` in its encrypted server profile.
3. **Cutover (`rog-term rotate-cert --activate`):**
   - Promotes `server-mtls-next.p12` to `server-mtls.p12` and reloads the `SSLContext` cleanly.
   - Clients connect using `next_pin`, promote it to `current_pin`, and discard the retired pin.
4. **Emergency Revocation (`rog-term rotate-cert --force-rekey`):**
   - Immediately replaces the server keypair without overlap and invalidates all paired sessions (requiring fresh `rog-term pair` on trusted devices).

---

## 6. Multi-Device Allowlist & Revocation

Instead of a single `ALLOWED_PHONE_*` scalar, `devices.json` (`0600`) stores an explicit list of paired clients:

```json
{
  "schema_version": "2.0",
  "devices": [
    {
      "device_id": "dev_01j9x...",
      "label": "Primary Phone",
      "client_spki_sha256": "<64-hex-chars>",
      "phone_mac_hash": "<64-hex-chars-or-empty-for-wan-only>",
      "phone_device_hash": "<64-hex-chars>",
      "lan_arp_required": true,
      "created_at_utc": "2026-12-11T00:00:00Z",
      "last_seen_utc": "2026-12-11T00:00:00Z",
      "revoked": false
    }
  ]
}
```

### CLI Management Commands
- `rog-term devices list` — Print paired device IDs, labels, SPKI prefixes, last-seen timestamps, and revocation status.
- `rog-term devices revoke <device_id>` — Mark a device revoked and immediately terminate any active WebSocket/mTLS sockets bound to its SPKI digest.
- `rog-term devices update <device_id> --phone-mac <MAC>` — Re-hash a device's home Wi-Fi MAC without regenerating its mTLS keypair (useful after router replacement or Android Wi-Fi SSID reset).

---

## 7. Optional OIDC Client ID Configuration

To support self-hosters who do not want to configure a Google Cloud project—or who use another OIDC provider—authentication policy becomes configurable in `pairing.yaml`:

1. **`google-oidc-pkce` (Default / Recommended):**
   - Native RFC 8252 Custom Tabs + PKCE `S256` against Google Identity, verified via pure-Java JWKS `RS256` + salted `ALLOWED_GOOGLE_IDENTITY_HASH` (`ADR-002`).
   - Android client reads the configured `client_id` from its runtime pairing profile (paired with a generic redirect URI scheme `io.shafthq.rogterm.android:/oauth2redirect` or reverse-DNS scheme configured at build time).
2. **`custom-oidc`:**
   - Allows any standards-compliant OIDC provider (e.g., Authentik, Keycloak, Pocket ID, Tailscale OIDC) by specifying `issuer`, `jwks_uri`, `client_id`, and `allowed_identity_hashes[]`.
   - Enforces the same strict JOSE header checks (`alg` allowlist `RS256`/`ES256`, rejecting `none`/`HS*`/`jku`/`jwk`/`x5u`).
3. **`mtls-only` (Explicit Opt-In for Offline / Air-Gapped LANs):**
   - Requires explicit operator acknowledgement (`oidc.mode: "mtls-only"` + `--allow-mtls-only` flag).
   - Relies on Hardware Seal + Kernel L2 ARP MAC Gate + ECDSA P-256 SPKI-pinned mTLS 1.3 + StrongBox device serial proof without requiring WAN reachability to a JWKS endpoint.

---

## 8. Zero-PII Separation: Repo Templates vs. Local Sealed Builds

| Artifact Category | Allowed in Git / GitHub Releases? | Location & Safeguards |
| :--- | :--- | :--- |
| Source code (`protocol-core/`, `rog-server/`, `android-app/`) | Yes | Public/private repo; zero hardcoded IPs, emails, MACs, serials, or client IDs |
| Sanitized templates (`pairing.example.yaml`, unsealed template `.jar` / `.apk`) | Yes | Built by `.github/workflows/release.yml` with zero embedded credentials |
| Provisioning & parity scripts (`scripts/*.py`) | Yes | Tested in CI with synthetic fixtures only |
| Local hardware lock bundle (`lock-bundle.json`) | **Never** | Gitignored (`0600`), contains salted hashes + LAN IP |
| Private mTLS keystores (`.p12`, `.jks`, `.keystore`) & `.rogterm-secrets/` | **Never** | Gitignored (`0700` dir / `0600` files); CI fails build if tracked |
| Sealed lock files (`rogterm-lock.properties`, `pairing.yaml`, `devices.json`) | **Never** | Gitignored (`0600`); CI & Release workflows fail if present in Git index or packaged archives |

---

## 9. Phased Implementation Roadmap

### Phase 1 — External Config Loader & Env-Driven Provisioning (Foundation)
- Add `PairingConfigLoader` in `protocol-core` / `rog-server` supporting `pairing.yaml` + `ROGTERM_*` env overrides with fallback to classpath `rogterm-lock.properties`.
- Add `pairing.example.yaml` template and a `rog-term init` command wrapping `rog_phone_fingerprint.py` + `provision_and_lock.py --config-only` (generates `~/.config/rog-pocket-term/` without requiring recompilation).
- **Exit Gate:** Unsealed GitHub Release `.jar` boots cleanly using external `pairing.yaml` and passes all existing TestNG + Python/Java parity tests.

### Phase 2 — Multi-Device Allowlist & Runtime Android Server Profiles
- Replace scalar `CLIENT_SPKI_SHA256_HEX` / `ALLOWED_PHONE_*` checks in `MtlsWebSocketServer` and `KernelArpMacGate` with `DeviceAllowlistRepository` (`devices.json`).
- Add runtime Server Profile management in `android-app` (importing/exporting non-secret profile metadata and storing pinned `server_spki_sha256` + endpoints in `EncryptedSharedPreferences`).
- **Exit Gate:** Two distinct Android devices pair against one daemon; revoking device B terminates its session immediately while device A remains connected.

### Phase 3 — Interactive `rog-term pair` Wizard & StrongBox On-Device Keygen
- Implement ephemeral 90-second PAKE/QR bootstrap protocol in `rog-server` and camera/manual pairing screen in `android-app`.
- Generate client ECDSA P-256 keypairs directly inside Android Keystore / StrongBox (`setIsStrongBoxBacked(true)` with TEE fallback).
- **Exit Gate:** Fresh install of the GitHub Release APK pairs with a running daemon in `< 60s` with zero `.p12` file transfer and passes MITM rejection tests.

### Phase 4 — Dual-Pin Certificate Rotation & Pluggable OIDC Providers
- Implement `rog-term rotate-cert` (`--stage`, `--activate`, `--force-rekey`) and `PIN_ROTATION_NOTICE` protocol frame.
- Generalize `GoogleOidcVerifier` into `OidcJwksVerifier` supporting `google-oidc-pkce`, `custom-oidc`, and explicit `mtls-only` modes.
- **Exit Gate:** End-to-end automated TestNG integration test rotates a live server certificate across an active client reconnect with zero session drop.
