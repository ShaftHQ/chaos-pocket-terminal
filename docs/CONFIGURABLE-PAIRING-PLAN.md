# Configurable Client-Server Pairing Plan (`Chaos Pocket Terminal`)

- **Navigation:** [Documentation Index](INDEX.md) | [Architecture](../ARCHITECTURE.md) | [Security](../SECURITY.md) | [Glossary](../GLOSSARY.md) | [ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md) | [ADR-002](ADR-002-google-oidc-pkce-native-auth.md) | [ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md)
- **Status:** Proposed Multi-Device Roadmap (Phase 1 External `0600` Config Foundation Active)
- **Date:** 2026-12-12
- **Scope:** Evolving **Chaos Pocket Terminal** (`ShaftHQ/chaos-pocket-terminal`) from static build-time sealing (`rog_phone_fingerprint.py` + `provision_and_lock.py`) into a multi-device QR/PAKE runtime pairing workflow while preserving the four-layer fail-closed defense-in-depth security model ([ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md), [ADR-002](ADR-002-google-oidc-pkce-native-auth.md), [ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md)).

## 1. Current Baseline vs. Multi-Device Roadmap

### Delivered Phase 1 Foundation (External `0600` Config & Zero-Rebuild Daemon Sealing)
`BuildLockConfig` (`rog-server`) and `scripts/provision_and_lock.py --config-only` already establish the external runtime configuration foundation:
- **Strict Precedence:** `--config <path>` CLI flag $\rightarrow$ `ROGTERM_CONFIG` env var $\rightarrow$ `$XDG_CONFIG_HOME/rog-pocket-term/rogterm-lock.properties` (or `~/.config/rog-pocket-term/rogterm-lock.properties`) $\rightarrow$ embedded classpath `/rogterm-lock.properties`.
- **POSIX Permission & Symlink Guard:** External configuration files and `SERVER_KEYSTORE_PATH` `.p12` keystores must not be symlinks (`NOFOLLOW_LINKS`) and must carry `0600` owner-only permissions (zero group/other bits), failing closed (`EX_CONFIG = 78`) otherwise.
- **Operational Tuning:** Daemon operational bounds (`--daemon-props`, `ROGTERM_*` env vars, `--doctor`, `--no-beacon`, `--beacon-relay-url`, `--cloudflared-token-file`) are decoupled from compiled artifacts, and `android-app/build-apk.sh` stages OAuth redirect overlays inside `$BUILD_DIR` without mutating tracked `AndroidManifest.xml`.

### Target Phases 2–4 Goals
- **Interactive QR / SPAKE2+ Bootstrap (`rog-term pair`):** Pair an unsealed GitHub Release APK in under 60 seconds using an ephemeral 90-second single-use pairing token, 6-digit visual SAS confirmation on the workstation TTY, and non-exportable client `ECDSA P-256` key generation inside Android Keystore / StrongBox.
- **Multi-Device Allowlist (`devices.json`):** Support multiple paired Android devices (`Primary Phone`, `Tablet`) with independent SPKI pins, L2 MAC hashes, and instant per-device revocation.
- **Zero-Downtime Dual-Pin Certificate Rotation:** Stage `current` + `next` server SPKI pins across active client reconnects prior to cutover.
- **Pluggable OIDC Policy:** Support `google-oidc-pkce` (default), standards-compliant self-hosted `custom-oidc`, and explicit opt-in air-gapped LAN `mtls-only`.

## 2. Target Configuration Schema (`pairing.yaml` & `ROGTERM_*` Env)

```yaml
schema_version: "2.0"

server:
  label: "Workstation-Primary"
  bind_host: "0.0.0.0"
  mtls_port: 9443
  lan_interface: "auto"
  transport_mode: "hybrid" # "hybrid" | "lan-only" | "tunnel-only"
  internet_tunnel:
    enabled: true
    provider: "cloudflared"
    local_port: 9444

hardware_lock:
  enabled: true
  pbkdf2_iterations: 210000
  installation_salt_hex: "<64-hex-chars-generated-locally>"
  host_hardware_lock_hash: "<64-hex-chars-pbkdf2-sha256>"

mtls:
  tls_protocol: "TLSv1.3"
  server_keystore_path: "~/.config/rog-pocket-term/certs/rog-server-mtls.p12"
  server_spki_sha256: "<64-hex-chars>"
  next_server_spki_sha256: ""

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

## 3. Zero-PII Separation: Repo Templates vs. Local Runtime Secrets

| Artifact Category | Allowed in Git / Releases? | Safeguards |
| :--- | :--- | :--- |
| Source code (`protocol-core/`, `rog-server/`, `android-app/`, `scripts/`) | **Yes** | Zero personal hardware names, LAN IPs, emails, MACs, serials, or live OAuth IDs |
| Unsealed release templates (`.jar`, `.apk`, `SHA256SUMS.txt`, SBOM) | **Yes** | Built by `.github/workflows/release.yml` and verified unsealed before publishing |
| Local lock bundles (`lock-bundle*.json`) | **Never** | Gitignored (`0600`), excluded across all 10 coding-agent host configs |
| Private keystores (`.p12`, `.pfx`, `.jks`, `.keystore`) & `.rogterm-secrets/` | **Never** | Gitignored (`0700` dir / `0600` files); CI fails if tracked or packaged |
| Sealed configs (`rogterm-lock.properties`, `pairing.yaml`, `devices.json`) | **Never** | Gitignored (`0600`, `NOFOLLOW_LINKS`); enforced by `docs/governance/canonical-facts.json` |

## 4. Phased Roadmap

1. **Phase 1 — External `0600` Config Precedence & `--config-only` Provisioning (Foundation Active):** External `rogterm-lock.properties` and `.p12` loading in `BuildLockConfig`, `ROGTERM_*` environment overrides, `--doctor` self-test in `RogDaemonMain`, and immutable staged manifest packaging in `android-app/build-apk.sh`.
2. **Phase 2 — Multi-Device Allowlist & Runtime Android Server Profiles:** Expand scalar client pin checks in `MtlsWebSocketServer` and `KernelArpMacGate` to read `0600` `devices.json`, paired with multi-profile server selection in `PhoneDeviceGuard` and `MtlsWsClient`.
3. **Phase 3 — Interactive `rog-term pair` QR/PAKE Bootstrap & On-Device Keygen:** Time-boxed 90-second single-use pairing handshake with local TTY operator approval and hardware-backed `ECDSA P-256` key generation inside Android Keystore / StrongBox.
4. **Phase 4 — Dual-Pin Certificate Rotation & Pluggable OIDC Providers:** Zero-downtime `next_server_spki_sha256` pin overlap notices and `custom-oidc` / `mtls-only` policy extensions in `GoogleOidcVerifier`.
