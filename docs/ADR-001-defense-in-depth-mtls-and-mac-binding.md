# ADR-001: Defense-in-Depth Hardware Sealing, Kernel L2 Neighbor MAC Binding, and Ephemeral-CA-Free mTLS 1.3 SPKI Pinning

- **Navigation:** [Documentation Index](INDEX.md) | [Architecture](../ARCHITECTURE.md) | [Security](../SECURITY.md) | [Glossary](../GLOSSARY.md) | [ADR-002](ADR-002-google-oidc-pkce-native-auth.md) | [ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md)
- **Status:** Accepted (Updated `2026-12-12`)
- **Date:** 2026-12-10
- **Deciders:** ShaftHQ Architecture & Security Audit Guild (`Chaos Pocket Terminal` / `ShaftHQ/chaos-pocket-terminal`)
- **Related Controls:** OWASP ASVS v5.0.0 (V2, V6, V9), OWASP MASVS v2.1.0 (`MASVS-CRYPTO-1/2`, `MASVS-NETWORK-1/2`), `CWE-287`, `CWE-295`, `CWE-319`

## Context and Problem Statement

**Chaos Pocket Terminal** exposes a real interactive POSIX shell and live `tmux` multiplexer on a paired workstation over local Wi-Fi or an outbound E2EE tunnel exclusively to an authorized Android smartphone (`io.shafthq.rogterm.android`). Because an authenticated session grants full local user shell execution, any single-layer control fails against realistic LAN and physical-artifact threat vectors:

1. **Android 10–16 Userspace MAC Address Sandbox (`02:00:00:00:00:00`):**
   - Beginning in Android 10 (API 29), unprivileged applications cannot read the handset's Wi-Fi hardware MAC address (`NetworkInterface.getHardwareAddress()` returns `02:00:00:00:00:00` or `null`, and netlink `RTM_GETLINK` binds are blocked by SELinux). Client-side self-reporting of the phone's Wi-Fi MAC from Android userspace is architecturally impossible without root.
2. **Android Per-SSID Randomized MAC vs. Factory `Phone MAC`:**
   - Modern Android defaults newly joined Wi-Fi networks to **Randomized MAC** (deriving a persistent per-SSID Locally Administered Address where `first_octet & 0x02 != 0`), while operators desiring permanent OUI stability across router migrations can switch the home SSID to **Phone MAC** / **Use device MAC**.
3. **Inherent Spoofability of Layer-2 MAC Addresses Over IEEE 802.11:**
   - Even on WPA2/WPA3 Wi-Fi, 802.11 frame headers transmit Layer-2 MAC addresses in the clear, allowing passive sniffers and same-PSK insiders to clone an authorized phone's MAC. **Layer-2 MAC filtering alone is never a cryptographic authentication boundary.**
4. **Artifact Exfiltration Risk:**
   - If a compiled `.jar` + `.p12` bundle is copied off the paired workstation onto another machine, standard TLS server certificates would still listen unless startup execution is cryptographically sealed to the host hardware.

## Decision

We adopt a **four-layer compositional defense-in-depth architecture** in which every layer must independently succeed in constant time before a single byte of PTY shell I/O is exchanged:

### 1. Workstation Startup Attestation (`RogHardwareGuard`)
At process boot—before opening any listening socket—`RogHardwareGuard` reads:
- Active physical NIC MAC addresses (excluding virtual/tunnel prefixes such as `lo`, `docker`, `veth`, `br-`, `virbr`, `vmnet`, `vboxnet`, `tun`, `tap`, `wg`, `tailscale`, `utun`), normalized to lowercase `aa:bb:cc:dd:ee:ff`.
- The OS installation identifier (`/etc/machine-id` on Linux, `MachineGuid` on Windows, `IOPlatformUUID` on macOS), trimmed lowercase.
- The SMBIOS/DMI or platform product identifier (`/sys/devices/virtual/dmi/id/product_name`, Windows BIOS registry / CIM `Win32_ComputerSystemProduct`, or macOS `IOPlatformExpertDevice`), trimmed.

`LockHashEngine` computes `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, nic_mac + "|" + machine_id + "|" + product_name, iterations, 256)` (`210,000` default and minimum floor, configurable up to `2,000,000` via `PBKDF2_ITERATIONS`) and compares the 32-byte output against `ROG_HARDWARE_LOCK_HASH` via `MessageDigest.isEqual` (with optional masked multi-NIC verification). Any mismatch terminates the JVM immediately (`EX_CONFIG = 78`).

### 2. Server-Observed Kernel Layer-2 Neighbor MAC Gate (`KernelArpMacGate`)
Rather than asking the sandboxed Android app for its MAC address, `KernelArpMacGate` exploits Layer-2 neighbor visibility on the workstation kernel:
- For direct local LAN peers—covering same-subnet IPv4 (`/proc/net/arp` with `ATF_COM = 0x2` and `ip neigh`, sorting `/proc/net/route` default gateways by ascending metric) **and** local IPv6 peers (link-local `fe80::/10` and Unique Local `fc00::/7` via `ip -6 neigh`)—`KernelArpMacGate` resolves the peer's Layer-2 MAC, enforces `ROG_NIC_INTERFACE` device scoping when configured, and verifies `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, neighbor_mac, iterations) == ALLOWED_PHONE_MAC_HASH` (cached in a bounded verified-MAC table so reconnects do not repeat redundant PBKDF2 work).
- During initial provisioning, `scripts/rog_phone_fingerprint.py` rejects `02:00:00:00:00:00` and flags IEEE 802 LAA randomized MAC candidates cleanly.

### 3. Ephemeral-CA-Free `TLSv1.3` Mutual Authentication with Leaf `SPKI Pinning` (`PinnedMtlsFactory`)
To make 802.11 MAC spoofing mathematically useless:
- `scripts/provision_and_lock.py` generates **two independent self-signed ECDSA NIST P-256 (`secp256r1`) leaf certificates** (`rog-server-mtls.p12` with `ExtendedKeyUsage=serverAuth` and `android-client-mtls.p12` with `ExtendedKeyUsage=clientAuth`), both stamped with `BasicConstraints: critical, CA:FALSE`.
- **Zero CA Hierarchy & Partitioned Secrets:** No Root or Intermediate CA key is ever created. Each `.p12` holds strictly its own `PrivateKeyEntry` with an independent 256-bit random password so `rog-server` never receives `CLIENT_KEYSTORE_PASSWORD` and `android-app` never receives `SERVER_KEYSTORE_PASSWORD`.
- **Symmetric Leaf SPKI Pinning (`PinnedMtlsFactory.SpkiPinnedTrustManager`):** Both `rog-server` (`setNeedClientAuth(true)`) and `android-app` enforce `TLSv1.3` exclusively, requiring `chain.length == 1`, valid certificate lifetime, `leaf.getBasicConstraints() == -1` (`CA:FALSE`), and constant-time `MessageDigest.isEqual` equality of `SHA-256(leaf.getPublicKey().getEncoded())` against `CLIENT_SPKI_SHA256_HEX` and `SERVER_SPKI_SHA256_HEX` (closing underlying sockets deterministically on any handshake exception).

### 4. Privacy-Preserving Zero-Raw-PII Provisioning
`scripts/rog_phone_fingerprint.py` stretches all raw hardware and OIDC identifiers locally under `umask 077` using a fresh 256-bit `INSTALLATION_SALT_HEX` (`>= 210,000` PBKDF2 iterations) and writes `0600` `lock-bundle.json` containing *only* salted digests and network parameters.

## Addendum: Hybrid Internet-First Zero-Trust E2EE (`PinnedEcdhE2eeChannel`) & Local Wi-Fi Fast-Path

To support seamless operation over cellular (5G / 4G) and behind residential CGNAT while preserving LAN L2 ARP enforcement:

1. **Hybrid `KernelArpMacGate` Admission Policy:**
   - **Local LAN Peers (IPv4 & IPv6 Link-Local/ULA):** Must pass live kernel neighbor `ALLOWED_PHONE_MAC_HASH` verification (`--lan-only` restricts admission strictly to this path).
   - **Public WAN / Cellular / Mesh Peers:** Routed L3 peers pass through a bounded (`4,096`-IP) sliding-window rate limiter (`AllowedInternetCryptoBound`) directly into the SPKI-pinned cryptographic gate (`TLSv1.3` mTLS on `:9443` or `PinnedEcdhE2eeChannel` on `127.0.0.1:9444`).
2. **Application-Layer `PinnedEcdhE2eeChannel` Over Outbound Tunnels (`--internet-tunnel`):**
   - Because edge WebSocket relays (`cloudflared`) terminate outer TLS at their edge, `PinnedEcdhE2eeChannel` runs an application-layer **mutual SPKI-pinned ECDSA-signed ephemeral `ECDH P-256` handshake** (`E2EE_INIT` / `E2EE_REPLY`) enforcing overflow-safe `±60s` timestamp skew and a bounded client-nonce anti-replay cache (`ClockSkewValidator`), derives directional 256-bit keys via `HKDF-SHA256` bound to `(INSTALLATION_SALT_HEX | ROG_HARDWARE_LOCK_HASH)` and the handshake transcript, and seals every frame—including `AUTH_HELLO` and the OIDC `id_token` ([ADR-002](ADR-002-google-oidc-pkce-native-auth.md))—inside monotonic-sequence `AES-256-GCM` (`E2EE_DATA`) envelopes with sequence exhaustion protection.
3. **Hardware Keystore / StrongBox Device Sealing (`PhoneDeviceGuard`):**
   - The handset's factory serial number is PBKDF2-salted into `ALLOWED_PHONE_DEVICE_HASH` at provisioning time and sealed on first launch inside **Android Keystore / StrongBox (`AES-256-GCM`)**, binding both LAN and WAN `AUTH_HELLO` transcripts to the physical phone alongside the client SPKI pin and Google OIDC identity lock.

## Consequences

- **Positive:** Defeats 802.11 MAC spoofing, rogue public/user CAs, and relay MITM inspection; works on stock unrooted Android 10–16 (API 29–35) handsets.
- **Operational Trade-offs:** Resetting a home Wi-Fi SSID profile when using Randomized MAC (or replacing the workstation motherboard/NIC) requires a 30-second re-seal via `rog_phone_fingerprint.py` + `provision_and_lock.py` (mitigated by setting the home SSID to `Phone MAC`).
