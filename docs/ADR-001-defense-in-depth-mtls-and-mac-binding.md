# ADR-001: Defense-in-Depth Hardware Sealing, Kernel L2 ARP MAC Binding, and Ephemeral-CA-Free mTLS 1.3 SPKI Pinning

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** ShaftHQ Architecture & Security Audit Guild (`Chaos Pocket Terminal` / `ShaftHQ/chaos-pocket-terminal`)
- **Related Controls:** OWASP ASVS v5.0.0 (V2, V6, V9), OWASP MASVS v2.1.0 (`MASVS-CRYPTO-1/2`, `MASVS-NETWORK-1/2`), `CWE-287`, `CWE-295`, `CWE-319`

## Context and Problem Statement

**Chaos Pocket Terminal** exposes a real interactive POSIX shell and live `tmux` multiplexer on a paired workstation over local Wi-Fi or an outbound E2EE tunnel exclusively to an authorized Android smartphone. Because an authenticated session grants full local user shell execution, any single-layer control fails against realistic LAN and physical-artifact threat vectors:

1. **Android 10–16 Userspace MAC Address Sandbox (`02:00:00:00:00:00`):**
   - Beginning in Android 10 (API 29) and enforced across Android 11–16 (API 30–36), non-system applications without privileged OEM `LOCAL_MAC_ADDRESS` signature permissions cannot read the device's Wi-Fi hardware MAC address. Calls to `NetworkInterface.getHardwareAddress()` and `WifiInfo.getMacAddress()` deterministically return the constant placeholder `02:00:00:00:00:00` (or `null`), and direct netlink `RTM_GETLINK` socket binds are blocked by SELinux (`untrusted_app` domain denials).
   - Consequently, client-side self-reporting of the phone's Wi-Fi MAC from Android userspace is architecturally impossible without root.

2. **Android Per-SSID Randomized MAC vs. Factory `Phone MAC`:**
   - Modern Android (Android 14–16) defaults every newly joined Wi-Fi network to **Randomized MAC** (`Settings -> Connections -> Wi-Fi -> <SSID Gear> -> View more -> MAC address type`). In this default mode, Android derives a persistent per-SSID Locally Administered Address (IEEE 802 U/L bit set: `first_octet & 0x02 != 0`) using an HMAC over the SSID profile and an internal hardware secret. That per-SSID MAC remains stable across reboots and reconnects *unless* the user taps **Forget network**, resets network settings, or enables non-persistent developer MAC rotation.
   - Users who require permanent hardware OUI stability across router migrations can switch the home SSID setting to **Phone MAC** / **Use device MAC**, exposing the factory globally unique IEEE OUI (`octet[0] & 0x02 == 0`).

3. **Inherent Spoofability of Layer-2 MAC Addresses Over IEEE 802.11:**
   - Even on WPA2-Personal or WPA3-SAE encrypted Wi-Fi networks, 802.11 MPDU frame headers transmit the Layer-2 Transmitter Address (`TA / addr2`) and Receiver Address (`RA / addr1`) in the clear so access points and stations can acknowledge frames before decryption.
   - Any adversary within 2.4/5/6 GHz RF proximity running a passive monitor-mode adapter can capture the authorized phone's MAC address in milliseconds, and any rogue insider or compromised IoT device already on the same Wi-Fi PSK can clone that MAC (`ip link set dev wlan0 address <phone_mac>`) and send forged ARP replies. **Layer-2 MAC filtering alone is never a cryptographic authentication boundary.**

4. **Artifact Exfiltration Risk:**
   - If a backup, build cache, or compiled `.jar` + `.p12` bundle is copied off the ROG workstation onto another machine, standard TLS server certificates would still start up and listen unless execution is cryptographically sealed to the physical host hardware.

## Decision

We adopt a **four-layer compositional defense-in-depth architecture** in which every layer must independently succeed in constant time before a single byte of PTY shell I/O is exchanged:

### 1. Host Startup Attestation (`ROG Hardware Seal`)
At process boot—before opening any listening socket—`rog-server` reads:
- The active physical NIC MAC from `/sys/class/net/<ROG_NIC_INTERFACE>/address` (or Windows physical `NetAdapter`), normalized to lowercase `aa:bb:cc:dd:ee:ff`.
- The OS installation identifier from `/etc/machine-id` (or Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`), trimmed lowercase.
- The SMBIOS/DMI product string from `/sys/devices/virtual/dmi/id/product_name` (or Windows `SystemProductName`).

`LockHashEngine` computes `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, rog_mac + "|" + machine_id + "|" + product_name, 210_000, 256)` and compares the 32-byte output against `ROG_HARDWARE_LOCK_HASH` via `MessageDigest.isEqual`. Any mismatch terminates the JVM immediately (`EX_CONFIG = 78`).

### 2. Server-Observed Kernel `L2 ARP MAC Gate`
Rather than asking the sandboxed Android app for its MAC address (which returns `02:00:00:00:00:00`), `rog-server` exploits Layer-2 broadcast visibility on the ROG workstation itself:
- Immediately upon `SSLServerSocket.accept()`, `rog-server` extracts the remote peer's `Inet4Address` and queries the Linux kernel neighbor table (`/proc/net/arp` / `ip neigh` scoped strictly to `ROG_NIC_INTERFACE` with complete flag `ATF_COM = 0x2`).
- If the peer IPv4 arrived via loopback, a VPN/container bridge, or a L3 router hop (where `/proc/net/arp` shows the router gateway's MAC rather than the phone's MAC), or if `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, arp_mac, 210_000)` does not match `ALLOWED_PHONE_MAC_HASH`, the socket is closed immediately with zero protocol banner disclosure.
- During initial provisioning, `scripts/rog_phone_fingerprint.py` explicitly rejects `02:00:00:00:00:00`, inspects bit 1 of the first MAC octet (`0x02`), highlights mobile vendor OUI and Android per-SSID LAA candidates on the live LAN, and notifies the operator when Android Randomized MAC mode is active.

### 3. Ephemeral-CA-Free `TLSv1.3` Mutual Authentication with Leaf `SPKI Pinning`
To make 802.11 MAC spoofing mathematically useless:
- `scripts/provision_and_lock.py` generates **two independent self-signed ECDSA NIST P-256 (`secp256r1`) leaf certificates** (`rog-server-mtls.p12` with `ExtendedKeyUsage=serverAuth` and `SAN=IP:<ROG_LAN_IP>` and `android-client-mtls.p12` with `ExtendedKeyUsage=clientAuth`), both stamped with `BasicConstraints: critical, CA:FALSE`.
- **Zero CA Hierarchy:** No Root CA or Intermediate CA private key is ever created—not even ephemerally in `/tmp`. Consequently, no CA key can ever leak or sign an unauthorized sibling client certificate.
- **Single-Entry PKCS#12 Compatibility & StrongBox Import:** Each `.p12` file holds strictly its own `PrivateKeyEntry` (with a distinct 256-bit random password partitioned so `rog-server` never sees `CLIENT_KEYSTORE_PASSWORD` and `android-app` never sees `SERVER_KEYSTORE_PASSWORD`). Keeping `TrustedCertificateEntry` bags out of `.p12` avoids Oracle `2.16.840.1.113894.746875.1.1` (`trustedKeyUsage`) incompatibilities in Android's BouncyCastle/Conscrypt `PKCS12` provider and allows the client P-256 keypair to be imported cleanly into hardware-backed Android Keystore / StrongBox Keymaster on supported Android handsets.
- **Symmetric Leaf SPKI Pinning:** Both `rog-server` (`setNeedClientAuth(true)`) and `android-app` enforce `TLSv1.3` exclusively using a custom `X509ExtendedTrustManager` that:
  1. Requires `chain.length == 1`, valid `notBefore`/`notAfter`, and `leaf.getBasicConstraints() == -1` (`CA:FALSE`).
  2. Computes `SHA-256(leaf.getPublicKey().getEncoded())` (exact RFC 5280 `SubjectPublicKeyInfo` DER bytes).
  3. Verifies byte equality in constant time (`MessageDigest.isEqual`) against the sealed `CLIENT_SPKI_SHA256_HEX` (on server) and `SERVER_SPKI_SHA256_HEX` (on client).

### 4. Privacy-Preserving Zero-Raw-PII Provisioning
`scripts/rog_phone_fingerprint.py` hashes all raw hardware identifiers locally using a fresh 256-bit `INSTALLATION_SALT_HEX` (`210,000` PBKDF2 iterations) and outputs *only* the salt, salted digests, LAN IPv4, and model name in `=== ROG-POCKET-TERM LOCK BUNDLE ===`. Raw `/etc/machine-id`, raw NIC MACs, raw phone MACs, and raw Google emails/subjects never appear in provisioning logs or chat transcripts.

## Consequences

### Positive
- **Defeats 802.11 MAC Spoofing:** An attacker on the same Wi-Fi who clones the enrolled Android handset's MAC passes Layer 2 ARP check but deterministically fails TLS 1.3 `CertificateVerify` without solving the P-256 Elliptic Curve Discrete Logarithm Problem ($\approx 2^{128}$ group operations).
- **Defeats Exfiltrated Client APK / Keystore Abuse from Off-LAN:** Even if an attacker extracted the client `.p12` from an unencrypted device backup, any connection attempt from WAN, another subnet, or an unapproved Wi-Fi NIC MAC is dropped by the Kernel `L2 ARP MAC Gate` and post-TLS Google OIDC `PKCE S256` gate (ADR-002).
- **Zero Android Root or Privileged Permission Requirement:** Works cleanly on stock unrooted Android handsets running Android 10–16 (API 29–36).

### Negative / Operational Trade-offs
- **Wi-Fi SSID Forget / NIC Replacement Requires Re-Sealing:** If Android Randomized MAC mode is used and the user taps "Forget network" on their home Wi-Fi (or replaces the workstation Wi-Fi M.2 card), the L2 MAC changes and `rog_phone_fingerprint.py` + `provision_and_lock.py` must be re-run (mitigated by switching the home SSID to Android `Phone MAC` / device MAC mode, which takes 5 seconds).
- **Same L2 Broadcast Domain Requirement:** By design, routed VPNs (WireGuard/Tailscale L3 tunnels) do not carry client L2 ARP entries on the physical Wi-Fi NIC and are rejected unless explicitly re-provisioned for a bridged L2 interface.

## Addendum (v1.1.0): Hybrid Internet-First Zero-Trust E2EE + Local Wi-Fi Fast-Path

To support primary operation over the public Internet (5G / 4G / external Wi-Fi, including behind residential ISP CGNAT where inbound router port-forwarding is blocked) while retaining same-subnet L2 ARP enforcement on home Wi-Fi:

1. **Hybrid `KernelArpMacGate` Admission Policy:**
   - **Same-Subnet Local Wi-Fi Peers:** Any peer arriving directly on the local LAN broadcast domain must still pass live `/proc/net/arp` / `ip neigh` `ALLOWED_PHONE_MAC_HASH` verification before TLS 1.3 handshake (`--lan-only` restricts admission strictly to this path).
   - **Public WAN / 5G / Tailscale Peers:** Routed L3 peers (where L2 Ethernet headers carry the upstream gateway MAC rather than the cellular handset MAC) are admitted through a sliding-window per-IP rate limiter (`AllowedInternetCryptoBound`) directly into the SPKI-pinned cryptographic gate (`TLSv1.3` mTLS on `:9443`, or `PinnedEcdhE2eeChannel` on `127.0.0.1:9444`).
2. **Zero-Trust Outbound WSS Tunnel (`--internet-tunnel`) with Application-Layer `PinnedEcdhE2eeChannel`:**
   - Because edge reverse-proxies / CGNAT WSS tunnels (`cloudflared`) terminate outer TLS at their edge, trusting transport TLS over a relay would violate Zero-Trust end-to-end confidentiality.
   - `PinnedEcdhE2eeChannel` runs an application-layer **mutual SPKI-pinned signed ephemeral `ECDH P-256` (`secp256r1`) handshake** (`E2EE_INIT` / `E2EE_REPLY`) immediately after WebSocket upgrade, derives directional 256-bit keys via `HKDF-SHA256` bound to `(INSTALLATION_SALT_HEX | ROG_HARDWARE_LOCK_HASH)` and the signed transcript digest, and seals every frame—including `AUTH_HELLO` and the OIDC `id_token`—inside monotonic-sequence `AES-256-GCM` (`E2EE_DATA`) envelopes. Any unpinned client or MITM relay modification fails signature or GCM tag verification on frame 1.
3. **Android Serial Number Hardware Sealing (`--phone-serial` + Hardware Keystore / StrongBox):**
   - Because Android 10–16 blocks unprivileged apps from reading `Build.getSerial()` directly without device-owner privileges, the owner's factory Serial Number (from *Settings -> About phone -> Status information*) is PBKDF2-salted into `ALLOWED_PHONE_DEVICE_HASH` at provisioning time and entered once on first launch into **Android Hardware Keystore / StrongBox (`AES-256-GCM`)**, binding Internet and Wi-Fi `AUTH_HELLO` proofs to the physical handset alongside the SPKI-pinned client private key and Google OIDC `sub|email` lock.
