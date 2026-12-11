# ADR-002: Native Google OpenID Connect Authentication via RFC 8252 PKCE S256 and Pure-Java JWKS RS256 Verification

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** ShaftHQ Architecture & Security Audit Guild (`Chaos Pocket Terminal` / `ShaftHQ/chaos-pocket-terminal`)
- **Related Controls:** RFC 8252, RFC 7636, OpenID Connect Core 1.0, OWASP ASVS v5.0.0 (V2, V3, V6), OWASP API2:2023, OWASP MASVS v2.1.0 (`MASVS-AUTH-1/2`, `MASVS-PLATFORM-1`), `CWE-287`, `CWE-347`

## Context and Problem Statement

Even after `rog-server` verifies its own hardware seal, confirms the paired Android phone's Layer-2 Wi-Fi MAC (`L2 ARP MAC Gate`), and completes the `TLSv1.3` mutual-authenticated `SPKI Pinning` handshake (ADR-001), we require an explicit **human-identity authentication gate** before opening an interactive shell. Specifically:

1. **Physical Phone Possession by Another Person:** If the paired Android phone is unlocked temporarily or accessed while connected to home Wi-Fi, device-bound mTLS keys alone authenticate the *device*, not fresh cryptographic proof of the *owner's Google identity*.
2. **Zero Third-Party Cloud Relays or Closed BaaS SDKs:** Using Firebase Authentication, Auth0 relays, or third-party backend OAuth token brokers introduces external telemetry, closed-source Play Services bloat, mutable third-party attack surface, and unnecessary cloud dependencies for a strictly local ROG-to-phone tool.
3. **Public Native Client Constraints (RFC 8252):** Android mobile binaries cannot safely embed an OAuth `client_secret` (any string inside an APK is extractable via `jadx` / `apktool`). Furthermore, embedded `WebView` OAuth flows violate RFC 8252 Section 8.12, break system passkey/FIDO2 autofill, and are blocked (`disallowed_useragent`) by Google Identity endpoints.

## Decision

We implement **standards-pure RFC 8252 + RFC 7636 (`PKCE S256`) Native Google OpenID Connect** on Android coupled with **zero-dependency pure-Java RS256 JWKS verification** inside `rog-server`, locked to the owner's salted `sub|email` PBKDF2 digest (`ALLOWED_GOOGLE_IDENTITY_HASH`):

### 1. Google Cloud Android OAuth Client Binding (Zero `client_secret`)
- During provisioning, `scripts/provision_and_lock.py` generates (or reuses) a dedicated RSA-4096 Android release signing keystore (`.rogterm-secrets/android-release-signing.p12`) and prints its exact colon-delimited **SHA-1** and **SHA-256** X.509 certificate fingerprints.
- The operator registers an **Android OAuth 2.0 Client ID** (`<id>.apps.googleusercontent.com`) in Google Cloud Console bound simultaneously to:
  1. Android package name: `io.shafthq.rogterm.android`
  2. APK signing certificate `SHA-1` fingerprint
- Google's token endpoint enforces Android package + signing-certificate attestation and permits secretless native PKCE code exchange via the reverse-DNS custom URI scheme `com.googleusercontent.apps.<id>:/oauth2redirect`.

### 2. Android System-Browser `PKCE S256` Authorization Flow
1. `android-app` generates:
   - `code_verifier`: 32 bytes from `SecureRandom`, Base64URL-encoded without padding (43 ASCII characters, 256 bits of entropy).
   - `code_challenge`: `BASE64URL_NOPAD(SHA-256(ASCII(code_verifier)))` with `code_challenge_method=S256` (`plain` is forbidden).
   - `state`: 16 bytes (`128` bits) from `SecureRandom` bound to the active pending intent to defeat OAuth CSRF / authorization-code injection.
   - `nonce`: 16 bytes (`128` bits) from `SecureRandom` bound into the signed OIDC `id_token` payload to prevent token replay.
2. `android-app` launches an Android Custom Tab (system browser isolated cookie jar + hardware Passkey / biometric support) to `https://accounts.google.com/o/oauth2/v2/auth` requesting minimal least-privilege scopes `openid email`.
3. Upon redirect to `com.googleusercontent.apps.<id>:/oauth2redirect`, `android-app` validates `state` in constant time and posts `{code, client_id, code_verifier, redirect_uri, grant_type=authorization_code}` directly to `https://oauth2.googleapis.com/token` over `TLSv1.3`.
4. `android-app` discards the short-lived `access_token` (zero Google API scopes are ever called or stored) and transmits the signed OIDC `id_token` (JWT) plus session `nonce` strictly *inside* the already-pinned `TLSv1.3` mTLS tunnel to `rog-server`.

### 3. Pure-Java JWKS `RS256` Verification & Salted Owner Hash Lock in `rog-server`
`rog-server` verifies the OIDC `id_token` using `java.security.Signature` (`SHA256withRSA`) and `java.net.http.HttpClient` without external JWT libraries that have historically suffered algorithm-confusion CVEs:

1. **Strict JOSE Header Validation (`CWE-347` Mitigation):**
   - Parses the compact 3-part JWS (`header.payload.signature`) with strict size cap (`<= 8,192` bytes).
   - Enforces `alg.equals("RS256")` exactly—explicitly rejecting `"none"`, `"HS256"`, `"HS384"`, `"HS512"`, `jku`, `jwk`, and `x5u` embedded-key header injection vectors.
   - Extracts `kid` (Key ID) matching `^[A-Za-z0-9_-]{8,128}$`.
2. **HTTPS JWKS Fetch & Bounded Caching:**
   - Fetches Google's public OIDC JWK Set from `https://www.googleapis.com/oauth2/v3/certs` over `TLSv1.3` using the system root CA store (strictly read-only public keys).
   - Caches parsed `RSAPublicKey` entries (`BigInteger` Base64URL unsigned modulus `n` with `bitLength >= 2048` and public exponent `e`) honoring HTTP `Cache-Control: max-age` (with a minimum 5-minute cooldown between unknown-`kid` refreshes to prevent cache-busting DoS).
3. **Cryptographic Signature & Claims Verification:**
   - Verifies `SHA256withRSA` over `ASCII(header_b64 + "." + payload_b64)`.
   - Validates `iss` $\in$ `{"https://accounts.google.com", "accounts.google.com"}`.
   - Validates `aud` matches the sealed `GOOGLE_OAUTH_CLIENT_ID` exactly (and `azp` matches if present).
   - Validates `email_verified == true`.
   - Validates `iat <= now + 30s`, `now < exp + 30s` (bounded 30-second clock-skew tolerance), and maximum token freshness (`now - iat <= 300s` on initial session bind).
4. **Salted Owner Identity Lock (`ALLOWED_GOOGLE_IDENTITY_HASH`):**
   - Extracts the immutable numeric Google OIDC subject `sub` (e.g., `100000000000000000000`) and normalized lowercase `email` (e.g., `owner@example.com`).
   - Computes:
     $$\text{actual} = \text{PBKDF2-HMAC-SHA256}\left(\text{INSTALLATION\_SALT\_HEX},\ \text{sub}\,\|\,\text{email.toLowerCase(ROOT)},\ 210{,}000,\ 256\right)$$
   - Compares `actual` against `ALLOWED_GOOGLE_IDENTITY_HASH` via `MessageDigest.isEqual`. Both `sub` AND `email` must match simultaneously, preventing account-email-rename spoofing as well as any valid Google ID token issued to another Google user against the same OAuth Client ID.

## Consequences

### Positive
- **Zero Cloud Relay & Zero Plaintext Identity Storage:** Neither `rog-server` nor `android-app` stores raw owner email addresses or Google `sub` IDs in `rogterm-lock.properties`—only the 210,000-iteration salted hash.
- **Immune to APK Decompilation Secrets:** No OAuth `client_secret`, Firebase API key, or static bearer token exists inside the APK.
- **Hardware Passkey & Biometric Compatibility:** Using Android Custom Tabs leverages the Android device's hardware passkey/fingerprint Google session for sub-2-second re-authentication.

### Negative / Operational Trade-offs
- **Initial Login Requires Brief WAN Reachability for Google OIDC & JWKS:** Establishing a brand-new OIDC `id_token` requires HTTPS access from the phone to `oauth2.googleapis.com` and cached/live JWKS keys on `rog-server` from `www.googleapis.com/oauth2/v3/certs`. Once `rog-server` caches Google's current JWKS rotation window (typically valid 6–24 hours) and issues an in-memory mTLS-bound session ticket, active LAN `tmux` reconnects continue seamlessly during brief ISP outages until token expiry.
