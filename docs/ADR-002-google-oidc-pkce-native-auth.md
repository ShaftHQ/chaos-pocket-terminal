# ADR-002: Native Google OpenID Connect Authentication via RFC 8252 PKCE S256 and Pure-Java JWKS Verification

- **Navigation:** [Documentation Index](INDEX.md) | [Architecture](../ARCHITECTURE.md) | [Security](../SECURITY.md) | [Glossary](../GLOSSARY.md) | [ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md) | [ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md)
- **Status:** Accepted (Updated `2026-12-12`)
- **Date:** 2026-12-10
- **Deciders:** ShaftHQ Architecture & Security Audit Guild (`Chaos Pocket Terminal` / `ShaftHQ/chaos-pocket-terminal`)
- **Related Controls:** RFC 8252, RFC 7636, OpenID Connect Core 1.0, OWASP ASVS v5.0.0 (V2, V3, V6), OWASP API2:2023, OWASP MASVS v2.1.0 (`MASVS-AUTH-1/2`, `MASVS-PLATFORM-1`), `CWE-287`, `CWE-347`

## Context and Problem Statement

Even after `rog-server` verifies its own hardware seal (`RogHardwareGuard`), validates local LAN neighbor MACs (`KernelArpMacGate`), and establishes the leaf SPKI-pinned `TLSv1.3` or `PinnedEcdhE2eeChannel` transport ([ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md)), an explicit **human-identity authentication gate** is required before opening or attaching a shell ([ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md)):

1. **Physical Phone Possession:** Device-bound mTLS keys authenticate the handset hardware, whereas an OIDC `id_token` proves possession of the owner's authenticated Google session.
2. **Zero Third-Party Auth Relays or Closed SDKs:** Third-party OAuth token brokers or closed BaaS SDKs add external telemetry, mutable dependencies, and unnecessary attack surface.
3. **Public Native Client Constraints (RFC 8252):** Android APKs cannot safely embed an OAuth `client_secret`, and embedded `WebView` OAuth flows violate RFC 8252 §8.12 and block hardware passkey autofill.

## Decision

We implement **standards-pure RFC 8252 + RFC 7636 (`PKCE S256`) Native Google OpenID Connect** on Android (`GooglePkceAuthManager`) coupled with **zero-dependency pure-Java `RS256` and `ES256` JWKS verification** inside `rog-server` (`GoogleOidcVerifier`), locked to the owner's salted `sub|email` PBKDF2 digest (`ALLOWED_GOOGLE_IDENTITY_HASH`):

### 1. Google Cloud Android OAuth Client Binding (Zero `client_secret`, Immutable Tracked Manifest)
- During provisioning, `scripts/provision_and_lock.py` generates (or reuses) a persistent `RSA-4096` Android release signing keystore (`.rogterm-secrets/android-release-signing.p12`) and prints its `SHA-1` and `SHA-256` certificate fingerprints.
- The operator registers an **Android OAuth 2.0 Client ID** (`<YOUR_CLIENT_ID>.apps.googleusercontent.com`) bound to package `io.shafthq.rogterm.android` and the release signing `SHA-1`.
- During APK packaging, `android-app/build-apk.sh` stages the reverse-DNS redirect scheme (`com.googleusercontent.apps.<client_prefix>:/oauth2redirect`) into `$BUILD_DIR/AndroidManifest.merged.xml` (`0600`) without mutating tracked `android-app/src/main/AndroidManifest.xml`.

### 2. Android System-Browser `PKCE S256` Authorization Flow (`GooglePkceAuthManager` & `OAuthRedirectActivity`)
1. `GooglePkceAuthManager` generates CSPRNG `code_verifier` (256-bit entropy), `code_challenge = BASE64URL_NOPAD(SHA-256(ASCII(code_verifier)))` (`S256`), 128-bit `state`, and 128-bit `nonce`.
2. Launches an Android Custom Tab / system browser to `https://accounts.google.com/o/oauth2/v2/auth` requesting scopes `"openid email profile"`.
3. `OAuthRedirectActivity` (configured with full `android:configChanges` retention and sharing the process-singleton `TerminalWatchController` / `PhoneDeviceGuard` vault) validates `state` in constant time and exchanges the authorization code on a single-flight executor against `https://oauth2.googleapis.com/token` over `TLSv1.3` (preserving pending PKCE state across transient network drops while clearing immediately on definitive OAuth responses).
4. The signed OIDC `id_token` is sealed inside `PhoneDeviceGuard` (`AES-256-GCM`) and transmitted exclusively inside the SPKI-pinned `TLSv1.3` / `PinnedEcdhE2eeChannel` tunnel inside `AUTH_HELLO`.

### 3. Pure-Java JWKS `RS256` / `ES256` Verification & Salted Owner Lock (`GoogleOidcVerifier`)
`GoogleOidcVerifier` validates the `id_token` using standard JDK `java.security.Signature` without third-party JWT libraries:

1. **Strict JOSE Header & Size Bounds (`CWE-347` Mitigation):**
   - Enforces compact 3-part JWS format with a hard `<= 16,384`-character (`16 KiB`) cap and bounded JSON nesting depth (`maxDepth = 16`).
   - Enforces `alg` $\in$ `{"RS256", "ES256"}`—explicitly rejecting `"none"`, `"HS256"`, `"HS384"`, `"HS512"`, and embedded `jku`/`jwk`/`x5u` headers.
2. **Lock-Free Single-Flight HTTPS JWKS Refresh & Cooldown:**
   - Fetches Google's JWK Set from `https://www.googleapis.com/oauth2/v3/certs` over HTTPS outside the cache read lock (`<= 256 KiB` response cap), parsing `>= 2048`-bit RSA (`RS256`) and NIST P-256 EC (`ES256`) public keys.
   - Honors HTTP `Cache-Control: max-age` while enforcing a **`30-second` unknown-`kid` refresh cooldown** (`UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS = 30`), a `15-second` transient error backoff, and up to `24-hour` `stale-if-error` continuity for already-cached `kid`s.
3. **Cryptographic Signature & Claims Verification:**
   - Verifies `SHA256withRSA` or `SHA256withECDSA` over `ASCII(header_b64 + "." + payload_b64)`.
   - Validates `iss` $\in$ `{"https://accounts.google.com", "accounts.google.com"}`.
   - Validates `aud` matches the sealed `GOOGLE_OAUTH_CLIENT_ID` **and**, whenever `azp` is present, validates `azp` equals `GOOGLE_OAUTH_CLIENT_ID`.
   - Validates `email_verified == true`.
   - Enforces a **`±30-second` clock-skew window** (`CLOCK_SKEW_SECONDS = 30`): `(exp + 30s) > nowSec`, `(nbf - 30s) <= nowSec` (when present), and `iat <= nowSec + 30s`.
4. **Salted Owner Identity Lock (`ALLOWED_GOOGLE_IDENTITY_HASH`):**
   - Computes `PBKDF2-HMAC-SHA256(INSTALLATION_SALT_HEX, sub + "|" + email.toLowerCase(ROOT), iterations, 256)` (`>= 210,000` rounds) and verifies constant-time equality against `ALLOWED_GOOGLE_IDENTITY_HASH` (`MessageDigest.isEqual`). Both immutable numeric `sub` and lowercase `email` must match simultaneously.

## Consequences

- **Positive:** Zero plaintext identity storage in `rogterm-lock.properties`, zero extractable OAuth client secrets in the APK, instant first-login vault visibility across activities and background watch service, and hardware Passkey/biometric browser compatibility.
- **Operational Trade-offs:** Minting or refreshing an OIDC token requires brief HTTPS reachability from the handset to `oauth2.googleapis.com` and cached/live JWKS keys on `rog-server` (mitigated by `24h` pinned-`kid` stale-if-error caching).
