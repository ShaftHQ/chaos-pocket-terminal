package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.StrictJson;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java 17 Google OIDC {@code id_token} JWT verifier with lock-free {@code Cache-Control: max-age}
 * JWKS reads, single-flight HTTPS refresh outside read locks (RETRO-CARBON-11), {@code 256 KiB}
 * HTTP body cap, {@code 15s} failure backoff, {@code 24h} pinned-{@code kid} stale-if-error resilience,
 * RS256 &amp; ES256 signature verification, {@code azp}/{@code iat} validation, and constant-time
 * PBKDF2-HMAC-SHA256 identity lock matching.
 */
public final class GoogleOidcVerifier {

    public static final URI GOOGLE_JWKS_URI = URI.create("https://www.googleapis.com/oauth2/v3/certs");
    public static final String USER_AGENT =
            "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)";
    public static final long CLOCK_SKEW_SECONDS = 30L;
    public static final int MAX_JWT_CHARS = 16_384;
    public static final int MAX_JWKS_BYTES = 256 * 1024;
    public static final int JWT_JSON_MAX_DEPTH = 16;
    public static final long REFRESH_FAILURE_BACKOFF_SECONDS = 15L;
    public static final long STALE_IF_ERROR_MAX_SECONDS = 86_400L;

    private static final long DEFAULT_CACHE_MAX_AGE_SECONDS = 300L;
    private static final long MIN_CACHE_MAX_AGE_SECONDS = 30L;
    private static final long MAX_CACHE_MAX_AGE_SECONDS = 86_400L;
    private static final long UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS = 30L;
    private static final long NO_FAILURE_SENTINEL_EPOCH_SEC = Long.MIN_VALUE / 4L;
    private static final Pattern MAX_AGE_PATTERN =
            Pattern.compile("(?i)(?:^|[\\s,])max-age\\s*=\\s*(\\d+)");

    private record JwkKeyEntry(String kid, String alg, PublicKey publicKey) {
    }

    private record JwksCacheSnapshot(
            Map<String, JwkKeyEntry> keysByKid,
            long fetchedAtEpochSec,
            long expiresAtEpochSec) {
    }

    private final BuildLockConfig config;
    private final JwksProvider jwksProvider;
    private final Clock clock;

    private final ReentrantLock refreshFetchLock = new ReentrantLock();
    private volatile JwksCacheSnapshot cacheSnapshot = new JwksCacheSnapshot(Map.of(), 0L, 0L);
    private volatile long lastFailedRefreshAtEpochSec = NO_FAILURE_SENTINEL_EPOCH_SEC;

    public GoogleOidcVerifier(BuildLockConfig config) {
        this(config, new HttpGoogleJwksProvider(), Clock.systemUTC());
    }

    public GoogleOidcVerifier(BuildLockConfig config, JwksProvider jwksProvider, Clock clock) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.jwksProvider = Objects.requireNonNull(jwksProvider, "jwksProvider must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public record JwksResponse(String bodyJson, Optional<String> cacheControlHeader) {
        public JwksResponse {
            Objects.requireNonNull(bodyJson, "bodyJson must not be null");
            cacheControlHeader = (cacheControlHeader == null) ? Optional.empty() : cacheControlHeader;
        }
    }

    @FunctionalInterface
    public interface JwksProvider {
        JwksResponse fetchJwks() throws IOException, InterruptedException;
    }

    public sealed interface VerificationResult
            permits VerificationResult.Verified, VerificationResult.Rejected {

        record Verified(String subject, String normalizedEmail, long expiresAtEpochSec)
                implements VerificationResult {
        }

        record Rejected(String reason) implements VerificationResult {
        }
    }

    public long jwksCacheAgeSeconds() {
        JwksCacheSnapshot snap = this.cacheSnapshot;
        if (snap.keysByKid().isEmpty()) {
            return -1L;
        }
        return Math.max(0L, clock.instant().getEpochSecond() - snap.fetchedAtEpochSec());
    }

    /**
     * Verifies a Google OIDC {@code id_token} JWT and returns a sealed {@link VerificationResult}.
     */
    public VerificationResult verify(String idToken) {
        if (idToken == null || idToken.isBlank()) {
            return new VerificationResult.Rejected("Missing id_token");
        }
        if (idToken.length() > MAX_JWT_CHARS) {
            return new VerificationResult.Rejected("JWT exceeds 16 KiB size cap");
        }
        String token = idToken.trim();
        if (token.length() > MAX_JWT_CHARS) {
            return new VerificationResult.Rejected("JWT exceeds 16 KiB size cap");
        }
        int firstDot = token.indexOf('.');
        int secondDot = (firstDot > 0) ? token.indexOf('.', firstDot + 1) : -1;
        if (firstDot <= 0 || secondDot <= firstDot + 1 || secondDot >= token.length() - 1) {
            return new VerificationResult.Rejected("Malformed JWT structure (expected header.payload.signature)");
        }
        if (token.indexOf('.', secondDot + 1) != -1) {
            return new VerificationResult.Rejected("Malformed JWT structure (unexpected fourth segment)");
        }

        String headerB64 = token.substring(0, firstDot);
        String payloadB64 = token.substring(firstDot + 1, secondDot);
        String sigB64 = token.substring(secondDot + 1);

        final Map<String, Object> header;
        final Map<String, Object> payload;
        final byte[] signatureBytes;
        try {
            byte[] headerBytes = Base64.getUrlDecoder().decode(headerB64);
            byte[] payloadBytes = Base64.getUrlDecoder().decode(payloadB64);
            signatureBytes = Base64.getUrlDecoder().decode(sigB64);
            header = StrictJson.parseObject(
                    new String(headerBytes, StandardCharsets.UTF_8), MAX_JWT_CHARS, JWT_JSON_MAX_DEPTH);
            payload = StrictJson.parseObject(
                    new String(payloadBytes, StandardCharsets.UTF_8), MAX_JWT_CHARS, JWT_JSON_MAX_DEPTH);
        } catch (IllegalArgumentException e) {
            return new VerificationResult.Rejected("Invalid Base64URL or JSON in JWT: " + e.getMessage());
        }

        String alg = asString(header.get("alg"));
        if (!"RS256".equals(alg) && !"ES256".equals(alg)) {
            return new VerificationResult.Rejected("Unsupported JWT alg: " + alg);
        }
        String kid = asString(header.get("kid"));
        if (kid == null || kid.isBlank()) {
            return new VerificationResult.Rejected("Missing JWT kid header");
        }

        final JwkKeyEntry jwkEntry;
        try {
            jwkEntry = resolveJwkByKid(kid);
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return new VerificationResult.Rejected("JWKS fetch failed: " + e.getMessage());
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return new VerificationResult.Rejected("JWKS parse failed: " + e.getMessage());
        }

        if (jwkEntry == null) {
            return new VerificationResult.Rejected("Unknown JWK kid: " + kid);
        }
        if (jwkEntry.alg() != null && !jwkEntry.alg().isBlank() && !alg.equals(jwkEntry.alg())) {
            return new VerificationResult.Rejected("JWT alg does not match JWK alg");
        }

        byte[] signedInput = (headerB64 + "." + payloadB64).getBytes(StandardCharsets.US_ASCII);
        if (!verifyCryptographicSignature(alg, jwkEntry.publicKey(), signedInput, signatureBytes)) {
            return new VerificationResult.Rejected("JWT cryptographic signature verification failed");
        }

        // Validate OIDC standard claims
        String iss = asString(payload.get("iss"));
        if (!"https://accounts.google.com".equals(iss) && !"accounts.google.com".equals(iss)) {
            return new VerificationResult.Rejected("Invalid JWT iss claim: " + iss);
        }

        if (!audienceMatches(payload.get("aud"), config.googleOauthClientId())) {
            return new VerificationResult.Rejected("JWT aud claim does not match configured googleOauthClientId");
        }

        // RETRO-CARBON-11: Validate azp whenever present in payload
        if (payload.containsKey("azp")) {
            Object azpObj = payload.get("azp");
            if (azpObj != null) {
                String azp = asString(azpObj);
                if (azp == null || !constantTimeEqualsUtf8(azp, config.googleOauthClientId())) {
                    return new VerificationResult.Rejected(
                            "JWT azp claim does not match configured googleOauthClientId");
                }
            }
        }

        Long exp = asEpochSeconds(payload.get("exp"));
        if (exp == null) {
            return new VerificationResult.Rejected("Missing numeric JWT exp claim");
        }
        long nowSec = clock.instant().getEpochSecond();
        if (exp <= (nowSec - CLOCK_SKEW_SECONDS)) {
            return new VerificationResult.Rejected("JWT id_token has expired");
        }

        if (payload.containsKey("iat") && payload.get("iat") != null) {
            Long iat = asEpochSeconds(payload.get("iat"));
            if (iat == null) {
                return new VerificationResult.Rejected("Malformed non-numeric JWT iat claim");
            }
            long maxFutureIatSkew = config.lockedBuild() ? CLOCK_SKEW_SECONDS : 1_800L;
            if (iat > exp || iat > (nowSec + maxFutureIatSkew)) {
                return new VerificationResult.Rejected("JWT id_token issued in the future (iat)");
            }
        }

        Long nbf = asEpochSeconds(payload.get("nbf"));
        if (nbf != null && nbf > (nowSec + CLOCK_SKEW_SECONDS)) {
            return new VerificationResult.Rejected("JWT id_token is not yet valid (nbf)");
        }

        Object emailVerifiedObj = payload.get("email_verified");
        if (!Boolean.TRUE.equals(emailVerifiedObj)) {
            return new VerificationResult.Rejected("Google account email_verified != true");
        }

        String sub = asString(payload.get("sub"));
        String email = asString(payload.get("email"));
        if (sub == null || sub.isBlank() || email == null || email.isBlank()) {
            return new VerificationResult.Rejected("Missing JWT sub or email claim");
        }

        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        String identityPreimage = sub.trim() + "|" + normalizedEmail;
        boolean identityMatched = LockHashEngine.matchesConstantTime(
                config.installationSaltHex(),
                identityPreimage,
                config.allowedGoogleIdentityHash(),
                config.pbkdf2Iterations());
        if (!identityMatched) {
            return new VerificationResult.Rejected("Google identity hash does not match sealed owner account");
        }

        return new VerificationResult.Verified(sub.trim(), normalizedEmail, exp);
    }

    public VerificationResult.Verified verifyOrThrow(String idToken) {
        VerificationResult res = verify(idToken);
        if (res instanceof VerificationResult.Verified verified) {
            return verified;
        }
        VerificationResult.Rejected rejected = (VerificationResult.Rejected) res;
        throw new SecurityException("Google OIDC verification rejected: " + rejected.reason());
    }

    private static boolean verifyCryptographicSignature(
            String alg, PublicKey publicKey, byte[] signedInput, byte[] signatureBytes) {
        try {
            if ("RS256".equals(alg)) {
                if (!(publicKey instanceof RSAPublicKey rsaKey) || rsaKey.getModulus().bitLength() < 2048) {
                    return false;
                }
                Signature sig = Signature.getInstance("SHA256withRSA");
                sig.initVerify(rsaKey);
                sig.update(signedInput);
                return sig.verify(signatureBytes);
            }
            if ("ES256".equals(alg)) {
                if (!(publicKey instanceof ECPublicKey ecKey) || signatureBytes.length != 64) {
                    return false;
                }
                Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
                sig.initVerify(ecKey);
                sig.update(signedInput);
                return sig.verify(signatureBytes);
            }
            return false;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Lock-free cached fast-path + single-flight {@link ReentrantLock} network refresh outside
     * any read monitor (RETRO-CARBON-11).
     */
    private JwkKeyEntry resolveJwkByKid(String kid)
            throws IOException, InterruptedException, GeneralSecurityException {
        JwksCacheSnapshot snap = this.cacheSnapshot;
        long nowSec = clock.instant().getEpochSecond();

        if (!snap.keysByKid().isEmpty() && nowSec < snap.expiresAtEpochSec()) {
            JwkKeyEntry hit = snap.keysByKid().get(kid);
            if (hit != null) {
                return hit;
            }
            if ((nowSec - snap.fetchedAtEpochSec()) < UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS) {
                return null;
            }
        }

        long lastFail = this.lastFailedRefreshAtEpochSec;
        if (lastFail > NO_FAILURE_SENTINEL_EPOCH_SEC
                && (nowSec - lastFail) >= 0L
                && (nowSec - lastFail) < REFRESH_FAILURE_BACKOFF_SECONDS) {
            JwkKeyEntry staleHit = snap.keysByKid().get(kid);
            if (staleHit != null && (nowSec - snap.fetchedAtEpochSec()) <= STALE_IF_ERROR_MAX_SECONDS) {
                return staleHit;
            }
            throw new IOException("JWKS refresh throttled during 15s failure backoff");
        }

        if (!refreshFetchLock.tryLock()) {
            JwkKeyEntry inFlightStaleHit = snap.keysByKid().get(kid);
            if (inFlightStaleHit != null && (nowSec - snap.fetchedAtEpochSec()) <= STALE_IF_ERROR_MAX_SECONDS) {
                return inFlightStaleHit;
            }
            refreshFetchLock.lockInterruptibly();
        }
        try {
            snap = this.cacheSnapshot;
            nowSec = clock.instant().getEpochSecond();
            if (!snap.keysByKid().isEmpty() && nowSec < snap.expiresAtEpochSec()) {
                JwkKeyEntry hit = snap.keysByKid().get(kid);
                if (hit != null) {
                    return hit;
                }
                if ((nowSec - snap.fetchedAtEpochSec()) < UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS) {
                    return null;
                }
            }
            lastFail = this.lastFailedRefreshAtEpochSec;
            if (lastFail > NO_FAILURE_SENTINEL_EPOCH_SEC
                    && (nowSec - lastFail) >= 0L
                    && (nowSec - lastFail) < REFRESH_FAILURE_BACKOFF_SECONDS) {
                JwkKeyEntry staleHit = snap.keysByKid().get(kid);
                if (staleHit != null && (nowSec - snap.fetchedAtEpochSec()) <= STALE_IF_ERROR_MAX_SECONDS) {
                    return staleHit;
                }
                throw new IOException("JWKS refresh throttled during 15s failure backoff");
            }

            try {
                JwksCacheSnapshot refreshed = fetchAndParseJwks(nowSec);
                this.cacheSnapshot = refreshed;
                this.lastFailedRefreshAtEpochSec = NO_FAILURE_SENTINEL_EPOCH_SEC;
                return refreshed.keysByKid().get(kid);
            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                this.lastFailedRefreshAtEpochSec = nowSec;
                JwkKeyEntry staleHit = snap.keysByKid().get(kid);
                if (staleHit != null && (nowSec - snap.fetchedAtEpochSec()) <= STALE_IF_ERROR_MAX_SECONDS) {
                    return staleHit;
                }
                throw e;
            }
        } finally {
            refreshFetchLock.unlock();
        }
    }

    private JwksCacheSnapshot fetchAndParseJwks(long nowSec)
            throws IOException, InterruptedException, GeneralSecurityException {
        JwksResponse resp = jwksProvider.fetchJwks();
        String body = resp.bodyJson();
        if (body.length() > MAX_JWKS_BYTES) {
            throw new IllegalArgumentException("JWKS JSON exceeds 256 KiB cap");
        }
        Map<String, Object> root = StrictJson.parseObject(body, MAX_JWKS_BYTES, JWT_JSON_MAX_DEPTH);
        Object keysObj = root.get("keys");
        if (!(keysObj instanceof List<?> keysList)) {
            throw new IllegalArgumentException("JWKS JSON missing 'keys' array");
        }
        Map<String, JwkKeyEntry> parsedMap = new HashMap<>();
        for (Object item : keysList) {
            if (!(item instanceof Map<?, ?> rawKeyMap)) {
                continue;
            }
            String kid = asString(rawKeyMap.get("kid"));
            String kty = asString(rawKeyMap.get("kty"));
            String alg = asString(rawKeyMap.get("alg"));
            String use = asString(rawKeyMap.get("use"));
            if (kid == null || kid.isBlank()) {
                continue;
            }
            if (use != null && !use.isBlank() && !"sig".equals(use)) {
                continue;
            }
            if ("RSA".equals(kty)) {
                String nB64 = asString(rawKeyMap.get("n"));
                String eB64 = asString(rawKeyMap.get("e"));
                if (nB64 != null && eB64 != null) {
                    PublicKey rsaPub = reconstructRsaPublicKey(nB64, eB64);
                    parsedMap.put(kid, new JwkKeyEntry(kid, alg, rsaPub));
                }
            } else if ("EC".equals(kty)) {
                String crv = asString(rawKeyMap.get("crv"));
                String xB64 = asString(rawKeyMap.get("x"));
                String yB64 = asString(rawKeyMap.get("y"));
                if ("P-256".equals(crv) && xB64 != null && yB64 != null) {
                    PublicKey ecPub = reconstructEcP256PublicKey(xB64, yB64);
                    parsedMap.put(kid, new JwkKeyEntry(kid, alg, ecPub));
                }
            }
        }
        long maxAgeSec = parseCacheMaxAgeSeconds(resp.cacheControlHeader().orElse(null));
        return new JwksCacheSnapshot(
                Collections.unmodifiableMap(parsedMap),
                nowSec,
                nowSec + maxAgeSec);
    }

    public static RSAPublicKey reconstructRsaPublicKey(String modulusBase64Url, String exponentBase64Url)
            throws GeneralSecurityException {
        byte[] nBytes = Base64.getUrlDecoder().decode(modulusBase64Url);
        byte[] eBytes = Base64.getUrlDecoder().decode(exponentBase64Url);
        BigInteger modulus = new BigInteger(1, nBytes);
        BigInteger exponent = new BigInteger(1, eBytes);
        if (modulus.bitLength() < 2048) {
            throw new GeneralSecurityException("RSA JWK modulus shorter than 2048 bits");
        }
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return (RSAPublicKey) kf.generatePublic(new RSAPublicKeySpec(modulus, exponent));
    }

    public static ECPublicKey reconstructEcP256PublicKey(String xBase64Url, String yBase64Url)
            throws GeneralSecurityException {
        byte[] xBytes = Base64.getUrlDecoder().decode(xBase64Url);
        byte[] yBytes = Base64.getUrlDecoder().decode(yBase64Url);
        BigInteger x = new BigInteger(1, xBytes);
        BigInteger y = new BigInteger(1, yBytes);
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);
        KeyFactory kf = KeyFactory.getInstance("EC");
        return (ECPublicKey) kf.generatePublic(new ECPublicKeySpec(new ECPoint(x, y), ecSpec));
    }

    public static long parseCacheMaxAgeSeconds(String cacheControl) {
        if (cacheControl == null || cacheControl.isBlank()) {
            return DEFAULT_CACHE_MAX_AGE_SECONDS;
        }
        String lower = cacheControl.toLowerCase(Locale.ROOT);
        if (lower.contains("no-store") || lower.contains("no-cache")) {
            return MIN_CACHE_MAX_AGE_SECONDS;
        }
        Matcher m = MAX_AGE_PATTERN.matcher(cacheControl);
        if (!m.find()) {
            return DEFAULT_CACHE_MAX_AGE_SECONDS;
        }
        try {
            long parsed = Long.parseLong(m.group(1));
            return Math.max(MIN_CACHE_MAX_AGE_SECONDS, Math.min(MAX_CACHE_MAX_AGE_SECONDS, parsed));
        } catch (NumberFormatException e) {
            return DEFAULT_CACHE_MAX_AGE_SECONDS;
        }
    }

    private static boolean audienceMatches(Object audClaim, String expectedClientId) {
        if (audClaim instanceof String s) {
            return constantTimeEqualsUtf8(s, expectedClientId);
        }
        if (audClaim instanceof List<?> list) {
            return list.size() == 1
                    && (list.get(0) instanceof String elem)
                    && constantTimeEqualsUtf8(elem, expectedClientId);
        }
        return false;
    }

    private static boolean constantTimeEqualsUtf8(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    private static String asString(Object v) {
        return (v instanceof String s) ? s : null;
    }

    private static Long asEpochSeconds(Object v) {
        if (v instanceof Long l) {
            return l;
        }
        if (v instanceof Integer i) {
            return i.longValue();
        }
        if (v instanceof Number n) {
            double d = n.doubleValue();
            if (Double.isFinite(d) && d == Math.rint(d) && d >= Long.MIN_VALUE && d <= Long.MAX_VALUE) {
                return n.longValue();
            }
        }
        return null;
    }

    /**
     * Live HTTPS JWKS provider using {@link HttpClient} with mandatory Google-Agent User-Agent
     * and a strict {@code 256 KiB} input-stream cap (RETRO-CARBON-11).
     */
    public static final class HttpGoogleJwksProvider implements JwksProvider {
        private final HttpClient httpClient;
        private final URI jwksUri;

        public HttpGoogleJwksProvider() {
            this(
                    HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(5))
                            .followRedirects(HttpClient.Redirect.NEVER)
                            .build(),
                    GOOGLE_JWKS_URI);
        }

        public HttpGoogleJwksProvider(HttpClient httpClient, URI jwksUri) {
            this.httpClient = Objects.requireNonNull(httpClient, "httpClient must not be null");
            this.jwksUri = Objects.requireNonNull(jwksUri, "jwksUri must not be null");
        }

        @Override
        public JwksResponse fetchJwks() throws IOException, InterruptedException {
            HttpRequest request = HttpRequest.newBuilder(jwksUri)
                    .timeout(Duration.ofSeconds(5))
                    .header("User-Agent", USER_AGENT)
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            HttpResponse<InputStream> response =
                    httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
            String body;
            try (InputStream in = response.body()) {
                body = readBoundedUtf8(in, MAX_JWKS_BYTES);
            }
            if (response.statusCode() != 200) {
                throw new IOException("Google JWKS endpoint returned HTTP " + response.statusCode());
            }
            Optional<String> cc = response.headers().firstValue("Cache-Control");
            return new JwksResponse(body, cc);
        }

        static String readBoundedUtf8(InputStream in, int maxBytes) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(8192, maxBytes));
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                if (n == 0) {
                    continue;
                }
                if (out.size() + n > maxBytes) {
                    throw new IOException("JWKS HTTP response exceeded " + maxBytes + "-byte limit");
                }
                out.write(buf, 0, n);
            }
            return out.toString(StandardCharsets.UTF_8);
        }
    }
}
