package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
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
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java 17 Google OIDC {@code id_token} JWT verifier with JWKS {@code Cache-Control: max-age}
 * caching, RS256 &amp; ES256 signature verification, strict OIDC claim validation, and constant-time
 * PBKDF2-HMAC-SHA256 identity lock matching.
 */
public final class GoogleOidcVerifier {

    public static final URI GOOGLE_JWKS_URI = URI.create("https://www.googleapis.com/oauth2/v3/certs");
    public static final String USER_AGENT =
            "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)";
    public static final long CLOCK_SKEW_SECONDS = 30L;
    private static final long DEFAULT_CACHE_MAX_AGE_SECONDS = 300L;
    private static final long MIN_CACHE_MAX_AGE_SECONDS = 30L;
    private static final long MAX_CACHE_MAX_AGE_SECONDS = 86_400L;
    private static final long UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS = 30L;
    private static final Pattern MAX_AGE_PATTERN =
            Pattern.compile("(?i)(?:^|[\\s,])max-age\\s*=\\s*(\\d+)");

    private final BuildLockConfig config;
    private final JwksProvider jwksProvider;
    private final Clock clock;

    private final Object cacheLock = new Object();
    private Map<String, JwkKeyEntry> cachedKeysByKid = Map.of();
    private long cacheExpiresAtEpochSec = 0L;
    private long lastFetchedAtEpochSec = 0L;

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

    private record JwkKeyEntry(String kid, String alg, PublicKey publicKey) {
    }

    /**
     * Verifies a Google OIDC {@code id_token} JWT and returns a sealed {@link VerificationResult}.
     */
    public VerificationResult verify(String idToken) {
        if (idToken == null || idToken.isBlank()) {
            return new VerificationResult.Rejected("Missing id_token");
        }
        String token = idToken.trim();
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
            header = parseJsonObject(new String(headerBytes, StandardCharsets.UTF_8));
            payload = parseJsonObject(new String(payloadBytes, StandardCharsets.UTF_8));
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

        Long exp = asEpochSeconds(payload.get("exp"));
        if (exp == null) {
            return new VerificationResult.Rejected("Missing numeric JWT exp claim");
        }
        long nowSec = clock.instant().getEpochSecond();
        if ((exp + CLOCK_SKEW_SECONDS) <= nowSec) {
            return new VerificationResult.Rejected("JWT id_token has expired");
        }

        Long nbf = asEpochSeconds(payload.get("nbf"));
        if (nbf != null && (nbf - CLOCK_SKEW_SECONDS) > nowSec) {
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
                config.allowedGoogleIdentityHash());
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

    private JwkKeyEntry resolveJwkByKid(String kid)
            throws IOException, InterruptedException, GeneralSecurityException {
        synchronized (cacheLock) {
            long nowSec = clock.instant().getEpochSecond();
            if (!cachedKeysByKid.isEmpty() && nowSec < cacheExpiresAtEpochSec) {
                JwkKeyEntry hit = cachedKeysByKid.get(kid);
                if (hit != null) {
                    return hit;
                }
                if ((nowSec - lastFetchedAtEpochSec) < UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS) {
                    return null;
                }
            }
            refreshJwksLocked(nowSec);
            return cachedKeysByKid.get(kid);
        }
    }

    private void refreshJwksLocked(long nowSec)
            throws IOException, InterruptedException, GeneralSecurityException {
        JwksResponse resp = jwksProvider.fetchJwks();
        Map<String, Object> root = parseJsonObject(resp.bodyJson());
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
        this.cachedKeysByKid = Collections.unmodifiableMap(parsedMap);
        this.lastFetchedAtEpochSec = nowSec;
        this.cacheExpiresAtEpochSec = nowSec + maxAgeSec;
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
            return expectedClientId.equals(s);
        }
        if (audClaim instanceof List<?> list) {
            return list.size() == 1 && expectedClientId.equals(list.get(0));
        }
        return false;
    }

    private static String asString(Object v) {
        return (v instanceof String s) ? s : null;
    }

    private static Long asEpochSeconds(Object v) {
        if (v instanceof Number n) {
            return n.longValue();
        }
        return null;
    }

    /**
     * Live HTTPS JWKS provider using {@link HttpClient} with mandatory Google-Agent User-Agent.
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
            HttpResponse<String> response =
                    httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() != 200) {
                throw new IOException("Google JWKS endpoint returned HTTP " + response.statusCode());
            }
            Optional<String> cc = response.headers().firstValue("Cache-Control");
            return new JwksResponse(response.body(), cc);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseJsonObject(String json) {
        Object parsed = new StrictJsonParser(json).parseRoot();
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("Expected JSON object");
        }
        return (Map<String, Object>) map;
    }

    /**
     * Self-contained RFC 8259 JSON parser for JWT headers, JWT claims, and Google JWKS documents.
     */
    private static final class StrictJsonParser {
        private final String s;
        private int pos;

        private StrictJsonParser(String s) {
            this.s = Objects.requireNonNull(s);
        }

        Object parseRoot() {
            skipWs();
            Object v = parseValue();
            skipWs();
            if (pos != s.length()) {
                throw new IllegalArgumentException("Unexpected trailing JSON tokens at index " + pos);
            }
            return v;
        }

        private Object parseValue() {
            skipWs();
            if (pos >= s.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = s.charAt(pos);
            return switch (c) {
                case '{' -> parseObject();
                case '[' -> parseArray();
                case '"' -> parseString();
                case 't', 'f' -> parseBoolean();
                case 'n' -> parseNull();
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseNumber();
                    }
                    throw new IllegalArgumentException("Illegal JSON token at index " + pos);
                }
            };
        }

        private Map<String, Object> parseObject() {
            pos++;
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != '"') {
                    throw new IllegalArgumentException("Expected string key at index " + pos);
                }
                String key = parseString();
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != ':') {
                    throw new IllegalArgumentException("Expected ':' at index " + pos);
                }
                pos++;
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                if (pos >= s.length()) {
                    throw new IllegalArgumentException("Unterminated JSON object");
                }
                char sep = s.charAt(pos++);
                if (sep == '}') {
                    return map;
                }
                if (sep != ',') {
                    throw new IllegalArgumentException("Expected ',' or '}' at index " + (pos - 1));
                }
            }
        }

        private List<Object> parseArray() {
            pos++;
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue());
                skipWs();
                if (pos >= s.length()) {
                    throw new IllegalArgumentException("Unterminated JSON array");
                }
                char sep = s.charAt(pos++);
                if (sep == ']') {
                    return list;
                }
                if (sep != ',') {
                    throw new IllegalArgumentException("Expected ',' or ']' at index " + (pos - 1));
                }
            }
        }

        private String parseString() {
            pos++;
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        throw new IllegalArgumentException("Unterminated escape sequence");
                    }
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > s.length()) {
                                throw new IllegalArgumentException("Truncated \\uXXXX escape");
                            }
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid JSON escape \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Boolean parseBoolean() {
            if (s.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            throw new IllegalArgumentException("Invalid boolean literal at index " + pos);
        }

        private Object parseNull() {
            if (s.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw new IllegalArgumentException("Invalid null literal at index " + pos);
        }

        private Number parseNumber() {
            int start = pos;
            if (s.charAt(pos) == '-') {
                pos++;
            }
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                pos++;
            }
            boolean floating = false;
            if (pos < s.length() && s.charAt(pos) == '.') {
                floating = true;
                pos++;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                floating = true;
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                    pos++;
                }
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            String token = s.substring(start, pos);
            return floating ? Double.parseDouble(token) : Long.parseLong(token);
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }
    }
}
