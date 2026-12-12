package io.shafthq.rogterm.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;

/**
 * Zero-trust encrypted and SPKI-pinned ECDSA-signed rendezvous beacon allowing the mobile client
 * to discover the workstation daemon's latest {@code wss://} tunnel URL across reboots and ISP
 * reconnects without plaintext metadata disclosure.
 */
public final class EncryptedRendezvousBeacon {

    public static final String DEFAULT_RELAY_BASE_URL = "https://ntfy.sh";
    public static final int MAX_BEACON_HTTP_BYTES = 256 * 1024;
    public static final int MAX_BEACON_HTTP_LINES = 256;

    private static final String PREFIX = "RTB1";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int HTTP_TIMEOUT_MS = 8_000;
    private static final long MAX_BEACON_AGE_MS = 48L * 3600L * 1000L;
    private static final long MAX_BEACON_FUTURE_SKEW_MS = 300_000L;

    private EncryptedRendezvousBeacon() {
    }

    public static final class VerifiedBeacon {
        private final String wssUrl;
        private final long timestampMs;

        public VerifiedBeacon(String wssUrl, long timestampMs) {
            this.wssUrl = wssUrl;
            this.timestampMs = timestampMs;
        }

        public String wssUrl() {
            return wssUrl;
        }

        public long timestampMs() {
            return timestampMs;
        }

        public DiscoveredEndpoint toDiscoveredEndpoint() {
            return new DiscoveredEndpoint(wssUrl, timestampMs);
        }
    }

    public record DiscoveredEndpoint(String wssUrl, long timestampMs) {
        public VerifiedBeacon toVerifiedBeacon() {
            return new VerifiedBeacon(wssUrl, timestampMs);
        }
    }

    public static String deriveTopicId(
            String installationSaltHex,
            String serverSpkiSha256Hex,
            String clientSpkiSha256Hex) {
        String canonical = "ROGTERM_RENDEZVOUS_TOPIC_V1|"
                + normalizeHex(installationSaltHex) + "|"
                + normalizeHex(serverSpkiSha256Hex) + "|"
                + normalizeHex(clientSpkiSha256Hex);
        return "rogterm-" + LockHashEngine.sha256Hex(canonical).substring(0, 40);
    }

    public static String sealBeacon(
            String wssUrl,
            long timestampMs,
            String installationSaltHex,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            String clientSpkiSha256Hex) throws GeneralSecurityException {
        if (wssUrl == null || !wssUrl.startsWith("wss://")) {
            throw new IllegalArgumentException("Beacon wssUrl must start with wss://");
        }
        if (timestampMs <= 0L) {
            throw new IllegalArgumentException("Beacon timestampMs must be > 0");
        }
        String serverSpkiHex = normalizeHex(serverIdentity.spkiSha256Hex());
        String topicId = deriveTopicId(installationSaltHex, serverSpkiHex, clientSpkiSha256Hex);
        byte[] aesKey = deriveBeaconAes256Key(installationSaltHex, serverSpkiHex, clientSpkiSha256Hex);

        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            new SecureRandom().nextBytes(iv);

            String plaintext = timestampMs + "|" + wssUrl.trim();
            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(topicId.getBytes(StandardCharsets.US_ASCII));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] spkiDer = serverIdentity.publicKey().getEncoded();
            String spkiB64 = b64UrlEncode(spkiDer);
            String ivB64 = b64UrlEncode(iv);
            String ctB64 = b64UrlEncode(ciphertext);

            String signedTranscript = PREFIX + "|" + topicId + "|" + spkiB64 + "|" + ivB64 + "|" + ctB64;
            String keyAlg = serverIdentity.privateKey().getAlgorithm();
            String sigAlg = "RSA".equalsIgnoreCase(keyAlg) ? "SHA256withRSA" : "SHA256withECDSA";
            Signature sig = Signature.getInstance(sigAlg);
            sig.initSign(serverIdentity.privateKey());
            sig.update(signedTranscript.getBytes(StandardCharsets.US_ASCII));
            String sigB64 = b64UrlEncode(sig.sign());

            return PREFIX + "." + spkiB64 + "." + ivB64 + "." + ctB64 + "." + sigB64;
        } finally {
            Arrays.fill(aesKey, (byte) 0);
        }
    }

    public static VerifiedBeacon openAndVerifyBeacon(
            String token,
            String installationSaltHex,
            String pinnedServerSpkiSha256Hex,
            String clientSpkiSha256Hex,
            long nowMs) throws GeneralSecurityException {
        if (nowMs <= 0L) {
            throw new IllegalArgumentException("nowMs must be > 0, got " + nowMs);
        }
        if (token == null || !token.startsWith(PREFIX + ".")) {
            throw new GeneralSecurityException("Invalid beacon prefix");
        }
        String[] parts = token.trim().split("\\.");
        if (parts.length != 5 || !PREFIX.equals(parts[0])) {
            throw new GeneralSecurityException("Malformed RTB1 beacon segments");
        }
        String spkiB64 = parts[1];
        String ivB64 = parts[2];
        String ctB64 = parts[3];
        String sigB64 = parts[4];

        byte[] spkiDer;
        byte[] iv;
        byte[] ciphertext;
        byte[] sigBytes;
        try {
            spkiDer = b64UrlDecode(spkiB64);
            iv = b64UrlDecode(ivB64);
            ciphertext = b64UrlDecode(ctB64);
            sigBytes = b64UrlDecode(sigB64);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid Base64URL in beacon", e);
        }
        if (iv.length != GCM_IV_BYTES) {
            throw new GeneralSecurityException("Invalid beacon GCM IV length");
        }

        // 1. Constant-time SPKI pin verification BEFORE touching ECDSA/AES!
        byte[] actualSpkiDigest = MessageDigest.getInstance("SHA-256").digest(spkiDer);
        final byte[] expectedSpkiDigest;
        try {
            expectedSpkiDigest = LockHashEngine.decodeHex(normalizeHex(pinnedServerSpkiSha256Hex));
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid pinned server SPKI hex", e);
        }
        if (expectedSpkiDigest.length != 32 || !MessageDigest.isEqual(actualSpkiDigest, expectedSpkiDigest)) {
            throw new GeneralSecurityException("Beacon SPKI SHA-256 pin mismatch");
        }

        // 2. Verify workstation static signature over the entire encrypted envelope
        String serverSpkiHex = normalizeHex(pinnedServerSpkiSha256Hex);
        String topicId = deriveTopicId(installationSaltHex, serverSpkiHex, clientSpkiSha256Hex);
        String signedTranscript = PREFIX + "|" + topicId + "|" + spkiB64 + "|" + ivB64 + "|" + ctB64;

        PublicKey serverPubKey;
        String sigAlg;
        try {
            serverPubKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spkiDer));
            sigAlg = "SHA256withECDSA";
        } catch (GeneralSecurityException ecEx) {
            serverPubKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(spkiDer));
            sigAlg = "SHA256withRSA";
        }
        Signature verifier = Signature.getInstance(sigAlg);
        verifier.initVerify(serverPubKey);
        verifier.update(signedTranscript.getBytes(StandardCharsets.US_ASCII));
        if (!verifier.verify(sigBytes)) {
            throw new GeneralSecurityException("Beacon ECDSA/RSA signature verification failed");
        }

        // 3. Decrypt AES-256-GCM payload
        byte[] aesKey = deriveBeaconAes256Key(installationSaltHex, serverSpkiHex, clientSpkiSha256Hex);
        final String plaintext;
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(topicId.getBytes(StandardCharsets.US_ASCII));
            byte[] plainBytes = cipher.doFinal(ciphertext);
            plaintext = new String(plainBytes, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(aesKey, (byte) 0);
        }

        int sep = plaintext.indexOf('|');
        if (sep <= 0) {
            throw new GeneralSecurityException("Malformed decrypted beacon payload");
        }
        long ts;
        try {
            ts = Long.parseLong(plaintext.substring(0, sep));
        } catch (NumberFormatException e) {
            throw new GeneralSecurityException("Invalid beacon timestamp", e);
        }
        if (ts <= 0L || !ClockSkewValidator.isWithinWindow(nowMs, ts, MAX_BEACON_AGE_MS, MAX_BEACON_FUTURE_SKEW_MS)) {
            throw new GeneralSecurityException("Expired or future-skewed beacon timestamp");
        }
        String wssUrl = plaintext.substring(sep + 1).trim();
        if (!wssUrl.startsWith("wss://")) {
            throw new GeneralSecurityException("Decrypted beacon URL is not wss://");
        }
        return new VerifiedBeacon(wssUrl, ts);
    }

    public static void publishBeaconHttps(
            String relayBaseUrl,
            String topicId,
            String sealedToken) throws IOException {
        publishBeaconHttps(relayBaseUrl, topicId, sealedToken, HTTP_TIMEOUT_MS);
    }

    public static void publishBeaconHttps(
            String relayBaseUrl,
            String topic,
            String beaconEnvelopeJson,
            int timeoutMs) throws IOException {
        if (topic == null || topic.trim().isEmpty()) {
            throw new IllegalArgumentException("Beacon topic must not be null or empty");
        }
        if (beaconEnvelopeJson == null || beaconEnvelopeJson.isEmpty()) {
            throw new IllegalArgumentException("Beacon payload must not be null or empty");
        }
        String base = normalizeHttpsRelayBaseUrl(relayBaseUrl);
        int effTimeout = timeoutMs > 0 ? timeoutMs : HTTP_TIMEOUT_MS;
        URL url = URI.create(base + "/" + topic.trim()).toURL();
        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
        try {
            conn.setConnectTimeout(effTimeout);
            conn.setReadTimeout(effTimeout);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setUseCaches(false);
            conn.setRequestProperty("Content-Type", "text/plain; charset=utf-8");
            conn.setRequestProperty("Cache", "yes");
            byte[] body = beaconEnvelopeJson.getBytes(StandardCharsets.US_ASCII);
            conn.setFixedLengthStreamingMode(body.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body);
                os.flush();
            }
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                throw new IOException("Beacon publish HTTP " + code);
            }
        } finally {
            conn.disconnect();
        }
    }

    public static VerifiedBeacon fetchLatestVerifiedBeaconHttps(
            String relayBaseUrl,
            String installationSaltHex,
            String pinnedServerSpkiSha256Hex,
            String clientSpkiSha256Hex) throws IOException {
        return fetchLatestVerifiedBeaconInternal(
                relayBaseUrl,
                installationSaltHex,
                pinnedServerSpkiSha256Hex,
                clientSpkiSha256Hex,
                System.currentTimeMillis(),
                HTTP_TIMEOUT_MS);
    }

    public static DiscoveredEndpoint fetchLatestVerifiedBeaconHttps(
            String relayBaseUrl,
            String installationSaltHex,
            String rogHardwareLockHashHex,
            String expectedServerSpkiSha256Hex,
            long nowMs,
            int timeoutMs) throws IOException, GeneralSecurityException {
        if (nowMs <= 0L) {
            throw new IllegalArgumentException("nowMs must be > 0, got " + nowMs);
        }
        if (expectedServerSpkiSha256Hex == null || expectedServerSpkiSha256Hex.trim().isEmpty()) {
            throw new GeneralSecurityException("expectedServerSpkiSha256Hex must not be null or blank");
        }
        VerifiedBeacon verified = fetchLatestVerifiedBeaconInternal(
                relayBaseUrl,
                installationSaltHex,
                expectedServerSpkiSha256Hex,
                rogHardwareLockHashHex,
                nowMs,
                timeoutMs);
        return verified == null ? null : verified.toDiscoveredEndpoint();
    }

    private static VerifiedBeacon fetchLatestVerifiedBeaconInternal(
            String relayBaseUrl,
            String installationSaltHex,
            String pinnedServerSpkiSha256Hex,
            String peerBindingHex,
            long nowMs,
            int timeoutMs) throws IOException {
        if (nowMs <= 0L) {
            throw new IllegalArgumentException("nowMs must be > 0, got " + nowMs);
        }
        String base = normalizeHttpsRelayBaseUrl(relayBaseUrl);
        int effTimeout = timeoutMs > 0 ? timeoutMs : HTTP_TIMEOUT_MS;
        String topicId = deriveTopicId(installationSaltHex, pinnedServerSpkiSha256Hex, peerBindingHex);
        URL url = URI.create(base + "/" + topicId + "/raw?poll=1&since=24h").toURL();
        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
        final List<String> lines;
        try {
            conn.setConnectTimeout(effTimeout);
            conn.setReadTimeout(effTimeout);
            conn.setRequestMethod("GET");
            conn.setUseCaches(false);
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                throw new IOException("Beacon poll HTTP " + code);
            }
            try (InputStream in = conn.getInputStream()) {
                lines = readBoundedBeaconLines(in, MAX_BEACON_HTTP_BYTES, MAX_BEACON_HTTP_LINES);
            }
        } finally {
            conn.disconnect();
        }

        VerifiedBeacon freshest = null;
        for (int i = lines.size() - 1; i >= 0; i--) {
            try {
                VerifiedBeacon candidate = openAndVerifyBeacon(
                        lines.get(i),
                        installationSaltHex,
                        pinnedServerSpkiSha256Hex,
                        peerBindingHex,
                        nowMs);
                if (freshest == null || candidate.timestampMs() >= freshest.timestampMs()) {
                    freshest = candidate;
                }
            } catch (GeneralSecurityException ignored) {
                // Ignore stale or unverified noise lines.
            }
        }
        return freshest;
    }

    static String normalizeHttpsRelayBaseUrl(String relayBaseUrl) {
        String base = (relayBaseUrl == null || relayBaseUrl.trim().isEmpty())
                ? DEFAULT_RELAY_BASE_URL
                : relayBaseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (!base.toLowerCase(Locale.ROOT).startsWith("https://")) {
            throw new IllegalArgumentException("Beacon relayBaseUrl must use https:// scheme");
        }
        return base;
    }

    static List<String> readBoundedBeaconLines(InputStream in, int maxBytes, int maxLines) throws IOException {
        Objects.requireNonNull(in, "InputStream must not be null");
        ByteArrayOutputStream rawBuf = new ByteArrayOutputStream(Math.min(maxBytes, 4096));
        byte[] chunk = new byte[4096];
        int totalBytes = 0;
        int n;
        while ((n = in.read(chunk)) != -1) {
            totalBytes += n;
            if (totalBytes > maxBytes) {
                throw new IOException("Beacon HTTP response exceeds " + maxBytes + "-byte cap");
            }
            rawBuf.write(chunk, 0, n);
        }
        String text = rawBuf.toString(StandardCharsets.UTF_8);
        if (text.isEmpty()) {
            return List.of();
        }
        List<String> beaconLines = new ArrayList<>();
        int totalNonEmptyLines = 0;
        int start = 0;
        int len = text.length();
        while (start <= len) {
            int nl = text.indexOf('\n', start);
            int end = (nl >= 0) ? nl : len;
            String trimmed = text.substring(start, end).trim();
            if (!trimmed.isEmpty()) {
                totalNonEmptyLines++;
                if (totalNonEmptyLines > maxLines) {
                    throw new IOException("Beacon HTTP response exceeds " + maxLines + "-line cap");
                }
                if (trimmed.startsWith(PREFIX + ".")) {
                    beaconLines.add(trimmed);
                }
            }
            if (nl < 0) {
                break;
            }
            start = nl + 1;
        }
        return beaconLines;
    }

    private static byte[] deriveBeaconAes256Key(
            String saltHex, String serverSpkiHex, String clientSpkiHex) throws GeneralSecurityException {
        byte[] saltBytes = LockHashEngine.decodeHex(normalizeHex(saltHex));
        byte[] ikm = (normalizeHex(serverSpkiHex) + "|" + normalizeHex(clientSpkiHex))
                .getBytes(StandardCharsets.US_ASCII);
        Mac extractMac = Mac.getInstance(HMAC_SHA256);
        extractMac.init(new SecretKeySpec(saltBytes, HMAC_SHA256));
        byte[] prk = extractMac.doFinal(ikm);

        Mac expandMac = Mac.getInstance(HMAC_SHA256);
        expandMac.init(new SecretKeySpec(prk, HMAC_SHA256));
        expandMac.update("ROGTERM_BEACON_AES256GCM_V1".getBytes(StandardCharsets.US_ASCII));
        expandMac.update((byte) 0x01);
        byte[] okm = expandMac.doFinal();
        Arrays.fill(prk, (byte) 0);
        return Arrays.copyOf(okm, 32);
    }

    private static String normalizeHex(String hex) {
        return hex == null ? "" : hex.trim().toLowerCase(Locale.ROOT);
    }

    private static String b64UrlEncode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private static byte[] b64UrlDecode(String text) {
        return Base64.getUrlDecoder().decode(text);
    }
}
