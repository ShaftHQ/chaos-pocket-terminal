package io.shafthq.rogterm.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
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
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;

/**
 * Zero-trust encrypted & SPKI-pinned ECDSA-signed rendezvous beacon allowing the Android client
 * to automatically discover the ROG daemon's latest {@code wss://*.trycloudflare.com} tunnel URL
 * across ROG reboots and ISP reconnects without any manual intervention or static domain setup.
 *
 * <p>Every published beacon is an opaque {@code RTB1.<spki>.<iv>.<ct>.<sig>} token:
 * <ul>
 *   <li>Channel topic: 160-bit SHA-256 digest of {@code (installationSaltHex | serverSpki | clientSpki)}</li>
 *   <li>Confidentiality & Integrity: {@code AES-256-GCM} keyed via {@code HKDF-SHA256} with topic AAD</li>
 *   <li>Authenticity: {@code SHA256withECDSA} (or {@code SHA256withRSA}) verified against the ROG's
 *       constant-time pinned {@code SERVER_SPKI_SHA256_HEX} before decryption</li>
 * </ul>
 */
public final class EncryptedRendezvousBeacon {

    public static final String DEFAULT_RELAY_BASE_URL = "https://ntfy.sh";
    private static final String PREFIX = "RTB1";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int HTTP_TIMEOUT_MS = 8_000;
    private static final long MAX_BEACON_AGE_MS = 48L * 3600L * 1000L;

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
        byte[] expectedSpkiDigest = LockHashEngine.decodeHex(normalizeHex(pinnedServerSpkiSha256Hex));
        if (!MessageDigest.isEqual(actualSpkiDigest, expectedSpkiDigest)) {
            throw new GeneralSecurityException("Beacon SPKI SHA-256 pin mismatch");
        }

        // 2. Verify ROG static signature over the entire encrypted envelope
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
        if (nowMs > 0L && (ts < nowMs - MAX_BEACON_AGE_MS || ts > nowMs + 300_000L)) {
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
        String base = (relayBaseUrl == null || relayBaseUrl.trim().isEmpty())
                ? DEFAULT_RELAY_BASE_URL
                : relayBaseUrl.trim();
        if (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        URL url = new URL(base + "/" + topicId);
        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
        try {
            conn.setConnectTimeout(HTTP_TIMEOUT_MS);
            conn.setReadTimeout(HTTP_TIMEOUT_MS);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setUseCaches(false);
            conn.setRequestProperty("Content-Type", "text/plain; charset=utf-8");
            conn.setRequestProperty("Cache", "yes");
            byte[] body = sealedToken.getBytes(StandardCharsets.US_ASCII);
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
        String base = (relayBaseUrl == null || relayBaseUrl.trim().isEmpty())
                ? DEFAULT_RELAY_BASE_URL
                : relayBaseUrl.trim();
        if (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        String topicId = deriveTopicId(installationSaltHex, pinnedServerSpkiSha256Hex, clientSpkiSha256Hex);
        URL url = new URL(base + "/" + topicId + "/raw?poll=1&since=24h");
        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
        List<String> lines = new ArrayList<>();
        try {
            conn.setConnectTimeout(HTTP_TIMEOUT_MS);
            conn.setReadTimeout(HTTP_TIMEOUT_MS);
            conn.setRequestMethod("GET");
            conn.setUseCaches(false);
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                throw new IOException("Beacon poll HTTP " + code);
            }
            try (InputStream in = conn.getInputStream();
                 BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith(PREFIX + ".")) {
                        lines.add(trimmed);
                    }
                }
            }
        } finally {
            conn.disconnect();
        }

        long now = System.currentTimeMillis();
        VerifiedBeacon freshest = null;
        for (int i = lines.size() - 1; i >= 0; i--) {
            try {
                VerifiedBeacon candidate = openAndVerifyBeacon(
                        lines.get(i),
                        installationSaltHex,
                        pinnedServerSpkiSha256Hex,
                        clientSpkiSha256Hex,
                        now);
                if (freshest == null || candidate.timestampMs() >= freshest.timestampMs()) {
                    freshest = candidate;
                }
            } catch (GeneralSecurityException ignored) {
                // Ignore stale or unverified noise lines.
            }
        }
        return freshest;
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
