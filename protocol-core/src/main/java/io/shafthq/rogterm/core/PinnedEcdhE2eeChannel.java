package io.shafthq.rogterm.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * End-to-End Authenticated Encryption (E2EE) channel over WebSocket frames using:
 * <ul>
 *   <li>Ephemeral ECDH P-256 ({@code secp256r1}) key exchange for Perfect Forward Secrecy (PFS)</li>
 *   <li>Mutual static ECDSA P-256 identity signatures pinned strictly to leaf SPKI SHA-256 digests</li>
 *   <li>Overflow-safe timestamp skew validation, bounded client-nonce anti-replay cache, and sequence wrap guards</li>
 *   <li>HKDF-SHA256 session key derivation cryptographically bound to installation salt and device lock hashes</li>
 *   <li>Directional {@code AES/GCM/NoPadding} (256-bit key, 96-bit monotonic sequence IV, 128-bit tag)</li>
 * </ul>
 * (RETRO-CARBON-04)
 */
public final class PinnedEcdhE2eeChannel {

    public static final String TYPE_E2EE_INIT = "E2EE_INIT";
    public static final String TYPE_E2EE_REPLY = "E2EE_REPLY";
    public static final String TYPE_E2EE_FRAME = "E2EE_FRAME";
    public static final long MAX_HANDSHAKE_SKEW_MS = 60_000L;
    public static final int MIN_HANDSHAKE_NONCE_HEX_CHARS = 32;

    private static final String EC_ALGORITHM = "EC";
    private static final String EC_CURVE = "secp256r1";
    private static final String ECDH_ALGORITHM = "ECDH";
    private static final String ECDSA_SIG = "SHA256withECDSA";
    private static final String RSA_SIG = "SHA256withRSA";
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;

    private static final ClockSkewValidator.NonceReplayCache DEFAULT_INIT_REPLAY_CACHE =
            new ClockSkewValidator.NonceReplayCache(4096, 120_000L);

    private static final ThreadLocal<Cipher> AES_GCM_CIPHER = ThreadLocal.withInitial(() -> {
        try {
            return Cipher.getInstance(AES_GCM);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("AES/GCM/NoPadding Cipher unavailable", ex);
        }
    });

    private final byte[] sendKey;
    private final byte[] recvKey;
    private final SecretKeySpec sendKeySpec;
    private final SecretKeySpec recvKeySpec;
    private final byte[] sendIvPrefix; // 4-byte directional salt prefix + 8-byte monotonic counter = 12-byte GCM IV
    private final byte[] recvIvPrefix;
    private long nextSendSeq = 1L;
    private long lastRecvSeq = 0L;

    private PinnedEcdhE2eeChannel(
            byte[] sendKey,
            byte[] recvKey,
            byte[] sendIvPrefix,
            byte[] recvIvPrefix
    ) {
        this.sendKey = sendKey.clone();
        this.recvKey = recvKey.clone();
        this.sendKeySpec = new SecretKeySpec(this.sendKey, "AES");
        this.recvKeySpec = new SecretKeySpec(this.recvKey, "AES");
        this.sendIvPrefix = sendIvPrefix.clone();
        this.recvIvPrefix = recvIvPrefix.clone();
    }

    public static final class IdentityMaterial {
        private final PrivateKey privateKey;
        private final PublicKey publicKey;
        private final String spkiSha256Hex;

        public IdentityMaterial(PrivateKey privateKey, PublicKey publicKey) {
            if (privateKey == null || publicKey == null) {
                throw new IllegalArgumentException("Identity privateKey and publicKey must not be null");
            }
            this.privateKey = privateKey;
            this.publicKey = publicKey;
            byte[] encoded = publicKey.getEncoded();
            this.spkiSha256Hex = LockHashEngine.sha256Hex(encoded);
        }

        public static IdentityMaterial fromKeyStore(KeyStore ks, char[] keyPassword)
                throws GeneralSecurityException {
            if (ks == null) {
                throw new GeneralSecurityException("KeyStore must not be null");
            }
            java.util.Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (ks.isKeyEntry(alias)) {
                    PrivateKey priv = (PrivateKey) ks.getKey(alias, keyPassword);
                    java.security.cert.Certificate cert = ks.getCertificate(alias);
                    if (priv != null && cert instanceof X509Certificate x509) {
                        return new IdentityMaterial(priv, x509.getPublicKey());
                    }
                }
            }
            throw new GeneralSecurityException("No private key entry found in identity KeyStore");
        }

        public PrivateKey privateKey() { return privateKey; }
        public PublicKey publicKey() { return publicKey; }
        public String spkiSha256Hex() { return spkiSha256Hex; }
    }

    public static final class ClientHandshakeState {
        private final IdentityMaterial clientIdentity;
        private final String expectedServerSpkiSha256Hex;
        private final String hkdfContextBinding;
        private final KeyPair ephemeralKeyPair;
        private final String clientNonceHex;
        private final String initFrameJson;

        private ClientHandshakeState(
                IdentityMaterial clientIdentity,
                String expectedServerSpkiSha256Hex,
                String hkdfContextBinding,
                KeyPair ephemeralKeyPair,
                String clientNonceHex,
                String initFrameJson
        ) {
            this.clientIdentity = clientIdentity;
            this.expectedServerSpkiSha256Hex = expectedServerSpkiSha256Hex;
            this.hkdfContextBinding = hkdfContextBinding;
            this.ephemeralKeyPair = ephemeralKeyPair;
            this.clientNonceHex = clientNonceHex;
            this.initFrameJson = initFrameJson;
        }

        public String initFrameJson() {
            return initFrameJson;
        }

        public PinnedEcdhE2eeChannel completeWithServerReply(String replyJson)
                throws GeneralSecurityException {
            return completeWithServerReply(replyJson, System.currentTimeMillis());
        }

        public PinnedEcdhE2eeChannel completeWithServerReply(String replyJson, long nowMs)
                throws GeneralSecurityException {
            final WireFrame frame;
            try {
                frame = WireCodec.decode(replyJson);
            } catch (RuntimeException ex) {
                throw new GeneralSecurityException("Malformed E2EE_REPLY JSON frame", ex);
            }
            if (!TYPE_E2EE_REPLY.equals(frame.type())) {
                throw new GeneralSecurityException("Expected E2EE_REPLY frame, got: " + frame.type());
            }
            Map<String, String> f = frame.fields();
            String tsField = f.get("timestampMs");
            if (tsField != null && !tsField.isEmpty()) {
                final long replyTs;
                try {
                    replyTs = Long.parseLong(tsField.trim());
                } catch (NumberFormatException ex) {
                    throw new GeneralSecurityException("Malformed E2EE_REPLY timestampMs field", ex);
                }
                if (!ClockSkewValidator.isWithinSymmetricWindow(nowMs, replyTs, MAX_HANDSHAKE_SKEW_MS)) {
                    throw new GeneralSecurityException("E2EE_REPLY timestamp outside 60s replay window");
                }
                if (!ClockSkewValidator.isWithinSymmetricWindow(nowMs, frame.timestampMs(), MAX_HANDSHAKE_SKEW_MS)) {
                    throw new GeneralSecurityException("E2EE_REPLY envelope timestamp outside 60s replay window");
                }
            } else if (frame.timestampMs() != 0L
                    && !ClockSkewValidator.isWithinSymmetricWindow(nowMs, frame.timestampMs(), MAX_HANDSHAKE_SKEW_MS)) {
                throw new GeneralSecurityException("E2EE_REPLY timestamp outside 60s replay window");
            }

            String serverStaticSpkiB64 = req(f, "serverStaticSpkiB64");
            String serverEphSpkiB64 = req(f, "serverEphSpkiB64");
            String serverNonceHex = req(f, "serverNonceHex");
            String signatureB64 = req(f, "signatureB64");
            if (!isValidNonceHex(serverNonceHex)) {
                throw new GeneralSecurityException("E2EE_REPLY serverNonceHex must be >= 32 hex characters");
            }

            final byte[] serverStaticSpki;
            final byte[] sigBytes;
            final byte[] serverEphSpki;
            try {
                serverStaticSpki = Base64.getDecoder().decode(serverStaticSpkiB64);
                sigBytes = Base64.getDecoder().decode(signatureB64);
                serverEphSpki = Base64.getDecoder().decode(serverEphSpkiB64);
            } catch (IllegalArgumentException ex) {
                throw new GeneralSecurityException("Malformed Base64 in E2EE_REPLY", ex);
            }
            String actualServerSpkiHex = LockHashEngine.sha256Hex(serverStaticSpki);
            if (!LockHashEngine.constantTimeEqualsHex(actualServerSpkiHex, expectedServerSpkiSha256Hex)) {
                throw new GeneralSecurityException("E2EE server static SPKI SHA-256 pin mismatch");
            }

            PublicKey serverStaticPub = decodePublicKey(serverStaticSpki);
            String clientEphB64 = Base64.getEncoder().encodeToString(
                    ephemeralKeyPair.getPublic().getEncoded());
            String baseTranscript = "E2EE_REPLY|" + serverStaticSpkiB64 + "|" + serverEphSpkiB64
                    + "|" + clientEphB64 + "|" + clientNonceHex + "|" + serverNonceHex
                    + "|" + clientIdentity.spkiSha256Hex();
            boolean sigVerified = verifySignature(serverStaticPub, baseTranscript, sigBytes);
            if (!sigVerified && tsField != null && !tsField.isEmpty()) {
                sigVerified = verifySignature(serverStaticPub, baseTranscript + "|" + tsField.trim(), sigBytes);
            }
            if (!sigVerified) {
                throw new GeneralSecurityException("E2EE_REPLY server signature verification failed");
            }

            PublicKey serverEphPub = decodeEcPublicKey(serverEphSpki);
            byte[] sharedSecret = computeEcdhSecret(ephemeralKeyPair.getPrivate(), serverEphPub);
            try {
                return deriveDirectionalKeys(
                        sharedSecret,
                        clientNonceHex,
                        serverNonceHex,
                        clientIdentity.spkiSha256Hex(),
                        actualServerSpkiHex,
                        hkdfContextBinding,
                        true);
            } finally {
                Arrays.fill(sharedSecret, (byte) 0);
            }
        }
    }

    public static final class ServerHandshakeResult {
        private final String replyFrameJson;
        private final PinnedEcdhE2eeChannel channel;

        private ServerHandshakeResult(String replyFrameJson, PinnedEcdhE2eeChannel channel) {
            this.replyFrameJson = replyFrameJson;
            this.channel = channel;
        }

        public String replyFrameJson() { return replyFrameJson; }
        public PinnedEcdhE2eeChannel channel() { return channel; }
    }

    public static ClientHandshakeState initiateClientHandshake(
            IdentityMaterial clientIdentity,
            String expectedServerSpkiSha256Hex,
            String hkdfContextBinding
    ) throws GeneralSecurityException {
        return initiateClientHandshake(
                clientIdentity,
                expectedServerSpkiSha256Hex,
                hkdfContextBinding,
                System.currentTimeMillis());
    }

    public static ClientHandshakeState initiateClientHandshake(
            IdentityMaterial clientIdentity,
            String expectedServerSpkiSha256Hex,
            String hkdfContextBinding,
            long nowMs
    ) throws GeneralSecurityException {
        if (clientIdentity == null || expectedServerSpkiSha256Hex == null || hkdfContextBinding == null) {
            throw new IllegalArgumentException("Handshake arguments must not be null");
        }
        KeyPair ephKp = generateEphemeralP256();
        byte[] nonceBytes = new byte[16];
        new SecureRandom().nextBytes(nonceBytes);
        String clientNonceHex = LockHashEngine.encodeHex(nonceBytes);

        String clientStaticSpkiB64 = Base64.getEncoder().encodeToString(
                clientIdentity.publicKey().getEncoded());
        String clientEphSpkiB64 = Base64.getEncoder().encodeToString(
                ephKp.getPublic().getEncoded());
        String normalizedExpectedServerSpki = expectedServerSpkiSha256Hex.trim().toLowerCase(Locale.ROOT);

        String transcript = "E2EE_INIT|" + clientStaticSpkiB64 + "|" + clientEphSpkiB64
                + "|" + clientNonceHex + "|" + nowMs + "|" + normalizedExpectedServerSpki;
        byte[] sig = signTranscript(clientIdentity.privateKey(), transcript);

        Map<String, String> fields = new LinkedHashMap<>(4);
        fields.put("clientStaticSpkiB64", clientStaticSpkiB64);
        fields.put("clientEphSpkiB64", clientEphSpkiB64);
        fields.put("clientNonceHex", clientNonceHex);
        fields.put("signatureB64", Base64.getEncoder().encodeToString(sig));

        String json = WireCodec.encode(WireFrame.ofFields(TYPE_E2EE_INIT, 0L, nowMs, fields));
        return new ClientHandshakeState(
                clientIdentity,
                normalizedExpectedServerSpki,
                hkdfContextBinding,
                ephKp,
                clientNonceHex,
                json);
    }

    public static ServerHandshakeResult acceptClientHandshake(
            String initFrameJson,
            IdentityMaterial serverIdentity,
            String expectedClientSpkiSha256Hex,
            String hkdfContextBinding
    ) throws GeneralSecurityException {
        return acceptClientHandshake(
                initFrameJson,
                serverIdentity,
                expectedClientSpkiSha256Hex,
                hkdfContextBinding,
                System.currentTimeMillis(),
                DEFAULT_INIT_REPLAY_CACHE);
    }

    public static ServerHandshakeResult acceptClientHandshake(
            String initFrameJson,
            IdentityMaterial serverIdentity,
            String expectedClientSpkiSha256Hex,
            String hkdfContextBinding,
            long nowMs
    ) throws GeneralSecurityException {
        return acceptClientHandshake(
                initFrameJson,
                serverIdentity,
                expectedClientSpkiSha256Hex,
                hkdfContextBinding,
                nowMs,
                DEFAULT_INIT_REPLAY_CACHE);
    }

    public static ServerHandshakeResult acceptClientHandshake(
            String initFrameJson,
            IdentityMaterial serverIdentity,
            String expectedClientSpkiSha256Hex,
            String hkdfContextBinding,
            long nowMs,
            ClockSkewValidator.NonceReplayCache replayCache
    ) throws GeneralSecurityException {
        if (initFrameJson == null
                || serverIdentity == null
                || expectedClientSpkiSha256Hex == null
                || hkdfContextBinding == null) {
            throw new IllegalArgumentException("acceptClientHandshake arguments must not be null");
        }
        ClockSkewValidator.NonceReplayCache effectiveReplayCache =
                (replayCache != null) ? replayCache : DEFAULT_INIT_REPLAY_CACHE;

        final WireFrame init;
        try {
            init = WireCodec.decode(initFrameJson);
        } catch (RuntimeException ex) {
            throw new GeneralSecurityException("Malformed E2EE_INIT JSON frame", ex);
        }
        if (!TYPE_E2EE_INIT.equals(init.type())) {
            throw new GeneralSecurityException("Expected E2EE_INIT frame, got: " + init.type());
        }
        if (!ClockSkewValidator.isWithinSymmetricWindow(nowMs, init.timestampMs(), MAX_HANDSHAKE_SKEW_MS)) {
            throw new GeneralSecurityException("E2EE_INIT timestamp outside 60s replay window");
        }
        Map<String, String> f = init.fields();
        String clientStaticSpkiB64 = req(f, "clientStaticSpkiB64");
        String clientEphSpkiB64 = req(f, "clientEphSpkiB64");
        String clientNonceHex = req(f, "clientNonceHex").trim().toLowerCase(Locale.ROOT);
        String signatureB64 = req(f, "signatureB64");
        if (!isValidNonceHex(clientNonceHex)) {
            throw new GeneralSecurityException("E2EE_INIT clientNonceHex must be >= 32 hex characters");
        }

        final byte[] clientStaticSpki;
        final byte[] clientSigBytes;
        final byte[] clientEphSpki;
        try {
            clientStaticSpki = Base64.getDecoder().decode(clientStaticSpkiB64);
            clientSigBytes = Base64.getDecoder().decode(signatureB64);
            clientEphSpki = Base64.getDecoder().decode(clientEphSpkiB64);
        } catch (IllegalArgumentException ex) {
            throw new GeneralSecurityException("Malformed Base64 in E2EE_INIT", ex);
        }
        String actualClientSpkiHex = LockHashEngine.sha256Hex(clientStaticSpki);
        if (!LockHashEngine.constantTimeEqualsHex(actualClientSpkiHex, expectedClientSpkiSha256Hex)) {
            throw new GeneralSecurityException("E2EE client static SPKI SHA-256 pin mismatch");
        }

        PublicKey clientStaticPub = decodePublicKey(clientStaticSpki);
        String expectedTranscript = "E2EE_INIT|" + clientStaticSpkiB64 + "|" + clientEphSpkiB64
                + "|" + clientNonceHex + "|" + init.timestampMs() + "|" + serverIdentity.spkiSha256Hex();
        if (!verifySignature(clientStaticPub, expectedTranscript, clientSigBytes)) {
            throw new GeneralSecurityException("E2EE_INIT client signature verification failed");
        }

        ClockSkewValidator.NonceReplayCache.Verdict nonceVerdict =
                effectiveReplayCache.recordIfFresh(clientNonceHex, nowMs, MIN_HANDSHAKE_NONCE_HEX_CHARS);
        if (nonceVerdict != ClockSkewValidator.NonceReplayCache.Verdict.ACCEPTED) {
            throw new GeneralSecurityException("E2EE_INIT client nonce rejected: " + nonceVerdict);
        }

        PublicKey clientEphPub = decodeEcPublicKey(clientEphSpki);
        KeyPair serverEphKp = generateEphemeralP256();
        byte[] srvNonceBytes = new byte[16];
        new SecureRandom().nextBytes(srvNonceBytes);
        String serverNonceHex = LockHashEngine.encodeHex(srvNonceBytes);

        String serverStaticSpkiB64 = Base64.getEncoder().encodeToString(
                serverIdentity.publicKey().getEncoded());
        String serverEphSpkiB64 = Base64.getEncoder().encodeToString(
                serverEphKp.getPublic().getEncoded());

        String replyTranscript = "E2EE_REPLY|" + serverStaticSpkiB64 + "|" + serverEphSpkiB64
                + "|" + clientEphSpkiB64 + "|" + clientNonceHex + "|" + serverNonceHex
                + "|" + actualClientSpkiHex;
        byte[] replySig = signTranscript(serverIdentity.privateKey(), replyTranscript);

        Map<String, String> replyFields = new LinkedHashMap<>(5);
        replyFields.put("serverStaticSpkiB64", serverStaticSpkiB64);
        replyFields.put("serverEphSpkiB64", serverEphSpkiB64);
        replyFields.put("serverNonceHex", serverNonceHex);
        replyFields.put("timestampMs", String.valueOf(nowMs));
        replyFields.put("signatureB64", Base64.getEncoder().encodeToString(replySig));
        String replyJson = WireCodec.encode(WireFrame.ofFields(TYPE_E2EE_REPLY, 0L, nowMs, replyFields));

        byte[] sharedSecret = computeEcdhSecret(serverEphKp.getPrivate(), clientEphPub);
        try {
            PinnedEcdhE2eeChannel channel = deriveDirectionalKeys(
                    sharedSecret,
                    clientNonceHex,
                    serverNonceHex,
                    actualClientSpkiHex,
                    serverIdentity.spkiSha256Hex(),
                    hkdfContextBinding,
                    false);
            return new ServerHandshakeResult(replyJson, channel);
        } finally {
            Arrays.fill(sharedSecret, (byte) 0);
        }
    }

    public synchronized String sealUtf8Frame(String plaintextJson) throws GeneralSecurityException {
        if (plaintextJson == null) {
            throw new IllegalArgumentException("plaintextJson must not be null");
        }
        if (nextSendSeq <= 0L || nextSendSeq == Long.MAX_VALUE) {
            throw new GeneralSecurityException("E2EE sequence exhausted");
        }
        long seq = nextSendSeq++;
        byte[] iv = buildIv(sendIvPrefix, seq);
        byte[] aad = ("ROGTERM_E2EE_V1|" + seq).getBytes(StandardCharsets.US_ASCII);

        Cipher cipher = AES_GCM_CIPHER.get();
        cipher.init(Cipher.ENCRYPT_MODE, sendKeySpec, new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(aad);
        byte[] ciphertext = cipher.doFinal(plaintextJson.getBytes(StandardCharsets.UTF_8));

        WireFrame frame = WireFrame.ofSingleTrustedField(
                TYPE_E2EE_FRAME,
                seq,
                System.currentTimeMillis(),
                "ctB64",
                Base64.getEncoder().encodeToString(ciphertext));
        return WireCodec.encode(frame);
    }

    public synchronized String openUtf8Frame(String sealedFrameJson) throws GeneralSecurityException {
        final WireFrame frame;
        try {
            frame = WireCodec.decode(sealedFrameJson);
        } catch (RuntimeException ex) {
            throw new GeneralSecurityException("Malformed E2EE_FRAME JSON", ex);
        }
        if (!TYPE_E2EE_FRAME.equals(frame.type())) {
            throw new GeneralSecurityException("Expected E2EE_FRAME, received unencrypted frame: " + frame.type());
        }
        long seq = frame.seq();
        if (seq <= 0L || seq <= lastRecvSeq) {
            throw new GeneralSecurityException("E2EE replay or out-of-order sequence rejected: " + seq);
        }
        String ctB64 = req(frame.fields(), "ctB64");
        final byte[] ciphertext;
        try {
            ciphertext = Base64.getDecoder().decode(ctB64);
        } catch (IllegalArgumentException ex) {
            throw new GeneralSecurityException("Malformed E2EE_FRAME Base64 ciphertext", ex);
        }

        byte[] iv = buildIv(recvIvPrefix, seq);
        byte[] aad = ("ROGTERM_E2EE_V1|" + seq).getBytes(StandardCharsets.US_ASCII);

        Cipher cipher = AES_GCM_CIPHER.get();
        cipher.init(Cipher.DECRYPT_MODE, recvKeySpec, new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(aad);
        byte[] plaintext = cipher.doFinal(ciphertext);
        lastRecvSeq = seq;
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    synchronized void setNextSendSeqForTesting(long seq) {
        this.nextSendSeq = seq;
    }

    private static byte[] buildIv(byte[] prefix4, long seq) {
        return new byte[]{
                prefix4[0],
                prefix4[1],
                prefix4[2],
                prefix4[3],
                (byte) (seq >>> 56),
                (byte) (seq >>> 48),
                (byte) (seq >>> 40),
                (byte) (seq >>> 32),
                (byte) (seq >>> 24),
                (byte) (seq >>> 16),
                (byte) (seq >>> 8),
                (byte) seq
        };
    }

    private static boolean isValidNonceHex(String nonceHex) {
        if (nonceHex == null) {
            return false;
        }
        String trimmed = nonceHex.trim();
        if (trimmed.length() < MIN_HANDSHAKE_NONCE_HEX_CHARS || trimmed.length() > 512) {
            return false;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static PinnedEcdhE2eeChannel deriveDirectionalKeys(
            byte[] ecdhSecret,
            String clientNonceHex,
            String serverNonceHex,
            String clientSpkiHex,
            String serverSpkiHex,
            String hkdfContextBinding,
            boolean isClient
    ) throws GeneralSecurityException {
        String normalizedClientNonce = clientNonceHex.trim().toLowerCase(Locale.ROOT);
        String normalizedServerNonce = serverNonceHex.trim().toLowerCase(Locale.ROOT);
        String normalizedClientSpki = clientSpkiHex.trim().toLowerCase(Locale.ROOT);
        String normalizedServerSpki = serverSpkiHex.trim().toLowerCase(Locale.ROOT);
        String saltTranscript = "ROGTERM_HKDF_SALT_V1|" + normalizedClientNonce + "|" + normalizedServerNonce
                + "|" + normalizedClientSpki + "|" + normalizedServerSpki + "|" + hkdfContextBinding;
        byte[] saltHash = MessageDigest.getInstance("SHA-256")
                .digest(saltTranscript.getBytes(StandardCharsets.UTF_8));

        Mac extractMac = Mac.getInstance(HMAC_SHA256);
        extractMac.init(new SecretKeySpec(saltHash, HMAC_SHA256));
        byte[] prk = extractMac.doFinal(ecdhSecret);

        try {
            byte[] c2sKey = hkdfExpandBlock(prk, "c2s_key");
            byte[] s2cKey = hkdfExpandBlock(prk, "s2c_key");
            byte[] ivMaterial = hkdfExpandBlock(prk, "iv_prefixes");
            byte[] c2sIv = Arrays.copyOfRange(ivMaterial, 0, 4);
            byte[] s2cIv = Arrays.copyOfRange(ivMaterial, 4, 8);
            try {
                if (isClient) {
                    return new PinnedEcdhE2eeChannel(c2sKey, s2cKey, c2sIv, s2cIv);
                }
                return new PinnedEcdhE2eeChannel(s2cKey, c2sKey, s2cIv, c2sIv);
            } finally {
                Arrays.fill(c2sKey, (byte) 0);
                Arrays.fill(s2cKey, (byte) 0);
                Arrays.fill(ivMaterial, (byte) 0);
                Arrays.fill(c2sIv, (byte) 0);
                Arrays.fill(s2cIv, (byte) 0);
            }
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    private static byte[] hkdfExpandBlock(byte[] prk, String label) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC_SHA256);
        mac.init(new SecretKeySpec(prk, HMAC_SHA256));
        mac.update(("ROGTERM_E2EE_V1|" + label).getBytes(StandardCharsets.UTF_8));
        mac.update((byte) 0x01);
        return mac.doFinal();
    }

    private static KeyPair generateEphemeralP256() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(EC_ALGORITHM);
        kpg.initialize(new ECGenParameterSpec(EC_CURVE), new SecureRandom());
        return kpg.generateKeyPair();
    }

    private static byte[] computeEcdhSecret(PrivateKey priv, PublicKey peerPub) throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance(ECDH_ALGORITHM);
        ka.init(priv);
        ka.doPhase(peerPub, true);
        return ka.generateSecret();
    }

    private static PublicKey decodeEcPublicKey(byte[] spki) throws GeneralSecurityException {
        return KeyFactory.getInstance(EC_ALGORITHM).generatePublic(new X509EncodedKeySpec(spki));
    }

    private static PublicKey decodePublicKey(byte[] spki) throws GeneralSecurityException {
        try {
            return KeyFactory.getInstance(EC_ALGORITHM).generatePublic(new X509EncodedKeySpec(spki));
        } catch (GeneralSecurityException ignored) {
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(spki));
        }
    }

    private static byte[] signTranscript(PrivateKey priv, String transcript) throws GeneralSecurityException {
        String alg = "RSA".equalsIgnoreCase(priv.getAlgorithm()) ? RSA_SIG : ECDSA_SIG;
        Signature sig = Signature.getInstance(alg);
        sig.initSign(priv, new SecureRandom());
        sig.update(transcript.getBytes(StandardCharsets.UTF_8));
        return sig.sign();
    }

    private static boolean verifySignature(PublicKey pub, String transcript, byte[] sigBytes)
            throws GeneralSecurityException {
        String alg = "RSA".equalsIgnoreCase(pub.getAlgorithm()) ? RSA_SIG : ECDSA_SIG;
        Signature sig = Signature.getInstance(alg);
        sig.initVerify(pub);
        sig.update(transcript.getBytes(StandardCharsets.UTF_8));
        return sig.verify(sigBytes);
    }

    private static String req(Map<String, String> map, String key) throws GeneralSecurityException {
        String v = map.get(key);
        if (v == null || v.isEmpty()) {
            throw new GeneralSecurityException("Missing required E2EE field: " + key);
        }
        return v;
    }
}
