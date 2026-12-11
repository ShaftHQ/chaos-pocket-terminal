package io.shafthq.rogterm.core;

import java.nio.ByteBuffer;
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
 *   <li>HKDF-SHA256 session key derivation cryptographically bound to the shared installation salt,
 *       ROG hardware lock hash, and Phone MAC/Serial lock hashes</li>
 *   <li>Directional {@code AES/GCM/NoPadding} (256-bit key, 96-bit monotonic sequence IV, 128-bit tag)</li>
 * </ul>
 * Ensures 100% zero-trust end-to-end confidentiality and mutual device pinning across BOTH direct
 * Internet/LAN TCP mTLS 1.3 sockets AND Layer-7 Internet WebSocket relays (e.g., Cloudflare Tunnel).
 */
public final class PinnedEcdhE2eeChannel {

    public static final String TYPE_E2EE_INIT = "E2EE_INIT";
    public static final String TYPE_E2EE_REPLY = "E2EE_REPLY";
    public static final String TYPE_E2EE_FRAME = "E2EE_FRAME";

    private static final String EC_ALGORITHM = "EC";
    private static final String EC_CURVE = "secp256r1";
    private static final String ECDH_ALGORITHM = "ECDH";
    private static final String ECDSA_SIG = "SHA256withECDSA";
    private static final String RSA_SIG = "SHA256withRSA";
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final long MAX_HANDSHAKE_SKEW_MS = 60_000L;

    private final byte[] sendKey;
    private final byte[] recvKey;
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
            WireFrame frame = WireCodec.decode(replyJson);
            if (!TYPE_E2EE_REPLY.equals(frame.type())) {
                throw new GeneralSecurityException("Expected E2EE_REPLY frame, got: " + frame.type());
            }
            Map<String, String> f = frame.fields();
            String serverStaticSpkiB64 = req(f, "serverStaticSpkiB64");
            String serverEphSpkiB64 = req(f, "serverEphSpkiB64");
            String serverNonceHex = req(f, "serverNonceHex");
            String signatureB64 = req(f, "signatureB64");

            byte[] serverStaticSpki = Base64.getDecoder().decode(serverStaticSpkiB64);
            String actualServerSpkiHex = LockHashEngine.sha256Hex(serverStaticSpki);
            if (!LockHashEngine.constantTimeEqualsHex(actualServerSpkiHex, expectedServerSpkiSha256Hex)) {
                throw new GeneralSecurityException("E2EE server static SPKI SHA-256 pin mismatch");
            }

            PublicKey serverStaticPub = decodePublicKey(serverStaticSpki);
            String clientEphB64 = Base64.getEncoder().encodeToString(
                    ephemeralKeyPair.getPublic().getEncoded());
            String signedTranscript = "E2EE_REPLY|" + serverStaticSpkiB64 + "|" + serverEphSpkiB64
                    + "|" + clientEphB64 + "|" + clientNonceHex + "|" + serverNonceHex
                    + "|" + clientIdentity.spkiSha256Hex();
            if (!verifySignature(serverStaticPub, signedTranscript, Base64.getDecoder().decode(signatureB64))) {
                throw new GeneralSecurityException("E2EE_REPLY server signature verification failed");
            }

            PublicKey serverEphPub = decodeEcPublicKey(Base64.getDecoder().decode(serverEphSpkiB64));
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

    /**
     * Initiates an E2EE handshake from the Android client.
     *
     * @param clientIdentity              client static PKCS#12 keypair
     * @param expectedServerSpkiSha256Hex pinned 64-hex SPKI SHA-256 of ROG server
     * @param hkdfContextBinding          canonical binding string (installationSaltHex + "|" + rogMacProofHash)
     */
    public static ClientHandshakeState initiateClientHandshake(
            IdentityMaterial clientIdentity,
            String expectedServerSpkiSha256Hex,
            String hkdfContextBinding
    ) throws GeneralSecurityException {
        if (clientIdentity == null || expectedServerSpkiSha256Hex == null || hkdfContextBinding == null) {
            throw new IllegalArgumentException("Handshake arguments must not be null");
        }
        KeyPair ephKp = generateEphemeralP256();
        byte[] nonceBytes = new byte[16];
        new SecureRandom().nextBytes(nonceBytes);
        String clientNonceHex = LockHashEngine.encodeHex(nonceBytes);
        long nowMs = System.currentTimeMillis();

        String clientStaticSpkiB64 = Base64.getEncoder().encodeToString(
                clientIdentity.publicKey().getEncoded());
        String clientEphSpkiB64 = Base64.getEncoder().encodeToString(
                ephKp.getPublic().getEncoded());

        String transcript = "E2EE_INIT|" + clientStaticSpkiB64 + "|" + clientEphSpkiB64
                + "|" + clientNonceHex + "|" + nowMs + "|" + expectedServerSpkiSha256Hex.trim().toLowerCase();
        byte[] sig = signTranscript(clientIdentity.privateKey(), transcript);

        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("clientStaticSpkiB64", clientStaticSpkiB64);
        fields.put("clientEphSpkiB64", clientEphSpkiB64);
        fields.put("clientNonceHex", clientNonceHex);
        fields.put("signatureB64", Base64.getEncoder().encodeToString(sig));

        String json = WireCodec.encode(WireFrame.ofFields(TYPE_E2EE_INIT, 0L, nowMs, fields));
        return new ClientHandshakeState(
                clientIdentity,
                expectedServerSpkiSha256Hex.trim().toLowerCase(),
                hkdfContextBinding,
                ephKp,
                clientNonceHex,
                json);
    }

    /**
     * Accepts an {@code E2EE_INIT} frame on the ROG server, verifies the pinned client SPKI & signature,
     * and produces the signed {@code E2EE_REPLY} frame + established {@link PinnedEcdhE2eeChannel}.
     */
    public static ServerHandshakeResult acceptClientHandshake(
            String initFrameJson,
            IdentityMaterial serverIdentity,
            String expectedClientSpkiSha256Hex,
            String hkdfContextBinding
    ) throws GeneralSecurityException {
        WireFrame init = WireCodec.decode(initFrameJson);
        if (!TYPE_E2EE_INIT.equals(init.type())) {
            throw new GeneralSecurityException("Expected E2EE_INIT frame, got: " + init.type());
        }
        long nowMs = System.currentTimeMillis();
        if (Math.abs(nowMs - init.timestampMs()) > MAX_HANDSHAKE_SKEW_MS) {
            throw new GeneralSecurityException("E2EE_INIT timestamp outside 60s replay window");
        }
        Map<String, String> f = init.fields();
        String clientStaticSpkiB64 = req(f, "clientStaticSpkiB64");
        String clientEphSpkiB64 = req(f, "clientEphSpkiB64");
        String clientNonceHex = req(f, "clientNonceHex");
        String signatureB64 = req(f, "signatureB64");

        byte[] clientStaticSpki = Base64.getDecoder().decode(clientStaticSpkiB64);
        String actualClientSpkiHex = LockHashEngine.sha256Hex(clientStaticSpki);
        if (!LockHashEngine.constantTimeEqualsHex(actualClientSpkiHex, expectedClientSpkiSha256Hex)) {
            throw new GeneralSecurityException("E2EE client static SPKI SHA-256 pin mismatch");
        }

        PublicKey clientStaticPub = decodePublicKey(clientStaticSpki);
        String expectedTranscript = "E2EE_INIT|" + clientStaticSpkiB64 + "|" + clientEphSpkiB64
                + "|" + clientNonceHex + "|" + init.timestampMs() + "|" + serverIdentity.spkiSha256Hex();
        if (!verifySignature(clientStaticPub, expectedTranscript, Base64.getDecoder().decode(signatureB64))) {
            throw new GeneralSecurityException("E2EE_INIT client signature verification failed");
        }

        PublicKey clientEphPub = decodeEcPublicKey(Base64.getDecoder().decode(clientEphSpkiB64));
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

        Map<String, String> replyFields = new LinkedHashMap<>();
        replyFields.put("serverStaticSpkiB64", serverStaticSpkiB64);
        replyFields.put("serverEphSpkiB64", serverEphSpkiB64);
        replyFields.put("serverNonceHex", serverNonceHex);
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

    /**
     * Encrypts an application UTF-8 JSON string into an authenticated {@code E2EE_FRAME} JSON envelope
     * with a strictly monotonic 64-bit sequence counter bound in AAD and the 96-bit GCM IV.
     */
    public synchronized String sealUtf8Frame(String plaintextJson) throws GeneralSecurityException {
        if (plaintextJson == null) {
            throw new IllegalArgumentException("plaintextJson must not be null");
        }
        long seq = nextSendSeq++;
        byte[] iv = buildIv(sendIvPrefix, seq);
        byte[] aad = ("ROGTERM_E2EE_V1|" + seq).getBytes(StandardCharsets.US_ASCII);

        Cipher cipher = Cipher.getInstance(AES_GCM);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sendKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(aad);
        byte[] ciphertext = cipher.doFinal(plaintextJson.getBytes(StandardCharsets.UTF_8));

        Map<String, String> fields = new LinkedHashMap<>(2);
        fields.put("ctB64", Base64.getEncoder().encodeToString(ciphertext));
        return WireCodec.encode(WireFrame.ofFields(TYPE_E2EE_FRAME, seq, System.currentTimeMillis(), fields));
    }

    /**
     * Decrypts and authenticates an inbound {@code E2EE_FRAME} JSON envelope, rejecting replayed,
     * out-of-order, or tampered frames before returning plaintext UTF-8 JSON.
     */
    public synchronized String openUtf8Frame(String sealedFrameJson) throws GeneralSecurityException {
        WireFrame frame = WireCodec.decode(sealedFrameJson);
        if (!TYPE_E2EE_FRAME.equals(frame.type())) {
            throw new GeneralSecurityException("Expected E2EE_FRAME, received unencrypted frame: " + frame.type());
        }
        long seq = frame.seq();
        if (seq <= lastRecvSeq) {
            throw new GeneralSecurityException("E2EE replay or out-of-order sequence rejected: " + seq);
        }
        String ctB64 = req(frame.fields(), "ctB64");
        byte[] ciphertext = Base64.getDecoder().decode(ctB64);

        byte[] iv = buildIv(recvIvPrefix, seq);
        byte[] aad = ("ROGTERM_E2EE_V1|" + seq).getBytes(StandardCharsets.US_ASCII);

        Cipher cipher = Cipher.getInstance(AES_GCM);
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(recvKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(aad);
        byte[] plaintext = cipher.doFinal(ciphertext);
        lastRecvSeq = seq;
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    private static byte[] buildIv(byte[] prefix4, long seq) {
        ByteBuffer buf = ByteBuffer.allocate(12);
        buf.put(prefix4, 0, 4);
        buf.putLong(seq);
        return buf.array();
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
        String saltTranscript = "ROGTERM_HKDF_SALT_V1|" + clientNonceHex + "|" + serverNonceHex
                + "|" + clientSpkiHex + "|" + serverSpkiHex + "|" + hkdfContextBinding;
        byte[] saltHash = MessageDigest.getInstance("SHA-256")
                .digest(saltTranscript.getBytes(StandardCharsets.UTF_8));

        // HKDF-Extract
        Mac extractMac = Mac.getInstance(HMAC_SHA256);
        extractMac.init(new SecretKeySpec(saltHash, HMAC_SHA256));
        byte[] prk = extractMac.doFinal(ecdhSecret);

        try {
            byte[] c2sKey = hkdfExpandBlock(prk, "c2s_key");
            byte[] s2cKey = hkdfExpandBlock(prk, "s2c_key");
            byte[] ivMaterial = hkdfExpandBlock(prk, "iv_prefixes");
            byte[] c2sIv = Arrays.copyOfRange(ivMaterial, 0, 4);
            byte[] s2cIv = Arrays.copyOfRange(ivMaterial, 4, 8);

            if (isClient) {
                return new PinnedEcdhE2eeChannel(c2sKey, s2cKey, c2sIv, s2cIv);
            } else {
                return new PinnedEcdhE2eeChannel(s2cKey, c2sKey, s2cIv, c2sIv);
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
