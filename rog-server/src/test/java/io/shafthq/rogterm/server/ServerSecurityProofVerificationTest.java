package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.TerminalAgentStateDetector;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Empirical security proof suite for {@code rog-server}:
 * 1. TLS 1.3 protocol downgrade rejection (TLS 1.2 client rejected by real {@link MtlsWebSocketServer}).
 * 2. SPKI pinning MITM proof (mismatched server/client SPKI deterministically rejected even on loopback).
 * 3. Google OIDC JWT attack proof (alg=none, tampered signature, expired exp, wrong aud, wrong sub|email)
 *    plus end-to-end AUTH_HELLO nonce replay rejection.
 * 4. Hardware-lock single-bit tamper proof (1-char tamper in MAC, machine-id, or DMI product name aborts).
 * 5. Hook signal channel hardening proof (path traversal, symlinks, >16 KiB bomb, malformed JSON, stale, future-skew).
 */
public final class ServerSecurityProofVerificationTest {

    private static final String SALT_HEX =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String OAUTH_CLIENT_ID = "123456789-secproof.apps.googleusercontent.com";
    private static final String OWNER_SUB = "100200300400500";
    private static final String OWNER_EMAIL = "dev@example.com";
    private static final String DEVICE_SEAL = "mobile-client-seal-proof-01";
    private static final String HOST_MAC = "aa:bb:cc:11:22:33";
    private static final String HOST_MACHINE_ID = "fedcba9876543210fedcba9876543210";
    private static final String HOST_PRODUCT_NAME = "dev-workstation-linux-01";

    @Test
    public void tls13DowngradeAndSpkiPinningMitmAndNonceReplayProof() throws Exception {
        Path tempDir = Files.createTempDirectory("rogterm-secproof-mtls");
        MtlsWebSocketServer server = null;
        PtySessionManager ptyManager = null;
        try {
            char[] ksPass = "secproof-pass".toCharArray();
            Path serverKsPath = tempDir.resolve("server.p12");
            Path clientKsPath = tempDir.resolve("client.p12");
            Path rogueClientKsPath = tempDir.resolve("rogue-client.p12");
            Path rogueServerKsPath = tempDir.resolve("rogue-server.p12");

            generatePkcs12(serverKsPath, "server", "CN=dev-workstation.local", ksPass);
            generatePkcs12(clientKsPath, "client", "CN=mobile-client.local", ksPass);
            generatePkcs12(rogueClientKsPath, "rogue-client", "CN=rogue-client.local", ksPass);
            generatePkcs12(rogueServerKsPath, "rogue-server", "CN=rogue-server.local", ksPass);

            KeyStore serverKs = loadPkcs12(serverKsPath, ksPass);
            KeyStore clientKs = loadPkcs12(clientKsPath, ksPass);
            KeyStore rogueClientKs = loadPkcs12(rogueClientKsPath, ksPass);
            KeyStore rogueServerKs = loadPkcs12(rogueServerKsPath, ksPass);

            String serverSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                    (X509Certificate) serverKs.getCertificate("server"));
            String clientSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                    (X509Certificate) clientKs.getCertificate("client"));
            String rogueServerSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                    (X509Certificate) rogueServerKs.getCertificate("rogue-server"));
            Assert.assertNotEquals(serverSpki, rogueServerSpki, "Rogue cert must have distinct SPKI");

            String hostHash = LockHashEngine.computeSaltedHashHex(
                    SALT_HEX, HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME);
            String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "11:22:33:44:55:66");
            String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, DEVICE_SEAL);
            String googleHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL);

            BuildLockConfig cfg = new BuildLockConfig(
                    SALT_HEX, hostHash, phoneMacHash, phoneDevHash, googleHash,
                    OAUTH_CLIENT_ID, clientSpki, serverKsPath.toString(), ksPass, false, true);

            KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
            rsaGen.initialize(2048, new SecureRandom());
            KeyPair oidcKp = rsaGen.generateKeyPair();
            String jwks = buildJwks("kid-proof-1", (RSAPublicKey) oidcKp.getPublic());
            GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(
                    cfg, () -> new GoogleOidcVerifier.JwksResponse(jwks, Optional.of("max-age=600")), Clock.systemUTC());

            Path arpFile = tempDir.resolve("arp");
            Files.writeString(arpFile,
                    "IP address       HW type     Flags       HW address            Mask     Device\n"
                            + "127.0.0.1        0x1         0x2         11:22:33:44:55:66     *        lo\n",
                    StandardCharsets.UTF_8);
            KernelArpMacGate arpGate = new KernelArpMacGate(cfg, arpFile, (argv, t) -> Optional.empty(), false, false);

            SSLContext serverSslCtx = PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, clientSpki);
            SSLContext validClientSslCtx = PinnedMtlsFactory.createClientSslContext(clientKs, ksPass, serverSpki);
            SSLContext rogueClientSslCtx = PinnedMtlsFactory.createClientSslContext(rogueClientKs, ksPass, serverSpki);

            ptyManager = new PtySessionManager(false, null);
            server = new MtlsWebSocketServer(
                    cfg, serverSslCtx, 0, InetAddress.getByName("127.0.0.1"), arpGate, oidcVerifier, ptyManager);
            server.start();
            int port = server.boundPort();

            // PROOF A: TLS 1.2 protocol downgrade MUST be rejected by MtlsWebSocketServer
            boolean tls12Rejected = false;
            try (SSLSocket tls12Sock = (SSLSocket) validClientSslCtx.getSocketFactory().createSocket("127.0.0.1", port)) {
                tls12Sock.setEnabledProtocols(new String[]{"TLSv1.2"});
                tls12Sock.setSoTimeout(3_000);
                tls12Sock.startHandshake();
                // Even if client-side handshake didn't throw yet, reading must fail immediately
                if (tls12Sock.getInputStream().read() == -1) {
                    tls12Rejected = true;
                }
            } catch (IOException expected) {
                tls12Rejected = true;
            }
            Assert.assertTrue(tls12Rejected, "TLS 1.2 downgrade attempt MUST be deterministically rejected");

            // PROOF B1: Rogue client with mismatched SPKI MUST be rejected by server even on loopback
            boolean rogueClientRejected = false;
            try (SSLSocket rogueSock = (SSLSocket) rogueClientSslCtx.getSocketFactory().createSocket("127.0.0.1", port)) {
                rogueSock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
                rogueSock.setSoTimeout(3_000);
                rogueSock.startHandshake();
                rogueSock.getOutputStream().write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                rogueSock.getOutputStream().flush();
                if (rogueSock.getInputStream().read() == -1) {
                    rogueClientRejected = true;
                }
            } catch (IOException expected) {
                rogueClientRejected = true;
            }
            Assert.assertTrue(rogueClientRejected,
                    "Rogue client cert with mismatched SPKI MUST be rejected on loopback");

            // PROOF B2: Rogue MITM server presenting mismatched self-signed cert MUST be rejected by pinned client
            SSLContext rogueServerSslCtx = PinnedMtlsFactory.createServerSslContext(rogueServerKs, ksPass, clientSpki);
            try (SSLServerSocket mitmServer = PinnedMtlsFactory.createPinnedServerSocket(
                    rogueServerSslCtx, 0, 4, InetAddress.getByName("127.0.0.1"))) {
                int mitmPort = mitmServer.getLocalPort();
                Thread acceptOne = new Thread(() -> {
                    try (SSLSocket s = (SSLSocket) mitmServer.accept()) {
                        s.setSoTimeout(3_000);
                        s.startHandshake();
                    } catch (IOException ignored) {
                    }
                }, "mitm-proof-accept");
                acceptOne.setDaemon(true);
                acceptOne.start();

                boolean mitmRejected = false;
                try (SSLSocket clientToMitm = (SSLSocket) validClientSslCtx.getSocketFactory()
                        .createSocket("127.0.0.1", mitmPort)) {
                    clientToMitm.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
                    clientToMitm.setSoTimeout(3_000);
                    clientToMitm.startHandshake();
                } catch (IOException expected) {
                    mitmRejected = true;
                }
                Assert.assertTrue(mitmRejected,
                        "Pinned client MUST reject rogue MITM server cert with mismatched SPKI on loopback");
            }

            // PROOF C: AUTH_HELLO nonce replay MUST be deterministically rejected on second connection
            long nowSec = Instant.now().getEpochSecond();
            String validJwt = signRsaJwt(oidcKp.getPrivate(), "kid-proof-1", OAUTH_CLIENT_ID,
                    OWNER_SUB, OWNER_EMAIL, "https://accounts.google.com", true, nowSec + 1800);
            long ts = System.currentTimeMillis();
            String fixedNonceHex = "deadbeefcafebabe0011223344556677";
            String transcript = "AUTH_HELLO|" + validJwt + "||" + phoneDevHash + "|" + ts + "|"
                    + fixedNonceHex + "|" + serverSpki;
            String transcriptHmac = LockHashEngine.computeHmacHex(
                    LockHashEngine.decodeHex(SALT_HEX), transcript);
            String authHelloJson = "{\"type\":\"AUTH_HELLO\",\"requestId\":\"replay-1\","
                    + "\"idToken\":\"" + validJwt + "\","
                    + "\"clientDeviceSealHash\":\"" + phoneDevHash + "\","
                    + "\"timestampMs\":" + ts + ","
                    + "\"nonceHex\":\"" + fixedNonceHex + "\","
                    + "\"transcriptHmacHex\":\"" + transcriptHmac + "\"}";

            // First connection with fresh nonce succeeds
            WsEnvelope firstResp = sendSingleAuthHello(validClientSslCtx, port, authHelloJson);
            Assert.assertEquals(firstResp.type(), WsEnvelope.TYPE_AUTH_OK,
                    "Fresh AUTH_HELLO nonce must authenticate cleanly, got: " + firstResp);

            // Second connection replaying the exact same nonce MUST be rejected with NONCE_REPLAY
            WsEnvelope replayResp = sendSingleAuthHello(validClientSslCtx, port, authHelloJson);
            Assert.assertEquals(replayResp.type(), WsEnvelope.TYPE_AUTH_ERROR,
                    "Replayed AUTH_HELLO nonce must return AUTH_ERROR, got: " + replayResp);
            Assert.assertEquals(replayResp.code(), "NONCE_REPLAY",
                    "Replayed AUTH_HELLO nonce must return errorCode=NONCE_REPLAY");
        } finally {
            if (server != null) server.close();
            if (ptyManager != null) ptyManager.close();
            deleteRecursively(tempDir);
        }
    }

    @Test
    public void googleOidcJwtAttackProof() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair kp = rsaGen.generateKeyPair();
        String jwks = buildJwks("kid-oidc-1", (RSAPublicKey) kp.getPublic());

        String googleHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL);
        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX, "aa".repeat(32), "bb".repeat(32), "cc".repeat(32), googleHash,
                OAUTH_CLIENT_ID, "dd".repeat(32), "/tmp/none.p12", "x".toCharArray(), false, true);

        Instant fixedNow = Instant.ofEpochSecond(1_800_000_000L);
        Clock fixedClock = Clock.fixed(fixedNow, java.time.ZoneOffset.UTC);
        GoogleOidcVerifier verifier = new GoogleOidcVerifier(
                cfg, () -> new GoogleOidcVerifier.JwksResponse(jwks, Optional.of("max-age=600")), fixedClock);

        long nowSec = fixedNow.getEpochSecond();

        // Baseline valid JWT passes
        String validJwt = signRsaJwt(kp.getPrivate(), "kid-oidc-1", OAUTH_CLIENT_ID,
                OWNER_SUB, OWNER_EMAIL, "https://accounts.google.com", true, nowSec + 600);
        GoogleOidcVerifier.VerificationResult ok = verifier.verify(validJwt);
        Assert.assertTrue(ok instanceof GoogleOidcVerifier.VerificationResult.Verified,
                "Valid RS256 OIDC JWT must verify, got: " + ok);

        // Attack 1: alg=none unsigned JWT
        String algNoneHeader = base64Url("{\"alg\":\"none\",\"typ\":\"JWT\",\"kid\":\"kid-oidc-1\"}");
        String validPayload = validJwt.split("\\.")[1];
        String algNoneJwt = algNoneHeader + "." + validPayload + ".AAAA";
        assertOidcRejected(verifier, algNoneJwt, "alg=none");

        // Attack 2: Tampered RS256 signature (flip 1 bit in signature)
        String[] parts = validJwt.split("\\.");
        byte[] sigBytes = Base64.getUrlDecoder().decode(parts[2]);
        sigBytes[0] ^= 0x01;
        String tamperedSigJwt = parts[0] + "." + parts[1] + "."
                + Base64.getUrlEncoder().withoutPadding().encodeToString(sigBytes);
        assertOidcRejected(verifier, tamperedSigJwt, "tampered RS256 signature");

        // Attack 3: Expired exp (beyond 30s clock skew)
        String expiredJwt = signRsaJwt(kp.getPrivate(), "kid-oidc-1", OAUTH_CLIENT_ID,
                OWNER_SUB, OWNER_EMAIL, "https://accounts.google.com", true, nowSec - 120);
        assertOidcRejected(verifier, expiredJwt, "expired exp");

        // Attack 4: Wrong aud
        String wrongAudJwt = signRsaJwt(kp.getPrivate(), "kid-oidc-1", "999999-attacker.apps.googleusercontent.com",
                OWNER_SUB, OWNER_EMAIL, "https://accounts.google.com", true, nowSec + 600);
        assertOidcRejected(verifier, wrongAudJwt, "wrong aud");

        // Attack 5: Wrong sub|email (single-char tamper in sub and in email)
        String wrongSubJwt = signRsaJwt(kp.getPrivate(), "kid-oidc-1", OAUTH_CLIENT_ID,
                "100200300400501", OWNER_EMAIL, "https://accounts.google.com", true, nowSec + 600);
        assertOidcRejected(verifier, wrongSubJwt, "wrong sub");

        String wrongEmailJwt = signRsaJwt(kp.getPrivate(), "kid-oidc-1", OAUTH_CLIENT_ID,
                OWNER_SUB, "attacker@example.com", "https://accounts.google.com", true, nowSec + 600);
        assertOidcRejected(verifier, wrongEmailJwt, "wrong email");

        // Attack 6: email_verified=false
        String unverifiedEmailJwt = signRsaJwt(kp.getPrivate(), "kid-oidc-1", OAUTH_CLIENT_ID,
                OWNER_SUB, OWNER_EMAIL, "https://accounts.google.com", false, nowSec + 600);
        assertOidcRejected(verifier, unverifiedEmailJwt, "email_verified=false");

        // Attack 7: Wrong iss
        String wrongIssJwt = signRsaJwt(kp.getPrivate(), "kid-oidc-1", OAUTH_CLIENT_ID,
                OWNER_SUB, OWNER_EMAIL, "https://evil.example.com", true, nowSec + 600);
        assertOidcRejected(verifier, wrongIssJwt, "wrong iss");
    }

    @Test
    public void hardwareLockSingleBitTamperProof() throws Exception {
        Path isolatedHome = Files.createTempDirectory("rogterm-secproof-home");
        String prevHome = System.getProperty("user.home");
        System.setProperty("user.home", isolatedHome.toString());
        try {
            String sealedHostHash = LockHashEngine.computeSaltedHashHex(
                    SALT_HEX, HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME);
            BuildLockConfig lockedCfg = new BuildLockConfig(
                    SALT_HEX, sealedHostHash, "bb".repeat(32), "cc".repeat(32), "dd".repeat(32),
                    OAUTH_CLIENT_ID, "ee".repeat(32), "/tmp/none.p12", "x".toCharArray(), true, false);

            // 1. Altering 1 character of MAC fails before any socket binds (tested before any dock anchor exists)
            RogHardwareGuard badMacGuard = new RogHardwareGuard(
                    lockedCfg, syntheticProbe("aa:bb:cc:11:22:34", HOST_MACHINE_ID, HOST_PRODUCT_NAME));
            assertThrowsSecurityException(badMacGuard::verifyOrAbort, "1-char MAC tamper must abort");

            // 2. Altering 1 character of machine-id fails
            RogHardwareGuard badMachineIdGuard = new RogHardwareGuard(
                    lockedCfg, syntheticProbe(HOST_MAC, "fedcba9876543210fedcba9876543211", HOST_PRODUCT_NAME));
            assertThrowsSecurityException(badMachineIdGuard::verifyOrAbort, "1-char machine-id tamper must abort");

            // 3. Altering 1 character of DMI product name fails
            RogHardwareGuard badProductGuard = new RogHardwareGuard(
                    lockedCfg, syntheticProbe(HOST_MAC, HOST_MACHINE_ID, "dev-workstation-linux-02"));
            assertThrowsSecurityException(badProductGuard::verifyOrAbort, "1-char DMI product tamper must abort");

            // 4. Exact hardware identity passes
            RogHardwareGuard goodGuard = new RogHardwareGuard(
                    lockedCfg, syntheticProbe(HOST_MAC, HOST_MACHINE_ID, HOST_PRODUCT_NAME));
            goodGuard.verifyOrAbort();
        } finally {
            if (prevHome != null) {
                System.setProperty("user.home", prevHome);
            }
            deleteRecursively(isolatedHome);
        }
    }

    @Test
    public void hookSignalChannelHardeningProof() throws Exception {
        Path tempRoot = Files.createTempDirectory("rogterm-secproof-hooks");
        try {
            Path signalsDir = Files.createDirectories(tempRoot.resolve("signals"));
            HookSignalReader reader = new HookSignalReader(signalsDir);
            long nowMs = 1_800_000_000_000L;

            // 1. Baseline valid fresh signal passes
            String validJson = "{\"state\":\"needs_input\",\"activeSubagents\":1,"
                    + "\"preview\":\"Approve? [Y/n]\",\"timestampMs\":" + (nowMs - 5_000L) + "}";
            Files.writeString(signalsDir.resolve("sess-ok.json"), validJson, StandardCharsets.UTF_8);
            TerminalAgentStateDetector.HookSignal ok = reader.readSignal("sess-ok", nowMs);
            Assert.assertTrue(ok.isPresent(), "Valid fresh hook signal must be accepted");
            Assert.assertEquals(ok.state(), "needs_input");

            // 2. Path traversal attempts MUST be rejected
            Files.writeString(tempRoot.resolve("escape.json"), validJson, StandardCharsets.UTF_8);
            Assert.assertNull(reader.resolveSignalFile("../escape"), "../escape must resolve to null");
            Assert.assertNull(reader.resolveSignalFile(".."), ".. must resolve to null");
            Assert.assertNull(reader.resolveSignalFile("a/../../escape"), "a/../../escape must resolve to null");
            Assert.assertFalse(reader.readSignal("../escape", nowMs).isPresent(),
                    "Path traversal readSignal must return absent");

            // 3. Symlink signal file MUST be rejected
            Path externalTarget = tempRoot.resolve("external-valid.json");
            Files.writeString(externalTarget, validJson, StandardCharsets.UTF_8);
            Path symlinkFile = signalsDir.resolve("sess-symlink.json");
            Files.createSymbolicLink(symlinkFile, externalTarget);
            Assert.assertFalse(reader.readSignal("sess-symlink", nowMs).isPresent(),
                    "Symlink signal file MUST be rejected");

            // 4. >16 KiB payload bomb MUST be rejected
            String bombPadding = "A".repeat((int) HookSignalReader.MAX_SIGNAL_FILE_BYTES + 128);
            String bombJson = "{\"state\":\"running\",\"preview\":\"" + bombPadding + "\",\"timestampMs\":" + nowMs + "}";
            Files.writeString(signalsDir.resolve("sess-bomb.json"), bombJson, StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("sess-bomb", nowMs).isPresent(),
                    ">16 KiB payload bomb MUST be rejected");

            // 5. Malformed JSON MUST be rejected
            Files.writeString(signalsDir.resolve("sess-bad1.json"), "{\"state\":\"running\"", StandardCharsets.UTF_8);
            Files.writeString(signalsDir.resolve("sess-bad2.json"),
                    validJson + " TRAILING_GARBAGE", StandardCharsets.UTF_8);
            Files.writeString(signalsDir.resolve("sess-bad3.json"),
                    "{\"state\":\"running\",\"x\":" + "[".repeat(64) + "]".repeat(64) + ",\"timestampMs\":" + nowMs + "}",
                    StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("sess-bad1", nowMs).isPresent(), "Truncated JSON must be rejected");
            Assert.assertFalse(reader.readSignal("sess-bad2", nowMs).isPresent(), "Trailing garbage JSON must be rejected");
            Assert.assertFalse(reader.readSignal("sess-bad3", nowMs).isPresent(), "Deeply nested JSON must be rejected");

            // 6. Stale signal (>10 min old) MUST be rejected
            long staleTs = nowMs - HookSignalReader.MAX_SIGNAL_AGE_MS - 1_000L;
            String staleJson = "{\"state\":\"needs_input\",\"timestampMs\":" + staleTs + "}";
            Files.writeString(signalsDir.resolve("sess-stale.json"), staleJson, StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("sess-stale", nowMs).isPresent(),
                    "Stale (>10 min) signal MUST be rejected");

            // 7. Future-skew signal (>60s in the future) MUST be rejected
            long futureTs = nowMs + HookSignalReader.MAX_SIGNAL_FUTURE_SKEW_MS + 1_000L;
            String futureJson = "{\"state\":\"needs_input\",\"timestampMs\":" + futureTs + "}";
            Files.writeString(signalsDir.resolve("sess-future.json"), futureJson, StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("sess-future", nowMs).isPresent(),
                    "Future-skew (>60s) signal MUST be rejected");
        } finally {
            deleteRecursively(tempRoot);
        }
    }

    private static void assertOidcRejected(GoogleOidcVerifier verifier, String jwt, String label) {
        GoogleOidcVerifier.VerificationResult res = verifier.verify(jwt);
        Assert.assertTrue(res instanceof GoogleOidcVerifier.VerificationResult.Rejected,
                "OIDC attack [" + label + "] MUST be rejected, got: " + res);
    }

    private static void assertThrowsSecurityException(Runnable action, String message) {
        try {
            action.run();
            Assert.fail(message);
        } catch (SecurityException expected) {
            // verified
        }
    }

    private static RogHardwareGuard.HardwareProbe syntheticProbe(
            String mac, String machineId, String productName) {
        return new RogHardwareGuard.HardwareProbe() {
            @Override
            public String osName() {
                return "Linux";
            }

            @Override
            public List<RogHardwareGuard.NicEntry> readPhysicalNics() {
                return List.of(new RogHardwareGuard.NicEntry("enp3s0", mac));
            }

            @Override
            public String readMachineId() {
                return machineId;
            }

            @Override
            public String readProductName() {
                return productName;
            }

            @Override
            public String readBoardName() {
                return "DEV-BOARD-01";
            }
        };
    }

    private static WsEnvelope sendSingleAuthHello(SSLContext clientSslCtx, int port, String authHelloJson)
            throws IOException {
        try (SSLSocket sock = (SSLSocket) clientSslCtx.getSocketFactory().createSocket("127.0.0.1", port)) {
            sock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
            sock.setSoTimeout(5_000);
            sock.startHandshake();
            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();

            String req = "GET / HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b < 0) {
                    throw new EOFException("EOF reading WS upgrade response");
                }
                if ((state == 0 || state == 2) && b == '\r') state++;
                else if ((state == 1 || state == 3) && b == '\n') state++;
                else state = 0;
            }

            byte[] payload = authHelloJson.getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[]{0x21, 0x43, 0x65, (byte) 0x87};
            out.write(0x81);
            if (payload.length <= 125) {
                out.write(0x80 | payload.length);
            } else {
                out.write(0x80 | 126);
                out.write((payload.length >>> 8) & 0xFF);
                out.write(payload.length & 0xFF);
            }
            out.write(mask);
            byte[] masked = new byte[payload.length];
            for (int i = 0; i < payload.length; i++) {
                masked[i] = (byte) (payload[i] ^ mask[i & 3]);
            }
            out.write(masked);
            out.flush();

            String respJson = readUnmaskedTextFrame(in);
            return WsEnvelopeCodec.decode(respJson);
        }
    }

    private static String readUnmaskedTextFrame(InputStream in) throws IOException {
        int b0 = in.read();
        int b1 = in.read();
        if (b0 < 0 || b1 < 0) {
            throw new EOFException("EOF reading WS frame header");
        }
        long len = b1 & 0x7F;
        if (len == 126) {
            len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
        } else if (len == 127) {
            len = 0;
            for (int i = 0; i < 8; i++) {
                len = (len << 8) | (in.read() & 0xFF);
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream((int) len);
        byte[] buf = new byte[4096];
        long remaining = len;
        while (remaining > 0) {
            int n = in.read(buf, 0, (int) Math.min(buf.length, remaining));
            if (n < 0) {
                throw new EOFException("EOF reading WS frame payload");
            }
            out.write(buf, 0, n);
            remaining -= n;
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static KeyStore loadPkcs12(Path path, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, pass);
        }
        return ks;
    }

    private static void generatePkcs12(Path target, String alias, String dname, char[] pass) throws Exception {
        Process p = new ProcessBuilder(
                "keytool", "-genkeypair",
                "-alias", alias,
                "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "7",
                "-dname", dname,
                "-storetype", "PKCS12",
                "-keystore", target.toString(),
                "-storepass", new String(pass),
                "-keypass", new String(pass))
                .redirectErrorStream(true)
                .start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("keytool failed (" + code + "): " + out);
        }
    }

    private static String buildJwks(String kid, RSAPublicKey pub) {
        String n = base64UrlUnsigned(pub.getModulus());
        String e = base64UrlUnsigned(pub.getPublicExponent());
        return "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\""
                + kid + "\",\"n\":\"" + n + "\",\"e\":\"" + e + "\"}]}";
    }

    private static String signRsaJwt(
            PrivateKey priv, String kid, String aud, String sub, String email,
            String iss, boolean emailVerified, long expSec) throws Exception {
        String header = base64Url("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}");
        String payload = base64Url("{\"iss\":\"" + iss + "\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email
                + "\",\"email_verified\":" + emailVerified + ",\"exp\":" + expSec + "}");
        String signingInput = header + "." + payload;
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(priv);
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String sigB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
        return signingInput + "." + sigB64;
    }

    private static String base64Url(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String base64UrlUnsigned(BigInteger v) {
        byte[] raw = v.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            raw = java.util.Arrays.copyOfRange(raw, 1, raw.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }
}
