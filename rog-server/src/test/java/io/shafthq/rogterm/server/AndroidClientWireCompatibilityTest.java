package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.EncryptedRendezvousBeacon;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import java.net.Socket;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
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
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Cross-slice E2E TestNG verification simulating the exact JSON frames, transcript HMACs,
 * mutual ROG MAC proof HMAC, Base64 PTY command streaming, and TrueColor ANSI rendering
 * performed by Android's MtlsWsClient against ROG's MtlsWebSocketServer over TLS 1.3 mTLS.
 */
public final class AndroidClientWireCompatibilityTest {

    private static final String SALT_HEX = "ca22b3d518b72079bc59b7bda5c7724c9120ffce2fc1e225b7a77d2a903679c1";
    private static final String ROG_PREIMAGE = "a8:5e:45:aa:bb:cc|0123456789abcdef0123456789abcdef|dev-workstation";
    private static final String PHONE_WIFI_MAC = "24:fc:e5:11:22:33";
    private static final String PHONE_ENROLL_SEAL = "A1B2-C3D4-E5F6-0718";
    private static final String GOOGLE_SUB = "100000000000000000000";
    private static final String GOOGLE_EMAIL = "owner.rog@example.com";
    private static final String OAUTH_CLIENT_ID = "987654321-mobileclient.apps.googleusercontent.com";

    @Test
    public void verifyAndroidMtlsWsClientProtocolEndToEnd() throws Exception {
        Path tmpDir = Files.createTempDirectory("rogterm-e2e-wire");
        Path serverP12 = tmpDir.resolve("server.p12");
        Path clientP12 = tmpDir.resolve("client.p12");
        char[] ksPass = "test-mtls-pass-2026".toCharArray();

        genEcP12(serverP12, "rog-server", new String(ksPass));
        genEcP12(clientP12, "android-client", new String(ksPass));

        KeyStore srvKs = loadP12(serverP12, ksPass);
        KeyStore cliKs = loadP12(clientP12, ksPass);
        String serverSpkiHex = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) srvKs.getCertificate("rog-server"));
        String clientSpkiHex = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) cliKs.getCertificate("android-client"));

        String rogHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, ROG_PREIMAGE);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_WIFI_MAC);
        String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_ENROLL_SEAL);
        String googleIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, GOOGLE_SUB + "|" + GOOGLE_EMAIL);

        BuildLockConfig serverCfg = new BuildLockConfig(
                SALT_HEX, rogHwHash, phoneMacHash, phoneDevHash, googleIdHash,
                OAUTH_CLIENT_ID, clientSpkiHex, serverP12.toString(), ksPass, false, true);

        // Prepare RSA-2048 OIDC ID token & mock Google JWKS
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oidcKp = kpg.generateKeyPair();
        RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
        String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                + "\"kid\":\"gkey-1\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";

        GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(
                serverCfg,
                () -> new GoogleOidcVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                serverCfg,
                tmpDir.resolve("absent-arp"),
                (argv, timeoutMs) -> Optional.of("127.0.0.1 dev lo lladdr " + PHONE_WIFI_MAC + " REACHABLE\n"),
                false);
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, clientSpkiHex);
        SSLContext cliSsl = PinnedMtlsFactory.createClientSslContext(cliKs, ksPass, serverSpkiHex);

        try (PtySessionManager ptyMgr = new PtySessionManager();
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     serverCfg, srvSsl, 0, InetAddress.getLoopbackAddress(), arpGate, oidcVerifier, ptyMgr)) {
            server.start();
            int port = server.boundPort();

            String idToken = signRs256Jwt(oidcKp, "gkey-1", OAUTH_CLIENT_ID, GOOGLE_SUB, GOOGLE_EMAIL);

            try (SSLSocket cliSock = PinnedMtlsFactory.connectPinnedTls13Socket(
                    cliSsl, "127.0.0.1", port, 5000, 5000)) {
                InputStream in = cliSock.getInputStream();
                OutputStream out = cliSock.getOutputStream();

                // 1. Perform HTTP/1.1 WebSocket Upgrade identical to Android MtlsWsClient
                byte[] wsKeyBytes = new byte[16];
                new SecureRandom().nextBytes(wsKeyBytes);
                String wsKey = Base64.getEncoder().encodeToString(wsKeyBytes);
                String req = "GET /rogterm/ws HTTP/1.1\r\n"
                        + "Host: 127.0.0.1:" + port + "\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                        + "Sec-WebSocket-Version: 13\r\n\r\n";
                out.write(req.getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String upgradeResp = readHttpHeaders(in);
                Assert.assertTrue(upgradeResp.startsWith("HTTP/1.1 101"), "Expected 101 upgrade");

                // 2. Send Android MtlsWsClient AUTH_HELLO with transcriptHmacHex & clientDeviceSealHash
                String clientNonceHex = "0102030405060708090a0b0c0d0e0f10";
                long ts = System.currentTimeMillis();
                String clientAndroidIdHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid123|mobile-client|DEV-PHONE-01");
                String clientDeviceSealHash = LockHashEngine.deriveHashHex(SALT_HEX, PHONE_ENROLL_SEAL);
                String transcript = "AUTH_HELLO|" + idToken + "|" + clientAndroidIdHash + "|"
                        + clientDeviceSealHash + "|" + ts + "|" + clientNonceHex + "|" + serverSpkiHex;
                String transcriptHmacHex = LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(SALT_HEX), transcript);

                String androidHelloJson = "{"
                        + "\"type\":\"AUTH_HELLO\","
                        + "\"idToken\":\"" + idToken + "\","
                        + "\"clientAndroidIdHash\":\"" + clientAndroidIdHash + "\","
                        + "\"clientDeviceSealHash\":\"" + clientDeviceSealHash + "\","
                        + "\"timestampMs\":" + ts + ","
                        + "\"nonceHex\":\"" + clientNonceHex + "\","
                        + "\"transcriptHmacHex\":\"" + transcriptHmacHex + "\""
                        + "}";
                writeMaskedText(out, androidHelloJson);

                // 3. Verify AUTH_OK mutual ROG MAC proof HMAC identically to Android MtlsWsClient!
                WsEnvelope authOk = WsEnvelopeCodec.decode(readUnmaskedText(in));
                Assert.assertEquals(authOk.type(), "AUTH_OK");
                Assert.assertNotNull(authOk.serverNonceHex());
                Assert.assertNotNull(authOk.rogMacProofHmacHex());

                String expectedProofTranscript = "AUTH_OK|" + clientNonceHex + "|"
                        + authOk.serverNonceHex() + "|" + serverSpkiHex;
                String expectedProof = LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(rogHwHash), expectedProofTranscript);
                Assert.assertTrue(
                        LockHashEngine.constantTimeEqualsHex(expectedProof, authOk.rogMacProofHmacHex()),
                        "Mutual ROG MAC proof HMAC must match!");

                // Drain initial SESSION_LIST
                WsEnvelope initialList = WsEnvelopeCodec.decode(readUnmaskedText(in));
                Assert.assertEquals(initialList.type(), "SESSION_LIST");

                // 4. Spawn a new PTY terminal from Android
                writeMaskedText(out, "{\"type\":\"SESSION_START\",\"title\":\"Mobile-Tab-1\",\"cwd\":\"/tmp\",\"cols\":96,\"rows\":36,\"shell\":\"/bin/bash\"}");

                String newSessionId = null;
                long deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && newSessionId == null) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(readUnmaskedText(in));
                    if ("SESSION_LIST".equals(ev.type()) && !ev.sessions().isEmpty()) {
                        newSessionId = ev.createdSessionId() != null
                                ? ev.createdSessionId()
                                : ev.sessions().get(0).sessionId();
                    }
                }
                Assert.assertNotNull(newSessionId, "Expected createdSessionId from SESSION_START");

                // 5. Send Gemini Chat Bubble command with 24-bit TrueColor ANSI Ion Blue (#2F7DFF = 47,125,255)
                String cmd = "printf '\\033[1;38;2;47;125;255mQUANTUM_MOBILE_OK\\033[0m\\n'\n";
                String cmdB64 = Base64.getEncoder().encodeToString(cmd.getBytes(StandardCharsets.UTF_8));
                writeMaskedText(out, "{\"type\":\"SESSION_INPUT\",\"sessionId\":\"" + newSessionId
                        + "\",\"dataBase64\":\"" + cmdB64 + "\"}");

                AnsiTerminalBuffer androidBuffer = new AnsiTerminalBuffer(96, 36, 4000);
                boolean sawTrueColorSpan = false;
                deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && !sawTrueColorSpan) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(readUnmaskedText(in));
                    if ("SESSION_OUTPUT".equals(ev.type()) && newSessionId.equals(ev.sessionId())) {
                        androidBuffer.feedBytes(Base64.getDecoder().decode(ev.dataBase64()));
                        for (AnsiTerminalBuffer.StyledLine line : androidBuffer.snapshotLines()) {
                            for (AnsiTerminalBuffer.StyledSpan span : line.spans()) {
                                if (span.text().contains("QUANTUM_MOBILE_OK")
                                        && span.fgArgb() == 0xFF2F7DFF
                                        && span.bold()) {
                                    sawTrueColorSpan = true;
                                }
                            }
                        }
                    }
                }
                Assert.assertTrue(sawTrueColorSpan, "Android AnsiTerminalBuffer parsed bold 24-bit TrueColor Ion Blue output from live ROG PTY!");

                // 6. Stop session from Android vertical tab close button
                writeMaskedText(out, "{\"type\":\"SESSION_STOP\",\"sessionId\":\"" + newSessionId + "\",\"force\":true}");
            }
        }
    }


    @Test
    public void verifyInternetRelayPinnedEcdhAes256GcmEndToEndAndMitmRejection() throws Exception {
        Path tmpDir = Files.createTempDirectory("rogterm-internet-e2ee");
        Path serverP12 = tmpDir.resolve("server.p12");
        Path clientP12 = tmpDir.resolve("client.p12");
        Path rogueP12 = tmpDir.resolve("rogue.p12");
        char[] ksPass = "internet-e2ee-2026".toCharArray();

        genEcP12(serverP12, "rog-server", new String(ksPass));
        genEcP12(clientP12, "android-client", new String(ksPass));
        genEcP12(rogueP12, "rogue-attacker", new String(ksPass));

        KeyStore srvKs = loadP12(serverP12, ksPass);
        KeyStore cliKs = loadP12(clientP12, ksPass);
        KeyStore rogueKs = loadP12(rogueP12, ksPass);

        PinnedEcdhE2eeChannel.IdentityMaterial srvId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, ksPass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, ksPass);
        PinnedEcdhE2eeChannel.IdentityMaterial rogueId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(rogueKs, ksPass);

        String rogHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, ROG_PREIMAGE);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_WIFI_MAC);
        String phoneSerialHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, "TESTSERIAL999");
        String googleIdHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, GOOGLE_SUB + "|" + GOOGLE_EMAIL);

        BuildLockConfig serverCfg = new BuildLockConfig(
                SALT_HEX, rogHwHash, phoneMacHash, phoneSerialHash, googleIdHash,
                OAUTH_CLIENT_ID, cliId.spkiSha256Hex(), serverP12.toString(), ksPass, false, true);

        // Verify hybrid KernelArpMacGate admits public Internet WAN IP (e.g. 156.204.10.25 Egypt 5G) into crypto gate
        // while STILL rejecting wrong L2 MAC on local Wi-Fi!
        KernelArpMacGate hybridGate = new KernelArpMacGate(
                serverCfg,
                tmpDir.resolve("absent-arp"),
                (argv, t) -> argv.contains("192.168.100.99")
                        ? Optional.of("192.168.100.99 dev wlan0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n")
                        : Optional.empty(),
                false,
                false);
        Assert.assertTrue(
                hybridGate.evaluate(InetAddress.getByName("156.204.10.25"))
                        instanceof KernelArpMacGate.GateDecision.AllowedInternetCryptoBound,
                "Public 5G WAN IP must enter cryptographic E2EE/mTLS gate");
        Assert.assertTrue(
                hybridGate.evaluate(InetAddress.getByName("192.168.100.99"))
                        instanceof KernelArpMacGate.GateDecision.Rejected,
                "Same-subnet LAN peer with unapproved L2 MAC must STILL be rejected immediately!");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oidcKp = kpg.generateKeyPair();
        RSAPublicKey rsaPub = (RSAPublicKey) oidcKp.getPublic();
        String jwksJson = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\","
                + "\"kid\":\"gkey-wan\",\"n\":\"" + b64UrlUnsigned(rsaPub.getModulus())
                + "\",\"e\":\"" + b64UrlUnsigned(rsaPub.getPublicExponent()) + "\"}]}";

        GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(
                serverCfg,
                () -> new GoogleOidcVerifier.JwksResponse(jwksJson, Optional.of("max-age=3600")),
                Clock.systemUTC());
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, ksPass, cliId.spkiSha256Hex());

        try (PtySessionManager ptyMgr = new PtySessionManager();
             MtlsWebSocketServer server = new MtlsWebSocketServer(
                     serverCfg, srvSsl, 0, InetAddress.getLoopbackAddress(), hybridGate, oidcVerifier, ptyMgr, srvId)) {
            server.start();
            int relayPort = server.startLoopbackInternetRelay(0);
            String hkdfCtx = SALT_HEX + "|" + rogHwHash;

            // Negative Test: Rogue Internet client without pinned ECDSA P-256 key MUST be dropped on frame #1!
            try (Socket rogueSock = new Socket("127.0.0.1", relayPort)) {
                rogueSock.setSoTimeout(3000);
                InputStream rIn = rogueSock.getInputStream();
                OutputStream rOut = rogueSock.getOutputStream();
                performWsUpgrade(rIn, rOut, relayPort);
                PinnedEcdhE2eeChannel.ClientHandshakeState rogueHs =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(rogueId, srvId.spkiSha256Hex(), hkdfCtx);
                writeMaskedText(rOut, rogueHs.initFrameJson());
                int eofOrClose = rIn.read();
                Assert.assertTrue(eofOrClose == -1 || eofOrClose == 0x88, "Rogue Internet client must be disconnected immediately!");
            }

            // Positive Test: Enrolled phone over Internet WSS Relay with full AES-256-GCM E2EE!
            try (Socket wanSock = new Socket("127.0.0.1", relayPort)) {
                wanSock.setSoTimeout(5000);
                InputStream in = wanSock.getInputStream();
                OutputStream out = wanSock.getOutputStream();
                performWsUpgrade(in, out, relayPort);

                PinnedEcdhE2eeChannel.ClientHandshakeState clientHs =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
                writeMaskedText(out, clientHs.initFrameJson());
                String replyJson = readUnmaskedText(in);
                PinnedEcdhE2eeChannel e2ee = clientHs.completeWithServerReply(replyJson);

                String idToken = signRs256Jwt(oidcKp, "gkey-wan", OAUTH_CLIENT_ID, GOOGLE_SUB, GOOGLE_EMAIL);
                String clientNonceHex = "fedcba9876543210fedcba9876543210";
                long ts = System.currentTimeMillis();
                String clientAndroidIdHash = LockHashEngine.deriveHashHex(SALT_HEX, "aid-wan|mobile-client|DEV-PHONE-01");
                String clientDeviceSealHash = LockHashEngine.deriveHashHex(SALT_HEX, "TESTSERIAL999");
                String transcript = "AUTH_HELLO|" + idToken + "|" + clientAndroidIdHash + "|"
                        + clientDeviceSealHash + "|" + ts + "|" + clientNonceHex + "|" + srvId.spkiSha256Hex();
                String transcriptHmacHex = LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(SALT_HEX), transcript);

                String plainHello = "{"
                        + "\"type\":\"AUTH_HELLO\","
                        + "\"idToken\":\"" + idToken + "\","
                        + "\"clientAndroidIdHash\":\"" + clientAndroidIdHash + "\","
                        + "\"clientDeviceSealHash\":\"" + clientDeviceSealHash + "\","
                        + "\"timestampMs\":" + ts + ","
                        + "\"nonceHex\":\"" + clientNonceHex + "\","
                        + "\"transcriptHmacHex\":\"" + transcriptHmacHex + "\""
                        + "}";
                // Every byte over the Internet tunnel is AES-256-GCM ciphertext!
                String sealedHello = e2ee.sealUtf8Frame(plainHello);
                Assert.assertFalse(sealedHello.contains(idToken), "OIDC JWT must never appear in cleartext over Internet relay!");
                writeMaskedText(out, sealedHello);

                WsEnvelope authOk = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                Assert.assertEquals(authOk.type(), "AUTH_OK");

                // Drain SESSION_LIST & run a real command over Internet E2EE!
                WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                writeMaskedText(out, e2ee.sealUtf8Frame(
                        "{\"type\":\"SESSION_START\",\"title\":\"5G-Internet-Tab\",\"cwd\":\"/tmp\",\"cols\":90,\"rows\":30,\"shell\":\"/bin/bash\"}"));

                String wanSessionId = null;
                long deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && wanSessionId == null) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                    if ("SESSION_LIST".equals(ev.type()) && !ev.sessions().isEmpty()) {
                        wanSessionId = ev.createdSessionId();
                    }
                }
                Assert.assertNotNull(wanSessionId);

                String cmdB64 = Base64.getEncoder().encodeToString("echo INTERNET_5G_E2EE_OK\n".getBytes(StandardCharsets.UTF_8));
                writeMaskedText(out, e2ee.sealUtf8Frame(
                        "{\"type\":\"SESSION_INPUT\",\"sessionId\":\"" + wanSessionId + "\",\"dataBase64\":\"" + cmdB64 + "\"}"));

                StringBuilder outAcc = new StringBuilder();
                deadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < deadline && !outAcc.toString().contains("INTERNET_5G_E2EE_OK")) {
                    WsEnvelope ev = WsEnvelopeCodec.decode(e2ee.openUtf8Frame(readUnmaskedText(in)));
                    if ("SESSION_OUTPUT".equals(ev.type())) {
                        outAcc.append(new String(Base64.getDecoder().decode(ev.dataBase64()), StandardCharsets.UTF_8));
                    }
                }
                Assert.assertTrue(outAcc.toString().contains("INTERNET_5G_E2EE_OK"));
                writeMaskedText(out, e2ee.sealUtf8Frame("{\"type\":\"SESSION_STOP\",\"sessionId\":\"" + wanSessionId + "\",\"force\":true}"));
            }
        }
    }

    private static void performWsUpgrade(InputStream in, OutputStream out, int port) throws Exception {
        byte[] wsKeyBytes = new byte[16];
        new SecureRandom().nextBytes(wsKeyBytes);
        String wsKey = Base64.getEncoder().encodeToString(wsKeyBytes);
        String req = "GET /rogterm/ws HTTP/1.1\r\n"
                + "Host: 127.0.0.1:" + port + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        out.write(req.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        Assert.assertTrue(readHttpHeaders(in).startsWith("HTTP/1.1 101"));
    }

    private static void genEcP12(Path path, String alias, String pass) throws Exception {
        Process p = new ProcessBuilder(
                "keytool", "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12",
                "-storepass", pass, "-keypass", pass, "-alias", alias,
                "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                "-validity", "30", "-dname", "CN=" + alias + ", O=ShaftHQ"
        ).start();
        Assert.assertEquals(p.waitFor(), 0);
    }

    private static KeyStore loadP12(Path path, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, pass);
        }
        return ks;
    }

    private static String b64UrlUnsigned(BigInteger bi) {
        byte[] b = bi.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            byte[] trimmed = new byte[b.length - 1];
            System.arraycopy(b, 1, trimmed, 0, trimmed.length);
            b = trimmed;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String signRs256Jwt(KeyPair kp, String kid, String aud, String sub, String email) throws Exception {
        long now = Instant.now().getEpochSecond();
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payload = "{\"iss\":\"https://accounts.google.com\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email
                + "\",\"email_verified\":true,\"iat\":" + now + ",\"exp\":" + (now + 3600) + "}";
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        String signingInput = enc.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + enc.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + enc.encodeToString(sig.sign());
    }

    private static String readHttpHeaders(InputStream in) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int state = 0;
        while (true) {
            int b = in.read();
            if (b < 0) break;
            buf.write(b);
            state = switch (state) {
                case 0 -> b == '\r' ? 1 : 0;
                case 1 -> b == '\n' ? 2 : 0;
                case 2 -> b == '\r' ? 3 : 0;
                case 3 -> b == '\n' ? 4 : 0;
                default -> 0;
            };
            if (state == 4) break;
        }
        return buf.toString(StandardCharsets.US_ASCII);
    }

    private static void writeMaskedText(OutputStream out, String text) throws Exception {
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        byte[] mask = new byte[]{0x12, 0x34, 0x56, 0x78};
        out.write(0x81);
        if (payload.length <= 125) {
            out.write(0x80 | payload.length);
        } else {
            out.write(0x80 | 126);
            out.write((payload.length >>> 8) & 0xFF);
            out.write(payload.length & 0xFF);
        }
        out.write(mask);
        for (int i = 0; i < payload.length; i++) {
            out.write(payload[i] ^ mask[i & 3]);
        }
        out.flush();
    }

    private static String readUnmaskedText(InputStream in) throws Exception {
        while (true) {
            int b0 = in.read();
            int b1 = in.read();
            int opcode = b0 & 0x0F;
            int len = b1 & 0x7F;
            if (len == 126) {
                len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
            } else if (len == 127) {
                len = 0;
                for (int i = 0; i < 8; i++) len = (len << 8) | (in.read() & 0xFF);
            }
            byte[] buf = in.readNBytes(len);
            if (opcode == 0x1) {
                return new String(buf, StandardCharsets.UTF_8);
            }
        }
    }

    @Test
    public void verifyEncryptedRendezvousBeaconAutoDiscoveryAndTamperRejection() throws Exception {
        Path tmpDir = Files.createTempDirectory("rogterm-beacon-test");
        Path srvP12 = tmpDir.resolve("srv.p12");
        Path cliP12 = tmpDir.resolve("cli.p12");
        Path rogueP12 = tmpDir.resolve("rogue.p12");
        char[] pass = "beacon-test-2026".toCharArray();

        genEcP12(srvP12, "rog-server", new String(pass));
        genEcP12(cliP12, "android-client", new String(pass));
        genEcP12(rogueP12, "rogue-server", new String(pass));

        PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(srvP12, pass), pass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(cliP12, pass), pass);
        PinnedEcdhE2eeChannel.IdentityMaterial rogueId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(loadP12(rogueP12, pass), pass);

        long now = System.currentTimeMillis();
        String wssUrl = "wss://post-reboot-auto-sync.trycloudflare.com";
        String sealed = EncryptedRendezvousBeacon.sealBeacon(
                wssUrl, now, SALT_HEX, srvId, cliId.spkiSha256Hex());

        Assert.assertFalse(sealed.contains("trycloudflare"), "Encrypted beacon must contain zero plaintext URL bytes!");

        EncryptedRendezvousBeacon.VerifiedBeacon opened = EncryptedRendezvousBeacon.openAndVerifyBeacon(
                sealed, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now);
        Assert.assertEquals(opened.wssUrl(), wssUrl);
        Assert.assertEquals(opened.timestampMs(), now);

        // Rogue server signature MUST fail SPKI pin check before decryption!
        String rogueSealed = EncryptedRendezvousBeacon.sealBeacon(
                "wss://evil-mitm.trycloudflare.com", now, SALT_HEX, rogueId, cliId.spkiSha256Hex());
        Assert.expectThrows(
                java.security.GeneralSecurityException.class,
                () -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        rogueSealed, SALT_HEX, srvId.spkiSha256Hex(), cliId.spkiSha256Hex(), now));
    }

    private static String signRsaJwt(java.security.PrivateKey priv, String kid, String aud, String sub, String email, long nowSec) throws Exception {
        java.util.Base64.Encoder enc = java.util.Base64.getUrlEncoder().withoutPadding();
        String h = enc.encodeToString(("{\"alg\":\"RS256\",\"kid\":\"" + kid + "\",\"typ\":\"JWT\"}").getBytes(StandardCharsets.UTF_8));
        String p = enc.encodeToString(("{\"iss\":\"https://accounts.google.com\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email + "\",\"email_verified\":true,\"iat\":"
                + (nowSec - 5) + ",\"exp\":" + (nowSec + 3600) + "}").getBytes(StandardCharsets.UTF_8));
        java.security.Signature sig = java.security.Signature.getInstance("SHA256withRSA");
        sig.initSign(priv);
        sig.update((h + "." + p).getBytes(StandardCharsets.US_ASCII));
        return h + "." + p + "." + enc.encodeToString(sig.sign());
    }

    private static void readHttpUpgradeHeaders(InputStream in) throws Exception {
        int st = 0;
        while (st < 4) {
            int b = in.read();
            if (b < 0) throw new java.io.EOFException("EOF in HTTP upgrade");
            st = switch (st) {
                case 0 -> (b == '\r') ? 1 : 0;
                case 1 -> (b == '\n') ? 2 : 0;
                case 2 -> (b == '\r') ? 3 : 0;
                case 3 -> (b == '\n') ? 4 : 0;
                default -> 0;
            };
        }
    }

    @Test
    public void verifyCycle3AuthOkStrictOrderingAndFairMultiTabQueueIsolation() throws Exception {
        // TC-ADV2-04a: Spawn unattached tmux session inside poll window right before AUTH_HELLO -> frame[0] MUST be AUTH_OK!
        String raceSock = "rogterm_auth_race_" + java.util.UUID.randomUUID().toString().substring(0, 8);
        Path tmpDir = Files.createTempDirectory("rogterm-c3-wire");
        Path srvP12 = tmpDir.resolve("srv.p12");
        Path cliP12 = tmpDir.resolve("cli.p12");
        Path arpFile = tmpDir.resolve("arp");
        char[] pass = "c3-wire-2026".toCharArray();

        genEcP12(srvP12, "rog-server", new String(pass));
        genEcP12(cliP12, "android-client", new String(pass));

        java.security.KeyStore srvKs = loadP12(srvP12, pass);
        java.security.KeyStore cliKs = loadP12(cliP12, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial srvId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

        String phoneMac = "a4:c3:f0:11:22:33";
        String rogLockHash = io.shafthq.rogterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, "rog-hw-c3");
        String macHash = io.shafthq.rogterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, phoneMac);
        String devHash = io.shafthq.rogterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, "mobile-client-c3");
        String clientId = "6602-c3.apps.googleusercontent.com";
        String googleHash = io.shafthq.rogterm.core.LockHashEngine.computeSaltedHashHex(SALT_HEX, "sub-c3|dev@example.com");

        Files.writeString(arpFile,
                "IP address       HW type     Flags       HW address            Mask     Device\n"
                        + "127.0.0.1        0x1         0x2         " + phoneMac + "     *        lo\n",
                StandardCharsets.UTF_8);

        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX, rogLockHash, macHash, devHash, googleHash,
                clientId, cliId.spkiSha256Hex(), srvP12.toString(), pass);
        javax.net.ssl.SSLContext srvSsl = io.shafthq.rogterm.core.PinnedMtlsFactory.createServerSslContext(
                srvKs, pass, cliId.spkiSha256Hex());

        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        java.security.KeyPair rsa = kpg.generateKeyPair();
        java.security.interfaces.RSAPublicKey pub = (java.security.interfaces.RSAPublicKey) rsa.getPublic();
        String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"c3k\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\""
                + b64UrlUnsigned(pub.getModulus()) + "\",\"e\":\""
                + b64UrlUnsigned(pub.getPublicExponent()) + "\"}]}";
        long nowSec = System.currentTimeMillis() / 1000L;
        String jwt = signRsaJwt(rsa.getPrivate(), "c3k", clientId, "sub-c3", "dev@example.com", nowSec);

        GoogleOidcVerifier oidc = new GoogleOidcVerifier(
                cfg, () -> new GoogleOidcVerifier.JwksResponse(jwks, java.util.Optional.of("max-age=600")), java.time.Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(cfg, arpFile, (a, t) -> java.util.Optional.empty(), false);

        try (PtySessionManager pty = new PtySessionManager(true, raceSock);
             MtlsWebSocketServer ws = new MtlsWebSocketServer(
                     cfg, srvSsl, 0, java.net.InetAddress.getByName("127.0.0.1"), arpGate, oidc, pty, srvId)) {
            int relayPort = ws.startLoopbackInternetRelay(0);
            new ProcessBuilder("tmux", "-L", raceSock, "new-session", "-d", "-s", "rog-desk-213412-5501", "-x", "180", "-y", "44", "/bin/sh")
                    .redirectErrorStream(true).start().waitFor(2, java.util.concurrent.TimeUnit.SECONDS);

            try (java.net.Socket s = new java.net.Socket("127.0.0.1", relayPort)) {
                s.setSoTimeout(5000);
                InputStream in = s.getInputStream();
                java.io.OutputStream out = s.getOutputStream();
                String wsKey = java.util.Base64.getEncoder().encodeToString("0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
                out.write(("GET /rogterm/ws HTTP/1.1\r\nHost: 127.0.0.1:" + relayPort
                        + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
                        + wsKey + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                readHttpUpgradeHeaders(in);

                String hkdfCtx = SALT_HEX + "|" + rogLockHash;
                PinnedEcdhE2eeChannel.ClientHandshakeState hs =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
                writeMaskedText(out, hs.initFrameJson());
                PinnedEcdhE2eeChannel ch = hs.completeWithServerReply(readUnmaskedText(in));

                long ts = System.currentTimeMillis();
                String nonce = "fedcba9876543210fedcba9876543210";
                String transcript = "AUTH_HELLO|" + jwt + "|" + devHash + "|" + devHash + "|" + ts + "|" + nonce + "|" + srvId.spkiSha256Hex();
                String hmac = io.shafthq.rogterm.core.LockHashEngine.hmacSha256Hex(
                        io.shafthq.rogterm.core.LockHashEngine.decodeHex(SALT_HEX), transcript);
                String hello = "{\"type\":\"AUTH_HELLO\",\"idToken\":\"" + jwt
                        + "\",\"clientAndroidIdHash\":\"" + devHash
                        + "\",\"clientDeviceSealHash\":\"" + devHash
                        + "\",\"timestampMs\":" + ts
                        + ",\"nonceHex\":\"" + nonce
                        + "\",\"transcriptHmacHex\":\"" + hmac + "\"}";
                writeMaskedText(out, ch.sealUtf8Frame(hello));

                io.shafthq.rogterm.core.WsEnvelope frame0 =
                        io.shafthq.rogterm.core.WsEnvelopeCodec.decode(ch.openUtf8Frame(readUnmaskedText(in)));
                Assert.assertEquals(frame0.type(), "AUTH_OK",
                        "TC-ADV2-04a: AUTH_OK MUST strictly be frame #0 even when new tmux session is discovered on connect!");
                Assert.assertFalse(frame0.sessions().isEmpty(),
                        "TC-ADV2-04a: AUTH_OK must carry discovered initial sessions");
            }

            // TC-ADV2-04b & TC-ADV2-11: Reflection audit on ClientConnection fair 4-tab replay & cross-session self-heal
            Class<?> ccClass = Class.forName("io.shafthq.rogterm.server.MtlsWebSocketServer$ClientConnection");
            java.lang.reflect.Constructor<?> ctor = ccClass.getDeclaredConstructors()[0];
            ctor.setAccessible(true);
            java.lang.reflect.Method enqOut = ccClass.getDeclaredMethod("enqueueSessionOutput", String.class, byte[].class, boolean.class);
            enqOut.setAccessible(true);
            java.lang.reflect.Field outQField = ccClass.getDeclaredField("outputQueue");
            outQField.setAccessible(true);

            Object cc = ctor.newInstance(ws, new java.net.Socket(), InputStream.nullInputStream(), new java.io.ByteArrayOutputStream());
            byte[] chunk32k = new byte[32 * 1024];
            java.util.Arrays.fill(chunk32k, (byte) 'Q');
            String[] tabs = {"tab-1", "tab-2", "tab-3", "tab-4"};
            for (String t : tabs) {
                for (int i = 0; i < 64; i++) {
                    enqOut.invoke(cc, t, chunk32k, true);
                }
            }
            java.util.Map<String, Integer> tabCounts = new java.util.LinkedHashMap<>();
            java.lang.reflect.Field sidF = null;
            java.lang.reflect.Field dataF = null;
            for (Object item : (java.util.ArrayDeque<?>) outQField.get(cc)) {
                if (sidF == null) {
                    sidF = item.getClass().getDeclaredField("sessionId");
                    sidF.setAccessible(true);
                    dataF = item.getClass().getDeclaredField("data");
                    dataF.setAccessible(true);
                }
                tabCounts.merge((String) sidF.get(item), 1, Integer::sum);
            }
            for (String t : tabs) {
                int cnt = tabCounts.getOrDefault(t, 0);
                Assert.assertTrue(cnt >= 14, "TC-ADV2-04b: Tab " + t + " must keep fair ~1 MiB replay quota (>=14 chunks), got " + cnt);
            }

            // Cross-session eviction self-heal check (TC-ADV2-11)
            Object cc2 = ctor.newInstance(ws, new java.net.Socket(), InputStream.nullInputStream(), new java.io.ByteArrayOutputStream());
            for (int i = 0; i < 96; i++) enqOut.invoke(cc2, "victim-tab", chunk32k, false);
            for (int i = 0; i < 96; i++) enqOut.invoke(cc2, "flood-tab", chunk32k, false);
            enqOut.invoke(cc2, "victim-tab", "RECOVERED_LINE".getBytes(StandardCharsets.UTF_8), false);
            boolean sawVictimHeal = false;
            for (Object item : (java.util.ArrayDeque<?>) outQField.get(cc2)) {
                if ("victim-tab".equals(sidF.get(item))) {
                    String s = new String((byte[]) dataF.get(item), StandardCharsets.UTF_8);
                    if (s.startsWith("\u001B\\\u001B[0mRECOVERED_LINE")) {
                        sawVictimHeal = true;
                    }
                }
            }
            Assert.assertTrue(sawVictimHeal, "TC-ADV2-11: Cross-session eviction must emit PARSER_SELF_HEAL_SYNC on victim's next chunk");
        } finally {
            new ProcessBuilder("tmux", "-L", raceSock, "kill-server").start().waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
        }
    }

    @Test
    public void verifyCycle3ForceDiscoveryTruePartialReplayAndPreExistingDeskOrphanReap() throws Exception {
        String sock = "adv3-act-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        try (PtySessionManager pty = new PtySessionManager(true, sock)) {
            // ADV3-01: Immediate tmux session created within <50ms of constructor's t=0 poll MUST be returned by listSessions(true)
            int rc = new ProcessBuilder("tmux", "-L", sock, "new-session", "-d", "-s", "rog-desk-instant", "-x", "180", "-y", "44")
                    .start().waitFor();
            if (rc == 0) {
                java.util.List<io.shafthq.rogterm.core.SessionSummary> forced = pty.listSessions(true);
                Assert.assertFalse(forced.isEmpty(),
                        "ADV3-01: listSessions(true) must bypass 350ms cooldown and discover newly opened tmux session");

                // ADV3-05: Detached rog-desk-* orphan (0 external GUI clients attached at startup) must be reaped automatically!
                long deadline = System.currentTimeMillis() + 2500L;
                boolean stillExists = true;
                while (System.currentTimeMillis() < deadline) {
                    int hasRc = new ProcessBuilder("tmux", "-L", sock, "has-session", "-t", "rog-desk-instant")
                            .start().waitFor();
                    if (hasRc != 0) {
                        stillExists = false;
                        break;
                    }
                    Thread.sleep(60L);
                }
                Assert.assertFalse(stillExists,
                        "ADV3-05: Pre-existing detached rog-desk-* orphan must be reaped immediately on daemon attach");
            }

            // ADV3-02: Verify subscribeWithTailReplayOutcome sets truncated=false for <=256 KiB and truncated=true for >256 KiB
            io.shafthq.rogterm.core.SessionSummary sSmall =
                    pty.startSession("small-pty", "/tmp", 80, 24, "/bin/sh", "PTY", false);
            pty.sendInput(sSmall.sessionId(), "echo hello_adv3\n".getBytes(StandardCharsets.UTF_8));
            Thread.sleep(150L);
            java.util.concurrent.atomic.AtomicBoolean smallPartialFlag = new java.util.concurrent.atomic.AtomicBoolean(true);
            PtySessionManager.SubscribeReplayOutcome smallOut = pty.subscribeWithTailReplayOutcome(
                    sSmall.sessionId(),
                    PtySessionManager.INITIAL_TAIL_REPLAY_BYTES,
                    new PtySessionManager.SessionOutputListener() {
                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {}

                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
                            if (isReplay) {
                                smallPartialFlag.set(partialReplay);
                            }
                        }
                    });
            Assert.assertTrue(smallOut.subscribed());
            Assert.assertFalse(smallOut.truncated(), "ADV3-02: Small <=256 KiB history must NOT be marked truncated");
            Assert.assertFalse(smallPartialFlag.get(), "ADV3-02: Small replay chunk must carry partialReplay=false");

            java.util.concurrent.atomic.AtomicBoolean cappedPartialFlag = new java.util.concurrent.atomic.AtomicBoolean(false);
            PtySessionManager.SubscribeReplayOutcome cappedOut = pty.subscribeWithTailReplayOutcome(
                    sSmall.sessionId(),
                    4, // cap to 4 bytes so history > maxReplayBytes
                    new PtySessionManager.SessionOutputListener() {
                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {}

                        @Override
                        public void onOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
                            if (isReplay) {
                                cappedPartialFlag.set(partialReplay);
                            }
                        }
                    });
            Assert.assertTrue(cappedOut.truncated(), "ADV3-02: Capped history > maxReplayBytes MUST be marked truncated");
            Assert.assertTrue(cappedPartialFlag.get(), "ADV3-02: Capped replay chunk must carry partialReplay=true");
        } finally {
            new ProcessBuilder("tmux", "-L", sock, "kill-server").start().waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
        }
    }
}
