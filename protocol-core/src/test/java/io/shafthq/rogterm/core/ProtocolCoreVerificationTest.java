package io.shafthq.rogterm.core;

import org.testng.annotations.Test;

import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledSpan;
import io.shafthq.rogterm.core.LockHashEngine.LockVerdict;
import io.shafthq.rogterm.core.WireCodec.ReplayWindowValidator;
import io.shafthq.rogterm.core.WireCodec.ReplayWindowValidator.Direction;
import io.shafthq.rogterm.core.WireFrame.SessionSummary;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/**
 * Comprehensive zero-dependency unit and negative-security verification suite for {@code io.shafthq.rogterm.core}.
 */
public final class ProtocolCoreVerificationTest {

    @Test
    public void runFullProtocolCoreSuite() throws Exception {
        main(new String[0]);
    }


    private static int passed = 0;
    private static int failed = 0;

    private ProtocolCoreVerificationTest() {
    }

    public static void main(String[] args) throws Exception {
        System.out.println("=== ROG-Term protocol-core (Java 17 / Android API 29-35) Verification Suite ===");

        runTest("MacNormalizer: valid colon/hyphen normalization & whitespace trim",
                ProtocolCoreVerificationTest::testMacNormalizerValid);
        runTest("MacNormalizer: rejects null, malformed, mixed, zero, broadcast, and Android dummy MACs",
                ProtocolCoreVerificationTest::testMacNormalizerRejections);
        runTest("LockHashEngine: PBKDF2-HMAC-SHA256 (210,000 iter) & constant-time LockVerdict",
                ProtocolCoreVerificationTest::testLockHashEnginePbkdf2);
        runTest("LockHashEngine: HMAC-SHA256 RFC 4231 vector & constant-time verification",
                ProtocolCoreVerificationTest::testLockHashEngineHmac);
        runTest("PinnedMtlsFactory: EC P-256 keytool generation, TLSv1.3 AEAD mTLS handshake & rogue/expired cert rejection",
                ProtocolCoreVerificationTest::testPinnedMtlsEndToEnd);
        runTest("WireCodec & WireFrame: RFC 8259 escaping, Base64 binary payloads, forward-compat & malformed JSON rejection",
                ProtocolCoreVerificationTest::testWireCodecRoundTripAndValidation);
        runTest("ReplayWindowValidator: +-60s AUTH_HELLO clock skew & strictly increasing per-direction seq",
                ProtocolCoreVerificationTest::testReplayWindowValidator);
        runTest("AnsiTerminalBuffer: 24-bit TrueColor, xterm-256color, SGR inverse/dim/reset & half-blocks",
                ProtocolCoreVerificationTest::testAnsiSgrAndColors);
        runTest("AnsiTerminalBuffer: \\r progress bar overwrite, EL/ED erase modes, tabs, backspace & ring eviction",
                ProtocolCoreVerificationTest::testAnsiProgressBarAndControlCodes);
        runTest("AnsiTerminalBuffer: 1-byte chunked UTF-8 multibyte + split CSI/OSC window title streaming",
                ProtocolCoreVerificationTest::testAnsiSingleByteChunkedStreamingAndBubbles);
        runTest("AnsiTerminalBuffer: 2D Ink/agy sticky HUD (DECSTBM + CUP + CUU + ED 0 + ?2026h + clear)",
                ProtocolCoreVerificationTest::testAnsiInteractiveTuiStickyHudAndInkSpinner);
        runTest("AnsiTerminalBuffer: VT100 LNM (bare \\n cud1 column-preserving LF vs CSI 20h/20l)",
                ProtocolCoreVerificationTest::testAnsiVt100BareLfAndLnmModes);
        runTest("AnsiTerminalBuffer: DECAWM (?7h/?7l) + pendingWrap (xenl) + 54-col bash readline UP/DOWN",
                ProtocolCoreVerificationTest::testAnsiDecawmPendingWrapAndBashReadlineHistory);
        runTest("AnsiTerminalBuffer: Unicode wcwidth (2-cell CJK/Hangul/Emoji, 0-cell combining/ZWJ & split healing)",
                ProtocolCoreVerificationTest::testAnsiUnicodeWcwidthAndWideCellHealing);
        runTest("AnsiTerminalBuffer: PDCA-2 bidirectional reflow, Kitty CSI guard, independent DECSC/1049, REP/CBT/DCS & Emoji ZWJ/VS16",
                ProtocolCoreVerificationTest::testAnsiPdca2ReflowKittyDecscEdRepDcsAndEmojiClusters);

        System.out.println("-------------------------------------------------------------------------------");
        System.out.printf("SUMMARY: %d passed, %d failed%n", passed, failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void runTest(String name, ThrowingRunnable body) {
        long t0 = System.nanoTime();
        try {
            body.run();
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
            passed++;
            System.out.printf("[PASS] (%d ms) %s%n", elapsedMs, name);
        } catch (Throwable t) {
            failed++;
            System.out.printf("[FAIL] %s -> %s: %s%n", name, t.getClass().getName(), t.getMessage());
            t.printStackTrace(System.out);
        }
    }

    private static void testMacNormalizerValid() {
        assertEquals("a4:b1:c2:d3:e4:f5", MacNormalizer.normalizeMac("A4:B1:C2:D3:E4:F5"), "Upper colon MAC");
        assertEquals("a4:b1:c2:d3:e4:f5", MacNormalizer.normalizeMac("a4-b1-c2-d3-e4-f5"), "Hyphen MAC");
        assertEquals("0c:9d:92:11:ab:ef", MacNormalizer.normalizeMac("  0C-9D-92-11-ab-EF \n"), "Trimmed mixed-case MAC");
    }

    private static void testMacNormalizerRejections() {
        List<String> invalidInputs = Arrays.asList(
                null,
                "",
                "   ",
                "00:00:00:00:00:00",
                "00-00-00-00-00-00",
                "ff:ff:ff:ff:ff:ff",
                "FF-FF-FF-FF-FF-FF",
                "02:00:00:00:00:00",
                "02-00-00-00-00-00",
                "a4:b1-c2:d3:e4:f5",
                "a4:b1:c2:d3:e4",
                "a4:b1:c2:d3:e4:f5:01",
                "a:b:c:d:e:f",
                "a4b1c2d3e4f5",
                "g4:b1:c2:d3:e4:f5",
                "a4:b1:c2:d3:e4:f!"
        );
        for (String bad : invalidInputs) {
            assertThrows(IllegalArgumentException.class, () -> MacNormalizer.normalizeMac(bad),
                    "Expected IllegalArgumentException for MAC=" + bad);
        }
    }

    private static void testLockHashEnginePbkdf2() {
        assertEquals(210_000, LockHashEngine.PBKDF2_ITERATIONS, "PBKDF2_ITERATIONS");

        String saltHex = "00112233445566778899aabbccddeeff";
        String payload = "rogterm:v1:a4:b1:c2:d3:e4:f5:secret-passphrase-🚀";
        String hash1 = LockHashEngine.computeSaltedHashHex(saltHex, payload);
        String hash2 = LockHashEngine.computeSaltedHashHex(saltHex.toUpperCase(), payload);

        assertEquals(64, hash1.length(), "256-bit hex length");
        assertEquals(hash1, hash2, "Case-insensitive saltHex must produce identical lowercase digest");

        String differentSaltHash = LockHashEngine.computeSaltedHashHex("ffeeddccbbaa99887766554433221100", payload);
        assertTrue(!hash1.equals(differentSaltHash), "Different salt must alter PBKDF2 digest");

        LockVerdict ok = LockHashEngine.verifyConstantTime(saltHex, payload, hash1);
        assertTrue(ok instanceof LockVerdict.Verified, "Expected LockVerdict.Verified");

        LockVerdict okUpper = LockHashEngine.verifyConstantTime(saltHex, payload, hash1.toUpperCase());
        assertTrue(okUpper instanceof LockVerdict.Verified, "Expected LockVerdict.Verified on upper expected hex");

        LockVerdict wrongSecret = LockHashEngine.verifyConstantTime(saltHex, payload + "x", hash1);
        assertTrue(wrongSecret instanceof LockVerdict.Rejected, "Expected Rejected on tampered payload");
        assertEquals("HASH_MISMATCH", ((LockVerdict.Rejected) wrongSecret).code(), "Rejection code");

        LockVerdict badHex = LockHashEngine.verifyConstantTime(saltHex, payload, "zz" + hash1.substring(2));
        assertTrue(badHex instanceof LockVerdict.Rejected, "Expected Rejected on malformed hex");
        assertEquals("MALFORMED_EXPECTED_HASH", ((LockVerdict.Rejected) badHex).code(), "Malformed hex code");

        LockVerdict shortHex = LockHashEngine.verifyConstantTime(saltHex, payload, "abcd");
        assertTrue(shortHex instanceof LockVerdict.Rejected, "Expected Rejected on short hash");
        assertEquals("INVALID_HASH_LENGTH", ((LockVerdict.Rejected) shortHex).code(), "Short hash code");
    }

    private static void testLockHashEngineHmac() {
        // RFC 4231 Test Case 2
        byte[] key = "Jefe".getBytes(StandardCharsets.UTF_8);
        String msg = "what do ya want for nothing?";
        String expectedRfc4231 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

        String actual = LockHashEngine.computeHmacHex(key, msg);
        assertEquals(expectedRfc4231, actual, "RFC 4231 HMAC-SHA256 vector");
        assertTrue(LockHashEngine.verifyHmacConstantTime(key, msg, expectedRfc4231), "Valid HMAC must verify");
        assertTrue(LockHashEngine.verifyHmacConstantTime(key, msg, expectedRfc4231.toUpperCase()), "Upper HMAC hex");
        assertTrue(!LockHashEngine.verifyHmacConstantTime(key, msg + "!", expectedRfc4231), "Tampered message");
        assertTrue(!LockHashEngine.verifyHmacConstantTime(key, msg, "00".repeat(32)), "Wrong HMAC tag");
        assertTrue(!LockHashEngine.verifyHmacConstantTime(key, msg, "not-hex"), "Malformed HMAC tag");
    }

    private static void testPinnedMtlsEndToEnd() throws Exception {
        Path tempDir = Files.createTempDirectory("rogterm-mtls-test-");
        char[] password = "changeit-rogterm-test".toCharArray();
        try {
            Path serverP12 = tempDir.resolve("rog-server.p12");
            Path clientP12 = tempDir.resolve("android-client.p12");
            Path rogueP12 = tempDir.resolve("rogue-attacker.p12");
            Path expiredP12 = tempDir.resolve("expired-client.p12");

            generateEcP256KeyStore(serverP12, "rog-server", "CN=rog-daemon,O=ShaftHQ", password, null, 365);
            generateEcP256KeyStore(clientP12, "android-client", "CN=rog-android,O=ShaftHQ", password, null, 365);
            generateEcP256KeyStore(rogueP12, "rogue-attacker", "CN=rogue-attacker,O=Evil", password, null, 365);
            generateEcP256KeyStore(expiredP12, "expired-client", "CN=expired-android,O=ShaftHQ", password, "-10d", 1);

            KeyStore serverKs = loadPkcs12(serverP12, password);
            KeyStore clientKs = loadPkcs12(clientP12, password);
            KeyStore rogueKs = loadPkcs12(rogueP12, password);
            KeyStore expiredKs = loadPkcs12(expiredP12, password);

            String serverSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                    (X509Certificate) serverKs.getCertificate("rog-server"));
            String clientSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                    (X509Certificate) clientKs.getCertificate("android-client"));
            String rogueSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                    (X509Certificate) rogueKs.getCertificate("rogue-attacker"));
            String expiredSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                    (X509Certificate) expiredKs.getCertificate("expired-client"));

            assertEquals(64, serverSpki.length(), "Server SPKI SHA-256 hex length");
            assertEquals(64, clientSpki.length(), "Client SPKI SHA-256 hex length");
            assertTrue(!serverSpki.equals(clientSpki) && !clientSpki.equals(rogueSpki), "Distinct SPKI pins");

            SSLContext serverCtx = PinnedMtlsFactory.createPinnedSslContext(serverKs, password, clientSpki);
            SSLContext validClientCtx = PinnedMtlsFactory.createPinnedSslContext(clientKs, password, serverSpki);

            // 1. Positive loopback mTLS TLSv1.3 handshake + encrypted WireFrame exchange
            try (SSLServerSocket serverSocket = (SSLServerSocket) serverCtx.getServerSocketFactory()
                    .createServerSocket(0, 8, InetAddress.getLoopbackAddress())) {
                PinnedMtlsFactory.hardenServerSocket(serverSocket);
                assertTrue(serverSocket.getNeedClientAuth(), "Server must enforce needClientAuth");
                assertEquals(List.of("TLSv1.3"), Arrays.asList(serverSocket.getEnabledProtocols()), "TLSv1.3 only");

                int port = serverSocket.getLocalPort();
                AtomicReference<Throwable> serverError = new AtomicReference<>();
                CountDownLatch serverDone = new CountDownLatch(1);

                Thread acceptThread = new Thread(() -> {
                    try (SSLSocket accepted = (SSLSocket) serverSocket.accept()) {
                        accepted.setSoTimeout(5_000);
                        accepted.startHandshake();
                        BufferedReader reader = new BufferedReader(
                                new InputStreamReader(accepted.getInputStream(), StandardCharsets.UTF_8));
                        String inboundJson = reader.readLine();
                        WireFrame hello = WireCodec.decode(inboundJson);
                        assertEquals(WireFrame.AUTH_HELLO, hello.type(), "Server received AUTH_HELLO");

                        WireFrame authOk = WireFrame.ofFields(
                                WireFrame.AUTH_OK, 1L, 1_796_900_000_000L, Map.of("status", "VERIFIED"));
                        OutputStream out = accepted.getOutputStream();
                        out.write(WireCodec.encodeLineBytes(authOk));
                        out.flush();
                    } catch (Throwable t) {
                        serverError.set(t);
                    } finally {
                        serverDone.countDown();
                    }
                }, "mtls-positive-server");
                acceptThread.start();

                try (SSLSocket clientSocket = (SSLSocket) validClientCtx.getSocketFactory()
                        .createSocket(InetAddress.getLoopbackAddress(), port)) {
                    clientSocket.setSoTimeout(5_000);
                    PinnedMtlsFactory.hardenClientSocket(clientSocket);
                    clientSocket.startHandshake();

                    SSLSession session = clientSocket.getSession();
                    assertEquals("TLSv1.3", session.getProtocol(), "Negotiated TLSv1.3");
                    Set<String> allowedAead = Set.of(
                            "TLS_AES_256_GCM_SHA384",
                            "TLS_CHACHA20_POLY1305_SHA256",
                            "TLS_AES_128_GCM_SHA256"
                    );
                    assertTrue(allowedAead.contains(session.getCipherSuite()),
                            "Negotiated AEAD cipher suite: " + session.getCipherSuite());

                    WireFrame hello = WireFrame.ofFields(
                            WireFrame.AUTH_HELLO, 1L, 1_796_900_000_000L, Map.of("mac", "a4:b1:c2:d3:e4:f5"));
                    clientSocket.getOutputStream().write(WireCodec.encodeLineBytes(hello));
                    clientSocket.getOutputStream().flush();

                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(clientSocket.getInputStream(), StandardCharsets.UTF_8));
                    WireFrame reply = WireCodec.decode(reader.readLine());
                    assertEquals(WireFrame.AUTH_OK, reply.type(), "Client received AUTH_OK");
                    assertEquals("VERIFIED", reply.fields().get("status"), "AUTH_OK status field");
                }

                assertTrue(serverDone.await(5, TimeUnit.SECONDS), "Server thread completion");
                if (serverError.get() != null) {
                    throw new AssertionError("Server thread threw error", serverError.get());
                }
            }

            // 2. Negative mTLS test: Rogue client certificate rejected by server SPKI pin
            SSLContext rogueClientCtx = PinnedMtlsFactory.createPinnedSslContext(rogueKs, password, serverSpki);
            assertMtlsHandshakeRejected(serverCtx, rogueClientCtx, "Rogue client SPKI must be rejected");

            // 3. Negative mTLS test: Rogue server certificate (MITM) rejected by client SPKI pin
            SSLContext rogueServerCtx = PinnedMtlsFactory.createPinnedSslContext(rogueKs, password, clientSpki);
            assertMtlsHandshakeRejected(rogueServerCtx, validClientCtx, "Rogue server SPKI must be rejected");

            // 4. Negative mTLS test: Expired client certificate rejected even when SPKI matches pin
            SSLContext serverPinningExpiredCtx = PinnedMtlsFactory.createPinnedSslContext(serverKs, password, expiredSpki);
            SSLContext expiredClientCtx = PinnedMtlsFactory.createPinnedSslContext(expiredKs, password, serverSpki);
            assertMtlsHandshakeRejected(serverPinningExpiredCtx, expiredClientCtx,
                    "Expired peer certificate must be rejected by checkValidity()");
        } finally {
            try (var stream = Files.list(tempDir)) {
                stream.forEach(p -> {
                    try {
                        Files.deleteIfExists(p);
                    } catch (IOException ignored) {
                    }
                });
            }
            Files.deleteIfExists(tempDir);
        }
    }

    private static void assertMtlsHandshakeRejected(
            SSLContext serverCtx,
            SSLContext clientCtx,
            String description
    ) throws Exception {
        try (SSLServerSocket serverSocket = (SSLServerSocket) serverCtx.getServerSocketFactory()
                .createServerSocket(0, 8, InetAddress.getLoopbackAddress())) {
            PinnedMtlsFactory.hardenServerSocket(serverSocket);
            int port = serverSocket.getLocalPort();

            AtomicReference<Boolean> serverFailed = new AtomicReference<>(false);
            CountDownLatch done = new CountDownLatch(1);
            Thread serverThread = new Thread(() -> {
                try (SSLSocket accepted = (SSLSocket) serverSocket.accept()) {
                    accepted.setSoTimeout(5_000);
                    accepted.startHandshake();
                    // In TLS 1.3 post-handshake client CertificateVerify arrives before first application read
                    int b = accepted.getInputStream().read();
                    if (b == -1) {
                        serverFailed.set(true);
                    }
                } catch (IOException expected) {
                    serverFailed.set(true);
                } finally {
                    done.countDown();
                }
            }, "mtls-negative-server");
            serverThread.start();

            boolean clientFailed = false;
            try (SSLSocket clientSocket = (SSLSocket) clientCtx.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), port)) {
                clientSocket.setSoTimeout(5_000);
                PinnedMtlsFactory.hardenClientSocket(clientSocket);
                clientSocket.startHandshake();
                clientSocket.getOutputStream().write(new byte[]{0x01});
                clientSocket.getOutputStream().flush();
                int r = clientSocket.getInputStream().read();
                if (r == -1) {
                    clientFailed = true;
                }
            } catch (SSLHandshakeException expected) {
                clientFailed = true;
            } catch (IOException expected) {
                clientFailed = true;
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "Negative mTLS server thread finished");
            assertTrue(clientFailed || serverFailed.get(), description);
        }
    }

    private static void generateEcP256KeyStore(
            Path keystorePath,
            String alias,
            String dname,
            char[] password,
            String startDateOrNull,
            int validityDays
    ) throws Exception {
        List<String> cmd = new ArrayList<>(Arrays.asList(
                "keytool",
                "-genkeypair",
                "-alias", alias,
                "-keyalg", "EC",
                "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-storetype", "PKCS12",
                "-keystore", keystorePath.toString(),
                "-storepass", new String(password),
                "-keypass", new String(password),
                "-dname", dname,
                "-validity", Integer.toString(validityDays)
        ));
        if (startDateOrNull != null) {
            cmd.add("-startdate");
            cmd.add(startDateOrNull);
        }
        Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String output = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = proc.waitFor();
        if (exit != 0) {
            throw new IllegalStateException("keytool exited with " + exit + ": " + output);
        }
    }

    private static KeyStore loadPkcs12(Path path, char[] password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        return ks;
    }

    private static void testWireCodecRoundTripAndValidation() {
        assertEquals(12, WireFrame.ALL_FRAME_TYPES.size(), "All 12 protocol frame types registered");

        byte[] rawPtyChunk = new byte[256];
        for (int i = 0; i < 256; i++) {
            rawPtyChunk[i] = (byte) i;
        }
        String b64 = WireCodec.encodeBinaryBase64(rawPtyChunk);
        assertTrue(Arrays.equals(rawPtyChunk, WireCodec.decodeBinaryBase64(b64)), "Base64 binary round-trip");

        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("payloadB64", b64);
        fields.put("trickyJson", "Quotes:\" Backslash:\\ Controls:\b\f\n\r\t\u0000\u001f Unicode:▀▄█ محطة 🚀");

        List<SessionSummary> sessions = List.of(
                new SessionSummary("sess-1", "ChaosEngine Build", "/home/dev/workspace", "tmux",
                        true, 0, "[##########] 100% ✅", 1_796_900_000_123L),
                new SessionSummary("sess-2", "SHAFT TestNG", "/workspace/shaft", "pty",
                        false, 130, "SIGINT\treceived", 1_796_899_500_000L)
        );

        WireFrame original = new WireFrame(WireFrame.SESSION_LIST, 42L, 1_796_900_050_000L, fields, sessions);
        String json = WireCodec.encode(original);
        assertTrue(!json.contains("\n") && !json.contains("\r"), "Encoded WireFrame must be single-line NDJSON safe");

        WireFrame decoded = WireCodec.decode(json);
        assertEquals(original, decoded, "Full WireFrame + SessionSummary lossless round-trip");

        // Reordered keys + unknown future fields + unicode-hex surrogate pair escapes
        String forwardCompatJson = """
                {
                  "futureObj": {"nested": [1, true, null, -3.14e+2]},
                  "timestampMs": 1796900000000,
                  "fields": {"emoji": "\\uD83D\\uDE80", "slash": "\\/"},
                  "seq": 7,
                  "type": "SESSION_OUTPUT",
                  "sessions": null
                }
                """;
        WireFrame fcFrame = WireCodec.decode(forwardCompatJson);
        assertEquals(WireFrame.SESSION_OUTPUT, fcFrame.type(), "Reordered type");
        assertEquals(7L, fcFrame.seq(), "Reordered seq");
        assertEquals("🚀", fcFrame.fields().get("emoji"), "Decoded UTF-16 surrogate escape");
        assertEquals("/", fcFrame.fields().get("slash"), "Decoded escaped solidus");
        assertTrue(fcFrame.sessions().isEmpty(), "Null sessions decoded to empty list");

        // Malformed JSON rejections
        List<String> malformedJsons = List.of(
                "",
                "{}",
                "{\"type\":\"PING\",\"seq\":01,\"timestampMs\":1}",
                "{\"type\":\"PING\",\"seq\":1,\"timestampMs\":1} trailing",
                "{\"type\":\"PING\n\",\"seq\":1,\"timestampMs\":1}",
                "{\"type\":\"PING\",\"seq\":1}",
                "{\"type\":\"\\x41\",\"seq\":1,\"timestampMs\":1}"
        );
        for (String badJson : malformedJsons) {
            assertThrows(IllegalArgumentException.class, () -> WireCodec.decode(badJson),
                    "Expected decode rejection for JSON: " + badJson);
        }
    }

    private static void testReplayWindowValidator() {
        long now = 1_796_900_000_000L;
        ReplayWindowValidator validator = new ReplayWindowValidator();

        // Reject AUTH_HELLO outside +-60_000 ms skew before accepting any seq
        WireFrame tooOldHello = WireFrame.ofFields(WireFrame.AUTH_HELLO, 1L, now - 60_001L, Map.of());
        assertThrows(SecurityException.class, () -> validator.validate(tooOldHello, now), "Past clock skew > 60s");

        WireFrame tooFutureHello = WireFrame.ofFields(WireFrame.AUTH_HELLO, 1L, now + 60_001L, Map.of());
        assertThrows(SecurityException.class, () -> validator.validate(tooFutureHello, now), "Future clock skew > 60s");

        // Negative seq rejection
        WireFrame negSeq = WireFrame.ofFields(WireFrame.PING, -1L, now, Map.of());
        assertThrows(SecurityException.class, () -> validator.validate(negSeq, now), "Negative seq rejected");

        // Exact +60_000 ms boundary AUTH_HELLO succeeds and records seq=1 for CLIENT_TO_SERVER
        WireFrame validHello = WireFrame.ofFields(WireFrame.AUTH_HELLO, 1L, now + 60_000L, Map.of());
        validator.validate(Direction.CLIENT_TO_SERVER, validHello, now);
        assertEquals(1L, validator.lastAcceptedSeq(Direction.CLIENT_TO_SERVER), "Client lastAcceptedSeq=1");

        // Replay of seq=1 in CLIENT_TO_SERVER fails
        WireFrame replay1 = WireFrame.ofFields(WireFrame.PING, 1L, now, Map.of());
        assertThrows(SecurityException.class,
                () -> validator.validate(Direction.CLIENT_TO_SERVER, replay1, now),
                "Duplicate seq=1 rejected");

        // SERVER_TO_CLIENT maintains independent monotonic sequence window starting at seq=1
        WireFrame serverAuthOk = WireFrame.ofFields(WireFrame.AUTH_OK, 1L, now, Map.of());
        validator.validate(Direction.SERVER_TO_CLIENT, serverAuthOk, now);
        assertEquals(1L, validator.lastAcceptedSeq(Direction.SERVER_TO_CLIENT), "Server lastAcceptedSeq=1");

        // Advance CLIENT_TO_SERVER to seq=5, then verify out-of-order seq=3 is rejected
        validator.validate(Direction.CLIENT_TO_SERVER,
                WireFrame.ofFields(WireFrame.SESSION_INPUT, 5L, now, Map.of()), now);
        assertThrows(SecurityException.class,
                () -> validator.validate(Direction.CLIENT_TO_SERVER,
                        WireFrame.ofFields(WireFrame.SESSION_INPUT, 3L, now, Map.of()), now),
                "Out-of-order seq=3 < 5 rejected");
    }

    private static void testAnsiSgrAndColors() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer();
        String ansi = "\033[1;2;3;4;9;38;2;255;128;64;48;5;235m▀▄█\033[22;23;24;29;7mINV\033[27;91;104mBRT\033[0mPLAIN\n";
        buf.feedBytes(ansi.getBytes(StandardCharsets.UTF_8));

        List<StyledLine> lines = buf.snapshotLines();
        assertEquals(1, lines.size(), "Single committed line");
        List<StyledSpan> spans = lines.get(0).spans();
        assertEquals(4, spans.size(), "Four distinct styled spans");

        StyledSpan s0 = spans.get(0);
        assertEquals("▀▄█", s0.text(), "Unicode half-blocks & full-block preserved");
        assertEquals(0xFFFF8040, s0.fgArgb(), "24-bit TrueColor FG (255,128,64)");
        assertEquals(0xFF262626, s0.bgArgb(), "xterm-256 grayscale index 235 (0x262626)");
        assertTrue(s0.bold() && s0.dim() && s0.italic() && s0.underline() && s0.strikethrough(), "All SGR flags on");

        StyledSpan s1 = spans.get(1);
        assertEquals("INV", s1.text(), "Inverse span text");
        // SGR 7 swaps current fg (0xFFFF8040) and current bg (0xFF262626), and 22/23/24/29 cleared style flags
        assertEquals(0xFF262626, s1.fgArgb(), "Inverse swapped FG");
        assertEquals(0xFFFF8040, s1.bgArgb(), "Inverse swapped BG");
        assertTrue(!s1.bold() && !s1.dim() && !s1.italic() && !s1.underline() && !s1.strikethrough(),
                "Selective SGR 22/23/24/29 resets");

        StyledSpan s2 = spans.get(2);
        assertEquals("BRT", s2.text(), "Bright ANSI color span");
        assertEquals(0xFFFF0000, s2.fgArgb(), "SGR 91 bright red");
        assertEquals(0xFF5C5CFF, s2.bgArgb(), "SGR 104 bright blue");

        StyledSpan s3 = spans.get(3);
        assertEquals("PLAIN", s3.text(), "Reset span");
        assertEquals(AnsiTerminalBuffer.DEFAULT_FG_ARGB, s3.fgArgb(), "Reset default FG");
        assertEquals(AnsiTerminalBuffer.DEFAULT_BG_ARGB, s3.bgArgb(), "Reset default BG");
    }

    private static void testAnsiProgressBarAndControlCodes() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(4);

        // Simulate CLI progress bar rewriting active line via \r without newline
        buf.feedBytes("Building [##        ]  20%".getBytes(StandardCharsets.UTF_8));
        long initialActiveLineId = buf.snapshotLines().get(0).lineId();
        buf.feedBytes("\rBuilding [######    ]  60%".getBytes(StandardCharsets.UTF_8));
        buf.feedBytes("\rDone!\033[K".getBytes(StandardCharsets.UTF_8));

        assertEquals(1, buf.snapshotLines().size(), "In-place \\r keeps single active line");
        assertEquals(initialActiveLineId, buf.snapshotLines().get(0).lineId(), "Stable lineId across \\r updates");
        assertEquals("Done!", buf.plainTextPreview(), "\\r + ESC[K erased trailing progress bar suffix");

        // Test \b backspace overwrite and \t tab expansion on next PTY line (\r\n)
        buf.feedBytes("\r\nABX\bC\tZ\r\n".getBytes(StandardCharsets.UTF_8));
        assertEquals("Done!\nABC     Z", buf.plainTextPreview(), "Backspace + 8-col tab stop alignment");

        // Test ESC[1K (erase start to cursor) and ESC[2K (erase full line)
        buf.feedBytes("HELLO WORLD\r\033[3C\033[1K".getBytes(StandardCharsets.UTF_8));
        assertEquals("Done!\nABC     Z\n    O WORLD", buf.plainTextPreview(), "ESC[1K erases 0..cursor inclusive");
        buf.feedBytes("\033[2K\rCLEAN\r\n".getBytes(StandardCharsets.UTF_8));
        assertEquals("Done!\nABC     Z\nCLEAN", buf.plainTextPreview(), "ESC[2K clears active line");

        // Ring buffer maxLines=4 eviction check
        buf.feedBytes("L4\r\nL5\r\nL6\r\n".getBytes(StandardCharsets.UTF_8));
        assertEquals(4, buf.snapshotLines().size(), "Ring buffer bounded to maxLines=4");
        assertEquals("CLEAN\nL4\nL5\nL6", buf.plainTextPreview(), "Oldest lines evicted FIFO");

        // ESC[2J (ED 2) clears ONLY active screen in place while preserving historyLines (CLEAN) and cursor position
        buf.feedBytes("\033[2;3H\033[2JAFTER".getBytes(StandardCharsets.UTF_8));
        assertEquals(1, buf.cursorRow(), "ED 2 must preserve cursorRow");
        assertEquals(7, buf.cursorCol(), "ED 2 must preserve cursorCol (2 + 'AFTER'.length)");
        assertTrue(buf.plainTextPreview().contains("CLEAN") && !buf.plainTextPreview().contains("L5") && buf.plainTextPreview().contains("  AFTER"),
                "ED 2 must preserve scrollback history without pushing erased screen rows: " + buf.plainTextPreview());

        // ESC[H + ESC[2J + ESC[3J (CUP home + ED 2 + ED 3) clears screen + scrollback and homes cursor
        buf.feedBytes("\033[H\033[2J\033[3JFRESH".getBytes(StandardCharsets.UTF_8));
        assertEquals("FRESH", buf.plainTextPreview(), "CUP + ED 2 + ED 3 clears scrollback and homes cursor");
    }

    private static void testAnsiSingleByteChunkedStreamingAndBubbles() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer();
        buf.appendCommandBubble("chaosengine audit --live", "2026-12-10T14:26:41+02:00");

        String complexStream = "\033]0;ROG-Term: init\007"
                + "\033[38;2;88;166;255m🚀 محطة ▀▄█\033[0m\r\n"
                + "\033]2;ROG-Term: ready 🚀\033\\"
                + "Status: OK";
        byte[] raw = complexStream.getBytes(StandardCharsets.UTF_8);

        // Feed strictly 1 byte at a time to stress-test split UTF-8 codepoints and split CSI/OSC sequences
        for (byte b : raw) {
            buf.feedBytes(new byte[]{b});
        }

        assertEquals("ROG-Term: ready 🚀", buf.latestTitle(), "Split OSC 2 + ESC \\ terminator parsed");

        List<StyledLine> lines = buf.snapshotLines();
        assertEquals(3, lines.size(), "Command bubble + committed UTF-8 line + active status line");

        StyledLine bubble = lines.get(0);
        assertTrue(bubble.isCommandBubble(), "Line 0 is command bubble");
        assertEquals("2026-12-10T14:26:41+02:00", bubble.timestamp(), "Command bubble timestamp");
        assertEquals("chaosengine audit --live", bubble.plainText(), "Command bubble text");

        StyledLine utf8Line = lines.get(1);
        assertEquals("🚀 محطة ▀▄█", utf8Line.plainText(), "Zero U+FFFD corruption across 1-byte UTF-8 chunks");
        assertEquals(0xFF58A6FF, utf8Line.spans().get(0).fgArgb(), "Split TrueColor CSI preserved");

        StyledLine statusLine = lines.get(2);
        assertEquals("Status: OK", statusLine.plainText(), "Trailing active line preserved");
    }

    private static void testAnsiInteractiveTuiStickyHudAndInkSpinner() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 12, 20_000);

        // 1. Set DECSTBM scroll region rows 1..9 while pinning sticky ChaosEngine Plan HUD on rows 10..12
        buf.appendAnsi("\033[1;9r");
        buf.appendAnsi("\033[10;1H╭─ ChaosEngine Plan · Ready ─╮");
        buf.appendAnsi("\033[11;1H│ 0/0 done · Listening...    │");
        buf.appendAnsi("\033[12;1H╰─ auto · Gemini 4 Hydrogen ─╯");

        // 2. Stream 25 lines inside scroll region (rows 1..9) + update spinner in-place via CUP without splicing!
        buf.appendAnsi("\033[1;1H");
        for (int i = 1; i <= 25; i++) {
            buf.appendAnsi(String.format("STREAM_LOG_%02d\r\n", i));
            // In-place spinner update on sticky row 11 via ESC 7 / CUP / EL 2 / ESC 8
            buf.appendAnsi("\0337\033[11;1H\033[2K│ ⠿ Reading file... " + i + "k in │\0338");
        }

        // 3. Simulate Ink relative redraw (CUU 2 + CR + ED 0) inside synchronized ?2026h/?2026l block
        buf.appendAnsi("\033[?2026h\033[10;1H\033[0J╭─ ChaosEngine Plan · Active ╮\r\n│ 1/1 done · PR Ready        │\r\n╰─ auto · Gemini 4 Hydrogen ─╯\033[?2026l");

        String full = buf.plainTextPreview();
        // Verify all 25 streamed lines survived in scrollback + viewport without cropping
        for (int i = 1; i <= 25; i++) {
            String tok = String.format("STREAM_LOG_%02d", i);
            assertTrue(full.contains(tok), "Expected scrollback to preserve " + tok);
        }
        // Verify sticky HUD appears ONCE at the bottom (not duplicated 25 times!)
        int firstHud = full.indexOf("Gemini 4 Hydrogen");
        int lastHud = full.lastIndexOf("Gemini 4 Hydrogen");
        assertTrue(firstHud > 0 && firstHud == lastHud, "Sticky HUD must appear once in place, got:\n" + full);
        assertTrue(full.contains("1/1 done · PR Ready") && !full.contains("0/0 done"),
                "In-place ED 0 redraw must replace old sticky HUD cleanly");

        // 4. Verify `clear` (ESC[H ESC[2J ESC[3J) wipes screen + history cleanly
        buf.appendAnsi("\033[r\033[H\033[2J\033[3Jdev@workstation:~$ ");
        assertEquals("dev@workstation:~$ ", buf.plainTextPreview(), "clear sequence resets viewport cleanly");
    }

    private static void testAnsiVt100BareLfAndLnmModes() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 10, 200);
        assertTrue(!buf.lineFeedNewLineMode(), "Default VT100 LNM must be false (20l)");

        // In default LNM=false, bare \n (xterm cud1=^J) moves straight down 1 row keeping cursorCol unchanged
        buf.appendAnsi("PROMPT$ \nEDIT_AT_COL_8");
        List<StyledLine> lines = buf.snapshotLines();
        assertEquals(2, lines.size(), "Two rows after bare LF");
        assertEquals("PROMPT$ ", lines.get(0).plainText(), "Row 0 prompt intact");
        assertEquals("        EDIT_AT_COL_8", lines.get(1).plainText(), "Row 1 starts at col 8 after bare LF");

        // Enable LNM via CSI 20h -> bare \n now resets cursorCol = 0
        buf.clear();
        buf.appendAnsi("\033[20hLINE_A\nLINE_B\033[20l\nAT_COL_6");
        List<StyledLine> lnmLines = buf.snapshotLines();
        assertEquals(3, lnmLines.size(), "Three rows across CSI 20h -> CSI 20l transition");
        assertEquals("LINE_A", lnmLines.get(0).plainText(), "Row 0");
        assertEquals("LINE_B", lnmLines.get(1).plainText(), "Row 1 reset to col 0 under CSI 20h");
        assertEquals("      AT_COL_6", lnmLines.get(2).plainText(), "Row 2 preserved col 6 after CSI 20l");
    }

    private static void testAnsiDecawmPendingWrapAndBashReadlineHistory() {
        // 1. Exact column-width line followed by \r\n MUST NOT produce an extra blank row (xenl pendingWrap)
        AnsiTerminalBuffer wrapBuf = new AnsiTerminalBuffer(20, 10, 200);
        wrapBuf.appendAnsi("01234567890123456789\r\nNEXT_ROW");
        assertEquals("01234567890123456789\nNEXT_ROW", wrapBuf.plainTextPreview(),
                "Exact 20-char row + CRLF must eat pending wrap without blank line");

        // 2. Backspace & CUB from pendingWrap state must overwrite col 19 (cols - 1)
        wrapBuf.clear();
        wrapBuf.appendAnsi("01234567890123456789\bZ\r\n01234567890123456789\033[DY");
        assertEquals("0123456789012345678Z\n0123456789012345678Y", wrapBuf.plainTextPreview(),
                "BS and CUB 1 from pendingWrap overwrite last column cleanly");

        // 3. DECAWM OFF (?7l) clamps at right margin without wrapping; ?7h re-enables wrapping
        wrapBuf.clear();
        wrapBuf.appendAnsi("\033[?7l01234567890123456789OVER\033[?7h");
        assertEquals("0123456789012345678R", wrapBuf.plainTextPreview(),
                "DECAWM ?7l overwrites final column without wrapping");

        // 4. Replay exact real 54-col Linux bash readline byte stream from mobile client wrap regression
        AnsiTerminalBuffer rl = new AnsiTerminalBuffer(54, 24, 500);
        String prompt = "\033[01;32mdev@workstation-linux-host-node-01-alpha-server\033[00m:"
                + "\033[01;34m/home/dev/workspace/org-shafthq-web\033[00m$ ";
        rl.appendAnsi("HISTORY_TOP_SENTINEL_ALPHA\r\n");
        rl.appendAnsi("HISTORY_TOP_SENTINEL_BETA\r\n");
        rl.appendAnsi(prompt);

        // UP1: recall 47-char command (85 + 47 = 132 -> 2*54 + 24, spans 3 physical rows)
        rl.appendAnsi("~/rog-pocket-term-bin/install-rog-autostart.sh");
        // UP2: recall 77-char command (85 + 77 = 162 -> exact 3*54 + " \r" xenl wrap onto sub-row 3 col 0)
        rl.appendAnsi("\033[A" + "\033[C".repeat(8)
                + "unzip -o ~/Downloads/rog_pocket_term_rog_daemon_.zip -d ~/rog-pocket-term-bin \r");
        // DOWN1: climb 2 rows, CUF 31, write 24 chars wrapping onto sub-row 2 col 1, DCH 31, finish & clear sub-row 3
        rl.appendAnsi("\033[A\033[A" + "\033[C".repeat(31)
                + "~/rog-pocket-term-bin/in\033[31Pstall-rog-autostart.sh\r\n\r\033[K\033[A"
                + "\033[C".repeat(23));

        List<StyledLine> snap = rl.snapshotLines();
        assertEquals("HISTORY_TOP_SENTINEL_ALPHA", snap.get(0).plainText(), "Historical line 0 untouched");
        assertEquals("HISTORY_TOP_SENTINEL_BETA", snap.get(1).plainText(), "Historical line 1 untouched");
        assertEquals("dev@workstation-linux-host-node-01-alpha-server:/home/", snap.get(2).plainText(),
                "Wrapped prompt row 0 intact at 54 cols");
        assertEquals("dev/workspace/org-shafthq-web$ ~/rog-pocket-term-bin/i", snap.get(3).plainText(),
                "Wrapped prompt+cmd row 1 intact at 54 cols");
        assertEquals("nstall-rog-autostart.sh", snap.get(4).plainText(),
                "Wrapped cmd tail row 2 clean with zero leftover unzip fragments");
    }

    private static void testAnsiUnicodeWcwidthAndWideCellHealing() {
        assertEquals(2, AnsiTerminalBuffer.wcwidth('漢'), "CJK ideograph width=2");
        assertEquals(2, AnsiTerminalBuffer.wcwidth('한'), "Hangul syllable width=2");
        assertEquals(2, AnsiTerminalBuffer.wcwidth('Ａ'), "Fullwidth Latin width=2");
        assertEquals(2, AnsiTerminalBuffer.wcwidth(0x1F680), "Rocket emoji width=2");
        assertEquals(2, AnsiTerminalBuffer.wcwidth(0x2705), "Checkmark emoji width=2");
        assertEquals(0, AnsiTerminalBuffer.wcwidth(0xFE0F), "VS16 variation selector width=0");
        assertEquals(0, AnsiTerminalBuffer.wcwidth(0x200D), "ZWJ width=0");
        assertEquals(0, AnsiTerminalBuffer.wcwidth(0x0651), "Arabic shadda combining mark width=0");
        assertEquals(1, AnsiTerminalBuffer.wcwidth('م'), "Arabic base letter width=1");
        assertEquals(1, AnsiTerminalBuffer.wcwidth('╭'), "Box-drawing corner width=1");
        assertEquals(1, AnsiTerminalBuffer.wcwidth('⠿'), "Braille spinner width=1");

        // Wide character at odd boundary (col 19 of 20-col screen) must pad col 19 and wrap cleanly to next row col 0
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(20, 8, 100);
        buf.appendAnsi("1234567890123456789🚀OK");
        List<StyledLine> wrapped = buf.snapshotLines();
        assertEquals(2, wrapped.size(), "2-cell emoji at col 19 wraps onto row 1");
        assertEquals("1234567890123456789", wrapped.get(0).plainText(), "Row 0 stays 19 chars before wide wrap");
        assertEquals("🚀OK", wrapped.get(1).plainText(), "Row 1 starts with wide emoji + OK");
        assertEquals(4, buf.cursorCol(), "🚀 (2 cols) + O (1) + K (1) -> cursorCol == 4");

        // Overwriting right half (col 1) of a 2-cell wide glyph at cols 0..1 heals col 0 to a space
        buf.clear();
        buf.appendAnsi("漢字\r\033[CX");
        assertEquals(" X字", buf.plainTextPreview(), "Overwriting continuation cell heals lead wide cell to space");
        assertEquals(4, buf.snapshotLines().get(0).plainText().codePoints().map(AnsiTerminalBuffer::wcwidth).sum(),
                "Total rendered column width remains 4 after half-cell overwrite");
    }


    private static void testAnsiPdca2ReflowKittyDecscEdRepDcsAndEmojiClusters() {
        // 1. ADV1-02: Bidirectional horizontal reflow (180 -> 54 -> 140 -> 180) with cursor tracking
        AnsiTerminalBuffer reflowBuf = new AnsiTerminalBuffer(180, 24, 2_000);
        String longPromptAndCmd = "dev@dev-workstation-01:/working_dir/rog-pocket-term/android-app/src/main$ "
                + "git log --oneline --graph --decorate --all -n 25 --stat protocol-core";
        assertEquals(143, longPromptAndCmd.length(), "143-char active command line");
        reflowBuf.appendAnsi("HARD_HISTORY_HEADER\r\n");
        reflowBuf.appendAnsi(longPromptAndCmd);
        assertEquals(1, reflowBuf.cursorRow(), "Pre-resize cursorRow at 180 cols");
        assertEquals(143, reflowBuf.cursorCol(), "Pre-resize cursorCol at 180 cols");

        reflowBuf.resize(54, 24);
        List<StyledLine> snap54 = reflowBuf.snapshotLines();
        for (StyledLine sl : snap54) {
            assertTrue(sl.plainText().length() <= 54, "Reflowed 54-col line exceeded 54 chars: " + sl.plainText());
        }
        assertEquals(4, snap54.size(), "1 hard line + 3 soft-wrapped 54-col rows");
        assertTrue(!snap54.get(0).softWrapped() && snap54.get(1).softWrapped()
                && snap54.get(2).softWrapped() && !snap54.get(3).softWrapped(),
                "Expected softWrapped flags [false, true, true, false]");
        assertEquals(3, reflowBuf.cursorRow(), "Reflowed cursorRow = 1 + (143 / 54) = 3");
        assertEquals(35, reflowBuf.cursorCol(), "Reflowed cursorCol = 143 % 54 = 35");

        reflowBuf.resize(140, 20);
        List<StyledLine> snap140 = reflowBuf.snapshotLines();
        assertEquals(3, snap140.size(), "1 hard line + 2 soft-wrapped 140-col rows (140 + 3)");
        assertEquals(2, reflowBuf.cursorRow(), "Reflowed cursorRow at 140 cols");
        assertEquals(3, reflowBuf.cursorCol(), "Reflowed cursorCol at 140 cols");

        reflowBuf.resize(180, 24);
        List<StyledLine> snap180 = reflowBuf.snapshotLines();
        assertEquals(2, snap180.size(), "Unwrapped back to 2 single rows at 180 cols");
        assertEquals(longPromptAndCmd, snap180.get(1).plainText(), "Lossless 180->54->140->180 round-trip");
        assertEquals(1, reflowBuf.cursorRow(), "Restored cursorRow=1 at 180 cols");
        assertEquals(143, reflowBuf.cursorCol(), "Restored cursorCol=143 at 180 cols");

        // 2. ADV1-04: Kitty keyboard protocol (CSI > 1 u / CSI < u / CSI = 1 u) & intermediate CSI (CSI 2 q / CSI 4 @)
        AnsiTerminalBuffer kitty = new AnsiTerminalBuffer(54, 10, 100);
        kitty.appendAnsi("row0\r\nrog$ \033[>1u\033[2 qhello\033[<u\033[=1u\033[4 @!");
        assertEquals("row0\nrog$ hello!", kitty.plainTextPreview(), "Kitty & intermediate CSI must not clobber cursor");
        assertEquals(1, kitty.cursorRow(), "Kitty cursorRow=1");
        assertEquals(11, kitty.cursorCol(), "Kitty cursorCol=11");

        // 3. ADV1-06: Independent primary vs alt-screen DECSC & ?1049h/?1049l cursor+SGR slots
        AnsiTerminalBuffer alt = new AnsiTerminalBuffer(54, 15, 100);
        alt.appendAnsi("PRIMARY_LINE_1\r\nPRIMARY_PROMPT> "
                + "\033[?1049h\033[10;40H\033[7mTUI_STATUS\0337\033[1;1HTUI_TOP\033[?1049lls -la");
        assertEquals("PRIMARY_LINE_1\nPRIMARY_PROMPT> ls -la", alt.plainTextPreview(),
                "Alt-screen DECSC must never clobber ?1049l primary cursor or SGR");
        assertEquals(1, alt.cursorRow(), "Restored primary cursorRow=1");
        assertEquals(22, alt.cursorCol(), "Restored primary cursorCol=22");
        List<StyledSpan> promptSpans = alt.snapshotLines().get(1).spans();
        assertEquals(AnsiTerminalBuffer.DEFAULT_FG_ARGB, promptSpans.get(promptSpans.size() - 1).fgArgb(),
                "Alt-screen inverse SGR must not leak into primary screen after ?1049l");

        // 4. ADV1-07: REP (CSI b), CBT (CSI Z), CHT (CSI I), DCS/APC/PM/SOS/ESC k string ignore, ?25l/?25h & StyledLine equals
        AnsiTerminalBuffer tui = new AnsiTerminalBuffer(54, 10, 100);
        assertTrue(tui.cursorVisible(), "Cursor visible by default (?25h)");
        tui.appendAnsi("\033[?25lBOX: -\033[10bEND\r\nA\033[2IB\033[2ZC\r\n"
                + "BEFORE\033P+q544e\033\\MID\033_Ga=q,i=1;\033\\\033^PM\033\\\033XSOS\033\\\033kTITLE\033\\AFTER\033[?25h");
        assertTrue(tui.cursorVisible(), "Cursor re-enabled by ?25h");
        List<StyledLine> tuiLines = tui.snapshotLines();
        assertEquals("BOX: -----------END", tuiLines.get(0).plainText(), "ECMA-48 REP (CSI 10 b)");
        assertEquals("A       C       B", tuiLines.get(1).plainText(), "CHT (CSI 2 I -> col 16) + CBT (CSI Z -> col 8)");
        assertEquals("BEFOREMIDAFTER", tuiLines.get(2).plainText(), "DCS/APC/PM/SOS/ESC k payloads suppressed");
        StyledLine copyLine0 = new StyledLine(tuiLines.get(0).lineId(), tuiLines.get(0).spans(), false, "", tuiLines.get(0).softWrapped());
        assertEquals(tuiLines.get(0), copyLine0, "StyledLine value equality for LruCache");
        assertEquals(tuiLines.get(0).hashCode(), copyLine0.hashCode(), "StyledLine value hashCode for LruCache");

        // 5. ADV1-11: Emoji ZWJ, Regional Indicator Flags, Fitzpatrick Skin-Tone, & VS16 presentation widening
        for (String cluster : List.of("👨‍💻", "🏳️‍🌈", "👋🏽", "🇪🇬", "⚠️", "❤️")) {
            AnsiTerminalBuffer eb = new AnsiTerminalBuffer(54, 6, 50);
            eb.appendAnsi(cluster + "|END");
            assertEquals(cluster + "|END", eb.plainTextPreview(), "Grapheme text preserved for " + cluster);
            assertEquals(6, eb.cursorCol(), "2-cell emoji cluster + '|END' (4) must place cursor at col 6 for " + cluster);
        }

        // 6. ADV1-01: resetForReplay clears history, exits alt-screen, and discards partial CSI/UTF-8 state
        ebResetCheck();
        testCycle3AdversarialVt100AndPerfGates();
    }

    private static void testCycle3AdversarialVt100AndPerfGates() {
        AnsiTerminalBuffer cb = new AnsiTerminalBuffer(80, 24, 1000);
        cb.appendAnsi("\033[10;1H\033[2mDIM_HINT\033[0m");
        List<StyledLine> snapA = cb.snapshotLines();
        StyledLine untouchedRow3A = snapA.get(3);
        assertEquals(-4L, untouchedRow3A.lineId(), "ADV2-12.2: untouched row r=3 must have stable negative ID -(r+1)");
        assertEquals(8, snapA.get(9).cursorCol(), "TC-ADV2-06: ?25h active cursor row must expose cursorCol=8");
        assertTrue(snapA.get(9).spans().get(0).dim(), "TC-ADV2-06: SGR 2 dim flag preserved on StyledSpan");
        cb.appendAnsi("\033[1;1HTOP");
        List<StyledLine> snapB = cb.snapshotLines();
        assertEquals(untouchedRow3A, snapB.get(3), "ADV2-12.2: untouched row must be equal across frames for LruCache");
        assertEquals(-1, snapB.get(9).cursorCol(), "TC-ADV2-06: old cursor row invalidated to cursorCol=-1 when cursor moves");
        assertEquals(3, snapB.get(0).cursorCol(), "TC-ADV2-06: new cursor row exposes cursorCol=3");
        cb.appendAnsi("\033[?25l");
        assertEquals(-1, cb.snapshotLines().get(0).cursorCol(), "TC-ADV2-06: ?25l hides cursor cleanly");

        String c1 = "dev@workstation:~/repo$ echo " + "A".repeat(120) + "\r\ndev@workstation:~/repo$ git status --porcelain";
        String c2 = "\r\033[Kdev@workstation:~/repo$ agy";
        AnsiTerminalBuffer clean = new AnsiTerminalBuffer(180, 44, 5000);
        clean.appendAnsi(c1);
        clean.appendAnsi(c2);
        clean.resize(54, 34);
        AnsiTerminalBuffer deferred = new AnsiTerminalBuffer(54, 34, 5000);
        deferred.resetForReplay(180, 44);
        deferred.appendAnsi(c1);
        deferred.appendAnsi(c2);
        deferred.resize(54, 34);
        assertEquals(clean.plainTextPreview(), deferred.plainTextPreview(), "TC-ADV2-07: post-replay resize must equal clean oracle");

        AnsiTerminalBuffer hud = new AnsiTerminalBuffer(180, 24, 5000);
        hud.appendAnsi("\033[21;1H" + "=".repeat(170));
        hud.appendAnsi("\033[22;1HChaosEngine Plan · Ready | Gate: GREEN | " + "H".repeat(110));
        hud.appendAnsi("\033[23;1HWorkspace: /working_dir/rog-pocket-term | " + "W".repeat(105));
        hud.appendAnsi("\033[24;1H[Ctrl+C] Cancel  [Shift+Tab] Mode " + "F".repeat(115));
        hud.appendAnsi("\033[1;20r\033[1;1H");
        for (int i = 1; i <= 10; i++) {
            hud.appendAnsi("SCROLL_WORK_" + i + "_" + "S".repeat(120) + "\r\n");
        }
        hud.appendAnsi("ACTIVE_PROMPT> ");
        hud.resize(54, 24);
        assertTrue(hud.cursorRow() <= 19, "TC-ADV2-08: cursor must remain inside scroll region [0..19], got " + hud.cursorRow());
        hud.appendAnsi("typed_ok");
        assertTrue(hud.plainTextPreview().contains("ACTIVE_PROMPT> typed_ok"), "TC-ADV2-08: post-resize typing lands on ACTIVE_PROMPT>");
        List<StyledLine> hudSnap = hud.snapshotLines();
        assertTrue(hudSnap.get(hudSnap.size() - 3).plainText().startsWith("ChaosEngine Plan"),
                "TC-ADV2-08: sticky HUD remains pinned at bottom without wrapping across scroll boundary");

        AnsiTerminalBuffer zwjAscii = new AnsiTerminalBuffer(54, 10, 100);
        zwjAscii.appendAnsi("a\u200db\bX");
        assertEquals("aX", zwjAscii.plainTextPreview(), "TC-ADV2-09: ASCII ZWJ must not widen or destroy preceding letter");
        AnsiTerminalBuffer zwjArab = new AnsiTerminalBuffer(54, 10, 100);
        zwjArab.appendAnsi("ب\u200dت\u200dث|END");
        assertEquals(7, zwjArab.cursorCol(), "TC-ADV2-09: Arabic letters separated by ZWJ must remain 3 distinct 1-col cells");
        AnsiTerminalBuffer wideWrap = new AnsiTerminalBuffer(54, 10, 100);
        wideWrap.appendAnsi("Z".repeat(54) + "\r" + "A".repeat(53) + "中END");
        wideWrap.resize(100, 10);
        assertEquals("A".repeat(53) + "中END", wideWrap.plainTextPreview(), "TC-ADV2-09: wide wrap at cols-1 must not inject phantom space");

        AnsiTerminalBuffer revClear = new AnsiTerminalBuffer(80, 24, 1000);
        for (int i = 0; i < 30; i++) revClear.appendAnsi("hist_" + i + "\r\n");
        revClear.appendAnsi("rog$ \033[3J\033[H\033[2Jrog$ ");
        assertEquals(1, revClear.snapshotLines().size(), "TC-ADV2-10: ESC[3J ESC[H ESC[2J must leave 1 prompt line");
        AnsiTerminalBuffer ctrlL = new AnsiTerminalBuffer(80, 24, 1000);
        ctrlL.appendAnsi("rog$ \033[H\033[2Jrog$ \033[H\033[2Jrog$ \033[H\033[2Jrog$ ");
        assertEquals(1, ctrlL.snapshotLines().size(), "TC-ADV2-10: Ctrl+L x3 must not stack duplicate prompts");
        AnsiTerminalBuffer ink = new AnsiTerminalBuffer(80, 24, 1000);
        for (int f = 0; f < 20; f++) ink.appendAnsi("\033[2J\033[HFrame " + f + "\r\nLine 2\r\nLine 3");
        assertEquals(3, ink.snapshotLines().size(), "TC-ADV2-10: primary-screen ESC[2J redraws must not flood scrollback");

        AnsiTerminalBuffer perf = new AnsiTerminalBuffer(180, 44, 20_000);
        StringBuilder sb = new StringBuilder(65536);
        for (int i = 0; i < 12_000; i++) {
            sb.append("[agy] step ").append(i).append(" ").append("x".repeat(120)).append("\r\n");
        }
        perf.appendAnsi(sb.toString());
        long revBefore = perf.outputRevision();
        long t0 = System.nanoTime();
        perf.resize(54, 34);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        assertTrue(perf.outputRevision() > revBefore, "TC-ADV2-01: outputRevision increments on resize");
        assertTrue(elapsedMs < 150L, "TC-ADV2-01: 12k-line reflow must complete rapidly, took " + elapsedMs + "ms");
    }

    private static void ebResetCheck() {
        AnsiTerminalBuffer rb = new AnsiTerminalBuffer(80, 24, 500);
        rb.appendAnsi("OLD_HISTORY\r\n\033[?1049hALT_CONTENT\033[38;2;");
        rb.resetForReplay(120, 40);
        assertTrue(!rb.inAltScreen() && rb.cols() == 120 && rb.rows() == 40, "resetForReplay restores primary geometry");
        rb.appendAnsi("dev@workstation:~$ ls\r\nREADME.md");
        assertEquals("dev@workstation:~$ ls\nREADME.md", rb.plainTextPreview(), "Clean replay without old history or broken CSI");
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(message + " | expected=<" + expected + "> but got=<" + actual + ">");
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + message);
        }
    }

    private static <T extends Throwable> void assertThrows(
            Class<T> expectedType,
            ThrowingRunnable runnable,
            String message
    ) {
        try {
            runnable.run();
        } catch (Throwable caught) {
            if (expectedType.isInstance(caught)) {
                return;
            }
            throw new AssertionError(
                    message + " | expected " + expectedType.getName() + " but caught " + caught.getClass().getName(),
                    caught
            );
        }
        throw new AssertionError(message + " | expected " + expectedType.getName() + " to be thrown, but nothing was thrown");
    }

    @Test
    public void verifyCycle3SyncOutputCursorHidingFlagClusterAndPartialReplayCodec() {
        // ADV3-02: WsEnvelopeCodec must serialize partialReplay independently from isReplay (defaulting to false)
        WsEnvelope smallReplay = WsEnvelope.sessionOutput("s1", "rog$ ".getBytes(StandardCharsets.UTF_8), true, false);
        WsEnvelope decodedSmall = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(smallReplay));
        org.testng.Assert.assertTrue(Boolean.TRUE.equals(decodedSmall.isReplay()), "isReplay must remain true");
        org.testng.Assert.assertFalse(decodedSmall.isPartialReplay(), "Uncapped <=256 KiB replay must have partialReplay=false");

        WsEnvelope truncatedReplay = WsEnvelope.sessionOutput("s1", "tail".getBytes(StandardCharsets.UTF_8), true, true);
        WsEnvelope decodedTrunc = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(truncatedReplay));
        org.testng.Assert.assertTrue(decodedTrunc.isPartialReplay(), "Tail-capped >256 KiB replay must have partialReplay=true");

        WsEnvelope completeFull = WsEnvelope.sessionReplayComplete("s1", false);
        WsEnvelope decodedCompleteFull = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(completeFull));
        org.testng.Assert.assertTrue(Boolean.TRUE.equals(decodedCompleteFull.replayComplete()), "replayComplete must be true");
        org.testng.Assert.assertFalse(decodedCompleteFull.isPartialReplay(), "Full SESSION_ATTACH replayComplete must clear partialReplay");

        // ADV3-04a: ?2026h synchronized output frame must hide cursor throughout sync frame until ?2026l
        AnsiTerminalBuffer syncBuf = new AnsiTerminalBuffer(54, 24, 20_000);
        syncBuf.appendAnsi("rog$ ");
        List<AnsiTerminalBuffer.StyledLine> beforeSync = syncBuf.snapshotLines(true);
        org.testng.Assert.assertEquals(beforeSync.get(beforeSync.size() - 1).cursorCol(), 5, "Cursor visible before ?2026h");

        syncBuf.appendAnsi("\u001B[?2026h\u001B[1;20r\u001B[2J\u001B[1;1HPartial Frame...");
        for (AnsiTerminalBuffer.StyledLine sl : syncBuf.snapshotLines(true)) {
            org.testng.Assert.assertEquals(sl.cursorCol(), -1, "ADV3-04a: Cursor MUST be hidden during ?2026h synchronized frame");
        }

        syncBuf.appendAnsi("\u001B[20;1HACTIVE_PROMPT> \u001B[?2026l");
        int restoredCursor = -1;
        for (AnsiTerminalBuffer.StyledLine sl : syncBuf.snapshotLines(true)) {
            if (sl.cursorCol() >= 0) {
                restoredCursor = sl.cursorCol();
            }
        }
        org.testng.Assert.assertEquals(restoredCursor, 15, "ADV3-04a: Cursor restored cleanly after ?2026l");

        // ADV3-04b: Regional Indicator flag pair ("🇪🇬abc") & Arabic ZWJ ("ب\u200DتX") cursor cluster resolution
        AnsiTerminalBuffer flagBuf = new AnsiTerminalBuffer(54, 24, 20_000);
        flagBuf.appendAnsi("🇪🇬abc");
        AnsiTerminalBuffer.StyledLine flagLine = flagBuf.snapshotLines(true).get(0);
        org.testng.Assert.assertEquals(flagLine.cursorCol(), 5);
        AnsiTerminalBuffer.CursorClusterHit endHit =
                AnsiTerminalBuffer.resolveCursorCluster(flagLine.plainText(), flagLine.cursorCol());
        org.testng.Assert.assertFalse(endHit.matched(), "End-of-line cursor after '🇪🇬abc' should append trailing cursor cell");
        org.testng.Assert.assertEquals(flagLine.plainText().length() + endHit.padSpaces(), 7,
                "ADV3-04b: End-of-line cursor after '🇪🇬abc' must land on char index 7");
        AnsiTerminalBuffer.CursorClusterHit flagCellHit =
                AnsiTerminalBuffer.resolveCursorCluster(flagLine.plainText(), 0);
        org.testng.Assert.assertTrue(flagCellHit.matched());
        org.testng.Assert.assertEquals(flagCellHit.start(), 0);
        org.testng.Assert.assertEquals(flagCellHit.end(), 4, "Flag cluster spans both Regional Indicator codepoints");

        AnsiTerminalBuffer arabBuf = new AnsiTerminalBuffer(54, 24, 20_000);
        arabBuf.appendAnsi("ب\u200DتX\b");
        AnsiTerminalBuffer.StyledLine arabLine = arabBuf.snapshotLines(true).get(0);
        AnsiTerminalBuffer.CursorClusterHit arabHit =
                AnsiTerminalBuffer.resolveCursorCluster(arabLine.plainText(), arabLine.cursorCol());
        org.testng.Assert.assertTrue(arabHit.matched());
        org.testng.Assert.assertEquals(arabLine.plainText().charAt(arabHit.start()), 'X',
                "ADV3-04b: Non-emoji Arabic ZWJ must not widen or shift cursor off 'X'");
    }
}
