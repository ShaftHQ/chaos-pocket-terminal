package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.testng.Assert;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

/**
 * End-to-end mTLS 1.3 WebSocket integration tests (T12..T15) verifying Quiet Watch Mode
 * output suppression, {@code SESSION_ALERT} delivery, exact {@code [W, C)} delta catch-up,
 * {@code > 256 KiB} UTF-8-aligned partial tail replay, unsent queue watermark rollback,
 * and {@code SESSION_LIST} title-spinner churn suppression.
 */
public final class QuietWatchModeIntegrationTest {

    private static final String SYNTHETIC_SALT_HEX =
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    private static final String SYNTHETIC_HOST_MAC = "02:11:22:33:44:55";
    private static final String SYNTHETIC_MACHINE_ID = "0123456789abcdef0123456789abcdef";
    private static final String SYNTHETIC_PRODUCT = "ROG-Synthetic-Test-Bench";
    private static final String SYNTHETIC_PHONE_MAC = "02:aa:bb:cc:dd:ee";
    private static final String SYNTHETIC_DEVICE_SEAL = "synthetic-android-seal-0001";
    private static final String SYNTHETIC_SUB = "100000000000000000001";
    private static final String SYNTHETIC_EMAIL = "user@example.com";
    private static final String SYNTHETIC_CLIENT_ID = "0000000000-test.apps.googleusercontent.com";

    private Path tempDir;
    private SSLContext clientSslCtx;
    private String validIdToken;
    private PtySessionManager ptyManager;
    private MtlsWebSocketServer wsServer;
    private int serverPort;

    @BeforeClass
    public void setUpMtlsServer() throws Exception {
        tempDir = Files.createTempDirectory("rogterm-quiet-watch-it-");
        Path serverKsPath = tempDir.resolve("server.p12");
        Path clientKsPath = tempDir.resolve("client.p12");
        Path arpTablePath = tempDir.resolve("proc_net_arp");
        char[] ksPass = "synthetic-test-pass".toCharArray();

        generatePkcs12(serverKsPath, "rog-server", "CN=rog-test.example.internal", ksPass);
        generatePkcs12(clientKsPath, "phone-client", "CN=phone-test.example.internal", ksPass);

        KeyStore serverKs = loadPkcs12(serverKsPath, ksPass);
        KeyStore clientKs = loadPkcs12(clientKsPath, ksPass);

        String serverSpki = PinnedMtlsFactory.spkiSha256Hex(
                (X509Certificate) serverKs.getCertificate("rog-server"));
        String clientSpki = PinnedMtlsFactory.spkiSha256Hex(
                (X509Certificate) clientKs.getCertificate("phone-client"));

        Files.writeString(arpTablePath,
                "IP address       HW type     Flags       HW address            Mask     Device\n"
                        + "127.0.0.1        0x1         0x2         " + SYNTHETIC_PHONE_MAC + "     *        lo\n",
                StandardCharsets.UTF_8);

        String rogHash = LockHashEngine.computeSaltedHashHex(
                SYNTHETIC_SALT_HEX, SYNTHETIC_HOST_MAC + "|" + SYNTHETIC_MACHINE_ID + "|" + SYNTHETIC_PRODUCT);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_PHONE_MAC);
        String phoneDeviceHash = LockHashEngine.computeSaltedHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_DEVICE_SEAL);
        String googleIdHash = LockHashEngine.computeSaltedHashHex(
                SYNTHETIC_SALT_HEX, SYNTHETIC_SUB + "|" + SYNTHETIC_EMAIL);

        BuildLockConfig cfg = new BuildLockConfig(
                SYNTHETIC_SALT_HEX, rogHash, phoneMacHash, phoneDeviceHash, googleIdHash,
                SYNTHETIC_CLIENT_ID, clientSpki, serverKsPath.toString(), ksPass, false, true);

        SSLContext serverSslCtx = PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, clientSpki);
        clientSslCtx = PinnedMtlsFactory.createClientSslContext(clientKs, ksPass, serverSpki);

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair oidcKp = rsaGen.generateKeyPair();
        String jwks = buildJwks("kid-q1", (RSAPublicKey) oidcKp.getPublic());
        GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(
                cfg, () -> new GoogleOidcVerifier.JwksResponse(jwks, Optional.of("max-age=600")), Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                cfg, arpTablePath, (argv, t) -> Optional.empty(), false);

        validIdToken = signJwt("kid-q1", oidcKp, Instant.now().getEpochSecond() + 1800);

        ptyManager = new PtySessionManager(false, null);
        wsServer = new MtlsWebSocketServer(
                cfg, serverSslCtx, 0, InetAddress.getByName("127.0.0.1"), arpGate, oidcVerifier, ptyManager);
        wsServer.start();
        serverPort = wsServer.boundPort();
    }

    @AfterClass(alwaysRun = true)
    public void tearDownMtlsServer() throws Exception {
        if (wsServer != null) {
            wsServer.close();
        }
        if (ptyManager != null) {
            ptyManager.close();
        }
        if (tempDir != null && Files.exists(tempDir)) {
            try (var walk = Files.walk(tempDir)) {
                for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    // T12: Quiet Watch suppresses SESSION_OUTPUT, delivers SESSION_ALERT(NEEDS_INPUT),
    // and replays exact 40 KiB delta [W, C) with isReplay=false, partialReplay=false, 0 missing/duplicate lines.
    @Test
    public void quietWatchSuppressesOutputDeliversAlertAndReplaysExactDelta() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-delta");
            try {
                sendLineAndAwaitMarker(client, sid, "printf 'PRE_QUIET_MARKER_%s\\n' 100", "PRE_QUIET_MARKER_100");

                client.send(WsEnvelope.watchModeSet("watch-on-12", true, List.of("*")));
                WsEnvelope armedList = client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-12".equals(f.requestId()),
                        4_000L);
                Assert.assertNotNull(armedList);

                Path promptScript = tempDir.resolve("emit_40k_prompt.py");
                Files.writeString(promptScript,
                        "import sys\n"
                                + "for i in range(800):\n"
                                + "    sys.stdout.write(f'DELTA_LINE_{i:04d}_' + ('X' * 34) + '\\n')\n"
                                + "sys.stdout.write('Deploy release v3.1.0 now? [Y/n] ')\n"
                                + "sys.stdout.flush()\n"
                                + "sys.stdin.readline()\n",
                        StandardCharsets.UTF_8);

                String runCmd = "python3 " + promptScript + "\r";
                client.send(WsEnvelope.sessionInput("in-12", sid, runCmd.getBytes(StandardCharsets.UTF_8)));

                List<WsEnvelope> leakedOutputs = new ArrayList<>();
                WsEnvelope alert = client.awaitMatchingCollecting(
                        f -> WsEnvelope.TYPE_SESSION_ALERT.equals(f.type()) && sid.equals(f.sessionId()),
                        f -> {
                            if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                                leakedOutputs.add(f);
                            }
                        },
                        8_000L);

                Assert.assertTrue(leakedOutputs.isEmpty(),
                        "ZERO SESSION_OUTPUT frames may be sent while quiet=true, got " + leakedOutputs.size());
                Assert.assertEquals(alert.alertKind(), WsEnvelope.ALERT_NEEDS_INPUT);
                Assert.assertTrue(alert.alertSeq() != null && alert.alertSeq() >= 1L);
                Assert.assertTrue(alert.message().contains("[Y/n]"), "Unexpected alert preview: " + alert.message());

                client.send(WsEnvelope.watchModeSet("watch-off-12", false, List.of("*")));
                ByteArrayOutputStream deltaBytes = new ByteArrayOutputStream();
                boolean sawReplayComplete = false;
                long deadline = System.currentTimeMillis() + 6_000L;
                while (System.currentTimeMillis() < deadline && !sawReplayComplete) {
                    WsEnvelope f = client.readNext(3_000L);
                    Assert.assertNotNull(f);
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                        if (Boolean.TRUE.equals(f.replayComplete())) {
                            Assert.assertFalse(f.isPartialReplay(), "40 KiB delta <= 256 KiB must have partialReplay=false");
                            sawReplayComplete = true;
                        } else {
                            Assert.assertFalse(Boolean.TRUE.equals(f.isReplay()),
                                    "Contiguous <= 256 KiB delta catch-up MUST use isReplay=false");
                            Assert.assertFalse(f.isPartialReplay(),
                                    "Contiguous <= 256 KiB delta catch-up MUST use partialReplay=false");
                            deltaBytes.write(f.decodeDataBytes());
                        }
                    }
                }
                Assert.assertTrue(sawReplayComplete, "Expected replayComplete marker on quiet=false resume");

                String deltaText = deltaBytes.toString(StandardCharsets.UTF_8);
                Assert.assertFalse(deltaText.contains("PRE_QUIET_MARKER_100"),
                        "Pre-quiet output MUST NOT be duplicated in [W, C) delta!");
                for (int i = 0; i < 800; i++) {
                    String expectedToken = String.format("DELTA_LINE_%04d_", i);
                    int firstIdx = deltaText.indexOf(expectedToken);
                    Assert.assertTrue(firstIdx >= 0, "Missing delta line: " + expectedToken);
                    Assert.assertEquals(deltaText.indexOf(expectedToken, firstIdx + 1), -1,
                            "Duplicate delta line detected: " + expectedToken);
                }
                Assert.assertTrue(deltaText.contains("Deploy release v3.1.0 now? [Y/n]"));
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    // T13: Quiet Watch > 256 KiB overflow (600 KiB with multibyte Arabic & box-drawing UTF-8)
    // triggers clean 256 KiB UTF-8-aligned partial tail replay (isReplay=true, partialReplay=true, 0 U+FFFD).
    @Test
    public void quietWatchRingOverflowAbove256KiB_triggersCleanTailPartialReplay() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-overflow");
            try {
                sendLineAndAwaitMarker(client, sid, "echo READY_13", "READY_13");

                client.send(WsEnvelope.watchModeSet("watch-on-13", true, List.of("*")));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-13".equals(f.requestId()),
                        4_000L);

                Path script = tempDir.resolve("emit_utf8_600k.py");
                Files.writeString(script,
                        "import sys\n"
                                + "line = '═══ اختبار UTF-8 متعدد البايتات ─── صندوق ═══\\n'.encode('utf-8')\n"
                                + "count = (600 * 1024) // len(line)\n"
                                + "buf = line * count + b'OVERFLOW_DONE_MARKER_600K\\n'\n"
                                + "sys.stdout.buffer.write(buf)\n"
                                + "sys.stdout.buffer.flush()\n",
                        StandardCharsets.UTF_8);

                String runCmd = "python3 " + script + "\r";
                client.send(WsEnvelope.sessionInput("in-13", sid, runCmd.getBytes(StandardCharsets.UTF_8)));

                long waitDeadline = System.currentTimeMillis() + 8_000L;
                while (System.currentTimeMillis() < waitDeadline) {
                    byte[] snap = ptyManager.snapshotScrollback(sid);
                    if (new String(snap, StandardCharsets.UTF_8).contains("OVERFLOW_DONE_MARKER_600K")) {
                        break;
                    }
                    Thread.sleep(40L);
                }
                Assert.assertTrue(
                        new String(ptyManager.snapshotScrollback(sid), StandardCharsets.UTF_8)
                                .contains("OVERFLOW_DONE_MARKER_600K"),
                        "600 KiB payload did not complete in PTY");

                client.send(WsEnvelope.watchModeSet("watch-off-13", false, List.of("*")));

                ByteArrayOutputStream replayPayload = new ByteArrayOutputStream();
                AnsiTerminalBuffer verifyTerminal = new AnsiTerminalBuffer(100, 32, 5_000);
                boolean sawPartialComplete = false;
                int replayChunkCount = 0;

                long deadline = System.currentTimeMillis() + 8_000L;
                while (System.currentTimeMillis() < deadline && !sawPartialComplete) {
                    WsEnvelope f = client.readNext(3_000L);
                    Assert.assertNotNull(f);
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                        if (Boolean.TRUE.equals(f.replayComplete())) {
                            Assert.assertTrue(f.isPartialReplay(),
                                    "> 256 KiB catch-up replayComplete MUST carry partialReplay=true");
                            sawPartialComplete = true;
                        } else if (Boolean.TRUE.equals(f.isReplay())) {
                            Assert.assertTrue(f.isPartialReplay(),
                                    "> 256 KiB catch-up chunk MUST carry partialReplay=true");
                            byte[] raw = f.decodeDataBytes();
                            replayPayload.write(raw);
                            verifyTerminal.feedBytes(raw);
                            replayChunkCount++;
                        }
                    }
                }

                Assert.assertTrue(sawPartialComplete && replayChunkCount > 0);
                Assert.assertTrue(replayPayload.size() <= PtySessionManager.INITIAL_TAIL_REPLAY_BYTES,
                        "Tail replay exceeded 256 KiB cap: " + replayPayload.size());
                String decodedTail = replayPayload.toString(StandardCharsets.UTF_8);
                Assert.assertTrue(decodedTail.contains("OVERFLOW_DONE_MARKER_600K"));
                Assert.assertEquals(decodedTail.indexOf('\uFFFD'), -1,
                        "UTF-8 continuation-byte alignment failed: found U+FFFD replacement character at boundary!");
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    // T14: Unsent outputQueue bytes right before WATCH_MODE_SET(quiet=true) roll back watermark seamlessly
    @Test
    public void quietWatchUnsentQueueRollback_zeroDroppedBytesOnTransition() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-rollback");
            try {
                sendLineAndAwaitMarker(client, sid, "echo BASELINE_14", "BASELINE_14");

                wsServer.setPauseOutputWriterForTesting(true);
                try {
                    client.send(WsEnvelope.sessionInput(
                            "in-14a",
                            sid,
                            "echo UNSENT_PRE_QUIET_ALPHA_777\r".getBytes(StandardCharsets.UTF_8)));

                    long waitSnap = System.currentTimeMillis() + 4_000L;
                    while (System.currentTimeMillis() < waitSnap) {
                        if (new String(ptyManager.snapshotScrollback(sid), StandardCharsets.UTF_8)
                                .contains("UNSENT_PRE_QUIET_ALPHA_777")) {
                            break;
                        }
                        Thread.sleep(20L);
                    }

                    client.send(WsEnvelope.watchModeSet("watch-on-14", true, List.of("*")));
                    client.awaitMatching(
                            f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-14".equals(f.requestId()),
                            4_000L);
                } finally {
                    wsServer.setPauseOutputWriterForTesting(false);
                }

                client.send(WsEnvelope.sessionInput(
                        "in-14b",
                        sid,
                        "echo DURING_QUIET_BETA_888\r".getBytes(StandardCharsets.UTF_8)));
                long waitBeta = System.currentTimeMillis() + 4_000L;
                while (System.currentTimeMillis() < waitBeta) {
                    if (new String(ptyManager.snapshotScrollback(sid), StandardCharsets.UTF_8)
                            .contains("DURING_QUIET_BETA_888")) {
                        break;
                    }
                    Thread.sleep(20L);
                }

                client.send(WsEnvelope.watchModeSet("watch-off-14", false, List.of("*")));
                ByteArrayOutputStream resumed = new ByteArrayOutputStream();
                long deadline = System.currentTimeMillis() + 5_000L;
                while (System.currentTimeMillis() < deadline) {
                    WsEnvelope f = client.readNext(2_500L);
                    Assert.assertNotNull(f);
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                        if (Boolean.TRUE.equals(f.replayComplete())) {
                            break;
                        }
                        resumed.write(f.decodeDataBytes());
                    }
                }
                String text = resumed.toString(StandardCharsets.UTF_8);
                Assert.assertTrue(text.contains("UNSENT_PRE_QUIET_ALPHA_777"),
                        "Unsent pre-quiet bytes were dropped during queue clear! Got:\n" + text);
                Assert.assertTrue(text.contains("DURING_QUIET_BETA_888"),
                        "Quiet-window bytes missing! Got:\n" + text);
            } finally {
                wsServer.setPauseOutputWriterForTesting(false);
                ptyManager.stopSession(sid, true);
            }
        }
    }

    // T15: Quiet Watch suppresses OSC/tmux title-spinner SESSION_LIST churn, delivers state-transition
    // SESSION_LIST updates, and validates 45s PING vs 120,000ms POST_AUTH_READ_TIMEOUT_MS invariant.
    @Test
    public void quietWatchSuppressesTitleSpinnerSessionListChurnAndSurvives45sKeepalive() throws Exception {
        Assert.assertEquals(MtlsWebSocketServer.POST_AUTH_READ_TIMEOUT_MS, 120_000);
        Assert.assertTrue(2 * 45_000 < MtlsWebSocketServer.POST_AUTH_READ_TIMEOUT_MS,
                "2 * 45s Quiet Watch PING must fit strictly inside 120s server read timeout");

        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-churn");
            try {
                sendLineAndAwaitMarker(client, sid, "echo CHURN_READY", "CHURN_READY");
                ptyManager.forceActivityStateTransitionForTesting(sid, SessionSummary.STATE_IDLE, "");

                client.send(WsEnvelope.watchModeSet("watch-on-15", true, List.of("*")));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "watch-on-15".equals(f.requestId()),
                        4_000L);
                client.stash.clear();

                for (int i = 0; i < 20; i++) {
                    ptyManager.updateSessionTitleForTesting(sid, "⠋ claude · frame-" + i);
                }

                client.send(WsEnvelope.ping("keepalive-45s"));
                List<WsEnvelope> intermediateBroadcastLists = new ArrayList<>();
                WsEnvelope pong = client.awaitMatchingCollecting(
                        f -> WsEnvelope.TYPE_PONG.equals(f.type()) && "keepalive-45s".equals(f.requestId()),
                        f -> {
                            if (WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && f.requestId() == null) {
                                intermediateBroadcastLists.add(f);
                            }
                        },
                        4_000L);
                Assert.assertNotNull(pong);
                Assert.assertEquals(intermediateBroadcastLists.size(), 0,
                        "Title-only mutations MUST NOT wake backgrounded Quiet Watch client with SESSION_LIST churn");

                ptyManager.forceActivityStateTransitionForTesting(sid, SessionSummary.STATE_WORKING, "claude");
                WsEnvelope workingList = client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                                && f.requestId() == null
                                && f.sessions() != null
                                && f.sessions().stream().anyMatch(s -> sid.equals(s.sessionId())
                                        && SessionSummary.STATE_WORKING.equals(s.activityState())),
                        6_000L);
                SessionSummary workingSummary = workingList.sessions().stream()
                        .filter(s -> sid.equals(s.sessionId()))
                        .findFirst()
                        .orElseThrow();
                Assert.assertEquals(workingSummary.activityState(), SessionSummary.STATE_WORKING);

                ptyManager.forceActivityStateTransitionForTesting(sid, SessionSummary.STATE_TASK_FINISHED, "claude");
                WsEnvelope finishedList = client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                                && f.requestId() == null
                                && f.sessions() != null
                                && f.sessions().stream().anyMatch(s -> sid.equals(s.sessionId())
                                        && SessionSummary.STATE_TASK_FINISHED.equals(s.activityState())),
                        6_000L);
                SessionSummary finishedSummary = finishedList.sessions().stream()
                        .filter(s -> sid.equals(s.sessionId()))
                        .findFirst()
                        .orElseThrow();
                Assert.assertEquals(finishedSummary.activityState(), SessionSummary.STATE_TASK_FINISHED);
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    private void assertPreAuthDeepJsonRejectedWithoutWorkerCrash() throws Exception {
        try (SSLSocket sock = (SSLSocket) clientSslCtx.getSocketFactory().createSocket("127.0.0.1", serverPort)) {
            sock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
            sock.setSoTimeout(3_000);
            sock.startHandshake();
            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            String req = "GET / HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + serverPort + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b < 0) break;
                if ((state == 0 || state == 2) && b == '\r') state++;
                else if ((state == 1 || state == 3) && b == '\n') state++;
                else state = 0;
            }
            byte[] deep = ("{\"type\":\"AUTH_HELLO\",\"watchedSessionIds\":"
                    + "[".repeat(5_000) + "]".repeat(5_000) + "}").getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[]{0x12, 0x34, 0x56, 0x78};
            out.write(0x81);
            out.write(0x80 | 126);
            out.write((deep.length >>> 8) & 0xFF);
            out.write(deep.length & 0xFF);
            out.write(mask);
            byte[] masked = new byte[deep.length];
            for (int i = 0; i < deep.length; i++) {
                masked[i] = (byte) (deep[i] ^ mask[i & 3]);
            }
            out.write(masked);
            out.flush();
            int firstRespByte = in.read();
            Assert.assertTrue(firstRespByte == -1 || (firstRespByte & 0x0F) == 0x08,
                    "Expected WS CLOSE (0x8) or EOF on pre-auth deep JSON DoS, got byte=" + firstRespByte);
        }
    }

    @Test
    public void pdca2QuietWatchDeadlockFreeLosslessTransitionsExitAlertsAndTmuxBootstrap() throws Exception {
        assertPreAuthDeepJsonRejectedWithoutWorkerCrash();

        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String s1 = startBashSession(client, "pdca2-q1");
            String s2 = startBashSession(client, "pdca2-q2");
            try {
                sendLineAndAwaitMarker(client, s1, "echo READY_PDCA2_Q1", "READY_PDCA2_Q1");
                sendLineAndAwaitMarker(client, s2, "echo READY_PDCA2_Q2", "READY_PDCA2_Q2");

                client.send(WsEnvelope.watchModeSet("wq-1", true, List.of(s1)));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "wq-1".equals(f.requestId()),
                        4_000L);

                // Split marker so PTY input echo cannot prematurely satisfy scrollback wait before bash executes.
                client.send(WsEnvelope.sessionInput(
                        "in-reent", s1, "echo REENTRANT_SECRET_\"\"ALPHA_999\r".getBytes(StandardCharsets.UTF_8)));
                boolean sawAlpha = false;
                long waitAlpha = System.currentTimeMillis() + 8_000L;
                while (System.currentTimeMillis() < waitAlpha) {
                    if (new String(ptyManager.snapshotScrollback(s1), StandardCharsets.UTF_8)
                            .contains("REENTRANT_SECRET_ALPHA_999")) {
                        sawAlpha = true;
                        break;
                    }
                    Thread.sleep(20L);
                }
                Assert.assertTrue(sawAlpha, "Timed out waiting for REENTRANT_SECRET_ALPHA_999 in s1 scrollback");

                // Re-entrant WATCH_MODE_SET(quiet=true, watchedSessionIds=[]) preserves watermark & mutes alerts
                client.send(WsEnvelope.watchModeSet("wq-2-mute", true, List.of()));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "wq-2-mute".equals(f.requestId()),
                        4_000L);

                client.send(WsEnvelope.sessionInput(
                        "in-muted-osc",
                        s1,
                        "printf '\\033]9;Action required: muted check\\007'\r".getBytes(StandardCharsets.UTF_8)));
                client.send(WsEnvelope.ping("after-muted-osc"));
                List<WsEnvelope> mutedAlerts = new ArrayList<>();
                client.awaitMatchingCollecting(
                        f -> WsEnvelope.TYPE_PONG.equals(f.type()) && "after-muted-osc".equals(f.requestId()),
                        f -> {
                            if (WsEnvelope.TYPE_SESSION_ALERT.equals(f.type())) {
                                mutedAlerts.add(f);
                            }
                        },
                        4_000L);
                Assert.assertTrue(mutedAlerts.isEmpty(),
                        "Explicit empty watchedSessionIds=[] MUST mute all SESSION_ALERT frames, got: " + mutedAlerts);

                // Emit >500 KiB with ?1049h on s2 so truncated catch-up prepends self-heal + ?1049h.
                // Split S2_ALT_END so PTY echo never matches before python3 actually writes >256 KiB.
                client.send(WsEnvelope.sessionInput(
                        "in-s2-500k",
                        s2,
                        "python3 -c 'import sys; sys.stdout.write(\"\\x1b[?1049h\" + \"B\"*512000 + \"S2_ALT_\" + \"END\\n\"); sys.stdout.flush()'\r"
                                .getBytes(StandardCharsets.UTF_8)));
                boolean s2Overflowed = false;
                long waitS2 = System.currentTimeMillis() + 15_000L;
                while (System.currentTimeMillis() < waitS2) {
                    byte[] snapBytes = ptyManager.snapshotScrollback(s2);
                    if (snapBytes.length > PtySessionManager.INITIAL_TAIL_REPLAY_BYTES
                            && new String(snapBytes, StandardCharsets.UTF_8).contains("BBBBBBBBS2_ALT_END")) {
                        s2Overflowed = true;
                        break;
                    }
                    Thread.sleep(30L);
                }
                Assert.assertTrue(s2Overflowed,
                        "Timed out waiting for s2 scrollback to exceed 256 KiB with S2_ALT_END");

                // Stream 200 numbered tokens across quiet=false transition on s1 while s2 replays 256 KiB
                client.send(WsEnvelope.sessionInput(
                        "in-stream",
                        s1,
                        "python3 -c 'import time\nfor i in range(1, 201):\n print(f\"P2TOK_{i:04d}\", flush=True)\n time.sleep(0.002)'\r"
                                .getBytes(StandardCharsets.UTF_8)));
                Thread.sleep(80L);
                client.send(WsEnvelope.watchModeSet("wq-off", false, List.of("*")));

                ByteArrayOutputStream s1Stream = new ByteArrayOutputStream();
                ByteArrayOutputStream s2Stream = new ByteArrayOutputStream();
                boolean s2ReplayDone = false;
                long collectDeadline = System.currentTimeMillis() + 12_000L;
                while (System.currentTimeMillis() < collectDeadline) {
                    try {
                        WsEnvelope f = client.readNext(650L);
                        if (f == null) break;
                        if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type())) {
                            if (Boolean.TRUE.equals(f.replayComplete())) {
                                if (s2.equals(f.sessionId())) {
                                    s2ReplayDone = true;
                                }
                            } else if (s1.equals(f.sessionId())) {
                                s1Stream.write(f.decodeDataBytes());
                            } else if (s2.equals(f.sessionId())) {
                                s2Stream.write(f.decodeDataBytes());
                            }
                        }
                    } catch (SocketTimeoutException ste) {
                        if (s2ReplayDone && s1Stream.toString(StandardCharsets.UTF_8).contains("P2TOK_0200")) {
                            break;
                        }
                    }
                }

                String s1All = s1Stream.toString(StandardCharsets.UTF_8);
                Assert.assertTrue(s1All.contains("REENTRANT_SECRET_ALPHA_999"),
                        "Re-entrant quiet=true clobbered watermark!");
                for (int i = 1; i <= 200; i++) {
                    String tok = String.format("P2TOK_%04d", i);
                    Assert.assertTrue(s1All.contains(tok + "\r\n") || s1All.contains(tok + "\n"),
                            "Dropped token across quiet=false transition: " + tok);
                }

                String s2All = s2Stream.toString(StandardCharsets.UTF_8);
                Assert.assertTrue(s2All.startsWith("\u001B\\\u001B[0m"),
                        "Truncated >256KiB catch-up must start with PARSER_SELF_HEAL_SYNC");
                Assert.assertTrue(s2All.contains("\u001B[?1049h"),
                        "Truncated >256KiB catch-up must preserve active ?1049h alt-screen mode");

                // Concurrent flood + rapid WATCH_MODE_SET toggling must NEVER trigger ThreadMXBean deadlock
                java.lang.management.ThreadMXBean mx = java.lang.management.ManagementFactory.getThreadMXBean();
                client.send(WsEnvelope.sessionInput(
                        "in-flood",
                        s1,
                        "python3 -c 'import sys\nfor _ in range(600): sys.stdout.write(\"X\"*80 + \"\\n\")\nsys.stdout.flush()'\r"
                                .getBytes(StandardCharsets.UTF_8)));
                for (int iter = 0; iter < 24; iter++) {
                    client.send(WsEnvelope.watchModeSet("dl-" + iter, (iter % 2 == 0), List.of("*")));
                    Assert.assertNull(mx.findDeadlockedThreads(), "AB-BA deadlock detected at iter=" + iter);
                }
                client.send(WsEnvelope.watchModeSet("dl-end", false, List.of("*")));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "dl-end".equals(f.requestId()),
                        5_000L);

                // Clean shell `exit 0` on s2 must deliver BOTH SESSION_ALERT(SESSION_EXITED) and TYPE_SESSION_EXITED
                client.send(WsEnvelope.sessionInput("in-exit0", s2, "exit 0\r".getBytes(StandardCharsets.UTF_8)));
                boolean sawExitAlert0 = false;
                boolean sawExitedFrame0 = false;
                long exit0Deadline = System.currentTimeMillis() + 5_000L;
                while (System.currentTimeMillis() < exit0Deadline && (!sawExitAlert0 || !sawExitedFrame0)) {
                    WsEnvelope f = client.readNext(2_000L);
                    if (f == null) break;
                    if (WsEnvelope.TYPE_SESSION_ALERT.equals(f.type())
                            && s2.equals(f.sessionId())
                            && WsEnvelope.ALERT_SESSION_EXITED.equals(f.alertKind())) {
                        sawExitAlert0 = true;
                    } else if (WsEnvelope.TYPE_SESSION_EXITED.equals(f.type()) && s2.equals(f.sessionId())) {
                        sawExitedFrame0 = true;
                    }
                }
                Assert.assertTrue(sawExitAlert0 && sawExitedFrame0,
                        "Clean exit 0 must emit both SESSION_ALERT and SESSION_EXITED");
            } finally {
                ptyManager.stopSession(s1, true);
                ptyManager.stopSession(s2, true);
            }
        }

        // Real tmux discovery bootstrap, live tmux shadowBuffer resize sync, and real tmux `exit 42` status
        String sock = "pdca2_it_tmux_" + ProcessHandle.current().pid();
        try {
            Process pre = new ProcessBuilder("tmux", "-L", sock, "new-session", "-d", "-s", "hist-yn",
                    "-x", "80", "-y", "24", "/bin/bash", "--norc", "--noprofile", "-c",
                    "printf 'Historical log\\nContinue installation? [Y/n] '; exec sleep 25")
                    .redirectErrorStream(true).start();
            if (pre.waitFor(3, TimeUnit.SECONDS) && pre.exitValue() == 0) {
                Thread.sleep(250L);
                List<WsEnvelope> tmuxAlerts = new java.util.concurrent.CopyOnWriteArrayList<>();
                List<String> tmuxExits = new java.util.concurrent.CopyOnWriteArrayList<>();
                try (PtySessionManager tmuxPty = new PtySessionManager(true, sock, new LinuxProcTreeInspector())) {
                    tmuxPty.addSessionAlertListener(tmuxAlerts::add);
                    tmuxPty.addSessionExitListener((id, code) -> tmuxExits.add(id + ":" + code));

                    List<SessionSummary> disc = tmuxPty.listSessions(true);
                    Assert.assertEquals(disc.size(), 1);
                    Thread.sleep(800L);
                    tmuxPty.evaluateAllSessionsDetectorsSafe();
                    Assert.assertTrue(tmuxAlerts.isEmpty(),
                            "Pre-existing idle tmux scrollback must not fire startup alert: " + tmuxAlerts);

                    new ProcessBuilder("tmux", "-L", sock, "resize-window", "-t", "hist-yn", "-x", "110", "-y", "18")
                            .redirectErrorStream(true).start().waitFor(2, TimeUnit.SECONDS);
                    Thread.sleep(400L);
                    List<SessionSummary> afterResize = tmuxPty.listSessions(true);
                    Assert.assertEquals(afterResize.get(0).rows(), 18);

                    SessionSummary failSess = tmuxPty.startSession("tmux-42", tempDir.toString(), 80, 24, "/bin/bash", "tmux", false);
                    tmuxPty.sendInput(failSess.sessionId(), "echo READY_TMUX_\"\"42\n".getBytes(StandardCharsets.UTF_8));
                    long ready42Deadline = System.currentTimeMillis() + 5_000L;
                    while (System.currentTimeMillis() < ready42Deadline) {
                        if (new String(tmuxPty.snapshotScrollback(failSess.sessionId()), StandardCharsets.UTF_8)
                                .contains("READY_TMUX_42")) {
                            break;
                        }
                        Thread.sleep(30L);
                    }
                    tmuxPty.sendInput(failSess.sessionId(), "exit 42\n".getBytes(StandardCharsets.UTF_8));
                    long tDeadline = System.currentTimeMillis() + 4_000L;
                    while (System.currentTimeMillis() < tDeadline
                            && tmuxExits.stream().noneMatch(e -> e.startsWith(failSess.sessionId() + ":"))) {
                        Thread.sleep(50L);
                    }
                    Assert.assertTrue(tmuxExits.contains(failSess.sessionId() + ":42"),
                            "Expected tmux exitCode 42, got: " + tmuxExits);
                    Assert.assertTrue(tmuxAlerts.stream().anyMatch(a ->
                                    failSess.sessionId().equals(a.sessionId())
                                            && WsEnvelope.ALERT_SESSION_EXITED.equals(a.alertKind())
                                            && Integer.valueOf(42).equals(a.exitCode())),
                            "Expected SESSION_ALERT(SESSION_EXITED, exitCode=42), got: " + tmuxAlerts);
                }
            }
        } finally {
            new ProcessBuilder("tmux", "-L", sock, "kill-server").redirectErrorStream(true).start().waitFor(2, TimeUnit.SECONDS);
        }
    }

    @Test
    public void watchModeSetOmittingWatchedSessionIdsPreservesClientMute() throws Exception {
        try (MaskedMtlsWsClient client = connectAndAuthenticate()) {
            String sid = startBashSession(client, "q-mute-preserve");
            try {
                sendLineAndAwaitMarker(client, sid, "echo MUTE_READY", "MUTE_READY");

                // Client explicitly mutes all session alerts with watchedSessionIds=[]
                client.send(WsEnvelope.watchModeSet("mute-on", true, List.of()));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "mute-on".equals(f.requestId()),
                        4_000L);

                // Client later toggles quiet=false WITHOUT resending watchedSessionIds (null -> omitted)
                client.send(WsEnvelope.watchModeSet("mute-resume", false, null));
                client.awaitMatching(
                        f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && "mute-resume".equals(f.requestId()),
                        4_000L);

                // Trigger a genuine NEEDS_INPUT prompt in the session
                Path promptScript = tempDir.resolve("emit_muted_prompt.py");
                Files.writeString(promptScript,
                        "import sys, time\n"
                                + "sys.stdout.write('Approve production change? [Y/n] ')\n"
                                + "sys.stdout.flush()\n"
                                + "time.sleep(3)\n",
                        StandardCharsets.UTF_8);
                client.send(WsEnvelope.sessionInput(
                        "in-mute", sid, ("python3 " + promptScript + "\r").getBytes(StandardCharsets.UTF_8)));

                Thread.sleep(1_200L);
                ptyManager.evaluateAllSessionsDetectorsSafe();

                // Barrier PING/PONG to drain any queued server frames and assert ZERO SESSION_ALERT leaked
                client.send(WsEnvelope.ping("mute-barrier"));
                List<WsEnvelope> leakedAlerts = new ArrayList<>();
                WsEnvelope pong = client.awaitMatchingCollecting(
                        f -> WsEnvelope.TYPE_PONG.equals(f.type()) && "mute-barrier".equals(f.requestId()),
                        f -> {
                            if (WsEnvelope.TYPE_SESSION_ALERT.equals(f.type()) && sid.equals(f.sessionId())) {
                                leakedAlerts.add(f);
                            }
                        },
                        4_000L);
                Assert.assertNotNull(pong);
                Assert.assertTrue(leakedAlerts.isEmpty(),
                        "Omitting watchedSessionIds in WATCH_MODE_SET must preserve client mute, got: " + leakedAlerts);
            } finally {
                ptyManager.stopSession(sid, true);
            }
        }
    }

    private MaskedMtlsWsClient connectAndAuthenticate() throws Exception {
        MaskedMtlsWsClient client = MaskedMtlsWsClient.connect(clientSslCtx, "127.0.0.1", serverPort);
        client.send(WsEnvelope.authHello("auth-q", validIdToken, SYNTHETIC_DEVICE_SEAL));
        WsEnvelope ok = client.awaitMatching(f -> WsEnvelope.TYPE_AUTH_OK.equals(f.type()), 5_000L);
        Assert.assertEquals(ok.code(), "OK");
        return client;
    }

    private String startBashSession(MaskedMtlsWsClient client, String title) throws Exception {
        client.send(WsEnvelope.sessionStart("start-" + title, title, tempDir.toString(), 96, 28, "/bin/bash"));
        WsEnvelope list = client.awaitMatching(
                f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                        && ("start-" + title).equals(f.requestId())
                        && f.createdSessionId() != null,
                5_000L);
        String sid = list.createdSessionId();
        client.awaitMatching(
                f -> WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type())
                        && sid.equals(f.sessionId())
                        && Boolean.TRUE.equals(f.replayComplete()),
                5_000L);
        return sid;
    }

    private static void sendLineAndAwaitMarker(
            MaskedMtlsWsClient client, String sid, String cmd, String marker) throws Exception {
        client.send(WsEnvelope.sessionInput("in-m", sid, (cmd + "\r").getBytes(StandardCharsets.UTF_8)));
        StringBuilder acc = new StringBuilder();
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            WsEnvelope f = client.readNext(2_000L);
            if (f != null && WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sid.equals(f.sessionId())) {
                acc.append(new String(f.decodeDataBytes(), StandardCharsets.UTF_8));
                if (acc.indexOf(marker) >= 0) {
                    try {
                        while (client.readNext(120L) != null) {
                            // drain prompt echo
                        }
                    } catch (SocketTimeoutException ignored) {
                    }
                    return;
                }
            }
        }
        throw new AssertionError("Timed out waiting for marker " + marker + "; got: " + acc);
    }

    private static void generatePkcs12(Path ksPath, String alias, String dname, char[] pass) throws Exception {
        Process proc = new ProcessBuilder(
                "keytool", "-genkeypair",
                "-keystore", ksPath.toString(),
                "-storetype", "PKCS12",
                "-storepass", new String(pass),
                "-keypass", new String(pass),
                "-alias", alias,
                "-keyalg", "EC",
                "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-validity", "7",
                "-dname", dname)
                .redirectErrorStream(true)
                .start();
        Assert.assertTrue(proc.waitFor(10, TimeUnit.SECONDS) && proc.exitValue() == 0);
    }

    private static KeyStore loadPkcs12(Path path, char[] password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        return ks;
    }

    private static String buildJwks(String kid, RSAPublicKey pub) {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        return "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"" + kid + "\","
                + "\"n\":\"" + b64u.encodeToString(unsignedBytes(pub.getModulus())) + "\","
                + "\"e\":\"" + b64u.encodeToString(unsignedBytes(pub.getPublicExponent())) + "\"}]}";
    }

    private static byte[] unsignedBytes(BigInteger bi) {
        byte[] raw = bi.toByteArray();
        return (raw.length > 1 && raw[0] == 0) ? Arrays.copyOfRange(raw, 1, raw.length) : raw;
    }

    private static String signJwt(String kid, KeyPair kp, long expSec) throws Exception {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String hdr = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String body = "{\"iss\":\"https://accounts.google.com\","
                + "\"aud\":\"" + SYNTHETIC_CLIENT_ID + "\","
                + "\"sub\":\"" + SYNTHETIC_SUB + "\","
                + "\"email\":\"" + SYNTHETIC_EMAIL + "\","
                + "\"email_verified\":true,"
                + "\"iat\":" + (expSec - 60) + ","
                + "\"exp\":" + expSec + "}";
        String input = b64u.encodeToString(hdr.getBytes(StandardCharsets.UTF_8))
                + "." + b64u.encodeToString(body.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64u.encodeToString(sig.sign());
    }

    private static final class MaskedMtlsWsClient implements AutoCloseable {
        private final SSLSocket socket;
        private final InputStream in;
        private final OutputStream out;
        private final SecureRandom rng = new SecureRandom();
        private final List<WsEnvelope> stash = new ArrayList<>();

        private MaskedMtlsWsClient(SSLSocket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        static MaskedMtlsWsClient connect(SSLContext ctx, String host, int port) throws IOException {
            SSLSocket sock = (SSLSocket) ctx.getSocketFactory().createSocket(host, port);
            sock.setSoTimeout(8_000);
            sock.setEnabledProtocols(new String[]{"TLSv1.3"});
            sock.startHandshake();
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);
            String key = Base64.getEncoder().encodeToString(nonce);
            String req = "GET /rogterm HTTP/1.1\r\n"
                    + "Host: " + host + ":" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + key + "\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            ByteArrayOutputStream hdr = new ByteArrayOutputStream();
            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b == -1) throw new EOFException("EOF during WS upgrade");
                hdr.write(b);
                state = switch (state) {
                    case 0 -> b == '\r' ? 1 : 0;
                    case 1 -> b == '\n' ? 2 : 0;
                    case 2 -> b == '\r' ? 3 : 0;
                    case 3 -> b == '\n' ? 4 : 0;
                    default -> 0;
                };
            }
            String resp = hdr.toString(StandardCharsets.US_ASCII);
            if (!resp.startsWith("HTTP/1.1 101")) {
                sock.close();
                throw new IOException("WS Upgrade failed: " + resp);
            }
            return new MaskedMtlsWsClient(sock, in, out);
        }

        void send(WsEnvelope env) throws IOException {
            byte[] payload = WsEnvelopeCodec.encode(env).getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[4];
            rng.nextBytes(mask);
            ByteArrayOutputStream buf = new ByteArrayOutputStream(payload.length + 14);
            buf.write(0x81);
            if (payload.length <= 125) {
                buf.write(0x80 | payload.length);
            } else if (payload.length <= 0xFFFF) {
                buf.write(0x80 | 126);
                buf.write((payload.length >>> 8) & 0xFF);
                buf.write(payload.length & 0xFF);
            } else {
                buf.write(0x80 | 127);
                long l = payload.length;
                for (int sh = 56; sh >= 0; sh -= 8) {
                    buf.write((int) ((l >>> sh) & 0xFF));
                }
            }
            buf.write(mask);
            for (int i = 0; i < payload.length; i++) {
                buf.write(payload[i] ^ mask[i & 3]);
            }
            out.write(buf.toByteArray());
            out.flush();
        }

        WsEnvelope awaitMatching(Predicate<WsEnvelope> pred, long timeoutMs) throws IOException {
            return awaitMatchingCollecting(pred, f -> {}, timeoutMs);
        }

        WsEnvelope awaitMatchingCollecting(
                Predicate<WsEnvelope> pred,
                java.util.function.Consumer<WsEnvelope> collector,
                long timeoutMs) throws IOException {
            for (int i = 0; i < stash.size(); i++) {
                WsEnvelope c = stash.get(i);
                if (pred.test(c)) {
                    stash.remove(i);
                    return c;
                }
                collector.accept(c);
            }
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                long rem = Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope f = readRawFrame((int) rem);
                if (f == null) {
                    throw new EOFException("WebSocket closed while awaiting frame");
                }
                if (pred.test(f)) {
                    return f;
                }
                collector.accept(f);
                stash.add(f);
            }
            throw new AssertionError("Timed out awaiting matching WsEnvelope");
        }

        WsEnvelope readNext(long timeoutMs) throws IOException {
            if (!stash.isEmpty()) {
                return stash.remove(0);
            }
            return readRawFrame((int) Math.max(1L, timeoutMs));
        }

        private WsEnvelope readRawFrame(int soTimeoutMs) throws IOException {
            socket.setSoTimeout(soTimeoutMs);
            while (true) {
                int b0 = in.read();
                if (b0 == -1) return null;
                int b1 = in.read();
                if (b1 == -1) throw new EOFException();
                int opcode = b0 & 0x0F;
                long len = b1 & 0x7F;
                if (len == 126) {
                    len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
                } else if (len == 127) {
                    len = 0;
                    for (int i = 0; i < 8; i++) {
                        len = (len << 8) | (in.read() & 0xFFL);
                    }
                }
                boolean masked = (b1 & 0x80) != 0;
                byte[] mask = masked ? in.readNBytes(4) : null;
                byte[] payload = in.readNBytes((int) len);
                if (masked && mask != null) {
                    for (int i = 0; i < payload.length; i++) {
                        payload[i] ^= mask[i & 3];
                    }
                }
                if (opcode == 0x8) {
                    return null;
                }
                if (opcode == 0x9 || opcode == 0xA) {
                    continue;
                }
                return WsEnvelopeCodec.decode(new String(payload, StandardCharsets.UTF_8));
            }
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }
}
