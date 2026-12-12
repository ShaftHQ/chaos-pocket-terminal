package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.StrictJson;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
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
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Comprehensive Carbon hardening &amp; causal wire-replay verification suite for {@code rog-server}
 * covering RETRO-CARBON-07 through RETRO-CARBON-12.
 */
public final class CarbonServerSecurityAndReplayTest {

    private static final String SALT_HEX =
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    private static final String OAUTH_CLIENT_ID = "987654321-carbon.apps.googleusercontent.com";
    private static final String OWNER_SUB = "200300400500600700";
    private static final String OWNER_EMAIL = "owner@example.com";
    private static final String DEVICE_SEAL = "mobile-seal-carbon-01";
    private static final String HOST_MAC = "aa:bb:cc:44:55:66";
    private static final String CLIENT_MAC = "11:22:33:aa:bb:cc";
    private static final String HOST_MACHINE_ID = "0123456789abcdef0123456789abcdef";
    private static final String HOST_PRODUCT_NAME = "workstation-linux-host";

    @Test
    public void lockedBuildAuthHelloEnforcesTranscriptHmacNonceLengthSkewAndReplay() throws Exception {
        // RETRO-CARBON-07: Mandatory locked-build transcriptHmacHex + >=32-hex nonceHex + overflow-safe skew
        Path tempDir = Files.createTempDirectory("rogterm-carbon-auth");
        MtlsWebSocketServer server = null;
        PtySessionManager ptyManager = null;
        try {
            MtlsFixture fx = createMtlsFixture(tempDir, true, false);
            ptyManager = new PtySessionManager(false, null);
            server = new MtlsWebSocketServer(
                    fx.config,
                    fx.serverSsl,
                    0,
                    InetAddress.getByName("127.0.0.1"),
                    fx.arpGate,
                    fx.oidcVerifier,
                    ptyManager);
            server.start();
            int port = server.boundPort();

            long nowSec = Instant.now().getEpochSecond();
            String validJwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 1800);

            // 1. Locked build MUST reject unsigned legacy AUTH_HELLO missing transcriptHmacHex
            String unsignedHello = WsEnvelopeCodec.encode(
                    WsEnvelope.authHello("req-unsigned", validJwt, DEVICE_SEAL));
            WsEnvelope unsignedResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, unsignedHello);
            Assert.assertEquals(unsignedResp.type(), WsEnvelope.TYPE_AUTH_ERROR);
            Assert.assertEquals(unsignedResp.code(), "MISSING_TRANSCRIPT_HMAC");

            // 2. Locked build MUST reject short < 32-hex nonceHex even with valid HMAC
            long nowMs = System.currentTimeMillis();
            String shortNonce = "0011223344556677"; // 16 hex chars (< 32 minimum)
            String shortHello = buildSignedAuthHelloJson(
                    "req-short-nonce",
                    validJwt,
                    fx.phoneDevHash,
                    nowMs,
                    shortNonce,
                    fx.serverSpki,
                    null);
            WsEnvelope shortNonceResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, shortHello);
            Assert.assertEquals(shortNonceResp.type(), WsEnvelope.TYPE_AUTH_ERROR);
            Assert.assertEquals(shortNonceResp.code(), "INVALID_NONCE");

            // 3. Overflow-safe ClockSkewValidator MUST reject timestampMs = Long.MIN_VALUE
            String validNonce1 = "aabbccddeeff00112233445566778899";
            String minTsHello = buildSignedAuthHelloJson(
                    "req-min-ts",
                    validJwt,
                    fx.phoneDevHash,
                    Long.MIN_VALUE,
                    validNonce1,
                    fx.serverSpki,
                    null);
            WsEnvelope minTsResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, minTsHello);
            Assert.assertEquals(minTsResp.type(), WsEnvelope.TYPE_AUTH_ERROR);
            Assert.assertEquals(minTsResp.code(), "CLOCK_SKEW");

            // 4. Valid signed AUTH_HELLO succeeds, stamps serverTimestampMs on AUTH_OK & PONG, and blocks replay
            long validTs = System.currentTimeMillis();
            String validNonce2 = "0123456789abcdef0123456789abcdef";
            String validHello = buildSignedAuthHelloJson(
                    "req-valid-1",
                    validJwt,
                    fx.phoneDevHash,
                    validTs,
                    validNonce2,
                    fx.serverSpki,
                    null);

            try (TestWsClient client = TestWsClient.connect(fx.clientSsl, port)) {
                client.sendText(validHello);
                WsEnvelope authOk = client.readNextEnvelope(3_000);
                Assert.assertEquals(authOk.type(), WsEnvelope.TYPE_AUTH_OK);
                Assert.assertNotNull(authOk.serverTimestampMs(), "AUTH_OK must stamp serverTimestampMs");
                Assert.assertTrue(authOk.serverTimestampMs() > 0L);

                WsEnvelope initialList = client.readNextEnvelope(3_000);
                Assert.assertEquals(initialList.type(), WsEnvelope.TYPE_SESSION_LIST);

                client.sendText(WsEnvelopeCodec.encode(WsEnvelope.ping("ping-1")));
                WsEnvelope pong = client.readUntilType(WsEnvelope.TYPE_PONG, 3_000);
                Assert.assertEquals(pong.requestId(), "ping-1");
                Assert.assertNotNull(pong.serverTimestampMs(), "PONG must stamp serverTimestampMs");
                Assert.assertTrue(pong.serverTimestampMs() > 0L);
            }

            // 5. Replaying exact same valid AUTH_HELLO MUST return NONCE_REPLAY
            WsEnvelope replayResp = sendSingleFrameAndReadFirstResponse(fx.clientSsl, port, validHello);
            Assert.assertEquals(replayResp.type(), WsEnvelope.TYPE_AUTH_ERROR);
            Assert.assertEquals(replayResp.code(), "NONCE_REPLAY");
        } finally {
            if (server != null) server.close();
            if (ptyManager != null) ptyManager.close();
            deleteRecursively(tempDir);
        }
    }

    @Test
    public void causalOutputBeforeExitResumeWatermarksRenameHealthAndHeartbeatTest() throws Exception {
        // RETRO-CARBON-08 & ADV1-09: Causal output-before-exit ordering, single SESSION_LIST on start,
        // resumeWatermarks 0-frame & delta & offline-exited catchup, SESSION_RENAME lock, SERVER_HEALTH,
        // and proactive PING dead-peer eviction.
        Path tempDir = Files.createTempDirectory("rogterm-carbon-causal");
        MtlsWebSocketServer server = null;
        PtySessionManager ptyManager = null;
        try {
            Path stateDir = tempDir.resolve("state");
            ServerRetrospectiveStore retroStore = new ServerRetrospectiveStore(stateDir, 64 * 1024L, 32);
            MtlsFixture fx = createMtlsFixture(tempDir, true, false);
            RuntimeDaemonConfig rtCfg = new RuntimeDaemonConfig.Builder(Map.of())
                    .stateDir(stateDir)
                    .hooksDir(tempDir.resolve("hooks"))
                    .tmuxDiscovery(false)
                    .build();
            ptyManager = new PtySessionManager(rtCfg);
            server = new MtlsWebSocketServer(
                    fx.config,
                    fx.serverSsl,
                    0,
                    InetAddress.getByName("127.0.0.1"),
                    fx.arpGate,
                    fx.oidcVerifier,
                    ptyManager,
                    null,
                    rtCfg,
                    retroStore,
                    () -> new MtlsWebSocketServer.ExternalTunnelHealth(true, 123456L, "OK"));
            server.start();
            int port = server.boundPort();

            long nowSec = Instant.now().getEpochSecond();
            String jwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 1800);

            // Prepare a rapid sub-millisecond Python script printing FINAL_LINE and exiting with code 42
            Path rapidScript = tempDir.resolve("rapid_exit_42.py");
            Files.writeString(
                    rapidScript,
                    "#!/usr/bin/env python3\nimport sys\nsys.stdout.write('FINAL_LINE\\n')\nsys.stdout.flush()\nraise SystemExit(42)\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(rapidScript, PosixFilePermissions.fromString("rwx------"));

            try (TestWsClient client = connectAuthenticated(
                    fx, port, jwt, "00010002000300040005000600070008", null)) {
                // Pause output writer briefly while rapid script launches & exits so both outputQueue
                // and controlQueue contain pending frames simultaneously, proving causal barrier ordering
                // AND proving PING -> PONG still bypasses session output backpressure (ADV1-09)!
                server.setPauseOutputWriterForTesting(true);
                client.sendText(WsEnvelopeCodec.encode(
                        WsEnvelope.sessionStart("start-rapid", "rapid-job", tempDir.toString(), 80, 24, rapidScript.toString())));

                // High-priority PING while output writer is paused MUST still receive PONG immediately!
                client.sendText(WsEnvelopeCodec.encode(WsEnvelope.ping("priority-ping")));
                List<WsEnvelope> bufferedBeforeUnpause = new ArrayList<>();
                WsEnvelope fastPong = null;
                long pongDeadline = System.currentTimeMillis() + 3_000L;
                while (System.currentTimeMillis() < pongDeadline) {
                    WsEnvelope env = client.readNextEnvelope(1_500);
                    if (WsEnvelope.TYPE_PONG.equals(env.type())) {
                        fastPong = env;
                        break;
                    }
                    bufferedBeforeUnpause.add(env);
                }
                Assert.assertNotNull(fastPong, "ADV1-09: PONG must not block behind paused session output queue");
                Assert.assertEquals(fastPong.requestId(), "priority-ping");

                // Unpause output writer and verify FINAL_LINE arrives strictly BEFORE SESSION_EXITED(42)
                server.setPauseOutputWriterForTesting(false);

                List<WsEnvelope> stream = new ArrayList<>(bufferedBeforeUnpause);
                boolean sawExited = false;
                long drainDeadline = System.currentTimeMillis() + 6_000L;
                while (!sawExited && System.currentTimeMillis() < drainDeadline) {
                    WsEnvelope env = client.readNextEnvelope(2_000);
                    stream.add(env);
                    if (WsEnvelope.TYPE_SESSION_EXITED.equals(env.type())) {
                        sawExited = true;
                    }
                }
                Assert.assertTrue(sawExited, "Must receive SESSION_EXITED for rapid script");

                int startListCount = 0;
                int finalLineIndex = -1;
                int exitedIndex = -1;
                int exitedCode = -1;
                StringBuilder outputAccum = new StringBuilder();
                for (int i = 0; i < stream.size(); i++) {
                    WsEnvelope env = stream.get(i);
                    if (WsEnvelope.TYPE_SESSION_LIST.equals(env.type()) && "start-rapid".equals(env.requestId())) {
                        startListCount++;
                    }
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type()) && env.dataBase64() != null) {
                        String chunkText = new String(Base64.getDecoder().decode(env.dataBase64()), StandardCharsets.UTF_8);
                        outputAccum.append(chunkText);
                        if (finalLineIndex < 0 && outputAccum.indexOf("FINAL_LINE") >= 0) {
                            finalLineIndex = i;
                        }
                    }
                    if (WsEnvelope.TYPE_SESSION_EXITED.equals(env.type())) {
                        exitedIndex = i;
                        exitedCode = env.exitCode() == null ? -1 : env.exitCode();
                    }
                }
                Assert.assertEquals(startListCount, 1, "SESSION_START must emit exactly 1 request-tagged SESSION_LIST");
                Assert.assertTrue(finalLineIndex >= 0, "SESSION_OUTPUT must deliver FINAL_LINE before exit, got: " + outputAccum);
                Assert.assertEquals(exitedCode, 42);
                Assert.assertTrue(
                        finalLineIndex < exitedIndex,
                        "Causal ordering violated: FINAL_LINE arrived at frame #" + finalLineIndex
                                + " vs SESSION_EXITED at frame #" + exitedIndex);

                // Verify SERVER_HEALTH_REQUEST -> SERVER_HEALTH telemetry snapshot
                client.sendText(WsEnvelopeCodec.encode(WsEnvelope.serverHealthRequest("health-1")));
                WsEnvelope healthEnv = client.readUntilType(WsEnvelope.TYPE_SERVER_HEALTH, 3_000);
                Assert.assertEquals(healthEnv.requestId(), "health-1");
                Assert.assertNotNull(healthEnv.serverHealth());
                Assert.assertEquals(healthEnv.serverHealth().daemonVersion(), RogDaemonMain.VERSION);
                Assert.assertTrue(healthEnv.serverHealth().cloudflaredAlive());
                Assert.assertEquals(healthEnv.serverHealth().lastBeaconStatus(), "OK");
                Assert.assertTrue(healthEnv.serverHealth().retainedExitedSessionsCount() >= 1);
            }

            // Start a persistent interactive shell session to test SESSION_RENAME & resumeWatermarks catch-up
            Path holdScript = tempDir.resolve("interactive_echo.py");
            Files.writeString(
                    holdScript,
                    "#!/usr/bin/env python3\nimport sys\nsys.stdout.write('BOOT_MARK\\n')\nsys.stdout.flush()\n"
                            + "for line in sys.stdin:\n"
                            + "    cmd = line.strip()\n"
                            + "    if cmd.startswith('EXIT:'):\n"
                            + "        sys.stdout.write('OFFLINE_GOODBYE\\n')\n"
                            + "        sys.stdout.flush()\n"
                            + "        raise SystemExit(int(cmd.split(':', 1)[1]))\n"
                            + "    sys.stdout.write('ECHO:' + cmd + '\\n')\n"
                            + "    sys.stdout.flush()\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(holdScript, PosixFilePermissions.fromString("rwx------"));

            SessionSummary liveSummary = ptyManager.startSession(
                    "initial-tab", tempDir.toString(), 80, 24, holdScript.toString());
            String liveSid = liveSummary.sessionId();

            // Wait until BOOT_MARK is written into scrollback
            long bootWatermark = awaitScrollbackContains(ptyManager, liveSid, "BOOT_MARK", 4_000L);
            Assert.assertTrue(bootWatermark > 0L);

            // Reconnect #1 with exact watermark == currentTotal -> 0 SESSION_OUTPUT frames + SESSION_REPLAY_COMPLETE
            try (TestWsClient c1 = connectAuthenticated(
                    fx, port, jwt, "10010002000300040005000600070008", Map.of(liveSid, bootWatermark))) {
                List<WsEnvelope> untilComplete = c1.readFramesUntilReplayComplete(liveSid, 3_000L);
                long dataFrames = untilComplete.stream()
                        .filter(e -> WsEnvelope.TYPE_SESSION_OUTPUT.equals(e.type())
                                && liveSid.equals(e.sessionId())
                                && !Boolean.TRUE.equals(e.replayComplete()))
                        .count();
                Assert.assertEquals(dataFrames, 0L, "Unchanged watermark reconnect must emit 0 SESSION_OUTPUT frames");
                WsEnvelope complete = untilComplete.get(untilComplete.size() - 1);
                Assert.assertEquals(complete.endOffset(), Long.valueOf(bootWatermark));
                Assert.assertFalse(Boolean.TRUE.equals(complete.partialReplay()));

                // Test SESSION_RENAME customTitleLocked persistence
                c1.sendText(WsEnvelopeCodec.encode(WsEnvelope.sessionRename("ren-1", liveSid, "Custom Build Tab")));
                WsEnvelope renamedList = c1.readUntilSessionTitle(liveSid, "Custom Build Tab", 3_000L);
                SessionSummary matched = renamedList.sessions().stream()
                        .filter(s -> liveSid.equals(s.sessionId()))
                        .findFirst()
                        .orElseThrow();
                Assert.assertTrue(matched.customTitleLocked(), "Renamed tab must set customTitleLocked=true");
            }

            // Produce delta output while client is offline, then reconnect #2 with bootWatermark -> exact delta only
            ptyManager.sendInput(liveSid, "DELTA_PAYLOAD_123\n".getBytes(StandardCharsets.UTF_8));
            long postDeltaWatermark = awaitScrollbackContains(ptyManager, liveSid, "ECHO:DELTA_PAYLOAD_123", 4_000L);
            Assert.assertTrue(postDeltaWatermark > bootWatermark);

            try (TestWsClient c2 = connectAuthenticated(
                    fx, port, jwt, "20010002000300040005000600070008", Map.of(liveSid, bootWatermark))) {
                List<WsEnvelope> deltaFrames = c2.readFramesUntilReplayComplete(liveSid, 3_000L);
                StringBuilder deltaText = new StringBuilder();
                for (WsEnvelope env : deltaFrames) {
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type())
                            && liveSid.equals(env.sessionId())
                            && !Boolean.TRUE.equals(env.replayComplete())) {
                        Assert.assertNotNull(env.startOffset());
                        Assert.assertTrue(env.startOffset() >= bootWatermark);
                        deltaText.append(new String(
                                Base64.getDecoder().decode(env.dataBase64()), StandardCharsets.UTF_8));
                    }
                }
                Assert.assertTrue(deltaText.toString().contains("ECHO:DELTA_PAYLOAD_123"));
                Assert.assertFalse(
                        deltaText.toString().contains("BOOT_MARK"),
                        "Delta catch-up must not re-stream bytes prior to bootWatermark");
            }

            // Now exit session while client is offline; reconnect #3 with postDeltaWatermark must deliver
            // OFFLINE_GOODBYE + SESSION_EXITED(7) from recentlyExitedScrollbacks!
            ptyManager.sendInput(liveSid, "EXIT:7\n".getBytes(StandardCharsets.UTF_8));
            long exitWaitDeadline = System.currentTimeMillis() + 4_000L;
            while (ptyManager.getRecentExitedScrollback(liveSid, System.currentTimeMillis()) == null
                    && System.currentTimeMillis() < exitWaitDeadline) {
                Thread.sleep(25L);
            }
            Assert.assertNotNull(ptyManager.getRecentExitedScrollback(liveSid, System.currentTimeMillis()));

            try (TestWsClient c3 = TestWsClient.connect(fx.clientSsl, port)) {
                String hello3 = buildSignedAuthHelloJson(
                        "auth-300100",
                        jwt,
                        fx.phoneDevHash,
                        System.currentTimeMillis(),
                        "30010002000300040005000600070008",
                        fx.serverSpki,
                        Map.of(liveSid, postDeltaWatermark));
                c3.sendText(hello3);
                WsEnvelope authOk3 = c3.readNextEnvelope(4_000);
                Assert.assertEquals(authOk3.type(), WsEnvelope.TYPE_AUTH_OK);

                // Stage5-A01: SESSION_OUTPUT + SESSION_REPLAY_COMPLETE + SESSION_EXITED(7) MUST arrive
                // strictly BEFORE the initial SESSION_LIST so the client never evicts liveSid prematurely!
                StringBuilder offlineTail = new StringBuilder();
                WsEnvelope offlineExited = null;
                WsEnvelope deferredInitList = null;
                int outputIdx = -1;
                int exitedIdx = -1;
                int listIdx = -1;
                int seqIdx = 0;
                long catchupDeadline = System.currentTimeMillis() + 4_000L;
                while ((offlineExited == null || deferredInitList == null)
                        && System.currentTimeMillis() < catchupDeadline) {
                    WsEnvelope env = c3.readNextEnvelope(1_500);
                    seqIdx++;
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type()) && liveSid.equals(env.sessionId())) {
                        if (outputIdx < 0) outputIdx = seqIdx;
                        offlineTail.append(new String(
                                Base64.getDecoder().decode(env.dataBase64()), StandardCharsets.UTF_8));
                    } else if (WsEnvelope.TYPE_SESSION_EXITED.equals(env.type()) && liveSid.equals(env.sessionId())) {
                        offlineExited = env;
                        exitedIdx = seqIdx;
                    } else if (WsEnvelope.TYPE_SESSION_LIST.equals(env.type())) {
                        deferredInitList = env;
                        listIdx = seqIdx;
                    }
                }
                Assert.assertNotNull(offlineExited, "Offline-exited session in resumeWatermarks must emit SESSION_EXITED");
                Assert.assertNotNull(deferredInitList, "Deferred initial SESSION_LIST must arrive after offline catch-up");
                Assert.assertEquals(offlineExited.exitCode(), Integer.valueOf(7));
                Assert.assertTrue(offlineTail.toString().contains("OFFLINE_GOODBYE"));
                Assert.assertTrue(
                        outputIdx > 0 && exitedIdx > outputIdx && listIdx > exitedIdx,
                        "Stage5-A01 ordering violation: expected SESSION_OUTPUT(" + outputIdx
                                + ") < SESSION_EXITED(" + exitedIdx + ") < SESSION_LIST(" + listIdx + ")");
            }

            // Proactive server PING + dead-peer eviction test (50ms ping, 80ms pong timeout)
            server.setHeartbeatIntervalsForTesting(60L, 80L);
            TestWsClient silentPeer = connectAuthenticated(
                    fx, port, jwt, "40010002000300040005000600070008", null);
            try {
                boolean sawServerPing = silentPeer.awaitRawPingOpcode(1_500L);
                Assert.assertTrue(sawServerPing, "Server must emit proactive RFC 6455 PING frame on idle socket");
                // Do NOT reply with PONG; verify server evicts dead peer cleanly
                long evictDeadline = System.currentTimeMillis() + 2_500L;
                while (server.activeClientCount() > 0 && System.currentTimeMillis() < evictDeadline) {
                    Thread.sleep(40L);
                }
                Assert.assertEquals(server.activeClientCount(), 0, "Unresponsive peer must be evicted after pong timeout");
            } finally {
                silentPeer.close();
            }
        } finally {
            if (server != null) server.close();
            if (ptyManager != null) ptyManager.close();
            deleteRecursively(tempDir);
        }
    }

    @Test
    public void linuxProcTreeMultiThreadTaskChildrenAndPidReuseTest() throws Exception {
        // RETRO-CARBON-09: Traverse all /proc/<pid>/task/<tid>/children and reset CPU state on startTimeTicks change
        Path fakeProc = Files.createTempDirectory("rogterm-carbon-proc");
        try {
            // Root shell PID 100 -> multi-threaded agent PID 200 (main tid 200 has empty children, worker tid 205 forked tool PID 300!)
            writeFakeProcProcess(fakeProc, 100, 1, 100, 100, "S", 10L, 5L, 1_000L, "bash", List.of("bash"), Map.of(100, "200"));
            writeFakeProcProcess(
                    fakeProc,
                    200,
                    100,
                    200,
                    200,
                    "S",
                    40L,
                    10L,
                    2_000L,
                    "node",
                    List.of("node", "/usr/local/bin/codex"),
                    Map.of(200, "", 205, "300"));
            writeFakeProcProcess(
                    fakeProc,
                    300,
                    200,
                    200,
                    200,
                    "S",
                    20L,
                    5L,
                    3_000L,
                    "git",
                    List.of("git", "status"),
                    Map.of(300, ""));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            long t0 = 50_000L;
            ProcSnapshot snap1 = inspector.inspectSessionTree("sid-mt", 100L, t0);
            Assert.assertEquals(snap1.agentKind(), AgentKind.CODEX);
            Assert.assertTrue(
                    snap1.activeToolChildCount() >= 1,
                    "Worker-thread child /proc/200/task/205/children -> PID 300 MUST be discovered");

            // Advance beyond TOOL_CHILD_IDLE_GRADUATION_MS (120s) with zero CPU change -> PID 300 graduates to idle (0 active)
            long tGraduated = t0 + LinuxProcTreeInspector.TOOL_CHILD_IDLE_GRADUATION_MS + 5_000L;
            ProcSnapshot snapIdle = inspector.inspectSessionTree("sid-mt", 100L, tGraduated);
            Assert.assertEquals(snapIdle.activeToolChildCount(), 0, "Stalled child with 0 jiffies should graduate idle");

            // Now simulate OS PID reuse of PID 300 with IDENTICAL 25 total CPU ticks (20+5) but NEW startTimeTicks (9_500L)!
            writeFakeProcProcess(
                    fakeProc,
                    300,
                    200,
                    200,
                    200,
                    "S",
                    20L,
                    5L,
                    9_500L,
                    "cargo",
                    List.of("cargo", "test"),
                    Map.of(300, ""));
            ProcSnapshot snapReused = inspector.inspectSessionTree("sid-mt", 100L, tGraduated + 500L);
            Assert.assertEquals(
                    snapReused.activeToolChildCount(),
                    1,
                    "Reused PID with new startTimeTicks MUST reset ChildCpuState and count as active!");

            // Overflow guard on parsePositiveLong
            Assert.assertEquals(LinuxProcTreeInspector.parsePositiveLong("9223372036854775807"), Long.MAX_VALUE);
            Assert.assertEquals(
                    LinuxProcTreeInspector.parsePositiveLong("9223372036854775808"),
                    -1L,
                    "Overflowing 64-bit integer in /proc stat must return -1 rather than wrapping negative");
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test
    public void hookSignalReaderNoFollowCacheKeyAndEpochSecondsNormalizationTest() throws Exception {
        // RETRO-CARBON-10: Atomic O_NOFOLLOW, (fileKey, mtime, size) cache key, and 10-digit epoch-second normalization
        Path tempDir = Files.createTempDirectory("rogterm-carbon-hooks");
        try {
            Path realDir = tempDir.resolve("signals");
            Files.createDirectories(realDir);
            HookSignalReader reader = new HookSignalReader(realDir);

            long fixedNowSec = 1_765_000_100L;
            long fixedNowMs = fixedNowSec * 1000L;

            // 1. 10-digit Unix epoch-seconds timestamp MUST normalize cleanly to milliseconds
            Path sigFile = reader.resolveSignalFile("sess-1");
            String payloadShort = "{\"state\":\"finished\",\"preview\":\"done\",\"timestamp\":" + (fixedNowSec - 2) + "}";
            Files.writeString(sigFile, payloadShort, StandardCharsets.UTF_8);
            FileTime frozenMtime = FileTime.fromMillis(fixedNowMs - 2_000L);
            Files.setLastModifiedTime(sigFile, frozenMtime);

            HookSignal firstRead = reader.readSignal("sess-1", fixedNowMs);
            Assert.assertTrue(firstRead.isPresent(), "10-digit epoch-second hook timestamp must be normalized and accepted");
            Assert.assertEquals(firstRead.state(), "finished");
            Assert.assertEquals(firstRead.timestampMs(), (fixedNowSec - 2) * 1000L);

            // 2. Same-millisecond mtime write with different byte size MUST invalidate (fileKey, mtime, size) cache!
            String payloadLonger =
                    "{\"state\":\"waiting_input\",\"preview\":\"updated-same-ms-longer-payload\",\"timestamp\":"
                            + (fixedNowSec - 1) + "}";
            Files.writeString(sigFile, payloadLonger, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(sigFile, frozenMtime);

            HookSignal secondRead = reader.readSignal("sess-1", fixedNowMs);
            Assert.assertTrue(secondRead.isPresent());
            Assert.assertEquals(
                    secondRead.state(),
                    "waiting_input",
                    "Same-mtime hook update with changed byte length must bust cache and return fresh signal");

            // 3. Symlink signal file MUST be rejected via O_NOFOLLOW
            Path targetOutside = tempDir.resolve("outside.json");
            Files.writeString(targetOutside, payloadShort, StandardCharsets.UTF_8);
            Path symlinkSignal = reader.resolveSignalFile("sess-symlink");
            Files.createSymbolicLink(symlinkSignal, targetOutside);
            Assert.assertFalse(reader.readSignal("sess-symlink", fixedNowMs).isPresent(), "Symlink signal file must be rejected");

            // 4. Symlink signals directory MUST be rejected
            Path symlinkDir = tempDir.resolve("signals-link");
            Files.createSymbolicLink(symlinkDir, realDir);
            HookSignalReader symlinkDirReader = new HookSignalReader(symlinkDir);
            Assert.assertFalse(symlinkDirReader.readSignal("sess-1", fixedNowMs).isPresent(), "Symlink signalsDir must be rejected");
        } finally {
            deleteRecursively(tempDir);
        }
    }

    @Test
    public void googleOidcVerifierJwtCapAzpIatAndLockFreeSingleFlightJwksTest() throws Exception {
        // RETRO-CARBON-11: 16 KiB JWT cap, StrictJson depth cap, azp & iat checks, lock-free JWKS refresh + stale-if-error
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair kp = rsaGen.generateKeyPair();
        String jwks = buildJwks("kid-oidc-carbon", (RSAPublicKey) kp.getPublic());

        String googleHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL);
        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX, "aa".repeat(32), "bb".repeat(32), "cc".repeat(32), googleHash,
                OAUTH_CLIENT_ID, "dd".repeat(32), "/tmp/unused.p12", "pass".toCharArray(), true, false);

        AtomicLong epochSec = new AtomicLong(1_800_000_000L);
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return Instant.ofEpochSecond(epochSec.get());
            }
        };

        AtomicInteger fetchCalls = new AtomicInteger(0);
        AtomicInteger shouldFailFetch = new AtomicInteger(0);
        CountDownLatch fetchEntered = new CountDownLatch(1);
        CountDownLatch allowFetchReturn = new CountDownLatch(1);

        GoogleOidcVerifier verifier = new GoogleOidcVerifier(
                cfg,
                () -> {
                    int callNum = fetchCalls.incrementAndGet();
                    if (callNum == 2) {
                        fetchEntered.countDown();
                        try {
                            allowFetchReturn.await(3, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    if (shouldFailFetch.get() > 0) {
                        throw new IOException("Simulated upstream JWKS outage");
                    }
                    return new GoogleOidcVerifier.JwksResponse(jwks, Optional.of("public, max-age=60"));
                },
                mutableClock);

        // 1. > 16 KiB oversized JWT rejected immediately before JSON/JCA parsing
        String oversizedJwt = "a".repeat(GoogleOidcVerifier.MAX_JWT_CHARS + 1);
        Assert.assertTrue(verifier.verify(oversizedJwt) instanceof GoogleOidcVerifier.VerificationResult.Rejected);
        Assert.assertEquals(fetchCalls.get(), 0, "Oversized JWT must be rejected before fetching JWKS");

        // 2. Valid JWT populates JWKS cache
        long now = epochSec.get();
        String validJwt = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now - 10,
                now + 3600);
        Assert.assertTrue(verifier.verify(validJwt) instanceof GoogleOidcVerifier.VerificationResult.Verified);
        Assert.assertEquals(fetchCalls.get(), 1);

        // 3. Mismatched azp claim MUST be rejected even when aud matches!
        String wrongAzpJwt = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                "evil-other-client.apps.googleusercontent.com",
                OWNER_SUB,
                OWNER_EMAIL,
                now - 10,
                now + 3600);
        GoogleOidcVerifier.VerificationResult azpRes = verifier.verify(wrongAzpJwt);
        Assert.assertTrue(azpRes instanceof GoogleOidcVerifier.VerificationResult.Rejected);

        // 4. Future iat beyond clock skew tolerance MUST be rejected
        String futureIatJwt = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now + GoogleOidcVerifier.CLOCK_SKEW_SECONDS + 45L,
                now + 3600);
        Assert.assertTrue(verifier.verify(futureIatJwt) instanceof GoogleOidcVerifier.VerificationResult.Rejected);

        // 5. Lock-free single-flight refresh + stale-if-error: expire max-age (60s -> +120s), stall refresh #2,
        // and verify concurrent threads neither stampede nor fail while pinned kid is within 24h stale-if-error!
        epochSec.addAndGet(120L);
        long now2 = epochSec.get();
        String validJwt2 = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now2 - 5,
                now2 + 3600);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<GoogleOidcVerifier.VerificationResult> slowRefresh = pool.submit(() -> verifier.verify(validJwt2));
            Assert.assertTrue(fetchEntered.await(2, TimeUnit.SECONDS));

            // Concurrent thread verifying cached kid while refreshFetchLock is busy returns immediately via stale-if-error!
            Future<GoogleOidcVerifier.VerificationResult> fastConcurrent = pool.submit(() -> verifier.verify(validJwt2));
            GoogleOidcVerifier.VerificationResult fastRes = fastConcurrent.get(500, TimeUnit.MILLISECONDS);
            Assert.assertTrue(
                    fastRes instanceof GoogleOidcVerifier.VerificationResult.Verified,
                    "Concurrent verify must succeed lock-free using pinned kid while background fetch is in flight");

            allowFetchReturn.countDown();
            Assert.assertTrue(slowRefresh.get(2, TimeUnit.SECONDS) instanceof GoogleOidcVerifier.VerificationResult.Verified);
            Assert.assertEquals(fetchCalls.get(), 2, "Single-flight lock must prevent duplicate JWKS fetches");
        } finally {
            allowFetchReturn.countDown();
            pool.shutdownNow();
        }

        // 6. Upstream outage honors 15s failure backoff and 24h stale-if-error
        shouldFailFetch.set(1);
        epochSec.addAndGet(120L);
        long now3 = epochSec.get();
        String validJwt3 = signRsaJwt(
                kp.getPrivate(),
                "kid-oidc-carbon",
                OAUTH_CLIENT_ID,
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                now3 - 5,
                now3 + 3600);
        Assert.assertTrue(verifier.verify(validJwt3) instanceof GoogleOidcVerifier.VerificationResult.Verified);
        int callsAfterFirstFailure = fetchCalls.get();
        epochSec.addAndGet(5L); // Within 15s failure backoff window -> zero extra network call
        Assert.assertTrue(verifier.verify(validJwt3) instanceof GoogleOidcVerifier.VerificationResult.Verified);
        Assert.assertEquals(fetchCalls.get(), callsAfterFirstFailure, "15s failure backoff must suppress retry storm");

        // 7. Bounded JWKS stream rejects > 256 KiB payload
        byte[] oversizedJwks = new byte[GoogleOidcVerifier.MAX_JWKS_BYTES + 16];
        Arrays.fill(oversizedJwks, (byte) ' ');
        Assert.expectThrows(
                IOException.class,
                () -> GoogleOidcVerifier.HttpGoogleJwksProvider.readBoundedUtf8(
                        new ByteArrayInputStream(oversizedJwks), GoogleOidcVerifier.MAX_JWKS_BYTES));
    }

    @Test
    public void boundedProcessRunnerArpMacGateAndHardwareGuardCrossOsParityTest() throws Exception {
        // RETRO-CARBON-11 & RETRO-CARBON-12: >64 KiB pipe drain without deadlock, metric-sorted routes,
        // ROG_NIC_INTERFACE enforcement, IPv6 link-local/ULA neighbor check, 18 virtual NIC prefixes,
        // Windows reg/CIM + Darwin ioreg/ifconfig parsers, redacted --probe, and 0600 host-dock-seal.hmac.
        Path tempDir = Files.createTempDirectory("rogterm-carbon-sys");
        try {
            // 1. BoundedProcessRunner drains 160 KiB (> 64 KiB OS pipe capacity) without deadlock and enforces cap
            Optional<BoundedProcessRunner.ProcessResult> bigOut = BoundedProcessRunner.run(
                    List.of("python3", "-c", "import sys; sys.stdout.write('X' * 163840)"),
                    5_000L,
                    65_536);
            Assert.assertTrue(bigOut.isPresent());
            Assert.assertTrue(bigOut.get().isSuccess());
            Assert.assertTrue(bigOut.get().truncated());
            Assert.assertEquals(bigOut.get().stdout().length(), 65_536);

            // Timeout destruction test
            Optional<BoundedProcessRunner.ProcessResult> timedOut = BoundedProcessRunner.run(
                    List.of("python3", "-c", "import time; time.sleep(10)"),
                    150L,
                    4096);
            Assert.assertTrue(timedOut.isPresent());
            Assert.assertTrue(timedOut.get().timedOut());

            // 2. Metric-sorted /proc/net/route default gateway parser
            List<String> routeLines = List.of(
                    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
                    "eth0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0",
                    "wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0");
            // FE01A8C0 little-endian hex = 192.168.1.254 (metric 100 beats metric 600!)
            Assert.assertEquals(
                    KernelArpMacGate.parseLinuxDefaultGatewayFromRouteLines(routeLines, ""),
                    Optional.of("192.168.1.254"));
            Assert.assertEquals(
                    KernelArpMacGate.parseLinuxDefaultGatewayFromRouteLines(routeLines, "eth0"),
                    Optional.of("192.168.2.1"));

            // 3. KernelArpMacGate: ROG_NIC_INTERFACE enforcement + IPv6 link-local & ULA neighbor verification
            String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CLIENT_MAC);
            BuildLockConfig nicLockedCfg = new BuildLockConfig(
                    SALT_HEX,
                    "aa".repeat(32),
                    "ff".repeat(32),
                    phoneMacHash,
                    "cc".repeat(32),
                    "dd".repeat(32),
                    OAUTH_CLIENT_ID,
                    "ee".repeat(32),
                    "/tmp/unused.p12",
                    "pass".toCharArray(),
                    true,
                    false,
                    LockHashEngine.PBKDF2_ITERATIONS,
                    "wlan0",
                    null);

            Path arpTable = tempDir.resolve("proc_arp");
            Files.writeString(
                    arpTable,
                    "IP address       HW type     Flags       HW address            Mask     Device\n"
                            + "10.0.0.50        0x1         0x2         " + CLIENT_MAC + "     *        eth0\n"
                            + "10.0.0.51        0x1         0x2         " + CLIENT_MAC + "     *        wlan0\n",
                    StandardCharsets.UTF_8);

            List<List<String>> capturedCommands = new ArrayList<>();
            KernelArpMacGate hybridGate = new KernelArpMacGate(
                    nicLockedCfg,
                    arpTable,
                    (argv, timeoutMs) -> {
                        capturedCommands.add(argv);
                        if (argv.contains("-6") && argv.stream().anyMatch(a -> a.startsWith("fe80:"))) {
                            return Optional.of("fe80::1234 dev wlan0 lladdr " + CLIENT_MAC + " REACHABLE\n");
                        }
                        if (argv.contains("-6") && argv.stream().anyMatch(a -> a.startsWith("fd12:3456:"))) {
                            return Optional.of("fd12:3456::9 dev eth0 lladdr " + CLIENT_MAC + " STALE\n");
                        }
                        return Optional.empty();
                    },
                    false,
                    false);

            // Wrong interface (eth0 != wlan0) rejected even with matching MAC
            Assert.assertTrue(
                    hybridGate.evaluate(InetAddress.getByName("10.0.0.50")) instanceof KernelArpMacGate.GateDecision.Rejected);
            // Matching interface (wlan0) allowed
            Assert.assertTrue(
                    hybridGate.evaluate(InetAddress.getByName("10.0.0.51")) instanceof KernelArpMacGate.GateDecision.Allowed);
            // IPv6 link-local fe80::1234 checked via ip -6 neigh on wlan0 (NOT bypassed as IPv6-WAN!)
            Inet6Address linkLocalV6 = (Inet6Address) InetAddress.getByName("fe80::1234");
            Assert.assertTrue(KernelArpMacGate.isLocalLanIpv6(linkLocalV6));
            Assert.assertTrue(
                    hybridGate.evaluate(linkLocalV6) instanceof KernelArpMacGate.GateDecision.Allowed);
            // IPv6 ULA fd12:3456::9 on wrong interface eth0 rejected (proving ULA is treated as local LAN, not WAN!)
            Inet6Address ulaV6 = (Inet6Address) InetAddress.getByName("fd12:3456::9");
            Assert.assertTrue(KernelArpMacGate.isLocalLanIpv6(ulaV6));
            Assert.assertTrue(
                    hybridGate.evaluate(ulaV6) instanceof KernelArpMacGate.GateDecision.Rejected);
            // Global unicast IPv6 (2001:4860:4860::8888) in hybrid mode -> AllowedInternetCryptoBound
            Assert.assertTrue(
                    hybridGate.evaluate(InetAddress.getByName("2001:4860:4860::8888"))
                            instanceof KernelArpMacGate.GateDecision.AllowedInternetCryptoBound);

            // 4. RogHardwareGuard: 18 virtual prefixes, Windows reg/Darwin parsers, redacted diagnostics, 0600 dock seal
            Assert.assertEquals(RogHardwareGuard.IGNORED_IFACE_PREFIXES.size(), 18);
            for (String sampleIface : List.of("lo", "docker0", "veth9a", "tailscale0", "utun3", "awdl0", "llw0", "bridge0")) {
                Assert.assertTrue(RogHardwareGuard.isIgnoredInterfaceName(sampleIface), "Must ignore " + sampleIface);
            }
            Assert.assertFalse(RogHardwareGuard.isIgnoredInterfaceName("en0"));
            Assert.assertFalse(RogHardwareGuard.isIgnoredInterfaceName("wlp2s0"));

            String winRegSample = "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS\r\n"
                    + "    SystemProductName    REG_SZ    Workstation-Pro-X1\r\n";
            Assert.assertEquals(
                    RogHardwareGuard.parseWindowsRegQueryValue(winRegSample, "SystemProductName"),
                    "Workstation-Pro-X1");

            String darwinIoregSample = "+-o Root  <class IORegistryEntry>\n"
                    + "    \"IOPlatformUUID\" = \"550E8400-E29B-41D4-A716-446655440000\"\n"
                    + "    \"model\" = <\"WorkstationMac15,6\">\n";
            Assert.assertEquals(
                    RogHardwareGuard.parseDarwinIoregField(darwinIoregSample, "IOPlatformUUID"),
                    "550E8400-E29B-41D4-A716-446655440000");
            Assert.assertEquals(
                    RogHardwareGuard.parseDarwinIoregField(darwinIoregSample, "model"),
                    "WorkstationMac15,6");

            String darwinIfconfigSample =
                    "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
                            + "\tinet 127.0.0.1 netmask 0xff000000\n"
                            + "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                            + "\tether aa:bb:cc:44:55:66\n"
                            + "awdl0: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1484\n"
                            + "\tether de:ad:be:ef:00:11\n";
            List<RogHardwareGuard.NicEntry> macNics =
                    RogHardwareGuard.parseMacOsIfconfigNics(darwinIfconfigSample);
            Assert.assertEquals(macNics.size(), 1);
            Assert.assertEquals(macNics.get(0).interfaceName(), "en0");
            Assert.assertEquals(macNics.get(0).normalizedMac(), HOST_MAC);

            // Redacted diagnostics must NOT contain raw MAC or raw machine-id
            String hostLockHash = LockHashEngine.computeSaltedHashHex(
                    SALT_HEX, HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME);
            BuildLockConfig hwCfg = new BuildLockConfig(
                    SALT_HEX, hostLockHash, phoneMacHash, "cc".repeat(32), "dd".repeat(32),
                    OAUTH_CLIENT_ID, "ee".repeat(32), "/tmp/unused.p12", "pass".toCharArray(), true, false);
            Path fakeHome = tempDir.resolve("fake-home");
            Files.createDirectories(fakeHome);
            String prevHome = System.getProperty("user.home");
            try {
                System.setProperty("user.home", fakeHome.toString());
                RogHardwareGuard guard = new RogHardwareGuard(hwCfg, new RogHardwareGuard.HardwareProbe() {
                    @Override public String osName() { return "Linux"; }
                    @Override public List<RogHardwareGuard.NicEntry> readPhysicalNics() {
                        return List.of(new RogHardwareGuard.NicEntry("enp3s0", HOST_MAC));
                    }
                    @Override public String readMachineId() { return HOST_MACHINE_ID; }
                    @Override public String readProductName() { return HOST_PRODUCT_NAME; }
                    @Override public String readBoardName() { return "board-generic-01"; }
                });
                RogHardwareGuard.FingerprintReport report = guard.verifyStrictOrAbort();
                String diag = report.formatDiagnostics(SALT_HEX);
                Assert.assertFalse(diag.contains(HOST_MAC), "--probe diagnostics must redact raw hardware MAC");
                Assert.assertFalse(diag.contains(HOST_MACHINE_ID), "--probe diagnostics must redact raw machine-id");
                Assert.assertTrue(diag.contains("enp3s0"));

                Path dockSeal = fakeHome.resolve(".config").resolve("rog-pocket-term").resolve("host-dock-seal.hmac");
                Assert.assertTrue(Files.exists(dockSeal, LinkOption.NOFOLLOW_LINKS));
                Set<PosixFilePermission> perms = Files.getPosixFilePermissions(dockSeal, LinkOption.NOFOLLOW_LINKS);
                Assert.assertEquals(perms, PosixFilePermissions.fromString("rw-------"));
            } finally {
                if (prevHome != null) {
                    System.setProperty("user.home", prevHome);
                }
            }
        } finally {
            deleteRecursively(tempDir);
        }
    }

    @Test
    public void configPrecedenceExtractedBridgesRetrospectiveStoreAndDoctorCliTest() throws Exception {
        // RETRO-CARBON-12: External 0600 config & daemon.properties precedence, extracted 0500 Python bridges,
        // 0600 rolling ServerRetrospectiveStore with PII redaction, zero-argv cloudflared command, --version & --doctor.
        Path tempDir = Files.createTempDirectory("rogterm-carbon-cli");
        try {
            // 1. BuildLockConfig rejects 0644 world-readable external config and accepts 0600 external config
            Path insecureProps = tempDir.resolve("insecure-lock.properties");
            String sealedHostHash = LockHashEngine.computeSaltedHashHex(
                    SALT_HEX,
                    HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME,
                    250_000);

            writeSampleLockProperties(insecureProps, tempDir.resolve("missing.p12"), sealedHostHash);
            Files.setPosixFilePermissions(insecureProps, PosixFilePermissions.fromString("rw-r--r--"));
            Assert.expectThrows(
                    SecurityException.class,
                    () -> BuildLockConfig.loadWithPrecedence(insecureProps, Map.of()));

            char[] ksPass = "doctor-test-pass".toCharArray();
            Path serverKsPath = tempDir.resolve("sealed-server.p12");
            generatePkcs12(serverKsPath, "server", "CN=workstation.local", ksPass);
            Files.setPosixFilePermissions(serverKsPath, PosixFilePermissions.fromString("rw-------"));

            Path secureProps = tempDir.resolve("rogterm-lock.properties");
            writeSampleLockProperties(secureProps, serverKsPath, sealedHostHash);
            Files.setPosixFilePermissions(secureProps, PosixFilePermissions.fromString("rw-------"));

            BuildLockConfig loadedCfg = BuildLockConfig.loadWithPrecedence(null, Map.of("ROGTERM_CONFIG", secureProps.toString()));
            Assert.assertEquals(loadedCfg.pbkdf2Iterations(), 250_000);
            Assert.assertEquals(loadedCfg.rogNicInterface(), "enp4s0");
            Assert.assertEquals(loadedCfg.serverKeystorePath(), Optional.of(serverKsPath.toAbsolutePath().normalize()));

            // 2. RuntimeDaemonConfig precedence: defaults < 0600 daemon.properties < ROGTERM_* env < CLI flags
            Path daemonProps = tempDir.resolve("daemon.properties");
            Files.writeString(
                    daemonProps,
                    "port=9550\nmaxSessions=16\nbeaconEnabled=true\nscrollbackBytes=1048576\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(daemonProps, PosixFilePermissions.fromString("rw-------"));

            Map<String, String> env = new HashMap<>();
            env.put("ROGTERM_MAX_SESSIONS", "48");
            env.put("ROGTERM_BEACON_ENABLED", "false");
            RuntimeDaemonConfig.Builder rtBuilder = RuntimeDaemonConfig.builderWithFileAndEnv(daemonProps, env);
            RogDaemonMain.CliOptions cliOpts = RogDaemonMain.parseArgs(new String[]{
                    "--port", "9660", "--max-sessions", "999" // 999 clamps to MAX_MAX_SESSIONS = 128
            });
            cliOpts.runtimeOverrides().applyTo(rtBuilder);
            RuntimeDaemonConfig merged = rtBuilder.build();
            Assert.assertEquals(merged.port(), 9660, "CLI flag must override daemon.properties");
            Assert.assertFalse(merged.beaconEnabled(), "ROGTERM_* env must override daemon.properties");
            Assert.assertEquals(merged.maxSessions(), RuntimeDaemonConfig.MAX_MAX_SESSIONS, "Clamped CLI override must win");
            Assert.assertEquals(merged.scrollbackBytes(), 1_048_576, "daemon.properties must override default");

            // 3. Extracted 0500 SHA-256 verified Python PTY bridges
            try (PtySessionManager mgr = new PtySessionManager(
                    new RuntimeDaemonConfig.Builder(Map.of()).stateDir(tempDir.resolve("rt-state")).tmuxDiscovery(false).build())) {
                Path posixBridge = mgr.materializedPosixBridgePath();
                Path tmuxBridge = mgr.materializedTmuxBridgePath();
                Assert.assertTrue(Files.isRegularFile(posixBridge, LinkOption.NOFOLLOW_LINKS));
                Assert.assertTrue(Files.isRegularFile(tmuxBridge, LinkOption.NOFOLLOW_LINKS));
                Assert.assertEquals(
                        Files.getPosixFilePermissions(posixBridge, LinkOption.NOFOLLOW_LINKS),
                        PosixFilePermissions.fromString("r-x------"));
                Assert.assertEquals(PtySessionManager.posixBridgeResourceSha256().length(), 64);
                Assert.assertEquals(PtySessionManager.tmuxBridgeResourceSha256().length(), 64);
                Assert.assertEquals(
                        PtySessionManager.parseUidFromProcSelfStatus("Name:\tjava\nUid:\t1000\t1000\t1000\t1000\n"),
                        "1000");
            }

            // 4. ServerRetrospectiveStore: 0600 permissions, PII redaction, and 1-file rolling rotation
            Path retroDir = tempDir.resolve("retro");
            ServerRetrospectiveStore store = new ServerRetrospectiveStore(retroDir, 600L, 8);
            String fakeJwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNDU2";
            for (int i = 0; i < 10; i++) {
                store.recordSecurity(
                        "AUTH",
                        "TEST_ROTATE_" + i,
                        "Blocked user@example.org mac aa:bb:cc:11:22:33 path /home/alice/secret jwt " + fakeJwt);
            }
            Assert.assertTrue(Files.exists(store.activeLogPath(), LinkOption.NOFOLLOW_LINKS));
            Assert.assertTrue(Files.exists(store.rotatedLogPath(), LinkOption.NOFOLLOW_LINKS));
            Assert.assertEquals(
                    Files.getPosixFilePermissions(store.activeLogPath(), LinkOption.NOFOLLOW_LINKS),
                    PosixFilePermissions.fromString("rw-------"));
            String ndjsonSample = Files.readString(store.activeLogPath(), StandardCharsets.UTF_8);
            Assert.assertFalse(ndjsonSample.contains("user@example.org"));
            Assert.assertFalse(ndjsonSample.contains("aa:bb:cc:11:22:33"));
            Assert.assertFalse(ndjsonSample.contains("/home/alice"));
            Assert.assertFalse(ndjsonSample.contains("eyJhbGciOiJSUzI1NiJ9"));

            // 5. Zero-argv cloudflared command (token passed strictly via TUNNEL_TOKEN env, never in argv!)
            List<String> cfCmd = RogDaemonMain.buildCloudflaredCommand(9444, 45123, true);
            Assert.assertFalse(cfCmd.contains("--token"), "Cloudflare token flag MUST NOT appear in process argv");
            Assert.assertTrue(cfCmd.contains("--metrics"));

            // 6. CLI --version banner & --doctor --json --offline exit codes (78 unsealed vs 0 valid test config)
            ByteArrayOutputStream verOut = new ByteArrayOutputStream();
            int verCode = RogDaemonMain.executeCli(
                    new String[]{"--version"},
                    Map.of(),
                    new PrintStream(verOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Assert.assertEquals(verCode, RogDaemonMain.EX_OK);
            Assert.assertTrue(
                    verOut.toString(StandardCharsets.UTF_8).trim().startsWith("rog-term server v3.5.0"),
                    "Unexpected --version output: " + verOut.toString(StandardCharsets.UTF_8));

            // Unsealed template config -> exit 78 (EX_CONFIG)
            Path unsealedProps = tempDir.resolve("unsealed-lock.properties");
            Files.writeString(
                    unsealedProps,
                    "LOCKED_PRODUCTION_BUILD=true\n"
                            + "INSTALLATION_SALT_HEX=" + SALT_HEX + "\n"
                            + "ROG_HARDWARE_LOCK_HASH=" + "00".repeat(32) + "\n"
                            + "ALLOWED_PHONE_MAC_HASH=" + "00".repeat(32) + "\n"
                            + "ALLOWED_PHONE_DEVICE_HASH=" + "00".repeat(32) + "\n"
                            + "ALLOWED_GOOGLE_IDENTITY_HASH=" + "00".repeat(32) + "\n"
                            + "GOOGLE_OAUTH_CLIENT_ID=unsealed-build.apps.googleusercontent.com\n"
                            + "CLIENT_SPKI_SHA256_HEX=" + "00".repeat(32) + "\n"
                            + "SERVER_KEYSTORE_PASSWORD=unsealed\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(unsealedProps, PosixFilePermissions.fromString("rw-------"));

            ByteArrayOutputStream docUnsealedOut = new ByteArrayOutputStream();
            int docUnsealedExit = RogDaemonMain.executeCli(
                    new String[]{"--config", unsealedProps.toString(), "--doctor", "--json", "--offline", "--port", "0"},
                    // Note: --port must be 1..65535; pick an unused high port
                    Map.of(),
                    new PrintStream(docUnsealedOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            // Verify invalid port 0 returned EX_USAGE, then run with valid unused port 59443
            Assert.assertEquals(docUnsealedExit, RogDaemonMain.EX_USAGE);

            docUnsealedOut.reset();
            int docUnsealedValidPortExit = RogDaemonMain.executeCli(
                    new String[]{"--config", unsealedProps.toString(), "--doctor", "--json", "--offline", "--port", "59443"},
                    Map.of(),
                    new PrintStream(docUnsealedOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Assert.assertEquals(docUnsealedValidPortExit, RogDaemonMain.EX_CONFIG);
            Map<String, Object> unsealedJson = StrictJson.parseObject(
                    docUnsealedOut.toString(StandardCharsets.UTF_8), 65_536, 16);
            Assert.assertEquals(StrictJson.optBool(unsealedJson, "healthy"), Boolean.FALSE);
            Assert.assertEquals(StrictJson.optIntOrDefault(unsealedJson, "exitCode", -1), RogDaemonMain.EX_CONFIG);

            // Sealed config with valid 0600 PKCS#12 leaf cert -> exit 0 (EX_OK, 7/7 gates green)
            RogHardwareGuard.HardwareProbe doctorProbe = new RogHardwareGuard.HardwareProbe() {
                @Override public String osName() { return "Linux"; }
                @Override public List<RogHardwareGuard.NicEntry> readPhysicalNics() {
                    return List.of(new RogHardwareGuard.NicEntry("enp4s0", HOST_MAC));
                }
                @Override public String readMachineId() { return HOST_MACHINE_ID; }
                @Override public String readProductName() { return HOST_PRODUCT_NAME; }
                @Override public String readBoardName() { return "board-generic-01"; }
            };
            String prevHome = System.getProperty("user.home");
            ByteArrayOutputStream docOkOut = new ByteArrayOutputStream();
            int docOkExit;
            try {
                System.setProperty("user.home", tempDir.resolve("doc-home").toString());
                docOkExit = RogDaemonMain.executeCli(
                        new String[]{
                                "--config", secureProps.toString(),
                                "--state-dir", tempDir.resolve("doc-state").toString(),
                                "--hooks-dir", tempDir.resolve("doc-hooks").toString(),
                                "--doctor", "--json", "--offline", "--port", "59444"
                        },
                        Map.of(),
                        doctorProbe,
                        new PrintStream(docOkOut, true, StandardCharsets.UTF_8),
                        new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            } finally {
                if (prevHome != null) {
                    System.setProperty("user.home", prevHome);
                }
            }
            Assert.assertEquals(
                    docOkExit,
                    RogDaemonMain.EX_OK,
                    "Expected doctor EX_OK on valid test config, got JSON: " + docOkOut.toString(StandardCharsets.UTF_8));
            Map<String, Object> okJson = StrictJson.parseObject(
                    docOkOut.toString(StandardCharsets.UTF_8), 65_536, 16);
            Assert.assertEquals(StrictJson.optBool(okJson, "healthy"), Boolean.TRUE);
            Assert.assertEquals(StrictJson.reqString(okJson, "version"), RogDaemonMain.VERSION);
            String okGuiMode = StrictJson.reqString(okJson, "desktopGuiMode");
            Assert.assertTrue(
                    Set.of(
                            DesktopTerminalLauncher.MODE_LINUX_X11_WAYLAND,
                            DesktopTerminalLauncher.MODE_WINDOWS_WT,
                            DesktopTerminalLauncher.MODE_WINDOWS_CONHOST,
                            DesktopTerminalLauncher.MODE_MACOS_OSASCRIPT,
                            DesktopTerminalLauncher.MODE_HEADLESS_ONLY).contains(okGuiMode),
                    "Unexpected --doctor --json desktopGuiMode: " + okGuiMode);
            Assert.assertTrue(
                    docOkOut.toString(StandardCharsets.UTF_8).contains("desktopGui=" + okGuiMode),
                    "pty_and_tmux gate detail must report desktopGui=" + okGuiMode);

            // 7. RETRO-CARBON-17: ROG_DESKTOP_TERMINAL / desktop.terminal precedence & headless --doctor probe
            Assert.assertEquals(RuntimeDaemonConfig.defaults().desktopTerminal(), "");
            Assert.assertEquals(RuntimeDaemonConfig.defaults().desktopTerminalOverride(), "");
            RuntimeDaemonConfig legacy23 = new RuntimeDaemonConfig(
                    9443, "0.0.0.0", false, false, false, 9444, "",
                    true, "https://relay.example.com", 90, 32, 2_097_152, 262_144,
                    900, 24, 120_000, 8_000L, 25_000L, true, "", 1_200L,
                    tempDir.resolve("legacy-hooks"), tempDir.resolve("legacy-state"));
            Assert.assertEquals(legacy23.desktopTerminal(), "");

            Path dtProps = tempDir.resolve("desktop-daemon.properties");
            Files.writeString(dtProps, "desktop.terminal=conhost\n", StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(dtProps, PosixFilePermissions.fromString("rw-------"));

            RuntimeDaemonConfig fromPropOnly =
                    RuntimeDaemonConfig.builderWithFileAndEnv(dtProps, Map.of()).build();
            Assert.assertEquals(fromPropOnly.desktopTerminal(), "conhost");
            Assert.assertEquals(fromPropOnly.desktopTerminalOverride(), "conhost");

            RuntimeDaemonConfig fromRogEnv = RuntimeDaemonConfig.builderWithFileAndEnv(
                    dtProps, Map.of("ROG_DESKTOP_TERMINAL", "wt")).build();
            Assert.assertEquals(fromRogEnv.desktopTerminal(), "wt");

            RuntimeDaemonConfig.Builder cliOverrideBuilder = RuntimeDaemonConfig.builderWithFileAndEnv(
                    dtProps, Map.of("ROG_DESKTOP_TERMINAL", "wt"));
            RogDaemonMain.parseArgs(new String[]{"--desktop-terminal", "headless"})
                    .runtimeOverrides()
                    .applyTo(cliOverrideBuilder);
            Assert.assertEquals(cliOverrideBuilder.build().desktopTerminal(), "headless");

            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> new RuntimeDaemonConfig.Builder(Map.of()).desktopTerminal("wt; echo unsafe"));
            int badDesktopCliExit = RogDaemonMain.executeCli(
                    new String[]{"--desktop-terminal", "wt;bad", "--version"},
                    Map.of(),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Assert.assertEquals(badDesktopCliExit, RogDaemonMain.EX_USAGE);

            ByteArrayOutputStream headlessJsonOut = new ByteArrayOutputStream();
            ByteArrayOutputStream headlessHumanOut = new ByteArrayOutputStream();
            String prevHome2 = System.getProperty("user.home");
            try {
                System.setProperty("user.home", tempDir.resolve("doc-home-2").toString());
                int hlJsonExit = RogDaemonMain.executeCli(
                        new String[]{
                                "--config", secureProps.toString(),
                                "--state-dir", tempDir.resolve("doc-state-hl").toString(),
                                "--hooks-dir", tempDir.resolve("doc-hooks-hl").toString(),
                                "--desktop-terminal", "headless",
                                "--doctor", "--json", "--offline", "--port", "59445"
                        },
                        Map.of(),
                        doctorProbe,
                        new PrintStream(headlessJsonOut, true, StandardCharsets.UTF_8),
                        new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
                Assert.assertEquals(hlJsonExit, RogDaemonMain.EX_OK);

                int hlTextExit = RogDaemonMain.executeCli(
                        new String[]{
                                "--config", secureProps.toString(),
                                "--state-dir", tempDir.resolve("doc-state-hl2").toString(),
                                "--hooks-dir", tempDir.resolve("doc-hooks-hl2").toString(),
                                "--desktop-terminal", "headless",
                                "--doctor", "--offline", "--port", "59446"
                        },
                        Map.of(),
                        doctorProbe,
                        new PrintStream(headlessHumanOut, true, StandardCharsets.UTF_8),
                        new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
                Assert.assertEquals(hlTextExit, RogDaemonMain.EX_OK);
            } finally {
                if (prevHome2 != null) {
                    System.setProperty("user.home", prevHome2);
                }
            }
            Map<String, Object> hlJson = StrictJson.parseObject(
                    headlessJsonOut.toString(StandardCharsets.UTF_8), 65_536, 16);
            Assert.assertEquals(
                    StrictJson.reqString(hlJson, "desktopGuiMode"),
                    DesktopTerminalLauncher.MODE_HEADLESS_ONLY);
            Assert.assertTrue(
                    headlessHumanOut.toString(StandardCharsets.UTF_8).contains("desktopGuiMode=headless-only"));
            Assert.assertTrue(
                    headlessHumanOut.toString(StandardCharsets.UTF_8).contains("desktopGui=headless-only"));
        } finally {
            deleteRecursively(tempDir);
        }
    }

    // =========================================================================
    // Test Fixtures & Pure-Java RFC 6455 TLS 1.3 Client Helpers
    // =========================================================================

    private record MtlsFixture(
            BuildLockConfig config,
            SSLContext serverSsl,
            SSLContext clientSsl,
            String serverSpki,
            String phoneDevHash,
            KeyPair oidcKeyPair,
            GoogleOidcVerifier oidcVerifier,
            KernelArpMacGate arpGate) {}

    private static MtlsFixture createMtlsFixture(
            Path tempDir,
            boolean lockedBuild,
            boolean devLoopbackMode) throws Exception {
        char[] ksPass = "carbon-pass".toCharArray();
        Path serverKsPath = tempDir.resolve("srv.p12");
        Path clientKsPath = tempDir.resolve("cli.p12");
        generatePkcs12(serverKsPath, "server", "CN=workstation.local", ksPass);
        generatePkcs12(clientKsPath, "client", "CN=mobile.local", ksPass);

        KeyStore serverKs = loadPkcs12(serverKsPath, ksPass);
        KeyStore clientKs = loadPkcs12(clientKsPath, ksPass);

        String serverSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) serverKs.getCertificate("server"));
        String clientSpki = PinnedMtlsFactory.computeSpkiSha256Hex(
                (X509Certificate) clientKs.getCertificate("client"));

        String hostHash = LockHashEngine.computeSaltedHashHex(
                SALT_HEX, HOST_MAC + "|" + HOST_MACHINE_ID + "|" + HOST_PRODUCT_NAME);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, CLIENT_MAC);
        String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, DEVICE_SEAL);
        String googleHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL);

        BuildLockConfig cfg = new BuildLockConfig(
                SALT_HEX,
                hostHash,
                phoneMacHash,
                phoneDevHash,
                googleHash,
                OAUTH_CLIENT_ID,
                clientSpki,
                serverKsPath.toString(),
                ksPass,
                lockedBuild,
                devLoopbackMode);

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair oidcKp = rsaGen.generateKeyPair();
        String jwks = buildJwks("kid-carbon-1", (RSAPublicKey) oidcKp.getPublic());
        GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(
                cfg,
                () -> new GoogleOidcVerifier.JwksResponse(jwks, Optional.of("max-age=600")),
                Clock.systemUTC());

        Path arpFile = tempDir.resolve("arp_loopback");
        Files.writeString(
                arpFile,
                "IP address       HW type     Flags       HW address            Mask     Device\n"
                        + "127.0.0.1        0x1         0x2         " + CLIENT_MAC + "     *        lo\n",
                StandardCharsets.UTF_8);
        KernelArpMacGate arpGate = new KernelArpMacGate(cfg, arpFile, (argv, t) -> Optional.empty(), false, false);

        SSLContext serverSsl = PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, clientSpki);
        SSLContext clientSsl = PinnedMtlsFactory.createClientSslContext(clientKs, ksPass, serverSpki);
        return new MtlsFixture(cfg, serverSsl, clientSsl, serverSpki, phoneDevHash, oidcKp, oidcVerifier, arpGate);
    }

    private static TestWsClient connectAuthenticated(
            MtlsFixture fx,
            int port,
            String jwt,
            String nonceHex,
            Map<String, Long> resumeWatermarks) throws Exception {
        TestWsClient client = TestWsClient.connect(fx.clientSsl, port);
        long nowMs = System.currentTimeMillis();
        String helloJson = buildSignedAuthHelloJson(
                "auth-" + nonceHex.substring(0, 6),
                jwt,
                fx.phoneDevHash,
                nowMs,
                nonceHex,
                fx.serverSpki,
                resumeWatermarks);
        client.sendText(helloJson);
        WsEnvelope authOk = client.readNextEnvelope(4_000);
        Assert.assertEquals(authOk.type(), WsEnvelope.TYPE_AUTH_OK, "Expected AUTH_OK but got: " + authOk);
        WsEnvelope initList = client.readNextEnvelope(4_000);
        Assert.assertEquals(initList.type(), WsEnvelope.TYPE_SESSION_LIST);
        return client;
    }

    private static String buildSignedAuthHelloJson(
            String requestId,
            String idToken,
            String deviceSealHash,
            long timestampMs,
            String nonceHex,
            String serverSpkiHex,
            Map<String, Long> resumeWatermarks) {
        String transcript = "AUTH_HELLO|" + idToken + "||" + deviceSealHash + "|"
                + timestampMs + "|" + nonceHex + "|" + serverSpkiHex;
        String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SALT_HEX), transcript);
        WsEnvelope hello = WsEnvelope.authHelloWithResume(
                requestId,
                idToken,
                null,
                deviceSealHash,
                timestampMs,
                nonceHex,
                hmac,
                resumeWatermarks,
                null);
        return WsEnvelopeCodec.encode(hello);
    }

    private static long awaitScrollbackContains(
            PtySessionManager ptyManager,
            String sessionId,
            String needle,
            long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            byte[] snap = ptyManager.snapshotScrollback(sessionId);
            String text = new String(snap, StandardCharsets.UTF_8);
            if (text.contains(needle)) {
                return ptyManager.currentOutputWatermark(sessionId);
            }
            Thread.sleep(25L);
        }
        Assert.fail("Timed out waiting for scrollback of " + sessionId + " to contain: " + needle);
        return 0L;
    }

    private static void writeSampleLockProperties(Path target, Path serverKsPath, String hostLockHashHex)
            throws IOException {
        Files.writeString(
                target,
                "LOCKED_PRODUCTION_BUILD=true\n"
                        + "INSTALLATION_SALT_HEX=" + SALT_HEX + "\n"
                        + "ROG_HARDWARE_LOCK_HASH=" + hostLockHashHex + "\n"
                        + "ALLOWED_PHONE_MAC_HASH=" + "22".repeat(32) + "\n"
                        + "ALLOWED_PHONE_DEVICE_HASH=" + "33".repeat(32) + "\n"
                        + "ALLOWED_GOOGLE_IDENTITY_HASH=" + "44".repeat(32) + "\n"
                        + "GOOGLE_OAUTH_CLIENT_ID=" + OAUTH_CLIENT_ID + "\n"
                        + "CLIENT_SPKI_SHA256_HEX=" + "55".repeat(32) + "\n"
                        + "SERVER_KEYSTORE_RESOURCE=/certs/rog-server-mtls.p12\n"
                        + "SERVER_KEYSTORE_PATH=" + serverKsPath.toAbsolutePath() + "\n"
                        + "SERVER_KEYSTORE_PASSWORD=doctor-test-pass\n"
                        + "PBKDF2_ITERATIONS=250000\n"
                        + "ROG_NIC_INTERFACE=enp4s0\n",
                StandardCharsets.UTF_8);
    }

    private static void writeFakeProcProcess(
            Path procRoot,
            int pid,
            int ppid,
            int pgrp,
            int tpgid,
            String state,
            long utime,
            long stime,
            long startTimeTicks,
            String comm,
            List<String> argv,
            Map<Integer, String> taskChildrenByTid) throws IOException {
        Path procDir = procRoot.resolve(Integer.toString(pid));
        Files.createDirectories(procDir);

        // /proc/<pid>/stat has pid (comm) followed by fields f[0]..f[19], where f[19] is field 22 (starttime)
        StringBuilder stat = new StringBuilder();
        stat.append(pid).append(" (").append(comm).append(") ")
                .append(state).append(' ')      // f[0] state
                .append(ppid).append(' ')       // f[1] ppid
                .append(pgrp).append(' ')       // f[2] pgrp
                .append(pgrp).append(' ')       // f[3] session
                .append(0).append(' ')          // f[4] tty_nr
                .append(tpgid).append(' ')      // f[5] tpgid
                .append(0).append(' ')          // f[6] flags
                .append(0).append(' ')          // f[7] minflt
                .append(0).append(' ')          // f[8] cminflt
                .append(0).append(' ')          // f[9] majflt
                .append(0).append(' ')          // f[10] cmajflt
                .append(utime).append(' ')      // f[11] utime
                .append(stime).append(' ')      // f[12] stime
                .append(0).append(' ')          // f[13] cutime
                .append(0).append(' ')          // f[14] cstime
                .append(20).append(' ')         // f[15] priority
                .append(0).append(' ')          // f[16] nice
                .append(Math.max(1, taskChildrenByTid.size())).append(' ') // f[17] num_threads
                .append(0).append(' ')          // f[18] itrealvalue
                .append(startTimeTicks)         // f[19] starttime (field 22)
                .append(" 0 0\n");
        Files.writeString(procDir.resolve("stat"), stat.toString(), StandardCharsets.UTF_8);

        ByteArrayOutputStream cmdOut = new ByteArrayOutputStream();
        for (String arg : argv) {
            cmdOut.write(arg.getBytes(StandardCharsets.UTF_8));
            cmdOut.write(0);
        }
        Files.write(procDir.resolve("cmdline"), cmdOut.toByteArray());

        for (Map.Entry<Integer, String> entry : taskChildrenByTid.entrySet()) {
            Path tidDir = procDir.resolve("task").resolve(Integer.toString(entry.getKey()));
            Files.createDirectories(tidDir);
            Files.writeString(tidDir.resolve("children"), entry.getValue(), StandardCharsets.UTF_8);
        }
    }

    private static WsEnvelope sendSingleFrameAndReadFirstResponse(
            SSLContext clientSslCtx,
            int port,
            String jsonFrame) throws IOException {
        try (TestWsClient client = TestWsClient.connect(clientSslCtx, port)) {
            client.sendText(jsonFrame);
            return client.readNextEnvelope(3_000);
        }
    }

    private static final class TestWsClient implements AutoCloseable {
        private final SSLSocket sock;
        private final InputStream in;
        private final OutputStream out;

        private TestWsClient(SSLSocket sock, InputStream in, OutputStream out) {
            this.sock = sock;
            this.in = in;
            this.out = out;
        }

        static TestWsClient connect(SSLContext clientSslCtx, int port) throws IOException {
            SSLSocket sock = (SSLSocket) clientSslCtx.getSocketFactory().createSocket("127.0.0.1", port);
            sock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
            sock.setSoTimeout(4_000);
            sock.startHandshake();

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            String upgrade = "GET / HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(upgrade.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            ByteArrayOutputStream hdr = new ByteArrayOutputStream();
            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b < 0) throw new EOFException("EOF during WebSocket HTTP upgrade");
                hdr.write(b);
                if ((state == 0 || state == 2) && b == '\r') state++;
                else if ((state == 1 || state == 3) && b == '\n') state++;
                else state = (b == '\r') ? 1 : 0;
            }
            String respHdr = hdr.toString(StandardCharsets.US_ASCII);
            Assert.assertTrue(respHdr.startsWith("HTTP/1.1 101"), "Expected HTTP 101 upgrade, got: " + respHdr);
            return new TestWsClient(sock, in, out);
        }

        void sendText(String utf8) throws IOException {
            byte[] payload = utf8.getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[]{0x12, 0x34, 0x56, 0x78};
            out.write(0x81);
            if (payload.length <= 125) {
                out.write(0x80 | payload.length);
            } else if (payload.length <= 65_535) {
                out.write(0x80 | 126);
                out.write((payload.length >>> 8) & 0xFF);
                out.write(payload.length & 0xFF);
            } else {
                out.write(0x80 | 127);
                long len = payload.length;
                for (int shift = 56; shift >= 0; shift -= 8) {
                    out.write((int) ((len >>> shift) & 0xFF));
                }
            }
            out.write(mask);
            byte[] masked = new byte[payload.length];
            for (int i = 0; i < payload.length; i++) {
                masked[i] = (byte) (payload[i] ^ mask[i & 3]);
            }
            out.write(masked);
            out.flush();
        }

        WsEnvelope readNextEnvelope(int timeoutMs) throws IOException {
            sock.setSoTimeout(timeoutMs);
            while (true) {
                RawFrame f = readRawFrame();
                if (f.opcode == 0x1) {
                    return WsEnvelopeCodec.decode(new String(f.payload, StandardCharsets.UTF_8));
                }
                if (f.opcode == 0x8) {
                    throw new EOFException("WebSocket closed by server");
                }
                // Ignore WS control PING/PONG while waiting for text envelope
            }
        }

        boolean awaitRawPingOpcode(long timeoutMs) throws IOException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                sock.setSoTimeout(rem);
                RawFrame f = readRawFrame();
                if (f.opcode == 0x9) {
                    return true;
                }
            }
            return false;
        }

        WsEnvelope readUntilType(String expectedType, int timeoutMs) throws IOException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope env = readNextEnvelope(rem);
                if (expectedType.equals(env.type())) {
                    return env;
                }
            }
            throw new EOFException("Timed out waiting for frame type " + expectedType);
        }

        List<WsEnvelope> readFramesUntilReplayComplete(String sessionId, long timeoutMs) throws IOException {
            List<WsEnvelope> collected = new ArrayList<>();
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope env = readNextEnvelope(rem);
                collected.add(env);
                if ((WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE.equals(env.type())
                        || (WsEnvelope.TYPE_SESSION_OUTPUT.equals(env.type())
                                && Boolean.TRUE.equals(env.replayComplete())))
                        && sessionId.equals(env.sessionId())) {
                    return collected;
                }
            }
            throw new EOFException("Timed out waiting for SESSION_REPLAY_COMPLETE for " + sessionId);
        }

        WsEnvelope readUntilSessionTitle(String sessionId, String expectedTitle, long timeoutMs) throws IOException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                int rem = (int) Math.max(50L, deadline - System.currentTimeMillis());
                WsEnvelope env = readNextEnvelope(rem);
                if (WsEnvelope.TYPE_SESSION_LIST.equals(env.type()) && env.sessions() != null) {
                    for (SessionSummary s : env.sessions()) {
                        if (sessionId.equals(s.sessionId()) && expectedTitle.equals(s.title())) {
                            return env;
                        }
                    }
                }
            }
            throw new EOFException("Timed out waiting for SESSION_LIST with renamed title " + expectedTitle);
        }

        private RawFrame readRawFrame() throws IOException {
            int b0 = in.read();
            int b1 = in.read();
            if (b0 < 0 || b1 < 0) {
                throw new EOFException("EOF reading WebSocket frame header");
            }
            int opcode = b0 & 0x0F;
            long len = b1 & 0x7F;
            if (len == 126) {
                len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
            } else if (len == 127) {
                len = 0;
                for (int i = 0; i < 8; i++) {
                    len = (len << 8) | (in.read() & 0xFF);
                }
            }
            byte[] payload = in.readNBytes((int) len);
            if (payload.length < len) {
                throw new EOFException("Truncated WebSocket frame payload");
            }
            return new RawFrame(opcode, payload);
        }

        @Override
        public void close() {
            try {
                sock.close();
            } catch (IOException ignored) {
            }
        }

        private record RawFrame(int opcode, byte[] payload) {}
    }

    @Test
    public void zeroByteEndOffsetPreservedOnWireDuplicateAutoAttachGuardAndRetroRedactionTest() throws Exception {
        // Stage5-A02: Zero-byte session MUST serialize endOffset == 0L (not null) on SESSION_REPLAY_COMPLETE
        // when reconnecting with a stale watermark > 0L, enabling client watermark-regression healing.
        Path tempDir = Files.createTempDirectory("rogterm-adv-stage5");
        MtlsWebSocketServer server = null;
        PtySessionManager ptyManager = null;
        try {
            Path stateDir = tempDir.resolve("state");
            ServerRetrospectiveStore retroStore = new ServerRetrospectiveStore(stateDir, 64 * 1024L, 32);
            MtlsFixture fx = createMtlsFixture(tempDir, true, false);
            RuntimeDaemonConfig rtCfg = new RuntimeDaemonConfig.Builder(Map.of())
                    .stateDir(stateDir)
                    .hooksDir(tempDir.resolve("hooks"))
                    .tmuxDiscovery(false)
                    .build();
            ptyManager = new PtySessionManager(rtCfg);
            server = new MtlsWebSocketServer(
                    fx.config,
                    fx.serverSsl,
                    0,
                    InetAddress.getByName("127.0.0.1"),
                    fx.arpGate,
                    fx.oidcVerifier,
                    ptyManager,
                    null,
                    rtCfg,
                    retroStore,
                    () -> new MtlsWebSocketServer.ExternalTunnelHealth(true, 100L, "OK"));
            server.start();
            int port = server.boundPort();

            // Spawn a silent zero-byte sleep script so scrollback totalBytesWritten == 0L
            Path silentScript = tempDir.resolve("silent_zero_byte.py");
            Files.writeString(
                    silentScript,
                    "#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n",
                    StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(silentScript, PosixFilePermissions.fromString("rwx------"));

            SessionSummary silentSummary = ptyManager.startSession(
                    "zero-byte-tab", tempDir.toString(), 80, 24, silentScript.toString());
            String silentSid = silentSummary.sessionId();
            Assert.assertEquals(ptyManager.currentOutputWatermark(silentSid), 0L);

            // Stage5-A05: subscribeIfAbsentWithTailReplayOutcome must subscribe once and return subscribed=false on duplicate call
            AtomicInteger replayCallbacks = new AtomicInteger(0);
            PtySessionManager.SessionOutputListener probeListener =
                    (sid, chunk, isReplay) -> replayCallbacks.incrementAndGet();
            PtySessionManager.SubscribeReplayOutcome firstSub =
                    ptyManager.subscribeIfAbsentWithTailReplayOutcome(silentSid, 65536, probeListener);
            PtySessionManager.SubscribeReplayOutcome duplicateSub =
                    ptyManager.subscribeIfAbsentWithTailReplayOutcome(silentSid, 65536, probeListener);
            Assert.assertTrue(firstSub.subscribed(), "First subscribeIfAbsent must subscribe");
            Assert.assertEquals(firstSub.endOffset(), 0L);
            Assert.assertFalse(duplicateSub.subscribed(), "Stage5-A05: Duplicate subscribeIfAbsent must be a no-op");

            long nowSec = Instant.now().getEpochSecond();
            String jwt = signRsaJwt(
                    fx.oidcKeyPair.getPrivate(),
                    "kid-carbon-1",
                    OAUTH_CLIENT_ID,
                    OAUTH_CLIENT_ID,
                    OWNER_SUB,
                    OWNER_EMAIL,
                    nowSec - 5,
                    nowSec + 1800);

            // Connect carrying a stale watermark (512L) for the 0-byte session
            try (TestWsClient client = connectAuthenticated(
                    fx, port, jwt, "99010002000300040005000600070008", Map.of(silentSid, 512L))) {
                List<WsEnvelope> replayFrames = client.readFramesUntilReplayComplete(silentSid, 3_000L);
                WsEnvelope completeEnv = replayFrames.get(replayFrames.size() - 1);
                Assert.assertTrue(
                        WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE.equals(completeEnv.type())
                                || (WsEnvelope.TYPE_SESSION_OUTPUT.equals(completeEnv.type())
                                        && Boolean.TRUE.equals(completeEnv.replayComplete())),
                        "Expected replay-complete envelope, got: " + completeEnv);
                Assert.assertNotNull(
                        completeEnv.endOffset(),
                        "Stage5-A02: Zero-byte session replay-complete marker must preserve endOffset=0L on wire");
                Assert.assertEquals(completeEnv.endOffset().longValue(), 0L);
            }

            // Stage5-A06: ServerRetrospectiveStore redaction parity (Windows paths, URLs, IPv4, short JWT, >=32-hex)
            String winPath = "C:\\Users\\alice\\secrets";
            String shortJwt = "eyJhbGci.eyJzdWIi.sig";
            String url = "wss://relay.domain.invalid:9443/ws";
            String ipv4 = "10.24.38.99";
            String hex32 = "0123456789abcdef0123456789abcdef";
            String redacted = ServerRetrospectiveStore.redactSensitiveTokens(
                    "path=" + winPath + " jwt=" + shortJwt + " url=" + url + " ip=" + ipv4 + " h=" + hex32);
            Assert.assertFalse(redacted.contains("alice"), "Windows user path must be redacted: " + redacted);
            Assert.assertFalse(redacted.contains("eyJhbGci"), "Short-segment JWT must be redacted: " + redacted);
            Assert.assertFalse(redacted.contains("relay.domain.invalid"), "WSS URL must be redacted: " + redacted);
            Assert.assertFalse(redacted.contains(ipv4), "IPv4 literal must be redacted: " + redacted);
            Assert.assertFalse(redacted.contains(hex32), ">=32-char hex token must be redacted: " + redacted);
        } finally {
            if (server != null) server.close();
            if (ptyManager != null) ptyManager.close();
            deleteRecursively(tempDir);
        }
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
                "-ext", "BasicConstraints:critical=ca:false",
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
            PrivateKey priv,
            String kid,
            String aud,
            String azp,
            String sub,
            String email,
            long iatSec,
            long expSec) throws Exception {
        String header = base64Url("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}");
        StringBuilder body = new StringBuilder();
        body.append("{\"iss\":\"https://accounts.google.com\"")
                .append(",\"aud\":\"").append(aud).append('"');
        if (azp != null) {
            body.append(",\"azp\":\"").append(azp).append('"');
        }
        body.append(",\"sub\":\"").append(sub).append('"')
                .append(",\"email\":\"").append(email).append('"')
                .append(",\"email_verified\":true")
                .append(",\"iat\":").append(iatSec)
                .append(",\"exp\":").append(expSec)
                .append('}');
        String payload = base64Url(body.toString());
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
            raw = Arrays.copyOfRange(raw, 1, raw.length);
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
