package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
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
import javax.net.ssl.SSLContext;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * PDCA Cycle 3 permanent server regression suite covering findings F7, F9, and F10.
 */
public final class Pdca3ServerNotificationRegressionTest {

    // F7: WATCH_MODE_SET(quiet=false) when already in foreground must update watchedSessionIds
    // and short-circuit without triggering a 256 KiB scrollback replay.
    @Test(timeOut = 25_000L)
    public void f7_watchModeSetQuietFalseWhenAlreadyForegroundSkipsScrollbackReplay() throws Exception {
        Path tmpDir = Files.createTempDirectory("pdca3-f7-ws-");
        TestRelayHarness harness = TestRelayHarness.start(tmpDir);
        try (TestE2eeClient client = harness.connect()) {
            SessionSummary sess = harness.ptyMgr.startSession(
                    "f7-shell", tmpDir.toString(), 80, 24, "/bin/sh", "pty", Boolean.FALSE);
            String sid = sess.sessionId();

            // Wait for initial attach replay to finish
            long attachDeadline = System.currentTimeMillis() + 4_000L;
            while (System.currentTimeMillis() < attachDeadline) {
                WsEnvelope ev = client.readNextEnvelope(400L);
                if (ev == null) {
                    break;
                }
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())
                        && sid.equals(ev.sessionId())
                        && Boolean.TRUE.equals(ev.replayComplete())) {
                    break;
                }
            }

            // Produce live scrollback output so a buggy replay would definitely emit bytes
            harness.ptyMgr.sendInput(sid, "echo F7_FOREGROUND_MARKER_LINE\n".getBytes(StandardCharsets.UTF_8));
            boolean sawLiveMarker = false;
            long liveDeadline = System.currentTimeMillis() + 4_000L;
            while (!sawLiveMarker && System.currentTimeMillis() < liveDeadline) {
                WsEnvelope ev = client.readNextEnvelope(500L);
                if (ev == null) {
                    continue;
                }
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && sid.equals(ev.sessionId())) {
                    String txt = new String(ev.decodeDataBytes(), StandardCharsets.UTF_8);
                    if (txt.contains("F7_FOREGROUND_MARKER_LINE")) {
                        sawLiveMarker = true;
                    }
                }
            }
            Assert.assertTrue(sawLiveMarker, "Live shell output must arrive before mute toggle");

            // Send WATCH_MODE_SET(quiet=false, watchedSessionIds=[]) while ALREADY in foreground
            client.sendEnvelopeJson(
                    "{\"type\":\"WATCH_MODE_SET\",\"requestId\":\"fg-mute\",\"quiet\":false,\"watchedSessionIds\":[]}");
            List<WsEnvelope> replayFrames = new ArrayList<>();
            boolean sawMuteAck = false;
            long muteDeadline = System.currentTimeMillis() + 3_000L;
            while (!sawMuteAck && System.currentTimeMillis() < muteDeadline) {
                WsEnvelope ev = client.readNextEnvelope(600L);
                if (ev == null) {
                    continue;
                }
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())
                        && (Boolean.TRUE.equals(ev.isReplay()) || Boolean.TRUE.equals(ev.replayComplete()))) {
                    replayFrames.add(ev);
                } else if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && "fg-mute".equals(ev.requestId())) {
                    sawMuteAck = true;
                }
            }
            Assert.assertTrue(sawMuteAck, "F7: Foreground WATCH_MODE_SET(quiet=false) must return SESSION_LIST ack");
            Assert.assertTrue(replayFrames.isEmpty(),
                    "F7: Foreground WATCH_MODE_SET(quiet=false) must NOT trigger redundant scrollback replay, got: "
                            + replayFrames);

            // Toggle back to watchedSessionIds=["*"] while still in foreground -> still ZERO replay
            client.sendEnvelopeJson(
                    "{\"type\":\"WATCH_MODE_SET\",\"requestId\":\"fg-unmute\",\"quiet\":false,\"watchedSessionIds\":[\"*\"]}");
            boolean sawUnmuteAck = false;
            long unmuteDeadline = System.currentTimeMillis() + 3_000L;
            while (!sawUnmuteAck && System.currentTimeMillis() < unmuteDeadline) {
                WsEnvelope ev = client.readNextEnvelope(600L);
                if (ev == null) {
                    continue;
                }
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())
                        && (Boolean.TRUE.equals(ev.isReplay()) || Boolean.TRUE.equals(ev.replayComplete()))) {
                    replayFrames.add(ev);
                } else if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && "fg-unmute".equals(ev.requestId())) {
                    sawUnmuteAck = true;
                }
            }
            Assert.assertTrue(sawUnmuteAck);
            Assert.assertTrue(replayFrames.isEmpty(),
                    "F7: Foreground unmute WATCH_MODE_SET(quiet=false) must NOT trigger scrollback replay");

            // Now genuinely arm quiet=true, emit output, then wake with quiet=false -> catch-up replay MUST still work!
            client.sendEnvelopeJson("{\"type\":\"WATCH_MODE_SET\",\"requestId\":\"q-on\",\"quiet\":true}");
            boolean sawQOn = false;
            long qOnDeadline = System.currentTimeMillis() + 3_000L;
            while (!sawQOn && System.currentTimeMillis() < qOnDeadline) {
                WsEnvelope ev = client.readNextEnvelope(600L);
                if (ev != null && WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && "q-on".equals(ev.requestId())) {
                    sawQOn = true;
                }
            }
            Assert.assertTrue(sawQOn);

            harness.ptyMgr.sendInput(sid, "echo F7_QUIET_CATCHUP_OK\n".getBytes(StandardCharsets.UTF_8));
            Thread.sleep(250L);

            client.sendEnvelopeJson("{\"type\":\"WATCH_MODE_SET\",\"requestId\":\"q-off\",\"quiet\":false}");
            StringBuilder catchup = new StringBuilder();
            boolean sawCatchupDone = false;
            long qOffDeadline = System.currentTimeMillis() + 4_000L;
            while (!sawCatchupDone && System.currentTimeMillis() < qOffDeadline) {
                WsEnvelope ev = client.readNextEnvelope(800L);
                if (ev == null) {
                    continue;
                }
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && sid.equals(ev.sessionId())) {
                    if (Boolean.TRUE.equals(ev.replayComplete())) {
                        sawCatchupDone = true;
                    } else {
                        catchup.append(new String(ev.decodeDataBytes(), StandardCharsets.UTF_8));
                    }
                }
            }
            Assert.assertTrue(sawCatchupDone, "Waking from quiet=true must still emit replayComplete");
            Assert.assertTrue(catchup.toString().contains("F7_QUIET_CATCHUP_OK"),
                    "Waking from quiet=true must still deliver missed output, got: " + catchup);
        } finally {
            harness.close();
            deleteRecursively(tmpDir);
        }
    }

    // F9: Non-sidecar network-bound tool children (python3, node, curl, mvn, ssh) sleeping in state 'S'
    // with 0 CPU jiffies must NOT graduate to idle at 15s (must stay active up to 120s).
    @Test
    public void f9_silentNetworkBoundToolChildrenStayActivePast15sWhileSidecarsStillExclude() throws Exception {
        Path fakeProc = Files.createTempDirectory("pdca3-f9-proc-");
        try {
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L,
                    List.of("/bin/bash", "-i"));
            writeSyntheticProc(fakeProc, 200L, "claude", 'S', 100L, 200L, 200L, 120L, 20L,
                    List.of("/home/user/.local/bin/claude"));

            // Persistent sidecar: excluded immediately
            writeSyntheticProc(fakeProc, 201L, "gitstatusd", 'S', 200L, 200L, 200L, 10L, 2L,
                    List.of("/usr/bin/gitstatusd"));
            // Unknown daemon: graduates at 15s
            writeSyntheticProc(fakeProc, 202L, "custom-daemon", 'S', 200L, 200L, 200L, 10L, 2L,
                    List.of("/opt/custom-daemon"));

            // Active network-bound tool children sleeping in state 'S' with 0 CPU jiffies
            writeSyntheticProc(fakeProc, 210L, "python3", 'S', 200L, 200L, 200L, 15L, 3L,
                    List.of("python3", "poll_remote_api.py"));
            writeSyntheticProc(fakeProc, 211L, "curl", 'S', 200L, 200L, 200L, 4L, 1L,
                    List.of("curl", "-sS", "https://api.example.com/slow"));
            writeSyntheticProc(fakeProc, 212L, "node", 'S', 200L, 200L, 200L, 20L, 4L,
                    List.of("node", "run_integration_tests.js"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);

            // At t=1_000: 1 custom-daemon + 3 tool children = 4 (gitstatusd excluded immediately)
            ProcSnapshot s0 = inspector.inspectSessionTree("f9-sess", 100L, 1_000L);
            Assert.assertEquals(s0.agentKind(), AgentKind.CLAUDE);
            Assert.assertEquals(s0.activeToolChildCount(), 4);

            // At t=16_000 (+15s): custom-daemon graduates, but python3, curl, node ALL remain active (count=3)!
            ProcSnapshot s15 = inspector.inspectSessionTree("f9-sess", 100L, 16_000L);
            Assert.assertEquals(s15.activeToolChildCount(), 3,
                    "F9: Silent network-bound python3/curl/node tool children must NOT graduate at 15s");

            // At t=61_000 (+60s) and t=120_999 (+119.999s): still 3 active tool children!
            Assert.assertEquals(inspector.inspectSessionTree("f9-sess", 100L, 61_000L).activeToolChildCount(), 3,
                    "F9: Tool children waiting 60s on silent network I/O must remain active");
            Assert.assertEquals(inspector.inspectSessionTree("f9-sess", 100L, 120_999L).activeToolChildCount(), 3,
                    "F9: Tool children must remain active up to 120s");

            // At t=121_000 (+120s): fallback graduation kicks in to prevent permanent leaked child lock
            Assert.assertEquals(inspector.inspectSessionTree("f9-sess", 100L, 121_000L).activeToolChildCount(), 0,
                    "F9: 120s fallback graduation must clear leaked silent children");
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    // F10: HookSignalReader must reject timestamps more than 60s in the future (ageMs < -60_000L)
    // while accepting minor clock skew within +-60s.
    @Test
    public void f10_hookSignalReaderRejectsFutureTimestampsBeyond60sSkew() throws Exception {
        Path signalsDir = Files.createTempDirectory("pdca3-f10-hooks-");
        try {
            HookSignalReader reader = new HookSignalReader(signalsDir);
            long now = 1_765_500_000_000L;

            // 1. +60,001 ms in the future -> MUST be rejected
            Path futureFile = signalsDir.resolve("sess-future.json");
            Files.writeString(
                    futureFile,
                    "{\"state\":\"working\",\"activeSubagents\":1,\"preview\":\"Skewed\",\"timestampMs\":"
                            + (now + 60_001L) + "}",
                    StandardCharsets.UTF_8);
            HookSignal futureSig = reader.readSignal("sess-future", now);
            Assert.assertFalse(futureSig.isPresent(),
                    "F10: Hook timestamp > 60s in the future must be rejected");

            // 2. +30,000 ms in the future (within 60s skew tolerance) -> accepted
            Path slightSkewFile = signalsDir.resolve("sess-skew-ok.json");
            Files.writeString(
                    slightSkewFile,
                    "{\"state\":\"turn_complete\",\"activeSubagents\":0,\"preview\":\"Done\",\"timestampMs\":"
                            + (now + 30_000L) + "}",
                    StandardCharsets.UTF_8);
            HookSignal skewOkSig = reader.readSignal("sess-skew-ok", now);
            Assert.assertTrue(skewOkSig.isPresent(),
                    "F10: Hook timestamp within +60s clock skew must be accepted");
            Assert.assertEquals(skewOkSig.state(), "turn_complete");

            // 3. Expired past MAX_SIGNAL_AGE_MS -> still rejected
            Path expiredFile = signalsDir.resolve("sess-expired.json");
            Files.writeString(
                    expiredFile,
                    "{\"state\":\"turn_complete\",\"activeSubagents\":0,\"preview\":\"Old\",\"timestampMs\":"
                            + (now - HookSignalReader.MAX_SIGNAL_AGE_MS - 1L) + "}",
                    StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("sess-expired", now).isPresent(),
                    "F10: Expired hook signal must remain rejected");
        } finally {
            deleteRecursively(signalsDir);
        }
    }

    // =========================================================================
    // Minimal Synthetic Helpers
    // =========================================================================

    private static void writeSyntheticProc(
            Path procRoot,
            long pid,
            String comm,
            char state,
            long ppid,
            long pgrp,
            long tpgid,
            long utime,
            long stime,
            List<String> argv) throws IOException {
        Path dir = Files.createDirectories(procRoot.resolve(Long.toString(pid)));
        String stat = pid + " (" + comm + ") " + state + " " + ppid + " " + pgrp
                + " " + pgrp + " 34816 " + tpgid + " 4194304 100 0 0 0 " + utime + " " + stime
                + " 0 0 20 0 1 0 12345 10485760 2048\n";
        Files.writeString(dir.resolve("stat"), stat, StandardCharsets.UTF_8);
        StringBuilder cmd = new StringBuilder();
        for (String arg : argv) {
            cmd.append(arg).append('\0');
        }
        Files.write(dir.resolve("cmdline"), cmd.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }

    private static final class TestRelayHarness implements AutoCloseable {
        private static final String SALT_HEX =
                "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        private static final String ROG_PREIMAGE =
                "02:11:22:33:44:55|0123456789abcdef0123456789abcdef|ROG-Synthetic-F7";
        private static final String PHONE_MAC = "02:aa:bb:cc:dd:ee";
        private static final String PHONE_SEAL = "synthetic-seal-f7-0001";
        private static final String SUB = "100000000000000000317";
        private static final String EMAIL = "user@example.com";
        private static final String CLIENT_ID = "0000000317-test.apps.googleusercontent.com";

        final PtySessionManager ptyMgr;
        final MtlsWebSocketServer wsServer;
        final int relayPort;
        final PinnedEcdhE2eeChannel.IdentityMaterial srvId;
        final PinnedEcdhE2eeChannel.IdentityMaterial cliId;
        final String hkdfCtx;
        final KeyPair oidcKp;
        final List<TestE2eeClient> openClients = new ArrayList<>();

        private TestRelayHarness(
                PtySessionManager ptyMgr,
                MtlsWebSocketServer wsServer,
                int relayPort,
                PinnedEcdhE2eeChannel.IdentityMaterial srvId,
                PinnedEcdhE2eeChannel.IdentityMaterial cliId,
                String hkdfCtx,
                KeyPair oidcKp) {
            this.ptyMgr = ptyMgr;
            this.wsServer = wsServer;
            this.relayPort = relayPort;
            this.srvId = srvId;
            this.cliId = cliId;
            this.hkdfCtx = hkdfCtx;
            this.oidcKp = oidcKp;
        }

        static TestRelayHarness start(Path tmpDir) throws Exception {
            Path serverP12 = tmpDir.resolve("srv.p12");
            Path clientP12 = tmpDir.resolve("cli.p12");
            char[] pass = "pdca3-f7-pass".toCharArray();
            genEcP12(serverP12, "rog-server", new String(pass));
            genEcP12(clientP12, "android-client", new String(pass));

            KeyStore srvKs = loadP12(serverP12, pass);
            KeyStore cliKs = loadP12(clientP12, pass);
            PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
            PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                    PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

            String rogHwHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, ROG_PREIMAGE);
            String phoneMacHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_MAC);
            String phoneDevHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, PHONE_SEAL);
            String googleHash = LockHashEngine.computeSaltedHashHex(SALT_HEX, SUB + "|" + EMAIL);

            BuildLockConfig cfg = new BuildLockConfig(
                    SALT_HEX, rogHwHash, phoneMacHash, phoneDevHash, googleHash,
                    CLIENT_ID, cliId.spkiSha256Hex(), serverP12.toString(), pass, false, true);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair oidcKp = kpg.generateKeyPair();
            RSAPublicKey pub = (RSAPublicKey) oidcKp.getPublic();
            String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"pdca3-f7-kid\","
                    + "\"n\":\"" + b64UrlUnsigned(pub.getModulus()) + "\","
                    + "\"e\":\"" + b64UrlUnsigned(pub.getPublicExponent()) + "\"}]}";

            GoogleOidcVerifier oidc = new GoogleOidcVerifier(
                    cfg,
                    () -> new GoogleOidcVerifier.JwksResponse(jwks, Optional.of("max-age=3600")),
                    Clock.systemUTC());
            KernelArpMacGate arpGate = new KernelArpMacGate(
                    cfg,
                    tmpDir.resolve("absent-arp"),
                    (argv, t) -> Optional.of("127.0.0.1 dev lo lladdr " + PHONE_MAC + " REACHABLE\n"),
                    false);
            SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, pass, cliId.spkiSha256Hex());

            PtySessionManager ptyMgr = new PtySessionManager(false, null);
            MtlsWebSocketServer ws = new MtlsWebSocketServer(
                    cfg, srvSsl, 0, InetAddress.getLoopbackAddress(), arpGate, oidc, ptyMgr, srvId);
            ws.start();
            int relayPort = ws.startLoopbackInternetRelay(0);
            return new TestRelayHarness(ptyMgr, ws, relayPort, srvId, cliId, SALT_HEX + "|" + rogHwHash, oidcKp);
        }

        TestE2eeClient connect() throws Exception {
            Socket sock = new Socket("127.0.0.1", relayPort);
            sock.setTcpNoDelay(true);
            sock.setSoTimeout(5_000);
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();
            performWsUpgrade(in, out, relayPort);

            PinnedEcdhE2eeChannel.ClientHandshakeState hs =
                    PinnedEcdhE2eeChannel.initiateClientHandshake(cliId, srvId.spkiSha256Hex(), hkdfCtx);
            writeMaskedText(out, hs.initFrameJson());
            PinnedEcdhE2eeChannel ch = hs.completeWithServerReply(readUnmaskedText(in));

            String idToken = signRs256Jwt(oidcKp, "pdca3-f7-kid", CLIENT_ID, SUB, EMAIL);
            byte[] nb = new byte[16];
            new SecureRandom().nextBytes(nb);
            String nonceHex = LockHashEngine.encodeHexLower(nb);
            long ts = System.currentTimeMillis();
            String devHash = LockHashEngine.deriveHashHex(SALT_HEX, PHONE_SEAL);
            String transcript = "AUTH_HELLO|" + idToken + "|" + devHash + "|" + devHash + "|"
                    + ts + "|" + nonceHex + "|" + srvId.spkiSha256Hex();
            String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SALT_HEX), transcript);

            String helloJson = "{\"type\":\"AUTH_HELLO\","
                    + "\"idToken\":\"" + idToken + "\","
                    + "\"clientAndroidIdHash\":\"" + devHash + "\","
                    + "\"clientDeviceSealHash\":\"" + devHash + "\","
                    + "\"timestampMs\":" + ts + ","
                    + "\"nonceHex\":\"" + nonceHex + "\","
                    + "\"transcriptHmacHex\":\"" + hmac + "\"}";
            writeMaskedText(out, ch.sealUtf8Frame(helloJson));
            WsEnvelope authOk = WsEnvelopeCodec.decode(ch.openUtf8Frame(readUnmaskedText(in)));
            Assert.assertEquals(authOk.type(), WsEnvelope.TYPE_AUTH_OK);
            TestE2eeClient c = new TestE2eeClient(sock, in, out, ch);
            openClients.add(c);
            return c;
        }

        @Override
        public void close() {
            for (TestE2eeClient c : openClients) {
                c.close();
            }
            try {
                wsServer.close();
            } catch (Exception ignored) {
            }
            try {
                ptyMgr.close();
            } catch (Exception ignored) {
            }
        }
    }

    private static final class TestE2eeClient implements AutoCloseable {
        final Socket sock;
        final InputStream in;
        final OutputStream out;
        final PinnedEcdhE2eeChannel e2ee;

        TestE2eeClient(Socket sock, InputStream in, OutputStream out, PinnedEcdhE2eeChannel e2ee) {
            this.sock = sock;
            this.in = in;
            this.out = out;
            this.e2ee = e2ee;
        }

        void sendEnvelopeJson(String plainJson) throws Exception {
            writeMaskedText(out, e2ee.sealUtf8Frame(plainJson));
        }

        WsEnvelope readNextEnvelope(long timeoutMs) throws Exception {
            sock.setSoTimeout((int) Math.max(50L, timeoutMs));
            try {
                String raw = readUnmaskedText(in);
                if (raw == null) {
                    return null;
                }
                return WsEnvelopeCodec.decode(e2ee.openUtf8Frame(raw));
            } catch (java.net.SocketTimeoutException e) {
                return null;
            }
        }

        @Override
        public void close() {
            try {
                sock.close();
            } catch (Exception ignored) {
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
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int st = 0;
        while (st < 4) {
            int b = in.read();
            if (b < 0) {
                break;
            }
            buf.write(b);
            st = switch (st) {
                case 0 -> b == '\r' ? 1 : 0;
                case 1 -> b == '\n' ? 2 : 0;
                case 2 -> b == '\r' ? 3 : 0;
                case 3 -> b == '\n' ? 4 : 0;
                default -> 0;
            };
        }
        Assert.assertTrue(buf.toString(StandardCharsets.US_ASCII).startsWith("HTTP/1.1 101"));
    }

    private static void genEcP12(Path path, String alias, String pass) throws Exception {
        Process p = new ProcessBuilder(
                "keytool", "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12",
                "-storepass", pass, "-keypass", pass, "-alias", alias,
                "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                "-validity", "30", "-dname", "CN=" + alias + ", O=ExampleTest")
                .redirectErrorStream(true)
                .start();
        Assert.assertTrue(p.waitFor(10_000L, TimeUnit.MILLISECONDS), "keytool timed out");
        Assert.assertEquals(p.exitValue(), 0, "keytool failed: " + new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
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
            b = Arrays.copyOfRange(b, 1, b.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String signRs256Jwt(KeyPair kp, String kid, String aud, String sub, String email) throws Exception {
        long now = Instant.now().getEpochSecond();
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payload = "{\"iss\":\"https://accounts.google.com\",\"aud\":\"" + aud
                + "\",\"sub\":\"" + sub + "\",\"email\":\"" + email
                + "\",\"email_verified\":true,\"iat\":" + (now - 2) + ",\"exp\":" + (now + 3600) + "}";
        String signingInput = enc.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + enc.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + enc.encodeToString(sig.sign());
    }

    private static void writeMaskedText(OutputStream out, String text) throws Exception {
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        byte[] mask = new byte[]{0x21, 0x43, 0x65, (byte) 0x87};
        ByteArrayOutputStream frame = new ByteArrayOutputStream(payload.length + 14);
        frame.write(0x81);
        if (payload.length <= 125) {
            frame.write(0x80 | payload.length);
        } else if (payload.length <= 0xFFFF) {
            frame.write(0x80 | 126);
            frame.write((payload.length >>> 8) & 0xFF);
            frame.write(payload.length & 0xFF);
        } else {
            frame.write(0x80 | 127);
            long l = payload.length;
            for (int shift = 56; shift >= 0; shift -= 8) {
                frame.write((int) ((l >>> shift) & 0xFF));
            }
        }
        frame.write(mask);
        for (int i = 0; i < payload.length; i++) {
            frame.write(payload[i] ^ mask[i & 3]);
        }
        out.write(frame.toByteArray());
        out.flush();
    }

    private static String readUnmaskedText(InputStream in) throws Exception {
        while (true) {
            int b0 = in.read();
            if (b0 < 0) {
                return null;
            }
            int b1 = in.read();
            if (b1 < 0) {
                return null;
            }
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
            byte[] buf = in.readNBytes((int) len);
            if (opcode == 0x8) {
                return null;
            }
            if (opcode == 0x1) {
                return new String(buf, StandardCharsets.UTF_8);
            }
        }
    }
}
