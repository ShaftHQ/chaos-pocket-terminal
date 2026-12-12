package io.shafthq.rogterm.core;

import io.shafthq.rogterm.core.AnsiTerminalBuffer.CursorClusterHit;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.OscNotification;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.BottomLockStateMachine.PinState;
import io.shafthq.rogterm.core.ClockSkewValidator.NonceReplayCache;
import io.shafthq.rogterm.core.ClockSkewValidator.NonceReplayCache.Verdict;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ActivityState;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AlertKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.StepEvaluation;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.RandomAccess;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Carbon regression verification suite for {@code protocol-core} covering
 * RETRO-CARBON-01 through RETRO-CARBON-06 and all frozen cross-swimlane Java &amp; wire contracts.
 */
public final class CarbonProtocolCoreRegressionTest {

    private static final String SAMPLE_SALT_HEX =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // RETRO-CARBON-01: Never dynamically grow VT100 screen rows on CUP, VPA, or DECSTBM.
    @Test
    public void retroCarbon01_vt100ScreenRowsNeverGrowOnCupVpaOrDecstbm() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 2_000);
        Assert.assertEquals(buf.rows(), 24);

        buf.appendAnsi("\033[180;10H");
        Assert.assertEquals(buf.rows(), 24, "CUP must clamp to current rows without growing screen");
        Assert.assertEquals(buf.cursorRow(), 23);
        Assert.assertEquals(buf.cursorCol(), 9);

        buf.appendAnsi("\033[195;4f");
        Assert.assertEquals(buf.rows(), 24, "HVP must clamp to current rows without growing screen");
        Assert.assertEquals(buf.cursorRow(), 23);
        Assert.assertEquals(buf.cursorCol(), 3);

        buf.appendAnsi("\033[150d");
        Assert.assertEquals(buf.rows(), 24, "VPA must clamp to current rows without growing screen");
        Assert.assertEquals(buf.cursorRow(), 23);

        buf.appendAnsi("\033[1;180r");
        Assert.assertEquals(buf.rows(), 24, "DECSTBM must clamp bottom margin to current rows");

        buf.resize(100, 48);
        Assert.assertEquals(buf.cols(), 100);
        Assert.assertEquals(buf.rows(), 48, "Explicit resize(cols, rows) must update rows cleanly");
    }

    // RETRO-CARBON-02: Reset CSI/OSC parser to GROUND on MAX_CSI_CHARS/MAX_OSC_CHARS, handle CAN/SUB/0x9C,
    // and assemble multi-chunk Kitty OSC 99 (d=0 / d=1) notifications.
    @Test
    public void retroCarbon02_oversizedCsiAndOscResetToGroundAndKittyOsc99MultiChunkAssembly() {
        AnsiTerminalBuffer csiBuf = new AnsiTerminalBuffer(80, 24, 500);
        csiBuf.appendAnsi("\033[" + "0".repeat(256) + "VISIBLE_AFTER_CSI");
        Assert.assertEquals(csiBuf.plainTextPreview(), "VISIBLE_AFTER_CSI",
                "Oversized CSI (>= 256 parameter chars) must reset immediately to GROUND without swallowing text");

        AnsiTerminalBuffer oscBuf = new AnsiTerminalBuffer(80, 24, 500);
        oscBuf.appendAnsi("\033]0;" + "X".repeat(4094) + "VISIBLE_AFTER_OSC");
        Assert.assertEquals(oscBuf.latestTitle(), "", "Aborted oversized OSC must not commit partial title");
        Assert.assertEquals(oscBuf.plainTextPreview(), "VISIBLE_AFTER_OSC",
                "Oversized OSC (>= 4096 chars) must reset immediately to GROUND without blackholing output");

        // CAN (0x18), SUB (0x1A), and 8-bit ST (0x9C) in OSC
        AnsiTerminalBuffer stBuf = new AnsiTerminalBuffer(80, 24, 500);
        stBuf.appendAnsi("\033]2;ValidTitle\u009C\033]2;CancelledTitle\u0018\033]2;SubCancelled\u001AOK");
        Assert.assertEquals(stBuf.latestTitle(), "ValidTitle", "8-bit ST commits OSC while CAN/SUB abort cleanly");
        Assert.assertEquals(stBuf.plainTextPreview(), "OK");

        // Kitty OSC 99 multi-chunk (d=0 -> d=1) assembly
        AnsiTerminalBuffer kittyOsc = new AnsiTerminalBuffer(80, 24, 500);
        kittyOsc.appendAnsi("\033]99;i=job42:d=0:p=title;Deploy \007");
        Assert.assertNull(kittyOsc.latestOscNotification(), "d=0 title chunk must remain buffered");
        kittyOsc.appendAnsi("\033]99;i=job42:d=0:p=title;Pipeline\007");
        Assert.assertNull(kittyOsc.latestOscNotification(), "Second d=0 title chunk must remain buffered");
        kittyOsc.appendAnsi("\033]99;i=job42:d=0:p=body;All checks \007");
        Assert.assertNull(kittyOsc.latestOscNotification(), "d=0 body chunk must remain buffered");
        kittyOsc.appendAnsi("\033]99;i=job42:d=1:p=body;succeeded!\007");

        OscNotification assembled = kittyOsc.latestOscNotification();
        Assert.assertNotNull(assembled, "d=1 final chunk must enqueue assembled OSC 99 notification");
        Assert.assertEquals(assembled.oscCode(), 99);
        Assert.assertEquals(assembled.title(), "Deploy Pipeline");
        Assert.assertEquals(assembled.body(), "All checks succeeded!");

        // Base64 (e=1) multi-chunk OSC 99 assembly
        String b64Title = Base64.getEncoder().encodeToString("Build Alert".getBytes(StandardCharsets.UTF_8));
        String b64Body = Base64.getEncoder().encodeToString("Action required: approve".getBytes(StandardCharsets.UTF_8));
        kittyOsc.appendAnsi("\033]99;i=b64id:e=1:d=0:p=title;" + b64Title + "\007");
        kittyOsc.appendAnsi("\033]99;i=b64id:e=1:d=1:p=body;" + b64Body + "\007");
        OscNotification b64Notif = kittyOsc.latestOscNotification();
        Assert.assertNotNull(b64Notif);
        Assert.assertEquals(b64Notif.title(), "Build Alert");
        Assert.assertEquals(b64Notif.body(), "Action required: approve");
    }

    // RETRO-CARBON-03: Contraction-safe quotes, Kitty CSI 27 u / CSI 13 u / pause Space,
    // >= hook timestamp, 8s OSC TASK_FINISHED cooldown, and stateful split-chunk CSI byte counter.
    @Test
    public void retroCarbon03_contractionSafeQuotesKittyCsiUHookBoundaryOscCooldownAndSplitCsiCounter() {
        ProcSnapshot shellProc = new ProcSnapshot(100L, 200L, "deploy", AgentKind.NONE, "", 1, "deploy", false, 1_000L);
        ProcSnapshot claudeProc = new ProcSnapshot(300L, 300L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        // 1. Two English contractions flanking an active prompt must NOT delete the prompt text
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("We don't have cache yet; won't skip check — Do you want to proceed? [Y/n] ", 1_000L);
            StepEvaluation ev = det.evaluate(shellProc, 1_700L);
            Assert.assertEquals(ev.currentState(), ActivityState.NEEDS_INPUT,
                    "Intra-word contractions (don't ... won't) must not erase active [Y/n] prompt");
            Assert.assertNotNull(ev.alert());
            Assert.assertEquals(ev.alert().alertKind(), AlertKind.NEEDS_INPUT);
        }

        // 2. Kitty CSI-u Escape (\033[27u), Kitty CSI-u Enter (\033[13u), and pause-prompt Space (0x20)
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("Do you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\n", 1_000L);
            Assert.assertEquals(det.evaluate(claudeProc, 1_700L).currentState(), ActivityState.NEEDS_INPUT);

            // Space on a non-pause menu must NOT dismiss NEEDS_INPUT
            det.onUserInput(new byte[]{0x20}, 1_800L);
            Assert.assertEquals(det.currentState(), ActivityState.NEEDS_INPUT);

            // Kitty CSI 27 u Escape dismisses NEEDS_INPUT -> WORKING
            det.onUserInput("\033[27u".getBytes(StandardCharsets.US_ASCII), 1_900L);
            Assert.assertEquals(det.currentState(), ActivityState.WORKING);

            // New menu prompt dismissed by Kitty CSI 13 u Enter
            det.onPtyOutput("\033[2J\033[HAllow command execution?\r\n❯ 1. Yes\r\n  2. No\r\n", 4_200L);
            Assert.assertEquals(det.evaluate(claudeProc, 4_900L).currentState(), ActivityState.NEEDS_INPUT);
            det.onUserInput("\033[13u".getBytes(StandardCharsets.US_ASCII), 5_000L);
            Assert.assertEquals(det.currentState(), ActivityState.WORKING);

            // Pause / any-key prompt IS dismissed by 0x20 Space
            AnsiTerminalBuffer pauseBuf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector pauseDet = new TerminalAgentStateDetector(pauseBuf);
            pauseDet.onPtyOutput("Step 1 complete.\r\nPress any key to continue", 1_000L);
            Assert.assertEquals(pauseDet.evaluate(shellProc, 1_700L).currentState(), ActivityState.NEEDS_INPUT);
            pauseDet.onUserInput(new byte[]{0x20}, 1_800L);
            Assert.assertEquals(pauseDet.currentState(), ActivityState.WORKING,
                    "Space (0x20) must dismiss latched 'Press any key to continue' prompt");
        }

        // 3. Same-millisecond hook timestamp (>= hookInvalidatedBeforeTsMs) accepted
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("run check\r".getBytes(StandardCharsets.UTF_8), 5_000L);
            HookSignal sameMsHook = new HookSignal("needs_input", 0, "Confirm fast hook?", 5_000L);
            StepEvaluation ev = det.evaluate(claudeProc, sameMsHook, 5_050L);
            Assert.assertEquals(ev.currentState(), ActivityState.NEEDS_INPUT,
                    "Same-millisecond hookSignal (timestampMs == hookInvalidatedBeforeTsMs) must be accepted");
            Assert.assertNotNull(ev.alert());
        }

        // 4. OSC TASK_FINISHED enforces 8,000 ms cooldown
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 1_000L);
            Assert.assertEquals(det.evaluate(claudeProc, 1_100L).currentState(), ActivityState.WORKING);

            det.onPtyOutput("\033]777;notify;Agent;Task finished\007", 2_000L);
            StepEvaluation fin1 = det.evaluate(claudeProc, 2_000L);
            Assert.assertEquals(fin1.currentState(), ActivityState.TASK_FINISHED);
            Assert.assertNotNull(fin1.alert(), "First OSC TASK_FINISHED must fire");

            // Unprompted second turn finishes via OSC 4s later (< 8s cooldown) -> state updates, alert suppressed
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 3_000L);
            Assert.assertEquals(det.evaluate(claudeProc, 3_100L).currentState(), ActivityState.WORKING);
            det.onPtyOutput("\033]777;notify;Agent;Task finished\007", 6_000L);
            StepEvaluation fin2 = det.evaluate(claudeProc, 6_000L);
            Assert.assertEquals(fin2.currentState(), ActivityState.TASK_FINISHED);
            Assert.assertNull(fin2.alert(), "Second OSC TASK_FINISHED within 8s cooldown must suppress duplicate alert");

            // Third turn finishes at 11_000L (>= 8s after 2_000L) -> fires cleanly
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 7_000L);
            Assert.assertEquals(det.evaluate(claudeProc, 7_100L).currentState(), ActivityState.WORKING);
            det.onPtyOutput("\033]777;notify;Agent;Task finished\007", 11_000L);
            StepEvaluation fin3 = det.evaluate(claudeProc, 11_000L);
            Assert.assertNotNull(fin3.alert(), "OSC TASK_FINISHED after 8s cooldown must fire");
        }

        // 5. Stateful chunk-split CSI & OSC printable byte counter
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            byte[] partA = "\033[".getBytes(StandardCharsets.US_ASCII);
            byte[] partB = "38;2;255;128;0m".getBytes(StandardCharsets.US_ASCII);
            Assert.assertEquals(det.countApproxPrintableBytes(partA, 0, partA.length), 0);
            Assert.assertEquals(det.countApproxPrintableBytes(partB, 0, partB.length), 0,
                    "Split CSI parameters across chunks must count 0 printable bytes");

            byte[] oscA = "\033]0;WindowTitle\033".getBytes(StandardCharsets.US_ASCII);
            byte[] oscB = "\\Hi".getBytes(StandardCharsets.US_ASCII);
            Assert.assertEquals(det.countApproxPrintableBytes(oscA, 0, oscA.length), 0);
            Assert.assertEquals(det.countApproxPrintableBytes(oscB, 0, oscB.length), 2,
                    "Split OSC ESC \\ terminator must count only 'Hi' (2 bytes)");
        }
    }

    // RETRO-CARBON-04: ClockSkewValidator overflow safety, NonceReplayCache capacity/expiry,
    // PinnedMtlsFactory FD close + KeyManager check, PinnedEcdhE2eeChannel skew/replay/seq,
    // EncryptedRendezvousBeacon bounds, and LockHashEngine parameterized PBKDF2 bounds.
    @Test
    public void retroCarbon04_clockSkewNonceReplayMtlsFdCleanupE2eeBeaconAndPbkdf2Bounds() throws Exception {
        // 1. ClockSkewValidator overflow safety at Long.MIN_VALUE and Long.MAX_VALUE
        long now = 1_796_900_000_000L;
        Assert.assertFalse(ClockSkewValidator.isWithinSymmetricWindow(now, Long.MIN_VALUE, 60_000L),
                "Long.MIN_VALUE must never bypass skew check via subtraction wraparound");
        Assert.assertFalse(ClockSkewValidator.isWithinSymmetricWindow(now, Long.MAX_VALUE, 60_000L));
        Assert.assertTrue(ClockSkewValidator.isWithinSymmetricWindow(Long.MIN_VALUE + 10L, Long.MIN_VALUE, 60_000L));
        Assert.assertTrue(ClockSkewValidator.isWithinSymmetricWindow(Long.MAX_VALUE - 10L, Long.MAX_VALUE, 60_000L));

        // 2. NonceReplayCache atomic replay, invalid nonce, flood cap, and expiry pruning
        NonceReplayCache cache = new NonceReplayCache(3, 5_000L);
        Assert.assertEquals(cache.recordIfFresh("short", 1_000L, 32), Verdict.INVALID_NONCE);
        Assert.assertEquals(cache.recordIfFresh("zz" + "0".repeat(30), 1_000L, 32), Verdict.INVALID_NONCE);

        String n1 = "a".repeat(32);
        String n2 = "b".repeat(32);
        String n3 = "c".repeat(32);
        String n4 = "d".repeat(32);
        Assert.assertEquals(cache.recordIfFresh(n1, 1_000L, 32), Verdict.ACCEPTED);
        Assert.assertEquals(cache.recordIfFresh(n1.toUpperCase(), 1_500L, 32), Verdict.REPLAYED);
        Assert.assertEquals(cache.recordIfFresh(n2, 2_000L, 32), Verdict.ACCEPTED);
        Assert.assertEquals(cache.recordIfFresh(n3, 3_000L, 32), Verdict.ACCEPTED);
        Assert.assertEquals(cache.size(), 3);
        Assert.assertEquals(cache.recordIfFresh(n4, 4_000L, 32), Verdict.CACHE_FULL,
                "Flooding beyond maxTrackedNonces before expiry must return CACHE_FULL");
        Assert.assertEquals(cache.recordIfFresh(n4, 6_001L, 32), Verdict.ACCEPTED,
                "Expired nonces must be lazily pruned to admit fresh nonces");

        // 3. PinnedMtlsFactory null/empty KeyManager[] rejection & raw TCP socket cleanup on handshake failure
        String dummyPin = "a".repeat(64);
        Assert.expectThrows(GeneralSecurityException.class,
                () -> PinnedMtlsFactory.createPinnedSslContext((KeyManager[]) null, dummyPin));
        Assert.expectThrows(GeneralSecurityException.class,
                () -> PinnedMtlsFactory.createPinnedSslContext(new KeyManager[0], dummyPin));
        Assert.expectThrows(GeneralSecurityException.class,
                () -> PinnedMtlsFactory.createPinnedSslContext((java.io.InputStream) null, "pw".toCharArray(), dummyPin));

        AtomicBoolean peerObservedClientClose = new AtomicBoolean(false);
        try (ServerSocket brokenTlsServer = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            int brokenPort = brokenTlsServer.getLocalPort();
            Thread peerThread = new Thread(() -> {
                try (Socket accepted = brokenTlsServer.accept()) {
                    accepted.setSoTimeout(3_000);
                    // Write non-TLS plaintext alert/garbage to force immediate SSLHandshakeException on client
                    accepted.getOutputStream().write("NOT_TLS_RECORD\r\n".getBytes(StandardCharsets.US_ASCII));
                    accepted.getOutputStream().flush();
                    while (accepted.getInputStream().read() != -1) {
                        // Drain until client closes its underlying TCP FD
                    }
                    peerObservedClientClose.set(true);
                } catch (IOException expectedOnReset) {
                    peerObservedClientClose.set(true);
                }
            }, "broken-tls-peer");
            peerThread.start();

            SSLContext defaultSsl = SSLContext.getInstance("TLSv1.3");
            defaultSsl.init(null, null, null);
            Assert.expectThrows(IOException.class,
                    () -> PinnedMtlsFactory.connectPinnedTls13Socket(defaultSsl, "127.0.0.1", brokenPort, 2_000, 2_000));
            peerThread.join(3_000);
            Assert.assertTrue(peerObservedClientClose.get(),
                    "connectPinnedTls13Socket must close underlying TCP socket immediately on handshake exception");
        }

        // 4. PinnedEcdhE2eeChannel skew, replay cache, E2EE_REPLY timestampMs, ThreadLocal Cipher, and sequence guards
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair clientKp = ecGen.generateKeyPair();
        KeyPair serverKp = ecGen.generateKeyPair();
        PinnedEcdhE2eeChannel.IdentityMaterial clientId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(clientKp.getPrivate(), clientKp.getPublic());
        PinnedEcdhE2eeChannel.IdentityMaterial serverId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(serverKp.getPrivate(), serverKp.getPublic());
        String hkdfBinding = SAMPLE_SALT_HEX + "|binding";
        NonceReplayCache e2eeReplay = new NonceReplayCache(16, 120_000L);

        // Long.MIN_VALUE E2EE_INIT timestamp must be rejected
        PinnedEcdhE2eeChannel.ClientHandshakeState minTsInit =
                PinnedEcdhE2eeChannel.initiateClientHandshake(clientId, serverId.spkiSha256Hex(), hkdfBinding, Long.MIN_VALUE);
        Assert.expectThrows(GeneralSecurityException.class,
                () -> PinnedEcdhE2eeChannel.acceptClientHandshake(
                        minTsInit.initFrameJson(), serverId, clientId.spkiSha256Hex(), hkdfBinding, now, e2eeReplay));

        // Valid handshake + replay rejection + E2EE_REPLY timestampMs skew rejection + frame round-trip + sequence exhaustion
        PinnedEcdhE2eeChannel.ClientHandshakeState validHs =
                PinnedEcdhE2eeChannel.initiateClientHandshake(clientId, serverId.spkiSha256Hex(), hkdfBinding, now);
        PinnedEcdhE2eeChannel.ServerHandshakeResult srvRes =
                PinnedEcdhE2eeChannel.acceptClientHandshake(
                        validHs.initFrameJson(), serverId, clientId.spkiSha256Hex(), hkdfBinding, now, e2eeReplay);
        Assert.assertTrue(srvRes.replyFrameJson().contains("\"timestampMs\":\"" + now + "\""),
                "E2EE_REPLY must stamp timestampMs in fields");

        // Replaying the exact same valid E2EE_INIT must fail via NonceReplayCache
        Assert.expectThrows(GeneralSecurityException.class,
                () -> PinnedEcdhE2eeChannel.acceptClientHandshake(
                        validHs.initFrameJson(), serverId, clientId.spkiSha256Hex(), hkdfBinding, now + 5L, e2eeReplay));

        // Stale E2EE_REPLY (> 60s skew) rejected by client
        Assert.expectThrows(GeneralSecurityException.class,
                () -> validHs.completeWithServerReply(srvRes.replyFrameJson(), now + 60_001L));

        PinnedEcdhE2eeChannel clientCh = validHs.completeWithServerReply(srvRes.replyFrameJson(), now + 10L);
        PinnedEcdhE2eeChannel serverCh = srvRes.channel();

        String sealed1 = clientCh.sealUtf8Frame("{\"type\":\"PING\",\"requestId\":\"p1\"}");
        Assert.assertEquals(serverCh.openUtf8Frame(sealed1), "{\"type\":\"PING\",\"requestId\":\"p1\"}");
        Assert.expectThrows(GeneralSecurityException.class, () -> serverCh.openUtf8Frame(sealed1));

        // Sequence exhaustion guard at Long.MAX_VALUE and 0L
        clientCh.setNextSendSeqForTesting(Long.MAX_VALUE);
        Assert.expectThrows(GeneralSecurityException.class, () -> clientCh.sealUtf8Frame("{\"type\":\"PING\"}"));
        clientCh.setNextSendSeqForTesting(0L);
        Assert.expectThrows(GeneralSecurityException.class, () -> clientCh.sealUtf8Frame("{\"type\":\"PING\"}"));

        // 5. EncryptedRendezvousBeacon nowMs <= 0 rejection, scheme validation, and 256 KiB / 256-line caps
        String sealedBeacon = EncryptedRendezvousBeacon.sealBeacon(
                "wss://tunnel-check.example.com", now, SAMPLE_SALT_HEX, serverId, clientId.spkiSha256Hex());
        Assert.expectThrows(IllegalArgumentException.class,
                () -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        sealedBeacon, SAMPLE_SALT_HEX, serverId.spkiSha256Hex(), clientId.spkiSha256Hex(), 0L));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        sealedBeacon, SAMPLE_SALT_HEX, serverId.spkiSha256Hex(), clientId.spkiSha256Hex(), -5L));
        Assert.expectThrows(GeneralSecurityException.class,
                () -> EncryptedRendezvousBeacon.openAndVerifyBeacon(
                        sealedBeacon, SAMPLE_SALT_HEX, serverId.spkiSha256Hex(), clientId.spkiSha256Hex(), now + 49L * 3600_000L));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> EncryptedRendezvousBeacon.normalizeHttpsRelayBaseUrl("http://insecure-relay.example.com"));
        Assert.assertEquals(
                EncryptedRendezvousBeacon.normalizeHttpsRelayBaseUrl("https://relay.example.com///"),
                "https://relay.example.com");

        byte[] oversizedBody = new byte[EncryptedRendezvousBeacon.MAX_BEACON_HTTP_BYTES + 1];
        java.util.Arrays.fill(oversizedBody, (byte) 'A');
        Assert.expectThrows(IOException.class,
                () -> EncryptedRendezvousBeacon.readBoundedBeaconLines(
                        new ByteArrayInputStream(oversizedBody),
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_BYTES,
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_LINES));

        String tooManyLines = ("RTB1.a.b.c.d\n").repeat(EncryptedRendezvousBeacon.MAX_BEACON_HTTP_LINES + 1);
        Assert.expectThrows(IOException.class,
                () -> EncryptedRendezvousBeacon.readBoundedBeaconLines(
                        new ByteArrayInputStream(tooManyLines.getBytes(StandardCharsets.UTF_8)),
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_BYTES,
                        EncryptedRendezvousBeacon.MAX_BEACON_HTTP_LINES));

        // 6. LockHashEngine parameterized iterations [210,000 .. 2,000,000]
        Assert.expectThrows(IllegalArgumentException.class,
                () -> LockHashEngine.computeSaltedHashHex(SAMPLE_SALT_HEX, "payload", 209_999));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> LockHashEngine.computeSaltedHashHex(SAMPLE_SALT_HEX, "payload", 2_000_001));

        int customIter = 250_000;
        String payload = "workstation-seal|0123456789abcdef";
        String derived250k = LockHashEngine.computeSaltedHashHex(SAMPLE_SALT_HEX, payload, customIter);
        PBEKeySpec jcaSpec = new PBEKeySpec(
                payload.toCharArray(), LockHashEngine.decodeHex(SAMPLE_SALT_HEX), customIter, 256);
        byte[] jcaBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(jcaSpec).getEncoded();
        jcaSpec.clearPassword();
        Assert.assertEquals(derived250k, LockHashEngine.encodeHexLower(jcaBytes));
        Assert.assertTrue(LockHashEngine.matchesConstantTime(SAMPLE_SALT_HEX, payload, derived250k, customIter));
        Assert.assertFalse(LockHashEngine.matchesConstantTime(SAMPLE_SALT_HEX, payload, derived250k, 210_000));
    }

    // RETRO-CARBON-05: 5..200 row / 20..240 col bounds, mouse/focus getters, clear() UTF-8/parser reset,
    // Fitzpatrick/ZWJ/ICH clusters, 256-line BlockSnapshotList immutability, raw paste sanitization, and Auto-Follow OFF pill.
    @Test
    public void retroCarbon05_geometryBoundsMouseFocusClearClustersBlockRingPasteAndAutoFollowOff() {
        // 1. Unified 5..200 row & 20..240 col geometry floor/cap
        Assert.assertEquals(AnsiTerminalBuffer.clampCols(5), 20);
        Assert.assertEquals(AnsiTerminalBuffer.clampCols(500), 240);
        Assert.assertEquals(AnsiTerminalBuffer.clampRows(1), 5);
        Assert.assertEquals(AnsiTerminalBuffer.clampRows(500), 200);

        AnsiTerminalBuffer clamped = new AnsiTerminalBuffer(8, 2, 20_000);
        Assert.assertEquals(clamped.cols(), 20);
        Assert.assertEquals(clamped.rows(), 5);
        clamped.resize(999, 999);
        Assert.assertEquals(clamped.cols(), 240);
        Assert.assertEquals(clamped.rows(), 200);

        // 2. DEC mouse tracking (?1000/?1002/?1003), SGR mouse (?1006), focus (?1004) & DECSTR reset
        AnsiTerminalBuffer modes = new AnsiTerminalBuffer(80, 24, 500);
        Assert.assertEquals(modes.mouseTrackingMode(), 0);
        Assert.assertFalse(modes.sgrMouseEncoding());
        Assert.assertFalse(modes.focusReportingEnabled());

        modes.appendAnsi("\033[?1002h\033[?1006h\033[?1004h");
        Assert.assertEquals(modes.mouseTrackingMode(), 1002);
        Assert.assertTrue(modes.sgrMouseEncoding());
        Assert.assertTrue(modes.focusReportingEnabled());

        modes.appendAnsi("\033[?1000l"); // disabling 1000 must not clear active 1002
        Assert.assertEquals(modes.mouseTrackingMode(), 1002);
        modes.appendAnsi("\033[?1002l");
        Assert.assertEquals(modes.mouseTrackingMode(), 0);

        modes.appendAnsi("\033[?1003h\033[!p");
        Assert.assertEquals(modes.mouseTrackingMode(), 0);
        Assert.assertFalse(modes.sgrMouseEncoding());
        Assert.assertFalse(modes.focusReportingEnabled());

        // 3. clear() resets partial UTF-8 multibyte state, partial CSI/OSC state, and printableCodePointsWritten
        AnsiTerminalBuffer dirty = new AnsiTerminalBuffer(80, 24, 500);
        dirty.feedBytes(new byte[]{'H', 'i', (byte) 0xF0, (byte) 0x9F}); // incomplete 4-byte UTF-8 lead
        dirty.clear();
        Assert.assertEquals(dirty.printableCodePointsWritten(), 0L);
        dirty.appendAnsi("CLEAN_ASCII");
        Assert.assertEquals(dirty.plainTextPreview(), "CLEAN_ASCII",
                "clear() must reset incomplete UTF-8 bytes so post-clear text has zero U+FFFD replacement chars");
        Assert.assertEquals(dirty.printableCodePointsWritten(), 11L);

        dirty.appendAnsi("\033]0;UnfinishedTitle");
        dirty.clear();
        dirty.appendAnsi("VISIBLE");
        Assert.assertEquals(dirty.plainTextPreview(), "VISIBLE", "clear() must reset unclosed OSC parser state");

        // 4. resolveCursorCluster skin-tone gating & ZWJ break + MutableLine ICH right-margin VS16 cluster width
        CursorClusterHit validHand = AnsiTerminalBuffer.resolveCursorCluster("👋🏽X", 2);
        Assert.assertTrue(validHand.matched());
        Assert.assertEquals("👋🏽X".charAt(validHand.start()), 'X', "👋🏽 occupies cols 0..1 so X is at col 2");

        AnsiTerminalBuffer nonModifierSkin = new AnsiTerminalBuffer(40, 10, 100);
        nonModifierSkin.appendAnsi("A\uD83C\uDFFB" + "Z");
        StyledLine skinLine = nonModifierSkin.snapshotLines(true).get(0);
        Assert.assertEquals(skinLine.cursorCol(), 4, "'A' (1) + standalone swatch (2) + 'Z' (1) == 4 cols");
        CursorClusterHit hitZ = AnsiTerminalBuffer.resolveCursorCluster(skinLine.plainText(), 3);
        Assert.assertTrue(hitZ.matched());
        Assert.assertEquals(skinLine.plainText().charAt(hitZ.start()), 'Z',
                "ASCII 'A' must not absorb Fitzpatrick modifier in resolveCursorCluster");

        AnsiTerminalBuffer ichVs16 = new AnsiTerminalBuffer(20, 6, 100);
        ichVs16.appendAnsi("012345678901234567⚠️"); // 18 ASCII + 2-cell VS16 ⚠️ fills cols 0..19
        ichVs16.appendAnsi("\r\033[1@"); // ICH shifts right by 1, pushing ⚠️ lead onto col 19 (maxCols - 1)
        String shiftedText = ichVs16.snapshotLines().get(0).plainText();
        Assert.assertFalse(shiftedText.contains("⚠"),
                "ICH pushing 2-cell VS16 cluster onto right margin must clear truncated half-cluster");

        // 5. Segmented 256-line BlockSnapshotList zero-copy RandomAccess & immutability across mutations
        AnsiTerminalBuffer ringBuf = new AnsiTerminalBuffer(80, 10, 1_000);
        for (int i = 0; i < 850; i++) {
            ringBuf.appendAnsi("HIST_LINE_" + i + "\r\n");
        }
        ringBuf.appendAnsi("ACTIVE_TAIL");
        List<StyledLine> snap1 = ringBuf.snapshotLines(true);
        Assert.assertTrue(snap1 instanceof RandomAccess, "BlockSnapshotList must implement RandomAccess");
        Assert.assertEquals(snap1.size(), 851);
        Assert.assertEquals(snap1.get(0).plainText(), "HIST_LINE_0");
        Assert.assertEquals(snap1.get(512).plainText(), "HIST_LINE_512");
        Assert.assertEquals(snap1.get(850).plainText(), "ACTIVE_TAIL");
        Assert.expectThrows(UnsupportedOperationException.class, () -> snap1.remove(0));

        // Mutate buffer heavily (evicting > 500 lines and then clearing) -> snap1 MUST remain 100% intact!
        for (int i = 850; i < 1_500; i++) {
            ringBuf.appendAnsi("NEW_LINE_" + i + "\r\n");
        }
        ringBuf.clear();
        Assert.assertEquals(snap1.size(), 851);
        Assert.assertEquals(snap1.get(0).plainText(), "HIST_LINE_0");
        Assert.assertEquals(snap1.get(512).plainText(), "HIST_LINE_512");
        Assert.assertEquals(snap1.get(850).plainText(), "ACTIVE_TAIL");

        // 6. TerminalKeyEncoder sanitizes raw paste mode (bracketedPasteActive == false)
        String rawPasteAttack = "echo ok\033[2J\u0003\u0004\u001A\u009B201~safe\n";
        String rawEncoded = TerminalKeyEncoder.encodePaste(rawPasteAttack, false);
        Assert.assertFalse(rawEncoded.contains("\033"));
        Assert.assertFalse(rawEncoded.contains("\u0003"));
        Assert.assertFalse(rawEncoded.contains("\u009B"));
        Assert.assertEquals(rawEncoded, "echo ok[2J201~safe\n");

        // 7. BottomLockStateMachine Auto-Follow OFF unread line counting & jump-pill visibility
        AtomicLong clock = new AtomicLong(1_000L);
        BottomLockStateMachine lockSm = new BottomLockStateMachine(clock::get);
        Assert.assertEquals(lockSm.state(), PinState.PINNED_BOTTOM);
        Assert.assertFalse(lockSm.isJumpPillVisible());

        // Auto-Follow disabled while new lines push bottom below viewport
        lockSm.onNewOutputLines(7, false, false);
        Assert.assertEquals(lockSm.state(), PinState.USER_SCROLLED_UP);
        Assert.assertTrue(lockSm.isJumpPillVisible());
        Assert.assertEquals(lockSm.unreadLines(), 7);
        Assert.assertEquals(lockSm.formatJumpPillText(), "↓ 7 new");

        lockSm.onNewOutputLines(5, false, false);
        Assert.assertEquals(lockSm.unreadLines(), 12);
        Assert.assertEquals(lockSm.formatJumpPillText(), "↓ 12 new");

        // Explicit pause transition when already away from bottom
        BottomLockStateMachine pausedSm = new BottomLockStateMachine(clock::get);
        long epBefore = pausedSm.currentEpoch();
        pausedSm.onAutoFollowPausedAwayFromBottom();
        Assert.assertEquals(pausedSm.state(), PinState.USER_SCROLLED_UP);
        Assert.assertTrue(pausedSm.currentEpoch() > epBefore);
        Assert.assertTrue(pausedSm.isJumpPillVisible());
    }

    // RETRO-CARBON-06: StrictJson RFC 8259 enforcement + frozen WsEnvelope / WsEnvelopeCodec / SessionSummary contracts.
    @Test
    public void retroCarbon06_strictJsonRfc8259AndFrozenWsEnvelopeV36Contracts() {
        // 1. StrictJson limits & RFC 8259 rejections
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("{\"a\":1}", 4, 16));
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("[[[[1]]]]", 1024, 3));
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("{\"a\":\"\u001F\"}"));
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("{\"a\":\"\\u+041\"}"));
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("{\"a\":01}"));
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("{\"a\":1.}"));
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("{\"a\":999999999999999999999}"));
        Assert.expectThrows(IllegalArgumentException.class, () -> StrictJson.parse("{\"a\":1} extra"));

        String quoted = StrictJson.quote("line\n\"tab\t🚀");
        Assert.assertEquals(StrictJson.parse(quoted), "line\n\"tab\t🚀");

        Map<String, Object> obj = StrictJson.parseObject(
                "{\"s\":\"ok\",\"i\":42,\"l\":9000000000,\"b\":true,\"arr\":[1,2],\"sub\":{\"k\":\"v\"}}");
        Assert.assertEquals(StrictJson.reqString(obj, "s"), "ok");
        Assert.assertEquals(StrictJson.optIntOrDefault(obj, "i", 0), 42);
        Assert.assertEquals(StrictJson.optLongOrDefault(obj, "l", 0L), 9_000_000_000L);
        Assert.assertEquals(StrictJson.optBool(obj, "b"), Boolean.TRUE);
        Assert.assertEquals(StrictJson.optList(obj, "arr").size(), 2);
        Assert.assertEquals(StrictJson.optString(StrictJson.optMap(obj, "sub"), "k"), "v");

        // 2. SessionSummary 15-arg extended metadata, wire omission on defaults, and WireFrame bridge
        SessionSummary legacyDefault = new SessionSummary("s-leg", "bash", "/tmp", 80, 24, "PTY", true, 100L);
        Assert.assertEquals(legacyDefault.outputWatermark(), 0L);
        Assert.assertEquals(legacyDefault.exitedAtMs(), 0L);
        Assert.assertFalse(legacyDefault.customTitleLocked());
        String legacyListJson = WsEnvelopeCodec.encode(WsEnvelope.sessionList("r1", List.of(legacyDefault)));
        Assert.assertFalse(legacyListJson.contains("outputWatermark"),
                "Zero outputWatermark must be omitted on wire for backward compatibility");
        Assert.assertFalse(legacyListJson.contains("exitedAtMs"));
        Assert.assertFalse(legacyListJson.contains("customTitleLocked"));

        WireFrame.SessionSummary bridgedWire = legacyDefault.toWireSessionSummary();
        Assert.assertEquals(bridgedWire.toCoreSessionSummary().sessionId(), "s-leg");

        SessionSummary extendedSummary = new SessionSummary(
                "s-ext", "Pinned Build", "/workspace", 120, 40, "tmux",
                false, 42, "FINAL_LINE", 1_700_000_000_000L,
                SessionSummary.STATE_IDLE, "",
                524_288L, 1_700_000_090_000L, true);

        // 3. WsEnvelope v3.6 frozen factories, Builder/toBuilder, and WsEnvelopeCodec round-trips
        Map<String, Long> watermarks = new LinkedHashMap<>();
        watermarks.put("s-1", 16_384L);
        watermarks.put("s-2", 65_536L);
        WsEnvelope helloResume = WsEnvelope.authHelloWithResume(
                "req-h1", "jwt.token.sig", "aid-hash", "seal-hash",
                1_796_900_000_000L, "f".repeat(32), "e".repeat(64),
                watermarks, 19L);
        WsEnvelope decHello = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(helloResume));
        Assert.assertEquals(decHello.resumeWatermarks(), watermarks);
        Assert.assertEquals(decHello.lastAlertSeq(), Long.valueOf(19L));

        WsEnvelope authOkTimed = WsEnvelope.authOkWithServerTime(
                "req-h1", List.of(extendedSummary), "Authenticated",
                "a".repeat(32), "b".repeat(64), 1_796_900_000_123L);
        WsEnvelope decAuthOk = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(authOkTimed));
        Assert.assertEquals(decAuthOk.serverTimestampMs(), Long.valueOf(1_796_900_000_123L));
        Assert.assertEquals(decAuthOk.sessions().get(0), extendedSummary);
        Assert.assertTrue(decAuthOk.sessions().get(0).customTitleLocked());

        WsEnvelope attachWm = WsEnvelope.sessionAttachWithWatermark("req-att", "s-ext", 524_288L);
        WsEnvelope decAttach = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(attachWm));
        Assert.assertEquals(decAttach.startOffset(), Long.valueOf(524_288L));
        Assert.assertEquals(decAttach.resumeWatermarks().get("s-ext"), Long.valueOf(524_288L));

        WsEnvelope outWm = WsEnvelope.sessionOutputWatermarked(
                "s-ext", "delta-bytes".getBytes(StandardCharsets.UTF_8), false, false, 100L, 111L);
        WsEnvelope decOut = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(outWm));
        Assert.assertEquals(new String(decOut.decodeDataBytes(), StandardCharsets.UTF_8), "delta-bytes");
        Assert.assertEquals(decOut.startOffset(), Long.valueOf(100L));
        Assert.assertEquals(decOut.endOffset(), Long.valueOf(111L));

        WsEnvelope repDoneWm = WsEnvelope.sessionReplayCompleteWatermarked("s-ext", true, 524_288L);
        WsEnvelope decRepDone = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(repDoneWm));
        Assert.assertEquals(decRepDone.type(), WsEnvelope.TYPE_SESSION_OUTPUT);
        Assert.assertTrue(Boolean.TRUE.equals(decRepDone.replayComplete()));
        Assert.assertTrue(decRepDone.isPartialReplay());
        Assert.assertEquals(decRepDone.endOffset(), Long.valueOf(524_288L));

        WsEnvelope renameEnv = WsEnvelope.sessionRename("req-ren", "s-ext", "Custom Tab");
        WsEnvelope decRename = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(renameEnv));
        Assert.assertEquals(decRename.type(), WsEnvelope.TYPE_SESSION_RENAME);
        Assert.assertEquals(decRename.sessionId(), "s-ext");
        Assert.assertEquals(decRename.title(), "Custom Tab");

        WsEnvelope healthReq = WsEnvelope.serverHealthRequest("req-hlt");
        Assert.assertEquals(WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(healthReq)).type(),
                WsEnvelope.TYPE_SERVER_HEALTH_REQUEST);

        WsEnvelope.ServerHealthSnapshot snap = new WsEnvelope.ServerHealthSnapshot(
                "3.5.0", 3_600_000L, "HYBRID_MTLS_AND_TUNNEL", 2,
                32_000_000L, 256_000_000L, 4, 1, 0L, 0L,
                true, 1_796_899_900_000L, "OK", 120L,
                List.of("AUTH_OK client=1", "SESSION_START id=s-1"));
        WsEnvelope healthResp = WsEnvelope.serverHealth("req-hlt", 1_796_900_000_500L, snap);
        WsEnvelope decHealth = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(healthResp));
        Assert.assertEquals(decHealth.type(), WsEnvelope.TYPE_SERVER_HEALTH);
        Assert.assertEquals(decHealth.serverTimestampMs(), Long.valueOf(1_796_900_000_500L));
        Assert.assertEquals(decHealth.serverHealth(), snap);

        WsEnvelope pongTimed = WsEnvelope.pongWithServerTime("req-ping", 1_796_900_001_000L);
        WsEnvelope decPong = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(pongTimed)).toBuilder().build();
        Assert.assertEquals(decPong.type(), WsEnvelope.TYPE_PONG);
        Assert.assertEquals(decPong.serverTimestampMs(), Long.valueOf(1_796_900_001_000L));
    }
}
