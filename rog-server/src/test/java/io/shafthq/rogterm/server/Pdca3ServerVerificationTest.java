package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.TerminalAgentStateDetector;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * PDCA Cycle 3 permanent integration & regression verification suite covering
 * {@code ADV2-SRV-01} through {@code ADV2-SRV-08}.
 */
public final class Pdca3ServerVerificationTest {

    private static final String SYNTHETIC_SALT_HEX =
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    private static final String SYNTHETIC_ROG_PREIMAGE =
            "02:11:22:33:44:55|0123456789abcdef0123456789abcdef|ROG-Synthetic-Bench";
    private static final String SYNTHETIC_PHONE_MAC = "02:aa:bb:cc:dd:ee";
    private static final String SYNTHETIC_PHONE_SEAL = "synthetic-seal-pdca3-0001";
    private static final String SYNTHETIC_SUB = "100000000000000000310";
    private static final String SYNTHETIC_EMAIL = "user@example.com";
    private static final String SYNTHETIC_CLIENT_ID = "0000000310-test.apps.googleusercontent.com";

    /**
     * Gate (a): 64 KB multi-line bracketed paste over 16 x 4 KiB E2EE WebSocket SESSION_INPUT frames
     * into a live discovered tmux session:
     * - 100% byte-exact receipt (65,536 bytes + SHA-256 verified)
     * - Initial tmux attach preserves ?1049h, ?1h, ?2004h, ?25l
     * - > 256 KiB truncated tail replay preserves ?2004h, ?1049h, ?1h, ?25l
     * - 0 false SESSION_ALERT emissions during paste
     */
    @Test(timeOut = 28_000L)
    public void testA_64KbBracketedPasteOver16x4KiBE2eeIntoLiveTmuxAnd256KiBModePreservation() throws Exception {
        String tmuxSock = "pdca3_a_" + UUID.randomUUID().toString().substring(0, 8);
        Path tmpDir = Files.createTempDirectory("pdca3-tmux-e2ee-");
        Path readyFlag = tmpDir.resolve("tui_ready");
        Path resultFile = tmpDir.resolve("paste_result.txt");
        Path tuiScript = tmpDir.resolve("mock_raw_tui.py");

        Files.writeString(tuiScript, """
                import hashlib, os, sys, termios, time, tty

                ready_path = sys.argv[1]
                result_path = sys.argv[2]
                fd = sys.stdin.fileno()
                old_attr = termios.tcgetattr(fd)
                tty.setraw(fd)
                try:
                    # Enter alt-screen (?1049h), DECCKM (?1h), bracketed paste (?2004h), hide cursor (?25l)
                    os.write(1, b"\\x1b[?1049h\\x1b[?1h\\x1b[?2004h\\x1b[?25lREADY_TUI> ")
                    open(ready_path, "w").write("ok")
                    buf = bytearray()
                    open_seq = b"\\x1b[200~"
                    close_seq = b"\\x1b[201~"
                    while True:
                        chunk = os.read(fd, 8192)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        c_idx = buf.find(close_seq)
                        if c_idx >= 0:
                            o_idx = buf.find(open_seq)
                            start = (o_idx + len(open_seq)) if o_idx >= 0 else 0
                            body = bytes(buf[start:c_idx])
                            digest = hashlib.sha256(body).hexdigest()
                            with open(result_path, "w", encoding="utf-8") as rf:
                                rf.write(f"{len(body)}:{digest}")
                            # Emit > 280 KiB of output so subsequent initial tail replay (> 256 KiB) truncates offset 0
                            pad_line = b"PADDING_OUTPUT_LINE_" + (b"X" * 100) + b"\\r\\n"
                            for _ in range(2400):
                                os.write(1, pad_line)
                            os.write(1, f"PASTE_VERIFIED:{len(body)}:{digest}\\r\\n".encode("ascii"))
                            time.sleep(10.0)
                            break
                finally:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old_attr)
                """, StandardCharsets.UTF_8);

        E2eeHarness harness = buildE2eeHarness(tmpDir, tmuxSock, true);
        try {
            runBoundedCommand(5_000L, "tmux", "-L", tmuxSock, "new-session", "-d",
                    "-s", "claude", "-x", "120", "-y", "36",
                    "python3", "-u", tuiScript.toString(), readyFlag.toString(), resultFile.toString());

            long readyDeadline = System.currentTimeMillis() + 5_000L;
            while (!Files.exists(readyFlag) && System.currentTimeMillis() < readyDeadline) {
                Thread.sleep(40L);
            }
            Assert.assertTrue(Files.exists(readyFlag), "Live tmux raw TUI pane must initialize DECSET modes");
            Thread.sleep(120L);

            try (E2eeClient c1 = harness.connectE2eeClient()) {
                String tmuxSid = null;
                for (SessionSummary s : c1.authOk.sessions()) {
                    if (s.title().contains("claude")) {
                        tmuxSid = s.sessionId();
                        break;
                    }
                }
                if (tmuxSid == null) {
                    c1.sendEnvelopeJson("{\"type\":\"SESSION_LIST\",\"requestId\":\"ls-1\"}");
                    long lsDeadline = System.currentTimeMillis() + 4_000L;
                    while (tmuxSid == null && System.currentTimeMillis() < lsDeadline) {
                        WsEnvelope ev = c1.readNextEnvelope(2_000L);
                        if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type())) {
                            for (SessionSummary s : ev.sessions()) {
                                if (s.title().contains("claude")) {
                                    tmuxSid = s.sessionId();
                                    break;
                                }
                            }
                        }
                    }
                }
                Assert.assertNotNull(tmuxSid, "Discovered tmux session must appear over E2EE");

                // Drain initial replay and verify ADV2-SRV-01 initial tmux attach preserved ?2004h, ?1049h, ?1h, ?25l!
                AnsiTerminalBuffer client1Buf = new AnsiTerminalBuffer(120, 36, 500);
                List<WsEnvelope> unexpectedAlerts = new ArrayList<>();
                boolean sawReplayComplete = false;
                long bootDeadline = System.currentTimeMillis() + 5_000L;
                while (!sawReplayComplete && System.currentTimeMillis() < bootDeadline) {
                    WsEnvelope ev = c1.readNextEnvelope(2_000L);
                    if (ev == null) continue;
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && tmuxSid.equals(ev.sessionId())) {
                        if (Boolean.TRUE.equals(ev.replayComplete())) {
                            sawReplayComplete = true;
                        } else {
                            client1Buf.feedBytes(ev.decodeDataBytes());
                        }
                    } else if (WsEnvelope.TYPE_SESSION_ALERT.equals(ev.type()) && tmuxSid.equals(ev.sessionId())) {
                        unexpectedAlerts.add(ev);
                    }
                }
                Assert.assertTrue(sawReplayComplete, "Expected initial SESSION_REPLAY_COMPLETE");
                Assert.assertTrue(client1Buf.bracketedPasteMode(),
                        "ADV2-SRV-01: Discovered tmux session must preserve ?2004h bracketed paste ON");
                Assert.assertTrue(client1Buf.isInAltScreen(),
                        "ADV2-SRV-01: Discovered tmux session must preserve ?1049h alt-screen ON");
                Assert.assertTrue(client1Buf.applicationCursorKeys(),
                        "ADV2-SRV-01: Discovered tmux session must preserve ?1h DECCKM ON");
                Assert.assertFalse(client1Buf.cursorVisible(),
                        "ADV2-SRV-01: Discovered tmux session must preserve ?25l hidden cursor");

                // Build exact 64 KB (65,536 bytes) multi-line UTF-8 payload
                byte[] body64k = buildDeterministicMultiLinePayload(65_536);
                String expectedSha256 = sha256Hex(body64k);
                ByteArrayOutputStream framed = new ByteArrayOutputStream(65_600);
                framed.write("\u001B[200~".getBytes(StandardCharsets.US_ASCII));
                framed.write(body64k);
                framed.write("\u001B[201~".getBytes(StandardCharsets.US_ASCII));
                byte[] wirePaste = framed.toByteArray();

                // Send as 16 x 4 KiB (+ tail marker) E2EE SESSION_INPUT frames
                int frameCount = 0;
                for (int off = 0; off < wirePaste.length; off += 4096) {
                    int end = Math.min(wirePaste.length, off + 4096);
                    byte[] slice = Arrays.copyOfRange(wirePaste, off, end);
                    String b64 = Base64.getEncoder().encodeToString(slice);
                    c1.sendEnvelopeJson("{\"type\":\"SESSION_INPUT\",\"sessionId\":\"" + tmuxSid
                            + "\",\"dataBase64\":\"" + b64 + "\"}");
                    frameCount++;
                }
                Assert.assertTrue(frameCount >= 16, "Must transmit >= 16 x 4 KiB E2EE SESSION_INPUT frames");

                // Wait for TUI to verify all 65,536 bytes & emit > 280 KiB output while checking 0 false alerts
                boolean sawPasteVerified = false;
                long pasteDeadline = System.currentTimeMillis() + 10_000L;
                StringBuilder liveTail = new StringBuilder();
                while (!sawPasteVerified && System.currentTimeMillis() < pasteDeadline) {
                    WsEnvelope ev = c1.readNextEnvelope(2_500L);
                    if (ev == null) continue;
                    if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && tmuxSid.equals(ev.sessionId())) {
                        byte[] raw = ev.decodeDataBytes();
                        client1Buf.feedBytes(raw);
                        liveTail.append(new String(raw, StandardCharsets.UTF_8));
                        if (liveTail.length() > 8192) {
                            liveTail.delete(0, liveTail.length() - 4096);
                        }
                        if (liveTail.indexOf("PASTE_VERIFIED:65536:" + expectedSha256) >= 0) {
                            sawPasteVerified = true;
                        }
                    } else if (WsEnvelope.TYPE_SESSION_ALERT.equals(ev.type()) && tmuxSid.equals(ev.sessionId())) {
                        unexpectedAlerts.add(ev);
                    }
                }
                Assert.assertTrue(Files.exists(resultFile), "TUI must write paste verification digest");
                Assert.assertEquals(Files.readString(resultFile, StandardCharsets.UTF_8).trim(),
                        "65536:" + expectedSha256,
                        "64 KB multi-line bracketed paste over 16 x 4 KiB E2EE frames must arrive 100% byte-exact");
                Assert.assertTrue(sawPasteVerified, "Client must receive PASTE_VERIFIED confirmation over E2EE");
                Assert.assertTrue(unexpectedAlerts.isEmpty(),
                        "Zero false alerts allowed during 64 KB bracketed paste, got: " + unexpectedAlerts);

                // Connect a SECOND E2EE client now that scrollback > 280 KiB (> 256 KiB INITIAL_TAIL_REPLAY_BYTES)
                try (E2eeClient c2 = harness.connectE2eeClient()) {
                    AnsiTerminalBuffer client2Buf = new AnsiTerminalBuffer(120, 36, 500);
                    boolean c2ReplayDone = false;
                    boolean c2MarkedPartial = false;
                    long c2Deadline = System.currentTimeMillis() + 6_000L;
                    while (!c2ReplayDone && System.currentTimeMillis() < c2Deadline) {
                        WsEnvelope ev = c2.readNextEnvelope(2_000L);
                        if (ev == null) continue;
                        if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && tmuxSid.equals(ev.sessionId())) {
                            if (ev.isPartialReplay()) {
                                c2MarkedPartial = true;
                            }
                            if (Boolean.TRUE.equals(ev.replayComplete())) {
                                c2ReplayDone = true;
                            } else {
                                client2Buf.feedBytes(ev.decodeDataBytes());
                            }
                        }
                    }
                    Assert.assertTrue(c2ReplayDone && c2MarkedPartial,
                            "Second client attach after > 256 KiB output must perform partial tail replay");
                    Assert.assertTrue(client2Buf.bracketedPasteMode(),
                            "ADV2-SRV-01: ?2004h MUST be healed across > 256 KiB truncated tail replay!");
                    Assert.assertTrue(client2Buf.isInAltScreen(),
                            "ADV2-SRV-01: ?1049h MUST be healed across > 256 KiB truncated tail replay!");
                    Assert.assertTrue(client2Buf.applicationCursorKeys(),
                            "ADV2-SRV-01: ?1h MUST be healed across > 256 KiB truncated tail replay!");
                    Assert.assertFalse(client2Buf.cursorVisible(),
                            "ADV2-SRV-01: ?25l MUST be healed across > 256 KiB truncated tail replay!");
                }
            }
        } finally {
            harness.close();
            runBoundedCommandQuietly(2_000L, "tmux", "-L", tmuxSock, "kill-server");
        }
    }

    /**
     * Gate (b): 32 KB single-paragraph newline-free paste into a live ICANON POSIX PTY
     * (> 4096 N_TTY_BUF_SIZE and > 11,776 flip-buffer ceiling) delivered 100% byte-exact
     * without truncation or deadlock, plus instant Ctrl+C paste queue abort.
     */
    @Test(timeOut = 25_000L)
    public void testB_32KbSingleParagraphPasteIntoLiveIcanonPosixPtyAndCtrlCQueueAbort() throws Exception {
        Path tmpDir = Files.createTempDirectory("pdca3-icanon-pty-");
        Path icanonScript = tmpDir.resolve("icanon_reader.py");
        Path icanonReady = tmpDir.resolve("icanon_ready");
        Path icanonResult = tmpDir.resolve("icanon_result.txt");

        Files.writeString(icanonScript, """
                import hashlib, sys, termios

                ready_file = sys.argv[1]
                out_file = sys.argv[2]
                attrs = termios.tcgetattr(0)
                attrs[3] |= termios.ICANON
                attrs[3] &= ~termios.ECHO
                termios.tcsetattr(0, termios.TCSANOW, attrs)
                assert (termios.tcgetattr(0)[3] & termios.ICANON) != 0, "TTY must be in ICANON mode"
                open(ready_file, "w").write("icanon_ready")
                sys.stdout.write("ICANON_READY\\n")
                sys.stdout.flush()

                line = sys.stdin.buffer.readline()
                stripped = line.rstrip(b"\\r\\n")
                digest = hashlib.sha256(stripped).hexdigest()
                with open(out_file, "w", encoding="utf-8") as f:
                    f.write(f"{len(stripped)}:{digest}")
                sys.stdout.write(f"ICANON_DONE:{len(stripped)}:{digest}\\n")
                sys.stdout.flush()
                """, StandardCharsets.UTF_8);

        Path launcherSh = tmpDir.resolve("run_icanon.sh");
        Files.writeString(launcherSh,
                "#!/bin/sh\nexec python3 -u '" + icanonScript + "' '" + icanonReady + "' '" + icanonResult + "'\n",
                StandardCharsets.UTF_8);
        launcherSh.toFile().setExecutable(true);

        try (PtySessionManager mgr = new PtySessionManager(false, null)) {
            SessionSummary s = mgr.startSession("icanon-32k", tmpDir.toString(), 100, 30,
                    launcherSh.toString(), "pty", Boolean.FALSE);

            long rDeadline = System.currentTimeMillis() + 5_000L;
            while (!Files.exists(icanonReady) && System.currentTimeMillis() < rDeadline) {
                Thread.sleep(30L);
            }
            Assert.assertTrue(Files.exists(icanonReady), "ICANON child reader must be ready");

            // Build 32,768-byte single-paragraph payload containing ZERO newlines + 1 trailing '\n'
            byte[] singleParagraph32k = new byte[32_768];
            for (int i = 0; i < singleParagraph32k.length; i++) {
                singleParagraph32k[i] = (byte) ('A' + (i % 26));
            }
            String expectedSha256 = sha256Hex(singleParagraph32k);
            byte[] withNewline = Arrays.copyOf(singleParagraph32k, singleParagraph32k.length + 1);
            withNewline[singleParagraph32k.length] = (byte) '\n';

            long tSend0 = System.currentTimeMillis();
            mgr.sendInput(s.sessionId(), withNewline);
            long sendCallElapsedMs = System.currentTimeMillis() - tSend0;
            Assert.assertTrue(sendCallElapsedMs < 1_500L,
                    "ADV2-SRV-02/07: Non-blocking stdin_to_pty must drain 32 KB without stalling Java caller");

            long doneDeadline = System.currentTimeMillis() + 10_000L;
            while (!Files.exists(icanonResult) && System.currentTimeMillis() < doneDeadline) {
                Thread.sleep(40L);
            }
            Assert.assertTrue(Files.exists(icanonResult),
                    "ADV2-SRV-02: 32 KB single-paragraph paste into ICANON PTY must NOT deadlock at 11,776 bytes");
            Assert.assertEquals(Files.readString(icanonResult, StandardCharsets.UTF_8).trim(),
                    "32768:" + expectedSha256,
                    "ADV2-SRV-02: All 32,768 bytes (> 4096 and > 11776) must arrive intact with zero truncation");

            // Also verify instant Ctrl+C abort of a huge queued paste when foreground job isn't draining stdin
            SessionSummary sAbort = mgr.startSession("paste-abort", tmpDir.toString(), 80, 24,
                    null, "pty", Boolean.FALSE);
            ByteArrayOutputStream abortOut = new ByteArrayOutputStream();
            mgr.subscribeWithReplay(sAbort.sessionId(), (sid, chunk, replay) -> {
                synchronized (abortOut) {
                    abortOut.writeBytes(chunk);
                }
            });
            Thread.sleep(150L);
            byte[] hugePaste = new byte[128 * 1024];
            Arrays.fill(hugePaste, (byte) 'Z');
            mgr.sendInput(sAbort.sessionId(), hugePaste);
            // Immediately send Ctrl+C (\x03) + echo marker
            mgr.sendInput(sAbort.sessionId(), new byte[]{0x03});
            Thread.sleep(80L);
            mgr.sendInput(sAbort.sessionId(), "echo AFTER_CTRL_C_ABORT_OK\n".getBytes(StandardCharsets.UTF_8));

            long abortDeadline = System.currentTimeMillis() + 4_000L;
            boolean sawRecovery = false;
            while (System.currentTimeMillis() < abortDeadline) {
                String txt;
                synchronized (abortOut) {
                    txt = abortOut.toString(StandardCharsets.UTF_8);
                }
                if (txt.contains("AFTER_CTRL_C_ABORT_OK")) {
                    sawRecovery = true;
                    break;
                }
                Thread.sleep(40L);
            }
            Assert.assertTrue(sawRecovery, "Ctrl+C must immediately abort pending 128 KB paste queue");
        }
    }

    /**
     * Gate (c.1) ADV2-SRV-03: Pane-scoped remain-on-exit & root_pane_id-scoped pane-died hook
     * (split pane exit 77 never poisons main exit code 42) + daemon close/SIGKILL cleanup leaves
     * desktop tmux session with remain-on-exit OFF so exit closes in < 250ms.
     */
    @Test(timeOut = 25_000L)
    public void testC_adv2Srv03_paneScopedRemainOnExitSplitPaneIsolationAndCloseCleanup() throws Exception {
        String tmuxSock = "pdca3_c_" + UUID.randomUUID().toString().substring(0, 8);
        try {
            // 1. Split-pane exit-code isolation test
            runBoundedCommand(5_000L, "tmux", "-L", tmuxSock, "new-session", "-d",
                    "-s", "split-iso", "-x", "120", "-y", "36", "/bin/sh");

            CountDownLatch exitLatch = new CountDownLatch(1);
            AtomicInteger capturedExitCode = new AtomicInteger(-999);
            try (PtySessionManager mgr = new PtySessionManager(true, tmuxSock)) {
                List<SessionSummary> discovered = mgr.listSessions(true);
                SessionSummary mainSess = discovered.stream()
                        .filter(s -> s.title().startsWith("split-iso"))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("split-iso must be discovered"));

                mgr.addSessionExitListener((sid, code) -> {
                    if (mainSess.sessionId().equals(sid)) {
                        capturedExitCode.set(code);
                        exitLatch.countDown();
                    }
                });

                Thread.sleep(250L);
                // Open a split pane in split-iso that exits with status 77
                runBoundedCommand(5_000L, "tmux", "-L", tmuxSock, "split-window", "-t", "split-iso", "/bin/sh -c 'exit 77'");
                Thread.sleep(300L);

                // Verify split pane closed immediately (NOT stuck as "Pane is dead") and only 1 pane remains
                String panesOut = runBoundedCommandOutput(5_000L, "tmux", "-L", tmuxSock, "list-panes", "-t", "split-iso", "-F", "#{pane_id}:#{pane_dead}");
                String[] paneLines = panesOut.trim().split("\\R");
                Assert.assertEquals(paneLines.length, 1,
                        "ADV2-SRV-03: Split pane must NOT inherit remain-on-exit on, got panes: " + panesOut);
                Assert.assertTrue(paneLines[0].endsWith(":0"), "Primary pane must still be alive: " + panesOut);

                // Now exit primary pane with status 42 -> must report 42, NOT 77!
                mgr.sendInput(mainSess.sessionId(), "exit 42\n".getBytes(StandardCharsets.UTF_8));
                Assert.assertTrue(exitLatch.await(5, TimeUnit.SECONDS), "Primary tmux session must report exit");
                Assert.assertEquals(capturedExitCode.get(), 42,
                        "ADV2-SRV-03: Primary pane exit code must be 42 (never poisoned by split pane's 77)");
            }

            // 2. Daemon shutdown / close() cleanup test: live external session must revert remain-on-exit off
            runBoundedCommand(5_000L, "tmux", "-L", tmuxSock, "new-session", "-d",
                    "-s", "desktop-live", "-x", "120", "-y", "36", "/bin/sh");
            try (PtySessionManager mgr2 = new PtySessionManager(true, tmuxSock)) {
                List<SessionSummary> d2 = mgr2.listSessions(true);
                Assert.assertTrue(d2.stream().anyMatch(s -> s.title().startsWith("desktop-live")));
                Thread.sleep(250L);
            } // mgr2.close() invokes terminate(true) + detachTmuxPipePaneQuietly

            String roeAfterClose = runBoundedCommandOutput(
                    5_000L, "tmux", "-L", tmuxSock, "show-options", "-p", "-v", "-t", "desktop-live", "remain-on-exit").trim();
            Assert.assertFalse("on".equalsIgnoreCase(roeAfterClose),
                    "ADV2-SRV-03: Pane remain-on-exit MUST be unset after daemon close(), got: " + roeAfterClose);
            String hooksAfterClose = runBoundedCommandOutput(
                    5_000L, "tmux", "-L", tmuxSock, "show-hooks", "-t", "desktop-live").trim();
            Assert.assertFalse(hooksAfterClose.contains("pane-died"),
                    "ADV2-SRV-03: pane-died hook MUST be unset after daemon close(), got: " + hooksAfterClose);

            // Typing `exit` on desktop after daemon shutdown must close session in < 250ms (never "Pane is dead")
            long tExit0 = System.currentTimeMillis();
            runBoundedCommand(5_000L, "tmux", "-L", tmuxSock, "send-keys", "-t", "desktop-live", "exit", "Enter");
            boolean closedFast = false;
            while ((System.currentTimeMillis() - tExit0) < 1_000L) {
                Process hp = new ProcessBuilder("tmux", "-L", tmuxSock, "has-session", "-t", "desktop-live")
                        .redirectErrorStream(true).start();
                hp.waitFor(500, TimeUnit.MILLISECONDS);
                if (hp.exitValue() != 0) {
                    closedFast = true;
                    break;
                }
                Thread.sleep(20L);
            }
            Assert.assertTrue(closedFast, "Desktop tmux session must close cleanly on exit without 'Pane is dead'");
        } finally {
            runBoundedCommandQuietly(2_000L, "tmux", "-L", tmuxSock, "kill-server");
        }
    }

    /**
     * Gate (c.2) ADV2-SRV-04: > 4 MiB \0ROGHTM\0 bootstrap stream fully drained without stream desync,
     * delivered in <= 16 KiB chunks preserving DECSET prefix, and partial < 12-byte \0 EOF header never leaks.
     */
    @Test(timeOut = 15_000L)
    public void testD_adv2Srv04_bootstrapOver4MiBDrain16KiBChunkingAndPartialEofGuard() throws Exception {
        // 1. Partial < 12-byte \0ROGHTM EOF header must NOT leak NUL or "ROGHTM" into scrollback/subscribers
        {
            byte[] partialHdr = new byte[]{0x00, 'R', 'O', 'G', 'H', 'T', 'M'};
            PtySessionManager.ByteRingBuffer ring = new PtySessionManager.ByteRingBuffer(1024);
            List<byte[]> subChunks = new ArrayList<>();
            List<PtySessionManager.SessionOutputListener> subs = List.of((sid, chunk, replay) -> subChunks.add(chunk));
            AnsiTerminalBuffer shadow = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(shadow);

            boolean cont = PtySessionManager.consumeTmuxBootstrapStream(
                    new ByteArrayInputStream(partialHdr),
                    "s-partial",
                    new Object(),
                    ring,
                    subs,
                    det,
                    (raw, ts) -> Assert.fail("Fallback live consumer must never be called on partial \\0 header"));
            Assert.assertFalse(cont, "Partial \\0ROGHTM EOF header must return false");
            Assert.assertEquals(ring.size(), 0, "Zero bytes may leak into scrollback on partial \\0 header");
            Assert.assertTrue(subChunks.isEmpty(), "Zero chunks may leak to subscribers on partial \\0 header");
        }

        // 2. 5 MiB (> 4 MiB) \0ROGHTM\0 payload followed by live bytes: full drain, <= 16 KiB chunks, 0 desync
        {
            byte[] decset = "\u001B[?1049h\u001B[?1h\u001B[?2004h".getBytes(StandardCharsets.US_ASCII);
            int bootPayloadLen = 5 * 1024 * 1024; // 5 MiB > SCROLLBACK_BUFFER_BYTES * 2 (4 MiB)
            byte[] bootPayload = new byte[bootPayloadLen];
            Arrays.fill(bootPayload, (byte) 'H');
            System.arraycopy(decset, 0, bootPayload, 0, decset.length);
            // Put historical approval prompt text inside 5 MiB bootstrap to prove it is NOT treated as live output!
            byte[] histPrompt = "\r\nDo you want to proceed? (y/n) ".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(histPrompt, 0, bootPayload, bootPayloadLen - histPrompt.length, histPrompt.length);

            byte[] liveFollowup = "LIVE_STREAM_INTACT\r\n".getBytes(StandardCharsets.US_ASCII);
            ByteBuffer fullStream = ByteBuffer.allocate(12 + bootPayloadLen + liveFollowup.length);
            fullStream.put(new byte[]{0x00, 'R', 'O', 'G', 'H', 'T', 'M', 0x00});
            fullStream.putInt(bootPayloadLen);
            fullStream.put(bootPayload);
            fullStream.put(liveFollowup);

            ByteArrayInputStream in = new ByteArrayInputStream(fullStream.array());
            PtySessionManager.ByteRingBuffer ring =
                    new PtySessionManager.ByteRingBuffer(PtySessionManager.SCROLLBACK_BUFFER_BYTES);
            List<byte[]> replayChunks = new ArrayList<>();
            List<PtySessionManager.SessionOutputListener> subs = List.of((sid, chunk, replay) -> {
                Assert.assertTrue(replay, "Bootstrap chunks must be marked isReplay=true");
                Assert.assertTrue(chunk.length <= PtySessionManager.BOOTSTRAP_DRAIN_CHUNK_BYTES,
                        "ADV2-SRV-04: Bootstrap chunk size " + chunk.length + " must be <= 16 KiB");
                replayChunks.add(chunk);
            });
            AnsiTerminalBuffer shadow = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(shadow);

            boolean ok = PtySessionManager.consumeTmuxBootstrapStream(
                    in, "s-5mb", new Object(), ring, subs, det, null);
            Assert.assertTrue(ok);
            Assert.assertFalse(replayChunks.isEmpty());
            Assert.assertTrue(shadow.bracketedPasteMode(), "Leading ?2004h must survive > 4 MiB bootstrap cap");
            Assert.assertTrue(shadow.isInAltScreen(), "Leading ?1049h must survive > 4 MiB bootstrap cap");
            Assert.assertTrue(shadow.applicationCursorKeys(), "Leading ?1h must survive > 4 MiB bootstrap cap");

            // Next read from `in` MUST yield exact liveFollowup with zero leftover bootstrap bytes!
            byte[] remainingLive = in.readAllBytes();
            Assert.assertEquals(new String(remainingLive, StandardCharsets.US_ASCII), "LIVE_STREAM_INTACT\r\n");

            // Historical prompt inside 5 MiB bootstrap must NOT fire false startup NEEDS_INPUT alert
            TerminalAgentStateDetector.StepEvaluation ev = det.evaluate(
                    TerminalAgentStateDetector.ProcSnapshot.empty(5_000L), 5_000L);
            Assert.assertNull(ev.alert(), "5 MiB bootstrap must be seeded as history, firing 0 startup alerts");
        }
    }

    /**
     * Gate (c.3) ADV2-SRV-06: Pre-exit crash stack trace output emitted while Quiet Watch Mode is armed
     * is retained in {@code recentlyExitedScrollbacks} and delivered in full upon {@code WATCH_MODE_SET(quiet=false)},
     * and exited session IDs are cleaned from {@code ClientConnection} maps.
     */
    @Test(timeOut = 25_000L)
    public void testE_adv2Srv06_quietWatchPreExitCrashOutputRetentionAndClientMapCleanup() throws Exception {
        Path tmpDir = Files.createTempDirectory("pdca3-quiet-exit-");
        E2eeHarness harness = buildE2eeHarness(tmpDir, null, false);
        try (E2eeClient client = harness.connectE2eeClient()) {
            SessionSummary crashSess = harness.ptyMgr.startSession(
                    "crash-build", tmpDir.toString(), 90, 28, "/bin/sh", "pty", Boolean.FALSE);
            String sid = crashSess.sessionId();

            // Drain initial session attach frames
            long attachDeadline = System.currentTimeMillis() + 3_000L;
            while (System.currentTimeMillis() < attachDeadline) {
                WsEnvelope ev = client.readNextEnvelope(400L);
                if (ev == null) break;
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type())
                        && sid.equals(ev.sessionId())
                        && Boolean.TRUE.equals(ev.replayComplete())) {
                    break;
                }
            }

            // Arm Quiet Watch Mode (quiet = true)
            client.sendEnvelopeJson("{\"type\":\"WATCH_MODE_SET\",\"requestId\":\"q-on\",\"quiet\":true}");
            boolean quietAcked = false;
            long qDeadline = System.currentTimeMillis() + 4_000L;
            while (!quietAcked && System.currentTimeMillis() < qDeadline) {
                WsEnvelope ev = client.readNextEnvelope(2_000L);
                if (ev == null) continue;
                if (WsEnvelope.TYPE_SESSION_LIST.equals(ev.type()) && "q-on".equals(ev.requestId())) {
                    quietAcked = true;
                }
            }
            Assert.assertTrue(quietAcked);

            // Trigger fatal crash stack trace & immediate process exit (code 1) WHILE quietWatchMode == true
            harness.ptyMgr.sendInput(sid,
                    ("printf 'FATAL_STACK_LINE_1: java.lang.IllegalStateException\\n"
                            + "FATAL_STACK_LINE_2: at BuildRunner.run(BuildRunner.java:88)\\n'; exit 1\n")
                            .getBytes(StandardCharsets.UTF_8));

            boolean sawExitAlert = false;
            boolean sawSessionExited = false;
            long exitDeadline = System.currentTimeMillis() + 6_000L;
            while (!(sawExitAlert && sawSessionExited) && System.currentTimeMillis() < exitDeadline) {
                WsEnvelope ev = client.readNextEnvelope(2_000L);
                if (ev == null) continue;
                Assert.assertNotEquals(ev.type(), WsEnvelope.TYPE_SESSION_OUTPUT,
                        "SESSION_OUTPUT must remain suppressed while quietWatchMode == true");
                if (WsEnvelope.TYPE_SESSION_ALERT.equals(ev.type())
                        && sid.equals(ev.sessionId())
                        && WsEnvelope.ALERT_SESSION_EXITED.equals(ev.alertKind())) {
                    sawExitAlert = true;
                } else if (WsEnvelope.TYPE_SESSION_EXITED.equals(ev.type()) && sid.equals(ev.sessionId())) {
                    Assert.assertEquals(ev.exitCode(), Integer.valueOf(1));
                    sawSessionExited = true;
                }
            }
            Assert.assertTrue(sawExitAlert && sawSessionExited, "Must receive SESSION_ALERT + SESSION_EXITED while quiet");

            // Now wake from Quiet Watch Mode (quiet = false): pre-exit crash stack trace MUST be delivered!
            client.sendEnvelopeJson("{\"type\":\"WATCH_MODE_SET\",\"requestId\":\"q-off\",\"quiet\":false}");
            StringBuilder recoveredCrashOutput = new StringBuilder();
            boolean sawCatchupReplayComplete = false;
            long wakeDeadline = System.currentTimeMillis() + 6_000L;
            while (!sawCatchupReplayComplete && System.currentTimeMillis() < wakeDeadline) {
                WsEnvelope ev = client.readNextEnvelope(2_000L);
                if (ev == null) continue;
                if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(ev.type()) && sid.equals(ev.sessionId())) {
                    if (Boolean.TRUE.equals(ev.replayComplete())) {
                        sawCatchupReplayComplete = true;
                    } else {
                        recoveredCrashOutput.append(new String(ev.decodeDataBytes(), StandardCharsets.UTF_8));
                    }
                }
            }
            Assert.assertTrue(sawCatchupReplayComplete,
                    "ADV2-SRV-06: Recently exited session must emit SESSION_REPLAY_COMPLETE on quiet wake");
            Assert.assertTrue(recoveredCrashOutput.toString().contains("FATAL_STACK_LINE_1"),
                    "ADV2-SRV-06: Pre-exit crash stack trace line 1 must be recovered, got: " + recoveredCrashOutput);
            Assert.assertTrue(recoveredCrashOutput.toString().contains("FATAL_STACK_LINE_2"),
                    "ADV2-SRV-06: Pre-exit crash stack trace line 2 must be recovered, got: " + recoveredCrashOutput);

            // Verify ClientConnection internal maps contain zero leaked entries for exited sid
            Field clientsF = MtlsWebSocketServer.class.getDeclaredField("authenticatedClients");
            clientsF.setAccessible(true);
            Set<?> authClients = (Set<?>) clientsF.get(harness.wsServer);
            Assert.assertEquals(authClients.size(), 1);
            Object cc = authClients.iterator().next();
            for (String mapField : List.of(
                    "perSessionQueuedBytes", "quietWatermarksBySession", "lastQuietDeliveredStateSignature")) {
                Field f = cc.getClass().getDeclaredField(mapField);
                f.setAccessible(true);
                Map<?, ?> m = (Map<?, ?>) f.get(cc);
                Assert.assertFalse(m.containsKey(sid),
                        "ADV2-SRV-06: Exited sessionId must be cleaned from ClientConnection." + mapField);
            }
            for (String setField : List.of("sessionsNeedingSelfHeal", "quietGatedSessions")) {
                Field f = cc.getClass().getDeclaredField(setField);
                f.setAccessible(true);
                Set<?> st = (Set<?>) f.get(cc);
                Assert.assertFalse(st.contains(sid),
                        "ADV2-SRV-06: Exited sessionId must be cleaned from ClientConnection." + setField);
            }
        } finally {
            harness.close();
        }
    }

    /**
     * Gate (c.4) ADV2-SRV-08: evaluateStateDetectorTick reuses cachedProcSnapshot when
     * (nowMillis - lastProcWalkMillis) < 200ms even while WORKING/NEEDS_INPUT (eliminating
     * up to 16 redundant /proc subtree walks in a single multi-OSC chunk), and refreshes >= 200ms.
     */
    @Test(timeOut = 15_000L)
    public void testF_adv2Srv08_procWalkThrottledWithin200msEvenWhileWorking() throws Exception {
        try (PtySessionManager mgr = new PtySessionManager(false, null)) {
            SessionSummary s = mgr.startSession("osc-burst", "/tmp", 80, 24, "/bin/sh", "pty", Boolean.FALSE);
            Field sessionsF = PtySessionManager.class.getDeclaredField("sessionsById");
            sessionsF.setAccessible(true);
            ConcurrentHashMap<?, ?> map = (ConcurrentHashMap<?, ?>) sessionsF.get(mgr);
            Object managed = map.get(s.sessionId());
            Assert.assertNotNull(managed);

            Field stateF = managed.getClass().getDeclaredField("activityState");
            Field lastWalkF = managed.getClass().getDeclaredField("lastProcWalkMillis");
            Field cachedSnapF = managed.getClass().getDeclaredField("cachedProcSnapshot");
            Method evalTickM = managed.getClass().getDeclaredMethod("evaluateStateDetectorTick", long.class);
            stateF.setAccessible(true);
            lastWalkF.setAccessible(true);
            cachedSnapF.setAccessible(true);
            evalTickM.setAccessible(true);

            TerminalAgentStateDetector.ProcSnapshot sentinelSnap =
                    new TerminalAgentStateDetector.ProcSnapshot(
                            99999L, 99999L, "claude", TerminalAgentStateDetector.AgentKind.CLAUDE,
                            "claude", 1, "mvn", false, 50_000L);
            stateF.set(managed, SessionSummary.STATE_WORKING);
            lastWalkF.setLong(managed, 50_000L);
            cachedSnapF.set(managed, sentinelSnap);

            // Simulate 16 synchronous multi-OSC ticks within < 200ms while WORKING
            for (int step = 0; step < 16; step++) {
                evalTickM.invoke(managed, 50_000L + step * 10L); // 50_000..50_150 (< 50_200)
                Assert.assertEquals(lastWalkF.getLong(managed), 50_000L,
                        "ADV2-SRV-08: Must reuse cachedProcSnapshot within 200ms window at step " + step);
                Assert.assertSame(cachedSnapF.get(managed), sentinelSnap);
            }

            // At +250ms (>= 200ms), /proc inspection executes and updates lastProcWalkMillis
            evalTickM.invoke(managed, 50_250L);
            Assert.assertEquals(lastWalkF.getLong(managed), 50_250L,
                    "ADV2-SRV-08: /proc inspection must refresh once >= 200ms has elapsed");
        }
    }

    // =========================================================================
    // Synthetic E2EE Relay Harness & Helpers (Zero PII)
    // =========================================================================

    private static byte[] buildDeterministicMultiLinePayload(int exactBytes) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(exactBytes + 128);
        int line = 0;
        while (out.size() < exactBytes) {
            String s = String.format("PromptLine-%04d: structured code block & multi-line paste verification payload%n", ++line);
            byte[] b = s.getBytes(StandardCharsets.UTF_8);
            int take = Math.min(b.length, exactBytes - out.size());
            out.write(b, 0, take);
        }
        return out.toByteArray();
    }

    private static String sha256Hex(byte[] data) throws Exception {
        return LockHashEngine.encodeHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static void runBoundedCommand(long timeoutMs, String... argv) throws Exception {
        Process p = new ProcessBuilder(argv).redirectErrorStream(true).start();
        byte[] out;
        try (InputStream in = p.getInputStream()) {
            if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                throw new AssertionError("Command timed out: " + Arrays.toString(argv));
            }
            out = in.readAllBytes();
        }
        if (p.exitValue() != 0) {
            throw new AssertionError("Command failed (" + p.exitValue() + "): "
                    + Arrays.toString(argv) + " -> " + new String(out, StandardCharsets.UTF_8));
        }
    }

    private static String runBoundedCommandOutput(long timeoutMs, String... argv) throws Exception {
        Process p = new ProcessBuilder(argv).redirectErrorStream(true).start();
        try (InputStream in = p.getInputStream()) {
            if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                throw new AssertionError("Command timed out: " + Arrays.toString(argv));
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static void runBoundedCommandQuietly(long timeoutMs, String... argv) {
        try {
            Process p = new ProcessBuilder(argv).redirectErrorStream(true).start();
            if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
            }
        } catch (Exception ignored) {
        }
    }

    private static final class E2eeHarness implements AutoCloseable {
        final PtySessionManager ptyMgr;
        final MtlsWebSocketServer wsServer;
        final int relayPort;
        final PinnedEcdhE2eeChannel.IdentityMaterial srvId;
        final PinnedEcdhE2eeChannel.IdentityMaterial cliId;
        final String hkdfCtx;
        final KeyPair oidcKp;
        final List<E2eeClient> openClients = new CopyOnWriteArrayList<>();

        E2eeHarness(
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

        E2eeClient connectE2eeClient() throws Exception {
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

            String idToken = signRs256Jwt(oidcKp, "pdca3-kid", SYNTHETIC_CLIENT_ID, SYNTHETIC_SUB, SYNTHETIC_EMAIL);
            byte[] nb = new byte[16];
            new SecureRandom().nextBytes(nb);
            String nonceHex = LockHashEngine.encodeHexLower(nb);
            long ts = System.currentTimeMillis();
            String devHash = LockHashEngine.deriveHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_PHONE_SEAL);
            String transcript = "AUTH_HELLO|" + idToken + "|" + devHash + "|" + devHash + "|"
                    + ts + "|" + nonceHex + "|" + srvId.spkiSha256Hex();
            String hmac = LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(SYNTHETIC_SALT_HEX), transcript);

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
            E2eeClient c = new E2eeClient(sock, in, out, ch, authOk);
            openClients.add(c);
            return c;
        }

        @Override
        public void close() {
            for (E2eeClient c : openClients) {
                c.close();
            }
            wsServer.close();
            ptyMgr.close();
        }
    }

    private static final class E2eeClient implements AutoCloseable {
        final Socket sock;
        final InputStream in;
        final OutputStream out;
        final PinnedEcdhE2eeChannel e2ee;
        final WsEnvelope authOk;

        E2eeClient(Socket sock, InputStream in, OutputStream out, PinnedEcdhE2eeChannel e2ee, WsEnvelope authOk) {
            this.sock = sock;
            this.in = in;
            this.out = out;
            this.e2ee = e2ee;
            this.authOk = authOk;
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

    private static E2eeHarness buildE2eeHarness(Path tmpDir, String tmuxSock, boolean enableTmuxDiscovery)
            throws Exception {
        Path serverP12 = tmpDir.resolve("srv.p12");
        Path clientP12 = tmpDir.resolve("cli.p12");
        char[] pass = "pdca3-synthetic-pass".toCharArray();
        genEcP12(serverP12, "rog-server", new String(pass));
        genEcP12(clientP12, "android-client", new String(pass));

        KeyStore srvKs = loadP12(serverP12, pass);
        KeyStore cliKs = loadP12(clientP12, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial srvId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(srvKs, pass);
        PinnedEcdhE2eeChannel.IdentityMaterial cliId =
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(cliKs, pass);

        String rogHwHash = LockHashEngine.computeSaltedHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_ROG_PREIMAGE);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_PHONE_MAC);
        String phoneDevHash = LockHashEngine.computeSaltedHashHex(SYNTHETIC_SALT_HEX, SYNTHETIC_PHONE_SEAL);
        String googleHash = LockHashEngine.computeSaltedHashHex(
                SYNTHETIC_SALT_HEX, SYNTHETIC_SUB + "|" + SYNTHETIC_EMAIL);

        BuildLockConfig cfg = new BuildLockConfig(
                SYNTHETIC_SALT_HEX, rogHwHash, phoneMacHash, phoneDevHash, googleHash,
                SYNTHETIC_CLIENT_ID, cliId.spkiSha256Hex(), serverP12.toString(), pass, false, true);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oidcKp = kpg.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) oidcKp.getPublic();
        String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"pdca3-kid\","
                + "\"n\":\"" + b64UrlUnsigned(pub.getModulus()) + "\","
                + "\"e\":\"" + b64UrlUnsigned(pub.getPublicExponent()) + "\"}]}";

        GoogleOidcVerifier oidc = new GoogleOidcVerifier(
                cfg,
                () -> new GoogleOidcVerifier.JwksResponse(jwks, Optional.of("max-age=3600")),
                Clock.systemUTC());
        KernelArpMacGate arpGate = new KernelArpMacGate(
                cfg,
                tmpDir.resolve("absent-arp"),
                (argv, t) -> Optional.of("127.0.0.1 dev lo lladdr " + SYNTHETIC_PHONE_MAC + " REACHABLE\n"),
                false);
        SSLContext srvSsl = PinnedMtlsFactory.createServerSslContext(srvKs, pass, cliId.spkiSha256Hex());

        PtySessionManager ptyMgr = new PtySessionManager(enableTmuxDiscovery, tmuxSock);
        MtlsWebSocketServer ws = new MtlsWebSocketServer(
                cfg, srvSsl, 0, InetAddress.getLoopbackAddress(), arpGate, oidc, ptyMgr, srvId);
        ws.start();
        int relayPort = ws.startLoopbackInternetRelay(0);
        return new E2eeHarness(ptyMgr, ws, relayPort, srvId, cliId, SYNTHETIC_SALT_HEX + "|" + rogHwHash, oidcKp);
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
            if (b < 0) break;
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
        runBoundedCommand(10_000L,
                "keytool", "-genkeypair", "-keystore", path.toString(), "-storetype", "PKCS12",
                "-storepass", pass, "-keypass", pass, "-alias", alias,
                "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                "-validity", "30", "-dname", "CN=" + alias + ", O=ExampleTest");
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
            if (b0 < 0) return null;
            int b1 = in.read();
            if (b1 < 0) return null;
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
