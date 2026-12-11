package io.shafthq.rogterm.core;

import io.shafthq.rogterm.core.TerminalAgentStateDetector.ActivityState;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AlertKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.StepEvaluation;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Deterministic BVA and state-machine verification suite (T01..T09, T11, T16a)
 * for {@link TerminalAgentStateDetector}, {@link AnsiTerminalBuffer}, {@link SessionSummary},
 * {@link WsEnvelope}, and {@link WsEnvelopeCodec}.
 */
public final class TerminalAgentStateDetectorTest {

    // T01: Shell 4,999 ms vs 5,000 ms BVA + 2,999 ms vs 3,000 ms quiescence BVA
    @Test
    public void shellCommandDurationBva_4999msVs5000ms() {
        AnsiTerminalBuffer bufA = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector detA = new TerminalAgentStateDetector(bufA);
        ProcSnapshot fgJob = new ProcSnapshot(1000L, 2000L, "mvn", AgentKind.NONE, "", 1, "mvn", false, 10_000L);
        ProcSnapshot idleBash = new ProcSnapshot(1000L, 1000L, "bash", AgentKind.NONE, "", 0, "", false, 14_999L);

        StepEvaluation s0 = detA.evaluate(fgJob, 10_000L);
        Assert.assertEquals(s0.currentState(), ActivityState.WORKING);
        Assert.assertNull(s0.alert());

        StepEvaluation sEndA = detA.evaluate(idleBash, 14_999L);
        Assert.assertNull(sEndA.alert());

        StepEvaluation sQuietA = detA.evaluate(idleBash, 17_999L);
        Assert.assertEquals(sQuietA.currentState(), ActivityState.IDLE);
        Assert.assertNull(sQuietA.alert(), "4,999ms shell run MUST NOT emit TASK_FINISHED");

        AnsiTerminalBuffer bufB = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector detB = new TerminalAgentStateDetector(bufB);
        detB.onPtyOutput("BUILD SUCCESS\r\nuser@rog-host:~$ ", 10_000L);
        detB.evaluate(fgJob, 10_000L);

        Assert.assertNull(detB.evaluate(idleBash, 15_000L).alert());

        StepEvaluation s2999 = detB.evaluate(idleBash, 17_999L);
        Assert.assertEquals(s2999.currentState(), ActivityState.WORKING);
        Assert.assertNull(s2999.alert(), "2,999ms silence MUST NOT fire TASK_FINISHED prematurely");

        StepEvaluation s3000 = detB.evaluate(idleBash, 18_000L);
        Assert.assertEquals(s3000.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(s3000.alert());
        Assert.assertEquals(s3000.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertTrue(s3000.alert().message().contains("BUILD SUCCESS"));
    }

    // T02: Shell fast blocker under 5s ([sudo] password redaction & [Y/n] prompt at 599ms vs 600ms)
    @Test
    public void shellFastBlockerUnder5s_sudoAndYnPrompts() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot sudoProc = new ProcSnapshot(1000L, 2001L, "sudo", AgentKind.NONE, "", 1, "sudo", false, 1_000L);

        det.onUserInput("sudo apt update\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("[sudo] password for devuser: ", 1_080L);

        StepEvaluation at599 = det.evaluate(sudoProc, 1_679L);
        Assert.assertNull(at599.alert(), "Must not fire NEEDS_INPUT at 599ms without BEL");

        StepEvaluation at600 = det.evaluate(sudoProc, 1_680L);
        Assert.assertEquals(at600.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(at600.alert());
        Assert.assertEquals(at600.alert().alertKind(), AlertKind.NEEDS_INPUT);
        Assert.assertEquals(at600.alert().message(), "Authentication prompt waiting for input");

        AnsiTerminalBuffer buf2 = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector det2 = new TerminalAgentStateDetector(buf2);
        det2.onPtyOutput("After this operation, 42 MB will be used.\r\nDo you want to continue? [Y/n] ", 2_000L);
        Assert.assertNull(det2.evaluate(sudoProc, 2_599L).alert());
        StepEvaluation yn600 = det2.evaluate(sudoProc, 2_600L);
        Assert.assertEquals(yn600.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(yn600.alert());
        Assert.assertTrue(yn600.alert().message().contains("[Y/n]"));
    }

    // T03: Claude Code spinner + 12,000 ms silent `mvn test` child tool + dedup across idle ticks
    @Test
    public void claudeCodeSpinnerAndSilentMvnChildTool_quiescenceAndDedup() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 32, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);

        ProcSnapshot claudeIdle = new ProcSnapshot(500L, 600L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 0L);
        ProcSnapshot claudeWithMvn = new ProcSnapshot(500L, 600L, "claude", AgentKind.CLAUDE, "claude", 1, "mvn", false, 0L);

        det.onPtyOutput("✳ Thinking... (esc to interrupt)\r\n", 1_000L);
        Assert.assertEquals(det.evaluate(claudeIdle, 1_000L).currentState(), ActivityState.WORKING);

        det.onPtyOutput("\u001B[2J\u001B[1;1HRunning verification suite\r\n", 1_800L);
        for (long t = 2_000L; t <= 13_800L; t += 1_000L) {
            StepEvaluation mid = det.evaluate(claudeWithMvn, t);
            Assert.assertEquals(mid.currentState(), ActivityState.WORKING, "Must stay WORKING at t=" + t);
            Assert.assertNull(mid.alert(), "Must NOT premature-alert during silent /proc child tool at t=" + t);
        }

        det.onPtyOutput("All 48 tests passed cleanly.\r\n> ", 14_000L);
        Assert.assertEquals(det.evaluate(claudeIdle, 14_000L).currentState(), ActivityState.WORKING);
        Assert.assertNull(det.evaluate(claudeIdle, 19_999L).alert());

        StepEvaluation fin = det.evaluate(claudeIdle, 20_000L);
        Assert.assertEquals(fin.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin.alert());
        Assert.assertEquals(fin.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertEquals(fin.alert().activeCommand(), "claude");
        Assert.assertTrue(fin.alert().message().contains("All 48 tests passed cleanly."));

        Assert.assertNull(det.evaluate(claudeIdle, 23_000L).alert());
        Assert.assertNull(det.evaluate(claudeIdle, 32_000L).alert());
    }

    // T04: Antigravity (agy) multi-step tool approval menu within a single turn + dedup
    @Test
    public void agyToolApprovalMenu_multiStepSingleTurnDedup() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 28, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyProc = new ProcSnapshot(700L, 710L, "agy", AgentKind.AGY, "agy", 0, "", false, 0L);

        det.onPtyOutput("Do you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\nEsc to cancel", 1_000L);
        StepEvaluation ni1 = det.evaluate(agyProc, 1_600L);
        Assert.assertEquals(ni1.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(ni1.alert());
        Assert.assertEquals(ni1.alert().alertKind(), AlertKind.NEEDS_INPUT);
        Assert.assertEquals(ni1.alert().turnId(), 1L);

        det.onPtyOutput("\u001B[?25l\u001B[?25h", 2_600L);
        Assert.assertNull(det.evaluate(agyProc, 3_300L).alert());

        det.onUserInput("1\r".getBytes(StandardCharsets.UTF_8), 3_500L);
        Assert.assertEquals(det.currentState(), ActivityState.WORKING);

        det.onPtyOutput("\u001B[2J\u001B[1;1HGenerating...\r\n", 3_700L);
        Assert.assertEquals(det.evaluate(agyProc, 4_700L).currentState(), ActivityState.WORKING);

        det.onPtyOutput("\u001B[2J\u001B[1;1HAllow command mvn deploy? (y/n)", 5_700L);
        StepEvaluation ni2 = det.evaluate(agyProc, 6_300L);
        Assert.assertEquals(ni2.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(ni2.alert(), "Second approval prompt in same turn MUST emit NEEDS_INPUT");
        Assert.assertEquals(ni2.alert().turnId(), 1L);

        det.onUserInput("y\r".getBytes(StandardCharsets.UTF_8), 6_500L);
        det.onPtyOutput("\u001B[2J\u001B[1;1HGenerating...\r\n", 6_600L);
        det.evaluate(agyProc, 7_000L);
        det.onPtyOutput("\u001B[2J\u001B[1;1HDeployment completed.\r\n❯ ", 8_600L);
        Assert.assertNull(det.evaluate(agyProc, 14_599L).alert());
        StepEvaluation done = det.evaluate(agyProc, 14_600L);
        Assert.assertEquals(done.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(done.alert());
        Assert.assertEquals(done.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertEquals(done.alert().turnId(), 1L);
    }

    // T05: Codex ?1049h Alt-Screen vs `vim CLAUDE.md` ?1049h Alt-Screen Disambiguation
    @Test
    public void codexAltScreenVsVimClaudeMdAltScreenDisambiguation() {
        AnsiTerminalBuffer codexBuf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector codexDet = new TerminalAgentStateDetector(codexBuf);
        ProcSnapshot codexProc = new ProcSnapshot(100L, 200L, "codex", AgentKind.CODEX, "codex", 0, "", false, 0L);

        codexDet.onPtyOutput("\u001B[?1049h\u001B[1;1HOpenAI Codex\r\nWorking... esc to interrupt", 1_000L);
        Assert.assertTrue(codexBuf.isInAltScreen());
        Assert.assertEquals(codexDet.evaluate(codexProc, 1_000L).currentState(), ActivityState.WORKING);

        codexDet.onPtyOutput("\u001B[2J\u001B[1;1HOpenAI Codex\r\nRefactored module.\r\n› ", 4_000L);
        Assert.assertNull(codexDet.evaluate(codexProc, 9_999L).alert());
        StepEvaluation codexFin = codexDet.evaluate(codexProc, 10_000L);
        Assert.assertEquals(codexFin.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(codexFin.alert());
        Assert.assertEquals(codexFin.alert().alertKind(), AlertKind.TASK_FINISHED);

        AnsiTerminalBuffer vimBuf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector vimDet = new TerminalAgentStateDetector(vimBuf);
        ProcSnapshot vimProc = new ProcSnapshot(100L, 300L, "vim", AgentKind.NONE, "", 1, "vim", true, 0L);

        vimDet.onPtyOutput("\u001B[?1049h\u001B[1;1H# CLAUDE.md\r\nDo you want to proceed? [Y/n]", 1_000L);
        Assert.assertTrue(vimBuf.isInAltScreen());
        for (long t = 1_500L; t <= 12_000L; t += 1_500L) {
            StepEvaluation vimStep = vimDet.evaluate(vimProc, t);
            Assert.assertEquals(vimStep.currentState(), ActivityState.IDLE);
            Assert.assertNull(vimStep.alert(), "vim CLAUDE.md in ?1049h MUST NEVER emit false alerts");
        }
    }

    // T06: Agent spawns interactive editor (`nvim COMMIT_EDITMSG`) owning foreground tpgid -> suppresses alerts
    @Test
    public void agentSpawnsInteractiveEditorInAltScreen_suppressesAlerts() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeInNvim = new ProcSnapshot(
                100L, 450L, "nvim", AgentKind.CLAUDE, "claude", 1, "nvim", true, 0L);

        det.onPtyOutput("\u001B[?1049h\u001B[1;1Hfeat: release v3.1.0\r\n-- INSERT --", 1_000L);
        Assert.assertNull(det.evaluate(claudeInNvim, 2_000L).alert());
        Assert.assertNull(det.evaluate(claudeInNvim, 6_500L).alert());
        Assert.assertEquals(det.currentState(), ActivityState.IDLE);
    }

    // T07: OSC 0 BEL terminator vs standalone BEL, 250ms echo guard, BEL storm guard, and 150ms fast-track
    @Test
    public void oscTitleBelTerminatorVsStandaloneBelAndBelStormDebounce() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot shellProc = new ProcSnapshot(100L, 200L, "apt", AgentKind.NONE, "", 1, "apt", false, 0L);

        for (int i = 0; i < 10; i++) {
            det.onPtyOutput("\u001B]0;claude - repo (" + i + ")\u0007", 1_000L + i * 20L);
        }
        Assert.assertEquals(buf.standaloneBellCount(), 0L, "OSC 0 BEL terminators must NEVER increment standaloneBellCount");

        det.onUserInput(new byte[]{0x7F}, 2_000L);
        det.onPtyOutput("\u0007Continue? [y/N] ", 2_200L);
        Assert.assertEquals(buf.standaloneBellCount(), 1L);
        Assert.assertNull(det.evaluate(shellProc, 2_360L).alert(), "Echo BEL within 250ms must not fast-track");

        String noise6k = "X".repeat(6144) + "\u0007\u0007\u0007\u0007\u0007\u0007\u0007\u0007";
        det.onPtyOutput(noise6k + "\r\nProceed? [y/N] ", 4_000L);
        Assert.assertNull(det.evaluate(shellProc, 4_200L).alert(), "BEL storm must suppress 150ms fast-track");

        det.onPtyOutput("\r\nApply migration now? [y/N] \u0007", 8_000L);
        Assert.assertNull(det.evaluate(shellProc, 8_149L).alert(), "149ms < 150ms must wait");
        StepEvaluation fast = det.evaluate(shellProc, 8_150L);
        Assert.assertEquals(fast.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(fast.alert(), "Clean standalone BEL after storm recovery must fast-track NEEDS_INPUT at 150ms");
    }

    // T08: OSC 9;4 progress bar vs OSC 9 desktop notification & OSC 777
    @Test
    public void osc9ProgressVsOsc9NotificationAndOsc777() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot codexProc = new ProcSnapshot(100L, 200L, "codex", AgentKind.CODEX, "codex", 0, "", false, 0L);

        det.onPtyOutput("\u001B]9;4;1;45\u0007", 1_000L);
        Assert.assertNull(buf.latestOscNotification(), "OSC 9;4 progress must not be parsed as OscNotification");
        Assert.assertNotNull(buf.latestOscProgressState());
        Assert.assertEquals(buf.latestOscProgressState().state(), 1);
        Assert.assertEquals(buf.latestOscProgressState().percent(), 45);
        StepEvaluation progStep = det.evaluate(codexProc, 1_000L);
        Assert.assertEquals(progStep.currentState(), ActivityState.WORKING);
        Assert.assertNull(progStep.alert());

        det.onPtyOutput("\u001B]9;Approval needed: run bash\u0007", 1_100L);
        StepEvaluation oscInput = det.evaluate(codexProc, 1_100L);
        Assert.assertEquals(oscInput.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(oscInput.alert());
        Assert.assertEquals(oscInput.alert().alertKind(), AlertKind.NEEDS_INPUT);
        Assert.assertTrue(oscInput.alert().message().contains("Approval needed"));

        det.onUserInput("y\r".getBytes(StandardCharsets.UTF_8), 1_200L);
        Assert.assertEquals(det.currentState(), ActivityState.WORKING);
        det.onPtyOutput("\u001B]777;notify;Codex;Task finished\u0007", 3_000L);
        StepEvaluation oscDone = det.evaluate(codexProc, 3_000L);
        Assert.assertEquals(oscDone.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(oscDone.alert());
        Assert.assertEquals(oscDone.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertTrue(oscDone.alert().message().length() <= TerminalAgentStateDetector.MAX_ALERT_PREVIEW_CHARS);
    }

    // T09: Desktop keyboard turn start (TASK_FINISHED -> WORKING -> TASK_FINISHED) without mobile onUserInput
    @Test
    public void desktopKeyboardTurnStartWithoutMobileSessionInput() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 28, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeWorking = new ProcSnapshot(100L, 200L, "claude", AgentKind.CLAUDE, "claude", 1, "git", false, 0L);
        ProcSnapshot claudeIdle = new ProcSnapshot(100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 0L);

        det.onPtyOutput("✳ Thinking...\r\n", 1_000L);
        det.evaluate(claudeWorking, 1_000L);
        det.onPtyOutput("Turn 1 complete.\r\n> ", 3_000L);
        StepEvaluation fin1 = det.evaluate(claudeIdle, 9_000L);
        Assert.assertEquals(fin1.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin1.alert());
        Assert.assertEquals(fin1.alert().turnId(), 1L);

        det.onPtyOutput("✳ Generating... (esc to interrupt)\r\n", 18_000L);
        StepEvaluation work2 = det.evaluate(claudeWorking, 18_000L);
        Assert.assertEquals(work2.currentState(), ActivityState.WORKING);
        Assert.assertEquals(det.currentTurnId(), 2L);

        det.onPtyOutput("Turn 2 desktop task complete.\r\n> ", 20_500L);
        StepEvaluation fin2 = det.evaluate(claudeIdle, 26_500L);
        Assert.assertEquals(fin2.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin2.alert(), "Desktop-initiated Turn 2 must emit fresh TASK_FINISHED");
        Assert.assertEquals(fin2.alert().turnId(), 2L);
    }

    // T11: WsEnvelopeCodec & SessionSummary v3.1.0 Round-Trip + Legacy v3.0.0 Backward Compatibility
    @Test
    public void wsEnvelopeAndSessionSummaryV310RoundTripBackwardCompat() {
        WsEnvelope watchOn = WsEnvelope.watchModeSet("watch-1700", true, List.of("rog-1", "rog-3"));
        String watchJson = WsEnvelopeCodec.encode(watchOn);
        WsEnvelope watchDecoded = WsEnvelopeCodec.decode(watchJson);
        Assert.assertEquals(watchDecoded.type(), WsEnvelope.TYPE_WATCH_MODE_SET);
        Assert.assertEquals(watchDecoded.requestId(), "watch-1700");
        Assert.assertTrue(watchDecoded.isQuiet());
        Assert.assertEquals(watchDecoded.watchedSessionIds(), List.of("rog-1", "rog-3"));

        WsEnvelope alert = WsEnvelope.sessionAlert(
                "rog-3",
                "rog-3 · agy",
                WsEnvelope.ALERT_NEEDS_INPUT,
                "Do you want to proceed? ❯ 1. Yes  2. No",
                1765452000000L,
                42L,
                SessionSummary.STATE_NEEDS_INPUT,
                "agy",
                0);
        String alertJson = WsEnvelopeCodec.encode(alert);
        WsEnvelope alertDecoded = WsEnvelopeCodec.decode(alertJson);
        Assert.assertEquals(alertDecoded.type(), WsEnvelope.TYPE_SESSION_ALERT);
        Assert.assertEquals(alertDecoded.requestId(), "alert-rog-3-42");
        Assert.assertEquals(alertDecoded.sessionId(), "rog-3");
        Assert.assertEquals(alertDecoded.alertKind(), WsEnvelope.ALERT_NEEDS_INPUT);
        Assert.assertEquals(alertDecoded.alertSeq(), Long.valueOf(42L));
        Assert.assertEquals(alertDecoded.activityState(), SessionSummary.STATE_NEEDS_INPUT);
        Assert.assertEquals(alertDecoded.activeCommand(), "agy");
        Assert.assertEquals(alertDecoded.exitCode(), Integer.valueOf(0));

        SessionSummary s12 = new SessionSummary(
                "rog-3", "desk #1 · claude", "/workspace", 120, 36, "desk",
                true, 0, "All tests green", 1700000000L, SessionSummary.STATE_WORKING, "claude");
        WsEnvelope listDecoded = WsEnvelopeCodec.decode(
                WsEnvelopeCodec.encode(WsEnvelope.sessionList("req-l1", List.of(s12))));
        Assert.assertEquals(listDecoded.sessions().size(), 1);
        Assert.assertEquals(listDecoded.sessions().get(0), s12);
        Assert.assertEquals(listDecoded.sessions().get(0).activityState(), SessionSummary.STATE_WORKING);
        Assert.assertEquals(listDecoded.sessions().get(0).activeCommand(), "claude");

        SessionSummary s8 = new SessionSummary("rog-legacy", "bash", "/tmp", 80, 24, "PTY", true, 12345L);
        Assert.assertEquals(s8.activityState(), SessionSummary.STATE_IDLE);
        Assert.assertEquals(s8.activeCommand(), "");

        String legacyV300Json = "{\"type\":\"SESSION_LIST\",\"requestId\":\"old-1\",\"sessions\":[{"
                + "\"sessionId\":\"s-old\",\"title\":\"bash\",\"cwd\":\"/tmp\",\"cols\":80,\"rows\":24,"
                + "\"backend\":\"PTY\",\"alive\":true,\"exitCode\":0,\"lastLine\":\"$\",\"createdEpochMillis\":99}]}";
        WsEnvelope legacyDecoded = WsEnvelopeCodec.decode(legacyV300Json);
        Assert.assertEquals(legacyDecoded.watchedSessionIds(), List.of());
        Assert.assertNull(legacyDecoded.quiet());
        Assert.assertEquals(legacyDecoded.sessions().get(0).activityState(), SessionSummary.STATE_IDLE);
        Assert.assertEquals(legacyDecoded.sessions().get(0).activeCommand(), "");
    }

    // T16a: Non-functional shadow buffer memory bound (<= 64 history lines) & evaluate() latency budget
    @Test
    public void detectorShadowBufferLatencyAndMemoryBudget() {
        AnsiTerminalBuffer shadow = new AnsiTerminalBuffer(100, 32, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(shadow);
        ProcSnapshot proc = new ProcSnapshot(100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 0L);

        byte[] chunk = ("\u001B[32m✔\u001B[0m Compiling module & verifying UTF-8 العربية ── line payload\r\n")
                .getBytes(StandardCharsets.UTF_8);
        int iterations = (1024 * 1024) / chunk.length + 1;
        long now = 1_000L;
        for (int i = 0; i < iterations; i++) {
            det.onPtyOutput(chunk, 0, chunk.length, now);
            now += 5L;
        }
        Assert.assertTrue(shadow.snapshotLines().size() <= 64,
                "Shadow buffer exceeded 64-line cap: " + shadow.snapshotLines().size());
        Assert.assertEquals(shadow.snapshotViewportPlainLines().size(), 32);

        for (int i = 0; i < 30; i++) {
            det.evaluate(proc, now + i * 10L);
        }
        long t0 = System.nanoTime();
        for (int i = 0; i < 200; i++) {
            det.evaluate(proc, now + 500L + i * 10L);
        }
        double avgMs = (System.nanoTime() - t0) / 1_000_000.0 / 200.0;
        Assert.assertTrue(avgMs < 0.5, "evaluate() average latency exceeded 0.5ms budget: " + avgMs + " ms");
    }

    @Test
    public void pdca2AdversarialDetectorAndOscQueueRegressions() {
        ProcSnapshot agyProc = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 0, "", false, 1000L);
        ProcSnapshot claudeProc = new ProcSnapshot(100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1000L);

        // 2A: agy Generating... + esc to cancel above persistent bottom `> ` prompt must stay WORKING
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("refactor auth\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("\u001B[2J\u001B[H✻ Generating... (esc to cancel)\r\n", 1_100L);
            Assert.assertEquals(det.evaluate(agyProc, 1_200L).currentState(), ActivityState.WORKING);
            det.onPtyOutput("────────────────────────────────────────\r\n> ", 2_800L);
            Assert.assertEquals(det.evaluate(agyProc, 3_000L).currentState(), ActivityState.WORKING);
            StepEvaluation e3 = det.evaluate(agyProc, 5_900L);
            Assert.assertEquals(e3.currentState(), ActivityState.WORKING);
            Assert.assertNull(e3.alert(), "Must NOT premature-alert TASK_FINISHED while Generating... + esc to cancel remain active");
        }

        // 2B: Inline approval menu right above persistent bottom `> ` prompt
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("Do you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\nesc to cancel\r\n> ", 1_000L);
            StepEvaluation ev = det.evaluate(agyProc, 2_000L);
            Assert.assertEquals(ev.currentState(), ActivityState.NEEDS_INPUT);
            Assert.assertNotNull(ev.alert());
            Assert.assertEquals(ev.alert().alertKind(), AlertKind.NEEDS_INPUT);
        }

        // 2C: Approval menu with `ctrl+c to cancel` soft hint
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput("Do you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\nesc to cancel · ctrl+c to cancel", 1_000L);
            StepEvaluation ev = det.evaluate(claudeProc, 2_000L);
            Assert.assertEquals(ev.currentState(), ActivityState.NEEDS_INPUT);
            Assert.assertNotNull(ev.alert());
            Assert.assertEquals(ev.alert().alertKind(), AlertKind.NEEDS_INPUT);
        }

        // 2D: Option 3 selected (`❯ 3. No`) above 3-line TUI footer chrome
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(
                    "Allow tool execution?\r\n"
                            + "  1. Yes\r\n"
                            + "  2. Yes, allow for this session\r\n"
                            + "❯ 3. No\r\n"
                            + "esc to cancel\r\n"
                            + "────────────────────────\r\n"
                            + "? for shortcuts · 91% context left",
                    1_000L);
            StepEvaluation ev = det.evaluate(claudeProc, 2_000L);
            Assert.assertEquals(ev.currentState(), ActivityState.NEEDS_INPUT);
            Assert.assertNotNull(ev.alert());
            Assert.assertEquals(ev.alert().alertKind(), AlertKind.NEEDS_INPUT);
        }

        // 2E: Backtick-quoted `(y/n)` markdown prose above boxed idle prompt + status bar must NOT fire NEEDS_INPUT
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("explain prompt flags\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("✻ Thinking...\r\n", 1_100L);
            det.evaluate(claudeProc, 1_200L);
            det.onPtyOutput(
                    "\u001B[2J\u001B[HHere is how confirmation mode works:\r\n"
                            + "The CLI prints `Do you want to proceed? (y/n)` before mutating files.\r\n"
                            + "╭──────────────────────────────────────────╮\r\n"
                            + "│ >                                        │\r\n"
                            + "╰──────────────────────────────────────────╯\r\n"
                            + "  ? for shortcuts            94% context left",
                    3_000L);
            StepEvaluation evAt3700 = det.evaluate(claudeProc, 3_700L);
            Assert.assertEquals(evAt3700.currentState(), ActivityState.WORKING);
            Assert.assertNull(evAt3700.alert(), "Quoted markdown above boxed idle prompt must NOT emit NEEDS_INPUT");
            StepEvaluation evAt9500 = det.evaluate(claudeProc, 9_500L);
            Assert.assertEquals(evAt9500.currentState(), ActivityState.TASK_FINISHED);
            Assert.assertNotNull(evAt9500.alert());
            Assert.assertEquals(evAt9500.alert().alertKind(), AlertKind.TASK_FINISHED);
        }

        // 2F: Single >=128-char streaming burst from IDLE must exit WORKING cleanly without livelock
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            String burst = "Claude completed your request and summarized all 5 architecture invariants cleanly across modules.\r\n"
                    + "All unit tests pass with zero warnings.\r\n> ";
            det.onPtyOutput(burst, 1_000L);
            Assert.assertEquals(det.evaluate(claudeProc, 1_500L).currentState(), ActivityState.WORKING);
            Assert.assertEquals(det.evaluate(claudeProc, 7_000L).currentState(), ActivityState.IDLE);
            Assert.assertEquals(det.evaluate(claudeProc, 60_000L).currentState(), ActivityState.IDLE);
            Assert.assertEquals(det.evaluate(claudeProc, 3_600_000L).currentState(), ActivityState.IDLE);
        }

        // 3B: seedHistoricalBootstrapBytes seeds shadowBuffer & baseline prompt without false NEEDS_INPUT alert
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.seedHistoricalBootstrapBytes(
                    "Old package log\r\nContinue installation? [Y/n] ".getBytes(StandardCharsets.UTF_8));
            StepEvaluation bootEv = det.evaluate(ProcSnapshot.empty(2_000L), 2_000L);
            Assert.assertEquals(bootEv.currentState(), ActivityState.IDLE);
            Assert.assertNull(bootEv.alert(), "Historical tmux bootstrap must never fire startup NEEDS_INPUT");
        }

        // 7A: Bounded 16-slot OSC queue preserves NEEDS_INPUT when followed by benign OSC in same chunk
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(
                    "\u001B]9;Action required: approve Bash command\u0007"
                            + "\u001B]777;notify;Claude;Context synced\u0007",
                    1_000L);
            StepEvaluation ev = det.evaluate(claudeProc, 1_000L);
            Assert.assertEquals(ev.currentState(), ActivityState.NEEDS_INPUT);
            Assert.assertNotNull(ev.alert());
            Assert.assertEquals(ev.alert().alertKind(), AlertKind.NEEDS_INPUT);
        }
    }

    @Test
    public void pdca2WsEnvelopeCodecHardeningRegressions() {
        String deepJson = "{\"type\":\"AUTH_HELLO\",\"watchedSessionIds\":"
                + "[".repeat(40) + "]".repeat(40) + "}";
        Assert.expectThrows(IllegalArgumentException.class, () -> WsEnvelopeCodec.decode(deepJson));

        Assert.expectThrows(IllegalArgumentException.class, () ->
                WsEnvelopeCodec.decode("{\"type\":\"SESSION_RESIZE\",\"cols\":4294967296,\"rows\":24}"));
        Assert.expectThrows(IllegalArgumentException.class, () ->
                WsEnvelopeCodec.decode("{\"type\":\"SESSION_RESIZE\",\"cols\":80,\"rows\":-2147483649}"));
        Assert.expectThrows(IllegalArgumentException.class, () ->
                WsEnvelopeCodec.decode("{\"type\":\"PING\",\"message\":\"\\u+041\"}"));
        Assert.expectThrows(IllegalArgumentException.class, () ->
                WsEnvelopeCodec.decode("{\"type\":\"PING\",\"message\":\"\\u-001\"}"));
        Assert.expectThrows(IllegalArgumentException.class, () ->
                WsEnvelopeCodec.decode("{\"type\":\"PING\",\"message\":\"\u0001\"}"));

        List<SessionSummary> withNull = new java.util.ArrayList<>();
        withNull.add(null);
        WsEnvelope envWithNull = WsEnvelope.sessionList("r-null", withNull);
        Assert.assertTrue(envWithNull.sessions().isEmpty());
        Assert.assertTrue(WsEnvelopeCodec.encode(envWithNull).contains("\"sessions\":[]"));

        WsEnvelope hugeAlert = WsEnvelope.sessionAlert(
                "s1", "title", WsEnvelope.ALERT_NEEDS_INPUT, "M".repeat(20_000),
                1L, 1L, SessionSummary.STATE_NEEDS_INPUT, "claude", null);
        Assert.assertTrue(hugeAlert.message().length() <= WsEnvelope.MAX_SESSION_ALERT_MESSAGE_CHARS);

        WsEnvelope explicitEmpty = WsEnvelopeCodec.decode(
                "{\"type\":\"WATCH_MODE_SET\",\"quiet\":true,\"watchedSessionIds\":[]}");
        Assert.assertTrue(explicitEmpty.hasExplicitWatchedSessionIds());
        Assert.assertEquals(explicitEmpty.watchedSessionIds(), List.of());
        WsEnvelope roundTripEmpty = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(explicitEmpty));
        Assert.assertTrue(roundTripEmpty.hasExplicitWatchedSessionIds());

        WsEnvelope omittedWatched = WsEnvelopeCodec.decode(
                "{\"type\":\"WATCH_MODE_SET\",\"quiet\":true}");
        Assert.assertFalse(omittedWatched.hasExplicitWatchedSessionIds());
        Assert.assertEquals(omittedWatched.watchedSessionIds(), List.of());
    }

    @Test
    public void agyEscToCancelSilentPast12sMustStayWorkingAndNotFalseAlert() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer();
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyProc = new ProcSnapshot(100, 200, "agy", AgentKind.AGY, "agy", 0, "", false, 1_000L);

        det.onUserInput("fix the bug\r".getBytes(java.nio.charset.StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput(
                "\u001B[2J\u001B[HWorking on refactor\r\nesc to cancel auto · Gemini 4 Hydrogen · high · 1 task(s) · /tasks\r\n",
                1_200L);
        StepEvaluation e1 = det.evaluate(agyProc, 1_500L);
        Assert.assertEquals(e1.currentState(), ActivityState.WORKING);
        Assert.assertNull(e1.alert());

        // 90 seconds of silent LLM thinking (> W2_SCREEN_CHROME_TTL_MS=12s) with esc to cancel still on screen
        StepEvaluation e2 = det.evaluate(agyProc, 91_500L);
        Assert.assertEquals(e2.currentState(), ActivityState.WORKING,
                "Live agy esc to cancel footer must never expire after 12s while /proc confirms agy is alive");
        Assert.assertNull(e2.alert(), "Must NOT emit false TASK_FINISHED during long reasoning pause");

        // Now agy actually finishes: footer switches to ? for shortcuts with no active task(s)
        det.onPtyOutput(
                "\u001B[2J\u001B[HAll fixes applied cleanly.\r\n? for shortcuts auto · Gemini 4 Hydrogen · high\r\n",
                95_000L);
        StepEvaluation e3 = det.evaluate(agyProc, 95_500L);
        Assert.assertEquals(e3.currentState(), ActivityState.WORKING);
        Assert.assertNull(det.evaluate(agyProc, 100_999L).alert());
        StepEvaluation e4 = det.evaluate(agyProc, 101_000L);
        Assert.assertEquals(e4.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(e4.alert());
        Assert.assertEquals(e4.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertTrue(e4.alert().message().contains("All fixes applied cleanly."),
                "Preview should pick real final message, got: " + e4.alert().message());
    }

    @Test
    public void agyBackgroundTasksCountInPassiveFooterMustBlockFalseTaskFinished() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer();
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyProc = new ProcSnapshot(100, 200, "agy", AgentKind.AGY, "agy", 0, "", false, 1_000L);

        det.onUserInput("launch parallel audit\r".getBytes(java.nio.charset.StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput(
                "\u001B[2J\u001B[HDispatched 2 subagents\r\n? for shortcuts auto · Gemini 4 Hydrogen · high · 2 task(s) · /tasks\r\n",
                1_200L);
        StepEvaluation e1 = det.evaluate(agyProc, 1_500L);
        Assert.assertEquals(e1.currentState(), ActivityState.WORKING);

        // Even 90s later, 2 task(s) · /tasks is still in the footer -> MUST stay WORKING
        StepEvaluation e2 = det.evaluate(agyProc, 92_000L);
        Assert.assertEquals(e2.currentState(), ActivityState.WORKING,
                "Active '2 task(s) · /tasks' footer must keep session WORKING");
        Assert.assertNull(e2.alert(), "Must NOT fire false TASK_FINISHED while background tasks are running");

        // Approval prompt while background tasks are running must STILL trigger NEEDS_INPUT
        det.onPtyOutput(
                "\u001B[2J\u001B[HDo you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\n? for shortcuts auto · Gemini 4 Hydrogen · high · 2 task(s) · /tasks\r\n",
                95_000L);
        StepEvaluation ePrompt = det.evaluate(agyProc, 96_000L);
        Assert.assertEquals(ePrompt.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(ePrompt.alert());
        Assert.assertEquals(ePrompt.alert().alertKind(), AlertKind.NEEDS_INPUT);

        // Once 0 task(s) or task counter disappears, session finishes cleanly
        det.onUserInput("1\r".getBytes(java.nio.charset.StandardCharsets.UTF_8), 97_000L);
        det.onPtyOutput(
                "\u001B[2J\u001B[HSubagents completed.\r\n? for shortcuts auto · Gemini 4 Hydrogen · high · 0 task(s) · /tasks\r\n",
                100_000L);
        det.evaluate(agyProc, 100_500L);
        Assert.assertNull(det.evaluate(agyProc, 105_999L).alert());
        StepEvaluation eDone = det.evaluate(agyProc, 106_000L);
        Assert.assertEquals(eDone.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(eDone.alert());
        Assert.assertEquals(eDone.alert().alertKind(), AlertKind.TASK_FINISHED);
    }

    @Test
    public void idleShellModernPromptsStaleScrollbackHelpAndQuotedTextNeverFalseAlert() {
        ProcSnapshot idleShell = new ProcSnapshot(
                100L, 100L, "bash", AgentKind.NONE, "", 0, "", false, 1_000L);

        // Modern prompts + stale scrollback approval prompt -> zero false NEEDS_INPUT
        String[] modernPrompts = {
                "Old build log\r\nContinue installation? [Y/n]\r\n(venv) dev@workstation:~/repo$ ",
                "Old build log\r\nDo you want to proceed? (y/n)\r\n~/repo main ❯ ",
                "Old build log\r\nPress Enter to continue\r\n➜  repo git:(main) ",
                "Usage: tool [OPTIONS]\r\n  --approve   Allow command execution\r\n  --confirm   Confirm before deleting\r\n$ ",
                "Echoed docs: 'Continue? [Y/n]' and \"Do you want to proceed?\"\r\n$ ",
                "Summary:\r\n1. First step\r\n2. Second step\r\n3. Third step\r\n$ "
        };
        for (int i = 0; i < modernPrompts.length; i++) {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(modernPrompts[i], 1_000L);
            StepEvaluation ev1 = det.evaluate(idleShell, 1_800L);
            Assert.assertEquals(ev1.currentState(), ActivityState.IDLE,
                    "Idle shell prompt case " + i + " must stay IDLE");
            Assert.assertNull(ev1.alert(),
                    "Idle shell prompt case " + i + " must NEVER emit alert");
            StepEvaluation ev2 = det.evaluate(idleShell, 8_000L);
            Assert.assertEquals(ev2.currentState(), ActivityState.IDLE);
            Assert.assertNull(ev2.alert());
        }
    }

    @Test
    public void bootstrapAttachRedrawAndBootstrappedSidecarGraduationNeverFalseAlert() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        det.seedHistoricalBootstrapBytes(
                "Old output\r\nContinue? [Y/n] \r\n> ".getBytes(StandardCharsets.UTF_8), 1_000L);

        // Post-attach tmux redraw within BOOTSTRAP_SETTLE_GUARD_MS (1,500ms)
        det.onPtyOutput(
                "\u001B[2J\u001B[HOld output redraw across full pane with more than 140 characters of historical terminal content repeated verbatim during attach.\r\n> ",
                1_300L);
        ProcSnapshot claudeWithBootstrappedChild = new ProcSnapshot(
                100L, 200L, "claude", AgentKind.CLAUDE, "claude", 1, "node", false, 1_500L);
        det.evaluate(claudeWithBootstrappedChild, 1_500L);

        // 15s later the pre-existing sleeping child graduates to 0 active children with zero live output
        ProcSnapshot claudeIdle = new ProcSnapshot(
                100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 17_000L);
        det.evaluate(claudeIdle, 17_000L);
        StepEvaluation afterQuiet = det.evaluate(claudeIdle, 23_000L);
        Assert.assertEquals(afterQuiet.currentState(), ActivityState.IDLE,
                "Bootstrapped sidecar graduation with zero live output must settle cleanly to IDLE");
        Assert.assertNull(afterQuiet.alert(),
                "Bootstrapped sidecar graduation must NOT emit false TASK_FINISHED");
    }

    @Test
    public void resizeRedrawOnIdleAgentNeverTriggersFalseTaskFinishedOrNeedsInput() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeIdle = new ProcSnapshot(
                100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        det.seedHistoricalBootstrapBytes(
                "Welcome to Claude Code\r\n> ".getBytes(StandardCharsets.UTF_8), 1_000L);
        Assert.assertEquals(det.evaluate(claudeIdle, 3_000L).currentState(), ActivityState.IDLE);

        // Client resizes terminal; tmux/TUI emits a >200-char full-screen repaint
        det.onResize(120, 40, 5_000L);
        det.onPtyOutput(
                "\u001B[2J\u001B[H" + "─".repeat(110) + "\r\n"
                        + "Claude Code v2.1 · ~/workspace/project · Ready for your next prompt with full viewport redraw\r\n"
                        + "─".repeat(110) + "\r\n> ",
                5_200L);

        StepEvaluation evDuring = det.evaluate(claudeIdle, 5_500L);
        Assert.assertEquals(evDuring.currentState(), ActivityState.IDLE,
                "SIGWINCH redraw on idle agent must NOT enter WORKING");
        Assert.assertNull(evDuring.alert());

        StepEvaluation evAfter = det.evaluate(claudeIdle, 10_000L);
        Assert.assertEquals(evAfter.currentState(), ActivityState.IDLE);
        Assert.assertNull(evAfter.alert(), "Resize redraw must NEVER trigger false TASK_FINISHED");
    }

    @Test
    public void periodicStatusBarClockAndTokenTicksNeverAccumulateIntoFalseTaskFinished() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeIdle = new ProcSnapshot(
                100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        det.seedHistoricalBootstrapBytes(
                "Previous answer completed.\r\n> \r\n? for shortcuts · 12:00:00 · 10.0k tokens".getBytes(StandardCharsets.UTF_8),
                1_000L);
        Assert.assertEquals(det.evaluate(claudeIdle, 3_000L).currentState(), ActivityState.IDLE);

        // 6 periodic status-bar footer ticks spaced 1s apart (>200 cumulative printable chars, zero substantive change)
        for (int i = 1; i <= 6; i++) {
            long ts = 4_000L + (i * 1_000L);
            det.onPtyOutput(
                    "\u001B[3;1H\u001B[2K? for shortcuts · 12:00:0" + i + " · 10." + i + "k tokens · 94% context left",
                    ts);
            StepEvaluation ev = det.evaluate(claudeIdle, ts + 200L);
            Assert.assertEquals(ev.currentState(), ActivityState.IDLE,
                    "Periodic status-bar tick #" + i + " must NOT promote IDLE -> WORKING");
            Assert.assertNull(ev.alert());
        }

        // Wait well past quiet hold -> still IDLE, zero false TASK_FINISHED
        StepEvaluation finalEv = det.evaluate(claudeIdle, 16_000L);
        Assert.assertEquals(finalEv.currentState(), ActivityState.IDLE);
        Assert.assertNull(finalEv.alert());
    }

    @Test
    public void unrecognizedStatusFooterCtrlCHyphenAndRunningTasksKeepAgentWorking() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        // Remote/SSH agent scenario: local /proc sees no local agent (ProcSnapshot.empty), relying on screen chrome
        ProcSnapshot remoteProc = ProcSnapshot.empty(1_000L);

        det.onUserInput("run full audit\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput(
                "\u001B[2J\u001B[HThinking... (ctrl-c to interrupt)\r\n"
                        + "2 running tasks\r\n"
                        + "~/repo (main) · Gemini 2.5 Pro · 12.4k tokens\r\n",
                1_200L);
        StepEvaluation e1 = det.evaluate(remoteProc, 1_500L);
        Assert.assertEquals(e1.currentState(), ActivityState.WORKING);
        Assert.assertNull(e1.alert());

        // 45s silent reasoning pause (> W2 12s TTL) with unrecognized status footer below active chrome
        StepEvaluation e2 = det.evaluate(remoteProc, 46_500L);
        Assert.assertEquals(e2.currentState(), ActivityState.WORKING,
                "Active ctrl-c / running tasks above status footer must stay WORKING past 12s");
        Assert.assertNull(e2.alert(), "Must NOT emit premature TASK_FINISHED");

        // Now work genuinely finishes
        det.onPtyOutput(
                "\u001B[2J\u001B[HAudit complete: 0 issues found.\r\n> \r\n"
                        + "? for shortcuts · ~/repo (main) · Gemini 2.5 Pro · 15.1k tokens\r\n",
                50_000L);
        det.evaluate(remoteProc, 50_500L);
        Assert.assertNull(det.evaluate(remoteProc, 55_999L).alert());
        StepEvaluation eDone = det.evaluate(remoteProc, 56_000L);
        Assert.assertEquals(eDone.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(eDone.alert(), "Genuine completion must emit TASK_FINISHED");
        Assert.assertEquals(eDone.alert().alertKind(), AlertKind.TASK_FINISHED);
    }

    @Test
    public void rapidFlappingTaskFinishedEnforces8sCooldownAndResetsOnUserInput() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeWorking = new ProcSnapshot(
                100L, 200L, "claude", AgentKind.CLAUDE, "claude", 1, "git", false, 1_000L);
        ProcSnapshot claudeIdle = new ProcSnapshot(
                100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        // Turn 1: genuine work -> TASK_FINISHED at t=9_600L (3_600 + 6_000 settle)
        det.onUserInput("build project\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("Building module A...\r\n", 1_500L);
        Assert.assertEquals(det.evaluate(claudeWorking, 2_000L).currentState(), ActivityState.WORKING);
        det.onPtyOutput("Build succeeded.\r\n> ", 3_600L);
        det.evaluate(claudeIdle, 3_800L);
        StepEvaluation fin1 = det.evaluate(claudeIdle, 9_600L);
        Assert.assertEquals(fin1.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin1.alert(), "First genuine TASK_FINISHED must fire");

        // Rapid unprompted second flap finishing at t=17_400L (work=1.5s >= 1.5s, 7.8s < 8s cooldown, no user input)
        det.onPtyOutput("Background re-check...\r\n", 9_700L);
        Assert.assertEquals(det.evaluate(claudeWorking, 9_800L).currentState(), ActivityState.WORKING);
        det.onPtyOutput("Background re-check done.\r\n> ", 11_400L);
        det.evaluate(claudeIdle, 11_400L);
        StepEvaluation fin2 = det.evaluate(claudeIdle, 17_400L);
        Assert.assertEquals(fin2.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNull(fin2.alert(), "Rapid flapping TASK_FINISHED within 8s cooldown must be suppressed");

        // User submits a new prompt at t=18_000L -> resets cooldown -> finishes at t=26_600L -> MUST fire
        det.onUserInput("run tests\r".getBytes(StandardCharsets.UTF_8), 18_000L);
        det.onPtyOutput("Running tests...\r\n", 18_500L);
        Assert.assertEquals(det.evaluate(claudeWorking, 19_000L).currentState(), ActivityState.WORKING);
        det.onPtyOutput("All 42 tests passed.\r\n> ", 20_600L);
        det.evaluate(claudeIdle, 20_700L);
        StepEvaluation fin3 = det.evaluate(claudeIdle, 26_600L);
        Assert.assertEquals(fin3.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin3.alert(), "User-submitted turn must reset cooldown and fire TASK_FINISHED");
        Assert.assertEquals(fin3.alert().alertKind(), AlertKind.TASK_FINISHED);
    }

    @Test
    public void genuineNeedsInputPromptFiresOnceAndDoesNotRefireOnUnchangedScreen() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeIdle = new ProcSnapshot(
                100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        det.onUserInput("deploy\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput(
                "\u001B[2J\u001B[HDo you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\n",
                1_500L);
        StepEvaluation p1 = det.evaluate(claudeIdle, 2_200L);
        Assert.assertEquals(p1.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(p1.alert(), "Genuine interactive prompt must emit NEEDS_INPUT");
        Assert.assertEquals(p1.alert().alertKind(), AlertKind.NEEDS_INPUT);

        // Repeated evaluations on unchanged screen must never re-fire
        StepEvaluation p2 = det.evaluate(claudeIdle, 5_000L);
        Assert.assertEquals(p2.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNull(p2.alert(), "Unchanged NEEDS_INPUT prompt must not re-fire");

        // User answers -> resumes working -> new genuine prompt appears -> fires again
        det.onUserInput("1\r".getBytes(StandardCharsets.UTF_8), 6_000L);
        det.onPtyOutput("\u001B[2J\u001B[HDeploying step 2... (esc to interrupt)\r\n", 6_300L);
        Assert.assertEquals(det.evaluate(claudeIdle, 6_600L).currentState(), ActivityState.WORKING);

        det.onPtyOutput(
                "\u001B[2J\u001B[HDo you want to proceed?\r\n❯ 1. Yes\r\n  2. No\r\n",
                8_000L);
        StepEvaluation p3 = det.evaluate(claudeIdle, 8_700L);
        Assert.assertEquals(p3.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(p3.alert(), "New prompt after resumed work must emit NEEDS_INPUT");
    }
    @Test
    public void agyMultiCommandTurn_20sLlmThinkingPauseBetweenToolsEmitsZeroTaskFinished() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyTool1 = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 1, "mvn", false, 0L);
        ProcSnapshot agyNoChild = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 0, "", false, 0L);
        ProcSnapshot agyTool2 = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 1, "git", false, 0L);

        det.onUserInput("refactor notification detector and run tests\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("\u001B[2J\u001B[HRunning mvn test...\r\n", 1_200L);
        Assert.assertEquals(det.evaluate(agyTool1, 2_000L).currentState(), ActivityState.WORKING);
        Assert.assertEquals(det.evaluate(agyTool1, 5_000L).currentState(), ActivityState.WORKING);

        // Tool #1 exits (activeToolChildCount drops to 0); screen shows command output, NO idle input prompt yet
        det.onPtyOutput("[INFO] Tests run: 39, Failures: 0\r\n[INFO] BUILD SUCCESS\r\n", 6_000L);

        // 20-second silent LLM API round-trip / thinking pause with 0 tool children and quiet PTY
        for (long t = 6_500L; t <= 26_000L; t += 1_000L) {
            StepEvaluation mid = det.evaluate(agyNoChild, t);
            Assert.assertEquals(mid.currentState(), ActivityState.WORKING,
                    "Must remain WORKING during 20s mid-turn LLM thinking pause at t=" + t);
            Assert.assertNull(mid.alert(),
                    "Must emit ZERO TASK_FINISHED alerts mid-turn when tool #1 exits at t=" + t);
        }

        // Tool #2 starts
        det.onPtyOutput("Checking git diff...\r\n", 26_500L);
        StepEvaluation tool2Eval = det.evaluate(agyTool2, 27_000L);
        Assert.assertEquals(tool2Eval.currentState(), ActivityState.WORKING);
        Assert.assertNull(tool2Eval.alert());
        Assert.assertEquals(det.currentTurnId(), 1L, "Tool #2 must remain in the same turn");
    }

    @Test
    public void agyMultiCommandTurn_brief2sIdleLookingGapBetweenSubCommandsEmitsZeroTaskFinished() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyTool = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 1, "bash", false, 0L);
        ProcSnapshot agyNoChild = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 0, "", false, 0L);

        det.onUserInput("apply patch and package\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("Applying patch...\r\n", 1_200L);
        Assert.assertEquals(det.evaluate(agyTool, 2_000L).currentState(), ActivityState.WORKING);
        Assert.assertEquals(det.evaluate(agyTool, 4_000L).currentState(), ActivityState.WORKING);

        // Tool #1 finishes and an idle-looking prompt briefly renders for 2 seconds
        det.onPtyOutput("\u001B[2J\u001B[HPatch applied.\r\n❯ ", 5_000L);
        Assert.assertNull(det.evaluate(agyNoChild, 5_500L).alert());
        Assert.assertNull(det.evaluate(agyNoChild, 7_000L).alert(),
                "2s idle-looking gap MUST NOT trigger premature TASK_FINISHED");

        // Sub-command #2 starts at t=7_100L (resetting settle timer!)
        det.onPtyOutput("\u001B[2J\u001B[HPackaging daemon jar...\r\n", 7_100L);
        StepEvaluation sub2 = det.evaluate(agyTool, 7_500L);
        Assert.assertEquals(sub2.currentState(), ActivityState.WORKING);
        Assert.assertNull(sub2.alert());

        // Even if another 3s idle-looking gap occurs at t=10_000L -> interrupted by new output at t=13_000L -> still ZERO alerts
        det.onPtyOutput("\u001B[2J\u001B[HIntermediate step done.\r\n❯ ", 10_000L);
        Assert.assertNull(det.evaluate(agyNoChild, 13_000L).alert());
        det.onPtyOutput("Finalizing verification...\r\n", 13_100L);
        Assert.assertEquals(det.evaluate(agyNoChild, 14_000L).currentState(), ActivityState.WORKING);
        Assert.assertNull(det.evaluate(agyNoChild, 14_000L).alert());
    }

    @Test
    public void agyActiveTurnIndicators_escToCancelTasksAndSpinnerBlockTaskFinished() {
        ProcSnapshot agyNoChild = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 0, "", false, 0L);

        String[] activeScreensWithBottomPrompt = {
                "Working on step 2\r\n❯ \r\nesc to cancel · 1 task(s)",
                "Working on step 2\r\n❯ \r\n? for shortcuts · 1 task(s) · /tasks",
                "⠋ Running tool: mvn test\r\n❯ ",
                "⠙ Calling mcp_search\r\n> \r\n? for shortcuts",
                "Evaluating patch diff...\r\n❯ \r\nctrl+c to cancel"
        };

        for (int i = 0; i < activeScreensWithBottomPrompt.length; i++) {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("run task\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("\u001B[2J\u001B[H" + activeScreensWithBottomPrompt[i], 1_200L);

            Assert.assertEquals(det.evaluate(agyNoChild, 2_000L).currentState(), ActivityState.WORKING,
                    "Active indicator case " + i + " must be WORKING");
            StepEvaluation later = det.evaluate(agyNoChild, 25_000L);
            Assert.assertEquals(later.currentState(), ActivityState.WORKING,
                    "Active indicator case " + i + " must stay WORKING at t=25s");
            Assert.assertNull(later.alert(),
                    "Active indicator case " + i + " must NEVER fire TASK_FINISHED");
        }
    }

    @Test
    public void agyTrueEndOfTurn_cleanIdlePromptStable6sFiresTaskFinishedExactlyOnce() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyTool = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 1, "mvn", false, 0L);
        ProcSnapshot agyIdle = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 0, "", false, 0L);

        det.onUserInput("fix notifications\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("\u001B[2J\u001B[H⠋ Running tool: mvn test\r\nesc to cancel · 1 task(s)\r\n", 1_200L);
        Assert.assertEquals(det.evaluate(agyTool, 2_000L).currentState(), ActivityState.WORKING);
        Assert.assertEquals(det.evaluate(agyTool, 5_000L).currentState(), ActivityState.WORKING);

        // Agent completes all sub-commands and renders clean idle input prompt + passive shortcuts footer
        det.onPtyOutput(
                "\u001B[2J\u001B[HAll notification upgrades verified and packaged.\r\n"
                        + "❯ Type your message\r\n"
                        + "? for shortcuts auto · Gemini 4 Hydrogen · high\r\n",
                6_000L);

        // First poll observing activeToolChildCount == 0 + clean idle prompt is at t=6_500L;
        // must stay WORKING for the entire 6,000ms settle window (5,999ms -> no alert)
        Assert.assertEquals(det.evaluate(agyIdle, 6_500L).currentState(), ActivityState.WORKING);
        Assert.assertNull(det.evaluate(agyIdle, 9_000L).alert());
        StepEvaluation at5999 = det.evaluate(agyIdle, 12_499L);
        Assert.assertEquals(at5999.currentState(), ActivityState.WORKING);
        Assert.assertNull(at5999.alert(), "5,999ms < AGENT_TURN_END_SETTLE_MS must NOT fire yet");

        // At 6,000ms of continuous stability -> fires TASK_FINISHED EXACTLY ONCE
        StepEvaluation at6000 = det.evaluate(agyIdle, 12_500L);
        Assert.assertEquals(at6000.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(at6000.alert(), "Clean idle prompt stable >= 6s MUST fire TASK_FINISHED");
        Assert.assertEquals(at6000.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertEquals(at6000.alert().turnId(), 1L);
        Assert.assertTrue(at6000.alert().message().contains("All notification upgrades verified and packaged."));

        // Subsequent polls remain silent until a genuinely new turn starts
        for (long t = 13_000L; t <= 45_000L; t += 4_000L) {
            StepEvaluation poll = det.evaluate(agyIdle, t);
            Assert.assertEquals(poll.currentState(), ActivityState.TASK_FINISHED);
            Assert.assertNull(poll.alert(), "Must NOT re-fire TASK_FINISHED on subsequent poll at t=" + t);
        }
    }

    @Test
    public void agyUserOptionProceedPrompt_firesNeedsInputExactlyOnce() {
        ProcSnapshot agyIdle = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 0, "", false, 0L);

        // Case 1: "How would you like to proceed?" + cursor-focused numbered options (`❯ 1. Proceed`)
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("upgrade detector\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("\u001B[2J\u001B[HThinking... (esc to cancel)\r\n", 1_200L);
            Assert.assertEquals(det.evaluate(agyIdle, 1_500L).currentState(), ActivityState.WORKING);

            det.onPtyOutput(
                    "\u001B[2J\u001B[HHow would you like to proceed?\r\n"
                            + "❯ 1. Proceed with full refactor\r\n"
                            + "  2. Apply minimal patch only\r\n"
                            + "esc to cancel",
                    3_000L);
            Assert.assertNull(det.evaluate(agyIdle, 3_599L).alert());
            StepEvaluation ni = det.evaluate(agyIdle, 3_600L);
            Assert.assertEquals(ni.currentState(), ActivityState.NEEDS_INPUT);
            Assert.assertNotNull(ni.alert(), "Option/proceed prompt MUST fire NEEDS_INPUT");
            Assert.assertEquals(ni.alert().alertKind(), AlertKind.NEEDS_INPUT);

            // Must fire EXACTLY ONCE on unchanged screen
            Assert.assertNull(det.evaluate(agyIdle, 5_000L).alert());
            Assert.assertNull(det.evaluate(agyIdle, 12_000L).alert());
        }

        // Case 2: "Allow once / Always allow / Deny" approval selector
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(
                    "Run shell command `mvn test`?\r\n"
                            + "❯ 1. Allow once\r\n"
                            + "  2. Always allow\r\n"
                            + "  3. Deny\r\n",
                    2_000L);
            StepEvaluation ni = det.evaluate(agyIdle, 2_700L);
            Assert.assertEquals(ni.currentState(), ActivityState.NEEDS_INPUT);
            Assert.assertNotNull(ni.alert(), "Allow once / Always allow / Deny MUST fire NEEDS_INPUT");
            Assert.assertEquals(ni.alert().alertKind(), AlertKind.NEEDS_INPUT);
            Assert.assertNull(det.evaluate(agyIdle, 6_000L).alert(), "Must not re-fire NEEDS_INPUT");
        }
    }
}

