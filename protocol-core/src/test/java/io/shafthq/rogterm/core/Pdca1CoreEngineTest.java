package io.shafthq.rogterm.core;

import io.shafthq.rogterm.core.TerminalAgentStateDetector.ActivityState;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AlertKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.StepEvaluation;
import java.nio.charset.StandardCharsets;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * PDCA Cycle 1 comprehensive unit verification suite for {@link TerminalAgentStateDetector}
 * and {@link AnsiTerminalBuffer} covering:
 * <ol>
 *   <li>Always-visible bottom input box trap (spinner / tool card / subagent 14+ lines above {@code ❯}).</li>
 *   <li>Background delegated subagents silent for 90+ seconds -> ZERO {@code TASK_FINISHED}.</li>
 *   <li>{@code NEEDS_INPUT} preempting {@code WORKING} even with {@code esc to cancel} / background spinner visible,
 *       firing once per unique prompt fingerprint.</li>
 *   <li>OSC 133 shell/agent integration ({@code 133;C} start, {@code 133;D} end).</li>
 *   <li>Deterministic {@link HookSignal} fusion ({@code activeSubagents}, {@code turn_complete}, {@code needs_input}).</li>
 *   <li>Clean notification preview extraction stripping box-drawing borders, footers, tokens, and cancel hints.</li>
 * </ol>
 */
public final class Pdca1CoreEngineTest {

    @Test
    public void alwaysVisibleBottomInputBox_spinnerAndToolCard14LinesAboveMustNeverFireTaskFinished() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyProc = new ProcSnapshot(100L, 200L, "agy", AgentKind.AGY, "agy", 0, "", false, 1_000L);

        det.onUserInput("run full audit\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        StringBuilder screen = new StringBuilder();
        screen.append("\u001B[2J\u001B[H");
        screen.append("⠋ Running tool: mvn -o test -pl protocol-core,rog-server\r\n");
        for (int i = 1; i <= 14; i++) {
            screen.append("  output line ").append(i).append(": compiling module chunk\r\n");
        }
        screen.append("╭──────────────────────────────────────────────────╮\r\n");
        screen.append("│ ❯                                                │\r\n");
        screen.append("╰──────────────────────────────────────────────────╯\r\n");
        screen.append("  ? for shortcuts · 91% context left\r\n");
        det.onPtyOutput(screen.toString(), 1_200L);

        StepEvaluation s0 = det.evaluate(agyProc, 1_500L);
        Assert.assertEquals(s0.currentState(), ActivityState.WORKING);
        Assert.assertNull(s0.alert());

        // While the live braille spinner animates 14+ lines above the always-visible input box for 90 seconds:
        char[] spinnerFrames = new char[]{'⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'};
        int frameIdx = 0;
        for (long t = 5_000L; t <= 95_000L; t += 10_000L) {
            char glyph = spinnerFrames[++frameIdx % spinnerFrames.length];
            det.onPtyOutput("\u001B[1;1H" + glyph + " Running tool: mvn -o test -pl protocol-core,rog-server", t - 500L);
            StepEvaluation mid = det.evaluate(agyProc, t);
            Assert.assertEquals(mid.currentState(), ActivityState.WORKING,
                    "Active spinner 14 lines above bottom ❯ input box MUST keep session WORKING at t=" + t);
            Assert.assertNull(mid.alert(), "ZERO TASK_FINISHED allowed while spinner sits 14 lines above ❯");
        }

        // Now the tool finishes and the viewport updates to a clean idle state:
        det.onPtyOutput(
                "\u001B[2J\u001B[H"
                        + "✔ Completed full audit: all 66 tests passed.\r\n"
                        + "╭──────────────────────────────────────────────────╮\r\n"
                        + "│ ❯                                                │\r\n"
                        + "╰──────────────────────────────────────────────────╯\r\n"
                        + "  ? for shortcuts · 89% context left\r\n",
                100_000L);

        Assert.assertNull(det.evaluate(agyProc, 105_999L).alert());
        StepEvaluation fin = det.evaluate(agyProc, 106_000L);
        Assert.assertEquals(fin.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin.alert());
        Assert.assertEquals(fin.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertTrue(fin.alert().message().contains("Completed full audit: all 66 tests passed."));
    }

    @Test
    public void backgroundDelegatedSubagents_silent90sMustStayWorkingWithZeroTaskFinished() {
        String[] subagentStatusLines = new String[]{
                "Status: WAITING_FOR_SUBAGENTS (delegated workers active)",
                "  1 subagent running in background",
                "  2 background tasks running",
                "  2 agent(s) · /tasks",
                "  Delegating to PDCA1-Core-Server-Engine..."
        };

        for (String statusLine : subagentStatusLines) {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            ProcSnapshot claudeProc = new ProcSnapshot(
                    300L, 300L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

            det.onUserInput("delegate parallel audit\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            StringBuilder frame = new StringBuilder("\u001B[2J\u001B[H");
            frame.append(statusLine).append("\r\n");
            for (int i = 1; i <= 12; i++) {
                frame.append("  log detail line ").append(i).append("\r\n");
            }
            frame.append("❯ \r\n");
            frame.append("? for shortcuts · 85% context left\r\n");
            det.onPtyOutput(frame.toString(), 1_200L);

            Assert.assertEquals(det.evaluate(claudeProc, 1_500L).currentState(), ActivityState.WORKING,
                    "Must enter WORKING for: " + statusLine);

            // Silent for 90 full seconds
            for (long t = 10_000L; t <= 92_000L; t += 10_000L) {
                StepEvaluation mid = det.evaluate(claudeProc, t);
                Assert.assertEquals(mid.currentState(), ActivityState.WORKING,
                        "Silent 90s delegated subagent MUST stay WORKING for: " + statusLine + " at t=" + t);
                Assert.assertNull(mid.alert(),
                        "ZERO TASK_FINISHED allowed during 90s silent subagent wait for: " + statusLine);
            }
        }
    }

    @Test
    public void needsInputPreemptsWorkingEvenWithEscToCancelAndBackgroundSpinner_firesOncePerFingerprint() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 28, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyProc = new ProcSnapshot(400L, 400L, "agy", AgentKind.AGY, "agy", 0, "", false, 1_000L);

        det.onUserInput("deploy staging\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("\u001B[2J\u001B[H⠋ Running background subagent...\r\nesc to cancel · 1 task(s)\r\n", 1_100L);
        Assert.assertEquals(det.evaluate(agyProc, 1_300L).currentState(), ActivityState.WORKING);

        // Agent shows an interactive approval picker while background spinner & esc to cancel remain visible!
        det.onPtyOutput(
                "\u001B[2J\u001B[H"
                        + "⠋ Subagent 1 running in background\r\n"
                        + "How would you like to proceed?\r\n"
                        + "❯ Allow once\r\n"
                        + "  Allow for this session\r\n"
                        + "  Always allow\r\n"
                        + "  Deny\r\n"
                        + "Use arrow keys · Enter to select · esc to cancel · 1 task(s)\r\n",
                2_000L);

        // Debounce: at 500ms (< 600ms), must not fire yet
        Assert.assertNull(det.evaluate(agyProc, 2_500L).alert());

        // At 600ms quiescence: MUST preempt WORKING -> NEEDS_INPUT and fire ONCE
        StepEvaluation ni = det.evaluate(agyProc, 2_600L);
        Assert.assertEquals(ni.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(ni.alert(), "Interactive approval menu MUST preempt WORKING");
        Assert.assertEquals(ni.alert().alertKind(), AlertKind.NEEDS_INPUT);
        Assert.assertTrue(ni.alert().message().contains("How would you like to proceed?"));
        Assert.assertFalse(ni.alert().message().contains("esc to cancel"));
        Assert.assertFalse(ni.alert().message().contains("Use arrow keys"));

        // Repeated evaluations & arrow-key cursor move must NOT fire a duplicate NEEDS_INPUT alert
        Assert.assertNull(det.evaluate(agyProc, 4_000L).alert());
        det.onUserInput("\u001B[B".getBytes(StandardCharsets.US_ASCII), 4_500L);
        det.onPtyOutput(
                "\u001B[2J\u001B[H"
                        + "⠋ Subagent 1 running in background\r\n"
                        + "How would you like to proceed?\r\n"
                        + "  Allow once\r\n"
                        + "❯ Allow for this session\r\n"
                        + "  Always allow\r\n"
                        + "  Deny\r\n"
                        + "Use arrow keys · Enter to select · esc to cancel · 1 task(s)\r\n",
                4_550L);
        Assert.assertEquals(det.evaluate(agyProc, 5_300L).currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNull(det.evaluate(agyProc, 5_300L).alert(), "Duplicate NEEDS_INPUT must NOT fire");
    }

    @Test
    public void osc133CommandStartAndEndIntegration_fastTracksCompletionCleanly() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        // PDCA3 F2: OSC 133;C/D shell integration is scoped strictly to plain shells (AgentKind.NONE)
        ProcSnapshot shellProc = new ProcSnapshot(500L, 500L, "bash", AgentKind.NONE, "", 0, "", false, 1_000L);

        // OSC 133;C signals deterministic command start
        det.onPtyOutput("\u001B]133;C\u0007Applying patch to core engine...\r\n", 1_000L);
        Assert.assertNotNull(buf.latestOscShellMark());
        Assert.assertEquals(buf.latestOscShellMark().marker(), 'C');
        Assert.assertEquals(det.evaluate(shellProc, 1_100L).currentState(), ActivityState.WORKING);

        // Silent for 10 seconds while OSC 133;C is active -> MUST stay WORKING
        Assert.assertEquals(det.evaluate(shellProc, 11_000L).currentState(), ActivityState.WORKING);
        Assert.assertNull(det.evaluate(shellProc, 11_000L).alert());

        // OSC 133;D;0 signals deterministic command end
        det.onPtyOutput("Patched 3 files cleanly.\r\n\u001B]133;D;0\u0007$ ", 12_000L);
        Assert.assertEquals(buf.latestOscShellMark().marker(), 'D');
        Assert.assertEquals(buf.latestOscShellMark().exitCode(), 0);

        Assert.assertNull(det.evaluate(shellProc, 12_999L).alert());
        StepEvaluation fin = det.evaluate(shellProc, 13_000L);
        Assert.assertEquals(fin.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin.alert());
        Assert.assertEquals(fin.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertTrue(fin.alert().message().contains("Patched 3 files cleanly."));
    }

    @Test
    public void hookSignalFusion_activeSubagentsBlocksFinish_turnCompleteAndNeedsInputFireCleanly() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(96, 28, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot claudeProc = new ProcSnapshot(600L, 600L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        det.onUserInput("orchestrate 3 subagents\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("\u001B[2J\u001B[HSubagent delegated.\r\n❯ \r\n? for shortcuts\r\n", 1_200L);

        // Even though viewport looks idle and /proc has 0 children, live activeSubagents = 1 hook blocks finish!
        // (Refresh hook heartbeat at 50s so it stays within the 60s crashed-subagent safety override.)
        HookSignal subagentActive = new HookSignal("stop", 1, "Waiting on worker", 2_000L);
        for (long t = 2_000L; t <= 92_000L; t += 10_000L) {
            if (t == 52_000L) {
                subagentActive = new HookSignal("working", 1, "Waiting on worker", 50_000L);
            }
            StepEvaluation mid = det.evaluate(claudeProc, subagentActive, t);
            Assert.assertEquals(mid.currentState(), ActivityState.WORKING,
                    "activeSubagents=1 MUST block TASK_FINISHED at t=" + t);
            Assert.assertNull(mid.alert());
        }

        // Hook signals needs_input -> fires NEEDS_INPUT immediately with clean preview
        HookSignal needsInputHook = new HookSignal(
                "needs_input", 1, "│ Approve git push to main? │ · esc to cancel", 93_000L);
        StepEvaluation ni = det.evaluate(claudeProc, needsInputHook, 93_100L);
        Assert.assertEquals(ni.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(ni.alert());
        Assert.assertEquals(ni.alert().alertKind(), AlertKind.NEEDS_INPUT);
        Assert.assertEquals(ni.alert().message(), "Approve git push to main?");

        // Re-reading the same hook timestamp does NOT emit duplicate NEEDS_INPUT
        Assert.assertNull(det.evaluate(claudeProc, needsInputHook, 93_600L).alert());

        // User approves, subagents finish, hook writes turn_complete with activeSubagents = 0 -> fires TASK_FINISHED once
        det.onUserInput("y\r".getBytes(StandardCharsets.UTF_8), 94_000L);
        HookSignal doneHook = new HookSignal(
                "turn_complete", 0, "│ Deployed release v3.4.0 cleanly │ · ? for shortcuts · 14.2k tokens", 98_000L);
        StepEvaluation fin = det.evaluate(claudeProc, doneHook, 98_100L);
        Assert.assertEquals(fin.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin.alert());
        Assert.assertEquals(fin.alert().alertKind(), AlertKind.TASK_FINISHED);
        Assert.assertEquals(fin.alert().message(), "Deployed release v3.4.0 cleanly");

        // Re-evaluating the exact same hook signal must NOT fire duplicate TASK_FINISHED
        Assert.assertNull(det.evaluate(claudeProc, doneHook, 99_000L).alert());
    }

    @Test
    public void cleanNotificationPreviewExtraction_stripsBoxBordersFootersTokensAndCancelHints() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
        ProcSnapshot agyProc = new ProcSnapshot(700L, 700L, "agy", AgentKind.AGY, "agy", 0, "", false, 1_000L);

        det.onUserInput("summarize\r".getBytes(StandardCharsets.UTF_8), 1_000L);
        det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 1_100L);
        Assert.assertEquals(det.evaluate(agyProc, 1_200L).currentState(), ActivityState.WORKING);

        det.onPtyOutput(
                "\u001B[2J\u001B[H"
                        + "╭────────────────────────────────────────────────────────╮\r\n"
                        + "│ Refactored detector & verified 100% pass rate.         │\r\n"
                        + "╰────────────────────────────────────────────────────────╯\r\n"
                        + "╭────────────────────────────────────────────────────────╮\r\n"
                        + "│ ❯                                                      │\r\n"
                        + "╰────────────────────────────────────────────────────────╯\r\n"
                        + "  ? for shortcuts · 88% context left · 18.4k tokens · $0.12\r\n",
                3_000L);

        StepEvaluation fin = det.evaluate(agyProc, 9_500L);
        Assert.assertEquals(fin.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(fin.alert());
        String msg = fin.alert().message();
        Assert.assertEquals(msg, "Refactored detector & verified 100% pass rate.");
        Assert.assertFalse(msg.contains("│"));
        Assert.assertFalse(msg.contains("╭"));
        Assert.assertFalse(msg.contains("? for shortcuts"));
        Assert.assertFalse(msg.contains("tokens"));
        Assert.assertFalse(msg.contains("esc to cancel"));
    }
}
