package io.shafthq.rogterm.core;

import io.shafthq.rogterm.core.TerminalAgentStateDetector.ActivityState;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AlertKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.StepEvaluation;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * PDCA Cycle 3 permanent regression tests for {@code ADV2-SRV-05} in {@link TerminalAgentStateDetector}:
 * <ul>
 *   <li>Static markdown bullets ({@code •}, {@code ●}) and prose working verbs above boxed/bare idle prompts
 *       never livelock {@code WORKING} (boxed top-border stop + 12s screen-only {@code W2} TTL).</li>
 *   <li>CSI/SS3 arrow-key navigation ({@code \x1b[A}, {@code \x1b[B}, {@code \x1bOA}, {@code \x1bOB}) and
 *       multi-character free-text typing in {@code NEEDS_INPUT} approval menus never emit duplicate alerts.</li>
 *   <li>Multi-chunk {@code 128 KB} bracketed pastes ({@code \x1b[200~..\x1b[201~}, including escape markers
 *       split across chunk boundaries) suppress {@code hasSubmittedNewline} and premature {@code WORKING -> TASK_FINISHED} alerts.</li>
 * </ul>
 */
public final class Pdca3CoreDetectorVerificationTest {

    @Test
    public void adv2Srv05a_proseWorkingVerbsAboveBoxedAndBareIdlePromptNeverLivelock() {
        ProcSnapshot claudeProc = new ProcSnapshot(
                500L, 500L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);

        // 1. Boxed idle prompt with static prose working verbs ("• Testing...", "● Planning... (2s)") above box
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(90, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("run verification\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", 1_100L);
            Assert.assertEquals(det.evaluate(claudeProc, 1_200L).currentState(), ActivityState.WORKING);

            det.onPtyOutput(
                    "\u001B[2J\u001B[HVerification summary:\r\n"
                            + "• Testing... all 14 suites passed!\r\n"
                            + "● Planning... (2s)\r\n"
                            + "╭──────────────────────────────────────────────╮\r\n"
                            + "│ >                                            │\r\n"
                            + "╰──────────────────────────────────────────────╯\r\n"
                            + "  ? for shortcuts                92% context left",
                    3_000L);

            StepEvaluation evAt3700 = det.evaluate(claudeProc, 3_700L);
            Assert.assertEquals(evAt3700.currentState(), ActivityState.WORKING);

            StepEvaluation evAt6500 = det.evaluate(claudeProc, 6_500L);
            Assert.assertEquals(evAt6500.currentState(), ActivityState.WORKING,
                    "Must still wait for 6s AGENT_TURN_END_SETTLE_MS at 3.5s");
            Assert.assertNull(evAt6500.alert());

            StepEvaluation evAt9500 = det.evaluate(claudeProc, 9_500L);
            Assert.assertEquals(evAt9500.currentState(), ActivityState.TASK_FINISHED,
                    "Static prose verbs above complete boxed idle prompt must finish after 6s settle");
            Assert.assertNotNull(evAt9500.alert(), "TASK_FINISHED alert must fire after 6s settle");
            Assert.assertEquals(evAt9500.alert().alertKind(), AlertKind.TASK_FINISHED);

            StepEvaluation evAt1Hour = det.evaluate(claudeProc, 3_600_000L);
            Assert.assertEquals(evAt1Hour.currentState(), ActivityState.TASK_FINISHED);
            Assert.assertNull(evAt1Hour.alert());
        }

        // 2. Bare idle prompt without box: unbulleted prose "Planning... (2s)" expires cleanly via 12s W2 TTL
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(90, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onUserInput("summarize plan\r".getBytes(StandardCharsets.UTF_8), 1_000L);
            det.onPtyOutput("✻ Thinking...\r\n", 1_100L);
            Assert.assertEquals(det.evaluate(claudeProc, 1_200L).currentState(), ActivityState.WORKING);

            det.onPtyOutput("\u001B[2J\u001B[HPhase breakdown:\r\n  Planning... (2s)\r\n> ", 3_000L);
            // After 12s screen-only W2 TTL + 3s finish quiescence, session MUST exit WORKING cleanly
            StepEvaluation evAfterTtl = det.evaluate(claudeProc, 16_500L);
            Assert.assertEquals(evAfterTtl.currentState(), ActivityState.TASK_FINISHED,
                    "Screen-only W2 working chrome must expire once silent > 12s");
            Assert.assertNotNull(evAfterTtl.alert());
            Assert.assertEquals(evAfterTtl.alert().alertKind(), AlertKind.TASK_FINISHED);
            Assert.assertEquals(det.evaluate(claudeProc, 3_600_000L).currentState(), ActivityState.TASK_FINISHED);
        }

        // 3. Genuine active TUI with `esc to interrupt` redrawing within 12s stays WORKING
        {
            AnsiTerminalBuffer buf = new AnsiTerminalBuffer(90, 28, 64);
            TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);
            det.onPtyOutput(
                    "✻ Compiling... (4s · esc to interrupt)\r\n"
                            + "╭──────────────────────────────────────────────╮\r\n"
                            + "│ >                                            │\r\n"
                            + "╰──────────────────────────────────────────────╯\r\n",
                    1_000L);
            Assert.assertEquals(det.evaluate(claudeProc, 5_000L).currentState(), ActivityState.WORKING);
        }
    }

    @Test
    public void adv2Srv05b_arrowKeyMenuNavigationNeverEmitsDuplicateNeedsInputAlerts() {
        ProcSnapshot claudeProc = new ProcSnapshot(
                501L, 501L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 1_000L);
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);

        det.onPtyOutput(
                "Do you want to proceed?\r\n"
                        + "❯ 1. Yes\r\n"
                        + "  2. No\r\n"
                        + "esc to cancel",
                1_000L);
        StepEvaluation initial = det.evaluate(claudeProc, 1_700L);
        Assert.assertEquals(initial.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNotNull(initial.alert());
        Assert.assertEquals(initial.alert().alertKind(), AlertKind.NEEDS_INPUT);

        // Navigate menu with CSI Down Arrow (\x1b[B), SS3 Up Arrow (\x1bOA), CSI Down Arrow (\x1b[B)
        det.onUserInput("\u001B[B".getBytes(StandardCharsets.US_ASCII), 2_000L);
        Assert.assertEquals(det.currentState(), ActivityState.NEEDS_INPUT,
                "CSI Down Arrow must NOT flip NEEDS_INPUT -> WORKING");
        det.onPtyOutput(
                "\u001B[2J\u001B[HDo you want to proceed?\r\n"
                        + "  1. Yes\r\n"
                        + "❯ 2. No\r\n"
                        + "esc to cancel",
                2_020L);
        StepEvaluation afterDown = det.evaluate(claudeProc, 2_700L);
        Assert.assertEquals(afterDown.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNull(afterDown.alert(), "Menu cursor redraw after Down Arrow must NOT fire duplicate NEEDS_INPUT");

        det.onUserInput("\u001BOA".getBytes(StandardCharsets.US_ASCII), 2_800L);
        Assert.assertEquals(det.currentState(), ActivityState.NEEDS_INPUT,
                "SS3 Up Arrow must NOT flip NEEDS_INPUT -> WORKING");
        StepEvaluation afterUp = det.evaluate(claudeProc, 3_500L);
        Assert.assertEquals(afterUp.currentState(), ActivityState.NEEDS_INPUT);
        Assert.assertNull(afterUp.alert());

        // Multi-character unsubmitted word must not prematurely flip NEEDS_INPUT -> WORKING
        det.onUserInput("yes please".getBytes(StandardCharsets.US_ASCII), 3_600L);
        Assert.assertEquals(det.currentState(), ActivityState.NEEDS_INPUT);

        // Pressing standalone '1' (or Enter) legitimately submits the choice and flips NEEDS_INPUT -> WORKING
        det.onUserInput("1".getBytes(StandardCharsets.US_ASCII), 4_000L);
        Assert.assertEquals(det.currentState(), ActivityState.WORKING);
    }

    @Test
    public void adv2Srv05c_multiChunk128KbBracketedPasteSplitAcrossBoundariesZeroFalseAlerts() {
        ProcSnapshot agyProc = new ProcSnapshot(
                600L, 600L, "agy", AgentKind.AGY, "agy", 0, "", false, 1_000L);
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(100, 30, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(buf);

        StringBuilder pasteBody = new StringBuilder(132 * 1024);
        int lineNum = 0;
        while (pasteBody.length() < 128 * 1024) {
            pasteBody.append("Line ").append(++lineNum)
                    .append(": multi-line architecture specification payload with UTF-8 data and newlines.\n");
        }
        byte[] framedPaste = ("\u001B[200~" + pasteBody + "\u001B[201~").getBytes(StandardCharsets.UTF_8);

        // Deliberately split \x1b[200~ at byte 4 ("\x1b[20" | "0~...") and \x1b[201~ at final-2 ("...\x1b[20" | "1~")
        long ts = 10_000L;
        byte[] splitOpenA = Arrays.copyOfRange(framedPaste, 0, 4);
        det.onUserInput(splitOpenA, ts);

        int offset = 4;
        int tailSplitPoint = framedPaste.length - 2;
        while (offset < tailSplitPoint) {
            int end = Math.min(tailSplitPoint, offset + 4096);
            byte[] chunk = Arrays.copyOfRange(framedPaste, offset, end);
            ts += 75L; // 32 chunks * 75ms = 2,400ms (> AGENT_MIN_WORKING_DURATION_MS = 1,500ms!)
            det.onUserInput(chunk, ts);
            // Simulate TUI echoing pasted lines back onto PTY stdout
            det.onPtyOutput("│ pasted line preview chunk " + offset + "\r\n", ts + 20L);
            StepEvaluation step = det.evaluate(agyProc, ts + 30L);
            Assert.assertEquals(step.currentState(), ActivityState.IDLE,
                    "Session must stay IDLE during multi-chunk 128 KB bracketed paste at offset " + offset);
            Assert.assertNull(step.alert(), "Zero alerts permitted during bracketed paste");
            offset = end;
        }

        // Send closing "1~" split fragment
        ts += 75L;
        det.onUserInput(Arrays.copyOfRange(framedPaste, tailSplitPoint, framedPaste.length), ts);
        det.onPtyOutput("[Pasted text #1 +1520 lines]\r\n", ts + 150L);

        // User pauses for 5 full seconds reviewing pasted prompt before pressing Enter
        StepEvaluation duringReview = det.evaluate(agyProc, ts + 5_000L);
        Assert.assertEquals(duringReview.currentState(), ActivityState.IDLE,
                "Pasted prompt awaiting Enter must NEVER trigger WORKING or TASK_FINISHED");
        Assert.assertNull(duringReview.alert());

        // Now user actually presses Enter outside bracketed paste and agent executes work
        long submitTs = ts + 5_500L;
        det.onUserInput("\r".getBytes(StandardCharsets.US_ASCII), submitTs);
        det.onPtyOutput("✻ Thinking... (esc to interrupt)\r\n", submitTs + 100L);
        Assert.assertEquals(det.evaluate(agyProc, submitTs + 200L).currentState(), ActivityState.WORKING);
        det.onPtyOutput("\u001B[2J\u001B[HCompleted paste analysis.\r\n> ", submitTs + 2_200L);
        StepEvaluation finished = det.evaluate(agyProc, submitTs + 15_500L);
        Assert.assertEquals(finished.currentState(), ActivityState.TASK_FINISHED);
        Assert.assertNotNull(finished.alert());
        Assert.assertEquals(finished.alert().alertKind(), AlertKind.TASK_FINISHED);
    }
}
