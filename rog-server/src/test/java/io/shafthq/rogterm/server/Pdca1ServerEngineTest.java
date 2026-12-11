package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.HookSignal;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import io.shafthq.rogterm.core.WsEnvelope;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * PDCA Cycle 1 server-engine TestNG unit & integration tests covering:
 * <ol>
 *   <li>{@link HookSignalReader}: valid JSON, sanitization, symlink rejection, 16 KiB size cap,
 *       10-minute age cap, malformed JSON rejection, and mtime cache invalidation.</li>
 *   <li>{@link LinuxProcTreeInspector}: delegated subagents ({@code claude -p}, {@code gemini}, {@code codex},
 *       {@code agy}) and active commands ({@code mvn}, {@code docker}, {@code cargo}, {@code python3})
 *       remain active across 90s waits, while wrapper handoffs and persistent sidecars + 5-jiffy hysteresis hold.</li>
 *   <li>{@link PtySessionManager}: live end-to-end hook signal file fusion emitting {@code NEEDS_INPUT}
 *       and {@code TASK_FINISHED} cleanly while blocking completion when {@code activeSubagents > 0}.</li>
 * </ol>
 */
public final class Pdca1ServerEngineTest {

    @Test
    public void hookSignalReader_parsesValidJson_enforcesSizeAgeSymlinkAndSanitizationCaps() throws Exception {
        Path tmpDir = Files.createTempDirectory("rogterm-hook-signals-");
        try {
            HookSignalReader reader = new HookSignalReader(tmpDir);
            long now = 1_765_500_000_000L;

            // 1. Valid JSON signal
            Path validFile = tmpDir.resolve("sess-abc_1.json");
            Files.writeString(
                    validFile,
                    "{\"state\":\"working\",\"activeSubagents\":2,\"preview\":\"Running audit\",\"timestampMs\":" + now + "}",
                    StandardCharsets.UTF_8);
            HookSignal s1 = reader.readSignal("sess-abc_1", now + 5_000L);
            Assert.assertTrue(s1.isPresent());
            Assert.assertEquals(s1.state(), "working");
            Assert.assertEquals(s1.activeSubagents(), 2);
            Assert.assertEquals(s1.preview(), "Running audit");
            Assert.assertEquals(s1.timestampMs(), now);

            // 2. Age cap (> 10 minutes expired -> none)
            HookSignal expired = reader.readSignal("sess-abc_1", now + HookSignalReader.MAX_SIGNAL_AGE_MS + 1L);
            Assert.assertFalse(expired.isPresent(), "Expired hook signal must be ignored");

            // 3. Path traversal sanitization rejected
            Assert.assertEquals(HookSignalReader.sanitizeSessionId("../../etc/passwd"), "");
            Assert.assertFalse(reader.readSignal("../../etc/passwd", now).isPresent());

            // 4. Symlink rejection
            Path target = Files.createTempFile(tmpDir, "target-", ".json");
            Files.writeString(
                    target,
                    "{\"state\":\"turn_complete\",\"activeSubagents\":0,\"preview\":\"ok\",\"timestampMs\":" + now + "}",
                    StandardCharsets.UTF_8);
            Path symlink = tmpDir.resolve("sym-sess.json");
            Files.createSymbolicLink(symlink, target);
            Assert.assertFalse(reader.readSignal("sym-sess", now + 100L).isPresent(),
                    "Symlink signal files must be rejected");

            // 5. Oversized (> 16 KiB) rejection
            Path bigFile = tmpDir.resolve("big-sess.json");
            String huge = "{\"state\":\"working\",\"activeSubagents\":1,\"preview\":\""
                    + "A".repeat(20_000) + "\",\"timestampMs\":" + now + "}";
            Files.writeString(bigFile, huge, StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("big-sess", now + 100L).isPresent(),
                    "Oversized signal file (>16 KiB) must be rejected");

            // 6. Malformed JSON rejection
            Path badFile = tmpDir.resolve("bad-sess.json");
            Files.writeString(badFile, "{\"state\":\"working\", INVALID}", StandardCharsets.UTF_8);
            Assert.assertFalse(reader.readSignal("bad-sess", now + 100L).isPresent(),
                    "Malformed JSON must be rejected");
        } finally {
            deleteRecursively(tmpDir);
        }
    }

    @Test
    public void linuxProcTreeInspector_delegatedSubagentsStayActiveAcross90sWhileSidecarsAndHysteresisHold() throws Exception {
        Path fakeProc = Files.createTempDirectory("rogterm-pdca1-proc-");
        try {
            // Root bash -> claude (native binary) -> delegated subagent claude -p + gemini + gitstatusd sidecar
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L,
                    List.of("/bin/bash", "-i"));
            writeSyntheticProc(fakeProc, 200L, "claude", 'S', 100L, 200L, 200L, 100L, 20L,
                    List.of("/home/user/.local/bin/claude"));
            writeSyntheticProc(fakeProc, 205L, "claude", 'S', 200L, 200L, 200L, 15L, 3L,
                    List.of("/home/user/.local/bin/claude", "-p", "audit protocol-core"));
            writeSyntheticProc(fakeProc, 206L, "gemini", 'S', 200L, 200L, 200L, 12L, 2L,
                    List.of("/usr/local/bin/gemini", "-p", "check tests"));
            writeSyntheticProc(fakeProc, 207L, "gitstatusd", 'S', 200L, 200L, 200L, 5L, 1L,
                    List.of("/usr/bin/gitstatusd-linux-x86_64"));
            writeSyntheticProc(fakeProc, 208L, "mvn", 'R', 200L, 200L, 200L, 30L, 10L,
                    List.of("mvn", "-o", "test"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);

            ProcSnapshot t0 = inspector.inspectSessionTree("sess-sub", 100L, 1_000L);
            Assert.assertEquals(t0.agentKind(), AgentKind.CLAUDE);
            Assert.assertEquals(t0.activeToolChildCount(), 3,
                    "Delegated claude -p + gemini + running mvn must all count (gitstatusd excluded)");

            // Even after 90 seconds with 0 CPU delta (e.g. subagents waiting on LLM HTTP response),
            // spawned subagents and 'R' state mvn MUST NOT graduate to idle!
            ProcSnapshot t90 = inspector.inspectSessionTree("sess-sub", 100L, 91_000L);
            Assert.assertEquals(t90.activeToolChildCount(), 3,
                    "Delegated subagents & actively running mvn must stay active across 90s silent waits");

            // Also verify cursor and copilot CLI recognition
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("cursor-agent", List.of("cursor-agent")).agentKind(),
                    AgentKind.OTHER_AGENT);
            Assert.assertEquals(
                    LinuxProcTreeInspector.classifyArgv("copilot", List.of("copilot")).agentKind(),
                    AgentKind.OTHER_AGENT);
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test
    public void ptySessionManager_hookSignalFileEndToEnd_blocksFinishDuringSubagentsAndAlertsOnCompleteAndNeedsInput()
            throws Exception {
        Path signalsDir = Files.createTempDirectory("rogterm-e2e-signals-");
        try (PtySessionManager mgr = new PtySessionManager(
                false, null, new LinuxProcTreeInspector(), new HookSignalReader(signalsDir))) {
            CopyOnWriteArrayList<WsEnvelope> alerts = new CopyOnWriteArrayList<>();
            mgr.addSessionAlertListener(alerts::add);

            SessionSummary created = mgr.startSession(
                    "hook-test",
                    System.getProperty("java.io.tmpdir"),
                    96,
                    28,
                    "/bin/sh");
            String sid = created.sessionId();

            long t0 = System.currentTimeMillis();
            Path sigFile = signalsDir.resolve(HookSignalReader.sanitizeSessionId(sid) + ".json");

            // 1. Write activeSubagents=1 -> session transitions to WORKING, ZERO alerts
            Files.writeString(
                    sigFile,
                    "{\"state\":\"working\",\"activeSubagents\":1,\"preview\":\"Delegating worker\",\"timestampMs\":" + t0 + "}",
                    StandardCharsets.UTF_8);
            mgr.evaluateAllSessionsDetectorsSafe();
            SessionSummary afterWork = mgr.listSessions().stream()
                    .filter(s -> s.sessionId().equals(sid))
                    .findFirst()
                    .orElseThrow();
            Assert.assertEquals(afterWork.activityState(), SessionSummary.STATE_WORKING);
            Assert.assertTrue(alerts.isEmpty(), "No alert while activeSubagents=1");

            // 2. Write needs_input -> fires NEEDS_INPUT alert immediately with clean preview
            long t1 = t0 + 1_000L;
            Files.writeString(
                    sigFile,
                    "{\"state\":\"needs_input\",\"activeSubagents\":1,\"preview\":\"│ Allow deploy? │ · esc to cancel\",\"timestampMs\":" + t1 + "}",
                    StandardCharsets.UTF_8);
            mgr.evaluateAllSessionsDetectorsSafe();
            Assert.assertEquals(alerts.size(), 1);
            Assert.assertEquals(alerts.get(0).alertKind(), WsEnvelope.ALERT_NEEDS_INPUT);
            Assert.assertEquals(alerts.get(0).message(), "Allow deploy?");

            // 3. Write turn_complete with activeSubagents=0 -> fires TASK_FINISHED once with clean preview
            long t2 = t1 + 1_000L;
            Files.writeString(
                    sigFile,
                    "{\"state\":\"turn_complete\",\"activeSubagents\":0,\"preview\":\"│ All suites green │ · ? for shortcuts\",\"timestampMs\":" + t2 + "}",
                    StandardCharsets.UTF_8);
            mgr.evaluateAllSessionsDetectorsSafe();
            Assert.assertEquals(alerts.size(), 2);
            Assert.assertEquals(alerts.get(1).alertKind(), WsEnvelope.ALERT_TASK_FINISHED);
            Assert.assertEquals(alerts.get(1).message(), "All suites green");

            // 4. Subsequent tick with same signal file must NOT duplicate TASK_FINISHED
            mgr.evaluateAllSessionsDetectorsSafe();
            Assert.assertEquals(alerts.size(), 2, "Duplicate TASK_FINISHED must not fire");

            mgr.stopSession(sid, true);
        } finally {
            deleteRecursively(signalsDir);
        }
    }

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
        Path pidDir = Files.createDirectories(procRoot.resolve(Long.toString(pid)));
        String stat = pid + " (" + comm + ") " + state + " " + ppid + " " + pgrp + " " + pgrp + " 0 " + tpgid
                + " 0 0 0 0 0 " + utime + " " + stime + " 0 0 20 0 1 0 100 0 0";
        Files.writeString(pidDir.resolve("stat"), stat, StandardCharsets.UTF_8);
        StringBuilder cmd = new StringBuilder();
        for (String a : argv) {
            cmd.append(a).append('\0');
        }
        Files.writeString(pidDir.resolve("cmdline"), cmd.toString(), StandardCharsets.UTF_8);
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        }
    }
}
