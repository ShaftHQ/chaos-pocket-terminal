package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.ProcSnapshot;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Deterministic synthetic {@code /proc} verification suite (T10 & T16b) for {@link LinuxProcTreeInspector}.
 */
public final class LinuxProcTreeInspectorTest {

    @Test
    public void syntheticProcTree_parensInComm_interpreters_andMcpSidecarGraduation() throws Exception {
        Path fakeProc = Files.createTempDirectory("rogterm-fake-proc-");
        try {
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L,
                    List.of("/bin/bash", "--login", "-i"));

            writeSyntheticProc(fakeProc, 200L, "node (claude)", 'S', 100L, 200L, 200L, 120L, 30L,
                    List.of("node", "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"));

            writeSyntheticProc(fakeProc, 201L, "node", 'S', 200L, 200L, 200L, 40L, 10L,
                    List.of("node", "/opt/craft-ai-mcp/index.js", "--stdio"));

            writeSyntheticProc(fakeProc, 202L, "node", 'S', 200L, 200L, 200L, 25L, 5L,
                    List.of("node", "/opt/tools/custom-helper.js"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);

            ProcSnapshot snap0 = inspector.inspectSessionTree("sess-1", 100L, 1_000L);
            Assert.assertEquals(snap0.agentKind(), AgentKind.CLAUDE);
            Assert.assertEquals(snap0.agentCommand(), "claude");
            Assert.assertFalse(snap0.manualAltTuiActive());
            Assert.assertEquals(snap0.activeToolChildCount(), 1, "MCP sidecar must be excluded immediately");
            Assert.assertEquals(snap0.activeToolCommand(), "node");

            ProcSnapshot snap14999 = inspector.inspectSessionTree("sess-1", 100L, 15_999L);
            Assert.assertEquals(snap14999.activeToolChildCount(), 1);

            writeSyntheticProc(fakeProc, 203L, "python3", 'R', 200L, 200L, 200L, 4L, 2L,
                    List.of("python3", "build.py", "--release"));

            ProcSnapshot snap15000 = inspector.inspectSessionTree("sess-1", 100L, 16_000L);
            Assert.assertEquals(snap15000.agentKind(), AgentKind.CLAUDE);
            Assert.assertEquals(snap15000.activeToolChildCount(), 1,
                    "custom-helper.js must graduate at 15,000ms leaving only python3 build.py");
            Assert.assertEquals(snap15000.activeToolCommand(), "python3");

            LinuxProcTreeInspector.ClassifiedCommand vimClaude =
                    LinuxProcTreeInspector.classifyArgv("vim", List.of("vim", "CLAUDE.md"));
            Assert.assertEquals(vimClaude.agentKind(), AgentKind.NONE, "vim CLAUDE.md must NOT classify as CLAUDE");
            Assert.assertTrue(vimClaude.manualAltTui());

            LinuxProcTreeInspector.ClassifiedCommand npxCodex =
                    LinuxProcTreeInspector.classifyArgv("node", List.of("npx", "-y", "@openai/codex"));
            Assert.assertEquals(npxCodex.agentKind(), AgentKind.CODEX);
            Assert.assertEquals(npxCodex.normalizedName(), "codex");

            LinuxProcTreeInspector.ClassifiedCommand pyAgy =
                    LinuxProcTreeInspector.classifyArgv("python3.11", List.of("python3.11", "/opt/agy/agy.py"));
            Assert.assertEquals(pyAgy.agentKind(), AgentKind.AGY);
            Assert.assertEquals(pyAgy.normalizedName(), "agy");
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test
    public void procInspector100NodeLatencyBudget() throws Exception {
        Path fakeProc = Files.createTempDirectory("rogterm-bench-proc-");
        try {
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L, List.of("/bin/bash"));
            writeSyntheticProc(fakeProc, 200L, "codex", 'S', 100L, 200L, 200L, 50L, 10L, List.of("codex"));
            for (int i = 1; i <= 98; i++) {
                long pid = 200L + i;
                long ppid = (i <= 10) ? 200L : (200L + (i % 10) + 1);
                writeSyntheticProc(fakeProc, pid, "worker-" + i, 'S', ppid, 200L, 200L, i, 1L,
                        List.of("/usr/bin/git", "status"));
            }

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            for (int w = 0; w < 15; w++) {
                inspector.inspectSessionTree("bench", 100L, 1_000L + w * 10L);
            }
            long[] samplesNs = new long[50];
            for (int i = 0; i < samplesNs.length; i++) {
                long t0 = System.nanoTime();
                ProcSnapshot snap = inspector.inspectSessionTree("bench", 100L, 5_000L + i * 10L);
                samplesNs[i] = System.nanoTime() - t0;
                Assert.assertEquals(snap.agentKind(), AgentKind.CODEX);
                Assert.assertEquals(snap.activeToolChildCount(), 98);
            }
            java.util.Arrays.sort(samplesNs);
            double p50Ms = samplesNs[25] / 1_000_000.0;
            Assert.assertTrue(p50Ms < 25.0, "100-node /proc walk too slow: p50=" + p50Ms + " ms");
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    @Test
    public void pdca2ProcInspectorAdversarialRegressions_mcpFlags_wrappers_selfChild_andSuFallback() throws Exception {
        var cMcp = LinuxProcTreeInspector.classifyArgv(
                "claude", List.of("/home/user/.local/bin/claude", "--mcp-config", "/home/user/.claude/mcp.json"));
        Assert.assertEquals(cMcp.agentKind(), AgentKind.CLAUDE);
        Assert.assertFalse(cMcp.persistentSidecar());

        var cLspPrompt = LinuxProcTreeInspector.classifyArgv(
                "codex", List.of("codex", "fix lsp hover bug"));
        Assert.assertEquals(cLspPrompt.agentKind(), AgentKind.CODEX);
        Assert.assertFalse(cLspPrompt.persistentSidecar());

        var cMvnMcp = LinuxProcTreeInspector.classifyArgv(
                "java", List.of("mvn", "test", "-Dtest=McpServerTest"));
        Assert.assertEquals(cMvnMcp.agentKind(), AgentKind.NONE);
        Assert.assertEquals(cMvnMcp.normalizedName(), "mvn");
        Assert.assertFalse(cMvnMcp.persistentSidecar());

        Assert.assertEquals(
                LinuxProcTreeInspector.classifyArgv("uv", List.of("uv", "tool", "run", "claude")).agentKind(),
                AgentKind.CLAUDE);
        Assert.assertEquals(
                LinuxProcTreeInspector.classifyArgv("pnpm", List.of("pnpm", "dlx", "@anthropic-ai/claude-code")).agentKind(),
                AgentKind.CLAUDE);
        Assert.assertEquals(
                LinuxProcTreeInspector.classifyArgv("node", List.of("npx", "-p", "@openai/codex", "codex")).agentKind(),
                AgentKind.CODEX);
        Assert.assertEquals(
                LinuxProcTreeInspector.classifyArgv("codex-x86_64-un", List.of("/usr/local/bin/codex-x86_64-unknown-linux-musl")).agentKind(),
                AgentKind.CODEX);
        Assert.assertEquals(
                LinuxProcTreeInspector.classifyArgv("node", List.of("/home/user/.nvm/versions/node/v22.0.0/bin/node", "/opt/antigravity-cli/dist/index.js")).agentKind(),
                AgentKind.AGY);

        Path fakeCodex = Files.createTempDirectory("rogterm-pdca2-codex-");
        try {
            writeSyntheticProcWithTaskChildren(fakeCodex, 100L, "bash", 'S', 1L, 100L, 101L, 10L, 1L,
                    List.of("/bin/bash"), List.of(101L), true);
            writeSyntheticProcWithTaskChildren(fakeCodex, 101L, "node", 'S', 100L, 101L, 101L, 5L, 1L,
                    List.of("node", "/usr/lib/node_modules/@openai/codex/bin/codex.js"), List.of(102L), true);
            writeSyntheticProcWithTaskChildren(fakeCodex, 102L, "codex", 'S', 101L, 101L, 101L, 25L, 1L,
                    List.of("/usr/lib/node_modules/@openai/codex/vendor/x86_64-unknown-linux-musl/codex/codex"), List.of(), true);
            ProcSnapshot snap = new LinuxProcTreeInspector(fakeCodex).inspectSessionTree("s-codex", 100L, 1_000L);
            Assert.assertEquals(snap.agentKind(), AgentKind.CODEX);
            Assert.assertEquals(snap.activeToolChildCount(), 0, "Runtime TUI child of same AgentKind must be excluded");
        } finally {
            deleteRecursively(fakeCodex);
        }

        Path fakeSu = Files.createTempDirectory("rogterm-pdca2-su-");
        try {
            writeSyntheticProcWithTaskChildren(fakeSu, 200L, "bash", 'S', 1L, 200L, 202L, 10L, 1L,
                    List.of("/bin/bash"), List.of(201L), true);
            writeSyntheticProcWithTaskChildren(fakeSu, 201L, "su", 'S', 200L, 201L, 202L, 2L, 1L,
                    List.of("su", "-"), List.of(202L), false);
            writeSyntheticProcWithTaskChildren(fakeSu, 202L, "claude", 'S', 201L, 202L, 202L, 40L, 1L,
                    List.of("/home/user/.local/bin/claude"), List.of(), true);
            ProcSnapshot snapSu = new LinuxProcTreeInspector(fakeSu).inspectSessionTree("s-su", 200L, 1_000L);
            Assert.assertEquals(snapSu.agentKind(), AgentKind.CLAUDE);
            Assert.assertEquals(snapSu.foregroundCommand(), "claude");
        } finally {
            deleteRecursively(fakeSu);
        }
    }

    @Test
    public void persistentDaemonsExcludedAndGraduatedSidecarIgnoresHeartbeat() throws Exception {
        for (String daemon : List.of(
                "gitstatusd", "gitstatusd-linux-x86_64", "ssh-agent", "gpg-agent",
                "dbus-daemon", "fswatch", "inotifywait", "copilot-language-server")) {
            var classified = LinuxProcTreeInspector.classifyArgv(daemon, List.of("/usr/bin/" + daemon));
            Assert.assertTrue(classified.persistentSidecar(),
                    "Persistent daemon " + daemon + " must be excluded as sidecar");
        }

        Path fakeProc = Files.createTempDirectory("rogterm-sidecar-hysteresis-");
        try {
            writeSyntheticProc(fakeProc, 100L, "bash", 'S', 1L, 100L, 200L, 10L, 5L, List.of("/bin/bash"));
            writeSyntheticProc(fakeProc, 200L, "claude", 'S', 100L, 200L, 200L, 80L, 10L,
                    List.of("claude"));
            writeSyntheticProc(fakeProc, 201L, "custom-daemon", 'S', 200L, 200L, 200L, 20L, 5L,
                    List.of("/opt/custom-daemon"));

            LinuxProcTreeInspector inspector = new LinuxProcTreeInspector(fakeProc);
            Assert.assertEquals(inspector.inspectSessionTree("s-hyst", 100L, 1_000L).activeToolChildCount(), 1);

            // Graduate after 15,000ms of zero CPU delta
            Assert.assertEquals(inspector.inspectSessionTree("s-hyst", 100L, 16_000L).activeToolChildCount(), 0,
                    "Sleeping sidecar must graduate at 15,000ms");

            // 1-jiffy periodic heartbeat (utime 20 -> 21, delta=1 < 5) must NOT un-graduate it
            writeSyntheticProc(fakeProc, 201L, "custom-daemon", 'S', 200L, 200L, 200L, 21L, 5L,
                    List.of("/opt/custom-daemon"));
            Assert.assertEquals(inspector.inspectSessionTree("s-hyst", 100L, 17_000L).activeToolChildCount(), 0,
                    "1-jiffy periodic heartbeat must NOT un-graduate an idle sidecar");

            // Genuine >= 5-jiffy burst (utime 21 -> 27, delta=6 >= 5) must re-activate it
            writeSyntheticProc(fakeProc, 201L, "custom-daemon", 'R', 200L, 200L, 200L, 27L, 5L,
                    List.of("/opt/custom-daemon"));
            Assert.assertEquals(inspector.inspectSessionTree("s-hyst", 100L, 18_000L).activeToolChildCount(), 1,
                    "Genuine >= 5-jiffy CPU burst must re-activate graduated child");
        } finally {
            deleteRecursively(fakeProc);
        }
    }

    private static void writeSyntheticProcWithTaskChildren(
            Path procRoot,
            long pid,
            String comm,
            char state,
            long ppid,
            long pgrp,
            long tpgid,
            long utime,
            long stime,
            List<String> argv,
            List<Long> children,
            boolean readable) throws IOException {
        writeSyntheticProc(procRoot, pid, comm, state, ppid, pgrp, tpgid, utime, stime, argv);
        Path taskDir = Files.createDirectories(
                procRoot.resolve(Long.toString(pid)).resolve("task").resolve(Long.toString(pid)));
        Path chFile = taskDir.resolve("children");
        StringBuilder sb = new StringBuilder();
        for (Long c : children) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(c);
        }
        Files.writeString(chFile, sb.toString(), StandardCharsets.UTF_8);
        if (!readable) {
            Files.setPosixFilePermissions(
                    chFile, java.nio.file.attribute.PosixFilePermissions.fromString("---------"));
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
}
