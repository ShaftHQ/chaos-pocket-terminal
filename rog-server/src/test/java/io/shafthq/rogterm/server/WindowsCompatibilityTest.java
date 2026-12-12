package io.shafthq.rogterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Cross-platform Windows compatibility regression tests covering:
 * Issue #7 (Windows 11 24H2+ Registry/CIM hardware fallback),
 * Issue #9 (Windows POSIX shell fallback to cmd.exe),
 * Issue #10 (piped cmd.exe fallback CR-only and bracketed-paste normalization), and
 * Issue #13 (live Windows Registry PATH expansion and deduplicating merge).
 */
public final class WindowsCompatibilityTest {

    @Test
    public void windowsShellResolutionFallsBackFromPosixPathsToCmdExe() {
        Assert.assertEquals(PtySessionManager.resolveShellCommand(null, true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("   ", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/bin/bash", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/bin/sh", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/bin/zsh", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/usr/bin/bash", true), List.of("cmd.exe"));
        Assert.assertEquals(
                PtySessionManager.resolveShellCommand("powershell.exe", true),
                List.of("powershell.exe"));
        Assert.assertEquals(
                PtySessionManager.resolveShellCommand("pwsh.exe", true),
                List.of("pwsh.exe"));
        Assert.assertEquals(
                PtySessionManager.resolveShellCommand("/bin/bash", false),
                List.of("/bin/bash", "--login", "-i"));
    }

    @Test
    public void windowsPipeInputStripsBracketedPasteAndNormalizesCrToCrLf() {
        byte[] bracketedAndCr = "\u001B[200~whoami\u001B[201~\r".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(bracketedAndCr), StandardCharsets.UTF_8),
                "whoami\r\n");

        byte[] alreadyCrLf = "dir\r\n".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(alreadyCrLf), StandardCharsets.UTF_8),
                "dir\r\n");

        byte[] bareLf = "echo hi\n".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(bareLf), StandardCharsets.UTF_8),
                "echo hi\n");

        byte[] mixedMultiLine = "\u001B[200~cd C:\\dev\rdir\r\n\u001B[201~\r".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(mixedMultiLine), StandardCharsets.UTF_8),
                "cd C:\\dev\r\ndir\r\n\r\n");
    }

    @Test
    public void windowsRegistryPathMergeExpandsVarsAndDeduplicatesCaseInsensitively() {
        Map<String, String> env = Map.of(
                "SystemRoot", "C:\\Windows",
                "USERPROFILE", "C:\\Users\\Dev");
        String merged = PtySessionManager.mergeWindowsPathEntries(
                "%SystemRoot%\\system32;C:\\Program Files\\Git\\cmd",
                "%USERPROFILE%\\.local\\bin;c:\\windows\\System32;C:\\Tools\\NewSdk",
                "C:\\Program Files\\Git\\cmd;C:\\Legacy",
                env);
        Assert.assertEquals(
                merged,
                "C:\\Windows\\system32;C:\\Program Files\\Git\\cmd;C:\\Users\\Dev\\.local\\bin;C:\\Tools\\NewSdk;C:\\Legacy");
    }

    @Test
    public void windowsRegistryParserExtractsProductAndBoardValuesWithoutWmic() {
        String regOut =
                "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS\r\n"
                        + "    SystemProductName    REG_SZ    Workstation Pro 16\r\n"
                        + "    BaseBoardProduct     REG_SZ    WS-BOARD-X1\r\n";
        Assert.assertEquals(
                RogHardwareGuard.parseWindowsRegQueryValue(regOut, "SystemProductName"),
                "Workstation Pro 16");
        Assert.assertEquals(
                RogHardwareGuard.parseWindowsRegQueryValue(regOut, "BaseBoardProduct"),
                "WS-BOARD-X1");
    }
}
