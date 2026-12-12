package io.shafthq.rogterm.server;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Cross-OS desktop GUI terminal launcher supporting Linux X11/Wayland, Windows ({@code wt.exe},
 * {@code conhost.exe}, {@code cmd.exe /d /c start} with Session-0 non-interactive guard), and
 * macOS parameterized {@code osascript} {@code on run argv} without shell or AppleScript source
 * interpolation ({@code CWE-78}, {@code CWE-214}, RETRO-CARBON-17).
 */
public final class DesktopTerminalLauncher {

    public static final String MODE_LINUX_X11_WAYLAND = "linux-x11-wayland";
    public static final String MODE_WINDOWS_WT = "windows-wt";
    public static final String MODE_WINDOWS_CONHOST = "windows-conhost";
    public static final String MODE_MACOS_OSASCRIPT = "macos-osascript";
    public static final String MODE_HEADLESS_ONLY = "headless-only";

    public static final String ENV_ATTACH_TOKEN_FILE = "ROG_DESKTOP_ATTACH_TOKEN_FILE";
    public static final String TITLE_SUFFIX = " [Chaos Pocket Terminal]";

    private static final String FORBIDDEN_OVERRIDE_CHARS = ";&|^%!\"'`$<>()\r\n\0";
    private static final Set<PosixFilePermission> SCRIPT_0700 =
            PosixFilePermissions.fromString("rwx------");
    private static final List<String> LINUX_TERMINAL_BINARIES = List.of(
            "gnome-terminal",
            "xfce4-terminal",
            "mate-terminal",
            "konsole",
            "kitty",
            "alacritty",
            "x-terminal-emulator",
            "xterm");

    private DesktopTerminalLauncher() {
    }

    public record DesktopCapabilityProbe(String desktopGuiMode, String detail) {}

    public static String sanitizeWindowTitle(String rawTitle) {
        String base = (rawTitle == null) ? "" : rawTitle;
        if (base.endsWith(TITLE_SUFFIX)) {
            base = base.substring(0, base.length() - TITLE_SUFFIX.length());
        }
        StringBuilder sb = new StringBuilder(base.length());
        boolean prevSpace = true;
        for (int i = 0; i < base.length(); i++) {
            char c = base.charAt(i);
            boolean allowed = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '.'
                    || c == '_'
                    || c == '-'
                    || c == '['
                    || c == ']'
                    || c == ':'
                    || c == '#';
            if (allowed) {
                sb.append(c);
                prevSpace = false;
            } else if (!prevSpace) {
                sb.append(' ');
                prevSpace = true;
            }
        }
        String cleaned = sb.toString().trim();
        int idx = 0;
        while (idx < cleaned.length() && (cleaned.charAt(idx) == '-' || cleaned.charAt(idx) == ' ')) {
            idx++;
        }
        cleaned = cleaned.substring(idx).trim();
        if (cleaned.length() > 72) {
            cleaned = cleaned.substring(0, 72).trim();
        }
        if (cleaned.isEmpty()) {
            cleaned = "Terminal";
        }
        return cleaned + TITLE_SUFFIX;
    }

    public static String validateConfiguredDesktopTerminal(String rawValue) {
        if (rawValue == null || rawValue.isBlank()) {
            return "";
        }
        String trimmed = rawValue.trim();
        if (trimmed.length() > 256) {
            throw new IllegalArgumentException("desktopTerminal override exceeds 256 characters");
        }
        if (trimmed.charAt(0) == '-') {
            throw new IllegalArgumentException("desktopTerminal must not start with '-'");
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < 0x20 || c == 0x7F || FORBIDDEN_OVERRIDE_CHARS.indexOf(c) >= 0) {
                throw new IllegalArgumentException("Forbidden metacharacter in desktopTerminal override");
            }
        }
        String low = trimmed.toLowerCase(Locale.ROOT);
        return switch (low) {
            case "auto", "default" -> "";
            case "headless", "none", "off", "false" -> "headless";
            case "wt", "wt.exe" -> "wt";
            case "conhost", "conhost.exe" -> "conhost";
            case "powershell", "powershell.exe" -> "powershell";
            case "pwsh", "pwsh.exe" -> "pwsh";
            case "terminal", "terminal.app" -> "terminal.app";
            case "iterm", "iterm2", "iterm.app" -> "iterm2";
            default -> trimmed;
        };
    }

    public static DesktopCapabilityProbe probeCapability(
            String configuredDesktopTerminal,
            Map<String, String> env) {
        return probeCapability(configuredDesktopTerminal, null, env);
    }

    public static DesktopCapabilityProbe probeCapability(
            String configuredDesktopTerminal,
            String osNameOverride,
            Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        String norm = validateConfiguredDesktopTerminal(configuredDesktopTerminal);
        if ("headless".equals(norm)) {
            return new DesktopCapabilityProbe(
                    MODE_HEADLESS_ONLY,
                    "Desktop GUI window launch disabled by configuration (headless)");
        }

        boolean syntheticOs = (osNameOverride != null && !osNameOverride.isBlank());
        String osName = syntheticOs ? osNameOverride : System.getProperty("os.name", "");
        String lowOs = osName.toLowerCase(Locale.ROOT);

        if (lowOs.contains("win")) {
            if (isWindowsNonInteractiveSession0(safeEnv)) {
                return new DesktopCapabilityProbe(
                        MODE_HEADLESS_ONLY,
                        "Non-interactive Windows Session 0 service detected");
            }
            if ("conhost".equals(norm) || "powershell".equals(norm) || "pwsh".equals(norm)) {
                return new DesktopCapabilityProbe(
                        MODE_WINDOWS_CONHOST,
                        "Windows Console Host configured (" + norm + ")");
            }
            String wtPath = findWindowsTerminalExecutable(safeEnv);
            if (wtPath != null || (syntheticOs && "wt".equals(norm))) {
                return new DesktopCapabilityProbe(
                        MODE_WINDOWS_WT,
                        "Windows Terminal (wt.exe) ready");
            }
            return new DesktopCapabilityProbe(
                    MODE_WINDOWS_CONHOST,
                    "Windows Console Host (conhost.exe) ready");
        }

        if (lowOs.contains("mac") || lowOs.contains("darwin")) {
            if (isSshOnlyWithoutAqua(safeEnv)) {
                return new DesktopCapabilityProbe(
                        MODE_HEADLESS_ONLY,
                        "macOS SSH session without Aqua GUI session");
            }
            boolean osaOk = syntheticOs || Files.isExecutable(Path.of("/usr/bin/osascript"));
            if (!osaOk) {
                return new DesktopCapabilityProbe(
                        MODE_HEADLESS_ONLY,
                        "/usr/bin/osascript unavailable");
            }
            return new DesktopCapabilityProbe(
                    MODE_MACOS_OSASCRIPT,
                    "macOS osascript GUI launcher ready");
        }

        Map<String, String> effectiveLinuxEnv = syntheticOs
                ? safeEnv
                : mergeLinuxDesktopEnv(safeEnv, discoverLinuxDesktopSessionEnv());
        boolean hasDisplay = hasNonBlank(effectiveLinuxEnv, "DISPLAY")
                || hasNonBlank(effectiveLinuxEnv, "WAYLAND_DISPLAY");
        if (!hasDisplay) {
            return new DesktopCapabilityProbe(
                    MODE_HEADLESS_ONLY,
                    "No active X11 DISPLAY or WAYLAND_DISPLAY detected");
        }
        String pathEnv = effectiveLinuxEnv.get("PATH");
        if (!norm.isEmpty() && isPosixExecutableAvailable(norm, pathEnv)) {
            return new DesktopCapabilityProbe(
                    MODE_LINUX_X11_WAYLAND,
                    "Linux GUI terminal ready (" + norm + ")");
        }
        for (String bin : LINUX_TERMINAL_BINARIES) {
            if (isPosixExecutableAvailable(bin, pathEnv)) {
                return new DesktopCapabilityProbe(
                        MODE_LINUX_X11_WAYLAND,
                        "Linux GUI terminal ready (" + bin + ")");
            }
        }
        return new DesktopCapabilityProbe(
                MODE_HEADLESS_ONLY,
                "Display detected but no supported X11/Wayland terminal emulator found on PATH");
    }

    public static void launchForTmuxSessionAsync(
            String rawTitle,
            String resolvedCwd,
            List<String> tmuxAttachArgv,
            String configuredDesktopTerminal,
            Path tempScriptDir,
            ServerRetrospectiveStore retroStore) {
        Objects.requireNonNull(tmuxAttachArgv, "tmuxAttachArgv must not be null");
        Thread t = new Thread(() -> {
            try {
                launchPosixOrMacInternal(
                        rawTitle,
                        resolvedCwd,
                        tmuxAttachArgv,
                        null,
                        configuredDesktopTerminal,
                        tempScriptDir,
                        retroStore);
            } catch (Exception e) {
                if (retroStore != null) {
                    retroStore.recordWarn(
                            "DESKTOP_GUI",
                            "TMUX_GUI_LAUNCH_FAILED",
                            ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
                }
            }
        }, "rogterm-desktop-gui-launcher");
        t.setDaemon(true);
        t.start();
    }

    public static void launchForMirrorSessionAsync(
            String rawTitle,
            String resolvedCwd,
            DesktopConsoleMirrorServer.AttachGrant grant,
            Path windowsAttachPs1Path,
            Path posixAttachPyPath,
            String configuredDesktopTerminal,
            Path tempScriptDir,
            ServerRetrospectiveStore retroStore) {
        Objects.requireNonNull(grant, "grant must not be null");
        Thread t = new Thread(() -> {
            try {
                String norm = validateConfiguredDesktopTerminal(configuredDesktopTerminal);
                if ("headless".equals(norm)) {
                    return;
                }
                String lowOs = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
                if (lowOs.contains("win")) {
                    launchWindowsMirrorInternal(
                            rawTitle,
                            resolvedCwd,
                            grant,
                            windowsAttachPs1Path,
                            norm,
                            System.getenv(),
                            retroStore);
                    return;
                }
                if (posixAttachPyPath == null) {
                    return;
                }
                String safeTitle = sanitizeWindowTitle(rawTitle);
                List<String> attachArgv = List.of(
                        "python3",
                        "-u",
                        posixAttachPyPath.toString(),
                        Integer.toString(grant.loopbackPort()),
                        safeTitle);
                launchPosixOrMacInternal(
                        rawTitle,
                        resolvedCwd,
                        attachArgv,
                        grant.tokenFile(),
                        norm,
                        tempScriptDir,
                        retroStore);
            } catch (Exception e) {
                if (retroStore != null) {
                    retroStore.recordWarn(
                            "DESKTOP_GUI",
                            "MIRROR_GUI_LAUNCH_FAILED",
                            ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
                }
            }
        }, "rogterm-desktop-gui-launcher");
        t.setDaemon(true);
        t.start();
    }

    static boolean isWindowsNonInteractiveSession0(Map<String, String> env) {
        if (env == null || env.isEmpty()) {
            return false;
        }
        String sessionName = getEnvIgnoreCase(env, "SESSIONNAME");
        if (sessionName != null && "Services".equalsIgnoreCase(sessionName.trim())) {
            return true;
        }
        String user = getEnvIgnoreCase(env, "USERNAME");
        String domain = getEnvIgnoreCase(env, "USERDOMAIN");
        return user != null
                && "SYSTEM".equalsIgnoreCase(user.trim())
                && domain != null
                && "NT AUTHORITY".equalsIgnoreCase(domain.trim());
    }

    static boolean isSshOnlyWithoutAqua(Map<String, String> env) {
        if (env == null || env.isEmpty()) {
            return false;
        }
        boolean isSsh = hasNonBlank(env, "SSH_CONNECTION") || hasNonBlank(env, "SSH_TTY");
        boolean hasAqua = hasNonBlank(env, "TERM_PROGRAM")
                || hasNonBlank(env, "Apple_PubSub_Socket_Render")
                || hasNonBlank(env, "__CFBundleIdentifier");
        return isSsh && !hasAqua;
    }

    static String findWindowsTerminalExecutable(Map<String, String> env) {
        String onPath = findWindowsBinaryOnPath("wt.exe", env);
        if (onPath != null) {
            return onPath;
        }
        String localAppData = getEnvIgnoreCase(env, "LOCALAPPDATA");
        if (localAppData != null && !localAppData.isBlank()) {
            Path candidate = Path.of(localAppData.trim(), "Microsoft", "WindowsApps", "wt.exe");
            if (Files.exists(candidate)) {
                return candidate.toString();
            }
        }
        return null;
    }

    static String findWindowsPowerShellExecutable(Map<String, String> env) {
        String pwsh = findWindowsBinaryOnPath("pwsh.exe", env);
        if (pwsh != null) {
            return pwsh;
        }
        String sysRoot = getEnvIgnoreCase(env, "SystemRoot");
        if (sysRoot != null && !sysRoot.isBlank()) {
            Path sysPs = Path.of(sysRoot.trim(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
            if (Files.exists(sysPs)) {
                return sysPs.toString();
            }
        }
        String psPath = findWindowsBinaryOnPath("powershell.exe", env);
        return (psPath != null) ? psPath : "powershell.exe";
    }

    static List<List<String>> buildWindowsLaunchCandidates(
            String safeTitle,
            String resolvedCwd,
            Path attachPs1Path,
            int port,
            String normalizedOverride,
            Map<String, String> env) {
        Objects.requireNonNull(attachPs1Path, "attachPs1Path must not be null");
        String pwshOnPath = findWindowsBinaryOnPath("pwsh.exe", env);
        String psExe = ("pwsh".equals(normalizedOverride))
                ? (pwshOnPath != null ? pwshOnPath : "pwsh.exe")
                : findWindowsPowerShellExecutable(env);
        String sysRoot = getEnvIgnoreCase(env, "SystemRoot");
        String conhostExe = (sysRoot != null && !sysRoot.isBlank()
                        && Files.exists(Path.of(sysRoot.trim(), "System32", "conhost.exe")))
                ? Path.of(sysRoot.trim(), "System32", "conhost.exe").toString()
                : "conhost.exe";
        String cmdExe = (sysRoot != null && !sysRoot.isBlank()
                        && Files.exists(Path.of(sysRoot.trim(), "System32", "cmd.exe")))
                ? Path.of(sysRoot.trim(), "System32", "cmd.exe").toString()
                : "cmd.exe";

        List<String> psTail = List.of(
                psExe,
                "-NoLogo",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                attachPs1Path.toString(),
                "-Port",
                Integer.toString(port),
                "-Title",
                safeTitle);

        List<List<String>> candidates = new ArrayList<>(4);
        String wtExe = findWindowsTerminalExecutable(env);

        if ("wt".equals(normalizedOverride)) {
            candidates.add(buildWtArgv(wtExe != null ? wtExe : "wt.exe", safeTitle, resolvedCwd, psTail));
        } else if ("conhost".equals(normalizedOverride)
                || "powershell".equals(normalizedOverride)
                || "pwsh".equals(normalizedOverride)) {
            candidates.add(buildConhostArgv(conhostExe, psTail));
        } else if (normalizedOverride != null && !normalizedOverride.isEmpty()) {
            List<String> custom = new ArrayList<>(1 + psTail.size());
            custom.add(normalizedOverride);
            custom.addAll(psTail);
            candidates.add(List.copyOf(custom));
        }

        if (wtExe != null && !"wt".equals(normalizedOverride)) {
            candidates.add(buildWtArgv(wtExe, safeTitle, resolvedCwd, psTail));
        }
        candidates.add(buildConhostArgv(conhostExe, psTail));

        List<String> cmdStart = new ArrayList<>(7 + psTail.size());
        cmdStart.add(cmdExe);
        cmdStart.add("/d");
        cmdStart.add("/c");
        cmdStart.add("start");
        cmdStart.add(safeTitle);
        cmdStart.add("/d");
        cmdStart.add(resolvedCwd);
        cmdStart.addAll(psTail);
        candidates.add(List.copyOf(cmdStart));
        return candidates;
    }

    private static List<String> buildWtArgv(String wtExe, String safeTitle, String resolvedCwd, List<String> psTail) {
        List<String> wt = new ArrayList<>(8 + psTail.size());
        wt.add(wtExe);
        wt.add("-w");
        wt.add("0");
        wt.add("new-tab");
        wt.add("--title");
        wt.add(safeTitle);
        wt.add("-d");
        wt.add(resolvedCwd);
        wt.addAll(psTail);
        return List.copyOf(wt);
    }

    private static List<String> buildConhostArgv(String conhostExe, List<String> psTail) {
        List<String> ch = new ArrayList<>(1 + psTail.size());
        ch.add(conhostExe);
        ch.addAll(psTail);
        return List.copyOf(ch);
    }

    static List<String> buildMacOsOsascriptCommand(boolean useIterm2, Path launcherScriptPath) {
        Objects.requireNonNull(launcherScriptPath, "launcherScriptPath must not be null");
        if (useIterm2) {
            return List.of(
                    "/usr/bin/osascript",
                    "-e", "on run argv",
                    "-e", "tell application \"iTerm\" to create window with default profile command (\"exec \" & quoted form of (item 1 of argv))",
                    "-e", "tell application \"iTerm\" to activate",
                    "-e", "end run",
                    "--",
                    launcherScriptPath.toString());
        }
        return List.of(
                "/usr/bin/osascript",
                "-e", "on run argv",
                "-e", "tell application \"Terminal\" to do script (\"exec \" & quoted form of (item 1 of argv))",
                "-e", "tell application \"Terminal\" to activate",
                "-e", "end run",
                "--",
                launcherScriptPath.toString());
    }

    static Path writeMacOsOneTimeLauncherScript(
            Path tempScriptDir,
            String resolvedCwd,
            List<String> attachArgv,
            Path optionalTokenFile) throws IOException {
        Objects.requireNonNull(tempScriptDir, "tempScriptDir must not be null");
        DesktopConsoleMirrorServer.enforceOwnerOnlyPermissions(tempScriptDir, true);
        Path target = tempScriptDir.resolve("macos-launch-" + UUID.randomUUID() + ".sh")
                .toAbsolutePath()
                .normalize();
        if (Files.isSymbolicLink(target)) {
            throw new SecurityException("Refusing symlink macOS launcher script");
        }

        StringBuilder sh = new StringBuilder(256);
        sh.append("#!/bin/sh\n");
        sh.append("unlink \"$0\" 2>/dev/null || true\n");
        if (optionalTokenFile != null) {
            sh.append("export ")
                    .append(ENV_ATTACH_TOKEN_FILE)
                    .append('=')
                    .append(shSingleQuote(optionalTokenFile.toString()))
                    .append('\n');
        }
        if (resolvedCwd != null && !resolvedCwd.isBlank()) {
            sh.append("cd ").append(shSingleQuote(resolvedCwd)).append(" 2>/dev/null || true\n");
        }
        sh.append("exec");
        for (String arg : attachArgv) {
            sh.append(' ').append(shSingleQuote(arg));
        }
        sh.append('\n');

        boolean posix = tempScriptDir.getFileSystem().supportedFileAttributeViews().contains("posix");
        FileAttribute<?>[] attrs = posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(SCRIPT_0700)}
                : new FileAttribute<?>[0];
        Path tmp = Files.createTempFile(tempScriptDir, ".macos-launch-", ".tmp", attrs);
        try {
            byte[] bytes = sh.toString().getBytes(StandardCharsets.UTF_8);
            try (FileChannel ch = FileChannel.open(
                    tmp,
                    Set.of(StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            if (posix) {
                Files.setPosixFilePermissions(tmp, SCRIPT_0700);
            }
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            if (posix) {
                Files.setPosixFilePermissions(target, SCRIPT_0700);
            }
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
        }
        return target;
    }

    static List<List<String>> buildLinuxLaunchCandidates(
            String safeTitle,
            String resolvedCwd,
            List<String> attachArgv,
            String normalizedOverride,
            String pathEnv) {
        List<List<String>> candidates = new ArrayList<>();
        if (normalizedOverride != null
                && !normalizedOverride.isEmpty()
                && !"headless".equals(normalizedOverride)
                && isPosixExecutableAvailable(normalizedOverride, pathEnv)) {
            candidates.add(buildSingleLinuxTerminalArgv(normalizedOverride, safeTitle, resolvedCwd, attachArgv));
        }
        for (String bin : LINUX_TERMINAL_BINARIES) {
            if (isPosixExecutableAvailable(bin, pathEnv)) {
                candidates.add(buildSingleLinuxTerminalArgv(bin, safeTitle, resolvedCwd, attachArgv));
            }
        }
        return candidates;
    }

    private static List<String> buildSingleLinuxTerminalArgv(
            String bin,
            String safeTitle,
            String resolvedCwd,
            List<String> attachArgv) {
        String baseName = Path.of(bin).getFileName().toString();
        List<String> cmd = new ArrayList<>(6 + attachArgv.size());
        switch (baseName) {
            case "gnome-terminal" -> {
                cmd.add(bin);
                cmd.add("--title=" + safeTitle);
                cmd.add("--working-directory=" + resolvedCwd);
                cmd.add("--");
                cmd.addAll(attachArgv);
            }
            case "xfce4-terminal", "mate-terminal" -> {
                cmd.add(bin);
                cmd.add("--title=" + safeTitle);
                cmd.add("--working-directory=" + resolvedCwd);
                cmd.add("-x");
                cmd.addAll(attachArgv);
            }
            case "konsole" -> {
                cmd.add(bin);
                cmd.add("--workdir");
                cmd.add(resolvedCwd);
                cmd.add("-e");
                cmd.addAll(attachArgv);
            }
            case "kitty" -> {
                cmd.add(bin);
                cmd.add("--title");
                cmd.add(safeTitle);
                cmd.add("--directory");
                cmd.add(resolvedCwd);
                cmd.addAll(attachArgv);
            }
            case "alacritty" -> {
                cmd.add(bin);
                cmd.add("--title");
                cmd.add(safeTitle);
                cmd.add("--working-directory");
                cmd.add(resolvedCwd);
                cmd.add("-e");
                cmd.addAll(attachArgv);
            }
            case "xterm" -> {
                cmd.add(bin);
                cmd.add("-T");
                cmd.add(safeTitle);
                cmd.add("-e");
                cmd.addAll(attachArgv);
            }
            default -> {
                cmd.add(bin);
                cmd.add("-e");
                cmd.addAll(attachArgv);
            }
        }
        return List.copyOf(cmd);
    }

    static void launchWindowsMirrorInternal(
            String rawTitle,
            String resolvedCwd,
            DesktopConsoleMirrorServer.AttachGrant grant,
            Path windowsAttachPs1Path,
            String normalizedOverride,
            Map<String, String> env,
            ServerRetrospectiveStore retroStore) {
        if (isWindowsNonInteractiveSession0(env)) {
            if (retroStore != null) {
                retroStore.recordWarn(
                        "DESKTOP_GUI",
                        "WIN_SESSION0_HEADLESS",
                        "Skipped desktop GUI launch in non-interactive Windows service session");
            }
            return;
        }
        if (windowsAttachPs1Path == null) {
            return;
        }
        String safeTitle = sanitizeWindowTitle(rawTitle);
        List<List<String>> candidates = buildWindowsLaunchCandidates(
                safeTitle,
                resolvedCwd,
                windowsAttachPs1Path,
                grant.loopbackPort(),
                normalizedOverride,
                env);
        for (List<String> cmd : candidates) {
            try {
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(Path.of(resolvedCwd).toFile());
                pb.environment().put(ENV_ATTACH_TOKEN_FILE, grant.tokenFile().toString());
                pb.redirectErrorStream(true);
                Process proc = pb.start();
                boolean exitedQuick = proc.waitFor(600, TimeUnit.MILLISECONDS);
                if (!exitedQuick || proc.exitValue() == 0) {
                    return;
                }
            } catch (Exception ignored) {
            }
        }
        if (retroStore != null) {
            retroStore.recordWarn(
                    "DESKTOP_GUI",
                    "WIN_LAUNCHER_EXHAUSTED",
                    "All Windows desktop terminal candidates failed to start");
        }
    }

    private static void launchPosixOrMacInternal(
            String rawTitle,
            String resolvedCwd,
            List<String> attachArgv,
            Path optionalTokenFile,
            String configuredDesktopTerminal,
            Path tempScriptDir,
            ServerRetrospectiveStore retroStore) throws IOException {
        String norm = validateConfiguredDesktopTerminal(configuredDesktopTerminal);
        if ("headless".equals(norm)) {
            return;
        }
        String safeTitle = sanitizeWindowTitle(rawTitle);
        String lowOs = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);

        if (lowOs.contains("mac") || lowOs.contains("darwin")) {
            if (isSshOnlyWithoutAqua(System.getenv()) || !Files.isExecutable(Path.of("/usr/bin/osascript"))) {
                if (retroStore != null) {
                    retroStore.recordWarn(
                            "DESKTOP_GUI",
                            "MACOS_HEADLESS_SKIP",
                            "Skipped macOS desktop terminal launch (no Aqua GUI or osascript)");
                }
                return;
            }
            Path scriptDir = (tempScriptDir != null)
                    ? tempScriptDir
                    : Path.of(System.getProperty("java.io.tmpdir", "/tmp"));
            Path launcherSh = writeMacOsOneTimeLauncherScript(
                    scriptDir, resolvedCwd, attachArgv, optionalTokenFile);
            boolean useIterm = "iterm2".equals(norm)
                    || (norm.isEmpty() && Files.isDirectory(Path.of("/Applications/iTerm.app")));
            List<Boolean> attempts = useIterm ? List.of(Boolean.TRUE, Boolean.FALSE) : List.of(Boolean.FALSE);
            for (Boolean iterm : attempts) {
                try {
                    ProcessBuilder pb = new ProcessBuilder(buildMacOsOsascriptCommand(iterm, launcherSh));
                    pb.directory(Path.of(resolvedCwd).toFile());
                    pb.redirectErrorStream(true);
                    Process proc = pb.start();
                    if (proc.waitFor(3_000, TimeUnit.MILLISECONDS) && proc.exitValue() == 0) {
                        return;
                    }
                } catch (Exception ignored) {
                }
            }
            try {
                Files.deleteIfExists(launcherSh);
            } catch (IOException ignored) {
            }
            return;
        }

        Map<String, String> guiEnv = discoverLinuxDesktopSessionEnv();
        if (!hasNonBlank(guiEnv, "DISPLAY") && !hasNonBlank(guiEnv, "WAYLAND_DISPLAY")) {
            if (retroStore != null) {
                retroStore.recordWarn(
                        "DESKTOP_GUI",
                        "LINUX_NO_DISPLAY",
                        "Skipped Linux desktop GUI terminal launch (no DISPLAY or WAYLAND_DISPLAY)");
            }
            return;
        }
        List<List<String>> candidates = buildLinuxLaunchCandidates(
                safeTitle,
                resolvedCwd,
                attachArgv,
                norm,
                guiEnv.getOrDefault("PATH", System.getenv("PATH")));
        for (List<String> cmd : candidates) {
            try {
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(Path.of(resolvedCwd).toFile());
                pb.environment().putAll(guiEnv);
                if (optionalTokenFile != null) {
                    pb.environment().put(ENV_ATTACH_TOKEN_FILE, optionalTokenFile.toString());
                }
                pb.redirectErrorStream(true);
                Process proc = pb.start();
                boolean exitedQuick = proc.waitFor(600, TimeUnit.MILLISECONDS);
                if (!exitedQuick || proc.exitValue() == 0) {
                    return;
                }
            } catch (Exception ignored) {
            }
        }
    }

    private static String shSingleQuote(String s) {
        if (s == null || s.isEmpty()) {
            return "''";
        }
        return "'" + s.replace("'", "'\"'\"'") + "'";
    }

    private static Map<String, String> discoverLinuxDesktopSessionEnv() {
        Map<String, String> result = new LinkedHashMap<>();
        Map<String, String> sysEnv = System.getenv();
        for (String key : List.of(
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS",
                "XAUTHORITY",
                "PATH",
                "HOME",
                "USER",
                "LANG",
                "LC_ALL")) {
            String val = sysEnv.get(key);
            if (val != null && !val.isBlank()) {
                result.put(key, val);
            }
        }
        return result;
    }

    private static Map<String, String> mergeLinuxDesktopEnv(
            Map<String, String> base,
            Map<String, String> discovered) {
        Map<String, String> merged = new LinkedHashMap<>();
        if (discovered != null) {
            merged.putAll(discovered);
        }
        if (base != null) {
            merged.putAll(base);
        }
        return merged;
    }

    private static boolean isPosixExecutableAvailable(String binOrPath, String pathEnv) {
        if (binOrPath == null || binOrPath.isBlank()) {
            return false;
        }
        if (binOrPath.indexOf('/') >= 0) {
            return Files.isExecutable(Path.of(binOrPath));
        }
        String effectivePath = (pathEnv == null || pathEnv.isBlank())
                ? "/usr/local/bin:/usr/bin:/bin"
                : pathEnv + ":/usr/local/bin:/usr/bin:/bin";
        for (String dir : effectivePath.split(":")) {
            if (!dir.isEmpty() && Files.isExecutable(Path.of(dir, binOrPath))) {
                return true;
            }
        }
        return false;
    }

    private static String findWindowsBinaryOnPath(String binaryName, Map<String, String> env) {
        String pathVal = getEnvIgnoreCase(env, "PATH");
        if (pathVal == null || pathVal.isBlank()) {
            return null;
        }
        String sep = pathVal.indexOf(';') >= 0 ? ";" : File.pathSeparator;
        for (String dir : pathVal.split(java.util.regex.Pattern.quote(sep))) {
            String trimmed = dir.trim();
            if (!trimmed.isEmpty()) {
                Path candidate = Path.of(trimmed, binaryName);
                if (Files.exists(candidate)) {
                    return candidate.toString();
                }
            }
        }
        return null;
    }

    private static boolean hasNonBlank(Map<String, String> map, String key) {
        if (map == null) {
            return false;
        }
        String v = map.get(key);
        return v != null && !v.isBlank();
    }

    private static String getEnvIgnoreCase(Map<String, String> env, String targetKey) {
        if (env == null) {
            return null;
        }
        String direct = env.get(targetKey);
        if (direct != null) {
            return direct;
        }
        for (Map.Entry<String, String> e : env.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(targetKey)) {
                return e.getValue();
            }
        }
        return null;
    }
}
