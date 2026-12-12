package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.MacNormalizer;
import java.io.IOException;
import java.io.InputStream;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hardware lock guard ensuring {@code rog-server} executes exclusively on the owner's
 * sealed host workstation across Linux, Windows 11 (registry + CIM, zero {@code wmic}), and
 * macOS ({@code Darwin} {@code ioreg} + {@code ifconfig}) with atomic {@code 0600}
 * {@code NOFOLLOW_LINKS} {@code host-dock-seal.hmac} persistence (RETRO-CARBON-12).
 */
public final class RogHardwareGuard {

    /**
     * Canonical 18 virtual/tunnel interface prefixes synchronized 1-to-1 with
     * {@code scripts/rog_phone_fingerprint.py}.
     */
    public static final List<String> IGNORED_IFACE_PREFIXES = List.of(
            "lo",
            "docker",
            "veth",
            "br-",
            "virbr",
            "vmnet",
            "vboxnet",
            "tun",
            "tap",
            "wg",
            "tailscale",
            "zt",
            "podman",
            "cni",
            "utun",
            "awdl",
            "llw",
            "bridge");

    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
    private static final Pattern IOREG_KV_PATTERN =
            Pattern.compile("\"([^\"]+)\"\\s*=\\s*<?\"([^\"]+)\"?>?");
    private static final Pattern IFCONFIG_HEADER_PATTERN =
            Pattern.compile("^([a-zA-Z0-9._-]+):\\s+flags=");
    private static final Pattern IFCONFIG_ETHER_PATTERN =
            Pattern.compile("^\\s*ether\\s+([0-9a-fA-F:]{11,17})\\b");

    private final BuildLockConfig config;
    private final HardwareProbe probe;
    private final Path explicitHostDockSealPath;

    public RogHardwareGuard(BuildLockConfig config) {
        this(config, new SystemHardwareProbe(), null);
    }

    public RogHardwareGuard(BuildLockConfig config, HardwareProbe probe) {
        this(config, probe, null);
    }

    RogHardwareGuard(BuildLockConfig config, HardwareProbe probe, Path explicitHostDockSealPath) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.probe = Objects.requireNonNull(probe, "probe must not be null");
        this.explicitHostDockSealPath = explicitHostDockSealPath;
    }

    /**
     * Snapshot of local host hardware identity signals used for startup lock verification
     * and redacted {@code --probe} diagnostics.
     */
    public record NicEntry(String interfaceName, String normalizedMac) {
        public NicEntry {
            Objects.requireNonNull(interfaceName, "interfaceName must not be null");
            normalizedMac = MacNormalizer.normalize(normalizedMac);
        }
    }

    public record FingerprintReport(
            String osName,
            String machineId,
            String productName,
            String boardName,
            List<NicEntry> physicalNics,
            List<String> candidateLockPreimages) {

        public FingerprintReport {
            osName = (osName == null) ? "" : osName;
            machineId = (machineId == null) ? "" : machineId;
            productName = (productName == null) ? "" : productName;
            boardName = (boardName == null) ? "" : boardName;
            physicalNics = (physicalNics == null) ? List.of() : List.copyOf(physicalNics);
            candidateLockPreimages = (candidateLockPreimages == null)
                    ? List.of()
                    : List.copyOf(candidateLockPreimages);
        }

        public String effectiveBoardProduct() {
            if (!productName.isBlank()) {
                return productName;
            }
            return boardName;
        }

        public String formatDiagnostics(String sampleSaltHex) {
            return formatDiagnostics(sampleSaltHex, LockHashEngine.PBKDF2_ITERATIONS);
        }

        public String formatDiagnostics(String sampleSaltHex, int pbkdf2Iterations) {
            int effIterations = Math.max(
                    LockHashEngine.PBKDF2_MIN_ITERATIONS,
                    Math.min(LockHashEngine.PBKDF2_MAX_ITERATIONS, pbkdf2Iterations));
            StringBuilder sb = new StringBuilder(512);
            sb.append("=== Chaos Pocket Terminal Redacted Hardware Probe ===\n");
            sb.append("OS               : ").append(osName).append('\n');
            sb.append("Machine ID       : ")
                    .append(machineId.isEmpty() ? "<unavailable>" : ("sha256:" + sha256Prefix12(machineId) + " [redacted]"))
                    .append('\n');
            sb.append("Product Anchor   : ")
                    .append(productName.isEmpty() ? "<unavailable>" : ("sha256:" + sha256Prefix12(productName) + " [redacted]"))
                    .append('\n');
            sb.append("Board Anchor     : ")
                    .append(boardName.isEmpty() ? "<unavailable>" : ("sha256:" + sha256Prefix12(boardName) + " [redacted]"))
                    .append('\n');
            sb.append("Physical NICs    : ").append(physicalNics.size()).append('\n');
            for (NicEntry nic : physicalNics) {
                sb.append("  - ").append(nic.interfaceName())
                        .append(" -> mac-sha256:")
                        .append(sha256Prefix12(nic.normalizedMac()))
                        .append(" [redacted]\n");
            }
            if (sampleSaltHex != null && !sampleSaltHex.isBlank() && !candidateLockPreimages.isEmpty()) {
                sb.append("Candidate Lock Hashes (PBKDF2-HMAC-SHA256, ").append(effIterations).append(" iter):\n");
                for (int i = 0; i < candidateLockPreimages.size(); i++) {
                    String nicLabel = (i < physicalNics.size())
                            ? physicalNics.get(i).interfaceName()
                            : ("nic-" + i);
                    String digest = LockHashEngine.computeSaltedHashHex(
                            sampleSaltHex, candidateLockPreimages.get(i), effIterations);
                    sb.append("  - iface=").append(nicLabel).append(" => ").append(digest).append('\n');
                }
            }
            return sb.toString();
        }
    }

    private static String sha256Prefix12(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return LockHashEngine.encodeHexLower(digest).substring(0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public interface HardwareProbe {
        String osName();

        List<NicEntry> readPhysicalNics();

        String readMachineId();

        String readProductName();

        String readBoardName();
    }

    public FingerprintReport collectLocalFingerprintReport() {
        String os = probe.osName();
        String machineId = safeTrim(probe.readMachineId());
        String productName = safeTrim(probe.readProductName());
        String boardName = safeTrim(probe.readBoardName());
        List<NicEntry> nics = probe.readPhysicalNics();

        String boardProduct = !productName.isEmpty() ? productName : boardName;
        List<String> preimages = new ArrayList<>(nics.size());
        if (!machineId.isEmpty() && !boardProduct.isEmpty()) {
            for (NicEntry nic : nics) {
                preimages.add(nic.normalizedMac() + "|" + machineId + "|" + boardProduct);
            }
        }
        return new FingerprintReport(os, machineId, productName, boardName, nics, preimages);
    }

    public void verifyOrAbort() {
        if (!config.lockedBuild() && config.devLoopbackMode()) {
            FingerprintReport report = collectLocalFingerprintReport();
            if (matchesAnyCandidateConstantTime(report)) {
                return;
            }
            return;
        }
        verifyStrictOrAbort();
    }

    public FingerprintReport verifyStrictOrAbort() {
        FingerprintReport report = collectLocalFingerprintReport();
        if (report.machineId().isEmpty()) {
            throw new SecurityException("Hardware lock abort: local machine-id is unavailable");
        }
        if (report.effectiveBoardProduct().isEmpty()) {
            throw new SecurityException("Hardware lock abort: DMI product_name/board_name is unavailable");
        }
        if (report.physicalNics().isEmpty()) {
            throw new SecurityException("Hardware lock abort: no physical NIC MAC addresses detected");
        }
        if (matchesAnyCandidateConstantTime(report)) {
            persistVerifiedHostDockAnchorQuietly(report);
            return report;
        }
        if (verifyHostDockAnchorConstantTime(report)) {
            return report;
        }
        throw new SecurityException(
                "Hardware lock abort: host fingerprint does not match sealed workstation lock hash");
    }

    private boolean matchesAnyCandidateConstantTime(FingerprintReport report) {
        boolean matched = false;
        int iterations = config.pbkdf2Iterations();
        for (String candidatePreimage : report.candidateLockPreimages()) {
            boolean singleMatch = LockHashEngine.matchesConstantTimeMasked(
                    config.installationSaltHex(),
                    candidatePreimage,
                    config.rogHardwareLockHash(),
                    config.rogHardwareLockMaskHex(),
                    iterations);
            matched |= singleMatch;
        }
        return matched;
    }

    private Path resolveHostDockSealPath() {
        if (explicitHostDockSealPath != null) {
            return explicitHostDockSealPath.toAbsolutePath().normalize();
        }
        String home = System.getProperty("user.home", "");
        if (home == null || home.isBlank()) {
            return null;
        }
        return Path.of(home, ".config", "rog-pocket-term", "host-dock-seal.hmac")
                .toAbsolutePath()
                .normalize();
    }

    private String computeDockAnchorHmac(FingerprintReport report) {
        String msg = "ROG_DOCK_ANCHOR_V1|" + report.machineId() + "|" + report.effectiveBoardProduct();
        return LockHashEngine.hmacSha256Hex(LockHashEngine.decodeHex(config.rogHardwareLockHash()), msg);
    }

    private void persistVerifiedHostDockAnchorQuietly(FingerprintReport report) {
        if (!config.lockedBuild()) {
            return;
        }
        try {
            Path sealPath = resolveHostDockSealPath();
            if (sealPath == null) {
                return;
            }
            ServerRetrospectiveStore.writeAtomicOwnerOnlyText(
                    sealPath, computeDockAnchorHmac(report) + "\n");
        } catch (Exception ignored) {
        }
    }

    private boolean verifyHostDockAnchorConstantTime(FingerprintReport report) {
        if (!config.lockedBuild()) {
            return false;
        }
        try {
            Path sealPath = resolveHostDockSealPath();
            if (sealPath == null) {
                return false;
            }
            BuildLockConfig.verifyStrictOwnerOnlyFile(sealPath);
            try (InputStream in = Files.newInputStream(sealPath, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                byte[] raw = in.readNBytes(256);
                String storedHmac = new String(raw, StandardCharsets.UTF_8).trim();
                if (storedHmac.length() != 64) {
                    return false;
                }
                return LockHashEngine.constantTimeEqualsHex(storedHmac, computeDockAnchorHmac(report));
            }
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isIgnoredInterfaceName(String ifaceName) {
        if (ifaceName == null || ifaceName.isBlank()) {
            return true;
        }
        String lower = ifaceName.trim().toLowerCase(Locale.ROOT);
        if ("lo".equals(lower) || lower.startsWith("loopback")) {
            return true;
        }
        for (String prefix : IGNORED_IFACE_PREFIXES) {
            if ("lo".equals(prefix)) {
                if ("lo".equals(lower) || (lower.length() > 2 && lower.startsWith("lo") && Character.isDigit(lower.charAt(2)))) {
                    return true;
                }
                continue;
            }
            if (lower.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static String safeTrim(String value) {
        return (value == null) ? "" : value.trim();
    }

    /**
     * Production OS hardware probe reading Linux sysfs/DMI, Windows 11 BIOS registry + PowerShell
     * CIM fallback (zero deprecated {@code wmic}), and macOS {@code Darwin} {@code ioreg} + {@code ifconfig}.
     */
    public static final class SystemHardwareProbe implements HardwareProbe {

        private final Path sysClassNetDir;
        private final Path etcMachineIdPath;
        private final Path dbusMachineIdPath;
        private final Path dmiProductNamePath;
        private final Path dmiBoardNamePath;

        public SystemHardwareProbe() {
            this(
                    Path.of("/sys/class/net"),
                    Path.of("/etc/machine-id"),
                    Path.of("/var/lib/dbus/machine-id"),
                    Path.of("/sys/devices/virtual/dmi/id/product_name"),
                    Path.of("/sys/devices/virtual/dmi/id/board_name"));
        }

        public SystemHardwareProbe(
                Path sysClassNetDir,
                Path etcMachineIdPath,
                Path dbusMachineIdPath,
                Path dmiProductNamePath,
                Path dmiBoardNamePath) {
            this.sysClassNetDir = Objects.requireNonNull(sysClassNetDir);
            this.etcMachineIdPath = Objects.requireNonNull(etcMachineIdPath);
            this.dbusMachineIdPath = Objects.requireNonNull(dbusMachineIdPath);
            this.dmiProductNamePath = Objects.requireNonNull(dmiProductNamePath);
            this.dmiBoardNamePath = Objects.requireNonNull(dmiBoardNamePath);
        }

        @Override
        public String osName() {
            return System.getProperty("os.name", "Unknown");
        }

        @Override
        public List<NicEntry> readPhysicalNics() {
            Map<String, NicEntry> byName = new LinkedHashMap<>();
            if (Files.isDirectory(sysClassNetDir)) {
                try (DirectoryStream<Path> stream = Files.newDirectoryStream(sysClassNetDir)) {
                    for (Path ifacePath : stream) {
                        String ifaceName = ifacePath.getFileName().toString();
                        if (isIgnoredInterfaceName(ifaceName)) {
                            continue;
                        }
                        Path addrFile = ifacePath.resolve("address");
                        String rawMac = readFirstLineIfReadable(addrFile);
                        if (!rawMac.isEmpty()) {
                            try {
                                String norm = MacNormalizer.normalize(rawMac);
                                if (!MacNormalizer.isZeroOrBroadcast(norm)) {
                                    byName.put(ifaceName, new NicEntry(ifaceName, norm));
                                }
                            } catch (IllegalArgumentException ignored) {
                            }
                        }
                    }
                } catch (IOException ignored) {
                }
            }
            if (byName.isEmpty() && isDarwin()) {
                String ifconfigOut = BoundedProcessRunner
                        .runForSuccessStdout(List.of("ifconfig"), 1_500L)
                        .orElse("");
                for (NicEntry nic : parseMacOsIfconfigNics(ifconfigOut)) {
                    byName.putIfAbsent(nic.interfaceName(), nic);
                }
            }
            if (byName.isEmpty()) {
                for (NicEntry nic : readFallbackJavaNetworkInterfaces()) {
                    byName.putIfAbsent(nic.interfaceName(), nic);
                }
            }
            List<NicEntry> entries = new ArrayList<>(byName.values());
            entries.sort(Comparator.comparing(NicEntry::interfaceName));
            return Collections.unmodifiableList(entries);
        }

        @Override
        public String readMachineId() {
            String primary = readFirstLineIfReadable(etcMachineIdPath);
            if (!primary.isEmpty()) {
                return primary.toLowerCase(Locale.ROOT);
            }
            String fallbackDbus = readFirstLineIfReadable(dbusMachineIdPath);
            if (!fallbackDbus.isEmpty()) {
                return fallbackDbus.toLowerCase(Locale.ROOT);
            }
            if (isWindows()) {
                String guid = queryWindowsRegistryValue(
                        "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "MachineGuid");
                return guid.toLowerCase(Locale.ROOT);
            }
            if (isDarwin()) {
                String ioreg = queryDarwinIoregExpertDevice();
                String uuid = parseDarwinIoregField(ioreg, "IOPlatformUUID");
                return uuid.toLowerCase(Locale.ROOT);
            }
            return "";
        }

        @Override
        public String readProductName() {
            String linuxProduct = readFirstLineIfReadable(dmiProductNamePath);
            if (!linuxProduct.isEmpty()) {
                return linuxProduct;
            }
            if (isWindows()) {
                String fromReg = queryWindowsRegistryValue(
                        "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName");
                if (!fromReg.isEmpty()) {
                    return fromReg;
                }
                return queryPowerShellSingleLine("(Get-CimInstance Win32_ComputerSystemProduct).Name");
            }
            if (isDarwin()) {
                String ioreg = queryDarwinIoregExpertDevice();
                String model = parseDarwinIoregField(ioreg, "model");
                if (!model.isEmpty()) {
                    return model;
                }
                return BoundedProcessRunner
                        .runForSuccessStdout(List.of("sysctl", "-n", "hw.model"), 1_500L)
                        .map(String::trim)
                        .orElse("");
            }
            return "";
        }

        @Override
        public String readBoardName() {
            String linuxBoard = readFirstLineIfReadable(dmiBoardNamePath);
            if (!linuxBoard.isEmpty()) {
                return linuxBoard;
            }
            if (isWindows()) {
                String fromReg = queryWindowsRegistryValue(
                        "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardProduct");
                if (!fromReg.isEmpty()) {
                    return fromReg;
                }
                return queryPowerShellSingleLine("(Get-CimInstance Win32_BaseBoard).Product");
            }
            if (isDarwin()) {
                String ioreg = queryDarwinIoregExpertDevice();
                String boardId = parseDarwinIoregField(ioreg, "board-id");
                if (!boardId.isEmpty()) {
                    return boardId;
                }
                return parseDarwinIoregField(ioreg, "model");
            }
            return "";
        }

        private boolean isWindows() {
            return osName().toLowerCase(Locale.ROOT).contains("win");
        }

        private boolean isDarwin() {
            String low = osName().toLowerCase(Locale.ROOT);
            return low.contains("mac") || low.contains("darwin");
        }

        private static String readFirstLineIfReadable(Path path) {
            try {
                if (!Files.isReadable(path)) {
                    return "";
                }
                List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
                for (String line : lines) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) {
                        return trimmed;
                    }
                }
            } catch (IOException ignored) {
            }
            return "";
        }

        private static List<NicEntry> readFallbackJavaNetworkInterfaces() {
            List<NicEntry> result = new ArrayList<>();
            try {
                Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
                if (ifaces == null) {
                    return result;
                }
                while (ifaces.hasMoreElements()) {
                    NetworkInterface ni = ifaces.nextElement();
                    String name = ni.getName();
                    if (ni.isLoopback() || ni.isVirtual() || ni.isPointToPoint() || isIgnoredInterfaceName(name)) {
                        continue;
                    }
                    byte[] hw = ni.getHardwareAddress();
                    if (hw != null && hw.length == 6) {
                        String norm = MacNormalizer.normalizeBytes(hw);
                        if (!MacNormalizer.isZeroOrBroadcast(norm)) {
                            result.add(new NicEntry(name, norm));
                        }
                    }
                }
            } catch (IOException ignored) {
            }
            return result;
        }

        private static String queryWindowsRegistryValue(String keyPath, String valueName) {
            String out = BoundedProcessRunner
                    .runForSuccessStdout(List.of("reg", "query", keyPath, "/v", valueName), 1_500L)
                    .orElse("");
            return parseWindowsRegQueryValue(out, valueName);
        }

        private static String queryPowerShellSingleLine(String psExpression) {
            String out = BoundedProcessRunner
                    .runForSuccessStdout(
                            List.of("powershell", "-NoProfile", "-NonInteractive", "-Command", psExpression),
                            3_000L)
                    .orElse("");
            for (String line : out.split("\\R")) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty()) {
                    return trimmed;
                }
            }
            return "";
        }

        private static String queryDarwinIoregExpertDevice() {
            return BoundedProcessRunner
                    .runForSuccessStdout(List.of("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"), 2_000L)
                    .orElse("");
        }
    }

    static String parseWindowsRegQueryValue(String regOutput, String valueName) {
        if (regOutput == null || regOutput.isBlank() || valueName == null || valueName.isBlank()) {
            return "";
        }
        String targetLow = valueName.trim().toLowerCase(Locale.ROOT);
        for (String line : regOutput.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String low = trimmed.toLowerCase(Locale.ROOT);
            if (!low.startsWith(targetLow)) {
                continue;
            }
            int regTypeIdx = low.indexOf("reg_");
            if (regTypeIdx <= 0) {
                continue;
            }
            int afterTypeSpace = regTypeIdx;
            while (afterTypeSpace < trimmed.length() && !Character.isWhitespace(trimmed.charAt(afterTypeSpace))) {
                afterTypeSpace++;
            }
            String val = trimmed.substring(afterTypeSpace).trim();
            if (!val.isEmpty()) {
                return val;
            }
        }
        return "";
    }

    static String parseDarwinIoregField(String ioregOutput, String fieldName) {
        if (ioregOutput == null || ioregOutput.isBlank() || fieldName == null || fieldName.isBlank()) {
            return "";
        }
        Matcher m = IOREG_KV_PATTERN.matcher(ioregOutput);
        while (m.find()) {
            if (fieldName.equals(m.group(1))) {
                String val = m.group(2).trim();
                if (!val.isEmpty()) {
                    return val;
                }
            }
        }
        return "";
    }

    static List<NicEntry> parseMacOsIfconfigNics(String ifconfigOutput) {
        if (ifconfigOutput == null || ifconfigOutput.isBlank()) {
            return Collections.emptyList();
        }
        List<NicEntry> result = new ArrayList<>();
        String currentIface = null;
        for (String line : ifconfigOutput.split("\\R")) {
            Matcher hdr = IFCONFIG_HEADER_PATTERN.matcher(line);
            if (hdr.find()) {
                currentIface = hdr.group(1);
                continue;
            }
            if (currentIface == null || isIgnoredInterfaceName(currentIface)) {
                continue;
            }
            Matcher eth = IFCONFIG_ETHER_PATTERN.matcher(line);
            if (eth.find()) {
                try {
                    String norm = MacNormalizer.normalize(eth.group(1));
                    if (!MacNormalizer.isZeroOrBroadcast(norm)) {
                        result.add(new NicEntry(currentIface, norm));
                    }
                } catch (IllegalArgumentException ignored) {
                }
            }
        }
        result.sort(Comparator.comparing(NicEntry::interfaceName));
        return result;
    }
}
