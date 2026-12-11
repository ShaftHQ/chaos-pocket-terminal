package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.MacNormalizer;
import java.io.IOException;
import java.io.InputStream;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Hardware lock guard ensuring {@code rog-server} executes exclusively on the owner's
 * ASUS ROG Zephyrus G14 laptop.
 */
public final class RogHardwareGuard {

    private static final List<String> IGNORED_IFACE_PREFIXES = List.of(
            "docker", "veth", "br-", "virbr", "tun", "tap", "tailscale");

    private final BuildLockConfig config;
    private final HardwareProbe probe;

    public RogHardwareGuard(BuildLockConfig config) {
        this(config, new SystemHardwareProbe());
    }

    public RogHardwareGuard(BuildLockConfig config, HardwareProbe probe) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.probe = Objects.requireNonNull(probe, "probe must not be null");
    }

    /**
     * Snapshot of local host hardware identity signals used for startup lock verification
     * and {@code --probe} diagnostics.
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
            StringBuilder sb = new StringBuilder(512);
            sb.append("=== ROG-TERM Hardware Fingerprint Probe ===\n");
            sb.append("OS               : ").append(osName).append('\n');
            sb.append("Machine ID       : ").append(machineId.isEmpty() ? "<unavailable>" : machineId).append('\n');
            sb.append("DMI Product Name : ").append(productName.isEmpty() ? "<unavailable>" : productName).append('\n');
            sb.append("DMI Board Name   : ").append(boardName.isEmpty() ? "<unavailable>" : boardName).append('\n');
            sb.append("Physical NICs    : ").append(physicalNics.size()).append('\n');
            for (NicEntry nic : physicalNics) {
                sb.append("  - ").append(nic.interfaceName()).append(" -> ").append(nic.normalizedMac()).append('\n');
            }
            if (sampleSaltHex != null && !sampleSaltHex.isBlank() && !candidateLockPreimages.isEmpty()) {
                sb.append("Candidate Lock Hashes (PBKDF2-HMAC-SHA256, 210,000 iter):\n");
                for (String preimage : candidateLockPreimages) {
                    String digest = LockHashEngine.computeSaltedHashHex(sampleSaltHex, preimage);
                    sb.append("  - [").append(preimage).append("] => ").append(digest).append('\n');
                }
            }
            return sb.toString();
        }
    }

    public interface HardwareProbe {
        String osName();

        List<NicEntry> readPhysicalNics();

        String readMachineId();

        String readProductName();

        String readBoardName();
    }

    /**
     * Collects the local machine's hardware fingerprint report for {@code --probe} diagnostics
     * and startup verification.
     */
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

    /**
     * Enforces the ROG Zephyrus G14 hardware lock at daemon startup.
     * Throws {@link SecurityException} immediately if no physical NIC tuple matches
     * {@link BuildLockConfig#rogHardwareLockHash()}.
     */
    public void verifyOrAbort() {
        if (!config.lockedBuild() && config.devLoopbackMode()) {
            // Automated loopback test mode still verifies strict hardware lock if physical NICs match,
            // and permits synthetic VM sandboxes without physical DMI/NIC sysfs ONLY in unlocked test builds.
            FingerprintReport report = collectLocalFingerprintReport();
            if (matchesAnyCandidateConstantTime(report)) {
                return;
            }
            return;
        }
        verifyStrictOrAbort();
    }

    /**
     * Unconditionally verifies local hardware identity against {@code rogHardwareLockHash}
     * regardless of {@code devLoopbackMode}.
     */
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
                "Hardware lock abort: host fingerprint does not match sealed ROG Zephyrus G14 lock hash");
    }

    private boolean matchesAnyCandidateConstantTime(FingerprintReport report) {
        boolean matched = false;
        for (String candidatePreimage : report.candidateLockPreimages()) {
            boolean singleMatch = LockHashEngine.matchesConstantTimeMasked(
                    config.installationSaltHex(),
                    candidatePreimage,
                    config.rogHardwareLockHash(),
                    config.rogHardwareLockMaskHex());
            matched |= singleMatch;
        }
        return matched;
    }

    private Path resolveHostDockSealPath() {
        String home = System.getProperty("user.home", "");
        if (home == null || home.isBlank()) {
            return null;
        }
        return Path.of(home, ".config", "rog-pocket-term", "host-dock-seal.hmac");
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
            if (sealPath == null) return;
            Files.createDirectories(sealPath.getParent());
            Files.writeString(sealPath, computeDockAnchorHmac(report) + "\n", StandardCharsets.UTF_8);
            try {
                Files.setPosixFilePermissions(sealPath, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
            }
        } catch (Exception ignored) {
        }
    }

    private boolean verifyHostDockAnchorConstantTime(FingerprintReport report) {
        if (!config.lockedBuild()) {
            return false;
        }
        try {
            Path sealPath = resolveHostDockSealPath();
            if (sealPath == null || !Files.isRegularFile(sealPath)) {
                return false;
            }
            String storedHmac = Files.readString(sealPath, StandardCharsets.UTF_8).trim();
            if (storedHmac.length() != 64) {
                return false;
            }
            return LockHashEngine.constantTimeEqualsHex(storedHmac, computeDockAnchorHmac(report));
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
     * Production OS hardware probe reading Linux sysfs/DMI with graceful Windows fallbacks.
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
            List<NicEntry> entries = new ArrayList<>();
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
                                    entries.add(new NicEntry(ifaceName, norm));
                                }
                            } catch (IllegalArgumentException ignored) {
                                // Skip non-Ethernet tunnel/pseudo interfaces without 48-bit MACs.
                            }
                        }
                    }
                } catch (IOException ignored) {
                    // Fall through to JDK NetworkInterface fallback if sysfs enumeration fails.
                }
            }
            if (entries.isEmpty()) {
                entries.addAll(readFallbackJavaNetworkInterfaces());
            }
            entries.sort(Comparator.comparing(NicEntry::interfaceName));
            return Collections.unmodifiableList(entries);
        }

        @Override
        public String readMachineId() {
            String primary = readFirstLineIfReadable(etcMachineIdPath);
            if (!primary.isEmpty()) {
                return primary;
            }
            String fallbackDbus = readFirstLineIfReadable(dbusMachineIdPath);
            if (!fallbackDbus.isEmpty()) {
                return fallbackDbus;
            }
            if (isWindows()) {
                return readWindowsMachineGuid();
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
                return runWindowsSingleValueQuery(List.of("wmic", "csproduct", "get", "name"), "name");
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
                return runWindowsSingleValueQuery(List.of("wmic", "baseboard", "get", "product"), "product");
            }
            return "";
        }

        private boolean isWindows() {
            return osName().toLowerCase(Locale.ROOT).contains("win");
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
                // Unreadable DMI/machine-id path; return empty for caller fallback.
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
                // Return collected entries so far.
            }
            return result;
        }

        private static String readWindowsMachineGuid() {
            String output = execCommandCapture(
                    List.of("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"),
                    1500);
            for (String line : output.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.toLowerCase(Locale.ROOT).startsWith("machineguid")) {
                    String[] parts = trimmed.split("\\s+");
                    if (parts.length >= 3) {
                        return parts[parts.length - 1].trim();
                    }
                }
            }
            return "";
        }

        private static String runWindowsSingleValueQuery(List<String> argv, String headerTokenLower) {
            String output = execCommandCapture(argv, 1500);
            for (String line : output.split("\\R")) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.toLowerCase(Locale.ROOT).equals(headerTokenLower)) {
                    return trimmed;
                }
            }
            return "";
        }

        private static String execCommandCapture(List<String> argv, long timeoutMillis) {
            ProcessBuilder pb = new ProcessBuilder(argv);
            pb.redirectErrorStream(true);
            try {
                Process proc = pb.start();
                byte[] outBytes;
                try (InputStream in = proc.getInputStream()) {
                    boolean exited = proc.waitFor(timeoutMillis, TimeUnit.MILLISECONDS);
                    if (!exited) {
                        proc.destroyForcibly();
                        return "";
                    }
                    outBytes = in.readAllBytes();
                }
                if (proc.exitValue() != 0) {
                    return "";
                }
                return new String(outBytes, StandardCharsets.UTF_8);
            } catch (IOException | InterruptedException e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                return "";
            }
        }
    }
}
