package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.MacNormalizer;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Hybrid Internet + Local Wi-Fi peer admission & Layer-2 ARP MAC verification gate executed on TCP {@code accept()}.
 *
 * <ul>
 *   <li><b>Same-Subnet Local Wi-Fi Fast-Path:</b> Whenever an incoming connection originates from a direct
 *       Layer-2 LAN neighbor (present in {@code /proc/net/arp} or {@code ip neigh} and not the local default
 *       gateway router forwarding WAN packets), its live Layer-2 hardware MAC MUST match
 *       {@link BuildLockConfig#allowedPhoneMacHash()} in constant time.</li>
 *   <li><b>Internet / 5G WAN / Tailscale / Loopback WSS Tunnel:</b> Because Layer-2 Ethernet headers do not
 *       traverse Layer-3 Internet routers, non-L2 WAN peers are rate-limited against DoS scanning and admitted
 *       exclusively into the cryptographic zero-trust handshake (Zero-CA SPKI-Pinned Mutual TLS 1.3 and/or
 *       {@code PinnedEcdhE2eeChannel} forward-secret {@code AES-256-GCM} bound to ROG + Phone MAC/Serial hashes
 *       + Google OIDC RS256 verification). Pass {@code strictLanOnly = true} ({@code --lan-only}) to disable WAN.</li>
 * </ul>
 */
public final class KernelArpMacGate {

    public static final long NEIGHBOR_COMMAND_TIMEOUT_MS = 1_500L;
    private static final int MAX_ATTEMPTS_PER_10S = 15;
    private static final long RATE_WINDOW_MS = 10_000L;

    private final BuildLockConfig config;
    private final Path procNetArpPath;
    private final NeighborCommandRunner neighborCommandRunner;
    private final boolean windowsMode;
    private final boolean strictLanOnly;
    private final ConcurrentHashMap<String, Deque<Long>> rateWindows = new ConcurrentHashMap<>();

    public KernelArpMacGate(BuildLockConfig config) {
        this(config, false);
    }

    public KernelArpMacGate(BuildLockConfig config, boolean strictLanOnly) {
        this(
                config,
                Path.of("/proc/net/arp"),
                KernelArpMacGate::runProcessWithTimeout,
                System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win"),
                strictLanOnly);
    }

    public KernelArpMacGate(
            BuildLockConfig config,
            Path procNetArpPath,
            NeighborCommandRunner neighborCommandRunner,
            boolean windowsMode) {
        // 4-arg test constructor defaults to strict L2 evaluation for unit-test backward compatibility
        this(config, procNetArpPath, neighborCommandRunner, windowsMode, true);
    }

    public KernelArpMacGate(
            BuildLockConfig config,
            Path procNetArpPath,
            NeighborCommandRunner neighborCommandRunner,
            boolean windowsMode,
            boolean strictLanOnly) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.procNetArpPath = Objects.requireNonNull(procNetArpPath, "procNetArpPath must not be null");
        this.neighborCommandRunner = Objects.requireNonNull(
                neighborCommandRunner, "neighborCommandRunner must not be null");
        this.windowsMode = windowsMode;
        this.strictLanOnly = strictLanOnly;
    }

    @FunctionalInterface
    public interface NeighborCommandRunner {
        Optional<String> execute(List<String> argv, long timeoutMillis);
    }

    public sealed interface GateDecision
            permits GateDecision.Allowed, GateDecision.AllowedInternetCryptoBound, GateDecision.Rejected {
        record Allowed(String remoteIp, String normalizedMac) implements GateDecision {
        }

        record AllowedInternetCryptoBound(String remoteIp, String transportKind) implements GateDecision {
        }

        record Rejected(String remoteIp, String reason) implements GateDecision {
        }
    }

    public GateDecision evaluate(InetAddress remoteAddr) {
        if (remoteAddr == null) {
            return new GateDecision.Rejected("<null>", "Null remote InetAddress");
        }
        byte[] ipv4 = extractIpv4Bytes(remoteAddr);
        String ipText = formatIpv4OrHost(ipv4, remoteAddr);

        if (!allowUnderRateLimit(ipText)) {
            return new GateDecision.Rejected(ipText, "Per-IP handshake rate limit exceeded");
        }

        if (ipv4 == null) {
            // Native IPv6 Internet/LAN peer
            if (strictLanOnly) {
                return new GateDecision.Rejected(ipText, "Non-IPv4 peer address rejected in strict LAN mode");
            }
            return new GateDecision.AllowedInternetCryptoBound(ipText, "IPv6-WAN");
        }

        boolean isLoopback127 = (ipv4[0] & 0xFF) == 127;
        if (isLoopback127) {
            if (strictLanOnly && (config.lockedBuild() || !config.devLoopbackMode())) {
                return new GateDecision.Rejected(ipText, "127.0.0.1 loopback rejected in strict LAN locked build");
            }
            if (!strictLanOnly) {
                return new GateDecision.AllowedInternetCryptoBound(ipText, "LOOPBACK-TUNNEL");
            }
        }

        boolean isPrivateLan = isPrivateRfc1918Ipv4(ipv4);
        boolean isTailscaleCgnat = isTailscaleCgnatIpv4(ipv4);

        if (!isPrivateLan && !isLoopback127) {
            if (strictLanOnly) {
                return new GateDecision.Rejected(ipText, "Peer IP outside private RFC1918 LAN subnet ranges");
            }
            return new GateDecision.AllowedInternetCryptoBound(
                    ipText, isTailscaleCgnat ? "TAILSCALE-MESH" : "PUBLIC-INTERNET-WAN");
        }

        // Private RFC1918 (or test loopback): check live Layer-2 ARP neighbor table!
        Optional<String> gatewayIp = !strictLanOnly ? readLinuxDefaultGatewayIpv4() : Optional.empty();
        if (gatewayIp.isPresent() && gatewayIp.get().equals(ipText)) {
            // NAT Hairpin / Router port-forward rewriting source IP to local gateway IP: treat as WAN
            return new GateDecision.AllowedInternetCryptoBound(ipText, "ROUTER-NAT-FORWARD");
        }

        Optional<String> resolvedMac = resolveLivePeerMac(ipText);
        if (resolvedMac.isEmpty()) {
            if (!strictLanOnly) {
                // Routed across L3 VPN/subnet without direct L2 adjacency; require full SPKI+E2EE+OIDC crypto proof
                return new GateDecision.AllowedInternetCryptoBound(ipText, "ROUTED-L3-SUBNET");
            }
            return new GateDecision.Rejected(ipText, "Layer-2 ARP neighbor MAC absent or incomplete");
        }

        // Direct Layer-2 neighbor present on the local Wi-Fi/Ethernet segment!
        // Strictly enforce constant-time phone Wi-Fi MAC hash!
        String normalizedMac = resolvedMac.get();
        boolean hashMatched = LockHashEngine.matchesConstantTime(
                config.installationSaltHex(),
                normalizedMac,
                config.allowedPhoneMacHash());
        if (!hashMatched) {
            return new GateDecision.Rejected(ipText, "Layer-2 ARP MAC failed constant-time phone lock hash");
        }
        return new GateDecision.Allowed(ipText, normalizedMac);
    }

    public String verifyOrThrow(InetAddress remoteAddr) {
        GateDecision decision = evaluate(remoteAddr);
        if (decision instanceof GateDecision.Allowed allowed) {
            return allowed.normalizedMac();
        }
        if (decision instanceof GateDecision.AllowedInternetCryptoBound wan) {
            return "WAN:" + wan.transportKind();
        }
        GateDecision.Rejected rejected = (GateDecision.Rejected) decision;
        throw new SecurityException(
                "KernelArpMacGate dropped peer " + rejected.remoteIp() + ": " + rejected.reason());
    }

    private boolean allowUnderRateLimit(String ipKey) {
        long now = System.currentTimeMillis();
        Deque<Long> q = rateWindows.computeIfAbsent(ipKey, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && (now - q.peekFirst()) > RATE_WINDOW_MS) {
                q.pollFirst();
            }
            if (q.size() >= MAX_ATTEMPTS_PER_10S) {
                return false;
            }
            q.addLast(now);
            return true;
        }
    }

    public static boolean isPrivateRfc1918Ipv4(byte[] ipv4) {
        if (ipv4 == null || ipv4.length != 4) {
            return false;
        }
        int b0 = ipv4[0] & 0xFF;
        int b1 = ipv4[1] & 0xFF;
        if (b0 == 10) return true;
        if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
        return b0 == 192 && b1 == 168;
    }

    public static boolean isTailscaleCgnatIpv4(byte[] ipv4) {
        if (ipv4 == null || ipv4.length != 4) {
            return false;
        }
        int b0 = ipv4[0] & 0xFF;
        int b1 = ipv4[1] & 0xFF;
        // 100.64.0.0/10
        return b0 == 100 && (b1 >= 64 && b1 <= 127);
    }

    private static Optional<String> readLinuxDefaultGatewayIpv4() {
        Path routePath = Path.of("/proc/net/route");
        if (!Files.isReadable(routePath)) {
            return Optional.empty();
        }
        try {
            List<String> lines = Files.readAllLines(routePath, StandardCharsets.UTF_8);
            for (int i = 1; i < lines.size(); i++) {
                String[] parts = lines.get(i).trim().split("\\s+");
                if (parts.length >= 3 && "00000000".equals(parts[1]) && parts[2].length() == 8) {
                    long gwHex = Long.parseLong(parts[2], 16);
                    if (gwHex != 0L) {
                        // /proc/net/route stores IPv4 little-endian on x86_64
                        String ip = (gwHex & 0xFF) + "."
                                + ((gwHex >>> 8) & 0xFF) + "."
                                + ((gwHex >>> 16) & 0xFF) + "."
                                + ((gwHex >>> 24) & 0xFF);
                        return Optional.of(ip);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return Optional.empty();
    }

    private Optional<String> resolveLivePeerMac(String ipv4Text) {
        Optional<String> fromProcArp = lookupInProcNetArp(ipv4Text);
        if (fromProcArp.isPresent()) {
            return fromProcArp;
        }
        if (windowsMode) {
            return lookupViaWindowsArpCommand(ipv4Text);
        }
        return lookupViaLinuxIpNeighCommand(ipv4Text);
    }

    private Optional<String> lookupInProcNetArp(String targetIp) {
        if (!Files.isReadable(procNetArpPath)) {
            return Optional.empty();
        }
        try {
            List<String> lines = Files.readAllLines(procNetArpPath, StandardCharsets.UTF_8);
            for (int i = 1; i < lines.size(); i++) {
                String line = lines.get(i).trim();
                if (line.isEmpty()) continue;
                String[] cols = line.split("\\s+");
                if (cols.length < 4 || !targetIp.equals(cols[0])) continue;
                if ("0x0".equalsIgnoreCase(cols[2])) continue;
                Optional<String> validMac = tryNormalizeValidUnicastMac(cols[3]);
                if (validMac.isPresent()) return validMac;
            }
        } catch (IOException ignored) {
        }
        return Optional.empty();
    }

    private Optional<String> lookupViaLinuxIpNeighCommand(String targetIp) {
        Optional<String> stdout = neighborCommandRunner.execute(
                List.of("ip", "neigh", "show", targetIp), NEIGHBOR_COMMAND_TIMEOUT_MS);
        if (stdout.isEmpty()) return Optional.empty();
        for (String line : stdout.get().split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            String[] tokens = trimmed.split("\\s+");
            if (tokens.length == 0) continue;
            if (tokens[0].contains(".") && !targetIp.equals(tokens[0])) continue;
            for (int i = 0; i < tokens.length - 1; i++) {
                if ("lladdr".equalsIgnoreCase(tokens[i])) {
                    Optional<String> validMac = tryNormalizeValidUnicastMac(tokens[i + 1]);
                    if (validMac.isPresent()) return validMac;
                }
            }
        }
        return Optional.empty();
    }

    private Optional<String> lookupViaWindowsArpCommand(String targetIp) {
        Optional<String> stdout = neighborCommandRunner.execute(
                List.of("arp", "-a", targetIp), NEIGHBOR_COMMAND_TIMEOUT_MS);
        if (stdout.isEmpty()) return Optional.empty();
        for (String line : stdout.get().split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            String[] cols = trimmed.split("\\s+");
            if (cols.length >= 2 && targetIp.equals(cols[0])) {
                Optional<String> validMac = tryNormalizeValidUnicastMac(cols[1]);
                if (validMac.isPresent()) return validMac;
            }
        }
        return Optional.empty();
    }

    private static Optional<String> tryNormalizeValidUnicastMac(String rawCandidate) {
        try {
            String normalized = MacNormalizer.normalize(rawCandidate);
            if (MacNormalizer.isZeroOrBroadcast(normalized)) {
                return Optional.empty();
            }
            return Optional.of(normalized);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static byte[] extractIpv4Bytes(InetAddress addr) {
        if (addr instanceof Inet4Address inet4) {
            return inet4.getAddress();
        }
        if (addr instanceof Inet6Address inet6) {
            byte[] raw = inet6.getAddress();
            if (raw.length == 16) {
                boolean mapped = true;
                for (int i = 0; i < 10; i++) {
                    if (raw[i] != 0) {
                        mapped = false;
                        break;
                    }
                }
                if (mapped && (raw[10] & 0xFF) == 0xFF && (raw[11] & 0xFF) == 0xFF) {
                    return new byte[]{raw[12], raw[13], raw[14], raw[15]};
                }
            }
        }
        return null;
    }

    private static String formatIpv4OrHost(byte[] ipv4, InetAddress fallback) {
        if (ipv4 != null && ipv4.length == 4) {
            return (ipv4[0] & 0xFF) + "."
                    + (ipv4[1] & 0xFF) + "."
                    + (ipv4[2] & 0xFF) + "."
                    + (ipv4[3] & 0xFF);
        }
        return fallback.getHostAddress();
    }

    private static Optional<String> runProcessWithTimeout(List<String> argv, long timeoutMillis) {
        ProcessBuilder pb = new ProcessBuilder(argv);
        pb.redirectErrorStream(true);
        try {
            Process proc = pb.start();
            byte[] out;
            try (InputStream in = proc.getInputStream()) {
                boolean finished = proc.waitFor(timeoutMillis, TimeUnit.MILLISECONDS);
                if (!finished) {
                    proc.destroyForcibly();
                    return Optional.empty();
                }
                out = in.readAllBytes();
            }
            if (proc.exitValue() != 0) return Optional.empty();
            return Optional.of(new String(out, StandardCharsets.UTF_8));
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }
}
