package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.MacNormalizer;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Hybrid Internet + Local Wi-Fi peer admission &amp; Layer-2 ARP/NDP MAC verification gate.
 *
 * <ul>
 *   <li><b>Same-Subnet Local Wi-Fi Fast-Path (IPv4 RFC1918 &amp; IPv6 Link-Local/ULA):</b> Whenever an
 *       incoming connection originates from a direct Layer-2 LAN neighbor (present in {@code /proc/net/arp}
 *       or {@code ip [-6] neigh} on the configured physical interface and not the local default gateway
 *       router forwarding WAN packets), its live Layer-2 hardware MAC MUST match
 *       {@link BuildLockConfig#allowedPhoneMacHash()} in constant time (RETRO-CARBON-11).</li>
 *   <li><b>Internet / WAN / Tailscale / Loopback WSS Tunnel:</b> Non-L2 WAN peers are rate-limited
 *       in a bounded {@code 4,096}-entry window table and admitted exclusively into the cryptographic
 *       zero-trust handshake (Zero-CA SPKI-Pinned Mutual TLS 1.3 and/or {@code PinnedEcdhE2eeChannel}).</li>
 * </ul>
 */
public final class KernelArpMacGate {

    public static final long NEIGHBOR_COMMAND_TIMEOUT_MS = 1_500L;
    public static final int MAX_TRACKED_IPS = 4096;
    public static final int MAX_CACHED_VERIFIED_MACS = 64;
    private static final int MAX_ATTEMPTS_PER_10S = 15;
    private static final long RATE_WINDOW_MS = 10_000L;

    private final BuildLockConfig config;
    private final Path procNetArpPath;
    private final NeighborCommandRunner neighborCommandRunner;
    private final boolean windowsMode;
    private final boolean strictLanOnly;
    private final ConcurrentHashMap<String, Deque<Long>> rateWindows = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Boolean> verifiedMacCache = new ConcurrentHashMap<>();

    public KernelArpMacGate(BuildLockConfig config) {
        this(config, false);
    }

    public KernelArpMacGate(BuildLockConfig config, boolean strictLanOnly) {
        this(
                config,
                Path.of("/proc/net/arp"),
                BoundedProcessRunner::runForSuccessStdout,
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
            return evaluateIpv6Peer(remoteAddr, ipText);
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
        Optional<String> gatewayIp = !strictLanOnly
                ? readLinuxDefaultGatewayIpv4(config.rogNicInterface())
                : Optional.empty();
        if (gatewayIp.isPresent() && gatewayIp.get().equals(ipText)) {
            return new GateDecision.AllowedInternetCryptoBound(ipText, "ROUTER-NAT-FORWARD");
        }

        NeighborLookup lookup = resolveLivePeerNeighbor(ipText);
        if (lookup.wrongInterfaceObserved() && lookup.normalizedMac().isEmpty()) {
            return new GateDecision.Rejected(
                    ipText,
                    "Layer-2 ARP neighbor arrived on non-permitted interface (expected "
                            + config.rogNicInterface() + ")");
        }
        if (lookup.normalizedMac().isEmpty()) {
            if (!strictLanOnly) {
                return new GateDecision.AllowedInternetCryptoBound(ipText, "ROUTED-L3-SUBNET");
            }
            return new GateDecision.Rejected(ipText, "Layer-2 ARP neighbor MAC absent or incomplete");
        }

        String normalizedMac = lookup.normalizedMac().get();
        if (!matchesPhoneMacConstantTimeCached(normalizedMac)) {
            return new GateDecision.Rejected(ipText, "Layer-2 ARP MAC failed constant-time phone lock hash");
        }
        return new GateDecision.Allowed(ipText, normalizedMac);
    }

    private GateDecision evaluateIpv6Peer(InetAddress remoteAddr, String ipText) {
        if (remoteAddr.isLoopbackAddress()) {
            if (strictLanOnly && (config.lockedBuild() || !config.devLoopbackMode())) {
                return new GateDecision.Rejected(ipText, "IPv6 loopback rejected in strict LAN locked build");
            }
            if (!strictLanOnly) {
                return new GateDecision.AllowedInternetCryptoBound(ipText, "LOOPBACK-TUNNEL");
            }
        }
        if (remoteAddr instanceof Inet6Address inet6 && isLocalLanIpv6(inet6)) {
            String cleanIpv6 = stripIpv6ZoneScope(ipText);
            NeighborLookup lookup = lookupViaIpv6NeighLookup(cleanIpv6);
            if (lookup.wrongInterfaceObserved() && lookup.normalizedMac().isEmpty()) {
                return new GateDecision.Rejected(
                        ipText,
                        "Layer-2 IPv6 NDP neighbor arrived on non-permitted interface (expected "
                                + config.rogNicInterface() + ")");
            }
            if (lookup.normalizedMac().isEmpty()) {
                if (inet6.isLinkLocalAddress() || strictLanOnly) {
                    return new GateDecision.Rejected(
                            ipText, "Layer-2 IPv6 NDP neighbor MAC absent or incomplete");
                }
                return new GateDecision.AllowedInternetCryptoBound(ipText, "ROUTED-L3-IPV6-ULA");
            }
            String normalizedMac = lookup.normalizedMac().get();
            if (!matchesPhoneMacConstantTimeCached(normalizedMac)) {
                return new GateDecision.Rejected(
                        ipText, "Layer-2 IPv6 NDP MAC failed constant-time phone lock hash");
            }
            return new GateDecision.Allowed(ipText, normalizedMac);
        }
        if (strictLanOnly) {
            return new GateDecision.Rejected(ipText, "Non-LAN IPv6 peer address rejected in strict LAN mode");
        }
        return new GateDecision.AllowedInternetCryptoBound(ipText, "IPv6-WAN");
    }

    public static boolean isLocalLanIpv6(Inet6Address inet6) {
        if (inet6 == null) {
            return false;
        }
        if (inet6.isLinkLocalAddress() || inet6.isSiteLocalAddress()) {
            return true;
        }
        byte[] raw = inet6.getAddress();
        // RFC 4193 Unique Local IPv6 Unicast Addresses: fc00::/7 (0xfc or 0xfd)
        return raw != null && raw.length == 16 && ((raw[0] & 0xFE) == 0xFC);
    }

    private boolean matchesPhoneMacConstantTimeCached(String normalizedMac) {
        Boolean cached = verifiedMacCache.get(normalizedMac);
        if (cached != null) {
            return cached;
        }
        boolean matched = LockHashEngine.matchesConstantTime(
                config.installationSaltHex(),
                normalizedMac,
                config.allowedPhoneMacHash(),
                config.pbkdf2Iterations());
        if (verifiedMacCache.size() >= MAX_CACHED_VERIFIED_MACS) {
            Iterator<String> it = verifiedMacCache.keySet().iterator();
            if (it.hasNext()) {
                verifiedMacCache.remove(it.next());
            }
        }
        verifiedMacCache.put(normalizedMac, matched);
        return matched;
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
        Deque<Long> q = rateWindows.get(ipKey);
        if (q == null) {
            if (rateWindows.size() >= MAX_TRACKED_IPS) {
                pruneExpiredRateWindows(now);
                if (rateWindows.size() >= MAX_TRACKED_IPS && !rateWindows.containsKey(ipKey)) {
                    return false;
                }
            }
            q = rateWindows.computeIfAbsent(ipKey, k -> new ArrayDeque<>());
        }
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

    private void pruneExpiredRateWindows(long now) {
        for (Map.Entry<String, Deque<Long>> entry : rateWindows.entrySet()) {
            Deque<Long> q = entry.getValue();
            boolean empty;
            synchronized (q) {
                while (!q.isEmpty() && (now - q.peekFirst()) > RATE_WINDOW_MS) {
                    q.pollFirst();
                }
                empty = q.isEmpty();
            }
            if (empty) {
                rateWindows.remove(entry.getKey(), q);
            }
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

    private static Optional<String> readLinuxDefaultGatewayIpv4(String preferredIface) {
        Path routePath = Path.of("/proc/net/route");
        if (!Files.isReadable(routePath)) {
            return Optional.empty();
        }
        try {
            List<String> lines = Files.readAllLines(routePath, StandardCharsets.UTF_8);
            return parseLinuxDefaultGatewayFromRouteLines(lines, preferredIface);
        } catch (Exception ignored) {
            return Optional.empty();
        }
    }

    static Optional<String> parseLinuxDefaultGatewayFromRouteLines(List<String> lines, String preferredIface) {
        if (lines == null || lines.size() <= 1) {
            return Optional.empty();
        }
        record RouteCandidate(String iface, String gatewayIp, long metric) {}
        List<RouteCandidate> candidates = new ArrayList<>(4);
        String requiredIface = (preferredIface == null) ? "" : preferredIface.trim();

        for (int i = 1; i < lines.size(); i++) {
            String trimmed = lines.get(i).trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] parts = trimmed.split("\\s+");
            if (parts.length < 3 || !"00000000".equals(parts[1]) || parts[2].length() != 8) {
                continue;
            }
            if (!requiredIface.isEmpty() && !requiredIface.equalsIgnoreCase(parts[0])) {
                continue;
            }
            try {
                long gwHex = Long.parseLong(parts[2], 16);
                if (gwHex == 0L) {
                    continue;
                }
                long metric = 0L;
                if (parts.length >= 7) {
                    try {
                        metric = Long.parseLong(parts[6]);
                    } catch (NumberFormatException ignored) {
                        metric = Long.MAX_VALUE / 2;
                    }
                }
                String ip = (gwHex & 0xFF) + "."
                        + ((gwHex >>> 8) & 0xFF) + "."
                        + ((gwHex >>> 16) & 0xFF) + "."
                        + ((gwHex >>> 24) & 0xFF);
                candidates.add(new RouteCandidate(parts[0], ip, metric));
            } catch (NumberFormatException ignored) {
            }
        }
        if (candidates.isEmpty()) {
            return Optional.empty();
        }
        candidates.sort(Comparator.comparingLong(RouteCandidate::metric));
        return Optional.of(candidates.get(0).gatewayIp());
    }

    record NeighborLookup(Optional<String> normalizedMac, boolean wrongInterfaceObserved) {
        static NeighborLookup empty() {
            return new NeighborLookup(Optional.empty(), false);
        }
    }

    private NeighborLookup resolveLivePeerNeighbor(String ipv4Text) {
        NeighborLookup fromProcArp = lookupInProcNetArp(ipv4Text);
        if (fromProcArp.normalizedMac().isPresent()) {
            return fromProcArp;
        }
        if (windowsMode) {
            return new NeighborLookup(lookupViaWindowsArpCommand(ipv4Text), fromProcArp.wrongInterfaceObserved());
        }
        NeighborLookup fromIpNeigh = lookupViaLinuxIpNeighLookup(ipv4Text);
        if (fromIpNeigh.normalizedMac().isPresent()) {
            return fromIpNeigh;
        }
        return new NeighborLookup(
                Optional.empty(),
                fromProcArp.wrongInterfaceObserved() || fromIpNeigh.wrongInterfaceObserved());
    }

    private NeighborLookup lookupInProcNetArp(String targetIp) {
        if (!Files.isReadable(procNetArpPath)) {
            return NeighborLookup.empty();
        }
        String requiredIface = config.rogNicInterface();
        boolean enforceIface = requiredIface != null && !requiredIface.isBlank();
        boolean sawWrongIface = false;
        try {
            List<String> lines = Files.readAllLines(procNetArpPath, StandardCharsets.UTF_8);
            for (int i = 1; i < lines.size(); i++) {
                String line = lines.get(i).trim();
                if (line.isEmpty()) continue;
                String[] cols = line.split("\\s+");
                if (cols.length < 4 || !targetIp.equals(cols[0])) continue;
                if ("0x0".equalsIgnoreCase(cols[2])) continue;
                Optional<String> validMac = tryNormalizeValidUnicastMac(cols[3]);
                if (validMac.isEmpty()) continue;
                if (enforceIface && (cols.length < 6 || !requiredIface.equalsIgnoreCase(cols[5]))) {
                    sawWrongIface = true;
                    continue;
                }
                return new NeighborLookup(validMac, false);
            }
        } catch (IOException ignored) {
        }
        return new NeighborLookup(Optional.empty(), sawWrongIface);
    }

    private NeighborLookup lookupViaLinuxIpNeighLookup(String targetIp) {
        Optional<String> stdout = neighborCommandRunner.execute(
                List.of("ip", "neigh", "show", targetIp), NEIGHBOR_COMMAND_TIMEOUT_MS);
        return parseIpNeighLookup(stdout.orElse(null), targetIp, config.rogNicInterface());
    }

    private NeighborLookup lookupViaIpv6NeighLookup(String cleanIpv6) {
        if (windowsMode) {
            Optional<String> netshOut = neighborCommandRunner.execute(
                    List.of("netsh", "interface", "ipv6", "show", "neighbors"), NEIGHBOR_COMMAND_TIMEOUT_MS);
            if (netshOut.isEmpty()) {
                return NeighborLookup.empty();
            }
            for (String line : netshOut.get().split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;
                String[] cols = trimmed.split("\\s+");
                if (cols.length >= 2 && ipLiteralsEquivalent(cleanIpv6, stripIpv6ZoneScope(cols[0]))) {
                    Optional<String> validMac = tryNormalizeValidUnicastMac(cols[1]);
                    if (validMac.isPresent()) return new NeighborLookup(validMac, false);
                }
            }
            return NeighborLookup.empty();
        }
        Optional<String> stdout = neighborCommandRunner.execute(
                List.of("ip", "-6", "neigh", "show", "to", cleanIpv6), NEIGHBOR_COMMAND_TIMEOUT_MS);
        return parseIpNeighLookup(stdout.orElse(null), cleanIpv6, config.rogNicInterface());
    }

    static Optional<String> parseIpNeighMacOutput(String stdout, String targetIp, String requiredIface) {
        return parseIpNeighLookup(stdout, targetIp, requiredIface).normalizedMac();
    }

    static NeighborLookup parseIpNeighLookup(String stdout, String targetIp, String requiredIface) {
        if (stdout == null || stdout.isBlank()) {
            return NeighborLookup.empty();
        }
        boolean enforceIface = requiredIface != null && !requiredIface.isBlank();
        boolean sawWrongIface = false;
        for (String line : stdout.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            String[] tokens = trimmed.split("\\s+");
            if (tokens.length == 0) continue;
            if ((tokens[0].contains(".") || tokens[0].contains(":"))
                    && !ipLiteralsEquivalent(targetIp, stripIpv6ZoneScope(tokens[0]))) {
                continue;
            }
            Optional<String> lineMac = Optional.empty();
            for (int i = 0; i < tokens.length - 1; i++) {
                if ("lladdr".equalsIgnoreCase(tokens[i])) {
                    lineMac = tryNormalizeValidUnicastMac(tokens[i + 1]);
                    if (lineMac.isPresent()) break;
                }
            }
            if (lineMac.isEmpty()) {
                continue;
            }
            if (enforceIface) {
                String lineDev = null;
                for (int i = 0; i < tokens.length - 1; i++) {
                    if ("dev".equalsIgnoreCase(tokens[i])) {
                        lineDev = tokens[i + 1];
                        break;
                    }
                }
                if (lineDev == null || !requiredIface.equalsIgnoreCase(lineDev)) {
                    sawWrongIface = true;
                    continue;
                }
            }
            return new NeighborLookup(lineMac, false);
        }
        return new NeighborLookup(Optional.empty(), sawWrongIface);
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

    private static boolean ipLiteralsEquivalent(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        if (a.equalsIgnoreCase(b)) {
            return true;
        }
        if (a.indexOf(':') >= 0 && b.indexOf(':') >= 0) {
            byte[] ba = parseIpv6LiteralBytes(a);
            byte[] bb = parseIpv6LiteralBytes(b);
            return ba != null && Arrays.equals(ba, bb);
        }
        return false;
    }

    private static byte[] parseIpv6LiteralBytes(String literal) {
        String s = stripIpv6ZoneScope(literal).trim();
        if (s.isEmpty()) {
            return null;
        }
        int dc = s.indexOf("::");
        if (dc >= 0 && s.indexOf("::", dc + 2) >= 0) {
            return null;
        }
        String[] head = (dc < 0) ? s.split(":", -1) : (dc == 0 ? new String[0] : s.substring(0, dc).split(":", -1));
        String[] tail = (dc < 0) ? new String[0] : (dc + 2 >= s.length() ? new String[0] : s.substring(dc + 2).split(":", -1));
        if (dc < 0 && head.length != 8) {
            return null;
        }
        if (dc >= 0 && (head.length + tail.length) > 8) {
            return null;
        }
        byte[] out = new byte[16];
        int wordIdx = 0;
        for (String h : head) {
            if (h.isEmpty() || h.length() > 4) return null;
            int val;
            try {
                val = Integer.parseInt(h, 16);
            } catch (NumberFormatException e) {
                return null;
            }
            out[wordIdx * 2] = (byte) ((val >>> 8) & 0xFF);
            out[wordIdx * 2 + 1] = (byte) (val & 0xFF);
            wordIdx++;
        }
        if (dc >= 0) {
            wordIdx = 8 - tail.length;
            for (String t : tail) {
                if (t.isEmpty() || t.length() > 4) return null;
                int val;
                try {
                    val = Integer.parseInt(t, 16);
                } catch (NumberFormatException e) {
                    return null;
                }
                out[wordIdx * 2] = (byte) ((val >>> 8) & 0xFF);
                out[wordIdx * 2 + 1] = (byte) (val & 0xFF);
                wordIdx++;
            }
        }
        return out;
    }

    private static String stripIpv6ZoneScope(String hostAddr) {
        if (hostAddr == null) {
            return "";
        }
        int pct = hostAddr.indexOf('%');
        return (pct > 0) ? hostAddr.substring(0, pct) : hostAddr;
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
}
