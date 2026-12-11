package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.EncryptedRendezvousBeacon;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;

/**
 * CLI entrypoint for the {@code rog-server} standalone Java 17 terminal daemon.
 * Supports hybrid Internet + Local Wi-Fi operation:
 * <ul>
 *   <li>{@code --port 9443}: Direct Zero-CA SPKI-Pinned Mutual TLS 1.3 (Home Wi-Fi LAN, Tailscale, Public WAN/Port-Forward)</li>
 *   <li>{@code --internet-tunnel}: Loopback mandatory-E2EE relay ({@code 127.0.0.1:9444}) + automatic {@code cloudflared}
 *       outbound WSS Internet tunnel (works behind Egyptian ISP CGNAT with zero router port-forwarding and zero VPN app on phone!)</li>
 *   <li>{@code --cloudflared-token <TOKEN>}: Runs a permanent static-hostname Cloudflare Zero-Trust tunnel to {@code 127.0.0.1:9444}</li>
 *   <li>{@code --lan-only}: Disables WAN/Internet connections and requires live Layer-2 local ARP MAC verification</li>
 * </ul>
 */
public final class RogDaemonMain {

    public static final String VERSION = "1.1.0";
    public static final int DEFAULT_PORT = 9443;
    public static final int DEFAULT_RELAY_PORT = 9444;
    private static final Pattern TRYCLOUDFLARE_URL_PATTERN =
            Pattern.compile("https://[a-zA-Z0-9-]+\\.trycloudflare\\.com");

    private RogDaemonMain() {
    }

    public record CliOptions(
            int port,
            String bindHost,
            boolean internetTunnel,
            int relayPort,
            String cloudflaredToken,
            boolean lanOnly,
            boolean probeOnly,
            boolean printVersion) {
    }

    public static void main(String[] args) {
        int exitCode = executeCli(args, System.out, System.err);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    public static int executeCli(String[] args, PrintStream out, PrintStream err) {
        final CliOptions options;
        try {
            options = parseArgs(args);
        } catch (SecurityException | IllegalArgumentException e) {
            err.println("rog-term CLI error: " + e.getMessage());
            return 2;
        }

        if (options.printVersion()) {
            out.println("rog-term server " + VERSION + " (Internet E2EE + LAN mTLS 1.3, Java "
                    + Runtime.version() + ")");
            return 0;
        }

        final BuildLockConfig config;
        try {
            config = BuildLockConfig.loadDefault();
        } catch (RuntimeException e) {
            err.println("rog-term lock config load failed: " + e.getMessage());
            return 1;
        }

        RogHardwareGuard hardwareGuard = new RogHardwareGuard(config);
        if (options.probeOnly()) {
            RogHardwareGuard.FingerprintReport report = hardwareGuard.collectLocalFingerprintReport();
            out.print(report.formatDiagnostics(config.installationSaltHex()));
            return 0;
        }

        try {
            startAndBlock(config, hardwareGuard, options, out, err);
            return 0;
        } catch (SecurityException e) {
            err.println("SECURITY ABORT: " + e.getMessage());
            return 3;
        } catch (Exception e) {
            err.println("rog-term startup failure: " + e.getMessage());
            return 1;
        }
    }

    public static CliOptions parseArgs(String[] args) {
        int port = DEFAULT_PORT;
        String bindHost = "0.0.0.0";
        boolean internetTunnel = false;
        int relayPort = DEFAULT_RELAY_PORT;
        String cloudflaredToken = "";
        boolean lanOnly = false;
        boolean probe = false;
        boolean version = false;

        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                switch (arg) {
                    case "--probe" -> probe = true;
                    case "--version", "-v" -> version = true;
                    case "--internet-tunnel" -> internetTunnel = true;
                    case "--lan-only" -> lanOnly = true;
                    case "--port", "-p" -> {
                        if (i + 1 >= args.length) throw new IllegalArgumentException("--port requires an integer");
                        port = validatePort(Integer.parseInt(args[++i]));
                    }
                    case "--tunnel-port" -> {
                        if (i + 1 >= args.length) throw new IllegalArgumentException("--tunnel-port requires an integer");
                        relayPort = validatePort(Integer.parseInt(args[++i]));
                    }
                    case "--cloudflared-token" -> {
                        if (i + 1 >= args.length) throw new IllegalArgumentException("--cloudflared-token requires a value");
                        cloudflaredToken = args[++i].trim();
                        internetTunnel = true;
                    }
                    case "--bind" -> {
                        if (i + 1 >= args.length) throw new IllegalArgumentException("--bind requires an IP");
                        bindHost = args[++i].trim();
                    }
                    default -> {
                        if (arg.startsWith("--dev") || arg.contains("loopback") || arg.contains("insecure")) {
                            throw new SecurityException(
                                    "Loopback/security bypass flags are strictly forbidden in rog-server: " + arg);
                        }
                        throw new IllegalArgumentException("Unknown CLI option: " + arg);
                    }
                }
            }
        }
        return new CliOptions(port, bindHost, internetTunnel, relayPort, cloudflaredToken, lanOnly, probe, version);
    }

    private static int validatePort(int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port out of range [1..65535]: " + port);
        }
        return port;
    }

    private static void startAndBlock(
            BuildLockConfig config,
            RogHardwareGuard hardwareGuard,
            CliOptions options,
            PrintStream out,
            PrintStream err) throws IOException, GeneralSecurityException, InterruptedException {
        // 1. Enforce ROG Zephyrus G14 hardware lock BEFORE touching keystores or sockets!
        hardwareGuard.verifyOrAbort();

        // 2. Load server PKCS12 keystore & initialize TLS 1.3 SPKI-pinned mTLS context + E2EE static identity
        char[] ksPassword = config.serverKeystorePasswordChars();
        final SSLContext sslContext;
        final PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity;
        try {
            KeyStore serverKs = loadServerKeyStore(config.serverKeystoreResource(), ksPassword);
            sslContext = PinnedMtlsFactory.createServerSslContext(
                    serverKs, ksPassword, config.pinnedClientSpkiSha256Hex());
            serverIdentity = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(serverKs, ksPassword);
        } finally {
            Arrays.fill(ksPassword, '\0');
        }

        // 3. Boot hybrid Internet/LAN ARP gate, Google OIDC verifier, PTY multiplexer, and server
        KernelArpMacGate arpGate = new KernelArpMacGate(config, options.lanOnly());
        GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(config);
        InetAddress bindAddr = InetAddress.getByName(options.bindHost());
        AtomicBoolean stopping = new AtomicBoolean(false);
        AtomicReference<Process> activeTunnelProc = new AtomicReference<>();
        AtomicReference<String> latestWssUrl = new AtomicReference<>("");

        try (PtySessionManager ptyManager = new PtySessionManager();
             MtlsWebSocketServer wsServer = new MtlsWebSocketServer(
                     config, sslContext, options.port(), bindAddr, arpGate, oidcVerifier, ptyManager, serverIdentity)) {

            wsServer.start();
            out.println("[rog-term] Direct mTLS 1.3 listener active on " + options.bindHost() + ":"
                    + wsServer.boundPort()
                    + (options.lanOnly() ? " (STRICT LAN L2 ARP ONLY)" : " (Hybrid Internet WAN / Tailscale + Local Wi-Fi L2 ARP)"));

            if (options.internetTunnel() && !options.lanOnly()) {
                int boundRelay = wsServer.startLoopbackInternetRelay(options.relayPort());
                out.println("[rog-term] Mandatory-E2EE loopback tunnel port active on 127.0.0.1:" + boundRelay
                        + " (SPKI-Pinned ECDH P-256 + AES-256-GCM)");
                startCloudflaredSupervisor(
                        boundRelay,
                        options.cloudflaredToken(),
                        config,
                        serverIdentity,
                        stopping,
                        activeTunnelProc,
                        latestWssUrl,
                        out,
                        err);
            }

            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                stopping.set(true);
                Process p = activeTunnelProc.getAndSet(null);
                if (p != null) p.destroy();
                wsServer.close();
                ptyManager.close();
            }, "rogterm-shutdown-hook"));

            wsServer.awaitTermination();
        } finally {
            stopping.set(true);
            Process p = activeTunnelProc.getAndSet(null);
            if (p != null) {
                p.destroyForcibly();
            }
        }
    }

    private static void startCloudflaredSupervisor(
            int relayPort,
            String token,
            BuildLockConfig config,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            AtomicBoolean stopping,
            AtomicReference<Process> activeTunnelProc,
            AtomicReference<String> latestWssUrl,
            PrintStream out,
            PrintStream err) {
        // Periodic 90-minute encrypted beacon heartbeat so post-reboot tunnel URL stays fresh in relay cache
        Thread beaconRefresher = new Thread(() -> {
            while (!stopping.get()) {
                try {
                    Thread.sleep(90L * 60L * 1000L);
                } catch (InterruptedException e) {
                    return;
                }
                String wss = latestWssUrl.get();
                if (wss != null && !wss.isEmpty() && !stopping.get()) {
                    publishEncryptedBeaconWithRetries(wss, config, serverIdentity, stopping, out);
                }
            }
        }, "rogterm-beacon-heartbeat");
        beaconRefresher.setDaemon(true);
        beaconRefresher.start();

        Thread supervisor = new Thread(() -> {
            List<String> cmd = new ArrayList<>();
            cmd.add("cloudflared");
            cmd.add("tunnel");
            cmd.add("--no-autoupdate");
            if (token != null && !token.isEmpty()) {
                cmd.add("run");
                cmd.add("--token");
                cmd.add(token);
                cmd.add("--url");
                cmd.add("http://127.0.0.1:" + relayPort);
            } else {
                cmd.add("--url");
                cmd.add("http://127.0.0.1:" + relayPort);
            }

            while (!stopping.get()) {
                try {
                    Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
                    activeTunnelProc.set(proc);
                    try (BufferedReader br = new BufferedReader(
                            new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                        String line;
                        while (!stopping.get() && (line = br.readLine()) != null) {
                            Matcher m = TRYCLOUDFLARE_URL_PATTERN.matcher(line);
                            if (m.find()) {
                                String wssUrl = "wss://" + m.group().substring("https://".length());
                                latestWssUrl.set(wssUrl);
                                out.println("========================================================================");
                                out.println("  INTERNET ENDPOINT READY (Zero-Trust End-to-End AES-256-GCM):");
                                out.println("  Auto-Synced via Encrypted ECDSA Beacon -> " + wssUrl);
                                out.println("========================================================================");
                                Thread pub = new Thread(() -> publishEncryptedBeaconWithRetries(
                                        wssUrl, config, serverIdentity, stopping, out),
                                        "rogterm-beacon-publish");
                                pub.setDaemon(true);
                                pub.start();
                            }
                        }
                    }
                    proc.waitFor();
                } catch (IOException e) {
                    err.println("[rog-term] cloudflared launch failed (" + e.getMessage() + "); retrying in 5s...");
                } catch (InterruptedException e) {
                    return;
                }
                if (!stopping.get()) {
                    try {
                        Thread.sleep(5_000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "rogterm-cloudflared-supervisor");
        supervisor.setDaemon(true);
        supervisor.start();
    }

    private static void publishEncryptedBeaconWithRetries(
            String wssUrl,
            BuildLockConfig config,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            AtomicBoolean stopping,
            PrintStream out) {
        String topicId = EncryptedRendezvousBeacon.deriveTopicId(
                config.installationSaltHex(),
                serverIdentity.spkiSha256Hex(),
                config.pinnedClientSpkiSha256Hex());
        long[] backoffsMs = new long[]{0L, 2_000L, 5_000L, 12_000L, 25_000L};
        for (long delay : backoffsMs) {
            if (stopping.get()) return;
            if (delay > 0L) {
                try {
                    Thread.sleep(delay);
                } catch (InterruptedException e) {
                    return;
                }
            }
            try {
                String sealed = EncryptedRendezvousBeacon.sealBeacon(
                        wssUrl,
                        System.currentTimeMillis(),
                        config.installationSaltHex(),
                        serverIdentity,
                        config.pinnedClientSpkiSha256Hex());
                EncryptedRendezvousBeacon.publishBeaconHttps(
                        EncryptedRendezvousBeacon.DEFAULT_RELAY_BASE_URL,
                        topicId,
                        sealed);
                out.println("[rog-term] Published SPKI-pinned ECDSA + AES-256-GCM auto-discovery beacon (" + topicId.substring(0, 16) + "...)");
                return;
            } catch (Exception ignored) {
                // Retry on early boot before WAN DNS settles.
            }
        }
    }

    public static KeyStore loadServerKeyStore(String resourceOrPath, char[] password)
            throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream cpStream = RogDaemonMain.class.getResourceAsStream(resourceOrPath)) {
            if (cpStream != null) {
                ks.load(cpStream, password);
                return ks;
            }
        }
        Path fsPath = Path.of(resourceOrPath);
        if (!Files.isReadable(fsPath)) {
            throw new IOException("Server keystore not found on classpath or filesystem: " + resourceOrPath);
        }
        try (InputStream fsStream = Files.newInputStream(fsPath)) {
            ks.load(fsStream, password);
            return ks;
        }
    }
}
