package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.EncryptedRendezvousBeacon;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.StrictJson;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;

/**
 * CLI entrypoint for the {@code rog-server} standalone Java 17 terminal daemon (v3.5.0).
 *
 * <p>Wires {@link RuntimeDaemonConfig}, {@link ServerRetrospectiveStore}, zero-{@code argv}
 * {@code TUNNEL_TOKEN} passing ({@code CWE-214}), {@code cloudflared /ready} watchdog supervision,
 * atomic {@code 0600 runtime-status.json}, observable/optional rendezvous beacons, redacted
 * {@code --probe}, and 7-gate {@code --doctor [--json] [--quiet] [--offline]} verification
 * (RETRO-CARBON-12).
 */
public final class RogDaemonMain {

    public static final String VERSION = "3.5.0";
    public static final int DEFAULT_PORT = RuntimeDaemonConfig.DEFAULT_PORT;
    public static final int DEFAULT_RELAY_PORT = RuntimeDaemonConfig.DEFAULT_RELAY_PORT;

    public static final int EX_OK = 0;
    public static final int EX_USAGE = 2;
    public static final int EX_UNAVAILABLE = 69;
    public static final int EX_CONFIG = 78;

    private static final String LEGACY_CLASSPATH_KEYSTORE = "/rogterm-server.p12";
    private static final Pattern TRYCLOUDFLARE_URL_PATTERN =
            Pattern.compile("https://[a-zA-Z0-9-]+\\.trycloudflare\\.com");
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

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
            boolean printVersion,
            boolean printHelp,
            boolean doctorMode,
            boolean doctorJson,
            boolean doctorQuiet,
            boolean doctorOffline,
            Path explicitConfigPath,
            Path explicitDaemonPropsPath,
            CliRuntimeOverrides runtimeOverrides) {

        public CliOptions(
                int port,
                String bindHost,
                boolean internetTunnel,
                int relayPort,
                String cloudflaredToken,
                boolean lanOnly,
                boolean probeOnly,
                boolean printVersion) {
            this(
                    port,
                    bindHost,
                    internetTunnel,
                    relayPort,
                    cloudflaredToken,
                    lanOnly,
                    probeOnly,
                    printVersion,
                    false,
                    false,
                    false,
                    false,
                    false,
                    null,
                    null,
                    CliRuntimeOverrides.empty());
        }
    }

    public record CliRuntimeOverrides(
            Integer port,
            String bindHost,
            Boolean internetTunnel,
            Boolean tunnelOnly,
            Boolean lanOnly,
            Integer relayPort,
            String cloudflaredToken,
            Path cloudflaredTokenFile,
            Boolean beaconEnabled,
            String beaconRelayUrl,
            Integer beaconIntervalMin,
            Integer maxSessions,
            Integer scrollbackBytes,
            Integer initialReplayBytes,
            Integer exitedRetentionSec,
            Integer maxExitedSessions,
            Integer idleTimeoutMs,
            Long authDeadlineMs,
            Long pingIntervalMs,
            Boolean tmuxDiscovery,
            String tmuxSocket,
            Long tmuxPollMs,
            Path hooksDir,
            Path stateDir,
            String desktopTerminal) {

        public CliRuntimeOverrides(
                Integer port,
                String bindHost,
                Boolean internetTunnel,
                Boolean tunnelOnly,
                Boolean lanOnly,
                Integer relayPort,
                String cloudflaredToken,
                Path cloudflaredTokenFile,
                Boolean beaconEnabled,
                String beaconRelayUrl,
                Integer beaconIntervalMin,
                Integer maxSessions,
                Integer scrollbackBytes,
                Integer initialReplayBytes,
                Integer exitedRetentionSec,
                Integer maxExitedSessions,
                Integer idleTimeoutMs,
                Long authDeadlineMs,
                Long pingIntervalMs,
                Boolean tmuxDiscovery,
                String tmuxSocket,
                Long tmuxPollMs,
                Path hooksDir,
                Path stateDir) {
            this(
                    port, bindHost, internetTunnel, tunnelOnly, lanOnly,
                    relayPort, cloudflaredToken, cloudflaredTokenFile, beaconEnabled, beaconRelayUrl,
                    beaconIntervalMin, maxSessions, scrollbackBytes, initialReplayBytes, exitedRetentionSec,
                    maxExitedSessions, idleTimeoutMs, authDeadlineMs, pingIntervalMs, tmuxDiscovery,
                    tmuxSocket, tmuxPollMs, hooksDir, stateDir, null);
        }

        public static CliRuntimeOverrides empty() {
            return new CliRuntimeOverrides(
                    null, null, null, null, null, null, null, null, null, null,
                    null, null, null, null, null, null, null, null, null, null,
                    null, null, null, null, null);
        }

        public void applyTo(RuntimeDaemonConfig.Builder builder) {
            if (port != null) builder.port(port);
            if (bindHost != null) builder.bindHost(bindHost);
            if (internetTunnel != null) builder.internetTunnel(internetTunnel);
            if (tunnelOnly != null) builder.tunnelOnly(tunnelOnly);
            if (lanOnly != null) builder.lanOnly(lanOnly);
            if (relayPort != null) builder.relayPort(relayPort);
            if (cloudflaredTokenFile != null) {
                builder.cloudflaredToken(RuntimeDaemonConfig.readOwnerOnlyTokenFile(cloudflaredTokenFile));
            }
            if (cloudflaredToken != null && !cloudflaredToken.isEmpty()) {
                builder.cloudflaredToken(cloudflaredToken);
            }
            if (beaconEnabled != null) builder.beaconEnabled(beaconEnabled);
            if (beaconRelayUrl != null) builder.beaconRelayUrl(beaconRelayUrl);
            if (beaconIntervalMin != null) builder.beaconIntervalMin(beaconIntervalMin);
            if (maxSessions != null) builder.maxSessions(maxSessions);
            if (scrollbackBytes != null) builder.scrollbackBytes(scrollbackBytes);
            if (initialReplayBytes != null) builder.initialReplayBytes(initialReplayBytes);
            if (exitedRetentionSec != null) builder.exitedRetentionSec(exitedRetentionSec);
            if (maxExitedSessions != null) builder.maxExitedSessions(maxExitedSessions);
            if (idleTimeoutMs != null) builder.idleTimeoutMs(idleTimeoutMs);
            if (authDeadlineMs != null) builder.authDeadlineMs(authDeadlineMs);
            if (pingIntervalMs != null) builder.pingIntervalMs(pingIntervalMs);
            if (tmuxDiscovery != null) builder.tmuxDiscovery(tmuxDiscovery);
            if (tmuxSocket != null) builder.tmuxSocket(tmuxSocket);
            if (tmuxPollMs != null) builder.tmuxPollMs(tmuxPollMs);
            if (hooksDir != null) builder.hooksDir(hooksDir);
            if (stateDir != null) builder.stateDir(stateDir);
            if (desktopTerminal != null) builder.desktopTerminal(desktopTerminal);
        }
    }

    private record DoctorGateResult(boolean ok, int failureExitCode, String status, String detail) {
        static DoctorGateResult pass(String detail) {
            return new DoctorGateResult(true, EX_OK, "PASS", detail);
        }

        static DoctorGateResult skipped(String status, String detail) {
            return new DoctorGateResult(true, EX_OK, status, detail);
        }

        static DoctorGateResult configError(String detail) {
            return new DoctorGateResult(false, EX_CONFIG, "CONFIG_ERROR", detail);
        }

        static DoctorGateResult unavailable(String detail) {
            return new DoctorGateResult(false, EX_UNAVAILABLE, "UNAVAILABLE", detail);
        }
    }

    public static void main(String[] args) {
        int exitCode = executeCli(args, System.out, System.err);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    public static int executeCli(String[] args, PrintStream out, PrintStream err) {
        return executeCli(args, System.getenv(), out, err);
    }

    public static int executeCli(String[] args, Map<String, String> env, PrintStream out, PrintStream err) {
        return executeCli(args, env, null, out, err);
    }

    static int executeCli(
            String[] args,
            Map<String, String> env,
            RogHardwareGuard.HardwareProbe probeOverride,
            PrintStream out,
            PrintStream err) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        final CliOptions options;
        try {
            options = parseArgs(args);
        } catch (SecurityException | IllegalArgumentException e) {
            err.println("rog-term CLI error: " + e.getMessage());
            return EX_USAGE;
        }

        if (options.printVersion()) {
            out.println("rog-term server v" + VERSION + " (Internet E2EE + LAN mTLS 1.3, Java "
                    + Runtime.version() + ")");
            return EX_OK;
        }

        if (options.printHelp()) {
            printUsage(out);
            return EX_OK;
        }

        if (options.doctorMode()) {
            return runDoctor(options, safeEnv, probeOverride, out, err);
        }

        final BuildLockConfig config;
        final RuntimeDaemonConfig runtimeConfig;
        try {
            config = BuildLockConfig.loadWithPrecedence(options.explicitConfigPath(), safeEnv);
            RuntimeDaemonConfig.Builder rtBuilder =
                    RuntimeDaemonConfig.builderWithFileAndEnv(options.explicitDaemonPropsPath(), safeEnv);
            options.runtimeOverrides().applyTo(rtBuilder);
            runtimeConfig = rtBuilder.build();
        } catch (SecurityException e) {
            err.println("SECURITY CONFIG ABORT: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        } catch (RuntimeException e) {
            err.println("rog-term config load failed: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        }

        RogHardwareGuard hardwareGuard = new RogHardwareGuard(config);
        if (options.probeOnly()) {
            RogHardwareGuard.FingerprintReport report = hardwareGuard.collectLocalFingerprintReport();
            out.print(report.formatDiagnostics(config.installationSaltHex(), config.pbkdf2Iterations()));
            return EX_OK;
        }

        try {
            startAndBlock(config, runtimeConfig, hardwareGuard, out, err);
            return EX_OK;
        } catch (SecurityException e) {
            err.println("SECURITY ABORT: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_CONFIG;
        } catch (Exception e) {
            err.println("rog-term startup failure: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
            return EX_UNAVAILABLE;
        }
    }

    public static CliOptions parseArgs(String[] args) {
        int port = DEFAULT_PORT;
        String bindHost = RuntimeDaemonConfig.DEFAULT_BIND_HOST;
        boolean internetTunnel = false;
        int relayPort = DEFAULT_RELAY_PORT;
        String cloudflaredToken = "";
        boolean lanOnly = false;
        boolean probe = false;
        boolean version = false;
        boolean help = false;
        boolean doctor = false;
        boolean doctorJson = false;
        boolean doctorQuiet = false;
        boolean doctorOffline = false;
        Path explicitConfigPath = null;
        Path explicitDaemonPropsPath = null;

        Integer ovPort = null;
        String ovBindHost = null;
        Boolean ovInternetTunnel = null;
        Boolean ovTunnelOnly = null;
        Boolean ovLanOnly = null;
        Integer ovRelayPort = null;
        String ovCloudflaredToken = null;
        Path ovCloudflaredTokenFile = null;
        Boolean ovBeaconEnabled = null;
        String ovBeaconRelayUrl = null;
        Integer ovBeaconIntervalMin = null;
        Integer ovMaxSessions = null;
        Integer ovScrollbackBytes = null;
        Integer ovInitialReplayBytes = null;
        Integer ovExitedRetentionSec = null;
        Integer ovMaxExitedSessions = null;
        Integer ovIdleTimeoutMs = null;
        Long ovAuthDeadlineMs = null;
        Long ovPingIntervalMs = null;
        Boolean ovTmuxDiscovery = null;
        String ovTmuxSocket = null;
        Long ovTmuxPollMs = null;
        Path ovHooksDir = null;
        Path ovStateDir = null;
        String ovDesktopTerminal = null;

        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                switch (arg) {
                    case "--probe" -> probe = true;
                    case "--version", "-v" -> version = true;
                    case "--help", "-h" -> help = true;
                    case "--doctor" -> doctor = true;
                    case "--json" -> doctorJson = true;
                    case "--quiet" -> doctorQuiet = true;
                    case "--offline" -> doctorOffline = true;
                    case "--internet-tunnel" -> {
                        internetTunnel = true;
                        ovInternetTunnel = Boolean.TRUE;
                    }
                    case "--tunnel-only" -> {
                        internetTunnel = true;
                        ovTunnelOnly = Boolean.TRUE;
                        ovInternetTunnel = Boolean.TRUE;
                    }
                    case "--lan-only" -> {
                        lanOnly = true;
                        ovLanOnly = Boolean.TRUE;
                    }
                    case "--no-beacon" -> ovBeaconEnabled = Boolean.FALSE;
                    case "--config" -> explicitConfigPath = Path.of(requireNextArg(args, ++i, "--config"));
                    case "--daemon-props" -> explicitDaemonPropsPath = Path.of(requireNextArg(args, ++i, "--daemon-props"));
                    case "--port", "-p" -> {
                        port = validatePort(Integer.parseInt(requireNextArg(args, ++i, arg)));
                        ovPort = port;
                    }
                    case "--tunnel-port" -> {
                        relayPort = validatePort(Integer.parseInt(requireNextArg(args, ++i, "--tunnel-port")));
                        ovRelayPort = relayPort;
                    }
                    case "--cloudflared-token" -> {
                        cloudflaredToken = requireNextArg(args, ++i, "--cloudflared-token");
                        internetTunnel = true;
                        ovCloudflaredToken = cloudflaredToken;
                        ovInternetTunnel = Boolean.TRUE;
                    }
                    case "--cloudflared-token-file" -> {
                        ovCloudflaredTokenFile = Path.of(requireNextArg(args, ++i, "--cloudflared-token-file"));
                        internetTunnel = true;
                        ovInternetTunnel = Boolean.TRUE;
                    }
                    case "--bind" -> {
                        bindHost = requireNextArg(args, ++i, "--bind");
                        ovBindHost = bindHost;
                    }
                    case "--beacon-relay-url" -> ovBeaconRelayUrl = requireNextArg(args, ++i, "--beacon-relay-url");
                    case "--beacon-interval-min" ->
                            ovBeaconIntervalMin = Integer.parseInt(requireNextArg(args, ++i, "--beacon-interval-min"));
                    case "--max-sessions" ->
                            ovMaxSessions = Integer.parseInt(requireNextArg(args, ++i, "--max-sessions"));
                    case "--scrollback-bytes" ->
                            ovScrollbackBytes = Integer.parseInt(requireNextArg(args, ++i, "--scrollback-bytes"));
                    case "--initial-replay-bytes" ->
                            ovInitialReplayBytes = Integer.parseInt(requireNextArg(args, ++i, "--initial-replay-bytes"));
                    case "--exited-retention-sec" ->
                            ovExitedRetentionSec = Integer.parseInt(requireNextArg(args, ++i, "--exited-retention-sec"));
                    case "--max-exited-sessions" ->
                            ovMaxExitedSessions = Integer.parseInt(requireNextArg(args, ++i, "--max-exited-sessions"));
                    case "--idle-timeout-ms" ->
                            ovIdleTimeoutMs = Integer.parseInt(requireNextArg(args, ++i, "--idle-timeout-ms"));
                    case "--auth-deadline-ms" ->
                            ovAuthDeadlineMs = Long.parseLong(requireNextArg(args, ++i, "--auth-deadline-ms"));
                    case "--ping-interval-ms" ->
                            ovPingIntervalMs = Long.parseLong(requireNextArg(args, ++i, "--ping-interval-ms"));
                    case "--tmux-discovery" ->
                            ovTmuxDiscovery = RuntimeDaemonConfig.parseStrictBool(requireNextArg(args, ++i, "--tmux-discovery"));
                    case "--tmux-socket" ->
                            ovTmuxSocket = requireNextArg(args, ++i, "--tmux-socket");
                    case "--tmux-poll-ms" ->
                            ovTmuxPollMs = Long.parseLong(requireNextArg(args, ++i, "--tmux-poll-ms"));
                    case "--hooks-dir" ->
                            ovHooksDir = Path.of(requireNextArg(args, ++i, "--hooks-dir"));
                    case "--state-dir" ->
                            ovStateDir = Path.of(requireNextArg(args, ++i, "--state-dir"));
                    case "--desktop-terminal" ->
                            ovDesktopTerminal = DesktopTerminalLauncher.validateConfiguredDesktopTerminal(
                                    requireNextArg(args, ++i, "--desktop-terminal"));
                    default -> {
                        String low = arg.toLowerCase(Locale.ROOT);
                        if (low.startsWith("--dev") || low.contains("loopback") || low.contains("insecure")) {
                            throw new SecurityException(
                                    "Loopback/security bypass flags are strictly forbidden in rog-server: " + arg);
                        }
                        throw new IllegalArgumentException("Unknown CLI option: " + arg);
                    }
                }
            }
        }
        CliRuntimeOverrides overrides = new CliRuntimeOverrides(
                ovPort,
                ovBindHost,
                ovInternetTunnel,
                ovTunnelOnly,
                ovLanOnly,
                ovRelayPort,
                ovCloudflaredToken,
                ovCloudflaredTokenFile,
                ovBeaconEnabled,
                ovBeaconRelayUrl,
                ovBeaconIntervalMin,
                ovMaxSessions,
                ovScrollbackBytes,
                ovInitialReplayBytes,
                ovExitedRetentionSec,
                ovMaxExitedSessions,
                ovIdleTimeoutMs,
                ovAuthDeadlineMs,
                ovPingIntervalMs,
                ovTmuxDiscovery,
                ovTmuxSocket,
                ovTmuxPollMs,
                ovHooksDir,
                ovStateDir,
                ovDesktopTerminal);

        return new CliOptions(
                port,
                bindHost,
                internetTunnel,
                relayPort,
                cloudflaredToken,
                lanOnly,
                probe,
                version,
                help,
                doctor,
                doctorJson,
                doctorQuiet,
                doctorOffline,
                explicitConfigPath,
                explicitDaemonPropsPath,
                overrides);
    }

    private static String requireNextArg(String[] args, int idx, String flagName) {
        if (idx >= args.length || args[idx] == null || args[idx].isBlank()) {
            throw new IllegalArgumentException(flagName + " requires a value");
        }
        return args[idx].trim();
    }

    private static int validatePort(int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port out of range [1..65535]: " + port);
        }
        return port;
    }

    private static void printUsage(PrintStream out) {
        out.println("rog-term server v" + VERSION + " — Zero-Trust Workstation PTY Multiplexer");
        out.println("Usage: java -jar rog-pocket-term-daemon.jar [options]");
        out.println("  --version, -v                     Print daemon version banner");
        out.println("  --help, -h                        Print this help message");
        out.println("  --doctor [--json] [--quiet] [--offline]  Run 7-gate zero-PII self-test (exit 0/69/78)");
        out.println("  --probe                           Print redacted hardware fingerprint hashes");
        out.println("  --config <path>                   External 0600 rogterm-lock.properties path");
        out.println("  --daemon-props <path>             External 0600 daemon.properties path");
        out.println("  --port <1..65535>                 Direct TLS 1.3 mTLS bind port (default 9443)");
        out.println("  --bind <ip>                       Direct mTLS bind address (default 0.0.0.0)");
        out.println("  --lan-only                        Enforce strict Layer-2 local ARP/NDP MAC gate");
        out.println("  --internet-tunnel                 Enable loopback E2EE relay + cloudflared supervisor");
        out.println("  --tunnel-only                     Restrict direct listener to 127.0.0.1 + E2EE relay");
        out.println("  --tunnel-port <1..65535>          Loopback E2EE relay port (default 9444)");
        out.println("  --cloudflared-token-file <path>   0600 Cloudflare tunnel token file (zero-argv)");
        out.println("  --no-beacon                       Disable encrypted rendezvous beacon publishing");
        out.println("  --beacon-relay-url <https://...>  Custom HTTPS rendezvous relay base URL");
        out.println("  --beacon-interval-min <0..720>    Beacon refresh interval in minutes (default 90)");
        out.println("  --max-sessions <1..128>           Maximum concurrent PTY/tmux sessions (default 32)");
        out.println("  --state-dir <path>                0700 state directory for NDJSON & runtime status");
        out.println("  --desktop-terminal <mode|bin>     Desktop GUI terminal override (auto|wt|conhost|iterm2|headless)");
    }

    private static int runDoctor(
            CliOptions options,
            Map<String, String> env,
            RogHardwareGuard.HardwareProbe probeOverride,
            PrintStream out,
            PrintStream err) {
        Map<String, DoctorGateResult> gates = new LinkedHashMap<>();
        BuildLockConfig config = null;
        RuntimeDaemonConfig runtimeConfig = null;

        // Gate 1: config_seal
        try {
            config = BuildLockConfig.loadWithPrecedence(options.explicitConfigPath(), env);
            RuntimeDaemonConfig.Builder rtBuilder =
                    RuntimeDaemonConfig.builderWithFileAndEnv(options.explicitDaemonPropsPath(), env);
            options.runtimeOverrides().applyTo(rtBuilder);
            runtimeConfig = rtBuilder.build();
            if (config.isUnsealedTemplate()) {
                gates.put("config_seal", DoctorGateResult.configError(
                        "Unsealed template configuration detected; run provision_and_lock.py"));
            } else {
                gates.put("config_seal", DoctorGateResult.pass(
                        "Sealed configuration verified (PBKDF2=" + config.pbkdf2Iterations() + ")"));
            }
        } catch (RuntimeException e) {
            gates.put("config_seal", DoctorGateResult.configError(
                    ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
        }

        // Gate 2: hardware_gate_0
        if (config == null || config.isUnsealedTemplate()) {
            gates.put("hardware_gate_0", DoctorGateResult.configError(
                    "Hardware seal cannot verify against unsealed configuration"));
        } else {
            try {
                RogHardwareGuard guard = (probeOverride == null)
                        ? new RogHardwareGuard(config)
                        : new RogHardwareGuard(config, probeOverride);
                RogHardwareGuard.FingerprintReport rep = guard.verifyStrictOrAbort();
                gates.put("hardware_gate_0", DoctorGateResult.pass(
                        "Host hardware lock verified (" + rep.physicalNics().size() + " physical NICs)"));
            } catch (RuntimeException e) {
                gates.put("hardware_gate_0", DoctorGateResult.configError(
                        ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
            }
        }

        // Gate 3: mtls_keystore_gate_2
        if (config == null || config.isUnsealedTemplate()) {
            gates.put("mtls_keystore_gate_2", DoctorGateResult.configError(
                    "mTLS PKCS12 keystore unsealed or absent"));
        } else {
            char[] ksPass = config.serverKeystorePasswordChars();
            try {
                KeyStore serverKs = loadServerKeyStore(config, ksPass);
                verifyLeafCertificateConstraint(serverKs);
                PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, config.pinnedClientSpkiSha256Hex());
                PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(serverKs, ksPass);
                gates.put("mtls_keystore_gate_2", DoctorGateResult.pass(
                        "PKCS12 server identity & TLS 1.3 leaf SPKI context verified"));
            } catch (Exception e) {
                gates.put("mtls_keystore_gate_2", DoctorGateResult.configError(
                        ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
            } finally {
                Arrays.fill(ksPass, '\0');
            }
        }

        // Gate 4: lan_arp_gate_1
        boolean procArpReadable = Files.isReadable(Path.of("/proc/net/arp"));
        boolean ipNeighAvailable = BoundedProcessRunner.run(List.of("ip", "-V"), 1_500L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
        boolean arpCmdAvailable = BoundedProcessRunner.run(List.of("arp", "-a"), 1_500L, 8_192).isPresent();
        if (procArpReadable || ipNeighAvailable || arpCmdAvailable) {
            String ifaceSpec = (config != null && !config.rogNicInterface().isEmpty())
                    ? ("bound-iface=" + config.rogNicInterface())
                    : "auto-iface";
            gates.put("lan_arp_gate_1", DoctorGateResult.pass(
                    "Layer-2 neighbor table accessible (" + ifaceSpec + ")"));
        } else {
            gates.put("lan_arp_gate_1", DoctorGateResult.unavailable(
                    "Neither /proc/net/arp nor ip/arp neighbor utility is available"));
        }

        // Gate 5: oidc_jwks_gate_3
        if (config == null || config.isUnsealedTemplate()) {
            gates.put("oidc_jwks_gate_3", DoctorGateResult.configError(
                    "Google OAuth Client ID is unsealed placeholder"));
        } else if (options.doctorOffline()) {
            gates.put("oidc_jwks_gate_3", DoctorGateResult.skipped(
                    "SKIPPED_OFFLINE", "OIDC client seal present; live JWKS HTTPS fetch skipped (--offline)"));
        } else {
            try {
                GoogleOidcVerifier.HttpGoogleJwksProvider provider = new GoogleOidcVerifier.HttpGoogleJwksProvider();
                GoogleOidcVerifier.JwksResponse resp = provider.fetchJwks();
                Map<String, Object> parsed = StrictJson.parseObject(resp.bodyJson(), GoogleOidcVerifier.MAX_JWKS_BYTES, 16);
                if (parsed.get("keys") instanceof List<?> list && !list.isEmpty()) {
                    gates.put("oidc_jwks_gate_3", DoctorGateResult.pass(
                            "Google JWKS HTTPS endpoint reachable (" + list.size() + " active keys)"));
                } else {
                    gates.put("oidc_jwks_gate_3", DoctorGateResult.unavailable("Google JWKS returned 0 keys"));
                }
            } catch (Exception e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                gates.put("oidc_jwks_gate_3", DoctorGateResult.unavailable(
                        "JWKS HTTPS check failed: " + ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage())));
            }
        }

        // Gate 6: pty_and_tmux (RETRO-CARBON-17: probe cross-OS desktop GUI mode without failing headless CI)
        String configuredDesktopTerminal = (runtimeConfig != null)
                ? runtimeConfig.desktopTerminal()
                : ((options.runtimeOverrides().desktopTerminal() != null)
                        ? options.runtimeOverrides().desktopTerminal()
                        : RuntimeDaemonConfig.DEFAULT_DESKTOP_TERMINAL);
        DesktopTerminalLauncher.DesktopCapabilityProbe desktopProbe;
        try {
            desktopProbe = DesktopTerminalLauncher.probeCapability(configuredDesktopTerminal, env);
        } catch (RuntimeException e) {
            desktopProbe = new DesktopTerminalLauncher.DesktopCapabilityProbe(
                    DesktopTerminalLauncher.MODE_HEADLESS_ONLY,
                    ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
        }
        String desktopGuiDetail = "desktopGui=" + desktopProbe.desktopGuiMode()
                + ((desktopProbe.detail() == null || desktopProbe.detail().isBlank())
                        ? ""
                        : (" [" + desktopProbe.detail() + "]"));
        boolean isWin = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        boolean pyOk = isWin || BoundedProcessRunner.run(List.of("python3", "--version"), 2_000L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
        boolean bridgesOk = !PtySessionManager.posixBridgeResourceSha256().isEmpty()
                && !PtySessionManager.tmuxBridgeResourceSha256().isEmpty();
        if (!pyOk || !bridgesOk) {
            gates.put("pty_and_tmux", DoctorGateResult.unavailable(
                    (!pyOk ? "python3 runtime not found on PATH" : "Bundled PTY bridge resource missing")
                            + " (" + desktopGuiDetail + ")"));
        } else {
            boolean tmuxOk = BoundedProcessRunner.run(List.of("tmux", "-V"), 1_500L, 4_096)
                    .map(BoundedProcessRunner.ProcessResult::isSuccess)
                    .orElse(false);
            gates.put("pty_and_tmux", DoctorGateResult.pass(
                    "POSIX PTY bridge verified ("
                            + (tmuxOk ? "tmux available" : "raw PTY standalone")
                            + ", "
                            + desktopGuiDetail
                            + ")"));
        }

        // Gate 7: tunnel_and_ports
        DoctorGateResult tunnelGate;
        try {
            if (runtimeConfig != null) {
                ServerRetrospectiveStore.ensureSecureDirectory(runtimeConfig.stateDir());
            }
            boolean needTunnelBin = runtimeConfig != null
                    && (runtimeConfig.internetTunnel() || runtimeConfig.tunnelOnly());
            if (needTunnelBin) {
                boolean cfOk = BoundedProcessRunner.run(List.of("cloudflared", "--version"), 2_000L, 4_096)
                        .map(BoundedProcessRunner.ProcessResult::isSuccess)
                        .orElse(false);
                tunnelGate = cfOk
                        ? DoctorGateResult.pass("cloudflared binary & 0700 state directory verified")
                        : DoctorGateResult.unavailable("cloudflared binary missing for --internet-tunnel/--tunnel-only");
            } else {
                tunnelGate = DoctorGateResult.pass("State directory & listener configuration verified");
            }
        } catch (SecurityException e) {
            tunnelGate = DoctorGateResult.configError(
                    ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage()));
        }
        gates.put("tunnel_and_ports", tunnelGate);

        int finalExitCode = EX_OK;
        for (DoctorGateResult r : gates.values()) {
            if (!r.ok() && r.failureExitCode() == EX_CONFIG) {
                finalExitCode = EX_CONFIG;
                break;
            }
            if (!r.ok() && finalExitCode == EX_OK) {
                finalExitCode = r.failureExitCode();
            }
        }
        String overallStatus = switch (finalExitCode) {
            case EX_OK -> "HEALTHY";
            case EX_CONFIG -> "CONFIG_ERROR";
            default -> "UNAVAILABLE";
        };

        if (!options.doctorQuiet()) {
            if (options.doctorJson()) {
                out.println(formatDoctorJson(
                        overallStatus,
                        finalExitCode,
                        options.doctorOffline(),
                        config == null || config.lockedBuild(),
                        desktopProbe.desktopGuiMode(),
                        gates));
            } else {
                PrintStream target = (finalExitCode == EX_OK) ? out : err;
                target.println("=== rog-term server v" + VERSION + " Doctor ("
                        + overallStatus + ", desktopGuiMode=" + desktopProbe.desktopGuiMode() + ") ===");
                for (Map.Entry<String, DoctorGateResult> entry : gates.entrySet()) {
                    DoctorGateResult gr = entry.getValue();
                    target.println("  [" + gr.status() + "] " + entry.getKey() + ": " + gr.detail());
                }
            }
        }
        return finalExitCode;
    }

    private static void verifyLeafCertificateConstraint(KeyStore ks) throws GeneralSecurityException {
        Enumeration<String> aliases = ks.aliases();
        boolean sawKeyCert = false;
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (!ks.isKeyEntry(alias)) {
                continue;
            }
            Certificate cert = ks.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                if (x509.getBasicConstraints() != -1) {
                    throw new GeneralSecurityException("Server leaf certificate must enforce CA:FALSE");
                }
                x509.checkValidity();
                sawKeyCert = true;
            }
        }
        if (!sawKeyCert) {
            throw new GeneralSecurityException("PKCS12 keystore contains no private key entry with X.509 cert");
        }
    }

    private static String formatDoctorJson(
            String overallStatus,
            int exitCode,
            boolean offline,
            boolean lockedBuild,
            String desktopGuiMode,
            Map<String, DoctorGateResult> gates) {
        StringBuilder sb = new StringBuilder(704);
        sb.append("{\"version\":");
        StrictJson.appendEscapedString(sb, VERSION);
        sb.append(",\"healthy\":").append(exitCode == EX_OK);
        sb.append(",\"status\":");
        StrictJson.appendEscapedString(sb, overallStatus);
        sb.append(",\"exitCode\":").append(exitCode);
        sb.append(",\"offline\":").append(offline);
        sb.append(",\"lockedBuild\":").append(lockedBuild);
        sb.append(",\"desktopGuiMode\":");
        StrictJson.appendEscapedString(sb, desktopGuiMode);
        sb.append(",\"gates\":{");
        boolean first = true;
        for (Map.Entry<String, DoctorGateResult> entry : gates.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            DoctorGateResult gr = entry.getValue();
            StrictJson.appendEscapedString(sb, entry.getKey());
            sb.append(":{\"ok\":").append(gr.ok());
            sb.append(",\"status\":");
            StrictJson.appendEscapedString(sb, gr.status());
            sb.append(",\"detail\":");
            StrictJson.appendEscapedString(sb, ServerRetrospectiveStore.redactSensitiveTokens(gr.detail()));
            sb.append('}');
        }
        sb.append("}}");
        return sb.toString();
    }

    private static void startAndBlock(
            BuildLockConfig config,
            RuntimeDaemonConfig runtimeConfig,
            RogHardwareGuard hardwareGuard,
            PrintStream out,
            PrintStream err) throws IOException, GeneralSecurityException, InterruptedException {
        // 1. Enforce workstation hardware lock BEFORE touching keystores or sockets!
        hardwareGuard.verifyOrAbort();

        ServerRetrospectiveStore retroStore = new ServerRetrospectiveStore(runtimeConfig.stateDir());
        retroStore.recordInfo("DAEMON", "STARTUP_BEGIN", "Hardware seal verified; initializing TLS 1.3 context");

        // 2. Load server PKCS12 keystore & initialize TLS 1.3 SPKI-pinned mTLS context + E2EE static identity
        char[] ksPassword = config.serverKeystorePasswordChars();
        final SSLContext sslContext;
        final PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity;
        try {
            KeyStore serverKs = loadServerKeyStore(config, ksPassword);
            sslContext = PinnedMtlsFactory.createServerSslContext(
                    serverKs, ksPassword, config.pinnedClientSpkiSha256Hex());
            serverIdentity = PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(serverKs, ksPassword);
        } finally {
            Arrays.fill(ksPassword, '\0');
        }

        // 3. Boot hybrid Internet/LAN ARP gate, Google OIDC verifier, PTY multiplexer, and server
        KernelArpMacGate arpGate = new KernelArpMacGate(config, runtimeConfig.lanOnly());
        GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(config);
        String effectiveBindHost = runtimeConfig.tunnelOnly() ? "127.0.0.1" : runtimeConfig.bindHost();
        InetAddress bindAddr = InetAddress.getByName(effectiveBindHost);
        int effectiveDirectPort = runtimeConfig.tunnelOnly() ? 0 : runtimeConfig.port();

        AtomicBoolean stopping = new AtomicBoolean(false);
        AtomicReference<Process> activeTunnelProc = new AtomicReference<>();
        AtomicReference<String> latestWssUrl = new AtomicReference<>("");
        AtomicLong lastBeaconPublishAtMs = new AtomicLong(0L);
        AtomicReference<String> lastBeaconStatus = new AtomicReference<>(
                runtimeConfig.beaconEnabled() ? "IDLE" : "DISABLED");
        long startedAtMs = System.currentTimeMillis();

        PtySessionManager ptyManager = new PtySessionManager(runtimeConfig);
        MtlsWebSocketServer wsServer = null;
        try {
            wsServer = new MtlsWebSocketServer(
                    config,
                    sslContext,
                    effectiveDirectPort,
                    bindAddr,
                    arpGate,
                    oidcVerifier,
                    ptyManager,
                    serverIdentity,
                    runtimeConfig,
                    retroStore,
                    () -> {
                        Process p = activeTunnelProc.get();
                        return new MtlsWebSocketServer.ExternalTunnelHealth(
                                p != null && p.isAlive(),
                                lastBeaconPublishAtMs.get(),
                                lastBeaconStatus.get());
                    });

            wsServer.start();
            out.println("[rog-term] Direct mTLS 1.3 listener active on " + effectiveBindHost + ":"
                    + wsServer.boundPort()
                    + (runtimeConfig.tunnelOnly()
                            ? " (TUNNEL-ONLY LOOPBACK)"
                            : (runtimeConfig.lanOnly()
                                    ? " (STRICT LAN L2 ARP ONLY)"
                                    : " (Hybrid Internet WAN / Tailscale + Local Wi-Fi L2 ARP)")));

            int boundRelay = -1;
            if ((runtimeConfig.internetTunnel() || runtimeConfig.tunnelOnly()) && !runtimeConfig.lanOnly()) {
                boundRelay = wsServer.startLoopbackInternetRelay(runtimeConfig.relayPort());
                out.println("[rog-term] Mandatory-E2EE loopback tunnel port active on 127.0.0.1:" + boundRelay
                        + " (SPKI-Pinned ECDH P-256 + AES-256-GCM)");
                final int relayPortForSupervisor = boundRelay;
                startCloudflaredSupervisor(
                        relayPortForSupervisor,
                        wsServer.boundPort(),
                        effectiveBindHost,
                        startedAtMs,
                        runtimeConfig,
                        config,
                        serverIdentity,
                        retroStore,
                        stopping,
                        activeTunnelProc,
                        latestWssUrl,
                        lastBeaconPublishAtMs,
                        lastBeaconStatus,
                        out,
                        err);
            }

            writeRuntimeStatusFileQuietly(
                    runtimeConfig.stateDir(),
                    startedAtMs,
                    effectiveBindHost,
                    wsServer.boundPort(),
                    boundRelay,
                    runtimeConfig,
                    activeTunnelProc.get() != null && activeTunnelProc.get().isAlive(),
                    lastBeaconPublishAtMs.get(),
                    lastBeaconStatus.get());
            retroStore.recordInfo("DAEMON", "LISTENER_ACTIVE", "mTLS port=" + wsServer.boundPort());

            final MtlsWebSocketServer serverRef = wsServer;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                stopping.set(true);
                Process p = activeTunnelProc.getAndSet(null);
                if (p != null) p.destroy();
                serverRef.close();
                ptyManager.close();
            }, "rogterm-shutdown-hook"));

            wsServer.awaitTermination();
        } finally {
            stopping.set(true);
            Process p = activeTunnelProc.getAndSet(null);
            if (p != null) {
                p.destroyForcibly();
            }
            if (wsServer != null) {
                wsServer.close();
            }
            ptyManager.close();
        }
    }

    private static void writeRuntimeStatusFileQuietly(
            Path stateDir,
            long startedAtMs,
            String directBind,
            int directPort,
            int relayPort,
            RuntimeDaemonConfig runtimeConfig,
            boolean cloudflaredAlive,
            long lastBeaconAtMs,
            String beaconStatus) {
        if (stateDir == null) {
            return;
        }
        try {
            String mode = runtimeConfig.tunnelOnly()
                    ? "TUNNEL_ONLY"
                    : (runtimeConfig.lanOnly()
                            ? "LAN_ONLY"
                            : (runtimeConfig.internetTunnel() ? "HYBRID_MTLS_AND_TUNNEL" : "HYBRID_MTLS"));
            StringBuilder sb = new StringBuilder(384);
            sb.append("{\"version\":");
            StrictJson.appendEscapedString(sb, VERSION);
            sb.append(",\"pid\":").append(ProcessHandle.current().pid());
            sb.append(",\"startedAtMs\":").append(startedAtMs);
            sb.append(",\"updatedAtMs\":").append(System.currentTimeMillis());
            sb.append(",\"transportMode\":");
            StrictJson.appendEscapedString(sb, mode);
            sb.append(",\"directBind\":");
            StrictJson.appendEscapedString(sb, directBind);
            sb.append(",\"directPort\":").append(directPort);
            sb.append(",\"relayPort\":").append(relayPort);
            sb.append(",\"cloudflaredAlive\":").append(cloudflaredAlive);
            sb.append(",\"beaconEnabled\":").append(runtimeConfig.beaconEnabled());
            sb.append(",\"lastBeaconPublishAtMs\":").append(lastBeaconAtMs);
            sb.append(",\"lastBeaconStatus\":");
            StrictJson.appendEscapedString(sb, beaconStatus == null ? "IDLE" : beaconStatus);
            sb.append("}\n");
            ServerRetrospectiveStore.writeAtomicOwnerOnlyText(
                    stateDir.resolve("runtime-status.json"), sb.toString());
        } catch (Exception ignored) {
        }
    }

    private static int allocateLocalEphemeralPort() {
        try (ServerSocket ss = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            return ss.getLocalPort();
        } catch (IOException e) {
            return 0;
        }
    }

    static List<String> buildCloudflaredCommand(int relayPort, int metricsPort, boolean hasToken) {
        List<String> cmd = new ArrayList<>(10);
        cmd.add("cloudflared");
        cmd.add("tunnel");
        cmd.add("--no-autoupdate");
        if (metricsPort > 0) {
            cmd.add("--metrics");
            cmd.add("127.0.0.1:" + metricsPort);
        }
        if (hasToken) {
            cmd.add("run");
        }
        cmd.add("--url");
        cmd.add("http://127.0.0.1:" + relayPort);
        return List.copyOf(cmd);
    }

    private static void startCloudflaredSupervisor(
            int relayPort,
            int directPort,
            String directBind,
            long startedAtMs,
            RuntimeDaemonConfig runtimeConfig,
            BuildLockConfig config,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            ServerRetrospectiveStore retroStore,
            AtomicBoolean stopping,
            AtomicReference<Process> activeTunnelProc,
            AtomicReference<String> latestWssUrl,
            AtomicLong lastBeaconPublishAtMs,
            AtomicReference<String> lastBeaconStatus,
            PrintStream out,
            PrintStream err) {
        String token = runtimeConfig.cloudflaredToken();
        boolean hasToken = token != null && !token.isEmpty();

        if (runtimeConfig.beaconEnabled() && runtimeConfig.beaconIntervalMin() > 0) {
            long refreshSleepMs = TimeUnit.MINUTES.toMillis(runtimeConfig.beaconIntervalMin());
            Thread beaconRefresher = new Thread(() -> {
                while (!stopping.get()) {
                    try {
                        Thread.sleep(refreshSleepMs);
                    } catch (InterruptedException e) {
                        return;
                    }
                    String wss = latestWssUrl.get();
                    if (wss != null && !wss.isEmpty() && !stopping.get()) {
                        publishEncryptedBeaconWithRetries(
                                wss,
                                runtimeConfig,
                                config,
                                serverIdentity,
                                retroStore,
                                stopping,
                                lastBeaconPublishAtMs,
                                lastBeaconStatus,
                                out,
                                err);
                        writeRuntimeStatusFileQuietly(
                                runtimeConfig.stateDir(),
                                startedAtMs,
                                directBind,
                                directPort,
                                relayPort,
                                runtimeConfig,
                                activeTunnelProc.get() != null && activeTunnelProc.get().isAlive(),
                                lastBeaconPublishAtMs.get(),
                                lastBeaconStatus.get());
                    }
                }
            }, "rogterm-beacon-heartbeat");
            beaconRefresher.setDaemon(true);
            beaconRefresher.start();
        }

        Thread supervisor = new Thread(() -> {
            HttpClient readyClient = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(2))
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .build();

            while (!stopping.get()) {
                int metricsPort = allocateLocalEphemeralPort();
                List<String> cmd = buildCloudflaredCommand(relayPort, metricsPort, hasToken);
                Thread watchdog = null;
                try {
                    ProcessBuilder pb = new ProcessBuilder(cmd);
                    if (hasToken) {
                        // RETRO-CARBON-12 / CWE-214: Pass Cloudflare tunnel token strictly via environment!
                        pb.environment().put("TUNNEL_TOKEN", token);
                    }
                    pb.redirectErrorStream(true);
                    Process proc = pb.start();
                    activeTunnelProc.set(proc);
                    retroStore.recordInfo("TUNNEL", "CLOUDFLARED_STARTED", "Loopback E2EE tunnel process launched");
                    writeRuntimeStatusFileQuietly(
                            runtimeConfig.stateDir(),
                            startedAtMs,
                            directBind,
                            directPort,
                            relayPort,
                            runtimeConfig,
                            true,
                            lastBeaconPublishAtMs.get(),
                            lastBeaconStatus.get());

                    if (metricsPort > 0) {
                        URI readyUri = URI.create("http://127.0.0.1:" + metricsPort + "/ready");
                        watchdog = new Thread(() -> monitorCloudflaredReadiness(
                                proc, readyClient, readyUri, stopping, retroStore),
                                "rogterm-cloudflared-watchdog");
                        watchdog.setDaemon(true);
                        watchdog.start();
                    }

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
                                out.println("  Endpoint -> " + wssUrl);
                                out.println("========================================================================");
                                if (runtimeConfig.beaconEnabled()) {
                                    Thread pub = new Thread(() -> {
                                        publishEncryptedBeaconWithRetries(
                                                wssUrl,
                                                runtimeConfig,
                                                config,
                                                serverIdentity,
                                                retroStore,
                                                stopping,
                                                lastBeaconPublishAtMs,
                                                lastBeaconStatus,
                                                out,
                                                err);
                                        writeRuntimeStatusFileQuietly(
                                                runtimeConfig.stateDir(),
                                                startedAtMs,
                                                directBind,
                                                directPort,
                                                relayPort,
                                                runtimeConfig,
                                                proc.isAlive(),
                                                lastBeaconPublishAtMs.get(),
                                                lastBeaconStatus.get());
                                    }, "rogterm-beacon-publish");
                                    pub.setDaemon(true);
                                    pub.start();
                                }
                            }
                        }
                    }
                    proc.waitFor();
                } catch (IOException e) {
                    String safeMsg = ServerRetrospectiveStore.redactSensitiveTokens(e.getMessage());
                    err.println("[rog-term] cloudflared launch failed (" + safeMsg + "); retrying in 5s...");
                    retroStore.recordWarn("TUNNEL", "CLOUDFLARED_START_FAILED", safeMsg);
                } catch (InterruptedException e) {
                    return;
                } finally {
                    if (watchdog != null) {
                        watchdog.interrupt();
                    }
                    writeRuntimeStatusFileQuietly(
                            runtimeConfig.stateDir(),
                            startedAtMs,
                            directBind,
                            directPort,
                            relayPort,
                            runtimeConfig,
                            false,
                            lastBeaconPublishAtMs.get(),
                            lastBeaconStatus.get());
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

    private static void monitorCloudflaredReadiness(
            Process proc,
            HttpClient readyClient,
            URI readyUri,
            AtomicBoolean stopping,
            ServerRetrospectiveStore retroStore) {
        int consecutiveFailures = 0;
        while (!stopping.get() && proc.isAlive()) {
            try {
                Thread.sleep(30_000L);
            } catch (InterruptedException e) {
                return;
            }
            if (stopping.get() || !proc.isAlive()) {
                return;
            }
            boolean ready = false;
            try {
                HttpRequest req = HttpRequest.newBuilder(readyUri)
                        .timeout(Duration.ofSeconds(3))
                        .header("User-Agent", GoogleOidcVerifier.USER_AGENT)
                        .GET()
                        .build();
                HttpResponse<Void> resp = readyClient.send(req, HttpResponse.BodyHandlers.discarding());
                ready = (resp.statusCode() == 200);
            } catch (IOException ignored) {
                ready = false;
            } catch (InterruptedException e) {
                return;
            }
            if (ready) {
                consecutiveFailures = 0;
            } else {
                consecutiveFailures++;
                if (consecutiveFailures >= 3) {
                    retroStore.recordWarn(
                            "TUNNEL",
                            "CLOUDFLARED_UNHEALTHY_RESTART",
                            "3 consecutive /ready checks failed; restarting tunnel");
                    proc.destroy();
                    return;
                }
            }
        }
    }

    private static void publishEncryptedBeaconWithRetries(
            String wssUrl,
            RuntimeDaemonConfig runtimeConfig,
            BuildLockConfig config,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            ServerRetrospectiveStore retroStore,
            AtomicBoolean stopping,
            AtomicLong lastBeaconPublishAtMs,
            AtomicReference<String> lastBeaconStatus,
            PrintStream out,
            PrintStream err) {
        if (!runtimeConfig.beaconEnabled()) {
            lastBeaconStatus.set("DISABLED");
            return;
        }
        String topicId = EncryptedRendezvousBeacon.deriveTopicId(
                config.installationSaltHex(),
                serverIdentity.spkiSha256Hex(),
                config.pinnedClientSpkiSha256Hex());
        long[] backoffsMs = new long[]{0L, 2_000L, 5_000L, 12_000L, 25_000L};
        Exception lastErr = null;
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
                long nowMs = System.currentTimeMillis();
                String sealed = EncryptedRendezvousBeacon.sealBeacon(
                        wssUrl,
                        nowMs,
                        config.installationSaltHex(),
                        serverIdentity,
                        config.pinnedClientSpkiSha256Hex());
                EncryptedRendezvousBeacon.publishBeaconHttps(
                        runtimeConfig.beaconRelayUrl(),
                        topicId,
                        sealed,
                        8_000);
                lastBeaconPublishAtMs.set(nowMs);
                lastBeaconStatus.set("OK");
                retroStore.recordInfo("BEACON", "BEACON_PUBLISHED", "Encrypted rendezvous beacon published");
                out.println("[rog-term] Published SPKI-pinned ECDSA + AES-256-GCM auto-discovery beacon ("
                        + topicId.substring(0, 16) + "...)");
                return;
            } catch (Exception e) {
                lastErr = e;
            }
        }
        lastBeaconStatus.set("FAILED");
        String safeReason = (lastErr == null)
                ? "unknown"
                : ServerRetrospectiveStore.redactSensitiveTokens(lastErr.getClass().getSimpleName() + ": " + lastErr.getMessage());
        err.println("[rog-term] WARNING: Encrypted rendezvous beacon publish failed after retries (" + safeReason + ")");
        retroStore.recordWarn("BEACON", "BEACON_PUBLISH_FAILED", safeReason);
    }

    public static KeyStore loadServerKeyStore(BuildLockConfig config, char[] password)
            throws IOException, GeneralSecurityException {
        Objects.requireNonNull(config, "config must not be null");
        Optional<Path> explicitPath = config.serverKeystorePath();
        if (explicitPath.isPresent()) {
            Path fsPath = explicitPath.get();
            BuildLockConfig.verifyStrictOwnerOnlyFile(fsPath);
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream fsStream = Files.newInputStream(fsPath, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                ks.load(fsStream, password);
                return ks;
            }
        }
        return loadServerKeyStore(config.serverKeystoreResource(), password, config.lockedBuild());
    }

    public static KeyStore loadServerKeyStore(String resourceOrPath, char[] password)
            throws IOException, GeneralSecurityException {
        return loadServerKeyStore(resourceOrPath, password, false);
    }

    private static KeyStore loadServerKeyStore(String resourceOrPath, char[] password, boolean enforceOwnerOnlyOnFs)
            throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream cpStream = RogDaemonMain.class.getResourceAsStream(resourceOrPath)) {
            if (cpStream != null) {
                ks.load(cpStream, password);
                return ks;
            }
        }
        if (BuildLockConfig.DEFAULT_CERT_KEYSTORE_RESOURCE.equals(resourceOrPath)) {
            try (InputStream legacyStream = RogDaemonMain.class.getResourceAsStream(LEGACY_CLASSPATH_KEYSTORE)) {
                if (legacyStream != null) {
                    ks.load(legacyStream, password);
                    return ks;
                }
            }
        }
        Path fsPath = Path.of(resourceOrPath).toAbsolutePath().normalize();
        if (Files.isSymbolicLink(fsPath)) {
            throw new SecurityException("Refusing symbolic link server keystore: " + fsPath.getFileName());
        }
        if (!Files.isReadable(fsPath)) {
            throw new IOException("Server keystore not found on classpath or filesystem: " + fsPath.getFileName());
        }
        if (enforceOwnerOnlyOnFs) {
            BuildLockConfig.verifyStrictOwnerOnlyFile(fsPath);
        }
        try (InputStream fsStream = Files.newInputStream(fsPath, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
            ks.load(fsStream, password);
            return ks;
        }
    }
}
