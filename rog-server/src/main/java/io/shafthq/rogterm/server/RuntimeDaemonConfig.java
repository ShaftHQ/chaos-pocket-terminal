package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.EncryptedRendezvousBeacon;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;

/**
 * Immutable operational configuration for {@code rog-server} resolved with strict precedence:
 * {@code defaults < 0600 daemon.properties < ROG_* / ROGTERM_* env < CLI flags}
 * (RETRO-CARBON-12, RETRO-CARBON-17).
 *
 * <p>Operational tuning never weakens cryptographic build locks; all numeric bounds are strictly
 * clamped to safe operational ranges and desktop terminal overrides reject shell metacharacters.
 */
public record RuntimeDaemonConfig(
        int port,
        String bindHost,
        boolean internetTunnel,
        boolean tunnelOnly,
        boolean lanOnly,
        int relayPort,
        String cloudflaredToken,
        boolean beaconEnabled,
        String beaconRelayUrl,
        int beaconIntervalMin,
        int maxSessions,
        int scrollbackBytes,
        int initialReplayBytes,
        int exitedRetentionSec,
        int maxExitedSessions,
        int idleTimeoutMs,
        long authDeadlineMs,
        long pingIntervalMs,
        boolean tmuxDiscovery,
        String tmuxSocket,
        long tmuxPollMs,
        Path hooksDir,
        Path stateDir,
        String desktopTerminal) {

    public static final int DEFAULT_PORT = 9443;
    public static final int DEFAULT_RELAY_PORT = 9444;
    public static final String DEFAULT_BIND_HOST = "0.0.0.0";
    public static final String DEFAULT_DESKTOP_TERMINAL = "";

    public static final int DEFAULT_MAX_SESSIONS = 32;
    public static final int MIN_MAX_SESSIONS = 1;
    public static final int MAX_MAX_SESSIONS = 128;

    public static final int DEFAULT_SCROLLBACK_BYTES = 2 * 1024 * 1024;
    public static final int MIN_SCROLLBACK_BYTES = 262_144;
    public static final int MAX_SCROLLBACK_BYTES = 16_777_216;

    public static final int DEFAULT_INITIAL_REPLAY_BYTES = 256 * 1024;
    public static final int MIN_INITIAL_REPLAY_BYTES = 16_384;
    public static final int MAX_INITIAL_REPLAY_BYTES = 2_097_152;

    public static final int DEFAULT_EXITED_RETENTION_SEC = 900;
    public static final int MIN_EXITED_RETENTION_SEC = 60;
    public static final int MAX_EXITED_RETENTION_SEC = 86_400;

    public static final int DEFAULT_MAX_EXITED_SESSIONS = 24;
    public static final int MIN_MAX_EXITED_SESSIONS = 0;
    public static final int MAX_MAX_EXITED_SESSIONS = 64;

    public static final int DEFAULT_IDLE_TIMEOUT_MS = 120_000;
    public static final int MIN_IDLE_TIMEOUT_MS = 15_000;
    public static final int MAX_IDLE_TIMEOUT_MS = 600_000;

    public static final long DEFAULT_AUTH_DEADLINE_MS = 8_000L;
    public static final long MIN_AUTH_DEADLINE_MS = 3_000L;
    public static final long MAX_AUTH_DEADLINE_MS = 20_000L;

    public static final long DEFAULT_PING_INTERVAL_MS = 25_000L;
    public static final long MIN_PING_INTERVAL_MS = 10_000L;
    public static final long MAX_PING_INTERVAL_MS = 120_000L;

    public static final int DEFAULT_BEACON_INTERVAL_MIN = 90;
    public static final int MIN_BEACON_INTERVAL_MIN = 0;
    public static final int MAX_BEACON_INTERVAL_MIN = 720;

    public static final long DEFAULT_TMUX_POLL_MS = 1_200L;
    public static final long MIN_TMUX_POLL_MS = 500L;
    public static final long MAX_TMUX_POLL_MS = 10_000L;

    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    public RuntimeDaemonConfig {
        port = validatePort(port);
        relayPort = validatePort(relayPort);
        bindHost = (bindHost == null || bindHost.isBlank()) ? DEFAULT_BIND_HOST : bindHost.trim();
        cloudflaredToken = (cloudflaredToken == null) ? "" : cloudflaredToken.trim();
        if (tunnelOnly || !cloudflaredToken.isEmpty()) {
            internetTunnel = true;
        }
        beaconRelayUrl = validateRelayUrl(beaconRelayUrl);
        beaconIntervalMin = clampInt(beaconIntervalMin, MIN_BEACON_INTERVAL_MIN, MAX_BEACON_INTERVAL_MIN);
        maxSessions = clampInt(maxSessions, MIN_MAX_SESSIONS, MAX_MAX_SESSIONS);
        scrollbackBytes = clampInt(scrollbackBytes, MIN_SCROLLBACK_BYTES, MAX_SCROLLBACK_BYTES);
        initialReplayBytes = Math.min(
                scrollbackBytes,
                clampInt(initialReplayBytes, MIN_INITIAL_REPLAY_BYTES, MAX_INITIAL_REPLAY_BYTES));
        exitedRetentionSec = clampInt(exitedRetentionSec, MIN_EXITED_RETENTION_SEC, MAX_EXITED_RETENTION_SEC);
        maxExitedSessions = clampInt(maxExitedSessions, MIN_MAX_EXITED_SESSIONS, MAX_MAX_EXITED_SESSIONS);
        idleTimeoutMs = clampInt(idleTimeoutMs, MIN_IDLE_TIMEOUT_MS, MAX_IDLE_TIMEOUT_MS);
        authDeadlineMs = clampLong(authDeadlineMs, MIN_AUTH_DEADLINE_MS, MAX_AUTH_DEADLINE_MS);
        pingIntervalMs = clampLong(pingIntervalMs, MIN_PING_INTERVAL_MS, MAX_PING_INTERVAL_MS);
        tmuxSocket = (tmuxSocket == null) ? "" : tmuxSocket.trim();
        tmuxPollMs = clampLong(tmuxPollMs, MIN_TMUX_POLL_MS, MAX_TMUX_POLL_MS);
        hooksDir = (hooksDir == null) ? defaultHooksDir(System.getenv()) : hooksDir.toAbsolutePath().normalize();
        stateDir = (stateDir == null) ? defaultStateDir(System.getenv()) : stateDir.toAbsolutePath().normalize();
        desktopTerminal = DesktopTerminalLauncher.validateConfiguredDesktopTerminal(
                desktopTerminal == null ? DEFAULT_DESKTOP_TERMINAL : desktopTerminal);
    }

    /** Backward-compatible 23-argument constructor delegating {@code desktopTerminal = ""}. */
    public RuntimeDaemonConfig(
            int port,
            String bindHost,
            boolean internetTunnel,
            boolean tunnelOnly,
            boolean lanOnly,
            int relayPort,
            String cloudflaredToken,
            boolean beaconEnabled,
            String beaconRelayUrl,
            int beaconIntervalMin,
            int maxSessions,
            int scrollbackBytes,
            int initialReplayBytes,
            int exitedRetentionSec,
            int maxExitedSessions,
            int idleTimeoutMs,
            long authDeadlineMs,
            long pingIntervalMs,
            boolean tmuxDiscovery,
            String tmuxSocket,
            long tmuxPollMs,
            Path hooksDir,
            Path stateDir) {
        this(
                port,
                bindHost,
                internetTunnel,
                tunnelOnly,
                lanOnly,
                relayPort,
                cloudflaredToken,
                beaconEnabled,
                beaconRelayUrl,
                beaconIntervalMin,
                maxSessions,
                scrollbackBytes,
                initialReplayBytes,
                exitedRetentionSec,
                maxExitedSessions,
                idleTimeoutMs,
                authDeadlineMs,
                pingIntervalMs,
                tmuxDiscovery,
                tmuxSocket,
                tmuxPollMs,
                hooksDir,
                stateDir,
                DEFAULT_DESKTOP_TERMINAL);
    }

    /** Validated desktop GUI terminal override configured via {@code ROG_DESKTOP_TERMINAL}. */
    public String desktopTerminalOverride() {
        return desktopTerminal;
    }

    public static RuntimeDaemonConfig defaults() {
        Map<String, String> sysEnv = System.getenv();
        return new RuntimeDaemonConfig(
                DEFAULT_PORT,
                DEFAULT_BIND_HOST,
                false,
                false,
                false,
                DEFAULT_RELAY_PORT,
                "",
                true,
                EncryptedRendezvousBeacon.DEFAULT_RELAY_BASE_URL,
                DEFAULT_BEACON_INTERVAL_MIN,
                DEFAULT_MAX_SESSIONS,
                DEFAULT_SCROLLBACK_BYTES,
                DEFAULT_INITIAL_REPLAY_BYTES,
                DEFAULT_EXITED_RETENTION_SEC,
                DEFAULT_MAX_EXITED_SESSIONS,
                DEFAULT_IDLE_TIMEOUT_MS,
                DEFAULT_AUTH_DEADLINE_MS,
                DEFAULT_PING_INTERVAL_MS,
                true,
                "",
                DEFAULT_TMUX_POLL_MS,
                defaultHooksDir(sysEnv),
                defaultStateDir(sysEnv),
                DEFAULT_DESKTOP_TERMINAL);
    }

    public static final class Builder {
        private int port = DEFAULT_PORT;
        private String bindHost = DEFAULT_BIND_HOST;
        private boolean internetTunnel = false;
        private boolean tunnelOnly = false;
        private boolean lanOnly = false;
        private int relayPort = DEFAULT_RELAY_PORT;
        private String cloudflaredToken = "";
        private boolean beaconEnabled = true;
        private String beaconRelayUrl = EncryptedRendezvousBeacon.DEFAULT_RELAY_BASE_URL;
        private int beaconIntervalMin = DEFAULT_BEACON_INTERVAL_MIN;
        private int maxSessions = DEFAULT_MAX_SESSIONS;
        private int scrollbackBytes = DEFAULT_SCROLLBACK_BYTES;
        private int initialReplayBytes = DEFAULT_INITIAL_REPLAY_BYTES;
        private int exitedRetentionSec = DEFAULT_EXITED_RETENTION_SEC;
        private int maxExitedSessions = DEFAULT_MAX_EXITED_SESSIONS;
        private int idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS;
        private long authDeadlineMs = DEFAULT_AUTH_DEADLINE_MS;
        private long pingIntervalMs = DEFAULT_PING_INTERVAL_MS;
        private boolean tmuxDiscovery = true;
        private String tmuxSocket = "";
        private long tmuxPollMs = DEFAULT_TMUX_POLL_MS;
        private Path hooksDir;
        private Path stateDir;
        private String desktopTerminal = DEFAULT_DESKTOP_TERMINAL;

        public Builder(Map<String, String> env) {
            Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
            this.hooksDir = defaultHooksDir(safeEnv);
            this.stateDir = defaultStateDir(safeEnv);
        }

        public Builder port(int v) { this.port = validatePort(v); return this; }
        public Builder bindHost(String v) { if (v != null && !v.isBlank()) this.bindHost = v.trim(); return this; }
        public Builder internetTunnel(boolean v) { this.internetTunnel = v; return this; }
        public Builder tunnelOnly(boolean v) { this.tunnelOnly = v; if (v) this.internetTunnel = true; return this; }
        public Builder lanOnly(boolean v) { this.lanOnly = v; return this; }
        public Builder relayPort(int v) { this.relayPort = validatePort(v); return this; }
        public Builder cloudflaredToken(String v) {
            if (v != null) {
                this.cloudflaredToken = v.trim();
                if (!this.cloudflaredToken.isEmpty()) {
                    this.internetTunnel = true;
                }
            }
            return this;
        }
        public Builder beaconEnabled(boolean v) { this.beaconEnabled = v; return this; }
        public Builder beaconRelayUrl(String v) { if (v != null && !v.isBlank()) this.beaconRelayUrl = v.trim(); return this; }
        public Builder beaconIntervalMin(int v) { this.beaconIntervalMin = v; return this; }
        public Builder maxSessions(int v) { this.maxSessions = v; return this; }
        public Builder scrollbackBytes(int v) { this.scrollbackBytes = v; return this; }
        public Builder initialReplayBytes(int v) { this.initialReplayBytes = v; return this; }
        public Builder exitedRetentionSec(int v) { this.exitedRetentionSec = v; return this; }
        public Builder maxExitedSessions(int v) { this.maxExitedSessions = v; return this; }
        public Builder idleTimeoutMs(int v) { this.idleTimeoutMs = v; return this; }
        public Builder authDeadlineMs(long v) { this.authDeadlineMs = v; return this; }
        public Builder pingIntervalMs(long v) { this.pingIntervalMs = v; return this; }
        public Builder tmuxDiscovery(boolean v) { this.tmuxDiscovery = v; return this; }
        public Builder tmuxSocket(String v) { this.tmuxSocket = (v == null) ? "" : v.trim(); return this; }
        public Builder tmuxPollMs(long v) { this.tmuxPollMs = v; return this; }
        public Builder hooksDir(Path v) { if (v != null) this.hooksDir = v; return this; }
        public Builder stateDir(Path v) { if (v != null) this.stateDir = v; return this; }
        public Builder desktopTerminal(String v) {
            this.desktopTerminal = DesktopTerminalLauncher.validateConfiguredDesktopTerminal(
                    v == null ? DEFAULT_DESKTOP_TERMINAL : v);
            return this;
        }

        public void applyProperties(Properties props) {
            if (props == null) {
                return;
            }
            optProp(props, "port", "ROGTERM_PORT").ifPresent(v -> port(Integer.parseInt(v)));
            optProp(props, "bindHost", "ROGTERM_BIND_HOST").ifPresent(this::bindHost);
            optProp(props, "internetTunnel", "ROGTERM_INTERNET_TUNNEL").ifPresent(v -> internetTunnel(parseStrictBool(v)));
            optProp(props, "tunnelOnly", "ROGTERM_TUNNEL_ONLY").ifPresent(v -> tunnelOnly(parseStrictBool(v)));
            optProp(props, "lanOnly", "ROGTERM_LAN_ONLY").ifPresent(v -> lanOnly(parseStrictBool(v)));
            optProp(props, "relayPort", "tunnelPort", "ROGTERM_TUNNEL_PORT").ifPresent(v -> relayPort(Integer.parseInt(v)));
            optProp(props, "cloudflaredToken", "ROGTERM_CLOUDFLARED_TOKEN").ifPresent(this::cloudflaredToken);
            optProp(props, "cloudflaredTokenFile", "ROGTERM_CLOUDFLARED_TOKEN_FILE")
                    .ifPresent(p -> cloudflaredToken(readOwnerOnlyTokenFile(Path.of(p))));
            optProp(props, "beaconEnabled", "ROGTERM_BEACON_ENABLED").ifPresent(v -> beaconEnabled(parseStrictBool(v)));
            optProp(props, "beaconRelayUrl", "ROGTERM_BEACON_RELAY_URL").ifPresent(this::beaconRelayUrl);
            optProp(props, "beaconIntervalMin", "ROGTERM_BEACON_INTERVAL_MIN").ifPresent(v -> beaconIntervalMin(Integer.parseInt(v)));
            optProp(props, "maxSessions", "ROGTERM_MAX_SESSIONS").ifPresent(v -> maxSessions(Integer.parseInt(v)));
            optProp(props, "scrollbackBytes", "ROGTERM_SCROLLBACK_BYTES").ifPresent(v -> scrollbackBytes(Integer.parseInt(v)));
            optProp(props, "initialReplayBytes", "ROGTERM_INITIAL_REPLAY_BYTES").ifPresent(v -> initialReplayBytes(Integer.parseInt(v)));
            optProp(props, "exitedRetentionSec", "ROGTERM_EXITED_RETENTION_SEC").ifPresent(v -> exitedRetentionSec(Integer.parseInt(v)));
            optProp(props, "maxExitedSessions", "ROGTERM_MAX_EXITED_SESSIONS").ifPresent(v -> maxExitedSessions(Integer.parseInt(v)));
            optProp(props, "idleTimeoutMs", "ROGTERM_IDLE_TIMEOUT_MS").ifPresent(v -> idleTimeoutMs(Integer.parseInt(v)));
            optProp(props, "authDeadlineMs", "ROGTERM_AUTH_DEADLINE_MS").ifPresent(v -> authDeadlineMs(Long.parseLong(v)));
            optProp(props, "pingIntervalMs", "ROGTERM_PING_INTERVAL_MS").ifPresent(v -> pingIntervalMs(Long.parseLong(v)));
            optProp(props, "tmuxDiscovery", "ROGTERM_TMUX_DISCOVERY").ifPresent(v -> tmuxDiscovery(parseStrictBool(v)));
            optProp(props, "tmuxSocket", "ROGTERM_TMUX_SOCKET").ifPresent(this::tmuxSocket);
            optProp(props, "tmuxPollMs", "ROGTERM_TMUX_POLL_MS").ifPresent(v -> tmuxPollMs(Long.parseLong(v)));
            optProp(props, "hooksDir", "ROGTERM_HOOKS_DIR").ifPresent(v -> hooksDir(Path.of(v)));
            optProp(props, "stateDir", "ROGTERM_STATE_DIR").ifPresent(v -> stateDir(Path.of(v)));
            optProp(props, "desktopTerminal", "desktop.terminal", "ROG_DESKTOP_TERMINAL", "ROGTERM_DESKTOP_TERMINAL")
                    .ifPresent(this::desktopTerminal);
        }

        public void applyEnvironment(Map<String, String> env) {
            if (env == null || env.isEmpty()) {
                return;
            }
            optEnv(env, "ROGTERM_PORT").ifPresent(v -> port(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_BIND_HOST").ifPresent(this::bindHost);
            optEnv(env, "ROGTERM_INTERNET_TUNNEL").ifPresent(v -> internetTunnel(parseStrictBool(v)));
            optEnv(env, "ROGTERM_TUNNEL_ONLY").ifPresent(v -> tunnelOnly(parseStrictBool(v)));
            optEnv(env, "ROGTERM_LAN_ONLY").ifPresent(v -> lanOnly(parseStrictBool(v)));
            optEnv(env, "ROGTERM_TUNNEL_PORT").ifPresent(v -> relayPort(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_CLOUDFLARED_TOKEN").ifPresent(this::cloudflaredToken);
            optEnv(env, "ROGTERM_CLOUDFLARED_TOKEN_FILE")
                    .ifPresent(p -> cloudflaredToken(readOwnerOnlyTokenFile(Path.of(p))));
            optEnv(env, "ROGTERM_BEACON_ENABLED").ifPresent(v -> beaconEnabled(parseStrictBool(v)));
            optEnv(env, "ROGTERM_BEACON_RELAY_URL").ifPresent(this::beaconRelayUrl);
            optEnv(env, "ROGTERM_BEACON_INTERVAL_MIN").ifPresent(v -> beaconIntervalMin(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_MAX_SESSIONS").ifPresent(v -> maxSessions(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_SCROLLBACK_BYTES").ifPresent(v -> scrollbackBytes(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_INITIAL_REPLAY_BYTES").ifPresent(v -> initialReplayBytes(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_EXITED_RETENTION_SEC").ifPresent(v -> exitedRetentionSec(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_MAX_EXITED_SESSIONS").ifPresent(v -> maxExitedSessions(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_IDLE_TIMEOUT_MS").ifPresent(v -> idleTimeoutMs(Integer.parseInt(v)));
            optEnv(env, "ROGTERM_AUTH_DEADLINE_MS").ifPresent(v -> authDeadlineMs(Long.parseLong(v)));
            optEnv(env, "ROGTERM_PING_INTERVAL_MS").ifPresent(v -> pingIntervalMs(Long.parseLong(v)));
            optEnv(env, "ROGTERM_TMUX_DISCOVERY").ifPresent(v -> tmuxDiscovery(parseStrictBool(v)));
            optEnv(env, "ROGTERM_TMUX_SOCKET").ifPresent(this::tmuxSocket);
            optEnv(env, "ROGTERM_TMUX_POLL_MS").ifPresent(v -> tmuxPollMs(Long.parseLong(v)));
            optEnv(env, "CHAOS_TERM_SIGNALS_DIR").ifPresent(v -> hooksDir(Path.of(v)));
            optEnv(env, "ROGTERM_HOOKS_DIR").ifPresent(v -> hooksDir(Path.of(v)));
            optEnv(env, "ROGTERM_STATE_DIR").ifPresent(v -> stateDir(Path.of(v)));
            optEnv(env, "ROGTERM_DESKTOP_TERMINAL").ifPresent(this::desktopTerminal);
            optEnv(env, "ROG_DESKTOP_TERMINAL").ifPresent(this::desktopTerminal);
        }

        public RuntimeDaemonConfig build() {
            return new RuntimeDaemonConfig(
                    port,
                    bindHost,
                    internetTunnel,
                    tunnelOnly,
                    lanOnly,
                    relayPort,
                    cloudflaredToken,
                    beaconEnabled,
                    beaconRelayUrl,
                    beaconIntervalMin,
                    maxSessions,
                    scrollbackBytes,
                    initialReplayBytes,
                    exitedRetentionSec,
                    maxExitedSessions,
                    idleTimeoutMs,
                    authDeadlineMs,
                    pingIntervalMs,
                    tmuxDiscovery,
                    tmuxSocket,
                    tmuxPollMs,
                    hooksDir,
                    stateDir,
                    desktopTerminal);
        }
    }

    public static Builder builderWithFileAndEnv(Path explicitDaemonPropsPath, Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        Builder b = new Builder(safeEnv);
        Path propsPath = resolveDaemonPropsPath(explicitDaemonPropsPath, safeEnv);
        if (propsPath != null) {
            BuildLockConfig.verifyStrictOwnerOnlyFile(propsPath);
            Properties props = new Properties();
            try (InputStream in = Files.newInputStream(propsPath, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]));
                 InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                props.load(reader);
            } catch (IOException e) {
                throw new SecurityException("Failed to read daemon properties file: " + propsPath.getFileName(), e);
            }
            b.applyProperties(props);
        }
        b.applyEnvironment(safeEnv);
        return b;
    }

    public static String readOwnerOnlyTokenFile(Path tokenFile) {
        Objects.requireNonNull(tokenFile, "tokenFile must not be null");
        Path normalized = tokenFile.toAbsolutePath().normalize();
        BuildLockConfig.verifyStrictOwnerOnlyFile(normalized);
        try (InputStream in = Files.newInputStream(normalized, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
            byte[] raw = in.readNBytes(16_385);
            if (raw.length > 16_384) {
                throw new IllegalArgumentException("Cloudflare token file exceeds 16 KiB cap");
            }
            String token = new String(raw, StandardCharsets.UTF_8).trim();
            if (token.isEmpty()) {
                throw new IllegalArgumentException("Cloudflare token file is empty");
            }
            return token;
        } catch (IOException e) {
            throw new SecurityException("Failed to read cloudflared token file: " + normalized.getFileName(), e);
        }
    }

    private static Path resolveDaemonPropsPath(Path explicitPath, Map<String, String> env) {
        if (explicitPath != null) {
            return explicitPath.toAbsolutePath().normalize();
        }
        String envPath = env.get("ROGTERM_DAEMON_PROPS");
        if (envPath != null && !envPath.isBlank()) {
            return Path.of(envPath.trim()).toAbsolutePath().normalize();
        }
        String xdg = env.get("XDG_CONFIG_HOME");
        Path candidate = null;
        if (xdg != null && !xdg.isBlank()) {
            candidate = Path.of(xdg.trim(), "rog-pocket-term", "daemon.properties").toAbsolutePath().normalize();
        } else {
            String home = System.getProperty("user.home", "");
            if (home != null && !home.isBlank()) {
                candidate = Path.of(home, ".config", "rog-pocket-term", "daemon.properties").toAbsolutePath().normalize();
            }
        }
        if (candidate != null
                && (Files.isSymbolicLink(candidate) || Files.exists(candidate, LinkOption.NOFOLLOW_LINKS))) {
            return candidate;
        }
        return null;
    }

    public static Path defaultHooksDir(Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        String envDir = safeEnv.get(HookSignalReader.ENV_SIGNALS_DIR);
        if (envDir != null && !envDir.isBlank()) {
            return Path.of(envDir.trim()).toAbsolutePath().normalize();
        }
        String home = System.getProperty("user.home", "/tmp");
        return Path.of(home, ".cache", "chaos-pocket-term", "signals").toAbsolutePath().normalize();
    }

    public static Path defaultStateDir(Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        String xdgState = safeEnv.get("XDG_STATE_HOME");
        if (xdgState != null && !xdgState.isBlank()) {
            return Path.of(xdgState.trim(), "rog-pocket-term").toAbsolutePath().normalize();
        }
        String home = System.getProperty("user.home", "/tmp");
        return Path.of(home, ".local", "state", "rog-pocket-term").toAbsolutePath().normalize();
    }

    public static boolean parseStrictBool(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("Boolean value must not be null");
        }
        String s = raw.trim().toLowerCase(Locale.ROOT);
        return switch (s) {
            case "true", "1", "yes", "on" -> true;
            case "false", "0", "no", "off" -> false;
            default -> throw new IllegalArgumentException("Expected true|false boolean, got: " + raw);
        };
    }

    private static java.util.Optional<String> optProp(Properties props, String... keys) {
        for (String key : keys) {
            String val = props.getProperty(key);
            if (val != null && !val.isBlank()) {
                return java.util.Optional.of(val.trim());
            }
        }
        return java.util.Optional.empty();
    }

    private static java.util.Optional<String> optEnv(Map<String, String> env, String key) {
        String val = env.get(key);
        if (val != null && !val.isBlank()) {
            return java.util.Optional.of(val.trim());
        }
        return java.util.Optional.empty();
    }

    private static int validatePort(int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port out of range [1..65535]: " + port);
        }
        return port;
    }

    private static String validateRelayUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return EncryptedRendezvousBeacon.DEFAULT_RELAY_BASE_URL;
        }
        String trimmed = rawUrl.trim();
        while (trimmed.endsWith("/") && trimmed.length() > "https://x".length()) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid beaconRelayUrl URI: " + rawUrl, e);
        }
        String scheme = (uri.getScheme() == null) ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = (uri.getHost() == null) ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        boolean https = "https".equals(scheme) && !host.isEmpty();
        boolean loopbackHttp = "http".equals(scheme)
                && ("127.0.0.1".equals(host) || "localhost".equals(host) || "[::1]".equals(host) || "::1".equals(host));
        if (!https && !loopbackHttp) {
            throw new IllegalArgumentException("beaconRelayUrl must use https:// scheme: " + rawUrl);
        }
        return trimmed;
    }

    public static int clampInt(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    public static long clampLong(long value, long min, long max) {
        return Math.max(min, Math.min(max, value));
    }
}
