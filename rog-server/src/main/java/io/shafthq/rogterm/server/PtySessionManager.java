package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.TerminalAgentStateDetector;
import io.shafthq.rogterm.core.WsEnvelope;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Real POSIX PTY terminal session multiplexer with extracted {@code 0500} SHA-256-verified Python 3
 * {@code pty.openpty()} bridges (RETRO-CARBON-12), configurable scrollback ring buffer, sequence-watermarked
 * reconnect delta catch-up (RETRO-CARBON-08), custom tab title locking, live {@code /proc/<pid>/cwd}
 * refresh, and size-neutral passive {@code tmux} session discovery/attach ({@code -f ignore-size}).
 */
public final class PtySessionManager implements AutoCloseable {

    public static final int SCROLLBACK_BUFFER_BYTES = 2 * 1024 * 1024;
    public static final int INITIAL_TAIL_REPLAY_BYTES = 256 * 1024;
    public static final int REPLAY_CHUNK_BYTES = 32 * 1024;
    public static final int BOOTSTRAP_DRAIN_CHUNK_BYTES = 16 * 1024;
    public static final int BRIDGE_DATA_SUBFRAME_BYTES = 8 * 1024;
    public static final int MAX_RECENT_EXITED_SESSIONS = 16;
    public static final long RECENT_EXITED_SCROLLBACK_TTL_MS = TimeUnit.MINUTES.toMillis(10);
    public static final long PROC_WALK_MIN_INTERVAL_MS = 200L;
    public static final long TMUX_POLL_INTERVAL_MS = 1_200L;
    public static final long DETECTOR_TICK_INTERVAL_MS = 500L;

    public static final String POSIX_BRIDGE_RESOURCE = "/bridges/posix_pty_bridge.py";
    public static final String TMUX_BRIDGE_RESOURCE = "/bridges/tmux_raw_bridge.py";
    public static final String WINDOWS_CONPTY_BRIDGE_RESOURCE = "/bridges/windows_conpty_bridge.ps1";
    public static final String WINDOWS_DESKTOP_ATTACH_RESOURCE = "/bridges/windows_desktop_attach.ps1";
    public static final String POSIX_DESKTOP_ATTACH_RESOURCE = "/bridges/posix_desktop_attach.py";

    private static final byte BRIDGE_OP_DATA = 0x01;
    private static final byte BRIDGE_OP_RESIZE = 0x02;
    private static final byte BRIDGE_OP_SIGNAL = 0x03;
    private static final byte BRIDGE_OP_CLOSE = 0x04;
    private static final byte BRIDGE_OP_PASSIVE_SIZE = 0x05;

    private static final int MAX_RETAINED_RECENT_ALERTS = 32;
    private static final long RECENT_ALERT_RETENTION_MS = 90_000L;
    private static final long DISCOVERY_MIN_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(350);

    private static final Set<PosixFilePermission> PERMS_0500 =
            PosixFilePermissions.fromString("r-x------");
    private static final Set<PosixFilePermission> PERMS_0700 =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    private static final byte[] POSIX_BRIDGE_BYTES = loadRequiredBridgeResource(POSIX_BRIDGE_RESOURCE);
    private static final String POSIX_BRIDGE_SHA256 = sha256Hex(POSIX_BRIDGE_BYTES);
    private static final byte[] TMUX_BRIDGE_BYTES = loadRequiredBridgeResource(TMUX_BRIDGE_RESOURCE);
    private static final String TMUX_BRIDGE_SHA256 = sha256Hex(TMUX_BRIDGE_BYTES);
    private static final byte[] WINDOWS_CONPTY_BRIDGE_BYTES =
            loadRequiredBridgeResource(WINDOWS_CONPTY_BRIDGE_RESOURCE);
    private static final String WINDOWS_CONPTY_BRIDGE_SHA256 = sha256Hex(WINDOWS_CONPTY_BRIDGE_BYTES);
    private static final byte[] WINDOWS_DESKTOP_ATTACH_BYTES =
            loadRequiredBridgeResource(WINDOWS_DESKTOP_ATTACH_RESOURCE);
    private static final String WINDOWS_DESKTOP_ATTACH_SHA256 = sha256Hex(WINDOWS_DESKTOP_ATTACH_BYTES);
    private static final byte[] POSIX_DESKTOP_ATTACH_BYTES =
            loadRequiredBridgeResource(POSIX_DESKTOP_ATTACH_RESOURCE);
    private static final String POSIX_DESKTOP_ATTACH_SHA256 = sha256Hex(POSIX_DESKTOP_ATTACH_BYTES);

    private static final Object BRIDGE_MATERIALIZE_LOCK = new Object();
    private static Path sharedDefaultBridgeDir;

    private record MirrorOutputAdapter(BiConsumer<byte[], Boolean> delegate) implements SessionOutputListener {
        @Override
        public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {
            if (chunk != null && chunk.length > 0) {
                delegate.accept(chunk, isReplay);
            }
        }
    }

    @FunctionalInterface
    public interface SessionOutputListener {
        void onOutput(String sessionId, byte[] chunk, boolean isReplay);

        default void onOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
            onOutput(sessionId, chunk, isReplay);
        }

        default void onOutputWatermarked(
                String sessionId,
                byte[] chunk,
                boolean isReplay,
                boolean partialReplay,
                long startOffset,
                long endOffset) {
            onOutput(sessionId, chunk, isReplay, partialReplay);
        }
    }

    @FunctionalInterface
    public interface SessionAlertListener {
        void onAlert(WsEnvelope alertEnvelope);
    }

    @FunctionalInterface
    public interface QuietResumeConsumer {
        void onCatchup(byte[] chunk, boolean isReplay, boolean partialReplay, boolean replayComplete);

        default void onCatchupWatermarked(
                byte[] chunk,
                boolean isReplay,
                boolean partialReplay,
                boolean replayComplete,
                long startOffset,
                long endOffset) {
            onCatchup(chunk, isReplay, partialReplay, replayComplete);
        }
    }

    public static final class SubscribeReplayOutcome {
        private final boolean subscribed;
        private final boolean truncated;
        private final long endOffset;

        public SubscribeReplayOutcome(boolean subscribed, boolean truncated) {
            this(subscribed, truncated, 0L);
        }

        public SubscribeReplayOutcome(boolean subscribed, boolean truncated, long endOffset) {
            this.subscribed = subscribed;
            this.truncated = truncated;
            this.endOffset = endOffset;
        }

        public boolean subscribed() {
            return subscribed;
        }

        public boolean truncated() {
            return truncated;
        }

        public long endOffset() {
            return endOffset;
        }
    }

    record ExitedScrollbackSnapshot(
            String sessionId,
            int exitCode,
            String title,
            String cwd,
            byte[] tailBytes,
            long totalBytesWritten,
            byte[] modeHealPrefix,
            long exitedAtMillis) {}

    private final boolean windowsFallbackMode;
    private final String tmuxSocketName;
    private final boolean enableTmuxDiscovery;
    private final int maxSessions;
    private final int scrollbackBufferBytes;
    private final int initialTailReplayBytes;
    private final int maxRecentExitedSessions;
    private final long recentExitedTtlMs;
    private final Path bridgeRuntimeDirOverride;
    private final Path stateDirOverride;
    private final String configuredDesktopTerminal;
    private final ServerRetrospectiveStore retroStore;
    private final Object mirrorServerLock = new Object();
    private final DesktopConsoleMirrorServer.MirrorSessionHost mirrorSessionHost;
    private volatile DesktopConsoleMirrorServer desktopMirrorServer;

    private final ConcurrentHashMap<String, ManagedSession> sessionsById = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ExitedScrollbackSnapshot> recentlyExitedScrollbacks =
            new ConcurrentHashMap<>();
    private final ArrayDeque<String> recentlyExitedOrder = new ArrayDeque<>();
    private final Object exitedSnapshotLock = new Object();
    private final ArrayDeque<WsEnvelope> recentAlerts = new ArrayDeque<>(MAX_RETAINED_RECENT_ALERTS);
    private final Object recentAlertsLock = new Object();
    private final ConcurrentHashMap<String, String> attachedTmuxSessionIds = new ConcurrentHashMap<>();
    private final Set<String> detachedTmuxNames = ConcurrentHashMap.newKeySet();
    private final Set<String> spawningTmuxNames = ConcurrentHashMap.newKeySet();
    private final CopyOnWriteArrayList<Consumer<List<SessionSummary>>> sessionListListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Consumer<String>> newSessionListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<BiConsumer<String, Integer>> sessionExitListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<SessionAlertListener> sessionAlertListeners =
            new CopyOnWriteArrayList<>();
    private final LinuxProcTreeInspector procInspector;
    private final HookSignalReader hookSignalReader;
    private final AtomicLong alertSequenceGenerator = new AtomicLong(0L);
    private final Object discoveryLock = new Object();
    private final Object spawnLock = new Object();
    private final AtomicInteger deskOrdinalCounter = new AtomicInteger(0);
    private final ConcurrentHashMap<String, Integer> tmuxOrdinals = new ConcurrentHashMap<>();
    private final ScheduledExecutorService scheduler;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private volatile Boolean tmuxBinaryAvailable;
    private volatile boolean initialDiscoveryCompleted = false;
    private volatile long lastDiscoveryFinishNanos = 0L;

    public PtySessionManager() {
        this(true, null, new LinuxProcTreeInspector());
    }

    public PtySessionManager(boolean enableTmuxDiscovery, String tmuxSocketName) {
        this(enableTmuxDiscovery, tmuxSocketName, new LinuxProcTreeInspector());
    }

    public PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            LinuxProcTreeInspector procInspector) {
        this(enableTmuxDiscovery, tmuxSocketName, procInspector, HookSignalReader.fromEnvironment());
    }

    public PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader) {
        this(
                enableTmuxDiscovery,
                tmuxSocketName,
                TMUX_POLL_INTERVAL_MS,
                RuntimeDaemonConfig.DEFAULT_MAX_SESSIONS,
                SCROLLBACK_BUFFER_BYTES,
                INITIAL_TAIL_REPLAY_BYTES,
                MAX_RECENT_EXITED_SESSIONS,
                RECENT_EXITED_SCROLLBACK_TTL_MS,
                null,
                null,
                "",
                ServerRetrospectiveStore.inMemory(),
                procInspector,
                hookSignalReader);
    }

    public PtySessionManager(RuntimeDaemonConfig runtimeConfig) {
        this(
                runtimeConfig,
                new LinuxProcTreeInspector(),
                new HookSignalReader(Objects.requireNonNull(runtimeConfig, "runtimeConfig").hooksDir()));
    }

    public PtySessionManager(
            RuntimeDaemonConfig runtimeConfig,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader) {
        this(
                runtimeConfig,
                procInspector,
                hookSignalReader,
                Objects.requireNonNull(runtimeConfig, "runtimeConfig").stateDir() != null
                        ? new ServerRetrospectiveStore(runtimeConfig.stateDir())
                        : ServerRetrospectiveStore.inMemory());
    }

    public PtySessionManager(
            RuntimeDaemonConfig runtimeConfig,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader,
            ServerRetrospectiveStore retroStore) {
        this(
                Objects.requireNonNull(runtimeConfig, "runtimeConfig").tmuxDiscovery(),
                runtimeConfig.tmuxSocket(),
                runtimeConfig.tmuxPollMs(),
                runtimeConfig.maxSessions(),
                runtimeConfig.scrollbackBytes(),
                runtimeConfig.initialReplayBytes(),
                runtimeConfig.maxExitedSessions(),
                TimeUnit.SECONDS.toMillis(runtimeConfig.exitedRetentionSec()),
                runtimeConfig.stateDir() != null ? runtimeConfig.stateDir().resolve("bridges") : null,
                runtimeConfig.stateDir(),
                runtimeConfig.desktopTerminal(),
                retroStore != null ? retroStore : ServerRetrospectiveStore.inMemory(),
                procInspector,
                hookSignalReader);
    }

    private PtySessionManager(
            boolean enableTmuxDiscovery,
            String tmuxSocketName,
            long tmuxPollIntervalMs,
            int maxSessions,
            int scrollbackBufferBytes,
            int initialTailReplayBytes,
            int maxRecentExitedSessions,
            long recentExitedTtlMs,
            Path bridgeRuntimeDirOverride,
            Path stateDirOverride,
            String configuredDesktopTerminal,
            ServerRetrospectiveStore retroStore,
            LinuxProcTreeInspector procInspector,
            HookSignalReader hookSignalReader) {
        this.windowsFallbackMode = isWindowsHost();
        this.enableTmuxDiscovery = enableTmuxDiscovery && !this.windowsFallbackMode;
        this.tmuxSocketName = (tmuxSocketName == null || tmuxSocketName.isBlank())
                ? null
                : tmuxSocketName.trim();
        this.maxSessions = Math.max(1, maxSessions);
        this.scrollbackBufferBytes = Math.max(16_384, scrollbackBufferBytes);
        this.initialTailReplayBytes = Math.min(this.scrollbackBufferBytes, Math.max(4_096, initialTailReplayBytes));
        this.maxRecentExitedSessions = Math.max(0, maxRecentExitedSessions);
        this.recentExitedTtlMs = Math.max(1_000L, recentExitedTtlMs);
        this.bridgeRuntimeDirOverride = bridgeRuntimeDirOverride;
        this.stateDirOverride = stateDirOverride;
        this.configuredDesktopTerminal = configuredDesktopTerminal == null ? "" : configuredDesktopTerminal.trim();
        this.retroStore = retroStore != null ? retroStore : ServerRetrospectiveStore.inMemory();
        this.procInspector = Objects.requireNonNull(procInspector, "procInspector must not be null");
        this.hookSignalReader = Objects.requireNonNull(hookSignalReader, "hookSignalReader must not be null");
        this.mirrorSessionHost = createMirrorSessionHost();
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "rogterm-tmux-poller");
            t.setDaemon(true);
            return t;
        });
        if (this.enableTmuxDiscovery) {
            long safePollMs = Math.max(500L, tmuxPollIntervalMs);
            this.scheduler.scheduleWithFixedDelay(
                    this::discoverAndAttachTmuxSessionsSafe,
                    0L,
                    safePollMs,
                    TimeUnit.MILLISECONDS);
        }
        this.scheduler.scheduleWithFixedDelay(
                this::evaluateAllSessionsDetectorsSafe,
                DETECTOR_TICK_INTERVAL_MS,
                DETECTOR_TICK_INTERVAL_MS,
                TimeUnit.MILLISECONDS);
    }

    public int initialTailReplayBytes() {
        return initialTailReplayBytes;
    }

    public int activeSessionsCount() {
        return sessionsById.size();
    }

    public int retainedExitedSessionsCount() {
        return recentlyExitedScrollbacks.size();
    }

    public static boolean isWindowsHost() {
        return System.getProperty("os.name", "")
                .toLowerCase(Locale.ROOT)
                .contains("win");
    }

    public static String posixBridgeResourceSha256() {
        return POSIX_BRIDGE_SHA256;
    }

    public static String tmuxBridgeResourceSha256() {
        return TMUX_BRIDGE_SHA256;
    }

    public static String windowsConptyBridgeResourceSha256() {
        return WINDOWS_CONPTY_BRIDGE_SHA256;
    }

    public static String windowsDesktopAttachResourceSha256() {
        return WINDOWS_DESKTOP_ATTACH_SHA256;
    }

    public static String posixDesktopAttachResourceSha256() {
        return POSIX_DESKTOP_ATTACH_SHA256;
    }

    public Path materializedPosixBridgePath() throws IOException {
        return ensureVerifiedBridgeFile("posix_pty_bridge.py", POSIX_BRIDGE_BYTES, POSIX_BRIDGE_SHA256);
    }

    public Path materializedTmuxBridgePath() throws IOException {
        return ensureVerifiedBridgeFile("tmux_raw_bridge.py", TMUX_BRIDGE_BYTES, TMUX_BRIDGE_SHA256);
    }

    public Path materializedWindowsConptyBridgePath() throws IOException {
        return ensureVerifiedBridgeFile(
                "windows_conpty_bridge.ps1", WINDOWS_CONPTY_BRIDGE_BYTES, WINDOWS_CONPTY_BRIDGE_SHA256);
    }

    public Path materializedWindowsDesktopAttachPath() throws IOException {
        return ensureVerifiedBridgeFile(
                "windows_desktop_attach.ps1", WINDOWS_DESKTOP_ATTACH_BYTES, WINDOWS_DESKTOP_ATTACH_SHA256);
    }

    public Path materializedPosixDesktopAttachPath() throws IOException {
        return ensureVerifiedBridgeFile(
                "posix_desktop_attach.py", POSIX_DESKTOP_ATTACH_BYTES, POSIX_DESKTOP_ATTACH_SHA256);
    }

    private Path ensureVerifiedBridgeFile(String filename, byte[] expectedBytes, String expectedSha256)
            throws IOException {
        synchronized (BRIDGE_MATERIALIZE_LOCK) {
            Path dir = resolveBridgeDirectoryLocked();
            ServerRetrospectiveStore.ensureSecureDirectory(dir);
            Path target = dir.resolve(filename);
            if (Files.isSymbolicLink(target)) {
                throw new SecurityException("Refusing symbolic link PTY bridge: " + filename);
            }
            if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    BuildLockConfig.verifyStrictOwnerOnlyFile(target);
                    try (InputStream in = Files.newInputStream(target, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                        byte[] diskBytes = in.readNBytes(expectedBytes.length + 1);
                        if (diskBytes.length == expectedBytes.length
                                && LockHashEngine.constantTimeEqualsHex(sha256Hex(diskBytes), expectedSha256)) {
                            enforcePosix0500Quietly(target);
                            return target;
                        }
                    }
                } catch (RuntimeException | IOException ignored) {
                    // Re-materialize verified bridge atomically below.
                }
            }

            FileAttribute<?>[] attrs = supportsPosix(dir)
                    ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PERMS_0700)}
                    : new FileAttribute<?>[0];
            Path tmp = Files.createTempFile(dir, "." + filename + "-", ".tmp", attrs);
            try {
                try (FileChannel ch = FileChannel.open(
                        tmp,
                        Set.of(StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))) {
                    ByteBuffer buf = ByteBuffer.wrap(expectedBytes);
                    while (buf.hasRemaining()) {
                        ch.write(buf);
                    }
                    ch.force(true);
                }
                enforcePosix0500Quietly(tmp);
                try {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                }
                enforcePosix0500Quietly(target);
            } finally {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                }
            }
            return target;
        }
    }

    private Path resolveBridgeDirectoryLocked() throws IOException {
        if (bridgeRuntimeDirOverride != null) {
            return bridgeRuntimeDirOverride.toAbsolutePath().normalize();
        }
        if (sharedDefaultBridgeDir != null && Files.isDirectory(sharedDefaultBridgeDir, LinkOption.NOFOLLOW_LINKS)) {
            return sharedDefaultBridgeDir;
        }
        Path baseTmp = Path.of(System.getProperty("java.io.tmpdir", "/tmp"));
        FileAttribute<?>[] attrs = supportsPosix(baseTmp)
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PERMS_0700)}
                : new FileAttribute<?>[0];
        Path created = Files.createTempDirectory("rogterm-bridges-", attrs).toAbsolutePath().normalize();
        created.toFile().deleteOnExit();
        sharedDefaultBridgeDir = created;
        return created;
    }

    private static boolean supportsPosix(Path p) {
        try {
            return p != null && p.getFileSystem().supportedFileAttributeViews().contains("posix");
        } catch (Exception e) {
            return false;
        }
    }

    private static void enforcePosix0500Quietly(Path p) {
        if (!supportsPosix(p)) {
            try {
                DesktopConsoleMirrorServer.enforceOwnerOnlyPermissions(p, false);
            } catch (IOException | RuntimeException ignored) {
            }
            p.toFile().setExecutable(true, true);
            return;
        }
        try {
            if (!Files.isSymbolicLink(p)) {
                Files.setPosixFilePermissions(p, PERMS_0500);
            }
        } catch (IOException | UnsupportedOperationException ignored) {
        }
    }

    private static byte[] loadRequiredBridgeResource(String resourcePath) {
        try (InputStream in = PtySessionManager.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                throw new IllegalStateException("Missing bundled PTY bridge resource: " + resourcePath);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("Failed reading bundled PTY bridge resource: " + resourcePath, e);
        }
    }

    private static String sha256Hex(byte[] data) {
        try {
            return LockHashEngine.encodeHexLower(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public void addSessionListListener(Consumer<List<SessionSummary>> listener) {
        sessionListListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionListListener(Consumer<List<SessionSummary>> listener) {
        sessionListListeners.remove(listener);
    }

    public void addNewSessionListener(Consumer<String> listener) {
        newSessionListeners.add(Objects.requireNonNull(listener));
    }

    public void removeNewSessionListener(Consumer<String> listener) {
        newSessionListeners.remove(listener);
    }

    public void addSessionExitListener(BiConsumer<String, Integer> listener) {
        sessionExitListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionExitListener(BiConsumer<String, Integer> listener) {
        sessionExitListeners.remove(listener);
    }

    public void addSessionAlertListener(SessionAlertListener listener) {
        sessionAlertListeners.add(Objects.requireNonNull(listener));
    }

    public void removeSessionAlertListener(SessionAlertListener listener) {
        sessionAlertListeners.remove(listener);
    }

    /**
     * Assigns or clears a user-locked custom title for {@code sessionId} so periodic {@code tmux}
     * background discovery never overwrites user-renamed tabs (RETRO-CARBON-08).
     */
    public boolean renameSession(String sessionId, String customTitle) {
        if (sessionId == null || sessionId.isBlank()) {
            return false;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null || !session.isAlive()) {
            return false;
        }
        session.applyCustomTitle(customTitle);
        broadcastSessionListChanged();
        return true;
    }

    public SessionSummary startSession(String title, String cwd, int cols, int rows, String shell)
            throws IOException {
        return startSession(title, cwd, cols, rows, shell, "pty", Boolean.FALSE);
    }

    public SessionSummary startSession(
            String title,
            String cwd,
            int cols,
            int rows,
            String shell,
            String requestedBackend,
            Boolean headed) throws IOException {
        ensureOpen();
        if (sessionsById.size() >= maxSessions) {
            throw new IllegalStateException("Maximum active sessions limit reached (" + maxSessions + ")");
        }
        int safeCols = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_COLS, clampDimension(cols, 80, 1000));
        int safeRows = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_ROWS, clampDimension(rows, 24, 500));
        String resolvedCwd = resolveWorkingDirectory(cwd);
        List<String> commandArgv = resolveShellCommand(shell, windowsFallbackMode);
        String effectiveTitle = (title == null || title.isBlank())
                ? Path.of(commandArgv.get(0)).getFileName().toString()
                : title.trim();

        boolean wantHeaded = Boolean.TRUE.equals(headed);
        boolean wantTmux = wantHeaded
                || (requestedBackend != null && "tmux".equalsIgnoreCase(requestedBackend.trim()));

        if (!windowsFallbackMode && wantTmux && isTmuxAvailable()) {
            String shortId = UUID.randomUUID().toString().substring(0, 8);
            String cleanSlug = effectiveTitle.replaceAll("[^a-zA-Z0-9_-]", "");
            if (cleanSlug.isEmpty()) cleanSlug = "chaos";
            if (cleanSlug.length() > 14) cleanSlug = cleanSlug.substring(0, 14);
            String tmuxName = (wantHeaded ? "headed-" : "headless-") + cleanSlug + "-" + shortId;

            ManagedSession session = null;
            synchronized (spawnLock) {
                if (sessionsById.size() >= maxSessions) {
                    throw new IllegalStateException("Maximum active sessions limit reached (" + maxSessions + ")");
                }
                spawningTmuxNames.add(tmuxName);
                try {
                    List<String> createCmd = buildTmuxCommand(
                            "new-session", "-d",
                            "-s", tmuxName,
                            "-c", resolvedCwd,
                            "-x", Integer.toString(safeCols),
                            "-y", Integer.toString(safeRows),
                            "cat");
                    Map<String, String> createEnv = Map.of(
                            "TERM", "xterm-256color",
                            "COLORTERM", "truecolor",
                            "ROGTERM_MANAGED_PTY", "1");
                    Optional<BoundedProcessRunner.ProcessResult> createRes =
                            BoundedProcessRunner.run(createCmd, Path.of(resolvedCwd), createEnv, 3_000L, 32_768);
                    boolean createdOk = createRes.isPresent() && createRes.get().isSuccess();

                    if (createdOk) {
                        List<String> preArmCmd = new ArrayList<>(buildTmuxCommand(
                                "set-option", "-p", "-t", tmuxName, "remain-on-exit", "on",
                                ";", "set-option", "-p", "-t", tmuxName, "remain-on-exit-format", "",
                                ";", "set-option", "-t", tmuxName, "window-size", "latest",
                                ";", "set-option", "-t", tmuxName, "history-limit", "20000"));
                        if (!wantHeaded) {
                            preArmCmd.addAll(List.of(";", "set-option", "-t", tmuxName, "mouse", "on"));
                        }
                        Optional<BoundedProcessRunner.ProcessResult> preArmRes =
                                BoundedProcessRunner.run(preArmCmd, Path.of(resolvedCwd), createEnv, 3_000L, 16_384);
                        boolean preArmedOk = preArmRes.isPresent() && preArmRes.get().isSuccess();

                        List<String> respawnCmd = new ArrayList<>(
                                buildTmuxCommand("respawn-pane", "-k", "-t", tmuxName, "-c", resolvedCwd, "--"));
                        for (String arg : commandArgv) {
                            respawnCmd.add(";".equals(arg) ? "\\;" : arg);
                        }
                        Optional<BoundedProcessRunner.ProcessResult> respawnRes = preArmedOk
                                ? BoundedProcessRunner.run(respawnCmd, Path.of(resolvedCwd), createEnv, 3_000L, 32_768)
                                : Optional.empty();
                        if (preArmedOk && respawnRes.isPresent() && respawnRes.get().isSuccess()) {
                            List<String> attachCmd = buildTmuxCommand("attach-session", "-t", tmuxName);
                            String badge = wantHeaded ? "headed" : "headless";
                            String kind = wantHeaded ? "headed" : "headless";
                            session = spawnManagedSession(
                                    effectiveTitle,
                                    effectiveTitle,
                                    resolvedCwd,
                                    safeCols,
                                    safeRows,
                                    badge,
                                    tmuxName,
                                    kind,
                                    true,
                                    attachCmd);
                            long panePid = queryTmuxPanePidQuietly(tmuxName);
                            if (panePid > 0L) {
                                session.updateRootShellPid(panePid);
                            }
                            attachedTmuxSessionIds.put(tmuxName, session.sessionId);
                        } else {
                            killTmuxServerSession(tmuxName);
                        }
                    }
                } finally {
                    spawningTmuxNames.remove(tmuxName);
                }
            }

            if (session != null) {
                notifyNewSessionAndListChanged(session.sessionId);
                if (wantHeaded) {
                    launchDesktopGuiTerminalAsync(effectiveTitle, resolvedCwd, tmuxName, session.sessionId);
                }
                return session.toSummary();
            }
        }

        String fallbackBadge = wantHeaded ? "headed" : "headless";
        String fallbackKind = wantHeaded ? "headed" : "pty";
        ManagedSession session = spawnManagedSession(
                effectiveTitle,
                effectiveTitle,
                resolvedCwd,
                safeCols,
                safeRows,
                fallbackBadge,
                null,
                fallbackKind,
                commandArgv);
        notifyNewSessionAndListChanged(session.sessionId);
        if (wantHeaded) {
            launchDesktopGuiTerminalAsync(effectiveTitle, resolvedCwd, null, session.sessionId);
        }
        return session.toSummary();
    }

    private void configureTmuxSessionErgonomicsQuietly(String tmuxName, boolean enableMouseForHeadless) {
        List<String[]> opts = new ArrayList<>(3);
        if (enableMouseForHeadless) {
            opts.add(new String[]{"set-option", "-t", tmuxName, "mouse", "on"});
        }
        opts.add(new String[]{"set-option", "-t", tmuxName, "window-size", "latest"});
        opts.add(new String[]{"set-option", "-t", tmuxName, "history-limit", "20000"});
        for (String[] opt : opts) {
            BoundedProcessRunner.run(buildTmuxCommand(opt), 600L, 8_192);
        }
    }

    private void launchDesktopGuiTerminalAsync(
            String title, String cwd, String tmuxName, String sessionId) {
        try {
            String configuredTerm = resolveConfiguredDesktopTerminal();
            Path tempScriptDir = resolveDesktopTokenDirectory();
            if (tmuxName != null) {
                List<String> tmuxAttachArgv = buildTmuxCommand("attach-session", "-t", tmuxName);
                DesktopTerminalLauncher.launchForTmuxSessionAsync(
                        title,
                        cwd,
                        tmuxAttachArgv,
                        configuredTerm,
                        tempScriptDir,
                        retroStore);
            } else {
                DesktopConsoleMirrorServer mirror = ensureDesktopMirrorServer();
                DesktopConsoleMirrorServer.AttachGrant grant = mirror.createAttachGrant(sessionId, true);
                Path winAttachPs1 = materializedWindowsDesktopAttachPath();
                Path posixAttachPy = materializedPosixDesktopAttachPath();
                DesktopTerminalLauncher.launchForMirrorSessionAsync(
                        title,
                        cwd,
                        grant,
                        winAttachPs1,
                        posixAttachPy,
                        configuredTerm,
                        tempScriptDir,
                        retroStore);
            }
        } catch (Exception e) {
            retroStore.recordWarn(
                    "DESKTOP_GUI",
                    "DESKTOP_LAUNCH_SETUP_FAILED",
                    "Skipped desktop terminal setup: " + e.getClass().getSimpleName());
        }
    }

    private DesktopConsoleMirrorServer ensureDesktopMirrorServer() throws IOException {
        DesktopConsoleMirrorServer existing = this.desktopMirrorServer;
        if (existing != null) {
            return existing;
        }
        synchronized (mirrorServerLock) {
            ensureOpen();
            if (this.desktopMirrorServer == null) {
                Path tokenDir = resolveDesktopTokenDirectory();
                this.desktopMirrorServer = new DesktopConsoleMirrorServer(
                        mirrorSessionHost,
                        tokenDir,
                        initialTailReplayBytes,
                        Math.max(4, maxSessions * 2),
                        retroStore);
            }
            return this.desktopMirrorServer;
        }
    }

    private Path resolveDesktopTokenDirectory() throws IOException {
        if (stateDirOverride != null) {
            return stateDirOverride.toAbsolutePath().normalize().resolve("desktop-tokens");
        }
        synchronized (BRIDGE_MATERIALIZE_LOCK) {
            return resolveBridgeDirectoryLocked().resolve("desktop-tokens");
        }
    }

    private String resolveConfiguredDesktopTerminal() {
        if (configuredDesktopTerminal != null && !configuredDesktopTerminal.isBlank()) {
            return configuredDesktopTerminal;
        }
        String envPrimary = System.getenv("ROG_DESKTOP_TERMINAL");
        if (envPrimary != null && !envPrimary.isBlank()) {
            try {
                return DesktopTerminalLauncher.validateConfiguredDesktopTerminal(envPrimary);
            } catch (RuntimeException ignored) {
                return "";
            }
        }
        String envAlt = System.getenv("ROGTERM_DESKTOP_TERMINAL");
        if (envAlt != null && !envAlt.isBlank()) {
            try {
                return DesktopTerminalLauncher.validateConfiguredDesktopTerminal(envAlt);
            } catch (RuntimeException ignored) {
                return "";
            }
        }
        return "";
    }

    private DesktopConsoleMirrorServer.MirrorSessionHost createMirrorSessionHost() {
        return new DesktopConsoleMirrorServer.MirrorSessionHost() {
            @Override
            public boolean subscribeMirror(
                    String sessionId, int maxReplayBytes, BiConsumer<byte[], Boolean> chunkConsumer) {
                if (sessionId == null || chunkConsumer == null || closed.get()) {
                    return false;
                }
                ManagedSession session = sessionsById.get(sessionId);
                if (session == null || !session.isAlive()) {
                    return false;
                }
                int cap = maxReplayBytes > 0 ? maxReplayBytes : initialTailReplayBytes;
                return session.subscribeAndReplayOutcome(new MirrorOutputAdapter(chunkConsumer), cap).subscribed();
            }

            @Override
            public void unsubscribeMirror(String sessionId, BiConsumer<byte[], Boolean> chunkConsumer) {
                if (sessionId == null || chunkConsumer == null) {
                    return;
                }
                ManagedSession session = sessionsById.get(sessionId);
                if (session != null) {
                    session.unsubscribe(new MirrorOutputAdapter(chunkConsumer));
                }
            }

            @Override
            public void sendInput(String sessionId, byte[] utf8Bytes) throws IOException {
                PtySessionManager.this.sendInput(sessionId, utf8Bytes);
            }

            @Override
            public void resizeSession(String sessionId, int cols, int rows) throws IOException {
                PtySessionManager.this.resizeSession(sessionId, cols, rows);
            }

            @Override
            public void onDesktopWindowClosed(String sessionId) {
                if (sessionId == null || closed.get()) {
                    return;
                }
                ManagedSession session = sessionsById.get(sessionId);
                if (session == null) {
                    return;
                }
                if (session.tmuxSessionName != null) {
                    killTmuxServerSession(session.tmuxSessionName);
                }
                session.terminate(false);
            }
        };
    }

    static String parseUidFromProcSelfStatus(String statusText) {
        if (statusText == null || statusText.isBlank()) {
            return "";
        }
        for (String line : statusText.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("Uid:")) {
                String[] parts = trimmed.substring("Uid:".length()).trim().split("\\s+");
                if (parts.length >= 1 && parts[0].chars().allMatch(Character::isDigit)) {
                    return parts[0];
                }
            }
        }
        return "";
    }

    public boolean stopSession(String id, boolean force) {
        Objects.requireNonNull(id, "id must not be null");
        ManagedSession session = sessionsById.remove(id);
        if (session == null) {
            return false;
        }
        session.markStopRequested();
        DesktopConsoleMirrorServer mirror = this.desktopMirrorServer;
        if (mirror != null) {
            mirror.notifySessionStopped(id);
        }
        if (session.tmuxSessionName != null) {
            attachedTmuxSessionIds.remove(session.tmuxSessionName, id);
            if (force) {
                detachedTmuxNames.remove(session.tmuxSessionName);
                killTmuxServerSession(session.tmuxSessionName);
            } else {
                detachedTmuxNames.add(session.tmuxSessionName);
            }
        }
        session.terminate(force);
        broadcastSessionListChanged();
        return true;
    }

    public void sendInput(String id, byte[] bytes) throws IOException {
        Objects.requireNonNull(bytes, "bytes must not be null");
        if (bytes.length == 0) {
            return;
        }
        ManagedSession session = requireActiveSession(id);
        session.writeInput(bytes);
    }

    public void sendSignal(String id, String signalName) throws IOException {
        ManagedSession session = requireActiveSession(id);
        int posixSignal = parsePosixSignalNumber(signalName);
        session.writeSignal(posixSignal);
    }

    public void resizeSession(String id, int cols, int rows) throws IOException {
        int safeCols = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_COLS, clampDimension(cols, 80, 1000));
        int safeRows = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_ROWS, clampDimension(rows, 24, 500));
        ManagedSession session = requireActiveSession(id);
        if (session.resize(safeCols, safeRows)) {
            broadcastSessionListChanged();
        }
    }

    public void releaseMobileSizeConstraint(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null && session.isAlive()) {
            if (session.releaseMobileSizeConstraint() && !closed.get()) {
                try {
                    scheduler.schedule(
                            () -> {
                                if (!closed.get()) {
                                    listSessions(true);
                                    broadcastSessionListChanged();
                                }
                            },
                            150L,
                            TimeUnit.MILLISECONDS);
                } catch (RejectedExecutionException ignored) {
                }
            }
        }
    }

    public List<SessionSummary> listSessions() {
        return listSessions(false);
    }

    public List<SessionSummary> listSessions(boolean forceDiscovery) {
        if (enableTmuxDiscovery && !closed.get()) {
            long sinceLastNanos = System.nanoTime() - lastDiscoveryFinishNanos;
            if (forceDiscovery || !initialDiscoveryCompleted || sinceLastNanos > DISCOVERY_MIN_INTERVAL_NANOS) {
                discoverAndAttachTmuxSessionsSafe();
            }
        }
        return snapshotSummariesInternal();
    }

    public boolean subscribeWithReplay(String sessionId, SessionOutputListener listener) {
        return subscribeWithTailReplay(sessionId, scrollbackBufferBytes, listener);
    }

    public boolean subscribeWithTailReplay(String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        return subscribeWithTailReplayOutcome(sessionId, maxReplayBytes, listener).subscribed();
    }

    public SubscribeReplayOutcome subscribeWithTailReplayOutcome(
            String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        return session.subscribeAndReplayOutcome(listener, maxReplayBytes);
    }

    public SubscribeReplayOutcome subscribeIfAbsentWithTailReplayOutcome(
            String sessionId, int maxReplayBytes, SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        return session.subscribeIfAbsentAndReplayOutcome(listener, maxReplayBytes);
    }

    /**
     * Subscribes {@code listener} using a client-supplied byte sequence watermark (RETRO-CARBON-08):
     * <ul>
     *   <li>{@code watermark == currentTotal}: emits 0 data chunks and returns {@code endOffset = currentTotal}.</li>
     *   <li>{@code earliestRetained <= watermark < currentTotal} and {@code delta <= maxDeltaBytes}: streams exact
     *       {@code [watermark, currentTotal)} delta with {@code isReplay=false, partialReplay=false}.</li>
     *   <li>Otherwise: streams mode-healed tail slice up to {@code maxDeltaBytes} with true {@code partialFlag}.</li>
     * </ul>
     */
    public SubscribeReplayOutcome subscribeFromResumeWatermark(
            String sessionId,
            long watermark,
            int maxDeltaBytes,
            SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        return session.subscribeFromWatermark(listener, watermark, maxDeltaBytes);
    }

    public boolean replayScrollbackOnly(String sessionId, SessionOutputListener listener) {
        return replayScrollbackOnlyOutcome(sessionId, null, scrollbackBufferBytes, listener).subscribed();
    }

    public SubscribeReplayOutcome replayScrollbackOnlyOutcome(
            String sessionId,
            Long optionalWatermark,
            int maxReplayBytes,
            SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new SubscribeReplayOutcome(false, false, 0L);
        }
        if (optionalWatermark != null && optionalWatermark >= 0L) {
            return session.subscribeFromWatermark(listener, optionalWatermark, maxReplayBytes);
        }
        return session.replayOnlyOutcome(listener, maxReplayBytes);
    }

    public void unsubscribeAll(SessionOutputListener listener) {
        if (listener == null) {
            return;
        }
        for (ManagedSession session : sessionsById.values()) {
            session.unsubscribe(listener);
        }
    }

    public byte[] snapshotScrollback(String sessionId) {
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return new byte[0];
        }
        return session.snapshotScrollback();
    }

    public List<String> listSessionIds() {
        return List.copyOf(sessionsById.keySet());
    }

    public long currentOutputWatermark(String sessionId) {
        if (sessionId == null) {
            return 0L;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            return session.currentOutputWatermark();
        }
        ExitedScrollbackSnapshot exited = getRecentExitedScrollback(sessionId, System.currentTimeMillis());
        return exited == null ? 0L : exited.totalBytesWritten();
    }

    void captureQuietWatermarkAtomically(String sessionId, LongConsumer underOutputLock) {
        if (sessionId == null || underOutputLock == null) {
            return;
        }
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            session.captureQuietWatermark(underOutputLock);
        }
    }

    public boolean subscribeQuietWithoutReplay(String sessionId, SessionOutputListener listener) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(listener, "listener must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session == null) {
            return false;
        }
        session.subscribeWithoutReplay(listener);
        return true;
    }

    public void resumeClientFromQuietWatermark(
            String sessionId,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        resumeClientFromQuietWatermark(sessionId, watermark, maxTailBytes, null, consumer);
    }

    boolean isSessionAliveOrRetained(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return false;
        }
        if (sessionsById.containsKey(sessionId)) {
            return true;
        }
        return getRecentExitedScrollback(sessionId, System.currentTimeMillis()) != null;
    }

    Optional<ExitedScrollbackSnapshot> catchUpOfflineExitedSession(
            String sessionId,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        if (sessionId == null || consumer == null) {
            return Optional.empty();
        }
        ExitedScrollbackSnapshot exited = getRecentExitedScrollback(sessionId, System.currentTimeMillis());
        if (exited == null) {
            return Optional.empty();
        }
        resumeFromExitedSnapshot(exited, watermark, maxTailBytes, consumer);
        return Optional.of(exited);
    }

    List<WsEnvelope> recentAlertsAfterSeq(long lastAlertSeq, long nowMillis) {
        synchronized (recentAlertsLock) {
            if (recentAlerts.isEmpty()) {
                return Collections.emptyList();
            }
            List<WsEnvelope> missed = new ArrayList<>();
            for (WsEnvelope alert : recentAlerts) {
                Long seq = alert.alertSeq();
                Long ts = alert.timestampMs();
                if (seq != null && seq > lastAlertSeq) {
                    if (ts == null || (nowMillis - ts) <= RECENT_ALERT_RETENTION_MS) {
                        missed.add(alert);
                    }
                }
            }
            return missed;
        }
    }

    private void recordAlertAndDispatch(WsEnvelope alert) {
        if (alert == null) {
            return;
        }
        synchronized (recentAlertsLock) {
            while (recentAlerts.size() >= MAX_RETAINED_RECENT_ALERTS) {
                recentAlerts.pollFirst();
            }
            recentAlerts.addLast(alert);
        }
        for (SessionAlertListener listener : sessionAlertListeners) {
            listener.onAlert(alert);
        }
    }

    private void recordExitedSessionScrollback(
            String sessionId,
            int exitCode,
            String title,
            String cwd,
            byte[] tailBytes,
            long totalBytesWritten,
            byte[] modeHealPrefix,
            long nowMillis) {
        if (closed.get() || sessionId == null || maxRecentExitedSessions <= 0) {
            return;
        }
        synchronized (exitedSnapshotLock) {
            pruneExpiredExitedScrollbacksLocked(nowMillis);
            ExitedScrollbackSnapshot snap = new ExitedScrollbackSnapshot(
                    sessionId,
                    exitCode,
                    title == null ? "" : title,
                    cwd == null ? "" : cwd,
                    tailBytes != null ? tailBytes : new byte[0],
                    totalBytesWritten,
                    modeHealPrefix != null ? modeHealPrefix : new byte[0],
                    nowMillis);
            recentlyExitedScrollbacks.put(sessionId, snap);
            recentlyExitedOrder.remove(sessionId);
            recentlyExitedOrder.addLast(sessionId);
            while (recentlyExitedOrder.size() > maxRecentExitedSessions) {
                String oldest = recentlyExitedOrder.pollFirst();
                if (oldest != null) {
                    recentlyExitedScrollbacks.remove(oldest);
                }
            }
        }
    }

    ExitedScrollbackSnapshot getRecentExitedScrollback(String sessionId, long nowMillis) {
        ExitedScrollbackSnapshot snap = recentlyExitedScrollbacks.get(sessionId);
        if (snap == null) {
            return null;
        }
        if ((nowMillis - snap.exitedAtMillis()) > recentExitedTtlMs) {
            synchronized (exitedSnapshotLock) {
                pruneExpiredExitedScrollbacksLocked(nowMillis);
            }
            return null;
        }
        return snap;
    }

    private void pruneExpiredExitedScrollbacksLocked(long nowMillis) {
        java.util.Iterator<String> it = recentlyExitedOrder.iterator();
        while (it.hasNext()) {
            String sid = it.next();
            ExitedScrollbackSnapshot s = recentlyExitedScrollbacks.get(sid);
            if (s == null || (nowMillis - s.exitedAtMillis()) > recentExitedTtlMs) {
                it.remove();
                recentlyExitedScrollbacks.remove(sid);
            }
        }
    }

    private void resumeFromExitedSnapshot(
            ExitedScrollbackSnapshot snap,
            long watermark,
            int maxTailBytes,
            QuietResumeConsumer consumer) {
        long currentTotal = snap.totalBytesWritten();
        byte[] retained = snap.tailBytes();
        int retainedSize = retained.length;
        long earliestRetained = currentTotal - retainedSize;
        int safeCap = maxTailBytes > 0 ? maxTailBytes : initialTailReplayBytes;

        if (watermark >= 0L && currentTotal == watermark) {
            consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
            return;
        }
        if (watermark >= 0L
                && watermark >= earliestRetained
                && watermark < currentTotal
                && (currentTotal - watermark) <= safeCap) {
            int deltaLen = (int) (currentTotal - watermark);
            int sliceStart = (int) (watermark - earliestRetained);
            for (int off = 0; off < deltaLen; off += REPLAY_CHUNK_BYTES) {
                int end = Math.min(deltaLen, off + REPLAY_CHUNK_BYTES);
                consumer.onCatchupWatermarked(
                        Arrays.copyOfRange(retained, sliceStart + off, sliceStart + end),
                        false,
                        false,
                        false,
                        watermark + off,
                        watermark + end);
            }
            consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
            return;
        }
        if (retainedSize == 0) {
            consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
            return;
        }
        boolean ringWrapped = currentTotal > retainedSize;
        boolean truncated = (watermark >= 0L)
                ? ((currentTotal - watermark) > safeCap || watermark < earliestRetained || watermark > currentTotal)
                : (retainedSize > safeCap || ringWrapped);
        byte[] healPrefix = truncated ? snap.modeHealPrefix() : new byte[0];
        int tailBudget = truncated ? Math.max(1, safeCap - healPrefix.length) : safeCap;
        int rawStartIdx = (retainedSize > tailBudget) ? (retainedSize - tailBudget) : 0;
        if (truncated) {
            rawStartIdx = trimBrokenSliceStart(retained, rawStartIdx, ringWrapped && rawStartIdx == 0);
        }
        int payloadLen = Math.max(0, retainedSize - rawStartIdx);
        long logicalStartOffset = currentTotal - payloadLen;
        byte[] replayBuf = new byte[healPrefix.length + payloadLen];
        if (healPrefix.length > 0) {
            System.arraycopy(healPrefix, 0, replayBuf, 0, healPrefix.length);
        }
        if (payloadLen > 0) {
            System.arraycopy(retained, rawStartIdx, replayBuf, healPrefix.length, payloadLen);
        }
        for (int off = 0; off < replayBuf.length; off += REPLAY_CHUNK_BYTES) {
            int end = Math.min(replayBuf.length, off + REPLAY_CHUNK_BYTES);
            long chunkEnd = (end >= replayBuf.length)
                    ? currentTotal
                    : Math.min(currentTotal, logicalStartOffset + Math.max(0, end - healPrefix.length));
            long chunkStart = (off == 0)
                    ? logicalStartOffset
                    : Math.min(chunkEnd, logicalStartOffset + Math.max(0, off - healPrefix.length));
            consumer.onCatchupWatermarked(
                    Arrays.copyOfRange(replayBuf, off, end),
                    true,
                    truncated,
                    false,
                    chunkStart,
                    chunkEnd);
        }
        consumer.onCatchupWatermarked(new byte[0], false, truncated, true, currentTotal, currentTotal);
    }

    boolean resumeClientFromQuietWatermark(
            String sessionId,
            long watermark,
            int maxTailBytes,
            SessionOutputListener ensureSubscribedListener,
            QuietResumeConsumer consumer) {
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(consumer, "consumer must not be null");
        ManagedSession session = sessionsById.get(sessionId);
        if (session != null) {
            session.resumeFromQuietWatermark(watermark, maxTailBytes, ensureSubscribedListener, consumer);
            return true;
        }
        ExitedScrollbackSnapshot exited = getRecentExitedScrollback(sessionId, System.currentTimeMillis());
        if (exited == null) {
            return false;
        }
        resumeFromExitedSnapshot(exited, watermark, maxTailBytes, consumer);
        return true;
    }

    public void evaluateAllSessionsDetectorsSafe() {
        if (closed.get()) {
            return;
        }
        long now = System.currentTimeMillis();
        boolean anyStateChanged = false;
        List<WsEnvelope> alerts = null;

        for (ManagedSession session : sessionsById.values()) {
            if (!session.isAlive()) {
                continue;
            }
            try {
                WsEnvelope maybeAlert = session.evaluateStateDetectorTick(now);
                if (session.consumeSummaryDirtyFlag()) {
                    anyStateChanged = true;
                }
                if (maybeAlert != null) {
                    if (alerts == null) {
                        alerts = new ArrayList<>(2);
                    }
                    alerts.add(maybeAlert);
                }
            } catch (Exception ignored) {
            }
        }

        if (anyStateChanged) {
            broadcastSessionListChanged();
        }
        if (alerts != null) {
            for (WsEnvelope alert : alerts) {
                recordAlertAndDispatch(alert);
            }
        }
    }

    boolean updateSessionTitleForTesting(String sessionId, String newTitle) {
        ManagedSession s = sessionsById.get(sessionId);
        if (s == null) {
            return false;
        }
        s.title = newTitle;
        broadcastSessionListChanged();
        return true;
    }

    boolean forceActivityStateTransitionForTesting(String sessionId, String newActivityState, String activeCmd) {
        ManagedSession s = sessionsById.get(sessionId);
        if (s == null) {
            return false;
        }
        s.testingActivityStatePinned = true;
        s.activityState = newActivityState;
        if (activeCmd != null) {
            s.activeCommand = activeCmd;
        }
        broadcastSessionListChanged();
        return true;
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        scheduler.shutdownNow();
        DesktopConsoleMirrorServer mirror;
        synchronized (mirrorServerLock) {
            mirror = this.desktopMirrorServer;
            this.desktopMirrorServer = null;
        }
        if (mirror != null) {
            mirror.close();
        }
        List<String> ids = new ArrayList<>(sessionsById.keySet());
        for (String id : ids) {
            ManagedSession s = sessionsById.remove(id);
            if (s != null) {
                s.terminate(true);
            }
        }
        attachedTmuxSessionIds.clear();
        synchronized (exitedSnapshotLock) {
            recentlyExitedScrollbacks.clear();
            recentlyExitedOrder.clear();
        }
        synchronized (recentAlertsLock) {
            recentAlerts.clear();
        }
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("PtySessionManager is closed");
        }
    }

    private ManagedSession requireActiveSession(String id) {
        Objects.requireNonNull(id, "sessionId must not be null");
        ManagedSession session = sessionsById.get(id);
        if (session == null || !session.isAlive()) {
            throw new NoSuchElementException("Unknown or terminated PTY session: " + id);
        }
        return session;
    }

    private ManagedSession spawnManagedSession(
            String baseTitle,
            String initialDisplayTitle,
            String resolvedCwd,
            int cols,
            int rows,
            String backend,
            String tmuxSessionName,
            String sessionKind,
            List<String> targetCommandArgv) throws IOException {
        return spawnManagedSession(
                baseTitle,
                initialDisplayTitle,
                resolvedCwd,
                cols,
                rows,
                backend,
                tmuxSessionName,
                sessionKind,
                false,
                targetCommandArgv);
    }

    private ManagedSession spawnManagedSession(
            String baseTitle,
            String initialDisplayTitle,
            String resolvedCwd,
            int cols,
            int rows,
            String backend,
            String tmuxSessionName,
            String sessionKind,
            boolean preArmedRemainOnExit,
            List<String> targetCommandArgv) throws IOException {
        String sessionId = UUID.randomUUID().toString();
        List<String> launchArgv;
        boolean usesFramedBridge;

        if (!windowsFallbackMode && tmuxSessionName != null) {
            Path tmuxBridge = materializedTmuxBridgePath();
            launchArgv = new ArrayList<>(10);
            launchArgv.add("python3");
            launchArgv.add("-u");
            launchArgv.add(tmuxBridge.toString());
            launchArgv.add(Integer.toString(cols));
            launchArgv.add(Integer.toString(rows));
            launchArgv.add(resolvedCwd);
            launchArgv.add(tmuxSocketName == null ? "" : tmuxSocketName);
            launchArgv.add(tmuxSessionName);
            launchArgv.add(sessionKind == null ? "external" : sessionKind);
            launchArgv.add(preArmedRemainOnExit ? "1" : "0");
            usesFramedBridge = true;
        } else if (!windowsFallbackMode) {
            Path posixBridge = materializedPosixBridgePath();
            launchArgv = new ArrayList<>(6 + targetCommandArgv.size());
            launchArgv.add("python3");
            launchArgv.add("-u");
            launchArgv.add(posixBridge.toString());
            launchArgv.add(Integer.toString(cols));
            launchArgv.add(Integer.toString(rows));
            launchArgv.add(resolvedCwd);
            launchArgv.addAll(targetCommandArgv);
            usesFramedBridge = true;
        } else {
            String psExe = resolveWindowsPowerShellExecutable();
            Path conptyBridge = null;
            if (psExe != null) {
                try {
                    conptyBridge = materializedWindowsConptyBridgePath();
                } catch (IOException ignored) {
                    conptyBridge = null;
                }
            }
            if (psExe != null && conptyBridge != null) {
                launchArgv = new ArrayList<>(10 + targetCommandArgv.size());
                launchArgv.add(psExe);
                launchArgv.add("-NoLogo");
                launchArgv.add("-NoProfile");
                launchArgv.add("-ExecutionPolicy");
                launchArgv.add("Bypass");
                launchArgv.add("-File");
                launchArgv.add(conptyBridge.toString());
                launchArgv.add(Integer.toString(cols));
                launchArgv.add(Integer.toString(rows));
                launchArgv.add(resolvedCwd);
                launchArgv.addAll(targetCommandArgv);
                usesFramedBridge = true;
            } else {
                launchArgv = new ArrayList<>(targetCommandArgv);
                usesFramedBridge = false;
            }
        }

        Process process;
        try {
            process = startConfiguredProcess(
                    launchArgv,
                    resolvedCwd,
                    sessionId,
                    windowsFallbackMode && !usesFramedBridge,
                    windowsFallbackMode && usesFramedBridge);
        } catch (IOException primaryErr) {
            if (windowsFallbackMode && usesFramedBridge) {
                retroStore.recordWarn(
                        "WINDOWS_CONPTY",
                        "CONPTY_FALLBACK_RAW_PIPE",
                        "PowerShell ConPTY spawn failed; falling back to raw process pipes");
                launchArgv = new ArrayList<>(targetCommandArgv);
                usesFramedBridge = false;
                process = startConfiguredProcess(launchArgv, resolvedCwd, sessionId, true, false);
            } else {
                throw primaryErr;
            }
        }
        ManagedSession managed = new ManagedSession(
                sessionId,
                baseTitle,
                initialDisplayTitle,
                resolvedCwd,
                cols,
                rows,
                backend,
                tmuxSessionName,
                process,
                usesFramedBridge);
        sessionsById.put(sessionId, managed);
        managed.startOutputPump();
        return managed;
    }

    private Process startConfiguredProcess(
            List<String> launchArgv,
            String resolvedCwd,
            String sessionId,
            boolean mergeStderr,
            boolean discardBridgeStderr) throws IOException {
        ProcessBuilder pb = new ProcessBuilder(launchArgv);
        pb.directory(Path.of(resolvedCwd).toFile());
        Map<String, String> env = pb.environment();
        env.put("TERM", "xterm-256color");
        env.put("COLORTERM", "truecolor");
        env.put("CHAOS_TERM_SESSION_ID", sessionId);
        env.put(HookSignalReader.ENV_SIGNALS_DIR, hookSignalReader.signalsDirectory().toString());
        if (windowsFallbackMode) {
            refreshWindowsRegistryPathInto(env);
        }
        if (mergeStderr) {
            pb.redirectErrorStream(true);
        } else if (discardBridgeStderr) {
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        }
        return pb.start();
    }

    private static String resolveWindowsPowerShellExecutable() {
        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot == null || sysRoot.isBlank()) {
            sysRoot = System.getenv("WINDIR");
        }
        if (sysRoot != null && !sysRoot.isBlank()) {
            Path winPs = Path.of(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
            if (Files.isRegularFile(winPs)) {
                return winPs.toString();
            }
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isBlank()) {
            String[] names = {"powershell.exe", "pwsh.exe", "powershell", "pwsh"};
            for (String dir : pathEnv.split(reQuotePathSep())) {
                if (dir == null || dir.isBlank()) {
                    continue;
                }
                for (String name : names) {
                    try {
                        Path candidate = Path.of(dir.trim(), name);
                        if (Files.isRegularFile(candidate)) {
                            return candidate.toString();
                        }
                    } catch (RuntimeException ignored) {
                    }
                }
            }
        }
        return null;
    }

    private static String reQuotePathSep() {
        return File.pathSeparator.equals(";") ? ";" : ":";
    }

    private static String classifyTmuxSessionKind(String sessionName) {
        if (sessionName.startsWith("rog-desk-")) {
            return "desk";
        }
        if (sessionName.startsWith("headed-")) {
            return "headed";
        }
        if (sessionName.startsWith("headless-")) {
            return "headless";
        }
        return "external";
    }

    private static String folderBasename(String cwdPath) {
        if (cwdPath == null || cwdPath.isBlank()) {
            return "~";
        }
        String norm = cwdPath.trim();
        if ("/".equals(norm)) {
            return "/";
        }
        try {
            Path p = Path.of(norm);
            Path fn = p.getFileName();
            if (fn != null && !fn.toString().isBlank()) {
                return fn.toString();
            }
        } catch (Exception ignored) {
        }
        int slash = norm.lastIndexOf('/');
        return (slash >= 0 && slash + 1 < norm.length()) ? norm.substring(slash + 1) : norm;
    }

    private static String parseDeskTimestampLabel(String sessionName, long createdEpochSec) {
        if (sessionName.startsWith("rog-desk-")) {
            String rest = sessionName.substring("rog-desk-".length());
            if (rest.length() >= 6
                    && Character.isDigit(rest.charAt(0))
                    && Character.isDigit(rest.charAt(1))
                    && Character.isDigit(rest.charAt(2))
                    && Character.isDigit(rest.charAt(3))) {
                return rest.substring(0, 2) + ":" + rest.substring(2, 4);
            }
        }
        if (createdEpochSec > 0L) {
            try {
                return DateTimeFormatter.ofPattern("HH:mm")
                        .withZone(ZoneId.systemDefault())
                        .format(Instant.ofEpochSecond(createdEpochSec));
            } catch (Exception ignored) {
            }
        }
        return "";
    }

    private String formatTmuxDisplayTitle(
            String sessionName,
            String baseTitle,
            String paneCommand,
            String resolvedCwd,
            long createdEpochSec) {
        String cmd = (paneCommand == null || paneCommand.isBlank()) ? "bash" : paneCommand.trim();
        String folder = folderBasename(resolvedCwd);
        if (sessionName.startsWith("rog-desk-")) {
            int ord = tmuxOrdinals.computeIfAbsent(sessionName, k -> deskOrdinalCounter.incrementAndGet());
            String hm = parseDeskTimestampLabel(sessionName, createdEpochSec);
            String suffix = hm.isEmpty() ? "" : (" (" + hm + ")");
            return "desk #" + ord + " · " + cmd + " — " + folder + suffix;
        }
        if (sessionName.startsWith("headed-") || sessionName.startsWith("headless-")) {
            String cleanBase = (baseTitle == null || baseTitle.isBlank()) ? sessionName : baseTitle.trim();
            return cleanBase + " · " + cmd + " — " + folder;
        }
        return sessionName + " · " + cmd + " — " + folder;
    }

    private boolean preArmDiscoveredRootPaneRemainOnExitQuietly(String sessionName) {
        Optional<String> panesOut = BoundedProcessRunner.runForSuccessStdout(
                buildTmuxCommand("list-panes", "-t", sessionName, "-F", "#{pane_id}"), 1_500L, 4_096);
        if (panesOut.isEmpty()) {
            return false;
        }
        String rootPane = null;
        int bestNum = Integer.MAX_VALUE;
        for (String ln : panesOut.get().split("\\R")) {
            String p = ln.trim();
            if (p.startsWith("%") && p.length() > 1) {
                try {
                    int n = Integer.parseInt(p.substring(1));
                    if (n < bestNum) {
                        bestNum = n;
                        rootPane = p;
                    }
                } catch (NumberFormatException ignored) {
                    if (rootPane == null) {
                        rootPane = p;
                    }
                }
            }
        }
        if (rootPane == null) {
            return false;
        }
        String prev = BoundedProcessRunner.runForSuccessStdout(
                        buildTmuxCommand("show-options", "-p", "-v", "-t", rootPane, "remain-on-exit"),
                        1_500L,
                        1_024)
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .orElse("");
        if ("on".equals(prev) || "1".equals(prev) || "true".equals(prev) || "failed".equals(prev)) {
            return false;
        }
        Optional<BoundedProcessRunner.ProcessResult> armRes = BoundedProcessRunner.run(
                buildTmuxCommand(
                        "set-option", "-p", "-t", rootPane, "remain-on-exit", "on",
                        ";", "set-option", "-p", "-t", rootPane, "remain-on-exit-format", ""),
                2_000L,
                4_096);
        return armRes.isPresent() && armRes.get().isSuccess();
    }

    private void discoverAndAttachTmuxSessionsSafe() {
        if (closed.get() || !enableTmuxDiscovery || !isTmuxAvailable()) {
            return;
        }
        synchronized (discoveryLock) {
            if (closed.get()) {
                return;
            }
            List<String> listCmd = buildTmuxCommand(
                    "list-sessions",
                    "-F",
                    "#{session_name}\t#{pane_current_path}\t#{pane_current_command}\t#{window_width}\t#{window_height}\t#{session_attached}\t#{session_created}\t#{session_path}\t#{pane_pid}");
            Optional<BoundedProcessRunner.ProcessResult> res = BoundedProcessRunner.run(listCmd, 1_500L, 131_072);
            if (res.isEmpty() || res.get().timedOut()) {
                return;
            }
            if (!res.get().isSuccess()) {
                detachedTmuxNames.clear();
                initialDiscoveryCompleted = true;
                lastDiscoveryFinishNanos = System.nanoTime();
                return;
            }
            String output = res.get().stdout();

            List<String> liveTmuxNames = new ArrayList<>();
            List<String> newlyAttachedIds = new ArrayList<>();
            boolean anyMetadataUpdated = false;

            for (String line : output.split("\\R")) {
                if (line.isBlank()) {
                    continue;
                }
                String[] parts = line.split("\t", -1);
                String sessionName = parts[0].trim();
                if (sessionName.isEmpty() || !isSafeTmuxSessionName(sessionName)) {
                    continue;
                }
                liveTmuxNames.add(sessionName);
                if (detachedTmuxNames.contains(sessionName) || spawningTmuxNames.contains(sessionName)) {
                    continue;
                }
                String panePath = (parts.length >= 2) ? parts[1].trim() : "";
                String fallbackSessPath = (parts.length >= 8) ? parts[7].trim() : "";
                String rawPath = !panePath.isEmpty() ? panePath : fallbackSessPath;
                String paneCmd = (parts.length >= 3) ? parts[2].trim() : "bash";
                int liveCols = (parts.length >= 4) ? parsePositiveIntOrDefault(parts[3].trim(), 100) : 100;
                int liveRows = (parts.length >= 5) ? parsePositiveIntOrDefault(parts[4].trim(), 32) : 32;
                long createdSec = (parts.length >= 7) ? parsePositiveLongOrDefault(parts[6].trim(), 0L) : 0L;
                long panePid = (parts.length >= 9) ? parsePositiveLongOrDefault(parts[8].trim(), 0L) : 0L;

                int safeCols = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_COLS, clampDimension(liveCols, 100, 1000));
                int safeRows = Math.max(AnsiTerminalBuffer.MIN_TERMINAL_ROWS, clampDimension(liveRows, 32, 500));
                String resolvedCwd = resolveWorkingDirectory(rawPath);

                String existingId = attachedTmuxSessionIds.get(sessionName);
                if (existingId != null) {
                    ManagedSession existing = sessionsById.get(existingId);
                    if (existing != null && existing.isAlive()) {
                        if (panePid > 0L) {
                            existing.updateRootShellPid(panePid);
                        }
                        String nextTitle = formatTmuxDisplayTitle(
                                sessionName, existing.baseTitle, paneCmd, resolvedCwd, createdSec);
                        if (existing.updateLiveTmuxMetadata(nextTitle, resolvedCwd, safeCols, safeRows)) {
                            anyMetadataUpdated = true;
                        }
                        continue;
                    }
                    attachedTmuxSessionIds.remove(sessionName, existingId);
                }

                if (sessionsById.size() >= maxSessions
                        || spawningTmuxNames.contains(sessionName)
                        || attachedTmuxSessionIds.containsKey(sessionName)) {
                    continue;
                }

                String kind = classifyTmuxSessionKind(sessionName);
                configureTmuxSessionErgonomicsQuietly(sessionName, "headless".equals(kind));
                boolean preArmedDiscoveredRoe = preArmDiscoveredRootPaneRemainOnExitQuietly(sessionName);
                String displayTitle = formatTmuxDisplayTitle(
                        sessionName, sessionName, paneCmd, resolvedCwd, createdSec);
                String badge = "desk".equals(kind)
                        ? "desk"
                        : ("headed".equals(kind) ? "headed" : ("headless".equals(kind) ? "headless" : "tmux"));
                List<String> attachCmd = buildTmuxCommand("attach-session", "-f", "ignore-size", "-t", sessionName);
                try {
                    ManagedSession attached = spawnManagedSession(
                            sessionName,
                            displayTitle,
                            resolvedCwd,
                            safeCols,
                            safeRows,
                            badge,
                            sessionName,
                            kind,
                            preArmedDiscoveredRoe,
                            attachCmd);
                    if (panePid > 0L) {
                        attached.updateRootShellPid(panePid);
                    }
                    attachedTmuxSessionIds.put(sessionName, attached.sessionId);
                    newlyAttachedIds.add(attached.sessionId);
                } catch (IOException ignored) {
                }
            }

            detachedTmuxNames.retainAll(liveTmuxNames);
            tmuxOrdinals.keySet().retainAll(liveTmuxNames);
            initialDiscoveryCompleted = true;
            lastDiscoveryFinishNanos = System.nanoTime();

            if (!newlyAttachedIds.isEmpty() || anyMetadataUpdated) {
                try {
                    broadcastSessionListChanged();
                    for (String newId : newlyAttachedIds) {
                        for (Consumer<String> listener : newSessionListeners) {
                            listener.accept(newId);
                        }
                    }
                } finally {
                    for (String newId : newlyAttachedIds) {
                        ManagedSession s = sessionsById.get(newId);
                        if (s != null) {
                            s.markAttachRegistrationComplete();
                        }
                    }
                }
            }
        }
    }

    private long queryTmuxPanePidQuietly(String tmuxName) {
        if (tmuxName == null || windowsFallbackMode || !isTmuxAvailable()) {
            return 0L;
        }
        return BoundedProcessRunner
                .runForSuccessStdout(buildTmuxCommand("display-message", "-p", "-t", tmuxName, "#{pane_pid}"), 800L, 4_096)
                .map(s -> parsePositiveLongOrDefault(s.trim(), 0L))
                .orElse(0L);
    }

    private static long parsePositiveLongOrDefault(String s, long fallback) {
        if (s == null || s.isEmpty()) {
            return fallback;
        }
        try {
            long val = Long.parseLong(s);
            return val > 0L ? val : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parsePositiveIntOrDefault(String s, int fallback) {
        if (s == null || s.isEmpty()) {
            return fallback;
        }
        try {
            int val = Integer.parseInt(s);
            return val > 0 ? val : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private void runShortTmuxCleanupCommandQuietly(String... args) {
        BoundedProcessRunner.run(buildTmuxCommand(args), 500L, 8_192);
    }

    private void detachTmuxPipePaneQuietly(String tmuxName) {
        if (tmuxName == null || windowsFallbackMode || !isTmuxAvailable()) {
            return;
        }
        Optional<BoundedProcessRunner.ProcessResult> hasRes =
                BoundedProcessRunner.run(buildTmuxCommand("has-session", "-t", tmuxName), 500L, 4_096);
        if (hasRes.isEmpty() || !hasRes.get().isSuccess()) {
            return;
        }

        runShortTmuxCleanupCommandQuietly("pipe-pane", "-t", tmuxName);
        runShortTmuxCleanupCommandQuietly("set-hook", "-u", "-t", tmuxName, "pane-died");
        runShortTmuxCleanupCommandQuietly("set-option", "-u", "-t", tmuxName, "remain-on-exit");
        runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", tmuxName, "remain-on-exit");
        runShortTmuxCleanupCommandQuietly("set-option", "-u", "-t", tmuxName, "remain-on-exit-format");
        runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", tmuxName, "remain-on-exit-format");

        Optional<String> panesOut = BoundedProcessRunner.runForSuccessStdout(
                buildTmuxCommand("list-panes", "-s", "-t", tmuxName, "-F", "#{pane_id}"), 500L, 16_384);
        if (panesOut.isPresent()) {
            for (String ln : panesOut.get().split("\\R")) {
                String pid = ln.trim();
                if (pid.startsWith("%")) {
                    runShortTmuxCleanupCommandQuietly("pipe-pane", "-t", pid);
                    runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", pid, "remain-on-exit");
                    runShortTmuxCleanupCommandQuietly("set-option", "-p", "-u", "-t", pid, "remain-on-exit-format");
                }
            }
        }
    }

    private void killTmuxServerSession(String tmuxName) {
        if (windowsFallbackMode || !isTmuxAvailable()) {
            return;
        }
        BoundedProcessRunner.run(buildTmuxCommand("kill-session", "-t", tmuxName), 1_500L, 8_192);
    }

    private List<String> buildTmuxCommand(String... args) {
        List<String> cmd = new ArrayList<>(args.length + 3);
        cmd.add("tmux");
        if (tmuxSocketName != null) {
            cmd.add("-L");
            cmd.add(tmuxSocketName);
        }
        cmd.addAll(Arrays.asList(args));
        return cmd;
    }

    public boolean isTmuxAvailable() {
        Boolean cached = tmuxBinaryAvailable;
        if (cached != null) {
            return cached;
        }
        boolean ok = BoundedProcessRunner
                .run(List.of("tmux", "-V"), 1_500L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
        tmuxBinaryAvailable = ok;
        return ok;
    }

    static boolean isSafeTmuxSessionName(String name) {
        if (name == null || name.isBlank() || name.length() > 128 || name.charAt(0) == '-') {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return false;
            }
            if (c == '"' || c == '\'' || c == '`' || c == '$' || c == ';'
                    || c == '|' || c == '&' || c == '\\' || c == '<' || c == '>') {
                return false;
            }
        }
        return true;
    }

    private List<SessionSummary> snapshotSummariesInternal() {
        List<SessionSummary> list = new ArrayList<>(sessionsById.size());
        for (ManagedSession s : sessionsById.values()) {
            list.add(s.toSummary());
        }
        list.sort(Comparator.comparingLong(SessionSummary::createdEpochMillis)
                .thenComparing(SessionSummary::sessionId));
        return List.copyOf(list);
    }

    private void notifyNewSessionAndListChanged(String sessionId) {
        try {
            broadcastSessionListChanged();
            for (Consumer<String> listener : newSessionListeners) {
                listener.accept(sessionId);
            }
        } finally {
            ManagedSession s = sessionsById.get(sessionId);
            if (s != null) {
                s.markAttachRegistrationComplete();
            }
        }
    }

    private void broadcastSessionListChanged() {
        if (closed.get() || sessionListListeners.isEmpty()) {
            return;
        }
        List<SessionSummary> snapshot = snapshotSummariesInternal();
        for (Consumer<List<SessionSummary>> listener : sessionListListeners) {
            listener.accept(snapshot);
        }
    }

    static List<String> resolveShellCommand(String requestedShell, boolean windowsMode) {
        if (windowsMode) {
            if (requestedShell == null || requestedShell.isBlank()) {
                return List.of("cmd.exe");
            }
            String trimmed = requestedShell.trim();
            if (trimmed.startsWith("/")) {
                return List.of("cmd.exe");
            }
            if ("bash".equals(trimmed) && !isWindowsBinaryOnPath("bash.exe")) {
                return List.of("cmd.exe");
            }
            return List.of(trimmed);
        }
        if (requestedShell != null && !requestedShell.isBlank()) {
            String trimmed = requestedShell.trim();
            if (trimmed.endsWith("/bash") || "bash".equals(trimmed)) {
                return List.of(trimmed, "--login", "-i");
            }
            return List.of(trimmed);
        }
        if (Files.isExecutable(Path.of("/bin/bash"))) {
            return List.of("/bin/bash", "--login", "-i");
        }
        return List.of("bash", "--login", "-i");
    }

    private static boolean isWindowsBinaryOnPath(String exeName) {
        String pathEnv = System.getenv("PATH");
        if (pathEnv == null || pathEnv.isBlank()) {
            return false;
        }
        for (String dir : pathEnv.split(";")) {
            if (!dir.isEmpty() && Files.isRegularFile(Path.of(dir.trim(), exeName))) {
                return true;
            }
        }
        return false;
    }

    private static final byte[] BRACKETED_PASTE_START = "\u001B[200~".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BRACKETED_PASTE_END = "\u001B[201~".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern WIN_ENV_VAR_PATTERN = Pattern.compile("%([A-Za-z0-9_(){}.-]+)%");

    static byte[] normalizeWindowsPipeInput(byte[] data) {
        if (data == null || data.length == 0) {
            return new byte[0];
        }
        byte[] stripped = stripSequence(stripSequence(data, BRACKETED_PASTE_START), BRACKETED_PASTE_END);
        byte[] out = new byte[stripped.length * 2];
        int pos = 0;
        for (int i = 0; i < stripped.length; i++) {
            byte b = stripped[i];
            if (b == '\r') {
                out[pos++] = '\r';
                if (i + 1 >= stripped.length || stripped[i + 1] != '\n') {
                    out[pos++] = '\n';
                }
            } else {
                out[pos++] = b;
            }
        }
        return Arrays.copyOf(out, pos);
    }

    private static byte[] stripSequence(byte[] data, byte[] seq) {
        if (data.length < seq.length) {
            return data;
        }
        byte[] out = new byte[data.length];
        int outLen = 0;
        int i = 0;
        while (i < data.length) {
            if (i + seq.length <= data.length && matchesAt(data, i, seq)) {
                i += seq.length;
            } else {
                out[outLen++] = data[i++];
            }
        }
        return (outLen == data.length) ? data : Arrays.copyOf(out, outLen);
    }

    private static boolean matchesAt(byte[] data, int offset, byte[] seq) {
        for (int j = 0; j < seq.length; j++) {
            if (data[offset + j] != seq[j]) {
                return false;
            }
        }
        return true;
    }

    static String mergeWindowsPathEntries(
            String machinePath, String userPath, String currentPath, Map<String, String> envVars) {
        Map<String, String> envLower = new LinkedHashMap<>();
        if (envVars != null) {
            for (Map.Entry<String, String> e : envVars.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    envLower.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
                }
            }
        }
        Map<String, String> orderedByLower = new LinkedHashMap<>();
        for (String source : new String[]{machinePath, userPath, currentPath}) {
            if (source == null || source.isBlank()) {
                continue;
            }
            for (String rawEntry : source.split(";")) {
                String trimmed = rawEntry.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                String expanded = expandWindowsEnvVars(trimmed, envLower).trim();
                if (expanded.isEmpty()) {
                    continue;
                }
                String normKey = expanded.toLowerCase(Locale.ROOT);
                orderedByLower.putIfAbsent(normKey, expanded);
            }
        }
        return String.join(";", orderedByLower.values());
    }

    private static String expandWindowsEnvVars(String input, Map<String, String> envLower) {
        Matcher m = WIN_ENV_VAR_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String key = m.group(1).toLowerCase(Locale.ROOT);
            String val = envLower.get(key);
            m.appendReplacement(sb, Matcher.quoteReplacement(val != null ? val : m.group(0)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static void refreshWindowsRegistryPathInto(Map<String, String> env) {
        String machinePath = queryRegistryPathValue(
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", "Path");
        String userPath = queryRegistryPathValue("HKCU\\Environment", "Path");
        if (machinePath.isEmpty() && userPath.isEmpty()) {
            return;
        }
        String currentKey = "Path";
        String currentPath = "";
        for (String k : env.keySet()) {
            if ("path".equalsIgnoreCase(k)) {
                currentKey = k;
                currentPath = env.get(k);
                break;
            }
        }
        String merged = mergeWindowsPathEntries(machinePath, userPath, currentPath, env);
        if (!merged.isEmpty()) {
            env.put(currentKey, merged);
        }
    }

    private static String queryRegistryPathValue(String keyPath, String valueName) {
        String out = BoundedProcessRunner
                .runForSuccessStdout(List.of("reg", "query", keyPath, "/v", valueName), 1_200L, 16_384)
                .orElse("");
        return RogHardwareGuard.parseWindowsRegQueryValue(out, valueName);
    }

    private static String resolveWorkingDirectory(String requestedCwd) {
        if (requestedCwd != null && !requestedCwd.isBlank()) {
            Path candidate = Path.of(requestedCwd.trim()).toAbsolutePath().normalize();
            if (Files.isDirectory(candidate)) {
                return candidate.toString();
            }
        }
        String home = System.getProperty("user.home", ".");
        Path homePath = Path.of(home).toAbsolutePath().normalize();
        if (Files.isDirectory(homePath)) {
            return homePath.toString();
        }
        return Path.of(".").toAbsolutePath().normalize().toString();
    }

    private static int clampDimension(int value, int defaultVal, int maxVal) {
        if (value <= 0) {
            return defaultVal;
        }
        return Math.min(value, maxVal);
    }

    private static int parsePosixSignalNumber(String signalName) {
        if (signalName == null || signalName.isBlank()) {
            throw new IllegalArgumentException("signalName must not be blank");
        }
        String norm = signalName.trim().toUpperCase(Locale.ROOT);
        if (!norm.startsWith("SIG")) {
            norm = "SIG" + norm;
        }
        return switch (norm) {
            case "SIGHUP" -> 1;
            case "SIGINT" -> 2;
            case "SIGQUIT" -> 3;
            case "SIGKILL" -> 9;
            case "SIGTERM" -> 15;
            case "SIGCONT" -> 18;
            case "SIGSTOP" -> 19;
            case "SIGTSTP" -> 20;
            case "SIGWINCH" -> 28;
            default -> throw new IllegalArgumentException("Unsupported POSIX signal: " + signalName);
        };
    }

    /**
     * Advances {@code startIdx} past leading orphaned UTF-8 continuation bytes and, when a slice
     * split an escape sequence at the ring-wrap boundary, trims orphaned OSC/CSI tail fragments.
     */
    static int trimBrokenSliceStart(byte[] slice, int initialIdx, boolean checkOrphanedWrapEscape) {
        int idx = Math.max(0, initialIdx);
        while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
            idx++;
        }
        if (!checkOrphanedWrapEscape || idx >= slice.length) {
            return idx;
        }
        // Check for orphaned OSC tail (BEL 0x07 or ST ESC \ within 256 bytes before any ESC ])
        int oscScanLimit = Math.min(slice.length, idx + 256);
        for (int i = idx; i < oscScanLimit; i++) {
            byte b = slice[i];
            if (b == 0x1B && (i + 1) < slice.length && slice[i + 1] == ']') {
                break;
            }
            if (b == 0x07) {
                idx = i + 1;
                while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
                    idx++;
                }
                return idx;
            }
            if (b == 0x1B && (i + 1) < slice.length && slice[i + 1] == '\\') {
                idx = i + 2;
                while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
                    idx++;
                }
                return idx;
            }
        }
        // Check for orphaned CSI tail right at idx (e.g. "?1049h" or "38;2;47;125;255m" or "[38;2;0;0;0m")
        int csiEnd = detectOrphanedLeadingCsiTailEnd(slice, idx);
        if (csiEnd > idx) {
            idx = csiEnd;
            while (idx < slice.length && (slice[idx] & 0xC0) == 0x80) {
                idx++;
            }
        }
        return idx;
    }

    private static int detectOrphanedLeadingCsiTailEnd(byte[] slice, int idx) {
        if (idx >= slice.length) {
            return idx;
        }
        int p = idx;
        boolean sawBracket = false;
        boolean sawQuestionOrGt = false;
        boolean sawSemicolon = false;
        int digitCount = 0;
        if (slice[p] == '[') {
            sawBracket = true;
            p++;
        }
        if (p < slice.length && (slice[p] == '?' || slice[p] == '>')) {
            sawQuestionOrGt = true;
            p++;
        }
        int maxScan = Math.min(slice.length, idx + 28);
        while (p < maxScan) {
            byte b = slice[p];
            if (b >= '0' && b <= '9') {
                digitCount++;
                p++;
            } else if (b == ';') {
                sawSemicolon = true;
                p++;
            } else {
                break;
            }
        }
        if (p < maxScan && digitCount > 0 && (sawBracket || sawQuestionOrGt || sawSemicolon)) {
            byte finalByte = slice[p];
            if (finalByte == 'm' || finalByte == 'h' || finalByte == 'l'
                    || finalByte == 'H' || finalByte == 'f' || finalByte == 'J'
                    || finalByte == 'K' || finalByte == 'u' || finalByte == 'r') {
                return p + 1;
            }
        }
        return idx;
    }

    /**
     * When {@code rawStart > earliestRetained}, looks backwards up to 4 KiB in {@code ring}
     * to check whether {@code rawStart} fell inside an unclosed {@code ESC}, {@code CSI}, or {@code OSC}
     * sequence, returning the adjusted {@code rawStart} right after that interrupted sequence.
     */
    static long advanceRawStartPastSplitEscape(
            ByteRingBuffer ring, long earliestRetained, long rawStart, long currentTotal) {
        if (rawStart <= earliestRetained || rawStart >= currentTotal) {
            return rawStart;
        }
        int lookbackLen = (int) Math.min(4096L, rawStart - earliestRetained);
        byte[] prefix = ring.sliceFromTotalOffset(rawStart - lookbackLen, lookbackLen);
        int lastEsc = -1;
        for (int i = prefix.length - 1; i >= 0; i--) {
            if (prefix[i] == 0x1B) {
                lastEsc = i;
                break;
            }
        }
        if (lastEsc < 0) {
            return rawStart;
        }
        int distFromCut = prefix.length - lastEsc;
        if (distFromCut == 1) {
            // Cut fell immediately after 0x1B (ESC); back up 1 byte if budget allows or advance past sequence
            byte[] ahead = ring.sliceFromTotalOffset(rawStart, (int) Math.min(256L, currentTotal - rawStart));
            if (ahead.length > 0 && ahead[0] == '[') {
                for (int j = 1; j < ahead.length; j++) {
                    int c = ahead[j] & 0xFF;
                    if (c >= 0x40 && c <= 0x7E) {
                        return rawStart + j + 1;
                    }
                }
            } else if (ahead.length > 0 && ahead[0] == ']') {
                int oscAheadLen = (int) Math.min(4096L, currentTotal - rawStart);
                byte[] oscAhead = ring.sliceFromTotalOffset(rawStart, oscAheadLen);
                for (int j = 1; j < oscAhead.length; j++) {
                    if (oscAhead[j] == 0x07) {
                        return rawStart + j + 1;
                    }
                    if (oscAhead[j] == 0x1B && (j + 1) < oscAhead.length && oscAhead[j + 1] == '\\') {
                        return rawStart + j + 2;
                    }
                }
            } else if (ahead.length > 0) {
                return Math.min(currentTotal, rawStart + 1);
            }
            return rawStart;
        }

        byte introducer = prefix[lastEsc + 1];
        if (introducer == '[' && distFromCut <= 256) {
            boolean closedBeforeCut = false;
            for (int i = lastEsc + 2; i < prefix.length; i++) {
                int c = prefix[i] & 0xFF;
                if (c >= 0x40 && c <= 0x7E) {
                    closedBeforeCut = true;
                    break;
                }
            }
            if (!closedBeforeCut) {
                int lookAhead = (int) Math.min(256L, currentTotal - rawStart);
                byte[] ahead = ring.sliceFromTotalOffset(rawStart, lookAhead);
                for (int j = 0; j < ahead.length; j++) {
                    int c = ahead[j] & 0xFF;
                    if (c >= 0x40 && c <= 0x7E) {
                        return rawStart + j + 1;
                    }
                }
            }
        } else if (introducer == ']') {
            boolean closedBeforeCut = false;
            for (int i = lastEsc + 2; i < prefix.length; i++) {
                int c = prefix[i] & 0xFF;
                if (c == 0x07 || c == 0x18 || c == 0x1A || c == 0x9C) {
                    closedBeforeCut = true;
                    break;
                }
                if (c == 0x1B && (i + 1) < prefix.length && prefix[i + 1] == '\\') {
                    closedBeforeCut = true;
                    break;
                }
            }
            if (!closedBeforeCut) {
                int lookAhead = (int) Math.min(4096L, currentTotal - rawStart);
                byte[] ahead = ring.sliceFromTotalOffset(rawStart, lookAhead);
                for (int j = 0; j < ahead.length; j++) {
                    int c = ahead[j] & 0xFF;
                    if (c == 0x07 || c == 0x18 || c == 0x1A || c == 0x9C) {
                        return rawStart + j + 1;
                    }
                    if (c == 0x1B && (j + 1) < ahead.length && ahead[j + 1] == '\\') {
                        return rawStart + j + 2;
                    }
                }
            }
        }
        return rawStart;
    }

    private final class ManagedSession {
        final String sessionId;
        final String baseTitle;
        volatile String title;
        volatile boolean customTitleLocked = false;
        volatile String cwd;
        final String backend;
        final String tmuxSessionName;
        final long createdEpochMillis;
        final Process process;
        final boolean usesFramedBridge;

        private final Object inputWriteLock = new Object();
        private final Object writeLock = new Object();
        private final Object outputLock = new Object();
        private final CountDownLatch tmuxBootstrapLatch;
        private final CountDownLatch attachRegistrationLatch = new CountDownLatch(1);
        private final DataOutputStream bridgeOut;
        private final ByteRingBuffer scrollback = new ByteRingBuffer(scrollbackBufferBytes);
        private final List<SessionOutputListener> subscribers = new ArrayList<>();
        private final AnsiTerminalBuffer shadowBuffer;
        private final TerminalAgentStateDetector stateDetector;
        private volatile int cols;
        private volatile int rows;
        private volatile long rootShellPid = 0L;
        private volatile String activityState = SessionSummary.STATE_IDLE;
        private volatile boolean testingActivityStatePinned = false;
        private volatile String activeCommand = "";
        private volatile long lastOutputAtMillis = 0L;
        private volatile long lastProcWalkMillis = 0L;
        private volatile TerminalAgentStateDetector.ProcSnapshot cachedProcSnapshot =
                TerminalAgentStateDetector.ProcSnapshot.empty(0L);
        private volatile boolean summaryDirty = false;
        private volatile boolean tmuxIgnoreSizeLifted = false;
        private volatile boolean stopRequested = false;

        private ManagedSession(
                String sessionId,
                String baseTitle,
                String title,
                String cwd,
                int cols,
                int rows,
                String backend,
                String tmuxSessionName,
                Process process,
                boolean usesFramedBridge) {
            this.sessionId = sessionId;
            this.baseTitle = baseTitle;
            this.title = title;
            this.cwd = cwd;
            this.cols = cols;
            this.rows = rows;
            this.backend = backend;
            this.tmuxSessionName = tmuxSessionName;
            this.createdEpochMillis = System.currentTimeMillis();
            this.process = process;
            this.usesFramedBridge = usesFramedBridge;
            this.tmuxBootstrapLatch = new CountDownLatch(
                    (tmuxSessionName != null && !windowsFallbackMode) ? 1 : 0);
            this.bridgeOut = new DataOutputStream(process.getOutputStream());
            this.shadowBuffer = new AnsiTerminalBuffer(cols, rows, 64);
            this.stateDetector = new TerminalAgentStateDetector(this.shadowBuffer);
            if (!usesFramedBridge) {
                try {
                    this.rootShellPid = process.pid();
                } catch (UnsupportedOperationException ignored) {
                }
            }
        }

        void applyCustomTitle(String requestedCustomTitle) {
            if (requestedCustomTitle == null || requestedCustomTitle.isBlank()) {
                this.customTitleLocked = false;
                this.title = this.baseTitle;
                return;
            }
            StringBuilder cleaned = new StringBuilder(Math.min(120, requestedCustomTitle.length()));
            String trimmed = requestedCustomTitle.trim();
            for (int i = 0; i < trimmed.length() && cleaned.length() < 120; i++) {
                char c = trimmed.charAt(i);
                if (c >= 0x20 && c != 0x7F) {
                    cleaned.append(c);
                }
            }
            if (cleaned.length() == 0) {
                this.customTitleLocked = false;
                this.title = this.baseTitle;
            } else {
                this.customTitleLocked = true;
                this.title = cleaned.toString();
            }
        }

        void updateRootShellPid(long pid) {
            if (pid > 0L) {
                this.rootShellPid = pid;
            }
        }

        long resolveRootShellPid() {
            long cur = this.rootShellPid;
            if (cur > 0L) {
                return cur;
            }
            if (!windowsFallbackMode && tmuxSessionName == null && process.isAlive()) {
                try {
                    long childPid = procInspector.resolveDirectPtyShellChildPid(process.pid());
                    if (childPid > 0L) {
                        this.rootShellPid = childPid;
                        return childPid;
                    }
                } catch (Exception ignored) {
                }
            }
            return 0L;
        }

        boolean consumeSummaryDirtyFlag() {
            if (summaryDirty) {
                summaryDirty = false;
                return true;
            }
            return false;
        }

        WsEnvelope evaluateStateDetectorTick(long nowMillis) {
            TerminalAgentStateDetector.HookSignal hookSignal = hookSignalReader.readSignal(this.sessionId, nowMillis);
            if (!hookSignal.isPresent() && this.tmuxSessionName != null) {
                hookSignal = hookSignalReader.readSignal(this.tmuxSessionName, nowMillis);
            }
            long shellPid = resolveRootShellPid();
            boolean recentWalkThrottle = this.lastProcWalkMillis > 0L
                    && (nowMillis - this.lastProcWalkMillis) >= 0L
                    && (nowMillis - this.lastProcWalkMillis) < PROC_WALK_MIN_INTERVAL_MS;
            boolean idleThrottle = !hookSignal.isPresent()
                    && SessionSummary.STATE_IDLE.equals(this.activityState)
                    && (nowMillis - this.lastOutputAtMillis) > 2_000L
                    && this.lastProcWalkMillis > 0L
                    && (nowMillis - this.lastProcWalkMillis) < 2_000L;
            TerminalAgentStateDetector.ProcSnapshot procSnap;
            if (recentWalkThrottle || idleThrottle) {
                procSnap = this.cachedProcSnapshot;
            } else {
                procSnap = procInspector.inspectSessionTree(this.sessionId, shellPid, nowMillis);
                this.cachedProcSnapshot = procSnap;
                this.lastProcWalkMillis = nowMillis;
                refreshLivePtyWorkingDirectory(shellPid, procSnap.foregroundPgid());
            }

            TerminalAgentStateDetector.StepEvaluation step = stateDetector.evaluate(procSnap, hookSignal, nowMillis);
            String nextState = step.currentState().name();
            String nextCmd = step.activeCommand();
            if (!this.testingActivityStatePinned && !Objects.equals(this.activityState, nextState)) {
                this.activityState = nextState;
                this.summaryDirty = true;
            }
            if (!this.testingActivityStatePinned && !Objects.equals(this.activeCommand, nextCmd)) {
                this.activeCommand = nextCmd;
                if (step.stateChanged()) {
                    this.summaryDirty = true;
                }
            }
            if (step.alert() != null) {
                TerminalAgentStateDetector.AlertEmission em = step.alert();
                long seq = alertSequenceGenerator.incrementAndGet();
                return WsEnvelope.sessionAlert(
                        this.sessionId,
                        this.title,
                        em.alertKind().name(),
                        em.message(),
                        em.timestampMs(),
                        seq,
                        em.state().name(),
                        em.activeCommand(),
                        null);
            }
            return null;
        }

        private void refreshLivePtyWorkingDirectory(long shellPid, long fgPgid) {
            if (windowsFallbackMode || tmuxSessionName != null || shellPid <= 0L) {
                return;
            }
            long candidatePid = (fgPgid > 0L && fgPgid != shellPid) ? fgPgid : shellPid;
            String liveCwd = readProcCwdSymlink(candidatePid);
            if (liveCwd == null && candidatePid != shellPid) {
                liveCwd = readProcCwdSymlink(shellPid);
            }
            if (liveCwd != null && !liveCwd.isBlank() && !Objects.equals(this.cwd, liveCwd)) {
                this.cwd = liveCwd;
                this.summaryDirty = true;
            }
        }

        private String readProcCwdSymlink(long pid) {
            if (pid <= 0L) {
                return null;
            }
            Path cwdLink = procInspector.procRoot().resolve(Long.toString(pid)).resolve("cwd");
            try {
                if (!Files.isSymbolicLink(cwdLink)) {
                    return null;
                }
                Path target = Files.readSymbolicLink(cwdLink).toAbsolutePath().normalize();
                return Files.isDirectory(target) ? target.toString() : null;
            } catch (IOException | SecurityException ignored) {
                return null;
            }
        }

        void markStopRequested() {
            this.stopRequested = true;
        }

        boolean updateLiveTmuxMetadata(String nextTitle, String nextCwd, int liveCols, int liveRows) {
            boolean changed = false;
            if (!this.customTitleLocked
                    && nextTitle != null
                    && !nextTitle.isBlank()
                    && !Objects.equals(this.title, nextTitle)) {
                this.title = nextTitle;
                changed = true;
            }
            if (nextCwd != null && !nextCwd.isBlank() && !Objects.equals(this.cwd, nextCwd)) {
                this.cwd = nextCwd;
                changed = true;
            }
            if (!this.tmuxIgnoreSizeLifted && liveCols > 0 && liveRows > 0) {
                if (this.cols != liveCols || this.rows != liveRows) {
                    this.cols = liveCols;
                    this.rows = liveRows;
                    this.stateDetector.onResize(liveCols, liveRows, System.currentTimeMillis());
                    changed = true;
                }
            }
            return changed;
        }

        boolean releaseMobileSizeConstraint() {
            if (tmuxSessionName == null || !usesFramedBridge || !tmuxIgnoreSizeLifted || !process.isAlive()) {
                return false;
            }
            this.tmuxIgnoreSizeLifted = false;
            synchronized (writeLock) {
                try {
                    bridgeOut.writeByte(BRIDGE_OP_PASSIVE_SIZE);
                    bridgeOut.writeInt(0);
                    bridgeOut.flush();
                    return true;
                } catch (IOException ignored) {
                    return false;
                }
            }
        }

        void startOutputPump() {
            Thread pump = new Thread(this::pumpStdoutLoop, "rogterm-pty-out-" + sessionId.substring(0, 8));
            pump.setDaemon(true);
            pump.start();
        }

        void markAttachRegistrationComplete() {
            attachRegistrationLatch.countDown();
        }

        private void awaitAttachRegistrationQuietly() {
            if (attachRegistrationLatch.getCount() == 0L || stopRequested || closed.get()) {
                return;
            }
            try {
                attachRegistrationLatch.await(1_500L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        private void awaitTmuxBootstrapQuietly() {
            if (tmuxBootstrapLatch.getCount() == 0L) {
                return;
            }
            try {
                tmuxBootstrapLatch.await(1_500L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        private boolean consumeInitialTmuxBootstrapIfPresent(InputStream in) throws IOException {
            try {
                if (tmuxSessionName == null || windowsFallbackMode) {
                    return true;
                }
                return consumeTmuxBootstrapStream(
                        in,
                        sessionId,
                        outputLock,
                        scrollback,
                        subscribers,
                        stateDetector,
                        (raw, ts) -> {
                            this.lastOutputAtMillis = ts;
                            stateDetector.onPtyOutput(raw, 0, raw.length, ts);
                        });
            } finally {
                tmuxBootstrapLatch.countDown();
            }
        }

        private void pumpStdoutLoop() {
            byte[] buf = new byte[16 * 1024];
            try (InputStream in = process.getInputStream()) {
                if (!consumeInitialTmuxBootstrapIfPresent(in)) {
                    return;
                }
                int n;
                while ((n = in.read(buf)) != -1) {
                    if (n == 0) {
                        continue;
                    }
                    byte[] chunk = Arrays.copyOf(buf, n);
                    this.testingActivityStatePinned = false;
                    long now = System.currentTimeMillis();
                    this.lastOutputAtMillis = now;
                    long oscSeqBefore = shadowBuffer.latestOscNotificationSequence();
                    long oscMarkBefore = shadowBuffer.latestOscShellMarkSequence();
                    synchronized (outputLock) {
                        long startOff = scrollback.totalBytesWritten();
                        scrollback.append(chunk);
                        long endOff = scrollback.totalBytesWritten();
                        for (SessionOutputListener sub : subscribers) {
                            sub.onOutputWatermarked(sessionId, chunk, false, false, startOff, endOff);
                        }
                    }
                    stateDetector.onPtyOutput(chunk, 0, chunk.length, now);
                    long oscSeqAfter = shadowBuffer.latestOscNotificationSequence();
                    long oscMarkAfter = shadowBuffer.latestOscShellMarkSequence();
                    if (oscSeqAfter > oscSeqBefore || oscMarkAfter > oscMarkBefore) {
                        for (int oscStep = 0; oscStep < AnsiTerminalBuffer.MAX_RECENT_OSC_NOTIFICATIONS; oscStep++) {
                            WsEnvelope immediateOscAlert = evaluateStateDetectorTick(now);
                            if (consumeSummaryDirtyFlag()) {
                                broadcastSessionListChanged();
                            }
                            if (immediateOscAlert != null) {
                                recordAlertAndDispatch(immediateOscAlert);
                            }
                            if (!stateDetector.hasUnprocessedOscNotifications()) {
                                break;
                            }
                        }
                    }
                }
            } catch (IOException ignored) {
            } finally {
                tmuxBootstrapLatch.countDown();
                awaitAttachRegistrationQuietly();
                int exitCode = 0;
                try {
                    if (process.waitFor(5_000, TimeUnit.MILLISECONDS)) {
                        exitCode = process.exitValue();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (IllegalThreadStateException ignored) {
                }
                procInspector.forgetSession(sessionId);
                hookSignalReader.forgetSession(sessionId);
                if (tmuxSessionName != null) {
                    attachedTmuxSessionIds.remove(tmuxSessionName, sessionId);
                    detachTmuxPipePaneQuietly(tmuxSessionName);
                }
                byte[] finalTail;
                long finalTotalWritten;
                byte[] finalHealPrefix;
                synchronized (outputLock) {
                    finalTotalWritten = scrollback.totalBytesWritten();
                    int retained = scrollback.size();
                    int keepLen = Math.min(retained, initialTailReplayBytes);
                    finalTail = (keepLen > 0)
                            ? scrollback.sliceFromTotalOffset(finalTotalWritten - keepLen, keepLen)
                            : new byte[0];
                    finalHealPrefix = buildTerminalModeHealPrefixLocked();
                }
                long exitNow = System.currentTimeMillis();
                recordExitedSessionScrollback(
                        sessionId,
                        exitCode,
                        this.title,
                        this.cwd,
                        finalTail,
                        finalTotalWritten,
                        finalHealPrefix,
                        exitNow);
                boolean wasActive = sessionsById.remove(sessionId, this);
                DesktopConsoleMirrorServer mirror = PtySessionManager.this.desktopMirrorServer;
                if (mirror != null) {
                    if (stopRequested) {
                        mirror.notifySessionStopped(sessionId);
                    } else {
                        mirror.notifySessionExited(sessionId, exitCode);
                    }
                }
                if (wasActive && !stopRequested && !closed.get()) {
                    TerminalAgentStateDetector.AlertEmission exitEm =
                            stateDetector.onSessionExited(exitCode, exitNow);
                    this.activityState = SessionSummary.STATE_IDLE;
                    long seq = alertSequenceGenerator.incrementAndGet();
                    WsEnvelope exitAlert = WsEnvelope.sessionAlert(
                            sessionId,
                            title,
                            WsEnvelope.ALERT_SESSION_EXITED,
                            exitEm.message(),
                            exitNow,
                            seq,
                            SessionSummary.STATE_IDLE,
                            this.activeCommand,
                            exitCode);
                    recordAlertAndDispatch(exitAlert);
                    for (BiConsumer<String, Integer> exitListener : sessionExitListeners) {
                        exitListener.accept(sessionId, exitCode);
                    }
                }
                broadcastSessionListChanged();
            }
        }

        SubscribeReplayOutcome subscribeAndReplayOutcome(SessionOutputListener listener, int maxReplayBytes) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                SubscribeReplayOutcome outcome = deliverReplayLocked(listener, maxReplayBytes);
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
                return outcome;
            }
        }

        SubscribeReplayOutcome subscribeIfAbsentAndReplayOutcome(
                SessionOutputListener listener, int maxReplayBytes) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                if (subscribers.contains(listener)) {
                    return new SubscribeReplayOutcome(false, false, scrollback.totalBytesWritten());
                }
                SubscribeReplayOutcome outcome = deliverReplayLocked(listener, maxReplayBytes);
                subscribers.add(listener);
                return outcome;
            }
        }

        SubscribeReplayOutcome replayOnlyOutcome(SessionOutputListener listener, int maxReplayBytes) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                return deliverReplayLocked(listener, maxReplayBytes);
            }
        }

        SubscribeReplayOutcome subscribeFromWatermark(
                SessionOutputListener listener,
                long watermark,
                int maxDeltaBytes) {
            awaitTmuxBootstrapQuietly();
            synchronized (outputLock) {
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
                long currentTotal = scrollback.totalBytesWritten();
                int retainedSize = scrollback.size();
                long earliestRetained = currentTotal - retainedSize;
                int safeCap = maxDeltaBytes > 0 ? maxDeltaBytes : initialTailReplayBytes;

                if (watermark == currentTotal) {
                    return new SubscribeReplayOutcome(true, false, currentTotal);
                }
                if (watermark >= 0L
                        && watermark >= earliestRetained
                        && watermark < currentTotal
                        && (currentTotal - watermark) <= safeCap) {
                    int deltaLen = (int) (currentTotal - watermark);
                    byte[] delta = scrollback.sliceFromTotalOffset(watermark, deltaLen);
                    for (int off = 0; off < delta.length; off += REPLAY_CHUNK_BYTES) {
                        int end = Math.min(delta.length, off + REPLAY_CHUNK_BYTES);
                        listener.onOutputWatermarked(
                                sessionId,
                                Arrays.copyOfRange(delta, off, end),
                                false,
                                false,
                                watermark + off,
                                watermark + end);
                    }
                    return new SubscribeReplayOutcome(true, false, currentTotal);
                }
                return deliverReplayLocked(listener, safeCap);
            }
        }

        private byte[] buildTerminalModeHealPrefixLocked() {
            StringBuilder sb = new StringBuilder(80);
            sb.append("\u001B\\\u001B[0m");
            if (shadowBuffer.isInAltScreen()) {
                sb.append("\u001B[?1049h");
            }
            if (shadowBuffer.applicationCursorKeys()) {
                sb.append("\u001B[?1h");
            }
            TerminalAgentStateDetector.ProcSnapshot procSnap = this.cachedProcSnapshot;
            boolean bp = shadowBuffer.bracketedPasteMode()
                    || (procSnap != null
                            && !procSnap.manualAltTuiActive()
                            && procSnap.agentKind() != TerminalAgentStateDetector.AgentKind.NONE);
            if (bp) {
                sb.append("\u001B[?2004h");
            }
            if (!shadowBuffer.cursorVisible()) {
                sb.append("\u001B[?25l");
            }
            int kittyFlags = shadowBuffer.kittyKeyboardFlags();
            if (kittyFlags > 0) {
                sb.append("\u001B[>").append(kittyFlags).append('u');
            }
            int mouseMode = shadowBuffer.mouseTrackingMode();
            if (mouseMode == 1000 || mouseMode == 1002 || mouseMode == 1003) {
                sb.append("\u001B[?").append(mouseMode).append('h');
            }
            if (shadowBuffer.sgrMouseEncoding()) {
                sb.append("\u001B[?1006h");
            }
            if (shadowBuffer.focusReportingEnabled()) {
                sb.append("\u001B[?1004h");
            }
            return sb.toString().getBytes(StandardCharsets.US_ASCII);
        }

        private SubscribeReplayOutcome deliverReplayLocked(SessionOutputListener listener, int maxReplayBytes) {
            int retainedSize = scrollback.size();
            long totalWritten = scrollback.totalBytesWritten();
            if (retainedSize == 0 || maxReplayBytes <= 0) {
                return new SubscribeReplayOutcome(true, false, totalWritten);
            }
            long earliestRetained = totalWritten - retainedSize;
            boolean truncated = retainedSize > maxReplayBytes;
            boolean ringWrapped = totalWritten > retainedSize;
            boolean partialFlag = truncated || ringWrapped;
            byte[] healPrefix = partialFlag ? buildTerminalModeHealPrefixLocked() : new byte[0];

            long rawStart = earliestRetained;
            if (truncated) {
                int tailBudget = Math.max(1, maxReplayBytes - healPrefix.length);
                rawStart = Math.max(earliestRetained, totalWritten - tailBudget);
                rawStart = advanceRawStartPastSplitEscape(scrollback, earliestRetained, rawStart, totalWritten);
            }
            byte[] slice = scrollback.sliceFromTotalOffset(rawStart, (int) (totalWritten - rawStart));
            int startOffset = partialFlag
                    ? trimBrokenSliceStart(slice, 0, ringWrapped && rawStart == earliestRetained)
                    : 0;

            long logicalBaseOffset = rawStart + startOffset;
            if (healPrefix.length > 0) {
                int firstPayloadEnd = Math.min(
                        slice.length,
                        startOffset + Math.max(1, REPLAY_CHUNK_BYTES - healPrefix.length));
                int firstPayloadLen = Math.max(0, firstPayloadEnd - startOffset);
                byte[] firstChunk = new byte[healPrefix.length + firstPayloadLen];
                System.arraycopy(healPrefix, 0, firstChunk, 0, healPrefix.length);
                if (firstPayloadLen > 0) {
                    System.arraycopy(slice, startOffset, firstChunk, healPrefix.length, firstPayloadLen);
                }
                long firstEndOff = logicalBaseOffset + firstPayloadLen;
                listener.onOutputWatermarked(
                        sessionId, firstChunk, true, partialFlag, logicalBaseOffset, firstEndOff);
                startOffset = firstPayloadEnd;
            }
            for (int offset = startOffset; offset < slice.length; offset += REPLAY_CHUNK_BYTES) {
                int end = Math.min(slice.length, offset + REPLAY_CHUNK_BYTES);
                long chunkStart = rawStart + offset;
                long chunkEnd = rawStart + end;
                listener.onOutputWatermarked(
                        sessionId,
                        Arrays.copyOfRange(slice, offset, end),
                        true,
                        partialFlag,
                        chunkStart,
                        chunkEnd);
            }
            return new SubscribeReplayOutcome(true, partialFlag, totalWritten);
        }

        void subscribeWithoutReplay(SessionOutputListener listener) {
            synchronized (outputLock) {
                if (!subscribers.contains(listener)) {
                    subscribers.add(listener);
                }
            }
        }

        long currentOutputWatermark() {
            synchronized (outputLock) {
                return scrollback.totalBytesWritten();
            }
        }

        void captureQuietWatermark(LongConsumer underOutputLock) {
            synchronized (outputLock) {
                underOutputLock.accept(scrollback.totalBytesWritten());
            }
        }

        void resumeFromQuietWatermark(
                long watermark,
                int maxTailBytes,
                SessionOutputListener ensureSubscribedListener,
                QuietResumeConsumer consumer) {
            synchronized (outputLock) {
                if (ensureSubscribedListener != null && !subscribers.contains(ensureSubscribedListener)) {
                    subscribers.add(ensureSubscribedListener);
                }
                long currentTotal = scrollback.totalBytesWritten();
                int retainedSize = scrollback.size();
                long earliestRetained = currentTotal - retainedSize;
                int safeCap = maxTailBytes > 0 ? maxTailBytes : initialTailReplayBytes;

                if (watermark >= 0L && currentTotal == watermark) {
                    consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
                    return;
                }

                if (watermark >= 0L
                        && watermark >= earliestRetained
                        && watermark < currentTotal
                        && (currentTotal - watermark) <= safeCap) {
                    int deltaLen = (int) (currentTotal - watermark);
                    byte[] delta = scrollback.sliceFromTotalOffset(watermark, deltaLen);
                    for (int off = 0; off < delta.length; off += REPLAY_CHUNK_BYTES) {
                        int end = Math.min(delta.length, off + REPLAY_CHUNK_BYTES);
                        consumer.onCatchupWatermarked(
                                Arrays.copyOfRange(delta, off, end),
                                false,
                                false,
                                false,
                                watermark + off,
                                watermark + end);
                    }
                    consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
                    return;
                }

                if (retainedSize == 0) {
                    consumer.onCatchupWatermarked(new byte[0], false, false, true, currentTotal, currentTotal);
                    return;
                }
                boolean ringWrapped = currentTotal > retainedSize;
                boolean truncated = (watermark >= 0L)
                        ? ((currentTotal - watermark) > safeCap || watermark < earliestRetained || watermark > currentTotal)
                        : (retainedSize > safeCap || ringWrapped);
                byte[] healPrefix = truncated ? buildTerminalModeHealPrefixLocked() : new byte[0];
                int tailBudget = truncated ? Math.max(1, safeCap - healPrefix.length) : safeCap;
                long rawStart = (retainedSize > tailBudget) ? (currentTotal - tailBudget) : earliestRetained;
                if (truncated && rawStart > earliestRetained) {
                    rawStart = advanceRawStartPastSplitEscape(scrollback, earliestRetained, rawStart, currentTotal);
                }
                byte[] tail = scrollback.sliceFromTotalOffset(rawStart, (int) (currentTotal - rawStart));
                int startIdx = truncated
                        ? trimBrokenSliceStart(tail, 0, ringWrapped && rawStart == earliestRetained)
                        : 0;
                int payloadLen = Math.max(0, tail.length - startIdx);
                long logicalStartOffset = currentTotal - payloadLen;
                byte[] replayBuf = new byte[healPrefix.length + payloadLen];
                if (healPrefix.length > 0) {
                    System.arraycopy(healPrefix, 0, replayBuf, 0, healPrefix.length);
                }
                if (payloadLen > 0) {
                    System.arraycopy(tail, startIdx, replayBuf, healPrefix.length, payloadLen);
                }
                for (int off = 0; off < replayBuf.length; off += REPLAY_CHUNK_BYTES) {
                    int end = Math.min(replayBuf.length, off + REPLAY_CHUNK_BYTES);
                    long chunkEnd = (end >= replayBuf.length)
                            ? currentTotal
                            : Math.min(currentTotal, logicalStartOffset + Math.max(0, end - healPrefix.length));
                    long chunkStart = (off == 0)
                            ? logicalStartOffset
                            : Math.min(chunkEnd, logicalStartOffset + Math.max(0, off - healPrefix.length));
                    consumer.onCatchupWatermarked(
                            Arrays.copyOfRange(replayBuf, off, end),
                            true,
                            truncated,
                            false,
                            chunkStart,
                            chunkEnd);
                }
                consumer.onCatchupWatermarked(new byte[0], false, truncated, true, currentTotal, currentTotal);
            }
        }

        void unsubscribe(SessionOutputListener listener) {
            synchronized (outputLock) {
                subscribers.remove(listener);
            }
        }

        byte[] snapshotScrollback() {
            synchronized (outputLock) {
                return scrollback.snapshot();
            }
        }

        void writeInput(byte[] data) throws IOException {
            this.testingActivityStatePinned = false;
            String prevState = this.activityState;
            stateDetector.onUserInput(data, System.currentTimeMillis());
            String nextState = stateDetector.currentState().name();
            if (!Objects.equals(prevState, nextState)) {
                this.activityState = nextState;
                broadcastSessionListChanged();
            }
            synchronized (inputWriteLock) {
                if (usesFramedBridge) {
                    int offset = 0;
                    while (offset < data.length) {
                        int chunkLen = Math.min(BRIDGE_DATA_SUBFRAME_BYTES, data.length - offset);
                        synchronized (writeLock) {
                            bridgeOut.writeByte(BRIDGE_OP_DATA);
                            bridgeOut.writeInt(chunkLen);
                            bridgeOut.write(data, offset, chunkLen);
                            bridgeOut.flush();
                        }
                        offset += chunkLen;
                    }
                } else {
                    byte[] wireData = windowsFallbackMode ? normalizeWindowsPipeInput(data) : data;
                    synchronized (writeLock) {
                        OutputStream rawOut = process.getOutputStream();
                        rawOut.write(wireData);
                        rawOut.flush();
                    }
                }
            }
        }

        boolean resize(int newCols, int newRows) throws IOException {
            boolean changed = (this.cols != newCols || this.rows != newRows);
            boolean firstTmuxMobileResize = (tmuxSessionName != null && !tmuxIgnoreSizeLifted);
            this.cols = newCols;
            this.rows = newRows;
            stateDetector.onResize(newCols, newRows, System.currentTimeMillis());
            if (!usesFramedBridge) {
                return changed;
            }
            if (!changed && !firstTmuxMobileResize && tmuxSessionName == null) {
                return false;
            }
            this.tmuxIgnoreSizeLifted = true;
            synchronized (writeLock) {
                bridgeOut.writeByte(BRIDGE_OP_RESIZE);
                bridgeOut.writeInt(4);
                bridgeOut.writeShort(newCols);
                bridgeOut.writeShort(newRows);
                bridgeOut.flush();
            }
            return changed;
        }

        void writeSignal(int posixSignal) throws IOException {
            if (!usesFramedBridge) {
                if (posixSignal == 2) {
                    writeInput(new byte[]{0x03});
                } else if (posixSignal == 9 || posixSignal == 15) {
                    process.destroy();
                }
                return;
            }
            synchronized (writeLock) {
                bridgeOut.writeByte(BRIDGE_OP_SIGNAL);
                bridgeOut.writeInt(1);
                bridgeOut.writeByte(posixSignal);
                bridgeOut.flush();
            }
        }

        void terminate(boolean force) {
            if (usesFramedBridge && process.isAlive()) {
                synchronized (writeLock) {
                    try {
                        bridgeOut.writeByte(BRIDGE_OP_CLOSE);
                        bridgeOut.writeInt(0);
                        bridgeOut.flush();
                        bridgeOut.close();
                    } catch (IOException ignored) {
                    }
                }
            }
            try {
                if (!process.waitFor(force ? 500 : 1200, TimeUnit.MILLISECONDS)) {
                    process.destroy();
                    if (!process.waitFor(300, TimeUnit.MILLISECONDS)) {
                        process.destroyForcibly();
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
            if (tmuxSessionName != null) {
                detachTmuxPipePaneQuietly(tmuxSessionName);
            }
        }

        boolean isAlive() {
            return process.isAlive();
        }

        SessionSummary toSummary() {
            return new SessionSummary(
                    sessionId,
                    title,
                    cwd,
                    cols,
                    rows,
                    backend,
                    process.isAlive(),
                    0,
                    shadowBuffer.lastNonEmptyPreviewLine(),
                    createdEpochMillis,
                    activityState,
                    activeCommand,
                    currentOutputWatermark(),
                    0L,
                    customTitleLocked);
        }
    }

    static boolean consumeTmuxBootstrapStream(
            InputStream in,
            String sessionId,
            Object outputLock,
            ByteRingBuffer scrollback,
            List<SessionOutputListener> subscribers,
            TerminalAgentStateDetector stateDetector,
            BiConsumer<byte[], Long> fallbackLiveConsumer) throws IOException {
        byte[] hdr = in.readNBytes(12);
        if (hdr.length == 0) {
            return false;
        }
        if (hdr.length < 12) {
            if (hdr[0] == 0x00) {
                return false;
            }
            long now = System.currentTimeMillis();
            synchronized (outputLock) {
                long startOff = scrollback.totalBytesWritten();
                scrollback.append(hdr);
                long endOff = scrollback.totalBytesWritten();
                for (SessionOutputListener sub : subscribers) {
                    sub.onOutputWatermarked(sessionId, hdr, false, false, startOff, endOff);
                }
            }
            if (fallbackLiveConsumer != null) {
                fallbackLiveConsumer.accept(hdr, now);
            }
            return true;
        }
        if (hdr[0] == 0x00 && hdr[1] == 'R' && hdr[2] == 'O' && hdr[3] == 'G'
                && hdr[4] == 'H' && hdr[5] == 'T' && hdr[6] == 'M' && hdr[7] == 0x00) {
            long bootLen = Integer.toUnsignedLong(
                    ((hdr[8] & 0xFF) << 24)
                            | ((hdr[9] & 0xFF) << 16)
                            | ((hdr[10] & 0xFF) << 8)
                            | (hdr[11] & 0xFF));
            if (bootLen == 0L) {
                return true;
            }
            int ringCap = scrollback.capacity();
            ByteRingBuffer bootTail = new ByteRingBuffer(ringCap);
            byte[] drainBuf = new byte[BOOTSTRAP_DRAIN_CHUNK_BYTES];
            byte[] leadingModes = new byte[0];
            boolean capturedLeading = false;
            long remaining = bootLen;
            while (remaining > 0L) {
                int toRead = (int) Math.min((long) BOOTSTRAP_DRAIN_CHUNK_BYTES, remaining);
                int r = in.read(drainBuf, 0, toRead);
                if (r < 0) {
                    return false;
                }
                if (r == 0) {
                    continue;
                }
                if (!capturedLeading) {
                    capturedLeading = true;
                    leadingModes = extractLeadingDecsetPrefix(drainBuf, r);
                }
                bootTail.append(Arrays.copyOf(drainBuf, r));
                remaining -= r;
            }
            byte[] retained = bootTail.snapshot();
            if (retained.length > 0) {
                boolean bootTruncated = bootLen > ringCap;
                byte[] cleanBoot;
                if (bootTruncated) {
                    byte[] syncReset = "\u001B\\\u001B[0m".getBytes(StandardCharsets.US_ASCII);
                    int prefixLen = leadingModes.length + syncReset.length;
                    int tailBudget = Math.max(1, ringCap - prefixLen);
                    int startIdx = Math.max(0, retained.length - tailBudget);
                    startIdx = trimBrokenSliceStart(retained, startIdx, true);
                    int payloadLen = Math.max(0, retained.length - startIdx);
                    cleanBoot = new byte[prefixLen + payloadLen];
                    if (leadingModes.length > 0) {
                        System.arraycopy(leadingModes, 0, cleanBoot, 0, leadingModes.length);
                    }
                    System.arraycopy(syncReset, 0, cleanBoot, leadingModes.length, syncReset.length);
                    if (payloadLen > 0) {
                        System.arraycopy(retained, startIdx, cleanBoot, prefixLen, payloadLen);
                    }
                } else {
                    cleanBoot = retained;
                }
                if (cleanBoot.length > 0) {
                    if (stateDetector != null) {
                        stateDetector.seedHistoricalBootstrapBytes(cleanBoot, System.currentTimeMillis());
                    }
                    synchronized (outputLock) {
                        long baseOff = scrollback.totalBytesWritten();
                        scrollback.append(cleanBoot);
                        for (int off = 0; off < cleanBoot.length; off += BOOTSTRAP_DRAIN_CHUNK_BYTES) {
                            int end = Math.min(cleanBoot.length, off + BOOTSTRAP_DRAIN_CHUNK_BYTES);
                            byte[] subChunk = Arrays.copyOfRange(cleanBoot, off, end);
                            for (SessionOutputListener sub : subscribers) {
                                sub.onOutputWatermarked(
                                        sessionId,
                                        subChunk,
                                        true,
                                        bootTruncated,
                                        baseOff + off,
                                        baseOff + end);
                            }
                        }
                    }
                }
            }
            return true;
        }
        if (hdr[0] == 0x00) {
            return false;
        }
        long now = System.currentTimeMillis();
        synchronized (outputLock) {
            long startOff = scrollback.totalBytesWritten();
            scrollback.append(hdr);
            long endOff = scrollback.totalBytesWritten();
            for (SessionOutputListener sub : subscribers) {
                sub.onOutputWatermarked(sessionId, hdr, false, false, startOff, endOff);
            }
        }
        if (fallbackLiveConsumer != null) {
            fallbackLiveConsumer.accept(hdr, now);
        }
        return true;
    }

    private static byte[] extractLeadingDecsetPrefix(byte[] buf, int len) {
        int i = 0;
        int limit = Math.min(len, 64);
        while (i + 4 < limit && buf[i] == 0x1B && buf[i + 1] == '[' && buf[i + 2] == '?') {
            int j = i + 3;
            while (j < limit && buf[j] >= '0' && buf[j] <= '9') {
                j++;
            }
            if (j < limit && (buf[j] == 'h' || buf[j] == 'l') && j > i + 3) {
                i = j + 1;
            } else {
                break;
            }
        }
        return i > 0 ? Arrays.copyOf(buf, i) : new byte[0];
    }

    static final class ByteRingBuffer {
        private final byte[] ring;
        private int writePos = 0;
        private int size = 0;
        private long totalBytesWritten = 0L;

        ByteRingBuffer(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("capacity must be > 0");
            }
            this.ring = new byte[capacity];
        }

        int capacity() {
            return ring.length;
        }

        int size() {
            return size;
        }

        long totalBytesWritten() {
            return totalBytesWritten;
        }

        void append(byte[] src) {
            if (src == null || src.length == 0) {
                return;
            }
            totalBytesWritten += src.length;
            int cap = ring.length;
            if (src.length >= cap) {
                System.arraycopy(src, src.length - cap, ring, 0, cap);
                writePos = 0;
                size = cap;
                return;
            }
            int firstCopy = Math.min(src.length, cap - writePos);
            System.arraycopy(src, 0, ring, writePos, firstCopy);
            int remaining = src.length - firstCopy;
            if (remaining > 0) {
                System.arraycopy(src, firstCopy, ring, 0, remaining);
            }
            writePos = (writePos + src.length) % cap;
            size = Math.min(cap, size + src.length);
        }

        byte[] sliceFromTotalOffset(long startTotalOffset, int len) {
            if (len <= 0) {
                return new byte[0];
            }
            long earliest = totalBytesWritten - size;
            if (startTotalOffset < earliest || startTotalOffset + len > totalBytesWritten) {
                throw new IllegalArgumentException(
                        "Requested slice [" + startTotalOffset + ", " + (startTotalOffset + len)
                                + ") outside retained ring [" + earliest + ", " + totalBytesWritten + ")");
            }
            byte[] out = new byte[len];
            int cap = ring.length;
            int baseIdx = (size < cap) ? 0 : writePos;
            int startRingIdx = (int) ((baseIdx + (startTotalOffset - earliest)) % cap);
            int firstPart = Math.min(len, cap - startRingIdx);
            System.arraycopy(ring, startRingIdx, out, 0, firstPart);
            int rem = len - firstPart;
            if (rem > 0) {
                System.arraycopy(ring, 0, out, firstPart, rem);
            }
            return out;
        }

        byte[] snapshot() {
            if (size == 0) {
                return new byte[0];
            }
            byte[] out = new byte[size];
            int cap = ring.length;
            if (size < cap) {
                System.arraycopy(ring, 0, out, 0, size);
            } else {
                int tailLen = cap - writePos;
                System.arraycopy(ring, writePos, out, 0, tailLen);
                if (writePos > 0) {
                    System.arraycopy(ring, 0, out, tailLen, writePos);
                }
            }
            return out;
        }
    }
}
