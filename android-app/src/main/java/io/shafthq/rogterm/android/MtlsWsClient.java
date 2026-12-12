package io.shafthq.rogterm.android;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Base64;
import io.shafthq.rogterm.core.EncryptedRendezvousBeacon;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.StrictJson;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Pure-Java RFC 6455 WebSocket client over SPKI-pinned TLS 1.3 mTLS ({@link PinnedMtlsFactory})
 * and zero-trust E2EE relay tunnels ({@link PinnedEcdhE2eeChannel}).
 *
 * <p>Implements dual LAN vs discovered {@code wss://} endpoint failover, cellular fast-path
 * LAN-probe bypass, {@link WsEnvelopeCodec} framing with {@code resumeWatermarks} +
 * {@code lastAlertSeq} delta catch-up, {@code SESSION_RENAME}, {@code SERVER_HEALTH_REQUEST},
 * generation-locked session reconciliation, chained close-frame socket teardown, and an 8 KiB
 * zero-allocation masked write buffer.
 */
public final class MtlsWsClient implements AutoCloseable {

    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final String WS_PATH = "/rogterm/ws";
    private static final int CONNECT_TIMEOUT_MS = 10_000;
    public static final int FOREGROUND_PING_INTERVAL_SECONDS = 25;
    public static final int FOREGROUND_READ_TIMEOUT_MS = 45_000;
    public static final int QUIET_WATCH_PING_INTERVAL_SECONDS = 45;
    public static final int QUIET_WATCH_READ_TIMEOUT_MS = 95_000;
    private static final int SOCKET_READ_TIMEOUT_MS = FOREGROUND_READ_TIMEOUT_MS;
    private static final int MAX_FRAME_PAYLOAD_BYTES = 4 * 1024 * 1024;
    public static final int MAX_SESSION_INPUT_CHUNK_UTF8_BYTES = 4_096;
    private static final long SESSION_INPUT_CHUNK_PACE_NANOS = 2_000_000L;
    private static final long FRAME_COALESCE_MS = 16L;
    private static final int MASK_SCRATCH_BUFFER_BYTES = 8_192;

    private static final int OPCODE_CONTINUATION = 0x0;
    private static final int OPCODE_TEXT = 0x1;
    private static final int OPCODE_BINARY = 0x2;
    private static final int OPCODE_CLOSE = 0x8;
    private static final int OPCODE_PING = 0x9;
    private static final int OPCODE_PONG = 0xA;

    public interface Listener {
        void onHandshaking(String host, int port);

        void onConnected(String host, int port, List<TerminalSessionModel> sessions);

        void onSessionsUpdated(List<TerminalSessionModel> sessions, String newlyStartedSessionId);

        void onTerminalFrameBatch();

        void onOfflineReconnecting(int attempt, long nextDelayMs, String reason);

        void onProtocolError(String diagnosticMessage);

        void onSecurityAlert(String fatalSecurityMessage);

        default void onSessionAlert(SessionAlertEvent alert) {}

        default void onUserSentInput(String sessionId) {}

        default void onServerClockSample(long serverTimestampMs, long clientWallNowMs) {}

        default void onServerHealth(
                long serverTimestampMs, WsEnvelope.ServerHealthSnapshot health) {}

        default void onServerCustomTitleSynced(
                String sessionId, String customTitle, boolean customTitleLocked) {}
    }

    public record SessionAlertEvent(
            String sessionId,
            String title,
            String alertKind,
            String message,
            long timestampMs,
            long alertSeq,
            String activityState,
            String activeCommand,
            int exitCode) {}

    private final AndroidLockConfig config;
    private final PhoneDeviceGuard deviceGuard;
    private final GooglePkceAuthManager authManager;
    private final Listener listener;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final SecureRandom secureRandom = new SecureRandom();

    private final Map<String, TerminalSessionModel> sessionsById =
            Collections.synchronizedMap(new LinkedHashMap<>());
    private final Set<String> pendingOfflineCatchupIds =
            Collections.synchronizedSet(new HashSet<>());

    private final AtomicBoolean desiredConnected = new AtomicBoolean(false);
    private final AtomicBoolean authenticated = new AtomicBoolean(false);
    private final AtomicBoolean uiFrameScheduled = new AtomicBoolean(false);

    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService writeExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService socketCloseExecutor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "rogterm-socket-close");
                        t.setDaemon(true);
                        return t;
                    });
    private final ExecutorService reflowExecutor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "rogterm-cold-reflow");
                        t.setDaemon(true);
                        return t;
                    });
    private final AtomicReference<Runnable> latestColdReflowTask = new AtomicReference<>();
    private ExecutorService ioReaderExecutor;
    private ScheduledFuture<?> reconnectFuture;
    private ScheduledFuture<?> keepaliveFuture;

    private static final class ActiveTransport {
        final long generation;
        final Socket socket;
        final OutputStream out;
        final PinnedEcdhE2eeChannel e2ee;
        final boolean e2eeRelay;
        final String connectedEndpointLabel;

        ActiveTransport(
                long generation,
                Socket socket,
                OutputStream out,
                PinnedEcdhE2eeChannel e2ee,
                boolean e2eeRelay,
                String connectedEndpointLabel) {
            this.generation = generation;
            this.socket = socket;
            this.out = out;
            this.e2ee = e2ee;
            this.e2eeRelay = e2eeRelay;
            this.connectedEndpointLabel =
                    connectedEndpointLabel == null ? "" : connectedEndpointLabel;
        }
    }

    private final Object socketWriteLock = new Object();
    private final byte[] maskScratchBuffer = new byte[MASK_SCRATCH_BUFFER_BYTES];
    private final byte[] maskKeyScratch = new byte[4];
    private final AtomicLong connectionGeneration = new AtomicLong(0L);
    private volatile ActiveTransport activeTransport;
    private volatile Socket activeSocket;
    private volatile long lastInboundFrameNanos = System.nanoTime();
    private volatile int reconnectAttempt = 0;
    private volatile int viewportCols = 80;
    private volatile int viewportRows = 24;
    private volatile long lastOutboundPingElapsedMs = -1L;
    private volatile long lastPingRttMs = -1L;
    private volatile int configuredForegroundPingSec = FOREGROUND_PING_INTERVAL_SECONDS;
    private volatile BooleanSupplier cellularOnlyNetworkProbe = () -> false;
    private volatile LongSupplier lastAlertSeqSupplier = () -> 0L;

    private static final Predicate<TerminalSessionModel> DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE =
            s -> !s.isDesktopSharedSession() || s.isMobilePtySynced();

    private boolean handshakeInFlight = false;
    private volatile boolean quietWatchMode = false;
    private volatile boolean alertsMuted = false;
    private volatile List<String> watchedSessionIds = Collections.emptyList();
    private final AtomicLong requestSeq = new AtomicLong(0L);
    private volatile Predicate<TerminalSessionModel> allowAutoViewportResize =
            DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;

    private final Runnable coalescedUiDispatch =
            new Runnable() {
                @Override
                public void run() {
                    uiFrameScheduled.set(false);
                    listener.onTerminalFrameBatch();
                }
            };

    public MtlsWsClient(
            AndroidLockConfig config,
            PhoneDeviceGuard deviceGuard,
            GooglePkceAuthManager authManager,
            Listener listener) {
        this.config = config;
        this.deviceGuard = deviceGuard;
        this.authManager = authManager;
        this.listener = listener;
    }

    public void setCellularOnlyNetworkProbe(BooleanSupplier probe) {
        this.cellularOnlyNetworkProbe = (probe != null) ? probe : () -> false;
    }

    public void setLastAlertSeqSupplier(LongSupplier supplier) {
        this.lastAlertSeqSupplier = (supplier != null) ? supplier : () -> 0L;
    }

    public void setForegroundPingIntervalSeconds(int seconds) {
        int clamped = Math.max(15, Math.min(60, seconds));
        boolean changed = (this.configuredForegroundPingSec != clamped);
        this.configuredForegroundPingSec = clamped;
        if (changed && authenticated.get() && !quietWatchMode) {
            synchronized (this) {
                if (authenticated.get() && !quietWatchMode) {
                    startKeepalivePing(connectionGeneration.get(), clamped);
                }
            }
        }
    }

    public int foregroundPingIntervalSeconds() {
        return configuredForegroundPingSec;
    }

    public String activeTransportSummary() {
        ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return handshakeInFlight ? "Handshaking TLS 1.3…" : "Offline";
        }
        String mode = tp.e2eeRelay ? "Internet E2EE Relay" : "Direct LAN mTLS 1.3";
        return tp.connectedEndpointLabel.isEmpty()
                ? mode
                : (mode + " (" + tp.connectedEndpointLabel + ")");
    }

    public synchronized void connect() {
        desiredConnected.set(true);
        cancelScheduledReconnect();
        ActiveTransport cur = this.activeTransport;
        if (this.handshakeInFlight) {
            return;
        }
        if (authenticated.get() && cur != null && cur.socket != null && !cur.socket.isClosed()) {
            long idleNanos = System.nanoTime() - lastInboundFrameNanos;
            long staleThresholdNanos = TimeUnit.MILLISECONDS.toNanos(effectiveReadTimeoutMs());
            if (idleNanos <= staleThresholdNanos) {
                return;
            }
        }
        startConnectionAttempt();
    }

    public synchronized void reconnectNow() {
        desiredConnected.set(true);
        reconnectAttempt = 0;
        cancelScheduledReconnect();
        startConnectionAttempt();
    }

    public synchronized void disconnect() {
        connectionGeneration.incrementAndGet();
        pendingOfflineCatchupIds.clear();
        handshakeInFlight = false;
        desiredConnected.set(false);
        authenticated.set(false);
        cancelScheduledReconnect();
        cancelKeepalive();
        markAllSessionsDisconnected();
        sendCloseFrameAndCloseSocketChained();
    }

    private void markAllSessionsDisconnected() {
        synchronized (sessionsById) {
            for (TerminalSessionModel model : sessionsById.values()) {
                if (model != null) {
                    model.onTransportDisconnected();
                }
            }
        }
    }

    synchronized boolean isHandshakeInFlight() {
        return handshakeInFlight;
    }

    long currentConnectionGeneration() {
        return connectionGeneration.get();
    }

    public synchronized void shutdown() {
        disconnect();
        latestColdReflowTask.set(null);
        mainHandler.removeCallbacks(coalescedUiDispatch);
        scheduler.shutdownNow();
        writeExecutor.shutdownNow();
        socketCloseExecutor.shutdownNow();
        reflowExecutor.shutdownNow();
        if (ioReaderExecutor != null) {
            ioReaderExecutor.shutdownNow();
        }
    }

    @Override
    public synchronized void close() {
        shutdown();
    }

    public boolean isAuthenticated() {
        return authenticated.get();
    }

    public long lastPingRttMs() {
        return lastPingRttMs;
    }

    public boolean isQuietWatchMode() {
        return quietWatchMode;
    }

    public boolean isAlertsMuted() {
        return alertsMuted;
    }

    public void setAlertsMuted(boolean muted) {
        synchronized (this) {
            this.alertsMuted = muted;
            if (muted) {
                this.watchedSessionIds = Collections.emptyList();
            }
        }
    }

    public List<String> watchedSessionIds() {
        return watchedSessionIds;
    }

    public int effectiveReadTimeoutMs() {
        if (quietWatchMode) {
            return QUIET_WATCH_READ_TIMEOUT_MS;
        }
        return Math.max(FOREGROUND_READ_TIMEOUT_MS, (configuredForegroundPingSec * 2 + 10) * 1000);
    }

    public long effectivePingIntervalSeconds() {
        return quietWatchMode ? QUIET_WATCH_PING_INTERVAL_SECONDS : configuredForegroundPingSec;
    }

    public void setQuietWatchMode(boolean quiet, List<String> requestedWatchedSessionIds) {
        final boolean effectiveQuiet = quiet && !this.alertsMuted;
        List<String> cleanIds =
                this.alertsMuted
                        ? Collections.emptyList()
                        : sanitizeWatchedSessionIds(effectiveQuiet, requestedWatchedSessionIds);
        final boolean isAuth;
        synchronized (this) {
            boolean modeChanged = (this.quietWatchMode != effectiveQuiet);
            this.quietWatchMode = effectiveQuiet;
            this.watchedSessionIds = cleanIds;
            isAuth = this.authenticated.get();
            final Socket sock = this.activeSocket;
            final int nextTimeoutMs = effectiveReadTimeoutMs();
            if (isAuth && sock != null && !sock.isClosed()) {
                safeExecute(
                        socketCloseExecutor,
                        () -> {
                            try {
                                if (!sock.isClosed()) {
                                    sock.setSoTimeout(nextTimeoutMs);
                                }
                            } catch (IOException | RuntimeException ignored) {
                            }
                        });
                if (modeChanged) {
                    long initialDelaySec = effectiveQuiet ? effectivePingIntervalSeconds() : 1L;
                    startKeepalivePing(this.connectionGeneration.get(), initialDelaySec);
                }
            }
        }
        if (effectiveQuiet) {
            synchronized (sessionsById) {
                for (TerminalSessionModel model : sessionsById.values()) {
                    model.onQuietWatchArmed();
                }
            }
        }
        if (isAuth) {
            sendWatchModeSetAsync(effectiveQuiet, cleanIds);
        }
    }

    private static List<String> sanitizeWatchedSessionIds(boolean quiet, List<String> rawIds) {
        if (rawIds == null || rawIds.isEmpty()) {
            return quiet ? List.of("*") : Collections.emptyList();
        }
        List<String> out = new ArrayList<>(rawIds.size());
        for (String id : rawIds) {
            if (id != null) {
                String trimmed = id.trim();
                if (!trimmed.isEmpty() && !out.contains(trimmed)) {
                    out.add(trimmed);
                }
            }
        }
        if (out.isEmpty() && quiet) {
            return List.of("*");
        }
        return Collections.unmodifiableList(out);
    }

    private WsEnvelope buildWatchModeSetEnvelope(boolean quiet, List<String> watchedIds) {
        return WsEnvelope.watchModeSet(
                "watch-" + requestSeq.incrementAndGet(),
                quiet,
                watchedIds != null ? watchedIds : Collections.emptyList());
    }

    private void sendWatchModeSetAsync(boolean quiet, List<String> watchedIds) {
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return;
        }
        enqueueEnvelopeIfConnected(buildWatchModeSetEnvelope(quiet, watchedIds));
    }

    public void setAllowAutoViewportResize(Predicate<TerminalSessionModel> allowResizePredicate) {
        this.allowAutoViewportResize =
                (allowResizePredicate != null)
                        ? allowResizePredicate
                        : DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;
    }

    public void clearAllowAutoViewportResize(Predicate<TerminalSessionModel> expectedGuard) {
        if (expectedGuard == null || this.allowAutoViewportResize == expectedGuard) {
            this.allowAutoViewportResize = DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;
        }
    }

    Predicate<TerminalSessionModel> currentAllowAutoViewportResizePredicate() {
        return this.allowAutoViewportResize;
    }

    public void clearSessions() {
        synchronized (sessionsById) {
            sessionsById.clear();
        }
    }

    public void restoreCachedSessions(List<TerminalSessionDiskCache.CachedSessionEntry> entries) {
        if (entries == null || entries.isEmpty() || authenticated.get()) {
            return;
        }
        boolean restoredAny = false;
        synchronized (sessionsById) {
            if (authenticated.get()) {
                return;
            }
            sessionsById.clear();
            for (TerminalSessionDiskCache.CachedSessionEntry entry : entries) {
                if (entry == null || entry.sessionId() == null || entry.sessionId().isEmpty()) {
                    continue;
                }
                int cols = TerminalSessionDiskCache.sanitizeCols(entry.serverCols());
                int rows = TerminalSessionDiskCache.sanitizeRows(entry.serverRows());
                byte[] tail = entry.rawAnsiTail();
                boolean partialDiskRestore =
                        isPartialDiskSnapshot(entry.outputWatermark(), tail);
                TerminalSessionModel model =
                        new TerminalSessionModel(
                                entry.sessionId(),
                                entry.title(),
                                entry.backend(),
                                entry.cwd(),
                                entry.shell(),
                                entry.running(),
                                entry.exitCode(),
                                partialDiskRestore,
                                cols,
                                rows);
                model.setCachedOfflineSnapshot(true);
                model.setMobilePtySynced(false);
                model.updateOutputWatermark(entry.outputWatermark());
                if (tail != null && tail.length > 0) {
                    model.seedCachedRawAnsiTail(tail);
                }
                sessionsById.put(entry.sessionId(), model);
                restoredAny = true;
            }
        }
        if (restoredAny && listener != null) {
            notifySessionsUpdated(null);
            scheduleCoalescedTerminalFrame();
        }
    }

    public List<TerminalSessionModel> snapshotSessions() {
        synchronized (sessionsById) {
            return new ArrayList<>(sessionsById.values());
        }
    }

    public TerminalSessionModel getSession(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        return sessionsById.get(sessionId);
    }

    public void removeExitedSessionLocal(String sessionId) {
        if (sessionId == null) {
            return;
        }
        boolean removed = false;
        synchronized (sessionsById) {
            TerminalSessionModel existing = sessionsById.get(sessionId);
            if (existing != null && !existing.running()) {
                sessionsById.remove(sessionId);
                removed = true;
            }
        }
        if (removed) {
            notifySessionsUpdated(null);
        }
    }

    public void requestSessionList() {
        enqueueEnvelope(
                WsEnvelope.builder(WsEnvelope.TYPE_SESSION_LIST)
                        .requestId("list-" + requestSeq.incrementAndGet())
                        .build());
    }

    public void requestServerHealth() {
        enqueueEnvelopeIfConnected(
                WsEnvelope.serverHealthRequest("health-" + requestSeq.incrementAndGet()));
    }

    public void sendSessionRename(String sessionId, String customTitle) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        String cleanSid = sessionId.trim();
        String safeTitle = customTitle == null ? "" : customTitle.trim();
        TerminalSessionModel local = sessionsById.get(cleanSid);
        if (local != null) {
            local.setCustomTitleLocal(safeTitle);
        }
        enqueueEnvelopeIfConnected(
                WsEnvelope.sessionRename(
                        "rename-" + requestSeq.incrementAndGet(), cleanSid, safeTitle));
    }

    public void startSession(
            String title, String cwd, String shell, String backend, int cols, int rows) {
        startSession(title, cwd, shell, backend, true, cols, rows);
    }

    public void startSession(
            String title,
            String cwd,
            String shell,
            String backend,
            boolean headed,
            int cols,
            int rows) {
        WsEnvelope env =
                WsEnvelope.builder(WsEnvelope.TYPE_SESSION_START)
                        .requestId("start-" + requestSeq.incrementAndGet())
                        .title(title == null ? "" : title)
                        .cwd(cwd == null ? "" : cwd)
                        .shell(shell == null ? "" : shell)
                        .backend(backend == null ? (headed ? "tmux" : "PTY") : backend)
                        .headed(headed)
                        .cols(ViewportMetricsCalculator.clampCols(cols))
                        .rows(ViewportMetricsCalculator.clampRows(rows))
                        .build();
        enqueueEnvelope(env);
    }

    public void stopSession(String sessionId, boolean forceKill) {
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        enqueueEnvelope(
                WsEnvelope.sessionStop(
                        "stop-" + requestSeq.incrementAndGet(), sessionId, forceKill));
    }

    /**
     * ADV2-AND-04: Splits UTF-8 input into {@code <= maxChunkBytes} slices without ever splitting
     * multi-byte UTF-8 codepoints (Arabic, Emoji, box-drawing) across chunk boundaries.
     */
    public static List<byte[]> splitUtf8Chunks(String data, int maxChunkBytes) {
        if (data == null || data.isEmpty()) {
            return Collections.emptyList();
        }
        return splitUtf8CodepointSafeChunks(data.getBytes(StandardCharsets.UTF_8), maxChunkBytes);
    }

    public static List<byte[]> splitUtf8Chunks(byte[] utf8, int maxChunkBytes) {
        return splitUtf8CodepointSafeChunks(utf8, maxChunkBytes);
    }

    public static List<byte[]> splitUtf8CodepointSafeChunks(byte[] utf8, int maxChunkBytes) {
        if (utf8 == null || utf8.length == 0) {
            return Collections.emptyList();
        }
        int cap = Math.max(4, maxChunkBytes);
        if (utf8.length <= cap) {
            return Collections.singletonList(utf8);
        }
        List<byte[]> chunks = new ArrayList<>((utf8.length + cap - 1) / cap + 1);
        int offset = 0;
        while (offset < utf8.length) {
            int end = Math.min(utf8.length, offset + cap);
            if (end < utf8.length) {
                int minBacktrack = Math.max(offset + 1, end - 3);
                while (end > minBacktrack && (utf8[end] & 0xC0) == 0x80) {
                    end--;
                }
            }
            chunks.add(Arrays.copyOfRange(utf8, offset, end));
            offset = end;
        }
        return chunks;
    }

    private String buildSessionInputJson(String sessionId, byte[] utf8Chunk) {
        return WsEnvelopeCodec.encode(
                WsEnvelope.sessionInput(
                        "in-" + requestSeq.incrementAndGet(), sessionId, utf8Chunk));
    }

    public void sendInput(String sessionId, String data) {
        if (sessionId == null || sessionId.isEmpty() || data == null || data.isEmpty()) {
            return;
        }
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            postProtocolError("Not connected to workstation mTLS endpoint");
            return;
        }
        final byte[] utf8 = data.getBytes(StandardCharsets.UTF_8);
        if (utf8.length == 0) {
            return;
        }
        notifyUserSentInput(sessionId);
        if (utf8.length <= MAX_SESSION_INPUT_CHUNK_UTF8_BYTES) {
            final String plainJson = buildSessionInputJson(sessionId, utf8);
            safeExecute(
                    writeExecutor,
                    () -> {
                        if (tp.generation != connectionGeneration.get()) {
                            return;
                        }
                        try {
                            writePlainJsonSync(tp, plainJson);
                        } catch (IOException | GeneralSecurityException | RuntimeException e) {
                            if (tp.generation == connectionGeneration.get()) {
                                postProtocolError(
                                        "Terminal input failed — connection dropped, reconnecting…");
                                closeActiveSocketQuietly();
                            }
                        }
                    });
            return;
        }

        final List<byte[]> chunks =
                splitUtf8CodepointSafeChunks(utf8, MAX_SESSION_INPUT_CHUNK_UTF8_BYTES);
        final List<String> jsonFrames = new ArrayList<>(chunks.size());
        for (int i = 0, n = chunks.size(); i < n; i++) {
            jsonFrames.add(buildSessionInputJson(sessionId, chunks.get(i)));
        }

        safeExecute(
                writeExecutor,
                () -> {
                    if (tp.generation != connectionGeneration.get()) {
                        return;
                    }
                    try {
                        for (int i = 0, n = jsonFrames.size(); i < n; i++) {
                            if (tp.generation != connectionGeneration.get()) {
                                postProtocolError(
                                        "Paste interrupted by connection drop — reconnecting…");
                                return;
                            }
                            if (i > 0) {
                                LockSupport.parkNanos(SESSION_INPUT_CHUNK_PACE_NANOS);
                                if (Thread.interrupted()) {
                                    Thread.currentThread().interrupt();
                                    return;
                                }
                            }
                            writePlainJsonSync(tp, jsonFrames.get(i));
                        }
                    } catch (IOException | GeneralSecurityException | RuntimeException e) {
                        if (tp.generation == connectionGeneration.get()) {
                            postProtocolError(
                                    "Paste interrupted by connection drop — reconnecting…");
                            closeActiveSocketQuietly();
                        }
                    }
                });
    }

    public void updateViewportDimensions(int cols, int rows) {
        if (cols > 0) {
            this.viewportCols = ViewportMetricsCalculator.clampCols(cols);
        }
        if (rows > 0) {
            this.viewportRows = ViewportMetricsCalculator.clampRows(rows);
        }
    }

    public void requestFullSessionAttach(String sessionId) {
        if (sessionId == null || sessionId.isEmpty() || !authenticated.get()) {
            return;
        }
        TerminalSessionModel local = sessionsById.get(sessionId);
        Long resumeWatermark = null;
        if (local != null) {
            if (local.hasRequestedFullHistory()) {
                return;
            }
            if (!local.partialReplay() && local.outputWatermark() > 0L) {
                resumeWatermark = local.outputWatermark();
            } else {
                local.armExplicitAttachReplay();
            }
        }
        enqueueEnvelope(
                WsEnvelope.sessionAttachWithWatermark(
                        "attach-" + requestSeq.incrementAndGet(), sessionId, resumeWatermark));
    }

    public void releaseSessionSizeConstraint(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        final TerminalSessionModel local = sessionsById.get(sessionId);
        if (local != null) {
            local.setMobilePtySynced(false);
            local.restoreServerGeometryToDesktopBaseline();
            scheduleCoalescedTerminalFrame();
        }
        if (!authenticated.get()) {
            return;
        }
        enqueueEnvelopeIfConnected(
                WsEnvelope.sessionDetach("detach-" + requestSeq.incrementAndGet(), sessionId));
    }

    public void resizeSessionAsync(
            final String sessionId, final int cols, final int rows, final boolean sendToServer) {
        updateViewportDimensions(cols, rows);
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        final int safeC = ViewportMetricsCalculator.clampCols(cols);
        final int safeR = ViewportMetricsCalculator.clampRows(rows);
        final TerminalSessionModel local = sessionsById.get(sessionId);
        if (local != null && !local.isReplayInProgress()) {
            if (local.resizeBufferImmediateAndScheduleCold(
                    safeC,
                    safeR,
                    this::scheduleLatestColdReflow,
                    this::notifyColdReflowCommitted)) {
                scheduleCoalescedTerminalFrame();
            }
        }
        if (!sendToServer || !authenticated.get()) {
            return;
        }
        enqueueEnvelopeIfConnected(
                WsEnvelope.sessionResize(
                        "resize-" + requestSeq.incrementAndGet(), sessionId, safeC, safeR));
    }

    public void resizeSession(String sessionId, int cols, int rows) {
        resizeSessionAsync(sessionId, cols, rows, true);
    }

    private void scheduleLatestColdReflow(Runnable coldTask) {
        if (coldTask == null || reflowExecutor.isShutdown()) {
            return;
        }
        if (latestColdReflowTask.getAndSet(coldTask) == null) {
            try {
                reflowExecutor.execute(this::drainLatestColdReflowLoop);
            } catch (RejectedExecutionException ignored) {
                latestColdReflowTask.set(null);
            }
        }
    }

    private static boolean safeExecute(ExecutorService executor, Runnable task) {
        if (executor == null || task == null || executor.isShutdown()) {
            return false;
        }
        try {
            executor.execute(
                    () -> {
                        try {
                            task.run();
                        } catch (Throwable ignored) {
                        }
                    });
            return true;
        } catch (RejectedExecutionException ignored) {
            return false;
        }
    }

    private void drainLatestColdReflowLoop() {
        while (!reflowExecutor.isShutdown()) {
            Runnable next = latestColdReflowTask.getAndSet(null);
            if (next == null) {
                return;
            }
            try {
                next.run();
            } catch (Throwable ignored) {
            }
        }
    }

    private void notifyColdReflowCommitted() {
        if (listener != null) {
            mainHandler.post(listener::onTerminalFrameBatch);
        }
    }

    public void sendSignal(String sessionId, String signalName) {
        if (sessionId == null || sessionId.isEmpty() || signalName == null) {
            return;
        }
        enqueueEnvelope(
                WsEnvelope.sessionSignal(
                        "sig-" + requestSeq.incrementAndGet(), sessionId, signalName));
    }

    private synchronized void startConnectionAttempt() {
        if (!desiredConnected.get()) {
            return;
        }
        final long gen = connectionGeneration.incrementAndGet();
        this.handshakeInFlight = true;
        authenticated.set(false);
        cancelKeepalive();
        markAllSessionsDisconnected();
        closeActiveSocketQuietly();
        if (ioReaderExecutor != null) {
            ioReaderExecutor.shutdownNow();
        }
        ioReaderExecutor = Executors.newSingleThreadExecutor();
        if (!safeExecute(ioReaderExecutor, () -> runConnectionLifecycle(gen))) {
            this.handshakeInFlight = false;
        }
    }

    private static SSLSocket openSniTlsSocket(String host, int port, int timeoutMs)
            throws IOException {
        Socket plainTcp = new Socket();
        try {
            plainTcp.setTcpNoDelay(true);
            plainTcp.setKeepAlive(true);
            plainTcp.connect(new InetSocketAddress(host, port), timeoutMs);
            SSLSocket tlsSock =
                    (SSLSocket)
                            ((SSLSocketFactory) SSLSocketFactory.getDefault())
                                    .createSocket(plainTcp, host, port, true);
            javax.net.ssl.SSLParameters sslParams = tlsSock.getSSLParameters();
            sslParams.setEndpointIdentificationAlgorithm("HTTPS");
            tlsSock.setSSLParameters(sslParams);
            tlsSock.setKeepAlive(true);
            tlsSock.setTcpNoDelay(true);
            tlsSock.setSoTimeout(Math.max(timeoutMs, CONNECT_TIMEOUT_MS));
            tlsSock.startHandshake();
            tlsSock.setSoTimeout(SOCKET_READ_TIMEOUT_MS);
            return tlsSock;
        } catch (Throwable t) {
            closeSocketQuietlyLocal(plainTcp);
            if (t instanceof IOException io) {
                throw io;
            }
            throw new IOException("SNI TLS handshake failed", t);
        }
    }

    private String tryDiscoverLatestWssBeacon() {
        String srvSpki = config.pinnedRogSpkiSha256Hex();
        String cliSpki = config.clientSpkiSha256Hex();
        String salt = config.installationSaltHex();
        if (srvSpki == null || srvSpki.isEmpty() || cliSpki == null || cliSpki.isEmpty()) {
            return null;
        }
        try {
            EncryptedRendezvousBeacon.VerifiedBeacon beacon =
                    EncryptedRendezvousBeacon.fetchLatestVerifiedBeaconHttps(
                            EncryptedRendezvousBeacon.DEFAULT_RELAY_BASE_URL,
                            salt,
                            srvSpki,
                            cliSpki);
            return beacon != null ? beacon.wssUrl() : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private boolean isCellularOnlyNetwork() {
        try {
            return cellularOnlyNetworkProbe != null && cellularOnlyNetworkProbe.getAsBoolean();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean isFastLanReachable(String lanHost, int lanPort) {
        if (lanHost == null
                || lanHost.isEmpty()
                || lanHost.startsWith("ws://")
                || lanHost.startsWith("wss://")
                || "auto".equalsIgnoreCase(lanHost)) {
            return false;
        }
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(lanHost, lanPort), 1_100);
            return true;
        } catch (IOException ignored) {
            return false;
        }
    }

    private static final class ParsedWssTarget {
        final String host;
        final int port;
        final String path;

        ParsedWssTarget(String host, int port, String path) {
            this.host = host;
            this.port = port;
            this.path = path;
        }
    }

    private static ParsedWssTarget parseWssTarget(String rawEndpoint) {
        String norm = PhoneDeviceGuard.normalizeInternetWssEndpoint(rawEndpoint);
        if (norm.isEmpty()) {
            return null;
        }
        try {
            URI uri = URI.create(norm);
            String h = uri.getHost();
            if (h == null || h.trim().isEmpty()) {
                return null;
            }
            int p = uri.getPort() > 0 ? uri.getPort() : 443;
            String path =
                    (uri.getRawPath() != null && !uri.getRawPath().isEmpty())
                            ? uri.getRawPath()
                            : WS_PATH;
            return new ParsedWssTarget(h.trim(), p, path);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private boolean isCurrentGeneration(long gen) {
        return gen == connectionGeneration.get() && desiredConnected.get();
    }

    private static void closeSocketQuietlyLocal(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    private void runConnectionLifecycle(final long gen) {
        if (!isCurrentGeneration(gen)) {
            synchronized (this) {
                if (gen == connectionGeneration.get()) {
                    this.handshakeInFlight = false;
                }
            }
            return;
        }

        // RETRO-CARBON-14: Dual saved LAN vs Internet WSS endpoints + cellular fast-path bypass.
        final String savedLanHost = deviceGuard.loadLanHost().trim();
        final int savedLanPort = deviceGuard.loadLanPort();
        String savedWssEndpoint = deviceGuard.loadInternetWssEndpoint().trim();
        final boolean cellularOnly = isCellularOnlyNetwork();

        boolean lanReachable = !cellularOnly && isFastLanReachable(savedLanHost, savedLanPort);
        ParsedWssTarget wssTarget = parseWssTarget(savedWssEndpoint);

        if (!lanReachable && wssTarget == null) {
            String discoveredWss = tryDiscoverLatestWssBeacon();
            if (discoveredWss != null && !discoveredWss.isEmpty()) {
                // Save discovered beacon strictly into Internet WSS slot; NEVER overwrite saved LAN IP!
                deviceGuard.saveInternetWssEndpoint(discoveredWss);
                savedWssEndpoint = discoveredWss;
                wssTarget = parseWssTarget(savedWssEndpoint);
            }
        }

        boolean useWssRelay = !lanReachable && (wssTarget != null);
        boolean canFallbackToWss = lanReachable && (wssTarget != null);

        String effectiveHost =
                useWssRelay
                        ? wssTarget.host
                        : (savedLanHost.isEmpty() ? config.defaultRogHost() : savedLanHost);
        int effectivePort = useWssRelay ? wssTarget.port : savedLanPort;
        String wsPath = useWssRelay ? wssTarget.path : WS_PATH;

        final String initialDisplayHost =
                useWssRelay ? (effectiveHost + " [Internet E2EE]") : effectiveHost;
        final int initialDisplayPort = effectivePort;
        mainHandler.post(() -> listener.onHandshaking(initialDisplayHost, initialDisplayPort));

        Socket socket = null;
        PinnedEcdhE2eeChannel localE2ee = null;
        try {
            GooglePkceAuthManager.AuthSession authSession = authManager.ensureFreshSession();
            if (!isCurrentGeneration(gen)) {
                return;
            }

            KeyStore clientKs = null;
            char[] password = deviceGuard.loadClientPkcs12Password();
            try (InputStream p12In = deviceGuard.openClientPkcs12Stream()) {
                if (config.lockedProductionBuild() && p12In == null) {
                    if (isCurrentGeneration(gen)) {
                        abortWithSecurityAlert(
                                "Missing client PKCS#12 identity in locked production build.");
                    }
                    return;
                }
                if (p12In != null) {
                    clientKs = KeyStore.getInstance("PKCS12");
                    clientKs.load(p12In, password);
                }
            }

            if (!useWssRelay) {
                try {
                    if (cellularOnly && wssTarget == null) {
                        throw new IOException(
                                "Cellular network active and no Internet WSS tunnel configured");
                    }
                    SSLContext sslContext =
                            (clientKs != null)
                                    ? PinnedMtlsFactory.createPinnedSslContext(
                                            clientKs, password, config.pinnedRogSpkiSha256Hex())
                                    : PinnedMtlsFactory.createPinnedSslContext(
                                            (InputStream) null,
                                            password,
                                            config.pinnedRogSpkiSha256Hex());
                    int lanTimeout = canFallbackToWss ? 2_500 : CONNECT_TIMEOUT_MS;
                    socket =
                            PinnedMtlsFactory.connectPinnedTls13Socket(
                                    sslContext,
                                    effectiveHost,
                                    effectivePort,
                                    lanTimeout,
                                    SOCKET_READ_TIMEOUT_MS);
                } catch (IOException | GeneralSecurityException lanEx) {
                    if (wssTarget == null) {
                        String discoveredWss = tryDiscoverLatestWssBeacon();
                        if (discoveredWss != null && !discoveredWss.isEmpty()) {
                            deviceGuard.saveInternetWssEndpoint(discoveredWss);
                            wssTarget = parseWssTarget(discoveredWss);
                        }
                    }
                    if (wssTarget == null) {
                        throw lanEx;
                    }
                    useWssRelay = true;
                    effectiveHost = wssTarget.host;
                    effectivePort = wssTarget.port;
                    wsPath = wssTarget.path;
                    final String fallbackDisplay = effectiveHost + " [Internet E2EE]";
                    final int fallbackPort = effectivePort;
                    if (isCurrentGeneration(gen)) {
                        mainHandler.post(
                                () -> listener.onHandshaking(fallbackDisplay, fallbackPort));
                    }
                }
            }

            InputStream in;
            OutputStream out;
            if (useWssRelay) {
                if (clientKs == null) {
                    if (isCurrentGeneration(gen)) {
                        abortWithSecurityAlert(
                                "Client PKCS#12 identity required for Internet E2EE connection.");
                    }
                    return;
                }
                try {
                    socket = openSniTlsSocket(effectiveHost, effectivePort, 5_000);
                    if (!isCurrentGeneration(gen)) {
                        closeSocketQuietlyLocal(socket);
                        return;
                    }
                    this.activeSocket = socket;
                    in = new BufferedInputStream(socket.getInputStream(), 16 * 1024);
                    out = new BufferedOutputStream(socket.getOutputStream(), 16 * 1024);
                    performWebSocketUpgrade(effectiveHost, effectivePort, wsPath, in, out);
                } catch (IOException staleTunnelEx) {
                    closeSocketQuietlyLocal(socket);
                    socket = null;
                    if (!isCurrentGeneration(gen)) {
                        return;
                    }
                    String refreshedWss = tryDiscoverLatestWssBeacon();
                    ParsedWssTarget freshTarget = parseWssTarget(refreshedWss);
                    if (freshTarget == null
                            || freshTarget.host.equalsIgnoreCase(effectiveHost)) {
                        throw staleTunnelEx;
                    }
                    // Save updated tunnel URL exclusively to Internet WSS slot!
                    deviceGuard.saveInternetWssEndpoint(refreshedWss);
                    effectiveHost = freshTarget.host;
                    effectivePort = freshTarget.port;
                    wsPath = freshTarget.path;
                    final String refreshedDisplay = effectiveHost + " [Auto-Discovered E2EE]";
                    final int refreshedDispPort = effectivePort;
                    if (isCurrentGeneration(gen)) {
                        mainHandler.post(
                                () ->
                                        listener.onHandshaking(
                                                refreshedDisplay, refreshedDispPort));
                    }

                    socket = openSniTlsSocket(effectiveHost, effectivePort, CONNECT_TIMEOUT_MS);
                    if (!isCurrentGeneration(gen)) {
                        closeSocketQuietlyLocal(socket);
                        return;
                    }
                    this.activeSocket = socket;
                    in = new BufferedInputStream(socket.getInputStream(), 16 * 1024);
                    out = new BufferedOutputStream(socket.getOutputStream(), 16 * 1024);
                    performWebSocketUpgrade(effectiveHost, effectivePort, wsPath, in, out);
                }
            } else {
                if (!isCurrentGeneration(gen)) {
                    closeSocketQuietlyLocal(socket);
                    return;
                }
                this.activeSocket = socket;
                in = new BufferedInputStream(socket.getInputStream(), 16 * 1024);
                out = new BufferedOutputStream(socket.getOutputStream(), 16 * 1024);
                performWebSocketUpgrade(effectiveHost, effectivePort, wsPath, in, out);
            }

            final String displayHost =
                    useWssRelay ? (effectiveHost + " [Internet E2EE]") : effectiveHost;
            final int displayPort = effectivePort;

            if (useWssRelay) {
                PinnedEcdhE2eeChannel.IdentityMaterial clientId =
                        PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(clientKs, password);
                String hkdfContext =
                        config.installationSaltHex() + "|" + config.expectedRogMacProofHash();
                PinnedEcdhE2eeChannel.ClientHandshakeState hsState =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(
                                clientId, config.pinnedRogSpkiSha256Hex(), hkdfContext);
                writeMaskedFrameSync(
                        out,
                        OPCODE_TEXT,
                        hsState.initFrameJson().getBytes(StandardCharsets.UTF_8));
                WsFrame e2eeReply = readNextCompleteMessage(in, out);
                if (e2eeReply == null || e2eeReply.opcode != OPCODE_TEXT) {
                    throw new IOException("Internet tunnel closed before E2EE_REPLY");
                }
                localE2ee =
                        hsState.completeWithServerReply(
                                new String(e2eeReply.payload, StandardCharsets.UTF_8));
            }

            performMutualAuthHandshake(gen, authSession, in, out, localE2ee);
            socket.setSoTimeout(effectiveReadTimeoutMs());
            socket.setKeepAlive(true);
            this.lastInboundFrameNanos = System.nanoTime();

            final boolean autoSendQuietWatch;
            final boolean autoAlertsMuted;
            final List<String> autoWatchedIds;
            synchronized (this) {
                if (!isCurrentGeneration(gen)) {
                    closeSocketQuietlyLocal(socket);
                    return;
                }
                socket.setSoTimeout(effectiveReadTimeoutMs());
                this.activeTransport =
                        new ActiveTransport(
                                gen,
                                socket,
                                out,
                                localE2ee,
                                useWssRelay,
                                effectiveHost + ":" + effectivePort);
                this.activeSocket = socket;
                this.handshakeInFlight = false;
                authenticated.set(true);
                reconnectAttempt = 0;
                autoAlertsMuted = this.alertsMuted;
                autoSendQuietWatch = this.quietWatchMode && !autoAlertsMuted;
                autoWatchedIds =
                        autoAlertsMuted ? Collections.emptyList() : this.watchedSessionIds;
                startKeepalivePing(gen, autoSendQuietWatch ? effectivePingIntervalSeconds() : 1L);
            }

            if (autoSendQuietWatch) {
                String quietJson =
                        WsEnvelopeCodec.encode(buildWatchModeSetEnvelope(true, autoWatchedIds));
                if (localE2ee != null) {
                    quietJson = localE2ee.sealUtf8Frame(quietJson);
                }
                writeMaskedFrameSync(
                        out, OPCODE_TEXT, quietJson.getBytes(StandardCharsets.UTF_8));
            } else if (autoAlertsMuted) {
                String muteJson =
                        WsEnvelopeCodec.encode(
                                buildWatchModeSetEnvelope(false, Collections.emptyList()));
                if (localE2ee != null) {
                    muteJson = localE2ee.sealUtf8Frame(muteJson);
                }
                writeMaskedFrameSync(
                        out, OPCODE_TEXT, muteJson.getBytes(StandardCharsets.UTF_8));
            }

            List<TerminalSessionModel> current = snapshotSessions();
            mainHandler.post(() -> listener.onConnected(displayHost, displayPort, current));

            readLoop(gen, in, out, localE2ee);
        } catch (GooglePkceAuthManager.OAuthPermanentException oauthRevoked) {
            if (isCurrentGeneration(gen)) {
                abortWithSecurityAlert(oauthRevoked.getMessage());
            }
            return;
        } catch (SecurityAlertException sec) {
            if (isCurrentGeneration(gen)) {
                abortWithSecurityAlert(sec.getMessage());
            }
            return;
        } catch (GeneralSecurityException secEx) {
            String msg =
                    secEx.getMessage() != null
                            ? secEx.getMessage()
                            : secEx.getClass().getSimpleName();
            boolean fatalPinMismatch =
                    msg.contains("SPKI") || msg.contains("signature verification failed");
            if (fatalPinMismatch) {
                if (isCurrentGeneration(gen)) {
                    abortWithSecurityAlert("mTLS 1.3 / SPKI pin rejected peer: " + msg);
                }
            } else if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                markAllSessionsDisconnected();
                closeActiveSocketQuietly();
                scheduleExponentialReconnect("E2EE handshake interrupted (" + msg + ")");
            }
            return;
        } catch (IOException ioEx) {
            if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                markAllSessionsDisconnected();
                closeActiveSocketQuietly();
                scheduleExponentialReconnect(
                        ioEx.getMessage() != null
                                ? ioEx.getMessage()
                                : ioEx.getClass().getSimpleName());
            }
            return;
        } catch (Throwable unexpected) {
            if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                markAllSessionsDisconnected();
                closeActiveSocketQuietly();
                String msg =
                        unexpected.getMessage() != null
                                ? unexpected.getMessage()
                                : unexpected.getClass().getSimpleName();
                scheduleExponentialReconnect("Connection interrupted (" + msg + ")");
            }
            return;
        } finally {
            closeSocketQuietlyLocal(socket);
            synchronized (this) {
                if (gen == connectionGeneration.get()) {
                    this.handshakeInFlight = false;
                    authenticated.set(false);
                    cancelKeepalive();
                    markAllSessionsDisconnected();
                }
            }
        }

        if (isCurrentGeneration(gen)) {
            scheduleExponentialReconnect("Workstation WebSocket closed by remote peer");
        }
    }

    private void performWebSocketUpgrade(
            String host, int port, String path, InputStream in, OutputStream out)
            throws IOException {
        byte[] keyBytes = new byte[16];
        secureRandom.nextBytes(keyBytes);
        String wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP);

        String request =
                "GET "
                        + (path == null || path.isEmpty() ? WS_PATH : path)
                        + " HTTP/1.1\r\n"
                        + "Host: "
                        + host
                        + ":"
                        + port
                        + "\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "Sec-WebSocket-Key: "
                        + wsKey
                        + "\r\n"
                        + "Sec-WebSocket-Version: 13\r\n"
                        + "Origin: https://rogterm.shafthq.io\r\n\r\n";

        synchronized (socketWriteLock) {
            out.write(request.getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }

        String statusLine = readHttpHeaderLine(in);
        if (statusLine == null || !statusLine.startsWith("HTTP/1.1 101")) {
            throw new IOException("WebSocket upgrade rejected: " + statusLine);
        }

        String acceptHeader = null;
        String line;
        int totalHeaderBytes = statusLine.length();
        while ((line = readHttpHeaderLine(in)) != null && !line.isEmpty()) {
            totalHeaderBytes += line.length();
            if (totalHeaderBytes > 32_768) {
                throw new IOException("HTTP upgrade headers exceed 32 KiB safety cap");
            }
            int colon = line.indexOf(':');
            if (colon > 0) {
                String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                String val = line.substring(colon + 1).trim();
                if ("sec-websocket-accept".equals(name)) {
                    acceptHeader = val;
                }
            }
        }

        String expectedAccept = computeExpectedWsAccept(wsKey);
        if (acceptHeader == null
                || !MessageDigest.isEqual(
                        acceptHeader.getBytes(StandardCharsets.US_ASCII),
                        expectedAccept.getBytes(StandardCharsets.US_ASCII))) {
            throw new SecurityAlertException(
                    "Invalid Sec-WebSocket-Accept header during handshake");
        }
    }

    private Map<String, Long> snapshotResumeWatermarks() {
        Map<String, Long> watermarks = new LinkedHashMap<>();
        synchronized (sessionsById) {
            for (Map.Entry<String, TerminalSessionModel> entry : sessionsById.entrySet()) {
                TerminalSessionModel model = entry.getValue();
                if (model != null && entry.getKey() != null && !entry.getKey().isEmpty()) {
                    long wm = model.outputWatermark();
                    if (wm > 0L) {
                        watermarks.put(entry.getKey(), wm);
                    }
                }
            }
        }
        return watermarks;
    }

    private void performMutualAuthHandshake(
            long gen,
            GooglePkceAuthManager.AuthSession authSession,
            InputStream in,
            OutputStream out,
            PinnedEcdhE2eeChannel localE2ee)
            throws IOException {
        byte[] nonceBytes = new byte[16];
        secureRandom.nextBytes(nonceBytes);
        String clientNonceHex = LockHashEngine.encodeHex(nonceBytes);
        long timestampMs = System.currentTimeMillis();
        String clientAndroidIdHash = deviceGuard.computeClientAndroidIdHash();
        String clientDeviceSealHash = deviceGuard.computeClientDeviceSealHash();

        String transcript =
                "AUTH_HELLO|"
                        + authSession.idToken()
                        + "|"
                        + clientAndroidIdHash
                        + "|"
                        + clientDeviceSealHash
                        + "|"
                        + timestampMs
                        + "|"
                        + clientNonceHex
                        + "|"
                        + config.pinnedRogSpkiSha256Hex();
        String transcriptHmacHex =
                LockHashEngine.hmacSha256Hex(
                        LockHashEngine.decodeHex(config.installationSaltHex()), transcript);

        Map<String, Long> resumeWatermarks = snapshotResumeWatermarks();
        long highestSeq =
                lastAlertSeqSupplier != null ? lastAlertSeqSupplier.getAsLong() : 0L;
        Long lastAlertSeq = highestSeq > 0L ? highestSeq : null;

        try {
            WsEnvelope hello =
                    WsEnvelope.authHelloWithResume(
                            "auth-" + requestSeq.incrementAndGet(),
                            authSession.idToken(),
                            clientAndroidIdHash,
                            clientDeviceSealHash,
                            timestampMs,
                            clientNonceHex,
                            transcriptHmacHex,
                            resumeWatermarks,
                            lastAlertSeq);
            String outHello = WsEnvelopeCodec.encode(hello);
            if (localE2ee != null) {
                outHello = localE2ee.sealUtf8Frame(outHello);
            }
            writeMaskedFrameSync(out, OPCODE_TEXT, outHello.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IOException("Failed to build/seal AUTH_HELLO payload", e);
        }

        WsFrame responseFrame = readNextCompleteMessage(in, out);
        if (responseFrame == null || responseFrame.opcode != OPCODE_TEXT) {
            throw new IOException("Connection closed before AUTH_OK");
        }

        try {
            String rawRespText = new String(responseFrame.payload, StandardCharsets.UTF_8);
            if (localE2ee != null) {
                rawRespText = localE2ee.openUtf8Frame(rawRespText);
            }
            long clientNowWallMs = System.currentTimeMillis();
            WsEnvelope resp = WsEnvelopeCodec.decode(rawRespText);
            String type = resp.type();
            if (WsEnvelope.TYPE_AUTH_ERR.equals(type)
                    || WsEnvelope.TYPE_AUTH_ERROR.equals(type)
                    || WsEnvelope.TYPE_ERROR.equals(type)) {
                String code = resp.code() != null ? resp.code() : "";
                String msg = resp.message() != null ? resp.message() : "unauthorized";
                if ("AUTH_BUSY".equalsIgnoreCase(code) || "AUTH_REPLAY".equalsIgnoreCase(code)) {
                    throw new IOException("Transient handshake busy/skew (" + code + "): " + msg);
                }
                throw new SecurityAlertException("Workstation rejected AUTH_HELLO: " + msg);
            }
            if (!WsEnvelope.TYPE_AUTH_OK.equals(type)) {
                throw new SecurityAlertException("Expected AUTH_OK frame, received: " + type);
            }

            String serverNonceHex =
                    resp.serverNonceHex() != null ? resp.serverNonceHex() : "";
            String rogMacProofHmacHex =
                    resp.rogMacProofHmacHex() != null ? resp.rogMacProofHmacHex() : "";
            String expectedRogMacKeyHex = config.expectedRogMacProofHash();

            if (!expectedRogMacKeyHex.isEmpty()) {
                if (serverNonceHex.isEmpty() || rogMacProofHmacHex.isEmpty()) {
                    throw new SecurityAlertException(
                            "Missing workstation MAC proof HMAC in AUTH_OK");
                }
                String macProofTranscript =
                        "AUTH_OK|"
                                + clientNonceHex
                                + "|"
                                + serverNonceHex
                                + "|"
                                + config.pinnedRogSpkiSha256Hex();
                String expectedProof =
                        LockHashEngine.hmacSha256Hex(
                                LockHashEngine.decodeHex(expectedRogMacKeyHex), macProofTranscript);
                if (!LockHashEngine.constantTimeEqualsHex(expectedProof, rogMacProofHmacHex)) {
                    throw new SecurityAlertException(
                            "Workstation MAC proof verification failed! Terminating mTLS tunnel.");
                }
            }

            Long srvTs =
                    resp.serverTimestampMs() != null
                            ? resp.serverTimestampMs()
                            : resp.timestampMs();
            if (srvTs != null && srvTs > 0L) {
                final long sampleSrvTs = srvTs;
                mainHandler.post(
                        () -> listener.onServerClockSample(sampleSrvTs, clientNowWallMs));
            }

            reconcileSessionList(resp.sessions(), gen, true, null, resumeWatermarks);
        } catch (SecurityAlertException sec) {
            throw sec;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IOException("AUTH_OK E2EE/JSON stream interrupted: " + e.getMessage(), e);
        }
    }

    private void readLoop(
            final long gen,
            final InputStream in,
            final OutputStream out,
            final PinnedEcdhE2eeChannel localE2ee)
            throws IOException {
        while (isCurrentGeneration(gen)) {
            WsFrame message = readNextCompleteMessage(in, out);
            if (message == null || !isCurrentGeneration(gen)) {
                break;
            }
            if (message.opcode == OPCODE_TEXT || message.opcode == OPCODE_BINARY) {
                String text = new String(message.payload, StandardCharsets.UTF_8);
                if (localE2ee != null) {
                    try {
                        text = localE2ee.openUtf8Frame(text);
                    } catch (GeneralSecurityException secEx) {
                        throw new IOException(
                                "E2EE tunnel stream reset — renegotiating session", secEx);
                    }
                }
                handleApplicationJson(gen, text);
            }
        }
    }

    private void handleApplicationJson(long gen, String jsonText) {
        if (!isCurrentGeneration(gen)) {
            return;
        }
        try {
            WsEnvelope msg = WsEnvelopeCodec.decode(jsonText);
            String type = msg.type();
            switch (type) {
                case WsEnvelope.TYPE_SESSION_LIST: {
                    String createdId =
                            msg.createdSessionId() != null ? msg.createdSessionId() : "";
                    reconcileSessionList(
                            msg.sessions(), gen, false, msg.requestId(), Collections.emptyMap());
                    notifySessionsUpdated(createdId.isEmpty() ? null : createdId);
                    scheduleCoalescedTerminalFrame();
                    break;
                }
                case WsEnvelope.TYPE_SESSION_STARTED:
                case WsEnvelope.TYPE_SESSION_UPDATED: {
                    TerminalSessionModel model = upsertSessionFromEnvelopeOrRaw(msg, jsonText);
                    String createdId =
                            WsEnvelope.TYPE_SESSION_STARTED.equals(type) && model != null
                                    ? model.sessionId()
                                    : null;
                    if (model != null) {
                        notifySessionsUpdated(createdId);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_OUTPUT: {
                    String sessionId = msg.sessionId() != null ? msg.sessionId() : "";
                    boolean isReplay = Boolean.TRUE.equals(msg.isReplay());
                    boolean partialReplay = msg.isPartialReplay();
                    boolean replayComplete = Boolean.TRUE.equals(msg.replayComplete());
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        byte[] rawChunk =
                                (msg.dataBase64() != null && !msg.dataBase64().isEmpty())
                                        ? msg.decodeDataBytes()
                                        : null;
                        String data = msg.data() != null ? msg.data() : "";
                        Predicate<TerminalSessionModel> resizePred = this.allowAutoViewportResize;
                        boolean allowResize = (resizePred != null) && resizePred.test(session);
                        session.applySessionOutputFrame(
                                gen,
                                rawChunk,
                                data,
                                isReplay,
                                partialReplay,
                                replayComplete,
                                viewportCols,
                                viewportRows,
                                allowResize,
                                msg.startOffset(),
                                msg.endOffset());
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_REPLAY_COMPLETE: {
                    String sessionId = msg.sessionId() != null ? msg.sessionId() : "";
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        Predicate<TerminalSessionModel> resizePred = this.allowAutoViewportResize;
                        boolean allowResize = (resizePred != null) && resizePred.test(session);
                        session.onWatermarkedReplayComplete(
                                gen,
                                msg.isPartialReplay(),
                                msg.endOffset(),
                                viewportCols,
                                viewportRows,
                                allowResize);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_ACTIVITY_STATE: {
                    String sessionId =
                            msg.sessionId() != null ? msg.sessionId().trim() : "";
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        if (msg.activityState() != null) {
                            session.setActivityState(msg.activityState());
                        }
                        if (msg.activeCommand() != null) {
                            session.setActiveCommand(msg.activeCommand());
                        }
                        notifySessionsUpdated(null);
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_RENAME: {
                    String sessionId =
                            msg.sessionId() != null ? msg.sessionId().trim() : "";
                    String newTitle = msg.title() != null ? msg.title().trim() : "";
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        session.setCustomTitleLocal(newTitle);
                        mainHandler.post(
                                () ->
                                        listener.onServerCustomTitleSynced(
                                                sessionId, newTitle, !newTitle.isEmpty()));
                        notifySessionsUpdated(null);
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_ALERT: {
                    String sessionId =
                            msg.sessionId() != null ? msg.sessionId().trim() : "";
                    if (sessionId.isEmpty()) {
                        break;
                    }
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    String fallbackTitle =
                            (session != null) ? session.displayTitle() : sessionId;
                    String rawTitle = msg.title();
                    String cleanTitle =
                            (rawTitle == null || rawTitle.trim().isEmpty())
                                    ? fallbackTitle
                                    : rawTitle.trim();
                    String alertKind =
                            msg.alertKind() != null && !msg.alertKind().trim().isEmpty()
                                    ? msg.alertKind().trim()
                                    : WsEnvelope.ALERT_TASK_FINISHED;
                    String alertMsg = msg.message() != null ? msg.message() : "";
                    long timestampMs =
                            msg.timestampMs() != null
                                    ? msg.timestampMs()
                                    : System.currentTimeMillis();
                    long alertSeq = msg.alertSeq() != null ? msg.alertSeq() : 0L;
                    String defaultState =
                            WsEnvelope.ALERT_NEEDS_INPUT.equals(alertKind)
                                    ? TerminalSessionModel.STATE_NEEDS_INPUT
                                    : (WsEnvelope.ALERT_SESSION_EXITED.equals(alertKind)
                                            ? TerminalSessionModel.STATE_IDLE
                                            : TerminalSessionModel.STATE_TASK_FINISHED);
                    String activityState =
                            msg.activityState() != null ? msg.activityState() : defaultState;
                    String activeCommand =
                            msg.activeCommand() != null
                                    ? msg.activeCommand()
                                    : (session != null ? session.activeCommand() : "");
                    int exitCode =
                            msg.exitCode() != null
                                    ? msg.exitCode()
                                    : (session != null ? session.exitCode() : 0);
                    if (session != null) {
                        if (WsEnvelope.ALERT_SESSION_EXITED.equals(alertKind)) {
                            session.markExited(exitCode);
                        } else {
                            session.setActivityState(activityState);
                            session.setActiveCommand(activeCommand);
                        }
                    }
                    final SessionAlertEvent alertEvent =
                            new SessionAlertEvent(
                                    sessionId,
                                    cleanTitle,
                                    alertKind,
                                    alertMsg,
                                    timestampMs,
                                    alertSeq,
                                    activityState,
                                    activeCommand,
                                    exitCode);
                    mainHandler.post(() -> listener.onSessionAlert(alertEvent));
                    if (session != null) {
                        notifySessionsUpdated(null);
                    }
                    break;
                }
                case WsEnvelope.TYPE_SESSION_EXITED: {
                    String sessionId = msg.sessionId() != null ? msg.sessionId() : "";
                    int exitCode = msg.exitCode() != null ? msg.exitCode() : 0;
                    pendingOfflineCatchupIds.remove(sessionId);
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        session.markExited(exitCode);
                        session.buffer()
                                .appendAnsi(
                                        "\r\n\u001B[90m[Process exited with code "
                                                + exitCode
                                                + "]\u001B[0m\r\n");
                        notifySessionsUpdated(null);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case WsEnvelope.TYPE_PING: {
                    enqueueEnvelopeIfConnected(WsEnvelope.pong(msg.requestId()));
                    break;
                }
                case WsEnvelope.TYPE_PONG: {
                    long clientNowWallMs = System.currentTimeMillis();
                    long sentElapsed = this.lastOutboundPingElapsedMs;
                    if (sentElapsed > 0L) {
                        this.lastPingRttMs =
                                Math.max(0L, SystemClock.elapsedRealtime() - sentElapsed);
                        scheduleCoalescedTerminalFrame();
                    }
                    Long srvTs =
                            msg.serverTimestampMs() != null
                                    ? msg.serverTimestampMs()
                                    : msg.timestampMs();
                    if (srvTs != null && srvTs > 0L) {
                        final long sampleSrvTs = srvTs;
                        mainHandler.post(
                                () ->
                                        listener.onServerClockSample(
                                                sampleSrvTs, clientNowWallMs));
                    }
                    break;
                }
                case WsEnvelope.TYPE_SERVER_HEALTH: {
                    WsEnvelope.ServerHealthSnapshot health = msg.serverHealth();
                    long srvTs =
                            msg.serverTimestampMs() != null
                                    ? msg.serverTimestampMs()
                                    : System.currentTimeMillis();
                    if (health != null) {
                        mainHandler.post(() -> listener.onServerHealth(srvTs, health));
                    }
                    break;
                }
                case WsEnvelope.TYPE_ERROR: {
                    String errMsg =
                            msg.message() != null
                                    ? msg.message()
                                    : "Workstation protocol error";
                    postProtocolError(errMsg);
                    break;
                }
                default:
                    break;
            }
        } catch (IllegalArgumentException e) {
            postProtocolError("Malformed frame from workstation server");
        }
    }

    static boolean isPartialDiskSnapshot(long outputWatermark, byte[] rawAnsiTail) {
        int tailLen = (rawAnsiTail != null) ? rawAnsiTail.length : 0;
        return outputWatermark <= 0L || outputWatermark > tailLen;
    }

    private void reconcileSessionList(
            List<SessionSummary> summaries,
            long gen,
            boolean isInitialAuthOk,
            String listRequestId,
            Map<String, Long> sentResumeWatermarks) {
        if (summaries == null) {
            return;
        }
        synchronized (sessionsById) {
            if (gen > 0L && gen != connectionGeneration.get()) {
                return;
            }
            reconcileSessionMapWithPendingCatchup(
                    sessionsById,
                    pendingOfflineCatchupIds,
                    summaries,
                    gen,
                    this.quietWatchMode,
                    isInitialAuthOk,
                    listRequestId,
                    sentResumeWatermarks,
                    (id, syncedTitle, locked) ->
                            mainHandler.post(
                                    () -> listener.onServerCustomTitleSynced(id, syncedTitle, locked)));
        }
    }

    @FunctionalInterface
    interface CustomTitleSyncHook {
        void onCustomTitleSynced(String sessionId, String syncedTitle, boolean locked);
    }

    static void reconcileSessionMapWithPendingCatchup(
            Map<String, TerminalSessionModel> sessionsById,
            Set<String> pendingOfflineCatchupIds,
            List<SessionSummary> summaries,
            long gen,
            boolean quietWatchMode,
            boolean isInitialAuthOk,
            String listRequestId,
            Map<String, Long> sentResumeWatermarks) {
        reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingOfflineCatchupIds,
                summaries,
                gen,
                quietWatchMode,
                isInitialAuthOk,
                listRequestId,
                sentResumeWatermarks,
                null);
    }

    static void reconcileSessionMapWithPendingCatchup(
            Map<String, TerminalSessionModel> sessionsById,
            Set<String> pendingOfflineCatchupIds,
            List<SessionSummary> summaries,
            long gen,
            boolean quietWatchMode,
            boolean isInitialAuthOk,
            String listRequestId,
            Map<String, Long> sentResumeWatermarks,
            CustomTitleSyncHook titleSyncHook) {
        if (summaries == null) {
            return;
        }
        if (isInitialAuthOk) {
            pendingOfflineCatchupIds.clear();
        } else if (listRequestId != null && !listRequestId.trim().isEmpty()) {
            // Barriered post-catch-up initial SESSION_LIST (or explicit refresh) arrived; any ID
            // still pending was already expired on the server and will not emit SESSION_EXITED.
            pendingOfflineCatchupIds.clear();
        }
        Map<String, TerminalSessionModel> nextMap = new LinkedHashMap<>();
        for (int i = 0; i < summaries.size(); i++) {
            SessionSummary s = summaries.get(i);
            if (s == null || s.sessionId() == null || s.sessionId().isEmpty()) {
                continue;
            }
            String id = s.sessionId();
            pendingOfflineCatchupIds.remove(id);
            TerminalSessionModel existing = sessionsById.get(id);
            boolean hadResumeWatermark =
                    sentResumeWatermarks != null && sentResumeWatermarks.containsKey(id);
            TerminalSessionModel updated = applySummaryToModelStatic(existing, s, titleSyncHook);
            if (isInitialAuthOk
                    && gen > 0L
                    && !quietWatchMode
                    && !hadResumeWatermark
                    && updated.lastReplayGeneration() != gen) {
                updated.prepareForReplayGeneration(gen);
            }
            nextMap.put(id, updated);
        }
        if (isInitialAuthOk && sentResumeWatermarks != null) {
            for (String resumedId : sentResumeWatermarks.keySet()) {
                if (!nextMap.containsKey(resumedId)) {
                    TerminalSessionModel prev = sessionsById.get(resumedId);
                    if (prev != null) {
                        prev.setCachedOfflineSnapshot(false);
                        nextMap.put(resumedId, prev);
                        pendingOfflineCatchupIds.add(resumedId);
                    }
                }
            }
        } else if (!pendingOfflineCatchupIds.isEmpty()) {
            for (String pendingId : new ArrayList<>(pendingOfflineCatchupIds)) {
                if (!nextMap.containsKey(pendingId)) {
                    TerminalSessionModel prev = sessionsById.get(pendingId);
                    if (prev != null) {
                        nextMap.put(pendingId, prev);
                    } else {
                        pendingOfflineCatchupIds.remove(pendingId);
                    }
                }
            }
        }
        sessionsById.clear();
        sessionsById.putAll(nextMap);
    }

    private TerminalSessionModel upsertSessionFromEnvelopeOrRaw(
            WsEnvelope env, String rawJsonText) {
        Map<String, Object> root = StrictJson.parseObject(rawJsonText);
        Map<?, ?> nested = StrictJson.optMap(root, "session");
        Map<?, ?> targetMap = (nested != null) ? nested : root;
        String id = StrictJson.optString(targetMap, "sessionId");
        if (id == null || id.trim().isEmpty()) {
            id = env.sessionId();
        }
        if (id == null || id.trim().isEmpty()) {
            return null;
        }
        String cleanId = id.trim();
        String title = StrictJson.optString(targetMap, "title");
        String backend = StrictJson.optString(targetMap, "backend");
        String cwd = StrictJson.optString(targetMap, "cwd");
        String shell = StrictJson.optString(targetMap, "shell");
        Boolean runningBox = StrictJson.optBool(targetMap, "running");
        if (runningBox == null) {
            runningBox = StrictJson.optBool(targetMap, "alive");
        }
        boolean running = (runningBox == null) || runningBox;
        int exitCode = StrictJson.optIntOrDefault(targetMap, "exitCode", 0);
        boolean partial = Boolean.TRUE.equals(StrictJson.optBool(targetMap, "partialReplay"));
        String replay = StrictJson.optString(targetMap, "replay");
        boolean customLocked =
                Boolean.TRUE.equals(StrictJson.optBool(targetMap, "customTitleLocked"));

        synchronized (sessionsById) {
            TerminalSessionModel existing = sessionsById.get(cleanId);
            int fallbackCols = (existing != null) ? existing.serverCols() : 80;
            int fallbackRows = (existing != null) ? existing.serverRows() : 24;
            int cols = StrictJson.optIntOrDefault(targetMap, "cols", fallbackCols);
            int rows = StrictJson.optIntOrDefault(targetMap, "rows", fallbackRows);

            TerminalSessionModel target = existing;
            if (target == null) {
                target =
                        new TerminalSessionModel(
                                cleanId,
                                title != null ? title : "chaos-shell",
                                backend != null ? backend : "PTY",
                                cwd != null ? cwd : "~",
                                shell != null ? shell : "/bin/bash",
                                running,
                                exitCode,
                                partial,
                                cols,
                                rows);
            } else {
                target.setCachedOfflineSnapshot(false);
                target.updateMetadata(title, backend, cwd, shell, running, exitCode, partial);
                target.updateServerGeometry(cols, rows);
            }
            boolean wasCustomLocked = target.isCustomTitleLocked();
            target.setCustomTitleLocked(customLocked);
            if (customLocked && title != null && !title.trim().isEmpty()) {
                final String syncedTitle = title.trim();
                mainHandler.post(
                        () -> listener.onServerCustomTitleSynced(cleanId, syncedTitle, true));
            } else if (wasCustomLocked && !customLocked) {
                mainHandler.post(
                        () -> listener.onServerCustomTitleSynced(cleanId, "", false));
            }
            String actState = StrictJson.optString(targetMap, "activityState");
            if (actState != null) {
                target.setActivityState(running ? actState : TerminalSessionModel.STATE_IDLE);
            } else if (!running) {
                target.setActivityState(TerminalSessionModel.STATE_IDLE);
            }
            String actCmd = StrictJson.optString(targetMap, "activeCommand");
            if (actCmd != null) {
                target.setActiveCommand(running ? actCmd : "");
            } else if (!running) {
                target.setActiveCommand("");
            }
            if (replay != null && !replay.isEmpty()) {
                // Only seed inline summary replay if no streaming replay is active (prevents double-reset!).
                if (!target.isReplayInProgress() && target.outputWatermark() == 0L) {
                    target.buffer().resetForReplay(cols, rows);
                    target.buffer().appendAnsi(replay);
                }
            }
            sessionsById.put(cleanId, target);
            return target;
        }
    }

    private TerminalSessionModel applySummaryToModel(
            TerminalSessionModel existing, SessionSummary s) {
        return applySummaryToModelStatic(
                existing,
                s,
                (id, syncedTitle, locked) ->
                        mainHandler.post(
                                () -> listener.onServerCustomTitleSynced(id, syncedTitle, locked)));
    }

    private static TerminalSessionModel applySummaryToModelStatic(
            TerminalSessionModel existing, SessionSummary s, CustomTitleSyncHook titleSyncHook) {
        String id = s.sessionId();
        String title =
                (s.title() == null || s.title().trim().isEmpty()) ? "chaos-shell" : s.title();
        String backend =
                (s.backend() == null || s.backend().trim().isEmpty()) ? "PTY" : s.backend();
        String cwd = (s.cwd() == null || s.cwd().trim().isEmpty()) ? "~" : s.cwd();
        String shell = (existing != null) ? existing.shell() : "/bin/bash";
        boolean running = s.alive();
        int exitCode = s.exitCode();
        int cols = s.cols() > 0 ? s.cols() : ((existing != null) ? existing.serverCols() : 80);
        int rows = s.rows() > 0 ? s.rows() : ((existing != null) ? existing.serverRows() : 24);

        TerminalSessionModel target = existing;
        if (target == null) {
            target =
                    new TerminalSessionModel(
                            id, title, backend, cwd, shell, running, exitCode, false, cols, rows);
            target.setCachedOfflineSnapshot(false);
        } else {
            target.setCachedOfflineSnapshot(false);
            target.updateMetadata(
                    title, backend, cwd, shell, running, exitCode, target.partialReplay());
            target.updateServerGeometry(cols, rows);
        }
        boolean wasCustomLocked = target.isCustomTitleLocked();
        target.setCustomTitleLocked(s.customTitleLocked());
        if (titleSyncHook != null) {
            if (s.customTitleLocked() && !title.trim().isEmpty()) {
                titleSyncHook.onCustomTitleSynced(id, title.trim(), true);
            } else if (wasCustomLocked && !s.customTitleLocked()) {
                titleSyncHook.onCustomTitleSynced(id, "", false);
            }
        }
        target.setActivityState(running ? s.activityState() : TerminalSessionModel.STATE_IDLE);
        target.setActiveCommand(running ? s.activeCommand() : "");
        return target;
    }

    private void scheduleCoalescedTerminalFrame() {
        if (uiFrameScheduled.compareAndSet(false, true)) {
            mainHandler.postDelayed(coalescedUiDispatch, FRAME_COALESCE_MS);
        }
    }

    private void notifyUserSentInput(String sessionId) {
        if (listener == null || sessionId == null || sessionId.trim().isEmpty()) {
            return;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            listener.onUserSentInput(sessionId);
        } else {
            mainHandler.post(() -> listener.onUserSentInput(sessionId));
        }
    }

    private void notifySessionsUpdated(String newlyStartedSessionId) {
        List<TerminalSessionModel> copy = snapshotSessions();
        mainHandler.post(() -> listener.onSessionsUpdated(copy, newlyStartedSessionId));
    }

    private void postProtocolError(String message) {
        mainHandler.post(() -> listener.onProtocolError(message));
    }

    private void abortWithSecurityAlert(String fatalMessage) {
        desiredConnected.set(false);
        authenticated.set(false);
        cancelScheduledReconnect();
        cancelKeepalive();
        markAllSessionsDisconnected();
        closeActiveSocketQuietly();
        mainHandler.post(() -> listener.onSecurityAlert(fatalMessage));
    }

    private synchronized void scheduleExponentialReconnect(String reason) {
        if (!desiredConnected.get()) {
            return;
        }
        reconnectAttempt++;
        int shift = Math.min(reconnectAttempt - 1, 4);
        long baseDelayMs = Math.min(15_000L, 1_000L * (1L << shift));
        long jitterMs = secureRandom.nextInt(400);
        final long totalDelayMs = baseDelayMs + jitterMs;
        final int attemptNum = reconnectAttempt;

        mainHandler.post(() -> listener.onOfflineReconnecting(attemptNum, totalDelayMs, reason));
        cancelScheduledReconnect();
        if (!scheduler.isShutdown()) {
            try {
                reconnectFuture =
                        scheduler.schedule(
                                () -> {
                                    try {
                                        startConnectionAttempt();
                                    } catch (Throwable ignored) {
                                    }
                                },
                                totalDelayMs,
                                TimeUnit.MILLISECONDS);
            } catch (RejectedExecutionException ignored) {
                reconnectFuture = null;
            }
        }
    }

    private synchronized void cancelScheduledReconnect() {
        if (reconnectFuture != null) {
            reconnectFuture.cancel(false);
            reconnectFuture = null;
        }
    }

    private synchronized void startKeepalivePing(final long gen, long initialDelaySeconds) {
        cancelKeepalive();
        if (scheduler.isShutdown()) {
            return;
        }
        long intervalSeconds = effectivePingIntervalSeconds();
        long safeInitialDelay = Math.max(1L, initialDelaySeconds);
        try {
            keepaliveFuture =
                    scheduler.scheduleAtFixedRate(
                            () -> {
                                try {
                                    if (!authenticated.get() || gen != connectionGeneration.get()) {
                                        return;
                                    }
                                    long idleNanos = System.nanoTime() - lastInboundFrameNanos;
                                    long watchdogLimitMs = effectiveReadTimeoutMs() + 5_000L;
                                    if (idleNanos
                                            > TimeUnit.MILLISECONDS.toNanos(watchdogLimitMs)) {
                                        closeActiveSocketQuietly();
                                        return;
                                    }
                                    enqueueControlFrame(
                                            OPCODE_PING,
                                            "keepalive".getBytes(StandardCharsets.US_ASCII));
                                    if (!quietWatchMode) {
                                        enqueueEnvelopeIfConnected(
                                                WsEnvelope.ping(
                                                        "ping-" + requestSeq.incrementAndGet()));
                                    }
                                } catch (Throwable ignored) {
                                }
                            },
                            safeInitialDelay,
                            intervalSeconds,
                            TimeUnit.SECONDS);
        } catch (RejectedExecutionException ignored) {
            keepaliveFuture = null;
        }
    }

    private synchronized void cancelKeepalive() {
        if (keepaliveFuture != null) {
            keepaliveFuture.cancel(false);
            keepaliveFuture = null;
        }
    }

    private void enqueueEnvelope(WsEnvelope env) {
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            postProtocolError("Not connected to workstation mTLS endpoint");
            return;
        }
        dispatchPlainJsonToTransport(tp, WsEnvelopeCodec.encode(env));
    }

    private void enqueueEnvelopeIfConnected(WsEnvelope env) {
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return;
        }
        dispatchPlainJsonToTransport(tp, WsEnvelopeCodec.encode(env));
    }

    private void writePlainJsonSync(final ActiveTransport tp, final String plainJson)
            throws IOException, GeneralSecurityException {
        synchronized (socketWriteLock) {
            if (tp.generation != connectionGeneration.get()) {
                throw new IOException("Transport generation superseded");
            }
            String wireText = plainJson;
            if (tp.e2ee != null) {
                wireText = tp.e2ee.sealUtf8Frame(wireText);
            }
            writeMaskedFrameSync(tp.out, OPCODE_TEXT, wireText.getBytes(StandardCharsets.UTF_8));
        }
    }

    private void dispatchPlainJsonToTransport(final ActiveTransport tp, final String plainJson) {
        safeExecute(
                writeExecutor,
                () -> {
                    if (tp.generation != connectionGeneration.get()) {
                        return;
                    }
                    try {
                        writePlainJsonSync(tp, plainJson);
                    } catch (IOException | GeneralSecurityException | RuntimeException e) {
                        if (tp.generation == connectionGeneration.get()) {
                            closeActiveSocketQuietly();
                        }
                    }
                });
    }

    private void enqueueControlFrame(int opcode, byte[] payload) {
        final ActiveTransport tp = this.activeTransport;
        if (tp == null) {
            return;
        }
        safeExecute(
                writeExecutor,
                () -> {
                    if (tp.generation != connectionGeneration.get()) {
                        return;
                    }
                    try {
                        if (opcode == OPCODE_PING) {
                            lastOutboundPingElapsedMs = SystemClock.elapsedRealtime();
                        }
                        writeMaskedFrameSync(tp.out, opcode, payload);
                    } catch (IOException | RuntimeException e) {
                        if (tp.generation == connectionGeneration.get()) {
                            closeActiveSocketQuietly();
                        }
                    }
                });
    }

    /**
     * Flushes RFC 6455 {@code OPCODE_CLOSE} (1000 Normal Closure) BEFORE closing the underlying
     * TLS socket in {@code finally}, eliminating close-frame vs {@code Socket.close()} races.
     */
    private void sendCloseFrameAndCloseSocketChained() {
        final ActiveTransport tp = this.activeTransport;
        final Socket sock = this.activeSocket;
        this.activeTransport = null;
        this.activeSocket = null;
        final Socket tpSock = (tp != null) ? tp.socket : null;
        if (tp == null && sock == null) {
            return;
        }
        Runnable closeTask =
                () -> {
                    try {
                        if (tp != null && tp.out != null && tpSock != null && !tpSock.isClosed()) {
                            byte[] normalClose = new byte[] {0x03, (byte) 0xE8};
                            writeMaskedFrameSync(tp.out, OPCODE_CLOSE, normalClose);
                        }
                    } catch (IOException | RuntimeException ignored) {
                    } finally {
                        if (tpSock != null) {
                            closeSocketQuietlyLocal(tpSock);
                        }
                        if (sock != null && sock != tpSock) {
                            closeSocketQuietlyLocal(sock);
                        }
                    }
                };
        if (!safeExecute(writeExecutor, closeTask)) {
            if (!safeExecute(socketCloseExecutor, closeTask)) {
                Thread fallback = new Thread(closeTask, "rogterm-socket-close-fallback");
                fallback.setDaemon(true);
                fallback.start();
            }
        }
    }

    private void closeActiveSocketQuietly() {
        final ActiveTransport tp = this.activeTransport;
        final Socket sock = this.activeSocket;
        this.activeTransport = null;
        this.activeSocket = null;
        final Socket tpSock = (tp != null) ? tp.socket : null;
        if (tpSock == null && sock == null) {
            return;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            if (!safeExecute(
                    socketCloseExecutor,
                    () -> {
                        if (tpSock != null) {
                            closeSocketQuietlyLocal(tpSock);
                        }
                        if (sock != null && sock != tpSock) {
                            closeSocketQuietlyLocal(sock);
                        }
                    })) {
                Thread fallback =
                        new Thread(
                                () -> {
                                    if (tpSock != null) {
                                        closeSocketQuietlyLocal(tpSock);
                                    }
                                    if (sock != null && sock != tpSock) {
                                        closeSocketQuietlyLocal(sock);
                                    }
                                },
                                "rogterm-socket-close-fallback");
                fallback.setDaemon(true);
                fallback.start();
            }
            return;
        }
        if (tpSock != null) {
            closeSocketQuietlyLocal(tpSock);
        }
        if (sock != null && sock != tpSock) {
            closeSocketQuietlyLocal(sock);
        }
    }

    private void writeMaskedFrameSync(OutputStream out, int opcode, byte[] payload)
            throws IOException {
        byte[] data = payload == null ? new byte[0] : payload;
        synchronized (socketWriteLock) {
            secureRandom.nextBytes(maskKeyScratch);
            out.write(0x80 | (opcode & 0x0F));
            int len = data.length;
            if (len <= 125) {
                out.write(0x80 | len);
            } else if (len <= 65535) {
                out.write(0x80 | 126);
                out.write((len >>> 8) & 0xFF);
                out.write(len & 0xFF);
            } else {
                out.write(0x80 | 127);
                long longLen = len;
                for (int shift = 56; shift >= 0; shift -= 8) {
                    out.write((int) ((longLen >>> shift) & 0xFFL));
                }
            }
            out.write(maskKeyScratch, 0, 4);
            int offset = 0;
            while (offset < len) {
                int chunk = Math.min(MASK_SCRATCH_BUFFER_BYTES, len - offset);
                for (int i = 0; i < chunk; i++) {
                    int srcIdx = offset + i;
                    maskScratchBuffer[i] =
                            (byte) (data[srcIdx] ^ maskKeyScratch[srcIdx & 3]);
                }
                out.write(maskScratchBuffer, 0, chunk);
                offset += chunk;
            }
            out.flush();
        }
    }

    private WsFrame readNextCompleteMessage(InputStream in, OutputStream out) throws IOException {
        ByteArrayOutputStream fragmentedBuffer = null;
        int fragmentedOpcode = -1;

        while (true) {
            int b0 = in.read();
            if (b0 == -1) {
                return null;
            }
            int b1 = readByteStrict(in);
            lastInboundFrameNanos = System.nanoTime();

            boolean fin = (b0 & 0x80) != 0;
            int opcode = b0 & 0x0F;
            boolean masked = (b1 & 0x80) != 0;
            long payloadLen = b1 & 0x7F;

            if (payloadLen == 126) {
                payloadLen = ((readByteStrict(in) & 0xFF) << 8) | (readByteStrict(in) & 0xFF);
            } else if (payloadLen == 127) {
                payloadLen = 0L;
                for (int i = 0; i < 8; i++) {
                    payloadLen = (payloadLen << 8) | (readByteStrict(in) & 0xFFL);
                }
            }

            if (payloadLen < 0 || payloadLen > MAX_FRAME_PAYLOAD_BYTES) {
                throw new IOException("WebSocket frame exceeds 4 MiB safety cap");
            }

            byte[] maskKey = null;
            if (masked) {
                maskKey = new byte[4];
                readFully(in, maskKey);
            }

            byte[] framePayload = new byte[(int) payloadLen];
            if (payloadLen > 0) {
                readFully(in, framePayload);
                if (masked && maskKey != null) {
                    for (int i = 0; i < framePayload.length; i++) {
                        framePayload[i] = (byte) (framePayload[i] ^ maskKey[i & 3]);
                    }
                }
            }
            lastInboundFrameNanos = System.nanoTime();

            if (opcode == OPCODE_CLOSE) {
                return null;
            }
            if (opcode == OPCODE_PING) {
                enqueueControlFrame(OPCODE_PONG, framePayload);
                continue;
            }
            if (opcode == OPCODE_PONG) {
                long sentElapsed = this.lastOutboundPingElapsedMs;
                if (sentElapsed > 0L) {
                    this.lastPingRttMs = Math.max(0L, SystemClock.elapsedRealtime() - sentElapsed);
                    scheduleCoalescedTerminalFrame();
                }
                continue;
            }

            if (opcode == OPCODE_CONTINUATION) {
                if (fragmentedBuffer == null) {
                    throw new IOException("Unexpected WebSocket continuation frame");
                }
                if (fragmentedBuffer.size() + framePayload.length > MAX_FRAME_PAYLOAD_BYTES) {
                    throw new IOException("Fragmented WebSocket message exceeds 4 MiB cap");
                }
                fragmentedBuffer.write(framePayload);
                if (fin) {
                    return new WsFrame(fragmentedOpcode, fragmentedBuffer.toByteArray());
                }
            } else {
                if (fragmentedBuffer != null) {
                    throw new IOException(
                            "Expected continuation frame before starting new WebSocket message");
                }
                if (fin) {
                    return new WsFrame(opcode, framePayload);
                }
                fragmentedOpcode = opcode;
                fragmentedBuffer = new ByteArrayOutputStream(framePayload.length * 2);
                fragmentedBuffer.write(framePayload);
            }
        }
    }

    private static String readHttpHeaderLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        int prev = -1;
        while (true) {
            int cur = in.read();
            if (cur == -1) {
                return buf.size() == 0
                        ? null
                        : new String(buf.toByteArray(), StandardCharsets.US_ASCII);
            }
            if (prev == '\r' && cur == '\n') {
                byte[] bytes = buf.toByteArray();
                return new String(bytes, 0, bytes.length - 1, StandardCharsets.US_ASCII);
            }
            buf.write(cur);
            if (buf.size() > 8192) {
                throw new IOException("HTTP upgrade header line too long");
            }
            prev = cur;
        }
    }

    private static int readByteStrict(InputStream in) throws IOException {
        int b = in.read();
        if (b == -1) {
            throw new EOFException("Unexpected EOF on mTLS WebSocket stream");
        }
        return b;
    }

    private static void readFully(InputStream in, byte[] target) throws IOException {
        int offset = 0;
        while (offset < target.length) {
            int n = in.read(target, offset, target.length - offset);
            if (n < 0) {
                throw new EOFException("Unexpected EOF while reading WebSocket frame payload");
            }
            offset += n;
        }
    }

    private static String computeExpectedWsAccept(String wsKey) throws IOException {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((wsKey + WS_GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.encodeToString(digest, Base64.NO_WRAP);
        } catch (GeneralSecurityException e) {
            throw new IOException("SHA-1 unavailable for RFC 6455 handshake", e);
        }
    }

    private static final class WsFrame {
        final int opcode;
        final byte[] payload;

        WsFrame(int opcode, byte[] payload) {
            this.opcode = opcode;
            this.payload = payload;
        }
    }

    private static final class SecurityAlertException extends IOException {
        SecurityAlertException(String message) {
            super(message);
        }
    }
}
