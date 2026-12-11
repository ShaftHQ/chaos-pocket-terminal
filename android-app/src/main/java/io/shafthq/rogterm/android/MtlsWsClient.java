package io.shafthq.rogterm.android;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Base64;
import io.shafthq.rogterm.core.EncryptedRendezvousBeacon;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Predicate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Pure-Java RFC 6455 WebSocket client over SPKI-pinned TLS 1.3 mTLS ({@link PinnedMtlsFactory}).
 * Performs mutual AUTH_HELLO / AUTH_OK ROG MAC proof verification, manages session multiplexer
 * messages, auto-reconnects with exponential backoff, detects silent 5G half-open blackholes within
 * 45s, deduplicates reconnect scrollback replays per generation, and coalesces UI updates at 16ms.
 */
public final class MtlsWsClient implements AutoCloseable {

    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final String WS_PATH = "/rogterm/ws";
    private static final int CONNECT_TIMEOUT_MS = 10_000;
    public static final int FOREGROUND_PING_INTERVAL_SECONDS = 25;
    public static final int FOREGROUND_READ_TIMEOUT_MS = 45_000; // 45s read timeout backed by 25s PING/PONG
    public static final int QUIET_WATCH_PING_INTERVAL_SECONDS = 45;
    public static final int QUIET_WATCH_READ_TIMEOUT_MS = 95_000; // 95s read timeout backed by 45s PING/PONG
    private static final int SOCKET_READ_TIMEOUT_MS = FOREGROUND_READ_TIMEOUT_MS;
    private static final int MAX_FRAME_PAYLOAD_BYTES = 4 * 1024 * 1024;
    public static final int MAX_SESSION_INPUT_CHUNK_UTF8_BYTES = 4_096;
    private static final long SESSION_INPUT_CHUNK_PACE_NANOS = 2_000_000L;
    private static final long FRAME_COALESCE_MS = 16L;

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

        ActiveTransport(long generation, Socket socket, OutputStream out, PinnedEcdhE2eeChannel e2ee) {
            this.generation = generation;
            this.socket = socket;
            this.out = out;
            this.e2ee = e2ee;
        }
    }

    private final Object socketWriteLock = new Object();
    private final java.util.concurrent.atomic.AtomicLong connectionGeneration =
            new java.util.concurrent.atomic.AtomicLong(0L);
    private volatile ActiveTransport activeTransport;
    private volatile Socket activeSocket;
    private volatile long lastInboundFrameNanos = System.nanoTime();
    private volatile int reconnectAttempt = 0;
    private volatile int viewportCols = 80;
    private volatile int viewportRows = 24;
    private volatile long lastOutboundPingElapsedMs = -1L;
    private volatile long lastPingRttMs = -1L;
    private static final Predicate<TerminalSessionModel> DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE =
            s -> !s.isDesktopSharedSession() || s.isMobilePtySynced();

    private boolean handshakeInFlight = false;
    private volatile boolean quietWatchMode = false;
    private volatile boolean alertsMuted = false;
    private volatile List<String> watchedSessionIds = Collections.emptyList();
    private final java.util.concurrent.atomic.AtomicLong watchRequestSeq =
            new java.util.concurrent.atomic.AtomicLong(0L);
    private volatile Predicate<TerminalSessionModel> allowAutoViewportResize =
            DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;

    private final Runnable coalescedUiDispatch = new Runnable() {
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

    public synchronized void connect() {
        desiredConnected.set(true);
        cancelScheduledReconnect();
        ActiveTransport cur = this.activeTransport;
        if (this.handshakeInFlight) {
            return;
        }
        if (authenticated.get() && cur != null && cur.socket != null && !cur.socket.isClosed()) {
            long idleNanos = System.nanoTime() - lastInboundFrameNanos;
            long staleThresholdNanos = TimeUnit.MILLISECONDS.toNanos(FOREGROUND_READ_TIMEOUT_MS);
            if (idleNanos <= staleThresholdNanos) {
                return;
            }
            // Socket went silent past foreground read timeout (e.g. Doze/network switch); reconnect cleanly.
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
        handshakeInFlight = false;
        desiredConnected.set(false);
        authenticated.set(false);
        cancelScheduledReconnect();
        cancelKeepalive();
        sendCloseFrameAsync();
        closeActiveSocketQuietly();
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
        return quietWatchMode ? QUIET_WATCH_READ_TIMEOUT_MS : FOREGROUND_READ_TIMEOUT_MS;
    }

    public long effectivePingIntervalSeconds() {
        return quietWatchMode ? QUIET_WATCH_PING_INTERVAL_SECONDS : FOREGROUND_PING_INTERVAL_SECONDS;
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

    private JSONObject buildWatchModeSetEnvelope(boolean quiet, List<String> watchedIds) {
        JSONObject msg = new JSONObject();
        try {
            msg.put("type", "WATCH_MODE_SET");
            msg.put("requestId", "watch-" + watchRequestSeq.incrementAndGet());
            msg.put("quiet", quiet);
            JSONArray arr = new JSONArray();
            if (watchedIds != null) {
                for (String id : watchedIds) {
                    arr.put(id);
                }
            }
            msg.put("watchedSessionIds", arr);
        } catch (JSONException ignored) {
        }
        return msg;
    }

    private void sendWatchModeSetAsync(boolean quiet, List<String> watchedIds) {
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return;
        }
        enqueueJsonFrameIfConnected(buildWatchModeSetEnvelope(quiet, watchedIds));
    }

    public void setAllowAutoViewportResize(
            Predicate<TerminalSessionModel> allowResizePredicate) {
        this.allowAutoViewportResize =
                (allowResizePredicate != null)
                        ? allowResizePredicate
                        : DEFAULT_AUTO_VIEWPORT_RESIZE_PREDICATE;
    }

    public void clearAllowAutoViewportResize(
            Predicate<TerminalSessionModel> expectedGuard) {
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

    public void restoreCachedSessions(
            List<TerminalSessionDiskCache.CachedSessionEntry> entries) {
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
                TerminalSessionModel model =
                        new TerminalSessionModel(
                                entry.sessionId(),
                                entry.title(),
                                entry.backend(),
                                entry.cwd(),
                                entry.shell(),
                                entry.running(),
                                entry.exitCode(),
                                true,
                                cols,
                                rows);
                model.setCachedOfflineSnapshot(true);
                model.setMobilePtySynced(false);
                byte[] tail = entry.rawAnsiTail();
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
        TerminalSessionModel existing = sessionsById.get(sessionId);
        if (existing != null && !existing.running()) {
            sessionsById.remove(sessionId);
            notifySessionsUpdated(null);
        }
    }

    public void requestSessionList() {
        try {
            JSONObject msg = new JSONObject();
            msg.put("type", "SESSION_LIST");
            enqueueJsonFrame(msg);
        } catch (JSONException ignored) {
            // Static keys only.
        }
    }

    public void startSession(
            String title, String cwd, String shell, String backend, int cols, int rows) {
        startSession(title, cwd, shell, backend, true, cols, rows);
    }

    public void startSession(
            String title, String cwd, String shell, String backend, boolean headed, int cols, int rows) {
        try {
            JSONObject msg = new JSONObject();
            msg.put("type", "SESSION_START");
            msg.put("title", title == null ? "" : title);
            msg.put("cwd", cwd == null ? "" : cwd);
            msg.put("shell", shell == null ? "" : shell);
            msg.put("backend", backend == null ? (headed ? "tmux" : "PTY") : backend);
            msg.put("headed", headed);
            msg.put("cols", Math.max(20, cols));
            msg.put("rows", Math.max(5, rows));
            enqueueJsonFrame(msg);
        } catch (JSONException e) {
            postProtocolError("Failed to encode SESSION_START");
        }
    }

    public void stopSession(String sessionId, boolean forceKill) {
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        try {
            JSONObject msg = new JSONObject();
            msg.put("type", "SESSION_STOP");
            msg.put("sessionId", sessionId);
            msg.put("force", forceKill);
            enqueueJsonFrame(msg);
        } catch (JSONException e) {
            postProtocolError("Failed to encode SESSION_STOP");
        }
    }

    /**
     * ADV2-AND-04: Splits UTF-8 input into {@code <= maxChunkBytes} slices without ever splitting
     * multi-byte UTF-8 codepoints (Arabic, Emoji, box-drawing) across chunk boundaries.
     */
    public static List<byte[]> splitUtf8Chunks(String data, int maxChunkBytes) {
        if (data == null || data.isEmpty()) {
            return Collections.emptyList();
        }
        return splitUtf8CodepointSafeChunks(
                data.getBytes(StandardCharsets.UTF_8), maxChunkBytes);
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

    private static String buildSessionInputJson(String sessionId, byte[] utf8Chunk)
            throws JSONException {
        JSONObject msg = new JSONObject();
        msg.put("type", "SESSION_INPUT");
        msg.put("sessionId", sessionId);
        msg.put("dataBase64", Base64.encodeToString(utf8Chunk, Base64.NO_WRAP));
        return msg.toString();
    }

    public void sendInput(String sessionId, String data) {
        if (sessionId == null || sessionId.isEmpty() || data == null || data.isEmpty()) {
            return;
        }
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            postProtocolError("Not connected to ROG mTLS endpoint");
            return;
        }
        final byte[] utf8 = data.getBytes(StandardCharsets.UTF_8);
        if (utf8.length == 0) {
            return;
        }
        notifyUserSentInput(sessionId);
        if (utf8.length <= MAX_SESSION_INPUT_CHUNK_UTF8_BYTES) {
            final String plainJson;
            try {
                plainJson = buildSessionInputJson(sessionId, utf8);
            } catch (JSONException e) {
                postProtocolError("Failed to encode SESSION_INPUT");
                return;
            }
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
        try {
            for (int i = 0, n = chunks.size(); i < n; i++) {
                jsonFrames.add(buildSessionInputJson(sessionId, chunks.get(i)));
            }
        } catch (JSONException e) {
            postProtocolError("Failed to encode chunked SESSION_INPUT");
            return;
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
            this.viewportCols = Math.max(20, cols);
        }
        if (rows > 0) {
            this.viewportRows = Math.max(5, rows);
        }
    }

    public void requestFullSessionAttach(String sessionId) {
        if (sessionId == null || sessionId.isEmpty() || !authenticated.get()) {
            return;
        }
        TerminalSessionModel local = sessionsById.get(sessionId);
        if (local != null) {
            if (local.hasRequestedFullHistory()) {
                return;
            }
            local.armExplicitAttachReplay();
        }
        try {
            JSONObject msg = new JSONObject();
            msg.put("type", "SESSION_ATTACH");
            msg.put("sessionId", sessionId);
            enqueueJsonFrame(msg);
        } catch (JSONException ignored) {
        }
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
        try {
            JSONObject msg = new JSONObject();
            msg.put("type", "SESSION_DETACH");
            msg.put("sessionId", sessionId);
            enqueueJsonFrame(msg);
        } catch (JSONException ignored) {
        }
    }

    public void resizeSessionAsync(final String sessionId, final int cols, final int rows, final boolean sendToServer) {
        updateViewportDimensions(cols, rows);
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        final int safeC = Math.max(20, cols);
        final int safeR = Math.max(5, rows);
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
        try {
            JSONObject msg = new JSONObject();
            msg.put("type", "SESSION_RESIZE");
            msg.put("sessionId", sessionId);
            msg.put("cols", safeC);
            msg.put("rows", safeR);
            enqueueJsonFrame(msg);
        } catch (JSONException ignored) {
        }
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
                            // Prevent unexpected worker runtime fault from killing process.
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
                // Guard background cold reflow thread against transient buffer/runtime exceptions.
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
        try {
            JSONObject msg = new JSONObject();
            msg.put("type", "SESSION_SIGNAL");
            msg.put("sessionId", sessionId);
            msg.put("signal", signalName);
            enqueueJsonFrame(msg);
        } catch (JSONException e) {
            postProtocolError("Failed to encode SESSION_SIGNAL");
        }
    }

    private synchronized void startConnectionAttempt() {
        if (!desiredConnected.get()) {
            return;
        }
        final long gen = connectionGeneration.incrementAndGet();
        this.handshakeInFlight = true;
        authenticated.set(false);
        cancelKeepalive();
        closeActiveSocketQuietly();
        if (ioReaderExecutor != null) {
            ioReaderExecutor.shutdownNow();
        }
        ioReaderExecutor = Executors.newSingleThreadExecutor();
        if (!safeExecute(ioReaderExecutor, () -> runConnectionLifecycle(gen))) {
            this.handshakeInFlight = false;
        }
    }

    private static SSLSocket openSniTlsSocket(String host, int port, int timeoutMs) throws IOException {
        Socket plainTcp = new Socket();
        plainTcp.setTcpNoDelay(true);
        plainTcp.setKeepAlive(true);
        plainTcp.connect(new InetSocketAddress(host, port), timeoutMs);
        SSLSocket tlsSock = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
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
    }

    private String tryDiscoverLatestRogWssBeacon() {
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

    private boolean isFastLanReachable(String lanHost, int lanPort) {
        if (lanHost == null || lanHost.isEmpty() || lanHost.startsWith("ws://") || lanHost.startsWith("wss://")) {
            return false;
        }
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(lanHost, lanPort), 1_100);
            return true;
        } catch (IOException ignored) {
            return false;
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
        String configuredEndpoint = deviceGuard.loadRogHost().trim();
        int configuredPort = deviceGuard.loadRogPort();
        if (configuredEndpoint.startsWith("//")) {
            configuredEndpoint = "wss:" + configuredEndpoint;
        }
        boolean configuredIsWss = configuredEndpoint.startsWith("wss://") || configuredEndpoint.startsWith("https://");
        boolean isDefaultLanEndpoint = configuredEndpoint.isEmpty()
                || "auto".equalsIgnoreCase(configuredEndpoint)
                || configuredEndpoint.equals(config.defaultRogHost());

        if (!configuredIsWss && isDefaultLanEndpoint && !isFastLanReachable(config.defaultRogHost(), config.defaultRogPort())) {
            String discoveredWss = tryDiscoverLatestRogWssBeacon();
            if (discoveredWss != null && !discoveredWss.isEmpty()) {
                configuredEndpoint = discoveredWss;
                configuredIsWss = true;
                deviceGuard.saveConnectionEndpoint(discoveredWss, configuredPort);
            }
        }

        String wssHost = "";
        int wssPort = 443;
        String wssPath = WS_PATH;
        if (configuredIsWss) {
            String normUri = configuredEndpoint.startsWith("https://")
                    ? "wss://" + configuredEndpoint.substring("https://".length())
                    : configuredEndpoint;
            URI uri = URI.create(normUri);
            wssHost = uri.getHost();
            wssPort = uri.getPort() > 0 ? uri.getPort() : 443;
            wssPath = (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) ? uri.getRawPath() : WS_PATH;
        }

        boolean tryLanFastPath = configuredIsWss && isFastLanReachable(config.defaultRogHost(), config.defaultRogPort());
        boolean useWssRelay = configuredIsWss && !tryLanFastPath;
        String effectiveHost = useWssRelay ? wssHost : (tryLanFastPath ? config.defaultRogHost() : configuredEndpoint);
        int effectivePort = useWssRelay ? wssPort : (tryLanFastPath ? config.defaultRogPort() : configuredPort);
        String wsPath = useWssRelay ? wssPath : WS_PATH;

        final String initialDisplayHost = useWssRelay ? (effectiveHost + " [Internet E2EE]") : effectiveHost;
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
                    SSLContext sslContext = (clientKs != null)
                            ? PinnedMtlsFactory.createPinnedSslContext(clientKs, password, config.pinnedRogSpkiSha256Hex())
                            : PinnedMtlsFactory.createPinnedSslContext((InputStream) null, password, config.pinnedRogSpkiSha256Hex());
                    int lanTimeout = tryLanFastPath ? 2_500 : CONNECT_TIMEOUT_MS;
                    socket = PinnedMtlsFactory.connectPinnedTls13Socket(
                            sslContext, effectiveHost, effectivePort, lanTimeout, SOCKET_READ_TIMEOUT_MS);
                } catch (IOException | GeneralSecurityException lanEx) {
                    if (!tryLanFastPath) {
                        throw lanEx;
                    }
                    useWssRelay = true;
                    effectiveHost = wssHost;
                    effectivePort = wssPort;
                    wsPath = wssPath;
                    final String fallbackDisplay = effectiveHost + " [Internet E2EE]";
                    final int fallbackPort = effectivePort;
                    if (isCurrentGeneration(gen)) {
                        mainHandler.post(() -> listener.onHandshaking(fallbackDisplay, fallbackPort));
                    }
                }
            }

            final String displayHost = useWssRelay ? (effectiveHost + " [Internet E2EE]") : effectiveHost;
            final int displayPort = effectivePort;

            InputStream in;
            OutputStream out;
            if (useWssRelay) {
                if (clientKs == null) {
                    if (isCurrentGeneration(gen)) {
                        abortWithSecurityAlert("Client PKCS#12 identity required for Internet E2EE connection.");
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
                    String refreshedWss = tryDiscoverLatestRogWssBeacon();
                    if (refreshedWss == null || refreshedWss.isEmpty()) {
                        throw staleTunnelEx;
                    }
                    URI freshUri = URI.create(refreshedWss);
                    String freshHost = freshUri.getHost();
                    int freshPort = freshUri.getPort() > 0 ? freshUri.getPort() : 443;
                    String freshPath = (freshUri.getRawPath() != null && !freshUri.getRawPath().isEmpty())
                            ? freshUri.getRawPath()
                            : WS_PATH;
                    if (freshHost == null || freshHost.equalsIgnoreCase(effectiveHost)) {
                        throw staleTunnelEx;
                    }
                    deviceGuard.saveConnectionEndpoint(refreshedWss, configuredPort);
                    effectiveHost = freshHost;
                    effectivePort = freshPort;
                    wsPath = freshPath;
                    final String refreshedDisplay = effectiveHost + " [Auto-Discovered E2EE]";
                    final int refreshedDispPort = effectivePort;
                    if (isCurrentGeneration(gen)) {
                        mainHandler.post(() -> listener.onHandshaking(refreshedDisplay, refreshedDispPort));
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

            if (useWssRelay) {
                PinnedEcdhE2eeChannel.IdentityMaterial clientId =
                        PinnedEcdhE2eeChannel.IdentityMaterial.fromKeyStore(clientKs, password);
                String hkdfContext = config.installationSaltHex() + "|" + config.expectedRogMacProofHash();
                PinnedEcdhE2eeChannel.ClientHandshakeState hsState =
                        PinnedEcdhE2eeChannel.initiateClientHandshake(
                                clientId, config.pinnedRogSpkiSha256Hex(), hkdfContext);
                writeMaskedFrameSync(out, OPCODE_TEXT, hsState.initFrameJson().getBytes(StandardCharsets.UTF_8));
                WsFrame e2eeReply = readNextCompleteMessage(in, out);
                if (e2eeReply == null || e2eeReply.opcode != OPCODE_TEXT) {
                    throw new IOException("Internet tunnel closed before E2EE_REPLY");
                }
                localE2ee = hsState.completeWithServerReply(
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
                this.activeTransport = new ActiveTransport(gen, socket, out, localE2ee);
                this.activeSocket = socket;
                this.handshakeInFlight = false;
                authenticated.set(true);
                reconnectAttempt = 0;
                autoAlertsMuted = this.alertsMuted;
                autoSendQuietWatch = this.quietWatchMode && !autoAlertsMuted;
                autoWatchedIds = autoAlertsMuted ? Collections.emptyList() : this.watchedSessionIds;
                startKeepalivePing(gen, autoSendQuietWatch ? effectivePingIntervalSeconds() : 1L);
            }

            if (autoSendQuietWatch) {
                // Re-establish quiet watch immediately after AUTH_OK on Wi-Fi <-> 5G background handoff
                String quietJson =
                        buildWatchModeSetEnvelope(true, autoWatchedIds).toString();
                if (localE2ee != null) {
                    quietJson = localE2ee.sealUtf8Frame(quietJson);
                }
                writeMaskedFrameSync(
                        out, OPCODE_TEXT, quietJson.getBytes(StandardCharsets.UTF_8));
            } else if (autoAlertsMuted) {
                // Notifications are toggled OFF: explicitly send watchedSessionIds=[] so server mutes alerts
                String muteJson =
                        buildWatchModeSetEnvelope(false, Collections.emptyList()).toString();
                if (localE2ee != null) {
                    muteJson = localE2ee.sealUtf8Frame(muteJson);
                }
                writeMaskedFrameSync(
                        out, OPCODE_TEXT, muteJson.getBytes(StandardCharsets.UTF_8));
            }

            List<TerminalSessionModel> current = snapshotSessions();
            mainHandler.post(() -> listener.onConnected(displayHost, displayPort, current));

            readLoop(gen, in, out, localE2ee);
        } catch (SecurityAlertException sec) {
            if (isCurrentGeneration(gen)) {
                abortWithSecurityAlert(sec.getMessage());
            }
            return;
        } catch (GeneralSecurityException secEx) {
            String msg = secEx.getMessage() != null ? secEx.getMessage() : secEx.getClass().getSimpleName();
            boolean fatalPinMismatch = msg.contains("SPKI") || msg.contains("signature verification failed");
            if (fatalPinMismatch) {
                if (isCurrentGeneration(gen)) {
                    abortWithSecurityAlert("mTLS 1.3 / SPKI pin rejected peer: " + msg);
                }
            } else if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                closeActiveSocketQuietly();
                scheduleExponentialReconnect("E2EE handshake interrupted (" + msg + ")");
            }
            return;
        } catch (IOException ioEx) {
            if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
                closeActiveSocketQuietly();
                scheduleExponentialReconnect(
                        ioEx.getMessage() != null ? ioEx.getMessage() : ioEx.getClass().getSimpleName());
            }
            return;
        } catch (Throwable unexpected) {
            if (isCurrentGeneration(gen)) {
                authenticated.set(false);
                cancelKeepalive();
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
                }
            }
        }

        if (isCurrentGeneration(gen)) {
            scheduleExponentialReconnect("ROG WebSocket closed by remote peer");
        }
    }

    private void performWebSocketUpgrade(
            String host, int port, String path, InputStream in, OutputStream out) throws IOException {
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
        while ((line = readHttpHeaderLine(in)) != null && !line.isEmpty()) {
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
            throw new SecurityAlertException("Invalid Sec-WebSocket-Accept header during handshake");
        }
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

        try {
            JSONObject hello = new JSONObject();
            hello.put("type", "AUTH_HELLO");
            hello.put("idToken", authSession.idToken());
            hello.put("clientAndroidIdHash", clientAndroidIdHash);
            hello.put("clientDeviceSealHash", clientDeviceSealHash);
            hello.put("timestampMs", timestampMs);
            hello.put("nonceHex", clientNonceHex);
            hello.put("transcriptHmacHex", transcriptHmacHex);

            String outHello = hello.toString();
            if (localE2ee != null) {
                outHello = localE2ee.sealUtf8Frame(outHello);
            }
            writeMaskedFrameSync(out, OPCODE_TEXT, outHello.getBytes(StandardCharsets.UTF_8));
        } catch (JSONException | GeneralSecurityException e) {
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
            JSONObject resp = new JSONObject(rawRespText);
            String type = resp.optString("type", "");
            if ("AUTH_ERR".equals(type) || "AUTH_ERROR".equals(type) || "ERROR".equals(type)) {
                throw new SecurityAlertException(
                        "ROG rejected AUTH_HELLO: " + resp.optString("message", "unauthorized"));
            }
            if (!"AUTH_OK".equals(type)) {
                throw new SecurityAlertException("Expected AUTH_OK frame, received: " + type);
            }

            String serverNonceHex = resp.optString("serverNonceHex", "");
            String rogMacProofHmacHex = resp.optString("rogMacProofHmacHex", "");
            String expectedRogMacKeyHex = config.expectedRogMacProofHash();

            if (!expectedRogMacKeyHex.isEmpty()) {
                if (serverNonceHex.isEmpty() || rogMacProofHmacHex.isEmpty()) {
                    throw new SecurityAlertException("Missing ROG MAC proof HMAC in AUTH_OK");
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
                            "ROG workstation MAC proof verification failed! Terminating mTLS tunnel.");
                }
            }
            JSONArray initialArr = resp.optJSONArray("sessions");
            if (initialArr != null) {
                reconcileSessionList(initialArr, gen, true);
            }
        } catch (JSONException | GeneralSecurityException e) {
            throw new IOException("AUTH_OK E2EE/JSON stream interrupted: " + e.getMessage(), e);
        }
    }

    private void readLoop(
            final long gen,
            final InputStream in,
            final OutputStream out,
            final PinnedEcdhE2eeChannel localE2ee) throws IOException {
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
                        throw new IOException("E2EE tunnel stream reset — renegotiating session", secEx);
                    }
                }
                handleApplicationJson(gen, text);
            }
        }
    }

    private void handleApplicationJson(long gen, String jsonText) {
        try {
            JSONObject msg = new JSONObject(jsonText);
            String type = msg.optString("type", "");
            switch (type) {
                case "SESSION_LIST": {
                    JSONArray arr = msg.optJSONArray("sessions");
                    String createdId = msg.optString("createdSessionId", "");
                    reconcileSessionList(arr, gen, false);
                    notifySessionsUpdated(createdId.isEmpty() ? null : createdId);
                    scheduleCoalescedTerminalFrame();
                    break;
                }
                case "SESSION_STARTED":
                case "SESSION_UPDATED": {
                    JSONObject sessionObj =
                            msg.has("session") ? msg.optJSONObject("session") : msg;
                    if (sessionObj != null) {
                        TerminalSessionModel model = upsertSessionFromJson(sessionObj);
                        String createdId =
                                "SESSION_STARTED".equals(type) && model != null
                                        ? model.sessionId()
                                        : null;
                        notifySessionsUpdated(createdId);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case "SESSION_OUTPUT": {
                    String sessionId = msg.optString("sessionId", "");
                    String dataB64 = msg.optString("dataBase64", "");
                    String data = msg.optString("data", "");
                    boolean isReplay = msg.optBoolean("isReplay", false);
                    boolean partialReplay = msg.optBoolean("partialReplay", false);
                    boolean replayComplete = msg.optBoolean("replayComplete", false);
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        byte[] rawChunk = !dataB64.isEmpty() ? Base64.decode(dataB64, Base64.DEFAULT) : null;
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
                                allowResize);
                        scheduleCoalescedTerminalFrame();
                    }
                    break;
                }
                case "SESSION_ACTIVITY_STATE": {
                    String sessionId = msg.optString("sessionId", "").trim();
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    if (session != null) {
                        if (msg.has("activityState")) {
                            session.setActivityState(
                                    msg.optString("activityState", TerminalSessionModel.STATE_IDLE));
                        }
                        if (msg.has("activeCommand")) {
                            session.setActiveCommand(msg.optString("activeCommand", ""));
                        }
                        notifySessionsUpdated(null);
                    }
                    break;
                }
                case "SESSION_ALERT": {
                    String sessionId = msg.optString("sessionId", "").trim();
                    if (sessionId.isEmpty()) {
                        break;
                    }
                    TerminalSessionModel session = sessionsById.get(sessionId);
                    String fallbackTitle = (session != null) ? session.displayTitle() : sessionId;
                    String rawTitle = msg.optString("title", fallbackTitle);
                    String cleanTitle =
                            (rawTitle == null || rawTitle.trim().isEmpty())
                                    ? fallbackTitle
                                    : rawTitle.trim();
                    String alertKind = msg.optString("alertKind", "TASK_FINISHED").trim();
                    String message = msg.optString("message", "");
                    long timestampMs = msg.optLong("timestampMs", System.currentTimeMillis());
                    long alertSeq = parseAlertSeqLong(msg.opt("alertSeq"));
                    String defaultState =
                            "NEEDS_INPUT".equals(alertKind)
                                    ? TerminalSessionModel.STATE_NEEDS_INPUT
                                    : ("SESSION_EXITED".equals(alertKind)
                                            ? TerminalSessionModel.STATE_IDLE
                                            : TerminalSessionModel.STATE_TASK_FINISHED);
                    String activityState = msg.optString("activityState", defaultState);
                    String activeCommand =
                            msg.has("activeCommand")
                                    ? msg.optString("activeCommand", "")
                                    : (session != null ? session.activeCommand() : "");
                    int exitCode =
                            msg.optInt("exitCode", session != null ? session.exitCode() : 0);
                    if (session != null) {
                        if ("SESSION_EXITED".equals(alertKind)) {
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
                                    message != null ? message : "",
                                    timestampMs,
                                    alertSeq,
                                    activityState,
                                    activeCommand != null ? activeCommand : "",
                                    exitCode);
                    mainHandler.post(() -> listener.onSessionAlert(alertEvent));
                    if (session != null) {
                        notifySessionsUpdated(null);
                    }
                    break;
                }
                case "SESSION_EXITED": {
                    String sessionId = msg.optString("sessionId", "");
                    int exitCode = msg.optInt("exitCode", 0);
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
                case "ERROR": {
                    String errMsg = msg.optString("message", "ROG protocol error");
                    postProtocolError(errMsg);
                    break;
                }
                default:
                    break;
            }
        } catch (JSONException e) {
            postProtocolError("Malformed frame from ROG server");
        }
    }

    private void reconcileSessionList(JSONArray arr, long gen, boolean isInitialAuthOk) {
        if (arr == null) {
            return;
        }
        Map<String, TerminalSessionModel> existingSnapshot;
        synchronized (sessionsById) {
            existingSnapshot = new LinkedHashMap<>(sessionsById);
        }
        Map<String, TerminalSessionModel> nextMap = new LinkedHashMap<>();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject item = arr.optJSONObject(i);
            if (item == null) {
                continue;
            }
            String id = item.optString("sessionId", "");
            if (id.isEmpty()) {
                continue;
            }
            TerminalSessionModel model = existingSnapshot.get(id);
            model = applyJsonToModel(model, item);
            if (isInitialAuthOk
                    && gen > 0L
                    && !this.quietWatchMode
                    && model.lastReplayGeneration() != gen) {
                model.prepareForReplayGeneration(gen);
            }
            nextMap.put(id, model);
        }
        synchronized (sessionsById) {
            sessionsById.clear();
            sessionsById.putAll(nextMap);
        }
    }

    private TerminalSessionModel upsertSessionFromJson(JSONObject item) {
        String id = item.optString("sessionId", "");
        if (id.isEmpty()) {
            return null;
        }
        synchronized (sessionsById) {
            TerminalSessionModel existing = sessionsById.get(id);
            TerminalSessionModel updated = applyJsonToModel(existing, item);
            sessionsById.put(id, updated);
            return updated;
        }
    }

    private TerminalSessionModel applyJsonToModel(
            TerminalSessionModel existing, JSONObject item) {
        String id = item.optString("sessionId", "");
        String title = item.optString("title", "rog-shell");
        String backend = item.optString("backend", "PTY");
        String cwd = item.optString("cwd", "~");
        String shell = item.optString("shell", "/bin/bash");
        boolean running = item.has("running") ? item.optBoolean("running", true) : item.optBoolean("alive", true);
        int exitCode = item.optInt("exitCode", 0);
        boolean partial = item.optBoolean("partialReplay", false);
        String replay = item.optString("replay", "");
        int fallbackCols = (existing != null) ? existing.serverCols() : 80;
        int fallbackRows = (existing != null) ? existing.serverRows() : 24;
        int initialCols = item.optInt("cols", fallbackCols);
        int initialRows = item.optInt("rows", fallbackRows);

        TerminalSessionModel target = existing;
        if (target == null) {
            target =
                    new TerminalSessionModel(
                            id, title, backend, cwd, shell, running, exitCode, partial,
                            initialCols, initialRows);
            target.setCachedOfflineSnapshot(false);
        } else {
            target.setCachedOfflineSnapshot(false);
            target.updateMetadata(title, backend, cwd, shell, running, exitCode, partial);
            target.updateServerGeometry(initialCols, initialRows);
        }
        String fallbackState =
                (existing != null) ? existing.activityState() : TerminalSessionModel.STATE_IDLE;
        String activityState =
                item.has("activityState")
                        ? item.optString("activityState", TerminalSessionModel.STATE_IDLE)
                        : fallbackState;
        String fallbackCmd = (existing != null) ? existing.activeCommand() : "";
        String activeCommand =
                item.has("activeCommand") ? item.optString("activeCommand", "") : fallbackCmd;
        target.setActivityState(running ? activityState : TerminalSessionModel.STATE_IDLE);
        target.setActiveCommand(running ? activeCommand : "");

        if (!replay.isEmpty()) {
            target.buffer().resetForReplay(initialCols, initialRows);
            target.buffer().appendAnsi(replay);
        }
        return target;
    }

    private static long parseAlertSeqLong(Object raw) {
        if (raw instanceof Number n) {
            return n.longValue();
        }
        if (raw instanceof String s) {
            try {
                return Long.parseLong(s.trim());
            } catch (NumberFormatException ignored) {
                return 0L;
            }
        }
        return 0L;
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
                                    if (idleNanos > TimeUnit.MILLISECONDS.toNanos(watchdogLimitMs)) {
                                        closeActiveSocketQuietly();
                                        return;
                                    }
                                    enqueueControlFrame(
                                            OPCODE_PING,
                                            "keepalive".getBytes(StandardCharsets.US_ASCII));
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

    private void enqueueJsonFrame(JSONObject json) {
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            postProtocolError("Not connected to ROG mTLS endpoint");
            return;
        }
        dispatchPlainJsonToTransport(tp, json.toString());
    }

    private void enqueueJsonFrameIfConnected(JSONObject json) {
        final ActiveTransport tp = this.activeTransport;
        if (!authenticated.get() || tp == null) {
            return;
        }
        dispatchPlainJsonToTransport(tp, json.toString());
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

    private void sendCloseFrameAsync() {
        final ActiveTransport tp = this.activeTransport;
        if (tp == null || tp.out == null) {
            return;
        }
        safeExecute(
                writeExecutor,
                () -> {
                    try {
                        byte[] normalClose = new byte[] {0x03, (byte) 0xE8}; // 1000 Normal Closure
                        writeMaskedFrameSync(tp.out, OPCODE_CLOSE, normalClose);
                    } catch (IOException | RuntimeException ignored) {
                    }
                });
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
        byte[] maskKey = new byte[4];
        secureRandom.nextBytes(maskKey);

        synchronized (socketWriteLock) {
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
            out.write(maskKey);
            byte[] masked = new byte[len];
            for (int i = 0; i < len; i++) {
                masked[i] = (byte) (data[i] ^ maskKey[i & 3]);
            }
            if (len > 0) {
                out.write(masked);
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
                return buf.size() == 0 ? null : new String(buf.toByteArray(), StandardCharsets.US_ASCII);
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
