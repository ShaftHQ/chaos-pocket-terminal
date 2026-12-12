package io.shafthq.rogterm.android;

import android.content.Context;
import io.shafthq.rogterm.core.StrictJson;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Atomic app-private disk snapshot cache ({@code session_cache_v3.json}) persisting
 * {@link WorkspacePrefs} and up to 12 {@link CachedSessionEntry} snapshots ({@code <= 64 KiB}
 * raw ANSI tail + byte {@code outputWatermark}) using {@link StrictJson} and per-session fault
 * isolation ({@code RETRO-CARBON-14}).
 */
public final class TerminalSessionDiskCache {

    public enum KeepaliveProfile {
        FAST_ROAMING(15, "Fast 5G (15s)"),
        BALANCED(25, "Balanced (25s)"),
        BATTERY_SAVER(45, "Saver (45s)");

        private final int pingIntervalSeconds;
        private final String label;

        KeepaliveProfile(int pingIntervalSeconds, String label) {
            this.pingIntervalSeconds = pingIntervalSeconds;
            this.label = label;
        }

        public int pingIntervalSeconds() {
            return pingIntervalSeconds;
        }

        public String label() {
            return label;
        }

        public static KeepaliveProfile fromString(String raw) {
            if (raw == null || raw.trim().isEmpty()) {
                return BALANCED;
            }
            try {
                return KeepaliveProfile.valueOf(raw.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
                return BALANCED;
            }
        }
    }

    public static final int DEFAULT_SCROLLBACK_MAX_LINES = 20_000;
    public static final int MIN_SCROLLBACK_MAX_LINES = 2_000;
    public static final int MAX_SCROLLBACK_MAX_LINES = 50_000;

    public record WorkspacePrefs(
            float baseFontSp,
            ViewportMetricsCalculator.ScalePolicy scalePolicy,
            String lastActiveSessionId,
            boolean autoWatchEnabled,
            boolean notifPromptShownOnce,
            boolean autoFollowEnabled,
            int scrollbackMaxLines,
            KeepaliveProfile keepaliveProfile,
            boolean defaultRawInputMode) {

        public WorkspacePrefs(
                float baseFontSp,
                ViewportMetricsCalculator.ScalePolicy scalePolicy,
                String lastActiveSessionId) {
            this(
                    baseFontSp,
                    scalePolicy,
                    lastActiveSessionId,
                    true,
                    false,
                    true,
                    DEFAULT_SCROLLBACK_MAX_LINES,
                    KeepaliveProfile.BALANCED,
                    false);
        }

        public WorkspacePrefs(
                float baseFontSp,
                ViewportMetricsCalculator.ScalePolicy scalePolicy,
                String lastActiveSessionId,
                boolean autoWatchEnabled,
                boolean notifPromptShownOnce) {
            this(
                    baseFontSp,
                    scalePolicy,
                    lastActiveSessionId,
                    autoWatchEnabled,
                    notifPromptShownOnce,
                    true,
                    DEFAULT_SCROLLBACK_MAX_LINES,
                    KeepaliveProfile.BALANCED,
                    false);
        }

        public WorkspacePrefs(
                float baseFontSp,
                ViewportMetricsCalculator.ScalePolicy scalePolicy,
                String lastActiveSessionId,
                boolean autoWatchEnabled,
                boolean notifPromptShownOnce,
                boolean autoFollowEnabled) {
            this(
                    baseFontSp,
                    scalePolicy,
                    lastActiveSessionId,
                    autoWatchEnabled,
                    notifPromptShownOnce,
                    autoFollowEnabled,
                    DEFAULT_SCROLLBACK_MAX_LINES,
                    KeepaliveProfile.BALANCED,
                    false);
        }
    }

    public record CachedSessionEntry(
            String sessionId,
            String title,
            String backend,
            String cwd,
            String shell,
            boolean running,
            int exitCode,
            int serverCols,
            int serverRows,
            byte[] rawAnsiTail,
            long outputWatermark) {

        public CachedSessionEntry(
                String sessionId,
                String title,
                String backend,
                String cwd,
                String shell,
                boolean running,
                int exitCode,
                int serverCols,
                int serverRows,
                byte[] rawAnsiTail) {
            this(
                    sessionId,
                    title,
                    backend,
                    cwd,
                    shell,
                    running,
                    exitCode,
                    serverCols,
                    serverRows,
                    rawAnsiTail,
                    0L);
        }
    }

    private static final String CACHE_FILE_NAME = "session_cache_v3.json";
    private static final int MAX_SESSIONS = 12;
    private static final int MAX_RAW_ANSI_TAIL_BYTES = 64 * 1024;
    private static final int MAX_CACHE_FILE_CHARS = 4 * 1024 * 1024;
    private static final long MAX_CACHE_FILE_BYTES = 4L * 1024L * 1024L;
    private static final int MAX_CACHE_JSON_DEPTH = 16;
    private static final int DEFAULT_FALLBACK_COLS = 80;
    private static final int DEFAULT_FALLBACK_ROWS = 24;

    private record PendingSnapshot(
            long seq, WorkspacePrefs prefs, List<CachedSessionEntry> entries) {}

    private final File cacheFile;
    private final Object ioLock = new Object();
    private final AtomicLong generationSeq = new AtomicLong(0L);
    private final AtomicLong clearedAtSeq = new AtomicLong(-1L);
    private long lastWrittenSeq = -1L;
    private final AtomicReference<PendingSnapshot> pendingAsync = new AtomicReference<>();
    private final AtomicBoolean asyncDrainScheduled = new AtomicBoolean(false);
    private final AtomicInteger pendingPrefsTasks = new AtomicInteger(0);
    private final ExecutorService diskExecutor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "rogterm-session-disk-cache");
                        t.setDaemon(true);
                        return t;
                    });

    public TerminalSessionDiskCache(Context context) {
        this(new File(context.getFilesDir(), CACHE_FILE_NAME));
    }

    TerminalSessionDiskCache(File cacheFile) {
        this.cacheFile = cacheFile;
    }

    static String computeSnapshotSignature(
            List<TerminalSessionModel> sessions, WorkspacePrefs prefs) {
        StringBuilder sb = new StringBuilder(256);
        if (prefs != null) {
            sb.append(prefs.baseFontSp())
                    .append('|')
                    .append(prefs.scalePolicy())
                    .append('|')
                    .append(prefs.lastActiveSessionId())
                    .append('|')
                    .append(prefs.autoWatchEnabled())
                    .append('|')
                    .append(prefs.notifPromptShownOnce())
                    .append('|')
                    .append(prefs.autoFollowEnabled())
                    .append('|')
                    .append(prefs.scrollbackMaxLines())
                    .append('|')
                    .append(prefs.keepaliveProfile())
                    .append('|')
                    .append(prefs.defaultRawInputMode());
        }
        sb.append("#n=").append(sessions != null ? sessions.size() : 0);
        if (sessions != null) {
            for (int i = 0; i < sessions.size(); i++) {
                TerminalSessionModel s = sessions.get(i);
                if (s != null) {
                    sb.append(';')
                            .append(s.sessionId())
                            .append(':')
                            .append(s.running())
                            .append(':')
                            .append(s.exitCode())
                            .append(':')
                            .append(s.serverCols())
                            .append('x')
                            .append(s.serverRows())
                            .append(':')
                            .append(s.buffer().outputRevision())
                            .append(':')
                            .append(s.outputWatermark())
                            .append(':')
                            .append(s.title())
                            .append(':')
                            .append(s.cwd());
                }
            }
        }
        return sb.toString();
    }

    /**
     * Parses {@link WorkspacePrefs} independently of {@code sessions[]} so a malformed session item
     * or bad single preference field falls back safely without deleting the cache file.
     */
    public WorkspacePrefs loadPrefs() {
        try {
            Map<String, Object> root = readRootObject();
            if (root == null) {
                return defaultPrefs();
            }
            float rawSp =
                    asFloat(
                            root.get("baseFontSp"),
                            ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP);
            float safeSp = sanitizeBaseFontSp(rawSp);
            ViewportMetricsCalculator.ScalePolicy policy =
                    parseScalePolicy(StrictJson.optString(root, "scalePolicy"));
            String lastActive =
                    sanitizeNullableId(StrictJson.optString(root, "lastActiveSessionId"));
            boolean autoWatch = asBoolean(root.get("autoWatchEnabled"), true);
            boolean notifPromptShown = asBoolean(root.get("notifPromptShownOnce"), false);
            boolean autoFollow = asBoolean(root.get("autoFollowEnabled"), true);
            int scrollbackMax =
                    sanitizeScrollbackLines(
                            asInt(root.get("scrollbackMaxLines"), DEFAULT_SCROLLBACK_MAX_LINES));
            KeepaliveProfile keepalive =
                    KeepaliveProfile.fromString(StrictJson.optString(root, "keepaliveProfile"));
            boolean defaultRaw = asBoolean(root.get("defaultRawInputMode"), false);
            return new WorkspacePrefs(
                    safeSp,
                    policy,
                    lastActive,
                    autoWatch,
                    notifPromptShown,
                    autoFollow,
                    scrollbackMax,
                    keepalive,
                    defaultRaw);
        } catch (Throwable unexpectedEx) {
            return defaultPrefs();
        }
    }

    /**
     * Synchronously purges {@code session_cache_v3.json} and any staging {@code .tmp} file,
     * dropping queued async writes so corrupted state can never be replayed on next launch.
     */
    public void clearNow() {
        long seq = generationSeq.incrementAndGet();
        clearedAtSeq.accumulateAndGet(seq, Math::max);
        pendingAsync.updateAndGet(cur -> (cur != null && cur.seq() <= seq) ? null : cur);
        synchronized (ioLock) {
            lastWrittenSeq = Math.max(lastWrittenSeq, seq);
            deleteCacheFilesLocked();
            ioLock.notifyAll();
        }
    }

    private void deleteCacheFilesLocked() {
        if (cacheFile == null) {
            return;
        }
        try {
            if (cacheFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                cacheFile.delete();
            }
            File parent = cacheFile.getParentFile();
            File tmpFile =
                    (parent != null)
                            ? new File(parent, cacheFile.getName() + ".tmp")
                            : new File(cacheFile.getPath() + ".tmp");
            if (tmpFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmpFile.delete();
            }
        } catch (Throwable ignored) {
        }
    }

    public void savePrefs(WorkspacePrefs prefs) {
        long seq = generationSeq.incrementAndGet();
        WorkspacePrefs sanitizedPrefs = sanitizePrefs(prefs);
        savePrefsAtSeq(seq, sanitizedPrefs);
    }

    private void savePrefsAtSeq(long seq, WorkspacePrefs sanitizedPrefs) {
        synchronized (ioLock) {
            if (seq < lastWrittenSeq || seq <= clearedAtSeq.get()) {
                return;
            }
            List<CachedSessionEntry> existingSessions = loadSessionsLocked();
            writeSnapshotLocked(sanitizedPrefs, existingSessions);
            lastWrittenSeq = seq;
            ioLock.notifyAll();
        }
    }

    public void savePrefsAsync(WorkspacePrefs prefs) {
        if (diskExecutor.isShutdown()) {
            return;
        }
        final long seq = generationSeq.incrementAndGet();
        final WorkspacePrefs sanitizedPrefs = sanitizePrefs(prefs);
        pendingPrefsTasks.incrementAndGet();
        try {
            diskExecutor.execute(
                    () -> {
                        try {
                            savePrefsAtSeq(seq, sanitizedPrefs);
                        } catch (Throwable ignored) {
                        } finally {
                            synchronized (ioLock) {
                                if (pendingPrefsTasks.decrementAndGet() <= 0) {
                                    ioLock.notifyAll();
                                }
                            }
                        }
                    });
        } catch (RejectedExecutionException ignored) {
            synchronized (ioLock) {
                if (pendingPrefsTasks.decrementAndGet() <= 0) {
                    ioLock.notifyAll();
                }
            }
        }
    }

    /** Package-private test hook to enqueue a barrier task on {@code diskExecutor}. */
    void executeOnDiskThreadForTesting(Runnable task) {
        diskExecutor.execute(task);
    }

    public List<CachedSessionEntry> loadSessions() {
        synchronized (ioLock) {
            return loadSessionsLocked();
        }
    }

    public void saveSessionsAsync(
            Collection<TerminalSessionModel> sessions, WorkspacePrefs prefs) {
        long seq = generationSeq.incrementAndGet();
        List<CachedSessionEntry> entries = snapshotModels(sessions);
        WorkspacePrefs safePrefs = (prefs != null) ? sanitizePrefs(prefs) : null;
        pendingAsync.accumulateAndGet(
                new PendingSnapshot(seq, safePrefs, entries),
                (prev, next) -> (prev == null || next.seq() >= prev.seq()) ? next : prev);
        if (asyncDrainScheduled.compareAndSet(false, true)) {
            scheduleAsyncDrainSafe();
        }
    }

    public void saveSessionsNow(
            Collection<TerminalSessionModel> sessions, WorkspacePrefs prefs) {
        long seq = generationSeq.incrementAndGet();
        List<CachedSessionEntry> entries = snapshotModels(sessions);
        pendingAsync.updateAndGet(cur -> (cur != null && cur.seq() <= seq) ? null : cur);
        synchronized (ioLock) {
            if (seq < lastWrittenSeq || seq <= clearedAtSeq.get()) {
                return;
            }
            WorkspacePrefs effectivePrefs = (prefs != null) ? sanitizePrefs(prefs) : loadPrefs();
            writeSnapshotLocked(effectivePrefs, entries);
            lastWrittenSeq = seq;
            ioLock.notifyAll();
        }
    }

    private boolean hasPendingAsyncWork() {
        return asyncDrainScheduled.get()
                || pendingAsync.get() != null
                || pendingPrefsTasks.get() > 0;
    }

    /**
     * ADV2-AND-02 & Stage5-A03: Waits up to {@code maxWaitMs} for any in-flight
     * {@link #saveSessionsAsync} or {@link #savePrefsAsync} daemon-thread write + {@code fsync()}
     * to complete without re-serializing duplicate state.
     */
    public boolean awaitPendingAsyncFlush(long maxWaitMs) {
        if (!hasPendingAsyncWork()) {
            return true;
        }
        long safeWaitMs = Math.max(0L, maxWaitMs);
        long deadlineNanos = System.nanoTime() + (safeWaitMs * 1_000_000L);
        synchronized (ioLock) {
            while (hasPendingAsyncWork()) {
                long remainingNanos = deadlineNanos - System.nanoTime();
                if (remainingNanos <= 0L) {
                    return !hasPendingAsyncWork();
                }
                long waitMs = remainingNanos / 1_000_000L;
                int waitNanos = (int) (remainingNanos % 1_000_000L);
                try {
                    ioLock.wait(waitMs, waitNanos);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return !hasPendingAsyncWork();
                }
            }
            return true;
        }
    }

    private void scheduleAsyncDrainSafe() {
        if (diskExecutor.isShutdown()) {
            synchronized (ioLock) {
                asyncDrainScheduled.set(false);
                ioLock.notifyAll();
            }
            return;
        }
        try {
            diskExecutor.execute(this::drainAsyncWrites);
        } catch (RejectedExecutionException rejected) {
            synchronized (ioLock) {
                asyncDrainScheduled.set(false);
                ioLock.notifyAll();
            }
        }
    }

    private void drainAsyncWrites() {
        try {
            while (true) {
                PendingSnapshot next = pendingAsync.getAndSet(null);
                if (next == null) {
                    break;
                }
                synchronized (ioLock) {
                    if (next.seq() < lastWrittenSeq || next.seq() <= clearedAtSeq.get()) {
                        continue;
                    }
                    WorkspacePrefs effectivePrefs =
                            (next.prefs() != null) ? next.prefs() : loadPrefs();
                    writeSnapshotLocked(effectivePrefs, next.entries());
                    lastWrittenSeq = next.seq();
                    ioLock.notifyAll();
                }
            }
        } catch (Throwable ignored) {
        } finally {
            boolean reschedule = false;
            synchronized (ioLock) {
                asyncDrainScheduled.set(false);
                if (pendingAsync.get() != null && asyncDrainScheduled.compareAndSet(false, true)) {
                    reschedule = true;
                } else {
                    ioLock.notifyAll();
                }
            }
            if (reschedule) {
                scheduleAsyncDrainSafe();
            }
        }
    }

    private static List<CachedSessionEntry> snapshotModels(
            Collection<TerminalSessionModel> sessions) {
        if (sessions == null || sessions.isEmpty()) {
            return Collections.emptyList();
        }
        List<CachedSessionEntry> result = new ArrayList<>(Math.min(MAX_SESSIONS, sessions.size()));
        for (TerminalSessionModel m : sessions) {
            if (m == null || m.sessionId() == null || m.sessionId().trim().isEmpty()) {
                continue;
            }
            if (result.size() >= MAX_SESSIONS) {
                break;
            }
            byte[] tail = m.snapshotRecentRawAnsiTail(MAX_RAW_ANSI_TAIL_BYTES);
            result.add(
                    new CachedSessionEntry(
                            m.sessionId().trim(),
                            nonEmptyOr(m.title(), "chaos-shell"),
                            nonEmptyOr(m.backend(), "PTY"),
                            nonEmptyOr(m.cwd(), "~"),
                            nonEmptyOr(m.shell(), "/bin/bash"),
                            m.running(),
                            m.exitCode(),
                            sanitizeCols(m.serverCols()),
                            sanitizeRows(m.serverRows()),
                            tail != null ? tail : new byte[0],
                            Math.max(0L, m.outputWatermark())));
        }
        return result;
    }

    /**
     * RETRO-CARBON-14: Per-session fault-isolated loading. Skips individual malformed entries in
     * {@code sessions[]} instead of deleting the entire cache file and losing all healthy tabs.
     */
    private List<CachedSessionEntry> loadSessionsLocked() {
        try {
            Map<String, Object> root = readRootObject();
            if (root == null) {
                return Collections.emptyList();
            }
            List<?> list = StrictJson.optList(root, "sessions");
            if (list == null || list.isEmpty()) {
                return Collections.emptyList();
            }
            List<CachedSessionEntry> out = new ArrayList<>(Math.min(MAX_SESSIONS, list.size()));
            for (Object elem : list) {
                if (out.size() >= MAX_SESSIONS) {
                    break;
                }
                if (!(elem instanceof Map<?, ?> item)) {
                    continue;
                }
                try {
                    CachedSessionEntry parsed = parseSingleSessionEntry(item);
                    if (parsed != null) {
                        out.add(parsed);
                    }
                } catch (RuntimeException ignoredSingleEntryError) {
                    // Fault-isolated: skip only the corrupt entry while preserving valid sessions.
                }
            }
            return Collections.unmodifiableList(out);
        } catch (Throwable unexpectedEx) {
            return Collections.emptyList();
        }
    }

    private static CachedSessionEntry parseSingleSessionEntry(Map<?, ?> item) {
        String rawId = StrictJson.optString(item, "sessionId");
        if (rawId == null) {
            return null;
        }
        String id = sanitizeUtf16String(rawId, 128).trim();
        if (id.isEmpty()) {
            return null;
        }
        Object rawColsObj = item.get("serverCols");
        Object rawRowsObj = item.get("serverRows");
        if ((rawColsObj != null && !(rawColsObj instanceof Number))
                || (rawRowsObj != null && !(rawRowsObj instanceof Number))) {
            return null;
        }
        Object rawB64Obj = item.get("ansiTailBase64");
        if (rawB64Obj != null && !(rawB64Obj instanceof String)) {
            return null;
        }
        String b64 = (rawB64Obj instanceof String s) ? s : "";
        byte[] tail = decodeBase64StrictOrThrow(b64, MAX_RAW_ANSI_TAIL_BYTES);

        String title =
                nonEmptyOr(
                        sanitizeUtf16String(StrictJson.optString(item, "title"), 256),
                        "chaos-shell");
        String backend =
                nonEmptyOr(
                        sanitizeUtf16String(StrictJson.optString(item, "backend"), 64),
                        "PTY");
        String cwd =
                nonEmptyOr(
                        sanitizeUtf16String(StrictJson.optString(item, "cwd"), 1024),
                        "~");
        String shell =
                nonEmptyOr(
                        sanitizeUtf16String(StrictJson.optString(item, "shell"), 256),
                        "/bin/bash");
        boolean running = asBoolean(item.get("running"), true);
        int exitCode = asInt(item.get("exitCode"), 0);
        int cols = sanitizeCols(asInt(rawColsObj, DEFAULT_FALLBACK_COLS));
        int rows = sanitizeRows(asInt(rawRowsObj, DEFAULT_FALLBACK_ROWS));
        long watermark = Math.max(0L, StrictJson.optLongOrDefault(item, "outputWatermark", 0L));
        return new CachedSessionEntry(
                id, title, backend, cwd, shell, running, exitCode, cols, rows, tail, watermark);
    }

    private void writeSnapshotLocked(WorkspacePrefs prefs, List<CachedSessionEntry> entries) {
        if (cacheFile == null) {
            return;
        }
        File parent = cacheFile.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return;
        }
        String json = serializeRootJson(prefs, entries);
        byte[] utf8 = json.getBytes(StandardCharsets.UTF_8);
        File tmpFile = new File(cacheFile.getParentFile(), cacheFile.getName() + ".tmp");
        try {
            try (FileOutputStream fos = new FileOutputStream(tmpFile)) {
                fos.write(utf8);
                fos.flush();
                try {
                    fos.getFD().sync();
                } catch (IOException ignored) {
                }
            }
            try {
                Files.move(
                        tmpFile.toPath(),
                        cacheFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicUnsupported) {
                Files.move(
                        tmpFile.toPath(),
                        cacheFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ignored) {
            if (tmpFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmpFile.delete();
            }
        }
    }

    private Map<String, Object> readRootObject() {
        synchronized (ioLock) {
            if (cacheFile == null || !cacheFile.isFile()) {
                return null;
            }
            long fileLen = cacheFile.length();
            if (fileLen <= 0L || fileLen > MAX_CACHE_FILE_BYTES) {
                deleteCacheFilesLocked();
                return null;
            }
            try {
                String text = Files.readString(cacheFile.toPath(), StandardCharsets.UTF_8);
                return StrictJson.parseObject(text, MAX_CACHE_FILE_CHARS, MAX_CACHE_JSON_DEPTH);
            } catch (Throwable corruptRootJsonEx) {
                deleteCacheFilesLocked();
                return null;
            }
        }
    }

    private static String serializeRootJson(
            WorkspacePrefs prefs, List<CachedSessionEntry> entries) {
        WorkspacePrefs p = sanitizePrefs(prefs);
        StringBuilder sb = new StringBuilder(2048);
        sb.append("{\n");
        sb.append("  \"version\": 3,\n");
        sb.append("  \"savedAtEpochMs\": ").append(System.currentTimeMillis()).append(",\n");
        sb.append("  \"baseFontSp\": ").append(p.baseFontSp()).append(",\n");
        sb.append("  \"scalePolicy\": ");
        appendJsonString(sb, p.scalePolicy().name());
        sb.append(",\n");
        sb.append("  \"lastActiveSessionId\": ");
        if (p.lastActiveSessionId() == null) {
            sb.append("null");
        } else {
            appendJsonString(sb, p.lastActiveSessionId());
        }
        sb.append(",\n");
        sb.append("  \"autoWatchEnabled\": ").append(p.autoWatchEnabled()).append(",\n");
        sb.append("  \"notifPromptShownOnce\": ").append(p.notifPromptShownOnce()).append(",\n");
        sb.append("  \"autoFollowEnabled\": ").append(p.autoFollowEnabled()).append(",\n");
        sb.append("  \"scrollbackMaxLines\": ").append(p.scrollbackMaxLines()).append(",\n");
        sb.append("  \"keepaliveProfile\": ");
        appendJsonString(sb, p.keepaliveProfile().name());
        sb.append(",\n");
        sb.append("  \"defaultRawInputMode\": ").append(p.defaultRawInputMode()).append(",\n");
        sb.append("  \"sessions\": [");
        List<CachedSessionEntry> safeEntries =
                (entries == null) ? Collections.emptyList() : entries;
        int limit = Math.min(MAX_SESSIONS, safeEntries.size());
        int emitted = 0;
        for (int i = 0; i < limit; i++) {
            CachedSessionEntry e = safeEntries.get(i);
            if (e == null || e.sessionId() == null || e.sessionId().trim().isEmpty()) {
                continue;
            }
            if (emitted++ > 0) {
                sb.append(',');
            }
            sb.append("\n    {");
            sb.append("\"sessionId\":");
            appendJsonString(sb, e.sessionId().trim());
            sb.append(",\"title\":");
            appendJsonString(sb, nonEmptyOr(e.title(), "chaos-shell"));
            sb.append(",\"backend\":");
            appendJsonString(sb, nonEmptyOr(e.backend(), "PTY"));
            sb.append(",\"cwd\":");
            appendJsonString(sb, nonEmptyOr(e.cwd(), "~"));
            sb.append(",\"shell\":");
            appendJsonString(sb, nonEmptyOr(e.shell(), "/bin/bash"));
            sb.append(",\"running\":").append(e.running());
            sb.append(",\"exitCode\":").append(e.exitCode());
            sb.append(",\"serverCols\":").append(sanitizeCols(e.serverCols()));
            sb.append(",\"serverRows\":").append(sanitizeRows(e.serverRows()));
            sb.append(",\"outputWatermark\":").append(Math.max(0L, e.outputWatermark()));
            byte[] raw = clampTail(e.rawAnsiTail(), MAX_RAW_ANSI_TAIL_BYTES);
            sb.append(",\"ansiTailBase64\":");
            appendJsonString(sb, Base64.getEncoder().encodeToString(raw));
            sb.append('}');
        }
        if (emitted > 0) {
            sb.append('\n').append("  ");
        }
        sb.append("]\n}\n");
        return sb.toString();
    }

    private static void appendJsonString(StringBuilder sb, String rawValue) {
        if (rawValue == null) {
            sb.append("null");
            return;
        }
        StrictJson.appendEscapedString(sb, sanitizeUtf16String(rawValue, 4096));
    }

    private static WorkspacePrefs defaultPrefs() {
        return new WorkspacePrefs(
                ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP,
                ViewportMetricsCalculator.ScalePolicy.AUTO_FIT_UNTIL_INPUT,
                null,
                true,
                false,
                true,
                DEFAULT_SCROLLBACK_MAX_LINES,
                KeepaliveProfile.BALANCED,
                false);
    }

    private static WorkspacePrefs sanitizePrefs(WorkspacePrefs prefs) {
        if (prefs == null) {
            return defaultPrefs();
        }
        float sp = sanitizeBaseFontSp(prefs.baseFontSp());
        ViewportMetricsCalculator.ScalePolicy policy =
                (prefs.scalePolicy() != null)
                        ? prefs.scalePolicy()
                        : ViewportMetricsCalculator.ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        String activeId = sanitizeNullableId(prefs.lastActiveSessionId());
        int scrollback = sanitizeScrollbackLines(prefs.scrollbackMaxLines());
        KeepaliveProfile keepalive =
                (prefs.keepaliveProfile() != null)
                        ? prefs.keepaliveProfile()
                        : KeepaliveProfile.BALANCED;
        return new WorkspacePrefs(
                sp,
                policy,
                activeId,
                prefs.autoWatchEnabled(),
                prefs.notifPromptShownOnce(),
                prefs.autoFollowEnabled(),
                scrollback,
                keepalive,
                prefs.defaultRawInputMode());
    }

    static int sanitizeScrollbackLines(int lines) {
        if (lines <= 0) {
            return DEFAULT_SCROLLBACK_MAX_LINES;
        }
        return Math.max(MIN_SCROLLBACK_MAX_LINES, Math.min(MAX_SCROLLBACK_MAX_LINES, lines));
    }

    static float sanitizeBaseFontSp(float sp) {
        return ViewportMetricsCalculator.sanitizeBaseFontSp(sp);
    }

    static int sanitizeCols(int cols) {
        if (cols <= 0) {
            return DEFAULT_FALLBACK_COLS;
        }
        return ViewportMetricsCalculator.clampCols(cols);
    }

    static int sanitizeRows(int rows) {
        if (rows <= 0) {
            return DEFAULT_FALLBACK_ROWS;
        }
        return ViewportMetricsCalculator.clampRows(rows);
    }

    private static ViewportMetricsCalculator.ScalePolicy parseScalePolicy(String raw) {
        if (raw == null || raw.isEmpty()) {
            return ViewportMetricsCalculator.ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        }
        try {
            return ViewportMetricsCalculator.ScalePolicy.valueOf(raw.trim());
        } catch (IllegalArgumentException ex) {
            return ViewportMetricsCalculator.ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        }
    }

    static String sanitizeUtf16String(String s, int maxChars) {
        if (s == null) {
            return null;
        }
        int limit = (maxChars > 0) ? Math.min(s.length(), maxChars) : s.length();
        StringBuilder sb = new StringBuilder(limit);
        int i = 0;
        while (i < limit) {
            char c = s.charAt(i);
            if (c == '\0') {
                i++;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                    if (sb.length() + 2 <= Math.max(2, maxChars)) {
                        sb.append(c).append(s.charAt(i + 1));
                    }
                    i += 2;
                } else {
                    sb.append('\uFFFD');
                    i++;
                }
            } else if (Character.isLowSurrogate(c)) {
                sb.append('\uFFFD');
                i++;
            } else {
                sb.append(c);
                i++;
            }
        }
        return sb.toString();
    }

    private static String sanitizeNullableId(String id) {
        if (id == null) {
            return null;
        }
        String cleaned = sanitizeUtf16String(id, 128);
        String trimmed = cleaned != null ? cleaned.trim() : "";
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static String nonEmptyOr(String val, String fallback) {
        if (val == null) {
            return fallback;
        }
        String t = val.trim();
        return t.isEmpty() ? fallback : t;
    }

    private static byte[] clampTail(byte[] bytes, int maxBytes) {
        if (bytes == null || bytes.length == 0 || maxBytes <= 0) {
            return new byte[0];
        }
        if (bytes.length <= maxBytes) {
            return TerminalSessionModel.trimLeadingUtf8Continuations(bytes);
        }
        byte[] slice = new byte[maxBytes];
        System.arraycopy(bytes, bytes.length - maxBytes, slice, 0, maxBytes);
        return TerminalSessionModel.trimLeadingUtf8Continuations(slice);
    }

    private static byte[] decodeBase64StrictOrThrow(String b64, int maxBytes) {
        if (b64 == null || b64.isEmpty()) {
            return new byte[0];
        }
        byte[] decoded = Base64.getDecoder().decode(b64.trim());
        return clampTail(decoded, maxBytes);
    }

    private static boolean asBoolean(Object o, boolean fallback) {
        return (o instanceof Boolean b) ? b : fallback;
    }

    private static int asInt(Object o, int fallback) {
        if (o instanceof Number n) {
            double d = n.doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                return fallback;
            }
            if (d >= Integer.MAX_VALUE) {
                return Integer.MAX_VALUE;
            }
            if (d <= Integer.MIN_VALUE) {
                return Integer.MIN_VALUE;
            }
            return (int) d;
        }
        return fallback;
    }

    private static float asFloat(Object o, float fallback) {
        if (o instanceof Number n) {
            float f = n.floatValue();
            if (Float.isNaN(f) || Float.isInfinite(f)) {
                return fallback;
            }
            return f;
        }
        return fallback;
    }
}
