package io.shafthq.rogterm.android;

import android.content.Context;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Atomic app-private disk snapshot cache ({@code session_cache_v3.json}) persisting
 * {@link WorkspacePrefs} and up to 12 {@link CachedSessionEntry} snapshots ({@code <= 64 KiB}
 * raw ANSI tail each) with strict geometry and font-size bounds sanitization.
 */
public final class TerminalSessionDiskCache {

    public record WorkspacePrefs(
            float baseFontSp,
            ViewportMetricsCalculator.ScalePolicy scalePolicy,
            String lastActiveSessionId,
            boolean autoWatchEnabled,
            boolean notifPromptShownOnce,
            boolean autoFollowEnabled) {

        public WorkspacePrefs(
                float baseFontSp,
                ViewportMetricsCalculator.ScalePolicy scalePolicy,
                String lastActiveSessionId) {
            this(baseFontSp, scalePolicy, lastActiveSessionId, true, false, true);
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
                    true);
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
            byte[] rawAnsiTail) {}

    private static final String CACHE_FILE_NAME = "session_cache_v3.json";
    private static final int MAX_SESSIONS = 12;
    private static final int MAX_RAW_ANSI_TAIL_BYTES = 64 * 1024;
    private static final long MAX_CACHE_FILE_BYTES = 4L * 1024L * 1024L;
    private static final int DEFAULT_FALLBACK_COLS = 80;
    private static final int DEFAULT_FALLBACK_ROWS = 24;
    private static final int MIN_COLS = 20;
    private static final int MAX_COLS = 240;
    private static final int MIN_ROWS = 6;
    private static final int MAX_ROWS = 120;

    private record PendingSnapshot(long seq, WorkspacePrefs prefs, List<CachedSessionEntry> entries) {}

    private final File cacheFile;
    private final Object ioLock = new Object();
    private final AtomicLong generationSeq = new AtomicLong(0L);
    private long lastWrittenSeq = -1L;
    private final AtomicReference<PendingSnapshot> pendingAsync = new AtomicReference<>();
    private final AtomicBoolean asyncDrainScheduled = new AtomicBoolean(false);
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

    public WorkspacePrefs loadPrefs() {
        try {
            Map<String, Object> root = readRootObject();
            if (root == null) {
                return defaultPrefs();
            }
            Object rawFontObj = root.get("baseFontSp");
            if (rawFontObj != null && !(rawFontObj instanceof Number)) {
                clearNow();
                return defaultPrefs();
            }
            float rawSp =
                    asFloat(rawFontObj, ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP);
            float safeSp = sanitizeBaseFontSp(rawSp);
            ViewportMetricsCalculator.ScalePolicy policy =
                    parseScalePolicy(asString(root.get("scalePolicy"), null));
            String lastActive =
                    sanitizeNullableId(asString(root.get("lastActiveSessionId"), null));
            boolean autoWatch = asBoolean(root.get("autoWatchEnabled"), true);
            boolean notifPromptShown = asBoolean(root.get("notifPromptShownOnce"), false);
            boolean autoFollow = asBoolean(root.get("autoFollowEnabled"), true);
            return new WorkspacePrefs(
                    safeSp, policy, lastActive, autoWatch, notifPromptShown, autoFollow);
        } catch (Throwable corruptPrefsEx) {
            clearNow();
            return defaultPrefs();
        }
    }

    /**
     * Synchronously purges {@code session_cache_v3.json} and any staging {@code .tmp} file,
     * dropping queued async writes so corrupted state can never be replayed on next launch.
     */
    public void clearNow() {
        long seq = generationSeq.incrementAndGet();
        pendingAsync.set(null);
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
        synchronized (ioLock) {
            if (seq < lastWrittenSeq) {
                return;
            }
            List<CachedSessionEntry> existingSessions = loadSessionsLocked();
            writeSnapshotLocked(sanitizedPrefs, existingSessions);
            lastWrittenSeq = seq;
        }
    }

    public void savePrefsAsync(WorkspacePrefs prefs) {
        if (diskExecutor.isShutdown()) {
            return;
        }
        final WorkspacePrefs sanitizedPrefs = sanitizePrefs(prefs);
        try {
            diskExecutor.execute(
                    () -> {
                        try {
                            savePrefs(sanitizedPrefs);
                        } catch (Throwable ignored) {
                        }
                    });
        } catch (RejectedExecutionException ignored) {
        }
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
            if (seq < lastWrittenSeq) {
                return;
            }
            WorkspacePrefs effectivePrefs =
                    (prefs != null) ? sanitizePrefs(prefs) : loadPrefs();
            writeSnapshotLocked(effectivePrefs, entries);
            lastWrittenSeq = seq;
            ioLock.notifyAll();
        }
    }

    /**
     * ADV2-AND-02: Waits up to {@code maxWaitMs} for any in-flight {@link #saveSessionsAsync}
     * daemon-thread write + {@code fsync()} to complete without re-serializing duplicate state.
     */
    public boolean awaitPendingAsyncFlush(long maxWaitMs) {
        if (!asyncDrainScheduled.get() && pendingAsync.get() == null) {
            return true;
        }
        long safeWaitMs = Math.max(0L, maxWaitMs);
        long deadlineNanos = System.nanoTime() + (safeWaitMs * 1_000_000L);
        synchronized (ioLock) {
            while (asyncDrainScheduled.get() || pendingAsync.get() != null) {
                long remainingNanos = deadlineNanos - System.nanoTime();
                if (remainingNanos <= 0L) {
                    return !asyncDrainScheduled.get() && pendingAsync.get() == null;
                }
                long waitMs = remainingNanos / 1_000_000L;
                int waitNanos = (int) (remainingNanos % 1_000_000L);
                try {
                    ioLock.wait(waitMs, waitNanos);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return !asyncDrainScheduled.get() && pendingAsync.get() == null;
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
                    if (next.seq() < lastWrittenSeq) {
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
            // Never terminate disk cache worker thread on unexpected runtime/filesystem failure.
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
                            nonEmptyOr(m.title(), "rog-shell"),
                            nonEmptyOr(m.backend(), "PTY"),
                            nonEmptyOr(m.cwd(), "~"),
                            nonEmptyOr(m.shell(), "/bin/bash"),
                            m.running(),
                            m.exitCode(),
                            sanitizeCols(m.serverCols()),
                            sanitizeRows(m.serverRows()),
                            tail != null ? tail : new byte[0]));
        }
        return result;
    }

    private List<CachedSessionEntry> loadSessionsLocked() {
        try {
            Map<String, Object> root = readRootObject();
            if (root == null) {
                return Collections.emptyList();
            }
            Object rawFontObj = root.get("baseFontSp");
            if (rawFontObj != null && !(rawFontObj instanceof Number)) {
                deleteCacheFilesLocked();
                return Collections.emptyList();
            }
            Object rawList = root.get("sessions");
            if (rawList == null) {
                return Collections.emptyList();
            }
            if (!(rawList instanceof List<?> list)) {
                deleteCacheFilesLocked();
                return Collections.emptyList();
            }
            if (list.isEmpty()) {
                return Collections.emptyList();
            }
            List<CachedSessionEntry> out = new ArrayList<>(Math.min(MAX_SESSIONS, list.size()));
            for (Object elem : list) {
                if (out.size() >= MAX_SESSIONS) {
                    break;
                }
                if (!(elem instanceof Map<?, ?> item)) {
                    deleteCacheFilesLocked();
                    return Collections.emptyList();
                }
                Object rawColsObj = item.get("serverCols");
                Object rawRowsObj = item.get("serverRows");
                if ((rawColsObj != null && !(rawColsObj instanceof Number))
                        || (rawRowsObj != null && !(rawRowsObj instanceof Number))) {
                    deleteCacheFilesLocked();
                    return Collections.emptyList();
                }
                String id =
                        sanitizeUtf16String(asString(item.get("sessionId"), ""), 128).trim();
                if (id.isEmpty()) {
                    continue;
                }
                String title =
                        nonEmptyOr(
                                sanitizeUtf16String(asString(item.get("title"), null), 256),
                                "rog-shell");
                String backend =
                        nonEmptyOr(
                                sanitizeUtf16String(asString(item.get("backend"), null), 64),
                                "PTY");
                String cwd =
                        nonEmptyOr(
                                sanitizeUtf16String(asString(item.get("cwd"), null), 1024),
                                "~");
                String shell =
                        nonEmptyOr(
                                sanitizeUtf16String(asString(item.get("shell"), null), 256),
                                "/bin/bash");
                boolean running = asBoolean(item.get("running"), true);
                int exitCode = asInt(item.get("exitCode"), 0);
                int cols = sanitizeCols(asInt(rawColsObj, DEFAULT_FALLBACK_COLS));
                int rows = sanitizeRows(asInt(rawRowsObj, DEFAULT_FALLBACK_ROWS));
                Object rawB64Obj = item.get("ansiTailBase64");
                if (rawB64Obj != null && !(rawB64Obj instanceof String)) {
                    deleteCacheFilesLocked();
                    return Collections.emptyList();
                }
                String b64 = (rawB64Obj instanceof String s) ? s : "";
                byte[] tail = decodeBase64StrictOrThrow(b64, MAX_RAW_ANSI_TAIL_BYTES);
                out.add(
                        new CachedSessionEntry(
                                id, title, backend, cwd, shell, running, exitCode, cols, rows, tail));
            }
            return Collections.unmodifiableList(out);
        } catch (Throwable corruptEx) {
            deleteCacheFilesLocked();
            return Collections.emptyList();
        }
    }

    private void writeSnapshotLocked(
            WorkspacePrefs prefs, List<CachedSessionEntry> entries) {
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
                    // Best-effort fsync on filesystems that support FD sync.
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
            // Preserve prior valid cache file if disk write fails.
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
                MiniJsonParser parser = new MiniJsonParser(text);
                Object parsed = parser.parseRootValue();
                if (parsed instanceof Map<?, ?> map) {
                    Map<String, Object> typed = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> e : map.entrySet()) {
                        if (e.getKey() instanceof String k) {
                            typed.put(k, e.getValue());
                        }
                    }
                    return typed;
                }
                deleteCacheFilesLocked();
                return null;
            } catch (Throwable corruptFileEx) {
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
            appendJsonString(sb, nonEmptyOr(e.title(), "rog-shell"));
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
        String value = sanitizeUtf16String(rawValue, 4096);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static WorkspacePrefs defaultPrefs() {
        return new WorkspacePrefs(
                ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP,
                ViewportMetricsCalculator.ScalePolicy.AUTO_FIT_UNTIL_INPUT,
                null,
                true,
                false,
                true);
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
        return new WorkspacePrefs(
                sp,
                policy,
                activeId,
                prefs.autoWatchEnabled(),
                prefs.notifPromptShownOnce(),
                prefs.autoFollowEnabled());
    }

    static float sanitizeBaseFontSp(float sp) {
        if (Float.isNaN(sp) || Float.isInfinite(sp) || sp <= 0f) {
            return ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
        }
        return Math.max(
                ViewportMetricsCalculator.MIN_BASE_FONT_SP,
                Math.min(ViewportMetricsCalculator.MAX_FONT_SP, sp));
    }

    static int sanitizeCols(int cols) {
        if (cols <= 0) {
            return DEFAULT_FALLBACK_COLS;
        }
        return Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
    }

    static int sanitizeRows(int rows) {
        if (rows <= 0) {
            return DEFAULT_FALLBACK_ROWS;
        }
        return Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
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

    private static String asString(Object o, String fallback) {
        return (o instanceof String s) ? s : fallback;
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

    /**
     * Minimal zero-dependency RFC-8259 JSON parser supporting objects, arrays, strings, numbers,
     * booleans, and null without relying on Android framework {@code org.json} stubs.
     */
    private static final class MiniJsonParser {
        private static final int MAX_JSON_DEPTH = 16;

        private final String src;
        private int pos = 0;

        MiniJsonParser(String src) {
            this.src = (src != null) ? src : "";
        }

        Object parseRootValue() {
            Object val = parseValue(0);
            skipWs();
            if (pos != src.length()) {
                throw new IllegalArgumentException("Unexpected trailing JSON data at " + pos);
            }
            return val;
        }

        private Object parseValue(int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new IllegalArgumentException(
                        "JSON nesting depth exceeds MAX_JSON_DEPTH (" + MAX_JSON_DEPTH + ")");
            }
            skipWs();
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected EOF");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObject(depth + 1);
                case '[' -> parseArray(depth + 1);
                case '"' -> parseString();
                case 't', 'f' -> parseBoolean();
                case 'n' -> parseNull();
                default -> parseNumber();
            };
        }

        private Map<String, Object> parseObject(int depth) {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < src.length() && src.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (pos < src.length()) {
                skipWs();
                String key = parseString();
                skipWs();
                expect(':');
                Object val = parseValue(depth);
                map.put(key, val);
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                } else {
                    expect('}');
                    break;
                }
            }
            return map;
        }

        private List<Object> parseArray(int depth) {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < src.length() && src.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (pos < src.length()) {
                list.add(parseValue(depth));
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                } else {
                    expect(']');
                    break;
                }
            }
            return list;
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > src.length()) {
                                throw new IllegalArgumentException("Short unicode escape");
                            }
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            sb.append((char) Integer.parseInt(hex, 16));
                        }
                        default -> throw new IllegalArgumentException("Invalid escape: " + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        private Boolean parseBoolean() {
            if (src.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (src.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            throw new IllegalArgumentException("Invalid boolean");
        }

        private Object parseNull() {
            if (src.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw new IllegalArgumentException("Invalid null");
        }

        private Number parseNumber() {
            int start = pos;
            if (pos < src.length() && (src.charAt(pos) == '-' || src.charAt(pos) == '+')) {
                pos++;
            }
            boolean isFloat = false;
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c >= '0' && c <= '9') {
                    pos++;
                } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    isFloat = true;
                    pos++;
                } else {
                    break;
                }
            }
            String token = src.substring(start, pos);
            return isFloat ? Double.valueOf(token) : Long.valueOf(token);
        }

        private void skipWs() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at " + pos);
            }
            pos++;
        }
    }
}
