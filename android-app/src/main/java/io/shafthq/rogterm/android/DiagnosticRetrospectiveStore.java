package io.shafthq.rogterm.android;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import io.shafthq.rogterm.core.StrictJson;
import io.shafthq.rogterm.core.WsEnvelope;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Persistent zero-PII rolling diagnostic & retrospective store ({@code rogterm_diagnostics_v1.jsonl})
 * with {@link ApplicationExitInfo} history, latest {@code SERVER_HEALTH} telemetry snapshot, and
 * targeted {@code CACHE_RESTORE_IN_PROGRESS} poison-pill quarantine ({@code RETRO-CARBON-14}).
 *
 * <p>Never wipes {@code getCacheDir()}, {@code getCodeCacheDir()}, or {@code session_cache_v3.json}
 * on general runtime exceptions; quarantines {@code session_cache_v3.json} exclusively when an
 * uncaught crash occurs while cache deserialization/restoration is actively armed.
 */
public final class DiagnosticRetrospectiveStore {

    public static final String DIAGNOSTICS_FILENAME = "rogterm_diagnostics_v1.jsonl";
    public static final String CACHE_RESTORE_MARKER_FILENAME = "rogterm_cache_restore_armed.marker";
    public static final int MAX_ROLLING_ENTRIES = 200;
    private static final int MAX_MESSAGE_CHARS = 512;
    private static final int MAX_STACK_FRAMES = 8;
    private static final long MAX_DIAGNOSTICS_FILE_BYTES = 512L * 1024L;

    private static final Pattern EMAIL_PATTERN =
            Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern JWT_PATTERN =
            Pattern.compile("\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");
    private static final Pattern HOME_DIR_PATTERN =
            Pattern.compile("/" + "home/[^/\\s\"':]+");
    private static final Pattern USERS_DIR_PATTERN =
            Pattern.compile("/Users/[^/\\s\"':]+");
    private static final Pattern IPV4_PATTERN =
            Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern ENDPOINT_URL_PATTERN =
            Pattern.compile("\\b(?:wss|https|ws|http)://[^\\s\"')\\]]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern LONG_HEX_PATTERN =
            Pattern.compile("\\b[0-9a-fA-F]{32,}\\b");

    public record DiagnosticEntry(
            long timestampMs,
            String category,
            String summary,
            String detail) {}

    private static final AtomicBoolean CRASH_HANDLER_INSTALLED = new AtomicBoolean(false);
    private static volatile DiagnosticRetrospectiveStore singleton;
    private static volatile WsEnvelope.ServerHealthSnapshot latestServerHealth;
    private static volatile long latestServerHealthReceivedAtMs = 0L;

    private final File storageDir;
    private final File logFile;
    private final File restoreMarkerFile;
    private final Object lock = new Object();
    private Deque<DiagnosticEntry> memoryRing = null;

    public DiagnosticRetrospectiveStore(File storageDir) {
        this.storageDir = storageDir;
        this.logFile =
                (storageDir != null) ? new File(storageDir, DIAGNOSTICS_FILENAME) : null;
        this.restoreMarkerFile =
                (storageDir != null) ? new File(storageDir, CACHE_RESTORE_MARKER_FILENAME) : null;
    }

    public static DiagnosticRetrospectiveStore getInstance(Context context) {
        if (context == null) {
            return new DiagnosticRetrospectiveStore(null);
        }
        DiagnosticRetrospectiveStore cur = singleton;
        if (cur != null) {
            return cur;
        }
        synchronized (DiagnosticRetrospectiveStore.class) {
            if (singleton == null) {
                Context app = context.getApplicationContext();
                File dir = (app != null) ? app.getFilesDir() : context.getFilesDir();
                singleton = new DiagnosticRetrospectiveStore(dir);
            }
            return singleton;
        }
    }

    public static void recordEvent(Context context, String category, String summary) {
        recordEvent(context, category, summary, "");
    }

    public static void recordEvent(
            Context context, String category, String summary, String detail) {
        if (context == null) {
            return;
        }
        try {
            getInstance(context).appendEntry(System.currentTimeMillis(), category, summary, detail);
        } catch (Throwable ignored) {
        }
    }

    public static void updateLatestServerHealth(
            long timestampMs, WsEnvelope.ServerHealthSnapshot snapshot) {
        if (snapshot != null) {
            latestServerHealth = snapshot;
            latestServerHealthReceivedAtMs =
                    timestampMs > 0L ? timestampMs : System.currentTimeMillis();
        }
    }

    public static WsEnvelope.ServerHealthSnapshot latestServerHealth() {
        return latestServerHealth;
    }

    public static long latestServerHealthReceivedAtMs() {
        return latestServerHealthReceivedAtMs;
    }

    /**
     * Installs the process-wide non-destructive crash telemetry handler once.
     * Quarantines {@code session_cache_v3.json} strictly when {@link #isCacheRestoreArmed()} is true.
     */
    public static void installNonDestructiveCrashHandlerOnce(
            Context context, Supplier<TerminalSessionDiskCache> diskCacheSupplier) {
        if (context == null) {
            return;
        }
        final Context appContext = context.getApplicationContext();
        if (CRASH_HANDLER_INSTALLED.compareAndSet(false, true)) {
            final Thread.UncaughtExceptionHandler previousHandler =
                    Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler(
                    (thread, throwable) -> {
                        try {
                            DiagnosticRetrospectiveStore store = getInstance(appContext);
                            boolean restoreWasArmed = store.isCacheRestoreArmed();
                            store.recordThrowable(
                                    System.currentTimeMillis(),
                                    restoreWasArmed ? "cache_restore_crash" : "uncaught_crash",
                                    thread != null ? thread.getName() : "unknown",
                                    throwable);
                            if (restoreWasArmed) {
                                store.disarmCacheRestoreBreadcrumb();
                                TerminalSessionDiskCache cache =
                                        diskCacheSupplier != null ? diskCacheSupplier.get() : null;
                                quarantineSessionCacheOnly(appContext, cache);
                                store.appendEntry(
                                        System.currentTimeMillis(),
                                        "cache_quarantine",
                                        "Quarantined session_cache_v3.json after crash during cache restore",
                                        "");
                            }
                        } catch (Throwable ignored) {
                            // Never throw from UncaughtExceptionHandler.
                        } finally {
                            if (previousHandler != null) {
                                previousHandler.uncaughtException(thread, throwable);
                            }
                        }
                    });
        }
    }

    /**
     * Checks at startup whether a prior native/process crash occurred mid-cache-restore; if so,
     * quarantines {@code session_cache_v3.json} once and disarms the marker.
     */
    public boolean consumeInterruptedCacheRestoreOnStartup(
            Context context, TerminalSessionDiskCache cache) {
        if (!isCacheRestoreArmed()) {
            return false;
        }
        disarmCacheRestoreBreadcrumb();
        quarantineSessionCacheOnly(context, cache);
        appendEntry(
                System.currentTimeMillis(),
                "cache_quarantine",
                "Recovered from interrupted cache restore; quarantined session_cache_v3.json",
                "");
        return true;
    }

    private static void quarantineSessionCacheOnly(
            Context context, TerminalSessionDiskCache cache) {
        try {
            if (cache != null) {
                cache.clearNow();
            }
        } catch (Throwable ignored) {
        }
        if (context == null) {
            return;
        }
        try {
            File filesDir = context.getFilesDir();
            if (filesDir != null) {
                File f = new File(filesDir, "session_cache_v3.json");
                if (f.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
                File tmp = new File(filesDir, "session_cache_v3.json.tmp");
                if (tmp.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }
            }
        } catch (Throwable ignored) {
        }
    }

    public void armCacheRestoreBreadcrumb() {
        if (restoreMarkerFile == null) {
            return;
        }
        synchronized (lock) {
            try {
                File parent = restoreMarkerFile.getParentFile();
                if (parent != null && !parent.exists() && !parent.mkdirs()) {
                    return;
                }
                try (FileOutputStream fos = new FileOutputStream(restoreMarkerFile, false)) {
                    fos.write(
                            Long.toString(System.currentTimeMillis())
                                    .getBytes(StandardCharsets.US_ASCII));
                    fos.flush();
                    try {
                        fos.getFD().sync();
                    } catch (IOException ignored) {
                    }
                }
            } catch (IOException ignored) {
            }
        }
    }

    public void disarmCacheRestoreBreadcrumb() {
        if (restoreMarkerFile == null) {
            return;
        }
        synchronized (lock) {
            try {
                if (restoreMarkerFile.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    restoreMarkerFile.delete();
                }
            } catch (Throwable ignored) {
            }
        }
    }

    public boolean isCacheRestoreArmed() {
        synchronized (lock) {
            return restoreMarkerFile != null && restoreMarkerFile.isFile();
        }
    }

    public void recordThrowable(
            long timestampMs, String category, String threadName, Throwable throwable) {
        if (throwable == null) {
            return;
        }
        String summary =
                throwable.getClass().getSimpleName()
                        + " on thread "
                        + sanitizeZeroPii(threadName)
                        + ": "
                        + sanitizeZeroPii(throwable.getMessage());
        String detail = formatSanitizedStackSummary(throwable);
        appendEntry(timestampMs, category, summary, detail);
    }

    public void appendEntry(long timestampMs, String category, String summary, String detail) {
        long safeTs = timestampMs > 0L ? timestampMs : System.currentTimeMillis();
        String safeCat = clampLen(sanitizeCategory(category), 48);
        String safeSum = clampLen(sanitizeZeroPii(summary), MAX_MESSAGE_CHARS);
        String safeDet = clampLen(sanitizeZeroPii(detail), MAX_MESSAGE_CHARS * 2);
        DiagnosticEntry entry = new DiagnosticEntry(safeTs, safeCat, safeSum, safeDet);

        synchronized (lock) {
            ensureLoadedLocked();
            while (memoryRing.size() >= MAX_ROLLING_ENTRIES) {
                memoryRing.pollFirst();
            }
            memoryRing.addLast(entry);
            persistLocked();
        }
    }

    public List<DiagnosticEntry> snapshotEntries() {
        synchronized (lock) {
            ensureLoadedLocked();
            return Collections.unmodifiableList(new ArrayList<>(memoryRing));
        }
    }

    public void clearAll() {
        synchronized (lock) {
            memoryRing = new ArrayDeque<>();
            if (logFile != null && logFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                logFile.delete();
            }
            if (storageDir != null) {
                File tmp = new File(storageDir, DIAGNOSTICS_FILENAME + ".tmp");
                if (tmp.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }
            }
        }
    }

    public static String sanitizeZeroPii(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = raw.replace('\r', ' ').trim();
        s = JWT_PATTERN.matcher(s).replaceAll("<redacted-jwt>");
        s = EMAIL_PATTERN.matcher(s).replaceAll("<redacted-email>");
        s = ENDPOINT_URL_PATTERN.matcher(s).replaceAll("<redacted-url>");
        s = HOME_DIR_PATTERN.matcher(s).replaceAll("~");
        s = USERS_DIR_PATTERN.matcher(s).replaceAll("~");
        s = IPV4_PATTERN.matcher(s).replaceAll("<redacted-ip>");
        s = LONG_HEX_PATTERN.matcher(s).replaceAll("<redacted-hex>");
        return s;
    }

    private static String sanitizeCategory(String category) {
        if (category == null || category.trim().isEmpty()) {
            return "event";
        }
        String norm = category.trim().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(norm.length());
        for (int i = 0; i < norm.length(); i++) {
            char c = norm.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "event" : sb.toString();
    }

    private static String clampLen(String text, int maxChars) {
        if (text == null) {
            return "";
        }
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, Math.max(1, maxChars - 1)) + "…";
    }

    private static String formatSanitizedStackSummary(Throwable throwable) {
        StringBuilder sb = new StringBuilder(512);
        Throwable cur = throwable;
        int depth = 0;
        while (cur != null && depth < 3) {
            if (depth > 0) {
                sb.append(" | Caused by: ").append(cur.getClass().getSimpleName());
                String msg = sanitizeZeroPii(cur.getMessage());
                if (!msg.isEmpty()) {
                    sb.append(": ").append(clampLen(msg, 120));
                }
            }
            StackTraceElement[] frames = cur.getStackTrace();
            if (frames != null) {
                int limit = Math.min(MAX_STACK_FRAMES, frames.length);
                for (int i = 0; i < limit; i++) {
                    StackTraceElement f = frames[i];
                    if (f != null) {
                        sb.append(i == 0 && depth == 0 ? "at " : " <- ")
                                .append(f.getClassName())
                                .append('.')
                                .append(f.getMethodName())
                                .append(':')
                                .append(f.getLineNumber());
                    }
                }
            }
            cur = cur.getCause();
            depth++;
        }
        return sanitizeZeroPii(sb.toString());
    }

    public String buildRedactedDiagnosticReport(
            Context context, String transportSummary, long pingRttMs) {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("=== Chaos Pocket Terminal Diagnostics & Retrospectives ===\n");
        sb.append("Version: 3.5.0 · Android API ").append(Build.VERSION.SDK_INT).append('\n');
        sb.append("Transport: ")
                .append(
                        transportSummary != null && !transportSummary.isEmpty()
                                ? sanitizeZeroPii(transportSummary)
                                : "Disconnected");
        if (pingRttMs >= 0L) {
            sb.append(" · RTT ").append(pingRttMs).append(" ms");
        }
        sb.append("\n\n");

        WsEnvelope.ServerHealthSnapshot health = latestServerHealth;
        sb.append("--- Workstation Daemon Health ---\n");
        if (health != null) {
            sb.append("Daemon: ")
                    .append(sanitizeZeroPii(health.daemonVersion()))
                    .append(" · Mode: ")
                    .append(sanitizeZeroPii(health.transportMode()))
                    .append(" · Uptime: ")
                    .append(health.uptimeMs() / 1000L)
                    .append("s\n");
            sb.append("Clients: ")
                    .append(health.activeClientCount())
                    .append(" · Sessions: ")
                    .append(health.activeSessionsCount())
                    .append(" active / ")
                    .append(health.retainedExitedSessionsCount())
                    .append(" retained\n");
            sb.append("JVM Heap: ")
                    .append(health.jvmHeapUsedBytes() / (1024L * 1024L))
                    .append(" / ")
                    .append(health.jvmHeapMaxBytes() / (1024L * 1024L))
                    .append(" MiB · Dropped: ")
                    .append(health.droppedOutputBytes())
                    .append(" B · Evicted chunks: ")
                    .append(health.evictedChunkCount())
                    .append('\n');
            sb.append("Tunnel alive: ")
                    .append(health.cloudflaredAlive())
                    .append(" · Beacon: ")
                    .append(sanitizeZeroPii(health.lastBeaconStatus()))
                    .append(" · JWKS age: ")
                    .append(health.oidcJwksCacheAgeSec())
                    .append("s\n");
            List<String> srvEvents = health.recentEvents();
            if (srvEvents != null && !srvEvents.isEmpty()) {
                int maxSrv = Math.min(10, srvEvents.size());
                for (int i = 0; i < maxSrv; i++) {
                    sb.append("  • ").append(sanitizeZeroPii(srvEvents.get(i))).append('\n');
                }
            }
        } else {
            sb.append("(No live SERVER_HEALTH snapshot received yet)\n");
        }
        sb.append('\n');

        if (context != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Api30ExitInfoHelper.appendHistoricalExits(context, sb);
        }

        List<DiagnosticEntry> entries = snapshotEntries();
        sb.append("--- On-Device Rolling Events (")
                .append(entries.size())
                .append(" / ")
                .append(MAX_ROLLING_ENTRIES)
                .append(") ---\n");
        if (entries.isEmpty()) {
            sb.append("(No diagnostic events recorded)\n");
        } else {
            for (int i = entries.size() - 1; i >= 0; i--) {
                DiagnosticEntry e = entries.get(i);
                sb.append('[')
                        .append(e.timestampMs())
                        .append("] ")
                        .append(e.category())
                        .append(": ")
                        .append(e.summary());
                if (e.detail() != null && !e.detail().isEmpty()) {
                    sb.append("\n    ").append(e.detail());
                }
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.R)
    private static final class Api30ExitInfoHelper {
        static void appendHistoricalExits(Context context, StringBuilder sb) {
            try {
                ActivityManager am =
                        (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
                if (am == null) {
                    return;
                }
                List<ApplicationExitInfo> exits =
                        am.getHistoricalProcessExitReasons(context.getPackageName(), 0, 5);
                sb.append("--- OS Process Exits (").append(exits.size()).append(") ---\n");
                for (int i = 0; i < exits.size(); i++) {
                    ApplicationExitInfo info = exits.get(i);
                    sb.append('#')
                            .append(i + 1)
                            .append(" ts=")
                            .append(info.getTimestamp())
                            .append(" reason=")
                            .append(info.getReason())
                            .append(" status=")
                            .append(info.getStatus())
                            .append(" importance=")
                            .append(info.getImportance())
                            .append(" desc=")
                            .append(sanitizeZeroPii(info.getDescription()))
                            .append('\n');
                }
                sb.append('\n');
            } catch (Throwable ignored) {
            }
        }
    }

    private void ensureLoadedLocked() {
        if (memoryRing != null) {
            return;
        }
        memoryRing = new ArrayDeque<>();
        if (logFile == null || !logFile.isFile()) {
            return;
        }
        long len = logFile.length();
        if (len <= 0L || len > MAX_DIAGNOSTICS_FILE_BYTES) {
            return;
        }
        try {
            List<String> lines = Files.readAllLines(logFile.toPath(), StandardCharsets.UTF_8);
            for (String line : lines) {
                if (line == null || line.trim().isEmpty()) {
                    continue;
                }
                try {
                    Map<String, Object> obj = StrictJson.parseObject(line, 8192, 8);
                    long ts = StrictJson.optLongOrDefault(obj, "ts", 0L);
                    String cat = StrictJson.optString(obj, "cat");
                    String sum = StrictJson.optString(obj, "sum");
                    String det = StrictJson.optString(obj, "det");
                    while (memoryRing.size() >= MAX_ROLLING_ENTRIES) {
                        memoryRing.pollFirst();
                    }
                    memoryRing.addLast(
                            new DiagnosticEntry(
                                    ts,
                                    sanitizeCategory(cat),
                                    sanitizeZeroPii(sum),
                                    sanitizeZeroPii(det)));
                } catch (RuntimeException ignoredMalformedLine) {
                    // Fault-isolated JSONL loading: skip single truncated/corrupt line only.
                }
            }
        } catch (IOException ignored) {
        }
    }

    private void persistLocked() {
        if (logFile == null || memoryRing == null) {
            return;
        }
        File parent = logFile.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return;
        }
        StringBuilder sb = new StringBuilder(memoryRing.size() * 128);
        for (DiagnosticEntry e : memoryRing) {
            sb.append("{\"ts\":").append(e.timestampMs()).append(",\"cat\":");
            StrictJson.appendEscapedString(sb, e.category());
            sb.append(",\"sum\":");
            StrictJson.appendEscapedString(sb, e.summary());
            if (e.detail() != null && !e.detail().isEmpty()) {
                sb.append(",\"det\":");
                StrictJson.appendEscapedString(sb, e.detail());
            }
            sb.append("}\n");
        }
        byte[] utf8 = sb.toString().getBytes(StandardCharsets.UTF_8);
        File tmpFile = new File(parent, logFile.getName() + ".tmp");
        try {
            try (FileOutputStream fos = new FileOutputStream(tmpFile, false)) {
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
                        logFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicUnsupported) {
                Files.move(
                        tmpFile.toPath(),
                        logFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ignored) {
            if (tmpFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmpFile.delete();
            }
        }
    }
}
