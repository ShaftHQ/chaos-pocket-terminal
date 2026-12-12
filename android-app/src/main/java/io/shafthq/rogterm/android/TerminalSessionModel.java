package io.shafthq.rogterm.android;

import android.os.SystemClock;
import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.BottomLockStateMachine;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Thread-safe session metadata, byte-offset {@code outputWatermark}, and ANSI scrollback buffer
 * model for a remote Chaos Pocket Terminal tab.
 */
public final class TerminalSessionModel {

    private static final int DEFAULT_COLS = 80;
    private static final int DEFAULT_ROWS = 24;
    private static final int MAX_SCROLLBACK_LINES = 20_000;
    private static final int RAW_ANSI_TAIL_CAPACITY = 64 * 1024;
    private static final long REPLAY_IN_PROGRESS_MAX_NS = 1_800_000_000L;

    public static final String STATE_IDLE = "IDLE";
    public static final String STATE_WORKING = "WORKING";
    public static final String STATE_NEEDS_INPUT = "NEEDS_INPUT";
    public static final String STATE_TASK_FINISHED = "TASK_FINISHED";

    private static volatile int configuredScrollbackLines = MAX_SCROLLBACK_LINES;

    public static void setConfiguredScrollbackLines(int maxLines) {
        configuredScrollbackLines =
                TerminalSessionDiskCache.sanitizeScrollbackLines(maxLines);
    }

    public static int configuredScrollbackLines() {
        return configuredScrollbackLines;
    }

    private final String sessionId;
    private final AnsiTerminalBuffer buffer;
    private volatile String title;
    private volatile String backend;
    private volatile String cwd;
    private volatile String shell;
    private volatile boolean running;
    private volatile int exitCode;
    private volatile boolean partialReplay;
    private volatile boolean customTitleLocked = false;
    private volatile long outputWatermark = 0L;
    private volatile String activityState = STATE_IDLE;
    private volatile String activeCommand = "";
    private volatile int serverCols;
    private volatile int serverRows;
    private int desktopBaselineCols = 80;
    private int desktopBaselineRows = 24;
    private volatile boolean cachedOfflineSnapshot = false;
    private volatile boolean mobilePtySynced = false;
    private long lastReplayGeneration = -1L;
    private volatile boolean replayInProgress = false;
    private volatile long replayStartedNanos = 0L;
    private volatile boolean fullHistoryRequested = false;
    private volatile boolean pendingExplicitAttachReset = false;
    private boolean activeReplayStreamOpen = false;
    private boolean preResetForNextReplayStream = false;
    private final AtomicBoolean cacheInvalidationPending = new AtomicBoolean(false);
    private final BottomLockStateMachine bottomLock =
            new BottomLockStateMachine(TerminalSessionModel::monotonicUptimeMillis);
    private long lastObservedCommittedLines = -1L;

    private final Object rawTailLock = new Object();
    private final byte[] rawTailRing = new byte[RAW_ANSI_TAIL_CAPACITY];
    private int rawTailWritePos = 0;
    private int rawTailSize = 0;

    public TerminalSessionModel(
            String sessionId,
            String title,
            String backend,
            String cwd,
            String shell,
            boolean running,
            int exitCode,
            boolean partialReplay) {
        this(
                sessionId,
                title,
                backend,
                cwd,
                shell,
                running,
                exitCode,
                partialReplay,
                DEFAULT_COLS,
                DEFAULT_ROWS);
    }

    public TerminalSessionModel(
            String sessionId,
            String title,
            String backend,
            String cwd,
            String shell,
            boolean running,
            int exitCode,
            boolean partialReplay,
            int initialCols,
            int initialRows) {
        this.sessionId = sessionId;
        this.title =
                (title == null || title.trim().isEmpty()) ? "chaos-shell" : title.trim();
        this.backend = (backend == null || backend.trim().isEmpty()) ? "PTY" : backend.trim();
        this.cwd = (cwd == null || cwd.trim().isEmpty()) ? "~" : cwd.trim();
        this.shell = (shell == null || shell.trim().isEmpty()) ? "/bin/bash" : shell.trim();
        this.running = running;
        this.exitCode = exitCode;
        this.partialReplay = partialReplay;
        int safeCols =
                initialCols > 0
                        ? ViewportMetricsCalculator.clampCols(initialCols)
                        : DEFAULT_COLS;
        int safeRows =
                initialRows > 0
                        ? ViewportMetricsCalculator.clampRows(initialRows)
                        : DEFAULT_ROWS;
        this.serverCols = safeCols;
        this.serverRows = safeRows;
        this.desktopBaselineCols = safeCols;
        this.desktopBaselineRows = safeRows;
        this.buffer =
                new AnsiTerminalBuffer(safeCols, safeRows, configuredScrollbackLines);
    }

    public String sessionId() {
        return sessionId;
    }

    private static long monotonicUptimeMillis() {
        try {
            long up = SystemClock.uptimeMillis();
            if (up > 0L) {
                return up;
            }
        } catch (Throwable ignored) {
            // Pure JVM tests against stubbed android.jar fall back to System.nanoTime
        }
        return System.nanoTime() / 1_000_000L;
    }

    public AnsiTerminalBuffer buffer() {
        return buffer;
    }

    public BottomLockStateMachine bottomLock() {
        return bottomLock;
    }

    public long outputWatermark() {
        return outputWatermark;
    }

    public synchronized void updateOutputWatermark(long nextWatermark) {
        if (nextWatermark >= 0L) {
            this.outputWatermark = nextWatermark;
        }
    }

    public boolean isCustomTitleLocked() {
        return customTitleLocked;
    }

    public void setCustomTitleLocked(boolean locked) {
        this.customTitleLocked = locked;
    }

    public void setCustomTitleLocal(String newTitle) {
        if (newTitle != null && !newTitle.trim().isEmpty()) {
            this.title = newTitle.trim();
            this.customTitleLocked = true;
        } else {
            this.customTitleLocked = false;
        }
    }

    public synchronized int consumeNewlyCommittedPrimaryLines() {
        long cur = this.buffer.committedPrimaryLinesCounter();
        if (isReplayInProgress()
                || this.pendingExplicitAttachReset
                || this.buffer.isInAltScreen()
                || this.lastObservedCommittedLines < 0L
                || cur < this.lastObservedCommittedLines) {
            this.lastObservedCommittedLines = cur;
            return 0;
        }
        long delta = cur - this.lastObservedCommittedLines;
        this.lastObservedCommittedLines = cur;
        if (delta <= 0L) {
            return 0;
        }
        return (int) Math.min((long) Integer.MAX_VALUE, delta);
    }

    public String title() {
        return title;
    }

    /**
     * ADV2-05: Combines distinct server tab ordinal/title with live {@code OSC 0/2}
     * {@link AnsiTerminalBuffer#latestTitle()} when set by TUIs/shells.
     */
    public String displayTitle() {
        String base = this.title;
        if (this.customTitleLocked) {
            return base;
        }
        String osc = buffer.latestTitle();
        if (osc == null) {
            return base;
        }
        String cleanOsc = osc.trim();
        if (cleanOsc.isEmpty() || cleanOsc.equals(base)) {
            return base;
        }
        if (base.startsWith("desk #")) {
            int dot = base.indexOf('·');
            String prefix = (dot > 0) ? base.substring(0, dot).trim() : base;
            return prefix + " · " + cleanOsc;
        }
        return cleanOsc;
    }

    public boolean isDesktopSharedSession() {
        String b = this.backend;
        return "desk".equalsIgnoreCase(b)
                || "tmux".equalsIgnoreCase(b)
                || "headed".equalsIgnoreCase(b);
    }

    public boolean isCachedOfflineSnapshot() {
        return cachedOfflineSnapshot;
    }

    public void setCachedOfflineSnapshot(boolean cached) {
        this.cachedOfflineSnapshot = cached;
    }

    public boolean isMobilePtySynced() {
        return mobilePtySynced;
    }

    public void setMobilePtySynced(boolean synced) {
        this.mobilePtySynced = synced;
    }

    static byte[] trimLeadingUtf8Continuations(byte[] data) {
        if (data == null || data.length == 0) {
            return new byte[0];
        }
        int off = 0;
        int maxSkip = Math.min(3, data.length);
        while (off < maxSkip && (data[off] & 0xC0) == 0x80) {
            off++;
        }
        if (off == 0) {
            return data;
        }
        if (off >= data.length) {
            return new byte[0];
        }
        byte[] trimmed = new byte[data.length - off];
        System.arraycopy(data, off, trimmed, 0, trimmed.length);
        return trimmed;
    }

    void seedCachedRawAnsiTail(byte[] rawTail) {
        if (rawTail == null || rawTail.length == 0) {
            return;
        }
        byte[] cleanTail = trimLeadingUtf8Continuations(rawTail);
        if (cleanTail.length == 0) {
            return;
        }
        appendRawTailBytes(cleanTail, 0, cleanTail.length);
        this.buffer.feedBytes(cleanTail);
        this.buffer.endSynchronizedOutputIfActive();
        synchronized (this) {
            this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
        }
        this.cacheInvalidationPending.set(true);
    }

    public byte[] snapshotRecentRawAnsiTail(int maxBytes) {
        if (maxBytes <= 0) {
            return new byte[0];
        }
        int cap = Math.min(maxBytes, RAW_ANSI_TAIL_CAPACITY);
        synchronized (rawTailLock) {
            if (rawTailSize > 0) {
                int take = Math.min(cap, rawTailSize);
                byte[] out = new byte[take];
                int start =
                        (rawTailWritePos - take + RAW_ANSI_TAIL_CAPACITY) % RAW_ANSI_TAIL_CAPACITY;
                int first = Math.min(take, RAW_ANSI_TAIL_CAPACITY - start);
                System.arraycopy(rawTailRing, start, out, 0, first);
                if (take > first) {
                    System.arraycopy(rawTailRing, 0, out, first, take - first);
                }
                return trimLeadingUtf8Continuations(out);
            }
        }
        String plain = this.buffer.snapshotPlainText();
        if (plain.isEmpty()) {
            return new byte[0];
        }
        byte[] fallback = plain.replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8);
        if (fallback.length <= cap) {
            return trimLeadingUtf8Continuations(fallback);
        }
        byte[] tail = new byte[cap];
        System.arraycopy(fallback, fallback.length - cap, tail, 0, cap);
        return trimLeadingUtf8Continuations(tail);
    }

    private void appendRawTailBytes(byte[] data, int offset, int length) {
        if (data == null || length <= 0) {
            return;
        }
        synchronized (rawTailLock) {
            if (length >= RAW_ANSI_TAIL_CAPACITY) {
                System.arraycopy(
                        data,
                        offset + length - RAW_ANSI_TAIL_CAPACITY,
                        rawTailRing,
                        0,
                        RAW_ANSI_TAIL_CAPACITY);
                rawTailWritePos = 0;
                rawTailSize = RAW_ANSI_TAIL_CAPACITY;
                return;
            }
            int first = Math.min(length, RAW_ANSI_TAIL_CAPACITY - rawTailWritePos);
            System.arraycopy(data, offset, rawTailRing, rawTailWritePos, first);
            if (length > first) {
                System.arraycopy(data, offset + first, rawTailRing, 0, length - first);
            }
            rawTailWritePos = (rawTailWritePos + length) % RAW_ANSI_TAIL_CAPACITY;
            rawTailSize = Math.min(RAW_ANSI_TAIL_CAPACITY, rawTailSize + length);
        }
    }

    private void clearRawTail() {
        synchronized (rawTailLock) {
            rawTailWritePos = 0;
            rawTailSize = 0;
        }
    }

    /**
     * Updates session metadata from server {@code SESSION_LIST} / {@code SESSION_UPDATED}.
     * Non-sticky {@code partialReplay} assignment allows full attach or watermark catch-up to clear
     * the partial banner once complete.
     */
    public void updateMetadata(
            String title,
            String backend,
            String cwd,
            String shell,
            boolean running,
            int exitCode,
            boolean partialReplay) {
        if (title != null && !title.trim().isEmpty()) {
            this.title = title.trim();
        }
        if (backend != null && !backend.trim().isEmpty()) {
            this.backend = backend.trim();
        }
        if (cwd != null && !cwd.trim().isEmpty()) {
            this.cwd = cwd.trim();
        }
        if (shell != null && !shell.trim().isEmpty()) {
            this.shell = shell.trim();
        }
        this.running = running;
        this.exitCode = exitCode;
        this.partialReplay = partialReplay;
    }

    public synchronized void updateServerGeometry(int cols, int rows) {
        if (cols > 0) {
            int safeCols = ViewportMetricsCalculator.clampCols(cols);
            this.serverCols = safeCols;
            if (!this.mobilePtySynced) {
                this.desktopBaselineCols = safeCols;
            }
        }
        if (rows > 0) {
            int safeRows = ViewportMetricsCalculator.clampRows(rows);
            this.serverRows = safeRows;
            if (!this.mobilePtySynced) {
                this.desktopBaselineRows = safeRows;
            }
        }
        int targetCols = this.serverCols;
        int targetRows = this.serverRows;
        if (!isReplayInProgress()
                && !this.mobilePtySynced
                && targetCols > 0
                && targetRows > 0
                && (this.buffer.cols() != targetCols || this.buffer.rows() != targetRows)) {
            this.buffer.resize(targetCols, targetRows);
            this.cacheInvalidationPending.set(true);
        }
    }

    public synchronized int desktopBaselineCols() {
        return desktopBaselineCols;
    }

    public synchronized int desktopBaselineRows() {
        return desktopBaselineRows;
    }

    public synchronized void restoreServerGeometryToDesktopBaseline() {
        if (this.desktopBaselineCols > 0) {
            this.serverCols = this.desktopBaselineCols;
        }
        if (this.desktopBaselineRows > 0) {
            this.serverRows = this.desktopBaselineRows;
        }
        int targetCols = this.serverCols;
        int targetRows = this.serverRows;
        if (!isReplayInProgress()
                && !this.mobilePtySynced
                && targetCols > 0
                && targetRows > 0
                && (this.buffer.cols() != targetCols || this.buffer.rows() != targetRows)) {
            this.buffer.resize(targetCols, targetRows);
            this.cacheInvalidationPending.set(true);
        }
    }

    public int serverCols() {
        return serverCols;
    }

    public int serverRows() {
        return serverRows;
    }

    /**
     * Cleans up transient attach/replay flags on socket disconnect so an interrupted
     * {@code SESSION_ATTACH} never leaves {@code pendingExplicitAttachReset} permanently armed.
     */
    public synchronized void onTransportDisconnected() {
        this.pendingExplicitAttachReset = false;
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        this.replayInProgress = false;
    }

    public synchronized boolean prepareForReplayGeneration(long generation) {
        if (this.lastReplayGeneration == generation) {
            this.replayInProgress = true;
            this.replayStartedNanos = System.nanoTime();
            return false;
        }
        this.lastReplayGeneration = generation;
        this.fullHistoryRequested = false;
        this.pendingExplicitAttachReset = false;
        this.partialReplay = false;
        this.cachedOfflineSnapshot = false;
        this.replayInProgress = true;
        this.replayStartedNanos = System.nanoTime();
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = true;
        clearRawTail();
        this.buffer.resetForReplay(this.serverCols, this.serverRows);
        this.lastObservedCommittedLines = -1L;
        this.cacheInvalidationPending.set(true);
        return true;
    }

    public synchronized void onQuietWatchArmed() {
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        this.replayInProgress = false;
        this.pendingExplicitAttachReset = false;
    }

    public synchronized void armExplicitAttachReplay() {
        this.fullHistoryRequested = true;
        this.pendingExplicitAttachReset = true;
    }

    public synchronized void prepareForExplicitFullAttach() {
        armExplicitAttachReplay();
    }

    public boolean isPendingExplicitAttachReset() {
        return pendingExplicitAttachReset;
    }

    public synchronized boolean beginOrContinueReplay(
            long generation, int cols, int rows, boolean partial) {
        if (cols > 0) {
            this.serverCols = ViewportMetricsCalculator.clampCols(cols);
        }
        if (rows > 0) {
            this.serverRows = ViewportMetricsCalculator.clampRows(rows);
        }
        boolean genChanged = (generation > 0L && this.lastReplayGeneration != generation);
        boolean needsFreshReset =
                this.pendingExplicitAttachReset
                        || (!this.activeReplayStreamOpen
                                && (!this.preResetForNextReplayStream || genChanged));
        if (genChanged) {
            this.lastReplayGeneration = generation;
            this.fullHistoryRequested = false;
        }
        this.preResetForNextReplayStream = false;
        this.activeReplayStreamOpen = true;
        this.cachedOfflineSnapshot = false;
        this.replayInProgress = true;
        this.replayStartedNanos = System.nanoTime();
        if (needsFreshReset) {
            this.pendingExplicitAttachReset = false;
            this.partialReplay = partial;
            clearRawTail();
            this.buffer.resetForReplay(this.serverCols, this.serverRows);
            this.lastObservedCommittedLines = -1L;
            this.cacheInvalidationPending.set(true);
            return true;
        }
        if (partial) {
            this.partialReplay = true;
        }
        return false;
    }

    public synchronized boolean finishReplay(long generation, boolean partial) {
        boolean wasReplaying =
                isReplayInProgress()
                        || this.activeReplayStreamOpen
                        || this.pendingExplicitAttachReset;
        this.pendingExplicitAttachReset = false;
        this.replayInProgress = false;
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        this.cachedOfflineSnapshot = false;
        if (generation > 0L) {
            this.lastReplayGeneration = generation;
        }
        this.partialReplay = wasReplaying ? partial : (this.partialReplay || partial);
        this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
        return wasReplaying;
    }

    public synchronized void markReplayCompleted() {
        this.pendingExplicitAttachReset = false;
        this.replayInProgress = false;
        this.activeReplayStreamOpen = false;
        this.preResetForNextReplayStream = false;
        this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
    }

    public synchronized boolean isReplayInProgress() {
        if (!replayInProgress) {
            return false;
        }
        if (System.nanoTime() - replayStartedNanos > REPLAY_IN_PROGRESS_MAX_NS) {
            replayInProgress = false;
            return false;
        }
        return true;
    }

    public synchronized boolean resizeBufferIfIdle(int targetCols, int targetRows) {
        if (isReplayInProgress() || targetCols <= 0 || targetRows <= 0) {
            return false;
        }
        int safeCols = ViewportMetricsCalculator.clampCols(targetCols);
        int safeRows = ViewportMetricsCalculator.clampRows(targetRows);
        synchronized (this.buffer) {
            if (this.buffer.cols() != safeCols || this.buffer.rows() != safeRows) {
                this.buffer.resize(safeCols, safeRows);
                this.cacheInvalidationPending.set(true);
                return true;
            }
            return false;
        }
    }

    public boolean resizeBufferImmediateAndScheduleCold(
            int targetCols,
            int targetRows,
            Executor coldReflowScheduler,
            Runnable onColdReflowCommitted) {
        final AnsiTerminalBuffer.ColdReflowJob job;
        synchronized (this) {
            if (isReplayInProgress() || targetCols <= 0 || targetRows <= 0) {
                return false;
            }
            int safeCols = ViewportMetricsCalculator.clampCols(targetCols);
            int safeRows = ViewportMetricsCalculator.clampRows(targetRows);
            synchronized (this.buffer) {
                if (this.buffer.cols() == safeCols && this.buffer.rows() == safeRows) {
                    return false;
                }
                if (coldReflowScheduler == null) {
                    this.buffer.resize(safeCols, safeRows);
                    this.cacheInvalidationPending.set(true);
                    return true;
                }
                job = this.buffer.resizeImmediateHotTail(safeCols, safeRows);
                this.cacheInvalidationPending.set(true);
            }
        }
        if (job != null) {
            final int oldColdCount = job.coldPrefix().size();
            coldReflowScheduler.execute(
                    () -> {
                        if (this.buffer.geometryGeneration() != job.generation()) {
                            return;
                        }
                        List<AnsiTerminalBuffer.StyledLine> reflowedCold =
                                AnsiTerminalBuffer.computeColdHistoryReflowLockFree(job);
                        if (this.buffer.commitColdHistoryReflow(
                                job.generation(), oldColdCount, reflowedCold)) {
                            this.cacheInvalidationPending.set(true);
                            if (onColdReflowCommitted != null) {
                                onColdReflowCommitted.run();
                            }
                        }
                    });
        }
        return true;
    }

    public void applySessionOutputFrame(
            long gen,
            byte[] rawChunk,
            String ansiText,
            boolean isReplay,
            boolean partialReplayFlag,
            boolean replayComplete,
            int viewportCols,
            int viewportRows) {
        applySessionOutputFrame(
                gen,
                rawChunk,
                ansiText,
                isReplay,
                partialReplayFlag,
                replayComplete,
                viewportCols,
                viewportRows,
                !isDesktopSharedSession() || mobilePtySynced,
                null,
                null);
    }

    public void applySessionOutputFrame(
            long gen,
            byte[] rawChunk,
            String ansiText,
            boolean isReplay,
            boolean partialReplayFlag,
            boolean replayComplete,
            int viewportCols,
            int viewportRows,
            boolean allowLocalViewportResize) {
        applySessionOutputFrame(
                gen,
                rawChunk,
                ansiText,
                isReplay,
                partialReplayFlag,
                replayComplete,
                viewportCols,
                viewportRows,
                allowLocalViewportResize,
                null,
                null);
    }

    public void applySessionOutputFrame(
            long gen,
            byte[] rawChunk,
            String ansiText,
            boolean isReplay,
            boolean partialReplayFlag,
            boolean replayComplete,
            int viewportCols,
            int viewportRows,
            boolean allowLocalViewportResize,
            Long startOffset,
            Long endOffset) {
        this.cachedOfflineSnapshot = false;

        byte[] effectiveRaw = rawChunk;
        if (!isReplay
                && startOffset != null
                && endOffset != null
                && effectiveRaw != null
                && effectiveRaw.length > 0) {
            long curWatermark = this.outputWatermark;
            if (curWatermark > 0L && endOffset <= curWatermark) {
                // Duplicate delta chunk already applied prior to reconnect; skip cleanly.
                if (replayComplete) {
                    onWatermarkedReplayComplete(
                            gen,
                            partialReplayFlag,
                            endOffset,
                            viewportCols,
                            viewportRows,
                            allowLocalViewportResize);
                }
                return;
            }
            if (curWatermark > startOffset && curWatermark < endOffset) {
                long skipBytes = curWatermark - startOffset;
                if (skipBytes > 0L && skipBytes < effectiveRaw.length) {
                    effectiveRaw =
                            Arrays.copyOfRange(
                                    effectiveRaw, (int) skipBytes, effectiveRaw.length);
                }
            }
        }

        boolean hasPayload =
                (effectiveRaw != null && effectiveRaw.length > 0)
                        || (ansiText != null && !ansiText.isEmpty());
        if (isReplay && (!replayComplete || hasPayload || isPendingExplicitAttachReset())) {
            beginOrContinueReplay(gen, this.serverCols, this.serverRows, partialReplayFlag);
        } else if (!isReplay && !isPendingExplicitAttachReset()) {
            synchronized (this) {
                this.activeReplayStreamOpen = false;
                this.preResetForNextReplayStream = false;
                if (gen > 0L && this.lastReplayGeneration != gen) {
                    this.lastReplayGeneration = gen;
                }
            }
        }
        if (effectiveRaw != null && effectiveRaw.length > 0) {
            appendRawTailBytes(effectiveRaw, 0, effectiveRaw.length);
            this.buffer.feedBytes(effectiveRaw);
        } else if (ansiText != null && !ansiText.isEmpty()) {
            byte[] utf8 = ansiText.getBytes(StandardCharsets.UTF_8);
            appendRawTailBytes(utf8, 0, utf8.length);
            this.buffer.appendAnsi(ansiText);
        }
        if (endOffset != null && endOffset >= 0L) {
            if (isReplay) {
                updateOutputWatermark(endOffset);
            } else {
                updateOutputWatermark(Math.max(this.outputWatermark, endOffset));
            }
        }
        if (isReplay) {
            synchronized (this) {
                this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
            }
        }
        if (replayComplete) {
            onWatermarkedReplayComplete(
                    gen,
                    partialReplayFlag,
                    endOffset,
                    viewportCols,
                    viewportRows,
                    allowLocalViewportResize);
        } else if (!isReplay && !isPendingExplicitAttachReset() && isReplayInProgress()) {
            boolean wasReplaying;
            synchronized (this) {
                wasReplaying = isReplayInProgress();
                this.replayInProgress = false;
                if (wasReplaying) {
                    this.lastObservedCommittedLines = this.buffer.committedPrimaryLinesCounter();
                }
            }
            if (wasReplaying
                    && allowLocalViewportResize
                    && viewportCols > 0
                    && viewportRows > 0) {
                resizeBufferIfIdle(viewportCols, viewportRows);
            }
        }
    }

    public void onWatermarkedReplayComplete(
            long gen,
            boolean partialReplayFlag,
            Long endOffset,
            int viewportCols,
            int viewportRows,
            boolean allowLocalViewportResize) {
        synchronized (this) {
            boolean replayAlreadyOpened =
                    isReplayInProgress() || this.activeReplayStreamOpen;
            if (!replayAlreadyOpened
                    && endOffset != null
                    && endOffset >= 0L
                    && endOffset < this.outputWatermark) {
                clearRawTail();
                this.buffer.resetForReplay(this.serverCols, this.serverRows);
                this.lastObservedCommittedLines = -1L;
                this.cacheInvalidationPending.set(true);
            }
            if (endOffset != null && endOffset >= 0L) {
                updateOutputWatermark(endOffset);
            }
        }
        boolean wasReplaying = finishReplay(gen, partialReplayFlag);
        if ((wasReplaying || allowLocalViewportResize)
                && allowLocalViewportResize
                && viewportCols > 0
                && viewportRows > 0) {
            resizeBufferIfIdle(viewportCols, viewportRows);
        }
    }

    public static final class ResizeArbitrator {
        private String lastSyncedSessionId = null;
        private int lastSyncedCols = -1;
        private int lastSyncedRows = -1;
        private String mobileSizedSessionId = null;

        public void reset() {
            this.lastSyncedSessionId = null;
            this.lastSyncedCols = -1;
            this.lastSyncedRows = -1;
            this.mobileSizedSessionId = null;
        }

        public String releaseOnTabSwitchIfNeeded(String nextSessionId) {
            if (mobileSizedSessionId != null && !mobileSizedSessionId.equals(nextSessionId)) {
                String released = mobileSizedSessionId;
                mobileSizedSessionId = null;
                lastSyncedSessionId = null;
                lastSyncedCols = -1;
                lastSyncedRows = -1;
                return released;
            }
            return null;
        }

        public boolean shouldSendWireResize(
                String activeSessionId,
                int cols,
                int rows,
                boolean userInitiatedInteraction,
                boolean isDesktopSharedSession) {
            if (activeSessionId == null || activeSessionId.isEmpty() || cols <= 0 || rows <= 0) {
                return false;
            }
            boolean sendWireResize =
                    userInitiatedInteraction
                            || activeSessionId.equals(mobileSizedSessionId)
                            || !isDesktopSharedSession;
            return sendWireResize
                    && (!activeSessionId.equals(lastSyncedSessionId)
                            || cols != lastSyncedCols
                            || rows != lastSyncedRows);
        }

        public String recordWireResizeAndGetDetachedSession(
                String activeSessionId, int cols, int rows) {
            String detached = null;
            if (mobileSizedSessionId != null && !mobileSizedSessionId.equals(activeSessionId)) {
                detached = mobileSizedSessionId;
                lastSyncedSessionId = null;
                lastSyncedCols = -1;
                lastSyncedRows = -1;
            }
            mobileSizedSessionId = activeSessionId;
            lastSyncedSessionId = activeSessionId;
            lastSyncedCols = cols;
            lastSyncedRows = rows;
            return detached;
        }

        public String mobileSizedSessionId() {
            return mobileSizedSessionId;
        }

        public String lastSyncedSessionId() {
            return lastSyncedSessionId;
        }
    }

    public boolean hasRequestedFullHistory() {
        return fullHistoryRequested;
    }

    public synchronized long lastReplayGeneration() {
        return lastReplayGeneration;
    }

    public boolean consumeCacheInvalidationPending() {
        return cacheInvalidationPending.getAndSet(false);
    }

    public void markExited(int exitCode) {
        this.running = false;
        this.exitCode = exitCode;
        this.activityState = STATE_IDLE;
        this.activeCommand = "";
    }

    public String activityState() {
        return activityState;
    }

    public void setActivityState(String state) {
        if (state == null) {
            this.activityState = STATE_IDLE;
            return;
        }
        String norm = state.trim().toUpperCase(java.util.Locale.ROOT);
        if (norm.isEmpty() || "SESSION_EXITED".equals(norm)) {
            this.activityState = STATE_IDLE;
        } else if (STATE_WORKING.equals(norm)
                || STATE_NEEDS_INPUT.equals(norm)
                || STATE_TASK_FINISHED.equals(norm)
                || STATE_IDLE.equals(norm)) {
            this.activityState = norm;
        } else {
            this.activityState = STATE_IDLE;
        }
    }

    public String activeCommand() {
        return activeCommand;
    }

    public void setActiveCommand(String cmd) {
        this.activeCommand = (cmd == null) ? "" : cmd.trim();
    }

    public boolean isWorking() {
        return running && STATE_WORKING.equals(activityState);
    }

    public boolean needsInput() {
        return running && STATE_NEEDS_INPUT.equals(activityState);
    }

    public boolean isTaskFinished() {
        return STATE_TASK_FINISHED.equals(activityState);
    }

    public void markPartialReplay(boolean partial) {
        this.partialReplay = partial;
    }

    public String backend() {
        return backend;
    }

    public String cwd() {
        return cwd;
    }

    public String shell() {
        return shell;
    }

    public boolean running() {
        return running;
    }

    public int exitCode() {
        return exitCode;
    }

    public boolean partialReplay() {
        return partialReplay;
    }

    public String previewLine() {
        String last = buffer.lastNonEmptyPreviewLine();
        if (!last.isEmpty()) {
            return last;
        }
        return running ? "" : "Exited (" + exitCode + ")";
    }
}
