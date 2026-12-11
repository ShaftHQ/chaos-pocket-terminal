package io.shafthq.rogterm.android;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * Pure-Java deterministic state and monotonic timer calculator for ROG Pocket Term v3.1.0
 * background watch mode. Zero Android UI/framework dependencies so pure-JVM tests can verify
 * every boundary-value branch without wall-clock sleeps.
 */
final class WatchLifecyclePolicy {

    static final long IDLE_DISCONNECT_DEBOUNCE_MS = 1_500L;
    static final long POST_ALERT_SHUTDOWN_GRACE_MS = 3_000L;
    static final long SAFETY_FUSE_DURATION_MS = 3_600_000L; // 60 minutes
    static final int ALERT_DEDUP_LRU_CAPACITY = 64;
    static final long STALE_ALERT_MAX_AGE_MS = 90_000L;
    static final long ALERT_KIND_COOLDOWN_MS = 15_000L;

    record AlertSignal(
            String sessionId,
            String title,
            String alertKind,
            String message,
            long timestampMs,
            long alertSeq,
            String alertSeqToken,
            String activityState,
            String activeCommand,
            int exitCode) {

        AlertSignal(
                String sessionId,
                String title,
                String alertKind,
                String message,
                long timestampMs,
                long alertSeq,
                String activityState,
                String activeCommand,
                int exitCode) {
            this(
                    sessionId,
                    title,
                    alertKind,
                    message,
                    timestampMs,
                    alertSeq,
                    alertSeq > 0L ? Long.toString(alertSeq) : "",
                    activityState,
                    activeCommand,
                    exitCode);
        }
    }

    interface Actions {
        void startWatchFgsImmediate(List<String> watchedSessionIds, int workingCount, boolean pinned);

        void updateWatchFgsStatus(int workingCount, boolean pinned);

        void stopWatchFgsRemoveStatusOnly();

        void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds);

        void ensureSocketConnected();

        void disconnectSocket();

        void postSessionAlertNotification(AlertSignal alert);

        void postOsTimeoutNotification();

        void scheduleNextTimerCheck(long delayMs);

        void cancelScheduledTimerChecks();
    }

    private final LongSupplier elapsedClock;
    private final Actions actions;

    private boolean notificationsEnabled = true;
    private boolean autoWatchEnabled = true;
    private boolean watchPinned = false;
    private boolean notificationsPermitted = true;
    private boolean activityForegrounded = true;
    private boolean fgsRunning = false;
    private boolean quietWatchActive = false;
    private boolean unpinnedObservedWorking = false;
    private boolean observedAlertWhileBackgrounded = false;

    private long idleDisconnectAtElapsedMs = -1L;
    private long postAlertShutdownAtElapsedMs = -1L;
    private long safetyFuseDeadlineElapsedMs = -1L;
    private final Map<String, Long> lastAlertElapsedBySessionKind = new LinkedHashMap<>();
    private final Set<String> serverAlertedTurnKeys = new HashSet<>();
    private final Map<String, String> activeNeedsInputPreviewHashBySession = new HashMap<>();

    private final LinkedHashMap<String, Boolean> seenAlertKeysLru =
            new LinkedHashMap<>(32, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                    return size() > ALERT_DEDUP_LRU_CAPACITY;
                }
            };

    WatchLifecyclePolicy(LongSupplier elapsedClock, Actions actions) {
        this.elapsedClock = Objects.requireNonNull(elapsedClock, "elapsedClock");
        this.actions = Objects.requireNonNull(actions, "actions");
    }

    boolean isNotificationsEnabled() {
        return notificationsEnabled;
    }

    void setNotificationsEnabled(boolean enabled) {
        this.notificationsEnabled = enabled;
        if (!enabled) {
            this.watchPinned = false;
            this.unpinnedObservedWorking = false;
            this.observedAlertWhileBackgrounded = false;
            this.safetyFuseDeadlineElapsedMs = -1L;
            this.postAlertShutdownAtElapsedMs = -1L;
            this.serverAlertedTurnKeys.clear();
            this.activeNeedsInputPreviewHashBySession.clear();
            this.quietWatchActive = false;
            // Always send explicit WATCH_MODE_SET with watchedSessionIds=[] so server mutes alerts
            actions.setQuietWatchMode(false, Collections.emptyList());
            if (this.fgsRunning) {
                this.fgsRunning = false;
                actions.stopWatchFgsRemoveStatusOnly();
            }
            if (!this.activityForegrounded) {
                long now = elapsedClock.getAsLong();
                this.idleDisconnectAtElapsedMs = now + IDLE_DISCONNECT_DEBOUNCE_MS;
                rescheduleNextTimer(now);
            } else {
                clearAllDeadlinesAndCancelTimers();
            }
        }
    }

    boolean isAutoWatchEnabled() {
        return autoWatchEnabled;
    }

    void setAutoWatchEnabled(boolean enabled) {
        this.autoWatchEnabled = enabled;
    }

    boolean isWatchPinned() {
        return watchPinned;
    }

    void setWatchPinned(boolean pinned) {
        this.watchPinned = pinned;
        if (!pinned) {
            this.observedAlertWhileBackgrounded = false;
        }
    }

    boolean areNotificationsPermitted() {
        return notificationsPermitted;
    }

    void setNotificationsPermitted(boolean permitted) {
        this.notificationsPermitted = permitted;
    }

    boolean isActivityForegrounded() {
        return activityForegrounded;
    }

    boolean isFgsRunning() {
        return fgsRunning;
    }

    boolean isQuietWatchActive() {
        return quietWatchActive;
    }

    boolean hasObservedAlertWhileBackgrounded() {
        return observedAlertWhileBackgrounded;
    }

    boolean hasPinObservedWorkingOrAlert() {
        return watchPinned
                ? observedAlertWhileBackgrounded
                : (unpinnedObservedWorking || observedAlertWhileBackgrounded);
    }

    long safetyFuseDeadlineElapsedMs() {
        return safetyFuseDeadlineElapsedMs;
    }

    long nextTimerDeadlineElapsedMs() {
        long earliest = -1L;
        if (idleDisconnectAtElapsedMs >= 0L) {
            earliest = idleDisconnectAtElapsedMs;
        }
        if (postAlertShutdownAtElapsedMs >= 0L
                && (earliest < 0L || postAlertShutdownAtElapsedMs < earliest)) {
            earliest = postAlertShutdownAtElapsedMs;
        }
        if (safetyFuseDeadlineElapsedMs >= 0L
                && (earliest < 0L || safetyFuseDeadlineElapsedMs < earliest)) {
            earliest = safetyFuseDeadlineElapsedMs;
        }
        return earliest;
    }

    static String computeAlertDedupKey(
            String sessionId, long alertSeq, String alertKind, long timestampMs) {
        return computeAlertDedupKey(sessionId, alertSeq, null, alertKind, timestampMs);
    }

    static String computeAlertDedupKey(
            String sessionId,
            long alertSeq,
            String alertSeqToken,
            String alertKind,
            long timestampMs) {
        String safeSid = (sessionId == null) ? "" : sessionId.trim();
        if (alertSeqToken != null) {
            String trimmedToken = alertSeqToken.trim();
            if (!trimmedToken.isEmpty()) {
                return safeSid + "|" + trimmedToken;
            }
        }
        if (alertSeq > 0L) {
            return safeSid + "|" + alertSeq;
        }
        String safeKind = (alertKind == null) ? "" : alertKind.trim();
        return safeSid + "|" + safeKind + ":" + timestampMs;
    }

    static String computePreviewHash(String rawPreview) {
        if (rawPreview == null) {
            return "empty";
        }
        String normalized = rawPreview.trim().replaceAll("\s+", " ");
        if (normalized.isEmpty()) {
            return "empty";
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(normalized.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(16);
            for (int i = 0; i < 8 && i < digest.length; i++) {
                int v = digest[i] & 0xFF;
                if (v < 0x10) {
                    hex.append('0');
                }
                hex.append(Integer.toHexString(v));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(normalized.hashCode());
        }
    }

    boolean hasServerAlertedTurn(String sessionId, String alertKind) {
        if (sessionId == null || alertKind == null) {
            return false;
        }
        String safeSid = sessionId.trim();
        String safeKind = alertKind.trim();
        if (safeSid.isEmpty() || safeKind.isEmpty()) {
            return false;
        }
        return serverAlertedTurnKeys.contains(safeSid + "|" + safeKind);
    }

    void clearSyntheticStateDedupForSession(String sessionId) {
        if (sessionId == null) {
            return;
        }
        String safeSid = sessionId.trim();
        if (safeSid.isEmpty()) {
            return;
        }
        String sidPrefix = safeSid + "|";
        seenAlertKeysLru.keySet().removeIf(k -> k.startsWith(sidPrefix));
        serverAlertedTurnKeys.removeIf(k -> k.startsWith(sidPrefix));
        activeNeedsInputPreviewHashBySession.remove(safeSid);
        lastAlertElapsedBySessionKind.keySet().removeIf(k -> k.startsWith(sidPrefix));
    }

    void onActivityForegrounded(boolean hasSavedAuthSession, boolean socketAuthenticated) {
        this.activityForegrounded = true;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        clearAllDeadlinesAndCancelTimers();

        if (this.fgsRunning) {
            this.fgsRunning = false;
            actions.stopWatchFgsRemoveStatusOnly();
        }
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(
                    false, this.notificationsEnabled ? List.of("*") : Collections.emptyList());
        }
        if (!socketAuthenticated && hasSavedAuthSession) {
            actions.ensureSocketConnected();
        }
    }

    void onActivityStopped(List<String> workingSessionIds) {
        onActivityStopped(true, workingSessionIds);
    }

    void onActivityStopped(boolean authReady, List<String> workingSessionIds) {
        this.activityForegrounded = false;
        List<String> safeWorking = sanitizeIds(workingSessionIds);
        for (int i = 0; i < safeWorking.size(); i++) {
            clearSyntheticStateDedupForSession(safeWorking.get(i));
        }
        int workingCount = safeWorking.size();
        long now = elapsedClock.getAsLong();

        boolean shouldWatch =
                authReady
                        && notificationsEnabled
                        && notificationsPermitted
                        && (watchPinned || (autoWatchEnabled && workingCount > 0));

        if (!shouldWatch) {
            this.safetyFuseDeadlineElapsedMs = -1L;
            this.postAlertShutdownAtElapsedMs = -1L;
            this.unpinnedObservedWorking = false;
            this.observedAlertWhileBackgrounded = false;
            if (this.fgsRunning) {
                this.fgsRunning = false;
                actions.stopWatchFgsRemoveStatusOnly();
            }
            if (this.quietWatchActive) {
                this.quietWatchActive = false;
                actions.setQuietWatchMode(false, Collections.emptyList());
            }
            this.idleDisconnectAtElapsedMs = now + IDLE_DISCONNECT_DEBOUNCE_MS;
            rescheduleNextTimer(now);
            return;
        }

        // Immediate 0ms synchronous promotion while holding Android 12-15 TOP transition allowance
        this.idleDisconnectAtElapsedMs = -1L;
        this.postAlertShutdownAtElapsedMs = -1L;
        this.safetyFuseDeadlineElapsedMs = now + SAFETY_FUSE_DURATION_MS;
        this.observedAlertWhileBackgrounded = false;
        this.unpinnedObservedWorking = !watchPinned && (workingCount > 0);

        List<String> watchedIds = List.of("*");
        this.quietWatchActive = true;
        actions.setQuietWatchMode(true, watchedIds);
        actions.ensureSocketConnected();

        this.fgsRunning = true;
        actions.startWatchFgsImmediate(watchedIds, workingCount, watchPinned);
        // Note: if startWatchFgsImmediate synchronously invoked onFgsStartDeniedByOs(),
        // fgsRunning is now false and idleDisconnectAtElapsedMs is already scheduled.
        if (this.fgsRunning) {
            rescheduleNextTimer(now);
        }
    }

    void onFgsStartDeniedByOs() {
        long now = elapsedClock.getAsLong();
        this.fgsRunning = false;
        this.watchPinned = false;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        this.safetyFuseDeadlineElapsedMs = -1L;
        this.postAlertShutdownAtElapsedMs = -1L;
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(false, Collections.emptyList());
        }
        if (!this.activityForegrounded) {
            this.idleDisconnectAtElapsedMs = now + IDLE_DISCONNECT_DEBOUNCE_MS;
            rescheduleNextTimer(now);
        } else {
            clearAllDeadlinesAndCancelTimers();
        }
    }

    void onSessionsStateChanged(List<String> workingSessionIds) {
        if (this.activityForegrounded || !this.fgsRunning) {
            return;
        }
        long now = elapsedClock.getAsLong();
        if (safetyFuseDeadlineElapsedMs >= 0L && now >= safetyFuseDeadlineElapsedMs) {
            shutdownBackgroundWatchAndSocket();
            return;
        }

        List<String> safeWorking = sanitizeIds(workingSessionIds);
        int workingCount = safeWorking.size();
        if (workingCount > 0) {
            if (!this.watchPinned) {
                this.unpinnedObservedWorking = true;
            }
            if (this.postAlertShutdownAtElapsedMs >= 0L) {
                // Chained command resumed WORKING within 3s grace window — cancel shutdown!
                this.postAlertShutdownAtElapsedMs = -1L;
            }
            actions.updateWatchFgsStatus(workingCount, watchPinned);
        } else {
            actions.updateWatchFgsStatus(0, watchPinned);
            boolean readyToAutoStop =
                    this.watchPinned
                            ? this.observedAlertWhileBackgrounded
                            : (this.unpinnedObservedWorking || this.observedAlertWhileBackgrounded);
            if (readyToAutoStop && this.postAlertShutdownAtElapsedMs < 0L) {
                this.postAlertShutdownAtElapsedMs = now + POST_ALERT_SHUTDOWN_GRACE_MS;
            }
        }
        rescheduleNextTimer(now);
    }

    /**
     * Processes an inbound {@code SESSION_ALERT}. Returns {@code true} if the alert is new (not a
     * reconnect duplicate), or {@code false} if suppressed by the 64-entry {@code alertSeq} LRU.
     */
    boolean onSessionAlert(AlertSignal alert, List<String> remainingWorkingSessionIds) {
        if (!this.notificationsEnabled
                || alert == null
                || alert.sessionId() == null
                || alert.sessionId().trim().isEmpty()) {
            return false;
        }
        String safeSid = alert.sessionId().trim();
        String safeKind = (alert.alertKind() == null) ? "" : alert.alertKind().trim();
        boolean isSynthetic =
                alert.alertSeqToken() != null && alert.alertSeqToken().startsWith("state-");
        if (isSynthetic
                && (!this.notificationsEnabled || this.activityForegrounded || !this.fgsRunning)) {
            return false;
        }
        String dedupKey =
                computeAlertDedupKey(
                        safeSid,
                        alert.alertSeq(),
                        alert.alertSeqToken(),
                        safeKind,
                        alert.timestampMs());
        if (seenAlertKeysLru.containsKey(dedupKey)) {
            return false;
        }
        // Suppress stale replayed alerts (e.g. old server event arriving after reconnect/resume).
        long nowWallMs = System.currentTimeMillis();
        if (alert.timestampMs() > 0L && (nowWallMs - alert.timestampMs()) > STALE_ALERT_MAX_AGE_MS) {
            seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
            return false;
        }

        String sessionKindKey = safeSid + "|" + safeKind;
        String previewHash = computePreviewHash(alert.message());
        String contentDedupKey = safeSid + "|" + safeKind + "|h:" + previewHash;

        if (isSynthetic) {
            // Never synthesize a catch-up alert if the server already sent a matching alert for this turn.
            if (serverAlertedTurnKeys.contains(sessionKindKey)) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
        } else {
            // Record that the server emitted a real alert for this session/turn.
            if ("NEEDS_INPUT".equals(safeKind) || "TASK_FINISHED".equals(safeKind)) {
                serverAlertedTurnKeys.add(sessionKindKey);
            }
            // If a synthetic reconnect/state-catchup alert already notified for this exact turn/state,
            // avoid double-buzzing on TASK_FINISHED; for NEEDS_INPUT only suppress if preview matches.
            if ("TASK_FINISHED".equals(safeKind)
                    && seenAlertKeysLru.containsKey(
                            safeSid + "|state-" + safeSid + "-TASK_FINISHED")) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
        }

        long now = elapsedClock.getAsLong();
        if ("NEEDS_INPUT".equals(safeKind)) {
            // Deduplicate NEEDS_INPUT strictly by (sessionId, alertKind, previewHash):
            // identical duplicate prompts never spam, while a genuinely new prompt ALWAYS notifies.
            String prevHash = activeNeedsInputPreviewHashBySession.get(safeSid);
            if (previewHash.equals(prevHash) || seenAlertKeysLru.containsKey(contentDedupKey)) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
            activeNeedsInputPreviewHashBySession.put(safeSid, previewHash);
            seenAlertKeysLru.put(contentDedupKey, Boolean.TRUE);
        } else {
            if (seenAlertKeysLru.containsKey(contentDedupKey)) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
            Long lastKindAt = lastAlertElapsedBySessionKind.get(sessionKindKey);
            if (lastKindAt != null && (now - lastKindAt) < ALERT_KIND_COOLDOWN_MS) {
                seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
                return false;
            }
            seenAlertKeysLru.put(contentDedupKey, Boolean.TRUE);
        }

        seenAlertKeysLru.put(dedupKey, Boolean.TRUE);
        lastAlertElapsedBySessionKind.put(sessionKindKey, now);
        if (lastAlertElapsedBySessionKind.size() > ALERT_DEDUP_LRU_CAPACITY) {
            var it = lastAlertElapsedBySessionKind.entrySet().iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }

        if (!this.notificationsEnabled) {
            return false;
        }

        if (this.activityForegrounded) {
            return true;
        }

        // Only post OS notifications when background watch is actively running (not during idle 1.5s disconnect).
        if (!this.fgsRunning) {
            return false;
        }

        this.observedAlertWhileBackgrounded = true;
        if (this.notificationsPermitted) {
            actions.postSessionAlertNotification(alert);
        }

        int remainingWorking = sanitizeIds(remainingWorkingSessionIds).size();
        if (remainingWorking > 0) {
            this.postAlertShutdownAtElapsedMs = -1L;
            actions.updateWatchFgsStatus(remainingWorking, watchPinned);
        } else {
            this.postAlertShutdownAtElapsedMs = now + POST_ALERT_SHUTDOWN_GRACE_MS;
        }
        rescheduleNextTimer(now);
        return true;
    }

    void onTimerTick() {
        if (this.activityForegrounded) {
            clearAllDeadlinesAndCancelTimers();
            return;
        }
        long now = elapsedClock.getAsLong();

        if (idleDisconnectAtElapsedMs >= 0L && now >= idleDisconnectAtElapsedMs) {
            this.idleDisconnectAtElapsedMs = -1L;
            if (this.quietWatchActive) {
                this.quietWatchActive = false;
                actions.setQuietWatchMode(false, Collections.emptyList());
            }
            actions.disconnectSocket();
        }

        if (safetyFuseDeadlineElapsedMs >= 0L && now >= safetyFuseDeadlineElapsedMs) {
            shutdownBackgroundWatchAndSocket();
            return;
        }

        if (postAlertShutdownAtElapsedMs >= 0L && now >= postAlertShutdownAtElapsedMs) {
            shutdownBackgroundWatchAndSocket();
            return;
        }

        rescheduleNextTimer(now);
    }

    void onUserStoppedWatchingFromShade() {
        shutdownBackgroundWatchAndSocket();
    }

    void onSignedOutOrLocked() {
        this.seenAlertKeysLru.clear();
        this.lastAlertElapsedBySessionKind.clear();
        this.serverAlertedTurnKeys.clear();
        this.activeNeedsInputPreviewHashBySession.clear();
        shutdownBackgroundWatchAndSocket();
    }

    void onOsForegroundTimeout() {
        this.watchPinned = false;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        clearAllDeadlinesAndCancelTimers();
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(false, Collections.emptyList());
        }
        actions.disconnectSocket();
        if (this.fgsRunning) {
            this.fgsRunning = false;
            actions.stopWatchFgsRemoveStatusOnly();
        }
        if (this.notificationsEnabled && this.notificationsPermitted) {
            actions.postOsTimeoutNotification();
        }
    }

    private void shutdownBackgroundWatchAndSocket() {
        this.watchPinned = false;
        this.unpinnedObservedWorking = false;
        this.observedAlertWhileBackgrounded = false;
        clearAllDeadlinesAndCancelTimers();
        if (this.quietWatchActive) {
            this.quietWatchActive = false;
            actions.setQuietWatchMode(false, Collections.emptyList());
        }
        actions.disconnectSocket();
        if (this.fgsRunning) {
            this.fgsRunning = false;
            actions.stopWatchFgsRemoveStatusOnly();
        }
    }

    private void clearAllDeadlinesAndCancelTimers() {
        this.idleDisconnectAtElapsedMs = -1L;
        this.postAlertShutdownAtElapsedMs = -1L;
        this.safetyFuseDeadlineElapsedMs = -1L;
        actions.cancelScheduledTimerChecks();
    }

    private void rescheduleNextTimer(long nowElapsedMs) {
        long nextDeadline = nextTimerDeadlineElapsedMs();
        if (nextDeadline < 0L) {
            actions.cancelScheduledTimerChecks();
            return;
        }
        long delayMs = Math.max(0L, nextDeadline - nowElapsedMs);
        actions.scheduleNextTimerCheck(delayMs);
    }

    private static List<String> sanitizeIds(List<String> ids) {
        if (ids == null || ids.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> out = new ArrayList<>(ids.size());
        for (String s : ids) {
            if (s != null) {
                String trimmed = s.trim();
                if (!trimmed.isEmpty()) {
                    out.add(trimmed);
                }
            }
        }
        return out;
    }
}
