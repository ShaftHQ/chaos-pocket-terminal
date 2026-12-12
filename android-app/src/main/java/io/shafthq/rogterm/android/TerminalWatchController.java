package io.shafthq.rogterm.android;

import android.Manifest;
import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.drawable.Icon;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import io.shafthq.rogterm.core.WsEnvelope;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Process-scoped ({@code ApplicationContext}-backed) singleton owning {@link MtlsWsClient},
 * {@link AndroidLockConfig}, {@link PhoneDeviceGuard}, {@link GooglePkceAuthManager}, and
 * {@link TerminalSessionDiskCache}, orchestrating {@link WatchLifecyclePolicy},
 * {@link TerminalWatchService}, {@link ConnectivityManager.NetworkCallback} instant handoff,
 * server clock-skew calibration, {@link DiagnosticRetrospectiveStore} telemetry, and
 * OWASP MASVS-compliant Android 10-15 notifications.
 */
final class TerminalWatchController implements MtlsWsClient.Listener, WatchLifecyclePolicy.Actions {

    static final String CHANNEL_WATCH_STATUS = "rogterm_watch_status";
    static final String CHANNEL_INPUT_NEEDED = "rogterm_input_needed";
    static final String CHANNEL_TASK_FINISHED = "rogterm_task_finished";

    static final int NOTIF_ID_WATCH_STATUS = 3100;
    static final int NOTIF_ID_SESSION_ALERT = 3101;
    static final int NOTIF_ID_WATCH_TIMEOUT = 3102;

    static final String ALERT_TAG_PREFIX = "rogterm_alert:";
    static final String ACTION_START_WATCHING = "io.shafthq.rogterm.android.ACTION_START_WATCHING";
    static final String ACTION_STOP_WATCHING = "io.shafthq.rogterm.android.ACTION_STOP_WATCHING";
    static final String ACTION_OPEN_WATCHED_SESSION =
            "io.shafthq.rogterm.android.ACTION_OPEN_WATCHED_SESSION";
    static final String EXTRA_TARGET_SESSION_ID =
            "io.shafthq.rogterm.android.EXTRA_TARGET_SESSION_ID";
    static final String PERM_INTERNAL_WATCH_CONTROL =
            "io.shafthq.rogterm.android.permission.INTERNAL_WATCH_CONTROL";
    static final long PENDING_FGS_START_WATCHDOG_MS = 10_000L;

    private static final String SAFETY_FUSE_ALARM_TAG = "rogterm_watch_fuse";
    private static final int MAX_ALERT_PREVIEW_CHARS = 240;
    private static final int MAX_SINGLE_LINE_PREVIEW_CHARS = 120;

    private static volatile TerminalWatchController instance;

    static TerminalWatchController getInstance(Context context) {
        TerminalWatchController cur = instance;
        if (cur != null) {
            return cur;
        }
        synchronized (TerminalWatchController.class) {
            if (instance == null) {
                instance = new TerminalWatchController(context.getApplicationContext());
            }
            return instance;
        }
    }

    private final Context appContext;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final NotificationManager notificationManager;
    private final AlarmManager alarmManager;
    private final ConnectivityManager connectivityManager;
    private final AndroidLockConfig lockConfig;
    private final PhoneDeviceGuard deviceGuard;
    private final GooglePkceAuthManager authManager;
    private final TerminalSessionDiskCache diskCache;
    private final MtlsWsClient wsClient;
    private final WatchLifecyclePolicy policy;

    private final Runnable timerTickRunnable = this::handlePolicyTimerTick;
    private final BroadcastReceiver stopWatchingReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent != null && ACTION_STOP_WATCHING.equals(intent.getAction())) {
                        onUserStoppedWatchingFromShade();
                    }
                }
            };

    private ConnectivityManager.NetworkCallback activeNetworkCallback = null;
    private Network lastValidatedNetwork = null;

    private MtlsWsClient.Listener attachedUi;
    private Runnable watchUiStateObserver;
    private volatile boolean integrityVerifiedAllowed = false;
    private int pendingFgsStartCount = 0;
    private long lastPendingFgsStartElapsedMs = 0L;
    private AlarmManager.OnAlarmListener activeFuseAlarmListener = null;
    private long scheduledFuseAlarmDeadlineMs = -1L;
    private boolean bgStateSeededFromLiveAuth = false;
    private final Map<String, String> bgLastActivityStateBySession = new HashMap<>();
    private final Set<String> bgObservedWorkingSessions = new HashSet<>();

    private TerminalWatchController(Context appContext) {
        this.appContext = appContext;
        this.notificationManager =
                (NotificationManager) appContext.getSystemService(Context.NOTIFICATION_SERVICE);
        this.alarmManager = (AlarmManager) appContext.getSystemService(Context.ALARM_SERVICE);
        this.connectivityManager =
                (ConnectivityManager) appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
        registerNotificationChannelsIdempotent();
        registerStopWatchingBroadcastReceiver();

        this.lockConfig = AndroidLockConfig.load(appContext);
        this.deviceGuard = new PhoneDeviceGuard(appContext, this.lockConfig);
        this.authManager = new GooglePkceAuthManager(this.lockConfig, this.deviceGuard);
        this.diskCache = new TerminalSessionDiskCache(appContext);
        this.wsClient = new MtlsWsClient(this.lockConfig, this.deviceGuard, this.authManager, this);
        this.policy =
                new WatchLifecyclePolicy(
                        SystemClock::elapsedRealtime, System::currentTimeMillis, this);

        this.wsClient.setCellularOnlyNetworkProbe(this::isCellularOnlyActiveNetwork);
        this.wsClient.setLastAlertSeqSupplier(this.policy::highestObservedAlertSeq);

        boolean initialNotificationsEnabled = ThemePalette.loadNotificationsEnabled(appContext);
        this.wsClient.setAlertsMuted(!initialNotificationsEnabled);
        this.policy.setNotificationsEnabled(initialNotificationsEnabled);
        TerminalSessionDiskCache.WorkspacePrefs prefs = this.diskCache.loadPrefs();
        if (prefs != null) {
            this.policy.setAutoWatchEnabled(prefs.autoWatchEnabled());
            TerminalSessionModel.setConfiguredScrollbackLines(prefs.scrollbackMaxLines());
            if (prefs.keepaliveProfile() != null) {
                this.wsClient.setForegroundPingIntervalSeconds(
                        prefs.keepaliveProfile().pingIntervalSeconds());
            }
        }
        refreshNotificationPermissionState();
    }

    boolean isCellularOnlyActiveNetwork() {
        if (connectivityManager == null) {
            return false;
        }
        try {
            Network active = connectivityManager.getActiveNetwork();
            if (active == null) {
                return false;
            }
            NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(active);
            if (caps == null) {
                return false;
            }
            return caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private void syncNetworkCallbackRegistration() {
        if (connectivityManager == null) {
            return;
        }
        boolean wantMonitoring =
                policy.isActivityForegrounded() || policy.isFgsRunning();
        if (wantMonitoring && activeNetworkCallback == null) {
            try {
                lastValidatedNetwork = connectivityManager.getActiveNetwork();
                ConnectivityManager.NetworkCallback cb =
                        new ConnectivityManager.NetworkCallback() {
                            @Override
                            public void onCapabilitiesChanged(
                                    Network network, NetworkCapabilities caps) {
                                if (network == null
                                        || caps == null
                                        || !caps.hasCapability(
                                                NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                                    return;
                                }
                                mainHandler.post(() -> handleValidatedNetworkHandoff(network));
                            }
                        };
                connectivityManager.registerDefaultNetworkCallback(cb, mainHandler);
                activeNetworkCallback = cb;
            } catch (RuntimeException ignored) {
                activeNetworkCallback = null;
            }
        } else if (!wantMonitoring && activeNetworkCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(activeNetworkCallback);
            } catch (RuntimeException ignored) {
            }
            activeNetworkCallback = null;
            lastValidatedNetwork = null;
        }
    }

    private void handleValidatedNetworkHandoff(Network network) {
        if (activeNetworkCallback == null) {
            return;
        }
        boolean networkChanged = !Objects.equals(lastValidatedNetwork, network);
        lastValidatedNetwork = network;
        if (!isAuthAndIntegrityReady()) {
            return;
        }
        boolean shouldStayConnected =
                policy.isActivityForegrounded() || policy.isFgsRunning();
        if (!shouldStayConnected) {
            return;
        }
        if (networkChanged || !wsClient.isAuthenticated()) {
            DiagnosticRetrospectiveStore.recordEvent(
                    appContext,
                    "network_handoff",
                    "Validated network changed (cellularOnly="
                            + isCellularOnlyActiveNetwork()
                            + "); triggering immediate reconnect");
            wsClient.reconnectNow();
        }
    }

    private void registerStopWatchingBroadcastReceiver() {
        IntentFilter filter = new IntentFilter(ACTION_STOP_WATCHING);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                Api33Helper.registerNotExportedReceiver(
                        appContext,
                        stopWatchingReceiver,
                        filter,
                        PERM_INTERNAL_WATCH_CONTROL,
                        mainHandler);
            } else {
                appContext.registerReceiver(
                        stopWatchingReceiver,
                        filter,
                        PERM_INTERNAL_WATCH_CONTROL,
                        mainHandler);
            }
        } catch (RuntimeException ignored) {
        }
    }

    AndroidLockConfig lockConfig() {
        return lockConfig;
    }

    PhoneDeviceGuard deviceGuard() {
        return deviceGuard;
    }

    GooglePkceAuthManager authManager() {
        return authManager;
    }

    TerminalSessionDiskCache diskCache() {
        return diskCache;
    }

    MtlsWsClient wsClient() {
        return wsClient;
    }

    boolean isIntegrityVerifiedAllowed() {
        return integrityVerifiedAllowed;
    }

    void setIntegrityVerifiedAllowed(boolean allowed) {
        this.integrityVerifiedAllowed = allowed;
    }

    void attachUi(MtlsWsClient.Listener uiListener, Runnable uiWatchObserver) {
        this.attachedUi = uiListener;
        this.watchUiStateObserver = uiWatchObserver;
    }

    void detachUi(MtlsWsClient.Listener uiListener) {
        if (this.attachedUi == uiListener) {
            this.attachedUi = null;
            this.watchUiStateObserver = null;
        }
    }

    boolean isNotificationsEnabled() {
        return policy.isNotificationsEnabled();
    }

    private void resetBackgroundTrackingState() {
        bgLastActivityStateBySession.clear();
        bgObservedWorkingSessions.clear();
        bgStateSeededFromLiveAuth = false;
    }

    void setNotificationsEnabled(boolean enabled) {
        ThemePalette.saveNotificationsEnabled(appContext, enabled);
        wsClient.setAlertsMuted(!enabled);
        if (!enabled) {
            resetBackgroundTrackingState();
        }
        policy.setNotificationsEnabled(enabled);
        syncNetworkCallbackRegistration();
        if (enabled && wsClient.isAuthenticated() && !policy.isQuietWatchActive()) {
            wsClient.setQuietWatchMode(false, List.of("*"));
        }
        if (!enabled && notificationManager != null) {
            try {
                notificationManager.cancelAll();
            } catch (RuntimeException ignored) {
            }
        }
        notifyWatchUiObserver();
    }

    boolean isAutoWatchEnabled() {
        return policy.isAutoWatchEnabled();
    }

    void setAutoWatchEnabled(boolean enabled) {
        policy.setAutoWatchEnabled(enabled);
        notifyWatchUiObserver();
    }

    boolean isWatchPinned() {
        return policy.isWatchPinned();
    }

    void setWatchPinned(boolean pinned) {
        policy.setWatchPinned(pinned);
        notifyWatchUiObserver();
    }

    boolean isBackgroundWatchActive() {
        return policy.isNotificationsEnabled()
                && policy.isFgsRunning()
                && !policy.isActivityForegrounded();
    }

    private static long monotonicElapsedMs() {
        try {
            long elapsed = SystemClock.elapsedRealtime();
            if (elapsed > 0L) {
                return elapsed;
            }
        } catch (Throwable ignored) {
        }
        return System.nanoTime() / 1_000_000L;
    }

    void expireStalePendingFgsStartsIfNeeded(long nowElapsedMs) {
        if (this.pendingFgsStartCount > 0
                && (nowElapsedMs - this.lastPendingFgsStartElapsedMs)
                        > PENDING_FGS_START_WATCHDOG_MS) {
            this.pendingFgsStartCount = 0;
            this.lastPendingFgsStartElapsedMs = 0L;
        }
    }

    int pendingFgsStartCount() {
        expireStalePendingFgsStartsIfNeeded(monotonicElapsedMs());
        return pendingFgsStartCount;
    }

    boolean isBgStateSeededFromLiveAuth() {
        return bgStateSeededFromLiveAuth;
    }

    AlarmManager.OnAlarmListener activeFuseAlarmListener() {
        return activeFuseAlarmListener;
    }

    boolean areOsNotificationsEnabled() {
        return notificationManager != null && notificationManager.areNotificationsEnabled();
    }

    boolean hasPostNotificationsRuntimePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return appContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return true;
    }

    boolean areNotificationsPermitted() {
        return hasPostNotificationsRuntimePermission() && areOsNotificationsEnabled();
    }

    void refreshNotificationPermissionState() {
        policy.setNotificationsPermitted(areNotificationsPermitted());
    }

    boolean isAuthAndIntegrityReady() {
        return integrityVerifiedAllowed && (authManager.loadSavedSession() != null);
    }

    int countWorkingSessions() {
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        int count = 0;
        for (int i = 0; i < sessions.size(); i++) {
            if (sessions.get(i).isWorking()) {
                count++;
            }
        }
        return count;
    }

    List<String> collectWorkingSessionIds() {
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s.isWorking()) {
                ids.add(s.sessionId());
            }
        }
        return ids;
    }

    void onActivityStarted(boolean readyToConnect) {
        refreshNotificationPermissionState();
        resetBackgroundTrackingState();
        boolean hasSavedSession = readyToConnect && isAuthAndIntegrityReady();
        policy.onActivityForegrounded(hasSavedSession, wsClient.isAuthenticated());
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
    }

    void onActivityStopped() {
        refreshNotificationPermissionState();
        boolean authReady = isAuthAndIntegrityReady();
        resetBackgroundTrackingState();
        List<TerminalSessionModel> liveSnapshot =
                (authReady && wsClient.isAuthenticated())
                        ? wsClient.snapshotSessions()
                        : Collections.emptyList();
        policy.onActivityStopped(
                authReady, authReady ? collectWorkingSessionIds() : Collections.emptyList());
        syncNetworkCallbackRegistration();
        if (policy.isNotificationsEnabled()
                && !policy.isActivityForegrounded()
                && policy.isFgsRunning()
                && authReady
                && wsClient.isAuthenticated()) {
            seedBackgroundActivityStates(
                    liveSnapshot, bgLastActivityStateBySession, bgObservedWorkingSessions);
            bgStateSeededFromLiveAuth = true;
        }
        notifyWatchUiObserver();
    }

    void onSignedOutOrLocked() {
        resetBackgroundTrackingState();
        policy.onSignedOutOrLocked();
        syncNetworkCallbackRegistration();
        wsClient.clearSessions();
        TerminalSessionDiskCache.WorkspacePrefs existingPrefs = diskCache.loadPrefs();
        TerminalSessionDiskCache.WorkspacePrefs scrubbedPrefs =
                (existingPrefs != null)
                        ? new TerminalSessionDiskCache.WorkspacePrefs(
                                existingPrefs.baseFontSp(),
                                existingPrefs.scalePolicy(),
                                "",
                                existingPrefs.autoWatchEnabled(),
                                existingPrefs.notifPromptShownOnce(),
                                existingPrefs.autoFollowEnabled(),
                                existingPrefs.scrollbackMaxLines(),
                                existingPrefs.keepaliveProfile(),
                                existingPrefs.defaultRawInputMode())
                        : null;
        diskCache.saveSessionsNow(Collections.emptyList(), scrubbedPrefs);
        if (notificationManager != null) {
            try {
                notificationManager.cancelAll();
            } catch (RuntimeException ignored) {
            }
        }
        notifyWatchUiObserver();
    }

    int onFgsPromotedOnLooper() {
        if (this.pendingFgsStartCount > 0) {
            this.pendingFgsStartCount--;
        }
        if (this.pendingFgsStartCount == 0) {
            this.lastPendingFgsStartElapsedMs = 0L;
        }
        return this.pendingFgsStartCount;
    }

    void onFgsPromotionDeniedOnLooper() {
        if (this.pendingFgsStartCount > 0) {
            this.pendingFgsStartCount--;
        }
        if (this.pendingFgsStartCount == 0) {
            this.lastPendingFgsStartElapsedMs = 0L;
        }
        resetBackgroundTrackingState();
        policy.onFgsStartDeniedByOs();
        syncNetworkCallbackRegistration();
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "watch_fgs", "Foreground Service promotion denied by OS");
        notifyWatchUiObserver();
    }

    void onUserStoppedWatchingFromShade() {
        resetBackgroundTrackingState();
        policy.onUserStoppedWatchingFromShade();
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
    }

    void onWatchServiceTimedOutByOs() {
        resetBackgroundTrackingState();
        policy.onOsForegroundTimeout();
        syncNetworkCallbackRegistration();
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "watch_fgs", "Foreground Service timed out by OS");
        notifyWatchUiObserver();
    }

    void dismissAlertForSession(String sessionId) {
        if (notificationManager == null || sessionId == null) {
            return;
        }
        String trimmed = sessionId.trim();
        if (!trimmed.isEmpty()) {
            try {
                notificationManager.cancel(ALERT_TAG_PREFIX + trimmed, NOTIF_ID_SESSION_ALERT);
            } catch (RuntimeException ignored) {
            }
        }
    }

    private void handlePolicyTimerTick() {
        policy.onTimerTick();
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
    }

    private void notifyWatchUiObserver() {
        Runnable obs = this.watchUiStateObserver;
        if (obs != null) {
            obs.run();
        }
    }

    static String effectiveSessionActivityState(TerminalSessionModel s) {
        if (s == null) {
            return TerminalSessionModel.STATE_IDLE;
        }
        if (!s.running()) {
            return s.isTaskFinished()
                    ? TerminalSessionModel.STATE_TASK_FINISHED
                    : TerminalSessionModel.STATE_IDLE;
        }
        String st = s.activityState();
        return (st == null || st.isEmpty()) ? TerminalSessionModel.STATE_IDLE : st;
    }

    static void clearTurnDedupForWorkingSessions(
            List<TerminalSessionModel> sessions, WatchLifecyclePolicy targetPolicy) {
        if (sessions == null || targetPolicy == null) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s == null || s.isCachedOfflineSnapshot() || s.sessionId() == null) {
                continue;
            }
            String sid = s.sessionId().trim();
            if (sid.isEmpty()) {
                continue;
            }
            if (s.running()
                    && TerminalSessionModel.STATE_WORKING.equals(
                            effectiveSessionActivityState(s))) {
                targetPolicy.clearSyntheticStateDedupForSession(sid);
            }
        }
    }

    static void seedBackgroundActivityStates(
            List<TerminalSessionModel> sessions, Map<String, String> stateMap) {
        seedBackgroundActivityStates(sessions, stateMap, null);
    }

    static void seedBackgroundActivityStates(
            List<TerminalSessionModel> sessions,
            Map<String, String> stateMap,
            Set<String> observedWorkingSessions) {
        stateMap.clear();
        if (observedWorkingSessions != null) {
            observedWorkingSessions.clear();
        }
        if (sessions == null) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s != null
                    && !s.isCachedOfflineSnapshot()
                    && s.sessionId() != null
                    && !s.sessionId().trim().isEmpty()) {
                String sid = s.sessionId().trim();
                String eff = effectiveSessionActivityState(s);
                stateMap.put(sid, eff);
                if (observedWorkingSessions != null
                        && s.running()
                        && TerminalSessionModel.STATE_WORKING.equals(eff)) {
                    observedWorkingSessions.add(sid);
                }
            }
        }
    }

    static void reconcileBackgroundStateCatchUp(
            List<TerminalSessionModel> sessions,
            Map<String, String> lastStateBySession,
            WatchLifecyclePolicy targetPolicy,
            List<String> currentWorkingIds,
            long nowEpochMs) {
        reconcileBackgroundStateCatchUp(
                sessions, lastStateBySession, null, targetPolicy, currentWorkingIds, nowEpochMs);
    }

    static void reconcileBackgroundStateCatchUp(
            List<TerminalSessionModel> sessions,
            Map<String, String> lastStateBySession,
            Set<String> observedWorkingSessions,
            WatchLifecyclePolicy targetPolicy,
            List<String> currentWorkingIds,
            long nowEpochMs) {
        if (sessions == null
                || lastStateBySession == null
                || targetPolicy == null
                || !targetPolicy.isNotificationsEnabled()
                || targetPolicy.isActivityForegrounded()
                || !targetPolicy.isFgsRunning()) {
            return;
        }
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s == null || s.isCachedOfflineSnapshot() || s.sessionId() == null) {
                continue;
            }
            String sid = s.sessionId().trim();
            if (sid.isEmpty()) {
                continue;
            }
            String curState = effectiveSessionActivityState(s);
            String prevState = lastStateBySession.get(sid);
            if (TerminalSessionModel.STATE_WORKING.equals(curState) && s.running()) {
                targetPolicy.clearSyntheticStateDedupForSession(sid);
                lastStateBySession.put(sid, curState);
                if (observedWorkingSessions != null) {
                    observedWorkingSessions.add(sid);
                }
                continue;
            }
            if (prevState == null) {
                lastStateBySession.put(sid, curState);
                if (observedWorkingSessions != null) {
                    observedWorkingSessions.remove(sid);
                }
                continue;
            }
            boolean wasObservedWorkingInSession =
                    TerminalSessionModel.STATE_WORKING.equals(prevState)
                            && (observedWorkingSessions == null
                                    || observedWorkingSessions.contains(sid));
            String synthAlertKind = null;
            if (wasObservedWorkingInSession
                    && s.running()
                    && TerminalSessionModel.STATE_NEEDS_INPUT.equals(curState)) {
                synthAlertKind = "NEEDS_INPUT";
            } else if (wasObservedWorkingInSession
                    && s.running()
                    && TerminalSessionModel.STATE_TASK_FINISHED.equals(curState)) {
                synthAlertKind = "TASK_FINISHED";
            }
            lastStateBySession.put(sid, curState);
            if (observedWorkingSessions != null) {
                observedWorkingSessions.remove(sid);
            }
            if (synthAlertKind != null && !targetPolicy.hasServerAlertedTurn(sid, synthAlertKind)) {
                String seqToken = "state-" + sid + "-" + curState;
                WatchLifecyclePolicy.AlertSignal fallback =
                        new WatchLifecyclePolicy.AlertSignal(
                                sid,
                                s.displayTitle(),
                                synthAlertKind,
                                s.previewLine(),
                                nowEpochMs,
                                0L,
                                seqToken,
                                curState,
                                s.activeCommand(),
                                s.exitCode());
                targetPolicy.onSessionAlert(fallback, currentWorkingIds);
            }
        }
    }

    // -------------------------------------------------------------------------
    // WatchLifecyclePolicy.Actions Implementation
    // -------------------------------------------------------------------------

    @Override
    public void startWatchFgsImmediate(
            List<String> watchedSessionIds, int workingCount, boolean pinned) {
        if (!policy.isNotificationsEnabled()) {
            policy.onFgsStartDeniedByOs();
            notifyWatchUiObserver();
            return;
        }
        Intent serviceIntent = new Intent(appContext, TerminalWatchService.class);
        serviceIntent.setAction(ACTION_START_WATCHING);
        try {
            ComponentName cn = appContext.startForegroundService(serviceIntent);
            if (cn == null) {
                policy.onFgsStartDeniedByOs();
                notifyWatchUiObserver();
                return;
            }
            this.pendingFgsStartCount++;
            this.lastPendingFgsStartElapsedMs = monotonicElapsedMs();
        } catch (RuntimeException ex) {
            DiagnosticRetrospectiveStore.recordEvent(
                    appContext,
                    "watch_fgs",
                    "startForegroundService threw " + ex.getClass().getSimpleName());
            policy.onFgsStartDeniedByOs();
            notifyWatchUiObserver();
        }
    }

    @Override
    public void updateWatchFgsStatus(int workingCount, boolean pinned) {
        if (notificationManager == null
                || !policy.isNotificationsEnabled()
                || !areNotificationsPermitted()
                || !policy.isFgsRunning()) {
            return;
        }
        try {
            notificationManager.notify(NOTIF_ID_WATCH_STATUS, buildWatchStatusNotification());
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void stopWatchFgsRemoveStatusOnly() {
        resetBackgroundTrackingState();
        expireStalePendingFgsStartsIfNeeded(monotonicElapsedMs());
        if (this.pendingFgsStartCount > 0) {
            // ADV1-AND-01: Never invoke stopSelf() or stopService() while AMS fgRequired tokens
            // are queued on the main looper awaiting startForeground() in onStartCommand().
            return;
        }
        try {
            TerminalWatchService liveService = TerminalWatchService.peekLiveInstance();
            if (liveService != null) {
                liveService.stopForegroundAndSelfImmediate();
            } else {
                appContext.stopService(new Intent(appContext, TerminalWatchService.class));
            }
        } catch (RuntimeException ignored) {
        }
        if (notificationManager != null) {
            try {
                notificationManager.cancel(NOTIF_ID_WATCH_STATUS);
            } catch (RuntimeException ignored) {
            }
        }
    }

    @Override
    public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {
        wsClient.setQuietWatchMode(quiet, watchedSessionIds);
    }

    @Override
    public void ensureSocketConnected() {
        if (isAuthAndIntegrityReady()) {
            wsClient.connect();
        }
    }

    @Override
    public void disconnectSocket() {
        wsClient.disconnect();
    }

    @Override
    public void postSessionAlertNotification(WatchLifecyclePolicy.AlertSignal alert) {
        if (notificationManager == null
                || !policy.isNotificationsEnabled()
                || !areNotificationsPermitted()) {
            return;
        }
        String sanitizedPreview =
                sanitizeTerminalPreview(alert.message(), MAX_ALERT_PREVIEW_CHARS);
        if (sanitizedPreview.isEmpty()) {
            sanitizedPreview =
                    "NEEDS_INPUT".equals(alert.alertKind())
                            ? "Terminal session is waiting for your input."
                            : "Terminal task completed.";
        }
        String singleLinePreview = extractSingleLinePreview(sanitizedPreview);

        String baseTitle =
                SessionNameStore.resolveDisplayName(appContext, alert.sessionId(), alert.title());
        String cmd = (alert.activeCommand() == null) ? "" : alert.activeCommand().trim();
        String conciseTitle =
                (!cmd.isEmpty() && !baseTitle.contains(cmd))
                        ? (baseTitle + " · " + cmd)
                        : baseTitle;

        final String channelId;
        final String notifTitle;
        final String category;
        final int accentColor;
        final String redactedBody;
        if ("NEEDS_INPUT".equals(alert.alertKind())) {
            channelId = CHANNEL_INPUT_NEEDED;
            notifTitle = "🟡 Input Needed: " + conciseTitle;
            category = Notification.CATEGORY_MESSAGE;
            accentColor = ThemePalette.DARK.amber;
            redactedBody = "Unlock to respond to terminal prompt";
        } else if ("SESSION_EXITED".equals(alert.alertKind())) {
            channelId = CHANNEL_TASK_FINISHED;
            notifTitle =
                    (alert.exitCode() == 0
                                    ? "✅ Session Finished: "
                                    : ("⏹ Session Exited (" + alert.exitCode() + "): "))
                            + conciseTitle;
            category = Notification.CATEGORY_STATUS;
            accentColor =
                    (alert.exitCode() == 0) ? ThemePalette.DARK.emerald : ThemePalette.DARK.amber;
            redactedBody = "Unlock to view terminal session";
        } else {
            channelId = CHANNEL_TASK_FINISHED;
            notifTitle = "✅ Turn Done: " + conciseTitle;
            category = Notification.CATEGORY_STATUS;
            accentColor = ThemePalette.DARK.emerald;
            redactedBody = "Unlock to view completed turn";
        }

        long eventTimeMs =
                (alert.timestampMs() > 0L) ? alert.timestampMs() : System.currentTimeMillis();

        Notification publicRedacted =
                new Notification.Builder(appContext, channelId)
                        .setSmallIcon(R.drawable.ic_stat_rogterm)
                        .setContentTitle(notifTitle)
                        .setContentText(redactedBody)
                        .setCategory(category)
                        .setColor(accentColor)
                        .setVisibility(Notification.VISIBILITY_PUBLIC)
                        .setShowWhen(true)
                        .setWhen(eventTimeMs)
                        .setAutoCancel(true)
                        .build();

        PendingIntent openSessionPi = buildOpenSessionPendingIntent(alert.sessionId());
        Notification.Action openTabAction =
                new Notification.Action.Builder(
                                Icon.createWithResource(appContext, R.drawable.ic_stat_rogterm),
                                "Open Tab",
                                openSessionPi)
                        .build();

        Notification privateAlert =
                new Notification.Builder(appContext, channelId)
                        .setSmallIcon(R.drawable.ic_stat_rogterm)
                        .setContentTitle(notifTitle)
                        .setContentText(singleLinePreview)
                        .setStyle(
                                new Notification.BigTextStyle()
                                        .bigText(sanitizedPreview)
                                        .setBigContentTitle(notifTitle))
                        .setContentIntent(openSessionPi)
                        .addAction(openTabAction)
                        .setAutoCancel(true)
                        .setShowWhen(true)
                        .setWhen(eventTimeMs)
                        .setCategory(category)
                        .setColor(accentColor)
                        .setVisibility(Notification.VISIBILITY_PRIVATE)
                        .setPublicVersion(publicRedacted)
                        .build();

        try {
            notificationManager.notify(
                    ALERT_TAG_PREFIX + alert.sessionId(), NOTIF_ID_SESSION_ALERT, privateAlert);
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void postOsTimeoutNotification() {
        if (notificationManager == null
                || !policy.isNotificationsEnabled()
                || !areNotificationsPermitted()) {
            return;
        }
        String title = "Background Watch Paused";
        String body =
                "Background watch paused (Android FGS time limit reached). Tap to reconnect.";
        PendingIntent openWorkspacePi = buildOpenSessionPendingIntent(null);
        Notification notice =
                new Notification.Builder(appContext, CHANNEL_TASK_FINISHED)
                        .setSmallIcon(R.drawable.ic_stat_rogterm)
                        .setContentTitle(title)
                        .setContentText(body)
                        .setStyle(
                                new Notification.BigTextStyle()
                                        .bigText(body)
                                        .setBigContentTitle(title))
                        .setContentIntent(openWorkspacePi)
                        .setAutoCancel(true)
                        .setCategory(Notification.CATEGORY_STATUS)
                        .setColor(ThemePalette.DARK.accentBlue)
                        .setVisibility(Notification.VISIBILITY_PUBLIC)
                        .build();
        try {
            notificationManager.notify(NOTIF_ID_WATCH_TIMEOUT, notice);
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void scheduleNextTimerCheck(long delayMs) {
        mainHandler.removeCallbacks(timerTickRunnable);
        mainHandler.postDelayed(timerTickRunnable, Math.max(0L, delayMs));
        syncSafetyFuseElapsedAlarm();
    }

    @Override
    public void cancelScheduledTimerChecks() {
        mainHandler.removeCallbacks(timerTickRunnable);
        cancelSafetyFuseElapsedAlarm();
    }

    private void syncSafetyFuseElapsedAlarm() {
        if (alarmManager == null) {
            return;
        }
        long fuseDeadline = policy.safetyFuseDeadlineElapsedMs();
        if (fuseDeadline > 0L && !policy.isActivityForegrounded() && policy.isFgsRunning()) {
            if (activeFuseAlarmListener == null || scheduledFuseAlarmDeadlineMs != fuseDeadline) {
                cancelSafetyFuseElapsedAlarm();
                final AlarmManager.OnAlarmListener token =
                        new AlarmManager.OnAlarmListener() {
                            @Override
                            public void onAlarm() {
                                if (activeFuseAlarmListener != this) {
                                    return;
                                }
                                activeFuseAlarmListener = null;
                                scheduledFuseAlarmDeadlineMs = -1L;
                                handlePolicyTimerTick();
                            }
                        };
                try {
                    alarmManager.set(
                            AlarmManager.ELAPSED_REALTIME,
                            fuseDeadline,
                            SAFETY_FUSE_ALARM_TAG,
                            token,
                            mainHandler);
                    activeFuseAlarmListener = token;
                    scheduledFuseAlarmDeadlineMs = fuseDeadline;
                } catch (RuntimeException ignored) {
                    activeFuseAlarmListener = null;
                    scheduledFuseAlarmDeadlineMs = -1L;
                }
            }
        } else {
            cancelSafetyFuseElapsedAlarm();
        }
    }

    private void cancelSafetyFuseElapsedAlarm() {
        AlarmManager.OnAlarmListener token = this.activeFuseAlarmListener;
        this.activeFuseAlarmListener = null;
        this.scheduledFuseAlarmDeadlineMs = -1L;
        if (alarmManager != null && token != null) {
            try {
                alarmManager.cancel(token);
            } catch (RuntimeException ignored) {
            }
        }
    }

    Notification buildWatchStatusNotification() {
        boolean authReady = isAuthAndIntegrityReady();
        List<TerminalSessionModel> sessions =
                authReady ? wsClient.snapshotSessions() : Collections.emptyList();
        int workingCount = 0;
        TerminalSessionModel firstWorking = null;
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            if (s.isWorking()) {
                workingCount++;
                if (firstWorking == null) {
                    firstWorking = s;
                }
            }
        }

        final String statusTitle;
        final String targetSessionId;
        if (!authReady) {
            statusTitle = "Chaos Term watch stopping…";
            targetSessionId = null;
        } else if (workingCount == 1 && firstWorking != null) {
            String base =
                    SessionNameStore.resolveDisplayName(
                            appContext, firstWorking.sessionId(), firstWorking.displayTitle());
            String cmd = firstWorking.activeCommand();
            String label = (!cmd.isEmpty() && !base.contains(cmd)) ? (base + " · " + cmd) : base;
            statusTitle = "Watching " + label + "…";
            targetSessionId = firstWorking.sessionId();
        } else if (workingCount > 1) {
            statusTitle = "Watching " + workingCount + " active Chaos tasks…";
            targetSessionId = (firstWorking != null) ? firstWorking.sessionId() : null;
        } else if (policy.isWatchPinned()) {
            statusTitle = "Watch pinned · waiting for Chaos task…";
            targetSessionId = null;
        } else {
            statusTitle = "Chaos Term background watch active…";
            targetSessionId = null;
        }

        String statusBody = "Quiet mTLS watch active (0 stream bytes) · auto-stops on alert";
        Notification.Action stopAction =
                new Notification.Action.Builder(
                                Icon.createWithResource(appContext, R.drawable.ic_stat_rogterm),
                                "Stop Watching",
                                buildStopWatchingPendingIntent())
                        .build();

        Notification.Builder builder =
                new Notification.Builder(appContext, CHANNEL_WATCH_STATUS)
                        .setSmallIcon(R.drawable.ic_stat_rogterm)
                        .setContentTitle(statusTitle)
                        .setContentText(statusBody)
                        .setContentIntent(buildOpenSessionPendingIntent(targetSessionId))
                        .addAction(stopAction)
                        .setOngoing(true)
                        .setOnlyAlertOnce(true)
                        .setShowWhen(false)
                        .setCategory(Notification.CATEGORY_SERVICE)
                        .setColor(ThemePalette.DARK.accentBlue)
                        .setVisibility(Notification.VISIBILITY_PUBLIC);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Api31Helper.applyImmediateForegroundBehavior(builder);
        }
        return builder.build();
    }

    private PendingIntent buildOpenSessionPendingIntent(String sessionId) {
        Intent openIntent = new Intent(appContext, MainActivity.class);
        openIntent.setAction(ACTION_OPEN_WATCHED_SESSION);
        String safeSid = (sessionId == null) ? "" : sessionId.trim();
        if (!safeSid.isEmpty()) {
            openIntent.setData(Uri.parse("rogterm://session/" + Uri.encode(safeSid)));
            openIntent.putExtra(EXTRA_TARGET_SESSION_ID, safeSid);
        } else {
            openIntent.setData(Uri.parse("rogterm://workspace"));
        }
        openIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int reqCode =
                safeSid.isEmpty() ? NOTIF_ID_WATCH_STATUS : (safeSid.hashCode() & 0x7FFFFFFF);
        return PendingIntent.getActivity(
                appContext,
                reqCode,
                openIntent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private PendingIntent buildStopWatchingPendingIntent() {
        Intent stopIntent = new Intent(ACTION_STOP_WATCHING);
        stopIntent.setPackage(appContext.getPackageName());
        return PendingIntent.getBroadcast(
                appContext,
                NOTIF_ID_WATCH_STATUS,
                stopIntent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private void registerNotificationChannelsIdempotent() {
        if (notificationManager == null) {
            return;
        }
        NotificationChannel statusCh =
                new NotificationChannel(
                        CHANNEL_WATCH_STATUS,
                        "Background Watch Status",
                        NotificationManager.IMPORTANCE_LOW);
        statusCh.setDescription("Quiet ongoing indicator while watching active Chaos Term tasks");
        statusCh.setShowBadge(false);
        statusCh.enableVibration(false);
        statusCh.setSound(null, null);
        statusCh.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);

        NotificationChannel inputCh =
                new NotificationChannel(
                        CHANNEL_INPUT_NEEDED,
                        "Agent Input & Approval Needed",
                        NotificationManager.IMPORTANCE_HIGH);
        inputCh.setDescription(
                "Alerts when an AI coding agent or CLI prompt requires user input");
        inputCh.setShowBadge(true);
        inputCh.enableVibration(true);
        inputCh.setVibrationPattern(new long[] {0L, 180L, 90L, 220L});
        inputCh.enableLights(true);
        inputCh.setLightColor(ThemePalette.DARK.amber);
        inputCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);

        NotificationChannel finishedCh =
                new NotificationChannel(
                        CHANNEL_TASK_FINISHED,
                        "Terminal Turn Done",
                        NotificationManager.IMPORTANCE_DEFAULT);
        finishedCh.setDescription("Alerts when a watched Chaos Term turn or task completes");
        finishedCh.setShowBadge(true);
        finishedCh.enableVibration(true);
        finishedCh.enableLights(true);
        finishedCh.setLightColor(ThemePalette.DARK.emerald);
        finishedCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);

        List<NotificationChannel> channels = new ArrayList<>(3);
        channels.add(statusCh);
        channels.add(inputCh);
        channels.add(finishedCh);
        notificationManager.createNotificationChannels(channels);
    }

    static String sanitizeTerminalPreview(String rawMessage, int maxChars) {
        if (rawMessage == null || rawMessage.isEmpty() || maxChars <= 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(Math.min(rawMessage.length(), maxChars));
        boolean lastWasNewline = true;
        for (int i = 0; i < rawMessage.length() && sb.length() < maxChars; i++) {
            char c = rawMessage.charAt(i);
            if (c == '\n') {
                if (!lastWasNewline) {
                    sb.append('\n');
                    lastWasNewline = true;
                }
            } else if (c == '\t') {
                sb.append(' ');
                lastWasNewline = false;
            } else if (c >= 0x20 && c != 0x7F) {
                sb.append(c);
                lastWasNewline = false;
            }
        }
        return sb.toString().trim();
    }

    private static String extractSingleLinePreview(String sanitizedMultiLine) {
        if (sanitizedMultiLine == null || sanitizedMultiLine.isEmpty()) {
            return "";
        }
        String oneLine =
                sanitizedMultiLine.replace('\n', ' ').replaceAll("\\s{2,}", " ").trim();
        if (oneLine.length() <= MAX_SINGLE_LINE_PREVIEW_CHARS) {
            return oneLine;
        }
        return oneLine.substring(0, MAX_SINGLE_LINE_PREVIEW_CHARS - 1).trim() + "…";
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.S)
    private static final class Api31Helper {
        static void applyImmediateForegroundBehavior(Notification.Builder builder) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.TIRAMISU)
    private static final class Api33Helper {
        static void registerNotExportedReceiver(
                Context context,
                BroadcastReceiver receiver,
                IntentFilter filter,
                String broadcastPermission,
                Handler scheduler) {
            context.registerReceiver(
                    receiver,
                    filter,
                    broadcastPermission,
                    scheduler,
                    Context.RECEIVER_NOT_EXPORTED);
        }
    }

    // -------------------------------------------------------------------------
    // MtlsWsClient.Listener Forwarding & Background Watch Hooks (Main Thread)
    // -------------------------------------------------------------------------

    @Override
    public void onServerClockSample(long serverTimestampMs, long clientWallNowMs) {
        policy.updateServerClockSample(serverTimestampMs, clientWallNowMs);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onServerClockSample(serverTimestampMs, clientWallNowMs);
        }
    }

    @Override
    public void onServerHealth(long serverTimestampMs, WsEnvelope.ServerHealthSnapshot health) {
        DiagnosticRetrospectiveStore.updateLatestServerHealth(serverTimestampMs, health);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onServerHealth(serverTimestampMs, health);
        }
    }

    @Override
    public void onServerCustomTitleSynced(
            String sessionId, String customTitle, boolean customTitleLocked) {
        SessionNameStore.syncServerCustomTitle(
                appContext, sessionId, customTitle, customTitleLocked);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onServerCustomTitleSynced(sessionId, customTitle, customTitleLocked);
        }
    }

    @Override
    public void onHandshaking(String host, int port) {
        policy.onTimerTick();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onHandshaking(host, port);
        }
    }

    @Override
    public void onConnected(String host, int port, List<TerminalSessionModel> sessions) {
        List<String> activeIds = new ArrayList<>(sessions.size());
        for (int i = 0; i < sessions.size(); i++) {
            activeIds.add(sessions.get(i).sessionId());
        }
        SessionNameStore.pruneStaleIds(appContext, activeIds);
        DiagnosticRetrospectiveStore.recordEvent(
                appContext,
                "ws_connected",
                "Authenticated session multiplexer (" + sessions.size() + " tabs)");
        clearTurnDedupForWorkingSessions(sessions, policy);
        List<String> workingIds = collectWorkingSessionIds();
        if (policy.isNotificationsEnabled()
                && !policy.isActivityForegrounded()
                && policy.isFgsRunning()) {
            if (!bgStateSeededFromLiveAuth) {
                seedBackgroundActivityStates(
                        sessions, bgLastActivityStateBySession, bgObservedWorkingSessions);
                bgStateSeededFromLiveAuth = true;
            } else {
                reconcileBackgroundStateCatchUp(
                        sessions,
                        bgLastActivityStateBySession,
                        bgObservedWorkingSessions,
                        policy,
                        workingIds,
                        System.currentTimeMillis());
            }
        } else {
            resetBackgroundTrackingState();
        }
        policy.onSessionsStateChanged(workingIds);
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onConnected(host, port, sessions);
        }
    }

    @Override
    public void onSessionsUpdated(
            List<TerminalSessionModel> sessions, String newlyStartedSessionId) {
        clearTurnDedupForWorkingSessions(sessions, policy);
        List<String> workingIds = collectWorkingSessionIds();
        if (policy.isNotificationsEnabled()
                && !policy.isActivityForegrounded()
                && policy.isFgsRunning()) {
            if (!bgStateSeededFromLiveAuth && wsClient.isAuthenticated()) {
                seedBackgroundActivityStates(
                        sessions, bgLastActivityStateBySession, bgObservedWorkingSessions);
                bgStateSeededFromLiveAuth = true;
            } else if (bgStateSeededFromLiveAuth) {
                reconcileBackgroundStateCatchUp(
                        sessions,
                        bgLastActivityStateBySession,
                        bgObservedWorkingSessions,
                        policy,
                        workingIds,
                        System.currentTimeMillis());
            }
        } else {
            resetBackgroundTrackingState();
        }
        policy.onSessionsStateChanged(workingIds);
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onSessionsUpdated(sessions, newlyStartedSessionId);
        }
    }

    @Override
    public void onTerminalFrameBatch() {
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onTerminalFrameBatch();
        }
    }

    @Override
    public void onOfflineReconnecting(int attempt, long nextDelayMs, String reason) {
        if (attempt == 1 || attempt % 5 == 0) {
            DiagnosticRetrospectiveStore.recordEvent(
                    appContext,
                    "ws_reconnect",
                    "Attempt #" + attempt + " in " + nextDelayMs + "ms: " + reason);
        }
        policy.onTimerTick();
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onOfflineReconnecting(attempt, nextDelayMs, reason);
        }
    }

    @Override
    public void onProtocolError(String diagnosticMessage) {
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "protocol_error", diagnosticMessage);
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onProtocolError(diagnosticMessage);
        }
    }

    @Override
    public void onSecurityAlert(String fatalSecurityMessage) {
        DiagnosticRetrospectiveStore.recordEvent(
                appContext, "security_alert", fatalSecurityMessage);
        this.integrityVerifiedAllowed = false;
        onSignedOutOrLocked();
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null) {
            ui.onSecurityAlert(fatalSecurityMessage);
        }
    }

    @Override
    public void onSessionAlert(MtlsWsClient.SessionAlertEvent alert) {
        if (alert == null) {
            return;
        }
        if (alert.sessionId() != null && !alert.sessionId().trim().isEmpty()) {
            String sid = alert.sessionId().trim();
            String mappedState;
            if ("NEEDS_INPUT".equals(alert.alertKind())) {
                mappedState = TerminalSessionModel.STATE_NEEDS_INPUT;
            } else if ("SESSION_EXITED".equals(alert.alertKind())) {
                mappedState = TerminalSessionModel.STATE_IDLE;
            } else {
                mappedState = TerminalSessionModel.STATE_TASK_FINISHED;
            }
            bgLastActivityStateBySession.put(sid, mappedState);
            bgObservedWorkingSessions.remove(sid);
        }
        WatchLifecyclePolicy.AlertSignal sig =
                new WatchLifecyclePolicy.AlertSignal(
                        alert.sessionId(),
                        alert.title(),
                        alert.alertKind(),
                        alert.message(),
                        alert.timestampMs(),
                        alert.alertSeq(),
                        alert.activityState(),
                        alert.activeCommand(),
                        alert.exitCode());
        boolean acceptedNew = policy.onSessionAlert(sig, collectWorkingSessionIds());
        syncNetworkCallbackRegistration();
        notifyWatchUiObserver();
        if (!acceptedNew) {
            return;
        }
        MtlsWsClient.Listener ui = this.attachedUi;
        if (ui != null && policy.isActivityForegrounded()) {
            ui.onSessionAlert(alert);
        }
    }

    @Override
    public void onUserSentInput(String sessionId) {
        policy.clearSyntheticStateDedupForSession(sessionId);
    }
}
