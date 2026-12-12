package io.shafthq.rogterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.ActionMode;
import android.view.HapticFeedbackConstants;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.FrameLayout;
import android.widget.ListView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import io.shafthq.rogterm.android.TerminalSessionDiskCache.KeepaliveProfile;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.BottomLockStateMachine;
import io.shafthq.rogterm.core.WsEnvelope;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Primary Chaos Pocket Terminal Android activity (API 29-35).
 * Orchestrates hardware keystore boot integrity, WebSocket lifecycle, responsive session drawer,
 * durable {@code onStop()} snapshot persistence, and cohesive package-private UI controllers.
 */
public final class MainActivity extends Activity
        implements MtlsWsClient.Listener,
                VerticalTabDrawerView.Callback,
                AuthAndLockScreensController.HostCallbacks,
                ViewportScrollAndZoomController.HostCallbacks,
                TerminalKeyDockController.HostCallbacks,
                TerminalCopySheetController.HostCallbacks,
                WorkspaceSettingsController.HostCallbacks,
                TerminalUiKit.WorkspaceChromeViews.ChromeActions {

    public static final int COLOR_VOID = 0xFF06080D;
    public static final int COLOR_CARBON = 0xFF10141C;
    public static final int COLOR_ELEVATED = 0xFF161C28;
    public static final int COLOR_BORDER = 0xFF5B6B82;
    public static final int COLOR_MOD_OFF_BORDER = 0xFF64748B;
    public static final int COLOR_DEEP_ION_TINT = 0xFF0E223D;
    public static final int COLOR_RAW_CYAN_TINT = 0xFF082433;
    public static final int COLOR_JUMP_PILL_FILL = 0xFF1B5FD6;
    public static final int COLOR_OPTICAL_WHITE = 0xFFF2F7FF;
    public static final int COLOR_MUTED = 0xFF94A3B8;
    public static final int COLOR_ION_BLUE = 0xFF2F7DFF;
    public static final int COLOR_ELECTRIC_CYAN = 0xFF61D4FF;
    public static final int COLOR_EMERALD = 0xFF22C55E;
    public static final int COLOR_AMBER = 0xFFF59E0B;
    public static final int COLOR_CYBERNETIC_RED = 0xFFFF3B4D;

    private static final long DRAWER_PREVIEW_THROTTLE_MS = 250L;
    private static final long DISK_CACHE_THROTTLE_MS = 2_000L;
    private static final String STATE_ACTIVE_SESSION_ID = "rogterm_state_active_session_id";
    private static final String STATE_PENDING_DEEP_LINK_SESSION_ID =
            "rogterm_state_pending_deep_link_session_id";

    public enum UiState {
        PERMISSION_DENIED,
        UNAUTHENTICATED,
        LOADING,
        OFFLINE,
        EMPTY,
        DEFAULT,
        PARTIAL,
        ERROR
    }

    private static volatile TerminalSessionDiskCache activeProcessDiskCache;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private TerminalWatchController watchController;
    private AndroidLockConfig lockConfig;
    private PhoneDeviceGuard deviceGuard;
    private GooglePkceAuthManager authManager;
    private MtlsWsClient wsClient;
    private TerminalSessionDiskCache diskCache;
    private TerminalSessionAdapter terminalAdapter;

    private TerminalUiKit.WorkspaceChromeViews chromeViews;
    private AuthAndLockScreensController authScreensController;
    private ViewportScrollAndZoomController viewportController;
    private TerminalKeyDockController keyDockController;
    private TerminalCopySheetController copySheetController;
    private WorkspaceSettingsController settingsController;

    private ThemePalette.ThemeMode themeMode = ThemePalette.ThemeMode.SYSTEM;
    private ThemePalette activePalette = ThemePalette.DARK;
    private boolean notificationsEnabled = true;
    private boolean autoWatchEnabled = true;
    private boolean headedSpawnMode = true;
    private boolean globalAutoFollowEnabled = true;
    private boolean defaultRawInputMode = false;
    private int scrollbackMaxLines = TerminalSessionDiskCache.DEFAULT_SCROLLBACK_MAX_LINES;
    private KeepaliveProfile keepaliveProfile = KeepaliveProfile.BALANCED;

    private boolean activityStarted = false;
    private boolean watchStartedForCurrentResume = false;
    private boolean pendingUiRefreshOnResume = false;
    private int lastInsetLeft = -1, lastInsetTop = -1, lastInsetRight = -1, lastInsetBottom = -1;

    private UiState currentUiState = UiState.LOADING;
    private String activeSessionId = null;
    private String pendingDeepLinkSessionId = null;
    private final Set<String> alertedUnreadSessionIds = new HashSet<>();
    private final Map<String, Long> lastSeenRevisionBySession = new HashMap<>();
    private final Set<String> unreadSessionIds = new HashSet<>();

    private final Predicate<TerminalSessionModel> autoViewportResizeGuard =
            s -> s != null && s.sessionId().equals(activeSessionId) && s.isMobilePtySynced();

    private long lastDiskCacheSaveUptimeMs = 0L;
    private String lastSnapshotSignature = null;
    private String lastRenderedSessionId = null;
    private long lastRenderedRevision = -1L;
    private long lastDrawerRenderUptimeMs = 0L;

    private Dialog activeModalDialog = null;
    private ActionMode activeActionMode = null;
    private Object backInvokedCallbackObj = null;
    private boolean backInvokedRegistered = false;

    private FrameLayout rootInsetsContainer;
    private View permissionDeniedView;
    private View unauthenticatedView;
    private FrameLayout workspaceOverlayRoot;
    private VerticalTabDrawerView verticalTabDrawer;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            // RETRO-CARBON-14: Non-destructive crash telemetry + targeted cache-restore poison-pill
            DiagnosticRetrospectiveStore.installNonDestructiveCrashHandlerOnce(
                    this, () -> activeProcessDiskCache);
            DiagnosticRetrospectiveStore diagStore =
                    DiagnosticRetrospectiveStore.getInstance(this);

            themeMode = ThemePalette.loadThemeMode(this);
            activePalette = ThemePalette.resolve(this, themeMode);
            notificationsEnabled = ThemePalette.loadNotificationsEnabled(this);
            configureEdgeToEdgeWindow();
            activePalette.applySystemBars(getWindow());

            watchController = TerminalWatchController.getInstance(this);
            watchController.setNotificationsEnabled(notificationsEnabled);
            lockConfig = watchController.lockConfig();
            deviceGuard = watchController.deviceGuard();
            headedSpawnMode = deviceGuard.loadDefaultHeadedMode();
            authManager = watchController.authManager();
            wsClient = watchController.wsClient();
            diskCache = watchController.diskCache();
            activeProcessDiskCache = diskCache;

            if (diagStore.consumeInterruptedCacheRestoreOnStartup(this, diskCache)) {
                wsClient.clearSessions();
            }

            terminalAdapter = new TerminalSessionAdapter(this);
            chromeViews = new TerminalUiKit.WorkspaceChromeViews(this, this);
            authScreensController =
                    new AuthAndLockScreensController(
                            this, lockConfig, deviceGuard, authManager, this);
            viewportController =
                    new ViewportScrollAndZoomController(
                            this, wsClient, terminalAdapter, mainHandler, this);
            keyDockController =
                    new TerminalKeyDockController(this, wsClient, mainHandler, this);
            copySheetController =
                    new TerminalCopySheetController(
                            this,
                            wsClient,
                            watchController,
                            terminalAdapter,
                            viewportController,
                            keyDockController,
                            this);
            settingsController =
                    new WorkspaceSettingsController(
                            this,
                            lockConfig,
                            deviceGuard,
                            authManager,
                            wsClient,
                            watchController,
                            viewportController,
                            this);
            watchController.attachUi(this, settingsController::notifyWatchRefresh);

            diagStore.armCacheRestoreBreadcrumb();
            try {
                TerminalSessionDiskCache.WorkspacePrefs prefs = diskCache.loadPrefs();
                if (prefs != null) {
                    viewportController.setInitialBaseFontAndPolicy(
                            prefs.baseFontSp(), prefs.scalePolicy());
                    if (prefs.lastActiveSessionId() != null
                            && !prefs.lastActiveSessionId().isEmpty()) {
                        activeSessionId = prefs.lastActiveSessionId();
                    }
                    autoWatchEnabled = prefs.autoWatchEnabled();
                    settingsController.setNotifPromptShownOnce(prefs.notifPromptShownOnce());
                    globalAutoFollowEnabled = prefs.autoFollowEnabled();
                    scrollbackMaxLines =
                            TerminalSessionDiskCache.sanitizeScrollbackLines(
                                    prefs.scrollbackMaxLines());
                    keepaliveProfile =
                            prefs.keepaliveProfile() != null
                                    ? prefs.keepaliveProfile()
                                    : KeepaliveProfile.BALANCED;
                    defaultRawInputMode = prefs.defaultRawInputMode();
                    TerminalSessionModel.setConfiguredScrollbackLines(scrollbackMaxLines);
                    wsClient.setForegroundPingIntervalSeconds(
                            keepaliveProfile.pingIntervalSeconds());
                    watchController.setAutoWatchEnabled(autoWatchEnabled);
                }

                // ADV1-AND-05: Bind identity-tracked field cleared in onDestroy() (zero Activity leak)
                wsClient.setAllowAutoViewportResize(autoViewportResizeGuard);

                if (wsClient.snapshotSessions().isEmpty()) {
                    List<TerminalSessionDiskCache.CachedSessionEntry> cachedSessions =
                            diskCache.loadSessions();
                    if (cachedSessions != null && !cachedSessions.isEmpty()) {
                        wsClient.restoreCachedSessions(cachedSessions);
                    }
                }
            } finally {
                diagStore.disarmCacheRestoreBreadcrumb();
            }

            if (savedInstanceState != null) {
                String savedActiveSid =
                        savedInstanceState.getString(STATE_ACTIVE_SESSION_ID, null);
                if (savedActiveSid != null && !savedActiveSid.trim().isEmpty()) {
                    activeSessionId = savedActiveSid.trim();
                }
                String savedPendingDeepLink =
                        savedInstanceState.getString(STATE_PENDING_DEEP_LINK_SESSION_ID, null);
                if (savedPendingDeepLink != null && !savedPendingDeepLink.trim().isEmpty()) {
                    pendingDeepLinkSessionId = savedPendingDeepLink.trim();
                }
            }

            String initialDeepLinkSid =
                    TerminalUiKit.extractAndConsumeDeepLinkSessionId(getIntent(), watchController);
            if (initialDeepLinkSid != null) {
                pendingDeepLinkSessionId = initialDeepLinkSid;
            }
            for (TerminalSessionModel restored : wsClient.snapshotSessions()) {
                lastSeenRevisionBySession.put(
                        restored.sessionId(), restored.buffer().outputRevision());
            }

            buildRootUiHierarchy();
            keyDockController.restoreInstanceState(savedInstanceState, defaultRawInputMode);
            terminalAdapter.attachListView(viewportController.terminalListView());
            terminalAdapter.setThemePalette(activePalette);
            terminalAdapter.setFontSizeSp(viewportController.effectiveFontSp());
            applyThemeToAllViews();
            viewportController.updateZoomAndFitUi(wsClient.getSession(activeSessionId));
            setContentView(rootInsetsContainer);
            installWindowInsetsHandling();
            syncDynamicPredictiveBackRegistration();

            if (watchController.isIntegrityVerifiedAllowed()
                    && authManager.loadSavedSession() != null
                    && wsClient.isAuthenticated()) {
                watchStartedForCurrentResume = true;
                watchController.onActivityStarted(true);
                refreshActiveSessionViewport(true, true);
                applyPendingDeepLinkIfAvailable();
            } else {
                chromeViews.loadingHandshakeEndpointText.setText(
                        "Verifying Android Hardware Keystore...");
                transitionToState(UiState.LOADING);
                if (!wsClient.snapshotSessions().isEmpty()) {
                    refreshActiveSessionViewport(true, true);
                }
                evaluateIntegrityAndBoot(getIntent());
            }
        } catch (Throwable fatalBootError) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "boot_error",
                            Thread.currentThread().getName(),
                            fatalBootError);
            setContentView(
                    AuthAndLockScreensController.buildFallbackDiagnosticScreen(
                            this, fatalBootError));
        }
    }

    @SuppressWarnings("deprecation")
    private void configureEdgeToEdgeWindow() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                && Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            getWindow().setDecorFitsSystemWindows(false);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (isFinishing() || isDestroyed()) {
            return;
        }
        setIntent(intent);
        try {
            if (intent != null
                    && intent.getBooleanExtra(OAuthRedirectActivity.EXTRA_AUTH_COMPLETED, false)) {
                evaluateIntegrityAndBoot(intent);
                return;
            }
            String deepLinkSid =
                    TerminalUiKit.extractAndConsumeDeepLinkSessionId(intent, watchController);
            if (deepLinkSid != null) {
                pendingDeepLinkSessionId = deepLinkSid;
            }
            if (watchController != null
                    && watchController.isIntegrityVerifiedAllowed()
                    && authManager != null
                    && authManager.loadSavedSession() != null
                    && currentUiState != UiState.PERMISSION_DENIED
                    && currentUiState != UiState.UNAUTHENTICATED) {
                watchStartedForCurrentResume = true;
                watchController.onActivityStarted(true);
                applyPendingDeepLinkIfAvailable();
                return;
            }
            evaluateIntegrityAndBoot(intent);
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "new_intent_error",
                            Thread.currentThread().getName(),
                            t);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        activityStarted = true;
        try {
            if (watchController != null) {
                if (!watchStartedForCurrentResume) {
                    watchStartedForCurrentResume = true;
                    watchController.onActivityStarted(isWorkspaceAuthenticatedState());
                }
                if (activeSessionId != null) {
                    watchController.dismissAlertForSession(activeSessionId);
                }
            }
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "on_start_error",
                            Thread.currentThread().getName(),
                            t);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        activityStarted = true;
        try {
            ThemePalette resolved = ThemePalette.resolve(this, themeMode);
            if (resolved != activePalette) {
                activePalette = resolved;
                applyThemeToAllViews();
            } else if (activePalette != null) {
                activePalette.applySystemBars(getWindow());
            }
            if (watchController != null) {
                watchController.refreshNotificationPermissionState();
                if (!watchStartedForCurrentResume) {
                    watchStartedForCurrentResume = true;
                    watchController.onActivityStarted(isWorkspaceAuthenticatedState());
                }
                if (activeSessionId != null) {
                    watchController.dismissAlertForSession(activeSessionId);
                }
                applyPendingDeepLinkIfAvailable();
                settingsController.notifyWatchRefresh();
            }
            if (pendingUiRefreshOnResume) {
                pendingUiRefreshOnResume = false;
                refreshActiveSessionViewport(true, false);
            }
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "on_resume_error",
                            Thread.currentThread().getName(),
                            t);
        }
    }

    private boolean isWorkspaceAuthenticatedState() {
        return currentUiState != UiState.LOADING
                && currentUiState != UiState.PERMISSION_DENIED
                && currentUiState != UiState.UNAUTHENTICATED;
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (outState != null) {
            if (activeSessionId != null && !activeSessionId.isEmpty()) {
                outState.putString(STATE_ACTIVE_SESSION_ID, activeSessionId);
            }
            if (pendingDeepLinkSessionId != null && !pendingDeepLinkSessionId.isEmpty()) {
                outState.putString(STATE_PENDING_DEEP_LINK_SESSION_ID, pendingDeepLinkSessionId);
            }
            if (keyDockController != null) {
                keyDockController.saveInstanceState(outState);
            }
        }
    }

    @Override
    protected void onPause() {
        persistWorkspaceSnapshotAsync();
        super.onPause();
    }

    @Override
    protected void onStop() {
        activityStarted = false;
        watchStartedForCurrentResume = false;
        if (keyDockController != null) {
            keyDockController.onStopCleanup();
        }
        try {
            if (watchController != null && !isChangingConfigurations()) {
                watchController.onActivityStopped();
            }
            persistWorkspaceSnapshotDeduplicatedOnStop();
        } catch (Throwable t) {
            DiagnosticRetrospectiveStore.getInstance(this)
                    .recordThrowable(
                            System.currentTimeMillis(),
                            "on_stop_error",
                            Thread.currentThread().getName(),
                            t);
        }
        super.onStop();
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (terminalAdapter != null && level >= TRIM_MEMORY_UI_HIDDEN) {
            terminalAdapter.trimMemory();
        }
    }

    @Override
    public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (settingsController != null) {
            settingsController.handleRequestPermissionsResult(requestCode, grantResults);
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        ThemePalette resolved = ThemePalette.resolve(newConfig, themeMode);
        if (resolved != activePalette) {
            activePalette = resolved;
            applyThemeToAllViews();
        }
        chromeViews.applyResponsiveChrome(newConfig);
        chromeViews.updateResponsiveRailPlacement(newConfig, verticalTabDrawer);
        keyDockController.updatePrimaryKeyStripFlexWeights(newConfig);
        viewportController.updateZoomAndFitUi(
                wsClient != null ? wsClient.getSession(activeSessionId) : null);
        viewportController.recalculateViewportAndArbitrate(false, false);
        ListView lv = viewportController.terminalListView();
        if (lv != null) {
            lv.post(
                    () -> {
                        viewportController.recalculateViewportAndArbitrate(false, false);
                        refreshActiveSessionViewport(false, true);
                    });
        }
    }

    @Override
    protected void onDestroy() {
        if (keyDockController != null) {
            keyDockController.onDestroyCleanup();
        }
        if (chromeViews != null) {
            chromeViews.onDestroyCleanup();
        }
        if (authScreensController != null) {
            authScreensController.shutdownCleanup();
        }
        if (settingsController != null) {
            settingsController.clearActiveSettingsRefreshHook();
        }
        mainHandler.removeCallbacksAndMessages(null);
        if (activeModalDialog != null && activeModalDialog.isShowing()) {
            try {
                activeModalDialog.dismiss();
            } catch (RuntimeException ignored) {
            }
        }
        activeModalDialog = null;
        activeActionMode = null;
        unregisterPredictiveBackIfRegistered();
        if (terminalAdapter != null) {
            terminalAdapter.attachListView(null);
        }
        if (wsClient != null) {
            wsClient.clearAllowAutoViewportResize(autoViewportResizeGuard);
        }
        if (watchController != null) {
            watchController.detachUi(this);
        }
        super.onDestroy();
    }

    @Override
    public void onActionModeStarted(ActionMode mode) {
        super.onActionModeStarted(mode);
        this.activeActionMode = mode;
    }

    @Override
    public void onActionModeFinished(ActionMode mode) {
        if (this.activeActionMode == mode) {
            this.activeActionMode = null;
        }
        super.onActionModeFinished(mode);
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        if (verticalTabDrawer != null && verticalTabDrawer.isOverlayDrawerOpen()) {
            verticalTabDrawer.closeDrawer();
            return;
        }
        if (copySheetController != null && copySheetController.isFindInScrollbackOpen()) {
            copySheetController.closeFindInScrollback();
            syncDynamicPredictiveBackRegistration();
            return;
        }
        super.onBackPressed();
    }

    @Override
    public void onDrawerOpenStateChanged(boolean overlayOpen) {
        syncDynamicPredictiveBackRegistration();
    }

    private void syncDynamicPredictiveBackRegistration() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return;
        }
        boolean shouldIntercept =
                verticalTabDrawer != null && verticalTabDrawer.isOverlayDrawerOpen();
        if (shouldIntercept && !backInvokedRegistered) {
            OnBackInvokedCallback cb =
                    () -> {
                        if (verticalTabDrawer != null && verticalTabDrawer.isOverlayDrawerOpen()) {
                            verticalTabDrawer.closeDrawer();
                        }
                    };
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, cb);
            this.backInvokedCallbackObj = cb;
            this.backInvokedRegistered = true;
        } else if (!shouldIntercept && backInvokedRegistered) {
            unregisterPredictiveBackIfRegistered();
        }
    }

    private void unregisterPredictiveBackIfRegistered() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && backInvokedRegistered
                && backInvokedCallbackObj instanceof OnBackInvokedCallback cb) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(cb);
            backInvokedCallbackObj = null;
            backInvokedRegistered = false;
        }
    }

    @Override
    public void showTrackedDialog(final Dialog dialog) {
        if (dialog == null || isFinishing() || isDestroyed()) {
            return;
        }
        if (activeModalDialog != null
                && activeModalDialog != dialog
                && activeModalDialog.isShowing()) {
            try {
                activeModalDialog.dismiss();
            } catch (RuntimeException ignored) {
            }
        }
        activeModalDialog = dialog;
        dialog.setOnDismissListener(
                d -> {
                    if (activeModalDialog == dialog) {
                        activeModalDialog = null;
                        if (settingsController != null) {
                            settingsController.clearActiveSettingsRefreshHook();
                        }
                    }
                });
        try {
            dialog.show();
        } catch (RuntimeException ignored) {
            if (activeModalDialog == dialog) {
                activeModalDialog = null;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Durable Disk Snapshot Persistence (RETRO-CARBON-14)
    // -------------------------------------------------------------------------

    private TerminalSessionDiskCache.WorkspacePrefs currentWorkspacePrefs() {
        return new TerminalSessionDiskCache.WorkspacePrefs(
                viewportController.baseFontSp(),
                viewportController.scalePolicy(),
                activeSessionId,
                autoWatchEnabled,
                settingsController != null && settingsController.isNotifPromptShownOnce(),
                globalAutoFollowEnabled,
                scrollbackMaxLines,
                keepaliveProfile,
                defaultRawInputMode);
    }

    private boolean isSnapshotPersistenceBlockedByAuthState() {
        return currentUiState == UiState.PERMISSION_DENIED
                || currentUiState == UiState.UNAUTHENTICATED;
    }

    private void persistWorkspaceSnapshotThrottled() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        if (SystemClock.uptimeMillis() - lastDiskCacheSaveUptimeMs < DISK_CACHE_THROTTLE_MS) {
            return;
        }
        persistWorkspaceSnapshotAsync();
    }

    private void persistWorkspaceSnapshotAsync() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        lastSnapshotSignature = TerminalSessionDiskCache.computeSnapshotSignature(sessions, prefs);
        diskCache.saveSessionsAsync(sessions, prefs);
    }

    private void persistWorkspaceSnapshotDeduplicatedOnStop() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        String sig = TerminalSessionDiskCache.computeSnapshotSignature(sessions, prefs);
        if (sig.equals(lastSnapshotSignature)) {
            diskCache.awaitPendingAsyncFlush(120L);
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        lastSnapshotSignature = sig;
        diskCache.saveSessionsNow(sessions, prefs);
    }

    @Override
    public void persistWorkspaceSnapshotNow() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        lastSnapshotSignature = TerminalSessionDiskCache.computeSnapshotSignature(sessions, prefs);
        diskCache.saveSessionsNow(sessions, prefs);
    }

    // -------------------------------------------------------------------------
    // Hardware Keystore Boot Integrity & UI Hierarchy Construction
    // -------------------------------------------------------------------------

    private void evaluateIntegrityAndBoot(final Intent incomingIntent) {
        authScreensController.evaluateIntegrityAsync(
                integrity -> applyIntegrityResultOnUi(integrity, incomingIntent),
                uiErr ->
                        setContentView(
                                AuthAndLockScreensController.buildFallbackDiagnosticScreen(
                                        this, uiErr)));
    }

    private void applyIntegrityResultOnUi(
            PhoneDeviceGuard.IntegrityStatus integrity, Intent incomingIntent) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (!integrity.allowed()) {
            resetWorkspaceForLockedOrSignedOutState();
            if (watchController != null) {
                watchController.setIntegrityVerifiedAllowed(false);
                watchController.onSignedOutOrLocked();
            } else {
                wsClient.disconnect();
                wsClient.clearSessions();
            }
            authScreensController.bindPermissionDeniedFailure(
                    integrity.failureReason(), integrity.diagnosticCode());
            transitionToState(UiState.PERMISSION_DENIED);
            return;
        }
        if (watchController != null) {
            watchController.setIntegrityVerifiedAllowed(true);
        }
        authScreensController.bindIntegrityVerifiedStatus(integrity);

        if (incomingIntent != null
                && incomingIntent.getBooleanExtra(
                        OAuthRedirectActivity.EXTRA_AUTH_COMPLETED, false)) {
            boolean ok =
                    incomingIntent.getBooleanExtra(OAuthRedirectActivity.EXTRA_AUTH_SUCCESS, false);
            String err = incomingIntent.getStringExtra(OAuthRedirectActivity.EXTRA_AUTH_ERROR);
            incomingIntent.removeExtra(OAuthRedirectActivity.EXTRA_AUTH_COMPLETED);
            if (!ok && err != null && !err.isEmpty()) {
                Toast.makeText(this, err, Toast.LENGTH_LONG).show();
            }
        }

        if (authManager.loadSavedSession() == null) {
            resetWorkspaceForLockedOrSignedOutState();
            if (watchController != null) {
                watchController.onSignedOutOrLocked();
            } else {
                wsClient.disconnect();
                wsClient.clearSessions();
            }
            authScreensController.refreshUnauthenticatedEndpointInputs();
            transitionToState(UiState.UNAUTHENTICATED);
            return;
        }

        if (wsClient.isAuthenticated()) {
            refreshActiveSessionViewport(true, true);
            applyPendingDeepLinkIfAvailable();
        } else {
            transitionToState(UiState.LOADING);
            if (!wsClient.snapshotSessions().isEmpty()) {
                refreshActiveSessionViewport(true, true);
            }
            wsClient.connect();
        }
    }

    private void resetWorkspaceForLockedOrSignedOutState() {
        keyDockController.clearAllPendingSessionWireTasks();
        activeSessionId = null;
        pendingDeepLinkSessionId = null;
        alertedUnreadSessionIds.clear();
        unreadSessionIds.clear();
        lastSeenRevisionBySession.clear();
        chromeViews.dismissForegroundAlertHudChip();
        keyDockController.dismissCommandEchoChipImmediate();
        lastSnapshotSignature =
                TerminalSessionDiskCache.computeSnapshotSignature(
                        Collections.emptyList(), currentWorkspacePrefs());
    }

    private void buildRootUiHierarchy() {
        rootInsetsContainer = new FrameLayout(this);
        rootInsetsContainer.setBackgroundColor(activePalette.bgVoid);
        permissionDeniedView = authScreensController.buildPermissionDeniedScreen();
        unauthenticatedView = authScreensController.buildUnauthenticatedScreen();
        verticalTabDrawer = new VerticalTabDrawerView(this, this);
        verticalTabDrawer.setDialogShower(this::showTrackedDialog);
        workspaceOverlayRoot =
                chromeViews.buildAuthenticatedWorkspace(
                        currentPalette(),
                        verticalTabDrawer,
                        viewportController,
                        keyDockController,
                        copySheetController);

        int match = ViewGroup.LayoutParams.MATCH_PARENT;
        rootInsetsContainer.addView(permissionDeniedView, new FrameLayout.LayoutParams(match, match));
        rootInsetsContainer.addView(unauthenticatedView, new FrameLayout.LayoutParams(match, match));
        rootInsetsContainer.addView(workspaceOverlayRoot, new FrameLayout.LayoutParams(match, match));

        Configuration cfg = getResources().getConfiguration();
        chromeViews.updateResponsiveRailPlacement(cfg, verticalTabDrawer);
        keyDockController.updatePrimaryKeyStripFlexWeights(cfg);
    }

    private void installWindowInsetsHandling() {
        rootInsetsContainer.setOnApplyWindowInsetsListener(
                (v, insets) -> {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        Insets combined =
                                insets.getInsets(
                                        WindowInsets.Type.systemBars() | WindowInsets.Type.ime());
                        keyDockController.updateImeToggleUi(
                                insets.isVisible(WindowInsets.Type.ime()));
                        applyWindowPaddingIfChanged(
                                v, combined.left, combined.top, combined.right, combined.bottom);
                        return WindowInsets.CONSUMED;
                    }
                    return applyLegacyInsetsApi29(v, insets);
                });
    }

    @SuppressWarnings("deprecation")
    private WindowInsets applyLegacyInsetsApi29(View v, WindowInsets insets) {
        keyDockController.updateImeToggleUi(insets.getSystemWindowInsetBottom() > dp(120));
        applyWindowPaddingIfChanged(
                v,
                insets.getSystemWindowInsetLeft(),
                insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(),
                insets.getSystemWindowInsetBottom());
        return insets.consumeSystemWindowInsets();
    }

    private void applyWindowPaddingIfChanged(View v, int left, int top, int right, int bottom) {
        if (left != lastInsetLeft
                || top != lastInsetTop
                || right != lastInsetRight
                || bottom != lastInsetBottom) {
            lastInsetLeft = left;
            lastInsetTop = top;
            lastInsetRight = right;
            lastInsetBottom = bottom;
            v.setPadding(left, top, right, bottom);
            if (activityStarted && viewportController.shouldAutoFollowNow()) {
                viewportController.jumpToBottomDeterministically();
            }
        }
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (event != null
                && workspaceOverlayRoot != null
                && workspaceOverlayRoot.getVisibility() == View.VISIBLE
                && (activeModalDialog == null || !activeModalDialog.isShowing())
                && (verticalTabDrawer == null || !verticalTabDrawer.isOverlayDrawerOpen())) {
            if (keyDockController.interceptActivityKeyEvent(
                    event,
                    activeActionMode,
                    viewportController.terminalListView(),
                    super::dispatchKeyEvent)) {
                return true;
            }
        }
        return super.dispatchKeyEvent(event);
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent ev) {
        if (workspaceOverlayRoot != null
                && workspaceOverlayRoot.getVisibility() == View.VISIBLE
                && verticalTabDrawer != null
                && !verticalTabDrawer.isPinnedMode()) {
            viewportController.onDispatchTouchEvent(ev);
        }
        return super.dispatchTouchEvent(ev);
    }

    private void transitionToState(UiState nextState) {
        this.currentUiState = nextState;
        permissionDeniedView.setVisibility(
                nextState == UiState.PERMISSION_DENIED ? View.VISIBLE : View.GONE);
        unauthenticatedView.setVisibility(
                nextState == UiState.UNAUTHENTICATED ? View.VISIBLE : View.GONE);
        boolean showWorkspace =
                nextState != UiState.PERMISSION_DENIED && nextState != UiState.UNAUTHENTICATED;
        workspaceOverlayRoot.setVisibility(showWorkspace ? View.VISIBLE : View.GONE);
        if (showWorkspace) {
            chromeViews.applyWorkspaceUiState(
                    nextState, wsClient != null && !wsClient.snapshotSessions().isEmpty());
        }
    }

    @Override
    public void refreshActiveSessionViewport(
            boolean forceDrawerUpdate, boolean forceViewportUpdate) {
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        if (activeSessionId == null || wsClient.getSession(activeSessionId) == null) {
            activeSessionId = sessions.isEmpty() ? null : sessions.get(0).sessionId();
        }

        unreadSessionIds.clear();
        boolean anyUnreadNeedsInput = false;
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            String sid = s.sessionId();
            long rev = s.buffer().outputRevision();
            if (sid.equals(activeSessionId)) {
                lastSeenRevisionBySession.put(sid, rev);
                alertedUnreadSessionIds.remove(sid);
            } else {
                Long seen = lastSeenRevisionBySession.get(sid);
                if (seen == null) {
                    lastSeenRevisionBySession.put(sid, rev);
                } else if (rev > seen || alertedUnreadSessionIds.contains(sid)) {
                    unreadSessionIds.add(sid);
                    if (s.needsInput()) {
                        anyUnreadNeedsInput = true;
                    }
                }
            }
        }
        chromeViews.updateTabCounterAndBadge(
                sessions.size(),
                !unreadSessionIds.isEmpty(),
                anyUnreadNeedsInput,
                currentPalette());

        if (verticalTabDrawer.isPinnedMode() || verticalTabDrawer.isDrawerOpen()) {
            long nowMs = SystemClock.uptimeMillis();
            if (forceDrawerUpdate
                    || (nowMs - lastDrawerRenderUptimeMs >= DRAWER_PREVIEW_THROTTLE_MS)) {
                lastDrawerRenderUptimeMs = nowMs;
                verticalTabDrawer.renderSessions(
                        sessions,
                        activeSessionId,
                        Collections.unmodifiableSet(unreadSessionIds),
                        SessionNameStore.loadAll(this));
            }
        } else if (forceDrawerUpdate && sessions.isEmpty()) {
            verticalTabDrawer.renderSessions(
                    sessions, activeSessionId, Collections.emptySet(), SessionNameStore.loadAll(this));
        }

        TerminalSessionModel active = wsClient.getSession(activeSessionId);
        if (active == null) {
            lastRenderedSessionId = null;
            lastRenderedRevision = -1L;
            chromeViews.bindNoActiveSessionHeader(
                    deviceGuard.loadLanHost() + ":" + deviceGuard.loadLanPort());
            terminalAdapter.submitLines(null);
            viewportController.syncJumpPillUi();
            viewportController.updateZoomAndFitUi(null);
            if (wsClient.isAuthenticated()) {
                if (currentUiState != UiState.LOADING && currentUiState != UiState.OFFLINE) {
                    transitionToState(UiState.EMPTY);
                }
                persistWorkspaceSnapshotThrottled();
            }
            return;
        }

        if (!active.isReplayInProgress() && viewportController.isViewportMeasured()) {
            if (active.sessionId().equals(viewportController.pendingPostReplayMobileSyncSessionId())
                    && wsClient.isAuthenticated()) {
                viewportController.clearPendingPostReplayMobileSync();
                viewportController.performMobilePtySync(active, true);
            } else {
                viewportController.recalculateViewportAndArbitrate(false, false);
            }
        } else {
            viewportController.updateZoomAndFitUi(active);
        }

        String conciseTitle =
                SessionNameStore.resolveDisplayName(this, active.sessionId(), active.displayTitle());
        chromeViews.bindActiveSessionHeader(
                active, conciseTitle, wsClient.isAuthenticated(), currentPalette());

        // RETRO-CARBON-15: Refresh line list without evicting preserved SpannedString LruCache
        boolean geometryOrBufferUpdated = active.consumeCacheInvalidationPending();
        long currentRev = active.buffer().outputRevision();
        boolean sameSession = active.sessionId().equals(lastRenderedSessionId);
        if (forceViewportUpdate
                || geometryOrBufferUpdated
                || !sameSession
                || currentRev != lastRenderedRevision) {
            lastRenderedSessionId = active.sessionId();
            lastRenderedRevision = currentRev;

            // ADV2-UX-03: Strict primary-screen committed line delta (0 on ?1049h alt-screen, reflow, and replay)
            int addedLines = sameSession ? active.consumeNewlyCommittedPrimaryLines() : 0;
            if (!sameSession) {
                active.consumeNewlyCommittedPrimaryLines();
            }
            terminalAdapter.submitLines(active.buffer().snapshotLines(true));
            copySheetController.refreshFindMatchesOnOutputIfOpen();

            BottomLockStateMachine lock = viewportController.activeBottomLock();
            if (active.buffer().isInAltScreen()) {
                viewportController.syncJumpPillUi();
            } else if (globalAutoFollowEnabled && lock.shouldAutoFollow()) {
                if (!viewportController.isActiveListTouchDown()) {
                    if (forceViewportUpdate
                            || !sameSession
                            || lock.state()
                                    == BottomLockStateMachine.PinState.PROGRAMMATIC_JUMPING) {
                        viewportController.jumpToBottomDeterministically();
                    } else {
                        viewportController.followBottomIfPinned();
                    }
                }
            } else if (addedLines > 0 && !forceViewportUpdate && !active.isReplayInProgress()) {
                viewportController.onNewOutputLinesWhileUnpinned(
                        addedLines, globalAutoFollowEnabled);
            } else {
                viewportController.syncJumpPillUi();
            }
        }

        if (wsClient.isAuthenticated()) {
            transitionToState(
                    active.partialReplay() && !chromeViews.isPartialBannerDismissed()
                            ? UiState.PARTIAL
                            : UiState.DEFAULT);
            persistWorkspaceSnapshotThrottled();
        }
    }

    // -------------------------------------------------------------------------
    // VerticalTabDrawerView.Callback & MtlsWsClient.Listener
    // -------------------------------------------------------------------------

    @Override
    public void onDrawerOpened() {
        if (wsClient != null) {
            lastDrawerRenderUptimeMs = SystemClock.uptimeMillis();
            verticalTabDrawer.renderSessions(
                    wsClient.snapshotSessions(),
                    activeSessionId,
                    Collections.unmodifiableSet(unreadSessionIds),
                    SessionNameStore.loadAll(this));
        }
    }

    @Override
    public void onRenameSessionRequested(TerminalSessionModel session) {
        if (session != null) {
            copySheetController.showRenameChatDialog(session);
        }
    }

    @Override
    public void onSelectSession(String sessionId) {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        if (sessionId != null && watchController != null) {
            watchController.dismissAlertForSession(sessionId);
        }
        if (sessionId != null
                && sessionId.equals(chromeViews.foregroundAlertTargetSessionId())) {
            chromeViews.dismissForegroundAlertHudChip();
        }
        if (sessionId != null) {
            alertedUnreadSessionIds.remove(sessionId);
        }
        if (sessionId == null || sessionId.equals(activeSessionId)) {
            return;
        }
        keyDockController.clearLatchedModifiersOnly();
        keyDockController.dismissCommandEchoChipImmediate();
        viewportController.releaseMobileSizeOnTabSwitch(sessionId);

        if (keyDockController.commandEditText() != null) {
            keyDockController.commandEditText().resetVirtualComposingState();
        }
        activeSessionId = sessionId;
        chromeViews.resetPartialBannerDismissed();
        TerminalSessionModel selected = wsClient.getSession(sessionId);
        if (selected != null) {
            lastSeenRevisionBySession.put(sessionId, selected.buffer().outputRevision());
            if (selected.partialReplay()
                    && !selected.hasRequestedFullHistory()
                    && wsAuthed) {
                wsClient.requestFullSessionAttach(sessionId);
            }
        }

        viewportController.recalculateViewportAndArbitrate(false, false);
        refreshActiveSessionViewport(true, true);
        if (viewportController.shouldAutoFollowNow()) {
            viewportController.jumpToBottomDeterministically();
        } else {
            viewportController.syncJumpPillUi();
        }
        keyDockController.ensureEditorFocusedForModifierChord();
        persistWorkspacePrefsAsync();
    }

    @Override
    public void onQuickNewTerminal() {
        int nextIdx = wsClient.snapshotSessions().size() + 1;
        int spawnCols =
                viewportController.isViewportMeasured() ? viewportController.basePhoneCols() : 80;
        int spawnRows =
                viewportController.isViewportMeasured() ? viewportController.basePhoneRows() : 24;
        wsClient.startSession(
                "term-" + nextIdx, "~", "/bin/bash", "tmux", headedSpawnMode, spawnCols, spawnRows);
    }

    @Override
    public void onCustomNewTerminalDialog() {
        copySheetController.showCustomNewTerminalDialog();
    }

    @Override
    public void onStopSessionRequested(final TerminalSessionModel session) {
        copySheetController.showStopSessionDialog(session);
    }

    @Override
    public void onHandshaking(String host, int port) {
        chromeViews.loadingHandshakeEndpointText.setText(
                host + ":" + port + " (TLSv1.3 + SPKI Pin)");
        transitionToState(UiState.LOADING);
    }

    @Override
    public void onConnected(String host, int port, List<TerminalSessionModel> sessions) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        DiagnosticRetrospectiveStore.recordEvent(
                this, "ws_connected", "Authenticated session (" + sessions.size() + " tabs)");
        viewportController.resetResizeArbitratorOnReconnect();
        Set<String> liveIds = new HashSet<>(sessions.size() * 2);
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            s.setMobilePtySynced(false);
            lastSeenRevisionBySession.put(s.sessionId(), s.buffer().outputRevision());
            liveIds.add(s.sessionId());
        }
        if (!liveIds.isEmpty()) {
            SessionNameStore.pruneStaleIds(this, liveIds);
        }
        chromeViews.errorBannerView.setVisibility(View.GONE);
        applyPendingDeepLinkIfAvailable();
        viewportController.recalculateViewportAndArbitrate(false, false);
        refreshActiveSessionViewport(true, true);
        keyDockController.ensureEditorFocusedForModifierChord();
        ListView lv = viewportController.terminalListView();
        if (lv != null) {
            lv.post(
                    () -> {
                        viewportController.recalculateViewportAndArbitrate(false, false);
                        refreshActiveSessionViewport(false, true);
                    });
        }
        settingsController.maybePromptPostNotificationsOnceOnFirstWorking(
                isWorkspaceAuthenticatedState() && hasWindowFocus());
        if (sessions.isEmpty()) {
            transitionToState(UiState.EMPTY);
            persistWorkspaceSnapshotNow();
        }
    }

    @Override
    public void onSessionsUpdated(
            List<TerminalSessionModel> sessions, String newlyStartedSessionId) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        boolean mobileSpawned = newlyStartedSessionId != null && !newlyStartedSessionId.isEmpty();
        if (mobileSpawned) {
            activeSessionId = newlyStartedSessionId;
            chromeViews.resetPartialBannerDismissed();
            keyDockController.dismissCommandEchoChipImmediate();
        }
        viewportController.recalculateViewportAndArbitrate(mobileSpawned, mobileSpawned);
        refreshActiveSessionViewport(true, mobileSpawned);
        if (mobileSpawned) {
            viewportController.jumpToBottomDeterministically();
        }
        applyPendingDeepLinkIfAvailable();
        settingsController.maybePromptPostNotificationsOnceOnFirstWorking(
                isWorkspaceAuthenticatedState() && hasWindowFocus());
        if (sessions.isEmpty() && wsClient.isAuthenticated()) {
            persistWorkspaceSnapshotNow();
        }
    }

    @Override
    public void onServerHealth(long serverTimestampMs, WsEnvelope.ServerHealthSnapshot health) {
        DiagnosticRetrospectiveStore.updateLatestServerHealth(serverTimestampMs, health);
        if (settingsController != null) {
            settingsController.onServerHealthUpdated();
        }
    }

    @Override
    public void onServerCustomTitleSynced(
            String sessionId, String customTitle, boolean customTitleLocked) {
        if (sessionId == null || sessionId.isEmpty() || isFinishing() || isDestroyed()) {
            return;
        }
        if (customTitleLocked && customTitle != null && !customTitle.trim().isEmpty()) {
            SessionNameStore.setCustomName(this, sessionId, customTitle.trim());
        } else if (!customTitleLocked) {
            SessionNameStore.clearCustomName(this, sessionId);
        }
        chromeViews.invalidateCachedTitle();
        refreshActiveSessionViewport(true, false);
    }

    @Override
    public void onSessionAlert(MtlsWsClient.SessionAlertEvent alert) {
        if (!notificationsEnabled
                || isFinishing()
                || isDestroyed()
                || !activityStarted
                || alert == null
                || alert.sessionId() == null) {
            return;
        }
        String sid = alert.sessionId();
        if (sid.equals(activeSessionId)) {
            refreshActiveSessionViewport(true, false);
            if ("NEEDS_INPUT".equals(alert.alertKind()) && rootInsetsContainer != null) {
                int hapticCode =
                        (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                                ? HapticFeedbackConstants.CONFIRM
                                : HapticFeedbackConstants.CLOCK_TICK;
                rootInsetsContainer.performHapticFeedback(hapticCode);
            }
            return;
        }
        alertedUnreadSessionIds.add(sid);
        refreshActiveSessionViewport(true, false);
        chromeViews.showForegroundAlertHudChip(alert, currentPalette());
    }

    @Override
    public void onTerminalFrameBatch() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (!activityStarted) {
            pendingUiRefreshOnResume = true;
            return;
        }
        refreshActiveSessionViewport(false, false);
    }

    @Override
    public void onOfflineReconnecting(int attempt, long nextDelayMs, String reason) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (attempt == 1) {
            DiagnosticRetrospectiveStore.recordEvent(this, "ws_offline", reason);
        }
        String formattedDelay = String.format(Locale.US, "%.1fs", nextDelayMs / 1000.0);
        chromeViews.offlineBannerText.setText(
                "Offline (" + reason + ") — reconnect #" + attempt + " in " + formattedDelay);
        transitionToState(UiState.OFFLINE);
        if (!activityStarted) {
            pendingUiRefreshOnResume = true;
            return;
        }
        if (!wsClient.snapshotSessions().isEmpty()) {
            refreshActiveSessionViewport(false, false);
        }
    }

    @Override
    public void onProtocolError(String diagnosticMessage) {
        DiagnosticRetrospectiveStore.recordEvent(this, "protocol_error", diagnosticMessage);
        chromeViews.errorBannerText.setText("⚠ " + diagnosticMessage);
        transitionToState(UiState.ERROR);
    }

    @Override
    public void onSecurityAlert(String fatalSecurityMessage) {
        DiagnosticRetrospectiveStore.recordEvent(this, "security_alert", fatalSecurityMessage);
        resetWorkspaceForLockedOrSignedOutState();
        authScreensController.bindPermissionDeniedFailure(
                fatalSecurityMessage, PhoneDeviceGuard.computeEnrollmentDiagnosticCode(this));
        transitionToState(UiState.PERMISSION_DENIED);
    }

    // -------------------------------------------------------------------------
    // Deep-Link Navigation & Theme Application
    // -------------------------------------------------------------------------

    private void applyPendingDeepLinkIfAvailable() {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        String targetSid = pendingDeepLinkSessionId;
        if (targetSid == null
                || targetSid.isEmpty()
                || wsClient == null
                || isFinishing()
                || isDestroyed()) {
            return;
        }
        if (wsClient.getSession(targetSid) != null) {
            if (wsAuthed) {
                pendingDeepLinkSessionId = null;
            }
            selectOrRefocusSessionFromDeepLink(targetSid);
        } else if (wsAuthed && !wsClient.snapshotSessions().isEmpty()) {
            pendingDeepLinkSessionId = null;
        }
    }

    private void selectOrRefocusSessionFromDeepLink(String sessionId) {
        final boolean wsAuthed = wsClient != null && wsClient.isAuthenticated();
        if (sessionId == null
                || sessionId.isEmpty()
                || wsClient == null
                || terminalAdapter == null
                || isFinishing()
                || isDestroyed()) {
            return;
        }
        if (watchController != null) {
            watchController.dismissAlertForSession(sessionId);
        }
        alertedUnreadSessionIds.remove(sessionId);
        unreadSessionIds.remove(sessionId);
        if (sessionId.equals(chromeViews.foregroundAlertTargetSessionId())) {
            chromeViews.dismissForegroundAlertHudChip();
        }
        if (verticalTabDrawer != null && verticalTabDrawer.isOverlayDrawerOpen()) {
            verticalTabDrawer.closeDrawer();
        }
        if (!sessionId.equals(activeSessionId)) {
            onSelectSession(sessionId);
        } else {
            TerminalSessionModel selected = wsClient.getSession(sessionId);
            if (selected != null) {
                lastSeenRevisionBySession.put(sessionId, selected.buffer().outputRevision());
                if (selected.partialReplay()
                        && !selected.hasRequestedFullHistory()
                        && wsAuthed) {
                    wsClient.requestFullSessionAttach(sessionId);
                }
            }
            refreshActiveSessionViewport(true, true);
            persistWorkspacePrefsAsync();
        }
        ListView lv = viewportController.terminalListView();
        if (lv != null) {
            lv.post(
                    () -> {
                        if (!isFinishing() && !isDestroyed()) {
                            viewportController.jumpToBottomDeterministically();
                        }
                    });
        }
    }

    @Override
    public void applyNotificationsEnabled(boolean enabled, boolean showToast) {
        this.notificationsEnabled = enabled;
        ThemePalette.saveNotificationsEnabled(this, enabled);
        if (watchController != null) {
            watchController.setNotificationsEnabled(enabled);
        }
        if (!enabled) {
            chromeViews.dismissForegroundAlertHudChip();
            alertedUnreadSessionIds.clear();
        }
        settingsController.notifyWatchRefresh();
        if (showToast) {
            Toast.makeText(
                            this,
                            enabled
                                    ? "🔔 Notifications turned ON"
                                    : "🔕 Notifications turned OFF — all background alerts stopped",
                            Toast.LENGTH_SHORT)
                    .show();
        }
    }

    @Override
    public void applyThemeMode(ThemePalette.ThemeMode newMode) {
        if (newMode == null) {
            return;
        }
        this.themeMode = newMode;
        ThemePalette.saveThemeMode(this, newMode);
        this.activePalette = ThemePalette.resolve(this, newMode);
        applyThemeToAllViews();
    }

    private void applyThemeToAllViews() {
        ThemePalette pal = currentPalette();
        pal.applySystemBars(getWindow());
        if (rootInsetsContainer != null) {
            rootInsetsContainer.setBackgroundColor(pal.bgVoid);
        }
        TerminalSessionModel curActive =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        chromeViews.applyTheme(pal, curActive, wsClient != null && wsClient.isAuthenticated());
        if (terminalAdapter != null) {
            terminalAdapter.setThemePalette(pal);
        }
        if (verticalTabDrawer != null) {
            verticalTabDrawer.applyTheme(pal);
        }
        authScreensController.applyTheme(pal);
        viewportController.applyTheme(pal);
        keyDockController.applyTheme(pal);
        copySheetController.applyTheme(pal);
    }

    // --- Package-Private HostCallbacks & ChromeActions Bridge Methods ---

    @Override public ThemePalette currentPalette() { return activePalette != null ? activePalette : ThemePalette.DARK; }
    @Override public ThemePalette.ThemeMode currentThemeMode() { return themeMode; }
    @Override public String activeSessionId() { return activeSessionId; }
    @Override public boolean isActivityStarted() { return activityStarted; }
    @Override public boolean isGlobalAutoFollowEnabled() { return globalAutoFollowEnabled; }
    @Override public boolean isHeadedSpawnMode() { return headedSpawnMode; }
    @Override public boolean isDefaultRawInputMode() { return defaultRawInputMode; }
    @Override public int scrollbackMaxLines() { return scrollbackMaxLines; }
    @Override public KeepaliveProfile keepaliveProfile() { return keepaliveProfile; }
    @Override public boolean isNotificationsEnabled() { return notificationsEnabled; }
    @Override public boolean isAutoWatchEnabled() { return autoWatchEnabled; }
    @Override public boolean isRawInputMode() { return keyDockController != null && keyDockController.isRawInputMode(); }

    @Override
    public void setGlobalAutoFollowEnabled(boolean enabled) {
        this.globalAutoFollowEnabled = enabled;
        persistWorkspacePrefsAsync();
        viewportController.onGlobalAutoFollowToggled(enabled);
    }

    @Override
    public void setHeadedSpawnMode(boolean headed) {
        if (this.headedSpawnMode != headed) {
            this.headedSpawnMode = headed;
            deviceGuard.saveDefaultHeadedMode(headed);
        }
    }

    @Override
    public void setDefaultRawInputMode(boolean defaultRaw) {
        this.defaultRawInputMode = defaultRaw;
        keyDockController.setRawInputMode(defaultRaw);
        persistWorkspacePrefsAsync();
    }

    @Override
    public void setScrollbackMaxLines(int maxLines) {
        this.scrollbackMaxLines = TerminalSessionDiskCache.sanitizeScrollbackLines(maxLines);
        TerminalSessionModel.setConfiguredScrollbackLines(this.scrollbackMaxLines);
        persistWorkspacePrefsAsync();
    }

    @Override
    public void setKeepaliveProfile(KeepaliveProfile profile) {
        if (profile != null) {
            this.keepaliveProfile = profile;
            wsClient.setForegroundPingIntervalSeconds(profile.pingIntervalSeconds());
            persistWorkspacePrefsAsync();
        }
    }

    @Override
    public void setAutoWatchEnabled(boolean enabled) {
        this.autoWatchEnabled = enabled;
        if (watchController != null) {
            watchController.setAutoWatchEnabled(enabled);
        }
        persistWorkspacePrefsAsync();
    }

    @Override
    public void persistWorkspacePrefsAsync() {
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    @Override public void focusAndShowSoftKeyboard() { if (keyDockController != null) keyDockController.focusAndShowSoftKeyboard(); }
    @Override public void openDrawerIfOverlay() { if (verticalTabDrawer != null && !verticalTabDrawer.isPinnedMode()) verticalTabDrawer.openDrawer(); }
    @Override public void closeDrawerIfOverlay() { if (verticalTabDrawer != null && !verticalTabDrawer.isPinnedMode()) verticalTabDrawer.closeDrawer(); }
    @Override public void onLongPressTerminalLine(StyledLine line, int position) { copySheetController.showQuantumContextSheet(line, position); }
    @Override public boolean recalculateViewportOnUserInput() { return viewportController.recalculateViewportAndArbitrate(true, false); }
    @Override public void jumpToBottomDeterministically() { viewportController.jumpToBottomDeterministically(); }
    @Override public void onPasteToTerminalRequested(String pasteText) { copySheetController.handlePasteToTerminalRequest(pasteText); }
    @Override public void onSessionTitleChanged() { chromeViews.invalidateCachedTitle(); refreshActiveSessionViewport(true, true); }
    @Override public void onRetryIntegrityAndReconnect() { transitionToState(UiState.LOADING); evaluateIntegrityAndBoot(getIntent()); }
    @Override public void onSaveEndpointsAndReconnect() { transitionToState(UiState.LOADING); wsClient.reconnectNow(); }

    @Override
    public void onSignOutRequested() {
        authManager.signOut();
        resetWorkspaceForLockedOrSignedOutState();
        if (watchController != null) {
            watchController.onSignedOutOrLocked();
        } else {
            wsClient.disconnect();
            wsClient.clearSessions();
        }
        evaluateIntegrityAndBoot(null);
    }

    @Override public void onToggleDrawer() { verticalTabDrawer.toggleDrawer(); }
    @Override public void onCustomNewTerminal() { onCustomNewTerminalDialog(); }
    @Override public void onOpenMultiLineCopy() { copySheetController.showMultiLineCopySheet(-1); }
    @Override public void onOpenSettings() { settingsController.showUnifiedSettingsDialog(); }
    @Override public void onRetryReconnectNow() { transitionToState(UiState.LOADING); wsClient.reconnectNow(); }
    @Override public void onSelectAlertedSession(String sessionId) { selectOrRefocusSessionFromDeepLink(sessionId); }

    @Override
    public void onRenameActiveSession() {
        TerminalSessionModel cur =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (cur != null) {
            copySheetController.showRenameChatDialog(cur);
        }
    }

    private int dp(int value) {
        return TerminalUiKit.dp(this, value);
    }
}
