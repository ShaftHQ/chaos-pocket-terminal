package io.shafthq.rogterm.android;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.app.ApplicationExitInfo;
import android.app.Dialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.Selection;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.SpannedString;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.util.Base64;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.ActionMode;
import android.view.GestureDetector;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputConnectionWrapper;
import android.view.inputmethod.InputMethodManager;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import io.shafthq.rogterm.android.ViewportMetricsCalculator.ScalePolicy;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.BottomLockStateMachine;
import io.shafthq.rogterm.core.ModifierStateMachine;
import io.shafthq.rogterm.core.TerminalKeyEncoder;
import io.shafthq.rogterm.core.TerminalKeyEncoder.SpecialKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;

/**
 * Primary Chaos Pocket Terminal Android activity optimized for high-DPI Android devices (API 29-35).
 * Implements deterministic Auto-Fit vs Mobile-PTY font/geometry arbitration, TeamViewer-inspired
 * Two-Zone Chained Modifier Remote Key Dock with 4-stage soft-IME chord interception, pixel-exact
 * {@link BottomLockStateMachine} scroll pinning, and Quantum Dark smart-token context sheet.
 */
public final class MainActivity extends Activity
        implements MtlsWsClient.Listener, VerticalTabDrawerView.Callback {

    // ChaosEngine Quantum Mandate Palette (WCAG 2.2 AA SC 1.4.3 & SC 1.4.11 >= 3.0:1 verified)
    public static final int COLOR_VOID = 0xFF06080D;
    public static final int COLOR_CARBON = 0xFF10141C;
    public static final int COLOR_ELEVATED = 0xFF161C28;
    public static final int COLOR_BORDER = 0xFF5B6B82; // 3.40:1 vs COLOR_CARBON (#10141C)
    public static final int COLOR_MOD_OFF_BORDER = 0xFF64748B; // 3.87:1 vs COLOR_CARBON (#10141C)
    public static final int COLOR_DEEP_ION_TINT = 0xFF0E223D;
    public static final int COLOR_RAW_CYAN_TINT = 0xFF082433;
    public static final int COLOR_JUMP_PILL_FILL = 0xFF1B5FD6; // 5.34:1 WCAG AA contrast vs #F2F7FF
    public static final int COLOR_OPTICAL_WHITE = 0xFFF2F7FF;
    public static final int COLOR_MUTED = 0xFF94A3B8;
    public static final int COLOR_ION_BLUE = 0xFF2F7DFF;
    public static final int COLOR_ELECTRIC_CYAN = 0xFF61D4FF;
    public static final int COLOR_EMERALD = 0xFF22C55E;
    public static final int COLOR_AMBER = 0xFFF59E0B;
    public static final int COLOR_CYBERNETIC_RED = 0xFFFF3B4D;

    private static final int WIDE_RAIL_BREAKPOINT_DP = 640;
    private static final int MAX_COMMAND_HISTORY = 100;
    static final int MAX_COMMAND_HISTORY_ENTRY_CHARS = 8_192;
    static final int MAX_COMMAND_ECHO_SUMMARY_CHARS = 160;
    static final int LARGE_PASTE_CHAR_THRESHOLD = 4_096;
    static final int LARGE_PASTE_LINE_THRESHOLD = 40;
    private static final long DRAWER_PREVIEW_THROTTLE_MS = 250L;
    private static final long DISK_CACHE_THROTTLE_MS = 2_000L;
    private static final long PINCH_WIRE_THROTTLE_MS = 80L;
    private static final long COMMAND_ECHO_AUTO_FADE_MS = 2_500L;
    private static final long KEY_REPEAT_INITIAL_DELAY_MS = 400L;
    private static final long KEY_REPEAT_INTERVAL_MS = 55L;
    private static final long SIGWINCH_SETTLE_DELAY_MS = 70L;
    private static final long LINE_SUBMIT_CR_DELAY_MS = 45L;
    private static final int REQ_POST_NOTIFICATIONS = 3101;
    private static final long FOREGROUND_ALERT_HUD_AUTO_HIDE_MS = 8_000L;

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

    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private TerminalWatchController watchController;
    private AndroidLockConfig lockConfig;
    private PhoneDeviceGuard deviceGuard;
    private GooglePkceAuthManager authManager;
    private MtlsWsClient wsClient;
    private TerminalSessionDiskCache diskCache;
    private ThemePalette.ThemeMode themeMode = ThemePalette.ThemeMode.SYSTEM;
    private ThemePalette activePalette = ThemePalette.DARK;
    private boolean notificationsEnabled = true;
    private boolean autoWatchEnabled = true;
    private boolean notifPromptShownOnce = false;
    private boolean activityStarted = false;
    private boolean watchStartedForCurrentResume = false;
    private boolean pendingUiRefreshOnResume = false;
    private int lastInsetLeft = -1;
    private int lastInsetTop = -1;
    private int lastInsetRight = -1;
    private int lastInsetBottom = -1;
    private int followBottomLayoutRetries = 0;
    private int jumpBottomLayoutRetries = 0;
    private static final int MAX_SCROLL_LAYOUT_RETRIES = 4;
    private boolean pendingPinAfterPermissionGrant = false;
    private String pendingDeepLinkSessionId = null;
    private String foregroundAlertTargetSessionId = null;
    private final Set<String> alertedUnreadSessionIds = new HashSet<>();

    private UiState currentUiState = UiState.LOADING;
    private String activeSessionId = null;
    private boolean rawInputMode = false;
    private boolean headedSpawnMode = true;
    private TextView emptySpawnModeChip;
    private boolean suppressRawWatcher = false;
    private boolean partialBannerDismissed = false;
    private boolean imeVisible = false;
    private boolean lastImeSuppressCompose = false;

    // v3.0.0 State Machines: Chained Modifiers & Per-Session Deterministic Bottom Lock
    private final ModifierStateMachine modMachine =
            new ModifierStateMachine(SystemClock::uptimeMillis);
    private final BottomLockStateMachine fallbackBottomLock =
            new BottomLockStateMachine(SystemClock::uptimeMillis);
    private boolean jumpVerifyScheduled = false;
    private boolean passiveFollowScheduled = false;
    private boolean activeListTouchDown = false;
    private boolean userGestureOrFlingActive = false;
    private int currentListScrollState = AbsListView.OnScrollListener.SCROLL_STATE_IDLE;
    private float touchDownY = 0f;

    // ADV2-KEY-02: Per-session monotonic FIFO wire scheduler + instant Ctrl+C abort queue
    private final Map<String, Long> nextWireSendUptimeBySession = new HashMap<>();
    private final Map<String, List<Runnable>> pendingWireTasksBySession = new HashMap<>();

    // v3.0.0 Dual Font & Viewport Geometry State
    private float baseFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private float effectiveFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private ScalePolicy scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
    private boolean viewportMeasured = false;
    private int usableViewportWidthPx = 0;
    private int basePhoneCols = 80;
    private int basePhoneRows = 24;
    private float pinchLiveBaseSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private static final String STATE_ACTIVE_SESSION_ID = "rogterm_state_active_session_id";
    private static final String STATE_PENDING_DEEP_LINK_SESSION_ID =
            "rogterm_state_pending_deep_link_session_id";
    private final Predicate<TerminalSessionModel> autoViewportResizeGuard =
            s -> s != null && s.sessionId().equals(activeSessionId) && s.isMobilePtySynced();
    private long lastPinchWireResizeUptimeMs = 0L;
    private long lastDiskCacheSaveUptimeMs = 0L;
    private String lastSnapshotSignature = null;

    // Unread Background Tab Tracking
    private final Map<String, Long> lastSeenRevisionBySession = new HashMap<>();
    private final Set<String> unreadSessionIds = new HashSet<>();

    private final List<String> commandHistory = new ArrayList<>();
    private int historyCursor = -1;

    // Root containers for the 8 UI states
    private FrameLayout rootInsetsContainer;
    private View permissionDeniedView;
    private TextView permissionReasonView;
    private TextView permissionDiagCodeView;

    private View unauthenticatedView;
    private EditText unauthHostInput;
    private EditText unauthPortInput;
    private TextView unauthKeystoreBadge;
    private TextView unauthDiagCodeView;

    private FrameLayout workspaceOverlayRoot;
    private LinearLayout workspaceHorizontalSplit;
    private LinearLayout mainTerminalColumn;
    private VerticalTabDrawerView verticalTabDrawer;

    // Top App Bar & Anchored Aa / Fit Quick-Zoom Bar
    private LinearLayout topAppBarLayout;
    private View topBarBorderView;
    private LinearLayout composerDockLayout;
    private View composerDockTopBorder;
    private FrameLayout tabBtnTouch;
    private LinearLayout topTitleCol;
    private TextView topQuickAddBtn;
    private TextView topSettingsBtn;
    private TextView tabCounterSquareText;
    private GradientDrawable tabCounterSquareBg;
    private View unreadTabDotView;
    private GradientDrawable unreadTabDotBg;
    private TextView topSessionTitleView;
    private ImageView topTitleRenameIconView;
    private TextView topSessionStatePillView;
    private GradientDrawable topSessionStatePillBg;
    private TextView topSessionCwdView;
    private TextView topCopyBtn;
    private FrameLayout watchBellTopBtn;
    private GradientDrawable watchBellPillBg;
    private ImageView watchBellIconView;
    private View watchBellWorkingDotView;
    private TextView foregroundAlertHudChip;
    private GradientDrawable foregroundAlertHudBg;
    private final Runnable hideForegroundAlertHudRunnable = this::dismissForegroundAlertHudChip;
    private TextView zoomFitTopBtn;
    private GradientDrawable zoomFitTopBtnBg;
    private HorizontalScrollView zoomControlBarScroll;
    private TextView zoomResetBtn;
    private TextView zoomFitSyncToggleBtn;
    private TextView zoomPolicyBtn;
    private TextView ultrawideSyncBanner;
    private LinearLayout topHandshakeBannerView;
    private TextView topHandshakeBannerText;

    // Status banners (OFFLINE / PARTIAL / ERROR)
    private LinearLayout offlineBannerView;
    private TextView offlineBannerText;
    private LinearLayout partialReplayBannerView;
    private LinearLayout errorBannerView;
    private TextView errorBannerText;

    // Center viewport (LOADING / EMPTY / DEFAULT terminal ListView + zero-reflow HUD overlays)
    private FrameLayout viewportFrame;
    private LinearLayout topHudOverlay;
    private LinearLayout bottomHudOverlay;
    private int currentTopHudInsetPx = 0;
    private int currentBottomOpaqueInsetPx = 0;
    private ListView terminalListView;
    private TerminalSessionAdapter terminalAdapter;
    private LinearLayout emptySessionsCard;
    private LinearLayout loadingHandshakeCard;
    private TextView loadingHandshakeEndpointText;
    private TextView jumpLatestButton;

    // TeamViewer-Inspired Two-Zone Remote Key Dock & Collapsible Raw/Line Composer
    private TextView lastCommandEchoChip;
    private final Runnable hideEchoChipRunnable = this::fadeOutCommandEchoChip;
    private LinearLayout armedChordHudRow;
    private TextView armedChordHudLabel;
    private TextView armedChordSummonImeBtn;
    private HorizontalScrollView primaryKeyStripScroll;
    private LinearLayout primaryKeyStripRow;
    private HorizontalScrollView specialKeysTrayScroll;
    private boolean fnTrayExpanded = false;
    private TextView imeToggleBtn;
    private TextView fnTrayToggleBtn;
    private GradientDrawable fnTrayToggleBg;
    private TextView ctrlModBtn;
    private GradientDrawable ctrlModBg;
    private TextView altModBtn;
    private GradientDrawable altModBg;
    private TextView shiftModBtn;
    private GradientDrawable shiftModBg;

    private LinearLayout chatBubbleContainer;
    private GradientDrawable chatBubbleBg;
    private TextView inputModeToggleChip;
    private GradientDrawable inputModeToggleBg;
    private RawTerminalEditText commandEditText;
    private TextView lineHistoryBtn;
    private ImageView sendButton;
    private LinearLayout rawModeControlsRow;

    // Held Key-Repeat State, Modal Dialog / ActionMode Tracking & Hardware Key Deduplication
    private Runnable activeRepeatRunnable = null;
    private View activeRepeatView = null;
    private int consumedDownKeyCode = KeyEvent.KEYCODE_UNKNOWN;
    private boolean keyDownStartedWithLineDraft = false;
    private Dialog activeModalDialog = null;
    private ActionMode activeActionMode = null;

    // Gesture detectors
    private ScaleGestureDetector pinchZoomDetector;
    private GestureDetector canvasTapDetector;
    private GestureDetector edgeSwipeDetector;
    private boolean pinchScalingInProgress = false;

    private String mobileSizedSessionId = null;
    private String pendingPostReplayMobileSyncSessionId = null;
    private final TerminalSessionModel.ResizeArbitrator resizeArbitrator =
            new TerminalSessionModel.ResizeArbitrator();
    private String lastRenderedSessionId = null;
    private long lastRenderedRevision = -1L;
    private String lastRenderedTitle = null;
    private String lastRenderedCwdMeta = null;
    private String lastRenderedTopStatePill = null;
    private long lastDrawerRenderUptimeMs = 0L;

    private Object backInvokedCallbackObj;

    private static final AtomicBoolean CRASH_HANDLER_INSTALLED = new AtomicBoolean(false);
    private static final String CRASH_BREADCRUMB_PREFS = "rogterm_crash_guard";
    private static final String KEY_LAST_CRASH_EPOCH_MS = "last_uncaught_crash_epoch_ms";
    private static final String SESSION_CACHE_FILENAME = "session_cache_v3.json";
    private static final String LAST_CRASH_LOG_FILENAME = "rogterm_last_crash.txt";
    private static volatile TerminalSessionDiskCache activeProcessDiskCache;

    private final ExecutorService bootIntegrityExecutor =
            Executors.newSingleThreadExecutor();

    private static void installSelfHealingCrashHandlerOnce(Context context) {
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
                            persistLastCrashTraceQuietly(appContext, thread, throwable);
                            purgeCachesOnFatalCrash(appContext, activeProcessDiskCache);
                            android.content.SharedPreferences crashPrefs =
                                    appContext.getSharedPreferences(
                                            CRASH_BREADCRUMB_PREFS, Context.MODE_PRIVATE);
                            crashPrefs
                                    .edit()
                                    .putLong(KEY_LAST_CRASH_EPOCH_MS, System.currentTimeMillis())
                                    .commit();
                        } catch (Throwable ignored) {
                            // Never throw inside UncaughtExceptionHandler.
                        } finally {
                            if (previousHandler != null) {
                                previousHandler.uncaughtException(thread, throwable);
                            }
                        }
                    });
        }
    }

    private static boolean consumeAndHealCrashBreadcrumbOnStartup(Context context) {
        if (context == null) {
            return false;
        }
        try {
            Context appContext = context.getApplicationContext();
            android.content.SharedPreferences crashPrefs =
                    appContext.getSharedPreferences(CRASH_BREADCRUMB_PREFS, Context.MODE_PRIVATE);
            long crashTs = crashPrefs.getLong(KEY_LAST_CRASH_EPOCH_MS, 0L);
            if (crashTs <= 0L) {
                return false;
            }
            purgeCachesOnFatalCrash(appContext, activeProcessDiskCache);
            crashPrefs.edit().remove(KEY_LAST_CRASH_EPOCH_MS).apply();
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void purgeCachesOnFatalCrash(
            Context appContext, TerminalSessionDiskCache cache) {
        try {
            if (cache != null) {
                cache.clearNow();
            }
        } catch (Throwable ignored) {
        }
        if (appContext == null) {
            return;
        }
        try {
            File filesDir = appContext.getFilesDir();
            if (filesDir != null) {
                File sessionCache = new File(filesDir, SESSION_CACHE_FILENAME);
                if (sessionCache.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    sessionCache.delete();
                }
                File sessionCacheTmp = new File(filesDir, SESSION_CACHE_FILENAME + ".tmp");
                if (sessionCacheTmp.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    sessionCacheTmp.delete();
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            purgeDirectoryChildrenQuietly(appContext.getCacheDir(), 0);
        } catch (Throwable ignored) {
        }
        try {
            purgeDirectoryChildrenQuietly(appContext.getCodeCacheDir(), 0);
        } catch (Throwable ignored) {
        }
    }

    private static void persistLastCrashTraceQuietly(
            Context appContext, Thread thread, Throwable throwable) {
        if (appContext == null || throwable == null) {
            return;
        }
        try {
            File filesDir = appContext.getFilesDir();
            if (filesDir == null) {
                return;
            }
            java.io.StringWriter sw = new java.io.StringWriter(2048);
            java.io.PrintWriter pw = new java.io.PrintWriter(sw);
            pw.println("TimestampMs: " + System.currentTimeMillis());
            pw.println("SDK: " + Build.VERSION.SDK_INT + " (" + Build.MODEL + ")");
            pw.println("Thread: " + (thread != null ? thread.getName() : "unknown"));
            throwable.printStackTrace(pw);
            pw.flush();
            String report = sw.toString();
            if (report.length() > 16384) {
                report = report.substring(0, 16384);
            }
            File out = new File(filesDir, LAST_CRASH_LOG_FILENAME);
            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(out, false)) {
                fos.write(report.getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
        } catch (Throwable ignored) {
        }
    }

    private String buildDiagnosticCrashReport() {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("=== Chaos Pocket Terminal Crash & Exit Diagnostics ===\n");
        sb.append("Device: ").append(Build.MODEL).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n\n");
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                ActivityManager am = (ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
                if (am != null) {
                    List<ApplicationExitInfo> exits =
                            am.getHistoricalProcessExitReasons(getPackageName(), 0, 5);
                    sb.append("--- OS Historical Process Exits (").append(exits.size()).append(") ---\n");
                    for (int i = 0; i < exits.size(); i++) {
                        ApplicationExitInfo info = exits.get(i);
                        sb.append("#").append(i + 1)
                                .append(" ts=").append(info.getTimestamp())
                                .append(" reason=").append(info.getReason())
                                .append(" status=").append(info.getStatus())
                                .append(" importance=").append(info.getImportance())
                                .append(" desc=").append(info.getDescription())
                                .append("\n");
                    }
                    sb.append("\n");
                }
            } catch (Throwable t) {
                sb.append("OS exit-info unavailable: ").append(t.getMessage()).append("\n\n");
            }
        }
        try {
            File f = new File(getFilesDir(), LAST_CRASH_LOG_FILENAME);
            if (f.exists() && f.length() > 0L) {
                byte[] raw = java.nio.file.Files.readAllBytes(f.toPath());
                sb.append("--- Last Uncaught Java Crash ---\n");
                sb.append(new String(raw, StandardCharsets.UTF_8));
            } else {
                sb.append("--- Last Uncaught Java Crash ---\n(None recorded)\n");
            }
        } catch (Throwable t) {
            sb.append("Failed reading crash file: ").append(t.getMessage()).append("\n");
        }
        return sb.toString();
    }

    private static void purgeDirectoryChildrenQuietly(File dir, int depth) {
        if (dir == null || depth > 6 || !dir.isDirectory()) {
            return;
        }
        File[] children = dir.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child == null) {
                continue;
            }
            if (child.isDirectory()) {
                purgeDirectoryChildrenQuietly(child, depth + 1);
            }
            //noinspection ResultOfMethodCallIgnored
            child.delete();
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            installSelfHealingCrashHandlerOnce(this);
            boolean healedPriorCrash = consumeAndHealCrashBreadcrumbOnStartup(this);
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
            if (healedPriorCrash) {
                diskCache.clearNow();
                wsClient.clearSessions();
            }
            watchController.attachUi(this, this::updateWatchBellUi);

            // Restore persisted font/scaling/watch preferences & offline disk session snapshots FIRST
            TerminalSessionDiskCache.WorkspacePrefs prefs = diskCache.loadPrefs();
            if (prefs != null) {
                baseFontSp = sanitizeBaseFontSp(prefs.baseFontSp());
                effectiveFontSp = baseFontSp;
                if (prefs.scalePolicy() != null) {
                    scalePolicy = prefs.scalePolicy();
                }
                if (prefs.lastActiveSessionId() != null
                        && !prefs.lastActiveSessionId().isEmpty()) {
                    activeSessionId = prefs.lastActiveSessionId();
                }
                autoWatchEnabled = prefs.autoWatchEnabled();
                notifPromptShownOnce = prefs.notifPromptShownOnce();
                watchController.setAutoWatchEnabled(autoWatchEnabled);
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

            String initialDeepLinkSid = extractAndConsumeDeepLinkSessionId(getIntent());
            if (initialDeepLinkSid != null) {
                pendingDeepLinkSessionId = initialDeepLinkSid;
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
            for (TerminalSessionModel restored : wsClient.snapshotSessions()) {
                lastSeenRevisionBySession.put(
                        restored.sessionId(), restored.buffer().outputRevision());
            }

            modMachine.setListener(this::onModifiersStateChanged);

            buildRootUiHierarchy();
            terminalAdapter.attachListView(terminalListView);
            terminalAdapter.setThemePalette(activePalette);
            terminalAdapter.setFontSizeSp(effectiveFontSp);
            applyThemeToAllViews();
            syncSpawnModeUi();
            updateWatchBellUi();
            updateZoomAndFitUi(wsClient.getSession(activeSessionId));
            setContentView(rootInsetsContainer);
            installWindowInsetsHandling();
            registerPredictiveBackIfSupported();

            if (watchController.isIntegrityVerifiedAllowed()
                    && authManager.loadSavedSession() != null
                    && wsClient.isAuthenticated()) {
                watchStartedForCurrentResume = true;
                watchController.onActivityStarted(true);
                refreshActiveSessionViewport(true, true);
                applyPendingDeepLinkIfAvailable();
            } else {
                loadingHandshakeEndpointText.setText("Verifying Android Hardware Keystore...");
                transitionToState(UiState.LOADING);
                if (!wsClient.snapshotSessions().isEmpty()) {
                    refreshActiveSessionViewport(true, true);
                }
                evaluateIntegrityAndBoot(getIntent());
            }
        } catch (Throwable fatalBootError) {
            showFallbackDiagnosticScreen(fatalBootError);
        }
    }

    private void showFallbackDiagnosticScreen(Throwable err) {
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(COLOR_VOID);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 96, 48, 48);
        TextView title = new TextView(this);
        title.setText("Chaos Pocket Terminal Startup Diagnostic");
        title.setTextColor(COLOR_CYBERNETIC_RED);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);
        box.addView(title);
        java.io.StringWriter sw = new java.io.StringWriter();
        err.printStackTrace(new java.io.PrintWriter(sw));
        final String trace = sw.toString();
        TextView body = new TextView(this);
        body.setText(trace);
        body.setTextColor(COLOR_OPTICAL_WHITE);
        body.setTypeface(Typeface.MONOSPACE);
        body.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        box.addView(body);
        sv.addView(box);
        setContentView(sv);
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
            String deepLinkSid = extractAndConsumeDeepLinkSessionId(intent);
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
                updateWatchBellUi();
                return;
            }
            evaluateIntegrityAndBoot(intent);
        } catch (Throwable t) {
            persistLastCrashTraceQuietly(getApplicationContext(), Thread.currentThread(), t);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        activityStarted = true;
        try {
            if (watchController != null) {
                boolean ready =
                        currentUiState != UiState.LOADING
                                && currentUiState != UiState.PERMISSION_DENIED
                                && currentUiState != UiState.UNAUTHENTICATED;
                if (!watchStartedForCurrentResume) {
                    watchStartedForCurrentResume = true;
                    watchController.onActivityStarted(ready);
                }
                if (activeSessionId != null) {
                    watchController.dismissAlertForSession(activeSessionId);
                }
                updateWatchBellUi();
            }
        } catch (Throwable t) {
            persistLastCrashTraceQuietly(getApplicationContext(), Thread.currentThread(), t);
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
                    boolean ready =
                            currentUiState != UiState.LOADING
                                    && currentUiState != UiState.PERMISSION_DENIED
                                    && currentUiState != UiState.UNAUTHENTICATED;
                    watchStartedForCurrentResume = true;
                    watchController.onActivityStarted(ready);
                }
                if (activeSessionId != null) {
                    watchController.dismissAlertForSession(activeSessionId);
                }
                applyPendingDeepLinkIfAvailable();
                updateWatchBellUi();
            }
            if (pendingUiRefreshOnResume) {
                pendingUiRefreshOnResume = false;
                refreshActiveSessionViewport(true, false);
            }
        } catch (Throwable t) {
            persistLastCrashTraceQuietly(getApplicationContext(), Thread.currentThread(), t);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (outState != null) {
            if (activeSessionId != null && !activeSessionId.isEmpty()) {
                outState.putString(STATE_ACTIVE_SESSION_ID, activeSessionId);
            }
            if (pendingDeepLinkSessionId != null && !pendingDeepLinkSessionId.isEmpty()) {
                outState.putString(
                        STATE_PENDING_DEEP_LINK_SESSION_ID, pendingDeepLinkSessionId);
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
        cancelActiveKeyRepeat();
        keyDownStartedWithLineDraft = false;
        modMachine.clearAll();
        try {
            if (watchController != null && !isChangingConfigurations()) {
                watchController.onActivityStopped();
            }
            persistWorkspaceSnapshotDeduplicatedOnStop();
        } catch (Throwable t) {
            persistLastCrashTraceQuietly(getApplicationContext(), Thread.currentThread(), t);
        }
        super.onStop();
    }

    @Override
    public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_POST_NOTIFICATIONS && watchController != null) {
            boolean granted =
                    grantResults != null
                            && grantResults.length > 0
                            && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            boolean wantPin = pendingPinAfterPermissionGrant;
            pendingPinAfterPermissionGrant = false;
            watchController.refreshNotificationPermissionState();
            if (granted) {
                if (wantPin) {
                    autoWatchEnabled = true;
                    watchController.setAutoWatchEnabled(true);
                    watchController.setWatchPinned(true);
                    persistWorkspacePrefsOnly();
                    showWatchStatusFeedback(
                            "🔔 Watch pinned (60m) — notifies on input or finish");
                }
                updateWatchBellUi();
            } else {
                updateWatchBellUi();
                if (wantPin
                        && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                        && !shouldShowRequestPermissionRationale(
                                Manifest.permission.POST_NOTIFICATIONS)) {
                    showNotificationPermissionSettingsDialog();
                }
            }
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
        applyResponsiveTopBarChrome(newConfig);
        updateResponsiveRailPlacement(newConfig);
        updatePrimaryKeyStripFlexWeights(newConfig);
        updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
        recalculateViewportAndArbitrate(false, false);
        if (terminalListView != null) {
            terminalListView.post(() -> {
                recalculateViewportAndArbitrate(false, false);
                refreshActiveSessionViewport(false, true);
            });
        }
    }

    @Override
    protected void onDestroy() {
        clearAllPendingSessionWireTasks();
        cancelActiveKeyRepeat();
        mainHandler.removeCallbacksAndMessages(null);
        if (lastCommandEchoChip != null) {
            lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        }
        if (activeModalDialog != null && activeModalDialog.isShowing()) {
            try {
                activeModalDialog.dismiss();
            } catch (RuntimeException ignored) {
            }
        }
        activeModalDialog = null;
        activeActionMode = null;
        unregisterPredictiveBackIfSupported();
        if (foregroundAlertHudChip != null) {
            foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
        }
        if (terminalAdapter != null) {
            terminalAdapter.attachListView(null);
        }
        bootIntegrityExecutor.shutdownNow();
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
        if (zoomControlBarScroll != null && zoomControlBarScroll.getVisibility() == View.VISIBLE) {
            zoomControlBarScroll.setVisibility(View.GONE);
            return;
        }
        if (verticalTabDrawer != null
                && !verticalTabDrawer.isPinnedMode()
                && verticalTabDrawer.isDrawerOpen()) {
            verticalTabDrawer.closeDrawer();
            return;
        }
        super.onBackPressed();
    }

    private BottomLockStateMachine activeBottomLock() {
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (active != null) {
            BottomLockStateMachine sessionLock = active.bottomLock();
            if (sessionLock != null) {
                return sessionLock;
            }
        }
        return fallbackBottomLock;
    }

    private boolean isActiveInAltScreen() {
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        return active != null && active.buffer().isInAltScreen();
    }

    private void showTrackedDialog(final Dialog dialog) {
        if (dialog == null || isFinishing() || isDestroyed()) {
            return;
        }
        if (activeModalDialog != null && activeModalDialog != dialog && activeModalDialog.isShowing()) {
            try {
                activeModalDialog.dismiss();
            } catch (RuntimeException ignored) {
            }
        }
        activeModalDialog = dialog;
        dialog.setOnDismissListener(d -> {
            if (activeModalDialog == dialog) {
                activeModalDialog = null;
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

    private void registerPredictiveBackIfSupported() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            OnBackInvokedCallback cb = () -> {
                if (zoomControlBarScroll != null
                        && zoomControlBarScroll.getVisibility() == View.VISIBLE) {
                    zoomControlBarScroll.setVisibility(View.GONE);
                } else if (verticalTabDrawer != null
                        && !verticalTabDrawer.isPinnedMode()
                        && verticalTabDrawer.isDrawerOpen()) {
                    verticalTabDrawer.closeDrawer();
                } else {
                    finish();
                }
            };
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, cb);
            this.backInvokedCallbackObj = cb;
        }
    }

    private void unregisterPredictiveBackIfSupported() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && backInvokedCallbackObj instanceof OnBackInvokedCallback) {
            getOnBackInvokedDispatcher()
                    .unregisterOnBackInvokedCallback((OnBackInvokedCallback) backInvokedCallbackObj);
            backInvokedCallbackObj = null;
        }
    }

    private TerminalSessionDiskCache.WorkspacePrefs currentWorkspacePrefs() {
        return new TerminalSessionDiskCache.WorkspacePrefs(
                baseFontSp,
                scalePolicy,
                activeSessionId,
                autoWatchEnabled,
                notifPromptShownOnce);
    }

    private void persistWorkspacePrefsOnly() {
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    private static String computeWorkspaceSnapshotSignature(
            List<TerminalSessionModel> sessions,
            TerminalSessionDiskCache.WorkspacePrefs prefs) {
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
                    .append(prefs.notifPromptShownOnce());
        }
        sb.append("#n=").append(sessions != null ? sessions.size() : 0);
        if (sessions != null) {
            for (int i = 0; i < sessions.size(); i++) {
                TerminalSessionModel s = sessions.get(i);
                if (s == null) {
                    continue;
                }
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
                        .append(s.title())
                        .append(':')
                        .append(s.cwd());
            }
        }
        return sb.toString();
    }

    private boolean isSnapshotPersistenceBlockedByAuthState() {
        return currentUiState == UiState.PERMISSION_DENIED
                || currentUiState == UiState.UNAUTHENTICATED;
    }

    private void persistWorkspaceSnapshotThrottled() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        long now = SystemClock.uptimeMillis();
        if (now - lastDiskCacheSaveUptimeMs < DISK_CACHE_THROTTLE_MS) {
            return;
        }
        lastDiskCacheSaveUptimeMs = now;
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        lastSnapshotSignature = computeWorkspaceSnapshotSignature(sessions, prefs);
        diskCache.saveSessionsAsync(sessions, prefs);
    }

    private void persistWorkspaceSnapshotAsync() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        lastSnapshotSignature = computeWorkspaceSnapshotSignature(sessions, prefs);
        diskCache.saveSessionsAsync(sessions, prefs);
    }

    private void persistWorkspaceSnapshotDeduplicatedOnStop() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        String sig = computeWorkspaceSnapshotSignature(sessions, prefs);
        if (sig.equals(lastSnapshotSignature)) {
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        lastSnapshotSignature = sig;
        diskCache.saveSessionsAsync(sessions, prefs);
    }

    private void persistWorkspaceSnapshotNow() {
        if (diskCache == null || wsClient == null || isSnapshotPersistenceBlockedByAuthState()) {
            return;
        }
        lastDiskCacheSaveUptimeMs = SystemClock.uptimeMillis();
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        TerminalSessionDiskCache.WorkspacePrefs prefs = currentWorkspacePrefs();
        lastSnapshotSignature = computeWorkspaceSnapshotSignature(sessions, prefs);
        diskCache.saveSessionsAsync(sessions, prefs);
    }

    private void evaluateIntegrityAndBoot(final Intent incomingIntent) {
        if (isFinishing() || isDestroyed() || bootIntegrityExecutor.isShutdown()) {
            return;
        }
        try {
            bootIntegrityExecutor.execute(
                    () -> {
                        try {
                            final PhoneDeviceGuard.IntegrityStatus integrity =
                                    deviceGuard.verifyDeviceIntegrity();
                            if (integrity != null && integrity.allowed()) {
                                deviceGuard.prewarmCache();
                            }
                            runOnUiThread(
                                    () -> {
                                        try {
                                            applyIntegrityResultOnUi(integrity, incomingIntent);
                                        } catch (Throwable uiErr) {
                                            showFallbackDiagnosticScreen(uiErr);
                                        }
                                    });
                        } catch (Throwable workerErr) {
                            final String diag =
                                    PhoneDeviceGuard.computeEnrollmentDiagnosticCode(
                                            getApplicationContext());
                            final PhoneDeviceGuard.IntegrityStatus fallback =
                                    new PhoneDeviceGuard.IntegrityStatus(
                                            false,
                                            false,
                                            "Android Hardware Keystore wakeup error: "
                                                    + workerErr.getClass().getSimpleName(),
                                            diag);
                            runOnUiThread(
                                    () -> {
                                        try {
                                            applyIntegrityResultOnUi(fallback, incomingIntent);
                                        } catch (Throwable ignored) {
                                        }
                                    });
                        }
                    });
        } catch (RejectedExecutionException ignored) {
            // Activity destroyed concurrently with boot check; safe no-op.
        }
    }

    private void applyIntegrityResultOnUi(
            PhoneDeviceGuard.IntegrityStatus integrity, Intent incomingIntent) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (!integrity.allowed()) {
            activeSessionId = null;
            pendingDeepLinkSessionId = null;
            alertedUnreadSessionIds.clear();
            unreadSessionIds.clear();
            lastSeenRevisionBySession.clear();
            dismissForegroundAlertHudChip();
            if (watchController != null) {
                watchController.setIntegrityVerifiedAllowed(false);
                watchController.onSignedOutOrLocked();
            } else {
                wsClient.disconnect();
                wsClient.clearSessions();
            }
            lastSnapshotSignature =
                    computeWorkspaceSnapshotSignature(
                            Collections.emptyList(), currentWorkspacePrefs());
            updateWatchBellUi();
            permissionReasonView.setText(integrity.failureReason());
            permissionDiagCodeView.setText("Diagnostic Hash: " + integrity.diagnosticCode());
            transitionToState(UiState.PERMISSION_DENIED);
            return;
        }
        if (watchController != null) {
            watchController.setIntegrityVerifiedAllowed(true);
        }

        unauthKeystoreBadge.setText(
                integrity.strongBoxBacked()
                        ? "🔒 Android StrongBox AES-256-GCM Active"
                        : "🔒 Hardware TEE Keystore AES-256-GCM Active");
        unauthDiagCodeView.setText(integrity.diagnosticCode() + "  (" + Build.MODEL + ")");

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

        GooglePkceAuthManager.AuthSession savedSession = authManager.loadSavedSession();
        if (savedSession == null) {
            activeSessionId = null;
            pendingDeepLinkSessionId = null;
            alertedUnreadSessionIds.clear();
            unreadSessionIds.clear();
            lastSeenRevisionBySession.clear();
            dismissForegroundAlertHudChip();
            if (watchController != null) {
                watchController.onSignedOutOrLocked();
            } else {
                wsClient.disconnect();
                wsClient.clearSessions();
            }
            lastSnapshotSignature =
                    computeWorkspaceSnapshotSignature(
                            Collections.emptyList(), currentWorkspacePrefs());
            updateWatchBellUi();
            unauthHostInput.setText(deviceGuard.loadRogHost());
            unauthPortInput.setText(Integer.toString(deviceGuard.loadRogPort()));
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

    private void buildRootUiHierarchy() {
        rootInsetsContainer = new FrameLayout(this);
        rootInsetsContainer.setBackgroundColor(COLOR_VOID);

        permissionDeniedView = buildPermissionDeniedScreen();
        unauthenticatedView = buildUnauthenticatedScreen();
        workspaceOverlayRoot = buildAuthenticatedWorkspace();

        rootInsetsContainer.addView(
                permissionDeniedView,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));
        rootInsetsContainer.addView(
                unauthenticatedView,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));
        rootInsetsContainer.addView(
                workspaceOverlayRoot,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));

        Configuration cfg = getResources().getConfiguration();
        updateResponsiveRailPlacement(cfg);
        updatePrimaryKeyStripFlexWeights(cfg);
    }

    private void installWindowInsetsHandling() {
        rootInsetsContainer.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Insets combined =
                        insets.getInsets(
                                WindowInsets.Type.systemBars() | WindowInsets.Type.ime());
                boolean nextImeVisible = insets.isVisible(WindowInsets.Type.ime());
                updateImeToggleUi(nextImeVisible);
                boolean changed =
                        combined.left != lastInsetLeft
                                || combined.top != lastInsetTop
                                || combined.right != lastInsetRight
                                || combined.bottom != lastInsetBottom;
                if (changed) {
                    lastInsetLeft = combined.left;
                    lastInsetTop = combined.top;
                    lastInsetRight = combined.right;
                    lastInsetBottom = combined.bottom;
                    v.setPadding(combined.left, combined.top, combined.right, combined.bottom);
                    if (activityStarted
                            && activeBottomLock().shouldAutoFollow()
                            && terminalListView != null
                            && terminalAdapter != null) {
                        jumpToBottomDeterministically();
                    }
                }
                return WindowInsets.CONSUMED;
            } else {
                return applyLegacyInsetsApi29(v, insets);
            }
        });
    }

    @SuppressWarnings("deprecation")
    private WindowInsets applyLegacyInsetsApi29(View v, WindowInsets insets) {
        int leftInset = insets.getSystemWindowInsetLeft();
        int topInset = insets.getSystemWindowInsetTop();
        int rightInset = insets.getSystemWindowInsetRight();
        int bottomInset = insets.getSystemWindowInsetBottom();
        updateImeToggleUi(bottomInset > dp(120));
        boolean changed =
                leftInset != lastInsetLeft
                        || topInset != lastInsetTop
                        || rightInset != lastInsetRight
                        || bottomInset != lastInsetBottom;
        if (changed) {
            lastInsetLeft = leftInset;
            lastInsetTop = topInset;
            lastInsetRight = rightInset;
            lastInsetBottom = bottomInset;
            v.setPadding(leftInset, topInset, rightInset, bottomInset);
            if (activityStarted
                    && activeBottomLock().shouldAutoFollow()
                    && terminalListView != null
                    && terminalAdapter != null) {
                jumpToBottomDeterministically();
            }
        }
        return insets.consumeSystemWindowInsets();
    }

    private void updateImeToggleUi(boolean visible) {
        this.imeVisible = visible;
        if (imeToggleBtn != null) {
            imeToggleBtn.setText(visible ? "⌄" : "⌨");
            imeToggleBtn.setContentDescription(
                    visible ? "Hide soft keyboard" : "Show soft keyboard");
        }
        if (armedChordSummonImeBtn != null) {
            armedChordSummonImeBtn.setVisibility(
                    (!visible && modMachine.hasAnyActive()) ? View.VISIBLE : View.GONE);
        }
    }

    // -------------------------------------------------------------------------
    // State 1: PERMISSION_DENIED Hardware / Keystore Lock Screen
    // -------------------------------------------------------------------------

    private View buildPermissionDeniedScreen() {
        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setGravity(Gravity.CENTER);
        outer.setBackgroundColor(COLOR_VOID);
        outer.setPadding(dp(20), dp(20), dp(20), dp(20));

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(22), dp(22), dp(22), dp(22));
        card.setBackground(roundedSurface(COLOR_CARBON, dp(20), dp(2), COLOR_CYBERNETIC_RED));

        TextView badge = new TextView(this);
        badge.setText("⛔  DEVICE / ACCOUNT LOCK ACTIVE");
        badge.setTextColor(COLOR_CYBERNETIC_RED);
        badge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        card.addView(badge);

        TextView title = new TextView(this);
        title.setText("Execution Blocked by PhoneDeviceGuard");
        title.setTextColor(COLOR_OPTICAL_WHITE);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);
        LinearLayout.LayoutParams titleLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        titleLp.topMargin = dp(10);
        card.addView(title, titleLp);

        permissionReasonView = new TextView(this);
        permissionReasonView.setTextColor(COLOR_MUTED);
        permissionReasonView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        LinearLayout.LayoutParams reasonLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        reasonLp.topMargin = dp(10);
        card.addView(permissionReasonView, reasonLp);

        permissionDiagCodeView = new TextView(this);
        permissionDiagCodeView.setTextColor(COLOR_ELECTRIC_CYAN);
        permissionDiagCodeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        permissionDiagCodeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        permissionDiagCodeView.setPadding(dp(12), dp(10), dp(12), dp(10));
        permissionDiagCodeView.setBackground(
                roundedSurface(COLOR_ELEVATED, dp(10), dp(1), COLOR_BORDER));
        LinearLayout.LayoutParams diagLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        diagLp.topMargin = dp(16);
        card.addView(permissionDiagCodeView, diagLp);

        TextView copyBtn =
                createActionPillButton(
                        "Copy Salted Diagnostic Hash",
                        COLOR_ELEVATED,
                        COLOR_OPTICAL_WHITE,
                        COLOR_BORDER);
        copyBtn.setOnClickListener(v -> {
            String code = PhoneDeviceGuard.computeEnrollmentDiagnosticCode(this);
            copyToClipboard("Chaos Term Enrollment Hash", code);
        });
        LinearLayout.LayoutParams copyLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        copyLp.topMargin = dp(14);
        card.addView(copyBtn, copyLp);

        TextView retryConnBtn =
                createActionPillButton(
                        "↻  Verify & Reconnect Tunnel",
                        COLOR_EMERALD,
                        COLOR_VOID,
                        COLOR_EMERALD);
        retryConnBtn.setOnClickListener(v -> {
            transitionToState(UiState.LOADING);
            evaluateIntegrityAndBoot(getIntent());
        });
        LinearLayout.LayoutParams retryLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        retryLp.topMargin = dp(12);
        card.addView(retryConnBtn, retryLp);

        TextView activateSerialBtn =
                createActionPillButton(
                        "One-Time Hardware Serial Activation",
                        COLOR_JUMP_PILL_FILL,
                        COLOR_OPTICAL_WHITE,
                        COLOR_ELECTRIC_CYAN);
        activateSerialBtn.setOnClickListener(v -> showOneTimeSerialActivationDialog());
        LinearLayout.LayoutParams actLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        actLp.topMargin = dp(10);
        card.addView(activateSerialBtn, actLp);

        outer.addView(
                card,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        outer.setVisibility(View.GONE);
        return outer;
    }

    // -------------------------------------------------------------------------
    // State 2: UNAUTHENTICATED Google PKCE Sign-In + ROG Endpoint & Hash Sheet
    // -------------------------------------------------------------------------

    private View buildUnauthenticatedScreen() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(COLOR_VOID);

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setGravity(Gravity.CENTER_VERTICAL);
        container.setPadding(dp(20), dp(24), dp(20), dp(24));

        LinearLayout authCard = new LinearLayout(this);
        authCard.setOrientation(LinearLayout.VERTICAL);
        authCard.setPadding(dp(20), dp(20), dp(20), dp(20));
        authCard.setBackground(roundedSurface(COLOR_CARBON, dp(20), dp(1), COLOR_BORDER));

        TextView brandTag = new TextView(this);
        brandTag.setText("CHAOSENGINE • QUANTUM MANDATE");
        brandTag.setTextColor(COLOR_ELECTRIC_CYAN);
        brandTag.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        brandTag.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        brandTag.setSingleLine(true);
        brandTag.setEllipsize(TextUtils.TruncateAt.END);
        authCard.addView(brandTag);

        TextView appTitle = new TextView(this);
        appTitle.setText("Chaos Pocket Terminal");
        appTitle.setTextColor(COLOR_OPTICAL_WHITE);
        appTitle.setTypeface(Typeface.DEFAULT_BOLD);
        appTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21f);
        LinearLayout.LayoutParams titleLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        titleLp.topMargin = dp(6);
        authCard.addView(appTitle, titleLp);

        unauthKeystoreBadge = new TextView(this);
        unauthKeystoreBadge.setTextColor(COLOR_EMERALD);
        unauthKeystoreBadge.setTypeface(Typeface.MONOSPACE);
        unauthKeystoreBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        LinearLayout.LayoutParams ksLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        ksLp.topMargin = dp(6);
        authCard.addView(unauthKeystoreBadge, ksLp);

        TextView desc = new TextView(this);
        desc.setText(
                "Authenticate with your locked Google Account via RFC 8252 OAuth 2.0 PKCE (S256) "
                        + "to unlock the SPKI-pinned mTLS 1.3 WebSocket multiplexer.");
        desc.setTextColor(COLOR_MUTED);
        desc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        LinearLayout.LayoutParams descLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        descLp.topMargin = dp(12);
        authCard.addView(desc, descLp);

        TextView signInBtn =
                createActionPillButton(
                        "Sign in with Google (OAuth 2.0 PKCE)",
                        COLOR_JUMP_PILL_FILL,
                        COLOR_OPTICAL_WHITE,
                        COLOR_ELECTRIC_CYAN);
        signInBtn.setOnClickListener(v -> launchGooglePkceSignIn());
        LinearLayout.LayoutParams signLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        signLp.topMargin = dp(18);
        authCard.addView(signInBtn, signLp);

        container.addView(authCard);

        LinearLayout configSheet = new LinearLayout(this);
        configSheet.setOrientation(LinearLayout.VERTICAL);
        configSheet.setPadding(dp(20), dp(18), dp(20), dp(18));
        configSheet.setBackground(roundedSurface(COLOR_CARBON, dp(20), dp(1), COLOR_BORDER));
        LinearLayout.LayoutParams sheetLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        sheetLp.topMargin = dp(16);

        TextView sheetHeader = new TextView(this);
        sheetHeader.setText("INTERNET (wss:// OR WAN IP) & WI-FI ENDPOINT");
        sheetHeader.setTextColor(COLOR_MUTED);
        sheetHeader.setTypeface(Typeface.DEFAULT_BOLD);
        sheetHeader.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        configSheet.addView(sheetHeader);

        LinearLayout hostPortRow = new LinearLayout(this);
        hostPortRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams hpRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        hpRowLp.topMargin = dp(10);

        unauthHostInput =
                createStyledEditText("wss://tunnel-url OR WAN/LAN IP", deviceGuard.loadRogHost());
        hostPortRow.addView(
                unauthHostInput,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        unauthPortInput =
                createStyledEditText("Port", Integer.toString(deviceGuard.loadRogPort()));
        unauthPortInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        LinearLayout.LayoutParams portLp =
                new LinearLayout.LayoutParams(dp(92), ViewGroup.LayoutParams.WRAP_CONTENT);
        portLp.setMarginStart(dp(8));
        hostPortRow.addView(unauthPortInput, portLp);
        configSheet.addView(hostPortRow, hpRowLp);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams btnRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        btnRowLp.topMargin = dp(10);

        TextView saveEndpointBtn =
                createActionPillButton(
                        "Save Endpoint", COLOR_ELEVATED, COLOR_OPTICAL_WHITE, COLOR_BORDER);
        saveEndpointBtn.setOnClickListener(v -> {
            saveEndpointFromInputs(unauthHostInput, unauthPortInput);
            Toast.makeText(this, "Saved encrypted ROG endpoint in Keystore", Toast.LENGTH_SHORT)
                    .show();
        });
        btnRow.addView(
                saveEndpointBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView provisionBtn =
                createActionPillButton(
                        "mTLS Seal", COLOR_ELEVATED, COLOR_ELECTRIC_CYAN, COLOR_BORDER);
        provisionBtn.setOnClickListener(v -> showProvisioningDialog());
        LinearLayout.LayoutParams provLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        provLp.setMarginStart(dp(8));
        btnRow.addView(provisionBtn, provLp);
        configSheet.addView(btnRow, btnRowLp);

        LinearLayout diagRow = new LinearLayout(this);
        diagRow.setOrientation(LinearLayout.HORIZONTAL);
        diagRow.setGravity(Gravity.CENTER_VERTICAL);
        diagRow.setPadding(dp(12), dp(6), dp(8), dp(6));
        diagRow.setBackground(roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_BORDER));
        LinearLayout.LayoutParams diagRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        diagRowLp.topMargin = dp(12);

        unauthDiagCodeView = new TextView(this);
        unauthDiagCodeView.setTextColor(COLOR_ELECTRIC_CYAN);
        unauthDiagCodeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        unauthDiagCodeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        unauthDiagCodeView.setSingleLine(true);
        unauthDiagCodeView.setEllipsize(TextUtils.TruncateAt.END);
        diagRow.addView(
                unauthDiagCodeView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView copyHashBtn = new TextView(this);
        copyHashBtn.setText("Copy");
        copyHashBtn.setTextColor(COLOR_OPTICAL_WHITE);
        copyHashBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyHashBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        copyHashBtn.setGravity(Gravity.CENTER);
        copyHashBtn.setMinWidth(dp(56));
        copyHashBtn.setMinimumWidth(dp(56));
        copyHashBtn.setMinHeight(dp(48));
        copyHashBtn.setMinimumHeight(dp(48));
        copyHashBtn.setContentDescription("Copy enrollment diagnostic hash");
        copyHashBtn.setOnClickListener(v ->
                copyToClipboard(
                        "Chaos Term Enrollment Hash",
                        PhoneDeviceGuard.computeEnrollmentDiagnosticCode(this)));
        diagRow.addView(copyHashBtn);
        configSheet.addView(diagRow, diagRowLp);

        container.addView(configSheet, sheetLp);
        scroll.addView(container);
        scroll.setVisibility(View.GONE);
        return scroll;
    }

    // -------------------------------------------------------------------------
    // States 3..8: Authenticated Terminal Workspace + Vertical Tabs + Key Dock
    // -------------------------------------------------------------------------

    private FrameLayout buildAuthenticatedWorkspace() {
        FrameLayout overlayRoot = new FrameLayout(this);
        overlayRoot.setBackgroundColor(COLOR_VOID);

        workspaceHorizontalSplit = new LinearLayout(this);
        workspaceHorizontalSplit.setOrientation(LinearLayout.HORIZONTAL);
        overlayRoot.addView(
                workspaceHorizontalSplit,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));

        verticalTabDrawer = new VerticalTabDrawerView(this, this);

        mainTerminalColumn = new LinearLayout(this);
        mainTerminalColumn.setOrientation(LinearLayout.VERTICAL);
        mainTerminalColumn.setBackgroundColor(COLOR_VOID);
        workspaceHorizontalSplit.addView(
                mainTerminalColumn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f));

        mainTerminalColumn.addView(buildTopAppBar());
        topBarBorderView = new View(this);
        topBarBorderView.setBackgroundColor(activePalette.divider);
        mainTerminalColumn.addView(
                topBarBorderView,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        mainTerminalColumn.addView(buildOfflineBanner());
        mainTerminalColumn.addView(buildErrorBanner());
        mainTerminalColumn.addView(
                buildTerminalViewportFrame(),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        mainTerminalColumn.addView(buildGeminiComposerDock());

        overlayRoot.addView(verticalTabDrawer);
        installGestures();
        return overlayRoot;
    }

    static boolean shouldUseCompactTopBarChrome(int screenWidthDp, float fontScale) {
        return (screenWidthDp > 0 && screenWidthDp < 390) || fontScale > 1.2f;
    }

    static float cappedTopBarBadgeTextDp(float baseSp, float fontScale, float maxDp) {
        float safeScale = (fontScale > 0f) ? fontScale : 1.0f;
        return Math.min(maxDp, baseSp * safeScale);
    }

    static String formatTopBarAutoFitLabel(int cols, int screenWidthDp, float fontScale) {
        return shouldUseCompactTopBarChrome(screenWidthDp, fontScale)
                ? (cols + "c")
                : ("Fit " + cols + "c");
    }

    static int computeTopBarTitleColInnerWidthDp(
            int viewportWidthDp, float fontScale, int autoFitCols, boolean autoFitActive) {
        boolean compact = shouldUseCompactTopBarChrome(viewportWidthDp, fontScale);
        int barHorizPadDp = compact ? 4 : 12;
        int titleHorizPadDp = compact ? 4 : 8;
        int fitHorizPadDp = compact ? 8 : 16;
        int fitMarginEndDp = compact ? 0 : 2;
        float badgeTextDp = cappedTopBarBadgeTextDp(11.5f, fontScale, 12.5f);
        String label =
                autoFitActive
                        ? formatTopBarAutoFitLabel(autoFitCols, viewportWidthDp, fontScale)
                        : "Aa";
        int fitTextWidthDp = Math.round(label.length() * (badgeTextDp * 0.62f) + fitHorizPadDp);
        int slotFitDp = Math.max(48, fitTextWidthDp) + fitMarginEndDp;
        int fixedControlsDp = barHorizPadDp + 48 + 48 + slotFitDp + 48 + 48;
        return viewportWidthDp - fixedControlsDp - titleHorizPadDp;
    }

    static final class AccessibleButtonFrameLayout extends FrameLayout {
        private final String clickActionLabel;
        private final String longClickActionLabel;

        AccessibleButtonFrameLayout(
                Context context, String clickActionLabel, String longClickActionLabel) {
            super(context);
            this.clickActionLabel = clickActionLabel;
            this.longClickActionLabel = longClickActionLabel;
        }

        @Override
        public CharSequence getAccessibilityClassName() {
            return Button.class.getName();
        }

        @Override
        public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
            super.onInitializeAccessibilityNodeInfo(info);
            if (info == null) {
                return;
            }
            info.setClassName(Button.class.getName());
            if (clickActionLabel != null && !clickActionLabel.isEmpty()) {
                info.addAction(
                        new AccessibilityNodeInfo.AccessibilityAction(
                                AccessibilityNodeInfo.ACTION_CLICK, clickActionLabel));
            }
            if (longClickActionLabel != null && !longClickActionLabel.isEmpty()) {
                info.addAction(
                        new AccessibilityNodeInfo.AccessibilityAction(
                                AccessibilityNodeInfo.ACTION_LONG_CLICK, longClickActionLabel));
            }
        }
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.R)
    private static final class Api30AccessibilityHelper {
        static void setStateDescription(View view, CharSequence stateDescription) {
            view.setStateDescription(stateDescription);
        }
    }

    private static void applyViewStateDescription(View view, CharSequence stateDesc) {
        if (view != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Api30AccessibilityHelper.setStateDescription(view, stateDesc);
        }
    }

    private void applyResponsiveTopBarChrome(Configuration cfg) {
        Configuration effectiveCfg =
                (cfg != null) ? cfg : getResources().getConfiguration();
        int screenWidthDp = effectiveCfg.screenWidthDp;
        float fontScale = effectiveCfg.fontScale > 0f ? effectiveCfg.fontScale : 1.0f;
        boolean compact = shouldUseCompactTopBarChrome(screenWidthDp, fontScale);

        if (topAppBarLayout != null) {
            int barSidePad = compact ? dp(2) : dp(6);
            topAppBarLayout.setPadding(barSidePad, dp(4), barSidePad, dp(4));
        }
        if (topTitleCol != null) {
            int titleSidePad = compact ? dp(2) : dp(4);
            topTitleCol.setPadding(titleSidePad, 0, titleSidePad, 0);
        }
        if (tabCounterSquareText != null) {
            tabCounterSquareText.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(12f, fontScale, 13f));
        }
        if (topSessionTitleView != null) {
            topSessionTitleView.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(14f, fontScale, 16f));
        }
        if (topSessionStatePillView != null) {
            topSessionStatePillView.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(9.5f, fontScale, 11f));
        }
        if (topSessionCwdView != null) {
            topSessionCwdView.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(10.5f, fontScale, 12f));
        }
        if (zoomFitTopBtn != null) {
            int fitSidePad = compact ? dp(4) : dp(8);
            zoomFitTopBtn.setPadding(fitSidePad, dp(4), fitSidePad, dp(4));
            zoomFitTopBtn.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(11.5f, fontScale, 12.5f));
            ViewGroup.LayoutParams rawLp = zoomFitTopBtn.getLayoutParams();
            if (rawLp instanceof LinearLayout.LayoutParams zLp) {
                zLp.setMarginEnd(compact ? 0 : dp(2));
                zoomFitTopBtn.setLayoutParams(zLp);
            }
        }
        if (topQuickAddBtn != null) {
            topQuickAddBtn.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(21f, fontScale, 22f));
        }
        if (topCopyBtn != null) {
            topCopyBtn.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(15f, fontScale, 17f));
        }
        if (topSettingsBtn != null) {
            topSettingsBtn.setTextSize(
                    TypedValue.COMPLEX_UNIT_DIP,
                    cappedTopBarBadgeTextDp(17f, fontScale, 19f));
        }
    }

    private View buildTopAppBar() {
        topAppBarLayout = new LinearLayout(this);
        topAppBarLayout.setOrientation(LinearLayout.HORIZONTAL);
        topAppBarLayout.setGravity(Gravity.CENTER_VERTICAL);
        topAppBarLayout.setBackgroundColor(COLOR_CARBON);
        topAppBarLayout.setPadding(dp(6), dp(4), dp(6), dp(4));
        topAppBarLayout.setMinimumHeight(dp(54));

        tabBtnTouch =
                new AccessibleButtonFrameLayout(
                        this, "toggle session tab drawer", "open new terminal");
        tabBtnTouch.setMinimumWidth(dp(48));
        tabBtnTouch.setMinimumHeight(dp(48));
        tabBtnTouch.setContentDescription(
                "Terminal session tabs. Tap to toggle drawer, long press for new terminal");
        applyViewStateDescription(tabBtnTouch, "0 tabs");
        tabBtnTouch.setOnClickListener(v -> verticalTabDrawer.toggleDrawer());
        tabBtnTouch.setOnLongClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            onQuickNewTerminal();
            return true;
        });

        tabCounterSquareText = new TextView(this);
        tabCounterSquareText.setText("0");
        tabCounterSquareText.setTextColor(COLOR_OPTICAL_WHITE);
        tabCounterSquareText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tabCounterSquareText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        tabCounterSquareText.setGravity(Gravity.CENTER);
        tabCounterSquareText.setSingleLine(true);
        tabCounterSquareBg = new GradientDrawable();
        tabCounterSquareBg.setColor(COLOR_ELEVATED);
        tabCounterSquareBg.setCornerRadius(dp(7));
        tabCounterSquareBg.setStroke(Math.max(2, dp(2)), COLOR_ION_BLUE);
        tabCounterSquareText.setBackground(tabCounterSquareBg);

        FrameLayout.LayoutParams sqLp =
                new FrameLayout.LayoutParams(dp(26), dp(26), Gravity.CENTER);
        tabBtnTouch.addView(tabCounterSquareText, sqLp);

        unreadTabDotView = new View(this);
        unreadTabDotBg = new GradientDrawable();
        unreadTabDotBg.setShape(GradientDrawable.OVAL);
        unreadTabDotBg.setColor(COLOR_ELECTRIC_CYAN);
        unreadTabDotBg.setStroke(Math.max(1, dp(1)), COLOR_CARBON);
        unreadTabDotView.setBackground(unreadTabDotBg);
        unreadTabDotView.setVisibility(View.GONE);
        FrameLayout.LayoutParams dotLp =
                new FrameLayout.LayoutParams(dp(9), dp(9), Gravity.TOP | Gravity.END);
        dotLp.setMargins(0, dp(8), dp(8), 0);
        tabBtnTouch.addView(unreadTabDotView, dotLp);

        topAppBarLayout.addView(tabBtnTouch, new LinearLayout.LayoutParams(dp(48), dp(48)));

        topTitleCol = new LinearLayout(this);
        topTitleCol.setOrientation(LinearLayout.VERTICAL);
        topTitleCol.setPadding(dp(4), dp(2), dp(4), dp(2));
        topTitleCol.setClickable(true);
        topTitleCol.setFocusable(true);
        topTitleCol.setContentDescription("Active chat title. Tap to rename chat");
        topTitleCol.setOnClickListener(v -> {
            TerminalSessionModel cur =
                    (wsClient != null && activeSessionId != null)
                            ? wsClient.getSession(activeSessionId)
                            : null;
            if (cur != null) {
                showRenameChatDialog(cur);
            }
        });

        LinearLayout topTitleRow = new LinearLayout(this);
        topTitleRow.setOrientation(LinearLayout.HORIZONTAL);
        topTitleRow.setGravity(Gravity.CENTER_VERTICAL);

        topSessionTitleView = new TextView(this);
        topSessionTitleView.setText("Chaos Terminal");
        topSessionTitleView.setTextColor(COLOR_OPTICAL_WHITE);
        topSessionTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        topSessionTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        topSessionTitleView.setSingleLine(true);
        topSessionTitleView.setEllipsize(TextUtils.TruncateAt.END);
        topTitleRow.addView(
                topSessionTitleView,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        0f));

        topTitleRenameIconView = new ImageView(this);
        topTitleRenameIconView.setImageDrawable(
                TerminalVectorIcons.createEditPencilDrawable(
                        getResources().getDisplayMetrics().density, COLOR_MUTED));
        topTitleRenameIconView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        topTitleRenameIconView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams renameIconLp = new LinearLayout.LayoutParams(dp(13), dp(13));
        renameIconLp.setMarginStart(dp(5));
        topTitleRow.addView(topTitleRenameIconView, renameIconLp);
        topTitleCol.addView(topTitleRow);

        LinearLayout topSubtitleRow = new LinearLayout(this);
        topSubtitleRow.setOrientation(LinearLayout.HORIZONTAL);
        topSubtitleRow.setGravity(Gravity.CENTER_VERTICAL);

        topSessionStatePillView = new TextView(this);
        topSessionStatePillView.setText("○ Idle");
        topSessionStatePillView.setTextColor(activePalette.textMuted);
        topSessionStatePillView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        topSessionStatePillView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f);
        topSessionStatePillView.setSingleLine(true);
        topSessionStatePillView.setPadding(dp(5), dp(1), dp(5), dp(1));
        topSessionStatePillBg = new GradientDrawable();
        topSessionStatePillBg.setColor(activePalette.bgElevated);
        topSessionStatePillBg.setCornerRadius(dp(6));
        topSessionStatePillBg.setStroke(dp(1), activePalette.divider);
        topSessionStatePillView.setBackground(topSessionStatePillBg);
        topSessionStatePillView.setVisibility(View.GONE);
        LinearLayout.LayoutParams statePillLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        statePillLp.setMarginEnd(dp(5));
        topSubtitleRow.addView(topSessionStatePillView, statePillLp);

        topSessionCwdView = new TextView(this);
        topSessionCwdView.setText("🔒 TLSv1.3 • ~/ • 80×24");
        topSessionCwdView.setTextColor(activePalette.textMuted);
        topSessionCwdView.setTypeface(Typeface.MONOSPACE);
        topSessionCwdView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        topSessionCwdView.setSingleLine(true);
        topSessionCwdView.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        topSubtitleRow.addView(
                topSessionCwdView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        topTitleCol.addView(topSubtitleRow);

        topAppBarLayout.addView(
                topTitleCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        watchBellTopBtn =
                new AccessibleButtonFrameLayout(
                        this, "pin 60-minute background watch", "open watch settings");
        watchBellTopBtn.setMinimumWidth(dp(48));
        watchBellTopBtn.setMinimumHeight(dp(48));
        watchBellTopBtn.setContentDescription(
                "Background watch: Auto. Tap to pin, long press for watch settings");
        applyViewStateDescription(watchBellTopBtn, "Auto");
        watchBellTopBtn.setOnClickListener(this::onWatchBellShortTap);
        watchBellTopBtn.setOnLongClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            showWatchSettingsSheet();
            return true;
        });

        FrameLayout watchPillInner = new FrameLayout(this);
        watchBellPillBg = new GradientDrawable();
        watchBellPillBg.setCornerRadius(dp(12));
        watchBellPillBg.setColor(0x00000000);
        watchPillInner.setBackground(watchBellPillBg);

        watchBellIconView = new ImageView(this);
        watchBellIconView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        watchPillInner.addView(
                watchBellIconView,
                new FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER));

        watchBellWorkingDotView = new View(this);
        GradientDrawable watchDotBg = new GradientDrawable();
        watchDotBg.setShape(GradientDrawable.OVAL);
        watchDotBg.setColor(COLOR_EMERALD);
        watchDotBg.setStroke(Math.max(1, dp(1)), COLOR_CARBON);
        watchBellWorkingDotView.setBackground(watchDotBg);
        watchBellWorkingDotView.setVisibility(View.GONE);
        FrameLayout.LayoutParams watchDotLp =
                new FrameLayout.LayoutParams(dp(7), dp(7), Gravity.TOP | Gravity.END);
        watchDotLp.setMargins(0, dp(4), dp(4), 0);
        watchPillInner.addView(watchBellWorkingDotView, watchDotLp);

        watchBellTopBtn.addView(
                watchPillInner,
                new FrameLayout.LayoutParams(dp(34), dp(34), Gravity.CENTER));
        topAppBarLayout.addView(watchBellTopBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));

        zoomFitTopBtn = new TextView(this);
        zoomFitTopBtn.setText("Aa");
        zoomFitTopBtn.setTextColor(COLOR_MUTED);
        zoomFitTopBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        zoomFitTopBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        zoomFitTopBtn.setGravity(Gravity.CENTER);
        zoomFitTopBtn.setSingleLine(true);
        zoomFitTopBtn.setMinWidth(dp(48));
        zoomFitTopBtn.setMinimumWidth(dp(48));
        zoomFitTopBtn.setMinHeight(dp(48));
        zoomFitTopBtn.setMinimumHeight(dp(48));
        zoomFitTopBtn.setPadding(dp(8), dp(4), dp(8), dp(4));
        zoomFitTopBtnBg = roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_BORDER);
        zoomFitTopBtn.setBackground(zoomFitTopBtnBg);
        zoomFitTopBtn.setContentDescription(
                "Font size and column fit controls, long press to toggle Auto-Fit and PTY Sync");
        zoomFitTopBtn.setOnClickListener(v -> toggleAnchoredZoomBar());
        zoomFitTopBtn.setOnLongClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            instantToggleAutoFitOrPtySync();
            return true;
        });
        LinearLayout.LayoutParams zoomBtnLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
        zoomBtnLp.setMarginEnd(dp(2));
        topAppBarLayout.addView(zoomFitTopBtn, zoomBtnLp);

        topCopyBtn = createTopBarIconButton("📋", COLOR_MUTED, "Copy multiple terminal lines unbroken");
        topCopyBtn.setMinWidth(dp(40));
        topCopyBtn.setMinimumWidth(dp(40));
        topCopyBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        topCopyBtn.setOnClickListener(v -> showMultiLineCopySheet(-1));
        topAppBarLayout.addView(topCopyBtn, new LinearLayout.LayoutParams(dp(40), dp(48)));

        topQuickAddBtn = createTopBarIconButton("+", COLOR_ELECTRIC_CYAN, "New terminal");
        topQuickAddBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21f);
        topQuickAddBtn.setOnClickListener(v -> onQuickNewTerminal());
        topQuickAddBtn.setOnLongClickListener(v -> {
            onCustomNewTerminalDialog();
            return true;
        });
        topAppBarLayout.addView(topQuickAddBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));

        topSettingsBtn = createTopBarIconButton("⚙", COLOR_MUTED, "Connection settings");
        topSettingsBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f);
        topSettingsBtn.setOnClickListener(v -> showConnectionSettingsDialog());
        topAppBarLayout.addView(topSettingsBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));

        applyResponsiveTopBarChrome(getResources().getConfiguration());
        return topAppBarLayout;
    }

    private HorizontalScrollView buildAnchoredZoomControlBar() {
        zoomControlBarScroll = new HorizontalScrollView(this);
        zoomControlBarScroll.setHorizontalScrollBarEnabled(false);
        zoomControlBarScroll.setElevation(dp(8));
        zoomControlBarScroll.setBackground(
                roundedSurface(COLOR_CARBON, dp(12), dp(1), COLOR_BORDER));
        zoomControlBarScroll.setVisibility(View.GONE);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(8), dp(4), dp(8), dp(6));

        TextView minusBtn =
                createToolbarKeyButton("A−", dp(48), "Decrease base terminal font size");
        minusBtn.setOnClickListener(v -> adjustBaseFontSp(-0.5f));
        addSpacedBarButton(row, minusBtn);

        zoomResetBtn =
                createToolbarKeyButton("Reset 11.5", dp(72), "Reset base font size to 11.5sp");
        zoomResetBtn.setOnClickListener(v -> resetBaseFontSpToDefault());
        addSpacedBarButton(row, zoomResetBtn);

        TextView plusBtn =
                createToolbarKeyButton("A+", dp(48), "Increase base terminal font size");
        plusBtn.setOnClickListener(v -> adjustBaseFontSp(+0.5f));
        addSpacedBarButton(row, plusBtn);

        zoomFitSyncToggleBtn =
                createToolbarKeyButton(
                        "⇔ Sync",
                        dp(84),
                        "Toggle between Auto-Fit desktop columns and Mobile PTY Sync");
        zoomFitSyncToggleBtn.setTextColor(COLOR_ELECTRIC_CYAN);
        zoomFitSyncToggleBtn.setOnClickListener(v -> instantToggleAutoFitOrPtySync());
        addSpacedBarButton(row, zoomFitSyncToggleBtn);

        zoomPolicyBtn =
                createToolbarKeyButton(
                        "Policy: Auto-Fit",
                        dp(96),
                        "Cycle desktop column scaling policy");
        zoomPolicyBtn.setOnClickListener(v -> cycleScalePolicy());
        addSpacedBarButton(row, zoomPolicyBtn);

        zoomControlBarScroll.addView(row);
        return zoomControlBarScroll;
    }

    private TextView buildUltrawideSyncBanner() {
        ultrawideSyncBanner = new TextView(this);
        ultrawideSyncBanner.setTextColor(COLOR_ELECTRIC_CYAN);
        ultrawideSyncBanner.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ultrawideSyncBanner.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        ultrawideSyncBanner.setGravity(Gravity.CENTER);
        ultrawideSyncBanner.setSingleLine(true);
        ultrawideSyncBanner.setEllipsize(TextUtils.TruncateAt.END);
        ultrawideSyncBanner.setMinHeight(dp(48));
        ultrawideSyncBanner.setMinimumHeight(dp(48));
        ultrawideSyncBanner.setPadding(dp(12), dp(6), dp(12), dp(6));
        ultrawideSyncBanner.setElevation(dp(6));
        ultrawideSyncBanner.setBackground(
                roundedSurface(COLOR_DEEP_ION_TINT, dp(12), dp(1), COLOR_ELECTRIC_CYAN));
        ultrawideSyncBanner.setVisibility(View.GONE);
        ultrawideSyncBanner.setOnClickListener(v -> {
            ultrawideSyncBanner.setVisibility(View.GONE);
            syncActivePtyToPhoneNow();
        });
        return ultrawideSyncBanner;
    }

    private TextView buildForegroundAlertHudChip() {
        foregroundAlertHudChip = new TextView(this);
        foregroundAlertHudChip.setTextColor(COLOR_AMBER);
        foregroundAlertHudChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        foregroundAlertHudChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        foregroundAlertHudChip.setGravity(Gravity.CENTER_VERTICAL);
        foregroundAlertHudChip.setSingleLine(true);
        foregroundAlertHudChip.setEllipsize(TextUtils.TruncateAt.END);
        foregroundAlertHudChip.setMinHeight(dp(48));
        foregroundAlertHudChip.setMinimumHeight(dp(48));
        foregroundAlertHudChip.setPadding(dp(12), dp(6), dp(12), dp(6));
        foregroundAlertHudChip.setElevation(dp(8));
        foregroundAlertHudBg =
                roundedSurface(COLOR_CARBON, dp(12), Math.max(2, dp(1)), COLOR_AMBER);
        foregroundAlertHudChip.setBackground(foregroundAlertHudBg);
        foregroundAlertHudChip.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        foregroundAlertHudChip.setVisibility(View.GONE);
        foregroundAlertHudChip.setOnClickListener(v -> {
            String target = foregroundAlertTargetSessionId;
            dismissForegroundAlertHudChip();
            if (target != null && !target.isEmpty()) {
                selectOrRefocusSessionFromDeepLink(target);
            }
        });
        return foregroundAlertHudChip;
    }

    private LinearLayout buildTopHandshakeIndicatorBanner() {
        topHandshakeBannerView = new LinearLayout(this);
        topHandshakeBannerView.setOrientation(LinearLayout.HORIZONTAL);
        topHandshakeBannerView.setGravity(Gravity.CENTER_VERTICAL);
        topHandshakeBannerView.setPadding(dp(12), dp(6), dp(12), dp(6));
        topHandshakeBannerView.setElevation(dp(6));
        topHandshakeBannerView.setBackground(
                roundedSurface(COLOR_DEEP_ION_TINT, dp(12), dp(1), COLOR_ION_BLUE));
        topHandshakeBannerView.setVisibility(View.GONE);

        ProgressBar miniPb = new ProgressBar(this);
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(dp(18), dp(18));
        pbLp.setMarginEnd(dp(8));
        topHandshakeBannerView.addView(miniPb, pbLp);

        topHandshakeBannerText = new TextView(this);
        topHandshakeBannerText.setText("🔒 Handshaking mTLS 1.3...");
        topHandshakeBannerText.setTextColor(COLOR_ELECTRIC_CYAN);
        topHandshakeBannerText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        topHandshakeBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        topHandshakeBannerText.setSingleLine(true);
        topHandshakeBannerText.setEllipsize(TextUtils.TruncateAt.END);
        topHandshakeBannerView.addView(
                topHandshakeBannerText,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return topHandshakeBannerView;
    }

    private LinearLayout buildOfflineBanner() {
        offlineBannerView = new LinearLayout(this);
        offlineBannerView.setOrientation(LinearLayout.HORIZONTAL);
        offlineBannerView.setGravity(Gravity.CENTER_VERTICAL);
        offlineBannerView.setBackgroundColor(0xFF23131A);
        offlineBannerView.setPadding(dp(12), dp(4), dp(8), dp(4));
        offlineBannerView.setVisibility(View.GONE);

        offlineBannerText = new TextView(this);
        offlineBannerText.setText("mTLS tunnel offline — reconnecting...");
        offlineBannerText.setTextColor(COLOR_OPTICAL_WHITE);
        offlineBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        offlineBannerText.setMaxLines(2);
        offlineBannerText.setEllipsize(TextUtils.TruncateAt.END);
        offlineBannerView.addView(
                offlineBannerText,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView retryNowBtn =
                createCompactBannerButton(
                        "Retry Now", COLOR_JUMP_PILL_FILL, COLOR_OPTICAL_WHITE);
        retryNowBtn.setContentDescription("Retry mTLS tunnel connection immediately");
        retryNowBtn.setOnClickListener(v -> {
            transitionToState(UiState.LOADING);
            wsClient.reconnectNow();
        });
        offlineBannerView.addView(retryNowBtn);
        return offlineBannerView;
    }

    private LinearLayout buildPartialReplayBanner() {
        partialReplayBannerView = new LinearLayout(this);
        partialReplayBannerView.setOrientation(LinearLayout.HORIZONTAL);
        partialReplayBannerView.setGravity(Gravity.CENTER_VERTICAL);
        partialReplayBannerView.setElevation(dp(6));
        partialReplayBannerView.setBackground(
                roundedSurface(0xFF0E2030, dp(12), dp(1), COLOR_BORDER));
        partialReplayBannerView.setMinimumHeight(dp(36));
        partialReplayBannerView.setPadding(dp(12), 0, dp(6), 0);
        partialReplayBannerView.setVisibility(View.GONE);

        TextView label = new TextView(this);
        label.setText("⚡ Partial scrollback replay — attached to live ROG ring buffer");
        label.setTextColor(COLOR_ELECTRIC_CYAN);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        label.setSingleLine(true);
        label.setEllipsize(TextUtils.TruncateAt.END);
        partialReplayBannerView.addView(
                label,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView dismissBtn =
                createCompactBannerButton("Got it", COLOR_ELEVATED, COLOR_MUTED);
        dismissBtn.setPadding(dp(10), 0, dp(10), 0);
        dismissBtn.setBackground(
                new InsetDrawable(
                        roundedSurface(COLOR_ELEVATED, dp(10), dp(1), COLOR_BORDER),
                        0,
                        dp(9),
                        0,
                        dp(9)));
        dismissBtn.setContentDescription("Dismiss partial scrollback banner");
        dismissBtn.setOnClickListener(v -> {
            partialBannerDismissed = true;
            partialReplayBannerView.setVisibility(View.GONE);
        });
        partialReplayBannerView.addView(dismissBtn);
        return partialReplayBannerView;
    }

    private LinearLayout buildErrorBanner() {
        errorBannerView = new LinearLayout(this);
        errorBannerView.setOrientation(LinearLayout.HORIZONTAL);
        errorBannerView.setGravity(Gravity.CENTER_VERTICAL);
        errorBannerView.setBackgroundColor(0xFF280D14);
        errorBannerView.setPadding(dp(12), dp(4), dp(8), dp(4));
        errorBannerView.setVisibility(View.GONE);

        errorBannerText = new TextView(this);
        errorBannerText.setTextColor(COLOR_CYBERNETIC_RED);
        errorBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        errorBannerText.setMaxLines(2);
        errorBannerText.setEllipsize(TextUtils.TruncateAt.END);
        errorBannerView.addView(
                errorBannerText,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView dismissBtn =
                createCompactBannerButton("Dismiss", COLOR_ELEVATED, COLOR_OPTICAL_WHITE);
        dismissBtn.setContentDescription("Dismiss protocol error banner");
        dismissBtn.setOnClickListener(v -> errorBannerView.setVisibility(View.GONE));
        errorBannerView.addView(dismissBtn);
        return errorBannerView;
    }

    private LinearLayout buildArmedChordHudOverlay() {
        armedChordHudRow = new LinearLayout(this);
        armedChordHudRow.setOrientation(LinearLayout.HORIZONTAL);
        armedChordHudRow.setGravity(Gravity.CENTER_VERTICAL);
        armedChordHudRow.setPadding(dp(10), dp(2), dp(6), dp(2));
        armedChordHudRow.setElevation(dp(8));
        armedChordHudRow.setBackground(
                roundedSurface(COLOR_DEEP_ION_TINT, dp(12), dp(1), COLOR_ELECTRIC_CYAN));
        armedChordHudRow.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        armedChordHudRow.setVisibility(View.GONE);

        armedChordHudLabel = new TextView(this);
        armedChordHudLabel.setTextColor(COLOR_ELECTRIC_CYAN);
        armedChordHudLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        armedChordHudLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        armedChordHudLabel.setSingleLine(true);
        armedChordHudLabel.setEllipsize(TextUtils.TruncateAt.END);
        armedChordHudRow.addView(
                armedChordHudLabel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        // Inline 48dp quick-summon chip whenever soft keyboard is hidden (!imeVisible)
        armedChordSummonImeBtn = new TextView(this);
        armedChordSummonImeBtn.setText("⌨ Keys");
        armedChordSummonImeBtn.setTextColor(COLOR_ELECTRIC_CYAN);
        armedChordSummonImeBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        armedChordSummonImeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        armedChordSummonImeBtn.setGravity(Gravity.CENTER);
        armedChordSummonImeBtn.setSingleLine(true);
        armedChordSummonImeBtn.setMinWidth(dp(64));
        armedChordSummonImeBtn.setMinimumWidth(dp(64));
        armedChordSummonImeBtn.setMinHeight(dp(48));
        armedChordSummonImeBtn.setMinimumHeight(dp(48));
        armedChordSummonImeBtn.setPadding(dp(8), dp(4), dp(8), dp(4));
        armedChordSummonImeBtn.setBackground(
                roundedSurface(COLOR_CARBON, dp(10), dp(1), COLOR_ELECTRIC_CYAN));
        armedChordSummonImeBtn.setContentDescription(
                "Show soft keyboard to complete armed key chord");
        armedChordSummonImeBtn.setVisibility(View.GONE);
        armedChordSummonImeBtn.setOnClickListener(v -> focusAndShowSoftKeyboard());
        LinearLayout.LayoutParams keysLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        keysLp.setMarginEnd(dp(4));
        armedChordHudRow.addView(armedChordSummonImeBtn, keysLp);

        TextView clearModsBtn = new TextView(this);
        clearModsBtn.setText("✕ Clear");
        clearModsBtn.setTextColor(COLOR_OPTICAL_WHITE);
        clearModsBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        clearModsBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        clearModsBtn.setGravity(Gravity.CENTER);
        clearModsBtn.setSingleLine(true);
        clearModsBtn.setMinWidth(dp(64));
        clearModsBtn.setMinimumWidth(dp(64));
        clearModsBtn.setMinHeight(dp(48));
        clearModsBtn.setMinimumHeight(dp(48));
        clearModsBtn.setPadding(dp(10), dp(4), dp(10), dp(4));
        clearModsBtn.setContentDescription("Clear all armed modifiers");
        clearModsBtn.setOnClickListener(v -> modMachine.clearAll());
        armedChordHudRow.addView(clearModsBtn);

        return armedChordHudRow;
    }

    private TextView buildLastCommandEchoChipOverlay() {
        lastCommandEchoChip = new TextView(this);
        lastCommandEchoChip.setTextColor(COLOR_ELECTRIC_CYAN);
        lastCommandEchoChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        lastCommandEchoChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        lastCommandEchoChip.setGravity(Gravity.CENTER_VERTICAL);
        lastCommandEchoChip.setSingleLine(true);
        lastCommandEchoChip.setEllipsize(TextUtils.TruncateAt.END);
        lastCommandEchoChip.setMinHeight(dp(48));
        lastCommandEchoChip.setMinimumHeight(dp(48));
        lastCommandEchoChip.setPadding(dp(12), dp(6), dp(12), dp(6));
        lastCommandEchoChip.setElevation(dp(7));
        lastCommandEchoChip.setBackground(
                roundedSurface(COLOR_CARBON, dp(12), dp(1), COLOR_BORDER));
        lastCommandEchoChip.setContentDescription("Last sent command. Tap to dismiss");
        lastCommandEchoChip.setVisibility(View.GONE);
        lastCommandEchoChip.setOnClickListener(v -> dismissCommandEchoChipImmediate());
        return lastCommandEchoChip;
    }

    private FrameLayout buildTerminalViewportFrame() {
        viewportFrame = new FrameLayout(this);
        viewportFrame.setBackgroundColor(COLOR_VOID);

        terminalAdapter = new TerminalSessionAdapter(this);
        terminalListView = new ListView(this) {
            @Override
            public boolean onTouchEvent(MotionEvent ev) {
                if (pinchZoomDetector != null) {
                    pinchZoomDetector.onTouchEvent(ev);
                }
                if (pinchScalingInProgress && ev.getPointerCount() > 1) {
                    return true;
                }
                if (!pinchScalingInProgress
                        && ev.getPointerCount() == 1
                        && canvasTapDetector != null) {
                    canvasTapDetector.onTouchEvent(ev);
                }
                int action = ev.getActionMasked();
                if (action == MotionEvent.ACTION_DOWN) {
                    activeListTouchDown = true;
                    userGestureOrFlingActive = true;
                    touchDownY = ev.getY();
                } else if (action == MotionEvent.ACTION_MOVE
                        && activeListTouchDown
                        && !pinchScalingInProgress) {
                    int slop = ViewConfiguration.get(MainActivity.this).getScaledTouchSlop();
                    if ((ev.getY() - touchDownY) > slop && this.canScrollVertically(-1)) {
                        if (!isActiveInAltScreen()) {
                            activeBottomLock().onUserTouchDragUp();
                        }
                        syncJumpPillUi();
                    }
                } else if (action == MotionEvent.ACTION_UP
                        || action == MotionEvent.ACTION_CANCEL) {
                    boolean handled = super.onTouchEvent(ev);
                    activeListTouchDown = false;
                    pinchScalingInProgress = false;
                    if (currentListScrollState == AbsListView.OnScrollListener.SCROLL_STATE_IDLE) {
                        userGestureOrFlingActive = false;
                    }
                    return handled;
                }
                return super.onTouchEvent(ev);
            }
        };
        terminalListView.setAdapter(terminalAdapter);
        terminalListView.setDivider(null);
        terminalListView.setDividerHeight(0);
        terminalListView.setBackgroundColor(COLOR_VOID);
        terminalListView.setClipToPadding(false);
        terminalListView.setPadding(0, dp(6), 0, dp(12));
        terminalListView.setVerticalScrollBarEnabled(true);
        terminalListView.setScrollbarFadingEnabled(false);
        // Disable right-edge FastScroller thumb hijack to avoid colliding with scroll/pill taps
        terminalListView.setFastScrollEnabled(false);

        terminalListView.setOnScrollListener(new AbsListView.OnScrollListener() {
            @Override
            public void onScrollStateChanged(AbsListView view, int scrollState) {
                currentListScrollState = scrollState;
                if (scrollState == AbsListView.OnScrollListener.SCROLL_STATE_TOUCH_SCROLL
                        || scrollState == AbsListView.OnScrollListener.SCROLL_STATE_FLING) {
                    userGestureOrFlingActive = true;
                } else if (scrollState == AbsListView.OnScrollListener.SCROLL_STATE_IDLE
                        && !activeListTouchDown) {
                    userGestureOrFlingActive = false;
                }
                if (!isActiveInAltScreen()) {
                    activeBottomLock().onScrollObserved(
                            isListViewAtExactPixelBottom(view),
                            userGestureOrFlingActive,
                            activeListTouchDown);
                }
                syncJumpPillUi();
            }

            @Override
            public void onScroll(
                    AbsListView view,
                    int firstVisibleItem,
                    int visibleItemCount,
                    int totalItemCount) {
                boolean gestureActive =
                        userGestureOrFlingActive
                                || activeListTouchDown
                                || currentListScrollState
                                        == AbsListView.OnScrollListener.SCROLL_STATE_TOUCH_SCROLL
                                || currentListScrollState
                                        == AbsListView.OnScrollListener.SCROLL_STATE_FLING;
                if (!isActiveInAltScreen()) {
                    activeBottomLock().onScrollObserved(
                            isListViewAtExactPixelBottom(view),
                            gestureActive,
                            activeListTouchDown);
                }
                syncJumpPillUi();
            }
        });

        terminalListView.setOnItemLongClickListener((parent, view, position, id) -> {
            if (view != null) {
                view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            }
            StyledLine line =
                    (position >= 0 && position < terminalAdapter.getCount())
                            ? terminalAdapter.getItem(position)
                            : null;
            showQuantumContextSheet(line, position);
            return true;
        });

        viewportFrame.addView(
                terminalListView,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));

        // EMPTY state zero-sessions CTA card
        emptySessionsCard = new LinearLayout(this);
        emptySessionsCard.setOrientation(LinearLayout.VERTICAL);
        emptySessionsCard.setGravity(Gravity.CENTER);
        emptySessionsCard.setPadding(dp(24), dp(24), dp(24), dp(24));
        emptySessionsCard.setBackground(roundedSurface(COLOR_CARBON, dp(20), dp(1), COLOR_BORDER));

        TextView emptyTitle = new TextView(this);
        emptyTitle.setText("No Active Chaos Sessions");
        emptyTitle.setTextColor(COLOR_OPTICAL_WHITE);
        emptyTitle.setTypeface(Typeface.DEFAULT_BOLD);
        emptyTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f);
        emptyTitle.setGravity(Gravity.CENTER);
        emptySessionsCard.addView(emptyTitle);

        TextView emptySub = new TextView(this);
        emptySub.setText(
                "SPKI-pinned mTLS 1.3 tunnel verified.\nSpawn a PTY or persistent tmux tab.");
        emptySub.setTextColor(COLOR_MUTED);
        emptySub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        emptySub.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams esLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        esLp.topMargin = dp(8);
        emptySessionsCard.addView(emptySub, esLp);

        emptySpawnModeChip =
                createActionPillButton(
                        "🖥 Mode: Headed (ROG Window)",
                        COLOR_ELEVATED,
                        COLOR_ELECTRIC_CYAN,
                        COLOR_BORDER);
        emptySpawnModeChip.setOnClickListener(v -> onToggleSpawnMode());
        LinearLayout.LayoutParams modeChipLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        modeChipLp.topMargin = dp(14);
        emptySessionsCard.addView(emptySpawnModeChip, modeChipLp);

        TextView spawnCtaBtn =
                createActionPillButton(
                        "+  Spawn Chaos Terminal",
                        COLOR_JUMP_PILL_FILL,
                        COLOR_OPTICAL_WHITE,
                        COLOR_ELECTRIC_CYAN);
        spawnCtaBtn.setOnClickListener(v -> onQuickNewTerminal());
        LinearLayout.LayoutParams ctaLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        ctaLp.topMargin = dp(16);
        emptySessionsCard.addView(spawnCtaBtn, ctaLp);

        FrameLayout.LayoutParams emptyFrameLp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        Gravity.CENTER);
        emptyFrameLp.setMargins(dp(24), dp(24), dp(24), dp(24));
        emptySessionsCard.setVisibility(View.GONE);
        viewportFrame.addView(emptySessionsCard, emptyFrameLp);

        // LOADING state mTLS 1.3 handshake indicator card (used only when 0 cached sessions exist)
        loadingHandshakeCard = new LinearLayout(this);
        loadingHandshakeCard.setOrientation(LinearLayout.VERTICAL);
        loadingHandshakeCard.setGravity(Gravity.CENTER);
        loadingHandshakeCard.setPadding(dp(22), dp(20), dp(22), dp(20));
        loadingHandshakeCard.setBackground(
                roundedSurface(COLOR_ELEVATED, dp(18), dp(1), COLOR_ION_BLUE));

        ProgressBar pb = new ProgressBar(this);
        loadingHandshakeCard.addView(pb, new LinearLayout.LayoutParams(dp(36), dp(36)));

        TextView hsTitle = new TextView(this);
        hsTitle.setText("Negotiating mTLS 1.3 & ROG MAC Proof...");
        hsTitle.setTextColor(COLOR_OPTICAL_WHITE);
        hsTitle.setTypeface(Typeface.DEFAULT_BOLD);
        hsTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        hsTitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams hsLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        hsLp.topMargin = dp(10);
        loadingHandshakeCard.addView(hsTitle, hsLp);

        loadingHandshakeEndpointText = new TextView(this);
        loadingHandshakeEndpointText.setTextColor(COLOR_ELECTRIC_CYAN);
        loadingHandshakeEndpointText.setTypeface(Typeface.MONOSPACE);
        loadingHandshakeEndpointText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        loadingHandshakeEndpointText.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams epLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        epLp.topMargin = dp(4);
        loadingHandshakeCard.addView(loadingHandshakeEndpointText, epLp);

        FrameLayout.LayoutParams loadLp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        Gravity.CENTER);
        viewportFrame.addView(loadingHandshakeCard, loadLp);

        // ADV2-UX-02 & ADV2-UX-04: Gravity.TOP zero-SIGWINCH overlay inside viewportFrame
        topHudOverlay = new LinearLayout(this);
        topHudOverlay.setOrientation(LinearLayout.VERTICAL);
        topHudOverlay.setPadding(dp(8), dp(6), dp(8), 0);

        LinearLayout.LayoutParams zoomOverlayLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        zoomOverlayLp.bottomMargin = dp(4);
        topHudOverlay.addView(buildAnchoredZoomControlBar(), zoomOverlayLp);

        LinearLayout.LayoutParams alertHudLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        alertHudLp.bottomMargin = dp(4);
        topHudOverlay.addView(buildForegroundAlertHudChip(), alertHudLp);

        LinearLayout.LayoutParams hsOverlayLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        hsOverlayLp.bottomMargin = dp(4);
        topHudOverlay.addView(buildTopHandshakeIndicatorBanner(), hsOverlayLp);

        LinearLayout.LayoutParams partialOverlayLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        partialOverlayLp.bottomMargin = dp(4);
        topHudOverlay.addView(buildPartialReplayBanner(), partialOverlayLp);

        topHudOverlay.addView(
                buildUltrawideSyncBanner(),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        viewportFrame.addView(
                topHudOverlay,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        Gravity.TOP));

        // Gravity.BOTTOM zero-SIGWINCH overlay inside viewportFrame: jump pill, echo chip, armed chord HUD
        bottomHudOverlay = new LinearLayout(this);
        bottomHudOverlay.setOrientation(LinearLayout.VERTICAL);
        bottomHudOverlay.setPadding(dp(8), 0, dp(8), dp(6));

        jumpLatestButton = new TextView(this);
        jumpLatestButton.setText("↓ End");
        jumpLatestButton.setTextColor(COLOR_OPTICAL_WHITE);
        jumpLatestButton.setTypeface(Typeface.DEFAULT_BOLD);
        jumpLatestButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        jumpLatestButton.setGravity(Gravity.CENTER);
        jumpLatestButton.setSingleLine(true);
        jumpLatestButton.setMinHeight(dp(48));
        jumpLatestButton.setMinimumHeight(dp(48));
        jumpLatestButton.setMinWidth(dp(96));
        jumpLatestButton.setMinimumWidth(dp(96));
        jumpLatestButton.setPadding(dp(18), dp(8), dp(18), dp(8));
        jumpLatestButton.setElevation(dp(8));
        jumpLatestButton.setBackground(
                roundedSurface(
                        COLOR_JUMP_PILL_FILL,
                        dp(24),
                        Math.max(2, dp(2)),
                        COLOR_ELECTRIC_CYAN));
        jumpLatestButton.setContentDescription("Jump to bottom of terminal");
        jumpLatestButton.setVisibility(View.GONE);
        jumpLatestButton.setOnClickListener(v -> jumpToBottomDeterministically());

        LinearLayout.LayoutParams jumpLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        jumpLp.gravity = Gravity.CENTER_HORIZONTAL;
        jumpLp.bottomMargin = dp(6);
        bottomHudOverlay.addView(jumpLatestButton, jumpLp);

        LinearLayout.LayoutParams echoLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        echoLp.bottomMargin = dp(4);
        bottomHudOverlay.addView(buildLastCommandEchoChipOverlay(), echoLp);

        bottomHudOverlay.addView(
                buildArmedChordHudOverlay(),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        viewportFrame.addView(
                bottomHudOverlay,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        Gravity.BOTTOM));

        topHudOverlay.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> syncViewportHudInsets());
        bottomHudOverlay.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> syncViewportHudInsets());

        viewportFrame.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> {
                    int newW = right - left;
                    int newH = bottom - top;
                    int oldW = oldR - oldL;
                    int oldH = oldB - oldT;
                    if (newW != oldW || newH != oldH) {
                        boolean wasUnmeasured = !viewportMeasured;
                        recalculateViewportAndArbitrate(false, false);
                        if (wasUnmeasured && viewportMeasured) {
                            refreshActiveSessionViewport(false, true);
                        }
                        if (newH < oldH && oldH > 0 && activeBottomLock().shouldAutoFollow()) {
                            jumpToBottomDeterministically();
                        }
                    }
                });

        return viewportFrame;
    }

    /**
     * ADV2-UX-02 & ADV2-UX-04: Dynamically adjusts {@code terminalListView} top/bottom padding to
     * match visible {@code topHudOverlay} banners and full-width opaque {@code bottomHudOverlay}
     * bars ({@code lastCommandEchoChip} & {@code armedChordHudRow}, excluding floating centered
     * {@code jumpLatestButton}) without altering {@code viewportFrame} dimensions or PTY rows.
     */
    private void syncViewportHudInsets() {
        if (terminalListView == null || viewportFrame == null) {
            return;
        }
        int nextTopInset = 0;
        if (topHudOverlay != null && topHudOverlay.getVisibility() == View.VISIBLE) {
            for (int i = 0, n = topHudOverlay.getChildCount(); i < n; i++) {
                View child = topHudOverlay.getChildAt(i);
                if (child != null
                        && child.getVisibility() == View.VISIBLE
                        && child.getHeight() > 0) {
                    nextTopInset = Math.max(nextTopInset, child.getBottom());
                }
            }
        }

        int nextBottomOpaqueInset = 0;
        if (bottomHudOverlay != null && bottomHudOverlay.getVisibility() == View.VISIBLE) {
            int overlayH = bottomHudOverlay.getHeight();
            int minOpaqueTop = overlayH;
            if (lastCommandEchoChip != null
                    && lastCommandEchoChip.getVisibility() == View.VISIBLE
                    && lastCommandEchoChip.getHeight() > 0) {
                minOpaqueTop = Math.min(minOpaqueTop, lastCommandEchoChip.getTop());
            }
            if (armedChordHudRow != null
                    && armedChordHudRow.getVisibility() == View.VISIBLE
                    && armedChordHudRow.getHeight() > 0) {
                minOpaqueTop = Math.min(minOpaqueTop, armedChordHudRow.getTop());
            }
            if (minOpaqueTop < overlayH) {
                nextBottomOpaqueInset = overlayH - minOpaqueTop;
            }
        }

        if (nextTopInset == currentTopHudInsetPx
                && nextBottomOpaqueInset == currentBottomOpaqueInsetPx) {
            return;
        }
        currentTopHudInsetPx = nextTopInset;
        currentBottomOpaqueInsetPx = nextBottomOpaqueInset;

        final int targetPadTop = dp(6) + nextTopInset;
        final int targetPadBottom = dp(12) + nextBottomOpaqueInset;
        Runnable applyPadding = () -> {
            if (terminalListView == null) {
                return;
            }
            if (terminalListView.getPaddingTop() != targetPadTop
                    || terminalListView.getPaddingBottom() != targetPadBottom) {
                terminalListView.setPadding(0, targetPadTop, 0, targetPadBottom);
            }
            if (activeBottomLock().shouldAutoFollow() && !activeListTouchDown) {
                jumpToBottomDeterministically();
            } else {
                syncJumpPillUi();
            }
        };
        if (viewportFrame.isInLayout() || terminalListView.isInLayout()) {
            terminalListView.post(applyPadding);
        } else {
            applyPadding.run();
        }
    }

    // -------------------------------------------------------------------------
    // TeamViewer-Inspired Two-Zone Remote Key Dock & Collapsible Raw/Line Composer
    // -------------------------------------------------------------------------

    private View buildGeminiComposerDock() {
        composerDockLayout = new LinearLayout(this);
        LinearLayout dock = composerDockLayout;
        dock.setOrientation(LinearLayout.VERTICAL);
        dock.setBackgroundColor(activePalette.bgCarbon);
        dock.setPadding(dp(8), dp(2), dp(8), dp(8));

        composerDockTopBorder = new View(this);
        composerDockTopBorder.setBackgroundColor(activePalette.divider);
        dock.addView(
                composerDockTopBorder,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        // Zone 2: Expandable [Fn •••] Special-Keys Tray (Ins..PgDn | Space / - | ~ | F1..F12)
        specialKeysTrayScroll = buildSpecialKeysTray();
        dock.addView(specialKeysTrayScroll);

        // Zone 1: Primary Always-Accessible TeamViewer Strip ([⌨/⌄] | Esc Tab Ctrl Alt Shift ← ↓ ↑ → ⌫ | [Fn •••])
        dock.addView(buildPrimaryRemoteKeyStrip());

        // Composer Bubble: Collapsible in ⚡ Raw mode while keeping RawTerminalEditText 2dp x 2dp alpha=0.02f live!
        chatBubbleContainer = new LinearLayout(this);
        chatBubbleContainer.setOrientation(LinearLayout.HORIZONTAL);
        chatBubbleContainer.setBaselineAligned(false);
        chatBubbleContainer.setGravity(Gravity.CENTER_VERTICAL);
        chatBubbleContainer.setPadding(dp(6), dp(3), dp(6), dp(3));
        chatBubbleBg = roundedSurface(COLOR_ELEVATED, dp(24), dp(1), COLOR_BORDER);
        chatBubbleContainer.setBackground(chatBubbleBg);

        inputModeToggleChip = new TextView(this);
        inputModeToggleChip.setText("⏎ Line");
        inputModeToggleChip.setTextColor(COLOR_OPTICAL_WHITE);
        inputModeToggleChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        inputModeToggleChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        inputModeToggleChip.setGravity(Gravity.CENTER);
        inputModeToggleChip.setSingleLine(true);
        inputModeToggleChip.setMinHeight(dp(48));
        inputModeToggleChip.setMinimumHeight(dp(48));
        inputModeToggleChip.setMinWidth(dp(68));
        inputModeToggleChip.setMinimumWidth(dp(68));
        inputModeToggleChip.setPadding(dp(10), 0, dp(10), 0);
        inputModeToggleBg = roundedSurface(COLOR_CARBON, dp(18), dp(1), COLOR_BORDER);
        inputModeToggleChip.setBackground(inputModeToggleBg);
        inputModeToggleChip.setContentDescription(
                "Input mode: Line buffered. Tap to switch to live Raw terminal mode");
        inputModeToggleChip.setOnClickListener(v -> toggleRawInputMode());
        LinearLayout.LayoutParams modeToggleLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
        modeToggleLp.gravity = Gravity.BOTTOM;
        chatBubbleContainer.addView(inputModeToggleChip, modeToggleLp);

        commandEditText =
                new RawTerminalEditText(
                        this,
                        new RawTerminalEditText.ImeInterceptorCallback() {
                            @Override
                            public boolean isRawModeActive() {
                                return rawInputMode;
                            }

                            @Override
                            public ModifierStateMachine.Chord peekChord() {
                                return modMachine.peekChord();
                            }

                            @Override
                            public ModifierStateMachine.Chord consumeChordForKeyDispatch() {
                                return consumeActiveModifierChord();
                            }

                            @Override
                            public void clearLatchedModifiers() {
                                modMachine.clearLatchedOnly();
                            }

                            @Override
                            public boolean isDecckm() {
                                return activeDecckm();
                            }

                            @Override
                            public boolean isBracketedPaste() {
                                return activeBracketedPaste();
                            }

                            @Override
                            public int kittyFlags() {
                                return activeKittyFlags();
                            }

                            @Override
                            public void dispatchRawWire(String wireSeq) {
                                dispatchRawWireToPty(wireSeq);
                            }

                            @Override
                            public void onPasteRequest(String pasteText) {
                                handlePasteToTerminalRequest(pasteText);
                            }

                            @Override
                            public void onLineSubmitAction() {
                                dispatchComposerCommand();
                            }

                            @Override
                            public boolean onKeyEvent(KeyEvent event) {
                                return handleHardwareOrImeKeyEvent(event);
                            }
                        });
        commandEditText.setHint(R.string.composer_hint);
        commandEditText.setHintTextColor(COLOR_MUTED);
        commandEditText.setTextColor(COLOR_OPTICAL_WHITE);
        commandEditText.setTypeface(Typeface.MONOSPACE);
        commandEditText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        commandEditText.setBackground(null);
        commandEditText.setMinLines(1);
        commandEditText.setMaxLines(4);
        commandEditText.setMinHeight(dp(48));
        commandEditText.setMinimumHeight(dp(48));
        commandEditText.setFocusable(true);
        commandEditText.setFocusableInTouchMode(true);
        commandEditText.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        commandEditText.setPadding(dp(8), dp(10), dp(6), dp(10));
        commandEditText.setInputType(
                InputType.TYPE_CLASS_TEXT
                        | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                        | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        commandEditText.setMaxLines(4);

        commandEditText.setOnFocusChangeListener((v, hasFocus) -> {
            chatBubbleBg.setStroke(
                    hasFocus ? Math.max(2, dp(2)) : dp(1),
                    hasFocus
                            ? (rawInputMode ? COLOR_ELECTRIC_CYAN : COLOR_ION_BLUE)
                            : COLOR_BORDER);
        });

        commandEditText.setOnKeyListener(
                (v, keyCode, event) -> handleHardwareOrImeKeyEvent(event));

        // Stage 4: TextWatcher safety net strictly for residual dictation / paste in ⚡ Raw mode
        commandEditText.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                if (!rawInputMode || suppressRawWatcher || s == null || s.length() == 0) {
                    return;
                }
                String residual = s.toString();
                suppressRawWatcher = true;
                s.clear();
                suppressRawWatcher = false;
                if (Character.codePointCount(residual, 0, residual.length()) == 1) {
                    int cp = Character.codePointAt(residual, 0);
                    ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                    String wire =
                            (cp == '\n' || cp == '\r')
                                    ? TerminalKeyEncoder.encodeSpecialKey(
                                            SpecialKey.ENTER,
                                            chord,
                                            activeDecckm(),
                                            activeKittyFlags())
                                    : TerminalKeyEncoder.encodeCodePoint(
                                            cp, chord, activeKittyFlags());
                    dispatchRawWireToPty(wire);
                } else if (!modMachine.hasAnyActive()
                        && RawTerminalEditText.isSingleEmojiCluster(residual)) {
                    dispatchRawWireToPty(residual);
                } else {
                    modMachine.clearLatchedOnly();
                    handlePasteToTerminalRequest(residual);
                }
            }
        });

        LinearLayout.LayoutParams cmdLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        cmdLp.gravity = Gravity.BOTTOM;
        chatBubbleContainer.addView(commandEditText, cmdLp);

        // Line-mode command history recall button (48dp target)
        lineHistoryBtn = new TextView(this);
        lineHistoryBtn.setText("↑");
        lineHistoryBtn.setTextColor(COLOR_MUTED);
        lineHistoryBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        lineHistoryBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        lineHistoryBtn.setGravity(Gravity.CENTER);
        lineHistoryBtn.setMinWidth(dp(48));
        lineHistoryBtn.setMinimumWidth(dp(48));
        lineHistoryBtn.setMinHeight(dp(48));
        lineHistoryBtn.setMinimumHeight(dp(48));
        lineHistoryBtn.setContentDescription("Recall previous buffered command");
        lineHistoryBtn.setOnClickListener(v -> recallCommandHistory(-1));
        LinearLayout.LayoutParams historyLp = new LinearLayout.LayoutParams(dp(48), dp(48));
        historyLp.gravity = Gravity.BOTTOM;
        chatBubbleContainer.addView(lineHistoryBtn, historyLp);

        // Fixed 44dp x 44dp circular #2F7DFF vector send button inside 48dp x 48dp touch container
        float density = getResources().getDisplayMetrics().density;
        sendButton = new ImageView(this);
        sendButton.setScaleType(ImageView.ScaleType.CENTER);
        sendButton.setMinimumWidth(dp(48));
        sendButton.setMinimumHeight(dp(48));
        sendButton.setClickable(true);
        sendButton.setFocusable(true);
        sendButton.setContentDescription("Send command to Chaos terminal");
        GradientDrawable sendCircle = new GradientDrawable();
        sendCircle.setShape(GradientDrawable.OVAL);
        sendCircle.setSize(dp(44), dp(44));
        sendCircle.setColor(COLOR_ION_BLUE);
        sendCircle.setStroke(dp(1), COLOR_ELECTRIC_CYAN);
        sendButton.setBackground(new InsetDrawable(sendCircle, dp(2)));
        sendButton.setImageDrawable(
                TerminalVectorIcons.createSendArrowDrawable(density, COLOR_OPTICAL_WHITE));
        sendButton.setOnClickListener(v -> dispatchComposerCommand());

        LinearLayout.LayoutParams sendLp = new LinearLayout.LayoutParams(dp(48), dp(48));
        sendLp.gravity = Gravity.BOTTOM;
        sendLp.setMarginStart(dp(2));
        chatBubbleContainer.addView(sendButton, sendLp);

        // Collapsible ⚡ Raw Mode Controls Strip ([• Live] [⌨ Keyboard] [📋 Paste] [⏎ Enter])
        rawModeControlsRow = new LinearLayout(this);
        rawModeControlsRow.setOrientation(LinearLayout.HORIZONTAL);
        rawModeControlsRow.setGravity(Gravity.CENTER_VERTICAL);
        rawModeControlsRow.setVisibility(View.GONE);

        TextView rawLiveStatus = new TextView(this);
        rawLiveStatus.setText("• Live");
        rawLiveStatus.setTextColor(COLOR_ELECTRIC_CYAN);
        rawLiveStatus.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rawLiveStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        rawLiveStatus.setSingleLine(true);
        rawLiveStatus.setEllipsize(TextUtils.TruncateAt.END);
        rawLiveStatus.setGravity(Gravity.CENTER_VERTICAL);
        rawLiveStatus.setMinHeight(dp(48));
        rawLiveStatus.setMinimumHeight(dp(48));
        rawLiveStatus.setPadding(dp(8), 0, dp(4), 0);
        rawLiveStatus.setContentDescription("Raw mode active, tap to focus soft keyboard");
        rawLiveStatus.setOnClickListener(v -> focusAndShowSoftKeyboard());
        rawModeControlsRow.addView(
                rawLiveStatus,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView rawKbBtn =
                createCompactRawActionChip("⌨ Keyboard", "Toggle soft keyboard in raw mode");
        rawKbBtn.setOnClickListener(v -> toggleSoftKeyboard());
        addSpacedBarButton(rawModeControlsRow, rawKbBtn);

        TextView rawPasteBtn =
                createCompactRawActionChip("📋 Paste", "Paste clipboard to terminal");
        rawPasteBtn.setOnClickListener(v -> handlePasteToTerminalRequest(readPrimaryClipboardText()));
        addSpacedBarButton(rawModeControlsRow, rawPasteBtn);

        TextView rawEnterBtn =
                createCompactRawActionChip("⏎ Enter", "Send Enter key to terminal");
        rawEnterBtn.setTextColor(COLOR_ELECTRIC_CYAN);
        rawEnterBtn.setOnClickListener(v -> {
            ModifierStateMachine.Chord chord = consumeActiveModifierChord();
            dispatchRawWireToPty(
                    TerminalKeyEncoder.encodeSpecialKey(
                            SpecialKey.ENTER, chord, activeDecckm(), activeKittyFlags()));
        });
        rawModeControlsRow.addView(rawEnterBtn);

        LinearLayout.LayoutParams rawRowLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rawRowLp.gravity = Gravity.BOTTOM;
        chatBubbleContainer.addView(rawModeControlsRow, rawRowLp);

        dock.addView(chatBubbleContainer);
        return dock;
    }

    private LinearLayout buildPrimaryRemoteKeyStrip() {
        LinearLayout strip = new LinearLayout(this);
        strip.setOrientation(LinearLayout.HORIZONTAL);
        strip.setGravity(Gravity.CENTER_VERTICAL);
        strip.setMinimumHeight(dp(52));
        strip.setPadding(0, dp(2), 0, dp(4));

        // Pinned Left: Soft-IME summon/dismiss [⌨ / ⌄] (48x48dp)
        imeToggleBtn = createToolbarKeyButton("⌨", dp(48), "Show soft keyboard");
        imeToggleBtn.setOnClickListener(v -> toggleSoftKeyboard());
        LinearLayout.LayoutParams imeLp = new LinearLayout.LayoutParams(dp(48), dp(48));
        imeLp.setMarginEnd(dp(4));
        strip.addView(imeToggleBtn, imeLp);

        // Center Scrollable Primary Keys (expands to full-width flex row on >= 640dp DeX/landscape)
        primaryKeyStripScroll = new HorizontalScrollView(this);
        primaryKeyStripScroll.setHorizontalScrollBarEnabled(false);
        primaryKeyStripScroll.setFillViewport(true);
        primaryKeyStripRow = new LinearLayout(this);
        primaryKeyStripRow.setOrientation(LinearLayout.HORIZONTAL);
        primaryKeyStripRow.setGravity(Gravity.CENTER_VERTICAL);

        addSpecialKeyChip(primaryKeyStripRow, "Esc", dp(48), "Escape key", SpecialKey.ESCAPE, false);
        addSpecialKeyChip(primaryKeyStripRow, "Tab", dp(48), "Tab key", SpecialKey.TAB, false);

        ctrlModBg = roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_MOD_OFF_BORDER);
        ctrlModBtn =
                createModifierKeyButton(
                        "Ctrl", dp(54), ModifierStateMachine.Modifier.CTRL, ctrlModBg);
        addSpacedBarButton(primaryKeyStripRow, ctrlModBtn);

        altModBg = roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_MOD_OFF_BORDER);
        altModBtn =
                createModifierKeyButton(
                        "Alt", dp(52), ModifierStateMachine.Modifier.ALT, altModBg);
        addSpacedBarButton(primaryKeyStripRow, altModBtn);

        shiftModBg = roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_MOD_OFF_BORDER);
        shiftModBtn =
                createModifierKeyButton(
                        "Shift", dp(58), ModifierStateMachine.Modifier.SHIFT, shiftModBg);
        addSpacedBarButton(primaryKeyStripRow, shiftModBtn);

        addSpecialKeyChip(primaryKeyStripRow, "←", dp(48), "Left arrow", SpecialKey.LEFT, true);
        addSpecialKeyChip(primaryKeyStripRow, "↓", dp(48), "Down arrow", SpecialKey.DOWN, true);
        addSpecialKeyChip(primaryKeyStripRow, "↑", dp(48), "Up arrow", SpecialKey.UP, true);
        addSpecialKeyChip(primaryKeyStripRow, "→", dp(48), "Right arrow", SpecialKey.RIGHT, true);
        addSpecialKeyChip(primaryKeyStripRow, "⌫", dp(48), "Backspace", SpecialKey.BACKSPACE, true);

        primaryKeyStripScroll.addView(primaryKeyStripRow);
        strip.addView(
                primaryKeyStripScroll,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        // Pinned Right: [Fn •••] Special-Keys Tray Toggle (52x48dp)
        fnTrayToggleBtn =
                createToolbarKeyButton(
                        "Fn •••",
                        dp(52),
                        "Special and function keys tray, Collapsed");
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            fnTrayToggleBtn.setStateDescription("Collapsed");
        }
        fnTrayToggleBg = roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_BORDER);
        fnTrayToggleBtn.setBackground(fnTrayToggleBg);
        fnTrayToggleBtn.setOnClickListener(v -> toggleFnSpecialKeysTray());
        LinearLayout.LayoutParams fnLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
        fnLp.setMarginStart(dp(4));
        strip.addView(fnTrayToggleBtn, fnLp);

        return strip;
    }

    private void updatePrimaryKeyStripFlexWeights(Configuration cfg) {
        if (primaryKeyStripRow == null) {
            return;
        }
        boolean wideFlex = cfg != null && cfg.screenWidthDp >= WIDE_RAIL_BREAKPOINT_DP;
        int childCount = primaryKeyStripRow.getChildCount();
        for (int i = 0; i < childCount; i++) {
            View child = primaryKeyStripRow.getChildAt(i);
            ViewGroup.LayoutParams rawLp = child.getLayoutParams();
            if (rawLp instanceof LinearLayout.LayoutParams lp) {
                lp.width = wideFlex ? 0 : ViewGroup.LayoutParams.WRAP_CONTENT;
                lp.weight = wideFlex ? 1f : 0f;
                child.setLayoutParams(lp);
            }
        }
    }

    private HorizontalScrollView buildSpecialKeysTray() {
        HorizontalScrollView scroll = new HorizontalScrollView(this);
        scroll.setHorizontalScrollBarEnabled(false);
        scroll.setVisibility(View.GONE);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(52));
        row.setPadding(0, dp(4), 0, dp(2));

        // Group 1: Ins, repeatable Del, Home, End, PgUp, PgDn
        addSpecialKeyChip(row, "Ins", dp(48), "Insert key", SpecialKey.INSERT, false);
        addSpecialKeyChip(row, "Del", dp(48), "Delete key", SpecialKey.DELETE, true);
        addSpecialKeyChip(row, "Home", dp(52), "Home key", SpecialKey.HOME, false);
        addSpecialKeyChip(row, "End", dp(48), "End key", SpecialKey.END, false);
        addSpecialKeyChip(row, "PgUp", dp(52), "Page Up key", SpecialKey.PAGE_UP, false);
        addSpecialKeyChip(row, "PgDn", dp(52), "Page Down key", SpecialKey.PAGE_DOWN, false);

        addTrayVerticalDivider(row);

        // Group 2: Mobile Shell Symbols (␣, /, -, |, ~)
        addSymbolKeyChip(row, "␣", ' ', "Space key");
        addSymbolKeyChip(row, "/", '/', "Slash key");
        addSymbolKeyChip(row, "-", '-', "Hyphen key");
        addSymbolKeyChip(row, "|", '|', "Pipe key");
        addSymbolKeyChip(row, "~", '~', "Tilde key");

        addTrayVerticalDivider(row);

        // Group 3: F1..F12
        SpecialKey[] fKeys = {
            SpecialKey.F1, SpecialKey.F2, SpecialKey.F3, SpecialKey.F4,
            SpecialKey.F5, SpecialKey.F6, SpecialKey.F7, SpecialKey.F8,
            SpecialKey.F9, SpecialKey.F10, SpecialKey.F11, SpecialKey.F12
        };
        for (int i = 0; i < fKeys.length; i++) {
            String label = "F" + (i + 1);
            addSpecialKeyChip(row, label, dp(48), label + " function key", fKeys[i], false);
        }

        scroll.addView(row);
        return scroll;
    }

    private void addTrayVerticalDivider(LinearLayout row) {
        View div = new View(this);
        div.setBackgroundColor(COLOR_BORDER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(1), dp(28));
        lp.setMargins(dp(4), 0, dp(8), 0);
        row.addView(div, lp);
    }

    private TextView createToolbarKeyButton(String label, int minWidthPx, String contentDesc) {
        TextView btn = new TextView(this);
        btn.setText(label);
        btn.setTextColor(COLOR_OPTICAL_WHITE);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setMinWidth(minWidthPx);
        btn.setMinimumWidth(minWidthPx);
        btn.setMinHeight(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setPadding(dp(8), dp(6), dp(8), dp(6));
        btn.setBackground(roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_BORDER));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    private ImageView createToolbarIconKeyButton(
            Drawable icon, int minWidthPx, String contentDesc) {
        ImageView btn = new ImageView(this);
        btn.setImageDrawable(icon);
        btn.setScaleType(ImageView.ScaleType.CENTER);
        btn.setMinimumWidth(minWidthPx);
        btn.setMinimumHeight(dp(48));
        btn.setClickable(true);
        btn.setFocusable(true);
        btn.setPadding(dp(8), dp(6), dp(8), dp(6));
        btn.setBackground(roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_BORDER));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    private TextView createCompactRawActionChip(String label, String contentDesc) {
        TextView btn = new TextView(this);
        btn.setText(label);
        btn.setTextColor(COLOR_OPTICAL_WHITE);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setMinWidth(dp(48));
        btn.setMinimumWidth(dp(48));
        btn.setMinHeight(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setPadding(dp(10), dp(4), dp(10), dp(4));
        btn.setBackground(roundedSurface(COLOR_CARBON, dp(16), dp(1), COLOR_BORDER));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    private static void addSpacedBarButton(LinearLayout row, View btn) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        int marginPx = Math.max(4, Math.round(4f * btn.getResources().getDisplayMetrics().density));
        lp.setMarginEnd(marginPx);
        row.addView(btn, lp);
    }

    private ModifierStateMachine.Chord consumeActiveModifierChord() {
        return modMachine.consumeForKeyDispatch();
    }

    private void ensureEditorFocusedForModifierChord() {
        if (commandEditText != null && !commandEditText.hasFocus()) {
            commandEditText.requestFocus();
        }
    }

    private TextView createModifierKeyButton(
            final String baseName,
            int minWidthPx,
            final ModifierStateMachine.Modifier mod,
            GradientDrawable bg) {
        final TextView btn = createToolbarKeyButton(baseName, minWidthPx, baseName + " modifier, Off");
        btn.setBackground(bg);
        applyModifierAccessibilityState(btn, baseName, ModifierStateMachine.State.OFF);

        final boolean[] longPressConsumed = new boolean[] {false};
        final boolean[] gestureCancelled = new boolean[] {false};
        final boolean[] touchUpHandled = new boolean[] {false};
        final Runnable longPressLockTask = () -> {
            if (gestureCancelled[0]) {
                return;
            }
            longPressConsumed[0] = true;
            ensureEditorFocusedForModifierChord();
            modMachine.onLongPress(mod);
            btn.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
        };

        btn.setOnTouchListener((v, event) -> {
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                longPressConsumed[0] = false;
                gestureCancelled[0] = false;
                touchUpHandled[0] = false;
                v.postDelayed(
                        longPressLockTask, ModifierStateMachine.LONG_PRESS_LOCK_THRESHOLD_MS);
                return true;
            } else if (action == MotionEvent.ACTION_MOVE) {
                int slop = ViewConfiguration.get(MainActivity.this).getScaledTouchSlop();
                if (event.getX() < -slop
                        || event.getX() > v.getWidth() + slop
                        || event.getY() < -slop
                        || event.getY() > v.getHeight() + slop) {
                    gestureCancelled[0] = true;
                    v.removeCallbacks(longPressLockTask);
                }
                return true;
            } else if (action == MotionEvent.ACTION_UP) {
                v.removeCallbacks(longPressLockTask);
                if (!longPressConsumed[0] && !gestureCancelled[0]) {
                    touchUpHandled[0] = true;
                    ensureEditorFocusedForModifierChord();
                    ModifierStateMachine.State next = modMachine.onTap(mod);
                    v.performHapticFeedback(
                            next == ModifierStateMachine.State.LOCKED
                                    ? HapticFeedbackConstants.LONG_PRESS
                                    : HapticFeedbackConstants.KEYBOARD_TAP);
                    v.performClick();
                }
                return true;
            } else if (action == MotionEvent.ACTION_CANCEL) {
                gestureCancelled[0] = true;
                v.removeCallbacks(longPressLockTask);
                return true;
            }
            return false;
        });

        btn.setOnClickListener(v -> {
            if (touchUpHandled[0]) {
                touchUpHandled[0] = false;
                return;
            }
            ensureEditorFocusedForModifierChord();
            modMachine.onTap(mod);
        });

        return btn;
    }

    private void addSpecialKeyChip(
            LinearLayout row,
            String label,
            int minWidthPx,
            String contentDesc,
            final SpecialKey key,
            boolean repeatable) {
        final View btn =
                (key == SpecialKey.BACKSPACE)
                        ? createToolbarIconKeyButton(
                                TerminalVectorIcons.createBackspaceDrawable(
                                        getResources().getDisplayMetrics().density,
                                        COLOR_OPTICAL_WHITE),
                                minWidthPx,
                                contentDesc)
                        : createToolbarKeyButton(label, minWidthPx, contentDesc);
        if (!repeatable) {
            btn.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                dispatchRawWireToPty(
                        TerminalKeyEncoder.encodeSpecialKey(
                                key, chord, activeDecckm(), activeKittyFlags()));
            });
        } else {
            final float[] downXY = new float[2];
            final boolean[] repeatFired = new boolean[] {false};
            final boolean[] gestureCancelled = new boolean[] {false};
            final boolean[] handledByTouch = new boolean[] {false};

            btn.setOnTouchListener((v, event) -> {
                int action = event.getActionMasked();
                if (action == MotionEvent.ACTION_DOWN) {
                    // ADV1-KEY-01: Do NOT emit keystroke on ACTION_DOWN inside HorizontalScrollView!
                    cancelActiveKeyRepeat();
                    handledByTouch[0] = true;
                    downXY[0] = event.getX();
                    downXY[1] = event.getY();
                    repeatFired[0] = false;
                    gestureCancelled[0] = false;
                    activeRepeatView = v;
                    activeRepeatRunnable = new Runnable() {
                        @Override
                        public void run() {
                            if (activeRepeatView != v || gestureCancelled[0]) {
                                return;
                            }
                            // ADV2-KEY-06: Consume LATCHED modifiers on first repeat tick only;
                            // use peekChord() on subsequent ticks so LOCKED repeats while LATCHED is one-shot.
                            final ModifierStateMachine.Chord tickChord;
                            if (!repeatFired[0]) {
                                repeatFired[0] = true;
                                if (v.getParent() != null) {
                                    v.getParent().requestDisallowInterceptTouchEvent(true);
                                }
                                tickChord = consumeActiveModifierChord();
                            } else {
                                tickChord = modMachine.peekChord();
                            }
                            v.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
                            dispatchRawWireToPty(
                                    TerminalKeyEncoder.encodeSpecialKey(
                                            key,
                                            tickChord,
                                            activeDecckm(),
                                            activeKittyFlags()));
                            v.postDelayed(this, KEY_REPEAT_INTERVAL_MS);
                        }
                    };
                    v.postDelayed(activeRepeatRunnable, KEY_REPEAT_INITIAL_DELAY_MS);
                    return true;
                } else if (action == MotionEvent.ACTION_MOVE) {
                    if (!repeatFired[0] && !gestureCancelled[0]) {
                        int touchSlop =
                                ViewConfiguration.get(MainActivity.this).getScaledTouchSlop();
                        if (Math.abs(event.getX() - downXY[0]) > touchSlop
                                || Math.abs(event.getY() - downXY[1]) > touchSlop) {
                            gestureCancelled[0] = true;
                            cancelActiveKeyRepeat();
                        }
                    }
                    return true;
                } else if (action == MotionEvent.ACTION_CANCEL) {
                    cancelActiveKeyRepeat();
                    gestureCancelled[0] = true;
                    return true;
                } else if (action == MotionEvent.ACTION_UP) {
                    cancelActiveKeyRepeat();
                    if (repeatFired[0]) {
                        v.performClick();
                    } else if (!gestureCancelled[0]) {
                        v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                        ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                        dispatchRawWireToPty(
                                TerminalKeyEncoder.encodeSpecialKey(
                                        key, chord, activeDecckm(), activeKittyFlags()));
                        v.performClick();
                    }
                    return true;
                }
                return false;
            });

            btn.setOnClickListener(v -> {
                if (handledByTouch[0]) {
                    handledByTouch[0] = false;
                    return;
                }
                ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                dispatchRawWireToPty(
                        TerminalKeyEncoder.encodeSpecialKey(
                                key, chord, activeDecckm(), activeKittyFlags()));
            });
        }
        addSpacedBarButton(row, btn);
    }

    private void addSymbolKeyChip(
            LinearLayout row, String label, final int codePoint, String contentDesc) {
        TextView btn = createToolbarKeyButton(label, dp(48), contentDesc);
        btn.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            ModifierStateMachine.Chord chord = consumeActiveModifierChord();
            dispatchRawWireToPty(
                    TerminalKeyEncoder.encodeCodePoint(codePoint, chord, activeKittyFlags()));
        });
        addSpacedBarButton(row, btn);
    }

    private void cancelActiveKeyRepeat() {
        if (activeRepeatView != null && activeRepeatRunnable != null) {
            activeRepeatView.removeCallbacks(activeRepeatRunnable);
        }
        activeRepeatRunnable = null;
        activeRepeatView = null;
    }

    private void toggleFnSpecialKeysTray() {
        fnTrayExpanded = !fnTrayExpanded;
        if (specialKeysTrayScroll != null) {
            specialKeysTrayScroll.setVisibility(fnTrayExpanded ? View.VISIBLE : View.GONE);
        }
        if (fnTrayToggleBtn != null && fnTrayToggleBg != null) {
            fnTrayToggleBtn.setText(fnTrayExpanded ? "Fn ▴" : "Fn •••");
            fnTrayToggleBtn.setTextColor(
                    fnTrayExpanded ? COLOR_ELECTRIC_CYAN : COLOR_OPTICAL_WHITE);
            fnTrayToggleBg.setColor(fnTrayExpanded ? COLOR_DEEP_ION_TINT : COLOR_ELEVATED);
            fnTrayToggleBg.setStroke(
                    fnTrayExpanded ? Math.max(2, dp(2)) : dp(1),
                    fnTrayExpanded ? COLOR_ELECTRIC_CYAN : COLOR_BORDER);
            String stateWord = fnTrayExpanded ? "Expanded" : "Collapsed";
            fnTrayToggleBtn.setContentDescription(
                    "Special and function keys tray, " + stateWord);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                fnTrayToggleBtn.setStateDescription(stateWord);
            }
        }
    }

    private static String formatSpokenArmedChordDescription(
            ModifierStateMachine.State ctrl,
            ModifierStateMachine.State alt,
            ModifierStateMachine.State shift) {
        List<String> parts = new ArrayList<>(3);
        if (ctrl != ModifierStateMachine.State.OFF) {
            parts.add(
                    "Control "
                            + (ctrl == ModifierStateMachine.State.LOCKED ? "locked" : "latched"));
        }
        if (alt != ModifierStateMachine.State.OFF) {
            parts.add(
                    "Alt "
                            + (alt == ModifierStateMachine.State.LOCKED ? "locked" : "latched"));
        }
        if (shift != ModifierStateMachine.State.OFF) {
            parts.add(
                    "Shift "
                            + (shift == ModifierStateMachine.State.LOCKED ? "locked" : "latched"));
        }
        return "Armed chord: " + TextUtils.join(", ", parts) + ". Tap Clear to disarm.";
    }

    private void onModifiersStateChanged(
            ModifierStateMachine.State ctrl,
            ModifierStateMachine.State alt,
            ModifierStateMachine.State shift) {
        styleModifierChip(ctrlModBtn, ctrlModBg, "Ctrl", ctrl);
        styleModifierChip(altModBtn, altModBg, "Alt", alt);
        styleModifierChip(shiftModBtn, shiftModBg, "Shift", shift);

        if (armedChordHudRow != null && armedChordHudLabel != null) {
            if (modMachine.hasAnyActive()) {
                String hudText = modMachine.formatArmedHudLabel();
                armedChordHudLabel.setText(hudText);
                armedChordHudRow.setContentDescription(
                        formatSpokenArmedChordDescription(ctrl, alt, shift));
                if (armedChordSummonImeBtn != null) {
                    armedChordSummonImeBtn.setVisibility(
                            !imeVisible ? View.VISIBLE : View.GONE);
                }
                armedChordHudRow.setVisibility(View.VISIBLE);
            } else {
                if (armedChordSummonImeBtn != null) {
                    armedChordSummonImeBtn.setVisibility(View.GONE);
                }
                armedChordHudRow.setVisibility(View.GONE);
            }
        }

        syncImeInputTypeForModeAndModifiers();
    }

    private void styleModifierChip(
            TextView btn,
            GradientDrawable bg,
            String baseLabel,
            ModifierStateMachine.State state) {
        if (btn == null || bg == null) {
            return;
        }
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        switch (state) {
            case OFF -> {
                btn.setText(baseLabel);
                btn.setTextColor(pal.textPrimary);
                bg.setColor(pal.bgElevated);
                bg.setStroke(dp(1), pal.modOffBorder);
            }
            case LATCHED -> {
                btn.setText(baseLabel + " •");
                btn.setTextColor(pal.accentCyan);
                bg.setColor(pal.deepIonTint);
                bg.setStroke(Math.max(2, dp(2)), pal.accentCyan);
            }
            case LOCKED -> {
                btn.setText(baseLabel + " 🔒");
                btn.setTextColor(pal.isLight ? 0xFFFFFFFF : pal.bgVoid);
                bg.setColor(pal.accentCyan);
                bg.setStroke(Math.max(2, dp(2)), pal.textPrimary);
            }
        }
        applyModifierAccessibilityState(btn, baseLabel, state);
    }

    private void applyModifierAccessibilityState(
            TextView btn, String baseLabel, ModifierStateMachine.State state) {
        String stateDesc = switch (state) {
            case OFF -> "Off";
            case LATCHED -> "Latched for next key, double-tap or long-press to lock";
            case LOCKED -> "Locked sticky, tap to turn off";
        };
        btn.setContentDescription(baseLabel + " modifier, " + stateDesc);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            btn.setStateDescription(stateDesc);
        }
    }

    /**
     * Stage 1 of the 4-stage soft-IME pipeline: snapshots active composing span before stripping
     * spans in place, switches {@code VISIBLE_PASSWORD | NO_SUGGESTIONS}, restores {@code maxLines(4)}
     * and {@code 48dp} minimum height in {@code ⏎ Line} mode, and avoids double {@code restartInput}.
     */
    private void syncImeInputTypeForModeAndModifiers() {
        if (commandEditText == null) {
            return;
        }
        boolean shouldSuppressCompose = rawInputMode || modMachine.hasAnyActive();
        if (shouldSuppressCompose == lastImeSuppressCompose) {
            return;
        }
        lastImeSuppressCompose = shouldSuppressCompose;

        Editable editable = commandEditText.getText();
        int selStart = editable != null ? Selection.getSelectionStart(editable) : -1;
        int selEnd = editable != null ? Selection.getSelectionEnd(editable) : -1;

        suppressRawWatcher = true;
        if (shouldSuppressCompose) {
            commandEditText.capturePreArmComposingWord();
        } else {
            commandEditText.clearPreArmComposingWord();
        }
        if (editable != null) {
            BaseInputConnection.removeComposingSpans(editable);
        }
        int targetInputType =
                shouldSuppressCompose
                        ? (InputType.TYPE_CLASS_TEXT
                                | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                                | (rawInputMode ? 0 : InputType.TYPE_TEXT_FLAG_MULTI_LINE))
                        : (InputType.TYPE_CLASS_TEXT
                                | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);

        int prevInputType = commandEditText.getInputType();
        if (prevInputType != targetInputType) {
            // TextView.setInputType internally calls imm.restartInput(this) once when changed
            commandEditText.setInputType(targetInputType);
        } else {
            InputMethodManager imm =
                    (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null && commandEditText.hasFocus()) {
                imm.restartInput(commandEditText);
            }
        }
        commandEditText.setTypeface(Typeface.MONOSPACE);
        if (!rawInputMode) {
            commandEditText.setMinLines(1);
            commandEditText.setMaxLines(4);
            commandEditText.setMinHeight(dp(48));
            commandEditText.setMinimumHeight(dp(48));
        }

        Editable after = commandEditText.getText();
        if (after != null
                && selStart >= 0
                && selEnd >= 0
                && selStart <= after.length()
                && selEnd <= after.length()) {
            Selection.setSelection(after, selStart, selEnd);
        }
        suppressRawWatcher = false;
    }

    private static boolean isUiNavigationOrActivateKeyCode(int kc) {
        return kc == KeyEvent.KEYCODE_ENTER
                || kc == KeyEvent.KEYCODE_NUMPAD_ENTER
                || kc == KeyEvent.KEYCODE_DPAD_CENTER
                || kc == KeyEvent.KEYCODE_TAB
                || kc == KeyEvent.KEYCODE_DPAD_UP
                || kc == KeyEvent.KEYCODE_DPAD_DOWN
                || kc == KeyEvent.KEYCODE_DPAD_LEFT
                || kc == KeyEvent.KEYCODE_DPAD_RIGHT;
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (event != null
                && workspaceOverlayRoot != null
                && workspaceOverlayRoot.getVisibility() == View.VISIBLE
                && (activeModalDialog == null || !activeModalDialog.isShowing())
                && (verticalTabDrawer == null
                        || verticalTabDrawer.isPinnedMode()
                        || !verticalTabDrawer.isDrawerOpen())) {
            int kc = event.getKeyCode();
            // ADV2-KEY-07: Let Esc dismiss active text-selection ActionMode instead of leaking to PTY
            if (activeActionMode != null && kc == KeyEvent.KEYCODE_ESCAPE) {
                if (super.dispatchKeyEvent(event)) {
                    return true;
                }
                if (event.getAction() == KeyEvent.ACTION_UP && activeActionMode != null) {
                    activeActionMode.finish();
                }
                return true;
            }
            if (kc != KeyEvent.KEYCODE_BACK
                    && kc != KeyEvent.KEYCODE_VOLUME_UP
                    && kc != KeyEvent.KEYCODE_VOLUME_DOWN
                    && kc != KeyEvent.KEYCODE_VOLUME_MUTE) {
                View focused = getCurrentFocus();
                boolean otherEditorFocused =
                        (focused instanceof EditText) && (focused != commandEditText);
                boolean nonTerminalControlFocused =
                        focused != null
                                && focused != commandEditText
                                && focused != terminalListView
                                && !(focused instanceof EditText);
                boolean delegateToFocusedControl =
                        nonTerminalControlFocused
                                && !modMachine.hasAnyActive()
                                && !event.isCtrlPressed()
                                && !event.isAltPressed()
                                && !event.isMetaPressed()
                                && isUiNavigationOrActivateKeyCode(kc);
                if (!otherEditorFocused && !delegateToFocusedControl) {
                    if (handleHardwareOrImeKeyEvent(event)) {
                        return true;
                    }
                    if (!rawInputMode
                            && commandEditText != null
                            && focused != commandEditText
                            && event.getAction() == KeyEvent.ACTION_DOWN
                            && !isPureModifierKeyCode(kc)
                            && resolveUnshiftedCodePoint(event) > 0) {
                        commandEditText.requestFocus();
                    }
                }
            }
        }
        return super.dispatchKeyEvent(event);
    }

    /**
     * Stage 3 of the 4-stage pipeline: unifies hardware/DeX keyboard {@link KeyEvent} meta state
     * (including {@code Meta/Super}, {@code Caps Lock}, and locale KCM layouts) with
     * {@link ModifierStateMachine} across both {@code ⚡ Raw} and {@code ⏎ Line} modes.
     */
    private boolean handleHardwareOrImeKeyEvent(KeyEvent event) {
        if (event == null) {
            return false;
        }
        int keyCode = event.getKeyCode();
        if (isPureModifierKeyCode(keyCode)) {
            return false;
        }
        int action = event.getAction();
        if (action == KeyEvent.ACTION_UP) {
            if (keyCode == KeyEvent.KEYCODE_DEL || keyCode == KeyEvent.KEYCODE_FORWARD_DEL) {
                keyDownStartedWithLineDraft = false;
            }
            if (keyCode == consumedDownKeyCode) {
                consumedDownKeyCode = KeyEvent.KEYCODE_UNKNOWN;
                return true;
            }
            return false;
        }
        if (action != KeyEvent.ACTION_DOWN) {
            return false;
        }

        boolean hasLineDraft =
                commandEditText != null
                        && commandEditText.getText() != null
                        && commandEditText.getText().length() > 0;
        if (event.getRepeatCount() == 0
                && (keyCode == KeyEvent.KEYCODE_DEL
                        || keyCode == KeyEvent.KEYCODE_FORWARD_DEL)) {
            keyDownStartedWithLineDraft = !rawInputMode && hasLineDraft;
        }

        ModifierStateMachine.Chord dockChord = modMachine.peekChord();
        ModifierStateMachine.Chord effective =
                dockChord.mergeWithHardware(
                        event.isCtrlPressed(),
                        event.isAltPressed() || event.isMetaPressed(),
                        event.isShiftPressed());

        SpecialKey special = mapKeyCodeToSpecialKey(keyCode);
        if (special != null) {
            if (!rawInputMode && !effective.anyActive()) {
                if (special == SpecialKey.ENTER) {
                    consumedDownKeyCode = keyCode;
                    dispatchComposerCommand();
                    return true;
                }
                // ADV2-KEY-06: Stop held hardware Backspace/Delete cleanly at empty composer
                if (special == SpecialKey.BACKSPACE || special == SpecialKey.DELETE) {
                    if (hasLineDraft) {
                        return false;
                    }
                    if (event.getRepeatCount() > 0 && keyDownStartedWithLineDraft) {
                        consumedDownKeyCode = keyCode;
                        return true;
                    }
                }
                if (hasLineDraft
                        && (special == SpecialKey.LEFT
                                || special == SpecialKey.RIGHT
                                || special == SpecialKey.UP
                                || special == SpecialKey.DOWN
                                || special == SpecialKey.HOME
                                || special == SpecialKey.END)) {
                    return false;
                }
            }
            consumeActiveModifierChord();
            String wire =
                    TerminalKeyEncoder.encodeSpecialKey(
                            special, effective, activeDecckm(), activeKittyFlags());
            consumedDownKeyCode = keyCode;
            dispatchRawWireToPty(wire);
            return true;
        }

        // ADV2-KEY-07: Preserve hardware Caps Lock and non-US QWERTZ/AZERTY layouts in ⚡ Raw mode
        if (rawInputMode && !effective.ctrlOrAltActive() && !dockChord.shift()) {
            int naturalCp = event.getUnicodeChar();
            if (naturalCp > 0 && (naturalCp & KeyCharacterMap.COMBINING_ACCENT) == 0) {
                consumeActiveModifierChord();
                int kitty = activeKittyFlags();
                String wire;
                if (kitty == 0) {
                    wire = new String(Character.toChars(naturalCp));
                } else {
                    int kittyCp =
                            effective.shift() ? resolveUnshiftedCodePoint(event) : naturalCp;
                    wire =
                            kittyCp > 0
                                    ? TerminalKeyEncoder.encodeCodePoint(kittyCp, effective, kitty)
                                    : new String(Character.toChars(naturalCp));
                }
                consumedDownKeyCode = keyCode;
                dispatchRawWireToPty(wire);
                return true;
            }
        }

        if (rawInputMode || effective.ctrlOrAltActive()) {
            int baseCp = resolveUnshiftedCodePoint(event);
            if (baseCp > 0) {
                consumeActiveModifierChord();
                String wire =
                        TerminalKeyEncoder.encodeCodePoint(
                                baseCp, effective, activeKittyFlags());
                consumedDownKeyCode = keyCode;
                dispatchRawWireToPty(wire);
                return true;
            }
        }

        // Dock [Shift]-only + KeyEvent in ⏎ Line mode: insert shifted glyph into line composer
        if (!rawInputMode && !effective.ctrlOrAltActive() && dockChord.shift()) {
            int baseCp = resolveUnshiftedCodePoint(event);
            if (baseCp > 0) {
                int shiftedCp = TerminalKeyEncoder.applyUsQwertyShift(baseCp);
                consumeActiveModifierChord();
                consumedDownKeyCode = keyCode;
                insertTextIntoLineComposer(new String(Character.toChars(shiftedCp)));
                return true;
            }
        }

        return false;
    }

    private static boolean isPureModifierKeyCode(int keyCode) {
        return keyCode == KeyEvent.KEYCODE_CTRL_LEFT
                || keyCode == KeyEvent.KEYCODE_CTRL_RIGHT
                || keyCode == KeyEvent.KEYCODE_ALT_LEFT
                || keyCode == KeyEvent.KEYCODE_ALT_RIGHT
                || keyCode == KeyEvent.KEYCODE_SHIFT_LEFT
                || keyCode == KeyEvent.KEYCODE_SHIFT_RIGHT
                || keyCode == KeyEvent.KEYCODE_META_LEFT
                || keyCode == KeyEvent.KEYCODE_META_RIGHT
                || keyCode == KeyEvent.KEYCODE_CAPS_LOCK
                || keyCode == KeyEvent.KEYCODE_FUNCTION;
    }

    private static SpecialKey mapKeyCodeToSpecialKey(int keyCode) {
        return switch (keyCode) {
            case KeyEvent.KEYCODE_ESCAPE -> SpecialKey.ESCAPE;
            case KeyEvent.KEYCODE_TAB -> SpecialKey.TAB;
            case KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER -> SpecialKey.ENTER;
            case KeyEvent.KEYCODE_DEL -> SpecialKey.BACKSPACE;
            case KeyEvent.KEYCODE_FORWARD_DEL -> SpecialKey.DELETE;
            case KeyEvent.KEYCODE_INSERT -> SpecialKey.INSERT;
            case KeyEvent.KEYCODE_DPAD_UP -> SpecialKey.UP;
            case KeyEvent.KEYCODE_DPAD_DOWN -> SpecialKey.DOWN;
            case KeyEvent.KEYCODE_DPAD_LEFT -> SpecialKey.LEFT;
            case KeyEvent.KEYCODE_DPAD_RIGHT -> SpecialKey.RIGHT;
            case KeyEvent.KEYCODE_MOVE_HOME -> SpecialKey.HOME;
            case KeyEvent.KEYCODE_MOVE_END -> SpecialKey.END;
            case KeyEvent.KEYCODE_PAGE_UP -> SpecialKey.PAGE_UP;
            case KeyEvent.KEYCODE_PAGE_DOWN -> SpecialKey.PAGE_DOWN;
            case KeyEvent.KEYCODE_F1 -> SpecialKey.F1;
            case KeyEvent.KEYCODE_F2 -> SpecialKey.F2;
            case KeyEvent.KEYCODE_F3 -> SpecialKey.F3;
            case KeyEvent.KEYCODE_F4 -> SpecialKey.F4;
            case KeyEvent.KEYCODE_F5 -> SpecialKey.F5;
            case KeyEvent.KEYCODE_F6 -> SpecialKey.F6;
            case KeyEvent.KEYCODE_F7 -> SpecialKey.F7;
            case KeyEvent.KEYCODE_F8 -> SpecialKey.F8;
            case KeyEvent.KEYCODE_F9 -> SpecialKey.F9;
            case KeyEvent.KEYCODE_F10 -> SpecialKey.F10;
            case KeyEvent.KEYCODE_F11 -> SpecialKey.F11;
            case KeyEvent.KEYCODE_F12 -> SpecialKey.F12;
            default -> null;
        };
    }

    private static int resolveUnshiftedCodePoint(KeyEvent event) {
        int unshifted = event.getUnicodeChar(0);
        if (unshifted > 0) {
            return unshifted;
        }
        int kc = event.getKeyCode();
        if (kc >= KeyEvent.KEYCODE_A && kc <= KeyEvent.KEYCODE_Z) {
            return 'a' + (kc - KeyEvent.KEYCODE_A);
        }
        if (kc >= KeyEvent.KEYCODE_0 && kc <= KeyEvent.KEYCODE_9) {
            return '0' + (kc - KeyEvent.KEYCODE_0);
        }
        return switch (kc) {
            case KeyEvent.KEYCODE_SPACE -> ' ';
            case KeyEvent.KEYCODE_SLASH -> '/';
            case KeyEvent.KEYCODE_MINUS -> '-';
            case KeyEvent.KEYCODE_EQUALS -> '=';
            case KeyEvent.KEYCODE_LEFT_BRACKET -> '[';
            case KeyEvent.KEYCODE_RIGHT_BRACKET -> ']';
            case KeyEvent.KEYCODE_BACKSLASH -> '\\';
            case KeyEvent.KEYCODE_SEMICOLON -> ';';
            case KeyEvent.KEYCODE_APOSTROPHE -> '\'';
            case KeyEvent.KEYCODE_COMMA -> ',';
            case KeyEvent.KEYCODE_PERIOD -> '.';
            case KeyEvent.KEYCODE_GRAVE -> '`';
            case KeyEvent.KEYCODE_AT -> '@';
            case KeyEvent.KEYCODE_POUND -> '#';
            case KeyEvent.KEYCODE_STAR -> '*';
            case KeyEvent.KEYCODE_PLUS -> '+';
            default -> -1;
        };
    }

    private boolean activeDecckm() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        return active != null && active.buffer().applicationCursorKeys();
    }

    private boolean activeBracketedPaste() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        return shouldUseBracketedPasteForSession(active, false);
    }

    private static String extractExecutableBasename(String rawCommand) {
        if (rawCommand == null) {
            return "";
        }
        String trimmed = rawCommand.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        String[] tokens = trimmed.split("\\s+");
        String candidate = "";
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) {
                continue;
            }
            int slash = Math.max(tok.lastIndexOf('/'), tok.lastIndexOf('\\'));
            String base = (slash >= 0) ? tok.substring(slash + 1) : tok;
            while (base.startsWith("-")) {
                base = base.substring(1);
            }
            String lower = base.toLowerCase(Locale.ROOT);
            if (i == 0 && "env".equals(lower)) {
                continue;
            }
            if (lower.indexOf('=') > 0 && candidate.isEmpty()) {
                continue;
            }
            candidate = lower;
            break;
        }
        return candidate;
    }

    private static boolean isExplicitNonBracketedUtility(String exe) {
        return switch (exe) {
            case "sh",
                    "dash",
                    "ash",
                    "ksh",
                    "csh",
                    "tcsh",
                    "cat",
                    "tee",
                    "nc",
                    "netcat",
                    "ncat",
                    "socat",
                    "telnet",
                    "dd",
                    "base64" -> true;
            default -> false;
        };
    }

    private static boolean isBracketedCapableExecutable(String exe) {
        if (exe == null || exe.isEmpty() || isExplicitNonBracketedUtility(exe)) {
            return false;
        }
        if (exe.startsWith("claude-")
                || exe.startsWith("codex-")
                || exe.startsWith("gemini-")
                || exe.startsWith("python3.")) {
            return true;
        }
        return switch (exe) {
            case "agy",
                    "antigravity",
                    "claude",
                    "codex",
                    "gemini",
                    "opencode",
                    "aider",
                    "bash",
                    "zsh",
                    "fish",
                    "nu",
                    "nushell",
                    "pwsh",
                    "python",
                    "python3",
                    "ipython",
                    "node",
                    "deno",
                    "bun",
                    "vim",
                    "nvim",
                    "hx",
                    "helix",
                    "emacs",
                    "tmux" -> true;
            default -> false;
        };
    }

    static boolean matchesBracketedCapableShellOrAgent(String activeCommand, String shell) {
        String cmdExe = extractExecutableBasename(activeCommand);
        if (!cmdExe.isEmpty()) {
            return isBracketedCapableExecutable(cmdExe);
        }
        String shellExe = extractExecutableBasename(shell);
        return isBracketedCapableExecutable(shellExe);
    }

    static boolean shouldUseBracketedPasteForSession(
            TerminalSessionModel s, boolean multiLineOrLarge) {
        if (s == null) {
            return false;
        }
        if (s.buffer().bracketedPasteMode()) {
            return true;
        }
        if (!multiLineOrLarge) {
            return false;
        }
        return s.isDesktopSharedSession()
                || matchesBracketedCapableShellOrAgent(s.activeCommand(), s.shell());
    }

    static long computePostPayloadCrDelayMs(int utf8Bytes) {
        int safeBytes = Math.max(0, utf8Bytes);
        int chunkSize = MtlsWsClient.MAX_SESSION_INPUT_CHUNK_UTF8_BYTES;
        int chunkCount = Math.max(1, (safeBytes + chunkSize - 1) / chunkSize);
        return (chunkCount <= 1)
                ? LINE_SUBMIT_CR_DELAY_MS
                : Math.min(650L, LINE_SUBMIT_CR_DELAY_MS + (chunkCount * 12L));
    }

    private int activeKittyFlags() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        return active != null ? active.buffer().kittyKeyboardFlags() : 0;
    }

    private void toggleSoftKeyboard() {
        if (imeVisible) {
            hideSoftKeyboard();
        } else {
            focusAndShowSoftKeyboard();
        }
    }

    private void focusAndShowSoftKeyboard() {
        if (commandEditText == null) {
            return;
        }
        Runnable summon = () -> {
            if (isFinishing() || isDestroyed() || commandEditText == null) {
                return;
            }
            commandEditText.requestFocus();
            InputMethodManager imm =
                    (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null) {
                imm.showSoftInput(commandEditText, 0);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                WindowInsetsController wic = commandEditText.getWindowInsetsController();
                if (wic != null) {
                    wic.show(WindowInsets.Type.ime());
                }
            }
        };
        if (commandEditText.isLayoutRequested() || !commandEditText.isLaidOut()) {
            commandEditText.post(summon);
        } else {
            summon.run();
        }
    }

    private void hideSoftKeyboard() {
        if (commandEditText == null) {
            return;
        }
        InputMethodManager imm =
                (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(commandEditText.getWindowToken(), 0);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController wic = commandEditText.getWindowInsetsController();
            if (wic != null) {
                wic.hide(WindowInsets.Type.ime());
            }
        }
    }

    // -------------------------------------------------------------------------
    // Gestures: Pinch-to-Zoom (80ms wire throttle + integer grid coalescing)
    // -------------------------------------------------------------------------

    private void installGestures() {
        pinchZoomDetector =
                new ScaleGestureDetector(
                        this,
                        new ScaleGestureDetector.SimpleOnScaleGestureListener() {
                            @Override
                            public boolean onScaleBegin(ScaleGestureDetector detector) {
                                pinchScalingInProgress = true;
                                pinchLiveBaseSp = baseFontSp;
                                return true;
                            }

                            @Override
                            public boolean onScale(ScaleGestureDetector detector) {
                                pinchLiveBaseSp =
                                        sanitizeBaseFontSp(
                                                pinchLiveBaseSp * detector.getScaleFactor());
                                if (Math.abs(pinchLiveBaseSp - baseFontSp) < 0.05f) {
                                    return true;
                                }
                                baseFontSp = pinchLiveBaseSp;
                                if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
                                    recalculateViewportAndArbitrate(false, false);
                                    return true;
                                }
                                long now = SystemClock.uptimeMillis();
                                boolean allowWireNow =
                                        (now - lastPinchWireResizeUptimeMs)
                                                >= PINCH_WIRE_THROTTLE_MS;
                                applyBaseFontPinchStep(allowWireNow);
                                return true;
                            }

                            @Override
                            public void onScaleEnd(ScaleGestureDetector detector) {
                                pinchScalingInProgress = false;
                                if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
                                    recalculateViewportAndArbitrate(false, false);
                                } else {
                                    recalculateViewportAndArbitrate(true, true);
                                }
                                refreshActiveSessionViewport(false, true);
                                if (diskCache != null) {
                                    diskCache.savePrefsAsync(currentWorkspacePrefs());
                                }
                            }
                        });

        canvasTapDetector =
                new GestureDetector(
                        this,
                        new GestureDetector.SimpleOnGestureListener() {
                            @Override
                            public boolean onSingleTapConfirmed(MotionEvent e) {
                                if (zoomControlBarScroll != null
                                        && zoomControlBarScroll.getVisibility() == View.VISIBLE) {
                                    zoomControlBarScroll.setVisibility(View.GONE);
                                }
                                if (rawInputMode) {
                                    focusAndShowSoftKeyboard();
                                    return true;
                                }
                                if (terminalListView != null && terminalAdapter != null) {
                                    int pos =
                                            terminalListView.pointToPosition(
                                                    Math.round(e.getX()), Math.round(e.getY()));
                                    if (pos >= 0 && pos < terminalAdapter.getCount()) {
                                        StyledLine tapped = terminalAdapter.getItem(pos);
                                        if (tapped != null && tapped.cursorCol() >= 0) {
                                            focusAndShowSoftKeyboard();
                                            return true;
                                        }
                                    }
                                }
                                return false;
                            }
                        });
        canvasTapDetector.setIsLongpressEnabled(false);

        edgeSwipeDetector =
                new GestureDetector(
                        this,
                        new GestureDetector.SimpleOnGestureListener() {
                            @Override
                            public boolean onFling(
                                    MotionEvent e1,
                                    MotionEvent e2,
                                    float velocityX,
                                    float velocityY) {
                                if (e1 == null || e2 == null || verticalTabDrawer.isPinnedMode()) {
                                    return false;
                                }
                                boolean fromLeftEdge = e1.getX() <= dp(28);
                                float dx = e2.getX() - e1.getX();
                                float dy = Math.abs(e2.getY() - e1.getY());
                                if (fromLeftEdge && dx > dp(48) && dx > dy && velocityX > 150f) {
                                    verticalTabDrawer.openDrawer();
                                    return true;
                                }
                                return false;
                            }
                        });
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent ev) {
        if (edgeSwipeDetector != null
                && workspaceOverlayRoot != null
                && workspaceOverlayRoot.getVisibility() == View.VISIBLE) {
            edgeSwipeDetector.onTouchEvent(ev);
        }
        return super.dispatchTouchEvent(ev);
    }

    private void updateResponsiveRailPlacement(Configuration cfg) {
        if (verticalTabDrawer == null || workspaceHorizontalSplit == null) {
            return;
        }
        boolean wideMode = cfg != null && cfg.screenWidthDp >= WIDE_RAIL_BREAKPOINT_DP;
        ViewGroup currentParent = (ViewGroup) verticalTabDrawer.getParent();
        if (wideMode) {
            if (currentParent != workspaceHorizontalSplit) {
                if (currentParent != null) {
                    currentParent.removeView(verticalTabDrawer);
                }
                workspaceHorizontalSplit.addView(verticalTabDrawer, 0);
            }
            verticalTabDrawer.setPinnedMode(true);
        } else {
            if (currentParent != workspaceOverlayRoot) {
                if (currentParent != null) {
                    currentParent.removeView(verticalTabDrawer);
                }
                workspaceOverlayRoot.addView(verticalTabDrawer);
            }
            verticalTabDrawer.setPinnedMode(false);
        }
    }

    // -------------------------------------------------------------------------
    // Viewport Font Scaling, Geometry Arbitration & Aa / Fit Controls
    // -------------------------------------------------------------------------

    private static float sanitizeBaseFontSp(float candidateSp) {
        if (Float.isNaN(candidateSp) || Float.isInfinite(candidateSp) || candidateSp <= 0f) {
            return ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
        }
        return Math.max(
                ViewportMetricsCalculator.MIN_BASE_FONT_SP,
                Math.min(ViewportMetricsCalculator.MAX_FONT_SP, candidateSp));
    }

    private float currentScaledDensity() {
        DisplayMetrics dm = getResources().getDisplayMetrics();
        return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 1f, dm);
    }

    private boolean measureBaseViewportMetrics() {
        if (terminalListView == null || terminalAdapter == null) {
            viewportMeasured = false;
            return false;
        }
        DisplayMetrics dm = getResources().getDisplayMetrics();
        float density = dm.density;
        float scaledDensity = currentScaledDensity();
        int frameWidth =
                (viewportFrame != null && viewportFrame.getWidth() > 0)
                        ? viewportFrame.getWidth()
                        : terminalListView.getWidth();
        int frameHeight =
                (viewportFrame != null && viewportFrame.getHeight() > 0)
                        ? viewportFrame.getHeight()
                        : terminalListView.getHeight();
        int listHorizPad =
                terminalListView.getPaddingLeft() + terminalListView.getPaddingRight();
        int usableWidth =
                ViewportMetricsCalculator.computeUsableRowWidthPx(
                        frameWidth, listHorizPad, density);
        // ADV2-UX-02 & ADV2-UX-04: Always derive PTY rows from baseline viewportFrame.getHeight() - dp(18),
        // ignoring transient HUD padding so Aa / Chord / Echo HUDs never trigger SESSION_RESIZE (SIGWINCH)!
        int usableHeight = frameHeight - dp(18);
        if (usableWidth <= 0 || usableHeight <= 0) {
            viewportMeasured = false;
            return false;
        }

        viewportMeasured = true;
        usableViewportWidthPx = usableWidth;
        // Always compute mobile target (basePhoneCols, basePhoneRows) strictly from baseFontSp!
        basePhoneCols =
                ViewportMetricsCalculator.computeColsForFontSp(
                        usableWidth, baseFontSp, scaledDensity, density);
        basePhoneRows =
                ViewportMetricsCalculator.computeRowsForFontSp(
                        usableHeight, baseFontSp, scaledDensity, density);
        if (wsClient != null) {
            wsClient.updateViewportDimensions(basePhoneCols, basePhoneRows);
        }
        return true;
    }

    private void applyBaseFontPinchStep(boolean allowWireResizeNow) {
        if (!measureBaseViewportMetrics()) {
            return;
        }
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        if (active == null || !wsClient.isAuthenticated() || active.isReplayInProgress()) {
            if (active != null) {
                pendingPostReplayMobileSyncSessionId = active.sessionId();
                applyPassiveAutoFit(active);
            }
            return;
        }
        effectiveFontSp = baseFontSp;
        boolean fontChanged = terminalAdapter.setFontSizeSp(baseFontSp);
        if (fontChanged) {
            terminalAdapter.invalidateAllSpans();
        }
        String sid = active.sessionId();
        mobileSizedSessionId = sid;
        active.setMobilePtySynced(true);

        // ADV2-UX-01: Coalesce sub-column pinch steps — only call resizeSessionAsync when integer
        // (basePhoneCols, basePhoneRows) actually differs from last applied local buffer (cols, rows).
        boolean dimsChanged =
                active.buffer().cols() != basePhoneCols
                        || active.buffer().rows() != basePhoneRows;
        if (!dimsChanged) {
            if (fontChanged) {
                terminalAdapter.notifyDataSetChanged();
            }
            updateZoomAndFitUi(active);
            return;
        }
        if (allowWireResizeNow) {
            lastPinchWireResizeUptimeMs = SystemClock.uptimeMillis();
            performMobilePtySync(active, true);
        } else {
            wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, false);
            updateZoomAndFitUi(active);
        }
        refreshActiveSessionViewport(false, true);
    }

    private boolean recalculateViewportAndArbitrate(
            boolean userInitiatedInput, boolean explicitForceSync) {
        if (pinchScalingInProgress && !userInitiatedInput && !explicitForceSync) {
            return false;
        }
        if (!measureBaseViewportMetrics()) {
            // Rule R1: Never resize or send 96x36 while !viewportMeasured (usableWidthPx <= 0)
            updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
            return false;
        }
        if (wsClient == null || activeSessionId == null || activeSessionId.isEmpty()) {
            updateZoomAndFitUi(null);
            return false;
        }
        TerminalSessionModel active = wsClient.getSession(activeSessionId);
        if (active == null) {
            updateZoomAndFitUi(null);
            return false;
        }

        boolean wsAuth = wsClient.isAuthenticated();
        boolean wantsMobilePtySync =
                explicitForceSync
                        || !active.isDesktopSharedSession()
                        || scalePolicy == ScalePolicy.ALWAYS_SYNC_ON_FOCUS
                        || (userInitiatedInput && scalePolicy != ScalePolicy.LOCK_AUTO_FIT)
                        || (activeSessionId.equals(mobileSizedSessionId)
                                && scalePolicy != ScalePolicy.LOCK_AUTO_FIT);

        // Rule R2: While offline / unauthenticated, preserve cached desktop buffer width (no split-brain)
        if (!wsAuth && (active.isDesktopSharedSession() || active.isCachedOfflineSnapshot())) {
            if (userInitiatedInput || explicitForceSync) {
                pendingPostReplayMobileSyncSessionId = active.sessionId();
            }
            applyPassiveAutoFit(active);
            return false;
        }

        if (wantsMobilePtySync) {
            return performMobilePtySync(active, explicitForceSync || userInitiatedInput);
        } else {
            applyPassiveAutoFit(active);
            return false;
        }
    }

    private void applyPassiveAutoFit(TerminalSessionModel active) {
        DisplayMetrics dm = getResources().getDisplayMetrics();
        float density = dm.density;
        float scaledDensity = currentScaledDensity();

        int srvCols = sanitizeCols(active.serverCols());
        int srvRows = sanitizeRows(active.serverRows());
        active.setMobilePtySynced(false);

        if (!active.isReplayInProgress() && active.buffer().cols() != srvCols) {
            wsClient.resizeSessionAsync(active.sessionId(), srvCols, srvRows, false);
        }

        int fitTargetCols = active.isReplayInProgress() ? active.buffer().cols() : srvCols;
        float targetSp =
                (fitTargetCols > basePhoneCols)
                        ? ViewportMetricsCalculator.solveExactFitSp(
                                usableViewportWidthPx,
                                fitTargetCols,
                                baseFontSp,
                                scaledDensity,
                                density)
                        : baseFontSp;
        effectiveFontSp = targetSp;
        if (terminalAdapter.setFontSizeSp(effectiveFontSp)) {
            terminalAdapter.invalidateAllSpans();
        }
        updateZoomAndFitUi(active);
    }

    private boolean performMobilePtySync(TerminalSessionModel active, boolean userInitiated) {
        if (active == null) {
            return false;
        }
        // ADV1-UX-02A: NEVER switch effectiveFontSp to baseFontSp while replay is still in progress!
        if (!wsClient.isAuthenticated() || active.isReplayInProgress()) {
            if (userInitiated
                    || !active.isDesktopSharedSession()
                    || scalePolicy == ScalePolicy.ALWAYS_SYNC_ON_FOCUS) {
                pendingPostReplayMobileSyncSessionId = active.sessionId();
            }
            applyPassiveAutoFit(active);
            return false;
        }

        if (active.sessionId().equals(pendingPostReplayMobileSyncSessionId)) {
            pendingPostReplayMobileSyncSessionId = null;
        }

        effectiveFontSp = baseFontSp;
        if (terminalAdapter.setFontSizeSp(baseFontSp)) {
            terminalAdapter.invalidateAllSpans();
        }

        String sid = active.sessionId();
        boolean geomDiff =
                active.buffer().cols() != basePhoneCols
                        || active.buffer().rows() != basePhoneRows
                        || !active.isMobilePtySynced()
                        || !sid.equals(mobileSizedSessionId);
        boolean arbShouldSend =
                geomDiff
                        || resizeArbitrator.shouldSendWireResize(
                                sid,
                                basePhoneCols,
                                basePhoneRows,
                                userInitiated,
                                active.isDesktopSharedSession());

        boolean sentWireResize = false;
        if (arbShouldSend) {
            String detached =
                    resizeArbitrator.recordWireResizeAndGetDetachedSession(
                            sid, basePhoneCols, basePhoneRows);
            if (detached != null && !detached.equals(sid)) {
                TerminalSessionModel prev = wsClient.getSession(detached);
                if (prev != null) {
                    prev.setMobilePtySynced(false);
                    prev.restoreServerGeometryToDesktopBaseline();
                }
                wsClient.releaseSessionSizeConstraint(detached);
            }
            mobileSizedSessionId = sid;
            active.setMobilePtySynced(true);
            terminalAdapter.invalidateAllSpans();
            wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, true);
            sentWireResize = true;
        }
        updateZoomAndFitUi(active);
        return sentWireResize;
    }

    private static int sanitizeCols(int cols) {
        return cols <= 0 ? 80 : Math.max(20, Math.min(240, cols));
    }

    private static int sanitizeRows(int rows) {
        return rows <= 0 ? 24 : Math.max(8, Math.min(120, rows));
    }

    private void toggleAnchoredZoomBar() {
        if (zoomControlBarScroll == null) {
            return;
        }
        boolean show = zoomControlBarScroll.getVisibility() != View.VISIBLE;
        zoomControlBarScroll.setVisibility(show ? View.VISIBLE : View.GONE);
        if (show) {
            updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
        }
    }

    private void adjustBaseFontSp(float deltaSp) {
        baseFontSp = sanitizeBaseFontSp(baseFontSp + deltaSp);
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            recalculateViewportAndArbitrate(false, false);
        } else {
            recalculateViewportAndArbitrate(true, true);
        }
        refreshActiveSessionViewport(false, true);
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    private void resetBaseFontSpToDefault() {
        baseFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            recalculateViewportAndArbitrate(false, false);
        } else {
            recalculateViewportAndArbitrate(true, true);
        }
        refreshActiveSessionViewport(false, true);
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    private void syncActivePtyToPhoneNow() {
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        }
        recalculateViewportAndArbitrate(true, true);
        refreshActiveSessionViewport(false, true);
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    private void releaseToDesktopAutoFit() {
        if (activeSessionId != null && wsClient != null) {
            if (activeSessionId.equals(pendingPostReplayMobileSyncSessionId)) {
                pendingPostReplayMobileSyncSessionId = null;
            }
            TerminalSessionModel active = wsClient.getSession(activeSessionId);
            if (active != null) {
                active.setMobilePtySynced(false);
                active.restoreServerGeometryToDesktopBaseline();
            }
            if (activeSessionId.equals(mobileSizedSessionId)) {
                resizeArbitrator.reset();
                wsClient.releaseSessionSizeConstraint(activeSessionId);
                mobileSizedSessionId = null;
            }
            if (wsClient.isAuthenticated()) {
                mainHandler.postDelayed(() -> {
                    if (wsClient != null && wsClient.isAuthenticated()) {
                        wsClient.requestSessionList();
                    }
                }, 120L);
            }
            if (scalePolicy == ScalePolicy.ALWAYS_SYNC_ON_FOCUS) {
                scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
            }
            recalculateViewportAndArbitrate(false, false);
            refreshActiveSessionViewport(false, true);
            if (diskCache != null) {
                diskCache.savePrefsAsync(currentWorkspacePrefs());
            }
        }
    }

    private void instantToggleAutoFitOrPtySync() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        if (active == null) {
            return;
        }
        boolean currentlySynced =
                active.isMobilePtySynced() || active.sessionId().equals(mobileSizedSessionId);
        if (currentlySynced) {
            releaseToDesktopAutoFit();
        } else {
            syncActivePtyToPhoneNow();
        }
    }

    private void cycleScalePolicy() {
        scalePolicy = switch (scalePolicy) {
            case AUTO_FIT_UNTIL_INPUT -> ScalePolicy.ALWAYS_SYNC_ON_FOCUS;
            case ALWAYS_SYNC_ON_FOCUS -> ScalePolicy.LOCK_AUTO_FIT;
            case LOCK_AUTO_FIT -> ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        };
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT && activeSessionId != null) {
            releaseToDesktopAutoFit();
        } else {
            recalculateViewportAndArbitrate(false, false);
            refreshActiveSessionViewport(false, true);
        }
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    private void updateZoomAndFitUi(TerminalSessionModel active) {
        int bufCols =
                active != null ? active.buffer().cols() : basePhoneCols;
        int srvCols =
                active != null ? sanitizeCols(active.serverCols()) : basePhoneCols;
        int baselineCols =
                active != null ? sanitizeCols(active.desktopBaselineCols()) : srvCols;
        boolean activelyAutoFitScaled =
                active != null
                        && !active.isMobilePtySynced()
                        && !active.sessionId().equals(mobileSizedSessionId)
                        && (effectiveFontSp < (baseFontSp - 0.05f));

        if (zoomFitTopBtn != null && zoomFitTopBtnBg != null) {
            Configuration cfg = getResources().getConfiguration();
            String fitLabel =
                    formatTopBarAutoFitLabel(bufCols, cfg.screenWidthDp, cfg.fontScale);
            ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
            if (activelyAutoFitScaled) {
                zoomFitTopBtn.setText(fitLabel);
                zoomFitTopBtn.setTextColor(pal.accentCyan);
                zoomFitTopBtnBg.setColor(pal.deepIonTint);
                zoomFitTopBtnBg.setStroke(Math.max(2, dp(2)), pal.accentCyan);
                zoomFitTopBtn.setContentDescription(
                        "Fit "
                                + bufCols
                                + "c Auto-Fit active. Tap for zoom controls, long press to sync to "
                                + basePhoneCols
                                + " columns");
            } else {
                zoomFitTopBtn.setText("Aa");
                zoomFitTopBtn.setTextColor(pal.textPrimary);
                zoomFitTopBtnBg.setColor(pal.bgElevated);
                zoomFitTopBtnBg.setStroke(dp(1), pal.border);
                zoomFitTopBtn.setContentDescription(
                        "Font size "
                                + String.format(Locale.US, "%.1fsp", baseFontSp)
                                + ". Tap for zoom controls, long press to toggle Auto-Fit");
            }
        }

        if (zoomResetBtn != null) {
            zoomResetBtn.setText(String.format(Locale.US, "Reset %.1f", baseFontSp));
        }
        if (zoomFitSyncToggleBtn != null) {
            boolean synced =
                    active != null
                            && (active.isMobilePtySynced()
                                    || active.sessionId().equals(mobileSizedSessionId));
            zoomFitSyncToggleBtn.setText(
                    synced
                            ? ("⇄ Fit " + baselineCols + "c")
                            : ("⇔ Sync " + basePhoneCols + "c"));
        }
        if (zoomPolicyBtn != null) {
            String policyLabel = switch (scalePolicy) {
                case AUTO_FIT_UNTIL_INPUT -> "Policy: Auto-Fit";
                case ALWAYS_SYNC_ON_FOCUS -> "Policy: Sync-on-Open";
                case LOCK_AUTO_FIT -> "Policy: Lock-Fit";
            };
            zoomPolicyBtn.setText(policyLabel);
        }

        if (ultrawideSyncBanner != null) {
            if (viewportMeasured
                    && active != null
                    && !active.isMobilePtySynced()
                    && !active.sessionId().equals(mobileSizedSessionId)) {
                DisplayMetrics dm = getResources().getDisplayMetrics();
                int maxColsAtMin =
                        ViewportMetricsCalculator.computeColsForFontSp(
                                usableViewportWidthPx,
                                ViewportMetricsCalculator.MIN_AUTO_FIT_SP,
                                currentScaledDensity(),
                                dm.density);
                if (srvCols > maxColsAtMin) {
                    String bannerMsg =
                            "🖥 "
                                    + srvCols
                                    + "c Desktop PTY • ⇔ Sync to "
                                    + basePhoneCols
                                    + "c";
                    ultrawideSyncBanner.setText(bannerMsg);
                    ultrawideSyncBanner.setContentDescription(
                            "Ultrawide "
                                    + srvCols
                                    + " column desktop PTY clamped at 6sp. Tap to sync PTY to "
                                    + basePhoneCols
                                    + " columns");
                    ultrawideSyncBanner.setVisibility(View.VISIBLE);
                } else {
                    ultrawideSyncBanner.setVisibility(View.GONE);
                }
            } else {
                ultrawideSyncBanner.setVisibility(View.GONE);
            }
        }
    }

    // -------------------------------------------------------------------------
    // UI State Machine & Strict FIFO Outbound Wire Scheduler (ADV2-KEY-02 / 03)
    // -------------------------------------------------------------------------

    private void transitionToState(UiState nextState) {
        this.currentUiState = nextState;

        if (nextState == UiState.PERMISSION_DENIED) {
            permissionDeniedView.setVisibility(View.VISIBLE);
            unauthenticatedView.setVisibility(View.GONE);
            workspaceOverlayRoot.setVisibility(View.GONE);
            return;
        }

        if (nextState == UiState.UNAUTHENTICATED) {
            permissionDeniedView.setVisibility(View.GONE);
            unauthenticatedView.setVisibility(View.VISIBLE);
            workspaceOverlayRoot.setVisibility(View.GONE);
            return;
        }

        permissionDeniedView.setVisibility(View.GONE);
        unauthenticatedView.setVisibility(View.GONE);
        workspaceOverlayRoot.setVisibility(View.VISIBLE);

        boolean hasVisibleCachedOrLiveSessions =
                wsClient != null && !wsClient.snapshotSessions().isEmpty();
        if (nextState == UiState.LOADING) {
            if (hasVisibleCachedOrLiveSessions) {
                loadingHandshakeCard.setVisibility(View.GONE);
                if (topHandshakeBannerView != null && topHandshakeBannerText != null) {
                    CharSequence ep = loadingHandshakeEndpointText != null
                            ? loadingHandshakeEndpointText.getText()
                            : "";
                    topHandshakeBannerText.setText(
                            ep != null && ep.length() > 0
                                    ? ("🔒 Handshaking mTLS 1.3 • " + ep)
                                    : "🔒 Handshaking mTLS 1.3...");
                    topHandshakeBannerView.setVisibility(View.VISIBLE);
                }
            } else {
                loadingHandshakeCard.setVisibility(View.VISIBLE);
                if (topHandshakeBannerView != null) {
                    topHandshakeBannerView.setVisibility(View.GONE);
                }
            }
        } else {
            loadingHandshakeCard.setVisibility(View.GONE);
            if (topHandshakeBannerView != null) {
                topHandshakeBannerView.setVisibility(View.GONE);
            }
        }

        offlineBannerView.setVisibility(
                nextState == UiState.OFFLINE ? View.VISIBLE : View.GONE);
        emptySessionsCard.setVisibility(
                nextState == UiState.EMPTY ? View.VISIBLE : View.GONE);

        if (nextState == UiState.PARTIAL && !partialBannerDismissed) {
            partialReplayBannerView.setVisibility(View.VISIBLE);
        } else if (nextState != UiState.PARTIAL) {
            partialReplayBannerView.setVisibility(View.GONE);
        }

        if (nextState == UiState.ERROR) {
            errorBannerView.setVisibility(View.VISIBLE);
        }
    }

    private void launchGooglePkceSignIn() {
        saveEndpointFromInputs(unauthHostInput, unauthPortInput);
        try {
            Intent browserIntent = authManager.prepareAuthorizationIntent(this);
            startActivity(browserIntent);
        } catch (RuntimeException e) {
            Toast.makeText(
                            this,
                            "Unable to launch browser for Google OAuth PKCE: " + e.getMessage(),
                            Toast.LENGTH_LONG)
                    .show();
        }
    }

    private static boolean isInterruptWireSequence(String wire) {
        return "\u0003".equals(wire)
                || "\u001B[99;5u".equals(wire)
                || "\u001B[67;5u".equals(wire);
    }

    private void trackPendingSessionWireTask(String sid, Runnable task) {
        List<Runnable> tasks =
                pendingWireTasksBySession.computeIfAbsent(sid, k -> new ArrayList<>(4));
        tasks.add(task);
    }

    private void removePendingSessionWireTask(String sid, Runnable task) {
        List<Runnable> tasks = pendingWireTasksBySession.get(sid);
        if (tasks != null) {
            tasks.remove(task);
            if (tasks.isEmpty()) {
                pendingWireTasksBySession.remove(sid);
            }
        }
    }

    private void cancelPendingSessionWireTasks(String sid) {
        if (sid == null) {
            return;
        }
        List<Runnable> tasks = pendingWireTasksBySession.remove(sid);
        if (tasks != null) {
            for (int i = 0, n = tasks.size(); i < n; i++) {
                mainHandler.removeCallbacks(tasks.get(i));
            }
        }
        nextWireSendUptimeBySession.remove(sid);
    }

    private void clearAllPendingSessionWireTasks() {
        for (List<Runnable> tasks : pendingWireTasksBySession.values()) {
            if (tasks != null) {
                for (int i = 0, n = tasks.size(); i < n; i++) {
                    mainHandler.removeCallbacks(tasks.get(i));
                }
            }
        }
        pendingWireTasksBySession.clear();
        nextWireSendUptimeBySession.clear();
    }

    /**
     * ADV2-KEY-02: Enqueues outbound PTY wire data on a monotonic per-session timeline so rapid
     * submits or raw keys never overtake in-flight {@code 70ms} SIGWINCH settle or {@code 45ms} CR
     * tasks, while {@code Ctrl+C} ({@code isInterrupt == true}) aborts pending delayed tasks at once.
     */
    private void enqueueOrderedSessionInput(
            final String sid,
            final String wire,
            long minDelayFromNowMs,
            boolean isInterrupt) {
        enqueueOrderedSessionInput(sid, wire, minDelayFromNowMs, 0L, isInterrupt);
    }

    private void enqueueOrderedSessionInput(
            final String sid,
            final String wire,
            long minDelayFromNowMs,
            long minGapAfterPrevMs,
            boolean isInterrupt) {
        if (wsClient == null || sid == null || sid.isEmpty() || wire == null || wire.isEmpty()) {
            return;
        }
        long now = SystemClock.uptimeMillis();
        if (isInterrupt) {
            cancelPendingSessionWireTasks(sid);
        }
        long prevScheduled = nextWireSendUptimeBySession.getOrDefault(sid, 0L);
        long prevFloor = prevScheduled > 0L ? (prevScheduled + minGapAfterPrevMs) : 0L;
        long targetUptime = Math.max(now + Math.max(0L, minDelayFromNowMs), prevFloor);
        nextWireSendUptimeBySession.put(sid, targetUptime);
        if (targetUptime <= now && !pendingWireTasksBySession.containsKey(sid)) {
            wsClient.sendInput(sid, wire);
        } else {
            final Runnable task = new Runnable() {
                @Override
                public void run() {
                    removePendingSessionWireTask(sid, this);
                    if (wsClient != null) {
                        wsClient.sendInput(sid, wire);
                    }
                }
            };
            trackPendingSessionWireTask(sid, task);
            mainHandler.postAtTime(task, targetUptime);
        }
    }

    private void dispatchComposerCommand() {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            onQuickNewTerminal();
            return;
        }
        final String sid = activeSessionId;
        if (rawInputMode) {
            boolean sentResize = recalculateViewportAndArbitrate(true, false);
            ModifierStateMachine.Chord chord = consumeActiveModifierChord();
            final String enterWire =
                    TerminalKeyEncoder.encodeSpecialKey(
                            SpecialKey.ENTER, chord, activeDecckm(), activeKittyFlags());
            boolean isInterrupt = isInterruptWireSequence(enterWire);
            enqueueOrderedSessionInput(
                    sid,
                    enterWire,
                    (!isInterrupt && sentResize) ? SIGWINCH_SETTLE_DELAY_MS : 0L,
                    isInterrupt);
            jumpToBottomDeterministically();
            return;
        }

        String rawText =
                commandEditText.getText() != null
                        ? commandEditText.getText().toString()
                        : "";
        // Normalize CRLF and standalone CR -> LF for deterministic multi-line shell & TUI paste
        rawText = rawText.replace("\r\n", "\n").replace('\r', '\n');
        while (rawText.endsWith("\n")) {
            rawText = rawText.substring(0, rawText.length() - 1);
        }

        if (rawText.isEmpty()) {
            boolean sentResize = recalculateViewportAndArbitrate(true, false);
            commandEditText.setText("");
            enqueueOrderedSessionInput(
                    sid,
                    "\r",
                    sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L,
                    false);
            jumpToBottomDeterministically();
            return;
        }

        // ADV2-KEY-03: Strip unsafe C0/C1 control bytes and wrap multi-line or TAB-indented scripts
        // in ?2004h bracketed paste before scheduling payload + +45ms CR!
        String cleanText = TerminalKeyEncoder.sanitizePastePayload(rawText);
        cleanText = cleanText.replace("\r\n", "\n").replace('\r', '\n');
        while (cleanText.endsWith("\n")) {
            cleanText = cleanText.substring(0, cleanText.length() - 1);
        }
        if (cleanText.isEmpty()) {
            commandEditText.setText("");
            return;
        }

        recordCommandHistoryIfBounded(cleanText);
        showSessionScopedCommandEcho(cleanText);
        commandEditText.setText("");
        final boolean sentWireResize = recalculateViewportAndArbitrate(true, false);
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        final boolean multiLineOrTabOrLarge =
                cleanText.indexOf('\n') >= 0
                        || cleanText.indexOf('\t') >= 0
                        || cleanText.length() > LARGE_PASTE_CHAR_THRESHOLD;
        final boolean useBracketedSubmit =
                multiLineOrTabOrLarge
                        && shouldUseBracketedPasteForSession(activeSession, true);
        final String wirePayload =
                useBracketedSubmit
                        ? TerminalKeyEncoder.encodePaste(cleanText, true)
                        : cleanText;
        jumpToBottomDeterministically();

        final int utf8Bytes = wirePayload.getBytes(StandardCharsets.UTF_8).length;
        final long submitCrDelayMs = computePostPayloadCrDelayMs(utf8Bytes);
        final long payloadDelayMs = sentWireResize ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        enqueueOrderedSessionInput(sid, wirePayload, payloadDelayMs, 0L, false);
        enqueueOrderedSessionInput(
                sid, "\r", payloadDelayMs + submitCrDelayMs, submitCrDelayMs, false);
    }

    private void recordCommandHistoryIfBounded(String cleanText) {
        if (cleanText != null
                && !cleanText.isEmpty()
                && cleanText.length() <= MAX_COMMAND_HISTORY_ENTRY_CHARS) {
            if (commandHistory.isEmpty()
                    || !cleanText.equals(commandHistory.get(commandHistory.size() - 1))) {
                commandHistory.add(cleanText);
                if (commandHistory.size() > MAX_COMMAND_HISTORY) {
                    commandHistory.remove(0);
                }
            }
        }
        historyCursor = commandHistory.size();
    }

    static String formatCommandEchoSummary(String commandText) {
        if (commandText == null || commandText.isEmpty()) {
            return "";
        }
        final int totalLen = commandText.length();
        final boolean truncated = totalLen > MAX_COMMAND_ECHO_SUMMARY_CHARS;
        int sliceEnd = truncated ? MAX_COMMAND_ECHO_SUMMARY_CHARS : totalLen;
        if (truncated
                && sliceEnd > 0
                && Character.isHighSurrogate(commandText.charAt(sliceEnd - 1))
                && Character.isLowSurrogate(commandText.charAt(sliceEnd))) {
            sliceEnd--;
        }
        String prefix = commandText.substring(0, sliceEnd);
        StringBuilder sb = new StringBuilder(sliceEnd + 32);
        boolean prevSpace = false;
        for (int i = 0, n = prefix.length(); i < n; i++) {
            char c = prefix.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
            } else {
                sb.append(c);
                prevSpace = (c == ' ');
            }
        }
        String collapsed = sb.toString().trim();
        return truncated ? (collapsed + " … (" + totalLen + " chars)") : collapsed;
    }

    private void showSessionScopedCommandEcho(String commandText) {
        if (lastCommandEchoChip == null || commandText == null) {
            return;
        }
        lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        lastCommandEchoChip.animate().cancel();
        lastCommandEchoChip.setAlpha(1f);
        String singleLineSummary = formatCommandEchoSummary(commandText);
        lastCommandEchoChip.setText("❯ " + singleLineSummary);
        lastCommandEchoChip.setContentDescription(
                "Last sent command: " + singleLineSummary + ". Tap to dismiss");
        lastCommandEchoChip.setVisibility(View.VISIBLE);
        lastCommandEchoChip.postDelayed(hideEchoChipRunnable, COMMAND_ECHO_AUTO_FADE_MS);
    }

    private void fadeOutCommandEchoChip() {
        if (lastCommandEchoChip == null || lastCommandEchoChip.getVisibility() != View.VISIBLE) {
            return;
        }
        lastCommandEchoChip
                .animate()
                .alpha(0f)
                .setDuration(150L)
                .withEndAction(() -> {
                    lastCommandEchoChip.setVisibility(View.GONE);
                    lastCommandEchoChip.setAlpha(1f);
                })
                .start();
    }

    private void dismissCommandEchoChipImmediate() {
        if (lastCommandEchoChip == null) {
            return;
        }
        lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        lastCommandEchoChip.animate().cancel();
        lastCommandEchoChip.setAlpha(1f);
        lastCommandEchoChip.setVisibility(View.GONE);
    }

    private void toggleRawInputMode() {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        rawInputMode = !rawInputMode;
        keyDownStartedWithLineDraft = false;
        if (rawInputMode) {
            suppressRawWatcher = true;
            commandEditText.clearPreArmComposingWord();
            if (commandEditText.getText() != null) {
                BaseInputConnection.removeComposingSpans(commandEditText.getText());
                commandEditText.getText().clear();
            }
            suppressRawWatcher = false;

            inputModeToggleChip.setText("⚡ Raw");
            inputModeToggleChip.setTextColor(COLOR_ELECTRIC_CYAN);
            inputModeToggleBg.setColor(COLOR_RAW_CYAN_TINT);
            inputModeToggleBg.setStroke(Math.max(2, dp(2)), COLOR_ELECTRIC_CYAN);
            inputModeToggleChip.setContentDescription(
                    "Input mode: Live Raw terminal streaming. Tap to switch to buffered Line mode");

            // Android API 35 / OEM ROM compliant live IME target: alpha=0.02f (NOT 0f!), 2dp x 2dp, no TalkBack trap
            int rawPx = Math.max(2, dp(2));
            commandEditText.setVisibility(View.VISIBLE);
            commandEditText.setAlpha(0.02f);
            commandEditText.setMinLines(0);
            commandEditText.setMinHeight(rawPx);
            commandEditText.setMinimumHeight(rawPx);
            commandEditText.setPadding(0, 0, 0, 0);
            commandEditText.setCursorVisible(false);
            commandEditText.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            commandEditText.setLayoutParams(new LinearLayout.LayoutParams(rawPx, rawPx, 0f));
            commandEditText.requestFocus();

            lineHistoryBtn.setVisibility(View.GONE);
            sendButton.setVisibility(View.GONE);
            rawModeControlsRow.setVisibility(View.VISIBLE);
            chatBubbleBg.setStroke(
                    commandEditText.hasFocus() ? Math.max(2, dp(2)) : dp(1),
                    commandEditText.hasFocus() ? COLOR_ELECTRIC_CYAN : COLOR_BORDER);
        } else {
            inputModeToggleChip.setText("⏎ Line");
            inputModeToggleChip.setTextColor(COLOR_OPTICAL_WHITE);
            inputModeToggleBg.setColor(COLOR_CARBON);
            inputModeToggleBg.setStroke(dp(1), COLOR_BORDER);
            inputModeToggleChip.setContentDescription(
                    "Input mode: Line buffered. Tap to switch to live Raw terminal mode");

            commandEditText.setVisibility(View.VISIBLE);
            commandEditText.setAlpha(1f);
            commandEditText.setCursorVisible(true);
            commandEditText.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
            commandEditText.setMinLines(1);
            commandEditText.setMaxLines(4);
            commandEditText.setMinHeight(dp(48));
            commandEditText.setMinimumHeight(dp(48));
            commandEditText.setPadding(dp(8), dp(10), dp(6), dp(10));
            LinearLayout.LayoutParams lineCmdLp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lineCmdLp.gravity = Gravity.BOTTOM;
            commandEditText.setLayoutParams(lineCmdLp);
            commandEditText.requestFocus();

            rawModeControlsRow.setVisibility(View.GONE);
            lineHistoryBtn.setVisibility(View.VISIBLE);
            sendButton.setVisibility(View.VISIBLE);
            chatBubbleBg.setStroke(
                    commandEditText.hasFocus() ? Math.max(2, dp(2)) : dp(1),
                    commandEditText.hasFocus() ? COLOR_ION_BLUE : COLOR_BORDER);
        }

        // Force Stage 1 inputType & single restartInput transition after layout if needed
        lastImeSuppressCompose = !(rawInputMode || modMachine.hasAnyActive());
        syncImeInputTypeForModeAndModifiers();
    }

    private void dispatchRawWireToPty(final String wireSeq) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        if (wireSeq == null || wireSeq.isEmpty()) {
            return;
        }
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            return;
        }
        final String sid = activeSessionId;
        boolean isInterrupt = isInterruptWireSequence(wireSeq);
        boolean sentResize = recalculateViewportAndArbitrate(true, false);
        jumpToBottomDeterministically();
        long minDelayMs = (!isInterrupt && sentResize) ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        enqueueOrderedSessionInput(sid, wireSeq, minDelayMs, isInterrupt);
    }

    private void recallCommandHistory(int delta) {
        if (rawInputMode) {
            dispatchRawWireToPty(delta < 0 ? "\u001B[A" : "\u001B[B");
            return;
        }
        if (commandHistory.isEmpty()) {
            return;
        }
        if (historyCursor < 0 || historyCursor > commandHistory.size()) {
            historyCursor = commandHistory.size();
        }
        int next = historyCursor + delta;
        if (next < 0) {
            next = 0;
        } else if (next >= commandHistory.size()) {
            historyCursor = commandHistory.size();
            commandEditText.setText("");
            return;
        }
        historyCursor = next;
        String recalled = commandHistory.get(historyCursor);
        commandEditText.setText(recalled);
        commandEditText.setSelection(recalled.length());
    }

    // -------------------------------------------------------------------------
    // Viewport Refresh, Telemetry Subtitle & Per-Session BottomLockStateMachine
    // -------------------------------------------------------------------------

    private void refreshActiveSessionViewport(
            boolean forceDrawerUpdate, boolean forceViewportUpdate) {
        List<TerminalSessionModel> sessions = wsClient.snapshotSessions();
        tabCounterSquareText.setText(Integer.toString(sessions.size()));

        if (activeSessionId == null || wsClient.getSession(activeSessionId) == null) {
            activeSessionId = sessions.isEmpty() ? null : sessions.get(0).sessionId();
        }

        // Compute background unread tab activity & input-needed alert highlighting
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
        if (unreadTabDotView != null) {
            if (unreadTabDotBg != null) {
                ThemePalette dotPal = activePalette != null ? activePalette : ThemePalette.DARK;
                unreadTabDotBg.setColor(anyUnreadNeedsInput ? dotPal.amber : dotPal.accentCyan);
            }
            unreadTabDotView.setVisibility(
                    unreadSessionIds.isEmpty() ? View.GONE : View.VISIBLE);
        }
        if (tabBtnTouch != null) {
            int tabCount = sessions.size();
            String tabState =
                    tabCount
                            + (tabCount == 1 ? " tab" : " tabs")
                            + (unreadSessionIds.isEmpty() ? "" : ", unread activity");
            applyViewStateDescription(tabBtnTouch, tabState);
            tabBtnTouch.setContentDescription(
                    "Terminal session tabs ("
                            + tabState
                            + "). Tap to toggle drawer, long press for new terminal");
        }
        updateWatchBellUi();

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
                    sessions,
                    activeSessionId,
                    Collections.emptySet(),
                    SessionNameStore.loadAll(this));
        }

        TerminalSessionModel active = wsClient.getSession(activeSessionId);
        if (active == null) {
            lastRenderedSessionId = null;
            lastRenderedRevision = -1L;
            topSessionTitleView.setText("Chaos Terminal");
            if (topSessionStatePillView != null) {
                topSessionStatePillView.setVisibility(View.GONE);
                lastRenderedTopStatePill = null;
            }
            topSessionCwdView.setText(
                    deviceGuard.loadRogHost() + ":" + deviceGuard.loadRogPort());
            terminalAdapter.submitLines(null);
            syncJumpPillUi();
            updateZoomAndFitUi(null);
            if (wsClient.isAuthenticated()) {
                if (currentUiState != UiState.LOADING && currentUiState != UiState.OFFLINE) {
                    transitionToState(UiState.EMPTY);
                }
                persistWorkspaceSnapshotThrottled();
            }
            return;
        }

        if (!active.isReplayInProgress() && viewportMeasured) {
            if (active.sessionId().equals(pendingPostReplayMobileSyncSessionId)
                    && wsClient.isAuthenticated()) {
                pendingPostReplayMobileSyncSessionId = null;
                performMobilePtySync(active, true);
            } else {
                recalculateViewportAndArbitrate(false, false);
            }
        } else {
            updateZoomAndFitUi(active);
        }

        String conciseTitle =
                SessionNameStore.resolveDisplayName(this, active.sessionId(), active.displayTitle());
        if (!Objects.equals(conciseTitle, lastRenderedTitle)) {
            lastRenderedTitle = conciseTitle;
            topSessionTitleView.setText(conciseTitle);
        }

        updateTelemetrySubtitle(active);

        boolean invalidated = active.consumeCacheInvalidationPending();
        if (invalidated) {
            terminalAdapter.invalidateAllSpans();
        }

        long currentRev = active.buffer().outputRevision();
        boolean sameSession = active.sessionId().equals(lastRenderedSessionId);
        boolean activeChanged =
                forceViewportUpdate
                        || invalidated
                        || !sameSession
                        || currentRev != lastRenderedRevision;
        if (activeChanged) {
            lastRenderedSessionId = active.sessionId();
            lastRenderedRevision = currentRev;

            // ADV2-UX-03: Strict primary-screen committed line delta (0 on ?1049h alt-screen, reflow, and replay)
            int addedLines = sameSession ? active.consumeNewlyCommittedPrimaryLines() : 0;
            if (!sameSession) {
                active.consumeNewlyCommittedPrimaryLines();
            }
            boolean inAltScreen = active.buffer().isInAltScreen();
            List<StyledLine> snapshot = active.buffer().snapshotLines(true);
            terminalAdapter.submitLines(snapshot);

            BottomLockStateMachine lock = activeBottomLock();
            if (inAltScreen) {
                syncJumpPillUi();
            } else if (lock.shouldAutoFollow()) {
                if (!activeListTouchDown) {
                    if (forceViewportUpdate
                            || !sameSession
                            || lock.state()
                                    == BottomLockStateMachine.PinState.PROGRAMMATIC_JUMPING) {
                        jumpToBottomDeterministically();
                    } else {
                        followBottomIfPinned();
                    }
                }
            } else {
                if (addedLines > 0 && !forceViewportUpdate && !active.isReplayInProgress()) {
                    lock.onNewOutputLines(addedLines);
                }
                syncJumpPillUi();
            }
        }

        if (wsClient.isAuthenticated()) {
            transitionToState(
                    active.partialReplay() && !partialBannerDismissed
                            ? UiState.PARTIAL
                            : UiState.DEFAULT);
            persistWorkspaceSnapshotThrottled();
        }
    }

    private void updateTelemetrySubtitle(TerminalSessionModel active) {
        if (active == null) {
            return;
        }
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        boolean auth = wsClient != null && wsClient.isAuthenticated();
        long rttMs = wsClient != null ? wsClient.lastPingRttMs() : -1L;
        String lockAndRtt;
        int statusColor;
        if (auth) {
            if (rttMs > 0L) {
                lockAndRtt = "🔒 " + rttMs + "ms";
                statusColor =
                        rttMs < 80L
                                ? pal.emerald
                                : (rttMs <= 250L ? pal.amber : pal.red);
            } else {
                lockAndRtt = "🔒 TLSv1.3";
                statusColor = pal.emerald;
            }
        } else if (active.isCachedOfflineSnapshot()) {
            lockAndRtt = "📦 Cached";
            statusColor = pal.amber;
        } else {
            lockAndRtt = "⏳ Offline";
            statusColor = pal.red;
        }

        final String statePillText;
        final int pillTextColor;
        final int pillStrokeColor;
        final int pillFillColor;
        if (active.needsInput()) {
            statePillText = "🟡 Needs Input";
            pillTextColor = pal.amber;
            pillStrokeColor = pal.red;
            pillFillColor = pal.amberTint;
        } else if (active.isWorking()) {
            statePillText = "⚡ Running";
            pillTextColor = pal.accentCyan;
            pillStrokeColor = pal.accentCyan;
            pillFillColor = pal.rawCyanTint;
        } else if (active.isTaskFinished()) {
            statePillText = "✅ Turn Done";
            pillTextColor = pal.emerald;
            pillStrokeColor = pal.emerald;
            pillFillColor = pal.emeraldTint;
        } else if (!active.running()) {
            statePillText = "⏹ Exited";
            pillTextColor = pal.textMuted;
            pillStrokeColor = pal.divider;
            pillFillColor = pal.bgElevated;
        } else {
            statePillText = "○ Idle";
            pillTextColor = pal.textMuted;
            pillStrokeColor = pal.divider;
            pillFillColor = pal.bgElevated;
        }

        if (topSessionStatePillView != null && topSessionStatePillBg != null) {
            String pillKey = pal.isLight + "|" + statePillText;
            if (!Objects.equals(pillKey, lastRenderedTopStatePill)) {
                lastRenderedTopStatePill = pillKey;
                topSessionStatePillView.setText(statePillText);
                topSessionStatePillView.setTextColor(pillTextColor);
                topSessionStatePillBg.setColor(pillFillColor);
                topSessionStatePillBg.setStroke(dp(1), pillStrokeColor);
                topSessionStatePillView.setContentDescription("Session state: " + statePillText);
            }
            if (topSessionStatePillView.getVisibility() != View.VISIBLE) {
                topSessionStatePillView.setVisibility(View.VISIBLE);
            }
        }

        String shortCwd = shortenHomePath(active.cwd());
        String geom = active.buffer().cols() + "×" + active.buffer().rows();
        String exitSuffix =
                active.running() ? "" : (" (exit " + active.exitCode() + ")");
        String tail =
                " • " + shortCwd + " • " + geom + " • " + active.backend() + exitSuffix;
        String fullKey = pal.isLight + "|" + statusColor + "|" + lockAndRtt + tail;
        if (Objects.equals(fullKey, lastRenderedCwdMeta)) {
            return;
        }
        lastRenderedCwdMeta = fullKey;

        SpannableStringBuilder ssb = new SpannableStringBuilder();
        ssb.append(lockAndRtt);
        ssb.setSpan(
                new ForegroundColorSpan(statusColor),
                0,
                lockAndRtt.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        int tailStart = ssb.length();
        ssb.append(tail);
        ssb.setSpan(
                new ForegroundColorSpan(pal.textMuted),
                tailStart,
                ssb.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        topSessionCwdView.setText(new SpannedString(ssb), TextView.BufferType.NORMAL);
    }

    private static String shortenHomePath(String cwd) {
        if (cwd == null || cwd.isEmpty()) {
            return "~";
        }
        if (cwd.startsWith("/home/")) {
            int nextSlash = cwd.indexOf('/', 6);
            if (nextSlash < 0) {
                return "~";
            }
            return "~" + cwd.substring(nextSlash);
        }
        return cwd;
    }

    private boolean isListViewAtExactPixelBottom(AbsListView view) {
        if (view == null) {
            return true;
        }
        int totalCount = view.getCount();
        int childCount = view.getChildCount();
        int firstVisiblePos = view.getFirstVisiblePosition();
        int lastChildBottom =
                childCount > 0 ? view.getChildAt(childCount - 1).getBottom() : 0;
        int viewportBottom = view.getHeight() - view.getPaddingBottom();
        return BottomLockStateMachine.isAtExactPixelBottom(
                totalCount, firstVisiblePos, childCount, lastChildBottom, viewportBottom);
    }

    private void syncJumpPillUi() {
        if (jumpLatestButton == null) {
            return;
        }
        // ADV2-UX-03: Never show scroll-up unread pill over non-scrollable ?1049h alt-screen TUIs
        if (isActiveInAltScreen()) {
            jumpLatestButton.setVisibility(View.GONE);
            return;
        }
        BottomLockStateMachine lock = activeBottomLock();
        boolean visible = lock.isJumpPillVisible();
        jumpLatestButton.setVisibility(visible ? View.VISIBLE : View.GONE);
        if (visible) {
            String pillText = lock.formatJumpPillText();
            if (!Objects.equals(jumpLatestButton.getText().toString(), pillText)) {
                jumpLatestButton.setText(pillText);
            }
            int unread = lock.unreadLines();
            jumpLatestButton.setContentDescription(
                    unread > 0
                            ? ("Jump to bottom of terminal, " + unread + " new lines")
                            : "Jump to bottom of terminal");
        }
    }

    /**
     * Passive 60 Hz output auto-follow when already {@code PINNED_BOTTOM} with no finger down:
     * keeps the bottom row aligned without resetting a 350ms {@code PROGRAMMATIC_JUMPING} guard.
     */
    private void followBottomIfPinned() {
        if (isFinishing()
                || isDestroyed()
                || !activityStarted
                || terminalListView == null
                || !terminalListView.isAttachedToWindow()
                || terminalAdapter == null
                || activeListTouchDown
                || userGestureOrFlingActive
                || !activeBottomLock().shouldAutoFollow()) {
            followBottomLayoutRetries = 0;
            return;
        }
        if (terminalListView.isInLayout()) {
            if (followBottomLayoutRetries < MAX_SCROLL_LAYOUT_RETRIES) {
                followBottomLayoutRetries++;
                terminalListView.post(this::followBottomIfPinned);
            } else {
                followBottomLayoutRetries = 0;
            }
            return;
        }
        followBottomLayoutRetries = 0;
        int count = terminalAdapter.getCount();
        if (count <= 0) {
            return;
        }
        try {
            terminalListView.setSelectionFromTop(count - 1, -99999);
        } catch (RuntimeException ignored) {
        }
        if (passiveFollowScheduled) {
            return;
        }
        passiveFollowScheduled = true;
        terminalListView.postOnAnimation(() -> {
            passiveFollowScheduled = false;
            if (terminalListView == null
                    || terminalAdapter == null
                    || activeListTouchDown
                    || userGestureOrFlingActive
                    || !activeBottomLock().shouldAutoFollow()) {
                return;
            }
            int curCount = terminalAdapter.getCount();
            if (curCount <= 0) {
                return;
            }
            int lastIdx = curCount - 1;
            int cc = terminalListView.getChildCount();
            int lastVis = terminalListView.getFirstVisiblePosition() + cc - 1;
            if (cc > 0 && lastVis == lastIdx) {
                View lastChild = terminalListView.getChildAt(cc - 1);
                if (lastChild == null) {
                    return;
                }
                int viewportBottom =
                        terminalListView.getHeight() - terminalListView.getPaddingBottom();
                int slackPx = lastChild.getBottom() - viewportBottom;
                if (slackPx > BottomLockStateMachine.BOTTOM_LOCK_TOLERANCE_PX) {
                    int exactRelativeTop =
                            BottomLockStateMachine.computeExactRelativeTopOffset(
                                    terminalListView.getPaddingTop(),
                                    viewportBottom,
                                    lastChild.getHeight());
                    terminalListView.setSelectionFromTop(lastIdx, exactRelativeTop);
                }
            } else {
                terminalListView.setSelectionFromTop(lastIdx, -99999);
            }
        });
    }

    private void jumpToBottomDeterministically() {
        if (isFinishing()
                || isDestroyed()
                || terminalListView == null
                || !terminalListView.isAttachedToWindow()
                || terminalAdapter == null) {
            jumpBottomLayoutRetries = 0;
            return;
        }
        userGestureOrFlingActive = false;
        final BottomLockStateMachine lock = activeBottomLock();
        final String targetSid = activeSessionId;
        final long epoch = lock.beginProgrammaticJump();
        syncJumpPillUi();

        if (terminalListView.isInLayout()) {
            if (jumpBottomLayoutRetries < MAX_SCROLL_LAYOUT_RETRIES) {
                jumpBottomLayoutRetries++;
                terminalListView.post(this::jumpToBottomDeterministically);
            } else {
                jumpBottomLayoutRetries = 0;
            }
            return;
        }
        jumpBottomLayoutRetries = 0;
        // 1. Halt any active OverScroller fling velocity immediately!
        try {
            terminalListView.smoothScrollBy(0, 0);
        } catch (RuntimeException ignored) {
        }

        int count = terminalAdapter.getCount();
        if (count <= 0) {
            lock.onPostLayoutClampVerified(true);
            syncJumpPillUi();
            return;
        }

        // 2. Align final row bottom edge via ListView.fillSpecific + correctTooLow
        try {
            terminalListView.setSelectionFromTop(count - 1, -99999);
        } catch (RuntimeException ignored) {
        }

        // 3. Single-flight coalesced postOnAnimation clamp within <= 2px exact tolerance
        scheduleCoalescedBottomClamp(lock, targetSid, epoch);
    }

    private void scheduleCoalescedBottomClamp(
            final BottomLockStateMachine lock,
            final String targetSid,
            final long expectedEpoch) {
        if (jumpVerifyScheduled || terminalListView == null) {
            return;
        }
        jumpVerifyScheduled = true;
        terminalListView.postOnAnimation(() -> {
            jumpVerifyScheduled = false;
            if (terminalListView == null || terminalAdapter == null) {
                return;
            }
            if (!Objects.equals(targetSid, activeSessionId)
                    || expectedEpoch != lock.currentEpoch()
                    || !lock.shouldAutoFollow()) {
                syncJumpPillUi();
                return;
            }
            int count = terminalAdapter.getCount();
            if (count <= 0) {
                lock.onPostLayoutClampVerified(true);
                syncJumpPillUi();
                return;
            }
            int lastIndex = count - 1;
            int cc = terminalListView.getChildCount();
            int lastVis = terminalListView.getFirstVisiblePosition() + cc - 1;
            if (cc > 0 && lastVis == lastIndex) {
                View lastChild = terminalListView.getChildAt(cc - 1);
                if (lastChild == null) {
                    return;
                }
                int viewportBottom =
                        terminalListView.getHeight() - terminalListView.getPaddingBottom();
                int slackPx = lastChild.getBottom() - viewportBottom;
                if (slackPx > BottomLockStateMachine.BOTTOM_LOCK_TOLERANCE_PX) {
                    int exactRelativeTop =
                            BottomLockStateMachine.computeExactRelativeTopOffset(
                                    terminalListView.getPaddingTop(),
                                    viewportBottom,
                                    lastChild.getHeight());
                    terminalListView.setSelectionFromTop(lastIndex, exactRelativeTop);
                }
            } else {
                terminalListView.setSelectionFromTop(lastIndex, -99999);
            }

            boolean atBottom = isListViewAtExactPixelBottom(terminalListView);
            lock.onPostLayoutClampVerified(atBottom);
            syncJumpPillUi();
            if (!atBottom
                    && lock.state() == BottomLockStateMachine.PinState.PROGRAMMATIC_JUMPING
                    && expectedEpoch == lock.currentEpoch()) {
                scheduleCoalescedBottomClamp(lock, targetSid, expectedEpoch);
            }
        });
    }

    // -------------------------------------------------------------------------
    // VerticalTabDrawerView.Callback Implementation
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
            showRenameChatDialog(session);
        }
    }

    @Override
    public void onSelectSession(String sessionId) {
        if (sessionId != null && watchController != null) {
            watchController.dismissAlertForSession(sessionId);
        }
        if (sessionId != null && sessionId.equals(foregroundAlertTargetSessionId)) {
            dismissForegroundAlertHudChip();
        }
        if (sessionId != null) {
            alertedUnreadSessionIds.remove(sessionId);
        }
        if (sessionId == null || sessionId.equals(activeSessionId)) {
            return;
        }
        modMachine.clearLatchedOnly();
        dismissCommandEchoChipImmediate();
        pendingPostReplayMobileSyncSessionId = null;

        String released = resizeArbitrator.releaseOnTabSwitchIfNeeded(sessionId);
        if (released != null) {
            TerminalSessionModel prev = wsClient.getSession(released);
            if (prev != null) {
                prev.setMobilePtySynced(false);
                prev.restoreServerGeometryToDesktopBaseline();
            }
            wsClient.releaseSessionSizeConstraint(released);
            mobileSizedSessionId = null;
        }

        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        activeSessionId = sessionId;
        partialBannerDismissed = false;
        TerminalSessionModel selected = wsClient.getSession(sessionId);
        if (selected != null) {
            lastSeenRevisionBySession.put(sessionId, selected.buffer().outputRevision());
            if (selected.partialReplay()
                    && !selected.hasRequestedFullHistory()
                    && wsClient.isAuthenticated()) {
                wsClient.requestFullSessionAttach(sessionId);
            }
        }

        terminalAdapter.invalidateAllSpans();
        recalculateViewportAndArbitrate(false, false);
        refreshActiveSessionViewport(true, true);
        if (activeBottomLock().shouldAutoFollow()) {
            jumpToBottomDeterministically();
        } else {
            syncJumpPillUi();
        }
        ensureEditorFocusedForModifierChord();
        if (diskCache != null) {
            diskCache.savePrefsAsync(currentWorkspacePrefs());
        }
    }

    @Override
    public void onToggleSpawnMode() {
        headedSpawnMode = !headedSpawnMode;
        deviceGuard.saveDefaultHeadedMode(headedSpawnMode);
        syncSpawnModeUi();
        Toast.makeText(
                        this,
                        headedSpawnMode
                                ? "Default set to Headed (opens GUI terminal window on ROG)"
                                : "Default set to Headless (runs silently in background)",
                        Toast.LENGTH_SHORT)
                .show();
    }

    private void syncSpawnModeUi() {
        String label =
                headedSpawnMode
                        ? "🖥 Mode: Headed (ROG Window)"
                        : "👻 Mode: Headless (Background)";
        if (emptySpawnModeChip != null) {
            emptySpawnModeChip.setText(label);
            emptySpawnModeChip.setTextColor(headedSpawnMode ? COLOR_ELECTRIC_CYAN : COLOR_MUTED);
        }
        if (verticalTabDrawer != null) {
            verticalTabDrawer.updateSpawnModeLabel(headedSpawnMode);
        }
    }

    @Override
    public void onQuickNewTerminal() {
        int nextIdx = wsClient.snapshotSessions().size() + 1;
        int spawnCols = viewportMeasured ? basePhoneCols : 80;
        int spawnRows = viewportMeasured ? basePhoneRows : 24;
        wsClient.startSession(
                "rog-" + nextIdx,
                "~",
                "/bin/bash",
                "tmux",
                headedSpawnMode,
                spawnCols,
                spawnRows);
    }

    @Override
    public void onCustomNewTerminalDialog() {
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20), dp(12), dp(20), dp(8));

        final EditText titleInput =
                createStyledEditText(
                        "Session title", "rog-" + (wsClient.snapshotSessions().size() + 1));
        final EditText cwdInput = createStyledEditText("Working directory", "~/projects");
        final EditText shellInput = createStyledEditText("Shell executable", "/bin/bash");
        final EditText modeInput =
                createStyledEditText(
                        "Mode (headed or headless)", headedSpawnMode ? "headed" : "headless");

        form.addView(titleInput);
        addTopMarginView(form, cwdInput, dp(8));
        addTopMarginView(form, shellInput, dp(8));
        addTopMarginView(form, modeInput, dp(8));

        AlertDialog dialog =
                newThemedAlertDialogBuilder()
                        .setTitle("Spawn Custom Chaos Session")
                        .setView(form)
                        .setPositiveButton("Spawn", (d, which) -> {
                            String modeRaw =
                                    modeInput
                                            .getText()
                                            .toString()
                                            .trim()
                                            .toLowerCase(Locale.ROOT);
                            boolean spawnHeaded = !modeRaw.startsWith("headless");
                            int spawnCols = viewportMeasured ? basePhoneCols : 80;
                            int spawnRows = viewportMeasured ? basePhoneRows : 24;
                            wsClient.startSession(
                                    titleInput.getText().toString().trim(),
                                    cwdInput.getText().toString().trim(),
                                    shellInput.getText().toString().trim(),
                                    "tmux",
                                    spawnHeaded,
                                    spawnCols,
                                    spawnRows);
                            if (!verticalTabDrawer.isPinnedMode()) {
                                verticalTabDrawer.closeDrawer();
                            }
                        })
                        .setNegativeButton("Cancel", null)
                        .create();
        showTrackedDialog(dialog);
    }

    @Override
    public void onStopSessionRequested(final TerminalSessionModel session) {
        if (session == null) {
            return;
        }
        final String sid = session.sessionId();
        if (!session.running()) {
            cancelPendingSessionWireTasks(sid);
            wsClient.removeExitedSessionLocal(sid);
            persistWorkspaceSnapshotNow();
            return;
        }
        AlertDialog dialog =
                newThemedAlertDialogBuilder()
                        .setTitle("Stop " + session.title() + "?")
                        .setMessage(
                                "Session is currently running on ROG ("
                                        + session.backend()
                                        + " • "
                                        + session.cwd()
                                        + ").")
                        .setPositiveButton(
                                "Kill Terminal",
                                (d, w) -> {
                                    cancelPendingSessionWireTasks(sid);
                                    wsClient.stopSession(sid, true);
                                })
                        .setNeutralButton(
                                "Detach Only",
                                (d, w) -> {
                                    cancelPendingSessionWireTasks(sid);
                                    wsClient.stopSession(sid, false);
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        showTrackedDialog(dialog);
    }

    // -------------------------------------------------------------------------
    // MtlsWsClient.Listener Implementation (Main Thread)
    // -------------------------------------------------------------------------

    @Override
    public void onHandshaking(String host, int port) {
        loadingHandshakeEndpointText.setText(host + ":" + port + " (TLSv1.3 + SPKI Pin)");
        transitionToState(UiState.LOADING);
    }

    @Override
    public void onConnected(String host, int port, List<TerminalSessionModel> sessions) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        resizeArbitrator.reset();
        mobileSizedSessionId = null;
        for (int i = 0; i < sessions.size(); i++) {
            TerminalSessionModel s = sessions.get(i);
            s.setMobilePtySynced(false);
            lastSeenRevisionBySession.put(s.sessionId(), s.buffer().outputRevision());
        }
        errorBannerView.setVisibility(View.GONE);
        terminalAdapter.invalidateAllSpans();
        applyPendingDeepLinkIfAvailable();
        recalculateViewportAndArbitrate(false, false);
        refreshActiveSessionViewport(true, true);
        ensureEditorFocusedForModifierChord();
        if (terminalListView != null) {
            terminalListView.post(() -> {
                recalculateViewportAndArbitrate(false, false);
                refreshActiveSessionViewport(false, true);
            });
        }
        maybePromptPostNotificationsOnceOnFirstWorking();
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
            partialBannerDismissed = false;
            dismissCommandEchoChipImmediate();
        }
        recalculateViewportAndArbitrate(mobileSpawned, mobileSpawned);
        refreshActiveSessionViewport(true, mobileSpawned);
        if (mobileSpawned) {
            jumpToBottomDeterministically();
        }
        applyPendingDeepLinkIfAvailable();
        maybePromptPostNotificationsOnceOnFirstWorking();
        if (sessions.isEmpty() && wsClient.isAuthenticated()) {
            persistWorkspaceSnapshotNow();
        }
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
        boolean needsInput = "NEEDS_INPUT".equals(alert.alertKind());
        if (sid.equals(activeSessionId)) {
            // Looking directly at the active tab: zero OS heads-up self-spam, update subtitle & subtle tick
            refreshActiveSessionViewport(true, false);
            if (needsInput && rootInsetsContainer != null) {
                int hapticCode =
                        (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                                ? HapticFeedbackConstants.CONFIRM
                                : HapticFeedbackConstants.CLOCK_TICK;
                rootInsetsContainer.performHapticFeedback(hapticCode);
            }
            return;
        }

        // Alert occurred in a non-active background tab while app is open
        alertedUnreadSessionIds.add(sid);
        refreshActiveSessionViewport(true, false);
        showForegroundAlertHudChip(alert);
    }

    // -------------------------------------------------------------------------
    // Background Watch Bell, Deep-Link Fast-Path & POST_NOTIFICATIONS UX
    // -------------------------------------------------------------------------

    private String extractAndConsumeDeepLinkSessionId(Intent intent) {
        if (intent == null) {
            return null;
        }
        String raw = null;
        if (intent.hasExtra(TerminalWatchController.EXTRA_TARGET_SESSION_ID)) {
            raw = intent.getStringExtra(TerminalWatchController.EXTRA_TARGET_SESSION_ID);
            intent.removeExtra(TerminalWatchController.EXTRA_TARGET_SESSION_ID);
        } else if (TerminalWatchController.ACTION_OPEN_WATCHED_SESSION.equals(intent.getAction())) {
            Uri data = intent.getData();
            if (data != null
                    && "rogterm".equals(data.getScheme())
                    && "session".equals(data.getHost())) {
                String seg = data.getLastPathSegment();
                if (seg != null && !seg.trim().isEmpty()) {
                    raw = seg;
                }
            }
        }
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (watchController != null) {
            watchController.dismissAlertForSession(trimmed);
        }
        return trimmed;
    }

    private void applyPendingDeepLinkIfAvailable() {
        String targetSid = pendingDeepLinkSessionId;
        if (targetSid == null
                || targetSid.isEmpty()
                || wsClient == null
                || isFinishing()
                || isDestroyed()) {
            return;
        }
        if (wsClient.getSession(targetSid) != null) {
            if (wsClient.isAuthenticated()) {
                pendingDeepLinkSessionId = null;
            }
            selectOrRefocusSessionFromDeepLink(targetSid);
        } else if (wsClient.isAuthenticated() && !wsClient.snapshotSessions().isEmpty()) {
            pendingDeepLinkSessionId = null;
        }
    }

    private void selectOrRefocusSessionFromDeepLink(String sessionId) {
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
        if (sessionId.equals(foregroundAlertTargetSessionId)) {
            dismissForegroundAlertHudChip();
        }
        if (verticalTabDrawer != null
                && !verticalTabDrawer.isPinnedMode()
                && verticalTabDrawer.isDrawerOpen()) {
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
                        && wsClient.isAuthenticated()) {
                    wsClient.requestFullSessionAttach(sessionId);
                }
            }
            refreshActiveSessionViewport(true, true);
            if (diskCache != null) {
                diskCache.savePrefsAsync(currentWorkspacePrefs());
            }
        }
        if (terminalListView != null) {
            terminalListView.post(() -> {
                if (!isFinishing() && !isDestroyed()) {
                    jumpToBottomDeterministically();
                }
            });
        }
    }

    private void updateWatchBellUi() {
        if (watchBellTopBtn == null
                || watchBellIconView == null
                || watchBellPillBg == null
                || watchBellWorkingDotView == null
                || watchController == null) {
            return;
        }
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        float density = getResources().getDisplayMetrics().density;
        boolean enabled = notificationsEnabled && watchController.isNotificationsEnabled();
        boolean permitted = watchController.areNotificationsPermitted();
        boolean pinned = watchController.isWatchPinned();
        boolean autoEnabled = watchController.isAutoWatchEnabled();
        int workingCount = watchController.countWorkingSessions();

        if (!enabled || !permitted || (!autoEnabled && !pinned)) {
            watchBellIconView.setImageDrawable(
                    TerminalVectorIcons.createWatchBellDrawable(
                            density, pal.modOffBorder, false, true));
            watchBellPillBg.setColor(0x00000000);
            watchBellPillBg.setStroke(0, 0x00000000);
            watchBellWorkingDotView.setVisibility(View.GONE);
            applyViewStateDescription(watchBellTopBtn, "Off");
            watchBellTopBtn.setContentDescription(
                    !enabled
                            ? "Notifications: Off. Tap for watch settings"
                            : "Background watch: Off. Tap to pin, long press for watch settings");
        } else if (pinned) {
            watchBellIconView.setImageDrawable(
                    TerminalVectorIcons.createWatchBellDrawable(
                            density, pal.accentCyan, true, false));
            watchBellPillBg.setColor(pal.rawCyanTint);
            watchBellPillBg.setStroke(
                    Math.max(2, Math.round(1.5f * density)), pal.accentCyan);
            watchBellWorkingDotView.setVisibility(
                    workingCount > 0 ? View.VISIBLE : View.GONE);
            applyViewStateDescription(watchBellTopBtn, "Pinned 60m");
            watchBellTopBtn.setContentDescription(
                    "Background watch: Pinned for 60 minutes. Tap to unpin, long press for watch settings");
        } else if (workingCount > 0) {
            watchBellIconView.setImageDrawable(
                    TerminalVectorIcons.createWatchBellDrawable(
                            density, pal.textPrimary, false, false));
            watchBellPillBg.setColor(0x00000000);
            watchBellPillBg.setStroke(0, 0x00000000);
            watchBellWorkingDotView.setVisibility(View.VISIBLE);
            applyViewStateDescription(watchBellTopBtn, "Armed");
            watchBellTopBtn.setContentDescription(
                    "Background watch: Armed for active task. Tap to pin, long press for watch settings");
        } else {
            watchBellIconView.setImageDrawable(
                    TerminalVectorIcons.createWatchBellDrawable(
                            density, pal.textMuted, false, false));
            watchBellPillBg.setColor(0x00000000);
            watchBellPillBg.setStroke(0, 0x00000000);
            watchBellWorkingDotView.setVisibility(View.GONE);
            applyViewStateDescription(watchBellTopBtn, "Auto");
            watchBellTopBtn.setContentDescription(
                    "Background watch: Auto. Tap to pin, long press for watch settings");
        }
    }

    private void onWatchBellShortTap(View v) {
        if (watchController == null) {
            return;
        }
        if (!notificationsEnabled) {
            showWatchSettingsSheet();
            return;
        }
        watchController.refreshNotificationPermissionState();
        if (!watchController.hasPostNotificationsRuntimePermission()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                if (notifPromptShownOnce
                        && !shouldShowRequestPermissionRationale(
                                Manifest.permission.POST_NOTIFICATIONS)) {
                    showNotificationPermissionSettingsDialog();
                } else {
                    pendingPinAfterPermissionGrant = true;
                    notifPromptShownOnce = true;
                    persistWorkspacePrefsOnly();
                    requestPermissions(
                            new String[] {Manifest.permission.POST_NOTIFICATIONS},
                            REQ_POST_NOTIFICATIONS);
                }
            }
            return;
        }
        if (!watchController.areOsNotificationsEnabled()) {
            showNotificationPermissionSettingsDialog();
            return;
        }

        if (v != null) {
            v.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
        }
        if (!watchController.isAutoWatchEnabled() && !watchController.isWatchPinned()) {
            autoWatchEnabled = true;
            watchController.setAutoWatchEnabled(true);
            watchController.setWatchPinned(true);
            persistWorkspacePrefsOnly();
            updateWatchBellUi();
            showWatchStatusFeedback("🔔 Watch pinned (60m) — notifies on input or finish");
        } else if (!watchController.isWatchPinned()) {
            watchController.setWatchPinned(true);
            updateWatchBellUi();
            showWatchStatusFeedback(
                    "🔔 Watch pinned (60m) — safe to lock phone & start on ROG");
        } else {
            watchController.setWatchPinned(false);
            updateWatchBellUi();
            showWatchStatusFeedback("Background watch: Auto (active tasks only)");
        }
    }

    private void maybePromptPostNotificationsOnceOnFirstWorking() {
        if (watchController == null
                || !notificationsEnabled
                || !autoWatchEnabled
                || notifPromptShownOnce
                || currentUiState == UiState.PERMISSION_DENIED
                || currentUiState == UiState.UNAUTHENTICATED
                || currentUiState == UiState.LOADING
                || !hasWindowFocus()) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && !watchController.hasPostNotificationsRuntimePermission()
                && watchController.countWorkingSessions() > 0) {
            notifPromptShownOnce = true;
            persistWorkspacePrefsOnly();
            requestPermissions(
                    new String[] {Manifest.permission.POST_NOTIFICATIONS},
                    REQ_POST_NOTIFICATIONS);
        }
    }

    private void showWatchSettingsSheet() {
        if (watchController == null) {
            return;
        }
        watchController.refreshNotificationPermissionState();
        final Dialog sheet = new Dialog(this);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(20));
        card.setBackground(roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        TextView titleTv = new TextView(this);
        titleTv.setText("Chaos Term Background Watch & Alerts");
        titleTv.setTextColor(pal.textPrimary);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f);
        card.addView(titleTv);

        StringBuilder watchScope = new StringBuilder();
        if (wsClient != null) {
            List<TerminalSessionModel> allSessions = wsClient.snapshotSessions();
            List<String> workingNames = new ArrayList<>();
            for (int i = 0; i < allSessions.size(); i++) {
                TerminalSessionModel s = allSessions.get(i);
                if (s != null && s.isWorking()) {
                    workingNames.add(
                            SessionNameStore.resolveDisplayName(
                                    this, s.sessionId(), s.displayTitle()));
                }
            }
            if (!workingNames.isEmpty()) {
                watchScope.append("Working: ").append(TextUtils.join(", ", workingNames));
            } else if (activeSessionId != null) {
                TerminalSessionModel cur = wsClient.getSession(activeSessionId);
                if (cur != null) {
                    watchScope
                            .append("Active chat: ")
                            .append(
                                    SessionNameStore.resolveDisplayName(
                                            this, cur.sessionId(), cur.displayTitle()));
                }
            }
        }
        if (watchScope.length() > 0) {
            TextView scopeTv = new TextView(this);
            scopeTv.setText(watchScope.toString());
            scopeTv.setTextColor(pal.accentCyan);
            scopeTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            scopeTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            scopeTv.setSingleLine(true);
            scopeTv.setEllipsize(TextUtils.TruncateAt.END);
            addTopMarginView(card, scopeTv, dp(4));
        }

        TextView subTv = new TextView(this);
        subTv.setText(
                notificationsEnabled
                        ? "Zero stream bytes while backgrounded · auto-stops 3s after task alerts · 0% idle drain"
                        : "Notifications are OFF · background watch service & alerts are completely disabled");
        subTv.setTextColor(pal.textMuted);
        subTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        addTopMarginView(card, subTv, dp(4));

        LinearLayout rowsBox = new LinearLayout(this);
        rowsBox.setOrientation(LinearLayout.VERTICAL);
        addTopMarginView(card, rowsBox, dp(12));

        addContextSheetActionRow(
                rowsBox,
                notificationsEnabled
                        ? "🔔  Notifications: ON (Tap to Turn OFF)"
                        : "🔕  Notifications: OFF (Tap to Turn ON)",
                notificationsEnabled
                        ? "Stop watch service, cancel alerts & mute all task notifications"
                        : "Re-enable background watch & task completion notifications",
                () -> {
                    sheet.dismiss();
                    applyNotificationsEnabled(!notificationsEnabled, true);
                });

        View sp0 = new View(this);
        rowsBox.addView(sp0, new LinearLayout.LayoutParams(1, dp(8)));

        boolean pinned = watchController.isWatchPinned();
        addContextSheetActionRow(
                rowsBox,
                pinned
                        ? "🔔  Unpin 60-Min Watch (Return to Auto)"
                        : "🔔  Pin Watch Now (60 min — ROG Keyboard Start)",
                pinned
                        ? "Currently PINNED · auto-stops 3s after watched task alerts"
                        : "Arm background watch before starting a build or agent on ROG",
                () -> {
                    sheet.dismiss();
                    if (!pinned) {
                        if (!watchController.areNotificationsPermitted()) {
                            onWatchBellShortTap(watchBellTopBtn);
                            return;
                        }
                        autoWatchEnabled = true;
                        watchController.setAutoWatchEnabled(true);
                        watchController.setWatchPinned(true);
                        persistWorkspacePrefsOnly();
                        updateWatchBellUi();
                        showWatchStatusFeedback(
                                "🔔 Watch pinned (60m) — safe to lock phone & start on ROG");
                    } else {
                        watchController.setWatchPinned(false);
                        updateWatchBellUi();
                        showWatchStatusFeedback("Background watch: Auto (active tasks only)");
                    }
                });

        View sp1 = new View(this);
        rowsBox.addView(sp1, new LinearLayout.LayoutParams(1, dp(8)));

        addContextSheetActionRow(
                rowsBox,
                "⚡  Auto-Watch Running Tasks: " + (autoWatchEnabled ? "ON" : "OFF"),
                "Auto-watch active CLI/agent runs on Home/Lock; disconnect in 1.5s when idle",
                () -> {
                    sheet.dismiss();
                    autoWatchEnabled = !autoWatchEnabled;
                    watchController.setAutoWatchEnabled(autoWatchEnabled);
                    persistWorkspacePrefsOnly();
                    updateWatchBellUi();
                    showWatchStatusFeedback(
                            autoWatchEnabled
                                    ? "⚡ Auto-Watch enabled for active ROG tasks"
                                    : "Auto-Watch disabled");
                });

        View sp2 = new View(this);
        rowsBox.addView(sp2, new LinearLayout.LayoutParams(1, dp(8)));

        addContextSheetActionRow(
                rowsBox,
                "🔕  Turn Off Background Watch",
                "Disable auto-watch & unpin; always disconnect 1.5s after backgrounding",
                () -> {
                    sheet.dismiss();
                    autoWatchEnabled = false;
                    watchController.setAutoWatchEnabled(false);
                    watchController.setWatchPinned(false);
                    persistWorkspacePrefsOnly();
                    updateWatchBellUi();
                    showWatchStatusFeedback("🔕 Background watch turned off (0% background drain)");
                });

        View sp3 = new View(this);
        rowsBox.addView(sp3, new LinearLayout.LayoutParams(1, dp(8)));

        addContextSheetActionRow(
                rowsBox,
                "⚙  Notification Sound & Vibration Settings",
                "Configure Android notification channels for Input Needed & Task Finished",
                () -> {
                    sheet.dismiss();
                    openSystemAppNotificationSettings();
                });

        sheet.setContentView(wrapBottomSheetCardInScrollView(card));
        Window win = sheet.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.BOTTOM;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
        showTrackedDialog(sheet);
    }

    private void showNotificationPermissionSettingsDialog() {
        AlertDialog dialog =
                newThemedAlertDialogBuilder()
                        .setTitle("Enable Chaos Term Notifications")
                        .setMessage(
                                "Enable notifications to receive alerts when Claude, Codex, or Antigravity needs input or finishes.")
                        .setPositiveButton(
                                "Open Settings", (d, w) -> openSystemAppNotificationSettings())
                        .setNegativeButton("Not Now", null)
                        .create();
        showTrackedDialog(dialog);
    }

    private void openSystemAppNotificationSettings() {
        try {
            Intent intent = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS);
            intent.putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
            startActivity(intent);
        } catch (RuntimeException fallbackEx) {
            try {
                Intent details =
                        new Intent(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.fromParts("package", getPackageName(), null));
                startActivity(details);
            } catch (RuntimeException ignored) {
            }
        }
    }

    private void showForegroundAlertHudChip(MtlsWsClient.SessionAlertEvent alert) {
        if (foregroundAlertHudChip == null || foregroundAlertHudBg == null) {
            return;
        }
        foregroundAlertTargetSessionId = alert.sessionId();
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        boolean needsInput = "NEEDS_INPUT".equals(alert.alertKind());
        int accent = needsInput ? pal.amber : pal.emerald;
        int strokeAccent = needsInput ? pal.red : pal.emerald;
        String concise = SessionNameStore.resolveDisplayName(this, alert.sessionId(), alert.title());
        String prefix = needsInput ? "🟡 Input Needed: " : "✅ Turn Done: ";
        String text = prefix + concise + " · Tap to switch";

        foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
        foregroundAlertHudChip.setText(text);
        foregroundAlertHudChip.setTextColor(accent);
        foregroundAlertHudBg.setStroke(Math.max(2, dp(1)), strokeAccent);
        foregroundAlertHudBg.setColor(needsInput ? pal.amberTint : pal.emeraldTint);
        foregroundAlertHudChip.setContentDescription(text);
        foregroundAlertHudChip.setVisibility(View.VISIBLE);
        foregroundAlertHudChip.postDelayed(
                hideForegroundAlertHudRunnable, FOREGROUND_ALERT_HUD_AUTO_HIDE_MS);
    }

    private void dismissForegroundAlertHudChip() {
        foregroundAlertTargetSessionId = null;
        if (foregroundAlertHudChip != null) {
            foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
            foregroundAlertHudChip.setVisibility(View.GONE);
        }
    }

    private void showWatchStatusFeedback(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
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
        String formattedDelay = String.format(Locale.US, "%.1fs", nextDelayMs / 1000.0);
        offlineBannerText.setText(
                "Offline ("
                        + reason
                        + ") — reconnect #"
                        + attempt
                        + " in "
                        + formattedDelay);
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
        errorBannerText.setText("⚠ " + diagnosticMessage);
        transitionToState(UiState.ERROR);
    }

    @Override
    public void onSecurityAlert(String fatalSecurityMessage) {
        clearAllPendingSessionWireTasks();
        activeSessionId = null;
        pendingDeepLinkSessionId = null;
        alertedUnreadSessionIds.clear();
        unreadSessionIds.clear();
        lastSeenRevisionBySession.clear();
        dismissForegroundAlertHudChip();
        dismissCommandEchoChipImmediate();
        lastSnapshotSignature =
                computeWorkspaceSnapshotSignature(
                        Collections.emptyList(), currentWorkspacePrefs());
        updateWatchBellUi();
        permissionReasonView.setText(fatalSecurityMessage);
        permissionDiagCodeView.setText(
                "Diagnostic Hash: " + PhoneDeviceGuard.computeEnrollmentDiagnosticCode(this));
        transitionToState(UiState.PERMISSION_DENIED);
    }

    // -------------------------------------------------------------------------
    // Quantum Dark Context Sheet, Smart Token Extraction & Bracketed Paste Preview
    // -------------------------------------------------------------------------

    private void showQuantumContextSheet(final StyledLine line, final int anchorPosition) {
        final String rawLineText = line != null ? line.plainText() : "";
        final String trimmedLine = rawLineText.stripTrailing();
        final ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;

        final Dialog sheet = new Dialog(this);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(20));
        card.setBackground(roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        // Header Row
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(this);
        title.setText("TERMINAL CONTEXT & TOKENS");
        title.setTextColor(pal.textMuted);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setLetterSpacing(0.06f);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        header.addView(
                title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView closeBtn = createTopBarIconButton("✕", pal.textMuted, "Close context menu");
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        closeBtn.setOnClickListener(v -> sheet.dismiss());
        header.addView(closeBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));
        card.addView(header);

        // Section A: Smart Extracted Actionable Token Chips (📋 Copy & ⏎ Insert/Send)
        List<String> extractedTokens = TerminalKeyEncoder.extractActionableTokens(rawLineText);
        if (extractedTokens != null && !extractedTokens.isEmpty()) {
            TextView tokenSectionLabel = new TextView(this);
            tokenSectionLabel.setText("Detected Tokens");
            tokenSectionLabel.setTextColor(pal.accentCyan);
            tokenSectionLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            tokenSectionLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            addTopMarginView(card, tokenSectionLabel, dp(4));

            HorizontalScrollView tokenScroll = new HorizontalScrollView(this);
            tokenScroll.setHorizontalScrollBarEnabled(false);
            LinearLayout tokenRow = new LinearLayout(this);
            tokenRow.setOrientation(LinearLayout.HORIZONTAL);
            tokenRow.setGravity(Gravity.CENTER_VERTICAL);
            tokenRow.setPadding(0, dp(6), 0, dp(6));

            int limit = Math.min(extractedTokens.size(), 6);
            for (int i = 0; i < limit; i++) {
                final String tok = extractedTokens.get(i);
                String displayTok =
                        tok.length() > 22 ? (tok.substring(0, 19) + "…") : tok;

                TextView copyTokChip =
                        createToolbarKeyButton(
                                "📋 " + displayTok,
                                dp(64),
                                "Copy token " + tok);
                copyTokChip.setTextColor(pal.accentCyan);
                copyTokChip.setBackground(
                        roundedSurface(pal.bgElevated, dp(14), dp(1), pal.accentCyan));
                copyTokChip.setOnClickListener(v -> {
                    copyToClipboard("Chaos Term Token", tok);
                    sheet.dismiss();
                });
                addSpacedBarButton(tokenRow, copyTokChip);

                String actionVerb = rawInputMode ? "⏎ Send " : "⏎ Insert ";
                TextView sendTokChip =
                        createToolbarKeyButton(
                                actionVerb + displayTok,
                                dp(68),
                                (rawInputMode ? "Send token " : "Insert token ") + tok);
                sendTokChip.setTextColor(pal.textPrimary);
                sendTokChip.setBackground(
                        roundedSurface(pal.deepIonTint, dp(14), dp(1), pal.accentBlue));
                sendTokChip.setOnClickListener(v -> {
                    sheet.dismiss();
                    insertOrSendToken(tok);
                });
                addSpacedBarButton(tokenRow, sendTokChip);
            }
            tokenScroll.addView(tokenRow);
            card.addView(tokenScroll);
        }

        // Section B: Full-width >= 48dp Copy & Paste Actions
        addContextSheetActionRow(
                card,
                "✂️  Copy Multiple Lines (Unbroken)",
                "Select line range & join without inserting line breaks",
                () -> {
                    sheet.dismiss();
                    showMultiLineCopySheet(anchorPosition);
                });

        addContextSheetActionRow(
                card,
                "📋  Copy Selected Line",
                trimmedLine.isEmpty() ? "(empty line)" : trimmedLine,
                () -> {
                    copyToClipboard("Chaos Term Line", trimmedLine);
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                "🖥  Copy Visible Screen",
                "Current visible terminal viewport rows",
                () -> {
                    copyToClipboard("Chaos Term Screen", snapshotVisibleScreenText());
                    sheet.dismiss();
                });

        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        int totalLines = terminalAdapter != null ? terminalAdapter.getCount() : 0;
        addContextSheetActionRow(
                card,
                "📜  Copy Full Scrollback (" + totalLines + " lines)",
                "Entire local ANSI ring buffer plain text",
                () -> {
                    if (active != null) {
                        copyToClipboard(
                                "Chaos Term Transcript",
                                active.buffer().snapshotPlainText());
                    }
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                "📥  Paste to Terminal",
                shouldUseBracketedPasteForSession(active, true)
                        ? "Bracketed paste (?2004h) active • preview & submit guard"
                        : "Multi-line & destructive command preview guard",
                () -> {
                    sheet.dismiss();
                    handlePasteToTerminalRequest(readPrimaryClipboardText());
                });

        sheet.setContentView(wrapBottomSheetCardInScrollView(card));
        Window win = sheet.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.BOTTOM;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
        showTrackedDialog(sheet);
    }

    private void addContextSheetActionRow(
            LinearLayout parent, String primaryLabel, String subLabel, Runnable onClick) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(52));
        row.setPadding(dp(14), dp(8), dp(14), dp(8));
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        row.setBackground(roundedSurface(pal.bgElevated, dp(14), dp(1), pal.border));
        row.setContentDescription(primaryLabel);
        row.setOnClickListener(v -> onClick.run());

        TextView mainTv = new TextView(this);
        mainTv.setText(primaryLabel);
        mainTv.setTextColor(pal.textPrimary);
        mainTv.setTypeface(Typeface.DEFAULT_BOLD);
        mainTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        mainTv.setSingleLine(true);
        mainTv.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(mainTv);

        if (subLabel != null && !subLabel.isEmpty()) {
            TextView subTv = new TextView(this);
            subTv.setText(subLabel);
            subTv.setTextColor(pal.textMuted);
            subTv.setTypeface(Typeface.MONOSPACE);
            subTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            subTv.setSingleLine(true);
            subTv.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(subTv);
        }

        addTopMarginView(parent, row, dp(8));
    }

    private String snapshotVisibleScreenText() {
        if (terminalListView == null || terminalAdapter == null || terminalAdapter.getCount() == 0) {
            return "";
        }
        int first = Math.max(0, terminalListView.getFirstVisiblePosition());
        int last =
                Math.min(
                        terminalAdapter.getCount() - 1,
                        terminalListView.getLastVisiblePosition());
        if (last < first) {
            last = terminalAdapter.getCount() - 1;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = first; i <= last; i++) {
            StyledLine item = terminalAdapter.getItem(i);
            if (item != null) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(item.plainText().stripTrailing());
            }
        }
        return sb.toString();
    }

    private void insertOrSendToken(String token) {
        if (token == null || token.isEmpty()) {
            return;
        }
        if (rawInputMode) {
            dispatchRawWireToPty(TerminalKeyEncoder.encodePaste(token, activeBracketedPaste()));
        } else {
            insertTextIntoLineComposer(token);
            focusAndShowSoftKeyboard();
        }
    }

    private void insertTextIntoLineComposer(String text) {
        if (commandEditText == null || text == null) {
            return;
        }
        Editable ed = commandEditText.getText();
        if (ed == null) {
            commandEditText.setText(text);
            commandEditText.setSelection(text.length());
            return;
        }
        int start = Math.max(0, Selection.getSelectionStart(ed));
        int end = Math.max(start, Selection.getSelectionEnd(ed));
        ed.replace(start, end, text);
    }

    private String readPrimaryClipboardText() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null || !cm.hasPrimaryClip()) {
            return "";
        }
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() <= 0) {
            return "";
        }
        CharSequence text = clip.getItemAt(0).coerceToText(this);
        return text != null ? text.toString() : "";
    }

    private static boolean containsRiskyPastePattern(String text) {
        for (int i = 0, n = text.length(); i < n; i++) {
            char ch = text.charAt(i);
            if ((ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r')
                    || ch == 0x7F
                    || (ch >= 0x80 && ch <= 0x9F)) {
                return true;
            }
        }
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains("rm -rf")
                || lower.contains("sudo ")
                || lower.contains("mkfs")
                || lower.contains("dd if=");
    }

    private ScrollView wrapBottomSheetCardInScrollView(LinearLayout card) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(false);
        scroll.setVerticalScrollBarEnabled(true);
        scroll.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        scroll.addView(
                card,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        return scroll;
    }

    private void clearComposerDraftQuietlyIfPresent() {
        if (commandEditText == null) {
            return;
        }
        commandEditText.resetVirtualComposingState();
        commandEditText.clearPreArmComposingWord();
        Editable ed = commandEditText.getText();
        if (ed != null && ed.length() > 0) {
            suppressRawWatcher = true;
            BaseInputConnection.removeComposingSpans(ed);
            ed.clear();
            suppressRawWatcher = false;
        }
    }

    private void submitPasteAndEnterToPty(final String normalizedClip) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            onQuickNewTerminal();
            return;
        }
        final String sid = activeSessionId;
        String cleanText = TerminalKeyEncoder.sanitizePastePayload(normalizedClip);
        cleanText = cleanText.replace("\r\n", "\n").replace('\r', '\n');
        while (cleanText.endsWith("\n")) {
            cleanText = cleanText.substring(0, cleanText.length() - 1);
        }
        clearComposerDraftQuietlyIfPresent();
        if (cleanText.isEmpty()) {
            boolean sentResize = recalculateViewportAndArbitrate(true, false);
            enqueueOrderedSessionInput(
                    sid, "\r", sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L, false);
            jumpToBottomDeterministically();
            return;
        }

        recordCommandHistoryIfBounded(cleanText);
        showSessionScopedCommandEcho(cleanText);

        final boolean sentWireResize = recalculateViewportAndArbitrate(true, false);
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        final boolean useBp = shouldUseBracketedPasteForSession(activeSession, true);
        final String wirePayload = TerminalKeyEncoder.encodePaste(cleanText, useBp);
        jumpToBottomDeterministically();

        final int utf8Bytes = wirePayload.getBytes(StandardCharsets.UTF_8).length;
        final long submitCrDelayMs = computePostPayloadCrDelayMs(utf8Bytes);
        final long payloadDelayMs = sentWireResize ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        enqueueOrderedSessionInput(sid, wirePayload, payloadDelayMs, 0L, false);
        enqueueOrderedSessionInput(
                sid, "\r", payloadDelayMs + submitCrDelayMs, submitCrDelayMs, false);
    }

    private void handlePasteToTerminalRequest(final String clipText) {
        if (clipText == null || clipText.isEmpty()) {
            Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show();
            return;
        }
        boolean multiLineOrLargeOrRisky =
                clipText.indexOf('\n') >= 0
                        || clipText.indexOf('\r') >= 0
                        || clipText.length() > LARGE_PASTE_CHAR_THRESHOLD
                        || containsRiskyPastePattern(clipText);
        if (!multiLineOrLargeOrRisky) {
            if (rawInputMode) {
                TerminalSessionModel active =
                        wsClient != null ? wsClient.getSession(activeSessionId) : null;
                boolean bp =
                        shouldUseBracketedPasteForSession(
                                active, clipText.indexOf('\t') >= 0);
                dispatchRawWireToPty(TerminalKeyEncoder.encodePaste(clipText, bp));
            } else {
                insertTextIntoLineComposer(clipText);
            }
            return;
        }
        showPastePreviewSheet(clipText);
    }

    private void showPastePreviewSheet(final String clipText) {
        final Dialog previewDialog = new Dialog(this);
        previewDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(16), dp(18), dp(20));
        card.setBackground(roundedSurface(COLOR_CARBON, dp(20), dp(1), COLOR_ELECTRIC_CYAN));

        final String normalizedClip = clipText.replace("\r\n", "\n").replace('\r', '\n');
        int lineCount = Math.max(1, RawTerminalEditText.countLines(normalizedClip));
        int utf8Bytes = normalizedClip.getBytes(StandardCharsets.UTF_8).length;
        String sizeLabel =
                (utf8Bytes < 1024)
                        ? (utf8Bytes + " B")
                        : String.format(Locale.US, "%.1f KB", utf8Bytes / 1024.0);
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(activeSessionId) : null;
        final boolean bpActive = shouldUseBracketedPasteForSession(active, true);

        TextView header = new TextView(this);
        header.setText(
                "PASTE PREVIEW ("
                        + lineCount
                        + (lineCount == 1 ? " line • " : " lines • ")
                        + sizeLabel
                        + " • "
                        + (bpActive ? "Bracketed ?2004h)" : "Raw Stream)"));
        header.setTextColor(COLOR_ELECTRIC_CYAN);
        header.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        card.addView(header);

        TextView snippet = new TextView(this);
        int previewEnd = Math.min(600, normalizedClip.length());
        if (previewEnd < normalizedClip.length()
                && previewEnd > 0
                && Character.isHighSurrogate(normalizedClip.charAt(previewEnd - 1))
                && Character.isLowSurrogate(normalizedClip.charAt(previewEnd))) {
            previewEnd--;
        }
        String previewStr =
                normalizedClip.length() > previewEnd
                        ? (normalizedClip.substring(0, previewEnd) + "\n…")
                        : normalizedClip;
        snippet.setText(previewStr);
        snippet.setTextColor(COLOR_OPTICAL_WHITE);
        snippet.setTypeface(Typeface.MONOSPACE);
        snippet.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        int maxSnippetLines =
                (getResources().getConfiguration().screenHeightDp < 520) ? 5 : 8;
        snippet.setMaxLines(maxSnippetLines);
        snippet.setEllipsize(TextUtils.TruncateAt.END);
        snippet.setPadding(dp(12), dp(10), dp(12), dp(10));
        snippet.setBackground(roundedSurface(COLOR_ELEVATED, dp(12), dp(1), COLOR_BORDER));
        addTopMarginView(card, snippet, dp(10));

        TextView pasteAndSubmitBtn =
                createActionPillButton(
                        "Paste & Submit to PTY (⏎)",
                        COLOR_JUMP_PILL_FILL,
                        COLOR_OPTICAL_WHITE,
                        COLOR_ELECTRIC_CYAN);
        pasteAndSubmitBtn.setOnClickListener(v -> {
            previewDialog.dismiss();
            submitPasteAndEnterToPty(normalizedClip);
        });
        addTopMarginView(card, pasteAndSubmitBtn, dp(14));

        TextView pasteOnlyBtn =
                createActionPillButton(
                        "Paste Only (No Enter)",
                        COLOR_DEEP_ION_TINT,
                        COLOR_OPTICAL_WHITE,
                        COLOR_ION_BLUE);
        pasteOnlyBtn.setOnClickListener(v -> {
            previewDialog.dismiss();
            TerminalSessionModel cur =
                    wsClient != null ? wsClient.getSession(activeSessionId) : null;
            boolean useBp = shouldUseBracketedPasteForSession(cur, true);
            dispatchRawWireToPty(TerminalKeyEncoder.encodePaste(normalizedClip, useBp));
        });
        addTopMarginView(card, pasteOnlyBtn, dp(8));

        if (normalizedClip.length() <= LARGE_PASTE_CHAR_THRESHOLD) {
            TextView stageInComposerBtn =
                    createActionPillButton(
                            "Insert in Line Composer",
                            COLOR_ELEVATED,
                            COLOR_ELECTRIC_CYAN,
                            COLOR_BORDER);
            stageInComposerBtn.setOnClickListener(v -> {
                previewDialog.dismiss();
                if (rawInputMode) {
                    toggleRawInputMode();
                }
                String sanitized = TerminalKeyEncoder.sanitizePastePayload(normalizedClip);
                insertTextIntoLineComposer(sanitized);
                focusAndShowSoftKeyboard();
            });
            addTopMarginView(card, stageInComposerBtn, dp(8));
        }

        TextView cancelBtn =
                createActionPillButton(
                        "Cancel", COLOR_CARBON, COLOR_MUTED, COLOR_BORDER);
        cancelBtn.setOnClickListener(v -> previewDialog.dismiss());
        addTopMarginView(card, cancelBtn, dp(8));

        previewDialog.setContentView(wrapBottomSheetCardInScrollView(card));
        Window win = previewDialog.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.BOTTOM;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
        showTrackedDialog(previewDialog);
    }

    // -------------------------------------------------------------------------
    // Dialogs & UI Helpers
    // -------------------------------------------------------------------------

    private void showRenameChatDialog(final TerminalSessionModel session) {
        if (session == null || isFinishing() || isDestroyed()) {
            return;
        }
        final ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        final String sessionId = session.sessionId();
        final String defaultTitle =
                VerticalTabDrawerView.stripRedundantUuidSuffix(session.displayTitle());
        final String currentCustom = SessionNameStore.getCustomName(this, sessionId);
        final String initialText = (currentCustom != null && !currentCustom.isEmpty())
                ? currentCustom
                : defaultTitle;

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(6));

        TextView defaultMeta = new TextView(this);
        defaultMeta.setText("Default: " + defaultTitle);
        defaultMeta.setTextColor(pal.textMuted);
        defaultMeta.setTypeface(Typeface.MONOSPACE);
        defaultMeta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        defaultMeta.setSingleLine(true);
        defaultMeta.setEllipsize(TextUtils.TruncateAt.END);
        box.addView(defaultMeta);

        final EditText nameInput = createStyledEditText("Custom chat name", initialText);
        nameInput.setSingleLine(true);
        nameInput.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        nameInput.setSelection(0, nameInput.getText().length());
        addTopMarginView(box, nameInput, dp(10));

        AlertDialog dialog =
                newThemedAlertDialogBuilder()
                        .setTitle("Rename Chat")
                        .setView(box)
                        .setPositiveButton("Save", (d, w) -> {
                            String raw = nameInput.getText() != null
                                    ? nameInput.getText().toString()
                                    : "";
                            String sanitized = SessionNameStore.sanitizeName(raw);
                            if (sanitized == null || sanitized.equals(defaultTitle)) {
                                SessionNameStore.clearCustomName(this, sessionId);
                                Toast.makeText(
                                                this,
                                                "Chat name reset to default",
                                                Toast.LENGTH_SHORT)
                                        .show();
                            } else {
                                SessionNameStore.setCustomName(this, sessionId, sanitized);
                                Toast.makeText(
                                                this,
                                                "Renamed chat to \"" + sanitized + "\"",
                                                Toast.LENGTH_SHORT)
                                        .show();
                            }
                            lastRenderedTitle = null;
                            refreshActiveSessionViewport(true, true);
                            if (watchController != null && watchController.isBackgroundWatchActive()) {
                                watchController.updateWatchFgsStatus(
                                        watchController.countWorkingSessions(),
                                        watchController.isWatchPinned());
                            }
                        })
                        .setNeutralButton("Reset to Default", (d, w) -> {
                            SessionNameStore.clearCustomName(this, sessionId);
                            lastRenderedTitle = null;
                            refreshActiveSessionViewport(true, true);
                            if (watchController != null && watchController.isBackgroundWatchActive()) {
                                watchController.updateWatchFgsStatus(
                                        watchController.countWorkingSessions(),
                                        watchController.isWatchPinned());
                            }
                            Toast.makeText(
                                            this,
                                            "Chat name reset to \"" + defaultTitle + "\"",
                                            Toast.LENGTH_SHORT)
                                    .show();
                        })
                        .setNegativeButton("Cancel", null)
                        .create();
        showTrackedDialog(dialog);
    }

    private void showMultiLineCopySheet(final int anchorPosition) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        final TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        final List<StyledLine> snapshot =
                (active != null)
                        ? active.buffer().snapshotLines(true)
                        : Collections.emptyList();
        if (snapshot == null || snapshot.isEmpty()) {
            Toast.makeText(this, "No terminal lines to copy", Toast.LENGTH_SHORT).show();
            return;
        }
        final int totalCount = snapshot.size();
        final int termCols = (active != null && active.buffer().cols() > 0)
                ? active.buffer().cols()
                : 80;

        int initialAnchor = anchorPosition;
        if (initialAnchor < 0 || initialAnchor >= totalCount) {
            // Default to last non-empty line when opened from the top bar
            initialAnchor = totalCount - 1;
            for (int i = totalCount - 1; i >= 0; i--) {
                StyledLine sl = snapshot.get(i);
                if (sl != null && sl.plainText() != null && !sl.plainText().trim().isEmpty()) {
                    initialAnchor = i;
                    break;
                }
            }
        }
        int[] initialRange =
                TerminalLineCopyHelper.findWrappedBlockRange(snapshot, initialAnchor, termCols);
        final int[] range = new int[] {initialRange[0], initialRange[1]};
        final boolean[] stripAllBreaks = new boolean[] {true};

        final ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        final Dialog sheet = new Dialog(this);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(18));
        card.setBackground(roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        // Header Row
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView titleTv = new TextView(this);
        titleTv.setText("COPY MULTIPLE LINES");
        titleTv.setTextColor(pal.textPrimary);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setLetterSpacing(0.05f);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        header.addView(
                titleTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        final TextView countBadge = new TextView(this);
        countBadge.setTextColor(pal.accentCyan);
        countBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        countBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        countBadge.setPadding(dp(8), dp(3), dp(8), dp(3));
        countBadge.setBackground(roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        header.addView(
                countBadge,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView closeBtn = createTopBarIconButton("✕", pal.textMuted, "Close multi-line copy");
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        closeBtn.setOnClickListener(v -> sheet.dismiss());
        header.addView(closeBtn, new LinearLayout.LayoutParams(dp(40), dp(40)));
        card.addView(header);

        TextView hintTv = new TextView(this);
        hintTv.setText("Tap rows to expand/shrink range · long-press a row to re-anchor");
        hintTv.setTextColor(pal.textMuted);
        hintTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        addTopMarginView(card, hintTv, dp(2));

        // Compact Start / End Stepper & Visible Screen Quick Bar
        LinearLayout rangeControls = new LinearLayout(this);
        rangeControls.setOrientation(LinearLayout.HORIZONTAL);
        rangeControls.setGravity(Gravity.CENTER_VERTICAL);

        TextView startMinus = createToolbarKeyButton("▲", dp(36), "Expand start line up");
        final TextView rangeLabel = new TextView(this);
        rangeLabel.setTextColor(pal.textPrimary);
        rangeLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rangeLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        rangeLabel.setGravity(Gravity.CENTER);
        rangeLabel.setPadding(dp(6), 0, dp(6), 0);
        TextView endPlus = createToolbarKeyButton("▼", dp(36), "Expand end line down");
        TextView visibleBtn = createToolbarKeyButton("Visible", dp(62), "Select visible viewport lines");
        visibleBtn.setTextColor(pal.accentCyan);

        rangeControls.addView(startMinus);
        rangeControls.addView(
                rangeLabel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        rangeControls.addView(endPlus);
        LinearLayout.LayoutParams visLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        visLp.setMarginStart(dp(6));
        rangeControls.addView(visibleBtn, visLp);
        addTopMarginView(card, rangeControls, dp(8));

        // Scrollable Line Selection ListView
        final ListView pickerList = new ListView(this);
        pickerList.setDivider(new ColorDrawable(pal.divider));
        pickerList.setDividerHeight(Math.max(1, dp(1)));
        pickerList.setBackground(roundedSurface(pal.terminalBg, dp(12), dp(1), pal.border));
        pickerList.setPadding(dp(2), dp(2), dp(2), dp(2));
        pickerList.setClipToPadding(false);

        final BaseAdapter pickerAdapter =
                new BaseAdapter() {
                    @Override
                    public int getCount() {
                        return totalCount;
                    }

                    @Override
                    public Object getItem(int pos) {
                        return snapshot.get(pos);
                    }

                    @Override
                    public long getItemId(int pos) {
                        return pos;
                    }

                    @Override
                    public View getView(int pos, View convertView, ViewGroup parent) {
                        LinearLayout row;
                        TextView checkTv;
                        TextView lineNumTv;
                        TextView lineTextTv;
                        if (convertView instanceof LinearLayout) {
                            row = (LinearLayout) convertView;
                            checkTv = (TextView) row.getChildAt(0);
                            lineNumTv = (TextView) row.getChildAt(1);
                            lineTextTv = (TextView) row.getChildAt(2);
                        } else {
                            row = new LinearLayout(MainActivity.this);
                            row.setOrientation(LinearLayout.HORIZONTAL);
                            row.setGravity(Gravity.CENTER_VERTICAL);
                            row.setPadding(dp(8), dp(6), dp(8), dp(6));
                            row.setMinimumHeight(dp(34));

                            checkTv = new TextView(MainActivity.this);
                            checkTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
                            checkTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
                            checkTv.setPadding(0, 0, dp(6), 0);
                            row.addView(checkTv);

                            lineNumTv = new TextView(MainActivity.this);
                            lineNumTv.setTypeface(Typeface.MONOSPACE);
                            lineNumTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
                            lineNumTv.setPadding(0, 0, dp(8), 0);
                            row.addView(lineNumTv);

                            lineTextTv = new TextView(MainActivity.this);
                            lineTextTv.setTypeface(Typeface.MONOSPACE);
                            lineTextTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
                            lineTextTv.setSingleLine(true);
                            lineTextTv.setEllipsize(TextUtils.TruncateAt.END);
                            row.addView(
                                    lineTextTv,
                                    new LinearLayout.LayoutParams(
                                            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                        }
                        boolean selected = (pos >= range[0] && pos <= range[1]);
                        row.setBackgroundColor(selected ? pal.deepIonTint : 0x00000000);
                        checkTv.setText(selected ? "☑" : "☐");
                        checkTv.setTextColor(selected ? pal.accentCyan : pal.textMuted);
                        lineNumTv.setText(String.format(Locale.US, "%d", pos + 1));
                        lineNumTv.setTextColor(selected ? pal.accentCyan : pal.textMuted);
                        StyledLine sl = snapshot.get(pos);
                        String txt = (sl != null && sl.plainText() != null)
                                ? sl.plainText().stripTrailing()
                                : "";
                        lineTextTv.setText(txt.isEmpty() ? " " : txt);
                        lineTextTv.setTextColor(selected ? pal.textPrimary : pal.terminalFg);
                        return row;
                    }
                };
        pickerList.setAdapter(pickerAdapter);
        LinearLayout.LayoutParams listLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(200));
        listLp.topMargin = dp(8);
        card.addView(pickerList, listLp);

        // Toggle: Strip all line breaks (join unbroken)
        final TextView stripTogglePill = new TextView(this);
        stripTogglePill.setTypeface(Typeface.DEFAULT_BOLD);
        stripTogglePill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        stripTogglePill.setPadding(dp(12), dp(9), dp(12), dp(9));
        stripTogglePill.setMinimumHeight(dp(42));
        stripTogglePill.setGravity(Gravity.CENTER_VERTICAL);
        addTopMarginView(card, stripTogglePill, dp(10));

        // Live Preview Header & Box
        final TextView previewHeaderTv = new TextView(this);
        previewHeaderTv.setTextColor(pal.textMuted);
        previewHeaderTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        previewHeaderTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        addTopMarginView(card, previewHeaderTv, dp(8));

        ScrollView previewScroll = new ScrollView(this);
        previewScroll.setBackground(roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        final TextView previewTv = new TextView(this);
        previewTv.setTextColor(pal.textPrimary);
        previewTv.setTypeface(Typeface.MONOSPACE);
        previewTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        previewTv.setPadding(dp(10), dp(8), dp(10), dp(8));
        previewScroll.addView(
                previewTv,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams prevLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(72));
        prevLp.topMargin = dp(4);
        card.addView(previewScroll, prevLp);

        final Runnable refreshCopyUi = () -> {
            int selCount = Math.max(1, range[1] - range[0] + 1);
            countBadge.setText(selCount + (selCount == 1 ? " line" : " lines"));
            rangeLabel.setText(
                    "Lines " + (range[0] + 1) + " – " + (range[1] + 1) + " / " + totalCount);
            boolean strip = stripAllBreaks[0];
            stripTogglePill.setText(
                    strip
                            ? "☑  Strip all line breaks (join unbroken)"
                            : "☐  Strip all line breaks (smart soft-unwrap only)");
            stripTogglePill.setTextColor(strip ? pal.accentCyan : pal.textPrimary);
            stripTogglePill.setBackground(
                    roundedSurface(
                            strip ? pal.deepIonTint : pal.bgElevated,
                            dp(12),
                            dp(1),
                            strip ? pal.accentCyan : pal.border));

            TerminalLineCopyHelper.CopyMode mode =
                    strip
                            ? TerminalLineCopyHelper.CopyMode.STRIP_ALL_BREAKS
                            : TerminalLineCopyHelper.CopyMode.UNBROKEN_SMART;
            String joined =
                    TerminalLineCopyHelper.joinLines(snapshot, range[0], range[1], termCols, mode);
            int breaks = TerminalLineCopyHelper.countLineBreaks(joined);
            previewHeaderTv.setText(
                    "LIVE PREVIEW · "
                            + joined.length()
                            + " chars · "
                            + breaks
                            + (breaks == 1 ? " line break" : " line breaks"));
            previewTv.setText(joined.isEmpty() ? "(empty selection)" : joined);
            pickerAdapter.notifyDataSetChanged();
        };

        pickerList.setOnItemClickListener((parent, view, pos, id) -> {
            if (pos < range[0]) {
                range[0] = pos;
            } else if (pos > range[1]) {
                range[1] = pos;
            } else if (pos == range[0] && range[0] < range[1]) {
                range[0]++;
            } else if (pos == range[1] && range[1] > range[0]) {
                range[1]--;
            } else if (range[0] < range[1]) {
                int distStart = pos - range[0];
                int distEnd = range[1] - pos;
                if (distStart <= distEnd) {
                    range[0] = pos;
                } else {
                    range[1] = pos;
                }
            }
            refreshCopyUi.run();
        });

        pickerList.setOnItemLongClickListener((parent, view, pos, id) -> {
            if (view != null) {
                view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            }
            range[0] = pos;
            range[1] = pos;
            refreshCopyUi.run();
            return true;
        });

        startMinus.setOnClickListener(v -> {
            if (range[0] > 0) {
                range[0]--;
                refreshCopyUi.run();
                pickerList.smoothScrollToPosition(range[0]);
            }
        });
        endPlus.setOnClickListener(v -> {
            if (range[1] + 1 < totalCount) {
                range[1]++;
                refreshCopyUi.run();
                pickerList.smoothScrollToPosition(range[1]);
            }
        });
        visibleBtn.setOnClickListener(v -> {
            if (terminalListView != null) {
                int first = Math.max(0, Math.min(totalCount - 1, terminalListView.getFirstVisiblePosition()));
                int last = Math.max(first, Math.min(totalCount - 1, terminalListView.getLastVisiblePosition()));
                range[0] = first;
                range[1] = last;
                refreshCopyUi.run();
                pickerList.setSelection(range[0]);
            }
        });
        stripTogglePill.setOnClickListener(v -> {
            stripAllBreaks[0] = !stripAllBreaks[0];
            refreshCopyUi.run();
        });

        // Bottom Primary + Secondary Copy Buttons
        LinearLayout actionsRow = new LinearLayout(this);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        actionsRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView copyUnbrokenBtn = new TextView(this);
        copyUnbrokenBtn.setText("📋 Copy Unbroken");
        copyUnbrokenBtn.setTextColor(pal.jumpPillText);
        copyUnbrokenBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyUnbrokenBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        copyUnbrokenBtn.setGravity(Gravity.CENTER);
        copyUnbrokenBtn.setMinimumHeight(dp(46));
        copyUnbrokenBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        copyUnbrokenBtn.setBackground(
                roundedSurface(pal.jumpPillFill, dp(14), dp(1), pal.accentCyan));
        copyUnbrokenBtn.setOnClickListener(v -> {
            TerminalLineCopyHelper.CopyMode mode =
                    stripAllBreaks[0]
                            ? TerminalLineCopyHelper.CopyMode.STRIP_ALL_BREAKS
                            : TerminalLineCopyHelper.CopyMode.UNBROKEN_SMART;
            String out =
                    TerminalLineCopyHelper.joinLines(snapshot, range[0], range[1], termCols, mode);
            copyToClipboard("Chaos Term Unbroken Copy", out);
            sheet.dismiss();
        });

        TextView copyWithBreaksBtn = new TextView(this);
        copyWithBreaksBtn.setText("With Line Breaks");
        copyWithBreaksBtn.setTextColor(pal.textPrimary);
        copyWithBreaksBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyWithBreaksBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        copyWithBreaksBtn.setGravity(Gravity.CENTER);
        copyWithBreaksBtn.setMinimumHeight(dp(46));
        copyWithBreaksBtn.setPadding(dp(10), dp(10), dp(10), dp(10));
        copyWithBreaksBtn.setBackground(roundedSurface(pal.bgElevated, dp(14), dp(1), pal.border));
        copyWithBreaksBtn.setOnClickListener(v -> {
            String out =
                    TerminalLineCopyHelper.joinLines(
                            snapshot,
                            range[0],
                            range[1],
                            termCols,
                            TerminalLineCopyHelper.CopyMode.PRESERVE_LINE_BREAKS);
            copyToClipboard("Chaos Term Lines", out);
            sheet.dismiss();
        });

        LinearLayout.LayoutParams unbrokenLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f);
        actionsRow.addView(copyUnbrokenBtn, unbrokenLp);
        LinearLayout.LayoutParams breaksLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f);
        breaksLp.setMarginStart(dp(8));
        actionsRow.addView(copyWithBreaksBtn, breaksLp);
        addTopMarginView(card, actionsRow, dp(12));

        refreshCopyUi.run();
        pickerList.setSelection(Math.max(0, range[0] - 1));

        sheet.setContentView(wrapBottomSheetCardInScrollView(card));
        Window win = sheet.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.BOTTOM;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
        showTrackedDialog(sheet);
    }

    private void showConnectionSettingsDialog() {
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        GooglePkceAuthManager.AuthSession auth = authManager.loadSavedSession();
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(8));

        TextView accountLabel = new TextView(this);
        accountLabel.setText(
                auth != null ? ("Signed in: " + auth.email()) : "Not signed in");
        accountLabel.setTextColor(pal.accentCyan);
        accountLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        box.addView(accountLabel);

        final EditText hostField = createStyledEditText("ROG Host", deviceGuard.loadRogHost());
        final EditText portField =
                createStyledEditText("ROG Port", Integer.toString(deviceGuard.loadRogPort()));
        portField.setInputType(InputType.TYPE_CLASS_NUMBER);

        addTopMarginView(box, hostField, dp(10));
        addTopMarginView(box, portField, dp(8));

        // Appearance: System Default / Dark Mode / Light Mode selector
        TextView themeHeader = new TextView(this);
        themeHeader.setText("Appearance (" + themeMode.displayLabel() + ")");
        themeHeader.setTextColor(pal.textMuted);
        themeHeader.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        themeHeader.setTypeface(Typeface.DEFAULT_BOLD);
        addTopMarginView(box, themeHeader, dp(14));

        LinearLayout themeRow = new LinearLayout(this);
        themeRow.setOrientation(LinearLayout.HORIZONTAL);
        ThemePalette.ThemeMode[] modes =
                new ThemePalette.ThemeMode[] {
                    ThemePalette.ThemeMode.SYSTEM,
                    ThemePalette.ThemeMode.DARK,
                    ThemePalette.ThemeMode.LIGHT
                };
        String[] modeLabels = new String[] {"System", "Dark", "Light"};
        final TextView[] modeBtns = new TextView[modes.length];
        for (int i = 0; i < modes.length; i++) {
            final ThemePalette.ThemeMode targetMode = modes[i];
            TextView btn = new TextView(this);
            btn.setText(modeLabels[i]);
            btn.setGravity(Gravity.CENTER);
            btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            btn.setTypeface(Typeface.DEFAULT_BOLD);
            btn.setMinHeight(dp(40));
            btn.setPadding(dp(8), dp(8), dp(8), dp(8));
            boolean selected = (targetMode == themeMode);
            btn.setTextColor(selected ? pal.accentCyan : pal.textPrimary);
            btn.setBackground(
                    roundedSurface(
                            selected ? pal.deepIonTint : pal.bgElevated,
                            dp(10),
                            selected ? Math.max(2, dp(2)) : dp(1),
                            selected ? pal.accentCyan : pal.border));
            modeBtns[i] = btn;
            LinearLayout.LayoutParams btnLp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) {
                btnLp.setMarginStart(dp(6));
            }
            themeRow.addView(btn, btnLp);
        }
        for (int i = 0; i < modes.length; i++) {
            final ThemePalette.ThemeMode targetMode = modes[i];
            modeBtns[i].setOnClickListener(v -> {
                applyThemeMode(targetMode);
                ThemePalette updated = activePalette;
                themeHeader.setText("Appearance (" + themeMode.displayLabel() + ")");
                themeHeader.setTextColor(updated.textMuted);
                accountLabel.setTextColor(updated.accentCyan);
                for (int j = 0; j < modes.length; j++) {
                    boolean sel = (modes[j] == themeMode);
                    modeBtns[j].setTextColor(sel ? updated.accentCyan : updated.textPrimary);
                    modeBtns[j].setBackground(
                            roundedSurface(
                                    sel ? updated.deepIonTint : updated.bgElevated,
                                    dp(10),
                                    sel ? Math.max(2, dp(2)) : dp(1),
                                    sel ? updated.accentCyan : updated.border));
                }
            });
        }
        addTopMarginView(box, themeRow, dp(6));

        // Master Notifications Toggle (Persisted ON / OFF)
        final TextView notifToggleBtn = new TextView(this);
        notifToggleBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        notifToggleBtn.setTypeface(Typeface.DEFAULT_BOLD);
        notifToggleBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        Runnable refreshNotifBtn = () -> {
            ThemePalette cur = activePalette != null ? activePalette : ThemePalette.DARK;
            notifToggleBtn.setText(
                    notificationsEnabled
                            ? "🔔 Notifications: ON (Tap to Turn OFF)"
                            : "🔕 Notifications: OFF (All alerts muted)");
            notifToggleBtn.setTextColor(notificationsEnabled ? cur.emerald : cur.textMuted);
            notifToggleBtn.setBackground(
                    roundedSurface(
                            notificationsEnabled ? cur.emeraldTint : cur.bgElevated,
                            dp(10),
                            dp(1),
                            notificationsEnabled ? cur.emerald : cur.border));
        };
        refreshNotifBtn.run();
        notifToggleBtn.setOnClickListener(v -> {
            applyNotificationsEnabled(!notificationsEnabled, true);
            refreshNotifBtn.run();
        });
        addTopMarginView(box, notifToggleBtn, dp(12));

        TextView copyCrashBtn = new TextView(this);
        copyCrashBtn.setText("📋 Copy Crash & Exit Diagnostics");
        copyCrashBtn.setTextColor(pal.amber);
        copyCrashBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        copyCrashBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyCrashBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        copyCrashBtn.setBackground(roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        copyCrashBtn.setOnClickListener(v -> {
            String report = buildDiagnosticCrashReport();
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Chaos Term Diagnostics", report));
            }
            Toast.makeText(this, "Copied crash & OS exit diagnostics", Toast.LENGTH_SHORT).show();
        });
        addTopMarginView(box, copyCrashBtn, dp(10));

        AlertDialog dialog =
                newThemedAlertDialogBuilder()
                        .setTitle("Chaos Term mTLS 1.3 Endpoint & Identity")
                        .setView(box)
                        .setPositiveButton("Save & Reconnect", (d, w) -> {
                            saveEndpointFromInputs(hostField, portField);
                            transitionToState(UiState.LOADING);
                            wsClient.reconnectNow();
                        })
                        .setNeutralButton("Sign Out", (d, w) -> {
                            authManager.signOut();
                            activeSessionId = null;
                            pendingDeepLinkSessionId = null;
                            alertedUnreadSessionIds.clear();
                            unreadSessionIds.clear();
                            lastSeenRevisionBySession.clear();
                            dismissForegroundAlertHudChip();
                            if (watchController != null) {
                                watchController.onSignedOutOrLocked();
                            } else {
                                wsClient.disconnect();
                                wsClient.clearSessions();
                            }
                            lastSnapshotSignature =
                                    computeWorkspaceSnapshotSignature(
                                            Collections.emptyList(), currentWorkspacePrefs());
                            updateWatchBellUi();
                            evaluateIntegrityAndBoot(null);
                        })
                        .setNegativeButton("Close", null)
                        .create();
        showTrackedDialog(dialog);
    }

    private void showOneTimeSerialActivationDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(8));

        final EditText serialInput =
                createStyledEditText("Enter Phone Serial Number (Settings -> About)", "");
        box.addView(serialInput);

        AlertDialog dialog =
                newThemedAlertDialogBuilder()
                        .setTitle("Activate Hardware Keystore Seal")
                        .setMessage(
                                "Enter your enrolled Android device serial number once to seal this APK"
                                        + " inside the hardware StrongBox Keystore.")
                        .setView(box)
                        .setPositiveButton("Verify & Seal", (d, w) -> {
                            String serial =
                                    serialInput
                                            .getText()
                                            .toString()
                                            .trim()
                                            .toUpperCase(Locale.ROOT);
                            if (!serial.isEmpty()) {
                                deviceGuard.provisionPhoneSealToken(serial);
                                evaluateIntegrityAndBoot(getIntent());
                            }
                        })
                        .setNegativeButton("Cancel", null)
                        .create();
        showTrackedDialog(dialog);
    }

    private void showProvisioningDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(8));

        final EditText sealInput =
                createStyledEditText("Optional Hardware Phone Seal Token", "");
        final EditText p12Base64Input =
                createStyledEditText("Client PKCS#12 Base64 (optional)", "");
        final EditText p12PassInput =
                createStyledEditText("PKCS#12 Password", "");
        p12PassInput.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);

        box.addView(sealInput);
        addTopMarginView(box, p12Base64Input, dp(8));
        addTopMarginView(box, p12PassInput, dp(8));

        AlertDialog dialog =
                newThemedAlertDialogBuilder()
                        .setTitle("Keystore mTLS & Hardware Seal")
                        .setView(box)
                        .setPositiveButton("Seal in Keystore", (d, w) -> {
                            String seal = sealInput.getText().toString().trim();
                            if (!seal.isEmpty()) {
                                deviceGuard.provisionPhoneSealToken(seal);
                            }
                            String b64 = p12Base64Input.getText().toString().trim();
                            if (!b64.isEmpty()) {
                                try {
                                    byte[] rawP12 = Base64.decode(b64, Base64.DEFAULT);
                                    deviceGuard.saveProvisionedClientPkcs12(
                                            rawP12, p12PassInput.getText().toString());
                                    Toast.makeText(
                                                    this,
                                                    "Stored PKCS#12 identity in Hardware Keystore",
                                                    Toast.LENGTH_SHORT)
                                            .show();
                                } catch (IllegalArgumentException ex) {
                                    Toast.makeText(
                                                    this,
                                                    "Invalid PKCS#12 Base64",
                                                    Toast.LENGTH_LONG)
                                            .show();
                                }
                            }
                        })
                        .setNegativeButton("Cancel", null)
                        .create();
        showTrackedDialog(dialog);
    }


    private AlertDialog.Builder newThemedAlertDialogBuilder() {
        int themeResId =
                (activePalette != null && activePalette.isLight)
                        ? android.R.style.Theme_DeviceDefault_Light_Dialog_Alert
                        : android.R.style.Theme_DeviceDefault_Dialog_Alert;
        return new AlertDialog.Builder(this, themeResId);
    }

    private void applyNotificationsEnabled(boolean enabled, boolean showToast) {
        this.notificationsEnabled = enabled;
        ThemePalette.saveNotificationsEnabled(this, enabled);
        if (watchController != null) {
            watchController.setNotificationsEnabled(enabled);
        }
        if (!enabled) {
            dismissForegroundAlertHudChip();
            alertedUnreadSessionIds.clear();
        }
        updateWatchBellUi();
        if (showToast) {
            showWatchStatusFeedback(
                    enabled
                            ? "🔔 Notifications turned ON"
                            : "🔕 Notifications turned OFF — all background alerts stopped");
        }
    }

    private void applyThemeMode(ThemePalette.ThemeMode newMode) {
        if (newMode == null) {
            return;
        }
        this.themeMode = newMode;
        ThemePalette.saveThemeMode(this, newMode);
        this.activePalette = ThemePalette.resolve(this, newMode);
        applyThemeToAllViews();
    }

    private void applyThemeToAllViews() {
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        pal.applySystemBars(getWindow());

        if (rootInsetsContainer != null) {
            rootInsetsContainer.setBackgroundColor(pal.bgVoid);
        }
        if (permissionDeniedView != null) {
            permissionDeniedView.setBackgroundColor(pal.bgVoid);
        }
        if (unauthenticatedView != null) {
            unauthenticatedView.setBackgroundColor(pal.bgVoid);
        }
        if (workspaceOverlayRoot != null) {
            workspaceOverlayRoot.setBackgroundColor(pal.bgVoid);
        }
        if (mainTerminalColumn != null) {
            mainTerminalColumn.setBackgroundColor(pal.bgVoid);
        }
        if (topAppBarLayout != null) {
            topAppBarLayout.setBackgroundColor(pal.bgCarbon);
        }
        if (topBarBorderView != null) {
            topBarBorderView.setBackgroundColor(pal.divider);
        }
        if (tabCounterSquareText != null && tabCounterSquareBg != null) {
            tabCounterSquareText.setTextColor(pal.textPrimary);
            tabCounterSquareBg.setColor(pal.bgElevated);
            tabCounterSquareBg.setStroke(Math.max(2, dp(2)), pal.accentBlue);
        }
        if (unreadTabDotBg != null) {
            unreadTabDotBg.setColor(pal.accentCyan);
            unreadTabDotBg.setStroke(Math.max(1, dp(1)), pal.bgCarbon);
        }
        if (topSessionTitleView != null) {
            topSessionTitleView.setTextColor(pal.textPrimary);
        }
        if (topTitleRenameIconView != null) {
            topTitleRenameIconView.setImageDrawable(
                    TerminalVectorIcons.createEditPencilDrawable(
                            getResources().getDisplayMetrics().density, pal.textMuted));
        }
        if (topCopyBtn != null) {
            topCopyBtn.setTextColor(pal.textMuted);
        }
        lastRenderedCwdMeta = null;
        lastRenderedTopStatePill = null;
        if (topSessionCwdView != null) {
            topSessionCwdView.setTextColor(pal.textMuted);
        }
        if (wsClient != null && activeSessionId != null) {
            TerminalSessionModel curActive = wsClient.getSession(activeSessionId);
            if (curActive != null) {
                updateTelemetrySubtitle(curActive);
            }
        }
        if (topQuickAddBtn != null) {
            topQuickAddBtn.setTextColor(pal.accentCyan);
        }
        if (topSettingsBtn != null) {
            topSettingsBtn.setTextColor(pal.textMuted);
        }
        if (zoomControlBarScroll != null) {
            zoomControlBarScroll.setBackground(
                    roundedSurface(pal.bgCarbon, dp(12), dp(1), pal.border));
        }
        if (viewportFrame != null) {
            viewportFrame.setBackgroundColor(pal.terminalBg);
        }
        if (terminalListView != null) {
            terminalListView.setBackgroundColor(pal.terminalBg);
        }
        if (terminalAdapter != null) {
            terminalAdapter.setThemePalette(pal);
        }
        if (verticalTabDrawer != null) {
            verticalTabDrawer.applyTheme(pal);
        }
        if (composerDockLayout != null) {
            composerDockLayout.setBackgroundColor(pal.bgCarbon);
        }
        if (composerDockTopBorder != null) {
            composerDockTopBorder.setBackgroundColor(pal.divider);
        }
        restyleKeyStripContainer(primaryKeyStripRow, pal);
        if (specialKeysTrayScroll != null && specialKeysTrayScroll.getChildCount() > 0) {
            restyleKeyStripContainer(specialKeysTrayScroll.getChildAt(0), pal);
        }
        if (chatBubbleBg != null) {
            chatBubbleBg.setColor(pal.bgElevated);
            boolean focused = commandEditText != null && commandEditText.hasFocus();
            chatBubbleBg.setStroke(
                    focused ? Math.max(2, dp(2)) : dp(1),
                    focused ? (rawInputMode ? pal.accentCyan : pal.accentBlue) : pal.border);
        }
        if (inputModeToggleChip != null && inputModeToggleBg != null) {
            inputModeToggleChip.setTextColor(rawInputMode ? pal.accentCyan : pal.textPrimary);
            inputModeToggleBg.setColor(rawInputMode ? pal.rawCyanTint : pal.bgCarbon);
            inputModeToggleBg.setStroke(dp(1), rawInputMode ? pal.accentCyan : pal.border);
        }
        if (commandEditText != null) {
            commandEditText.setTextColor(pal.textPrimary);
            commandEditText.setHintTextColor(pal.textMuted);
        }
        if (lineHistoryBtn != null) {
            lineHistoryBtn.setTextColor(pal.textMuted);
        }
        if (sendButton != null) {
            float density = getResources().getDisplayMetrics().density;
            GradientDrawable sendCircle = new GradientDrawable();
            sendCircle.setShape(GradientDrawable.OVAL);
            sendCircle.setSize(dp(44), dp(44));
            sendCircle.setColor(pal.accentBlue);
            sendCircle.setStroke(dp(1), pal.accentCyan);
            sendButton.setBackground(new InsetDrawable(sendCircle, dp(2)));
            sendButton.setImageDrawable(
                    TerminalVectorIcons.createSendArrowDrawable(density, 0xFFFFFFFF));
        }
        if (jumpLatestButton != null) {
            jumpLatestButton.setTextColor(pal.jumpPillText);
            jumpLatestButton.setBackground(
                    roundedSurface(pal.jumpPillFill, dp(20), dp(1), pal.accentCyan));
        }
        if (armedChordHudRow != null) {
            armedChordHudRow.setBackground(
                    roundedSurface(pal.deepIonTint, dp(10), dp(1), pal.accentCyan));
        }
        if (armedChordHudLabel != null) {
            armedChordHudLabel.setTextColor(pal.accentCyan);
        }
        if (lastCommandEchoChip != null) {
            lastCommandEchoChip.setTextColor(pal.textPrimary);
            lastCommandEchoChip.setBackground(
                    roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        }
        if (emptySessionsCard != null) {
            emptySessionsCard.setBackground(
                    roundedSurface(pal.bgCarbon, dp(18), dp(1), pal.border));
        }
        if (loadingHandshakeCard != null) {
            loadingHandshakeCard.setBackground(
                    roundedSurface(pal.bgCarbon, dp(18), dp(1), pal.border));
        }
        if (loadingHandshakeEndpointText != null) {
            loadingHandshakeEndpointText.setTextColor(pal.textMuted);
        }
        updateWatchBellUi();
        updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
        onModifiersStateChanged(
                modMachine.stateOf(ModifierStateMachine.Modifier.CTRL),
                modMachine.stateOf(ModifierStateMachine.Modifier.ALT),
                modMachine.stateOf(ModifierStateMachine.Modifier.SHIFT));
    }

    private void restyleKeyStripContainer(View view, ThemePalette pal) {
        if (!(view instanceof ViewGroup group)) {
            return;
        }
        for (int i = 0; i < group.getChildCount(); i++) {
            View child = group.getChildAt(i);
            if (child == ctrlModBtn || child == altModBtn || child == shiftModBtn) {
                continue;
            }
            if (child instanceof TextView tv) {
                if (child == fnTrayToggleBtn && fnTrayToggleBg != null) {
                    tv.setTextColor(fnTrayExpanded ? pal.accentCyan : pal.textMuted);
                    fnTrayToggleBg.setColor(fnTrayExpanded ? pal.deepIonTint : pal.bgElevated);
                    fnTrayToggleBg.setStroke(dp(1), fnTrayExpanded ? pal.accentCyan : pal.border);
                } else {
                    tv.setTextColor(pal.textPrimary);
                    Drawable bg = tv.getBackground();
                    if (bg instanceof GradientDrawable gd) {
                        gd.setColor(pal.bgElevated);
                        gd.setStroke(dp(1), pal.border);
                    }
                }
            } else if (child instanceof ViewGroup nested) {
                restyleKeyStripContainer(nested, pal);
            }
        }
    }

    private void saveEndpointFromInputs(EditText hostField, EditText portField) {
        String host = hostField.getText().toString().trim();
        int port = lockConfig.defaultRogPort();
        try {
            int candidate = Integer.parseInt(portField.getText().toString().trim());
            if (candidate >= 1 && candidate <= 65535) {
                port = candidate;
            }
        } catch (NumberFormatException ignored) {
        }
        deviceGuard.saveConnectionEndpoint(
                host.isEmpty() ? lockConfig.defaultRogHost() : host, port);
    }

    private TextView createTopBarIconButton(String symbol, int color, String contentDesc) {
        TextView btn = new TextView(this);
        btn.setText(symbol);
        btn.setTextColor(color);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setMinWidth(dp(48));
        btn.setMinimumWidth(dp(48));
        btn.setMinHeight(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    private TextView createActionPillButton(
            String text, int fillArgb, int textArgb, int strokeArgb) {
        TextView btn = new TextView(this);
        btn.setText(text);
        btn.setTextColor(textArgb);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setEllipsize(TextUtils.TruncateAt.END);
        btn.setMinHeight(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setPadding(dp(18), dp(10), dp(18), dp(10));
        btn.setContentDescription(text);
        btn.setBackground(roundedSurface(fillArgb, dp(24), dp(1), strokeArgb));
        return btn;
    }

    private TextView createCompactBannerButton(String text, int fillArgb, int textArgb) {
        TextView btn = new TextView(this);
        btn.setText(text);
        btn.setTextColor(textArgb);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setMinHeight(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setMinWidth(dp(64));
        btn.setMinimumWidth(dp(64));
        btn.setPadding(dp(12), dp(6), dp(12), dp(6));
        btn.setContentDescription(text);
        btn.setBackground(roundedSurface(fillArgb, dp(12), dp(1), COLOR_BORDER));
        return btn;
    }

    private EditText createStyledEditText(String hint, String initialValue) {
        ThemePalette pal = activePalette != null ? activePalette : ThemePalette.DARK;
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setText(initialValue);
        et.setHintTextColor(pal.textMuted);
        et.setTextColor(pal.textPrimary);
        et.setTypeface(Typeface.MONOSPACE);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        et.setSingleLine(true);
        et.setMinHeight(dp(48));
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        et.setBackground(roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        return et;
    }

    private static void addTopMarginView(LinearLayout parent, View child, int topMarginPx) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = topMarginPx;
        parent.addView(child, lp);
    }

    private static GradientDrawable roundedSurface(
            int fillArgb, int radiusPx, int strokeWidthPx, int strokeArgb) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillArgb);
        gd.setCornerRadius(radiusPx);
        if (strokeWidthPx > 0) {
            gd.setStroke(strokeWidthPx, strokeArgb);
        }
        return gd;
    }

    private void copyToClipboard(String label, String value) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, value));
            Toast.makeText(this, "Copied to clipboard", Toast.LENGTH_SHORT).show();
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    // -------------------------------------------------------------------------
    // Stage 2: Dual-Mode (⚡ Raw & ⏎ Line) Soft-IME Chord & Paste Interceptor
    // -------------------------------------------------------------------------

    static final class RawTerminalEditText extends EditText {

        interface ImeInterceptorCallback {
            boolean isRawModeActive();

            ModifierStateMachine.Chord peekChord();

            ModifierStateMachine.Chord consumeChordForKeyDispatch();

            void clearLatchedModifiers();

            boolean isDecckm();

            boolean isBracketedPaste();

            int kittyFlags();

            void dispatchRawWire(String wireSeq);

            void onPasteRequest(String pasteText);

            void onLineSubmitAction();

            boolean onKeyEvent(KeyEvent event);
        }

        private final ImeInterceptorCallback imeCallback;
        private String preArmComposingWord = null;
        // ADV3-KEY-01: Promoted from anonymous InputConnectionWrapper so out-of-band toolbar keys,
        // hardware keys, tab switches, focus changes, and cursor taps deterministically clear state!
        private String virtualInterceptedComposing = null;
        private String lastShiftedComposingSource = null;
        private boolean inInternalImeDispatch = false;

        RawTerminalEditText(Context context, ImeInterceptorCallback imeCallback) {
            super(context);
            this.imeCallback = imeCallback;
        }

        void resetVirtualComposingState() {
            if (!inInternalImeDispatch) {
                virtualInterceptedComposing = null;
                lastShiftedComposingSource = null;
            }
        }

        @Override
        protected void onFocusChanged(
                boolean focused, int direction, android.graphics.Rect previouslyFocusedRect) {
            resetVirtualComposingState();
            super.onFocusChanged(focused, direction, previouslyFocusedRect);
        }

        @Override
        protected void onSelectionChanged(int selStart, int selEnd) {
            resetVirtualComposingState();
            super.onSelectionChanged(selStart, selEnd);
        }

        @Override
        public void setText(CharSequence text, BufferType type) {
            resetVirtualComposingState();
            super.setText(text, type);
        }

        static int countLines(CharSequence text) {
            if (text == null || text.length() == 0) {
                return 0;
            }
            int lines = 1;
            for (int i = 0, n = text.length(); i < n; i++) {
                char c = text.charAt(i);
                if (c == '\n') {
                    lines++;
                } else if (c == '\r') {
                    lines++;
                    if (i + 1 < n && text.charAt(i + 1) == '\n') {
                        i++;
                    }
                }
            }
            return lines;
        }

        private static String extractPlainClipboardText(Context ctx) {
            if (ctx == null) {
                return "";
            }
            ClipboardManager cm =
                    (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null || !cm.hasPrimaryClip()) {
                return "";
            }
            ClipData clip = cm.getPrimaryClip();
            if (clip == null || clip.getItemCount() <= 0) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            for (int i = 0, n = clip.getItemCount(); i < n; i++) {
                ClipData.Item item = clip.getItemAt(i);
                if (item == null) {
                    continue;
                }
                CharSequence coerced = item.coerceToText(ctx);
                if (coerced != null && coerced.length() > 0) {
                    if (sb.length() > 0) {
                        sb.append('\n');
                    }
                    sb.append(coerced.toString());
                }
            }
            return sb.toString();
        }

        @Override
        public boolean onTextContextMenuItem(int id) {
            if (id == android.R.id.paste || id == android.R.id.pasteAsPlainText) {
                resetVirtualComposingState();
                clearPreArmComposingWord();
                clearActiveComposingSpansInPlace();
                String plain = extractPlainClipboardText(getContext());
                if (plain.isEmpty()) {
                    if (imeCallback != null) {
                        imeCallback.onPasteRequest("");
                    }
                    return true;
                }
                if (imeCallback != null
                        && (imeCallback.isRawModeActive()
                                || plain.length() > LARGE_PASTE_CHAR_THRESHOLD
                                || countLines(plain) > LARGE_PASTE_LINE_THRESHOLD)) {
                    imeCallback.clearLatchedModifiers();
                    imeCallback.onPasteRequest(plain);
                    return true;
                }
                Editable ed = getEditableText();
                if (ed != null) {
                    int min = 0;
                    int max = ed.length();
                    if (isFocused()) {
                        int selStart = getSelectionStart();
                        int selEnd = getSelectionEnd();
                        min = Math.max(0, Math.min(selStart, selEnd));
                        max = Math.max(0, Math.max(selStart, selEnd));
                    }
                    Selection.setSelection(ed, max);
                    ed.replace(min, max, plain);
                } else {
                    setText(plain);
                    if (getText() != null) {
                        Selection.setSelection(getText(), getText().length());
                    }
                }
                return true;
            }
            return super.onTextContextMenuItem(id);
        }

        void capturePreArmComposingWord() {
            Editable ed = getEditableText();
            if (ed != null && ed.length() > 0) {
                int cs = BaseInputConnection.getComposingSpanStart(ed);
                int ce = BaseInputConnection.getComposingSpanEnd(ed);
                if (cs >= 0 && ce > cs && ce <= ed.length()) {
                    preArmComposingWord = ed.subSequence(cs, ce).toString();
                    return;
                }
            }
            preArmComposingWord = null;
        }

        void clearPreArmComposingWord() {
            preArmComposingWord = null;
        }

        private static boolean isRegionalIndicator(int cp) {
            return cp >= 0x1F1E6 && cp <= 0x1F1FF;
        }

        private static boolean isEmojiClusterContinuation(int cp) {
            if (cp == 0x200D
                    || cp == 0xFE0E
                    || cp == 0xFE0F
                    || cp == 0x20E3
                    || (cp >= 0x1F3FB && cp <= 0x1F3FF)
                    || (cp >= 0xE0020 && cp <= 0xE007F)) {
                return true;
            }
            int type = Character.getType(cp);
            return type == Character.NON_SPACING_MARK
                    || type == Character.ENCLOSING_MARK
                    || type == Character.COMBINING_SPACING_MARK;
        }

        private static boolean isEmojiBaseOrConstituent(int cp, boolean hasKeycapMark) {
            if (isEmojiClusterContinuation(cp)
                    || isRegionalIndicator(cp)
                    || (cp >= 0x1F000 && cp <= 0x1FAFF)
                    || (cp >= 0x203C && cp <= 0x3299)) {
                return true;
            }
            if (hasKeycapMark && (cp == '#' || cp == '*' || (cp >= '0' && cp <= '9'))) {
                return true;
            }
            int type = Character.getType(cp);
            return type == Character.OTHER_SYMBOL || type == Character.MODIFIER_SYMBOL;
        }

        /**
         * ADV2-KEY-05: Detects single-grapheme non-ASCII multi-codepoint emoji sequences (e.g.
         * skin-tone {@code 👍🏽}, VS-16 {@code ⚡️}, ZWJ {@code 👨‍💻}, regional flag {@code 🇪🇬},
         * keycap {@code 1️⃣}) of {@code <= 8} code points with zero whitespace or controls so
         * {@code ⚡ Raw} mode emits them directly without {@code \033[200~..\033[201~} paste wrap.
         */
        static boolean isSingleEmojiCluster(String text) {
            if (text == null || text.isEmpty()) {
                return false;
            }
            int len = text.length();
            int cpCount = Character.codePointCount(text, 0, len);
            if (cpCount < 2 || cpCount > 8) {
                return false;
            }
            boolean hasNonAscii = false;
            boolean hasKeycapMark = text.indexOf(0x20E3) >= 0;
            int idx = 0;
            int firstCp = -1;
            int prevCp = -1;
            for (int off = 0; off < len; ) {
                int cp = text.codePointAt(off);
                off += Character.charCount(cp);
                if (Character.isWhitespace(cp) || Character.isISOControl(cp)) {
                    return false;
                }
                if (cp > 0x7F) {
                    hasNonAscii = true;
                }
                if (!isEmojiBaseOrConstituent(cp, hasKeycapMark)) {
                    return false;
                }
                if (idx == 0) {
                    firstCp = cp;
                } else {
                    boolean glued =
                            isEmojiClusterContinuation(cp)
                                    || prevCp == 0x200D
                                    || (idx == 1
                                            && cpCount == 2
                                            && isRegionalIndicator(firstCp)
                                            && isRegionalIndicator(cp));
                    if (!glued) {
                        return false;
                    }
                }
                prevCp = cp;
                idx++;
            }
            return hasNonAscii;
        }

        /**
         * Exact common-prefix + common-suffix single-codepoint diff between {@code incoming} and
         * {@code base}. Never guesses trailing characters!
         */
        private static int matchSingleInsertedCodePoint(String incoming, String base) {
            if (incoming == null || base == null || incoming.length() <= base.length()) {
                return -1;
            }
            int baseLen = base.length();
            int inLen = incoming.length();
            int prefixChars = 0;
            while (prefixChars < baseLen
                    && prefixChars < inLen
                    && base.charAt(prefixChars) == incoming.charAt(prefixChars)) {
                prefixChars++;
            }
            if (prefixChars > 0
                    && prefixChars < inLen
                    && Character.isLowSurrogate(incoming.charAt(prefixChars))) {
                prefixChars--;
            }

            int maxSuffix = Math.min(baseLen - prefixChars, inLen - prefixChars);
            int suffixChars = 0;
            while (suffixChars < maxSuffix
                    && base.charAt(baseLen - 1 - suffixChars)
                            == incoming.charAt(inLen - 1 - suffixChars)) {
                suffixChars++;
            }
            int insertEnd = inLen - suffixChars;
            if (suffixChars > 0
                    && insertEnd > prefixChars
                    && insertEnd < inLen
                    && Character.isLowSurrogate(incoming.charAt(insertEnd))) {
                suffixChars--;
                insertEnd = inLen - suffixChars;
            }

            if (prefixChars + suffixChars == baseLen
                    && insertEnd > prefixChars
                    && Character.codePointCount(incoming, prefixChars, insertEnd) == 1) {
                return Character.codePointAt(incoming, prefixChars);
            }
            return -1;
        }

        private static String extractWordAroundCursor(Editable ed) {
            int len = ed.length();
            int cursor = Selection.getSelectionStart(ed);
            if (cursor < 0 || cursor > len || Selection.getSelectionEnd(ed) != cursor) {
                return null;
            }
            int ws = cursor;
            while (ws > 0 && !Character.isWhitespace(ed.charAt(ws - 1))) {
                ws--;
            }
            int we = cursor;
            while (we < len && !Character.isWhitespace(ed.charAt(we))) {
                we++;
            }
            return we > ws ? ed.subSequence(ws, we).toString() : null;
        }

        private int extractSingleNewlyTypedCodePoint(CharSequence incoming) {
            if (incoming == null || incoming.length() == 0) {
                return -1;
            }
            if (Character.codePointCount(incoming, 0, incoming.length()) == 1) {
                return Character.codePointAt(incoming, 0);
            }
            String inStr = incoming.toString();
            Editable ed = getEditableText();
            if (ed != null && ed.length() > 0) {
                int compStart = BaseInputConnection.getComposingSpanStart(ed);
                int compEnd = BaseInputConnection.getComposingSpanEnd(ed);
                if (compStart >= 0 && compEnd > compStart && compEnd <= ed.length()) {
                    String activeComp = ed.subSequence(compStart, compEnd).toString();
                    int cp = matchSingleInsertedCodePoint(inStr, activeComp);
                    if (cp >= 0) {
                        return cp;
                    }
                }
            }
            if (preArmComposingWord != null && !preArmComposingWord.isEmpty()) {
                int cp = matchSingleInsertedCodePoint(inStr, preArmComposingWord);
                if (cp >= 0) {
                    return cp;
                }
            }
            if (ed != null && ed.length() > 0) {
                String cursorWord = extractWordAroundCursor(ed);
                if (cursorWord != null) {
                    int cp = matchSingleInsertedCodePoint(inStr, cursorWord);
                    if (cp >= 0) {
                        return cp;
                    }
                }
                int cp = matchSingleInsertedCodePoint(inStr, ed.toString());
                if (cp >= 0) {
                    return cp;
                }
            }
            return -1;
        }

        private void clearActiveComposingSpansInPlace() {
            Editable ed = getEditableText();
            if (ed != null) {
                BaseInputConnection.removeComposingSpans(ed);
            }
        }

        private void dispatchSingleCodePointWithChord(int cp) {
            preArmComposingWord = null;
            clearActiveComposingSpansInPlace();
            ModifierStateMachine.Chord chord = imeCallback.consumeChordForKeyDispatch();
            String wire =
                    (cp == '\n' || cp == '\r')
                            ? TerminalKeyEncoder.encodeSpecialKey(
                                    SpecialKey.ENTER,
                                    chord,
                                    imeCallback.isDecckm(),
                                    imeCallback.kittyFlags())
                            : TerminalKeyEncoder.encodeCodePoint(
                                    cp, chord, imeCallback.kittyFlags());
            imeCallback.dispatchRawWire(wire);
        }

        @Override
        public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
            resetVirtualComposingState();
            InputConnection base = super.onCreateInputConnection(outAttrs);
            if (outAttrs != null) {
                outAttrs.imeOptions |=
                        EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_FLAG_NO_FULLSCREEN;
            }
            if (base == null) {
                return null;
            }
            return new InputConnectionWrapper(base, true) {
                @Override
                public boolean commitText(CharSequence text, int newCursorPosition) {
                    inInternalImeDispatch = true;
                    try {
                        if (imeCallback == null || text == null || text.length() == 0) {
                            if (imeCallback != null
                                    && text != null
                                    && text.length() == 0
                                    && virtualInterceptedComposing != null
                                    && !virtualInterceptedComposing.isEmpty()) {
                                int remainingCps =
                                        Character.codePointCount(
                                                virtualInterceptedComposing,
                                                0,
                                                virtualInterceptedComposing.length());
                                virtualInterceptedComposing = null;
                                lastShiftedComposingSource = null;
                                if (imeCallback.isRawModeActive()
                                        || imeCallback.peekChord().ctrlOrAltActive()) {
                                    emitBackspaceBurstToPty(remainingCps);
                                    return true;
                                }
                            }
                            virtualInterceptedComposing = null;
                            lastShiftedComposingSource = null;
                            return super.commitText(text, newCursorPosition);
                        }
                        String textStr = text.toString();

                        if (virtualInterceptedComposing != null) {
                            String prevComposed = virtualInterceptedComposing;
                            virtualInterceptedComposing = null;
                            if (textStr.equals(prevComposed)) {
                                return true;
                            }
                            int tailCp = matchSingleInsertedCodePoint(textStr, prevComposed);
                            if (tailCp >= 0) {
                                ModifierStateMachine.Chord tailPeek = imeCallback.peekChord();
                                if (imeCallback.isRawModeActive() || tailPeek.ctrlOrAltActive()) {
                                    dispatchSingleCodePointWithChord(tailCp);
                                    return true;
                                }
                                if (tailPeek.shift()) {
                                    if (tailCp == '\n' || tailCp == '\r') {
                                        ModifierStateMachine.Chord chord =
                                                imeCallback.consumeChordForKeyDispatch();
                                        imeCallback.dispatchRawWire(
                                                TerminalKeyEncoder.encodeSpecialKey(
                                                        SpecialKey.ENTER,
                                                        chord,
                                                        imeCallback.isDecckm(),
                                                        imeCallback.kittyFlags()));
                                        return true;
                                    }
                                    int shiftedTail =
                                            TerminalKeyEncoder.applyUsQwertyShift(tailCp);
                                    preArmComposingWord = null;
                                    imeCallback.consumeChordForKeyDispatch();
                                    return super.commitText(
                                            new String(Character.toChars(shiftedTail)),
                                            newCursorPosition);
                                }
                                return super.commitText(
                                        new String(Character.toChars(tailCp)), newCursorPosition);
                            }
                        }

                        if (lastShiftedComposingSource != null) {
                            String prevShifted = lastShiftedComposingSource;
                            lastShiftedComposingSource = null;
                            if (textStr.equals(prevShifted)) {
                                return true;
                            }
                            int tailCp = matchSingleInsertedCodePoint(textStr, prevShifted);
                            if (tailCp >= 0) {
                                ModifierStateMachine.Chord tailPeek = imeCallback.peekChord();
                                if (!imeCallback.isRawModeActive() && tailPeek.shift()) {
                                    if (tailCp == '\n' || tailCp == '\r') {
                                        ModifierStateMachine.Chord chord =
                                                imeCallback.consumeChordForKeyDispatch();
                                        imeCallback.dispatchRawWire(
                                                TerminalKeyEncoder.encodeSpecialKey(
                                                        SpecialKey.ENTER,
                                                        chord,
                                                        imeCallback.isDecckm(),
                                                        imeCallback.kittyFlags()));
                                        return true;
                                    }
                                    int shiftedTail =
                                            TerminalKeyEncoder.applyUsQwertyShift(tailCp);
                                    preArmComposingWord = null;
                                    imeCallback.consumeChordForKeyDispatch();
                                    return super.commitText(
                                            new String(Character.toChars(shiftedTail)),
                                            newCursorPosition);
                                }
                                return super.commitText(
                                        new String(Character.toChars(tailCp)), newCursorPosition);
                            }
                        }

                        ModifierStateMachine.Chord peek = imeCallback.peekChord();
                        boolean ptyBypass =
                                imeCallback.isRawModeActive() || peek.ctrlOrAltActive();
                        if (ptyBypass) {
                            int singleCp = extractSingleNewlyTypedCodePoint(text);
                            if (singleCp >= 0) {
                                dispatchSingleCodePointWithChord(singleCp);
                                return true;
                            }
                            if (imeCallback.isRawModeActive()
                                    && !peek.anyActive()
                                    && isSingleEmojiCluster(textStr)) {
                                preArmComposingWord = null;
                                clearActiveComposingSpansInPlace();
                                imeCallback.dispatchRawWire(textStr);
                                return true;
                            }
                            // ADV1-KEY-03 & ADV1-KEY-04: Multi-char paste (never fire bogus Ctrl+<lastChar>!)
                            preArmComposingWord = null;
                            clearActiveComposingSpansInPlace();
                            imeCallback.clearLatchedModifiers();
                            imeCallback.onPasteRequest(textStr);
                            return true;
                        }

                        if (textStr.length() > LARGE_PASTE_CHAR_THRESHOLD
                                || countLines(textStr) > LARGE_PASTE_LINE_THRESHOLD) {
                            virtualInterceptedComposing = null;
                            lastShiftedComposingSource = null;
                            preArmComposingWord = null;
                            clearActiveComposingSpansInPlace();
                            imeCallback.clearLatchedModifiers();
                            imeCallback.onPasteRequest(textStr);
                            return true;
                        }

                        // Dock Shift ONLY in ⏎ Line mode
                        if (peek.shift()) {
                            if ("\n".equals(textStr) || "\r".equals(textStr)) {
                                ModifierStateMachine.Chord chord =
                                        imeCallback.consumeChordForKeyDispatch();
                                imeCallback.dispatchRawWire(
                                        TerminalKeyEncoder.encodeSpecialKey(
                                                SpecialKey.ENTER,
                                                chord,
                                                imeCallback.isDecckm(),
                                                imeCallback.kittyFlags()));
                                return true;
                            }
                            int singleCp = extractSingleNewlyTypedCodePoint(text);
                            if (singleCp >= 0
                                    && Character.codePointCount(text, 0, text.length()) == 1) {
                                int shiftedCp = TerminalKeyEncoder.applyUsQwertyShift(singleCp);
                                preArmComposingWord = null;
                                imeCallback.consumeChordForKeyDispatch();
                                return super.commitText(
                                        new String(Character.toChars(shiftedCp)),
                                        newCursorPosition);
                            }
                        }

                        return super.commitText(text, newCursorPosition);
                    } finally {
                        inInternalImeDispatch = false;
                    }
                }

                @Override
                public boolean setComposingText(CharSequence text, int newCursorPosition) {
                    inInternalImeDispatch = true;
                    try {
                        if (imeCallback == null || text == null || text.length() == 0) {
                            if (imeCallback != null && text != null && text.length() == 0) {
                                if (virtualInterceptedComposing != null
                                        && !virtualInterceptedComposing.isEmpty()) {
                                    int remainingCps =
                                            Character.codePointCount(
                                                    virtualInterceptedComposing,
                                                    0,
                                                    virtualInterceptedComposing.length());
                                    virtualInterceptedComposing = null;
                                    lastShiftedComposingSource = null;
                                    if (imeCallback.isRawModeActive()
                                            || imeCallback.peekChord().ctrlOrAltActive()) {
                                        emitBackspaceBurstToPty(remainingCps);
                                        return true;
                                    }
                                }
                                if (lastShiftedComposingSource != null
                                        && !lastShiftedComposingSource.isEmpty()) {
                                    String prevShifted = lastShiftedComposingSource;
                                    lastShiftedComposingSource = null;
                                    if (!imeCallback.isRawModeActive()
                                            && imeCallback.peekChord().shift()) {
                                        int units = 0;
                                        for (int off = 0; off < prevShifted.length(); ) {
                                            int cp = prevShifted.codePointAt(off);
                                            off += Character.charCount(cp);
                                            units +=
                                                    Character.charCount(
                                                            TerminalKeyEncoder.applyUsQwertyShift(
                                                                    cp));
                                        }
                                        imeCallback.consumeChordForKeyDispatch();
                                        return super.deleteSurroundingText(units, 0);
                                    }
                                }
                            }
                            virtualInterceptedComposing = null;
                            lastShiftedComposingSource = null;
                            return super.setComposingText(text, newCursorPosition);
                        }
                        String textStr = text.toString();
                        ModifierStateMachine.Chord peek = imeCallback.peekChord();
                        boolean ptyBypass =
                                imeCallback.isRawModeActive() || peek.ctrlOrAltActive();
                        if (ptyBypass) {
                            lastShiftedComposingSource = null;
                            if (textStr.equals(virtualInterceptedComposing)) {
                                return true;
                            }
                            int cp;
                            if (virtualInterceptedComposing != null) {
                                cp =
                                        matchSingleInsertedCodePoint(
                                                textStr, virtualInterceptedComposing);
                                if (cp < 0
                                        && matchSingleInsertedCodePoint(
                                                        virtualInterceptedComposing, textStr)
                                                >= 0) {
                                    virtualInterceptedComposing = textStr;
                                    emitBackspaceBurstToPty(1);
                                    return true;
                                }
                            } else {
                                cp = matchSingleInsertedCodePoint(textStr, "");
                                if (cp < 0) {
                                    cp = extractSingleNewlyTypedCodePoint(text);
                                }
                            }
                            if (cp >= 0) {
                                virtualInterceptedComposing = textStr;
                                dispatchSingleCodePointWithChord(cp);
                                return true;
                            }
                            if (imeCallback.isRawModeActive()
                                    && !peek.anyActive()
                                    && isSingleEmojiCluster(textStr)) {
                                virtualInterceptedComposing = textStr;
                                preArmComposingWord = null;
                                clearActiveComposingSpansInPlace();
                                imeCallback.dispatchRawWire(textStr);
                                return true;
                            }
                            // Multi-char paste via setComposingText: disarm latched modifiers & route to paste handler
                            virtualInterceptedComposing = null;
                            preArmComposingWord = null;
                            clearActiveComposingSpansInPlace();
                            imeCallback.clearLatchedModifiers();
                            imeCallback.onPasteRequest(textStr);
                            return true;
                        }

                        virtualInterceptedComposing = null;
                        if (textStr.length() > LARGE_PASTE_CHAR_THRESHOLD
                                || countLines(textStr) > LARGE_PASTE_LINE_THRESHOLD) {
                            lastShiftedComposingSource = null;
                            preArmComposingWord = null;
                            clearActiveComposingSpansInPlace();
                            imeCallback.clearLatchedModifiers();
                            imeCallback.onPasteRequest(textStr);
                            return true;
                        }

                        // ADV3-KEY-01 (TC11C): Progressive diff & shrink support for Shift LOCKED / LATCHED in ⏎ Line mode!
                        if (!imeCallback.isRawModeActive() && peek.shift()) {
                            if (textStr.equals(lastShiftedComposingSource)) {
                                return true;
                            }
                            if (lastShiftedComposingSource != null) {
                                int addedCp =
                                        matchSingleInsertedCodePoint(
                                                textStr, lastShiftedComposingSource);
                                if (addedCp >= 0) {
                                    int shiftedCp =
                                            TerminalKeyEncoder.applyUsQwertyShift(addedCp);
                                    lastShiftedComposingSource = textStr;
                                    preArmComposingWord = null;
                                    imeCallback.consumeChordForKeyDispatch();
                                    return super.commitText(
                                            new String(Character.toChars(shiftedCp)),
                                            newCursorPosition);
                                }
                                int removedCp =
                                        matchSingleInsertedCodePoint(
                                                lastShiftedComposingSource, textStr);
                                if (removedCp >= 0) {
                                    int shiftedRemoved =
                                            TerminalKeyEncoder.applyUsQwertyShift(removedCp);
                                    lastShiftedComposingSource = textStr;
                                    imeCallback.consumeChordForKeyDispatch();
                                    return super.deleteSurroundingText(
                                            Character.charCount(shiftedRemoved), 0);
                                }
                            } else if (Character.codePointCount(text, 0, text.length()) == 1) {
                                int shiftedCp =
                                        TerminalKeyEncoder.applyUsQwertyShift(
                                                Character.codePointAt(text, 0));
                                lastShiftedComposingSource = textStr;
                                preArmComposingWord = null;
                                imeCallback.consumeChordForKeyDispatch();
                                return super.commitText(
                                        new String(Character.toChars(shiftedCp)),
                                        newCursorPosition);
                            }
                        }
                        lastShiftedComposingSource = null;

                        return super.setComposingText(text, newCursorPosition);
                    } finally {
                        inInternalImeDispatch = false;
                    }
                }

                @Override
                public boolean finishComposingText() {
                    virtualInterceptedComposing = null;
                    lastShiftedComposingSource = null;
                    return super.finishComposingText();
                }

                @Override
                public boolean deleteSurroundingText(int beforeLength, int afterLength) {
                    inInternalImeDispatch = true;
                    try {
                        if (imeCallback != null && beforeLength > 0) {
                            virtualInterceptedComposing = null;
                            lastShiftedComposingSource = null;
                            ModifierStateMachine.Chord peek = imeCallback.peekChord();
                            Editable ed = getText();
                            boolean emptyDraft = ed == null || ed.length() == 0;
                            if (imeCallback.isRawModeActive()
                                    || peek.ctrlOrAltActive()
                                    || (peek.shift() && emptyDraft)) {
                                // ADV2-KEY-05: deleteSurroundingText uses UTF-16 code units; treat
                                // surrogate-pair beforeLength == 2 on empty buffer as 1 code-point backspace!
                                int cpBackspaces;
                                if (!emptyDraft) {
                                    int cursor = Math.max(0, Selection.getSelectionStart(ed));
                                    int start = Math.max(0, cursor - beforeLength);
                                    cpBackspaces =
                                            cursor > start
                                                    ? Character.codePointCount(ed, start, cursor)
                                                    : (beforeLength == 2 ? 1 : beforeLength);
                                } else {
                                    cpBackspaces = (beforeLength == 2) ? 1 : beforeLength;
                                }
                                emitBackspaceBurstToPty(cpBackspaces);
                                return true;
                            }
                            if (!imeCallback.isRawModeActive() && peek.shift() && !emptyDraft) {
                                imeCallback.consumeChordForKeyDispatch();
                                return super.deleteSurroundingText(beforeLength, afterLength);
                            }
                        }
                        return super.deleteSurroundingText(beforeLength, afterLength);
                    } finally {
                        inInternalImeDispatch = false;
                    }
                }

                @Override
                public boolean deleteSurroundingTextInCodePoints(
                        int beforeLength, int afterLength) {
                    inInternalImeDispatch = true;
                    try {
                        if (imeCallback != null && beforeLength > 0) {
                            virtualInterceptedComposing = null;
                            lastShiftedComposingSource = null;
                            ModifierStateMachine.Chord peek = imeCallback.peekChord();
                            boolean emptyDraft = getText() == null || getText().length() == 0;
                            if (imeCallback.isRawModeActive()
                                    || peek.ctrlOrAltActive()
                                    || (peek.shift() && emptyDraft)) {
                                emitBackspaceBurstToPty(beforeLength);
                                return true;
                            }
                            if (!imeCallback.isRawModeActive() && peek.shift() && !emptyDraft) {
                                imeCallback.consumeChordForKeyDispatch();
                                return super.deleteSurroundingTextInCodePoints(
                                        beforeLength, afterLength);
                            }
                        }
                        return super.deleteSurroundingTextInCodePoints(beforeLength, afterLength);
                    } finally {
                        inInternalImeDispatch = false;
                    }
                }

                @Override
                public boolean performEditorAction(int editorAction) {
                    virtualInterceptedComposing = null;
                    lastShiftedComposingSource = null;
                    if (imeCallback != null) {
                        ModifierStateMachine.Chord peek = imeCallback.peekChord();
                        if (imeCallback.isRawModeActive() || peek.anyActive()) {
                            ModifierStateMachine.Chord chord =
                                    imeCallback.consumeChordForKeyDispatch();
                            inInternalImeDispatch = true;
                            try {
                                imeCallback.dispatchRawWire(
                                        TerminalKeyEncoder.encodeSpecialKey(
                                                SpecialKey.ENTER,
                                                chord,
                                                imeCallback.isDecckm(),
                                                imeCallback.kittyFlags()));
                            } finally {
                                inInternalImeDispatch = false;
                            }
                            return true;
                        }
                        imeCallback.onLineSubmitAction();
                        return true;
                    }
                    return super.performEditorAction(editorAction);
                }

                @Override
                public boolean sendKeyEvent(KeyEvent event) {
                    virtualInterceptedComposing = null;
                    lastShiftedComposingSource = null;
                    if (imeCallback != null && event != null && imeCallback.onKeyEvent(event)) {
                        return true;
                    }
                    return super.sendKeyEvent(event);
                }

                private void emitBackspaceBurstToPty(int count) {
                    if (count <= 0) {
                        return;
                    }
                    int bounded = Math.min(count, 64);
                    boolean decckm = imeCallback.isDecckm();
                    int kitty = imeCallback.kittyFlags();
                    // ADV2-KEY-05: Consume LATCHED chord strictly on index 0; use peekChord() for 1..count-1
                    ModifierStateMachine.Chord firstChord =
                            imeCallback.consumeChordForKeyDispatch();
                    String firstSeq =
                            TerminalKeyEncoder.encodeSpecialKey(
                                    SpecialKey.BACKSPACE, firstChord, decckm, kitty);
                    if (bounded == 1) {
                        imeCallback.dispatchRawWire(firstSeq);
                        return;
                    }
                    ModifierStateMachine.Chord repeatChord = imeCallback.peekChord();
                    String repeatSeq =
                            TerminalKeyEncoder.encodeSpecialKey(
                                    SpecialKey.BACKSPACE, repeatChord, decckm, kitty);
                    StringBuilder sb =
                            new StringBuilder(
                                    firstSeq.length() + repeatSeq.length() * (bounded - 1));
                    sb.append(firstSeq);
                    for (int i = 1; i < bounded; i++) {
                        sb.append(repeatSeq);
                    }
                    imeCallback.dispatchRawWire(sb.toString());
                }
            };
        }
    }
}
