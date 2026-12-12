package io.shafthq.rogterm.android;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.SpannedString;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import io.shafthq.rogterm.android.TerminalSessionDiskCache.KeepaliveProfile;
import io.shafthq.rogterm.android.ViewportMetricsCalculator.ScalePolicy;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * {@link ThemePalette}-aware Unified Settings Gear dialog, {@code POST_NOTIFICATIONS} permission &
 * watch-pin flow, and Diagnostics/Retrospectives viewer controller preserving all v3.5.0 sections
 * while adding dual LAN + Internet {@code wss://} inputs, live transport + ping RTT status,
 * keepalive & scrollback selectors, and zero-PII {@link DiagnosticRetrospectiveStore} + live
 * {@code SERVER_HEALTH} inspection.
 */
final class WorkspaceSettingsController {

    static final int REQ_POST_NOTIFICATIONS = 3101;

    interface HostCallbacks {
        ThemePalette currentPalette();

        ThemePalette.ThemeMode currentThemeMode();

        void applyThemeMode(ThemePalette.ThemeMode mode);

        String activeSessionId();

        boolean isGlobalAutoFollowEnabled();

        void setGlobalAutoFollowEnabled(boolean enabled);

        boolean isHeadedSpawnMode();

        void setHeadedSpawnMode(boolean headed);

        boolean isDefaultRawInputMode();

        void setDefaultRawInputMode(boolean defaultRaw);

        int scrollbackMaxLines();

        void setScrollbackMaxLines(int maxLines);

        KeepaliveProfile keepaliveProfile();

        void setKeepaliveProfile(KeepaliveProfile profile);

        boolean isNotificationsEnabled();

        void applyNotificationsEnabled(boolean enabled, boolean showToast);

        boolean isAutoWatchEnabled();

        void setAutoWatchEnabled(boolean enabled);

        void persistWorkspacePrefsAsync();

        void onSaveEndpointsAndReconnect();

        void onSignOutRequested();

        void showTrackedDialog(Dialog dialog);
    }

    private static final int[] SCROLLBACK_CHOICES = {5_000, 20_000, 50_000};
    private static final String[] SCROLLBACK_LABELS = {"5k lines", "20k lines", "50k lines"};

    private final Activity activity;
    private final AndroidLockConfig lockConfig;
    private final PhoneDeviceGuard deviceGuard;
    private final GooglePkceAuthManager authManager;
    private final MtlsWsClient wsClient;
    private final TerminalWatchController watchController;
    private final ViewportScrollAndZoomController viewportController;
    private final HostCallbacks host;

    private boolean notifPromptShownOnce = false;
    private boolean pendingPinAfterPermissionGrant = false;
    private Runnable activeSettingsWatchRefresh = null;
    private Runnable activeDiagnosticsRefreshHook = null;

    WorkspaceSettingsController(
            Activity activity,
            AndroidLockConfig lockConfig,
            PhoneDeviceGuard deviceGuard,
            GooglePkceAuthManager authManager,
            MtlsWsClient wsClient,
            TerminalWatchController watchController,
            ViewportScrollAndZoomController viewportController,
            HostCallbacks host) {
        this.activity = activity;
        this.lockConfig = lockConfig;
        this.deviceGuard = deviceGuard;
        this.authManager = authManager;
        this.wsClient = wsClient;
        this.watchController = watchController;
        this.viewportController = viewportController;
        this.host = host;
    }

    boolean isNotifPromptShownOnce() {
        return notifPromptShownOnce;
    }

    void setNotifPromptShownOnce(boolean shown) {
        this.notifPromptShownOnce = shown;
    }

    void notifyWatchRefresh() {
        if (activeSettingsWatchRefresh != null) {
            activeSettingsWatchRefresh.run();
        }
    }

    void clearActiveSettingsRefreshHook() {
        this.activeSettingsWatchRefresh = null;
        this.activeDiagnosticsRefreshHook = null;
    }

    void onServerHealthUpdated() {
        Runnable hook = activeDiagnosticsRefreshHook;
        if (hook != null) {
            hook.run();
        }
    }

    void handleRequestPermissionsResult(int requestCode, int[] grantResults) {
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
                    host.setAutoWatchEnabled(true);
                    watchController.setWatchPinned(true);
                    Toast.makeText(
                                    activity,
                                    "Watch pinned (60m) — notifies on input or finish",
                                    Toast.LENGTH_SHORT)
                            .show();
                }
                notifyWatchRefresh();
            } else {
                notifyWatchRefresh();
                if (wantPin
                        && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                        && !activity.shouldShowRequestPermissionRationale(
                                Manifest.permission.POST_NOTIFICATIONS)) {
                    showNotificationPermissionSettingsDialog();
                }
            }
        }
    }

    void togglePinWatchFromSettings(Runnable onStateChanged) {
        if (watchController == null) {
            return;
        }
        if (!host.isNotificationsEnabled()) {
            host.applyNotificationsEnabled(true, false);
        }
        watchController.refreshNotificationPermissionState();
        if (!watchController.hasPostNotificationsRuntimePermission()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                if (notifPromptShownOnce
                        && !activity.shouldShowRequestPermissionRationale(
                                Manifest.permission.POST_NOTIFICATIONS)) {
                    showNotificationPermissionSettingsDialog();
                } else {
                    pendingPinAfterPermissionGrant = true;
                    notifPromptShownOnce = true;
                    host.persistWorkspacePrefsAsync();
                    activity.requestPermissions(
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
        if (!watchController.isWatchPinned()) {
            host.setAutoWatchEnabled(true);
            watchController.setWatchPinned(true);
            Toast.makeText(
                            activity,
                            "Watch pinned (60m) — safe to lock mobile & start on workstation",
                            Toast.LENGTH_SHORT)
                    .show();
        } else {
            watchController.setWatchPinned(false);
            Toast.makeText(
                            activity,
                            "Background watch: Auto (active tasks only)",
                            Toast.LENGTH_SHORT)
                    .show();
        }
        if (onStateChanged != null) {
            onStateChanged.run();
        }
    }

    void maybePromptPostNotificationsOnceOnFirstWorking(boolean workspaceActiveAndFocused) {
        if (watchController == null
                || !host.isNotificationsEnabled()
                || !host.isAutoWatchEnabled()
                || notifPromptShownOnce
                || !workspaceActiveAndFocused) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && !watchController.hasPostNotificationsRuntimePermission()
                && watchController.countWorkingSessions() > 0) {
            notifPromptShownOnce = true;
            host.persistWorkspacePrefsAsync();
            activity.requestPermissions(
                    new String[] {Manifest.permission.POST_NOTIFICATIONS}, REQ_POST_NOTIFICATIONS);
        }
    }

    void showNotificationPermissionSettingsDialog() {
        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, host.currentPalette())
                        .setTitle("Enable Chaos Term Notifications")
                        .setMessage(
                                "Enable notifications to receive alerts when Claude, Codex, or Antigravity needs input or finishes.")
                        .setPositiveButton(
                                "Open Settings", (d, w) -> openSystemAppNotificationSettings())
                        .setNegativeButton("Not Now", null)
                        .create();
        host.showTrackedDialog(dialog);
    }

    void openSystemAppNotificationSettings() {
        try {
            Intent intent = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS);
            intent.putExtra(Settings.EXTRA_APP_PACKAGE, activity.getPackageName());
            activity.startActivity(intent);
        } catch (RuntimeException fallbackEx) {
            try {
                activity.startActivity(
                        new Intent(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.fromParts("package", activity.getPackageName(), null)));
            } catch (RuntimeException ignored) {
            }
        }
    }

    void showUnifiedSettingsDialog() {
        if (watchController != null) {
            watchController.refreshNotificationPermissionState();
        }
        final Dialog dialog = new Dialog(activity);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        ThemePalette initPal = host.currentPalette();
        GooglePkceAuthManager.AuthSession auth = authManager.loadSavedSession();

        final LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(16), dp(18), dp(18));

        LinearLayout headerRow = new LinearLayout(activity);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        final TextView titleTv = new TextView(activity);
        titleTv.setText("Settings");
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f);
        headerRow.addView(
                titleTv,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final TextView closeXBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", initPal.textMuted, "Close settings");
        closeXBtn.setMinWidth(dp(40));
        closeXBtn.setMinimumWidth(dp(40));
        closeXBtn.setMinHeight(dp(40));
        closeXBtn.setMinimumHeight(dp(40));
        closeXBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        closeXBtn.setOnClickListener(v -> dialog.dismiss());
        headerRow.addView(closeXBtn, new LinearLayout.LayoutParams(dp(40), dp(40)));
        card.addView(headerRow);

        final List<TextView> sectionHeaders = new ArrayList<>();
        final List<View> sectionDividers = new ArrayList<>();

        // =====================================================================
        // Section 1: TEXT SIZE & LAYOUT
        // =====================================================================
        TextView sec1Header = buildSettingsSectionHeader("TEXT SIZE & LAYOUT", sectionHeaders);
        TerminalUiKit.addTopMarginView(card, sec1Header, dp(10));

        LinearLayout layoutModeRow = new LinearLayout(activity);
        layoutModeRow.setOrientation(LinearLayout.HORIZONTAL);
        final TextView autoFitSegBtn = buildSettingsSegmentButton("Auto-Fit");
        final TextView syncPhoneSegBtn = buildSettingsSegmentButton("Sync to Phone");
        layoutModeRow.addView(
                autoFitSegBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams syncSegLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        syncSegLp.setMarginStart(dp(6));
        layoutModeRow.addView(syncPhoneSegBtn, syncSegLp);
        TerminalUiKit.addTopMarginView(card, layoutModeRow, dp(8));

        final TextView layoutHelperTv = new TextView(activity);
        layoutHelperTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        TerminalUiKit.addTopMarginView(card, layoutHelperTv, dp(6));

        LinearLayout stepperRow = new LinearLayout(activity);
        stepperRow.setOrientation(LinearLayout.HORIZONTAL);
        stepperRow.setGravity(Gravity.CENTER_VERTICAL);

        final TextView minusBtn = new TextView(activity);
        minusBtn.setText("−");
        minusBtn.setGravity(Gravity.CENTER);
        minusBtn.setTypeface(Typeface.DEFAULT_BOLD);
        minusBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f);
        minusBtn.setContentDescription("Decrease text size");
        stepperRow.addView(minusBtn, new LinearLayout.LayoutParams(dp(44), dp(42)));

        final TextView fontReadoutTv = new TextView(activity);
        fontReadoutTv.setGravity(Gravity.CENTER);
        fontReadoutTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        fontReadoutTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        fontReadoutTv.setSingleLine(true);
        stepperRow.addView(
                fontReadoutTv,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        final TextView plusBtn = new TextView(activity);
        plusBtn.setText("+");
        plusBtn.setGravity(Gravity.CENTER);
        plusBtn.setTypeface(Typeface.DEFAULT_BOLD);
        plusBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f);
        plusBtn.setContentDescription("Increase text size");
        stepperRow.addView(plusBtn, new LinearLayout.LayoutParams(dp(44), dp(42)));

        final TextView resetBtn = new TextView(activity);
        resetBtn.setText("Reset");
        resetBtn.setGravity(Gravity.CENTER);
        resetBtn.setTypeface(Typeface.DEFAULT_BOLD);
        resetBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        resetBtn.setPadding(dp(12), 0, dp(12), 0);
        resetBtn.setContentDescription("Reset text size to default");
        LinearLayout.LayoutParams resetLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(42));
        resetLp.setMarginStart(dp(6));
        stepperRow.addView(resetBtn, resetLp);
        TerminalUiKit.addTopMarginView(card, stepperRow, dp(10));

        final LinearLayout previewBox = new LinearLayout(activity);
        previewBox.setOrientation(LinearLayout.VERTICAL);
        previewBox.setPadding(dp(10), dp(8), dp(10), dp(8));

        final TextView previewTerminalTv = new TextView(activity);
        previewTerminalTv.setTypeface(Typeface.MONOSPACE);
        previewTerminalTv.setIncludeFontPadding(false);
        previewTerminalTv.setLineSpacing(0f, 1.12f);
        previewBox.addView(
                previewTerminalTv,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TerminalUiKit.addTopMarginView(card, previewBox, dp(10));

        final TextView previewCaptionTv = new TextView(activity);
        previewCaptionTv.setTypeface(Typeface.MONOSPACE);
        previewCaptionTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        TerminalUiKit.addTopMarginView(card, previewCaptionTv, dp(4));

        addSettingsDivider(card, sectionDividers);

        // =====================================================================
        // Section 2: TERMINAL BEHAVIOR
        // =====================================================================
        TextView sec2Header = buildSettingsSectionHeader("TERMINAL BEHAVIOR", sectionHeaders);
        TerminalUiKit.addTopMarginView(card, sec2Header, dp(12));

        LinearLayout autoFollowRow = new LinearLayout(activity);
        autoFollowRow.setOrientation(LinearLayout.HORIZONTAL);
        autoFollowRow.setGravity(Gravity.CENTER_VERTICAL);
        autoFollowRow.setPadding(0, dp(6), 0, dp(6));
        LinearLayout autoFollowTextCol = new LinearLayout(activity);
        autoFollowTextCol.setOrientation(LinearLayout.VERTICAL);
        final TextView autoFollowTitleTv = new TextView(activity);
        autoFollowTitleTv.setText("Auto-Follow Latest Output");
        autoFollowTitleTv.setTypeface(Typeface.DEFAULT_BOLD);
        autoFollowTitleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        autoFollowTextCol.addView(autoFollowTitleTv);
        final TextView autoFollowSubTv = new TextView(activity);
        autoFollowSubTv.setText("Automatically scroll to bottom as new output arrives");
        autoFollowSubTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        autoFollowTextCol.addView(autoFollowSubTv);
        autoFollowRow.addView(
                autoFollowTextCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final TextView autoFollowPill = buildSettingsTogglePill();
        LinearLayout.LayoutParams afPillLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(32));
        afPillLp.setMarginStart(dp(10));
        autoFollowRow.addView(autoFollowPill, afPillLp);
        TerminalUiKit.addTopMarginView(card, autoFollowRow, dp(6));

        final TextView spawnModeLabelTv = new TextView(activity);
        spawnModeLabelTv.setText("Default New Terminal Mode");
        spawnModeLabelTv.setTypeface(Typeface.DEFAULT_BOLD);
        spawnModeLabelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        TerminalUiKit.addTopMarginView(card, spawnModeLabelTv, dp(10));

        LinearLayout spawnModeRow = new LinearLayout(activity);
        spawnModeRow.setOrientation(LinearLayout.HORIZONTAL);
        final TextView headedSegBtn = buildSettingsSegmentButton("Desktop Window");
        final TextView headlessSegBtn = buildSettingsSegmentButton("Background");
        spawnModeRow.addView(
                headedSegBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams hlSegLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        hlSegLp.setMarginStart(dp(6));
        spawnModeRow.addView(headlessSegBtn, hlSegLp);
        TerminalUiKit.addTopMarginView(card, spawnModeRow, dp(6));

        final TextView defaultInputLabelTv = new TextView(activity);
        defaultInputLabelTv.setText("Default Input Mode");
        defaultInputLabelTv.setTypeface(Typeface.DEFAULT_BOLD);
        defaultInputLabelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        TerminalUiKit.addTopMarginView(card, defaultInputLabelTv, dp(10));

        LinearLayout defaultInputRow = new LinearLayout(activity);
        defaultInputRow.setOrientation(LinearLayout.HORIZONTAL);
        final TextView defaultLineSegBtn = buildSettingsSegmentButton("⏎ Line");
        final TextView defaultRawSegBtn = buildSettingsSegmentButton("⚡ Raw");
        defaultInputRow.addView(
                defaultLineSegBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams drLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        drLp.setMarginStart(dp(6));
        defaultInputRow.addView(defaultRawSegBtn, drLp);
        TerminalUiKit.addTopMarginView(card, defaultInputRow, dp(6));

        final TextView scrollbackLabelTv = new TextView(activity);
        scrollbackLabelTv.setText("Local Scrollback Ring");
        scrollbackLabelTv.setTypeface(Typeface.DEFAULT_BOLD);
        scrollbackLabelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        TerminalUiKit.addTopMarginView(card, scrollbackLabelTv, dp(10));

        LinearLayout scrollbackRow = new LinearLayout(activity);
        scrollbackRow.setOrientation(LinearLayout.HORIZONTAL);
        final TextView[] scrollbackBtns = new TextView[SCROLLBACK_CHOICES.length];
        for (int i = 0; i < SCROLLBACK_CHOICES.length; i++) {
            TextView btn = buildSettingsSegmentButton(SCROLLBACK_LABELS[i]);
            scrollbackBtns[i] = btn;
            LinearLayout.LayoutParams lp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) {
                lp.setMarginStart(dp(6));
            }
            scrollbackRow.addView(btn, lp);
        }
        TerminalUiKit.addTopMarginView(card, scrollbackRow, dp(6));

        addSettingsDivider(card, sectionDividers);

        // =====================================================================
        // Section 3: APPEARANCE
        // =====================================================================
        TextView sec3Header = buildSettingsSectionHeader("APPEARANCE", sectionHeaders);
        TerminalUiKit.addTopMarginView(card, sec3Header, dp(12));

        LinearLayout themeRow = new LinearLayout(activity);
        themeRow.setOrientation(LinearLayout.HORIZONTAL);
        final ThemePalette.ThemeMode[] themeModes =
                new ThemePalette.ThemeMode[] {
                    ThemePalette.ThemeMode.SYSTEM,
                    ThemePalette.ThemeMode.DARK,
                    ThemePalette.ThemeMode.LIGHT
                };
        String[] themeLabels = new String[] {"System", "Dark", "Light"};
        final TextView[] themeModeBtns = new TextView[themeModes.length];
        for (int i = 0; i < themeModes.length; i++) {
            TextView btn = buildSettingsSegmentButton(themeLabels[i]);
            themeModeBtns[i] = btn;
            LinearLayout.LayoutParams btnLp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) {
                btnLp.setMarginStart(dp(6));
            }
            themeRow.addView(btn, btnLp);
        }
        TerminalUiKit.addTopMarginView(card, themeRow, dp(8));

        addSettingsDivider(card, sectionDividers);

        // =====================================================================
        // Section 4: NOTIFICATIONS & WATCH
        // =====================================================================
        TextView sec4Header = buildSettingsSectionHeader("NOTIFICATIONS & WATCH", sectionHeaders);
        TerminalUiKit.addTopMarginView(card, sec4Header, dp(12));

        LinearLayout masterNotifRow = new LinearLayout(activity);
        masterNotifRow.setOrientation(LinearLayout.HORIZONTAL);
        masterNotifRow.setGravity(Gravity.CENTER_VERTICAL);
        masterNotifRow.setPadding(0, dp(6), 0, dp(6));
        LinearLayout masterNotifTextCol = new LinearLayout(activity);
        masterNotifTextCol.setOrientation(LinearLayout.VERTICAL);
        final TextView masterNotifTitleTv = new TextView(activity);
        masterNotifTitleTv.setText("Notifications");
        masterNotifTitleTv.setTypeface(Typeface.DEFAULT_BOLD);
        masterNotifTitleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        masterNotifTextCol.addView(masterNotifTitleTv);
        final TextView masterNotifSubTv = new TextView(activity);
        masterNotifSubTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        masterNotifTextCol.addView(masterNotifSubTv);
        masterNotifRow.addView(
                masterNotifTextCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final TextView masterNotifPill = buildSettingsTogglePill();
        LinearLayout.LayoutParams mnPillLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(32));
        mnPillLp.setMarginStart(dp(10));
        masterNotifRow.addView(masterNotifPill, mnPillLp);
        TerminalUiKit.addTopMarginView(card, masterNotifRow, dp(6));

        final LinearLayout watchSubControls = new LinearLayout(activity);
        watchSubControls.setOrientation(LinearLayout.VERTICAL);

        LinearLayout autoWatchRow = new LinearLayout(activity);
        autoWatchRow.setOrientation(LinearLayout.HORIZONTAL);
        autoWatchRow.setGravity(Gravity.CENTER_VERTICAL);
        autoWatchRow.setPadding(0, dp(6), 0, dp(6));
        LinearLayout autoWatchTextCol = new LinearLayout(activity);
        autoWatchTextCol.setOrientation(LinearLayout.VERTICAL);
        final TextView autoWatchTitleTv = new TextView(activity);
        autoWatchTitleTv.setText("Auto-Watch Running Tasks");
        autoWatchTitleTv.setTypeface(Typeface.DEFAULT_BOLD);
        autoWatchTitleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        autoWatchTextCol.addView(autoWatchTitleTv);
        final TextView autoWatchSubTv = new TextView(activity);
        autoWatchSubTv.setText("Alert when active tasks need input or finish in background");
        autoWatchSubTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        autoWatchTextCol.addView(autoWatchSubTv);
        autoWatchRow.addView(
                autoWatchTextCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final TextView autoWatchPill = buildSettingsTogglePill();
        LinearLayout.LayoutParams awPillLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(32));
        awPillLp.setMarginStart(dp(10));
        autoWatchRow.addView(autoWatchPill, awPillLp);
        watchSubControls.addView(autoWatchRow);

        LinearLayout pinWatchRow = new LinearLayout(activity);
        pinWatchRow.setOrientation(LinearLayout.HORIZONTAL);
        pinWatchRow.setGravity(Gravity.CENTER_VERTICAL);
        pinWatchRow.setPadding(0, dp(6), 0, dp(6));
        LinearLayout pinWatchTextCol = new LinearLayout(activity);
        pinWatchTextCol.setOrientation(LinearLayout.VERTICAL);
        final TextView pinWatchTitleTv = new TextView(activity);
        pinWatchTitleTv.setText("Pin 60-Min Watch");
        pinWatchTitleTv.setTypeface(Typeface.DEFAULT_BOLD);
        pinWatchTitleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        pinWatchTextCol.addView(pinWatchTitleTv);
        final TextView pinWatchSubTv = new TextView(activity);
        pinWatchSubTv.setText("Arm watch before starting a build or agent on workstation");
        pinWatchSubTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        pinWatchTextCol.addView(pinWatchSubTv);
        pinWatchRow.addView(
                pinWatchTextCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final TextView pinWatchPill = buildSettingsTogglePill();
        LinearLayout.LayoutParams pwPillLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(32));
        pwPillLp.setMarginStart(dp(10));
        pinWatchRow.addView(pinWatchPill, pwPillLp);
        TerminalUiKit.addTopMarginView(watchSubControls, pinWatchRow, dp(2));

        final TextView soundSettingsBtn = new TextView(activity);
        soundSettingsBtn.setText("Sound & Vibration Settings →");
        soundSettingsBtn.setTypeface(Typeface.DEFAULT_BOLD);
        soundSettingsBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        soundSettingsBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        soundSettingsBtn.setOnClickListener(v -> openSystemAppNotificationSettings());
        TerminalUiKit.addTopMarginView(watchSubControls, soundSettingsBtn, dp(6));

        TerminalUiKit.addTopMarginView(card, watchSubControls, dp(4));

        addSettingsDivider(card, sectionDividers);

        // =====================================================================
        // Section 5: CONNECTION & ACCOUNT
        // =====================================================================
        TextView sec5Header = buildSettingsSectionHeader("CONNECTION & ACCOUNT", sectionHeaders);
        TerminalUiKit.addTopMarginView(card, sec5Header, dp(12));

        final TextView transportBadgeTv = new TextView(activity);
        transportBadgeTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        transportBadgeTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        transportBadgeTv.setPadding(dp(10), dp(6), dp(10), dp(6));
        TerminalUiKit.addTopMarginView(card, transportBadgeTv, dp(6));

        final TextView accountLabel = new TextView(activity);
        final String signedInSummary;
        if (auth == null) {
            signedInSummary = "Not signed in";
        } else if (auth.email() != null && !auth.email().isEmpty()) {
            signedInSummary = "Signed in: " + auth.email();
        } else {
            signedInSummary = "Signed in";
        }
        accountLabel.setText(signedInSummary);
        accountLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        accountLabel.setTypeface(Typeface.DEFAULT_BOLD);
        TerminalUiKit.addTopMarginView(card, accountLabel, dp(6));

        LinearLayout lanRow = new LinearLayout(activity);
        lanRow.setOrientation(LinearLayout.HORIZONTAL);
        final EditText lanHostField =
                TerminalUiKit.createStyledEditText(
                        activity, initPal, "LAN Host / IP", deviceGuard.loadLanHost());
        lanRow.addView(
                lanHostField,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final EditText lanPortField =
                TerminalUiKit.createStyledEditText(
                        activity,
                        initPal,
                        "Port",
                        Integer.toString(deviceGuard.loadLanPort()));
        lanPortField.setInputType(InputType.TYPE_CLASS_NUMBER);
        LinearLayout.LayoutParams portLp =
                new LinearLayout.LayoutParams(dp(88), ViewGroup.LayoutParams.WRAP_CONTENT);
        portLp.setMarginStart(dp(8));
        lanRow.addView(lanPortField, portLp);
        TerminalUiKit.addTopMarginView(card, lanRow, dp(8));

        final EditText internetWssField =
                TerminalUiKit.createStyledEditText(
                        activity,
                        initPal,
                        "Internet wss:// tunnel (optional / auto-beacon)",
                        deviceGuard.loadInternetWssEndpoint());
        TerminalUiKit.addTopMarginView(card, internetWssField, dp(8));

        final TextView keepaliveLabelTv = new TextView(activity);
        keepaliveLabelTv.setText("Keepalive & Roaming Profile");
        keepaliveLabelTv.setTypeface(Typeface.DEFAULT_BOLD);
        keepaliveLabelTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        TerminalUiKit.addTopMarginView(card, keepaliveLabelTv, dp(10));

        LinearLayout keepaliveRow = new LinearLayout(activity);
        keepaliveRow.setOrientation(LinearLayout.HORIZONTAL);
        final KeepaliveProfile[] keepaliveProfiles = KeepaliveProfile.values();
        final TextView[] keepaliveBtns = new TextView[keepaliveProfiles.length];
        for (int i = 0; i < keepaliveProfiles.length; i++) {
            TextView btn = buildSettingsSegmentButton(keepaliveProfiles[i].label());
            keepaliveBtns[i] = btn;
            LinearLayout.LayoutParams lp =
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) {
                lp.setMarginStart(dp(6));
            }
            keepaliveRow.addView(btn, lp);
        }
        TerminalUiKit.addTopMarginView(card, keepaliveRow, dp(6));

        LinearLayout connActionRow = new LinearLayout(activity);
        connActionRow.setOrientation(LinearLayout.HORIZONTAL);
        final TextView saveReconnectBtn = new TextView(activity);
        saveReconnectBtn.setText("Save & Reconnect");
        saveReconnectBtn.setGravity(Gravity.CENTER);
        saveReconnectBtn.setTypeface(Typeface.DEFAULT_BOLD);
        saveReconnectBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        saveReconnectBtn.setMinHeight(dp(42));
        saveReconnectBtn.setPadding(dp(12), dp(8), dp(12), dp(8));
        saveReconnectBtn.setOnClickListener(
                v -> {
                    AuthAndLockScreensController.saveDualEndpointsFromInputs(
                            deviceGuard, lockConfig, lanHostField, lanPortField, internetWssField);
                    dialog.dismiss();
                    host.onSaveEndpointsAndReconnect();
                });
        connActionRow.addView(
                saveReconnectBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f));

        final TextView signOutBtn = new TextView(activity);
        signOutBtn.setText("Sign Out");
        signOutBtn.setGravity(Gravity.CENTER);
        signOutBtn.setTypeface(Typeface.DEFAULT_BOLD);
        signOutBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        signOutBtn.setMinHeight(dp(42));
        signOutBtn.setPadding(dp(12), dp(8), dp(12), dp(8));
        signOutBtn.setOnClickListener(
                v -> {
                    dialog.dismiss();
                    host.onSignOutRequested();
                });
        LinearLayout.LayoutParams soLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f);
        soLp.setMarginStart(dp(8));
        connActionRow.addView(signOutBtn, soLp);
        TerminalUiKit.addTopMarginView(card, connActionRow, dp(10));

        final TextView diagnosticsBtn = new TextView(activity);
        diagnosticsBtn.setText("Diagnostics & Retrospectives →");
        diagnosticsBtn.setGravity(Gravity.CENTER);
        diagnosticsBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        diagnosticsBtn.setTypeface(Typeface.DEFAULT_BOLD);
        diagnosticsBtn.setMinHeight(dp(42));
        diagnosticsBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        diagnosticsBtn.setOnClickListener(v -> showDiagnosticsRetrospectiveDialog());
        TerminalUiKit.addTopMarginView(card, diagnosticsBtn, dp(8));

        final TextView doneBtn = new TextView(activity);
        doneBtn.setText("Done");
        doneBtn.setGravity(Gravity.CENTER);
        doneBtn.setTypeface(Typeface.DEFAULT_BOLD);
        doneBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        doneBtn.setMinHeight(dp(44));
        doneBtn.setPadding(dp(16), dp(10), dp(16), dp(10));
        doneBtn.setOnClickListener(v -> dialog.dismiss());
        TerminalUiKit.addTopMarginView(card, doneBtn, dp(14));

        final Runnable refreshSettingsUi =
                () -> {
                    ThemePalette pal = host.currentPalette();
                    card.setBackground(
                            TerminalUiKit.roundedSurface(pal.bgCarbon, dp(18), dp(1), pal.border));
                    titleTv.setTextColor(pal.textPrimary);
                    closeXBtn.setTextColor(pal.textMuted);

                    for (TextView sh : sectionHeaders) {
                        sh.setTextColor(pal.textMuted);
                    }
                    for (View div : sectionDividers) {
                        div.setBackgroundColor(pal.divider);
                    }

                    boolean isSyncMode =
                            (viewportController.scalePolicy() == ScalePolicy.ALWAYS_SYNC_ON_FOCUS);
                    styleSettingsSegmentButton(autoFitSegBtn, !isSyncMode, pal);
                    styleSettingsSegmentButton(syncPhoneSegBtn, isSyncMode, pal);
                    layoutHelperTv.setText(
                            isSyncMode
                                    ? "Uses your chosen text size below and reflows terminal columns to your mobile width."
                                    : "Automatically scales text to fit desktop columns without resizing your desktop window.");
                    layoutHelperTv.setTextColor(pal.textMuted);

                    minusBtn.setTextColor(pal.textPrimary);
                    minusBtn.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.bgElevated, dp(10), dp(1), pal.border));
                    plusBtn.setTextColor(pal.textPrimary);
                    plusBtn.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.bgElevated, dp(10), dp(1), pal.border));
                    resetBtn.setTextColor(pal.textMuted);
                    resetBtn.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.bgElevated, dp(10), dp(1), pal.border));

                    DisplayMetrics dm = activity.getResources().getDisplayMetrics();
                    int fallbackUsablePx = Math.max(dp(240), dm.widthPixels - dp(16));
                    int usablePx =
                            (viewportController.isViewportMeasured()
                                            && viewportController.usableViewportWidthPx() > 0)
                                    ? viewportController.usableViewportWidthPx()
                                    : fallbackUsablePx;
                    float scaledDens = viewportController.currentScaledDensity();
                    float baseFontSp = viewportController.baseFontSp();
                    int phoneColsAtBase =
                            ViewportMetricsCalculator.computeColsForFontSp(
                                    usablePx, baseFontSp, scaledDens, dm.density);
                    if (phoneColsAtBase <= 0) {
                        phoneColsAtBase = viewportController.basePhoneCols();
                    }
                    fontReadoutTv.setText(
                            String.format(
                                    Locale.US, "%.1f sp · %d cols", baseFontSp, phoneColsAtBase));
                    fontReadoutTv.setTextColor(pal.textPrimary);

                    String activeSid = host.activeSessionId();
                    TerminalSessionModel active =
                            (wsClient != null && activeSid != null)
                                    ? wsClient.getSession(activeSid)
                                    : null;
                    int activeDesktopCols =
                            active != null
                                    ? ViewportMetricsCalculator.clampCols(
                                            active.desktopBaselineCols() <= 0
                                                    ? 80
                                                    : active.desktopBaselineCols())
                                    : 80;
                    float previewSp =
                            isSyncMode
                                    ? baseFontSp
                                    : ViewportMetricsCalculator.solveExactFitSp(
                                            usablePx,
                                            activeDesktopCols,
                                            baseFontSp,
                                            scaledDens,
                                            dm.density);

                    previewBox.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.terminalBg, dp(10), dp(1), pal.border));
                    previewTerminalTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, previewSp);
                    SpannableStringBuilder previewSsb = new SpannableStringBuilder();
                    appendColoredSpan(previewSsb, "$ ", pal.accentCyan);
                    appendColoredSpan(previewSsb, "git status --short\n", pal.terminalFg);
                    appendColoredSpan(previewSsb, "M  ", pal.amber);
                    appendColoredSpan(
                            previewSsb, "android-app/.../MainActivity.java\n", pal.terminalFg);
                    appendColoredSpan(previewSsb, "●  ", pal.emerald);
                    appendColoredSpan(
                            previewSsb, "Build passing · 0 warnings (-Werror)", pal.textMuted);
                    previewTerminalTv.setText(
                            new SpannedString(previewSsb), TextView.BufferType.NORMAL);

                    previewCaptionTv.setText(
                            isSyncMode
                                    ? String.format(
                                             Locale.US,
                                             "Preview at %.1f sp (%d cols)",
                                             previewSp,
                                             phoneColsAtBase)
                                    : String.format(
                                            Locale.US,
                                            "Preview at %.1f sp (Auto-Fit %dc)",
                                            previewSp,
                                            activeDesktopCols));
                    previewCaptionTv.setTextColor(pal.textMuted);

                    // Section 2
                    autoFollowTitleTv.setTextColor(pal.textPrimary);
                    autoFollowSubTv.setTextColor(pal.textMuted);
                    styleSettingsTogglePill(autoFollowPill, host.isGlobalAutoFollowEnabled(), pal);

                    spawnModeLabelTv.setTextColor(pal.textPrimary);
                    boolean headed = host.isHeadedSpawnMode();
                    styleSettingsSegmentButton(headedSegBtn, headed, pal);
                    styleSettingsSegmentButton(headlessSegBtn, !headed, pal);

                    defaultInputLabelTv.setTextColor(pal.textPrimary);
                    boolean defRaw = host.isDefaultRawInputMode();
                    styleSettingsSegmentButton(defaultLineSegBtn, !defRaw, pal);
                    styleSettingsSegmentButton(defaultRawSegBtn, defRaw, pal);

                    scrollbackLabelTv.setTextColor(pal.textPrimary);
                    int curSb = host.scrollbackMaxLines();
                    for (int i = 0; i < SCROLLBACK_CHOICES.length; i++) {
                        styleSettingsSegmentButton(
                                scrollbackBtns[i], SCROLLBACK_CHOICES[i] == curSb, pal);
                    }

                    // Section 3
                    ThemePalette.ThemeMode curThemeMode = host.currentThemeMode();
                    for (int i = 0; i < themeModes.length; i++) {
                        styleSettingsSegmentButton(
                                themeModeBtns[i], themeModes[i] == curThemeMode, pal);
                    }

                    // Section 4
                    boolean notifsOn = host.isNotificationsEnabled();
                    masterNotifTitleTv.setTextColor(pal.textPrimary);
                    masterNotifSubTv.setText(
                            notifsOn
                                    ? "Background watch & task alerts are active"
                                    : "All background alerts are muted");
                    masterNotifSubTv.setTextColor(pal.textMuted);
                    styleSettingsTogglePill(masterNotifPill, notifsOn, pal);
                    watchSubControls.setVisibility(notifsOn ? View.VISIBLE : View.GONE);

                    autoWatchTitleTv.setTextColor(pal.textPrimary);
                    autoWatchSubTv.setTextColor(pal.textMuted);
                    styleSettingsTogglePill(autoWatchPill, host.isAutoWatchEnabled(), pal);

                    boolean pinned = watchController != null && watchController.isWatchPinned();
                    pinWatchTitleTv.setTextColor(pal.textPrimary);
                    pinWatchSubTv.setTextColor(pal.textMuted);
                    styleSettingsTogglePill(pinWatchPill, pinned, pal);

                    soundSettingsBtn.setTextColor(pal.accentCyan);
                    soundSettingsBtn.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.bgElevated, dp(10), dp(1), pal.border));

                    // Section 5
                    String transportText =
                            wsClient != null ? wsClient.activeTransportSummary() : "Offline";
                    long rtt = wsClient != null ? wsClient.lastPingRttMs() : -1L;
                    String fullTransport =
                            (wsClient != null && wsClient.isAuthenticated())
                                    ? ("● "
                                            + transportText
                                            + (rtt >= 0L ? (" · " + rtt + " ms RTT") : ""))
                                    : ("○ " + transportText);
                    transportBadgeTv.setText(fullTransport);
                    boolean online = wsClient != null && wsClient.isAuthenticated();
                    transportBadgeTv.setTextColor(online ? pal.emerald : pal.amber);
                    transportBadgeTv.setBackground(
                            TerminalUiKit.roundedSurface(
                                    online ? pal.emeraldTint : pal.amberTint,
                                    dp(10),
                                    dp(1),
                                    online ? pal.emerald : pal.amber));

                    accountLabel.setTextColor(pal.accentCyan);
                    restyleEditText(lanHostField, pal);
                    restyleEditText(lanPortField, pal);
                    restyleEditText(internetWssField, pal);

                    keepaliveLabelTv.setTextColor(pal.textPrimary);
                    KeepaliveProfile curKa = host.keepaliveProfile();
                    for (int i = 0; i < keepaliveProfiles.length; i++) {
                        styleSettingsSegmentButton(
                                keepaliveBtns[i], keepaliveProfiles[i] == curKa, pal);
                    }

                    saveReconnectBtn.setTextColor(pal.jumpPillText);
                    saveReconnectBtn.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.jumpPillFill, dp(10), dp(1), pal.accentCyan));
                    signOutBtn.setTextColor(pal.red);
                    signOutBtn.setBackground(
                            TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.red));
                    diagnosticsBtn.setTextColor(pal.amber);
                    diagnosticsBtn.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.bgElevated, dp(10), dp(1), pal.border));
                    doneBtn.setTextColor(pal.textPrimary);
                    doneBtn.setBackground(
                            TerminalUiKit.roundedSurface(
                                    pal.bgElevated, dp(10), dp(1), pal.border));
                };

        autoFitSegBtn.setOnClickListener(
                v -> {
                    viewportController.setScalePolicy(ScalePolicy.LOCK_AUTO_FIT);
                    viewportController.releaseToDesktopAutoFit();
                    refreshSettingsUi.run();
                });
        syncPhoneSegBtn.setOnClickListener(
                v -> {
                    viewportController.setScalePolicy(ScalePolicy.ALWAYS_SYNC_ON_FOCUS);
                    viewportController.recalculateViewportAndArbitrate(true, true);
                    refreshSettingsUi.run();
                });
        minusBtn.setOnClickListener(
                v -> {
                    viewportController.adjustBaseFontSp(-0.5f);
                    refreshSettingsUi.run();
                });
        plusBtn.setOnClickListener(
                v -> {
                    viewportController.adjustBaseFontSp(+0.5f);
                    refreshSettingsUi.run();
                });
        resetBtn.setOnClickListener(
                v -> {
                    viewportController.resetBaseFontSpToDefault();
                    refreshSettingsUi.run();
                });

        autoFollowRow.setOnClickListener(
                v -> {
                    host.setGlobalAutoFollowEnabled(!host.isGlobalAutoFollowEnabled());
                    refreshSettingsUi.run();
                });

        headedSegBtn.setOnClickListener(
                v -> {
                    host.setHeadedSpawnMode(true);
                    refreshSettingsUi.run();
                });
        headlessSegBtn.setOnClickListener(
                v -> {
                    host.setHeadedSpawnMode(false);
                    refreshSettingsUi.run();
                });

        defaultLineSegBtn.setOnClickListener(
                v -> {
                    host.setDefaultRawInputMode(false);
                    refreshSettingsUi.run();
                });
        defaultRawSegBtn.setOnClickListener(
                v -> {
                    host.setDefaultRawInputMode(true);
                    refreshSettingsUi.run();
                });

        for (int i = 0; i < SCROLLBACK_CHOICES.length; i++) {
            final int targetSb = SCROLLBACK_CHOICES[i];
            scrollbackBtns[i].setOnClickListener(
                    v -> {
                        host.setScrollbackMaxLines(targetSb);
                        refreshSettingsUi.run();
                    });
        }

        for (int i = 0; i < themeModes.length; i++) {
            final ThemePalette.ThemeMode targetMode = themeModes[i];
            themeModeBtns[i].setOnClickListener(
                    v -> {
                        host.applyThemeMode(targetMode);
                        refreshSettingsUi.run();
                    });
        }

        masterNotifRow.setOnClickListener(
                v -> {
                    host.applyNotificationsEnabled(!host.isNotificationsEnabled(), true);
                    refreshSettingsUi.run();
                });
        autoWatchRow.setOnClickListener(
                v -> {
                    host.setAutoWatchEnabled(!host.isAutoWatchEnabled());
                    refreshSettingsUi.run();
                });
        pinWatchRow.setOnClickListener(v -> togglePinWatchFromSettings(refreshSettingsUi));

        for (int i = 0; i < keepaliveProfiles.length; i++) {
            final KeepaliveProfile targetProfile = keepaliveProfiles[i];
            keepaliveBtns[i].setOnClickListener(
                    v -> {
                        host.setKeepaliveProfile(targetProfile);
                        refreshSettingsUi.run();
                    });
        }

        refreshSettingsUi.run();
        this.activeSettingsWatchRefresh = refreshSettingsUi;

        ScrollView scroll = new ScrollView(activity);
        scroll.setFillViewport(true);
        FrameLayout marginBox = new FrameLayout(activity);
        FrameLayout.LayoutParams cardLp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.setMargins(dp(16), dp(20), dp(16), dp(20));
        marginBox.addView(card, cardLp);
        scroll.addView(marginBox);

        dialog.setContentView(scroll);
        Window win = dialog.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.CENTER;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
        host.showTrackedDialog(dialog);
    }

    void showDiagnosticsRetrospectiveDialog() {
        if (wsClient != null && wsClient.isAuthenticated()) {
            wsClient.requestServerHealth();
        }
        final ThemePalette pal = host.currentPalette();
        final Dialog diagDialog = new Dialog(activity);
        diagDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(16));
        card.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(18), dp(1), pal.border));

        LinearLayout headerRow = new LinearLayout(activity);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView titleTv = new TextView(activity);
        titleTv.setText("Diagnostics & Retrospectives");
        titleTv.setTextColor(pal.textPrimary);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        headerRow.addView(
                titleTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView closeBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", pal.textMuted, "Close diagnostics");
        closeBtn.setOnClickListener(v -> diagDialog.dismiss());
        headerRow.addView(closeBtn, new LinearLayout.LayoutParams(dp(40), dp(40)));
        card.addView(headerRow);

        TextView subTv = new TextView(activity);
        subTv.setText("Zero-PII redacted workstation health, OS exit history & rolling event log");
        subTv.setTextColor(pal.textMuted);
        subTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        TerminalUiKit.addTopMarginView(card, subTv, dp(2));

        ScrollView reportScroll = new ScrollView(activity);
        reportScroll.setBackground(
                TerminalUiKit.roundedSurface(pal.terminalBg, dp(12), dp(1), pal.border));
        final TextView reportBodyTv = new TextView(activity);
        reportBodyTv.setTextColor(pal.terminalFg);
        reportBodyTv.setTypeface(Typeface.MONOSPACE);
        reportBodyTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        reportBodyTv.setPadding(dp(10), dp(10), dp(10), dp(10));
        reportBodyTv.setTextIsSelectable(true);
        reportScroll.addView(
                reportBodyTv,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams scrollLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(290));
        scrollLp.topMargin = dp(10);
        card.addView(reportScroll, scrollLp);

        final DiagnosticRetrospectiveStore store =
                DiagnosticRetrospectiveStore.getInstance(activity);
        final Runnable renderReport =
                () -> {
                    String transport =
                            wsClient != null ? wsClient.activeTransportSummary() : "Offline";
                    long rtt = wsClient != null ? wsClient.lastPingRttMs() : -1L;
                    reportBodyTv.setText(
                            store.buildRedactedDiagnosticReport(activity, transport, rtt));
                };
        renderReport.run();
        activeDiagnosticsRefreshHook = renderReport;

        LinearLayout actionRow1 = new LinearLayout(activity);
        actionRow1.setOrientation(LinearLayout.HORIZONTAL);
        TextView copyBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "Copy Redacted Report",
                        pal.jumpPillFill,
                        pal.jumpPillText,
                        pal.accentCyan);
        copyBtn.setOnClickListener(
                v -> {
                    String transport =
                            wsClient != null ? wsClient.activeTransportSummary() : "Offline";
                    long rtt = wsClient != null ? wsClient.lastPingRttMs() : -1L;
                    TerminalUiKit.copyToClipboard(
                            activity,
                            "Chaos Term Diagnostics",
                            store.buildRedactedDiagnosticReport(activity, transport, rtt));
                });
        actionRow1.addView(
                copyBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f));

        TextView refreshHealthBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "Refresh", pal.bgElevated, pal.accentCyan, pal.border);
        refreshHealthBtn.setOnClickListener(
                v -> {
                    if (wsClient != null && wsClient.isAuthenticated()) {
                        wsClient.requestServerHealth();
                    }
                    renderReport.run();
                });
        LinearLayout.LayoutParams refLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.8f);
        refLp.setMarginStart(dp(8));
        actionRow1.addView(refreshHealthBtn, refLp);
        TerminalUiKit.addTopMarginView(card, actionRow1, dp(12));

        LinearLayout actionRow2 = new LinearLayout(activity);
        actionRow2.setOrientation(LinearLayout.HORIZONTAL);
        TextView clearBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "Clear Log", pal.bgElevated, pal.red, pal.border);
        clearBtn.setOnClickListener(
                v -> {
                    store.clearAll();
                    renderReport.run();
                    Toast.makeText(activity, "Diagnostic event log cleared", Toast.LENGTH_SHORT)
                            .show();
                });
        actionRow2.addView(
                clearBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView closeActionBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "Close", pal.bgElevated, pal.textPrimary, pal.border);
        closeActionBtn.setOnClickListener(v -> diagDialog.dismiss());
        LinearLayout.LayoutParams clLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        clLp.setMarginStart(dp(8));
        actionRow2.addView(closeActionBtn, clLp);
        TerminalUiKit.addTopMarginView(card, actionRow2, dp(8));

        diagDialog.setOnDismissListener(
                d -> {
                    if (activeDiagnosticsRefreshHook == renderReport) {
                        activeDiagnosticsRefreshHook = null;
                    }
                });

        FrameLayout marginBox = new FrameLayout(activity);
        FrameLayout.LayoutParams cardLp =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.setMargins(dp(16), dp(20), dp(16), dp(20));
        marginBox.addView(card, cardLp);
        diagDialog.setContentView(marginBox);

        Window win = diagDialog.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.CENTER;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
        host.showTrackedDialog(diagDialog);
    }

    private void restyleEditText(EditText et, ThemePalette pal) {
        if (et == null) {
            return;
        }
        et.setTextColor(pal.textPrimary);
        et.setHintTextColor(pal.textMuted);
        et.setBackground(TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
    }

    private TextView buildSettingsSectionHeader(String title, List<TextView> registry) {
        TextView tv = new TextView(activity);
        tv.setText(title);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        tv.setLetterSpacing(0.08f);
        registry.add(tv);
        return tv;
    }

    private void addSettingsDivider(LinearLayout parent, List<View> registry) {
        View div = new View(activity);
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        lp.topMargin = dp(12);
        parent.addView(div, lp);
        registry.add(div);
    }

    private TextView buildSettingsSegmentButton(String label) {
        TextView btn = new TextView(activity);
        btn.setText(label);
        btn.setGravity(Gravity.CENTER);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setMinHeight(dp(40));
        btn.setPadding(dp(6), dp(8), dp(6), dp(8));
        btn.setSingleLine(true);
        btn.setEllipsize(TextUtils.TruncateAt.END);
        return btn;
    }

    private void styleSettingsSegmentButton(TextView btn, boolean selected, ThemePalette pal) {
        btn.setTextColor(selected ? pal.accentCyan : pal.textPrimary);
        btn.setBackground(
                TerminalUiKit.roundedSurface(
                        selected ? pal.deepIonTint : pal.bgElevated,
                        dp(10),
                        selected ? Math.max(2, dp(2)) : dp(1),
                        selected ? pal.accentCyan : pal.border));
    }

    private TextView buildSettingsTogglePill() {
        TextView pill = new TextView(activity);
        pill.setGravity(Gravity.CENTER);
        pill.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        pill.setMinWidth(dp(54));
        pill.setPadding(dp(12), dp(4), dp(12), dp(4));
        return pill;
    }

    private void styleSettingsTogglePill(TextView pill, boolean on, ThemePalette pal) {
        pill.setText(on ? "ON" : "OFF");
        pill.setTextColor(on ? pal.emerald : pal.textMuted);
        pill.setBackground(
                TerminalUiKit.roundedSurface(
                        on ? pal.emeraldTint : pal.bgElevated,
                        dp(16),
                        dp(1),
                        on ? pal.emerald : pal.border));
    }

    private static void appendColoredSpan(SpannableStringBuilder ssb, String text, int color) {
        int start = ssb.length();
        ssb.append(text);
        ssb.setSpan(
                new ForegroundColorSpan(color),
                start,
                ssb.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
