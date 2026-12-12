package io.shafthq.rogterm.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Intent;
import android.graphics.Typeface;
import android.text.InputType;
import android.text.TextUtils;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * {@link ThemePalette}-aware controller for Hardware Keystore boot integrity verification,
 * {@code PERMISSION_DENIED} (Hardware/Keystore Lock), {@code UNAUTHENTICATED} (Google OAuth 2.0
 * PKCE Sign-In + Dual LAN / Internet WSS Endpoint setup + PKCS#12 provisioning), and startup
 * diagnostic fallback rendering.
 */
final class AuthAndLockScreensController {

    interface HostCallbacks {
        ThemePalette currentPalette();

        void showTrackedDialog(Dialog dialog);

        void onRetryIntegrityAndReconnect();
    }

    private final Activity activity;
    private final AndroidLockConfig lockConfig;
    private final PhoneDeviceGuard deviceGuard;
    private final GooglePkceAuthManager authManager;
    private final HostCallbacks host;
    private final ExecutorService bootIntegrityExecutor = Executors.newSingleThreadExecutor();

    private LinearLayout permissionOuterView;
    private LinearLayout permissionCardView;
    private TextView permissionBadgeView;
    private TextView permissionTitleView;
    private TextView permissionReasonView;
    private TextView permissionDiagCodeView;
    private TextView permissionCopyBtn;
    private TextView permissionRetryBtn;
    private TextView permissionSerialBtn;

    private ScrollView unauthScrollView;
    private LinearLayout unauthAuthCard;
    private TextView unauthBrandTagView;
    private TextView unauthAppTitleView;
    private TextView unauthKeystoreBadgeView;
    private TextView unauthDescView;
    private TextView unauthSignInBtn;
    private LinearLayout unauthConfigSheet;
    private TextView unauthSheetHeaderView;
    private EditText unauthLanHostInput;
    private EditText unauthLanPortInput;
    private EditText unauthInternetWssInput;
    private TextView unauthSaveEndpointBtn;
    private TextView unauthProvisionBtn;
    private LinearLayout unauthDiagRow;
    private TextView unauthDiagCodeView;
    private TextView unauthCopyHashBtn;

    AuthAndLockScreensController(
            Activity activity,
            AndroidLockConfig lockConfig,
            PhoneDeviceGuard deviceGuard,
            GooglePkceAuthManager authManager,
            HostCallbacks host) {
        this.activity = activity;
        this.lockConfig = lockConfig;
        this.deviceGuard = deviceGuard;
        this.authManager = authManager;
        this.host = host;
    }

    void shutdownCleanup() {
        bootIntegrityExecutor.shutdownNow();
    }

    void evaluateIntegrityAsync(
            final Consumer<PhoneDeviceGuard.IntegrityStatus> onResultOnUi,
            final Consumer<Throwable> onFatalUiError) {
        if (activity.isFinishing() || activity.isDestroyed() || bootIntegrityExecutor.isShutdown()) {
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
                            activity.runOnUiThread(
                                    () -> {
                                        try {
                                            onResultOnUi.accept(integrity);
                                        } catch (Throwable uiErr) {
                                            onFatalUiError.accept(uiErr);
                                        }
                                    });
                        } catch (Throwable workerErr) {
                            final String diag =
                                    PhoneDeviceGuard.computeEnrollmentDiagnosticCode(
                                            activity.getApplicationContext());
                            final PhoneDeviceGuard.IntegrityStatus fallback =
                                    new PhoneDeviceGuard.IntegrityStatus(
                                            false,
                                            false,
                                            "Android Hardware Keystore wakeup error: "
                                                    + workerErr.getClass().getSimpleName(),
                                            diag);
                            activity.runOnUiThread(
                                    () -> {
                                        try {
                                            onResultOnUi.accept(fallback);
                                        } catch (Throwable ignored) {
                                        }
                                    });
                        }
                    });
        } catch (RejectedExecutionException ignored) {
        }
    }

    static View buildFallbackDiagnosticScreen(Activity activity, Throwable err) {
        ScrollView sv = new ScrollView(activity);
        sv.setBackgroundColor(MainActivity.COLOR_VOID);
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 96, 48, 48);
        TextView title = new TextView(activity);
        title.setText("Chaos Pocket Terminal Startup Diagnostic");
        title.setTextColor(MainActivity.COLOR_CYBERNETIC_RED);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);
        box.addView(title);
        String msg =
                DiagnosticRetrospectiveStore.sanitizeZeroPii(
                        err != null
                                ? (err.getClass().getSimpleName() + ": " + err.getMessage())
                                : "Unknown startup error");
        TextView body = new TextView(activity);
        body.setText(msg);
        body.setTextColor(MainActivity.COLOR_OPTICAL_WHITE);
        body.setTypeface(Typeface.MONOSPACE);
        body.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        box.addView(body);
        sv.addView(box);
        return sv;
    }

    View buildPermissionDeniedScreen() {
        ThemePalette pal = host.currentPalette();
        permissionOuterView = new LinearLayout(activity);
        permissionOuterView.setOrientation(LinearLayout.VERTICAL);
        permissionOuterView.setGravity(Gravity.CENTER);
        permissionOuterView.setBackgroundColor(pal.bgVoid);
        int pad20 = dp(20);
        permissionOuterView.setPadding(pad20, pad20, pad20, pad20);

        permissionCardView = new LinearLayout(activity);
        permissionCardView.setOrientation(LinearLayout.VERTICAL);
        int pad22 = dp(22);
        permissionCardView.setPadding(pad22, pad22, pad22, pad22);
        permissionCardView.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(2), pal.red));

        permissionBadgeView = new TextView(activity);
        permissionBadgeView.setText("⛔  DEVICE / ACCOUNT LOCK ACTIVE");
        permissionBadgeView.setTextColor(pal.red);
        permissionBadgeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        permissionBadgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        permissionCardView.addView(permissionBadgeView);

        permissionTitleView = new TextView(activity);
        permissionTitleView.setText("Execution Blocked by PhoneDeviceGuard");
        permissionTitleView.setTextColor(pal.textPrimary);
        permissionTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        permissionTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);
        TerminalUiKit.addTopMarginView(permissionCardView, permissionTitleView, dp(10));

        permissionReasonView = new TextView(activity);
        permissionReasonView.setTextColor(pal.textMuted);
        permissionReasonView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        TerminalUiKit.addTopMarginView(permissionCardView, permissionReasonView, dp(10));

        permissionDiagCodeView = new TextView(activity);
        permissionDiagCodeView.setTextColor(pal.accentCyan);
        permissionDiagCodeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        permissionDiagCodeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        permissionDiagCodeView.setPadding(dp(12), dp(10), dp(12), dp(10));
        permissionDiagCodeView.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        TerminalUiKit.addTopMarginView(permissionCardView, permissionDiagCodeView, dp(16));

        permissionCopyBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "Copy Salted Diagnostic Hash",
                        pal.bgElevated,
                        pal.textPrimary,
                        pal.border);
        permissionCopyBtn.setOnClickListener(
                v -> {
                    String code = PhoneDeviceGuard.computeEnrollmentDiagnosticCode(activity);
                    TerminalUiKit.copyToClipboard(activity, "Chaos Term Enrollment Hash", code);
                });
        TerminalUiKit.addTopMarginView(permissionCardView, permissionCopyBtn, dp(14));

        permissionRetryBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "↻  Verify & Reconnect Tunnel",
                        pal.emerald,
                        pal.isLight ? 0xFFFFFFFF : pal.bgVoid,
                        pal.emerald);
        permissionRetryBtn.setOnClickListener(v -> host.onRetryIntegrityAndReconnect());
        TerminalUiKit.addTopMarginView(permissionCardView, permissionRetryBtn, dp(12));

        permissionSerialBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "One-Time Hardware Serial Activation",
                        pal.jumpPillFill,
                        pal.jumpPillText,
                        pal.accentCyan);
        permissionSerialBtn.setOnClickListener(v -> showOneTimeSerialActivationDialog());
        TerminalUiKit.addTopMarginView(permissionCardView, permissionSerialBtn, dp(10));

        permissionOuterView.addView(
                permissionCardView,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        permissionOuterView.setVisibility(View.GONE);
        return permissionOuterView;
    }

    View buildUnauthenticatedScreen() {
        ThemePalette pal = host.currentPalette();
        unauthScrollView = new ScrollView(activity);
        unauthScrollView.setFillViewport(true);
        unauthScrollView.setBackgroundColor(pal.bgVoid);

        LinearLayout container = new LinearLayout(activity);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setGravity(Gravity.CENTER_VERTICAL);
        container.setPadding(dp(20), dp(24), dp(20), dp(24));

        unauthAuthCard = new LinearLayout(activity);
        unauthAuthCard.setOrientation(LinearLayout.VERTICAL);
        unauthAuthCard.setPadding(dp(20), dp(20), dp(20), dp(20));
        unauthAuthCard.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        unauthBrandTagView = new TextView(activity);
        unauthBrandTagView.setText("CHAOSENGINE • QUANTUM MANDATE");
        unauthBrandTagView.setTextColor(pal.accentCyan);
        unauthBrandTagView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        unauthBrandTagView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        unauthBrandTagView.setSingleLine(true);
        unauthBrandTagView.setEllipsize(TextUtils.TruncateAt.END);
        unauthAuthCard.addView(unauthBrandTagView);

        unauthAppTitleView = new TextView(activity);
        unauthAppTitleView.setText("Chaos Pocket Terminal");
        unauthAppTitleView.setTextColor(pal.textPrimary);
        unauthAppTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        unauthAppTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21f);
        TerminalUiKit.addTopMarginView(unauthAuthCard, unauthAppTitleView, dp(6));

        unauthKeystoreBadgeView = new TextView(activity);
        unauthKeystoreBadgeView.setTextColor(pal.emerald);
        unauthKeystoreBadgeView.setTypeface(Typeface.MONOSPACE);
        unauthKeystoreBadgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        TerminalUiKit.addTopMarginView(unauthAuthCard, unauthKeystoreBadgeView, dp(6));

        unauthDescView = new TextView(activity);
        unauthDescView.setText(
                "Authenticate with your locked Google Account via RFC 8252 OAuth 2.0 PKCE (S256) "
                        + "to unlock the SPKI-pinned mTLS 1.3 & E2EE WebSocket multiplexer.");
        unauthDescView.setTextColor(pal.textMuted);
        unauthDescView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        TerminalUiKit.addTopMarginView(unauthAuthCard, unauthDescView, dp(12));

        unauthSignInBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "Sign in with Google (OAuth 2.0 PKCE)",
                        pal.jumpPillFill,
                        pal.jumpPillText,
                        pal.accentCyan);
        unauthSignInBtn.setOnClickListener(v -> launchGooglePkceSignIn());
        TerminalUiKit.addTopMarginView(unauthAuthCard, unauthSignInBtn, dp(18));

        container.addView(unauthAuthCard);

        unauthConfigSheet = new LinearLayout(activity);
        unauthConfigSheet.setOrientation(LinearLayout.VERTICAL);
        unauthConfigSheet.setPadding(dp(20), dp(18), dp(20), dp(18));
        unauthConfigSheet.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));
        LinearLayout.LayoutParams sheetLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        sheetLp.topMargin = dp(16);

        unauthSheetHeaderView = new TextView(activity);
        unauthSheetHeaderView.setText("WI-FI LAN & INTERNET (wss://) ENDPOINTS");
        unauthSheetHeaderView.setTextColor(pal.textMuted);
        unauthSheetHeaderView.setTypeface(Typeface.DEFAULT_BOLD);
        unauthSheetHeaderView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        unauthConfigSheet.addView(unauthSheetHeaderView);

        LinearLayout hostPortRow = new LinearLayout(activity);
        hostPortRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams hpRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        hpRowLp.topMargin = dp(10);

        unauthLanHostInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Workstation LAN/WAN IP", deviceGuard.loadLanHost());
        hostPortRow.addView(
                unauthLanHostInput,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        unauthLanPortInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Port", Integer.toString(deviceGuard.loadLanPort()));
        unauthLanPortInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        LinearLayout.LayoutParams portLp =
                new LinearLayout.LayoutParams(dp(92), ViewGroup.LayoutParams.WRAP_CONTENT);
        portLp.setMarginStart(dp(8));
        hostPortRow.addView(unauthLanPortInput, portLp);
        unauthConfigSheet.addView(hostPortRow, hpRowLp);

        unauthInternetWssInput =
                TerminalUiKit.createStyledEditText(
                        activity,
                        pal,
                        "Internet wss:// tunnel (optional / auto-beacon)",
                        deviceGuard.loadInternetWssEndpoint());
        TerminalUiKit.addTopMarginView(unauthConfigSheet, unauthInternetWssInput, dp(8));

        LinearLayout btnRow = new LinearLayout(activity);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams btnRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        btnRowLp.topMargin = dp(10);

        unauthSaveEndpointBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "Save Endpoints", pal.bgElevated, pal.textPrimary, pal.border);
        unauthSaveEndpointBtn.setOnClickListener(
                v -> {
                    saveDualEndpointsFromInputs(
                            deviceGuard,
                            lockConfig,
                            unauthLanHostInput,
                            unauthLanPortInput,
                            unauthInternetWssInput);
                    Toast.makeText(
                                    activity,
                                    "Saved encrypted LAN & Internet endpoints in Keystore",
                                    Toast.LENGTH_SHORT)
                            .show();
                });
        btnRow.addView(
                unauthSaveEndpointBtn,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        unauthProvisionBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "mTLS Seal", pal.bgElevated, pal.accentCyan, pal.border);
        unauthProvisionBtn.setOnClickListener(v -> showProvisioningDialog());
        LinearLayout.LayoutParams provLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        provLp.setMarginStart(dp(8));
        btnRow.addView(unauthProvisionBtn, provLp);
        unauthConfigSheet.addView(btnRow, btnRowLp);

        unauthDiagRow = new LinearLayout(activity);
        unauthDiagRow.setOrientation(LinearLayout.HORIZONTAL);
        unauthDiagRow.setGravity(Gravity.CENTER_VERTICAL);
        unauthDiagRow.setPadding(dp(12), dp(6), dp(8), dp(6));
        unauthDiagRow.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        TerminalUiKit.addTopMarginView(unauthConfigSheet, unauthDiagRow, dp(12));

        unauthDiagCodeView = new TextView(activity);
        unauthDiagCodeView.setTextColor(pal.accentCyan);
        unauthDiagCodeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        unauthDiagCodeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        unauthDiagCodeView.setSingleLine(true);
        unauthDiagCodeView.setEllipsize(TextUtils.TruncateAt.END);
        unauthDiagRow.addView(
                unauthDiagCodeView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        unauthCopyHashBtn = new TextView(activity);
        unauthCopyHashBtn.setText("Copy");
        unauthCopyHashBtn.setTextColor(pal.textPrimary);
        unauthCopyHashBtn.setTypeface(Typeface.DEFAULT_BOLD);
        unauthCopyHashBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        unauthCopyHashBtn.setGravity(Gravity.CENTER);
        unauthCopyHashBtn.setMinWidth(dp(56));
        unauthCopyHashBtn.setMinimumWidth(dp(56));
        unauthCopyHashBtn.setMinHeight(dp(48));
        unauthCopyHashBtn.setMinimumHeight(dp(48));
        unauthCopyHashBtn.setContentDescription("Copy enrollment diagnostic hash");
        unauthCopyHashBtn.setOnClickListener(
                v ->
                        TerminalUiKit.copyToClipboard(
                                activity,
                                "Chaos Term Enrollment Hash",
                                PhoneDeviceGuard.computeEnrollmentDiagnosticCode(activity)));
        unauthDiagRow.addView(unauthCopyHashBtn);

        container.addView(unauthConfigSheet, sheetLp);
        unauthScrollView.addView(container);
        unauthScrollView.setVisibility(View.GONE);
        return unauthScrollView;
    }

    void bindPermissionDeniedFailure(String reason, String diagnosticCode) {
        if (permissionReasonView != null) {
            permissionReasonView.setText(reason != null ? reason : "");
        }
        if (permissionDiagCodeView != null) {
            permissionDiagCodeView.setText("Diagnostic Hash: " + diagnosticCode);
        }
    }

    void bindIntegrityVerifiedStatus(PhoneDeviceGuard.IntegrityStatus integrity) {
        if (unauthKeystoreBadgeView != null && integrity != null) {
            unauthKeystoreBadgeView.setText(
                    integrity.strongBoxBacked()
                            ? "🔒 Android StrongBox AES-256-GCM Active"
                            : "🔒 Hardware TEE Keystore AES-256-GCM Active");
        }
        if (unauthDiagCodeView != null && integrity != null) {
            unauthDiagCodeView.setText("Hash: " + integrity.diagnosticCode());
        }
    }

    void refreshUnauthenticatedEndpointInputs() {
        if (unauthLanHostInput != null) {
            unauthLanHostInput.setText(deviceGuard.loadLanHost());
        }
        if (unauthLanPortInput != null) {
            unauthLanPortInput.setText(Integer.toString(deviceGuard.loadLanPort()));
        }
        if (unauthInternetWssInput != null) {
            unauthInternetWssInput.setText(deviceGuard.loadInternetWssEndpoint());
        }
    }

    void applyTheme(ThemePalette pal) {
        if (pal == null) {
            return;
        }
        if (permissionOuterView != null) {
            permissionOuterView.setBackgroundColor(pal.bgVoid);
        }
        if (permissionCardView != null) {
            permissionCardView.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(2), pal.red));
        }
        if (permissionBadgeView != null) {
            permissionBadgeView.setTextColor(pal.red);
        }
        if (permissionTitleView != null) {
            permissionTitleView.setTextColor(pal.textPrimary);
        }
        if (permissionReasonView != null) {
            permissionReasonView.setTextColor(pal.textMuted);
        }
        if (permissionDiagCodeView != null) {
            permissionDiagCodeView.setTextColor(pal.accentCyan);
            permissionDiagCodeView.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        }
        if (permissionCopyBtn != null) {
            permissionCopyBtn.setTextColor(pal.textPrimary);
            permissionCopyBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(24), dp(1), pal.border));
        }
        if (permissionRetryBtn != null) {
            permissionRetryBtn.setTextColor(pal.isLight ? 0xFFFFFFFF : pal.bgVoid);
            permissionRetryBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.emerald, dp(24), dp(1), pal.emerald));
        }
        if (permissionSerialBtn != null) {
            permissionSerialBtn.setTextColor(pal.jumpPillText);
            permissionSerialBtn.setBackground(
                    TerminalUiKit.roundedSurface(
                            pal.jumpPillFill, dp(24), dp(1), pal.accentCyan));
        }

        if (unauthScrollView != null) {
            unauthScrollView.setBackgroundColor(pal.bgVoid);
        }
        if (unauthAuthCard != null) {
            unauthAuthCard.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));
        }
        if (unauthBrandTagView != null) {
            unauthBrandTagView.setTextColor(pal.accentCyan);
        }
        if (unauthAppTitleView != null) {
            unauthAppTitleView.setTextColor(pal.textPrimary);
        }
        if (unauthKeystoreBadgeView != null) {
            unauthKeystoreBadgeView.setTextColor(pal.emerald);
        }
        if (unauthDescView != null) {
            unauthDescView.setTextColor(pal.textMuted);
        }
        if (unauthSignInBtn != null) {
            unauthSignInBtn.setTextColor(pal.jumpPillText);
            unauthSignInBtn.setBackground(
                    TerminalUiKit.roundedSurface(
                            pal.jumpPillFill, dp(24), dp(1), pal.accentCyan));
        }
        if (unauthConfigSheet != null) {
            unauthConfigSheet.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));
        }
        if (unauthSheetHeaderView != null) {
            unauthSheetHeaderView.setTextColor(pal.textMuted);
        }
        restyleEditText(unauthLanHostInput, pal);
        restyleEditText(unauthLanPortInput, pal);
        restyleEditText(unauthInternetWssInput, pal);
        if (unauthSaveEndpointBtn != null) {
            unauthSaveEndpointBtn.setTextColor(pal.textPrimary);
            unauthSaveEndpointBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(24), dp(1), pal.border));
        }
        if (unauthProvisionBtn != null) {
            unauthProvisionBtn.setTextColor(pal.accentCyan);
            unauthProvisionBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(24), dp(1), pal.border));
        }
        if (unauthDiagRow != null) {
            unauthDiagRow.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        }
        if (unauthDiagCodeView != null) {
            unauthDiagCodeView.setTextColor(pal.accentCyan);
        }
        if (unauthCopyHashBtn != null) {
            unauthCopyHashBtn.setTextColor(pal.textPrimary);
        }
    }

    private void restyleEditText(EditText et, ThemePalette pal) {
        if (et == null) {
            return;
        }
        et.setTextColor(pal.textPrimary);
        et.setHintTextColor(pal.textMuted);
        et.setBackground(TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
    }

    void launchGooglePkceSignIn() {
        saveDualEndpointsFromInputs(
                deviceGuard,
                lockConfig,
                unauthLanHostInput,
                unauthLanPortInput,
                unauthInternetWssInput);
        try {
            Intent browserIntent = authManager.prepareAuthorizationIntent(activity);
            if (browserIntent.getComponent() == null && browserIntent.getData() != null) {
                android.content.ComponentName resolved =
                        GooglePkceAuthManager.resolveBrowserComponent(
                                activity, browserIntent.getData());
                if (resolved != null) {
                    browserIntent.setPackage(resolved.getPackageName());
                    browserIntent.setComponent(resolved);
                }
            }
            if (browserIntent.getComponent() == null) {
                Toast.makeText(
                                activity,
                                "No web browser available for Google OAuth PKCE",
                                Toast.LENGTH_LONG)
                        .show();
                return;
            }
            activity.startActivity(browserIntent);
        } catch (RuntimeException e) {
            Toast.makeText(
                            activity,
                            "Unable to launch browser for Google OAuth PKCE: " + e.getMessage(),
                            Toast.LENGTH_LONG)
                    .show();
        }
    }

    static void saveDualEndpointsFromInputs(
            PhoneDeviceGuard deviceGuard,
            AndroidLockConfig lockConfig,
            EditText lanHostField,
            EditText lanPortField,
            EditText internetWssField) {
        String lanHost =
                lanHostField != null && lanHostField.getText() != null
                        ? lanHostField.getText().toString().trim()
                        : "";
        int port = lockConfig.defaultRogPort();
        if (lanPortField != null && lanPortField.getText() != null) {
            try {
                int candidate = Integer.parseInt(lanPortField.getText().toString().trim());
                if (candidate >= 1 && candidate <= 65535) {
                    port = candidate;
                }
            } catch (NumberFormatException ignored) {
            }
        }
        deviceGuard.saveLanEndpoint(
                lanHost.isEmpty() ? lockConfig.defaultRogHost() : lanHost, port);

        if (internetWssField != null && internetWssField.getText() != null) {
            String rawWss = internetWssField.getText().toString().trim();
            deviceGuard.saveInternetWssEndpoint(rawWss);
        }
    }

    void showOneTimeSerialActivationDialog() {
        ThemePalette pal = host.currentPalette();
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(8));

        final EditText serialInput =
                TerminalUiKit.createStyledEditText(
                        activity,
                        pal,
                        "Enter Device Serial Number (Settings -> About)",
                        "");
        box.addView(serialInput);

        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)
                        .setTitle("Activate Hardware Keystore Seal")
                        .setMessage(
                                "Enter your enrolled Android device serial number once to seal this APK"
                                        + " inside the hardware StrongBox Keystore.")
                        .setView(box)
                        .setPositiveButton(
                                "Verify & Seal",
                                (d, w) -> {
                                    String serial =
                                            serialInput
                                                    .getText()
                                                    .toString()
                                                    .trim()
                                                    .toUpperCase(Locale.ROOT);
                                    if (!serial.isEmpty()) {
                                        deviceGuard.provisionPhoneSealToken(serial);
                                        host.onRetryIntegrityAndReconnect();
                                    }
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        host.showTrackedDialog(dialog);
    }

    void showProvisioningDialog() {
        ThemePalette pal = host.currentPalette();
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(8));

        final EditText sealInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Optional Hardware Seal Token", "");
        final EditText p12Base64Input =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Client PKCS#12 Base64 (optional)", "");
        final EditText p12PassInput =
                TerminalUiKit.createStyledEditText(activity, pal, "PKCS#12 Password", "");
        p12PassInput.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);

        box.addView(sealInput);
        TerminalUiKit.addTopMarginView(box, p12Base64Input, dp(8));
        TerminalUiKit.addTopMarginView(box, p12PassInput, dp(8));

        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)
                        .setTitle("Keystore mTLS & Hardware Seal")
                        .setView(box)
                        .setPositiveButton(
                                "Seal in Keystore",
                                (d, w) -> {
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
                                                            activity,
                                                            "Stored PKCS#12 identity in Hardware Keystore",
                                                            Toast.LENGTH_SHORT)
                                                    .show();
                                        } catch (IllegalArgumentException ex) {
                                            Toast.makeText(
                                                            activity,
                                                            "Invalid PKCS#12 Base64",
                                                            Toast.LENGTH_LONG)
                                                    .show();
                                        }
                                    }
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        host.showTrackedDialog(dialog);
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
