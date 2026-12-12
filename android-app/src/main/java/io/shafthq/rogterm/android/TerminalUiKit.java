package io.shafthq.rogterm.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.net.Uri;
import android.os.Build;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.util.Objects;

/**
 * Shared pure-Java UI view builders, workspace chrome views (top bar, status banners, HUD chips,
 * empty/loading cards, responsive split/drawer layout), accessibility helpers, and clipboard
 * utilities for Chaos Pocket Terminal (API 29-35, zero XML layout bloat).
 */
final class TerminalUiKit {

    static final int WIDE_RAIL_BREAKPOINT_DP = 640;
    static final int LARGE_PASTE_CHAR_THRESHOLD = 4_096;
    static final int LARGE_PASTE_LINE_THRESHOLD = 40;
    private static final long FOREGROUND_ALERT_HUD_AUTO_HIDE_MS = 8_000L;

    private TerminalUiKit() {}

    static int dp(Context context, int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    static GradientDrawable roundedSurface(
            int fillArgb, int radiusPx, int strokeWidthPx, int strokeArgb) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillArgb);
        gd.setCornerRadius(radiusPx);
        if (strokeWidthPx > 0) {
            gd.setStroke(strokeWidthPx, strokeArgb);
        }
        return gd;
    }

    static void addTopMarginView(LinearLayout parent, View child, int topMarginPx) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = topMarginPx;
        parent.addView(child, lp);
    }

    static void addHudChildWithBottomMargin(LinearLayout hud, View child, int bottomMarginPx) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = bottomMarginPx;
        hud.addView(child, lp);
    }

    static void addSpacedBarButton(LinearLayout row, View btn) {
        LinearLayout.LayoutParams lp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        int marginPx =
                Math.max(4, Math.round(4f * btn.getResources().getDisplayMetrics().density));
        lp.setMarginEnd(marginPx);
        row.addView(btn, lp);
    }

    static TextView createTopBarIconButton(
            Context context, String symbol, int color, String contentDesc) {
        int minPx = dp(context, 48);
        TextView btn = new TextView(context);
        btn.setText(symbol);
        btn.setTextColor(color);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setMinWidth(minPx);
        btn.setMinimumWidth(minPx);
        btn.setMinHeight(minPx);
        btn.setMinimumHeight(minPx);
        btn.setContentDescription(contentDesc);
        return btn;
    }

    static TextView createActionPillButton(
            Context context, String text, int fillArgb, int textArgb, int strokeArgb) {
        TextView btn = new TextView(context);
        btn.setText(text);
        btn.setTextColor(textArgb);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setEllipsize(TextUtils.TruncateAt.END);
        int minH = dp(context, 48);
        btn.setMinHeight(minH);
        btn.setMinimumHeight(minH);
        btn.setPadding(dp(context, 18), dp(context, 10), dp(context, 18), dp(context, 10));
        btn.setContentDescription(text);
        btn.setBackground(
                roundedSurface(fillArgb, dp(context, 24), dp(context, 1), strokeArgb));
        return btn;
    }

    static TextView createCompactBannerButton(
            Context context, String text, int fillArgb, int textArgb, int borderArgb) {
        TextView btn = new TextView(context);
        btn.setText(text);
        btn.setTextColor(textArgb);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        int minH = dp(context, 48);
        int minW = dp(context, 64);
        btn.setMinHeight(minH);
        btn.setMinimumHeight(minH);
        btn.setMinWidth(minW);
        btn.setMinimumWidth(minW);
        btn.setPadding(dp(context, 12), dp(context, 6), dp(context, 12), dp(context, 6));
        btn.setContentDescription(text);
        btn.setBackground(
                roundedSurface(fillArgb, dp(context, 12), dp(context, 1), borderArgb));
        return btn;
    }

    static TextView createToolbarKeyButton(
            Context context,
            ThemePalette palette,
            String label,
            int minWidthPx,
            String contentDesc) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        TextView btn = new TextView(context);
        btn.setText(label);
        btn.setTextColor(pal.textPrimary);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        int minH = dp(context, 48);
        btn.setMinWidth(minWidthPx);
        btn.setMinimumWidth(minWidthPx);
        btn.setMinHeight(minH);
        btn.setMinimumHeight(minH);
        btn.setPadding(dp(context, 8), dp(context, 6), dp(context, 8), dp(context, 6));
        btn.setBackground(
                roundedSurface(pal.bgElevated, dp(context, 12), dp(context, 1), pal.border));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    static ImageView createToolbarIconKeyButton(
            Context context,
            ThemePalette palette,
            Drawable icon,
            int minWidthPx,
            String contentDesc) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        ImageView btn = new ImageView(context);
        btn.setImageDrawable(icon);
        btn.setScaleType(ImageView.ScaleType.CENTER);
        btn.setMinimumWidth(minWidthPx);
        btn.setMinimumHeight(dp(context, 48));
        btn.setClickable(true);
        btn.setFocusable(true);
        btn.setPadding(dp(context, 8), dp(context, 6), dp(context, 8), dp(context, 6));
        btn.setBackground(
                roundedSurface(pal.bgElevated, dp(context, 12), dp(context, 1), pal.border));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    static EditText createStyledEditText(
            Context context, ThemePalette palette, String hint, String initialValue) {
        ThemePalette pal = palette != null ? palette : ThemePalette.DARK;
        EditText et = new EditText(context);
        et.setHint(hint);
        et.setText(initialValue);
        et.setHintTextColor(pal.textMuted);
        et.setTextColor(pal.textPrimary);
        et.setTypeface(Typeface.MONOSPACE);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        et.setSingleLine(true);
        et.setMinHeight(dp(context, 48));
        et.setPadding(dp(context, 12), dp(context, 10), dp(context, 12), dp(context, 10));
        et.setBackground(
                roundedSurface(pal.bgElevated, dp(context, 12), dp(context, 1), pal.border));
        return et;
    }

    static ScrollView wrapBottomSheetCardInScrollView(Context context, LinearLayout card) {
        ScrollView scroll = new ScrollView(context);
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

    static void styleBottomSheetWindow(Dialog sheet) {
        Window win = sheet.getWindow();
        if (win != null) {
            win.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams wlp = win.getAttributes();
            wlp.gravity = Gravity.BOTTOM;
            wlp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            wlp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            win.setAttributes(wlp);
        }
    }

    static AlertDialog.Builder newThemedAlertDialogBuilder(
            Context context, ThemePalette palette) {
        int themeResId =
                (palette != null && palette.isLight)
                        ? android.R.style.Theme_DeviceDefault_Light_Dialog_Alert
                        : android.R.style.Theme_DeviceDefault_Dialog_Alert;
        return new AlertDialog.Builder(context, themeResId);
    }

    static void copyToClipboard(Context context, String label, String value) {
        if (context == null) {
            return;
        }
        ClipboardManager cm =
                (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, value != null ? value : ""));
            Toast.makeText(context, "Copied to clipboard", Toast.LENGTH_SHORT).show();
        }
    }

    static String readPrimaryClipboardText(Context context) {
        if (context == null) {
            return "";
        }
        ClipboardManager cm =
                (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null || !cm.hasPrimaryClip()) {
            return "";
        }
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() <= 0) {
            return "";
        }
        CharSequence text = clip.getItemAt(0).coerceToText(context);
        return text != null ? text.toString() : "";
    }

    static String extractAndConsumeDeepLinkSessionId(
            Intent intent, TerminalWatchController watchController) {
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
                raw = data.getLastPathSegment();
            }
        }
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        String trimmed = raw.trim();
        if (watchController != null) {
            watchController.dismissAlertForSession(trimmed);
        }
        return trimmed;
    }

    static boolean shouldUseCompactTopBarChrome(int screenWidthDp, float fontScale) {
        return (screenWidthDp > 0 && screenWidthDp < 390) || fontScale > 1.2f;
    }

    static float cappedTopBarBadgeTextDp(float baseSp, float fontScale, float maxDp) {
        float safeScale = (fontScale > 0f) ? fontScale : 1.0f;
        return Math.min(maxDp, baseSp * safeScale);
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

    static void applyViewStateDescription(View view, CharSequence stateDesc) {
        if (view != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Api30AccessibilityHelper.setStateDescription(view, stateDesc);
        }
    }

    /**
     * Minimalist v3.5.0 Top App Bar, Status Banners (Offline / Error / Partial / Handshake),
     * Foreground Alert HUD chip, Empty / Loading cards, and responsive workspace split container
     * with Light & Dark palette support.
     */
    static final class WorkspaceChromeViews {

        interface ChromeActions {
            void onToggleDrawer();

            void onQuickNewTerminal();

            void onCustomNewTerminal();

            void onRenameActiveSession();

            void onOpenMultiLineCopy();

            void onOpenSettings();

            void onRetryReconnectNow();

            void onSelectAlertedSession(String sessionId);
        }

        private final Activity activity;
        private final ChromeActions actions;

        FrameLayout workspaceOverlayRoot;
        LinearLayout workspaceHorizontalSplit;
        LinearLayout mainTerminalColumn;
        FrameLayout viewportFrame;

        LinearLayout topAppBarLayout;
        View topBarBorderView;
        FrameLayout tabBtnTouch;
        LinearLayout topTitleCol;
        ImageView topCopyBtn;
        ImageView topQuickAddBtn;
        ImageView topSettingsBtn;
        TextView tabCounterSquareText;
        GradientDrawable tabCounterSquareBg;
        View unreadTabDotView;
        GradientDrawable unreadTabDotBg;
        TextView topSessionTitleView;
        TextView topSessionStatePillView;
        GradientDrawable topSessionStatePillBg;
        TextView topSessionCwdView;

        TextView foregroundAlertHudChip;
        GradientDrawable foregroundAlertHudBg;
        private String foregroundAlertTargetSessionId = null;
        private final Runnable hideForegroundAlertHudRunnable = this::dismissForegroundAlertHudChip;
        LinearLayout topHandshakeBannerView;
        TextView topHandshakeBannerText;

        LinearLayout offlineBannerView;
        TextView offlineBannerText;
        TextView offlineRetryBtn;
        LinearLayout partialReplayBannerView;
        TextView partialReplayLabel;
        TextView partialReplayDismissBtn;
        private boolean partialBannerDismissed = false;
        LinearLayout errorBannerView;
        TextView errorBannerText;
        TextView errorDismissBtn;

        LinearLayout emptySessionsCard;
        TextView emptyTitleView;
        TextView emptySubView;
        TextView emptySpawnBtn;
        LinearLayout loadingHandshakeCard;
        TextView loadingHandshakeTitleView;
        TextView loadingHandshakeEndpointText;

        private String lastRenderedTitle = null;
        private String lastRenderedCwdMeta = null;
        private String lastRenderedTopStatePill = null;

        WorkspaceChromeViews(Activity activity, ChromeActions actions) {
            this.activity = activity;
            this.actions = actions;
        }

        String foregroundAlertTargetSessionId() {
            return foregroundAlertTargetSessionId;
        }

        boolean isPartialBannerDismissed() {
            return partialBannerDismissed;
        }

        void resetPartialBannerDismissed() {
            this.partialBannerDismissed = false;
        }

        void invalidateCachedTitle() {
            this.lastRenderedTitle = null;
        }

        void onDestroyCleanup() {
            if (foregroundAlertHudChip != null) {
                foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
            }
        }

        FrameLayout buildAuthenticatedWorkspace(
                ThemePalette pal,
                VerticalTabDrawerView drawer,
                ViewportScrollAndZoomController viewportController,
                TerminalKeyDockController keyDockController,
                TerminalCopySheetController copySheetController) {
            int match = ViewGroup.LayoutParams.MATCH_PARENT;
            workspaceOverlayRoot = new FrameLayout(activity);
            workspaceOverlayRoot.setBackgroundColor(pal.bgVoid);

            workspaceHorizontalSplit = new LinearLayout(activity);
            workspaceHorizontalSplit.setOrientation(LinearLayout.HORIZONTAL);
            workspaceOverlayRoot.addView(
                    workspaceHorizontalSplit, new FrameLayout.LayoutParams(match, match));

            mainTerminalColumn = new LinearLayout(activity);
            mainTerminalColumn.setOrientation(LinearLayout.VERTICAL);
            mainTerminalColumn.setBackgroundColor(pal.bgVoid);
            workspaceHorizontalSplit.addView(
                    mainTerminalColumn, new LinearLayout.LayoutParams(0, match, 1f));

            mainTerminalColumn.addView(buildTopAppBar(pal));
            mainTerminalColumn.addView(
                    buildTopBarDivider(pal), new LinearLayout.LayoutParams(match, d(1)));
            mainTerminalColumn.addView(buildOfflineBanner(pal));
            mainTerminalColumn.addView(buildErrorBanner(pal));
            mainTerminalColumn.addView(
                    buildTerminalViewportFrame(
                            pal, viewportController, keyDockController, copySheetController),
                    new LinearLayout.LayoutParams(match, 0, 1f));
            mainTerminalColumn.addView(keyDockController.buildComposerDock());

            workspaceOverlayRoot.addView(drawer);
            viewportController.installGestures();
            return workspaceOverlayRoot;
        }

        private FrameLayout buildTerminalViewportFrame(
                ThemePalette pal,
                ViewportScrollAndZoomController viewportController,
                TerminalKeyDockController keyDockController,
                TerminalCopySheetController copySheetController) {
            int match = ViewGroup.LayoutParams.MATCH_PARENT;
            int wrap = ViewGroup.LayoutParams.WRAP_CONTENT;
            viewportFrame = new FrameLayout(activity);
            viewportFrame.setBackgroundColor(pal.terminalBg);
            viewportFrame.addView(
                    viewportController.createTerminalListView(),
                    new FrameLayout.LayoutParams(match, match));

            FrameLayout.LayoutParams emptyLp =
                    new FrameLayout.LayoutParams(wrap, wrap, Gravity.CENTER);
            emptyLp.setMargins(d(24), d(24), d(24), d(24));
            viewportFrame.addView(buildEmptySessionsCard(pal), emptyLp);
            viewportFrame.addView(
                    buildLoadingHandshakeCard(pal),
                    new FrameLayout.LayoutParams(wrap, wrap, Gravity.CENTER));

            // ADV2-UX-02 & ADV2-UX-04: Gravity.TOP and Gravity.BOTTOM zero-SIGWINCH HUD overlays
            LinearLayout topHudOverlay = new LinearLayout(activity);
            topHudOverlay.setOrientation(LinearLayout.VERTICAL);
            topHudOverlay.setPadding(d(8), d(6), d(8), 0);
            addHudChildWithBottomMargin(
                    topHudOverlay, copySheetController.buildFindInScrollbackHudBar(), d(4));
            addHudChildWithBottomMargin(topHudOverlay, buildForegroundAlertHudChip(pal), d(4));
            addHudChildWithBottomMargin(topHudOverlay, buildTopHandshakeIndicatorBanner(pal), d(4));
            addHudChildWithBottomMargin(topHudOverlay, buildPartialReplayBanner(pal), d(4));
            topHudOverlay.addView(
                    viewportController.buildUltrawideSyncBanner(),
                    new LinearLayout.LayoutParams(match, wrap));
            viewportFrame.addView(
                    topHudOverlay, new FrameLayout.LayoutParams(match, wrap, Gravity.TOP));

            LinearLayout bottomHudOverlay = new LinearLayout(activity);
            bottomHudOverlay.setOrientation(LinearLayout.VERTICAL);
            bottomHudOverlay.setPadding(d(8), 0, d(8), d(6));
            LinearLayout.LayoutParams jumpLp = new LinearLayout.LayoutParams(wrap, wrap);
            jumpLp.gravity = Gravity.CENTER_HORIZONTAL;
            jumpLp.bottomMargin = d(6);
            bottomHudOverlay.addView(viewportController.buildJumpLatestButton(), jumpLp);
            TextView echoChip = keyDockController.buildLastCommandEchoChipOverlay();
            addHudChildWithBottomMargin(bottomHudOverlay, echoChip, d(4));
            LinearLayout chordRow = keyDockController.buildArmedChordHudOverlay();
            bottomHudOverlay.addView(chordRow, new LinearLayout.LayoutParams(match, wrap));
            viewportFrame.addView(
                    bottomHudOverlay, new FrameLayout.LayoutParams(match, wrap, Gravity.BOTTOM));

            viewportController.bindViewportContainers(
                    viewportFrame, topHudOverlay, bottomHudOverlay, echoChip, chordRow);
            return viewportFrame;
        }

        void updateResponsiveRailPlacement(Configuration cfg, VerticalTabDrawerView drawer) {
            if (drawer == null || workspaceHorizontalSplit == null || workspaceOverlayRoot == null) {
                return;
            }
            boolean wideMode = cfg != null && cfg.screenWidthDp >= WIDE_RAIL_BREAKPOINT_DP;
            ViewGroup currentParent = (ViewGroup) drawer.getParent();
            ViewGroup targetParent = wideMode ? workspaceHorizontalSplit : workspaceOverlayRoot;
            if (currentParent != targetParent) {
                if (currentParent != null) {
                    currentParent.removeView(drawer);
                }
                if (wideMode) {
                    workspaceHorizontalSplit.addView(drawer, 0);
                } else {
                    workspaceOverlayRoot.addView(drawer);
                }
            }
            drawer.setPinnedMode(wideMode);
        }

        View buildTopAppBar(ThemePalette pal) {
            topAppBarLayout = new LinearLayout(activity);
            topAppBarLayout.setOrientation(LinearLayout.HORIZONTAL);
            topAppBarLayout.setGravity(Gravity.CENTER_VERTICAL);
            topAppBarLayout.setBackgroundColor(pal.bgCarbon);
            topAppBarLayout.setPadding(d(6), d(4), d(6), d(4));
            topAppBarLayout.setMinimumHeight(d(54));

            tabBtnTouch =
                    new AccessibleButtonFrameLayout(
                            activity, "toggle session tab drawer", "open new terminal");
            tabBtnTouch.setMinimumWidth(d(48));
            tabBtnTouch.setMinimumHeight(d(48));
            tabBtnTouch.setContentDescription(
                    "Terminal session tabs. Tap to toggle drawer, long press for new terminal");
            applyViewStateDescription(tabBtnTouch, "0 tabs");
            tabBtnTouch.setOnClickListener(v -> actions.onToggleDrawer());
            tabBtnTouch.setOnLongClickListener(
                    v -> {
                        v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                        actions.onQuickNewTerminal();
                        return true;
                    });

            tabCounterSquareText = new TextView(activity);
            tabCounterSquareText.setText("0");
            tabCounterSquareText.setTextColor(pal.textPrimary);
            tabCounterSquareText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            tabCounterSquareText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            tabCounterSquareText.setGravity(Gravity.CENTER);
            tabCounterSquareText.setSingleLine(true);
            tabCounterSquareBg = new GradientDrawable();
            tabCounterSquareBg.setColor(pal.bgElevated);
            tabCounterSquareBg.setCornerRadius(d(7));
            tabCounterSquareBg.setStroke(Math.max(2, d(2)), pal.accentBlue);
            tabCounterSquareText.setBackground(tabCounterSquareBg);
            tabBtnTouch.addView(
                    tabCounterSquareText,
                    new FrameLayout.LayoutParams(d(26), d(26), Gravity.CENTER));

            unreadTabDotView = new View(activity);
            unreadTabDotBg = new GradientDrawable();
            unreadTabDotBg.setShape(GradientDrawable.OVAL);
            unreadTabDotBg.setColor(pal.accentCyan);
            unreadTabDotBg.setStroke(Math.max(1, d(1)), pal.bgCarbon);
            unreadTabDotView.setBackground(unreadTabDotBg);
            unreadTabDotView.setVisibility(View.GONE);
            FrameLayout.LayoutParams dotLp =
                    new FrameLayout.LayoutParams(d(9), d(9), Gravity.TOP | Gravity.END);
            dotLp.setMargins(0, d(8), d(8), 0);
            tabBtnTouch.addView(unreadTabDotView, dotLp);
            topAppBarLayout.addView(tabBtnTouch, new LinearLayout.LayoutParams(d(48), d(48)));

            float density = activity.getResources().getDisplayMetrics().density;
            topTitleCol = new LinearLayout(activity);
            topTitleCol.setOrientation(LinearLayout.VERTICAL);
            topTitleCol.setPadding(d(4), d(2), d(6), d(2));
            topTitleCol.setClickable(true);
            topTitleCol.setFocusable(true);
            topTitleCol.setContentDescription("Active session title. Tap to rename session");
            topTitleCol.setOnClickListener(v -> actions.onRenameActiveSession());

            topSessionTitleView = new TextView(activity);
            topSessionTitleView.setText("Chaos Terminal");
            topSessionTitleView.setTextColor(pal.textPrimary);
            topSessionTitleView.setTypeface(Typeface.DEFAULT_BOLD);
            topSessionTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
            topSessionTitleView.setSingleLine(true);
            topSessionTitleView.setEllipsize(TextUtils.TruncateAt.END);
            topTitleCol.addView(
                    topSessionTitleView,
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT));

            LinearLayout topSubtitleRow = new LinearLayout(activity);
            topSubtitleRow.setOrientation(LinearLayout.HORIZONTAL);
            topSubtitleRow.setGravity(Gravity.CENTER_VERTICAL);
            LinearLayout.LayoutParams subtitleRowLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            subtitleRowLp.topMargin = d(2);

            topSessionStatePillView = new TextView(activity);
            topSessionStatePillView.setText("Idle");
            topSessionStatePillView.setTextColor(pal.textMuted);
            topSessionStatePillView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            topSessionStatePillView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f);
            topSessionStatePillView.setSingleLine(true);
            topSessionStatePillView.setPadding(d(6), d(1), d(6), d(1));
            topSessionStatePillBg = new GradientDrawable();
            topSessionStatePillBg.setColor(pal.bgElevated);
            topSessionStatePillBg.setCornerRadius(d(6));
            topSessionStatePillBg.setStroke(d(1), pal.divider);
            topSessionStatePillView.setBackground(topSessionStatePillBg);
            topSessionStatePillView.setVisibility(View.GONE);
            LinearLayout.LayoutParams statePillLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            statePillLp.setMarginEnd(d(6));
            topSubtitleRow.addView(topSessionStatePillView, statePillLp);

            topSessionCwdView = new TextView(activity);
            topSessionCwdView.setTextColor(pal.textMuted);
            topSessionCwdView.setTypeface(Typeface.MONOSPACE);
            topSessionCwdView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
            topSessionCwdView.setSingleLine(true);
            topSessionCwdView.setEllipsize(TextUtils.TruncateAt.END);
            topSessionCwdView.setVisibility(View.GONE);
            topSubtitleRow.addView(
                    topSessionCwdView,
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT));
            topTitleCol.addView(topSubtitleRow, subtitleRowLp);
            topAppBarLayout.addView(
                    topTitleCol,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            topCopyBtn = new ImageView(activity);
            topCopyBtn.setScaleType(ImageView.ScaleType.CENTER);
            topCopyBtn.setImageDrawable(
                    TerminalVectorIcons.createCopyDrawable(density, pal.textMuted));
            topCopyBtn.setContentDescription("Copy terminal lines unbroken");
            topCopyBtn.setClickable(true);
            topCopyBtn.setFocusable(true);
            topCopyBtn.setOnClickListener(v -> actions.onOpenMultiLineCopy());
            topAppBarLayout.addView(topCopyBtn, new LinearLayout.LayoutParams(d(44), d(48)));

            topQuickAddBtn = new ImageView(activity);
            topQuickAddBtn.setScaleType(ImageView.ScaleType.CENTER);
            topQuickAddBtn.setImageDrawable(
                    TerminalVectorIcons.createPlusDrawable(density, pal.accentCyan));
            topQuickAddBtn.setContentDescription("New terminal. Long press for custom options");
            topQuickAddBtn.setClickable(true);
            topQuickAddBtn.setFocusable(true);
            topQuickAddBtn.setOnClickListener(v -> actions.onQuickNewTerminal());
            topQuickAddBtn.setOnLongClickListener(
                    v -> {
                        actions.onCustomNewTerminal();
                        return true;
                    });
            topAppBarLayout.addView(topQuickAddBtn, new LinearLayout.LayoutParams(d(44), d(48)));

            topSettingsBtn = new ImageView(activity);
            topSettingsBtn.setScaleType(ImageView.ScaleType.CENTER);
            topSettingsBtn.setImageDrawable(
                    TerminalVectorIcons.createSettingsGearDrawable(density, pal.textMuted));
            topSettingsBtn.setContentDescription("Settings");
            topSettingsBtn.setClickable(true);
            topSettingsBtn.setFocusable(true);
            topSettingsBtn.setOnClickListener(v -> actions.onOpenSettings());
            topAppBarLayout.addView(topSettingsBtn, new LinearLayout.LayoutParams(d(44), d(48)));

            applyResponsiveChrome(activity.getResources().getConfiguration());
            return topAppBarLayout;
        }

        View buildTopBarDivider(ThemePalette pal) {
            topBarBorderView = new View(activity);
            topBarBorderView.setBackgroundColor(pal.divider);
            return topBarBorderView;
        }

        LinearLayout buildOfflineBanner(ThemePalette pal) {
            offlineBannerView = new LinearLayout(activity);
            offlineBannerView.setOrientation(LinearLayout.HORIZONTAL);
            offlineBannerView.setGravity(Gravity.CENTER_VERTICAL);
            offlineBannerView.setBackgroundColor(pal.redTint);
            offlineBannerView.setPadding(d(12), d(4), d(8), d(4));
            offlineBannerView.setVisibility(View.GONE);

            offlineBannerText = new TextView(activity);
            offlineBannerText.setText("mTLS tunnel offline — reconnecting...");
            offlineBannerText.setTextColor(pal.textPrimary);
            offlineBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            offlineBannerText.setMaxLines(2);
            offlineBannerText.setEllipsize(TextUtils.TruncateAt.END);
            offlineBannerView.addView(
                    offlineBannerText,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            offlineRetryBtn =
                    createCompactBannerButton(
                            activity, "Retry Now", pal.jumpPillFill, pal.jumpPillText, pal.border);
            offlineRetryBtn.setContentDescription("Retry mTLS tunnel connection immediately");
            offlineRetryBtn.setOnClickListener(v -> actions.onRetryReconnectNow());
            offlineBannerView.addView(offlineRetryBtn);
            return offlineBannerView;
        }

        LinearLayout buildErrorBanner(ThemePalette pal) {
            errorBannerView = new LinearLayout(activity);
            errorBannerView.setOrientation(LinearLayout.HORIZONTAL);
            errorBannerView.setGravity(Gravity.CENTER_VERTICAL);
            errorBannerView.setBackgroundColor(pal.redTint);
            errorBannerView.setPadding(d(12), d(4), d(8), d(4));
            errorBannerView.setVisibility(View.GONE);

            errorBannerText = new TextView(activity);
            errorBannerText.setTextColor(pal.red);
            errorBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            errorBannerText.setMaxLines(2);
            errorBannerText.setEllipsize(TextUtils.TruncateAt.END);
            errorBannerView.addView(
                    errorBannerText,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            errorDismissBtn =
                    createCompactBannerButton(
                            activity, "Dismiss", pal.bgElevated, pal.textPrimary, pal.border);
            errorDismissBtn.setContentDescription("Dismiss protocol error banner");
            errorDismissBtn.setOnClickListener(v -> errorBannerView.setVisibility(View.GONE));
            errorBannerView.addView(errorDismissBtn);
            return errorBannerView;
        }

        LinearLayout buildPartialReplayBanner(ThemePalette pal) {
            partialReplayBannerView = new LinearLayout(activity);
            partialReplayBannerView.setOrientation(LinearLayout.HORIZONTAL);
            partialReplayBannerView.setGravity(Gravity.CENTER_VERTICAL);
            partialReplayBannerView.setElevation(d(6));
            partialReplayBannerView.setBackground(
                    roundedSurface(pal.rawCyanTint, d(12), d(1), pal.border));
            partialReplayBannerView.setMinimumHeight(d(36));
            partialReplayBannerView.setPadding(d(12), 0, d(6), 0);
            partialReplayBannerView.setVisibility(View.GONE);

            partialReplayLabel = new TextView(activity);
            partialReplayLabel.setText(
                    "⚡ Partial scrollback replay — attached to live workstation ring buffer");
            partialReplayLabel.setTextColor(pal.accentCyan);
            partialReplayLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            partialReplayLabel.setSingleLine(true);
            partialReplayLabel.setEllipsize(TextUtils.TruncateAt.END);
            partialReplayBannerView.addView(
                    partialReplayLabel,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            partialReplayDismissBtn =
                    createCompactBannerButton(
                            activity, "Got it", pal.bgElevated, pal.textMuted, pal.border);
            partialReplayDismissBtn.setPadding(d(10), 0, d(10), 0);
            partialReplayDismissBtn.setBackground(
                    new InsetDrawable(
                            roundedSurface(pal.bgElevated, d(10), d(1), pal.border),
                            0,
                            d(9),
                            0,
                            d(9)));
            partialReplayDismissBtn.setContentDescription("Dismiss partial scrollback banner");
            partialReplayDismissBtn.setOnClickListener(
                    v -> {
                        partialBannerDismissed = true;
                        partialReplayBannerView.setVisibility(View.GONE);
                    });
            partialReplayBannerView.addView(partialReplayDismissBtn);
            return partialReplayBannerView;
        }

        TextView buildForegroundAlertHudChip(ThemePalette pal) {
            foregroundAlertHudChip = new TextView(activity);
            foregroundAlertHudChip.setTextColor(pal.amber);
            foregroundAlertHudChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            foregroundAlertHudChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            foregroundAlertHudChip.setGravity(Gravity.CENTER_VERTICAL);
            foregroundAlertHudChip.setSingleLine(true);
            foregroundAlertHudChip.setEllipsize(TextUtils.TruncateAt.END);
            foregroundAlertHudChip.setMinHeight(d(48));
            foregroundAlertHudChip.setMinimumHeight(d(48));
            foregroundAlertHudChip.setPadding(d(12), d(6), d(12), d(6));
            foregroundAlertHudChip.setElevation(d(8));
            foregroundAlertHudBg =
                    roundedSurface(pal.bgCarbon, d(12), Math.max(2, d(1)), pal.amber);
            foregroundAlertHudChip.setBackground(foregroundAlertHudBg);
            foregroundAlertHudChip.setAccessibilityLiveRegion(
                    View.ACCESSIBILITY_LIVE_REGION_POLITE);
            foregroundAlertHudChip.setVisibility(View.GONE);
            foregroundAlertHudChip.setOnClickListener(
                    v -> {
                        String target = foregroundAlertTargetSessionId;
                        dismissForegroundAlertHudChip();
                        if (target != null && !target.isEmpty()) {
                            actions.onSelectAlertedSession(target);
                        }
                    });
            return foregroundAlertHudChip;
        }

        LinearLayout buildTopHandshakeIndicatorBanner(ThemePalette pal) {
            topHandshakeBannerView = new LinearLayout(activity);
            topHandshakeBannerView.setOrientation(LinearLayout.HORIZONTAL);
            topHandshakeBannerView.setGravity(Gravity.CENTER_VERTICAL);
            topHandshakeBannerView.setPadding(d(12), d(6), d(12), d(6));
            topHandshakeBannerView.setElevation(d(6));
            topHandshakeBannerView.setBackground(
                    roundedSurface(pal.deepIonTint, d(12), d(1), pal.accentBlue));
            topHandshakeBannerView.setVisibility(View.GONE);

            ProgressBar miniPb = new ProgressBar(activity);
            LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(d(18), d(18));
            pbLp.setMarginEnd(d(8));
            topHandshakeBannerView.addView(miniPb, pbLp);

            topHandshakeBannerText = new TextView(activity);
            topHandshakeBannerText.setText("🔒 Handshaking mTLS 1.3...");
            topHandshakeBannerText.setTextColor(pal.accentCyan);
            topHandshakeBannerText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            topHandshakeBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            topHandshakeBannerText.setSingleLine(true);
            topHandshakeBannerText.setEllipsize(TextUtils.TruncateAt.END);
            topHandshakeBannerView.addView(
                    topHandshakeBannerText,
                    new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            return topHandshakeBannerView;
        }

        LinearLayout buildEmptySessionsCard(ThemePalette pal) {
            emptySessionsCard = new LinearLayout(activity);
            emptySessionsCard.setOrientation(LinearLayout.VERTICAL);
            emptySessionsCard.setGravity(Gravity.CENTER);
            emptySessionsCard.setPadding(d(24), d(24), d(24), d(24));
            emptySessionsCard.setBackground(
                    roundedSurface(pal.bgCarbon, d(20), d(1), pal.border));

            emptyTitleView = new TextView(activity);
            emptyTitleView.setText("No Active Chaos Sessions");
            emptyTitleView.setTextColor(pal.textPrimary);
            emptyTitleView.setTypeface(Typeface.DEFAULT_BOLD);
            emptyTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f);
            emptyTitleView.setGravity(Gravity.CENTER);
            emptySessionsCard.addView(emptyTitleView);

            emptySubView = new TextView(activity);
            emptySubView.setText(
                    "SPKI-pinned mTLS 1.3 tunnel verified.\nSpawn a PTY or persistent tmux tab.");
            emptySubView.setTextColor(pal.textMuted);
            emptySubView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
            emptySubView.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams esLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            esLp.topMargin = d(8);
            emptySessionsCard.addView(emptySubView, esLp);

            emptySpawnBtn =
                    createActionPillButton(
                            activity,
                            "+  Spawn Chaos Terminal",
                            pal.jumpPillFill,
                            pal.jumpPillText,
                            pal.accentCyan);
            emptySpawnBtn.setOnClickListener(v -> actions.onQuickNewTerminal());
            LinearLayout.LayoutParams ctaLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            ctaLp.topMargin = d(16);
            emptySessionsCard.addView(emptySpawnBtn, ctaLp);
            emptySessionsCard.setVisibility(View.GONE);
            return emptySessionsCard;
        }

        LinearLayout buildLoadingHandshakeCard(ThemePalette pal) {
            loadingHandshakeCard = new LinearLayout(activity);
            loadingHandshakeCard.setOrientation(LinearLayout.VERTICAL);
            loadingHandshakeCard.setGravity(Gravity.CENTER);
            loadingHandshakeCard.setPadding(d(22), d(20), d(22), d(20));
            loadingHandshakeCard.setBackground(
                    roundedSurface(pal.bgCarbon, d(18), d(1), pal.accentBlue));
            loadingHandshakeCard.addView(
                    new ProgressBar(activity), new LinearLayout.LayoutParams(d(36), d(36)));

            loadingHandshakeTitleView = new TextView(activity);
            loadingHandshakeTitleView.setText("Negotiating mTLS 1.3 & Host MAC Proof...");
            loadingHandshakeTitleView.setTextColor(pal.textPrimary);
            loadingHandshakeTitleView.setTypeface(Typeface.DEFAULT_BOLD);
            loadingHandshakeTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
            loadingHandshakeTitleView.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams hsLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            hsLp.topMargin = d(10);
            loadingHandshakeCard.addView(loadingHandshakeTitleView, hsLp);

            loadingHandshakeEndpointText = new TextView(activity);
            loadingHandshakeEndpointText.setTextColor(pal.accentCyan);
            loadingHandshakeEndpointText.setTypeface(Typeface.MONOSPACE);
            loadingHandshakeEndpointText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            loadingHandshakeEndpointText.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams epLp =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            epLp.topMargin = d(4);
            loadingHandshakeCard.addView(loadingHandshakeEndpointText, epLp);
            return loadingHandshakeCard;
        }

        void applyResponsiveChrome(Configuration cfg) {
            Configuration effectiveCfg =
                    (cfg != null) ? cfg : activity.getResources().getConfiguration();
            int screenWidthDp = effectiveCfg.screenWidthDp;
            float fontScale = effectiveCfg.fontScale > 0f ? effectiveCfg.fontScale : 1.0f;
            boolean compact = shouldUseCompactTopBarChrome(screenWidthDp, fontScale);

            if (topAppBarLayout != null) {
                int barSidePad = compact ? d(2) : d(6);
                topAppBarLayout.setPadding(barSidePad, d(4), barSidePad, d(4));
            }
            if (topTitleCol != null) {
                int titleSidePad = compact ? d(2) : d(4);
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
                        cappedTopBarBadgeTextDp(15f, fontScale, 16.5f));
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
        }

        void updateTabCounterAndBadge(
                int tabCount,
                boolean hasUnread,
                boolean anyUnreadNeedsInput,
                ThemePalette pal) {
            tabCounterSquareText.setText(Integer.toString(tabCount));
            if (unreadTabDotView != null) {
                if (unreadTabDotBg != null) {
                    unreadTabDotBg.setColor(anyUnreadNeedsInput ? pal.amber : pal.accentCyan);
                }
                unreadTabDotView.setVisibility(hasUnread ? View.VISIBLE : View.GONE);
            }
            if (tabBtnTouch != null) {
                String tabState =
                        tabCount
                                + (tabCount == 1 ? " tab" : " tabs")
                                + (hasUnread ? ", unread activity" : "");
                applyViewStateDescription(tabBtnTouch, tabState);
                tabBtnTouch.setContentDescription(
                        "Terminal session tabs ("
                                + tabState
                                + "). Tap to toggle drawer, long press for new terminal");
            }
        }

        void bindNoActiveSessionHeader(String fallbackHostPort) {
            topSessionTitleView.setText("Chaos Terminal");
            if (topSessionStatePillView != null) {
                topSessionStatePillView.setVisibility(View.GONE);
                lastRenderedTopStatePill = null;
            }
            topSessionCwdView.setText(fallbackHostPort);
        }

        void bindActiveSessionHeader(
                TerminalSessionModel active,
                String conciseTitle,
                boolean wsAuthenticated,
                ThemePalette pal) {
            if (!Objects.equals(conciseTitle, lastRenderedTitle)) {
                lastRenderedTitle = conciseTitle;
                topSessionTitleView.setText(conciseTitle);
            }
            final String statePillText;
            final int pillTextColor;
            final int pillStrokeColor;
            final int pillFillColor;
            if (active.needsInput()) {
                statePillText = "Needs Input";
                pillTextColor = pal.amber;
                pillStrokeColor = pal.red;
                pillFillColor = pal.amberTint;
            } else if (active.isWorking()) {
                statePillText = "Running";
                pillTextColor = pal.accentCyan;
                pillStrokeColor = pal.accentCyan;
                pillFillColor = pal.rawCyanTint;
            } else if (active.isTaskFinished()) {
                statePillText = "Turn Done";
                pillTextColor = pal.emerald;
                pillStrokeColor = pal.emerald;
                pillFillColor = pal.emeraldTint;
            } else if (!active.running()) {
                statePillText = "Exited";
                pillTextColor = pal.textMuted;
                pillStrokeColor = pal.divider;
                pillFillColor = pal.bgElevated;
            } else {
                statePillText = "Idle";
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
                    topSessionStatePillBg.setStroke(d(1), pillStrokeColor);
                    topSessionStatePillView.setContentDescription(
                            "Session state: " + statePillText);
                }
                if (topSessionStatePillView.getVisibility() != View.VISIBLE) {
                    topSessionStatePillView.setVisibility(View.VISIBLE);
                }
            }

            final String statusNote;
            final int statusColor;
            if (!wsAuthenticated) {
                statusNote = active.isCachedOfflineSnapshot() ? "Cached" : "Offline";
                statusColor = active.isCachedOfflineSnapshot() ? pal.amber : pal.red;
            } else if (!active.running()) {
                statusNote = "Exit " + active.exitCode();
                statusColor = pal.textMuted;
            } else {
                statusNote = "";
                statusColor = pal.textMuted;
            }

            String fullKey = pal.isLight + "|" + statusColor + "|" + statusNote;
            if (!Objects.equals(fullKey, lastRenderedCwdMeta)) {
                lastRenderedCwdMeta = fullKey;
                if (statusNote.isEmpty()) {
                    topSessionCwdView.setVisibility(View.GONE);
                } else {
                    topSessionCwdView.setText(statusNote);
                    topSessionCwdView.setTextColor(statusColor);
                    topSessionCwdView.setVisibility(View.VISIBLE);
                }
            }
        }

        void applyWorkspaceUiState(
                MainActivity.UiState nextState, boolean hasVisibleCachedOrLiveSessions) {
            if (nextState == MainActivity.UiState.LOADING) {
                if (hasVisibleCachedOrLiveSessions) {
                    loadingHandshakeCard.setVisibility(View.GONE);
                    CharSequence ep =
                            loadingHandshakeEndpointText != null
                                    ? loadingHandshakeEndpointText.getText()
                                    : "";
                    topHandshakeBannerText.setText(
                            ep != null && ep.length() > 0
                                    ? ("🔒 Handshaking mTLS 1.3 • " + ep)
                                    : "🔒 Handshaking mTLS 1.3...");
                    topHandshakeBannerView.setVisibility(View.VISIBLE);
                } else {
                    loadingHandshakeCard.setVisibility(View.VISIBLE);
                    topHandshakeBannerView.setVisibility(View.GONE);
                }
            } else {
                loadingHandshakeCard.setVisibility(View.GONE);
                topHandshakeBannerView.setVisibility(View.GONE);
            }

            offlineBannerView.setVisibility(
                    nextState == MainActivity.UiState.OFFLINE ? View.VISIBLE : View.GONE);
            emptySessionsCard.setVisibility(
                    nextState == MainActivity.UiState.EMPTY ? View.VISIBLE : View.GONE);

            if (nextState == MainActivity.UiState.PARTIAL && !partialBannerDismissed) {
                partialReplayBannerView.setVisibility(View.VISIBLE);
            } else if (nextState != MainActivity.UiState.PARTIAL) {
                partialReplayBannerView.setVisibility(View.GONE);
            }

            if (nextState == MainActivity.UiState.ERROR) {
                errorBannerView.setVisibility(View.VISIBLE);
            }
        }

        void showForegroundAlertHudChip(
                MtlsWsClient.SessionAlertEvent alert, ThemePalette pal) {
            if (foregroundAlertHudChip == null || foregroundAlertHudBg == null) {
                return;
            }
            foregroundAlertTargetSessionId = alert.sessionId();
            boolean needsInput = "NEEDS_INPUT".equals(alert.alertKind());
            int accent = needsInput ? pal.amber : pal.emerald;
            int strokeAccent = needsInput ? pal.red : pal.emerald;
            String concise =
                    SessionNameStore.resolveDisplayName(activity, alert.sessionId(), alert.title());
            String text =
                    (needsInput ? "🟡 Input Needed: " : "✅ Turn Done: ")
                            + concise
                            + " · Tap to switch";

            foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
            foregroundAlertHudChip.setText(text);
            foregroundAlertHudChip.setTextColor(accent);
            foregroundAlertHudBg.setStroke(Math.max(2, d(1)), strokeAccent);
            foregroundAlertHudBg.setColor(needsInput ? pal.amberTint : pal.emeraldTint);
            foregroundAlertHudChip.setContentDescription(text);
            foregroundAlertHudChip.setVisibility(View.VISIBLE);
            foregroundAlertHudChip.postDelayed(
                    hideForegroundAlertHudRunnable, FOREGROUND_ALERT_HUD_AUTO_HIDE_MS);
        }

        void dismissForegroundAlertHudChip() {
            foregroundAlertTargetSessionId = null;
            if (foregroundAlertHudChip != null) {
                foregroundAlertHudChip.removeCallbacks(hideForegroundAlertHudRunnable);
                foregroundAlertHudChip.setVisibility(View.GONE);
            }
        }

        void applyTheme(
                ThemePalette pal,
                TerminalSessionModel active,
                boolean wsAuthenticated) {
            if (workspaceOverlayRoot != null) {
                workspaceOverlayRoot.setBackgroundColor(pal.bgVoid);
            }
            if (mainTerminalColumn != null) {
                mainTerminalColumn.setBackgroundColor(pal.bgVoid);
            }
            if (viewportFrame != null) {
                viewportFrame.setBackgroundColor(pal.terminalBg);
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
                tabCounterSquareBg.setStroke(Math.max(2, d(2)), pal.accentBlue);
            }
            if (unreadTabDotBg != null) {
                unreadTabDotBg.setColor(pal.accentCyan);
                unreadTabDotBg.setStroke(Math.max(1, d(1)), pal.bgCarbon);
            }
            float density = activity.getResources().getDisplayMetrics().density;
            if (topSessionTitleView != null) {
                topSessionTitleView.setTextColor(pal.textPrimary);
            }
            if (topCopyBtn != null) {
                topCopyBtn.setImageDrawable(
                        TerminalVectorIcons.createCopyDrawable(density, pal.textMuted));
            }
            lastRenderedCwdMeta = null;
            lastRenderedTopStatePill = null;
            if (topSessionCwdView != null) {
                topSessionCwdView.setTextColor(pal.textMuted);
            }
            if (active != null) {
                String concise =
                        SessionNameStore.resolveDisplayName(
                                activity, active.sessionId(), active.displayTitle());
                bindActiveSessionHeader(active, concise, wsAuthenticated, pal);
            }
            if (topQuickAddBtn != null) {
                topQuickAddBtn.setImageDrawable(
                        TerminalVectorIcons.createPlusDrawable(density, pal.accentCyan));
            }
            if (topSettingsBtn != null) {
                topSettingsBtn.setImageDrawable(
                        TerminalVectorIcons.createSettingsGearDrawable(density, pal.textMuted));
            }
            if (offlineBannerView != null) {
                offlineBannerView.setBackgroundColor(pal.redTint);
                offlineBannerText.setTextColor(pal.textPrimary);
                offlineRetryBtn.setTextColor(pal.jumpPillText);
                offlineRetryBtn.setBackground(
                        roundedSurface(pal.jumpPillFill, d(12), d(1), pal.border));
            }
            if (errorBannerView != null) {
                errorBannerView.setBackgroundColor(pal.redTint);
                errorBannerText.setTextColor(pal.red);
                errorDismissBtn.setTextColor(pal.textPrimary);
                errorDismissBtn.setBackground(
                        roundedSurface(pal.bgElevated, d(12), d(1), pal.border));
            }
            if (partialReplayBannerView != null) {
                partialReplayBannerView.setBackground(
                        roundedSurface(pal.rawCyanTint, d(12), d(1), pal.border));
                partialReplayLabel.setTextColor(pal.accentCyan);
                partialReplayDismissBtn.setTextColor(pal.textMuted);
                partialReplayDismissBtn.setBackground(
                        new InsetDrawable(
                                roundedSurface(pal.bgElevated, d(10), d(1), pal.border),
                                0,
                                d(9),
                                0,
                                d(9)));
            }
            if (topHandshakeBannerView != null) {
                topHandshakeBannerView.setBackground(
                        roundedSurface(pal.deepIonTint, d(12), d(1), pal.accentBlue));
                topHandshakeBannerText.setTextColor(pal.accentCyan);
            }
            if (emptySessionsCard != null) {
                emptySessionsCard.setBackground(
                        roundedSurface(pal.bgCarbon, d(18), d(1), pal.border));
                emptyTitleView.setTextColor(pal.textPrimary);
                emptySubView.setTextColor(pal.textMuted);
                emptySpawnBtn.setTextColor(pal.jumpPillText);
                emptySpawnBtn.setBackground(
                        roundedSurface(pal.jumpPillFill, d(24), d(1), pal.accentCyan));
            }
            if (loadingHandshakeCard != null) {
                loadingHandshakeCard.setBackground(
                        roundedSurface(pal.bgCarbon, d(18), d(1), pal.border));
                loadingHandshakeTitleView.setTextColor(pal.textPrimary);
                loadingHandshakeEndpointText.setTextColor(pal.textMuted);
            }
        }

        private int d(int value) {
            return dp(activity, value);
        }
    }
}
