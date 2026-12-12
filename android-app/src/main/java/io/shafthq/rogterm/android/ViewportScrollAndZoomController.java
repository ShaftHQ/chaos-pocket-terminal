package io.shafthq.rogterm.android;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.GestureDetector;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.widget.AbsListView;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import io.shafthq.rogterm.android.ViewportMetricsCalculator.ScalePolicy;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.BottomLockStateMachine;
import java.util.Objects;

/**
 * Viewport font scaling, pinch-to-zoom, single-truth {@link TerminalSessionModel.ResizeArbitrator}
 * geometry arbitration, zero-SIGWINCH HUD padding insets, and pixel-exact
 * {@link BottomLockStateMachine} scroll pinning controller ({@code RETRO-CARBON-15}).
 */
final class ViewportScrollAndZoomController {

    interface HostCallbacks {
        ThemePalette currentPalette();

        boolean isActivityStarted();

        String activeSessionId();

        boolean isGlobalAutoFollowEnabled();

        boolean isRawInputMode();

        void focusAndShowSoftKeyboard();

        void openDrawerIfOverlay();

        void onLongPressTerminalLine(StyledLine line, int position);

        void refreshActiveSessionViewport(boolean forceDrawerUpdate, boolean forceViewportUpdate);

        void persistWorkspacePrefsAsync();
    }

    private static final long PINCH_WIRE_THROTTLE_MS = 80L;
    private static final int MAX_SCROLL_LAYOUT_RETRIES = 4;

    private final Activity activity;
    private final MtlsWsClient wsClient;
    private final TerminalSessionAdapter terminalAdapter;
    private final Handler mainHandler;
    private final HostCallbacks host;

    private final TerminalSessionModel.ResizeArbitrator resizeArbitrator =
            new TerminalSessionModel.ResizeArbitrator();
    private final BottomLockStateMachine fallbackBottomLock =
            new BottomLockStateMachine(SystemClock::uptimeMillis);

    private float baseFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private float effectiveFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private ScalePolicy scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
    private boolean viewportMeasured = false;
    private int usableViewportWidthPx = 0;
    private int basePhoneCols = 80;
    private int basePhoneRows = 24;
    private float pinchLiveBaseSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
    private long lastPinchWireResizeUptimeMs = 0L;
    private boolean pinchScalingInProgress = false;
    private String pendingPostReplayMobileSyncSessionId = null;

    private boolean jumpVerifyScheduled = false;
    private boolean passiveFollowScheduled = false;
    private boolean activeListTouchDown = false;
    private boolean userGestureOrFlingActive = false;
    private int currentListScrollState = AbsListView.OnScrollListener.SCROLL_STATE_IDLE;
    private float touchDownY = 0f;
    private int followBottomLayoutRetries = 0;
    private int jumpBottomLayoutRetries = 0;
    private int currentTopHudInsetPx = 0;
    private int currentBottomOpaqueInsetPx = 0;

    private FrameLayout viewportFrame;
    private ListView terminalListView;
    private LinearLayout topHudOverlay;
    private LinearLayout bottomHudOverlay;
    private TextView ultrawideSyncBanner;
    private TextView jumpLatestButton;
    private View opaqueBottomEchoChip;
    private View opaqueBottomChordRow;

    private ScaleGestureDetector pinchZoomDetector;
    private GestureDetector canvasTapDetector;
    private GestureDetector edgeSwipeDetector;

    ViewportScrollAndZoomController(
            Activity activity,
            MtlsWsClient wsClient,
            TerminalSessionAdapter terminalAdapter,
            Handler mainHandler,
            HostCallbacks host) {
        this.activity = activity;
        this.wsClient = wsClient;
        this.terminalAdapter = terminalAdapter;
        this.mainHandler = mainHandler;
        this.host = host;
    }

    float baseFontSp() {
        return baseFontSp;
    }

    void setInitialBaseFontAndPolicy(float initialSp, ScalePolicy policy) {
        this.baseFontSp = ViewportMetricsCalculator.sanitizeBaseFontSp(initialSp);
        this.effectiveFontSp = this.baseFontSp;
        if (policy != null) {
            this.scalePolicy = policy;
        }
    }

    float effectiveFontSp() {
        return effectiveFontSp;
    }

    ScalePolicy scalePolicy() {
        return scalePolicy;
    }

    void setScalePolicy(ScalePolicy nextPolicy) {
        if (nextPolicy != null) {
            this.scalePolicy = nextPolicy;
        }
    }

    boolean isViewportMeasured() {
        return viewportMeasured;
    }

    int usableViewportWidthPx() {
        return usableViewportWidthPx;
    }

    int basePhoneCols() {
        return basePhoneCols;
    }

    int basePhoneRows() {
        return basePhoneRows;
    }

    boolean isActiveListTouchDown() {
        return activeListTouchDown;
    }

    String pendingPostReplayMobileSyncSessionId() {
        return pendingPostReplayMobileSyncSessionId;
    }

    void clearPendingPostReplayMobileSync() {
        this.pendingPostReplayMobileSyncSessionId = null;
    }

    ListView terminalListView() {
        return terminalListView;
    }

    void resetResizeArbitratorOnReconnect() {
        resizeArbitrator.reset();
    }

    void releaseMobileSizeOnTabSwitch(String nextSessionId) {
        this.pendingPostReplayMobileSyncSessionId = null;
        String released = resizeArbitrator.releaseOnTabSwitchIfNeeded(nextSessionId);
        if (released != null) {
            TerminalSessionModel prev = wsClient.getSession(released);
            if (prev != null) {
                prev.setMobilePtySynced(false);
                prev.restoreServerGeometryToDesktopBaseline();
            }
            wsClient.releaseSessionSizeConstraint(released);
        }
    }

    ListView createTerminalListView() {
        ThemePalette pal = host.currentPalette();
        terminalListView =
                new ListView(activity) {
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
                            int slop = ViewConfiguration.get(activity).getScaledTouchSlop();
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
                            if (currentListScrollState
                                    == AbsListView.OnScrollListener.SCROLL_STATE_IDLE) {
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
        terminalListView.setBackgroundColor(pal.terminalBg);
        terminalListView.setClipToPadding(false);
        terminalListView.setPadding(0, dp(6), 0, dp(12));
        terminalListView.setVerticalScrollBarEnabled(true);
        terminalListView.setScrollbarFadingEnabled(false);
        terminalListView.setFastScrollEnabled(false);

        terminalListView.setOnScrollListener(
                new AbsListView.OnScrollListener() {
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
                            activeBottomLock()
                                    .onScrollObserved(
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
                                                == AbsListView.OnScrollListener
                                                        .SCROLL_STATE_TOUCH_SCROLL
                                        || currentListScrollState
                                                == AbsListView.OnScrollListener.SCROLL_STATE_FLING;
                        if (!isActiveInAltScreen()) {
                            activeBottomLock()
                                    .onScrollObserved(
                                            isListViewAtExactPixelBottom(view),
                                            gestureActive,
                                            activeListTouchDown);
                        }
                        syncJumpPillUi();
                    }
                });

        terminalListView.setOnItemLongClickListener(
                (parent, view, position, id) -> {
                    if (view != null) {
                        view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    }
                    StyledLine line =
                            (position >= 0 && position < terminalAdapter.getCount())
                                    ? terminalAdapter.getItem(position)
                                    : null;
                    host.onLongPressTerminalLine(line, position);
                    return true;
                });
        return terminalListView;
    }

    TextView buildUltrawideSyncBanner() {
        ThemePalette pal = host.currentPalette();
        ultrawideSyncBanner = new TextView(activity);
        ultrawideSyncBanner.setTextColor(pal.accentCyan);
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
                TerminalUiKit.roundedSurface(pal.deepIonTint, dp(12), dp(1), pal.accentCyan));
        ultrawideSyncBanner.setVisibility(View.GONE);
        ultrawideSyncBanner.setOnClickListener(
                v -> {
                    ultrawideSyncBanner.setVisibility(View.GONE);
                    syncActivePtyToPhoneNow();
                });
        return ultrawideSyncBanner;
    }

    TextView buildJumpLatestButton() {
        ThemePalette pal = host.currentPalette();
        jumpLatestButton = new TextView(activity);
        jumpLatestButton.setText("↓ End");
        jumpLatestButton.setTextColor(pal.jumpPillText);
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
                TerminalUiKit.roundedSurface(
                        pal.jumpPillFill, dp(24), Math.max(2, dp(2)), pal.accentCyan));
        jumpLatestButton.setContentDescription("Jump to bottom of terminal");
        jumpLatestButton.setVisibility(View.GONE);
        jumpLatestButton.setOnClickListener(v -> jumpToBottomDeterministically());
        return jumpLatestButton;
    }

    void bindViewportContainers(
            FrameLayout frame,
            LinearLayout topHud,
            LinearLayout bottomHud,
            View echoChip,
            View chordRow) {
        this.viewportFrame = frame;
        this.topHudOverlay = topHud;
        this.bottomHudOverlay = bottomHud;
        this.opaqueBottomEchoChip = echoChip;
        this.opaqueBottomChordRow = chordRow;

        topHud.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> syncViewportHudInsets());
        bottomHud.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> syncViewportHudInsets());

        frame.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldL, oldT, oldR, oldB) -> {
                    int newW = right - left;
                    int newH = bottom - top;
                    int oldW = oldR - oldL;
                    int oldH = oldB - oldT;
                    if (newW != oldW || newH != oldH) {
                        boolean wasUnmeasured = !viewportMeasured;
                        recalculateViewportAndArbitrate(false, false);
                        if (wasUnmeasured && viewportMeasured) {
                            host.refreshActiveSessionViewport(false, true);
                        }
                        if (newH < oldH && oldH > 0 && shouldAutoFollowNow()) {
                            jumpToBottomDeterministically();
                        }
                    }
                });
    }

    void installGestures() {
        pinchZoomDetector =
                new ScaleGestureDetector(
                        activity,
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
                                        ViewportMetricsCalculator.sanitizeBaseFontSp(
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
                                host.refreshActiveSessionViewport(false, true);
                                host.persistWorkspacePrefsAsync();
                            }
                        });

        canvasTapDetector =
                new GestureDetector(
                        activity,
                        new GestureDetector.SimpleOnGestureListener() {
                            @Override
                            public boolean onSingleTapConfirmed(MotionEvent e) {
                                if (host.isRawInputMode()) {
                                    host.focusAndShowSoftKeyboard();
                                    return true;
                                }
                                if (terminalListView != null && terminalAdapter != null) {
                                    int pos =
                                            terminalListView.pointToPosition(
                                                    Math.round(e.getX()), Math.round(e.getY()));
                                    if (pos >= 0 && pos < terminalAdapter.getCount()) {
                                        StyledLine tapped = terminalAdapter.getItem(pos);
                                        if (tapped != null && tapped.cursorCol() >= 0) {
                                            host.focusAndShowSoftKeyboard();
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
                        activity,
                        new GestureDetector.SimpleOnGestureListener() {
                            @Override
                            public boolean onFling(
                                    MotionEvent e1,
                                    MotionEvent e2,
                                    float velocityX,
                                    float velocityY) {
                                if (e1 == null || e2 == null) {
                                    return false;
                                }
                                boolean fromLeftEdge = e1.getX() <= dp(28);
                                float dx = e2.getX() - e1.getX();
                                float dy = Math.abs(e2.getY() - e1.getY());
                                if (fromLeftEdge && dx > dp(48) && dx > dy && velocityX > 150f) {
                                    host.openDrawerIfOverlay();
                                    return true;
                                }
                                return false;
                            }
                        });
    }

    void onDispatchTouchEvent(MotionEvent ev) {
        if (edgeSwipeDetector != null) {
            edgeSwipeDetector.onTouchEvent(ev);
        }
    }

    /**
     * ADV2-UX-02 & ADV2-UX-04: Dynamically adjusts {@code terminalListView} top/bottom padding to
     * match visible {@code topHudOverlay} banners and full-width opaque {@code bottomHudOverlay}
     * bars ({@code lastCommandEchoChip} & {@code armedChordHudRow}, excluding floating centered
     * {@code jumpLatestButton}) without altering {@code viewportFrame} dimensions or PTY rows.
     */
    void syncViewportHudInsets() {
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
            if (opaqueBottomEchoChip != null
                    && opaqueBottomEchoChip.getVisibility() == View.VISIBLE
                    && opaqueBottomEchoChip.getHeight() > 0) {
                minOpaqueTop = Math.min(minOpaqueTop, opaqueBottomEchoChip.getTop());
            }
            if (opaqueBottomChordRow != null
                    && opaqueBottomChordRow.getVisibility() == View.VISIBLE
                    && opaqueBottomChordRow.getHeight() > 0) {
                minOpaqueTop = Math.min(minOpaqueTop, opaqueBottomChordRow.getTop());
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
        Runnable applyPadding =
                () -> {
                    if (terminalListView == null) {
                        return;
                    }
                    if (terminalListView.getPaddingTop() != targetPadTop
                            || terminalListView.getPaddingBottom() != targetPadBottom) {
                        terminalListView.setPadding(0, targetPadTop, 0, targetPadBottom);
                    }
                    if (shouldAutoFollowNow() && !activeListTouchDown) {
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

    float currentScaledDensity() {
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
        return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 1f, dm);
    }

    boolean measureBaseViewportMetrics() {
        if (terminalListView == null || terminalAdapter == null) {
            viewportMeasured = false;
            return false;
        }
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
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
        String activeSessionId = host.activeSessionId();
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
        // RETRO-CARBON-15: Update TextView font size without evicting SpannedString LruCache
        boolean fontChanged = terminalAdapter.setFontSizeSp(baseFontSp);
        String sid = active.sessionId();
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
        host.refreshActiveSessionViewport(false, true);
    }

    boolean recalculateViewportAndArbitrate(
            boolean userInitiatedInput, boolean explicitForceSync) {
        if (pinchScalingInProgress && !userInitiatedInput && !explicitForceSync) {
            return false;
        }
        String activeSessionId = host.activeSessionId();
        if (!measureBaseViewportMetrics()) {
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
                        || (activeSessionId.equals(resizeArbitrator.mobileSizedSessionId())
                                && scalePolicy != ScalePolicy.LOCK_AUTO_FIT);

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

    void applyPassiveAutoFit(TerminalSessionModel active) {
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
        float density = dm.density;
        float scaledDensity = currentScaledDensity();

        int srvCols = ViewportMetricsCalculator.clampCols(active.serverCols() <= 0 ? 80 : active.serverCols());
        int srvRows = ViewportMetricsCalculator.clampRows(active.serverRows() <= 0 ? 24 : active.serverRows());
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
        terminalAdapter.setFontSizeSp(effectiveFontSp);
        updateZoomAndFitUi(active);
    }

    boolean performMobilePtySync(TerminalSessionModel active, boolean userInitiated) {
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
        terminalAdapter.setFontSizeSp(baseFontSp);

        String sid = active.sessionId();
        boolean geomDiff =
                active.buffer().cols() != basePhoneCols
                        || active.buffer().rows() != basePhoneRows
                        || !active.isMobilePtySynced()
                        || !sid.equals(resizeArbitrator.mobileSizedSessionId());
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
            active.setMobilePtySynced(true);
            wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, true);
            sentWireResize = true;
        }
        updateZoomAndFitUi(active);
        return sentWireResize;
    }

    void adjustBaseFontSp(float deltaSp) {
        baseFontSp = ViewportMetricsCalculator.sanitizeBaseFontSp(baseFontSp + deltaSp);
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            recalculateViewportAndArbitrate(false, false);
        } else {
            recalculateViewportAndArbitrate(true, true);
        }
        host.refreshActiveSessionViewport(false, true);
        host.persistWorkspacePrefsAsync();
    }

    void resetBaseFontSpToDefault() {
        baseFontSp = ViewportMetricsCalculator.DEFAULT_BASE_FONT_SP;
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            recalculateViewportAndArbitrate(false, false);
        } else {
            recalculateViewportAndArbitrate(true, true);
        }
        host.refreshActiveSessionViewport(false, true);
        host.persistWorkspacePrefsAsync();
    }

    void syncActivePtyToPhoneNow() {
        if (scalePolicy == ScalePolicy.LOCK_AUTO_FIT) {
            scalePolicy = ScalePolicy.AUTO_FIT_UNTIL_INPUT;
        }
        recalculateViewportAndArbitrate(true, true);
        host.refreshActiveSessionViewport(false, true);
        host.persistWorkspacePrefsAsync();
    }

    void releaseToDesktopAutoFit() {
        String activeSessionId = host.activeSessionId();
        if (activeSessionId != null && wsClient != null) {
            if (activeSessionId.equals(pendingPostReplayMobileSyncSessionId)) {
                pendingPostReplayMobileSyncSessionId = null;
            }
            TerminalSessionModel active = wsClient.getSession(activeSessionId);
            if (active != null) {
                active.setMobilePtySynced(false);
                active.restoreServerGeometryToDesktopBaseline();
            }
            if (activeSessionId.equals(resizeArbitrator.mobileSizedSessionId())) {
                resizeArbitrator.reset();
                wsClient.releaseSessionSizeConstraint(activeSessionId);
            }
            if (wsClient.isAuthenticated()) {
                mainHandler.postDelayed(
                        () -> {
                            if (wsClient.isAuthenticated()) {
                                wsClient.requestSessionList();
                            }
                        },
                        120L);
            }
            if (scalePolicy == ScalePolicy.ALWAYS_SYNC_ON_FOCUS) {
                scalePolicy = ScalePolicy.LOCK_AUTO_FIT;
            }
            recalculateViewportAndArbitrate(false, false);
            host.refreshActiveSessionViewport(false, true);
            host.persistWorkspacePrefsAsync();
        }
    }

    void updateZoomAndFitUi(TerminalSessionModel active) {
        int srvCols =
                active != null
                        ? ViewportMetricsCalculator.clampCols(
                                active.serverCols() <= 0 ? 80 : active.serverCols())
                        : basePhoneCols;

        if (ultrawideSyncBanner != null) {
            if (viewportMeasured
                    && active != null
                    && !active.isMobilePtySynced()
                    && !active.sessionId().equals(resizeArbitrator.mobileSizedSessionId())) {
                DisplayMetrics dm = activity.getResources().getDisplayMetrics();
                int maxColsAtMin =
                        ViewportMetricsCalculator.computeColsForFontSp(
                                usableViewportWidthPx,
                                ViewportMetricsCalculator.MIN_AUTO_FIT_SP,
                                currentScaledDensity(),
                                dm.density);
                if (srvCols > maxColsAtMin) {
                    String bannerMsg =
                            "🖥 " + srvCols + "c Desktop PTY • ⇔ Sync to " + basePhoneCols + "c";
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

    BottomLockStateMachine activeBottomLock() {
        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        if (active != null && active.bottomLock() != null) {
            return active.bottomLock();
        }
        return fallbackBottomLock;
    }

    boolean shouldAutoFollowNow() {
        return host.isGlobalAutoFollowEnabled() && activeBottomLock().shouldAutoFollow();
    }

    boolean isActiveInAltScreen() {
        String activeSessionId = host.activeSessionId();
        TerminalSessionModel active =
                (wsClient != null && activeSessionId != null)
                        ? wsClient.getSession(activeSessionId)
                        : null;
        return active != null && active.buffer().isInAltScreen();
    }

    boolean isListViewAtExactPixelBottom(AbsListView view) {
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

    void onGlobalAutoFollowToggled(boolean autoFollowEnabled) {
        if (isActiveInAltScreen()) {
            syncJumpPillUi();
            return;
        }
        if (autoFollowEnabled) {
            jumpToBottomDeterministically();
        } else {
            if (!isListViewAtExactPixelBottom(terminalListView)) {
                activeBottomLock().onAutoFollowPausedAwayFromBottom();
            }
            syncJumpPillUi();
        }
    }

    void onNewOutputLinesWhileUnpinned(int addedLines, boolean autoFollowEnabled) {
        if (addedLines > 0) {
            activeBottomLock()
                    .onNewOutputLines(
                            addedLines,
                            autoFollowEnabled,
                            isListViewAtExactPixelBottom(terminalListView));
        }
        syncJumpPillUi();
    }

    void scrollToSearchMatchLine(int targetLineIndex) {
        if (terminalListView == null || terminalAdapter == null) {
            return;
        }
        int count = terminalAdapter.getCount();
        if (targetLineIndex < 0 || targetLineIndex >= count) {
            return;
        }
        if (!isActiveInAltScreen()) {
            activeBottomLock().onUserTouchDragUp();
        }
        int centerOffset = Math.max(dp(18), terminalListView.getHeight() / 3);
        terminalListView.setSelectionFromTop(targetLineIndex, centerOffset);
        syncJumpPillUi();
    }

    void syncJumpPillUi() {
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

    void followBottomIfPinned() {
        if (activity.isFinishing()
                || activity.isDestroyed()
                || !host.isActivityStarted()
                || terminalListView == null
                || !terminalListView.isAttachedToWindow()
                || terminalAdapter == null
                || activeListTouchDown
                || userGestureOrFlingActive
                || !shouldAutoFollowNow()) {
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
        terminalListView.postOnAnimation(
                () -> {
                    passiveFollowScheduled = false;
                    if (terminalListView == null
                            || terminalAdapter == null
                            || activeListTouchDown
                            || userGestureOrFlingActive
                            || !shouldAutoFollowNow()) {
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

    void jumpToBottomDeterministically() {
        if (activity.isFinishing()
                || activity.isDestroyed()
                || terminalListView == null
                || !terminalListView.isAttachedToWindow()
                || terminalAdapter == null) {
            jumpBottomLayoutRetries = 0;
            return;
        }
        userGestureOrFlingActive = false;
        final BottomLockStateMachine lock = activeBottomLock();
        final String targetSid = host.activeSessionId();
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

        try {
            terminalListView.setSelectionFromTop(count - 1, -99999);
        } catch (RuntimeException ignored) {
        }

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
        terminalListView.postOnAnimation(
                () -> {
                    jumpVerifyScheduled = false;
                    if (terminalListView == null || terminalAdapter == null) {
                        return;
                    }
                    if (!Objects.equals(targetSid, host.activeSessionId())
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
                            && lock.state()
                                    == BottomLockStateMachine.PinState.PROGRAMMATIC_JUMPING
                            && expectedEpoch == lock.currentEpoch()) {
                        scheduleCoalescedBottomClamp(lock, targetSid, expectedEpoch);
                    }
                });
    }

    void applyTheme(ThemePalette pal) {
        if (pal == null) {
            return;
        }
        if (terminalListView != null) {
            terminalListView.setBackgroundColor(pal.terminalBg);
        }
        if (ultrawideSyncBanner != null) {
            ultrawideSyncBanner.setTextColor(pal.accentCyan);
            ultrawideSyncBanner.setBackground(
                    TerminalUiKit.roundedSurface(pal.deepIonTint, dp(12), dp(1), pal.accentCyan));
        }
        if (jumpLatestButton != null) {
            jumpLatestButton.setTextColor(pal.jumpPillText);
            jumpLatestButton.setBackground(
                    TerminalUiKit.roundedSurface(pal.jumpPillFill, dp(20), dp(1), pal.accentCyan));
        }
        String activeSessionId = host.activeSessionId();
        updateZoomAndFitUi(wsClient != null ? wsClient.getSession(activeSessionId) : null);
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
