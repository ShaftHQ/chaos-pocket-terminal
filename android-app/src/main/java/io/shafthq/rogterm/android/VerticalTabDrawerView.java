package io.shafthq.rogterm.android;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Chrome-style 260dp Vertical Session Tabs Drawer & Pinned Side-by-Side Rail in Quantum Mandate palette.
 * Uses keyed in-place {@link SessionCardHolder} view diffing (zero {@code removeAllViews()} churn)
 * so active touch gestures ({@code ACTION_DOWN -> ACTION_UP}) are never cancelled by 60fps background output,
 * and renders Electric Cyan unread activity indicators for background sessions.
 */
public final class VerticalTabDrawerView extends FrameLayout {

    public static final int RAIL_WIDTH_DP = 260;

    private static final Pattern REDUNDANT_UUID_SUFFIX =
            Pattern.compile("(?<=\\S)-[0-9a-fA-F]{8}(?=\\b|\\s|·|$)");

    public interface Callback {
        void onSelectSession(String sessionId);

        void onQuickNewTerminal();

        void onCustomNewTerminalDialog();

        void onToggleSpawnMode();

        void onStopSessionRequested(TerminalSessionModel session);

        default void onRenameSessionRequested(TerminalSessionModel session) {}

        default void onDrawerOpened() {}
    }

    private static final class SessionCardHolder {
        final String sessionId;
        final LinearLayout cardOuter;
        final GradientDrawable cardBg;
        final GradientDrawable accentBg;
        final GradientDrawable dotBg;
        final GradientDrawable badgeBg;
        final TextView titleView;
        final TextView originalTitleView;
        final TextView unreadDotBadge;
        final TextView backendBadge;
        final TextView cwdView;
        final TextView previewView;
        final ImageView renameBtn;
        final TextView stopBtn;

        TerminalSessionModel boundSession;
        String lastTitle;
        String lastOriginalTitle;
        String lastBackend;
        String lastCwd;
        String lastPreview;
        boolean lastRunning;
        String lastActivityState;
        boolean lastSelected;
        boolean lastUnread;
        boolean initialized = false;

        SessionCardHolder(
                String sessionId,
                LinearLayout cardOuter,
                GradientDrawable cardBg,
                GradientDrawable accentBg,
                GradientDrawable dotBg,
                GradientDrawable badgeBg,
                TextView titleView,
                TextView originalTitleView,
                TextView unreadDotBadge,
                TextView backendBadge,
                TextView cwdView,
                TextView previewView,
                ImageView renameBtn,
                TextView stopBtn) {
            this.sessionId = sessionId;
            this.cardOuter = cardOuter;
            this.cardBg = cardBg;
            this.accentBg = accentBg;
            this.dotBg = dotBg;
            this.badgeBg = badgeBg;
            this.titleView = titleView;
            this.originalTitleView = originalTitleView;
            this.unreadDotBadge = unreadDotBadge;
            this.backendBadge = backendBadge;
            this.cwdView = cwdView;
            this.previewView = previewView;
            this.renameBtn = renameBtn;
            this.stopBtn = stopBtn;
        }
    }

    private final Callback callback;
    private final View scrimView;
    private final LinearLayout railPanel;
    private final GradientDrawable railBg;
    private final TextView headerTitleView;
    private final LinearLayout cardsContainer;
    private final TextView countPillView;
    private final GradientDrawable countPillBg;
    private final TextView newTermBtnView;
    private final GradientDrawable newTermBtnBg;
    private final TextView spawnModePillView;
    private final GradientDrawable spawnModeBg;
    private final View horizontalDivider;
    private final View rightBorderView;

    private ThemePalette theme = ThemePalette.DARK;
    private boolean lastHeadedMode = true;
    private final LinkedHashMap<String, SessionCardHolder> cardHolders = new LinkedHashMap<>();
    private TextView emptyHintView;
    private String lastCountText = "0";
    private List<TerminalSessionModel> sessions = Collections.emptyList();
    private String lastSelectedSessionId = null;
    private Set<String> lastUnreadIds = Collections.emptySet();
    private Map<String, String> lastCustomNames = Collections.emptyMap();
    private boolean pinnedMode = false;
    private boolean drawerOpen = false;

    public VerticalTabDrawerView(Context context, Callback callback) {
        super(context);
        this.callback = callback;

        scrimView = new View(context);
        scrimView.setBackgroundColor(0xB806080D);
        scrimView.setContentDescription("Close session drawer");
        scrimView.setOnClickListener(v -> closeDrawer());
        addView(
                scrimView,
                new LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));

        railPanel = new LinearLayout(context);
        railPanel.setOrientation(LinearLayout.VERTICAL);
        railPanel.setClickable(true);
        railPanel.setFocusable(true);
        railBg = new GradientDrawable();
        railBg.setColor(theme.bgCarbon);
        railPanel.setBackground(railBg);

        LinearLayout headerRow = new LinearLayout(context);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        headerRow.setPadding(dp(14), dp(14), dp(14), dp(10));

        headerTitleView = new TextView(context);
        headerTitleView.setText("CHAOS SESSIONS");
        headerTitleView.setTextColor(theme.textMuted);
        headerTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        headerTitleView.setLetterSpacing(0.08f);
        headerTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        headerTitleView.setSingleLine(true);
        headerTitleView.setEllipsize(TextUtils.TruncateAt.END);
        headerRow.addView(
                headerTitleView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        countPillView = new TextView(context);
        countPillView.setText("0");
        countPillView.setTextColor(theme.accentCyan);
        countPillView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        countPillView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        countPillView.setPadding(dp(8), dp(2), dp(8), dp(2));
        countPillBg = new GradientDrawable();
        countPillBg.setColor(theme.bgElevated);
        countPillBg.setCornerRadius(dp(10));
        countPillBg.setStroke(dp(1), theme.border);
        countPillView.setBackground(countPillBg);
        headerRow.addView(
                countPillView,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        railPanel.addView(headerRow);

        newTermBtnView = new TextView(context);
        newTermBtnView.setText("+  New Terminal");
        newTermBtnView.setTextColor(theme.jumpPillText);
        newTermBtnView.setTypeface(Typeface.DEFAULT_BOLD);
        newTermBtnView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        newTermBtnView.setGravity(Gravity.CENTER);
        newTermBtnView.setMinHeight(dp(48));
        newTermBtnView.setMinimumHeight(dp(48));
        newTermBtnView.setSingleLine(true);
        newTermBtnView.setEllipsize(TextUtils.TruncateAt.END);
        newTermBtnView.setPadding(dp(14), dp(10), dp(14), dp(10));
        newTermBtnView.setContentDescription("Spawn new Chaos terminal, long press for custom options");
        newTermBtnBg = new GradientDrawable();
        newTermBtnBg.setColor(theme.jumpPillFill);
        newTermBtnBg.setCornerRadius(dp(24));
        newTermBtnBg.setStroke(dp(1), theme.accentCyan);
        newTermBtnView.setBackground(newTermBtnBg);
        newTermBtnView.setOnClickListener(v -> {
            callback.onQuickNewTerminal();
            if (!pinnedMode) {
                closeDrawer();
            }
        });
        newTermBtnView.setOnLongClickListener(v -> {
            callback.onCustomNewTerminalDialog();
            return true;
        });

        LinearLayout.LayoutParams btnLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        btnLp.setMargins(dp(12), dp(2), dp(12), dp(6));
        railPanel.addView(newTermBtnView, btnLp);

        spawnModePillView = new TextView(context);
        spawnModePillView.setText("🖥 Mode: Headed (ROG Window)");
        spawnModePillView.setTextColor(theme.accentCyan);
        spawnModePillView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        spawnModePillView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        spawnModePillView.setGravity(Gravity.CENTER);
        spawnModePillView.setMinHeight(dp(48));
        spawnModePillView.setMinimumHeight(dp(48));
        spawnModePillView.setSingleLine(true);
        spawnModePillView.setEllipsize(TextUtils.TruncateAt.END);
        spawnModePillView.setPadding(dp(10), dp(6), dp(10), dp(6));
        spawnModePillView.setContentDescription("Toggle headed or headless terminal spawn mode");
        spawnModeBg = new GradientDrawable();
        spawnModeBg.setColor(theme.bgElevated);
        spawnModeBg.setCornerRadius(dp(16));
        spawnModeBg.setStroke(dp(1), theme.border);
        spawnModePillView.setBackground(spawnModeBg);
        spawnModePillView.setOnClickListener(v -> callback.onToggleSpawnMode());
        LinearLayout.LayoutParams modeLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        modeLp.setMargins(dp(12), 0, dp(12), dp(10));
        railPanel.addView(spawnModePillView, modeLp);

        horizontalDivider = new View(context);
        horizontalDivider.setBackgroundColor(theme.divider);
        railPanel.addView(
                horizontalDivider,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        ScrollView scrollView = new ScrollView(context);
        scrollView.setFillViewport(true);
        cardsContainer = new LinearLayout(context);
        cardsContainer.setOrientation(LinearLayout.VERTICAL);
        cardsContainer.setPadding(dp(10), dp(10), dp(10), dp(16));
        scrollView.addView(
                cardsContainer,
                new LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        railPanel.addView(
                scrollView,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout railWrapper = new LinearLayout(context);
        railWrapper.setOrientation(LinearLayout.HORIZONTAL);
        railWrapper.addView(
                railPanel,
                new LinearLayout.LayoutParams(
                        dp(RAIL_WIDTH_DP) - dp(1), ViewGroup.LayoutParams.MATCH_PARENT));
        rightBorderView = new View(context);
        rightBorderView.setBackgroundColor(theme.divider);
        railWrapper.addView(
                rightBorderView,
                new LinearLayout.LayoutParams(dp(1), ViewGroup.LayoutParams.MATCH_PARENT));

        addView(
                railWrapper,
                new LayoutParams(
                        dp(RAIL_WIDTH_DP),
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        Gravity.START));

        applyVisibilityMode(false);
    }

    public void setPinnedMode(boolean pinned) {
        if (this.pinnedMode == pinned) {
            return;
        }
        this.pinnedMode = pinned;
        if (pinned) {
            this.drawerOpen = true;
        }
        applyVisibilityMode(false);
        if (pinned) {
            callback.onDrawerOpened();
        }
    }

    public boolean isPinnedMode() {
        return pinnedMode;
    }

    public boolean isDrawerOpen() {
        return pinnedMode || drawerOpen;
    }

    public void toggleDrawer() {
        if (pinnedMode) {
            return;
        }
        if (drawerOpen) {
            closeDrawer();
        } else {
            openDrawer();
        }
    }

    public void openDrawer() {
        if (pinnedMode || drawerOpen) {
            return;
        }
        drawerOpen = true;
        callback.onDrawerOpened();
        applyVisibilityMode(true);
    }

    public void closeDrawer() {
        if (pinnedMode || !drawerOpen) {
            return;
        }
        drawerOpen = false;
        applyVisibilityMode(true);
    }

    public void applyTheme(ThemePalette nextPalette) {
        ThemePalette next = (nextPalette != null) ? nextPalette : ThemePalette.DARK;
        this.theme = next;
        scrimView.setBackgroundColor(next.scrim);
        railBg.setColor(next.bgCarbon);
        headerTitleView.setTextColor(next.textMuted);
        countPillView.setTextColor(next.accentCyan);
        countPillBg.setColor(next.bgElevated);
        countPillBg.setStroke(dp(1), next.border);
        newTermBtnView.setTextColor(next.jumpPillText);
        newTermBtnBg.setColor(next.jumpPillFill);
        newTermBtnBg.setStroke(dp(1), next.accentCyan);
        spawnModeBg.setColor(next.bgElevated);
        spawnModeBg.setStroke(dp(1), next.border);
        updateSpawnModeLabel(lastHeadedMode);
        horizontalDivider.setBackgroundColor(next.divider);
        rightBorderView.setBackgroundColor(next.divider);
        if (emptyHintView != null) {
            emptyHintView.setTextColor(next.textMuted);
        }
        float density = getResources().getDisplayMetrics().density;
        for (SessionCardHolder holder : cardHolders.values()) {
            holder.titleView.setTextColor(next.textPrimary);
            holder.originalTitleView.setTextColor(next.textMuted);
            holder.cwdView.setTextColor(next.textMuted);
            holder.renameBtn.setImageDrawable(
                    TerminalVectorIcons.createEditPencilDrawable(density, next.textMuted));
            holder.stopBtn.setTextColor(next.red);
            holder.initialized = false;
        }
        if (!this.sessions.isEmpty()) {
            renderSessions(
                    this.sessions,
                    this.lastSelectedSessionId,
                    this.lastUnreadIds,
                    this.lastCustomNames);
        }
    }

    public void updateSpawnModeLabel(boolean headed) {
        this.lastHeadedMode = headed;
        if (spawnModePillView != null) {
            spawnModePillView.setText(
                    headed
                            ? "🖥 Mode: Headed (ROG Window)"
                            : "👻 Mode: Headless (Background)");
            spawnModePillView.setTextColor(headed ? theme.accentCyan : theme.textMuted);
        }
    }

    public void renderSessions(List<TerminalSessionModel> sessionList, String selectedSessionId) {
        renderSessions(sessionList, selectedSessionId, Collections.emptySet());
    }

    public void renderSessions(
            List<TerminalSessionModel> sessionList,
            String selectedSessionId,
            Set<String> unreadSessionIds) {
        renderSessions(
                sessionList,
                selectedSessionId,
                unreadSessionIds,
                SessionNameStore.loadAll(getContext()));
    }

    public void renderSessions(
            List<TerminalSessionModel> sessionList,
            String selectedSessionId,
            Set<String> unreadSessionIds,
            Map<String, String> customSessionNames) {
        this.sessions = (sessionList == null) ? Collections.emptyList() : sessionList;
        this.lastSelectedSessionId = selectedSessionId;
        Set<String> safeUnread =
                (unreadSessionIds == null) ? Collections.emptySet() : unreadSessionIds;
        this.lastUnreadIds = safeUnread;
        Map<String, String> safeCustomNames =
                (customSessionNames == null) ? Collections.emptyMap() : customSessionNames;
        this.lastCustomNames = safeCustomNames;
        String nextCount = Integer.toString(this.sessions.size());
        if (!Objects.equals(this.lastCountText, nextCount)) {
            this.lastCountText = nextCount;
            countPillView.setText(nextCount);
        }

        Context ctx = getContext();

        if (this.sessions.isEmpty()) {
            if (!cardHolders.isEmpty()) {
                for (SessionCardHolder holder : cardHolders.values()) {
                    cardsContainer.removeView(holder.cardOuter);
                }
                cardHolders.clear();
            }
            if (emptyHintView == null) {
                emptyHintView = new TextView(ctx);
                emptyHintView.setText("No active Chaos terminals.\nTap + New Terminal above.");
                emptyHintView.setTextColor(theme.textMuted);
                emptyHintView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
                emptyHintView.setGravity(Gravity.CENTER);
                emptyHintView.setPadding(dp(12), dp(24), dp(12), dp(24));
            }
            if (emptyHintView.getParent() != cardsContainer) {
                cardsContainer.addView(emptyHintView);
            }
            return;
        }

        if (emptyHintView != null && emptyHintView.getParent() == cardsContainer) {
            cardsContainer.removeView(emptyHintView);
        }

        Set<String> liveIds = new HashSet<>(this.sessions.size() * 2);
        for (int i = 0; i < this.sessions.size(); i++) {
            liveIds.add(this.sessions.get(i).sessionId());
        }

        Iterator<Map.Entry<String, SessionCardHolder>> it = cardHolders.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, SessionCardHolder> entry = it.next();
            if (!liveIds.contains(entry.getKey())) {
                cardsContainer.removeView(entry.getValue().cardOuter);
                it.remove();
            }
        }

        for (int i = 0; i < this.sessions.size(); i++) {
            TerminalSessionModel session = this.sessions.get(i);
            String sid = session.sessionId();
            boolean selected = selectedSessionId != null && selectedSessionId.equals(sid);
            boolean unread = !selected && safeUnread.contains(sid);
            SessionCardHolder holder = cardHolders.get(sid);
            if (holder == null) {
                holder = createSessionCardHolder(ctx, sid);
                cardHolders.put(sid, holder);
                cardsContainer.addView(
                        holder.cardOuter, Math.min(i, cardsContainer.getChildCount()));
            } else if (i < cardsContainer.getChildCount()
                    && cardsContainer.getChildAt(i) != holder.cardOuter) {
                cardsContainer.removeView(holder.cardOuter);
                cardsContainer.addView(
                        holder.cardOuter, Math.min(i, cardsContainer.getChildCount()));
            }
            bindSessionCardHolder(holder, session, selected, unread, safeCustomNames);
        }
    }

    static String stripRedundantUuidSuffix(String rawTitle) {
        if (rawTitle == null || rawTitle.isEmpty()) {
            return "Chaos Terminal";
        }
        String cleaned = REDUNDANT_UUID_SUFFIX.matcher(rawTitle).replaceAll("").trim();
        return cleaned.isEmpty() ? rawTitle : cleaned;
    }

    private SessionCardHolder createSessionCardHolder(Context ctx, final String sessionId) {
        LinearLayout cardOuter = new LinearLayout(ctx);
        cardOuter.setOrientation(LinearLayout.HORIZONTAL);
        cardOuter.setGravity(Gravity.CENTER_VERTICAL);
        cardOuter.setMinimumHeight(dp(72));

        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(dp(14));
        cardOuter.setBackground(cardBg);

        View accentBar = new View(ctx);
        GradientDrawable accentBg = new GradientDrawable();
        accentBg.setCornerRadius(dp(4));
        accentBar.setBackground(accentBg);
        LinearLayout.LayoutParams accentLp =
                new LinearLayout.LayoutParams(dp(4), ViewGroup.LayoutParams.MATCH_PARENT);
        accentLp.setMargins(dp(4), dp(10), dp(6), dp(10));
        cardOuter.addView(accentBar, accentLp);

        LinearLayout metaCol = new LinearLayout(ctx);
        metaCol.setOrientation(LinearLayout.VERTICAL);
        metaCol.setPadding(dp(2), dp(10), dp(4), dp(10));

        LinearLayout titleRow = new LinearLayout(ctx);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);

        View statusDot = new View(ctx);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        statusDot.setBackground(dotBg);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(8), dp(8));
        dotLp.setMarginEnd(dp(7));
        titleRow.addView(statusDot, dotLp);

        TextView titleView = new TextView(ctx);
        titleView.setTextColor(theme.textPrimary);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        titleView.setSingleLine(true);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        titleRow.addView(
                titleView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView unreadDotBadge = new TextView(ctx);
        unreadDotBadge.setText("●");
        unreadDotBadge.setTextColor(theme.accentCyan);
        unreadDotBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        unreadDotBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        unreadDotBadge.setSingleLine(true);
        unreadDotBadge.setVisibility(View.GONE);
        LinearLayout.LayoutParams unreadLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        unreadLp.setMarginStart(dp(4));
        titleRow.addView(unreadDotBadge, unreadLp);

        TextView backendBadge = new TextView(ctx);
        backendBadge.setTextColor(theme.accentCyan);
        backendBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        backendBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        backendBadge.setSingleLine(true);
        backendBadge.setPadding(dp(6), dp(1), dp(6), dp(1));
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(theme.bgVoid);
        badgeBg.setCornerRadius(dp(6));
        badgeBg.setStroke(dp(1), theme.divider);
        backendBadge.setBackground(badgeBg);
        LinearLayout.LayoutParams badgeLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        badgeLp.setMarginStart(dp(6));
        titleRow.addView(backendBadge, badgeLp);
        metaCol.addView(titleRow);

        TextView originalTitleView = new TextView(ctx);
        originalTitleView.setTextColor(theme.textMuted);
        originalTitleView.setTypeface(Typeface.MONOSPACE);
        originalTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        originalTitleView.setSingleLine(true);
        originalTitleView.setEllipsize(TextUtils.TruncateAt.END);
        originalTitleView.setVisibility(View.GONE);
        LinearLayout.LayoutParams origLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        origLp.topMargin = dp(2);
        metaCol.addView(originalTitleView, origLp);

        TextView cwdView = new TextView(ctx);
        cwdView.setTextColor(theme.textMuted);
        cwdView.setTypeface(Typeface.MONOSPACE);
        cwdView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        cwdView.setSingleLine(true);
        cwdView.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        LinearLayout.LayoutParams cwdLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        cwdLp.topMargin = dp(2);
        metaCol.addView(cwdView, cwdLp);

        TextView previewView = new TextView(ctx);
        previewView.setTypeface(Typeface.MONOSPACE);
        previewView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        previewView.setSingleLine(true);
        previewView.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams prevLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        prevLp.topMargin = dp(3);
        metaCol.addView(previewView, prevLp);

        cardOuter.addView(
                metaCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        float density = ctx.getResources().getDisplayMetrics().density;
        ImageView renameBtn = new ImageView(ctx);
        renameBtn.setImageDrawable(
                TerminalVectorIcons.createEditPencilDrawable(density, theme.textMuted));
        renameBtn.setScaleType(ImageView.ScaleType.CENTER);
        renameBtn.setPadding(dp(8), dp(12), dp(8), dp(12));
        renameBtn.setMinimumWidth(dp(38));
        renameBtn.setMinimumHeight(dp(48));
        renameBtn.setClickable(true);
        renameBtn.setFocusable(true);
        cardOuter.addView(
                renameBtn,
                new LinearLayout.LayoutParams(dp(38), dp(48)));

        TextView stopBtn = new TextView(ctx);
        stopBtn.setText("✕");
        stopBtn.setTextColor(theme.red);
        stopBtn.setTypeface(Typeface.DEFAULT_BOLD);
        stopBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        stopBtn.setGravity(Gravity.CENTER);
        stopBtn.setMinWidth(dp(40));
        stopBtn.setMinimumWidth(dp(40));
        stopBtn.setMinHeight(dp(48));
        stopBtn.setMinimumHeight(dp(48));
        cardOuter.addView(
                stopBtn,
                new LinearLayout.LayoutParams(dp(40), dp(48)));

        LinearLayout.LayoutParams cardLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.bottomMargin = dp(8);
        cardOuter.setLayoutParams(cardLp);

        final SessionCardHolder holder = new SessionCardHolder(
                sessionId,
                cardOuter,
                cardBg,
                accentBg,
                dotBg,
                badgeBg,
                titleView,
                originalTitleView,
                unreadDotBadge,
                backendBadge,
                cwdView,
                previewView,
                renameBtn,
                stopBtn);

        renameBtn.setOnClickListener(v -> {
            if (holder.boundSession != null) {
                callback.onRenameSessionRequested(holder.boundSession);
            }
        });
        stopBtn.setOnClickListener(v -> {
            if (holder.boundSession != null) {
                callback.onStopSessionRequested(holder.boundSession);
            }
        });
        cardOuter.setOnClickListener(v -> {
            callback.onSelectSession(sessionId);
            if (!pinnedMode) {
                closeDrawer();
            }
        });
        cardOuter.setOnLongClickListener(v -> {
            if (holder.boundSession != null) {
                v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                callback.onRenameSessionRequested(holder.boundSession);
                return true;
            }
            return false;
        });
        return holder;
    }

    private void bindSessionCardHolder(
            SessionCardHolder holder,
            TerminalSessionModel session,
            boolean selected,
            boolean unread,
            Map<String, String> customSessionNames) {
        holder.boundSession = session;
        String defaultTitle = stripRedundantUuidSuffix(session.displayTitle());
        String customName =
                (customSessionNames != null) ? customSessionNames.get(session.sessionId()) : null;
        boolean hasCustom = customName != null && !customName.isEmpty();
        String title = hasCustom ? customName : defaultTitle;
        String origSub = hasCustom ? ("↳ " + defaultTitle) : "";
        String actState = session.activityState();
        boolean running = session.running();
        boolean needsInput = session.needsInput();
        boolean working = session.isWorking();
        boolean taskFinished = session.isTaskFinished();
        String backend;
        int badgeTextColor;
        int badgeStrokeColor;
        int badgeFillColor;
        if (needsInput) {
            backend = "🟡 Needs Input";
            badgeTextColor = theme.amber;
            badgeStrokeColor = theme.red;
            badgeFillColor = theme.amberTint;
        } else if (working) {
            backend = "⚡ Running";
            badgeTextColor = theme.accentCyan;
            badgeStrokeColor = theme.accentCyan;
            badgeFillColor = theme.rawCyanTint;
        } else if (taskFinished) {
            backend = "✅ Turn Done";
            badgeTextColor = theme.emerald;
            badgeStrokeColor = theme.emerald;
            badgeFillColor = theme.emeraldTint;
        } else if (!running) {
            backend = "⏹ Exited";
            badgeTextColor = theme.textMuted;
            badgeStrokeColor = theme.divider;
            badgeFillColor = theme.bgElevated;
        } else {
            backend = "○ Idle";
            badgeTextColor = theme.textMuted;
            badgeStrokeColor = theme.divider;
            badgeFillColor = theme.bgElevated;
        }
        String cwd = session.cwd();
        String preview = session.previewLine();

        boolean stateVisualChanged =
                !holder.initialized
                        || holder.lastSelected != selected
                        || holder.lastUnread != unread
                        || holder.lastRunning != running
                        || !Objects.equals(holder.lastActivityState, actState);
        if (stateVisualChanged) {
            int unreadAccent = needsInput ? theme.red : theme.accentCyan;
            int cardFill;
            if (selected) {
                cardFill = theme.bgElevated;
            } else if (needsInput) {
                cardFill = theme.amberTint;
            } else if (unread) {
                cardFill = theme.deepIonTint;
            } else {
                cardFill = theme.bgCarbon;
            }
            holder.cardBg.setColor(cardFill);
            int strokeColor =
                    selected
                            ? (needsInput ? theme.red : theme.accentBlue)
                            : (needsInput ? theme.red : (unread ? unreadAccent : theme.border));
            holder.cardBg.setStroke(
                    (selected || unread || needsInput) ? Math.max(2, dp(1)) : dp(1), strokeColor);
            int accentColor =
                    needsInput
                            ? theme.red
                            : (selected
                                    ? theme.accentBlue
                                    : (working
                                            ? theme.accentCyan
                                            : (taskFinished
                                                    ? theme.emerald
                                                    : (unread ? unreadAccent : 0x00000000))));
            holder.accentBg.setColor(accentColor);
            int dotColor =
                    !running
                            ? theme.textMuted
                            : (needsInput
                                    ? theme.red
                                    : (working
                                            ? theme.accentCyan
                                            : (taskFinished ? theme.emerald : theme.textMuted)));
            holder.dotBg.setColor(dotColor);
            holder.previewView.setTextColor(
                    needsInput
                            ? theme.amber
                            : (taskFinished
                                    ? theme.emerald
                                    : ((selected || unread) ? theme.accentCyan : theme.textMuted)));
            holder.unreadDotBadge.setTextColor(unreadAccent);
            holder.unreadDotBadge.setVisibility(unread ? View.VISIBLE : View.GONE);
            holder.lastSelected = selected;
            holder.lastUnread = unread;
            holder.lastRunning = running;
            holder.lastActivityState = actState;
        }
        if (!holder.initialized || !Objects.equals(holder.lastTitle, title)) {
            holder.titleView.setText(title);
            holder.cardOuter.setContentDescription(
                    "Select session "
                            + title
                            + (needsInput
                                    ? ", input needed"
                                    : (unread ? ", unread output" : ""))
                            + ". Long press to rename");
            holder.renameBtn.setContentDescription("Rename chat " + title);
            holder.stopBtn.setContentDescription("Stop terminal session " + title);
            holder.lastTitle = title;
        }
        if (!holder.initialized || !Objects.equals(holder.lastOriginalTitle, origSub)) {
            if (origSub.isEmpty()) {
                holder.originalTitleView.setVisibility(View.GONE);
            } else {
                holder.originalTitleView.setText(origSub);
                holder.originalTitleView.setVisibility(View.VISIBLE);
            }
            holder.lastOriginalTitle = origSub;
        }
        if (!holder.initialized || !Objects.equals(holder.lastBackend, backend)) {
            holder.backendBadge.setText(backend);
            holder.backendBadge.setTextColor(badgeTextColor);
            holder.badgeBg.setColor(badgeFillColor);
            holder.badgeBg.setStroke(dp(1), badgeStrokeColor);
            holder.lastBackend = backend;
        }
        if (!holder.initialized || !Objects.equals(holder.lastCwd, cwd)) {
            holder.cwdView.setText(cwd);
            holder.lastCwd = cwd;
        }
        if (!holder.initialized || !Objects.equals(holder.lastPreview, preview)) {
            holder.previewView.setText(preview);
            holder.lastPreview = preview;
        }
        holder.initialized = true;
    }

    private void applyVisibilityMode(boolean animate) {
        View railWrapper = getChildAt(1);
        if (pinnedMode) {
            setLayoutParams(
                    new LinearLayout.LayoutParams(
                            dp(RAIL_WIDTH_DP), ViewGroup.LayoutParams.MATCH_PARENT));
            scrimView.setVisibility(View.GONE);
            setVisibility(View.VISIBLE);
            railWrapper.setTranslationX(0f);
            return;
        }

        setLayoutParams(
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));
        float hiddenTx = -dp(RAIL_WIDTH_DP);
        if (drawerOpen) {
            setVisibility(View.VISIBLE);
            scrimView.setVisibility(View.VISIBLE);
            if (animate) {
                scrimView.setAlpha(0f);
                scrimView.animate().alpha(1f).setDuration(180L).start();
                railWrapper.setTranslationX(hiddenTx);
                railWrapper.animate().translationX(0f).setDuration(180L).start();
            } else {
                scrimView.setAlpha(1f);
                railWrapper.setTranslationX(0f);
            }
        } else {
            if (animate && getVisibility() == View.VISIBLE) {
                scrimView.animate().alpha(0f).setDuration(160L).start();
                railWrapper
                        .animate()
                        .translationX(hiddenTx)
                        .setDuration(160L)
                        .withEndAction(() -> setVisibility(View.GONE))
                        .start();
            } else {
                setVisibility(View.GONE);
            }
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
