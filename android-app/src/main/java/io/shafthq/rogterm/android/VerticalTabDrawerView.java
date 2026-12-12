package io.shafthq.rogterm.android;

import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Spacious 296dp Vertical Session Tabs Drawer & Pinned Side-by-Side Rail.
 * Uses keyed in-place {@link SessionCardHolder} view diffing (zero {@code removeAllViews()} churn)
 * with revision-cached CWD/preview strings so active touch gestures ({@code ACTION_DOWN -> ACTION_UP})
 * and 250ms background polls stay allocation-minimal, plus an auto-collapsing quick filter
 * ({@code >= 4} sessions) and instant {@code Needs Input} jump chip.
 */
public final class VerticalTabDrawerView extends FrameLayout {

    public static final int RAIL_WIDTH_DP = 296;
    private static final int MIN_SCRIM_WIDTH_DP = 56;
    private static final int QUICK_FILTER_MIN_SESSIONS = 4;

    private static final Pattern REDUNDANT_UUID_SUFFIX =
            Pattern.compile("(?<=\\S)-[0-9a-fA-F]{8}(?=\\b|\\s|·|$)");

    private static final String DECORATIVE_EDGE_CHARS =
            "─━│┃┌┐└┘├┤┬┴┼═║╔╗╚╝╭╮╯╰•·▪▸▶❯$>";

    private static final String[] TUI_CHROME_PATTERNS = {
        "esc to cancel",
        "press esc",
        "ctrl+c",
        "ctrl+d",
        "shift+tab",
        "tab to ",
        "enter to ",
        "? for shortcuts",
        "accept edits",
        "plan mode",
        "bypass permissions",
        "tokens",
        "context left",
        "ready on ",
        "↑/↓",
        "type a message",
        "send a message"
    };

    public interface Callback {
        void onSelectSession(String sessionId);

        void onQuickNewTerminal();

        void onCustomNewTerminalDialog();

        void onStopSessionRequested(TerminalSessionModel session);

        default void onRenameSessionRequested(TerminalSessionModel session) {}

        default void onDrawerOpened() {}

        default void onDrawerOpenStateChanged(boolean overlayOpen) {}
    }

    private static final class SessionCardHolder {
        final String sessionId;
        final LinearLayout cardOuter;
        final GradientDrawable cardBg;
        final GradientDrawable accentBg;
        final GradientDrawable dotBg;
        final GradientDrawable badgeBg;
        final TextView titleView;
        final TextView stateBadge;
        final TextView cwdView;
        final TextView previewView;
        final ImageView moreBtn;

        TerminalSessionModel boundSession;
        String lastTitle;
        String lastStateLabel;
        String lastRawCwd;
        String lastCwd;
        long lastBufferRevision = -1L;
        boolean lastPreviewRunning = false;
        int lastPreviewExitCode = Integer.MIN_VALUE;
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
                TextView stateBadge,
                TextView cwdView,
                TextView previewView,
                ImageView moreBtn) {
            this.sessionId = sessionId;
            this.cardOuter = cardOuter;
            this.cardBg = cardBg;
            this.accentBg = accentBg;
            this.dotBg = dotBg;
            this.badgeBg = badgeBg;
            this.titleView = titleView;
            this.stateBadge = stateBadge;
            this.cwdView = cwdView;
            this.previewView = previewView;
            this.moreBtn = moreBtn;
        }
    }

    private final Callback callback;
    private final View scrimView;
    private final LinearLayout railWrapper;
    private final LinearLayout railPanel;
    private final GradientDrawable railBg;
    private final TextView headerTitleView;
    private final LinearLayout cardsContainer;
    private final TextView countPillView;
    private final GradientDrawable countPillBg;
    private final TextView newTermBtnView;
    private final GradientDrawable newTermBtnBg;
    private final TextView needsInputJumpChip;
    private final GradientDrawable needsInputJumpBg;
    private final LinearLayout filterBarRow;
    private final GradientDrawable filterBarBg;
    private final EditText filterInputView;
    private final TextView filterClearBtn;
    private final View horizontalDivider;
    private final View rightBorderView;

    private ThemePalette theme = ThemePalette.DARK;
    private Consumer<Dialog> dialogShower = Dialog::show;
    private final LinkedHashMap<String, SessionCardHolder> cardHolders = new LinkedHashMap<>();
    private TextView emptyHintView;
    private String lastCountText = "0";
    private String filterQuery = "";
    private boolean suppressFilterWatcher = false;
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
        scrimView.setBackgroundColor(theme.scrim);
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
        headerRow.setPadding(dp(16), dp(14), dp(14), dp(10));

        headerTitleView = new TextView(context);
        headerTitleView.setText("SESSIONS");
        headerTitleView.setTextColor(theme.textMuted);
        headerTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        headerTitleView.setLetterSpacing(0.10f);
        headerTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        headerTitleView.setSingleLine(true);
        headerTitleView.setEllipsize(TextUtils.TruncateAt.END);
        headerRow.addView(
                headerTitleView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        needsInputJumpChip = new TextView(context);
        needsInputJumpChip.setText("Needs Input");
        needsInputJumpChip.setTextColor(theme.amber);
        needsInputJumpChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        needsInputJumpChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        needsInputJumpChip.setSingleLine(true);
        needsInputJumpChip.setPadding(dp(8), dp(3), dp(8), dp(3));
        needsInputJumpChip.setVisibility(View.GONE);
        needsInputJumpBg = new GradientDrawable();
        needsInputJumpBg.setColor(theme.amberTint);
        needsInputJumpBg.setCornerRadius(dp(9));
        needsInputJumpBg.setStroke(dp(1), theme.red);
        needsInputJumpChip.setBackground(needsInputJumpBg);
        needsInputJumpChip.setOnClickListener(v -> jumpToNextNeedsInputSession());
        LinearLayout.LayoutParams jumpChipLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        jumpChipLp.setMarginEnd(dp(6));
        headerRow.addView(needsInputJumpChip, jumpChipLp);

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
        newTermBtnView.setText("+ New Terminal");
        newTermBtnView.setTextColor(theme.jumpPillText);
        newTermBtnView.setTypeface(Typeface.DEFAULT_BOLD);
        newTermBtnView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        newTermBtnView.setGravity(Gravity.CENTER);
        newTermBtnView.setMinHeight(dp(44));
        newTermBtnView.setMinimumHeight(dp(44));
        newTermBtnView.setSingleLine(true);
        newTermBtnView.setEllipsize(TextUtils.TruncateAt.END);
        newTermBtnView.setPadding(dp(14), dp(8), dp(14), dp(8));
        newTermBtnView.setContentDescription("New terminal, long press for custom options");
        newTermBtnBg = new GradientDrawable();
        newTermBtnBg.setColor(theme.jumpPillFill);
        newTermBtnBg.setCornerRadius(dp(12));
        newTermBtnBg.setStroke(dp(1), theme.accentCyan);
        newTermBtnView.setBackground(newTermBtnBg);
        newTermBtnView.setOnClickListener(
                v -> {
                    callback.onQuickNewTerminal();
                    if (!pinnedMode) {
                        closeDrawer();
                    }
                });
        newTermBtnView.setOnLongClickListener(
                v -> {
                    callback.onCustomNewTerminalDialog();
                    return true;
                });

        LinearLayout.LayoutParams btnLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(44));
        btnLp.setMargins(dp(12), dp(2), dp(12), dp(10));
        railPanel.addView(newTermBtnView, btnLp);

        // Auto-collapsing quick filter row (visible only when >= 4 sessions exist)
        filterBarRow = new LinearLayout(context);
        filterBarRow.setOrientation(LinearLayout.HORIZONTAL);
        filterBarRow.setGravity(Gravity.CENTER_VERTICAL);
        filterBarRow.setPadding(dp(10), dp(2), dp(6), dp(2));
        filterBarRow.setMinimumHeight(dp(38));
        filterBarRow.setVisibility(View.GONE);
        filterBarBg = new GradientDrawable();
        filterBarBg.setColor(theme.bgElevated);
        filterBarBg.setCornerRadius(dp(10));
        filterBarBg.setStroke(dp(1), theme.border);
        filterBarRow.setBackground(filterBarBg);

        filterInputView = new EditText(context);
        filterInputView.setHint("Filter title, command, or path…");
        filterInputView.setHintTextColor(theme.textMuted);
        filterInputView.setTextColor(theme.textPrimary);
        filterInputView.setTypeface(Typeface.MONOSPACE);
        filterInputView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        filterInputView.setSingleLine(true);
        filterInputView.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        filterInputView.setImeOptions(EditorInfo.IME_ACTION_SEARCH | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        filterInputView.setBackground(null);
        filterInputView.setPadding(dp(2), dp(6), dp(4), dp(6));
        filterBarRow.addView(
                filterInputView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        filterClearBtn = new TextView(context);
        filterClearBtn.setText("✕");
        filterClearBtn.setTextColor(theme.textMuted);
        filterClearBtn.setTypeface(Typeface.DEFAULT_BOLD);
        filterClearBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        filterClearBtn.setGravity(Gravity.CENTER);
        filterClearBtn.setMinimumWidth(dp(30));
        filterClearBtn.setMinimumHeight(dp(30));
        filterClearBtn.setContentDescription("Clear session filter");
        filterClearBtn.setVisibility(View.GONE);
        filterClearBtn.setOnClickListener(
                v -> {
                    filterInputView.setText("");
                });
        filterBarRow.addView(
                filterClearBtn,
                new LinearLayout.LayoutParams(dp(30), dp(30)));

        filterInputView.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                    @Override
                    public void onTextChanged(CharSequence s, int start, int before, int count) {}

                    @Override
                    public void afterTextChanged(Editable s) {
                        if (suppressFilterWatcher) {
                            return;
                        }
                        String nextQuery =
                                (s == null) ? "" : s.toString().trim().toLowerCase(Locale.ROOT);
                        filterClearBtn.setVisibility(
                                nextQuery.isEmpty() ? View.GONE : View.VISIBLE);
                        if (!Objects.equals(filterQuery, nextQuery)) {
                            filterQuery = nextQuery;
                            renderSessions(
                                    sessions,
                                    lastSelectedSessionId,
                                    lastUnreadIds,
                                    lastCustomNames);
                        }
                    }
                });

        LinearLayout.LayoutParams filterLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        filterLp.setMargins(dp(12), 0, dp(12), dp(10));
        railPanel.addView(filterBarRow, filterLp);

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

        railWrapper = new LinearLayout(context);
        railWrapper.setOrientation(LinearLayout.HORIZONTAL);
        railWrapper.addView(
                railPanel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f));
        rightBorderView = new View(context);
        rightBorderView.setBackgroundColor(theme.divider);
        railWrapper.addView(
                rightBorderView,
                new LinearLayout.LayoutParams(dp(1), ViewGroup.LayoutParams.MATCH_PARENT));

        addView(
                railWrapper,
                new LayoutParams(
                        computeOverlayRailWidthPx(0),
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        Gravity.START));

        applyVisibilityMode(false);
    }

    public void setDialogShower(Consumer<Dialog> shower) {
        this.dialogShower = (shower != null) ? shower : Dialog::show;
    }

    private void jumpToNextNeedsInputSession() {
        if (sessions.isEmpty()) {
            return;
        }
        int startIdx = 0;
        if (lastSelectedSessionId != null) {
            for (int i = 0; i < sessions.size(); i++) {
                if (lastSelectedSessionId.equals(sessions.get(i).sessionId())) {
                    startIdx = (i + 1) % sessions.size();
                    break;
                }
            }
        }
        for (int offset = 0; offset < sessions.size(); offset++) {
            TerminalSessionModel candidate = sessions.get((startIdx + offset) % sessions.size());
            if (candidate.needsInput()) {
                callback.onSelectSession(candidate.sessionId());
                if (!pinnedMode) {
                    closeDrawer();
                }
                return;
            }
        }
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int measuredWidth = MeasureSpec.getSize(widthMeasureSpec);
        int targetRailWidth =
                pinnedMode ? dp(RAIL_WIDTH_DP) : computeOverlayRailWidthPx(measuredWidth);
        ViewGroup.LayoutParams lp = railWrapper.getLayoutParams();
        if (lp != null && lp.width != targetRailWidth) {
            lp.width = targetRailWidth;
            railWrapper.setLayoutParams(lp);
        }
        super.onMeasure(widthMeasureSpec, heightMeasureSpec);
    }

    private int computeOverlayRailWidthPx(int containerWidthPx) {
        int maxRailPx = dp(RAIL_WIDTH_DP);
        int viewportPx =
                (containerWidthPx > 0)
                        ? containerWidthPx
                        : getResources().getDisplayMetrics().widthPixels;
        if (viewportPx <= 0) {
            return maxRailPx;
        }
        int maxAllowedPx = viewportPx - dp(MIN_SCRIM_WIDTH_DP);
        if (maxAllowedPx <= 0) {
            return maxRailPx;
        }
        return Math.min(maxRailPx, maxAllowedPx);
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
        callback.onDrawerOpenStateChanged(isOverlayDrawerOpen());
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

    public boolean isOverlayDrawerOpen() {
        return !pinnedMode && drawerOpen;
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
        callback.onDrawerOpenStateChanged(true);
        applyVisibilityMode(true);
    }

    public void closeDrawer() {
        if (pinnedMode || !drawerOpen) {
            return;
        }
        drawerOpen = false;
        callback.onDrawerOpenStateChanged(false);
        applyVisibilityMode(true);
    }

    public void applyTheme(ThemePalette nextPalette) {
        ThemePalette next = (nextPalette != null) ? nextPalette : ThemePalette.DARK;
        this.theme = next;
        scrimView.setBackgroundColor(next.scrim);
        railBg.setColor(next.bgCarbon);
        headerTitleView.setTextColor(next.textMuted);
        needsInputJumpChip.setTextColor(next.amber);
        needsInputJumpBg.setColor(next.amberTint);
        needsInputJumpBg.setStroke(dp(1), next.red);
        countPillView.setTextColor(next.accentCyan);
        countPillBg.setColor(next.bgElevated);
        countPillBg.setStroke(dp(1), next.border);
        newTermBtnView.setTextColor(next.jumpPillText);
        newTermBtnBg.setColor(next.jumpPillFill);
        newTermBtnBg.setStroke(dp(1), next.accentCyan);
        filterBarBg.setColor(next.bgElevated);
        filterBarBg.setStroke(dp(1), next.border);
        filterInputView.setTextColor(next.textPrimary);
        filterInputView.setHintTextColor(next.textMuted);
        filterClearBtn.setTextColor(next.textMuted);
        horizontalDivider.setBackgroundColor(next.divider);
        rightBorderView.setBackgroundColor(next.divider);
        if (emptyHintView != null) {
            emptyHintView.setTextColor(next.textMuted);
        }
        float density = getResources().getDisplayMetrics().density;
        for (SessionCardHolder holder : cardHolders.values()) {
            holder.titleView.setTextColor(next.textPrimary);
            holder.cwdView.setTextColor(next.textMuted);
            holder.moreBtn.setImageDrawable(
                    TerminalVectorIcons.createMoreVertDrawable(density, next.textMuted));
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

        int totalCount = this.sessions.size();
        boolean showFilterBar = totalCount >= QUICK_FILTER_MIN_SESSIONS;
        if (showFilterBar) {
            if (filterBarRow.getVisibility() != View.VISIBLE) {
                filterBarRow.setVisibility(View.VISIBLE);
            }
        } else {
            if (filterBarRow.getVisibility() != View.GONE) {
                filterBarRow.setVisibility(View.GONE);
            }
            if (!filterQuery.isEmpty()) {
                filterQuery = "";
                suppressFilterWatcher = true;
                try {
                    filterInputView.setText("");
                    filterClearBtn.setVisibility(View.GONE);
                } finally {
                    suppressFilterWatcher = false;
                }
            }
        }

        int needsInputCount = 0;
        List<TerminalSessionModel> visibleSessions;
        if (!showFilterBar || filterQuery.isEmpty()) {
            visibleSessions = this.sessions;
            for (int i = 0; i < totalCount; i++) {
                if (this.sessions.get(i).needsInput()) {
                    needsInputCount++;
                }
            }
        } else {
            visibleSessions = new ArrayList<>(totalCount);
            for (int i = 0; i < totalCount; i++) {
                TerminalSessionModel s = this.sessions.get(i);
                if (s.needsInput()) {
                    needsInputCount++;
                }
                if (matchesFilterQuery(s, safeCustomNames, filterQuery)) {
                    visibleSessions.add(s);
                }
            }
        }

        if (needsInputCount > 0) {
            String chipLabel =
                    (needsInputCount == 1)
                            ? "⚡ Needs Input"
                            : ("⚡ " + needsInputCount + " Input");
            if (!Objects.equals(needsInputJumpChip.getText().toString(), chipLabel)) {
                needsInputJumpChip.setText(chipLabel);
            }
            if (needsInputJumpChip.getVisibility() != View.VISIBLE) {
                needsInputJumpChip.setVisibility(View.VISIBLE);
            }
        } else if (needsInputJumpChip.getVisibility() != View.GONE) {
            needsInputJumpChip.setVisibility(View.GONE);
        }

        String nextCount =
                (showFilterBar && !filterQuery.isEmpty())
                        ? (visibleSessions.size() + "/" + totalCount)
                        : Integer.toString(totalCount);
        if (!Objects.equals(this.lastCountText, nextCount)) {
            this.lastCountText = nextCount;
            countPillView.setText(nextCount);
        }

        Context ctx = getContext();

        if (visibleSessions.isEmpty()) {
            if (!cardHolders.isEmpty()) {
                for (SessionCardHolder holder : cardHolders.values()) {
                    cardsContainer.removeView(holder.cardOuter);
                }
                cardHolders.clear();
            }
            if (emptyHintView == null) {
                emptyHintView = new TextView(ctx);
                emptyHintView.setTextColor(theme.textMuted);
                emptyHintView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
                emptyHintView.setGravity(Gravity.CENTER);
                emptyHintView.setPadding(dp(12), dp(24), dp(12), dp(24));
            }
            String emptyText =
                    totalCount == 0
                            ? "No active sessions.\nTap + New Terminal above."
                            : "No sessions match filter.";
            emptyHintView.setText(emptyText);
            if (emptyHintView.getParent() != cardsContainer) {
                cardsContainer.addView(emptyHintView);
            }
            return;
        }

        if (emptyHintView != null && emptyHintView.getParent() == cardsContainer) {
            cardsContainer.removeView(emptyHintView);
        }

        Set<String> liveIds = new HashSet<>(visibleSessions.size() * 2);
        for (int i = 0; i < visibleSessions.size(); i++) {
            liveIds.add(visibleSessions.get(i).sessionId());
        }

        Iterator<Map.Entry<String, SessionCardHolder>> it = cardHolders.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, SessionCardHolder> entry = it.next();
            if (!liveIds.contains(entry.getKey())) {
                cardsContainer.removeView(entry.getValue().cardOuter);
                it.remove();
            }
        }

        for (int i = 0; i < visibleSessions.size(); i++) {
            TerminalSessionModel session = visibleSessions.get(i);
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

    private static boolean matchesFilterQuery(
            TerminalSessionModel session,
            Map<String, String> customNames,
            String lowerQuery) {
        if (lowerQuery == null || lowerQuery.isEmpty()) {
            return true;
        }
        String custom = (customNames != null) ? customNames.get(session.sessionId()) : null;
        if (custom != null && custom.toLowerCase(Locale.ROOT).contains(lowerQuery)) {
            return true;
        }
        String disp = session.displayTitle();
        if (disp != null && disp.toLowerCase(Locale.ROOT).contains(lowerQuery)) {
            return true;
        }
        String cmd = session.activeCommand();
        if (cmd != null && cmd.toLowerCase(Locale.ROOT).contains(lowerQuery)) {
            return true;
        }
        String cwd = session.cwd();
        return cwd != null && cwd.toLowerCase(Locale.ROOT).contains(lowerQuery);
    }

    static String stripRedundantUuidSuffix(String rawTitle) {
        if (rawTitle == null || rawTitle.isEmpty()) {
            return "Terminal";
        }
        String cleaned = REDUNDANT_UUID_SUFFIX.matcher(rawTitle).replaceAll("").trim();
        return cleaned.isEmpty() ? rawTitle : cleaned;
    }

    /**
     * Compacts a working directory path for sidebar display by replacing {@code /home/<user>}
     * with {@code ~} and shortening paths deeper than 2 segments to {@code .../seg1/seg2}.
     */
    public static String compactPath(String rawCwd) {
        if (rawCwd == null) {
            return "~";
        }
        String trimmed = rawCwd.trim();
        if (trimmed.isEmpty()) {
            return "~";
        }
        while (trimmed.length() > 1 && trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.startsWith("/home/")) {
            int nextSlash = trimmed.indexOf('/', 6);
            if (nextSlash < 0) {
                trimmed = "~";
            } else {
                trimmed = "~" + trimmed.substring(nextSlash);
            }
        }
        if ("~".equals(trimmed) || "/".equals(trimmed)) {
            return trimmed;
        }
        String[] rawParts = trimmed.split("/");
        List<String> parts = new ArrayList<>(rawParts.length);
        for (int i = 0; i < rawParts.length; i++) {
            if (!rawParts[i].isEmpty()) {
                parts.add(rawParts[i]);
            }
        }
        if (parts.size() <= 2) {
            return trimmed;
        }
        return ".../" + parts.get(parts.size() - 2) + "/" + parts.get(parts.size() - 1);
    }

    /**
     * Filters out noisy TUI chrome, box-drawing borders, and boilerplate footers so sidebar
     * session cards stay calm and 2-line when no meaningful terminal preview is present.
     */
    public static String sanitizePreviewLine(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() < 3) {
            return "";
        }

        int start = 0;
        int end = trimmed.length();
        while (start < end && isDecorativeEdgeChar(trimmed.charAt(start))) {
            start++;
        }
        while (end > start && isDecorativeEdgeChar(trimmed.charAt(end - 1))) {
            end--;
        }
        String cleaned = trimmed.substring(start, end).trim();
        if (cleaned.length() < 3) {
            return "";
        }

        String lower = cleaned.toLowerCase(Locale.ROOT);
        for (int i = 0; i < TUI_CHROME_PATTERNS.length; i++) {
            if (lower.contains(TUI_CHROME_PATTERNS[i])) {
                return "";
            }
        }

        int symbolCount = 0;
        for (int i = 0; i < cleaned.length(); i++) {
            char ch = cleaned.charAt(i);
            if (!Character.isLetterOrDigit(ch) && !Character.isWhitespace(ch)) {
                symbolCount++;
            }
        }
        if (symbolCount * 10 > cleaned.length() * 4) {
            return "";
        }
        return cleaned;
    }

    private static boolean isDecorativeEdgeChar(char ch) {
        return Character.isWhitespace(ch) || DECORATIVE_EDGE_CHARS.indexOf(ch) >= 0;
    }

    private void showSessionActionsDialog(TerminalSessionModel session) {
        if (session == null) {
            return;
        }
        String defaultTitle = stripRedundantUuidSuffix(session.displayTitle());
        String customName =
                (lastCustomNames != null) ? lastCustomNames.get(session.sessionId()) : null;
        String dialogTitle =
                (customName != null && !customName.isEmpty()) ? customName : defaultTitle;

        int dialogTheme =
                theme.isLight
                        ? android.R.style.Theme_DeviceDefault_Light_Dialog_Alert
                        : android.R.style.Theme_DeviceDefault_Dialog_Alert;
        CharSequence[] items = new CharSequence[] {"Rename Session", "Close Session"};
        AlertDialog dialog =
                new AlertDialog.Builder(getContext(), dialogTheme)
                        .setTitle(dialogTitle)
                        .setItems(
                                items,
                                (d, which) -> {
                                    if (which == 0) {
                                        callback.onRenameSessionRequested(session);
                                    } else if (which == 1) {
                                        callback.onStopSessionRequested(session);
                                    }
                                })
                        .create();
        dialogShower.accept(dialog);
    }

    private SessionCardHolder createSessionCardHolder(Context ctx, final String sessionId) {
        LinearLayout cardOuter = new LinearLayout(ctx);
        cardOuter.setOrientation(LinearLayout.HORIZONTAL);
        cardOuter.setGravity(Gravity.CENTER_VERTICAL);
        cardOuter.setMinimumHeight(dp(64));

        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(dp(12));
        cardOuter.setBackground(cardBg);

        View accentBar = new View(ctx);
        GradientDrawable accentBg = new GradientDrawable();
        accentBg.setCornerRadius(dp(3));
        accentBar.setBackground(accentBg);
        LinearLayout.LayoutParams accentLp =
                new LinearLayout.LayoutParams(dp(3), ViewGroup.LayoutParams.MATCH_PARENT);
        accentLp.setMargins(dp(4), dp(10), dp(8), dp(10));
        cardOuter.addView(accentBar, accentLp);

        LinearLayout metaCol = new LinearLayout(ctx);
        metaCol.setOrientation(LinearLayout.VERTICAL);
        metaCol.setPadding(0, dp(10), dp(4), dp(10));

        // Row 1: Single status/unread dot + full-width title
        LinearLayout titleRow = new LinearLayout(ctx);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);

        View statusDot = new View(ctx);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        statusDot.setBackground(dotBg);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(7), dp(7));
        dotLp.setMarginEnd(dp(8));
        titleRow.addView(statusDot, dotLp);

        TextView titleView = new TextView(ctx);
        titleView.setTextColor(theme.textPrimary);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
        titleView.setSingleLine(true);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        titleRow.addView(
                titleView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        metaCol.addView(titleRow);

        // Row 2: Compact state pill + compact path
        LinearLayout metaRow = new LinearLayout(ctx);
        metaRow.setOrientation(LinearLayout.HORIZONTAL);
        metaRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams metaRowLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        metaRowLp.topMargin = dp(5);

        TextView stateBadge = new TextView(ctx);
        stateBadge.setTextColor(theme.accentCyan);
        stateBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        stateBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f);
        stateBadge.setSingleLine(true);
        stateBadge.setPadding(dp(6), dp(1), dp(6), dp(1));
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(theme.bgElevated);
        badgeBg.setCornerRadius(dp(6));
        badgeBg.setStroke(dp(1), theme.divider);
        stateBadge.setBackground(badgeBg);
        LinearLayout.LayoutParams badgeLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        badgeLp.setMarginEnd(dp(8));
        metaRow.addView(stateBadge, badgeLp);

        TextView cwdView = new TextView(ctx);
        cwdView.setTextColor(theme.textMuted);
        cwdView.setTypeface(Typeface.MONOSPACE);
        cwdView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        cwdView.setSingleLine(true);
        cwdView.setEllipsize(TextUtils.TruncateAt.START);
        metaRow.addView(
                cwdView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        metaCol.addView(metaRow, metaRowLp);

        // Row 3: Sanitized preview (hidden when empty/chrome)
        TextView previewView = new TextView(ctx);
        previewView.setTypeface(Typeface.MONOSPACE);
        previewView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        previewView.setSingleLine(true);
        previewView.setEllipsize(TextUtils.TruncateAt.END);
        previewView.setVisibility(View.GONE);
        LinearLayout.LayoutParams prevLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        prevLp.topMargin = dp(4);
        metaCol.addView(previewView, prevLp);

        cardOuter.addView(
                metaCol,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        // Right overflow button (36dp x 48dp)
        float density = ctx.getResources().getDisplayMetrics().density;
        ImageView moreBtn = new ImageView(ctx);
        moreBtn.setImageDrawable(
                TerminalVectorIcons.createMoreVertDrawable(density, theme.textMuted));
        moreBtn.setScaleType(ImageView.ScaleType.CENTER);
        moreBtn.setMinimumWidth(dp(36));
        moreBtn.setMinimumHeight(dp(48));
        moreBtn.setClickable(true);
        moreBtn.setFocusable(true);
        cardOuter.addView(
                moreBtn,
                new LinearLayout.LayoutParams(dp(36), dp(48)));

        LinearLayout.LayoutParams cardLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.bottomMargin = dp(8);
        cardOuter.setLayoutParams(cardLp);

        final SessionCardHolder holder =
                new SessionCardHolder(
                        sessionId,
                        cardOuter,
                        cardBg,
                        accentBg,
                        dotBg,
                        badgeBg,
                        titleView,
                        stateBadge,
                        cwdView,
                        previewView,
                        moreBtn);

        moreBtn.setOnClickListener(
                v -> {
                    if (holder.boundSession != null) {
                        showSessionActionsDialog(holder.boundSession);
                    }
                });
        cardOuter.setOnClickListener(
                v -> {
                    callback.onSelectSession(sessionId);
                    if (!pinnedMode) {
                        closeDrawer();
                    }
                });
        cardOuter.setOnLongClickListener(
                v -> {
                    if (holder.boundSession != null) {
                        v.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                        showSessionActionsDialog(holder.boundSession);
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
        String actState = session.activityState();
        boolean running = session.running();
        boolean needsInput = session.needsInput();
        boolean working = session.isWorking();
        boolean taskFinished = session.isTaskFinished();

        String stateLabel;
        int badgeTextColor;
        int badgeStrokeColor;
        int badgeFillColor;
        if (needsInput) {
            stateLabel = "Needs Input";
            badgeTextColor = theme.amber;
            badgeStrokeColor = theme.red;
            badgeFillColor = theme.amberTint;
        } else if (working) {
            stateLabel = "Running";
            badgeTextColor = theme.accentCyan;
            badgeStrokeColor = theme.accentCyan;
            badgeFillColor = theme.rawCyanTint;
        } else if (taskFinished) {
            stateLabel = "Done";
            badgeTextColor = theme.emerald;
            badgeStrokeColor = theme.emerald;
            badgeFillColor = theme.emeraldTint;
        } else if (!running) {
            stateLabel = "Exited";
            badgeTextColor = theme.textMuted;
            badgeStrokeColor = theme.divider;
            badgeFillColor = theme.bgElevated;
        } else {
            stateLabel = "Idle";
            badgeTextColor = theme.textMuted;
            badgeStrokeColor = theme.divider;
            badgeFillColor = theme.bgElevated;
        }

        String rawCwd = session.cwd();
        String cwd;
        if (holder.initialized
                && holder.lastCwd != null
                && Objects.equals(holder.lastRawCwd, rawCwd)) {
            cwd = holder.lastCwd;
        } else {
            cwd = compactPath(rawCwd);
            holder.lastRawCwd = rawCwd;
        }

        long bufRevision = session.buffer().outputRevision();
        int exitCode = session.exitCode();
        String preview;
        if (holder.initialized
                && holder.lastPreview != null
                && holder.lastBufferRevision == bufRevision
                && holder.lastPreviewRunning == running
                && holder.lastPreviewExitCode == exitCode) {
            preview = holder.lastPreview;
        } else {
            preview = sanitizePreviewLine(session.previewLine());
            holder.lastBufferRevision = bufRevision;
            holder.lastPreviewRunning = running;
            holder.lastPreviewExitCode = exitCode;
        }

        boolean stateVisualChanged =
                !holder.initialized
                        || holder.lastSelected != selected
                        || holder.lastUnread != unread
                        || holder.lastRunning != running
                        || !Objects.equals(holder.lastActivityState, actState);
        if (stateVisualChanged) {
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

            int strokeWidthPx =
                    (selected || needsInput)
                            ? Math.max(2, Math.round(1.5f * getResources().getDisplayMetrics().density))
                            : dp(1);
            int strokeColor =
                    selected
                            ? (needsInput ? theme.red : theme.accentBlue)
                            : (needsInput ? theme.red : (unread ? theme.accentCyan : theme.divider));
            holder.cardBg.setStroke(strokeWidthPx, strokeColor);

            int accentColor =
                    needsInput
                            ? theme.red
                            : (selected
                                    ? theme.accentBlue
                                    : (unread ? theme.accentCyan : 0x00000000));
            holder.accentBg.setColor(accentColor);

            int dotColor =
                    needsInput
                            ? theme.red
                            : (unread
                                    ? theme.accentCyan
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
                            + ". Long press for session actions");
            holder.moreBtn.setContentDescription("Session options for " + title);
            holder.lastTitle = title;
        }
        if (!holder.initialized || !Objects.equals(holder.lastStateLabel, stateLabel)) {
            holder.stateBadge.setText(stateLabel);
            holder.stateBadge.setTextColor(badgeTextColor);
            holder.badgeBg.setColor(badgeFillColor);
            holder.badgeBg.setStroke(dp(1), badgeStrokeColor);
            holder.lastStateLabel = stateLabel;
        }
        if (!holder.initialized || !Objects.equals(holder.lastCwd, cwd)) {
            holder.cwdView.setText(cwd);
            holder.lastCwd = cwd;
        }
        if (!holder.initialized || !Objects.equals(holder.lastPreview, preview)) {
            if (preview.isEmpty()) {
                holder.previewView.setVisibility(View.GONE);
            } else {
                holder.previewView.setText(preview);
                holder.previewView.setVisibility(View.VISIBLE);
            }
            holder.lastPreview = preview;
        }
        holder.initialized = true;
    }

    private void applyVisibilityMode(boolean animate) {
        if (pinnedMode) {
            int pinnedPx = dp(RAIL_WIDTH_DP);
            setLayoutParams(
                    new LinearLayout.LayoutParams(
                            pinnedPx, ViewGroup.LayoutParams.MATCH_PARENT));
            ViewGroup.LayoutParams wrapperLp = railWrapper.getLayoutParams();
            if (wrapperLp != null && wrapperLp.width != pinnedPx) {
                wrapperLp.width = pinnedPx;
                railWrapper.setLayoutParams(wrapperLp);
            }
            scrimView.setVisibility(View.GONE);
            setVisibility(View.VISIBLE);
            railWrapper.setTranslationX(0f);
            return;
        }

        int overlayWidthPx = computeOverlayRailWidthPx(getWidth());
        ViewGroup.LayoutParams wrapperLp = railWrapper.getLayoutParams();
        if (wrapperLp != null && wrapperLp.width != overlayWidthPx) {
            wrapperLp.width = overlayWidthPx;
            railWrapper.setLayoutParams(wrapperLp);
        }
        setLayoutParams(
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));
        float hiddenTx = -overlayWidthPx;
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
