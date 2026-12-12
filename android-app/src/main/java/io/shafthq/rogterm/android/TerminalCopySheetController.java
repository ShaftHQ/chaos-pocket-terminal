package io.shafthq.rogterm.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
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
import android.view.Window;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.TerminalKeyEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Smart-token context sheet, unbroken multi-line copy sheet, paste preview sheet, session rename
 * dialog (synced via {@code SESSION_RENAME}), custom spawn/stop dialogs, and inline zero-SIGWINCH
 * {@code Find in Scrollback} HUD controller.
 */
final class TerminalCopySheetController {

    interface HostCallbacks {
        ThemePalette currentPalette();

        String activeSessionId();

        boolean isHeadedSpawnMode();

        void showTrackedDialog(Dialog dialog);

        void closeDrawerIfOverlay();

        void onSessionTitleChanged();

        void persistWorkspaceSnapshotNow();
    }

    private final Activity activity;
    private final MtlsWsClient wsClient;
    private final TerminalWatchController watchController;
    private final TerminalSessionAdapter terminalAdapter;
    private final ViewportScrollAndZoomController viewportController;
    private final TerminalKeyDockController keyDockController;
    private final HostCallbacks host;

    private LinearLayout findHudBar;
    private GradientDrawable findHudBg;
    private EditText findInputView;
    private TextView findCountView;
    private TextView findPrevBtn;
    private TextView findNextBtn;
    private TextView findCloseBtn;
    private final List<Integer> findMatchIndices = new ArrayList<>();
    private int activeFindMatchPos = -1;
    private String activeFindQuery = "";

    TerminalCopySheetController(
            Activity activity,
            MtlsWsClient wsClient,
            TerminalWatchController watchController,
            TerminalSessionAdapter terminalAdapter,
            ViewportScrollAndZoomController viewportController,
            TerminalKeyDockController keyDockController,
            HostCallbacks host) {
        this.activity = activity;
        this.wsClient = wsClient;
        this.watchController = watchController;
        this.terminalAdapter = terminalAdapter;
        this.viewportController = viewportController;
        this.keyDockController = keyDockController;
        this.host = host;
    }

    LinearLayout buildFindInScrollbackHudBar() {
        ThemePalette pal = host.currentPalette();
        findHudBar = new LinearLayout(activity);
        findHudBar.setOrientation(LinearLayout.HORIZONTAL);
        findHudBar.setGravity(Gravity.CENTER_VERTICAL);
        findHudBar.setPadding(dp(10), dp(3), dp(6), dp(3));
        findHudBar.setElevation(dp(8));
        findHudBg = TerminalUiKit.roundedSurface(pal.bgCarbon, dp(12), dp(1), pal.accentCyan);
        findHudBar.setBackground(findHudBg);
        findHudBar.setVisibility(View.GONE);

        findInputView = new EditText(activity);
        findInputView.setHint("Find in scrollback…");
        findInputView.setHintTextColor(pal.textMuted);
        findInputView.setTextColor(pal.textPrimary);
        findInputView.setTypeface(Typeface.MONOSPACE);
        findInputView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        findInputView.setSingleLine(true);
        findInputView.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        findInputView.setImeOptions(
                EditorInfo.IME_ACTION_SEARCH | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        findInputView.setBackground(null);
        findInputView.setPadding(dp(4), dp(6), dp(4), dp(6));
        findHudBar.addView(
                findInputView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        findCountView = new TextView(activity);
        findCountView.setText("0/0");
        findCountView.setTextColor(pal.accentCyan);
        findCountView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        findCountView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        findCountView.setPadding(dp(6), 0, dp(6), 0);
        findHudBar.addView(findCountView);

        findPrevBtn = createCompactFindHudBtn("▲", "Previous search match");
        findPrevBtn.setOnClickListener(v -> stepFindMatch(-1));
        findHudBar.addView(findPrevBtn, new LinearLayout.LayoutParams(dp(36), dp(38)));

        findNextBtn = createCompactFindHudBtn("▼", "Next search match");
        findNextBtn.setOnClickListener(v -> stepFindMatch(+1));
        findHudBar.addView(findNextBtn, new LinearLayout.LayoutParams(dp(36), dp(38)));

        findCloseBtn = createCompactFindHudBtn("✕", "Close scrollback search");
        findCloseBtn.setOnClickListener(v -> closeFindInScrollback());
        findHudBar.addView(findCloseBtn, new LinearLayout.LayoutParams(dp(36), dp(38)));

        findInputView.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(
                            CharSequence s, int start, int count, int after) {}

                    @Override
                    public void onTextChanged(CharSequence s, int start, int before, int count) {}

                    @Override
                    public void afterTextChanged(Editable s) {
                        activeFindQuery =
                                (s == null) ? "" : s.toString().trim().toLowerCase(Locale.ROOT);
                        recomputeFindMatches(true);
                    }
                });
        findInputView.setOnEditorActionListener(
                (v, actionId, event) -> {
                    stepFindMatch(+1);
                    return true;
                });

        return findHudBar;
    }

    private TextView createCompactFindHudBtn(String symbol, String desc) {
        TextView btn = new TextView(activity);
        btn.setText(symbol);
        btn.setTextColor(host.currentPalette().textPrimary);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        btn.setGravity(Gravity.CENTER);
        btn.setContentDescription(desc);
        return btn;
    }

    void openFindInScrollback() {
        if (findHudBar == null || findInputView == null) {
            return;
        }
        findHudBar.setVisibility(View.VISIBLE);
        recomputeFindMatches(!activeFindQuery.isEmpty());
        findInputView.requestFocus();
        findInputView.selectAll();
        InputMethodManager imm =
                (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.showSoftInput(findInputView, 0);
        }
    }

    void closeFindInScrollback() {
        if (findHudBar == null) {
            return;
        }
        findHudBar.setVisibility(View.GONE);
        findMatchIndices.clear();
        activeFindMatchPos = -1;
        keyDockController.ensureEditorFocusedForModifierChord();
    }

    boolean isFindInScrollbackOpen() {
        return findHudBar != null && findHudBar.getVisibility() == View.VISIBLE;
    }

    void refreshFindMatchesOnOutputIfOpen() {
        if (isFindInScrollbackOpen() && !activeFindQuery.isEmpty()) {
            recomputeFindMatches(false);
        }
    }

    private void recomputeFindMatches(boolean scrollToLatestMatch) {
        findMatchIndices.clear();
        if (activeFindQuery.isEmpty()) {
            activeFindMatchPos = -1;
            if (findCountView != null) {
                findCountView.setText("0/0");
            }
            return;
        }
        int total = terminalAdapter.getCount();
        for (int i = 0; i < total; i++) {
            StyledLine sl = terminalAdapter.getItem(i);
            String plain = (sl != null && sl.plainText() != null) ? sl.plainText() : "";
            if (!plain.isEmpty() && plain.toLowerCase(Locale.ROOT).contains(activeFindQuery)) {
                findMatchIndices.add(i);
            }
        }
        if (findMatchIndices.isEmpty()) {
            activeFindMatchPos = -1;
            if (findCountView != null) {
                findCountView.setText("0/0");
            }
            return;
        }
        if (scrollToLatestMatch
                || activeFindMatchPos < 0
                || activeFindMatchPos >= findMatchIndices.size()) {
            activeFindMatchPos = findMatchIndices.size() - 1;
        }
        if (findCountView != null) {
            findCountView.setText((activeFindMatchPos + 1) + "/" + findMatchIndices.size());
        }
        if (scrollToLatestMatch) {
            viewportController.scrollToSearchMatchLine(findMatchIndices.get(activeFindMatchPos));
        }
    }

    private void stepFindMatch(int delta) {
        if (findMatchIndices.isEmpty()) {
            recomputeFindMatches(true);
            return;
        }
        int n = findMatchIndices.size();
        activeFindMatchPos = ((activeFindMatchPos + delta) % n + n) % n;
        if (findCountView != null) {
            findCountView.setText((activeFindMatchPos + 1) + "/" + n);
        }
        viewportController.scrollToSearchMatchLine(findMatchIndices.get(activeFindMatchPos));
    }

    void applyTheme(ThemePalette pal) {
        if (pal == null || findHudBar == null) {
            return;
        }
        findHudBg.setColor(pal.bgCarbon);
        findHudBg.setStroke(dp(1), pal.accentCyan);
        findInputView.setTextColor(pal.textPrimary);
        findInputView.setHintTextColor(pal.textMuted);
        findCountView.setTextColor(pal.accentCyan);
        findPrevBtn.setTextColor(pal.textPrimary);
        findNextBtn.setTextColor(pal.textPrimary);
        findCloseBtn.setTextColor(pal.textMuted);
    }

    void showQuantumContextSheet(final StyledLine line, final int anchorPosition) {
        final String rawLineText = (line != null && line.plainText() != null) ? line.plainText() : "";
        final String trimmedLine = rawLineText.stripTrailing();
        final ThemePalette pal = host.currentPalette();

        final Dialog sheet = new Dialog(activity);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(20));
        card.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        LinearLayout header = new LinearLayout(activity);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(activity);
        title.setText("TERMINAL CONTEXT & TOKENS");
        title.setTextColor(pal.textMuted);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setLetterSpacing(0.06f);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        header.addView(
                title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView closeBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", pal.textMuted, "Close context menu");
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        closeBtn.setOnClickListener(v -> sheet.dismiss());
        header.addView(closeBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));
        card.addView(header);

        List<String> extractedTokens = TerminalKeyEncoder.extractActionableTokens(rawLineText);
        if (extractedTokens != null && !extractedTokens.isEmpty()) {
            TextView tokenSectionLabel = new TextView(activity);
            tokenSectionLabel.setText("Detected Tokens");
            tokenSectionLabel.setTextColor(pal.accentCyan);
            tokenSectionLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            tokenSectionLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            TerminalUiKit.addTopMarginView(card, tokenSectionLabel, dp(4));

            HorizontalScrollView tokenScroll = new HorizontalScrollView(activity);
            tokenScroll.setHorizontalScrollBarEnabled(false);
            LinearLayout tokenRow = new LinearLayout(activity);
            tokenRow.setOrientation(LinearLayout.HORIZONTAL);
            tokenRow.setGravity(Gravity.CENTER_VERTICAL);
            tokenRow.setPadding(0, dp(6), 0, dp(6));

            boolean rawMode = keyDockController.isRawInputMode();
            int limit = Math.min(extractedTokens.size(), 6);
            for (int i = 0; i < limit; i++) {
                final String tok = extractedTokens.get(i);
                String displayTok = tok.length() > 22 ? (tok.substring(0, 19) + "…") : tok;

                TextView copyTokChip =
                        TerminalUiKit.createToolbarKeyButton(
                                activity, pal, "📋 " + displayTok, dp(64), "Copy token " + tok);
                copyTokChip.setTextColor(pal.accentCyan);
                copyTokChip.setBackground(
                        TerminalUiKit.roundedSurface(
                                pal.bgElevated, dp(14), dp(1), pal.accentCyan));
                copyTokChip.setOnClickListener(
                        v -> {
                            TerminalUiKit.copyToClipboard(activity, "Chaos Term Token", tok);
                            sheet.dismiss();
                        });
                TerminalUiKit.addSpacedBarButton(tokenRow, copyTokChip);

                String actionVerb = rawMode ? "⏎ Send " : "⏎ Insert ";
                TextView sendTokChip =
                        TerminalUiKit.createToolbarKeyButton(
                                activity,
                                pal,
                                actionVerb + displayTok,
                                dp(68),
                                (rawMode ? "Send token " : "Insert token ") + tok);
                sendTokChip.setTextColor(pal.textPrimary);
                sendTokChip.setBackground(
                        TerminalUiKit.roundedSurface(
                                pal.deepIonTint, dp(14), dp(1), pal.accentBlue));
                sendTokChip.setOnClickListener(
                        v -> {
                            sheet.dismiss();
                            insertOrSendToken(tok);
                        });
                TerminalUiKit.addSpacedBarButton(tokenRow, sendTokChip);
            }
            tokenScroll.addView(tokenRow);
            card.addView(tokenScroll);
        }

        addContextSheetActionRow(
                card,
                pal,
                "🔍  Find in Scrollback",
                "Search & jump across local terminal buffer rows",
                () -> {
                    sheet.dismiss();
                    openFindInScrollback();
                });

        addContextSheetActionRow(
                card,
                pal,
                "✂️  Copy Multiple Lines (Unbroken)",
                "Select line range & join without inserting line breaks",
                () -> {
                    sheet.dismiss();
                    showMultiLineCopySheet(anchorPosition);
                });

        addContextSheetActionRow(
                card,
                pal,
                "📋  Copy Selected Line",
                trimmedLine.isEmpty() ? "(empty line)" : trimmedLine,
                () -> {
                    TerminalUiKit.copyToClipboard(activity, "Chaos Term Line", trimmedLine);
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                pal,
                "🖥  Copy Visible Screen",
                "Current visible terminal viewport rows",
                () -> {
                    TerminalUiKit.copyToClipboard(
                            activity, "Chaos Term Screen", snapshotVisibleScreenText());
                    sheet.dismiss();
                });

        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        int totalLines = terminalAdapter != null ? terminalAdapter.getCount() : 0;
        addContextSheetActionRow(
                card,
                pal,
                "📜  Copy Full Scrollback (" + totalLines + " lines)",
                "Entire local ANSI ring buffer plain text",
                () -> {
                    if (active != null) {
                        TerminalUiKit.copyToClipboard(
                                activity,
                                "Chaos Term Transcript",
                                active.buffer().snapshotPlainText());
                    }
                    sheet.dismiss();
                });

        addContextSheetActionRow(
                card,
                pal,
                "📥  Paste to Terminal",
                TerminalKeyDockController.shouldUseBracketedPasteForSession(active, true)
                        ? "Bracketed paste (?2004h) active • preview & submit guard"
                        : "Multi-line & destructive command preview guard",
                () -> {
                    sheet.dismiss();
                    handlePasteToTerminalRequest(TerminalUiKit.readPrimaryClipboardText(activity));
                });

        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        host.showTrackedDialog(sheet);
    }

    private void addContextSheetActionRow(
            LinearLayout parent,
            ThemePalette pal,
            String primaryLabel,
            String subLabel,
            Runnable onClick) {
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(52));
        row.setPadding(dp(14), dp(8), dp(14), dp(8));
        row.setBackground(TerminalUiKit.roundedSurface(pal.bgElevated, dp(14), dp(1), pal.border));
        row.setContentDescription(primaryLabel);
        row.setOnClickListener(v -> onClick.run());

        TextView mainTv = new TextView(activity);
        mainTv.setText(primaryLabel);
        mainTv.setTextColor(pal.textPrimary);
        mainTv.setTypeface(Typeface.DEFAULT_BOLD);
        mainTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        mainTv.setSingleLine(true);
        mainTv.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(mainTv);

        if (subLabel != null && !subLabel.isEmpty()) {
            TextView subTv = new TextView(activity);
            subTv.setText(subLabel);
            subTv.setTextColor(pal.textMuted);
            subTv.setTypeface(Typeface.MONOSPACE);
            subTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            subTv.setSingleLine(true);
            subTv.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(subTv);
        }

        TerminalUiKit.addTopMarginView(parent, row, dp(8));
    }

    private String snapshotVisibleScreenText() {
        ListView lv = viewportController.terminalListView();
        if (lv == null || terminalAdapter == null || terminalAdapter.getCount() == 0) {
            return "";
        }
        int first = Math.max(0, lv.getFirstVisiblePosition());
        int last = Math.min(terminalAdapter.getCount() - 1, lv.getLastVisiblePosition());
        if (last < first) {
            last = terminalAdapter.getCount() - 1;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = first; i <= last; i++) {
            StyledLine item = terminalAdapter.getItem(i);
            if (item != null && item.plainText() != null) {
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
        if (keyDockController.isRawInputMode()) {
            keyDockController.dispatchRawWireToPty(
                    TerminalKeyEncoder.encodePaste(
                            token, keyDockController.activeBracketedPaste()));
        } else {
            keyDockController.insertTextIntoLineComposer(token);
            keyDockController.focusAndShowSoftKeyboard();
        }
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

    void handlePasteToTerminalRequest(final String clipText) {
        if (clipText == null || clipText.isEmpty()) {
            Toast.makeText(activity, "Clipboard is empty", Toast.LENGTH_SHORT).show();
            return;
        }
        boolean multiLineOrLargeOrRisky =
                clipText.indexOf('\n') >= 0
                        || clipText.indexOf('\r') >= 0
                        || clipText.length() > TerminalUiKit.LARGE_PASTE_CHAR_THRESHOLD
                        || containsRiskyPastePattern(clipText);
        if (!multiLineOrLargeOrRisky) {
            if (keyDockController.isRawInputMode()) {
                TerminalSessionModel active =
                        wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
                boolean bp =
                        TerminalKeyDockController.shouldUseBracketedPasteForSession(
                                active, clipText.indexOf('\t') >= 0);
                keyDockController.dispatchRawWireToPty(
                        TerminalKeyEncoder.encodePaste(clipText, bp));
            } else {
                keyDockController.insertTextIntoLineComposer(clipText);
            }
            return;
        }
        showPastePreviewSheet(clipText);
    }

    void showPastePreviewSheet(final String clipText) {
        ThemePalette pal = host.currentPalette();
        final Dialog previewDialog = new Dialog(activity);
        previewDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(16), dp(18), dp(20));
        card.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.accentCyan));

        final String normalizedClip = clipText.replace("\r\n", "\n").replace('\r', '\n');
        int lineCount = Math.max(1, RawTerminalEditText.countLines(normalizedClip));
        int utf8Bytes = normalizedClip.getBytes(StandardCharsets.UTF_8).length;
        String sizeLabel =
                (utf8Bytes < 1024)
                        ? (utf8Bytes + " B")
                        : String.format(Locale.US, "%.1f KB", utf8Bytes / 1024.0);
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        final boolean bpActive =
                TerminalKeyDockController.shouldUseBracketedPasteForSession(active, true);

        TextView header = new TextView(activity);
        header.setText(
                "PASTE PREVIEW ("
                        + lineCount
                        + (lineCount == 1 ? " line • " : " lines • ")
                        + sizeLabel
                        + " • "
                        + (bpActive ? "Bracketed ?2004h)" : "Raw Stream)"));
        header.setTextColor(pal.accentCyan);
        header.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        card.addView(header);

        TextView snippet = new TextView(activity);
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
        snippet.setTextColor(pal.textPrimary);
        snippet.setTypeface(Typeface.MONOSPACE);
        snippet.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        int maxSnippetLines =
                (activity.getResources().getConfiguration().screenHeightDp < 520) ? 5 : 8;
        snippet.setMaxLines(maxSnippetLines);
        snippet.setEllipsize(TextUtils.TruncateAt.END);
        snippet.setPadding(dp(12), dp(10), dp(12), dp(10));
        snippet.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        TerminalUiKit.addTopMarginView(card, snippet, dp(10));

        TextView pasteAndSubmitBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "Paste & Submit to PTY (⏎)",
                        pal.jumpPillFill,
                        pal.jumpPillText,
                        pal.accentCyan);
        pasteAndSubmitBtn.setOnClickListener(
                v -> {
                    previewDialog.dismiss();
                    keyDockController.submitPasteAndEnterToPty(normalizedClip);
                });
        TerminalUiKit.addTopMarginView(card, pasteAndSubmitBtn, dp(14));

        TextView pasteOnlyBtn =
                TerminalUiKit.createActionPillButton(
                        activity,
                        "Paste Only (No Enter)",
                        pal.deepIonTint,
                        pal.textPrimary,
                        pal.accentBlue);
        pasteOnlyBtn.setOnClickListener(
                v -> {
                    previewDialog.dismiss();
                    TerminalSessionModel cur =
                            wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
                    boolean useBp =
                            TerminalKeyDockController.shouldUseBracketedPasteForSession(cur, true);
                    keyDockController.dispatchRawWireToPty(
                            TerminalKeyEncoder.encodePaste(normalizedClip, useBp));
                });
        TerminalUiKit.addTopMarginView(card, pasteOnlyBtn, dp(8));

        if (normalizedClip.length() <= TerminalUiKit.LARGE_PASTE_CHAR_THRESHOLD) {
            TextView stageInComposerBtn =
                    TerminalUiKit.createActionPillButton(
                            activity,
                            "Insert in Line Composer",
                            pal.bgElevated,
                            pal.accentCyan,
                            pal.border);
            stageInComposerBtn.setOnClickListener(
                    v -> {
                        previewDialog.dismiss();
                        if (keyDockController.isRawInputMode()) {
                            keyDockController.setRawInputMode(false);
                        }
                        String sanitized = TerminalKeyEncoder.sanitizePastePayload(normalizedClip);
                        keyDockController.insertTextIntoLineComposer(sanitized);
                        keyDockController.focusAndShowSoftKeyboard();
                    });
            TerminalUiKit.addTopMarginView(card, stageInComposerBtn, dp(8));
        }

        TextView cancelBtn =
                TerminalUiKit.createActionPillButton(
                        activity, "Cancel", pal.bgCarbon, pal.textMuted, pal.border);
        cancelBtn.setOnClickListener(v -> previewDialog.dismiss());
        TerminalUiKit.addTopMarginView(card, cancelBtn, dp(8));

        previewDialog.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(previewDialog);
        host.showTrackedDialog(previewDialog);
    }

    void showMultiLineCopySheet(final int anchorPosition) {
        if (activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        String activeSid = host.activeSessionId();
        final TerminalSessionModel active =
                (wsClient != null && activeSid != null) ? wsClient.getSession(activeSid) : null;
        final List<StyledLine> snapshot =
                (active != null) ? active.buffer().snapshotLines(true) : Collections.emptyList();
        if (snapshot == null || snapshot.isEmpty()) {
            Toast.makeText(activity, "No terminal lines to copy", Toast.LENGTH_SHORT).show();
            return;
        }
        final int totalCount = snapshot.size();
        final int termCols =
                (active != null && active.buffer().cols() > 0) ? active.buffer().cols() : 80;

        int initialAnchor = anchorPosition;
        if (initialAnchor < 0 || initialAnchor >= totalCount) {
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

        final ThemePalette pal = host.currentPalette();
        final Dialog sheet = new Dialog(activity);
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(18));
        card.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border));

        LinearLayout header = new LinearLayout(activity);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView titleTv = new TextView(activity);
        titleTv.setText("COPY MULTIPLE LINES");
        titleTv.setTextColor(pal.textPrimary);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setLetterSpacing(0.05f);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        header.addView(
                titleTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        final TextView countBadge = new TextView(activity);
        countBadge.setTextColor(pal.accentCyan);
        countBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        countBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        countBadge.setPadding(dp(8), dp(3), dp(8), dp(3));
        countBadge.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        header.addView(
                countBadge,
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView closeBtn =
                TerminalUiKit.createTopBarIconButton(
                        activity, "✕", pal.textMuted, "Close multi-line copy");
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        closeBtn.setOnClickListener(v -> sheet.dismiss());
        header.addView(closeBtn, new LinearLayout.LayoutParams(dp(40), dp(40)));
        card.addView(header);

        TextView hintTv = new TextView(activity);
        hintTv.setText("Tap rows to expand/shrink range · long-press a row to re-anchor");
        hintTv.setTextColor(pal.textMuted);
        hintTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        TerminalUiKit.addTopMarginView(card, hintTv, dp(2));

        LinearLayout rangeControls = new LinearLayout(activity);
        rangeControls.setOrientation(LinearLayout.HORIZONTAL);
        rangeControls.setGravity(Gravity.CENTER_VERTICAL);

        TextView startMinus =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "▲", dp(36), "Expand start line up");
        final TextView rangeLabel = new TextView(activity);
        rangeLabel.setTextColor(pal.textPrimary);
        rangeLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rangeLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        rangeLabel.setGravity(Gravity.CENTER);
        rangeLabel.setPadding(dp(6), 0, dp(6), 0);
        TextView endPlus =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "▼", dp(36), "Expand end line down");
        TextView visibleBtn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "Visible", dp(62), "Select visible viewport lines");
        visibleBtn.setTextColor(pal.accentCyan);

        rangeControls.addView(startMinus);
        rangeControls.addView(
                rangeLabel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        rangeControls.addView(endPlus);
        LinearLayout.LayoutParams visLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        visLp.setMarginStart(dp(6));
        rangeControls.addView(visibleBtn, visLp);
        TerminalUiKit.addTopMarginView(card, rangeControls, dp(8));

        final ListView pickerList = new ListView(activity);
        pickerList.setDivider(new ColorDrawable(pal.divider));
        pickerList.setDividerHeight(Math.max(1, dp(1)));
        pickerList.setBackground(
                TerminalUiKit.roundedSurface(pal.terminalBg, dp(12), dp(1), pal.border));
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
                        if (convertView instanceof LinearLayout existing) {
                            row = existing;
                            checkTv = (TextView) row.getChildAt(0);
                            lineNumTv = (TextView) row.getChildAt(1);
                            lineTextTv = (TextView) row.getChildAt(2);
                        } else {
                            row = new LinearLayout(activity);
                            row.setOrientation(LinearLayout.HORIZONTAL);
                            row.setGravity(Gravity.CENTER_VERTICAL);
                            row.setPadding(dp(8), dp(6), dp(8), dp(6));
                            row.setMinimumHeight(dp(34));

                            checkTv = new TextView(activity);
                            checkTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
                            checkTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
                            checkTv.setPadding(0, 0, dp(6), 0);
                            row.addView(checkTv);

                            lineNumTv = new TextView(activity);
                            lineNumTv.setTypeface(Typeface.MONOSPACE);
                            lineNumTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
                            lineNumTv.setPadding(0, 0, dp(8), 0);
                            row.addView(lineNumTv);

                            lineTextTv = new TextView(activity);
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
                        String txt =
                                (sl != null && sl.plainText() != null)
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

        final TextView stripTogglePill = new TextView(activity);
        stripTogglePill.setTypeface(Typeface.DEFAULT_BOLD);
        stripTogglePill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        stripTogglePill.setPadding(dp(12), dp(9), dp(12), dp(9));
        stripTogglePill.setMinimumHeight(dp(42));
        stripTogglePill.setGravity(Gravity.CENTER_VERTICAL);
        TerminalUiKit.addTopMarginView(card, stripTogglePill, dp(10));

        final TextView previewHeaderTv = new TextView(activity);
        previewHeaderTv.setTextColor(pal.textMuted);
        previewHeaderTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        previewHeaderTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        TerminalUiKit.addTopMarginView(card, previewHeaderTv, dp(8));

        ScrollView previewScroll = new ScrollView(activity);
        previewScroll.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(10), dp(1), pal.border));
        final TextView previewTv = new TextView(activity);
        previewTv.setTextColor(pal.textPrimary);
        previewTv.setTypeface(Typeface.MONOSPACE);
        previewTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        previewTv.setPadding(dp(10), dp(8), dp(10), dp(8));
        previewScroll.addView(
                previewTv,
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams prevLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(72));
        prevLp.topMargin = dp(4);
        card.addView(previewScroll, prevLp);

        final Runnable refreshCopyUi =
                () -> {
                    int selCount = Math.max(1, range[1] - range[0] + 1);
                    countBadge.setText(selCount + (selCount == 1 ? " line" : " lines"));
                    rangeLabel.setText(
                            "Lines "
                                    + (range[0] + 1)
                                    + " – "
                                    + (range[1] + 1)
                                    + " / "
                                    + totalCount);
                    boolean strip = stripAllBreaks[0];
                    stripTogglePill.setText(
                            strip
                                    ? "☑  Strip all line breaks (join unbroken)"
                                    : "☐  Strip all line breaks (smart soft-unwrap only)");
                    stripTogglePill.setTextColor(strip ? pal.accentCyan : pal.textPrimary);
                    stripTogglePill.setBackground(
                            TerminalUiKit.roundedSurface(
                                    strip ? pal.deepIonTint : pal.bgElevated,
                                    dp(12),
                                    dp(1),
                                    strip ? pal.accentCyan : pal.border));

                    TerminalLineCopyHelper.CopyMode mode =
                            strip
                                    ? TerminalLineCopyHelper.CopyMode.STRIP_ALL_BREAKS
                                    : TerminalLineCopyHelper.CopyMode.UNBROKEN_SMART;
                    String joined =
                            TerminalLineCopyHelper.joinLines(
                                    snapshot, range[0], range[1], termCols, mode);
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

        pickerList.setOnItemClickListener(
                (parent, view, pos, id) -> {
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

        pickerList.setOnItemLongClickListener(
                (parent, view, pos, id) -> {
                    if (view != null) {
                        view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                    }
                    range[0] = pos;
                    range[1] = pos;
                    refreshCopyUi.run();
                    return true;
                });

        startMinus.setOnClickListener(
                v -> {
                    if (range[0] > 0) {
                        range[0]--;
                        refreshCopyUi.run();
                        pickerList.smoothScrollToPosition(range[0]);
                    }
                });
        endPlus.setOnClickListener(
                v -> {
                    if (range[1] + 1 < totalCount) {
                        range[1]++;
                        refreshCopyUi.run();
                        pickerList.smoothScrollToPosition(range[1]);
                    }
                });
        visibleBtn.setOnClickListener(
                v -> {
                    ListView lv = viewportController.terminalListView();
                    if (lv != null) {
                        int first =
                                Math.max(0, Math.min(totalCount - 1, lv.getFirstVisiblePosition()));
                        int last =
                                Math.max(
                                        first,
                                        Math.min(totalCount - 1, lv.getLastVisiblePosition()));
                        range[0] = first;
                        range[1] = last;
                        refreshCopyUi.run();
                        pickerList.setSelection(range[0]);
                    }
                });
        stripTogglePill.setOnClickListener(
                v -> {
                    stripAllBreaks[0] = !stripAllBreaks[0];
                    refreshCopyUi.run();
                });

        LinearLayout actionsRow = new LinearLayout(activity);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        actionsRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView copyUnbrokenBtn = new TextView(activity);
        copyUnbrokenBtn.setText("📋 Copy Unbroken");
        copyUnbrokenBtn.setTextColor(pal.jumpPillText);
        copyUnbrokenBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyUnbrokenBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        copyUnbrokenBtn.setGravity(Gravity.CENTER);
        copyUnbrokenBtn.setMinimumHeight(dp(46));
        copyUnbrokenBtn.setPadding(dp(12), dp(10), dp(12), dp(10));
        copyUnbrokenBtn.setBackground(
                TerminalUiKit.roundedSurface(pal.jumpPillFill, dp(14), dp(1), pal.accentCyan));
        copyUnbrokenBtn.setOnClickListener(
                v -> {
                    TerminalLineCopyHelper.CopyMode mode =
                            stripAllBreaks[0]
                                    ? TerminalLineCopyHelper.CopyMode.STRIP_ALL_BREAKS
                                    : TerminalLineCopyHelper.CopyMode.UNBROKEN_SMART;
                    String out =
                            TerminalLineCopyHelper.joinLines(
                                    snapshot, range[0], range[1], termCols, mode);
                    TerminalUiKit.copyToClipboard(activity, "Chaos Term Unbroken Copy", out);
                    sheet.dismiss();
                });

        TextView copyWithBreaksBtn = new TextView(activity);
        copyWithBreaksBtn.setText("With Line Breaks");
        copyWithBreaksBtn.setTextColor(pal.textPrimary);
        copyWithBreaksBtn.setTypeface(Typeface.DEFAULT_BOLD);
        copyWithBreaksBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        copyWithBreaksBtn.setGravity(Gravity.CENTER);
        copyWithBreaksBtn.setMinimumHeight(dp(46));
        copyWithBreaksBtn.setPadding(dp(10), dp(10), dp(10), dp(10));
        copyWithBreaksBtn.setBackground(
                TerminalUiKit.roundedSurface(pal.bgElevated, dp(14), dp(1), pal.border));
        copyWithBreaksBtn.setOnClickListener(
                v -> {
                    String out =
                            TerminalLineCopyHelper.joinLines(
                                    snapshot,
                                    range[0],
                                    range[1],
                                    termCols,
                                    TerminalLineCopyHelper.CopyMode.PRESERVE_LINE_BREAKS);
                    TerminalUiKit.copyToClipboard(activity, "Chaos Term Lines", out);
                    sheet.dismiss();
                });

        LinearLayout.LayoutParams unbrokenLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f);
        actionsRow.addView(copyUnbrokenBtn, unbrokenLp);
        LinearLayout.LayoutParams breaksLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f);
        breaksLp.setMarginStart(dp(8));
        actionsRow.addView(copyWithBreaksBtn, breaksLp);
        TerminalUiKit.addTopMarginView(card, actionsRow, dp(12));

        refreshCopyUi.run();
        pickerList.setSelection(Math.max(0, range[0] - 1));

        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        host.showTrackedDialog(sheet);
    }

    void showRenameChatDialog(final TerminalSessionModel session) {
        if (session == null || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        final ThemePalette pal = host.currentPalette();
        final String sessionId = session.sessionId();
        final String defaultTitle =
                VerticalTabDrawerView.stripRedundantUuidSuffix(session.displayTitle());
        final String currentCustom = SessionNameStore.getCustomName(activity, sessionId);
        final String initialText =
                (currentCustom != null && !currentCustom.isEmpty()) ? currentCustom : defaultTitle;

        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(6));

        TextView defaultMeta = new TextView(activity);
        defaultMeta.setText("Default: " + defaultTitle);
        defaultMeta.setTextColor(pal.textMuted);
        defaultMeta.setTypeface(Typeface.MONOSPACE);
        defaultMeta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        defaultMeta.setSingleLine(true);
        defaultMeta.setEllipsize(TextUtils.TruncateAt.END);
        box.addView(defaultMeta);

        final EditText nameInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Custom session name", initialText);
        nameInput.setSingleLine(true);
        nameInput.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        nameInput.setSelection(0, nameInput.getText().length());
        TerminalUiKit.addTopMarginView(box, nameInput, dp(10));

        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)
                        .setTitle("Rename Session")
                        .setView(box)
                        .setPositiveButton(
                                "Save",
                                (d, w) -> {
                                    String raw =
                                            nameInput.getText() != null
                                                    ? nameInput.getText().toString()
                                                    : "";
                                    String sanitized = SessionNameStore.sanitizeName(raw);
                                    if (sanitized == null || sanitized.equals(defaultTitle)) {
                                        SessionNameStore.clearCustomName(activity, sessionId);
                                        wsClient.sendSessionRename(sessionId, "");
                                        Toast.makeText(
                                                        activity,
                                                        "Session name reset to default",
                                                        Toast.LENGTH_SHORT)
                                                .show();
                                    } else {
                                        SessionNameStore.setCustomName(
                                                activity, sessionId, sanitized);
                                        wsClient.sendSessionRename(sessionId, sanitized);
                                        Toast.makeText(
                                                        activity,
                                                        "Renamed session to \"" + sanitized + "\"",
                                                        Toast.LENGTH_SHORT)
                                                .show();
                                    }
                                    host.onSessionTitleChanged();
                                    if (watchController != null
                                            && watchController.isBackgroundWatchActive()) {
                                        watchController.updateWatchFgsStatus(
                                                watchController.countWorkingSessions(),
                                                watchController.isWatchPinned());
                                    }
                                })
                        .setNeutralButton(
                                "Reset to Default",
                                (d, w) -> {
                                    SessionNameStore.clearCustomName(activity, sessionId);
                                    wsClient.sendSessionRename(sessionId, "");
                                    host.onSessionTitleChanged();
                                    if (watchController != null
                                            && watchController.isBackgroundWatchActive()) {
                                        watchController.updateWatchFgsStatus(
                                                watchController.countWorkingSessions(),
                                                watchController.isWatchPinned());
                                    }
                                    Toast.makeText(
                                                    activity,
                                                    "Session name reset to \""
                                                            + defaultTitle
                                                            + "\"",
                                                    Toast.LENGTH_SHORT)
                                            .show();
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        host.showTrackedDialog(dialog);
    }

    void showCustomNewTerminalDialog() {
        ThemePalette pal = host.currentPalette();
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20), dp(12), dp(20), dp(8));

        final EditText titleInput =
                TerminalUiKit.createStyledEditText(
                        activity,
                        pal,
                        "Session title",
                        "term-" + (wsClient.snapshotSessions().size() + 1));
        final EditText cwdInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Working directory", "~/projects");
        final EditText shellInput =
                TerminalUiKit.createStyledEditText(
                        activity, pal, "Shell executable", "/bin/bash");
        final EditText modeInput =
                TerminalUiKit.createStyledEditText(
                        activity,
                        pal,
                        "Mode (headed or headless)",
                        host.isHeadedSpawnMode() ? "headed" : "headless");

        form.addView(titleInput);
        TerminalUiKit.addTopMarginView(form, cwdInput, dp(8));
        TerminalUiKit.addTopMarginView(form, shellInput, dp(8));
        TerminalUiKit.addTopMarginView(form, modeInput, dp(8));

        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)
                        .setTitle("Spawn Custom Chaos Session")
                        .setView(form)
                        .setPositiveButton(
                                "Spawn",
                                (d, which) -> {
                                    String modeRaw =
                                            modeInput
                                                    .getText()
                                                    .toString()
                                                    .trim()
                                                    .toLowerCase(Locale.ROOT);
                                    boolean spawnHeaded = !modeRaw.startsWith("headless");
                                    int spawnCols =
                                            viewportController.isViewportMeasured()
                                                    ? viewportController.basePhoneCols()
                                                    : 80;
                                    int spawnRows =
                                            viewportController.isViewportMeasured()
                                                    ? viewportController.basePhoneRows()
                                                    : 24;
                                    wsClient.startSession(
                                            titleInput.getText().toString().trim(),
                                            cwdInput.getText().toString().trim(),
                                            shellInput.getText().toString().trim(),
                                            "tmux",
                                            spawnHeaded,
                                            spawnCols,
                                            spawnRows);
                                    host.closeDrawerIfOverlay();
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        host.showTrackedDialog(dialog);
    }

    void showStopSessionDialog(final TerminalSessionModel session) {
        if (session == null) {
            return;
        }
        final String sid = session.sessionId();
        if (!session.running()) {
            keyDockController.cancelPendingSessionWireTasks(sid);
            wsClient.removeExitedSessionLocal(sid);
            host.persistWorkspaceSnapshotNow();
            return;
        }
        AlertDialog dialog =
                TerminalUiKit.newThemedAlertDialogBuilder(activity, host.currentPalette())
                        .setTitle("Stop " + session.title() + "?")
                        .setMessage(
                                "Session is currently running on workstation ("
                                        + session.backend()
                                        + " • "
                                        + session.cwd()
                                        + ").")
                        .setPositiveButton(
                                "Kill Terminal",
                                (d, w) -> {
                                    keyDockController.cancelPendingSessionWireTasks(sid);
                                    wsClient.stopSession(sid, true);
                                })
                        .setNeutralButton(
                                "Detach Only",
                                (d, w) -> {
                                    keyDockController.cancelPendingSessionWireTasks(sid);
                                    wsClient.stopSession(sid, false);
                                })
                        .setNegativeButton("Cancel", null)
                        .create();
        host.showTrackedDialog(dialog);
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
