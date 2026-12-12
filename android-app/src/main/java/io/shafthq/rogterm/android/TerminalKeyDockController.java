package io.shafthq.rogterm.android;

import android.app.Activity;
import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.text.Editable;
import android.text.InputType;
import android.text.Selection;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.ActionMode;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.view.WindowInsetsController;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.rogterm.core.ModifierStateMachine;
import io.shafthq.rogterm.core.TerminalKeyEncoder;
import io.shafthq.rogterm.core.TerminalKeyEncoder.SpecialKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Two-Zone Chained Modifier Remote Key Dock, 23-key {@code Fn} tray, {@code ⚡ Raw}/{@code ⏎ Line}
 * composer, hardware/IME key encoder, command history, and per-session monotonic FIFO wire
 * scheduler controller.
 */
final class TerminalKeyDockController {

    interface HostCallbacks {
        ThemePalette currentPalette();

        String activeSessionId();

        boolean recalculateViewportOnUserInput();

        void jumpToBottomDeterministically();

        void onQuickNewTerminal();

        void onPasteToTerminalRequested(String pasteText);
    }

    private static final int MAX_COMMAND_HISTORY = 100;
    static final int MAX_COMMAND_HISTORY_ENTRY_CHARS = 8_192;
    static final int MAX_COMMAND_ECHO_SUMMARY_CHARS = 160;
    private static final long COMMAND_ECHO_AUTO_FADE_MS = 2_500L;
    private static final long KEY_REPEAT_INITIAL_DELAY_MS = 400L;
    private static final long KEY_REPEAT_INTERVAL_MS = 55L;
    static final long SIGWINCH_SETTLE_DELAY_MS = 70L;
    static final long LINE_SUBMIT_CR_DELAY_MS = 45L;

    private static final String STATE_RAW_INPUT_MODE = "rogterm_state_raw_input_mode";
    private static final String STATE_FN_TRAY_EXPANDED = "rogterm_state_fn_tray_expanded";
    private static final String STATE_COMPOSER_DRAFT = "rogterm_state_composer_draft";

    private final Activity activity;
    private final MtlsWsClient wsClient;
    private final Handler mainHandler;
    private final HostCallbacks host;

    private final ModifierStateMachine modMachine =
            new ModifierStateMachine(SystemClock::uptimeMillis);

    // ADV2-KEY-02: Per-session monotonic FIFO wire scheduler + instant Ctrl+C abort queue
    private final Map<String, Long> nextWireSendUptimeBySession = new HashMap<>();
    private final Map<String, List<Runnable>> pendingWireTasksBySession = new HashMap<>();

    private final List<String> commandHistory = new ArrayList<>();
    private int historyCursor = -1;

    private boolean rawInputMode = false;
    private boolean fnTrayExpanded = false;
    private boolean imeVisible = false;
    private boolean lastImeSuppressCompose = false;
    private boolean suppressRawWatcher = false;

    private Runnable activeRepeatRunnable = null;
    private View activeRepeatView = null;
    private int consumedDownKeyCode = KeyEvent.KEYCODE_UNKNOWN;
    private boolean keyDownStartedWithLineDraft = false;

    private LinearLayout composerDockLayout;
    private View composerDockTopBorder;
    private HorizontalScrollView primaryKeyStripScroll;
    private LinearLayout primaryKeyStripRow;
    private HorizontalScrollView specialKeysTrayScroll;
    private final List<View> trayVerticalDividers = new ArrayList<>(2);
    private ImageView backspaceIconKeyBtn;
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
    private TextView rawLiveStatusView;
    private TextView rawKbChip;
    private TextView rawPasteChip;
    private TextView rawEnterChip;

    private LinearLayout armedChordHudRow;
    private TextView armedChordHudLabel;
    private TextView armedChordSummonImeBtn;
    private TextView armedChordClearBtn;
    private TextView lastCommandEchoChip;
    private final Runnable hideEchoChipRunnable = this::fadeOutCommandEchoChip;

    TerminalKeyDockController(
            Activity activity,
            MtlsWsClient wsClient,
            Handler mainHandler,
            HostCallbacks host) {
        this.activity = activity;
        this.wsClient = wsClient;
        this.mainHandler = mainHandler;
        this.host = host;
        this.modMachine.setListener(this::onModifiersStateChanged);
    }

    boolean isRawInputMode() {
        return rawInputMode;
    }

    RawTerminalEditText commandEditText() {
        return commandEditText;
    }

    TextView lastCommandEchoChip() {
        return lastCommandEchoChip;
    }

    LinearLayout armedChordHudRow() {
        return armedChordHudRow;
    }

    void clearLatchedModifiersOnly() {
        modMachine.clearLatchedOnly();
    }

    void clearAllModifiers() {
        modMachine.clearAll();
    }

    void onStopCleanup() {
        cancelActiveKeyRepeat();
        keyDownStartedWithLineDraft = false;
        modMachine.clearAll();
    }

    void onDestroyCleanup() {
        clearAllPendingSessionWireTasks();
        cancelActiveKeyRepeat();
        if (lastCommandEchoChip != null) {
            lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        }
    }

    void saveInstanceState(Bundle outState) {
        if (outState == null) {
            return;
        }
        outState.putBoolean(STATE_RAW_INPUT_MODE, rawInputMode);
        outState.putBoolean(STATE_FN_TRAY_EXPANDED, fnTrayExpanded);
        if (!rawInputMode && commandEditText != null && commandEditText.getText() != null) {
            String draft = commandEditText.getText().toString();
            if (!draft.isEmpty() && draft.length() <= MAX_COMMAND_HISTORY_ENTRY_CHARS) {
                outState.putString(STATE_COMPOSER_DRAFT, draft);
            }
        }
    }

    void restoreInstanceState(Bundle savedInstanceState, boolean defaultRawMode) {
        boolean targetRaw = defaultRawMode;
        boolean targetFn = false;
        String savedDraft = null;
        if (savedInstanceState != null) {
            targetRaw = savedInstanceState.getBoolean(STATE_RAW_INPUT_MODE, defaultRawMode);
            targetFn = savedInstanceState.getBoolean(STATE_FN_TRAY_EXPANDED, false);
            savedDraft = savedInstanceState.getString(STATE_COMPOSER_DRAFT, null);
        }
        setRawInputMode(targetRaw);
        setFnTrayExpanded(targetFn);
        if (!targetRaw && savedDraft != null && !savedDraft.isEmpty() && commandEditText != null) {
            commandEditText.setText(savedDraft);
            commandEditText.setSelection(savedDraft.length());
        }
    }

    LinearLayout buildArmedChordHudOverlay() {
        ThemePalette pal = host.currentPalette();
        armedChordHudRow = new LinearLayout(activity);
        armedChordHudRow.setOrientation(LinearLayout.HORIZONTAL);
        armedChordHudRow.setGravity(Gravity.CENTER_VERTICAL);
        armedChordHudRow.setPadding(dp(10), dp(2), dp(6), dp(2));
        armedChordHudRow.setElevation(dp(8));
        armedChordHudRow.setBackground(
                TerminalUiKit.roundedSurface(pal.deepIonTint, dp(12), dp(1), pal.accentCyan));
        armedChordHudRow.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        armedChordHudRow.setVisibility(View.GONE);

        armedChordHudLabel = new TextView(activity);
        armedChordHudLabel.setTextColor(pal.accentCyan);
        armedChordHudLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        armedChordHudLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        armedChordHudLabel.setSingleLine(true);
        armedChordHudLabel.setEllipsize(TextUtils.TruncateAt.END);
        armedChordHudRow.addView(
                armedChordHudLabel,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        armedChordSummonImeBtn = new TextView(activity);
        armedChordSummonImeBtn.setText("⌨ Keys");
        armedChordSummonImeBtn.setTextColor(pal.accentCyan);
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
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(10), dp(1), pal.accentCyan));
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

        armedChordClearBtn = new TextView(activity);
        armedChordClearBtn.setText("✕ Clear");
        armedChordClearBtn.setTextColor(pal.textPrimary);
        armedChordClearBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        armedChordClearBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        armedChordClearBtn.setGravity(Gravity.CENTER);
        armedChordClearBtn.setSingleLine(true);
        armedChordClearBtn.setMinWidth(dp(64));
        armedChordClearBtn.setMinimumWidth(dp(64));
        armedChordClearBtn.setMinHeight(dp(48));
        armedChordClearBtn.setMinimumHeight(dp(48));
        armedChordClearBtn.setPadding(dp(10), dp(4), dp(10), dp(4));
        armedChordClearBtn.setContentDescription("Clear all armed modifiers");
        armedChordClearBtn.setOnClickListener(v -> modMachine.clearAll());
        armedChordHudRow.addView(armedChordClearBtn);

        return armedChordHudRow;
    }

    TextView buildLastCommandEchoChipOverlay() {
        ThemePalette pal = host.currentPalette();
        lastCommandEchoChip = new TextView(activity);
        lastCommandEchoChip.setTextColor(pal.accentCyan);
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
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(12), dp(1), pal.border));
        lastCommandEchoChip.setContentDescription("Last sent command. Tap to dismiss");
        lastCommandEchoChip.setVisibility(View.GONE);
        lastCommandEchoChip.setOnClickListener(v -> dismissCommandEchoChipImmediate());
        return lastCommandEchoChip;
    }

    View buildComposerDock() {
        ThemePalette pal = host.currentPalette();
        composerDockLayout = new LinearLayout(activity);
        composerDockLayout.setOrientation(LinearLayout.VERTICAL);
        composerDockLayout.setBackgroundColor(pal.bgCarbon);
        composerDockLayout.setPadding(dp(8), dp(2), dp(8), dp(8));

        composerDockTopBorder = new View(activity);
        composerDockTopBorder.setBackgroundColor(pal.divider);
        composerDockLayout.addView(
                composerDockTopBorder,
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        specialKeysTrayScroll = buildSpecialKeysTray();
        composerDockLayout.addView(specialKeysTrayScroll);

        composerDockLayout.addView(buildPrimaryRemoteKeyStrip());

        chatBubbleContainer = new LinearLayout(activity);
        chatBubbleContainer.setOrientation(LinearLayout.HORIZONTAL);
        chatBubbleContainer.setBaselineAligned(false);
        chatBubbleContainer.setGravity(Gravity.CENTER_VERTICAL);
        chatBubbleContainer.setPadding(dp(6), dp(3), dp(6), dp(3));
        chatBubbleBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(24), dp(1), pal.border);
        chatBubbleContainer.setBackground(chatBubbleBg);

        inputModeToggleChip = new TextView(activity);
        inputModeToggleChip.setText("⏎ Line");
        inputModeToggleChip.setTextColor(pal.textPrimary);
        inputModeToggleChip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        inputModeToggleChip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        inputModeToggleChip.setGravity(Gravity.CENTER);
        inputModeToggleChip.setSingleLine(true);
        inputModeToggleChip.setMinHeight(dp(48));
        inputModeToggleChip.setMinimumHeight(dp(48));
        inputModeToggleChip.setMinWidth(dp(68));
        inputModeToggleChip.setMinimumWidth(dp(68));
        inputModeToggleChip.setPadding(dp(10), 0, dp(10), 0);
        inputModeToggleBg = TerminalUiKit.roundedSurface(pal.bgCarbon, dp(18), dp(1), pal.border);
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
                        activity,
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
                                host.onPasteToTerminalRequested(pasteText);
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
        commandEditText.setHintTextColor(pal.textMuted);
        commandEditText.setTextColor(pal.textPrimary);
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

        commandEditText.setOnFocusChangeListener(
                (v, hasFocus) -> {
                    ThemePalette curPal = host.currentPalette();
                    chatBubbleBg.setStroke(
                            hasFocus ? Math.max(2, dp(2)) : dp(1),
                            hasFocus
                                    ? (rawInputMode ? curPal.accentCyan : curPal.accentBlue)
                                    : curPal.border);
                });

        commandEditText.setOnKeyListener(
                (v, keyCode, event) -> handleHardwareOrImeKeyEvent(event));

        commandEditText.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(
                            CharSequence s, int start, int count, int after) {}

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
                            host.onPasteToTerminalRequested(residual);
                        }
                    }
                });

        LinearLayout.LayoutParams cmdLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        cmdLp.gravity = Gravity.BOTTOM;
        chatBubbleContainer.addView(commandEditText, cmdLp);

        lineHistoryBtn = new TextView(activity);
        lineHistoryBtn.setText("↑");
        lineHistoryBtn.setTextColor(pal.textMuted);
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

        float density = activity.getResources().getDisplayMetrics().density;
        sendButton = new ImageView(activity);
        sendButton.setScaleType(ImageView.ScaleType.CENTER);
        sendButton.setMinimumWidth(dp(48));
        sendButton.setMinimumHeight(dp(48));
        sendButton.setClickable(true);
        sendButton.setFocusable(true);
        sendButton.setContentDescription("Send command to Chaos terminal");
        GradientDrawable sendCircle = new GradientDrawable();
        sendCircle.setShape(GradientDrawable.OVAL);
        sendCircle.setSize(dp(44), dp(44));
        sendCircle.setColor(pal.accentBlue);
        sendCircle.setStroke(dp(1), pal.accentCyan);
        sendButton.setBackground(new InsetDrawable(sendCircle, dp(2)));
        sendButton.setImageDrawable(
                TerminalVectorIcons.createSendArrowDrawable(density, 0xFFFFFFFF));
        sendButton.setOnClickListener(v -> dispatchComposerCommand());

        LinearLayout.LayoutParams sendLp = new LinearLayout.LayoutParams(dp(48), dp(48));
        sendLp.gravity = Gravity.BOTTOM;
        sendLp.setMarginStart(dp(2));
        chatBubbleContainer.addView(sendButton, sendLp);

        rawModeControlsRow = new LinearLayout(activity);
        rawModeControlsRow.setOrientation(LinearLayout.HORIZONTAL);
        rawModeControlsRow.setGravity(Gravity.CENTER_VERTICAL);
        rawModeControlsRow.setVisibility(View.GONE);

        rawLiveStatusView = new TextView(activity);
        rawLiveStatusView.setText("• Live");
        rawLiveStatusView.setTextColor(pal.accentCyan);
        rawLiveStatusView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rawLiveStatusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        rawLiveStatusView.setSingleLine(true);
        rawLiveStatusView.setEllipsize(TextUtils.TruncateAt.END);
        rawLiveStatusView.setGravity(Gravity.CENTER_VERTICAL);
        rawLiveStatusView.setMinHeight(dp(48));
        rawLiveStatusView.setMinimumHeight(dp(48));
        rawLiveStatusView.setPadding(dp(8), 0, dp(4), 0);
        rawLiveStatusView.setContentDescription("Raw mode active, tap to focus soft keyboard");
        rawLiveStatusView.setOnClickListener(v -> focusAndShowSoftKeyboard());
        rawModeControlsRow.addView(
                rawLiveStatusView,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        rawKbChip = createCompactRawActionChip("⌨ Keyboard", "Toggle soft keyboard in raw mode");
        rawKbChip.setOnClickListener(v -> toggleSoftKeyboard());
        TerminalUiKit.addSpacedBarButton(rawModeControlsRow, rawKbChip);

        rawPasteChip = createCompactRawActionChip("📋 Paste", "Paste clipboard to terminal");
        rawPasteChip.setOnClickListener(
                v ->
                        host.onPasteToTerminalRequested(
                                TerminalUiKit.readPrimaryClipboardText(activity)));
        TerminalUiKit.addSpacedBarButton(rawModeControlsRow, rawPasteChip);

        rawEnterChip = createCompactRawActionChip("⏎ Enter", "Send Enter key to terminal");
        rawEnterChip.setTextColor(pal.accentCyan);
        rawEnterChip.setOnClickListener(
                v -> {
                    ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                    dispatchRawWireToPty(
                            TerminalKeyEncoder.encodeSpecialKey(
                                    SpecialKey.ENTER, chord, activeDecckm(), activeKittyFlags()));
                });
        rawModeControlsRow.addView(rawEnterChip);

        LinearLayout.LayoutParams rawRowLp =
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rawRowLp.gravity = Gravity.BOTTOM;
        chatBubbleContainer.addView(rawModeControlsRow, rawRowLp);

        composerDockLayout.addView(chatBubbleContainer);
        return composerDockLayout;
    }

    private LinearLayout buildPrimaryRemoteKeyStrip() {
        ThemePalette pal = host.currentPalette();
        LinearLayout strip = new LinearLayout(activity);
        strip.setOrientation(LinearLayout.HORIZONTAL);
        strip.setGravity(Gravity.CENTER_VERTICAL);
        strip.setMinimumHeight(dp(52));
        strip.setPadding(0, dp(2), 0, dp(4));

        imeToggleBtn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, "⌨", dp(48), "Show soft keyboard");
        imeToggleBtn.setOnClickListener(v -> toggleSoftKeyboard());
        LinearLayout.LayoutParams imeLp = new LinearLayout.LayoutParams(dp(48), dp(48));
        imeLp.setMarginEnd(dp(4));
        strip.addView(imeToggleBtn, imeLp);

        // Center Scrollable Primary Keys (expands to full-width flex row on >= 640dp desktop/landscape)
        primaryKeyStripScroll = new HorizontalScrollView(activity);
        primaryKeyStripScroll.setHorizontalScrollBarEnabled(false);
        primaryKeyStripScroll.setFillViewport(true);
        primaryKeyStripRow = new LinearLayout(activity);
        primaryKeyStripRow.setOrientation(LinearLayout.HORIZONTAL);
        primaryKeyStripRow.setGravity(Gravity.CENTER_VERTICAL);

        addSpecialKeyChip(primaryKeyStripRow, "Esc", dp(48), "Escape key", SpecialKey.ESCAPE, false);
        addSpecialKeyChip(primaryKeyStripRow, "Tab", dp(48), "Tab key", SpecialKey.TAB, false);

        ctrlModBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        ctrlModBtn =
                createModifierKeyButton(
                        "Ctrl", dp(54), ModifierStateMachine.Modifier.CTRL, ctrlModBg);
        TerminalUiKit.addSpacedBarButton(primaryKeyStripRow, ctrlModBtn);

        altModBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        altModBtn =
                createModifierKeyButton(
                        "Alt", dp(52), ModifierStateMachine.Modifier.ALT, altModBg);
        TerminalUiKit.addSpacedBarButton(primaryKeyStripRow, altModBtn);

        shiftModBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.modOffBorder);
        shiftModBtn =
                createModifierKeyButton(
                        "Shift", dp(58), ModifierStateMachine.Modifier.SHIFT, shiftModBg);
        TerminalUiKit.addSpacedBarButton(primaryKeyStripRow, shiftModBtn);

        addSpecialKeyChip(primaryKeyStripRow, "←", dp(48), "Left arrow", SpecialKey.LEFT, true);
        addSpecialKeyChip(primaryKeyStripRow, "↓", dp(48), "Down arrow", SpecialKey.DOWN, true);
        addSpecialKeyChip(primaryKeyStripRow, "↑", dp(48), "Up arrow", SpecialKey.UP, true);
        addSpecialKeyChip(primaryKeyStripRow, "→", dp(48), "Right arrow", SpecialKey.RIGHT, true);
        addSpecialKeyChip(primaryKeyStripRow, "⌫", dp(48), "Backspace", SpecialKey.BACKSPACE, true);

        primaryKeyStripScroll.addView(primaryKeyStripRow);
        strip.addView(
                primaryKeyStripScroll,
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        fnTrayToggleBtn =
                TerminalUiKit.createToolbarKeyButton(
                        activity,
                        pal,
                        "Fn •••",
                        dp(52),
                        "Special and function keys tray, Collapsed");
        TerminalUiKit.applyViewStateDescription(fnTrayToggleBtn, "Collapsed");
        fnTrayToggleBg = TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border);
        fnTrayToggleBtn.setBackground(fnTrayToggleBg);
        fnTrayToggleBtn.setOnClickListener(v -> setFnTrayExpanded(!fnTrayExpanded));
        LinearLayout.LayoutParams fnLp =
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
        fnLp.setMarginStart(dp(4));
        strip.addView(fnTrayToggleBtn, fnLp);

        return strip;
    }

    void updatePrimaryKeyStripFlexWeights(Configuration cfg) {
        if (primaryKeyStripRow == null) {
            return;
        }
        boolean wideFlex =
                cfg != null && cfg.screenWidthDp >= TerminalUiKit.WIDE_RAIL_BREAKPOINT_DP;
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
        HorizontalScrollView scroll = new HorizontalScrollView(activity);
        scroll.setHorizontalScrollBarEnabled(false);
        scroll.setVisibility(View.GONE);

        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(52));
        row.setPadding(0, dp(4), 0, dp(2));

        addSpecialKeyChip(row, "Ins", dp(48), "Insert key", SpecialKey.INSERT, false);
        addSpecialKeyChip(row, "Del", dp(48), "Delete key", SpecialKey.DELETE, true);
        addSpecialKeyChip(row, "Home", dp(52), "Home key", SpecialKey.HOME, false);
        addSpecialKeyChip(row, "End", dp(48), "End key", SpecialKey.END, false);
        addSpecialKeyChip(row, "PgUp", dp(52), "Page Up key", SpecialKey.PAGE_UP, false);
        addSpecialKeyChip(row, "PgDn", dp(52), "Page Down key", SpecialKey.PAGE_DOWN, false);

        addTrayVerticalDivider(row);

        addSymbolKeyChip(row, "␣", ' ', "Space key");
        addSymbolKeyChip(row, "/", '/', "Slash key");
        addSymbolKeyChip(row, "-", '-', "Hyphen key");
        addSymbolKeyChip(row, "|", '|', "Pipe key");
        addSymbolKeyChip(row, "~", '~', "Tilde key");

        addTrayVerticalDivider(row);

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
        View div = new View(activity);
        div.setBackgroundColor(host.currentPalette().border);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(1), dp(28));
        lp.setMargins(dp(4), 0, dp(8), 0);
        row.addView(div, lp);
        trayVerticalDividers.add(div);
    }

    private TextView createCompactRawActionChip(String label, String contentDesc) {
        ThemePalette pal = host.currentPalette();
        TextView btn = new TextView(activity);
        btn.setText(label);
        btn.setTextColor(pal.textPrimary);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        btn.setGravity(Gravity.CENTER);
        btn.setSingleLine(true);
        btn.setMinWidth(dp(48));
        btn.setMinimumWidth(dp(48));
        btn.setMinHeight(dp(48));
        btn.setMinimumHeight(dp(48));
        btn.setPadding(dp(10), dp(4), dp(10), dp(4));
        btn.setBackground(TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.border));
        btn.setContentDescription(contentDesc);
        return btn;
    }

    ModifierStateMachine.Chord consumeActiveModifierChord() {
        return modMachine.consumeForKeyDispatch();
    }

    void ensureEditorFocusedForModifierChord() {
        if (commandEditText != null && !commandEditText.hasFocus()) {
            commandEditText.requestFocus();
        }
    }

    private TextView createModifierKeyButton(
            final String baseName,
            int minWidthPx,
            final ModifierStateMachine.Modifier mod,
            GradientDrawable bg) {
        ThemePalette pal = host.currentPalette();
        final TextView btn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, pal, baseName, minWidthPx, baseName + " modifier, Off");
        btn.setBackground(bg);
        applyModifierAccessibilityState(btn, baseName, ModifierStateMachine.State.OFF);

        final boolean[] longPressConsumed = new boolean[] {false};
        final boolean[] gestureCancelled = new boolean[] {false};
        final boolean[] touchUpHandled = new boolean[] {false};
        final Runnable longPressLockTask =
                () -> {
                    if (gestureCancelled[0]) {
                        return;
                    }
                    longPressConsumed[0] = true;
                    ensureEditorFocusedForModifierChord();
                    modMachine.onLongPress(mod);
                    btn.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                };

        btn.setOnTouchListener(
                (v, event) -> {
                    int action = event.getActionMasked();
                    if (action == MotionEvent.ACTION_DOWN) {
                        longPressConsumed[0] = false;
                        gestureCancelled[0] = false;
                        touchUpHandled[0] = false;
                        v.postDelayed(
                                longPressLockTask,
                                ModifierStateMachine.LONG_PRESS_LOCK_THRESHOLD_MS);
                        return true;
                    } else if (action == MotionEvent.ACTION_MOVE) {
                        int slop = ViewConfiguration.get(activity).getScaledTouchSlop();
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

        btn.setOnClickListener(
                v -> {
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
        ThemePalette pal = host.currentPalette();
        final View btn;
        if (key == SpecialKey.BACKSPACE) {
            ImageView iconBtn =
                    TerminalUiKit.createToolbarIconKeyButton(
                            activity,
                            pal,
                            TerminalVectorIcons.createBackspaceDrawable(
                                    activity.getResources().getDisplayMetrics().density,
                                    pal.textPrimary),
                            minWidthPx,
                            contentDesc);
            this.backspaceIconKeyBtn = iconBtn;
            btn = iconBtn;
        } else {
            btn =
                    TerminalUiKit.createToolbarKeyButton(
                            activity, pal, label, minWidthPx, contentDesc);
        }

        if (!repeatable) {
            btn.setOnClickListener(
                    v -> {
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

            btn.setOnTouchListener(
                    (v, event) -> {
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
                            activeRepeatRunnable =
                                    new Runnable() {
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
                                                    v.getParent()
                                                            .requestDisallowInterceptTouchEvent(
                                                                    true);
                                                }
                                                tickChord = consumeActiveModifierChord();
                                            } else {
                                                tickChord = modMachine.peekChord();
                                            }
                                            v.performHapticFeedback(
                                                    HapticFeedbackConstants.CLOCK_TICK);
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
                                        ViewConfiguration.get(activity).getScaledTouchSlop();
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

            btn.setOnClickListener(
                    v -> {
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
        TerminalUiKit.addSpacedBarButton(row, btn);
    }

    private void addSymbolKeyChip(
            LinearLayout row, String label, final int codePoint, String contentDesc) {
        TextView btn =
                TerminalUiKit.createToolbarKeyButton(
                        activity, host.currentPalette(), label, dp(48), contentDesc);
        btn.setOnClickListener(
                v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    ModifierStateMachine.Chord chord = consumeActiveModifierChord();
                    dispatchRawWireToPty(
                            TerminalKeyEncoder.encodeCodePoint(
                                    codePoint, chord, activeKittyFlags()));
                });
        TerminalUiKit.addSpacedBarButton(row, btn);
    }

    void cancelActiveKeyRepeat() {
        if (activeRepeatView != null && activeRepeatRunnable != null) {
            activeRepeatView.removeCallbacks(activeRepeatRunnable);
        }
        activeRepeatRunnable = null;
        activeRepeatView = null;
    }

    void setFnTrayExpanded(boolean expanded) {
        this.fnTrayExpanded = expanded;
        ThemePalette pal = host.currentPalette();
        if (specialKeysTrayScroll != null) {
            specialKeysTrayScroll.setVisibility(expanded ? View.VISIBLE : View.GONE);
        }
        if (fnTrayToggleBtn != null && fnTrayToggleBg != null) {
            fnTrayToggleBtn.setText(expanded ? "Fn ▴" : "Fn •••");
            fnTrayToggleBtn.setTextColor(expanded ? pal.accentCyan : pal.textPrimary);
            fnTrayToggleBg.setColor(expanded ? pal.deepIonTint : pal.bgElevated);
            fnTrayToggleBg.setStroke(
                    expanded ? Math.max(2, dp(2)) : dp(1),
                    expanded ? pal.accentCyan : pal.border);
            String stateWord = expanded ? "Expanded" : "Collapsed";
            fnTrayToggleBtn.setContentDescription(
                    "Special and function keys tray, " + stateWord);
            TerminalUiKit.applyViewStateDescription(fnTrayToggleBtn, stateWord);
        }
    }

    void updateImeToggleUi(boolean visible) {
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
        ThemePalette pal = host.currentPalette();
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
        String stateDesc =
                switch (state) {
                    case OFF -> "Off";
                    case LATCHED -> "Latched for next key, double-tap or long-press to lock";
                    case LOCKED -> "Locked sticky, tap to turn off";
                };
        btn.setContentDescription(baseLabel + " modifier, " + stateDesc);
        TerminalUiKit.applyViewStateDescription(btn, stateDesc);
    }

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
            commandEditText.setInputType(targetInputType);
        } else {
            InputMethodManager imm =
                    (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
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

    boolean interceptActivityKeyEvent(
            KeyEvent event,
            ActionMode activeActionMode,
            View terminalListView,
            PredicateSuperKeyDispatch superDispatch) {
        int kc = event.getKeyCode();
        // ADV2-KEY-07: Let Esc dismiss active text-selection ActionMode instead of leaking to PTY
        if (activeActionMode != null && kc == KeyEvent.KEYCODE_ESCAPE) {
            if (superDispatch.dispatch(event)) {
                return true;
            }
            if (event.getAction() == KeyEvent.ACTION_UP) {
                activeActionMode.finish();
            }
            return true;
        }
        if (kc != KeyEvent.KEYCODE_BACK
                && kc != KeyEvent.KEYCODE_VOLUME_UP
                && kc != KeyEvent.KEYCODE_VOLUME_DOWN
                && kc != KeyEvent.KEYCODE_VOLUME_MUTE) {
            View focused = activity.getCurrentFocus();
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
        return false;
    }

    interface PredicateSuperKeyDispatch {
        boolean dispatch(KeyEvent event);
    }

    /**
     * Stage 3 of the 4-stage pipeline: unifies external hardware keyboard {@link KeyEvent} meta
     * state (including {@code Meta/Super}, {@code Caps Lock}, and locale KCM layouts) with
     * {@link ModifierStateMachine} across both {@code ⚡ Raw} and {@code ⏎ Line} modes.
     */
    boolean handleHardwareOrImeKeyEvent(KeyEvent event) {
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
                && (keyCode == KeyEvent.KEYCODE_DEL || keyCode == KeyEvent.KEYCODE_FORWARD_DEL)) {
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
                        TerminalKeyEncoder.encodeCodePoint(baseCp, effective, activeKittyFlags());
                consumedDownKeyCode = keyCode;
                dispatchRawWireToPty(wire);
                return true;
            }
        }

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

    boolean activeDecckm() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        return active != null && active.buffer().applicationCursorKeys();
    }

    boolean activeBracketedPaste() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        return shouldUseBracketedPasteForSession(active, false);
    }

    int activeKittyFlags() {
        TerminalSessionModel active =
                wsClient != null ? wsClient.getSession(host.activeSessionId()) : null;
        return active != null ? active.buffer().kittyKeyboardFlags() : 0;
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

    void toggleSoftKeyboard() {
        if (imeVisible) {
            hideSoftKeyboard();
        } else {
            focusAndShowSoftKeyboard();
        }
    }

    void focusAndShowSoftKeyboard() {
        if (commandEditText == null) {
            return;
        }
        Runnable summon =
                () -> {
                    if (activity.isFinishing()
                            || activity.isDestroyed()
                            || commandEditText == null) {
                        return;
                    }
                    commandEditText.requestFocus();
                    InputMethodManager imm =
                            (InputMethodManager)
                                    activity.getSystemService(Context.INPUT_METHOD_SERVICE);
                    if (imm != null) {
                        imm.showSoftInput(commandEditText, 0);
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        WindowInsetsController wic = commandEditText.getWindowInsetsController();
                        if (wic != null) {
                            wic.show(android.view.WindowInsets.Type.ime());
                        }
                    }
                };
        if (commandEditText.isLayoutRequested() || !commandEditText.isLaidOut()) {
            commandEditText.post(summon);
        } else {
            summon.run();
        }
    }

    void hideSoftKeyboard() {
        if (commandEditText == null) {
            return;
        }
        InputMethodManager imm =
                (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(commandEditText.getWindowToken(), 0);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController wic = commandEditText.getWindowInsetsController();
            if (wic != null) {
                wic.hide(android.view.WindowInsets.Type.ime());
            }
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

    void cancelPendingSessionWireTasks(String sid) {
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

    void clearAllPendingSessionWireTasks() {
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
    void enqueueOrderedSessionInput(
            final String sid,
            final String wire,
            long minDelayFromNowMs,
            boolean isInterrupt) {
        enqueueOrderedSessionInput(sid, wire, minDelayFromNowMs, 0L, isInterrupt);
    }

    void enqueueOrderedSessionInput(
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
            final Runnable task =
                    new Runnable() {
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

    void dispatchComposerCommand() {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            host.onQuickNewTerminal();
            return;
        }
        final String sid = activeSessionId;
        if (rawInputMode) {
            boolean sentResize = host.recalculateViewportOnUserInput();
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
            host.jumpToBottomDeterministically();
            return;
        }

        String rawText =
                commandEditText.getText() != null ? commandEditText.getText().toString() : "";
        rawText = rawText.replace("\r\n", "\n").replace('\r', '\n');
        while (rawText.endsWith("\n")) {
            rawText = rawText.substring(0, rawText.length() - 1);
        }

        if (rawText.isEmpty()) {
            boolean sentResize = host.recalculateViewportOnUserInput();
            commandEditText.setText("");
            enqueueOrderedSessionInput(
                    sid, "\r", sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L, false);
            host.jumpToBottomDeterministically();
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
        final boolean sentWireResize = host.recalculateViewportOnUserInput();
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        final boolean multiLineOrTabOrLarge =
                cleanText.indexOf('\n') >= 0
                        || cleanText.indexOf('\t') >= 0
                        || cleanText.length() > TerminalUiKit.LARGE_PASTE_CHAR_THRESHOLD;
        final boolean useBracketedSubmit =
                multiLineOrTabOrLarge && shouldUseBracketedPasteForSession(activeSession, true);
        final String wirePayload =
                useBracketedSubmit ? TerminalKeyEncoder.encodePaste(cleanText, true) : cleanText;
        host.jumpToBottomDeterministically();

        final int utf8Bytes = wirePayload.getBytes(StandardCharsets.UTF_8).length;
        final long submitCrDelayMs = computePostPayloadCrDelayMs(utf8Bytes);
        final long payloadDelayMs = sentWireResize ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        enqueueOrderedSessionInput(sid, wirePayload, payloadDelayMs, 0L, false);
        enqueueOrderedSessionInput(
                sid, "\r", payloadDelayMs + submitCrDelayMs, submitCrDelayMs, false);
    }

    void submitPasteAndEnterToPty(final String normalizedClip) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            host.onQuickNewTerminal();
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
            boolean sentResize = host.recalculateViewportOnUserInput();
            enqueueOrderedSessionInput(
                    sid, "\r", sentResize ? SIGWINCH_SETTLE_DELAY_MS : 0L, false);
            host.jumpToBottomDeterministically();
            return;
        }

        recordCommandHistoryIfBounded(cleanText);
        showSessionScopedCommandEcho(cleanText);

        final boolean sentWireResize = host.recalculateViewportOnUserInput();
        final TerminalSessionModel activeSession =
                wsClient != null ? wsClient.getSession(sid) : null;
        final boolean useBp = shouldUseBracketedPasteForSession(activeSession, true);
        final String wirePayload = TerminalKeyEncoder.encodePaste(cleanText, useBp);
        host.jumpToBottomDeterministically();

        final int utf8Bytes = wirePayload.getBytes(StandardCharsets.UTF_8).length;
        final long submitCrDelayMs = computePostPayloadCrDelayMs(utf8Bytes);
        final long payloadDelayMs = sentWireResize ? SIGWINCH_SETTLE_DELAY_MS : 0L;
        enqueueOrderedSessionInput(sid, wirePayload, payloadDelayMs, 0L, false);
        enqueueOrderedSessionInput(
                sid, "\r", payloadDelayMs + submitCrDelayMs, submitCrDelayMs, false);
    }

    void clearComposerDraftQuietlyIfPresent() {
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

    void insertTextIntoLineComposer(String text) {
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

    void recordCommandHistoryIfBounded(String cleanText) {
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

    void showSessionScopedCommandEcho(String commandText) {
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
                .withEndAction(
                        () -> {
                            lastCommandEchoChip.setVisibility(View.GONE);
                            lastCommandEchoChip.setAlpha(1f);
                        })
                .start();
    }

    void dismissCommandEchoChipImmediate() {
        if (lastCommandEchoChip == null) {
            return;
        }
        lastCommandEchoChip.removeCallbacks(hideEchoChipRunnable);
        lastCommandEchoChip.animate().cancel();
        lastCommandEchoChip.setAlpha(1f);
        lastCommandEchoChip.setVisibility(View.GONE);
    }

    void toggleRawInputMode() {
        setRawInputMode(!rawInputMode);
    }

    void setRawInputMode(boolean nextRaw) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        this.rawInputMode = nextRaw;
        this.keyDownStartedWithLineDraft = false;
        ThemePalette pal = host.currentPalette();
        if (commandEditText == null
                || inputModeToggleChip == null
                || inputModeToggleBg == null
                || chatBubbleBg == null) {
            return;
        }
        if (rawInputMode) {
            suppressRawWatcher = true;
            commandEditText.clearPreArmComposingWord();
            if (commandEditText.getText() != null) {
                BaseInputConnection.removeComposingSpans(commandEditText.getText());
                commandEditText.getText().clear();
            }
            suppressRawWatcher = false;

            inputModeToggleChip.setText("⚡ Raw");
            inputModeToggleChip.setTextColor(pal.accentCyan);
            inputModeToggleBg.setColor(pal.rawCyanTint);
            inputModeToggleBg.setStroke(Math.max(2, dp(2)), pal.accentCyan);
            inputModeToggleChip.setContentDescription(
                    "Input mode: Live Raw terminal streaming. Tap to switch to buffered Line mode");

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
                    commandEditText.hasFocus() ? pal.accentCyan : pal.border);
        } else {
            inputModeToggleChip.setText("⏎ Line");
            inputModeToggleChip.setTextColor(pal.textPrimary);
            inputModeToggleBg.setColor(pal.bgCarbon);
            inputModeToggleBg.setStroke(dp(1), pal.border);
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
                    commandEditText.hasFocus() ? pal.accentBlue : pal.border);
        }

        lastImeSuppressCompose = !(rawInputMode || modMachine.hasAnyActive());
        syncImeInputTypeForModeAndModifiers();
    }

    void dispatchRawWireToPty(final String wireSeq) {
        if (commandEditText != null) {
            commandEditText.resetVirtualComposingState();
        }
        if (wireSeq == null || wireSeq.isEmpty()) {
            return;
        }
        String activeSessionId = host.activeSessionId();
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            return;
        }
        final String sid = activeSessionId;
        boolean isInterrupt = isInterruptWireSequence(wireSeq);
        boolean sentResize = host.recalculateViewportOnUserInput();
        host.jumpToBottomDeterministically();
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

    void applyTheme(ThemePalette pal) {
        if (pal == null) {
            return;
        }
        if (composerDockLayout != null) {
            composerDockLayout.setBackgroundColor(pal.bgCarbon);
        }
        if (composerDockTopBorder != null) {
            composerDockTopBorder.setBackgroundColor(pal.divider);
        }
        restyleKeyButton(imeToggleBtn, pal);
        restyleKeyStripContainer(primaryKeyStripRow, pal);
        if (specialKeysTrayScroll != null && specialKeysTrayScroll.getChildCount() > 0) {
            restyleKeyStripContainer(specialKeysTrayScroll.getChildAt(0), pal);
        }
        for (View div : trayVerticalDividers) {
            div.setBackgroundColor(pal.border);
        }
        if (backspaceIconKeyBtn != null) {
            backspaceIconKeyBtn.setImageDrawable(
                    TerminalVectorIcons.createBackspaceDrawable(
                            activity.getResources().getDisplayMetrics().density,
                            pal.textPrimary));
            Drawable bg = backspaceIconKeyBtn.getBackground();
            if (bg instanceof GradientDrawable gd) {
                gd.setColor(pal.bgElevated);
                gd.setStroke(dp(1), pal.border);
            }
        }
        if (fnTrayToggleBtn != null && fnTrayToggleBg != null) {
            fnTrayToggleBtn.setTextColor(fnTrayExpanded ? pal.accentCyan : pal.textMuted);
            fnTrayToggleBg.setColor(fnTrayExpanded ? pal.deepIonTint : pal.bgElevated);
            fnTrayToggleBg.setStroke(dp(1), fnTrayExpanded ? pal.accentCyan : pal.border);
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
            float density = activity.getResources().getDisplayMetrics().density;
            GradientDrawable sendCircle = new GradientDrawable();
            sendCircle.setShape(GradientDrawable.OVAL);
            sendCircle.setSize(dp(44), dp(44));
            sendCircle.setColor(pal.accentBlue);
            sendCircle.setStroke(dp(1), pal.accentCyan);
            sendButton.setBackground(new InsetDrawable(sendCircle, dp(2)));
            sendButton.setImageDrawable(
                    TerminalVectorIcons.createSendArrowDrawable(density, 0xFFFFFFFF));
        }
        if (rawLiveStatusView != null) {
            rawLiveStatusView.setTextColor(pal.accentCyan);
        }
        restyleRawChip(rawKbChip, pal, pal.textPrimary);
        restyleRawChip(rawPasteChip, pal, pal.textPrimary);
        restyleRawChip(rawEnterChip, pal, pal.accentCyan);
        if (armedChordHudRow != null) {
            armedChordHudRow.setBackground(
                    TerminalUiKit.roundedSurface(pal.deepIonTint, dp(10), dp(1), pal.accentCyan));
        }
        if (armedChordHudLabel != null) {
            armedChordHudLabel.setTextColor(pal.accentCyan);
        }
        if (armedChordSummonImeBtn != null) {
            armedChordSummonImeBtn.setTextColor(pal.accentCyan);
            armedChordSummonImeBtn.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgCarbon, dp(10), dp(1), pal.accentCyan));
        }
        if (armedChordClearBtn != null) {
            armedChordClearBtn.setTextColor(pal.textPrimary);
        }
        if (lastCommandEchoChip != null) {
            lastCommandEchoChip.setTextColor(pal.textPrimary);
            lastCommandEchoChip.setBackground(
                    TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border));
        }
        onModifiersStateChanged(
                modMachine.stateOf(ModifierStateMachine.Modifier.CTRL),
                modMachine.stateOf(ModifierStateMachine.Modifier.ALT),
                modMachine.stateOf(ModifierStateMachine.Modifier.SHIFT));
    }

    private void restyleRawChip(TextView chip, ThemePalette pal, int fg) {
        if (chip == null) {
            return;
        }
        chip.setTextColor(fg);
        chip.setBackground(
                TerminalUiKit.roundedSurface(pal.bgCarbon, dp(16), dp(1), pal.border));
    }

    private void restyleKeyButton(TextView tv, ThemePalette pal) {
        if (tv == null) {
            return;
        }
        tv.setTextColor(pal.textPrimary);
        Drawable bg = tv.getBackground();
        if (bg instanceof GradientDrawable gd) {
            gd.setColor(pal.bgElevated);
            gd.setStroke(dp(1), pal.border);
        }
    }

    private void restyleKeyStripContainer(View view, ThemePalette pal) {
        if (!(view instanceof ViewGroup group)) {
            return;
        }
        for (int i = 0; i < group.getChildCount(); i++) {
            View child = group.getChildAt(i);
            if (child == ctrlModBtn
                    || child == altModBtn
                    || child == shiftModBtn
                    || child == fnTrayToggleBtn
                    || child == backspaceIconKeyBtn) {
                continue;
            }
            if (child instanceof TextView tv) {
                restyleKeyButton(tv, pal);
            } else if (child instanceof ViewGroup nested) {
                restyleKeyStripContainer(nested, pal);
            }
        }
    }

    private int dp(int value) {
        return TerminalUiKit.dp(activity, value);
    }
}
