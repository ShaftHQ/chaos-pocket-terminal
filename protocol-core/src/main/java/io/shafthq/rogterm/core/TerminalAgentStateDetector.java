package io.shafthq.rogterm.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-config terminal session & AI CLI agent ({@code agy}, {@code claude}, {@code codex}) activity
 * state machine combining kernel {@code /proc} snapshots, a lightweight shadow {@link AnsiTerminalBuffer},
 * standalone {@code BEL} storm-debounced signals, and {@code OSC 9 / 99 / 777} notifications.
 */
public final class TerminalAgentStateDetector {

    public static final long SHELL_MIN_WORKING_DURATION_MS = 5_000L;
    public static final long AGENT_MIN_WORKING_DURATION_MS = 1_500L;
    public static final long NEEDS_INPUT_QUIESCENCE_MS = 600L;
    public static final long NEEDS_INPUT_BELL_FAST_QUIESCENCE_MS = 150L;
    public static final long TASK_FINISHED_QUIESCENCE_MS = 3_000L;
    public static final long TASK_FINISHED_FAST_QUIESCENCE_MS = 1_000L;
    public static final long AGENT_TURN_END_SETTLE_MS = 6_000L;
    public static final long USER_INPUT_ECHO_GUARD_MS = 250L;
    public static final long USER_INPUT_RESET_WINDOW_MS = 1_500L;
    public static final long BELL_COALESCE_WINDOW_MS = 2_000L;
    public static final int BELL_STORM_MAX_PER_SEC = 5;
    public static final int MAX_ALERT_PREVIEW_CHARS = 240;

    public static final long W2_SCREEN_CHROME_TTL_MS = 12_000L;
    public static final long RESIZE_REDRAW_GUARD_MS = 1_500L;
    public static final long BOOTSTRAP_SETTLE_GUARD_MS = 1_500L;
    public static final long TASK_FINISHED_COOLDOWN_MS = 8_000L;
    public static final long STREAMING_ONLY_MIN_WORKING_DURATION_MS = 3_500L;
    private static final long OSC_PROGRESS_TTL_MS = 30_000L;
    private static final long SPINNER_ANIM_TTL_MS = 3_000L;
    private static final long STREAMING_OUTPUT_ACTIVE_WINDOW_MS = 3_000L;
    private static final long USER_TYPING_QUIESCENCE_MS = 400L;
    private static final long BELL_STORM_SUPPRESS_MS = 3_000L;
    private static final long BRACKETED_PASTE_ECHO_GUARD_MS = 1_200L;
    private static final long BRACKETED_PASTE_STALE_TIMEOUT_MS = 15_000L;

    public enum AgentKind { NONE, AGY, CLAUDE, CODEX, OTHER_AGENT }

    public enum ActivityState { IDLE, WORKING, NEEDS_INPUT, TASK_FINISHED }

    public enum AlertKind { NEEDS_INPUT, TASK_FINISHED, SESSION_EXITED }

    public record ProcSnapshot(
            long rootPid,
            long foregroundPgid,
            String foregroundCommand,
            AgentKind agentKind,
            String agentCommand,
            int activeToolChildCount,
            String activeToolCommand,
            boolean manualAltTuiActive,
            long sampledAtMillis) {
        public ProcSnapshot {
            foregroundCommand = foregroundCommand == null ? "" : foregroundCommand;
            agentKind = agentKind == null ? AgentKind.NONE : agentKind;
            agentCommand = agentCommand == null ? "" : agentCommand;
            activeToolCommand = activeToolCommand == null ? "" : activeToolCommand;
        }

        public static ProcSnapshot empty(long nowMillis) {
            return new ProcSnapshot(0L, 0L, "", AgentKind.NONE, "", 0, "", false, nowMillis);
        }
    }

    public record AlertEmission(
            AlertKind alertKind,
            ActivityState state,
            String activeCommand,
            String message,
            long turnId,
            long timestampMs) {}

    public record StepEvaluation(
            ActivityState previousState,
            ActivityState currentState,
            AgentKind effectiveAgentKind,
            String activeCommand,
            boolean stateChanged,
            AlertEmission alert) {}

    private static final Pattern WORKING_VERB_PATTERN = Pattern.compile(
            "(?i)(?:^|\\s|[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒])"
                    + "(Thinking|Generating|Working|Analyzing|Searching|Reading|Writing|Editing|Updating|"
                    + "Running|Executing|Compiling|Building|Testing|Planning|Synthesizing|Reasoning|"
                    + "Pondering|Forging|Crunching|Cogitating|Brewing|Clauding|Compacting|"
                    + "Calling|Evaluating)"
                    + "(?:\\s*(?:\\.\\.\\.|…|\\([0-9]+[sm]))");

    private static final Pattern AGENT_ACTIVE_TURN_STATUS_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒]\\s*)?"
                    + "(?:Running(?:\\s+(?:tool|command|bash|shell|tests?|task))?|"
                    + "Thinking|Working|Executing|Calling|Planning|Reading|Writing|"
                    + "Searching|Generating|Evaluating|Analyzing|Compiling|Building|Testing)"
                    + "(?:\\s*(?:\\.\\.\\.|…|:|\\([0-9]+\\s*[sm]\\)|$))|"
                    + "\\bRunning\\s+tool\\b)");

    private static final Pattern BRAILLE_SPINNER_PATTERN = Pattern.compile(
            "[\\u2801-\\u28FF]");

    private static final Pattern ACTIVE_CTRL_C_HINT_PATTERN = Pattern.compile(
            "(?i)\\bctrl\\s*[+\\-]\\s*c\\b(?!\\s+to\\s+(?:exit|quit)\\b)");

    private static final Pattern STATIC_PROSE_BULLET_LINE = Pattern.compile(
            "^\\s*[●•]\\s+\\S+");

    private static final Pattern BOXED_PROMPT_TOP_BORDER_LINE = Pattern.compile(
            "^\\s*[╭┌┏][─━═\\-]{2,}[╮┐┓]\\s*$");

    private static final Pattern SPINNER_GLYPH_TOKEN_PATTERN = Pattern.compile(
            "(?:^|\\s)([\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒])\\s+\\S+");

    private static final Pattern SPINNER_COMPANION_PATTERN = Pattern.compile(
            "(?:\\.\\.\\.|…|\\([0-9]+\\s*[sm]\\))");

    private static final Pattern HARD_INTERRUPT_HINT_PATTERN = Pattern.compile(
            "(?i)(\\besc\\s+to\\s+(?:interrupt|stop|abort)\\b|\\bctrl[+\\-]c\\s+to\\s+(?:interrupt|stop|abort)\\b)");

    private static final Pattern SOFT_CANCEL_HINT_PATTERN = Pattern.compile(
            "(?i)\\b(?:esc|ctrl[+\\-]c)\\s+to\\s+cancel\\b");

    private static final Pattern ACTIVE_BACKGROUND_TASKS_PATTERN = Pattern.compile(
            "(?i)(?:\\b[1-9]\\d*\\s+task\\(s\\)|\\b[1-9]\\d*\\s+(?:background|running|active)\\s+tasks?\\b|"
                    + "\\b[1-9]\\d*\\s+tasks?\\s+(?:running|active)\\b)");

    private static final Pattern REMOTE_AGENT_CHROME_PATTERN = Pattern.compile(
            "(?i)(\\bClaude\\s+Code\\b|\\bOpenAI\\s+Codex\\b|\\bCodex\\s+CLI\\b|\\bAntigravity\\b|"
                    + "\\b(?:esc|ctrl\\s*[+\\-]\\s*c)\\s+to\\s+(?:interrupt|cancel)\\b|"
                    + "\\?\\s+for\\s+shortcuts\\b|(?:^|\\s)/(?:model|tasks)\\b|"
                    + "\\b[0-9]{1,3}%\\s+context\\s+left\\b|"
                    + "\\b(?:Gemini|Claude|GPT[-\\s]?[45o])\\b.*\\b(?:tokens?|context)\\b)");

    private static final Pattern OSC_NEEDS_INPUT_PATTERN = Pattern.compile(
            "(?i)\\b(allow|approve|approval|permission|confirm|input|waiting|proceed|"
                    + "password|passphrase|choice|select|question|action\\s+required|needs\\s+your)\\b");

    private static final Pattern OSC_TASK_FINISHED_PATTERN = Pattern.compile(
            "(?i)\\b(complete|completed|finished|done|ready|succeeded|failed|idle)\\b");

    private static final Pattern NI1_APPROVAL_QUESTION = Pattern.compile(
            "(?i)(?:\\b(?:Do you want to (?:proceed|make this edit|create|delete|run|execute|allow|modify)|"
                    + "Would you like to (?:proceed|run|apply)|"
                    + "How would you like to proceed\\?|"
                    + "Allow\\s+(?:once|always|for this session|tool|command|execution|access)\\b|"
                    + "Approve\\s+(?:this|command|tool|action|once|always|edit)\\b|"
                    + "Confirm\\s+(?:this|action|command|execution|deployment|changes?|delete|overwrite|proceed)\\b|"
                    + "Confirm\\?)|"
                    + "\\bApply\\s+this\\s+change\\?|\\bRun\\s+this\\s+command\\?)");

    private static final Pattern NI1_MENU_OPT1 = Pattern.compile(
            "^\\s*(?:(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*)?1[\\.\\)]\\s*(Yes|Allow|Approve|Proceed|Accept|Run)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern NI1_MENU_OPT2 = Pattern.compile(
            "^\\s*(?:(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*)?[23][\\.\\)]\\s*(No|Deny|Reject|Cancel|Skip|Don't\\s+allow)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern NI1_MENU_INTERMEDIATE_OPT = Pattern.compile(
            "^\\s*(?:(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*)?[1-4][\\.\\)]\\s+\\S+",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern MENU_FOCUS_MARKER_PREFIX = Pattern.compile(
            "^\\s*(?:[❯>›\\*]|\\[\\s*[xX\\*]\\s*\\])\\s*[1-9][\\.\\)]");

    private static final Pattern NI1_KEY_CHORD = Pattern.compile(
            "(?i)(\\[y\\]\\s*(?:yes|allow|approve)\\b.*\\[n\\]\\s*(?:no|deny|reject)\\b|"
                    + "\\(\\s*y\\s*/\\s*n(?:\\s*/\\s*[a-z]+)?\\s*\\)|"
                    + "\\bpress\\s+y\\s+to\\s+(?:approve|allow|confirm)\\b)");

    private static final Pattern NI2_HEADER = Pattern.compile(
            "(?i)^\\s*(?:Choose\\s+(?:one|an\\s+option)|Select\\s+(?:one|an\\s+option)|"
                    + "How\\s+would\\s+you\\s+like\\s+to\\s+proceed|"
                    + "Which\\s+option\\s+do\\s+you\\s+prefer|"
                    + "Please\\s+(?:choose|select|confirm)(?:\\s+[^:\\?]{1,40})?)[:\\?]?\\s*$");

    private static final Pattern NI2_OPTION_LINE = Pattern.compile(
            "^\\s*(?:[❯>›\\*\\-]|\\([ xX\\*]\\)|\\[[ xX\\*]\\])?\\s*(?:[1-9][\\.\\)]|\\([ xX\\*]\\)|\\[[ xX\\*]\\])\\s+\\S+");

    private static final Pattern NI3_YN_TAIL = Pattern.compile(
            "(?i)(\\[Y/n\\]|\\[y/N\\]|\\(y/n\\)|\\(Y/N\\)|\\[yes/no\\]|\\(yes/no\\))\\s*:?\\s*$");

    private static final Pattern NI3_AUTH_TAIL = Pattern.compile(
            "(?i)(\\[sudo\\]\\s*password\\s+for\\s+[^:]+:|(?:^|\\s)Password\\s*:|"
                    + "Enter\\s+passphrase(?:\\s+for\\s+(?:key\\s+)?[^:]+)?\\s*:|"
                    + "Enter\\s+PIN\\s*:|Verification\\s+code\\s*:)\\s*$");

    private static final Pattern NI3_SSH_TAIL = Pattern.compile(
            "(?i)Are you sure you want to continue connecting\\s*\\(yes/no(?:/\\[fingerprint\\])?\\)\\?\\s*$");

    private static final Pattern NI3_PAUSE_OVERWRITE_TAIL = Pattern.compile(
            "(?i)(?:Press\\s+(?:Enter|RETURN|any\\s+key)\\s+to\\s+continue|"
                    + "Overwrite\\s+.+\\?\\s*(?:\\[y/n[^\\]]*\\]|\\(y/n[^\\)]*\\))?)\\s*$");

    private static final Pattern SECRET_PROMPT_REDACT_PATTERN = Pattern.compile(
            "(?i)(\\[sudo\\]\\s*password\\s+for\\s+[^:]+:|(?:^|\\s)password\\s*:|"
                    + "enter\\s+passphrase(?:\\s+for\\s+(?:key\\s+)?[^:]+)?\\s*:|"
                    + "enter\\s+pin\\s*:|verification\\s+code\\s*:)");

    private static final Pattern BARE_IDLE_PROMPT_LINE = Pattern.compile(
            "(?i)^\\s*(?:[❯>›λ]|(?:\\([^\\n]{1,32}\\)\\s*)?(?:[\\w@.\\-]+[:~][^\\n]{0,120})?[$#%]"
                    + "|(?:[~./\\w\\-][^\\n]{0,120}\\s+)?[❯➜λ]"
                    + "|[❯>›λ]\\s*(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?"
                    + "|[❯>›λ]\\s*(?:Ask|Type|Message|Send|Enter)\\s+[^:\\n]{1,48}(?:\\.\\.\\.|…))\\s*$");

    private static final Pattern BOXED_IDLE_PROMPT_LINE = Pattern.compile(
            "(?i)^\\s*[│┃|]\\s*(?:[❯>›λ](?:\\s*(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?|"
                    + "\\s*(?:Ask|Type|Message|Send|Enter)\\s+[^:│┃|]{1,48}(?:\\.\\.\\.|…))?|"
                    + "(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)(?:\\s*(?:\\.\\.\\.|…))?)?\\s*[│┃|]\\s*$");

    private static final Pattern IDLE_AGENT_PLACEHOLDER_LINE = Pattern.compile(
            "(?i)^\\s*(?:[│┃|]\\s*)?(?:[❯>›λ]\\s*)?"
                    + "(?:Type\\s+your\\s+message|Ask\\s+anything|Ask\\s+a\\s+follow[\\-\\s]?up|"
                    + "Enter\\s+(?:a\\s+)?(?:prompt|message)|Send\\s+a\\s+message)"
                    + "(?:\\s*(?:\\.\\.\\.|…))?\\s*(?:[│┃|]\\s*)?$");

    private static final Pattern IDLE_SHORTCUTS_FOOTER_PATTERN = Pattern.compile(
            "(?i)\\?\\s+for\\s+shortcuts\\b");

    private static final Pattern TUI_DIVIDER_OR_BOX_BORDER_LINE = Pattern.compile(
            "^\\s*(?:[─━═\\-]{4,}|[╭┌┏╰└┗][─━═\\-]{2,}[╮┐┓╯┘┛])\\s*$");

    private static final Pattern TUI_PASSIVE_FOOTER_LINE = Pattern.compile(
            "(?i)(?:\\?\\s+for\\s+shortcuts\\b|\\b[0-9]{1,3}%\\s+context\\s+left\\b|^\\s*/model\\b|"
                    + "\\bshift\\+tab\\b|\\bctrl[+\\-][a-z]\\s+to\\s+(?:exit|quit|clear|toggle|open|show)\\b|"
                    + "(?:·|•)\\s*(?:/tasks\\b|[0-9]+(?:\\.[0-9]+)?[kKmM]?\\s*tokens?\\b|\\$[0-9]+\\.[0-9]+|"
                    + "(?:high|medium|low|auto)\\b))");

    private static final Pattern ONLY_CANCEL_HINTS_LINE = Pattern.compile(
            "(?i)^\\s*(?:\\(?\\b(?:esc|ctrl[+\\-]c)\\s+to\\s+cancel\\b\\)?|[·•|,/\\-\\s])+\\s*$");

    private static final Pattern TUI_SUB_ITEM_TREE_LINE = Pattern.compile(
            "^\\s*[⎿└├│]\\s+\\S+");

    private static final Pattern CLI_HELP_OPTION_LINE = Pattern.compile(
            "^\\s*(?:-[a-zA-Z0-9](?:,\\s*--[a-zA-Z0-9][a-zA-Z0-9\\-]*)?|--[a-zA-Z0-9][a-zA-Z0-9\\-]*)\\s{2,}\\S+");

    private static final Pattern INLINE_CODE_OR_DOUBLE_QUOTED_SPAN = Pattern.compile(
            "`[^`]*`|\"[^\"]*\"|'[^']*'");

    private static final Pattern ANSI_OSC_STRIP = Pattern.compile(
            "\\u001B\\][^\\u0007\\u001B]*(?:\\u0007|\\u001B\\\\)");
    private static final Pattern ANSI_CSI_STRIP = Pattern.compile(
            "\\u001B\\[[0-?]*[ -/]*[@-~]");
    private static final Pattern ANSI_ESC_STRIP = Pattern.compile(
            "\\u001B[@-Z\\\\-_]");

    private record ByteSample(long tsMs, int bytes) {}

    private final AnsiTerminalBuffer shadowBuffer;

    private ActivityState state = ActivityState.IDLE;
    private AgentKind stickyRemoteAgentKind = AgentKind.NONE;
    private String activeCommand = "";

    private long currentTurnId = 0L;
    private long lastFinishedAlertedTurnId = -1L;
    private long lastFinishedAlertAtMs = -1L;
    private long lastNeedsInputTurnId = -1L;
    private String lastAlertedPromptFingerprint = "";
    private boolean resumedWorkingSinceLastPrompt = false;

    private long turnStartedAtMs = -1L;
    private boolean turnSawExplicitWork = false;
    private boolean turnSawScreenExplicitWork = false;
    private boolean turnSawSubstantiveViewportChange = false;
    private long lastExplicitWorkAtMs = -1L;
    private long lastExplicitProcActiveAtMs = -1L;
    private boolean lastEvalProcActive = false;
    private boolean lastEvalScreenActive = false;
    private long explicitWorkEndedAtMs = -1L;
    private long lastNonEchoOutputInTurnAtMs = -1L;
    private long agentIdlePromptStableSinceMs = -1L;

    private long lastResizeAtMs = -1L;
    private boolean bootstrapped = false;
    private long bootstrappedAtMs = -1L;
    private boolean hasObservedLiveActivitySinceBootstrap = false;
    private String idleSubstantiveViewportFingerprint = "";

    private long lastOutputMillis = -1L;
    private long lastNonEchoOutputMillis = -1L;
    private long firstStreamingCandidateAtMs = -1L;
    private int streamingPrintableChars = 0;

    private long lastUserInputMillis = -1L;
    private boolean userInputSubmittedLine = false;
    private long lastCommandSubmitAtMs = -1L;
    private boolean inBracketedPaste = false;
    private int pasteSeqState = 0;
    private long lastPasteInputAtMs = -1L;

    private final ArrayDeque<Long> recentBellTimestamps = new ArrayDeque<>(16);
    private final ArrayDeque<ByteSample> recentByteSamples = new ArrayDeque<>(32);
    private int recentBytesIn1s = 0;
    private long bellStormSuppressedUntilMs = -1L;
    private long lastAcceptedBellMs = -1L;
    private boolean cleanBellPending = false;

    private long lastProcessedOscNotifSeq = 0L;
    private long lastProcessedOscProgressSeq = 0L;
    private int activeOscProgressState = 0;
    private long activeOscProgressUpdatedAtMs = -1L;
    private boolean oscProgressClearedFastTrack = false;

    private char lastSpinnerGlyph = 0;
    private long lastSpinnerChangeAtMs = -1L;

    private long cachedViewportRevision = -1L;
    private List<String> cachedViewportLines = List.of();
    private long cachedSubstantiveFpRevision = -1L;
    private String cachedSubstantiveFp = "";

    public TerminalAgentStateDetector(AnsiTerminalBuffer shadowBuffer) {
        this.shadowBuffer = Objects.requireNonNull(shadowBuffer, "shadowBuffer must not be null");
    }

    public synchronized void onPtyOutput(String utf8Text, long nowMillis) {
        if (utf8Text == null || utf8Text.isEmpty()) {
            return;
        }
        byte[] bytes = utf8Text.getBytes(StandardCharsets.UTF_8);
        onPtyOutput(bytes, 0, bytes.length, nowMillis);
    }

    public synchronized void onPtyOutput(byte[] rawChunk, long nowMillis) {
        if (rawChunk == null) {
            return;
        }
        onPtyOutput(rawChunk, 0, rawChunk.length, nowMillis);
    }

    public synchronized void onPtyOutput(byte[] rawChunk, int offset, int length, long nowMillis) {
        if (rawChunk == null || length <= 0) {
            return;
        }
        pruneSliding1sWindows(nowMillis);
        recentByteSamples.addLast(new ByteSample(nowMillis, length));
        recentBytesIn1s += length;

        long bellsBefore = shadowBuffer.standaloneBellCount();
        shadowBuffer.feedBytes(rawChunk, offset, length);
        long bellsAfter = shadowBuffer.standaloneBellCount();
        long bellDelta = Math.max(0L, bellsAfter - bellsBefore);

        if (bellDelta > 0L) {
            handleStandaloneBells(bellDelta, nowMillis);
        }

        AnsiTerminalBuffer.OscProgressState prog = shadowBuffer.latestOscProgressState();
        if (prog != null && prog.sequence() > lastProcessedOscProgressSeq) {
            lastProcessedOscProgressSeq = prog.sequence();
            int prevProgState = activeOscProgressState;
            activeOscProgressState = prog.state();
            activeOscProgressUpdatedAtMs = nowMillis;
            if (prog.state() == 0 && (prevProgState == 1 || prevProgState == 3)) {
                oscProgressClearedFastTrack = true;
            }
        }

        if (inBracketedPaste
                && lastPasteInputAtMs >= 0L
                && (nowMillis - lastPasteInputAtMs) > BRACKETED_PASTE_STALE_TIMEOUT_MS) {
            inBracketedPaste = false;
            pasteSeqState = 0;
        }
        int printableCount = countApproxPrintableBytes(rawChunk, offset, length);
        boolean pasteEchoActive = !userInputSubmittedLine
                && (inBracketedPaste
                        || (lastPasteInputAtMs >= 0L
                                && (nowMillis - lastPasteInputAtMs) >= 0L
                                && (nowMillis - lastPasteInputAtMs) <= BRACKETED_PASTE_ECHO_GUARD_MS));
        boolean isEcho = pasteEchoActive
                || (lastUserInputMillis >= 0L
                        && !userInputSubmittedLine
                        && (nowMillis - lastUserInputMillis) <= 150L);

        boolean inResizeRedrawGuard = state != ActivityState.WORKING
                && lastResizeAtMs >= 0L
                && (nowMillis - lastResizeAtMs) >= 0L
                && (nowMillis - lastResizeAtMs) <= RESIZE_REDRAW_GUARD_MS;
        boolean inBootstrapSettleGuard = state != ActivityState.WORKING
                && bootstrappedAtMs >= 0L
                && !hasObservedLiveActivitySinceBootstrap
                && (nowMillis - bootstrappedAtMs) >= 0L
                && (nowMillis - bootstrappedAtMs) <= BOOTSTRAP_SETTLE_GUARD_MS;
        boolean suppressRedrawOutput = inResizeRedrawGuard || inBootstrapSettleGuard;

        if (!suppressRedrawOutput && (printableCount > 0 || bellDelta > 0L || length >= 4)) {
            lastOutputMillis = nowMillis;
        }
        if (!suppressRedrawOutput && (printableCount > 0 || bellDelta > 0L)) {
            agentIdlePromptStableSinceMs = -1L;
        }

        if (!isEcho && !suppressRedrawOutput && printableCount > 0) {
            if (bootstrapped) {
                hasObservedLiveActivitySinceBootstrap = true;
            }
            if (lastNonEchoOutputMillis < 0L
                    || (nowMillis - lastNonEchoOutputMillis) >= STREAMING_OUTPUT_ACTIVE_WINDOW_MS) {
                firstStreamingCandidateAtMs = nowMillis;
                streamingPrintableChars = 0;
            }
            lastNonEchoOutputMillis = nowMillis;
            streamingPrintableChars += printableCount;
            if (state == ActivityState.WORKING) {
                lastNonEchoOutputInTurnAtMs = nowMillis;
            }
        }
    }

    private static boolean isSingleActionKey(int v) {
        return v == 'y' || v == 'Y' || v == 'n' || v == 'N' || (v >= '1' && v <= '9');
    }

    public synchronized void onUserInput(byte[] inputBytes, long nowMillis) {
        if (inputBytes == null || inputBytes.length == 0) {
            return;
        }
        if (inBracketedPaste
                && lastPasteInputAtMs >= 0L
                && (nowMillis - lastPasteInputAtMs) > BRACKETED_PASTE_STALE_TIMEOUT_MS) {
            inBracketedPaste = false;
            pasteSeqState = 0;
        }
        boolean wasInPasteAtStart = inBracketedPaste;
        boolean touchedBracketedPaste = inBracketedPaste;
        lastUserInputMillis = nowMillis;
        agentIdlePromptStableSinceMs = -1L;
        boolean hasCtrlC = false;
        boolean hasSubmittedNewline = false;

        for (byte b : inputBytes) {
            int v = b & 0xFF;
            switch (pasteSeqState) {
                case 1 -> pasteSeqState = (v == '[') ? 2 : (v == 0x1B ? 1 : 0);
                case 2 -> pasteSeqState = (v == '2') ? 3 : (v == 0x1B ? 1 : 0);
                case 3 -> pasteSeqState = (v == '0') ? 4 : (v == 0x1B ? 1 : 0);
                case 4 -> pasteSeqState = (v == '0') ? 50 : (v == '1' ? 51 : (v == 0x1B ? 1 : 0));
                case 50 -> {
                    if (v == '~') {
                        inBracketedPaste = true;
                        touchedBracketedPaste = true;
                        lastPasteInputAtMs = nowMillis;
                        pasteSeqState = 0;
                        continue;
                    }
                    pasteSeqState = (v == 0x1B) ? 1 : 0;
                }
                case 51 -> {
                    if (v == '~') {
                        inBracketedPaste = false;
                        touchedBracketedPaste = true;
                        lastPasteInputAtMs = nowMillis;
                        pasteSeqState = 0;
                        continue;
                    }
                    pasteSeqState = (v == 0x1B) ? 1 : 0;
                }
                default -> pasteSeqState = (v == 0x1B) ? 1 : 0;
            }

            if (v == 0x03) {
                hasCtrlC = true;
                inBracketedPaste = false;
                pasteSeqState = 0;
            } else if (!inBracketedPaste && (v == '\r' || v == '\n')) {
                hasSubmittedNewline = true;
            }
        }

        if (touchedBracketedPaste || inBracketedPaste) {
            lastPasteInputAtMs = nowMillis;
        }

        boolean hasEscOrActionChord = false;
        if (!wasInPasteAtStart && !touchedBracketedPaste && !inBracketedPaste) {
            int b0 = inputBytes[0] & 0xFF;
            if (inputBytes.length == 1) {
                hasEscOrActionChord = (b0 == 0x1B) || isSingleActionKey(b0);
            } else if (inputBytes.length == 2) {
                int b1 = inputBytes[1] & 0xFF;
                hasEscOrActionChord = isSingleActionKey(b0) && (b1 == '\r' || b1 == '\n');
            }
        }

        userInputSubmittedLine = hasSubmittedNewline;
        if (hasSubmittedNewline || hasEscOrActionChord) {
            hasObservedLiveActivitySinceBootstrap = true;
            lastFinishedAlertAtMs = -1L;
        }
        if (hasSubmittedNewline) {
            lastCommandSubmitAtMs = nowMillis;
            firstStreamingCandidateAtMs = -1L;
            streamingPrintableChars = 0;
        }

        if (state == ActivityState.TASK_FINISHED) {
            state = ActivityState.IDLE;
            cleanBellPending = false;
            oscProgressClearedFastTrack = false;
        } else if (state == ActivityState.NEEDS_INPUT) {
            if (hasCtrlC) {
                state = ActivityState.IDLE;
                cleanBellPending = false;
            } else if (hasSubmittedNewline || hasEscOrActionChord) {
                state = ActivityState.WORKING;
                resumedWorkingSinceLastPrompt = true;
                explicitWorkEndedAtMs = -1L;
                lastNonEchoOutputInTurnAtMs = nowMillis;
                cleanBellPending = false;
            }
        } else if (hasCtrlC && state == ActivityState.WORKING) {
            state = ActivityState.IDLE;
            cleanBellPending = false;
        }
    }

    public synchronized void seedHistoricalBootstrapBytes(byte[] rawBytes) {
        seedHistoricalBootstrapBytes(rawBytes, System.currentTimeMillis());
    }

    public synchronized void seedHistoricalBootstrapBytes(byte[] rawBytes, long nowMillis) {
        if (rawBytes == null || rawBytes.length == 0) {
            return;
        }
        shadowBuffer.feedBytes(rawBytes, 0, rawBytes.length);
        AnsiTerminalBuffer.OscProgressState prog = shadowBuffer.latestOscProgressState();
        if (prog != null) {
            lastProcessedOscProgressSeq = prog.sequence();
        }
        long latestOscSeq = shadowBuffer.latestOscNotificationSequence();
        if (latestOscSeq > lastProcessedOscNotifSeq) {
            lastProcessedOscNotifSeq = latestOscSeq;
        }
        bootstrapped = true;
        bootstrappedAtMs = nowMillis;
        hasObservedLiveActivitySinceBootstrap = false;
        firstStreamingCandidateAtMs = -1L;
        streamingPrintableChars = 0;
        cachedViewportRevision = -1L;
        List<String> nonEmpty = collectNonEmptyLines(getViewportPlainLines());
        idleSubstantiveViewportFingerprint = computeSubstantiveViewportFingerprint(nonEmpty);
        PromptMatch baselinePrompt = matchNeedsInputTail(nonEmpty);
        if (baselinePrompt != null) {
            lastAlertedPromptFingerprint = normalizePromptFingerprint(baselinePrompt.fingerprintSource);
            lastNeedsInputTurnId = currentTurnId;
        }
    }

    public synchronized boolean hasUnprocessedOscNotifications() {
        return shadowBuffer.latestOscNotificationSequence() > lastProcessedOscNotifSeq;
    }

    public synchronized void onResize(int cols, int rows) {
        onResize(cols, rows, System.currentTimeMillis());
    }

    public synchronized void onResize(int cols, int rows, long nowMillis) {
        shadowBuffer.resize(cols, rows);
        cachedViewportRevision = -1L;
        lastResizeAtMs = nowMillis;
        if (state != ActivityState.WORKING) {
            firstStreamingCandidateAtMs = -1L;
            streamingPrintableChars = 0;
        }
    }

    public synchronized StepEvaluation evaluate(ProcSnapshot procSnapshot, long nowMillis) {
        ProcSnapshot proc = procSnapshot == null ? ProcSnapshot.empty(nowMillis) : procSnapshot;
        ActivityState prevState = this.state;

        List<String> viewportLines = getViewportPlainLines();
        List<String> nonEmptyLines = collectNonEmptyLines(viewportLines);
        String latestTitle = shadowBuffer.latestTitle();
        boolean inAltScreen = shadowBuffer.isInAltScreen();

        if (!inAltScreen && proc.agentKind() != AgentKind.NONE) {
            stickyRemoteAgentKind = AgentKind.NONE;
        }

        AgentKind effectiveAgent = proc.agentKind();
        if (!proc.manualAltTuiActive() && effectiveAgent == AgentKind.NONE) {
            if (matchesRemoteAgentChrome(nonEmptyLines, latestTitle)) {
                stickyRemoteAgentKind = AgentKind.OTHER_AGENT;
                effectiveAgent = AgentKind.OTHER_AGENT;
            } else if (inAltScreen && stickyRemoteAgentKind != AgentKind.NONE) {
                effectiveAgent = stickyRemoteAgentKind;
            }
        }
        if (!inAltScreen && proc.agentKind() == AgentKind.NONE
                && !matchesRemoteAgentChrome(nonEmptyLines, latestTitle)) {
            stickyRemoteAgentKind = AgentKind.NONE;
        }

        this.activeCommand = resolveActiveCommandLabel(proc, effectiveAgent, latestTitle);

        // 1. Manual Full-Screen TUI Override (vim CLAUDE.md, htop, less, or claude -> nvim)
        if (proc.manualAltTuiActive() || (inAltScreen && effectiveAgent == AgentKind.NONE)) {
            this.state = ActivityState.IDLE;
            this.cleanBellPending = false;
            this.agentIdlePromptStableSinceMs = -1L;
            return new StepEvaluation(
                    prevState,
                    this.state,
                    effectiveAgent,
                    this.activeCommand,
                    prevState != this.state,
                    null);
        }

        // 2. Immediate OSC 9 / 99 / 777 Notification Queue Drain (0ms quiescence delay, FIFO across 16 slots)
        List<AnsiTerminalBuffer.OscNotification> pendingOscList =
                shadowBuffer.drainOscNotificationsAfter(lastProcessedOscNotifSeq);
        for (AnsiTerminalBuffer.OscNotification oscNotif : pendingOscList) {
            lastProcessedOscNotifSeq = oscNotif.sequence();
            String combinedOsc = (oscNotif.title() + " " + oscNotif.body()).trim();
            if (OSC_NEEDS_INPUT_PATTERN.matcher(combinedOsc).find()) {
                ensureTurnStarted(nowMillis);
                String preview = sanitizeAlertPreview(
                        oscNotif.body().isEmpty() ? combinedOsc : oscNotif.body());
                return transitionAndMaybeEmitNeedsInput(
                        prevState, effectiveAgent, preview, combinedOsc, nowMillis, true);
            }
            if (this.state == ActivityState.WORKING && OSC_TASK_FINISHED_PATTERN.matcher(combinedOsc).find()) {
                this.state = ActivityState.TASK_FINISHED;
                this.cleanBellPending = false;
                this.oscProgressClearedFastTrack = false;
                AlertEmission alert = null;
                if (currentTurnId > lastFinishedAlertedTurnId) {
                    lastFinishedAlertedTurnId = currentTurnId;
                    String preview = sanitizeAlertPreview(
                            oscNotif.body().isEmpty() ? combinedOsc : oscNotif.body());
                    if (preview.isEmpty()) {
                        preview = extractTaskFinishedPreview(nonEmptyLines);
                    }
                    alert = new AlertEmission(
                            AlertKind.TASK_FINISHED,
                            ActivityState.TASK_FINISHED,
                            this.activeCommand,
                            preview,
                            currentTurnId,
                            nowMillis);
                }
                return new StepEvaluation(
                        prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, alert);
            }
        }

        // 3. Evaluate Active Working Indicators (W1..W4 for Agent, S1..S2 for Shell)
        String currentSubstantiveFp = getCachedSubstantiveViewportFingerprint(nonEmptyLines);
        boolean settlingAttachOrResize =
                (bootstrapped && !hasObservedLiveActivitySinceBootstrap
                        && bootstrappedAtMs >= 0L && (nowMillis - bootstrappedAtMs) <= BOOTSTRAP_SETTLE_GUARD_MS)
                || (this.state != ActivityState.WORKING
                        && lastResizeAtMs >= 0L && (nowMillis - lastResizeAtMs) <= RESIZE_REDRAW_GUARD_MS);
        if (settlingAttachOrResize) {
            idleSubstantiveViewportFingerprint = currentSubstantiveFp;
        }
        boolean substantiveViewportChanged = !settlingAttachOrResize
                && !currentSubstantiveFp.equals(idleSubstantiveViewportFingerprint);

        W2Scan w2Raw = scanW2Chrome(nonEmptyLines, latestTitle, nowMillis);
        boolean agentKnownAlive = effectiveAgent != AgentKind.NONE;
        boolean w2Fresh = lastOutputMillis >= 0L
                && (nowMillis - lastOutputMillis) <= W2_SCREEN_CHROME_TTL_MS;
        boolean persistentFooterAllowed = agentKnownAlive || w2Fresh;
        W2Scan w2 = new W2Scan(
                (w2Fresh && w2Raw.hardWorkingChrome)
                        || (persistentFooterAllowed && (w2Raw.hardInterruptFooter || w2Raw.brailleSpinner)),
                persistentFooterAllowed && w2Raw.hardInterruptFooter,
                persistentFooterAllowed && w2Raw.softEscToCancel,
                persistentFooterAllowed && w2Raw.activeBackgroundTasks,
                persistentFooterAllowed && w2Raw.brailleSpinner);
        boolean w3OscProgress = (activeOscProgressState == 1 || activeOscProgressState == 3)
                && activeOscProgressUpdatedAtMs >= 0L
                && (nowMillis - activeOscProgressUpdatedAtMs) <= OSC_PROGRESS_TTL_MS;

        boolean procExplicitActive;
        boolean screenExplicitActive;
        boolean streamingActive;
        boolean shellConfirmedIdleAtPrompt = false;
        if (effectiveAgent != AgentKind.NONE) {
            procExplicitActive = proc.activeToolChildCount() > 0;
            screenExplicitActive =
                    w2.hardWorkingChrome
                            || w2.softEscToCancel
                            || w2.activeBackgroundTasks
                            || w2.brailleSpinner
                            || w3OscProgress;
            boolean streamingCandidate = streamingPrintableChars >= 128
                    && lastNonEchoOutputMillis >= 0L
                    && (nowMillis - lastNonEchoOutputMillis) < STREAMING_OUTPUT_ACTIVE_WINDOW_MS;
            streamingActive = streamingCandidate
                    && (this.state == ActivityState.WORKING || substantiveViewportChanged);
        } else {
            boolean fgJobOwnsTty = proc.foregroundPgid() > 0L
                    && proc.rootPid() > 0L
                    && proc.foregroundPgid() != proc.rootPid();
            shellConfirmedIdleAtPrompt = proc.rootPid() > 0L
                    && proc.foregroundPgid() == proc.rootPid()
                    && proc.activeToolChildCount() == 0;
            procExplicitActive = fgJobOwnsTty || proc.activeToolChildCount() > 0;
            screenExplicitActive = w3OscProgress;
            streamingActive = !shellConfirmedIdleAtPrompt
                    && lastCommandSubmitAtMs >= 0L
                    && lastNonEchoOutputMillis >= lastCommandSubmitAtMs
                    && (nowMillis - lastNonEchoOutputMillis) < STREAMING_OUTPUT_ACTIVE_WINDOW_MS;
        }
        boolean explicitActive = procExplicitActive || screenExplicitActive;

        // 4. Visual Blocker / Approval Heuristics (NEEDS_INPUT)
        boolean typingSettled = lastUserInputMillis < 0L
                || userInputSubmittedLine
                || (nowMillis - lastUserInputMillis) >= USER_TYPING_QUIESCENCE_MS;
        long requiredInputQuiescence = cleanBellPending
                ? NEEDS_INPUT_BELL_FAST_QUIESCENCE_MS
                : NEEDS_INPUT_QUIESCENCE_MS;
        boolean outputQuiescentForPrompt = lastOutputMillis >= 0L
                && (nowMillis - lastOutputMillis) >= requiredInputQuiescence;

        if (!w2.hardWorkingChrome && !shellConfirmedIdleAtPrompt && typingSettled && outputQuiescentForPrompt) {
            PromptMatch promptMatch = matchNeedsInputTail(nonEmptyLines);
            if (promptMatch != null) {
                if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
                    startNewTurn(nowMillis);
                }
                this.cleanBellPending = false;
                return transitionAndMaybeEmitNeedsInput(
                        prevState,
                        effectiveAgent,
                        promptMatch.sanitizedPreview,
                        promptMatch.fingerprintSource,
                        nowMillis,
                        false);
            }
        }

        if (this.state == ActivityState.NEEDS_INPUT) {
            boolean confirmedResume = proc.activeToolChildCount() > 0
                    || w2.hardWorkingChrome
                    || w3OscProgress
                    || (streamingPrintableChars >= 128
                            && lastNonEchoOutputMillis > lastOutputMillis - 500L
                            && (nowMillis - lastNonEchoOutputMillis) < STREAMING_OUTPUT_ACTIVE_WINDOW_MS);
            if (!confirmedResume) {
                return new StepEvaluation(
                        prevState, this.state, effectiveAgent, this.activeCommand, false, null);
            }
            this.state = ActivityState.WORKING;
            this.resumedWorkingSinceLastPrompt = true;
            this.explicitWorkEndedAtMs = -1L;
        }

        // 5. Transition into WORKING or maintain WORKING
        if (explicitActive || streamingActive) {
            if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
                long startAnchor = (!explicitActive && firstStreamingCandidateAtMs >= 0L)
                        ? firstStreamingCandidateAtMs
                        : nowMillis;
                startNewTurn(startAnchor);
            }
            if (substantiveViewportChanged) {
                this.turnSawSubstantiveViewportChange = true;
            }
            if (explicitActive) {
                this.turnSawExplicitWork = true;
                if (screenExplicitActive) {
                    this.turnSawScreenExplicitWork = true;
                }
                this.lastExplicitWorkAtMs = nowMillis;
                if (procExplicitActive) {
                    this.lastExplicitProcActiveAtMs = nowMillis;
                }
                this.lastEvalProcActive = procExplicitActive;
                this.lastEvalScreenActive = screenExplicitActive;
                this.explicitWorkEndedAtMs = -1L;
            }
            this.agentIdlePromptStableSinceMs = -1L;
            this.state = ActivityState.WORKING;
            return new StepEvaluation(
                    prevState,
                    this.state,
                    effectiveAgent,
                    this.activeCommand,
                    prevState != this.state,
                    null);
        }

        // 6. Quiescence & Completion Check when in WORKING and all active indicators cleared
        if (this.state == ActivityState.WORKING) {
            if (substantiveViewportChanged) {
                this.turnSawSubstantiveViewportChange = true;
            }
            if (lastExplicitWorkAtMs >= turnStartedAtMs && explicitWorkEndedAtMs < 0L) {
                if (lastEvalProcActive) {
                    if ((nowMillis - lastExplicitProcActiveAtMs) > 1_500L
                            && lastNonEchoOutputInTurnAtMs > lastExplicitProcActiveAtMs) {
                        explicitWorkEndedAtMs = lastNonEchoOutputInTurnAtMs;
                    } else {
                        explicitWorkEndedAtMs = nowMillis;
                    }
                } else if (lastEvalScreenActive) {
                    explicitWorkEndedAtMs = Math.max(
                            turnStartedAtMs,
                            lastOutputMillis >= 0L ? lastOutputMillis : nowMillis);
                } else {
                    explicitWorkEndedAtMs = nowMillis;
                }
                lastEvalProcActive = false;
                lastEvalScreenActive = false;
            }
            long effectiveWorkEndAtMs = Math.max(explicitWorkEndedAtMs, lastNonEchoOutputInTurnAtMs);
            if (effectiveWorkEndAtMs < turnStartedAtMs) {
                effectiveWorkEndAtMs = Math.max(turnStartedAtMs, lastNonEchoOutputMillis);
            }

            if (effectiveAgent != AgentKind.NONE) {
                // Agent-Turn-Aware Completion Gate:
                // Never fire TASK_FINISHED merely because activeToolChildCount == 0 or PTY was quiet.
                // Require positive end-of-turn evidence:
                // 1) activeToolChildCount == 0
                // 2) Bottom viewport explicitly shows a recognized idle agent user-input prompt
                // 3) Zero active-turn indicators anywhere in the bottom viewport region
                // 4) Continuous stability for AGENT_TURN_END_SETTLE_MS (6,000 ms)
                boolean hasIdlePrompt = hasPositiveIdleAgentPrompt(nonEmptyLines);
                boolean hasActiveIndicators = proc.activeToolChildCount() > 0
                        || w2.hardWorkingChrome
                        || w2.softEscToCancel
                        || w2.activeBackgroundTasks
                        || w2.brailleSpinner
                        || w3OscProgress;
                if (!hasIdlePrompt || hasActiveIndicators) {
                    this.agentIdlePromptStableSinceMs = -1L;
                    return new StepEvaluation(
                            prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, null);
                }
                long agentSilenceAnchorMs = Math.max(
                        effectiveWorkEndAtMs,
                        Math.max(lastNonEchoOutputMillis, lastOutputMillis));
                if (this.agentIdlePromptStableSinceMs < 0L) {
                    this.agentIdlePromptStableSinceMs = Math.min(
                            nowMillis,
                            Math.max(turnStartedAtMs, agentSilenceAnchorMs));
                }
                long stableElapsedMs = nowMillis - this.agentIdlePromptStableSinceMs;
                if (stableElapsedMs < AGENT_TURN_END_SETTLE_MS) {
                    return new StepEvaluation(
                            prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, null);
                }
            } else {
                long silenceAnchorMs = Math.max(effectiveWorkEndAtMs, lastNonEchoOutputMillis);
                long requiredFinishQuiescence = (cleanBellPending || oscProgressClearedFastTrack)
                        ? TASK_FINISHED_FAST_QUIESCENCE_MS
                        : TASK_FINISHED_QUIESCENCE_MS;
                long quietElapsedMs = nowMillis - silenceAnchorMs;

                if (quietElapsedMs < requiredFinishQuiescence) {
                    return new StepEvaluation(
                            prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, null);
                }
            }

            long workDurationMs = effectiveWorkEndAtMs - turnStartedAtMs;
            long minWorkingDurationMs;
            if (effectiveAgent != AgentKind.NONE) {
                minWorkingDurationMs = turnSawExplicitWork
                        ? AGENT_MIN_WORKING_DURATION_MS
                        : STREAMING_ONLY_MIN_WORKING_DURATION_MS;
            } else {
                minWorkingDurationMs = SHELL_MIN_WORKING_DURATION_MS;
            }

            boolean silentBootstrappedSidecarGraduation = bootstrapped
                    && !hasObservedLiveActivitySinceBootstrap
                    && !turnSawScreenExplicitWork
                    && !turnSawSubstantiveViewportChange;
            boolean unsubstantiatedStreamingOnly = !turnSawExplicitWork
                    && !turnSawSubstantiveViewportChange;

            this.cleanBellPending = false;
            this.oscProgressClearedFastTrack = false;
            this.agentIdlePromptStableSinceMs = -1L;
            this.lastCommandSubmitAtMs = -1L;
            this.streamingPrintableChars = 0;
            this.idleSubstantiveViewportFingerprint = currentSubstantiveFp;

            if (workDurationMs < minWorkingDurationMs
                    || silentBootstrappedSidecarGraduation
                    || unsubstantiatedStreamingOnly) {
                this.state = ActivityState.IDLE;
                return new StepEvaluation(
                        prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, null);
            }

            this.state = ActivityState.TASK_FINISHED;
            AlertEmission alert = null;
            boolean cooldownElapsed = lastFinishedAlertAtMs < 0L
                    || (nowMillis - lastFinishedAlertAtMs) >= TASK_FINISHED_COOLDOWN_MS;
            if (currentTurnId > lastFinishedAlertedTurnId && cooldownElapsed) {
                lastFinishedAlertedTurnId = currentTurnId;
                lastFinishedAlertAtMs = nowMillis;
                String preview = extractTaskFinishedPreview(nonEmptyLines);
                alert = new AlertEmission(
                        AlertKind.TASK_FINISHED,
                        ActivityState.TASK_FINISHED,
                        this.activeCommand,
                        preview,
                        currentTurnId,
                        nowMillis);
            }
            return new StepEvaluation(
                    prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, alert);
        }

        if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
            this.idleSubstantiveViewportFingerprint = currentSubstantiveFp;
        }
        return new StepEvaluation(
                prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, null);
    }

    public synchronized AlertEmission onSessionExited(int exitCode, long nowMillis) {
        this.state = ActivityState.IDLE;
        String msg = sanitizeAlertPreview("Session exited (code " + exitCode + ")");
        return new AlertEmission(
                AlertKind.SESSION_EXITED,
                ActivityState.IDLE,
                this.activeCommand,
                msg,
                this.currentTurnId,
                nowMillis);
    }

    public synchronized ActivityState currentState() {
        return state;
    }

    public synchronized String activeCommand() {
        return activeCommand;
    }

    public synchronized long currentTurnId() {
        return currentTurnId;
    }

    public static String sanitizeAlertPreview(String rawLine) {
        if (rawLine == null || rawLine.isEmpty()) {
            return "";
        }
        String s = ANSI_OSC_STRIP.matcher(rawLine).replaceAll("");
        s = ANSI_CSI_STRIP.matcher(s).replaceAll("");
        s = ANSI_ESC_STRIP.matcher(s).replaceAll("");

        StringBuilder sb = new StringBuilder(s.length());
        boolean prevSpace = false;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\r' || cp == '\n' || cp == '\t' || cp == ' ') {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
                continue;
            }
            if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                continue;
            }
            sb.appendCodePoint(cp);
            prevSpace = false;
        }
        String cleaned = sb.toString().trim();
        if (cleaned.isEmpty()) {
            return "";
        }
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(cleaned).find()) {
            return "Authentication prompt waiting for input";
        }
        if (cleaned.length() > MAX_ALERT_PREVIEW_CHARS) {
            return cleaned.substring(0, MAX_ALERT_PREVIEW_CHARS - 1).trim() + "…";
        }
        return cleaned;
    }

    private void startNewTurn(long startAtMs) {
        currentTurnId++;
        turnStartedAtMs = startAtMs;
        turnSawExplicitWork = false;
        turnSawScreenExplicitWork = false;
        turnSawSubstantiveViewportChange = false;
        lastExplicitWorkAtMs = -1L;
        lastExplicitProcActiveAtMs = -1L;
        lastEvalProcActive = false;
        lastEvalScreenActive = false;
        explicitWorkEndedAtMs = -1L;
        agentIdlePromptStableSinceMs = -1L;
        lastNonEchoOutputInTurnAtMs = (lastNonEchoOutputMillis >= startAtMs) ? lastNonEchoOutputMillis : -1L;
        resumedWorkingSinceLastPrompt = false;
        oscProgressClearedFastTrack = false;
    }

    private void ensureTurnStarted(long nowMillis) {
        if (currentTurnId == 0L || state == ActivityState.IDLE || state == ActivityState.TASK_FINISHED) {
            startNewTurn(nowMillis);
        }
    }

    private StepEvaluation transitionAndMaybeEmitNeedsInput(
            ActivityState prevState,
            AgentKind effectiveAgent,
            String sanitizedPreview,
            String rawFingerprintText,
            long nowMillis,
            boolean forceOscImmediate) {
        String fingerprint = normalizePromptFingerprint(rawFingerprintText);
        boolean samePromptAsLast = !fingerprint.isEmpty() && fingerprint.equals(lastAlertedPromptFingerprint);
        boolean shouldEmit = (prevState != ActivityState.NEEDS_INPUT || forceOscImmediate)
                && (!samePromptAsLast || resumedWorkingSinceLastPrompt);

        this.state = ActivityState.NEEDS_INPUT;
        this.agentIdlePromptStableSinceMs = -1L;
        AlertEmission alert = null;
        if (shouldEmit) {
            lastNeedsInputTurnId = currentTurnId;
            lastAlertedPromptFingerprint = fingerprint;
            resumedWorkingSinceLastPrompt = false;
            String msg = (sanitizedPreview == null || sanitizedPreview.isEmpty())
                    ? "Session waiting for input"
                    : sanitizedPreview;
            alert = new AlertEmission(
                    AlertKind.NEEDS_INPUT,
                    ActivityState.NEEDS_INPUT,
                    this.activeCommand,
                    msg,
                    currentTurnId,
                    nowMillis);
        }
        return new StepEvaluation(
                prevState,
                this.state,
                effectiveAgent,
                this.activeCommand,
                prevState != this.state,
                alert);
    }

    private static String normalizePromptFingerprint(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(text.length());
        boolean prevWs = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isWhitespace(c)) {
                if (!prevWs && sb.length() > 0) {
                    sb.append(' ');
                    prevWs = true;
                }
            } else if (Character.isDigit(c)) {
                sb.append('#');
                prevWs = false;
            } else {
                sb.append(Character.toLowerCase(c));
                prevWs = false;
            }
        }
        return sb.toString().trim();
    }

    private void handleStandaloneBells(long bellDelta, long nowMillis) {
        if (lastUserInputMillis >= 0L && (nowMillis - lastUserInputMillis) <= USER_INPUT_ECHO_GUARD_MS) {
            return;
        }
        for (long i = 0; i < bellDelta; i++) {
            recentBellTimestamps.addLast(nowMillis);
        }
        int bellsIn1s = recentBellTimestamps.size();
        if (bellsIn1s > BELL_STORM_MAX_PER_SEC || (recentBytesIn1s > 4096 && bellsIn1s > 2)) {
            bellStormSuppressedUntilMs = nowMillis + BELL_STORM_SUPPRESS_MS;
            cleanBellPending = false;
            return;
        }
        if (nowMillis < bellStormSuppressedUntilMs) {
            return;
        }
        if (!cleanBellPending || lastAcceptedBellMs < 0L || (nowMillis - lastAcceptedBellMs) >= BELL_COALESCE_WINDOW_MS) {
            cleanBellPending = true;
            lastAcceptedBellMs = nowMillis;
        }
    }

    private void pruneSliding1sWindows(long nowMillis) {
        long cutoff = nowMillis - 1_000L;
        while (!recentBellTimestamps.isEmpty() && recentBellTimestamps.peekFirst() < cutoff) {
            recentBellTimestamps.pollFirst();
        }
        while (!recentByteSamples.isEmpty() && recentByteSamples.peekFirst().tsMs < cutoff) {
            ByteSample old = recentByteSamples.pollFirst();
            recentBytesIn1s = Math.max(0, recentBytesIn1s - old.bytes);
        }
    }

    private List<String> getViewportPlainLines() {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedViewportRevision) {
            return cachedViewportLines;
        }
        List<String> snap = shadowBuffer.snapshotViewportPlainLines();
        cachedViewportLines = snap;
        cachedViewportRevision = rev;
        return snap;
    }

    private static List<String> collectNonEmptyLines(List<String> lines) {
        List<String> out = new ArrayList<>(lines.size());
        for (String ln : lines) {
            if (ln != null && !ln.trim().isEmpty()) {
                out.add(ln);
            }
        }
        return out;
    }

    private String getCachedSubstantiveViewportFingerprint(List<String> nonEmptyLines) {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedSubstantiveFpRevision) {
            return cachedSubstantiveFp;
        }
        String fp = computeSubstantiveViewportFingerprint(nonEmptyLines);
        cachedSubstantiveFp = fp;
        cachedSubstantiveFpRevision = rev;
        return fp;
    }

    private static String computeSubstantiveViewportFingerprint(List<String> nonEmptyLines) {
        if (nonEmptyLines == null || nonEmptyLines.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(256);
        for (String line : nonEmptyLines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()
                    || BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    || isPassiveTuiFooterOrChromeLine(line)) {
                continue;
            }
            sb.append(normalizePromptFingerprint(trimmed)).append('\n');
        }
        return sb.toString();
    }

    private record W2Scan(
            boolean hardWorkingChrome,
            boolean hardInterruptFooter,
            boolean softEscToCancel,
            boolean activeBackgroundTasks,
            boolean brailleSpinner) {}

    private static boolean hasPositiveIdleAgentPrompt(List<String> nonEmptyLines) {
        if (nonEmptyLines == null || nonEmptyLines.isEmpty()) {
            return false;
        }
        int start = Math.max(0, nonEmptyLines.size() - 6);
        for (int i = nonEmptyLines.size() - 1; i >= start; i--) {
            String line = nonEmptyLines.get(i);
            String trimmed = line.trim();
            if (BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    || IDLE_AGENT_PLACEHOLDER_LINE.matcher(trimmed).matches()
                    || IDLE_SHORTCUTS_FOOTER_PATTERN.matcher(trimmed).find()) {
                return true;
            }
        }
        return false;
    }

    private W2Scan scanW2Chrome(List<String> nonEmptyLines, String latestTitle, long nowMillis) {
        boolean hard = false;
        boolean hardInterrupt = false;
        boolean softCancel = false;
        boolean activeBgTasks = false;
        boolean brailleSpinner = false;

        int n = nonEmptyLines.size();
        int minIdx = Math.max(0, n - 10);
        char observedSpinner = 0;
        boolean spinnerPairedWithCompanion = false;
        boolean sawFinishedProseBelow = false;
        boolean sawBoxedIdlePromptInterior = false;
        boolean footerHasHardInterrupt = false;
        for (int i = n - 1; i >= minIdx; i--) {
            if (HARD_INTERRUPT_HINT_PATTERN.matcher(nonEmptyLines.get(i)).find()) {
                footerHasHardInterrupt = true;
                break;
            }
        }

        for (int i = n - 1; i >= minIdx; i--) {
            String line = nonEmptyLines.get(i);
            String trimmed = line.trim();
            if (BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()) {
                sawBoxedIdlePromptInterior = true;
                continue;
            }
            if (sawBoxedIdlePromptInterior && BOXED_PROMPT_TOP_BORDER_LINE.matcher(trimmed).matches()) {
                if (!footerHasHardInterrupt) {
                    break;
                }
                continue;
            }
            boolean isStaticProseBullet = STATIC_PROSE_BULLET_LINE.matcher(line).find();
            String unquotedLine = stripInlineCodeAndDoubleQuotes(line);
            boolean hasHardInterrupt = HARD_INTERRUPT_HINT_PATTERN.matcher(unquotedLine).find();
            boolean lineHasBraille = !isStaticProseBullet && BRAILLE_SPINNER_PATTERN.matcher(unquotedLine).find();
            boolean lineHasHard = hasHardInterrupt
                    || lineHasBraille
                    || (!isStaticProseBullet
                            && (WORKING_VERB_PATTERN.matcher(unquotedLine).find()
                                    || AGENT_ACTIVE_TURN_STATUS_PATTERN.matcher(unquotedLine).find()));
            boolean lineHasSoft = SOFT_CANCEL_HINT_PATTERN.matcher(unquotedLine).find()
                    || ACTIVE_CTRL_C_HINT_PATTERN.matcher(unquotedLine).find();
            boolean lineHasBgTasks = ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquotedLine).find();
            Matcher sm = SPINNER_GLYPH_TOKEN_PATTERN.matcher(line);
            boolean hasSpinner = sm.find();
            boolean spinnerHasCompanion = hasSpinner && SPINNER_COMPANION_PATTERN.matcher(line).find();

            if (lineHasHard || lineHasSoft || lineHasBgTasks || spinnerHasCompanion) {
                if (!sawFinishedProseBelow) {
                    if (lineHasHard) {
                        hard = true;
                    }
                    if (hasHardInterrupt) {
                        hardInterrupt = true;
                    }
                    if (lineHasBraille) {
                        brailleSpinner = true;
                    }
                    if (lineHasSoft) {
                        softCancel = true;
                    }
                    if (lineHasBgTasks) {
                        activeBgTasks = true;
                    }
                    if (hasSpinner && observedSpinner == 0) {
                        observedSpinner = sm.group(1).charAt(0);
                        if (spinnerHasCompanion) {
                            spinnerPairedWithCompanion = true;
                        }
                    }
                }
                continue;
            }

            if (BARE_IDLE_PROMPT_LINE.matcher(line).matches()
                    || TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                    || TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                    || TUI_SUB_ITEM_TREE_LINE.matcher(line).find()) {
                continue;
            }

            if (!sawFinishedProseBelow && hasSpinner && observedSpinner == 0) {
                observedSpinner = sm.group(1).charAt(0);
            }
            if (NI1_MENU_OPT1.matcher(line).find()
                    || NI1_MENU_OPT2.matcher(line).find()
                    || NI1_MENU_INTERMEDIATE_OPT.matcher(line).find()) {
                continue;
            }
            sawFinishedProseBelow = true;
        }

        if (latestTitle != null && !latestTitle.isEmpty()) {
            if (WORKING_VERB_PATTERN.matcher(latestTitle).find()) {
                hard = true;
            }
            if (HARD_INTERRUPT_HINT_PATTERN.matcher(latestTitle).find()) {
                hard = true;
                hardInterrupt = true;
            }
            Matcher tm = SPINNER_GLYPH_TOKEN_PATTERN.matcher(latestTitle);
            if (tm.find()) {
                observedSpinner = tm.group(1).charAt(0);
                if (SPINNER_COMPANION_PATTERN.matcher(latestTitle).find()) {
                    spinnerPairedWithCompanion = true;
                }
            }
        }

        if (observedSpinner != 0) {
            if (lastSpinnerGlyph != 0 && lastSpinnerGlyph != observedSpinner) {
                lastSpinnerChangeAtMs = nowMillis;
            }
            lastSpinnerGlyph = observedSpinner;
            if (spinnerPairedWithCompanion
                    || (lastSpinnerChangeAtMs >= 0L && (nowMillis - lastSpinnerChangeAtMs) <= SPINNER_ANIM_TTL_MS)) {
                hard = true;
            }
        } else {
            lastSpinnerGlyph = 0;
        }

        return new W2Scan(hard, hardInterrupt, softCancel, activeBgTasks, brailleSpinner);
    }

    private static boolean matchesRemoteAgentChrome(List<String> nonEmptyLines, String latestTitle) {
        if (latestTitle != null && !latestTitle.isEmpty() && REMOTE_AGENT_CHROME_PATTERN.matcher(latestTitle).find()) {
            return true;
        }
        int start = Math.max(0, nonEmptyLines.size() - 10);
        for (int i = start; i < nonEmptyLines.size(); i++) {
            if (REMOTE_AGENT_CHROME_PATTERN.matcher(nonEmptyLines.get(i)).find()) {
                return true;
            }
        }
        return false;
    }

    private record PromptMatch(String sanitizedPreview, String fingerprintSource) {}

    private static String stripInlineCodeAndDoubleQuotes(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        if (line.indexOf('`') < 0 && line.indexOf('"') < 0) {
            return line;
        }
        return INLINE_CODE_OR_DOUBLE_QUOTED_SPAN.matcher(line).replaceAll(" ");
    }

    private static boolean isPassiveTuiFooterOrChromeLine(String line) {
        String trimmed = line == null ? "" : line.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        if (TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                || ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()) {
            return true;
        }
        return TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                && !NI1_APPROVAL_QUESTION.matcher(trimmed).find()
                && !NI1_KEY_CHORD.matcher(trimmed).find();
    }

    private static PromptMatch matchNeedsInputTail(List<String> nonEmptyLines) {
        if (nonEmptyLines.isEmpty()) {
            return null;
        }
        int effEnd = nonEmptyLines.size();
        boolean sawBareIdlePromptAtBottom = false;
        boolean sawBoxedIdlePromptBoundary = false;

        while (effEnd > 0) {
            String cand = nonEmptyLines.get(effEnd - 1);
            String trimmed = cand.trim();
            if (isPassiveTuiFooterOrChromeLine(cand)) {
                effEnd--;
                continue;
            }
            if (BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()) {
                sawBoxedIdlePromptBoundary = true;
                effEnd--;
                while (effEnd > 0 && isPassiveTuiFooterOrChromeLine(nonEmptyLines.get(effEnd - 1))) {
                    effEnd--;
                }
                break;
            }
            if (BARE_IDLE_PROMPT_LINE.matcher(cand).matches()) {
                sawBareIdlePromptAtBottom = true;
                effEnd--;
                while (effEnd > 0 && isPassiveTuiFooterOrChromeLine(nonEmptyLines.get(effEnd - 1))) {
                    effEnd--;
                }
                break;
            }
            break;
        }

        if (effEnd <= 0 || sawBoxedIdlePromptBoundary) {
            return null;
        }

        int tailStart = Math.max(0, effEnd - 8);
        List<String> tail = nonEmptyLines.subList(tailStart, effEnd);
        int tLen = tail.size();

        // 1. Structured multi-option approval menu (`1. Yes` .. `2. No` / `3. No`), permitted right above persistent `> `
        for (int i = 0; i < tLen; i++) {
            if (NI1_MENU_OPT1.matcher(tail.get(i)).find()) {
                int opt2Idx = -1;
                boolean anyOptionFocused = MENU_FOCUS_MARKER_PREFIX.matcher(tail.get(i)).find();
                for (int j = i + 1; j <= Math.min(tLen - 1, i + 5); j++) {
                    String optLine = tail.get(j);
                    if (MENU_FOCUS_MARKER_PREFIX.matcher(optLine).find()) {
                        anyOptionFocused = true;
                    }
                    if (NI1_MENU_OPT2.matcher(optLine).find()) {
                        opt2Idx = j;
                        break;
                    }
                    if (!NI1_MENU_INTERMEDIATE_OPT.matcher(optLine).find()) {
                        break;
                    }
                }
                if (opt2Idx >= 0 && opt2Idx >= tLen - 2) {
                    String header = (i > 0) ? tail.get(i - 1) : "";
                    String unquotedHeader = stripInlineCodeAndDoubleQuotes(header);
                    boolean headerLooksLikePrompt = !unquotedHeader.isBlank()
                            && (NI1_APPROVAL_QUESTION.matcher(unquotedHeader).find()
                                    || unquotedHeader.trim().endsWith("?"));
                    if (anyOptionFocused || (!sawBareIdlePromptAtBottom && headerLooksLikePrompt)) {
                        String combined = (header.isEmpty() ? "" : header + " ")
                                + tail.get(i).trim() + "  " + tail.get(opt2Idx).trim();
                        return new PromptMatch(sanitizeAlertPreview(combined), combined);
                    }
                }
            }
        }

        // 1b. Cursor-focused numbered choice selector (`❯ 1. ...` / `> 1. ...` + `2. ...`)
        for (int i = 0; i < tLen; i++) {
            String firstLine = tail.get(i);
            if (!NI1_MENU_INTERMEDIATE_OPT.matcher(firstLine).find()) {
                continue;
            }
            boolean anyFocused = MENU_FOCUS_MARKER_PREFIX.matcher(firstLine).find();
            int optCount = 1;
            int lastOpt = i;
            for (int j = i + 1; j <= Math.min(tLen - 1, i + 5); j++) {
                String optLine = tail.get(j);
                if (!NI1_MENU_INTERMEDIATE_OPT.matcher(optLine).find()) {
                    break;
                }
                if (MENU_FOCUS_MARKER_PREFIX.matcher(optLine).find()) {
                    anyFocused = true;
                }
                optCount++;
                lastOpt = j;
            }
            if (anyFocused && optCount >= 2 && lastOpt >= tLen - 2) {
                String header = (i > 0) ? tail.get(i - 1) : "";
                String combined = (header.isEmpty() ? "" : header.trim() + " ")
                        + tail.get(i).trim() + "  " + tail.get(i + 1).trim();
                return new PromptMatch(sanitizeAlertPreview(combined), combined);
            }
        }

        if (sawBareIdlePromptAtBottom) {
            return null;
        }

        String bottomLine = tail.get(tLen - 1);
        String unquotedBottom = stripInlineCodeAndDoubleQuotes(bottomLine);
        if (NI3_AUTH_TAIL.matcher(unquotedBottom).find()
                || NI3_YN_TAIL.matcher(unquotedBottom).find()
                || NI3_SSH_TAIL.matcher(unquotedBottom).find()
                || NI3_PAUSE_OVERWRITE_TAIL.matcher(unquotedBottom).find()) {
            return new PromptMatch(sanitizeAlertPreview(bottomLine), bottomLine);
        }

        for (int i = Math.max(0, tLen - 4); i < tLen; i++) {
            String line = tail.get(i);
            if (CLI_HELP_OPTION_LINE.matcher(line).find()) {
                continue;
            }
            String unquoted = stripInlineCodeAndDoubleQuotes(line);
            if (NI1_APPROVAL_QUESTION.matcher(unquoted).find() || NI1_KEY_CHORD.matcher(unquoted).find()) {
                if (i >= tLen - 3) {
                    StringBuilder preview = new StringBuilder(line.trim());
                    if (i + 1 < tLen) {
                        preview.append(' ').append(tail.get(i + 1).trim());
                    }
                    String raw = preview.toString();
                    return new PromptMatch(sanitizeAlertPreview(raw), raw);
                }
            }
        }

        for (int i = 0; i < tLen; i++) {
            String unquotedHeader = stripInlineCodeAndDoubleQuotes(tail.get(i));
            if (NI2_HEADER.matcher(unquotedHeader).matches()) {
                int lastOpt = -1;
                int optCount = 0;
                for (int j = i + 1; j <= Math.min(tLen - 1, i + 4); j++) {
                    if (NI2_OPTION_LINE.matcher(tail.get(j)).find()) {
                        optCount++;
                        lastOpt = j;
                    }
                }
                if (optCount >= 1 && lastOpt >= tLen - 2) {
                    String raw = tail.get(i).trim() + " " + tail.get(i + 1).trim();
                    return new PromptMatch(sanitizeAlertPreview(raw), raw);
                }
            }
        }

        return null;
    }

    private static String extractTaskFinishedPreview(List<String> nonEmptyLines) {
        for (int i = nonEmptyLines.size() - 1; i >= 0; i--) {
            String raw = nonEmptyLines.get(i);
            String ln = raw.trim();
            if (ln.isEmpty()
                    || BARE_IDLE_PROMPT_LINE.matcher(raw).matches()
                    || BOXED_IDLE_PROMPT_LINE.matcher(ln).matches()
                    || isPassiveTuiFooterOrChromeLine(raw)) {
                continue;
            }
            if (SOFT_CANCEL_HINT_PATTERN.matcher(ln).find()
                    || HARD_INTERRUPT_HINT_PATTERN.matcher(ln).find()
                    || ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(ln).find()) {
                continue;
            }
            String clean = sanitizeAlertPreview(ln);
            if (!clean.isEmpty()) {
                return clean;
            }
        }
        return "Task finished";
    }

    private static String resolveActiveCommandLabel(ProcSnapshot proc, AgentKind effectiveAgent, String latestTitle) {
        if (proc.agentKind() != AgentKind.NONE && !proc.agentCommand().isBlank()) {
            return proc.agentCommand();
        }
        if (effectiveAgent == AgentKind.AGY) return "agy";
        if (effectiveAgent == AgentKind.CLAUDE) return "claude";
        if (effectiveAgent == AgentKind.CODEX) return "codex";
        if (effectiveAgent == AgentKind.OTHER_AGENT) {
            if (latestTitle != null) {
                String low = latestTitle.toLowerCase(Locale.ROOT);
                if (low.contains("claude")) return "claude";
                if (low.contains("codex")) return "codex";
                if (low.contains("antigravity")) return "agy";
            }
            return !proc.foregroundCommand().isBlank() ? proc.foregroundCommand() : "agent";
        }
        if (!proc.activeToolCommand().isBlank()) {
            return proc.activeToolCommand();
        }
        if (!proc.foregroundCommand().isBlank()) {
            return proc.foregroundCommand();
        }
        return "";
    }

    private static int countApproxPrintableBytes(byte[] chunk, int offset, int length) {
        int count = 0;
        boolean inEsc = false;
        boolean inCsi = false;
        boolean inOsc = false;
        int end = offset + length;
        for (int i = offset; i < end; i++) {
            int b = chunk[i] & 0xFF;
            if (inOsc) {
                if (b == 0x07) {
                    inOsc = false;
                } else if (b == 0x1B && i + 1 < end && (chunk[i + 1] & 0xFF) == '\\') {
                    inOsc = false;
                    i++;
                }
                continue;
            }
            if (inCsi) {
                if (b >= 0x40 && b <= 0x7E) {
                    inCsi = false;
                }
                continue;
            }
            if (inEsc) {
                inEsc = false;
                if (b == '[') {
                    inCsi = true;
                } else if (b == ']') {
                    inOsc = true;
                }
                continue;
            }
            if (b == 0x1B) {
                inEsc = true;
            } else if (b >= 0x20 && b != 0x7F && (b & 0xC0) != 0x80) {
                count++;
            }
        }
        return count;
    }
}
