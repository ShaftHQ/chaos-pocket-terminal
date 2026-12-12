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
    public static final long AGENT_PERSISTENT_PROMPT_THINK_SETTLE_MS = 12_000L;
    public static final long POST_APPROVAL_REDRAW_GRACE_MS = 2_000L;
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
    public static final long HOOK_SIGNAL_MAX_AGE_MS = 600_000L;
    public static final long HOOK_SIGNAL_FUTURE_SKEW_MS = 60_000L;
    public static final long HOOK_STALE_SUBAGENT_IDLE_OVERRIDE_MS = 60_000L;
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

    public record HookSignal(
            String state,
            int activeSubagents,
            String preview,
            long timestampMs) {
        public HookSignal {
            state = state == null ? "" : state.trim().toLowerCase(Locale.ROOT);
            activeSubagents = Math.max(0, activeSubagents);
            preview = preview == null ? "" : preview;
        }

        public static HookSignal none() {
            return new HookSignal("", 0, "", 0L);
        }

        public boolean isPresent() {
            return timestampMs > 0L && (!state.isEmpty() || activeSubagents > 0);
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
                    + "Calling|Evaluating|Delegating|Waiting|Spawning|Dispatching|Polling|"
                    + "Streaming|Fetching|Installing|Downloading)"
                    + "(?:\\s*(?:\\.\\.\\.|…|\\([0-9]+[sm]))");

    private static final Pattern AGENT_ACTIVE_TURN_STATUS_PATTERN = Pattern.compile(
            "(?i)(?:^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒]\\s*)?"
                    + "(?:Running(?:\\s+(?:tool|command|bash|shell|tests?|task|sub-?agent|agent))?|"
                    + "Thinking|Working|Executing|Calling|Planning|Reading|Writing|"
                    + "Searching|Generating|Evaluating|Analyzing|Compiling|Building|Testing|"
                    + "Delegating|Waiting|Spawning|Dispatching|Polling|Streaming|Fetching)"
                    + "(?:\\s*(?:\\.\\.\\.|…|:|\\([0-9]+\\s*[sm]\\)|$))|"
                    + "\\bRunning\\s+(?:tool|command|sub-?agent)\\b)");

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

    private static final String PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD =
            "(?!\\s+(?:completed|finished|done|passed|failed|succeeded|leaked|stopped|cancelled|canceled|exited|closed|resolved|were|had|have)\\b)";

    private static final Pattern ACTIVE_BACKGROUND_TASKS_PATTERN = Pattern.compile(
            "(?i)(?:\\b[1-9]\\d*\\s+task\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:running|active)\\s+tasks?\\b" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+background\\s+tasks?(?:\\s+(?:running|active|in\\s+progress|pending)\\b|\\s*(?:·|•|\\||$))"
                    + "|\\b[1-9]\\d*\\s+tasks?\\s+(?:running|active|in\\s+progress|pending)\\b"
                    + "|\\b[1-9]\\d*\\s+(?:agent|sub-?agent)\\(s\\)" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:running|active|background|delegated)\\s+(?:sub-?agents?|agents?)\\b" + PAST_TENSE_TASK_COMPLETION_NEG_LOOKAHEAD
                    + "|\\b[1-9]\\d*\\s+(?:sub-?agents?|agents?)\\s+(?:running|active|working|in\\s+progress|pending)\\b"
                    + "|\\bWAITING_FOR_SUBAGENTS\\b"
                    + "|\\b(?:sub-?agents?|agents?|background\\s+(?:tasks?|commands?|jobs?|agents?))\\s+(?:running|active|working|in\\s+progress)\\b"
                    + "|^\\s*(?:[\\u2801-\\u28FF✢✳✶✻✽◐◓◑◒•·]\\s*)?Delegating(?:\\s+to\\s+\\S+|\\s*(?:\\.\\.\\.|…))\\s*(?:\\.\\.\\.|…)?\\s*$"
                    + "|\\bRunning\\s+in\\s+background\\b"
                    + "|\\bBackground\\s+(?:task|command|job|agent)\\s+running\\b)");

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
                    + "How would you like to proceed\\??|"
                    + "Choose\\s+(?:one|an\\s+option)\\b|"
                    + "Select\\s+(?:one|an\\s+option)\\b|"
                    + "Allow\\s+(?:once|always|for this session|tool|command|execution|access)\\b|"
                    + "Always\\s+allow\\b|"
                    + "Approve\\s+(?:this|command|tool|action|once|always|edit)\\b|"
                    + "Confirm\\s+(?:this|action|command|execution|deployment|changes?|delete|overwrite|proceed)\\b|"
                    + "Permission\\s+required\\b|"
                    + "Action\\s+required\\b|"
                    + "Confirm\\?)|"
                    + "\\bApply\\s+this\\s+change\\?|\\bRun\\s+this\\s+command\\?)");

    private static final Pattern NI1_UNNUMBERED_OPT1 = Pattern.compile(
            "^\\s*(?:[❯>›\\*]\\s*)?(?:Yes|Allow\\s+once|Allow\\s+for\\s+this\\s+session|Always\\s+allow|Allow\\s+always|Approve|Proceed|Accept|Run)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern NI1_UNNUMBERED_OPT2 = Pattern.compile(
            "^\\s*(?:[❯>›\\*]\\s*)?(?:No|Deny|Reject|Cancel|Skip|Don't\\s+allow|Abort)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern UNNUMBERED_FOCUS_MARKER_PREFIX = Pattern.compile(
            "^\\s*[❯>›\\*]\\s+\\S+");

    private static final Pattern INTERACTIVE_NAV_HINT_LINE = Pattern.compile(
            "(?i)(?:\\buse\\s+arrow\\s+keys\\b|\\benter\\s+to\\s+(?:select|confirm|submit)\\b|"
                    + "(?:↑/↓|up/down)\\s+to\\s+(?:navigate|move|select)\\b|\\bspace\\s+to\\s+toggle\\b)");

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

    private static final Pattern STRICT_CURSOR_FOCUS_PREFIX = Pattern.compile(
            "^\\s*(?:[❯›]|\\[\\s*[xX\\*]\\s*\\])\\s*(?:[1-9][\\.\\)]|\\S+)");

    private static final Pattern MARKDOWN_CODE_FENCE_LINE = Pattern.compile(
            "^\\s*(?:```|~~~)");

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
            "(?i)(?:Press\\s+(?:Enter|RETURN|SPACE|any\\s+key)\\s+to\\s+continue|"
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

    // RETRO-CARBON-03: Preserve intra-word English contractions while stripping standalone single-quoted spans
    private static final Pattern INLINE_CODE_OR_DOUBLE_QUOTED_SPAN = Pattern.compile(
            "`[^`]*`|\"[^\"]*\"|(?<!\\p{L})'[^'\\r\\n]+'(?!\\p{L})");

    private static final Pattern PAUSE_ANY_KEY_PROMPT_PATTERN = Pattern.compile(
            "(?i)\\bPress\\s+(?:Enter|RETURN|SPACE|any\\s+key)\\s+to\\s+continue\\b");

    private static final Pattern ANSI_OSC_STRIP = Pattern.compile(
            "\\u001B\\][^\\u0007\\u001B]*(?:\\u0007|\\u001B\\\\)");
    private static final Pattern ANSI_CSI_STRIP = Pattern.compile(
            "\\u001B\\[[0-?]*[ -/]*[@-~]");
    private static final Pattern ANSI_ESC_STRIP = Pattern.compile(
            "\\u001B[@-Z\\\\-_]");

    private static final Pattern BOX_DRAWING_STRIP = Pattern.compile(
            "[╭╮╰╯┌┐└┘┏┓┗┛─━═│┃├┤┬┴┼⎿]+");

    private static final Pattern INLINE_TUI_CHROME_STRIP = Pattern.compile(
            "(?i)(?:\\s*[·•|]\\s*)?(?:"
                    + "\\?\\s+for\\s+shortcuts\\b"
                    + "|\\b(?:esc|ctrl\\s*[+\\-]\\s*c)\\s+to\\s+(?:cancel|interrupt|stop|abort|exit|quit)\\b"
                    + "|\\b[0-9]{1,3}%\\s+context\\s+left\\b"
                    + "|\\b[0-9]+(?:\\.[0-9]+)?[kKmM]?\\s*tokens?\\b"
                    + "|\\$[0-9]+\\.[0-9]+"
                    + "|\\buse\\s+arrow\\s+keys\\b"
                    + "|\\benter\\s+to\\s+(?:select|confirm|submit)\\b"
                    + "|(?:^|\\s)/(?:tasks|model)\\b"
                    + ")");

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
    private boolean awaitingPostApprovalRedraw = false;
    private boolean pausePromptLatched = false;
    private long lastApprovalInputAtMs = -1L;
    private long approvalViewportRevision = -1L;

    private boolean approxInEsc = false;
    private boolean approxInCsi = false;
    private boolean approxInOsc = false;
    private boolean approxOscSawEsc = false;
    private int approxEscapeLen = 0;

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
    private boolean persistentPromptObservedDuringTurn = false;
    private boolean turnLastExplicitWorkWasProc = false;
    private String lastExplicitWorkSubstantiveFp = "";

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

    private long lastProcessedOscShellMarkSeq = 0L;
    private boolean osc133CommandActive = false;
    private boolean osc133CommandEndedFastTrack = false;

    private long lastProcessedHookNeedsInputTsMs = -1L;
    private long lastProcessedHookCompleteTsMs = -1L;
    private long hookInvalidatedBeforeTsMs = -1L;

    private char lastSpinnerGlyph = 0;
    private long lastSpinnerChangeAtMs = -1L;

    private long cachedViewportRevision = -1L;
    private List<String> cachedViewportLines = List.of();
    private long cachedSubstantiveFpRevision = -1L;
    private String cachedSubstantiveFp = "";
    private long cachedW2Revision = -1L;
    private String cachedW2Title = null;
    private W2ViewportRaw cachedW2Raw = null;
    private long cachedPromptRevision = -1L;
    private PromptMatch cachedPromptMatch = null;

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

        AnsiTerminalBuffer.OscShellMark shellMark = shadowBuffer.latestOscShellMark();
        if (shellMark != null && shellMark.sequence() > lastProcessedOscShellMarkSeq) {
            lastProcessedOscShellMarkSeq = shellMark.sequence();
            char m = shellMark.marker();
            if (m == 'C') {
                osc133CommandActive = true;
                osc133CommandEndedFastTrack = false;
            } else if (m == 'D') {
                boolean wasActive = osc133CommandActive;
                osc133CommandActive = false;
                if (wasActive || state == ActivityState.WORKING) {
                    osc133CommandEndedFastTrack = true;
                }
            } else if (m == 'A') {
                osc133CommandActive = false;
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
                hasEscOrActionChord = (b0 == 0x1B)
                        || isSingleActionKey(b0)
                        || (b0 == 0x20 && isActivePausePromptLatched());
            } else if (inputBytes.length == 2) {
                int b1 = inputBytes[1] & 0xFF;
                hasEscOrActionChord = isSingleActionKey(b0) && (b1 == '\r' || b1 == '\n');
            } else if (isKittyEscapeCsiU(inputBytes)) {
                hasEscOrActionChord = true;
            } else if (isKittyEnterCsiU(inputBytes, 0)) {
                hasSubmittedNewline = true;
            } else if (isSingleActionKey(b0) && isKittyEnterCsiU(inputBytes, 1)) {
                hasEscOrActionChord = true;
                hasSubmittedNewline = true;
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
            hookInvalidatedBeforeTsMs = Math.max(hookInvalidatedBeforeTsMs, nowMillis);
        }
        if (hasCtrlC) {
            hookInvalidatedBeforeTsMs = Math.max(hookInvalidatedBeforeTsMs, nowMillis);
        }

        if (state == ActivityState.TASK_FINISHED) {
            state = ActivityState.IDLE;
            cleanBellPending = false;
            oscProgressClearedFastTrack = false;
            osc133CommandEndedFastTrack = false;
        } else if (state == ActivityState.NEEDS_INPUT) {
            if (hasCtrlC) {
                state = ActivityState.IDLE;
                awaitingPostApprovalRedraw = false;
                pausePromptLatched = false;
                cleanBellPending = false;
            } else if (hasSubmittedNewline || hasEscOrActionChord) {
                state = ActivityState.WORKING;
                awaitingPostApprovalRedraw = true;
                pausePromptLatched = false;
                lastApprovalInputAtMs = nowMillis;
                approvalViewportRevision = shadowBuffer.outputRevision();
                explicitWorkEndedAtMs = -1L;
                lastNonEchoOutputInTurnAtMs = nowMillis;
                cleanBellPending = false;
            }
        } else if (hasCtrlC && state == ActivityState.WORKING) {
            state = ActivityState.IDLE;
            awaitingPostApprovalRedraw = false;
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
        long latestShellMarkSeq = shadowBuffer.latestOscShellMarkSequence();
        if (latestShellMarkSeq > lastProcessedOscShellMarkSeq) {
            lastProcessedOscShellMarkSeq = latestShellMarkSeq;
        }
        long latestOscSeq = shadowBuffer.latestOscNotificationSequence();
        if (latestOscSeq > lastProcessedOscNotifSeq) {
            lastProcessedOscNotifSeq = latestOscSeq;
        }
        bootstrapped = true;
        bootstrappedAtMs = nowMillis;
        hookInvalidatedBeforeTsMs = Math.max(hookInvalidatedBeforeTsMs, nowMillis);
        hasObservedLiveActivitySinceBootstrap = false;
        firstStreamingCandidateAtMs = -1L;
        streamingPrintableChars = 0;
        resetApproxEscapeCounterState();
        cachedViewportRevision = -1L;
        cachedW2Revision = -1L;
        cachedPromptRevision = -1L;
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
        cachedW2Revision = -1L;
        cachedPromptRevision = -1L;
        lastResizeAtMs = nowMillis;
        if (state != ActivityState.WORKING) {
            firstStreamingCandidateAtMs = -1L;
            streamingPrintableChars = 0;
        }
    }

    public synchronized StepEvaluation evaluate(ProcSnapshot procSnapshot, long nowMillis) {
        return evaluate(procSnapshot, null, nowMillis);
    }

    public synchronized StepEvaluation evaluate(
            ProcSnapshot procSnapshot, HookSignal hookSignal, long nowMillis) {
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

        // 1b. Deterministic Hook Signal Fusion (age-capped, future-skew-capped, turn-fresh)
        long hookAgeMs = (hookSignal != null && hookSignal.isPresent())
                ? (nowMillis - hookSignal.timestampMs())
                : Long.MAX_VALUE;
        HookSignal activeHook = (hookSignal != null
                && hookSignal.isPresent()
                && hookAgeMs <= HOOK_SIGNAL_MAX_AGE_MS
                && hookAgeMs >= -HOOK_SIGNAL_FUTURE_SKEW_MS
                && hookSignal.timestampMs() >= hookInvalidatedBeforeTsMs)
                ? hookSignal
                : null;
        boolean hookHasActiveSubagents = activeHook != null && activeHook.activeSubagents() > 0;
        boolean hookSaysNeedsInput = activeHook != null && isHookNeedsInput(activeHook.state());
        boolean hookSaysWorking = activeHook != null
                && (hookHasActiveSubagents || isHookWorking(activeHook.state()));
        boolean hookSaysTurnComplete = activeHook != null
                && !hookHasActiveSubagents
                && isHookTurnComplete(activeHook.state());

        if (hookSaysNeedsInput && activeHook.timestampMs() > lastProcessedHookNeedsInputTsMs) {
            lastProcessedHookNeedsInputTsMs = activeHook.timestampMs();
            ensureTurnStarted(nowMillis);
            String preview = sanitizeAlertPreview(activeHook.preview());
            String fpSource = !preview.isEmpty() ? preview : ("hook:" + activeHook.state() + ":" + activeHook.timestampMs());
            if (preview.isEmpty()) {
                PromptMatch tailMatch = getCachedPromptMatch(nonEmptyLines);
                if (tailMatch != null) {
                    preview = tailMatch.sanitizedPreview;
                    fpSource = tailMatch.fingerprintSource;
                }
            }
            return transitionAndMaybeEmitNeedsInput(
                    prevState, effectiveAgent, preview, fpSource, nowMillis, true);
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
            if (this.state == ActivityState.WORKING
                    && !hookHasActiveSubagents
                    && OSC_TASK_FINISHED_PATTERN.matcher(combinedOsc).find()) {
                this.state = ActivityState.TASK_FINISHED;
                this.cleanBellPending = false;
                this.oscProgressClearedFastTrack = false;
                AlertEmission alert = null;
                boolean cooldownElapsed = lastFinishedAlertAtMs < 0L
                        || (nowMillis - lastFinishedAlertAtMs) >= TASK_FINISHED_COOLDOWN_MS;
                if (currentTurnId > lastFinishedAlertedTurnId && cooldownElapsed) {
                    lastFinishedAlertedTurnId = currentTurnId;
                    lastFinishedAlertAtMs = nowMillis;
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

        // F3: Expire crashed-subagent hook lock after ~60s of complete silence at a clean idle prompt
        if (hookHasActiveSubagents
                && proc.activeToolChildCount() == 0
                && !w2.hardWorkingChrome
                && !w2.softEscToCancel
                && !w2.activeBackgroundTasks
                && !w2.brailleSpinner
                && !w3OscProgress
                && hasPositiveIdleAgentPrompt(nonEmptyLines)) {
            long lastSubagentActivityMs = Math.max(
                    activeHook.timestampMs(),
                    Math.max(lastOutputMillis, lastUserInputMillis));
            if ((nowMillis - lastSubagentActivityMs) >= HOOK_STALE_SUBAGENT_IDLE_OVERRIDE_MS) {
                hookHasActiveSubagents = false;
                hookSaysWorking = isHookWorking(activeHook.state())
                        && (nowMillis - activeHook.timestampMs()) < HOOK_STALE_SUBAGENT_IDLE_OVERRIDE_MS;
            }
        }

        boolean procExplicitActive;
        boolean screenExplicitActive;
        boolean streamingActive;
        boolean shellConfirmedIdleAtPrompt = false;
        if (effectiveAgent != AgentKind.NONE) {
            procExplicitActive = proc.activeToolChildCount() > 0;
            // F2: osc133CommandActive is scoped strictly to plain shells (AgentKind.NONE)
            screenExplicitActive =
                    w2.hardWorkingChrome
                            || w2.softEscToCancel
                            || w2.activeBackgroundTasks
                            || w2.brailleSpinner
                            || w3OscProgress
                            || hookSaysWorking;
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
                    && proc.activeToolChildCount() == 0
                    && !osc133CommandActive
                    && !hookSaysWorking;
            procExplicitActive = fgJobOwnsTty || proc.activeToolChildCount() > 0;
            screenExplicitActive = w3OscProgress || osc133CommandActive || hookSaysWorking;
            streamingActive = !shellConfirmedIdleAtPrompt
                    && lastCommandSubmitAtMs >= 0L
                    && lastNonEchoOutputMillis >= lastCommandSubmitAtMs
                    && (nowMillis - lastNonEchoOutputMillis) < STREAMING_OUTPUT_ACTIVE_WINDOW_MS;
        }
        boolean explicitActive = procExplicitActive || screenExplicitActive;

        // 3b. Deterministic Hook Signal Turn Completion (when activeSubagents == 0 and no live work remains)
        if (hookSaysTurnComplete
                && activeHook.timestampMs() > lastProcessedHookCompleteTsMs
                && (this.state != ActivityState.WORKING || activeHook.timestampMs() >= turnStartedAtMs)
                && proc.activeToolChildCount() == 0
                && !w2.hardWorkingChrome
                && !w2.softEscToCancel
                && !w2.activeBackgroundTasks
                && !w2.brailleSpinner
                && !w2.hardInterruptFooter
                && !streamingActive
                && (effectiveAgent != AgentKind.NONE || !osc133CommandActive)) {
            lastProcessedHookCompleteTsMs = activeHook.timestampMs();
            if (this.state == ActivityState.IDLE || this.state == ActivityState.TASK_FINISHED) {
                startNewTurn(nowMillis);
            }
            this.cleanBellPending = false;
            this.oscProgressClearedFastTrack = false;
            this.osc133CommandEndedFastTrack = false;
            this.agentIdlePromptStableSinceMs = -1L;
            this.lastCommandSubmitAtMs = -1L;
            this.streamingPrintableChars = 0;
            this.idleSubstantiveViewportFingerprint = currentSubstantiveFp;
            this.state = ActivityState.TASK_FINISHED;
            AlertEmission alert = null;
            if (currentTurnId > lastFinishedAlertedTurnId) {
                lastFinishedAlertedTurnId = currentTurnId;
                lastFinishedAlertAtMs = nowMillis;
                String preview = sanitizeAlertPreview(activeHook.preview());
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

        // 4. Visual Blocker / Approval Heuristics (NEEDS_INPUT)
        boolean typingSettled = lastUserInputMillis < 0L
                || userInputSubmittedLine
                || (nowMillis - lastUserInputMillis) >= USER_TYPING_QUIESCENCE_MS;
        long requiredInputQuiescence = cleanBellPending
                ? NEEDS_INPUT_BELL_FAST_QUIESCENCE_MS
                : NEEDS_INPUT_QUIESCENCE_MS;
        boolean outputQuiescentForPrompt = lastOutputMillis >= 0L
                && (nowMillis - lastOutputMillis) >= requiredInputQuiescence;

        if (awaitingPostApprovalRedraw) {
            boolean viewportChangedSinceApproval = shadowBuffer.outputRevision() != approvalViewportRevision
                    && lastOutputMillis > lastApprovalInputAtMs;
            boolean graceElapsed = lastApprovalInputAtMs >= 0L
                    && (nowMillis - lastApprovalInputAtMs) >= POST_APPROVAL_REDRAW_GRACE_MS;
            if (viewportChangedSinceApproval || graceElapsed) {
                PromptMatch curPrompt = getCachedPromptMatch(nonEmptyLines);
                String curFp = curPrompt == null ? "" : normalizePromptFingerprint(curPrompt.fingerprintSource);
                boolean stillSamePrompt = !curFp.isEmpty() && curFp.equals(lastAlertedPromptFingerprint);
                if (!stillSamePrompt || (graceElapsed && viewportChangedSinceApproval)) {
                    awaitingPostApprovalRedraw = false;
                    resumedWorkingSinceLastPrompt = true;
                }
            }
        }

        if (!shellConfirmedIdleAtPrompt && typingSettled && outputQuiescentForPrompt) {
            PromptMatch promptMatch = getCachedPromptMatch(nonEmptyLines);
            if (promptMatch != null
                    && ((!w2.hardWorkingChrome && !w2.brailleSpinner) || promptMatch.highConfidenceInteractive)) {
                String matchFp = normalizePromptFingerprint(promptMatch.fingerprintSource);
                boolean sameAsJustApproved = awaitingPostApprovalRedraw
                        && !matchFp.isEmpty()
                        && matchFp.equals(lastAlertedPromptFingerprint);
                if (!sameAsJustApproved) {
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
            if (effectiveAgent != AgentKind.NONE && hasPositiveIdleAgentPrompt(nonEmptyLines)) {
                this.persistentPromptObservedDuringTurn = true;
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
                this.turnLastExplicitWorkWasProc = procExplicitActive;
                this.lastExplicitWorkSubstantiveFp = currentSubstantiveFp;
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
                        || w3OscProgress
                        || hookSaysWorking;
                // F2: Never allow OSC 133;D from a sub-command to bypass hasPositiveIdleAgentPrompt inside an agentic CLI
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
                // F8: When a persistent bottom ❯ prompt was continuously visible during work and no substantive
                // new assistant output arrived after explicit work ended, require a 12s settle window so 8-10s
                // silent LLM reasoning pauses between tool calls do not prematurely emit TASK_FINISHED.
                boolean substantiveOutputAfterExplicitWork =
                        !currentSubstantiveFp.equals(lastExplicitWorkSubstantiveFp)
                                && (!turnLastExplicitWorkWasProc
                                        || (explicitWorkEndedAtMs >= 0L
                                                && lastNonEchoOutputInTurnAtMs > explicitWorkEndedAtMs));
                boolean isBootstrappedIdleSidecar = bootstrapped && !hasObservedLiveActivitySinceBootstrap;
                long requiredAgentSettleMs = (persistentPromptObservedDuringTurn
                        && !substantiveOutputAfterExplicitWork
                        && !isBootstrappedIdleSidecar)
                        ? AGENT_PERSISTENT_PROMPT_THINK_SETTLE_MS
                        : AGENT_TURN_END_SETTLE_MS;
                long stableElapsedMs = nowMillis - this.agentIdlePromptStableSinceMs;
                if (stableElapsedMs < requiredAgentSettleMs) {
                    return new StepEvaluation(
                            prevState, this.state, effectiveAgent, this.activeCommand, prevState != this.state, null);
                }
            } else {
                long silenceAnchorMs = Math.max(effectiveWorkEndAtMs, lastNonEchoOutputMillis);
                long requiredFinishQuiescence = (cleanBellPending || oscProgressClearedFastTrack || osc133CommandEndedFastTrack)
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
            this.osc133CommandEndedFastTrack = false;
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
        s = BOX_DRAWING_STRIP.matcher(s).replaceAll(" ");
        s = INLINE_TUI_CHROME_STRIP.matcher(s).replaceAll(" ");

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
        while (!cleaned.isEmpty() && (cleaned.charAt(0) == '·' || cleaned.charAt(0) == '|')) {
            cleaned = cleaned.substring(1).trim();
        }
        while (!cleaned.isEmpty() && (cleaned.charAt(cleaned.length() - 1) == '·' || cleaned.charAt(cleaned.length() - 1) == '|')) {
            cleaned = cleaned.substring(0, cleaned.length() - 1).trim();
        }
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
        awaitingPostApprovalRedraw = false;
        pausePromptLatched = false;
        lastApprovalInputAtMs = -1L;
        approvalViewportRevision = -1L;
        persistentPromptObservedDuringTurn = false;
        turnLastExplicitWorkWasProc = false;
        lastExplicitWorkSubstantiveFp = "";
        oscProgressClearedFastTrack = false;
        osc133CommandEndedFastTrack = false;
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
        this.pausePromptLatched = (rawFingerprintText != null
                        && PAUSE_ANY_KEY_PROMPT_PATTERN.matcher(rawFingerprintText).find())
                || (sanitizedPreview != null
                        && PAUSE_ANY_KEY_PROMPT_PATTERN.matcher(sanitizedPreview).find());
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
            if (c == '❯' || c == '›') {
                continue;
            }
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

    private record W2ViewportRaw(
            boolean hard,
            boolean hardInterrupt,
            boolean softCancel,
            boolean activeBgTasks,
            boolean brailleSpinnerInBottomChrome,
            boolean upperBrailleSpinner,
            char observedSpinner,
            boolean spinnerPairedWithCompanion) {}

    private PromptMatch getCachedPromptMatch(List<String> nonEmptyLines) {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedPromptRevision) {
            return cachedPromptMatch;
        }
        PromptMatch m = matchNeedsInputTail(nonEmptyLines);
        cachedPromptMatch = m;
        cachedPromptRevision = rev;
        return m;
    }

    private W2ViewportRaw getCachedW2ViewportRaw(List<String> nonEmptyLines, String latestTitle) {
        long rev = shadowBuffer.outputRevision();
        if (rev == cachedW2Revision && Objects.equals(cachedW2Title, latestTitle) && cachedW2Raw != null) {
            return cachedW2Raw;
        }
        boolean hard = false;
        boolean hardInterrupt = false;
        boolean softCancel = false;
        boolean activeBgTasks = false;
        boolean brailleSpinnerInBottomChrome = false;
        boolean upperBrailleSpinner = false;
        char observedSpinner = 0;
        boolean spinnerPairedWithCompanion = false;
        boolean sawFinishedProseBelow = false;
        boolean sawIdlePromptAtBottom = false;

        int n = nonEmptyLines.size();
        for (int i = n - 1; i >= 0; i--) {
            String line = nonEmptyLines.get(i);
            String trimmed = line.trim();
            boolean isIdlePromptLine = BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()
                    || BARE_IDLE_PROMPT_LINE.matcher(line).matches();
            if (isIdlePromptLine && !sawFinishedProseBelow) {
                sawIdlePromptAtBottom = true;
            }
            if (isIdlePromptLine
                    || BOXED_PROMPT_TOP_BORDER_LINE.matcher(trimmed).matches()
                    || TUI_DIVIDER_OR_BOX_BORDER_LINE.matcher(trimmed).matches()
                    || TUI_PASSIVE_FOOTER_LINE.matcher(trimmed).find()
                    || TUI_SUB_ITEM_TREE_LINE.matcher(line).find()) {
                // F1: Only inspect passive footers in the active bottom chrome region (!sawFinishedProseBelow);
                // scrolled-up historical footers above finished summary prose must NOT trap WORKING forever.
                String unquotedFooter = stripInlineCodeAndDoubleQuotes(line);
                if (!sawFinishedProseBelow) {
                    if (ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquotedFooter).find()) {
                        activeBgTasks = true;
                    }
                    if (SOFT_CANCEL_HINT_PATTERN.matcher(unquotedFooter).find()
                            || ACTIVE_CTRL_C_HINT_PATTERN.matcher(unquotedFooter).find()) {
                        softCancel = true;
                    }
                    if (HARD_INTERRUPT_HINT_PATTERN.matcher(unquotedFooter).find()) {
                        hard = true;
                        hardInterrupt = true;
                    }
                } else if (!IDLE_SHORTCUTS_FOOTER_PATTERN.matcher(trimmed).find()
                        && !trimmed.toLowerCase(Locale.ROOT).contains("% context left")
                        && ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquotedFooter).find()) {
                    activeBgTasks = true;
                }
                continue;
            }

            boolean isStaticProseBullet = STATIC_PROSE_BULLET_LINE.matcher(line).find();
            String unquotedLine = stripInlineCodeAndDoubleQuotes(line);
            boolean hasHardInterrupt = HARD_INTERRUPT_HINT_PATTERN.matcher(unquotedLine).find();
            boolean lineHasBraille = !isStaticProseBullet && BRAILLE_SPINNER_PATTERN.matcher(unquotedLine).find();
            boolean lineHasBgTasks = !isStaticProseBullet
                    && ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(unquotedLine).find();
            boolean lineHasSoft = SOFT_CANCEL_HINT_PATTERN.matcher(unquotedLine).find()
                    || ACTIVE_CTRL_C_HINT_PATTERN.matcher(unquotedLine).find();

            // F1: Braille spinners in the active bottom chrome bar remain persistent while agent is alive;
            // Braille spinners above finished prose require live animation or fresh output in scanW2Chrome().
            if (lineHasBraille) {
                if (!sawFinishedProseBelow) {
                    hard = true;
                    brailleSpinnerInBottomChrome = true;
                } else {
                    upperBrailleSpinner = true;
                }
            }
            if (lineHasBgTasks) {
                activeBgTasks = true;
            }

            boolean lineHasWorkingVerb = !isStaticProseBullet
                    && (WORKING_VERB_PATTERN.matcher(unquotedLine).find()
                            || AGENT_ACTIVE_TURN_STATUS_PATTERN.matcher(unquotedLine).find());
            Matcher sm = SPINNER_GLYPH_TOKEN_PATTERN.matcher(line);
            boolean hasSpinner = !isStaticProseBullet && sm.find();
            boolean spinnerHasCompanion = hasSpinner && SPINNER_COMPANION_PATTERN.matcher(line).find();

            if (hasHardInterrupt || lineHasWorkingVerb || lineHasSoft || spinnerHasCompanion) {
                if (!sawFinishedProseBelow) {
                    if (hasHardInterrupt || lineHasWorkingVerb) {
                        hard = true;
                    }
                    if (hasHardInterrupt) {
                        hardInterrupt = true;
                    }
                    if (lineHasSoft) {
                        softCancel = true;
                    }
                    if (hasSpinner && observedSpinner == 0) {
                        observedSpinner = sm.group(1).charAt(0);
                        if (spinnerHasCompanion) {
                            spinnerPairedWithCompanion = true;
                        }
                    }
                } else {
                    // Active streaming prose below a live Thinking.../esc-to-interrupt header (no idle prompt below)
                    // still marks TTL-bounded `hard` so 650ms streaming pauses do not false-preempt NEEDS_INPUT.
                    if (!sawIdlePromptAtBottom && (hasHardInterrupt || lineHasWorkingVerb)) {
                        hard = true;
                    }
                    if (lineHasBraille && hasSpinner && observedSpinner == 0) {
                        observedSpinner = sm.group(1).charAt(0);
                    }
                }
                continue;
            }

            if (lineHasBraille || lineHasBgTasks) {
                if (hasSpinner && observedSpinner == 0) {
                    observedSpinner = sm.group(1).charAt(0);
                }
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

        W2ViewportRaw raw = new W2ViewportRaw(
                hard, hardInterrupt, softCancel, activeBgTasks,
                brailleSpinnerInBottomChrome, upperBrailleSpinner,
                observedSpinner, spinnerPairedWithCompanion);
        cachedW2Raw = raw;
        cachedW2Revision = rev;
        cachedW2Title = latestTitle;
        return raw;
    }

    private W2Scan scanW2Chrome(List<String> nonEmptyLines, String latestTitle, long nowMillis) {
        W2ViewportRaw raw = getCachedW2ViewportRaw(nonEmptyLines, latestTitle);
        boolean hard = raw.hard;
        char observedSpinner = raw.observedSpinner;
        boolean spinnerAnimatedRecently = false;
        if (observedSpinner != 0) {
            if (lastSpinnerGlyph != 0 && lastSpinnerGlyph != observedSpinner) {
                lastSpinnerChangeAtMs = nowMillis;
            }
            lastSpinnerGlyph = observedSpinner;
            spinnerAnimatedRecently = lastSpinnerChangeAtMs >= 0L
                    && (nowMillis - lastSpinnerChangeAtMs) <= SPINNER_ANIM_TTL_MS;
            if (raw.spinnerPairedWithCompanion || spinnerAnimatedRecently) {
                hard = true;
            }
        } else {
            lastSpinnerGlyph = 0;
        }
        boolean w2Fresh = lastOutputMillis >= 0L
                && (nowMillis - lastOutputMillis) <= W2_SCREEN_CHROME_TTL_MS;
        boolean effectiveBraille = raw.brailleSpinnerInBottomChrome
                || (raw.upperBrailleSpinner && (spinnerAnimatedRecently || w2Fresh));
        if (effectiveBraille) {
            hard = true;
        }

        return new W2Scan(hard, raw.hardInterrupt, raw.softCancel, raw.activeBgTasks, effectiveBraille);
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

    private record PromptMatch(
            String sanitizedPreview,
            String fingerprintSource,
            boolean highConfidenceInteractive) {}

    private static boolean isHookNeedsInput(String state) {
        return "needs_input".equals(state)
                || "permission".equals(state)
                || "approval".equals(state)
                || "waiting_input".equals(state)
                || "notification_input".equals(state)
                || "input_required".equals(state);
    }

    private static boolean isHookWorking(String state) {
        return "working".equals(state)
                || "running".equals(state)
                || "subagent_start".equals(state)
                || "subagents_running".equals(state)
                || "busy".equals(state)
                || "in_progress".equals(state)
                || "delegating".equals(state);
    }

    private static boolean isHookTurnComplete(String state) {
        return "turn_complete".equals(state)
                || "stop".equals(state)
                || "done".equals(state)
                || "finished".equals(state)
                || "completed".equals(state)
                || "idle".equals(state)
                || "subagent_stop".equals(state);
    }

    private static String stripInlineCodeAndDoubleQuotes(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        if (line.indexOf('`') < 0 && line.indexOf('"') < 0 && line.indexOf('\'') < 0) {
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
                || ONLY_CANCEL_HINTS_LINE.matcher(trimmed).matches()
                || INTERACTIVE_NAV_HINT_LINE.matcher(trimmed).find()) {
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
        boolean sawInteractiveNavHintBelow = false;

        while (effEnd > 0) {
            String cand = nonEmptyLines.get(effEnd - 1);
            String trimmed = cand.trim();
            if (INTERACTIVE_NAV_HINT_LINE.matcher(trimmed).find()) {
                sawInteractiveNavHintBelow = true;
            }
            if (isPassiveTuiFooterOrChromeLine(cand)) {
                effEnd--;
                continue;
            }
            if (BOXED_IDLE_PROMPT_LINE.matcher(trimmed).matches()) {
                sawBoxedIdlePromptBoundary = true;
                effEnd--;
                while (effEnd > 0 && isPassiveTuiFooterOrChromeLine(nonEmptyLines.get(effEnd - 1))) {
                    if (INTERACTIVE_NAV_HINT_LINE.matcher(nonEmptyLines.get(effEnd - 1)).find()) {
                        sawInteractiveNavHintBelow = true;
                    }
                    effEnd--;
                }
                break;
            }
            if (BARE_IDLE_PROMPT_LINE.matcher(cand).matches()) {
                sawBareIdlePromptAtBottom = true;
                effEnd--;
                while (effEnd > 0 && isPassiveTuiFooterOrChromeLine(nonEmptyLines.get(effEnd - 1))) {
                    if (INTERACTIVE_NAV_HINT_LINE.matcher(nonEmptyLines.get(effEnd - 1)).find()) {
                        sawInteractiveNavHintBelow = true;
                    }
                    effEnd--;
                }
                break;
            }
            break;
        }

        if (effEnd <= 0 || sawBoxedIdlePromptBoundary) {
            return null;
        }

        // F4: Detect open Markdown fenced code blocks (odd count of ``` / ~~~ fences above or around tail)
        boolean[] inCodeFence = new boolean[effEnd];
        boolean fenceOpen = false;
        for (int i = 0; i < effEnd; i++) {
            if (MARKDOWN_CODE_FENCE_LINE.matcher(nonEmptyLines.get(i)).find()) {
                inCodeFence[i] = true;
                fenceOpen = !fenceOpen;
            } else {
                inCodeFence[i] = fenceOpen;
            }
        }

        int tailStart = Math.max(0, effEnd - 8);
        List<String> tail = nonEmptyLines.subList(tailStart, effEnd);
        int tLen = tail.size();

        // 1. Structured multi-option approval menu (`1. Yes` .. `2. No` / `3. No`), permitted right above persistent `> `
        for (int i = 0; i < tLen; i++) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            if (NI1_MENU_OPT1.matcher(tail.get(i)).find()) {
                int opt2Idx = -1;
                boolean anyOptionFocused = MENU_FOCUS_MARKER_PREFIX.matcher(tail.get(i)).find();
                boolean strictCursorFocused = STRICT_CURSOR_FOCUS_PREFIX.matcher(tail.get(i)).find();
                for (int j = i + 1; j <= Math.min(tLen - 1, i + 5); j++) {
                    if (inCodeFence[tailStart + j]) {
                        break;
                    }
                    String optLine = tail.get(j);
                    if (MENU_FOCUS_MARKER_PREFIX.matcher(optLine).find()) {
                        anyOptionFocused = true;
                    }
                    if (STRICT_CURSOR_FOCUS_PREFIX.matcher(optLine).find()) {
                        strictCursorFocused = true;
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
                    if (strictCursorFocused
                            || (anyOptionFocused && (!sawBareIdlePromptAtBottom || sawInteractiveNavHintBelow || headerLooksLikePrompt))
                            || (!sawBareIdlePromptAtBottom && headerLooksLikePrompt)) {
                        String combined = (header.isEmpty() ? "" : header + " ")
                                + tail.get(i).trim() + "  " + tail.get(opt2Idx).trim();
                        boolean highConf = strictCursorFocused || sawInteractiveNavHintBelow;
                        return new PromptMatch(sanitizeAlertPreview(combined), combined, highConf);
                    }
                }
            }
        }

        // 1b. Cursor-focused numbered choice selector (`❯ 1. ...` + `2. ...`; rejects bare Markdown blockquotes `> 1. ...`)
        for (int i = 0; i < tLen; i++) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            String firstLine = tail.get(i);
            if (!NI1_MENU_INTERMEDIATE_OPT.matcher(firstLine).find()) {
                continue;
            }
            boolean anyFocused = MENU_FOCUS_MARKER_PREFIX.matcher(firstLine).find();
            boolean strictCursorFocused = STRICT_CURSOR_FOCUS_PREFIX.matcher(firstLine).find();
            int optCount = 1;
            int lastOpt = i;
            for (int j = i + 1; j <= Math.min(tLen - 1, i + 5); j++) {
                if (inCodeFence[tailStart + j]) {
                    break;
                }
                String optLine = tail.get(j);
                if (!NI1_MENU_INTERMEDIATE_OPT.matcher(optLine).find()) {
                    break;
                }
                if (MENU_FOCUS_MARKER_PREFIX.matcher(optLine).find()) {
                    anyFocused = true;
                }
                if (STRICT_CURSOR_FOCUS_PREFIX.matcher(optLine).find()) {
                    strictCursorFocused = true;
                }
                optCount++;
                lastOpt = j;
            }
            if (anyFocused && optCount >= 2 && lastOpt >= tLen - 2) {
                String header = (i > 0) ? tail.get(i - 1) : "";
                String unquotedHeader = stripInlineCodeAndDoubleQuotes(header);
                boolean headerIsApprovalOrChoice = !unquotedHeader.isBlank()
                        && (NI1_APPROVAL_QUESTION.matcher(unquotedHeader).find()
                                || NI2_HEADER.matcher(unquotedHeader).matches());
                boolean allowed = strictCursorFocused
                        || (!sawBareIdlePromptAtBottom && (sawInteractiveNavHintBelow || headerIsApprovalOrChoice));
                if (allowed) {
                    String combined = (header.isEmpty() ? "" : header.trim() + " ")
                            + tail.get(i).trim() + "  " + tail.get(i + 1).trim();
                    boolean highConf = strictCursorFocused || sawInteractiveNavHintBelow;
                    return new PromptMatch(sanitizeAlertPreview(combined), combined, highConf);
                }
            }
        }

        // 1c. Unnumbered arrow-key approval picker (`❯ Allow once` / `Allow for this session` / `Deny`)
        for (int i = 0; i < tLen; i++) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            String firstLine = tail.get(i);
            if (!NI1_UNNUMBERED_OPT1.matcher(firstLine).find()) {
                continue;
            }
            boolean anyFocused = UNNUMBERED_FOCUS_MARKER_PREFIX.matcher(firstLine).find();
            boolean strictCursorFocused = STRICT_CURSOR_FOCUS_PREFIX.matcher(firstLine).find();
            int opt2Idx = -1;
            for (int j = i + 1; j <= Math.min(tLen - 1, i + 5); j++) {
                if (inCodeFence[tailStart + j]) {
                    break;
                }
                String optLine = tail.get(j);
                if (UNNUMBERED_FOCUS_MARKER_PREFIX.matcher(optLine).find()) {
                    anyFocused = true;
                }
                if (STRICT_CURSOR_FOCUS_PREFIX.matcher(optLine).find()) {
                    strictCursorFocused = true;
                }
                if (NI1_UNNUMBERED_OPT2.matcher(optLine).find()) {
                    opt2Idx = j;
                    break;
                }
                if (!NI1_UNNUMBERED_OPT1.matcher(optLine).find()) {
                    break;
                }
            }
            if (opt2Idx >= 0 && opt2Idx >= tLen - 2 && anyFocused
                    && (strictCursorFocused || sawInteractiveNavHintBelow || !sawBareIdlePromptAtBottom)) {
                String header = (i > 0) ? tail.get(i - 1) : "";
                String combined = (header.isEmpty() ? "" : header.trim() + " ")
                        + tail.get(i).trim() + "  " + tail.get(opt2Idx).trim();
                boolean highConf = strictCursorFocused || sawInteractiveNavHintBelow;
                return new PromptMatch(sanitizeAlertPreview(combined), combined, highConf);
            }
        }

        if (sawBareIdlePromptAtBottom) {
            return null;
        }

        String bottomLine = tail.get(tLen - 1);
        if (!inCodeFence[tailStart + tLen - 1]) {
            String unquotedBottom = stripInlineCodeAndDoubleQuotes(bottomLine);
            boolean isAuthOrSsh = NI3_AUTH_TAIL.matcher(unquotedBottom).find()
                    || NI3_SSH_TAIL.matcher(unquotedBottom).find();
            boolean isCodeIndented = bottomLine.startsWith("    ") || bottomLine.startsWith("\t");
            if (isAuthOrSsh) {
                return new PromptMatch(sanitizeAlertPreview(bottomLine), bottomLine, true);
            }
            if (!isCodeIndented
                    && (NI3_YN_TAIL.matcher(unquotedBottom).find()
                            || NI3_PAUSE_OVERWRITE_TAIL.matcher(unquotedBottom).find())) {
                return new PromptMatch(sanitizeAlertPreview(bottomLine), bottomLine, sawInteractiveNavHintBelow);
            }
        }

        for (int i = Math.max(0, tLen - 4); i < tLen; i++) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            String line = tail.get(i);
            if (CLI_HELP_OPTION_LINE.matcher(line).find()
                    || line.startsWith("    ")
                    || line.startsWith("\t")) {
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
                    return new PromptMatch(sanitizeAlertPreview(raw), raw, sawInteractiveNavHintBelow);
                }
            }
        }

        for (int i = 0; i < tLen; i++) {
            if (inCodeFence[tailStart + i]) {
                continue;
            }
            String headerLine = tail.get(i);
            if (headerLine.startsWith("    ") || headerLine.startsWith("\t")) {
                continue;
            }
            String unquotedHeader = stripInlineCodeAndDoubleQuotes(headerLine);
            if (NI2_HEADER.matcher(unquotedHeader).matches()) {
                int lastOpt = -1;
                int optCount = 0;
                for (int j = i + 1; j <= Math.min(tLen - 1, i + 4); j++) {
                    if (inCodeFence[tailStart + j]) {
                        break;
                    }
                    if (NI2_OPTION_LINE.matcher(tail.get(j)).find()) {
                        optCount++;
                        lastOpt = j;
                    }
                }
                if (optCount >= 1 && lastOpt >= tLen - 2) {
                    String raw = tail.get(i).trim() + " " + tail.get(i + 1).trim();
                    return new PromptMatch(sanitizeAlertPreview(raw), raw, sawInteractiveNavHintBelow);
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
                    || IDLE_AGENT_PLACEHOLDER_LINE.matcher(ln).matches()
                    || isPassiveTuiFooterOrChromeLine(raw)) {
                continue;
            }
            if (SOFT_CANCEL_HINT_PATTERN.matcher(ln).find()
                    || HARD_INTERRUPT_HINT_PATTERN.matcher(ln).find()
                    || ACTIVE_BACKGROUND_TASKS_PATTERN.matcher(ln).find()
                    || BRAILLE_SPINNER_PATTERN.matcher(ln).find()) {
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

    private boolean isActivePausePromptLatched() {
        if (state != ActivityState.NEEDS_INPUT) {
            return false;
        }
        if (pausePromptLatched) {
            return true;
        }
        List<String> nonEmpty = collectNonEmptyLines(getViewportPlainLines());
        int start = Math.max(0, nonEmpty.size() - 4);
        for (int i = start; i < nonEmpty.size(); i++) {
            if (PAUSE_ANY_KEY_PROMPT_PATTERN.matcher(nonEmpty.get(i)).find()) {
                return true;
            }
        }
        return false;
    }

    private static boolean isKittyEscapeCsiU(byte[] b) {
        return matchesKittyCsiUCode(b, 0, "27");
    }

    private static boolean isKittyEnterCsiU(byte[] b, int offset) {
        return matchesKittyCsiUCode(b, offset, "13");
    }

    private static boolean matchesKittyCsiUCode(byte[] b, int offset, String codeDigits) {
        int codeLen = codeDigits.length();
        // Minimum: ESC [ <codeDigits> u
        if (b == null || b.length - offset < codeLen + 3) {
            return false;
        }
        if ((b[offset] & 0xFF) != 0x1B || (b[offset + 1] & 0xFF) != '[') {
            return false;
        }
        for (int i = 0; i < codeLen; i++) {
            if ((b[offset + 2 + i] & 0xFF) != codeDigits.charAt(i)) {
                return false;
            }
        }
        int idx = offset + 2 + codeLen;
        if (idx == b.length - 1 && (b[idx] & 0xFF) == 'u') {
            return true;
        }
        if ((b[idx] & 0xFF) != ';' && (b[idx] & 0xFF) != ':') {
            return false;
        }
        idx++;
        if (idx >= b.length - 1 || (b[b.length - 1] & 0xFF) != 'u') {
            return false;
        }
        for (int i = idx; i < b.length - 1; i++) {
            int c = b[i] & 0xFF;
            boolean ok = (c >= '0' && c <= '9') || c == ';' || c == ':';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private void resetApproxEscapeCounterState() {
        approxInEsc = false;
        approxInCsi = false;
        approxInOsc = false;
        approxOscSawEsc = false;
        approxEscapeLen = 0;
    }

    int countApproxPrintableBytes(byte[] chunk, int offset, int length) {
        int count = 0;
        int end = offset + length;
        for (int i = offset; i < end; i++) {
            int b = chunk[i] & 0xFF;
            if (approxInOsc) {
                if (approxOscSawEsc) {
                    approxOscSawEsc = false;
                    approxInOsc = false;
                    approxEscapeLen = 0;
                    if (b == '\\') {
                        continue;
                    }
                    if (b == '[') {
                        approxInCsi = true;
                    } else if (b == ']') {
                        approxInOsc = true;
                    }
                    continue;
                }
                if (b == 0x07 || b == 0x9C || b == 0x18 || b == 0x1A) {
                    approxInOsc = false;
                    approxEscapeLen = 0;
                } else if (b == 0x1B) {
                    approxOscSawEsc = true;
                } else if (++approxEscapeLen >= 4096) {
                    approxInOsc = false;
                    approxEscapeLen = 0;
                }
                continue;
            }
            if (approxInCsi) {
                if (b == 0x18 || b == 0x1A) {
                    approxInCsi = false;
                    approxEscapeLen = 0;
                } else if (b == 0x1B) {
                    approxInCsi = false;
                    approxInEsc = true;
                    approxEscapeLen = 0;
                } else if (b >= 0x40 && b <= 0x7E) {
                    approxInCsi = false;
                    approxEscapeLen = 0;
                } else if (b >= 0x20 && b <= 0x3F) {
                    if (++approxEscapeLen >= 256) {
                        approxInCsi = false;
                        approxEscapeLen = 0;
                    }
                } else if (b >= 0x20 && b != 0x7F) {
                    approxInCsi = false;
                    approxEscapeLen = 0;
                }
                continue;
            }
            if (approxInEsc) {
                approxInEsc = false;
                approxEscapeLen = 0;
                if (b == '[') {
                    approxInCsi = true;
                } else if (b == ']') {
                    approxInOsc = true;
                }
                continue;
            }
            if (b == 0x1B) {
                approxInEsc = true;
            } else if (b >= 0x20 && b != 0x7F && (b & 0xC0) != 0x80) {
                count++;
            }
        }
        return count;
    }
}
