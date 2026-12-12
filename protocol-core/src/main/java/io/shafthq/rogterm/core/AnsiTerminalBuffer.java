package io.shafthq.rogterm.core;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.AbstractList;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.RandomAccess;

/**
 * Streaming UTF-8 + full 2D VT100 / xterm-256color / 24-bit TrueColor ANSI terminal emulator
 * with DECAWM (?7h/?7l) delayed pending-wrap (xenl), bidirectional horizontal paragraph reflow,
 * LNM (20h/20l) vertical line-feed fidelity, East Asian / Emoji ZWJ / Regional Flag / VS16 2-cell
 * grapheme clustering, DECSTBM sticky scroll regions, independent primary/alt-screen DECSC &
 * ?1049h/?1049l cursor+SGR slots, synchronized TUI output (?2026h/?2026l), and a 20,000-line
 * virtual scrollback history buffer.
 */
public final class AnsiTerminalBuffer {

    public static final int DEFAULT_MAX_LINES = 20_000;
    public static final int DEFAULT_FG_ARGB = 0xFFF2F7FF;
    public static final int DEFAULT_BG_ARGB = 0xFF06080D;
    public static final int COMMAND_BUBBLE_FG_ARGB = 0xFF58A6FF;
    public static final int COMMAND_BUBBLE_BG_ARGB = 0xFF161B22;

    public static final int MIN_TERMINAL_COLS = 20;
    public static final int MAX_TERMINAL_COLS = 240;
    public static final int MIN_TERMINAL_ROWS = 5;
    public static final int MAX_TERMINAL_ROWS = 200;

    private static final int DEFAULT_COLS = 96;
    private static final int DEFAULT_ROWS = 36;
    private static final int MIN_COLS = MIN_TERMINAL_COLS;
    private static final int MAX_OSC99_DRAFTS = 8;

    public static int clampCols(int cols) {
        return Math.max(MIN_TERMINAL_COLS, Math.min(MAX_TERMINAL_COLS, cols));
    }

    public static int clampRows(int rows) {
        return Math.max(MIN_TERMINAL_ROWS, Math.min(MAX_TERMINAL_ROWS, rows));
    }
    private static final int HOT_TAIL_THRESHOLD = 240;
    private static final int HOT_TAIL_TARGET_LINES = 180;
    private static final int HOT_TAIL_MAX_WALK_LINES = 320;

    public record ColdReflowJob(long generation, int targetCols, List<StyledLine> coldPrefix) {
        public ColdReflowJob {
            Objects.requireNonNull(coldPrefix, "coldPrefix must not be null");
        }
    }

    public record OscNotification(int oscCode, String title, String body, long sequence) {}

    public record OscProgressState(int state, int percent, long sequence) {}

    public record OscShellMark(char marker, int exitCode, long sequence) {}
    private static final int TAB_WIDTH = 8;
    private static final int MAX_CSI_CHARS = 256;
    private static final int MAX_OSC_CHARS = 4_096;
    private static final int MAX_STRING_IGNORE_CHARS = 65_536;
    private static final int MAX_REP_COUNT = 4_096;
    private static final long SYNC_OUTPUT_TIMEOUT_NANOS = 150_000_000L;

    private static final int FLAG_BOLD = 1;
    private static final int FLAG_ITALIC = 1 << 1;
    private static final int FLAG_UNDERLINE = 1 << 2;
    private static final int FLAG_STRIKETHROUGH = 1 << 3;
    private static final int FLAG_DIM = 1 << 4;

    private static final int WIDE_CONT_CELL = -1;

    private static final int[] XTERM_256_PALETTE = buildXterm256Palette();

    public static final class StyledSpan {
        private final String text;
        private final int fgArgb;
        private final int bgArgb;
        private final boolean bold;
        private final boolean italic;
        private final boolean underline;
        private final boolean strikethrough;
        private final boolean dim;

        public StyledSpan(
                String text,
                int fgArgb,
                int bgArgb,
                boolean bold,
                boolean italic,
                boolean underline,
                boolean strikethrough,
                boolean dim
        ) {
            if (text == null) {
                throw new IllegalArgumentException("StyledSpan text must not be null");
            }
            this.text = text;
            this.fgArgb = fgArgb;
            this.bgArgb = bgArgb;
            this.bold = bold;
            this.italic = italic;
            this.underline = underline;
            this.strikethrough = strikethrough;
            this.dim = dim;
        }

        public String text() { return text; }
        public int fgArgb() { return fgArgb; }
        public int bgArgb() { return bgArgb; }
        public boolean bold() { return bold; }
        public boolean italic() { return italic; }
        public boolean underline() { return underline; }
        public boolean strikethrough() { return strikethrough; }
        public boolean dim() { return dim; }

        int flagsMask() {
            int f = 0;
            if (bold) f |= FLAG_BOLD;
            if (italic) f |= FLAG_ITALIC;
            if (underline) f |= FLAG_UNDERLINE;
            if (strikethrough) f |= FLAG_STRIKETHROUGH;
            if (dim) f |= FLAG_DIM;
            return f;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof StyledSpan s)) return false;
            return fgArgb == s.fgArgb && bgArgb == s.bgArgb && bold == s.bold
                    && italic == s.italic && underline == s.underline
                    && strikethrough == s.strikethrough && dim == s.dim
                    && text.equals(s.text);
        }

        @Override
        public int hashCode() {
            return Objects.hash(text, fgArgb, bgArgb, bold, italic, underline, strikethrough, dim);
        }
    }

    public static final class StyledLine {
        private final long lineId;
        private final List<StyledSpan> spans;
        private final boolean isCommandBubble;
        private final String timestamp;
        private final boolean softWrapped;
        private final int cursorCol;
        private int cachedHashCode;

        public StyledLine(
                long lineId,
                List<StyledSpan> spans,
                boolean isCommandBubble,
                String timestamp
        ) {
            this(lineId, spans, isCommandBubble, timestamp, false, -1);
        }

        public StyledLine(
                long lineId,
                List<StyledSpan> spans,
                boolean isCommandBubble,
                String timestamp,
                boolean softWrapped
        ) {
            this(lineId, spans, isCommandBubble, timestamp, softWrapped, -1);
        }

        public StyledLine(
                long lineId,
                List<StyledSpan> spans,
                boolean isCommandBubble,
                String timestamp,
                boolean softWrapped,
                int cursorCol
        ) {
            this.lineId = lineId;
            if (spans == null || spans.isEmpty()) {
                this.spans = Collections.emptyList();
            } else {
                this.spans = Collections.unmodifiableList(new ArrayList<>(spans));
            }
            this.isCommandBubble = isCommandBubble;
            this.timestamp = timestamp == null ? "" : timestamp;
            this.softWrapped = softWrapped;
            this.cursorCol = cursorCol;
        }

        private StyledLine(long lineId, List<StyledSpan> immutableSpans, boolean softWrapped, int cursorCol) {
            this.lineId = lineId;
            this.spans = immutableSpans;
            this.isCommandBubble = false;
            this.timestamp = "";
            this.softWrapped = softWrapped;
            this.cursorCol = cursorCol;
        }

        public StyledLine withCursorCol(int activeCursorCol) {
            if (this.cursorCol == activeCursorCol) {
                return this;
            }
            return new StyledLine(this.lineId, this.spans, this.isCommandBubble, this.timestamp, this.softWrapped, activeCursorCol);
        }

        public long lineId() { return lineId; }
        public long lineNumber() { return lineId; }
        public List<StyledSpan> spans() { return spans; }
        public boolean isCommandBubble() { return isCommandBubble; }
        public String timestamp() { return timestamp; }
        public boolean softWrapped() { return softWrapped; }
        public int cursorCol() { return cursorCol; }

        public String plainText() {
            if (spans.isEmpty()) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            for (StyledSpan span : spans) {
                sb.append(span.text());
            }
            return sb.toString();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof StyledLine other)) return false;
            return lineId == other.lineId
                    && isCommandBubble == other.isCommandBubble
                    && softWrapped == other.softWrapped
                    && cursorCol == other.cursorCol
                    && timestamp.equals(other.timestamp)
                    && spans.equals(other.spans);
        }

        @Override
        public int hashCode() {
            int h = cachedHashCode;
            if (h == 0) {
                h = Objects.hash(lineId, isCommandBubble, softWrapped, cursorCol, timestamp, spans);
                if (h == 0) {
                    h = 1;
                }
                cachedHashCode = h;
            }
            return h;
        }
    }

    private enum ParserState {
        GROUND,
        ESC,
        ESC_CHARSET,
        CSI,
        OSC,
        OSC_ESC,
        STRING_IGNORE,
        STRING_IGNORE_ESC
    }

    private static final class SavedCursorState {
        int row = 0;
        int col = 0;
        boolean pendingWrap = false;
        boolean autoWrapMode = true;
        boolean originMode = false;
        int fgArgb = DEFAULT_FG_ARGB;
        int bgArgb = DEFAULT_BG_ARGB;
        int flags = 0;
        boolean inverse = false;

        void reset() {
            row = 0;
            col = 0;
            pendingWrap = false;
            autoWrapMode = true;
            originMode = false;
            fgArgb = DEFAULT_FG_ARGB;
            bgArgb = DEFAULT_BG_ARGB;
            flags = 0;
            inverse = false;
        }
    }

    private static final class Osc99Draft {
        final StringBuilder title = new StringBuilder(64);
        final StringBuilder body = new StringBuilder(128);
        final StringBuilder pendingTitleBase64 = new StringBuilder();
        final StringBuilder pendingBodyBase64 = new StringBuilder();
    }

    private final int maxLines;
    private final HistoryBlockRing historyLines;

    // Streaming UTF-8 decoder state across arbitrary chunk boundaries
    private final CharsetDecoder utf8Decoder;
    private final ByteBuffer utf8InBuf;
    private final CharBuffer utf8OutBuf;
    private char pendingHighSurrogate;
    private boolean hasPendingHighSurrogate;

    // VT100 escape sequence state across arbitrary chunk boundaries
    private ParserState state = ParserState.GROUND;
    private final StringBuilder csiBuf = new StringBuilder(32);
    private final StringBuilder oscBuf = new StringBuilder(64);
    private boolean oscSawEsc = false;
    private int stringIgnoreLen = 0;
    private String latestTitle = "";
    public static final int MAX_RECENT_OSC_NOTIFICATIONS = 16;

    private long standaloneBellCount = 0L;
    private long oscSequenceCounter = 0L;
    private OscNotification latestOscNotification = null;
    private final ArrayDeque<OscNotification> recentOscNotifications =
            new ArrayDeque<>(MAX_RECENT_OSC_NOTIFICATIONS);
    private final LinkedHashMap<String, Osc99Draft> osc99Drafts =
            new LinkedHashMap<>(8, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Osc99Draft> eldest) {
                    return size() > MAX_OSC99_DRAFTS;
                }
            };
    private OscProgressState latestOscProgressState = null;
    private OscShellMark latestOscShellMark = null;

    // Current SGR attribute state
    private int curFgArgb = DEFAULT_FG_ARGB;
    private int curBgArgb = DEFAULT_BG_ARGB;
    private int curFlags = 0;
    private boolean curInverse = false;

    // Independent saved cursor + SGR + mode slots:
    // 1) primary screen DECSC (ESC 7 / ESC 8 / CSI s / CSI u)
    // 2) alternate screen DECSC (ESC 7 / ESC 8 / CSI s / CSI u)
    // 3) ?1049h / ?1049l primary screen save/restore slot
    private final SavedCursorState primaryDecscState = new SavedCursorState();
    private final SavedCursorState altDecscState = new SavedCursorState();
    private final SavedCursorState altEntryPrimaryState = new SavedCursorState();

    // 2D active viewport grid + DECSTBM sticky scroll margins + VT100 modes
    private long nextLineId = 1L;
    private int cols = DEFAULT_COLS;
    private int rows = DEFAULT_ROWS;
    private ArrayList<MutableLine> screen;
    private int cursorRow = 0;
    private int cursorCol = 0;
    private boolean pendingWrap = false;
    private boolean autoWrapMode = true;         // DECAWM (?7h default ON)
    private boolean lineFeedNewLineMode = false; // ECMA-48 LNM (20l default OFF: bare \n keeps cursorCol)
    private boolean cursorVisible = true;        // DECTCEM (?25h default ON)
    private boolean applicationCursorKeys = false; // DECCKM (?1h/?1l)
    private boolean bracketedPasteMode = false;    // Bracketed Paste (?2004h/?2004l)
    private int mouseTrackingMode = 0;             // DEC ?1000 / ?1002 / ?1003
    private boolean sgrMouseEncoding = false;      // DEC ?1006h/?1006l
    private boolean focusReportingEnabled = false; // DEC ?1004h/?1004l
    private long printableCodePointsWritten = 0L;
    private int primaryKittyFlags = 0;
    private int altKittyFlags = 0;
    private final int[] primaryKittyStack = new int[8];
    private int primaryKittyDepth = 0;
    private final int[] altKittyStack = new int[8];
    private int altKittyDepth = 0;
    private int scrollTop = 0;
    private int scrollBottom = DEFAULT_ROWS - 1;
    private boolean originMode = false;
    private int lastPrintedCodePoint = 0;

    // Grapheme cluster continuation state (ZWJ, Regional Indicator pairs, Skin-Tone, VS16)
    private int clusterRow = -1;
    private int clusterBaseCol = -1;
    private int clusterNextCursorCol = -1;
    private boolean clusterPendingWrap = false;
    private boolean clusterPendingZwj = false;
    private boolean clusterUnpairedRegional = false;
    private boolean clusterEmojiCapable = false;
    private boolean clusterModifierBase = false;

    // Alternate screen (?1049h / ?1049l / ?47h / ?1047h) state
    private boolean inAltScreen = false;
    private ArrayList<MutableLine> savedPrimaryScreen = null;
    private int savedPrimaryCols = DEFAULT_COLS;
    private int savedPrimaryScrollTop = 0;
    private int savedPrimaryScrollBottom = DEFAULT_ROWS - 1;

    // DEC ?2026h synchronized TUI frame batching & lock-free UI revision tracking
    private boolean syncOutputActive = false;
    private long syncStartNanos = 0L;
    private List<StyledLine> cachedSyncSnapshot = null;
    private volatile long outputRevision = 0L;
    private volatile String cachedPreviewLine = null;
    private volatile long geometryGeneration = 0L;
    private long pendingColdGeneration = -1L;
    private long evictedSinceHotResize = 0L;
    private long committedPrimaryLinesCounter = 0L;

    public AnsiTerminalBuffer() {
        this(DEFAULT_COLS, DEFAULT_ROWS, DEFAULT_MAX_LINES);
    }

    public AnsiTerminalBuffer(int maxLines) {
        this(DEFAULT_COLS, Math.min(DEFAULT_ROWS, Math.max(1, maxLines)), maxLines);
    }

    private int clampEffectiveRows(int candidateRows) {
        int minEff = Math.min(MIN_TERMINAL_ROWS, maxLines);
        int maxEff = Math.min(MAX_TERMINAL_ROWS, maxLines);
        return Math.max(minEff, Math.min(maxEff, candidateRows));
    }

    public AnsiTerminalBuffer(int cols, int rows, int maxLines) {
        if (maxLines < 1) {
            throw new IllegalArgumentException("maxLines must be >= 1, got " + maxLines);
        }
        this.maxLines = maxLines;
        this.cols = clampCols(cols);
        this.rows = clampEffectiveRows(rows);
        this.scrollTop = 0;
        this.scrollBottom = this.rows - 1;
        this.historyLines = new HistoryBlockRing();
        this.screen = allocateBlankScreen(this.rows);
        this.utf8Decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        this.utf8InBuf = ByteBuffer.allocate(4_112);
        this.utf8OutBuf = CharBuffer.allocate(4_112);
    }

    private static ArrayList<MutableLine> allocateBlankScreen(int rowCount) {
        ArrayList<MutableLine> list = new ArrayList<>(rowCount);
        for (int i = 0; i < rowCount; i++) {
            list.add(new MutableLine());
        }
        return list;
    }

    /**
     * Atomically resets all terminal history, screen cells, parser state, UTF-8 stream state,
     * SGR attributes, and alternate-screen state to clean initial geometry {@code (newCols, newRows)}
     * before feeding a fresh reconnect scrollback replay.
     */
    public synchronized void resetForReplay(int newCols, int newRows) {
        this.cols = clampCols(newCols > 0 ? newCols : this.cols);
        int effRows = newRows > 0 ? newRows : this.rows;
        this.rows = clampEffectiveRows(effRows);
        this.historyLines.clear();
        this.screen = allocateBlankScreen(this.rows);
        this.savedPrimaryScreen = null;
        this.inAltScreen = false;
        this.savedPrimaryCols = this.cols;
        this.cursorRow = 0;
        this.cursorCol = 0;
        this.pendingWrap = false;
        this.autoWrapMode = true;
        this.lineFeedNewLineMode = false;
        this.cursorVisible = true;
        resetInputModes();
        this.originMode = false;
        this.scrollTop = 0;
        this.scrollBottom = this.rows - 1;
        this.savedPrimaryScrollTop = 0;
        this.savedPrimaryScrollBottom = this.rows - 1;
        this.lastPrintedCodePoint = 0;
        clearClusterState();
        resetAttributes();
        this.primaryDecscState.reset();
        this.altDecscState.reset();
        this.altEntryPrimaryState.reset();
        this.state = ParserState.GROUND;
        this.csiBuf.setLength(0);
        this.oscBuf.setLength(0);
        this.oscSawEsc = false;
        this.stringIgnoreLen = 0;
        this.utf8Decoder.reset();
        this.utf8InBuf.clear();
        this.utf8OutBuf.clear();
        this.hasPendingHighSurrogate = false;
        this.syncOutputActive = false;
        this.cachedSyncSnapshot = null;
        this.latestTitle = "";
        this.latestOscNotification = null;
        this.recentOscNotifications.clear();
        this.osc99Drafts.clear();
        this.latestOscProgressState = null;
        this.latestOscShellMark = null;
        this.committedPrimaryLinesCounter = 0L;
        this.printableCodePointsWritten = 0L;
        this.geometryGeneration++;
        this.pendingColdGeneration = -1L;
        this.evictedSinceHotResize = 0L;
        markDirty();
    }

    private void bumpRevision() {
        outputRevision++;
        cachedPreviewLine = null;
    }

    private void markDirty() {
        bumpRevision();
    }

    public long outputRevision() {
        return outputRevision;
    }

    public long geometryGeneration() {
        return geometryGeneration;
    }

    public synchronized void resize(int newCols, int newRows) {
        int targetCols = clampCols(newCols);
        int targetRows = newRows <= 0
                ? this.rows
                : clampEffectiveRows(newRows);
        if (targetCols == this.cols && targetRows == this.rows) {
            return;
        }
        this.geometryGeneration++;
        this.pendingColdGeneration = -1L;
        this.evictedSinceHotResize = 0L;
        clearClusterState();

        boolean fullRegion = (scrollTop == 0 && scrollBottom == this.rows - 1);

        if (targetCols != this.cols && !inAltScreen) {
            if (fullRegion) {
                reflowPrimaryBuffer(targetCols, targetRows);
                scrollTop = 0;
                scrollBottom = this.rows - 1;
            } else {
                reflowPrimaryBufferWithMargins(targetCols, targetRows);
            }
            bumpRevision();
            return;
        }

        if (targetCols != this.cols) {
            for (MutableLine ml : screen) {
                if (ml.length() > targetCols) {
                    ml.eraseFromCursorToEnd(targetCols);
                }
                ml.setSoftWrapped(false);
            }
            this.cols = targetCols;
            this.pendingWrap = false;
            this.cursorCol = clampRange(this.cursorCol, 0, this.cols - 1);
        } else {
            this.cursorCol = clampRange(this.cursorCol, 0, this.cols - 1);
        }

        if (targetRows == this.rows) {
            bumpRevision();
            return;
        }

        if (targetRows > this.rows) {
            while (screen.size() < targetRows) {
                screen.add(new MutableLine());
            }
        } else {
            while (screen.size() > targetRows) {
                MutableLine tail = screen.get(screen.size() - 1);
                if (!tail.touched && tail.length() == 0 && cursorRow < screen.size() - 1) {
                    screen.remove(screen.size() - 1);
                } else {
                    MutableLine top = screen.remove(0);
                    if (!inAltScreen) {
                        long fallbackId = Math.max(1L, this.nextLineId - 1L);
                        pushHistoryLine(top.toStyledLine((top.touched && top.lineId > 0L) ? top.lineId : fallbackId));
                    }
                    cursorRow = Math.max(0, cursorRow - 1);
                }
            }
        }
        this.rows = targetRows;
        if (fullRegion) {
            scrollTop = 0;
            scrollBottom = this.rows - 1;
        } else {
            scrollTop = clampRange(scrollTop, 0, this.rows - 1);
            scrollBottom = clampRange(scrollBottom, scrollTop, this.rows - 1);
        }
        cursorRow = clampRange(cursorRow, 0, this.rows - 1);
        bumpRevision();
    }

    /**
     * ADV2-UX-01: Two-phase sub-2ms immediate hot-tail reflow. Reflows active {@code screen} plus
     * ~180 trailing {@code historyLines} up to a hard-newline boundary synchronously, returning an
     * immutable {@link ColdReflowJob} for lock-free background cold-prefix reflow.
     */
    public synchronized ColdReflowJob resizeImmediateHotTail(int targetColsInput, int targetRowsInput) {
        int targetCols = clampCols(targetColsInput);
        int targetRows = targetRowsInput <= 0
                ? this.rows
                : clampEffectiveRows(targetRowsInput);
        if (targetCols == this.cols && targetRows == this.rows) {
            return null;
        }
        boolean fullRegion = (scrollTop == 0 && scrollBottom == this.rows - 1);
        if (targetCols == this.cols
                || inAltScreen
                || !fullRegion
                || historyLines.size() <= HOT_TAIL_THRESHOLD) {
            resize(targetCols, targetRows);
            return null;
        }

        StyledLine[] histArr = historyLines.toArray();
        int histTotal = histArr.length;
        int desiredHot = Math.max(HOT_TAIL_TARGET_LINES, targetRows * 3);
        int maxWalk = Math.max(HOT_TAIL_MAX_WALK_LINES, desiredHot + 140);
        int splitIdx = Math.max(0, histTotal - desiredHot);
        int minSplit = Math.max(0, histTotal - maxWalk);
        while (splitIdx > minSplit && histArr[splitIdx - 1].softWrapped()) {
            splitIdx--;
        }
        if (splitIdx <= 0) {
            resize(targetCols, targetRows);
            return null;
        }

        clearClusterState();
        int oldCols = this.cols;
        int clampedCurScreenRow = clampRange(this.cursorRow, 0, Math.max(0, screen.size() - 1));
        int cursorLogicalColInRow = this.pendingWrap
                ? oldCols
                : clampRange(this.cursorCol, 0, oldCols - 1);
        int lastActiveRow = Math.max(findLastActiveScreenRow(), clampedCurScreenRow);
        long fallbackLineId = Math.max(1L, this.nextLineId - 1L);

        int hotHistCount = histTotal - splitIdx;
        ArrayList<ReflowItem> reflowedHot = new ArrayList<>(hotHistCount + lastActiveRow + 8);
        ParagraphAccumulator para = new ParagraphAccumulator();
        MutableLine scratchDecode = new MutableLine();
        int[] cursorOut = new int[]{-1, 0, 0};

        int directCutoff = Math.max(0, hotHistCount - targetRows - 4);
        for (int i = splitIdx; i < histTotal; i++) {
            StyledLine h = histArr[i];
            boolean emitDirect = ((i - splitIdx) < directCutoff);
            if (h.isCommandBubble()) {
                if (!para.isEmpty()) {
                    para.flushTo(targetCols, autoWrapMode, reflowedHot, cursorOut, emitDirect, fallbackLineId);
                }
                reflowedHot.add(new ReflowItem(h, null, null));
            } else {
                decodeStyledLineIntoMutable(h, scratchDecode);
                para.appendRow(scratchDecode, false, 0);
                if (!scratchDecode.softWrapped) {
                    para.flushTo(targetCols, autoWrapMode, reflowedHot, cursorOut, emitDirect, fallbackLineId);
                }
            }
        }

        for (int r = 0; r <= lastActiveRow && r < screen.size(); r++) {
            MutableLine ml = screen.get(r);
            boolean isCursorRow = (r == clampedCurScreenRow);
            para.appendRow(ml, isCursorRow, cursorLogicalColInRow);
            if (!ml.softWrapped || r == lastActiveRow) {
                para.flushTo(targetCols, autoWrapMode, reflowedHot, cursorOut, false, fallbackLineId);
            }
        }
        if (!para.isEmpty()) {
            para.flushTo(targetCols, autoWrapMode, reflowedHot, cursorOut, false, fallbackLineId);
        }

        if (reflowedHot.size() < targetRows) {
            resize(targetCols, targetRows);
            return null;
        }

        List<StyledLine> coldPrefix = new ArrayList<>(splitIdx);
        for (int i = 0; i < splitIdx; i++) {
            coldPrefix.add(histArr[i]);
        }

        int newCursorGlobalIdx = 0;
        int newCursorCol = 0;
        boolean newPendingWrap = false;
        if (cursorOut[0] >= 0) {
            newCursorGlobalIdx = cursorOut[0];
            newCursorCol = cursorOut[1];
            newPendingWrap = (cursorOut[2] != 0);
        }

        int lastBubbleIdx = -1;
        for (int i = reflowedHot.size() - 1; i >= 0; i--) {
            if (reflowedHot.get(i).commandBubble != null) {
                lastBubbleIdx = i;
                break;
            }
        }

        int historySplit = Math.max(lastBubbleIdx + 1, reflowedHot.size() - targetRows);
        ArrayList<StyledLine> hotHistory = new ArrayList<>(historySplit + 4);
        for (int i = 0; i < historySplit; i++) {
            ReflowItem item = reflowedHot.get(i);
            if (item.commandBubble != null) {
                hotHistory.add(item.commandBubble);
            } else if (item.directHistoryLine != null) {
                hotHistory.add(item.directHistoryLine);
            } else {
                MutableLine ml = item.line;
                long id = (ml.touched && ml.lineId > 0L) ? ml.lineId : fallbackLineId;
                hotHistory.add(ml.toStyledLine(id));
            }
        }

        ArrayList<MutableLine> nextScreen = new ArrayList<>(targetRows);
        for (int i = historySplit; i < reflowedHot.size(); i++) {
            ReflowItem item = reflowedHot.get(i);
            if (item.line != null) {
                nextScreen.add(item.line);
            } else if (item.directHistoryLine != null) {
                MutableLine ml = new MutableLine();
                decodeStyledLineIntoMutable(item.directHistoryLine, ml);
                nextScreen.add(ml);
            } else {
                nextScreen.add(new MutableLine());
            }
        }
        while (nextScreen.size() < targetRows) {
            nextScreen.add(new MutableLine());
        }
        while (nextScreen.size() > targetRows) {
            MutableLine top = nextScreen.remove(0);
            long id = (top.touched && top.lineId > 0L) ? top.lineId : fallbackLineId;
            hotHistory.add(top.toStyledLine(id));
            historySplit++;
        }

        long gen = ++this.geometryGeneration;
        int hotKeep = Math.min(maxLines, hotHistory.size());
        int hotStart = hotHistory.size() - hotKeep;
        int maxColdKeep = Math.max(0, maxLines - hotKeep);
        int coldKeep = Math.min(splitIdx, maxColdKeep);
        int coldStart = splitIdx - coldKeep;

        historyLines.clear();
        for (int i = coldStart; i < splitIdx; i++) {
            historyLines.addLast(histArr[i]);
        }
        for (int i = hotStart; i < hotHistory.size(); i++) {
            historyLines.addLast(hotHistory.get(i));
        }

        this.pendingColdGeneration = gen;
        this.evictedSinceHotResize = coldStart;
        this.screen = nextScreen;
        this.cols = targetCols;
        this.rows = targetRows;
        this.scrollTop = 0;
        this.scrollBottom = targetRows - 1;
        this.cursorRow = clampRange(newCursorGlobalIdx - historySplit, 0, targetRows - 1);
        this.cursorCol = clampRange(newCursorCol, 0, targetCols - 1);
        this.pendingWrap = autoWrapMode && newPendingWrap && (this.cursorCol == targetCols - 1);
        markDirty();
        return new ColdReflowJob(gen, targetCols, Collections.unmodifiableList(coldPrefix));
    }

    /**
     * ADV2-UX-01: Pure lock-free background reflow of {@link ColdReflowJob#coldPrefix()} to
     * {@link ColdReflowJob#targetCols()}, preserving original paragraph {@code lineNumber()} IDs.
     */
    public static List<StyledLine> computeColdHistoryReflowLockFree(ColdReflowJob job) {
        if (job == null || job.coldPrefix().isEmpty()) {
            return Collections.emptyList();
        }
        int targetCols = clampCols(job.targetCols());
        List<StyledLine> coldPrefix = job.coldPrefix();
        ArrayList<ReflowItem> reflowed = new ArrayList<>(coldPrefix.size() + 16);
        ParagraphAccumulator para = new ParagraphAccumulator();
        MutableLine scratchDecode = new MutableLine();
        int[] cursorOut = new int[]{-1, 0, 0};
        long fallbackLineId = 1L;
        for (int i = 0; i < coldPrefix.size(); i++) {
            StyledLine h = coldPrefix.get(i);
            if (h.lineId() > 0L) {
                fallbackLineId = h.lineId();
            }
            if (h.isCommandBubble()) {
                if (!para.isEmpty()) {
                    para.flushTo(targetCols, true, reflowed, cursorOut, true, fallbackLineId);
                }
                reflowed.add(new ReflowItem(h, null, null));
            } else if (!h.softWrapped()
                    && para.isEmpty()
                    && tryEmitDirectAsciiHistoryLine(h, targetCols, fallbackLineId, reflowed)) {
                // Fast-path: pure printable ASCII single-span hard-newline row reflowed directly.
            } else {
                decodeStyledLineIntoMutable(h, scratchDecode);
                para.appendRow(scratchDecode, false, 0);
                if (!scratchDecode.softWrapped) {
                    para.flushTo(targetCols, true, reflowed, cursorOut, true, fallbackLineId);
                }
            }
        }
        if (!para.isEmpty()) {
            para.flushTo(targetCols, true, reflowed, cursorOut, true, fallbackLineId);
        }
        ArrayList<StyledLine> out = new ArrayList<>(reflowed.size());
        for (int i = 0; i < reflowed.size(); i++) {
            ReflowItem item = reflowed.get(i);
            if (item.commandBubble != null) {
                out.add(item.commandBubble);
            } else if (item.directHistoryLine != null) {
                out.add(item.directHistoryLine);
            } else if (item.line != null) {
                long id = (item.line.touched && item.line.lineId > 0L) ? item.line.lineId : fallbackLineId;
                out.add(item.line.toStyledLine(id));
            }
        }
        return out;
    }

    /**
     * ADV2-UX-01: Atomically stitches {@code reflowedColdPrefix} into {@code historyLines} if
     * {@code expectedGeneration} still matches {@link #geometryGeneration()}, accounting for any
     * lines evicted at {@code maxLines} while background reflow executed.
     */
    public synchronized boolean commitColdHistoryReflow(
            long expectedGeneration, int oldColdCount, List<StyledLine> reflowedColdPrefix) {
        if (this.geometryGeneration != expectedGeneration
                || this.pendingColdGeneration != expectedGeneration
                || reflowedColdPrefix == null) {
            return false;
        }
        int remainingOldCold =
                (int) Math.max(
                        0L,
                        Math.min((long) historyLines.size(), (long) oldColdCount - this.evictedSinceHotResize));
        StyledLine[] curHist = historyLines.toArray();
        int suffixLen = Math.max(0, curHist.length - remainingOldCold);
        int suffixKeep = Math.min(maxLines, suffixLen);
        int suffixStart = curHist.length - suffixKeep;

        int maxColdKeep = Math.max(0, maxLines - suffixKeep);
        int coldSize = reflowedColdPrefix.size();
        int coldKeep = Math.min(coldSize, maxColdKeep);
        int coldStart = coldSize - coldKeep;

        historyLines.clear();
        for (int i = coldStart; i < coldSize; i++) {
            historyLines.addLast(reflowedColdPrefix.get(i));
        }
        for (int i = suffixStart; i < curHist.length; i++) {
            historyLines.addLast(curHist[i]);
        }

        this.pendingColdGeneration = -1L;
        this.evictedSinceHotResize = 0L;
        markDirty();
        return true;
    }

    private static final class ReflowItem {
        final StyledLine commandBubble;
        final StyledLine directHistoryLine;
        final MutableLine line;

        ReflowItem(StyledLine commandBubble, StyledLine directHistoryLine, MutableLine line) {
            this.commandBubble = commandBubble;
            this.directHistoryLine = directHistoryLine;
            this.line = line;
        }
    }

    private void reflowPrimaryBuffer(int targetCols, int targetRows) {
        int oldCols = this.cols;
        int clampedCurScreenRow = clampRange(this.cursorRow, 0, Math.max(0, screen.size() - 1));
        int cursorLogicalColInRow = this.pendingWrap
                ? oldCols
                : clampRange(this.cursorCol, 0, oldCols - 1);

        int lastActiveRow = Math.max(findLastActiveScreenRow(), clampedCurScreenRow);
        StyledLine[] histArr = historyLines.toArray();
        int histTotal = histArr.length;
        int startHistIdx = 0;
        if (targetCols < oldCols && histTotal > targetRows + 8) {
            int neededRows = maxLines + targetRows + 8;
            int guaranteedRows = 0;
            for (int idx = histTotal - 1; idx >= 0; idx--) {
                StyledLine cand = histArr[idx];
                if (cand.isCommandBubble()) {
                    startHistIdx = 0;
                    break;
                }
                if (!cand.softWrapped()) {
                    boolean standalone = (idx == 0 || !histArr[idx - 1].softWrapped());
                    List<StyledSpan> sp = cand.spans();
                    if (standalone && sp.size() == 1) {
                        String sText = sp.get(0).text();
                        if (sText.length() > targetCols && isPurePrintableAscii(sText)) {
                            guaranteedRows += (sText.length() + targetCols - 1) / targetCols;
                        } else {
                            guaranteedRows += 1;
                        }
                    } else {
                        guaranteedRows += 1;
                    }
                }
                if (guaranteedRows >= neededRows && (idx == 0 || !histArr[idx - 1].softWrapped())) {
                    startHistIdx = idx;
                    break;
                }
            }
        }
        int estCap = (targetCols < oldCols)
                ? Math.min(maxLines + targetRows + 512, ((histTotal - startHistIdx) * Math.max(1, (oldCols + targetCols - 1) / targetCols)) + lastActiveRow + 16)
                : (histTotal - startHistIdx) + lastActiveRow + 16;
        ArrayList<ReflowItem> reflowed = new ArrayList<>(Math.max(16, estCap));

        ParagraphAccumulator para = new ParagraphAccumulator();
        MutableLine scratchDecode = new MutableLine();
        int newCursorGlobalIdx = 0;
        int newCursorCol = 0;
        boolean newPendingWrap = false;
        int[] cursorOut = new int[]{-1, 0, 0};
        long fallbackLineId = Math.max(1L, this.nextLineId - 1L);

        int directHistoryCutoff = Math.max(0, histTotal - targetRows - 4);
        for (int hIdx = startHistIdx; hIdx < histTotal; hIdx++) {
            StyledLine h = histArr[hIdx];
            boolean emitDirect = (hIdx < directHistoryCutoff);
            if (h.isCommandBubble()) {
                if (!para.isEmpty()) {
                    para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, emitDirect, fallbackLineId);
                }
                reflowed.add(new ReflowItem(h, null, null));
            } else if (emitDirect
                    && !h.softWrapped()
                    && para.isEmpty()
                    && tryEmitDirectAsciiHistoryLine(h, targetCols, fallbackLineId, reflowed)) {
                // Fast-path: pure printable ASCII single-span hard-newline row reflowed directly.
            } else {
                decodeStyledLineIntoMutable(h, scratchDecode);
                para.appendRow(scratchDecode, false, 0);
                if (!scratchDecode.softWrapped) {
                    para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, emitDirect, fallbackLineId);
                }
            }
        }

        for (int r = 0; r <= lastActiveRow && r < screen.size(); r++) {
            MutableLine ml = screen.get(r);
            boolean isCursorRow = (r == clampedCurScreenRow);
            para.appendRow(ml, isCursorRow, cursorLogicalColInRow);
            if (!ml.softWrapped || r == lastActiveRow) {
                para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, false, fallbackLineId);
            }
        }

        if (!para.isEmpty()) {
            para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, false, fallbackLineId);
        }

        if (cursorOut[0] >= 0) {
            newCursorGlobalIdx = cursorOut[0];
            newCursorCol = cursorOut[1];
            newPendingWrap = (cursorOut[2] != 0);
        }

        int lastBubbleIdx = -1;
        for (int i = reflowed.size() - 1; i >= 0; i--) {
            if (reflowed.get(i).commandBubble != null) {
                lastBubbleIdx = i;
                break;
            }
        }

        int historySplit = Math.max(lastBubbleIdx + 1, reflowed.size() - targetRows);
        historyLines.clear();
        int firstKeptHistoryIdx = Math.max(0, historySplit - maxLines);
        for (int i = firstKeptHistoryIdx; i < historySplit; i++) {
            ReflowItem item = reflowed.get(i);
            if (item.commandBubble != null) {
                pushHistoryLine(item.commandBubble);
            } else if (item.directHistoryLine != null) {
                pushHistoryLine(item.directHistoryLine);
            } else {
                MutableLine ml = item.line;
                long id = (ml.touched && ml.lineId > 0L) ? ml.lineId : fallbackLineId;
                pushHistoryLine(ml.toStyledLine(id));
            }
        }

        ArrayList<MutableLine> nextScreen = new ArrayList<>(targetRows);
        for (int i = historySplit; i < reflowed.size(); i++) {
            ReflowItem item = reflowed.get(i);
            if (item.line != null) {
                nextScreen.add(item.line);
            } else if (item.directHistoryLine != null) {
                MutableLine ml = new MutableLine();
                decodeStyledLineIntoMutable(item.directHistoryLine, ml);
                nextScreen.add(ml);
            } else {
                nextScreen.add(new MutableLine());
            }
        }
        while (nextScreen.size() < targetRows) {
            nextScreen.add(new MutableLine());
        }
        while (nextScreen.size() > targetRows) {
            MutableLine top = nextScreen.remove(0);
            long id = (top.touched && top.lineId > 0L) ? top.lineId : fallbackLineId;
            pushHistoryLine(top.toStyledLine(id));
            historySplit++;
        }

        this.screen = nextScreen;
        this.cols = targetCols;
        this.rows = targetRows;
        this.cursorRow = clampRange(newCursorGlobalIdx - historySplit, 0, targetRows - 1);
        this.cursorCol = clampRange(newCursorCol, 0, targetCols - 1);
        this.pendingWrap = autoWrapMode && newPendingWrap && (this.cursorCol == targetCols - 1);
    }

    private void reflowPrimaryBufferWithMargins(int targetCols, int targetRows) {
        int oldCols = this.cols;
        int oldTopCount = clampRange(this.scrollTop, 0, screen.size());
        int oldScrollEnd = clampRange(this.scrollBottom, oldTopCount, Math.max(oldTopCount, screen.size() - 1));
        int oldBottomCount = Math.max(0, screen.size() - 1 - oldScrollEnd);

        int newTopCount = Math.min(oldTopCount, Math.max(0, targetRows - 1));
        int newBottomCount = Math.min(oldBottomCount, Math.max(0, targetRows - 1 - newTopCount));
        int availScrollRows = Math.max(1, targetRows - newTopCount - newBottomCount);

        int clampedCurScreenRow = clampRange(this.cursorRow, 0, Math.max(0, screen.size() - 1));
        boolean cursorInHeader = clampedCurScreenRow < oldTopCount;
        boolean cursorInFooter = clampedCurScreenRow > oldScrollEnd;
        boolean cursorInScroll = !cursorInHeader && !cursorInFooter;
        int cursorLogicalColInRow = this.pendingWrap
                ? oldCols
                : clampRange(this.cursorCol, 0, oldCols - 1);

        ArrayList<MutableLine> pinnedHeader = new ArrayList<>(newTopCount);
        for (int r = 0; r < newTopCount; r++) {
            MutableLine ml = screen.get(r);
            if (ml.length() > targetCols) {
                ml.eraseFromCursorToEnd(targetCols);
            }
            ml.setSoftWrapped(false);
            pinnedHeader.add(ml);
        }

        ArrayList<MutableLine> pinnedFooter = new ArrayList<>(newBottomCount);
        for (int i = 0; i < newBottomCount; i++) {
            MutableLine ml = screen.get(oldScrollEnd + 1 + i);
            if (ml.length() > targetCols) {
                ml.eraseFromCursorToEnd(targetCols);
            }
            ml.setSoftWrapped(false);
            pinnedFooter.add(ml);
        }

        int lastActiveInScroll = oldTopCount - 1;
        for (int r = oldTopCount; r <= oldScrollEnd && r < screen.size(); r++) {
            MutableLine ml = screen.get(r);
            if ((cursorInScroll && r <= clampedCurScreenRow) || (ml.touched && ml.length() > 0)) {
                lastActiveInScroll = r;
            }
        }

        ArrayList<ReflowItem> reflowed = new ArrayList<>(
                (oldTopCount == 0 ? historyLines.size() : 0) + Math.max(0, lastActiveInScroll - oldTopCount + 4));
        ParagraphAccumulator para = new ParagraphAccumulator();
        MutableLine scratchDecode = new MutableLine();
        int[] cursorOut = new int[]{-1, 0, 0};
        long fallbackLineId = Math.max(1L, this.nextLineId - 1L);

        if (oldTopCount == 0) {
            int histTotal = historyLines.size();
            int directHistoryCutoff = Math.max(0, histTotal - availScrollRows - 4);
            int hIdx = 0;
            for (StyledLine h : historyLines) {
                boolean emitDirect = (hIdx < directHistoryCutoff);
                hIdx++;
                if (h.isCommandBubble()) {
                    if (!para.isEmpty()) {
                        para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, emitDirect, fallbackLineId);
                    }
                    reflowed.add(new ReflowItem(h, null, null));
                } else {
                    decodeStyledLineIntoMutable(h, scratchDecode);
                    para.appendRow(scratchDecode, false, 0);
                    if (!scratchDecode.softWrapped) {
                        para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, emitDirect, fallbackLineId);
                    }
                }
            }
        }

        for (int r = oldTopCount; r <= lastActiveInScroll && r < screen.size(); r++) {
            MutableLine ml = screen.get(r);
            boolean isCur = cursorInScroll && (r == clampedCurScreenRow);
            para.appendRow(ml, isCur, cursorLogicalColInRow);
            if (!ml.softWrapped || r == lastActiveInScroll) {
                para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, false, fallbackLineId);
            }
        }
        if (!para.isEmpty()) {
            para.flushTo(targetCols, autoWrapMode, reflowed, cursorOut, false, fallbackLineId);
        }

        int lastBubbleIdx = -1;
        for (int i = reflowed.size() - 1; i >= 0; i--) {
            if (reflowed.get(i).commandBubble != null) {
                lastBubbleIdx = i;
                break;
            }
        }

        int historySplit = Math.max(lastBubbleIdx + 1, reflowed.size() - availScrollRows);
        if (oldTopCount == 0) {
            historyLines.clear();
        }
        for (int i = 0; i < historySplit; i++) {
            ReflowItem item = reflowed.get(i);
            if (item.commandBubble != null) {
                pushHistoryLine(item.commandBubble);
            } else if (item.directHistoryLine != null) {
                pushHistoryLine(item.directHistoryLine);
            } else {
                MutableLine ml = item.line;
                long id = (ml.touched && ml.lineId > 0L) ? ml.lineId : fallbackLineId;
                pushHistoryLine(ml.toStyledLine(id));
            }
        }

        ArrayList<MutableLine> scrollRows = new ArrayList<>(availScrollRows);
        for (int i = historySplit; i < reflowed.size(); i++) {
            ReflowItem item = reflowed.get(i);
            if (item.line != null) {
                scrollRows.add(item.line);
            } else if (item.directHistoryLine != null) {
                MutableLine ml = new MutableLine();
                decodeStyledLineIntoMutable(item.directHistoryLine, ml);
                scrollRows.add(ml);
            } else {
                scrollRows.add(new MutableLine());
            }
        }
        while (scrollRows.size() < availScrollRows) {
            scrollRows.add(new MutableLine());
        }
        while (scrollRows.size() > availScrollRows) {
            MutableLine top = scrollRows.remove(0);
            long id = (top.touched && top.lineId > 0L) ? top.lineId : fallbackLineId;
            pushHistoryLine(top.toStyledLine(id));
            historySplit++;
        }

        ArrayList<MutableLine> nextScreen = new ArrayList<>(targetRows);
        nextScreen.addAll(pinnedHeader);
        nextScreen.addAll(scrollRows);
        nextScreen.addAll(pinnedFooter);

        this.screen = nextScreen;
        this.cols = targetCols;
        this.rows = targetRows;
        this.scrollTop = newTopCount;
        this.scrollBottom = newTopCount + availScrollRows - 1;

        if (cursorInHeader) {
            this.cursorRow = newTopCount > 0 ? clampRange(clampedCurScreenRow, 0, newTopCount - 1) : 0;
            this.cursorCol = clampRange(this.cursorCol, 0, targetCols - 1);
            this.pendingWrap = false;
        } else if (cursorInFooter) {
            int off = clampedCurScreenRow - (oldScrollEnd + 1);
            if (newBottomCount > 0) {
                this.cursorRow = clampRange(targetRows - newBottomCount + off, targetRows - newBottomCount, targetRows - 1);
            } else {
                this.cursorRow = targetRows - 1;
            }
            this.cursorCol = clampRange(this.cursorCol, 0, targetCols - 1);
            this.pendingWrap = false;
        } else if (cursorOut[0] >= 0) {
            int relRow = clampRange(cursorOut[0] - historySplit, 0, availScrollRows - 1);
            this.cursorRow = newTopCount + relRow;
            this.cursorCol = clampRange(cursorOut[1], 0, targetCols - 1);
            this.pendingWrap = autoWrapMode && (cursorOut[2] != 0) && (this.cursorCol == targetCols - 1);
        } else {
            this.cursorRow = newTopCount;
            this.cursorCol = clampRange(this.cursorCol, 0, targetCols - 1);
            this.pendingWrap = false;
        }
    }

    private static final class ParagraphAccumulator {
        private int[] cps = new int[256];
        private int[] fgs = new int[256];
        private int[] bgs = new int[256];
        private int[] flgs = new int[256];
        private String[] extras = null;
        private final StringBuilder sliceSb = new StringBuilder(256);
        private int len = 0;
        private boolean hasRows = false;
        private boolean anyTouched = false;
        private long firstLineId = 0L;
        private boolean endSoftWrapped = false;
        private boolean hasCursor = false;
        private int cursorOffset = 0;

        boolean isEmpty() {
            return !hasRows;
        }

        void reset() {
            if (extras != null && len > 0) {
                Arrays.fill(extras, 0, Math.min(len, extras.length), null);
            }
            len = 0;
            hasRows = false;
            anyTouched = false;
            firstLineId = 0L;
            endSoftWrapped = false;
            hasCursor = false;
            cursorOffset = 0;
        }

        void appendRow(MutableLine row, boolean rowHasCursor, int cursorColInRow) {
            if (!hasRows) {
                hasRows = true;
                if (row.lineId > 0L) {
                    firstLineId = row.lineId;
                }
            } else if (firstLineId <= 0L && row.lineId > 0L) {
                firstLineId = row.lineId;
            }
            if (row.touched) {
                anyTouched = true;
                if (firstLineId <= 0L && row.lineId > 0L) {
                    firstLineId = row.lineId;
                }
            }
            if (rowHasCursor) {
                hasCursor = true;
                cursorOffset = len + Math.max(0, cursorColInRow);
            }
            int rowLen = row.length();
            if (rowLen > 0) {
                ensureCap(len + rowLen);
                System.arraycopy(row.codePoints, 0, cps, len, rowLen);
                System.arraycopy(row.fgArgb, 0, fgs, len, rowLen);
                System.arraycopy(row.bgArgb, 0, bgs, len, rowLen);
                System.arraycopy(row.flags, 0, flgs, len, rowLen);
                if (row.combiningExtras != null) {
                    boolean anyRowEx = false;
                    int lim = Math.min(rowLen, row.combiningExtras.length);
                    for (int k = 0; k < lim; k++) {
                        if (row.combiningExtras[k] != null) {
                            anyRowEx = true;
                            break;
                        }
                    }
                    if (anyRowEx) {
                        if (extras == null) {
                            extras = new String[cps.length];
                        }
                        System.arraycopy(row.combiningExtras, 0, extras, len, lim);
                    }
                }
                len += rowLen;
            }
            endSoftWrapped = row.softWrapped;
        }

        private StyledLine buildSliceStyledLineDirect(int pos, int subLen, long id, boolean softWrap) {
            if (subLen <= 0) {
                return new StyledLine(id, Collections.emptyList(), softWrap, -1);
            }
            ArrayList<StyledSpan> multiSpans = null;
            StyledSpan firstSpan = null;
            StringBuilder runText = sliceSb;
            runText.setLength(0);
            int runFg = 0, runBg = 0, runFlags = 0;
            boolean hasRun = false;
            int end = pos + subLen;
            for (int i = pos; i < end; i++) {
                int cp = cps[i];
                if (cp == WIDE_CONT_CELL) {
                    continue;
                }
                if (!hasRun) {
                    runFg = fgs[i];
                    runBg = bgs[i];
                    runFlags = flgs[i];
                    hasRun = true;
                } else if (fgs[i] != runFg || bgs[i] != runBg || flgs[i] != runFlags) {
                    StyledSpan built = MutableLine.makeSpan(runText.toString(), runFg, runBg, runFlags);
                    if (firstSpan == null && multiSpans == null) {
                        firstSpan = built;
                    } else {
                        if (multiSpans == null) {
                            multiSpans = new ArrayList<>(4);
                            multiSpans.add(firstSpan);
                            firstSpan = null;
                        }
                        multiSpans.add(built);
                    }
                    runText.setLength(0);
                    runFg = fgs[i];
                    runBg = bgs[i];
                    runFlags = flgs[i];
                }
                if (cp < 0x10000) {
                    runText.append((char) cp);
                } else {
                    runText.appendCodePoint(cp);
                }
                if (extras != null && i < extras.length && extras[i] != null) {
                    runText.append(extras[i]);
                }
            }
            if (hasRun && runText.length() > 0) {
                StyledSpan built = MutableLine.makeSpan(runText.toString(), runFg, runBg, runFlags);
                if (firstSpan == null && multiSpans == null) {
                    return new StyledLine(id, Collections.singletonList(built), softWrap, -1);
                }
                if (multiSpans == null) {
                    multiSpans = new ArrayList<>(2);
                    multiSpans.add(firstSpan);
                }
                multiSpans.add(built);
            }
            if (multiSpans != null) {
                return new StyledLine(id, Collections.unmodifiableList(multiSpans), softWrap, -1);
            }
            return new StyledLine(
                    id,
                    firstSpan != null ? Collections.singletonList(firstSpan) : Collections.emptyList(),
                    softWrap,
                    -1);
        }

        void flushTo(
                int targetCols,
                boolean decawm,
                ArrayList<ReflowItem> out,
                int[] cursorOut,
                boolean emitDirectHistory,
                long fallbackLineId) {
            if (!hasRows) {
                return;
            }
            if (len == 0) {
                long id = (firstLineId > 0L) ? firstLineId : fallbackLineId;
                if (hasCursor) {
                    cursorOut[0] = out.size();
                    cursorOut[1] = clampRange(cursorOffset, 0, targetCols - 1);
                    cursorOut[2] = 0;
                }
                if (emitDirectHistory && !hasCursor) {
                    out.add(new ReflowItem(null, new StyledLine(id, Collections.emptyList(), false, -1), null));
                } else {
                    MutableLine blank = new MutableLine();
                    if (anyTouched) {
                        blank.touched = true;
                        blank.lineId = id;
                    }
                    blank.setSoftWrapped(false);
                    out.add(new ReflowItem(null, null, blank));
                }
                reset();
                return;
            }

            boolean cursorMapped = false;
            int pos = 0;
            while (pos < len) {
                int end = Math.min(len, pos + targetCols);
                if (end < len && cps[end] == WIDE_CONT_CELL && end > pos) {
                    end--;
                    if (end == pos) {
                        end = Math.min(len, pos + 1);
                    }
                }
                int subLen = end - pos;
                boolean moreFollows = (end < len);
                long sliceId = (firstLineId > 0L) ? firstLineId : fallbackLineId;
                boolean sliceSoftWrapped = moreFollows || endSoftWrapped;

                if (emitDirectHistory && !hasCursor) {
                    out.add(new ReflowItem(null, buildSliceStyledLineDirect(pos, subLen, sliceId, sliceSoftWrapped), null));
                    pos = end;
                    continue;
                }

                MutableLine sub = new MutableLine();
                sub.ensureCapacity(subLen);
                System.arraycopy(cps, pos, sub.codePoints, 0, subLen);
                System.arraycopy(fgs, pos, sub.fgArgb, 0, subLen);
                System.arraycopy(bgs, pos, sub.bgArgb, 0, subLen);
                System.arraycopy(flgs, pos, sub.flags, 0, subLen);
                if (extras != null) {
                    boolean anyEx = false;
                    for (int i = 0; i < subLen; i++) {
                        if (pos + i < extras.length && extras[pos + i] != null) {
                            anyEx = true;
                            break;
                        }
                    }
                    if (anyEx) {
                        sub.combiningExtras = new String[sub.codePoints.length];
                        for (int i = 0; i < subLen; i++) {
                            if (pos + i < extras.length) {
                                sub.combiningExtras[i] = extras[pos + i];
                            }
                        }
                    }
                }
                sub.length = subLen;
                sub.touched = true;
                sub.lineId = sliceId;
                sub.setSoftWrapped(sliceSoftWrapped);

                if (hasCursor && !cursorMapped) {
                    if (cursorOffset < end) {
                        int c = clampRange(cursorOffset - pos, 0, targetCols - 1);
                        if (c < subLen && sub.codePoints[c] == WIDE_CONT_CELL && c > 0) {
                            c--;
                        }
                        cursorOut[0] = out.size();
                        cursorOut[1] = c;
                        cursorOut[2] = 0;
                        cursorMapped = true;
                    } else if (!moreFollows) {
                        if (cursorOffset == len) {
                            if (subLen < targetCols) {
                                cursorOut[0] = out.size();
                                cursorOut[1] = subLen;
                                cursorOut[2] = 0;
                            } else {
                                cursorOut[0] = out.size();
                                cursorOut[1] = targetCols - 1;
                                cursorOut[2] = decawm ? 1 : 0;
                            }
                        } else {
                            int rel = cursorOffset - pos;
                            cursorOut[0] = out.size();
                            cursorOut[1] = clampRange(rel, 0, targetCols - 1);
                            cursorOut[2] = 0;
                        }
                        cursorMapped = true;
                    }
                }

                out.add(new ReflowItem(null, null, sub));
                pos = end;
            }
            reset();
        }

        private void ensureCap(int minCap) {
            if (minCap <= cps.length) {
                return;
            }
            int nextCap = Math.max(minCap, cps.length * 2);
            cps = Arrays.copyOf(cps, nextCap);
            fgs = Arrays.copyOf(fgs, nextCap);
            bgs = Arrays.copyOf(bgs, nextCap);
            flgs = Arrays.copyOf(flgs, nextCap);
            if (extras != null) {
                extras = Arrays.copyOf(extras, nextCap);
            }
        }
    }

    private static boolean tryEmitDirectAsciiHistoryLine(
            StyledLine h,
            int targetCols,
            long fallbackLineId,
            ArrayList<ReflowItem> reflowed) {
        List<StyledSpan> spans = h.spans();
        if (spans.isEmpty()) {
            reflowed.add(new ReflowItem(null, h, null));
            return true;
        }
        if (spans.size() != 1) {
            return false;
        }
        StyledSpan sole = spans.get(0);
        String text = sole.text();
        if (!isPurePrintableAscii(text)) {
            return false;
        }
        int n = text.length();
        if (n <= targetCols) {
            reflowed.add(new ReflowItem(null, h, null));
            return true;
        }
        long lid = h.lineId() > 0L ? h.lineId() : fallbackLineId;
        for (int pos = 0; pos < n; pos += targetCols) {
            int end = Math.min(n, pos + targetCols);
            StyledSpan subSpan = new StyledSpan(
                    text.substring(pos, end),
                    sole.fgArgb(),
                    sole.bgArgb(),
                    sole.bold(),
                    sole.italic(),
                    sole.underline(),
                    sole.strikethrough(),
                    sole.dim());
            reflowed.add(new ReflowItem(
                    null,
                    new StyledLine(lid, Collections.singletonList(subSpan), end < n, -1),
                    null));
        }
        return true;
    }

    private static boolean isPurePrintableAscii(String s) {
        int n = s.length();
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c >= 0x7F) {
                return false;
            }
        }
        return true;
    }

    private static void decodeStyledLineIntoMutable(StyledLine sl, MutableLine ml) {
        ml.resetUntouched();
        ml.lineId = sl.lineId();
        ml.touched = true;
        ml.setSoftWrapped(sl.softWrapped());
        List<StyledSpan> spans = sl.spans();
        if (spans.isEmpty()) {
            return;
        }
        int col = 0;
        int baseCol = -1;
        boolean pendingZwj = false;
        boolean unpairedRegional = false;
        boolean emojiCapable = false;
        boolean modifierBase = false;

        for (StyledSpan span : spans) {
            String text = span.text();
            if (text.isEmpty()) {
                continue;
            }
            int fg = span.fgArgb();
            int bg = span.bgArgb();
            int flg = span.flagsMask();
            if (!pendingZwj && isPurePrintableAscii(text)) {
                int n = text.length();
                ml.ensureCapacity(col + n);
                for (int k = 0; k < n; k++) {
                    int idx = col + k;
                    ml.codePoints[idx] = text.charAt(k);
                    ml.fgArgb[idx] = fg;
                    ml.bgArgb[idx] = bg;
                    ml.flags[idx] = flg;
                    ml.clearExtra(idx);
                }
                col += n;
                ml.length = col;
                baseCol = col - 1;
                unpairedRegional = false;
                emojiCapable = false;
                modifierBase = false;
                ml.invalidateCache();
                continue;
            }
            int i = 0;
            while (i < text.length()) {
                int cp = text.codePointAt(i);
                i += Character.charCount(cp);

                if (baseCol >= 0) {
                    if (cp == 0x200D) {
                        if (emojiCapable) {
                            pendingZwj = true;
                            unpairedRegional = false;
                        } else if (isCursiveScriptJoinable(ml.codePoints[baseCol])) {
                            ml.appendCombiningMark(baseCol, 0x200D);
                        }
                        continue;
                    }
                    if (pendingZwj) {
                        pendingZwj = false;
                        if (isZwjJoinableEmoji(cp)) {
                            ml.appendCombiningMark(baseCol, 0x200D);
                            ml.appendCombiningMark(baseCol, cp);
                            unpairedRegional = false;
                            emojiCapable = true;
                            modifierBase = isEmojiModifierBase(cp);
                            if (!ml.isWideLeadAt(baseCol)) {
                                ml.promoteSingleToWideInPlace(baseCol);
                                col = baseCol + 2;
                            }
                            continue;
                        }
                    }
                    if (isRegionalIndicator(cp) && unpairedRegional) {
                        ml.appendCombiningMark(baseCol, cp);
                        unpairedRegional = false;
                        pendingZwj = false;
                        modifierBase = false;
                        continue;
                    }
                    if (isSkinToneModifier(cp) && modifierBase) {
                        ml.appendCombiningMark(baseCol, cp);
                        unpairedRegional = false;
                        pendingZwj = false;
                        modifierBase = false;
                        emojiCapable = true;
                        if (!ml.isWideLeadAt(baseCol)) {
                            ml.promoteSingleToWideInPlace(baseCol);
                            col = baseCol + 2;
                        }
                        continue;
                    }
                    if (cp == 0xFE0F) {
                        ml.appendCombiningMark(baseCol, 0xFE0F);
                        if (isVs16EmojiWidenable(ml.codePoints[baseCol]) && !ml.isWideLeadAt(baseCol)) {
                            ml.promoteSingleToWideInPlace(baseCol);
                            col = baseCol + 2;
                            emojiCapable = true;
                        }
                        continue;
                    }
                }

                int w = wcwidth(cp);
                if (w <= 0) {
                    if (baseCol >= 0 && cp != 0x200D) {
                        ml.appendCombiningMark(baseCol, cp);
                    }
                } else if (w == 2) {
                    ml.setWideCell(col, cp, fg, bg, flg);
                    baseCol = col;
                    col += 2;
                    pendingZwj = false;
                    unpairedRegional = isRegionalIndicator(cp);
                    emojiCapable = isEmojiCapableBase(cp);
                    modifierBase = isEmojiModifierBase(cp);
                } else {
                    ml.setCell(col, cp, fg, bg, flg);
                    baseCol = col;
                    col += 1;
                    pendingZwj = false;
                    unpairedRegional = false;
                    emojiCapable = isEmojiCapableBase(cp);
                    modifierBase = isEmojiModifierBase(cp);
                }
            }
        }
    }

    // RETRO-CARBON-01: Screen rows are resized strictly via resize(cols, rows); CUP/VPA/DECSTBM never grow rows.
    public synchronized int cols() { return cols; }
    public synchronized int rows() { return rows; }
    public synchronized int cursorRow() { return cursorRow; }
    public synchronized int cursorCol() { return cursorCol; }
    public synchronized boolean cursorVisible() { return cursorVisible; }
    public synchronized boolean applicationCursorKeys() { return applicationCursorKeys; }
    public synchronized boolean bracketedPasteMode() { return bracketedPasteMode; }
    public synchronized int kittyKeyboardFlags() { return inAltScreen ? altKittyFlags : primaryKittyFlags; }
    public synchronized long printableCodePointsWritten() { return printableCodePointsWritten; }
    public synchronized int mouseTrackingMode() { return mouseTrackingMode; }
    public synchronized boolean sgrMouseEncoding() { return sgrMouseEncoding; }
    public synchronized boolean focusReportingEnabled() { return focusReportingEnabled; }
    public synchronized boolean inAltScreen() { return inAltScreen; }
    public synchronized boolean isInAltScreen() { return inAltScreen; }
    public synchronized long committedPrimaryLinesCounter() { return committedPrimaryLinesCounter; }
    public synchronized boolean pendingWrap() { return pendingWrap; }
    public synchronized boolean autoWrapMode() { return autoWrapMode; }
    public synchronized void setAutoWrapMode(boolean enabled) {
        this.autoWrapMode = enabled;
        if (!enabled) {
            this.pendingWrap = false;
        }
    }
    public synchronized boolean lineFeedNewLineMode() { return lineFeedNewLineMode; }
    public synchronized void setLineFeedNewLineMode(boolean enabled) {
        this.lineFeedNewLineMode = enabled;
    }
    public int maxLines() { return maxLines; }

    private void resetInputModes() {
        this.applicationCursorKeys = false;
        this.bracketedPasteMode = false;
        this.mouseTrackingMode = 0;
        this.sgrMouseEncoding = false;
        this.focusReportingEnabled = false;
        this.primaryKittyFlags = 0;
        this.altKittyFlags = 0;
        this.primaryKittyDepth = 0;
        this.altKittyDepth = 0;
        Arrays.fill(this.primaryKittyStack, 0);
        Arrays.fill(this.altKittyStack, 0);
    }

    public synchronized void clear() {
        clearScreenAndHistoryInternal();
        state = ParserState.GROUND;
        csiBuf.setLength(0);
        oscBuf.setLength(0);
        oscSawEsc = false;
        stringIgnoreLen = 0;
        utf8Decoder.reset();
        utf8InBuf.clear();
        hasPendingHighSurrogate = false;
    }

    private void clearScreenAndHistoryInternal() {
        resetInputModes();
        historyLines.clear();
        osc99Drafts.clear();
        committedPrimaryLinesCounter = 0L;
        printableCodePointsWritten = 0L;
        geometryGeneration++;
        pendingColdGeneration = -1L;
        evictedSinceHotResize = 0L;
        for (MutableLine line : screen) {
            line.resetUntouched();
        }
        cursorRow = 0;
        cursorCol = 0;
        pendingWrap = false;
        scrollTop = 0;
        scrollBottom = rows - 1;
        lastPrintedCodePoint = 0;
        clearClusterState();
        syncOutputActive = false;
        cachedSyncSnapshot = null;
        bumpRevision();
    }

    public synchronized void appendAnsi(String utf8Text) {
        if (utf8Text != null && !utf8Text.isEmpty()) {
            feedBytes(utf8Text.getBytes(StandardCharsets.UTF_8));
        }
    }

    public synchronized void feedBytes(byte[] chunk) {
        if (chunk == null) {
            throw new IllegalArgumentException("chunk must not be null");
        }
        feedBytes(chunk, 0, chunk.length);
    }

    public synchronized void feedBytes(byte[] chunk, int offset, int length) {
        if (chunk == null) {
            throw new IllegalArgumentException("chunk must not be null");
        }
        if (offset < 0 || length < 0 || offset > chunk.length - length) {
            throw new IllegalArgumentException("Invalid slice offset=" + offset + ", length=" + length);
        }
        int remaining = length;
        int cursor = offset;
        while (remaining > 0) {
            if (state == ParserState.GROUND && utf8InBuf.position() == 0 && !hasPendingHighSurrogate) {
                int b0 = chunk[cursor] & 0xFF;
                if (b0 == '\r') {
                    clearClusterState();
                    lastPrintedCodePoint = 0;
                    pendingWrap = false;
                    cursorCol = 0;
                    cursor++;
                    remaining--;
                    continue;
                }
                if (b0 == '\n') {
                    clearClusterState();
                    lastPrintedCodePoint = 0;
                    pendingWrap = false;
                    screen.get(cursorRow).setSoftWrapped(false);
                    if (lineFeedNewLineMode) {
                        cursorCol = 0;
                    }
                    lineFeed();
                    cursor++;
                    remaining--;
                    continue;
                }
                if (b0 >= 0x20 && b0 <= 0x7E) {
                    if (pendingWrap) {
                        pendingWrap = false;
                        if (autoWrapMode) {
                            screen.get(cursorRow).setSoftWrapped(true);
                            cursorCol = 0;
                            lineFeed();
                        } else {
                            cursorCol = cols - 1;
                        }
                    }
                    cursorCol = clampRange(cursorCol, 0, cols - 1);
                    int maxFit = Math.min(remaining, cols - cursorCol);
                    int runLen = 1;
                    while (runLen < maxFit) {
                        int bn = chunk[cursor + runLen] & 0xFF;
                        if (bn < 0x20 || bn > 0x7E) {
                            break;
                        }
                        runLen++;
                    }
                    MutableLine cur = screen.get(cursorRow);
                    touchLine(cur);
                    cur.writeAsciiRun(cursorCol, chunk, cursor, runLen, effectiveFg(), effectiveBg(), curFlags);
                    int lastWrittenCol = cursorCol + runLen - 1;
                    lastPrintedCodePoint = chunk[cursor + runLen - 1] & 0xFF;
                    printableCodePointsWritten += runLen;
                    if (lastWrittenCol == cols - 1) {
                        cursorCol = cols - 1;
                        if (autoWrapMode) {
                            pendingWrap = true;
                        }
                    } else {
                        cursorCol = lastWrittenCol + 1;
                    }
                    clusterRow = cursorRow;
                    clusterBaseCol = lastWrittenCol;
                    clusterNextCursorCol = cursorCol;
                    clusterPendingWrap = pendingWrap;
                    clusterPendingZwj = false;
                    clusterUnpairedRegional = false;
                    clusterEmojiCapable = false;
                    clusterModifierBase = false;
                    cursor += runLen;
                    remaining -= runLen;
                    continue;
                }
            }

            int space = utf8InBuf.remaining();
            int toCopy = Math.min(remaining, space);
            utf8InBuf.put(chunk, cursor, toCopy);
            cursor += toCopy;
            remaining -= toCopy;

            utf8InBuf.flip();
            while (true) {
                utf8OutBuf.clear();
                CoderResult result = utf8Decoder.decode(utf8InBuf, utf8OutBuf, false);
                utf8OutBuf.flip();
                consumeDecodedChars(utf8OutBuf);
                if (result.isUnderflow()) {
                    break;
                }
                if (result.isOverflow()) {
                    continue;
                }
            }
            utf8InBuf.compact();
        }
        if (length > 0) {
            bumpRevision();
        }
    }

    /**
     * Appends a stylized user command bubble marker line into the scrollback ring buffer.
     */
    public synchronized void appendCommandBubble(String command, String timestamp) {
        if (command == null) {
            throw new IllegalArgumentException("command must not be null");
        }
        clearClusterState();
        int lastRow = findLastActiveScreenRow();
        for (int r = 0; r <= lastRow; r++) {
            MutableLine ml = screen.get(r);
            long id = ml.touched ? ml.lineId : nextLineId++;
            pushHistoryLine(ml.toStyledLine(id));
            ml.resetUntouched();
        }
        MutableLine cur = screen.get(0);
        long bubbleId;
        if (cur.touched && cur.length() == 0) {
            bubbleId = cur.lineId;
            cur.resetUntouched();
        } else {
            bubbleId = nextLineId++;
        }
        cursorRow = 0;
        cursorCol = 0;
        pendingWrap = false;

        String ts = timestamp == null ? "" : timestamp;
        List<StyledSpan> spans = command.isEmpty()
                ? Collections.emptyList()
                : Collections.singletonList(new StyledSpan(
                        command,
                        COMMAND_BUBBLE_FG_ARGB,
                        COMMAND_BUBBLE_BG_ARGB,
                        true,
                        false,
                        false,
                        false,
                        false
                ));
        pushHistoryLine(new StyledLine(bubbleId, spans, true, ts));
        if (!inAltScreen) {
            committedPrimaryLinesCounter++;
        }
        bumpRevision();
    }

    public synchronized List<StyledLine> snapshotLines() {
        return snapshotLines(false);
    }

    public synchronized void endSynchronizedOutputIfActive() {
        if (syncOutputActive) {
            syncOutputActive = false;
            cachedSyncSnapshot = null;
            bumpRevision();
        }
    }

    public synchronized List<StyledLine> snapshotLines(boolean includeTrailingCursorRow) {
        if (syncOutputActive && cachedSyncSnapshot != null) {
            if (System.nanoTime() - syncStartNanos < SYNC_OUTPUT_TIMEOUT_NANOS) {
                return cachedSyncSnapshot;
            }
            syncOutputActive = false;
            cachedSyncSnapshot = null;
        }
        return buildLiveSnapshot(includeTrailingCursorRow);
    }

    private List<StyledLine> buildLiveSnapshot() {
        return buildLiveSnapshot(false);
    }

    private List<StyledLine> buildLiveSnapshot(boolean includeTrailingCursorRow) {
        int lastScreenRow = findLastActiveScreenRow();
        boolean showCursor = cursorVisible && !syncOutputActive;
        int clampedCurRow = clampRange(cursorRow, 0, Math.max(0, screen.size() - 1));
        if (includeTrailingCursorRow && showCursor && !screen.isEmpty()) {
            lastScreenRow = Math.max(lastScreenRow, clampedCurRow);
        }
        int screenCount = lastScreenRow + 1;
        int histCount = inAltScreen ? 0 : historyLines.size();
        int total = histCount + screenCount;
        if (total == 0) {
            return Collections.emptyList();
        }
        int skip = Math.max(0, total - maxLines);
        int activeCurCol = clampRange(cursorCol, 0, Math.max(0, cols - 1));
        return historyLines.buildCompositeSnapshot(
                inAltScreen,
                skip,
                screen,
                lastScreenRow,
                showCursor,
                clampedCurRow,
                activeCurCol);
    }

    private int findLastActiveScreenRow() {
        int last = -1;
        for (int r = 0; r < screen.size(); r++) {
            MutableLine ml = screen.get(r);
            if (r < cursorRow || (ml.touched && ml.length() > 0)) {
                last = r;
            }
        }
        return last;
    }

    public synchronized String snapshotPlainText() {
        return plainTextPreview();
    }

    public synchronized String plainTextPreview() {
        List<StyledLine> lines = snapshotLines();
        if (lines.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(lines.size() * 32);
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append(lines.get(i).plainText());
        }
        return sb.toString();
    }

    public String lastNonEmptyPreviewLine() {
        String cached = this.cachedPreviewLine;
        if (cached != null) {
            return cached;
        }
        synchronized (this) {
            cached = this.cachedPreviewLine;
            if (cached != null) {
                return cached;
            }
            String computed = computeLastNonEmptyPreviewLineLocked();
            this.cachedPreviewLine = computed;
            return computed;
        }
    }

    private String computeLastNonEmptyPreviewLineLocked() {
        for (int r = screen.size() - 1; r >= 0; r--) {
            MutableLine ml = screen.get(r);
            if (ml.touched && ml.length() > 0) {
                String t = ml.extractTrimmedPlainText();
                if (!t.isEmpty()) {
                    return t;
                }
            }
        }
        if (!inAltScreen) {
            String fromHist = historyLines.findLastNonEmptyTrimmed();
            if (!fromHist.isEmpty()) {
                return fromHist;
            }
        }
        return "";
    }

    public synchronized String latestTitle() {
        return latestTitle;
    }

    public synchronized long standaloneBellCount() {
        return standaloneBellCount;
    }

    public synchronized OscNotification latestOscNotification() {
        return latestOscNotification;
    }

    public synchronized long latestOscNotificationSequence() {
        return latestOscNotification == null ? 0L : latestOscNotification.sequence();
    }

    public synchronized List<OscNotification> drainOscNotificationsAfter(long lastProcessedSequence) {
        if (recentOscNotifications.isEmpty()) {
            return Collections.emptyList();
        }
        List<OscNotification> pending = null;
        for (OscNotification notif : recentOscNotifications) {
            if (notif.sequence() > lastProcessedSequence) {
                if (pending == null) {
                    pending = new ArrayList<>(recentOscNotifications.size());
                }
                pending.add(notif);
            }
        }
        return pending == null ? Collections.emptyList() : Collections.unmodifiableList(pending);
    }

    private void enqueueOscNotification(OscNotification notif, boolean replaceIncompleteOsc99Title) {
        if (replaceIncompleteOsc99Title && !recentOscNotifications.isEmpty()) {
            OscNotification tail = recentOscNotifications.peekLast();
            if (tail != null && tail.oscCode() == 99 && tail.body().isEmpty()) {
                recentOscNotifications.pollLast();
            }
        }
        this.latestOscNotification = notif;
        while (this.recentOscNotifications.size() >= MAX_RECENT_OSC_NOTIFICATIONS) {
            this.recentOscNotifications.pollFirst();
        }
        this.recentOscNotifications.addLast(notif);
    }

    public synchronized OscProgressState latestOscProgressState() {
        return latestOscProgressState;
    }

    public synchronized OscShellMark latestOscShellMark() {
        return latestOscShellMark;
    }

    public synchronized long latestOscShellMarkSequence() {
        return latestOscShellMark == null ? 0L : latestOscShellMark.sequence();
    }

    public synchronized List<String> snapshotViewportPlainLines() {
        List<String> lines = new ArrayList<>(screen.size());
        for (int r = 0; r < screen.size(); r++) {
            lines.add(screen.get(r).extractRightTrimmedPlainText());
        }
        return Collections.unmodifiableList(lines);
    }

    private void clearClusterState() {
        clusterRow = -1;
        clusterBaseCol = -1;
        clusterNextCursorCol = -1;
        clusterPendingWrap = false;
        clusterPendingZwj = false;
        clusterUnpairedRegional = false;
        clusterEmojiCapable = false;
        clusterModifierBase = false;
    }

    private boolean hasActivePrecedingCluster() {
        return clusterRow == cursorRow
                && clusterBaseCol >= 0
                && clusterNextCursorCol == cursorCol
                && clusterPendingWrap == pendingWrap
                && cursorRow >= 0 && cursorRow < screen.size()
                && clusterBaseCol < screen.get(cursorRow).length();
    }

    private void consumeDecodedChars(CharBuffer buf) {
        while (buf.hasRemaining()) {
            char ch = buf.get();
            if (hasPendingHighSurrogate) {
                hasPendingHighSurrogate = false;
                if (Character.isLowSurrogate(ch)) {
                    processCodePoint(Character.toCodePoint(pendingHighSurrogate, ch));
                    continue;
                } else {
                    processCodePoint(0xFFFD);
                }
            }
            if (Character.isHighSurrogate(ch)) {
                if (buf.hasRemaining()) {
                    char low = buf.get();
                    if (Character.isLowSurrogate(low)) {
                        processCodePoint(Character.toCodePoint(ch, low));
                    } else {
                        processCodePoint(0xFFFD);
                        processCodePoint(low);
                    }
                } else {
                    pendingHighSurrogate = ch;
                    hasPendingHighSurrogate = true;
                }
            } else if (Character.isLowSurrogate(ch)) {
                processCodePoint(0xFFFD);
            } else {
                processCodePoint(ch);
            }
        }
    }

    private void processCodePoint(int cp) {
        switch (state) {
            case GROUND -> processNormal(cp);
            case ESC -> processEsc(cp);
            case ESC_CHARSET -> state = ParserState.GROUND;
            case CSI -> processCsi(cp);
            case OSC -> processOsc(cp);
            case OSC_ESC -> processOscEsc(cp);
            case STRING_IGNORE -> processStringIgnore(cp);
            case STRING_IGNORE_ESC -> processStringIgnoreEsc(cp);
        }
    }

    private void processNormal(int cp) {
        switch (cp) {
            case 0x1B -> state = ParserState.ESC;
            case '\r' -> {
                clearClusterState();
                lastPrintedCodePoint = 0;
                pendingWrap = false;
                cursorCol = 0;
            }
            case '\n', 0x0B, 0x0C -> {
                clearClusterState();
                lastPrintedCodePoint = 0;
                pendingWrap = false;
                screen.get(cursorRow).setSoftWrapped(false);
                if (lineFeedNewLineMode) {
                    cursorCol = 0;
                }
                lineFeed();
            }
            case '\b' -> {
                clearClusterState();
                lastPrintedCodePoint = 0;
                if (pendingWrap) {
                    pendingWrap = false;
                } else if (cursorCol > 0) {
                    cursorCol--;
                }
            }
            case '\t' -> {
                clearClusterState();
                lastPrintedCodePoint = 0;
                if (!pendingWrap) {
                    touchCurrentLine();
                    cursorCol = Math.min(cols - 1, ((cursorCol / TAB_WIDTH) + 1) * TAB_WIDTH);
                }
            }
            case 0x07 -> {
                standaloneBellCount++;
            }
            default -> {
                if (cp >= 0x20 && cp != 0x7F && !(cp >= 0x80 && cp < 0xA0)) {
                    writePrintableCodePoint(cp);
                }
            }
        }
    }

    private void lineFeed() {
        touchCurrentLine();
        if (!inAltScreen) {
            committedPrimaryLinesCounter++;
        }
        if (cursorRow == scrollBottom) {
            scrollRegionUp(scrollTop, scrollBottom, 1);
        } else if (cursorRow < rows - 1) {
            cursorRow++;
        }
    }

    private void indexDownKeepCol() {
        clearClusterState();
        pendingWrap = false;
        screen.get(cursorRow).setSoftWrapped(false);
        touchCurrentLine();
        if (!inAltScreen) {
            committedPrimaryLinesCounter++;
        }
        if (cursorRow == scrollBottom) {
            scrollRegionUp(scrollTop, scrollBottom, 1);
        } else if (cursorRow < rows - 1) {
            cursorRow++;
        }
    }

    private void reverseIndexUp() {
        clearClusterState();
        pendingWrap = false;
        if (cursorRow == scrollTop) {
            scrollRegionDown(scrollTop, scrollBottom, 1);
        } else if (cursorRow > 0) {
            cursorRow--;
        }
    }

    private void scrollRegionUp(int top, int bottom, int count) {
        clearClusterState();
        int safeTop = clampRange(top, 0, rows - 1);
        int safeBottom = clampRange(bottom, safeTop, rows - 1);
        int n = Math.max(1, Math.min(count, safeBottom - safeTop + 1));
        for (int i = 0; i < n; i++) {
            MutableLine evicted = screen.remove(safeTop);
            if (!inAltScreen && safeTop == 0) {
                long id = evicted.touched ? evicted.lineId : nextLineId++;
                pushHistoryLine(evicted.toStyledLine(id));
            }
            screen.add(safeBottom, new MutableLine());
        }
    }

    private void scrollRegionDown(int top, int bottom, int count) {
        clearClusterState();
        int safeTop = clampRange(top, 0, rows - 1);
        int safeBottom = clampRange(bottom, safeTop, rows - 1);
        int n = Math.max(1, Math.min(count, safeBottom - safeTop + 1));
        for (int i = 0; i < n; i++) {
            screen.remove(safeBottom);
            screen.add(safeTop, new MutableLine());
        }
    }

    private void processEsc(int cp) {
        switch (cp) {
            case '[' -> {
                csiBuf.setLength(0);
                state = ParserState.CSI;
            }
            case ']' -> {
                oscBuf.setLength(0);
                oscSawEsc = false;
                state = ParserState.OSC;
            }
            case 'P', '_', '^', 'X', 'k' -> {
                // DCS (ESC P), APC (ESC _), PM (ESC ^), SOS (ESC X), tmux title (ESC k): consume until BEL or ST
                stringIgnoreLen = 0;
                state = ParserState.STRING_IGNORE;
            }
            case '(', ')', '*', '+' -> state = ParserState.ESC_CHARSET;
            case '7' -> {
                saveCursorState(currentDecscSlot());
                state = ParserState.GROUND;
            }
            case '8' -> {
                restoreCursorState(currentDecscSlot());
                state = ParserState.GROUND;
            }
            case 'D' -> {
                indexDownKeepCol();
                state = ParserState.GROUND;
            }
            case 'E' -> {
                clearClusterState();
                pendingWrap = false;
                screen.get(cursorRow).setSoftWrapped(false);
                cursorCol = 0;
                lineFeed();
                state = ParserState.GROUND;
            }
            case 'M' -> {
                reverseIndexUp();
                state = ParserState.GROUND;
            }
            case 'c' -> {
                exitAltScreenIfActive(false);
                resetAttributes();
                originMode = false;
                autoWrapMode = true;
                lineFeedNewLineMode = false;
                cursorVisible = true;
                pendingWrap = false;
                primaryDecscState.reset();
                altDecscState.reset();
                altEntryPrimaryState.reset();
                clearScreenAndHistoryInternal();
                csiBuf.setLength(0);
                oscBuf.setLength(0);
                oscSawEsc = false;
                stringIgnoreLen = 0;
                state = ParserState.GROUND;
            }
            default -> state = ParserState.GROUND;
        }
    }

    private void processStringIgnore(int cp) {
        if (cp == 0x07 || cp == 0x9C || cp == 0x18 || cp == 0x1A) {
            stringIgnoreLen = 0;
            state = ParserState.GROUND;
        } else if (cp == 0x1B) {
            state = ParserState.STRING_IGNORE_ESC;
        } else if (++stringIgnoreLen >= MAX_STRING_IGNORE_CHARS) {
            stringIgnoreLen = 0;
            state = ParserState.GROUND;
        }
    }

    private void processStringIgnoreEsc(int cp) {
        if (cp == '\\') {
            stringIgnoreLen = 0;
            state = ParserState.GROUND;
        } else {
            stringIgnoreLen = 0;
            state = ParserState.ESC;
            processEsc(cp);
        }
    }

    private SavedCursorState currentDecscSlot() {
        return inAltScreen ? altDecscState : primaryDecscState;
    }

    private void saveCursorState(SavedCursorState slot) {
        slot.row = cursorRow;
        slot.col = cursorCol;
        slot.pendingWrap = pendingWrap;
        slot.autoWrapMode = autoWrapMode;
        slot.originMode = originMode;
        slot.fgArgb = curFgArgb;
        slot.bgArgb = curBgArgb;
        slot.flags = curFlags;
        slot.inverse = curInverse;
    }

    private void restoreCursorState(SavedCursorState slot) {
        clearClusterState();
        cursorRow = clampRange(slot.row, 0, rows - 1);
        cursorCol = clampRange(slot.col, 0, cols - 1);
        autoWrapMode = slot.autoWrapMode;
        originMode = slot.originMode;
        pendingWrap = autoWrapMode && slot.pendingWrap && (cursorCol == cols - 1);
        curFgArgb = slot.fgArgb;
        curBgArgb = slot.bgArgb;
        curFlags = slot.flags;
        curInverse = slot.inverse;
    }

    // RETRO-CARBON-02: Reset CSI/OSC parser to GROUND immediately on MAX_CSI_CHARS/MAX_OSC_CHARS or CAN/SUB
    private void processCsi(int cp) {
        if (cp == 0x1B) {
            csiBuf.setLength(0);
            state = ParserState.ESC;
            return;
        }
        if (cp == 0x18 || cp == 0x1A) {
            csiBuf.setLength(0);
            state = ParserState.GROUND;
            return;
        }
        if (cp == '\r' || cp == '\n' || cp == 0x0B || cp == 0x0C || cp == '\b' || cp == '\t') {
            processNormal(cp);
            return;
        }
        if (cp >= 0x20 && cp <= 0x3F) {
            if (csiBuf.length() >= MAX_CSI_CHARS) {
                csiBuf.setLength(0);
                oscSawEsc = false;
                state = ParserState.GROUND;
                return;
            }
            csiBuf.append((char) cp);
            if (csiBuf.length() >= MAX_CSI_CHARS) {
                csiBuf.setLength(0);
                oscSawEsc = false;
                state = ParserState.GROUND;
            }
            return;
        }
        if (cp >= 0x40 && cp <= 0x7E) {
            dispatchCsi(csiBuf.toString(), (char) cp);
            csiBuf.setLength(0);
            state = ParserState.GROUND;
            return;
        }
        if (cp < 0x20 || cp == 0x7F) {
            return;
        }
        csiBuf.setLength(0);
        state = ParserState.GROUND;
    }

    private void processOsc(int cp) {
        if (cp == 0x07 || cp == 0x9C) {
            handleOsc(oscBuf.toString());
            oscBuf.setLength(0);
            oscSawEsc = false;
            state = ParserState.GROUND;
        } else if (cp == 0x18 || cp == 0x1A) {
            oscBuf.setLength(0);
            oscSawEsc = false;
            state = ParserState.GROUND;
        } else if (cp == 0x1B) {
            oscSawEsc = true;
            state = ParserState.OSC_ESC;
        } else {
            int cpChars = Character.charCount(cp);
            if (oscBuf.length() + cpChars >= MAX_OSC_CHARS) {
                oscBuf.setLength(0);
                oscSawEsc = false;
                state = ParserState.GROUND;
            } else {
                oscBuf.appendCodePoint(cp);
            }
        }
    }

    private void processOscEsc(int cp) {
        oscSawEsc = false;
        if (cp == '\\') {
            handleOsc(oscBuf.toString());
            oscBuf.setLength(0);
            state = ParserState.GROUND;
        } else {
            oscBuf.setLength(0);
            state = ParserState.ESC;
            processEsc(cp);
        }
    }

    private void handleOsc(String payload) {
        int semi = payload.indexOf(';');
        if (semi < 0) {
            return;
        }
        String code = payload.substring(0, semi).trim();
        String rest = payload.substring(semi + 1);
        if ("0".equals(code) || "2".equals(code)) {
            this.latestTitle = rest;
        } else if ("9".equals(code)) {
            if ("4".equals(rest) || rest.startsWith("4;")) {
                String tail = rest.startsWith("4;") ? rest.substring(2) : "";
                int semi2 = tail.indexOf(';');
                String stStr = (semi2 >= 0 ? tail.substring(0, semi2) : tail).trim();
                String pctStr = (semi2 >= 0 ? tail.substring(semi2 + 1) : "").trim();
                int pState = stStr.isEmpty() ? 0 : parseSingleParam(stStr, 0);
                int pct = pctStr.isEmpty() ? -1 : parseSingleParam(pctStr, -1);
                this.latestOscProgressState = new OscProgressState(pState, pct, ++oscSequenceCounter);
            } else {
                String msg = rest.trim();
                if (!msg.isEmpty()) {
                    enqueueOscNotification(new OscNotification(9, "", msg, ++oscSequenceCounter), false);
                }
            }
        } else if ("99".equals(code)) {
            handleKittyOsc99(rest);
        } else if ("777".equals(code)) {
            if (rest.length() >= 7 && rest.regionMatches(true, 0, "notify;", 0, 7)) {
                String afterNotify = rest.substring(7);
                int semi2 = afterNotify.indexOf(';');
                String nTitle = (semi2 >= 0 ? afterNotify.substring(0, semi2) : "").trim();
                String nBody = (semi2 >= 0 ? afterNotify.substring(semi2 + 1) : afterNotify).trim();
                if (!nTitle.isEmpty() || !nBody.isEmpty()) {
                    enqueueOscNotification(new OscNotification(777, nTitle, nBody, ++oscSequenceCounter), false);
                }
            }
        } else if ("133".equals(code)) {
            String trimmed = rest.trim();
            if (!trimmed.isEmpty()) {
                char mark = Character.toUpperCase(trimmed.charAt(0));
                if (mark == 'A' || mark == 'B' || mark == 'C' || mark == 'D') {
                    int exitCode = -1;
                    if (mark == 'D') {
                        int semi2 = trimmed.indexOf(';');
                        if (semi2 >= 0) {
                            String tail = trimmed.substring(semi2 + 1).trim();
                            int semi3 = tail.indexOf(';');
                            String codeStr = (semi3 >= 0 ? tail.substring(0, semi3) : tail).trim();
                            if (!codeStr.isEmpty()) {
                                exitCode = parseSingleParam(codeStr, -1);
                            }
                        }
                    }
                    this.latestOscShellMark = new OscShellMark(mark, exitCode, ++oscSequenceCounter);
                }
            }
        }
    }

    private void handleKittyOsc99(String rest) {
        int semi2 = rest.indexOf(';');
        String meta = semi2 >= 0 ? rest.substring(0, semi2) : "";
        String rawPayload = semi2 >= 0 ? rest.substring(semi2 + 1) : rest;
        boolean base64Encoded = false;
        boolean hasExplicitDone = false;
        boolean isDone = true;
        String id = "";
        String payloadType = "body";
        if (!meta.isEmpty()) {
            for (String rawKv : meta.split(":")) {
                String kv = rawKv.trim();
                if ("e=1".equals(kv)) {
                    base64Encoded = true;
                } else if (kv.startsWith("i=")) {
                    id = kv.substring(2).trim();
                } else if (kv.startsWith("p=")) {
                    payloadType = kv.substring(2).trim();
                } else if (kv.startsWith("d=")) {
                    hasExplicitDone = true;
                    isDone = !"0".equals(kv.substring(2).trim());
                }
            }
        }
        boolean isTitlePart = "title".equals(payloadType);
        boolean isBodyPart = payloadType.isEmpty() || "body".equals(payloadType);
        if (!isTitlePart && !isBodyPart) {
            if (isDone && !id.isEmpty()) {
                Osc99Draft finishedDraft = osc99Drafts.remove(id);
                if (finishedDraft != null) {
                    flushOsc99Draft(finishedDraft);
                }
            }
            return;
        }

        if (!isDone || osc99Drafts.containsKey(id)) {
            Osc99Draft draft = osc99Drafts.computeIfAbsent(id, k -> new Osc99Draft());
            StringBuilder targetText = isTitlePart ? draft.title : draft.body;
            StringBuilder pendingB64 = isTitlePart ? draft.pendingTitleBase64 : draft.pendingBodyBase64;
            appendOsc99ChunkToDraft(targetText, pendingB64, rawPayload, base64Encoded, isDone);
            if (isDone) {
                osc99Drafts.remove(id);
                flushOsc99Draft(draft);
            }
            return;
        }

        String decoded = decodeOsc99SingleChunk(rawPayload, base64Encoded).trim();
        if (decoded.isEmpty()) {
            return;
        }
        if (isTitlePart && !hasExplicitDone) {
            enqueueOscNotification(new OscNotification(99, decoded, "", ++oscSequenceCounter), false);
        } else if (isTitlePart) {
            enqueueOscNotification(new OscNotification(99, decoded, "", ++oscSequenceCounter), false);
        } else {
            boolean hadPendingTitle = (this.latestOscNotification != null
                    && this.latestOscNotification.oscCode() == 99
                    && this.latestOscNotification.body().isEmpty());
            String prevTitle = hadPendingTitle ? this.latestOscNotification.title() : "";
            enqueueOscNotification(
                    new OscNotification(99, prevTitle, decoded, ++oscSequenceCounter),
                    hadPendingTitle);
        }
    }

    private static String decodeOsc99SingleChunk(String rawPayload, boolean base64Encoded) {
        if (!base64Encoded || rawPayload.isEmpty()) {
            return rawPayload;
        }
        try {
            return new String(Base64.getDecoder().decode(rawPayload.trim()), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            return rawPayload;
        }
    }

    private static void appendOsc99ChunkToDraft(
            StringBuilder targetText,
            StringBuilder pendingB64,
            String rawPayload,
            boolean base64Encoded,
            boolean finalChunk
    ) {
        if (!base64Encoded) {
            int room = Math.max(0, MAX_OSC_CHARS - targetText.length());
            if (room > 0 && !rawPayload.isEmpty()) {
                targetText.append(rawPayload, 0, Math.min(rawPayload.length(), room));
            }
            return;
        }
        String trimmed = rawPayload.trim();
        if (pendingB64.length() == 0 && !trimmed.isEmpty()) {
            try {
                String decoded = new String(Base64.getDecoder().decode(trimmed), StandardCharsets.UTF_8);
                int room = Math.max(0, MAX_OSC_CHARS - targetText.length());
                if (room > 0) {
                    targetText.append(decoded, 0, Math.min(decoded.length(), room));
                }
                return;
            } catch (IllegalArgumentException ignored) {
                // Fall through to stream-split Base64 assembly across d=0 chunks
            }
        }
        if (!trimmed.isEmpty() && pendingB64.length() < MAX_OSC_CHARS * 2) {
            pendingB64.append(trimmed);
        }
        int fullQuadsLen = (pendingB64.length() / 4) * 4;
        if (finalChunk && pendingB64.length() > 0) {
            try {
                String decoded = new String(Base64.getDecoder().decode(pendingB64.toString()), StandardCharsets.UTF_8);
                pendingB64.setLength(0);
                int room = Math.max(0, MAX_OSC_CHARS - targetText.length());
                if (room > 0) {
                    targetText.append(decoded, 0, Math.min(decoded.length(), room));
                }
                return;
            } catch (IllegalArgumentException ignored) {
                pendingB64.setLength(0);
            }
        } else if (fullQuadsLen > 0 && pendingB64.indexOf("=") < 0) {
            String quadSlice = pendingB64.substring(0, fullQuadsLen);
            try {
                String decoded = new String(Base64.getDecoder().decode(quadSlice), StandardCharsets.UTF_8);
                pendingB64.delete(0, fullQuadsLen);
                int room = Math.max(0, MAX_OSC_CHARS - targetText.length());
                if (room > 0) {
                    targetText.append(decoded, 0, Math.min(decoded.length(), room));
                }
            } catch (IllegalArgumentException ignored) {
                // Wait for final chunk
            }
        }
    }

    private void flushOsc99Draft(Osc99Draft draft) {
        if (draft.pendingTitleBase64.length() > 0) {
            appendOsc99ChunkToDraft(draft.title, draft.pendingTitleBase64, "", true, true);
        }
        if (draft.pendingBodyBase64.length() > 0) {
            appendOsc99ChunkToDraft(draft.body, draft.pendingBodyBase64, "", true, true);
        }
        String finalTitle = draft.title.toString().trim();
        String finalBody = draft.body.toString().trim();
        if (!finalTitle.isEmpty() || !finalBody.isEmpty()) {
            enqueueOscNotification(new OscNotification(99, finalTitle, finalBody, ++oscSequenceCounter), false);
        }
    }

    private void dispatchCsi(String rawCsi, char finalByte) {
        String raw = rawCsi == null ? "" : rawCsi;
        char privateMarker = 0;
        int paramStart = 0;
        if (!raw.isEmpty()) {
            char first = raw.charAt(0);
            if (first == '?' || first == '>' || first == '<' || first == '=') {
                privateMarker = first;
                paramStart = 1;
            }
        }

        int interStart = raw.length();
        for (int i = paramStart; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= 0x20 && c <= 0x2F) {
                interStart = i;
                break;
            }
            if (c >= 0x3C && c <= 0x3F) {
                // Unexpected private marker mid-sequence: ignore malformed private CSI
                return;
            }
        }

        // Validate trailing bytes in interStart..raw.length()-1 are strictly ECMA-48 intermediate bytes (0x20..0x2F)
        for (int i = interStart; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c > 0x2F) {
                return;
            }
        }

        boolean hasIntermediate = (interStart < raw.length());
        String params = raw.substring(paramStart, interStart);

        // Guard 1: Any intermediate-byte CSI (e.g. DECSCUSR `CSI 2 q`, SL `CSI 4 @`, DECRQM `CSI ? 25 $ p`)
        // must never fall through into standard ECMA-48 final-byte handlers, except DECSTR (`CSI ! p`).
        if (hasIntermediate) {
            String inter = raw.substring(interStart);
            if (privateMarker == 0 && "!".equals(inter) && params.isEmpty() && finalByte == 'p') {
                handleSoftTerminalReset();
            }
            return;
        }

        // Guard 2: Private parameter prefixes (`?`, `>`, `<`, `=`, including Kitty keyboard `CSI > 1 u` / `CSI < u`)
        if (privateMarker != 0) {
            if (privateMarker == '?' && (finalByte == 'h' || finalByte == 'l')) {
                handleDecPrivateMode(params, finalByte == 'h');
            } else if (finalByte == 'u'
                    && (privateMarker == '>' || privateMarker == '<' || privateMarker == '=')) {
                handleKittyKeyboardCsi(privateMarker, params);
            }
            return;
        }

        switch (finalByte) {
            case 'h', 'l' -> handleAnsiStandardMode(params, finalByte == 'h');
            case 'm' -> handleSgr(params);
            case 'K' -> handleEraseInLine(parseSingleParam(params, 0));
            case 'J' -> handleEraseInDisplay(parseSingleParam(params, 0));
            case 'H', 'f' -> handleCursorPosition(params);
            case 'A' -> {
                clearClusterState();
                pendingWrap = false;
                int delta = Math.max(1, parseSingleParam(params, 1));
                int minRow = (cursorRow >= scrollTop) ? scrollTop : 0;
                cursorRow = Math.max(minRow, cursorRow - delta);
            }
            case 'B' -> {
                clearClusterState();
                pendingWrap = false;
                int delta = Math.max(1, parseSingleParam(params, 1));
                int maxRow = (cursorRow <= scrollBottom) ? scrollBottom : (rows - 1);
                cursorRow = Math.min(maxRow, cursorRow + delta);
            }
            case 'C' -> {
                clearClusterState();
                pendingWrap = false;
                int delta = Math.max(1, parseSingleParam(params, 1));
                cursorCol = Math.min(cols - 1, cursorCol + delta);
            }
            case 'D' -> {
                clearClusterState();
                int delta = Math.max(1, parseSingleParam(params, 1));
                int effectiveCol = pendingWrap ? cols : cursorCol;
                pendingWrap = false;
                cursorCol = Math.max(0, effectiveCol - delta);
            }
            case 'E' -> {
                clearClusterState();
                pendingWrap = false;
                int delta = Math.max(1, parseSingleParam(params, 1));
                cursorRow = Math.min(rows - 1, cursorRow + delta);
                cursorCol = 0;
            }
            case 'F' -> {
                clearClusterState();
                pendingWrap = false;
                int delta = Math.max(1, parseSingleParam(params, 1));
                cursorRow = Math.max(0, cursorRow - delta);
                cursorCol = 0;
            }
            case 'G', '`' -> {
                clearClusterState();
                pendingWrap = false;
                int col1Based = Math.max(1, parseSingleParam(params, 1));
                cursorCol = clampRange(col1Based - 1, 0, cols - 1);
            }
            case 'd' -> {
                clearClusterState();
                pendingWrap = false;
                int row1Based = Math.max(1, parseSingleParam(params, 1));
                if (originMode) {
                    cursorRow = clampRange(scrollTop + (row1Based - 1), scrollTop, scrollBottom);
                } else {
                    cursorRow = clampRange(row1Based - 1, 0, rows - 1);
                }
            }
            case 'I' -> { // CHT: Cursor Forward Tabulation
                clearClusterState();
                pendingWrap = false;
                touchCurrentLine();
                int count = Math.max(1, parseSingleParam(params, 1));
                for (int i = 0; i < count && cursorCol < cols - 1; i++) {
                    cursorCol = Math.min(cols - 1, ((cursorCol / TAB_WIDTH) + 1) * TAB_WIDTH);
                }
            }
            case 'Z' -> { // CBT: Cursor Backward Tabulation
                clearClusterState();
                pendingWrap = false;
                int count = Math.max(1, parseSingleParam(params, 1));
                for (int i = 0; i < count && cursorCol > 0; i++) {
                    cursorCol = ((cursorCol - 1) / TAB_WIDTH) * TAB_WIDTH;
                }
            }
            case 'b' -> { // ECMA-48 REP: Repeat preceding graphic character Ps times
                if (lastPrintedCodePoint > 0) {
                    int count = Math.min(MAX_REP_COUNT, Math.max(1, parseSingleParam(params, 1)));
                    int repCp = lastPrintedCodePoint;
                    for (int i = 0; i < count; i++) {
                        writePrintableCodePoint(repCp);
                    }
                }
            }
            case 'r' -> handleSetScrollRegion(params);
            case 's' -> saveCursorState(currentDecscSlot());
            case 'u' -> restoreCursorState(currentDecscSlot());
            case 'L' -> handleInsertLines(Math.max(1, parseSingleParam(params, 1)));
            case 'M' -> handleDeleteLines(Math.max(1, parseSingleParam(params, 1)));
            case 'S' -> {
                int suCount = Math.max(1, parseSingleParam(params, 1));
                if (!inAltScreen) {
                    committedPrimaryLinesCounter += suCount;
                }
                scrollRegionUp(scrollTop, scrollBottom, suCount);
            }
            case 'T' -> scrollRegionDown(scrollTop, scrollBottom, Math.max(1, parseSingleParam(params, 1)));
            case 'P' -> {
                clearClusterState();
                pendingWrap = false;
                MutableLine cur = screen.get(cursorRow);
                cur.setSoftWrapped(false);
                cur.deleteChars(cursorCol, Math.max(1, parseSingleParam(params, 1)));
            }
            case '@' -> {
                clearClusterState();
                pendingWrap = false;
                touchCurrentLine();
                screen.get(cursorRow).insertBlankChars(
                        cursorCol, Math.max(1, parseSingleParam(params, 1)), effectiveFg(), effectiveBg(), curFlags, cols);
            }
            case 'X' -> {
                clearClusterState();
                pendingWrap = false;
                touchCurrentLine();
                int count = Math.max(1, parseSingleParam(params, 1));
                MutableLine cur = screen.get(cursorRow);
                if (cursorCol + count >= cols) {
                    cur.setSoftWrapped(false);
                }
                cur.eraseCharsToSpaces(
                        cursorCol, count, effectiveFg(), effectiveBg(), curFlags, cols);
            }
            default -> {
                // Other device-status / mode CSI sequences safely ignored
            }
        }
    }

    private void handleAnsiStandardMode(String rawModes, boolean enable) {
        if (rawModes == null || rawModes.isEmpty()) {
            return;
        }
        String[] tokens = rawModes.split(";");
        for (String tok : tokens) {
            int mode = parseNonNegativeInt(tok, -1);
            if (mode == 20) { // ECMA-48 LNM (Line Feed / New Line Mode)
                lineFeedNewLineMode = enable;
            }
        }
    }

    private void handleCursorPosition(String params) {
        clearClusterState();
        pendingWrap = false;
        int row1 = 1;
        int col1 = 1;
        if (params != null && !params.isEmpty()) {
            int semi = params.indexOf(';');
            if (semi < 0) {
                row1 = Math.max(1, parseNonNegativeInt(params, 1));
            } else {
                String rPart = params.substring(0, semi);
                String cPart = params.substring(semi + 1);
                int semi2 = cPart.indexOf(';');
                if (semi2 >= 0) {
                    cPart = cPart.substring(0, semi2);
                }
                row1 = Math.max(1, parseNonNegativeInt(rPart, 1));
                col1 = Math.max(1, parseNonNegativeInt(cPart, 1));
            }
        }
        if (originMode) {
            int target = scrollTop + (row1 - 1);
            cursorRow = clampRange(target, scrollTop, scrollBottom);
        } else {
            cursorRow = clampRange(row1 - 1, 0, rows - 1);
        }
        cursorCol = clampRange(col1 - 1, 0, cols - 1);
    }

    private void handleSetScrollRegion(String params) {
        clearClusterState();
        pendingWrap = false;
        if (params == null || params.isEmpty()) {
            scrollTop = 0;
            scrollBottom = rows - 1;
        } else {
            int semi = params.indexOf(';');
            int top1;
            int bot1 = rows;
            if (semi < 0) {
                top1 = Math.max(1, parseNonNegativeInt(params, 1));
            } else {
                top1 = Math.max(1, parseNonNegativeInt(params.substring(0, semi), 1));
                String bStr = params.substring(semi + 1);
                bot1 = bStr.isEmpty() ? rows : Math.max(1, parseNonNegativeInt(bStr, rows));
            }
            int newTop = clampRange(top1 - 1, 0, rows - 1);
            int newBot = clampRange(bot1 - 1, 0, rows - 1);
            if (newBot > newTop) {
                scrollTop = newTop;
                scrollBottom = newBot;
            } else {
                scrollTop = 0;
                scrollBottom = rows - 1;
            }
        }
        cursorRow = originMode ? scrollTop : 0;
        cursorCol = 0;
    }

    private void handleInsertLines(int count) {
        clearClusterState();
        pendingWrap = false;
        if (cursorRow < scrollTop || cursorRow > scrollBottom) {
            return;
        }
        int n = Math.min(count, scrollBottom - cursorRow + 1);
        for (int i = 0; i < n; i++) {
            screen.remove(scrollBottom);
            screen.add(cursorRow, new MutableLine());
        }
        cursorCol = 0;
    }

    private void handleDeleteLines(int count) {
        clearClusterState();
        pendingWrap = false;
        if (cursorRow < scrollTop || cursorRow > scrollBottom) {
            return;
        }
        int n = Math.min(count, scrollBottom - cursorRow + 1);
        for (int i = 0; i < n; i++) {
            screen.remove(cursorRow);
            screen.add(scrollBottom, new MutableLine());
        }
        cursorCol = 0;
    }

    private void handleDecPrivateMode(String rawModes, boolean enable) {
        String[] tokens = rawModes.split(";");
        for (String tok : tokens) {
            int mode = parseNonNegativeInt(tok, -1);
            switch (mode) {
                case 1 -> applicationCursorKeys = enable;
                case 6 -> {
                    clearClusterState();
                    originMode = enable;
                    cursorRow = enable ? scrollTop : 0;
                    cursorCol = 0;
                    pendingWrap = false;
                }
                case 7 -> { // DECAWM (Auto-Wrap Mode)
                    autoWrapMode = enable;
                    if (!enable) {
                        pendingWrap = false;
                    }
                }
                case 25 -> { // DECTCEM (Text Cursor Enable Mode)
                    cursorVisible = enable;
                }
                case 47, 1047, 1049 -> {
                    if (enable) {
                        enterAltScreenIfNeeded(mode == 1049);
                    } else {
                        exitAltScreenIfActive(mode == 1049);
                    }
                }
                case 1000, 1002, 1003 -> {
                    if (enable) {
                        mouseTrackingMode = mode;
                    } else if (mouseTrackingMode == mode) {
                        mouseTrackingMode = 0;
                    }
                }
                case 1004 -> focusReportingEnabled = enable;
                case 1006 -> sgrMouseEncoding = enable;
                case 2004 -> bracketedPasteMode = enable;
                case 2026 -> {
                    if (enable) {
                        boolean wasSync = syncOutputActive;
                        syncOutputActive = true;
                        if (!wasSync) {
                            cachedSyncSnapshot = buildLiveSnapshot();
                            syncStartNanos = System.nanoTime();
                        }
                    } else {
                        syncOutputActive = false;
                        cachedSyncSnapshot = null;
                    }
                }
                default -> {
                    // Mouse tracking, bracketed paste (?2004), etc. safely ignored
                }
            }
        }
    }

    private void handleSoftTerminalReset() {
        clearClusterState();
        pendingWrap = false;
        applicationCursorKeys = false;
        bracketedPasteMode = false;
        mouseTrackingMode = 0;
        sgrMouseEncoding = false;
        focusReportingEnabled = false;
        if (inAltScreen) {
            altKittyFlags = 0;
            altKittyDepth = 0;
            Arrays.fill(altKittyStack, 0);
        } else {
            primaryKittyFlags = 0;
            primaryKittyDepth = 0;
            Arrays.fill(primaryKittyStack, 0);
        }
        originMode = false;
        autoWrapMode = true;
        cursorVisible = true;
        scrollTop = 0;
        scrollBottom = rows - 1;
        resetAttributes();
        currentDecscSlot().reset();
    }

    private void handleKittyKeyboardCsi(char privateMarker, String params) {
        int[] stack = inAltScreen ? altKittyStack : primaryKittyStack;
        int depth = inAltScreen ? altKittyDepth : primaryKittyDepth;
        int current = inAltScreen ? altKittyFlags : primaryKittyFlags;

        if (privateMarker == '>') {
            if (depth < stack.length) {
                stack[depth++] = current;
            } else {
                System.arraycopy(stack, 1, stack, 0, stack.length - 1);
                stack[stack.length - 1] = current;
            }
            current = Math.max(0, parseSingleParam(params, 0));
        } else if (privateMarker == '<') {
            int count = Math.max(1, parseSingleParam(params, 1));
            for (int i = 0; i < count; i++) {
                if (depth > 0) {
                    current = stack[--depth];
                    stack[depth] = 0;
                } else {
                    current = 0;
                }
            }
        } else if (privateMarker == '=') {
            int flags = 0;
            int mode = 1;
            if (params != null && !params.isEmpty()) {
                int semi = params.indexOf(';');
                if (semi < 0) {
                    flags = Math.max(0, parseNonNegativeInt(params, 0));
                } else {
                    String fPart = params.substring(0, semi);
                    String mPart = params.substring(semi + 1);
                    int semi2 = mPart.indexOf(';');
                    if (semi2 >= 0) {
                        mPart = mPart.substring(0, semi2);
                    }
                    flags = fPart.isEmpty() ? 0 : Math.max(0, parseNonNegativeInt(fPart, 0));
                    mode = mPart.isEmpty() ? 1 : Math.max(1, parseNonNegativeInt(mPart, 1));
                }
            }
            if (mode == 1) {
                current = flags;
            } else if (mode == 2) {
                current |= flags;
            } else if (mode == 3) {
                current &= ~flags;
            }
        }

        if (inAltScreen) {
            altKittyDepth = depth;
            altKittyFlags = current;
        } else {
            primaryKittyDepth = depth;
            primaryKittyFlags = current;
        }
    }

    private void enterAltScreenIfNeeded(boolean saveCursorAndSgr) {
        clearClusterState();
        if (inAltScreen) {
            for (MutableLine ml : screen) {
                ml.resetUntouched();
            }
            cursorRow = 0;
            cursorCol = 0;
            pendingWrap = false;
            return;
        }
        // Always snapshot primary cursor/SGR into dedicated altEntryPrimaryState (isolated from altDecscState!)
        saveCursorState(altEntryPrimaryState);
        altDecscState.reset();
        savedPrimaryScreen = screen;
        savedPrimaryCols = cols;
        savedPrimaryScrollTop = scrollTop;
        savedPrimaryScrollBottom = scrollBottom;
        screen = allocateBlankScreen(rows);
        if (!saveCursorAndSgr) {
            // ?47h / ?1047h keep current cursor coordinates on the newly cleared alt screen
            cursorRow = clampRange(cursorRow, 0, rows - 1);
            cursorCol = clampRange(cursorCol, 0, cols - 1);
        } else {
            cursorRow = 0;
            cursorCol = 0;
        }
        pendingWrap = false;
        originMode = false;
        scrollTop = 0;
        scrollBottom = rows - 1;
        altKittyFlags = 0;
        altKittyDepth = 0;
        Arrays.fill(altKittyStack, 0);
        inAltScreen = true;
    }

    private void exitAltScreenIfActive(boolean restoreCursorAndSgr) {
        if (!inAltScreen) {
            return;
        }
        clearClusterState();
        altKittyFlags = 0;
        altKittyDepth = 0;
        Arrays.fill(altKittyStack, 0);
        int targetCols = this.cols;
        int targetRows = this.rows;
        if (savedPrimaryScreen != null) {
            screen = savedPrimaryScreen;
            savedPrimaryScreen = null;
        } else {
            screen = allocateBlankScreen(targetRows);
        }
        inAltScreen = false;

        if (restoreCursorAndSgr) {
            this.cols = savedPrimaryCols;
            this.rows = screen.size();
            restoreCursorState(altEntryPrimaryState);
        } else {
            this.cols = savedPrimaryCols;
            this.rows = screen.size();
            cursorRow = clampRange(altEntryPrimaryState.row, 0, Math.max(0, this.rows - 1));
            cursorCol = clampRange(altEntryPrimaryState.col, 0, Math.max(0, this.cols - 1));
            pendingWrap = autoWrapMode && altEntryPrimaryState.pendingWrap && (cursorCol == this.cols - 1);
        }

        if (this.cols != targetCols || this.rows != targetRows) {
            scrollTop = 0;
            scrollBottom = Math.max(0, this.rows - 1);
            resize(targetCols, targetRows);
        } else {
            scrollTop = clampRange(savedPrimaryScrollTop, 0, rows - 1);
            scrollBottom = clampRange(savedPrimaryScrollBottom, scrollTop, rows - 1);
        }
    }

    private void handleEraseInLine(int mode) {
        clearClusterState();
        pendingWrap = false;
        MutableLine cur = screen.get(cursorRow);
        if (!cur.touched && cur.length() == 0) {
            cur.setSoftWrapped(false);
            return;
        }
        switch (mode) {
            case 0 -> {
                cur.setSoftWrapped(false);
                cur.eraseFromCursorToEnd(cursorCol);
            }
            case 1 -> {
                touchLine(cur);
                if (cursorCol >= cols - 1) {
                    cur.setSoftWrapped(false);
                }
                cur.eraseFromStartToCursor(cursorCol, effectiveFg(), effectiveBg(), curFlags);
            }
            case 2 -> {
                cur.setSoftWrapped(false);
                cur.clear();
            }
            default -> {
            }
        }
    }

    private void handleEraseInDisplay(int mode) {
        clearClusterState();
        pendingWrap = false;
        switch (mode) {
            case 0 -> {
                MutableLine cur = screen.get(cursorRow);
                cur.setSoftWrapped(false);
                if (cursorCol == 0) {
                    cur.resetUntouched();
                } else {
                    cur.eraseFromCursorToEnd(cursorCol);
                }
                for (int r = cursorRow + 1; r < screen.size(); r++) {
                    screen.get(r).resetUntouched();
                }
            }
            case 1 -> {
                for (int r = 0; r < cursorRow; r++) {
                    MutableLine ml = screen.get(r);
                    ml.setSoftWrapped(false);
                    ml.clear();
                    touchLine(ml);
                }
                MutableLine cur = screen.get(cursorRow);
                touchLine(cur);
                if (cursorCol >= cols - 1) {
                    cur.setSoftWrapped(false);
                }
                cur.eraseFromStartToCursor(cursorCol, effectiveFg(), effectiveBg(), curFlags);
            }
            case 2 -> {
                // ADV2-10 (VT100 / ECMA-48 spec): ED 2 erases active screen rows in place WITHOUT pushing
                // screen rows into historyLines and WITHOUT moving (cursorRow, cursorCol).
                for (MutableLine ml : screen) {
                    ml.resetUntouched();
                }
            }
            case 3 -> {
                // Xterm ED 3 (CSI 3 J): clear scrollback history ONLY; preserve active screen & cursor position
                historyLines.clear();
                geometryGeneration++;
                pendingColdGeneration = -1L;
                evictedSinceHotResize = 0L;
            }
            default -> {
            }
        }
    }

    private void handleSgr(String rawParams) {
        if (rawParams == null || rawParams.isEmpty()) {
            resetAttributes();
            return;
        }
        if (rawParams.charAt(0) == '?' || rawParams.charAt(0) == '>') {
            return;
        }

        String normalized = rawParams.replace(':', ';');
        String[] tokens = normalized.split(";", -1);
        int[] codes = new int[tokens.length];
        for (int i = 0; i < tokens.length; i++) {
            codes[i] = parseNonNegativeInt(tokens[i], 0);
        }

        for (int i = 0; i < codes.length; i++) {
            int code = codes[i];
            if (code == 0) {
                resetAttributes();
            } else if (code == 1) {
                curFlags |= FLAG_BOLD;
            } else if (code == 2) {
                curFlags |= FLAG_DIM;
            } else if (code == 3) {
                curFlags |= FLAG_ITALIC;
            } else if (code == 4) {
                curFlags |= FLAG_UNDERLINE;
            } else if (code == 7) {
                curInverse = true;
            } else if (code == 9) {
                curFlags |= FLAG_STRIKETHROUGH;
            } else if (code == 22) {
                curFlags &= ~(FLAG_BOLD | FLAG_DIM);
            } else if (code == 23) {
                curFlags &= ~FLAG_ITALIC;
            } else if (code == 24) {
                curFlags &= ~FLAG_UNDERLINE;
            } else if (code == 27) {
                curInverse = false;
            } else if (code == 29) {
                curFlags &= ~FLAG_STRIKETHROUGH;
            } else if (code >= 30 && code <= 37) {
                curFgArgb = XTERM_256_PALETTE[code - 30];
            } else if (code == 38) {
                i = parseExtendedColor(codes, i, true);
            } else if (code == 39) {
                curFgArgb = DEFAULT_FG_ARGB;
            } else if (code >= 40 && code <= 47) {
                curBgArgb = XTERM_256_PALETTE[code - 40];
            } else if (code == 48) {
                i = parseExtendedColor(codes, i, false);
            } else if (code == 49) {
                curBgArgb = DEFAULT_BG_ARGB;
            } else if (code >= 90 && code <= 97) {
                curFgArgb = XTERM_256_PALETTE[8 + (code - 90)];
            } else if (code >= 100 && code <= 107) {
                curBgArgb = XTERM_256_PALETTE[8 + (code - 100)];
            }
        }
    }

    private int parseExtendedColor(int[] codes, int index, boolean foreground) {
        if (index + 1 >= codes.length) {
            return codes.length - 1;
        }
        int mode = codes[index + 1];
        if (mode == 5) {
            if (index + 2 < codes.length) {
                int paletteIdx = clampRange(codes[index + 2], 0, 255);
                int argb = XTERM_256_PALETTE[paletteIdx];
                if (foreground) {
                    curFgArgb = argb;
                } else {
                    curBgArgb = argb;
                }
                return index + 2;
            }
            return codes.length - 1;
        } else if (mode == 2) {
            if (index + 4 < codes.length) {
                int r = clampRange(codes[index + 2], 0, 255);
                int g = clampRange(codes[index + 3], 0, 255);
                int b = clampRange(codes[index + 4], 0, 255);
                int argb = 0xFF000000 | (r << 16) | (g << 8) | b;
                if (foreground) {
                    curFgArgb = argb;
                } else {
                    curBgArgb = argb;
                }
                return index + 4;
            }
            return codes.length - 1;
        }
        return index + 1;
    }

    private void resetAttributes() {
        curFgArgb = DEFAULT_FG_ARGB;
        curBgArgb = DEFAULT_BG_ARGB;
        curFlags = 0;
        curInverse = false;
    }

    private int effectiveFg() {
        return curInverse ? curBgArgb : curFgArgb;
    }

    private int effectiveBg() {
        return curInverse ? curFgArgb : curBgArgb;
    }

    private void touchLine(MutableLine line) {
        if (!line.touched) {
            line.lineId = nextLineId++;
            line.touched = true;
        }
    }

    private void touchCurrentLine() {
        touchLine(screen.get(cursorRow));
    }

    private void widenActiveClusterToTwoCells() {
        if (cols < 2 || !hasActivePrecedingCluster()) {
            return;
        }
        MutableLine cur = screen.get(cursorRow);
        int baseCol = clusterBaseCol;
        if (cur.isWideLeadAt(baseCol)) {
            return;
        }
        if (baseCol < cols - 1) {
            cur.promoteSingleToWideWithLimit(baseCol, cols);
            if (baseCol + 1 >= cols - 1) {
                cursorCol = cols - 1;
                pendingWrap = autoWrapMode;
            } else {
                cursorCol = baseCol + 2;
                pendingWrap = false;
            }
            clusterNextCursorCol = cursorCol;
            clusterPendingWrap = pendingWrap;
        } else if (autoWrapMode) {
            int cp = cur.codePoints[baseCol];
            int fg = cur.fgArgb[baseCol];
            int bg = cur.bgArgb[baseCol];
            int flg = cur.flags[baseCol];
            String extra = (cur.combiningExtras != null && baseCol < cur.combiningExtras.length)
                    ? cur.combiningExtras[baseCol]
                    : null;
            cur.eraseFromCursorToEnd(baseCol);
            cur.setSoftWrapped(true);
            pendingWrap = false;
            cursorCol = 0;
            lineFeed();
            MutableLine nextLine = screen.get(cursorRow);
            touchLine(nextLine);
            nextLine.setWideCell(0, cp, fg, bg, flg);
            if (extra != null) {
                nextLine.setExtraDirect(0, extra);
            }
            if (1 >= cols - 1) {
                cursorCol = cols - 1;
                pendingWrap = true;
            } else {
                cursorCol = 2;
                pendingWrap = false;
            }
            clusterRow = cursorRow;
            clusterBaseCol = 0;
            clusterNextCursorCol = cursorCol;
            clusterPendingWrap = pendingWrap;
        }
    }

    private void writePrintableCodePoint(int codePoint) {
        // Grapheme cluster continuations: ZWJ, post-ZWJ emoji, Regional Indicator pair, Skin-Tone, VS16
        if (hasActivePrecedingCluster()) {
            MutableLine activeLine = screen.get(cursorRow);
            int baseCol = clusterBaseCol;
            if (codePoint == 0x200D) {
                if (clusterEmojiCapable) {
                    clusterPendingZwj = true;
                    clusterUnpairedRegional = false;
                } else if (isCursiveScriptJoinable(activeLine.codePoints[baseCol])) {
                    activeLine.appendCombiningMark(baseCol, 0x200D);
                }
                return;
            }
            if (clusterPendingZwj) {
                clusterPendingZwj = false;
                if (isZwjJoinableEmoji(codePoint)) {
                    activeLine.appendCombiningMark(baseCol, 0x200D);
                    activeLine.appendCombiningMark(baseCol, codePoint);
                    clusterUnpairedRegional = false;
                    clusterEmojiCapable = true;
                    clusterModifierBase = isEmojiModifierBase(codePoint);
                    if (!activeLine.isWideLeadAt(baseCol)) {
                        widenActiveClusterToTwoCells();
                    }
                    return;
                }
            }
            if (isRegionalIndicator(codePoint) && clusterUnpairedRegional) {
                activeLine.appendCombiningMark(baseCol, codePoint);
                clusterUnpairedRegional = false;
                clusterPendingZwj = false;
                clusterModifierBase = false;
                return;
            }
            if (isSkinToneModifier(codePoint) && clusterModifierBase) {
                activeLine.appendCombiningMark(baseCol, codePoint);
                clusterUnpairedRegional = false;
                clusterPendingZwj = false;
                clusterModifierBase = false;
                clusterEmojiCapable = true;
                if (!activeLine.isWideLeadAt(baseCol)) {
                    widenActiveClusterToTwoCells();
                }
                return;
            }
            if (codePoint == 0xFE0F) {
                activeLine.appendCombiningMark(baseCol, 0xFE0F);
                if (isVs16EmojiWidenable(activeLine.codePoints[baseCol]) && !activeLine.isWideLeadAt(baseCol)) {
                    widenActiveClusterToTwoCells();
                    clusterEmojiCapable = true;
                }
                return;
            }
        }

        int width = wcwidth(codePoint);
        if (width <= 0) {
            if (codePoint == 0x200D) {
                return;
            }
            MutableLine cur = screen.get(cursorRow);
            if (pendingWrap) {
                cur.appendCombiningMark(cursorCol, codePoint);
            } else if (cursorCol > 0) {
                cur.appendCombiningMark(cursorCol - 1, codePoint);
            }
            return;
        }

        lastPrintedCodePoint = codePoint;
        printableCodePointsWritten++;

        if (width == 2 && cols >= 2) {
            if (pendingWrap) {
                pendingWrap = false;
                if (autoWrapMode) {
                    screen.get(cursorRow).setSoftWrapped(true);
                    cursorCol = 0;
                    lineFeed();
                } else {
                    cursorCol = cols - 2;
                }
            }
            cursorCol = clampRange(cursorCol, 0, cols - 1);
            if (cursorCol == cols - 1) {
                if (autoWrapMode) {
                    MutableLine prev = screen.get(cursorRow);
                    prev.eraseFromCursorToEnd(cursorCol);
                    prev.setSoftWrapped(true);
                    cursorCol = 0;
                    lineFeed();
                } else {
                    cursorCol = cols - 2;
                }
            }
            int writtenBaseCol = cursorCol;
            MutableLine cur = screen.get(cursorRow);
            touchLine(cur);
            cur.setWideCell(cursorCol, codePoint, effectiveFg(), effectiveBg(), curFlags);
            if (cursorCol + 1 >= cols - 1) {
                cursorCol = cols - 1;
                if (autoWrapMode) {
                    pendingWrap = true;
                }
            } else {
                cursorCol += 2;
            }
            clusterRow = cursorRow;
            clusterBaseCol = writtenBaseCol;
            clusterNextCursorCol = cursorCol;
            clusterPendingWrap = pendingWrap;
            clusterPendingZwj = false;
            clusterUnpairedRegional = isRegionalIndicator(codePoint);
            clusterEmojiCapable = isEmojiCapableBase(codePoint);
            clusterModifierBase = isEmojiModifierBase(codePoint);
            return;
        }

        // Standard 1-cell glyph
        if (pendingWrap) {
            pendingWrap = false;
            if (autoWrapMode) {
                screen.get(cursorRow).setSoftWrapped(true);
                cursorCol = 0;
                lineFeed();
            } else {
                cursorCol = cols - 1;
            }
        }
        cursorCol = clampRange(cursorCol, 0, cols - 1);
        int writtenBaseCol = cursorCol;
        MutableLine cur = screen.get(cursorRow);
        touchLine(cur);
        cur.setCell(cursorCol, codePoint, effectiveFg(), effectiveBg(), curFlags);
        if (cursorCol == cols - 1) {
            if (autoWrapMode) {
                pendingWrap = true;
            }
        } else {
            cursorCol++;
        }
        clusterRow = cursorRow;
        clusterBaseCol = writtenBaseCol;
        clusterNextCursorCol = cursorCol;
        clusterPendingWrap = pendingWrap;
        clusterPendingZwj = false;
        clusterUnpairedRegional = false;
        clusterEmojiCapable = isEmojiCapableBase(codePoint);
        clusterModifierBase = isEmojiModifierBase(codePoint);
    }

    private static boolean isRegionalIndicator(int cp) {
        return cp >= 0x1F1E6 && cp <= 0x1F1FF;
    }

    private static boolean isSkinToneModifier(int cp) {
        return cp >= 0x1F3FB && cp <= 0x1F3FF;
    }

    private static boolean isEmojiCapableBase(int cp) {
        return (cp >= 0x2600 && cp <= 0x27BF)
                || cp == 0x2B50
                || (cp >= 0x1F1E6 && cp <= 0x1FAFF);
    }

    private static boolean isEmojiModifierBase(int cp) {
        return cp == 0x261D
                || cp == 0x26F9
                || (cp >= 0x270A && cp <= 0x270D)
                || cp == 0x1F385
                || (cp >= 0x1F3C2 && cp <= 0x1F3C4)
                || cp == 0x1F3C7
                || (cp >= 0x1F3CA && cp <= 0x1F3CC)
                || (cp >= 0x1F442 && cp <= 0x1F443)
                || (cp >= 0x1F446 && cp <= 0x1F450)
                || (cp >= 0x1F466 && cp <= 0x1F478)
                || cp == 0x1F47C
                || (cp >= 0x1F481 && cp <= 0x1F483)
                || (cp >= 0x1F485 && cp <= 0x1F487)
                || cp == 0x1F4AA
                || (cp >= 0x1F574 && cp <= 0x1F575)
                || cp == 0x1F57A
                || cp == 0x1F590
                || (cp >= 0x1F595 && cp <= 0x1F596)
                || (cp >= 0x1F645 && cp <= 0x1F647)
                || (cp >= 0x1F64B && cp <= 0x1F64F)
                || cp == 0x1F6A3
                || (cp >= 0x1F6B4 && cp <= 0x1F6B6)
                || cp == 0x1F6C0
                || cp == 0x1F6CC
                || cp == 0x1F90C
                || cp == 0x1F90F
                || (cp >= 0x1F918 && cp <= 0x1F91F)
                || cp == 0x1F926
                || (cp >= 0x1F930 && cp <= 0x1F939)
                || (cp >= 0x1F93C && cp <= 0x1F93E)
                || cp == 0x1F977
                || (cp >= 0x1F9B5 && cp <= 0x1F9B6)
                || (cp >= 0x1F9B8 && cp <= 0x1F9B9)
                || cp == 0x1F9BB
                || (cp >= 0x1F9CD && cp <= 0x1F9CF)
                || (cp >= 0x1F9D1 && cp <= 0x1F9DD)
                || (cp >= 0x1FAF0 && cp <= 0x1FAF8);
    }

    private static boolean isZwjJoinableEmoji(int cp) {
        return isEmojiCapableBase(cp) || isVs16EmojiWidenable(cp);
    }

    private static boolean isCursiveScriptJoinable(int cp) {
        return (cp >= 0x0600 && cp <= 0x08FF) || (cp >= 0x0900 && cp <= 0x0DFF);
    }

    private static boolean isVs16EmojiWidenable(int cp) {
        return cp == 0x00A9 || cp == 0x00AE
                || cp == 0x203C || cp == 0x2049
                || cp == 0x2122 || cp == 0x2139
                || (cp >= 0x2194 && cp <= 0x21AA)
                || (cp >= 0x231A && cp <= 0x27BF)
                || (cp >= 0x2934 && cp <= 0x2935)
                || (cp >= 0x2B05 && cp <= 0x2B55)
                || cp == 0x3030 || cp == 0x303D
                || cp == 0x3297 || cp == 0x3299
                || (cp >= 0x1F000 && cp <= 0x1FAFF);
    }

    public static final class CursorClusterHit {
        private final int start;
        private final int end;
        private final int padSpaces;

        public CursorClusterHit(int start, int end, int padSpaces) {
            this.start = start;
            this.end = end;
            this.padSpaces = padSpaces;
        }

        public boolean matched() {
            return start >= 0 && end > start;
        }

        public int start() {
            return start;
        }

        public int end() {
            return end;
        }

        public int padSpaces() {
            return padSpaces;
        }
    }

    /**
     * Maps a terminal cell column ({@code targetCol}) onto a UTF-16 grapheme cluster span in {@code s},
     * pairing Regional Indicator flags into single 2-column clusters and gating ZWJ widening on
     * emoji-capable codepoints identically to {@link AnsiTerminalBuffer}.
     */
    public static CursorClusterHit resolveCursorCluster(CharSequence s, int targetCol) {
        int len = s.length();
        int col = 0;
        int i = 0;
        while (i < len) {
            int clusterStart = i;
            int cp = Character.codePointAt(s, i);
            i += Character.charCount(cp);
            int w = Math.max(1, wcwidth(cp));
            boolean unpairedRegional = isRegionalIndicator(cp);
            boolean emojiCapable = isZwjJoinableEmoji(cp);
            boolean modifierBase = isEmojiModifierBase(cp);
            while (i < len) {
                int nextCp = Character.codePointAt(s, i);
                if (unpairedRegional && isRegionalIndicator(nextCp)) {
                    i += Character.charCount(nextCp);
                    unpairedRegional = false;
                    modifierBase = false;
                    w = 2;
                    continue;
                }
                if (nextCp == 0x200D) {
                    i += Character.charCount(nextCp);
                    if (emojiCapable && i < len) {
                        int joined = Character.codePointAt(s, i);
                        if (isZwjJoinableEmoji(joined)) {
                            i += Character.charCount(joined);
                            modifierBase = isEmojiModifierBase(joined);
                            w = 2;
                            continue;
                        }
                    }
                    break;
                }
                if (nextCp == 0xFE0F) {
                    i += Character.charCount(nextCp);
                    if (emojiCapable || isVs16EmojiWidenable(cp)) {
                        emojiCapable = true;
                        w = 2;
                    }
                    continue;
                }
                if (isSkinToneModifier(nextCp)) {
                    if (modifierBase) {
                        i += Character.charCount(nextCp);
                        modifierBase = false;
                        emojiCapable = true;
                        w = 2;
                        continue;
                    }
                    break;
                }
                if (wcwidth(nextCp) == 0) {
                    i += Character.charCount(nextCp);
                    continue;
                }
                break;
            }
            if (targetCol >= col && targetCol < col + w) {
                return new CursorClusterHit(clusterStart, i, 0);
            }
            col += w;
        }
        return new CursorClusterHit(-1, -1, Math.max(0, targetCol - col));
    }

    /**
     * Fast zero-dependency POSIX/xterm terminal column width ({@code 0}, {@code 1}, or {@code 2}).
     */
    public static int wcwidth(int cp) {
        if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
            return 0;
        }
        // Fast ASCII path (0x20..0x7E)
        if (cp < 0x7F) {
            return 1;
        }
        if (cp == 0x00AD) { // Soft hyphen occupies 1 cell in VT100/wcwidth
            return 1;
        }
        // Zero-width joiner, variation selectors, Hangul Jungseong/Jongseong conjoining Jamo, combining/format marks
        if ((cp >= 0x1160 && cp <= 0x11FF)
                || (cp >= 0x200B && cp <= 0x200F)
                || (cp >= 0xFE00 && cp <= 0xFE0F)
                || cp == 0xFEFF
                || (cp >= 0xE0100 && cp <= 0xE01EF)) {
            return 0;
        }
        int charType = Character.getType(cp);
        if (charType == Character.NON_SPACING_MARK
                || charType == Character.ENCLOSING_MARK
                || charType == Character.FORMAT) {
            return 0;
        }
        if (isWideCodePoint(cp)) {
            return 2;
        }
        return 1;
    }

    private static boolean isWideCodePoint(int cp) {
        if (cp < 0x1100) {
            return false;
        }
        if (cp <= 0x115F) {
            return true; // Hangul Choseong Jamo
        }
        if (cp < 0x231A) {
            return false;
        }
        if (cp <= 0x2BEF) {
            return cp == 0x231A || cp == 0x231B
                    || cp == 0x2329 || cp == 0x232A
                    || (cp >= 0x23E9 && cp <= 0x23EC)
                    || cp == 0x23F0 || cp == 0x23F3
                    || cp == 0x25FD || cp == 0x25FE
                    || cp == 0x2614 || cp == 0x2615
                    || (cp >= 0x2648 && cp <= 0x2653)
                    || cp == 0x267F || cp == 0x2693 || cp == 0x26A1
                    || cp == 0x26AA || cp == 0x26AB
                    || cp == 0x26BD || cp == 0x26BE
                    || cp == 0x26C4 || cp == 0x26C5
                    || cp == 0x26CE || cp == 0x26D4 || cp == 0x26EA
                    || cp == 0x26F2 || cp == 0x26F3 || cp == 0x26F5
                    || cp == 0x26FA || cp == 0x26FD
                    || cp == 0x2705 || cp == 0x270A || cp == 0x270B
                    || cp == 0x2728 || cp == 0x274C || cp == 0x274E
                    || (cp >= 0x2753 && cp <= 0x2755) || cp == 0x2757
                    || (cp >= 0x2795 && cp <= 0x2797)
                    || cp == 0x27B0 || cp == 0x27BF
                    || cp == 0x2B1B || cp == 0x2B1C || cp == 0x2B50 || cp == 0x2B55;
        }
        return (cp >= 0x2E80 && cp <= 0x303E)
                || (cp >= 0x3040 && cp <= 0x33FF)
                || (cp >= 0x3400 && cp <= 0x4DBF)
                || (cp >= 0x4E00 && cp <= 0xA4CF)
                || (cp >= 0xA960 && cp <= 0xA97C)
                || (cp >= 0xAC00 && cp <= 0xD7A3)
                || (cp >= 0xF900 && cp <= 0xFAFF)
                || (cp >= 0xFE10 && cp <= 0xFE19)
                || (cp >= 0xFE30 && cp <= 0xFE6F)
                || (cp >= 0xFF01 && cp <= 0xFF60)
                || (cp >= 0xFFE0 && cp <= 0xFFE6)
                || (cp >= 0x16FE0 && cp <= 0x16FE4)
                || (cp >= 0x16FF0 && cp <= 0x16FF1)
                || (cp >= 0x17000 && cp <= 0x187F7)
                || (cp >= 0x18800 && cp <= 0x18CD5)
                || (cp >= 0x18D00 && cp <= 0x18D08)
                || (cp >= 0x1AFF0 && cp <= 0x1B2FB)
                || cp == 0x1F004 || cp == 0x1F0CF || cp == 0x1F18E
                || (cp >= 0x1F191 && cp <= 0x1F19A)
                || (cp >= 0x1F1E6 && cp <= 0x1F265)
                || (cp >= 0x1F300 && cp <= 0x1F64F)
                || (cp >= 0x1F680 && cp <= 0x1F6FF)
                || (cp >= 0x1F7E0 && cp <= 0x1F7EB) || cp == 0x1F7F0
                || (cp >= 0x1F900 && cp <= 0x1F9FF)
                || (cp >= 0x1FA70 && cp <= 0x1FAFF)
                || (cp >= 0x20000 && cp <= 0x2FFFD)
                || (cp >= 0x30000 && cp <= 0x3FFFD);
    }

    private void pushHistoryLine(StyledLine line) {
        while (historyLines.size() >= maxLines) {
            historyLines.pollFirst();
            if (pendingColdGeneration >= 0L) {
                evictedSinceHotResize++;
            }
        }
        historyLines.addLast(line);
    }

    private static int parseSingleParam(String params, int defaultValue) {
        if (params == null || params.isEmpty()) {
            return defaultValue;
        }
        int semi = params.indexOf(';');
        String first = semi >= 0 ? params.substring(0, semi) : params;
        return parseNonNegativeInt(first, defaultValue);
    }

    private static int parseNonNegativeInt(String token, int defaultValue) {
        if (token == null || token.isEmpty()) {
            return defaultValue;
        }
        int acc = 0;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < '0' || c > '9') {
                return defaultValue;
            }
            acc = Math.min(1_000_000, acc * 10 + (c - '0'));
        }
        return acc;
    }

    private static int clampRange(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static int[] buildXterm256Palette() {
        int[] palette = new int[256];
        palette[0] = 0xFF000000;
        palette[1] = 0xFFCD0000;
        palette[2] = 0xFF00CD00;
        palette[3] = 0xFFCDCD00;
        palette[4] = 0xFF0000EE;
        palette[5] = 0xFFCD00CD;
        palette[6] = 0xFF00CDCD;
        palette[7] = 0xFFE5E5E5;
        palette[8] = 0xFF7F7F7F;
        palette[9] = 0xFFFF0000;
        palette[10] = 0xFF00FF00;
        palette[11] = 0xFFFFFF00;
        palette[12] = 0xFF5C5CFF;
        palette[13] = 0xFFFF00FF;
        palette[14] = 0xFF00FFFF;
        palette[15] = 0xFFFFFFFF;
        int[] steps = {0, 95, 135, 175, 215, 255};
        for (int i = 0; i < 216; i++) {
            int r = steps[i / 36];
            int g = steps[(i / 6) % 6];
            int b = steps[i % 6];
            palette[16 + i] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }
        for (int i = 0; i < 24; i++) {
            int gray = 8 + i * 10;
            palette[232 + i] = 0xFF000000 | (gray << 16) | (gray << 8) | gray;
        }
        return palette;
    }

    private static final class MutableLine {

        private long lineId = 0L;
        private boolean touched = false;
        private boolean softWrapped = false;
        private int[] codePoints = new int[80];
        private int[] fgArgb = new int[80];
        private int[] bgArgb = new int[80];
        private int[] flags = new int[80];
        private String[] combiningExtras = null;
        private int length = 0;
        private StyledLine cachedStyledLine = null;
        private long cachedStyledLineId = -1L;

        private int length() {
            return length;
        }

        private String extractTrimmedPlainText() {
            return extractRightTrimmedPlainText().trim();
        }

        private String extractRightTrimmedPlainText() {
            if (length == 0) {
                return "";
            }
            StringBuilder sb = new StringBuilder(length);
            for (int i = 0; i < length; i++) {
                int cp = codePoints[i];
                if (cp == WIDE_CONT_CELL) {
                    continue;
                }
                sb.appendCodePoint(cp);
                if (combiningExtras != null && i < combiningExtras.length && combiningExtras[i] != null) {
                    sb.append(combiningExtras[i]);
                }
            }
            int end = sb.length();
            while (end > 0) {
                char c = sb.charAt(end - 1);
                if (c == ' ' || c == '\t') {
                    end--;
                } else {
                    break;
                }
            }
            return end == sb.length() ? sb.toString() : sb.substring(0, end);
        }

        private void invalidateCache() {
            cachedStyledLine = null;
            cachedStyledLineId = -1L;
        }

        private void setSoftWrapped(boolean wrapped) {
            if (this.softWrapped != wrapped) {
                this.softWrapped = wrapped;
                invalidateCache();
            }
        }

        private boolean isWideLeadAt(int col) {
            return col >= 0 && col + 1 < length && codePoints[col + 1] == WIDE_CONT_CELL;
        }

        private void clear() {
            if (combiningExtras != null && length > 0) {
                Arrays.fill(combiningExtras, 0, Math.min(length, combiningExtras.length), null);
            }
            length = 0;
            invalidateCache();
        }

        private void resetUntouched() {
            clear();
            touched = false;
            softWrapped = false;
            lineId = 0L;
            invalidateCache();
        }

        private void clearExtra(int col) {
            if (combiningExtras != null && col >= 0 && col < combiningExtras.length) {
                combiningExtras[col] = null;
            }
        }

        private void setExtraDirect(int col, String extra) {
            if (col < 0 || col >= length || extra == null) {
                return;
            }
            if (combiningExtras == null) {
                combiningExtras = new String[codePoints.length];
            }
            combiningExtras[col] = extra;
            invalidateCache();
        }

        private void padUntouchedUpTo(int col) {
            if (col > length) {
                for (int i = length; i < col; i++) {
                    codePoints[i] = ' ';
                    fgArgb[i] = DEFAULT_FG_ARGB;
                    bgArgb[i] = DEFAULT_BG_ARGB;
                    flags[i] = 0;
                    clearExtra(i);
                }
            }
        }

        private void healSplitWideAt(int col) {
            if (col < 0 || col >= length) {
                return;
            }
            if (codePoints[col] == WIDE_CONT_CELL) {
                codePoints[col] = ' ';
                clearExtra(col);
                if (col > 0) {
                    codePoints[col - 1] = ' ';
                    clearExtra(col - 1);
                }
            } else if (col + 1 < length && codePoints[col + 1] == WIDE_CONT_CELL) {
                codePoints[col + 1] = ' ';
                clearExtra(col + 1);
            }
        }

        private void writeAsciiRun(int startCol, byte[] src, int srcOff, int count, int fg, int bg, int cellFlags) {
            if (startCol < 0 || count <= 0 || startCol + count > 16_384) {
                return;
            }
            int endCol = startCol + count;
            ensureCapacity(endCol);
            padUntouchedUpTo(startCol);
            healSplitWideAt(startCol);
            healSplitWideAt(endCol - 1);
            for (int k = 0; k < count; k++) {
                int c = startCol + k;
                codePoints[c] = src[srcOff + k] & 0xFF;
                fgArgb[c] = fg;
                bgArgb[c] = bg;
                flags[c] = cellFlags;
            }
            if (combiningExtras != null) {
                int clearEnd = Math.min(endCol, combiningExtras.length);
                if (startCol < clearEnd) {
                    Arrays.fill(combiningExtras, startCol, clearEnd, null);
                }
            }
            if (endCol > length) {
                length = endCol;
            }
            invalidateCache();
        }

        private void setCell(int col, int cp, int fg, int bg, int cellFlags) {
            if (col < 0 || col > 16_384) {
                return;
            }
            ensureCapacity(col + 1);
            padUntouchedUpTo(col);
            healSplitWideAt(col);
            codePoints[col] = cp;
            fgArgb[col] = fg;
            bgArgb[col] = bg;
            flags[col] = cellFlags;
            clearExtra(col);
            if (col + 1 > length) {
                length = col + 1;
            }
            invalidateCache();
        }

        private void setWideCell(int col, int cp, int fg, int bg, int cellFlags) {
            if (col < 0 || col > 16_383) {
                return;
            }
            ensureCapacity(col + 2);
            padUntouchedUpTo(col);
            healSplitWideAt(col);
            healSplitWideAt(col + 1);
            codePoints[col] = cp;
            fgArgb[col] = fg;
            bgArgb[col] = bg;
            flags[col] = cellFlags;
            clearExtra(col);

            codePoints[col + 1] = WIDE_CONT_CELL;
            fgArgb[col + 1] = fg;
            bgArgb[col + 1] = bg;
            flags[col + 1] = cellFlags;
            clearExtra(col + 1);
            if (col + 2 > length) {
                length = col + 2;
            }
            invalidateCache();
        }

        private void promoteSingleToWideWithLimit(int baseCol, int maxCols) {
            if (baseCol < 0 || baseCol >= length || baseCol + 1 >= maxCols) {
                return;
            }
            ensureCapacity(baseCol + 2);
            healSplitWideAt(baseCol + 1);
            codePoints[baseCol + 1] = WIDE_CONT_CELL;
            fgArgb[baseCol + 1] = fgArgb[baseCol];
            bgArgb[baseCol + 1] = bgArgb[baseCol];
            flags[baseCol + 1] = flags[baseCol];
            clearExtra(baseCol + 1);
            if (baseCol + 2 > length) {
                length = baseCol + 2;
            }
            invalidateCache();
        }

        private void promoteSingleToWideInPlace(int baseCol) {
            if (baseCol < 0 || baseCol >= length) {
                return;
            }
            ensureCapacity(length + 1);
            int tail = length - (baseCol + 1);
            if (tail > 0) {
                System.arraycopy(codePoints, baseCol + 1, codePoints, baseCol + 2, tail);
                System.arraycopy(fgArgb, baseCol + 1, fgArgb, baseCol + 2, tail);
                System.arraycopy(bgArgb, baseCol + 1, bgArgb, baseCol + 2, tail);
                System.arraycopy(flags, baseCol + 1, flags, baseCol + 2, tail);
                if (combiningExtras != null) {
                    System.arraycopy(combiningExtras, baseCol + 1, combiningExtras, baseCol + 2, tail);
                }
            }
            codePoints[baseCol + 1] = WIDE_CONT_CELL;
            fgArgb[baseCol + 1] = fgArgb[baseCol];
            bgArgb[baseCol + 1] = bgArgb[baseCol];
            flags[baseCol + 1] = flags[baseCol];
            clearExtra(baseCol + 1);
            length++;
            invalidateCache();
        }

        private void appendCombiningMark(int col, int cp) {
            if (col < 0 || col >= length) {
                return;
            }
            int target = (codePoints[col] == WIDE_CONT_CELL && col > 0) ? (col - 1) : col;
            if (codePoints[target] == WIDE_CONT_CELL) {
                return;
            }
            if (combiningExtras == null) {
                combiningExtras = new String[codePoints.length];
            }
            String mark = new String(Character.toChars(cp));
            String prev = combiningExtras[target];
            if (prev == null) {
                combiningExtras[target] = mark;
                invalidateCache();
            } else if (prev.length() + mark.length() <= 32) {
                combiningExtras[target] = prev + mark;
                invalidateCache();
            }
        }

        private void eraseFromCursorToEnd(int cursor) {
            if (cursor < length) {
                int cut = Math.max(0, cursor);
                if (cut > 0 && cut < length && codePoints[cut] == WIDE_CONT_CELL) {
                    codePoints[cut - 1] = ' ';
                    clearExtra(cut - 1);
                }
                if (combiningExtras != null) {
                    Arrays.fill(combiningExtras, cut, Math.min(length, combiningExtras.length), null);
                }
                length = cut;
                invalidateCache();
            }
        }

        private void eraseFromStartToCursor(int cursor, int fg, int bg, int cellFlags) {
            if (length == 0) {
                return;
            }
            int endInclusive = Math.min(cursor, length - 1);
            if (endInclusive + 1 < length && codePoints[endInclusive + 1] == WIDE_CONT_CELL) {
                codePoints[endInclusive + 1] = ' ';
                clearExtra(endInclusive + 1);
            }
            for (int i = 0; i <= endInclusive; i++) {
                codePoints[i] = ' ';
                fgArgb[i] = fg;
                bgArgb[i] = bg;
                flags[i] = cellFlags;
                clearExtra(i);
            }
            invalidateCache();
        }

        private void deleteChars(int cursor, int count) {
            if (cursor < 0 || cursor >= length || count <= 0) {
                return;
            }
            if (codePoints[cursor] == WIDE_CONT_CELL && cursor > 0) {
                codePoints[cursor - 1] = ' ';
                clearExtra(cursor - 1);
            }
            int del = Math.min(count, length - cursor);
            if (cursor + del < length && codePoints[cursor + del] == WIDE_CONT_CELL) {
                codePoints[cursor + del] = ' ';
                clearExtra(cursor + del);
            }
            int tail = length - (cursor + del);
            if (tail > 0) {
                System.arraycopy(codePoints, cursor + del, codePoints, cursor, tail);
                System.arraycopy(fgArgb, cursor + del, fgArgb, cursor, tail);
                System.arraycopy(bgArgb, cursor + del, bgArgb, cursor, tail);
                System.arraycopy(flags, cursor + del, flags, cursor, tail);
                if (combiningExtras != null) {
                    System.arraycopy(combiningExtras, cursor + del, combiningExtras, cursor, tail);
                }
            }
            if (combiningExtras != null) {
                Arrays.fill(combiningExtras, length - del, Math.min(length, combiningExtras.length), null);
            }
            length -= del;
            invalidateCache();
        }

        private void insertBlankChars(int cursor, int count, int fg, int bg, int cellFlags, int maxCols) {
            if (cursor < 0 || cursor >= maxCols || count <= 0) {
                return;
            }
            if (cursor < length && codePoints[cursor] == WIDE_CONT_CELL && cursor > 0) {
                codePoints[cursor - 1] = ' ';
                clearExtra(cursor - 1);
            }
            int ins = Math.min(count, maxCols - cursor);
            int baseLen = Math.min(maxCols, Math.max(length, cursor));
            int newLength = Math.min(maxCols, baseLen + ins);
            ensureCapacity(newLength);
            padUntouchedUpTo(cursor);
            int srcAtRightMargin = (maxCols - 1) - ins;
            boolean truncatedWideClusterAtMargin =
                    (srcAtRightMargin >= cursor && isWideLeadAt(srcAtRightMargin));
            int copyTail = Math.max(0, Math.min(length - cursor, maxCols - (cursor + ins)));
            if (copyTail > 0) {
                System.arraycopy(codePoints, cursor, codePoints, cursor + ins, copyTail);
                System.arraycopy(fgArgb, cursor, fgArgb, cursor + ins, copyTail);
                System.arraycopy(bgArgb, cursor, bgArgb, cursor + ins, copyTail);
                System.arraycopy(flags, cursor, flags, cursor + ins, copyTail);
                if (combiningExtras != null) {
                    System.arraycopy(combiningExtras, cursor, combiningExtras, cursor + ins, copyTail);
                }
            }
            for (int i = 0; i < ins; i++) {
                codePoints[cursor + i] = ' ';
                fgArgb[cursor + i] = fg;
                bgArgb[cursor + i] = bg;
                flags[cursor + i] = cellFlags;
                clearExtra(cursor + i);
            }
            if (newLength == maxCols && codePoints[maxCols - 1] != WIDE_CONT_CELL
                    && (truncatedWideClusterAtMargin || wcwidth(codePoints[maxCols - 1]) == 2)) {
                codePoints[maxCols - 1] = ' ';
                clearExtra(maxCols - 1);
            }
            length = newLength;
            invalidateCache();
        }

        private void eraseCharsToSpaces(int cursor, int count, int fg, int bg, int cellFlags, int maxCols) {
            if (cursor < 0 || cursor >= maxCols || count <= 0) {
                return;
            }
            int n = Math.min(count, maxCols - cursor);
            ensureCapacity(cursor + n);
            padUntouchedUpTo(cursor);
            if (cursor < length && codePoints[cursor] == WIDE_CONT_CELL && cursor > 0) {
                codePoints[cursor - 1] = ' ';
                clearExtra(cursor - 1);
            }
            if (cursor + n < length && codePoints[cursor + n] == WIDE_CONT_CELL) {
                codePoints[cursor + n] = ' ';
                clearExtra(cursor + n);
            }
            for (int i = 0; i < n; i++) {
                codePoints[cursor + i] = ' ';
                fgArgb[cursor + i] = fg;
                bgArgb[cursor + i] = bg;
                flags[cursor + i] = cellFlags;
                clearExtra(cursor + i);
            }
            if (cursor + n > length) {
                length = cursor + n;
            }
            invalidateCache();
        }

        private StyledLine toStyledLine(long id) {
            if (cachedStyledLine != null
                    && cachedStyledLineId == id
                    && cachedStyledLine.softWrapped() == softWrapped) {
                return cachedStyledLine;
            }
            if (length == 0) {
                StyledLine empty = new StyledLine(id, Collections.emptyList(), false, "", softWrapped);
                cachedStyledLine = empty;
                cachedStyledLineId = id;
                return empty;
            }
            List<StyledSpan> spans = new ArrayList<>(4);
            StringBuilder runText = new StringBuilder(length);
            int runFg = 0;
            int runBg = 0;
            int runFlags = 0;
            boolean hasRun = false;

            for (int i = 0; i < length; i++) {
                int cp = codePoints[i];
                if (cp == WIDE_CONT_CELL) {
                    continue;
                }
                if (!hasRun) {
                    runFg = fgArgb[i];
                    runBg = bgArgb[i];
                    runFlags = flags[i];
                    hasRun = true;
                } else if (fgArgb[i] != runFg || bgArgb[i] != runBg || flags[i] != runFlags) {
                    spans.add(makeSpan(runText.toString(), runFg, runBg, runFlags));
                    runText.setLength(0);
                    runFg = fgArgb[i];
                    runBg = bgArgb[i];
                    runFlags = flags[i];
                }
                runText.appendCodePoint(cp);
                if (combiningExtras != null && combiningExtras[i] != null) {
                    runText.append(combiningExtras[i]);
                }
            }
            if (hasRun && runText.length() > 0) {
                spans.add(makeSpan(runText.toString(), runFg, runBg, runFlags));
            }
            StyledLine built = new StyledLine(id, spans, false, "", softWrapped);
            cachedStyledLine = built;
            cachedStyledLineId = id;
            return built;
        }

        private static StyledSpan makeSpan(String text, int fg, int bg, int cellFlags) {
            return new StyledSpan(
                    text,
                    fg,
                    bg,
                    (cellFlags & FLAG_BOLD) != 0,
                    (cellFlags & FLAG_ITALIC) != 0,
                    (cellFlags & FLAG_UNDERLINE) != 0,
                    (cellFlags & FLAG_STRIKETHROUGH) != 0,
                    (cellFlags & FLAG_DIM) != 0
            );
        }

        private void ensureCapacity(int minCap) {
            if (minCap <= codePoints.length) {
                return;
            }
            int newCap = Math.max(minCap, codePoints.length * 2);
            codePoints = Arrays.copyOf(codePoints, newCap);
            fgArgb = Arrays.copyOf(fgArgb, newCap);
            bgArgb = Arrays.copyOf(bgArgb, newCap);
            flags = Arrays.copyOf(flags, newCap);
            if (combiningExtras != null) {
                combiningExtras = Arrays.copyOf(combiningExtras, newCap);
            }
        }
    }

    /**
     * Segmented 256-line immutable block ring backing {@code historyLines} so 60 Hz
     * {@link #snapshotLines(boolean)} copies ~80 frozen block references instead of 20,000 line references.
     */
    private static final class HistoryBlockRing implements Iterable<StyledLine> {
        private static final int BLOCK_SHIFT = 8;
        private static final int BLOCK_SIZE = 1 << BLOCK_SHIFT; // 256
        private static final int BLOCK_MASK = BLOCK_SIZE - 1;   // 0xFF
        private static final StyledLine[][] EMPTY_BLOCKS = new StyledLine[0][];

        private final ArrayDeque<StyledLine[]> fullBlocks = new ArrayDeque<>(64);
        private StyledLine[] tailBlock = new StyledLine[BLOCK_SIZE];
        private int fullHeadOffset = 0;
        private int tailStart = 0;
        private int tailEnd = 0;
        private int size = 0;

        int size() {
            return size;
        }

        void clear() {
            fullBlocks.clear();
            tailBlock = new StyledLine[BLOCK_SIZE];
            fullHeadOffset = 0;
            tailStart = 0;
            tailEnd = 0;
            size = 0;
        }

        void addLast(StyledLine line) {
            if (tailEnd == BLOCK_SIZE) {
                if (tailStart == BLOCK_SIZE) {
                    tailStart = 0;
                    tailEnd = 0;
                } else {
                    if (fullBlocks.isEmpty()) {
                        fullHeadOffset = tailStart;
                    }
                    fullBlocks.addLast(tailBlock);
                    tailBlock = new StyledLine[BLOCK_SIZE];
                    tailStart = 0;
                    tailEnd = 0;
                }
            }
            tailBlock[tailEnd++] = line;
            size++;
        }

        StyledLine pollFirst() {
            if (size == 0) {
                return null;
            }
            size--;
            if (!fullBlocks.isEmpty()) {
                StyledLine[] headBlock = fullBlocks.peekFirst();
                StyledLine removed = headBlock[fullHeadOffset++];
                if (fullHeadOffset == BLOCK_SIZE) {
                    fullBlocks.pollFirst();
                    fullHeadOffset = 0;
                }
                return removed;
            }
            StyledLine removed = tailBlock[tailStart++];
            if (tailStart == tailEnd) {
                tailStart = 0;
                tailEnd = 0;
            }
            return removed;
        }

        StyledLine[] toArray() {
            if (size == 0) {
                return new StyledLine[0];
            }
            StyledLine[] out = new StyledLine[size];
            int pos = 0;
            if (!fullBlocks.isEmpty()) {
                boolean first = true;
                for (StyledLine[] blk : fullBlocks) {
                    int off = first ? fullHeadOffset : 0;
                    first = false;
                    int count = BLOCK_SIZE - off;
                    System.arraycopy(blk, off, out, pos, count);
                    pos += count;
                }
                if (tailEnd > 0) {
                    System.arraycopy(tailBlock, 0, out, pos, tailEnd);
                }
            } else {
                System.arraycopy(tailBlock, tailStart, out, 0, tailEnd - tailStart);
            }
            return out;
        }

        String findLastNonEmptyTrimmed() {
            for (int i = tailEnd - 1; i >= tailStart; i--) {
                String t = tailBlock[i].plainText().trim();
                if (!t.isEmpty()) {
                    return t;
                }
            }
            if (!fullBlocks.isEmpty()) {
                Iterator<StyledLine[]> desc = fullBlocks.descendingIterator();
                while (desc.hasNext()) {
                    StyledLine[] blk = desc.next();
                    int minIdx = (blk == fullBlocks.peekFirst()) ? fullHeadOffset : 0;
                    for (int i = BLOCK_SIZE - 1; i >= minIdx; i--) {
                        String t = blk[i].plainText().trim();
                        if (!t.isEmpty()) {
                            return t;
                        }
                    }
                }
            }
            return "";
        }

        List<StyledLine> buildCompositeSnapshot(
                boolean inAltScreen,
                int skipTotal,
                ArrayList<MutableLine> screen,
                int lastScreenRow,
                boolean showCursor,
                int clampedCurRow,
                int activeCurCol
        ) {
            int histCount = inAltScreen ? 0 : size;
            int screenCount = lastScreenRow + 1;
            int keptTotal = (histCount + screenCount) - skipTotal;
            if (keptTotal <= 0) {
                return Collections.emptyList();
            }

            StyledLine[][] snapFrozenBlocks = EMPTY_BLOCKS;
            int snapHeadOffset = 0;
            int snapFrozenCount = 0;
            StyledLine[] tailAndScreen;

            if (inAltScreen || skipTotal >= histCount) {
                int screenSkip = skipTotal - histCount;
                int keptScreen = Math.max(0, screenCount - screenSkip);
                tailAndScreen = new StyledLine[keptScreen];
                int tPos = 0;
                for (int r = screenSkip; r <= lastScreenRow; r++) {
                    MutableLine ml = screen.get(r);
                    long id = ml.touched ? ml.lineId : -(r + 1L);
                    StyledLine sl = ml.toStyledLine(id);
                    if (showCursor && r == clampedCurRow) {
                        sl = sl.withCursorCol(activeCurCol);
                    }
                    tailAndScreen[tPos++] = sl;
                }
            } else if (fullBlocks.isEmpty()) {
                int histKeep = histCount - skipTotal;
                tailAndScreen = new StyledLine[histKeep + screenCount];
                System.arraycopy(tailBlock, tailStart + skipTotal, tailAndScreen, 0, histKeep);
                int tPos = histKeep;
                for (int r = 0; r <= lastScreenRow; r++) {
                    MutableLine ml = screen.get(r);
                    long id = ml.touched ? ml.lineId : -(r + 1L);
                    StyledLine sl = ml.toStyledLine(id);
                    if (showCursor && r == clampedCurRow) {
                        sl = sl.withCursorCol(activeCurCol);
                    }
                    tailAndScreen[tPos++] = sl;
                }
            } else {
                int totalFrozen = (fullBlocks.size() << BLOCK_SHIFT) - fullHeadOffset;
                if (skipTotal >= totalFrozen) {
                    int tailSkip = skipTotal - totalFrozen;
                    int tailKeep = tailEnd - tailSkip;
                    tailAndScreen = new StyledLine[tailKeep + screenCount];
                    if (tailKeep > 0) {
                        System.arraycopy(tailBlock, tailSkip, tailAndScreen, 0, tailKeep);
                    }
                    int tPos = tailKeep;
                    for (int r = 0; r <= lastScreenRow; r++) {
                        MutableLine ml = screen.get(r);
                        long id = ml.touched ? ml.lineId : -(r + 1L);
                        StyledLine sl = ml.toStyledLine(id);
                        if (showCursor && r == clampedCurRow) {
                            sl = sl.withCursorCol(activeCurCol);
                        }
                        tailAndScreen[tPos++] = sl;
                    }
                } else {
                    int effOffset = fullHeadOffset + skipTotal;
                    int dropBlocks = effOffset >>> BLOCK_SHIFT;
                    snapHeadOffset = effOffset & BLOCK_MASK;
                    snapFrozenCount = totalFrozen - skipTotal;
                    int keptBlocksCount = fullBlocks.size() - dropBlocks;
                    snapFrozenBlocks = new StyledLine[keptBlocksCount][];
                    int bIdx = 0;
                    int seen = 0;
                    for (StyledLine[] blk : fullBlocks) {
                        if (seen++ >= dropBlocks) {
                            snapFrozenBlocks[bIdx++] = blk;
                        }
                    }
                    tailAndScreen = new StyledLine[tailEnd + screenCount];
                    if (tailEnd > 0) {
                        System.arraycopy(tailBlock, 0, tailAndScreen, 0, tailEnd);
                    }
                    int tPos = tailEnd;
                    for (int r = 0; r <= lastScreenRow; r++) {
                        MutableLine ml = screen.get(r);
                        long id = ml.touched ? ml.lineId : -(r + 1L);
                        StyledLine sl = ml.toStyledLine(id);
                        if (showCursor && r == clampedCurRow) {
                            sl = sl.withCursorCol(activeCurCol);
                        }
                        tailAndScreen[tPos++] = sl;
                    }
                }
            }

            return new BlockSnapshotList(
                    snapFrozenBlocks,
                    snapHeadOffset,
                    snapFrozenCount,
                    tailAndScreen,
                    snapFrozenCount + tailAndScreen.length);
        }

        @Override
        public Iterator<StyledLine> iterator() {
            final StyledLine[][] blocks = fullBlocks.isEmpty() ? EMPTY_BLOCKS : fullBlocks.toArray(new StyledLine[0][]);
            final int initHeadOff = fullHeadOffset;
            final StyledLine[] capturedTail = tailBlock;
            final int tStart = fullBlocks.isEmpty() ? tailStart : 0;
            final int tEnd = tailEnd;
            return new Iterator<>() {
                private int blkIdx = 0;
                private int slotIdx = initHeadOff;
                private int tailIdx = tStart;

                @Override
                public boolean hasNext() {
                    return blkIdx < blocks.length || tailIdx < tEnd;
                }

                @Override
                public StyledLine next() {
                    if (blkIdx < blocks.length) {
                        StyledLine item = blocks[blkIdx][slotIdx++];
                        if (slotIdx == BLOCK_SIZE) {
                            blkIdx++;
                            slotIdx = 0;
                        }
                        return item;
                    }
                    if (tailIdx < tEnd) {
                        return capturedTail[tailIdx++];
                    }
                    throw new NoSuchElementException();
                }
            };
        }
    }

    static final class BlockSnapshotList extends AbstractList<StyledLine> implements RandomAccess {
        private final StyledLine[][] frozenBlocks;
        private final int headOffset;
        private final int frozenHistoryCount;
        private final StyledLine[] tailLines;
        private final int totalSize;

        BlockSnapshotList(
                StyledLine[][] frozenBlocks,
                int headOffset,
                int frozenHistoryCount,
                StyledLine[] tailLines,
                int totalSize
        ) {
            this.frozenBlocks = frozenBlocks;
            this.headOffset = headOffset;
            this.frozenHistoryCount = frozenHistoryCount;
            this.tailLines = tailLines;
            this.totalSize = totalSize;
        }

        @Override
        public StyledLine get(int index) {
            Objects.checkIndex(index, totalSize);
            if (index < frozenHistoryCount) {
                int phys = headOffset + index;
                return frozenBlocks[phys >>> 8][phys & 0xFF];
            }
            return tailLines[index - frozenHistoryCount];
        }

        @Override
        public int size() {
            return totalSize;
        }
    }
}
