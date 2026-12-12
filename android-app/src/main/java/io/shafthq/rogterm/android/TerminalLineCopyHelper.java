package io.shafthq.rogterm.android;

import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import java.util.List;

/**
 * Multi-line terminal log copy helper for Chaos Pocket Terminal.
 * Rejoins soft-wrapped terminal rows (via {@link StyledLine#softWrapped()} plus monospace
 * display-column continuation heuristics) or strips all line breaks so copied code, commands,
 * CJK logs, and URLs remain completely unbroken.
 */
public final class TerminalLineCopyHelper {

    public enum CopyMode {
        /** Joins every selected row directly with zero {@code \n} line breaks inserted. */
        STRIP_ALL_BREAKS,
        /**
         * Rejoins soft-wrapped terminal rows (and full-width unbroken continuation rows) without
         * inserting {@code \n}, while preserving intentional hard line breaks.
         */
        UNBROKEN_SMART,
        /** Preserves literal {@code \n} between every selected terminal row. */
        PRESERVE_LINE_BREAKS
    }

    private TerminalLineCopyHelper() {}

    /**
     * Expands an initial tapped row index upward and downward across any contiguous soft-wrapped
     * (or full-width unbroken continuation) rows so long-pressing any part of a wrapped command,
     * stack trace line, or URL pre-selects the full logical line.
     */
    public static int[] findWrappedBlockRange(
            List<StyledLine> lines, int anchorIndex, int terminalCols) {
        if (lines == null || lines.isEmpty()) {
            return new int[] {0, 0};
        }
        int clamped = Math.max(0, Math.min(lines.size() - 1, anchorIndex));
        int start = clamped;
        int end = clamped;

        while (start > 0 && isContinuationPair(lines.get(start - 1), lines.get(start), terminalCols)) {
            start--;
        }
        while (end + 1 < lines.size()
                && isContinuationPair(lines.get(end), lines.get(end + 1), terminalCols)) {
            end++;
        }
        return new int[] {start, end};
    }

    /**
     * Joins the inclusive range {@code [startIdx, endIdx]} of {@code lines} according to
     * {@code mode}.
     */
    public static String joinLines(
            List<StyledLine> lines,
            int startIdx,
            int endIdx,
            int terminalCols,
            CopyMode mode) {
        if (lines == null || lines.isEmpty()) {
            return "";
        }
        CopyMode effectiveMode = (mode != null) ? mode : CopyMode.STRIP_ALL_BREAKS;
        int lo = Math.max(0, Math.min(startIdx, endIdx));
        int hi = Math.min(lines.size() - 1, Math.max(startIdx, endIdx));
        if (lo > hi) {
            return "";
        }

        StringBuilder sb = new StringBuilder(Math.max(64, (hi - lo + 1) * 64));
        for (int i = lo; i <= hi; i++) {
            StyledLine cur = lines.get(i);
            String raw = (cur != null && cur.plainText() != null) ? cur.plainText() : "";
            boolean hasNext = (i < hi);
            StyledLine next = hasNext ? lines.get(i + 1) : null;
            boolean continuesToNext = hasNext && isContinuationPair(cur, next, terminalCols);

            if (effectiveMode == CopyMode.STRIP_ALL_BREAKS) {
                // Keep exact raw text for soft-wrapped segments; strip trailing padding otherwise.
                String piece =
                        (cur != null && cur.softWrapped())
                                ? stripCrLf(raw)
                                : stripCrLf(raw).stripTrailing();
                sb.append(piece);
            } else if (effectiveMode == CopyMode.UNBROKEN_SMART) {
                if (continuesToNext) {
                    String piece =
                            (cur != null && cur.softWrapped())
                                    ? stripCrLf(raw)
                                    : stripCrLf(raw).stripTrailing();
                    sb.append(piece);
                } else {
                    sb.append(stripCrLf(raw).stripTrailing());
                    if (hasNext) {
                        sb.append('\n');
                    }
                }
            } else {
                sb.append(stripCrLf(raw).stripTrailing());
                if (hasNext) {
                    sb.append('\n');
                }
            }
        }
        return sb.toString();
    }

    public static boolean isContinuationPair(
            StyledLine prev, StyledLine next, int terminalCols) {
        if (prev == null || next == null) {
            return false;
        }
        if (prev.isCommandBubble() || next.isCommandBubble()) {
            return false;
        }
        if (prev.softWrapped()) {
            return true;
        }
        String prevText = prev.plainText();
        String nextText = next.plainText();
        if (prevText == null || nextText == null) {
            return false;
        }
        String prevTrim = stripCrLf(prevText).stripTrailing();
        String nextClean = stripCrLf(nextText);
        if (prevTrim.isEmpty() || nextClean.trim().isEmpty()) {
            return false;
        }
        // Heuristic for tmux/SSH/TUI hard-wrapped rows that reached the terminal right margin
        // without setting DEC auto-wrap: full-width line measured in monospace display columns
        // ending in non-whitespace followed by a continuation starting with non-whitespace.
        int minFullWidth = (terminalCols > 16) ? (terminalCols - 2) : 60;
        if (displayColumnWidth(prevTrim) >= minFullWidth) {
            int lastCp = prevTrim.codePointBefore(prevTrim.length());
            int firstNextCp = nextClean.codePointAt(0);
            if (!Character.isWhitespace(lastCp) && !Character.isWhitespace(firstNextCp)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Computes terminal monospace display column width of {@code text}, accounting for East Asian
     * Wide / Fullwidth / CJK / Hangul / Emoji 2-cell glyphs, zero-width combining marks, VS16
     * emoji presentation widening, and ZWJ sequences.
     */
    public static int displayColumnWidth(CharSequence text) {
        if (text == null || text.length() == 0) {
            return 0;
        }
        int totalCols = 0;
        int prevBaseWidth = 0;
        boolean afterZwj = false;
        int i = 0;
        int len = text.length();
        while (i < len) {
            int cp = Character.codePointAt(text, i);
            i += Character.charCount(cp);

            if (cp == 0x200D) { // Zero-Width Joiner
                afterZwj = true;
                continue;
            }
            if (cp == 0xFE0F) { // Emoji presentation selector widens 1-col symbol base to 2 cols
                if (prevBaseWidth == 1) {
                    totalCols += 1;
                    prevBaseWidth = 2;
                }
                continue;
            }
            int w = codePointColumnWidth(cp);
            if (w == 0) {
                continue;
            }
            if (afterZwj) {
                afterZwj = false;
                continue;
            }
            totalCols += w;
            prevBaseWidth = w;
        }
        return totalCols;
    }

    public static int codePointColumnWidth(int cp) {
        if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
            return 0;
        }
        if ((cp >= 0x200B && cp <= 0x200F)
                || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2060 && cp <= 0x206F)
                || cp == 0xFEFF
                || (cp >= 0xFE00 && cp <= 0xFE0F)
                || (cp >= 0xE0100 && cp <= 0xE01EF)
                || (cp >= 0x1F3FB && cp <= 0x1F3FF)) {
            return 0;
        }
        int charType = Character.getType(cp);
        if (charType == Character.NON_SPACING_MARK
                || charType == Character.ENCLOSING_MARK
                || charType == Character.COMBINING_SPACING_MARK
                || charType == Character.FORMAT) {
            return 0;
        }
        if (isWideCodePoint(cp)) {
            return 2;
        }
        return 1;
    }

    private static boolean isWideCodePoint(int cp) {
        return (cp >= 0x1100 && cp <= 0x115F) // Hangul Jamo
                || cp == 0x2329
                || cp == 0x232A
                || (cp >= 0x2E80 && cp <= 0x303E) // CJK Radicals / Symbols
                || (cp >= 0x3040 && cp <= 0xA4CF && cp != 0x303F) // Hiragana..Yi
                || (cp >= 0xAC00 && cp <= 0xD7A3) // Hangul Syllables
                || (cp >= 0xF900 && cp <= 0xFAFF) // CJK Compatibility Ideographs
                || (cp >= 0xFE10 && cp <= 0xFE19)
                || (cp >= 0xFE30 && cp <= 0xFE6F)
                || (cp >= 0xFF01 && cp <= 0xFF60) // Fullwidth ASCII variants
                || (cp >= 0xFFE0 && cp <= 0xFFE6)
                || (cp >= 0x1F1E6 && cp <= 0x1F1FF) // Regional Indicator flags
                || (cp >= 0x1F300 && cp <= 0x1FAFF) // Emoji & Pictographs
                || (cp >= 0x20000 && cp <= 0x3FFFD); // Supplementary Ideographic Planes
    }

    public static int countLineBreaks(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                count++;
            }
        }
        return count;
    }

    private static String stripCrLf(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        if (s.indexOf('\r') < 0 && s.indexOf('\n') < 0) {
            return s;
        }
        return s.replace("\r", "").replace("\n", "");
    }
}
