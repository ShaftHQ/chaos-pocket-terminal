package io.shafthq.rogterm.android;

import android.content.Context;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.SpannedString;
import android.text.TextPaint;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.MetricAffectingSpan;
import android.text.style.StrikethroughSpan;
import android.text.style.UnderlineSpan;
import android.util.LruCache;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.ListView;
import android.widget.TextView;
import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledSpan;
import java.lang.ref.WeakReference;
import java.util.Collections;
import java.util.List;

/**
 * Virtualized 60 Hz {@link ListView} adapter rendering {@link StyledLine} snapshots into
 * zero-span plain {@link String} rows (default-styled BoringLayout fast path) or immutable
 * {@link SpannedString} rows ({@link TextView.BufferType#NORMAL}) with 16 / 256 / 24-bit TrueColor
 * ANSI spans, {@code SGR 2} {@code dim()} blending, command bubbles, visible DECTCEM
 * ({@code ?25h}/{@code ?25l}) Electric Cyan block cursor, and layout-safe dataset notifications.
 *
 * <p>RETRO-CARBON-15: Uses zero-copy {@link #submitLines(List)}, a zero-span plain-{@link String}
 * fast path in {@link #buildSpannable(StyledLine, ThemePalette)}, and a memory-weighted
 * {@link LruCache} preserved across tab switches, pinch-zoom, and geometry resizes (evicted only on
 * {@link #setThemePalette(ThemePalette)} and trimmed on {@code TRIM_MEMORY_UI_HIDDEN}).
 */
public final class TerminalSessionAdapter extends BaseAdapter {

    public static final float MIN_FONT_SP = 6.0f;
    public static final float MIN_BASE_FONT_SP = 7.5f;
    public static final float DEFAULT_FONT_SP = 11.5f;
    public static final float MAX_FONT_SP = 22.0f;

    public static final int CURSOR_BG_ARGB = 0xFF61D4FF; // Electric Cyan
    public static final int CURSOR_FG_ARGB = 0xFF06080D; // Void Dark

    /** Memory-weighted cache cap (~512 Ki character units including span overhead). */
    private static final int MAX_SPAN_CACHE_WEIGHT_CHARS = 512 * 1024;

    private static final StyledLine EMPTY_STYLED_LINE =
            new StyledLine(0L, Collections.emptyList(), false, "");

    private static final class RowViewHolder {
        final TextView textView;
        int appliedTextColor = 0;
        float appliedFontSp = -1f;

        RowViewHolder(TextView textView) {
            this.textView = textView;
        }
    }

    private final Context context;
    private final Handler mainHandler;
    private final LruCache<StyledLine, CharSequence> spanCache =
            new LruCache<>(MAX_SPAN_CACHE_WEIGHT_CHARS) {
                @Override
                protected int sizeOf(StyledLine key, CharSequence value) {
                    if (value == null) {
                        return 1;
                    }
                    int chars = Math.max(1, value.length());
                    if (value instanceof Spanned spanned) {
                        Object[] spans = spanned.getSpans(0, chars, Object.class);
                        int spanOverhead = (spans != null) ? (spans.length * 32) : 0;
                        return chars + spanOverhead;
                    }
                    return chars;
                }
            };

    private List<StyledLine> lines = Collections.emptyList();
    private List<StyledLine> deferredLayoutLines = null;
    private boolean hasDeferredLayoutLines = false;
    private static final int MAX_DEFERRED_LAYOUT_RETRIES = 4;

    private boolean pendingLayoutNotify = false;
    private int deferredLayoutRetryCount = 0;
    private WeakReference<ListView> attachedListViewRef = null;
    private float fontSizeSp = DEFAULT_FONT_SP;
    private ThemePalette themePalette = ThemePalette.DARK;

    public TerminalSessionAdapter(Context context) {
        this.context = context;
        Handler resolvedHandler = null;
        try {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper != null) {
                resolvedHandler = new Handler(mainLooper);
            }
        } catch (RuntimeException ignored) {
            // Pure-JVM unit test fallback against stubbed android.jar
        }
        this.mainHandler = resolvedHandler;
    }

    public void attachListView(ListView listView) {
        this.attachedListViewRef = (listView != null) ? new WeakReference<>(listView) : null;
        if (listView == null) {
            this.pendingLayoutNotify = false;
            if (this.hasDeferredLayoutLines) {
                this.lines =
                        (this.deferredLayoutLines != null)
                                ? this.deferredLayoutLines
                                : Collections.emptyList();
                this.deferredLayoutLines = null;
                this.hasDeferredLayoutLines = false;
            }
        }
    }

    /**
     * RETRO-CARBON-15: Zero-copy assignment of immutable {@link StyledLine} snapshot views
     * (paired with {@code AnsiTerminalBuffer.BlockSnapshotList}) eliminating 20,000-element
     * {@code ArrayList} allocations on 60 Hz output frames.
     */
    public void submitLines(List<StyledLine> nextLines) {
        List<StyledLine> snapshot =
                (nextLines == null || nextLines.isEmpty()) ? Collections.emptyList() : nextLines;
        ListView attachedListView =
                (this.attachedListViewRef != null) ? this.attachedListViewRef.get() : null;
        if (attachedListView != null && attachedListView.isInLayout()) {
            this.deferredLayoutLines = snapshot;
            this.hasDeferredLayoutLines = true;
            safeNotifyDataSetChanged();
            return;
        }
        this.deferredLayoutLines = null;
        this.hasDeferredLayoutLines = false;
        this.lines = snapshot;
        safeNotifyDataSetChanged();
    }

    public void clearCache() {
        spanCache.evictAll();
    }

    /** Trims rendered span cache to 25% capacity when UI moves to background. */
    public void trimMemory() {
        spanCache.trimToSize(MAX_SPAN_CACHE_WEIGHT_CHARS / 4);
    }

    public void invalidateAllSpans() {
        spanCache.evictAll();
        safeNotifyDataSetChanged();
    }

    public void setThemePalette(ThemePalette palette) {
        ThemePalette next = (palette != null) ? palette : ThemePalette.DARK;
        if (this.themePalette == next) {
            return;
        }
        this.themePalette = next;
        spanCache.evictAll();
        safeNotifyDataSetChanged();
    }

    public float fontSizeSp() {
        return fontSizeSp;
    }

    public boolean setFontSizeSp(float requestedSp) {
        if (Float.isNaN(requestedSp) || Float.isInfinite(requestedSp)) {
            return false;
        }
        float clamped = Math.max(MIN_FONT_SP, Math.min(MAX_FONT_SP, requestedSp));
        if (Math.round(Math.abs(clamped - this.fontSizeSp) * 10_000f) < 100) {
            return false;
        }
        this.fontSizeSp = clamped;
        safeNotifyDataSetChanged();
        return true;
    }

    @Override
    public void notifyDataSetChanged() {
        safeNotifyDataSetChanged();
    }

    private void commitDeferredLinesIfAny() {
        if (this.hasDeferredLayoutLines) {
            this.lines =
                    (this.deferredLayoutLines != null)
                            ? this.deferredLayoutLines
                            : Collections.emptyList();
            this.deferredLayoutLines = null;
            this.hasDeferredLayoutLines = false;
        }
    }

    private void safeNotifyDataSetChanged() {
        ListView attachedListView =
                (this.attachedListViewRef != null) ? this.attachedListViewRef.get() : null;
        if (attachedListView != null
                && attachedListView.isInLayout()
                && this.deferredLayoutRetryCount < MAX_DEFERRED_LAYOUT_RETRIES) {
            if (!this.pendingLayoutNotify) {
                this.pendingLayoutNotify = true;
                this.deferredLayoutRetryCount++;
                Runnable deferredFlush =
                        () -> {
                            this.pendingLayoutNotify = false;
                            ListView currentLv =
                                    (this.attachedListViewRef != null)
                                            ? this.attachedListViewRef.get()
                                            : null;
                            if (currentLv != null
                                    && currentLv.isInLayout()
                                    && this.deferredLayoutRetryCount
                                            < MAX_DEFERRED_LAYOUT_RETRIES) {
                                safeNotifyDataSetChanged();
                                return;
                            }
                            this.deferredLayoutRetryCount = 0;
                            commitDeferredLinesIfAny();
                            super.notifyDataSetChanged();
                        };
                boolean posted = attachedListView.post(deferredFlush);
                if (!posted && mainHandler != null) {
                    posted = mainHandler.post(deferredFlush);
                }
                if (!posted) {
                    this.pendingLayoutNotify = false;
                    this.deferredLayoutRetryCount = 0;
                    commitDeferredLinesIfAny();
                    super.notifyDataSetChanged();
                }
            }
            return;
        }
        this.deferredLayoutRetryCount = 0;
        commitDeferredLinesIfAny();
        super.notifyDataSetChanged();
    }

    @Override
    public int getCount() {
        return lines.size();
    }

    @Override
    public StyledLine getItem(int position) {
        List<StyledLine> snapshot = this.lines;
        if (position < 0 || position >= snapshot.size()) {
            return EMPTY_STYLED_LINE;
        }
        StyledLine item = snapshot.get(position);
        return (item != null) ? item : EMPTY_STYLED_LINE;
    }

    @Override
    public long getItemId(int position) {
        List<StyledLine> snapshot = this.lines;
        if (position < 0 || position >= snapshot.size()) {
            return -1L;
        }
        StyledLine item = snapshot.get(position);
        return (item != null) ? item.lineNumber() : -1L;
    }

    @Override
    public boolean hasStableIds() {
        return false;
    }

    @Override
    public View getView(int position, View convertView, ViewGroup parent) {
        RowViewHolder holder;
        TextView row;
        if (convertView instanceof TextView existingRow) {
            row = existingRow;
            Object tag = row.getTag();
            if (tag instanceof RowViewHolder existingHolder) {
                holder = existingHolder;
            } else {
                holder = new RowViewHolder(row);
                row.setTag(holder);
            }
        } else {
            row = new TextView(context);
            float density = context.getResources().getDisplayMetrics().density;
            int hPad = Math.round(ViewportMetricsCalculator.ROW_HORIZ_PAD_DP * density);
            int vPad = Math.round(1.5f * density);
            row.setLayoutParams(
                    new AbsListView.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT));
            row.setPadding(hPad, vPad, hPad, vPad);
            row.setTypeface(Typeface.MONOSPACE);
            row.setIncludeFontPadding(false);
            row.setHorizontallyScrolling(false);
            holder = new RowViewHolder(row);
            row.setTag(holder);
        }

        int targetFg = themePalette.terminalFg;
        if (holder.appliedTextColor != targetFg) {
            row.setTextColor(targetFg);
            holder.appliedTextColor = targetFg;
        }
        if (Float.compare(holder.appliedFontSp, fontSizeSp) != 0) {
            row.setTextSize(TypedValue.COMPLEX_UNIT_SP, fontSizeSp);
            holder.appliedFontSp = fontSizeSp;
        }

        List<StyledLine> snapshot = this.lines;
        if (position < 0 || position >= snapshot.size()) {
            row.setText("", TextView.BufferType.NORMAL);
            return row;
        }
        StyledLine styledLine = snapshot.get(position);
        if (styledLine == null) {
            row.setText("", TextView.BufferType.NORMAL);
            return row;
        }
        CharSequence rendered = spanCache.get(styledLine);
        if (rendered == null) {
            rendered = buildSpannable(styledLine, themePalette);
            spanCache.put(styledLine, rendered);
        }
        row.setText(rendered, TextView.BufferType.NORMAL);
        return row;
    }

    /**
     * Blends RGB ~55% toward the active cell background color for {@code SGR 2} ({@code dim()}).
     */
    public static int applyDimColor(int fgArgb, int bgArgb) {
        int effBg = ((bgArgb >>> 24) == 0) ? AnsiTerminalBuffer.DEFAULT_BG_ARGB : bgArgb;
        int fgR = (fgArgb >>> 16) & 0xFF;
        int fgG = (fgArgb >>> 8) & 0xFF;
        int fgB = fgArgb & 0xFF;
        int bgR = (effBg >>> 16) & 0xFF;
        int bgG = (effBg >>> 8) & 0xFF;
        int bgB = effBg & 0xFF;
        int r = Math.round(fgR * 0.45f + bgR * 0.55f);
        int g = Math.round(fgG * 0.45f + bgG * 0.55f);
        int b = Math.round(fgB * 0.45f + bgB * 0.55f);
        return 0xFF000000 | (Math.min(255, r) << 16) | (Math.min(255, g) << 8) | Math.min(255, b);
    }

    public static CharSequence buildSpannable(StyledLine line) {
        return buildSpannable(line, ThemePalette.DARK);
    }

    public static CharSequence buildSpannable(StyledLine line, ThemePalette palette) {
        ThemePalette p = (palette != null) ? palette : ThemePalette.DARK;
        if (line == null) {
            return "";
        }
        if (line.isCommandBubble()) {
            return buildCommandBubbleSpannable(line, p);
        }
        List<StyledSpan> spans = line.spans();
        int cursorCol = line.cursorCol();
        if (spans.isEmpty() && cursorCol < 0) {
            return "";
        }
        // RETRO-CARBON-15: Zero-span plain-String fast path for single-span unstyled rows
        // (activates Android BoringLayout with zero SpannableStringBuilder/Span allocations).
        if (cursorCol < 0 && spans.size() == 1) {
            StyledSpan single = spans.get(0);
            if (single == null || single.text() == null || single.text().isEmpty()) {
                return "";
            }
            if (!single.bold()
                    && !single.italic()
                    && !single.underline()
                    && !single.strikethrough()
                    && !single.dim()) {
                int rawBg = single.bgArgb();
                int mappedBg = p.mapTerminalBg(rawBg);
                if ((mappedBg >>> 24) == 0
                        && p.mapTerminalFg(single.fgArgb(), rawBg) == p.terminalFg) {
                    return single.text();
                }
            }
        }

        SpannableStringBuilder ssb = new SpannableStringBuilder();
        for (int i = 0; i < spans.size(); i++) {
            StyledSpan span = spans.get(i);
            if (span == null) {
                continue;
            }
            String text = span.text();
            if (text == null || text.isEmpty()) {
                continue;
            }
            int start = ssb.length();
            ssb.append(text);
            int end = ssb.length();

            int rawBg = span.bgArgb();
            int mappedBg = p.mapTerminalBg(rawBg);
            int mappedFg = p.mapTerminalFg(span.fgArgb(), rawBg);
            int fgColor = span.dim() ? p.applyDimColor(mappedFg, rawBg) : mappedFg;
            if (fgColor != p.terminalFg) {
                ssb.setSpan(
                        new ForegroundColorSpan(fgColor),
                        start,
                        end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }

            if ((mappedBg >>> 24) != 0) {
                ssb.setSpan(
                        new BackgroundColorSpan(mappedBg),
                        start,
                        end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }

            if (span.bold() || span.italic()) {
                ssb.setSpan(
                        new MonospaceStyleSpan(span.bold(), span.italic()),
                        start,
                        end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }

            if (span.underline()) {
                ssb.setSpan(
                        new UnderlineSpan(), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            if (span.strikethrough()) {
                ssb.setSpan(
                        new StrikethroughSpan(), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
        }

        if (cursorCol >= 0) {
            applyCursorHighlight(ssb, Math.min(cursorCol, 512), p);
        }
        if (ssb.length() == 0) {
            return "";
        }
        return new SpannedString(ssb);
    }

    private static CharSequence buildCommandBubbleSpannable(StyledLine line, ThemePalette p) {
        SpannableStringBuilder ssb = new SpannableStringBuilder();
        String prefix = " ❯ ";
        ssb.append(prefix);
        ssb.setSpan(
                new ForegroundColorSpan(p.cursorBg),
                0,
                prefix.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new MonospaceStyleSpan(true, false),
                0,
                prefix.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

        int cmdStart = ssb.length();
        String cmdText = line.plainText() != null ? line.plainText() : "";
        ssb.append(cmdText).append(' ');
        int cmdEnd = ssb.length();
        ssb.setSpan(
                new ForegroundColorSpan(p.cmdBubbleFg),
                cmdStart,
                cmdEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new MonospaceStyleSpan(true, false),
                cmdStart,
                cmdEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new BackgroundColorSpan(p.cmdBubbleBg),
                0,
                cmdEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

        String ts = line.timestamp();
        if (ts != null && !ts.isEmpty()) {
            int tsStart = ssb.length();
            ssb.append("  ").append(ts);
            ssb.setSpan(
                    new ForegroundColorSpan(p.textMuted),
                    tsStart,
                    ssb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        return new SpannedString(ssb);
    }

    private static void applyCursorHighlight(
            SpannableStringBuilder ssb, int targetCol, ThemePalette p) {
        AnsiTerminalBuffer.CursorClusterHit hit =
                AnsiTerminalBuffer.resolveCursorCluster(ssb, targetCol);
        if (hit.matched()) {
            ssb.setSpan(
                    new BackgroundColorSpan(p.cursorBg),
                    hit.start(),
                    hit.end(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            ssb.setSpan(
                    new ForegroundColorSpan(p.cursorFg),
                    hit.start(),
                    hit.end(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            return;
        }

        int pad = hit.padSpaces();
        for (int pIdx = 0; pIdx < pad; pIdx++) {
            ssb.append(' ');
        }
        int cStart = ssb.length();
        ssb.append(' ');
        int cEnd = ssb.length();
        ssb.setSpan(
                new BackgroundColorSpan(p.cursorBg),
                cStart,
                cEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ssb.setSpan(
                new ForegroundColorSpan(p.cursorFg),
                cStart,
                cEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    /**
     * Keeps SGR 1 (bold) and SGR 3 (italic) spans locked strictly to {@link Typeface#MONOSPACE}
     * via {@link TextPaint#setFakeBoldText(boolean)} and {@link TextPaint#setTextSkewX(float)},
     * preventing OEM Android ROMs from swapping bold spans to a proportional sans-serif typeface.
     */
    private static final class MonospaceStyleSpan extends MetricAffectingSpan {
        private final boolean bold;
        private final boolean italic;

        MonospaceStyleSpan(boolean bold, boolean italic) {
            this.bold = bold;
            this.italic = italic;
        }

        @Override
        public void updateDrawState(TextPaint tp) {
            apply(tp);
        }

        @Override
        public void updateMeasureState(TextPaint tp) {
            apply(tp);
        }

        private void apply(TextPaint tp) {
            if (tp == null) {
                return;
            }
            tp.setTypeface(Typeface.MONOSPACE);
            if (bold) {
                tp.setFakeBoldText(true);
            }
            if (italic) {
                tp.setTextSkewX(-0.20f);
            }
        }
    }
}
