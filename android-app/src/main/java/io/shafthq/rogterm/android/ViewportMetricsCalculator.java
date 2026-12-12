package io.shafthq.rogterm.android;

import android.graphics.Paint;
import android.graphics.Typeface;
import android.text.TextPaint;

/**
 * Exact monospace cell-advance & {@code solveExactFitSp} calculator locked strictly to fixed-pitch
 * {@link Typeface#MONOSPACE} (immune to OEM Android ROMs {@code Typeface.create(MONOSPACE, BOLD)}
 * proportional sans-serif fallback that overestimated capital 'M' width by 1.33x).
 */
public final class ViewportMetricsCalculator {
    public enum ScalePolicy { AUTO_FIT_UNTIL_INPUT, ALWAYS_SYNC_ON_FOCUS, LOCK_AUTO_FIT }

    public static final int MIN_COLS = 20;
    public static final int MAX_COLS = 240;
    public static final int MIN_ROWS = 5;
    public static final int MAX_ROWS = 200;

    public static final float MIN_AUTO_FIT_SP = 6.0f;
    public static final float MIN_BASE_FONT_SP = 7.5f;
    public static final float DEFAULT_BASE_FONT_SP = 11.5f;
    public static final float MAX_FONT_SP = 22.0f;
    public static final int ROW_HORIZ_PAD_DP = 4;

    private static final int SCROLLBAR_RESERVE_DP = 2;
    private static final String SAMPLE_64M =
            "MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM";
    private static final String SAMPLE_64I =
            "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii";
    private static final Object PAINT_LOCK = new Object();
    private static TextPaint cachedNormalPaint;
    private static TextPaint cachedFakeBoldPaint;
    private static boolean paintUnavailable = false;

    private ViewportMetricsCalculator() {}

    public static int clampCols(int cols) {
        return Math.max(MIN_COLS, Math.min(MAX_COLS, cols));
    }

    public static int clampRows(int rows) {
        return Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows));
    }

    public static float sanitizeBaseFontSp(float candidateSp) {
        return sanitizeSp(candidateSp, MIN_BASE_FONT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
    }

    public static float maxMonospaceCellAdvancePx(
            float fontSp, float scaledDensity, float density) {
        float safeDensity = sanitizeDensity(density, 1.0f);
        float safeScaled = sanitizeDensity(scaledDensity, safeDensity);
        float clampedSp = sanitizeSp(fontSp, MIN_AUTO_FIT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        float pxSize = clampedSp * safeScaled;

        float measured = measureWithTextPaint(pxSize);
        if (measured > 0f && !Float.isNaN(measured) && !Float.isInfinite(measured)) {
            return measured;
        }
        return 0.60f * pxSize;
    }

    public static int computeUsableRowWidthPx(
            int listViewWidthPx, int listHorizPaddingPx, float density) {
        if (listViewWidthPx <= 0) {
            return 0;
        }
        float safeDensity = sanitizeDensity(density, 1.0f);
        int rowHorizPadPx = Math.round(ROW_HORIZ_PAD_DP * safeDensity);
        int scrollbarReservePx = Math.round(SCROLLBAR_RESERVE_DP * safeDensity);
        int usable =
                listViewWidthPx
                        - Math.max(0, listHorizPaddingPx)
                        - (2 * rowHorizPadPx)
                        - scrollbarReservePx;
        return Math.max(0, usable);
    }

    public static int computeColsForFontSp(
            int usableWidthPx, float fontSp, float scaledDensity, float density) {
        if (usableWidthPx <= 0) {
            return 0;
        }
        float advance = maxMonospaceCellAdvancePx(fontSp, scaledDensity, density);
        if (advance <= 0f) {
            return 80;
        }
        int cols = (int) Math.floor((double) usableWidthPx / (double) advance);
        return clampCols(cols);
    }

    public static int computeRowsForFontSp(
            int usableHeightPx, float fontSp, float scaledDensity, float density) {
        if (usableHeightPx <= 0) {
            return 0;
        }
        float safeDensity = sanitizeDensity(density, 1.0f);
        float safeScaled = sanitizeDensity(scaledDensity, safeDensity);
        float clampedSp = sanitizeSp(fontSp, MIN_AUTO_FIT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        float pxSize = clampedSp * safeScaled;
        float glyphHeightPx = measureFontHeightWithTextPaint(pxSize);
        if (glyphHeightPx <= 0f || Float.isNaN(glyphHeightPx) || Float.isInfinite(glyphHeightPx)) {
            glyphHeightPx = 1.18f * pxSize;
        }
        int vPadPx = Math.round(1.5f * safeDensity);
        float rowHeightPx = (float) Math.ceil(glyphHeightPx) + (2 * vPadPx);
        if (rowHeightPx <= 0f) {
            return 24;
        }
        int rows = (int) Math.floor((double) usableHeightPx / (double) rowHeightPx);
        return clampRows(rows);
    }

    public static float solveExactFitSp(
            int usableWidthPx,
            int targetCols,
            float baseFontSp,
            float scaledDensity,
            float density) {
        float maxSp = sanitizeSp(baseFontSp, MIN_AUTO_FIT_SP, MAX_FONT_SP, DEFAULT_BASE_FONT_SP);
        if (usableWidthPx <= 0 || targetCols <= 0) {
            return maxSp;
        }
        float baseAdvance = maxMonospaceCellAdvancePx(maxSp, scaledDensity, density);
        if (Math.ceil((double) baseAdvance * targetCols) <= usableWidthPx) {
            return maxSp;
        }

        float linearEst =
                Math.min(
                        maxSp,
                        maxSp * ((float) usableWidthPx / (baseAdvance * targetCols)) + 0.06f);
        int minStep = Math.round(MIN_AUTO_FIT_SP * 50.0f); // 300 -> 6.00sp
        int maxStep = Math.round(maxSp * 50.0f);
        int step = Math.min(maxStep, Math.max(minStep, Math.round(linearEst * 50.0f)));

        while (step > minStep) {
            float candidateSp = step * 0.02f;
            float adv = maxMonospaceCellAdvancePx(candidateSp, scaledDensity, density);
            if (Math.ceil((double) adv * targetCols) <= usableWidthPx) {
                return Math.min(maxSp, candidateSp);
            }
            step--;
        }
        return MIN_AUTO_FIT_SP;
    }

    private static float measureWithTextPaint(float pxSize) {
        synchronized (PAINT_LOCK) {
            if (paintUnavailable) {
                return 0f;
            }
            try {
                ensurePaintsLocked();
                cachedNormalPaint.setTextSize(pxSize);
                float normalM = cachedNormalPaint.measureText(SAMPLE_64M) / 64.0f;
                float normalI = cachedNormalPaint.measureText(SAMPLE_64I) / 64.0f;
                float baseAdv =
                        (Math.abs(normalM - normalI) <= 0.35f)
                                ? normalM
                                : ((normalM + normalI) * 0.5f);

                cachedFakeBoldPaint.setTextSize(pxSize);
                float fbM = cachedFakeBoldPaint.measureText(SAMPLE_64M) / 64.0f;
                float fbI = cachedFakeBoldPaint.measureText(SAMPLE_64I) / 64.0f;
                if (Math.abs(fbM - fbI) <= 0.35f && fbM <= baseAdv * 1.04f) {
                    return Math.max(baseAdv, fbM);
                }
                return baseAdv;
            } catch (Throwable t) {
                paintUnavailable = true;
                return 0f;
            }
        }
    }

    private static float measureFontHeightWithTextPaint(float pxSize) {
        synchronized (PAINT_LOCK) {
            if (paintUnavailable) {
                return 0f;
            }
            try {
                ensurePaintsLocked();
                cachedNormalPaint.setTextSize(pxSize);
                Paint.FontMetrics fm = cachedNormalPaint.getFontMetrics();
                if (fm == null) {
                    return 0f;
                }
                return fm.descent - fm.ascent;
            } catch (Throwable t) {
                paintUnavailable = true;
                return 0f;
            }
        }
    }

    private static void ensurePaintsLocked() {
        if (cachedNormalPaint == null) {
            TextPaint np = new TextPaint(Paint.ANTI_ALIAS_FLAG | Paint.SUBPIXEL_TEXT_FLAG);
            np.setTypeface(Typeface.MONOSPACE);
            np.setFakeBoldText(false);
            cachedNormalPaint = np;
        }
        if (cachedFakeBoldPaint == null) {
            TextPaint bp = new TextPaint(Paint.ANTI_ALIAS_FLAG | Paint.SUBPIXEL_TEXT_FLAG);
            bp.setTypeface(Typeface.MONOSPACE);
            bp.setFakeBoldText(true);
            cachedFakeBoldPaint = bp;
        }
    }

    private static float sanitizeDensity(float value, float fallback) {
        if (Float.isNaN(value) || Float.isInfinite(value) || value <= 0f) {
            return fallback;
        }
        return value;
    }

    private static float sanitizeSp(float value, float minSp, float maxSp, float fallback) {
        if (Float.isNaN(value) || Float.isInfinite(value) || value <= 0f) {
            return fallback;
        }
        return Math.max(minSp, Math.min(maxSp, value));
    }
}
