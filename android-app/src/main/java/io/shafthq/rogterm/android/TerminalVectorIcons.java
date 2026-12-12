package io.shafthq.rogterm.android;

import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.drawable.Drawable;

/**
 * Pure anti-aliased {@link Canvas} vector {@link Path} icons for Chaos Pocket Terminal.
 * Eliminates OEM Android ROM font-glyph variance and optical off-centering on critical terminal
 * controls (Send action arrow, Backspace toolbar key, Watch Bell, Edit Pencil, Copy, More Vert,
 * Plus, and Settings Gear).
 */
public abstract class TerminalVectorIcons extends Drawable {

    protected final float density;
    protected final float baseStrokeWidthPx;
    protected final Paint strokePaint;
    private final int intrinsicWidthPx;
    private final int intrinsicHeightPx;

    protected TerminalVectorIcons(
            float density,
            int iconColor,
            float strokeWidthDp,
            float intrinsicWidthDp,
            float intrinsicHeightDp) {
        this.density = (density > 0f) ? density : 1f;
        this.baseStrokeWidthPx = Math.max(1f, strokeWidthDp * this.density);
        this.intrinsicWidthPx = Math.max(1, Math.round(intrinsicWidthDp * this.density));
        this.intrinsicHeightPx = Math.max(1, Math.round(intrinsicHeightDp * this.density));

        this.strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        this.strokePaint.setStyle(Paint.Style.STROKE);
        this.strokePaint.setStrokeCap(Paint.Cap.ROUND);
        this.strokePaint.setStrokeJoin(Paint.Join.ROUND);
        this.strokePaint.setStrokeWidth(this.baseStrokeWidthPx);
        this.strokePaint.setColor(iconColor);
    }

    /**
     * Crisp geometric paper-plane / right-arrow vector ({@code Paint.Cap.ROUND},
     * {@code Paint.Join.ROUND}, {@code strokeWidth = 2.1f * density}) optically centered inside
     * circular action bounds.
     */
    public static Drawable createSendArrowDrawable(float density, int iconColor) {
        return new SendArrowVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric backspace key-tag pentagon with inner {@code x} cross
     * ({@code strokeWidth = 1.75f * density}), replacing OEM font Unicode {@code U+232B} glyphs.
     */
    public static Drawable createBackspaceDrawable(float density, int iconColor) {
        return new BackspaceKeyVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric notification watch bell ({@code 22dp x 22dp}, {@code strokeWidth = 1.8f * density})
     * with WCAG 2.2 AA SC 1.4.1 non-color state differentiators: subtle cyan dome fill + outer
     * resonance arcs when {@code pinnedActive}, and diagonal mute slash when {@code disabledSlash}.
     */
    public static Drawable createWatchBellDrawable(
            float density, int iconColor, boolean pinnedActive, boolean disabledSlash) {
        return new BellVectorDrawable(density, iconColor, pinnedActive, disabledSlash);
    }

    /**
     * Crisp geometric edit-pencil vector ({@code 18dp x 18dp}, {@code strokeWidth = 1.65f * density})
     * for chat/session rename controls.
     */
    public static Drawable createEditPencilDrawable(float density, int iconColor) {
        return new EditPencilVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric overlapping-sheets copy vector ({@code 20dp x 20dp},
     * {@code strokeWidth = 1.75f * density}).
     */
    public static Drawable createCopyDrawable(float density, int iconColor) {
        return new CopyVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric 3-dot vertical overflow vector ({@code 20dp x 20dp}, filled circles).
     */
    public static Drawable createMoreVertDrawable(float density, int iconColor) {
        return new MoreVertVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric plus vector ({@code 20dp x 20dp}, {@code strokeWidth = 2.0f * density}).
     */
    public static Drawable createPlusDrawable(float density, int iconColor) {
        return new PlusVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric 8-tooth settings gear vector ({@code 20dp x 20dp},
     * {@code strokeWidth = 1.75f * density}).
     */
    public static Drawable createSettingsGearDrawable(float density, int iconColor) {
        return new SettingsGearVectorDrawable(density, iconColor);
    }

    @Override
    public int getIntrinsicWidth() {
        return intrinsicWidthPx;
    }

    @Override
    public int getIntrinsicHeight() {
        return intrinsicHeightPx;
    }

    @Override
    public void setAlpha(int alpha) {
        int clamped = Math.max(0, Math.min(255, alpha));
        strokePaint.setAlpha(clamped);
        invalidateSelf();
    }

    @Override
    public void setColorFilter(ColorFilter colorFilter) {
        strokePaint.setColorFilter(colorFilter);
        invalidateSelf();
    }

    @Override
    @SuppressWarnings("deprecation")
    public int getOpacity() {
        return PixelFormat.TRANSLUCENT;
    }

    private static final class SendArrowVectorDrawable extends TerminalVectorIcons {
        private final Path arrowPath = new Path();

        SendArrowVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 2.1f, 22f, 22f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (22f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            // +0.8dp optical right shift places the paper-plane visual centroid dead-center
            float cx = b.exactCenterX() + (0.8f * u);
            float cy = b.exactCenterY();

            float xLeft = cx - (7.4f * u);
            float xNotch = cx - (4.2f * u);
            float xTip = cx + (7.6f * u);
            float yWing = 6.5f * u;

            arrowPath.rewind();
            arrowPath.moveTo(xLeft, cy - yWing);
            arrowPath.lineTo(xTip, cy);
            arrowPath.lineTo(xLeft, cy + yWing);
            arrowPath.lineTo(xNotch, cy);
            arrowPath.close();

            // ADV2-KEY-08: terminate center crease at cx + 2.2u to prevent triple-stroke nose blob
            arrowPath.moveTo(xNotch, cy);
            arrowPath.lineTo(cx + (2.2f * u), cy);
            canvas.drawPath(arrowPath, strokePaint);
        }
    }

    private static final class BackspaceKeyVectorDrawable extends TerminalVectorIcons {
        private final Path pentagonPath = new Path();
        private final Path crossPath = new Path();

        BackspaceKeyVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 22f, 18f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float scaleX = b.width() / (22f * density);
            float scaleY = b.height() / (18f * density);
            float scale = Math.min(1f, Math.min(scaleX, scaleY));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            float xTip = cx - (9.2f * u);
            float xShoulder = cx - (3.8f * u);
            float xRight = cx + (8.8f * u);
            float yHalf = 6.0f * u;

            pentagonPath.rewind();
            pentagonPath.moveTo(xTip, cy);
            pentagonPath.lineTo(xShoulder, cy - yHalf);
            pentagonPath.lineTo(xRight, cy - yHalf);
            pentagonPath.lineTo(xRight, cy + yHalf);
            pentagonPath.lineTo(xShoulder, cy + yHalf);
            pentagonPath.close();
            canvas.drawPath(pentagonPath, strokePaint);

            float xCross = cx + (2.5f * u);
            float rCross = 2.45f * u;
            crossPath.rewind();
            crossPath.moveTo(xCross - rCross, cy - rCross);
            crossPath.lineTo(xCross + rCross, cy + rCross);
            crossPath.moveTo(xCross + rCross, cy - rCross);
            crossPath.lineTo(xCross - rCross, cy + rCross);
            canvas.drawPath(crossPath, strokePaint);
        }
    }

    private static final class BellVectorDrawable extends TerminalVectorIcons {
        private static final int PINNED_DOME_FILL_COLOR = 0x2E61D4FF;
        private static final int BASE_FILL_ALPHA = 0x2E;

        private final boolean pinnedActive;
        private final boolean disabledSlash;
        private final Paint domeFillPaint;
        private final Path domePath = new Path();
        private final RectF clapperOval = new RectF();
        private final RectF resonanceOval = new RectF();

        BellVectorDrawable(
                float density, int iconColor, boolean pinnedActive, boolean disabledSlash) {
            super(density, iconColor, 1.8f, 22f, 22f);
            this.pinnedActive = pinnedActive;
            this.disabledSlash = disabledSlash;
            this.domeFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            this.domeFillPaint.setStyle(Paint.Style.FILL);
            this.domeFillPaint.setColor(PINNED_DOME_FILL_COLOR);
        }

        @Override
        public void setAlpha(int alpha) {
            int clamped = Math.max(0, Math.min(255, alpha));
            domeFillPaint.setAlpha(Math.round(BASE_FILL_ALPHA * (clamped / 255f)));
            super.setAlpha(clamped);
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            domeFillPaint.setColorFilter(colorFilter);
            super.setColorFilter(colorFilter);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (22f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            // Bell dome and flared skirt path
            domePath.rewind();
            domePath.moveTo(cx - (6.8f * u), cy + (3.8f * u));
            domePath.quadTo(
                    cx - (5.0f * u), cy + (1.4f * u), cx - (5.0f * u), cy - (1.8f * u));
            domePath.cubicTo(
                    cx - (5.0f * u),
                    cy - (5.0f * u),
                    cx - (2.6f * u),
                    cy - (6.6f * u),
                    cx,
                    cy - (6.6f * u));
            domePath.cubicTo(
                    cx + (2.6f * u),
                    cy - (6.6f * u),
                    cx + (5.0f * u),
                    cy - (5.0f * u),
                    cx + (5.0f * u),
                    cy - (1.8f * u));
            domePath.quadTo(
                    cx + (5.0f * u), cy + (1.4f * u), cx + (6.8f * u), cy + (3.8f * u));
            domePath.close();

            if (pinnedActive) {
                canvas.drawPath(domePath, domeFillPaint);
            }

            // Top hanger stem
            canvas.drawLine(cx, cy - (8.0f * u), cx, cy - (6.6f * u), strokePaint);
            canvas.drawPath(domePath, strokePaint);

            // Clapper half-circle
            clapperOval.set(
                    cx - (2.0f * u), cy + (3.8f * u), cx + (2.0f * u), cy + (7.2f * u));
            canvas.drawArc(clapperOval, 0f, 180f, false, strokePaint);

            if (pinnedActive) {
                float rRes = 8.2f * u;
                float resCy = cy - (1.4f * u);
                resonanceOval.set(cx - rRes, resCy - rRes, cx + rRes, resCy + rRes);
                canvas.drawArc(resonanceOval, 205f, 28f, false, strokePaint);
                canvas.drawArc(resonanceOval, 307f, 28f, false, strokePaint);
            }

            if (disabledSlash) {
                canvas.drawLine(
                        cx - (7.4f * u),
                        cy - (7.4f * u),
                        cx + (7.4f * u),
                        cy + (7.4f * u),
                        strokePaint);
            }
        }
    }

    private static final class EditPencilVectorDrawable extends TerminalVectorIcons {
        private final Path pencilPath = new Path();

        EditPencilVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.65f, 18f, 18f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (18f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            pencilPath.rewind();
            // Angled pencil body pointing bottom-left
            pencilPath.moveTo(cx - (5.8f * u), cy + (5.8f * u));
            pencilPath.lineTo(cx - (4.6f * u), cy + (1.8f * u));
            pencilPath.lineTo(cx + (2.8f * u), cy - (5.6f * u));
            pencilPath.lineTo(cx + (5.6f * u), cy - (2.8f * u));
            pencilPath.lineTo(cx - (1.8f * u), cy + (4.6f * u));
            pencilPath.close();
            // Subtle baseline underline
            pencilPath.moveTo(cx + (0.6f * u), cy + (5.8f * u));
            pencilPath.lineTo(cx + (6.0f * u), cy + (5.8f * u));
            canvas.drawPath(pencilPath, strokePaint);
        }
    }

    private static final class CopyVectorDrawable extends TerminalVectorIcons {
        private final RectF frontRect = new RectF();
        private final Path backSheetPath = new Path();

        CopyVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 20f, 20f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float r = 1.8f * u;

            // Back offset open path (left + top edges of second sheet behind front rect)
            backSheetPath.rewind();
            backSheetPath.moveTo(cx - (2.5f * u), cy + (3.0f * u));
            backSheetPath.lineTo(cx - (6.5f * u) + r, cy + (3.0f * u));
            backSheetPath.quadTo(
                    cx - (6.5f * u),
                    cy + (3.0f * u),
                    cx - (6.5f * u),
                    cy + (3.0f * u) - r);
            backSheetPath.lineTo(cx - (6.5f * u), cy - (7.0f * u) + r);
            backSheetPath.quadTo(
                    cx - (6.5f * u),
                    cy - (7.0f * u),
                    cx - (6.5f * u) + r,
                    cy - (7.0f * u));
            backSheetPath.lineTo(cx + (2.5f * u) - r, cy - (7.0f * u));
            backSheetPath.quadTo(
                    cx + (2.5f * u),
                    cy - (7.0f * u),
                    cx + (2.5f * u),
                    cy - (7.0f * u) + r);
            backSheetPath.lineTo(cx + (2.5f * u), cy - (2.5f * u));
            canvas.drawPath(backSheetPath, strokePaint);

            // Front rounded rect
            frontRect.set(
                    cx - (2.5f * u),
                    cy - (2.5f * u),
                    cx + (6.5f * u),
                    cy + (7.5f * u));
            canvas.drawRoundRect(frontRect, r, r, strokePaint);
        }
    }

    private static final class MoreVertVectorDrawable extends TerminalVectorIcons {
        MoreVertVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 20f, 20f);
            strokePaint.setStyle(Paint.Style.FILL);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float dotR = 1.65f * u;

            canvas.drawCircle(cx, cy - (5.5f * u), dotR, strokePaint);
            canvas.drawCircle(cx, cy, dotR, strokePaint);
            canvas.drawCircle(cx, cy + (5.5f * u), dotR, strokePaint);
        }
    }

    private static final class PlusVectorDrawable extends TerminalVectorIcons {
        PlusVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 2.0f, 20f, 20f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float arm = 6.5f * u;

            canvas.drawLine(cx - arm, cy, cx + arm, cy, strokePaint);
            canvas.drawLine(cx, cy - arm, cx, cy + arm, strokePaint);
        }
    }

    private static final class SettingsGearVectorDrawable extends TerminalVectorIcons {
        SettingsGearVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 20f, 20f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float innerR = 2.6f * u;
            float ringR = 5.4f * u;
            float tipR = 7.6f * u;

            canvas.drawCircle(cx, cy, innerR, strokePaint);
            canvas.drawCircle(cx, cy, ringR, strokePaint);

            for (int i = 0; i < 8; i++) {
                double rad = i * (Math.PI / 4.0);
                float cos = (float) Math.cos(rad);
                float sin = (float) Math.sin(rad);
                canvas.drawLine(
                        cx + (ringR * cos),
                        cy + (ringR * sin),
                        cx + (tipR * cos),
                        cy + (tipR * sin),
                        strokePaint);
            }
        }
    }
}
