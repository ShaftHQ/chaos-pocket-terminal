package io.shafthq.rogterm.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Color;
import android.os.Build;
import android.view.View;
import android.view.Window;
import android.view.WindowInsetsController;
import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import java.util.Locale;

/**
 * High-contrast Dark and Light theme palettes, persisted user preferences (theme mode &
 * notifications toggle), system bar icon polarity helpers, and Light-Mode ANSI terminal
 * color contrast adaptation for Chaos Pocket Terminal (API 29-35).
 */
public final class ThemePalette {

    public enum ThemeMode {
        SYSTEM,
        DARK,
        LIGHT;

        public String displayLabel() {
            return switch (this) {
                case SYSTEM -> "System Default";
                case DARK -> "Dark Mode";
                case LIGHT -> "Light Mode";
            };
        }

        public static ThemeMode fromString(String raw) {
            if (raw == null || raw.trim().isEmpty()) {
                return SYSTEM;
            }
            try {
                return ThemeMode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
                return SYSTEM;
            }
        }
    }

    private static final String APP_PREFS_NAME = "rogterm_app_prefs";
    private static final String KEY_THEME_MODE = "theme_mode";
    private static final String KEY_NOTIFICATIONS_ENABLED = "notifications_enabled";

    /** Zero-allocation per-thread HSV scratch buffer for 60 Hz Light-Mode ANSI color adaptation. */
    private static final ThreadLocal<float[]> HSV_SCRATCH =
            ThreadLocal.withInitial(() -> new float[3]);

    public static final ThemePalette DARK =
            new ThemePalette(
                    false,
                    0xFF06080D, // bgVoid
                    0xFF10141C, // bgCarbon
                    0xFF161C28, // bgElevated
                    0xFF5B6B82, // border
                    0xFF64748B, // modOffBorder
                    0xFF232C3D, // divider
                    0xFF0E223D, // deepIonTint
                    0xFF082433, // rawCyanTint
                    0xFF241A08, // amberTint
                    0xFF092216, // emeraldTint
                    0xFF2A0C12, // redTint
                    0xFF1B5FD6, // jumpPillFill
                    0xFFF2F7FF, // jumpPillText
                    0xFFF2F7FF, // textPrimary
                    0xFF94A3B8, // textMuted
                    0xFF2F7DFF, // accentBlue
                    0xFF61D4FF, // accentCyan
                    0xFF22C55E, // emerald
                    0xFFF59E0B, // amber
                    0xFFFF3B4D, // red
                    0xFF06080D, // terminalBg
                    0xFFF2F7FF, // terminalFg
                    0xFF61D4FF, // cursorBg
                    0xFF06080D, // cursorFg
                    0xFF161B22, // cmdBubbleBg
                    0xFF58A6FF, // cmdBubbleFg
                    0xB806080D  // scrim
                    );

    public static final ThemePalette LIGHT =
            new ThemePalette(
                    true,
                    0xFFF8FAFC, // bgVoid (Slate-50 crisp canvas)
                    0xFFFFFFFF, // bgCarbon (Pure white chrome/bars)
                    0xFFF1F5F9, // bgElevated (Slate-100 pills/keys/inputs)
                    0xFFCBD5E1, // border (Slate-300)
                    0xFF94A3B8, // modOffBorder (Slate-400)
                    0xFFE2E8F0, // divider (Slate-200)
                    0xFFDBEAFE, // deepIonTint (Blue-100)
                    0xFFE0F2FE, // rawCyanTint (Sky-100)
                    0xFFFEF3C7, // amberTint (Amber-100)
                    0xFFDCFCE7, // emeraldTint (Green-100)
                    0xFFFEE2E2, // redTint (Red-100)
                    0xFF1D4ED8, // jumpPillFill (Blue-700 CTA)
                    0xFFFFFFFF, // jumpPillText
                    0xFF0F172A, // textPrimary (Slate-900 ink)
                    0xFF475569, // textMuted (Slate-600)
                    0xFF1D4ED8, // accentBlue (Blue-700)
                    0xFF0369A1, // accentCyan (Sky-700 high contrast on light)
                    0xFF15803D, // emerald (Green-700)
                    0xFFB45309, // amber (Amber-700)
                    0xFFDC2626, // red (Red-600)
                    0xFFF8FAFC, // terminalBg
                    0xFF0F172A, // terminalFg
                    0xFF0284C7, // cursorBg (Sky-600)
                    0xFFFFFFFF, // cursorFg
                    0xFFE2E8F0, // cmdBubbleBg
                    0xFF1D4ED8, // cmdBubbleFg
                    0x660F172A  // scrim
                    );

    public final boolean isLight;
    public final int bgVoid;
    public final int bgCarbon;
    public final int bgElevated;
    public final int border;
    public final int modOffBorder;
    public final int divider;
    public final int deepIonTint;
    public final int rawCyanTint;
    public final int amberTint;
    public final int emeraldTint;
    public final int redTint;
    public final int jumpPillFill;
    public final int jumpPillText;
    public final int textPrimary;
    public final int textMuted;
    public final int accentBlue;
    public final int accentCyan;
    public final int emerald;
    public final int amber;
    public final int red;
    public final int terminalBg;
    public final int terminalFg;
    public final int cursorBg;
    public final int cursorFg;
    public final int cmdBubbleBg;
    public final int cmdBubbleFg;
    public final int scrim;

    private ThemePalette(
            boolean isLight,
            int bgVoid,
            int bgCarbon,
            int bgElevated,
            int border,
            int modOffBorder,
            int divider,
            int deepIonTint,
            int rawCyanTint,
            int amberTint,
            int emeraldTint,
            int redTint,
            int jumpPillFill,
            int jumpPillText,
            int textPrimary,
            int textMuted,
            int accentBlue,
            int accentCyan,
            int emerald,
            int amber,
            int red,
            int terminalBg,
            int terminalFg,
            int cursorBg,
            int cursorFg,
            int cmdBubbleBg,
            int cmdBubbleFg,
            int scrim) {
        this.isLight = isLight;
        this.bgVoid = bgVoid;
        this.bgCarbon = bgCarbon;
        this.bgElevated = bgElevated;
        this.border = border;
        this.modOffBorder = modOffBorder;
        this.divider = divider;
        this.deepIonTint = deepIonTint;
        this.rawCyanTint = rawCyanTint;
        this.amberTint = amberTint;
        this.emeraldTint = emeraldTint;
        this.redTint = redTint;
        this.jumpPillFill = jumpPillFill;
        this.jumpPillText = jumpPillText;
        this.textPrimary = textPrimary;
        this.textMuted = textMuted;
        this.accentBlue = accentBlue;
        this.accentCyan = accentCyan;
        this.emerald = emerald;
        this.amber = amber;
        this.red = red;
        this.terminalBg = terminalBg;
        this.terminalFg = terminalFg;
        this.cursorBg = cursorBg;
        this.cursorFg = cursorFg;
        this.cmdBubbleBg = cmdBubbleBg;
        this.cmdBubbleFg = cmdBubbleFg;
        this.scrim = scrim;
    }

    public static SharedPreferences appPrefs(Context context) {
        return context.getApplicationContext()
                .getSharedPreferences(APP_PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static ThemeMode loadThemeMode(Context context) {
        if (context == null) {
            return ThemeMode.SYSTEM;
        }
        try {
            return ThemeMode.fromString(appPrefs(context).getString(KEY_THEME_MODE, null));
        } catch (RuntimeException ignored) {
            return ThemeMode.SYSTEM;
        }
    }

    public static void saveThemeMode(Context context, ThemeMode mode) {
        if (context == null || mode == null) {
            return;
        }
        try {
            appPrefs(context).edit().putString(KEY_THEME_MODE, mode.name()).apply();
        } catch (RuntimeException ignored) {
        }
    }

    public static boolean loadNotificationsEnabled(Context context) {
        if (context == null) {
            return true;
        }
        try {
            return appPrefs(context).getBoolean(KEY_NOTIFICATIONS_ENABLED, true);
        } catch (RuntimeException ignored) {
            return true;
        }
    }

    public static void saveNotificationsEnabled(Context context, boolean enabled) {
        if (context == null) {
            return;
        }
        try {
            appPrefs(context).edit().putBoolean(KEY_NOTIFICATIONS_ENABLED, enabled).apply();
        } catch (RuntimeException ignored) {
        }
    }

    public static ThemePalette resolve(Context context, ThemeMode mode) {
        Configuration cfg =
                (context != null && context.getResources() != null)
                        ? context.getResources().getConfiguration()
                        : null;
        return resolve(cfg, mode);
    }

    public static ThemePalette resolve(Configuration config, ThemeMode mode) {
        if (mode == ThemeMode.LIGHT) {
            return LIGHT;
        }
        if (mode == ThemeMode.DARK) {
            return DARK;
        }
        if (config != null) {
            int nightMask = config.uiMode & Configuration.UI_MODE_NIGHT_MASK;
            if (nightMask == Configuration.UI_MODE_NIGHT_NO) {
                return LIGHT;
            }
        }
        return DARK;
    }

    @SuppressWarnings("deprecation")
    public void applySystemBars(Window window) {
        if (window == null) {
            return;
        }
        try {
            View decor = window.getDecorView();
            if (decor != null) {
                // Ensure API 35+ edge-to-edge system bar inset surfaces match bgCarbon cleanly
                decor.setBackgroundColor(bgCarbon);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                window.setNavigationBarContrastEnforced(false);
            }
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                window.setStatusBarColor(bgCarbon);
                window.setNavigationBarColor(bgCarbon);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                WindowInsetsController controller = window.getInsetsController();
                if (controller != null) {
                    int mask =
                            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                    | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                    controller.setSystemBarsAppearance(isLight ? mask : 0, mask);
                }
            } else if (decor != null) {
                int flags = decor.getSystemUiVisibility();
                int lightFlags =
                        View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                                | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                flags = isLight ? (flags | lightFlags) : (flags & ~lightFlags);
                decor.setSystemUiVisibility(flags);
            }
        } catch (RuntimeException ignored) {
        }
    }

    public int mapTerminalBg(int rawBgArgb) {
        if ((rawBgArgb >>> 24) == 0 || rawBgArgb == AnsiTerminalBuffer.DEFAULT_BG_ARGB) {
            return 0x00000000;
        }
        return rawBgArgb;
    }

    public int mapTerminalFg(int rawFgArgb, int rawBgArgb) {
        boolean defaultBg =
                (rawBgArgb >>> 24) == 0 || rawBgArgb == AnsiTerminalBuffer.DEFAULT_BG_ARGB;
        if (!isLight) {
            return rawFgArgb;
        }
        if (defaultBg) {
            if (rawFgArgb == AnsiTerminalBuffer.DEFAULT_FG_ARGB) {
                return terminalFg;
            }
            // Adapt light/bright ANSI foreground colors so text is always crisp on light canvas
            int r = (rawFgArgb >>> 16) & 0xFF;
            int g = (rawFgArgb >>> 8) & 0xFF;
            int b = rawFgArgb & 0xFF;
            float luma = relativeLuma(r, g, b);
            if (luma > 0.48f) {
                // Near-neutral whites / light grays -> deep readable slate
                int maxC = Math.max(r, Math.max(g, b));
                int minC = Math.min(r, Math.min(g, b));
                if ((maxC - minC) < 28) {
                    int inv = Math.max(15, Math.min(100, Math.round((1.0f - luma) * 180f + 15f)));
                    return 0xFF000000 | (inv << 16) | (inv << 8) | Math.min(255, inv + 12);
                }
                // Chromatic bright ANSI colors (yellow, cyan, green, etc.) -> darken preserving hue
                float[] hsv = HSV_SCRATCH.get();
                Color.RGBToHSV(r, g, b, hsv);
                hsv[1] = Math.min(1.0f, Math.max(hsv[1], 0.65f));
                hsv[2] = Math.min(hsv[2], 0.52f);
                return Color.HSVToColor(0xFF, hsv);
            }
            return rawFgArgb;
        }
        // Explicit non-default cell background (e.g. TUI status bar): keep fg readable against rawBg
        if (rawFgArgb == AnsiTerminalBuffer.DEFAULT_FG_ARGB) {
            int bgR = (rawBgArgb >>> 16) & 0xFF;
            int bgG = (rawBgArgb >>> 8) & 0xFF;
            int bgB = rawBgArgb & 0xFF;
            return relativeLuma(bgR, bgG, bgB) > 0.55f ? terminalFg : 0xFFF8FAFC;
        }
        return rawFgArgb;
    }

    public int applyDimColor(int fgArgb, int rawBgArgb) {
        int effBg =
                ((rawBgArgb >>> 24) == 0 || rawBgArgb == AnsiTerminalBuffer.DEFAULT_BG_ARGB)
                        ? terminalBg
                        : rawBgArgb;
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

    private static float relativeLuma(int r, int g, int b) {
        return (0.299f * r + 0.587f * g + 0.114f * b) / 255.0f;
    }
}
