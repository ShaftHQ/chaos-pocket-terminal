package io.shafthq.rogterm.android;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

/**
 * SingleTask RFC 8252 OAuth 2.0 PKCE redirect receiver ({@code io.shafthq.rogterm.android:/oauth2redirect}).
 * Reuses the process singleton {@link TerminalWatchController} ({@code RETRO-CARBON-13}) without
 * aborting an in-flight token exchange on Activity destruction.
 */
public final class OAuthRedirectActivity extends Activity {

    public static final String EXTRA_AUTH_COMPLETED = "io.shafthq.rogterm.android.AUTH_COMPLETED";
    public static final String EXTRA_AUTH_SUCCESS = "io.shafthq.rogterm.android.AUTH_SUCCESS";
    public static final String EXTRA_AUTH_ERROR = "io.shafthq.rogterm.android.AUTH_ERROR";

    private volatile boolean handlingCallback = false;
    private volatile boolean uiDetached = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ThemePalette palette = ThemePalette.resolve(this, ThemePalette.loadThemeMode(this));
        palette.applySystemBars(getWindow());
        setContentView(buildQuantumProgressView(palette));
        processRedirectIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        processRedirectIntent(intent);
    }

    @Override
    protected void onDestroy() {
        // RETRO-CARBON-13: Detach UI callback without calling shutdownNow() on in-flight token exchange.
        uiDetached = true;
        super.onDestroy();
    }

    private void processRedirectIntent(Intent intent) {
        if (handlingCallback) {
            return;
        }
        final Uri redirectUri = (intent != null) ? intent.getData() : null;
        if (redirectUri == null) {
            routeBackToMain(false, "OAuth redirect URI was empty.");
            return;
        }
        handlingCallback = true;

        final TerminalWatchController controller =
                TerminalWatchController.getInstance(getApplicationContext());
        controller
                .authManager()
                .executeRedirectExchangeAsync(
                        redirectUri,
                        (session, errorMessage) -> {
                            boolean ok = (session != null && errorMessage == null);
                            if (ok) {
                                controller.setIntegrityVerifiedAllowed(true);
                            }
                            DiagnosticRetrospectiveStore.recordEvent(
                                    getApplicationContext(),
                                    "oauth_pkce",
                                    ok
                                            ? "PKCE redirect exchange succeeded"
                                            : ("PKCE redirect exchange failed: " + errorMessage));
                            if (uiDetached || isFinishing() || isDestroyed()) {
                                return;
                            }
                            runOnUiThread(
                                    () -> {
                                        if (!uiDetached && !isFinishing() && !isDestroyed()) {
                                            routeBackToMain(ok, errorMessage);
                                        }
                                    });
                        });
    }

    private void routeBackToMain(boolean success, String errorMessage) {
        Intent mainIntent = new Intent(this, MainActivity.class);
        mainIntent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        mainIntent.putExtra(EXTRA_AUTH_COMPLETED, true);
        mainIntent.putExtra(EXTRA_AUTH_SUCCESS, success);
        if (errorMessage != null && !errorMessage.isEmpty()) {
            mainIntent.putExtra(EXTRA_AUTH_ERROR, errorMessage);
        }
        startActivity(mainIntent);
        finish();
    }

    private LinearLayout buildQuantumProgressView(ThemePalette palette) {
        ThemePalette pal = (palette != null) ? palette : ThemePalette.DARK;
        float density = getResources().getDisplayMetrics().density;
        int pad24 = Math.round(24f * density);
        int pad16 = Math.round(16f * density);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundColor(pal.bgVoid);
        root.setPadding(pad24, pad24, pad24, pad24);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setPadding(pad24, pad24, pad24, pad24);
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setColor(pal.bgElevated);
        cardBg.setCornerRadius(20f * density);
        cardBg.setStroke(Math.max(1, Math.round(1.5f * density)), pal.accentBlue);
        card.setBackground(cardBg);

        ProgressBar spinner = new ProgressBar(this);
        card.addView(
                spinner,
                new LinearLayout.LayoutParams(
                        Math.round(48f * density), Math.round(48f * density)));

        TextView title = new TextView(this);
        title.setText("Verifying Google PKCE & Keystore Seal");
        title.setTextColor(pal.textPrimary);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        title.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams titleLp =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        titleLp.topMargin = pad16;
        card.addView(title, titleLp);

        TextView subtitle = new TextView(this);
        subtitle.setText("Exchanging S256 challenge and binding OIDC identity...");
        subtitle.setTextColor(pal.textMuted);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        subtitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        subLp.topMargin = Math.round(8f * density);
        card.addView(subtitle, subLp);

        root.addView(
                card,
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT));
        return root;
    }
}
