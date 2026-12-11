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
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;

/**
 * SingleTask RFC 8252 OAuth 2.0 PKCE redirect receiver ({@code io.shafthq.rogterm.android:/oauth2redirect}).
 * Validates CSRF state, exchanges authorization code in background, verifies account lock hash,
 * and returns control to {@link MainActivity}.
 */
public final class OAuthRedirectActivity extends Activity {

    public static final String EXTRA_AUTH_COMPLETED = "io.shafthq.rogterm.android.AUTH_COMPLETED";
    public static final String EXTRA_AUTH_SUCCESS = "io.shafthq.rogterm.android.AUTH_SUCCESS";
    public static final String EXTRA_AUTH_ERROR = "io.shafthq.rogterm.android.AUTH_ERROR";

    private final ExecutorService authExecutor = Executors.newSingleThreadExecutor();
    private volatile boolean handlingCallback = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildQuantumProgressView());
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
        authExecutor.shutdownNow();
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

        final ContextHolder ctxHolder = new ContextHolder(getApplicationContext());
        try {
            authExecutor.execute(
                    () -> {
                        try {
                            AndroidLockConfig config = AndroidLockConfig.load(ctxHolder.appContext);
                            PhoneDeviceGuard guard =
                                    new PhoneDeviceGuard(ctxHolder.appContext, config);
                            PhoneDeviceGuard.IntegrityStatus integrity =
                                    guard.verifyDeviceIntegrity();
                            if (!integrity.allowed()) {
                                runOnUiThread(
                                        () -> routeBackToMain(false, integrity.failureReason()));
                                return;
                            }
                            GooglePkceAuthManager authManager =
                                    new GooglePkceAuthManager(config, guard);
                            authManager.completeAuthorizationFromRedirect(redirectUri);
                            runOnUiThread(() -> routeBackToMain(true, null));
                        } catch (IOException e) {
                            final String message =
                                    e.getMessage() != null
                                            ? e.getMessage()
                                            : "Google PKCE token exchange failed";
                            runOnUiThread(() -> routeBackToMain(false, message));
                        } catch (Throwable unexpected) {
                            runOnUiThread(
                                    () ->
                                            routeBackToMain(
                                                    false,
                                                    "OAuth verification interrupted: "
                                                            + unexpected
                                                                    .getClass()
                                                                    .getSimpleName()));
                        }
                    });
        } catch (RejectedExecutionException ignored) {
        }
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

    private LinearLayout buildQuantumProgressView() {
        float density = getResources().getDisplayMetrics().density;
        int pad24 = Math.round(24f * density);
        int pad16 = Math.round(16f * density);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundColor(0xFF06080D);
        root.setPadding(pad24, pad24, pad24, pad24);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setPadding(pad24, pad24, pad24, pad24);
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setColor(0xFF161C28);
        cardBg.setCornerRadius(20f * density);
        cardBg.setStroke(Math.max(1, Math.round(1.5f * density)), 0xFF2F7DFF);
        card.setBackground(cardBg);

        ProgressBar spinner = new ProgressBar(this);
        card.addView(
                spinner,
                new LinearLayout.LayoutParams(
                        Math.round(48f * density), Math.round(48f * density)));

        TextView title = new TextView(this);
        title.setText("Verifying Google PKCE & Keystore Seal");
        title.setTextColor(0xFFF2F7FF);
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
        subtitle.setTextColor(0xFF94A3B8);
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

    private static final class ContextHolder {
        final android.content.Context appContext;

        ContextHolder(android.content.Context appContext) {
            this.appContext = appContext;
        }
    }
}
