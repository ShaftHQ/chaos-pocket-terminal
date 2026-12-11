package io.shafthq.rogterm.android;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.Base64;
import io.shafthq.rogterm.core.LockHashEngine;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * RFC 8252 Native Android OAuth 2.0 Authorization Code Flow with PKCE (S256),
 * OIDC ID token claim & account-hash lock validation, Keystore persistence, and silent refresh.
 */
public final class GooglePkceAuthManager {

    private static final String GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
    private static final String GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
    private static final String OAUTH_SCOPE = "openid email profile";

    private static final String EXTRA_CUSTOM_TABS_SESSION = "android.support.customtabs.extra.SESSION";
    private static final String EXTRA_CUSTOM_TABS_TOOLBAR_COLOR =
            "android.support.customtabs.extra.TOOLBAR_COLOR";

    private static final String KEY_PKCE_VERIFIER = "oauth_pkce_verifier";
    private static final String KEY_PKCE_STATE = "oauth_pkce_state";
    private static final String KEY_PKCE_CREATED_MS = "oauth_pkce_created_ms";
    private static final String KEY_AUTH_SESSION_JSON = "oauth_session_json";

    private static final long PKCE_FLOW_TTL_MS = 10L * 60L * 1000L;
    private static final long REFRESH_SKEW_SECONDS = 90L;
    private static final int HTTP_TIMEOUT_MS = 15_000;

    public static final class AuthSession {
        private final String idToken;
        private final String accessToken;
        private final String refreshToken;
        private final String subject;
        private final String email;
        private final String displayName;
        private final long expEpochSeconds;

        public AuthSession(
                String idToken,
                String accessToken,
                String refreshToken,
                String subject,
                String email,
                String displayName,
                long expEpochSeconds) {
            this.idToken = idToken;
            this.accessToken = accessToken == null ? "" : accessToken;
            this.refreshToken = refreshToken == null ? "" : refreshToken;
            this.subject = subject;
            this.email = email;
            this.displayName = displayName == null ? "" : displayName;
            this.expEpochSeconds = expEpochSeconds;
        }

        public String idToken() {
            return idToken;
        }

        public String accessToken() {
            return accessToken;
        }

        public String refreshToken() {
            return refreshToken;
        }

        public String subject() {
            return subject;
        }

        public String email() {
            return email;
        }

        public String displayName() {
            return displayName;
        }

        public long expEpochSeconds() {
            return expEpochSeconds;
        }

        public boolean isExpiringSoon() {
            long nowSec = System.currentTimeMillis() / 1000L;
            return nowSec + REFRESH_SKEW_SECONDS >= expEpochSeconds;
        }

        JSONObject toJson() throws JSONException {
            JSONObject obj = new JSONObject();
            obj.put("id_token", idToken);
            obj.put("access_token", accessToken);
            obj.put("refresh_token", refreshToken);
            obj.put("sub", subject);
            obj.put("email", email);
            obj.put("name", displayName);
            obj.put("exp", expEpochSeconds);
            return obj;
        }

        static AuthSession fromJson(String raw) throws JSONException {
            JSONObject obj = new JSONObject(raw);
            return new AuthSession(
                    obj.getString("id_token"),
                    obj.optString("access_token", ""),
                    obj.optString("refresh_token", ""),
                    obj.getString("sub"),
                    obj.getString("email"),
                    obj.optString("name", ""),
                    obj.getLong("exp"));
        }
    }

    private static final class IdTokenClaims {
        final String sub;
        final String email;
        final boolean emailVerified;
        final String name;
        final long exp;
        final String iss;
        final String aud;

        IdTokenClaims(
                String sub,
                String email,
                boolean emailVerified,
                String name,
                long exp,
                String iss,
                String aud) {
            this.sub = sub;
            this.email = email;
            this.emailVerified = emailVerified;
            this.name = name;
            this.exp = exp;
            this.iss = iss;
            this.aud = aud;
        }
    }

    private final AndroidLockConfig config;
    private final PhoneDeviceGuard deviceGuard;
    private final SecureRandom secureRandom = new SecureRandom();

    public GooglePkceAuthManager(AndroidLockConfig config, PhoneDeviceGuard deviceGuard) {
        this.config = config;
        this.deviceGuard = deviceGuard;
    }

    /**
     * Generates 32-byte PKCE code_verifier, SHA-256 code_challenge, and 16-byte CSRF state,
     * persists them in Keystore storage, and returns a Custom Tab / system browser Intent.
     */
    public Intent prepareAuthorizationIntent(Context activityContext) {
        byte[] verifierBytes = new byte[32];
        secureRandom.nextBytes(verifierBytes);
        String codeVerifier = base64UrlNoPad(verifierBytes);

        byte[] challengeDigest;
        try {
            challengeDigest =
                    MessageDigest.getInstance("SHA-256")
                            .digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable for PKCE", e);
        }
        String codeChallenge = base64UrlNoPad(challengeDigest);

        byte[] stateBytes = new byte[16];
        secureRandom.nextBytes(stateBytes);
        String state = base64UrlNoPad(stateBytes);

        deviceGuard.putEncryptedString(KEY_PKCE_VERIFIER, codeVerifier);
        deviceGuard.putEncryptedString(KEY_PKCE_STATE, state);
        deviceGuard.putEncryptedString(
                KEY_PKCE_CREATED_MS, Long.toString(System.currentTimeMillis()));

        Uri authUri =
                Uri.parse(GOOGLE_AUTH_ENDPOINT)
                        .buildUpon()
                        .appendQueryParameter("client_id", config.googleOauthClientId())
                        .appendQueryParameter("redirect_uri", config.redirectUri())
                        .appendQueryParameter("response_type", "code")
                        .appendQueryParameter("scope", OAUTH_SCOPE)
                        .appendQueryParameter("code_challenge", codeChallenge)
                        .appendQueryParameter("code_challenge_method", "S256")
                        .appendQueryParameter("state", state)
                        .build();

        Intent intent = new Intent(Intent.ACTION_VIEW, authUri);
        Bundle customTabExtras = new Bundle();
        customTabExtras.putBinder(EXTRA_CUSTOM_TABS_SESSION, null);
        customTabExtras.putInt(EXTRA_CUSTOM_TABS_TOOLBAR_COLOR, 0xFF10141C);
        intent.putExtras(customTabExtras);
        if (activityContext == null) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        }
        return intent;
    }

    /**
     * Validates OAuth redirect CSRF state, exchanges authorization code + PKCE verifier over HTTPS,
     * verifies OIDC ID token claims and constant-time ALLOWED_GOOGLE_EMAIL_HASH, and stores session.
     */
    public AuthSession completeAuthorizationFromRedirect(Uri redirectUri) throws IOException {
        if (redirectUri == null) {
            throw new IOException("Missing OAuth redirect URI");
        }
        String oauthError = redirectUri.getQueryParameter("error");
        if (oauthError != null && !oauthError.isEmpty()) {
            clearPendingPkceState();
            throw new IOException("Google OAuth rejected sign-in: " + oauthError);
        }

        String returnedState = redirectUri.getQueryParameter("state");
        String authCode = redirectUri.getQueryParameter("code");
        String expectedState = deviceGuard.getEncryptedString(KEY_PKCE_STATE);
        String codeVerifier = deviceGuard.getEncryptedString(KEY_PKCE_VERIFIER);
        String createdMsRaw = deviceGuard.getEncryptedString(KEY_PKCE_CREATED_MS);

        // Single-use CSRF nonce: always clear pending PKCE state immediately upon callback.
        clearPendingPkceState();

        if (returnedState == null
                || expectedState == null
                || codeVerifier == null
                || authCode == null
                || authCode.trim().isEmpty()) {
            throw new IOException("Invalid or replayed OAuth callback state");
        }

        boolean stateMatches =
                MessageDigest.isEqual(
                        returnedState.getBytes(StandardCharsets.UTF_8),
                        expectedState.getBytes(StandardCharsets.UTF_8));
        if (!stateMatches) {
            throw new IOException("CSRF state verification failed on OAuth callback");
        }

        long createdMs = parseLongSafe(createdMsRaw, 0L);
        if (createdMs <= 0L || System.currentTimeMillis() - createdMs > PKCE_FLOW_TTL_MS) {
            throw new IOException("OAuth PKCE authorization session expired; please retry");
        }

        String requestBody =
                "client_id="
                        + urlEncode(config.googleOauthClientId())
                        + "&code="
                        + urlEncode(authCode)
                        + "&code_verifier="
                        + urlEncode(codeVerifier)
                        + "&grant_type=authorization_code"
                        + "&redirect_uri="
                        + urlEncode(config.redirectUri());

        JSONObject tokenJson = postTokenRequest(requestBody);
        AuthSession session = parseAndVerifyTokenResponse(tokenJson, null);
        saveSession(session);
        return session;
    }

    /**
     * Loads the persisted Keystore-encrypted session, automatically performing a silent refresh
     * via refresh_token when the OIDC ID token approaches expiration.
     */
    public synchronized AuthSession ensureFreshSession() throws IOException {
        AuthSession current = loadSavedSession();
        if (current == null) {
            throw new IOException("Not signed in with Google");
        }
        if (!current.isExpiringSoon()) {
            return current;
        }
        if (current.refreshToken().isEmpty()) {
            throw new IOException("Google OIDC token expired; interactive PKCE sign-in required");
        }
        String refreshBody =
                "client_id="
                        + urlEncode(config.googleOauthClientId())
                        + "&grant_type=refresh_token"
                        + "&refresh_token="
                        + urlEncode(current.refreshToken());
        JSONObject tokenJson = postTokenRequest(refreshBody);
        AuthSession refreshed = parseAndVerifyTokenResponse(tokenJson, current.refreshToken());
        saveSession(refreshed);
        return refreshed;
    }

    public AuthSession loadSavedSession() {
        final String raw;
        try {
            raw = deviceGuard.getEncryptedString(KEY_AUTH_SESSION_JSON);
        } catch (RuntimeException transientKeystoreEx) {
            return null;
        }
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            AuthSession session = AuthSession.fromJson(raw);
            if (!verifyAllowedAccountLock(session.subject(), session.email())) {
                signOut();
                return null;
            }
            return session;
        } catch (JSONException e) {
            signOut();
            return null;
        } catch (RuntimeException transientEx) {
            return null;
        }
    }

    public void signOut() {
        clearPendingPkceState();
        deviceGuard.removeEncryptedKey(KEY_AUTH_SESSION_JSON);
    }

    private void saveSession(AuthSession session) throws IOException {
        try {
            deviceGuard.putEncryptedString(KEY_AUTH_SESSION_JSON, session.toJson().toString());
        } catch (JSONException e) {
            throw new IOException("Failed to serialize authenticated OIDC session", e);
        }
    }

    private void clearPendingPkceState() {
        deviceGuard.removeEncryptedKey(KEY_PKCE_VERIFIER);
        deviceGuard.removeEncryptedKey(KEY_PKCE_STATE);
        deviceGuard.removeEncryptedKey(KEY_PKCE_CREATED_MS);
    }

    private AuthSession parseAndVerifyTokenResponse(JSONObject tokenJson, String fallbackRefreshToken)
            throws IOException {
        String idToken = tokenJson.optString("id_token", "");
        String accessToken = tokenJson.optString("access_token", "");
        String refreshToken = tokenJson.optString("refresh_token", "");
        if (refreshToken.isEmpty() && fallbackRefreshToken != null) {
            refreshToken = fallbackRefreshToken;
        }
        if (idToken.isEmpty()) {
            throw new IOException("Token endpoint did not return an OIDC id_token");
        }

        IdTokenClaims claims = parseIdTokenClaims(idToken);
        if (!"https://accounts.google.com".equals(claims.iss)
                && !"accounts.google.com".equals(claims.iss)) {
            throw new IOException("Rejected OIDC id_token with unexpected issuer");
        }
        if (!config.googleOauthClientId().equals(claims.aud)) {
            throw new IOException("Rejected OIDC id_token with mismatched audience");
        }
        if (!claims.emailVerified || claims.email.isEmpty() || claims.sub.isEmpty()) {
            throw new IOException("Google Account email must be verified");
        }
        long nowSec = System.currentTimeMillis() / 1000L;
        if (claims.exp <= nowSec) {
            throw new IOException("Received expired OIDC id_token");
        }

        if (!verifyAllowedAccountLock(claims.sub, claims.email)) {
            throw new IOException("Account lock tripped: Google Account is not authorized for this APK");
        }

        return new AuthSession(
                idToken,
                accessToken,
                refreshToken,
                claims.sub,
                claims.email,
                claims.name,
                claims.exp);
    }

    private boolean verifyAllowedAccountLock(String sub, String email) {
        String expectedHash = config.allowedGoogleEmailHash();
        if (config.lockedProductionBuild() && (expectedHash == null || expectedHash.trim().isEmpty())) {
            return false;
        }
        if (expectedHash == null || expectedHash.trim().isEmpty()) {
            return true;
        }
        String candidate = sub + "|" + email.trim().toLowerCase(Locale.ROOT);
        return LockHashEngine.matchesConstantTime(config.installationSaltHex(), candidate, expectedHash);
    }

    private static IdTokenClaims parseIdTokenClaims(String jwt) throws IOException {
        String[] parts = jwt.split("\\.");
        if (parts.length != 3) {
            throw new IOException("Malformed OIDC JWT structure");
        }
        try {
            byte[] payloadBytes =
                    Base64.decode(parts[1], Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
            JSONObject claims = new JSONObject(new String(payloadBytes, StandardCharsets.UTF_8));
            String sub = claims.optString("sub", "");
            String email = claims.optString("email", "");
            boolean emailVerified = claims.optBoolean("email_verified", false);
            String name = claims.optString("name", email);
            long exp = claims.optLong("exp", 0L);
            String iss = claims.optString("iss", "");
            String aud = claims.optString("aud", "");
            return new IdTokenClaims(sub, email, emailVerified, name, exp, iss, aud);
        } catch (IllegalArgumentException | JSONException e) {
            throw new IOException("Failed to decode OIDC id_token claims", e);
        }
    }

    private static JSONObject postTokenRequest(String formBody) throws IOException {
        HttpsURLConnection conn = null;
        try {
            java.net.URL url = new java.net.URL(GOOGLE_TOKEN_ENDPOINT);
            conn = (HttpsURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(HTTP_TIMEOUT_MS);
            conn.setReadTimeout(HTTP_TIMEOUT_MS);
            conn.setDoInput(true);
            conn.setDoOutput(true);
            conn.setUseCaches(false);
            conn.setRequestProperty(
                    "Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            conn.setRequestProperty("Accept", "application/json");

            byte[] payload = formBody.getBytes(StandardCharsets.UTF_8);
            conn.setFixedLengthStreamingMode(payload.length);
            try (OutputStream out = conn.getOutputStream()) {
                out.write(payload);
                out.flush();
            }

            int status = conn.getResponseCode();
            InputStream stream = (status >= 200 && status < 300) ? conn.getInputStream() : conn.getErrorStream();
            String bodyText = readAllUtf8(stream);
            if (status < 200 || status >= 300) {
                String errDesc = extractOAuthError(bodyText, status);
                throw new IOException(errDesc);
            }
            return new JSONObject(bodyText);
        } catch (JSONException e) {
            throw new IOException("Malformed JSON from Google OAuth token endpoint", e);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static String extractOAuthError(String bodyText, int status) {
        if (bodyText != null && !bodyText.isEmpty()) {
            try {
                JSONObject err = new JSONObject(bodyText);
                String code = err.optString("error", "oauth_error");
                String desc = err.optString("error_description", "");
                return "OAuth HTTP " + status + " (" + code + (desc.isEmpty() ? ")" : ": " + desc + ")");
            } catch (JSONException ignored) {
                // Fall back to HTTP status code only.
            }
        }
        return "OAuth token exchange failed with HTTP " + status;
    }

    private static String readAllUtf8(InputStream in) throws IOException {
        if (in == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader =
                new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            char[] buf = new char[2048];
            int n;
            while ((n = reader.read(buf)) != -1) {
                sb.append(buf, 0, n);
            }
        }
        return sb.toString();
    }

    private static String base64UrlNoPad(byte[] bytes) {
        return Base64.encodeToString(
                bytes, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value == null ? "" : value, "UTF-8");
        } catch (IOException e) {
            throw new IllegalStateException("UTF-8 encoding missing", e);
        }
    }

    private static long parseLongSafe(String raw, long fallback) {
        if (raw == null || raw.isEmpty()) {
            return fallback;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
