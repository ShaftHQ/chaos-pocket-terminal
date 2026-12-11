package io.shafthq.rogterm.android;

import android.content.Context;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Thread-safe SharedPreferences-backed store for user-defined custom chat/session names in
 * Chaos Pocket Terminal. Persists a JSON map under {@code rogterm_app_prefs} key
 * {@code custom_session_names} keyed by {@code sessionId} so custom names survive app restarts,
 * backgrounding, and WebSocket reconnects.
 */
public final class SessionNameStore {

    public static final String KEY_CUSTOM_SESSION_NAMES = "custom_session_names";
    public static final int MAX_CUSTOM_NAME_LENGTH = 80;

    private static final Object LOCK = new Object();
    private static Map<String, String> cachedNames = null;

    private SessionNameStore() {}

    public static Map<String, String> loadAll(Context context) {
        synchronized (LOCK) {
            ensureLoadedLocked(context);
            if (cachedNames == null || cachedNames.isEmpty()) {
                return Collections.emptyMap();
            }
            return Collections.unmodifiableMap(new HashMap<>(cachedNames));
        }
    }

    public static String getCustomName(Context context, String sessionId) {
        String key = normalizeSessionId(sessionId);
        if (key == null) {
            return null;
        }
        synchronized (LOCK) {
            ensureLoadedLocked(context);
            return (cachedNames != null) ? cachedNames.get(key) : null;
        }
    }

    public static boolean hasCustomName(Context context, String sessionId) {
        return getCustomName(context, sessionId) != null;
    }

    public static void setCustomName(Context context, String sessionId, String rawCustomName) {
        String key = normalizeSessionId(sessionId);
        if (key == null) {
            return;
        }
        String sanitized = sanitizeName(rawCustomName);
        synchronized (LOCK) {
            ensureLoadedLocked(context);
            if (cachedNames == null) {
                cachedNames = new HashMap<>();
            }
            if (sanitized == null) {
                cachedNames.remove(key);
            } else {
                cachedNames.put(key, sanitized);
            }
            persistLocked(context);
        }
    }

    public static void clearCustomName(Context context, String sessionId) {
        setCustomName(context, sessionId, null);
    }

    public static String resolveDisplayName(
            Context context, String sessionId, String rawDefaultTitle) {
        String custom = getCustomName(context, sessionId);
        if (custom != null && !custom.isEmpty()) {
            return custom;
        }
        return VerticalTabDrawerView.stripRedundantUuidSuffix(rawDefaultTitle);
    }

    public static String resolveDisplayName(
            Map<String, String> customNames, String sessionId, String rawDefaultTitle) {
        String key = normalizeSessionId(sessionId);
        if (key != null && customNames != null) {
            String custom = customNames.get(key);
            if (custom != null && !custom.isEmpty()) {
                return custom;
            }
        }
        return VerticalTabDrawerView.stripRedundantUuidSuffix(rawDefaultTitle);
    }

    public static String sanitizeName(String rawName) {
        if (rawName == null) {
            return null;
        }
        String cleaned = rawName.replace('\r', ' ').replace('\n', ' ').trim();
        if (cleaned.isEmpty()) {
            return null;
        }
        if (cleaned.length() > MAX_CUSTOM_NAME_LENGTH) {
            cleaned = cleaned.substring(0, MAX_CUSTOM_NAME_LENGTH).trim();
        }
        return cleaned.isEmpty() ? null : cleaned;
    }

    private static String normalizeSessionId(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        String trimmed = sessionId.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static void ensureLoadedLocked(Context context) {
        if (cachedNames != null) {
            return;
        }
        Map<String, String> parsed = new HashMap<>();
        if (context != null) {
            try {
                String rawJson =
                        ThemePalette.appPrefs(context).getString(KEY_CUSTOM_SESSION_NAMES, null);
                if (rawJson != null && !rawJson.trim().isEmpty()) {
                    JSONObject obj = new JSONObject(rawJson);
                    Iterator<String> keys = obj.keys();
                    while (keys.hasNext()) {
                        String k = normalizeSessionId(keys.next());
                        if (k == null) {
                            continue;
                        }
                        String v = sanitizeName(obj.optString(k, null));
                        if (v != null) {
                            parsed.put(k, v);
                        }
                    }
                }
            } catch (JSONException | RuntimeException ignored) {
                // Gracefully fall back to empty map on malformed or unavailable prefs.
            }
        }
        cachedNames = parsed;
    }

    private static void persistLocked(Context context) {
        if (context == null || cachedNames == null) {
            return;
        }
        try {
            JSONObject obj = new JSONObject();
            for (Map.Entry<String, String> entry : cachedNames.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    obj.put(entry.getKey(), entry.getValue());
                }
            }
            ThemePalette.appPrefs(context)
                    .edit()
                    .putString(KEY_CUSTOM_SESSION_NAMES, obj.toString())
                    .apply();
        } catch (JSONException | RuntimeException ignored) {
        }
    }
}
