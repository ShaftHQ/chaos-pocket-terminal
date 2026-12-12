package io.shafthq.rogterm.android;

import android.content.Context;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Thread-safe SharedPreferences-backed store for user-defined custom chat/session names in
 * Chaos Pocket Terminal. Maintains a lock-free immutable snapshot for 250ms drawer renders,
 * 64-entry LRU pruning, and bidirectional server {@code SESSION_RENAME} sync.
 */
public final class SessionNameStore {

    public static final String KEY_CUSTOM_SESSION_NAMES = "custom_session_names";
    public static final int MAX_CUSTOM_NAME_LENGTH = 80;
    public static final int MAX_RECENT_CUSTOM_NAMES = 64;

    private static final Object LOCK = new Object();
    private static LinkedHashMap<String, String> cachedNames = null;
    private static volatile Map<String, String> immutableSnapshot = null;

    private SessionNameStore() {}

    static void resetForTesting() {
        synchronized (LOCK) {
            cachedNames = null;
            immutableSnapshot = null;
        }
    }

    public static Map<String, String> loadAll(Context context) {
        Map<String, String> fast = immutableSnapshot;
        if (fast != null) {
            return fast;
        }
        synchronized (LOCK) {
            ensureLoadedLocked(context);
            return immutableSnapshot;
        }
    }

    public static String getCustomName(Context context, String sessionId) {
        String key = normalizeSessionId(sessionId);
        if (key == null) {
            return null;
        }
        Map<String, String> fast = immutableSnapshot;
        if (fast != null) {
            return fast.get(key);
        }
        synchronized (LOCK) {
            ensureLoadedLocked(context);
            return immutableSnapshot.get(key);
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
            boolean changed;
            if (sanitized == null) {
                changed = (cachedNames.remove(key) != null);
            } else {
                String prev = cachedNames.remove(key);
                cachedNames.put(key, sanitized);
                trimToCapLocked(Collections.singleton(key));
                changed = !Objects.equals(prev, sanitized);
            }
            if (changed) {
                refreshImmutableSnapshotLocked();
                persistLocked(context);
            }
        }
    }

    public static void clearCustomName(Context context, String sessionId) {
        setCustomName(context, sessionId, null);
    }

    /**
     * Synchronizes server-reported {@code customTitleLocked} renames from {@code SESSION_RENAME}
     * / {@code SESSION_LIST} without overwriting local names when unlocked.
     */
    public static void syncServerCustomTitle(
            Context context, String sessionId, String serverTitle, boolean customTitleLocked) {
        if (!customTitleLocked) {
            clearCustomName(context, sessionId);
            return;
        }
        String sanitized = sanitizeName(serverTitle);
        if (sanitized != null) {
            setCustomName(context, sessionId, sanitized);
        }
    }

    /**
     * Prunes stale session IDs down to at most {@link #MAX_RECENT_CUSTOM_NAMES} entries while
     * preserving all currently active live/cached session IDs.
     */
    public static void pruneStaleIds(Context context, Collection<String> activeSessionIds) {
        synchronized (LOCK) {
            ensureLoadedLocked(context);
            if (cachedNames.size() <= MAX_RECENT_CUSTOM_NAMES) {
                return;
            }
            Set<String> keepActive = new HashSet<>();
            if (activeSessionIds != null) {
                for (String id : activeSessionIds) {
                    String norm = normalizeSessionId(id);
                    if (norm != null) {
                        keepActive.add(norm);
                    }
                }
            }
            if (trimToCapLocked(keepActive)) {
                refreshImmutableSnapshotLocked();
                persistLocked(context);
            }
        }
    }

    private static boolean trimToCapLocked(Set<String> protectedIds) {
        if (cachedNames == null || cachedNames.size() <= MAX_RECENT_CUSTOM_NAMES) {
            return false;
        }
        boolean removedAny = false;
        Iterator<Map.Entry<String, String>> it = cachedNames.entrySet().iterator();
        while (it.hasNext() && cachedNames.size() > MAX_RECENT_CUSTOM_NAMES) {
            Map.Entry<String, String> entry = it.next();
            if (protectedIds == null || !protectedIds.contains(entry.getKey())) {
                it.remove();
                removedAny = true;
            }
        }
        while (cachedNames.size() > MAX_RECENT_CUSTOM_NAMES) {
            Iterator<Map.Entry<String, String>> forceIt = cachedNames.entrySet().iterator();
            if (!forceIt.hasNext()) {
                break;
            }
            forceIt.next();
            forceIt.remove();
            removedAny = true;
        }
        return removedAny;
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

    private static void refreshImmutableSnapshotLocked() {
        if (cachedNames == null || cachedNames.isEmpty()) {
            immutableSnapshot = Collections.emptyMap();
        } else {
            immutableSnapshot = Collections.unmodifiableMap(new LinkedHashMap<>(cachedNames));
        }
    }

    private static void ensureLoadedLocked(Context context) {
        if (cachedNames != null && immutableSnapshot != null) {
            return;
        }
        LinkedHashMap<String, String> parsed = new LinkedHashMap<>();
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
            }
        }
        cachedNames = parsed;
        trimToCapLocked(Collections.emptySet());
        refreshImmutableSnapshotLocked();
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
