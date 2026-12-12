package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.ClockSkewValidator;
import io.shafthq.rogterm.core.StrictJson;
import io.shafthq.rogterm.core.TerminalAgentStateDetector;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.HookSignal;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Deterministic, bounded, zero-dependency reader for per-session agent hook signal JSON files
 * ({@code ~/.cache/chaos-pocket-term/signals/<sanitized_session_id>.json} or env-overridable
 * {@code CHAOS_TERM_SIGNALS_DIR}). Enforces atomic {@code O_NOFOLLOW} channel opens (RETRO-CARBON-10),
 * symlink directory rejection, strict session ID sanitization, 16 KiB file size cap, 10-minute signal
 * age cap, {@code (fileKey, mtime, size)} cache keying, 10-digit epoch-second normalization, and
 * {@link StrictJson} RFC 8259 parsing.
 */
public final class HookSignalReader {

    public static final String ENV_SIGNALS_DIR = "CHAOS_TERM_SIGNALS_DIR";
    public static final long MAX_SIGNAL_FILE_BYTES = 16 * 1024L;
    public static final long MAX_SIGNAL_AGE_MS = TerminalAgentStateDetector.HOOK_SIGNAL_MAX_AGE_MS;
    public static final long MAX_SIGNAL_FUTURE_SKEW_MS = 60_000L;
    private static final int MAX_SESSION_ID_CHARS = 128;
    private static final int HOOK_JSON_MAX_DEPTH = 8;
    private static final long TRANSIENT_WRITE_GRACE_MS = 50L;

    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    private record SignalCacheKey(Object fileKey, Instant mtime, long sizeBytes) {
    }

    private record CachedSignal(SignalCacheKey key, HookSignal signal) {
    }

    private final Path signalsDir;
    private final Map<String, CachedSignal> cacheBySessionId = new ConcurrentHashMap<>();

    public HookSignalReader(Path signalsDir) {
        this.signalsDir = Objects.requireNonNull(signalsDir, "signalsDir must not be null")
                .toAbsolutePath()
                .normalize();
    }

    public static HookSignalReader fromEnvironment() {
        String envDir = System.getenv(ENV_SIGNALS_DIR);
        if (envDir != null && !envDir.isBlank()) {
            return new HookSignalReader(Path.of(envDir.trim()));
        }
        String home = System.getProperty("user.home", "/tmp");
        return new HookSignalReader(Path.of(home, ".cache", "chaos-pocket-term", "signals"));
    }

    public Path signalsDirectory() {
        return signalsDir;
    }

    public void forgetSession(String sessionId) {
        String clean = sanitizeSessionId(sessionId);
        if (!clean.isEmpty()) {
            cacheBySessionId.remove(clean);
        }
    }

    public static String sanitizeSessionId(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()) {
            return "";
        }
        String trimmed = rawSessionId.trim();
        int len = Math.min(trimmed.length(), MAX_SESSION_ID_CHARS);
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            char c = trimmed.charAt(i);
            if ((c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '_' || c == '-' || c == '.') {
                sb.append(c);
            } else {
                sb.append('_');
            }
        }
        String sanitized = sb.toString();
        if (sanitized.isEmpty()
                || ".".equals(sanitized)
                || "..".equals(sanitized)
                || sanitized.contains("..")) {
            return "";
        }
        return sanitized;
    }

    public Path resolveSignalFile(String sessionId) {
        String clean = sanitizeSessionId(sessionId);
        if (clean.isEmpty()) {
            return null;
        }
        if (Files.isSymbolicLink(signalsDir)) {
            return null;
        }
        Path candidate = signalsDir.resolve(clean + ".json").normalize();
        if (!candidate.startsWith(signalsDir)) {
            return null;
        }
        return candidate;
    }

    public HookSignal readSignal(String sessionId, long nowMillis) {
        if (Files.isSymbolicLink(signalsDir)) {
            cacheBySessionId.clear();
            return HookSignal.none();
        }
        String clean = sanitizeSessionId(sessionId);
        if (clean.isEmpty()) {
            return HookSignal.none();
        }
        Path file = resolveSignalFile(clean);
        if (file == null) {
            return HookSignal.none();
        }
        BasicFileAttributes attrs;
        try {
            attrs = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            cacheBySessionId.remove(clean);
            return HookSignal.none();
        }
        if (!attrs.isRegularFile() || attrs.isSymbolicLink()) {
            cacheBySessionId.remove(clean);
            return HookSignal.none();
        }
        long size = attrs.size();
        if (size <= 0L || size > MAX_SIGNAL_FILE_BYTES) {
            cacheBySessionId.remove(clean);
            return HookSignal.none();
        }

        SignalCacheKey cacheKey = new SignalCacheKey(
                attrs.fileKey(),
                attrs.lastModifiedTime().toInstant(),
                size);
        CachedSignal cached = cacheBySessionId.get(clean);
        HookSignal parsed;
        if (cached != null && cached.key().equals(cacheKey)) {
            parsed = cached.signal();
        } else {
            try {
                byte[] rawBytes = readAtomicNoFollowBounded(file, (int) MAX_SIGNAL_FILE_BYTES);
                if (rawBytes == null || rawBytes.length == 0) {
                    cacheBySessionId.remove(clean);
                    return HookSignal.none();
                }
                BasicFileAttributes postAttrs =
                        Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!postAttrs.isRegularFile() || postAttrs.isSymbolicLink()) {
                    cacheBySessionId.remove(clean);
                    return HookSignal.none();
                }
                SignalCacheKey postKey = new SignalCacheKey(
                        postAttrs.fileKey(),
                        postAttrs.lastModifiedTime().toInstant(),
                        postAttrs.size());
                String json = new String(rawBytes, StandardCharsets.UTF_8);
                parsed = parseStrictJson(json);
                cacheBySessionId.put(clean, new CachedSignal(postKey, parsed));
            } catch (IllegalArgumentException e) {
                long mtimeMs = attrs.lastModifiedTime().toMillis();
                long wallNow = System.currentTimeMillis();
                boolean freshWriteInProgress =
                        (wallNow >= mtimeMs && (wallNow - mtimeMs) < TRANSIENT_WRITE_GRACE_MS)
                                || (nowMillis >= mtimeMs && (nowMillis - mtimeMs) < TRANSIENT_WRITE_GRACE_MS);
                if (!freshWriteInProgress) {
                    cacheBySessionId.put(clean, new CachedSignal(cacheKey, HookSignal.none()));
                }
                return HookSignal.none();
            } catch (IOException e) {
                cacheBySessionId.remove(clean);
                return HookSignal.none();
            }
        }

        if (!parsed.isPresent()) {
            return HookSignal.none();
        }
        if (!ClockSkewValidator.isWithinWindow(
                nowMillis,
                parsed.timestampMs(),
                MAX_SIGNAL_AGE_MS,
                MAX_SIGNAL_FUTURE_SKEW_MS)) {
            return HookSignal.none();
        }
        return parsed;
    }

    private static byte[] readAtomicNoFollowBounded(Path file, int maxBytes) throws IOException {
        try (SeekableByteChannel ch = Files.newByteChannel(file, OPEN_READ_NOFOLLOW)) {
            long channelSize = ch.size();
            if (channelSize <= 0L || channelSize > maxBytes) {
                return null;
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream((int) Math.min(channelSize, 4096L));
            ByteBuffer buf = ByteBuffer.allocate(4096);
            int n;
            while ((n = ch.read(buf)) != -1) {
                if (n == 0) {
                    continue;
                }
                if (out.size() + n > maxBytes) {
                    return null;
                }
                buf.flip();
                byte[] slice = new byte[buf.remaining()];
                buf.get(slice);
                out.write(slice);
                buf.clear();
            }
            return out.toByteArray();
        }
    }

    static HookSignal parseStrictJson(String json) {
        if (json == null || json.isBlank()) {
            throw new IllegalArgumentException("Empty signal JSON");
        }
        Map<String, Object> root = StrictJson.parseObject(json, (int) MAX_SIGNAL_FILE_BYTES, HOOK_JSON_MAX_DEPTH);

        String state = readNullableStringField(root, "state");
        String preview = readNullableStringField(root, "preview");

        int activeSubagents = 0;
        if (root.containsKey("activeSubagents") && root.get("activeSubagents") != null) {
            long subCount = readStrictLongField(root, "activeSubagents");
            if (subCount < 0L || subCount > 10_000L) {
                throw new IllegalArgumentException("activeSubagents out of range: " + subCount);
            }
            activeSubagents = (int) subCount;
        }

        long timestampMs = 0L;
        if (root.containsKey("timestampMs") && root.get("timestampMs") != null) {
            timestampMs = normalizeEpochTimestampToMillis(readStrictLongField(root, "timestampMs"));
        }
        if (timestampMs <= 0L && root.containsKey("timestamp") && root.get("timestamp") != null) {
            timestampMs = normalizeEpochTimestampToMillis(readStrictLongField(root, "timestamp"));
        }
        if (timestampMs <= 0L) {
            return HookSignal.none();
        }
        return new HookSignal(state.trim().toLowerCase(Locale.ROOT), activeSubagents, preview, timestampMs);
    }

    static long normalizeEpochTimestampToMillis(long rawTs) {
        if (rawTs >= 1_000_000_000L && rawTs < 10_000_000_000L) {
            return rawTs * 1000L;
        }
        return rawTs;
    }

    private static String readNullableStringField(Map<String, Object> map, String key) {
        if (!map.containsKey(key)) {
            return "";
        }
        Object val = map.get(key);
        if (val == null) {
            return "";
        }
        if (val instanceof String s) {
            return s;
        }
        throw new IllegalArgumentException("Expected string or null for '" + key + "'");
    }

    private static long readStrictLongField(Map<String, Object> map, String key) {
        Object val = map.get(key);
        if (val instanceof Long l) {
            return l;
        }
        if (val instanceof Integer i) {
            return i.longValue();
        }
        throw new IllegalArgumentException("Expected exact integer for '" + key + "'");
    }
}
