package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.TerminalAgentStateDetector;
import io.shafthq.rogterm.core.TerminalAgentStateDetector.HookSignal;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Deterministic, bounded, zero-dependency reader for per-session agent hook signal JSON files
 * ({@code ~/.cache/chaos-pocket-term/signals/<sanitized_session_id>.json} or env-overridable
 * {@code CHAOS_TERM_SIGNALS_DIR}). Enforces symlink rejection, strict session ID sanitization,
 * 16 KiB file size cap, 10-minute signal age cap, mtime/size caching, and strict RFC 8259 JSON parsing.
 */
public final class HookSignalReader {

    public static final String ENV_SIGNALS_DIR = "CHAOS_TERM_SIGNALS_DIR";
    public static final long MAX_SIGNAL_FILE_BYTES = 16 * 1024L;
    public static final long MAX_SIGNAL_AGE_MS = TerminalAgentStateDetector.HOOK_SIGNAL_MAX_AGE_MS;
    public static final long MAX_SIGNAL_FUTURE_SKEW_MS = 60_000L;
    private static final int MAX_SESSION_ID_CHARS = 128;

    private record CachedSignal(long mtimeMillis, long sizeBytes, HookSignal signal) {}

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
        Path candidate = signalsDir.resolve(clean + ".json").normalize();
        if (!candidate.startsWith(signalsDir)) {
            return null;
        }
        return candidate;
    }

    public HookSignal readSignal(String sessionId, long nowMillis) {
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
            if (Files.isSymbolicLink(file)) {
                cacheBySessionId.remove(clean);
                return HookSignal.none();
            }
            attrs = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            cacheBySessionId.remove(clean);
            return HookSignal.none();
        }
        if (!attrs.isRegularFile()) {
            cacheBySessionId.remove(clean);
            return HookSignal.none();
        }
        long size = attrs.size();
        if (size <= 0L || size > MAX_SIGNAL_FILE_BYTES) {
            cacheBySessionId.remove(clean);
            return HookSignal.none();
        }
        long mtimeMs = attrs.lastModifiedTime().toMillis();
        CachedSignal cached = cacheBySessionId.get(clean);
        HookSignal parsed;
        if (cached != null && cached.mtimeMillis == mtimeMs && cached.sizeBytes == size) {
            parsed = cached.signal;
        } else {
            try {
                byte[] rawBytes = Files.readAllBytes(file);
                if (rawBytes.length == 0 || rawBytes.length > MAX_SIGNAL_FILE_BYTES) {
                    cacheBySessionId.remove(clean);
                    return HookSignal.none();
                }
                String json = new String(rawBytes, StandardCharsets.UTF_8);
                parsed = parseStrictJson(json);
                cacheBySessionId.put(clean, new CachedSignal(mtimeMs, size, parsed));
            } catch (IOException | IllegalArgumentException e) {
                cacheBySessionId.put(clean, new CachedSignal(mtimeMs, size, HookSignal.none()));
                return HookSignal.none();
            }
        }
        if (!parsed.isPresent()) {
            return HookSignal.none();
        }
        long ageMs = nowMillis - parsed.timestampMs();
        if (ageMs > MAX_SIGNAL_AGE_MS || ageMs < -MAX_SIGNAL_FUTURE_SKEW_MS) {
            return HookSignal.none();
        }
        return parsed;
    }

    static HookSignal parseStrictJson(String json) {
        if (json == null || json.isBlank()) {
            throw new IllegalArgumentException("Empty signal JSON");
        }
        StrictJsonCursor cur = new StrictJsonCursor(json);
        cur.skipWs();
        cur.expect('{');
        cur.skipWs();

        String state = "";
        int activeSubagents = 0;
        String preview = "";
        long timestampMs = 0L;

        if (!cur.peekChar('}')) {
            while (true) {
                cur.skipWs();
                String key = cur.readString();
                cur.skipWs();
                cur.expect(':');
                cur.skipWs();
                switch (key) {
                    case "state" -> state = cur.readNullableString();
                    case "activeSubagents" -> {
                        long v = cur.readLong();
                        if (v < 0L || v > 10_000L) {
                            throw new IllegalArgumentException("activeSubagents out of range: " + v);
                        }
                        activeSubagents = (int) v;
                    }
                    case "preview" -> preview = cur.readNullableString();
                    case "timestampMs" -> timestampMs = cur.readLong();
                    case "timestamp" -> {
                        long ts = cur.readLong();
                        if (timestampMs <= 0L) {
                            timestampMs = ts;
                        }
                    }
                    default -> cur.skipValue(0);
                }
                cur.skipWs();
                if (cur.peekChar(',')) {
                    cur.pos++;
                    continue;
                }
                break;
            }
        }
        cur.expect('}');
        cur.skipWs();
        if (!cur.isEof()) {
            throw new IllegalArgumentException("Trailing characters after JSON object");
        }
        if (timestampMs <= 0L) {
            return HookSignal.none();
        }
        return new HookSignal(state.trim().toLowerCase(Locale.ROOT), activeSubagents, preview, timestampMs);
    }

    private static final class StrictJsonCursor {
        private static final int MAX_DEPTH = 8;
        private final String s;
        private final int len;
        private int pos;

        StrictJsonCursor(String s) {
            this.s = s;
            this.len = s.length();
            this.pos = 0;
        }

        boolean isEof() {
            return pos >= len;
        }

        void skipWs() {
            while (pos < len) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        boolean peekChar(char expected) {
            return pos < len && s.charAt(pos) == expected;
        }

        void expect(char expected) {
            if (pos >= len || s.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at pos " + pos);
            }
            pos++;
        }

        String readNullableString() {
            if (pos + 4 <= len && s.regionMatches(pos, "null", 0, 4)) {
                pos += 4;
                return "";
            }
            return readString();
        }

        String readString() {
            expect('"');
            StringBuilder sb = new StringBuilder(32);
            while (pos < len) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("Unescaped control char in JSON string");
                }
                if (c == '\\') {
                    if (pos >= len) {
                        throw new IllegalArgumentException("Unterminated JSON escape");
                    }
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > len) {
                                throw new IllegalArgumentException("Truncated \\u escape");
                            }
                            int code = Integer.parseInt(s.substring(pos, pos + 4), 16);
                            sb.append((char) code);
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        long readLong() {
            int start = pos;
            if (pos < len && s.charAt(pos) == '-') {
                pos++;
            }
            int digitsStart = pos;
            while (pos < len) {
                char c = s.charAt(pos);
                if (c >= '0' && c <= '9') {
                    pos++;
                } else {
                    break;
                }
            }
            if (pos == digitsStart) {
                throw new IllegalArgumentException("Expected integer at pos " + start);
            }
            return Long.parseLong(s.substring(start, pos));
        }

        void skipValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw new IllegalArgumentException("JSON nesting too deep");
            }
            skipWs();
            if (pos >= len) {
                throw new IllegalArgumentException("Unexpected EOF");
            }
            char c = s.charAt(pos);
            if (c == '"') {
                readString();
            } else if (c == '{') {
                pos++;
                skipWs();
                if (!peekChar('}')) {
                    while (true) {
                        skipWs();
                        readString();
                        skipWs();
                        expect(':');
                        skipValue(depth + 1);
                        skipWs();
                        if (peekChar(',')) {
                            pos++;
                            continue;
                        }
                        break;
                    }
                }
                expect('}');
            } else if (c == '[') {
                pos++;
                skipWs();
                if (!peekChar(']')) {
                    while (true) {
                        skipValue(depth + 1);
                        skipWs();
                        if (peekChar(',')) {
                            pos++;
                            continue;
                        }
                        break;
                    }
                }
                expect(']');
            } else if (c == 't' && pos + 4 <= len && s.regionMatches(pos, "true", 0, 4)) {
                pos += 4;
            } else if (c == 'f' && pos + 5 <= len && s.regionMatches(pos, "false", 0, 5)) {
                pos += 5;
            } else if (c == 'n' && pos + 4 <= len && s.regionMatches(pos, "null", 0, 4)) {
                pos += 4;
            } else if (c == '-' || (c >= '0' && c <= '9')) {
                skipNumber();
            } else {
                throw new IllegalArgumentException("Unexpected JSON token at pos " + pos);
            }
        }

        private void skipNumber() {
            if (pos < len && s.charAt(pos) == '-') {
                pos++;
            }
            int dStart = pos;
            while (pos < len && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                pos++;
            }
            if (pos == dStart) {
                throw new IllegalArgumentException("Invalid JSON number");
            }
            if (pos < len && s.charAt(pos) == '.') {
                pos++;
                int fStart = pos;
                while (pos < len && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == fStart) {
                    throw new IllegalArgumentException("Invalid JSON fraction");
                }
            }
            if (pos < len && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                pos++;
                if (pos < len && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                    pos++;
                }
                int eStart = pos;
                while (pos < len && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == eStart) {
                    throw new IllegalArgumentException("Invalid JSON exponent");
                }
            }
        }
    }
}
