package io.shafthq.rogterm.core;

import io.shafthq.rogterm.core.WireFrame.SessionSummary;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Zero-dependency RFC 8259 JSON wire codec, Base64 binary payload helper,
 * and anti-replay monotonic sequence / clock-skew validator.
 */
public final class WireCodec {

    public static final int MAX_FRAME_JSON_CHARS = 4 * 1024 * 1024;
    private static final int MAX_SKIP_DEPTH = 16;
    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

    private WireCodec() {
        // Utility class
    }

    /**
     * Encodes raw binary bytes (such as PTY stdin/stdout chunks) into standard RFC 4648 Base64.
     *
     * @param payload raw binary bytes (non-null)
     * @return Base64 string without line breaks
     */
    public static String encodeBinaryBase64(byte[] payload) {
        if (payload == null) {
            throw new IllegalArgumentException("Binary payload must not be null");
        }
        return Base64.getEncoder().encodeToString(payload);
    }

    /**
     * Decodes a standard RFC 4648 Base64 string back into raw binary bytes.
     *
     * @param base64Payload Base64 string (non-null)
     * @return decoded byte array
     */
    public static byte[] decodeBinaryBase64(String base64Payload) {
        if (base64Payload == null) {
            throw new IllegalArgumentException("Base64 payload must not be null");
        }
        return Base64.getDecoder().decode(base64Payload);
    }

    /**
     * Serializes a {@link WireFrame} into a single-line RFC 8259 compliant JSON string.
     *
     * @param frame frame to encode
     * @return compact single-line JSON object string
     */
    public static String encode(WireFrame frame) {
        if (frame == null) {
            throw new IllegalArgumentException("WireFrame must not be null");
        }
        StringBuilder sb = new StringBuilder(256);
        sb.append('{');
        appendKey(sb, "type");
        appendJsonString(sb, frame.type());

        sb.append(',');
        appendKey(sb, "seq");
        sb.append(frame.seq());

        sb.append(',');
        appendKey(sb, "timestampMs");
        sb.append(frame.timestampMs());

        sb.append(',');
        appendKey(sb, "fields");
        sb.append('{');
        boolean firstField = true;
        for (Map.Entry<String, String> entry : frame.fields().entrySet()) {
            if (!firstField) {
                sb.append(',');
            }
            firstField = false;
            appendJsonString(sb, entry.getKey());
            sb.append(':');
            appendJsonString(sb, entry.getValue());
        }
        sb.append('}');

        sb.append(',');
        appendKey(sb, "sessions");
        sb.append('[');
        List<SessionSummary> sessions = frame.sessions();
        for (int i = 0; i < sessions.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            encodeSessionSummary(sb, sessions.get(i));
        }
        sb.append(']');

        sb.append('}');
        return sb.toString();
    }

    /**
     * Serializes a {@link WireFrame} as UTF-8 newline-delimited JSON ({@code NDJSON}) bytes.
     *
     * @param frame frame to encode
     * @return UTF-8 encoded JSON line ending with {@code '\n'}
     */
    public static byte[] encodeLineBytes(WireFrame frame) {
        return (encode(frame) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Deserializes an RFC 8259 JSON string into a {@link WireFrame}.
     *
     * @param json JSON object string
     * @return parsed {@link WireFrame}
     * @throws IllegalArgumentException if malformed, truncated, or missing required fields
     */
    public static WireFrame decode(String json) {
        if (json == null) {
            throw new IllegalArgumentException("JSON input must not be null");
        }
        if (json.length() > MAX_FRAME_JSON_CHARS) {
            throw new IllegalArgumentException("JSON frame exceeds maximum allowed length: " + json.length());
        }
        JsonReader reader = new JsonReader(json);
        WireFrame frame = reader.readWireFrame();
        reader.skipWhitespace();
        if (!reader.isAtEnd()) {
            throw reader.error("Unexpected trailing characters after root JSON object");
        }
        return frame;
    }

    private static void encodeSessionSummary(StringBuilder sb, SessionSummary s) {
        sb.append('{');
        appendKey(sb, "id");
        appendJsonString(sb, s.id());
        sb.append(',');
        appendKey(sb, "title");
        appendJsonString(sb, s.title());
        sb.append(',');
        appendKey(sb, "cwd");
        appendJsonString(sb, s.cwd());
        sb.append(',');
        appendKey(sb, "backend");
        appendJsonString(sb, s.backend());
        sb.append(',');
        appendKey(sb, "running");
        sb.append(s.running());
        sb.append(',');
        appendKey(sb, "exitCode");
        sb.append(s.exitCode());
        sb.append(',');
        appendKey(sb, "lastLine");
        appendJsonString(sb, s.lastLine());
        sb.append(',');
        appendKey(sb, "startedAtMs");
        sb.append(s.startedAtMs());
        sb.append('}');
    }

    private static void appendKey(StringBuilder sb, String key) {
        appendJsonString(sb, key);
        sb.append(':');
    }

    static void appendJsonString(StringBuilder sb, String value) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        appendUnicodeEscape(sb, c);
                    } else if (Character.isSurrogate(c)) {
                        // Validate well-formed UTF-16 surrogate pair; escape lone surrogates as 4-hex unicode escape
                        // so output remains valid UTF-8 when converted to bytes (RFC 8259 Section 8.1).
                        if (Character.isHighSurrogate(c)
                                && i + 1 < value.length()
                                && Character.isLowSurrogate(value.charAt(i + 1))) {
                            sb.append(c);
                            sb.append(value.charAt(++i));
                        } else {
                            appendUnicodeEscape(sb, c);
                        }
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static void appendUnicodeEscape(StringBuilder sb, char c) {
        sb.append("\\u");
        sb.append(HEX_LOWER[(c >>> 12) & 0x0F]);
        sb.append(HEX_LOWER[(c >>> 8) & 0x0F]);
        sb.append(HEX_LOWER[(c >>> 4) & 0x0F]);
        sb.append(HEX_LOWER[c & 0x0F]);
    }

    /**
     * Stateful anti-replay validator enforcing {@code +-60_000 ms} clock-skew freshness on {@code AUTH_HELLO}
     * and strictly increasing monotonic sequence numbers independently per traffic direction.
     */
    public static final class ReplayWindowValidator {

        public static final long DEFAULT_MAX_CLOCK_SKEW_MS = 60_000L;

        public enum Direction {
            CLIENT_TO_SERVER,
            SERVER_TO_CLIENT
        }

        private final long maxClockSkewMs;
        private boolean seenClientToServer;
        private long lastClientToServerSeq;
        private boolean seenServerToClient;
        private long lastServerToClientSeq;

        public ReplayWindowValidator() {
            this(DEFAULT_MAX_CLOCK_SKEW_MS);
        }

        public ReplayWindowValidator(long maxClockSkewMs) {
            if (maxClockSkewMs < 0L) {
                throw new IllegalArgumentException("maxClockSkewMs must be >= 0, got " + maxClockSkewMs);
            }
            this.maxClockSkewMs = maxClockSkewMs;
        }

        /**
         * Validates a frame in the default inbound ({@link Direction#CLIENT_TO_SERVER}) stream direction.
         *
         * @param frame decoded frame
         * @param nowMs local reference epoch time in milliseconds
         * @throws SecurityException if clock skew or sequence monotonicity checks fail
         */
        public synchronized void validate(WireFrame frame, long nowMs) {
            validate(Direction.CLIENT_TO_SERVER, frame, nowMs);
        }

        /**
         * Validates a frame for a specific {@link Direction}.
         * <ul>
         *   <li>Rejects negative {@code seq} values.</li>
         *   <li>For {@link WireFrame#AUTH_HELLO}, enforces {@code |nowMs - frame.timestampMs()| <= maxClockSkewMs}.</li>
         *   <li>Enforces strictly increasing {@code seq} ({@code frame.seq() > lastSeq}) for each subsequent frame
         *       in that direction.</li>
         * </ul>
         *
         * @param direction traffic direction
         * @param frame     decoded frame
         * @param nowMs     local reference epoch time in milliseconds
         * @throws SecurityException if replay or clock skew violation is detected
         */
        public synchronized void validate(Direction direction, WireFrame frame, long nowMs) {
            if (direction == null) {
                throw new IllegalArgumentException("Direction must not be null");
            }
            if (frame == null) {
                throw new IllegalArgumentException("WireFrame must not be null");
            }
            long seq = frame.seq();
            if (seq < 0L) {
                throw new SecurityException("Negative sequence number rejected: " + seq);
            }

            if (WireFrame.AUTH_HELLO.equals(frame.type())) {
                long ts = frame.timestampMs();
                long minAllowed = nowMs < Long.MIN_VALUE + maxClockSkewMs
                        ? Long.MIN_VALUE
                        : nowMs - maxClockSkewMs;
                long maxAllowed = nowMs > Long.MAX_VALUE - maxClockSkewMs
                        ? Long.MAX_VALUE
                        : nowMs + maxClockSkewMs;
                if (ts < minAllowed || ts > maxAllowed) {
                    throw new SecurityException(
                            "AUTH_HELLO clock skew outside +-" + maxClockSkewMs + " ms window: frameTs="
                                    + ts + ", nowMs=" + nowMs
                    );
                }
            }

            if (direction == Direction.CLIENT_TO_SERVER) {
                if (seenClientToServer && seq <= lastClientToServerSeq) {
                    throw new SecurityException(
                            "Replay or out-of-order CLIENT_TO_SERVER seq rejected: got "
                                    + seq + ", lastAccepted=" + lastClientToServerSeq
                    );
                }
                seenClientToServer = true;
                lastClientToServerSeq = seq;
            } else {
                if (seenServerToClient && seq <= lastServerToClientSeq) {
                    throw new SecurityException(
                            "Replay or out-of-order SERVER_TO_CLIENT seq rejected: got "
                                    + seq + ", lastAccepted=" + lastServerToClientSeq
                    );
                }
                seenServerToClient = true;
                lastServerToClientSeq = seq;
            }
        }

        public synchronized long lastAcceptedSeq(Direction direction) {
            if (direction == null) {
                throw new IllegalArgumentException("Direction must not be null");
            }
            if (direction == Direction.CLIENT_TO_SERVER) {
                return seenClientToServer ? lastClientToServerSeq : -1L;
            }
            return seenServerToClient ? lastServerToClientSeq : -1L;
        }
    }

    private static final class JsonReader {

        private final String s;
        private int pos;

        private JsonReader(String s) {
            this.s = s;
            this.pos = 0;
        }

        private boolean isAtEnd() {
            return pos >= s.length();
        }

        private WireFrame readWireFrame() {
            skipWhitespace();
            expectChar('{');

            String type = null;
            boolean hasSeq = false;
            long seq = 0L;
            boolean hasTimestamp = false;
            long timestampMs = 0L;
            Map<String, String> fields = Collections.emptyMap();
            List<SessionSummary> sessions = Collections.emptyList();

            skipWhitespace();
            if (tryConsumeChar('}')) {
                throw error("Empty WireFrame object; missing required keys 'type', 'seq', 'timestampMs'");
            }

            while (true) {
                skipWhitespace();
                String key = readString();
                skipWhitespace();
                expectChar(':');
                skipWhitespace();

                switch (key) {
                    case "type" -> type = readString();
                    case "seq" -> {
                        seq = readLong();
                        hasSeq = true;
                    }
                    case "timestampMs" -> {
                        timestampMs = readLong();
                        hasTimestamp = true;
                    }
                    case "fields" -> fields = readNullableFieldsMap();
                    case "sessions" -> sessions = readNullableSessionsList();
                    default -> skipValue(0);
                }

                skipWhitespace();
                if (tryConsumeChar(',')) {
                    continue;
                }
                expectChar('}');
                break;
            }

            if (type == null || type.trim().isEmpty()) {
                throw error("Missing or blank required field 'type'");
            }
            if (!hasSeq) {
                throw error("Missing required field 'seq'");
            }
            if (!hasTimestamp) {
                throw error("Missing required field 'timestampMs'");
            }
            return new WireFrame(type, seq, timestampMs, fields, sessions);
        }

        private Map<String, String> readNullableFieldsMap() {
            if (tryConsumeNull()) {
                return Collections.emptyMap();
            }
            expectChar('{');
            skipWhitespace();
            if (tryConsumeChar('}')) {
                return Collections.emptyMap();
            }
            Map<String, String> map = new LinkedHashMap<>();
            while (true) {
                skipWhitespace();
                String k = readString();
                skipWhitespace();
                expectChar(':');
                skipWhitespace();
                String v = readString();
                map.put(k, v);
                skipWhitespace();
                if (tryConsumeChar(',')) {
                    continue;
                }
                expectChar('}');
                break;
            }
            return map;
        }

        private List<SessionSummary> readNullableSessionsList() {
            if (tryConsumeNull()) {
                return Collections.emptyList();
            }
            expectChar('[');
            skipWhitespace();
            if (tryConsumeChar(']')) {
                return Collections.emptyList();
            }
            List<SessionSummary> list = new ArrayList<>();
            while (true) {
                skipWhitespace();
                list.add(readSessionSummary());
                skipWhitespace();
                if (tryConsumeChar(',')) {
                    continue;
                }
                expectChar(']');
                break;
            }
            return list;
        }

        private SessionSummary readSessionSummary() {
            expectChar('{');
            String id = null;
            String title = "";
            String cwd = "";
            String backend = "";
            boolean hasRunning = false;
            boolean running = false;
            boolean hasExitCode = false;
            int exitCode = 0;
            String lastLine = "";
            boolean hasStartedAt = false;
            long startedAtMs = 0L;

            skipWhitespace();
            if (tryConsumeChar('}')) {
                throw error("Empty SessionSummary JSON object");
            }

            while (true) {
                skipWhitespace();
                String key = readString();
                skipWhitespace();
                expectChar(':');
                skipWhitespace();

                switch (key) {
                    case "id" -> id = readString();
                    case "title" -> title = readNullableString();
                    case "cwd" -> cwd = readNullableString();
                    case "backend" -> backend = readNullableString();
                    case "running" -> {
                        running = readBoolean();
                        hasRunning = true;
                    }
                    case "exitCode" -> {
                        exitCode = readInt();
                        hasExitCode = true;
                    }
                    case "lastLine" -> lastLine = readNullableString();
                    case "startedAtMs" -> {
                        startedAtMs = readLong();
                        hasStartedAt = true;
                    }
                    default -> skipValue(0);
                }

                skipWhitespace();
                if (tryConsumeChar(',')) {
                    continue;
                }
                expectChar('}');
                break;
            }

            if (id == null || id.trim().isEmpty()) {
                throw error("SessionSummary missing required 'id'");
            }
            if (!hasRunning) {
                throw error("SessionSummary missing required 'running'");
            }
            if (!hasExitCode) {
                throw error("SessionSummary missing required 'exitCode'");
            }
            if (!hasStartedAt) {
                throw error("SessionSummary missing required 'startedAtMs'");
            }
            return new SessionSummary(id, title, cwd, backend, running, exitCode, lastLine, startedAtMs);
        }

        private String readNullableString() {
            if (tryConsumeNull()) {
                return "";
            }
            return readString();
        }

        private String readString() {
            expectChar('"');
            StringBuilder sb = new StringBuilder(32);
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw error("Unescaped control character 0x" + Integer.toHexString(c) + " inside JSON string");
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        throw error("Unterminated escape sequence in JSON string");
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
                        case 'u' -> sb.append(readUnicodeUnit());
                        default -> throw error("Invalid JSON escape '\\" + esc + "'");
                    }
                } else {
                    sb.append(c);
                }
            }
            throw error("Unterminated JSON string");
        }

        private char readUnicodeUnit() {
            if (pos + 4 > s.length()) {
                throw error("Truncated unicode escape sequence");
            }
            int codeUnit = 0;
            for (int i = 0; i < 4; i++) {
                char h = s.charAt(pos++);
                int nibble;
                if (h >= '0' && h <= '9') {
                    nibble = h - '0';
                } else if (h >= 'a' && h <= 'f') {
                    nibble = h - 'a' + 10;
                } else if (h >= 'A' && h <= 'F') {
                    nibble = h - 'A' + 10;
                } else {
                    throw error("Invalid hex digit '" + h + "' in unicode escape");
                }
                codeUnit = (codeUnit << 4) | nibble;
            }
            return (char) codeUnit;
        }

        private long readLong() {
            int start = pos;
            if (pos < s.length() && s.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= s.length() || !isDigit(s.charAt(pos))) {
                throw error("Expected JSON integer");
            }
            if (s.charAt(pos) == '0' && pos + 1 < s.length() && isDigit(s.charAt(pos + 1))) {
                throw error("Leading zeros are not permitted in RFC 8259 JSON numbers");
            }
            while (pos < s.length() && isDigit(s.charAt(pos))) {
                pos++;
            }
            if (pos < s.length() && (s.charAt(pos) == '.' || s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                throw error("Expected integer value, got floating-point number");
            }
            String token = s.substring(start, pos);
            try {
                return Long.parseLong(token);
            } catch (NumberFormatException ex) {
                throw error("JSON integer out of 64-bit range: " + token);
            }
        }

        private int readInt() {
            long val = readLong();
            if (val < Integer.MIN_VALUE || val > Integer.MAX_VALUE) {
                throw error("JSON integer out of 32-bit range: " + val);
            }
            return (int) val;
        }

        private boolean readBoolean() {
            if (s.startsWith("true", pos)) {
                pos += 4;
                return true;
            }
            if (s.startsWith("false", pos)) {
                pos += 5;
                return false;
            }
            throw error("Expected JSON boolean ('true' or 'false')");
        }

        private boolean tryConsumeNull() {
            if (s.startsWith("null", pos)) {
                pos += 4;
                return true;
            }
            return false;
        }

        private void skipValue(int depth) {
            if (depth > MAX_SKIP_DEPTH) {
                throw error("JSON nesting depth exceeds maximum limit of " + MAX_SKIP_DEPTH);
            }
            skipWhitespace();
            if (pos >= s.length()) {
                throw error("Unexpected end of JSON while skipping value");
            }
            char c = s.charAt(pos);
            switch (c) {
                case '"' -> readString();
                case '{' -> {
                    pos++;
                    skipWhitespace();
                    if (tryConsumeChar('}')) {
                        return;
                    }
                    while (true) {
                        skipWhitespace();
                        readString();
                        skipWhitespace();
                        expectChar(':');
                        skipValue(depth + 1);
                        skipWhitespace();
                        if (tryConsumeChar(',')) {
                            continue;
                        }
                        expectChar('}');
                        return;
                    }
                }
                case '[' -> {
                    pos++;
                    skipWhitespace();
                    if (tryConsumeChar(']')) {
                        return;
                    }
                    while (true) {
                        skipValue(depth + 1);
                        skipWhitespace();
                        if (tryConsumeChar(',')) {
                            continue;
                        }
                        expectChar(']');
                        return;
                    }
                }
                case 't', 'f' -> readBoolean();
                case 'n' -> {
                    if (!tryConsumeNull()) {
                        throw error("Invalid literal starting with 'n'");
                    }
                }
                default -> {
                    if (c == '-' || isDigit(c)) {
                        skipNumber();
                    } else {
                        throw error("Unexpected character '" + c + "'");
                    }
                }
            }
        }

        private void skipNumber() {
            if (pos < s.length() && s.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= s.length() || !isDigit(s.charAt(pos))) {
                throw error("Invalid JSON number");
            }
            if (s.charAt(pos) == '0' && pos + 1 < s.length() && isDigit(s.charAt(pos + 1))) {
                throw error("Leading zero in JSON number");
            }
            while (pos < s.length() && isDigit(s.charAt(pos))) {
                pos++;
            }
            if (pos < s.length() && s.charAt(pos) == '.') {
                pos++;
                if (pos >= s.length() || !isDigit(s.charAt(pos))) {
                    throw error("Invalid fractional part in JSON number");
                }
                while (pos < s.length() && isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                    pos++;
                }
                if (pos >= s.length() || !isDigit(s.charAt(pos))) {
                    throw error("Invalid exponent in JSON number");
                }
                while (pos < s.length() && isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
        }

        private void skipWhitespace() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                // RFC 8259 Section 2 defines JSON whitespace strictly as 0x20, 0x09, 0x0A, 0x0D
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private void expectChar(char expected) {
            if (pos >= s.length() || s.charAt(pos) != expected) {
                String actual = pos >= s.length() ? "EOF" : ("'" + s.charAt(pos) + "'");
                throw error("Expected '" + expected + "', got " + actual);
            }
            pos++;
        }

        private boolean tryConsumeChar(char expected) {
            if (pos < s.length() && s.charAt(pos) == expected) {
                pos++;
                return true;
            }
            return false;
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }

        private IllegalArgumentException error(String message) {
            return new IllegalArgumentException(message + " at offset " + pos);
        }
    }
}
