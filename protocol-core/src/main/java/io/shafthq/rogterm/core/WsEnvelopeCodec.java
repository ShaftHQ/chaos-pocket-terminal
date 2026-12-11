package io.shafthq.rogterm.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Zero-dependency RFC 8259 JSON encoder/decoder for {@link WsEnvelope} supporting both
 * server and Android WebSocket fields seamlessly.
 */
public final class WsEnvelopeCodec {

    public static final int MAX_JSON_DEPTH = 32;

    private WsEnvelopeCodec() {
    }

    public static String encode(WsEnvelope frame) {
        Objects.requireNonNull(frame, "frame must not be null");
        StringBuilder sb = new StringBuilder(256);
        sb.append('{');
        boolean first = true;
        first = appendStr(sb, first, "type", frame.type());
        first = appendStr(sb, first, "requestId", frame.requestId());
        first = appendStr(sb, first, "idToken", frame.idToken());
        first = appendStr(sb, first, "deviceSeal", frame.deviceSeal());
        first = appendStr(sb, first, "clientAndroidIdHash", frame.clientAndroidIdHash());
        first = appendStr(sb, first, "clientDeviceSealHash", frame.clientDeviceSealHash());
        first = appendLong(sb, first, "timestampMs", frame.timestampMs());
        first = appendStr(sb, first, "nonceHex", frame.nonceHex());
        first = appendStr(sb, first, "transcriptHmacHex", frame.transcriptHmacHex());
        first = appendStr(sb, first, "serverNonceHex", frame.serverNonceHex());
        first = appendStr(sb, first, "rogMacProofHmacHex", frame.rogMacProofHmacHex());
        first = appendStr(sb, first, "sessionId", frame.sessionId());
        first = appendStr(sb, first, "createdSessionId", frame.createdSessionId());
        first = appendStr(sb, first, "title", frame.title());
        first = appendStr(sb, first, "cwd", frame.cwd());
        first = appendInt(sb, first, "cols", frame.cols());
        first = appendInt(sb, first, "rows", frame.rows());
        first = appendStr(sb, first, "shell", frame.shell());
        first = appendStr(sb, first, "backend", frame.backend());
        first = appendBool(sb, first, "headed", frame.headed());
        first = appendStr(sb, first, "signal", frame.signal());
        first = appendBool(sb, first, "force", frame.force());
        first = appendStr(sb, first, "dataBase64", frame.dataBase64());
        first = appendStr(sb, first, "data", frame.data());
        first = appendBool(sb, first, "isReplay", frame.isReplay());
        first = appendBool(sb, first, "partialReplay", frame.partialReplay());
        first = appendBool(sb, first, "replayComplete", frame.replayComplete());
        first = appendInt(sb, first, "exitCode", frame.exitCode());
        first = appendBool(sb, first, "quiet", frame.quiet());
        if (frame.hasExplicitWatchedSessionIds()
                || (frame.watchedSessionIds() != null && !frame.watchedSessionIds().isEmpty())) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"watchedSessionIds\":[");
            List<String> wids = frame.watchedSessionIds();
            if (wids != null) {
                for (int i = 0; i < wids.size(); i++) {
                    if (i > 0) sb.append(',');
                    WireCodec.appendJsonString(sb, wids.get(i));
                }
            }
            sb.append(']');
        }
        first = appendStr(sb, first, "alertKind", frame.alertKind());
        first = appendLong(sb, first, "alertSeq", frame.alertSeq());
        first = appendStr(sb, first, "activityState", frame.activityState());
        first = appendStr(sb, first, "activeCommand", frame.activeCommand());
        if (frame.sessions() != null && (!frame.sessions().isEmpty()
                || WsEnvelope.TYPE_SESSION_LIST.equals(frame.type())
                || WsEnvelope.TYPE_AUTH_OK.equals(frame.type()))) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"sessions\":[");
            boolean wroteSession = false;
            for (int i = 0; i < frame.sessions().size(); i++) {
                SessionSummary s = frame.sessions().get(i);
                if (s == null) {
                    continue;
                }
                if (wroteSession) sb.append(',');
                wroteSession = true;
                sb.append('{');
                boolean sf = true;
                sf = appendStr(sb, sf, "sessionId", s.sessionId());
                sf = appendStr(sb, sf, "id", s.sessionId());
                sf = appendStr(sb, sf, "title", s.title());
                sf = appendStr(sb, sf, "cwd", s.cwd());
                sf = appendInt(sb, sf, "cols", s.cols());
                sf = appendInt(sb, sf, "rows", s.rows());
                sf = appendStr(sb, sf, "backend", s.backend());
                sf = appendBool(sb, sf, "alive", s.alive());
                sf = appendBool(sb, sf, "running", s.alive());
                sf = appendInt(sb, sf, "exitCode", s.exitCode());
                sf = appendStr(sb, sf, "lastLine", s.lastLine());
                sf = appendLong(sb, sf, "createdEpochMillis", s.createdEpochMillis());
                sf = appendStr(sb, sf, "activityState", s.activityState());
                appendStr(sb, sf, "activeCommand", s.activeCommand());
                sb.append('}');
            }
            sb.append(']');
        }
        first = appendStr(sb, first, "code", frame.code());
        appendStr(sb, first, "message", frame.message());
        sb.append('}');
        return sb.toString();
    }

    public static WsEnvelope decode(String json) {
        Objects.requireNonNull(json, "json must not be null");
        Object root = new MiniJsonParser(json).parseRoot();
        if (!(root instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("Expected JSON object for WsEnvelope");
        }
        String type = reqString(map, "type");
        String requestId = optString(map, "requestId");
        String idToken = optString(map, "idToken");
        String deviceSeal = optString(map, "deviceSeal");
        String clientAndroidIdHash = optString(map, "clientAndroidIdHash");
        String clientDeviceSealHash = optString(map, "clientDeviceSealHash");
        Long timestampMs = optLong(map, "timestampMs");
        String nonceHex = optString(map, "nonceHex");
        String transcriptHmacHex = optString(map, "transcriptHmacHex");
        String serverNonceHex = optString(map, "serverNonceHex");
        String rogMacProofHmacHex = optString(map, "rogMacProofHmacHex");
        String sessionId = optString(map, "sessionId");
        String createdSessionId = optString(map, "createdSessionId");
        String title = optString(map, "title");
        String cwd = optString(map, "cwd");
        Integer cols = optInt(map, "cols");
        Integer rows = optInt(map, "rows");
        String shell = optString(map, "shell");
        String backend = optString(map, "backend");
        Boolean headed = optBool(map, "headed");
        String signal = optString(map, "signal");
        Boolean force = optBool(map, "force");
        String dataBase64 = optString(map, "dataBase64");
        String data = optString(map, "data");
        Boolean isReplay = optBool(map, "isReplay");
        Boolean partialReplay = optBool(map, "partialReplay");
        Boolean replayComplete = optBool(map, "replayComplete");
        Integer exitCode = optInt(map, "exitCode");
        String code = optString(map, "code");
        String message = optString(map, "message");
        Boolean quiet = optBool(map, "quiet");
        List<String> watchedSessionIds = null;
        if (map.containsKey("watchedSessionIds") && map.get("watchedSessionIds") != null) {
            Object rawWatched = map.get("watchedSessionIds");
            if (!(rawWatched instanceof List<?> wList)) {
                throw new IllegalArgumentException("watchedSessionIds must be a JSON array");
            }
            watchedSessionIds = new ArrayList<>(wList.size());
            for (Object item : wList) {
                if (item instanceof String ws && !ws.trim().isEmpty()) {
                    watchedSessionIds.add(ws.trim());
                }
            }
        } else if (WsEnvelope.TYPE_WATCH_MODE_SET.equals(type) && data != null && !data.isBlank()) {
            watchedSessionIds = new ArrayList<>();
            for (String tok : data.split(",")) {
                if (!tok.trim().isEmpty()) {
                    watchedSessionIds.add(tok.trim());
                }
            }
        }
        String alertKind = optString(map, "alertKind");
        if (alertKind == null && WsEnvelope.TYPE_SESSION_ALERT.equals(type)) {
            alertKind = code;
        }
        Long alertSeq = optLong(map, "alertSeq");
        String activityState = optString(map, "activityState");
        String activeCommand = optString(map, "activeCommand");

        List<SessionSummary> sessions = new ArrayList<>();
        Object rawSessions = map.get("sessions");
        if (rawSessions instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> sm) {
                    String sid = optString(sm, "sessionId");
                    if (sid == null || sid.isEmpty()) {
                        sid = reqString(sm, "id");
                    }
                    Boolean alive = optBool(sm, "alive");
                    if (alive == null) {
                        alive = optBool(sm, "running");
                    }
                    sessions.add(new SessionSummary(
                            sid,
                            optString(sm, "title"),
                            optString(sm, "cwd"),
                            optIntOrDefault(sm, "cols", 80),
                            optIntOrDefault(sm, "rows", 24),
                            optString(sm, "backend"),
                            Boolean.TRUE.equals(alive),
                            optIntOrDefault(sm, "exitCode", 0),
                            optString(sm, "lastLine"),
                            optLongOrDefault(sm, "createdEpochMillis", 0L),
                            optString(sm, "activityState"),
                            optString(sm, "activeCommand")));
                }
            }
        }
        return new WsEnvelope(
                type, requestId, idToken, deviceSeal, clientAndroidIdHash, clientDeviceSealHash,
                timestampMs, nonceHex, transcriptHmacHex, serverNonceHex, rogMacProofHmacHex,
                sessionId, createdSessionId, title, cwd, cols, rows, shell, backend, headed, signal, force,
                dataBase64, data, isReplay, partialReplay, replayComplete, exitCode, sessions, code, message,
                quiet, watchedSessionIds, alertKind, alertSeq, activityState, activeCommand);
    }

    private static String reqString(Map<?, ?> map, String key) {
        String v = optString(map, key);
        if (v == null || v.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing required string field: " + key);
        }
        return v;
    }

    private static String optString(Map<?, ?> map, String key) {
        Object v = map.get(key);
        return (v instanceof String s) ? s : null;
    }

    private static Integer optInt(Map<?, ?> map, String key) {
        Object v = map.get(key);
        if (v == null) {
            return null;
        }
        if (!(v instanceof Number n)) {
            throw new IllegalArgumentException("Expected numeric field for " + key);
        }
        if (n instanceof Double || n instanceof Float) {
            double d = n.doubleValue();
            if (!Double.isFinite(d) || d < Integer.MIN_VALUE || d > Integer.MAX_VALUE || d != Math.rint(d)) {
                throw new IllegalArgumentException("Out-of-range or fractional 32-bit integer field " + key + ": " + d);
            }
            return (int) d;
        }
        long lv = n.longValue();
        if (lv < Integer.MIN_VALUE || lv > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Out-of-range 32-bit integer field " + key + ": " + lv);
        }
        return (int) lv;
    }

    private static int optIntOrDefault(Map<?, ?> map, String key, int fallback) {
        Integer v = optInt(map, key);
        return v != null ? v : fallback;
    }

    private static Long optLong(Map<?, ?> map, String key) {
        Object v = map.get(key);
        return (v instanceof Number n) ? n.longValue() : null;
    }

    private static long optLongOrDefault(Map<?, ?> map, String key, long fallback) {
        Long v = optLong(map, key);
        return v != null ? v : fallback;
    }

    private static Boolean optBool(Map<?, ?> map, String key) {
        Object v = map.get(key);
        return (v instanceof Boolean b) ? b : null;
    }

    private static boolean appendStr(StringBuilder sb, boolean first, String key, String value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        WireCodec.appendJsonString(sb, key);
        sb.append(':');
        WireCodec.appendJsonString(sb, value);
        return false;
    }

    private static boolean appendInt(StringBuilder sb, boolean first, String key, Integer value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        WireCodec.appendJsonString(sb, key);
        sb.append(':').append(value.intValue());
        return false;
    }

    private static boolean appendLong(StringBuilder sb, boolean first, String key, Long value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        WireCodec.appendJsonString(sb, key);
        sb.append(':').append(value.longValue());
        return false;
    }

    private static boolean appendBool(StringBuilder sb, boolean first, String key, Boolean value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        WireCodec.appendJsonString(sb, key);
        sb.append(':').append(value.booleanValue());
        return false;
    }

    private static final class MiniJsonParser {
        private final String s;
        private int pos;
        private int depth;

        private MiniJsonParser(String s) {
            this.s = s;
        }

        Object parseRoot() {
            skipWs();
            Object v = parseValue();
            skipWs();
            if (pos != s.length()) {
                throw new IllegalArgumentException("Trailing characters in JSON at pos " + pos);
            }
            return v;
        }

        private Object parseValue() {
            skipWs();
            if (pos >= s.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = s.charAt(pos);
            return switch (c) {
                case '{' -> parseObject();
                case '[' -> parseArray();
                case '"' -> parseString();
                case 't', 'f' -> parseBoolean();
                case 'n' -> parseNull();
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseNumber();
                    }
                    throw new IllegalArgumentException("Unexpected char '" + c + "' at pos " + pos);
                }
            };
        }

        private void enterContainer() {
            depth++;
            if (depth > MAX_JSON_DEPTH) {
                throw new IllegalArgumentException("JSON nesting depth exceeds maximum " + MAX_JSON_DEPTH);
            }
        }

        private void exitContainer() {
            depth--;
        }

        private Map<String, Object> parseObject() {
            enterContainer();
            try {
                pos++; // '{'
                Map<String, Object> map = new LinkedHashMap<>();
                skipWs();
                if (pos < s.length() && s.charAt(pos) == '}') {
                    pos++;
                    return map;
                }
                while (true) {
                    skipWs();
                    if (pos >= s.length() || s.charAt(pos) != '"') {
                        throw new IllegalArgumentException("Expected object key at pos " + pos);
                    }
                    String key = parseString();
                    skipWs();
                    if (pos >= s.length() || s.charAt(pos) != ':') {
                        throw new IllegalArgumentException("Expected ':' at pos " + pos);
                    }
                    pos++;
                    Object val = parseValue();
                    map.put(key, val);
                    skipWs();
                    if (pos >= s.length()) {
                        throw new IllegalArgumentException("Unterminated object");
                    }
                    char c = s.charAt(pos++);
                    if (c == '}') {
                        return map;
                    }
                    if (c != ',') {
                        throw new IllegalArgumentException("Expected ',' or '}' at pos " + (pos - 1));
                    }
                }
            } finally {
                exitContainer();
            }
        }

        private List<Object> parseArray() {
            enterContainer();
            try {
                pos++; // '['
                List<Object> list = new ArrayList<>();
                skipWs();
                if (pos < s.length() && s.charAt(pos) == ']') {
                    pos++;
                    return list;
                }
                while (true) {
                    list.add(parseValue());
                    skipWs();
                    if (pos >= s.length()) {
                        throw new IllegalArgumentException("Unterminated array");
                    }
                    char c = s.charAt(pos++);
                    if (c == ']') {
                        return list;
                    }
                    if (c != ',') {
                        throw new IllegalArgumentException("Expected ',' or ']' at pos " + (pos - 1));
                    }
                }
            } finally {
                exitContainer();
            }
        }

        private static int hexNibble(char h) {
            if (h >= '0' && h <= '9') return h - '0';
            if (h >= 'a' && h <= 'f') return 10 + (h - 'a');
            if (h >= 'A' && h <= 'F') return 10 + (h - 'A');
            throw new IllegalArgumentException("Invalid hex digit in \\uXXXX unicode escape: '" + h + "'");
        }

        private String parseString() {
            pos++; // '"'
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException(
                            "Unescaped control character 0x" + Integer.toHexString(c) + " in JSON string");
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        throw new IllegalArgumentException("Unterminated escape");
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
                            if (pos + 4 > s.length()) {
                                throw new IllegalArgumentException("Invalid unicode escape");
                            }
                            int codeUnit = (hexNibble(s.charAt(pos)) << 12)
                                    | (hexNibble(s.charAt(pos + 1)) << 8)
                                    | (hexNibble(s.charAt(pos + 2)) << 4)
                                    | hexNibble(s.charAt(pos + 3));
                            sb.append((char) codeUnit);
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid escape \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        private Boolean parseBoolean() {
            if (s.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            throw new IllegalArgumentException("Invalid boolean at pos " + pos);
        }

        private Object parseNull() {
            if (s.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw new IllegalArgumentException("Invalid null at pos " + pos);
        }

        private Number parseNumber() {
            int start = pos;
            if (s.charAt(pos) == '-') {
                pos++;
            }
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                pos++;
            }
            boolean isFloat = false;
            if (pos < s.length() && s.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                    pos++;
                }
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            String numStr = s.substring(start, pos);
            return isFloat ? Double.parseDouble(numStr) : Long.parseLong(numStr);
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }
    }

}
