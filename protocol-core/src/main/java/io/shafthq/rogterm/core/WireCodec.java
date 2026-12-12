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
 * and anti-replay monotonic sequence / clock-skew validator delegating parsing to {@link StrictJson}
 * and timestamp window checks to {@link ClockSkewValidator}.
 */
public final class WireCodec {

    public static final int MAX_FRAME_JSON_CHARS = StrictJson.DEFAULT_MAX_INPUT_CHARS;
    private static final int MAX_WIRE_JSON_DEPTH = 18;

    private WireCodec() {
    }

    public static String encodeBinaryBase64(byte[] payload) {
        if (payload == null) {
            throw new IllegalArgumentException("Binary payload must not be null");
        }
        return Base64.getEncoder().encodeToString(payload);
    }

    public static byte[] decodeBinaryBase64(String base64Payload) {
        if (base64Payload == null) {
            throw new IllegalArgumentException("Base64 payload must not be null");
        }
        return Base64.getDecoder().decode(base64Payload);
    }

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

    public static byte[] encodeLineBytes(WireFrame frame) {
        return (encode(frame) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    public static WireFrame decode(String json) {
        Map<String, Object> root = StrictJson.parseObject(json, MAX_FRAME_JSON_CHARS, MAX_WIRE_JSON_DEPTH);
        if (root.isEmpty()) {
            throw new IllegalArgumentException(
                    "Empty WireFrame object; missing required keys 'type', 'seq', 'timestampMs'");
        }
        String type = requireExactString(root, "type");
        if (type.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing or blank required field 'type'");
        }
        long seq = requireExactLong(root, "seq");
        long timestampMs = requireExactLong(root, "timestampMs");
        Map<String, String> fields = decodeNullableFieldsMap(root.get("fields"));
        List<SessionSummary> sessions = decodeNullableSessionsList(root.get("sessions"));
        return new WireFrame(type, seq, timestampMs, fields, sessions, true);
    }

    private static Map<String, String> decodeNullableFieldsMap(Object rawFields) {
        if (rawFields == null) {
            return Collections.emptyMap();
        }
        if (!(rawFields instanceof Map<?, ?> rawMap)) {
            throw new IllegalArgumentException("WireFrame 'fields' must be a JSON object or null");
        }
        if (rawMap.isEmpty()) {
            return Collections.emptyMap();
        }
        if (rawMap.size() == 1) {
            Map.Entry<?, ?> entry = rawMap.entrySet().iterator().next();
            if (!(entry.getKey() instanceof String k) || !(entry.getValue() instanceof String v)) {
                throw new IllegalArgumentException("WireFrame 'fields' entries must be non-null strings");
            }
            return Collections.singletonMap(k, v);
        }
        Map<String, String> out = new LinkedHashMap<>(rawMap.size());
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            if (!(entry.getKey() instanceof String k) || !(entry.getValue() instanceof String v)) {
                throw new IllegalArgumentException("WireFrame 'fields' entries must be non-null strings");
            }
            out.put(k, v);
        }
        return Collections.unmodifiableMap(out);
    }

    private static List<SessionSummary> decodeNullableSessionsList(Object rawSessions) {
        if (rawSessions == null) {
            return Collections.emptyList();
        }
        if (!(rawSessions instanceof List<?> rawList)) {
            throw new IllegalArgumentException("WireFrame 'sessions' must be a JSON array or null");
        }
        if (rawList.isEmpty()) {
            return Collections.emptyList();
        }
        List<SessionSummary> out = new ArrayList<>(rawList.size());
        for (Object elem : rawList) {
            if (!(elem instanceof Map<?, ?> sm) || sm.isEmpty()) {
                throw new IllegalArgumentException("SessionSummary must be a non-empty JSON object");
            }
            String id = requireExactString(sm, "id");
            if (id.trim().isEmpty()) {
                throw new IllegalArgumentException("SessionSummary missing required 'id'");
            }
            String title = nullableString(sm, "title");
            String cwd = nullableString(sm, "cwd");
            String backend = nullableString(sm, "backend");
            boolean running = requireExactBoolean(sm, "running");
            int exitCode = requireExactInt(sm, "exitCode");
            String lastLine = nullableString(sm, "lastLine");
            long startedAtMs = requireExactLong(sm, "startedAtMs");
            out.add(new SessionSummary(id, title, cwd, backend, running, exitCode, lastLine, startedAtMs));
        }
        return Collections.unmodifiableList(out);
    }

    private static String requireExactString(Map<?, ?> map, String key) {
        Object v = map.get(key);
        if (!(v instanceof String s)) {
            throw new IllegalArgumentException("Missing or non-string required field '" + key + "'");
        }
        return s;
    }

    private static String nullableString(Map<?, ?> map, String key) {
        if (!map.containsKey(key) || map.get(key) == null) {
            return "";
        }
        Object v = map.get(key);
        if (!(v instanceof String s)) {
            throw new IllegalArgumentException("Expected string or null for field '" + key + "'");
        }
        return s;
    }

    private static long requireExactLong(Map<?, ?> map, String key) {
        Object v = map.get(key);
        if (!(v instanceof Long l)) {
            throw new IllegalArgumentException("Missing or non-integer required field '" + key + "'");
        }
        return l;
    }

    private static int requireExactInt(Map<?, ?> map, String key) {
        long val = requireExactLong(map, key);
        if (val < Integer.MIN_VALUE || val > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("JSON integer out of 32-bit range for '" + key + "': " + val);
        }
        return (int) val;
    }

    private static boolean requireExactBoolean(Map<?, ?> map, String key) {
        Object v = map.get(key);
        if (!(v instanceof Boolean b)) {
            throw new IllegalArgumentException("Missing or non-boolean required field '" + key + "'");
        }
        return b;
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
        StrictJson.appendEscapedString(sb, value);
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

        public synchronized void validate(WireFrame frame, long nowMs) {
            validate(Direction.CLIENT_TO_SERVER, frame, nowMs);
        }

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
                if (!ClockSkewValidator.isWithinSymmetricWindow(nowMs, ts, maxClockSkewMs)) {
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
}
