package io.shafthq.rogterm.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable wire protocol envelope and session summary DTOs for workstation-to-mobile mTLS multiplexing.
 */
public final class WireFrame {

    public static final String AUTH_HELLO = "AUTH_HELLO";
    public static final String AUTH_OK = "AUTH_OK";
    public static final String AUTH_ERR = "AUTH_ERR";
    public static final String SESSION_LIST = "SESSION_LIST";
    public static final String SESSION_START = "SESSION_START";
    public static final String SESSION_STOP = "SESSION_STOP";
    public static final String SESSION_INPUT = "SESSION_INPUT";
    public static final String SESSION_OUTPUT = "SESSION_OUTPUT";
    public static final String SESSION_RESIZE = "SESSION_RESIZE";
    public static final String SESSION_SIGNAL = "SESSION_SIGNAL";
    public static final String PING = "PING";
    public static final String PONG = "PONG";

    public static final Set<String> ALL_FRAME_TYPES = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            AUTH_HELLO,
            AUTH_OK,
            AUTH_ERR,
            SESSION_LIST,
            SESSION_START,
            SESSION_STOP,
            SESSION_INPUT,
            SESSION_OUTPUT,
            SESSION_RESIZE,
            SESSION_SIGNAL,
            PING,
            PONG
    )));

    private final String type;
    private final long seq;
    private final long timestampMs;
    private final Map<String, String> fields;
    private final List<SessionSummary> sessions;

    public WireFrame(
            String type,
            long seq,
            long timestampMs,
            Map<String, String> fields,
            List<SessionSummary> sessions
    ) {
        if (type == null || type.trim().isEmpty()) {
            throw new IllegalArgumentException("WireFrame type must not be null or blank");
        }
        this.type = type;
        this.seq = seq;
        this.timestampMs = timestampMs;
        if (fields == null || fields.isEmpty()) {
            this.fields = Collections.emptyMap();
        } else if (fields.size() == 1) {
            Map.Entry<String, String> single = fields.entrySet().iterator().next();
            if (single.getKey() == null) {
                throw new IllegalArgumentException("WireFrame fields must not contain null keys");
            }
            if (single.getValue() == null) {
                throw new IllegalArgumentException(
                        "WireFrame fields must not contain null value for key '" + single.getKey() + "'");
            }
            this.fields = Collections.singletonMap(single.getKey(), single.getValue());
        } else {
            Map<String, String> copy = new LinkedHashMap<>(fields.size());
            for (Map.Entry<String, String> entry : fields.entrySet()) {
                if (entry.getKey() == null) {
                    throw new IllegalArgumentException("WireFrame fields must not contain null keys");
                }
                if (entry.getValue() == null) {
                    throw new IllegalArgumentException(
                            "WireFrame fields must not contain null value for key '" + entry.getKey() + "'"
                    );
                }
                copy.put(entry.getKey(), entry.getValue());
            }
            this.fields = Collections.unmodifiableMap(copy);
        }
        if (sessions == null || sessions.isEmpty()) {
            this.sessions = Collections.emptyList();
        } else {
            List<SessionSummary> copy = new ArrayList<>(sessions.size());
            for (SessionSummary summary : sessions) {
                if (summary == null) {
                    throw new IllegalArgumentException("WireFrame sessions list must not contain null elements");
                }
                copy.add(summary);
            }
            this.sessions = Collections.unmodifiableList(copy);
        }
    }

    WireFrame(
            String type,
            long seq,
            long timestampMs,
            Map<String, String> trustedUnmodifiableFields,
            List<SessionSummary> trustedUnmodifiableSessions,
            boolean trustedInternal
    ) {
        if (type == null || type.trim().isEmpty()) {
            throw new IllegalArgumentException("WireFrame type must not be null or blank");
        }
        this.type = type;
        this.seq = seq;
        this.timestampMs = timestampMs;
        this.fields = trustedInternal ? trustedUnmodifiableFields : Collections.emptyMap();
        this.sessions = trustedInternal ? trustedUnmodifiableSessions : Collections.emptyList();
    }

    public String type() { return type; }
    public long seq() { return seq; }
    public long timestampMs() { return timestampMs; }
    public Map<String, String> fields() { return fields; }
    public List<SessionSummary> sessions() { return sessions; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof WireFrame that)) return false;
        return seq == that.seq && timestampMs == that.timestampMs
                && Objects.equals(type, that.type)
                && Objects.equals(fields, that.fields)
                && Objects.equals(sessions, that.sessions);
    }

    @Override
    public int hashCode() {
        return Objects.hash(type, seq, timestampMs, fields, sessions);
    }

    @Override
    public String toString() {
        return "WireFrame[type=" + type + ", seq=" + seq + ", ts=" + timestampMs + "]";
    }

    public static final class SessionSummary {
        private final String id;
        private final String title;
        private final String cwd;
        private final String backend;
        private final boolean running;
        private final int exitCode;
        private final String lastLine;
        private final long startedAtMs;

        public SessionSummary(
                String id,
                String title,
                String cwd,
                String backend,
                boolean running,
                int exitCode,
                String lastLine,
                long startedAtMs
        ) {
            if (id == null || id.trim().isEmpty()) {
                throw new IllegalArgumentException("SessionSummary id must not be null or blank");
            }
            this.id = id;
            this.title = title == null ? "" : title;
            this.cwd = cwd == null ? "" : cwd;
            this.backend = backend == null ? "" : backend;
            this.running = running;
            this.exitCode = exitCode;
            this.lastLine = lastLine == null ? "" : lastLine;
            this.startedAtMs = startedAtMs;
        }

        public String id() { return id; }
        public String title() { return title; }
        public String cwd() { return cwd; }
        public String backend() { return backend; }
        public boolean running() { return running; }
        public int exitCode() { return exitCode; }
        public String lastLine() { return lastLine; }
        public long startedAtMs() { return startedAtMs; }

        public io.shafthq.rogterm.core.SessionSummary toCoreSessionSummary() {
            return io.shafthq.rogterm.core.SessionSummary.fromWireSessionSummary(this);
        }

        public static SessionSummary fromCoreSessionSummary(io.shafthq.rogterm.core.SessionSummary core) {
            Objects.requireNonNull(core, "core SessionSummary must not be null");
            return core.toWireSessionSummary();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof SessionSummary that)) return false;
            return running == that.running && exitCode == that.exitCode
                    && startedAtMs == that.startedAtMs
                    && Objects.equals(id, that.id)
                    && Objects.equals(title, that.title)
                    && Objects.equals(cwd, that.cwd)
                    && Objects.equals(backend, that.backend)
                    && Objects.equals(lastLine, that.lastLine);
        }

        @Override
        public int hashCode() {
            return Objects.hash(id, title, cwd, backend, running, exitCode, lastLine, startedAtMs);
        }
    }

    public static WireFrame ofFields(String type, long seq, long timestampMs, Map<String, String> fields) {
        return new WireFrame(type, seq, timestampMs, fields, Collections.emptyList());
    }

    static WireFrame ofSingleTrustedField(String type, long seq, long timestampMs, String key, String value) {
        return new WireFrame(
                type,
                seq,
                timestampMs,
                Collections.singletonMap(
                        Objects.requireNonNull(key, "field key"),
                        Objects.requireNonNull(value, "field value")),
                Collections.emptyList(),
                true);
    }

    public static WireFrame ofSessions(String type, long seq, long timestampMs, List<SessionSummary> sessions) {
        return new WireFrame(type, seq, timestampMs, Collections.emptyMap(), sessions);
    }
}
