package io.shafthq.rogterm.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical WebSocket JSON envelope exchanged between mobile client and workstation daemon.
 */
public final class WsEnvelope {

    public static final String TYPE_AUTH_HELLO = "AUTH_HELLO";
    public static final String TYPE_AUTH_OK = "AUTH_OK";
    public static final String TYPE_AUTH_ERROR = "AUTH_ERROR";
    public static final String TYPE_AUTH_ERR = "AUTH_ERR";
    public static final String TYPE_SESSION_LIST = "SESSION_LIST";
    public static final String TYPE_SESSION_START = "SESSION_START";
    public static final String TYPE_SESSION_ATTACH = "SESSION_ATTACH";
    public static final String TYPE_SESSION_INPUT = "SESSION_INPUT";
    public static final String TYPE_SESSION_OUTPUT = "SESSION_OUTPUT";
    public static final String TYPE_SESSION_RESIZE = "SESSION_RESIZE";
    public static final String TYPE_SESSION_SIGNAL = "SESSION_SIGNAL";
    public static final String TYPE_SESSION_STOP = "SESSION_STOP";
    public static final String TYPE_SESSION_DETACH = "SESSION_DETACH";
    public static final String TYPE_SESSION_EXITED = "SESSION_EXITED";
    public static final String TYPE_WATCH_MODE_SET = "WATCH_MODE_SET";
    public static final String TYPE_SESSION_ALERT = "SESSION_ALERT";
    public static final String TYPE_PING = "PING";
    public static final String TYPE_PONG = "PONG";
    public static final String TYPE_ERROR = "ERROR";

    public static final String TYPE_SESSION_RENAME = "SESSION_RENAME";
    public static final String TYPE_SERVER_HEALTH_REQUEST = "SERVER_HEALTH_REQUEST";
    public static final String TYPE_SERVER_HEALTH = "SERVER_HEALTH";
    public static final String TYPE_SESSION_STARTED = "SESSION_STARTED";
    public static final String TYPE_SESSION_UPDATED = "SESSION_UPDATED";
    public static final String TYPE_SESSION_ACTIVITY_STATE = "SESSION_ACTIVITY_STATE";
    public static final String TYPE_SESSION_REPLAY_COMPLETE = "SESSION_REPLAY_COMPLETE";

    public static final String ALERT_NEEDS_INPUT = "NEEDS_INPUT";
    public static final String ALERT_TASK_FINISHED = "TASK_FINISHED";
    public static final String ALERT_SESSION_EXITED = "SESSION_EXITED";
    public static final int MAX_SESSION_ALERT_MESSAGE_CHARS = 4096;

    public record ServerHealthSnapshot(
            String daemonVersion,
            long uptimeMs,
            String transportMode,
            int activeClientCount,
            long jvmHeapUsedBytes,
            long jvmHeapMaxBytes,
            int activeSessionsCount,
            int retainedExitedSessionsCount,
            long droppedOutputBytes,
            long evictedChunkCount,
            boolean cloudflaredAlive,
            long lastBeaconPublishAtMs,
            String lastBeaconStatus,
            long oidcJwksCacheAgeSec,
            List<String> recentEvents
    ) {
        public ServerHealthSnapshot {
            daemonVersion = daemonVersion == null ? "" : daemonVersion;
            transportMode = transportMode == null ? "" : transportMode;
            lastBeaconStatus = lastBeaconStatus == null ? "" : lastBeaconStatus;
            if (recentEvents == null || recentEvents.isEmpty()) {
                recentEvents = Collections.emptyList();
            } else {
                List<String> copy = new ArrayList<>(recentEvents.size());
                for (String ev : recentEvents) {
                    if (ev != null) {
                        copy.add(ev);
                    }
                }
                recentEvents = copy.isEmpty() ? Collections.emptyList() : Collections.unmodifiableList(copy);
            }
        }
    }

    private final String type;
    private final String requestId;
    private final String idToken;
    private final String deviceSeal;
    private final String clientAndroidIdHash;
    private final String clientDeviceSealHash;
    private final Long timestampMs;
    private final String nonceHex;
    private final String transcriptHmacHex;
    private final String serverNonceHex;
    private final String rogMacProofHmacHex;
    private final String sessionId;
    private final String createdSessionId;
    private final String title;
    private final String cwd;
    private final Integer cols;
    private final Integer rows;
    private final String shell;
    private final String backend;
    private final Boolean headed;
    private final String signal;
    private final Boolean force;
    private final String dataBase64;
    private final String data;
    private final Boolean isReplay;
    private final Boolean partialReplay;
    private final Boolean replayComplete;
    private final Integer exitCode;
    private final List<SessionSummary> sessions;
    private final String code;
    private final String message;
    private final Boolean quiet;
    private final List<String> watchedSessionIds;
    private final boolean explicitWatchedSessionIds;
    private final String alertKind;
    private final Long alertSeq;
    private final String activityState;
    private final String activeCommand;
    private final Map<String, Long> resumeWatermarks;
    private final Long lastAlertSeq;
    private final Long startOffset;
    private final Long endOffset;
    private final Long serverTimestampMs;
    private final ServerHealthSnapshot serverHealth;

    public WsEnvelope(
            String type,
            String requestId,
            String idToken,
            String deviceSeal,
            String clientAndroidIdHash,
            String clientDeviceSealHash,
            Long timestampMs,
            String nonceHex,
            String transcriptHmacHex,
            String serverNonceHex,
            String rogMacProofHmacHex,
            String sessionId,
            String createdSessionId,
            String title,
            String cwd,
            Integer cols,
            Integer rows,
            String shell,
            String signal,
            Boolean force,
            String dataBase64,
            String data,
            Boolean isReplay,
            List<SessionSummary> sessions,
            String code,
            String message
    ) {
        this(type, requestId, idToken, deviceSeal, clientAndroidIdHash, clientDeviceSealHash,
                timestampMs, nonceHex, transcriptHmacHex, serverNonceHex, rogMacProofHmacHex,
                sessionId, createdSessionId, title, cwd, cols, rows, shell, null, null, signal,
                force, dataBase64, data, isReplay, sessions, code, message);
    }

    public WsEnvelope(
            String type,
            String requestId,
            String idToken,
            String deviceSeal,
            String clientAndroidIdHash,
            String clientDeviceSealHash,
            Long timestampMs,
            String nonceHex,
            String transcriptHmacHex,
            String serverNonceHex,
            String rogMacProofHmacHex,
            String sessionId,
            String createdSessionId,
            String title,
            String cwd,
            Integer cols,
            Integer rows,
            String shell,
            String backend,
            Boolean headed,
            String signal,
            Boolean force,
            String dataBase64,
            String data,
            Boolean isReplay,
            List<SessionSummary> sessions,
            String code,
            String message
    ) {
        this(type, requestId, idToken, deviceSeal, clientAndroidIdHash, clientDeviceSealHash,
                timestampMs, nonceHex, transcriptHmacHex, serverNonceHex, rogMacProofHmacHex,
                sessionId, createdSessionId, title, cwd, cols, rows, shell, backend, headed,
                signal, force, dataBase64, data, isReplay, null, null, sessions, code, message);
    }

    public WsEnvelope(
            String type,
            String requestId,
            String idToken,
            String deviceSeal,
            String clientAndroidIdHash,
            String clientDeviceSealHash,
            Long timestampMs,
            String nonceHex,
            String transcriptHmacHex,
            String serverNonceHex,
            String rogMacProofHmacHex,
            String sessionId,
            String createdSessionId,
            String title,
            String cwd,
            Integer cols,
            Integer rows,
            String shell,
            String backend,
            Boolean headed,
            String signal,
            Boolean force,
            String dataBase64,
            String data,
            Boolean isReplay,
            Boolean replayComplete,
            Integer exitCode,
            List<SessionSummary> sessions,
            String code,
            String message
    ) {
        this(type, requestId, idToken, deviceSeal, clientAndroidIdHash, clientDeviceSealHash,
                timestampMs, nonceHex, transcriptHmacHex, serverNonceHex, rogMacProofHmacHex,
                sessionId, createdSessionId, title, cwd, cols, rows, shell, backend, headed,
                signal, force, dataBase64, data, isReplay, null, replayComplete, exitCode,
                sessions, code, message);
    }

    public WsEnvelope(
            String type,
            String requestId,
            String idToken,
            String deviceSeal,
            String clientAndroidIdHash,
            String clientDeviceSealHash,
            Long timestampMs,
            String nonceHex,
            String transcriptHmacHex,
            String serverNonceHex,
            String rogMacProofHmacHex,
            String sessionId,
            String createdSessionId,
            String title,
            String cwd,
            Integer cols,
            Integer rows,
            String shell,
            String backend,
            Boolean headed,
            String signal,
            Boolean force,
            String dataBase64,
            String data,
            Boolean isReplay,
            Boolean partialReplay,
            Boolean replayComplete,
            Integer exitCode,
            List<SessionSummary> sessions,
            String code,
            String message
    ) {
        this(type, requestId, idToken, deviceSeal, clientAndroidIdHash, clientDeviceSealHash,
                timestampMs, nonceHex, transcriptHmacHex, serverNonceHex, rogMacProofHmacHex,
                sessionId, createdSessionId, title, cwd, cols, rows, shell, backend, headed,
                signal, force, dataBase64, data, isReplay, partialReplay, replayComplete,
                exitCode, sessions, code, message, null, null, null, null, null, null);
    }

    public WsEnvelope(
            String type,
            String requestId,
            String idToken,
            String deviceSeal,
            String clientAndroidIdHash,
            String clientDeviceSealHash,
            Long timestampMs,
            String nonceHex,
            String transcriptHmacHex,
            String serverNonceHex,
            String rogMacProofHmacHex,
            String sessionId,
            String createdSessionId,
            String title,
            String cwd,
            Integer cols,
            Integer rows,
            String shell,
            String backend,
            Boolean headed,
            String signal,
            Boolean force,
            String dataBase64,
            String data,
            Boolean isReplay,
            Boolean partialReplay,
            Boolean replayComplete,
            Integer exitCode,
            List<SessionSummary> sessions,
            String code,
            String message,
            Boolean quiet,
            List<String> watchedSessionIds,
            String alertKind,
            Long alertSeq,
            String activityState,
            String activeCommand
    ) {
        this(
                type, requestId, idToken, deviceSeal, clientAndroidIdHash, clientDeviceSealHash,
                timestampMs, nonceHex, transcriptHmacHex, serverNonceHex, rogMacProofHmacHex,
                sessionId, createdSessionId, title, cwd, cols, rows, shell, backend, headed,
                signal, force, dataBase64, data, isReplay, partialReplay, replayComplete,
                exitCode, sessions, code, message, quiet, watchedSessionIds, watchedSessionIds != null,
                alertKind, alertSeq, activityState, activeCommand,
                null, null, null, null, null, null);
    }

    private WsEnvelope(
            String type,
            String requestId,
            String idToken,
            String deviceSeal,
            String clientAndroidIdHash,
            String clientDeviceSealHash,
            Long timestampMs,
            String nonceHex,
            String transcriptHmacHex,
            String serverNonceHex,
            String rogMacProofHmacHex,
            String sessionId,
            String createdSessionId,
            String title,
            String cwd,
            Integer cols,
            Integer rows,
            String shell,
            String backend,
            Boolean headed,
            String signal,
            Boolean force,
            String dataBase64,
            String data,
            Boolean isReplay,
            Boolean partialReplay,
            Boolean replayComplete,
            Integer exitCode,
            List<SessionSummary> sessions,
            String code,
            String message,
            Boolean quiet,
            List<String> watchedSessionIds,
            boolean explicitWatchedSessionIdsFlag,
            String alertKind,
            Long alertSeq,
            String activityState,
            String activeCommand,
            Map<String, Long> resumeWatermarks,
            Long lastAlertSeq,
            Long startOffset,
            Long endOffset,
            Long serverTimestampMs,
            ServerHealthSnapshot serverHealth
    ) {
        Objects.requireNonNull(type, "type must not be null");
        this.type = type;
        this.requestId = requestId;
        this.idToken = idToken;
        this.deviceSeal = deviceSeal;
        this.clientAndroidIdHash = clientAndroidIdHash;
        this.clientDeviceSealHash = clientDeviceSealHash;
        this.timestampMs = timestampMs;
        this.nonceHex = nonceHex;
        this.transcriptHmacHex = transcriptHmacHex;
        this.serverNonceHex = serverNonceHex;
        this.rogMacProofHmacHex = rogMacProofHmacHex;
        this.sessionId = sessionId;
        this.createdSessionId = createdSessionId;
        this.title = title;
        this.cwd = cwd;
        this.cols = cols;
        this.rows = rows;
        this.shell = shell;
        this.backend = backend;
        this.headed = headed;
        this.signal = signal;
        this.force = force;
        this.dataBase64 = dataBase64;
        this.data = data;
        this.isReplay = isReplay;
        this.partialReplay = partialReplay;
        this.replayComplete = replayComplete;
        this.exitCode = exitCode;
        if (sessions == null || sessions.isEmpty()) {
            this.sessions = Collections.emptyList();
        } else {
            List<SessionSummary> cleanSessions = new ArrayList<>(sessions.size());
            for (SessionSummary s : sessions) {
                if (s != null) {
                    cleanSessions.add(s);
                }
            }
            this.sessions = cleanSessions.isEmpty()
                    ? Collections.emptyList()
                    : Collections.unmodifiableList(cleanSessions);
        }
        this.code = code;
        if (TYPE_SESSION_ALERT.equals(type)
                && message != null
                && message.length() > MAX_SESSION_ALERT_MESSAGE_CHARS) {
            this.message = message.substring(0, MAX_SESSION_ALERT_MESSAGE_CHARS - 1) + "…";
        } else {
            this.message = message;
        }
        this.quiet = quiet;
        this.explicitWatchedSessionIds = explicitWatchedSessionIdsFlag;
        if (watchedSessionIds == null || watchedSessionIds.isEmpty()) {
            this.watchedSessionIds = Collections.emptyList();
        } else {
            List<String> cleaned = new ArrayList<>(watchedSessionIds.size());
            for (String s : watchedSessionIds) {
                if (s != null && !s.trim().isEmpty()) {
                    cleaned.add(s.trim());
                }
            }
            this.watchedSessionIds = cleaned.isEmpty()
                    ? Collections.emptyList()
                    : Collections.unmodifiableList(cleaned);
        }
        this.alertKind = alertKind;
        this.alertSeq = alertSeq;
        this.activityState = activityState;
        this.activeCommand = activeCommand;
        if (resumeWatermarks == null || resumeWatermarks.isEmpty()) {
            this.resumeWatermarks = Collections.emptyMap();
        } else {
            Map<String, Long> copy = new LinkedHashMap<>(resumeWatermarks.size());
            for (Map.Entry<String, Long> entry : resumeWatermarks.entrySet()) {
                String k = entry.getKey();
                Long v = entry.getValue();
                if (k != null && !k.trim().isEmpty() && v != null && v >= 0L) {
                    copy.put(k.trim(), v);
                }
            }
            this.resumeWatermarks = copy.isEmpty()
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(copy);
        }
        this.lastAlertSeq = lastAlertSeq;
        this.startOffset = startOffset;
        this.endOffset = endOffset;
        this.serverTimestampMs = serverTimestampMs;
        this.serverHealth = serverHealth;
    }

    public String type() { return type; }
    public String requestId() { return requestId; }
    public String idToken() { return idToken; }
    public String deviceSeal() { return deviceSeal; }
    public String clientAndroidIdHash() { return clientAndroidIdHash; }
    public String clientDeviceSealHash() { return clientDeviceSealHash; }
    public Long timestampMs() { return timestampMs; }
    public String nonceHex() { return nonceHex; }
    public String transcriptHmacHex() { return transcriptHmacHex; }
    public String serverNonceHex() { return serverNonceHex; }
    public String rogMacProofHmacHex() { return rogMacProofHmacHex; }
    public String sessionId() { return sessionId; }
    public String createdSessionId() { return createdSessionId; }
    public String title() { return title; }
    public String cwd() { return cwd; }
    public Integer cols() { return cols; }
    public Integer rows() { return rows; }
    public String shell() { return shell; }
    public String backend() { return backend; }
    public Boolean headed() { return headed; }
    public String signal() { return signal; }
    public Boolean force() { return force; }
    public String dataBase64() { return dataBase64; }
    public String data() { return data; }
    public Boolean isReplay() { return isReplay; }
    public Boolean partialReplay() { return partialReplay; }
    public boolean isPartialReplay() { return Boolean.TRUE.equals(partialReplay); }
    public Boolean replayComplete() { return replayComplete; }
    public Integer exitCode() { return exitCode; }
    public List<SessionSummary> sessions() { return sessions; }
    public String code() { return code; }
    public String message() { return message; }
    public Boolean quiet() { return quiet; }
    public boolean isQuiet() { return Boolean.TRUE.equals(quiet); }
    public List<String> watchedSessionIds() { return watchedSessionIds; }
    public boolean hasExplicitWatchedSessionIds() { return explicitWatchedSessionIds; }
    public String alertKind() { return alertKind; }
    public Long alertSeq() { return alertSeq; }
    public String activityState() { return activityState; }
    public String activeCommand() { return activeCommand; }
    public Map<String, Long> resumeWatermarks() { return resumeWatermarks; }
    public Long lastAlertSeq() { return lastAlertSeq; }
    public Long startOffset() { return startOffset; }
    public Long endOffset() { return endOffset; }
    public Long serverTimestampMs() { return serverTimestampMs; }
    public ServerHealthSnapshot serverHealth() { return serverHealth; }

    public Long resumeWatermark() {
        if (startOffset != null) {
            return startOffset;
        }
        if (sessionId != null && !resumeWatermarks.isEmpty()) {
            return resumeWatermarks.get(sessionId);
        }
        return null;
    }

    public byte[] decodeDataBytes() {
        if (dataBase64 != null && !dataBase64.isEmpty()) {
            return Base64.getDecoder().decode(dataBase64);
        }
        if (data != null && !data.isEmpty()) {
            return data.getBytes(StandardCharsets.UTF_8);
        }
        return new byte[0];
    }

    public static Builder builder(String type) {
        return new Builder(type);
    }

    public Builder toBuilder() {
        Builder b = new Builder(this.type);
        b.requestId = this.requestId;
        b.idToken = this.idToken;
        b.deviceSeal = this.deviceSeal;
        b.clientAndroidIdHash = this.clientAndroidIdHash;
        b.clientDeviceSealHash = this.clientDeviceSealHash;
        b.timestampMs = this.timestampMs;
        b.nonceHex = this.nonceHex;
        b.transcriptHmacHex = this.transcriptHmacHex;
        b.serverNonceHex = this.serverNonceHex;
        b.rogMacProofHmacHex = this.rogMacProofHmacHex;
        b.sessionId = this.sessionId;
        b.createdSessionId = this.createdSessionId;
        b.title = this.title;
        b.cwd = this.cwd;
        b.cols = this.cols;
        b.rows = this.rows;
        b.shell = this.shell;
        b.backend = this.backend;
        b.headed = this.headed;
        b.signal = this.signal;
        b.force = this.force;
        b.dataBase64 = this.dataBase64;
        b.data = this.data;
        b.isReplay = this.isReplay;
        b.partialReplay = this.partialReplay;
        b.replayComplete = this.replayComplete;
        b.exitCode = this.exitCode;
        b.sessions = this.sessions;
        b.code = this.code;
        b.message = this.message;
        b.quiet = this.quiet;
        b.watchedSessionIds = this.watchedSessionIds;
        b.explicitWatchedSessionIds = this.explicitWatchedSessionIds;
        b.alertKind = this.alertKind;
        b.alertSeq = this.alertSeq;
        b.activityState = this.activityState;
        b.activeCommand = this.activeCommand;
        b.resumeWatermarks = this.resumeWatermarks.isEmpty() ? null : new LinkedHashMap<>(this.resumeWatermarks);
        b.lastAlertSeq = this.lastAlertSeq;
        b.startOffset = this.startOffset;
        b.endOffset = this.endOffset;
        b.serverTimestampMs = this.serverTimestampMs;
        b.serverHealth = this.serverHealth;
        return b;
    }

    public static final class Builder {
        private String type;
        private String requestId;
        private String idToken;
        private String deviceSeal;
        private String clientAndroidIdHash;
        private String clientDeviceSealHash;
        private Long timestampMs;
        private String nonceHex;
        private String transcriptHmacHex;
        private String serverNonceHex;
        private String rogMacProofHmacHex;
        private String sessionId;
        private String createdSessionId;
        private String title;
        private String cwd;
        private Integer cols;
        private Integer rows;
        private String shell;
        private String backend;
        private Boolean headed;
        private String signal;
        private Boolean force;
        private String dataBase64;
        private String data;
        private Boolean isReplay;
        private Boolean partialReplay;
        private Boolean replayComplete;
        private Integer exitCode;
        private List<SessionSummary> sessions;
        private String code;
        private String message;
        private Boolean quiet;
        private List<String> watchedSessionIds;
        private boolean explicitWatchedSessionIds;
        private String alertKind;
        private Long alertSeq;
        private String activityState;
        private String activeCommand;
        private Map<String, Long> resumeWatermarks;
        private Long lastAlertSeq;
        private Long startOffset;
        private Long endOffset;
        private Long serverTimestampMs;
        private ServerHealthSnapshot serverHealth;

        private Builder(String type) {
            this.type = Objects.requireNonNull(type, "type must not be null");
        }

        public Builder type(String type) {
            this.type = Objects.requireNonNull(type, "type must not be null");
            return this;
        }

        public Builder requestId(String requestId) { this.requestId = requestId; return this; }
        public Builder idToken(String idToken) { this.idToken = idToken; return this; }
        public Builder deviceSeal(String deviceSeal) { this.deviceSeal = deviceSeal; return this; }
        public Builder clientAndroidIdHash(String v) { this.clientAndroidIdHash = v; return this; }
        public Builder clientDeviceSealHash(String v) { this.clientDeviceSealHash = v; return this; }
        public Builder timestampMs(Long timestampMs) { this.timestampMs = timestampMs; return this; }
        public Builder nonceHex(String nonceHex) { this.nonceHex = nonceHex; return this; }
        public Builder transcriptHmacHex(String v) { this.transcriptHmacHex = v; return this; }
        public Builder serverNonceHex(String v) { this.serverNonceHex = v; return this; }
        public Builder rogMacProofHmacHex(String v) { this.rogMacProofHmacHex = v; return this; }
        public Builder sessionId(String sessionId) { this.sessionId = sessionId; return this; }
        public Builder createdSessionId(String v) { this.createdSessionId = v; return this; }
        public Builder title(String title) { this.title = title; return this; }
        public Builder cwd(String cwd) { this.cwd = cwd; return this; }
        public Builder cols(Integer cols) { this.cols = cols; return this; }
        public Builder rows(Integer rows) { this.rows = rows; return this; }
        public Builder shell(String shell) { this.shell = shell; return this; }
        public Builder backend(String backend) { this.backend = backend; return this; }
        public Builder headed(Boolean headed) { this.headed = headed; return this; }
        public Builder signal(String signal) { this.signal = signal; return this; }
        public Builder force(Boolean force) { this.force = force; return this; }
        public Builder dataBase64(String dataBase64) { this.dataBase64 = dataBase64; return this; }
        public Builder data(String data) { this.data = data; return this; }

        public Builder rawDataBytes(byte[] rawBytes) {
            this.dataBase64 = rawBytes == null ? null : Base64.getEncoder().encodeToString(rawBytes);
            return this;
        }

        public Builder isReplay(Boolean isReplay) { this.isReplay = isReplay; return this; }
        public Builder partialReplay(Boolean partialReplay) { this.partialReplay = partialReplay; return this; }
        public Builder replayComplete(Boolean replayComplete) { this.replayComplete = replayComplete; return this; }
        public Builder exitCode(Integer exitCode) { this.exitCode = exitCode; return this; }
        public Builder sessions(List<SessionSummary> sessions) { this.sessions = sessions; return this; }
        public Builder code(String code) { this.code = code; return this; }
        public Builder message(String message) { this.message = message; return this; }
        public Builder quiet(Boolean quiet) { this.quiet = quiet; return this; }

        public Builder watchedSessionIds(List<String> watchedSessionIds) {
            this.watchedSessionIds = watchedSessionIds;
            this.explicitWatchedSessionIds = (watchedSessionIds != null);
            return this;
        }

        Builder explicitWatchedSessionIds(boolean explicit) {
            this.explicitWatchedSessionIds = explicit;
            return this;
        }

        public Builder alertKind(String alertKind) { this.alertKind = alertKind; return this; }
        public Builder alertSeq(Long alertSeq) { this.alertSeq = alertSeq; return this; }
        public Builder activityState(String activityState) { this.activityState = activityState; return this; }
        public Builder activeCommand(String activeCommand) { this.activeCommand = activeCommand; return this; }

        public Builder resumeWatermarks(Map<String, Long> resumeWatermarks) {
            this.resumeWatermarks = resumeWatermarks == null ? null : new LinkedHashMap<>(resumeWatermarks);
            return this;
        }

        public Builder putResumeWatermark(String sid, long watermark) {
            if (sid != null && !sid.trim().isEmpty() && watermark >= 0L) {
                if (this.resumeWatermarks == null) {
                    this.resumeWatermarks = new LinkedHashMap<>();
                }
                this.resumeWatermarks.put(sid.trim(), watermark);
            }
            return this;
        }

        public Builder lastAlertSeq(Long lastAlertSeq) { this.lastAlertSeq = lastAlertSeq; return this; }
        public Builder startOffset(Long startOffset) { this.startOffset = startOffset; return this; }
        public Builder endOffset(Long endOffset) { this.endOffset = endOffset; return this; }
        public Builder serverTimestampMs(Long serverTimestampMs) { this.serverTimestampMs = serverTimestampMs; return this; }
        public Builder serverHealth(ServerHealthSnapshot serverHealth) { this.serverHealth = serverHealth; return this; }

        public WsEnvelope build() {
            return new WsEnvelope(
                    type, requestId, idToken, deviceSeal, clientAndroidIdHash, clientDeviceSealHash,
                    timestampMs, nonceHex, transcriptHmacHex, serverNonceHex, rogMacProofHmacHex,
                    sessionId, createdSessionId, title, cwd, cols, rows, shell, backend, headed,
                    signal, force, dataBase64, data, isReplay, partialReplay, replayComplete,
                    exitCode, sessions, code, message, quiet, watchedSessionIds,
                    explicitWatchedSessionIds, alertKind, alertSeq, activityState, activeCommand,
                    resumeWatermarks, lastAlertSeq, startOffset, endOffset, serverTimestampMs, serverHealth);
        }
    }

    public static WsEnvelope authHello(String requestId, String idToken, String deviceSeal) {
        return new WsEnvelope(TYPE_AUTH_HELLO, requestId, idToken, deviceSeal, null, null,
                System.currentTimeMillis(), null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope authHelloWithResume(
            String requestId,
            String idToken,
            String clientAndroidIdHash,
            String clientDeviceSealHash,
            long timestampMs,
            String nonceHex,
            String transcriptHmacHex,
            Map<String, Long> resumeWatermarks,
            Long lastAlertSeq
    ) {
        return builder(TYPE_AUTH_HELLO)
                .requestId(requestId)
                .idToken(idToken)
                .clientAndroidIdHash(clientAndroidIdHash)
                .clientDeviceSealHash(clientDeviceSealHash)
                .timestampMs(timestampMs)
                .nonceHex(nonceHex)
                .transcriptHmacHex(transcriptHmacHex)
                .resumeWatermarks(resumeWatermarks)
                .lastAlertSeq(lastAlertSeq)
                .build();
    }

    public static WsEnvelope authOk(
            String requestId,
            List<SessionSummary> sessions,
            String message,
            String serverNonceHex,
            String rogMacProofHmacHex
    ) {
        return new WsEnvelope(TYPE_AUTH_OK, requestId, null, null, null, null, null, null, null,
                serverNonceHex, rogMacProofHmacHex,
                null, null, null, null, null, null, null, null, null, null, null, null,
                sessions, "OK", message);
    }

    public static WsEnvelope authOk(String requestId, List<SessionSummary> sessions, String message) {
        return authOk(requestId, sessions, message, null, null);
    }

    public static WsEnvelope authOkWithServerTime(
            String requestId,
            List<SessionSummary> sessions,
            String message,
            String serverNonceHex,
            String rogMacProofHmacHex,
            long serverTimestampMs
    ) {
        return builder(TYPE_AUTH_OK)
                .requestId(requestId)
                .sessions(sessions)
                .code("OK")
                .message(message)
                .serverNonceHex(serverNonceHex)
                .rogMacProofHmacHex(rogMacProofHmacHex)
                .serverTimestampMs(serverTimestampMs)
                .build();
    }

    public static WsEnvelope authError(String requestId, String code, String message) {
        return new WsEnvelope(TYPE_AUTH_ERROR, requestId, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                Collections.emptyList(), code, message);
    }

    public static WsEnvelope sessionList(String requestId, List<SessionSummary> sessions) {
        return sessionList(requestId, sessions, null);
    }

    public static WsEnvelope sessionList(String requestId, List<SessionSummary> sessions, String createdSessionId) {
        return new WsEnvelope(TYPE_SESSION_LIST, requestId, null, null, null, null, null, null, null,
                null, null, null, createdSessionId, null, null, null, null, null, null, null, null, null, null,
                sessions, null, null);
    }

    public static WsEnvelope sessionStart(
            String requestId, String title, String cwd, int cols, int rows, String shell) {
        return new WsEnvelope(TYPE_SESSION_START, requestId, null, null, null, null, null, null, null,
                null, null, null, null, title, cwd, cols, rows, shell, null, null, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionAttach(String requestId, String sessionId) {
        return new WsEnvelope(TYPE_SESSION_ATTACH, requestId, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, null, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionAttachWithWatermark(
            String requestId,
            String sessionId,
            Long resumeWatermark
    ) {
        Builder b = builder(TYPE_SESSION_ATTACH)
                .requestId(requestId)
                .sessionId(sessionId);
        if (resumeWatermark != null && resumeWatermark >= 0L) {
            b.startOffset(resumeWatermark);
            if (sessionId != null && !sessionId.trim().isEmpty()) {
                b.putResumeWatermark(sessionId, resumeWatermark);
            }
        }
        return b.build();
    }

    public static WsEnvelope sessionInput(String requestId, String sessionId, byte[] rawBytes) {
        String b64 = Base64.getEncoder().encodeToString(rawBytes);
        return new WsEnvelope(TYPE_SESSION_INPUT, requestId, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, null, b64, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionOutput(String sessionId, byte[] rawBytes, boolean isReplay) {
        return sessionOutput(sessionId, rawBytes, isReplay, false);
    }

    public static WsEnvelope sessionOutput(
            String sessionId, byte[] rawBytes, boolean isReplay, boolean partialReplay) {
        String b64 = Base64.getEncoder().encodeToString(rawBytes);
        return new WsEnvelope(TYPE_SESSION_OUTPUT, null, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, null, null, null,
                b64, null, isReplay, partialReplay, null, null, Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionOutputWatermarked(
            String sessionId,
            byte[] rawBytes,
            boolean isReplay,
            boolean partialReplay,
            long startOffset,
            long endOffset
    ) {
        String b64 = Base64.getEncoder().encodeToString(rawBytes == null ? new byte[0] : rawBytes);
        return builder(TYPE_SESSION_OUTPUT)
                .sessionId(sessionId)
                .dataBase64(b64)
                .isReplay(isReplay)
                .partialReplay(partialReplay)
                .startOffset(startOffset)
                .endOffset(endOffset)
                .build();
    }

    public static WsEnvelope sessionResize(String requestId, String sessionId, int cols, int rows) {
        return new WsEnvelope(TYPE_SESSION_RESIZE, requestId, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, cols, rows, null, null, null, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionSignal(String requestId, String sessionId, String signal) {
        return new WsEnvelope(TYPE_SESSION_SIGNAL, requestId, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, signal, null, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionStop(String requestId, String sessionId, boolean force) {
        return new WsEnvelope(TYPE_SESSION_STOP, requestId, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, force, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope error(String requestId, String code, String message) {
        return new WsEnvelope(TYPE_ERROR, requestId, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                Collections.emptyList(), code, message);
    }

    public static WsEnvelope ping(String requestId) {
        return new WsEnvelope(TYPE_PING, requestId, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope pong(String requestId) {
        return new WsEnvelope(TYPE_PONG, requestId, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                Collections.emptyList(), null, null);
    }

    public static WsEnvelope pongWithServerTime(String requestId, long serverTimestampMs) {
        return builder(TYPE_PONG)
                .requestId(requestId)
                .serverTimestampMs(serverTimestampMs)
                .build();
    }

    public static WsEnvelope sessionReplayComplete(String sessionId) {
        return sessionReplayComplete(sessionId, false);
    }

    public static WsEnvelope sessionReplayComplete(String sessionId, boolean partialReplay) {
        return new WsEnvelope(TYPE_SESSION_OUTPUT, null, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, null, null, null,
                "", null, false, partialReplay, Boolean.TRUE, null, Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionReplayCompleteWatermarked(
            String sessionId,
            boolean partialReplay,
            long endOffset
    ) {
        return builder(TYPE_SESSION_OUTPUT)
                .sessionId(sessionId)
                .dataBase64("")
                .isReplay(false)
                .partialReplay(partialReplay)
                .replayComplete(Boolean.TRUE)
                .endOffset(endOffset)
                .build();
    }

    public static WsEnvelope sessionRename(String requestId, String sessionId, String customTitle) {
        return builder(TYPE_SESSION_RENAME)
                .requestId(requestId)
                .sessionId(sessionId)
                .title(customTitle == null ? "" : customTitle)
                .build();
    }

    public static WsEnvelope serverHealthRequest(String requestId) {
        return builder(TYPE_SERVER_HEALTH_REQUEST)
                .requestId(requestId)
                .build();
    }

    public static WsEnvelope serverHealth(
            String requestId,
            long serverTimestampMs,
            ServerHealthSnapshot health
    ) {
        return builder(TYPE_SERVER_HEALTH)
                .requestId(requestId)
                .serverTimestampMs(serverTimestampMs)
                .serverHealth(health)
                .build();
    }

    public static WsEnvelope sessionDetach(String requestId, String sessionId) {
        return new WsEnvelope(TYPE_SESSION_DETACH, requestId, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, Collections.emptyList(), null, null);
    }

    public static WsEnvelope sessionExited(String sessionId, int exitCode) {
        return new WsEnvelope(TYPE_SESSION_EXITED, null, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, exitCode, Collections.emptyList(), null, null);
    }

    public static WsEnvelope watchModeSet(
            String requestId,
            boolean quiet,
            List<String> watchedSessionIds) {
        return new WsEnvelope(
                TYPE_WATCH_MODE_SET, requestId, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, null, null, Collections.emptyList(), null, null,
                Boolean.valueOf(quiet), watchedSessionIds, null, null, null, null);
    }

    public static WsEnvelope sessionAlert(
            String sessionId,
            String title,
            String alertKind,
            String message,
            long timestampMs,
            long alertSeq,
            String activityState,
            String activeCommand,
            Integer exitCode) {
        String safeSid = (sessionId == null || sessionId.isEmpty()) ? "session" : sessionId;
        String reqId = "alert-" + safeSid + "-" + alertSeq;
        String cappedMessage = (message != null && message.length() > MAX_SESSION_ALERT_MESSAGE_CHARS)
                ? (message.substring(0, MAX_SESSION_ALERT_MESSAGE_CHARS - 1) + "…")
                : message;
        return new WsEnvelope(
                TYPE_SESSION_ALERT, reqId, null, null, null, null, timestampMs, null, null,
                null, null, sessionId, null, title, null, null, null, null, null, null, null, null,
                null, null, null, null, null, exitCode, Collections.emptyList(), null, cappedMessage,
                null, null, alertKind, alertSeq, activityState, activeCommand);
    }
}
