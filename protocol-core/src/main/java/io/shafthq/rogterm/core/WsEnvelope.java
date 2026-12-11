package io.shafthq.rogterm.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Canonical WebSocket JSON envelope exchanged between Android MtlsWsClient and ROG MtlsWebSocketServer.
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

    public static final String ALERT_NEEDS_INPUT = "NEEDS_INPUT";
    public static final String ALERT_TASK_FINISHED = "TASK_FINISHED";
    public static final String ALERT_SESSION_EXITED = "SESSION_EXITED";
    public static final int MAX_SESSION_ALERT_MESSAGE_CHARS = 4096;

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
        this.explicitWatchedSessionIds = (watchedSessionIds != null);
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

    public byte[] decodeDataBytes() {
        if (dataBase64 != null && !dataBase64.isEmpty()) {
            return Base64.getDecoder().decode(dataBase64);
        }
        if (data != null && !data.isEmpty()) {
            return data.getBytes(StandardCharsets.UTF_8);
        }
        return new byte[0];
    }

    public static WsEnvelope authHello(String requestId, String idToken, String deviceSeal) {
        return new WsEnvelope(TYPE_AUTH_HELLO, requestId, idToken, deviceSeal, null, null,
                System.currentTimeMillis(), null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null,
                Collections.emptyList(), null, null);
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

    public static WsEnvelope sessionReplayComplete(String sessionId) {
        return sessionReplayComplete(sessionId, false);
    }

    public static WsEnvelope sessionReplayComplete(String sessionId, boolean partialReplay) {
        return new WsEnvelope(TYPE_SESSION_OUTPUT, null, null, null, null, null, null, null, null,
                null, null, sessionId, null, null, null, null, null, null, null, null, null, null,
                "", null, false, partialReplay, Boolean.TRUE, null, Collections.emptyList(), null, null);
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
