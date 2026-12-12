package io.shafthq.rogterm.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Zero-dependency RFC 8259 JSON encoder/decoder for {@link WsEnvelope} delegating parsing
 * and escaping to {@link StrictJson} while preserving backward-compatible wire omissions.
 */
public final class WsEnvelopeCodec {

    public static final int MAX_JSON_DEPTH = StrictJson.DEFAULT_MAX_DEPTH;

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
                    StrictJson.appendEscapedString(sb, wids.get(i));
                }
            }
            sb.append(']');
        }
        first = appendStr(sb, first, "alertKind", frame.alertKind());
        first = appendLong(sb, first, "alertSeq", frame.alertSeq());
        first = appendStr(sb, first, "activityState", frame.activityState());
        first = appendStr(sb, first, "activeCommand", frame.activeCommand());
        if (frame.resumeWatermarks() != null && !frame.resumeWatermarks().isEmpty()) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"resumeWatermarks\":{");
            boolean firstWm = true;
            for (Map.Entry<String, Long> entry : frame.resumeWatermarks().entrySet()) {
                if (entry.getKey() == null || entry.getValue() == null) {
                    continue;
                }
                if (!firstWm) sb.append(',');
                firstWm = false;
                StrictJson.appendEscapedString(sb, entry.getKey());
                sb.append(':').append(entry.getValue().longValue());
            }
            sb.append('}');
        }
        first = appendLong(sb, first, "lastAlertSeq", frame.lastAlertSeq());
        first = appendLong(sb, first, "startOffset", frame.startOffset());
        first = appendLong(sb, first, "endOffset", frame.endOffset());
        first = appendLong(sb, first, "serverTimestampMs", frame.serverTimestampMs());
        if (frame.serverHealth() != null) {
            if (!first) sb.append(',');
            first = false;
            sb.append("\"serverHealth\":");
            encodeServerHealth(sb, frame.serverHealth());
        }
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
                sf = appendStr(sb, sf, "activeCommand", s.activeCommand());
                if (s.outputWatermark() != 0L) {
                    sf = appendLong(sb, sf, "outputWatermark", s.outputWatermark());
                }
                if (s.exitedAtMs() != 0L) {
                    sf = appendLong(sb, sf, "exitedAtMs", s.exitedAtMs());
                }
                if (s.customTitleLocked()) {
                    appendBool(sb, sf, "customTitleLocked", Boolean.TRUE);
                }
                sb.append('}');
            }
            sb.append(']');
        }
        first = appendStr(sb, first, "code", frame.code());
        appendStr(sb, first, "message", frame.message());
        sb.append('}');
        return sb.toString();
    }

    private static void encodeServerHealth(StringBuilder sb, WsEnvelope.ServerHealthSnapshot h) {
        sb.append('{');
        boolean f = true;
        f = appendStr(sb, f, "daemonVersion", h.daemonVersion());
        f = appendLong(sb, f, "uptimeMs", h.uptimeMs());
        f = appendStr(sb, f, "transportMode", h.transportMode());
        f = appendInt(sb, f, "activeClientCount", h.activeClientCount());
        f = appendLong(sb, f, "jvmHeapUsedBytes", h.jvmHeapUsedBytes());
        f = appendLong(sb, f, "jvmHeapMaxBytes", h.jvmHeapMaxBytes());
        f = appendInt(sb, f, "activeSessionsCount", h.activeSessionsCount());
        f = appendInt(sb, f, "retainedExitedSessionsCount", h.retainedExitedSessionsCount());
        f = appendLong(sb, f, "droppedOutputBytes", h.droppedOutputBytes());
        f = appendLong(sb, f, "evictedChunkCount", h.evictedChunkCount());
        f = appendBool(sb, f, "cloudflaredAlive", h.cloudflaredAlive());
        f = appendLong(sb, f, "lastBeaconPublishAtMs", h.lastBeaconPublishAtMs());
        f = appendStr(sb, f, "lastBeaconStatus", h.lastBeaconStatus());
        f = appendLong(sb, f, "oidcJwksCacheAgeSec", h.oidcJwksCacheAgeSec());
        if (!f) sb.append(',');
        sb.append("\"recentEvents\":[");
        List<String> events = h.recentEvents();
        for (int i = 0; i < events.size(); i++) {
            if (i > 0) sb.append(',');
            StrictJson.appendEscapedString(sb, events.get(i));
        }
        sb.append("]}");
    }

    public static WsEnvelope decode(String json) {
        Objects.requireNonNull(json, "json must not be null");
        Map<String, Object> map = StrictJson.parseObject(json, StrictJson.DEFAULT_MAX_INPUT_CHARS, MAX_JSON_DEPTH);
        String type = StrictJson.reqString(map, "type");
        String requestId = StrictJson.optString(map, "requestId");
        String idToken = StrictJson.optString(map, "idToken");
        String deviceSeal = StrictJson.optString(map, "deviceSeal");
        String clientAndroidIdHash = StrictJson.optString(map, "clientAndroidIdHash");
        String clientDeviceSealHash = StrictJson.optString(map, "clientDeviceSealHash");
        Long timestampMs = StrictJson.optLong(map, "timestampMs");
        String nonceHex = StrictJson.optString(map, "nonceHex");
        String transcriptHmacHex = StrictJson.optString(map, "transcriptHmacHex");
        String serverNonceHex = StrictJson.optString(map, "serverNonceHex");
        String rogMacProofHmacHex = StrictJson.optString(map, "rogMacProofHmacHex");
        String sessionId = StrictJson.optString(map, "sessionId");
        String createdSessionId = StrictJson.optString(map, "createdSessionId");
        String title = StrictJson.optString(map, "title");
        String cwd = StrictJson.optString(map, "cwd");
        Integer cols = StrictJson.optInt(map, "cols");
        Integer rows = StrictJson.optInt(map, "rows");
        String shell = StrictJson.optString(map, "shell");
        String backend = StrictJson.optString(map, "backend");
        Boolean headed = StrictJson.optBool(map, "headed");
        String signal = StrictJson.optString(map, "signal");
        Boolean force = StrictJson.optBool(map, "force");
        String dataBase64 = StrictJson.optString(map, "dataBase64");
        String data = StrictJson.optString(map, "data");
        Boolean isReplay = StrictJson.optBool(map, "isReplay");
        Boolean partialReplay = StrictJson.optBool(map, "partialReplay");
        Boolean replayComplete = StrictJson.optBool(map, "replayComplete");
        Integer exitCode = StrictJson.optInt(map, "exitCode");
        String code = StrictJson.optString(map, "code");
        String message = StrictJson.optString(map, "message");
        Boolean quiet = StrictJson.optBool(map, "quiet");

        List<String> watchedSessionIds = null;
        boolean explicitWatchedSessionIds = false;
        if (map.containsKey("watchedSessionIds") && map.get("watchedSessionIds") != null) {
            Object rawWatched = map.get("watchedSessionIds");
            if (!(rawWatched instanceof List<?> wList)) {
                throw new IllegalArgumentException("watchedSessionIds must be a JSON array");
            }
            explicitWatchedSessionIds = true;
            watchedSessionIds = new ArrayList<>(wList.size());
            for (Object item : wList) {
                if (item instanceof String ws && !ws.trim().isEmpty()) {
                    watchedSessionIds.add(ws.trim());
                }
            }
        } else if (WsEnvelope.TYPE_WATCH_MODE_SET.equals(type) && data != null && !data.isBlank()) {
            explicitWatchedSessionIds = true;
            watchedSessionIds = new ArrayList<>();
            for (String tok : data.split(",")) {
                if (!tok.trim().isEmpty()) {
                    watchedSessionIds.add(tok.trim());
                }
            }
        }

        String alertKind = StrictJson.optString(map, "alertKind");
        if (alertKind == null && WsEnvelope.TYPE_SESSION_ALERT.equals(type)) {
            alertKind = code;
        }
        Long alertSeq = StrictJson.optLong(map, "alertSeq");
        String activityState = StrictJson.optString(map, "activityState");
        String activeCommand = StrictJson.optString(map, "activeCommand");

        Map<String, Long> resumeWatermarks = null;
        Object rawWatermarks = map.get("resumeWatermarks");
        if (rawWatermarks != null) {
            if (!(rawWatermarks instanceof Map<?, ?> wmMap)) {
                throw new IllegalArgumentException("resumeWatermarks must be a JSON object");
            }
            resumeWatermarks = new LinkedHashMap<>(wmMap.size());
            for (Map.Entry<?, ?> entry : wmMap.entrySet()) {
                if (entry.getKey() instanceof String k && !k.trim().isEmpty() && entry.getValue() != null) {
                    if (!(entry.getValue() instanceof Number n)) {
                        throw new IllegalArgumentException("resumeWatermarks value for '" + k + "' must be numeric");
                    }
                    long wv = n.longValue();
                    if (wv >= 0L) {
                        resumeWatermarks.put(k.trim(), wv);
                    }
                }
            }
        }
        Long lastAlertSeq = StrictJson.optLong(map, "lastAlertSeq");
        Long startOffset = StrictJson.optLong(map, "startOffset");
        if (startOffset == null) {
            startOffset = StrictJson.optLong(map, "resumeWatermark");
        }
        Long endOffset = StrictJson.optLong(map, "endOffset");
        Long serverTimestampMs = StrictJson.optLong(map, "serverTimestampMs");

        WsEnvelope.ServerHealthSnapshot serverHealth = null;
        Object rawHealth = map.get("serverHealth");
        if (rawHealth != null) {
            if (!(rawHealth instanceof Map<?, ?> hm)) {
                throw new IllegalArgumentException("serverHealth must be a JSON object");
            }
            List<String> recentEvents = new ArrayList<>();
            List<?> rawEvents = StrictJson.optList(hm, "recentEvents");
            if (rawEvents != null) {
                for (Object ev : rawEvents) {
                    if (ev instanceof String es) {
                        recentEvents.add(es);
                    }
                }
            }
            serverHealth = new WsEnvelope.ServerHealthSnapshot(
                    StrictJson.optString(hm, "daemonVersion"),
                    StrictJson.optLongOrDefault(hm, "uptimeMs", 0L),
                    StrictJson.optString(hm, "transportMode"),
                    StrictJson.optIntOrDefault(hm, "activeClientCount", 0),
                    StrictJson.optLongOrDefault(hm, "jvmHeapUsedBytes", 0L),
                    StrictJson.optLongOrDefault(hm, "jvmHeapMaxBytes", 0L),
                    StrictJson.optIntOrDefault(hm, "activeSessionsCount", 0),
                    StrictJson.optIntOrDefault(hm, "retainedExitedSessionsCount", 0),
                    StrictJson.optLongOrDefault(hm, "droppedOutputBytes", 0L),
                    StrictJson.optLongOrDefault(hm, "evictedChunkCount", 0L),
                    Boolean.TRUE.equals(StrictJson.optBool(hm, "cloudflaredAlive")),
                    StrictJson.optLongOrDefault(hm, "lastBeaconPublishAtMs", 0L),
                    StrictJson.optString(hm, "lastBeaconStatus"),
                    StrictJson.optLongOrDefault(hm, "oidcJwksCacheAgeSec", 0L),
                    recentEvents);
        }

        List<SessionSummary> sessions = new ArrayList<>();
        Object rawSessions = map.get("sessions");
        if (rawSessions instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> sm) {
                    String sid = StrictJson.optString(sm, "sessionId");
                    if (sid == null || sid.isEmpty()) {
                        sid = StrictJson.reqString(sm, "id");
                    }
                    Boolean alive = StrictJson.optBool(sm, "alive");
                    if (alive == null) {
                        alive = StrictJson.optBool(sm, "running");
                    }
                    sessions.add(new SessionSummary(
                            sid,
                            StrictJson.optString(sm, "title"),
                            StrictJson.optString(sm, "cwd"),
                            StrictJson.optIntOrDefault(sm, "cols", 80),
                            StrictJson.optIntOrDefault(sm, "rows", 24),
                            StrictJson.optString(sm, "backend"),
                            Boolean.TRUE.equals(alive),
                            StrictJson.optIntOrDefault(sm, "exitCode", 0),
                            StrictJson.optString(sm, "lastLine"),
                            StrictJson.optLongOrDefault(sm, "createdEpochMillis", 0L),
                            StrictJson.optString(sm, "activityState"),
                            StrictJson.optString(sm, "activeCommand"),
                            StrictJson.optLongOrDefault(sm, "outputWatermark", 0L),
                            StrictJson.optLongOrDefault(sm, "exitedAtMs", 0L),
                            Boolean.TRUE.equals(StrictJson.optBool(sm, "customTitleLocked"))));
                }
            }
        }

        return WsEnvelope.builder(type)
                .requestId(requestId)
                .idToken(idToken)
                .deviceSeal(deviceSeal)
                .clientAndroidIdHash(clientAndroidIdHash)
                .clientDeviceSealHash(clientDeviceSealHash)
                .timestampMs(timestampMs)
                .nonceHex(nonceHex)
                .transcriptHmacHex(transcriptHmacHex)
                .serverNonceHex(serverNonceHex)
                .rogMacProofHmacHex(rogMacProofHmacHex)
                .sessionId(sessionId)
                .createdSessionId(createdSessionId)
                .title(title)
                .cwd(cwd)
                .cols(cols)
                .rows(rows)
                .shell(shell)
                .backend(backend)
                .headed(headed)
                .signal(signal)
                .force(force)
                .dataBase64(dataBase64)
                .data(data)
                .isReplay(isReplay)
                .partialReplay(partialReplay)
                .replayComplete(replayComplete)
                .exitCode(exitCode)
                .sessions(sessions)
                .code(code)
                .message(message)
                .quiet(quiet)
                .watchedSessionIds(watchedSessionIds)
                .explicitWatchedSessionIds(explicitWatchedSessionIds)
                .alertKind(alertKind)
                .alertSeq(alertSeq)
                .activityState(activityState)
                .activeCommand(activeCommand)
                .resumeWatermarks(resumeWatermarks)
                .lastAlertSeq(lastAlertSeq)
                .startOffset(startOffset)
                .endOffset(endOffset)
                .serverTimestampMs(serverTimestampMs)
                .serverHealth(serverHealth)
                .build();
    }

    private static boolean appendStr(StringBuilder sb, boolean first, String key, String value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':');
        StrictJson.appendEscapedString(sb, value);
        return false;
    }

    private static boolean appendInt(StringBuilder sb, boolean first, String key, Integer value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':').append(value.intValue());
        return false;
    }

    private static boolean appendLong(StringBuilder sb, boolean first, String key, Long value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':').append(value.longValue());
        return false;
    }

    private static boolean appendBool(StringBuilder sb, boolean first, String key, Boolean value) {
        if (value == null) return first;
        if (!first) sb.append(',');
        StrictJson.appendEscapedString(sb, key);
        sb.append(':').append(value.booleanValue());
        return false;
    }
}
