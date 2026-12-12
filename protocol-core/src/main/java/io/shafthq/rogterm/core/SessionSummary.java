package io.shafthq.rogterm.core;

import java.util.Objects;

/**
 * Immutable summary of a live PTY or tmux-attached terminal session on the workstation.
 */
public final class SessionSummary {
    public static final String STATE_IDLE = "IDLE";
    public static final String STATE_WORKING = "WORKING";
    public static final String STATE_NEEDS_INPUT = "NEEDS_INPUT";
    public static final String STATE_TASK_FINISHED = "TASK_FINISHED";

    private final String sessionId;
    private final String title;
    private final String cwd;
    private final int cols;
    private final int rows;
    private final String backend;
    private final boolean alive;
    private final int exitCode;
    private final String lastLine;
    private final long createdEpochMillis;
    private final String activityState;
    private final String activeCommand;
    private final long outputWatermark;
    private final long exitedAtMs;
    private final boolean customTitleLocked;

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            long createdEpochMillis
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, 0, "", createdEpochMillis, STATE_IDLE, "",
                0L, 0L, false);
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, exitCode, lastLine, createdEpochMillis,
                STATE_IDLE, "", 0L, 0L, false);
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis,
            String activityState,
            String activeCommand
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, exitCode, lastLine, createdEpochMillis,
                activityState, activeCommand, 0L, 0L, false);
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis,
            String activityState,
            String activeCommand,
            long outputWatermark,
            long exitedAtMs,
            boolean customTitleLocked
    ) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            throw new IllegalArgumentException("SessionSummary id must not be null or blank");
        }
        this.sessionId = sessionId;
        this.title = title == null ? "" : title;
        this.cwd = cwd == null ? "" : cwd;
        this.cols = cols > 0 ? cols : 80;
        this.rows = rows > 0 ? rows : 24;
        this.backend = (backend == null || backend.isEmpty()) ? "PTY" : backend;
        this.alive = alive;
        this.exitCode = exitCode;
        this.lastLine = lastLine == null ? "" : lastLine;
        this.createdEpochMillis = createdEpochMillis;
        this.activityState = (activityState == null || activityState.trim().isEmpty())
                ? STATE_IDLE
                : activityState.trim();
        this.activeCommand = activeCommand == null ? "" : activeCommand;
        this.outputWatermark = Math.max(0L, outputWatermark);
        this.exitedAtMs = Math.max(0L, exitedAtMs);
        this.customTitleLocked = customTitleLocked;
    }

    public String sessionId() { return sessionId; }
    public String id() { return sessionId; }
    public String title() { return title; }
    public String cwd() { return cwd; }
    public int cols() { return cols; }
    public int rows() { return rows; }
    public String backend() { return backend; }
    public boolean alive() { return alive; }
    public boolean running() { return alive; }
    public int exitCode() { return exitCode; }
    public String lastLine() { return lastLine; }
    public long createdEpochMillis() { return createdEpochMillis; }
    public long startedAtMs() { return createdEpochMillis; }
    public String activityState() { return activityState; }
    public String activeCommand() { return activeCommand; }
    public long outputWatermark() { return outputWatermark; }
    public long exitedAtMs() { return exitedAtMs; }
    public boolean customTitleLocked() { return customTitleLocked; }

    public WireFrame.SessionSummary toWireSessionSummary() {
        return new WireFrame.SessionSummary(
                sessionId, title, cwd, backend, alive, exitCode, lastLine, createdEpochMillis);
    }

    public static SessionSummary fromWireSessionSummary(WireFrame.SessionSummary wire) {
        Objects.requireNonNull(wire, "wire SessionSummary must not be null");
        return new SessionSummary(
                wire.id(),
                wire.title(),
                wire.cwd(),
                80,
                24,
                wire.backend(),
                wire.running(),
                wire.exitCode(),
                wire.lastLine(),
                wire.startedAtMs());
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof SessionSummary that)) return false;
        return cols == that.cols && rows == that.rows && alive == that.alive
                && exitCode == that.exitCode && createdEpochMillis == that.createdEpochMillis
                && outputWatermark == that.outputWatermark
                && exitedAtMs == that.exitedAtMs
                && customTitleLocked == that.customTitleLocked
                && Objects.equals(sessionId, that.sessionId)
                && Objects.equals(title, that.title)
                && Objects.equals(cwd, that.cwd)
                && Objects.equals(backend, that.backend)
                && Objects.equals(lastLine, that.lastLine)
                && Objects.equals(activityState, that.activityState)
                && Objects.equals(activeCommand, that.activeCommand);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                sessionId, title, cwd, cols, rows, backend, alive, exitCode,
                lastLine, createdEpochMillis, activityState, activeCommand,
                outputWatermark, exitedAtMs, customTitleLocked);
    }

    @Override
    public String toString() {
        return "SessionSummary[id=" + sessionId
                + ", title=" + title
                + ", backend=" + backend
                + ", alive=" + alive
                + ", activityState=" + activityState
                + ", activeCommand=" + activeCommand
                + ", outputWatermark=" + outputWatermark
                + ", exitedAtMs=" + exitedAtMs
                + ", customTitleLocked=" + customTitleLocked + "]";
    }
}
