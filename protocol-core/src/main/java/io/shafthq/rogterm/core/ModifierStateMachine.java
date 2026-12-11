package io.shafthq.rogterm.core;

import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Pure-Java 3-state ({@code OFF}, {@code LATCHED}, {@code LOCKED}) independent chained modifier
 * state machine for {@code CTRL}, {@code ALT}, and {@code SHIFT} with deterministic virtual-clock
 * injection.
 */
public final class ModifierStateMachine {
    public static final long DOUBLE_TAP_LOCK_WINDOW_MS = 320L;
    public static final long LONG_PRESS_LOCK_THRESHOLD_MS = 350L;

    public enum Modifier { CTRL, ALT, SHIFT }
    public enum State { OFF, LATCHED, LOCKED }

    public record Chord(boolean ctrl, boolean alt, boolean shift) {
        public static final Chord NONE = new Chord(false, false, false);

        public boolean anyActive() {
            return ctrl || alt || shift;
        }

        public boolean ctrlOrAltActive() {
            return ctrl || alt;
        }

        public int xtermModParam() {
            return 1 + (shift ? 1 : 0) + (alt ? 2 : 0) + (ctrl ? 4 : 0);
        }

        public Chord mergeWithHardware(boolean hwCtrl, boolean hwAlt, boolean hwShift) {
            return new Chord(ctrl || hwCtrl, alt || hwAlt, shift || hwShift);
        }
    }

    public interface Listener {
        void onModifiersChanged(State ctrl, State alt, State shift);
    }

    private final LongSupplier uptimeClockMs;
    private final State[] states = {State.OFF, State.OFF, State.OFF};
    private final long[] latchedAtMs = {Long.MIN_VALUE, Long.MIN_VALUE, Long.MIN_VALUE};
    private final boolean[] hasLatchedTimestamp = {false, false, false};
    private Listener listener;

    public ModifierStateMachine(LongSupplier uptimeClockMs) {
        this.uptimeClockMs =
                (uptimeClockMs != null) ? uptimeClockMs : () -> System.nanoTime() / 1_000_000L;
    }

    public void setListener(Listener listener) {
        this.listener = listener;
    }

    public State stateOf(Modifier mod) {
        Objects.requireNonNull(mod, "mod");
        return states[mod.ordinal()];
    }

    public boolean isActive(Modifier mod) {
        return stateOf(mod) != State.OFF;
    }

    public boolean hasAnyActive() {
        return states[0] != State.OFF || states[1] != State.OFF || states[2] != State.OFF;
    }

    public boolean hasCtrlOrAltActive() {
        return states[Modifier.CTRL.ordinal()] != State.OFF
                || states[Modifier.ALT.ordinal()] != State.OFF;
    }

    public Chord peekChord() {
        boolean c = states[Modifier.CTRL.ordinal()] != State.OFF;
        boolean a = states[Modifier.ALT.ordinal()] != State.OFF;
        boolean s = states[Modifier.SHIFT.ordinal()] != State.OFF;
        if (!c && !a && !s) {
            return Chord.NONE;
        }
        return new Chord(c, a, s);
    }

    public State onTap(Modifier mod) {
        Objects.requireNonNull(mod, "mod");
        int idx = mod.ordinal();
        long now = uptimeClockMs.getAsLong();
        State cur = states[idx];
        State next;
        if (cur == State.OFF) {
            next = State.LATCHED;
            latchedAtMs[idx] = now;
            hasLatchedTimestamp[idx] = true;
        } else if (cur == State.LATCHED) {
            long elapsed = now - latchedAtMs[idx];
            if (hasLatchedTimestamp[idx] && elapsed >= 0L && elapsed <= DOUBLE_TAP_LOCK_WINDOW_MS) {
                next = State.LOCKED;
            } else {
                next = State.OFF;
            }
            latchedAtMs[idx] = Long.MIN_VALUE;
            hasLatchedTimestamp[idx] = false;
        } else {
            next = State.OFF;
            latchedAtMs[idx] = Long.MIN_VALUE;
            hasLatchedTimestamp[idx] = false;
        }
        states[idx] = next;
        if (next != cur) {
            notifyListener();
        }
        return next;
    }

    public State onLongPress(Modifier mod) {
        Objects.requireNonNull(mod, "mod");
        int idx = mod.ordinal();
        State prev = states[idx];
        states[idx] = State.LOCKED;
        latchedAtMs[idx] = Long.MIN_VALUE;
        hasLatchedTimestamp[idx] = false;
        if (prev != State.LOCKED) {
            notifyListener();
        }
        return State.LOCKED;
    }

    public Chord consumeForKeyDispatch() {
        Chord chord = peekChord();
        boolean changed = false;
        for (int i = 0; i < states.length; i++) {
            if (states[i] == State.LATCHED) {
                states[i] = State.OFF;
                latchedAtMs[i] = Long.MIN_VALUE;
                hasLatchedTimestamp[i] = false;
                changed = true;
            }
        }
        if (changed) {
            notifyListener();
        }
        return chord;
    }

    public void clearLatchedOnly() {
        boolean changed = false;
        for (int i = 0; i < states.length; i++) {
            if (states[i] == State.LATCHED) {
                states[i] = State.OFF;
                latchedAtMs[i] = Long.MIN_VALUE;
                hasLatchedTimestamp[i] = false;
                changed = true;
            }
        }
        if (changed) {
            notifyListener();
        }
    }

    public void clearAll() {
        boolean changed = false;
        for (int i = 0; i < states.length; i++) {
            if (states[i] != State.OFF || hasLatchedTimestamp[i]) {
                if (states[i] != State.OFF) {
                    changed = true;
                }
                states[i] = State.OFF;
                latchedAtMs[i] = Long.MIN_VALUE;
                hasLatchedTimestamp[i] = false;
            }
        }
        if (changed) {
            notifyListener();
        }
    }

    public String formatArmedHudLabel() {
        if (!hasAnyActive()) {
            return "";
        }
        StringBuilder sb = new StringBuilder("⚡ ");
        boolean first = true;
        for (Modifier mod : Modifier.values()) {
            State st = states[mod.ordinal()];
            if (st == State.OFF) {
                continue;
            }
            if (!first) {
                sb.append(" + ");
            }
            first = false;
            sb.append(mod.name());
            if (st == State.LATCHED) {
                sb.append("•");
            } else {
                sb.append(" 🔒");
            }
        }
        sb.append(" + …");
        return sb.toString();
    }

    private void notifyListener() {
        Listener l = this.listener;
        if (l != null) {
            l.onModifiersChanged(
                    states[Modifier.CTRL.ordinal()],
                    states[Modifier.ALT.ordinal()],
                    states[Modifier.SHIFT.ordinal()]);
        }
    }
}
