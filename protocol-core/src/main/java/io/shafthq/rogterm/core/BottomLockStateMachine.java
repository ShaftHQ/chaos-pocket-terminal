package io.shafthq.rogterm.core;

import java.util.function.LongSupplier;

/**
 * Deterministic 3-state scroll-to-bottom pin state machine eliminating deferred {@code post()}
 * clobbering, active fling drop-outs, double-{@code paddingTop} overshoot, and invisible unread
 * output jump pills when {@code Auto-Follow} is paused (RETRO-CARBON-05).
 */
public final class BottomLockStateMachine {
    public static final int BOTTOM_LOCK_TOLERANCE_PX = 2;
    public static final long JUMP_GUARD_DURATION_MS = 350L;

    public enum PinState { PINNED_BOTTOM, USER_SCROLLED_UP, PROGRAMMATIC_JUMPING }

    private final LongSupplier uptimeClockMs;
    private PinState pinState = PinState.PINNED_BOTTOM;
    private long jumpEpoch = 0L;
    private long jumpDeadlineMs = 0L;
    private int unreadLines = 0;

    public BottomLockStateMachine(LongSupplier uptimeClockMs) {
        this.uptimeClockMs =
                (uptimeClockMs != null) ? uptimeClockMs : () -> System.nanoTime() / 1_000_000L;
    }

    public PinState state() {
        return pinState;
    }

    public boolean shouldAutoFollow() {
        return pinState != PinState.USER_SCROLLED_UP;
    }

    public long currentEpoch() {
        return jumpEpoch;
    }

    public int unreadLines() {
        return unreadLines;
    }

    public boolean isJumpPillVisible() {
        return pinState == PinState.USER_SCROLLED_UP;
    }

    public String formatJumpPillText() {
        if (unreadLines <= 0) {
            return "↓ End";
        }
        if (unreadLines > 999) {
            return "↓ 999+ new";
        }
        return "↓ " + unreadLines + " new";
    }

    public long beginProgrammaticJump() {
        long epoch = ++jumpEpoch;
        this.pinState = PinState.PROGRAMMATIC_JUMPING;
        this.jumpDeadlineMs = uptimeClockMs.getAsLong() + JUMP_GUARD_DURATION_MS;
        this.unreadLines = 0;
        return epoch;
    }

    public void onUserTouchDragUp() {
        if (this.pinState != PinState.USER_SCROLLED_UP) {
            this.jumpEpoch++;
            this.pinState = PinState.USER_SCROLLED_UP;
            this.unreadLines = 0;
        }
    }

    public void onAutoFollowPausedAwayFromBottom() {
        if (this.pinState != PinState.USER_SCROLLED_UP) {
            this.jumpEpoch++;
            this.pinState = PinState.USER_SCROLLED_UP;
            this.unreadLines = 0;
        }
    }

    public void onScrollObserved(boolean atExactPixelBottom, boolean userScrollOrFlingActive) {
        onScrollObserved(atExactPixelBottom, userScrollOrFlingActive, userScrollOrFlingActive);
    }

    public void onScrollObserved(
            boolean atExactPixelBottom,
            boolean userScrollOrFlingActive,
            boolean activeFingerDown) {
        switch (pinState) {
            case PROGRAMMATIC_JUMPING -> {
                if (activeFingerDown && !atExactPixelBottom) {
                    jumpEpoch++;
                    pinState = PinState.USER_SCROLLED_UP;
                    unreadLines = 0;
                } else if (atExactPixelBottom) {
                    pinState = PinState.PINNED_BOTTOM;
                    unreadLines = 0;
                } else if (uptimeClockMs.getAsLong() >= jumpDeadlineMs) {
                    if (userScrollOrFlingActive) {
                        jumpEpoch++;
                        pinState = PinState.USER_SCROLLED_UP;
                        unreadLines = 0;
                    } else {
                        pinState = PinState.PINNED_BOTTOM;
                        unreadLines = 0;
                    }
                }
            }
            case PINNED_BOTTOM -> {
                if (!atExactPixelBottom && userScrollOrFlingActive) {
                    jumpEpoch++;
                    pinState = PinState.USER_SCROLLED_UP;
                    unreadLines = 0;
                }
            }
            case USER_SCROLLED_UP -> {
                if (atExactPixelBottom) {
                    pinState = PinState.PINNED_BOTTOM;
                    unreadLines = 0;
                }
            }
        }
    }

    public void onPostLayoutClampVerified(boolean atExactPixelBottom) {
        if (pinState == PinState.USER_SCROLLED_UP) {
            if (atExactPixelBottom) {
                pinState = PinState.PINNED_BOTTOM;
                unreadLines = 0;
            }
            return;
        }
        if (pinState == PinState.PROGRAMMATIC_JUMPING) {
            if (atExactPixelBottom || uptimeClockMs.getAsLong() >= jumpDeadlineMs) {
                pinState = PinState.PINNED_BOTTOM;
                unreadLines = 0;
            }
        }
    }

    public void onNewOutputLines(int addedLines) {
        if (addedLines <= 0) {
            return;
        }
        if (pinState == PinState.USER_SCROLLED_UP) {
            long sum = (long) unreadLines + addedLines;
            unreadLines = (sum > Integer.MAX_VALUE) ? Integer.MAX_VALUE : (int) sum;
        }
    }

    public void onNewOutputLines(int addedLines, boolean autoFollowEnabled, boolean atExactPixelBottom) {
        if (addedLines <= 0) {
            return;
        }
        if (!autoFollowEnabled && !atExactPixelBottom && pinState != PinState.USER_SCROLLED_UP) {
            jumpEpoch++;
            pinState = PinState.USER_SCROLLED_UP;
            unreadLines = 0;
        }
        onNewOutputLines(addedLines);
    }

    public static boolean isAtExactPixelBottom(
            int totalCount,
            int firstVisiblePos,
            int childCount,
            int lastChildBottom,
            int viewportBottom) {
        if (totalCount <= 0 || childCount <= 0) {
            return true;
        }
        int lastVisiblePos = firstVisiblePos + childCount - 1;
        if (lastVisiblePos < totalCount - 1) {
            return false;
        }
        return (lastChildBottom - viewportBottom) <= BOTTOM_LOCK_TOLERANCE_PX;
    }

    public static int computeExactRelativeTopOffset(
            int paddingTop, int viewportBottom, int lastChildHeight) {
        return (viewportBottom - paddingTop) - lastChildHeight;
    }
}
