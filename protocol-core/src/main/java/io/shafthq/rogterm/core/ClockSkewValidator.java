package io.shafthq.rogterm.core;

import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Overflow-safe timestamp clock-skew validator and bounded atomic anti-replay nonce cache
 * defeating {@code Long.MIN_VALUE} subtraction wraparound and memory-exhaustion floods (RETRO-CARBON-04).
 */
public final class ClockSkewValidator {

    private ClockSkewValidator() {
    }

    public static boolean isWithinWindow(
            long nowMs,
            long timestampMs,
            long maxPastSkewMs,
            long maxFutureSkewMs
    ) {
        if (maxPastSkewMs < 0L || maxFutureSkewMs < 0L) {
            throw new IllegalArgumentException(
                    "Clock skew bounds must be >= 0 (past=" + maxPastSkewMs + ", future=" + maxFutureSkewMs + ")");
        }
        long earliest = (nowMs >= Long.MIN_VALUE + maxPastSkewMs) ? (nowMs - maxPastSkewMs) : Long.MIN_VALUE;
        long latest = (nowMs <= Long.MAX_VALUE - maxFutureSkewMs) ? (nowMs + maxFutureSkewMs) : Long.MAX_VALUE;
        return timestampMs >= earliest && timestampMs <= latest;
    }

    public static boolean isWithinSymmetricWindow(long nowMs, long timestampMs, long windowMs) {
        return isWithinWindow(nowMs, timestampMs, windowMs, windowMs);
    }

    public static final class NonceReplayCache {

        public enum Verdict {
            ACCEPTED,
            REPLAYED,
            CACHE_FULL,
            INVALID_NONCE
        }

        private static final int MAX_ALLOWED_HEX_CHARS = 512;

        private final int maxTrackedNonces;
        private final long replayWindowMs;
        private final ConcurrentHashMap<String, Long> noncesWithExpiry;
        private final AtomicInteger liveCount = new AtomicInteger(0);

        public NonceReplayCache(int maxTrackedNonces, long replayWindowMs) {
            if (maxTrackedNonces <= 0) {
                throw new IllegalArgumentException("maxTrackedNonces must be > 0, got " + maxTrackedNonces);
            }
            if (replayWindowMs <= 0L) {
                throw new IllegalArgumentException("replayWindowMs must be > 0, got " + replayWindowMs);
            }
            this.maxTrackedNonces = maxTrackedNonces;
            this.replayWindowMs = replayWindowMs;
            this.noncesWithExpiry = new ConcurrentHashMap<>(Math.min(maxTrackedNonces, 256));
        }

        public Verdict recordIfFresh(String nonceHex, long nowMs, int minHexChars) {
            int requiredMin = Math.max(1, minHexChars);
            if (nonceHex == null) {
                return Verdict.INVALID_NONCE;
            }
            String trimmed = nonceHex.trim();
            int len = trimmed.length();
            if (len < requiredMin || len > MAX_ALLOWED_HEX_CHARS || !isValidAsciiHex(trimmed)) {
                return Verdict.INVALID_NONCE;
            }
            String normalizedKey = trimmed.toLowerCase(Locale.ROOT);
            long expiresAtMs = (nowMs <= Long.MAX_VALUE - replayWindowMs)
                    ? (nowMs + replayWindowMs)
                    : Long.MAX_VALUE;

            if (liveCount.get() >= maxTrackedNonces) {
                pruneExpired(nowMs);
            }

            Verdict firstTry = tryAtomicRecord(normalizedKey, nowMs, expiresAtMs);
            if (firstTry == Verdict.CACHE_FULL) {
                pruneExpired(nowMs);
                return tryAtomicRecord(normalizedKey, nowMs, expiresAtMs);
            }
            return firstTry;
        }

        private Verdict tryAtomicRecord(String normalizedKey, long nowMs, long expiresAtMs) {
            Verdict[] outcome = new Verdict[1];
            noncesWithExpiry.compute(normalizedKey, (k, existingExpiry) -> {
                if (existingExpiry != null) {
                    if (existingExpiry > nowMs) {
                        outcome[0] = Verdict.REPLAYED;
                        return existingExpiry;
                    }
                    outcome[0] = Verdict.ACCEPTED;
                    return expiresAtMs;
                }
                while (true) {
                    int current = liveCount.get();
                    if (current >= maxTrackedNonces) {
                        outcome[0] = Verdict.CACHE_FULL;
                        return null;
                    }
                    if (liveCount.compareAndSet(current, current + 1)) {
                        outcome[0] = Verdict.ACCEPTED;
                        return expiresAtMs;
                    }
                }
            });
            return outcome[0];
        }

        private void pruneExpired(long nowMs) {
            for (Map.Entry<String, Long> entry : noncesWithExpiry.entrySet()) {
                Long expiry = entry.getValue();
                if (expiry != null && expiry <= nowMs) {
                    if (noncesWithExpiry.remove(entry.getKey(), expiry)) {
                        liveCount.decrementAndGet();
                    }
                }
            }
        }

        public int size() {
            return liveCount.get();
        }

        public void clear() {
            for (Map.Entry<String, Long> entry : noncesWithExpiry.entrySet()) {
                if (noncesWithExpiry.remove(entry.getKey(), entry.getValue())) {
                    liveCount.decrementAndGet();
                }
            }
        }

        private static boolean isValidAsciiHex(String s) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                boolean ok = (c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F');
                if (!ok) {
                    return false;
                }
            }
            return true;
        }
    }
}
