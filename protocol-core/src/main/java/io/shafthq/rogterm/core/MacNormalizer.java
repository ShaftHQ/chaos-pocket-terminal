package io.shafthq.rogterm.core;

import java.util.Locale;

/**
 * Validates and normalizes IEEE 802 48-bit MAC addresses while rejecting
 * broadcast, all-zero, and Android privacy-placeholder addresses.
 */
public final class MacNormalizer {

    public static final String ZERO_MAC = "00:00:00:00:00:00";
    public static final String BROADCAST_MAC = "ff:ff:ff:ff:ff:ff";
    public static final String ANDROID_DUMMY_MAC = "02:00:00:00:00:00";

    private MacNormalizer() {
    }

    public static String normalizeMac(String rawMac) {
        if (rawMac == null) {
            throw new IllegalArgumentException("MAC address must not be null");
        }
        String trimmed = rawMac.trim();
        if (trimmed.length() != 17) {
            throw new IllegalArgumentException("Malformed MAC address length: expected 17 chars, got " + trimmed.length());
        }
        char separator = trimmed.charAt(2);
        if (separator != ':' && separator != '-') {
            throw new IllegalArgumentException("Invalid MAC separator '" + separator + "'; expected ':' or '-'");
        }
        char[] out = new char[17];
        for (int i = 0; i < 17; i++) {
            if (i % 3 == 2) {
                if (trimmed.charAt(i) != separator) {
                    throw new IllegalArgumentException("Inconsistent or misplaced MAC separator at index " + i);
                }
                out[i] = ':';
            } else {
                char c = trimmed.charAt(i);
                if (!isAsciiHexDigit(c)) {
                    throw new IllegalArgumentException("Invalid hex digit '" + c + "' in MAC address at index " + i);
                }
                out[i] = toAsciiLowerHex(c);
            }
        }
        String normalized = new String(out).toLowerCase(Locale.ROOT);
        rejectReserved(normalized);
        return normalized;
    }

    public static String normalize(String rawMac) {
        if (rawMac == null) {
            throw new IllegalArgumentException("MAC address must not be null");
        }
        String trimmed = rawMac.trim();
        if (trimmed.length() == 17) {
            return normalizeMac(trimmed);
        }
        String hexOnly = trimmed.toLowerCase(Locale.ROOT).replace(":", "").replace("-", "");
        if (hexOnly.length() != 12) {
            throw new IllegalArgumentException("Invalid MAC address length: " + rawMac);
        }
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 12; i += 2) {
            char hi = hexOnly.charAt(i);
            char lo = hexOnly.charAt(i + 1);
            if (!isAsciiHexDigit(hi) || !isAsciiHexDigit(lo)) {
                throw new IllegalArgumentException("Invalid hex character in MAC address: " + rawMac);
            }
            if (i > 0) {
                sb.append(':');
            }
            sb.append(hi).append(lo);
        }
        String normalized = sb.toString();
        rejectReserved(normalized);
        return normalized;
    }

    public static String normalizeBytes(byte[] macBytes) {
        if (macBytes == null || macBytes.length != 6) {
            throw new IllegalArgumentException("MAC byte array must be 6 bytes");
        }
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) {
                sb.append(':');
            }
            int b = macBytes[i] & 0xFF;
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        String normalized = sb.toString();
        rejectReserved(normalized);
        return normalized;
    }

    public static boolean isZeroOrBroadcast(String candidate) {
        if (candidate == null) {
            return true;
        }
        String hex = candidate.trim().toLowerCase(Locale.ROOT).replace("-", ":");
        return ZERO_MAC.equals(hex) || BROADCAST_MAC.equals(hex) || ANDROID_DUMMY_MAC.equals(hex);
    }

    private static void rejectReserved(String normalized) {
        if (ZERO_MAC.equals(normalized)) {
            throw new IllegalArgumentException("All-zero MAC address is rejected: " + normalized);
        }
        if (BROADCAST_MAC.equals(normalized)) {
            throw new IllegalArgumentException("Broadcast MAC address is rejected: " + normalized);
        }
        if (ANDROID_DUMMY_MAC.equals(normalized)) {
            throw new IllegalArgumentException("Android dummy placeholder MAC address is rejected: " + normalized);
        }
    }

    private static boolean isAsciiHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static char toAsciiLowerHex(char c) {
        return (c >= 'A' && c <= 'F') ? (char) (c + ('a' - 'A')) : c;
    }
}
