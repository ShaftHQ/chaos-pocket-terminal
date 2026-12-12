package io.shafthq.rogterm.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cryptographic lock hash, SHA-256, and HMAC-SHA256 engine using PBKDF2-HMAC-SHA256
 * (210,000-iteration default and floor, configurable up to 2,000,000) and constant-time
 * byte-array comparisons compatible with Java 17 and Android API 29-35 (d8).
 */
public final class LockHashEngine {

    public static final int PBKDF2_ITERATIONS = 210_000;
    public static final int PBKDF2_MIN_ITERATIONS = 210_000;
    public static final int PBKDF2_MAX_ITERATIONS = 2_000_000;
    public static final int PBKDF2_KEY_BITS = 256;
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String HMAC_SHA256_ALGORITHM = "HmacSHA256";
    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

    private LockHashEngine() {
    }

    public sealed interface LockVerdict permits LockVerdict.Verified, LockVerdict.Rejected {
        boolean isVerified();

        final class Verified implements LockVerdict {
            @Override
            public boolean isVerified() {
                return true;
            }

            @Override
            public boolean equals(Object o) {
                return o instanceof Verified;
            }

            @Override
            public int hashCode() {
                return 1;
            }

            @Override
            public String toString() {
                return "Verified[]";
            }
        }

        final class Rejected implements LockVerdict {
            private final String code;

            public Rejected(String code) {
                if (code == null || code.trim().isEmpty()) {
                    throw new IllegalArgumentException("Rejection code must not be null or blank");
                }
                this.code = code;
            }

            public String code() {
                return code;
            }

            @Override
            public boolean isVerified() {
                return false;
            }

            @Override
            public boolean equals(Object o) {
                return (o instanceof Rejected other) && Objects.equals(this.code, other.code);
            }

            @Override
            public int hashCode() {
                return Objects.hashCode(code);
            }

            @Override
            public String toString() {
                return "Rejected[code=" + code + "]";
            }
        }
    }

    public static String computeSaltedHashHex(String saltHex, String canonicalPayload) {
        return computeSaltedHashHex(saltHex, canonicalPayload, PBKDF2_ITERATIONS);
    }

    public static String computeSaltedHashHex(String saltHex, String canonicalPayload, int iterations) {
        validateIterations(iterations);
        byte[] derived = derivePbkdf2Bytes(saltHex, canonicalPayload, iterations);
        try {
            return encodeHexLower(derived);
        } finally {
            Arrays.fill(derived, (byte) 0);
        }
    }

    public static String deriveHashHex(String saltHex, String canonicalPayload) {
        return computeSaltedHashHex(saltHex, canonicalPayload, PBKDF2_ITERATIONS);
    }

    public static String deriveHashHex(byte[] saltBytes, String canonicalPayload) {
        if (saltBytes == null || saltBytes.length == 0) {
            throw new IllegalArgumentException("saltBytes must not be null or empty");
        }
        return computeSaltedHashHex(encodeHexLower(saltBytes), canonicalPayload, PBKDF2_ITERATIONS);
    }

    public static LockVerdict verifyConstantTime(String saltHex, String candidatePayload, String expectedHashHex) {
        return verifyConstantTime(saltHex, candidatePayload, expectedHashHex, PBKDF2_ITERATIONS);
    }

    public static LockVerdict verifyConstantTime(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            int iterations
    ) {
        validateIterations(iterations);
        if (saltHex == null || saltHex.trim().isEmpty()) {
            return new LockVerdict.Rejected("INVALID_SALT");
        }
        if (candidatePayload == null) {
            return new LockVerdict.Rejected("NULL_PAYLOAD");
        }
        if (expectedHashHex == null || expectedHashHex.trim().isEmpty()) {
            return new LockVerdict.Rejected("INVALID_EXPECTED_HASH");
        }
        final byte[] actualBytes;
        try {
            actualBytes = derivePbkdf2Bytes(saltHex.trim(), candidatePayload, iterations);
        } catch (IllegalArgumentException ex) {
            return new LockVerdict.Rejected("INVALID_SALT");
        }
        final byte[] expectedBytes;
        try {
            expectedBytes = decodeHex(expectedHashHex.trim());
        } catch (IllegalArgumentException ex) {
            Arrays.fill(actualBytes, (byte) 0);
            return new LockVerdict.Rejected("MALFORMED_EXPECTED_HASH");
        }
        try {
            if (expectedBytes.length != PBKDF2_KEY_BITS / 8) {
                MessageDigest.isEqual(actualBytes, expectedBytes);
                return new LockVerdict.Rejected("INVALID_HASH_LENGTH");
            }
            return MessageDigest.isEqual(actualBytes, expectedBytes)
                    ? new LockVerdict.Verified()
                    : new LockVerdict.Rejected("HASH_MISMATCH");
        } finally {
            Arrays.fill(actualBytes, (byte) 0);
            Arrays.fill(expectedBytes, (byte) 0);
        }
    }

    public static boolean matchesConstantTime(String saltHex, String candidatePayload, String expectedHashHex) {
        return verifyConstantTime(saltHex, candidatePayload, expectedHashHex, PBKDF2_ITERATIONS).isVerified();
    }

    public static boolean matchesConstantTime(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            int iterations
    ) {
        return verifyConstantTime(saltHex, candidatePayload, expectedHashHex, iterations).isVerified();
    }

    public static boolean matchesConstantTimeMasked(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            String bitMaskHex
    ) {
        return matchesConstantTimeMasked(saltHex, candidatePayload, expectedHashHex, bitMaskHex, PBKDF2_ITERATIONS);
    }

    public static boolean matchesConstantTimeMasked(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            String bitMaskHex,
            int iterations
    ) {
        validateIterations(iterations);
        if (bitMaskHex == null || bitMaskHex.trim().isEmpty()
                || "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".equalsIgnoreCase(bitMaskHex.trim())) {
            return matchesConstantTime(saltHex, candidatePayload, expectedHashHex, iterations);
        }
        if (saltHex == null || candidatePayload == null || expectedHashHex == null) {
            return false;
        }
        final byte[] actual;
        final byte[] expected;
        final byte[] mask;
        try {
            actual = derivePbkdf2Bytes(saltHex.trim(), candidatePayload, iterations);
            expected = decodeHex(expectedHashHex.trim());
            mask = decodeHex(bitMaskHex.trim());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        try {
            if (actual.length != 32 || expected.length != 32 || mask.length != 32) {
                return false;
            }
            int activeBits = 0;
            int diff = 0;
            for (int i = 0; i < 32; i++) {
                int m = mask[i] & 0xFF;
                activeBits += Integer.bitCount(m);
                diff |= ((actual[i] ^ expected[i]) & m);
            }
            // Enforce >= 224 bits of PBKDF2 entropy so weak masks are cryptographically impossible.
            return activeBits >= 224 && diff == 0;
        } finally {
            Arrays.fill(actual, (byte) 0);
            Arrays.fill(expected, (byte) 0);
            Arrays.fill(mask, (byte) 0);
        }
    }

    public static boolean constantTimeEqualsHex(String leftHex, String rightHex) {
        if (leftHex == null || rightHex == null) {
            return false;
        }
        try {
            return MessageDigest.isEqual(decodeHex(leftHex.trim()), decodeHex(rightHex.trim()));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    public static String sha256Hex(byte[] input) {
        if (input == null) {
            throw new IllegalArgumentException("input must not be null");
        }
        try {
            return encodeHexLower(MessageDigest.getInstance("SHA-256").digest(input));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public static String sha256Hex(String utf8) {
        if (utf8 == null) {
            throw new IllegalArgumentException("utf8 must not be null");
        }
        return sha256Hex(utf8.getBytes(StandardCharsets.UTF_8));
    }

    public static String computeHmacHex(byte[] key, String message) {
        return encodeHexLower(computeHmacBytes(key, message));
    }

    public static String hmacSha256Hex(byte[] key, String message) {
        return computeHmacHex(key, message);
    }

    public static boolean verifyHmacConstantTime(byte[] key, String message, String expectedHex) {
        byte[] actualTag = computeHmacBytes(key, message);
        if (expectedHex == null || expectedHex.trim().length() != 64) {
            MessageDigest.isEqual(actualTag, new byte[32]);
            return false;
        }
        final byte[] expectedTag;
        try {
            expectedTag = decodeHex(expectedHex.trim());
        } catch (IllegalArgumentException ex) {
            MessageDigest.isEqual(actualTag, new byte[32]);
            return false;
        }
        return MessageDigest.isEqual(actualTag, expectedTag);
    }

    private static void validateIterations(int iterations) {
        if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
            throw new IllegalArgumentException(
                    "PBKDF2 iterations must be within [" + PBKDF2_MIN_ITERATIONS + ".." + PBKDF2_MAX_ITERATIONS
                            + "], got " + iterations);
        }
    }

    private static byte[] derivePbkdf2Bytes(String saltHex, String canonicalPayload, int iterations) {
        validateIterations(iterations);
        if (saltHex == null || saltHex.isEmpty()) {
            throw new IllegalArgumentException("saltHex must not be null or empty");
        }
        if (canonicalPayload == null) {
            throw new IllegalArgumentException("canonicalPayload must not be null");
        }
        byte[] saltBytes = decodeHex(saltHex);
        if (saltBytes.length == 0) {
            throw new IllegalArgumentException("Decoded salt must not be empty");
        }
        char[] passwordChars = canonicalPayload.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(passwordChars, saltBytes, iterations, PBKDF2_KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", ex);
        } finally {
            spec.clearPassword();
            Arrays.fill(passwordChars, '\0');
            Arrays.fill(saltBytes, (byte) 0);
        }
    }

    private static byte[] computeHmacBytes(byte[] key, String message) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("HMAC key must not be null or empty");
        }
        if (message == null) {
            throw new IllegalArgumentException("HMAC message must not be null");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_SHA256_ALGORITHM));
            return mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException("Failed to compute HmacSHA256", ex);
        }
    }

    public static String encodeHexLower(byte[] bytes) {
        if (bytes == null) {
            throw new IllegalArgumentException("bytes must not be null");
        }
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX_LOWER[v >>> 4];
            out[i * 2 + 1] = HEX_LOWER[v & 0x0F];
        }
        return new String(out);
    }

    public static String encodeHex(byte[] bytes) {
        return encodeHexLower(bytes);
    }

    public static String toHex(byte[] bytes) {
        return encodeHexLower(bytes);
    }

    public static byte[] decodeHex(String hex) {
        if (hex == null) {
            throw new IllegalArgumentException("Hex string must not be null");
        }
        String trimmed = hex.trim();
        int len = trimmed.length();
        if ((len & 1) != 0) {
            throw new IllegalArgumentException("Hex string must have an even length, got " + len);
        }
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = hexNibble(trimmed.charAt(i), i);
            int lo = hexNibble(trimmed.charAt(i + 1), i + 1);
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static byte[] fromHex(String hex) {
        return decodeHex(hex);
    }

    private static int hexNibble(char c, int index) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        throw new IllegalArgumentException("Invalid hexadecimal character '" + c + "' at index " + index);
    }
}
