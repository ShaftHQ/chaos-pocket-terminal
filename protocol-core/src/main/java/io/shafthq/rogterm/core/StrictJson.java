package io.shafthq.rogterm.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Unified zero-dependency RFC 8259 strict JSON reader, writer, and typed field accessor
 * shared across {@code protocol-core}, {@code rog-server}, and {@code android-app} (RETRO-CARBON-06).
 */
public final class StrictJson {

    public static final int DEFAULT_MAX_DEPTH = 32;
    public static final int DEFAULT_MAX_INPUT_CHARS = 4 * 1024 * 1024;

    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

    private StrictJson() {
    }

    public static Object parse(String json) {
        return parse(json, DEFAULT_MAX_INPUT_CHARS, DEFAULT_MAX_DEPTH);
    }

    public static Object parse(String json, int maxInputChars, int maxDepth) {
        if (json == null) {
            throw new IllegalArgumentException("JSON input must not be null");
        }
        if (maxInputChars <= 0) {
            throw new IllegalArgumentException("maxInputChars must be > 0, got " + maxInputChars);
        }
        if (maxDepth <= 0) {
            throw new IllegalArgumentException("maxDepth must be > 0, got " + maxDepth);
        }
        if (json.length() > maxInputChars) {
            throw new IllegalArgumentException(
                    "JSON input length " + json.length() + " exceeds maximum allowed " + maxInputChars);
        }
        return new Parser(json, maxDepth).parseRoot();
    }

    public static Map<String, Object> parseObject(String json) {
        return parseObject(json, DEFAULT_MAX_INPUT_CHARS, DEFAULT_MAX_DEPTH);
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json, int maxInputChars, int maxDepth) {
        Object root = parse(json, maxInputChars, maxDepth);
        if (!(root instanceof Map<?, ?>)) {
            throw new IllegalArgumentException("Expected JSON object at root");
        }
        return (Map<String, Object>) root;
    }

    public static void appendEscapedString(StringBuilder sb, String value) {
        Objects.requireNonNull(sb, "StringBuilder must not be null");
        if (value == null) {
            throw new IllegalArgumentException("JSON string value must not be null");
        }
        sb.append('"');
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        appendUnicodeEscape(sb, c);
                    } else if (Character.isSurrogate(c)) {
                        if (Character.isHighSurrogate(c)
                                && i + 1 < len
                                && Character.isLowSurrogate(value.charAt(i + 1))) {
                            sb.append(c);
                            sb.append(value.charAt(++i));
                        } else {
                            appendUnicodeEscape(sb, c);
                        }
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    public static String quote(String value) {
        if (value == null) {
            throw new IllegalArgumentException("JSON string value must not be null");
        }
        StringBuilder sb = new StringBuilder(value.length() + 2);
        appendEscapedString(sb, value);
        return sb.toString();
    }

    public static String optString(Map<?, ?> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return (v instanceof String s) ? s : null;
    }

    public static String reqString(Map<?, ?> map, String key) {
        String v = optString(map, key);
        if (v == null || v.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing required string field: " + key);
        }
        return v;
    }

    public static Integer optInt(Map<?, ?> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        if (v == null) {
            return null;
        }
        if (!(v instanceof Number n)) {
            throw new IllegalArgumentException("Expected numeric field for " + key);
        }
        if (n instanceof Double || n instanceof Float) {
            double d = n.doubleValue();
            if (!Double.isFinite(d) || d < Integer.MIN_VALUE || d > Integer.MAX_VALUE || d != Math.rint(d)) {
                throw new IllegalArgumentException("Out-of-range or fractional 32-bit integer field " + key + ": " + d);
            }
            return (int) d;
        }
        long lv = n.longValue();
        if (lv < Integer.MIN_VALUE || lv > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Out-of-range 32-bit integer field " + key + ": " + lv);
        }
        return (int) lv;
    }

    public static int optIntOrDefault(Map<?, ?> map, String key, int fallback) {
        Integer v = optInt(map, key);
        return v != null ? v : fallback;
    }

    public static Long optLong(Map<?, ?> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        if (v == null) {
            return null;
        }
        if (!(v instanceof Number n)) {
            throw new IllegalArgumentException("Expected numeric field for " + key);
        }
        if (n instanceof Double || n instanceof Float) {
            double d = n.doubleValue();
            if (!Double.isFinite(d) || d < -9.223372036854776E18 || d >= 9.223372036854776E18 || d != Math.rint(d)) {
                throw new IllegalArgumentException("Out-of-range or fractional 64-bit integer field " + key + ": " + d);
            }
            return (long) d;
        }
        return n.longValue();
    }

    public static long optLongOrDefault(Map<?, ?> map, String key, long fallback) {
        Long v = optLong(map, key);
        return v != null ? v : fallback;
    }

    public static Boolean optBool(Map<?, ?> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return (v instanceof Boolean b) ? b : null;
    }

    public static List<?> optList(Map<?, ?> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return (v instanceof List<?> l) ? l : null;
    }

    public static Map<?, ?> optMap(Map<?, ?> map, String key) {
        if (map == null) {
            return null;
        }
        Object v = map.get(key);
        return (v instanceof Map<?, ?> m) ? m : null;
    }

    private static void appendUnicodeEscape(StringBuilder sb, char c) {
        sb.append("\\u");
        sb.append(HEX_LOWER[(c >>> 12) & 0x0F]);
        sb.append(HEX_LOWER[(c >>> 8) & 0x0F]);
        sb.append(HEX_LOWER[(c >>> 4) & 0x0F]);
        sb.append(HEX_LOWER[c & 0x0F]);
    }

    private static final class Parser {
        private final String s;
        private final int maxDepth;
        private int pos;
        private int depth;

        private Parser(String s, int maxDepth) {
            this.s = s;
            this.maxDepth = maxDepth;
        }

        Object parseRoot() {
            skipWhitespace();
            if (pos >= s.length()) {
                throw error("Empty JSON input");
            }
            Object root = parseValue();
            skipWhitespace();
            if (pos != s.length()) {
                throw error("Unexpected trailing characters after root JSON value");
            }
            return root;
        }

        private Object parseValue() {
            skipWhitespace();
            if (pos >= s.length()) {
                throw error("Unexpected end of JSON");
            }
            char c = s.charAt(pos);
            return switch (c) {
                case '{' -> parseObjectNode();
                case '[' -> parseArrayNode();
                case '"' -> parseStringNode();
                case 't', 'f' -> parseBooleanNode();
                case 'n' -> parseNullNode();
                default -> {
                    if (c == '-' || isAsciiDigit(c)) {
                        yield parseNumberNode();
                    }
                    throw error("Unexpected character '" + c + "'");
                }
            };
        }

        private void enterContainer() {
            depth++;
            if (depth > maxDepth) {
                throw error("JSON nesting depth exceeds maximum limit of " + maxDepth);
            }
        }

        private void exitContainer() {
            depth--;
        }

        private Map<String, Object> parseObjectNode() {
            enterContainer();
            try {
                pos++; // '{'
                Map<String, Object> map = new LinkedHashMap<>();
                skipWhitespace();
                if (pos < s.length() && s.charAt(pos) == '}') {
                    pos++;
                    return map;
                }
                while (true) {
                    skipWhitespace();
                    if (pos >= s.length() || s.charAt(pos) != '"') {
                        throw error("Expected JSON string object key");
                    }
                    String key = parseStringNode();
                    skipWhitespace();
                    if (pos >= s.length() || s.charAt(pos) != ':') {
                        throw error("Expected ':' after object key");
                    }
                    pos++;
                    Object val = parseValue();
                    map.put(key, val);
                    skipWhitespace();
                    if (pos >= s.length()) {
                        throw error("Unterminated JSON object");
                    }
                    char sep = s.charAt(pos++);
                    if (sep == '}') {
                        return map;
                    }
                    if (sep != ',') {
                        throw new IllegalArgumentException(
                                "Expected ',' or '}' in JSON object at offset " + (pos - 1));
                    }
                }
            } finally {
                exitContainer();
            }
        }

        private List<Object> parseArrayNode() {
            enterContainer();
            try {
                pos++; // '['
                List<Object> list = new ArrayList<>();
                skipWhitespace();
                if (pos < s.length() && s.charAt(pos) == ']') {
                    pos++;
                    return list;
                }
                while (true) {
                    list.add(parseValue());
                    skipWhitespace();
                    if (pos >= s.length()) {
                        throw error("Unterminated JSON array");
                    }
                    char sep = s.charAt(pos++);
                    if (sep == ']') {
                        return list;
                    }
                    if (sep != ',') {
                        throw new IllegalArgumentException(
                                "Expected ',' or ']' in JSON array at offset " + (pos - 1));
                    }
                }
            } finally {
                exitContainer();
            }
        }

        private String parseStringNode() {
            pos++; // '"'
            StringBuilder sb = new StringBuilder(32);
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException(
                            "Unescaped control character 0x" + Integer.toHexString(c)
                                    + " inside JSON string at offset " + (pos - 1));
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        throw error("Unterminated escape sequence in JSON string");
                    }
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> sb.append(readUnicodeCodeUnit());
                        default -> throw new IllegalArgumentException(
                                "Invalid JSON escape '\\" + esc + "' at offset " + (pos - 1));
                    }
                } else {
                    sb.append(c);
                }
            }
            throw error("Unterminated JSON string");
        }

        private char readUnicodeCodeUnit() {
            if (pos + 4 > s.length()) {
                throw error("Truncated \\uXXXX unicode escape sequence");
            }
            int codeUnit = (hexNibble(s.charAt(pos)) << 12)
                    | (hexNibble(s.charAt(pos + 1)) << 8)
                    | (hexNibble(s.charAt(pos + 2)) << 4)
                    | hexNibble(s.charAt(pos + 3));
            pos += 4;
            return (char) codeUnit;
        }

        private int hexNibble(char h) {
            if (h >= '0' && h <= '9') {
                return h - '0';
            }
            if (h >= 'a' && h <= 'f') {
                return 10 + (h - 'a');
            }
            if (h >= 'A' && h <= 'F') {
                return 10 + (h - 'A');
            }
            throw error("Invalid hex digit '" + h + "' in \\uXXXX unicode escape");
        }

        private Boolean parseBooleanNode() {
            if (s.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            throw error("Invalid JSON boolean literal");
        }

        private Object parseNullNode() {
            if (s.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw error("Invalid JSON null literal");
        }

        private Number parseNumberNode() {
            int start = pos;
            if (pos < s.length() && s.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= s.length() || !isAsciiDigit(s.charAt(pos))) {
                throw error("Invalid JSON number");
            }
            if (s.charAt(pos) == '0' && pos + 1 < s.length() && isAsciiDigit(s.charAt(pos + 1))) {
                throw error("Leading zeros are not permitted in RFC 8259 JSON numbers");
            }
            while (pos < s.length() && isAsciiDigit(s.charAt(pos))) {
                pos++;
            }
            boolean isFloatingPoint = false;
            if (pos < s.length() && s.charAt(pos) == '.') {
                isFloatingPoint = true;
                pos++;
                if (pos >= s.length() || !isAsciiDigit(s.charAt(pos))) {
                    throw error("Invalid fractional part in JSON number");
                }
                while (pos < s.length() && isAsciiDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                isFloatingPoint = true;
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                    pos++;
                }
                if (pos >= s.length() || !isAsciiDigit(s.charAt(pos))) {
                    throw error("Invalid exponent in JSON number");
                }
                while (pos < s.length() && isAsciiDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            String token = s.substring(start, pos);
            if (!isFloatingPoint) {
                try {
                    return Long.parseLong(token);
                } catch (NumberFormatException ex) {
                    throw new IllegalArgumentException("JSON integer out of 64-bit range: " + token, ex);
                }
            }
            final double d;
            try {
                d = Double.parseDouble(token);
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException("Malformed floating-point JSON number: " + token, ex);
            }
            if (!Double.isFinite(d)) {
                throw new IllegalArgumentException("Non-finite JSON floating-point number rejected: " + token);
            }
            return d;
        }

        private void skipWhitespace() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private static boolean isAsciiDigit(char c) {
            return c >= '0' && c <= '9';
        }

        private IllegalArgumentException error(String message) {
            return new IllegalArgumentException(message + " at offset " + pos);
        }
    }
}
