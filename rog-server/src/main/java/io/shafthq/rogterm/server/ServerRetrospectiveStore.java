package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.StrictJson;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Persistent zero-PII server telemetry &amp; retrospective event store maintaining a bounded
 * in-memory event ring and an atomic {@code 0600} rolling {@code server-retrospective.ndjson}
 * ({@code 1 MiB} x 2 files) inside a {@code 0700} state directory (RETRO-CARBON-12).
 */
public final class ServerRetrospectiveStore {

    public static final String ACTIVE_FILENAME = "server-retrospective.ndjson";
    public static final String ROTATED_FILENAME = "server-retrospective.ndjson.1";
    public static final long DEFAULT_MAX_FILE_BYTES = 1024L * 1024L; // 1 MiB
    public static final int DEFAULT_MEMORY_RING_CAPACITY = 64;

    private static final Pattern JWT_REDACT_PATTERN =
            Pattern.compile("\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");
    private static final Pattern ENDPOINT_URL_REDACT_PATTERN =
            Pattern.compile("(?i)\\b(?:wss|https|ws|http)://[^\\s\"')\\]]+");
    private static final Pattern EMAIL_REDACT_PATTERN =
            Pattern.compile("[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}");
    private static final Pattern MAC_REDACT_PATTERN =
            Pattern.compile("(?i)\\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\\b");
    private static final Pattern IPV4_REDACT_PATTERN =
            Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern HOME_PATH_REDACT_PATTERN =
            Pattern.compile("/(?:home|Users)/[^/\\s\"':]+");
    private static final Pattern WINDOWS_USERS_REDACT_PATTERN =
            Pattern.compile("(?i)[A-Z]:\\\\Users\\\\[^\\\\\\s\"']+");
    private static final Pattern LONG_HEX_REDACT_PATTERN =
            Pattern.compile("\\b[0-9a-fA-F]{32,}\\b");

    private static final Set<PosixFilePermission> DIR_0700 =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_0600 =
            PosixFilePermissions.fromString("rw-------");
    private static final Set<OpenOption> APPEND_NOFOLLOW_OPTS = Set.of(
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE,
            StandardOpenOption.APPEND,
            LinkOption.NOFOLLOW_LINKS);

    private final Path stateDir;
    private final Path activeFile;
    private final Path rotatedFile;
    private final long maxFileBytes;
    private final int memoryCapacity;
    private final Object lock = new Object();
    private final ArrayDeque<String> recentSummaries;

    public ServerRetrospectiveStore(Path stateDir) {
        this(stateDir, DEFAULT_MAX_FILE_BYTES, DEFAULT_MEMORY_RING_CAPACITY);
    }

    public ServerRetrospectiveStore(Path stateDir, long maxFileBytes, int memoryCapacity) {
        if (maxFileBytes < 512L) {
            throw new IllegalArgumentException("maxFileBytes must be >= 512");
        }
        if (memoryCapacity < 1) {
            throw new IllegalArgumentException("memoryCapacity must be >= 1");
        }
        this.maxFileBytes = maxFileBytes;
        this.memoryCapacity = memoryCapacity;
        this.recentSummaries = new ArrayDeque<>(Math.min(memoryCapacity, 128));
        if (stateDir == null) {
            this.stateDir = null;
            this.activeFile = null;
            this.rotatedFile = null;
        } else {
            this.stateDir = stateDir.toAbsolutePath().normalize();
            this.activeFile = this.stateDir.resolve(ACTIVE_FILENAME);
            this.rotatedFile = this.stateDir.resolve(ROTATED_FILENAME);
            ensureSecureDirectory(this.stateDir);
        }
    }

    public static ServerRetrospectiveStore inMemory() {
        return new ServerRetrospectiveStore(null, DEFAULT_MAX_FILE_BYTES, DEFAULT_MEMORY_RING_CAPACITY);
    }

    public Path activeLogPath() {
        return activeFile;
    }

    public Path rotatedLogPath() {
        return rotatedFile;
    }

    public void recordInfo(String category, String code, String detail) {
        record("INFO", category, code, detail, System.currentTimeMillis());
    }

    public void recordWarn(String category, String code, String detail) {
        record("WARN", category, code, detail, System.currentTimeMillis());
    }

    public void recordSecurity(String category, String code, String detail) {
        record("SECURITY", category, code, detail, System.currentTimeMillis());
    }

    public void record(String level, String category, String code, String detail) {
        record(level, category, code, detail, System.currentTimeMillis());
    }

    public void record(String level, String category, String code, String detail, long timestampMs) {
        String safeLevel = sanitizeShortToken(level, "INFO");
        String safeCat = sanitizeShortToken(category, "DAEMON");
        String safeCode = sanitizeShortToken(code, "EVENT");
        String safeDetail = redactSensitiveTokens(detail);

        StringBuilder ndjson = new StringBuilder(160);
        ndjson.append("{\"ts\":").append(timestampMs)
                .append(",\"level\":");
        StrictJson.appendEscapedString(ndjson, safeLevel);
        ndjson.append(",\"category\":");
        StrictJson.appendEscapedString(ndjson, safeCat);
        ndjson.append(",\"code\":");
        StrictJson.appendEscapedString(ndjson, safeCode);
        ndjson.append(",\"detail\":");
        StrictJson.appendEscapedString(ndjson, safeDetail);
        ndjson.append("}\n");

        String summary = timestampMs + " [" + safeLevel + "] " + safeCat + "/" + safeCode
                + (safeDetail.isEmpty() ? "" : (": " + safeDetail));
        byte[] lineBytes = ndjson.toString().getBytes(StandardCharsets.UTF_8);

        synchronized (lock) {
            if (recentSummaries.size() >= memoryCapacity) {
                recentSummaries.pollFirst();
            }
            recentSummaries.addLast(summary);

            if (activeFile != null) {
                appendAndRotateLocked(lineBytes);
            }
        }
    }

    public List<String> recentEventSummaries(int maxEvents) {
        if (maxEvents <= 0) {
            return Collections.emptyList();
        }
        synchronized (lock) {
            if (recentSummaries.isEmpty()) {
                return Collections.emptyList();
            }
            List<String> all = new ArrayList<>(recentSummaries);
            int from = Math.max(0, all.size() - maxEvents);
            return List.copyOf(all.subList(from, all.size()));
        }
    }

    private void appendAndRotateLocked(byte[] lineBytes) {
        try {
            ensureSecureDirectory(stateDir);
            if (Files.isSymbolicLink(activeFile) || (rotatedFile != null && Files.isSymbolicLink(rotatedFile))) {
                throw new SecurityException("Refusing symlink retrospective NDJSON log path");
            }
            if (Files.exists(activeFile, LinkOption.NOFOLLOW_LINKS)) {
                long existingSize = Files.size(activeFile);
                if (existingSize + lineBytes.length > maxFileBytes && existingSize > 0L) {
                    rotateActiveToBackupLocked();
                }
            }

            FileAttribute<?>[] attrs = supportsPosix(stateDir)
                    ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(FILE_0600)}
                    : new FileAttribute<?>[0];

            try (FileChannel ch = FileChannel.open(activeFile, APPEND_NOFOLLOW_OPTS, attrs)) {
                enforcePosixPermissionsQuietly(activeFile, FILE_0600);
                ByteBuffer buf = ByteBuffer.wrap(lineBytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
            }
        } catch (IOException ignored) {
            // Telemetry logging must never crash live terminal multiplexer threads.
        }
    }

    private void rotateActiveToBackupLocked() throws IOException {
        if (rotatedFile == null) {
            Files.deleteIfExists(activeFile);
            return;
        }
        if (Files.isSymbolicLink(rotatedFile)) {
            throw new SecurityException("Refusing symlink rotated retrospective log");
        }
        try {
            Files.move(
                    activeFile,
                    rotatedFile,
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(activeFile, rotatedFile, StandardCopyOption.REPLACE_EXISTING);
        }
        enforcePosixPermissionsQuietly(rotatedFile, FILE_0600);
    }

    public static void ensureSecureDirectory(Path dir) {
        Objects.requireNonNull(dir, "dir must not be null");
        if (Files.isSymbolicLink(dir)) {
            throw new SecurityException("Refusing symbolic link for state/config directory: " + dir.getFileName());
        }
        try {
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
                if (supportsPosix(dir.getParent() != null ? dir.getParent() : Path.of("."))) {
                    Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(DIR_0700));
                } else {
                    Files.createDirectories(dir);
                }
            }
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                throw new SecurityException("State/config path is not a directory: " + dir.getFileName());
            }
            enforcePosixPermissionsQuietly(dir, DIR_0700);
        } catch (IOException e) {
            throw new SecurityException("Unable to initialize secure 0700 directory: " + dir.getFileName(), e);
        }
    }

    public static void writeAtomicOwnerOnlyText(Path targetFile, String utf8Content) throws IOException {
        Objects.requireNonNull(targetFile, "targetFile must not be null");
        Objects.requireNonNull(utf8Content, "utf8Content must not be null");
        Path normalized = targetFile.toAbsolutePath().normalize();
        Path parent = normalized.getParent();
        if (parent == null) {
            throw new IOException("Target file has no parent directory");
        }
        ensureSecureDirectory(parent);
        if (Files.isSymbolicLink(normalized)) {
            throw new SecurityException("Refusing symbolic link target file: " + normalized.getFileName());
        }
        FileAttribute<?>[] attrs = supportsPosix(parent)
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(FILE_0600)}
                : new FileAttribute<?>[0];
        Path tmp = Files.createTempFile(parent, "." + normalized.getFileName() + "-", ".tmp", attrs);
        try {
            enforcePosixPermissionsQuietly(tmp, FILE_0600);
            byte[] bytes = utf8Content.getBytes(StandardCharsets.UTF_8);
            try (FileChannel ch = FileChannel.open(
                    tmp,
                    Set.of(StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            try {
                Files.move(tmp, normalized, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, normalized, StandardCopyOption.REPLACE_EXISTING);
            }
            enforcePosixPermissionsQuietly(normalized, FILE_0600);
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
        }
    }

    public static String redactSensitiveTokens(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String s = raw.trim();
        if (s.length() > 512) {
            s = s.substring(0, 512);
        }
        s = JWT_REDACT_PATTERN.matcher(s).replaceAll("<redacted-jwt>");
        s = ENDPOINT_URL_REDACT_PATTERN.matcher(s).replaceAll("<redacted-url>");
        s = EMAIL_REDACT_PATTERN.matcher(s).replaceAll("<redacted-email>");
        s = MAC_REDACT_PATTERN.matcher(s).replaceAll("<redacted-mac>");
        s = IPV4_REDACT_PATTERN.matcher(s).replaceAll("<redacted-ip>");
        s = HOME_PATH_REDACT_PATTERN.matcher(s).replaceAll("~");
        s = WINDOWS_USERS_REDACT_PATTERN.matcher(s).replaceAll("~");
        s = LONG_HEX_REDACT_PATTERN.matcher(s).replaceAll("<redacted-hex>");
        return s;
    }

    private static String sanitizeShortToken(String token, String fallback) {
        if (token == null || token.isBlank()) {
            return fallback;
        }
        String t = token.trim();
        return t.length() > 48 ? t.substring(0, 48) : t;
    }

    private static boolean supportsPosix(Path probePath) {
        try {
            return probePath != null && probePath.getFileSystem().supportedFileAttributeViews().contains("posix");
        } catch (Exception e) {
            return false;
        }
    }

    private static void enforcePosixPermissionsQuietly(Path path, Set<PosixFilePermission> perms) {
        if (!supportsPosix(path)) {
            return;
        }
        try {
            if (!Files.isSymbolicLink(path)) {
                Files.setPosixFilePermissions(path, perms);
            }
        } catch (UnsupportedOperationException | IOException ignored) {
        }
    }
}
