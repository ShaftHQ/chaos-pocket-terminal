package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;

/**
 * Loopback-only ({@code 127.0.0.1:0}) authenticated desktop console multiplexer speaking the
 * binary {@code ROGDM1} wire protocol with single-use {@code 256-bit} capability tokens passed via
 * owner-only {@code 0600} / Windows-ACL files ({@code CWE-214}, {@code CWE-208}, RETRO-CARBON-17).
 */
public final class DesktopConsoleMirrorServer implements AutoCloseable {

    public static final byte OP_DATA = 0x01;
    public static final byte OP_RESIZE = 0x02;
    public static final byte OP_EXIT = 0x03;
    public static final byte OP_PING = 0x04;
    public static final byte OP_PONG = 0x05;
    public static final byte OP_WINDOW_CLOSED = 0x06;

    public static final int HANDSHAKE_BYTES = 74;
    public static final int TOKEN_ASCII_BYTES = 64;
    public static final int MAX_FRAME_PAYLOAD_BYTES = 1_048_576;
    public static final int HANDSHAKE_SO_TIMEOUT_MS = 3_000;
    public static final int STREAM_SO_TIMEOUT_MS = 45_000;
    public static final long PING_INTERVAL_MS = 15_000L;
    public static final long DEFAULT_GRANT_TTL_MS = 20_000L;

    private static final byte[] CLIENT_MAGIC = "ROGDM1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SERVER_ACK_MAGIC = "ROGDOK".getBytes(StandardCharsets.US_ASCII);
    private static final byte ACK_ACCEPTED = 0x00;
    private static final byte ACK_REJECTED = 0x01;

    private static final Set<PosixFilePermission> DIR_0700 =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_0600 =
            PosixFilePermissions.fromString("rw-------");

    public interface MirrorSessionHost {
        boolean subscribeMirror(String sessionId, int maxReplayBytes, BiConsumer<byte[], Boolean> chunkConsumer);

        void unsubscribeMirror(String sessionId, BiConsumer<byte[], Boolean> chunkConsumer);

        void sendInput(String sessionId, byte[] utf8Bytes) throws IOException;

        void resizeSession(String sessionId, int cols, int rows) throws IOException;

        void onDesktopWindowClosed(String sessionId);
    }

    public record AttachGrant(
            String sessionId,
            int loopbackPort,
            Path tokenFile,
            long expiresAtMillis) {}

    private static final class PendingAttachGrant {
        final String grantId;
        final String sessionId;
        final byte[] tokenAscii64;
        final boolean closeSessionOnWindowExit;
        final long expiresAtNanos;
        final Path tokenFile;
        final AtomicBoolean consumed = new AtomicBoolean(false);

        PendingAttachGrant(
                String grantId,
                String sessionId,
                byte[] tokenAscii64,
                boolean closeSessionOnWindowExit,
                long expiresAtNanos,
                Path tokenFile) {
            this.grantId = grantId;
            this.sessionId = sessionId;
            this.tokenAscii64 = tokenAscii64;
            this.closeSessionOnWindowExit = closeSessionOnWindowExit;
            this.expiresAtNanos = expiresAtNanos;
            this.tokenFile = tokenFile;
        }
    }

    private final class ActiveMirrorClient {
        final String sessionId;
        final boolean closeSessionOnWindowExit;
        final Socket socket;
        final DataOutputStream out;
        final Object writeLock = new Object();
        final AtomicBoolean serverTerminatedFirst = new AtomicBoolean(false);
        final AtomicBoolean streamClosed = new AtomicBoolean(false);
        final BiConsumer<byte[], Boolean> chunkConsumer;

        ActiveMirrorClient(
                String sessionId,
                boolean closeSessionOnWindowExit,
                Socket socket,
                DataOutputStream out) {
            this.sessionId = sessionId;
            this.closeSessionOnWindowExit = closeSessionOnWindowExit;
            this.socket = socket;
            this.out = out;
            this.chunkConsumer = (chunk, isReplay) -> sendDataChunkQuietly(chunk);
        }

        void sendAckAccepted() throws IOException {
            synchronized (writeLock) {
                out.write(SERVER_ACK_MAGIC);
                out.writeByte(ACK_ACCEPTED);
                out.writeByte(0x00);
                out.flush();
            }
        }

        void sendDataChunkQuietly(byte[] chunk) {
            if (chunk == null || chunk.length == 0 || streamClosed.get()) {
                return;
            }
            synchronized (writeLock) {
                if (streamClosed.get()) {
                    return;
                }
                try {
                    int off = 0;
                    while (off < chunk.length) {
                        int step = Math.min(MAX_FRAME_PAYLOAD_BYTES, chunk.length - off);
                        out.writeByte(OP_DATA);
                        out.writeInt(step);
                        out.write(chunk, off, step);
                        off += step;
                    }
                    out.flush();
                } catch (IOException e) {
                    closeSocketQuietly();
                }
            }
        }

        void sendPingQuietly() {
            if (streamClosed.get()) {
                return;
            }
            synchronized (writeLock) {
                if (streamClosed.get()) {
                    return;
                }
                try {
                    out.writeByte(OP_PING);
                    out.writeInt(0);
                    out.flush();
                } catch (IOException e) {
                    closeSocketQuietly();
                }
            }
        }

        void sendPongQuietly(byte[] payload) {
            if (streamClosed.get()) {
                return;
            }
            byte[] echo = (payload == null)
                    ? new byte[0]
                    : (payload.length <= 8 ? payload : Arrays.copyOf(payload, 8));
            synchronized (writeLock) {
                if (streamClosed.get()) {
                    return;
                }
                try {
                    out.writeByte(OP_PONG);
                    out.writeInt(echo.length);
                    if (echo.length > 0) {
                        out.write(echo);
                    }
                    out.flush();
                } catch (IOException e) {
                    closeSocketQuietly();
                }
            }
        }

        void sendExitAndClose(int exitCode) {
            serverTerminatedFirst.set(true);
            synchronized (writeLock) {
                if (streamClosed.compareAndSet(false, true)) {
                    try {
                        out.writeByte(OP_EXIT);
                        out.writeInt(4);
                        out.writeInt(exitCode);
                        out.flush();
                    } catch (IOException ignored) {
                    } finally {
                        try {
                            socket.close();
                        } catch (IOException ignored) {
                        }
                    }
                }
            }
        }

        void closeSocketQuietly() {
            streamClosed.set(true);
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private final MirrorSessionHost host;
    private final Path tokenDir;
    private final int initialReplayBytes;
    private final int maxConcurrentClients;
    private final ServerRetrospectiveStore retroStore;
    private final long grantTtlMs;
    private final SecureRandom secureRandom = new SecureRandom();
    private final ServerSocket serverSocket;
    private final ConcurrentHashMap<String, PendingAttachGrant> pendingGrants = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<ActiveMirrorClient> activeClients = new CopyOnWriteArrayList<>();
    private final AtomicInteger activeClientCount = new AtomicInteger(0);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final Thread acceptThread;
    private final Thread maintenanceThread;

    public DesktopConsoleMirrorServer(
            MirrorSessionHost host,
            Path tokenDir,
            int initialReplayBytes,
            int maxConcurrentClients,
            ServerRetrospectiveStore retroStore) throws IOException {
        this(host, tokenDir, initialReplayBytes, maxConcurrentClients, DEFAULT_GRANT_TTL_MS, retroStore);
    }

    DesktopConsoleMirrorServer(
            MirrorSessionHost host,
            Path tokenDir,
            int initialReplayBytes,
            int maxConcurrentClients,
            long grantTtlMs,
            ServerRetrospectiveStore retroStore) throws IOException {
        this.host = Objects.requireNonNull(host, "host must not be null");
        Objects.requireNonNull(tokenDir, "tokenDir must not be null");
        this.tokenDir = tokenDir.toAbsolutePath().normalize();
        this.initialReplayBytes = Math.max(4_096, initialReplayBytes);
        this.maxConcurrentClients = Math.max(1, maxConcurrentClients);
        this.grantTtlMs = Math.max(500L, grantTtlMs);
        this.retroStore = retroStore;

        enforceOwnerOnlyPermissions(this.tokenDir, true);
        this.serverSocket = new ServerSocket(0, 32, InetAddress.getLoopbackAddress());

        this.acceptThread = new Thread(this::acceptLoop, "rogterm-desktop-mirror-accept");
        this.acceptThread.setDaemon(true);
        this.acceptThread.start();

        this.maintenanceThread = new Thread(this::maintenanceLoop, "rogterm-desktop-mirror-maint");
        this.maintenanceThread.setDaemon(true);
        this.maintenanceThread.start();
    }

    public int boundLoopbackPort() {
        return serverSocket.getLocalPort();
    }

    public AttachGrant createAttachGrant(String sessionId, boolean closeSessionOnWindowExit) throws IOException {
        if (closed.get()) {
            throw new IllegalStateException("DesktopConsoleMirrorServer is closed");
        }
        if (sessionId == null || sessionId.isBlank()) {
            throw new IllegalArgumentException("sessionId must not be blank");
        }
        enforceOwnerOnlyPermissions(tokenDir, true);

        byte[] raw32 = new byte[32];
        secureRandom.nextBytes(raw32);
        String hex64 = HexFormat.of().formatHex(raw32);
        byte[] tokenAscii64 = hex64.getBytes(StandardCharsets.US_ASCII);
        Arrays.fill(raw32, (byte) 0);

        String grantId = UUID.randomUUID().toString();
        Path tokenFile = tokenDir.resolve("attach-" + grantId + ".tok").toAbsolutePath().normalize();
        writeAtomicTokenFile(tokenFile, hex64);

        long nowMs = System.currentTimeMillis();
        long expiresAtNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(grantTtlMs);
        PendingAttachGrant grant = new PendingAttachGrant(
                grantId,
                sessionId,
                tokenAscii64,
                closeSessionOnWindowExit,
                expiresAtNanos,
                tokenFile);
        pendingGrants.put(grantId, grant);
        return new AttachGrant(sessionId, boundLoopbackPort(), tokenFile, nowMs + grantTtlMs);
    }

    public void notifySessionExited(String sessionId, int exitCode) {
        if (sessionId == null || sessionId.isEmpty()) {
            return;
        }
        revokePendingGrantsForSession(sessionId);
        for (ActiveMirrorClient client : activeClients) {
            if (sessionId.equals(client.sessionId)) {
                client.sendExitAndClose(exitCode);
            }
        }
    }

    public void notifySessionStopped(String sessionId) {
        notifySessionExited(sessionId, 0);
    }

    public static void enforceOwnerOnlyPermissions(Path path, boolean isDirectory) throws IOException {
        Objects.requireNonNull(path, "path must not be null");
        Path normalized = path.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalized)) {
            throw new SecurityException("Refusing symbolic link desktop token path: " + normalized.getFileName());
        }
        boolean posix = supportsAttributeView(normalized, "posix");
        if (isDirectory) {
            if (!Files.exists(normalized, LinkOption.NOFOLLOW_LINKS)) {
                FileAttribute<?>[] attrs = posix
                        ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(DIR_0700)}
                        : new FileAttribute<?>[0];
                Files.createDirectories(normalized, attrs);
            }
            if (Files.isSymbolicLink(normalized) || !Files.isDirectory(normalized, LinkOption.NOFOLLOW_LINKS)) {
                throw new SecurityException("Invalid desktop token directory: " + normalized.getFileName());
            }
        } else if (!Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Desktop token path is not a regular file: " + normalized.getFileName());
        }

        if (posix) {
            Files.setPosixFilePermissions(normalized, isDirectory ? DIR_0700 : FILE_0600);
        } else if (supportsAttributeView(normalized, "acl")) {
            AclFileAttributeView aclView =
                    Files.getFileAttributeView(normalized, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (aclView != null) {
                UserPrincipal owner = aclView.getOwner();
                if (owner != null) {
                    aclView.setAcl(List.of(buildOwnerOnlyAclEntry(owner, isDirectory)));
                }
            }
        }
    }

    static AclEntry buildOwnerOnlyAclEntry(UserPrincipal owner, boolean isDirectory) {
        AclEntry.Builder b = AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(Objects.requireNonNull(owner, "owner must not be null"))
                .setPermissions(EnumSet.allOf(AclEntryPermission.class));
        if (isDirectory) {
            b.setFlags(AclEntryFlag.DIRECTORY_INHERIT, AclEntryFlag.FILE_INHERIT);
        }
        return b.build();
    }

    private static void writeAtomicTokenFile(Path targetFile, String hex64) throws IOException {
        Path parent = targetFile.getParent();
        if (parent == null) {
            throw new IOException("Token file has no parent directory");
        }
        if (Files.isSymbolicLink(targetFile)) {
            throw new SecurityException("Refusing symbolic link token file: " + targetFile.getFileName());
        }
        boolean posix = supportsAttributeView(parent, "posix");
        FileAttribute<?>[] attrs = posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(FILE_0600)}
                : new FileAttribute<?>[0];
        Path tmp = Files.createTempFile(parent, ".attach-", ".tmp", attrs);
        try {
            enforceOwnerOnlyPermissions(tmp, false);
            byte[] payload = (hex64 + "\n").getBytes(StandardCharsets.US_ASCII);
            try (FileChannel ch = FileChannel.open(
                    tmp,
                    Set.of(StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))) {
                ByteBuffer buf = ByteBuffer.wrap(payload);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            try {
                Files.move(tmp, targetFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, targetFile, StandardCopyOption.REPLACE_EXISTING);
            }
            enforceOwnerOnlyPermissions(targetFile, false);
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
        }
    }

    private static boolean supportsAttributeView(Path path, String viewName) {
        try {
            return path != null && path.getFileSystem().supportedFileAttributeViews().contains(viewName);
        } catch (Exception e) {
            return false;
        }
    }

    private void acceptLoop() {
        while (!closed.get()) {
            final Socket socket;
            try {
                socket = serverSocket.accept();
            } catch (SocketException e) {
                if (closed.get()) {
                    return;
                }
                continue;
            } catch (IOException e) {
                if (closed.get()) {
                    return;
                }
                continue;
            }

            InetAddress peer = socket.getInetAddress();
            if (peer == null || !peer.isLoopbackAddress()) {
                closeSocketRaw(socket);
                if (retroStore != null) {
                    retroStore.recordSecurity(
                            "DESKTOP_MIRROR",
                            "NON_LOOPBACK_REJECTED",
                            "Rejected non-loopback connection attempt on desktop mirror port");
                }
                continue;
            }

            if (!tryReserveClientSlot()) {
                closeSocketRaw(socket);
                if (retroStore != null) {
                    retroStore.recordWarn(
                            "DESKTOP_MIRROR",
                            "CLIENT_CAP_REACHED",
                            "Rejected desktop mirror connection above maxConcurrentClients=" + maxConcurrentClients);
                }
                continue;
            }

            Thread worker = new Thread(() -> handleClientSocket(socket), "rogterm-desktop-mirror-client");
            worker.setDaemon(true);
            worker.start();
        }
    }

    private boolean tryReserveClientSlot() {
        while (true) {
            int cur = activeClientCount.get();
            if (cur >= maxConcurrentClients) {
                return false;
            }
            if (activeClientCount.compareAndSet(cur, cur + 1)) {
                return true;
            }
        }
    }

    private void handleClientSocket(Socket socket) {
        ActiveMirrorClient registered = null;
        try {
            socket.setTcpNoDelay(true);
            socket.setSoTimeout(HANDSHAKE_SO_TIMEOUT_MS);

            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream(), 16_384));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream(), 32_768));

            byte[] hs = new byte[HANDSHAKE_BYTES];
            in.readFully(hs);

            byte[] magic = Arrays.copyOfRange(hs, 0, 6);
            byte[] receivedToken64 = Arrays.copyOfRange(hs, 6, 70);
            boolean magicOk = MessageDigest.isEqual(CLIENT_MAGIC, magic);

            PendingAttachGrant matched = verifyAndConsumeGrantConstantTime(receivedToken64, magicOk);
            Arrays.fill(receivedToken64, (byte) 0);
            if (matched == null) {
                sendRejectedAckQuietly(out);
                if (retroStore != null) {
                    retroStore.recordSecurity(
                            "DESKTOP_MIRROR",
                            "AUTH_REJECTED",
                            "Rejected desktop console attach handshake (invalid, expired, or replayed token)");
                }
                return;
            }

            int rawCols = ((hs[70] & 0xFF) << 8) | (hs[71] & 0xFF);
            int rawRows = ((hs[72] & 0xFF) << 8) | (hs[73] & 0xFF);
            int safeCols = clampCols(rawCols);
            int safeRows = clampRows(rawRows);

            ActiveMirrorClient client = new ActiveMirrorClient(
                    matched.sessionId,
                    matched.closeSessionOnWindowExit,
                    socket,
                    out);

            boolean subscribed;
            synchronized (client.writeLock) {
                client.sendAckAccepted();
                activeClients.add(client);
                registered = client;
                try {
                    host.resizeSession(matched.sessionId, safeCols, safeRows);
                } catch (NoSuchElementException | IOException ignored) {
                }
                subscribed = host.subscribeMirror(matched.sessionId, initialReplayBytes, client.chunkConsumer);
            }

            if (!subscribed) {
                client.sendExitAndClose(0);
                return;
            }

            socket.setSoTimeout(STREAM_SO_TIMEOUT_MS);
            while (!closed.get() && !client.streamClosed.get()) {
                int opcode = in.read();
                if (opcode < 0) {
                    break;
                }
                int payloadLen = in.readInt();
                if (payloadLen < 0 || payloadLen > MAX_FRAME_PAYLOAD_BYTES) {
                    throw new IOException("ROGDM1 frame payload out of bounds: " + payloadLen);
                }
                byte[] payload = (payloadLen == 0) ? new byte[0] : new byte[payloadLen];
                if (payloadLen > 0) {
                    in.readFully(payload);
                }
                switch ((byte) opcode) {
                    case OP_DATA -> {
                        if (payload.length > 0) {
                            try {
                                host.sendInput(matched.sessionId, payload);
                            } catch (NoSuchElementException e) {
                                client.sendExitAndClose(0);
                                return;
                            }
                        }
                    }
                    case OP_RESIZE -> {
                        if (payload.length != 4) {
                            throw new IOException("ROGDM1 OP_RESIZE requires 4-byte payload");
                        }
                        int c = clampCols(((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF));
                        int r = clampRows(((payload[2] & 0xFF) << 8) | (payload[3] & 0xFF));
                        try {
                            host.resizeSession(matched.sessionId, c, r);
                        } catch (NoSuchElementException ignored) {
                        }
                    }
                    case OP_PING -> client.sendPongQuietly(payload);
                    case OP_PONG -> {
                    }
                    case OP_WINDOW_CLOSED -> {
                        return;
                    }
                    default -> throw new IOException("Unsupported ROGDM1 client opcode: " + opcode);
                }
            }
        } catch (EOFException | SocketException ignored) {
        } catch (IOException ignored) {
        } finally {
            try {
                if (registered != null) {
                    activeClients.remove(registered);
                    host.unsubscribeMirror(registered.sessionId, registered.chunkConsumer);
                    registered.closeSocketQuietly();
                    if (!closed.get()
                            && registered.closeSessionOnWindowExit
                            && !registered.serverTerminatedFirst.get()) {
                        host.onDesktopWindowClosed(registered.sessionId);
                    }
                } else {
                    closeSocketRaw(socket);
                }
            } finally {
                activeClientCount.decrementAndGet();
            }
        }
    }

    private PendingAttachGrant verifyAndConsumeGrantConstantTime(byte[] receivedToken64, boolean magicOk) {
        long nowNanos = System.nanoTime();
        PendingAttachGrant candidateMatch = null;
        for (PendingAttachGrant grant : pendingGrants.values()) {
            boolean tokenEq = MessageDigest.isEqual(grant.tokenAscii64, receivedToken64);
            boolean unexpired = (nowNanos - grant.expiresAtNanos) <= 0L;
            if (magicOk && tokenEq && unexpired && candidateMatch == null) {
                candidateMatch = grant;
            }
        }
        if (candidateMatch == null) {
            return null;
        }
        pendingGrants.remove(candidateMatch.grantId, candidateMatch);
        deleteTokenFileQuietly(candidateMatch.tokenFile);
        Arrays.fill(candidateMatch.tokenAscii64, (byte) 0);
        if (!candidateMatch.consumed.compareAndSet(false, true)) {
            return null;
        }
        return candidateMatch;
    }

    private void maintenanceLoop() {
        long lastPingAtMs = System.currentTimeMillis();
        while (!closed.get()) {
            try {
                Thread.sleep(1_000L);
            } catch (InterruptedException e) {
                return;
            }
            if (closed.get()) {
                return;
            }
            reapExpiredGrants();
            long nowMs = System.currentTimeMillis();
            if (nowMs - lastPingAtMs >= PING_INTERVAL_MS) {
                lastPingAtMs = nowMs;
                for (ActiveMirrorClient client : activeClients) {
                    client.sendPingQuietly();
                }
            }
        }
    }

    void reapExpiredGrants() {
        long nowNanos = System.nanoTime();
        List<PendingAttachGrant> expired = new ArrayList<>();
        for (Map.Entry<String, PendingAttachGrant> entry : pendingGrants.entrySet()) {
            PendingAttachGrant g = entry.getValue();
            if ((nowNanos - g.expiresAtNanos) > 0L) {
                if (pendingGrants.remove(entry.getKey(), g)) {
                    expired.add(g);
                }
            }
        }
        for (PendingAttachGrant g : expired) {
            deleteTokenFileQuietly(g.tokenFile);
            Arrays.fill(g.tokenAscii64, (byte) 0);
            if (g.consumed.compareAndSet(false, true) && retroStore != null) {
                retroStore.recordWarn(
                        "DESKTOP_GUI",
                        "ATTACH_GRANT_EXPIRED",
                        "Desktop mirror attach grant expired without GUI client connection");
            }
        }
    }

    private void revokePendingGrantsForSession(String sessionId) {
        for (Map.Entry<String, PendingAttachGrant> entry : pendingGrants.entrySet()) {
            PendingAttachGrant g = entry.getValue();
            if (sessionId.equals(g.sessionId) && pendingGrants.remove(entry.getKey(), g)) {
                g.consumed.set(true);
                deleteTokenFileQuietly(g.tokenFile);
                Arrays.fill(g.tokenAscii64, (byte) 0);
            }
        }
    }

    private static void sendRejectedAckQuietly(DataOutputStream out) {
        try {
            out.write(SERVER_ACK_MAGIC);
            out.writeByte(ACK_REJECTED);
            out.writeByte(0x00);
            out.flush();
        } catch (IOException ignored) {
        }
    }

    private static void deleteTokenFileQuietly(Path file) {
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
            }
        }
    }

    private static void closeSocketRaw(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static int clampCols(int cols) {
        if (cols <= 0) {
            return 80;
        }
        return Math.max(
                AnsiTerminalBuffer.MIN_TERMINAL_COLS,
                Math.min(AnsiTerminalBuffer.MAX_TERMINAL_COLS, cols));
    }

    private static int clampRows(int rows) {
        if (rows <= 0) {
            return 24;
        }
        return Math.max(
                AnsiTerminalBuffer.MIN_TERMINAL_ROWS,
                Math.min(AnsiTerminalBuffer.MAX_TERMINAL_ROWS, rows));
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        maintenanceThread.interrupt();
        try {
            serverSocket.close();
        } catch (IOException ignored) {
        }
        for (PendingAttachGrant g : pendingGrants.values()) {
            g.consumed.set(true);
            deleteTokenFileQuietly(g.tokenFile);
            Arrays.fill(g.tokenAscii64, (byte) 0);
        }
        pendingGrants.clear();
        for (ActiveMirrorClient client : activeClients) {
            client.sendExitAndClose(0);
        }
        activeClients.clear();
    }
}
