package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.ClockSkewValidator;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.WsEnvelope;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Serial;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/**
 * Pure-Java 17 RFC 6455 WebSocket server running directly over TLS 1.3 SPKI-pinned mutual-TLS
 * ({@link SSLServerSocket}) and optional loopback mandatory-E2EE relay ({@link PinnedEcdhE2eeChannel}),
 * enforcing locked-build {@code transcriptHmacHex} + {@code >=32-hex} anti-replay nonces (RETRO-CARBON-07),
 * causal per-session output-before-exit frame ordering while preserving {@code ADV1-09} priority
 * {@code PONG} responses (RETRO-CARBON-08), sequence-watermarked reconnect delta catch-up, and proactive
 * server heartbeat eviction.
 */
public final class MtlsWebSocketServer implements AutoCloseable {

    public static final String RFC6455_ACCEPT_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    public static final int MAX_FRAME_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB DoS cap
    public static final int MAX_HTTP_HEADER_BYTES = 32 * 1024;
    public static final int MAX_HTTP_HEADER_LINE_BYTES = 8 * 1024;
    public static final long AUTH_HELLO_DEADLINE_MS = 5_000L;
    public static final int POST_AUTH_READ_TIMEOUT_MS = 120_000;
    public static final int DEFAULT_MAX_CONCURRENT_HANDSHAKES = 64;
    public static final long DEFAULT_PONG_TIMEOUT_MS = 15_000L;

    private static final int WS_OP_CONTINUATION = 0x0;
    private static final int WS_OP_TEXT = 0x1;
    private static final int WS_OP_BINARY = 0x2;
    private static final int WS_OP_CLOSE = 0x8;
    private static final int WS_OP_PING = 0x9;
    private static final int WS_OP_PONG = 0xA;

    private static final int WS_CLOSE_NORMAL = 1000;
    private static final int WS_CLOSE_PROTOCOL_ERROR = 1002;
    private static final int WS_CLOSE_POLICY_VIOLATION = 1008;
    private static final int WS_CLOSE_MESSAGE_TOO_BIG = 1009;

    private static final long NONCE_REPLAY_WINDOW_MS = 120_000L;
    private static final long AUTH_TIMESTAMP_SKEW_WINDOW_MS = 60_000L;
    private static final int MAX_TRACKED_AUTH_NONCES = 4096;
    private static final int MIN_AUTH_NONCE_HEX_CHARS = 32;

    public record ExternalTunnelHealth(
            boolean cloudflaredAlive,
            long lastBeaconPublishAtMs,
            String lastBeaconStatus) {
        public static ExternalTunnelHealth idle() {
            return new ExternalTunnelHealth(false, 0L, "IDLE");
        }
    }

    private final BuildLockConfig config;
    private final SSLServerSocket serverSocket;
    private final KernelArpMacGate arpMacGate;
    private final GoogleOidcVerifier oidcVerifier;
    private final PtySessionManager ptyManager;
    private final ServerRetrospectiveStore retroStore;
    private final Supplier<ExternalTunnelHealth> tunnelHealthSupplier;

    private final long authDeadlineMs;
    private final int postAuthIdleTimeoutMs;
    private volatile long pingIntervalMs;
    private volatile long pongTimeoutMs;
    private final long serverStartedAtMs = System.currentTimeMillis();

    private final Semaphore handshakePermits;
    private final ExecutorService connectionPool;
    private final ScheduledExecutorService heartbeatScheduler;
    private final Set<ClientConnection> authenticatedClients = ConcurrentHashMap.newKeySet();
    private final Set<Socket> openSockets = ConcurrentHashMap.newKeySet();
    private final ClockSkewValidator.NonceReplayCache authNonceCache =
            new ClockSkewValidator.NonceReplayCache(MAX_TRACKED_AUTH_NONCES, NONCE_REPLAY_WINDOW_MS);
    private final ClockSkewValidator.NonceReplayCache e2eeNonceCache =
            new ClockSkewValidator.NonceReplayCache(MAX_TRACKED_AUTH_NONCES, NONCE_REPLAY_WINDOW_MS);
    private final SecureRandom secureRandom = new SecureRandom();
    private final AtomicLong totalDroppedOutputBytes = new AtomicLong(0L);
    private final AtomicLong totalEvictedChunkCount = new AtomicLong(0L);
    private final ThreadLocal<ClientConnection> suppressListBroadcastForCaller = new ThreadLocal<>();

    private final PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity;
    private ServerSocket loopbackRelaySocket;
    private Thread relayAcceptThread;
    private final Consumer<List<SessionSummary>> sessionListBroadcastHook;
    private final Consumer<String> newSessionAutoAttachHook;
    private final BiConsumer<String, Integer> sessionExitBroadcastHook;
    private final PtySessionManager.SessionAlertListener sessionAlertBroadcastHook;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private volatile boolean pauseOutputDrainForTesting = false;
    private Thread acceptThread;

    public MtlsWebSocketServer(
            BuildLockConfig config,
            SSLContext sslContext,
            int port,
            InetAddress bindAddress,
            KernelArpMacGate arpMacGate,
            GoogleOidcVerifier oidcVerifier,
            PtySessionManager ptyManager) throws IOException {
        this(config, sslContext, port, bindAddress, arpMacGate, oidcVerifier, ptyManager, null);
    }

    public MtlsWebSocketServer(
            BuildLockConfig config,
            SSLContext sslContext,
            int port,
            InetAddress bindAddress,
            KernelArpMacGate arpMacGate,
            GoogleOidcVerifier oidcVerifier,
            PtySessionManager ptyManager,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity) throws IOException {
        this(
                config,
                sslContext,
                port,
                bindAddress,
                arpMacGate,
                oidcVerifier,
                ptyManager,
                serverIdentity,
                null,
                ServerRetrospectiveStore.inMemory(),
                ExternalTunnelHealth::idle);
    }

    public MtlsWebSocketServer(
            BuildLockConfig config,
            SSLContext sslContext,
            int port,
            InetAddress bindAddress,
            KernelArpMacGate arpMacGate,
            GoogleOidcVerifier oidcVerifier,
            PtySessionManager ptyManager,
            PinnedEcdhE2eeChannel.IdentityMaterial serverIdentity,
            RuntimeDaemonConfig runtimeConfig,
            ServerRetrospectiveStore retroStore,
            Supplier<ExternalTunnelHealth> tunnelHealthSupplier) throws IOException {
        this.serverIdentity = serverIdentity;
        this.config = Objects.requireNonNull(config, "config must not be null");
        Objects.requireNonNull(sslContext, "sslContext must not be null");
        this.arpMacGate = Objects.requireNonNull(arpMacGate, "arpMacGate must not be null");
        this.oidcVerifier = Objects.requireNonNull(oidcVerifier, "oidcVerifier must not be null");
        this.ptyManager = Objects.requireNonNull(ptyManager, "ptyManager must not be null");
        this.retroStore = (retroStore == null) ? ServerRetrospectiveStore.inMemory() : retroStore;
        this.tunnelHealthSupplier = (tunnelHealthSupplier == null)
                ? ExternalTunnelHealth::idle
                : tunnelHealthSupplier;

        this.authDeadlineMs = (runtimeConfig != null)
                ? runtimeConfig.authDeadlineMs()
                : AUTH_HELLO_DEADLINE_MS;
        this.postAuthIdleTimeoutMs = (runtimeConfig != null)
                ? runtimeConfig.idleTimeoutMs()
                : POST_AUTH_READ_TIMEOUT_MS;
        this.pingIntervalMs = (runtimeConfig != null)
                ? runtimeConfig.pingIntervalMs()
                : RuntimeDaemonConfig.DEFAULT_PING_INTERVAL_MS;
        this.pongTimeoutMs = DEFAULT_PONG_TIMEOUT_MS;
        this.handshakePermits = new Semaphore(DEFAULT_MAX_CONCURRENT_HANDSHAKES);

        this.serverSocket = PinnedMtlsFactory.createPinnedServerSocket(sslContext, port, 32, bindAddress);
        this.connectionPool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "rogterm-ws-conn");
            t.setDaemon(true);
            return t;
        });
        this.heartbeatScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "rogterm-ws-heartbeat");
            t.setDaemon(true);
            return t;
        });
        this.heartbeatScheduler.scheduleWithFixedDelay(
                this::sweepClientHeartbeatsSafe,
                250L,
                250L,
                TimeUnit.MILLISECONDS);

        this.sessionListBroadcastHook = summaries -> {
            ClientConnection excluded = suppressListBroadcastForCaller.get();
            WsEnvelope listFrame = WsEnvelope.sessionList(null, summaries);
            for (ClientConnection client : authenticatedClients) {
                if (client != excluded) {
                    client.enqueueFrame(listFrame);
                }
            }
        };
        this.newSessionAutoAttachHook = sessionId -> {
            for (ClientConnection client : authenticatedClients) {
                if (client.attachNewSessionQuietlyIfArmed(sessionId)) {
                    continue;
                }
                PtySessionManager.SubscribeReplayOutcome outcome = ptyManager.subscribeIfAbsentWithTailReplayOutcome(
                        sessionId, ptyManager.initialTailReplayBytes(), client.outputListener);
                if (outcome.subscribed()) {
                    client.enqueueReplayCompleteMarker(sessionId, outcome.truncated(), outcome.endOffset());
                }
            }
        };
        this.sessionExitBroadcastHook = (sessionId, exitCode) -> {
            long finalWatermark = ptyManager.currentOutputWatermark(sessionId);
            for (ClientConnection client : authenticatedClients) {
                client.onSessionExited(sessionId);
                client.enqueueCausalSessionControlFrame(
                        WsEnvelope.sessionExited(sessionId, exitCode),
                        sessionId,
                        finalWatermark);
            }
        };
        this.sessionAlertBroadcastHook = alert -> {
            if (WsEnvelope.ALERT_SESSION_EXITED.equals(alert.alertKind()) && alert.sessionId() != null) {
                long finalWatermark = ptyManager.currentOutputWatermark(alert.sessionId());
                for (ClientConnection client : authenticatedClients) {
                    client.enqueueCausalSessionControlFrame(alert, alert.sessionId(), finalWatermark);
                }
            } else {
                broadcastToAuthenticated(alert);
            }
        };
        this.ptyManager.addSessionListListener(this.sessionListBroadcastHook);
        this.ptyManager.addNewSessionListener(this.newSessionAutoAttachHook);
        this.ptyManager.addSessionExitListener(this.sessionExitBroadcastHook);
        this.ptyManager.addSessionAlertListener(this.sessionAlertBroadcastHook);
    }

    public int boundPort() {
        return serverSocket.getLocalPort();
    }

    public int activeClientCount() {
        return authenticatedClients.size();
    }

    void setHeartbeatIntervalsForTesting(long pingIntervalMillis, long pongTimeoutMillis) {
        this.pingIntervalMs = Math.max(50L, pingIntervalMillis);
        this.pongTimeoutMs = Math.max(50L, pongTimeoutMillis);
    }

    void setPauseOutputWriterForTesting(boolean paused) {
        this.pauseOutputDrainForTesting = paused;
        if (!paused) {
            for (ClientConnection client : authenticatedClients) {
                client.wakeWriterForTesting();
            }
        }
    }

    public int boundRelayPort() {
        return loopbackRelaySocket != null ? loopbackRelaySocket.getLocalPort() : -1;
    }

    public int startLoopbackInternetRelay(int relayPort) throws IOException {
        if (serverIdentity == null) {
            throw new IllegalStateException("serverIdentity is required to run mandatory-E2EE Internet relay");
        }
        this.loopbackRelaySocket = new ServerSocket(relayPort, 32, InetAddress.getLoopbackAddress());
        this.relayAcceptThread = new Thread(
                this::relayAcceptLoop,
                "rogterm-e2ee-relay-" + loopbackRelaySocket.getLocalPort());
        this.relayAcceptThread.setDaemon(true);
        this.relayAcceptThread.start();
        return loopbackRelaySocket.getLocalPort();
    }

    private void sweepClientHeartbeatsSafe() {
        if (closed.get()) {
            return;
        }
        long nowNanos = System.nanoTime();
        long pingIntervalNanos = TimeUnit.MILLISECONDS.toNanos(this.pingIntervalMs);
        long pongWaitNanos = TimeUnit.MILLISECONDS.toNanos(this.pongTimeoutMs);

        for (ClientConnection client : authenticatedClients) {
            if (client.writerClosed.get()) {
                continue;
            }
            long deadline = client.awaitingPongDeadlineNanos;
            if (deadline != 0L) {
                if ((nowNanos - deadline) >= 0L) {
                    retroStore.recordWarn("WS", "HEARTBEAT_EVICT", "Evicted unresponsive WebSocket peer");
                    client.releaseActiveMobileSizeIfNeeded();
                    client.shutdownWriter();
                    closeQuietly(client.socket);
                }
            } else if ((nowNanos - client.lastInboundFrameAtNanos) >= pingIntervalNanos) {
                client.awaitingPongDeadlineNanos = nowNanos + pongWaitNanos;
                client.sendProactivePingSafe();
            }
        }
    }

    private void relayAcceptLoop() {
        while (!closed.get() && loopbackRelaySocket != null && !loopbackRelaySocket.isClosed()) {
            final Socket rawSock;
            try {
                rawSock = loopbackRelaySocket.accept();
            } catch (IOException e) {
                if (closed.get()) break;
                continue;
            }
            if (!rawSock.getInetAddress().isLoopbackAddress()) {
                closeQuietly(rawSock);
                continue;
            }
            if (!handshakePermits.tryAcquire()) {
                retroStore.recordWarn("WS", "HANDSHAKE_SHED", "Relay handshake concurrency cap reached");
                closeQuietly(rawSock);
                continue;
            }
            openSockets.add(rawSock);
            connectionPool.submit(() -> handleLoopbackE2eeSocket(rawSock));
        }
    }

    private void handleLoopbackE2eeSocket(Socket rawSocket) {
        ClientConnection clientConn = null;
        boolean permitReleased = false;
        try (Socket sock = rawSocket) {
            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            long authDeadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(authDeadlineMs);
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            performHttpWebSocketUpgrade(in, out);
            clientConn = new ClientConnection(sock, in, out);

            // Mandatory Step 1 on Internet WSS Relay: SPKI-Pinned ECDH P-256 + AES-256-GCM E2EE Handshake!
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            String initJson = clientConn.readNextRawTextFrame(authDeadlineNanos);
            if (initJson == null) {
                return;
            }
            String hkdfContext = config.installationSaltHex() + "|" + config.rogHardwareLockHash();
            PinnedEcdhE2eeChannel.ServerHandshakeResult hs = PinnedEcdhE2eeChannel.acceptClientHandshake(
                    initJson,
                    serverIdentity,
                    config.pinnedClientSpkiSha256Hex(),
                    hkdfContext,
                    System.currentTimeMillis(),
                    e2eeNonceCache);
            clientConn.writeRawTextDirect(hs.replyFrameJson());
            clientConn.enableE2eeChannel(hs.channel(), serverIdentity.spkiSha256Hex());

            // Mandatory Step 2 (inside AES-256-GCM E2EE): Google OIDC + Phone Hardware Seal AUTH_HELLO
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            WsEnvelope firstFrame = clientConn.readNextDataWsEnvelope(authDeadlineNanos);
            if (firstFrame == null) return;
            if (!WsEnvelope.TYPE_AUTH_HELLO.equals(firstFrame.type())) {
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        firstFrame.requestId(), "AUTH_REQUIRED", "AUTH_HELLO required inside E2EE channel"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "AUTH_HELLO required");
                return;
            }
            if (!authenticateHello(clientConn, firstFrame, serverIdentity.spkiSha256Hex())) {
                return;
            }

            handshakePermits.release();
            permitReleased = true;

            sock.setSoTimeout(postAuthIdleTimeoutMs);
            completePostAuthHandshakeAndSubscribe(
                    clientConn,
                    firstFrame,
                    serverIdentity.spkiSha256Hex(),
                    "rog-server authenticated (Internet E2EE)");
            clientConn.runPostAuthDispatchLoop();
        } catch (Exception | StackOverflowError ignored) {
            // Drop immediately on any E2EE SPKI / GCM / OIDC / timeout / malformed pre-auth violation
        } finally {
            if (!permitReleased) {
                handshakePermits.release();
            }
            openSockets.remove(rawSocket);
            if (clientConn != null) {
                authenticatedClients.remove(clientConn);
                clientConn.releaseActiveMobileSizeIfNeeded();
                ptyManager.unsubscribeAll(clientConn.outputListener);
                clientConn.shutdownWriter();
            }
            closeQuietly(rawSocket);
        }
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        acceptThread = new Thread(this::acceptLoop, "rogterm-mtls-accept-" + boundPort());
        acceptThread.setDaemon(false);
        acceptThread.start();
    }

    public void awaitTermination() throws InterruptedException {
        Thread t = this.acceptThread;
        if (t != null) {
            t.join();
        }
    }

    private void acceptLoop() {
        while (!closed.get()) {
            final SSLSocket sslSocket;
            try {
                sslSocket = (SSLSocket) serverSocket.accept();
            } catch (SocketException e) {
                if (closed.get()) {
                    break;
                }
                continue;
            } catch (IOException e) {
                if (closed.get()) {
                    break;
                }
                continue;
            }

            if (!handshakePermits.tryAcquire()) {
                retroStore.recordWarn("WS", "HANDSHAKE_SHED", "Direct mTLS handshake concurrency cap reached");
                closeQuietly(sslSocket);
                continue;
            }

            openSockets.add(sslSocket);
            connectionPool.submit(() -> handleAcceptedSocket(sslSocket));
        }
    }

    private void handleAcceptedSocket(SSLSocket sslSocket) {
        ClientConnection clientConn = null;
        boolean permitReleased = false;
        try (SSLSocket sock = sslSocket) {
            // Gate 1 (off accept thread so slow PBKDF2 / ip neigh never stalls acceptLoop!):
            KernelArpMacGate.GateDecision arpDecision = arpMacGate.evaluate(sock.getInetAddress());
            if (arpDecision instanceof KernelArpMacGate.GateDecision.Rejected rejected) {
                retroStore.recordSecurity("ARP_GATE_1", "PEER_REJECTED", rejected.reason());
                return;
            }

            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            sock.setEnabledProtocols(new String[]{PinnedMtlsFactory.TLS_PROTOCOL});
            sock.setNeedClientAuth(true);

            long authDeadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(authDeadlineMs);
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);

            // Gate 2: Mutual TLS 1.3 handshake + defense-in-depth SPKI pin check
            sock.startHandshake();
            verifyPostHandshakeSessionPin(sock);

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            // Gate 3: RFC 6455 HTTP/1.1 WebSocket Upgrade within remaining deadline
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            performHttpWebSocketUpgrade(in, out);

            clientConn = new ClientConnection(sock, in, out);

            // Gate 4: Mandatory AUTH_HELLO frame within remaining deadline (zero PTY access before!)
            applyRemainingDeadlineTimeout(sock, authDeadlineNanos);
            WsEnvelope firstFrame = clientConn.readNextDataWsEnvelope(authDeadlineNanos);
            if (firstFrame == null) {
                return;
            }
            if (!WsEnvelope.TYPE_AUTH_HELLO.equals(firstFrame.type())) {
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        firstFrame.requestId(), "AUTH_REQUIRED", "AUTH_HELLO required before PTY access"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "AUTH_HELLO required");
                return;
            }

            String serverSpkiHex = extractLocalServerSpkiHex(sock);
            if (!authenticateHello(clientConn, firstFrame, serverSpkiHex)) {
                return;
            }

            handshakePermits.release();
            permitReleased = true;

            sock.setSoTimeout(postAuthIdleTimeoutMs);
            completePostAuthHandshakeAndSubscribe(
                    clientConn,
                    firstFrame,
                    serverSpkiHex,
                    "rog-server authenticated");
            clientConn.runPostAuthDispatchLoop();
        } catch (SocketTimeoutException e) {
            if (clientConn != null && !clientConn.isAuthenticated()) {
                clientConn.trySendPolicyTimeoutClose();
            }
        } catch (WebSocketProtocolException e) {
            if (clientConn != null) {
                clientConn.sendCloseSafe(e.closeCode, e.getMessage());
            }
        } catch (IOException | RuntimeException | StackOverflowError ignored) {
            // Connection dropped immediately on TLS/SPKI/upgrade/security/malformed-frame failure.
        } finally {
            if (!permitReleased) {
                handshakePermits.release();
            }
            openSockets.remove(sslSocket);
            if (clientConn != null) {
                authenticatedClients.remove(clientConn);
                clientConn.releaseActiveMobileSizeIfNeeded();
                ptyManager.unsubscribeAll(clientConn.outputListener);
                clientConn.shutdownWriter();
            }
            closeQuietly(sslSocket);
        }
    }

    private void completePostAuthHandshakeAndSubscribe(
            ClientConnection clientConn,
            WsEnvelope firstFrame,
            String serverSpkiHex,
            String welcomeMessage) {
        List<SessionSummary> initialSessions = ptyManager.listSessions(true);
        byte[] srvNonceBytes = new byte[16];
        secureRandom.nextBytes(srvNonceBytes);
        String serverNonceHex = LockHashEngine.encodeHex(srvNonceBytes);
        String clientNonceHex = firstFrame.nonceHex() != null ? firstFrame.nonceHex() : "";
        String macProofTranscript =
                "AUTH_OK|" + clientNonceHex + "|" + serverNonceHex + "|" + serverSpkiHex;
        String rogMacProofHmacHex = LockHashEngine.hmacSha256Hex(
                LockHashEngine.decodeHex(config.rogHardwareLockHash()), macProofTranscript);
        long nowMs = System.currentTimeMillis();

        clientConn.enqueueFrame(WsEnvelope.authOkWithServerTime(
                firstFrame.requestId(),
                initialSessions,
                welcomeMessage,
                serverNonceHex,
                rogMacProofHmacHex,
                nowMs));

        Map<String, Long> resumeWatermarks = firstFrame.resumeWatermarks();
        int tailCap = ptyManager.initialTailReplayBytes();
        Set<String> subscribedIds = new HashSet<>(initialSessions.size() + 4);

        for (SessionSummary summary : initialSessions) {
            String sid = summary.sessionId();
            subscribedIds.add(sid);
            Long wm = (resumeWatermarks != null) ? resumeWatermarks.get(sid) : null;
            PtySessionManager.SubscribeReplayOutcome outcome = (wm != null && wm >= 0L)
                    ? ptyManager.subscribeFromResumeWatermark(sid, wm, tailCap, clientConn.outputListener)
                    : ptyManager.subscribeWithTailReplayOutcome(sid, tailCap, clientConn.outputListener);
            if (outcome.subscribed()) {
                clientConn.enqueueReplayCompleteMarker(sid, outcome.truncated(), outcome.endOffset());
            }
        }

        // RETRO-CARBON-08 & Stage5-A01: Catch up any session in resumeWatermarks that exited while client was offline
        // BEFORE enqueuing the initial SESSION_LIST, and barrier SESSION_LIST behind all queued SESSION_EXITED frames.
        boolean caughtUpAnyOfflineExited = false;
        if (resumeWatermarks != null && !resumeWatermarks.isEmpty()) {
            for (Map.Entry<String, Long> entry : resumeWatermarks.entrySet()) {
                String resumeSid = entry.getKey();
                Long wm = entry.getValue();
                if (resumeSid == null || resumeSid.isBlank() || wm == null || wm < 0L || subscribedIds.contains(resumeSid)) {
                    continue;
                }
                ClientConnection connRef = clientConn;
                Optional<PtySessionManager.ExitedScrollbackSnapshot> exitedOpt =
                        ptyManager.catchUpOfflineExitedSession(
                                resumeSid,
                                wm,
                                tailCap,
                                new PtySessionManager.QuietResumeConsumer() {
                                    @Override
                                    public void onCatchup(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete) {
                                        onCatchupWatermarked(
                                                chunk,
                                                isReplay,
                                                partialReplay,
                                                replayComplete,
                                                ClientConnection.UNWATERMARKED_OFFSET,
                                                ClientConnection.UNWATERMARKED_OFFSET);
                                    }

                                    @Override
                                    public void onCatchupWatermarked(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete,
                                            long startOffset,
                                            long endOffset) {
                                        if (replayComplete) {
                                            connRef.enqueueReplayCompleteMarker(resumeSid, partialReplay, endOffset);
                                        } else {
                                            connRef.enqueueSessionOutputWatermarked(
                                                    resumeSid, chunk, isReplay, partialReplay, startOffset, endOffset);
                                        }
                                    }
                                });
                if (exitedOpt.isPresent()) {
                    caughtUpAnyOfflineExited = true;
                    PtySessionManager.ExitedScrollbackSnapshot exited = exitedOpt.get();
                    clientConn.enqueueCausalSessionControlFrame(
                            WsEnvelope.sessionExited(resumeSid, exited.exitCode()),
                            resumeSid,
                            exited.totalBytesWritten());
                }
            }
        }

        clientConn.enqueueCausalSessionControlFrame(
                WsEnvelope.sessionList(firstFrame.requestId(), initialSessions),
                caughtUpAnyOfflineExited ? ClientConnection.CAUSAL_BARRIER_ALL_PRECEDING : null,
                0L);

        // Replay any missed recent alerts after lastAlertSeq
        if (firstFrame.lastAlertSeq() != null && firstFrame.lastAlertSeq() >= 0L) {
            for (WsEnvelope missedAlert : ptyManager.recentAlertsAfterSeq(firstFrame.lastAlertSeq(), nowMs)) {
                clientConn.enqueueFrame(missedAlert);
            }
        }
        clientConn.startWriterThread();

        authenticatedClients.add(clientConn);
        List<SessionSummary> postAddSessions = ptyManager.listSessions(false);
        boolean anyMissed = false;
        for (SessionSummary summary : postAddSessions) {
            String sid = summary.sessionId();
            if (subscribedIds.add(sid)) {
                anyMissed = true;
                PtySessionManager.SubscribeReplayOutcome outcome = ptyManager.subscribeIfAbsentWithTailReplayOutcome(
                        sid, tailCap, clientConn.outputListener);
                if (outcome.subscribed()) {
                    clientConn.enqueueReplayCompleteMarker(sid, outcome.truncated(), outcome.endOffset());
                }
            }
        }
        if (anyMissed) {
            clientConn.enqueueFrame(WsEnvelope.sessionList(null, postAddSessions));
        }
        retroStore.recordInfo(
                "AUTH",
                "CLIENT_AUTHENTICATED",
                clientConn.e2eeChannel != null ? "Internet E2EE session established" : "Direct mTLS 1.3 session established");
    }

    private static String extractLocalServerSpkiHex(SSLSocket sock) {
        Certificate[] localCerts = sock.getSession().getLocalCertificates();
        if (localCerts != null && localCerts.length > 0 && localCerts[0] instanceof X509Certificate x509) {
            return PinnedMtlsFactory.computeSpkiSha256Hex(x509);
        }
        return "";
    }

    /**
     * Enforces mandatory locked-build transcript HMAC + {@code >=32-hex} nonce anti-replay
     * (RETRO-CARBON-07), overflow-safe clock skew via {@link ClockSkewValidator}, device seal hash,
     * and Google OIDC JWT verification.
     */
    private boolean authenticateHello(ClientConnection clientConn, WsEnvelope hello, String serverSpkiHex)
            throws IOException {
        boolean hasTranscriptHmac = hello.transcriptHmacHex() != null && !hello.transcriptHmacHex().isBlank();
        if (config.lockedBuild()) {
            if (!hasTranscriptHmac) {
                retroStore.recordSecurity("AUTH", "MISSING_TRANSCRIPT_HMAC", "Locked build rejected unsigned AUTH_HELLO");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(),
                        "MISSING_TRANSCRIPT_HMAC",
                        "Locked build requires AUTH_HELLO transcriptHmacHex"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Missing transcript HMAC");
                return false;
            }
            if (hello.timestampMs() == null) {
                retroStore.recordSecurity("AUTH", "MISSING_TIMESTAMP", "Locked build rejected timeless AUTH_HELLO");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(),
                        "CLOCK_SKEW",
                        "Locked build requires AUTH_HELLO timestampMs"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Missing timestampMs");
                return false;
            }
            if (hello.nonceHex() == null || !isValidHexAtLeast(hello.nonceHex(), MIN_AUTH_NONCE_HEX_CHARS)) {
                retroStore.recordSecurity("AUTH", "INVALID_NONCE", "Locked build rejected short/non-hex AUTH_HELLO nonce");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(),
                        "INVALID_NONCE",
                        "Locked build requires >= 32-hex AUTH_HELLO nonceHex"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Invalid nonce");
                return false;
            }
        }

        if (hasTranscriptHmac) {
            long nowMs = System.currentTimeMillis();
            Long tsObj = hello.timestampMs();
            if (tsObj == null
                    || !ClockSkewValidator.isWithinSymmetricWindow(nowMs, tsObj, AUTH_TIMESTAMP_SKEW_WINDOW_MS)) {
                retroStore.recordSecurity("AUTH", "CLOCK_SKEW", "AUTH_HELLO timestamp outside 60s window");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(), "CLOCK_SKEW", "AUTH_HELLO timestamp outside 60s replay window"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Clock skew");
                return false;
            }
            long ts = tsObj;
            String expectedTranscript = "AUTH_HELLO|"
                    + (hello.idToken() == null ? "" : hello.idToken()) + "|"
                    + (hello.clientAndroidIdHash() == null ? "" : hello.clientAndroidIdHash()) + "|"
                    + (hello.clientDeviceSealHash() == null ? "" : hello.clientDeviceSealHash()) + "|"
                    + ts + "|"
                    + (hello.nonceHex() == null ? "" : hello.nonceHex()) + "|"
                    + serverSpkiHex;
            boolean validHmac = LockHashEngine.verifyHmacConstantTime(
                    LockHashEngine.decodeHex(config.installationSaltHex()),
                    expectedTranscript,
                    hello.transcriptHmacHex().trim());
            if (!validHmac) {
                retroStore.recordSecurity("AUTH", "BAD_TRANSCRIPT_HMAC", "AUTH_HELLO transcript HMAC mismatch");
                clientConn.writeFrameDirect(WsEnvelope.authError(
                        hello.requestId(), "BAD_TRANSCRIPT_HMAC", "AUTH_HELLO transcript HMAC mismatch"));
                clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Bad transcript HMAC");
                return false;
            }
            if (config.lockedBuild() || (hello.nonceHex() != null && !hello.nonceHex().isBlank())) {
                String rawNonce = hello.nonceHex() == null ? "" : hello.nonceHex().trim();
                ClockSkewValidator.NonceReplayCache.Verdict nonceVerdict =
                        authNonceCache.recordIfFresh(rawNonce, nowMs, MIN_AUTH_NONCE_HEX_CHARS);
                if (nonceVerdict == ClockSkewValidator.NonceReplayCache.Verdict.REPLAYED) {
                    retroStore.recordSecurity("AUTH", "NONCE_REPLAY", "AUTH_HELLO nonce replay blocked");
                    clientConn.writeFrameDirect(WsEnvelope.authError(
                            hello.requestId(), "NONCE_REPLAY", "AUTH_HELLO nonce replay detected"));
                    clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Nonce replay");
                    return false;
                }
                if (nonceVerdict == ClockSkewValidator.NonceReplayCache.Verdict.CACHE_FULL) {
                    retroStore.recordWarn("AUTH", "AUTH_BUSY", "AUTH_HELLO nonce replay cache saturated");
                    clientConn.writeFrameDirect(WsEnvelope.authError(
                            hello.requestId(), "AUTH_BUSY", "Authentication replay cache saturated; retry shortly"));
                    clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Auth busy");
                    return false;
                }
                if (nonceVerdict == ClockSkewValidator.NonceReplayCache.Verdict.INVALID_NONCE) {
                    retroStore.recordSecurity("AUTH", "INVALID_NONCE", "AUTH_HELLO nonce format rejected");
                    clientConn.writeFrameDirect(WsEnvelope.authError(
                            hello.requestId(), "INVALID_NONCE", "AUTH_HELLO nonceHex must be >= 32 hex chars"));
                    clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Invalid nonce");
                    return false;
                }
            }
        }

        boolean deviceMatched;
        if (hello.clientDeviceSealHash() != null && !hello.clientDeviceSealHash().isEmpty()) {
            deviceMatched = LockHashEngine.constantTimeEqualsHex(
                    hello.clientDeviceSealHash(), config.allowedPhoneDeviceHash())
                    || (hello.clientAndroidIdHash() != null
                    && LockHashEngine.constantTimeEqualsHex(
                            hello.clientAndroidIdHash(), config.allowedPhoneDeviceHash()));
        } else {
            deviceMatched = LockHashEngine.matchesConstantTime(
                    config.installationSaltHex(),
                    hello.deviceSeal(),
                    config.allowedPhoneDeviceHash(),
                    config.pbkdf2Iterations());
        }
        GoogleOidcVerifier.VerificationResult oidcResult = oidcVerifier.verify(hello.idToken());

        if (!deviceMatched) {
            retroStore.recordSecurity("AUTH", "DEVICE_LOCK_REJECTED", "Phone hardware seal rejected");
            clientConn.writeFrameDirect(WsEnvelope.authError(
                    hello.requestId(), "DEVICE_LOCK_REJECTED", "Phone hardware seal rejected"));
            clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "Device lock mismatch");
            return false;
        }
        if (oidcResult instanceof GoogleOidcVerifier.VerificationResult.Rejected rejected) {
            retroStore.recordSecurity("AUTH", "OIDC_REJECTED", rejected.reason());
            clientConn.writeFrameDirect(WsEnvelope.authError(
                    hello.requestId(), "OIDC_REJECTED", rejected.reason()));
            clientConn.sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "OIDC verification failed");
            return false;
        }
        clientConn.markAuthenticated();
        return true;
    }

    private static boolean isValidHexAtLeast(String raw, int minChars) {
        if (raw == null) {
            return false;
        }
        String s = raw.trim();
        if (s.length() < minChars || (s.length() & 1) != 0) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private WsEnvelope.ServerHealthSnapshot buildServerHealthSnapshot(ClientConnection conn) {
        Runtime rt = Runtime.getRuntime();
        long heapUsed = Math.max(0L, rt.totalMemory() - rt.freeMemory());
        long heapMax = rt.maxMemory();
        ExternalTunnelHealth ext = tunnelHealthSupplier.get();
        if (ext == null) {
            ext = ExternalTunnelHealth.idle();
        }
        String mode = (conn != null && conn.e2eeChannel != null) ? "INTERNET_E2EE" : "DIRECT_MTLS_1_3";
        return new WsEnvelope.ServerHealthSnapshot(
                RogDaemonMain.VERSION,
                Math.max(0L, System.currentTimeMillis() - serverStartedAtMs),
                mode,
                authenticatedClients.size(),
                heapUsed,
                heapMax,
                ptyManager.activeSessionsCount(),
                ptyManager.retainedExitedSessionsCount(),
                totalDroppedOutputBytes.get(),
                totalEvictedChunkCount.get(),
                ext.cloudflaredAlive(),
                ext.lastBeaconPublishAtMs(),
                ext.lastBeaconStatus(),
                oidcVerifier.jwksCacheAgeSeconds(),
                retroStore.recentEventSummaries(20));
    }

    private void verifyPostHandshakeSessionPin(SSLSocket sock) throws IOException {
        SSLSession session = sock.getSession();
        if (!PinnedMtlsFactory.TLS_PROTOCOL.equals(session.getProtocol())) {
            throw new SecurityException("Rejected non-TLSv1.3 session: " + session.getProtocol());
        }
        Certificate[] peerCerts = session.getPeerCertificates();
        if (peerCerts == null || peerCerts.length == 0 || !(peerCerts[0] instanceof X509Certificate leaf)) {
            throw new SecurityException("Peer certificate missing after mTLS handshake");
        }
        if (!PinnedMtlsFactory.verifySpkiPinConstantTime(leaf, config.pinnedClientSpkiSha256Hex())) {
            throw new SecurityException("Client SPKI SHA-256 pin check failed post-handshake");
        }
    }

    private static void applyRemainingDeadlineTimeout(Socket sock, long deadlineNanos) throws IOException {
        long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
        if (remainingMs <= 0) {
            throw new SocketTimeoutException("AUTH_HELLO deadline elapsed");
        }
        sock.setSoTimeout((int) Math.min(Integer.MAX_VALUE, Math.max(1L, remainingMs)));
    }

    static void performHttpWebSocketUpgrade(InputStream in, OutputStream out) throws IOException {
        byte[] rawHeaderBytes = readHttpHeadersBounded(in, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADER_LINE_BYTES);
        String headerBlock = new String(rawHeaderBytes, StandardCharsets.US_ASCII);
        String[] lines = headerBlock.split("\r\n");
        if (lines.length == 0) {
            throw new IOException("Empty HTTP Upgrade request");
        }
        String[] reqParts = lines[0].split(" ");
        if (reqParts.length < 3 || !"GET".equals(reqParts[0]) || !reqParts[2].startsWith("HTTP/1.1")) {
            writeHttpBadRequest(out, "400 Bad Request");
            throw new IOException("Invalid WebSocket HTTP Upgrade request line: " + lines[0]);
        }

        Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            headers.merge(name, value, (a, b) -> a + ", " + b);
        }

        String upgrade = headers.getOrDefault("upgrade", "");
        String connection = headers.getOrDefault("connection", "");
        String wsVersion = headers.getOrDefault("sec-websocket-version", "");
        String wsKey = headers.get("sec-websocket-key");

        boolean validUpgrade = "websocket".equalsIgnoreCase(upgrade.trim());
        boolean validConnection = Arrays.stream(connection.split(","))
                .map(String::trim)
                .anyMatch(tok -> "upgrade".equalsIgnoreCase(tok));
        boolean validVersion = "13".equals(wsVersion.trim());
        boolean validKey = isValidSecWebSocketKey(wsKey);

        if (!validUpgrade || !validConnection || !validVersion || !validKey) {
            writeHttpBadRequest(out, "400 Bad Request");
            throw new IOException("Malformed RFC 6455 Upgrade headers");
        }

        String acceptKey = computeSecWebSocketAccept(wsKey.trim());
        String response = "HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    public static String computeSecWebSocketAccept(String secWebSocketKey) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest(
                    (secWebSocketKey + RFC6455_ACCEPT_GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }

    private static boolean isValidSecWebSocketKey(String wsKey) {
        if (wsKey == null || wsKey.isBlank()) {
            return false;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(wsKey.trim());
            return decoded.length == 16;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static void writeHttpBadRequest(OutputStream out, String status) throws IOException {
        String resp = "HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    static byte[] readHttpHeadersBounded(InputStream in, int maxTotalBytes, int maxLineBytes) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(512);
        int state = 0; // matches \r\n\r\n
        int currentLineLen = 0;
        while (buf.size() < maxTotalBytes) {
            int b = in.read();
            if (b == -1) {
                throw new EOFException("EOF while reading HTTP Upgrade headers");
            }
            buf.write(b);
            if (b == '\n') {
                currentLineLen = 0;
            } else if (b != '\r') {
                currentLineLen++;
                if (currentLineLen > maxLineBytes) {
                    throw new IOException("HTTP Upgrade header line exceeded " + maxLineBytes + " bytes");
                }
            }
            state = switch (state) {
                case 0 -> (b == '\r') ? 1 : 0;
                case 1 -> (b == '\n') ? 2 : ((b == '\r') ? 1 : 0);
                case 2 -> (b == '\r') ? 3 : 0;
                case 3 -> (b == '\n') ? 4 : ((b == '\r') ? 1 : 0);
                default -> 0;
            };
            if (state == 4) {
                return buf.toByteArray();
            }
        }
        throw new IOException("HTTP Upgrade headers exceeded " + maxTotalBytes + " bytes");
    }

    private void broadcastToAuthenticated(WsEnvelope frame) {
        for (ClientConnection client : authenticatedClients) {
            client.enqueueFrame(frame);
        }
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        heartbeatScheduler.shutdownNow();
        ptyManager.removeSessionListListener(sessionListBroadcastHook);
        ptyManager.removeNewSessionListener(newSessionAutoAttachHook);
        ptyManager.removeSessionExitListener(sessionExitBroadcastHook);
        ptyManager.removeSessionAlertListener(sessionAlertBroadcastHook);
        try {
            serverSocket.close();
        } catch (IOException ignored) {
        }
        for (ClientConnection client : authenticatedClients) {
            client.sendCloseSafe(WS_CLOSE_NORMAL, "Server shutting down");
            client.shutdownWriter();
        }
        authenticatedClients.clear();
        if (loopbackRelaySocket != null) {
            try {
                loopbackRelaySocket.close();
            } catch (IOException ignored) {
            }
        }
        for (Socket sock : openSockets) {
            closeQuietly(sock);
        }
        openSockets.clear();
        connectionPool.shutdownNow();
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static final class WebSocketProtocolException extends IOException {
        @Serial
        private static final long serialVersionUID = 1L;

        final int closeCode;

        WebSocketProtocolException(int closeCode, String message) {
            super(message);
            this.closeCode = closeCode;
        }
    }

    private record RawWsFrame(boolean fin, int opcode, byte[] payload) {
    }

    private record PendingControlFrame(
            WsEnvelope envelope,
            String requiredSessionId,
            long requiredOutputWatermark) {
    }

    private static final class PendingOutputChunk {
        final String sessionId;
        byte[] data;
        final boolean isReplay;
        final boolean partialReplay;
        final boolean replayComplete;
        final long startOffset;
        long endOffset;

        PendingOutputChunk(
                String sessionId,
                byte[] data,
                boolean isReplay,
                boolean partialReplay,
                boolean replayComplete,
                long startOffset,
                long endOffset) {
            this.sessionId = sessionId;
            this.data = data;
            this.isReplay = isReplay;
            this.partialReplay = partialReplay;
            this.replayComplete = replayComplete;
            this.startOffset = startOffset;
            this.endOffset = endOffset;
        }
    }

    private final class ClientConnection {
        static final long UNWATERMARKED_OFFSET = -1L;
        static final String CAUSAL_BARRIER_ALL_PRECEDING = "*";
        private static final int MAX_CONTROL_QUEUE_FRAMES = 1024;
        private static final int MAX_QUEUED_OUTPUT_BYTES = 4 * 1024 * 1024;
        private static final int COALESCE_CHUNK_TARGET_BYTES = 64 * 1024;
        private static final byte[] PARSER_SELF_HEAL_SYNC =
                "\u001B\\\u001B[0m".getBytes(StandardCharsets.US_ASCII);
        private static final byte[] PROACTIVE_PING_PAYLOAD =
                "rogterm-hb".getBytes(StandardCharsets.US_ASCII);

        private final Socket socket;
        private volatile PinnedEcdhE2eeChannel e2eeChannel;
        private volatile String activeMobileSizedSessionId;
        private volatile long lastInboundFrameAtNanos = System.nanoTime();
        private volatile long awaitingPongDeadlineNanos = 0L;
        private final InputStream in;
        private final OutputStream out;
        private final Object writeMonitor = new Object();

        private final Object queueLock = new Object();
        private final ArrayDeque<PendingControlFrame> controlQueue = new ArrayDeque<>(64);
        private final ArrayDeque<PendingOutputChunk> outputQueue = new ArrayDeque<>(256);
        private final Map<String, Integer> perSessionQueuedBytes = new HashMap<>();
        private final Set<String> sessionsNeedingSelfHeal = new HashSet<>();
        private int queuedOutputBytes = 0;

        private volatile boolean quietWatchMode = false;
        private final Set<String> quietGatedSessions = new HashSet<>();
        private Set<String> watchedSessionIds = Set.of("*");
        private final Map<String, Long> quietWatermarksBySession = new HashMap<>();
        private final Map<String, String> lastQuietDeliveredStateSignature = new HashMap<>();

        private final AtomicBoolean authenticated = new AtomicBoolean(false);
        private final AtomicBoolean writerClosed = new AtomicBoolean(false);
        private Thread writerThread;

        private ClientConnection(Socket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        void enableE2eeChannel(PinnedEcdhE2eeChannel ch, String srvSpki) {
            Objects.requireNonNull(srvSpki);
            this.e2eeChannel = ch;
        }

        void sendProactivePingSafe() {
            if (writerClosed.get()) {
                return;
            }
            try {
                writeRawServerFrame(WS_OP_PING, PROACTIVE_PING_PAYLOAD);
            } catch (IOException e) {
                releaseActiveMobileSizeIfNeeded();
                shutdownWriter();
                closeQuietly(socket);
            }
        }

        void writeRawTextDirect(String rawJson) throws IOException {
            writeRawServerFrame(WS_OP_TEXT, rawJson.getBytes(StandardCharsets.UTF_8));
        }

        String readNextRawTextFrame(long deadlineNanos) throws IOException {
            ByteArrayOutputStream fragmentedBuffer = null;
            int fragmentedOpcode = -1;
            while (true) {
                if (deadlineNanos > 0L) applyRemainingDeadlineTimeout(socket, deadlineNanos);
                RawWsFrame raw = readSingleRfc6455Frame();
                if (raw == null) return null;
                switch (raw.opcode) {
                    case WS_OP_PING -> writeRawServerFrame(WS_OP_PONG, raw.payload);
                    case WS_OP_PONG -> {
                        // Heartbeat acknowledged.
                    }
                    case WS_OP_CLOSE -> {
                        return null;
                    }
                    case WS_OP_TEXT, WS_OP_BINARY -> {
                        if (fragmentedBuffer != null) {
                            throw new WebSocketProtocolException(
                                    WS_CLOSE_PROTOCOL_ERROR, "New data frame started before FIN");
                        }
                        if (raw.fin) {
                            return new String(raw.payload, StandardCharsets.UTF_8);
                        }
                        fragmentedOpcode = raw.opcode;
                        fragmentedBuffer = new ByteArrayOutputStream(Math.max(256, raw.payload.length));
                        fragmentedBuffer.write(raw.payload);
                    }
                    case WS_OP_CONTINUATION -> {
                        if (fragmentedBuffer == null || fragmentedOpcode == -1) {
                            throw new WebSocketProtocolException(
                                    WS_CLOSE_PROTOCOL_ERROR, "Unexpected continuation frame");
                        }
                        if (fragmentedBuffer.size() + raw.payload.length > MAX_FRAME_PAYLOAD_BYTES) {
                            throw new WebSocketProtocolException(
                                    WS_CLOSE_MESSAGE_TOO_BIG, "Fragmented message exceeds 1 MiB cap");
                        }
                        fragmentedBuffer.write(raw.payload);
                        if (raw.fin) {
                            return fragmentedBuffer.toString(StandardCharsets.UTF_8);
                        }
                    }
                    default -> throw new WebSocketProtocolException(
                            WS_CLOSE_PROTOCOL_ERROR, "Unsupported WebSocket opcode: " + raw.opcode);
                }
            }
        }

        boolean isAuthenticated() {
            return authenticated.get();
        }

        void markAuthenticated() {
            authenticated.set(true);
        }

        void startWriterThread() {
            writerThread = new Thread(this::writerLoop, "rogterm-ws-writer");
            writerThread.setDaemon(true);
            writerThread.start();
        }

        void releaseActiveMobileSizeIfNeeded() {
            String prev = this.activeMobileSizedSessionId;
            this.activeMobileSizedSessionId = null;
            if (prev != null) {
                ptyManager.releaseMobileSizeConstraint(prev);
            }
        }

        void switchActiveMobileSizedSession(String nextSessionId) {
            String prev = this.activeMobileSizedSessionId;
            if (prev != null && !prev.equals(nextSessionId)) {
                ptyManager.releaseMobileSizeConstraint(prev);
            }
            this.activeMobileSizedSessionId = nextSessionId;
        }

        void wakeWriterForTesting() {
            synchronized (queueLock) {
                queueLock.notifyAll();
            }
        }

        void onSessionExited(String sessionId) {
            if (sessionId == null || sessionId.isEmpty()) {
                return;
            }
            if (sessionId.equals(this.activeMobileSizedSessionId)) {
                this.activeMobileSizedSessionId = null;
            }
            synchronized (queueLock) {
                sessionsNeedingSelfHeal.remove(sessionId);
                lastQuietDeliveredStateSignature.remove(sessionId);
                if (perSessionQueuedBytes.getOrDefault(sessionId, 0) <= 0) {
                    perSessionQueuedBytes.remove(sessionId);
                }
                if (!quietWatchMode && !quietGatedSessions.contains(sessionId)) {
                    quietWatermarksBySession.remove(sessionId);
                } else {
                    quietWatermarksBySession.keySet().removeIf(
                            sid -> !ptyManager.isSessionAliveOrRetained(sid));
                    quietGatedSessions.removeIf(
                            sid -> !ptyManager.isSessionAliveOrRetained(sid));
                }
            }
        }

        boolean attachNewSessionQuietlyIfArmed(String sessionId) {
            synchronized (queueLock) {
                if (!quietWatchMode) {
                    return false;
                }
                quietGatedSessions.add(sessionId);
                quietWatermarksBySession.putIfAbsent(sessionId, 0L);
            }
            ptyManager.subscribeQuietWithoutReplay(sessionId, this.outputListener);
            return true;
        }

        private int removeQueuedOutputForSessionLocked(String sid) {
            int removedBytes = 0;
            Iterator<PendingOutputChunk> it = outputQueue.iterator();
            while (it.hasNext()) {
                PendingOutputChunk c = it.next();
                if (Objects.equals(c.sessionId, sid)) {
                    it.remove();
                    removedBytes += c.data.length;
                }
            }
            if (removedBytes > 0) {
                queuedOutputBytes = Math.max(0, queuedOutputBytes - removedBytes);
            }
            perSessionQueuedBytes.remove(sid);
            sessionsNeedingSelfHeal.remove(sid);
            return removedBytes;
        }

        private Set<String> normalizeWatchedIds(List<String> requested) {
            if (requested == null) {
                return Set.of("*");
            }
            if (requested.isEmpty()) {
                return Set.of();
            }
            Set<String> clean = new HashSet<>(requested.size());
            for (String s : requested) {
                if (s == null || s.isBlank()) {
                    continue;
                }
                String trimmed = s.trim();
                if ("*".equals(trimmed)) {
                    return Set.of("*");
                }
                clean.add(trimmed);
            }
            return clean.isEmpty() ? Set.of() : Set.copyOf(clean);
        }

        private Map<String, String> computeQuietStateSignature(List<SessionSummary> summaries) {
            Map<String, String> sig = new HashMap<>();
            if (summaries != null) {
                for (SessionSummary s : summaries) {
                    String cmd = s.activeCommand() == null ? "" : s.activeCommand();
                    sig.put(s.sessionId(), s.alive() + "|" + s.activityState() + "|" + cmd);
                }
            }
            return sig;
        }

        private void captureWatermarkForSessionIfMissing(String sid, boolean overwriteExisting) {
            if (sid == null || sid.isEmpty()) {
                return;
            }
            if (!overwriteExisting) {
                synchronized (queueLock) {
                    if (quietWatermarksBySession.containsKey(sid)) {
                        quietGatedSessions.add(sid);
                        return;
                    }
                }
            }
            // Strict global lock order: ManagedSession.outputLock -> ClientConnection.queueLock
            ptyManager.captureQuietWatermarkAtomically(sid, totalWritten -> {
                synchronized (queueLock) {
                    if (!overwriteExisting && quietWatermarksBySession.containsKey(sid)) {
                        quietGatedSessions.add(sid);
                        return;
                    }
                    int unsent = removeQueuedOutputForSessionLocked(sid);
                    long adjusted = Math.max(0L, totalWritten - unsent);
                    quietWatermarksBySession.put(sid, adjusted);
                    quietGatedSessions.add(sid);
                    queueLock.notifyAll();
                }
            });
        }

        private void handleWatchModeSet(WsEnvelope frame) {
            boolean targetQuiet = frame.isQuiet();
            boolean updateWatched = frame.hasExplicitWatchedSessionIds();
            Set<String> nextWatched = updateWatched
                    ? normalizeWatchedIds(frame.watchedSessionIds())
                    : null;

            if (targetQuiet) {
                boolean alreadyQuiet;
                synchronized (queueLock) {
                    alreadyQuiet = this.quietWatchMode;
                    if (updateWatched) {
                        this.watchedSessionIds = nextWatched;
                    }
                }
                if (alreadyQuiet) {
                    List<SessionSummary> currentSummaries = ptyManager.listSessions(false);
                    for (SessionSummary s : currentSummaries) {
                        captureWatermarkForSessionIfMissing(s.sessionId(), false);
                    }
                    synchronized (queueLock) {
                        lastQuietDeliveredStateSignature.clear();
                        lastQuietDeliveredStateSignature.putAll(computeQuietStateSignature(currentSummaries));
                    }
                    enqueueFrame(WsEnvelope.sessionList(frame.requestId(), currentSummaries));
                    return;
                }

                List<String> liveIds = ptyManager.listSessionIds();
                for (String sid : liveIds) {
                    captureWatermarkForSessionIfMissing(sid, true);
                }
                synchronized (queueLock) {
                    this.quietWatchMode = true;
                    if (updateWatched) {
                        this.watchedSessionIds = nextWatched;
                    }
                }
                List<SessionSummary> currentSummaries = ptyManager.listSessions(false);
                for (SessionSummary s : currentSummaries) {
                    captureWatermarkForSessionIfMissing(s.sessionId(), false);
                }
                for (String sid : ptyManager.listSessionIds()) {
                    captureWatermarkForSessionIfMissing(sid, false);
                }
                synchronized (queueLock) {
                    lastQuietDeliveredStateSignature.clear();
                    lastQuietDeliveredStateSignature.putAll(computeQuietStateSignature(currentSummaries));
                }
                enqueueFrame(WsEnvelope.sessionList(frame.requestId(), currentSummaries));
                return;
            }

            List<String> liveIds = ptyManager.listSessionIds();
            Map<String, Long> savedWatermarks;
            boolean wasQuietOrGated;
            synchronized (queueLock) {
                if (updateWatched) {
                    this.watchedSessionIds = nextWatched;
                }
                wasQuietOrGated = this.quietWatchMode
                        || !quietGatedSessions.isEmpty()
                        || !quietWatermarksBySession.isEmpty();
                if (!wasQuietOrGated) {
                    lastQuietDeliveredStateSignature.clear();
                    savedWatermarks = Map.of();
                } else {
                    savedWatermarks = new HashMap<>(quietWatermarksBySession);
                    quietGatedSessions.addAll(liveIds);
                    quietGatedSessions.addAll(savedWatermarks.keySet());
                    this.quietWatchMode = false;
                    quietWatermarksBySession.clear();
                    lastQuietDeliveredStateSignature.clear();
                }
            }
            if (!wasQuietOrGated) {
                List<SessionSummary> freshSummaries = ptyManager.listSessions(false);
                enqueueFrame(WsEnvelope.sessionList(frame.requestId(), freshSummaries));
                return;
            }

            int tailCap = ptyManager.initialTailReplayBytes();
            Set<String> attemptedIds = new HashSet<>(liveIds);
            attemptedIds.addAll(savedWatermarks.keySet());
            for (String sid : attemptedIds) {
                long wm = savedWatermarks.getOrDefault(sid, -1L);
                boolean existed = ptyManager.resumeClientFromQuietWatermark(
                        sid,
                        wm,
                        tailCap,
                        this.outputListener,
                        new PtySessionManager.QuietResumeConsumer() {
                            @Override
                            public void onCatchup(
                                    byte[] chunk,
                                    boolean isReplay,
                                    boolean partialReplay,
                                    boolean replayComplete) {
                                onCatchupWatermarked(chunk, isReplay, partialReplay, replayComplete, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                            }

                            @Override
                            public void onCatchupWatermarked(
                                    byte[] chunk,
                                    boolean isReplay,
                                    boolean partialReplay,
                                    boolean replayComplete,
                                    long startOffset,
                                    long endOffset) {
                                synchronized (queueLock) {
                                    if (replayComplete) {
                                        outputQueue.addLast(new PendingOutputChunk(
                                                sid, new byte[0], false, partialReplay, true, startOffset, endOffset));
                                        quietGatedSessions.remove(sid);
                                        queueLock.notifyAll();
                                    } else {
                                        enqueueSessionOutputBypassingQuietGateLocked(
                                                sid, chunk, isReplay, partialReplay, startOffset, endOffset);
                                    }
                                }
                            }
                        });
                if (!existed) {
                    synchronized (queueLock) {
                        quietGatedSessions.remove(sid);
                    }
                }
            }

            List<SessionSummary> freshSummaries = ptyManager.listSessions(false);
            enqueueFrame(WsEnvelope.sessionList(frame.requestId(), freshSummaries));
        }

        void shutdownWriter() {
            if (writerClosed.compareAndSet(false, true)) {
                synchronized (queueLock) {
                    controlQueue.clear();
                    outputQueue.clear();
                    perSessionQueuedBytes.clear();
                    sessionsNeedingSelfHeal.clear();
                    queuedOutputBytes = 0;
                    queueLock.notifyAll();
                }
                if (writerThread != null) {
                    writerThread.interrupt();
                }
            }
        }

        private void addPerSessionBytesLocked(String sid, int delta) {
            if (delta == 0) {
                return;
            }
            int updated = perSessionQueuedBytes.getOrDefault(sid, 0) + delta;
            if (updated <= 0) {
                perSessionQueuedBytes.remove(sid);
            } else {
                perSessionQueuedBytes.put(sid, updated);
            }
        }

        private void evictFairlyForIncomingLocked(String incomingSid, int requiredFreeBytes) {
            while (!outputQueue.isEmpty() && queuedOutputBytes + requiredFreeBytes > MAX_QUEUED_OUTPUT_BYTES) {
                int activeCount = perSessionQueuedBytes.containsKey(incomingSid)
                        ? perSessionQueuedBytes.size()
                        : (perSessionQueuedBytes.size() + 1);
                int fairQuota = Math.max(
                        COALESCE_CHUNK_TARGET_BYTES,
                        MAX_QUEUED_OUTPUT_BYTES / Math.max(1, activeCount));

                String targetVictimSid = null;
                int maxBytes = -1;
                for (Map.Entry<String, Integer> entry : perSessionQueuedBytes.entrySet()) {
                    int b = entry.getValue();
                    if (b > fairQuota && b > maxBytes) {
                        maxBytes = b;
                        targetVictimSid = entry.getKey();
                    }
                }
                if (targetVictimSid == null
                        && perSessionQueuedBytes.getOrDefault(incomingSid, 0) + requiredFreeBytes > fairQuota) {
                    if (perSessionQueuedBytes.getOrDefault(incomingSid, 0) > 0) {
                        targetVictimSid = incomingSid;
                    }
                }
                if (targetVictimSid == null) {
                    for (Map.Entry<String, Integer> entry : perSessionQueuedBytes.entrySet()) {
                        if (entry.getValue() > maxBytes) {
                            maxBytes = entry.getValue();
                            targetVictimSid = entry.getKey();
                        }
                    }
                }

                boolean removed = false;
                if (targetVictimSid != null) {
                    Iterator<PendingOutputChunk> it = outputQueue.iterator();
                    while (it.hasNext()) {
                        PendingOutputChunk cand = it.next();
                        if (Objects.equals(cand.sessionId, targetVictimSid) && !cand.replayComplete) {
                            it.remove();
                            queuedOutputBytes = Math.max(0, queuedOutputBytes - cand.data.length);
                            addPerSessionBytesLocked(cand.sessionId, -cand.data.length);
                            if (cand.data.length > 0) {
                                sessionsNeedingSelfHeal.add(cand.sessionId);
                                totalDroppedOutputBytes.addAndGet(cand.data.length);
                                totalEvictedChunkCount.incrementAndGet();
                            }
                            removed = true;
                            break;
                        }
                    }
                }
                if (!removed) {
                    PendingOutputChunk oldest = outputQueue.pollFirst();
                    if (oldest == null) {
                        break;
                    }
                    queuedOutputBytes = Math.max(0, queuedOutputBytes - oldest.data.length);
                    addPerSessionBytesLocked(oldest.sessionId, -oldest.data.length);
                    if (oldest.data.length > 0) {
                        sessionsNeedingSelfHeal.add(oldest.sessionId);
                        totalDroppedOutputBytes.addAndGet(oldest.data.length);
                        totalEvictedChunkCount.incrementAndGet();
                    }
                }
            }
        }

        final PtySessionManager.SessionOutputListener outputListener =
                new PtySessionManager.SessionOutputListener() {
                    @Override
                    public void onOutput(String sessionId, byte[] chunk, boolean isReplay) {
                        enqueueSessionOutputWatermarked(
                                sessionId, chunk, isReplay, false, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                    }

                    @Override
                    public void onOutput(
                            String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
                        enqueueSessionOutputWatermarked(
                                sessionId, chunk, isReplay, partialReplay, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                    }

                    @Override
                    public void onOutputWatermarked(
                            String sessionId,
                            byte[] chunk,
                            boolean isReplay,
                            boolean partialReplay,
                            long startOffset,
                            long endOffset) {
                        enqueueSessionOutputWatermarked(
                                sessionId, chunk, isReplay, partialReplay, startOffset, endOffset);
                    }
                };

        void enqueueReplayCompleteMarker(String sessionId, boolean partialReplay, long endOffset) {
            if (writerClosed.get() || sessionId == null) {
                return;
            }
            long normalizedOffset = endOffset >= 0L ? endOffset : UNWATERMARKED_OFFSET;
            synchronized (queueLock) {
                if (writerClosed.get()) {
                    return;
                }
                outputQueue.addLast(new PendingOutputChunk(
                        sessionId, new byte[0], false, partialReplay, true, normalizedOffset, normalizedOffset));
                queueLock.notifyAll();
            }
        }

        void enqueueSessionOutput(String sessionId, byte[] chunk, boolean isReplay) {
            enqueueSessionOutputWatermarked(
                    sessionId, chunk, isReplay, false, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
        }

        void enqueueSessionOutput(String sessionId, byte[] chunk, boolean isReplay, boolean partialReplay) {
            enqueueSessionOutputWatermarked(
                    sessionId, chunk, isReplay, partialReplay, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
        }

        void enqueueSessionOutputWatermarked(
                String sessionId,
                byte[] chunk,
                boolean isReplay,
                boolean partialReplay,
                long startOffset,
                long endOffset) {
            if (writerClosed.get() || chunk == null || chunk.length == 0) {
                return;
            }
            String sid = sessionId == null ? "" : sessionId;
            byte[] slice = chunk;
            long adjStart = startOffset;
            boolean truncatedOversizedSingleChunk = false;
            int maxSingle = MAX_QUEUED_OUTPUT_BYTES - PARSER_SELF_HEAL_SYNC.length;
            if (slice.length > maxSingle) {
                int dropped = slice.length - maxSingle;
                slice = Arrays.copyOfRange(slice, dropped, slice.length);
                if (endOffset >= 0L) {
                    adjStart = Math.max(0L, endOffset - slice.length);
                }
                totalDroppedOutputBytes.addAndGet(dropped);
                truncatedOversizedSingleChunk = true;
            }
            synchronized (queueLock) {
                if (writerClosed.get() || quietWatchMode || quietGatedSessions.contains(sid)) {
                    return;
                }
                if (truncatedOversizedSingleChunk) {
                    sessionsNeedingSelfHeal.add(sid);
                }
                enqueueSessionOutputBypassingQuietGateLocked(
                        sid, slice, isReplay, partialReplay, adjStart, endOffset);
            }
        }

        private void enqueueSessionOutputBypassingQuietGateLocked(
                String sid,
                byte[] slice,
                boolean isReplay,
                boolean partialReplay,
                long startOffset,
                long endOffset) {
            if (writerClosed.get() || slice == null || slice.length == 0) {
                return;
            }
            int reserveExtra = slice.length + PARSER_SELF_HEAL_SYNC.length;
            if (queuedOutputBytes + reserveExtra > MAX_QUEUED_OUTPUT_BYTES) {
                evictFairlyForIncomingLocked(sid, reserveExtra);
            }

            boolean needHeal = sessionsNeedingSelfHeal.remove(sid);

            PendingOutputChunk tail = outputQueue.peekLast();
            boolean offsetsContiguous = (tail != null)
                    && ((tail.endOffset < 0L && startOffset < 0L)
                            || (tail.endOffset >= 0L && tail.endOffset == startOffset));
            if (!needHeal
                    && tail != null
                    && !tail.replayComplete
                    && Objects.equals(tail.sessionId, sid)
                    && tail.isReplay == isReplay
                    && tail.partialReplay == partialReplay
                    && offsetsContiguous
                    && tail.data.length + slice.length <= COALESCE_CHUNK_TARGET_BYTES
                    && queuedOutputBytes + slice.length <= MAX_QUEUED_OUTPUT_BYTES) {
                byte[] merged = Arrays.copyOf(tail.data, tail.data.length + slice.length);
                System.arraycopy(slice, 0, merged, tail.data.length, slice.length);
                tail.data = merged;
                if (endOffset >= 0L) {
                    tail.endOffset = endOffset;
                }
                queuedOutputBytes += slice.length;
                addPerSessionBytesLocked(sid, slice.length);
                queueLock.notifyAll();
                return;
            }

            byte[] toStore;
            if (needHeal) {
                toStore = new byte[PARSER_SELF_HEAL_SYNC.length + slice.length];
                System.arraycopy(PARSER_SELF_HEAL_SYNC, 0, toStore, 0, PARSER_SELF_HEAL_SYNC.length);
                System.arraycopy(slice, 0, toStore, PARSER_SELF_HEAL_SYNC.length, slice.length);
            } else {
                toStore = Arrays.copyOf(slice, slice.length);
            }
            outputQueue.addLast(new PendingOutputChunk(
                    sid, toStore, isReplay, partialReplay, false, startOffset, endOffset));
            queuedOutputBytes += toStore.length;
            addPerSessionBytesLocked(sid, toStore.length);
            queueLock.notifyAll();
        }

        void enqueueFrame(WsEnvelope frame) {
            enqueueCausalSessionControlFrame(frame, null, 0L);
        }

        void enqueueCausalSessionControlFrame(
                WsEnvelope frame,
                String requiredSessionId,
                long requiredOutputWatermark) {
            if (writerClosed.get() || frame == null) {
                return;
            }
            if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(frame.type())) {
                long sOff = frame.startOffset() != null ? frame.startOffset() : UNWATERMARKED_OFFSET;
                long eOff = frame.endOffset() != null ? frame.endOffset() : UNWATERMARKED_OFFSET;
                enqueueSessionOutputWatermarked(
                        frame.sessionId(),
                        frame.decodeDataBytes(),
                        Boolean.TRUE.equals(frame.isReplay()),
                        frame.isPartialReplay(),
                        sOff,
                        eOff);
                return;
            }
            synchronized (queueLock) {
                if (writerClosed.get()) {
                    return;
                }
                if (WsEnvelope.TYPE_SESSION_ALERT.equals(frame.type())) {
                    if (!watchedSessionIds.contains("*")
                            && (frame.sessionId() == null || !watchedSessionIds.contains(frame.sessionId()))) {
                        return;
                    }
                } else if (WsEnvelope.TYPE_SESSION_LIST.equals(frame.type())
                        && frame.requestId() == null
                        && quietWatchMode) {
                    Map<String, String> nextSig = computeQuietStateSignature(frame.sessions());
                    if (nextSig.equals(lastQuietDeliveredStateSignature)) {
                        return;
                    }
                    lastQuietDeliveredStateSignature.clear();
                    lastQuietDeliveredStateSignature.putAll(nextSig);
                }

                String effReqSid = requiredSessionId;
                long effReqWm = requiredOutputWatermark;
                if (effReqSid != null
                        && !CAUSAL_BARRIER_ALL_PRECEDING.equals(effReqSid)
                        && (quietWatchMode || quietGatedSessions.contains(effReqSid))) {
                    effReqSid = null;
                    effReqWm = 0L;
                }
                // Keep post-exit unrequested SESSION_LIST ordered behind all queued SESSION_EXITED barriers
                if (effReqSid == null
                        && WsEnvelope.TYPE_SESSION_LIST.equals(frame.type())
                        && frame.requestId() == null
                        && !controlQueue.isEmpty()) {
                    for (PendingControlFrame pending : controlQueue) {
                        if (pending.requiredSessionId() != null
                                && WsEnvelope.TYPE_SESSION_EXITED.equals(pending.envelope().type())) {
                            effReqSid = CAUSAL_BARRIER_ALL_PRECEDING;
                            effReqWm = 0L;
                            break;
                        }
                    }
                }

                if (controlQueue.size() >= MAX_CONTROL_QUEUE_FRAMES) {
                    Iterator<PendingControlFrame> it = controlQueue.iterator();
                    boolean freed = false;
                    while (it.hasNext()) {
                        PendingControlFrame c = it.next();
                        if (WsEnvelope.TYPE_SESSION_LIST.equals(c.envelope().type())
                                && c.envelope().requestId() == null) {
                            it.remove();
                            freed = true;
                            break;
                        }
                    }
                    if (!freed) {
                        controlQueue.pollFirst();
                    }
                }
                controlQueue.addLast(new PendingControlFrame(frame, effReqSid, effReqWm));
                queueLock.notifyAll();
            }
        }

        private boolean hasBlockingOutputForWatermarkLocked(String sid, long watermark) {
            if (sid == null
                    || sid.isEmpty()
                    || outputQueue.isEmpty()
                    || quietWatchMode
                    || quietGatedSessions.contains(sid)) {
                return false;
            }
            for (PendingOutputChunk chunk : outputQueue) {
                if (!Objects.equals(chunk.sessionId, sid)) {
                    continue;
                }
                if (chunk.endOffset < 0L
                        || watermark <= 0L
                        || chunk.startOffset <= watermark
                        || chunk.endOffset <= watermark) {
                    return true;
                }
            }
            return false;
        }

        private boolean hasReadyControlFrameLocked() {
            if (controlQueue.isEmpty()) {
                return false;
            }
            Set<String> blockedSessions = null;
            for (PendingControlFrame ctrl : controlQueue) {
                String reqSid = ctrl.requiredSessionId();
                if (reqSid == null) {
                    return true;
                }
                if (CAUSAL_BARRIER_ALL_PRECEDING.equals(reqSid)) {
                    if (blockedSessions == null || blockedSessions.isEmpty()) {
                        return true;
                    }
                    continue;
                }
                if (blockedSessions != null && blockedSessions.contains(reqSid)) {
                    continue;
                }
                if (!hasBlockingOutputForWatermarkLocked(reqSid, ctrl.requiredOutputWatermark())) {
                    return true;
                }
                if (blockedSessions == null) {
                    blockedSessions = new HashSet<>(4);
                }
                blockedSessions.add(reqSid);
            }
            return false;
        }

        private WsEnvelope pollNextReadyControlFrameLocked() {
            if (controlQueue.isEmpty()) {
                return null;
            }
            Set<String> blockedSessions = null;
            Iterator<PendingControlFrame> it = controlQueue.iterator();
            while (it.hasNext()) {
                PendingControlFrame ctrl = it.next();
                String reqSid = ctrl.requiredSessionId();
                if (reqSid == null) {
                    it.remove();
                    return ctrl.envelope();
                }
                if (CAUSAL_BARRIER_ALL_PRECEDING.equals(reqSid)) {
                    if (blockedSessions == null || blockedSessions.isEmpty()) {
                        it.remove();
                        return ctrl.envelope();
                    }
                    continue;
                }
                if (blockedSessions != null && blockedSessions.contains(reqSid)) {
                    continue;
                }
                if (!hasBlockingOutputForWatermarkLocked(reqSid, ctrl.requiredOutputWatermark())) {
                    it.remove();
                    return ctrl.envelope();
                }
                if (blockedSessions == null) {
                    blockedSessions = new HashSet<>(4);
                }
                blockedSessions.add(reqSid);
            }
            return null;
        }

        private void writerLoop() {
            try {
                while (!writerClosed.get() && !Thread.currentThread().isInterrupted()) {
                    WsEnvelope nextFrame = null;
                    synchronized (queueLock) {
                        while (!writerClosed.get()
                                && !hasReadyControlFrameLocked()
                                && (outputQueue.isEmpty() || pauseOutputDrainForTesting)) {
                            queueLock.wait();
                        }
                        if (writerClosed.get()) {
                            return;
                        }
                        nextFrame = pollNextReadyControlFrameLocked();
                        if (nextFrame == null && !outputQueue.isEmpty() && !pauseOutputDrainForTesting) {
                            PendingOutputChunk chunk = outputQueue.pollFirst();
                            queuedOutputBytes = Math.max(0, queuedOutputBytes - chunk.data.length);
                            addPerSessionBytesLocked(chunk.sessionId, -chunk.data.length);
                            if (chunk.replayComplete) {
                                nextFrame = (chunk.endOffset >= 0L)
                                        ? WsEnvelope.sessionReplayCompleteWatermarked(
                                                chunk.sessionId, chunk.partialReplay, chunk.endOffset)
                                        : WsEnvelope.sessionReplayComplete(chunk.sessionId, chunk.partialReplay);
                            } else {
                                nextFrame = (chunk.endOffset >= 0L)
                                        ? WsEnvelope.sessionOutputWatermarked(
                                                chunk.sessionId,
                                                chunk.data,
                                                chunk.isReplay,
                                                chunk.partialReplay,
                                                chunk.startOffset,
                                                chunk.endOffset)
                                        : WsEnvelope.sessionOutput(
                                                chunk.sessionId,
                                                chunk.data,
                                                chunk.isReplay,
                                                chunk.partialReplay);
                            }
                        }
                    }
                    if (nextFrame != null) {
                        writeFrameDirect(nextFrame);
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException e) {
                closeQuietly(socket);
            }
        }

        void runPostAuthDispatchLoop() throws IOException {
            while (!closed.get() && !writerClosed.get()) {
                WsEnvelope frame = readNextDataWsEnvelope(0L);
                if (frame == null) {
                    return;
                }
                dispatchAuthenticatedFrame(frame);
            }
        }

        private void dispatchAuthenticatedFrame(WsEnvelope frame) {
            try {
                switch (frame.type()) {
                    case WsEnvelope.TYPE_SESSION_LIST -> enqueueFrame(
                            WsEnvelope.sessionList(frame.requestId(), ptyManager.listSessions()));
                    case WsEnvelope.TYPE_SESSION_START -> {
                        int cols = (frame.cols() != null) ? frame.cols() : 80;
                        int rows = (frame.rows() != null) ? frame.rows() : 24;
                        Boolean effectiveHeaded = (frame.headed() != null) ? frame.headed() : Boolean.TRUE;
                        SessionSummary started;
                        suppressListBroadcastForCaller.set(this);
                        try {
                            started = ptyManager.startSession(
                                    frame.title(),
                                    frame.cwd(),
                                    cols,
                                    rows,
                                    frame.shell(),
                                    frame.backend(),
                                    effectiveHeaded);
                        } finally {
                            suppressListBroadcastForCaller.remove();
                        }
                        enqueueFrame(WsEnvelope.sessionList(
                                frame.requestId(), ptyManager.listSessions(), started.sessionId()));
                    }
                    case WsEnvelope.TYPE_SESSION_ATTACH -> handleSessionAttach(frame);
                    case WsEnvelope.TYPE_SESSION_RENAME -> {
                        String targetSid = frame.sessionId();
                        boolean renamed;
                        suppressListBroadcastForCaller.set(this);
                        try {
                            renamed = ptyManager.renameSession(targetSid, frame.title());
                        } finally {
                            suppressListBroadcastForCaller.remove();
                        }
                        if (!renamed) {
                            enqueueFrame(WsEnvelope.error(
                                    frame.requestId(), "NOT_FOUND", "Unknown session: " + targetSid));
                        } else {
                            enqueueFrame(WsEnvelope.sessionList(frame.requestId(), ptyManager.listSessions()));
                        }
                    }
                    case WsEnvelope.TYPE_SESSION_DETACH -> {
                        if (frame.sessionId() != null) {
                            ptyManager.releaseMobileSizeConstraint(frame.sessionId());
                            if (frame.sessionId().equals(this.activeMobileSizedSessionId)) {
                                this.activeMobileSizedSessionId = null;
                            }
                        }
                    }
                    case WsEnvelope.TYPE_SESSION_INPUT -> {
                        byte[] inputBytes = frame.decodeDataBytes();
                        ptyManager.sendInput(frame.sessionId(), inputBytes);
                    }
                    case WsEnvelope.TYPE_SESSION_RESIZE -> {
                        int cols = (frame.cols() != null) ? frame.cols() : 80;
                        int rows = (frame.rows() != null) ? frame.rows() : 24;
                        switchActiveMobileSizedSession(frame.sessionId());
                        ptyManager.resizeSession(frame.sessionId(), cols, rows);
                    }
                    case WsEnvelope.TYPE_SESSION_SIGNAL ->
                            ptyManager.sendSignal(frame.sessionId(), frame.signal());
                    case WsEnvelope.TYPE_SESSION_STOP -> {
                        boolean force = Boolean.TRUE.equals(frame.force());
                        boolean stopped;
                        suppressListBroadcastForCaller.set(this);
                        try {
                            stopped = ptyManager.stopSession(frame.sessionId(), force);
                        } finally {
                            suppressListBroadcastForCaller.remove();
                        }
                        if (!stopped) {
                            enqueueFrame(WsEnvelope.error(
                                    frame.requestId(), "NOT_FOUND", "Unknown session: " + frame.sessionId()));
                        } else {
                            enqueueFrame(WsEnvelope.sessionList(frame.requestId(), ptyManager.listSessions()));
                        }
                    }
                    case WsEnvelope.TYPE_WATCH_MODE_SET -> handleWatchModeSet(frame);
                    case WsEnvelope.TYPE_SERVER_HEALTH_REQUEST -> enqueueFrame(
                            WsEnvelope.serverHealth(
                                    frame.requestId(),
                                    System.currentTimeMillis(),
                                    buildServerHealthSnapshot(this)));
                    case WsEnvelope.TYPE_PING -> enqueueFrame(
                            WsEnvelope.pongWithServerTime(frame.requestId(), System.currentTimeMillis()));
                    case WsEnvelope.TYPE_PONG -> {
                        // Heartbeat acknowledged.
                    }
                    default -> enqueueFrame(WsEnvelope.error(
                            frame.requestId(), "UNSUPPORTED_TYPE", "Unsupported frame type: " + frame.type()));
                }
            } catch (NoSuchElementException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "NOT_FOUND", e.getMessage()));
            } catch (IllegalStateException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "MAX_SESSIONS_REACHED", e.getMessage()));
            } catch (IllegalArgumentException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "BAD_REQUEST", e.getMessage()));
            } catch (IOException e) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "IO_ERROR", e.getMessage()));
            }
        }

        private void handleSessionAttach(WsEnvelope frame) {
            String sid = frame.sessionId();
            if (sid == null || sid.isBlank()) {
                enqueueFrame(WsEnvelope.error(frame.requestId(), "NOT_FOUND", "Unknown session: " + sid));
                return;
            }
            Map<String, Long> wms = frame.resumeWatermarks();
            Long requestedWatermark = (wms != null) ? wms.get(sid) : null;
            if (requestedWatermark == null) {
                requestedWatermark = frame.resumeWatermark();
            }
            int maxBytes = (requestedWatermark != null)
                    ? ptyManager.initialTailReplayBytes()
                    : PtySessionManager.SCROLLBACK_BUFFER_BYTES;

            PtySessionManager.SubscribeReplayOutcome outcome = ptyManager.replayScrollbackOnlyOutcome(
                    sid, requestedWatermark, maxBytes, this.outputListener);
            if (outcome.subscribed()) {
                enqueueReplayCompleteMarker(sid, outcome.truncated(), outcome.endOffset());
                return;
            }

            if (requestedWatermark != null && requestedWatermark >= 0L) {
                Optional<PtySessionManager.ExitedScrollbackSnapshot> exitedOpt =
                        ptyManager.catchUpOfflineExitedSession(
                                sid,
                                requestedWatermark,
                                ptyManager.initialTailReplayBytes(),
                                new PtySessionManager.QuietResumeConsumer() {
                                    @Override
                                    public void onCatchup(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete) {
                                        onCatchupWatermarked(chunk, isReplay, partialReplay, replayComplete, UNWATERMARKED_OFFSET, UNWATERMARKED_OFFSET);
                                    }

                                    @Override
                                    public void onCatchupWatermarked(
                                            byte[] chunk,
                                            boolean isReplay,
                                            boolean partialReplay,
                                            boolean replayComplete,
                                            long startOffset,
                                            long endOffset) {
                                        if (replayComplete) {
                                            enqueueReplayCompleteMarker(sid, partialReplay, endOffset);
                                        } else {
                                            enqueueSessionOutputWatermarked(
                                                    sid, chunk, isReplay, partialReplay, startOffset, endOffset);
                                        }
                                    }
                                });
                if (exitedOpt.isPresent()) {
                    PtySessionManager.ExitedScrollbackSnapshot exited = exitedOpt.get();
                    enqueueCausalSessionControlFrame(
                            WsEnvelope.sessionExited(sid, exited.exitCode()),
                            sid,
                            exited.totalBytesWritten());
                    return;
                }
            }
            enqueueFrame(WsEnvelope.error(frame.requestId(), "NOT_FOUND", "Unknown session: " + sid));
        }

        WsEnvelope readNextDataWsEnvelope(long optionalDeadlineNanos) throws IOException {
            ByteArrayOutputStream fragmentedBuffer = null;
            int fragmentedOpcode = -1;

            while (true) {
                if (optionalDeadlineNanos > 0L) {
                    applyRemainingDeadlineTimeout(socket, optionalDeadlineNanos);
                }
                RawWsFrame raw = readSingleRfc6455Frame();
                if (raw == null) {
                    return null;
                }
                switch (raw.opcode) {
                    case WS_OP_PING -> writeRawServerFrame(WS_OP_PONG, raw.payload);
                    case WS_OP_PONG -> {
                        // Proactive server PING acknowledged; timestamp already updated in readSingleRfc6455Frame.
                    }
                    case WS_OP_CLOSE -> {
                        int echoCode = WS_CLOSE_NORMAL;
                        if (raw.payload.length >= 2) {
                            echoCode = ((raw.payload[0] & 0xFF) << 8) | (raw.payload[1] & 0xFF);
                        }
                        sendCloseSafe(echoCode, "");
                        return null;
                    }
                    case WS_OP_TEXT, WS_OP_BINARY -> {
                        if (fragmentedBuffer != null) {
                            throw new WebSocketProtocolException(
                                    WS_CLOSE_PROTOCOL_ERROR, "New data frame started before FIN");
                        }
                        if (raw.fin) {
                            return decodePayloadToWsEnvelope(raw.payload);
                        }
                        fragmentedOpcode = raw.opcode;
                        fragmentedBuffer = new ByteArrayOutputStream(Math.max(256, raw.payload.length));
                        fragmentedBuffer.write(raw.payload);
                    }
                    case WS_OP_CONTINUATION -> {
                        if (fragmentedBuffer == null || fragmentedOpcode == -1) {
                            throw new WebSocketProtocolException(
                                    WS_CLOSE_PROTOCOL_ERROR, "Unexpected continuation frame");
                        }
                        if (fragmentedBuffer.size() + raw.payload.length > MAX_FRAME_PAYLOAD_BYTES) {
                            throw new WebSocketProtocolException(
                                    WS_CLOSE_MESSAGE_TOO_BIG, "Fragmented message exceeds 1 MiB cap");
                        }
                        fragmentedBuffer.write(raw.payload);
                        if (raw.fin) {
                            byte[] fullPayload = fragmentedBuffer.toByteArray();
                            fragmentedBuffer = null;
                            fragmentedOpcode = -1;
                            return decodePayloadToWsEnvelope(fullPayload);
                        }
                    }
                    default -> throw new WebSocketProtocolException(
                            WS_CLOSE_PROTOCOL_ERROR, "Unsupported WebSocket opcode: " + raw.opcode);
                }
            }
        }

        private WsEnvelope decodePayloadToWsEnvelope(byte[] utf8Bytes) throws WebSocketProtocolException {
            try {
                String json = new String(utf8Bytes, StandardCharsets.UTF_8);
                PinnedEcdhE2eeChannel ch = this.e2eeChannel;
                if (ch != null) {
                    json = ch.openUtf8Frame(json);
                }
                return WsEnvelopeCodec.decode(json);
            } catch (GeneralSecurityException e) {
                throw new WebSocketProtocolException(
                        WS_CLOSE_POLICY_VIOLATION, "E2EE decryption/authentication failed: " + e.getMessage());
            } catch (RuntimeException | StackOverflowError e) {
                throw new WebSocketProtocolException(
                        WS_CLOSE_PROTOCOL_ERROR, "Invalid WsEnvelope JSON: " + e.getMessage());
            }
        }

        private RawWsFrame readSingleRfc6455Frame() throws IOException {
            int b0 = in.read();
            if (b0 == -1) {
                return null;
            }
            int b1 = readRequiredByte();

            boolean fin = (b0 & 0x80) != 0;
            int rsv = (b0 & 0x70);
            if (rsv != 0) {
                throw new WebSocketProtocolException(WS_CLOSE_PROTOCOL_ERROR, "Non-zero RSV bits rejected");
            }
            int opcode = (b0 & 0x0F);
            boolean masked = (b1 & 0x80) != 0;
            if (!masked) {
                throw new WebSocketProtocolException(
                        WS_CLOSE_PROTOCOL_ERROR, "RFC 6455 client frames must be masked");
            }

            boolean isControl = (opcode & 0x08) != 0;
            int lenIndicator = (b1 & 0x7F);
            if (isControl && (!fin || lenIndicator > 125)) {
                throw new WebSocketProtocolException(
                        WS_CLOSE_PROTOCOL_ERROR, "Invalid control frame fragmentation or size");
            }

            long payloadLength;
            if (lenIndicator <= 125) {
                payloadLength = lenIndicator;
            } else if (lenIndicator == 126) {
                int hi = readRequiredByte();
                int lo = readRequiredByte();
                payloadLength = ((hi << 8) | lo) & 0xFFFFL;
            } else {
                byte[] len8 = readExactBytes(8);
                if ((len8[0] & 0x80) != 0) {
                    throw new WebSocketProtocolException(
                            WS_CLOSE_PROTOCOL_ERROR, "Negative 64-bit WebSocket payload length");
                }
                payloadLength = 0L;
                for (int i = 0; i < 8; i++) {
                    payloadLength = (payloadLength << 8) | (len8[i] & 0xFFL);
                }
            }

            if (payloadLength > MAX_FRAME_PAYLOAD_BYTES) {
                throw new WebSocketProtocolException(
                        WS_CLOSE_MESSAGE_TOO_BIG, "Frame payload exceeds 1 MiB limit: " + payloadLength);
            }

            byte[] maskKey = readExactBytes(4);
            byte[] payload = readExactBytes((int) payloadLength);
            for (int i = 0; i < payload.length; i++) {
                payload[i] ^= maskKey[i & 0x03];
            }
            this.lastInboundFrameAtNanos = System.nanoTime();
            this.awaitingPongDeadlineNanos = 0L;
            return new RawWsFrame(fin, opcode, payload);
        }

        private int readRequiredByte() throws IOException {
            int b = in.read();
            if (b == -1) {
                throw new EOFException("Unexpected EOF inside WebSocket frame");
            }
            return b;
        }

        private byte[] readExactBytes(int len) throws IOException {
            if (len == 0) {
                return new byte[0];
            }
            byte[] buf = new byte[len];
            int off = 0;
            while (off < len) {
                int n = in.read(buf, off, len - off);
                if (n == -1) {
                    throw new EOFException("Unexpected EOF reading WebSocket frame payload");
                }
                off += n;
            }
            return buf;
        }

        void writeFrameDirect(WsEnvelope frame) throws IOException {
            String plainJson = WsEnvelopeCodec.encode(frame);
            synchronized (writeMonitor) {
                String encoded = plainJson;
                PinnedEcdhE2eeChannel ch = this.e2eeChannel;
                if (ch != null) {
                    try {
                        encoded = ch.sealUtf8Frame(encoded);
                    } catch (GeneralSecurityException e) {
                        throw new IOException("E2EE frame encryption failed", e);
                    }
                }
                writeRawServerFrame(WS_OP_TEXT, encoded.getBytes(StandardCharsets.UTF_8));
            }
        }

        void sendCloseDirect(int statusCode, String reason) throws IOException {
            byte[] reasonBytes = (reason == null)
                    ? new byte[0]
                    : reason.getBytes(StandardCharsets.UTF_8);
            int cappedReasonLen = Math.min(reasonBytes.length, 123);
            byte[] payload = new byte[2 + cappedReasonLen];
            payload[0] = (byte) ((statusCode >>> 8) & 0xFF);
            payload[1] = (byte) (statusCode & 0xFF);
            if (cappedReasonLen > 0) {
                System.arraycopy(reasonBytes, 0, payload, 2, cappedReasonLen);
            }
            writeRawServerFrame(WS_OP_CLOSE, payload);
        }

        void sendCloseSafe(int statusCode, String reason) {
            try {
                sendCloseDirect(statusCode, reason);
            } catch (IOException ignored) {
            }
        }

        void trySendPolicyTimeoutClose() {
            try {
                socket.setSoTimeout(500);
                writeFrameDirect(WsEnvelope.authError(
                        null, "AUTH_TIMEOUT", "AUTH_HELLO deadline exceeded"));
                sendCloseDirect(WS_CLOSE_POLICY_VIOLATION, "AUTH_HELLO deadline exceeded");
            } catch (IOException ignored) {
            }
        }

        private void writeRawServerFrame(int opcode, byte[] payload) throws IOException {
            int len = payload.length;
            synchronized (writeMonitor) {
                out.write(0x80 | (opcode & 0x0F)); // FIN=1, unmasked server-to-client frame
                if (len <= 125) {
                    out.write(len);
                } else if (len <= 0xFFFF) {
                    out.write(126);
                    out.write((len >>> 8) & 0xFF);
                    out.write(len & 0xFF);
                } else {
                    out.write(127);
                    long l = len;
                    for (int shift = 56; shift >= 0; shift -= 8) {
                        out.write((int) ((l >>> shift) & 0xFF));
                    }
                }
                if (len > 0) {
                    out.write(payload);
                }
                out.flush();
            }
        }
    }
}
