package io.shafthq.rogterm.server;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

import io.shafthq.rogterm.core.SessionSummary;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import org.testng.annotations.Test;

/**
 * Deterministic unit and loopback wire-protocol tests for {@link DesktopConsoleMirrorServer},
 * {@link DesktopTerminalLauncher}, and the extracted desktop bridge resources (RETRO-CARBON-17).
 */
public final class DesktopConsoleMirrorAndLauncherTest {

    private static final class FakeMirrorHost implements DesktopConsoleMirrorServer.MirrorSessionHost {
        final CopyOnWriteArrayList<BiConsumer<byte[], Boolean>> subscribers = new CopyOnWriteArrayList<>();
        final ByteArrayOutputStream receivedInput = new ByteArrayOutputStream();
        final AtomicInteger lastCols = new AtomicInteger(0);
        final AtomicInteger lastRows = new AtomicInteger(0);
        final AtomicReference<String> closedWindowSession = new AtomicReference<>("");
        final CountDownLatch windowClosedLatch = new CountDownLatch(1);
        final CountDownLatch inputLatch = new CountDownLatch(1);
        final CountDownLatch resizeLatch = new CountDownLatch(2);
        byte[] initialReplay = "INITIAL_SCROLLBACK\r\n".getBytes(StandardCharsets.UTF_8);

        @Override
        public boolean subscribeMirror(
                String sessionId, int maxReplayBytes, BiConsumer<byte[], Boolean> chunkConsumer) {
            if (!"sess-1".equals(sessionId)) {
                return false;
            }
            chunkConsumer.accept(initialReplay, Boolean.TRUE);
            subscribers.add(chunkConsumer);
            return true;
        }

        @Override
        public void unsubscribeMirror(String sessionId, BiConsumer<byte[], Boolean> chunkConsumer) {
            subscribers.remove(chunkConsumer);
        }

        @Override
        public void sendInput(String sessionId, byte[] utf8Bytes) {
            synchronized (receivedInput) {
                receivedInput.writeBytes(utf8Bytes);
            }
            inputLatch.countDown();
        }

        @Override
        public void resizeSession(String sessionId, int cols, int rows) {
            lastCols.set(cols);
            lastRows.set(rows);
            resizeLatch.countDown();
        }

        @Override
        public void onDesktopWindowClosed(String sessionId) {
            closedWindowSession.set(sessionId);
            windowClosedLatch.countDown();
        }

        void emitLiveChunk(String text) {
            byte[] data = text.getBytes(StandardCharsets.UTF_8);
            for (BiConsumer<byte[], Boolean> sub : subscribers) {
                sub.accept(data, Boolean.FALSE);
            }
        }
    }

    @Test
    public void testMirrorServerTokenPermissionsReplayBidirectionalDataAndServerExit() throws Exception {
        Path tempDir = Files.createTempDirectory("rogterm-mirror-test-");
        try {
            FakeMirrorHost host = new FakeMirrorHost();
            ServerRetrospectiveStore retro = ServerRetrospectiveStore.inMemory();
            try (DesktopConsoleMirrorServer server =
                    new DesktopConsoleMirrorServer(host, tempDir.resolve("tokens"), 65_536, 8, retro)) {
                assertTrue(server.boundLoopbackPort() > 0);

                DesktopConsoleMirrorServer.AttachGrant grant = server.createAttachGrant("sess-1", true);
                assertTrue(Files.isRegularFile(grant.tokenFile()));
                if (grant.tokenFile().getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    Set<PosixFilePermission> perms = Files.getPosixFilePermissions(grant.tokenFile());
                    assertEquals(perms, Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                }
                UserPrincipal dummyPrincipal = new UserPrincipal() {
                    @Override
                    public String getName() {
                        return "WORKSTATION\\Owner";
                    }
                };
                AclEntry acl = DesktopConsoleMirrorServer.buildOwnerOnlyAclEntry(dummyPrincipal, false);
                assertEquals(acl.principal().getName(), "WORKSTATION\\Owner");

                String tokenHex = Files.readString(grant.tokenFile(), StandardCharsets.US_ASCII).trim();
                assertEquals(tokenHex.length(), 64);

                // Wrong token must be rejected without consuming the valid grant
                try (Socket badSock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                    DataOutputStream badOut = new DataOutputStream(badSock.getOutputStream());
                    DataInputStream badIn = new DataInputStream(badSock.getInputStream());
                    badOut.write("ROGDM1".getBytes(StandardCharsets.US_ASCII));
                    badOut.write("0".repeat(64).getBytes(StandardCharsets.US_ASCII));
                    badOut.writeShort(100);
                    badOut.writeShort(30);
                    badOut.flush();
                    byte[] ack = new byte[8];
                    badIn.readFully(ack);
                    assertEquals(new String(ack, 0, 6, StandardCharsets.US_ASCII), "ROGDOK");
                    assertEquals(ack[6], (byte) 0x01);
                }

                // Valid handshake succeeds and deletes token file on server side too
                try (Socket sock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                    DataOutputStream out = new DataOutputStream(sock.getOutputStream());
                    DataInputStream in = new DataInputStream(sock.getInputStream());
                    out.write("ROGDM1".getBytes(StandardCharsets.US_ASCII));
                    out.write(tokenHex.getBytes(StandardCharsets.US_ASCII));
                    out.writeShort(132);
                    out.writeShort(42);
                    out.flush();

                    byte[] ack = new byte[8];
                    in.readFully(ack);
                    assertEquals(new String(ack, 0, 6, StandardCharsets.US_ASCII), "ROGDOK");
                    assertEquals(ack[6], (byte) 0x00);
                    assertFalse(Files.exists(grant.tokenFile()), "Consumed token file must be deleted");

                    // Replay attempt with the same token must be rejected
                    try (Socket replaySock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                        DataOutputStream rOut = new DataOutputStream(replaySock.getOutputStream());
                        DataInputStream rIn = new DataInputStream(replaySock.getInputStream());
                        rOut.write("ROGDM1".getBytes(StandardCharsets.US_ASCII));
                        rOut.write(tokenHex.getBytes(StandardCharsets.US_ASCII));
                        rOut.writeShort(80);
                        rOut.writeShort(24);
                        rOut.flush();
                        byte[] rAck = new byte[8];
                        rIn.readFully(rAck);
                        assertEquals(rAck[6], (byte) 0x01);
                    }

                    // Read initial scrollback OP_DATA
                    assertEquals(in.readByte(), DesktopConsoleMirrorServer.OP_DATA);
                    int rLen = in.readInt();
                    byte[] rBuf = new byte[rLen];
                    in.readFully(rBuf);
                    assertEquals(new String(rBuf, StandardCharsets.UTF_8), "INITIAL_SCROLLBACK\r\n");

                    // Send client input & clamped resize + ping
                    byte[] kb = "echo hello\r".getBytes(StandardCharsets.UTF_8);
                    out.writeByte(DesktopConsoleMirrorServer.OP_DATA);
                    out.writeInt(kb.length);
                    out.write(kb);

                    out.writeByte(DesktopConsoleMirrorServer.OP_RESIZE);
                    out.writeInt(4);
                    out.writeShort(999);
                    out.writeShort(2);

                    out.writeByte(DesktopConsoleMirrorServer.OP_PING);
                    out.writeInt(4);
                    out.write(new byte[]{1, 2, 3, 4});
                    out.flush();

                    assertTrue(host.inputLatch.await(3, TimeUnit.SECONDS));
                    assertTrue(host.resizeLatch.await(3, TimeUnit.SECONDS));
                    assertEquals(host.receivedInput.toString(StandardCharsets.UTF_8), "echo hello\r");
                    assertEquals(host.lastCols.get(), 240);
                    assertEquals(host.lastRows.get(), 5);

                    assertEquals(in.readByte(), DesktopConsoleMirrorServer.OP_PONG);
                    assertEquals(in.readInt(), 4);
                    byte[] pongPayload = new byte[4];
                    in.readFully(pongPayload);
                    assertEquals(pongPayload, new byte[]{1, 2, 3, 4});

                    // Live output followed by server-side exit(42) must NOT trigger onDesktopWindowClosed
                    host.emitLiveChunk("LIVE_LINE\r\n");
                    server.notifySessionExited("sess-1", 42);

                    assertEquals(in.readByte(), DesktopConsoleMirrorServer.OP_DATA);
                    int liveLen = in.readInt();
                    byte[] liveBytes = new byte[liveLen];
                    in.readFully(liveBytes);
                    assertEquals(new String(liveBytes, StandardCharsets.UTF_8), "LIVE_LINE\r\n");

                    assertEquals(in.readByte(), DesktopConsoleMirrorServer.OP_EXIT);
                    assertEquals(in.readInt(), 4);
                    assertEquals(in.readInt(), 42);
                }

                assertFalse(host.windowClosedLatch.await(150, TimeUnit.MILLISECONDS));
                assertEquals(host.closedWindowSession.get(), "");
            }
        } finally {
            deleteRecursivelyQuietly(tempDir);
        }
    }

    @Test
    public void testWindowCloseFromClientPosixAttachScriptAndPtySessionManagerMirror() throws Exception {
        Path tempDir = Files.createTempDirectory("rogterm-mirror-close-");
        try {
            FakeMirrorHost host = new FakeMirrorHost();
            try (DesktopConsoleMirrorServer server =
                    new DesktopConsoleMirrorServer(host, tempDir.resolve("tokens"), 65_536, 4, null)) {

                DesktopConsoleMirrorServer.AttachGrant g1 = server.createAttachGrant("sess-1", true);
                String tok1 = Files.readString(g1.tokenFile(), StandardCharsets.US_ASCII).trim();
                try (Socket sock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                    DataOutputStream out = new DataOutputStream(sock.getOutputStream());
                    DataInputStream in = new DataInputStream(sock.getInputStream());
                    out.write("ROGDM1".getBytes(StandardCharsets.US_ASCII));
                    out.write(tok1.getBytes(StandardCharsets.US_ASCII));
                    out.writeShort(80);
                    out.writeShort(24);
                    out.flush();
                    byte[] ack = new byte[8];
                    in.readFully(ack);
                    assertEquals(ack[6], (byte) 0x00);

                    out.writeByte(DesktopConsoleMirrorServer.OP_WINDOW_CLOSED);
                    out.writeInt(0);
                    out.flush();
                }
                assertTrue(host.windowClosedLatch.await(3, TimeUnit.SECONDS));
                assertEquals(host.closedWindowSession.get(), "sess-1");

                Path attachPy = tempDir.resolve("posix_desktop_attach.py");
                try (var inRes = PtySessionManager.class.getResourceAsStream(
                        PtySessionManager.POSIX_DESKTOP_ATTACH_RESOURCE)) {
                    assertNotNull(inRes);
                    Files.write(attachPy, inRes.readAllBytes());
                }
                DesktopConsoleMirrorServer.AttachGrant g2 = server.createAttachGrant("sess-1", false);
                assertTrue(Files.exists(g2.tokenFile()));

                ProcessBuilder pb = new ProcessBuilder(
                        "python3",
                        "-u",
                        attachPy.toString(),
                        Integer.toString(g2.loopbackPort()),
                        DesktopTerminalLauncher.sanitizeWindowTitle("Build #6"));
                pb.environment().put(DesktopTerminalLauncher.ENV_ATTACH_TOKEN_FILE, g2.tokenFile().toString());
                Process proc = pb.start();
                try {
                    long deadline = System.currentTimeMillis() + 3_000L;
                    while (Files.exists(g2.tokenFile()) && System.currentTimeMillis() < deadline) {
                        Thread.sleep(20);
                    }
                    assertFalse(Files.exists(g2.tokenFile()), "posix_desktop_attach.py must unlink token immediately");
                    Thread.sleep(80);
                    server.notifySessionExited("sess-1", 42);
                    assertTrue(proc.waitFor(4, TimeUnit.SECONDS));
                    assertEquals(proc.exitValue(), 42);
                    String stdout = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                    assertTrue(stdout.contains("INITIAL_SCROLLBACK"));
                } finally {
                    proc.destroyForcibly();
                }
            }

            RuntimeDaemonConfig rt = new RuntimeDaemonConfig.Builder(Map.of())
                    .tmuxDiscovery(false)
                    .stateDir(tempDir.resolve("state"))
                    .hooksDir(tempDir.resolve("hooks"))
                    .desktopTerminal("headless")
                    .build();
            try (PtySessionManager mgr = new PtySessionManager(rt)) {
                SessionSummary summary = mgr.startSession(
                        "mirror-live", tempDir.toString(), 80, 24, "/bin/sh", "pty", true);
                assertNotNull(summary.sessionId());
                assertTrue(mgr.stopSession(summary.sessionId(), true));
            }
        } finally {
            deleteRecursivelyQuietly(tempDir);
        }
    }

    @Test
    public void testLauncherSanitizationWindowsSession0AndCrossOsArgvVectors() throws Exception {
        String hostile = "--flag & alpha | beta ; `gamma` $delta \"quote\" 'sq' %VAR% ^! (p) <t> \\ /\r\n";
        String safeTitle = DesktopTerminalLauncher.sanitizeWindowTitle(hostile);
        assertTrue(safeTitle.endsWith(DesktopTerminalLauncher.TITLE_SUFFIX));
        assertFalse(safeTitle.startsWith("-"));
        for (char bad : "&|;^%!\"'`$<>()\\/\r\n".toCharArray()) {
            assertEquals(safeTitle.indexOf(bad), -1, "Metacharacter leaked into title: " + bad);
        }

        expectThrows(
                IllegalArgumentException.class,
                () -> DesktopTerminalLauncher.validateConfiguredDesktopTerminal("wt & custom"));
        expectThrows(
                IllegalArgumentException.class,
                () -> DesktopTerminalLauncher.validateConfiguredDesktopTerminal("--flag-injection"));
        assertEquals(DesktopTerminalLauncher.validateConfiguredDesktopTerminal("WT.EXE"), "wt");
        assertEquals(DesktopTerminalLauncher.validateConfiguredDesktopTerminal("headless"), "headless");

        assertTrue(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("SESSIONNAME", "Services", "USERNAME", "svc")));
        assertTrue(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("USERNAME", "SYSTEM", "USERDOMAIN", "NT AUTHORITY")));
        assertFalse(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("SESSIONNAME", "Console", "USERNAME", "Developer")));
        assertFalse(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("SESSIONNAME", "RDP-Tcp#2", "USERNAME", "Developer")));

        Path s0Dir = Files.createTempDirectory("rogterm-s0-retro-");
        try {
            ServerRetrospectiveStore retro = new ServerRetrospectiveStore(s0Dir);
            DesktopTerminalLauncher.launchWindowsMirrorInternal(
                    "Session0",
                    "/tmp",
                    new DesktopConsoleMirrorServer.AttachGrant("s0", 12345, Path.of("/tmp/fake.tok"), 999999L),
                    Path.of("/tmp/windows_desktop_attach.ps1"),
                    "",
                    Map.of("SESSIONNAME", "Services"),
                    retro);
            assertTrue(Files.readString(retro.activeLogPath(), StandardCharsets.UTF_8).contains("WIN_SESSION0_HEADLESS"));
        } finally {
            deleteRecursivelyQuietly(s0Dir);
        }

        assertEquals(
                DesktopTerminalLauncher.probeCapability(
                                "", "Windows 11", Map.of("SESSIONNAME", "Services"))
                        .desktopGuiMode(),
                DesktopTerminalLauncher.MODE_HEADLESS_ONLY);
        assertEquals(
                DesktopTerminalLauncher.probeCapability(
                                "wt", "Windows 11", Map.of("SESSIONNAME", "Console"))
                        .desktopGuiMode(),
                DesktopTerminalLauncher.MODE_WINDOWS_WT);
        assertEquals(
                DesktopTerminalLauncher.probeCapability(
                                "conhost", "Windows 11", Map.of("SESSIONNAME", "Console"))
                        .desktopGuiMode(),
                DesktopTerminalLauncher.MODE_WINDOWS_CONHOST);
        assertEquals(
                DesktopTerminalLauncher.probeCapability(
                                "", "Mac OS X", Map.of("TERM_PROGRAM", "Apple_Terminal"))
                        .desktopGuiMode(),
                DesktopTerminalLauncher.MODE_MACOS_OSASCRIPT);
        assertEquals(
                DesktopTerminalLauncher.probeCapability(
                                "headless", "Linux", Map.of("DISPLAY", ":0"))
                        .desktopGuiMode(),
                DesktopTerminalLauncher.MODE_HEADLESS_ONLY);

        Path fakePs1 = Path.of("C:\\state\\bridges\\windows_desktop_attach.ps1");
        List<List<String>> winCmds = DesktopTerminalLauncher.buildWindowsLaunchCandidates(
                safeTitle,
                "C:\\workspace",
                fakePs1,
                54321,
                "wt",
                Map.of("SESSIONNAME", "Console"));
        assertFalse(winCmds.isEmpty());
        assertEquals(winCmds.get(0).get(0), "wt.exe");
        for (List<String> argv : winCmds) {
            String joined = String.join(" ", argv);
            assertFalse(joined.contains("ROG_DESKTOP_ATTACH_TOKEN_FILE"));
            assertFalse(joined.contains(".tok"));
        }

        List<String> osaTerm = DesktopTerminalLauncher.buildMacOsOsascriptCommand(
                false, Path.of("/tmp/macos-launch-1.sh"));
        assertEquals(osaTerm.get(0), "/usr/bin/osascript");
        assertTrue(osaTerm.contains("on run argv"));
        assertEquals(osaTerm.get(osaTerm.size() - 2), "--");
        assertEquals(osaTerm.get(osaTerm.size() - 1), "/tmp/macos-launch-1.sh");

        assertEquals(PtySessionManager.windowsConptyBridgeResourceSha256().length(), 64);
        assertEquals(PtySessionManager.windowsDesktopAttachResourceSha256().length(), 64);
        assertEquals(PtySessionManager.posixDesktopAttachResourceSha256().length(), 64);
    }

    private static void deleteRecursivelyQuietly(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            walk.sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }
}
