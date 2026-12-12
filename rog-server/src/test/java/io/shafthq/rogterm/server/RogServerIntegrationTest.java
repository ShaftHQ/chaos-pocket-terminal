package io.shafthq.rogterm.server;

import org.testng.annotations.Test;

import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.MacNormalizer;
import io.shafthq.rogterm.core.PinnedMtlsFactory;
import io.shafthq.rogterm.core.SessionSummary;
import io.shafthq.rogterm.core.WsEnvelopeCodec;
import io.shafthq.rogterm.core.WsEnvelope;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;

/**
 * End-to-end automated integration test suite for {@code io.shafthq.rogterm.server}.
 */
public final class RogServerIntegrationTest {

    @Test
    public void runFullRogServerVerificationSuite() throws Exception {
        main(new String[0]);
    }


    private static final String TEST_SALT_HEX =
            "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";
    private static final String ROG_WIFI_MAC = "c8:7f:54:2a:91:0b";
    private static final String ROG_MACHINE_ID = "4a90b81e7f2c4d659012ab34cd56ef78";
    private static final String ROG_PRODUCT_NAME = "dev-workstation-linux-01";
    private static final String PHONE_WIFI_MAC = "a4:c3:f0:88:77:66";
    private static final String PHONE_DEVICE_SEAL = "mobile-client-android-id-9876543210fedcba";
    private static final String OWNER_SUB = "109876543210987654321";
    private static final String OWNER_EMAIL = "Owner.Rog@example.com";
    private static final String OAUTH_CLIENT_ID = "7744112233-rogterm.apps.googleusercontent.com";

    private RogServerIntegrationTest() {
    }

    public static void main(String[] args) throws Exception {
        System.out.println("=== Running io.shafthq.rogterm.server Integration Test Suite ===");
        long t0 = System.currentTimeMillis();

        testBuildLockAndHardwareAndArpGates();
        testGoogleOidcVerifierRsa2048AndEs256();
        testRealPosixPtyAndLiveTmuxMultiplexer();
        testCycle3DesktopLifecycleGates();
        testMtlsWebSocketRfc6455FullRoundTrip();

        long elapsed = System.currentTimeMillis() - t0;
        System.out.println("=== ALL ROG-SERVER INTEGRATION TESTS PASSED (" + elapsed + " ms) ===");
    }

    // -------------------------------------------------------------------------
    // 1. BuildLockConfig, RogHardwareGuard & KernelArpMacGate
    // -------------------------------------------------------------------------
    private static void testBuildLockAndHardwareAndArpGates() throws Exception {
        System.out.println("[TEST 1/4] Verifying BuildLockConfig, RogHardwareGuard & KernelArpMacGate...");

        String rogHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, ROG_WIFI_MAC + "|" + ROG_MACHINE_ID + "|" + ROG_PRODUCT_NAME);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_WIFI_MAC);
        String phoneDeviceHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_DEVICE_SEAL);
        String googleIdHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL.toLowerCase());
        String dummySpkiHex = "11".repeat(32);

        // Locked build MUST reject devLoopbackMode == true
        expectThrows(SecurityException.class, () -> new BuildLockConfig(
                TEST_SALT_HEX, rogHash, phoneMacHash, phoneDeviceHash, googleIdHash,
                OAUTH_CLIENT_ID, dummySpkiHex, "/server.p12", "secret".toCharArray(),
                true, true));

        // Properties loader MUST reject devLoopbackMode=true
        Properties badProps = new Properties();
        badProps.setProperty("devLoopbackMode", "true");
        expectThrows(SecurityException.class, () -> BuildLockConfig.fromLockedProperties(badProps));

        // CLI MUST reject any loopback/bypass flag
        expectThrows(SecurityException.class, () -> RogDaemonMain.parseArgs(new String[]{"--dev-loopback"}));

        // CLI --version and --probe check
        ByteArrayOutputStream cliOut = new ByteArrayOutputStream();
        int verCode = RogDaemonMain.executeCli(
                new String[]{"--version"},
                new PrintStream(cliOut, true, StandardCharsets.UTF_8),
                System.err);
        assertTrue(verCode == 0, "--version exit code must be 0");
        assertTrue(cliOut.toString(StandardCharsets.UTF_8).contains("rog-term server"),
                "--version output missing banner");

        BuildLockConfig lockedCfg = new BuildLockConfig(
                TEST_SALT_HEX, rogHash, phoneMacHash, phoneDeviceHash, googleIdHash,
                OAUTH_CLIENT_ID, dummySpkiHex, "/server.p12", "secret".toCharArray());
        assertTrue(lockedCfg.lockedBuild() && !lockedCfg.devLoopbackMode(), "Expected strict locked config");

        // Matching workstation hardware passes even when docker/tailscale virtual NICs exist
        RogHardwareGuard matchingGuard = new RogHardwareGuard(lockedCfg, new RogHardwareGuard.HardwareProbe() {
            @Override
            public String osName() {
                return "Linux";
            }

            @Override
            public List<RogHardwareGuard.NicEntry> readPhysicalNics() {
                assertTrue(RogHardwareGuard.isIgnoredInterfaceName("lo"), "lo must be ignored");
                assertTrue(RogHardwareGuard.isIgnoredInterfaceName("docker0"), "docker0 must be ignored");
                assertTrue(RogHardwareGuard.isIgnoredInterfaceName("veth99a1"), "veth must be ignored");
                assertTrue(RogHardwareGuard.isIgnoredInterfaceName("tailscale0"), "tailscale0 must be ignored");
                assertTrue(!RogHardwareGuard.isIgnoredInterfaceName("wlp3s0"), "wlp3s0 must be kept");
                return List.of(
                        new RogHardwareGuard.NicEntry("enp2s0", "10:22:33:44:55:66"),
                        new RogHardwareGuard.NicEntry("wlp3s0", "C8-7F-54-2A-91-0B"));
            }

            @Override
            public String readMachineId() {
                return ROG_MACHINE_ID;
            }

            @Override
            public String readProductName() {
                return ROG_PRODUCT_NAME;
            }

            @Override
            public String readBoardName() {
                return "DEV-BOARD-01";
            }
        });
        RogHardwareGuard.FingerprintReport report = matchingGuard.verifyStrictOrAbort();
        assertTrue(report.physicalNics().size() == 2, "Expected 2 physical NICs");

        // Intruder machine MUST abort immediately with SecurityException
        RogHardwareGuard intruderGuard = new RogHardwareGuard(lockedCfg, new RogHardwareGuard.HardwareProbe() {
            @Override
            public String osName() {
                return "Linux";
            }

            @Override
            public List<RogHardwareGuard.NicEntry> readPhysicalNics() {
                return List.of(new RogHardwareGuard.NicEntry("eth0", "aa:bb:cc:dd:ee:01"));
            }

            @Override
            public String readMachineId() {
                return ROG_MACHINE_ID;
            }

            @Override
            public String readProductName() {
                return "ThinkPad X1 Carbon";
            }

            @Override
            public String readBoardName() {
                return "21HM";
            }
        });
        expectThrows(SecurityException.class, intruderGuard::verifyOrAbort);

        // KernelArpMacGate: verify /proc/net/arp primary read + incomplete 00:00:00:00:00:00 fallback to `ip neigh show`
        Path fakeArpFile = Files.createTempFile("rogterm-proc-arp-", ".txt");
        try {
            Files.writeString(fakeArpFile, String.join("\n",
                    "IP address       HW type     Flags       HW address            Mask     Device",
                    "192.168.1.50     0x1         0x2         a4:c3:f0:88:77:66     *        wlp3s0",
                    "10.0.0.42        0x1         0x0         00:00:00:00:00:00     *        wlp3s0",
                    "172.20.10.9      0x1         0x2         de:ad:be:ef:00:01     *        wlp3s0") + "\n",
                    StandardCharsets.UTF_8);

            AtomicInteger ipNeighCalls = new AtomicInteger();
            KernelArpMacGate arpGate = new KernelArpMacGate(lockedCfg, fakeArpFile, (argv, timeout) -> {
                ipNeighCalls.incrementAndGet();
                assertTrue(argv.equals(List.of("ip", "neigh", "show", "10.0.0.42")),
                        "Unexpected ip neigh argv: " + argv);
                return Optional.of("10.0.0.42 dev wlp3s0 lladdr A4:C3:F0:88:77:66 REACHABLE\n");
            }, false);

            // 192.168.1.50 resolved directly from /proc/net/arp without spawning `ip neigh`
            String mac1 = arpGate.verifyOrThrow(InetAddress.getByName("192.168.1.50"));
            assertTrue(PHONE_WIFI_MAC.equals(mac1) && ipNeighCalls.get() == 0,
                    "Expected direct /proc/net/arp hit");

            // 10.0.0.42 has incomplete 00:00:00:00:00:00 in /proc/net/arp -> falls back to `ip neigh show`
            String mac2 = arpGate.verifyOrThrow(InetAddress.getByName("10.0.0.42"));
            assertTrue(PHONE_WIFI_MAC.equals(mac2) && ipNeighCalls.get() == 1,
                    "Expected ip neigh fallback for incomplete ARP entry");

            // Wrong MAC on LAN -> rejected!
            expectThrows(SecurityException.class,
                    () -> arpGate.verifyOrThrow(InetAddress.getByName("172.20.10.9")));

            // Public IP 8.8.8.8 -> rejected before ARP!
            expectThrows(SecurityException.class,
                    () -> arpGate.verifyOrThrow(InetAddress.getByName("8.8.8.8")));

            // 127.0.0.1 in locked build -> rejected!
            expectThrows(SecurityException.class,
                    () -> arpGate.verifyOrThrow(InetAddress.getByName("127.0.0.1")));
        } finally {
            Files.deleteIfExists(fakeArpFile);
        }
        System.out.println("  -> BuildLockConfig, RogHardwareGuard & KernelArpMacGate OK");
    }

    // -------------------------------------------------------------------------
    // 2. GoogleOidcVerifier (Real RSA-2048 & EC P-256 JWT + JWKS Caching)
    // -------------------------------------------------------------------------
    private static void testGoogleOidcVerifierRsa2048AndEs256() throws Exception {
        System.out.println("[TEST 2/4] Verifying GoogleOidcVerifier with real RSA-2048 & ES256 JWK keys...");

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        KeyPair rsaKp = rsaGen.generateKeyPair();
        RSAPublicKey rsaPub = (RSAPublicKey) rsaKp.getPublic();

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair ecKp = ecGen.generateKeyPair();
        ECPublicKey ecPub = (ECPublicKey) ecKp.getPublic();

        String jwksJson = buildJwksJson("google-rsa-kid-1", rsaPub, "google-ec-kid-2", ecPub);
        Instant fixedNow = Instant.parse("2026-12-10T12:30:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        long nowSec = fixedNow.getEpochSecond();

        BuildLockConfig cfg = createTestBuildLockConfig("22".repeat(32), Path.of("/nonexistent.p12"));

        AtomicInteger jwksFetches = new AtomicInteger();
        GoogleOidcVerifier verifier = new GoogleOidcVerifier(cfg, () -> {
            jwksFetches.incrementAndGet();
            return new GoogleOidcVerifier.JwksResponse(
                    jwksJson, Optional.of("public, max-age=3600, must-revalidate"));
        }, fixedClock);

        // Case A: Valid RS256 Google OIDC id_token -> PASS
        String validRsaJwt = signRsa256Jwt(
                "google-rsa-kid-1",
                rsaKp,
                "https://accounts.google.com",
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                true,
                nowSec + 600);
        GoogleOidcVerifier.VerificationResult resPass = verifier.verify(validRsaJwt);
        assertTrue(resPass instanceof GoogleOidcVerifier.VerificationResult.Verified,
                "Expected valid RS256 JWT to verify, got: " + resPass);

        // Verify Cache-Control max-age caching prevented redundant HTTP fetches
        GoogleOidcVerifier.VerificationResult resCached = verifier.verify(validRsaJwt);
        assertTrue(resCached instanceof GoogleOidcVerifier.VerificationResult.Verified,
                "Expected cached RS256 verification pass");
        assertTrue(jwksFetches.get() == 1, "Expected exactly 1 JWKS fetch due to max-age cache");

        // Case B: Wrong aud -> FAIL
        String wrongAudJwt = signRsa256Jwt(
                "google-rsa-kid-1",
                rsaKp,
                "https://accounts.google.com",
                "wrong-client-id.apps.googleusercontent.com",
                OWNER_SUB,
                OWNER_EMAIL,
                true,
                nowSec + 600);
        assertTrue(verifier.verify(wrongAudJwt) instanceof GoogleOidcVerifier.VerificationResult.Rejected,
                "Wrong aud JWT must be rejected");

        // Case C: Expired exp (now - 120s, beyond 30s skew) -> FAIL
        String expiredJwt = signRsa256Jwt(
                "google-rsa-kid-1",
                rsaKp,
                "https://accounts.google.com",
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                true,
                nowSec - 120);
        assertTrue(verifier.verify(expiredJwt) instanceof GoogleOidcVerifier.VerificationResult.Rejected,
                "Expired exp JWT must be rejected");

        // Case D: Wrong sub|email hash -> FAIL
        String wrongUserJwt = signRsa256Jwt(
                "google-rsa-kid-1",
                rsaKp,
                "https://accounts.google.com",
                OAUTH_CLIENT_ID,
                "999999999999999999999",
                "intruder@example.com",
                true,
                nowSec + 600);
        assertTrue(verifier.verify(wrongUserJwt) instanceof GoogleOidcVerifier.VerificationResult.Rejected,
                "Wrong sub|email identity hash must be rejected");

        // Case E: Tampered signature -> FAIL
        String tamperedJwt = validRsaJwt.substring(0, validRsaJwt.length() - 4) + "AAAA";
        assertTrue(verifier.verify(tamperedJwt) instanceof GoogleOidcVerifier.VerificationResult.Rejected,
                "Tampered signature JWT must be rejected");

        // Case F: Valid ES256 rotated Google key -> PASS
        String validEs256Jwt = signEs256Jwt(
                "google-ec-kid-2",
                ecKp,
                "accounts.google.com",
                OAUTH_CLIENT_ID,
                OWNER_SUB,
                OWNER_EMAIL,
                nowSec + 600);
        assertTrue(verifier.verify(validEs256Jwt) instanceof GoogleOidcVerifier.VerificationResult.Verified,
                "Expected valid ES256 JWT to verify");

        System.out.println("  -> GoogleOidcVerifier RS256 + ES256 + Cache-Control + negative cases OK");
    }

    // -------------------------------------------------------------------------
    // 3. Real POSIX PTY + ANSI + TIOCSWINSZ Resize + Ctrl+C SIGINT + Live tmux
    // -------------------------------------------------------------------------
    private static void testRealPosixPtyAndLiveTmuxMultiplexer() throws Exception {
        System.out.println("[TEST 3/4] Verifying real POSIX PTY (isatty, ANSI, stty resize, Ctrl+C, tmux)...");

        String isolatedTmuxSocket = "rogterm_it_" + UUID.randomUUID().toString().substring(0, 8);
        String tmuxSessionName = "workstationdev";

        // Spawn a pre-existing detached tmux session on our isolated socket before starting manager!
        runCheckedCommand(List.of(
                "tmux", "-L", isolatedTmuxSocket, "new-session", "-d", "-s", tmuxSessionName));

        try (PtySessionManager manager = new PtySessionManager(true, isolatedTmuxSocket)) {
            // 3A. Verify pre-existing tmux session is auto-discovered and attached via real PTY
            List<SessionSummary> discovered = manager.listSessions();
            boolean foundTmux = discovered.stream()
                    .anyMatch(s -> "tmux".equals(s.backend()) && s.title().startsWith(tmuxSessionName + " · "));
            assertTrue(foundTmux, "Expected pre-existing tmux session to be auto-discovered: " + discovered);

            // 3B. Spawn a dedicated interactive bash POSIX PTY session
            SessionSummary bashSession = manager.startSession("rog-bash", "/tmp", 100, 30, "/bin/bash");
            String sid = bashSession.sessionId();

            ByteArrayOutputStream liveCapture = new ByteArrayOutputStream();
            manager.subscribeWithReplay(sid, (sessionId, chunk, isReplay) -> {
                synchronized (liveCapture) {
                    liveCapture.writeBytes(chunk);
                }
            });

            // Confirm genuine TTY (`isatty() == True`) and ANSI color escape sequences
            String probeCmd = "python3 -c \"import sys; print('PTY_ISATTY=' + str(sys.stdout.isatty()))\""
                    + " && printf '\\033[32mANSI_COLOR_OK\\033[0m\\n'\n";
            manager.sendInput(sid, probeCmd.getBytes(StandardCharsets.UTF_8));
            awaitOutputContains(liveCapture, "PTY_ISATTY=True", 5000);
            awaitOutputContains(liveCapture, "\u001b[32mANSI_COLOR_OK\u001b[0m", 5000);

            // Resize PTY window to 132 cols x 43 rows and verify via `stty size`
            manager.resizeSession(sid, 132, 43);
            manager.sendInput(sid, "stty size | awk '{print \"WINSZ=\"$1\"x\"$2}'\n"
                    .getBytes(StandardCharsets.UTF_8));
            awaitOutputContains(liveCapture, "WINSZ=43x132", 5000);

            // Verify raw Ctrl+C (\x03) triggers real kernel PTY line-discipline SIGINT
            String sigintScript = "python3 -c \"import signal,time; "
                    + "signal.signal(signal.SIGINT, lambda *a: (print('CAUGHT_CTRL_C_SIGINT', flush=True), exit(0))); "
                    + "print('WAITING_FOR_SIGINT', flush=True); time.sleep(30)\"\n";
            manager.sendInput(sid, sigintScript.getBytes(StandardCharsets.UTF_8));
            awaitOutputContains(liveCapture, "WAITING_FOR_SIGINT", 5000);
            manager.sendInput(sid, new byte[]{0x03}); // Raw Ctrl+C
            awaitOutputContains(liveCapture, "CAUGHT_CTRL_C_SIGINT", 5000);

            // Verify 512 KB scrollback ring buffer replay delivers isReplay=true history to late subscriber
            ByteArrayOutputStream replayCapture = new ByteArrayOutputStream();
            List<Boolean> replayFlags = new CopyOnWriteArrayList<>();
            manager.replayScrollbackOnly(sid, (sessionId, chunk, isReplay) -> {
                replayFlags.add(isReplay);
                replayCapture.writeBytes(chunk);
            });
            String replayedText = replayCapture.toString(StandardCharsets.UTF_8);
            assertTrue(!replayFlags.isEmpty() && replayFlags.stream().allMatch(Boolean::booleanValue),
                    "Scrollback replay chunks must all be marked isReplay=true");
            assertTrue(replayedText.contains("PTY_ISATTY=True") && replayedText.contains("WINSZ=43x132"),
                    "512 KB scrollback replay missing prior session output");

            // 3C. Verify Headed tmux session preserves 100% of multi-page burst scrollback history
            //     (simulating running an ~150-line CLI `--help` command twice inside a 36-row tmux pane!)
            SessionSummary headedTmux = manager.startSession(
                    "rog-1", "/tmp", 96, 36, "/bin/bash", "tmux", Boolean.TRUE);
            assertTrue("headed".equals(headedTmux.backend()),
                    "Expected headed tmux backend badge, got: " + headedTmux.backend());
            String hsid = headedTmux.sessionId();
            ByteArrayOutputStream tmuxBurstStream = new ByteArrayOutputStream();
            io.shafthq.rogterm.core.AnsiTerminalBuffer mobileBuffer =
                    new io.shafthq.rogterm.core.AnsiTerminalBuffer(96, 36, 20_000);
            manager.subscribeWithReplay(hsid, (sessionId, chunk, isReplay) -> {
                synchronized (tmuxBurstStream) {
                    tmuxBurstStream.writeBytes(chunk);
                    mobileBuffer.feedBytes(chunk);
                }
            });

            for (int burst = 1; burst <= 2; burst++) {
                String burstCmd = "for i in $(seq -w 1 150); do printf \"\\033[36mAGY_HELP_B"
                        + burst + "_LINE_%s\\033[0m --option-flag description text\\n\" \"$i\"; done\n";
                manager.sendInput(hsid, burstCmd.getBytes(StandardCharsets.UTF_8));
                awaitOutputContains(tmuxBurstStream, "AGY_HELP_B" + burst + "_LINE_150", 8000);
            }

            String renderedMobileTranscript = mobileBuffer.plainTextPreview();
            int prevIdx = -1;
            for (int burst = 1; burst <= 2; burst++) {
                for (int lineNum = 1; lineNum <= 150; lineNum++) {
                    String token = String.format("AGY_HELP_B%d_LINE_%03d", burst, lineNum);
                    int idx = renderedMobileTranscript.indexOf(token);
                    assertTrue(idx > prevIdx,
                            "Uncropped tmux scrollback missing or out-of-order token " + token
                                    + " (idx=" + idx + ", prevIdx=" + prevIdx + ")");
                    prevIdx = idx;
                }
            }
            assertTrue(manager.stopSession(hsid, true), "Expected headed tmux stopSession(force=true)");

            // 3D. Real Linux PTY `bash --norc --noprofile -i` readline UP/DOWN wrapped-prompt history test (54 cols)
            verifyRealBashReadlineWrappedPromptHistory(manager);

            // 3E. Desktop (140-col) -> Mobile client (54-col) live tmux attach + resize + UP/DOWN readline test
            verifyDesktopToMobileTmuxReadlineHistory(manager, isolatedTmuxSocket);

            // Cleanly stop session
            assertTrue(manager.stopSession(sid, false), "Expected stopSession to return true");
            for (SessionSummary s : manager.listSessions()) {
                if ("tmux".equals(s.backend())) {
                    manager.stopSession(s.sessionId(), true);
                }
            }
        } finally {
            // Ensure isolated tmux test server is cleaned up
            new ProcessBuilder(List.of("tmux", "-L", isolatedTmuxSocket, "kill-server"))
                    .start()
                    .waitFor(2, TimeUnit.SECONDS);
        }
        System.out.println("  -> Real POSIX PTY (isatty=True, ANSI, TIOCSWINSZ 43x132, Ctrl+C SIGINT, tmux) OK");
    }

    private static void verifyRealBashReadlineWrappedPromptHistory(PtySessionManager manager) throws Exception {
        System.out.println("  -> [3D] Verifying real 54-col POSIX PTY bash --norc -i readline UP/DOWN on 86-char prompt...");
        int cols = 54;
        int rows = 28;
        SessionSummary rlSession = manager.startSession("rog-readline-54", "/tmp", cols, rows, "/bin/bash");
        String rsid = rlSession.sessionId();

        ByteArrayOutputStream rawStream = new ByteArrayOutputStream();
        io.shafthq.rogterm.core.AnsiTerminalBuffer termBuf =
                new io.shafthq.rogterm.core.AnsiTerminalBuffer(cols, rows, 20_000);
        manager.subscribeWithReplay(rsid, (sessionId, chunk, isReplay) -> {
            synchronized (rawStream) {
                rawStream.writeBytes(chunk);
                termBuf.feedBytes(chunk);
            }
        });

        // Replace login shell with deterministic `bash --norc --noprofile -i` carrying an 86-char colored ROG prompt
        String visiblePrompt = "dev@workstation-linux-host-node-01-alpha-server:/home/dev/workdir/shafthq.github.io2$ ";
        assertTrue(visiblePrompt.length() == 86, "Expected exact 86-char visible prompt, got " + visiblePrompt.length());
        String launchCleanBash = "exec env TERM=xterm-256color HISTFILE= COLUMNS=54 LINES=28 "
                + "PS1='\\[\\e[01;32m\\]dev@workstation-linux-host-node-01-alpha-server\\[\\e[00m\\]:"
                + "\\[\\e[01;34m\\]/home/dev/workdir/shafthq.github.io2\\[\\e[00m\\]$ ' "
                + "/bin/bash --norc --noprofile -i\r";
        manager.sendInput(rsid, launchCleanBash.getBytes(StandardCharsets.UTF_8));
        awaitOutputContains(rawStream, "/home/dev/workdir/shafthq.github.io2", 5000);
        Thread.sleep(120);

        // Clear screen inside clean interactive bash and emit 2 historical sentinel lines above the prompt
        manager.sendInput(rsid, "\u000C".getBytes(StandardCharsets.UTF_8));
        Thread.sleep(120);
        termBuf.clear();

        String sentinelCmd = "printf 'HIST_GUARD_ROW_01_PRISTINE\\nHIST_GUARD_ROW_02_PRISTINE\\n'\r";
        manager.sendInput(rsid, sentinelCmd.getBytes(StandardCharsets.UTF_8));
        awaitBufferContains(termBuf, "HIST_GUARD_ROW_02_PRISTINE", 5000);
        Thread.sleep(100);

        // Execute three 70..124 char commands so readline history has multi-row wrapped entries
        String cmdA = "true --rog-daemon-unzip-simulation ~/Downloads/rog_pocket_term_rog_daemon_.zip -d ~/rog-pocket-term-bin";
        String cmdB = "true --rog-autostart-installer ~/rog-pocket-term-bin/install-rog-autostart.sh --verify-systemd-service-unit-active";
        String cmdC = "true --rog-short-74-char-check ~/rog-pocket-term-bin/verify-mtls-pin-ok";
        assertTrue(cmdA.length() >= 70 && cmdB.length() >= 110 && cmdC.length() >= 70, "Commands must span 70..130 chars");

        for (String cmd : List.of(cmdA, cmdB, cmdC)) {
            int beforeCount = countOccurrences(termBuf.plainTextPreview().replace("\n", ""), "shafthq.github.io2$ ");
            manager.sendInput(rsid, (cmd + "\r").getBytes(StandardCharsets.UTF_8));
            awaitPromptCountAtLeast(termBuf, beforeCount + 1, 5000);
            Thread.sleep(80);
        }

        // Snapshot all historical lines strictly above the final active 2-row 86-char prompt!
        List<io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine> beforeArrows = termBuf.snapshotLines();
        assertTrue(beforeArrows.size() >= 6, "Expected historical lines + active 2-row prompt, got " + beforeArrows.size());
        int promptStartIdx = beforeArrows.size() - 2;
        assertEqualsStr(visiblePrompt.substring(0, cols), beforeArrows.get(promptStartIdx).plainText(),
                "Active prompt sub-row 0 before arrow keys");
        assertEqualsStr(visiblePrompt.substring(cols), beforeArrows.get(promptStartIdx + 1).plainText(),
                "Active prompt sub-row 1 before arrow keys");

        List<String> frozenHistoryAbovePrompt = new ArrayList<>(promptStartIdx);
        for (int i = 0; i < promptStartIdx; i++) {
            frozenHistoryAbovePrompt.add(beforeArrows.get(i).plainText());
        }

        // Press UP (cmdC), UP (cmdB), UP (cmdA), DOWN (cmdB), UP (cmdA) and verify EVERY recall!
        Object[][] steps = new Object[][]{
                {"\u001B[A", cmdC},
                {"\u001B[A", cmdB},
                {"\u001B[A", cmdA},
                {"\u001B[B", cmdB},
                {"\u001B[A", cmdA}
        };
        for (Object[] step : steps) {
            String keySeq = (String) step[0];
            String expectedCmd = (String) step[1];
            manager.sendInput(rsid, keySeq.getBytes(StandardCharsets.UTF_8));
            String expectedActiveLogical = visiblePrompt + expectedCmd;
            awaitActiveWrappedPromptEquals(termBuf, promptStartIdx, cols, expectedActiveLogical, 5000);

            // Assert EVERY historical line above promptStartIdx is 100% UNTOUCHED!
            List<io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine> curSnap = termBuf.snapshotLines();
            for (int i = 0; i < promptStartIdx; i++) {
                assertEqualsStr(frozenHistoryAbovePrompt.get(i), curSnap.get(i).plainText(),
                        "Historical line " + i + " corrupted during readline arrow navigation!");
            }
            // Assert NO row exceeds `cols` characters (preventing Android TextView double-wrap!)
            for (int i = promptStartIdx; i < curSnap.size(); i++) {
                String rowText = curSnap.get(i).plainText();
                assertTrue(rowText.length() <= cols,
                        "Row " + i + " exceeded cols=" + cols + " (" + rowText.length() + "): " + rowText);
            }
        }

        assertTrue(manager.stopSession(rsid, true), "Stop 54-col readline test session");
        System.out.println("  -> [3D] 54-col bash readline UP/UP/UP/DOWN/UP wrapped history 100% pristine!");
    }

    private static void verifyDesktopToMobileTmuxReadlineHistory(
            PtySessionManager manager, String isolatedTmuxSocket) throws Exception {
        System.out.println("  -> [3E] Verifying 140-col desktop tmux -> 54-col mobile attach + resize + UP/DOWN...");
        String deskSock = isolatedTmuxSocket + "_desk";
        String deskSessionName = "rogdesk54";
        String visiblePrompt = "dev@workstation-linux-host-node-01-alpha-server:/home/dev/workdir/shafthq.github.io2$ ";
        String bashInit = "env TERM=xterm-256color HISTFILE= "
                + "PS1='\\[\\e[01;32m\\]dev@workstation-linux-host-node-01-alpha-server\\[\\e[00m\\]:"
                + "\\[\\e[01;34m\\]/home/dev/workdir/shafthq.github.io2\\[\\e[00m\\]$ ' "
                + "/bin/bash --norc --noprofile -i";
        runCheckedCommand(List.of(
                "tmux", "-L", deskSock, "new-session", "-d",
                "-s", deskSessionName, "-x", "140", "-y", "36", bashInit));
        try {
            Thread.sleep(250);
            String cmd1 = "true --unzip-desktop ~/Downloads/rog_pocket_term_rog_daemon_.zip -d ~/rog-pocket-term-bin";
            String cmd2 = "true --install-autostart ~/rog-pocket-term-bin/install-rog-autostart.sh";
            runCheckedCommand(List.of("tmux", "-L", deskSock, "send-keys", "-t", deskSessionName,
                    "echo TMUX_DESKTOP_HISTORY_GUARD_OK", "Enter"));
            Thread.sleep(100);
            runCheckedCommand(List.of("tmux", "-L", deskSock, "send-keys", "-t", deskSessionName, cmd1, "Enter"));
            Thread.sleep(100);
            runCheckedCommand(List.of("tmux", "-L", deskSock, "send-keys", "-t", deskSessionName, cmd2, "Enter"));
            Thread.sleep(150);

            try (PtySessionManager mobileMgr = new PtySessionManager(true, deskSock)) {
                SessionSummary attached = mobileMgr.listSessions().stream()
                        .filter(s -> "desk".equals(s.backend()) || s.title().startsWith("desk #") || s.title().contains(deskSessionName))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("Failed to discover desktop session " + deskSessionName));
                assertTrue(attached.cols() == 140,
                        "ADV1-03: Discovered tmux session must preserve live 140-col desktop width, got " + attached.cols());
                Thread.sleep(250);
                Process geomCheck = new ProcessBuilder(
                        List.of("tmux", "-L", deskSock, "display-message", "-p", "-t", deskSessionName, "#{window_width}"))
                        .redirectErrorStream(true).start();
                String liveDeskWidth = new String(geomCheck.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
                geomCheck.waitFor(2, TimeUnit.SECONDS);
                assertEqualsStr("140", liveDeskWidth,
                        "ADV1-03: Passive -f ignore-size bridge must NEVER shrink 140-col desktop tmux before mobile resizes!");

                // Initialize mobile buffer at server's initial cols/rows (matching MtlsWsClient.applyJsonToModel!)
                io.shafthq.rogterm.core.AnsiTerminalBuffer mobileBuf =
                        new io.shafthq.rogterm.core.AnsiTerminalBuffer(attached.cols(), attached.rows(), 20_000);
                mobileMgr.subscribeWithReplay(attached.sessionId(), (sid, chunk, isReplay) -> mobileBuf.feedBytes(chunk));
                awaitBufferContains(mobileBuf, "TMUX_DESKTOP_HISTORY_GUARD_OK", 5000);
                Thread.sleep(150);

                // Simulate mobile client onConnected -> resizeSession(54, 30)
                int mobileCols = 54;
                int mobileRows = 30;
                mobileBuf.resize(mobileCols, mobileRows);
                mobileMgr.resizeSession(attached.sessionId(), mobileCols, mobileRows);
                Thread.sleep(200);

                List<io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine> afterResize = mobileBuf.snapshotLines();
                int promptIdx = afterResize.size() - 2;
                assertTrue(promptIdx >= 2, "Expected history lines above 2-row resized tmux prompt");
                List<String> frozenHistory = new ArrayList<>(promptIdx);
                for (int i = 0; i < promptIdx; i++) {
                    frozenHistory.add(afterResize.get(i).plainText());
                }

                // Cycle UP (cmd2), UP (cmd1), DOWN (cmd2), UP (cmd1)
                Object[][] nav = new Object[][]{
                        {"\u001B[A", cmd2},
                        {"\u001B[A", cmd1},
                        {"\u001B[B", cmd2},
                        {"\u001B[A", cmd1}
                };
                for (Object[] step : nav) {
                    mobileMgr.resizeSession(attached.sessionId(), mobileCols, mobileRows);
                    mobileMgr.sendInput(attached.sessionId(), ((String) step[0]).getBytes(StandardCharsets.UTF_8));
                    awaitActiveWrappedPromptEquals(mobileBuf, promptIdx, mobileCols, visiblePrompt + step[1], 5000);

                    List<io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine> snap = mobileBuf.snapshotLines();
                    for (int i = 0; i < promptIdx; i++) {
                        assertEqualsStr(frozenHistory.get(i), snap.get(i).plainText(),
                                "Tmux historical line " + i + " corrupted during mobile UP/DOWN!");
                    }
                }
                assertTrue(manager != null && mobileMgr.stopSession(attached.sessionId(), true), "Stop attached tmux");
            }
        } finally {
            new ProcessBuilder(List.of("tmux", "-L", deskSock, "kill-server"))
                    .start()
                    .waitFor(2, TimeUnit.SECONDS);
        }
        System.out.println("  -> [3E] Desktop->Mobile tmux 54-col UP/DOWN readline history 100% pristine!");
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    private static void awaitBufferContains(
            io.shafthq.rogterm.core.AnsiTerminalBuffer buf, String needle, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (buf.plainTextPreview().contains(needle)) {
                return;
            }
            Thread.sleep(25);
        }
        throw new AssertionError("Timed out awaiting [" + needle + "] in AnsiTerminalBuffer:\n" + buf.plainTextPreview());
    }

    private static void awaitPromptCountAtLeast(
            io.shafthq.rogterm.core.AnsiTerminalBuffer buf, int minCount, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            String joined = buf.plainTextPreview().replace("\n", "");
            if (countOccurrences(joined, "shafthq.github.io2$ ") >= minCount) {
                return;
            }
            Thread.sleep(25);
        }
        throw new AssertionError("Timed out awaiting prompt count >= " + minCount + ":\n" + buf.plainTextPreview());
    }

    private static void awaitActiveWrappedPromptEquals(
            io.shafthq.rogterm.core.AnsiTerminalBuffer buf,
            int promptStartIdx,
            int cols,
            String expectedLogical,
            long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        String lastActual = "";
        while (System.currentTimeMillis() < deadline) {
            List<io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine> snap = buf.snapshotLines();
            if (snap.size() > promptStartIdx) {
                StringBuilder sb = new StringBuilder();
                for (int i = promptStartIdx; i < snap.size(); i++) {
                    sb.append(snap.get(i).plainText());
                }
                lastActual = sb.toString().stripTrailing();
                if (expectedLogical.equals(lastActual)) {
                    int expectedRows = (expectedLogical.length() + cols - 1) / cols;
                    boolean rowsExact = true;
                    for (int r = 0; r < expectedRows - 1; r++) {
                        if (promptStartIdx + r >= snap.size()
                                || snap.get(promptStartIdx + r).plainText().length() != cols) {
                            rowsExact = false;
                            break;
                        }
                    }
                    if (rowsExact) {
                        return;
                    }
                }
            }
            Thread.sleep(25);
        }
        throw new AssertionError("Timed out awaiting wrapped readline state:\nExpected: <"
                + expectedLogical + ">\nActual:   <" + lastActual + ">\nFull buffer:\n" + buf.plainTextPreview());
    }

    private static void assertEqualsStr(String expected, String actual, String msg) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(msg + " | expected=<" + expected + "> actual=<" + actual + ">");
        }
    }

    // -------------------------------------------------------------------------
    // 4. Real RFC 6455 WebSocket-over-TLS-1.3 SPKI-Pinned mTLS End-to-End Test
    // -------------------------------------------------------------------------
    private static void testMtlsWebSocketRfc6455FullRoundTrip() throws Exception {
        System.out.println("[TEST 4/4] Verifying RFC 6455 WebSocket over TLS 1.3 SPKI-pinned mTLS round-trip...");

        Path tempDir = Files.createTempDirectory("rogterm-mtls-it-");
        Path serverKsPath = tempDir.resolve("server.p12");
        Path clientKsPath = tempDir.resolve("phone-client.p12");
        Path rogueKsPath = tempDir.resolve("rogue-client.p12");
        Path arpTablePath = tempDir.resolve("proc_net_arp");
        char[] ksPass = "rogterm-test-pass-2026".toCharArray();

        try {
            generatePkcs12Identity(serverKsPath, "rog-server", "CN=dev-workstation.local", ksPass);
            generatePkcs12Identity(clientKsPath, "phone-client", "CN=mobile-client.local", ksPass);
            generatePkcs12Identity(rogueKsPath, "rogue-client", "CN=attacker.local", ksPass);

            KeyStore serverKs = loadPkcs12(serverKsPath, ksPass);
            KeyStore clientKs = loadPkcs12(clientKsPath, ksPass);
            KeyStore rogueKs = loadPkcs12(rogueKsPath, ksPass);

            String serverSpkiHex = PinnedMtlsFactory.spkiSha256Hex(
                    (X509Certificate) serverKs.getCertificate("rog-server"));
            String clientSpkiHex = PinnedMtlsFactory.spkiSha256Hex(
                    (X509Certificate) clientKs.getCertificate("phone-client"));

            // Populate simulated /proc/net/arp entry for 127.0.0.1 with the sealed phone Wi-Fi MAC
            Files.writeString(arpTablePath,
                    "IP address       HW type     Flags       HW address            Mask     Device\n"
                            + "127.0.0.1        0x1         0x2         " + PHONE_WIFI_MAC + "     *        lo\n",
                    StandardCharsets.UTF_8);

            BuildLockConfig testCfg = createTestBuildLockConfig(clientSpkiHex, serverKsPath);
            SSLContext serverSslCtx = PinnedMtlsFactory.createServerSslContext(serverKs, ksPass, clientSpkiHex);
            SSLContext pinnedClientSslCtx = PinnedMtlsFactory.createClientSslContext(clientKs, ksPass, serverSpkiHex);
            SSLContext rogueClientSslCtx = PinnedMtlsFactory.createClientSslContext(rogueKs, ksPass, serverSpkiHex);

            // RSA-2048 OIDC keypair for AUTH_HELLO
            KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
            rsaGen.initialize(2048, new SecureRandom());
            KeyPair oidcRsa = rsaGen.generateKeyPair();
            String jwksJson = buildRsaOnlyJwksJson("ws-kid-1", (RSAPublicKey) oidcRsa.getPublic());
            Instant now = Instant.now();
            GoogleOidcVerifier oidcVerifier = new GoogleOidcVerifier(
                    testCfg,
                    () -> new GoogleOidcVerifier.JwksResponse(jwksJson, Optional.of("max-age=600")),
                    Clock.systemUTC());
            KernelArpMacGate arpGate = new KernelArpMacGate(
                    testCfg, arpTablePath, (argv, t) -> Optional.empty(), false);

            try (PtySessionManager ptyManager = new PtySessionManager(false, null);
                 MtlsWebSocketServer wsServer = new MtlsWebSocketServer(
                         testCfg,
                         serverSslCtx,
                         0,
                         InetAddress.getByName("127.0.0.1"),
                         arpGate,
                         oidcVerifier,
                         ptyManager)) {

                wsServer.start();
                int port = wsServer.boundPort();

                // 4A. Rogue unpinned client certificate MUST fail TLS 1.3 handshake!
                try (SSLSocket rogueSock = (SSLSocket) rogueClientSslCtx.getSocketFactory()
                        .createSocket("127.0.0.1", port)) {
                    rogueSock.setEnabledProtocols(new String[]{"TLSv1.3"});
                    boolean rejected = false;
                    try {
                        rogueSock.startHandshake();
                        // In TLS 1.3 post-handshake client cert rejection may surface on first read
                        rogueSock.getOutputStream().write('G');
                        rogueSock.getOutputStream().flush();
                        int r = rogueSock.getInputStream().read();
                        rejected = (r == -1);
                    } catch (IOException expected) {
                        rejected = true;
                    }
                    assertTrue(rejected, "Unpinned rogue client certificate must be rejected by mTLS server");
                }

                // 4B. Pre-auth command before AUTH_HELLO MUST be denied with AUTH_ERROR!
                try (TestWsClient unauthClient = TestWsClient.connect(pinnedClientSslCtx, "127.0.0.1", port)) {
                    unauthClient.sendWsEnvelope(WsEnvelope.sessionStart("req-bad", "hack", "/tmp", 80, 24, "/bin/bash"));
                    WsEnvelope errReply = unauthClient.readNextWsEnvelope();
                    assertTrue(errReply != null && WsEnvelope.TYPE_AUTH_ERROR.equals(errReply.type()),
                            "Expected AUTH_ERROR when skipping AUTH_HELLO, got: " + errReply);
                }

                // 4C. Full authenticated round-trip:
                // mTLS 1.3 -> RFC 6455 Upgrade -> AUTH_HELLO -> SESSION_START -> SESSION_INPUT -> SESSION_OUTPUT -> SESSION_STOP
                String validIdToken = signRsa256Jwt(
                        "ws-kid-1",
                        oidcRsa,
                        "https://accounts.google.com",
                        OAUTH_CLIENT_ID,
                        OWNER_SUB,
                        OWNER_EMAIL,
                        true,
                        now.getEpochSecond() + 600);

                try (TestWsClient wsClient = TestWsClient.connect(pinnedClientSslCtx, "127.0.0.1", port)) {
                    assertTrue("TLSv1.3".equals(wsClient.tlsProtocol()),
                            "Expected TLSv1.3 protocol, got " + wsClient.tlsProtocol());

                    // 1. AUTH_HELLO
                    wsClient.sendWsEnvelope(WsEnvelope.authHello("req-auth-1", validIdToken, PHONE_DEVICE_SEAL));
                    WsEnvelope authResp = wsClient.awaitFrameOfType(WsEnvelope.TYPE_AUTH_OK, 5000);
                    assertTrue("OK".equals(authResp.code()), "Expected AUTH_OK");

                    // 2. SESSION_START
                    wsClient.sendWsEnvelope(WsEnvelope.sessionStart(
                            "req-start-1", "phone-tab-1", "/tmp", 110, 36, "/bin/bash"));
                    WsEnvelope startedList = wsClient.awaitFrameMatching(
                            f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type()) && !f.sessions().isEmpty(),
                            5000);
                    String sessionId = startedList.sessions().get(0).sessionId();
                    assertTrue(sessionId != null && !sessionId.isBlank(), "Missing started sessionId");

                    // 3. SESSION_INPUT -> 4. SESSION_OUTPUT
                    String cmd = "echo MTLS_WS_ROUNDTRIP_OK && python3 -c \"import sys; print('WS_PTY_TTY=' + str(sys.stdout.isatty()))\"\n";
                    wsClient.sendWsEnvelope(WsEnvelope.sessionInput(
                            "req-in-1", sessionId, cmd.getBytes(StandardCharsets.UTF_8)));

                    StringBuilder streamAcc = new StringBuilder();
                    long deadline = System.currentTimeMillis() + 6000L;
                    while (System.currentTimeMillis() < deadline) {
                        if (streamAcc.indexOf("MTLS_WS_ROUNDTRIP_OK") >= 0
                                && streamAcc.indexOf("WS_PTY_TTY=True") >= 0) {
                            break;
                        }
                        WsEnvelope f = wsClient.readNextWsEnvelope();
                        assertTrue(f != null, "Unexpected EOF waiting for SESSION_OUTPUT");
                        if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sessionId.equals(f.sessionId())) {
                            streamAcc.append(new String(f.decodeDataBytes(), StandardCharsets.UTF_8));
                        }
                    }
                    assertTrue(streamAcc.indexOf("MTLS_WS_ROUNDTRIP_OK") >= 0,
                            "Missing MTLS_WS_ROUNDTRIP_OK in SESSION_OUTPUT: " + streamAcc);
                    assertTrue(streamAcc.indexOf("WS_PTY_TTY=True") >= 0,
                            "Missing WS_PTY_TTY=True in SESSION_OUTPUT: " + streamAcc);

                    // 4D. ADV1-09: Massive >6 MiB stdout flood must NEVER trigger 1008 disconnect;
                    //     priority PING->PONG and post-flood SESSION_INPUT must remain responsive!
                    String floodCmd = "python3 -c \"import sys; sys.stdout.write('FLOOD_ROW_0123456789ABCDEF\\n' * 240000); sys.stdout.flush()\"\n";
                    wsClient.sendWsEnvelope(WsEnvelope.sessionInput(
                            "req-flood-1", sessionId, floodCmd.getBytes(StandardCharsets.UTF_8)));
                    wsClient.sendWsEnvelope(WsEnvelope.ping("req-ping-under-flood"));
                    WsEnvelope pongUnderFlood = wsClient.awaitFrameMatching(
                            f -> WsEnvelope.TYPE_PONG.equals(f.type()) && "req-ping-under-flood".equals(f.requestId()),
                            6000);
                    assertTrue(pongUnderFlood != null, "Expected priority PONG during 6 MiB output flood");

                    String postFloodMarkerCmd = "echo POST_FLOOD_ALIVE_991\n";
                    wsClient.sendWsEnvelope(WsEnvelope.sessionInput(
                            "req-post-flood", sessionId, postFloodMarkerCmd.getBytes(StandardCharsets.UTF_8)));
                    boolean sawPostFlood = false;
                    long floodDeadline = System.currentTimeMillis() + 8000L;
                    while (System.currentTimeMillis() < floodDeadline) {
                        WsEnvelope f = wsClient.readNextWsEnvelope();
                        assertTrue(f != null, "ADV1-09: Connection must stay alive (never 1008 closed) during stdout flood!");
                        if (WsEnvelope.TYPE_SESSION_OUTPUT.equals(f.type()) && sessionId.equals(f.sessionId())) {
                            String chunkStr = new String(f.decodeDataBytes(), StandardCharsets.UTF_8);
                            if (chunkStr.contains("POST_FLOOD_ALIVE_991")) {
                                sawPostFlood = true;
                                break;
                            }
                        }
                    }
                    assertTrue(sawPostFlood, "ADV1-09: Post-flood command output received cleanly without disconnect");

                    // 5. SESSION_STOP
                    wsClient.sendWsEnvelope(WsEnvelope.sessionStop("req-stop-1", sessionId, false));
                    WsEnvelope afterStop = wsClient.awaitFrameMatching(
                            f -> WsEnvelope.TYPE_SESSION_LIST.equals(f.type())
                                    && "req-stop-1".equals(f.requestId()),
                            5000);
                    boolean stillPresent = afterStop.sessions().stream()
                            .anyMatch(s -> sessionId.equals(s.sessionId()));
                    assertTrue(!stillPresent, "Stopped session must be removed from SESSION_LIST");
                }
            }
        } finally {
            Arrays.fill(ksPass, '\0');
            Files.deleteIfExists(arpTablePath);
            Files.deleteIfExists(serverKsPath);
            Files.deleteIfExists(clientKsPath);
            Files.deleteIfExists(rogueKsPath);
            Files.deleteIfExists(tempDir);
        }
        System.out.println("  -> RFC 6455 WebSocket-over-TLS-1.3 mTLS full round-trip OK");
    }

    // -------------------------------------------------------------------------
    // Test Helpers & Minimal RFC 6455 Masked Client
    // -------------------------------------------------------------------------

    private static BuildLockConfig createTestBuildLockConfig(String pinnedClientSpkiHex, Path serverKsPath) {
        String rogHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, ROG_WIFI_MAC + "|" + ROG_MACHINE_ID + "|" + ROG_PRODUCT_NAME);
        String phoneMacHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_WIFI_MAC);
        String phoneDeviceHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, PHONE_DEVICE_SEAL);
        String googleIdHash = LockHashEngine.computeSaltedHashHex(TEST_SALT_HEX, OWNER_SUB + "|" + OWNER_EMAIL.toLowerCase());

        return new BuildLockConfig(
                TEST_SALT_HEX,
                rogHash,
                phoneMacHash,
                phoneDeviceHash,
                googleIdHash,
                OAUTH_CLIENT_ID,
                pinnedClientSpkiHex,
                serverKsPath.toString(),
                "rogterm-test-pass-2026".toCharArray(),
                false,
                true);
    }

    private static void generatePkcs12Identity(Path ksPath, String alias, String dname, char[] password)
            throws Exception {
        runCheckedCommand(List.of(
                "keytool",
                "-genkeypair",
                "-keystore", ksPath.toString(),
                "-storetype", "PKCS12",
                "-storepass", new String(password),
                "-keypass", new String(password),
                "-alias", alias,
                "-keyalg", "EC",
                "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA",
                "-validity", "7",
                "-dname", dname));
    }

    private static KeyStore loadPkcs12(Path path, char[] password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        return ks;
    }

    private static void runCheckedCommand(List<String> argv) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(argv);
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        byte[] out;
        try (InputStream in = proc.getInputStream()) {
            assertTrue(proc.waitFor(10, TimeUnit.SECONDS), "Command timed out: " + argv);
            out = in.readAllBytes();
        }
        if (proc.exitValue() != 0) {
            throw new IllegalStateException("Command failed (" + proc.exitValue() + "): "
                    + argv + "\n" + new String(out, StandardCharsets.UTF_8));
        }
    }

    private static String signRsa256Jwt(
            String kid,
            KeyPair rsaKp,
            String iss,
            String aud,
            String sub,
            String email,
            boolean emailVerified,
            long expEpochSec) throws Exception {
        String headerJson = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payloadJson = "{"
                + "\"iss\":\"" + iss + "\","
                + "\"aud\":\"" + aud + "\","
                + "\"sub\":\"" + sub + "\","
                + "\"email\":\"" + email + "\","
                + "\"email_verified\":" + emailVerified + ","
                + "\"iat\":" + (expEpochSec - 600) + ","
                + "\"exp\":" + expEpochSec
                + "}";
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64u.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8))
                + "."
                + b64u.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(rsaKp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + b64u.encodeToString(sig.sign());
    }

    private static String signEs256Jwt(
            String kid,
            KeyPair ecKp,
            String iss,
            String aud,
            String sub,
            String email,
            long expEpochSec) throws Exception {
        String headerJson = "{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
        String payloadJson = "{"
                + "\"iss\":\"" + iss + "\","
                + "\"aud\":\"" + aud + "\","
                + "\"sub\":\"" + sub + "\","
                + "\"email\":\"" + email + "\","
                + "\"email_verified\":true,"
                + "\"iat\":" + (expEpochSec - 600) + ","
                + "\"exp\":" + expEpochSec
                + "}";
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String signingInput = b64u.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8))
                + "."
                + b64u.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
        sig.initSign(ecKp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + b64u.encodeToString(sig.sign());
    }

    private static String buildRsaOnlyJwksJson(String rsaKid, RSAPublicKey rsaPub) {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String n = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getModulus()));
        String e = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getPublicExponent()));
        return "{\"keys\":[{"
                + "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"" + rsaKid + "\","
                + "\"n\":\"" + n + "\",\"e\":\"" + e + "\"}]}";
    }

    private static String buildJwksJson(
            String rsaKid, RSAPublicKey rsaPub, String ecKid, ECPublicKey ecPub) {
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String n = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getModulus()));
        String e = b64u.encodeToString(unsignedBigIntBytes(rsaPub.getPublicExponent()));
        String x = b64u.encodeToString(unsignedFixedBytes(ecPub.getW().getAffineX(), 32));
        String y = b64u.encodeToString(unsignedFixedBytes(ecPub.getW().getAffineY(), 32));
        return "{\"keys\":["
                + "{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"" + rsaKid + "\","
                + "\"n\":\"" + n + "\",\"e\":\"" + e + "\"},"
                + "{\"kty\":\"EC\",\"alg\":\"ES256\",\"use\":\"sig\",\"crv\":\"P-256\",\"kid\":\"" + ecKid + "\","
                + "\"x\":\"" + x + "\",\"y\":\"" + y + "\"}"
                + "]}";
    }

    private static byte[] unsignedBigIntBytes(BigInteger bi) {
        byte[] raw = bi.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            return Arrays.copyOfRange(raw, 1, raw.length);
        }
        return raw;
    }

    private static byte[] unsignedFixedBytes(BigInteger bi, int len) {
        byte[] unsigned = unsignedBigIntBytes(bi);
        if (unsigned.length == len) {
            return unsigned;
        }
        byte[] out = new byte[len];
        int copyLen = Math.min(unsigned.length, len);
        System.arraycopy(unsigned, unsigned.length - copyLen, out, len - copyLen, copyLen);
        return out;
    }

    private static void awaitOutputContains(ByteArrayOutputStream buffer, String needle, long timeoutMs)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            String snap;
            synchronized (buffer) {
                snap = buffer.toString(StandardCharsets.UTF_8);
            }
            if (snap.contains(needle)) {
                return;
            }
            Thread.sleep(25);
        }
        String finalSnap;
        synchronized (buffer) {
            finalSnap = buffer.toString(StandardCharsets.UTF_8);
        }
        throw new AssertionError("Timed out waiting for PTY output [" + needle + "]. Actual:\n" + finalSnap);
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void expectThrows(Class<? extends Throwable> expectedType, ThrowingRunnable action) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                return;
            }
            throw new AssertionError("Expected " + expectedType.getName() + " but got " + t, t);
        }
        throw new AssertionError("Expected " + expectedType.getName() + " to be thrown, but nothing threw");
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + message);
        }
    }

    /**
     * Minimal RFC 6455 masked client over {@link SSLSocket} for integration testing.
     */
    private static final class TestWsClient implements AutoCloseable {
        private final SSLSocket socket;
        private final InputStream in;
        private final OutputStream out;
        private final SecureRandom rng = new SecureRandom();
        private final List<WsEnvelope> bufferedFrames = new ArrayList<>();

        private TestWsClient(SSLSocket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        static TestWsClient connect(SSLContext sslCtx, String host, int port) throws IOException {
            SSLSocket sock = (SSLSocket) sslCtx.getSocketFactory().createSocket(host, port);
            sock.setSoTimeout(8000);
            sock.setEnabledProtocols(new String[]{"TLSv1.3"});
            sock.startHandshake();

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);
            String secKey = Base64.getEncoder().encodeToString(nonce);

            String req = "GET /rogterm HTTP/1.1\r\n"
                    + "Host: " + host + ":" + port + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + secKey + "\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            String respHeaders = readHeaders(in);
            String expectedAccept = MtlsWebSocketServer.computeSecWebSocketAccept(secKey);
            if (!respHeaders.startsWith("HTTP/1.1 101")
                    || !respHeaders.contains("Sec-WebSocket-Accept: " + expectedAccept)) {
                sock.close();
                throw new SSLHandshakeException("WebSocket HTTP 101 Upgrade failed:\n" + respHeaders);
            }
            return new TestWsClient(sock, in, out);
        }

        String tlsProtocol() {
            return socket.getSession().getProtocol();
        }

        void sendWsEnvelope(WsEnvelope frame) throws IOException {
            byte[] payload = WsEnvelopeCodec.encode(frame).getBytes(StandardCharsets.UTF_8);
            byte[] mask = new byte[4];
            rng.nextBytes(mask);

            ByteArrayOutputStream frameBuf = new ByteArrayOutputStream(payload.length + 14);
            frameBuf.write(0x81); // FIN=1, opcode=1 (TEXT)
            if (payload.length <= 125) {
                frameBuf.write(0x80 | payload.length);
            } else if (payload.length <= 0xFFFF) {
                frameBuf.write(0x80 | 126);
                frameBuf.write((payload.length >>> 8) & 0xFF);
                frameBuf.write(payload.length & 0xFF);
            } else {
                frameBuf.write(0x80 | 127);
                long l = payload.length;
                for (int shift = 56; shift >= 0; shift -= 8) {
                    frameBuf.write((int) ((l >>> shift) & 0xFF));
                }
            }
            frameBuf.write(mask);
            for (int i = 0; i < payload.length; i++) {
                frameBuf.write(payload[i] ^ mask[i & 3]);
            }
            out.write(frameBuf.toByteArray());
            out.flush();
        }

        WsEnvelope awaitFrameOfType(String type, long timeoutMs) throws IOException {
            return awaitFrameMatching(f -> type.equals(f.type()), timeoutMs);
        }

        WsEnvelope awaitFrameMatching(java.util.function.Predicate<WsEnvelope> pred, long timeoutMs)
                throws IOException {
            for (int i = 0; i < bufferedFrames.size(); i++) {
                WsEnvelope candidate = bufferedFrames.get(i);
                if (pred.test(candidate)) {
                    bufferedFrames.remove(i);
                    return candidate;
                }
            }
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                WsEnvelope f = readNextWsEnvelopeRaw();
                if (f == null) {
                    throw new EOFException("WebSocket closed while awaiting frame");
                }
                if (pred.test(f)) {
                    return f;
                }
                bufferedFrames.add(f);
            }
            throw new AssertionError("Timed out awaiting matching WebSocket WsEnvelope");
        }

        WsEnvelope readNextWsEnvelope() throws IOException {
            if (!bufferedFrames.isEmpty()) {
                return bufferedFrames.remove(0);
            }
            return readNextWsEnvelopeRaw();
        }

        private WsEnvelope readNextWsEnvelopeRaw() throws IOException {
            while (true) {
                int b0 = in.read();
                if (b0 == -1) {
                    return null;
                }
                int b1 = in.read();
                if (b1 == -1) {
                    return null;
                }
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                assertTrue(!masked, "RFC 6455 server-to-client frames must NOT be masked");
                int lenInd = b1 & 0x7F;
                long len;
                if (lenInd <= 125) {
                    len = lenInd;
                } else if (lenInd == 126) {
                    len = ((in.read() << 8) | in.read()) & 0xFFFFL;
                } else {
                    len = 0;
                    for (int i = 0; i < 8; i++) {
                        len = (len << 8) | (in.read() & 0xFFL);
                    }
                }
                byte[] payload = in.readNBytes((int) len);
                if (opcode == 0x8) { // CLOSE
                    return null;
                }
                if (opcode == 0x1 || opcode == 0x2) {
                    return WsEnvelopeCodec.decode(new String(payload, StandardCharsets.UTF_8));
                }
            }
        }

        private static String readHeaders(InputStream in) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            int state = 0;
            while (buf.size() < 16384) {
                int b = in.read();
                if (b == -1) {
                    throw new EOFException("EOF reading HTTP 101 response");
                }
                buf.write(b);
                state = switch (state) {
                    case 0 -> (b == '\r') ? 1 : 0;
                    case 1 -> (b == '\n') ? 2 : 0;
                    case 2 -> (b == '\r') ? 3 : 0;
                    case 3 -> (b == '\n') ? 4 : 0;
                    default -> 0;
                };
                if (state == 4) {
                    return buf.toString(StandardCharsets.US_ASCII);
                }
            }
            throw new IOException("HTTP response headers too large");
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static void testCycle3DesktopLifecycleGates() throws Exception {
        System.out.println("[TEST 5] Verifying Cycle 3 PDCA-3 Desktop Lifecycle Gates (TC-ADV2-02, 03, 05, 12.1)...");

        Path fakeBin = Files.createTempDirectory("rogterm-fake-tmux");
        Path fakeTmux = fakeBin.resolve("tmux");
        Files.writeString(fakeTmux, "#!/usr/bin/env bash\nexit 1\n", StandardCharsets.UTF_8);
        fakeTmux.toFile().setExecutable(true);
        Path hookScript = Path.of("scripts/desktop-terminal-hook.sh");
        if (!Files.exists(hookScript)) {
            hookScript = Path.of("../scripts/desktop-terminal-hook.sh");
        }
        assertTrue(Files.isRegularFile(hookScript), "TC-ADV2-03: scripts/desktop-terminal-hook.sh must exist");
        ProcessBuilder hookPb = new ProcessBuilder(
                "/bin/bash", "-i", "-c",
                "source '" + hookScript.toAbsolutePath() + "'; echo HOOK_SURVIVED_OK");
        hookPb.environment().put("PATH", fakeBin.toAbsolutePath() + ":" + System.getenv("PATH"));
        hookPb.environment().put("DISPLAY", ":0");
        hookPb.environment().remove("TMUX");
        hookPb.environment().remove("ROGTERM_MANAGED_PTY");
        hookPb.environment().remove("ROGTERM_HOOK_ACTIVE");
        hookPb.environment().remove("SSH_CONNECTION");
        hookPb.redirectErrorStream(true);
        Process hookProc = hookPb.start();
        String hookOut = new String(hookProc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(hookProc.waitFor(5, TimeUnit.SECONDS) && hookProc.exitValue() == 0,
                "TC-ADV2-03a: desktop-terminal-hook.sh must survive non-zero tmux exit without killing interactive bash");
        assertTrue(hookOut.contains("HOOK_SURVIVED_OK"),
                "TC-ADV2-03a: interactive bash continued cleanly after failed tmux startup: " + hookOut);

        String c3Sock = "rogterm_c3_" + UUID.randomUUID().toString().substring(0, 8);
        runCheckedCommand(List.of("tmux", "-L", c3Sock, "new-session", "-d", "-s", "rog-desk-213412-5501", "-c", "/", "-x", "180", "-y", "44", "/bin/sh"));
        runCheckedCommand(List.of("tmux", "-L", c3Sock, "new-session", "-d", "-s", "rog-desk-213455-5602", "-c", "/", "-x", "180", "-y", "44", "/bin/sh"));
        runCheckedCommand(List.of("tmux", "-L", c3Sock, "new-session", "-d", "-s", "my session", "-x", "120", "-y", "36", "/bin/sh"));

        String attachPy = "import errno,fcntl,os,pty,select,signal,struct,sys,termios\n"
                + "sock,target=sys.argv[1],sys.argv[2]\n"
                + "m,s=pty.openpty()\n"
                + "fcntl.ioctl(s,termios.TIOCSWINSZ,struct.pack('HHHH',44,180,0,0))\n"
                + "p=os.fork()\n"
                + "if p==0:\n"
                + "  os.close(m);os.setsid();fcntl.ioctl(s,termios.TIOCSCTTY,0)\n"
                + "  os.environ['TERM']='xterm-256color';os.dup2(s,0);os.dup2(s,1);os.dup2(s,2);os.execvp('tmux',['tmux','-L',sock,'attach-session','-t',target])\n"
                + "os.close(s)\n"
                + "fl=fcntl.fcntl(m,fcntl.F_GETFL);fcntl.fcntl(m,fcntl.F_SETFL,fl|os.O_NONBLOCK)\n"
                + "while True:\n"
                + "  r,_,_=select.select([0,m],[],[],0.5)\n"
                + "  if m in r:\n"
                + "    try:\n"
                + "      if not os.read(m,65536): break\n"
                + "    except OSError: break\n"
                + "  if 0 in r:\n"
                + "    if not os.read(0,64): break\n"
                + "try: os.close(m)\n"
                + "except Exception: pass\n"
                + "try: os.kill(p,signal.SIGHUP);os.waitpid(p,0)\n"
                + "except Exception: pass\n";

        Process extGuiClient1 = new ProcessBuilder("python3", "-u", "-c", attachPy, c3Sock, "rog-desk-213412-5501")
                .redirectErrorStream(true).start();
        Process extGuiClient2 = new ProcessBuilder("python3", "-u", "-c", attachPy, c3Sock, "rog-desk-213455-5602")
                .redirectErrorStream(true).start();

        // Wait deterministically until both simulated desktop clients have registered with tmux
        // before starting PtySessionManager so the external_gui_watchdog never races startup on slower CI runners.
        long attachDeadline = System.currentTimeMillis() + 8_000;
        boolean bothAttached = false;
        while (System.currentTimeMillis() < attachDeadline) {
            boolean c1 = hasTmuxAttachedClient(c3Sock, "rog-desk-213412-5501");
            boolean c2 = hasTmuxAttachedClient(c3Sock, "rog-desk-213455-5602");
            if (c1 && c2) {
                bothAttached = true;
                break;
            }
            Thread.sleep(50);
        }
        assertTrue(bothAttached, "Both simulated desktop tmux clients must attach before discovery starts");

        try (PtySessionManager mgr = new PtySessionManager(true, c3Sock)) {
            SessionSummary headless = mgr.startSession("bg-worker", "/tmp", 90, 28, "/bin/sh", "tmux", Boolean.FALSE);
            List<SessionSummary> initial = mgr.listSessions(true);
            assertTrue(initial.stream().anyMatch(s -> s.title().startsWith("my session · ")),
                    "TC-ADV2-05: space-named tmux session must be discovered: " + initial);

            List<SessionSummary> deskTabs = initial.stream()
                    .filter(s -> "desk".equals(s.backend()))
                    .toList();
            assertTrue(deskTabs.size() == 2, "Expected 2 discovered desk tabs, got: " + deskTabs);
            assertTrue(!deskTabs.get(0).title().substring(0, 8).equals(deskTabs.get(1).title().substring(0, 8)),
                    "TC-ADV2-05: desk tab titles must be distinct in their first 8 chars: " + deskTabs);

            Process mouseQuery = new ProcessBuilder("tmux", "-L", c3Sock, "show-options", "-v", "-t", "rog-desk-213412-5501", "mouse")
                    .redirectErrorStream(true).start();
            String mouseVal = new String(mouseQuery.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
            mouseQuery.waitFor(2, TimeUnit.SECONDS);
            assertTrue(!"on".equalsIgnoreCase(mouseVal),
                    "TC-ADV2-03c: daemon must NOT force `mouse on` onto desktop rog-desk-* sessions, got: " + mouseVal);

            mgr.resizeSession(headless.sessionId(), 90, 18);
            Thread.sleep(200);

            runCheckedCommand(List.of("tmux", "-L", c3Sock, "send-keys", "-t", "rog-desk-213455-5602", "cd /tmp", "Enter"));
            long cwdDeadline = System.currentTimeMillis() + 10_000;
            long retryAt = System.currentTimeMillis() + 3_000;
            boolean retriedCwd = false;
            boolean sawTmpCwd = false;
            while (System.currentTimeMillis() < cwdDeadline) {
                Thread.sleep(250);
                for (SessionSummary s : mgr.listSessions(true)) {
                    if ("desk".equals(s.backend()) && "/tmp".equals(s.cwd())) {
                        sawTmpCwd = true;
                        break;
                    }
                }
                if (sawTmpCwd) break;
                if (!retriedCwd && System.currentTimeMillis() >= retryAt) {
                    retriedCwd = true;
                    runCheckedCommand(List.of("tmux", "-L", c3Sock, "send-keys", "-t", "rog-desk-213455-5602", "cd /tmp", "Enter"));
                }
            }
            assertTrue(sawTmpCwd, "TC-ADV2-05: ManagedSession cwd must dynamically track #{pane_current_path} (/tmp)");

            SessionSummary desk1 = deskTabs.stream()
                    .filter(s -> s.sessionId().contains("5501") || deskTabs.indexOf(s) == 0)
                    .findFirst().orElse(deskTabs.get(0));
            // Close simulated gnome-terminal #1 (EOF on stdin closes PTY master & sends SIGHUP)
            extGuiClient1.getOutputStream().close();
            assertTrue(extGuiClient1.waitFor(5, TimeUnit.SECONDS), "Simulated gnome-terminal #1 closed cleanly");

            long reapDeadline = System.currentTimeMillis() + 2000;
            boolean reaped = false;
            while (System.currentTimeMillis() < reapDeadline) {
                Process hasProc = new ProcessBuilder("tmux", "-L", c3Sock, "has-session", "-t", "rog-desk-213412-5501")
                        .redirectErrorStream(true).start();
                hasProc.waitFor(1, TimeUnit.SECONDS);
                boolean inList = mgr.listSessions().stream().anyMatch(s -> s.sessionId().equals(desk1.sessionId()));
                if (hasProc.exitValue() != 0 && !inList) {
                    reaped = true;
                    break;
                }
                Thread.sleep(100);
            }
            assertTrue(reaped, "TC-ADV2-02: rog-desk-213412-5501 must be reaped immediately when external desktop client closes");
            assertTrue(mgr.listSessions().stream().anyMatch(s -> s.sessionId().equals(headless.sessionId())),
                    "TC-ADV2-02: headless session without external client must remain alive");
        } finally {
            if (extGuiClient1.isAlive()) extGuiClient1.destroyForcibly();
            if (extGuiClient2.isAlive()) extGuiClient2.destroyForcibly();
            new ProcessBuilder("tmux", "-L", c3Sock, "kill-server").start().waitFor(2, TimeUnit.SECONDS);
        }
    }

    private static boolean hasTmuxAttachedClient(String socket, String sessionName) throws Exception {
        Process proc = new ProcessBuilder("tmux", "-L", socket, "list-clients", "-t", sessionName, "-F", "#{client_tty}")
                .redirectErrorStream(true).start();
        String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        if (!proc.waitFor(2, TimeUnit.SECONDS)) {
            proc.destroyForcibly();
            return false;
        }
        return proc.exitValue() == 0 && !out.isEmpty();
    }
}
