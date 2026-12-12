package io.shafthq.rogterm.android;

import io.shafthq.rogterm.core.AnsiTerminalBuffer;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.rogterm.core.AnsiTerminalBuffer.StyledSpan;
import io.shafthq.rogterm.core.LockHashEngine;
import io.shafthq.rogterm.core.SessionSummary;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG verification suite for Android policy, display-column copy unwrap, viewport
 * clamping, OAuth redirect scheme derivation, fault-isolated disk cache persistence, and zero-PII
 * diagnostic telemetry ({@code RETRO-CARBON-13}, {@code RETRO-CARBON-14}, {@code RETRO-CARBON-15}).
 */
public final class CarbonAndroidPolicyAndStoreTest {

    @Test
    public void testWatchLifecycleClockSkewCalibrationPreservesLiveAlerts() {
        AtomicLong elapsedMs = new AtomicLong(10_000L);
        AtomicLong wallMs = new AtomicLong(1_765_000_200_000L);
        List<WatchLifecyclePolicy.AlertSignal> postedAlerts = new ArrayList<>();

        WatchLifecyclePolicy.Actions recordingActions =
                new WatchLifecyclePolicy.Actions() {
                    @Override
                    public void startWatchFgsImmediate(
                            List<String> watchedSessionIds, int workingCount, boolean pinned) {}

                    @Override
                    public void updateWatchFgsStatus(int workingCount, boolean pinned) {}

                    @Override
                    public void stopWatchFgsRemoveStatusOnly() {}

                    @Override
                    public void setQuietWatchMode(boolean quiet, List<String> watchedSessionIds) {}

                    @Override
                    public void ensureSocketConnected() {}

                    @Override
                    public void disconnectSocket() {}

                    @Override
                    public void postSessionAlertNotification(
                            WatchLifecyclePolicy.AlertSignal alert) {
                        postedAlerts.add(alert);
                    }

                    @Override
                    public void postOsTimeoutNotification() {}

                    @Override
                    public void scheduleNextTimerCheck(long delayMs) {}

                    @Override
                    public void cancelScheduledTimerChecks() {}
                };

        WatchLifecyclePolicy policy =
                new WatchLifecyclePolicy(elapsedMs::get, wallMs::get, recordingActions);
        policy.setNotificationsPermitted(true);
        policy.setAutoWatchEnabled(true);
        policy.onActivityStopped(true, List.of("sid-alpha", "sid-beta"));
        Assert.assertTrue(policy.isFgsRunning());

        // Simulate workstation clock lagging 180 seconds behind mobile wall clock (RETRO-CARBON-14)
        long clientWallNowMs = wallMs.get();
        long laggingServerNowMs = clientWallNowMs - 180_000L;
        policy.updateServerClockSample(laggingServerNowMs, clientWallNowMs);
        Assert.assertTrue(policy.hasServerClockOffset());
        Assert.assertEquals(policy.serverToClientClockOffsetMs(), 180_000L);

        // Live alert stamped with laggingServerNowMs - 1,000ms (only 1s old on server timeline)
        elapsedMs.set(11_000L);
        WatchLifecyclePolicy.AlertSignal liveSignal =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-alpha",
                        "agent-tab",
                        "NEEDS_INPUT",
                        "Approve command?",
                        laggingServerNowMs - 1_000L,
                        11L,
                        "NEEDS_INPUT",
                        "claude",
                        0);
        boolean liveAllowed = policy.onSessionAlert(liveSignal, List.of("sid-beta"));
        Assert.assertTrue(
                liveAllowed,
                "Calibrated server clock offset must prevent >90s workstation clock lag from dropping live alerts");
        Assert.assertEquals(policy.highestObservedAlertSeq(), 11L);
        Assert.assertEquals(postedAlerts.size(), 1);

        // Genuinely stale alert (120s old even on server timeline) must still be dropped
        elapsedMs.set(12_000L);
        WatchLifecyclePolicy.AlertSignal staleSignal =
                new WatchLifecyclePolicy.AlertSignal(
                        "sid-beta",
                        "build-tab",
                        "TASK_FINISHED",
                        "Build finished",
                        laggingServerNowMs - 120_000L,
                        12L,
                        "IDLE",
                        "",
                        0);
        boolean staleAllowed = policy.onSessionAlert(staleSignal, List.of());
        Assert.assertFalse(
                staleAllowed, "Genuinely stale alerts (>90s calibrated age) must be dropped");
        Assert.assertEquals(policy.highestObservedAlertSeq(), 12L);
        Assert.assertEquals(postedAlerts.size(), 1);
    }

    @Test
    public void testTerminalLineCopyHelperCjkAndWideColumnContinuation() {
        // 20 CJK ideographs occupy 40 monospace columns despite having UTF-16 length == 20
        String twentyCjkChars = "漢字テスト文字列幅検証二十文字連続出力行";
        Assert.assertEquals(twentyCjkChars.length(), 20);
        Assert.assertEquals(TerminalLineCopyHelper.displayColumnWidth(twentyCjkChars), 40);

        // Combining acute accent (U+0301) adds 0 display columns
        Assert.assertEquals(TerminalLineCopyHelper.displayColumnWidth("e\u0301"), 1);

        StyledLine row1 = plainStyledLine(1L, twentyCjkChars, false);
        StyledLine row2 = plainStyledLine(2L, "続行URLパラメータ", false);
        StyledLine row3 = plainStyledLine(3L, "short line", false);

        Assert.assertTrue(
                TerminalLineCopyHelper.isContinuationPair(row1, row2, 40),
                "40-column CJK row must trigger hard-wrap continuation at terminalCols=40");
        Assert.assertFalse(
                TerminalLineCopyHelper.isContinuationPair(row2, row3, 40),
                "16-column row must not trigger hard-wrap continuation at terminalCols=40");

        String smartJoined =
                TerminalLineCopyHelper.joinLines(
                        List.of(row1, row2, row3),
                        0,
                        2,
                        40,
                        TerminalLineCopyHelper.CopyMode.UNBROKEN_SMART);
        Assert.assertEquals(smartJoined, twentyCjkChars + "続行URLパラメータ\nshort line");
    }

    @Test
    public void testViewportMetricsUnifiedFiveRowFloorAndClamping() {
        Assert.assertEquals(ViewportMetricsCalculator.MIN_ROWS, 5);
        Assert.assertEquals(ViewportMetricsCalculator.MAX_ROWS, 200);
        Assert.assertEquals(ViewportMetricsCalculator.MIN_COLS, 20);
        Assert.assertEquals(ViewportMetricsCalculator.MAX_COLS, 240);
        Assert.assertEquals(
                ViewportMetricsCalculator.MIN_ROWS, AnsiTerminalBuffer.MIN_TERMINAL_ROWS);

        Assert.assertEquals(ViewportMetricsCalculator.clampRows(2), 5);
        Assert.assertEquals(ViewportMetricsCalculator.clampRows(500), 200);
        Assert.assertEquals(ViewportMetricsCalculator.clampCols(8), 20);
        Assert.assertEquals(ViewportMetricsCalculator.clampCols(400), 240);

        // Compact split-screen height with IME open should clamp cleanly to 5 rows (not 8)
        int rows = ViewportMetricsCalculator.computeRowsForFontSp(40, 12.0f, 3.0f, 3.0f);
        Assert.assertEquals(rows, 5);
    }

    @Test
    public void testAndroidLockConfigRedirectSchemeAndPbkdf2Bounds() {
        // Construct synthetic client ID dynamically so zero literal OAuth patterns exist in repo
        String prefix = "123456" + "7890-abcdef123";
        String suffix = ".apps.google" + "usercontent.com";
        String reversePrefix = "com.google" + "usercontent.apps.";

        String derived =
                AndroidLockConfig.deriveGoogleRedirectScheme(
                        prefix + suffix, AndroidLockConfig.GOOGLE_REDIRECT_SCHEME);
        Assert.assertEquals(derived, reversePrefix + prefix);

        Assert.assertEquals(
                AndroidLockConfig.deriveGoogleRedirectScheme(
                        AndroidLockConfig.GOOGLE_OAUTH_CLIENT_ID,
                        AndroidLockConfig.GOOGLE_REDIRECT_SCHEME),
                AndroidLockConfig.GOOGLE_REDIRECT_SCHEME);
        Assert.assertEquals(
                AndroidLockConfig.deriveGoogleRedirectScheme(
                        "", AndroidLockConfig.GOOGLE_REDIRECT_SCHEME),
                AndroidLockConfig.GOOGLE_REDIRECT_SCHEME);

        Assert.assertEquals(
                AndroidLockConfig.sanitizePbkdf2Iterations("50000"),
                LockHashEngine.PBKDF2_MIN_ITERATIONS);
        Assert.assertEquals(
                AndroidLockConfig.sanitizePbkdf2Iterations("5000000"),
                LockHashEngine.PBKDF2_MAX_ITERATIONS);
        Assert.assertEquals(AndroidLockConfig.sanitizePbkdf2Iterations("310000"), 310_000);
        Assert.assertEquals(
                AndroidLockConfig.clampPbkdf2Iterations(10_000),
                LockHashEngine.PBKDF2_MIN_ITERATIONS);
    }

    @Test
    public void testTerminalSessionDiskCacheFaultIsolationAndWatermarkRoundTrip() throws Exception {
        Path tempDir = Files.createTempDirectory("cpt_sl4a_cache_test_");
        try {
            File cacheFile = tempDir.resolve("session_cache_v3.json").toFile();
            // Seed JSON containing valid prefs, 2 malformed session entries, and 1 valid entry
            String partiallyCorruptJson =
                    "{"
                            + "\"version\":3,"
                            + "\"baseFontSp\":13.0,"
                            + "\"scalePolicy\":\"ALWAYS_SYNC_ON_FOCUS\","
                            + "\"lastActiveSessionId\":\"sid-good\","
                            + "\"autoWatchEnabled\":true,"
                            + "\"notifPromptShownOnce\":true,"
                            + "\"autoFollowEnabled\":false,"
                            + "\"scrollbackMaxLines\":50000,"
                            + "\"keepaliveProfile\":\"FAST_ROAMING\","
                            + "\"defaultRawInputMode\":true,"
                            + "\"sessions\":["
                            + "  {\"sessionId\":\"\",\"title\":\"broken-empty-id\"},"
                            + "  \"not-a-session-map\","
                            + "  {"
                            + "    \"sessionId\":\"sid-good\","
                            + "    \"title\":\"build-runner\","
                            + "    \"backend\":\"tmux\","
                            + "    \"cwd\":\"~/repo\","
                            + "    \"shell\":\"/bin/zsh\","
                            + "    \"running\":true,"
                            + "    \"exitCode\":0,"
                            + "    \"serverCols\":110,"
                            + "    \"serverRows\":6,"
                            + "    \"outputWatermark\":987654,"
                            + "    \"ansiTailBase64\":\"SGVsbG8gQ2hhb3M=\""
                            + "  }"
                            + "]"
                            + "}";
            Files.writeString(cacheFile.toPath(), partiallyCorruptJson, StandardCharsets.UTF_8);

            TerminalSessionDiskCache cache = new TerminalSessionDiskCache(cacheFile);
            TerminalSessionDiskCache.WorkspacePrefs prefs = cache.loadPrefs();
            Assert.assertNotNull(prefs);
            Assert.assertEquals(prefs.baseFontSp(), 13.0f, 0.01f);
            Assert.assertEquals(
                    prefs.scalePolicy(),
                    ViewportMetricsCalculator.ScalePolicy.ALWAYS_SYNC_ON_FOCUS);
            Assert.assertEquals(prefs.lastActiveSessionId(), "sid-good");
            Assert.assertFalse(prefs.autoFollowEnabled());
            Assert.assertEquals(prefs.scrollbackMaxLines(), 50_000);
            Assert.assertEquals(
                    prefs.keepaliveProfile(),
                    TerminalSessionDiskCache.KeepaliveProfile.FAST_ROAMING);
            Assert.assertTrue(prefs.defaultRawInputMode());

            List<TerminalSessionDiskCache.CachedSessionEntry> loaded = cache.loadSessions();
            Assert.assertEquals(
                    loaded.size(), 1, "Valid session must survive sibling entry corruption");
            Assert.assertTrue(
                    cacheFile.isFile(), "Cache file must not be deleted on single-entry fault");
            TerminalSessionDiskCache.CachedSessionEntry good = loaded.get(0);
            Assert.assertEquals(good.sessionId(), "sid-good");
            Assert.assertEquals(
                    good.serverRows(), 6, "6-row session (>=5 floor) must be preserved");
            Assert.assertEquals(good.outputWatermark(), 987_654L);
            Assert.assertEquals(
                    new String(good.rawAnsiTail(), StandardCharsets.UTF_8), "Hello Chaos");

            // Verify synchronous saveSessionsNow round-trip preserves outputWatermark
            TerminalSessionModel liveModel =
                    new TerminalSessionModel(
                            "sid-sync",
                            "sync-tab",
                            "tmux",
                            "~/work",
                            "/bin/bash",
                            true,
                            0,
                            false,
                            90,
                            7);
            liveModel.applySessionOutputFrame(
                    1L,
                    "Line1\r\n".getBytes(StandardCharsets.UTF_8),
                    null,
                    false,
                    false,
                    false,
                    90,
                    7,
                    false,
                    0L,
                    7L);
            Assert.assertEquals(liveModel.outputWatermark(), 7L);
            String sigBefore =
                    TerminalSessionDiskCache.computeSnapshotSignature(List.of(liveModel), prefs);
            Assert.assertTrue(sigBefore.contains("sid-sync"));
            cache.saveSessionsNow(List.of(liveModel), prefs);

            List<TerminalSessionDiskCache.CachedSessionEntry> reloaded = cache.loadSessions();
            Assert.assertEquals(reloaded.size(), 1);
            Assert.assertEquals(reloaded.get(0).sessionId(), "sid-sync");
            Assert.assertEquals(reloaded.get(0).outputWatermark(), 7L);
            Assert.assertEquals(reloaded.get(0).serverRows(), 7);

            SessionNameStore.resetForTesting();
            SessionNameStore.syncServerCustomTitle(null, "sid-sync", "Locked Tab", true);
            Assert.assertEquals(SessionNameStore.getCustomName(null, "sid-sync"), "Locked Tab");
            SessionNameStore.syncServerCustomTitle(null, "sid-sync", "", false);
            Assert.assertNull(SessionNameStore.getCustomName(null, "sid-sync"));
            SessionNameStore.resetForTesting();
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }
    }

    @Test
    public void testDiagnosticRetrospectiveStoreZeroPiiRedactionAndTargetedQuarantine()
            throws Exception {
        String syntheticEmail = "operator" + "@" + "domain.invalid";
        String syntheticHome = "/" + "home/" + "operator/workspace";
        String syntheticJwt = "eyJhbGciOiJSUzI1NiJ9" + ".eyJzdWIiOiIxMjMifQ" + ".sigTokenPart";
        String syntheticIp = "192.168" + ".42.19";
        String syntheticWss = "wss://" + "relay.domain.invalid/rogterm/ws";

        String raw =
                "Auth failed for "
                        + syntheticEmail
                        + " in "
                        + syntheticHome
                        + " token="
                        + syntheticJwt
                        + " peer="
                        + syntheticIp
                        + " url="
                        + syntheticWss;
        String scrubbed = DiagnosticRetrospectiveStore.sanitizeZeroPii(raw);
        Assert.assertFalse(scrubbed.contains(syntheticEmail));
        Assert.assertFalse(scrubbed.contains("operator"));
        Assert.assertFalse(scrubbed.contains(syntheticJwt));
        Assert.assertFalse(scrubbed.contains(syntheticIp));
        Assert.assertFalse(scrubbed.contains("relay.domain.invalid"));

        Path tempDir = Files.createTempDirectory("cpt_sl4a_diag_test_");
        try {
            File sessionCacheFile = tempDir.resolve("session_cache_v3.json").toFile();
            Files.writeString(
                    sessionCacheFile.toPath(), "{\"version\":3}", StandardCharsets.UTF_8);
            TerminalSessionDiskCache diskCache = new TerminalSessionDiskCache(sessionCacheFile);
            DiagnosticRetrospectiveStore store =
                    new DiagnosticRetrospectiveStore(tempDir.toFile());

            // Unarmed startup check must NOT touch session_cache_v3.json
            Assert.assertFalse(store.consumeInterruptedCacheRestoreOnStartup(null, diskCache));
            Assert.assertTrue(sessionCacheFile.isFile());

            // Armed breadcrumb simulates a crash mid-cache-restore -> must quarantine session_cache_v3.json
            store.armCacheRestoreBreadcrumb();
            Assert.assertTrue(store.isCacheRestoreArmed());
            Assert.assertTrue(store.consumeInterruptedCacheRestoreOnStartup(null, diskCache));
            Assert.assertFalse(store.isCacheRestoreArmed());
            Assert.assertFalse(sessionCacheFile.exists());
            Assert.assertEquals(store.snapshotEntries().size(), 1);
            Assert.assertEquals(store.snapshotEntries().get(0).category(), "cache_quarantine");
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }
    }

    @Test
    public void testPhoneDeviceGuardNormalizeInternetWssEndpoint() {
        Assert.assertEquals(
                PhoneDeviceGuard.normalizeInternetWssEndpoint("https://tunnel.example.invalid"),
                "wss://tunnel.example.invalid");
        Assert.assertEquals(
                PhoneDeviceGuard.normalizeInternetWssEndpoint("wss://tunnel.example.invalid/ws"),
                "wss://tunnel.example.invalid/ws");
        Assert.assertEquals(PhoneDeviceGuard.normalizeInternetWssEndpoint("10.0.0.5"), "");
        Assert.assertEquals(PhoneDeviceGuard.normalizeInternetWssEndpoint("   "), "");
    }

    @Test
    public void testStage5OfflineCatchupRetentionWatermarkRegressionAndPartialReplay() {
        // Stage5-A01: Pending offline-exited session with resumeWatermark must survive intermediate unrequested
        // SESSION_LIST until SESSION_EXITED / barriered post-catchup SESSION_LIST completes.
        Map<String, TerminalSessionModel> sessionsById = new LinkedHashMap<>();
        Set<String> pendingCatchup = new HashSet<>();
        TerminalSessionModel cachedExited =
                new TerminalSessionModel(
                        "sid-off", "build", "pty", "/tmp", "/bin/bash", true, 0, false, 80, 24);
        cachedExited.setCachedOfflineSnapshot(true);
        cachedExited.updateOutputWatermark(24L);
        sessionsById.put("sid-off", cachedExited);

        SessionSummary liveTab = new SessionSummary("sid-live", "shell", "/tmp", 80, 24, "pty", true, 1000L);

        // 1. AUTH_OK arrives without sid-off -> sid-off MUST remain in sessionsById & enter pendingCatchup
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchup,
                List.of(liveTab),
                1L,
                false,
                true,
                null,
                Map.of("sid-off", 24L));
        Assert.assertTrue(sessionsById.containsKey("sid-off"));
        Assert.assertTrue(pendingCatchup.contains("sid-off"));

        // 2. Intermediate unrequested broadcast SESSION_LIST (requestId == null) arrives before catch-up -> still retained!
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchup,
                List.of(liveTab),
                1L,
                false,
                false,
                null,
                Collections.emptyMap());
        Assert.assertTrue(
                sessionsById.containsKey("sid-off"),
                "Stage5-A01: Unrequested SESSION_LIST must not evict pending offline catch-up session");

        // 3. Catch-up delta output + exit status apply cleanly while retained
        TerminalSessionModel retained = sessionsById.get("sid-off");
        retained.applySessionOutputFrame(
                1L,
                "FINAL_OFFLINE_OUTPUT\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                false,
                false,
                false,
                80,
                24,
                false,
                24L,
                46L);
        Assert.assertEquals(retained.outputWatermark(), 46L);
        Assert.assertTrue(retained.buffer().snapshotPlainText().contains("FINAL_OFFLINE_OUTPUT"));
        pendingCatchup.remove("sid-off");
        retained.markExited(0);
        Assert.assertFalse(retained.running());

        // 4. Barriered post-catchup SESSION_LIST (requestId == "auth-1") clears any expired pending IDs
        pendingCatchup.add("sid-expired-ttl");
        MtlsWsClient.reconcileSessionMapWithPendingCatchup(
                sessionsById,
                pendingCatchup,
                List.of(liveTab),
                1L,
                false,
                false,
                "auth-1",
                Collections.emptyMap());
        Assert.assertTrue(pendingCatchup.isEmpty());

        // Stage5-A02: Server watermark regression (endOffset == 0L < stale outputWatermark 500L) MUST reset buffer
        // and lower outputWatermark to 0L so subsequent live output <= 500L is NOT dropped!
        TerminalSessionModel regressed =
                new TerminalSessionModel(
                        "sid-reset", "server", "pty", "/tmp", "/bin/bash", true, 0, false, 80, 24);
        regressed.applySessionOutputFrame(
                1L,
                "STALE_PRE_RESTART_LINE\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                false,
                false,
                false,
                80,
                24,
                false,
                0L,
                500L);
        Assert.assertEquals(regressed.outputWatermark(), 500L);
        Assert.assertTrue(regressed.buffer().snapshotPlainText().contains("STALE_PRE_RESTART_LINE"));

        regressed.onWatermarkedReplayComplete(2L, false, 0L, 80, 24, false);
        Assert.assertEquals(
                regressed.outputWatermark(),
                0L,
                "Stage5-A02: endOffset=0L regression must reset watermark to 0L");
        Assert.assertFalse(
                regressed.buffer().snapshotPlainText().contains("STALE_PRE_RESTART_LINE"),
                "Stage5-A02: Stale pre-restart terminal buffer must be cleared on watermark regression");

        regressed.applySessionOutputFrame(
                2L,
                "FRESH_LIVE_AFTER_RESET\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                false,
                false,
                false,
                80,
                24,
                false,
                0L,
                24L);
        Assert.assertEquals(regressed.outputWatermark(), 24L);
        Assert.assertTrue(
                regressed.buffer().snapshotPlainText().contains("FRESH_LIVE_AFTER_RESET"),
                "Stage5-A02: Live post-reset output below old watermark must render");

        // Stage5-A04: Cold-start 64 KiB disk tail with 400 KiB watermark MUST keep partialReplay=true across delta catch-up
        byte[] capped64k = new byte[64 * 1024];
        Assert.assertTrue(MtlsWsClient.isPartialDiskSnapshot(400_000L, capped64k));
        Assert.assertFalse(MtlsWsClient.isPartialDiskSnapshot(1_024L, new byte[1_024]));
        TerminalSessionModel coldPartial =
                new TerminalSessionModel(
                        "sid-cold", "cold", "pty", "/tmp", "/bin/bash", true, 0, true, 80, 24);
        coldPartial.updateOutputWatermark(400_000L);
        // Non-replay delta catchup (wasReplaying == false, partial == false) must NOT clear partialReplay!
        coldPartial.onWatermarkedReplayComplete(1L, false, 400_128L, 80, 24, false);
        Assert.assertTrue(
                coldPartial.partialReplay(),
                "Stage5-A04: Non-replay delta catch-up must preserve partialReplay=true from truncated disk cache");
        // Full explicit replay (isReplay == true, partial == false) MUST clear partialReplay=false!
        coldPartial.armExplicitAttachReplay();
        coldPartial.applySessionOutputFrame(
                1L,
                "FULL_HISTORY\r\n".getBytes(StandardCharsets.UTF_8),
                null,
                true,
                false,
                true,
                80,
                24,
                false,
                0L,
                400_128L);
        Assert.assertFalse(
                coldPartial.partialReplay(),
                "Stage5-A04: Full isReplay=true attach must clear partialReplay=false");
    }

    @Test
    public void testSavePrefsAsyncCallerSeqOrderingPreventsStaleOverwriteAndClearResurrection()
            throws Exception {
        // Stage5-A03: Queued savePrefsAsync allocated before saveSessionsNow / clearNow MUST NOT clobber newer prefs
        // or resurrect session_cache_v3.json after quarantine!
        Path tempDir = Files.createTempDirectory("cpt_adv_a03_cache_");
        try {
            File cacheFile = tempDir.resolve("session_cache_v3.json").toFile();
            TerminalSessionDiskCache cache = new TerminalSessionDiskCache(cacheFile);

            TerminalSessionDiskCache.WorkspacePrefs stalePrefs =
                    new TerminalSessionDiskCache.WorkspacePrefs(
                            11.0f, ViewportMetricsCalculator.ScalePolicy.values()[0], "stale-tab");
            TerminalSessionDiskCache.WorkspacePrefs freshPrefs =
                    new TerminalSessionDiskCache.WorkspacePrefs(
                            16.0f, ViewportMetricsCalculator.ScalePolicy.values()[0], "fresh-tab");

            CountDownLatch workerBlocked = new CountDownLatch(1);
            CountDownLatch releaseWorker = new CountDownLatch(1);
            cache.executeOnDiskThreadForTesting(
                    () -> {
                        workerBlocked.countDown();
                        try {
                            releaseWorker.await(3, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    });
            Assert.assertTrue(workerBlocked.await(2, TimeUnit.SECONDS));

            // 1. Queue stalePrefs async BEFORE synchronous saveSessionsNow(freshPrefs)
            cache.savePrefsAsync(stalePrefs);
            cache.saveSessionsNow(Collections.emptyList(), freshPrefs);
            releaseWorker.countDown();
            Assert.assertTrue(cache.awaitPendingAsyncFlush(3_000L));

            TerminalSessionDiskCache.WorkspacePrefs loaded = cache.loadPrefs();
            Assert.assertEquals(
                    loaded.lastActiveSessionId(),
                    "fresh-tab",
                    "Stage5-A03: Stale queued savePrefsAsync must not overwrite newer synchronous saveSessionsNow");
            Assert.assertEquals(loaded.baseFontSp(), 16.0f, 0.01f);

            // 2. Queue savePrefsAsync BEFORE synchronous clearNow() -> cache file must NOT be resurrected!
            CountDownLatch workerBlocked2 = new CountDownLatch(1);
            CountDownLatch releaseWorker2 = new CountDownLatch(1);
            cache.executeOnDiskThreadForTesting(
                    () -> {
                        workerBlocked2.countDown();
                        try {
                            releaseWorker2.await(3, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    });
            Assert.assertTrue(workerBlocked2.await(2, TimeUnit.SECONDS));

            cache.savePrefsAsync(stalePrefs);
            cache.clearNow();
            Assert.assertFalse(cacheFile.exists());
            releaseWorker2.countDown();
            Assert.assertTrue(cache.awaitPendingAsyncFlush(3_000L));
            Assert.assertFalse(
                    cacheFile.exists(),
                    "Stage5-A03: Queued savePrefsAsync before clearNow() must never resurrect session_cache_v3.json");
        } finally {
            deleteDirQuietly(tempDir.toFile());
        }
    }

    private static StyledLine plainStyledLine(long id, String text, boolean softWrapped) {
        StyledSpan span =
                new StyledSpan(
                        text,
                        AnsiTerminalBuffer.DEFAULT_FG_ARGB,
                        AnsiTerminalBuffer.DEFAULT_BG_ARGB,
                        false,
                        false,
                        false,
                        false,
                        false);
        return new StyledLine(id, List.of(span), false, "", softWrapped, -1);
    }

    private static void deleteDirQuietly(File dir) {
        if (dir == null || !dir.exists()) {
            return;
        }
        File[] children = dir.listFiles();
        if (children != null) {
            for (File c : children) {
                deleteDirQuietly(c);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        dir.delete();
    }
}
