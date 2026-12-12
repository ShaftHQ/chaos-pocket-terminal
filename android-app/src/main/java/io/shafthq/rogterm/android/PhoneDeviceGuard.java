package io.shafthq.rogterm.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Debug;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import io.shafthq.rogterm.core.LockHashEngine;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.ProviderException;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Enforces hardware/device integrity and provides Android Hardware-Backed Keystore
 * (StrongBox on supported Android devices with automatic TEE fallback) AES-256-GCM storage at rest.
 */
public final class PhoneDeviceGuard {

    private static final Object KEYSTORE_LOCK = new Object();
    private static final long KEYSTORE_RETRY_DELAY_MS = 60L;

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String MASTER_KEY_ALIAS = "io.shafthq.rogterm.android.MASTER_AES256_GCM";
    private static final String PREFS_FILE = "rogterm_keystore_vault";
    private static final String ENDPOINT_PREFS_FILE = "rogterm_endpoint_prefs";
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    @FunctionalInterface
    private interface KeystoreOperation<T> {
        T execute() throws GeneralSecurityException, IOException;
    }

    private static final String KEY_PHONE_SEAL_TOKEN = "phone_seal_token";
    private static final String KEY_ROG_HOST = "rog_host";
    private static final String KEY_ROG_PORT = "rog_port";
    private static final String KEY_LAN_HOST = "lan_host";
    private static final String KEY_LAN_PORT = "lan_port";
    private static final String KEY_INTERNET_WSS_ENDPOINT = "internet_wss_endpoint";
    private static final String KEY_ENDPOINT_V2_MIGRATED = "endpoint_v2_migrated";
    private static final String KEY_DEFAULT_HEADED_MODE = "default_headed_mode";
    private static final String KEY_CLIENT_P12_B64 = "client_p12_b64";
    private static final String KEY_CLIENT_P12_PASS = "client_p12_pass";

    // RETRO-CARBON-13: Process-wide ciphertext-validated per-domain caches eliminating stale cross-instance null poisoning without cross-key taint mixing.
    private record CachedSecret(String rawCiphertext, String plaintext) {}

    private static final java.util.concurrent.atomic.AtomicReference<CachedSecret> CACHE_PHONE_SEAL =
            new java.util.concurrent.atomic.AtomicReference<>();
    private static final java.util.concurrent.atomic.AtomicReference<CachedSecret> CACHE_AUTH_SESSION =
            new java.util.concurrent.atomic.AtomicReference<>();
    private static final java.util.concurrent.atomic.AtomicReference<CachedSecret> CACHE_AUTH_PROFILE =
            new java.util.concurrent.atomic.AtomicReference<>();
    private static final java.util.concurrent.atomic.AtomicReference<CachedSecret> CACHE_CLIENT_P12_B64 =
            new java.util.concurrent.atomic.AtomicReference<>();
    private static final java.util.concurrent.atomic.AtomicReference<CachedSecret> CACHE_CLIENT_P12_PASS =
            new java.util.concurrent.atomic.AtomicReference<>();
    private static final ConcurrentHashMap<String, CachedSecret> DECRYPTED_CACHE =
            new ConcurrentHashMap<>();

    public static final class IntegrityStatus {
        private final boolean allowed;
        private final boolean strongBoxBacked;
        private final String failureReason;
        private final String diagnosticCode;

        public IntegrityStatus(
                boolean allowed,
                boolean strongBoxBacked,
                String failureReason,
                String diagnosticCode) {
            this.allowed = allowed;
            this.strongBoxBacked = strongBoxBacked;
            this.failureReason = failureReason == null ? "" : failureReason;
            this.diagnosticCode = diagnosticCode == null ? "" : diagnosticCode;
        }

        public boolean allowed() {
            return allowed;
        }

        public boolean strongBoxBacked() {
            return strongBoxBacked;
        }

        public String failureReason() {
            return failureReason;
        }

        public String diagnosticCode() {
            return diagnosticCode;
        }
    }

    private final Context appContext;
    private final AndroidLockConfig config;
    private final SharedPreferences prefs;
    private final SharedPreferences endpointPrefs;
    private volatile SecretKey cachedMasterKey;
    private volatile boolean strongBoxActive;

    public PhoneDeviceGuard(Context context, AndroidLockConfig config) {
        this.appContext = context.getApplicationContext();
        this.config = config;
        this.prefs = this.appContext.getSharedPreferences(PREFS_FILE, Context.MODE_PRIVATE);
        this.endpointPrefs =
                this.appContext.getSharedPreferences(ENDPOINT_PREFS_FILE, Context.MODE_PRIVATE);
    }

    static void clearProcessCacheForTesting() {
        CACHE_PHONE_SEAL.set(null);
        CACHE_AUTH_SESSION.set(null);
        CACHE_AUTH_PROFILE.set(null);
        CACHE_CLIENT_P12_B64.set(null);
        CACHE_CLIENT_P12_PASS.set(null);
        DECRYPTED_CACHE.clear();
    }

    private static java.util.concurrent.atomic.AtomicReference<CachedSecret> cacheSlotForKey(String key) {
        if (KEY_PHONE_SEAL_TOKEN.equals(key)) {
            return CACHE_PHONE_SEAL;
        }
        if ("oauth_session_json".equals(key)) {
            return CACHE_AUTH_SESSION;
        }
        if ("oauth_display_profile_json".equals(key)) {
            return CACHE_AUTH_PROFILE;
        }
        if (KEY_CLIENT_P12_B64.equals(key)) {
            return CACHE_CLIENT_P12_B64;
        }
        if (KEY_CLIENT_P12_PASS.equals(key)) {
            return CACHE_CLIENT_P12_PASS;
        }
        return null;
    }

    private static void putCachedSecret(String key, CachedSecret entry) {
        java.util.concurrent.atomic.AtomicReference<CachedSecret> slot = cacheSlotForKey(key);
        if (slot != null) {
            slot.set(entry);
        } else if (!"oauth_pkce_verifier".equals(key) && !"oauth_pkce_state".equals(key)) {
            DECRYPTED_CACHE.put(key, entry);
        }
    }

    private static CachedSecret getCachedSecret(String key) {
        java.util.concurrent.atomic.AtomicReference<CachedSecret> slot = cacheSlotForKey(key);
        if (slot != null) {
            return slot.get();
        }
        return DECRYPTED_CACHE.get(key);
    }

    private static void removeCachedSecret(String key) {
        java.util.concurrent.atomic.AtomicReference<CachedSecret> slot = cacheSlotForKey(key);
        if (slot != null) {
            slot.set(null);
        } else {
            DECRYPTED_CACHE.remove(key);
        }
    }

    /**
     * Performs launch-time device lock, emulator/debugger rejection, and hardware Keystore verification.
     */
    public IntegrityStatus verifyDeviceIntegrity() {
        String diag = computeEnrollmentDiagnosticCode(appContext);

        // 1. Initialize / load Hardware-Backed Keystore AES-256-GCM master key first.
        try {
            ensureMasterKey();
        } catch (Exception e) {
            return new IntegrityStatus(
                    false,
                    false,
                    "Android Hardware Keystore initialization failed: "
                            + e.getClass().getSimpleName(),
                    diag);
        }

        // 2. Reject debuggers and emulators in LOCKED_PRODUCTION_BUILD.
        if (config.lockedProductionBuild()) {
            boolean debuggableFlag =
                    (appContext.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            if (debuggableFlag || Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
                return new IntegrityStatus(
                        false,
                        strongBoxActive,
                        "Security lock tripped: debugger or debuggable APK detected in production build.",
                        diag);
            }
            if (isLikelyEmulator()) {
                return new IntegrityStatus(
                        false,
                        strongBoxActive,
                        "Security lock tripped: virtualized/emulator environment rejected.",
                        diag);
            }
        }

        String manufacturerLower = safeLower(Build.MANUFACTURER);
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        String androidId = readAndroidId(appContext);
        int iterations = config.pbkdf2Iterations();

        String expectedModelHash = config.expectedDeviceModelHash();
        String expectedAndroidIdHash = config.expectedAndroidIdHash();
        String expectedSealHash = config.expectedPhoneSealHash();

        if (config.lockedProductionBuild()
                && isBlank(expectedModelHash)
                && isBlank(expectedAndroidIdHash)
                && isBlank(expectedSealHash)) {
            return new IntegrityStatus(
                    false,
                    strongBoxActive,
                    "Production build missing hardware device lock hash.",
                    diag);
        }

        // 3. Verify Android device model hash when configured.
        if (!isBlank(expectedModelHash)) {
            String modelCandidate = manufacturerLower + "|" + model;
            if (!LockHashEngine.matchesConstantTime(
                    config.installationSaltHex(), modelCandidate, expectedModelHash, iterations)) {
                return new IntegrityStatus(
                        false,
                        strongBoxActive,
                        "Hardware model lock mismatch: device is not the enrolled Android phone.",
                        diag);
            }
        }

        // 4. Verify raw ANDROID_ID + manufacturer + model fingerprint when configured.
        if (!isBlank(expectedAndroidIdHash)) {
            String deviceFingerprint = androidId + "|" + manufacturerLower + "|" + model;
            if (!LockHashEngine.matchesConstantTime(
                    config.installationSaltHex(),
                    deviceFingerprint,
                    expectedAndroidIdHash,
                    iterations)) {
                return new IntegrityStatus(
                        false,
                        strongBoxActive,
                        "Device ANDROID_ID fingerprint does not match locked enrollment hash.",
                        diag);
            }
        }

        // 5. Verify Enrollment Diagnostic Seal (XXXX-XXXX-XXXX-XXXX) or StrongBox provisioned seal.
        if (!isBlank(expectedSealHash)) {
            String storedSeal = getEncryptedString(KEY_PHONE_SEAL_TOKEN);
            boolean matchedDiag =
                    LockHashEngine.matchesConstantTime(
                            config.installationSaltHex(), diag, expectedSealHash, iterations);
            boolean matchedStored =
                    !isBlank(storedSeal)
                            && LockHashEngine.matchesConstantTime(
                                    config.installationSaltHex(),
                                    storedSeal,
                                    expectedSealHash,
                                    iterations);
            if (!matchedDiag && !matchedStored) {
                return new IntegrityStatus(
                        false,
                        strongBoxActive,
                        "Phone hardware seal rejected: APK is locked exclusively to the owner's enrolled phone.",
                        diag);
            }
        }

        migrateLegacyEndpointIfNeeded();
        return new IntegrityStatus(true, strongBoxActive, "", diag);
    }

    /**
     * Computes ONLY a short salted SHA-256 diagnostic code of (ANDROID_ID|MANUFACTURER|MODEL).
     * Never exposes raw ANDROID_ID, serial, or MAC identifiers.
     */
    public static String computeEnrollmentDiagnosticCode(Context context) {
        String androidId = readAndroidId(context);
        String manufacturer = safeLower(Build.MANUFACTURER);
        String model = Build.MODEL == null ? "unknown" : Build.MODEL.trim();
        String payload = "ROGTERM_DEVICE_ENROLL_V1|" + androidId + "|" + manufacturer + "|" + model;
        String digest = LockHashEngine.sha256Hex(payload).toUpperCase(Locale.ROOT);
        return digest.substring(0, 4)
                + "-"
                + digest.substring(4, 8)
                + "-"
                + digest.substring(8, 12)
                + "-"
                + digest.substring(12, 16);
    }

    public String computeClientAndroidIdHash() {
        String fingerprint =
                readAndroidId(appContext)
                        + "|"
                        + safeLower(Build.MANUFACTURER)
                        + "|"
                        + (Build.MODEL == null ? "" : Build.MODEL.trim());
        return LockHashEngine.computeSaltedHashHex(
                config.installationSaltHex(), fingerprint, config.pbkdf2Iterations());
    }

    public String computeClientDeviceSealHash() {
        String storedSeal = getEncryptedString(KEY_PHONE_SEAL_TOKEN);
        String activeSeal =
                !isBlank(storedSeal) ? storedSeal : computeEnrollmentDiagnosticCode(appContext);
        return LockHashEngine.computeSaltedHashHex(
                config.installationSaltHex(), activeSeal, config.pbkdf2Iterations());
    }

    public void provisionPhoneSealToken(String rawSealToken) {
        if (rawSealToken == null || rawSealToken.trim().isEmpty()) {
            removeEncryptedKey(KEY_PHONE_SEAL_TOKEN);
        } else {
            putEncryptedString(
                    KEY_PHONE_SEAL_TOKEN, rawSealToken.trim().toUpperCase(Locale.ROOT));
        }
    }

    public boolean putEncryptedString(String key, String plaintext) {
        if (key == null) {
            return false;
        }
        if (plaintext == null) {
            removeEncryptedKey(key);
            return true;
        }
        try {
            String encoded =
                    runWithKeystoreRetry(
                            () -> {
                                SecretKey secretKey = ensureMasterKeyLocked();
                                Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                                cipher.init(Cipher.ENCRYPT_MODE, secretKey);
                                byte[] iv = cipher.getIV();
                                if (iv == null || iv.length != GCM_IV_BYTES) {
                                    throw new GeneralSecurityException(
                                            "Unexpected AES-GCM IV length");
                                }
                                byte[] ciphertext =
                                        cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
                                ByteBuffer packed =
                                        ByteBuffer.allocate(1 + iv.length + ciphertext.length);
                                packed.put((byte) iv.length);
                                packed.put(iv);
                                packed.put(ciphertext);
                                return Base64.encodeToString(packed.array(), Base64.NO_WRAP);
                            });
            prefs.edit().putString(key, encoded).apply();
            putCachedSecret(key, new CachedSecret(encoded, plaintext));
            return true;
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            return false;
        }
    }

    public String getEncryptedString(String key) {
        if (key == null) {
            return null;
        }
        final String encoded;
        try {
            encoded = prefs.getString(key, null);
        } catch (RuntimeException corruptPrefType) {
            removeEncryptedKey(key);
            return null;
        }
        if (encoded == null || encoded.isEmpty()) {
            removeCachedSecret(key);
            return null;
        }
        CachedSecret hit = getCachedSecret(key);
        if (hit != null && encoded.equals(hit.rawCiphertext())) {
            return hit.plaintext();
        }
        final byte[] raw;
        try {
            raw = Base64.decode(encoded, Base64.NO_WRAP);
        } catch (IllegalArgumentException badBase64) {
            removeCachedSecret(key);
            prefs.edit().remove(key).apply();
            return null;
        }
        if (raw == null || raw.length <= 1 + GCM_IV_BYTES) {
            removeCachedSecret(key);
            prefs.edit().remove(key).apply();
            return null;
        }
        final int ivLen = raw[0] & 0xFF;
        if (ivLen != GCM_IV_BYTES || raw.length <= 1 + ivLen) {
            removeCachedSecret(key);
            prefs.edit().remove(key).apply();
            return null;
        }
        try {
            String plainText =
                    runWithKeystoreRetry(
                            () -> {
                                SecretKey secretKey = ensureMasterKeyLocked();
                                Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                                GCMParameterSpec spec =
                                        new GCMParameterSpec(GCM_TAG_BITS, raw, 1, ivLen);
                                cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);
                                byte[] plain =
                                        cipher.doFinal(raw, 1 + ivLen, raw.length - 1 - ivLen);
                                return new String(plain, StandardCharsets.UTF_8);
                            });
            if (plainText != null) {
                putCachedSecret(key, new CachedSecret(encoded, plainText));
            }
            return plainText;
        } catch (AEADBadTagException | IllegalArgumentException corruptCiphertext) {
            removeCachedSecret(key);
            prefs.edit().remove(key).apply();
            return null;
        } catch (ProviderException transientProviderEx) {
            return null;
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            if (hasPermanentCorruptionCause(e)) {
                removeCachedSecret(key);
                prefs.edit().remove(key).apply();
            }
            return null;
        }
    }

    public void removeEncryptedKey(String key) {
        if (key != null) {
            removeCachedSecret(key);
            prefs.edit().remove(key).apply();
        }
    }

    // -------------------------------------------------------------------------
    // Dual LAN + Internet WSS Endpoint Persistence (RETRO-CARBON-14)
    // -------------------------------------------------------------------------

    static boolean isWssOrHttpsEndpoint(String raw) {
        if (raw == null) {
            return false;
        }
        String trimmed = raw.trim().toLowerCase(Locale.ROOT);
        return trimmed.startsWith("wss://")
                || trimmed.startsWith("https://")
                || trimmed.startsWith("//");
    }

    static String normalizeInternetWssEndpoint(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        if (trimmed.startsWith("//")) {
            return "wss:" + trimmed;
        }
        if (trimmed.regionMatches(true, 0, "https://", 0, "https://".length())) {
            return "wss://" + trimmed.substring("https://".length());
        }
        if (trimmed.regionMatches(true, 0, "wss://", 0, "wss://".length())) {
            return "wss://" + trimmed.substring("wss://".length());
        }
        return "";
    }

    private void migrateLegacyEndpointIfNeeded() {
        try {
            if (endpointPrefs.getBoolean(KEY_ENDPOINT_V2_MIGRATED, false)) {
                return;
            }
            String existingLan = endpointPrefs.getString(KEY_LAN_HOST, null);
            String existingWss = endpointPrefs.getString(KEY_INTERNET_WSS_ENDPOINT, null);
            if (isBlank(existingLan) && isBlank(existingWss)) {
                String v2EncryptedLan = getEncryptedString(KEY_LAN_HOST);
                String v2EncryptedPort = getEncryptedString(KEY_LAN_PORT);
                String v2EncryptedWss = getEncryptedString(KEY_INTERNET_WSS_ENDPOINT);
                String legacyHost = !isBlank(v2EncryptedLan) ? v2EncryptedLan : getEncryptedString(KEY_ROG_HOST);
                String legacyPort = !isBlank(v2EncryptedPort) ? v2EncryptedPort : getEncryptedString(KEY_ROG_PORT);
                SharedPreferences.Editor ed = endpointPrefs.edit();
                if (!isBlank(v2EncryptedWss)) {
                    String normWss = normalizeInternetWssEndpoint(v2EncryptedWss);
                    if (!normWss.isEmpty()) {
                        ed.putString(KEY_INTERNET_WSS_ENDPOINT, normWss);
                    }
                }
                if (!isBlank(legacyHost)) {
                    String trimmed = legacyHost.trim();
                    if (isWssOrHttpsEndpoint(trimmed)) {
                        String normWss = normalizeInternetWssEndpoint(trimmed);
                        if (!normWss.isEmpty()) {
                            ed.putString(KEY_INTERNET_WSS_ENDPOINT, normWss);
                        }
                    } else {
                        ed.putString(KEY_LAN_HOST, trimmed);
                    }
                }
                if (!isBlank(legacyPort)) {
                    try {
                        int port = Integer.parseInt(legacyPort.trim());
                        if (port >= 1 && port <= 65535) {
                            ed.putString(KEY_LAN_PORT, Integer.toString(port));
                        }
                    } catch (NumberFormatException ignored) {
                    }
                }
                ed.putBoolean(KEY_ENDPOINT_V2_MIGRATED, true).apply();
                return;
            }
            endpointPrefs.edit().putBoolean(KEY_ENDPOINT_V2_MIGRATED, true).apply();
        } catch (RuntimeException ignored) {
        }
    }

    public void saveLanEndpoint(String host, int port) {
        migrateLegacyEndpointIfNeeded();
        SharedPreferences.Editor ed = endpointPrefs.edit();
        if (host != null && !host.trim().isEmpty()) {
            String trimmed = host.trim();
            if (isWssOrHttpsEndpoint(trimmed)) {
                saveInternetWssEndpoint(trimmed);
            } else {
                ed.putString(KEY_LAN_HOST, trimmed);
            }
        }
        if (port >= 1 && port <= 65535) {
            ed.putString(KEY_LAN_PORT, Integer.toString(port));
        }
        ed.apply();
    }

    public String loadLanHost() {
        migrateLegacyEndpointIfNeeded();
        String saved = endpointPrefs.getString(KEY_LAN_HOST, null);
        if (!isBlank(saved) && !isWssOrHttpsEndpoint(saved)) {
            return saved.trim();
        }
        return config.defaultRogHost();
    }

    public int loadLanPort() {
        migrateLegacyEndpointIfNeeded();
        String saved = endpointPrefs.getString(KEY_LAN_PORT, null);
        if (!isBlank(saved)) {
            try {
                int port = Integer.parseInt(saved.trim());
                if (port >= 1 && port <= 65535) {
                    return port;
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return config.defaultRogPort();
    }

    public void saveInternetWssEndpoint(String wssUrl) {
        migrateLegacyEndpointIfNeeded();
        String norm = normalizeInternetWssEndpoint(wssUrl);
        if (norm.isEmpty()) {
            endpointPrefs.edit().remove(KEY_INTERNET_WSS_ENDPOINT).apply();
        } else {
            endpointPrefs.edit().putString(KEY_INTERNET_WSS_ENDPOINT, norm).apply();
        }
    }

    public String loadInternetWssEndpoint() {
        migrateLegacyEndpointIfNeeded();
        String saved = endpointPrefs.getString(KEY_INTERNET_WSS_ENDPOINT, null);
        String normSaved = normalizeInternetWssEndpoint(saved);
        if (!normSaved.isEmpty()) {
            return normSaved;
        }
        return normalizeInternetWssEndpoint(config.defaultInternetEndpoint());
    }

    public void saveConnectionEndpoint(String host, int port) {
        if (host != null && isWssOrHttpsEndpoint(host)) {
            saveInternetWssEndpoint(host);
            if (port >= 1 && port <= 65535) {
                endpointPrefs.edit().putString(KEY_LAN_PORT, Integer.toString(port)).apply();
            }
            return;
        }
        saveLanEndpoint(host, port);
    }

    public String loadRogHost() {
        String lan = loadLanHost();
        if (!isBlank(lan)) {
            return lan;
        }
        String wss = loadInternetWssEndpoint();
        return !wss.isEmpty() ? wss : config.defaultRogHost();
    }

    public int loadRogPort() {
        return loadLanPort();
    }

    public boolean loadDefaultHeadedMode() {
        if (endpointPrefs.contains(KEY_DEFAULT_HEADED_MODE)) {
            return endpointPrefs.getBoolean(KEY_DEFAULT_HEADED_MODE, true);
        }
        return prefs.getBoolean(KEY_DEFAULT_HEADED_MODE, true);
    }

    public void saveDefaultHeadedMode(boolean headed) {
        endpointPrefs.edit().putBoolean(KEY_DEFAULT_HEADED_MODE, headed).apply();
    }

    public void saveProvisionedClientPkcs12(byte[] pkcs12Bytes, String password) {
        if (pkcs12Bytes != null && pkcs12Bytes.length > 0) {
            putEncryptedString(
                    KEY_CLIENT_P12_B64, Base64.encodeToString(pkcs12Bytes, Base64.NO_WRAP));
        }
        if (password != null) {
            putEncryptedString(KEY_CLIENT_P12_PASS, password);
        }
    }

    public InputStream openClientPkcs12Stream() {
        String storedB64 = getEncryptedString(KEY_CLIENT_P12_B64);
        if (!isBlank(storedB64)) {
            try {
                byte[] decoded = Base64.decode(storedB64, Base64.NO_WRAP);
                if (decoded.length > 0) {
                    return new ByteArrayInputStream(decoded);
                }
            } catch (IllegalArgumentException ignored) {
            }
        }
        try {
            return appContext.getAssets().open(config.clientKeystoreAsset());
        } catch (IOException ignored) {
            return null;
        }
    }

    public char[] loadClientPkcs12Password() {
        String stored = getEncryptedString(KEY_CLIENT_P12_PASS);
        if (stored != null && !stored.isEmpty()) {
            return stored.toCharArray();
        }
        String assetPass = config.clientKeystorePassword();
        return assetPass != null ? assetPass.toCharArray() : new char[0];
    }

    public boolean isStrongBoxActive() {
        return strongBoxActive;
    }

    private <T> T runWithKeystoreRetry(KeystoreOperation<T> op)
            throws GeneralSecurityException, IOException {
        synchronized (KEYSTORE_LOCK) {
            try {
                return op.execute();
            } catch (ProviderException | KeyStoreException transientEx) {
                this.cachedMasterKey = null;
                sleepBeforeKeystoreRetry();
                return op.execute();
            } catch (GeneralSecurityException gse) {
                if (isTransientKeystoreCause(gse)) {
                    this.cachedMasterKey = null;
                    sleepBeforeKeystoreRetry();
                    return op.execute();
                }
                throw gse;
            }
        }
    }

    private static boolean isTransientKeystoreCause(Throwable t) {
        Throwable cur = (t != null) ? t.getCause() : null;
        int depth = 0;
        while (cur != null && depth++ < 6) {
            if (cur instanceof ProviderException || cur instanceof KeyStoreException) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static boolean hasPermanentCorruptionCause(Throwable t) {
        Throwable cur = t;
        int depth = 0;
        while (cur != null && depth++ < 6) {
            if (cur instanceof AEADBadTagException || cur instanceof IllegalArgumentException) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static void sleepBeforeKeystoreRetry() {
        try {
            Thread.sleep(KEYSTORE_RETRY_DELAY_MS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    private SecretKey ensureMasterKey() throws GeneralSecurityException, IOException {
        return runWithKeystoreRetry(this::ensureMasterKeyLocked);
    }

    private SecretKey ensureMasterKeyLocked() throws GeneralSecurityException, IOException {
        SecretKey existingKey = this.cachedMasterKey;
        if (existingKey != null) {
            return existingKey;
        }
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        boolean hasStrongBoxFeature =
                appContext
                        .getPackageManager()
                        .hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);

        if (ks.containsAlias(MASTER_KEY_ALIAS)) {
            KeyStore.Entry entry = ks.getEntry(MASTER_KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                SecretKey found = ((KeyStore.SecretKeyEntry) entry).getSecretKey();
                this.strongBoxActive = inspectStrongBoxBacking(found, hasStrongBoxFeature);
                this.cachedMasterKey = found;
                return found;
            }
            ks.deleteEntry(MASTER_KEY_ALIAS);
        }

        if (hasStrongBoxFeature) {
            try {
                SecretKey sbKey256 = generateAesGcmKey(true, 256);
                this.strongBoxActive = true;
                this.cachedMasterKey = sbKey256;
                return sbKey256;
            } catch (Throwable ignored256) {
                try {
                    SecretKey sbKey128 = generateAesGcmKey(true, 128);
                    this.strongBoxActive = true;
                    this.cachedMasterKey = sbKey128;
                    return sbKey128;
                } catch (Throwable ignored128) {
                    // Automatic Android Hardware TEE 256-bit AES-GCM fallback
                }
            }
        }
        SecretKey teeKey = generateAesGcmKey(false, 256);
        this.strongBoxActive = false;
        this.cachedMasterKey = teeKey;
        return teeKey;
    }

    @SuppressWarnings("deprecation")
    private static boolean inspectStrongBoxBacking(SecretKey secretKey, boolean hasStrongBoxFeature) {
        if (secretKey == null || !hasStrongBoxFeature) {
            return false;
        }
        try {
            SecretKeyFactory skf =
                    SecretKeyFactory.getInstance(secretKey.getAlgorithm(), ANDROID_KEYSTORE);
            KeyInfo keyInfo = (KeyInfo) skf.getKeySpec(secretKey, KeyInfo.class);
            if (keyInfo == null) {
                return false;
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                return Api31KeyInfoHelper.isStrongBoxSecurityLevel(keyInfo);
            }
            return keyInfo.isInsideSecureHardware();
        } catch (GeneralSecurityException | RuntimeException ignored) {
            return false;
        }
    }

    @android.annotation.TargetApi(Build.VERSION_CODES.S)
    private static final class Api31KeyInfoHelper {
        static boolean isStrongBoxSecurityLevel(KeyInfo keyInfo) {
            return keyInfo.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_STRONGBOX;
        }
    }

    private static SecretKey generateAesGcmKey(boolean useStrongBox, int keyBits)
            throws GeneralSecurityException {
        KeyGenerator keyGenerator =
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec.Builder builder =
                new KeyGenParameterSpec.Builder(
                                MASTER_KEY_ALIAS,
                                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(keyBits)
                        .setRandomizedEncryptionRequired(true);
        if (useStrongBox) {
            builder.setIsStrongBoxBacked(true);
        }
        keyGenerator.init(builder.build());
        return keyGenerator.generateKey();
    }

    private static String readAndroidId(Context context) {
        if (context == null) {
            return "unknown";
        }
        String id =
                Settings.Secure.getString(
                        context.getContentResolver(), Settings.Secure.ANDROID_ID);
        return (id == null || id.trim().isEmpty())
                ? "unknown"
                : id.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean isLikelyEmulator() {
        String fp = safeLower(Build.FINGERPRINT);
        String model = safeLower(Build.MODEL);
        String manufacturer = safeLower(Build.MANUFACTURER);
        String brand = safeLower(Build.BRAND);
        String device = safeLower(Build.DEVICE);
        String product = safeLower(Build.PRODUCT);
        String hardware = safeLower(Build.HARDWARE);

        return fp.startsWith("generic")
                || fp.contains("emulator")
                || model.contains("sdk_gphone")
                || model.contains("emulator")
                || model.contains("android sdk built for")
                || manufacturer.contains("genymotion")
                || hardware.contains("goldfish")
                || hardware.contains("ranchu")
                || product.contains("sdk_gphone")
                || product.contains("vbox86p")
                || (brand.startsWith("generic") && device.startsWith("generic"));
    }

    private static String safeLower(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }

    public void prewarmCache() {
        loadLanHost();
        loadLanPort();
        loadInternetWssEndpoint();
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
