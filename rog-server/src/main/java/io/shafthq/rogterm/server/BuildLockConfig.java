package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.Properties;

/**
 * Immutable build-locked security configuration for the ROG Zephyrus G14 terminal daemon.
 *
 * <p>In production builds ({@code lockedBuild == true}), {@code devLoopbackMode} is unconditionally
 * {@code false} and can never be overridden via CLI flags, system properties, environment variables,
 * or properties files.
 */
public final class BuildLockConfig {

    public static final String DEFAULT_LOCK_RESOURCE = "/rogterm-lock.properties";

    // Fail-closed compiled defaults (256-bit zero-match placeholders until sealed by build lock).
    private static final String COMPILED_DEFAULT_SALT_HEX =
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    private static final String COMPILED_UNSEALED_SENTINEL_HASH_HEX =
            "0000000000000000000000000000000000000000000000000000000000000000";
    private static final String COMPILED_DEFAULT_OAUTH_CLIENT_ID =
            "unsealed-build.apps.googleusercontent.com";
    private static final String COMPILED_DEFAULT_KEYSTORE_RESOURCE =
            "/rogterm-server.p12";

    private final String installationSaltHex;
    private static final String FULL_256_MASK_HEX =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    private final String rogHardwareLockHash;
    private final String rogHardwareLockMaskHex;
    private final String allowedPhoneMacHash;
    private final String allowedPhoneDeviceHash;
    private final String allowedGoogleIdentityHash;
    private final String googleOauthClientId;
    private final String pinnedClientSpkiSha256Hex;
    private final String serverKeystoreResource;
    private final char[] serverKeystorePassword;
    private final boolean lockedBuild;
    private final boolean devLoopbackMode;

    /**
     * Production locked-build constructor ({@code lockedBuild = true}, {@code devLoopbackMode = false}).
     */
    public BuildLockConfig(
            String installationSaltHex,
            String rogHardwareLockHash,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedGoogleIdentityHash,
            String googleOauthClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword) {
        this(
                installationSaltHex,
                rogHardwareLockHash,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedGoogleIdentityHash,
                googleOauthClientId,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                true,
                false);
    }

    /**
     * Explicit constructor allowing {@code devLoopbackMode} ONLY when {@code lockedBuild == false}
     * inside automated test suites.
     */
    public BuildLockConfig(
            String installationSaltHex,
            String rogHardwareLockHash,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedGoogleIdentityHash,
            String googleOauthClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword,
            boolean lockedBuild,
            boolean devLoopbackMode) {
        this(
                installationSaltHex,
                rogHardwareLockHash,
                FULL_256_MASK_HEX,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedGoogleIdentityHash,
                googleOauthClientId,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode);
    }

    public BuildLockConfig(
            String installationSaltHex,
            String rogHardwareLockHash,
            String rogHardwareLockMaskHex,
            String allowedPhoneMacHash,
            String allowedPhoneDeviceHash,
            String allowedGoogleIdentityHash,
            String googleOauthClientId,
            String pinnedClientSpkiSha256Hex,
            String serverKeystoreResource,
            char[] serverKeystorePassword,
            boolean lockedBuild,
            boolean devLoopbackMode) {
        if (lockedBuild && devLoopbackMode) {
            throw new SecurityException("devLoopbackMode is strictly forbidden when lockedBuild == true");
        }
        this.installationSaltHex = requireHexBytes("installationSaltHex", installationSaltHex, 16, 64);
        this.rogHardwareLockHash = requireExactHexBytes("rogHardwareLockHash", rogHardwareLockHash, 32);
        this.rogHardwareLockMaskHex = (rogHardwareLockMaskHex == null || rogHardwareLockMaskHex.isBlank())
                ? FULL_256_MASK_HEX
                : requireExactHexBytes("rogHardwareLockMaskHex", rogHardwareLockMaskHex, 32);
        this.allowedPhoneMacHash = requireExactHexBytes("allowedPhoneMacHash", allowedPhoneMacHash, 32);
        this.allowedPhoneDeviceHash = requireExactHexBytes("allowedPhoneDeviceHash", allowedPhoneDeviceHash, 32);
        this.allowedGoogleIdentityHash = requireExactHexBytes("allowedGoogleIdentityHash", allowedGoogleIdentityHash, 32);
        this.googleOauthClientId = requireNonBlank("googleOauthClientId", googleOauthClientId);
        this.pinnedClientSpkiSha256Hex = requireExactHexBytes("pinnedClientSpkiSha256Hex", pinnedClientSpkiSha256Hex, 32);
        this.serverKeystoreResource = requireNonBlank("serverKeystoreResource", serverKeystoreResource);
        Objects.requireNonNull(serverKeystorePassword, "serverKeystorePassword must not be null");
        if (serverKeystorePassword.length == 0) {
            throw new IllegalArgumentException("serverKeystorePassword must not be empty");
        }
        this.serverKeystorePassword = serverKeystorePassword.clone();
        this.lockedBuild = lockedBuild;
        this.devLoopbackMode = devLoopbackMode;
    }

    /**
     * Loads sealed {@code /rogterm-lock.properties} from the classpath if present, or falls back to
     * fail-closed compiled defaults. Always returns a {@code lockedBuild == true} instance with
     * {@code devLoopbackMode == false}.
     */
    public static BuildLockConfig loadDefault() {
        return loadFromClasspathResource(DEFAULT_LOCK_RESOURCE);
    }

    public static BuildLockConfig loadFromClasspathResource(String resourcePath) {
        Objects.requireNonNull(resourcePath, "resourcePath must not be null");
        try (InputStream in = BuildLockConfig.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                return compiledLockedFallback();
            }
            Properties props = new Properties();
            try (InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                props.load(reader);
            }
            return fromLockedProperties(props);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load sealed lock resource: " + resourcePath, e);
        }
    }

    /**
     * Parses a {@link Properties} source into a strictly locked production {@link BuildLockConfig}.
     * Any attempt to specify {@code devLoopbackMode=true} in properties is rejected with a
     * {@link SecurityException}.
     */
    public static BuildLockConfig fromLockedProperties(Properties props) {
        Objects.requireNonNull(props, "props must not be null");
        String attemptedLoopback = props.getProperty("devLoopbackMode", "false").trim();
        if ("true".equalsIgnoreCase(attemptedLoopback)) {
            throw new SecurityException("Sealed lock properties must never enable devLoopbackMode");
        }
        String keystorePassword = requireNonBlank(
                "serverKeystorePassword",
                pickProp(props, "serverKeystorePassword", "SERVER_KEYSTORE_PASSWORD"));
        String ksRes = pickProp(props, "serverKeystoreResource", "SERVER_KEYSTORE_RESOURCE");
        if (ksRes != null && !ksRes.startsWith("/") && !java.nio.file.Files.exists(java.nio.file.Path.of(ksRes))) {
            ksRes = "/" + ksRes;
        }
        return new BuildLockConfig(
                pickProp(props, "installationSaltHex", "INSTALLATION_SALT_HEX"),
                pickProp(props, "rogHardwareLockHash", "ROG_HARDWARE_LOCK_HASH"),
                pickProp(props, "rogHardwareLockMaskHex", "ROG_HARDWARE_LOCK_MASK_HEX"),
                pickProp(props, "allowedPhoneMacHash", "ALLOWED_PHONE_MAC_HASH"),
                pickProp(props, "allowedPhoneDeviceHash", "ALLOWED_PHONE_DEVICE_HASH"),
                pickProp(props, "allowedGoogleIdentityHash", "ALLOWED_GOOGLE_IDENTITY_HASH"),
                pickProp(props, "googleOauthClientId", "GOOGLE_OAUTH_CLIENT_ID"),
                pickProp(props, "pinnedClientSpkiSha256Hex", "CLIENT_SPKI_SHA256_HEX"),
                ksRes,
                keystorePassword.toCharArray(),
                true,
                false);
    }

    private static BuildLockConfig compiledLockedFallback() {
        return new BuildLockConfig(
                COMPILED_DEFAULT_SALT_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_DEFAULT_OAUTH_CLIENT_ID,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_DEFAULT_KEYSTORE_RESOURCE,
                "unsealed-keystore-password".toCharArray(),
                true,
                false);
    }

    public String installationSaltHex() {
        return installationSaltHex;
    }

    public String rogHardwareLockHash() {
        return rogHardwareLockHash;
    }

    public String rogHardwareLockMaskHex() {
        return rogHardwareLockMaskHex;
    }

    public String allowedPhoneMacHash() {
        return allowedPhoneMacHash;
    }

    public String allowedPhoneDeviceHash() {
        return allowedPhoneDeviceHash;
    }

    public String allowedGoogleIdentityHash() {
        return allowedGoogleIdentityHash;
    }

    public String googleOauthClientId() {
        return googleOauthClientId;
    }

    public String pinnedClientSpkiSha256Hex() {
        return pinnedClientSpkiSha256Hex;
    }

    public String serverKeystoreResource() {
        return serverKeystoreResource;
    }

    public char[] serverKeystorePasswordChars() {
        return serverKeystorePassword.clone();
    }

    public boolean lockedBuild() {
        return lockedBuild;
    }

    public boolean devLoopbackMode() {
        return !lockedBuild && devLoopbackMode;
    }

    private static String pickProp(Properties props, String camelKey, String upperKey) {
        String v = props.getProperty(camelKey);
        if (v != null && !v.isBlank()) {
            return v.trim();
        }
        String u = props.getProperty(upperKey);
        return (u != null && !u.isBlank()) ? u.trim() : v;
    }

    private static String requireNonBlank(String fieldName, String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be null or blank");
        }
        return value.trim();
    }

    private static String requireExactHexBytes(String fieldName, String hex, int expectedBytes) {
        return requireHexBytes(fieldName, hex, expectedBytes, expectedBytes);
    }

    private static String requireHexBytes(String fieldName, String hex, int minBytes, int maxBytes) {
        String cleaned = requireNonBlank(fieldName, hex).toLowerCase(Locale.ROOT);
        byte[] decoded = LockHashEngine.fromHex(cleaned);
        if (decoded.length < minBytes || decoded.length > maxBytes) {
            throw new IllegalArgumentException(
                    fieldName + " must decode to [" + minBytes + ".." + maxBytes + "] bytes, got " + decoded.length);
        }
        Arrays.fill(decoded, (byte) 0);
        return cleaned;
    }
}
