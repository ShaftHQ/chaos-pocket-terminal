package io.shafthq.rogterm.server;

import io.shafthq.rogterm.core.LockHashEngine;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;

/**
 * Immutable build-locked security configuration for the workstation terminal daemon.
 *
 * <p>In production builds ({@code lockedBuild == true}), {@code devLoopbackMode} is unconditionally
 * {@code false} and can never be overridden via CLI flags, system properties, environment variables,
 * or properties files. External configuration files and keystores on POSIX hosts are strictly enforced
 * to be regular non-symlink files with zero group/world permission bits ({@code 0600}/{@code 0400},
 * RETRO-CARBON-12).
 */
public final class BuildLockConfig {

    public static final String DEFAULT_LOCK_RESOURCE = "/rogterm-lock.properties";
    public static final String DEFAULT_CERT_KEYSTORE_RESOURCE = "/certs/rog-server-mtls.p12";
    private static final String LEGACY_DEFAULT_KEYSTORE_RESOURCE = "/rogterm-server.p12";

    public static final int DEFAULT_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_ITERATIONS;
    public static final int MIN_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_MIN_ITERATIONS;
    public static final int MAX_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_MAX_ITERATIONS;

    // Fail-closed compiled defaults (256-bit zero-match placeholders until sealed by build lock).
    private static final String COMPILED_DEFAULT_SALT_HEX =
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    private static final String COMPILED_UNSEALED_SENTINEL_HASH_HEX =
            "0000000000000000000000000000000000000000000000000000000000000000";
    private static final String COMPILED_DEFAULT_OAUTH_CLIENT_ID =
            "unsealed-build.apps.googleusercontent.com";
    private static final String COMPILED_DEFAULT_KEYSTORE_RESOURCE =
            DEFAULT_CERT_KEYSTORE_RESOURCE;

    private static final String FULL_256_MASK_HEX =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
    private static final Set<PosixFilePermission> FORBIDDEN_POSIX_PERMS = Set.of(
            PosixFilePermission.GROUP_READ,
            PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.GROUP_EXECUTE,
            PosixFilePermission.OTHERS_READ,
            PosixFilePermission.OTHERS_WRITE,
            PosixFilePermission.OTHERS_EXECUTE);

    private final String installationSaltHex;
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
    private final int pbkdf2Iterations;
    private final String rogNicInterface;
    private final Path serverKeystorePath;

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
        this(
                installationSaltHex,
                rogHardwareLockHash,
                rogHardwareLockMaskHex,
                allowedPhoneMacHash,
                allowedPhoneDeviceHash,
                allowedGoogleIdentityHash,
                googleOauthClientId,
                pinnedClientSpkiSha256Hex,
                serverKeystoreResource,
                serverKeystorePassword,
                lockedBuild,
                devLoopbackMode,
                DEFAULT_PBKDF2_ITERATIONS,
                "",
                null);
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
            boolean devLoopbackMode,
            int pbkdf2Iterations,
            String rogNicInterface,
            Path serverKeystorePath) {
        if (lockedBuild && devLoopbackMode) {
            throw new SecurityException("devLoopbackMode is strictly forbidden when lockedBuild == true");
        }
        if (pbkdf2Iterations < MIN_PBKDF2_ITERATIONS || pbkdf2Iterations > MAX_PBKDF2_ITERATIONS) {
            throw new IllegalArgumentException(
                    "pbkdf2Iterations out of valid range [" + MIN_PBKDF2_ITERATIONS + ".."
                            + MAX_PBKDF2_ITERATIONS + "]: " + pbkdf2Iterations);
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
        this.pbkdf2Iterations = pbkdf2Iterations;
        this.rogNicInterface = sanitizeInterfaceName(rogNicInterface);
        this.serverKeystorePath = (serverKeystorePath == null)
                ? null
                : serverKeystorePath.toAbsolutePath().normalize();
    }

    /**
     * Loads sealed {@code /rogterm-lock.properties} using external-config precedence if present in
     * {@code ~/.config/rog-pocket-term/rogterm-lock.properties} or {@code ROGTERM_CONFIG}, otherwise
     * from classpath {@code /rogterm-lock.properties}, falling back to fail-closed compiled defaults.
     */
    public static BuildLockConfig loadDefault() {
        return loadFromClasspathResource(DEFAULT_LOCK_RESOURCE);
    }

    /**
     * Resolves {@link BuildLockConfig} with strict 4-tier precedence (RETRO-CARBON-12):
     * <ol>
     *   <li>Explicit CLI {@code --config <path>}</li>
     *   <li>{@code ROGTERM_CONFIG} environment variable</li>
     *   <li>{@code $XDG_CONFIG_HOME/rog-pocket-term/rogterm-lock.properties} (or {@code ~/.config/rog-pocket-term/rogterm-lock.properties})</li>
     *   <li>Classpath {@code /rogterm-lock.properties} (or fail-closed compiled fallback)</li>
     * </ol>
     */
    public static BuildLockConfig loadWithPrecedence(Path explicitCliConfig, Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        if (explicitCliConfig != null) {
            return loadFromExternalOwnerOnlyFile(explicitCliConfig);
        }
        String envCfg = safeEnv.get("ROGTERM_CONFIG");
        if (envCfg != null && !envCfg.isBlank()) {
            return loadFromExternalOwnerOnlyFile(Path.of(envCfg.trim()));
        }
        Path xdgCandidate = resolveDefaultExternalConfigPath(safeEnv);
        if (xdgCandidate != null
                && (Files.isSymbolicLink(xdgCandidate) || Files.exists(xdgCandidate, LinkOption.NOFOLLOW_LINKS))) {
            return loadFromExternalOwnerOnlyFile(xdgCandidate);
        }
        return loadFromClasspathResource(DEFAULT_LOCK_RESOURCE);
    }

    public static Path resolveDefaultExternalConfigPath(Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        String xdg = safeEnv.get("XDG_CONFIG_HOME");
        if (xdg != null && !xdg.isBlank()) {
            return Path.of(xdg.trim(), "rog-pocket-term", "rogterm-lock.properties").toAbsolutePath().normalize();
        }
        String home = System.getProperty("user.home", "");
        if (home != null && !home.isBlank()) {
            return Path.of(home, ".config", "rog-pocket-term", "rogterm-lock.properties").toAbsolutePath().normalize();
        }
        return null;
    }

    public static BuildLockConfig loadFromExternalOwnerOnlyFile(Path configFile) {
        Objects.requireNonNull(configFile, "configFile must not be null");
        Path normalized = configFile.toAbsolutePath().normalize();
        verifyStrictOwnerOnlyFile(normalized);
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(normalized, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]));
             InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            props.load(reader);
        } catch (IOException e) {
            throw new SecurityException("Failed to read external lock config: " + normalized.getFileName(), e);
        }
        BuildLockConfig parsed = fromLockedProperties(props);
        if (parsed.serverKeystorePath().isPresent()) {
            verifyStrictOwnerOnlyFile(parsed.serverKeystorePath().get());
        }
        return parsed;
    }

    /**
     * Verifies that {@code path} is a regular file (never a symlink) and, on POSIX filesystems,
     * grants zero {@code GROUP_*} or {@code OTHERS_*} permission bits.
     */
    public static void verifyStrictOwnerOnlyFile(Path path) {
        Objects.requireNonNull(path, "path must not be null");
        String label = (path.getFileName() != null) ? path.getFileName().toString() : "file";
        if (Files.isSymbolicLink(path)) {
            throw new SecurityException("Refusing symbolic link for sensitive file: " + label);
        }
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Sensitive file missing or not a regular file: " + label);
        }
        PosixFileAttributeView posixView =
                Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posixView != null) {
            try {
                Set<PosixFilePermission> perms = posixView.readAttributes().permissions();
                for (PosixFilePermission forbidden : FORBIDDEN_POSIX_PERMS) {
                    if (perms.contains(forbidden)) {
                        throw new SecurityException(
                                "Insecure permissions on " + label
                                        + ": group/world access bits must be 0 (expected 0600 or 0400)");
                    }
                }
            } catch (IOException e) {
                throw new SecurityException("Unable to verify POSIX file permissions on " + label, e);
            }
        }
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
        String attemptedLocked = pickProp(props, "lockedBuild", "LOCKED_PRODUCTION_BUILD");
        if (attemptedLocked != null && "false".equalsIgnoreCase(attemptedLocked.trim())) {
            throw new SecurityException("Sealed lock properties must never disable lockedBuild");
        }
        String keystorePassword = requireNonBlank(
                "serverKeystorePassword",
                pickProp(props, "serverKeystorePassword", "SERVER_KEYSTORE_PASSWORD"));
        String rawKsPath = pickProp(props, "serverKeystorePath", "SERVER_KEYSTORE_PATH");
        Path ksPath = (rawKsPath != null && !rawKsPath.isBlank())
                ? Path.of(rawKsPath.trim()).toAbsolutePath().normalize()
                : null;
        String ksRes = pickProp(props, "serverKeystoreResource", "SERVER_KEYSTORE_RESOURCE");
        if ((ksRes == null || ksRes.isBlank()) && ksPath != null) {
            ksRes = ksPath.toString();
        }
        if (ksRes != null && !ksRes.startsWith("/") && !Files.exists(Path.of(ksRes))) {
            ksRes = "/" + ksRes;
        }
        int iterations = DEFAULT_PBKDF2_ITERATIONS;
        String rawIterations = pickProp(props, "pbkdf2Iterations", "PBKDF2_ITERATIONS");
        if (rawIterations != null && !rawIterations.isBlank()) {
            try {
                iterations = Integer.parseInt(rawIterations.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid integer PBKDF2_ITERATIONS: " + rawIterations, e);
            }
        }
        String nicIface = pickProp(props, "rogNicInterface", "ROG_NIC_INTERFACE");
        String phoneDevHash = pickProp(
                props,
                "allowedPhoneDeviceHash",
                "ALLOWED_PHONE_DEVICE_HASH",
                "EXPECTED_PHONE_SEAL_HASH");
        String googleIdHash = pickProp(
                props,
                "allowedGoogleIdentityHash",
                "ALLOWED_GOOGLE_IDENTITY_HASH",
                "ALLOWED_GOOGLE_EMAIL_HASH");

        return new BuildLockConfig(
                pickProp(props, "installationSaltHex", "INSTALLATION_SALT_HEX"),
                pickProp(props, "rogHardwareLockHash", "ROG_HARDWARE_LOCK_HASH"),
                pickProp(props, "rogHardwareLockMaskHex", "ROG_HARDWARE_LOCK_MASK_HEX"),
                pickProp(props, "allowedPhoneMacHash", "ALLOWED_PHONE_MAC_HASH"),
                phoneDevHash,
                googleIdHash,
                pickProp(props, "googleOauthClientId", "GOOGLE_OAUTH_CLIENT_ID"),
                pickProp(props, "pinnedClientSpkiSha256Hex", "CLIENT_SPKI_SHA256_HEX"),
                ksRes,
                keystorePassword.toCharArray(),
                true,
                false,
                iterations,
                nicIface,
                ksPath);
    }

    private static String resolveCompiledDefaultKeystoreResource() {
        if (BuildLockConfig.class.getResource(DEFAULT_CERT_KEYSTORE_RESOURCE) != null) {
            return DEFAULT_CERT_KEYSTORE_RESOURCE;
        }
        if (BuildLockConfig.class.getResource(LEGACY_DEFAULT_KEYSTORE_RESOURCE) != null) {
            return LEGACY_DEFAULT_KEYSTORE_RESOURCE;
        }
        return COMPILED_DEFAULT_KEYSTORE_RESOURCE;
    }

    private static BuildLockConfig compiledLockedFallback() {
        return new BuildLockConfig(
                COMPILED_DEFAULT_SALT_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                FULL_256_MASK_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                COMPILED_DEFAULT_OAUTH_CLIENT_ID,
                COMPILED_UNSEALED_SENTINEL_HASH_HEX,
                resolveCompiledDefaultKeystoreResource(),
                "unsealed-keystore-password".toCharArray(),
                true,
                false,
                DEFAULT_PBKDF2_ITERATIONS,
                "",
                null);
    }

    public boolean isUnsealedTemplate() {
        return COMPILED_UNSEALED_SENTINEL_HASH_HEX.equals(rogHardwareLockHash)
                || COMPILED_UNSEALED_SENTINEL_HASH_HEX.equals(pinnedClientSpkiSha256Hex)
                || COMPILED_DEFAULT_OAUTH_CLIENT_ID.equals(googleOauthClientId);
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

    public Optional<Path> serverKeystorePath() {
        return Optional.ofNullable(serverKeystorePath);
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

    public int pbkdf2Iterations() {
        return pbkdf2Iterations;
    }

    public String rogNicInterface() {
        return rogNicInterface;
    }

    private static String sanitizeInterfaceName(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > 32) {
            throw new IllegalArgumentException("rogNicInterface exceeds 32 chars");
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c <= 0x20 || c >= 0x7F || c == '/' || c == '\\') {
                throw new IllegalArgumentException("Invalid character in rogNicInterface");
            }
        }
        return trimmed;
    }

    private static String pickProp(Properties props, String... keys) {
        String last = null;
        for (String key : keys) {
            String v = props.getProperty(key);
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
            if (v != null) {
                last = v;
            }
        }
        return last;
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
