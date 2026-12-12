package io.shafthq.rogterm.android;

import android.content.Context;
import android.content.res.AssetManager;
import io.shafthq.rogterm.core.LockHashEngine;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Compile-time and sealed-asset security lock configuration for Chaos Pocket Terminal Android.
 */
public final class AndroidLockConfig {

    public static final String ASSET_PROPERTIES_NAME = "rogterm-lock.properties";
    public static final String ASSET_CLIENT_PKCS12_NAME = "certs/android-client-mtls.p12";

    public static final String INSTALLATION_SALT_HEX =
            "9f4c8e21a7d34b60c5e1827394a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d";
    public static final String EXPECTED_DEVICE_MODEL_HASH = "";
    public static final String EXPECTED_PHONE_SEAL_HASH = "";
    public static final String EXPECTED_ANDROID_ID_HASH = "";
    public static final String ALLOWED_GOOGLE_EMAIL_HASH = "";
    public static final String GOOGLE_OAUTH_CLIENT_ID =
            "chaos-pocket-terminal-client.apps.googleusercontent.com";
    public static final String GOOGLE_REDIRECT_SCHEME = "io.shafthq.rogterm.android";
    public static final String PINNED_ROG_SPKI_SHA256_HEX =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    public static final String EXPECTED_ROG_MAC_PROOF_HASH = "";
    public static final String DEFAULT_ROG_HOST = "192.168.100.10";
    public static final String DEFAULT_INTERNET_ENDPOINT = "";
    public static final int DEFAULT_ROG_PORT = 9443;
    public static final int DEFAULT_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_MIN_ITERATIONS;
    public static final int MIN_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_MIN_ITERATIONS;
    public static final int MAX_PBKDF2_ITERATIONS = LockHashEngine.PBKDF2_MAX_ITERATIONS;
    public static final boolean LOCKED_PRODUCTION_BUILD = false;

    private final String installationSaltHex;
    private final String expectedDeviceModelHash;
    private final String expectedPhoneSealHash;
    private final String expectedAndroidIdHash;
    private final String allowedGoogleEmailHash;
    private final String googleOauthClientId;
    private final String googleRedirectScheme;
    private final String pinnedRogSpkiSha256Hex;
    private final String clientSpkiSha256Hex;
    private final String expectedRogMacProofHash;
    private final String defaultRogHost;
    private final int defaultRogPort;
    private final String defaultInternetEndpoint;
    private final String clientKeystoreAsset;
    private final String clientKeystorePassword;
    private final int pbkdf2Iterations;
    private final boolean lockedProductionBuild;

    private AndroidLockConfig(
            String installationSaltHex,
            String expectedDeviceModelHash,
            String expectedPhoneSealHash,
            String expectedAndroidIdHash,
            String allowedGoogleEmailHash,
            String googleOauthClientId,
            String googleRedirectScheme,
            String pinnedRogSpkiSha256Hex,
            String clientSpkiSha256Hex,
            String expectedRogMacProofHash,
            String defaultRogHost,
            int defaultRogPort,
            String defaultInternetEndpoint,
            String clientKeystoreAsset,
            String clientKeystorePassword,
            int pbkdf2Iterations,
            boolean lockedProductionBuild) {
        this.installationSaltHex = installationSaltHex;
        this.expectedDeviceModelHash = expectedDeviceModelHash;
        this.expectedPhoneSealHash = expectedPhoneSealHash;
        this.expectedAndroidIdHash = expectedAndroidIdHash;
        this.allowedGoogleEmailHash = allowedGoogleEmailHash;
        this.googleOauthClientId = googleOauthClientId;
        this.googleRedirectScheme = googleRedirectScheme;
        this.pinnedRogSpkiSha256Hex = pinnedRogSpkiSha256Hex;
        this.clientSpkiSha256Hex = clientSpkiSha256Hex == null ? "" : clientSpkiSha256Hex;
        this.expectedRogMacProofHash = expectedRogMacProofHash;
        this.defaultRogHost = defaultRogHost;
        this.defaultRogPort = defaultRogPort;
        this.defaultInternetEndpoint =
                defaultInternetEndpoint == null ? "" : defaultInternetEndpoint;
        this.clientKeystoreAsset = clientKeystoreAsset;
        this.clientKeystorePassword = clientKeystorePassword;
        this.pbkdf2Iterations = clampPbkdf2Iterations(pbkdf2Iterations);
        this.lockedProductionBuild = lockedProductionBuild;
    }

    public static AndroidLockConfig load(Context context) {
        if (context == null) {
            return compileTimeDefaults();
        }
        Properties props = new Properties();
        AssetManager assets = context.getAssets();
        if (assets != null) {
            try (InputStream in = assets.open(ASSET_PROPERTIES_NAME)) {
                props.load(in);
            } catch (IOException ignored) {
            }
        }
        return fromProperties(props);
    }

    static AndroidLockConfig fromProperties(Properties props) {
        Properties safeProps = (props != null) ? props : new Properties();
        int parsedPort = DEFAULT_ROG_PORT;
        String portProp = pick(safeProps, "DEFAULT_ROG_PORT", "ROG_SERVER_PORT", "");
        if (!portProp.isEmpty()) {
            try {
                int candidate = Integer.parseInt(portProp);
                if (candidate >= 1 && candidate <= 65535) {
                    parsedPort = candidate;
                }
            } catch (NumberFormatException ignored) {
            }
        }
        int parsedIterations =
                sanitizePbkdf2Iterations(safeProps.getProperty("PBKDF2_ITERATIONS", ""));
        boolean locked =
                LOCKED_PRODUCTION_BUILD
                        || Boolean.parseBoolean(
                                safeProps.getProperty("LOCKED_PRODUCTION_BUILD", "false").trim());

        String clientId =
                pick(
                        safeProps,
                        "GOOGLE_OAUTH_CLIENT_ID",
                        "GOOGLE_OAUTH_CLIENT_ID",
                        GOOGLE_OAUTH_CLIENT_ID);
        String explicitScheme = safeProps.getProperty("GOOGLE_REDIRECT_SCHEME", "").trim();
        String derivedScheme =
                !explicitScheme.isEmpty()
                        ? explicitScheme
                        : deriveGoogleRedirectScheme(clientId, GOOGLE_REDIRECT_SCHEME);

        return new AndroidLockConfig(
                pick(
                        safeProps,
                        "INSTALLATION_SALT_HEX",
                        "INSTALLATION_SALT_HEX",
                        INSTALLATION_SALT_HEX),
                pick(
                        safeProps,
                        "EXPECTED_DEVICE_MODEL_HASH",
                        "EXPECTED_DEVICE_MODEL_HASH",
                        EXPECTED_DEVICE_MODEL_HASH),
                pick(
                        safeProps,
                        "EXPECTED_PHONE_SEAL_HASH",
                        "ALLOWED_PHONE_DEVICE_HASH",
                        EXPECTED_PHONE_SEAL_HASH),
                pick(
                        safeProps,
                        "EXPECTED_ANDROID_ID_HASH",
                        "EXPECTED_ANDROID_ID_HASH",
                        EXPECTED_ANDROID_ID_HASH),
                pick(
                        safeProps,
                        "ALLOWED_GOOGLE_EMAIL_HASH",
                        "ALLOWED_GOOGLE_IDENTITY_HASH",
                        ALLOWED_GOOGLE_EMAIL_HASH),
                clientId,
                derivedScheme,
                pick(
                        safeProps,
                        "PINNED_ROG_SPKI_SHA256_HEX",
                        "SERVER_SPKI_SHA256_HEX",
                        PINNED_ROG_SPKI_SHA256_HEX),
                pick(safeProps, "CLIENT_SPKI_SHA256_HEX", "CLIENT_SPKI_SHA256_HEX", ""),
                pick(
                        safeProps,
                        "EXPECTED_ROG_MAC_PROOF_HASH",
                        "ROG_HARDWARE_LOCK_HASH",
                        EXPECTED_ROG_MAC_PROOF_HASH),
                pick(safeProps, "DEFAULT_ROG_HOST", "ROG_SERVER_HOST", DEFAULT_ROG_HOST),
                parsedPort,
                pick(
                        safeProps,
                        "DEFAULT_INTERNET_ENDPOINT",
                        "ROG_INTERNET_ENDPOINT",
                        DEFAULT_INTERNET_ENDPOINT),
                pick(
                        safeProps,
                        "CLIENT_KEYSTORE_ASSET",
                        "CLIENT_KEYSTORE_ASSET",
                        ASSET_CLIENT_PKCS12_NAME),
                pick(safeProps, "CLIENT_KEYSTORE_PASSWORD", "CLIENT_KEYSTORE_PASSWORD", ""),
                parsedIterations,
                locked);
    }

    public static int sanitizePbkdf2Iterations(String rawValue) {
        if (rawValue == null || rawValue.trim().isEmpty()) {
            return DEFAULT_PBKDF2_ITERATIONS;
        }
        try {
            long parsed = Long.parseLong(rawValue.trim());
            if (parsed < MIN_PBKDF2_ITERATIONS) {
                return MIN_PBKDF2_ITERATIONS;
            }
            if (parsed > MAX_PBKDF2_ITERATIONS) {
                return MAX_PBKDF2_ITERATIONS;
            }
            return (int) parsed;
        } catch (NumberFormatException ignored) {
            return DEFAULT_PBKDF2_ITERATIONS;
        }
    }

    public static int clampPbkdf2Iterations(int iterations) {
        return Math.max(MIN_PBKDF2_ITERATIONS, Math.min(MAX_PBKDF2_ITERATIONS, iterations));
    }

    public static String deriveGoogleRedirectScheme(String oauthClientId, String fallbackScheme) {
        String suffix = ".apps.googleusercontent.com";
        if (oauthClientId != null
                && oauthClientId.endsWith(suffix)
                && !oauthClientId.startsWith("rogterm-")
                && !oauthClientId.startsWith("unsealed-")
                && !oauthClientId.startsWith("chaos-pocket-terminal-")) {
            String prefix = oauthClientId.substring(0, oauthClientId.length() - suffix.length());
            if (!prefix.isEmpty()) {
                return "com.googleusercontent.apps." + prefix;
            }
        }
        return fallbackScheme;
    }

    public static AndroidLockConfig compileTimeDefaults() {
        return new AndroidLockConfig(
                INSTALLATION_SALT_HEX,
                EXPECTED_DEVICE_MODEL_HASH,
                EXPECTED_PHONE_SEAL_HASH,
                EXPECTED_ANDROID_ID_HASH,
                ALLOWED_GOOGLE_EMAIL_HASH,
                GOOGLE_OAUTH_CLIENT_ID,
                GOOGLE_REDIRECT_SCHEME,
                PINNED_ROG_SPKI_SHA256_HEX,
                "",
                EXPECTED_ROG_MAC_PROOF_HASH,
                DEFAULT_ROG_HOST,
                DEFAULT_ROG_PORT,
                DEFAULT_INTERNET_ENDPOINT,
                ASSET_CLIENT_PKCS12_NAME,
                "",
                DEFAULT_PBKDF2_ITERATIONS,
                LOCKED_PRODUCTION_BUILD);
    }

    private static String pick(
            Properties props, String primaryKey, String aliasKey, String fallback) {
        String val = props.getProperty(primaryKey);
        if (val != null && !val.trim().isEmpty()) {
            return val.trim();
        }
        String alt = props.getProperty(aliasKey);
        if (alt != null && !alt.trim().isEmpty()) {
            return alt.trim();
        }
        return fallback;
    }

    public String installationSaltHex() {
        return installationSaltHex;
    }

    public String expectedDeviceModelHash() {
        return expectedDeviceModelHash;
    }

    public String expectedPhoneSealHash() {
        return expectedPhoneSealHash;
    }

    public String expectedAndroidIdHash() {
        return expectedAndroidIdHash;
    }

    public String allowedGoogleEmailHash() {
        return allowedGoogleEmailHash;
    }

    public String googleOauthClientId() {
        return googleOauthClientId;
    }

    public String googleRedirectScheme() {
        return googleRedirectScheme;
    }

    public String redirectUri() {
        return googleRedirectScheme + ":/oauth2redirect";
    }

    public String pinnedRogSpkiSha256Hex() {
        return pinnedRogSpkiSha256Hex;
    }

    public String clientSpkiSha256Hex() {
        return clientSpkiSha256Hex;
    }

    public String expectedRogMacProofHash() {
        return expectedRogMacProofHash;
    }

    public String defaultRogHost() {
        return defaultRogHost;
    }

    public int defaultRogPort() {
        return defaultRogPort;
    }

    public String defaultInternetEndpoint() {
        return defaultInternetEndpoint;
    }

    public String clientKeystoreAsset() {
        return clientKeystoreAsset;
    }

    public String clientKeystorePassword() {
        return clientKeystorePassword;
    }

    public int pbkdf2Iterations() {
        return pbkdf2Iterations;
    }

    public boolean lockedProductionBuild() {
        return lockedProductionBuild;
    }
}
