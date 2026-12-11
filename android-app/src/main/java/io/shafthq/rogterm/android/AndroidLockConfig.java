package io.shafthq.rogterm.android;

import android.content.Context;
import android.content.res.AssetManager;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Compile-time and sealed-asset security lock configuration for ROG Term Android.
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
        this.defaultInternetEndpoint = defaultInternetEndpoint == null ? "" : defaultInternetEndpoint;
        this.clientKeystoreAsset = clientKeystoreAsset;
        this.clientKeystorePassword = clientKeystorePassword;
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
        int parsedPort = DEFAULT_ROG_PORT;
        String portProp = pick(props, "DEFAULT_ROG_PORT", "ROG_SERVER_PORT", "");
        if (!portProp.isEmpty()) {
            try {
                int candidate = Integer.parseInt(portProp);
                if (candidate >= 1 && candidate <= 65535) {
                    parsedPort = candidate;
                }
            } catch (NumberFormatException ignored) {
            }
        }
        boolean locked = LOCKED_PRODUCTION_BUILD
                || Boolean.parseBoolean(props.getProperty("LOCKED_PRODUCTION_BUILD", "false").trim());

        String clientId = pick(props, "GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_CLIENT_ID", GOOGLE_OAUTH_CLIENT_ID);
        String explicitScheme = props.getProperty("GOOGLE_REDIRECT_SCHEME", "").trim();
        String derivedScheme = !explicitScheme.isEmpty()
                ? explicitScheme
                : deriveGoogleRedirectScheme(clientId, GOOGLE_REDIRECT_SCHEME);

        return new AndroidLockConfig(
                pick(props, "INSTALLATION_SALT_HEX", "INSTALLATION_SALT_HEX", INSTALLATION_SALT_HEX),
                pick(props, "EXPECTED_DEVICE_MODEL_HASH", "EXPECTED_DEVICE_MODEL_HASH", EXPECTED_DEVICE_MODEL_HASH),
                pick(props, "EXPECTED_PHONE_SEAL_HASH", "ALLOWED_PHONE_DEVICE_HASH", EXPECTED_PHONE_SEAL_HASH),
                pick(props, "EXPECTED_ANDROID_ID_HASH", "EXPECTED_ANDROID_ID_HASH", EXPECTED_ANDROID_ID_HASH),
                pick(props, "ALLOWED_GOOGLE_EMAIL_HASH", "ALLOWED_GOOGLE_IDENTITY_HASH", ALLOWED_GOOGLE_EMAIL_HASH),
                clientId,
                derivedScheme,
                pick(props, "PINNED_ROG_SPKI_SHA256_HEX", "SERVER_SPKI_SHA256_HEX", PINNED_ROG_SPKI_SHA256_HEX),
                pick(props, "CLIENT_SPKI_SHA256_HEX", "CLIENT_SPKI_SHA256_HEX", ""),
                pick(props, "EXPECTED_ROG_MAC_PROOF_HASH", "ROG_HARDWARE_LOCK_HASH", EXPECTED_ROG_MAC_PROOF_HASH),
                pick(props, "DEFAULT_ROG_HOST", "ROG_SERVER_HOST", DEFAULT_ROG_HOST),
                parsedPort,
                pick(props, "DEFAULT_INTERNET_ENDPOINT", "ROG_INTERNET_ENDPOINT", DEFAULT_INTERNET_ENDPOINT),
                pick(props, "CLIENT_KEYSTORE_ASSET", "CLIENT_KEYSTORE_ASSET", ASSET_CLIENT_PKCS12_NAME),
                pick(props, "CLIENT_KEYSTORE_PASSWORD", "CLIENT_KEYSTORE_PASSWORD", ""),
                locked);
    }

    public static String deriveGoogleRedirectScheme(String oauthClientId, String fallbackScheme) {
        String suffix = ".apps.googleusercontent.com";
        if (oauthClientId != null && oauthClientId.endsWith(suffix)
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
                LOCKED_PRODUCTION_BUILD);
    }

    private static String pick(Properties props, String primaryKey, String aliasKey, String fallback) {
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

    public String installationSaltHex() { return installationSaltHex; }
    public String expectedDeviceModelHash() { return expectedDeviceModelHash; }
    public String expectedPhoneSealHash() { return expectedPhoneSealHash; }
    public String expectedAndroidIdHash() { return expectedAndroidIdHash; }
    public String allowedGoogleEmailHash() { return allowedGoogleEmailHash; }
    public String googleOauthClientId() { return googleOauthClientId; }
    public String googleRedirectScheme() { return googleRedirectScheme; }
    public String redirectUri() { return googleRedirectScheme + ":/oauth2redirect"; }
    public String pinnedRogSpkiSha256Hex() { return pinnedRogSpkiSha256Hex; }
    public String clientSpkiSha256Hex() { return clientSpkiSha256Hex; }
    public String expectedRogMacProofHash() { return expectedRogMacProofHash; }
    public String defaultRogHost() { return defaultRogHost; }
    public int defaultRogPort() { return defaultRogPort; }
    public String defaultInternetEndpoint() { return defaultInternetEndpoint; }
    public String clientKeystoreAsset() { return clientKeystoreAsset; }
    public String clientKeystorePassword() { return clientKeystorePassword; }
    public boolean lockedProductionBuild() { return lockedProductionBuild; }
}
