package io.shafthq.rogterm.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * Zero-CA-trust TLS 1.3 mutual-TLS factory with leaf SubjectPublicKeyInfo (SPKI) SHA-256 pinning,
 * fail-closed mTLS {@link KeyManager} validation, FD-leak-free socket connect cleanup,
 * and AEAD cipher-suite socket hardening for server JVM and Android API 29-35 (RETRO-CARBON-04).
 */
public final class PinnedMtlsFactory {

    public static final String TLS_PROTOCOL = "TLSv1.3";

    private static final List<String> ALLOWED_AEAD_CIPHER_SUITES = Collections.unmodifiableList(Arrays.asList(
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256"
    ));

    private PinnedMtlsFactory() {
    }

    public static String computeSpkiSha256Hex(X509Certificate cert) {
        if (cert == null) {
            throw new IllegalArgumentException("X509Certificate must not be null");
        }
        PublicKey publicKey = cert.getPublicKey();
        if (publicKey == null) {
            throw new IllegalArgumentException("Certificate public key must not be null");
        }
        byte[] spkiEncoded = publicKey.getEncoded();
        if (spkiEncoded == null || spkiEncoded.length == 0) {
            throw new IllegalArgumentException("Certificate public key SPKI encoding is unavailable");
        }
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return LockHashEngine.encodeHexLower(sha256.digest(spkiEncoded));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 MessageDigest unavailable", ex);
        }
    }

    public static String spkiSha256Hex(X509Certificate cert) {
        return computeSpkiSha256Hex(cert);
    }

    public static boolean verifySpkiPinConstantTime(X509Certificate cert, String expectedSpkiSha256Hex) {
        if (cert == null || expectedSpkiSha256Hex == null) {
            return false;
        }
        try {
            String actual = computeSpkiSha256Hex(cert);
            return LockHashEngine.constantTimeEqualsHex(actual, expectedSpkiSha256Hex);
        } catch (RuntimeException ex) {
            return false;
        }
    }

    public static SSLContext createPinnedSslContext(
            KeyManager[] keyManagers,
            String expectedPeerSpkiSha256Hex
    ) throws GeneralSecurityException {
        if (keyManagers == null || keyManagers.length == 0) {
            throw new GeneralSecurityException("mTLS KeyManager[] must not be null or empty");
        }
        for (KeyManager km : keyManagers) {
            if (km == null) {
                throw new GeneralSecurityException("mTLS KeyManager[] must not contain null entries");
            }
        }
        if (expectedPeerSpkiSha256Hex == null) {
            throw new GeneralSecurityException("expectedPeerSpkiSha256Hex must not be null");
        }
        final byte[] expectedPinBytes;
        try {
            expectedPinBytes = LockHashEngine.decodeHex(expectedPeerSpkiSha256Hex.trim());
        } catch (IllegalArgumentException ex) {
            throw new GeneralSecurityException("Invalid SPKI SHA-256 hex pin", ex);
        }
        if (expectedPinBytes.length != 32) {
            throw new GeneralSecurityException(
                    "expectedPeerSpkiSha256Hex must decode to 32 bytes (64 hex chars), got " + expectedPinBytes.length);
        }
        TrustManager pinnedTrustManager = new SpkiPinnedTrustManager(expectedPinBytes);
        SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL);
        sslContext.init(keyManagers, new TrustManager[]{pinnedTrustManager}, new SecureRandom());
        return sslContext;
    }

    public static SSLContext createPinnedSslContext(
            KeyStore identityKeyStore,
            char[] keyPassword,
            String expectedPeerSpkiSha256Hex
    ) {
        if (identityKeyStore == null) {
            throw new IllegalArgumentException("identityKeyStore must not be null");
        }
        if (keyPassword == null) {
            throw new IllegalArgumentException("keyPassword must not be null");
        }
        if (expectedPeerSpkiSha256Hex == null) {
            throw new IllegalArgumentException("expectedPeerSpkiSha256Hex must not be null");
        }
        final byte[] expectedPinBytes = LockHashEngine.decodeHex(expectedPeerSpkiSha256Hex.trim());
        if (expectedPinBytes.length != 32) {
            throw new IllegalArgumentException(
                    "expectedPeerSpkiSha256Hex must decode to 32 bytes (64 hex chars), got " + expectedPinBytes.length
            );
        }
        try {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(identityKeyStore, keyPassword);
            KeyManager[] kms = kmf.getKeyManagers();
            if (kms == null || kms.length == 0) {
                throw new GeneralSecurityException("mTLS KeyManager[] must not be null or empty");
            }
            TrustManager pinnedTrustManager = new SpkiPinnedTrustManager(expectedPinBytes);
            SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL);
            sslContext.init(kms, new TrustManager[]{pinnedTrustManager}, new SecureRandom());
            return sslContext;
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to initialize pinned TLSv1.3 SSLContext", ex);
        }
    }

    public static SSLContext createPinnedSslContext(
            InputStream clientPkcs12Stream,
            char[] keystorePassword,
            String pinnedServerSpkiSha256Hex
    ) throws GeneralSecurityException, IOException {
        if (clientPkcs12Stream == null) {
            throw new GeneralSecurityException("clientPkcs12Stream must not be null for mTLS identity");
        }
        KeyStore clientStore = KeyStore.getInstance("PKCS12");
        clientStore.load(clientPkcs12Stream, keystorePassword);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(clientStore, keystorePassword);
        return createPinnedSslContext(kmf.getKeyManagers(), pinnedServerSpkiSha256Hex);
    }

    public static SSLContext createServerSslContext(
            KeyStore serverKeyStore,
            char[] keyPassword,
            String pinnedClientSpkiSha256Hex
    ) throws GeneralSecurityException {
        try {
            return createPinnedSslContext(serverKeyStore, keyPassword, pinnedClientSpkiSha256Hex);
        } catch (IllegalStateException ex) {
            if (ex.getCause() instanceof GeneralSecurityException gse) {
                throw gse;
            }
            throw ex;
        }
    }

    public static SSLContext createClientSslContext(
            KeyStore clientKeyStore,
            char[] keyPassword,
            String pinnedServerSpkiSha256Hex
    ) throws GeneralSecurityException {
        return createServerSslContext(clientKeyStore, keyPassword, pinnedServerSpkiSha256Hex);
    }

    public static SSLServerSocket createPinnedServerSocket(
            SSLContext sslContext,
            int port,
            int backlog,
            InetAddress bindAddress
    ) throws IOException {
        SSLServerSocket serverSocket = (SSLServerSocket) sslContext.getServerSocketFactory()
                .createServerSocket(port, backlog, bindAddress);
        hardenServerSocket(serverSocket);
        return serverSocket;
    }

    public static SSLSocket connectPinnedTls13Socket(
            SSLContext sslContext,
            String host,
            int port,
            int connectTimeoutMs,
            int readTimeoutMs
    ) throws IOException {
        if (sslContext == null) {
            throw new IllegalArgumentException("sslContext must not be null");
        }
        Socket raw = new Socket();
        SSLSocket sslSocket = null;
        try {
            raw.setTcpNoDelay(true);
            raw.setKeepAlive(true);
            raw.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            sslSocket = (SSLSocket) sslContext.getSocketFactory().createSocket(raw, host, port, true);
            hardenClientSocket(sslSocket);
            int handshakeTimeout = readTimeoutMs > 0 ? readTimeoutMs : Math.max(connectTimeoutMs, 10_000);
            sslSocket.setSoTimeout(handshakeTimeout);
            sslSocket.startHandshake();
            sslSocket.setKeepAlive(true);
            sslSocket.setSoTimeout(Math.max(0, readTimeoutMs));
            return sslSocket;
        } catch (Throwable t) {
            if (sslSocket != null) {
                try {
                    sslSocket.close();
                } catch (Throwable closeEx) {
                    t.addSuppressed(closeEx);
                }
            }
            try {
                if (!raw.isClosed()) {
                    raw.close();
                }
            } catch (Throwable closeEx) {
                t.addSuppressed(closeEx);
            }
            if (t instanceof IOException ioEx) {
                throw ioEx;
            }
            if (t instanceof RuntimeException rtEx) {
                throw rtEx;
            }
            if (t instanceof Error err) {
                throw err;
            }
            throw new IOException("Pinned TLS 1.3 mTLS connection failed", t);
        }
    }

    public static void hardenServerSocket(SSLServerSocket serverSocket) {
        if (serverSocket == null) {
            throw new IllegalArgumentException("serverSocket must not be null");
        }
        requireProtocolSupported(serverSocket.getSupportedProtocols());
        serverSocket.setEnabledProtocols(new String[]{TLS_PROTOCOL});
        serverSocket.setEnabledCipherSuites(selectAeadCipherSuites(serverSocket.getSupportedCipherSuites()));
        serverSocket.setNeedClientAuth(true);
    }

    public static void hardenClientSocket(SSLSocket clientSocket) {
        if (clientSocket == null) {
            throw new IllegalArgumentException("clientSocket must not be null");
        }
        requireProtocolSupported(clientSocket.getSupportedProtocols());
        clientSocket.setEnabledProtocols(new String[]{TLS_PROTOCOL});
        clientSocket.setEnabledCipherSuites(selectAeadCipherSuites(clientSocket.getSupportedCipherSuites()));
        try {
            clientSocket.setTcpNoDelay(true);
            clientSocket.setKeepAlive(true);
        } catch (SocketException ignored) {
            // Unconnected or synthetic socket implementations may reject pre-connect option calls.
        }
    }

    private static void requireProtocolSupported(String[] supportedProtocols) {
        if (supportedProtocols != null) {
            for (String proto : supportedProtocols) {
                if (TLS_PROTOCOL.equals(proto)) {
                    return;
                }
            }
        }
        throw new IllegalStateException(TLS_PROTOCOL + " is not supported by this SSL socket implementation");
    }

    private static String[] selectAeadCipherSuites(String[] supportedCipherSuites) {
        Set<String> supported = new HashSet<>();
        if (supportedCipherSuites != null) {
            supported.addAll(Arrays.asList(supportedCipherSuites));
        }
        List<String> selected = new ArrayList<>(ALLOWED_AEAD_CIPHER_SUITES.size());
        for (String candidate : ALLOWED_AEAD_CIPHER_SUITES) {
            if (supported.contains(candidate)) {
                selected.add(candidate);
            }
        }
        if (selected.isEmpty()) {
            throw new IllegalStateException(
                    "No required TLS 1.3 AEAD cipher suites supported; available=" + Arrays.toString(supportedCipherSuites)
            );
        }
        return selected.toArray(new String[0]);
    }

    static final class SpkiPinnedTrustManager extends X509ExtendedTrustManager {
        private final byte[] expectedSpkiSha256;

        SpkiPinnedTrustManager(byte[] expectedSpkiSha256) {
            this.expectedSpkiSha256 = expectedSpkiSha256.clone();
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            verifyPinnedChain(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            verifyPinnedChain(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            verifyPinnedChain(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            verifyPinnedChain(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            verifyPinnedChain(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            verifyPinnedChain(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }

        private void verifyPinnedChain(X509Certificate[] chain, String authType) throws CertificateException {
            if (chain == null || chain.length == 0 || chain[0] == null) {
                throw new CertificateException("Peer certificate chain must be non-empty");
            }
            if (authType == null || authType.isEmpty()) {
                throw new CertificateException("TLS authType must be non-empty");
            }
            X509Certificate leaf = chain[0];
            leaf.checkValidity();
            final String actualHex;
            try {
                actualHex = computeSpkiSha256Hex(leaf);
            } catch (RuntimeException ex) {
                throw new CertificateException("Failed to compute peer leaf SPKI SHA-256", ex);
            }
            byte[] actualBytes = LockHashEngine.decodeHex(actualHex);
            if (!MessageDigest.isEqual(actualBytes, expectedSpkiSha256)) {
                throw new CertificateException("Peer leaf SPKI SHA-256 does not match pinned fingerprint");
            }
        }
    }
}
