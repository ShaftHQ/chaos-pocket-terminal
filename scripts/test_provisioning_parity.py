#!/usr/bin/env python3
"""
test_provisioning_parity.py — Automated Cryptographic Parity & mTLS Integration Test Suite.

Verifies:
  1. MAC normalization, Android 02:00:00:00:00:00 placeholder rejection, LAA/mobile vendor OUI classification,
     and Linux `/proc/net/arp` + `ip neigh show` neighbor parsing.
  2. Strict zero-raw-PII guarantee in `rog_phone_fingerprint.py` output bundle.
  3. 100% byte-for-byte parity between Python `pbkdf2_hmac('sha256', ..., 210_000)` and
     Java `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")` across all 4 lock hashes.
  4. End-to-end pipeline `rog_phone_fingerprint.py` -> `provision_and_lock.py --skip-build`.
  5. 100% byte-for-byte parity between Python/OpenSSL SPKI SHA-256 extraction and Java
     `MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded())`.
  6. Live loopback TLSv1.3 mutual-authenticated socket handshake using the generated
     ECDSA P-256 PKCS#12 keystores + SPKI pinning, plus deterministic rejection of an
     unpinned rogue ECDSA P-256 client certificate.
  7. Exact parity between APK signing keystore SHA-1 / SHA-256 fingerprints and `keytool -list -v`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import provision_and_lock as pal  # noqa: E402
import rog_phone_fingerprint as rpf  # noqa: E402


JAVA_PARITY_AND_MTLS_HARNESS = r"""
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

public class JavaCryptoAndMtlsVerifier {

    static byte[] hexToBytes(String hex) {
        if (hex.length() % 2 != 0) throw new IllegalArgumentException("Odd hex length");
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    static String pbkdf2Hex(String saltHex, String payload, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(payload.toCharArray(), hexToBytes(saltHex), iterations, 256);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return bytesToHex(skf.generateSecret(spec).getEncoded());
        } finally {
            spec.clearPassword();
        }
    }

    static final class LeafSpkiPinningTrustManager extends X509ExtendedTrustManager {
        private final byte[] expectedSpkiSha256;

        LeafSpkiPinningTrustManager(String expectedSpkiHex) {
            this.expectedSpkiSha256 = hexToBytes(expectedSpkiHex);
        }

        private void verifyChain(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length != 1) {
                throw new CertificateException("Expected exact 1-certificate ephemeral-CA-free leaf chain");
            }
            X509Certificate leaf = chain[0];
            leaf.checkValidity();
            if (leaf.getBasicConstraints() != -1) {
                throw new CertificateException("Rejected certificate with CA BasicConstraints != -1");
            }
            try {
                byte[] actualDigest = MessageDigest.getInstance("SHA-256")
                        .digest(leaf.getPublicKey().getEncoded());
                if (!MessageDigest.isEqual(actualDigest, expectedSpkiSha256)) {
                    throw new CertificateException("SPKI SHA-256 pin mismatch!");
                }
            } catch (CertificateException ce) {
                throw ce;
            } catch (Exception e) {
                throw new CertificateException("SPKI hash computation error", e);
            }
        }

        @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { verifyChain(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { verifyChain(c); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { verifyChain(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { verifyChain(c); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { verifyChain(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { verifyChain(c); }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }

    static SSLContext buildMtlsContext(KeyStore identityKs, char[] password, String expectedPeerSpkiHex) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(identityKs, password);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), new TrustManager[]{new LeafSpkiPinningTrustManager(expectedPeerSpkiHex)}, new SecureRandom());
        return ctx;
    }

    public static void main(String[] args) throws Exception {
        String serverPropsPath = args[0];
        String serverP12Path = args[1];
        String androidPropsPath = args[2];
        String clientP12Path = args[3];
        String rogueP12Path = args[4];
        String roguePass = args[5];
        String rawRogPayload = args[6];
        String rawPhoneMac = args[7];
        String rawPhoneSeal = args[8];
        String rawGooglePayload = args[9];

        Properties sProps = new Properties();
        try (FileInputStream fis = new FileInputStream(serverPropsPath)) { sProps.load(fis); }
        Properties cProps = new Properties();
        try (FileInputStream fis = new FileInputStream(androidPropsPath)) { cProps.load(fis); }

        String salt = sProps.getProperty("INSTALLATION_SALT_HEX");
        int iters = Integer.parseInt(sProps.getProperty("PBKDF2_ITERATIONS"));

        String jRogHash = pbkdf2Hex(salt, rawRogPayload, iters);
        String jMacHash = pbkdf2Hex(salt, rawPhoneMac, iters);
        String jDevHash = pbkdf2Hex(salt, rawPhoneSeal, iters);
        String jGidHash = pbkdf2Hex(salt, rawGooglePayload, iters);

        if (!MessageDigest.isEqual(hexToBytes(jRogHash), hexToBytes(sProps.getProperty("ROG_HARDWARE_LOCK_HASH"))))
            throw new AssertionError("ROG_HARDWARE_LOCK_HASH mismatch");
        if (!MessageDigest.isEqual(hexToBytes(jMacHash), hexToBytes(sProps.getProperty("ALLOWED_PHONE_MAC_HASH"))))
            throw new AssertionError("ALLOWED_PHONE_MAC_HASH mismatch");
        if (!MessageDigest.isEqual(hexToBytes(jDevHash), hexToBytes(sProps.getProperty("ALLOWED_PHONE_DEVICE_HASH"))))
            throw new AssertionError("ALLOWED_PHONE_DEVICE_HASH mismatch");
        if (!MessageDigest.isEqual(hexToBytes(jGidHash), hexToBytes(sProps.getProperty("ALLOWED_GOOGLE_IDENTITY_HASH"))))
            throw new AssertionError("ALLOWED_GOOGLE_IDENTITY_HASH mismatch");

        char[] sPass = sProps.getProperty("SERVER_KEYSTORE_PASSWORD").toCharArray();
        KeyStore serverKs = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(serverP12Path)) { serverKs.load(fis, sPass); }
        Certificate sCert = serverKs.getCertificate(sProps.getProperty("SERVER_KEY_ALIAS"));
        String javaServerSpki = bytesToHex(MessageDigest.getInstance("SHA-256").digest(sCert.getPublicKey().getEncoded()));

        char[] cPass = cProps.getProperty("CLIENT_KEYSTORE_PASSWORD").toCharArray();
        KeyStore clientKs = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(clientP12Path)) { clientKs.load(fis, cPass); }
        Certificate cCert = clientKs.getCertificate(cProps.getProperty("CLIENT_KEY_ALIAS"));
        String javaClientSpki = bytesToHex(MessageDigest.getInstance("SHA-256").digest(cCert.getPublicKey().getEncoded()));

        if (!javaServerSpki.equals(sProps.getProperty("SERVER_SPKI_SHA256_HEX"))
                || !javaServerSpki.equals(cProps.getProperty("SERVER_SPKI_SHA256_HEX"))) {
            throw new AssertionError("SERVER_SPKI_SHA256_HEX mismatch: " + javaServerSpki);
        }
        if (!javaClientSpki.equals(sProps.getProperty("CLIENT_SPKI_SHA256_HEX"))
                || !javaClientSpki.equals(cProps.getProperty("CLIENT_SPKI_SHA256_HEX"))) {
            throw new AssertionError("CLIENT_SPKI_SHA256_HEX mismatch: " + javaClientSpki);
        }

        SSLContext serverCtx = buildMtlsContext(serverKs, sPass, javaClientSpki);
        SSLContext validClientCtx = buildMtlsContext(clientKs, cPass, javaServerSpki);

        KeyStore rogueKs = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(rogueP12Path)) { rogueKs.load(fis, roguePass.toCharArray()); }
        SSLContext rogueClientCtx = buildMtlsContext(rogueKs, roguePass.toCharArray(), javaServerSpki);

        try (SSLServerSocket serverSock = (SSLServerSocket) serverCtx.getServerSocketFactory()
                .createServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            serverSock.setEnabledProtocols(new String[]{"TLSv1.3"});
            serverSock.setNeedClientAuth(true);
            int port = serverSock.getLocalPort();

            AtomicReference<Throwable> serverErr = new AtomicReference<>();
            CountDownLatch readyLatch = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                readyLatch.countDown();
                try (SSLSocket accepted = (SSLSocket) serverSock.accept()) {
                    DataInputStream in = new DataInputStream(accepted.getInputStream());
                    DataOutputStream out = new DataOutputStream(accepted.getOutputStream());
                    String ping = in.readUTF();
                    if (!"QUANTUM_PING".equals(ping)) {
                        throw new AssertionError("Unexpected payload: " + ping);
                    }
                    out.writeUTF("QUANTUM_PONG_TLS13");
                    out.flush();
                } catch (Throwable t) {
                    serverErr.set(t);
                    return;
                }

                try (SSLSocket rogueAccepted = (SSLSocket) serverSock.accept()) {
                    rogueAccepted.startHandshake();
                    rogueAccepted.getInputStream().read();
                    serverErr.set(new AssertionError("Rogue unpinned client should have failed mTLS handshake!"));
                } catch (SSLHandshakeException expected) {
                    // Expected
                } catch (Throwable ignored) {
                }
            });
            serverThread.start();
            readyLatch.await(5, TimeUnit.SECONDS);

            try (SSLSocket clientSock = (SSLSocket) validClientCtx.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), port)) {
                clientSock.setEnabledProtocols(new String[]{"TLSv1.3"});
                clientSock.startHandshake();
                DataOutputStream out = new DataOutputStream(clientSock.getOutputStream());
                DataInputStream in = new DataInputStream(clientSock.getInputStream());
                out.writeUTF("QUANTUM_PING");
                out.flush();
                String reply = in.readUTF();
                if (!"QUANTUM_PONG_TLS13".equals(reply)) {
                    throw new AssertionError("Unexpected server reply: " + reply);
                }
            }

            boolean rogueRejected = false;
            try (SSLSocket rogueSock = (SSLSocket) rogueClientCtx.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), port)) {
                rogueSock.setEnabledProtocols(new String[]{"TLSv1.3"});
                rogueSock.startHandshake();
                rogueSock.getOutputStream().write(1);
                rogueSock.getInputStream().read();
            } catch (Exception expected) {
                rogueRejected = true;
            }

            serverThread.join(5000);
            if (serverErr.get() != null) {
                throw new RuntimeException("Server thread error", serverErr.get());
            }
            if (!rogueRejected) {
                throw new AssertionError("Rogue client was not rejected!");
            }
        }

        System.out.println("JAVA_PBKDF2_AND_MTLS13_SPKI_PARITY_OK");
    }
}
"""


class ProvisioningParityTests(unittest.TestCase):
    def test_mac_normalization_and_arp_neighbor_discovery(self) -> None:
        self.assertEqual(rpf.normalize_mac("24-FC-E5-0A-1B-2C"), "24:fc:e5:0a:1b:2c")
        self.assertEqual(rpf.normalize_mac("24fc.e50a.1b2c"), "24:fc:e5:0a:1b:2c")

        with self.assertRaisesRegex(ValueError, "02:00:00:00:00:00"):
            rpf.normalize_mac("02:00:00:00:00:00")

        for bad_mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb"):
            with self.assertRaises(ValueError):
                rpf.normalize_mac(bad_mac)

        self.assertFalse(rpf.is_locally_administered_mac("24:fc:e5:11:22:33"))
        hint_mobile, score_mobile = rpf.classify_neighbor_mac("24:fc:e5:11:22:33")
        self.assertIn("Mobile Vendor OUI", hint_mobile)
        self.assertEqual(score_mobile, 100)

        self.assertTrue(rpf.is_locally_administered_mac("da:a1:19:44:55:66"))
        hint_laa, score_laa = rpf.classify_neighbor_mac("da:a1:19:44:55:66")
        self.assertIn("Randomized", hint_laa)
        self.assertEqual(score_laa, 80)

        sample_proc_arp = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         00:11:22:33:44:55     *        wlp4s0\n"
            "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlp4s0\n"
            "192.168.1.55     0x1         0x2         24:fc:e5:aa:bb:cc     *        wlp4s0\n"
        )
        sample_ip_neigh = (
            "192.168.1.55 dev wlp4s0 lladdr 24:fc:e5:aa:bb:cc REACHABLE\n"
            "192.168.1.77 dev wlp4s0 lladdr da:11:22:33:44:55 STALE\n"
            "192.168.1.105 dev wlp4s0 FAILED\n"
        )
        merged = rpf.parse_linux_arp_and_neigh(
            rog_iface="wlp4s0",
            proc_arp_text=sample_proc_arp,
            ip_neigh_text=sample_ip_neigh,
        )
        self.assertEqual(merged["192.168.1.55"], ("24:fc:e5:aa:bb:cc", "wlp4s0", "REACHABLE"))
        self.assertEqual(merged["192.168.1.77"], ("da:11:22:33:44:55", "wlp4s0", "STALE"))
        self.assertNotIn("192.168.1.99", merged)
        self.assertNotIn("192.168.1.105", merged)

    def test_end_to_end_cli_redaction_java_parity_and_mtls13_handshake(self) -> None:
        javac_bin = shutil.which("javac")
        java_bin = shutil.which("java")
        keytool_bin = shutil.which("keytool")
        self.assertIsNotNone(javac_bin, "javac must be available for Java parity verification")
        self.assertIsNotNone(java_bin, "java must be available for Java parity verification")
        self.assertIsNotNone(keytool_bin, "keytool must be available for PKCS#12 fingerprint verification")

        raw_rog_mac = "a8:5e:45:aa:bb:cc"
        raw_machine_id = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
        raw_product_name = "Workstation Pro 14 WS403"
        raw_board_name = "WS403"
        raw_phone_mac = "24:fc:e5:77:88:99"
        raw_phone_seal = "android-strongbox-seal-99887766"
        raw_google_sub = "100000000000000000000"
        raw_google_email = "Owner@example.com"
        oauth_client_id = "987654321098-abcdef1234567890.apps.googleusercontent.com"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle_file = tmp / "lock-bundle.json"

            fp_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rog_phone_fingerprint.py"),
                    "--rog-iface",
                    "wlp4s0",
                    "--rog-ip",
                    "192.168.1.42",
                    "--rog-mac",
                    raw_rog_mac.upper(),
                    "--machine-id",
                    raw_machine_id.upper(),
                    "--product-name",
                    raw_product_name,
                    "--board-name",
                    raw_board_name,
                    "--phone-mac",
                    raw_phone_mac.upper().replace(":", "-"),
                    "--phone-seal",
                    raw_phone_seal,
                    "--google-sub",
                    raw_google_sub,
                    "--google-email",
                    raw_google_email,
                    "--oauth-client-id",
                    oauth_client_id,
                    "--json-out",
                    str(bundle_file),
                    "--non-interactive",
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            stdout_bundle = fp_proc.stdout
            self.assertIn(rpf.BUNDLE_BEGIN_MARKER, stdout_bundle)
            self.assertIn(rpf.BUNDLE_END_MARKER, stdout_bundle)

            forbidden_raw_secrets = [
                raw_rog_mac,
                raw_rog_mac.upper(),
                raw_machine_id,
                raw_machine_id.upper(),
                raw_phone_mac,
                raw_phone_mac.upper(),
                raw_phone_seal,
                raw_google_sub,
                raw_google_email,
                raw_google_email.lower(),
            ]
            file_bundle_text = bundle_file.read_text(encoding="utf-8")
            for secret in forbidden_raw_secrets:
                self.assertNotIn(secret, stdout_bundle, f"Raw secret {secret!r} leaked to stdout!")
                self.assertNotIn(secret, file_bundle_text, f"Raw secret {secret!r} leaked to bundle file!")

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(bundle_file).st_mode), 0o600)

            fake_repo = tmp / "rog-pocket-term"
            prov_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "provision_and_lock.py"),
                    "--bundle",
                    "-",
                    "--project-root",
                    str(fake_repo),
                    "--skip-build",
                ],
                input=stdout_bundle,
                capture_output=True,
                text=True,
                check=True,
            )

            prov_out = prov_proc.stdout
            self.assertIn("GOOGLE CLOUD CONSOLE -> CREATE ANDROID OAUTH CLIENT ID", prov_out)
            self.assertIn("io.shafthq.rogterm.android", prov_out)

            server_props_path = fake_repo / "rog-server" / "src" / "main" / "resources" / "rogterm-lock.properties"
            server_p12_path = fake_repo / "rog-server" / "src" / "main" / "resources" / "certs" / "rog-server-mtls.p12"
            android_props_path = fake_repo / "android-app" / "src" / "main" / "assets" / "rogterm-lock.properties"
            client_p12_path = fake_repo / "android-app" / "src" / "main" / "assets" / "certs" / "android-client-mtls.p12"

            for artifact in (server_props_path, server_p12_path, android_props_path, client_p12_path):
                self.assertTrue(artifact.is_file(), f"Missing provisioned artifact: {artifact}")
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(artifact).st_mode), 0o600)

            # Verify Android 10/11 (API 29-30) compatibility: android-client-mtls.p12 must not use PBES2 (OID 1.2.840.113549.1.5.13)
            pbes2_oid_der = bytes.fromhex("06092a864886f70d01050d")
            self.assertNotIn(
                pbes2_oid_der,
                client_p12_path.read_bytes(),
                "android-client-mtls.p12 must use legacy PKCS#12 PBE algorithms for Android 10/11 compatibility",
            )

            s_text = server_props_path.read_text(encoding="utf-8")
            a_text = android_props_path.read_text(encoding="utf-8")
            self.assertIn("SERVER_KEYSTORE_PASSWORD=", s_text)
            self.assertNotIn("CLIENT_KEYSTORE_PASSWORD=", s_text)
            self.assertIn("CLIENT_KEYSTORE_PASSWORD=", a_text)
            self.assertNotIn("SERVER_KEYSTORE_PASSWORD=", a_text)

            apk_meta = json.loads((fake_repo / ".rogterm-secrets" / "android-release-signing.json").read_text(encoding="utf-8"))
            apk_p12 = fake_repo / ".rogterm-secrets" / "android-release-signing.p12"
            kt_list = subprocess.run(
                [
                    keytool_bin,
                    "-list",
                    "-v",
                    "-keystore",
                    str(apk_p12),
                    "-storetype",
                    "PKCS12",
                    "-storepass:env",
                    "KT_VERIFY_PASS",
                    "-alias",
                    pal.APK_SIGNING_ALIAS,
                ],
                env={**os.environ, "KT_VERIFY_PASS": apk_meta["keystore_password"]},
                capture_output=True,
                text=True,
                check=True,
            )
            sha1_match = re.search(r"SHA1:\s+([0-9A-F:]{59})", kt_list.stdout)
            sha256_match = re.search(r"SHA256:\s+([0-9A-F:]{95})", kt_list.stdout)
            self.assertIsNotNone(sha1_match)
            self.assertIsNotNone(sha256_match)
            self.assertIn(sha1_match.group(1), prov_out)
            self.assertIn(sha256_match.group(1), prov_out)

            rogue_leaf = pal.generate_ecdsa_p256_leaf_p12(
                output_p12=tmp / "rogue-client.p12",
                alias="rogue-client",
                common_name="rogue-attacker-phone",
                ext_key_usage="clientAuth",
            )

            java_src = tmp / "JavaCryptoAndMtlsVerifier.java"
            java_src.write_text(JAVA_PARITY_AND_MTLS_HARNESS, encoding="utf-8")
            subprocess.run([javac_bin, str(java_src)], check=True)

            java_verify = subprocess.run(
                [
                    java_bin,
                    "-cp",
                    str(tmp),
                    "JavaCryptoAndMtlsVerifier",
                    str(server_props_path),
                    str(server_p12_path),
                    str(android_props_path),
                    str(client_p12_path),
                    str(rogue_leaf.keystore_path),
                    rogue_leaf.keystore_password,
                    f"{raw_rog_mac}|{raw_machine_id}|{raw_product_name}",
                    raw_phone_mac,
                    raw_phone_seal,
                    f"{raw_google_sub}|{raw_google_email.lower()}",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("JAVA_PBKDF2_AND_MTLS13_SPKI_PARITY_OK", java_verify.stdout)

    def test_custom_600k_pbkdf2_config_only_and_tracked_manifest_immutability(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        tracked_manifest = repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml"
        manifest_before = tracked_manifest.read_bytes()

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle_file = tmp / "bundle-600k.json"
            ext_cfg_dir = tmp / "xdg-config"

            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rog_phone_fingerprint.py"),
                    "--rog-iface",
                    "enp2s0",
                    "--rog-ip",
                    "10.20.30.40",
                    "--rog-mac",
                    "A8:5E:45:11:22:33",
                    "--machine-id",
                    "0123456789abcdef0123456789abcdef",
                    "--product-name",
                    "Workstation Dev 15",
                    "--board-name",
                    "WD15",
                    "--phone-mac",
                    "24:FC:E5:44:55:66",
                    "--phone-seal",
                    "seal-600k-test-token",
                    "--test-placeholder-identity",
                    "--pbkdf2-iterations",
                    "600000",
                    "--json-out",
                    str(bundle_file),
                    "--non-interactive",
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            bundle_data = json.loads(bundle_file.read_text(encoding="utf-8"))
            self.assertEqual(bundle_data["PBKDF2_ITERATIONS"], 600000)

            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "provision_and_lock.py"),
                    "--bundle",
                    str(bundle_file),
                    "--project-root",
                    str(tmp / "clean-worktree"),
                    "--config-only",
                    "--config-dir",
                    str(ext_cfg_dir),
                    "--skip-build",
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(ext_cfg_dir).st_mode), 0o700)
            ext_props = ext_cfg_dir / "rogterm-lock.properties"
            ext_p12 = ext_cfg_dir / "certs" / "rog-server-mtls.p12"
            self.assertTrue(ext_props.is_file())
            self.assertTrue(ext_p12.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(ext_props).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(ext_p12).st_mode), 0o600)
            props_text = ext_props.read_text(encoding="utf-8")
            self.assertIn("PBKDF2_ITERATIONS=600000", props_text)
            self.assertIn("ROG_NIC_INTERFACE=enp2s0", props_text)
            self.assertIn("SERVER_KEYSTORE_PATH=", props_text)
            self.assertFalse((tmp / "clean-worktree" / "rog-server").exists())

        self.assertEqual(tracked_manifest.read_bytes(), manifest_before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
