#!/usr/bin/env python3
"""
provision_and_lock.py — Ephemeral-CA-Free ECDSA P-256 mTLS Provisioner & Hardware-Lock Sealer.

Consumes the redacted `=== ROG-POCKET-TERM LOCK BUNDLE ===` produced by
`scripts/rog_phone_fingerprint.py`, generates a 1-to-1 paired ECDSA P-256 (secp256r1)
Server PKCS#12 keystore (`rog-server-mtls.p12`) and Client PKCS#12 keystore
(`android-client-mtls.p12`) with independent 256-bit random passwords, extracts
exact leaf SubjectPublicKeyInfo (SPKI) SHA-256 digests matching Java
`cert.getPublicKey().getEncoded()` byte-for-byte, seals `rogterm-lock.properties`
atomically under `umask 077` (`0600` files, `fsync` + `os.replace`, zero tracked
`AndroidManifest.xml` mutation — RETRO-CARBON-16), prints the Android APK signing
keystore SHA-1 / SHA-256 fingerprints for Google Cloud OAuth setup, and triggers the
locked `.jar` + signed `.apk` build.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from typing import Iterator

BUNDLE_BEGIN_MARKER = "=== ROG-POCKET-TERM LOCK BUNDLE ==="
BUNDLE_END_MARKER = "=== END ROG-POCKET-TERM LOCK BUNDLE ==="

DEFAULT_PACKAGE_NAME = "io.shafthq.rogterm.android"
DEFAULT_SERVER_PORT = 9443
EXPECTED_PBKDF2_ITERATIONS = 210_000
PBKDF2_MIN_ITERATIONS = 210_000
PBKDF2_MAX_ITERATIONS = 2_000_000

SERVER_ALIAS = "rog-server"
CLIENT_ALIAS = "android-client"
APK_SIGNING_ALIAS = "rogterm-release"

_COMMON_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
_DNS_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_PROP_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


@dataclass(frozen=True)
class LeafKeystoreArtifact:
    keystore_path: Path
    keystore_password: str
    alias: str
    cert_der: bytes
    spki_der: bytes
    spki_sha256_hex: str
    cert_sha256_colon: str


@dataclass(frozen=True)
class ApkSigningIdentity:
    keystore_path: Path
    keystore_password: str
    alias: str
    sha1_colon: str
    sha256_colon: str
    created_new: bool


@contextmanager
def _private_umask() -> Iterator[None]:
    prev = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(prev)


def ensure_private_dir(path: Path) -> Path:
    """Create a private 0700 directory (refusing symlinks)."""
    if path.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked secrets/config directory: {path}")
    with _private_umask():
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def _fsync_parent_dir(parent: Path) -> None:
    if platform.system().lower() == "windows" or not hasattr(os, "O_DIRECTORY"):
        return
    try:
        dir_fd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def write_private_bytes(path: Path, payload: bytes) -> None:
    """
    Atomically write private 0600 bytes via `umask 077`, `O_CREAT | O_EXCL` sibling temp file,
    `os.fsync()`, and `os.replace()` (RETRO-CARBON-16).
    """
    if path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked secret file: {path}")
    parent = path.parent
    if parent.is_symlink():
        raise RuntimeError(f"Refusing to write inside symlinked parent directory: {parent}")

    with _private_umask():
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp_path = parent / f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(tmp_path), open_flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, path)
            _fsync_parent_dir(parent)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise


def write_private_text(path: Path, text: str) -> None:
    write_private_bytes(path, text.encode("utf-8"))


def format_colon_fingerprint(digest_bytes: bytes) -> str:
    """Format digest bytes as uppercase AA:BB:CC:... matching `keytool -list -v` and Google Cloud Console."""
    return ":".join(f"{b:02X}" for b in digest_bytes)


def validate_x509_common_name(common_name: str) -> str:
    cleaned = common_name.strip()
    if not _COMMON_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid X.509 Common Name {common_name!r}: expected 1-64 characters in [A-Za-z0-9._ -] "
            "(no commas, slashes, quotes, equals, or control characters)."
        )
    return cleaned


def validate_and_normalize_san_spec(san_spec: str | None) -> tuple[str | None, str]:
    """
    Validate `san_spec` (`ip:<addr>,dns:<hostname>`) against X.509 / OpenSSL config injection,
    returning `(normalized_keytool_san_or_none, openssl_subject_alt_name_line)`.
    """
    if san_spec is None or not san_spec.strip():
        return None, ""
    keytool_tokens: list[str] = []
    openssl_tokens: list[str] = []
    for raw_item in san_spec.split(","):
        item = raw_item.strip()
        if ":" not in item:
            raise ValueError(f"Invalid SAN entry {item!r}: expected 'ip:<address>' or 'dns:<hostname>'.")
        kind_raw, value_raw = item.split(":", 1)
        kind = kind_raw.strip().lower()
        val = value_raw.strip()
        if kind == "ip":
            normalized_ip = str(ipaddress.ip_address(val))
            keytool_tokens.append(f"ip:{normalized_ip}")
            openssl_tokens.append(f"IP:{normalized_ip}")
        elif kind == "dns":
            if len(val) > 253 or not _DNS_HOSTNAME_RE.fullmatch(val):
                raise ValueError(f"Invalid SAN DNS hostname {val!r}.")
            keytool_tokens.append(f"dns:{val}")
            openssl_tokens.append(f"DNS:{val}")
        else:
            raise ValueError(f"Unsupported SAN type {kind!r} in {item!r} (expected 'ip' or 'dns').")
    return ",".join(keytool_tokens), f"subjectAltName = {','.join(openssl_tokens)}\n"


def _read_asn1_der_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, bytes, int]:
    """Minimal deterministic ASN.1 DER TLV reader (zero external dependencies)."""
    if offset >= len(buf):
        raise ValueError("Truncated ASN.1 DER buffer while reading tag.")
    tag = buf[offset]
    pos = offset + 1
    if (tag & 0x1F) == 0x1F:
        while pos < len(buf) and (buf[pos] & 0x80):
            pos += 1
        pos += 1
    if pos >= len(buf):
        raise ValueError("Truncated ASN.1 DER buffer while reading length.")
    length_byte = buf[pos]
    pos += 1
    if (length_byte & 0x80) == 0:
        length = length_byte
    else:
        num_len_bytes = length_byte & 0x7F
        if num_len_bytes == 0 or num_len_bytes > 4 or (pos + num_len_bytes) > len(buf):
            raise ValueError("Invalid or indefinite ASN.1 DER length encoding in X.509 certificate.")
        length = int.from_bytes(buf[pos : pos + num_len_bytes], "big")
        pos += num_len_bytes
    end = pos + length
    if end > len(buf):
        raise ValueError("Truncated ASN.1 DER value payload in X.509 certificate.")
    return tag, buf[offset:end], buf[pos:end], end


def extract_x509_spki_der(cert_der: bytes) -> bytes:
    """
    Extract exact RFC 5280 SubjectPublicKeyInfo DER bytes from an X.509 DER certificate.
    Matches Java `cert.getPublicKey().getEncoded()` byte-for-byte.
    """
    cert_tag, _, cert_body, cert_end = _read_asn1_der_tlv(cert_der, 0)
    if cert_tag != 0x30 or cert_end != len(cert_der):
        raise ValueError("Input is not a valid single ASN.1 DER X.509 Certificate SEQUENCE.")

    tbs_tag, _, tbs_body, _ = _read_asn1_der_tlv(cert_body, 0)
    if tbs_tag != 0x30:
        raise ValueError("Invalid X.509 TBSCertificate SEQUENCE tag.")

    fields: list[tuple[int, bytes]] = []
    cursor = 0
    while cursor < len(tbs_body):
        f_tag, f_raw, _, cursor = _read_asn1_der_tlv(tbs_body, cursor)
        fields.append((f_tag, f_raw))

    if not fields:
        raise ValueError("Empty X.509 TBSCertificate.")

    spki_index = 6 if fields[0][0] == 0xA0 else 5
    if len(fields) <= spki_index:
        raise ValueError(f"Malformed X.509 TBSCertificate: expected SubjectPublicKeyInfo at index {spki_index}.")

    spki_tag, spki_raw = fields[spki_index]
    if spki_tag != 0x30:
        raise ValueError(f"Expected SubjectPublicKeyInfo SEQUENCE (0x30), got 0x{spki_tag:02x}.")
    return spki_raw


def cross_check_spki_with_openssl(cert_der: bytes, expected_spki_sha256: str) -> None:
    """When `openssl` is installed on PATH, cross-verify SPKI SHA-256 independently."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return
    p1 = subprocess.run(
        [openssl_bin, "x509", "-inform", "DER", "-pubkey", "-noout"],
        input=cert_der,
        capture_output=True,
        check=True,
    )
    p2 = subprocess.run(
        [openssl_bin, "pkey", "-pubin", "-outform", "DER"],
        input=p1.stdout,
        capture_output=True,
        check=True,
    )
    openssl_digest = hashlib.sha256(p2.stdout).hexdigest()
    if openssl_digest != expected_spki_sha256:
        raise RuntimeError(
            f"Cryptographic self-check failure: ASN.1 SPKI SHA-256 ({expected_spki_sha256}) "
            f"!= OpenSSL SPKI SHA-256 ({openssl_digest})."
        )


def parse_lock_bundle_text(raw_text: str) -> dict[str, object]:
    """Parse raw JSON or banner-wrapped `=== ROG-POCKET-TERM LOCK BUNDLE ===` text."""
    stripped = raw_text.strip()
    if BUNDLE_BEGIN_MARKER in stripped:
        after_begin = stripped.split(BUNDLE_BEGIN_MARKER, 1)[1]
        json_block = after_begin.split(BUNDLE_END_MARKER, 1)[0].strip()
    else:
        json_block = stripped
    data = json.loads(json_block)
    if not isinstance(data, dict):
        raise ValueError("Lock bundle root must be a JSON object.")
    return data


def validate_hex64(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value.strip()):
        raise ValueError(f"{field_name} must be an exact 64-character hexadecimal string.")
    return value.strip().lower()


def validate_pbkdf2_iterations(value: object) -> int:
    if isinstance(value, bool):
        raise ValueError("PBKDF2_ITERATIONS must be an integer, not boolean.")
    try:
        iterations = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"PBKDF2_ITERATIONS must be an integer in [{PBKDF2_MIN_ITERATIONS}..{PBKDF2_MAX_ITERATIONS}].") from exc
    if not (PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS):
        raise ValueError(
            f"PBKDF2_ITERATIONS must be within [{PBKDF2_MIN_ITERATIONS}..{PBKDF2_MAX_ITERATIONS}], got {iterations}."
        )
    return iterations


def _require_keytool_or_openssl() -> tuple[str | None, str | None]:
    keytool_bin = shutil.which("keytool")
    if not keytool_bin and os.environ.get("JAVA_HOME"):
        candidate = (
            Path(os.environ["JAVA_HOME"])
            / "bin"
            / ("keytool.exe" if platform.system().lower() == "windows" else "keytool")
        )
        if candidate.is_file():
            keytool_bin = str(candidate)
    openssl_bin = shutil.which("openssl")
    if not keytool_bin and not openssl_bin:
        raise RuntimeError("Neither JDK `keytool` nor `openssl` was found on PATH (or JAVA_HOME/bin).")
    return keytool_bin, openssl_bin


def generate_ecdsa_p256_leaf_p12(
    *,
    output_p12: Path,
    alias: str,
    common_name: str,
    ext_key_usage: str,
    san_spec: str | None = None,
    validity_days: int = 825,
    legacy_android_pkcs12: bool = False,
) -> LeafKeystoreArtifact:
    """
    Generate an ephemeral-CA-free, self-signed leaf ECDSA P-256 (`secp256r1`) PKCS#12 keystore
    with `BasicConstraints:critical=ca:false` and a 256-bit CSPRNG password passed strictly via env,
    staged in a 0700 temp directory under `umask 077` and atomically replaced into `output_p12`.

    When `legacy_android_pkcs12=True`, forces classic PKCS#12 PBE algorithms so Android 10/11
    (API 29-30) BouncyCastle can unwrap the keystore without PBES2 (1.2.840.113549.1.5.13).
    """
    safe_cn = validate_x509_common_name(common_name)
    safe_alias = validate_x509_common_name(alias)
    if ext_key_usage not in ("serverAuth", "clientAuth"):
        raise ValueError(f"Unsupported ExtendedKeyUsage {ext_key_usage!r}; expected 'serverAuth' or 'clientAuth'.")
    if validity_days < 1 or validity_days > 9125:
        raise ValueError(f"Invalid certificate validity_days={validity_days}: expected 1..9125.")
    normalized_san, san_openssl = validate_and_normalize_san_spec(san_spec)

    keytool_bin, openssl_bin = _require_keytool_or_openssl()
    password = secrets.token_hex(32)

    with _private_umask(), tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        os.chmod(tmp, 0o700)
        staged_p12 = tmp / "leaf.p12"

        if keytool_bin:
            env = {**os.environ, "ROGTERM_KT_PASS": password}
            cmd = [
                keytool_bin,
                "-genkeypair",
                "-keystore",
                str(staged_p12),
                "-storetype",
                "PKCS12",
                "-storepass:env",
                "ROGTERM_KT_PASS",
                "-keypass:env",
                "ROGTERM_KT_PASS",
                "-alias",
                safe_alias,
                "-keyalg",
                "EC",
                "-groupname",
                "secp256r1",
                "-sigalg",
                "SHA256withECDSA",
                "-validity",
                str(validity_days),
                "-dname",
                f"CN={safe_cn}, OU=QuantumMandate, O=ShaftHQ",
                "-ext",
                "BasicConstraints:critical=ca:false",
                "-ext",
                "KeyUsage:critical=digitalSignature",
                "-ext",
                f"ExtendedKeyUsage={ext_key_usage}",
            ]
            if legacy_android_pkcs12:
                cmd.extend(
                    [
                        "-J-Dkeystore.pkcs12.certProtectionAlgorithm=PBEWithSHA1AndRC2_40",
                        "-J-Dkeystore.pkcs12.keyProtectionAlgorithm=PBEWithSHA1AndDESede",
                        "-J-Dkeystore.pkcs12.macAlgorithm=HmacPBESHA1",
                    ]
                )
            if normalized_san:
                cmd.extend(["-ext", f"SAN={normalized_san}"])

            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"keytool -genkeypair failed for {safe_alias}: {proc.stderr.strip() or proc.stdout.strip()}"
                )

            export_proc = subprocess.run(
                [
                    keytool_bin,
                    "-exportcert",
                    "-keystore",
                    str(staged_p12),
                    "-storetype",
                    "PKCS12",
                    "-storepass:env",
                    "ROGTERM_KT_PASS",
                    "-alias",
                    safe_alias,
                ],
                env=env,
                capture_output=True,
                check=False,
            )
            if export_proc.returncode != 0:
                raise RuntimeError(
                    f"keytool -exportcert failed for {safe_alias}: {export_proc.stderr.decode('utf-8', 'replace')}"
                )
            cert_der = export_proc.stdout
        else:
            assert openssl_bin is not None
            key_pem = tmp / "leaf.key.pem"
            cert_pem = tmp / "leaf.cert.pem"
            openssl_cnf = tmp / "leaf.cnf"
            write_private_text(
                openssl_cnf,
                "[req]\n"
                "distinguished_name = dn\n"
                "x509_extensions = v3_leaf\n"
                "prompt = no\n"
                "[dn]\n"
                f"CN = {safe_cn}\n"
                "OU = QuantumMandate\n"
                "O = ShaftHQ\n"
                "[v3_leaf]\n"
                "basicConstraints = critical,CA:FALSE\n"
                "keyUsage = critical,digitalSignature\n"
                f"extendedKeyUsage = {ext_key_usage}\n"
                f"{san_openssl}",
            )
            subprocess.run(
                [openssl_bin, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_pem)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    openssl_bin,
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    str(key_pem),
                    "-sha256",
                    "-days",
                    str(validity_days),
                    "-config",
                    str(openssl_cnf),
                    "-extensions",
                    "v3_leaf",
                    "-out",
                    str(cert_pem),
                ],
                check=True,
                capture_output=True,
            )
            env = {**os.environ, "ROGTERM_OSSL_PASS": password}
            ossl_p12_cmd = [
                openssl_bin,
                "pkcs12",
                "-export",
                "-inkey",
                str(key_pem),
                "-in",
                str(cert_pem),
                "-name",
                safe_alias,
                "-passout",
                "env:ROGTERM_OSSL_PASS",
                "-out",
                str(staged_p12),
            ]
            if legacy_android_pkcs12:
                help_proc = subprocess.run(
                    [openssl_bin, "pkcs12", "-help"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if "-legacy" in (help_proc.stdout + help_proc.stderr):
                    ossl_p12_cmd.append("-legacy")
            subprocess.run(
                ossl_p12_cmd,
                env=env,
                check=True,
                capture_output=True,
            )
            der_proc = subprocess.run(
                [openssl_bin, "x509", "-in", str(cert_pem), "-outform", "DER"],
                check=True,
                capture_output=True,
            )
            cert_der = der_proc.stdout

        p12_bytes = staged_p12.read_bytes()

    spki_der = extract_x509_spki_der(cert_der)
    spki_sha256_hex = hashlib.sha256(spki_der).hexdigest()
    cross_check_spki_with_openssl(cert_der, spki_sha256_hex)
    cert_sha256_colon = format_colon_fingerprint(hashlib.sha256(cert_der).digest())

    write_private_bytes(output_p12, p12_bytes)

    return LeafKeystoreArtifact(
        keystore_path=output_p12,
        keystore_password=password,
        alias=safe_alias,
        cert_der=cert_der,
        spki_der=spki_der,
        spki_sha256_hex=spki_sha256_hex,
        cert_sha256_colon=cert_sha256_colon,
    )


def _export_apk_cert_der(
    *,
    keystore_path: Path,
    password: str,
    alias: str,
    keytool_bin: str | None,
    openssl_bin: str | None,
) -> bytes:
    if keytool_bin:
        env = {**os.environ, "ROGTERM_APK_PASS": password}
        export_proc = subprocess.run(
            [
                keytool_bin,
                "-exportcert",
                "-keystore",
                str(keystore_path),
                "-storetype",
                "PKCS12",
                "-storepass:env",
                "ROGTERM_APK_PASS",
                "-alias",
                alias,
            ],
            env=env,
            capture_output=True,
            check=True,
        )
        return export_proc.stdout

    assert openssl_bin is not None
    env = {**os.environ, "ROGTERM_APK_PASS": password}
    pem_proc = subprocess.run(
        [
            openssl_bin,
            "pkcs12",
            "-in",
            str(keystore_path),
            "-passin",
            "env:ROGTERM_APK_PASS",
            "-nokeys",
            "-clcerts",
        ],
        env=env,
        capture_output=True,
        check=True,
    )
    der_proc = subprocess.run(
        [openssl_bin, "x509", "-outform", "DER"],
        input=pem_proc.stdout,
        capture_output=True,
        check=True,
    )
    return der_proc.stdout


def ensure_apk_release_keystore(
    secrets_dir: Path,
    rotate: bool = False,
) -> ApkSigningIdentity:
    """
    Create or load a persistent Android APK release signing PKCS#12 keystore (RSA-4096, 25-year validity)
    and extract its exact SHA-1 and SHA-256 certificate fingerprints for Google Cloud OAuth Client ID binding.

    Safety guarantees:
      - NEVER unlinks an existing `android-release-signing.p12` when `android-release-signing.json`
        is missing or corrupt; fails closed with recovery instructions unless `rotate=True`.
      - On `rotate=True`, stages and verifies the new keystore BEFORE backing up the existing `.p12`
        (and `.json` if present) to `0600` `.bak` files and atomically replacing into place.
    """
    ensure_private_dir(secrets_dir)
    keytool_bin, openssl_bin = _require_keytool_or_openssl()
    keystore_path = secrets_dir / "android-release-signing.p12"
    meta_path = secrets_dir / "android-release-signing.json"
    created_new = False

    if not rotate and keystore_path.exists():
        if not meta_path.is_file():
            raise RuntimeError(
                f"Persistent APK release keystore {keystore_path} exists, but metadata file {meta_path} is missing! "
                "Refusing to overwrite your 25-year APK signing identity. Restore android-release-signing.json from backup "
                "or pass --rotate-apk-keystore explicitly if you intend to mint a new signing identity and update Google Cloud OAuth SHA-1."
            )
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            password = str(meta["keystore_password"])
            if not password:
                raise KeyError("empty keystore_password")
        except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise RuntimeError(
                f"Persistent APK release keystore {keystore_path} exists, but {meta_path} could not be parsed ({exc}). "
                "Refusing to overwrite android-release-signing.p12; repair android-release-signing.json or pass --rotate-apk-keystore."
            ) from exc
        cert_der = _export_apk_cert_der(
            keystore_path=keystore_path,
            password=password,
            alias=APK_SIGNING_ALIAS,
            keytool_bin=keytool_bin,
            openssl_bin=openssl_bin,
        )
    elif not rotate and not keystore_path.exists() and meta_path.exists():
        # Stale metadata without keystore -> mint fresh keystore cleanly.
        rotate = True

    if rotate or not keystore_path.exists():
        password = secrets.token_hex(32)
        with _private_umask(), tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            os.chmod(tmp, 0o700)
            staged_ks = tmp / "android-release-signing.p12"

            if keytool_bin:
                env = {**os.environ, "ROGTERM_APK_PASS": password}
                proc = subprocess.run(
                    [
                        keytool_bin,
                        "-genkeypair",
                        "-keystore",
                        str(staged_ks),
                        "-storetype",
                        "PKCS12",
                        "-storepass:env",
                        "ROGTERM_APK_PASS",
                        "-keypass:env",
                        "ROGTERM_APK_PASS",
                        "-alias",
                        APK_SIGNING_ALIAS,
                        "-keyalg",
                        "RSA",
                        "-keysize",
                        "4096",
                        "-sigalg",
                        "SHA256withRSA",
                        "-validity",
                        "9125",
                        "-dname",
                        "CN=Chaos Pocket Terminal Release Signer, OU=MobileSecurity, O=ShaftHQ",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RuntimeError(f"Failed to generate APK release keystore: {proc.stderr.strip()}")
            else:
                assert openssl_bin is not None
                key_pem = tmp / "apk.key.pem"
                cert_pem = tmp / "apk.cert.pem"
                subprocess.run(
                    [
                        openssl_bin,
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:4096",
                        "-nodes",
                        "-keyout",
                        str(key_pem),
                        "-out",
                        str(cert_pem),
                        "-sha256",
                        "-days",
                        "9125",
                        "-subj",
                        "/O=ShaftHQ/OU=MobileSecurity/CN=Chaos Pocket Terminal Release Signer",
                    ],
                    check=True,
                    capture_output=True,
                )
                env = {**os.environ, "ROGTERM_APK_PASS": password}
                subprocess.run(
                    [
                        openssl_bin,
                        "pkcs12",
                        "-export",
                        "-inkey",
                        str(key_pem),
                        "-in",
                        str(cert_pem),
                        "-name",
                        APK_SIGNING_ALIAS,
                        "-passout",
                        "env:ROGTERM_APK_PASS",
                        "-out",
                        str(staged_ks),
                    ],
                    env=env,
                    check=True,
                    capture_output=True,
                )

            cert_der = _export_apk_cert_der(
                keystore_path=staged_ks,
                password=password,
                alias=APK_SIGNING_ALIAS,
                keytool_bin=keytool_bin,
                openssl_bin=openssl_bin,
            )
            new_ks_bytes = staged_ks.read_bytes()

        # Only after new keystore generation + cert verification succeed, back up old identity if rotating.
        if keystore_path.is_file():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            write_private_bytes(secrets_dir / f"android-release-signing.p12.{stamp}.bak", keystore_path.read_bytes())
            write_private_bytes(secrets_dir / "android-release-signing.p12.bak", keystore_path.read_bytes())
            if meta_path.is_file():
                write_private_bytes(secrets_dir / f"android-release-signing.json.{stamp}.bak", meta_path.read_bytes())
                write_private_bytes(secrets_dir / "android-release-signing.json.bak", meta_path.read_bytes())

        write_private_bytes(keystore_path, new_ks_bytes)
        write_private_text(
            meta_path,
            json.dumps(
                {
                    "keystore_file": keystore_path.name,
                    "alias": APK_SIGNING_ALIAS,
                    "keystore_password": password,
                    "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
                indent=2,
            )
            + "\n",
        )
        created_new = True

    sha1_colon = format_colon_fingerprint(hashlib.sha1(cert_der).digest())  # noqa: S324 - required by Google Cloud Android OAuth Client ID spec
    sha256_colon = format_colon_fingerprint(hashlib.sha256(cert_der).digest())

    return ApkSigningIdentity(
        keystore_path=keystore_path,
        keystore_password=password,
        alias=APK_SIGNING_ALIAS,
        sha1_colon=sha1_colon,
        sha256_colon=sha256_colon,
        created_new=created_new,
    )


def format_java_properties(header_comment: str, entries: dict[str, str | int]) -> str:
    """
    Serialize deterministic Java `.properties` content escaping backslashes, control chars,
    and leading whitespace so `java.util.Properties.load()` round-trips 100% losslessly.
    """
    safe_header = header_comment.replace("\r", " ").replace("\n", " ")
    lines = [
        f"# {safe_header}",
        f"# Sealed at UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "# DO NOT COMMIT THIS FILE TO PUBLIC GIT REPOSITORIES.",
        "",
    ]
    for key, raw_val in entries.items():
        if not _PROP_KEY_RE.fullmatch(key):
            raise ValueError(f"Invalid Java .properties key {key!r}.")
        val = (
            str(raw_val)
            .replace("\\", "\\\\")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
            .replace("\f", "\\f")
        )
        if val.startswith(" "):
            val = "\\" + val
        lines.append(f"{key}={val}")
    return "\n".join(lines) + "\n"


def resolve_default_android_assets_dir(project_root: Path) -> Path:
    """Detect `android-app/app/src/main/assets` vs `android-app/src/main/assets`."""
    nested = project_root / "android-app" / "app" / "src" / "main"
    if nested.is_dir() or (project_root / "android-app" / "app" / "build.gradle.kts").is_file():
        return nested / "assets"
    return project_root / "android-app" / "src" / "main" / "assets"


def resolve_default_external_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "rog-pocket-term"


def run_locked_gradle_build(
    *,
    project_root: Path,
    apk_signing: ApkSigningIdentity,
    gradle_tasks: list[str] | None = None,
    skip_tests: bool = False,
) -> None:
    """
    Build the locked `protocol-core` + `rog-server` fat `.jar` via Maven (running unit & security
    proof suites by default unless `skip_tests=True`) and sign the API 35 `.apk` via `build-apk.sh`,
    passing APK release signing secrets strictly via environment variables (`CWE-214`).
    """
    _ = gradle_tasks  # retained for backward-compatible caller signature
    mvn_bin = shutil.which("mvn")
    apk_script = project_root / "android-app" / "build-apk.sh"
    if not mvn_bin or not (project_root / "pom.xml").is_file() or not apk_script.is_file():
        raise RuntimeError(
            f"Expected Maven (`mvn`), {project_root / 'pom.xml'}, and {apk_script} for locked build. "
            "Install Maven 3.8+ / JDK 17 or pass --skip-build."
        )

    env = {
        **os.environ,
        "ROGTERM_RELEASE_STORE_FILE": str(apk_signing.keystore_path.resolve()),
        "ROGTERM_RELEASE_STORE_PASSWORD": apk_signing.keystore_password,
        "ROGTERM_RELEASE_KEY_ALIAS": apk_signing.alias,
        "ROGTERM_RELEASE_KEY_PASSWORD": apk_signing.keystore_password,
    }
    mvn_cmd = [mvn_bin, "-B", "-ntp", "package"]
    if skip_tests:
        mvn_cmd.append("-DskipTests")
    print("[provision-and-lock] Building & verifying locked protocol-core + rog-server fat .jar via Maven...")
    subprocess.run(mvn_cmd, cwd=str(project_root), env=env, check=True)
    print("[provision-and-lock] Building & signing locked Android API 35 .apk via build-apk.sh...")
    subprocess.run(["bash", str(apk_script)], cwd=str(project_root / "android-app"), env=env, check=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate 1-to-1 paired ECDSA P-256 mTLS PKCS#12 keystores, extract leaf SPKI SHA-256 pins, "
            "seal rogterm-lock.properties for rog-server and android-app (or ~/.config/rog-pocket-term "
            "with --config-only), print APK OAuth SHA-1/SHA-256 fingerprints, and build the locked .jar + signed .apk."
        )
    )
    parser.add_argument(
        "--bundle",
        default="-",
        help="Path to the Lock Bundle JSON file produced by rog_phone_fingerprint.py, or '-' for stdin.",
    )
    parser.add_argument(
        "--project-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Root directory of rog-pocket-term repository.",
    )
    parser.add_argument(
        "--secrets-dir",
        type=Path,
        help="Directory for local private keystores & APK signing metadata (default: <project-root>/.rogterm-secrets).",
    )
    parser.add_argument("--server-resources-dir", type=Path, help="Override rog-server resources directory.")
    parser.add_argument("--android-assets-dir", type=Path, help="Override android-app assets directory.")
    parser.add_argument(
        "--config-only",
        action="store_true",
        help=(
            "Write external 0600 server mTLS keystore & rogterm-lock.properties into ~/.config/rog-pocket-term/ "
            "(or --config-dir) with SERVER_KEYSTORE_PATH without mutating repository resource directories."
        ),
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        help="Override external 0700 config directory for --config-only (default: $XDG_CONFIG_HOME/rog-pocket-term or ~/.config/rog-pocket-term).",
    )
    parser.add_argument("--rog-ip", help="Override ROG_LAN_IP from bundle.")
    parser.add_argument(
        "--internet-endpoint",
        help="Optional default Internet WSS tunnel URL (wss://...) or WAN/Tailscale host.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_SERVER_PORT,
        help=f"mTLS TCP port (default: {DEFAULT_SERVER_PORT}).",
    )
    parser.add_argument("--oauth-client-id", help="Override GOOGLE_OAUTH_CLIENT_ID (<id>.apps.googleusercontent.com).")
    parser.add_argument(
        "--package-name",
        default=DEFAULT_PACKAGE_NAME,
        help=f"Android package name (default: {DEFAULT_PACKAGE_NAME}).",
    )
    parser.add_argument(
        "--rotate-apk-keystore",
        action="store_true",
        help="Force regeneration of the persistent Android APK release signing keystore (backs up existing .p12 to .bak).",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Provision keystores and sealed rogterm-lock.properties without invoking Maven / build-apk.sh.",
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        help="Skip Maven TestNG execution during the locked daemon JAR build (tests run by default).",
    )
    parser.add_argument(
        "--gradle-tasks",
        nargs="+",
        default=[":protocol-core:test", ":rog-server:build", ":android-app:assembleRelease"],
        help=argparse.SUPPRESS,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    with _private_umask():
        try:
            if args.bundle == "-":
                if sys.stdin.isatty():
                    print(
                        "[provision-and-lock] Paste the `=== ROG-POCKET-TERM LOCK BUNDLE ===` block and press Ctrl-D (Ctrl-Z on Windows):",
                        file=sys.stderr,
                    )
                raw_bundle_text = sys.stdin.read()
            else:
                raw_bundle_text = Path(args.bundle).read_text(encoding="utf-8")

            bundle = parse_lock_bundle_text(raw_bundle_text)

            salt_hex = validate_hex64(bundle.get("INSTALLATION_SALT_HEX"), "INSTALLATION_SALT_HEX")
            rog_hw_hash = validate_hex64(bundle.get("ROG_HARDWARE_LOCK_HASH"), "ROG_HARDWARE_LOCK_HASH")
            phone_mac_hash = validate_hex64(bundle.get("ALLOWED_PHONE_MAC_HASH"), "ALLOWED_PHONE_MAC_HASH")
            phone_dev_hash = validate_hex64(bundle.get("ALLOWED_PHONE_DEVICE_HASH"), "ALLOWED_PHONE_DEVICE_HASH")
            google_id_hash = validate_hex64(bundle.get("ALLOWED_GOOGLE_IDENTITY_HASH"), "ALLOWED_GOOGLE_IDENTITY_HASH")

            iterations = validate_pbkdf2_iterations(bundle.get("PBKDF2_ITERATIONS", EXPECTED_PBKDF2_ITERATIONS))

            rog_ip = str(ipaddress.IPv4Address((args.rog_ip or str(bundle.get("ROG_LAN_IP", ""))).strip()))
            if not (1 <= args.port <= 65535):
                raise ValueError(f"Invalid --port {args.port}: expected 1..65535.")

            model_label = str(bundle.get("ROG_MODEL_LABEL", "Workstation")).strip() or "Workstation"
            rog_nic_iface = str(bundle.get("ROG_NIC_INTERFACE", "")).strip()
            internet_endpoint = (
                args.internet_endpoint
                if args.internet_endpoint is not None
                else str(bundle.get("ROG_INTERNET_ENDPOINT", ""))
            ).strip()
            oauth_client_id = (
                args.oauth_client_id
                if args.oauth_client_id is not None
                else str(bundle.get("GOOGLE_OAUTH_CLIENT_ID", ""))
            ).strip()
            if oauth_client_id:
                if not oauth_client_id.endswith(".apps.googleusercontent.com"):
                    raise ValueError("--oauth-client-id must end with '.apps.googleusercontent.com'.")
                oauth_prefix = oauth_client_id[: -len(".apps.googleusercontent.com")]
                if not oauth_prefix or not re.fullmatch(r"[A-Za-z0-9._-]+", oauth_prefix):
                    raise ValueError(f"Invalid characters in --oauth-client-id prefix: {oauth_prefix!r}.")

            project_root = args.project_root.resolve()
            if args.config_only:
                ext_cfg_dir = ensure_private_dir((args.config_dir or resolve_default_external_config_dir()).resolve())
                secrets_dir = ensure_private_dir((args.secrets_dir or (ext_cfg_dir / ".rogterm-secrets")).resolve())
                server_res_dir = ext_cfg_dir
                android_assets_dir = (
                    args.android_assets_dir.resolve()
                    if args.android_assets_dir is not None
                    else ensure_private_dir(ext_cfg_dir / "android-client")
                )
            else:
                secrets_dir = ensure_private_dir((args.secrets_dir or (project_root / ".rogterm-secrets")).resolve())
                server_res_dir = (
                    args.server_resources_dir or (project_root / "rog-server" / "src" / "main" / "resources")
                ).resolve()
                android_assets_dir = (args.android_assets_dir or resolve_default_android_assets_dir(project_root)).resolve()

            # 1. Generate ephemeral-CA-free 1-to-1 paired ECDSA P-256 (secp256r1) Server & Client PKCS#12 keystores
            staged_server_p12 = secrets_dir / "rog-server-mtls.p12"
            staged_client_p12 = secrets_dir / "android-client-mtls.p12"

            san_spec = f"ip:{rog_ip},ip:127.0.0.1,dns:rog-pocket-term.local,dns:localhost"
            server_leaf = generate_ecdsa_p256_leaf_p12(
                output_p12=staged_server_p12,
                alias=SERVER_ALIAS,
                common_name="rog-pocket-term-server",
                ext_key_usage="serverAuth",
                san_spec=san_spec,
            )
            client_leaf = generate_ecdsa_p256_leaf_p12(
                output_p12=staged_client_p12,
                alias=CLIENT_ALIAS,
                common_name="pocket-terminal-client",
                ext_key_usage="clientAuth",
                san_spec=None,
                legacy_android_pkcs12=True,
            )

            # 2. Ensure persistent Android APK Release Signing Keystore & compute SHA-1 / SHA-256 fingerprints
            apk_signing = ensure_apk_release_keystore(secrets_dir=secrets_dir, rotate=args.rotate_apk_keystore)

            # 3. Copy partitioned keystores and write sealed rogterm-lock.properties atomically (0600)
            ensure_private_dir(server_res_dir / "certs")
            ensure_private_dir(android_assets_dir / "certs")
            server_cert_target = server_res_dir / "certs" / "rog-server-mtls.p12"
            android_cert_target = android_assets_dir / "certs" / "android-client-mtls.p12"
            write_private_bytes(server_cert_target, staged_server_p12.read_bytes())
            write_private_bytes(android_cert_target, staged_client_p12.read_bytes())

            server_entries: dict[str, str | int] = {
                "SCHEMA_VERSION": "1.0",
                "ROG_MODEL_LABEL": model_label,
                "ROG_NIC_INTERFACE": rog_nic_iface,
                "ROG_SERVER_HOST": rog_ip,
                "ROG_INTERNET_ENDPOINT": internet_endpoint,
                "ROG_SERVER_PORT": args.port,
                "PBKDF2_ALGORITHM": "PBKDF2WithHmacSHA256",
                "PBKDF2_ITERATIONS": iterations,
                "INSTALLATION_SALT_HEX": salt_hex,
                "ROG_HARDWARE_LOCK_HASH": rog_hw_hash,
                "ALLOWED_PHONE_MAC_HASH": phone_mac_hash,
                "ALLOWED_PHONE_DEVICE_HASH": phone_dev_hash,
                "ALLOWED_GOOGLE_IDENTITY_HASH": google_id_hash,
                "GOOGLE_OAUTH_CLIENT_ID": oauth_client_id,
                "ANDROID_PACKAGE_NAME": args.package_name,
                "TLS_PROTOCOL": "TLSv1.3",
                "SERVER_KEYSTORE_RESOURCE": "certs/rog-server-mtls.p12",
                "SERVER_KEYSTORE_TYPE": "PKCS12",
                "SERVER_KEY_ALIAS": SERVER_ALIAS,
                "SERVER_KEYSTORE_PASSWORD": server_leaf.keystore_password,
                "SERVER_SPKI_SHA256_HEX": server_leaf.spki_sha256_hex,
                "CLIENT_SPKI_SHA256_HEX": client_leaf.spki_sha256_hex,
            }
            if args.config_only:
                server_entries["SERVER_KEYSTORE_PATH"] = str(server_cert_target.resolve())

            server_props = format_java_properties(
                "rog-pocket-term Sealed Server Hardware & mTLS Lock Configuration",
                server_entries,
            )
            server_lock_file = server_res_dir / "rogterm-lock.properties"
            write_private_text(server_lock_file, server_props)

            android_props = format_java_properties(
                "rog-pocket-term Sealed Android Client mTLS & Identity Pin Configuration",
                {
                    "SCHEMA_VERSION": "1.0",
                    "LOCKED_PRODUCTION_BUILD": "true",
                    "ROG_MODEL_LABEL": model_label,
                    "ROG_SERVER_HOST": rog_ip,
                    "ROG_INTERNET_ENDPOINT": internet_endpoint,
                    "ROG_SERVER_PORT": args.port,
                    "PBKDF2_ALGORITHM": "PBKDF2WithHmacSHA256",
                    "PBKDF2_ITERATIONS": iterations,
                    "INSTALLATION_SALT_HEX": salt_hex,
                    "ROG_HARDWARE_LOCK_HASH": rog_hw_hash,
                    "ALLOWED_PHONE_DEVICE_HASH": phone_dev_hash,
                    "ALLOWED_GOOGLE_IDENTITY_HASH": google_id_hash,
                    "GOOGLE_OAUTH_CLIENT_ID": oauth_client_id,
                    "ANDROID_PACKAGE_NAME": args.package_name,
                    "TLS_PROTOCOL": "TLSv1.3",
                    "CLIENT_KEYSTORE_ASSET": "certs/android-client-mtls.p12",
                    "CLIENT_KEYSTORE_TYPE": "PKCS12",
                    "CLIENT_KEY_ALIAS": CLIENT_ALIAS,
                    "CLIENT_KEYSTORE_PASSWORD": client_leaf.keystore_password,
                    "CLIENT_SPKI_SHA256_HEX": client_leaf.spki_sha256_hex,
                    "SERVER_SPKI_SHA256_HEX": server_leaf.spki_sha256_hex,
                },
            )
            android_lock_file = android_assets_dir / "rogterm-lock.properties"
            write_private_text(android_lock_file, android_props)

            # Note: Tracked `android-app/src/main/AndroidManifest.xml` is NEVER mutated in-place (RETRO-CARBON-16).
            # `android-app/build-apk.sh` synthesizes `$BUILD_DIR/AndroidManifest.merged.xml` (`0600`) at build time.

            # 4. Print provisioned cryptographic summary & 15-second Google Cloud Console OAuth setup card
            print("=== ROG-POCKET-TERM PROVISIONING & SPKI SEAL COMPLETE ===")
            print(f"  Host Endpoint           : {rog_ip}:{args.port} ({model_label})")
            print(f"  PBKDF2 Iterations       : {iterations}")
            print(f"  Server mTLS Keystore    : {server_cert_target} (ECDSA P-256 / secp256r1, CA:FALSE)")
            print(f"  Server Leaf SPKI SHA256 : {server_leaf.spki_sha256_hex}")
            print(f"  Client mTLS Keystore    : {android_cert_target} (ECDSA P-256 / secp256r1, CA:FALSE)")
            print(f"  Client Leaf SPKI SHA256 : {client_leaf.spki_sha256_hex}")
            print(f"  Sealed Server Lock File : {server_lock_file}")
            print(f"  Sealed Client Lock File : {android_lock_file}")
            print("")
            print("=== GOOGLE CLOUD CONSOLE -> CREATE ANDROID OAUTH CLIENT ID (15s SETUP) ===")
            print(
                "  1. Open: Google Cloud Console -> APIs & Services -> Credentials -> Create Credentials -> OAuth client ID"
            )
            print("  2. Application type     : Android")
            print(f"  3. Package name         : {args.package_name}")
            print(f"  4. SHA-1 fingerprint    : {apk_signing.sha1_colon}")
            print(f"  5. SHA-256 fingerprint  : {apk_signing.sha256_colon}")
            print("  6. Advanced settings    : Check 'Enable custom URI scheme' (REQUIRED for OAuth redirect!)")
            print(
                f"  (Signing keystore {'created' if apk_signing.created_new else 'reused'}: {apk_signing.keystore_path})"
            )
            print("==========================================================================")

            # 5. Trigger locked .jar + signed .apk build unless --skip-build or --config-only was specified
            if args.config_only:
                print(
                    f"[provision-and-lock] --config-only complete; unsealed daemon JAR will auto-load {server_lock_file}."
                )
            elif not args.skip_build:
                run_locked_gradle_build(
                    project_root=project_root,
                    apk_signing=apk_signing,
                    gradle_tasks=args.gradle_tasks,
                    skip_tests=args.skip_tests,
                )
            else:
                print("[provision-and-lock] --skip-build specified; skipped Maven & APK build execution.")

            return 0

        except (ValueError, RuntimeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
            print(f"[provision-and-lock] ERROR: {exc}", file=sys.stderr)
            return 2


if __name__ == "__main__":
    raise SystemExit(main())
