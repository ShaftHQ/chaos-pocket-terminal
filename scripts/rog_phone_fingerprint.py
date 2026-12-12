#!/usr/bin/env python3
"""
rog_phone_fingerprint.py — Hardware-Lock & LAN Neighbor Discovery CLI for rog-pocket-term.

Runs read-only on Linux, Windows 11, and macOS (`Darwin`) workstations using Python 3.10+
standard library only (zero external pip dependencies).

Collects local hardware identity anchors and reachable LAN neighbor MAC metadata,
derives PBKDF2-HMAC-SHA256 (210,000..2,000,000 iterations, 256-bit output) salted locks
byte-for-byte identical to LockHashEngine.java, refuses silent placeholder OIDC identity
lockouts, and emits a zero-raw-PII `=== ROG-POCKET-TERM LOCK BUNDLE ===` JSON payload
safe to pipe directly into `scripts/provision_and_lock.py` (RETRO-CARBON-16).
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
import socket
import struct
import subprocess
import sys
from typing import Iterable, Iterator

PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256"
PBKDF2_ITERATIONS = 210_000
PBKDF2_MIN_ITERATIONS = 210_000
PBKDF2_MAX_ITERATIONS = 2_000_000
PBKDF2_DKLEN_BYTES = 32

TEST_PLACEHOLDER_GOOGLE_EMAIL = "owner@example.com"
TEST_PLACEHOLDER_GOOGLE_SUB = "100000000000000000000"

BUNDLE_BEGIN_MARKER = "=== ROG-POCKET-TERM LOCK BUNDLE ==="
BUNDLE_END_MARKER = "=== END ROG-POCKET-TERM LOCK BUNDLE ==="

ANDROID_SANDBOX_PLACEHOLDER_MAC = "02:00:00:00:00:00"
ZERO_MAC = "00:00:00:00:00:00"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"

# Unified 18-prefix virtual/tunnel/bridge NIC filter synchronized 1-to-1 with RogHardwareGuard.java
VIRTUAL_IFACE_PREFIXES = (
    "lo",
    "docker",
    "veth",
    "br-",
    "virbr",
    "vmnet",
    "vboxnet",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "podman",
    "cni",
    "utun",
    "awdl",
    "llw",
    "bridge",
)

# Representative mobile vendor IEEE OUI prefixes for factory ("Phone MAC") identification.
MOBILE_VENDOR_OUI_PREFIXES: frozenset[str] = frozenset(
    {
        "08:21:ef",
        "10:30:47",
        "14:49:e0",
        "1c:af:05",
        "24:4b:03",
        "24:fc:e5",
        "28:39:5e",
        "2c:ae:2b",
        "34:14:5f",
        "38:01:95",
        "3c:a1:0d",
        "40:4e:36",
        "48:49:c7",
        "50:77:05",
        "54:bd:79",
        "5c:e8:83",
        "60:a4:d0",
        "64:b3:10",
        "64:d0:d6",
        "68:27:37",
        "70:28:8b",
        "78:47:1d",
        "84:25:19",
        "88:36:6c",
        "8c:f5:a3",
        "94:35:0a",
        "9c:e6:5e",
        "a0:cc:2b",
        "a8:7c:01",
        "b4:ef:39",
        "bc:72:b1",
        "c0:bd:d1",
        "c8:14:79",
        "d0:22:be",
        "d8:55:75",
        "dc:74:a8",
        "e4:58:e7",
        "ec:1f:72",
        "f0:25:b7",
        "f4:7b:5e",
        "fc:a1:83",
    }
)


@dataclass(frozen=True)
class NicInfo:
    interface: str
    ipv4: str
    mac: str
    medium: str  # "wifi" | "ethernet" | "override"


@dataclass(frozen=True)
class NeighborEntry:
    ipv4: str
    mac: str
    interface: str
    state: str
    vendor_hint: str
    candidate_score: int


@dataclass(frozen=True)
class ReusedIdentitySeed:
    salt_hex: str
    google_identity_hash_hex: str
    pbkdf2_iterations: int | None
    oauth_client_id: str


@contextmanager
def _private_umask() -> Iterator[None]:
    prev = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(prev)


def _resolve_command(name: str, unix_fallbacks: tuple[str, ...] = ()) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in unix_fallbacks:
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def _safe_run(cmd: list[str], timeout_sec: float = 5.0) -> subprocess.CompletedProcess[str] | None:
    """Execute an external read-only helper command safely with bounded timeout."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout_sec)
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return None


def _pad_bsd_colon_mac(raw_mac: str) -> str:
    """BSD/macOS `arp -an` omits leading zeros on single-digit hex octets (e.g. `24:fc:e5:a:b:c`)."""
    stripped = raw_mac.strip()
    if ":" in stripped:
        parts = stripped.split(":")
        if len(parts) == 6 and all(1 <= len(p) <= 2 and all(ch in "0123456789abcdefABCDEF" for ch in p) for p in parts):
            return ":".join(p.zfill(2) for p in parts)
    return stripped


def normalize_mac(raw_mac: str, label: str = "MAC address") -> str:
    """Normalize any standard MAC representation into lowercase aa:bb:cc:dd:ee:ff."""
    padded = _pad_bsd_colon_mac(raw_mac)
    cleaned = re.sub(r"[^0-9a-fA-F]", "", padded).lower()
    if len(cleaned) != 12 or not re.fullmatch(r"[0-9a-f]{12}", cleaned):
        raise ValueError(f"Invalid {label} {raw_mac!r}: expected 6 hex octets (aa:bb:cc:dd:ee:ff).")

    octets = [cleaned[i : i + 2] for i in range(0, 12, 2)]
    normalized = ":".join(octets)

    if normalized in (ZERO_MAC, BROADCAST_MAC):
        raise ValueError(f"Invalid {label} {normalized!r}: zero or broadcast MAC cannot be used.")
    if normalized == ANDROID_SANDBOX_PLACEHOLDER_MAC:
        raise ValueError(
            f"Rejected {label} {normalized!r}: Android 10-16 returns 02:00:00:00:00:00 to unprivileged apps. "
            "Read the real Wi-Fi MAC on your Android device under Settings -> Connections -> Wi-Fi -> "
            "<Current SSID Gear> -> View more -> MAC address (or let ARP discovery detect it on LAN)."
        )
    first_octet = int(octets[0], 16)
    if (first_octet & 0x01) != 0:
        raise ValueError(f"Invalid {label} {normalized!r}: multicast bit is set (expected unicast station MAC).")

    return normalized


def is_locally_administered_mac(mac: str) -> bool:
    """Return True when IEEE 802 U/L bit (bit 1 of octet 0) indicates a locally-administered/randomized MAC."""
    first_octet = int(mac.split(":", 1)[0], 16)
    return (first_octet & 0x02) != 0


def classify_neighbor_mac(mac: str) -> tuple[str, int]:
    """Return (vendor_hint, candidate_score) for sorting mobile/handheld candidates."""
    prefix = mac[:8]
    if prefix in MOBILE_VENDOR_OUI_PREFIXES:
        return ("Mobile Vendor OUI (Device MAC mode)", 100)
    if is_locally_administered_mac(mac):
        return ("Mobile Private/Randomized MAC (Android per-SSID)", 80)
    return ("Standard OUI LAN Peer", 30)


def validate_pbkdf2_iterations(iterations: int) -> int:
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise ValueError("PBKDF2_ITERATIONS must be an integer.")
    if not (PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS):
        raise ValueError(
            f"PBKDF2_ITERATIONS must be within [{PBKDF2_MIN_ITERATIONS}..{PBKDF2_MAX_ITERATIONS}], got {iterations}."
        )
    return iterations


def pbkdf2_sha256_hex(salt_hex: str, payload: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """
    Derive 256-bit PBKDF2-HMAC-SHA256 hex digest matching Java LockHashEngine.java byte-for-byte:
      PBEKeySpec(payload.toCharArray(), hexToBytes(saltHex), iterations, 256)
      SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    """
    checked_iters = validate_pbkdf2_iterations(iterations)
    salt_bytes = bytes.fromhex(salt_hex)
    if len(salt_bytes) != 32:
        raise ValueError(f"Expected 32-byte (64-hex-char) salt, got {len(salt_bytes)} bytes.")
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        payload.encode("utf-8"),
        salt_bytes,
        checked_iters,
        dklen=PBKDF2_DKLEN_BYTES,
    )
    return dk.hex()


def _read_first_existing_text(paths: Iterable[Path]) -> str | None:
    for path in paths:
        try:
            if path.is_file():
                val = path.read_text(encoding="utf-8", errors="replace").strip()
                if val:
                    return val
        except OSError:
            continue
    return None


def _parse_darwin_ioreg_expert_device() -> tuple[str | None, str | None, str | None]:
    """Return (io_platform_uuid, model, board_id) from macOS `ioreg -rd1 -c IOPlatformExpertDevice`."""
    proc = _safe_run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
    if not proc or proc.returncode != 0:
        return None, None, None
    out = proc.stdout
    uuid_match = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
    model_match = re.search(r'"model"\s*=\s*<?"([^">]+)"?>?', out)
    board_match = re.search(r'"board-id"\s*=\s*<?"([^">]+)"?>?', out)
    return (
        uuid_match.group(1).strip() if uuid_match else None,
        model_match.group(1).strip() if model_match else None,
        board_match.group(1).strip() if board_match else None,
    )


def collect_machine_id(override: str | None = None) -> str:
    """Collect Linux `/etc/machine-id`, Windows `MachineGuid`, or macOS `IOPlatformUUID` (normalized lowercase)."""
    if override is not None:
        val = override.strip().lower()
        if not val:
            raise ValueError("--machine-id override cannot be empty.")
        return val

    sys_name = platform.system().lower()
    if sys_name == "linux":
        raw = _read_first_existing_text([Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")])
        if raw:
            return raw.strip().lower()
        raise RuntimeError("Could not read /etc/machine-id or /var/lib/dbus/machine-id on Linux host.")

    if sys_name == "windows":
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                guid, _ = winreg.QueryValueEx(key, "MachineGuid")
                if guid and str(guid).strip():
                    return str(guid).strip().lower()
        except Exception:
            pass

        proc = _safe_run(["reg", "query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
        if proc and proc.returncode == 0:
            match = re.search(r"MachineGuid\s+REG_SZ\s+(\S+)", proc.stdout)
            if match:
                return match.group(1).strip().lower()
        raise RuntimeError("Could not read Windows MachineGuid from HKLM\\SOFTWARE\\Microsoft\\Cryptography.")

    if sys_name == "darwin":
        uuid_val, _, _ = _parse_darwin_ioreg_expert_device()
        if uuid_val:
            return uuid_val.lower()
        sp_proc = _safe_run(["system_profiler", "SPHardwareDataType"])
        if sp_proc and sp_proc.returncode == 0:
            m = re.search(r"Hardware UUID:\s*(\S+)", sp_proc.stdout)
            if m:
                return m.group(1).strip().lower()
        raise RuntimeError("Could not read macOS IOPlatformUUID via ioreg or system_profiler.")

    raise RuntimeError(f"Unsupported OS {platform.system()!r}; pass --machine-id explicitly.")


def collect_dmi_identity(
    product_override: str | None = None,
    board_override: str | None = None,
) -> tuple[str, str]:
    """Collect hardware product_name and board_name across Linux DMI, Windows BIOS/CIM, and macOS Darwin."""
    product_name = product_override.strip() if product_override else None
    board_name = board_override.strip() if board_override else None

    sys_name = platform.system().lower()
    if sys_name == "linux":
        if not product_name:
            product_name = _read_first_existing_text(
                [
                    Path("/sys/devices/virtual/dmi/id/product_name"),
                    Path("/sys/class/dmi/id/product_name"),
                ]
            )
        if not board_name:
            board_name = _read_first_existing_text(
                [
                    Path("/sys/devices/virtual/dmi/id/board_name"),
                    Path("/sys/class/dmi/id/board_name"),
                ]
            )
    elif sys_name == "windows":
        if not product_name or not board_name:
            try:
                import winreg  # type: ignore[import-not-found]

                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"HARDWARE\DESCRIPTION\System\BIOS",
                ) as key:
                    if not product_name:
                        val, _ = winreg.QueryValueEx(key, "SystemProductName")
                        product_name = str(val).strip()
                    if not board_name:
                        val, _ = winreg.QueryValueEx(key, "BaseBoardProduct")
                        board_name = str(val).strip()
            except Exception:
                pass

        if not product_name:
            reg_proc = _safe_run(
                ["reg", "query", r"HKLM\HARDWARE\DESCRIPTION\System\BIOS", "/v", "SystemProductName"]
            )
            if reg_proc and reg_proc.returncode == 0:
                m = re.search(r"SystemProductName\s+REG_SZ\s+(.+)", reg_proc.stdout)
                if m and m.group(1).strip():
                    product_name = m.group(1).strip()

        if not board_name:
            reg_board = _safe_run(
                ["reg", "query", r"HKLM\HARDWARE\DESCRIPTION\System\BIOS", "/v", "BaseBoardProduct"]
            )
            if reg_board and reg_board.returncode == 0:
                m = re.search(r"BaseBoardProduct\s+REG_SZ\s+(.+)", reg_board.stdout)
                if m and m.group(1).strip():
                    board_name = m.group(1).strip()

        if not product_name:
            proc = _safe_run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_ComputerSystemProduct).Name",
                ]
            )
            if proc and proc.returncode == 0 and proc.stdout.strip():
                product_name = proc.stdout.strip()

        if not board_name:
            proc = _safe_run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_BaseBoard).Product",
                ]
            )
            if proc and proc.returncode == 0 and proc.stdout.strip():
                board_name = proc.stdout.strip()

    elif sys_name == "darwin":
        if not product_name or not board_name:
            _, io_model, io_board = _parse_darwin_ioreg_expert_device()
            if not product_name and io_model:
                product_name = io_model
            if not board_name and io_board:
                board_name = io_board
        if not product_name:
            sysctl_proc = _safe_run(["sysctl", "-n", "hw.model"])
            if sysctl_proc and sysctl_proc.returncode == 0 and sysctl_proc.stdout.strip():
                product_name = sysctl_proc.stdout.strip()

    if not product_name:
        raise RuntimeError(
            "Unable to read hardware product_name from Linux DMI, Windows BIOS/CIM, or macOS ioreg. "
            "Pass --product-name if running inside a restricted container."
        )
    return product_name, (board_name or product_name)


def _discover_outbound_ipv4() -> str | None:
    """Determine primary outbound IPv4 address via non-transmitting UDP connect."""
    for target in ("192.0.2.1", "1.1.1.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect((target, 80))
                ip = sock.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            continue
    return None


def _linux_default_route_iface(route_text: str | None = None) -> str | None:
    """
    Return the default-gateway interface from `/proc/net/route` sorted ascending by column 7 (`Metric`).
    Matches `KernelArpMacGate.java` multi-homed Wi-Fi + Ethernet route metric precedence.
    """
    if route_text is None:
        route_path = Path("/proc/net/route")
        if not route_path.is_file():
            return None
        try:
            route_text = route_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    candidates: list[tuple[int, int, str]] = []
    for idx, line in enumerate(route_text.splitlines()[1:]):
        parts = line.split()
        if len(parts) >= 8 and parts[1] == "00000000":
            try:
                flags = int(parts[3], 16)
                metric = int(parts[6])
            except ValueError:
                continue
            if flags & 0x2:  # RTF_GATEWAY
                candidates.append((metric, idx, parts[0]))

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1]))
    return candidates[0][2]


def _linux_ioctl_ipv4(iface: str) -> str | None:
    """Fallback SIOCGIFADDR (0x8915) ioctl IPv4 query when `ip` (iproute2) is not installed."""
    try:
        import fcntl

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            ifreq = struct.pack("256s", iface.encode("utf-8")[:15])
            res = fcntl.ioctl(sock.fileno(), 0x8915, ifreq)
            return socket.inet_ntoa(res[20:24])
    except Exception:
        return None


def _linux_ip_addr_map(interfaces: Iterable[str] = ()) -> dict[str, list[str]]:
    """Map interface name -> list of IPv4 addresses via `ip -4 -o addr show` or SIOCGIFADDR ioctl."""
    mapping: dict[str, list[str]] = {}
    ip_bin = _resolve_command("ip", ("/usr/sbin/ip", "/sbin/ip", "/bin/ip"))
    if ip_bin:
        proc = _safe_run([ip_bin, "-4", "-o", "addr", "show"])
        if proc and proc.returncode == 0:
            for line in proc.stdout.splitlines():
                match = re.match(r"^\d+:\s+([^\s:@]+)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)/\d+", line)
                if match:
                    iface, ipv4 = match.group(1), match.group(2)
                    mapping.setdefault(iface, []).append(ipv4)
            if mapping:
                return mapping

    for iface in interfaces:
        ipv4 = _linux_ioctl_ipv4(iface)
        if ipv4 and not ipv4.startswith("127."):
            mapping.setdefault(iface, []).append(ipv4)
    return mapping


def _darwin_wifi_interfaces() -> set[str]:
    wifi_devs: set[str] = set()
    proc = _safe_run(["networksetup", "-listallhardwareports"])
    if proc and proc.returncode == 0:
        current_is_wifi = False
        for line in proc.stdout.splitlines():
            stripped = line.strip()
            if stripped.startswith("Hardware Port:"):
                port_label = stripped.split(":", 1)[1].strip().lower()
                current_is_wifi = ("wi-fi" in port_label) or ("airport" in port_label)
            elif stripped.startswith("Device:") and current_is_wifi:
                wifi_devs.add(stripped.split(":", 1)[1].strip())
                current_is_wifi = False
    return wifi_devs


def _darwin_default_route_iface() -> str | None:
    proc = _safe_run(["route", "-n", "get", "default"])
    if proc and proc.returncode == 0:
        m = re.search(r"^\s*interface:\s*(\S+)", proc.stdout, re.MULTILINE)
        if m:
            return m.group(1).strip()
    return None


def collect_active_nic(
    iface_override: str | None = None,
    ip_override: str | None = None,
    mac_override: str | None = None,
) -> NicInfo:
    """Discover the active physical Wi-Fi / Ethernet NIC, IPv4 LAN address, and hardware MAC."""
    if iface_override and ip_override and mac_override:
        ipaddress.IPv4Address(ip_override)
        return NicInfo(
            interface=iface_override.strip(),
            ipv4=ip_override.strip(),
            mac=normalize_mac(mac_override, "Host NIC MAC"),
            medium="override",
        )

    sys_name = platform.system().lower()
    outbound_ip = ip_override.strip() if ip_override else _discover_outbound_ipv4()

    if sys_name == "linux":
        net_root = Path("/sys/class/net")
        iface_names = [p.name for p in sorted(net_root.iterdir(), key=lambda p: p.name)] if net_root.is_dir() else []
        ip_map = _linux_ip_addr_map(iface_names)
        default_iface = _linux_default_route_iface()
        candidates: list[NicInfo] = []

        if net_root.is_dir():
            for name in iface_names:
                entry = net_root / name
                if iface_override and name != iface_override:
                    continue
                if not iface_override and name.startswith(VIRTUAL_IFACE_PREFIXES):
                    continue
                addr_file = entry / "address"
                raw_mac = _read_first_existing_text([addr_file]) if not mac_override else mac_override
                if not raw_mac:
                    continue
                try:
                    mac = normalize_mac(raw_mac, f"{name} MAC")
                except ValueError:
                    continue

                iface_ips = [ip_override] if (ip_override and iface_override == name) else ip_map.get(name, [])
                if not iface_ips and outbound_ip and name == default_iface:
                    iface_ips = [outbound_ip]
                if not iface_ips and ip_override and not iface_override:
                    iface_ips = [ip_override]
                if not iface_ips:
                    continue

                is_wifi = (entry / "wireless").exists() or (entry / "phy80211").exists()
                medium = "wifi" if is_wifi else "ethernet"
                chosen_ip = outbound_ip if (outbound_ip in iface_ips) else iface_ips[0]
                candidates.append(NicInfo(interface=name, ipv4=chosen_ip, mac=mac, medium=medium))

        if candidates:
            candidates.sort(
                key=lambda c: (
                    c.ipv4 == outbound_ip,
                    c.interface == default_iface,
                    c.medium == "wifi",
                ),
                reverse=True,
            )
            selected = candidates[0]
            return NicInfo(
                interface=iface_override or selected.interface,
                ipv4=ip_override or selected.ipv4,
                mac=normalize_mac(mac_override, "Host NIC MAC") if mac_override else selected.mac,
                medium=selected.medium,
            )

    elif sys_name == "windows":
        ps_cmd = (
            "Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | "
            "ForEach-Object { "
            "$ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue "
            "| Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress; "
            "if ($ip) { \"$($_.Name)|$ip|$($_.MacAddress)|$($_.PhysicalMediaType)\" } }"
        )
        proc = _safe_run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        win_candidates: list[NicInfo] = []
        if proc and proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = [p.strip() for p in line.strip().split("|")]
                if len(parts) >= 3 and parts[1] and parts[2]:
                    name, ipv4, raw_mac = parts[0], parts[1], parts[2]
                    if iface_override and name != iface_override:
                        continue
                    if not iface_override and name.lower().startswith(VIRTUAL_IFACE_PREFIXES):
                        continue
                    try:
                        mac = normalize_mac(mac_override or raw_mac, f"{name} MAC")
                    except ValueError:
                        continue
                    media_raw = parts[3].lower() if len(parts) > 3 else ""
                    medium = (
                        "wifi"
                        if ("802.11" in media_raw or "wi-fi" in name.lower() or "wlan" in name.lower())
                        else "ethernet"
                    )
                    win_candidates.append(NicInfo(interface=name, ipv4=ip_override or ipv4, mac=mac, medium=medium))

        if win_candidates:
            win_candidates.sort(key=lambda c: (c.ipv4 == outbound_ip, c.medium == "wifi"), reverse=True)
            return win_candidates[0]

    elif sys_name == "darwin":
        ifconfig_bin = _resolve_command("ifconfig", ("/sbin/ifconfig", "/usr/sbin/ifconfig"))
        proc = _safe_run([ifconfig_bin]) if ifconfig_bin else None
        if proc and proc.returncode == 0:
            default_iface = _darwin_default_route_iface()
            wifi_ifaces = _darwin_wifi_interfaces()
            mac_candidates: list[NicInfo] = []

            cur_name: str | None = None
            cur_mac: str | None = None
            cur_ips: list[str] = []

            def _flush_darwin_iface() -> None:
                if not cur_name:
                    return
                if iface_override and cur_name != iface_override:
                    return
                if not iface_override and cur_name.startswith(VIRTUAL_IFACE_PREFIXES):
                    return
                eff_raw_mac = mac_override or cur_mac
                if not eff_raw_mac:
                    return
                try:
                    mac = normalize_mac(eff_raw_mac, f"{cur_name} MAC")
                except ValueError:
                    return
                ips = [ip_override] if (ip_override and iface_override == cur_name) else list(cur_ips)
                if not ips and ip_override and not iface_override:
                    ips = [ip_override]
                if not ips:
                    return
                chosen_ip = outbound_ip if (outbound_ip in ips) else ips[0]
                medium = "wifi" if (cur_name in wifi_ifaces or (not wifi_ifaces and cur_name == "en0")) else "ethernet"
                mac_candidates.append(NicInfo(interface=cur_name, ipv4=chosen_ip, mac=mac, medium=medium))

            for raw_line in proc.stdout.splitlines():
                hdr = re.match(r"^([A-Za-z0-9_.-]+):\s+flags=", raw_line)
                if hdr:
                    _flush_darwin_iface()
                    cur_name = hdr.group(1)
                    cur_mac = None
                    cur_ips = []
                    continue
                m_ether = re.match(r"^\s*ether\s+([0-9a-fA-F:]+)", raw_line)
                if m_ether:
                    cur_mac = m_ether.group(1)
                    continue
                m_inet = re.match(r"^\s*inet\s+(\d+\.\d+\.\d+\.\d+)\b", raw_line)
                if m_inet:
                    ip_val = m_inet.group(1)
                    if not ip_val.startswith(("127.", "169.254.")):
                        cur_ips.append(ip_val)
            _flush_darwin_iface()

            if mac_candidates:
                mac_candidates.sort(
                    key=lambda c: (
                        c.ipv4 == outbound_ip,
                        c.interface == default_iface,
                        c.medium == "wifi",
                    ),
                    reverse=True,
                )
                return mac_candidates[0]

    raise RuntimeError(
        "Could not auto-detect active physical Wi-Fi/Ethernet NIC with IPv4 address. "
        "Ensure Wi-Fi/LAN is connected or pass --rog-iface, --rog-ip, and --rog-mac."
    )


def _warm_neighbor_arp(target_ip: str) -> None:
    """Trigger kernel ARP resolution for target_ip using an unprivileged UDP probe + 1-packet ping."""
    ipaddress.IPv4Address(target_ip)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.25)
            sock.sendto(b"\x00", (target_ip, 9))
    except OSError:
        pass

    ping_bin = _resolve_command("ping", ("/bin/ping", "/usr/bin/ping", "/sbin/ping"))
    if ping_bin:
        sys_name = platform.system().lower()
        if sys_name == "windows":
            ping_cmd = [ping_bin, "-n", "1", "-w", "600", target_ip]
        elif sys_name == "darwin":
            ping_cmd = [ping_bin, "-c", "1", "-W", "600", target_ip]
        else:
            ping_cmd = [ping_bin, "-c", "1", "-W", "1", target_ip]
        _safe_run(ping_cmd)


def parse_linux_arp_and_neigh(
    *,
    rog_iface: str | None = None,
    proc_arp_text: str = "",
    ip_neigh_text: str = "",
) -> dict[str, tuple[str, str, str]]:
    """Parse `/proc/net/arp` and `ip -4 neigh show` lines into `{ipv4: (mac, dev, state)}`."""
    merged: dict[str, tuple[str, str, str]] = {}

    if proc_arp_text:
        for line in proc_arp_text.splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 6:
                ipv4, flags_hex, raw_mac, dev = cols[0], cols[2], cols[3], cols[5]
                if rog_iface and dev != rog_iface:
                    continue
                try:
                    flags = int(flags_hex, 16)
                    if (flags & 0x2) == 0:  # ATF_COM
                        continue
                    mac = normalize_mac(raw_mac)
                    ipaddress.IPv4Address(ipv4)
                    merged[ipv4] = (mac, dev, "ARP_COMPLETE")
                except ValueError:
                    continue

    if ip_neigh_text:
        for line in ip_neigh_text.splitlines():
            match = re.match(
                r"^(\d+\.\d+\.\d+\.\d+)\s+(?:dev\s+(\S+)\s+)?lladdr\s+([0-9a-fA-F:.-]+)\s+(\S+)",
                line.strip(),
            )
            if not match:
                continue
            ipv4, dev_opt, raw_mac, state = match.groups()
            dev = dev_opt or rog_iface or "lan"
            if rog_iface and dev_opt and dev_opt != rog_iface:
                continue
            if state.upper() in ("FAILED", "INCOMPLETE", "NOARP"):
                continue
            try:
                mac = normalize_mac(raw_mac)
                ipaddress.IPv4Address(ipv4)
                merged[ipv4] = (mac, dev, state.upper())
            except ValueError:
                continue

    return merged


def parse_darwin_arp(
    arp_text: str,
    rog_iface: str | None = None,
) -> dict[str, tuple[str, str, str]]:
    """Parse macOS/BSD `arp -an` lines into `{ipv4: (mac, dev, state)}`."""
    merged: dict[str, tuple[str, str, str]] = {}
    for line in arp_text.splitlines():
        if "(incomplete)" in line.lower():
            continue
        match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)", line)
        if not match:
            continue
        ipv4, raw_mac, dev = match.groups()
        if rog_iface and dev != rog_iface:
            continue
        try:
            ip_obj = ipaddress.IPv4Address(ipv4)
            if ip_obj.is_multicast or ipv4.endswith(".255"):
                continue
            mac = normalize_mac(raw_mac)
            state = "PERMANENT" if "permanent" in line.lower() else "REACHABLE"
            merged[ipv4] = (mac, dev, state)
        except ValueError:
            continue
    return merged


def collect_lan_neighbors(
    rog_iface: str | None = None,
    probe_ip: str | None = None,
    proc_arp_path: Path = Path("/proc/net/arp"),
) -> list[NeighborEntry]:
    """
    Collect reachable IPv4 LAN neighbors across Linux (`/proc/net/arp` + `ip neigh show`),
    Windows 11 (`arp -a`), and macOS (`arp -an`).
    """
    if probe_ip:
        _warm_neighbor_arp(probe_ip)

    merged: dict[str, tuple[str, str, str]] = {}
    sys_name = platform.system().lower()

    if sys_name == "linux":
        proc_arp_text = ""
        if proc_arp_path.is_file():
            try:
                proc_arp_text = proc_arp_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                proc_arp_text = ""

        ip_neigh_text = ""
        ip_bin = _resolve_command("ip", ("/usr/sbin/ip", "/sbin/ip", "/bin/ip"))
        if ip_bin:
            proc = _safe_run([ip_bin, "-4", "neigh", "show"])
            if proc and proc.returncode == 0:
                ip_neigh_text = proc.stdout

        merged = parse_linux_arp_and_neigh(
            rog_iface=rog_iface,
            proc_arp_text=proc_arp_text,
            ip_neigh_text=ip_neigh_text,
        )

    elif sys_name == "windows":
        proc = _safe_run(["arp", "-a"])
        if proc and proc.returncode == 0:
            for line in proc.stdout.splitlines():
                match = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\S+)", line)
                if not match:
                    continue
                ipv4, raw_mac, arp_type = match.groups()
                if arp_type.lower() == "invalid":
                    continue
                try:
                    ip_obj = ipaddress.IPv4Address(ipv4)
                    if ip_obj.is_multicast or ipv4.endswith(".255"):
                        continue
                    mac = normalize_mac(raw_mac)
                    merged[ipv4] = (mac, rog_iface or "lan", arp_type.upper())
                except ValueError:
                    continue

    elif sys_name == "darwin":
        arp_bin = _resolve_command("arp", ("/usr/sbin/arp", "/sbin/arp"))
        proc = _safe_run([arp_bin, "-an"]) if arp_bin else None
        if proc and proc.returncode == 0:
            merged = parse_darwin_arp(proc.stdout, rog_iface=rog_iface)

    entries: list[NeighborEntry] = []
    state_bonus = {"REACHABLE": 15, "DELAY": 12, "PERMANENT": 10, "ARP_COMPLETE": 8, "DYNAMIC": 8, "STALE": 5}
    for ipv4, (mac, dev, state) in merged.items():
        vendor_hint, base_score = classify_neighbor_mac(mac)
        score = base_score + state_bonus.get(state, 0)
        entries.append(
            NeighborEntry(
                ipv4=ipv4,
                mac=mac,
                interface=dev,
                state=state,
                vendor_hint=vendor_hint,
                candidate_score=score,
            )
        )

    entries.sort(key=lambda e: (-e.candidate_score, ipaddress.IPv4Address(e.ipv4)))
    return entries


def _render_neighbors_table(neighbors: list[NeighborEntry]) -> None:
    print("\n[rog-phone-fingerprint] Active Reachable LAN Neighbors:", file=sys.stderr)
    if not neighbors:
        print("  (No active ARP/neighbor entries found on the active LAN interface.)", file=sys.stderr)
        print(
            "  Tip: Unlock your Android device on the same Wi-Fi and pass --phone-ip <PHONE_LAN_IP> "
            "or --phone-mac <AA:BB:CC:DD:EE:FF>.",
            file=sys.stderr,
        )
        return

    print(
        f"  {'#':<3} {'IPv4 Address':<16} {'Hardware/SSID MAC':<19} {'Iface':<10} {'State':<13} {'Candidate Classification'}",
        file=sys.stderr,
    )
    print("  " + "-" * 96, file=sys.stderr)
    for idx, entry in enumerate(neighbors, start=1):
        marker = "*" if entry.candidate_score >= 80 else " "
        print(
            f" {marker}{idx:<3} {entry.ipv4:<16} {entry.mac:<19} {entry.interface:<10} {entry.state:<13} {entry.vendor_hint}",
            file=sys.stderr,
        )
    print(
        "  (* = Highlighted mobile vendor OUI or Android per-SSID mobile candidate)\n",
        file=sys.stderr,
    )


def resolve_phone_mac(
    phone_mac_arg: str | None,
    phone_ip_arg: str | None,
    neighbors: list[NeighborEntry],
    non_interactive: bool,
) -> str:
    """Resolve and normalize the authorized Android device Wi-Fi MAC address."""
    if phone_mac_arg:
        return normalize_mac(phone_mac_arg, "Phone Wi-Fi MAC")

    if phone_ip_arg:
        target_ip = str(ipaddress.IPv4Address(phone_ip_arg.strip()))
        for entry in neighbors:
            if entry.ipv4 == target_ip:
                print(
                    f"[rog-phone-fingerprint] Resolved --phone-ip {target_ip} -> MAC resolved via kernel ARP ({entry.state}).",
                    file=sys.stderr,
                )
                return entry.mac
        raise RuntimeError(
            f"Could not resolve MAC for --phone-ip {target_ip} in /proc/net/arp or `ip neigh show`. "
            "Verify your Android device is awake on the same Wi-Fi subnet (AP client isolation disabled), "
            "or pass --phone-mac directly from Android Wi-Fi settings."
        )

    _render_neighbors_table(neighbors)

    if non_interactive or not sys.stdin.isatty():
        raise RuntimeError(
            "No --phone-mac or --phone-ip supplied in non-interactive mode. "
            "Re-run with `--phone-ip <PHONE_LAN_IP>` or `--phone-mac <AA:BB:CC:DD:EE:FF>`."
        )

    prompt = (
        f"Select your Android device neighbor number [1-{len(neighbors)}] or paste its Wi-Fi MAC (aa:bb:cc:dd:ee:ff): "
        if neighbors
        else "Paste your Android device Wi-Fi MAC (aa:bb:cc:dd:ee:ff): "
    )
    sys.stderr.write(prompt)
    sys.stderr.flush()
    choice = sys.stdin.readline().strip()
    if neighbors and choice.isdigit():
        idx = int(choice)
        if 1 <= idx <= len(neighbors):
            return neighbors[idx - 1].mac
        raise ValueError(f"Selection {idx} out of range [1..{len(neighbors)}].")
    return normalize_mac(choice, "Phone Wi-Fi MAC")


def resolve_phone_device_anchor(
    phone_mac: str,
    android_id: str | None,
    phone_seal: str | None,
    phone_serial: str | None = None,
) -> tuple[str, str]:
    """
    Return (secret_payload_for_hash, redacted_binding_mode_label).
    Priority: --phone-serial > --phone-seal > --android-id > normalized phone_mac fallback.
    """
    provided = sum(1 for x in (phone_serial, phone_seal, android_id) if x)
    if provided > 1:
        raise ValueError("Pass only one of --phone-serial, --phone-seal, or --android-id.")
    if phone_serial:
        cleaned = phone_serial.strip().upper()
        if not re.fullmatch(r"[A-Z0-9]{6,32}", cleaned):
            raise ValueError(
                "--phone-serial must be 6-32 alphanumeric characters (from Settings -> About phone -> Status information)."
            )
        return cleaned, "phone_serial_strongbox"
    if phone_seal:
        cleaned = phone_seal.strip()
        if len(cleaned) < 8:
            raise ValueError("--phone-seal must be at least 8 characters long.")
        return cleaned, "phone_seal"
    if android_id:
        cleaned = android_id.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{16}", cleaned):
            raise ValueError("--android-id must be an exact 16-character hexadecimal Settings.Secure.ANDROID_ID.")
        return cleaned, "android_id"
    return phone_mac, "phone_mac_fallback"


def load_reused_identity_seed(source_path: Path) -> ReusedIdentitySeed:
    """
    Load `INSTALLATION_SALT_HEX` and `ALLOWED_GOOGLE_IDENTITY_HASH` from an existing
    Lock Bundle JSON (raw or banner-wrapped) or sealed `rogterm-lock.properties`.
    """
    if not source_path.is_file():
        raise ValueError(f"--reuse-identity-from file does not exist: {source_path}")
    raw = source_path.read_text(encoding="utf-8").strip()

    mapping: dict[str, object] = {}
    if BUNDLE_BEGIN_MARKER in raw or raw.startswith("{"):
        json_block = raw
        if BUNDLE_BEGIN_MARKER in json_block:
            json_block = json_block.split(BUNDLE_BEGIN_MARKER, 1)[1].split(BUNDLE_END_MARKER, 1)[0].strip()
        loaded = json.loads(json_block)
        if not isinstance(loaded, dict):
            raise ValueError(f"Expected JSON object in {source_path}.")
        mapping = loaded
    else:
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "!")):
                continue
            if "=" in stripped:
                k, v = stripped.split("=", 1)
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
            else:
                continue
            mapping[k.strip()] = v.strip().replace("\\:", ":").replace("\\=", "=").replace("\\\\", "\\")

    salt = str(mapping.get("INSTALLATION_SALT_HEX", "")).strip().lower()
    gid_hash = str(
        mapping.get("ALLOWED_GOOGLE_IDENTITY_HASH") or mapping.get("ALLOWED_GOOGLE_EMAIL_HASH") or ""
    ).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", salt):
        raise ValueError(f"{source_path} is missing a valid 64-hex INSTALLATION_SALT_HEX.")
    if not re.fullmatch(r"[0-9a-f]{64}", gid_hash):
        raise ValueError(f"{source_path} is missing a valid 64-hex ALLOWED_GOOGLE_IDENTITY_HASH.")

    raw_iters = mapping.get("PBKDF2_ITERATIONS")
    parsed_iters = validate_pbkdf2_iterations(int(str(raw_iters))) if raw_iters is not None else None
    oauth_cid = str(mapping.get("GOOGLE_OAUTH_CLIENT_ID", "")).strip()
    return ReusedIdentitySeed(
        salt_hex=salt,
        google_identity_hash_hex=gid_hash,
        pbkdf2_iterations=parsed_iters,
        oauth_client_id=oauth_cid,
    )


def resolve_google_identity_inputs(
    *,
    google_email_arg: str | None,
    google_sub_arg: str | None,
    reuse_identity_from: Path | None,
    test_placeholder_identity: bool,
    non_interactive: bool,
) -> tuple[str | None, str | None, ReusedIdentitySeed | None]:
    """
    Prevent silent placeholder lockout (RETRO-CARBON-16): require explicit `--google-email` + `--google-sub`
    (or `ROGTERM_OWNER_EMAIL` + `ROGTERM_OWNER_GOOGLE_SUB`), `--reuse-identity-from`, interactive TTY entry,
    or explicit `--test-placeholder-identity`.
    """
    if reuse_identity_from is not None:
        if test_placeholder_identity:
            raise ValueError("Cannot combine --reuse-identity-from with --test-placeholder-identity.")
        return None, None, load_reused_identity_seed(reuse_identity_from)

    if test_placeholder_identity:
        return TEST_PLACEHOLDER_GOOGLE_EMAIL, TEST_PLACEHOLDER_GOOGLE_SUB, None

    email = (google_email_arg or os.environ.get("ROGTERM_OWNER_EMAIL") or "").strip()
    sub = (google_sub_arg or os.environ.get("ROGTERM_OWNER_GOOGLE_SUB") or "").strip()

    if (not email or not sub) and not non_interactive and sys.stdin.isatty():
        if not email:
            sys.stderr.write("Enter authorized Google account email: ")
            sys.stderr.flush()
            email = sys.stdin.readline().strip()
        if not sub:
            sys.stderr.write("Enter authorized Google OIDC numeric subject (`sub`): ")
            sys.stderr.flush()
            sub = sys.stdin.readline().strip()

    if not email or not sub:
        raise RuntimeError(
            "Missing authorized Google OIDC identity (--google-email and --google-sub). "
            "Refusing to silently seal a placeholder identity that would lock you out. "
            "Pass `--google-email <OWNER_EMAIL> --google-sub <OWNER_SUB>` (or set ROGTERM_OWNER_EMAIL / "
            "ROGTERM_OWNER_GOOGLE_SUB), pass `--reuse-identity-from <OLD_BUNDLE_OR_LOCK_PROPS>` when rotating keys, "
            "or pass `--test-placeholder-identity` strictly for offline synthetic testing."
        )

    return email, sub, None


def build_lock_bundle(
    *,
    rog_mac: str,
    machine_id: str,
    product_name: str,
    board_name: str,
    rog_lan_ip: str,
    rog_iface: str,
    rog_medium: str,
    phone_mac: str,
    phone_device_payload: str,
    phone_binding_mode: str,
    google_sub: str | None = None,
    google_email: str | None = None,
    oauth_client_id: str = "",
    internet_endpoint: str = "",
    salt_hex: str | None = None,
    iterations: int = PBKDF2_ITERATIONS,
    precomputed_google_identity_hash: str | None = None,
) -> dict[str, object]:
    """
    Compute the 4 salted PBKDF2-HMAC-SHA256 hardware/identity locks and return a redacted
    JSON-serializable bundle containing ZERO raw hardware IDs, MACs, or identity strings.
    """
    checked_iters = validate_pbkdf2_iterations(iterations)
    normalized_rog_mac = normalize_mac(rog_mac, "Host NIC MAC")
    normalized_phone_mac = normalize_mac(phone_mac, "Phone Wi-Fi MAC")
    clean_machine_id = machine_id.strip().lower()
    clean_product = product_name.strip()
    clean_board = board_name.strip()

    if not clean_machine_id:
        raise ValueError("machine_id cannot be empty.")
    if not clean_product:
        raise ValueError("product_name cannot be empty.")

    clean_oauth_client_id = oauth_client_id.strip()
    if clean_oauth_client_id and not clean_oauth_client_id.endswith(".apps.googleusercontent.com"):
        raise ValueError(
            f"Invalid --oauth-client-id {clean_oauth_client_id!r}: must end with '.apps.googleusercontent.com'."
        )

    effective_salt = salt_hex.strip().lower() if salt_hex else secrets.token_hex(32)
    if not re.fullmatch(r"[0-9a-f]{64}", effective_salt):
        raise ValueError("--salt-hex must be an exact 64-character (32-byte) hexadecimal string.")

    if precomputed_google_identity_hash is not None:
        clean_gid_hash = precomputed_google_identity_hash.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", clean_gid_hash):
            raise ValueError("precomputed_google_identity_hash must be an exact 64-character hex string.")
        google_id_hash = clean_gid_hash
    else:
        clean_sub = (google_sub or "").strip()
        clean_email = (google_email or "").strip().lower()
        if not re.fullmatch(r"\d{10,30}", clean_sub):
            raise ValueError(
                f"Invalid Google OIDC subject `sub` {clean_sub!r}: expected numeric OIDC subject identifier."
            )
        if "@" not in clean_email or "." not in clean_email.split("@", 1)[1]:
            raise ValueError(f"Invalid Google email address {google_email!r}.")
        google_id_payload = f"{clean_sub}|{clean_email}"
        google_id_hash = pbkdf2_sha256_hex(effective_salt, google_id_payload, checked_iters)

    # Exact LockHashEngine.java canonical input payload:
    rog_hw_payload = f"{normalized_rog_mac}|{clean_machine_id}|{clean_product}"

    rog_hw_hash = pbkdf2_sha256_hex(effective_salt, rog_hw_payload, checked_iters)
    phone_mac_hash = pbkdf2_sha256_hex(effective_salt, normalized_phone_mac, checked_iters)
    phone_dev_hash = pbkdf2_sha256_hex(effective_salt, phone_device_payload, checked_iters)

    model_label = (
        clean_product
        if (not clean_board or clean_board == clean_product)
        else f"{clean_product} ({clean_board})"
    )

    return {
        "SCHEMA_VERSION": "1.0",
        "GENERATED_AT_UTC": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ROG_MODEL_LABEL": model_label,
        "ROG_PRODUCT_NAME": clean_product,
        "ROG_LAN_IP": str(ipaddress.IPv4Address(rog_lan_ip.strip())),
        "ROG_INTERNET_ENDPOINT": internet_endpoint.strip(),
        "ROG_NIC_INTERFACE": rog_iface.strip(),
        "ROG_NIC_MEDIUM": rog_medium,
        "PHONE_MAC_RANDOMIZED_LAA": is_locally_administered_mac(normalized_phone_mac),
        "PHONE_DEVICE_BINDING_MODE": phone_binding_mode,
        "GOOGLE_OAUTH_CLIENT_ID": clean_oauth_client_id,
        "PBKDF2_ALGORITHM": PBKDF2_ALGORITHM,
        "PBKDF2_ITERATIONS": checked_iters,
        "INSTALLATION_SALT_HEX": effective_salt,
        "ROG_HARDWARE_LOCK_HASH": rog_hw_hash,
        "ALLOWED_PHONE_MAC_HASH": phone_mac_hash,
        "ALLOWED_PHONE_DEVICE_HASH": phone_dev_hash,
        "ALLOWED_GOOGLE_IDENTITY_HASH": google_id_hash,
    }


def write_private_file(path: Path, content: str) -> None:
    """
    Atomically write sensitive lock bundle file with owner-only 0600 permissions
    using `umask 077`, `O_CREAT | O_EXCL` temp file, `os.fsync()`, and `os.replace()`.
    """
    if path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked lock bundle file: {path}")
    parent = path.parent
    if parent.is_symlink():
        raise RuntimeError(f"Refusing to write inside symlinked parent directory: {parent}")

    payload = content.encode("utf-8")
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
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only hardware & LAN neighbor fingerprint generator for rog-pocket-term. "
            "Outputs ONLY salted PBKDF2-HMAC-SHA256 hashes so raw machine-id, identity, "
            "and MAC addresses never leave your workstation."
        )
    )
    parser.add_argument("--phone-ip", help="Android device IPv4 LAN address (resolves MAC via kernel ARP).")
    parser.add_argument("--phone-mac", help="Android device Wi-Fi MAC address (aa:bb:cc:dd:ee:ff).")
    parser.add_argument("--android-id", help="Optional 16-hex-char Android Settings.Secure.ANDROID_ID.")
    parser.add_argument(
        "--phone-serial",
        help="Device serial number from Android Settings -> About phone -> Status information (normalized uppercase; never emitted in plaintext).",
    )
    parser.add_argument(
        "--internet-endpoint",
        default="",
        help="Optional default Internet WSS tunnel URL (wss://...) or WAN/Tailscale host for remote 5G access.",
    )
    parser.add_argument("--phone-seal", help="Optional high-entropy phone application seal secret.")
    parser.add_argument(
        "--google-email",
        default=None,
        help="Authorized Google account email (or set ROGTERM_OWNER_EMAIL).",
    )
    parser.add_argument(
        "--google-sub",
        default=None,
        help="Authorized Google OIDC immutable numeric subject `sub` (or set ROGTERM_OWNER_GOOGLE_SUB).",
    )
    parser.add_argument(
        "--reuse-identity-from",
        type=Path,
        help="Reuse INSTALLATION_SALT_HEX + ALLOWED_GOOGLE_IDENTITY_HASH from an existing Lock Bundle or rogterm-lock.properties.",
    )
    parser.add_argument(
        "--test-placeholder-identity",
        action="store_true",
        help="Explicitly seal synthetic test placeholder OIDC identity (owner@example.com) strictly for offline CI/testing.",
    )
    parser.add_argument(
        "--oauth-client-id",
        default="",
        help="Optional Google Cloud Android OAuth 2.0 Client ID (<id>.apps.googleusercontent.com).",
    )
    parser.add_argument(
        "--pbkdf2-iterations",
        type=int,
        default=None,
        help=f"PBKDF2-HMAC-SHA256 iteration count in [{PBKDF2_MIN_ITERATIONS}..{PBKDF2_MAX_ITERATIONS}] (default: {PBKDF2_ITERATIONS}).",
    )
    parser.add_argument("--rog-iface", help="Optional explicit workstation physical network interface name.")
    parser.add_argument("--rog-ip", help="Optional explicit workstation LAN IPv4 override.")
    parser.add_argument("--rog-mac", help="Optional explicit workstation NIC hardware MAC override.")
    parser.add_argument("--machine-id", help="Optional machine-id override (for deterministic CI/self-tests).")
    parser.add_argument("--product-name", help="Optional DMI/BIOS product_name override (for deterministic CI/self-tests).")
    parser.add_argument("--board-name", help="Optional DMI/BIOS board_name override.")
    parser.add_argument("--salt-hex", help="Optional 64-hex-char installation salt override (default: CSPRNG 32B).")
    parser.add_argument("--json-out", type=Path, help="Optional file path to save the redacted JSON lock bundle (0600).")
    parser.add_argument(
        "--list-neighbors",
        action="store_true",
        help="List active reachable LAN neighbors (highlighting mobile/Android candidates) and exit.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Never prompt on stdin; exit non-zero if required flags are omitted.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    with _private_umask():
        try:
            nic = collect_active_nic(
                iface_override=args.rog_iface,
                ip_override=args.rog_ip,
                mac_override=args.rog_mac,
            )
            neighbors: list[NeighborEntry] = []
            if args.list_neighbors or not args.phone_mac:
                neighbors = collect_lan_neighbors(rog_iface=nic.interface, probe_ip=args.phone_ip)

            if args.list_neighbors:
                _render_neighbors_table(neighbors)
                return 0

            google_email, google_sub, reused_seed = resolve_google_identity_inputs(
                google_email_arg=args.google_email,
                google_sub_arg=args.google_sub,
                reuse_identity_from=args.reuse_identity_from,
                test_placeholder_identity=args.test_placeholder_identity,
                non_interactive=args.non_interactive,
            )

            effective_salt = args.salt_hex
            effective_iters = args.pbkdf2_iterations if args.pbkdf2_iterations is not None else PBKDF2_ITERATIONS
            effective_oauth_cid = args.oauth_client_id
            precomputed_gid_hash: str | None = None

            if reused_seed is not None:
                if args.salt_hex and args.salt_hex.strip().lower() != reused_seed.salt_hex:
                    raise ValueError(
                        "Cannot combine --reuse-identity-from with a different --salt-hex because "
                        "ALLOWED_GOOGLE_IDENTITY_HASH is cryptographically bound to INSTALLATION_SALT_HEX."
                    )
                if (
                    args.pbkdf2_iterations is not None
                    and reused_seed.pbkdf2_iterations is not None
                    and args.pbkdf2_iterations != reused_seed.pbkdf2_iterations
                ):
                    raise ValueError(
                        "Cannot combine --reuse-identity-from with a different --pbkdf2-iterations than the source file."
                    )
                effective_salt = reused_seed.salt_hex
                if reused_seed.pbkdf2_iterations is not None:
                    effective_iters = reused_seed.pbkdf2_iterations
                if not effective_oauth_cid and reused_seed.oauth_client_id:
                    effective_oauth_cid = reused_seed.oauth_client_id
                precomputed_gid_hash = reused_seed.google_identity_hash_hex

            machine_id = collect_machine_id(override=args.machine_id)
            product_name, board_name = collect_dmi_identity(
                product_override=args.product_name,
                board_override=args.board_name,
            )
            phone_mac = resolve_phone_mac(
                phone_mac_arg=args.phone_mac,
                phone_ip_arg=args.phone_ip,
                neighbors=neighbors,
                non_interactive=args.non_interactive,
            )
            if phone_mac == nic.mac:
                raise ValueError("Phone Wi-Fi MAC cannot be identical to the workstation host NIC MAC.")

            if is_locally_administered_mac(phone_mac):
                print(
                    "[rog-phone-fingerprint] Note: Selected phone MAC uses Android per-SSID Randomized MAC "
                    "(locally administered bit set). Android keeps this MAC stable for this SSID unless you tap "
                    "'Forget network'. For permanent factory hardware MAC binding across router resets, set "
                    "Wi-Fi -> <SSID Gear> -> View more -> MAC address type -> 'Phone MAC' before sealing.",
                    file=sys.stderr,
                )

            phone_device_payload, binding_mode = resolve_phone_device_anchor(
                phone_mac=phone_mac,
                android_id=args.android_id,
                phone_seal=args.phone_seal,
                phone_serial=args.phone_serial,
            )

            bundle = build_lock_bundle(
                rog_mac=nic.mac,
                machine_id=machine_id,
                product_name=product_name,
                board_name=board_name,
                rog_lan_ip=nic.ipv4,
                rog_iface=nic.interface,
                rog_medium=nic.medium,
                phone_mac=phone_mac,
                phone_device_payload=phone_device_payload,
                phone_binding_mode=binding_mode,
                google_sub=google_sub,
                google_email=google_email,
                oauth_client_id=effective_oauth_cid,
                internet_endpoint=args.internet_endpoint,
                salt_hex=effective_salt,
                iterations=effective_iters,
                precomputed_google_identity_hash=precomputed_gid_hash,
            )

            formatted_json = json.dumps(bundle, indent=2)
            if args.json_out:
                write_private_file(args.json_out, formatted_json + "\n")
                print(f"[rog-phone-fingerprint] Wrote lock bundle (0600) to {args.json_out}", file=sys.stderr)

            print(BUNDLE_BEGIN_MARKER)
            print(formatted_json)
            print(BUNDLE_END_MARKER)
            return 0

        except (ValueError, RuntimeError, json.JSONDecodeError) as exc:
            print(f"[rog-phone-fingerprint] ERROR: {exc}", file=sys.stderr)
            return 2


if __name__ == "__main__":
    raise SystemExit(main())
