#!/usr/bin/env python3
"""
rog_phone_fingerprint.py — Hardware-Lock & LAN Neighbor Discovery CLI for rog-pocket-term.

Runs read-only on ASUS ROG Zephyrus G14 (Linux Mint / Ubuntu / Fedora or Windows 11)
using Python 3.10+ standard library only (zero external pip dependencies).

Collects local hardware identity anchors and reachable LAN neighbor MAC metadata,
derives PBKDF2-HMAC-SHA256 (210,000 iterations, 256-bit output) salted locks
byte-for-byte identical to LockHashEngine.java, and emits a zero-raw-PII
`=== ROG-POCKET-TERM LOCK BUNDLE ===` JSON payload safe to share or pipe directly
into `scripts/provision_and_lock.py`.
"""

from __future__ import annotations

import argparse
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
from typing import Iterable

PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256"
PBKDF2_ITERATIONS = 210_000
PBKDF2_DKLEN_BYTES = 32

DEFAULT_GOOGLE_EMAIL = os.environ.get("ROGTERM_OWNER_EMAIL", "owner@example.com")
DEFAULT_GOOGLE_SUB = os.environ.get("ROGTERM_OWNER_GOOGLE_SUB", "100000000000000000000")

BUNDLE_BEGIN_MARKER = "=== ROG-POCKET-TERM LOCK BUNDLE ==="
BUNDLE_END_MARKER = "=== END ROG-POCKET-TERM LOCK BUNDLE ==="

ANDROID_SANDBOX_PLACEHOLDER_MAC = "02:00:00:00:00:00"
ZERO_MAC = "00:00:00:00:00:00"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"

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
)

# Representative Samsung Electronics IEEE OUI prefixes for factory ("Phone MAC") identification.
# Note: Android 10-16 / One UI 7-8 defaults to per-SSID Randomized MACs (locally administered bit set),
# which are also detected and highlighted below.
SAMSUNG_OUI_PREFIXES: frozenset[str] = frozenset(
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


def _resolve_command(name: str, unix_fallbacks: tuple[str, ...] = ()) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in unix_fallbacks:
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def _safe_run(cmd: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Execute an external read-only helper command safely, returning None if binary is unavailable."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False)
    except (FileNotFoundError, OSError):
        return None


def normalize_mac(raw_mac: str, label: str = "MAC address") -> str:
    """Normalize any standard MAC representation into lowercase aa:bb:cc:dd:ee:ff."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", raw_mac.strip()).lower()
    if len(cleaned) != 12 or not re.fullmatch(r"[0-9a-f]{12}", cleaned):
        raise ValueError(f"Invalid {label} {raw_mac!r}: expected 6 hex octets (aa:bb:cc:dd:ee:ff).")

    octets = [cleaned[i : i + 2] for i in range(0, 12, 2)]
    normalized = ":".join(octets)

    if normalized in (ZERO_MAC, BROADCAST_MAC):
        raise ValueError(f"Invalid {label} {normalized!r}: zero or broadcast MAC cannot be used.")
    if normalized == ANDROID_SANDBOX_PLACEHOLDER_MAC:
        raise ValueError(
            f"Rejected {label} {normalized!r}: Android 10-16 returns 02:00:00:00:00:00 to unprivileged apps. "
            "Read the real Wi-Fi MAC on your Galaxy S26 Ultra under Settings -> Connections -> Wi-Fi -> "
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
    """Return (vendor_hint, candidate_score) for sorting mobile/Samsung candidates."""
    prefix = mac[:8]
    if prefix in SAMSUNG_OUI_PREFIXES:
        return ("Samsung Electronics OUI (Phone MAC mode)", 100)
    if is_locally_administered_mac(mac):
        return ("Mobile Private/Randomized MAC (Android/One UI per-SSID)", 80)
    return ("Standard OUI LAN Peer", 30)


def pbkdf2_sha256_hex(salt_hex: str, payload: str) -> str:
    """
    Derive 256-bit PBKDF2-HMAC-SHA256 hex digest matching Java LockHashEngine.java byte-for-byte:
      PBEKeySpec(payload.toCharArray(), hexToBytes(saltHex), 210_000, 256)
      SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    """
    salt_bytes = bytes.fromhex(salt_hex)
    if len(salt_bytes) != 32:
        raise ValueError(f"Expected 32-byte (64-hex-char) salt, got {len(salt_bytes)} bytes.")
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        payload.encode("utf-8"),
        salt_bytes,
        PBKDF2_ITERATIONS,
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


def collect_machine_id(override: str | None = None) -> str:
    """Collect Linux /etc/machine-id or Windows MachineGuid (normalized lowercase)."""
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

    raise RuntimeError(f"Unsupported OS {platform.system()!r}; pass --machine-id explicitly.")


def collect_dmi_identity(
    product_override: str | None = None,
    board_override: str | None = None,
) -> tuple[str, str]:
    """Collect ROG DMI product_name and board_name on Linux or Windows 11."""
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
            proc = _safe_run(
                [
                    "powershell",
                    "-NoProfile",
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
                    "-Command",
                    "(Get-CimInstance Win32_BaseBoard).Product",
                ]
            )
            if proc and proc.returncode == 0 and proc.stdout.strip():
                board_name = proc.stdout.strip()

    if not product_name:
        raise RuntimeError(
            "Unable to read DMI product_name from /sys/devices/virtual/dmi/id/product_name (or Windows BIOS). "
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


def _linux_default_route_iface() -> str | None:
    route_path = Path("/proc/net/route")
    if not route_path.is_file():
        return None
    try:
        for line in route_path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4 and parts[1] == "00000000":
                flags = int(parts[3], 16)
                if flags & 0x2:  # RTF_GATEWAY
                    return parts[0]
    except (OSError, ValueError):
        return None
    return None


def _linux_ioctl_ipv4(iface: str) -> str | None:
    """Fallback SIOCGIFADDR (0x8915) ioctl IPv4 query when `ip` (iproute2) is not installed."""
    try:
        import fcntl

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            ifreq = struct.pack("256s", iface[:15].encode("utf-8"))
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
            mac=normalize_mac(mac_override, "ROG NIC MAC"),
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
                mac=normalize_mac(mac_override, "ROG NIC MAC") if mac_override else selected.mac,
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
        proc = _safe_run(["powershell", "-NoProfile", "-Command", ps_cmd])
        win_candidates: list[NicInfo] = []
        if proc and proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = [p.strip() for p in line.strip().split("|")]
                if len(parts) >= 3 and parts[1] and parts[2]:
                    name, ipv4, raw_mac = parts[0], parts[1], parts[2]
                    if iface_override and name != iface_override:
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
        ping_cmd = (
            [ping_bin, "-n", "1", "-w", "600", target_ip]
            if platform.system().lower() == "windows"
            else [ping_bin, "-c", "1", "-W", "1", target_ip]
        )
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


def collect_lan_neighbors(
    rog_iface: str | None = None,
    probe_ip: str | None = None,
    proc_arp_path: Path = Path("/proc/net/arp"),
) -> list[NeighborEntry]:
    """
    Collect reachable IPv4 LAN neighbors by merging `/proc/net/arp` and `ip neigh show`
    (or `arp -a` on Windows 11).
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
            "  Tip: Unlock your Galaxy S26 Ultra on the same Wi-Fi and pass --phone-ip <PHONE_LAN_IP> "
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
        "  (* = Highlighted Samsung OUI or Android/One UI per-SSID mobile candidate)\n",
        file=sys.stderr,
    )


def resolve_phone_mac(
    phone_mac_arg: str | None,
    phone_ip_arg: str | None,
    neighbors: list[NeighborEntry],
    non_interactive: bool,
) -> str:
    """Resolve and normalize the authorized Galaxy S26 Ultra Wi-Fi MAC address."""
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
            "Verify your Galaxy S26 Ultra is awake on the same Wi-Fi subnet (AP client isolation disabled), "
            "or pass --phone-mac directly from Samsung Wi-Fi settings."
        )

    _render_neighbors_table(neighbors)

    if non_interactive or not sys.stdin.isatty():
        raise RuntimeError(
            "No --phone-mac or --phone-ip supplied in non-interactive mode. "
            "Re-run with `--phone-ip <S26_ULTRA_IP>` or `--phone-mac <AA:BB:CC:DD:EE:FF>`."
        )

    prompt = (
        "Select your Galaxy S26 Ultra neighbor number [1-"
        f"{len(neighbors)}] or paste its Wi-Fi MAC (aa:bb:cc:dd:ee:ff): "
        if neighbors
        else "Paste your Galaxy S26 Ultra Wi-Fi MAC (aa:bb:cc:dd:ee:ff): "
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
    Matches PhoneDeviceGuard.provisionPhoneSealToken() uppercase normalization on Samsung Knox StrongBox.
    """
    provided = sum(1 for x in (phone_serial, phone_seal, android_id) if x)
    if provided > 1:
        raise ValueError("Pass only one of --phone-serial, --phone-seal, or --android-id.")
    if phone_serial:
        cleaned = phone_serial.strip().upper()
        if not re.fullmatch(r"[A-Z0-9]{6,32}", cleaned):
            raise ValueError("--phone-serial must be 6-32 alphanumeric characters (from Settings -> About phone -> Status information).")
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
    google_sub: str,
    google_email: str,
    oauth_client_id: str,
    internet_endpoint: str = "",
    salt_hex: str | None = None,
) -> dict[str, object]:
    """
    Compute the 4 salted PBKDF2-HMAC-SHA256 (210,000 iterations) hardware/identity locks
    and return a redacted JSON-serializable bundle containing ZERO raw hardware IDs or MACs.
    """
    normalized_rog_mac = normalize_mac(rog_mac, "ROG NIC MAC")
    normalized_phone_mac = normalize_mac(phone_mac, "Phone Wi-Fi MAC")
    clean_machine_id = machine_id.strip().lower()
    clean_product = product_name.strip()
    clean_board = board_name.strip()
    clean_sub = google_sub.strip()
    clean_email = google_email.strip().lower()

    if not clean_machine_id:
        raise ValueError("machine_id cannot be empty.")
    if not clean_product:
        raise ValueError("product_name cannot be empty.")
    if not re.fullmatch(r"\d{10,30}", clean_sub):
        raise ValueError(f"Invalid Google OIDC subject `sub` {clean_sub!r}: expected numeric OIDC subject identifier.")
    if "@" not in clean_email or "." not in clean_email.split("@", 1)[1]:
        raise ValueError(f"Invalid Google email address {google_email!r}.")

    clean_oauth_client_id = oauth_client_id.strip()
    if clean_oauth_client_id and not clean_oauth_client_id.endswith(".apps.googleusercontent.com"):
        raise ValueError(
            f"Invalid --oauth-client-id {clean_oauth_client_id!r}: must end with '.apps.googleusercontent.com'."
        )

    effective_salt = salt_hex.strip().lower() if salt_hex else secrets.token_hex(32)
    if not re.fullmatch(r"[0-9a-f]{64}", effective_salt):
        raise ValueError("--salt-hex must be an exact 64-character (32-byte) hexadecimal string.")

    # Exact LockHashEngine.java canonical input payloads:
    rog_hw_payload = f"{normalized_rog_mac}|{clean_machine_id}|{clean_product}"
    google_id_payload = f"{clean_sub}|{clean_email}"

    rog_hw_hash = pbkdf2_sha256_hex(effective_salt, rog_hw_payload)
    phone_mac_hash = pbkdf2_sha256_hex(effective_salt, normalized_phone_mac)
    phone_dev_hash = pbkdf2_sha256_hex(effective_salt, phone_device_payload)
    google_id_hash = pbkdf2_sha256_hex(effective_salt, google_id_payload)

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
        "PBKDF2_ITERATIONS": PBKDF2_ITERATIONS,
        "INSTALLATION_SALT_HEX": effective_salt,
        "ROG_HARDWARE_LOCK_HASH": rog_hw_hash,
        "ALLOWED_PHONE_MAC_HASH": phone_mac_hash,
        "ALLOWED_PHONE_DEVICE_HASH": phone_dev_hash,
        "ALLOWED_GOOGLE_IDENTITY_HASH": google_id_hash,
    }


def write_private_file(path: Path, content: str) -> None:
    """Write sensitive lock bundle file with owner-only 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only hardware & LAN neighbor fingerprint generator for rog-pocket-term. "
            "Outputs ONLY salted PBKDF2-HMAC-SHA256 (210,000-iteration) hashes so raw machine-id "
            "and MAC addresses never leave your ROG workstation."
        )
    )
    parser.add_argument("--phone-ip", help="Galaxy S26 Ultra IPv4 LAN address (resolves MAC via kernel ARP).")
    parser.add_argument("--phone-mac", help="Galaxy S26 Ultra Wi-Fi MAC address (aa:bb:cc:dd:ee:ff).")
    parser.add_argument("--android-id", help="Optional 16-hex-char Android Settings.Secure.ANDROID_ID.")
    parser.add_argument("--phone-serial", help="Device serial number from Samsung Settings -> About phone -> Status information (normalized uppercase; never emitted in plaintext).")
    parser.add_argument("--internet-endpoint", default="", help="Optional default Internet WSS tunnel URL (wss://...) or WAN/Tailscale host for remote 5G access.")
    parser.add_argument("--phone-seal", help="Optional high-entropy phone application seal secret.")
    parser.add_argument(
        "--google-email",
        default=DEFAULT_GOOGLE_EMAIL,
        help=f"Authorized Google account email (default: {DEFAULT_GOOGLE_EMAIL}).",
    )
    parser.add_argument(
        "--google-sub",
        default=DEFAULT_GOOGLE_SUB,
        help=f"Authorized Google OIDC immutable subject `sub` (default: {DEFAULT_GOOGLE_SUB}).",
    )
    parser.add_argument(
        "--oauth-client-id",
        default="",
        help="Optional Google Cloud Android OAuth 2.0 Client ID (<id>.apps.googleusercontent.com).",
    )
    parser.add_argument("--rog-iface", help="Optional explicit ROG physical network interface name.")
    parser.add_argument("--rog-ip", help="Optional explicit ROG LAN IPv4 override.")
    parser.add_argument("--rog-mac", help="Optional explicit ROG NIC hardware MAC override.")
    parser.add_argument("--machine-id", help="Optional machine-id override (for deterministic CI/self-tests).")
    parser.add_argument("--product-name", help="Optional DMI product_name override (for deterministic CI/self-tests).")
    parser.add_argument("--board-name", help="Optional DMI board_name override.")
    parser.add_argument("--salt-hex", help="Optional 64-hex-char installation salt override (default: CSPRNG 32B).")
    parser.add_argument("--json-out", type=Path, help="Optional file path to save the redacted JSON lock bundle (0600).")
    parser.add_argument(
        "--list-neighbors",
        action="store_true",
        help="List active reachable LAN neighbors (highlighting Samsung/mobile candidates) and exit.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Never prompt on stdin; exit non-zero if --phone-mac / --phone-ip is omitted.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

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
            raise ValueError("Phone Wi-Fi MAC cannot be identical to the ROG host NIC MAC.")

        if is_locally_administered_mac(phone_mac):
            print(
                "[rog-phone-fingerprint] Note: Selected phone MAC uses Android/One UI per-SSID Randomized MAC "
                "(locally administered bit set). One UI keeps this MAC stable for this SSID unless you tap "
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
            google_sub=args.google_sub,
            google_email=args.google_email,
            oauth_client_id=args.oauth_client_id,
            internet_endpoint=args.internet_endpoint,
            salt_hex=args.salt_hex,
        )

        formatted_json = json.dumps(bundle, indent=2)
        if args.json_out:
            write_private_file(args.json_out, formatted_json + "\n")
            print(f"[rog-phone-fingerprint] Wrote lock bundle (0600) to {args.json_out}", file=sys.stderr)

        print(BUNDLE_BEGIN_MARKER)
        print(formatted_json)
        print(BUNDLE_END_MARKER)
        return 0

    except (ValueError, RuntimeError) as exc:
        print(f"[rog-phone-fingerprint] ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
