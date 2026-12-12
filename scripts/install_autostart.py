#!/usr/bin/env python3
"""
install_autostart.py — Cross-OS User-Level Workstation Autostart Manager for Chaos Pocket Terminal.

Manages unprivileged per-user login autostart across:
  - Linux   : `systemd --user` (`~/.config/systemd/user/chaos-pocket-terminal.service`, `UMask=0077`,
              `NoNewPrivileges=true`, `ExecStartPre=... --doctor --quiet --offline`)
  - macOS   : `LaunchAgents` (`~/Library/LaunchAgents/io.shafthq.rogterm.daemon.plist`, `Umask=63` [0077])
  - Windows : `schtasks` (`ChaosPocketTerminalDaemon`, `/SC ONLOGON /RL LIMITED`)

Zero external pip dependencies (Python 3.10+ stdlib only). Writes all service definitions
atomically under `umask 077` (`0600` files, `fsync` + `os.replace`) and passes secrets
strictly via `0600` file paths (`--config`, `--cloudflared-token-file`) — zero CLI-argv secrets
(CWE-214, RETRO-CARBON-16).
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shlex
import shutil
import subprocess
import sys
from typing import Iterator

SYSTEMD_SERVICE_NAME = "chaos-pocket-terminal.service"
LAUNCHD_LABEL = "io.shafthq.rogterm.daemon"
WINDOWS_TASK_NAME = "ChaosPocketTerminalDaemon"

_UNSAFE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


@contextmanager
def _private_umask() -> Iterator[None]:
    prev = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(prev)


def ensure_private_dir(path: Path) -> Path:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked directory: {path}")
    with _private_umask():
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def atomic_write_private_bytes(path: Path, payload: bytes) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked file: {path}")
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
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise


def detect_target_os(override: str = "auto") -> str:
    if override and override != "auto":
        normalized = override.strip().lower()
        if normalized not in ("linux", "darwin", "windows"):
            raise ValueError(f"Unsupported --os {override!r}; expected auto, linux, darwin, or windows.")
        return normalized
    sys_name = platform.system().lower()
    if sys_name in ("linux", "darwin", "windows"):
        return sys_name
    raise RuntimeError(f"Unsupported host OS {platform.system()!r}.")


def resolve_java_binary(explicit_java: Path | None = None) -> Path:
    if explicit_java is not None:
        return explicit_java.expanduser().resolve()
    java_home = os.environ.get("JAVA_HOME", "").strip()
    exe_name = "java.exe" if platform.system().lower() == "windows" else "java"
    if java_home:
        candidate = Path(java_home) / "bin" / exe_name
        if candidate.is_file():
            return candidate.resolve()
    which_java = shutil.which("java")
    if which_java:
        return Path(which_java).resolve()
    raise RuntimeError("Could not locate `java` on PATH or JAVA_HOME/bin; pass --java-bin explicitly.")


def resolve_default_daemon_jar(repo_root: Path) -> Path:
    candidates = [
        repo_root / "rog-server" / "target" / "rog-pocket-term-daemon.jar",
        repo_root / "rog-pocket-term-daemon.jar",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return candidates[0].resolve()


def _validate_clean_path_str(value: str, label: str) -> str:
    if not value or _UNSAFE_CTRL_RE.search(value):
        raise ValueError(f"Invalid {label}: contains empty or control characters.")
    return value


def build_daemon_command_Lists(
    *,
    java_bin: Path,
    daemon_jar: Path,
    config_file: Path | None = None,
    daemon_props: Path | None = None,
    cloudflared_token_file: Path | None = None,
    port: int | None = None,
    mode: str = "default",
    no_beacon: bool = False,
) -> tuple[list[str], list[str]]:
    """
    Build fixed-argv `(doctor_preflight_argv, daemon_exec_argv)` lists with zero inline secrets.
    """
    java_str = _validate_clean_path_str(str(java_bin), "java binary path")
    jar_str = _validate_clean_path_str(str(daemon_jar), "daemon JAR path")

    shared_cfg_flags: list[str] = []
    if config_file is not None:
        shared_cfg_flags.extend(["--config", _validate_clean_path_str(str(config_file), "--config path")])
    if daemon_props is not None:
        shared_cfg_flags.extend(
            ["--daemon-props", _validate_clean_path_str(str(daemon_props), "--daemon-props path")]
        )

    doctor_argv = [java_str, "-jar", jar_str, *shared_cfg_flags, "--doctor", "--quiet", "--offline"]
    exec_argv = [java_str, "-jar", jar_str, *shared_cfg_flags]

    if port is not None:
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid --port {port}: expected 1..65535.")
        exec_argv.extend(["--port", str(port)])

    if mode == "lan-only":
        exec_argv.append("--lan-only")
    elif mode == "internet-tunnel":
        exec_argv.append("--internet-tunnel")
    elif mode == "tunnel-only":
        exec_argv.append("--tunnel-only")
    elif mode != "default":
        raise ValueError(f"Unsupported --mode {mode!r}.")

    if cloudflared_token_file is not None:
        exec_argv.extend(
            [
                "--cloudflared-token-file",
                _validate_clean_path_str(str(cloudflared_token_file), "--cloudflared-token-file path"),
            ]
        )
    if no_beacon:
        exec_argv.append("--no-beacon")

    return doctor_argv, exec_argv


def _systemd_escape_arg(arg: str) -> str:
    """Quote a single systemd ExecStart token safely without shell expansion."""
    _validate_clean_path_str(arg, "systemd argument")
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    if re.fullmatch(r"[A-Za-z0-9_./:@=-]+", arg) and "%" not in arg and "$" not in arg:
        return arg
    return f'"{escaped}"'


def render_systemd_user_unit(
    *,
    working_dir: Path,
    doctor_argv: list[str],
    exec_argv: list[str],
) -> str:
    wd_escaped = _systemd_escape_arg(str(working_dir))
    doctor_cmd = " ".join(_systemd_escape_arg(a) for a in doctor_argv)
    exec_cmd = " ".join(_systemd_escape_arg(a) for a in exec_argv)
    lines = [
        "[Unit]",
        "Description=Chaos Pocket Terminal Hardware-Locked mTLS 1.3 Workstation Daemon",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={wd_escaped}",
        "UMask=0077",
        "NoNewPrivileges=true",
        f"ExecStartPre={doctor_cmd}",
        f"ExecStart={exec_cmd}",
        "Restart=on-failure",
        "RestartSec=5",
        "TimeoutStopSec=15",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


def render_launchd_plist_bytes(
    *,
    working_dir: Path,
    exec_argv: list[str],
    log_dir: Path,
) -> bytes:
    payload = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": list(exec_argv),
        "WorkingDirectory": str(working_dir),
        "Umask": 0o077,  # decimal 63 -> strict owner-only 0600/0700 file creation
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ProcessType": "Interactive",
        "StandardOutPath": str(log_dir / "daemon-stdout.log"),
        "StandardErrorPath": str(log_dir / "daemon-stderr.log"),
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def build_windows_schtasks_create_argv(
    *,
    exec_argv: list[str],
    task_name: str = WINDOWS_TASK_NAME,
) -> list[str]:
    for token in exec_argv:
        _validate_clean_path_str(token, "Windows task argument")
        if '"' in token:
            raise ValueError(f"Windows task argument cannot contain literal double quotes: {token!r}")
    quoted_tokens = [f'"{tok}"' if (" " in tok or "\t" in tok) else tok for tok in exec_argv]
    tr_command = " ".join(quoted_tokens)
    if len(tr_command) > 260:
        raise ValueError(
            f"Windows schtasks /TR command exceeds 261-character limit ({len(tr_command)} chars); "
            "place the daemon JAR and config in a shorter directory path."
        )
    return [
        "schtasks",
        "/Create",
        "/F",
        "/SC",
        "ONLOGON",
        "/RL",
        "LIMITED",
        "/TN",
        task_name,
        "/TR",
        tr_command,
    ]


def resolve_service_path(target_os: str, home_dir: Path | None = None) -> Path:
    home = (home_dir or Path.home()).expanduser().resolve()
    if target_os == "linux":
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        cfg_base = Path(xdg).expanduser().resolve() if (xdg and home_dir is None) else (home / ".config")
        return cfg_base / "systemd" / "user" / SYSTEMD_SERVICE_NAME
    if target_os == "darwin":
        return home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
    if target_os == "windows":
        return home / ".config" / "rog-pocket-term" / f"{WINDOWS_TASK_NAME}.cmd"
    raise ValueError(f"Unsupported OS {target_os!r}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Install, uninstall, or inspect user-level login autostart for the Chaos Pocket Terminal "
            "workstation daemon across Linux (systemd --user), macOS (LaunchAgents), and Windows (schtasks)."
        )
    )
    parser.add_argument(
        "action",
        choices=("install", "uninstall", "status"),
        help="Autostart lifecycle action to execute.",
    )
    parser.add_argument(
        "--os",
        default="auto",
        choices=("auto", "linux", "darwin", "windows"),
        help="Target OS backend (default: auto-detect host OS).",
    )
    parser.add_argument("--daemon-jar", type=Path, help="Path to rog-pocket-term-daemon.jar.")
    parser.add_argument("--java-bin", type=Path, help="Explicit path to Java 17+ executable.")
    parser.add_argument(
        "--config",
        type=Path,
        help="Optional external 0600 rogterm-lock.properties path (e.g. ~/.config/rog-pocket-term/rogterm-lock.properties).",
    )
    parser.add_argument(
        "--daemon-props",
        type=Path,
        help="Optional external 0600 daemon.properties operational tuning path.",
    )
    parser.add_argument(
        "--cloudflared-token-file",
        type=Path,
        help="Optional 0600 file containing Cloudflare Tunnel token (zero-argv secret passing).",
    )
    parser.add_argument("--port", type=int, help="Override mTLS TCP port (1..65535).")
    parser.add_argument(
        "--mode",
        default="default",
        choices=("default", "lan-only", "internet-tunnel", "tunnel-only"),
        help="Network listener mode for the daemon.",
    )
    parser.add_argument("--no-beacon", action="store_true", help="Disable encrypted rendezvous beacon publishing.")
    parser.add_argument(
        "--home-dir",
        type=Path,
        help="Override user home directory for staging/testing service unit paths.",
    )
    parser.add_argument(
        "--skip-doctor-preflight",
        action="store_true",
        help="Skip running `--doctor --quiet --offline` immediately before activating autostart.",
    )
    parser.add_argument(
        "--no-activate",
        action="store_true",
        help="Write the 0600 unit/plist file without invoking systemctl / launchctl / schtasks.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the rendered autostart definition / commands without modifying the system.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parent.parent

    with _private_umask():
        try:
            target_os = detect_target_os(args.os)
            home = (args.home_dir or Path.home()).expanduser().resolve()
            service_path = resolve_service_path(target_os, home_dir=args.home_dir)

            if args.action == "status":
                if target_os in ("linux", "darwin"):
                    exists = service_path.is_file()
                    print(f"[install-autostart] OS={target_os} unit={service_path} installed={exists}")
                    if not args.dry_run and not args.no_activate:
                        if target_os == "linux" and shutil.which("systemctl"):
                            proc = subprocess.run(
                                ["systemctl", "--user", "is-active", SYSTEMD_SERVICE_NAME],
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            print(f"[install-autostart] systemctl --user state: {proc.stdout.strip() or 'inactive'}")
                        elif target_os == "darwin" and shutil.which("launchctl"):
                            uid = os.getuid() if hasattr(os, "getuid") else 0
                            proc = subprocess.run(
                                ["launchctl", "print", f"gui/{uid}/{LAUNCHD_LABEL}"],
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            state = "loaded" if proc.returncode == 0 else "not-loaded"
                            print(f"[install-autostart] launchctl state: {state}")
                    return 0

                if not args.dry_run and shutil.which("schtasks"):
                    proc = subprocess.run(
                        ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    state = "registered" if proc.returncode == 0 else "not-registered"
                    print(f"[install-autostart] OS=windows task={WINDOWS_TASK_NAME} state={state}")
                else:
                    print(f"[install-autostart] OS=windows task={WINDOWS_TASK_NAME}")
                return 0

            if args.action == "uninstall":
                if args.dry_run:
                    print(f"[install-autostart] DRY-RUN uninstall for OS={target_os} ({service_path})")
                    return 0
                if target_os == "linux":
                    if not args.no_activate and shutil.which("systemctl"):
                        subprocess.run(
                            ["systemctl", "--user", "disable", "--now", SYSTEMD_SERVICE_NAME],
                            capture_output=True,
                            check=False,
                        )
                    service_path.unlink(missing_ok=True)
                    if not args.no_activate and shutil.which("systemctl"):
                        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, check=False)
                elif target_os == "darwin":
                    if not args.no_activate and shutil.which("launchctl") and hasattr(os, "getuid"):
                        subprocess.run(
                            ["launchctl", "bootout", f"gui/{os.getuid()}", str(service_path)],
                            capture_output=True,
                            check=False,
                        )
                    service_path.unlink(missing_ok=True)
                elif target_os == "windows":
                    if not args.no_activate and shutil.which("schtasks"):
                        subprocess.run(
                            ["schtasks", "/Delete", "/F", "/TN", WINDOWS_TASK_NAME],
                            capture_output=True,
                            check=False,
                        )
                    service_path.unlink(missing_ok=True)
                print(f"[install-autostart] Removed autostart configuration for {target_os}.")
                return 0

            # action == "install"
            java_bin = resolve_java_binary(args.java_bin)
            daemon_jar = (
                args.daemon_jar.expanduser().resolve()
                if args.daemon_jar is not None
                else resolve_default_daemon_jar(repo_root)
            )
            if not args.dry_run and not daemon_jar.is_file():
                raise RuntimeError(
                    f"Daemon JAR not found at {daemon_jar}. Build with `mvn -B -ntp clean package` or pass --daemon-jar."
                )

            cfg_file = args.config.expanduser().resolve() if args.config else None
            props_file = args.daemon_props.expanduser().resolve() if args.daemon_props else None
            token_file = args.cloudflared_token_file.expanduser().resolve() if args.cloudflared_token_file else None

            for secret_file, flag_name in (
                (cfg_file, "--config"),
                (props_file, "--daemon-props"),
                (token_file, "--cloudflared-token-file"),
            ):
                if secret_file is not None and not args.dry_run:
                    if not secret_file.is_file() or secret_file.is_symlink():
                        raise RuntimeError(f"{flag_name} must exist as a regular non-symlinked 0600 file: {secret_file}")
                    if platform.system().lower() != "windows" and (secret_file.stat().st_mode & 0o077) != 0:
                        raise RuntimeError(
                            f"{flag_name} {secret_file} has group/other permissions enabled; run `chmod 600 {shlex.quote(str(secret_file))}`."
                        )

            doctor_argv, exec_argv = build_daemon_command_Lists(
                java_bin=java_bin,
                daemon_jar=daemon_jar,
                config_file=cfg_file,
                daemon_props=props_file,
                cloudflared_token_file=token_file,
                port=args.port,
                mode=args.mode,
                no_beacon=args.no_beacon,
            )
            working_dir = daemon_jar.parent

            if not args.dry_run and not args.skip_doctor_preflight:
                preflight = subprocess.run(doctor_argv, cwd=str(working_dir), capture_output=True, text=True, check=False)
                if preflight.returncode != 0:
                    detail = (preflight.stderr or preflight.stdout).strip()
                    raise RuntimeError(
                        f"Daemon `--doctor --quiet --offline` preflight failed with exit {preflight.returncode}"
                        + (f": {detail}" if detail else ".")
                    )

            if target_os == "linux":
                unit_text = render_systemd_user_unit(
                    working_dir=working_dir,
                    doctor_argv=doctor_argv,
                    exec_argv=exec_argv,
                )
                if args.dry_run:
                    sys.stdout.write(unit_text)
                    return 0
                ensure_private_dir(service_path.parent)
                atomic_write_private_bytes(service_path, unit_text.encode("utf-8"))
                if not args.no_activate and shutil.which("systemctl"):
                    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
                    subprocess.run(["systemctl", "--user", "enable", "--now", SYSTEMD_SERVICE_NAME], check=True)
                print(f"[install-autostart] Installed 0600 systemd user service: {service_path}")
                return 0

            if target_os == "darwin":
                log_dir = home / ".local" / "state" / "rog-pocket-term"
                plist_bytes = render_launchd_plist_bytes(
                    working_dir=working_dir,
                    exec_argv=exec_argv,
                    log_dir=log_dir,
                )
                if args.dry_run:
                    sys.stdout.write(plist_bytes.decode("utf-8"))
                    return 0
                ensure_private_dir(log_dir)
                ensure_private_dir(service_path.parent)
                atomic_write_private_bytes(service_path, plist_bytes)
                if not args.no_activate and shutil.which("launchctl") and hasattr(os, "getuid"):
                    uid = os.getuid()
                    subprocess.run(["launchctl", "bootout", f"gui/{uid}", str(service_path)], capture_output=True, check=False)
                    subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(service_path)], check=True)
                print(f"[install-autostart] Installed 0600 macOS LaunchAgent plist: {service_path}")
                return 0

            # target_os == "windows"
            schtasks_argv = build_windows_schtasks_create_argv(exec_argv=exec_argv)
            if args.dry_run:
                print(" ".join(schtasks_argv))
                return 0
            if not args.no_activate:
                subprocess.run(schtasks_argv, check=True)
            print(f"[install-autostart] Registered Windows logon scheduled task: {WINDOWS_TASK_NAME}")
            return 0

        except (ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
            print(f"[install-autostart] ERROR: {exc}", file=sys.stderr)
            return 2


if __name__ == "__main__":
    raise SystemExit(main())
