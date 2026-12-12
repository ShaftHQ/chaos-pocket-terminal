#!/usr/bin/env python3
"""Persistent git-tracked retrospective and invariant ledger CLI (Python 3.10+ stdlib only).

Subcommands:
  query  --path <repo_rel_path_or_glob> [--json] [--all]
  append --id <ID> --module <MOD> --severity <P0|P1|P2> --invariant <TEXT> ...
  render [--check]
  verify
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LEDGER_REL = Path("docs/retrospectives/ledger.jsonl")
DEFAULT_ACTIVE_MD_REL = Path("docs/retrospectives/ACTIVE_INVARIANTS.md")

ACTIVE_MD_MAX_BYTES = 2560
MAX_LINE_BYTES = 240
QUERY_DEFAULT_MAX_BYTES = 780

VALID_STATUSES = ("active", "superseded")
VALID_SEVERITIES = ("P0", "P1", "P2")
SEVERITY_RANK = {"P0": 0, "P1": 1, "P2": 2}
MODULE_HEADINGS: tuple[tuple[str, str], ...] = (
    ("protocol-core", "protocol-core"),
    ("rog-server", "rog-server"),
    ("android-app", "android-app"),
    ("scripts-ci", "scripts & ci"),
)
VALID_MODULES = tuple(m for m, _ in MODULE_HEADINGS)

ID_RE = re.compile(r"^(?:RETRO-[A-Z0-9._-]+|ADV[0-9A-Za-z._-]+|PDCA-[0-9]+)$")
CODE_TAG_RE = re.compile(r"\b(?:ADV[0-9A-Za-z._-]+|PDCA-[0-9]+|RETRO-[A-Z0-9._-]+)\b")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Frozen cross-swimlane peer paths & symbols (Section 1.2 & Section 2 of master plan)
FROZEN_PEER_CONTRACTS: dict[str, set[str]] = {
    "protocol-core/src/main/java/io/shafthq/rogterm/core/StrictJson.java": {
        "StrictJson",
        "parse",
        "parseObject",
        "appendEscapedString",
        "quote",
        "optString",
        "reqString",
        "optInt",
        "optIntOrDefault",
        "optLong",
        "optLongOrDefault",
        "optBool",
        "optList",
        "optMap",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/ClockSkewValidator.java": {
        "ClockSkewValidator",
        "isWithinWindow",
        "isWithinSymmetricWindow",
        "NonceReplayCache",
        "recordIfFresh",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/AnsiTerminalBuffer.java": {
        "MIN_TERMINAL_COLS",
        "MAX_TERMINAL_COLS",
        "MIN_TERMINAL_ROWS",
        "MAX_TERMINAL_ROWS",
        "clampCols",
        "clampRows",
        "printableCodePointsWritten",
        "mouseTrackingMode",
        "sgrMouseEncoding",
        "focusReportingEnabled",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/BottomLockStateMachine.java": {
        "onAutoFollowPausedAwayFromBottom",
        "onNewOutputLines",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/LockHashEngine.java": {
        "PBKDF2_MIN_ITERATIONS",
        "PBKDF2_MAX_ITERATIONS",
        "computeSaltedHashHex",
        "verifyConstantTime",
        "matchesConstantTime",
        "matchesConstantTimeMasked",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/PinnedEcdhE2eeChannel.java": {
        "acceptClientHandshake",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/EncryptedRendezvousBeacon.java": {
        "publishBeaconHttps",
        "fetchLatestVerifiedBeaconHttps",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/SessionSummary.java": {
        "outputWatermark",
        "exitedAtMs",
        "customTitleLocked",
    },
    "protocol-core/src/main/java/io/shafthq/rogterm/core/WsEnvelope.java": {
        "TYPE_SESSION_RENAME",
        "TYPE_SERVER_HEALTH_REQUEST",
        "TYPE_SERVER_HEALTH",
        "ServerHealthSnapshot",
        "resumeWatermarks",
        "lastAlertSeq",
        "startOffset",
        "endOffset",
        "serverTimestampMs",
        "serverHealth",
        "authHelloWithResume",
        "authOkWithServerTime",
        "sessionAttachWithWatermark",
        "sessionOutputWatermarked",
        "sessionReplayCompleteWatermarked",
        "sessionRename",
        "serverHealthRequest",
        "pongWithServerTime",
    },
    "protocol-core/src/test/java/io/shafthq/rogterm/core/CarbonProtocolCoreRegressionTest.java": {
        "CarbonProtocolCoreRegressionTest",
    },
    "rog-server/src/main/java/io/shafthq/rogterm/server/RuntimeDaemonConfig.java": {
        "RuntimeDaemonConfig",
    },
    "rog-server/src/main/java/io/shafthq/rogterm/server/ServerRetrospectiveStore.java": {
        "ServerRetrospectiveStore",
    },
    "rog-server/src/main/java/io/shafthq/rogterm/server/BoundedProcessRunner.java": {
        "BoundedProcessRunner",
    },
    "rog-server/src/main/resources/bridges/posix_pty_bridge.py": set(),
    "rog-server/src/main/resources/bridges/tmux_raw_bridge.py": set(),
    "rog-server/src/test/java/io/shafthq/rogterm/server/CarbonServerSecurityAndReplayTest.java": {
        "CarbonServerSecurityAndReplayTest",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/DiagnosticRetrospectiveStore.java": {
        "DiagnosticRetrospectiveStore",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/RawTerminalEditText.java": {
        "RawTerminalEditText",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/TerminalKeyDockController.java": {
        "TerminalKeyDockController",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/TerminalCopySheetController.java": {
        "TerminalCopySheetController",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/WorkspaceSettingsController.java": {
        "WorkspaceSettingsController",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/ViewportScrollAndZoomController.java": {
        "ViewportScrollAndZoomController",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/AuthAndLockScreensController.java": {
        "AuthAndLockScreensController",
    },
    "android-app/src/main/java/io/shafthq/rogterm/android/TerminalUiKit.java": {
        "TerminalUiKit",
    },
    "android-app/src/test/java/io/shafthq/rogterm/android/CarbonAndroidPolicyAndStoreTest.java": {
        "CarbonAndroidPolicyAndStoreTest",
    },
    "scripts/ci_governance_gate.py": {
        "compute_agents_contract_sha256",
    },
    "scripts/install_autostart.py": set(),
    "scripts/publish_surefire_metrics.py": set(),
}

SKIP_WALK_DIRS = {
    ".git",
    "target",
    "build",
    "dist",
    "__pycache__",
    ".rogterm-secrets",
    ".idea",
    ".gradle",
}


class LedgerError(Exception):
    """Raised when ledger parsing, rendering, or verification fails."""


def normalize_rel_path(raw_path: str, repo_root: Path) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return "*"
    candidate = Path(cleaned)
    if candidate.is_absolute():
        try:
            cleaned = candidate.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            cleaned = candidate.as_posix().lstrip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/") or "*"


def load_ledger(ledger_path: Path) -> tuple[list[dict[str, Any]], str]:
    if not ledger_path.is_file():
        raise LedgerError(f"Ledger file not found: {ledger_path}")
    raw_bytes = ledger_path.read_bytes()
    ledger_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LedgerError(f"Ledger is not valid UTF-8: {exc}") from exc

    entries: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            raise LedgerError(f"{ledger_path}:{lineno}: blank lines are forbidden in JSONL ledger")
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise LedgerError(f"{ledger_path}:{lineno}: invalid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise LedgerError(f"{ledger_path}:{lineno}: expected JSON object")
        entries.append(obj)
    if not entries:
        raise LedgerError(f"{ledger_path}: ledger must contain at least one entry")
    return entries, ledger_sha256


def validate_entry_schema(entry: dict[str, Any], index: int) -> None:
    ctx = f"entry #{index} ({entry.get('id', '<missing-id>')})"
    required_str_fields = ("id", "date", "status", "severity", "module", "digest", "invariant", "root_cause")
    for key in required_str_fields:
        val = entry.get(key)
        if not isinstance(val, str) or not val.strip():
            raise LedgerError(f"{ctx}: missing or empty string field '{key}'")

    if not ID_RE.match(entry["id"]):
        raise LedgerError(f"{ctx}: invalid id '{entry['id']}'")
    if not DATE_RE.match(entry["date"]):
        raise LedgerError(f"{ctx}: invalid ISO date '{entry['date']}'")
    if entry["status"] not in VALID_STATUSES:
        raise LedgerError(f"{ctx}: invalid status '{entry['status']}'")
    if entry["severity"] not in VALID_SEVERITIES:
        raise LedgerError(f"{ctx}: invalid severity '{entry['severity']}'")
    if entry["module"] not in VALID_MODULES:
        raise LedgerError(f"{ctx}: invalid module '{entry['module']}'")
    if len(entry["digest"].encode("utf-8")) > 90:
        raise LedgerError(f"{ctx}: digest exceeds 90 UTF-8 bytes ({len(entry['digest'].encode('utf-8'))} B)")
    if len(entry["invariant"].encode("utf-8")) > 220:
        raise LedgerError(f"{ctx}: invariant exceeds 220 UTF-8 bytes")

    for list_key in ("paths", "code_refs", "test_refs", "prevention_gates"):
        items = entry.get(list_key)
        if not isinstance(items, list) or not items:
            raise LedgerError(f"{ctx}: '{list_key}' must be a non-empty list")

    for str_list_key in ("paths", "code_refs", "test_refs"):
        for item in entry[str_list_key]:
            if not isinstance(item, str) or not item.strip():
                raise LedgerError(f"{ctx}: '{str_list_key}' contains invalid string element")

    legacy_tags = entry.get("legacy_tags", [])
    if not isinstance(legacy_tags, list):
        raise LedgerError(f"{ctx}: 'legacy_tags' must be a list")
    for tag in legacy_tags:
        if not isinstance(tag, str) or not ID_RE.match(tag):
            raise LedgerError(f"{ctx}: invalid legacy_tag '{tag}'")

    for g_idx, gate in enumerate(entry["prevention_gates"], start=1):
        if not isinstance(gate, dict):
            raise LedgerError(f"{ctx}: prevention_gates[{g_idx}] must be an object")
        has_path = isinstance(gate.get("path"), str) and bool(gate["path"].strip())
        has_glob = isinstance(gate.get("glob"), str) and bool(gate["glob"].strip())
        if has_path == has_glob:
            raise LedgerError(f"{ctx}: prevention_gates[{g_idx}] must define exactly one of 'path' or 'glob'")
        for opt_key in ("symbol", "must_contain"):
            if opt_key in gate and (not isinstance(gate[opt_key], str) or not gate[opt_key]):
                raise LedgerError(f"{ctx}: prevention_gates[{g_idx}] '{opt_key}' must be a non-empty string")


def path_matches_entry(query_target: str, entry_paths: list[str]) -> bool:
    if query_target in ("*", ".", "**"):
        return True
    q_base = os.path.basename(query_target)
    has_glob = any(ch in query_target for ch in "*?[")
    for pat in entry_paths:
        p = pat.strip().rstrip("/")
        if fnmatch.fnmatchcase(query_target, p) or fnmatch.fnmatchcase(p, query_target):
            return True
        if not has_glob:
            if p.startswith(query_target + "/") or query_target.startswith(p + "/"):
                return True
            if "/" not in query_target and q_base and (os.path.basename(p) == q_base or fnmatch.fnmatchcase(q_base, os.path.basename(p))):
                return True
    return False


def query_entries(entries: list[dict[str, Any]], query_target: str) -> list[dict[str, Any]]:
    matched = [
        e for e in entries
        if e.get("status") == "active" and path_matches_entry(query_target, e.get("paths", []))
    ]
    matched.sort(key=lambda e: (SEVERITY_RANK.get(e["severity"], 9), 0 if e["id"].startswith("RETRO-") else 1, e["id"]))
    return matched


def format_query_output(matched: list[dict[str, Any]], query_target: str, as_json: bool, unlimited: bool) -> str:
    if as_json:
        items_full = [
            {"id": e["id"], "sev": e["severity"], "rule": e["digest"]}
            for e in matched
        ]
        if unlimited:
            return json.dumps({"path": query_target, "count": len(matched), "items": items_full}, ensure_ascii=False) + "\n"
        kept: list[dict[str, str]] = []
        for item in items_full:
            trial = kept + [item]
            payload = {
                "path": query_target,
                "count": len(matched),
                "items": trial,
            }
            if len(trial) < len(items_full):
                payload["truncated"] = True
            encoded = json.dumps(payload, ensure_ascii=False) + "\n"
            if len(encoded.encode("utf-8")) <= QUERY_DEFAULT_MAX_BYTES:
                kept = trial
            else:
                break
        final_payload: dict[str, Any] = {"path": query_target, "count": len(matched), "items": kept}
        if len(kept) < len(items_full):
            final_payload["truncated"] = True
        return json.dumps(final_payload, ensure_ascii=False) + "\n"

    if not matched:
        return f"No active invariants registered for '{query_target}'.\n"

    header = f"Active invariants for {query_target} ({len(matched)}):\n"
    lines = [header]
    shown = 0
    for e in matched:
        bullet = f"- [{e['id']}] ({e['severity']}) {e['invariant']}\n"
        compact_bullet = f"- [{e['id']}] ({e['severity']}) {e['digest']}\n"
        candidate = bullet if (unlimited or len(matched) <= 3) else compact_bullet
        reserve = 48 if (not unlimited and shown + 1 < len(matched)) else 0
        current_bytes = sum(len(x.encode("utf-8")) for x in lines)
        if not unlimited and (current_bytes + len(candidate.encode("utf-8")) + reserve) > QUERY_DEFAULT_MAX_BYTES:
            if candidate != compact_bullet and (current_bytes + len(compact_bullet.encode("utf-8")) + reserve) <= QUERY_DEFAULT_MAX_BYTES:
                lines.append(compact_bullet)
                shown += 1
                continue
            break
        lines.append(candidate)
        shown += 1

    if shown < len(matched):
        rem = len(matched) - shown
        lines.append(f"(+{rem} more; pass --all for full list)\n")
    return "".join(lines)


def render_active_invariants_markdown(entries: list[dict[str, Any]], ledger_sha256: str) -> str:
    lines: list[str] = [
        "<!-- DO NOT EDIT MANUALLY: rendered by scripts/retro_ledger.py -->",
        f"<!-- LEDGER-SHA256: {ledger_sha256} -->",
        "# Active Engineering Invariants",
        "",
        "Digested from [ledger.jsonl](ledger.jsonl) | Hub: [docs/INDEX.md](../INDEX.md)",
    ]

    for mod_key, mod_heading in MODULE_HEADINGS:
        mod_entries = [
            e for e in entries
            if e.get("status") == "active" and e.get("module") == mod_key
        ]
        if not mod_entries:
            continue
        lines.append("")
        lines.append(f"## {mod_heading}")
        for e in mod_entries:
            bullet = f"- `{e['id']}`: {e['digest']}"
            if len(bullet.encode("utf-8")) > MAX_LINE_BYTES:
                raise LedgerError(f"Rendered line exceeds {MAX_LINE_BYTES} B: {bullet}")
            lines.append(bullet)

    rendered = "\n".join(lines) + "\n"
    byte_len = len(rendered.encode("utf-8"))
    if byte_len > ACTIVE_MD_MAX_BYTES:
        raise LedgerError(
            f"Rendered ACTIVE_INVARIANTS.md is {byte_len} B, exceeding hard budget {ACTIVE_MD_MAX_BYTES} B"
        )
    return rendered


def enumerate_repo_code_files(repo_root: Path) -> list[Path]:
    exts = (".java", ".py", ".sh")
    git_dir = repo_root / ".git"
    if git_dir.exists():
        try:
            proc = subprocess.run(
                ["git", "--no-optional-locks", "ls-files", "--cached", "--others", "--exclude-standard"],
                cwd=str(repo_root),
                check=True,
                capture_output=True,
                text=True,
            )
            results: list[Path] = []
            seen: set[str] = set()
            for rel in proc.stdout.splitlines():
                rel = rel.strip()
                if not rel or rel in seen or not rel.endswith(exts):
                    continue
                full = repo_root / rel
                if full.is_file():
                    seen.add(rel)
                    results.append(full)
            return sorted(results)
        except (OSError, subprocess.CalledProcessError):
            pass

    fallback: list[Path] = []
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_WALK_DIRS)
        for fname in sorted(files):
            if fname.endswith(exts):
                full = Path(root) / fname
                if full.is_file():
                    fallback.append(full)
    return fallback


def expand_repo_glob(repo_root: Path, pattern: str) -> list[Path]:
    matches = sorted(p for p in repo_root.glob(pattern) if p.is_file())
    return matches


def verify_ref_target(repo_root: Path, ref_str: str, ctx: str, field_name: str, file_cache: dict[Path, str]) -> None:
    if "#" in ref_str:
        target_part, symbol = ref_str.split("#", 1)
        symbol = symbol.strip()
    else:
        target_part, symbol = ref_str, ""
    target_part = target_part.strip()
    if not target_part:
        raise LedgerError(f"{ctx}: empty path in {field_name} ('{ref_str}')")

    if any(ch in target_part for ch in "*?["):
        matched_files = expand_repo_glob(repo_root, target_part)
        if not matched_files:
            raise LedgerError(f"{ctx}: {field_name} glob '{target_part}' matched 0 files")
        if symbol:
            if not any(symbol in _read_cached(p, file_cache) for p in matched_files):
                raise LedgerError(f"{ctx}: {field_name} symbol '{symbol}' not found in glob '{target_part}'")
        return

    full_path = repo_root / target_part
    if full_path.is_file():
        if symbol:
            text = _read_cached(full_path, file_cache)
            frozen_syms = FROZEN_PEER_CONTRACTS.get(target_part, set())
            if symbol not in text and symbol not in frozen_syms:
                raise LedgerError(f"{ctx}: {field_name} symbol '{symbol}' not found in '{target_part}'")
        return

    if target_part in FROZEN_PEER_CONTRACTS:
        if symbol and symbol not in FROZEN_PEER_CONTRACTS[target_part]:
            raise LedgerError(
                f"{ctx}: {field_name} symbol '{symbol}' is not declared in frozen peer contract for '{target_part}'"
            )
        return

    raise LedgerError(f"{ctx}: {field_name} target '{target_part}' does not exist")


def _read_cached(path: Path, cache: dict[Path, str]) -> str:
    if path not in cache:
        cache[path] = path.read_text(encoding="utf-8", errors="replace")
    return cache[path]


def verify_ledger(repo_root: Path, ledger_path: Path, active_md_path: Path | None = None, scan_code_tags: bool = True) -> dict[str, Any]:
    entries, ledger_sha256 = load_ledger(ledger_path)
    seen_ids: set[str] = set()
    registered_tags: set[str] = set()
    file_cache: dict[Path, str] = {}

    for idx, entry in enumerate(entries, start=1):
        validate_entry_schema(entry, idx)
        eid = entry["id"]
        ctx = f"entry #{idx} ({eid})"
        if eid in seen_ids:
            raise LedgerError(f"{ctx}: duplicate entry id '{eid}'")
        if eid in registered_tags:
            raise LedgerError(f"{ctx}: id '{eid}' collides with an earlier legacy_tag")
        seen_ids.add(eid)
        registered_tags.add(eid)

        for ltag in entry.get("legacy_tags", []):
            if ltag in registered_tags:
                raise LedgerError(f"{ctx}: duplicate tag '{ltag}' across id/legacy_tags")
            registered_tags.add(ltag)

        for g_idx, gate in enumerate(entry["prevention_gates"], start=1):
            g_ctx = f"{ctx} prevention_gates[{g_idx}]"
            if "path" in gate:
                g_file = repo_root / gate["path"]
                if not g_file.is_file():
                    raise LedgerError(f"{g_ctx}: file '{gate['path']}' does not exist")
                targets = [g_file]
            else:
                targets = expand_repo_glob(repo_root, gate["glob"])
                if not targets:
                    raise LedgerError(f"{g_ctx}: glob '{gate['glob']}' matched 0 files")

            for needle_key in ("symbol", "must_contain"):
                needle = gate.get(needle_key)
                if needle and not any(needle in _read_cached(t, file_cache) for t in targets):
                    loc = gate.get("path") or gate.get("glob")
                    raise LedgerError(f"{g_ctx}: {needle_key} '{needle}' not found in '{loc}'")

        for cref in entry["code_refs"]:
            verify_ref_target(repo_root, cref, ctx, "code_refs", file_cache)
        for tref in entry["test_refs"]:
            verify_ref_target(repo_root, tref, ctx, "test_refs", file_cache)

    discovered_tags: set[str] = set()
    if scan_code_tags:
        unregistered: list[str] = []
        for code_file in enumerate_repo_code_files(repo_root):
            rel = code_file.relative_to(repo_root).as_posix()
            text = _read_cached(code_file, file_cache)
            for lineno, line in enumerate(text.splitlines(), start=1):
                for tag in CODE_TAG_RE.findall(line):
                    discovered_tags.add(tag)
                    if tag not in registered_tags:
                        unregistered.append(f"{rel}:{lineno} -> {tag}")
        if unregistered:
            preview = "\n  ".join(unregistered[:25])
            raise LedgerError(f"Unregistered retrospective tag(s) in repository code:\n  {preview}")

    rendered = render_active_invariants_markdown(entries, ledger_sha256)
    if active_md_path is not None:
        if not active_md_path.is_file():
            raise LedgerError(f"Rendered digest missing: {active_md_path}")
        actual = active_md_path.read_text(encoding="utf-8")
        if actual != rendered:
            raise LedgerError(
                f"{active_md_path} is out of sync with {ledger_path}; run 'python3 scripts/retro_ledger.py render'"
            )
        for lineno, line in enumerate(actual.splitlines(), start=1):
            if len(line.encode("utf-8")) > MAX_LINE_BYTES:
                raise LedgerError(f"{active_md_path}:{lineno} exceeds {MAX_LINE_BYTES} B")

    return {
        "entries": len(entries),
        "active_entries": sum(1 for e in entries if e["status"] == "active"),
        "registered_tags": len(registered_tags),
        "discovered_code_tags": len(discovered_tags),
        "ledger_sha256": ledger_sha256,
        "rendered_bytes": len(rendered.encode("utf-8")),
    }


def write_text_atomic(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def cmd_query(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    ledger_path = Path(args.ledger) if args.ledger else (repo_root / DEFAULT_LEDGER_REL)
    entries, _ = load_ledger(ledger_path)
    q_norm = normalize_rel_path(args.path, repo_root)
    matched = query_entries(entries, q_norm)
    out = format_query_output(matched, q_norm, as_json=args.json, unlimited=args.all)
    sys.stdout.write(out)
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    ledger_path = Path(args.ledger) if args.ledger else (repo_root / DEFAULT_LEDGER_REL)
    out_path = Path(args.out) if args.out else (repo_root / DEFAULT_ACTIVE_MD_REL)
    entries, ledger_sha256 = load_ledger(ledger_path)
    for idx, entry in enumerate(entries, start=1):
        validate_entry_schema(entry, idx)
    rendered = render_active_invariants_markdown(entries, ledger_sha256)

    if args.check:
        if not out_path.is_file():
            sys.stderr.write(f"FAIL: {out_path} does not exist.\n")
            return 1
        current = out_path.read_text(encoding="utf-8")
        if current != rendered:
            sys.stderr.write(f"FAIL: {out_path} is stale relative to {ledger_path}.\n")
            return 1
        sys.stdout.write(
            f"OK: {out_path.name} is up-to-date ({len(rendered.encode('utf-8'))}/{ACTIVE_MD_MAX_BYTES} B).\n"
        )
        return 0

    write_text_atomic(out_path, rendered)
    sys.stdout.write(
        f"Rendered {out_path} ({len(rendered.encode('utf-8'))}/{ACTIVE_MD_MAX_BYTES} B).\n"
    )
    return 0


def cmd_append(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    ledger_path = Path(args.ledger) if args.ledger else (repo_root / DEFAULT_LEDGER_REL)
    out_path = Path(args.out) if args.out else (repo_root / DEFAULT_ACTIVE_MD_REL)

    entries: list[dict[str, Any]] = []
    if ledger_path.is_file():
        entries, _ = load_ledger(ledger_path)

    gate: dict[str, str] = {}
    if args.gate_path:
        gate["path"] = normalize_rel_path(args.gate_path, repo_root)
    elif args.gate_glob:
        gate["glob"] = normalize_rel_path(args.gate_glob, repo_root)
    else:
        first_p = normalize_rel_path(args.paths[0], repo_root)
        if any(ch in first_p for ch in "*?["):
            gate["glob"] = first_p
        else:
            gate["path"] = first_p

    if args.gate_symbol:
        gate["symbol"] = args.gate_symbol
    if args.gate_must_contain:
        gate["must_contain"] = args.gate_must_contain

    norm_paths = [normalize_rel_path(p, repo_root) for p in args.paths]
    digest = args.digest.strip() if args.digest else args.invariant.strip()[:88]
    new_entry: dict[str, Any] = {
        "id": args.id.strip(),
        "date": args.date or dt.date.today().isoformat(),
        "status": args.status,
        "severity": args.severity,
        "module": args.module,
        "digest": digest,
        "invariant": args.invariant.strip(),
        "root_cause": args.root_cause.strip(),
        "paths": norm_paths,
        "legacy_tags": [t.strip() for t in (args.legacy_tags or []) if t.strip()],
        "code_refs": [r.strip() for r in (args.code_refs or norm_paths)],
        "test_refs": [r.strip() for r in (args.test_refs or norm_paths)],
        "prevention_gates": [gate],
    }

    validate_entry_schema(new_entry, len(entries) + 1)
    existing_tags: set[str] = set()
    for e in entries:
        existing_tags.add(e["id"])
        existing_tags.update(e.get("legacy_tags", []))
    if new_entry["id"] in existing_tags:
        raise LedgerError(f"Duplicate id '{new_entry['id']}' already exists in {ledger_path}")
    for ltag in new_entry["legacy_tags"]:
        if ltag in existing_tags:
            raise LedgerError(f"Duplicate legacy_tag '{ltag}' already exists in {ledger_path}")

    all_entries = entries + [new_entry]
    serialized = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in all_entries)
    new_sha = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    rendered = render_active_invariants_markdown(all_entries, new_sha)

    write_text_atomic(ledger_path, serialized)
    if not args.no_render:
        write_text_atomic(out_path, rendered)
    verify_ledger(
        repo_root=repo_root,
        ledger_path=ledger_path,
        active_md_path=None if args.no_render else out_path,
        scan_code_tags=False,
    )
    sys.stdout.write(f"Appended {new_entry['id']} to {ledger_path}.\n")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    ledger_path = Path(args.ledger) if args.ledger else (repo_root / DEFAULT_LEDGER_REL)
    out_path = None if args.skip_render_check else (Path(args.out) if args.out else (repo_root / DEFAULT_ACTIVE_MD_REL))
    stats = verify_ledger(
        repo_root=repo_root,
        ledger_path=ledger_path,
        active_md_path=out_path,
        scan_code_tags=not args.skip_code_scan,
    )
    sys.stdout.write(
        f"OK: verified {stats['entries']} ledger entries ({stats['active_entries']} active, "
        f"{stats['registered_tags']} registered tags, {stats['discovered_code_tags']} code tags matched, "
        f"digest {stats['rendered_bytes']}/{ACTIVE_MD_MAX_BYTES} B).\n"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="retro_ledger.py",
        description="Query, append, render, and verify the persistent retrospective invariant ledger.",
    )
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root path")
    parser.add_argument("--ledger", default=None, help="Override path to ledger.jsonl")
    parser.add_argument("--out", default=None, help="Override path to ACTIVE_INVARIANTS.md")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_query = sub.add_parser("query", help="Query active invariants matching a file path or glob")
    p_query.add_argument("--path", required=True, help="Repo-relative path or glob")
    p_query.add_argument("--json", action="store_true", help="Emit compact JSON output")
    p_query.add_argument("--all", action="store_true", help="Disable <800 B compact output cap")
    p_query.set_defaults(func=cmd_query)

    p_render = sub.add_parser("render", help="Deterministically render ACTIVE_INVARIANTS.md")
    p_render.add_argument("--check", action="store_true", help="Exit 1 if ACTIVE_INVARIANTS.md is stale")
    p_render.set_defaults(func=cmd_render)

    p_append = sub.add_parser("append", help="Append a validated retrospective entry")
    p_append.add_argument("--id", required=True, help="Entry ID (e.g., RETRO-CARBON-01)")
    p_append.add_argument("--module", required=True, choices=VALID_MODULES)
    p_append.add_argument("--severity", required=True, choices=VALID_SEVERITIES)
    p_append.add_argument("--status", default="active", choices=VALID_STATUSES)
    p_append.add_argument("--date", default=None, help="ISO date YYYY-MM-DD")
    p_append.add_argument("--digest", default=None, help="Short <=90 B line for ACTIVE_INVARIANTS.md")
    p_append.add_argument("--invariant", required=True, help="Actionable engineering rule")
    p_append.add_argument("--root-cause", required=True, help="Summary of historical defect")
    p_append.add_argument("--path", dest="paths", action="append", required=True, help="Affected path/glob")
    p_append.add_argument("--legacy-tag", dest="legacy_tags", action="append", default=[])
    p_append.add_argument("--code-ref", dest="code_refs", action="append", default=None)
    p_append.add_argument("--test-ref", dest="test_refs", action="append", default=None)
    p_append.add_argument("--gate-path", default=None)
    p_append.add_argument("--gate-glob", default=None)
    p_append.add_argument("--gate-symbol", default=None)
    p_append.add_argument("--gate-must-contain", default=None)
    p_append.add_argument("--no-render", action="store_true")
    p_append.set_defaults(func=cmd_append)

    p_verify = sub.add_parser("verify", help="Verify ledger schema, gates, code tags, and rendered digest")
    p_verify.add_argument("--skip-code-scan", action="store_true", help="Skip repository code tag scan")
    p_verify.add_argument("--skip-render-check", action="store_true", help="Skip ACTIVE_INVARIANTS.md check")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except LedgerError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
