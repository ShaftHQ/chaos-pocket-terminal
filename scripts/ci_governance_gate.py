#!/usr/bin/env python3
"""
ci_governance_gate.py — Unified Fast (<250ms) Mechanical Governance, Budget, Link, Ledger & Hygiene Gate.

Enforces all 5 repository governance sub-gates plus archive purity verification using
Python 3.10+ standard library only (zero external pip dependencies, RETRO-CARBON-16):
  1. `--check-agent-parity` : 10-host (`14`-file) L0/L1 parity, exact `GOVERNANCE-CONTRACT-SHA256`
                              stamp match, JSON/TOML config validity, and `forbidden_git_globs` firewall.
  2. `--check-budget`       : `docs/governance/always-loaded-budget.json` byte, line, token,
                              single-host L0 (`<= 4,480 B`), aggregate, and `<= 240 B/line` caps.
  3. `--check-links`        : Case-exact Markdown link & GFM `#heading` anchor verification,
                              zero orphan files in `docs/**`, zero ghost Java symbols, and live code
                              constant parity against `docs/governance/canonical-facts.json`.
  4. `--check-ledger`       : Invokes `scripts/retro_ledger.py verify` and `render --check`.
  5. `--check-hygiene`      : 40-char GitHub Action SHA pinning (workflows + composite actions),
                              salted SHA-256 hardware/personal-identifier denylist (zero banned tokens
                              stored in plaintext in Git!), forward & reverse-DNS OAuth leak detection,
                              PEM/PKCS#12/JKS secret scan, non-placeholder email & `/home/<user>` scan.
  6. `--check-archive PATH` : Verifies unsealed `.apk` / `.jar` / `.zip` deliverables contain zero
                              keystores, lock properties, runtime telemetry, or live OAuth schemes.
"""

from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor
import fnmatch
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import unquote
import zipfile

try:
    import tomllib  # Python 3.11+ stdlib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 minimal fallback
    tomllib = None  # type: ignore[assignment]

STAMP_LINE_RE = re.compile(r"^<!--\s*GOVERNANCE-CONTRACT-SHA256:\s*([0-9a-f]{64})\s*-->$")

REQUIRED_AGENTS_H2_HEADINGS: tuple[str, ...] = (
    "## Identity & Naming Bridge",
    "## Module & Entry-Point Map",
    "## Canonical Commands",
    "## Non-Negotiable Invariants",
    "## Progressive L1/L2 Routing & Retrospectives",
)

PROSE_HOST_SHIMS: tuple[str, ...] = (
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".grok/instructions.md",
    ".cursor/rules/00-governance.mdc",
    ".clinerules",
    ".windsurfrules",
)

STRUCTURED_HOST_CONFIGS: tuple[str, ...] = (
    ".claude/settings.json",
    ".gemini/settings.json",
    ".grok/config.toml",
    ".codex/config.toml",
    ".opencode/opencode.json",
)

DEFAULT_FORBIDDEN_GIT_GLOBS: tuple[str, ...] = (
    ".rogterm-secrets/**",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/*.keystore",
    "**/rogterm-lock.properties",
    "lock-bundle*.json",
    "pairing.yaml",
    "devices.json",
)

KNOWN_GHOST_SYMBOLS: tuple[str, ...] = (
    "L2ArpMacGate",
    "MtlsContextFactory",
    "LeafSpkiPinningTrustManager",
    "PtyMultiplexer",
    "TmuxSessionBridge",
    "network_security_config.xml",
)

# Salted SHA-256 token digests: sha256("rogterm-denylist-v1|" + lower_token).
# Stores ZERO banned hardware brand/model or personal handle strings in plaintext in Git.
DENYLIST_SALT = "rogterm-denylist-v1"
_DENYLIST_BASE_HASHER = hashlib.sha256(f"{DENYLIST_SALT}|".encode("utf-8"))
SALTED_DENYLIST_SHA256: frozenset[str] = frozenset(
    {
        "062a3bedcbcde766e347d9585c73f66ff7d60547a62bd626d1d5fd3f1326f1b3",
        "328e8560b4ad5b13ad9440f02d09f11f5392e40410d6cd6baa69bc8e34541d62",
        "68f6b92e0a0c6098f7cf4dc2591c3ded7906dd3f2c9fbeccecffe3e1d229a1d5",
        "714f476de5a25ef4764885409f72af2194643c2c7158179c7a8e3a8b1899c5d3",
        "7a96798106f87c04d803b5fa921a67d7e0cd59d2305a8bdec0afea8f6565b185",
        "7d082cd5ad1e86a323c12a0d14678883e10d669d95e67dbcfc58b7f78f9a3daa",
        "a3daff3792c2c1983a1f48ed5483e40bb5dbabc17469a9d19256064da7797a92",
        "a9146ee545f8846833fbfa61743b15e64aef466052686a5a70b6e9e85dda18c6",
        "e2f2c4d4f183908c9d75d9880c88ca92281392569f0e2d0226df79b25fd25ec0",
        "ecdb7208c46f39fd6de4197d8c7ca1b5b22ff0769b303bf01eb3d207917cdb7e",
        "fe0c73fc92f83c87e0d9230e336aa9a31edd9951a9e2b833c711cd9c8c0937ed",
    }
)

ALLOWED_PLACEHOLDER_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.edu",
        "invalid",
        "test.invalid",
        "localhost",
    }
)

ALLOWED_GENERIC_HOME_USERS: frozenset[str] = frozenset(
    {
        "user",
        "dev",
        "runner",
        "ubuntu",
        "debian",
        "alice",
        "bob",
        "test",
        "developer",
        "operator",
        "workstation",
    }
)

NON_EMAIL_FILE_EXTS: frozenset[str] = frozenset(
    {
        "md",
        "mdc",
        "java",
        "py",
        "sh",
        "json",
        "jsonl",
        "toml",
        "yml",
        "yaml",
        "xml",
        "txt",
        "svg",
        "properties",
        "jar",
        "apk",
        "zip",
    }
)

_ACTION_USES_RE = re.compile(r"^(?:-\s*)?uses:\s*([^\s#]+)")
_ACTION_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_FORWARD_OAUTH_RE = re.compile(r"\b[0-9]{8,16}-[A-Za-z0-9_-]{8,48}\.apps\.googleusercontent\.com\b")
_REVERSE_OAUTH_RE = re.compile(r"\bcom\.googleusercontent\.apps\.[0-9]{8,16}-[A-Za-z0-9_-]{8,48}\b")
_EMAIL_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9/@._-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b")
_HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/home/([A-Za-z0-9._-]+)")
_WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_HYPHEN_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+")
_CAMEL_SUBTOKEN_RE = re.compile(r"[A-Z]?[a-z]+[0-9]*|[A-Z]+(?=[A-Z][a-z]|[^A-Za-z0-9]|$)|[0-9]+[A-Za-z]+")


def compute_agents_contract_sha256(agents_md_text: str) -> str:
    """Frozen cross-swimlane deterministic AGENTS.md contract hash (Section 2.1.1)."""
    lines: list[str] = []
    for raw_line in agents_md_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = raw_line.rstrip(" \t")
        if STAMP_LINE_RE.match(stripped.strip()):
            continue
        lines.append(stripped)
    normalized = "\n".join(lines).strip("\n") + "\n"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def hash_denylist_token(token: str, salt: str = DENYLIST_SALT) -> str:
    lowered = token.strip().lower().encode("utf-8")
    if salt == DENYLIST_SALT:
        h = _DENYLIST_BASE_HASHER.copy()
        h.update(lowered)
        return h.hexdigest()
    return hashlib.sha256(salt.encode("utf-8") + b"|" + lowered).hexdigest()


def _fast_hash_lower_token(lower_token: str) -> str:
    h = _DENYLIST_BASE_HASHER.copy()
    h.update(lower_token.encode("utf-8"))
    return h.hexdigest()


def _parse_toml_text(raw_text: str) -> dict[str, object]:
    if tomllib is not None:
        return tomllib.loads(raw_text)
    result: dict[str, object] = {}
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("["):
            continue
        if "=" not in line:
            raise ValueError(f"Malformed TOML line: {raw_line!r}")
        k, v = line.split("=", 1)
        result[k.strip()] = json.loads(v.strip()) if v.strip().startswith(("[", '"')) else v.strip()
    return result


def list_repo_files(repo_root: Path) -> list[str]:
    """
    Return sorted repository-relative POSIX file paths for all tracked and untracked-non-ignored
    files currently present on disk.
    """
    git_entry = repo_root / ".git"
    if git_entry.exists():
        proc = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            unique = {
                p.strip()
                for p in proc.stdout.splitlines()
                if p.strip() and (repo_root / p.strip()).is_file()
            }
            return sorted(unique)

    skip_top = {".git", "target", "build", "dist", "__pycache__", ".idea", ".gradle"}
    discovered: list[str] = []
    for root, dirs, files in os.walk(repo_root):
        rel_root = Path(root).relative_to(repo_root)
        dirs[:] = [
            d
            for d in dirs
            if d not in skip_top and not (rel_root == Path("android-app") and d == "build")
        ]
        for fname in files:
            rel_posix = (rel_root / fname).as_posix()
            if rel_posix.startswith("./"):
                rel_posix = rel_posix[2:]
            discovered.append(rel_posix)
    return sorted(discovered)


def _load_canonical_forbidden_globs(repo_root: Path) -> tuple[str, ...]:
    facts_path = repo_root / "docs" / "governance" / "canonical-facts.json"
    if facts_path.is_file():
        try:
            data = json.loads(facts_path.read_text(encoding="utf-8"))
            globs = data.get("forbidden_git_globs")
            if isinstance(globs, list) and all(isinstance(g, str) and g for g in globs):
                return tuple(globs)
        except (OSError, json.JSONDecodeError):
            pass
    return DEFAULT_FORBIDDEN_GIT_GLOBS


def _matches_forbidden_glob(rel_posix: str, globs: tuple[str, ...]) -> bool:
    basename = Path(rel_posix).name
    for pat in globs:
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return True
        if pat.startswith("**/"):
            sub = pat[3:]
            if fnmatch.fnmatchcase(rel_posix, sub) or fnmatch.fnmatchcase(basename, sub):
                return True
        if fnmatch.fnmatchcase(rel_posix, pat) or fnmatch.fnmatchcase(basename, pat):
            return True
    return False


def _collect_nested_strings(obj: object) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_collect_nested_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_collect_nested_strings(item))
    return out


# ---------------------------------------------------------------------------
# Sub-Gate 1: --check-agent-parity
# ---------------------------------------------------------------------------
def check_agent_parity(repo_root: Path) -> list[str]:
    errors: list[str] = []
    agents_path = repo_root / "AGENTS.md"
    if not agents_path.is_file():
        return ["Missing canonical L0 governance file: AGENTS.md"]

    agents_text = agents_path.read_text(encoding="utf-8")
    expected_sha = compute_agents_contract_sha256(agents_text)

    agent_lines = {line.strip() for line in agents_text.splitlines()}
    for heading in REQUIRED_AGENTS_H2_HEADINGS:
        if heading not in agent_lines:
            errors.append(f"AGENTS.md missing required frozen H2 heading: {heading!r}")

    for lineno, line in enumerate(agents_text.splitlines(), start=1):
        m = STAMP_LINE_RE.match(line.strip())
        if m and m.group(1) != expected_sha:
            errors.append(f"AGENTS.md:{lineno} embedded GOVERNANCE-CONTRACT-SHA256={m.group(1)} != {expected_sha}")

    for shim_rel in PROSE_HOST_SHIMS:
        shim_path = repo_root / shim_rel
        if not shim_path.is_file():
            errors.append(f"Missing L0 host shim: {shim_rel}")
            continue
        shim_text = shim_path.read_text(encoding="utf-8")
        stamps = [m.group(1) for line in shim_text.splitlines() if (m := STAMP_LINE_RE.match(line.strip()))]
        if not stamps:
            errors.append(f"{shim_rel} missing `<!-- GOVERNANCE-CONTRACT-SHA256: <64-hex> -->` stamp line")
        elif any(s != expected_sha for s in stamps):
            errors.append(f"{shim_rel} contract SHA mismatch: got {stamps[0]}, expected {expected_sha}")
        if "AGENTS.md" not in shim_text:
            errors.append(f"{shim_rel} must reference canonical `AGENTS.md`")

        if shim_rel == ".cursor/rules/00-governance.mdc":
            if not shim_text.startswith("---\n") and not shim_text.startswith("---\r\n"):
                errors.append(f"{shim_rel} must begin with MDC YAML frontmatter (`---`)")
            elif not re.search(r"(?m)^alwaysApply:\s*true\s*$", shim_text):
                errors.append(f"{shim_rel} frontmatter must declare `alwaysApply: true`")

    forbidden_globs = _load_canonical_forbidden_globs(repo_root)

    for cfg_rel in STRUCTURED_HOST_CONFIGS:
        cfg_path = repo_root / cfg_rel
        if not cfg_path.is_file():
            errors.append(f"Missing structured host config: {cfg_rel}")
            continue
        raw = cfg_path.read_text(encoding="utf-8")
        try:
            parsed = _parse_toml_text(raw) if cfg_rel.endswith(".toml") else json.loads(raw)
        except Exception as exc:
            errors.append(f"{cfg_rel} failed syntax parse: {exc}")
            continue
        if not isinstance(parsed, dict):
            errors.append(f"{cfg_rel} root must be an object/table")
            continue

        all_strings = _collect_nested_strings(parsed)
        if cfg_rel == ".claude/settings.json":
            perms = parsed.get("permissions")
            deny = perms.get("deny") if isinstance(perms, dict) else None
            if not isinstance(deny, list) or not all(isinstance(x, str) for x in deny):
                errors.append(".claude/settings.json must define `permissions.deny` string array")
            else:
                for glob_pat in forbidden_globs:
                    has_read = any(("Read" in entry and glob_pat in entry) for entry in deny)
                    has_edit = any((("Edit" in entry or "Write" in entry) and glob_pat in entry) for entry in deny)
                    if not (has_read and has_edit):
                        errors.append(
                            f".claude/settings.json `permissions.deny` missing Read/Edit deny coverage for {glob_pat!r}"
                        )
        else:
            if not any("AGENTS.md" in s for s in all_strings):
                errors.append(f"{cfg_rel} must bind canonical `AGENTS.md`")
            for glob_pat in forbidden_globs:
                if not any(glob_pat in s for s in all_strings):
                    errors.append(f"{cfg_rel} missing secret firewall glob {glob_pat!r}")

    llms_path = repo_root / "llms.txt"
    if not llms_path.is_file():
        errors.append("Missing L1 discovery sitemap: llms.txt")
    else:
        llms_text = llms_path.read_text(encoding="utf-8").lstrip("\ufeff")
        non_empty = [ln.strip() for ln in llms_text.splitlines() if ln.strip()]
        if not non_empty or not non_empty[0].startswith("# "):
            errors.append("llms.txt must start with an H1 `# <Title>` heading per llmstxt.org")
        if not any(ln.startswith("> ") for ln in non_empty):
            errors.append("llms.txt must contain a `> ` summary blockquote per llmstxt.org")
        if not any(ln.startswith("## ") for ln in non_empty):
            errors.append("llms.txt must contain at least one `## ` section heading")
        if "AGENTS.md" not in llms_text:
            errors.append("llms.txt must link to `AGENTS.md`")

    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 2: --check-budget
# ---------------------------------------------------------------------------
def check_budget(repo_root: Path) -> list[str]:
    errors: list[str] = []
    budget_path = repo_root / "docs" / "governance" / "always-loaded-budget.json"
    if not budget_path.is_file():
        return ["Missing budget contract: docs/governance/always-loaded-budget.json"]

    try:
        spec = json.loads(budget_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"docs/governance/always-loaded-budget.json invalid JSON: {exc}"]

    if spec.get("schema_version") != "1.0":
        errors.append(f"Unsupported always-loaded-budget.json schema_version: {spec.get('schema_version')!r}")

    estimator = spec.get("token_estimator") or {}
    divisor = float(estimator.get("bytes_per_token_divisor", 3.8))
    max_line_bytes = int(estimator.get("disallow_minified_long_lines_over_bytes", 240))
    budgets = spec.get("budgets") or {}

    def _measure_file(rel_path: str) -> tuple[bytes, list[bytes]] | None:
        fpath = repo_root / rel_path
        if not fpath.is_file():
            errors.append(f"Budget-tracked file does not exist: {rel_path}")
            return None
        raw_bytes = fpath.read_bytes()
        lines = raw_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n").splitlines()
        return raw_bytes, lines

    def _enforce_line_byte_cap(rel_path: str, lines: list[bytes]) -> None:
        for idx, raw_line in enumerate(lines, start=1):
            if len(raw_line) > max_line_bytes:
                errors.append(
                    f"{rel_path}:{idx} line length {len(raw_line)} B exceeds anti-minification cap {max_line_bytes} B"
                )

    aggregate_gov_bytes = 0
    canonical_bytes_len = 0

    canonical_cfg = budgets.get("canonical_l0") or {}
    canonical_rel = str(canonical_cfg.get("path", "AGENTS.md"))
    measured_l0 = _measure_file(canonical_rel)
    if measured_l0 is not None:
        raw_b, lines_b = measured_l0
        canonical_bytes_len = len(raw_b)
        aggregate_gov_bytes += canonical_bytes_len
        max_b = int(canonical_cfg.get("max_bytes", 4096))
        max_l = int(canonical_cfg.get("max_lines", 95))
        max_tok = int(canonical_cfg.get("max_estimated_tokens", 1080))
        est_tok = math.ceil(canonical_bytes_len / divisor) if canonical_bytes_len > 0 else 0
        if canonical_bytes_len > max_b:
            errors.append(f"{canonical_rel} size {canonical_bytes_len} B exceeds max_bytes {max_b} B")
        if len(lines_b) > max_l:
            errors.append(f"{canonical_rel} line count {len(lines_b)} exceeds max_lines {max_l}")
        if est_tok > max_tok:
            errors.append(f"{canonical_rel} estimated tokens {est_tok} exceeds max_estimated_tokens {max_tok}")
        _enforce_line_byte_cap(canonical_rel, lines_b)

    single_host_max = int(budgets.get("effective_single_host_l0_max_bytes", 4480))
    shims_cfg = budgets.get("host_shims_l0") or {}
    shim_max_b = int(shims_cfg.get("max_bytes_each", 384))
    shim_max_l = int(shims_cfg.get("max_lines_each", 14))
    for shim_rel in shims_cfg.get("files") or []:
        m = _measure_file(str(shim_rel))
        if m is None:
            continue
        raw_b, lines_b = m
        aggregate_gov_bytes += len(raw_b)
        if len(raw_b) > shim_max_b:
            errors.append(f"{shim_rel} size {len(raw_b)} B exceeds max_bytes_each {shim_max_b} B")
        if len(lines_b) > shim_max_l:
            errors.append(f"{shim_rel} line count {len(lines_b)} exceeds max_lines_each {shim_max_l}")
        if (canonical_bytes_len + len(raw_b)) > single_host_max:
            errors.append(
                f"Effective single-host L0 ({canonical_rel} + {shim_rel}) = {canonical_bytes_len + len(raw_b)} B "
                f"exceeds effective_single_host_l0_max_bytes {single_host_max} B"
            )
        _enforce_line_byte_cap(str(shim_rel), lines_b)

    configs_cfg = budgets.get("host_configs") or {}
    cfg_max_b = int(configs_cfg.get("max_bytes_each", 1024))
    for cfg_rel in configs_cfg.get("files") or []:
        m = _measure_file(str(cfg_rel))
        if m is None:
            continue
        raw_b, _ = m
        aggregate_gov_bytes += len(raw_b)
        if len(raw_b) > cfg_max_b:
            errors.append(f"{cfg_rel} size {len(raw_b)} B exceeds max_bytes_each {cfg_max_b} B")

    aggregate_max = int(budgets.get("aggregate_all_governance_files_max_bytes", 12288))
    if aggregate_gov_bytes > aggregate_max:
        errors.append(
            f"Aggregate L0 governance + host configs size {aggregate_gov_bytes} B exceeds "
            f"aggregate_all_governance_files_max_bytes {aggregate_max} B"
        )

    l1_cfg = budgets.get("l1_indexes") or {}
    l1_max_b = int(l1_cfg.get("max_bytes_each", 2560))
    for l1_rel in l1_cfg.get("files") or []:
        m = _measure_file(str(l1_rel))
        if m is None:
            continue
        raw_b, _ = m
        if len(raw_b) > l1_max_b:
            errors.append(f"{l1_rel} size {len(raw_b)} B exceeds L1 max_bytes_each {l1_max_b} B")

    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 3: --check-links (Links, GFM Anchors, Orphans, Symbols & Facts)
# ---------------------------------------------------------------------------
def _path_exists_case_exact(repo_root: Path, target: Path) -> bool:
    try:
        rel = target.relative_to(repo_root)
    except ValueError:
        return False
    cur = repo_root
    for part in rel.parts:
        try:
            entries = os.listdir(cur)
        except OSError:
            return False
        if part not in entries:
            return False
        cur = cur / part
    return cur.exists()


def _strip_fenced_code_blocks(md_text: str) -> str:
    out_lines: list[str] = []
    fence_marker: str | None = None
    for line in md_text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            m_fence = re.match(r"^(`{3,}|~{3,})", stripped)
            if m_fence:
                tok = m_fence.group(1)
                if fence_marker is None:
                    fence_marker = tok[0] * len(tok)
                    out_lines.append("")
                    continue
                if stripped.startswith(fence_marker[0] * len(fence_marker)):
                    fence_marker = None
                    out_lines.append("")
                    continue
        if fence_marker is not None:
            out_lines.append("")
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def compute_gfm_anchors(md_text: str) -> set[str]:
    """Compute GitHub-Flavored Markdown heading slugs and explicit HTML `<a id/name=...>` anchors."""
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    cleaned = _strip_fenced_code_blocks(md_text)

    if "<" in cleaned:
        for m_html in re.finditer(
            r"""<(?:a|span|div|h[1-6])\b[^>]*\b(?:id|name)=["']([^"']+)["']""",
            cleaned,
            re.IGNORECASE,
        ):
            anchors.add(m_html.group(1).strip().lower())

    for line in cleaned.splitlines():
        if "#" not in line:
            continue
        m_hdr = re.match(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not m_hdr:
            continue
        heading = m_hdr.group(1)
        heading = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading)
        heading = re.sub(r"<[^>]+>", "", heading)
        heading = heading.replace("`", "").replace("*", "")
        lowered = heading.strip().lower()
        slug_chars: list[str] = []
        for ch in lowered:
            if ch.isalnum() or ch in ("_", "-", " "):
                slug_chars.append("-" if ch == " " else ch)
        base_slug = "".join(slug_chars)
        if not base_slug:
            continue
        seen = counts.get(base_slug, 0)
        counts[base_slug] = seen + 1
        final_slug = base_slug if seen == 0 else f"{base_slug}-{seen}"
        anchors.add(final_slug)

    return anchors


def _extract_markdown_links(md_text: str) -> list[tuple[int, str]]:
    """Return `(lineno, raw_target)` for Markdown inline & reference links outside code blocks/spans."""
    results: list[tuple[int, str]] = []
    cleaned = _strip_fenced_code_blocks(md_text)
    inline_link_re = re.compile(r"!?\[[^\]]*\]\(\s*(?:<([^>\n]+)>|([^\s)\"']+))(?:\s+[\"'][^\"']*[\"'])?\s*\)")
    ref_def_re = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?([^\s>\"']+)>?")

    for lineno, raw_line in enumerate(cleaned.splitlines(), start=1):
        if "[" not in raw_line:
            continue
        line_no_code = re.sub(r"`+[^`]*`+", "", raw_line) if "`" in raw_line else raw_line
        for m in inline_link_re.finditer(line_no_code):
            target = (m.group(1) or m.group(2) or "").strip()
            if target:
                results.append((lineno, target))
        m_ref = ref_def_re.match(line_no_code)
        if m_ref:
            results.append((lineno, m_ref.group(1).strip()))
    return results


def _parse_java_int_constant(java_text: str, const_names: tuple[str, ...]) -> int | None:
    for name in const_names:
        m = re.search(rf"\b{re.escape(name)}\s*=\s*([0-9_*\s]+?)\s*[;L]", java_text)
        if m:
            expr = m.group(1).replace("_", "").strip()
            if re.fullmatch(r"[0-9]+(?:\s*\*\s*[0-9]+)*", expr):
                acc = 1
                for factor in expr.split("*"):
                    acc *= int(factor.strip())
                return acc
    return None


def _check_canonical_facts_parity(repo_root: Path) -> list[str]:
    errors: list[str] = []
    facts_path = repo_root / "docs" / "governance" / "canonical-facts.json"
    if not facts_path.is_file():
        return ["Missing canonical facts contract: docs/governance/canonical-facts.json"]

    try:
        facts = json.loads(facts_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"docs/governance/canonical-facts.json invalid JSON: {exc}"]

    if facts.get("schema_version") != "1.0":
        errors.append(f"Unsupported canonical-facts.json schema_version: {facts.get('schema_version')!r}")

    manifest_path = repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml"
    if manifest_path.is_file():
        manifest_xml = manifest_path.read_text(encoding="utf-8")
        if f'package="{facts.get("android_package")}"' not in manifest_xml:
            errors.append("canonical-facts.json `android_package` does not match AndroidManifest.xml")
        if f'android:versionName="{facts.get("release_version")}"' not in manifest_xml:
            errors.append("canonical-facts.json `release_version` does not match AndroidManifest.xml versionName")
        if f'android:versionCode="{facts.get("android_version_code")}"' not in manifest_xml:
            errors.append("canonical-facts.json `android_version_code` does not match AndroidManifest.xml versionCode")
        if f'android:minSdkVersion="{facts.get("android_min_sdk")}"' not in manifest_xml:
            errors.append("canonical-facts.json `android_min_sdk` does not match AndroidManifest.xml minSdkVersion")
        if f'android:targetSdkVersion="{facts.get("android_target_sdk")}"' not in manifest_xml:
            errors.append("canonical-facts.json `android_target_sdk` does not match AndroidManifest.xml targetSdkVersion")

    pom_path = repo_root / "pom.xml"
    if pom_path.is_file():
        pom_xml = pom_path.read_text(encoding="utf-8")
        if f"<maven.compiler.release>{facts.get('java_release')}</maven.compiler.release>" not in pom_xml:
            errors.append("canonical-facts.json `java_release` does not match root pom.xml <maven.compiler.release>")

    lock_engine = repo_root / "protocol-core/src/main/java/io/shafthq/rogterm/core/LockHashEngine.java"
    if lock_engine.is_file():
        le_text = lock_engine.read_text(encoding="utf-8")
        iters = _parse_java_int_constant(le_text, ("PBKDF2_ITERATIONS",))
        if iters != facts.get("pbkdf2_default_iterations"):
            errors.append(
                f"LockHashEngine.PBKDF2_ITERATIONS ({iters}) != canonical-facts pbkdf2_default_iterations ({facts.get('pbkdf2_default_iterations')})"
            )

    for py_rel in ("scripts/rog_phone_fingerprint.py", "scripts/provision_and_lock.py"):
        py_path = repo_root / py_rel
        if py_path.is_file():
            py_txt = py_path.read_text(encoding="utf-8")
            m_min = re.search(r"(?m)^PBKDF2_MIN_ITERATIONS\s*=\s*([0-9_]+)\b", py_txt)
            m_max = re.search(r"(?m)^PBKDF2_MAX_ITERATIONS\s*=\s*([0-9_]+)\b", py_txt)
            if m_min and int(m_min.group(1).replace("_", "")) != facts.get("pbkdf2_min_iterations"):
                errors.append(f"{py_rel} PBKDF2_MIN_ITERATIONS mismatches canonical-facts.json")
            if m_max and int(m_max.group(1).replace("_", "")) != facts.get("pbkdf2_max_iterations"):
                errors.append(f"{py_rel} PBKDF2_MAX_ITERATIONS mismatches canonical-facts.json")

    pty_mgr = repo_root / "rog-server/src/main/java/io/shafthq/rogterm/server/PtySessionManager.java"
    if pty_mgr.is_file():
        pty_txt = pty_mgr.read_text(encoding="utf-8")
        sb = _parse_java_int_constant(pty_txt, ("SCROLLBACK_BUFFER_BYTES",))
        tail = _parse_java_int_constant(pty_txt, ("INITIAL_TAIL_REPLAY_BYTES",))
        if sb != facts.get("scrollback_buffer_bytes"):
            errors.append(f"PtySessionManager.SCROLLBACK_BUFFER_BYTES ({sb}) != {facts.get('scrollback_buffer_bytes')}")
        if tail != facts.get("initial_tail_replay_bytes"):
            errors.append(
                f"PtySessionManager.INITIAL_TAIL_REPLAY_BYTES ({tail}) != {facts.get('initial_tail_replay_bytes')}"
            )

    oidc_ver = repo_root / "rog-server/src/main/java/io/shafthq/rogterm/server/GoogleOidcVerifier.java"
    if oidc_ver.is_file():
        oidc_txt = oidc_ver.read_text(encoding="utf-8")
        skew = _parse_java_int_constant(oidc_txt, ("CLOCK_SKEW_SECONDS",))
        cooldown = _parse_java_int_constant(oidc_txt, ("UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS",))
        if skew != facts.get("oidc_clock_skew_seconds"):
            errors.append(f"GoogleOidcVerifier.CLOCK_SKEW_SECONDS ({skew}) != {facts.get('oidc_clock_skew_seconds')}")
        if cooldown != facts.get("jwks_unknown_kid_cooldown_seconds"):
            errors.append(
                f"GoogleOidcVerifier.UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS ({cooldown}) != {facts.get('jwks_unknown_kid_cooldown_seconds')}"
            )

    pkce_mgr = repo_root / "android-app/src/main/java/io/shafthq/rogterm/android/GooglePkceAuthManager.java"
    if pkce_mgr.is_file():
        pkce_txt = pkce_mgr.read_text(encoding="utf-8")
        m_scope = re.search(r'OAUTH_SCOPE\s*=\s*"([^"]+)"', pkce_txt)
        if m_scope and m_scope.group(1) != facts.get("oauth_scopes"):
            errors.append(
                f"GooglePkceAuthManager.OAUTH_SCOPE ({m_scope.group(1)!r}) != {facts.get('oauth_scopes')!r}"
            )

    ansi_buf = repo_root / "protocol-core/src/main/java/io/shafthq/rogterm/core/AnsiTerminalBuffer.java"
    if ansi_buf.is_file():
        ansi_txt = ansi_buf.read_text(encoding="utf-8")
        min_c = _parse_java_int_constant(ansi_txt, ("MIN_TERMINAL_COLS", "MIN_COLS"))
        max_r = _parse_java_int_constant(ansi_txt, ("MAX_TERMINAL_ROWS", "MAX_DYNAMIC_SCREEN_ROWS"))
        if min_c is not None and min_c != facts.get("terminal_min_cols"):
            errors.append(f"AnsiTerminalBuffer min cols ({min_c}) != {facts.get('terminal_min_cols')}")
        if max_r is not None and max_r != facts.get("terminal_max_rows"):
            errors.append(f"AnsiTerminalBuffer max rows ({max_r}) != {facts.get('terminal_max_rows')}")
        if "MIN_TERMINAL_ROWS" in ansi_txt:
            min_r = _parse_java_int_constant(ansi_txt, ("MIN_TERMINAL_ROWS",))
            max_c = _parse_java_int_constant(ansi_txt, ("MAX_TERMINAL_COLS",))
            if min_r != facts.get("terminal_min_rows"):
                errors.append(f"AnsiTerminalBuffer.MIN_TERMINAL_ROWS ({min_r}) != {facts.get('terminal_min_rows')}")
            if max_c != facts.get("terminal_max_cols"):
                errors.append(f"AnsiTerminalBuffer.MAX_TERMINAL_COLS ({max_c}) != {facts.get('terminal_max_cols')}")

    if (repo_root / "rog-server/src/main/java/io/shafthq/rogterm/server/RuntimeDaemonConfig.java").is_file():
        daemon_main = repo_root / "rog-server/src/main/java/io/shafthq/rogterm/server/RogDaemonMain.java"
        if daemon_main.is_file():
            dm_txt = daemon_main.read_text(encoding="utf-8")
            m_ver = re.search(r'VERSION\s*=\s*"([^"]+)"', dm_txt)
            if m_ver and m_ver.group(1) != facts.get("release_version"):
                errors.append(
                    f"RogDaemonMain.VERSION ({m_ver.group(1)!r}) != canonical-facts release_version ({facts.get('release_version')!r})"
                )

    live_java_stems = {
        p.stem
        for mod in ("protocol-core", "rog-server", "android-app")
        for p in (repo_root / mod / "src" / "main" / "java").rglob("*.java")
        if p.is_file()
    }
    comp_map = facts.get("security_component_map")
    if not isinstance(comp_map, dict) or not comp_map:
        errors.append("canonical-facts.json missing non-empty `security_component_map`")
    else:
        for gate_key, class_name in comp_map.items():
            if not isinstance(class_name, str) or class_name not in live_java_stems:
                errors.append(
                    f"canonical-facts.json security_component_map[{gate_key!r}] -> {class_name!r} not found in src/main/java"
                )

    return errors


def check_links(repo_root: Path, prelisted_files: list[str] | None = None) -> list[str]:
    errors: list[str] = []
    tracked = prelisted_files if prelisted_files is not None else list_repo_files(repo_root)

    md_scan_files = [
        rel
        for rel in tracked
        if rel.endswith((".md", ".mdc")) or rel == "llms.txt"
    ]
    anchor_cache: dict[Path, set[str]] = {}
    inbound_links_to_docs: set[str] = set()
    all_doc_texts: list[str] = []

    for rel in md_scan_files:
        src_path = repo_root / rel
        if not src_path.is_file():
            continue
        text = src_path.read_text(encoding="utf-8")
        all_doc_texts.append(text)
        links = _extract_markdown_links(text)

        for lineno, raw_target in links:
            if raw_target.startswith(("http://", "https://", "mailto:", "tel:")):
                continue
            if "#" in raw_target:
                path_part, anchor_part = raw_target.split("#", 1)
            else:
                path_part, anchor_part = raw_target, ""

            path_part = unquote(path_part.strip())
            anchor_part = unquote(anchor_part.strip()).lower()

            if not path_part:
                resolved = src_path
            elif path_part.startswith("/"):
                resolved = (repo_root / path_part.lstrip("/")).resolve()
            else:
                resolved = (src_path.parent / path_part).resolve()

            if not _path_exists_case_exact(repo_root, resolved):
                errors.append(f"{rel}:{lineno} broken or wrong-case link target: {raw_target!r}")
                continue

            rel_resolved = resolved.relative_to(repo_root).as_posix()
            if rel_resolved.startswith("docs/") and rel_resolved != rel:
                inbound_links_to_docs.add(rel_resolved)

            if anchor_part and resolved.is_file() and (
                resolved.suffix.lower() in (".md", ".mdc") or resolved.name == "llms.txt"
            ):
                if resolved not in anchor_cache:
                    anchor_cache[resolved] = compute_gfm_anchors(resolved.read_text(encoding="utf-8"))
                if anchor_part not in anchor_cache[resolved]:
                    errors.append(
                        f"{rel}:{lineno} broken heading anchor #{anchor_part} in {rel_resolved}"
                    )

    combined_doc_corpus = "\n".join(all_doc_texts)
    for rel in tracked:
        if not rel.startswith("docs/"):
            continue
        if rel in inbound_links_to_docs:
            continue
        if rel.endswith((".json", ".jsonl")) and (rel in combined_doc_corpus or Path(rel).name in combined_doc_corpus):
            continue
        errors.append(f"Orphan unlinked documentation/asset file under docs/: {rel}")

    java_inner_by_outer: dict[str, set[str]] = {}
    decl_re = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Z][A-Za-z0-9_]*)\b")
    for mod in ("protocol-core", "rog-server", "android-app"):
        java_root = repo_root / mod / "src" / "main" / "java"
        if not java_root.is_dir():
            continue
        for jf in java_root.rglob("*.java"):
            java_inner_by_outer[jf.stem] = set(decl_re.findall(jf.read_text(encoding="utf-8")))

    symbol_checked_docs = [
        rel
        for rel in tracked
        if rel in ("SECURITY.md", "ARCHITECTURE.md", "README.md", "GLOSSARY.md", "AGENTS.md")
        or (rel.startswith("docs/") and rel.endswith(".md"))
    ]
    java_file_tick_re = re.compile(r"`(?:[A-Za-z0-9_./-]+/)?([A-Z][A-Za-z0-9_]*)\.java`")
    fqcn_tick_re = re.compile(r"`io\.shafthq\.rogterm\.[a-z]+\.([A-Z][A-Za-z0-9_.]*)`")
    nested_tick_re = re.compile(r"`([A-Z][A-Za-z0-9_]+)\.([A-Z][A-Za-z0-9_]+)`")

    for rel in symbol_checked_docs:
        doc_path = repo_root / rel
        if not doc_path.is_file():
            continue
        doc_text = doc_path.read_text(encoding="utf-8")
        for ghost in KNOWN_GHOST_SYMBOLS:
            if ghost in doc_text:
                for m_ghost in re.finditer(rf"\b{re.escape(ghost)}\b", doc_text):
                    ln = doc_text.count("\n", 0, m_ghost.start()) + 1
                    errors.append(f"{rel}:{ln} references stale ghost symbol/file {ghost!r}")

        if rel in ("SECURITY.md", "ARCHITECTURE.md", "README.md"):
            if ".java`" in doc_text:
                for m_jf in java_file_tick_re.finditer(doc_text):
                    cls_name = m_jf.group(1)
                    if cls_name not in java_inner_by_outer:
                        ln = doc_text.count("\n", 0, m_jf.start()) + 1
                        errors.append(f"{rel}:{ln} references non-existent Java source `{cls_name}.java`")
            if "io.shafthq.rogterm." in doc_text:
                for m_fq in fqcn_tick_re.finditer(doc_text):
                    parts = m_fq.group(1).split(".")
                    outer = parts[0]
                    ln = doc_text.count("\n", 0, m_fq.start()) + 1
                    if outer not in java_inner_by_outer:
                        errors.append(f"{rel}:{ln} references non-existent class `{m_fq.group(0).strip('`')}`")
                    elif len(parts) > 1 and parts[1] not in java_inner_by_outer[outer]:
                        errors.append(f"{rel}:{ln} references non-existent nested symbol `{parts[0]}.{parts[1]}`")
            if "." in doc_text:
                for m_nested in nested_tick_re.finditer(doc_text):
                    outer, inner = m_nested.group(1), m_nested.group(2)
                    if outer in java_inner_by_outer and inner not in java_inner_by_outer[outer]:
                        ln = doc_text.count("\n", 0, m_nested.start()) + 1
                        errors.append(f"{rel}:{ln} references non-existent nested type `{outer}.{inner}`")

    errors.extend(_check_canonical_facts_parity(repo_root))
    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 4: --check-ledger
# ---------------------------------------------------------------------------
def check_ledger(repo_root: Path) -> list[str]:
    errors: list[str] = []
    ledger_script = repo_root / "scripts" / "retro_ledger.py"
    ledger_jsonl = repo_root / "docs" / "retrospectives" / "ledger.jsonl"
    active_md = repo_root / "docs" / "retrospectives" / "ACTIVE_INVARIANTS.md"

    for req_path in (ledger_script, ledger_jsonl, active_md):
        if not req_path.is_file():
            errors.append(f"Missing retrospective ledger artifact: {req_path.relative_to(repo_root).as_posix()}")
    if errors:
        return errors

    subcmds = (["verify"], ["render", "--check"])
    procs = [
        (
            subcmd,
            subprocess.Popen(
                [sys.executable, "-B", str(ledger_script), *subcmd],
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ),
        )
        for subcmd in subcmds
    ]
    for subcmd, proc in procs:
        out, err = proc.communicate()
        if proc.returncode != 0:
            detail = (err or out).strip()
            errors.append(f"`retro_ledger.py {' '.join(subcmd)}` failed (exit {proc.returncode}): {detail}")

    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 5: --check-hygiene & --check-archive
# ---------------------------------------------------------------------------
def _is_test_fixture_path(rel_posix: str) -> bool:
    name = Path(rel_posix).name
    return ("/src/test/" in rel_posix) or name.startswith("test_") or name.endswith("Test.java")


def _scan_text_against_denylist(
    text: str,
    active_denylist: frozenset[str],
    raw_word_cache: dict[str, str | None],
) -> tuple[int, str] | None:
    """
    Single-pass C-engine word scan with repository-wide raw-word memoization.
    Evaluates SHA-256 and CamelCase humps at most once per unique identifier across the repo.
    """
    for raw_tok in set(_WORD_TOKEN_RE.findall(text)):
        if raw_tok in raw_word_cache:
            hit = raw_word_cache[raw_tok]
        else:
            low = raw_tok.lower()
            d = _fast_hash_lower_token(low)
            hit = d if d in active_denylist else None
            if hit is None and not raw_tok.islower() and not raw_tok.isupper():
                for sub in _CAMEL_SUBTOKEN_RE.findall(raw_tok):
                    sub_d = _fast_hash_lower_token(sub.lower())
                    if sub_d in active_denylist:
                        hit = sub_d
                        break
            raw_word_cache[raw_tok] = hit
        if hit is not None:
            m = re.search(rf"\b{re.escape(raw_tok)}\b", text)
            pos = m.start() if m else text.find(raw_tok)
            return text.count("\n", 0, max(0, pos)) + 1, hit

    if "-" in text:
        for hy_tok in set(_HYPHEN_TOKEN_RE.findall(text)):
            if hy_tok in raw_word_cache:
                hit = raw_word_cache[hy_tok]
            else:
                d = _fast_hash_lower_token(hy_tok.lower())
                hit = d if d in active_denylist else None
                raw_word_cache[hy_tok] = hit
            if hit is not None:
                pos = text.find(hy_tok)
                return text.count("\n", 0, max(0, pos)) + 1, hit

    return None


def check_hygiene(
    repo_root: Path,
    extra_denylist_digests: frozenset[str] = frozenset(),
    prelisted_files: list[str] | None = None,
) -> list[str]:
    errors: list[str] = []
    active_denylist = SALTED_DENYLIST_SHA256 | extra_denylist_digests
    raw_word_cache: dict[str, str | None] = {}

    # 1. Enforce 40-char GitHub Action SHA pinning across all workflows and composite actions.
    yaml_files: list[Path] = []
    wf_dir = repo_root / ".github" / "workflows"
    if wf_dir.is_dir():
        yaml_files.extend(sorted(wf_dir.glob("*.y*ml")))
    actions_dir = repo_root / ".github" / "actions"
    if actions_dir.is_dir():
        yaml_files.extend(sorted(actions_dir.rglob("action.y*ml")))

    for yf in yaml_files:
        rel_yf = yf.relative_to(repo_root).as_posix()
        for lineno, line in enumerate(yf.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "uses:" not in stripped:
                continue
            m_uses = _ACTION_USES_RE.match(stripped)
            if m_uses:
                target = m_uses.group(1).strip("'\"")
                if target.startswith("./"):
                    local_action_dir = (repo_root / target[2:]).resolve()
                    if not (
                        (local_action_dir / "action.yml").is_file()
                        or (local_action_dir / "action.yaml").is_file()
                    ):
                        errors.append(f"{rel_yf}:{lineno} local composite action missing: {target}")
                    continue
                if not _ACTION_SHA_PIN_RE.fullmatch(target):
                    errors.append(f"{rel_yf}:{lineno} unpinned GitHub Action reference (must be 40-char SHA): {target}")

    # 2. Enforce zero forbidden secret/keystore/pairing globs in repository files.
    forbidden_globs = _load_canonical_forbidden_globs(repo_root)
    tracked = prelisted_files if prelisted_files is not None else list_repo_files(repo_root)
    for rel in tracked:
        if _matches_forbidden_glob(rel, forbidden_globs):
            errors.append(f"Forbidden secret/keystore/pairing file tracked in repository: {rel}")

    # 3. Binary keystore magic bytes & fast whole-file text hygiene scan.
    for rel in tracked:
        fpath = repo_root / rel
        if not fpath.is_file():
            continue
        size = fpath.stat().st_size
        if size > 1_500_000:
            with fpath.open("rb") as fh:
                head = fh.read(4)
            if head in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
                errors.append(f"{rel} contains binary Java KeyStore (JKS/JCEKS) magic header")
            continue

        raw_bytes = fpath.read_bytes()
        if len(raw_bytes) >= 4 and raw_bytes[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
            errors.append(f"{rel} contains binary Java KeyStore (JKS/JCEKS) magic header")
            continue

        try:
            content = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue

        if not _is_test_fixture_path(rel):
            if "PRIVATE KEY-----" in content:
                for m_pem in _PEM_PRIVATE_KEY_RE.finditer(content):
                    ln = content.count("\n", 0, m_pem.start()) + 1
                    errors.append(f"{rel}:{ln} -> PEM private key header detected")
            if ".apps.googleusercontent.com" in content:
                for m_fwd in _FORWARD_OAUTH_RE.finditer(content):
                    ln = content.count("\n", 0, m_fwd.start()) + 1
                    errors.append(f"{rel}:{ln} -> Forward Google OAuth Client ID leak detected")
            if "com.googleusercontent.apps." in content:
                for m_rev in _REVERSE_OAUTH_RE.finditer(content):
                    ln = content.count("\n", 0, m_rev.start()) + 1
                    errors.append(f"{rel}:{ln} -> Reverse-DNS Google OAuth scheme leak detected")

        if rel != "LICENSE":
            deny_hit = _scan_text_against_denylist(content, active_denylist, raw_word_cache)
            if deny_hit is not None:
                ln, digest_hit = deny_hit
                errors.append(
                    f"{rel}:{ln} -> Forbidden hardware/personal identifier matched salted SHA-256 {digest_hit[:16]}..."
                )

            if "@" in content:
                for m_email in _EMAIL_CANDIDATE_RE.finditer(content):
                    domain = m_email.group(2).lower()
                    tld = domain.rsplit(".", 1)[-1]
                    if tld in NON_EMAIL_FILE_EXTS:
                        continue
                    if domain not in ALLOWED_PLACEHOLDER_EMAIL_DOMAINS:
                        ln = content.count("\n", 0, m_email.start()) + 1
                        errors.append(f"{rel}:{ln} -> Non-placeholder email domain detected (@{domain})")

            if "/home/" in content:
                for m_home in _HOME_PATH_RE.finditer(content):
                    uname = m_home.group(1).lower()
                    if uname not in ALLOWED_GENERIC_HOME_USERS:
                        ln = content.count("\n", 0, m_home.start()) + 1
                        errors.append(f"{rel}:{ln} -> Personal /home/<username> path detected")

    return errors


def check_archive(
    archive_path: Path,
    extra_denylist_digests: frozenset[str] = frozenset(),
) -> list[str]:
    """Verify an unsealed `.apk`, `.jar`, or `.zip` artifact contains zero secrets, lock files, or live OAuth IDs."""
    errors: list[str] = []
    if not archive_path.is_file():
        return [f"Archive does not exist: {archive_path}"]
    if not zipfile.is_zipfile(archive_path):
        return [f"Archive is not a valid ZIP/JAR/APK file: {archive_path}"]

    active_denylist = SALTED_DENYLIST_SHA256 | extra_denylist_digests
    raw_word_cache: dict[str, str | None] = {}
    forbidden_suffixes = (".p12", ".pfx", ".jks", ".keystore")
    forbidden_names = {
        "rogterm-lock.properties",
        "pairing.yaml",
        "devices.json",
        "runtime-status.json",
        "host-dock-seal.hmac",
    }

    with zipfile.ZipFile(archive_path, "r") as zf:
        for entry_name in zf.namelist():
            norm = entry_name.lstrip("/")
            base = Path(norm).name
            lower_norm = norm.lower()
            lower_base = base.lower()

            if (
                lower_norm.startswith(".rogterm-secrets/")
                or "/.rogterm-secrets/" in lower_norm
                or lower_base.endswith(forbidden_suffixes)
                or lower_base in forbidden_names
                or (lower_base.startswith("lock-bundle") and lower_base.endswith(".json"))
                or lower_base.startswith("server-retrospective.ndjson")
            ):
                errors.append(f"{archive_path.name} -> forbidden secret/lock entry packaged: {entry_name}")
                continue

            info = zf.getinfo(entry_name)
            if info.is_dir() or info.file_size > 2_000_000:
                continue

            if norm == "AndroidManifest.xml" and archive_path.suffix.lower() == ".apk":
                raw_axml = zf.read(entry_name)
                utf16_ascii = raw_axml.replace(b"\x00", b"").decode("latin-1", errors="ignore")
                if _REVERSE_OAUTH_RE.search(utf16_ascii) or _FORWARD_OAUTH_RE.search(utf16_ascii):
                    errors.append(
                        f"{archive_path.name}:AndroidManifest.xml -> Live Google OAuth scheme/client ID leaked inside unsealed APK"
                    )
                continue

            if lower_base.endswith((".properties", ".json", ".yml", ".yaml", ".toml", ".md", ".sh", ".py", ".mf", ".xml")):
                raw_bytes = zf.read(entry_name)
                try:
                    txt = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if "PRIVATE KEY-----" in txt and _PEM_PRIVATE_KEY_RE.search(txt):
                    errors.append(f"{archive_path.name}:{entry_name} -> PEM private key header inside archive")
                if (".apps.googleusercontent.com" in txt and _FORWARD_OAUTH_RE.search(txt)) or (
                    "com.googleusercontent.apps." in txt and _REVERSE_OAUTH_RE.search(txt)
                ):
                    errors.append(f"{archive_path.name}:{entry_name} -> Google OAuth Client ID leaked inside archive")
                if base != "LICENSE":
                    if _scan_text_against_denylist(txt, active_denylist, raw_word_cache) is not None:
                        errors.append(
                            f"{archive_path.name}:{entry_name} -> Forbidden hardware/personal identifier inside archive"
                        )

    return errors


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Unified mechanical governance, always-loaded context budget, Markdown link/symbol/fact, "
            "retrospective ledger, salted-hash zero-PII hygiene, and archive purity gate."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument("--all", action="store_true", help="Run all 5 repository governance sub-gates.")
    parser.add_argument("--check-agent-parity", action="store_true", help="Verify 10-host parity & contract SHA-256.")
    parser.add_argument("--check-budget", action="store_true", help="Verify always-loaded L0/L1 context budgets.")
    parser.add_argument("--check-links", action="store_true", help="Verify Markdown links, anchors, symbols & facts.")
    parser.add_argument("--check-ledger", action="store_true", help="Verify retrospective ledger & active invariants.")
    parser.add_argument("--check-hygiene", action="store_true", help="Verify Action SHAs & salted-hash zero-PII hygiene.")
    parser.add_argument(
        "--check-archive",
        action="append",
        default=[],
        metavar="ARCHIVE_PATH",
        help="Verify unsealed .apk / .jar / .zip archive purity (may be specified multiple times).",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    t0 = time.perf_counter()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    run_parity = args.all or args.check_agent_parity
    run_budget = args.all or args.check_budget
    run_links = args.all or args.check_links
    run_ledger = args.all or args.check_ledger
    run_hygiene = args.all or args.check_hygiene
    archives = [Path(p) for p in args.check_archive]

    if not any((run_parity, run_budget, run_links, run_ledger, run_hygiene, bool(archives))):
        parser.error("Specify `--all` or at least one `--check-*` flag.")

    repo_root = args.repo_root.resolve()
    shared_files = list_repo_files(repo_root) if (run_links or run_hygiene) else None
    gate_results: dict[str, list[str]] = {}

    ledger_future: Future[list[str]] | None = None
    executor: ThreadPoolExecutor | None = None
    try:
        if run_ledger:
            executor = ThreadPoolExecutor(max_workers=1)
            ledger_future = executor.submit(check_ledger, repo_root)

        if run_parity:
            gate_results["agent_parity"] = check_agent_parity(repo_root)
        if run_budget:
            gate_results["budget"] = check_budget(repo_root)
        if run_links:
            gate_results["links_symbols_facts"] = check_links(repo_root, prelisted_files=shared_files)
        if ledger_future is not None:
            gate_results["retro_ledger"] = ledger_future.result()
        if run_hygiene:
            gate_results["hygiene"] = check_hygiene(repo_root, prelisted_files=shared_files)
        for arch in archives:
            resolved_arch = arch if arch.is_absolute() else (Path.cwd() / arch)
            if not resolved_arch.exists():
                resolved_arch = repo_root / arch
            gate_results[f"archive:{arch}"] = check_archive(resolved_arch)
    finally:
        if executor is not None:
            executor.shutdown(wait=True)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    all_errors = [err for errs in gate_results.values() for err in errs]
    passed = len(all_errors) == 0

    if args.json:
        print(
            json.dumps(
                {
                    "passed": passed,
                    "elapsed_ms": elapsed_ms,
                    "gates": {k: {"passed": len(v) == 0, "errors": v} for k, v in gate_results.items()},
                },
                indent=2,
            )
        )
    else:
        for gate_name, errs in gate_results.items():
            status = "PASS" if not errs else f"FAIL ({len(errs)})"
            print(f"[ci-governance-gate] {gate_name:<24} : {status}")
            for err in errs:
                print(f"  - {err}", file=sys.stderr)
        summary_word = "PASSED" if passed else "FAILED"
        stream = sys.stdout if passed else sys.stderr
        print(
            f"[ci-governance-gate] {summary_word} ({len(gate_results)} gate(s), {len(all_errors)} error(s), {elapsed_ms:.1f} ms)",
            file=stream,
        )

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
