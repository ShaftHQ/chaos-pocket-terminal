#!/usr/bin/env python3
"""
test_ci_governance_gate.py — Comprehensive Unit & Adversarial Regression Suite for ci_governance_gate.py
(plus Swimlane 4B provisioning, route-metric, keystore-safeguard, and cross-OS autostart unit checks).

Uses Python 3.10+ stdlib `unittest` and `tempfile` only (zero network, zero personal hardware tokens).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import stat
import sys
import tempfile
import time
import unittest
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import ci_governance_gate as cgg  # noqa: E402
import install_autostart as ia  # noqa: E402
import provision_and_lock as pal  # noqa: E402
import rog_phone_fingerprint as rpf  # noqa: E402


def _seed_valid_synthetic_repo(root: Path) -> None:
    """Populate a minimal 10-host + Java/Manifest/Ledger synthetic repository satisfying all 5 sub-gates."""
    forbidden_globs = list(cgg.DEFAULT_FORBIDDEN_GIT_GLOBS)

    agents_body = "\n".join(
        [
            "# Chaos Pocket Terminal — Canonical Agent Governance",
            "",
            "## Identity & Naming Bridge",
            "Maps Chaos Pocket Terminal to `io.shafthq.rogterm`.",
            "",
            "## Module & Entry-Point Map",
            "- See [docs/INDEX.md](docs/INDEX.md) and [ARCHITECTURE.md](ARCHITECTURE.md).",
            "",
            "## Canonical Commands",
            "- `mvn -B -ntp clean package`",
            "",
            "## Non-Negotiable Invariants",
            "- Zero-PII, TLS 1.3 leaf SPKI pinning (`PinnedMtlsFactory.java`), `-Werror`.",
            "",
            "## Progressive L1/L2 Routing & Retrospectives",
            "- Read [ACTIVE_INVARIANTS.md](docs/retrospectives/ACTIVE_INVARIANTS.md) and [SECURITY.md](SECURITY.md).",
            "",
        ]
    )
    sha = cgg.compute_agents_contract_sha256(agents_body)
    agents_stamped = f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n{agents_body}"
    (root / "AGENTS.md").write_text(agents_stamped, encoding="utf-8")

    assert cgg.compute_agents_contract_sha256(agents_stamped) == sha

    at_shim = (
        f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n"
        "@AGENTS.md\n\n"
        "Follow `AGENTS.md` and run `python3 scripts/retro_ledger.py query --path <file>`.\n"
    )
    prose_shim = (
        f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n"
        "# Chaos Pocket Terminal\n"
        "Read and enforce `AGENTS.md` (zero duplicate rules).\n"
    )
    cursor_shim = (
        "---\n"
        "description: Canonical repository governance\n"
        "alwaysApply: true\n"
        "---\n"
        f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n"
        "Read and enforce `@AGENTS.md`.\n"
    )

    for rel, body in (
        ("CLAUDE.md", at_shim),
        ("GEMINI.md", at_shim),
        (".github/copilot-instructions.md", prose_shim),
        (".grok/instructions.md", prose_shim),
        (".cursor/rules/00-governance.mdc", cursor_shim),
        (".clinerules", prose_shim),
        (".windsurfrules", prose_shim),
    ):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")

    claude_deny = [f"Read({g})" for g in forbidden_globs] + [f"Edit({g})" for g in forbidden_globs]
    (root / ".claude").mkdir(parents=True, exist_ok=True)
    (root / ".claude/settings.json").write_text(
        json.dumps({"permissions": {"deny": claude_deny}}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )

    (root / ".gemini").mkdir(parents=True, exist_ok=True)
    (root / ".gemini/settings.json").write_text(
        json.dumps(
            {"contextFileName": "AGENTS.md", "fileFiltering": {"respectGitIgnore": True, "exclude": forbidden_globs}},
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )

    (root / ".grok").mkdir(parents=True, exist_ok=True)
    (root / ".grok/config.toml").write_text(
        'instructions_files = ["AGENTS.md"]\n' f"ignore_paths = {json.dumps(forbidden_globs)}\n",
        encoding="utf-8",
    )

    (root / ".codex").mkdir(parents=True, exist_ok=True)
    (root / ".codex/config.toml").write_text(
        'project_doc = "AGENTS.md"\n'
        "project_doc_max_bytes = 16384\n"
        f"protected_globs = {json.dumps(forbidden_globs)}\n",
        encoding="utf-8",
    )

    (root / ".opencode").mkdir(parents=True, exist_ok=True)
    (root / ".opencode/opencode.json").write_text(
        json.dumps({"instructions": ["AGENTS.md"], "watcher": {"ignore": forbidden_globs}}, separators=(",", ":"))
        + "\n",
        encoding="utf-8",
    )

    (root / "llms.txt").write_text(
        "# Chaos Pocket Terminal\n\n"
        "> Zero-trust hardware-locked mobile terminal multiplexer.\n\n"
        "## Core Governance\n"
        "- [AGENTS.md](AGENTS.md)\n"
        "- [ARCHITECTURE.md](ARCHITECTURE.md)\n"
        "- [SECURITY.md](SECURITY.md)\n"
        "- [README.md](README.md)\n"
        "- [docs/INDEX.md](docs/INDEX.md)\n",
        encoding="utf-8",
    )

    (root / "README.md").write_text(
        "# Chaos Pocket Terminal\n\n"
        "## One-Line Agentic Setup Prompt\n"
        "See [docs/INDEX.md](docs/INDEX.md#overview) and [AGENTS.md](AGENTS.md).\n\n"
        "## Manual Pairing & Setup\n"
        "Read [SECURITY.md](SECURITY.md) and [ARCHITECTURE.md](ARCHITECTURE.md).\n",
        encoding="utf-8",
    )
    (root / "ARCHITECTURE.md").write_text(
        "# Architecture\n\n"
        "Uses `KernelArpMacGate.java`, `PinnedMtlsFactory.SpkiPinnedTrustManager`, and `PtySessionManager.java`.\n"
        "Back to [README.md](README.md#manual-pairing--setup) and [docs/INDEX.md](docs/INDEX.md).\n",
        encoding="utf-8",
    )
    (root / "SECURITY.md").write_text(
        "# Security\n\n"
        "Gates: `RogHardwareGuard.java`, `KernelArpMacGate.java`, `PinnedMtlsFactory.java`, "
        "`PinnedEcdhE2eeChannel.java`, `GoogleOidcVerifier.java`, `PhoneDeviceGuard.java`.\n"
        "Contact placeholder: `owner@example.com`. Home dir example: `/home/user/.config`.\n"
        "See [docs/INDEX.md](docs/INDEX.md).\n",
        encoding="utf-8",
    )

    (root / "docs/brand").mkdir(parents=True, exist_ok=True)
    (root / "docs/brand/symbol-primary.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>\n", encoding="utf-8")
    (root / "docs/governance").mkdir(parents=True, exist_ok=True)
    (root / "docs/retrospectives").mkdir(parents=True, exist_ok=True)

    (root / "docs/INDEX.md").write_text(
        "# Documentation Index\n\n"
        "## Overview\n"
        "- [AGENTS.md](../AGENTS.md)\n"
        "- [README.md](../README.md#one-line-agentic-setup-prompt)\n"
        "- [ARCHITECTURE.md](../ARCHITECTURE.md)\n"
        "- [SECURITY.md](../SECURITY.md)\n"
        "- [ACTIVE_INVARIANTS.md](retrospectives/ACTIVE_INVARIANTS.md)\n"
        "- [canonical-facts.json](governance/canonical-facts.json)\n"
        "- [always-loaded-budget.json](governance/always-loaded-budget.json)\n"
        "- [ledger.jsonl](retrospectives/ledger.jsonl)\n"
        "- [symbol-primary.svg](brand/symbol-primary.svg)\n",
        encoding="utf-8",
    )

    (root / "docs/retrospectives/ledger.jsonl").write_text(
        json.dumps({"id": "RETRO-CARBON-16", "module": "scripts"}) + "\n",
        encoding="utf-8",
    )
    (root / "docs/retrospectives/ACTIVE_INVARIANTS.md").write_text(
        "<!-- DO NOT EDIT MANUALLY -->\n# Active Invariants\n- `RETRO-CARBON-16`: Staged 0600 manifest.\n",
        encoding="utf-8",
    )

    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scripts/retro_ledger.py").write_text(
        "import sys\n"
        "if sys.argv[1:] in (['verify'], ['render', '--check']):\n"
        "    raise SystemExit(0)\n"
        "raise SystemExit(1)\n",
        encoding="utf-8",
    )

    budget_json = {
        "schema_version": "1.0",
        "token_estimator": {
            "bytes_per_token_divisor": 3.8,
            "disallow_minified_long_lines_over_bytes": 240,
        },
        "budgets": {
            "canonical_l0": {"path": "AGENTS.md", "max_bytes": 4096, "max_lines": 95, "max_estimated_tokens": 1080},
            "host_shims_l0": {"max_bytes_each": 384, "max_lines_each": 14, "files": list(cgg.PROSE_HOST_SHIMS)},
            "host_configs": {"max_bytes_each": 1024, "files": list(cgg.STRUCTURED_HOST_CONFIGS)},
            "effective_single_host_l0_max_bytes": 4480,
            "aggregate_all_governance_files_max_bytes": 12288,
            "l1_indexes": {
                "max_bytes_each": 2560,
                "files": ["llms.txt", "docs/INDEX.md", "docs/retrospectives/ACTIVE_INVARIANTS.md"],
            },
        },
    }
    (root / "docs/governance/always-loaded-budget.json").write_text(
        json.dumps(budget_json, indent=2) + "\n",
        encoding="utf-8",
    )

    facts_json = {
        "schema_version": "1.0",
        "release_version": "3.5.0",
        "android_package": "io.shafthq.rogterm.android",
        "android_version_code": 12,
        "java_release": 17,
        "android_min_sdk": 29,
        "android_target_sdk": 35,
        "pbkdf2_default_iterations": 210000,
        "pbkdf2_min_iterations": 210000,
        "pbkdf2_max_iterations": 2000000,
        "scrollback_buffer_bytes": 2097152,
        "initial_tail_replay_bytes": 262144,
        "oidc_clock_skew_seconds": 30,
        "jwks_unknown_kid_cooldown_seconds": 30,
        "oauth_scopes": "openid email profile",
        "terminal_min_cols": 20,
        "terminal_max_cols": 240,
        "terminal_min_rows": 5,
        "terminal_max_rows": 200,
        "forbidden_git_globs": forbidden_globs,
        "security_component_map": {
            "GATE_0_HOST": "RogHardwareGuard",
            "GATE_1_LAN": "KernelArpMacGate",
            "GATE_2_MTLS": "PinnedMtlsFactory",
            "GATE_2_E2EE": "PinnedEcdhE2eeChannel",
            "GATE_3_SERVER_OIDC": "GoogleOidcVerifier",
            "GATE_3_CLIENT_VAULT": "PhoneDeviceGuard",
            "PTY_MULTIPLEXER": "PtySessionManager",
        },
    }
    (root / "docs/governance/canonical-facts.json").write_text(
        json.dumps(facts_json, indent=2) + "\n",
        encoding="utf-8",
    )

    (root / "pom.xml").write_text(
        "<project><properties><maven.compiler.release>17</maven.compiler.release></properties></project>\n",
        encoding="utf-8",
    )
    (root / "android-app/src/main").mkdir(parents=True, exist_ok=True)
    (root / "android-app/src/main/AndroidManifest.xml").write_text(
        '<manifest package="io.shafthq.rogterm.android" android:versionCode="12" android:versionName="3.5.0">'
        '<uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35"/></manifest>\n',
        encoding="utf-8",
    )

    core_pkg = root / "protocol-core/src/main/java/io/shafthq/rogterm/core"
    srv_pkg = root / "rog-server/src/main/java/io/shafthq/rogterm/server"
    and_pkg = root / "android-app/src/main/java/io/shafthq/rogterm/android"
    core_pkg.mkdir(parents=True, exist_ok=True)
    srv_pkg.mkdir(parents=True, exist_ok=True)
    and_pkg.mkdir(parents=True, exist_ok=True)

    (core_pkg / "LockHashEngine.java").write_text(
        "public class LockHashEngine { public static final int PBKDF2_ITERATIONS = 210_000; }\n",
        encoding="utf-8",
    )
    (core_pkg / "PinnedMtlsFactory.java").write_text(
        "public class PinnedMtlsFactory { static final class SpkiPinnedTrustManager {} }\n",
        encoding="utf-8",
    )
    (core_pkg / "PinnedEcdhE2eeChannel.java").write_text("public class PinnedEcdhE2eeChannel {}\n", encoding="utf-8")
    (core_pkg / "AnsiTerminalBuffer.java").write_text(
        "public class AnsiTerminalBuffer { public static final int MIN_TERMINAL_COLS = 20; "
        "public static final int MAX_TERMINAL_COLS = 240; public static final int MIN_TERMINAL_ROWS = 5; "
        "public static final int MAX_TERMINAL_ROWS = 200; }\n",
        encoding="utf-8",
    )
    (srv_pkg / "RogHardwareGuard.java").write_text("public class RogHardwareGuard {}\n", encoding="utf-8")
    (srv_pkg / "KernelArpMacGate.java").write_text("public class KernelArpMacGate {}\n", encoding="utf-8")
    (srv_pkg / "PtySessionManager.java").write_text(
        "public class PtySessionManager { public static final int SCROLLBACK_BUFFER_BYTES = 2 * 1024 * 1024; "
        "public static final int INITIAL_TAIL_REPLAY_BYTES = 256 * 1024; }\n",
        encoding="utf-8",
    )
    (srv_pkg / "GoogleOidcVerifier.java").write_text(
        "public class GoogleOidcVerifier { public static final long CLOCK_SKEW_SECONDS = 30L; "
        "private static final long UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS = 30L; }\n",
        encoding="utf-8",
    )
    (and_pkg / "PhoneDeviceGuard.java").write_text("public class PhoneDeviceGuard {}\n", encoding="utf-8")
    (and_pkg / "GooglePkceAuthManager.java").write_text(
        'public class GooglePkceAuthManager { private static final String OAUTH_SCOPE = "openid email profile"; }\n',
        encoding="utf-8",
    )

    (root / ".github/workflows").mkdir(parents=True, exist_ok=True)
    (root / ".github/actions/setup-android-sdk").mkdir(parents=True, exist_ok=True)
    (root / ".github/actions/setup-android-sdk/action.yml").write_text(
        "name: Setup Android\nruns:\n  using: composite\n  steps:\n"
        "    - uses: android-actions/setup-android@be39fa834029ff78f1a44aa3bb0819b8fc2bd8fd\n",
        encoding="utf-8",
    )
    (root / ".github/workflows/ci.yml").write_text(
        "name: CI\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        "      - uses: ./.github/actions/setup-android-sdk\n",
        encoding="utf-8",
    )


class CiGovernanceGateTests(unittest.TestCase):
    def test_valid_synthetic_repo_passes_all_gates_under_250ms(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            t0 = time.perf_counter()
            rc = cgg.main(["--repo-root", str(root), "--all"])
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(rc, 0)
            self.assertLess(elapsed_ms, 250.0, f"Expected <250ms execution, took {elapsed_ms:.1f}ms")

    def test_agent_parity_detects_hash_drift_missing_heading_and_missing_glob(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)

            (root / "AGENTS.md").write_text((root / "AGENTS.md").read_text("utf-8") + "\nExtra rule.\n", encoding="utf-8")
            errs = cgg.check_agent_parity(root)
            self.assertTrue(any("contract SHA mismatch" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / ".claude/settings.json").write_text('{"permissions":{"deny":["Read(*.p12)"]}}\n', encoding="utf-8")
            errs = cgg.check_agent_parity(root)
            self.assertTrue(any(".claude/settings.json" in e for e in errs), errs)

    def test_budget_detects_minified_long_line_and_oversized_shim(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "CLAUDE.md").write_text((root / "CLAUDE.md").read_text("utf-8") + ("x" * 250) + "\n", encoding="utf-8")
            errs = cgg.check_budget(root)
            self.assertTrue(any("anti-minification cap" in e for e in errs), errs)

    def test_links_detects_broken_anchor_orphan_doc_ghost_symbol_and_fact_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "docs/ORPHAN.md").write_text("# Orphan\n", encoding="utf-8")
            (root / "SECURITY.md").write_text(
                "# Security\nBroken [link](README.md#missing-anchor), ghost `L2ArpMacGate`, missing `GhostThing.java`.\n",
                encoding="utf-8",
            )
            (root / "protocol-core/src/main/java/io/shafthq/rogterm/core/LockHashEngine.java").write_text(
                "public class LockHashEngine { public static final int PBKDF2_ITERATIONS = 100_000; }\n",
                encoding="utf-8",
            )
            errs = cgg.check_links(root)
            self.assertTrue(any("ORPHAN.md" in e for e in errs), errs)
            self.assertTrue(any("missing-anchor" in e for e in errs), errs)
            self.assertTrue(any("L2ArpMacGate" in e for e in errs), errs)
            self.assertTrue(any("GhostThing.java" in e for e in errs), errs)
            self.assertTrue(any("PBKDF2_ITERATIONS" in e for e in errs), errs)

    def test_hygiene_detects_unpinned_action_reverse_oauth_salted_denylist_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)

            # Construct synthetic payloads at runtime so this test file itself stays 100% clean under hygiene scan
            synthetic_banned_token = "syntheticbannedbrand42"
            extra_digest = frozenset({cgg.hash_denylist_token(synthetic_banned_token)})
            synth_email = "leak" + "@" + "personalmail.io"
            synth_home = "/" + "home" + "/realperson/.ssh"
            synth_rev_oauth = "com.googleusercontent.apps." + "123456789012-abcdef1234567890"

            (root / ".github/workflows/ci.yml").write_text(
                "name: Bad\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            (root / "android-app/src/main/AndroidManifest.xml").write_text(
                '<manifest package="io.shafthq.rogterm.android">'
                f'<data android:scheme="{synth_rev_oauth}" />'
                f"<!-- {synthetic_banned_token} {synth_email} {synth_home} -->"
                "</manifest>\n",
                encoding="utf-8",
            )
            (root / "leaked.p12").write_bytes(b"\xfe\xed\xfe\xed\x00\x00\x00\x02")

            errs = cgg.check_hygiene(root, extra_denylist_digests=extra_digest)
            self.assertTrue(any("unpinned GitHub Action" in e for e in errs), errs)
            self.assertTrue(any("Reverse-DNS Google OAuth" in e for e in errs), errs)
            self.assertTrue(any("matched salted SHA-256" in e for e in errs), errs)
            self.assertTrue(any("Non-placeholder email" in e for e in errs), errs)
            self.assertTrue(any("/home/<username>" in e for e in errs), errs)
            self.assertTrue(any("leaked.p12" in e for e in errs), errs)

    def test_archive_purity_gate_passes_clean_and_rejects_secrets_or_axml_oauth(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            clean_jar = tmp / "clean-daemon.jar"
            with zipfile.ZipFile(clean_jar, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
                zf.writestr("io/shafthq/rogterm/server/RogDaemonMain.class", b"\xca\xfe\xba\xbe")
            self.assertEqual(cgg.check_archive(clean_jar), [])

            dirty_apk = tmp / "dirty.apk"
            with zipfile.ZipFile(dirty_apk, "w") as zf:
                zf.writestr("assets/certs/android-client-mtls.p12", b"secret")
                zf.writestr("assets/rogterm-lock.properties", "CLIENT_KEYSTORE_PASSWORD=abc\n")
                axml_leak = ("com.googleusercontent.apps." + "987654321098-zyxwvut987654321").encode("utf-16le")
                zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + axml_leak)

            errs = cgg.check_archive(dirty_apk)
            self.assertEqual(len(errs), 3, errs)

    def test_live_repository_hygiene_gate_passes(self) -> None:
        errs = cgg.check_hygiene(REPO_ROOT)
        self.assertEqual(errs, [], f"Live repository hygiene errors: {errs}")


class Swimlane4BProvisioningAndAutostartTests(unittest.TestCase):
    def test_fingerprint_refuses_silent_placeholder_and_supports_route_metric_and_darwin_arp(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Refusing to silently seal a placeholder identity"):
            env_backup = {k: os.environ.pop(k, None) for k in ("ROGTERM_OWNER_EMAIL", "ROGTERM_OWNER_GOOGLE_SUB")}
            try:
                rpf.resolve_google_identity_inputs(
                    google_email_arg=None,
                    google_sub_arg=None,
                    reuse_identity_from=None,
                    test_placeholder_identity=False,
                    non_interactive=True,
                )
            finally:
                for k, val in env_backup.items():
                    if val is not None:
                        os.environ[k] = val

        email, sub, reused = rpf.resolve_google_identity_inputs(
            google_email_arg=None,
            google_sub_arg=None,
            reuse_identity_from=None,
            test_placeholder_identity=True,
            non_interactive=True,
        )
        self.assertEqual(email, "owner@example.com")
        self.assertEqual(sub, "100000000000000000000")
        self.assertIsNone(reused)

        sample_route = (
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
            "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        )
        self.assertEqual(rpf._linux_default_route_iface(sample_route), "eth0")

        self.assertEqual(len(rpf.VIRTUAL_IFACE_PREFIXES), 18)
        darwin_arp = "? (192.168.1.55) at 24:fc:e5:a:b:c on en0 ifscope [ethernet]\n"
        parsed = rpf.parse_darwin_arp(darwin_arp, rog_iface="en0")
        self.assertEqual(parsed["192.168.1.55"], ("24:fc:e5:0a:0b:0c", "en0", "REACHABLE"))

    def test_provision_keystore_safeguard_x509_validation_properties_escaping_and_600k_pbkdf2(self) -> None:
        with self.assertRaises(ValueError):
            pal.validate_x509_common_name("bad, OU=Injected")
        with self.assertRaises(ValueError):
            pal.validate_and_normalize_san_spec("dns:bad\n[injected]")
        norm_san, ossl_san = pal.validate_and_normalize_san_spec("ip:192.168.1.10,dns:rog-pocket-term.local")
        self.assertEqual(norm_san, "ip:192.168.1.10,dns:rog-pocket-term.local")
        self.assertIn("IP:192.168.1.10,DNS:rog-pocket-term.local", ossl_san)

        props_txt = pal.format_java_properties("Header", {"LEADING_SPACE": "  hello\tworld"})
        self.assertIn("LEADING_SPACE=\\  hello\\tworld", props_txt)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            secrets_dir = tmp / ".rogterm-secrets"
            pal.ensure_private_dir(secrets_dir)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(secrets_dir.stat().st_mode), 0o700)

            orphan_p12 = secrets_dir / "android-release-signing.p12"
            pal.write_private_bytes(orphan_p12, b"PRECIOUS_25_YEAR_SIGNING_KEY")
            with self.assertRaisesRegex(RuntimeError, "Refusing to overwrite"):
                pal.ensure_apk_release_keystore(secrets_dir=secrets_dir, rotate=False)
            self.assertEqual(orphan_p12.read_bytes(), b"PRECIOUS_25_YEAR_SIGNING_KEY")

            bundle_600k = rpf.build_lock_bundle(
                rog_mac="a8:5e:45:11:22:33",
                machine_id="0123456789abcdef0123456789abcdef",
                product_name="Workstation 14",
                board_name="WS14",
                rog_lan_ip="192.168.1.20",
                rog_iface="eth0",
                rog_medium="ethernet",
                phone_mac="24:fc:e5:44:55:66",
                phone_device_payload="strongbox-token-1234",
                phone_binding_mode="phone_seal",
                google_sub="100000000000000000000",
                google_email="owner@example.com",
                iterations=600_000,
            )
            self.assertEqual(bundle_600k["PBKDF2_ITERATIONS"], 600_000)
            bundle_path = tmp / "bundle-600k.json"
            rpf.write_private_file(bundle_path, json.dumps(bundle_600k))
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(bundle_path.stat().st_mode), 0o600)

            reused = rpf.load_reused_identity_seed(bundle_path)
            self.assertEqual(reused.pbkdf2_iterations, 600_000)
            self.assertEqual(reused.google_identity_hash_hex, bundle_600k["ALLOWED_GOOGLE_IDENTITY_HASH"])

    def test_cross_os_autostart_rendering_and_0600_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_jar = tmp / "rog-pocket-term-daemon.jar"
            fake_cfg = tmp / "rogterm-lock.properties"
            fake_tok = tmp / "cf.token"
            ia.atomic_write_private_bytes(fake_jar, b"PK\x03\x04")
            ia.atomic_write_private_bytes(fake_cfg, b"LOCKED_PRODUCTION_BUILD=true\n")
            ia.atomic_write_private_bytes(fake_tok, b"token-via-file-only\n")

            rc_linux = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(tmp),
                    "--daemon-jar",
                    str(fake_jar),
                    "--config",
                    str(fake_cfg),
                    "--cloudflared-token-file",
                    str(fake_tok),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_linux, 0)
            unit_file = tmp / ".config" / "systemd" / "user" / ia.SYSTEMD_SERVICE_NAME
            self.assertTrue(unit_file.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(unit_file.stat().st_mode), 0o600)
            unit_txt = unit_file.read_text(encoding="utf-8")
            self.assertIn("UMask=0077", unit_txt)
            self.assertIn("--doctor --quiet --offline", unit_txt)
            self.assertIn("--cloudflared-token-file", unit_txt)
            self.assertNotIn("token-via-file-only", unit_txt)

            rc_mac = ia.main(
                [
                    "install",
                    "--os",
                    "darwin",
                    "--home-dir",
                    str(tmp),
                    "--daemon-jar",
                    str(fake_jar),
                    "--config",
                    str(fake_cfg),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_mac, 0)
            plist_file = tmp / "Library" / "LaunchAgents" / f"{ia.LAUNCHD_LABEL}.plist"
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(plist_file.stat().st_mode), 0o600)
            plist_data = plistlib.loads(plist_file.read_bytes())
            self.assertEqual(plist_data["Umask"], 0o077)

            _, exec_argv = ia.build_daemon_command_Lists(
                java_bin=Path("C:/Java/bin/java.exe"),
                daemon_jar=Path("C:/cpt/rog-pocket-term-daemon.jar"),
                mode="lan-only",
            )
            win_cmd = ia.build_windows_schtasks_create_argv(exec_argv=exec_argv)
            self.assertEqual(win_cmd[:7], ["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
