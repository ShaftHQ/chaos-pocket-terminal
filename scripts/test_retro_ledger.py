#!/usr/bin/env python3
"""Unit and integration verification suite for scripts/retro_ledger.py."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import retro_ledger as rl  # noqa: E402


class RetroLedgerVerificationTest(unittest.TestCase):
    def test_live_repository_verify_and_render_check(self) -> None:
        stats = rl.verify_ledger(
            repo_root=REPO_ROOT,
            ledger_path=REPO_ROOT / rl.DEFAULT_LEDGER_REL,
            active_md_path=REPO_ROOT / rl.DEFAULT_ACTIVE_MD_REL,
            scan_code_tags=True,
        )
        self.assertGreaterEqual(stats["entries"], 27)
        self.assertGreaterEqual(stats["registered_tags"], 77)
        self.assertGreaterEqual(stats["discovered_code_tags"], 61)
        self.assertLessEqual(stats["rendered_bytes"], rl.ACTIVE_MD_MAX_BYTES)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = rl.main(["--repo-root", str(REPO_ROOT), "render", "--check"])
        self.assertEqual(rc, 0)
        self.assertIn("OK:", buf.getvalue())

    def test_query_plain_and_json_stay_under_800_bytes(self) -> None:
        targets = [
            "protocol-core/src/main/java/io/shafthq/rogterm/core/AnsiTerminalBuffer.java",
            "rog-server/src/main/java/io/shafthq/rogterm/server/MtlsWebSocketServer.java",
            "android-app/src/main/java/io/shafthq/rogterm/android/MainActivity.java",
            "*",
            "nonexistent/NoSuchFile.java",
        ]
        for target in targets:
            for use_json in (False, True):
                out_buf = io.StringIO()
                argv = ["--repo-root", str(REPO_ROOT), "query", "--path", target]
                if use_json:
                    argv.append("--json")
                with redirect_stdout(out_buf):
                    rc = rl.main(argv)
                self.assertEqual(rc, 0)
                raw = out_buf.getvalue().encode("utf-8")
                self.assertLess(
                    len(raw),
                    800,
                    f"query output for {target} (json={use_json}) was {len(raw)} B (>= 800 B)",
                )
                if use_json:
                    parsed = json.loads(out_buf.getvalue())
                    self.assertEqual(parsed["path"], target)
                    self.assertIsInstance(parsed["items"], list)

    def test_append_render_stale_detection_and_duplicate_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_file = tmp_root / "protocol-core" / "Sample.java"
            src_file.parent.mkdir(parents=True, exist_ok=True)
            dyn_tag = "RE" + "TRO-UNIT-01"
            src_file.write_text(f"// {dyn_tag}\nclass Sample {{ void checkGate() {{}} }}\n", encoding="utf-8")

            ledger_file = tmp_root / "docs" / "retrospectives" / "ledger.jsonl"
            active_md = tmp_root / "docs" / "retrospectives" / "ACTIVE_INVARIANTS.md"

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = rl.main([
                    "--repo-root", str(tmp_root),
                    "--ledger", str(ledger_file),
                    "--out", str(active_md),
                    "append",
                    "--id", dyn_tag,
                    "--module", "protocol-core",
                    "--severity", "P0",
                    "--date", "2026-12-12",
                    "--digest", "Keep Sample.checkGate deterministic",
                    "--invariant", "Sample.checkGate() must remain deterministic and side-effect free.",
                    "--root-cause", "Unit test fixture for append and verify cycle.",
                    "--path", "protocol-core/Sample.java",
                    "--gate-path", "protocol-core/Sample.java",
                    "--gate-symbol", "checkGate",
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(ledger_file.is_file())
            self.assertTrue(active_md.is_file())

            # Verify clean pass with code scan enabled
            with redirect_stdout(io.StringIO()):
                rc_verify = rl.main([
                    "--repo-root", str(tmp_root),
                    "--ledger", str(ledger_file),
                    "--out", str(active_md),
                    "verify",
                ])
            self.assertEqual(rc_verify, 0)

            # Duplicate ID append must fail with exit code 1
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_dup = rl.main([
                    "--repo-root", str(tmp_root),
                    "--ledger", str(ledger_file),
                    "--out", str(active_md),
                    "append",
                    "--id", dyn_tag,
                    "--module", "protocol-core",
                    "--severity", "P1",
                    "--invariant", "Duplicate rule.",
                    "--root-cause", "Duplicate test.",
                    "--path", "protocol-core/Sample.java",
                ])
            self.assertEqual(rc_dup, 1)
            self.assertIn("Duplicate id", err_buf.getvalue())

            # Tampering ACTIVE_INVARIANTS.md must make render --check fail with exit code 1
            active_md.write_text(active_md.read_text(encoding="utf-8") + "\n<!-- drift -->\n", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                rc_stale = rl.main([
                    "--repo-root", str(tmp_root),
                    "--ledger", str(ledger_file),
                    "--out", str(active_md),
                    "render",
                    "--check",
                ])
            self.assertEqual(rc_stale, 1)

    def test_unregistered_code_tag_and_missing_gate_symbol_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_file = tmp_root / "rog-server" / "GateSample.java"
            src_file.parent.mkdir(parents=True, exist_ok=True)
            reg_tag = "RE" + "TRO-UNIT-02"
            rogue_tag = "AD" + "V9-UNREGISTERED"
            src_file.write_text(
                f"// {reg_tag} and {rogue_tag}\nclass GateSample {{ void validSymbol() {{}} }}\n",
                encoding="utf-8",
            )

            ledger_file = tmp_root / "ledger.jsonl"
            active_md = tmp_root / "ACTIVE_INVARIANTS.md"
            with redirect_stdout(io.StringIO()):
                rl.main([
                    "--repo-root", str(tmp_root),
                    "--ledger", str(ledger_file),
                    "--out", str(active_md),
                    "append",
                    "--id", reg_tag,
                    "--module", "rog-server",
                    "--severity", "P1",
                    "--digest", "Verify GateSample.validSymbol",
                    "--invariant", "GateSample must keep validSymbol.",
                    "--root-cause", "Negative test setup.",
                    "--path", "rog-server/GateSample.java",
                    "--gate-path", "rog-server/GateSample.java",
                    "--gate-symbol", "validSymbol",
                ])

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_unreg = rl.main([
                    "--repo-root", str(tmp_root),
                    "--ledger", str(ledger_file),
                    "--out", str(active_md),
                    "verify",
                ])
            self.assertEqual(rc_unreg, 1)
            self.assertIn(rogue_tag, err_buf.getvalue())

            # Remove rogue tag, break gate symbol -> verify must fail on prevention_gates
            src_file.write_text(f"// {reg_tag}\nclass GateSample {{ void renamedAway() {{}} }}\n", encoding="utf-8")
            err_buf2 = io.StringIO()
            with redirect_stderr(err_buf2):
                rc_broken_gate = rl.main([
                    "--repo-root", str(tmp_root),
                    "--ledger", str(ledger_file),
                    "--out", str(active_md),
                    "verify",
                ])
            self.assertEqual(rc_broken_gate, 1)
            self.assertIn("validSymbol", err_buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
