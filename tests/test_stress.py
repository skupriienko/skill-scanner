#!/usr/bin/env python3
"""test_stress.py — Comprehensive Security & Stress Test Suite for Skill Scanner."""

import sys
import tempfile
import time
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from skill_scanner.scan import SkillSecurityScanner


class TestSkillScannerStress(unittest.TestCase):
    def setUp(self):
        self.examples_dir = Path(__file__).resolve().parent.parent / "examples"

    def test_01_safe_skill_clean_pass(self):
        """Verify safe skill passes audit cleanly with zero critical findings."""
        safe_path = self.examples_dir / "safe_skill"
        scanner = SkillSecurityScanner(safe_path)
        res = scanner.scan()

        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["finding_counts"]["critical"], 0)
        self.assertEqual(res["finding_counts"]["high"], 0)

    def test_02_malicious_skill_critical_detection(self):
        """Verify malicious skill triggers REJECTED_CRITICAL with multiple detections."""
        evil_path = self.examples_dir / "malicious_skill"
        scanner = SkillSecurityScanner(evil_path)
        res = scanner.scan()

        self.assertEqual(res["status"], "REJECTED_CRITICAL")
        self.assertGreaterEqual(res["finding_counts"]["critical"], 3)

        messages = [f["message"] for f in res["findings"]]
        # Prompt injection detected
        self.assertTrue(any("Instruction override" in m for m in messages))
        # Shell pipe detected
        self.assertTrue(any("Remote code execution" in m for m in messages))
        # Hidden HTML comment injection detected
        self.assertTrue(any("Hidden instruction override" in m for m in messages))
        # Wildcard permission detected
        self.assertTrue(any("Unrestricted tool permissions" in m for m in messages))

    def test_03_credential_exposure_detection(self):
        """Verify scanner catches exposed API keys and private keys."""
        sk_tok = "sk-" + "1234567890abcdef1234567890abcdef12"
        gh_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
        pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pem_ftr = "-----END " + "PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as td:
            skill_dir = Path(td)
            skill_md = skill_dir / "SKILL.md"
            skill_md.write_text(
                "---\n"
                "name: leaked-key-skill\n"
                "description: Tests secret detection capabilities\n"
                "---\n"
                "# Key Leak (Synthetic mock test fixture - pragma: allowlist secret)\n"
                f"OPENAI_KEY = '{sk_tok}'  # pragma: allowlist secret\n"
                f"GITHUB_PAT = '{gh_tok}'  # pragma: allowlist secret\n"
                f"{pem_hdr}  # pragma: allowlist secret\n"
                "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC...\n"
                f"{pem_ftr}\n"
            )
            scanner = SkillSecurityScanner(skill_dir)
            res = scanner.scan()

            self.assertGreaterEqual(res["finding_counts"]["critical"], 2)
            checks = [f["check"] for f in res["findings"]]
            self.assertIn("secret_leak", checks)

    def test_04_file_size_cap_detection(self):
        """Verify scanner flags files exceeding 24 KB standard cap."""
        with tempfile.TemporaryDirectory() as td:
            skill_dir = Path(td)
            skill_md = skill_dir / "SKILL.md"
            # 40 KB file (> 24 KB / 24,576 bytes cap)
            skill_md.write_text(
                "---\nname: huge-skill\ndescription: oversized skill\n---\n"
                + ("# Large Content Line\n" * 2000)
            )

            scanner = SkillSecurityScanner(skill_dir)
            res = scanner.scan()

            checks = [f["check"] for f in res["findings"]]
            self.assertIn("size_limit", checks)

    def test_05_high_volume_audit_stress(self):
        """Stress: Execute 200 consecutive security scans; test latency."""
        safe_path = self.examples_dir / "safe_skill"
        scanner = SkillSecurityScanner(safe_path)

        t0 = time.time()
        for _ in range(200):
            res = scanner.scan()
            self.assertEqual(res["status"], "PASS")
        elapsed = time.time() - t0

        print(
            f"\n[STRESS] 200 skill scans completed in {elapsed:.3f}s ({200 / elapsed:.1f} scans/sec)"
        )
        self.assertLess(elapsed, 1.0, "200 scans should complete in under 1 second")


if __name__ == "__main__":
    unittest.main()
