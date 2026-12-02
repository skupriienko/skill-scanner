"""Integration tests for skill-scanner CLI and end-to-end directory audits."""

from __future__ import annotations

import json
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603
        [sys.executable, "-m", "skill_scanner.cli", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_scan_safe_skill_exits_zero() -> None:
    proc = _run_cli(["scan", str(REPO_ROOT / "examples" / "safe_skill")])
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["status"] == "PASS"


def test_cli_scan_malicious_fail_on_critical_and_no_fail_on_critical() -> None:
    evil_dir = REPO_ROOT / "examples" / "malicious_skill"
    proc_fail = _run_cli(["scan", str(evil_dir), "--fail-on-critical"])
    assert proc_fail.returncode == 1
    payload = json.loads(proc_fail.stdout)
    assert payload["status"] == "REJECTED_CRITICAL"

    proc_no_fail = _run_cli(["scan", str(evil_dir), "--no-fail-on-critical"])
    assert proc_no_fail.returncode == 0
    payload_no_fail = json.loads(proc_no_fail.stdout)
    assert payload_no_fail["status"] == "REJECTED_CRITICAL"


def test_cli_audit_and_benchmark() -> None:
    proc_audit = _run_cli(["audit", str(REPO_ROOT / "examples" / "safe_skill")])
    assert proc_audit.returncode == 0
    assert "PASS" in proc_audit.stdout

    proc_bench = _run_cli(["benchmark"])
    assert proc_bench.returncode == 0
    data = json.loads(proc_bench.stdout)
    assert "after_skill_scanner" in data


@pytest.mark.parametrize("subcmd", ["scan", "audit"])
def test_cli_missing_path_exits_nonzero(subcmd: str, tmp_path: Path) -> None:
    proc = _run_cli([subcmd, str(tmp_path / "missing_skill")])
    assert proc.returncode == 1
