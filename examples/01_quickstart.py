"""Quickstart example: scan safe and malicious agent skills."""

from __future__ import annotations

from pathlib import Path

from skill_scanner import SkillSecurityScanner


def main() -> None:
    examples_dir = Path(__file__).resolve().parent
    for name in ("safe_skill", "malicious_skill"):
        target = examples_dir / name
        result = SkillSecurityScanner(target).scan()
        print(
            f"{name}: status={result['status']} "
            f"files={result['files_scanned_count']} "
            f"findings={result['total_findings']}"
        )


if __name__ == "__main__":
    main()
