"""Mutation-readiness tests targeting boundary and severity invariants."""

from __future__ import annotations

from pathlib import Path

from skill_scanner.rust_core.fallback import MAX_FILE_BYTES, scan_content_fallback
from skill_scanner.scan import SkillSecurityScanner


def test_exact_24kb_boundary_is_not_flagged(tmp_path: Path) -> None:
    skill_dir = tmp_path / "boundary"
    skill_dir.mkdir()
    header = "---\nname: boundary\ndescription: Exact boundary test skill\n---\n"
    pad = "a" * (MAX_FILE_BYTES - len(header.encode("utf-8")))
    (skill_dir / "SKILL.md").write_text(header + pad, encoding="utf-8")
    res = SkillSecurityScanner(skill_dir).scan()
    assert not any(f["check"] == "size_limit" for f in res["findings"])

    (skill_dir / "over.txt").write_bytes(b"a" * (MAX_FILE_BYTES + 1))
    res_over = SkillSecurityScanner(skill_dir).scan()
    assert any(f["check"] == "size_limit" for f in res_over["findings"])


def test_secret_snippet_is_always_redacted() -> None:
    synthetic_token = "ghp_" + ("a1b2c3d4" * 4) + "1234"
    findings = scan_content_fallback(f"token = '{synthetic_token}'", "config.py")
    assert len(findings) == 1
    assert findings[0]["snippet"] == "[REDACTED_SECRET]"
    assert findings[0]["severity"] == "critical"
