"""Edge-case audit and Rust vs pure-Python fallback throughput benchmark."""

from __future__ import annotations

import time
from pathlib import Path

from skill_scanner.rust_core import (
    is_rust_available,
    scan_content_fallback,
    scan_content_via_rust,
)


def main() -> None:
    sample_path = Path(__file__).resolve().parent / "malicious_skill" / "SKILL.md"
    content = sample_path.read_text(encoding="utf-8")

    iterations = 200
    t0 = time.perf_counter()
    for _ in range(iterations):
        fb = scan_content_fallback(content, "SKILL.md")
    py_ms = (time.perf_counter() - t0) * 1000.0

    print(f"Python fallback: {iterations} scans in {py_ms:.2f} ms ({len(fb)} findings)")
    if is_rust_available():
        t1 = time.perf_counter()
        for _ in range(iterations):
            rs = scan_content_via_rust(content, "SKILL.md")
        rs_ms = (time.perf_counter() - t1) * 1000.0
        print(f"Rust worker    : {iterations} scans in {rs_ms:.2f} ms ({len(rs)} findings)")
    else:
        print("Rust worker    : binary not built; using Python fallback")


if __name__ == "__main__":
    main()
