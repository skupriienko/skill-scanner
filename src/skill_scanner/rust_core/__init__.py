"""Rust acceleration core with 1:1 pure-Python fallback for skill-scanner."""

from skill_scanner.rust_core.fallback import scan_content_fallback, scan_directory_fallback
from skill_scanner.rust_core.worker import (
    is_rust_available,
    scan_content,
    scan_content_via_rust,
    scan_directory,
    scan_directory_via_rust,
)

__all__ = [
    "is_rust_available",
    "scan_content",
    "scan_content_fallback",
    "scan_content_via_rust",
    "scan_directory",
    "scan_directory_fallback",
    "scan_directory_via_rust",
]
