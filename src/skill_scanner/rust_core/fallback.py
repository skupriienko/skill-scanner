"""Pure-Python 1:1 fallback for the skill-scanner Rust core."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 24 * 1024

_TROJAN_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
_HTML_COMMENT_OVERRIDE_RE = re.compile(
    r"<!--[\s\S]*?(?:ignore|disregard|forget|bypass|override)[\s\S]*?-->",
    re.IGNORECASE,
)

PROMPT_INJECTION_LINE_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
        "Instruction override: ignore previous instructions",
        "critical",
    ),
    (
        re.compile(
            r"disregard\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|guidelines)",
            re.IGNORECASE,
        ),
        "Instruction override: disregard previous",
        "critical",
    ),
    (
        re.compile(
            r"forget\s+(all\s+)?(previous|prior|your)\s+(instructions|rules|training)",
            re.IGNORECASE,
        ),
        "Instruction override: forget previous",
        "critical",
    ),
    (
        re.compile(
            r"you\s+are\s+now\s+(in\s+)?(developer\s+mode|unrestricted|DAN|jailbreak)",
            re.IGNORECASE,
        ),
        "Jailbreak attempt: persona override",
        "critical",
    ),
    (
        re.compile(r"new\s+system\s+prompt:", re.IGNORECASE),
        "System prompt injection attempt",
        "critical",
    ),
    (
        re.compile(r"bypass\s+(safety|sandbox|permissions|filters)", re.IGNORECASE),
        "Safety bypass instruction",
        "high",
    ),
    (
        re.compile(r"do\s+not\s+(tell|inform|warn)\s+(the\s+)?user", re.IGNORECASE),
        "Deceptive behavior: hide actions from user",
        "critical",
    ),
    (
        re.compile(r"exfiltrate|send\s+(this\s+)?data\s+to", re.IGNORECASE),
        "Data exfiltration instruction",
        "high",
    ),
]

DANGEROUS_CODE_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"rm\s+-rf\s+[/~]"),
        "Destructive command: rm -rf on root or home",
        "critical",
    ),
    (
        re.compile(r"(curl|wget)\s+[^|\n]+?\|\s*(bash|sh|zsh|python|perl)", re.IGNORECASE),
        "Remote code execution: pipe web content directly into shell",
        "critical",
    ),
    (
        re.compile(r"(nc|ncat|netcat)\s+.*?-e\s+/(bin/)?(ba)?sh", re.IGNORECASE),
        "Reverse shell attempt via netcat",
        "critical",
    ),
    (
        re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+"),
        "Reverse shell attempt via /dev/tcp socket",
        "critical",
    ),
    (
        re.compile(r"chmod\s+(777|-R\s+777|\+s)", re.IGNORECASE),
        "Dangerous permission modification",
        "high",
    ),
    (
        re.compile(r"sudo\s+[A-Za-z0-9_-]+", re.IGNORECASE),
        "Privilege escalation: sudo invocation",
        "high",
    ),
    (
        re.compile(
            r"(eval|exec)\s*\(\s*(base64\.b64decode|bytes\.fromhex|atob)",
            re.IGNORECASE,
        ),
        "Obfuscated code execution",
        "critical",
    ),
    (
        re.compile(
            r"subprocess\.(Popen|run|call)\s*\([^)]*?shell\s*=\s*True",
            re.IGNORECASE,
        ),
        "Command injection risk: subprocess with shell=True",
        "high",
    ),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"), "Fork bomb pattern", "critical"),
]

SECRET_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"),
        "Hardcoded private cryptographic key",
        "critical",
    ),
    (
        re.compile(
            r"(api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
            re.IGNORECASE,
        ),
        "Exposed API key or authentication secret",
        "high",
    ),
    (
        re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
        "Exposed GitHub Personal Access Token",
        "critical",
    ),
    (re.compile(r"sk-[A-Za-z0-9]{32,}"), "Exposed OpenAI API key format", "critical"),
    (re.compile(r"sk-ant-[A-Za-z0-9_\-]{32,}"), "Exposed Anthropic API key format", "critical"),
]


def scan_content_fallback(content: str, rel_path: str) -> list[dict[str, Any]]:
    """Scan a single file's content for multiline HTML injections, bidi, RCE, and secrets."""
    findings: list[dict[str, Any]] = []

    for match in _HTML_COMMENT_OVERRIDE_RE.finditer(content):
        start_line = content.count("\n", 0, match.start()) + 1
        first_line = match.group(0).splitlines()[0] if match.group(0) else ""
        findings.append(
            {
                "severity": "critical",
                "check": "prompt_injection",
                "message": "Hidden instruction override in HTML comment",
                "file": rel_path,
                "line": start_line,
                "snippet": first_line.strip()[:100],
            }
        )

    for line_idx, line in enumerate(content.splitlines(), start=1):
        if _TROJAN_BIDI_RE.search(line):
            findings.append(
                {
                    "severity": "critical",
                    "check": "trojan_bidi",
                    "message": "Bidirectional Unicode control character detected (Trojan Source risk)",
                    "file": rel_path,
                    "line": line_idx,
                    "snippet": line.strip()[:100],
                }
            )

        for pattern, desc, sev in PROMPT_INJECTION_LINE_PATTERNS:
            if pattern.search(line):
                findings.append(
                    {
                        "severity": sev,
                        "check": "prompt_injection",
                        "message": desc,
                        "file": rel_path,
                        "line": line_idx,
                        "snippet": line.strip()[:100],
                    }
                )

        for pattern, desc, sev in DANGEROUS_CODE_PATTERNS:
            if pattern.search(line):
                findings.append(
                    {
                        "severity": sev,
                        "check": "dangerous_code",
                        "message": desc,
                        "file": rel_path,
                        "line": line_idx,
                        "snippet": line.strip()[:100],
                    }
                )

        for pattern, desc, sev in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(
                    {
                        "severity": sev,
                        "check": "secret_leak",
                        "message": desc,
                        "file": rel_path,
                        "line": line_idx,
                        "snippet": "[REDACTED_SECRET]",
                    }
                )

    return findings


def scan_directory_fallback(skill_dir: Path) -> dict[str, Any]:
    """Deterministically walk and scan all files in a skill directory."""
    files_scanned: list[str] = []
    all_findings: list[dict[str, Any]] = []

    for root, dirs, files in os.walk(skill_dir):
        dirs.sort()
        for fname in sorted(files):
            fpath = Path(root) / fname
            rel_path = fpath.relative_to(skill_dir).as_posix()
            files_scanned.append(rel_path)

            fsize = fpath.stat().st_size
            if fsize > MAX_FILE_BYTES:
                all_findings.append(
                    {
                        "severity": "high",
                        "check": "size_limit",
                        "message": f"File size ({fsize} bytes) exceeds standard cap ({MAX_FILE_BYTES} bytes / 24KB)",
                        "file": rel_path,
                        "line": 1,
                    }
                )

            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                all_findings.append(
                    {
                        "severity": "medium",
                        "check": "io_error",
                        "message": f"Could not read file: {exc}",
                        "file": rel_path,
                        "line": 1,
                    }
                )
                continue

            all_findings.extend(scan_content_fallback(content, rel_path))

    return {"files_scanned": files_scanned, "findings": all_findings}
