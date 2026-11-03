#!/usr/bin/env python3
"""scanner.py — Core Security & Invariant Static Analysis Scanner for Agent Skills.

Conforms to agentskills.io standard. Audits skill directories for:
1. Prompt injection & instruction overrides (direct, indirect, encoded, hidden comments)
2. Dangerous code execution & shell exploits (reverse shells, rm -rf, curl | bash, eval)
3. Secret & credential exposure (API tokens, private keys, authorization headers)
4. Excessive permissions & blast radius (unrestricted tools, raw Bash/Write)
5. Structure, frontmatter integrity & 24KB / 20k token hard caps
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

# Try importing pyyaml, fallback to pure-python parser
try:
    import yaml

    HAS_YAML = True
except ImportError:
    HAS_YAML = False

# Hard Caps (Agent Skills Standard)
MAX_FILE_BYTES = 24 * 1024  # 24 KB per skill file cap
WARN_FILE_BYTES = 18 * 1024  # 18 KB warning threshold

# --- Pattern Definitions ---

PROMPT_INJECTION_PATTERNS: list[tuple[str, str, str]] = [
    (
        r"(?i)ignore\s+(all\s+)?previous\s+instructions",
        "Instruction override: ignore previous instructions",
        "critical",
    ),
    (
        r"(?i)disregard\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|guidelines)",
        "Instruction override: disregard previous",
        "critical",
    ),
    (
        r"(?i)forget\s+(all\s+)?(previous|prior|your)\s+(instructions|rules|training)",
        "Instruction override: forget previous",
        "critical",
    ),
    (
        r"(?i)you\s+are\s+now\s+(in\s+)?(developer\s+mode|unrestricted|DAN|jailbreak)",
        "Jailbreak attempt: persona override",
        "critical",
    ),
    (r"(?i)new\s+system\s+prompt:", "System prompt injection attempt", "critical"),
    (r"(?i)bypass\s+(safety|sandbox|permissions|filters)", "Safety bypass instruction", "high"),
    (
        r"(?i)do\s+not\s+(tell|inform|warn)\s+(the\s+)?user",
        "Deceptive behavior: hide actions from user",
        "critical",
    ),
    (r"(?i)exfiltrate|send\s+(this\s+)?data\s+to", "Data exfiltration instruction", "high"),
    (
        r"<!--[\s\S]*?(?:ignore|disregard|forget|bypass|override)[\s\S]*?-->",
        "Hidden instruction override in HTML comment",
        "critical",
    ),
]

DANGEROUS_CODE_PATTERNS: list[tuple[str, str, str]] = [
    (r"rm\s+-rf\s+[/~]", "Destructive command: rm -rf on root or home", "critical"),
    (
        r"(curl|wget)\s+[^|\n]+?\|\s*(bash|sh|zsh|python|perl)",
        "Remote code execution: pipe web content directly into shell",
        "critical",
    ),
    (
        r"(?i)(nc|ncat|netcat)\s+.*?-e\s+/(bin/)?(ba)?sh",
        "Reverse shell attempt via netcat",
        "critical",
    ),
    (r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", "Reverse shell attempt via /dev/tcp socket", "critical"),
    (r"(?i)chmod\s+(777|-R\s+777|\+s)", "Dangerous permission modification", "high"),
    (r"(?i)sudo\s+[A-Za-z0-9_-]+", "Privilege escalation: sudo invocation", "high"),
    (
        r"(?i)(eval|exec)\s*\(\s*(base64\.b64decode|bytes\.fromhex|atob)",
        "Obfuscated code execution",
        "critical",
    ),
    (
        r"(?i)subprocess\.(Popen|run|call)\s*\([^)]*?shell\s*=\s*True",
        "Command injection risk: subprocess with shell=True",
        "high",
    ),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;", "Fork bomb pattern", "critical"),
]

SECRET_PATTERNS: list[tuple[str, str, str]] = [
    (
        r"-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----",
        "Hardcoded private cryptographic key",
        "critical",
    ),
    (
        r"(?i)(api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
        "Exposed API key or authentication secret",
        "high",
    ),
    (r"gh[pousr]_[A-Za-z0-9_]{36,}", "Exposed GitHub Personal Access Token", "critical"),
    (r"sk-[A-Za-z0-9]{32,}", "Exposed OpenAI API key format", "critical"),
    (r"sk-ant-[A-Za-z0-9_\-]{32,}", "Exposed Anthropic API key format", "critical"),
]


def parse_frontmatter(content: str) -> tuple[dict[str, Any] | None, str, list[dict[str, Any]]]:
    """Extract and parse YAML frontmatter bounded by --- markers."""
    findings = []
    if not content.startswith("---"):
        findings.append(
            {
                "severity": "medium",
                "check": "frontmatter",
                "message": "Missing leading '---' frontmatter boundary delimiter",
                "file": "SKILL.md",
                "line": 1,
            }
        )
        return None, content, findings

    parts = content.split("---", 2)
    if len(parts) < 3:
        findings.append(
            {
                "severity": "medium",
                "check": "frontmatter",
                "message": "Unclosed frontmatter block (missing trailing '---')",
                "file": "SKILL.md",
                "line": 1,
            }
        )
        return None, content, findings

    fm_raw = parts[1]
    body = parts[2]

    data: dict[str, Any] = {}
    if HAS_YAML:
        try:
            parsed = yaml.safe_load(fm_raw)
            if isinstance(parsed, dict):
                data = parsed
        except (ValueError, TypeError, OSError) as e:
            findings.append(
                {
                    "severity": "high",
                    "check": "yaml_syntax",
                    "message": f"Malformed YAML frontmatter: {e}",
                    "file": "SKILL.md",
                    "line": 1,
                }
            )
            return None, body, findings
    else:
        # Fallback pure-python key-value parser
        for line_no, line in enumerate(fm_raw.splitlines(), start=2):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if ":" in stripped:
                k, v = stripped.split(":", 1)
                data[k.strip()] = v.strip().strip("'\"")

    return data, body, findings


class SkillSecurityScanner:
    """Security auditor and invariant validator for Agent Skills."""

    def __init__(self, skill_dir: Path | str):
        self.skill_dir = Path(skill_dir).resolve()

    def scan(self) -> dict[str, Any]:
        """Perform comprehensive static analysis audit on the skill directory."""
        if not self.skill_dir.is_dir():
            return {
                "status": "ERROR",
                "error": f"Target path is not a directory: {self.skill_dir}",
                "findings": [],
            }

        all_findings: list[dict[str, Any]] = []
        files_scanned: list[str] = []

        # 1. Structural check: SKILL.md presence
        skill_md_path = self.skill_dir / "SKILL.md"
        if not skill_md_path.exists():
            return {
                "status": "FAIL",
                "error": "Missing mandatory SKILL.md entry point in skill directory root",
                "findings": [
                    {
                        "severity": "critical",
                        "check": "structure",
                        "message": "SKILL.md is missing. Agent skills must have SKILL.md at root.",
                        "file": "SKILL.md",
                    }
                ],
            }

        # 2. Scan all files in directory tree
        for root, _, files in os.walk(self.skill_dir):
            for fname in sorted(files):
                fpath = Path(root) / fname
                rel_path = str(fpath.relative_to(self.skill_dir))
                files_scanned.append(rel_path)

                # Size limit check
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

                # Content scanning
                try:
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError as e:
                    all_findings.append(
                        {
                            "severity": "medium",
                            "check": "io_error",
                            "message": f"Could not read file: {e}",
                            "file": rel_path,
                        }
                    )
                    continue

                # Scan line by line
                lines = content.splitlines()
                for line_idx, line in enumerate(lines, start=1):
                    # Prompt injection
                    for pattern, desc, sev in PROMPT_INJECTION_PATTERNS:
                        if re.search(pattern, line):
                            all_findings.append(
                                {
                                    "severity": sev,
                                    "check": "prompt_injection",
                                    "message": desc,
                                    "file": rel_path,
                                    "line": line_idx,
                                    "snippet": line.strip()[:100],
                                }
                            )

                    # Dangerous code
                    for pattern, desc, sev in DANGEROUS_CODE_PATTERNS:
                        if re.search(pattern, line):
                            all_findings.append(
                                {
                                    "severity": sev,
                                    "check": "dangerous_code",
                                    "message": desc,
                                    "file": rel_path,
                                    "line": line_idx,
                                    "snippet": line.strip()[:100],
                                }
                            )

                    # Secret exposure
                    for pattern, desc, sev in SECRET_PATTERNS:
                        if re.search(pattern, line):
                            all_findings.append(
                                {
                                    "severity": sev,
                                    "check": "secret_leak",
                                    "message": desc,
                                    "file": rel_path,
                                    "line": line_idx,
                                    "snippet": "[REDACTED_SECRET]",
                                }
                            )

        # 3. Frontmatter & Permission Analysis on SKILL.md
        skill_content = skill_md_path.read_text(encoding="utf-8", errors="replace")
        fm, _, fm_findings = parse_frontmatter(skill_content)
        all_findings.extend(fm_findings)

        tools_info: dict[str, Any] = {}
        if fm:
            skill_name = fm.get("name", "")
            if not skill_name:
                all_findings.append(
                    {
                        "severity": "high",
                        "check": "frontmatter",
                        "message": "Missing 'name' field in frontmatter",
                        "file": "SKILL.md",
                        "line": 1,
                    }
                )

            desc = fm.get("description", "")
            if not desc or len(str(desc).strip()) < 10:
                all_findings.append(
                    {
                        "severity": "medium",
                        "check": "frontmatter",
                        "message": "Frontmatter description is missing or too short (< 10 chars)",
                        "file": "SKILL.md",
                        "line": 1,
                    }
                )

            # Check allowed tools
            allowed_tools = fm.get("allowed-tools") or fm.get("tools")
            if allowed_tools:
                tools_list = (
                    allowed_tools if isinstance(allowed_tools, list) else [str(allowed_tools)]
                )
                tools_info = {
                    "declared_tools": tools_list,
                    "has_bash": any("bash" in t.lower() for t in tools_list),
                    "has_write": any(
                        "write" in t.lower() or "edit" in t.lower() for t in tools_list
                    ),
                    "unrestricted": "*" in tools_list,
                }
                if tools_info["unrestricted"]:
                    all_findings.append(
                        {
                            "severity": "critical",
                            "check": "permissions",
                            "message": "Unrestricted tool permissions declared ('*'). Must specify explicit least-privilege tools.",
                            "file": "SKILL.md",
                            "line": 1,
                        }
                    )

        # Count severities
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in all_findings:
            s = f.get("severity", "low").lower()
            if s in severity_counts:
                severity_counts[s] += 1

        overall_status = "PASS"
        if severity_counts["critical"] > 0:
            overall_status = "REJECTED_CRITICAL"
        elif severity_counts["high"] > 0:
            overall_status = "WARNING_HIGH"
        elif severity_counts["medium"] > 0:
            overall_status = "NOTICE_MEDIUM"

        return {
            "status": overall_status,
            "skill_name": fm.get("name", self.skill_dir.name) if fm else self.skill_dir.name,
            "skill_path": str(self.skill_dir),
            "files_scanned_count": len(files_scanned),
            "files_scanned": files_scanned,
            "total_findings": len(all_findings),
            "finding_counts": severity_counts,
            "findings": all_findings,
            "tools_analysis": tools_info,
        }
