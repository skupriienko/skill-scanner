# Skill Scanner

AI agent skills run with tool permissions inside your workspace, yet most teams install third-party `SKILL.md` bundles without static inspection. A single hidden HTML comment, Trojan Bidi override, or piped shell command can hijack an agent session. `skill-scanner` audits skill directories before execution using a pure-safe-Rust core with a 1:1 Python fallback.

[![Version: 1.1.1](https://img.shields.io/badge/version-1.1.1-blue.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml)

---

## Quickstart

```bash
cargo build --release --manifest-path rust/Cargo.toml
pip install -e ".[dev]"
skill-scan audit examples/safe_skill
skill-scan scan examples/malicious_skill --no-fail-on-critical
skill-scan benchmark
```

```python
from skill_scanner import SkillSecurityScanner

report = SkillSecurityScanner("examples/safe_skill").scan()
print(report["status"], report["finding_counts"])
```

Runnable examples:

```bash
python examples/01_quickstart.py
python examples/02_real_world_pipeline.py
python examples/03_edge_cases_and_benchmark.py
```

---

## What It Catches

- **Prompt Injection & Hidden Overrides:** Single-line and multiline HTML comments (`<!-- ... -->`), instruction overrides, jailbreaks, and data exfiltration prompts.
- **Trojan Source Bidi Controls:** Bidirectional Unicode control characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`, `U+200F`).
- **Dangerous Shell & Code Patterns:** `rm -rf /`, `curl | bash`, reverse shells (`/dev/tcp/`, `nc -e`), `chmod 777`, `sudo`, `eval(b64decode(...))`, and `subprocess(..., shell=True)`.
- **Secret Exposure:** Private key headers, GitHub PATs, OpenAI/Anthropic key formats, and hardcoded credential assignments (always redacted as `[REDACTED_SECRET]` in output).
- **Frontmatter & Size Caps:** Missing `SKILL.md`, unclosed YAML frontmatter, wildcard tool permissions (`*`), and files exceeding 24 KB.

---

## Technical Architecture & Specialist Reference

- **Zero-`unsafe` Subprocess Worker:** `SkillSecurityScanner.scan()` delegates directory byte-stream scanning to `skill-scanner-rs --worker` (compiled with `#![forbid(unsafe_code)]`) over a 4-byte big-endian length-prefixed UTF-8 pipe, with a 1:1 pure-Python fallback (`SKILL_SCANNER_DISABLE_RUST=1`).
- **YAML & Permission Validation:** Parses `SKILL.md` frontmatter via `PyYAML` (with pure-Python fallback), checks wildcard tool permissions, and enforces `WARN_FILE_BYTES = 18 KB` and `MAX_FILE_BYTES = 24 KB`.
- **Specification & Guides:** See [docs/spec.md](docs/spec.md), [docs/ARCHITECTURE_AND_RATIONALE.md](docs/ARCHITECTURE_AND_RATIONALE.md), and [docs/USAGE_AND_EXAMPLES.md](docs/USAGE_AND_EXAMPLES.md).

---

## When NOT to Use

- **Runtime sandboxing:** `skill-scanner` is a static pre-flight gate; it does not replace OS containers, seccomp, or network egress policies.
- **Compiled binary analysis:** It scans text, Markdown, and scripts inside skill directories, not ELF/Mach-O/PE executables.

---

## Testing & Verification

```bash
cargo test --manifest-path rust/Cargo.toml
pytest -q -W error
```

---

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/

## License

Distributed under the [MIT License](LICENSE).
