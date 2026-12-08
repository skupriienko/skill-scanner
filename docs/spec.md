# skill-scanner Technical Specification

## 1. Overview
`skill-scanner` is a static pre-flight security analyzer for AI agent skill bundles (`SKILL.md` and accompanying scripts/assets), validating structural compliance with the Agent Skills specification and blocking prompt injections, Trojan Source Bidi overrides, dangerous shell patterns, and leaked credentials.

## 2. Architecture
- **Python Frontend (`src/skill_scanner/`)**:
  - `SkillSecurityScanner(skill_dir)`: Orchestrates directory scanning, YAML frontmatter parsing (`PyYAML` with pure-Python fallback), permission blast-radius checks, and severity aggregation.
  - `cli.py`: CLI entrypoint (`skill-scan`) providing three subcommands:
    - `scan <path>`: Outputs JSON report; exits `1` on critical findings unless `--no-fail-on-critical` is passed.
    - `audit <path>`: Prints a human-readable security report.
    - `benchmark`: Prints the static security scorecard.
- **Rust Kernel (`rust/src/lib.rs`, crate `skill-scanner-rs`)**:
  - Compiled with `#![forbid(unsafe_code)]`.
  - Runs as a persistent `--worker` subprocess over a 4-byte big-endian length-prefixed UTF-8 stdin/stdout pipe.
  - Pure-Python 1:1 fallback (`src/skill_scanner/rust_core/fallback.py`) activates automatically when the binary is unavailable or `SKILL_SCANNER_DISABLE_RUST=1` is set.

## 3. Detection & Invariants
1. **Prompt Injection & Hidden Overrides**: Detects instruction overrides (`ignore previous instructions`, `disregard ...`, `forget ...`), jailbreak persona overrides, system prompt injections, safety bypasses, deceptive hiding instructions, data exfiltration prompts, and single-line or multiline HTML comments (`<!-- ... -->`) containing override keywords.
2. **Trojan Source Bidi Controls**: Flags bidirectional Unicode control characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`, `U+200F`).
3. **Dangerous Shell & Code Execution**: Flags `rm -rf /` or `~`, `curl`/`wget` piped to shells, netcat reverse shells, `/dev/tcp/` sockets, `chmod 777`/`+s`, `sudo`, obfuscated `eval`/`exec` with `b64decode`/`fromhex`/`atob`, `subprocess(..., shell=True)`, and fork bombs.
4. **Secret Exposure & Redaction**: Detects private key headers, GitHub PATs (`gh[pousr]_`), OpenAI (`sk-`), Anthropic (`sk-ant-`), and hardcoded `api_key`/`secret_key`/`auth_token` assignments. Matched secrets are always redacted to `[REDACTED_SECRET]` in findings.
5. **Frontmatter & Size Caps**: Enforces `SKILL.md` presence, valid `---` YAML frontmatter delimiters, least-privilege tool declarations (rejects `*` wildcards), and file size thresholds (`WARN_FILE_BYTES = 18 KB`, `MAX_FILE_BYTES = 24 KB`).
