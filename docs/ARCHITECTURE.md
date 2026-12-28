# Architecture — `skill-scanner`

**`skill-scanner`** (`v1.1.3`, `MIT`, `requires-python = ">=3.10"`, `dependencies = []`) is a **zero-`unsafe` static pre-flight security scanner** for third-party AI agent `SKILL.md` bundles. It detects **hidden HTML prompt injections**, **Trojan Source Bidi overrides (`CVE-2021-42574`)**, **dangerous piped shell commands**, **hardcoded secrets** (redacted as `[REDACTED_SECRET]`), and **oversized / wildcard-permission manifests** via a **`#![forbid(unsafe_code)]` Rust worker** (`skill-scanner-rs`) with a 1:1 pure-Python fallback (`SKILL_SCANNER_DISABLE_RUST=1`).

## Dual-Plane System Topology

```text
+------------------------------------------------------------------------------+
|                       CLI & Pre-Flight Entrypoints                           |
|   CLI: skill-scan (audit | scan --no-fail-on-critical | benchmark)           |
|   SDK: SkillSecurityScanner(path).scan()                                     |
+--------------------------------------+---------------------------------------+
                                       |
                                       v
+------------------------------------------------------------------------------+
|                 Python Control Plane (src/skill_scanner/)                    |
|   scan.py      — orchestrates directory walk, YAML frontmatter parsing,      |
|                  size caps (WARN 18 KB / MAX 24 KB), wildcard permission gate|
|   cli.py       — `skill-scan` CLI entrypoint (`skill_scanner.cli:main`)      |
|   rust_core/   — 4-byte BE length-prefixed UTF-8 pipe to worker              |
|                  + 1:1 pure-Python fallback (`SKILL_SCANNER_DISABLE_RUST=1`) |
+--------------------+----------------------------------+----------------------+
                     |                                  |
                     v                                  v
+------------------------------------+  +--------------------------------------+
|   Pure Safe Rust Worker (rust/)    |  |   5 Security Detection Families      |
|   skill-scanner-rs --worker        |  |   1. Prompt injection & HTML comments|
|   #![forbid(unsafe_code)]          |  |   2. Trojan Bidi (U+202A..202E/2066+)|
|   Zero external Rust crates        |  |   3. Dangerous shell (curl|bash,etc.)|
+--------------------+---------------+  |   4. Secrets -> [REDACTED_SECRET]    |
                     |                  |   5. Frontmatter, `*` perms, <=24 KB |
                     +------------------+------------------+-------------------+
                                        v
+------------------------------------------------------------------------------+
|                Redacted Static Audit Report & CI Exit Code                   |
|   Blocks malicious third-party SKILL.md bundles before workspace execution   |
+------------------------------------------------------------------------------+
```

## Core Detection Planes

### 1. Prompt Injection & Hidden HTML Comment Detection
- Flags single-line and multiline HTML comments (`<!-- ... -->`), instruction overrides, jailbreak framing, and data-exfiltration prompts embedded inside `SKILL.md` or companion docs.

### 2. Trojan Source Bidi Control Scanning (`CVE-2021-42574`)
- Scans raw UTF-8 streams for explicit Unicode bidirectional formatting characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`, `U+200F`) that cause human reviewers to see benign text while parsers execute different instructions.

### 3. Dangerous Shell & Code Pattern Checks
- Flags `rm -rf /`, `curl | bash`, reverse shells (`/dev/tcp/`, `nc -e`), `chmod 777`, `sudo`, `eval(b64decode(...))`, and `subprocess(..., shell=True)`.

### 4. Secret Exposure Detection with Redaction
- Detects private key headers, GitHub PATs, OpenAI/Anthropic API key prefixes, and hardcoded credential assignments—always masking findings as **`[REDACTED_SECRET]`** so reports never re-leak credentials.

### 5. Manifest, Permission & Size Caps
- Parses `SKILL.md` YAML frontmatter via optional `pyyaml>=6.0.5` (with pure-Python fallback), checks for missing `SKILL.md` or unclosed frontmatter, flags wildcard tool permissions (`*`), and enforces `WARN_FILE_BYTES = 18 KB` / `MAX_FILE_BYTES = 24 KB`.

## Key Source Modules & Symbols

| Module / Path | Primary Responsibility | Key Symbols / Contracts |
| :--- | :--- | :--- |
| `src/skill_scanner/scan.py` | Directory walk, YAML & policy gate | `SkillSecurityScanner`, `WARN_FILE_BYTES`, `MAX_FILE_BYTES`, `mutmut` target |
| `src/skill_scanner/cli.py` | CLI entrypoint | `skill_scanner.cli:main` (`skill-scan`) |
| `src/skill_scanner/rust_core/` | Dual-engine IPC & fallback | `skill-scanner-rs --worker`, `SKILL_SCANNER_DISABLE_RUST=1` |
| `rust/` | Zero-crate Pure Safe Rust worker | `skill-scanner-rs`, `#![forbid(unsafe_code)]` |
| `examples/` | Safe & malicious skill fixtures | `safe_skill`, `malicious_skill`, `01_quickstart.py`..`03_edge_cases_and_benchmark.py` |
| `tests/` | Unit, integration, property & fuzz suites | `pytest -W error`, `hypothesis>=6.168.5`, `fuzz_long` |

## AIAG-VDA FMEA Failure Mode Matrix

| Failure Mode | Potential Effect | Severity | Occurrence | Detection | Mitigation |
| :--- | :--- | :---: | :---: | :---: | :--- |
| Hidden HTML comment prompt injection | Hijacked agent session | High | High | High | Single-line & multiline comment scanner |
| Trojan Source Bidi control (`CVE-2021-42574`) | Visually disguised malicious logic | High | Low | High | Exact Unicode Bidi codepoint scan |
| Piped shell exploit (`curl \| bash`) | Arbitrary remote code execution | High | Medium | High | Dangerous shell pattern rules |
| Leaked API key in finding output | Secondary secret exposure in CI logs | High | Medium | High | Mandatory `[REDACTED_SECRET]` masking |
| Oversized `SKILL.md` (`> 24 KB`) | Harness truncation or hidden payload tail | Medium | Medium | High | `WARN_FILE_BYTES = 18 KB` / `MAX_FILE_BYTES = 24 KB` |
| Wildcard tool permissions (`*`) | Excessive agency (`OWASP LLM06`) | High | Medium | High | Frontmatter permission gate |
| Missing `skill-scanner-rs` binary | Broken CI/local invocation | Low | Medium | High | Pure-Python fallback (`SKILL_SCANNER_DISABLE_RUST=1`) |
| Misuse as runtime OS sandbox | Uncontained execution of live skill | High | Low | Medium | Pair with Docker/seccomp/network egress rules |

## Verification & Quality Gates

- **Tests:** `pytest` (`testpaths = ["tests"]`, `addopts = "-W error"`, `hypothesis>=6.168.5`, `fuzz_long` marker).
- **Mutation Testing:** `mutmut` targeting `src/skill_scanner/scan.py`.
- **Static Checks:** `ruff>=0.17.8` (`line-length = 100`, `target-version = "py310"`), `mypy>=2.5.0`.
- **Rust Tests:** `cargo test --manifest-path rust/Cargo.toml`.
- **License:** `MIT` (`LICENSE`).

## Operational & Scope Boundaries

- `skill-scanner` is a **static pre-flight scanner** for text, Markdown, and script files inside agent skill directories.
- It does **not** replace OS containers/seccomp sandboxes, live secret-validity verification (`TruffleHog`), or compiled ELF/Mach-O/PE binary analysis.

## Appendix: Package Metadata

- **Version:** `1.1.3` (`Development Status :: 5 - Production/Stable`).
- **Python Support:** `3.10`, `3.11`, `3.12`, `3.13`, `3.14` (`dependencies = []`).
- **Optional Extra:** `[yaml]` installs `pyyaml>=6.0.5`.
- **CLI Entrypoint:** `skill-scan = "skill_scanner.cli:main"`.
- **Repository:** `https://github.com/skupriienko/skill-scanner`.
- **Issue Tracker:** `https://github.com/skupriienko/skill-scanner/issues`.
- **Build Backend:** `setuptools>=84.2.1`.
- **Typing Marker:** `py.typed` exported.
- **IPC Framing:** 4-byte big-endian length-prefixed UTF-8 stdin/stdout pipe.
- **Rust Discipline:** `#![forbid(unsafe_code)]`, zero external crates.
- **Maintainer:** Serhii Kupriienko (`@skupriienko`).
- **Documentation Sync:** Keep `README.md` matrix aligned with `docs/COMPETITIVE_RESEARCH.md`.
- **Review Cadence:** Re-check `OWASP LLM01`, `CVE-2021-42574`, and `NVIDIA SkillSpector` rules periodically.
- **CI Discipline:** Strict `-W error` prevents silent warnings.
- **Release Tooling:** `build>=1.2.0` and `twine>=7.0.0` in `[dev]`.
