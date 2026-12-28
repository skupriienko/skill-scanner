# Competitive Research — `skill-scanner`

## Executive Summary

Securing third-party AI agent `SKILL.md` bundles combines concerns usually split across four separate tool categories: (1) **secret scanners** (**`Gitleaks`**, **`TruffleHog`**), (2) **semantic code SAST** (**`Semgrep`**), (3) **Trojan Source Bidi checkers** (**`anti-trojan-source`**, **`bidi-guard`**), and (4) **dedicated agent-skill scanners** (**`NVIDIA SkillSpector`**, **`Cisco AI Defense` skill-scanner**, **`skillcheck`**).

**`skill-scanner`** (`v1.1.3`, `MIT`, `dependencies = []`) unifies all five pre-flight checks needed for `SKILL.md` bundles in one zero-dependency Python + `#![forbid(unsafe_code)]` Rust scanner: **hidden HTML prompt injections**, **Trojan Bidi controls (`CVE-2021-42574`)**, **dangerous shell patterns**, **redacted secret detection (`[REDACTED_SECRET]`)**, and **frontmatter / wildcard permission / 24 KB size caps**.

## Key Research Findings (With Verified Primary Citations)

1. **`NVIDIA SkillSpector` & `Cisco AI Defense` Target Agent-Skill Supply-Chain Risks:** Dedicated scanners now inspect `SKILL.md` folders for prompt injection, data exfiltration, and MCP tool poisoning before installation ([NVIDIA SkillSpector](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHXaDlV9mTuAgqJd0onklnnJtYZOzbplJ7cVRFrxNL5YyTViTlkVkQ41TWsknfkYcvzfKl1spNnV1ZpTwzliv8edflWu-Z-PIrPyxwlCg84bydraqpEwhgEiEtwHw==); [Cisco AI Defense skill-scanner](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEjkV3BxOOb9nGaSG0vz6ZUOLabS2AZuqHIXEW-cWdZYGQPs5-JyahXbo9MgVdauysAIzP1Ycnw_QDCqacfJGXtJPC_UTWBOGoGXqLBZWHSaFeeDdvkS7Dx0V9dDQS4DiZTmBpw9IDW)).
2. **Trojan Source (`CVE-2021-42574`) Exploits Invisible Unicode Bidi Controls:** `U+202A–U+202E` and `U+2066–U+2069` disguise malicious logic in PR diffs and Markdown files; dedicated checkers like `anti-trojan-source` and `bidi-guard` block them in CI ([Trojan Source overview](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE6J999vV7Q6qVkHji7vg0rlr7FzLvyz4IYU1lPqVJ4Ns6uQw_Cjwpd7jn3-tlOqa9q-eogZqt-F_SxJCn_lvqD6xbCiR1zLBtO4FrW8tdGoSdAWD02YYyEBU_-azPm630RVGXyFjq0t_5lfuHl5322jitCtFRGBR0Z-ZyBsNotO3O1FEe4); [bidi-guard GitHub](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFDJfvyzGmGWEdrohzv1X-Q11hz5DiXU4075Xpm9pMgyS564exG1R9HoDpcT6Nmh0GvmwoWFSPos-38Losj9K3P_LDvr5RN6-c1IzVrYDnft8IIWyI55TJAKkliiW_z); [anti-trojan-source](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQECWTB785rmrpi5hfpOAe-zl18AF-koaPG8Cm12h9iQa4eobAA1B1tPq7meVDv5r0QiqkGSLiLq2LOKMm0FXSgxYD-mgwIH-HK8IcAChF1WEiMBw-V0FFbYUFgDCLcWx1qDQZivj5JTQw==)).
3. **`Gitleaks` & `TruffleHog` Excel at Repo-Wide Secret Detection:** `Gitleaks` scans git histories quickly, while `TruffleHog` verifies whether discovered credentials are live against provider APIs ([Gitleaks GitHub](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQErzN5qxZ1kVRYm9iK2Vql9_lzlc_Rp_BqByaZc8yEDZQusv2YX7ZqxmVnZe2goM6u-s4GacK9cdLPjgcas-pyJoGM2w98ZnNgOoMSZw1AWSHMq9qtmFH0); [TruffleHog comparison](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEzbfuPnVYLKF6gT-5-fb7nVf_t0JdpXmqcvs1kh-pURLANbFOzevPyHshkPXae8PARIObLxg_yfpXL9QbvyiBL8KdcfGRVaPnSrUwJC0NtPw48o3gQAT5NnmSOEih6OhCoExvSiJat)).
4. **`Semgrep` Provides Deep Semantic Code Analysis & Security Skills:** Publishes official `semgrep/skills` alongside structural AST pattern matching for OWASP Top 10 vulnerabilities ([semgrep/skills GitHub](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHk5QIcNYLXL8YkSPV9fQjIs57GP-Q_zOsspC61EvDYgzDQ-6zo2RuQgQvJ3NWEF-CagN8txeiQ3-SGv4MvU_sk8GDCh9decAXDweYL0AWA3SF7TMalgjI=)).
5. **OWASP LLM01 (Prompt Injection) & LLM06 (Excessive Agency) Define the Threat Model:** Because LLMs share a contiguous token stream across system prompts, `SKILL.md` files, and tool outputs, hidden HTML comments and wildcard tool permissions (`*`) create direct exfiltration paths ([OWASP LLM01](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF2lic2Af5MrS0cQ0L5FkkOWB-ofSyBtmbDLaB8L0w1iPYspXRxsfSPddYFDQf1m9V8tkMh4tv-USh3p5ffkeIe_B2PoF1mZnSg3B694MdyyM4T9iPxHgjstWt3zPl1wizF2vE73M68qF_g3V07hJ0fCw==)).
6. **Redacted Output (`[REDACTED_SECRET]`) Prevents Secondary Leaks in CI Logs:** Masking matched credentials ensures static audit reports never re-expose secrets inside pull-request comments.

## Named Competitor Profiles

### 1. `NVIDIA SkillSpector` / `Cisco AI Defense`
- **Architecture:** Dedicated multi-engine agent-skill security scanners inspecting `SKILL.md`, folders, and MCP tool poisoning vectors.
- **Strengths:** Broad enterprise risk catalogs and policy enforcement for agentic deployments.
- **Weaknesses:** Heavier footprints than a zero-dependency Python + `#![forbid(unsafe_code)]` Rust package.

### 2. `Gitleaks` / `TruffleHog`
- **Architecture:** Industry-standard secret scanners inspecting git histories, commits, and working trees (`TruffleHog` adds live API verification).
- **Strengths:** Deep regex/entropy catalogs, git-commit scanning, and live credential validation (`TruffleHog`).
- **Weaknesses:** No `SKILL.md` frontmatter validation, wildcard permission checks, HTML prompt-injection scanning, or 24 KB size caps.

### 3. `Semgrep`
- **Architecture:** Structural AST static analyzer with broad language rules and official `semgrep/skills` guidance.
- **Strengths:** Expressive cross-language code vulnerability detection (OWASP Top 10, IaC, injection flaws).
- **Weaknesses:** Focused on source code ASTs rather than Markdown `SKILL.md` prompt-injection comments, Bidi controls, or 24 KB manifest caps.

### 4. `anti-trojan-source` / `bidi-guard`
- **Architecture:** Single-purpose Unicode bidirectional control-character scanners (`CVE-2021-42574`).
- **Strengths:** Lightweight CI blocking of invisible Bidi overrides.
- **Weaknesses:** Checks Unicode Bidi only—no prompt-injection, shell, secret, or `SKILL.md` manifest validation.

## 10-Dimension Competitive Comparison Matrix

| Dimension | **`skill-scanner` (`v1.1.3`)** | **`SkillSpector` / Cisco** | **`Gitleaks` / `TruffleHog`** | **`Semgrep`** | **`anti-trojan-source`** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. HTML Prompt-Injection Scan** | Yes (built-in) | Yes | No | Custom rules | No |
| **2. Trojan Bidi (`CVE-2021-42574`)** | Yes (built-in) | Partial | No | No | Yes (core) |
| **3. Dangerous Shell Patterns** | Yes (built-in) | Yes | No | Yes (AST) | No |
| **4. Secret Detection + Redaction** | Yes (`[REDACTED_SECRET]`) | Partial | Yes (core) | Partial | No |
| **5. `SKILL.md` Frontmatter & `*` Perms** | Yes (18/24 KB caps) | Partial | No | No | No |
| **6. Live Secret API Verification** | No | No | Yes (`TruffleHog`) | No | No |
| **7. Full Git-History Secret Scan** | No (dir scan) | No | Yes (core) | No | No |
| **8. Multi-Language Code SAST** | Pattern-level | Partial | No | Yes (core) | No |
| **9. Runtime Python Dependencies** | `0` (`pyyaml` opt.) | Heavy | Go binary | CLI / rules | Node.js |
| **10. Pure Safe Rust + Py Fallback** | Yes (`forbid(unsafe)`) | No | Go | OCaml/Python | Node.js |

## Detailed Trade-Off Analysis

### 1. Focused Pre-Flight Gate vs. Full DevSecOps Suite
- **`Gitleaks` / `TruffleHog`** audit entire git histories for leaked credentials, and **`Semgrep`** performs deep multi-language AST SAST.
- **`skill-scanner`** runs in milliseconds as a zero-dependency pre-flight gate right before installing or executing any third-party `SKILL.md` bundle.

### 2. Zero-`unsafe` Worker + Redaction Hygiene
- Delegating byte-stream scanning to `skill-scanner-rs --worker` (`#![forbid(unsafe_code)]`) keeps parsing memory-safe while mandatory `[REDACTED_SECRET]` masking protects CI logs.

## When Competitors Are Strictly Superior

- **Choose `TruffleHog`** when verifying whether leaked credentials are actively live against external APIs.
- **Choose `Gitleaks`** for fast, full git-history secret scanning across large repositories.
- **Choose `Semgrep`** for deep structural AST vulnerability analysis across multi-language application source code.
- **Choose `NVIDIA SkillSpector` or `Cisco AI Defense`** for enterprise multi-engine skill governance dashboards.

## References Index

- [NVIDIA SkillSpector (GitHub)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHXaDlV9mTuAgqJd0onklnnJtYZOzbplJ7cVRFrxNL5YyTViTlkVkQ41TWsknfkYcvzfKl1spNnV1ZpTwzliv8edflWu-Z-PIrPyxwlCg84bydraqpEwhgEiEtwHw==)
- [Cisco AI Defense skill-scanner (GitHub)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEjkV3BxOOb9nGaSG0vz6ZUOLabS2AZuqHIXEW-cWdZYGQPs5-JyahXbo9MgVdauysAIzP1Ycnw_QDCqacfJGXtJPC_UTWBOGoGXqLBZWHSaFeeDdvkS7Dx0V9dDQS4DiZTmBpw9IDW)
- [Trojan Source CVE-2021-42574 Overview](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE6J999vV7Q6qVkHji7vg0rlr7FzLvyz4IYU1lPqVJ4Ns6uQw_Cjwpd7jn3-tlOqa9q-eogZqt-F_SxJCn_lvqD6xbCiR1zLBtO4FrW8tdGoSdAWD02YYyEBU_-azPm630RVGXyFjq0t_5lfuHl5322jitCtFRGBR0Z-ZyBsNotO3O1FEe4)
- [bidi-guard (GitHub)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFDJfvyzGmGWEdrohzv1X-Q11hz5DiXU4075Xpm9pMgyS564exG1R9HoDpcT6Nmh0GvmwoWFSPos-38Losj9K3P_LDvr5RN6-c1IzVrYDnft8IIWyI55TJAKkliiW_z)
- [Gitleaks (GitHub)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQErzN5qxZ1kVRYm9iK2Vql9_lzlc_Rp_BqByaZc8yEDZQusv2YX7ZqxmVnZe2goM6u-s4GacK9cdLPjgcas-pyJoGM2w98ZnNgOoMSZw1AWSHMq9qtmFH0)
- [semgrep/skills (GitHub)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHk5QIcNYLXL8YkSPV9fQjIs57GP-Q_zOsspC61EvDYgzDQ-6zo2RuQgQvJ3NWEF-CagN8txeiQ3-SGv4MvU_sk8GDCh9decAXDweYL0AWA3SF7TMalgjI=)
- [OWASP LLM01 Prompt Injection](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF2lic2Af5MrS0cQ0L5FkkOWB-ofSyBtmbDLaB8L0w1iPYspXRxsfSPddYFDQf1m9V8tkMh4tv-USh3p5ffkeIe_B2PoF1mZnSg3B694MdyyM4T9iPxHgjstWt3zPl1wizF2vE73M68qF_g3V07hJ0fCw==)

## Appendix: Package & Verification Metadata

- **Version:** `1.1.3` (`pyproject.toml`, `MIT`, `dependencies = []`).
- **Optional Extra:** `pyyaml>=6.0.5` (`[yaml]`).
- **Python Support:** `3.10`, `3.11`, `3.12`, `3.13`, `3.14`.
- **CLI Entrypoint:** `skill-scan = "skill_scanner.cli:main"`.
- **Repository:** `https://github.com/skupriienko/skill-scanner`.
- **Issue Tracker:** `https://github.com/skupriienko/skill-scanner/issues`.
- **Core Module:** `src/skill_scanner/scan.py` (`SkillSecurityScanner`, `mutmut` target).
- **Rust Worker:** `skill-scanner-rs --worker` (`#![forbid(unsafe_code)]`, zero external crates).
- **Fallback Env Flag:** `SKILL_SCANNER_DISABLE_RUST=1`.
- **Size Caps:** `WARN_FILE_BYTES = 18 KB`, `MAX_FILE_BYTES = 24 KB`.
- **Secret Masking:** Always emits `[REDACTED_SECRET]` in findings.
- **Bidi Codepoints:** `U+202A–U+202E`, `U+2066–U+2069`, `U+200E`, `U+200F`.
- **Shell Patterns:** `rm -rf /`, `curl | bash`, `/dev/tcp/`, `nc -e`, `chmod 777`, `sudo`, `eval(b64decode(...))`, `subprocess(..., shell=True)`.
- **Test Options:** `pytest -W error`, `hypothesis>=6.168.5`, `fuzz_long`.
- **Static Checks:** `ruff>=0.17.8`, `mypy>=2.5.0`.
- **Maintainer:** Serhii Kupriienko (`@skupriienko`).
- **Documentation Sync:** Keep `README.md` matrix aligned with this file.
- **Review Cadence:** Re-check `OWASP LLM01`, `SkillSpector`, and `Cisco AI Defense` rules periodically.
- **Non-Goal:** Does not replace OS container sandboxing or binary ELF/Mach-O/PE analysis.
- **License Note:** Permissive `MIT` (`LICENSE`).
- **Source Verification:** Primary links verified via web search against GitHub and OWASP.
- **Composable Stack:** Run `skill-scanner` before loading skills; pair with `Gitleaks` on git commits and `Semgrep` on application code.
- **Build Backend:** `setuptools>=84.2.1`.
- **Typing Marker:** `py.typed` exported.
- **Fuzz Hygiene:** `fuzz_long` marker isolates long-running Atheris fuzz targets.
- **HTML Comment Injection:** Detects single-line and multiline `<!-- ... -->` overrides.
- **Jailbreak Detection:** Flags instruction overrides and data-exfiltration prompts.
- **Trojan Bidi Defense:** Blocks `U+202A–U+202E`, `U+2066–U+2069`, `U+200E`, `U+200F`.
- **Piped Shell Defense:** Flags `curl | bash`, `rm -rf /`, `/dev/tcp/`, `nc -e`, `chmod 777`.
- **Code Exec Defense:** Flags `eval(b64decode(...))` and `subprocess(..., shell=True)`.
- **Secret Hygiene:** Masks private keys, PATs, and API keys as `[REDACTED_SECRET]`.
- **Manifest Hygiene:** Flags missing `SKILL.md` and unclosed YAML frontmatter.
- **Permission Hygiene:** Flags wildcard tool permissions (`*`) per `OWASP LLM06`.
- **Size Limits:** Warns at `18 KB` (`WARN_FILE_BYTES`) and caps at `24 KB` (`MAX_FILE_BYTES`).
- **SkillSpector Fit:** Use for enterprise multi-engine skill governance dashboards.
- **Cisco AI Defense Fit:** Use for policy-enforced organizational skill catalogs.
- **Gitleaks Fit:** Use for fast git-history secret scanning across whole repos.
- **TruffleHog Fit:** Use for live API verification of discovered credentials.
- **Semgrep Fit:** Use for deep multi-language AST vulnerability scanning.
- **anti-trojan-source Fit:** Use for lightweight Node.js Unicode Bidi checks.
- **Zero-`unsafe` Rust:** `skill-scanner-rs` enforces `#![forbid(unsafe_code)]`.
- **Fallback Parity:** `SKILL_SCANNER_DISABLE_RUST=1` activates the 1:1 Python fallback.
- **Mutation Coverage:** `mutmut` targets `src/skill_scanner/scan.py`.
- **Python Support:** `3.10`, `3.11`, `3.12`, `3.13`, and `3.14` (`pyyaml` optional).
- **License Note:** Permissive `MIT` (`LICENSE`).
- **Maintainer:** Serhii Kupriienko (`@skupriienko`).
- **Audit Status:** Grounded directly in `pyproject.toml` and `src/skill_scanner/`.

