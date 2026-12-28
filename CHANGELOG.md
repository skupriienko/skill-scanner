# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with secondary CalVer release tracking (`YYYY.MM.DD.N`).

## [1.1.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.1.1] - 2026-12-08

### Added
- Added `docs/spec.md` technical specification and `__version__ = "1.1.1"` in `src/skill_scanner/__init__.py`.

### Changed
- Updated `pyproject.toml` description, maintainer metadata, and `README.md` with version badge, verified examples, architecture reference, and maintainer section.
- Patch-bumped package and Rust crate version to `1.1.1`.

## [1.1.0] - 2026-11-03 (CalVer: 2026.11.03.1)

### Changed
- Refactored `SkillScanner` with OOP AST pattern checks and credential exposure heuristics.
- Hardened detection for prompt injection, zero-width obfuscation, and dangerous imports.
- All 5 stress tests passed in <1.2s.

## [1.0.0] - 2026-11-02 (CalVer: 2026.11.02.1)

### Added
- Initial public open-source release of `skill-scanner` (Static Security Analysis & Vulnerability Guard for Agent Skills).
- AST and regex scanning for prompt injections, curl-pipe-bash backdoors, and credential leaks.
- Validates compliance with official Agent Skills specification (agentskills.io).
- Pre-commit and CI/CD gate integration for autonomous agents.
- Kilo Code native rule configuration and zero-dependency stdlib engine.
- Full PEP 517/621 packaging (`pyproject.toml`, `setup.py`, `MANIFEST.in`, `src/*/py.typed`).
- Native Kilo Code / Kilo integration (`.kilo/kilo.jsonc`, `.kilo/rules/`, `.kilocoderules`).
- Developer tooling: Ruff linter, Mypy strict typing, pre-commit hooks, GitHub Actions CI matrix (Python 3.10–3.13).
- Comprehensive stress benchmarks under extreme concurrency (`tests/test_stress.py`).
- One-line deployment script (`install.sh`).
- Permissive MIT License.
