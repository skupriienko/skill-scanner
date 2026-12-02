# Architecture and Rationale

## Design Overview

`skill-scanner` separates structural YAML frontmatter validation (Python) from high-throughput directory and byte-stream scanning (`skill-scanner-rs` in pure safe Rust with `#![forbid(unsafe_code)]`).

```
SkillSecurityScanner.scan()
  ├── rust_core.scan_directory()
  │     ├── skill-scanner-rs --worker (length-prefixed UTF-8 pipe)
  │     └── fallback.scan_directory_fallback() (1:1 pure-Python parity)
  └── parse_frontmatter() + permission & severity aggregation
```

## Key Engineering Decisions

1. **Zero-`unsafe` Subprocess Worker vs C-ABI FFI:** Using a persistent `--worker` process over a 4-byte big-endian length-prefixed UTF-8 pipe avoids `ctypes`, `cdylib`, and `pyo3` ABI coupling while keeping `#![forbid(unsafe_code)]` enforced by the compiler.
2. **Multiline HTML Comment Pass:** Attackers hide overrides across multiple lines inside `<!-- ... -->`. Scanning the full file buffer before line-by-line checks catches multiline payloads with accurate 1-based start lines.
3. **Secret Redaction Invariant:** Any matched secret emits `[REDACTED_SECRET]` as its snippet so audit logs never echo leaked credentials.
