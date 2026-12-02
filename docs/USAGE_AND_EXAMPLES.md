# Usage and Examples

## CLI Reference

- `skill-scan audit <path>`: Print a human-readable security report.
- `skill-scan scan <path>`: Emit machine-readable JSON. Exits `1` on critical findings by default; pass `--no-fail-on-critical` to exit `0` after reporting.
- `skill-scan benchmark`: Print the static security scorecard.

## Disabling the Rust Worker

Set `SKILL_SCANNER_DISABLE_RUST=1` in the environment to force the 1:1 pure-Python fallback for debugging or environments without a compiled binary.

## Runnable Scripts

- `examples/01_quickstart.py`: Scans the bundled safe and malicious skill fixtures.
- `examples/02_real_world_pipeline.py`: Demonstrates a CI allow/block gate on temporary skill directories.
- `examples/03_edge_cases_and_benchmark.py`: Compares Python fallback and Rust worker throughput.
