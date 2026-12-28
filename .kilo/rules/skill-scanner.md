# Skill Security Scan Protocol (Kilo Code)

Before installing or running third-party agent skills:
1. Run pre-flight static analysis: `skill-scan audit <skill-dir>`
2. Reject any skill with prompt injection, shell backdoors, or wildcard permissions (`*`).
