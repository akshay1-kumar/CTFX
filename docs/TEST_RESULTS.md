# Test results

2026-12-23, version 5.0.0.dev4 with uncommitted changes.

| Check | Result |
|---|---|
| Python 3.14, 3.12, 3.11 | 405 passed on each, none skipped |
| Coverage (3.14) | 96% |
| ruff, mypy | no problems |
| Clean install from the wheel | works, including a full analysis and a report |
| Database made by the committed Phase 3 code | upgrades to schema 3 |

Not tested: semi-automatic mode with a person at a real terminal, keyring lookup, memory images,
other Linux distributions.
