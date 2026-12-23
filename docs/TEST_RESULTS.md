# Test results

2026-12-23, version 5.0.0.dev4. The first two rows are for commit `18d1ad7`. The others were measured
just before its flag detection fix and not repeated.

| Check | Result |
|---|---|
| Python 3.14 | 425 passed |
| ruff, mypy | no problems |
| Python 3.12, 3.11 | 405 passed on each, none skipped |
| Coverage (3.14) | 96% |
| Clean install from the wheel | works, including a full analysis and a report |
| Database made by the committed Phase 3 code | upgrades to schema 3 |

Not tested: semi-automatic mode with a person at a real terminal, keyring lookup, memory images,
other Linux distributions.
