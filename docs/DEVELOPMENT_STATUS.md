# Development status

Updated 2026-12-23. Nothing since Phase 3 (`7c1a1e2`) is committed.

- **Last completed:** third adapter group (radare2, openssl), automatic and semi-automatic modes, flag detection,
  reports, recovery, evaluation, platform validation.
- **In progress:** nothing half-finished.
- **Tests:** 405 passed, 0 failed. See [TEST_RESULTS.md](TEST_RESULTS.md).
- **New code:** `ctfx/automation`, `ctfx/evidence`, `ctfx/evaluation`, `ctfx/flag_detector`,
  `ctfx/reports`, `ctfx/tool_manager/adapters`, `ctfx/detection/encodings.py`.

## Known problems

- Scores above 0.9 are too confident, and `misc` is not recognised.
- Encoded values under 24 characters do not count towards the category, though flags in them are found.
- E01 disk images are planned for but were never tested.

## Next action

Collect unseen, labelled challenges and run `ctfx evaluate` on them before changing any more rules.
Then add adapters in `ctfx/tool_manager/adapters/`. These wait for something that is missing here:

- `volatility3`: a real memory image to verify it with
- `oletools`, `zeek`: not installed
- Burp Suite, ZAP, Ghidra and other applications: the integration manager (Phase 6) comes first
- AI providers: a key, or a running Ollama
- Network scanning and exploitation tools: a person to approve each run, and an agreed target
