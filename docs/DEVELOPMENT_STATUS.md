# Development status

Updated 2026-12-23. All work up to `18d1ad7` is committed on `main`.

- **Last completed:** third adapter group (radare2, openssl), automatic and semi-automatic modes, flag detection,
  reports, recovery, evaluation, platform validation. Then a fix: flags under several encodings are
  now also found inside other text. Then exploit scaffolding began: ROP gadget search
  (ROPgadget, run automatically after readelf on an ELF) and libc one-gadgets (one_gadget, by hand). Then password cracking with John, Volatility 3 memory plugins, and web tools (whatweb,
  ffuf, nikto, sqlmap) against a URL target over the network, behind approval. Most recently a
  `ctfx template` command that writes a pwntools exploit skeleton from an ELF's detected
  properties (all by hand).
- **In progress:** nothing half-finished.
- **Tests:** 445 passed, 0 failed on Python 3.14. See [TEST_RESULTS.md](TEST_RESULTS.md).
- **New code:** `ctfx/automation`, `ctfx/evidence`, `ctfx/evaluation`, `ctfx/flag_detector`,
  `ctfx/reports`, `ctfx/tool_manager/adapters`, `ctfx/detection/encodings.py`.

## Known problems

- Scores above 0.9 are too confident, and `misc` is not recognised.
- Encoded values under 24 characters do not count towards the category, though flags in them are found.
- Several layers of encoding are undone only in content up to 64 KB and for the first few hundred
  encoded values. A value split over several lines among other text is not joined.
- E01 disk images are planned for but were never tested.

## Next action

Collect unseen, labelled challenges and run `ctfx evaluate` on them before changing any more rules.
Then add adapters in `ctfx/tool_manager/adapters/`. These wait for something that is missing here:

- `volatility3`: an adapter exists (offline, JSON output); it still needs a real memory image to verify, and Windows symbol download will not work in the no-network sandbox
- `oletools`, `zeek`: not installed
- Burp Suite, ZAP, Ghidra and other applications: the integration manager (Phase 6) comes first
- AI providers: a key, or a running Ollama
- Network scanning and exploitation tools: a person to approve each run, and an agreed target
