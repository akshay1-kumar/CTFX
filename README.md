# CTFX 5.0

CTF analysis and automation framework for Kali Linux. AI assistance is optional and off by default.

**Status: 5.0.0.dev1, Phase 1 of 14.** The foundation is in place: packaging, CLI,
configuration and database. **CTFX cannot analyse challenges yet**; that starts in Phase 2.

## Install

Needs Python 3.11 or newer.

```bash
cd CTFX
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'     # leave out [dev] if you will not run the tests
.venv/bin/ctfx doctor
```

`python ctfx.py` also works from the checkout once the dependencies are installed.

## Commands

| Command | Purpose |
|---|---|
| `ctfx` | Status overview |
| `ctfx doctor [--json]` | Check CTFX's own setup; exits 1 if something is broken |
| `ctfx config show [NAME]` | Print the effective configuration |
| `ctfx config validate` | Check the configuration |
| `ctfx config path` | Show where files are kept |
| `ctfx config init` | Create commented-out templates; never overwrites |
| `ctfx sessions [--limit N] [--json]` | List sessions |
| `ctfx sessions show ID [--json]` | Show a session and its history |

Exit codes: 0 success, 1 failure, 2 bad usage or configuration, 3 database, 4 not found.

## Configuration

Later sources win:

1. Defaults in `ctfx/config/*.yaml`
2. Your files in `~/.config/ctfx/`: `settings`, `tools`, `categories`, `permissions`,
   `integrations` and `ai` (`.yaml`)
3. Environment variables such as `CTFX__SETTINGS__LIMITS__MAX_FILE_MB=100`

You only need to write the settings you want to change. Unknown keys are errors.

Data is stored in `~/.local/share/ctfx/` and logs in `~/.local/state/ctfx/`. Set `CTFX_HOME` to
keep everything under one directory instead.

### Safety rules that configuration cannot switch off

- Only `local_analysis` can be `auto`. Network, scanning, exploitation, intrusive, destructive
  and privileged actions accept `approval` or `deny`; anything else stops CTFX from starting.
- The gateway accepts only a loopback address unless `allow_remote: true` is set.
- A cloud AI provider needs `allow_cloud: true`, and a "local" provider must be on loopback.
- The database rejects AI-sourced findings and flags marked as confirmed.
- The audit log is append-only. This guards against bugs, not against someone who can
  edit the database file.

These are rules about configuration and data. The engine that asks for approval and runs tools
is Phase 11.

### Secrets

Never put a secret in a configuration file. Settings ending in `_env` hold the *name* of an
environment variable, or of an entry in the system keyring:

```bash
.venv/bin/pip install -e '.[keyring]'
.venv/bin/keyring set ctfx ANTHROPIC_API_KEY
```

Logs and audit entries mask secrets CTFX has loaded and strings that look like common API keys.

## Layout

```
ctfx.py            run from a checkout
ctfx/
  core/            paths, errors, secrets, logging
  config/          default YAML files, schemas, loader
  database/        tables, engine and migrations, session store
  cli/             commands and doctor checks
tests/
```

All code is inside the `ctfx` package, because installing top-level packages named `core`,
`config` or `database` would clash with other software. Directories for later phases are
added when they have working code in them.

## Development

```bash
.venv/bin/pytest --cov=ctfx
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

To change the database schema, raise `SCHEMA_VERSION` in `ctfx/database/engine.py` and add a
function to `MIGRATIONS`.

## Roadmap

| Phase | Scope | State |
|---|---|---|
| 1 | Packaging, CLI, configuration, database | done |
| 2 | Input handling and challenge detection | next |
| 3 | Tool registry and discovery | |
| 4 | Security tool adapters | |
| 5 | Core analysis categories | |
| 6 | Application integration manager | |
| 7 | Burp Suite connector and extension | |
| 8 | Wireshark/TShark connector | |
| 9 | OWASP ZAP and Ghidra | |
| 10 | Other application connectors | |
| 11 | Semi-automatic and automatic engines | |
| 12 | Optional AI layer | |
| 13 | Correlation, flag detection, reports | |
| 14 | Security audit and release | |
