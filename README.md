# CTFX 5.0

CTF analysis and automation framework for Kali Linux. AI assistance is optional and off by default.

**Status: 5.0.0.dev2, Phase 2 of 14.** CTFX takes in a challenge, identifies every file and
suggests a category. **It does not run security tools or solve anything yet.** Recommended tools
are suggestions; CTFX does not check whether they are installed until Phase 3.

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
| `ctfx analyze --file FILE` | Identify a file or archive |
| `ctfx analyze --dir DIRECTORY` | Identify everything in a directory |
| `ctfx analyze --url URL [--fetch]` | Classify a URL; `--fetch` sends one GET request to it |
| `ctfx doctor [--json]` | Check CTFX's own setup; exits 1 if something is broken |
| `ctfx config show [NAME]` | Print the effective configuration |
| `ctfx config validate` | Check the configuration |
| `ctfx config path` | Show where files are kept |
| `ctfx config init` | Create commented-out templates; never overwrites |
| `ctfx sessions [--limit N] [--json]` | List sessions |
| `ctfx sessions show ID [--json]` | Show a session and its history |

Exit codes: 0 success, 1 failure, 2 bad usage or configuration, 3 database, 4 not found, 5 bad input.

## Identifying a challenge

```bash
ctfx analyze --file challenge.zip --description "I lost my RSA key. nc host.example 1337"
ctfx analyze --dir ./challenge --description-file challenge.md --json
```

The input is copied to `workspace/SESSION_ID/` as read-only files and hashed with SHA-256. Your own
files are not changed, and **nothing from a challenge is ever executed**.

- **File types** come from content only. Names and extensions are never used as evidence.
- **Archives** (zip, tar, gzip, bzip2, xz) are unpacked recursively within the `limits` in
  `settings.yaml`. Encrypted archives are reported, not cracked. 7z, rar and zstd are recognised
  but not unpacked yet.
- **APK, JAR and Office files** are identified as such and not unpacked.
- **URLs** cause no network traffic unless you pass `--fetch`. Redirects to another host are
  reported, not followed. Credentials in a URL are used for the request but never stored.
- **Dependency and Git folders** (`node_modules`, `.venv`, `.git` and similar) are identified but
  do not affect the category.

### Reading the score

Each observation adds weight to a category, and the output lists the observations it used. The
weights are hand-set, so a score ranks the categories; it is **not** a measured probability.
Below 0.3 the result is `misc` with score 0, meaning "not enough evidence". A single picture or an
ordinary binary honestly scores around 0.5. Adding the challenge description helps most.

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
  detection/       file signatures, metadata, archives, URLs, intake
  classification/  rules and scoring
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
| 2 | Input handling and challenge detection | done |
| 3 | Tool registry and discovery | next |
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
