# CTFX 5.0

CTF analysis and automation framework for Kali Linux. AI assistance is optional and off by default.

**Status: 5.0.0.dev4, in development.** CTFX takes in a challenge, identifies every file, suggests a
category, runs 18 read-only tools in a sandbox, looks for flags and writes a report. Four more tools
act on a URL over the network, behind the approval step. The other 102
tools it knows are only detected. See [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md) for
what is missing and [docs/ACCURACY_REPORT.md](docs/ACCURACY_REPORT.md) for how often it is right.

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
| `ctfx analyze ... --mode full` | Also run the suitable tools without asking |
| `ctfx analyze ... --mode semi` | The same, but ask before each tool |
| `ctfx resume SESSION [--mode MODE] [--rules FILE]` | Analyse a session, or continue a stopped one |
| `ctfx report SESSION [--format html] [-o FILE]` | Report in Markdown, HTML or JSON |
| `ctfx verify SESSION finding NUMBER confirmed` | Record your verdict on a finding or flag |
| `ctfx evaluate MANIFEST` | Measure CTFX against labelled challenges |
| `ctfx run SESSION TOOL [--op NAME] [--file NUMBER] [--wordlist FILE] [--format NAME]` | Run a tool on a file of a session |
| `ctfx tools [--category NAME] [--missing] [--quick]` | List security tools and check them |
| `ctfx tools show ID` | Check one tool and show its details |
| `ctfx doctor [--json]` | Check CTFX's own setup; exits 1 if something is broken |
| `ctfx config show [NAME]` | Print the effective configuration |
| `ctfx config validate` | Check the configuration |
| `ctfx config path` | Show where files are kept |
| `ctfx config init` | Create commented-out templates; never overwrites |
| `ctfx sessions [--limit N] [--json]` | List sessions |
| `ctfx sessions show ID [--json]` | Show a session and its history |

Exit codes: 0 success, 1 failure, 2 bad usage or configuration, 3 database, 4 not found, 5 bad input,
6 tool cannot run, 7 not approved.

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

## Security tools

`ctfx tools` looks for every tool in `ctfx/tool_manager/catalog.yaml` and starts each one only to
ask for its version.

| Status | Meaning |
|---|---|
| `AVAILABLE` | Found, and it works. "Not started to check it" means only the files were found |
| `MISSING` | Not found, or a different program has the name |
| `INSTALLED_BUT_UNAVAILABLE` | Found, but the check failed or something it needs is absent |
| `PARTIALLY_SUPPORTED` | Usable by hand only, for example because it is graphical |
| `CONFIGURATION_REQUIRED` | Needs a secret, or is disabled in `tools.yaml` |
| `VERSION_INCOMPATIBLE` | Older than CTFX needs |

- Checks run in an empty folder, with no input, no display and none of your API keys, and are
  stopped after 30 seconds. Network access is removed where the system allows it (`unshare`).
  Some tools still write their own caches in your home directory.
- Graphical applications are never started; their version comes from the package database.
- **CTFX never installs anything.** It shows the command for you to run.
- `--quick` starts nothing at all.

If a tool is somewhere unusual, name its path in `~/.config/ctfx/tools.yaml`. For a Python library
give the `python` of its environment:

```yaml
tools:
  angr:
    path: ~/.local/opt/angr-venv/bin/python
```

## Automatic analysis

```bash
ctfx analyze --file capture.pcap --mode full
ctfx report SESSION --format html -o report.html
```

Full mode only does what `permissions.yaml` already allows. Anything that needs approval is recorded
and skipped, and it never waits for an answer. After an interruption, `ctfx resume` reuses the
finished steps. Flags are looked for in the files and in the tool output, also through several
layers of hex, base32, base64, base85, ROT13, reversal and one-byte XOR. Several layers are undone
only in content up to 64 KB, for the whole text and for the first few hundred encoded values in it;
a value split over several lines among other text is not joined. Every flag is a **candidate**:
CTFX never checks or submits one.

## Web targets

```bash
ctfx analyze --url http://127.0.0.1:8000/
ctfx run SESSION whatweb                                   # server, title, technologies
ctfx run SESSION ffuf --wordlist /usr/share/wordlists/dirb/common.txt   # find paths
ctfx run SESSION nikto                                     # known server issues
ctfx run SESSION sqlmap                                    # SQL injection (use a URL with a parameter)
```

These are the only tools that use the network. They act on the URL of a `--url` session, and every
run must pass two checks first:

- **Host.** The target host must be a loopback address unless you set `integrations.gateway.allow_remote`
  to true. CTFX checks this itself, before the tool starts; the sandbox sharing the network does not
  weaken it.
- **Approval.** `whatweb` is `external_network`, `ffuf` and `nikto` are `active_scan`, and `sqlmap`
  is `exploitation`; all ask before each run (and without a terminal the answer is no). Only run them
  against targets you are allowed to test.

The URL and the wordlist are the only values you supply, and each is placed inside a single
argument, so neither can become another option. For `sqlmap`, point the session at a URL with a
parameter (`...?id=1`) so there is something to test.

## Memory images

```bash
ctfx run SESSION volatility3 --plugin windows.pslist
ctfx run SESSION volatility3 --plugin linux.pslist --file 2
```

CTFX runs a Volatility 3 plugin on the image and flattens its JSON into rows. The plugin name is
passed as the final argument and checked against a strict character set, so it cannot become
another option. Because the sandbox has no network, Volatility runs with `--offline` and never
downloads symbol tables: a Windows image whose symbols are not already in Volatility's `symbols`
directory will fail with a symbols error. Put the symbol tables there, or analyse an image whose
symbols are available offline. Like cracking, this is run by hand, not as part of automatic
analysis.

## Cracking password hashes

```bash
ctfx run SESSION john --format raw-md5 --wordlist /usr/share/wordlists/rockyou.txt
```

John reads a file of hashes and tries each word of your wordlist against them, in the sandbox with
no network. The wordlist is mounted read-only and is never copied or changed. `--format` is passed
to John only as the value of its `--format` option, so it cannot turn into another argument; run
`john --list=formats` to see the names. Cracking is **not** run automatically, because the wordlist
is yours to choose; start it yourself with `ctfx run`. Cracked passwords are candidates, like flags:
CTFX never submits them.

## Exploit scaffolding

For an ELF, CTFX already finds ROP gadgets (`ctfx run SESSION ropgadget gadgets`) and libc
one-gadgets (`ctfx run SESSION one_gadget magic`). It can also write a pwntools exploit skeleton
from the properties it detected when the file was taken in:

```bash
ctfx template SESSION                              # print the script
ctfx template SESSION --host chall.ctf --port 1337 # with a remote stub
ctfx template SESSION -o exploit.py --libc ./libc.so.6
```

The script is a starting point, not a finished exploit: it sets `context.binary` and
`context.arch`, records the protections (NX, canary, PIE) as comments, gives a `start()` helper
(local, `REMOTE`, or under `gdb`), a cyclic-pattern `OFFSET` finder, and a `flat()` payload stub,
and lists leads drawn from the binary's risky imports (for example a `gets` overflow or a `printf`
format string). It reads only the stored metadata, so it runs nothing and does not need the binary
present or pwntools installed. The vulnerability and the payload are yours to fill in.

## Running a tool

```bash
ctfx analyze --file ./vuln            # prints the session ID and file numbers
ctfx run SESSION readelf
ctfx run SESSION strings --op utf16 --file 3
```

Every run goes through the same steps, and callers cannot skip any of them:

1. The file must still have the SHA-256 it was taken in with.
2. The permission in `permissions.yaml` is applied. `approval` shows you the exact command and
   asks; without a terminal the answer is no.
3. The tool runs in a [bubblewrap](https://github.com/containers/bubblewrap) sandbox: no network
   (except for the web tools below, which target a URL), the system read-only, your home folder
   hidden apart from places where programs are installed, and no other processes visible. Only its
   own output folder is writable.
4. Time, memory and output are limited by `execution` in `settings.yaml`.
5. The command, decision, output and result are recorded; see `ctfx sessions show SESSION`.

The same run on the same file returns the earlier result unless you add `--force`. If the sandbox
does not work, CTFX refuses to run tools rather than running them unprotected; `sandbox: false`
is the explicit way to accept that. The sandbox shares your kernel, so it is not a safe place for
running malware, and other files your account can read outside the home folder stay readable.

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
  tool_manager/    tool catalogue, discovery, health checks
    adapters/      how to call each tool and read its output
  automation/      runner, approval, sandbox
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

See [docs/ROADMAP.md](docs/ROADMAP.md).
