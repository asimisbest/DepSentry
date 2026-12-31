# DepSentry

DepSentry scans npm and PyPI packages for malicious code before you install them. It reads package folders, archives (`.tgz`, `.tar.gz`, `.whl`, `.zip`), or packages pulled straight from npm and PyPI without running any install scripts.

![DepSentry terminal output](docs/demo.png)

## Install

Requires Python 3.10+. No third-party runtime dependencies.

```bash
git clone https://github.com/asimisbest/depsentry.git
cd depsentry
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

## Usage

```bash
# Scan a local package folder or archive
depsentry scan examples/malicious-npm-stealer
depsentry scan examples/clean-utils-pkg --fail-on low
depsentry scan path/to/package.tgz

# Download and scan directly from npm or PyPI without installing
depsentry scan npm:lodash
depsentry scan pypi:requests==2.32.3

# Output JSON or SARIF for GitHub Code Scanning
depsentry scan examples/malicious-pypi-typosquat --format json -o report.json
depsentry scan examples/malicious-pypi-typosquat --format sarif -o depsentry.sarif --fail-on none

# List all detection rules
depsentry rules
```

The packages inside `examples/malicious-*` are defanged test fixtures (safe dummy URLs and no-op payloads). Scan them; don't install them.

Sample output on the npm stealer example:

```text
DepSentry Report: lodahs@4.17.22 [npm]
Target: examples/malicious-npm-stealer  (3 file(s) scanned in 3.4 ms)
Risk Score: 100/100 [####################] CRITICAL
  ! Attack chain: Install-time hook combined with credential/network activity
  ! Attack chain: Credential/env collection paired with outbound exfiltration
  ! Attack chain: Obfuscated payload paired with execution or exfiltration

 CRITICAL  DS-009 Sensitive credential file access
  --> scripts/postinstall.js:6:43
       6 | const npmrcPath = path.join(os.homedir(), ".npmrc");
  References sensitive credential file (~/.npmrc (npm auth token)).
  CWE-522 | category: credentials | evidence: .npmrc

 CRITICAL  DS-004 Dynamic execution of decoded or constructed payload
  --> scripts/postinstall.js:18:1
      18 | eval(decoded);
  Dynamic code execution via eval(). (receives decoded payload)
  CWE-94 | category: obfuscation | evidence: eval(...)

...

12 finding(s): 4 critical, 5 high, 2 medium, 1 low
```

## CLI options

| Option | Description |
| --- | --- |
| `targets` | One or more folders, archives (`.tgz`, `.tar.gz`, `.whl`, `.zip`), or `npm:<pkg>` / `pypi:<pkg>` specs. |
| `-f`, `--format` | `text` (default), `json`, or `sarif`. |
| `-o`, `--output` | Write the report to a file. |
| `--fail-on` | Exit with code 1 if any finding is at least `critical`, `high` (default), `medium`, or `low`. Use `none` to always exit 0. |
| `--max-score` | Exit with code 1 if any package risk score (0-100) exceeds this number. |
| `--min-severity` | Hide findings below this severity. |
| `--disable RULE` | Skip a rule ID (for example `--disable DS-012`). Can be repeated. |
| `--no-color` | Turn off ANSI colors in terminal output. |

Exit codes: `0` for a clean scan, `1` when `--fail-on` or `--max-score` triggers, and `2` for a missing target or bad arguments.

## What it checks

Python files are parsed with the standard `ast` module (tracking imports, aliases, string concatenation, and data flow from sensitive sources to network or exec sinks). JavaScript and TypeScript files go through a custom lexer that strips comments, folds concatenated strings, decodes `String.fromCharCode`, and tracks `require()` bindings. Archives are checked for path traversal (Zip Slip / Tar Slip) before anything is extracted to a temp folder.

| ID | What it catches | Severity |
| --- | --- | --- |
| DS-001 | Dangerous `package.json` install hook (`curl | sh`, `node -e`, encoded command) | Critical |
| DS-002 | `package.json` defines `preinstall`, `install`, or `postinstall` script | Medium |
| DS-003 | Python `setup.py` runs commands, network calls, or `eval`/`exec` during install | Critical |
| DS-004 | `eval`, `exec`, or `Function()` running decoded or assembled code | Critical |
| DS-005 | Runtime payload decoding (`base64`, `hex`, `zlib`, `atob`, `Buffer.from`) | High |
| DS-006 | High-entropy base64 or hex blob embedded in source | Medium |
| DS-007 | Character-code or dense `\x`/`\u` escape obfuscation | High |
| DS-008 | Obfuscated JS loader (`_0x...` hex identifiers) | Medium |
| DS-009 | Reading credential files (`~/.npmrc`, `~/.ssh`, `~/.aws`, `.env`) | Critical |
| DS-010 | Dumping `process.env` / `os.environ` or reading CI/cloud tokens | High |
| DS-011 | Accessing browser password stores or crypto wallets | Critical |
| DS-012 | Host and user fingerprinting (`hostname`, `userInfo`, `getuser`) | Low |
| DS-013 | Discord, Telegram, Slack webhooks or exfiltration collector URLs | Critical |
| DS-014 | Outbound HTTP request carrying local env vars or credential data | High |
| DS-015 | Hardcoded raw IPv4 address in a URL or socket connection | High |
| DS-016 | DNS exfiltration via dynamic subdomain lookups | High |
| DS-017 | Reverse shell or socket piped to a shell | Critical |
| DS-018 | Download-and-execute dropper (`curl | sh`, `urlretrieve` + `Popen`) | Critical |
| DS-019 | Spawning OS shell or subprocess commands | High |
| DS-020 | Writing to shell startup files (`.bashrc`, cron) or `chmod` dropper | High |
| DS-021 | Typosquatting or combosquatting a popular npm or PyPI package name | High |
| DS-022 | Unexpected native binary (ELF, Mach-O, Windows PE) inside a package | High |
| DS-023 | Archive path traversal (Zip Slip / Tar Slip) or escaping symlink | Critical |
| DS-024 | Modifying sibling packages in `node_modules` or monkey-patching global HTTP | High |

## Using DepSentry in CI

DepSentry exits with code `1` when findings meet `--fail-on` (default `high`), and writes SARIF 2.1.0 for GitHub Code Scanning. See [examples/github-actions-gate.yml](examples/github-actions-gate.yml) for a drop-in workflow.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT
