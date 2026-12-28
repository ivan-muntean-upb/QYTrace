# QYTrace

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)](pyproject.toml)
[![macOS, Linux, Windows](https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-17324D)](#quick-start)
[![License MIT](https://img.shields.io/badge/License-MIT-168765)](LICENSE)

QYTrace is a terminal workspace for reviewing TLS certificates, browser recordings and API responses. It also tracks optional security utilities and compares saved results across runs.

When an API test fails, give QYTrace a browser recording and the OpenAPI contract for that build. The report points to the exact recorded response that differed from the contract, without sending the request again.

- **Local review** checks certificate identity and trust, summarizes HTTP traffic, compares recorded responses with OpenAPI 3.0 or 3.1, and compares two accounts' own recordings to spot cross-account (IDOR) access.
- **Dependencies** shows which programs and Python packages are available, where QYTrace looked and what failed last time.
- **Reports** include HTML for reading, JSON for automation and comparisons with an earlier result.
- **Optional integrations** include fifteen tool adapters, YAML pipelines, plugins, scheduling and finding triage.

[Quick start](#quick-start) · [Menu](#menu) · [Usage](#usage) · [Dependencies](#dependencies) · [Settings](#settings) · [Troubleshooting](#troubleshooting) · [Development](#development)

## Quick start

Open a terminal in the directory containing `pyproject.toml` and `registry.yaml`. On macOS you can also double-click **QYTrace.command** in Finder.

| Platform | Open the menu | Check the environment |
| --- | --- | --- |
| macOS or Linux | `./qytrace` | `./qytrace status` |
| Windows PowerShell | `.\qytrace.bat` | `.\qytrace.bat status` |

The launcher prepares a project-local Python environment with [uv](https://docs.astral.sh/uv/). The first launch may download uv, Python and project dependencies. QYTrace supports Python 3.10 and later. The checkout selects Python 3.14 by default.

**Seeing `1/15 ready` is normal on a fresh checkout.** dnstwist is a Python program and arrives with QYTrace. The counter covers optional external utilities. The built-in review works with none installed. Opening the menu checks local availability and leaves the external programs alone.

### Where to type

At the **terminal prompt**, enter a full command such as `./qytrace deps --issues`. At **Select tool or action**, enter a menu key such as `d` and press Enter. Use `q` in the main menu to return to your terminal.

The examples below use the macOS and Linux launcher. On Windows, substitute `.\qytrace.bat` for `./qytrace`. The bare command `qytrace` works when the project's environment is active or the command is on your PATH.

## Menu

| Main menu key | Action |
| --- | --- |
| `w` | Review a local certificate, a HAR recording or both. Add an OpenAPI file to check responses in the HAR. |
| `d` | Check dependencies, view the last recorded error or identify a local package format. |
| `?` | Show the application's command and key reference. |
| `p` / `l` / `f` / `a` | Toggle structured parsing, cycle the log level, toggle file logging or toggle animations for this session. |
| `q` or `0` | Exit the application. |

For **w**, enter local paths without surrounding quotes. Leave an optional field blank to skip it. Leave both the certificate and HAR fields empty to return.

The numbered rows belong to the current tool registry. The pipeline menu groups multi-stage workflows. External tools and integrations can access the network. Use them only with systems and data you have permission to assess.

## Usage

### Review a recorded session

For a repeatable first example, use the included synthetic recording.

```sh
./qytrace review --demo --save sample-review
```

Open `sample-review/review.html` or read `sample-review/review.json`. The sample contains three requests. Two match API operations. Entry **2** returned HTTP **401**, a status the contract does not document. Entry **3** passes its checks. The remaining request is outside the contract.

For your own session, export a sanitized HTTP Archive (HAR) from your browser. Put private inputs outside the repository. The examples below assume a sibling directory called `private`.

```sh
./qytrace review --har ../private/before.har --openapi ../private/api.yaml --save ../private/before
./qytrace review --har ../private/after.har --openapi ../private/api.yaml --compare ../private/before/review.json --save ../private/after
```

Use a new directory for each `--save`. Its parent must already exist. Without `--save`, output stays in the terminal. Use `--json` for machine-readable output.

| Result | Interpretation |
| --- | --- |
| Consistent | The recorded response passed the checks supported for that operation. |
| Mismatch | A recorded status, content type or body differed from the contract. Start with the numbered HAR entry. |
| Incomplete | Missing response data or an unsupported schema rule prevented a complete check. |
| Skipped | The entry could not be assigned to a declared operation. |

A mismatch can indicate a regression, an outdated contract or a sanitized recording. Review covers the responses you recorded. It cannot establish whether unobserved operations or access controls work correctly.

### Check a certificate

```sh
./qytrace review --cert ../private/chain.pem --name api.example.org
```

Use a PEM bundle with the server certificate first, or one DER certificate. Supply the expected DNS name or IP with `--name` to verify identity and trust locally. Without it, verification is shown as **not checked**. Use `--roots` for a separate trusted root bundle and `--at` for a timestamp with a time zone.

The certificate check reads a file. It does not connect to the host, test the live TLS configuration or check revocation.

### Compare two accounts (IDOR)

Register two ordinary accounts on a site you are allowed to test, record each one's session as a separate HAR, and compare them. QYTrace reports resources that returned success to **both** accounts, and — if you list each account's own identifiers — where one account's session actually received the other's data. It sends no request and replays nothing.

```sh
./qytrace review --har ../private/alice.har --access ../private/bob.har \
  --markers-a ../private/alice-ids.json --markers-b ../private/bob-ids.json --save ../private/idor
```

A marker file lists that account's **own** private strings, which the report never prints:

```json
{ "markers": ["bob@uni.example", "bob-user-id-5000", "a-note-only-bob-should-see"] }
```

The report names only the method, the endpoint with ids blanked to `{id}`, status codes, HAR entry numbers and counts — never an id, a marker or a body. A shared object may still be a public resource, so confirm each finding by hand. See [Local review](docs/offline-review.md#compare-two-accounts-idor) for the details.

### Use review in CI

```sh
./qytrace review --har ../private/after.har --openapi ../private/api.yaml --strict-contract --json
```

| Exit code | Meaning for `review` |
| --- | --- |
| `0` | The review completed and any requested strict contract checks passed. Certificate verification has a separate result. |
| `1` | Strict mode found a mismatch, an incomplete check or no matched entries. |
| `2` | An input, option or output error prevented completion. |

Strict mode still saves requested reports. The synthetic example intentionally returns `1` with `--strict-contract`.

### Read results from Python

```python
from qytrace.review import review

result = review(demo=True)
print(result["contract"]["mismatches"])  # 1
```

### Compare and export saved runs

QYTrace has two report formats. Use the filename to choose the right command.

| File | How to use it |
| --- | --- |
| `review.json` | Compare a new local review with `review --compare`. The companion page is `review.html`. |
| `report.json` | Compare two saved tool runs with `diff` or convert one with `export`. The companion page is `report.html`. |

For existing saved runs called `before` and `after`, the following commands read the saved records without repeating the run.

```sh
./qytrace diff before after
./qytrace export after --csv -o ../private/records.csv
./qytrace export after --sarif -o ../private/findings.sarif
```

CSV includes all records. SARIF includes findings. Use `./qytrace mutes` to list saved triage rules or `./qytrace plugins` to see available extensions. The [report guide](docs/guide.md#results-and-reports) covers saved sessions, filtering and triage.

## Dependencies

Open **d** in the main menu, or request a snapshot from your terminal.

```sh
./qytrace deps
./qytrace deps --issues
./qytrace deps --json
```

The panel separates external utilities, system programs and Python packages. It checks files and installed package metadata without running the programs. A ready status confirms local availability. The JSON report omits installation paths.

| Inside Dependencies | Action |
| --- | --- |
| Row number | Show the source, state, version, location, which tools depend on it and the last recorded failure when available. |
| `r` | Repeat the local checks. |
| `f` | Switch between all entries and issues only. |
| `p` | Switch between tools and Python packages. |
| `a` | List formats this Python runtime can extract or identify. |
| `i` | Inspect the header and trailer of a local package without extracting it. |
| Enter | Return to the previous screen. |

### What the fifteen tools contribute

Each row below describes the data you may see in an existing report. The readiness counter checks for a usable file. It cannot guarantee that an external program will start or that its output is complete.

| Tool | Data in a saved run |
| --- | --- |
| alterx | Guessed subdomains, used by the next stage and left out of the report |
| dnstwist | Registered look-alikes of a domain, and whether they accept mail |
| dnsx | Hostnames that exist in DNS and their addresses |
| ffuf | HTTP matches with response status and size |
| Gitleaks | Potential secrets in local files, with file and line references |
| gowitness | Screenshots and page metadata |
| httpx | HTTP status, page title and technology information when available |
| katana | Addresses a site links to in its pages, forms and scripts |
| naabu | Host and port observations |
| Nmap | Service names and version information when available |
| Nuclei | Template findings and severity labels that need human review |
| RustScan | Host and port observations |
| subfinder | Hostnames associated with a domain |
| TruffleHog | Potential keys in public GitHub repositories or a local folder. Keys are not tried out |
| urlfinder | Old addresses from web archives, used by the next stage |

`./qytrace pipeline deep-recon --target example.org` chains most of them. It guesses and checks subdomains, crawls the live sites and reports old addresses that still answer although no page links to them. It sends many requests, so run it only on systems you own or have permission to test.

The external httpx program and the Python package of the same name have separate entries. A working Python import says nothing about the external program.

### Sources and package formats

- **Local** means QYTrace checks an existing program at its configured path or on PATH. Nmap uses this source. `./qytrace init` installs a missing Nmap. On Windows it unpacks a private copy from nmap.org's installer, with no administrator rights needed. On macOS it uses [Homebrew](https://brew.sh). On Linux it uses the distribution's package manager, where `sudo` may ask for your password. A copy that Homebrew installed is listed as **Homebrew**, with its version.
- **GitHub** means QYTrace checks the workspace copy under `tools_bin/`. The tool lock records platform-specific release files and their checksums.
- **System** includes the Python interpreter, uv and applicable companion programs such as Chromium. **Python packages** shows direct runtime dependencies.

The archive reader handles ZIP, TAR and TAR with gzip, bzip2 or XZ compression. TAR with Zstandard requires Python 3.14+ with Zstandard support. Extraction covers one archive layer, plus one more when a package only wraps a single inner archive, as RustScan's do. DMG, PKG, MSI, 7z, RAR and standalone compressed streams are identified only. File signatures are hints about the format and do not verify the contents.

## Settings

Menu changes last until you quit. To keep a preference, create `config.local.yaml` beside `registry.yaml`. For a quieter session with a compact table and no log file, use the following settings.

```yaml
view: table
animations: false
log_level: WARNING
log_to_file: false
redact_secrets: true
```

Use `./qytrace status` to check the active settings. An environment variable such as `QYTRACE_LOG_LEVEL` overrides the corresponding YAML value. Unknown YAML keys cause a configuration error.

| Setting | Default | Effect |
| --- | --- | --- |
| `view` | `topology` | Choose a live map or a stage table. |
| `animations` | `true` | Show progress animations in supported terminals. |
| `parse` | `true` | Convert supported results to structured records. Raw output may contain sensitive values. |
| `log_level` | `INFO` | The menu cycles through DEBUG, INFO, WARNING and ERROR. |
| `log_to_file` | `true` | Write diagnostic messages to `logs/qytrace.log`. |
| `redact_secrets` | `true` | Hide the secret values in structured Gitleaks findings. File paths can still be visible. |

The [configuration reference](docs/guide.md#configuration) covers workspace paths, time limits and other settings. These preferences are separate from the inputs to `review`.

## Troubleshooting

| What you see | What it means |
| --- | --- |
| `command not found: qytrace` in a new terminal | The shell cannot find the bare command. Use the launcher in the project directory. |
| `Select tool or action` rejects a command | You are inside the menu. Use a menu key or exit with `q` before entering a terminal command. |
| Different counts in two copies | Each checkout has its own environment and tools folder. Check the folder at the top of **Dependencies**. A copied or moved checkout rebuilds its environment on the next start. |
| `missing`, `blocked` or `review` | Read the row details. The program may be absent, the file may be unusable or the installation record may disagree with the current workspace. |
| An older failure has no recorded step | Earlier versions grouped several errors together. The history cannot recover the exact stage. |
| The output directory already exists | Pick a new name for `--save`. Existing reports are preserved. |

The detail view separates the current state from the last recorded failure. A successful installation clears that entry. Refreshing the panel only rechecks local state.

## Workspace and privacy

The launcher uses its own project directory. `QYTRACE_ROOT_DIR` selects another workspace. The local review command uses explicit file inputs and ignores the workspace configuration.

| Path | Contents |
| --- | --- |
| `registry.yaml`, `tools.lock` | External utility definitions and pinned package checksums |
| `pyproject.toml`, `uv.lock` | Python project metadata and dependency versions |
| `tools_bin/`, `.cache/qytrace/` | Local utilities, installation records and cached diagnostics |
| `reports/`, `logs/` | Saved tool runs and application logs |
| `pipelines/`, `plugins.yaml`, `triage.yaml` | Workflow definitions, optional plugin settings and finding rules |

HAR files may contain cookies, tokens and personal data. Keep recordings, credentials and generated reports private. Review exported files before sharing them. Local review omits raw URLs, headers and bodies — the cross-account check omits ids and markers too — but certificate identifiers can still identify a system.

## Development

From a checkout with uv available, use the locked dependencies and run the local checks.

```sh
uv sync --frozen --extra dev
uv run --no-sync python -m ruff check .
uv run --no-sync python -m mypy src/qytrace
uv run --no-sync python -m pytest -q
uv build
```

The default test suite excludes opt-in integrations that require external programs or network access. CI also checks coverage with an 80% minimum. A green local run only covers the platform and tests that ran.

## Docs

- [Local review](docs/offline-review.md) covers file limits, browser observations, trust settings and supported OpenAPI features.
- [Application guide](docs/guide.md) covers configuration, report management, plugins, pipelines and the Python API.
- [Changelog](CHANGELOG.md) lists changes by release.

## License

[MIT](LICENSE). You may use, modify, redistribute and sell copies of QYTrace. Keep the copyright and permission notices with copies or substantial portions of the software. Third-party programs retain their own licenses.
