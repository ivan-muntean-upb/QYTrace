# QYTrace

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)](pyproject.toml)
[![macOS, Linux, Windows](https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-17324D)](#quick-start)
[![License MIT](https://img.shields.io/badge/License-MIT-168765)](LICENSE)

QYTrace is a terminal workspace for checking the security of your own sites, servers and code. It installs fifteen well-known security tools, runs them one by one or as a chain, and puts everything they found into one report.

- **Run one tool.** Fifteen tools, one way to start them and one format for the results.
- **Run a pipeline.** Three ready chains, where each stage works on what the previous one found. You can write your own in YAML.
- **Get checks no single tool makes.** Expiring certificates, mail spoofing, subdomain takeover, forgotten pages, how urgent a CVE is, and what changed since the last scan.
- **Review without a network.** Certificates, browser recordings, API contracts, and whether one user's account can read another's data (IDOR).

> [!IMPORTANT]
> Scan only systems you own or have written permission to test. The tools send real requests.

[Quick start](#quick-start) · **[Guide](#guide)** · [Menu](#menu) · [Tools](#tools) · [New tools](#the-six-new-tools) · [Pipelines](#pipelines) · [Results](#results) · [Local review](#local-review) · [Dependencies](#dependencies) · [Settings](#settings) · [Troubleshooting](#troubleshooting) · [Development](#development)

## Quick start

```sh
git clone https://github.com/ivan-muntean-upb/QYTrace.git
cd QYTrace
```

Then, in that directory:

| Step | macOS or Linux | Windows PowerShell |
| --- | --- | --- |
| 1. Install the tools | `./qytrace init` | `.\qytrace.bat init` |
| 2. Check that they are ready | `./qytrace status` | `.\qytrace.bat status` |
| 3. Open the menu | `./qytrace` | `.\qytrace.bat` |

On macOS you can also double-click **QYTrace.command** in Finder. The [guide](#guide) shows what to do next.

The launcher prepares a project-local Python environment with [uv](https://docs.astral.sh/uv/). The first launch may download uv, Python and project dependencies. QYTrace supports Python 3.10 and later. The checkout selects Python 3.14 by default.

`init` downloads the exact releases pinned in `tools.lock`, checks their SHA-256 and unpacks them into `tools_bin/`. It also gets a missing Nmap for your system (see [Sources](#sources-and-package-formats)) and a portable Chromium for screenshots; skip the browser with `--no-chromium`. To install only some tools, name them: `./qytrace init httpx nuclei`.

**Seeing `1/15 ready` before `init` is normal.** dnstwist is a Python program and arrives with QYTrace. Local review works without any of the tools.

### Where to type

At the **terminal prompt**, enter a full command such as `./qytrace deps --issues`. At **Select tool or action**, enter a menu key such as `d` and press Enter. Use `q` in the main menu to return to your terminal.

The examples below use the macOS and Linux launcher. On Windows, substitute `.\qytrace.bat` for `./qytrace`. The bare command `qytrace` works when the project's environment is active or the command is on your PATH.

## Guide

New here? Follow the steps from top to bottom. Otherwise jump to what you need.

| I want to… | Step |
| --- | --- |
| see everything in one place | [1. Open the menu](#1-open-the-menu) |
| check a website | [2. Scan a site](#2-scan-a-site) |
| find pages and backups everybody forgot | [3. Look deeper](#3-look-deeper) |
| check a server | [4. Scan a server](#4-scan-a-server) |
| find fakes of my domain | [5. Look for look-alike domains](#5-look-for-look-alike-domains) |
| find passwords and keys in my code | [6. Look for leaked keys](#6-look-for-leaked-keys) |
| check that users cannot open each other's data | [7. Compare two accounts](#7-compare-two-accounts) |
| know when something changes | [8. Scan again and compare](#8-scan-again-and-compare) |

Replace `example.com` with a site you may scan. The pictures show a practice shop that ran on our own computer.

### 1. Open the menu

```sh
./qytrace
```

<img src="docs/images/menu.png" width="820" alt="The QYTrace menu: fifteen tools with their version, state and source, and the keys below them">

Type a number or a name to run that tool, `r` for a pipeline, `w` to review your own files, and `q` to leave. Nothing is scanned until you choose something and give it a target. Every scan and comparison below can be started from here too. Only the commands of step 8 are typed in the terminal.

*Is a tool `missing`?* Run `./qytrace init`.

### 2. Scan a site

```sh
./qytrace pipeline recon-to-vuln --target example.com --ffuf
```

In the menu: `r`, then `recon-to-vuln`.

<img src="docs/images/scan.png" width="760" alt="A finished scan: one live site, a medium finding for a public database dump, and one new finding since the last scan">

How to read it:

- Each green square at the top is one finished tool.
- The tree shows every site that answered, with its status and title. Under it is what was found there.
- **critical**, **high** and **medium** come first and are worth fixing. **info** is mostly advice. Here a database dump, `backup.sql`, could be downloaded by anyone.
- *Since…* compares with the last scan of the same target. The dump is new.

The last lines give the path of the report. Open `report.html` in a browser:

<img src="docs/images/report.png" width="760" alt="The HTML report: number of records, findings by severity, and records by tool">

**Findings** lists every problem with its address. **Hosts** shows what runs where, and **Screenshots** shows how each site looks.

### 3. Look deeper

```sh
./qytrace pipeline deep-recon --target example.com --rate-limit 50
```

This one takes longer and sends more requests. It guesses more subdomains, clicks through the whole site and asks web archives which addresses the site had years ago. At the end it says what still answers although no page links to it:

```text
Forgotten addresses: 3 finding(s), 1 of them a backup, log or settings file
```

| Finding | Example | What to do |
| --- | --- | --- |
| medium | A backup, log or settings file | Take it off the server. If it held passwords, change them |
| low | An old API version beside a newer one | Switch it off, if nobody uses it |
| info | Another old page | Check whether it should still be public |

### 4. Scan a server

```sh
./qytrace pipeline ports-to-vuln --target 192.0.2.10
```

Use it when you have an address instead of a site. It finds the open ports, names the program and version behind each one, and checks the sites on them. It also warns about certificates that are about to expire. An open port you did not expect is worth a look even without a finding.

### 5. Look for look-alike domains

```sh
./qytrace run dnstwist --target example.com
```

It tries misspellings of your domain and lists the ones somebody has registered. Look first at those that accept mail, because they can send and receive letters in a name that looks like yours. Some may be harmless, or belong to you.

### 6. Look for leaked keys

```sh
# a public repository, with its history
./qytrace run trufflehog --target https://github.com/owner/repo

# a folder on your computer
./qytrace run gitleaks --target ../my-project
```

Found one? Deleting the line is not enough, because it stays in the history. Cancel the key where it was issued and make a new one.

### 7. Compare two accounts

Can one user open what belongs to another? This mistake is called IDOR, and scanners miss it, because they do not know what belongs to whom. You need two accounts of your own on a site you may test. Here they are Alice and Bob.

1. **Make Bob's data easy to recognise.** Log in as Bob and put a unique text somewhere, such as a note on an order.
2. **Record Bob.** In a private browser window, press F12 and open **Network**. Turn on *Preserve log* (in Firefox: *Persist Logs*). Log in as Bob and open his pages. Then save the recording with *Export HAR* (in Firefox: *Save All As HAR*) as `bob.har`, in a folder outside the repository. It holds private data. Here that folder is `../private`.
3. **Record Alice** the same way in a new private window. While you are Alice, also open the address of Bob's order. A correct site refuses. Save it as `alice.har`.
4. **Write down what only one of them should see**: `a.json` for Alice and `b.json` for Bob. Bob's could be:

   ```json
   { "markers": ["bob@uni.example", "user-5000", "a-note-only-bob-should-see"] }
   ```

5. **Compare.** QYTrace only reads the files. It sends nothing.

   ```sh
   ./qytrace review \
     --har ../private/alice.har --markers-a ../private/a.json \
     --access ../private/bob.har --markers-b ../private/b.json \
     --save ../private/compare
   ```

<img src="docs/images/compare.png" width="820" alt="The comparison: Alice received Bob's data from the orders address, rated high">

**HIGH** means that Alice received Bob's data: the shop gives an order to anyone who knows its number. **Medium** means that she asked for something of Bob's and got a success. *Objects both accounts got* may simply be public, so check those by hand. The shop's invoices are missing from the list because it refused to show them to her, as it should.

On Windows, type the command on one line without the `\`. In the menu it is `w`. [All the details](docs/offline-review.md#compare-two-accounts-idor).

### 8. Scan again and compare

Fix what you found, then run the same command again. QYTrace says what is new and what is gone.

```sh
# accept a finding you know about: it stays in the report, marked as muted
./qytrace mute http-missing-security-headers -t example.com -r accepted_risk

# scan every day; this shows the entry, and --install adds it
./qytrace schedule recon-to-vuln --target example.com --every daily --at 08:40
```

*Does a scan end with a warning such as `nuclei did only 74% of its checks`?* The site stopped answering, so an empty result does not mean that it is safe. Run it again with a lower `--rate-limit`.

## Menu

| Main menu key | Action |
| --- | --- |
| `1`–`15` or a name | Run one tool. It asks for the target. |
| `r` | Run a pipeline. |
| `w` | Review a local certificate, a HAR recording or both. Add an OpenAPI file to check responses in the HAR, or a second account's HAR to compare access. |
| `d` | Check dependencies, view the last recorded error or identify a local package format. |
| `?` | Show the application's command and key reference. |
| `p` / `l` / `f` / `a` | Toggle structured parsing, cycle the log level, toggle file logging or toggle animations for this session. |
| `q` or `0` | Exit the application. |

For **w**, enter local paths without surrounding quotes. Leave an optional field blank to skip it. Leave both the certificate and HAR fields empty to return.

**Tab** lists the choices or completes a name.

## Tools

`./qytrace run <tool> --target <target>` runs one tool. In the menu, type its number or name.

| Tool | What it finds | Example target |
| --- | --- | --- |
| **Names and domains** | | |
| subfinder | Subdomains, from public sources | `example.com` |
| alterx *(new)* | Likely subdomain names, guessed from the ones you know | `api.example.com` |
| dnsx *(new)* | Which hostnames exist in DNS, and their addresses | `api.example.com` |
| dnstwist *(new)* | Registered look-alikes of your domain (phishing), and whether they accept mail | `example.com` |
| **Ports and services** | | |
| naabu | Open ports | `example.com` |
| RustScan | Open ports, faster | `192.0.2.10` |
| Nmap | Which service and version is behind a port | `example.com:443` |
| **Websites** | | |
| httpx | Which sites answer: status, title, technologies | `https://example.com` |
| katana *(new)* | Every address a site links to in pages, forms and scripts | `https://example.com` |
| urlfinder *(new)* | Old addresses of a site, from web archives | `example.com` |
| ffuf | Hidden files and folders, by trying a word list | `https://example.com` or `https://example.com/api/FUZZ/items` |
| gowitness | Screenshots | `https://example.com` |
| Nuclei | Known vulnerabilities and bad settings | `https://example.com` |
| **Leaked keys** | | |
| Gitleaks | Keys and passwords in the files of a local folder | `../my-project` |
| TruffleHog *(new)* | Keys in public GitHub repositories, with their history, or in a local folder | `https://github.com/owner/repo` |

```sh
./qytrace run httpx --target https://example.com
./qytrace run ffuf --target 'https://example.com/api/FUZZ/items'   # the words go where FUZZ is
./qytrace run nuclei --list hosts.txt --severity critical,high     # many targets from a file
```

Results appear on screen, and QYTrace asks whether to keep a report. `--save` or `--no-save` answers in advance. Secrets are masked. Nuclei downloads its templates on the first run.

### The six new tools

**katana** crawls a site like a visitor who clicks everything: links, forms, and the addresses named in its JavaScript. It never leaves the host you gave it.
<br>*Use it* to see what a site is made of, including API addresses that only its scripts mention.

```sh
./qytrace run katana --target https://example.com
```

**urlfinder** asks the Wayback Machine, Common Crawl and AlienVault which addresses a site had in the past. It never contacts the site itself.
<br>*Use it* to find pages everybody forgot. An old address may be long gone, and an empty result does not prove that nothing is archived.

```sh
./qytrace run urlfinder --target example.com
```

**alterx** makes up likely names from the ones you know: `api.example.com` gives `api-dev.example.com`, `staging.api.example.com` and hundreds more. It sends nothing.
<br>*Use it* before dnsx. Its names are only guesses.

```sh
./qytrace run alterx --target api.example.com
```

**dnsx** checks which names exist in DNS. Some domains answer for every name you try, and it leaves those false hits out.
<br>*Use it* on a list of names, for example the guesses from alterx.

```sh
./qytrace run dnsx --list names.txt
```

**dnstwist** makes up misspellings of your domain, such as `examp1e.com`, and shows the ones somebody registered. A look-alike that accepts mail ranks higher, because it can be used for phishing. It takes about a minute and opens none of the sites.
<br>*Use it* on your own domain, to learn who might pretend to be you.

```sh
./qytrace run dnstwist --target example.com
```

**TruffleHog** looks for passwords and keys in one public GitHub repository with its history, in all public repositories of an owner, or in a local folder. It does not try the keys it finds, because that would send them to the service they belong to.
<br>*Use it* before you publish code, and on what you have published already. For a whole owner, set `GITHUB_TOKEN`: without it GitHub allows about 60 requests an hour.

```sh
./qytrace run trufflehog --target https://github.com/owner/repo
./qytrace run trufflehog --target ../my-project
```

### What we built ourselves

These are part of QYTrace and need no extra program.

**`deep-recon`** is a pipeline that joins the new tools. It looks subdomains up (subfinder), guesses more (alterx) and keeps the real ones (dnsx). It opens every live site (httpx), crawls it (katana), asks archives for its old addresses (urlfinder), checks which of those still answer, and looks for vulnerabilities (nuclei).
<br>*Use it* when `recon-to-vuln` is not thorough enough.

```sh
./qytrace pipeline deep-recon --target example.com --rate-limit 50
```

**Forgotten addresses** is the check at the end of `deep-recon`. It compares the old addresses that still answer with what the crawl met, and reports the ones no page links to. A backup, log or settings file is a *medium* finding, an old API version beside a newer one is *low*, and other old pages are *info*. It sends nothing.

**Two-account comparison (IDOR)** answers one question: can one user open what belongs to another? You record the same site in a browser with two of your own accounts, and QYTrace compares the two recordings. It sends nothing. [Step by step](#7-compare-two-accounts).

**Nmap installation** is part of `init` on Windows, macOS and Linux. On Windows it needs no administrator rights.

**Warnings about cut-short scans** appear when a site stopped answering and nuclei or ffuf lost part of their requests, so an empty result is not mistaken for a safe site.

## Pipelines

`./qytrace pipeline <name> --target <target>`, or `r` in the menu. A live view shows every stage while it works. The result is saved in `reports/`.

| Pipeline | What it does | Use it for |
| --- | --- | --- |
| `recon-to-vuln` | Subdomains → live sites → vulnerabilities and screenshots. `--ffuf` adds a search for hidden files. | A first look at a domain or a site |
| `ports-to-vuln` | Open ports → services and versions → sites on those ports → vulnerabilities | A server |
| `deep-recon` *(new)* | Subdomains, found and guessed → live sites → a crawl and old addresses from web archives → vulnerabilities | A thorough look. It sends many requests |

```sh
./qytrace pipeline recon-to-vuln --target example.com --plan      # only show the stages
./qytrace pipeline recon-to-vuln --target example.com --ffuf
./qytrace pipeline ports-to-vuln --target 192.0.2.10
./qytrace pipeline deep-recon --target example.com --rate-limit 50
```

The target itself is always scanned, also when no subdomain was found. `--exclude '*.dev.example.com'` keeps matching hosts out of the later stages. `--rate-limit` slows it down.

### Checks after the scan

A pipeline adds findings that no single tool reports. They read what the stages already collected or ask public services, and do not scan the target again.

| Check | What it tells you |
| --- | --- |
| Certificates | Expired, about to expire, self-signed, issued for another name, or an old TLS version |
| Forgotten addresses *(new)* | Old pages, backups and API versions that still answer although no page links to them (`deep-recon` only) |
| Other hosts | Names your pages and certificates give away that no stage found. They are listed, not scanned |
| Mail | Whether someone can send mail in your domain's name (SPF and DMARC) |
| Subdomain takeover | A subdomain that points to a service nobody has claimed |
| CVE urgency | Whether a CVE is used in real attacks and has a public exploit |
| VirusTotal | The reputation of what was found, with your own free API key |

`--no-mail`, `--no-takeover`, `--no-intel` and `--no-vt` turn the last four off. The [guide](docs/guide.md#checks-after-the-scan) says what each one sends and where.

### Your own pipeline

Put a file in `pipelines/` and run it by its name. This one is `pipelines/web.yaml`:

```yaml
description: Live sites, then serious findings only
nodes:
  - tool: subfinder
    stage: subdomains
  - tool: httpx
    stage: live
    input_from: [target, subdomains]   # several stages; `target` is the --target itself
  - tool: nuclei
    stage: vulns
    severity: critical,high
```

## Results

Every saved run is a folder in `reports/` with `report.html` to read, `report.json` for scripts and the raw output of each stage. When the same target was scanned before, the pipeline also prints what is new and what is gone.

```sh
./qytrace diff before after                                # two saved runs, by folder name
./qytrace export after --csv -o ../private/records.csv     # every record
./qytrace export after --sarif -o ../private/findings.sarif # findings, for GitHub and other tools
./qytrace mute http-missing-security-headers -t example.com -r accepted_risk
./qytrace schedule recon-to-vuln --target example.com --every daily --at 08:40
./qytrace vt example.com                                   # reputation on VirusTotal
```

`mute` marks a finding as accepted: it stays in the report as muted, but no longer counts or raises an alert. `mutes` lists those rules and `unmute` removes one. `schedule` prints an entry for cron or the Windows Task Scheduler, and `--install` adds it. The scheduled scan ends with exit code `3` when it finds something new.

Local review has its own format, `review.json`, compared with `review --compare`.

## Local review

`review` reads files you give it and sends nothing. In the menu it is `w`.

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

*New.* `--access` adds a second account's recording and reports what one account got from the other. The [guide](#7-compare-two-accounts) goes through it step by step. The markers are optional: without them you still see the objects that answered **both** accounts.

The report shows methods, hosts and paths with ids blanked, never a marker or a body. See [Compare two accounts](docs/offline-review.md#compare-two-accounts-idor) for every rule.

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

## Dependencies

Open **d** in the main menu, or request a snapshot from your terminal.

```sh
./qytrace deps
./qytrace deps --issues
./qytrace deps --json
```

The panel separates external utilities, system programs and Python packages. It checks files and installed package metadata without running the programs. A ready status confirms local availability, not that a program will start. The external httpx program and the Python package of the same name have separate entries. The JSON report omits installation paths.

| Inside Dependencies | Action |
| --- | --- |
| Row number | Show the source, state, version, location, which tools depend on it and the last recorded failure when available. |
| `r` | Repeat the local checks. |
| `f` | Switch between all entries and issues only. |
| `p` | Switch between tools and Python packages. |
| `a` | List formats this Python runtime can extract or identify. |
| `i` | Inspect the header and trailer of a local package without extracting it. |
| Enter | Return to the previous screen. |

### Sources and package formats

- **nmap.org** is the source of Nmap. QYTrace uses the copy you already have, and `./qytrace init` installs a missing one. On Windows it unpacks a private copy from nmap.org's installer, with no administrator rights needed. On macOS it uses [Homebrew](https://brew.sh). On Linux it uses the distribution's package manager, where `sudo` may ask for your password. A copy that Homebrew installed is listed as **Homebrew**. The version is shown when Homebrew or the Linux distribution installed it.
- **Local** marks a program of your own that you added to `registry.yaml`. QYTrace looks for it at its configured path or on PATH and never downloads it.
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
| `nuclei did only 74% of its checks` | The site stopped answering, often because it limits fast scanners. Findings may be missing: run it again with a lower `--rate-limit`. |
| Nuclei takes several minutes | It has about 15,000 templates. `--severity critical,high` or `--tags cve,exposure` runs only some of them. |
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

HAR files may contain cookies, tokens and personal data. Keep recordings, credentials and generated reports private. Review exported files before sharing them. Local review omits raw URLs, headers and bodies, but certificate identifiers can still identify a system. The cross-account check names hosts and paths, with ids and markers blanked.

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
