# Offline session review

Use `qytrace review` to check a certificate you already have or summarize a
browser session you recorded. This command runs locally. It never contacts
the site, replays a request, downloads a scanner or sends a report.

## Start on macOS

Double-click **QYTrace.command** or run `./qytrace` from the checkout. Choose
**w** and enter local file paths without surrounding quotes. Leave either field
blank to skip it. Both blank returns you to the menu. A HAR also lets you supply
an OpenAPI file. Local review works without any external binaries.

Use `./qytrace review --help` for all options. The commands below use `qytrace`
inside the activated project environment.

### Optional sample

To create an example report without your own files, run these commands in the
checkout.

```sh
./qytrace review --demo --save example-review
open example-review/review.html
```

The demo checks a synthetic three-certificate path at a fixed time on
December 1, 2026. Its root applies only to this demonstration. Never add
the demo root to your system trust store.

The second of three recorded requests received HTTP 401. A manual browser
annotation also reports a blocked cookie on that request. The report links
the two observations. The recording cannot tell us whether the blocked
cookie caused the 401. The demo contract covers two requests. Entry 2
returns an undocumented status and entry 3 matches its JSON schema. The
page navigation falls outside the contract and is skipped.

## Review a certificate

```sh
qytrace review --cert session.crt
qytrace review --cert session.crt --name demo.example
```

Supply one DER certificate or a PEM bundle with the server certificate
first, followed by intermediates. Use public certificates only. The file
limit is 1 MiB and 16 certificates.

| Option | Meaning |
| --- | --- |
| `--name` | Expected DNS name or IP address. This enables local identity and trust verification. |
| `--roots` | Use an explicit trusted root bundle of up to 2 MiB with `--name`. The default roots come from certifi. |
| `--at` | Evaluate dates at an instant such as `2026-12-01T10:00:00Z`. The default is the current time. |
| `--show-names` | Include certificate subject and issuer common names in the output. |

**Not checked** means no expected identity was supplied. **Verified** means
the path and identity passed the local verifier with the selected roots and
time. **Not verified** can reflect incomplete inputs, an unexpected identity
or a date or trust problem. A root inside the server bundle does not become
trusted by its presence. Revocation and browser-specific policies are outside
this check. A past date still uses the selected trust store.

## Review a saved session

Export a sanitized HAR recording of your own session. Even sanitized files
can contain private data. Keep the original in a private local folder.
The importer accepts UTF-8 JSON up to 16 MiB and 20,000 entries.

```sh
qytrace review --har session.har --save first
qytrace review --har second.har --compare first/review.json --save second
```

The report covers the recorded entries. XHR and fetch counts depend on the
browser's optional resource type. A zero status means that no HTTP status
was recorded. P95 is the nearest-rank 95th percentile of recorded timings.
Repeated policy headers count once per response. Cookie attributes count
once per Set-Cookie field. Omitted headers and TLS details may reflect
export settings. Header counts alone cannot determine policy effectiveness.

## Check recorded API responses

Use a local OpenAPI 3.0 or 3.1 file for your application with a recording
from your own test session. The contract supplies the expected behavior.
The command reads saved responses and sends no requests.

```sh
qytrace review --har session.har --openapi openapi.yaml --save first-api
qytrace review --har later.har --openapi openapi.yaml --compare first-api/review.json
qytrace review --har later.har --openapi openapi.yaml --strict-contract --json
```

| Outcome | What to do |
| --- | --- |
| Consistent | The checked parts agree with this contract. Check coverage to see what was exercised. |
| Mismatch | Look up the numbered HAR entry. Check the API version, contract and expected test data. |
| Incomplete | Check whether the export includes response data and whether the schema uses supported rules. |
| Skipped | This entry could not be assigned to one declared operation. Check the server base and HTTP method. |

The totals cover the whole recording. Up to 20 examples show the one-based
HAR entry number, HTTP status when recorded, outcome and first reason.
The report omits URLs, field names and body values. A difference can reflect
outdated documentation, changed behavior or sanitized test data. It cannot
by itself establish a security issue.

### Supported contract features

- Use UTF-8 JSON or a `.yaml` or `.yml` file up to 2 MiB. Keep definitions
  in one document. Local component references are supported for responses,
  path items and schemas. External references and YAML aliases are rejected.
- Use literal root-level servers. A missing or root-relative server uses
  the only HTTP origin in the recording. With multiple origins, specify
  absolute servers. Server variables and per-operation overrides are unsupported.
- Matching uses scheme, host, port, base path, HTTP method and path.
  Query strings and fragments are ignored. Literal paths have priority
  over whole-segment placeholders such as `/records/{id}`. Ambiguous
  template matches are skipped. The limits are 16 servers and 2,048 paths
  and operations each.
- Response selection prefers an exact status, then a range such as `2XX`,
  then `default`. Media types are compared using the response Content-Type
  or the HAR MIME type. Exact types precede ranges. When no content is
  declared, the status alone is checked.
- The JSON checks cover primitive types, nested objects, required fields,
  arrays, scalar enumerations and additional properties. Write-only fields
  can be absent. The checker recognizes OpenAPI 3.0 nullable values and
  3.1 type lists. It does not enforce format annotations. Constraints such
  as regular expressions or `oneOf` produce an incomplete result when
  encountered. This is a response checker for recorded tests. Request bodies,
  authentication, authorization and unrecorded operations are outside its scope.
- Plain UTF-8 and base64-encoded JSON are supported. Missing or unreadable
  data, unsupported encodings and bodies larger than 512 KiB of recorded
  text are incomplete. Work limits also apply to nested and repeated input.

### Add browser observations

If you recorded browser warnings, put them in a separate JSON file and run
`qytrace review --har session.har --events events.json`. This step is manual.
Entry numbers start at 1 in the original HAR order. Duplicate events of the
same kind on the same entry count once.

```json
{
  "events": [{"entry": 2, "kind": "cookie_blocked"}],
  "permissions": {"microphone": "prompt", "camera": "blocked"}
}
```

| Field | Accepted values |
| --- | --- |
| Event kind | `cookie_blocked`, `cors_error`, `mixed_content`, `certificate_error`, `csp_violation`, `permission_denied`, `resource_blocked`, `isolation_error` |
| Permission | `camera`, `microphone`, `geolocation`, `notifications`, `clipboard` |
| State | `allowed`, `blocked`, `prompt`, `unknown` |

## Compare two accounts (IDOR)

To check whether a site keeps accounts apart, register **two ordinary accounts
you own** on a site you are permitted to test. Record each one in its own private
browser window, export both sessions as HAR files with content, then compare them.
No request is sent or replayed.

```sh
qytrace review --har alice.har --access bob.har --save idor
qytrace review --har alice.har --access bob.har \
  --markers-a alice-ids.json --markers-b bob-ids.json --save idor-markers
```

### Objects both accounts got

The same object (method, host and path, for example `GET /api/orders/9981`) that
answered both sessions with a 2xx or 304. It may be public, or it may be broken
access control. The recordings cannot tell which, so check each one by hand.

A path segment names an object when it is a number, a UUID, an e-mail address or a
code such as `ORD-1234`. A query parameter does when its name says so, for example
`id` or `user_id`. Page numbers, CORS preflights, scripts, styles and fonts are left out.

### Markers of the other account

This is the stronger signal. A marker file lists strings that **only that account**
should see: its e-mail, its user id, a note you typed into it.

```json
{ "markers": ["bob@uni.example", "user-5000", "a-note-only-bob-should-see"] }
```

`--markers-a` belongs to the `--har` session and `--markers-b` to the `--access`
session. Each works alone, but then only the other session is searched.

| Severity | Meaning |
| --- | --- |
| High | A response held the other account's marker, and the request had not sent it. |
| Medium | The request asked for the other account's marker and got a success. |
| Info | The request asked for it and got no success. |

Markers match whole values in any letter case: `5000` is not found in `150001`.
JSON, HTML and URL escapes are undone first. A file holds up to 200 markers of at
least 4 characters. A marker that fits both accounts is refused.

A zero only means something if there was data to search. The report says so when
bodies are missing from the export, and when an account's markers never appear in
its own recording, which usually means the files are swapped.

### What the report shows

Markers are referred to by their position in the file. An endpoint is shown as its
method, host and path, with ids as `{id}` and other unusual parts as `{...}`. A
plain word stays visible, so a user name in an address such as `/users/bob` is
shown unless you list it as a marker. Up to 50 rows are listed in each table, high
findings first. The counts are complete.

Ids sent in a request body, such as GraphQL variables, are not compared between the
accounts. WebSocket messages and the text inside PDF or archive files are not searched.

## Save or compare

The default is terminal output only. Use `--json` for standard output or
`--save NEW_DIRECTORY` for `review.json` and a self-contained `review.html`.
The parent directory must exist. Existing output directories are preserved.

Raw request URLs, headers, cookie values, request and response bodies, and
free-form annotations stay out of the report. Certificate fingerprints and
serial numbers can still be identifying. Review each report before sharing.

With `--compare`, choose comparable sessions, expected names, times and
roots. A changed certificate can reflect a routine renewal. The tool cannot
establish that a HAR and a certificate came from the same origin.

Choose a trusted local parent directory. On macOS and Linux, new review
directories and files restrict access to the owner. On Windows, use a
directory with private access permissions. Supply regular input files
directly. The reader rejects a symbolic link as the input file.

| Exit code | Meaning |
| --- | --- |
| 0 | Review completed. Certificate verification has its own status in the report. |
| 1 | With `--strict-contract`, at least one matched response differs or is incomplete, or there are no matches. |
| 2 | Input or output error. |

Strict mode still writes the requested reports. It only evaluates matched
responses. Check the number of observed operations before relying on a run.
The built-in demo intentionally returns 1 under strict mode.
