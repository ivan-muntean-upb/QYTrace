"""Presentation and explicit local export of the allow-listed review result."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from html import escape
from pathlib import Path
from typing import Any

from .files import InputError

Row = tuple[str, str]
Section = tuple[str, list[Row]]

_ALGORITHMS = {
    "1.2.840.10045.2.1": "EC",
    "1.2.840.113549.1.1.1": "RSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
    "1.2.840.113549.1.1.11": "RSA with SHA-256",
    "1.2.840.113549.1.1.12": "RSA with SHA-384",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.3.6.1.5.5.7.3.1": "Server authentication",
    "1.3.6.1.5.5.7.3.2": "Client authentication",
}


def _show(value: object) -> str:
    if value is None:
        return "Unknown"
    if isinstance(value, dict):
        return "   ·   ".join(f"{k}: {v}" for k, v in sorted(value.items())) or "None recorded"
    if isinstance(value, list):
        return ", ".join(_ALGORITHMS.get(str(v), str(v)) for v in value) or "Not specified"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


def _path(chain: list[dict[str, Any]]) -> list[Row]:
    return [
        (
            f"Certificate {i}",
            f"{item.get('subject_cn') or item['sha256'][:16]}  ·  "
            f"{item['validity'].replace('_', ' ')}  ·  ends {item['valid_until'][:10]}",
        )
        for i, item in enumerate(chain, 1)
    ]


_MARKER_FINDINGS = {
    "received": "{0} received {1}'s data",
    "answered": "{0} asked for {1}'s data and got a success",
    "refused": "{0} asked for {1}'s data, no success",
}


def _access_sections(access: dict[str, Any]) -> Iterator[Section]:
    rows: list[Row] = []
    for name, other in (("a", "B"), ("b", "A")):
        account = access["accounts"][name]
        rows.append(
            (
                f"Account {name.upper()}",
                f"{account['requests']} request(s), {account['endpoints']} endpoint(s)",
            )
        )
        rows.append(
            (
                f"{other}'s markers in {name.upper()}'s session",
                f"{account['received']} received; {account['answered'] + account['refused']} "
                f"requested, {account['answered']} of them with success"
                if account["searched"]
                else f"Not checked (no --markers-{other.lower()})",
            )
        )
    rows.append(("Shared endpoints", str(access["shared_endpoints"])))
    rows.append(("Objects both accounts got", str(access["shared_object_count"])))
    yield "Cross-account access (IDOR)", rows
    if shared := access["shared_objects"]:
        yield (
            f"Objects both accounts got · {len(shared)} of {access['shared_object_endpoints']} "
            "endpoint(s) · verify each",
            [
                (
                    f"Entry {row['example_entry_a']} of A, {row['example_entry_b']} of B",
                    f"{row['endpoint']} · {row['objects']} object(s)",
                )
                for row in shared
            ],
        )
    if found := access["marker_findings"]:
        yield (
            f"Markers of the other account · {len(found)} of {access['marker_finding_count']}",
            [_marker_row(row) for row in found],
        )


def _marker_row(row: dict[str, Any]) -> Row:
    mine, theirs = ("A", "B") if row["session"] == "a" else ("B", "A")
    numbers = ", ".join(f"#{n}" for n in row["markers"][:8])
    more = f" and {len(row['markers']) - 8} more" if len(row["markers"]) > 8 else ""
    return (
        f"{row['severity'].upper()} · entry {row['entry']} of {mine}",
        f"{_MARKER_FINDINGS[row['kind']].format(mine, theirs)} · {row['endpoint']} · "
        f"HTTP {row['status']} · {theirs}'s marker {numbers}{more}",
    )


def sections(report: dict[str, Any]) -> Iterator[Section]:
    if cert := report.get("certificate"):
        rows: list[Row] = [
            ("Verification time", report["verification_time"]),
            ("Date check", cert["validity"].replace("_", " ")),
            ("Name & trust", cert["trust"].replace("_", " ")),
            ("Trust source", cert["trust_source"] or "Not selected"),
        ]
        if "subject_cn" in cert:
            rows.extend([("Subject CN", cert["subject_cn"]), ("Issuer CN", cert["issuer_cn"])])
        key, sig = cert["key_algorithm"], cert["signature_algorithm"]
        param = cert["key_curve"] or (f"{cert['key_bits']} bits" if cert["key_bits"] else "")
        rows.extend(
            [
                ("Valid from", cert["valid_from"]),
                ("Valid until", cert["valid_until"]),
                ("Full days left", str(cert["days_left"])),
                ("X.509 version", cert["certificate_version"]),
                ("Serial (hex)", cert["serial_hex"]),
                ("Public key", f"{_ALGORITHMS.get(key, key)} {param}".strip()),
                ("Signature", _ALGORITHMS.get(sig, sig)),
                ("DNS entries", str(cert["dns_name_count"])),
                ("Wildcard present", _show(cert["has_wildcard"])),
                ("Key usage", _show(cert["key_usage"])),
                ("Extended usage", _show(cert["extended_usage"])),
                ("Certificate SHA-256", cert["sha256"]),
                ("Public key SHA-256", cert["key_sha256"]),
            ]
        )
        yield "TLS certificate", rows
        if cert["verified_path"]:
            yield "Verified path · leaf to root", _path(cert["verified_path"])
        elif cert["supplied_chain"]:
            yield "Supplied intermediates · unverified", _path(cert["supplied_chain"])
    if contract := report.get("contract"):
        yield (
            "API response contract",
            [
                (
                    "Operations observed",
                    f"{contract['observed_operations']} of {contract['declared_operations']}",
                ),
                ("Matched entries", str(contract["matched_entries"])),
                ("Consistent", str(contract["consistent"])),
                ("Mismatches", str(contract["mismatches"])),
                ("Incomplete", str(contract["incomplete"])),
                ("Skipped", str(contract["skipped"])),
                (
                    "Reason counts",
                    _show({k.replace("_", " "): v for k, v in contract["reasons"].items()}),
                ),
            ],
        )
        if contract["examples"]:
            yield (
                "Review these HAR entries · first 20",
                [
                    (
                        f"Entry {row['entry']}"
                        + (f" · HTTP {row['status']}" if row["status"] else ""),
                        f"{row['outcome'].capitalize()} — {row['reason'].replace('_', ' ')}",
                    )
                    for row in contract["examples"]
                ],
            )
    if t := report.get("traffic"):
        yield (
            "API & HTTP traffic",
            [
                ("Requests", str(t["requests"])),
                ("HTTP status counts", _show(t["http_status"])),
                ("No HTTP status (0)", str(t["no_http_status"])),
                ("HTTP errors (4xx or 5xx)", str(t["http_errors"])),
                ("Redirect responses", str(t["redirects"])),
                ("Transport schemes", _show(t["schemes"])),
                ("HTTP versions", _show(t["http_versions"])),
                ("Recorded TLS versions", _show(t["tls_observations"])),
                ("XHR / fetch", _show(t["xhr_fetch_requests"])),
                ("Known XHR / fetch statuses", _show(t["known_xhr_fetch_status"])),
                ("Total known body bytes", _show(t["known_response_body_bytes"])),
                ("Bodies with size data", str(t["measured_bodies"])),
                ("Timed requests", str(t["timed_requests"])),
                ("Mean time (ms)", _show(t["mean_ms"])),
                ("P95 time (ms)", _show(t["p95_ms"])),
            ],
        )
        p = report["policies"]
        yield (
            "Configuration · observations",
            [
                ("Header lists recorded", str(p["responses_with_header_list"])),
                ("Responses per header", _show(p["observed"])),
                ("Set-Cookie fields", str(p["set_cookie_fields"])),
                (
                    "Cookie attribute counts",
                    _show(p["cookie_attributes"]) if p["set_cookie_fields"] else "Unknown",
                ),
            ],
        )
        b = report["browser"]
        yield (
            "Browser session",
            [
                ("Resource counts", _show(b["resources"])),
                ("Reported events", _show(b.get("events"))),
                ("Reported permissions", _show(b.get("permissions"))),
            ],
        )
    if access := report.get("access"):
        yield from _access_sections(access)
    if report.get("comparison"):
        yield "Compared with previous review", list(report["comparison"].items())


def summary(report: dict[str, Any]) -> list[Row]:
    items: list[Row] = []
    if cert := report.get("certificate"):
        items.extend(
            [
                ("Name & trust", cert["trust"].replace("_", " ")),
                ("Certificate dates", cert["validity"].replace("_", " ")),
            ]
        )
    if t := report.get("traffic"):
        items.extend([("Requests", str(t["requests"])), ("HTTP errors", str(t["http_errors"]))])
    if contract := report.get("contract"):
        items.append(("Contract mismatches", str(contract["mismatches"])))
    if access := report.get("access"):
        items.append(("Objects both accounts got", str(access["shared_object_count"])))
        received = [account["received"] for account in access["accounts"].values()]
        if any(count is not None for count in received):
            items.append(("Other account's data", str(sum(count or 0 for count in received))))
    return items


def html_report(report: dict[str, Any]) -> str:
    """Static HTML with no executable content or external resources."""
    banner = "Synthetic demo" if report["demo"] else "Local files"
    cards = "".join(
        f"<div>{escape(k)}<strong>{escape(v)}</strong></div>" for k, v in summary(report)
    )
    notes = "".join(f"<li>{escape(note)}</li>" for note in report["notes"])
    panels = []
    for title, rows in sections(report):
        body = "".join(
            f"<tr><th scope='row'>{escape(k)}</th><td>{escape(v)}</td></tr>" for k, v in rows
        )
        panels.append(f"<section><h2>{escape(title)}</h2><table>{body}</table></section>")
    details = "".join(panels)
    context = f"<aside><h2>Reading the evidence</h2><ul>{notes}</ul></aside>" if notes else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>QYTrace · Offline review</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f2f5f7;color:#152737;font:16px/1.5 system-ui,sans-serif}}
main{{margin:0 auto;max-width:980px;padding:4vw 3vw}}
header{{background:#102939;color:white;border-radius:16px;padding:clamp(20px,4vw,40px)}}
small{{color:#8fedd4;font:bold 13px monospace;letter-spacing:1px;text-transform:uppercase}}
h1{{line-height:1.15;font-size:clamp(26px,4vw,42px);margin:14px 0 22px}}
article{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:16px;color:#c5d5e0;font-size:14px}}
strong{{display:block;color:white;font-size:22px}}section,aside{{background:white;padding:22px 26px;border-radius:14px;margin:18px 0}}
aside{{background:#e2f4ee}}h2{{font-size:20px;margin:0 0 10px}}ul{{margin-bottom:0;padding-left:22px}}
table{{width:100%;border-collapse:collapse;table-layout:fixed}}th,td{{padding:9px 0;border-top:1px solid #e7edf1;text-align:left;overflow-wrap:anywhere;vertical-align:top}}
th{{width:34%;padding-right:10px;font-weight:500;color:#415969}}td{{font:14px/1.6 ui-monospace,monospace}}
footer{{font-size:14px;color:#42596b}}@media print{{tr,aside,header{{break-inside:avoid}}body{{background:white}}header{{print-color-adjust:exact}}}}
</style></head>
<body><main><header><small>QYTrace &nbsp; / &nbsp; {banner}</small>
<h1>Offline session review</h1><article>{cards}</article></header>{context}{details}
<footer>No requests replayed. A local path check does not establish browser trust or revocation status.</footer>
</main></body></html>"""


def save(report: dict[str, Any], folder: Path) -> None:
    """Exclusive private directory, no clobbering of previous sessions or input files."""
    if str(folder).startswith(("\\\\", "//")):
        raise InputError("Select a local output directory.")
    outputs = {
        "review.json": json.dumps(report, indent=2, allow_nan=False) + "\n",
        "review.html": html_report(report),
    }
    try:
        folder.mkdir(mode=0o700)
    except FileExistsError:
        raise InputError(
            "Output directory exists. Choose a new name to preserve older reviews."
        ) from None
    except OSError:
        raise InputError(
            "Cannot create output directory. Choose an existing parent directory."
        ) from None
    created: list[Path] = []
    try:
        for name, body in outputs.items():
            path = folder / name
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            created.append(path)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(body)
    except OSError:
        for path in created:
            path.unlink(missing_ok=True)
        folder.rmdir()
        raise InputError("Cannot write the review files.") from None
