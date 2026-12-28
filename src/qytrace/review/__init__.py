"""Offline session review. No target, scanner, plugins, shell or network."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .access import compare_access, read_markers
from .browser import review_har
from .certificates import inspect_certificate
from .contract import check_contract
from .contract_data import read_contract
from .files import InputError, instant, read_file, read_object

__all__ = ["InputError", "review"]

SCHEMA = "qytrace.local-review/1"
DEMO_DIR = Path(__file__).parent / "demo"
DEMO_TIME = "2026-12-01T10:00:00Z"


def _changes(current: dict[str, Any], previous: dict[str, Any]) -> dict[str, str]:
    # Only export a closed set of field labels and states. Never reproduce values
    # from an arbitrary previous file, even if it claims to be one of our reports.
    if previous.get("schema") != SCHEMA or type(previous.get("demo")) is not bool:
        raise InputError("Expected a QYTrace local review JSON file.")
    if current["demo"] != previous["demo"]:
        raise InputError("A demo cannot be a baseline for real data.")
    results: dict[str, str] = {}
    groups = {
        "certificate": {
            "sha256": "Certificate",
            "key_sha256": "Public key",
            "validity": "Validity",
            "trust": "Verification result",
            "trust_source": "Root source",
            "valid_until": "Expiration",
            "issuer_cn": "Issuer CN",
        },
        "traffic": {
            "tls_observations": "Recorded TLS counts",
            "requests": "Request count",
            "http_status": "HTTP status counts",
        },
        "contract": {
            "observed_operations": "Recorded API operations",
            "matched_entries": "API responses compared",
            "mismatches": "API mismatch count",
            "incomplete": "Incomplete API checks",
            "reasons": "API outcome counts",
        },
        "policies": {"observed": "Policy header counts"},
        "browser": {"events": "Event counts", "permissions": "Reported permissions"},
    }
    for section, fields in groups.items():
        before, after = previous.get(section), current.get(section)
        if not isinstance(before, dict) or not isinstance(after, dict):
            continue
        for key, label in fields.items():
            old, new = before.get(key), after.get(key)
            if old is not None and new is not None:
                if isinstance(new, dict) and (not new or not old):
                    continue
                results[label] = "unchanged" if old == new else "changed"
    if not results:
        raise InputError("The reviews have no comparable recorded fields.")
    return results


def review(
    *,
    cert: Path | None = None,
    name: str | None = None,
    roots: Path | None = None,
    at: str | None = None,
    show_names: bool = False,
    har: Path | None = None,
    events: Path | None = None,
    openapi: Path | None = None,
    access: Path | None = None,
    markers_a: Path | None = None,
    markers_b: Path | None = None,
    compare: Path | None = None,
    demo: bool = False,
) -> dict[str, Any]:
    """Summarize the supplied local data. Reading a certificate does not authenticate a HAR."""
    if demo:
        if any(v is not None for v in (cert, name, roots, at, har, events, openapi, access, markers_a, markers_b)):
            raise InputError("Use --demo on its own, without real input files or names.")
        cert, roots = DEMO_DIR / "chain.crt", DEMO_DIR / "root.crt"
        name, at = "demo.example", DEMO_TIME
        openapi = DEMO_DIR / "openapi.json"
        har, events = DEMO_DIR / "visit.har", DEMO_DIR / "events.json"
    if access is not None and har is None:
        raise InputError("--access compares a second account against --har; supply --har too.")
    if markers_a is not None and har is None:
        raise InputError("--markers-a lists account A's own identifiers; it needs --har.")
    if markers_b is not None and access is None:
        raise InputError("--markers-b lists account B's own identifiers; it needs --access.")
    if cert is None and har is None:
        raise InputError("Choose --cert, --har, both, or --demo.")
    if cert is None and (name is not None or roots is not None or at is not None or show_names):
        raise InputError("--name, --roots, --at and --show-names require --cert.")
    if openapi is not None and har is None:
        raise InputError("--openapi requires a local --har recording.")
    if events is not None and har is None:
        raise InputError("--events requires the corresponding --har.")
    if name is not None and not name:
        raise InputError("A verification name cannot be empty.")
    report: dict[str, Any] = {"schema": SCHEMA, "demo": demo, "notes": []}
    if cert is not None:
        when = instant(at)
        cert_data = inspect_certificate(
            read_file(cert, 1024**2, "certificate"), when, name=name, roots=roots, names=show_names
        )
        report.update(certificate=cert_data, verification_time=when.isoformat())
        if cert_data["trust"] == "not_checked":
            report["notes"].append(
                "Identity and trust unchecked. Supply the expected name for local verification."
            )
        elif cert_data["trust"] == "not_verified":
            report["notes"].append(
                "Could not verify the supplied path and name. Check the date, expected name, intermediates and selected roots."
            )
        if cert_data["validity"] == "in_window" and cert_data["days_left"] < 30:
            report["notes"].append("The supplied certificate expires in less than 30 days.")
    if har is not None:
        recording = read_object(har, "HAR", 16)
        browser = review_har(
            recording,
            read_object(events, "events") if events is not None else None,
        )
        report["notes"].extend(browser.pop("notes"))
        report.update(browser)
        if access is not None:
            report["access"] = compare_access(
                recording,
                read_object(access, "account B HAR", 16),
                markers_a=read_markers(read_object(markers_a, "account A markers"), "account A") if markers_a else None,
                markers_b=read_markers(read_object(markers_b, "account B markers"), "account B") if markers_b else None,
            )
            report["notes"].append(
                "Cross-account check compares two recordings only. It cannot prove access control is "
                "broken: a shared object may be public. Confirm each finding by hand."
            )
            if not report["access"]["markers_supplied"]:
                report["notes"].append(
                    "Without --markers-a / --markers-b only shared object ids are compared. Give each "
                    "account's own identifiers to catch one account receiving the other's data."
                )
            elif report["access"]["leaked_to_other_account"]:
                report["notes"].append(
                    "One account's session received the other account's marker in a response. "
                    "This is the strongest sign of cross-account data exposure — check those entries first."
                )
        if openapi is not None:
            contract = check_contract(read_contract(openapi), recording["log"]["entries"])
            report["contract"] = contract
            if contract["inferred_origin"]:
                report["notes"].append(
                    "Used the single recorded HTTP origin for relative server paths."
                )
            if not contract["matched_entries"]:
                report["notes"].append(
                    "No entries matched a documented operation. Check the server base and recording."
                )
            if contract["mismatches"]:
                report["notes"].append(
                    "A recorded response differs from the contract. Check the API version and documentation."
                )
            if contract["incomplete"]:
                report["notes"].append(
                    "Some contract checks lack recorded data or use unsupported rules."
                )
            if contract["skipped"]:
                report["notes"].append("Unmatched entries are excluded from contract checks.")
    if har is not None and cert is not None:
        report["notes"].append(
            "Certificate and HAR are independent inputs. Their common origin is not verified."
        )
    if compare is not None:
        report["comparison"] = _changes(report, read_object(compare, "previous review"))
        report["notes"].append(
            "Comparison describes the selected files only. Check that the names, dates, roots and sessions are comparable."
        )
    return report
