"""Inspect a user-supplied certificate. No network, discovery or implicit trust."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
import warnings
from datetime import datetime
from pathlib import Path
from typing import Any

import certifi
import idna
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from .files import InputError, read_file


def _load(data: bytes, *, anchors: bool = False) -> list[x509.Certificate]:
    # Accept only certificate blocks. Do not silently accept a private key alongside them.
    stripped = data.lstrip()
    if stripped.startswith(b"\x30"):
        return [x509.load_der_x509_certificate(data)]
    if not stripped.startswith(b"-----BEGIN CERTIFICATE-----"):
        raise InputError("Expected a DER certificate or a PEM certificate bundle.")
    if data.count(b"-----BEGIN ") != data.count(b"-----BEGIN CERTIFICATE-----"):
        raise InputError("Only public certificates belong in the PEM bundle.")
    if data.count(b"-----BEGIN ") > (1000 if anchors else 16):
        raise InputError("Too many certificates in this file.")
    return x509.load_pem_x509_certificates(data)


def _identity(host: str) -> x509.IPAddress | x509.DNSName:
    try:
        if "%" not in host:
            return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        dns = idna.encode(host.removesuffix("."), uts46=True, std3_rules=True).decode("ascii")
        if not re.fullmatch(r"[0-9.]+", dns):
            return x509.DNSName(dns)
    except idna.IDNAError:
        pass
    raise InputError("Give a DNS name or IP without a scheme, port or path.")


def _label(name: x509.Name) -> str:
    fields = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if not fields:
        return "Unavailable"
    raw = str(fields[0].value)
    # Terminal escape sequences and bidirectional overrides have no place in a report.
    return "".join(ch for ch in raw if ch.isprintable() and unicodedata.category(ch) != "Cf")[:160]


def _fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _usage(cert: x509.Certificate) -> list[str]:
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return []
    labels = [
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
    ]
    if ku.key_agreement:
        labels += ["encipher_only", "decipher_only"]
    return [label for label in labels if getattr(ku, label)]


def _describe(cert: x509.Certificate, at: datetime, names: bool) -> dict[str, Any]:
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    state = "not_yet_valid" if at < start else "expired" if at > end else "in_window"
    summary: dict[str, Any] = {
        "sha256": _fingerprint(cert),
        "valid_from": start.isoformat(),
        "valid_until": end.isoformat(),
        "validity": state,
        "days_left": max(0, (end - at).days),
    }
    if names:
        summary.update(subject_cn=_label(cert.subject), issuer_cn=_label(cert.issuer))
    return summary


def _inspect(
    data: bytes, at: datetime, name: str | None, roots: Path | None, names: bool
) -> dict[str, Any]:
    if roots is not None and not name:
        raise InputError("Use --name with --roots to verify the server identity.")
    leaf, *rest = _load(data)
    pub = leaf.public_key()
    spki = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    hash_ctx = hashes.Hash(hashes.SHA256())
    hash_ctx.update(spki)
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = []
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        purposes = [o.dotted_string for o in eku]
    except x509.ExtensionNotFound:
        purposes = []
    result = {
        **_describe(leaf, at, names),
        "certificate_version": leaf.version.name,
        "serial_hex": format(leaf.serial_number, "x"),
        "key_algorithm": leaf.public_key_algorithm_oid.dotted_string,
        "key_bits": getattr(pub, "key_size", None),
        "key_curve": getattr(getattr(pub, "curve", None), "name", None),
        "key_sha256": hash_ctx.finalize().hex(),
        "signature_algorithm": leaf.signature_algorithm_oid.dotted_string,
        "dns_name_count": len(dns_names),
        "has_wildcard": any(n.startswith("*.") for n in dns_names),
        "key_usage": _usage(leaf),
        "extended_usage": purposes,
        "supplied_chain": [_describe(c, at, names) for c in rest],
        "trust": "not_checked",
        "trust_source": None,
        "verified_path": [],
    }
    if name:
        subject = _identity(name)
        if roots is None:
            # certifi includes comments, which are not part of the certificate blocks.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", CryptographyDeprecationWarning)
                anchors = x509.load_pem_x509_certificates(Path(certifi.where()).read_bytes())
            result["trust_source"] = f"certifi {certifi.__version__}"
        else:
            anchors = _load(read_file(roots, 2 * 1024**2, "root bundle"), anchors=True)
            result["trust_source"] = "explicit root bundle"
        verifier = PolicyBuilder().store(Store(anchors)).time(at).build_server_verifier(subject)
        try:
            chain = verifier.verify(leaf, rest)
        except VerificationError:
            result["trust"] = "not_verified"
        else:
            result["trust"] = "verified"
            result["verified_path"] = [_describe(c, at, names) for c in chain]
    return result


def inspect_certificate(
    data: bytes,
    at: datetime,
    *,
    name: str | None = None,
    roots: Path | None = None,
    names: bool = False,
) -> dict[str, Any]:
    """The first certificate is the leaf. The rest are always untrusted intermediates."""
    try:
        return _inspect(data, at, name, roots, names)
    except InputError:
        raise
    except (
        ValueError,
        TypeError,
        OSError,
        OverflowError,
        UnsupportedAlgorithm,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
    ):
        raise InputError("Cannot parse the supplied certificate or trust bundle.") from None
