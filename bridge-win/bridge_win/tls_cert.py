"""Self-signed TLS certificate management for the local file bridge.

Generates and maintains an ECDSA P-256 self-signed X.509 v3 certificate used by
the local HTTPS listener, and builds the matching ``ssl.SSLContext``.

No network access is performed: certificates are created fully offline.
"""

from __future__ import annotations

import hashlib
import ipaddress
import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

__all__ = [
    "CertBundle",
    "build_server_ssl_context",
    "ensure_self_signed_cert",
]

_TLS_DIR_NAME = "tls"
_CERT_FILE_NAME = "server.crt"
_KEY_FILE_NAME = "server.key"

_COMMON_NAME = "DSH-File-Bridge-Local"
_LOOPBACK_IPV4 = "127.0.0.1"
_LOCAL_DNS_NAME = "localhost"

_VALIDITY_DAYS = 365
_RENEW_BEFORE_DAYS = 7
_CLOCK_SKEW = timedelta(minutes=5)


@dataclass
class CertBundle:
    """Paths and identity of the active self-signed certificate."""

    cert_path: Path
    key_path: Path
    fingerprint_sha256: str


def ensure_self_signed_cert(
    state_dir: Path,
    bind_ip: str | None = None,
    force_regen: bool = False,
) -> CertBundle:
    """Return a usable cert/key bundle, regenerating it when required.

    Regeneration happens when ``force_regen`` is set, the PEM files are missing
    or unreadable, the certificate expires within ``_RENEW_BEFORE_DAYS`` days,
    or ``bind_ip`` (valid IPv4) is absent from the certificate SAN entries.
    """
    state_dir = Path(state_dir)
    tls_dir = state_dir / _TLS_DIR_NAME
    cert_path = tls_dir / _CERT_FILE_NAME
    key_path = tls_dir / _KEY_FILE_NAME

    normalized_ip = _normalize_ipv4(bind_ip)

    if not force_regen:
        existing = _try_reuse_bundle(cert_path, key_path, normalized_ip)
        if existing is not None:
            return existing

    tls_dir.mkdir(parents=True, exist_ok=True)

    key, cert = _generate_self_signed(normalized_ip)

    _atomic_write_bytes(key_path, _private_key_pem(key))
    _atomic_write_bytes(cert_path, _certificate_pem(cert))

    return CertBundle(
        cert_path=cert_path,
        key_path=key_path,
        fingerprint_sha256=_certificate_fingerprint(cert),
    )


def build_server_ssl_context(bundle: CertBundle) -> ssl.SSLContext:
    """Create a TLS server context enforcing TLS 1.2+ for the given bundle."""
    if not isinstance(bundle, CertBundle):
        raise TypeError("bundle must be a CertBundle instance")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        certfile=str(bundle.cert_path),
        keyfile=str(bundle.key_path),
    )
    return context


# --------------------------------------------------------------------------- #
# Internal helpers
# --------------------------------------------------------------------------- #


def _normalize_ipv4(value: str | None) -> str | None:
    """Return a canonical IPv4 string, or ``None`` when invalid/not IPv4."""
    if value is None:
        return None
    candidate = value.strip()
    if not candidate:
        return None
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv4Address):
        return str(parsed)
    return None


def _try_reuse_bundle(
    cert_path: Path,
    key_path: Path,
    bind_ip: str | None,
) -> CertBundle | None:
    """Load and validate existing PEM files, or return ``None`` if unusable."""
    try:
        if not (cert_path.is_file() and key_path.is_file()):
            return None

        cert_bytes = cert_path.read_bytes()
        key_bytes = key_path.read_bytes()
        if not cert_bytes or not key_bytes:
            return None

        cert = x509.load_pem_x509_certificate(cert_bytes)
        serialization.load_pem_private_key(key_bytes, password=None)
    except Exception:
        return None

    if _is_expiring(cert):
        return None

    if bind_ip is not None and bind_ip not in _san_ip_values(cert):
        return None

    return CertBundle(
        cert_path=cert_path,
        key_path=key_path,
        fingerprint_sha256=_certificate_fingerprint(cert),
    )


def _is_expiring(cert: x509.Certificate) -> bool:
    """Return ``True`` when the cert expires within the renewal window."""
    try:
        not_after = _not_valid_after(cert)
    except Exception:
        return True
    return not_after <= datetime.now(timezone.utc) + timedelta(days=_RENEW_BEFORE_DAYS)


def _not_valid_after(cert: x509.Certificate) -> datetime:
    value = getattr(cert, "not_valid_after_utc", None)
    if value is not None:
        return value
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def _san_ip_values(cert: x509.Certificate) -> set[str]:
    """Collect the SAN IP addresses of ``cert`` as canonical strings."""
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return set()

    values: set[str] = set()
    for general_name in extension.value:
        if isinstance(general_name, x509.IPAddress):
            values.add(str(general_name.value))
    return values


def _generate_self_signed(
    bind_ip: str | None,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Build a fresh ECDSA P-256 self-signed certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)

    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, _COMMON_NAME)]
    )

    san_entries: list[x509.GeneralName] = [
        x509.IPAddress(ipaddress.ip_address(_LOOPBACK_IPV4))
    ]
    if bind_ip is not None and bind_ip != _LOOPBACK_IPV4:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(bind_ip)))
    san_entries.append(x509.DNSName(_LOCAL_DNS_NAME))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=_VALIDITY_DAYS))
        .add_extension(
            x509.SubjectAlternativeName(san_entries),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    )

    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    return key, cert


def _certificate_fingerprint(cert: x509.Certificate) -> str:
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest().lower()


def _private_key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _certificate_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` via a temporary sibling file."""
    if not data:
        raise ValueError(f"refusing to write empty payload to {path}")

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(path.name + ".tmp")
    try:
        tmp_path.write_bytes(data)
        tmp_path.replace(path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
