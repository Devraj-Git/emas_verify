import hashlib
from datetime import datetime, timezone as dt_timezone

from cryptography.hazmat.primitives.serialization import pkcs7, Encoding
from cryptography.x509.oid import ExtensionOID

from core.exceptions import ApiError
from .models import PublicKey


def sha256_of(chunks) -> str:
    digest = hashlib.sha256()
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def normalize_serial(serial: str) -> str:
    """Uppercase hex, no leading zeros - the format used in the DB."""
    if not serial:
        return ""
    s = serial.strip().upper()
    if s.startswith("0X"):
        s = s[2:]
    return s.lstrip("0") or "0"


def parse_key_file(data: bytes):
    """Return (serial, subject, issuer, not_before, not_after) for a cert bundle."""
    certs = None
    try:
        certs = pkcs7.load_der_pkcs7_certificates(data)
    except Exception:
        try:
            certs = pkcs7.load_pem_pkcs7_certificates(data)
        except Exception:
            certs = None
    if not certs:
        raise ApiError("invalid_key_file", "The file is not a valid PKCS#7 certificate bundle.", 400)

    chosen = None
    for cert in certs:
        try:
            bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
            if not bc.ca:
                chosen = cert
                break
        except Exception:
            chosen = chosen or cert
    chosen = chosen or certs[0]

    return (
        normalize_serial(format(chosen.serial_number, "x")),
        chosen.subject.rfc4514_string(),
        chosen.issuer.rfc4514_string(),
        chosen.not_valid_before_utc,
        chosen.not_valid_after_utc,
    )


def resolve_trusted_key(serial: str):
    """Look up a trusted key by certificate serial (all users, all keys)."""
    return (PublicKey.objects.select_related("user")
            .filter(serial_number=normalize_serial(serial), revoked_at__isnull=True)
            .first())


def resolve_any_key(serial: str):
    return (PublicKey.objects.select_related("user")
            .filter(serial_number=normalize_serial(serial))
            .order_by("-uploaded_at").first())
