"""Verification services: text and PDF (plan.md §6)."""
import base64
import time as _time
import uuid

from django.utils import timezone

from django.conf import settings

from audit.models import VerificationLog
from core.errors import ApiError
from keys.services import resolve_any_key, resolve_trusted_key, normalize_serial
from .utils import (VerificationProcess, extract_all_pdf_signatures,
                    extract_serial_signed_text)


def _decode_b64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception:
        raise ApiError("invalid_base64", "signed_text is not valid base64.", 400)


def _key_bytes(key) -> bytes:
    try:
        return bytes(key.key_data)
    except Exception:
        raise ApiError("key_file_unreadable", "Could not read the stored public key.", 500)


def _resolve_key(serial: str):
    key = resolve_trusted_key(serial)
    if key is not None:
        return key
    old = resolve_any_key(serial)
    if old is not None and old.revoked_at:
        raise ApiError("public_key_revoked", "The public key for this signature is revoked.", 409)
    raise ApiError("public_key_not_found",
                   "No registered public key for this certificate.", 404)


def _meta():
    """Additive response metadata: a traceable id and the verification time."""
    return {
        "verification_id": "ver_" + uuid.uuid4().hex[:24],
        "verified_at": timezone.now().isoformat().replace("+00:00", "Z"),
    }


def _owner(key, minimal=False):
    """Signer block. `minimal=True` keeps only the user id (privacy mode)."""
    if minimal:
        return {"user_id": key.user_id}
    return {"user_id": key.user_id, "username": key.user.username,
            "email": key.user.email, "full_name": key.user.full_name}


def _log(kind, *, user, token, serial, results, valid, key, started, ip,
         verification_id=""):
    first = results[0] if results else {}
    VerificationLog.objects.create(
        user=user, token_id=getattr(token, "id", None),
        kind=kind, verification_id=verification_id,
        serial_number=serial, public_key=key, valid=valid,
        hash_ok=first.get("hash_ok", False), signature_ok=first.get("signature_ok", False),
        cert_ok=first.get("cert_ok", False), revoked=first.get("revoked", False),
        cert_expired=first.get("cert_expired", False),
        duration_ms=(_time.perf_counter() - started) * 1000, ip_address=ip,
    )


def verify_text(*, text: str, signed_text: str, user, token=None, ip=None,
                minimal_owner=False) -> dict:
    started = _time.perf_counter()
    text_bytes = (text or "").encode("utf-8")
    if len(text_bytes) > settings.VERIFY_TEXT_MAX_BYTES:
        raise ApiError("text_too_large", "The text payload is too large.", 400)

    signed_bytes = _decode_b64(signed_text)
    if len(signed_bytes) > settings.VERIFY_SIGNATURE_MAX_BYTES:
        raise ApiError("payload_too_large", "The signature payload is too large.", 400)

    serial, err = extract_serial_signed_text(signed_bytes)
    if err:
        raise ApiError("signature_parse_failed", f"Signature parse failed: {err}", 400)

    key = _resolve_key(serial)
    process = VerificationProcess(cert_bytes=[_key_bytes(key)], text=text_bytes,
                                 signed_text=signed_bytes)
    try:
        results, passed = process.verify_using_certificate()
    except Exception as exc:
        raise ApiError("verification_failed", f"Verification error: {exc}", 400)

    meta = _meta()
    _log("text", user=user, token=token, serial=normalize_serial(serial), results=results,
         valid=passed, key=key, started=started, ip=ip,
         verification_id=meta["verification_id"])

    return {
        "status": "success",
        "valid": bool(passed),
        "kind": "text",
        **meta,
        "signer": {"serial": normalize_serial(serial), "subject": key.subject},
        "owner": _owner(key, minimal_owner),
        "self": bool(key.user_id == getattr(user, "id", None) and passed),
        "results": results,
    }


def verify_pdf(*, pdf_bytes: bytes, user, token=None, ip=None, minimal_owner=False) -> dict:
    started = _time.perf_counter()
    if len(pdf_bytes) > settings.VERIFY_PDF_MAX_BYTES:
        raise ApiError("pdf_too_large", "The PDF is larger than the allowed limit.", 400)
    if not pdf_bytes.startswith(b"%PDF"):
        raise ApiError("not_a_pdf", "The uploaded file is not a PDF.", 400)

    signatures = extract_all_pdf_signatures(pdf_bytes)
    if len(signatures) > settings.VERIFY_PDF_MAX_SIGNATURES:
        raise ApiError("too_many_signatures", "The PDF carries too many signatures.", 400)

    resolved = []
    for serial, err in signatures:
        if err or not serial:
            raise ApiError("signature_parse_failed", f"Signature parse failed: {err or 'no serial'}", 400)
        key = _resolve_key(serial)
        resolved.append((normalize_serial(serial), key))

    meta = _meta()
    if not resolved:
        _log("pdf", user=user, token=token, serial="", results=[], valid=False, key=None,
             started=started, ip=ip, verification_id=meta["verification_id"])
        return {"status": "success", "valid": False, **meta, "kind": "pdf",
                "signatures": [], "signed_by_owner": False, "self": False}

    cert_bytes = [_key_bytes(k) for _, k in resolved]
    process = VerificationProcess(cert_bytes=cert_bytes, pdf_data=pdf_bytes)
    try:
        results, passed = process.verify_using_certificate()
    except Exception as exc:
        raise ApiError("verification_failed", f"Verification error: {exc}", 400)

    out = []
    for idx, entry in enumerate(results):
        serial, key = resolved[idx] if idx < len(resolved) else resolved[-1]
        out.append({**entry, "serial": serial, "owner": _owner(key, minimal_owner)})

    owners = {e["owner"]["user_id"] for e in out}
    valid = bool(passed) and len(out) > 0
    for serial, key in resolved:
        _log("pdf", user=user, token=token, serial=serial, results=results, valid=valid,
             key=key, started=started, ip=ip, verification_id=meta["verification_id"])

    return {
        "status": "success",
        "valid": valid,
        "kind": "pdf",
        **meta,
        "signatures": out,
        "signed_by_owner": len(owners) == 1,
        "self": bool(len(owners) == 1 and getattr(user, "id", None) in owners and valid),
    }
