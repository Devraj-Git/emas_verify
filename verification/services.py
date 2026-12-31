"""Verification services: text and PDF (plan.md §6)."""
import base64
import time as _time
import uuid

from django.utils import timezone

from cryptography.x509 import load_der_x509_certificate
from django.conf import settings

from audit.models import VerificationLog
from core.errors import ApiError
from keys.services import resolve_any_key, resolve_trusted_key, normalize_serial
from .utils import (VerificationProcess, extract_all_pdf_signatures,
                    extract_pdf_signature_certs, extract_pdf_signature_serials,
                    extract_serial_signed_text, signer_cert_der, trust_anchor_pems,
                    trust_intermediate_pems)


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


def _find_key(serial: str):
    """Return (key, error) - exactly one of them is set."""
    key = resolve_trusted_key(serial)
    if key is not None:
        return key, None
    old = resolve_any_key(serial)
    if old is not None and old.revoked_at:
        return None, ("public_key_revoked",
                      "The public key for this signature is revoked.", 409)
    return None, ("public_key_not_found",
                  "No registered public key for this certificate.", 404)


def _resolve_key(serial: str):
    key, error = _find_key(serial)
    if key is not None:
        return key
    raise ApiError(*error)


def _trust_anchors():
    """(roots, issuing CAs) for unregistered certificates; 500 when none exist."""
    roots = trust_anchor_pems()
    if not roots:
        raise ApiError("trust_roots_not_configured",
                       "No trust roots are configured for unregistered verification.", 500)
    return roots, trust_intermediate_pems()


def _subject_of(der: bytes) -> str:
    try:
        return load_der_x509_certificate(der).subject.rfc4514_string()
    except Exception:  # noqa: BLE001 - identity is best effort here
        return ""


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
                minimal_owner=False, serial=None) -> dict:
    started = _time.perf_counter()
    text_bytes = (text or "").encode("utf-8")
    if len(text_bytes) > settings.VERIFY_TEXT_MAX_BYTES:
        raise ApiError("text_too_large", "The text payload is too large.", 400)

    signed_bytes = _decode_b64(signed_text)
    if len(signed_bytes) > settings.VERIFY_SIGNATURE_MAX_BYTES:
        raise ApiError("payload_too_large", "The signature payload is too large.", 400)

    payload_serial, err = extract_serial_signed_text(signed_bytes)
    supplied = normalize_serial(serial or "")
    if payload_serial:
        # A CMS/PKCS#7 signature names the certificate that signed it.
        if supplied and supplied != normalize_serial(payload_serial):
            raise ApiError("serial_mismatch",
                           "`serial` does not match the certificate inside the signature.", 400)
        resolved_serial = payload_serial
        signature_format = "cms"
    else:
        # A raw signature (SHA256withRSA, no CMS wrapper) carries no certificate,
        # so the caller names the serial of the certificate that signed the text.
        if not supplied:
            raise ApiError(
                "signature_parse_failed",
                f"Signature parse failed: {err}. A raw signature needs `serial` "
                "(the certificate serial that signed the text).", 400)
        resolved_serial = supplied
        signature_format = "raw"

    key, key_error = _find_key(resolved_serial)
    subject = None
    if key is None:
        if key_error[0] != "public_key_not_found":
            # A key that exists but is revoked stays an error.
            raise ApiError(*key_error)
        # No p7b registered here: fall back to the certificate carried in the
        # signature. It passes only when its chain reaches a built-in trust root.
        embedded = signer_cert_der(signed_bytes)
        if not embedded:
            raise ApiError("certificate_not_found",
                           "No registered key and the signature carries no certificate.", 400)
        subject = _subject_of(embedded)
        roots, intermediates = _trust_anchors()
        process = VerificationProcess(cert_bytes=[embedded], text=text_bytes,
                                     signed_text=signed_bytes,
                                     trust_anchors=roots,
                                     trust_intermediates=intermediates,
                                     untrusted_indexes=[0])
    else:
        subject = key.subject
        process = VerificationProcess(cert_bytes=[_key_bytes(key)], text=text_bytes,
                                     signed_text=signed_bytes)
    try:
        results, passed = process.verify_using_certificate()
    except Exception as exc:
        raise ApiError("verification_failed", f"Verification error: {exc}", 400)

    meta = _meta()
    _log("text", user=user, token=token, serial=normalize_serial(resolved_serial),
         results=results, valid=passed, key=key, started=started, ip=ip,
         verification_id=meta["verification_id"])

    return {
        "status": "success",
        "valid": bool(passed),
        "kind": "text",
        **meta,
        "signature_format": signature_format,
        "registered": key is not None,
        "signer": {"serial": normalize_serial(resolved_serial), "subject": subject},
        "owner": _owner(key, minimal_owner) if key is not None else None,
        "self": bool(key is not None and key.user_id == getattr(user, "id", None) and passed),
        "results": results,
    }


def verify_pdf(*, pdf_bytes: bytes, user, token=None, ip=None, minimal_owner=False) -> dict:
    started = _time.perf_counter()
    if len(pdf_bytes) > settings.VERIFY_PDF_MAX_BYTES:
        raise ApiError("pdf_too_large", "The PDF is larger than the allowed limit.", 400)
    if not pdf_bytes.startswith(b"%PDF"):
        raise ApiError("not_a_pdf", "The uploaded file is not a PDF.", 400)

    # Serials are read in /ByteRange order - the order the verifier walks the PDF
    # in - so every result can be paired with the signature that produced it.
    signatures = extract_pdf_signature_serials(pdf_bytes)
    if not signatures:
        signatures = extract_all_pdf_signatures(pdf_bytes)
    if len(signatures) > settings.VERIFY_PDF_MAX_SIGNATURES:
        raise ApiError("too_many_signatures", "The PDF carries too many signatures.", 400)

    embedded_certs = extract_pdf_signature_certs(pdf_bytes)
    entries = []  # one per signature, in /ByteRange order
    for idx, (serial, err) in enumerate(signatures):
        if err or not serial:
            raise ApiError("signature_parse_failed", f"Signature parse failed: {err or 'no serial'}", 400)
        norm = normalize_serial(serial)
        key, key_error = _find_key(serial)
        if key is not None:
            entries.append({"serial": norm, "key": key, "error": None,
                            "cert": None})
            continue
        embedded = embedded_certs[idx] if idx < len(embedded_certs) else None
        if key_error[0] == "public_key_not_found" and embedded:
            # Not registered here: fall back to the certificate in the signature,
            # which passes only when its chain reaches a built-in trust root.
            entries.append({"serial": norm, "key": None, "error": None,
                            "cert": embedded})
            continue
        entries.append({"serial": norm, "key": None, "cert": None,
                        "error": key_error[0], "message": key_error[1],
                        "status": key_error[2]})

    meta = _meta()
    resolved = [e for e in entries if e["key"] is not None or e["cert"] is not None]
    if entries and not resolved:
        first = entries[0]
        raise ApiError(first["error"], first["message"], first["status"])
    if not entries:
        _log("pdf", user=user, token=token, serial="", results=[], valid=False, key=None,
             started=started, ip=ip, verification_id=meta["verification_id"])
        return {"status": "success", "valid": False, **meta, "kind": "pdf",
                "signatures": [], "signed_by_owner": False, "self": False}

    cert_bytes = [_key_bytes(e["key"]) if e["key"] is not None else bytes(e["cert"])
                  for e in resolved]
    # Registered keys stay trusted; an unregistered signature must chain to a root.
    untrusted = [idx for idx, e in enumerate(resolved) if e["key"] is None]
    anchors, intermediates = _trust_anchors() if untrusted else ([], [])
    process = VerificationProcess(cert_bytes=cert_bytes, pdf_data=pdf_bytes,
                                  trust_anchors=anchors, trust_intermediates=intermediates,
                                  untrusted_indexes=untrusted)
    try:
        results, passed = process.verify_using_certificate()
    except Exception as exc:
        raise ApiError("verification_failed", f"Verification error: {exc}", 400)

    out = []
    for idx, entry in enumerate(results):
        src = entries[idx] if idx < len(entries) else entries[-1]
        if src["key"] is not None:
            out.append({**entry, "serial": src["serial"], "registered": True,
                        "owner": _owner(src["key"], minimal_owner),
                        "verifiable": True, "error_code": None})
        elif src["cert"] is not None:
            # Verified from the certificate in the signature against a root: no owner.
            out.append({**entry, "serial": src["serial"], "registered": False,
                        "owner": None, "verifiable": True, "error_code": None})
        else:
            # The signature is checked, but its key is not registered here, so it
            # cannot be attributed to an owner: report it instead of failing all.
            out.append({**entry, "serial": src["serial"], "registered": False,
                        "owner": None, "verifiable": False, "error_code": src["error"]})

    verifiable = [e for e in out if e["verifiable"]]
    all_known = len(out) > 0 and len(verifiable) == len(out)
    owners = {e["owner"]["user_id"] for e in verifiable if e["owner"]}
    all_owned = all_known and bool(verifiable) and all(e["owner"] for e in verifiable)
    valid = bool(passed) and all_known
    for e in resolved:
        _log("pdf", user=user, token=token, serial=e["serial"], results=results, valid=valid,
             key=e["key"], started=started, ip=ip, verification_id=meta["verification_id"])

    return {
        "status": "success",
        "valid": valid,
        "kind": "pdf",
        **meta,
        "signatures": out,
        "signed_by_owner": all_owned and len(owners) == 1,
        "self": bool(all_owned and len(owners) == 1
                     and getattr(user, "id", None) in owners and valid),
    }
