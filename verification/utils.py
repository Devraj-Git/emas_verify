"""Signature verification helpers (ported from emas_authentication)."""
import os
from functools import lru_cache
from io import BytesIO

import PyPDF2
from asn1crypto import cms, core
from cryptography import x509 as crypto_x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificate
from cryptography.x509.oid import ExtensionOID
from django.utils import timezone

from django.conf import settings
from ._devraj.pdf import verify as verify_pdf_signature
from ._devraj.plain import verify as verify_plain
from .crl import is_cert_revoked
from .trust_store import intermediate_pems, root_pems


def preprocess_pdf_data(pdf_data: bytes) -> bytes:
    """Repair non-hex /ByteRange padding before verification (ported)."""
    n = pdf_data.find(b"/ByteRange")
    while n != -1:
        start = pdf_data.find(b"[", n)
        stop = pdf_data.find(b"]", start)
        if n == -1 or start == -1 or stop == -1:
            break
        br = [int(i, 10) for i in pdf_data[start + 1:stop].split()]
        contents = pdf_data[br[0] + br[1] + 1: br[2] - 1]
        try:
            decoded_hex = contents.decode("utf8")
            sanitized_hex = "".join(filter(lambda x: x in "0123456789abcdefABCDEF", decoded_hex))
            bytes.fromhex(sanitized_hex)
        except ValueError:
            pdf_data = (pdf_data[: br[0] + br[1] + 1]
                        + b"00" * (br[2] - br[0] - br[1] - 1)
                        + pdf_data[br[2] - 1:])
        n = pdf_data.find(b"/ByteRange", br[2] + br[3])
    return pdf_data


def _trust_root_paths():
    """Every configured trust-root file: explicit files plus a directory scan."""
    paths = []
    listed = getattr(settings, "VERIFY_TRUST_ROOT_FILES", None) or []
    if isinstance(listed, str):
        listed = [listed]
    paths.extend([p for p in listed if p])
    directory = getattr(settings, "VERIFY_TRUST_ROOT_DIR", "") or ""
    if directory and os.path.isdir(directory):
        for name in sorted(os.listdir(directory)):
            if name.lower().endswith((".pem", ".crt", ".cer")):
                paths.append(os.path.join(directory, name))
    return tuple(paths)


@lru_cache(maxsize=8)
def _load_trust_anchors(paths):
    pems = []
    for path in paths:
        try:
            with open(path, "rb") as handle:
                blob = handle.read()
        except OSError:
            continue
        try:
            if blob.lstrip().startswith(b"-----BEGIN"):
                try:
                    certs = crypto_x509.load_pem_x509_certificates(blob)
                except Exception:  # noqa: BLE001 - single-cert PEMs on older builds
                    certs = [load_pem_x509_certificate(blob, default_backend())]
            else:
                certs = [load_der_x509_certificate(blob, default_backend())]
        except Exception:  # noqa: BLE001 - skip unreadable trust files
            continue
        pems.extend(c.public_bytes(serialization.Encoding.PEM) for c in certs)
    return tuple(pems)


def trust_anchor_pems():
    """PEM bytes of the trust anchors: the built-in CAs in trust_store.py plus any
    root files configured through VERIFY_TRUST_ROOT_FILES / VERIFY_TRUST_ROOT_DIR.
    """
    return list(root_pems()) + list(_load_trust_anchors(_trust_root_paths()))


def trust_intermediate_pems():
    """PEM bytes of the issuing CAs used to build a chain up to a built-in root."""
    return list(intermediate_pems())


def _choice_der(choice) -> bytes:
    """DER bytes of an asn1crypto CertificateChoices (or plain Certificate)."""
    chosen = getattr(choice, "chosen", None)
    return chosen.dump() if chosen is not None else choice.dump()


def _serial_by_ski(signed_data, ski: bytes):
    """Serial of the certificate whose SubjectKeyIdentifier equals `ski`."""
    certs = signed_data["certificates"]
    if certs is None or isinstance(certs, core.Void):
        return None
    for choice in certs:
        try:
            cert = load_der_x509_certificate(_choice_der(choice))
            ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_KEY_IDENTIFIER
            ).value
        except (crypto_x509.ExtensionNotFound, ValueError):
            continue
        if ext.digest == ski:
            return format(cert.serial_number, "X")
    return None


def _serial_from_signer_info(signed_data):
    """Serial of the certificate that actually signed (SignerInfo -> sid).

    Falls back to None when the signer identifier is a subject key identifier
    that matches no certificate in the CMS.
    """
    try:
        signer_infos = signed_data["signer_infos"]
        if signer_infos is None or isinstance(signer_infos, core.Void) or len(signer_infos) == 0:
            return None
        sid = signer_infos[0]["sid"]
        if sid.name == "issuer_and_serial_number":
            return format(sid.chosen["serial_number"].native, "X")
        if sid.name == "subject_key_identifier":
            return _serial_by_ski(signed_data, sid.chosen.native)
    except Exception:  # noqa: BLE001 - malformed CMS, handled by the caller
        return None
    return None


def extract_serial_signed_text(signed_bytes: bytes):
    """Return (serial_hex, error) for the certificate that signed a CMS blob.

    The serial is taken from the signer identifier (the certificate that really
    produced the signature) and only falls back to the first end-entity
    certificate in the bundle when the CMS does not name one.
    """
    try:
        content_info = cms.ContentInfo.load(signed_bytes)
        if content_info["content_type"].native != "signed_data":
            return None, "Not a CMS SignedData signature"
        signed_data = content_info["content"]
        serial = _serial_from_signer_info(signed_data)
        if serial:
            return serial, None
        certs = signed_data["certificates"]
        if certs is None or isinstance(certs, core.Void):
            return None, "Certificate Not Found !!"
        for choice in certs:
            der_bytes = _choice_der(choice)
            x509_cert = load_der_x509_certificate(der_bytes)
            try:
                bc = x509_cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
                is_ca = bc.ca
            except crypto_x509.ExtensionNotFound:
                is_ca = False
            if not is_ca:
                return format(x509_cert.serial_number, "x").upper(), None
        return None, "Certificate Not Found !!"
    except Exception as exc:  # noqa: BLE001 - reported to the caller
        return None, str(exc)


def signer_cert_der(signed_bytes: bytes):
    """DER of the certificate that signed a CMS blob, or None when it carries none."""
    try:
        content_info = cms.ContentInfo.load(signed_bytes)
        if content_info["content_type"].native != "signed_data":
            return None
        signed_data = content_info["content"]
        certs = signed_data["certificates"]
        if certs is None or isinstance(certs, core.Void):
            return None
        serial = _serial_from_signer_info(signed_data)
        target = int(serial, 16) if serial else None
        fallback = None
        for choice in certs:
            der = _choice_der(choice)
            try:
                cert = load_der_x509_certificate(der)
            except Exception:  # noqa: BLE001 - not an X.509 certificate choice
                continue
            if target is not None and cert.serial_number == target:
                return der
            if fallback is None:
                fallback = der
        return fallback
    except Exception:  # noqa: BLE001
        return None


def _iter_sig_fields(fields, depth=0):
    """Yield every /FT /Sig field, including ones nested under /Kids."""
    if depth > 10:
        return
    try:
        count = len(fields)
    except Exception:  # noqa: BLE001 - not a field array
        return
    for i in range(count):
        try:
            field = fields[i].get_object()
        except Exception:  # noqa: BLE001 - broken field object
            continue
        if field.get("/FT") == "/Sig":
            yield field
        kids = field.get("/Kids")
        if kids is not None:
            try:
                kids = kids.get_object()
            except Exception:  # noqa: BLE001 - keep the raw value
                pass
            yield from _iter_sig_fields(kids, depth + 1)


def _signature_bytes(field):
    """The CMS blob stored in a signature field's /V, or None."""
    sig_dict = field.get("/V")
    if sig_dict is None:
        return None
    try:
        sig_dict = sig_dict.get_object()
    except Exception:  # noqa: BLE001
        return None
    contents = sig_dict.get("/Contents")
    if contents is None:
        return None
    try:
        return contents.get_data() if hasattr(contents, "get_data") else contents
    except Exception:  # noqa: BLE001
        return None


def extract_serial_from_pdf_bytes(pdf_data_bytes: bytes):
    """Return (serial_hex, error) of the last signature field in a PDF."""
    serials = extract_all_pdf_signatures(pdf_data_bytes)
    for serial, err in reversed(serials):
        if serial:
            return serial, None
    if serials:
        return None, serials[-1][1] or "No signature found in PDF"
    return None, "No signature found in PDF"


def extract_all_pdf_signatures(pdf_data_bytes: bytes):
    """Return [(serial_hex, error)] for every signature field in the PDF."""
    out = []
    try:
        reader = PyPDF2.PdfReader(BytesIO(pdf_data_bytes))
        fields = reader.trailer["/Root"].get("/AcroForm", {}).get("/Fields", [])
    except Exception as exc:  # noqa: BLE001
        return [(None, str(exc))]
    try:
        for field in _iter_sig_fields(fields):
            sig_bytes = _signature_bytes(field)
            if sig_bytes is None:
                continue
            out.append(extract_serial_signed_text(sig_bytes))
    except Exception as exc:  # noqa: BLE001
        return out + [(None, str(exc))]
    return out


def _pdf_signature_blobs(pdf_data_bytes: bytes):
    """Return [(blob, error)] for every signature, in /ByteRange order."""
    out = []
    data = preprocess_pdf_data(pdf_data_bytes)
    n = data.find(b"/ByteRange")
    while n != -1:
        start = data.find(b"[", n)
        stop = data.find(b"]", start)
        if start == -1 or stop == -1:
            break
        try:
            br = [int(i, 10) for i in data[start + 1:stop].split()]
            contents = data[br[0] + br[1] + 1: br[2] - 1]
            out.append((bytes.fromhex(contents.decode("utf8")), None))
        except Exception as exc:  # noqa: BLE001 - reported to the caller
            out.append((None, f"Could not read signature contents: {exc}"))
            n = data.find(b"/ByteRange", n + 10)
            continue
        n = data.find(b"/ByteRange", br[2] + br[3])
    return out


def extract_pdf_signature_serials(pdf_data_bytes: bytes):
    """Return [(serial_hex, error)] for every signature, in /ByteRange order.

    This is the order the verifier walks the PDF in, so each verification result
    can be paired with the signature that produced it even in a multi-signed
    document (where field order and revision order need not match).
    """
    out = []
    for blob, err in _pdf_signature_blobs(pdf_data_bytes):
        out.append((None, err) if blob is None else extract_serial_signed_text(blob))
    return out


def extract_pdf_signature_certs(pdf_data_bytes: bytes):
    """Return the signing certificate (DER) per signature, in /ByteRange order."""
    return [None if blob is None else signer_cert_der(blob)
            for blob, _err in _pdf_signature_blobs(pdf_data_bytes)]


def _cert_objects(cert_bytes_list):
    """Build cryptography cert objects from a list of DER/PEM bundles."""
    cert_objects = []
    for blob in cert_bytes_list:
        blob = bytes(blob)
        certs = []
        for loader in (pkcs7.load_der_pkcs7_certificates,
                       pkcs7.load_pem_pkcs7_certificates):
            try:
                certs = list(loader(blob))
                break
            except Exception:  # noqa: BLE001 - try the next encoding
                continue
        if not certs:
            if blob.lstrip().startswith(b"-----BEGIN"):
                certs = [load_pem_x509_certificate(blob, default_backend())]
            else:
                certs = [load_der_x509_certificate(blob, default_backend())]
        end_entity = []
        for cert in certs:
            try:
                bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
                if not bc.ca:
                    end_entity.append(cert)
            except Exception:  # noqa: BLE001 - no BasicConstraints
                end_entity.append(cert)
        cert_objects.append(end_entity[0] if end_entity
                            else max(certs, key=lambda c: len(str(c.subject))))
    return cert_objects


class VerificationProcess:
    """Verify a text or PDF signature against one or more trusted certificates."""

    def __init__(self, cert_bytes, pdf_data=None, signed_text=None, text=None,
                 trust_anchors=None, trust_intermediates=None, untrusted_indexes=None):
        self.cert_bytes = cert_bytes
        self.pdf_data = pdf_data
        self.signed_text = signed_text
        self.text = text
        # Extra trust anchors (root CAs). Registered keys are trusted as before;
        # an unregistered signature must chain to one of these anchors.
        self.trust_anchors = list(trust_anchors or [])
        # Issuing CAs used to build the chain from the signer certificate to a root
        # (a signer CMS often carries only the leaf certificate).
        self.trust_intermediates = list(trust_intermediates or [])
        # Bundles that must NOT count as trust anchors (unregistered certificates:
        # they have to validate against a configured root instead).
        self.untrusted_indexes = set(untrusted_indexes or ())

    def verify_using_certificate(self):
        cert_objects = _cert_objects(self.cert_bytes)
        trusted_cert_pems = [
            c.public_bytes(serialization.Encoding.PEM)
            for idx, c in enumerate(cert_objects)
            if idx not in self.untrusted_indexes
        ]
        trusted_cert_pems += self.trust_anchors

        allow_expired = getattr(settings, "VERIFY_ALLOW_EXPIRED_SIGNER_CERTS", True)
        now = timezone.now()
        revoked_flags = []
        expired_flags = []
        for cert in cert_objects:
            is_rev, _checked = is_cert_revoked(cert)
            revoked_flags.append(bool(is_rev))
            expired_flags.append(cert.not_valid_after_utc <= now)

        if self.pdf_data is not None:
            pdf_byte = preprocess_pdf_data(self.pdf_data)
            raw_results = list(verify_pdf_signature(
                pdf_byte, trusted_cert_pems, intermediates=self.trust_intermediates))
        else:
            raw_results = [verify_plain(self.signed_text, self.text, trusted_cert_pems,
                                        intermediates=self.trust_intermediates)]

        total = len(raw_results)
        results = []
        for idx, (hashok, signatureok, certok, cert_name) in enumerate(raw_results):
            # One certificate per result when the counts line up; otherwise the
            # state of the whole trusted set describes every result.
            if total == len(cert_objects):
                revoked, expired = revoked_flags[idx], expired_flags[idx]
            else:
                revoked = any(revoked_flags)
                expired = any(expired_flags)
            # An expired signer certificate is tolerated when the setting allows
            # it; a chain failure is never turned into a pass by expiry alone.
            cert_ok_final = (bool(certok) or (expired and allow_expired)) and not revoked
            results.append({
                "cert_name": cert_name,
                "hash_ok": bool(hashok),
                "signature_ok": bool(signatureok),
                "cert_ok": bool(cert_ok_final),
                "revoked": revoked,
                "cert_expired": expired,
            })

        passed = bool(results) and all(
            r["signature_ok"] and r["hash_ok"] and r["cert_ok"] for r in results
        )
        return results, passed
