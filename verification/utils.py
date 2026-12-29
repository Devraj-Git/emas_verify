"""Signature verification helpers (ported from emas_authentication)."""
from io import BytesIO

import PyPDF2
from asn1crypto import cms
from cryptography import x509 as crypto_x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509 import load_der_x509_certificate
from cryptography.x509.oid import ExtensionOID
from django.utils import timezone

from django.conf import settings
from ._devraj.pdf import verify as verify_pdf_signature
from ._devraj.plain import verify as verify_plain
from .crl import is_cert_revoked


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


def extract_serial_signed_text(signed_bytes: bytes):
    """Return (serial_hex, error) for the end-entity certificate in a CMS blob."""
    try:
        content_info = cms.ContentInfo.load(signed_bytes)
        signed_data = content_info["content"]
        certs = signed_data["certificates"]
        for cert in certs:
            der_bytes = cert.dump()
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


def extract_serial_from_pdf_bytes(pdf_data_bytes: bytes):
    """Return (serial_hex, error) of the last signature field in a PDF."""
    serial_hex = None
    try:
        reader = PyPDF2.PdfReader(BytesIO(pdf_data_bytes))
        fields = reader.trailer["/Root"].get("/AcroForm", {}).get("/Fields", [])
        for i in range(len(fields)):
            field = fields[i].get_object()
            if field.get("/FT") != "/Sig":
                continue
            sig_dict = field.get("/V")
            if sig_dict is None:
                continue
            sig_dict = sig_dict.get_object()
            contents = sig_dict.get("/Contents")
            if contents is None:
                continue
            sig_bytes = contents.get_data() if hasattr(contents, "get_data") else contents
            serial, _ = extract_serial_signed_text(sig_bytes)
            if serial:
                serial_hex = serial
        if serial_hex:
            return serial_hex, None
        return None, "No signature found in PDF"
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def extract_all_pdf_signatures(pdf_data_bytes: bytes):
    """Return [(serial_hex, error)] for every signature field in the PDF."""
    out = []
    try:
        reader = PyPDF2.PdfReader(BytesIO(pdf_data_bytes))
        fields = reader.trailer["/Root"].get("/AcroForm", {}).get("/Fields", [])
    except Exception as exc:  # noqa: BLE001
        return [(None, str(exc))]
    for i in range(len(fields)):
        field = fields[i].get_object()
        if field.get("/FT") != "/Sig":
            continue
        sig_dict = field.get("/V")
        if sig_dict is None:
            continue
        sig_dict = sig_dict.get_object()
        contents = sig_dict.get("/Contents")
        if contents is None:
            continue
        sig_bytes = contents.get_data() if hasattr(contents, "get_data") else contents
        out.append(extract_serial_signed_text(sig_bytes))
    return out


def _cert_objects(cert_bytes_list):
    """Build cryptography cert objects from a list of DER/PEM bundles."""
    cert_objects = []
    for blob in cert_bytes_list:
        try:
            certs = pkcs7.load_der_pkcs7_certificates(blob)
        except Exception:
            certs = [load_der_x509_certificate(blob, default_backend())]
        cert = max(certs, key=lambda c: len(str(c.subject)))
        cert_objects.append(cert)
    return cert_objects


class VerificationProcess:
    """Verify a text or PDF signature against one or more trusted certificates."""

    def __init__(self, cert_bytes, pdf_data=None, signed_text=None, text=None):
        self.cert_bytes = cert_bytes
        self.pdf_data = pdf_data
        self.signed_text = signed_text
        self.text = text

    def verify_using_certificate(self):
        cert_objects = _cert_objects(self.cert_bytes)
        trusted_cert_pems = [c.public_bytes(serialization.Encoding.PEM) for c in cert_objects]

        revocation_checked = False
        revoked = False
        for cert in cert_objects:
            is_rev, checked = is_cert_revoked(cert)
            revocation_checked = revocation_checked or checked
            if is_rev:
                revoked = True

        allow_expired = getattr(settings, "VERIFY_ALLOW_EXPIRED_SIGNER_CERTS", True)
        expired = any(
            c.not_valid_after_utc <= timezone.now() for c in cert_objects
        )

        results = []
        if self.pdf_data is not None:
            pdf_byte = preprocess_pdf_data(self.pdf_data)
            for (hashok, signatureok, certok, cert_name) in verify_pdf_signature(pdf_byte, trusted_cert_pems):
                cert_ok_final = certok and not revoked
                if expired and allow_expired and not revoked:
                    cert_ok_final = True
                results.append({
                    "cert_name": cert_name,
                    "hash_ok": bool(hashok),
                    "signature_ok": bool(signatureok),
                    "cert_ok": bool(cert_ok_final),
                    "revoked": bool(revoked),
                    "cert_expired": bool(expired),
                })
        else:
            hashok, signatureok, certok, cert_name = verify_plain(
                self.signed_text, self.text, trusted_cert_pems
            )
            cert_ok_final = certok and not revoked
            if expired and allow_expired and not revoked:
                cert_ok_final = True
            results.append({
                "cert_name": cert_name,
                "hash_ok": bool(hashok),
                "signature_ok": bool(signatureok),
                "cert_ok": bool(cert_ok_final),
                "revoked": bool(revoked),
                "cert_expired": bool(expired),
            })

        passed = all(r["signature_ok"] and r["hash_ok"] and r["cert_ok"] for r in results)
        return results, passed
