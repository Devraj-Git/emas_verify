import io

import pytest
from PyPDF2 import PdfWriter

pytestmark = pytest.mark.django_db


def blank_pdf() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_not_a_pdf(api):
    r = api["client"].post("/api/v1/verify/pdf/",
                           {"pdf_data": io.BytesIO(b"hello world")}, format="multipart")
    assert r.status_code == 400
    assert r.data["error"]["code"] == "not_a_pdf"


def test_unsigned_pdf_is_a_verdict(api):
    r = api["client"].post("/api/v1/verify/pdf/",
                           {"pdf_data": io.BytesIO(blank_pdf())}, format="multipart")
    assert r.status_code == 200
    assert r.data["valid"] is False
    assert r.data["signatures"] == []
    assert r.data["signed_by_owner"] is False


def test_pdf_requires_scope(verify_only):
    r = verify_only["client"].post("/api/v1/verify/pdf/",
                                   {"pdf_data": io.BytesIO(blank_pdf())}, format="multipart")
    assert r.status_code == 403
    assert r.data["error"]["code"] == "permission_denied"


# --- signature pairing and partial verdicts ---------------------------------

from .conftest import CertChain  # noqa: E402

RESULT_OK = {"cert_name": "Ram Sharma", "hash_ok": True, "signature_ok": True,
             "cert_ok": True, "revoked": False, "cert_expired": False}
RESULT_BAD_KEY = {"cert_name": "Other", "hash_ok": True, "signature_ok": True,
                  "cert_ok": False, "revoked": False, "cert_expired": False}


def _register(client, user, chain):
    r = client.post(f"/api/v1/users/{user.id}/public-key/",
                    {"file": io.BytesIO(chain.bundle())}, format="multipart")
    assert r.status_code == 201
    return r.data


class _FakeProcess:
    """Stands in for the crypto layer: one result per /ByteRange, in order."""

    results = [RESULT_OK, RESULT_BAD_KEY]

    def __init__(self, cert_bytes, pdf_data=None, **kwargs):
        self.cert_bytes = cert_bytes
        self.pdf_data = pdf_data

    def verify_using_certificate(self):
        out = self.results[:len(self.cert_bytes) + 1]
        return out, all(r["cert_ok"] for r in out)


def test_one_unknown_key_gives_a_partial_verdict(api, chain, monkeypatch):
    from verification import services as vservices
    _register(api["client"], api["user"], chain)
    monkeypatch.setattr(vservices, "extract_pdf_signature_serials",
                        lambda data: [(chain.serial, None), ("DEADBEEF", None)])
    monkeypatch.setattr(vservices, "VerificationProcess", _FakeProcess)

    r = api["client"].post("/api/v1/verify/pdf/",
                           {"pdf_data": io.BytesIO(blank_pdf())}, format="multipart")
    assert r.status_code == 200
    assert r.data["valid"] is False
    assert len(r.data["signatures"]) == 2

    known, unknown = r.data["signatures"]
    assert known["serial"] == chain.serial          # serials stay with their result
    assert known["verifiable"] is True
    assert known["owner"]["user_id"] == api["user"].id
    assert unknown["serial"] == "DEADBEEF"
    assert unknown["verifiable"] is False
    assert unknown["owner"] is None
    assert unknown["error_code"] == "public_key_not_found"
    assert r.data["signed_by_owner"] is False


def test_no_known_key_still_answers_404(api, chain, monkeypatch):
    from verification import services as vservices
    monkeypatch.setattr(vservices, "extract_pdf_signature_serials",
                        lambda data: [("DEADBEEF", None)])
    monkeypatch.setattr(vservices, "VerificationProcess", _FakeProcess)
    r = api["client"].post("/api/v1/verify/pdf/",
                           {"pdf_data": io.BytesIO(blank_pdf())}, format="multipart")
    assert r.status_code == 404
    assert r.data["error"]["code"] == "public_key_not_found"


def test_revoked_key_signature_is_marked_not_verifiable(api, chain, monkeypatch):
    from verification import services as vservices
    _register(api["client"], api["user"], chain)
    revoked = CertChain(cn="Revoked Signer")
    key = _register(api["client"], api["user"], revoked)
    api["client"].post(f"/api/v1/users/{api['user'].id}/public-key/{key['id']}/revoke/")
    monkeypatch.setattr(vservices, "extract_pdf_signature_serials",
                        lambda data: [(chain.serial, None), (revoked.serial, None)])
    monkeypatch.setattr(vservices, "VerificationProcess", _FakeProcess)
    r = api["client"].post("/api/v1/verify/pdf/",
                           {"pdf_data": io.BytesIO(blank_pdf())}, format="multipart")
    assert r.status_code == 200
    known, revoked_entry = r.data["signatures"]
    assert known["verifiable"] is True
    assert revoked_entry["verifiable"] is False
    assert revoked_entry["error_code"] == "public_key_revoked"


def test_unregistered_pdf_signature_is_verified_from_its_certificate(api, chain, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from verification import services as vservices

    class _OneResult:
        def __init__(self, cert_bytes, pdf_data=None, **kwargs):
            self.kwargs = kwargs

        def verify_using_certificate(self):
            return [RESULT_OK], True

    monkeypatch.setattr(vservices, "extract_pdf_signature_serials",
                        lambda data: [(chain.serial, None)])
    monkeypatch.setattr(vservices, "extract_pdf_signature_certs",
                        lambda data: [chain.leaf.public_bytes(serialization.Encoding.DER)])
    monkeypatch.setattr(vservices, "trust_anchor_pems", lambda: [b"ROOT PEM"])
    monkeypatch.setattr(vservices, "VerificationProcess", _OneResult)

    r = api["client"].post("/api/v1/verify/pdf/",
                           {"pdf_data": io.BytesIO(blank_pdf())}, format="multipart")
    assert r.status_code == 200
    assert r.data["valid"] is True
    entry = r.data["signatures"][0]
    assert entry["registered"] is False
    assert entry["owner"] is None
    assert entry["verifiable"] is True
    assert entry["serial"] == chain.serial
    assert r.data["self"] is False
    assert r.data["signed_by_owner"] is False
