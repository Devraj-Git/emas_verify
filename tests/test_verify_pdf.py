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
