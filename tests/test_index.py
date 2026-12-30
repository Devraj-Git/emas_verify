import pytest

pytestmark = pytest.mark.django_db


def test_index_html():
    from rest_framework.test import APIClient
    r = APIClient().get("/")
    assert r.status_code == 200
    assert "text/html" in r["Content-Type"]
    body = r.content.decode()
    assert "Digital Signature Verification API" in body
    assert "/api/v1/verify/text/" in body


def test_index_json_variants():
    from rest_framework.test import APIClient
    c = APIClient()
    assert c.get("/?format=json")["Content-Type"].startswith("application/json")
    r = c.get("/", HTTP_ACCEPT="application/json")
    import json
    assert r.status_code == 200
    assert json.loads(r.content)["service"] == "Dsigner Verify"
