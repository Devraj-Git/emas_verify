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


def test_unknown_api_path_is_json_404():
    from django.test import override_settings
    from rest_framework.test import APIClient
    with override_settings(DEBUG=False):
        r = APIClient().get("/api/v1/nope/")
    assert r.status_code == 404
    import json
    assert json.loads(r.content)["error"]["code"] == "not_found"


def test_portal_is_responsive_ready():
    """The portal must keep its mobile bits: viewport meta, breakpoints, menu button."""
    from rest_framework.test import APIClient
    body = APIClient().get("/").content.decode()
    assert 'name="viewport" content="width=device-width, initial-scale=1"' in body
    assert "@media (max-width:760px)" in body and "@media (max-width:480px)" in body
    assert 'id="menubtn"' in body and "minmax(0,1fr)" in body
    # long URLs / paths must be able to break instead of widening the page
    assert "overflow-wrap:anywhere" in body
