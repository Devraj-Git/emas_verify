import json

import pytest
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db


def test_homepage_loads_with_all_sections():
    r = APIClient().get("/")
    assert r.status_code == 200
    html = r.content.decode()
    for section in ["overview", "getting-started", "reference", "authentication",
                    "samples", "security", "changelog", "status", "support"]:
        assert f'id="{section}"' in html, section
    assert "Digital Signature Verification API" in html
    assert "/api/v1/verify/text/" in html
    assert "Token" in html and "Bearer" in html


def test_swagger_and_redoc_load():
    c = APIClient()
    swagger = c.get("/api/docs/")
    assert swagger.status_code == 200
    assert b"Dsigner Verify" in swagger.content
    assert b"swagger-ui" in swagger.content
    assert c.get("/api/redoc/").status_code == 200


def test_openapi_schema_valid_and_grouped():
    c = APIClient()
    r = c.get("/api/schema/?format=json")
    assert r.status_code == 200
    spec = json.loads(r.content)
    assert spec["openapi"].startswith("3.")
    names = [t["name"] for t in spec["tags"]]
    assert names == [
        "Authentication & API Tokens", "User Management", "Public Key Management",
        "PDF Verification", "Text/CMS Verification", "Verification Results",
        "System Health",
    ]
    assert "/api/v1/verify/text/" in spec["paths"]
    assert "/api/v1/verify/pdf/" in spec["paths"]


def test_postman_collection():
    r = APIClient().get("/api/postman.json")
    assert r.status_code == 200
    data = json.loads(r.content)
    assert data["info"]["name"] == "Dsigner Verify API"
    assert len(data["item"]) >= 4


def test_health_and_ready():
    c = APIClient()
    live = c.get("/api/v1/health/")
    assert live.status_code == 200 and live.json()["status"] == "ok"
    ready = c.get("/api/v1/health/ready/")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready", "checks": {"database": "ok"}}


def test_homepage_internal_anchors_resolve():
    import re
    html = APIClient().get("/").content.decode()
    ids = set(re.findall(r'id="([^"]+)"', html))
    hrefs = set(re.findall(r'href="#([^"]+)"', html))
    missing = hrefs - ids
    assert not missing, f"broken in-page anchors: {missing}"


def test_homepage_examples_are_complete():
    html = APIClient().get("/").content.decode()
    assert '<span class="two">' in html or "two" in html
    # no undefined JS token helper, no empty password example
    assert "USER_TOKEN" not in html
    assert '"password": ""' not in html
    # quick start must define the key it uses
    assert "API_KEY" in html
