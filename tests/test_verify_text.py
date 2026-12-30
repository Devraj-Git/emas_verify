import base64

import pytest

from .conftest import CertChain

pytestmark = pytest.mark.django_db

TEXT = "This is the signed text."


def sign_in(client, user_id, chain):
    import io
    r = client.post(f"/api/v1/users/{user_id}/public-key/",
                    {"file": io.BytesIO(chain.bundle())}, format="multipart")
    assert r.status_code == 201
    return r.data


def test_valid_signature(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is True
    assert r.data["self"] is True
    assert r.data["results"][0]["hash_ok"] is True
    assert r.data["results"][0]["signature_ok"] is True
    assert r.data["results"][0]["cert_ok"] is True
    # additive metadata
    assert r.data["verification_id"].startswith("ver_")
    assert r.data["verified_at"].endswith("Z")
    assert r.data["kind"] == "text"


def test_tampered_text(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT + " altered",
                            "signed_text": chain.sign_text(TEXT)}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is False


def test_invalid_base64(api):
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": "x", "signed_text": "!!!not-base64!!!"}, format="json")
    assert r.status_code == 400
    assert r.data["error"]["code"] == "invalid_base64"


def test_unknown_serial(api, chain):
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    assert r.status_code == 404
    assert r.data["error"]["code"] == "public_key_not_found"


def test_revoked_key(api, chain):
    import io
    key = api["client"].post(f"/api/v1/users/{api['user'].id}/public-key/",
                             {"file": io.BytesIO(chain.bundle())}, format="multipart").data
    api["client"].post(f"/api/v1/users/{api['user'].id}/public-key/{key['id']}/revoke/")
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    assert r.status_code == 409
    assert r.data["error"]["code"] == "public_key_revoked"


def test_old_key_still_verifies_after_new_key(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    new_chain = CertChain(cn="New Key", ca_cn="New Root Certificate Authority")
    sign_in(api["client"], api["user"].id, new_chain)

    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is True


def test_requires_verify_text_scope(verify_only, chain, api):
    sign_in(api["client"], api["user"].id, chain)
    from rest_framework.test import APIClient
    from accounts.models import ApiToken
    tok, plain = ApiToken.issue(user=api["user"], scopes=["verify.pdf"])
    c = APIClient(); c.credentials(HTTP_AUTHORIZATION=f"Token {plain}")
    r = c.post("/api/v1/verify/text/",
               {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    assert r.status_code == 403


def test_identity_minimal_hides_signer_contact(api, chain):
    import io
    api["client"].post(f"/api/v1/users/{api['user'].id}/public-key/",
                       {"file": io.BytesIO(chain.bundle())}, format="multipart")
    full = api["client"].post("/api/v1/verify/text/",
                              {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    minimal = api["client"].post("/api/v1/verify/text/?identity=minimal",
                                 {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    assert full.status_code == minimal.status_code == 200
    assert minimal.data["valid"] is True
    assert set(minimal.data["owner"]) == {"user_id"}
    assert "email" in full.data["owner"]
