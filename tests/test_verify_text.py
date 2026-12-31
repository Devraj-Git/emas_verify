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


def test_unknown_serial_falls_back_to_the_trust_store(api, chain):
    # Not registered here, so the certificate in the signature is checked against
    # the built-in trust roots - and this test CA is not one of them.
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT)}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is False
    assert r.data["registered"] is False
    assert r.data["owner"] is None
    assert r.data["self"] is False
    assert r.data["results"][0]["cert_ok"] is False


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


# --- raw signatures (no CMS wrapper, e.g. DSigner's `signRaw`) ---------------

def test_cms_sha256_signature_reports_cms_format(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT),
                            "serial": chain.serial}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is True
    assert r.data["signature_format"] == "cms"


def test_cms_serial_must_match_the_signature(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    other = CertChain(cn="Other Signer")
    sign_in(api["client"], api["user"].id, other)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT),
                            "serial": other.serial}, format="json")
    assert r.status_code == 400
    assert r.data["error"]["code"] == "serial_mismatch"


def test_raw_signature_verifies_with_serial(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text_raw(TEXT),
                            "serial": chain.serial}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is True
    assert r.data["signature_format"] == "raw"
    assert r.data["results"][0]["signature_ok"] is True
    assert r.data["results"][0]["hash_ok"] is True
    assert r.data["results"][0]["cert_ok"] is True
    assert r.data["signer"]["serial"] == chain.serial


def test_raw_signature_without_serial_is_malformed(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text_raw(TEXT)},
                           format="json")
    assert r.status_code == 400
    assert r.data["error"]["code"] == "signature_parse_failed"
    assert "serial" in r.data["error"]["message"]


def test_raw_signature_tampered_text_is_a_verdict(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT + " altered",
                            "signed_text": chain.sign_text_raw(TEXT),
                            "serial": chain.serial}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is False
    assert r.data["results"][0]["signature_ok"] is False


def test_raw_signature_with_another_key_is_a_verdict(api, chain):
    sign_in(api["client"], api["user"].id, chain)
    other = CertChain(cn="Other Signer")
    sign_in(api["client"], api["user"].id, other)
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text_raw(TEXT),
                            "serial": other.serial}, format="json")
    assert r.status_code == 200
    assert r.data["valid"] is False
    assert r.data["results"][0]["signature_ok"] is False


# --- unregistered certificate (no p7b uploaded) -----------------------------

import pytest as _pytest          # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from django.test import override_settings  # noqa: E402


def _root_file(tmp_path, chain):
    path = tmp_path / "trust-root.pem"
    path.write_bytes(chain.ca.public_bytes(serialization.Encoding.PEM))
    return [str(path)]


def test_unregistered_signature_verifies_against_the_configured_root(api, chain, tmp_path):
    # nothing uploaded: the key is not in the registry
    with override_settings(VERIFY_TRUST_ROOT_FILES=_root_file(tmp_path, chain)):
        r = api["client"].post("/api/v1/verify/text/",
                               {"text": TEXT, "signed_text": chain.sign_text(TEXT)},
                               format="json")
    assert r.status_code == 200
    assert r.data["valid"] is True
    assert r.data["registered"] is False
    assert r.data["owner"] is None
    assert r.data["self"] is False
    assert r.data["signer"]["serial"] == chain.serial
    assert r.data["results"][0]["cert_ok"] is True


def test_self_signed_or_foreign_root_is_rejected(api, chain, tmp_path):
    # a different root is configured, so this chain cannot be trusted
    other = CertChain(cn="Other Signer", ca_cn="Some Other Root")
    with override_settings(VERIFY_TRUST_ROOT_FILES=_root_file(tmp_path, other)):
        r = api["client"].post("/api/v1/verify/text/",
                               {"text": TEXT, "signed_text": chain.sign_text(TEXT)},
                               format="json")
    assert r.status_code == 200
    assert r.data["registered"] is False
    assert r.data["valid"] is False
    assert r.data["results"][0]["cert_ok"] is False


def test_unregistered_needs_a_configured_root(api, chain, monkeypatch):
    from verification import services as vservices
    monkeypatch.setattr(vservices, "trust_anchor_pems", lambda: [])
    r = api["client"].post("/api/v1/verify/text/",
                           {"text": TEXT, "signed_text": chain.sign_text(TEXT)},
                           format="json")
    assert r.status_code == 500
    assert r.data["error"]["code"] == "trust_roots_not_configured"


def test_builtin_trust_store_is_a_valid_chain():
    """The CAs in trust_store.py parse, are CA certificates, and chain together."""
    from cryptography.x509 import load_pem_x509_certificate
    from cryptography.x509.oid import ExtensionOID
    from verification.trust_store import (TRUSTED_CA_CERTIFICATES, intermediate_pems,
                                          root_pems)

    assert root_pems() and intermediate_pems()
    for entry in TRUSTED_CA_CERTIFICATES:
        assert entry["name"] and entry["expires"] and entry["role"] in ("root", "intermediate")
    roots = [load_pem_x509_certificate(p) for p in root_pems()]
    intermediates = [load_pem_x509_certificate(p) for p in intermediate_pems()]
    for cert in roots + intermediates:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        assert bc.ca is True
    for root in roots:
        assert root.issuer == root.subject       # self-signed anchor
    for ca in intermediates:
        assert any(ca.issuer == root.subject for root in roots)  # chains to a root
    # every shipped certificate still has to be usable
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    for cert in roots + intermediates:
        assert cert.not_valid_after_utc > now, f"{cert.subject} expired"
