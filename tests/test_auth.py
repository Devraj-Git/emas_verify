import pytest
from django.utils import timezone
from datetime import timedelta
from rest_framework.test import APIClient

from accounts.models import ApiToken
from .conftest import CertChain

pytestmark = pytest.mark.django_db


def anon():
    return APIClient()


def test_missing_token_is_401(admin):
    r = anon().get("/api/v1/me/")
    assert r.status_code == 401


def test_invalid_token_format_is_401(admin):
    c = anon()
    c.credentials(HTTP_AUTHORIZATION="Token not-a-uuid")
    r = c.get("/api/v1/me/")
    assert r.status_code == 401


def test_unknown_token_is_401(admin):
    c = anon()
    c.credentials(HTTP_AUTHORIZATION="Token 00000000000000000000000000000000")
    assert c.get("/api/v1/me/").status_code == 401


def test_revoked_token_is_401(admin, regular_user):
    token, plain = ApiToken.issue(user=regular_user, scopes=["verify.text"])
    token.revoked_at = timezone.now()
    token.save(update_fields=["revoked_at"])
    c = anon()
    c.credentials(HTTP_AUTHORIZATION=f"Token {plain}")
    assert c.get("/api/v1/me/").status_code == 401


def test_expired_token_is_401(admin, regular_user):
    token, plain = ApiToken.issue(
        user=regular_user, scopes=["verify.text"],
        expires_at=timezone.now() - timedelta(minutes=1),
    )
    c = anon()
    c.credentials(HTTP_AUTHORIZATION=f"Token {plain}")
    assert c.get("/api/v1/me/").status_code == 401


def test_health_is_anonymous(admin):
    assert anon().get("/api/v1/health/").status_code == 200


def test_scope_is_enforced(verify_only):
    r = verify_only["client"].get("/api/v1/users/")
    assert r.status_code == 403
    assert r.data["error"]["code"] == "permission_denied"


def test_me_returns_scopes(api):
    r = api["client"].get("/api/v1/me/")
    assert r.status_code == 200
    assert set(r.data["scopes"]) == {"verify.text", "verify.pdf", "admin.keys"}


def test_bearer_keyword_accepted(admin, regular_user):
    """Bearer is accepted as an alias for Token (backward compatible)."""
    from accounts.models import ApiToken
    from rest_framework.test import APIClient
    from django.utils import timezone

    token, plain = ApiToken.issue(user=regular_user, scopes=["verify.text"])
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION=f"Bearer {plain}")
    r = c.get("/api/v1/me/")
    assert r.status_code == 200
    assert r.json()["username"] == "signer"
