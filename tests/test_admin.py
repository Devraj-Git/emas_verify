import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient
from django.test import Client

pytestmark = pytest.mark.django_db

User = get_user_model()


@pytest.fixture
def superuser(db):
    return User.objects.create_superuser(
        username="root-admin", email="root@example.com", password="CurlTest12345!"
    )


def test_admin_requires_login():
    r = Client().get("/admin/")
    assert r.status_code == 302
    assert "/admin/login/" in r["Location"]


def test_superuser_can_open_admin(superuser):
    c = Client()
    c.force_login(superuser)
    assert c.get("/admin/").status_code == 200

    for path in [
        "/admin/accounts/user/",
        "/admin/accounts/apitoken/",
        "/admin/keys/publickey/",
        "/admin/audit/verificationlog/",
        "/admin/audit/apiaccesslog/",
    ]:
        r = c.get(path)
        assert r.status_code == 200, f"{path} -> {r.status_code}"


def test_non_staff_user_cannot_open_admin(db):
    """A regular signer account (no is_staff) cannot reach the admin UI."""
    user = User.objects.create_user(
        username="plain", email="plain@example.com", password="CurlTest12345!"
    )
    c = Client()
    c.force_login(user)
    assert c.get("/admin/").status_code == 302


def test_login_accepts_username_or_email(superuser):
    from django.contrib.auth import authenticate

    assert authenticate(username="root-admin", password="CurlTest12345!") is not None
    assert authenticate(username="root@example.com", password="CurlTest12345!") is not None
    assert authenticate(username="root@example.com", password="wrong-password") is None


def test_admin_can_issue_api_key_and_sees_secret_once(superuser, regular_user):
    from accounts.models import ApiToken
    from django.test import Client

    before = ApiToken.objects.filter(user=regular_user).count()
    c = Client()
    c.force_login(superuser)
    r = c.post("/admin/accounts/user/",
               {"action": "issue_api_key", "_selected_action": [str(regular_user.pk)]},
               follow=True)
    assert r.status_code == 200
    assert ApiToken.objects.filter(user=regular_user).count() == before + 1

    import re
    match = re.search(r"[0-9a-f]{32}", r.content.decode())
    assert match, "the freshly issued key should be displayed once in the admin message"
