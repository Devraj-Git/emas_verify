import pytest

pytestmark = pytest.mark.django_db


def test_admin_can_register_user(admin):
    r = admin["client"].post(
        "/api/v1/users/",
        {"username": "newbie", "email": "newbie@example.com",
         "full_name": "New Bie", "password": "«FREEPI_SECRET:SECRET_262»"},
        format="json",
    )
    assert r.status_code == 201
    assert r.data["email"] == "newbie@example.com"
    assert "password" not in r.data


def test_regular_token_cannot_create_user(api):
    r = api["client"].post(
        "/api/v1/users/",
        {"username": "x", "email": "x@example.com", "password": "«FREEPI_SECRET:SECRET_262»"},
        format="json",
    )
    assert r.status_code == 403


def test_user_can_read_own_record(api):
    r = api["client"].get(f"/api/v1/users/{api['user'].id}/")
    assert r.status_code == 200
    assert r.data["username"] == "signer"


def test_user_cannot_read_other_record(api, admin):
    r = api["client"].get(f"/api/v1/users/{admin['user'].id}/")
    assert r.status_code == 403


def test_issue_token_returns_secret_once(admin, regular_user):
    r = admin["client"].post(
        "/api/v1/tokens/",
        {"user_id": regular_user.id, "scopes": ["verify.text"], "description": "ci"},
        format="json",
    )
    assert r.status_code == 201
    assert "token" in r.data

    listing = admin["client"].get("/api/v1/tokens/")
    assert listing.status_code == 200
    for row in listing.data["results"]:
        assert "token" not in row

    second = admin["client"].post(
        "/api/v1/tokens/",
        {"user_id": regular_user.id, "scopes": ["verify.text"]},
        format="json",
    )
    assert second.data["token"] != r.data["token"]
