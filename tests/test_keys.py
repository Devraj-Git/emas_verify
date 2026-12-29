import io

import pytest
from django.test import override_settings

from .conftest import CertChain

pytestmark = pytest.mark.django_db


def upload(client, user_id, blob):
    return client.post(
        f"/api/v1/users/{user_id}/public-key/",
        {"file": io.BytesIO(blob)},
        format="multipart",
    )


def test_upload_key(api, chain):
    r = upload(api["client"], api["user"].id, chain.bundle())
    assert r.status_code == 201
    assert r.data["serial_number"] == chain.serial
    assert r.data["is_current"] is True
    assert r.data["status"] == "trusted"


def test_second_key_keeps_first_trusted(api, chain):
    first = upload(api["client"], api["user"].id, chain.bundle())
    other = CertChain(cn="Ram Sharma Two", ca_cn="Test Root Certificate Authority Two")
    second = upload(api["client"], api["user"].id, other.bundle())
    assert second.status_code == 201

    listing = api["client"].get(f"/api/v1/users/{api['user'].id}/public-keys/")
    assert listing.data["count"] == 2

    first_row = next(k for k in listing.data["results"] if k["id"] == first.data["id"])
    assert first_row["status"] == "trusted"
    assert first_row["is_current"] is False


def test_reupload_is_idempotent(api, chain):
    first = upload(api["client"], api["user"].id, chain.bundle())
    again = upload(api["client"], api["user"].id, chain.bundle())
    assert again.status_code == 200
    assert again.data["id"] == first.data["id"]


def test_serial_cannot_be_claimed_by_another_user(admin, api, chain, regular_user):
    upload(api["client"], api["user"].id, chain.bundle())
    from django.contrib.auth import get_user_model
    other_user = get_user_model().objects.create_user(
        username="other", email="other@example.com", password="Token 00000000000000000000000000000000"
    )
    r = upload(admin["client"], other_user.id, chain.bundle())
    assert r.status_code == 409
    assert r.data["error"]["code"] == "serial_already_registered"


def test_key_limit(api, chain, settings):
    settings.KEY_LIMIT_PER_USER = 1
    upload(api["client"], api["user"].id, chain.bundle())
    other = CertChain(cn="Second", ca_cn="Second Root Certificate Authority")
    r = upload(api["client"], api["user"].id, other.bundle())
    assert r.status_code == 400
    assert r.data["error"]["code"] == "key_limit_reached"


def test_revoke_key(api, chain):
    up = upload(api["client"], api["user"].id, chain.bundle())
    r = api["client"].post(
        f"/api/v1/users/{api['user'].id}/public-key/{up.data['id']}/revoke/"
    )
    assert r.status_code == 200
    assert r.data["status"] == "revoked"


def test_invalid_key_file(api):
    r = upload(api["client"], api["user"].id, b"not a certificate at all")
    assert r.status_code == 400
    assert r.data["error"]["code"] == "invalid_key_file"


def test_source_file_rejects_bad_key(admin, regular_user):
    r = admin["client"].post(
        f"/api/v1/users/{regular_user.id}/public-key/",
        {"file": io.BytesIO(b"nope")},
        format="multipart",
    )
    assert r.status_code in (400, 403)
