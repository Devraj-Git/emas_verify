"""Shared fixtures: synthetic CA + leaf certificates, API clients, tokens."""
import base64
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from accounts.models import ApiToken

User = get_user_model()


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def make_cert(subject_cn, issuer_name, pub_key, signer_key, ca=False):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(pub_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(days=1))
        .not_valid_after(_now() + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                crl_sign=ca, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.6.1.5.5.7.3.4")]),
            critical=False,
        )
    )
    return builder.sign(signer_key, hashes.SHA256())


class CertChain:
    """A CA + leaf pair with a .p7b bundle and CMS signing helper."""

    def __init__(self, cn="Ram Sharma", ca_cn="Test Root Certificate Authority"):
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_cn)])
        self.ca = make_cert(ca_cn, ca_name, self.ca_key.public_key(), self.ca_key, ca=True)

        self.leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.leaf = make_cert(cn, ca_name, self.leaf_key.public_key(), self.ca_key)
        self.serial = format(self.leaf.serial_number, "x").upper()

    def bundle(self) -> bytes:
        return (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(b"bundle")
            .add_signer(self.leaf, self.leaf_key, hashes.SHA256())
            .add_certificate(self.ca)
            .sign(serialization.Encoding.DER, [])
        )

    def sign_text(self, text: str) -> str:
        sig = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(text.encode())
            .add_signer(self.leaf, self.leaf_key, hashes.SHA256())
            .add_certificate(self.ca)
            .sign(serialization.Encoding.DER, [])
        )
        return base64.b64encode(sig).decode()

    def sign_text_raw(self, text: str) -> str:
        """A raw SHA256withRSA signature (no CMS wrapper), as `signRaw` returns."""
        sig = self.leaf_key.sign(text.encode(), padding.PKCS1v15(), hashes.SHA256())
        return base64.b64encode(sig).decode()


@pytest.fixture
def chain():
    return CertChain()


@pytest.fixture
def admin(db):
    user, _ = User.objects.get_or_create(
        email="admin@example.com",
        defaults={"username": "admin", "is_service_admin": True, "is_staff": True},
    )
    token, plain = ApiToken.issue(user=user, scopes=["*"], description="test admin")
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Token {plain}")
    return {"user": user, "token": token, "client": client, "plain": plain}


@pytest.fixture
def regular_user(db):
    return User.objects.create_user(
        username="signer", email="signer@example.com", password="«FREEPI_SECRET:SECRET_261»"
    )


@pytest.fixture
def api(db, admin, regular_user):
    """A client for regular_user with verify + key scopes."""
    token, plain = ApiToken.issue(
        user=regular_user, scopes=["verify.text", "verify.pdf", "admin.keys"]
    )
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Token {plain}")
    return {"user": regular_user, "token": token, "client": client}


@pytest.fixture
def verify_only(db, regular_user):
    token, plain = ApiToken.issue(user=regular_user, scopes=["verify.text"])
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Token {plain}")
    return {"user": regular_user, "token": token, "client": client}
