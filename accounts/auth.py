"""API token authentication.

Accepts both `Authorization: Token <key>` (native) and
`Authorization: Bearer <key>` (compatibility with generic HTTP clients).
"""
import uuid

from django.core.cache import cache
from django.utils import timezone
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from rest_framework.authentication import BaseAuthentication

from core.errors import ApiError

from .models import ApiToken


class ApiTokenAuthentication(BaseAuthentication):
    keyword = "Token"

    def authenticate(self, request):
        header = request.headers.get("Authorization")
        if not header:
            return None  # anonymous -> permission classes decide

        parts = header.split()
        if len(parts) != 2 or parts[0].lower() not in ("token", "bearer"):
            raise ApiError(
                "unauthorized",
                "Authorization header must be: Token <key> (Bearer <key> is also accepted).",
                401,
            )

        secret = parts[1].strip()

        # A token is always a UUID; reject anything else before touching the DB.
        try:
            uuid.UUID(secret)
        except (ValueError, AttributeError, TypeError):
            raise ApiError("unauthorized", "Invalid token format.", 401)

        token = (
            ApiToken.objects.select_related("user")
            .filter(token_hash=ApiToken.hash_secret(secret))
            .first()
        )
        if token is None:
            raise ApiError("unauthorized", "Invalid token.", 401)
        if token.is_revoked:
            raise ApiError("token_revoked", "This API token has been revoked.", 401)
        if token.is_expired:
            raise ApiError("token_expired", "This API token has expired.", 401)
        if not token.user.is_active:
            raise ApiError("unauthorized", "The account for this token is disabled.", 401)

        self._touch(token)
        return (token.user, token)

    @staticmethod
    def _touch(token: ApiToken) -> None:
        """Update last_used_at at most once a minute."""
        cache_key = f"token-touched:{token.id}"
        if cache.get(cache_key):
            return
        cache.set(cache_key, True, 60)
        ApiToken.objects.filter(pk=token.pk).update(last_used_at=timezone.now())

    def authenticate_header(self, request):
        return self.keyword


class ApiTokenAuthenticationScheme(OpenApiAuthenticationExtension):
    """Makes the Swagger UI "Authorize" button work."""

    target_class = "accounts.auth.ApiTokenAuthentication"
    name = "TokenAuth"

    def get_security_definition(self, auto_schema):
        return {
            "type": "apiKey",
            "in": "header",
            "name": "Authorization",
            "description": (
                'Send `Authorization: Token <key>` (preferred) or '
                '`Authorization: Bearer <key>` — both are accepted.'
            ),
        }
