from django.conf import settings
from django.contrib.auth import get_user_model
from django.utils import timezone
from drf_spectacular.utils import OpenApiExample, OpenApiResponse, extend_schema
from rest_framework import status
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from core.errors import ApiError
from verification.serializers import ErrorResponseSerializer
from .models import PublicKey
from .serializers import PublicKeySerializer, PublicKeyUploadSerializer
from .services import parse_key_file, sha256_of

User = get_user_model()

ERR_400 = OpenApiResponse(ErrorResponseSerializer, "Malformed input")
ERR_401 = OpenApiResponse(ErrorResponseSerializer, "Missing / invalid / expired token")
ERR_403 = OpenApiResponse(ErrorResponseSerializer, "Token lacks the required scope")
ERR_404 = OpenApiResponse(ErrorResponseSerializer, "No such user or key")
ERR_409 = OpenApiResponse(ErrorResponseSerializer, "Conflict")


def _require_scope(request, scope="admin.keys"):
    token = getattr(request, "auth", None)
    if token is None or not token.has_scope(scope):
        raise ApiError("permission_denied", "This API token lacks the required scope.", 403)


def _target_user(request, user_id):
    try:
        user = User.objects.get(pk=user_id)
    except User.DoesNotExist:
        raise ApiError("user_not_found", "No such user.", 404)
    if user.pk != request.user.pk:
        _require_scope(request, "admin.keys")
    return user


KEY_UPLOAD_RESULT = OpenApiExample(
    "Key trusted",
    value={"id": 31, "serial_number": "1A2B3C", "fingerprint": "9f2c...", "subject": "CN=Ram Sharma",
           "issuer": "CN=Root CA", "not_before": "2026-01-01T00:00:00Z",
           "not_after": "2028-01-01T00:00:00Z", "is_current": True,
           "status": "trusted", "revoked_at": None, "uploaded_at": "2026-06-01T10:00:00Z"},
    response_only=True,
)

KEY_LIST_EXAMPLE = OpenApiExample(
    "Two keys, both trusted",
    value={"count": 2, "results": [
        {"id": 32, "serial_number": "9E4F5A", "is_current": True, "status": "trusted"},
        {"id": 31, "serial_number": "1A2B3C", "is_current": False, "status": "trusted"},
    ]},
    response_only=True,
)


class PublicKeyListView(APIView):
    """GET /api/v1/users/{id}/public-keys/"""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        tags=["Public Key Management"],
        summary="List a user's public keys",
        description="Every key the user has uploaded: current, old-but-still-trusted and revoked.",
        responses={200: PublicKeySerializer(many=True), 401: ERR_401,
                   403: ERR_403, 404: ERR_404},
        examples=[KEY_LIST_EXAMPLE],
    )
    def get(self, request, user_id):
        user = _target_user(request, user_id)
        qs = PublicKey.objects.filter(user=user).order_by("-uploaded_at")
        return Response({"count": qs.count(), "results": PublicKeySerializer(qs, many=True).data})


class PublicKeyUploadView(APIView):
    """POST /api/v1/users/{id}/public-key/"""

    permission_classes = [IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser]

    @extend_schema(
        tags=["Public Key Management"],
        summary="Upload a public key for a user",
        description=(
            "Adds a trusted key. Repeatable: a user keeps every key they have uploaded, "
            "so documents signed with an older key keep verifying. Uploading the same "
            "file again is idempotent and returns the existing key."
        ),
        request=PublicKeyUploadSerializer,
        responses={201: PublicKeySerializer, 200: PublicKeySerializer,
                   400: ERR_400, 401: ERR_401, 403: ERR_403,
                   404: ERR_404, 409: ERR_409},
        examples=[KEY_UPLOAD_RESULT],
    )
    def post(self, request, user_id):
        user = _target_user(request, user_id)
        serializer = PublicKeyUploadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        upload = serializer.validated_data["file"]
        raw = upload.read()
        if len(raw) > settings.KEY_FILE_MAX_BYTES:
            raise ApiError("key_file_too_large", "Key file is too large.", 400)

        fingerprint = sha256_of([raw])
        existing = PublicKey.objects.filter(user=user, fingerprint=fingerprint).first()
        if existing:
            return Response(PublicKeySerializer(existing).data, status=status.HTTP_200_OK)

        if PublicKey.objects.filter(user=user).count() >= settings.KEY_LIMIT_PER_USER:
            raise ApiError("key_limit_reached",
                           f"A user may hold at most {settings.KEY_LIMIT_PER_USER} keys.", 400)

        serial, subject, issuer, not_before, not_after = parse_key_file(raw)

        taken = PublicKey.objects.filter(serial_number=serial, revoked_at__isnull=True).first()
        if taken and taken.user_id != user.pk:
            raise ApiError("serial_already_registered",
                           "This certificate is already registered to another user.", 409)

        PublicKey.objects.filter(user=user, is_current=True).update(is_current=False)

        key = PublicKey.objects.create(
            user=user, serial_number=serial, fingerprint=fingerprint, key_data=raw,
            subject=subject, issuer=issuer, not_before=not_before, not_after=not_after,
            is_current=True, uploaded_by=request.user,
        )
        return Response(PublicKeySerializer(key).data, status=status.HTTP_201_CREATED)


class PublicKeySetCurrentView(APIView):
    """POST /api/v1/users/{id}/public-key/{key_id}/set-current/"""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        tags=["Public Key Management"],
        summary="Mark a key as the user's current key",
        description="Display only - other keys stay trusted for verification.",
        request=None,
        responses={200: PublicKeySerializer, 401: ERR_401, 403: ERR_403,
                   404: ERR_404, 409: ERR_409},
    )
    def post(self, request, user_id, pk):
        user = _target_user(request, user_id)
        key = PublicKey.objects.filter(pk=pk, user=user).first()
        if not key:
            raise ApiError("key_not_found", "No such key for this user.", 404)
        if key.revoked_at:
            raise ApiError("key_revoked", "A revoked key cannot become the current key.", 409)
        PublicKey.objects.filter(user=user, is_current=True).update(is_current=False)
        key.is_current = True
        key.save(update_fields=["is_current"])
        return Response(PublicKeySerializer(key).data)


class PublicKeyRevokeView(APIView):
    """POST /api/v1/users/{id}/public-key/{key_id}/revoke/"""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        tags=["Public Key Management"],
        summary="Revoke a public key",
        description="The only way a key stops being trusted. Verification then returns 409.",
        request=None,
        responses={200: PublicKeySerializer, 401: ERR_401, 403: ERR_403, 404: ERR_404},
    )
    def post(self, request, user_id, pk):
        _require_scope(request, "admin.keys")
        key = PublicKey.objects.filter(pk=pk, user_id=user_id).first()
        if not key:
            raise ApiError("key_not_found", "No such key for this user.", 404)
        if not key.revoked_at:
            key.revoked_at = timezone.now()
            key.is_current = False
            key.save(update_fields=["revoked_at", "is_current"])
        return Response(PublicKeySerializer(key).data)


class PublicKeyDetailView(APIView):
    """DELETE /api/v1/users/{id}/public-key/{key_id}/"""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        tags=["Public Key Management"],
        summary="Delete a public key",
        description="Only allowed for a key with no verification history (otherwise 409).",
        responses={204: None, 401: ERR_401, 403: ERR_403, 404: ERR_404, 409: ERR_409},
    )
    def delete(self, request, user_id, pk):
        _require_scope(request, "admin.keys")
        key = PublicKey.objects.filter(pk=pk, user_id=user_id).first()
        if not key:
            raise ApiError("key_not_found", "No such key for this user.", 404)
        if key.verification_logs.exists():
            raise ApiError("key_in_use",
                           "This key has verification history; revoke it instead.", 409)
        key.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
