from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from drf_spectacular.utils import OpenApiExample, extend_schema, extend_schema_view

from core.exceptions import ApiError
from .models import ApiToken
from .permissions import HasScope, IsSelfOrScope
from .services import new_api_key
from .serializers import (
    ApiTokenCreateSerializer,
    ApiTokenSerializer,
    ApiTokenWithSecretSerializer,
    MeSerializer,
    UserSerializer,
)

User = get_user_model()


USER_CREATE_EXAMPLE = OpenApiExample(
    "Register a signer",
    value={"username": "ram", "email": "ram@org.np", "full_name": "Ram Sharma",
           "password": "<at least 8 characters>"},
    request_only=True,
)

TOKEN_CREATE_EXAMPLE = OpenApiExample(
    "Issue a scoped key",
    value={"user_id": 12, "scopes": ["verify.text", "verify.pdf"],
           "description": "ERP integration", "expires_at": "2027-01-01T00:00:00Z"},
    request_only=True,
)

TOKEN_CREATED_EXAMPLE = OpenApiExample(
    "Key created (secret shown once)",
    value={"id": "6f1d2c3b-8a44-4b21-9a0b-1c2d3e4f5a6b",
           "token": "abcdef0123456789abcdef0123456789",
           "token_prefix": "abcdef01", "scopes": ["verify.text", "verify.pdf"],
           "description": "ERP integration", "expires_at": None, "revoked_at": None},
    response_only=True,
)

ME_EXAMPLE = OpenApiExample(
    "Current token",
    value={"id": 12, "username": "ram", "email": "ram@org.np", "full_name": "Ram Sharma",
           "is_service_admin": False, "scopes": ["verify.text", "verify.pdf"]},
    response_only=True,
)


@extend_schema_view(
    list=extend_schema(tags=["User Management"], summary="List users"),
    retrieve=extend_schema(tags=["User Management"], summary="Retrieve a user"),
    create=extend_schema(tags=["User Management"], summary="Register a user",
                         examples=[USER_CREATE_EXAMPLE]),
    partial_update=extend_schema(tags=["User Management"], summary="Update a user"),
)


class UserViewSet(viewsets.ModelViewSet):
    """User registration and management (API only)."""

    queryset = User.objects.all().order_by("id")
    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated, HasScope]
    required_scope = "admin.users"
    admin_scope = "admin.users"
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_permissions(self):
        if self.action in ("retrieve", "partial_update"):
            return [IsAuthenticated(), IsSelfOrScope()]
        return [IsAuthenticated(), HasScope()]

    @extend_schema(tags=["User Management"], summary="Set a user's password", request=None,
                   responses={200: None})
    @action(detail=True, methods=["post"], url_path="set-password")
    def set_password(self, request, pk=None):
        user = self.get_object()
        password = (request.data or {}).get("password") or ""
        if len(password) < 8:
            raise ApiError("weak_password", "Password must be at least 8 characters.", 400)
        user.set_password(password)
        user.save(update_fields=["password", "updated_at"])
        return Response({"status": "ok"}, status=status.HTTP_200_OK)


@extend_schema_view(
    list=extend_schema(tags=["Authentication & API Tokens"], summary="List API keys"),
    retrieve=extend_schema(tags=["Authentication & API Tokens"], summary="Retrieve an API key"),
)
class ApiTokenViewSet(viewsets.ModelViewSet):
    """Issue / list / revoke API keys. The secret is returned once, at creation."""

    queryset = ApiToken.objects.all()
    serializer_class = ApiTokenSerializer
    permission_classes = [IsAuthenticated, HasScope]
    required_scope = "admin.tokens"
    http_method_names = ["get", "post", "delete", "head", "options"]

    def get_queryset(self):
        qs = ApiToken.objects.select_related("user")
        token = getattr(self.request, "auth", None)
        if token is not None and token.has_scope("admin.tokens"):
            return qs
        return qs.filter(user=self.request.user)

    @extend_schema(tags=["Authentication & API Tokens"], summary="Issue an API key",
                   request=ApiTokenCreateSerializer,
                   responses={201: ApiTokenWithSecretSerializer},
                   examples=[TOKEN_CREATE_EXAMPLE, TOKEN_CREATED_EXAMPLE],
                   description="The plaintext key is returned once and never again.")
    def create(self, request, *args, **kwargs):
        serializer = ApiTokenCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        user_id = data.get("user_id")
        if user_id:
            try:
                user = User.objects.get(pk=user_id)
            except User.DoesNotExist:
                raise ApiError("user_not_found", "No such user.", 404)
        else:
            user = request.user

        token, plain = new_api_key(
            user=user,
            scopes=data["scopes"],
            description=data.get("description", ""),
            expires_at=data.get("expires_at"),
        )
        body = ApiTokenSerializer(token).data
        body["token"] = plain
        return Response(body, status=status.HTTP_201_CREATED)

    @extend_schema(tags=["Authentication & API Tokens"], summary="Revoke an API key",
                   responses={204: None, 200: None})
    def destroy(self, request, *args, **kwargs):
        token = self.get_object()
        if token.is_revoked:
            return Response({"status": "already_revoked"}, status=status.HTTP_200_OK)
        token.revoked_at = timezone.now()
        token.save(update_fields=["revoked_at"])
        return Response(status=status.HTTP_204_NO_CONTENT)


class MeView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(tags=["User Management"], summary="Who am I / what scopes do I have",
                   responses={200: MeSerializer}, examples=[ME_EXAMPLE])

    def get(self, request):
        token = getattr(request, "auth", None)
        return Response(MeSerializer({
            "id": request.user.id,
            "username": request.user.username,
            "email": request.user.email,
            "full_name": request.user.full_name,
            "is_service_admin": request.user.is_service_admin,
            "scopes": list(getattr(token, "scopes", []) or []),
        }).data)


class HealthView(APIView):
    """Liveness: the process is up. Says nothing about dependencies."""

    authentication_classes = []
    permission_classes = [AllowAny]

    @extend_schema(tags=["System Health"], summary="Liveness probe",
                   description="Returns 200 while the application process is running.",
                   auth=[], responses={200: None})
    def get(self, request):
        return Response({"status": "ok", "service": "dsigner-verify", "version": "1.2.0"})


class HealthReadyView(APIView):
    """Readiness: the service can serve requests (database reachable)."""

    authentication_classes = []
    permission_classes = [AllowAny]

    @extend_schema(tags=["System Health"], summary="Readiness probe",
                   description="Checks the database connection. 200 when ready, 503 when degraded.",
                   auth=[], responses={200: None, 503: None})
    def get(self, request):
        from django.db import connection

        checks = {}
        ready = True
        try:
            with connection.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
            checks["database"] = "ok"
        except Exception:
            checks["database"] = "unavailable"
            ready = False

        return Response(
            {"status": "ready" if ready else "degraded", "checks": checks},
            status=200 if ready else 503,
        )
