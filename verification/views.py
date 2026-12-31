from drf_spectacular.utils import (OpenApiExample, OpenApiParameter, OpenApiResponse,
                                   extend_schema)
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.throttles import VerifyRateThrottle
from core.errors import ApiError
from keys.services import normalize_serial, resolve_any_key, resolve_trusted_key
from .serializers import (ErrorResponseSerializer, SerialStatusSerializer,
                          VerifyPdfResponseSerializer, VerifyPdfSerializer,
                          VerifyTextResponseSerializer, VerifyTextSerializer)
from .services import verify_pdf, verify_text

ERR_400 = OpenApiResponse(ErrorResponseSerializer, "Malformed input")
ERR_401 = OpenApiResponse(ErrorResponseSerializer, "Missing / invalid / expired token")
ERR_403 = OpenApiResponse(ErrorResponseSerializer, "Token lacks the required scope")
ERR_404 = OpenApiResponse(ErrorResponseSerializer, "No registered public key for that serial")
ERR_409 = OpenApiResponse(ErrorResponseSerializer, "Public key is revoked")
ERR_429 = OpenApiResponse(ErrorResponseSerializer, "Rate limit hit")

VALID_TEXT_EXAMPLE = OpenApiExample(
    "Valid signature",
    value={
        "status": "success", "valid": True, "signature_format": "cms",
        "signer": {"serial": "1A2B3C", "subject": "CN=Ram Sharma, O=Org"},
        "owner": {"user_id": 12, "username": "ram", "email": "ram@org.np",
                  "full_name": "Ram Sharma"},
        "self": True,
        "results": [{"cert_name": "Ram Sharma", "hash_ok": True, "signature_ok": True,
                     "cert_ok": True, "revoked": False, "cert_expired": False}],
    },
    response_only=True,
)

INVALID_TEXT_EXAMPLE = OpenApiExample(
    "Tampered text",
    value={
        "status": "success", "valid": False,
        "signer": {"serial": "1A2B3C", "subject": "CN=Ram Sharma, O=Org"},
        "owner": {"user_id": 12, "username": "ram", "email": "ram@org.np",
                  "full_name": "Ram Sharma"},
        "self": False,
        "results": [{"cert_name": "Ram Sharma", "hash_ok": False, "signature_ok": True,
                     "cert_ok": True, "revoked": False, "cert_expired": False}],
    },
    response_only=True,
)


SIGNED_TEXT_REQUEST = OpenApiExample(
    "Signed text request",
    value={"text": "hello signed world",
           "signed_text": "MIIF...base64 of CMS SignedData..."},
    request_only=True,
)

RAW_TEXT_REQUEST = OpenApiExample(
    "Raw signature request (no CMS wrapper)",
    value={"text": "hello signed world",
           "signed_text": "base64 of the raw SHA256withRSA signature",
           "serial": "1A2B3C"},
    request_only=True,
)

VALID_PDF_EXAMPLE = OpenApiExample(
    "Valid PDF (one signature)",
    value={
        "status": "success", "valid": True,
        "signatures": [{
            "cert_name": "Ram Sharma", "serial": "1A2B3C", "hash_ok": True,
            "signature_ok": True, "cert_ok": True, "revoked": False,
            "cert_expired": False,
            "owner": {"user_id": 12, "username": "ram", "email": "ram@org.np",
                      "full_name": "Ram Sharma"},
        }],
        "signed_by_owner": True, "self": True,
    },
    response_only=True,
)

UNSIGNED_PDF_EXAMPLE = OpenApiExample(
    "PDF with no signature (a verdict, not an error)",
    value={"status": "success", "valid": False, "signatures": [],
           "signed_by_owner": False, "self": False},
    response_only=True,
)

SERIAL_EXAMPLE = OpenApiExample(
    "Registered and trusted",
    value={"serial": "1A2B3C", "registered": True, "trusted": True,
           "user_id": 12, "is_current": True},
    response_only=True,
)


def _token(request):
    return getattr(request, "auth", None)


def _minimal_owner(request):
    """`?identity=minimal` strips signer PII from the response (default: full)."""
    return (request.query_params.get("identity") or "full").lower() in ("minimal", "min", "redacted")


def _require(request, scope):
    token = _token(request)
    if token is None or not token.has_scope(scope):
        raise ApiError("permission_denied", f"This API token lacks the {scope} scope.", 403)
    return token


class VerifyTextView(APIView):
    """POST /api/v1/verify/text/ - verify a CMS signature over plain text."""

    permission_classes = [IsAuthenticated]
    throttle_classes = [VerifyRateThrottle]

    @extend_schema(
        tags=["Text/CMS Verification"],
        summary="Verify signed text",
        description=(
            "Verifies a signature (base64) over plain text against the public key "
            "registered for the signing certificate's serial number.\n\n"
            "Two signature formats are accepted: a CMS/PKCS#7 SignedData blob, whose "
            "signing certificate is read from the signature itself, and a raw "
            "SHA256withRSA signature, which carries no certificate - send the signing "
            "certificate's `serial` with it.\n\n"
            "A failed verification is a normal verdict: `200` with `valid: false`. "
            "Non-2xx means malformed input, missing permission or an unknown/revoked key."
        ),
        request=VerifyTextSerializer,
        responses={
            200: VerifyTextResponseSerializer,
            400: ERR_400, 401: ERR_401, 403: ERR_403,
            404: ERR_404, 409: ERR_409, 429: ERR_429,
        },
        examples=[SIGNED_TEXT_REQUEST, RAW_TEXT_REQUEST, VALID_TEXT_EXAMPLE,
                  INVALID_TEXT_EXAMPLE],
        parameters=[OpenApiParameter(
            "identity", str, OpenApiParameter.QUERY,
            description="`full` (default) returns username/email/full_name of the signer; "
                        "`minimal` returns only `user_id`.",
        )],
    )
    def post(self, request):
        token = _require(request, "verify.text")
        serializer = VerifyTextSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        body = verify_text(
            text=data["text"],
            signed_text=data["signed_text"],
            serial=data.get("serial"),
            user=request.user,
            token=token,
            ip=request.META.get("REMOTE_ADDR"),
            minimal_owner=_minimal_owner(request),
        )
        return Response(body)


class VerifyPdfView(APIView):
    """POST /api/v1/verify/pdf/ - verify the signatures embedded in a PDF."""

    permission_classes = [IsAuthenticated]
    throttle_classes = [VerifyRateThrottle]
    parser_classes = [MultiPartParser, FormParser]

    @extend_schema(
        tags=["PDF Verification"],
        summary="Verify a signed PDF",
        description=(
            "Verifies every signature in the uploaded PDF, in document order. Each "
            "signature resolves its own public key by the certificate serial inside it, "
            "so documents signed with an older (still trusted) key keep verifying.\n\n"
            "A valid PDF with no signature returns `200` with `valid: false` and an empty "
            "`signatures` list. If one signature cannot be attributed to a registered "
            "key its entry carries `verifiable: false` and an `error_code` instead of "
            "owner details; the other signatures are still reported."
        ),
        request=VerifyPdfSerializer,
        responses={
            200: VerifyPdfResponseSerializer,
            400: ERR_400, 401: ERR_401, 403: ERR_403,
            404: ERR_404, 409: ERR_409, 429: ERR_429,
        },
        examples=[VALID_PDF_EXAMPLE, UNSIGNED_PDF_EXAMPLE],
        parameters=[OpenApiParameter(
            "identity", str, OpenApiParameter.QUERY,
            description="`full` (default) returns username/email/full_name of the signer; "
                        "`minimal` returns only `user_id`.",
        )],
    )
    def post(self, request):
        token = _require(request, "verify.pdf")
        serializer = VerifyPdfSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        upload = serializer.validated_data["pdf_data"]
        body = verify_pdf(
            pdf_bytes=upload.read(),
            user=request.user,
            token=token,
            ip=request.META.get("REMOTE_ADDR"),
            minimal_owner=_minimal_owner(request),
        )
        return Response(body)


class SerialCheckView(APIView):
    """GET /api/v1/verify/serial/<serial>/ - is this certificate registered?"""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        tags=["Verification Results"],
        summary="Check a certificate serial",
        description="Returns whether a trusted public key is registered for this serial.",
        responses={200: SerialStatusSerializer, 401: ERR_401, 403: ERR_403},
        examples=[SERIAL_EXAMPLE],
    )
    def get(self, request, serial):
        _require(request, "verify.text")
        norm = normalize_serial(serial)
        key = resolve_trusted_key(norm)
        if key is not None:
            return Response({
                "serial": norm, "registered": True, "trusted": True,
                "user_id": key.user_id, "is_current": key.is_current,
                "not_before": key.not_before, "not_after": key.not_after,
            })
        old = resolve_any_key(norm)
        if old is not None:
            return Response({
                "serial": norm, "registered": True, "trusted": False,
                "revoked": True, "user_id": old.user_id,
            })
        return Response({"serial": norm, "registered": False, "trusted": False})
