"""Uniform JSON error envelope for the whole API (plan.md §7.7)."""
import logging

from rest_framework import exceptions as drf_exceptions

from .errors import ApiError  # re-exported for convenience
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_exception_handler

logger = logging.getLogger(__name__)


def _envelope(code: str, message, request, status_code: int):
    body = {"error": {"code": code, "message": message}}
    request_id = getattr(request, "request_id", None)
    if request_id:
        body["error"]["request_id"] = request_id
    return Response(body, status=status_code)


def api_exception_handler(exc, context):
    request = context.get("request")
    response = drf_exception_handler(exc, context)

    if response is None:
        # Unexpected exception -> 500, never a traceback in the body.
        logger.exception("Unhandled error on %s %s", getattr(request, "method", "?"),
                         getattr(request, "path", "?"))
        return _envelope("internal_error", "An unexpected error occurred.", request, 500)

    if isinstance(exc, ApiError):
        return _envelope(exc.code, str(exc.detail), request, exc.status_code)

    detail = response.data
    if isinstance(detail, dict) and "detail" in detail and len(detail) == 1:
        detail = detail["detail"]
    elif isinstance(detail, dict) and "error" in detail and isinstance(detail["error"], dict):
        # already an envelope
        return response

    code = {
        400: "invalid_request",
        401: "unauthorized",
        403: "permission_denied",
        404: "not_found",
        405: "method_not_allowed",
        429: "throttled",
    }.get(response.status_code, "error")

    return _envelope(code, detail, request, response.status_code)
