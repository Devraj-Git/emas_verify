"""Writes one ApiAccessLog row per /api/ request (metadata only)."""
import time

from django.utils.deprecation import MiddlewareMixin

from .models import ApiAccessLog


class ApiAccessLogMiddleware(MiddlewareMixin):
    def process_request(self, request):
        request._audit_start = time.perf_counter()

    def process_response(self, request, response):
        if not request.path.startswith("/api/"):
            return response
        try:
            user = getattr(request, "user", None)
            token = getattr(request, "auth", None)
            err_code = ""
            data = getattr(response, "data", None)
            if isinstance(data, dict):
                err = data.get("error")
                if isinstance(err, dict):
                    err_code = str(err.get("code", ""))[:64]
            ApiAccessLog.objects.create(
                user=user if getattr(user, "is_authenticated", False) else None,
                token_id=getattr(token, "id", None),
                method=request.method,
                path=request.path[:255],
                status_code=getattr(response, "status_code", 0),
                duration_ms=(time.perf_counter() - getattr(request, "_audit_start", time.perf_counter())) * 1000,
                ip_address=request.META.get("REMOTE_ADDR"),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:512],
                request_id=getattr(request, "request_id", "")[:64],
                error_code=err_code,
            )
        except Exception:  # logging must never break a request
            pass
        return response
