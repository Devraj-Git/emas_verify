"""Project middleware: request ids, API no-store headers, security headers."""
import uuid

REQUEST_ID_HEADER = "X-Request-Id"


class RequestIdMiddleware:
    """Attaches a request id to every request and echoes it in the response."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.request_id = request.headers.get(REQUEST_ID_HEADER) or uuid.uuid4().hex
        response = self.get_response(request)
        response[REQUEST_ID_HEADER] = request.request_id
        return response


class ApiCacheHeadersMiddleware:
    """API responses are never cacheable (tokens and verdicts are sensitive)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.path.startswith("/api/"):
            response["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
            response["Pragma"] = "no-cache"
            response["Expires"] = "0"
            response["Referrer-Policy"] = "same-origin"
            response["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
            response["Cross-Origin-Opener-Policy"] = "same-origin"
            if request.path.startswith("/api/docs") or request.path.startswith("/api/redoc"):
                # Swagger UI / ReDoc load their assets from a CDN.
                response["Content-Security-Policy"] = (
                    "default-src 'self'; "
                    "img-src 'self' data: https://cdn.jsdelivr.net; "
                    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                    "font-src 'self' data: https://cdn.jsdelivr.net; "
                    "connect-src 'self'"
                )
        return response
