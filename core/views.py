from django.http import JsonResponse
from django.views.decorators.http import require_GET


@require_GET
def service_index(request):
    """Small JSON directory for the service root (the API lives under /api/v1/)."""
    base = request.build_absolute_uri("/").rstrip("/")
    return JsonResponse({
        "service": "EMAS Verify",
        "version": "1.0.0",
        "docs": f"{base}/api/docs/",
        "redoc": f"{base}/api/redoc/",
        "schema": f"{base}/api/schema/",
        "health": f"{base}/api/v1/health/",
        "endpoints": {
            "verify_text": f"{base}/api/v1/verify/text/",
            "verify_pdf": f"{base}/api/v1/verify/pdf/",
            "verify_serial": f"{base}/api/v1/verify/serial/<serial>/",
            "users": f"{base}/api/v1/users/",
            "tokens": f"{base}/api/v1/tokens/",
            "me": f"{base}/api/v1/me/",
        },
        "auth": "Authorization: Token <uuid>",
    })
