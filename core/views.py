from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET


def _index_payload(request):
    base = request.build_absolute_uri("/").rstrip("/")
    return {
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
    }


@require_GET
def service_index(request):
    """Developer documentation at `/`.

    Browsers get the HTML page; API clients can ask for JSON with
    `?format=json` or an `Accept: application/json` header.
    """
    wants_json = (
        request.GET.get("format") == "json"
        or "application/json" in request.headers.get("Accept", "")
    )
    if wants_json:
        return JsonResponse(_index_payload(request))

    return render(request, "service_docs.html", {
        "base": request.build_absolute_uri("/").rstrip("/"),
        "docs_enabled": getattr(settings, "DOCS_ENABLED", True),
    })
