import json
from pathlib import Path

from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET


def _index_payload(request):
    base = request.build_absolute_uri("/").rstrip("/")
    return {
        "service": "Dsigner Verify",
        "version": "1.2.0",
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


@require_GET
def postman_collection(request):
    """Downloadable Postman collection (v2.1) for the API."""
    path = Path(settings.BASE_DIR) / "docs" / "postman_collection.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return JsonResponse(
            {"error": {"code": "not_found", "message": "Collection not available."}},
            status=404,
        )
    response = JsonResponse(data, json_dumps_params={"indent": 2})
    response["Content-Disposition"] = 'attachment; filename="dsigner-verify.postman_collection.json"'
    return response
