from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import (SpectacularAPIView, SpectacularRedocView,
                                   SpectacularSwaggerView)

from .views import postman_collection, service_index

urlpatterns = [
    path("", service_index, name="index"),
    path("api/v1/", include("accounts.urls")),
    path("api/v1/", include("keys.urls")),
    path("api/v1/", include("verification.urls")),
    path("api/postman.json", postman_collection, name="postman"),
]

if settings.DOCS_ENABLED:
    urlpatterns += [
        path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
        path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="docs"),
        path("api/redoc/", SpectacularRedocView.as_view(url_name="schema"), name="redoc"),
    ]

if settings.ADMIN_PATH:
    urlpatterns += [path(settings.ADMIN_PATH, admin.site.urls)]


def handler404(request, exception):
    """JSON 404 for API paths, Django's default page elsewhere."""
    from django.http import JsonResponse
    from django.views.defaults import page_not_found

    if request.path.startswith("/api/"):
        return JsonResponse(
            {"error": {"code": "not_found", "message": "No such endpoint."}}, status=404
        )
    return page_not_found(request, exception)
