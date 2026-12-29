from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import (SpectacularAPIView, SpectacularRedocView,
                                   SpectacularSwaggerView)

urlpatterns = [
    path("api/v1/", include("accounts.urls")),
    path("api/v1/", include("keys.urls")),
    path("api/v1/", include("verification.urls")),
]

if settings.DOCS_ENABLED:
    urlpatterns += [
        path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
        path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="docs"),
        path("api/redoc/", SpectacularRedocView.as_view(url_name="schema"), name="redoc"),
    ]

if settings.ADMIN_PATH:
    urlpatterns += [path(settings.ADMIN_PATH, admin.site.urls)]
