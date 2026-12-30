from django.urls import include, path
from rest_framework.routers import SimpleRouter

from .views import (ApiTokenViewSet, HealthReadyView, HealthView, MeView,
                    UserViewSet)

router = SimpleRouter()
router.register("users", UserViewSet, basename="user")
router.register("tokens", ApiTokenViewSet, basename="token")

urlpatterns = [
    path("me/", MeView.as_view(), name="me"),
    path("health/", HealthView.as_view(), name="health"),
    path("health/ready/", HealthReadyView.as_view(), name="health-ready"),
    path("", include(router.urls)),
]
