from django.urls import path

from .views import (PublicKeyDetailView, PublicKeyListView, PublicKeyRevokeView,
                    PublicKeySetCurrentView, PublicKeyUploadView)

urlpatterns = [
    path("users/<int:user_id>/public-key/", PublicKeyUploadView.as_view(), name="key-upload"),
    path("users/<int:user_id>/public-keys/", PublicKeyListView.as_view(), name="key-list"),
    path("users/<int:user_id>/public-key/<int:pk>/set-current/",
         PublicKeySetCurrentView.as_view(), name="key-set-current"),
    path("users/<int:user_id>/public-key/<int:pk>/revoke/",
         PublicKeyRevokeView.as_view(), name="key-revoke"),
    path("users/<int:user_id>/public-key/<int:pk>/",
         PublicKeyDetailView.as_view(), name="key-detail"),
]
