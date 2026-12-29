from django.urls import path

from .views import SerialCheckView, VerifyPdfView, VerifyTextView

urlpatterns = [
    path("verify/text/", VerifyTextView.as_view(), name="verify-text"),
    path("verify/pdf/", VerifyPdfView.as_view(), name="verify-pdf"),
    path("verify/serial/<str:serial>/", SerialCheckView.as_view(), name="verify-serial"),
]
