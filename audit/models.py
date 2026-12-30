import uuid

from django.conf import settings
from django.db import models


class ApiAccessLog(models.Model):
    """Metadata only - request bodies are never stored (plan.md §7.8)."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.SET_NULL, related_name="api_access_logs")
    token_id = models.UUIDField(null=True, blank=True)
    method = models.CharField(max_length=10)
    path = models.TextField()
    status_code = models.IntegerField()
    duration_ms = models.FloatField(null=True, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    request_id = models.CharField(max_length=64, blank=True)
    error_code = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["-created_at"], name="audit_log_created_idx")]

    def __str__(self):
        return f"{self.method} {self.path} -> {self.status_code}"


class VerificationLog(models.Model):
    KIND_TEXT = "text"
    KIND_PDF = "pdf"
    KIND_CHOICES = [(KIND_TEXT, "Text"), (KIND_PDF, "PDF")]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.SET_NULL, related_name="verification_logs")
    token_id = models.UUIDField(null=True, blank=True)
    kind = models.CharField(max_length=8, choices=KIND_CHOICES)
    verification_id = models.CharField(max_length=40, blank=True, db_index=True)
    serial_number = models.CharField(max_length=64, blank=True)
    public_key = models.ForeignKey("keys.PublicKey", null=True, blank=True,
                                  on_delete=models.SET_NULL, related_name="verification_logs")
    valid = models.BooleanField(default=False)
    hash_ok = models.BooleanField(default=False)
    signature_ok = models.BooleanField(default=False)
    cert_ok = models.BooleanField(default=False)
    revoked = models.BooleanField(default=False)
    cert_expired = models.BooleanField(default=False)
    duration_ms = models.FloatField(null=True, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.kind} {self.serial_number} valid={self.valid}"
