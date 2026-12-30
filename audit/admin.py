"""Django admin for audit trails (read-only)."""
from django.contrib import admin

from .models import ApiAccessLog, VerificationLog


class ReadOnlyAdmin(admin.ModelAdmin):
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser


@admin.register(VerificationLog)
class VerificationLogAdmin(ReadOnlyAdmin):
    list_display = ("id", "created_at", "kind", "serial_number", "valid",
                    "hash_ok", "signature_ok", "cert_ok", "revoked", "cert_expired",
                    "duration_ms", "user")
    list_filter = ("kind", "valid", "revoked", "cert_expired")
    search_fields = ("serial_number", "verification_id", "user__username", "user__email")
    ordering = ("-created_at",)
    readonly_fields = ("verification_id", "kind", "serial_number", "public_key",
                       "user", "token_id", "valid", "hash_ok", "signature_ok",
                       "cert_ok", "revoked", "cert_expired", "duration_ms",
                       "ip_address", "created_at")


@admin.register(ApiAccessLog)
class ApiAccessLogAdmin(ReadOnlyAdmin):
    list_display = ("id", "created_at", "method", "path", "status_code",
                    "duration_ms", "user", "error_code")
    list_filter = ("method", "status_code")
    search_fields = ("path", "request_id", "user__username", "error_code")
    ordering = ("-created_at",)
    readonly_fields = ("user", "token_id", "method", "path", "status_code",
                       "duration_ms", "ip_address", "user_agent", "request_id",
                       "error_code", "created_at")
