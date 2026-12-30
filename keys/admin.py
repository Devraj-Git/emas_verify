"""Django admin for public keys."""
from django.contrib import admin
from django.utils import timezone

from .models import PublicKey


@admin.register(PublicKey)
class PublicKeyAdmin(admin.ModelAdmin):
    list_display = ("id", "serial_number", "user", "status", "is_current",
                    "not_after", "revoked_at", "uploaded_at")
    list_filter = ("is_current", "revoked_at")
    search_fields = ("serial_number", "user__username", "user__email", "subject", "issuer")
    readonly_fields = ("user", "serial_number", "fingerprint", "subject", "issuer",
                       "not_before", "not_after", "uploaded_at", "uploaded_by")
    exclude = ("key_data",)
    ordering = ("-uploaded_at",)
    actions = ["revoke_selected"]

    @admin.display(description="Status")
    def status(self, obj):
        return obj.status

    def has_add_permission(self, request):
        # Keys are uploaded through the API (POST /api/v1/users/{id}/public-key/).
        return False

    @admin.action(description="Revoke selected public keys")
    def revoke_selected(self, request, queryset):
        updated = queryset.filter(revoked_at__isnull=True).update(
            revoked_at=timezone.now(), is_current=False
        )
        self.message_user(request, f"{updated} key(s) revoked.")
