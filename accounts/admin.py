"""Django admin for accounts: users and API tokens."""
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import ApiToken, User

admin.site.site_header = "EMAS Verify — Administration"
admin.site.site_title = "EMAS Verify Admin"
admin.site.index_title = "Service data"


@admin.register(User)
class EmasUserAdmin(UserAdmin):
    list_display = ("id", "username", "email", "full_name", "is_active",
                    "is_service_admin", "is_staff", "is_superuser", "date_joined")
    list_filter = ("is_active", "is_staff", "is_superuser", "is_service_admin")
    search_fields = ("username", "email", "full_name")
    ordering = ("-id",)
    readonly_fields = ("created_at", "updated_at", "last_login", "date_joined")


@admin.register(ApiToken)
class ApiTokenAdmin(admin.ModelAdmin):
    """Read-only view of issued keys. The secret is never stored or shown."""

    list_display = ("token_prefix", "user", "description", "scopes",
                    "created_at", "last_used_at", "expires_at", "revoked_at")
    list_filter = ("revoked_at", "created_at")
    search_fields = ("token_prefix", "user__username", "user__email", "description")
    readonly_fields = ("id", "user", "token_prefix", "scopes", "description",
                       "created_at", "last_used_at", "expires_at", "revoked_at")
    exclude = ("token_hash",)
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        # Tokens are issued through the API (POST /api/v1/tokens/).
        return False

    def has_change_permission(self, request, obj=None):
        return False
