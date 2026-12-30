"""Django admin for accounts: users and API tokens."""
from django.contrib import admin, messages
from django.contrib.auth.admin import UserAdmin

from .models import ApiToken, User

admin.site.site_header = "Dsigner Verify — Administration"
admin.site.site_title = "Dsigner Verify Admin"
admin.site.index_title = "Service data"


@admin.register(User)
class DsignerUserAdmin(UserAdmin):
    list_display = ("id", "username", "email", "full_name", "is_active",
                    "is_service_admin", "is_staff", "is_superuser", "date_joined")
    list_filter = ("is_active", "is_staff", "is_superuser", "is_service_admin")
    search_fields = ("username", "email", "full_name")
    ordering = ("-id",)
    readonly_fields = ("created_at", "updated_at", "last_login", "date_joined")
    actions = ["issue_api_key"]

    @admin.action(description="Issue a new API key (the secret is shown once)")
    def issue_api_key(self, request, queryset):
        from accounts.services import new_api_key

        created = []
        for user in queryset:
            token, plain = new_api_key(
                user=user,
                scopes=["verify.text", "verify.pdf"],
                description="issued from the Django admin",
            )
            created.append(f"{user.username} → {plain}  (id {token.id}, prefix {token.token_prefix})")
        self.message_user(
            request,
            "Copy these now - they cannot be displayed again: " + "; ".join(created),
            level=messages.WARNING,
        )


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

    def changelist_view(self, request, extra_context=None):
        messages.info(
            request,
            "API keys are stored as a SHA-256 hash, so an existing secret cannot be "
            "displayed again. To get a key: select users in the Users list and run "
            "“Issue a new API key”, or call POST /api/v1/tokens/.",
        )
        return super().changelist_view(request, extra_context)

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser
