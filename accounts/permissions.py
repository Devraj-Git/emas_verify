"""Scope enforcement: one place decides which scope an endpoint needs."""
from rest_framework.permissions import BasePermission


class HasScope(BasePermission):
    """View declares ``required_scope``. The token must carry it (or `*`)."""

    message = "This API token does not have the required scope."

    def has_permission(self, request, view):
        token = request.auth
        if token is None or not hasattr(token, "has_scope"):
            return False

        required = getattr(view, "required_scope", None)
        action = getattr(request, "method", "").upper()
        if required is None:
            required_map = getattr(view, "scope_map", None) or {}
            required = required_map.get(action)
        if required is None:
            return False

        return token.has_scope(required)


class IsSelfOrScope(BasePermission):
    """Object permission: own object, or the admin scope."""

    message = "You may only access your own resources."

    def has_permission(self, request, view):
        return True

    def has_object_permission(self, request, view, obj):
        user = request.user
        token = request.auth
        if getattr(user, "is_superuser", False):
            return True
        if getattr(obj, "user_id", None) == getattr(user, "id", None):
            return True
        if getattr(obj, "pk", None) == getattr(user, "id", None):
            return True
        admin_scope = getattr(view, "admin_scope", "admin.keys")
        return bool(token and token.has_scope(admin_scope))
