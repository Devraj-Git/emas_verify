from .models import ApiToken


def new_api_key(user, scopes, description="", expires_at=None):
    """Create an API key: returns (ApiToken row, plaintext once)."""
    return ApiToken.issue(user=user, scopes=scopes, description=description or "",
                          expires_at=expires_at)
