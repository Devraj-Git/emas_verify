"""The ApiError type - kept free of heavy imports to avoid import cycles."""
from rest_framework import exceptions as drf_exceptions


class ApiError(drf_exceptions.APIException):
    """Business error with a stable machine-readable code."""

    def __init__(self, code: str, message: str, status_code: int = 400):
        self.code = code
        self.detail = message
        self.status_code = status_code
