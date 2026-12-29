from django.conf import settings
from rest_framework import serializers

from .models import PublicKey


class PublicKeySerializer(serializers.ModelSerializer):
    status = serializers.CharField(read_only=True)

    class Meta:
        model = PublicKey
        fields = ["id", "serial_number", "fingerprint", "subject", "issuer",
                  "not_before", "not_after", "is_current", "status", "revoked_at",
                  "uploaded_at"]
        read_only_fields = fields


class PublicKeyUploadSerializer(serializers.Serializer):
    file = serializers.FileField(required=True,
                                 help_text="PKCS#7 / .p7b certificate bundle (max 64 KB)")

    def validate_file(self, f):
        limit = settings.KEY_FILE_MAX_BYTES
        if f.size > limit:
            raise ValueError(f"Key file must be {limit} bytes or smaller.")
        return f
