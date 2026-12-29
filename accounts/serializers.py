from django.contrib.auth import get_user_model
from rest_framework import serializers

from .models import ApiToken

User = get_user_model()


class UserSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=True, min_length=8)

    class Meta:
        model = User
        fields = ["id", "username", "email", "full_name", "password", "is_active",
                  "is_service_admin", "created_at"]
        read_only_fields = ["id", "created_at", "is_service_admin"]

    def create(self, validated_data):
        password = validated_data.pop("password")
        user = User(**validated_data)
        user.set_password(password)
        user.save()
        return user

    def update(self, instance, validated_data):
        password = validated_data.pop("password", None)
        for attr, value in validated_data.items():
            setattr(instance, attr, value)
        if password:
            instance.set_password(password)
        instance.save()
        return instance


class UserPublicSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "username", "email", "full_name", "is_active"]


class ApiTokenSerializer(serializers.ModelSerializer):
    """List/serialise tokens WITHOUT the secret (it exists only at creation)."""

    class Meta:
        model = ApiToken
        fields = ["id", "token_prefix", "scopes", "description", "created_at",
                  "last_used_at", "expires_at", "revoked_at"]
        read_only_fields = fields


class ApiTokenCreateSerializer(serializers.Serializer):
    user_id = serializers.IntegerField(required=False)
    scopes = serializers.ListField(child=serializers.CharField(max_length=64),
                                   allow_empty=False)
    description = serializers.CharField(max_length=255, required=False, allow_blank=True)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)


class MeSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    username = serializers.CharField()
    email = serializers.EmailField()
    full_name = serializers.CharField()
    is_service_admin = serializers.BooleanField()
    scopes = serializers.ListField(child=serializers.CharField())


class ApiTokenWithSecretSerializer(ApiTokenSerializer):
    """Same as ApiTokenSerializer plus the plaintext key (returned only once)."""

    token = serializers.CharField(read_only=True,

                                  help_text="The API key. Shown only in this response.")

    class Meta(ApiTokenSerializer.Meta):
        fields = ["id", "token", "token_prefix", "scopes", "description",
                  "created_at", "last_used_at", "expires_at", "revoked_at"]
