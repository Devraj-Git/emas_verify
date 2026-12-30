from rest_framework import serializers


class ErrorDetailSerializer(serializers.Serializer):
    code = serializers.CharField(help_text="Stable machine-readable error code")
    message = serializers.CharField(help_text="Human-readable message")
    request_id = serializers.CharField(required=False)


class ErrorResponseSerializer(serializers.Serializer):
    error = ErrorDetailSerializer()


class VerifyTextSerializer(serializers.Serializer):
    text = serializers.CharField(required=True,
                                 help_text="The exact plaintext that was signed")
    signed_text = serializers.CharField(required=True,
                                        help_text="Base64 of the CMS/PKCS#7 SignedData")


class VerifyPdfSerializer(serializers.Serializer):
    pdf_data = serializers.FileField(required=True, help_text="Signed PDF (max 25 MB)")


class VerificationResultSerializer(serializers.Serializer):
    cert_name = serializers.CharField()
    hash_ok = serializers.BooleanField()
    signature_ok = serializers.BooleanField()
    cert_ok = serializers.BooleanField(help_text="Chains to a trusted issuer and not revoked")
    revoked = serializers.BooleanField()
    cert_expired = serializers.BooleanField(help_text="Certificate is expired now")


class OwnerSerializer(serializers.Serializer):
    user_id = serializers.IntegerField()
    username = serializers.CharField()
    email = serializers.EmailField()
    full_name = serializers.CharField()


class SignerSerializer(serializers.Serializer):
    serial = serializers.CharField(help_text="Normalized certificate serial (uppercase hex)")
    subject = serializers.CharField()


class VerifyTextResponseSerializer(serializers.Serializer):
    status = serializers.CharField()
    valid = serializers.BooleanField(help_text="True when all checks pass")
    kind = serializers.CharField(help_text="text")
    verification_id = serializers.CharField(help_text="Traceable id of this verification")
    verified_at = serializers.DateTimeField(help_text="Server time of the verification")
    signer = SignerSerializer()
    owner = OwnerSerializer()
    self = serializers.BooleanField(help_text="The token owner owns the signing key")
    results = VerificationResultSerializer(many=True)


class PdfSignatureSerializer(serializers.Serializer):
    cert_name = serializers.CharField()
    serial = serializers.CharField()
    hash_ok = serializers.BooleanField()
    signature_ok = serializers.BooleanField()
    cert_ok = serializers.BooleanField()
    revoked = serializers.BooleanField()
    cert_expired = serializers.BooleanField()
    owner = OwnerSerializer()


class VerifyPdfResponseSerializer(serializers.Serializer):
    status = serializers.CharField()
    valid = serializers.BooleanField(help_text="True when every signature passes")
    kind = serializers.CharField(help_text="pdf")
    verification_id = serializers.CharField(help_text="Traceable id of this verification")
    verified_at = serializers.DateTimeField(help_text="Server time of the verification")
    signatures = PdfSignatureSerializer(many=True)
    signed_by_owner = serializers.BooleanField(help_text="All signatures belong to one user")
    self = serializers.BooleanField()


class SerialStatusSerializer(serializers.Serializer):
    serial = serializers.CharField()
    registered = serializers.BooleanField()
    trusted = serializers.BooleanField()
    user_id = serializers.IntegerField(required=False)
    revoked = serializers.BooleanField(required=False)
    is_current = serializers.BooleanField(required=False)
    not_before = serializers.DateTimeField(required=False)
    not_after = serializers.DateTimeField(required=False)
