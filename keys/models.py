from django.conf import settings
from django.db import models
from django.db.models import Q


class PublicKey(models.Model):
    """A trusted public key (certificate bundle) belonging to a user.

    Every row with revoked_at IS NULL is trusted for verification - a user may
    hold as many as they need (old + new private keys). is_current is display
    only and plays no part in verification.
    """

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                             related_name="public_keys")
    serial_number = models.CharField(max_length=64, db_index=True)
    fingerprint = models.CharField(max_length=64)
    # The raw .p7b bytes live in the database: serverless deployments have no
    # persistent local disk, and a key is only a few kilobytes.
    key_data = models.BinaryField(default=b"", help_text="Raw PKCS#7 certificate bundle")
    subject = models.CharField(max_length=255, blank=True)
    issuer = models.CharField(max_length=255, blank=True)
    not_before = models.DateTimeField(null=True, blank=True)
    not_after = models.DateTimeField(null=True, blank=True)
    is_current = models.BooleanField(default=False)
    revoked_at = models.DateTimeField(null=True, blank=True)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="uploaded_keys")
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at"]
        constraints = [
            models.UniqueConstraint(fields=["serial_number"],
                                    condition=Q(revoked_at__isnull=True),
                                    name="uniq_trusted_serial"),
            models.UniqueConstraint(fields=["user"], condition=Q(is_current=True),
                                    name="one_current_key_per_user"),
            models.UniqueConstraint(fields=["user", "fingerprint"],
                                    name="uniq_user_fingerprint"),
        ]
        indexes = [
            models.Index(fields=["serial_number"], condition=Q(revoked_at__isnull=True),
                         name="idx_trusted_serial"),
        ]

    def __str__(self):
        state = "revoked" if self.revoked_at else "trusted"
        return f"{self.serial_number} ({self.user_id}) {state}"

    @property
    def is_trusted(self) -> bool:
        return self.revoked_at is None

    @property
    def is_expired(self) -> bool:
        from django.utils import timezone
        return bool(self.not_after and self.not_after <= timezone.now())

    @property
    def status(self) -> str:
        if self.revoked_at:
            return "revoked"
        return "expired" if self.is_expired else "trusted"
