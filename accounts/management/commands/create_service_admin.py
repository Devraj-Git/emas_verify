from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from accounts.services import new_api_key

User = get_user_model()


class Command(BaseCommand):
    help = "Create (or reuse) a service admin and print a new API token once."

    def add_arguments(self, parser):
        parser.add_argument("--email", required=True)
        parser.add_argument("--username", default="")
        parser.add_argument("--password", default="")

    def handle(self, *args, **options):
        email = options["email"]
        username = options["username"] or email.split("@")[0]
        user, created = User.objects.get_or_create(
            email=email, defaults={"username": username, "is_staff": True,
                                   "is_superuser": True, "is_service_admin": True}
        )
        if created and options["password"]:
            user.set_password(options["password"])
            user.save()
        if not user.is_service_admin:
            user.is_service_admin = True
            user.save(update_fields=["is_service_admin"])

        token, plain = new_api_key(user=user, scopes=["*"], description="bootstrap admin")
        self.stdout.write(self.style.SUCCESS(
            f"user id={user.id} email={user.email}\n"
            f"token id={token.id} prefix={token.token_prefix}\n"
            f"Authorization: Token {plain}\n"
            "Store this now - it is not shown again."
        ))
