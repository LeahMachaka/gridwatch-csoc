import getpass

from django.contrib.auth import get_user_model, password_validation
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from events.audit import USER_CREATED, audit_log

ROLE_GROUPS = {
    "viewer": "Viewer",
    "analyst": "Analyst",
    "admin": "Admin",
}


class Command(BaseCommand):
    help = "Create a user and assign a GridWatch role."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument(
            "--role",
            required=True,
            choices=ROLE_GROUPS,
        )
        parser.add_argument("--email", default="")

    def handle(self, *args, **options):
        username = options["username"]
        role = options["role"]
        email = options["email"]
        user_model = get_user_model()

        if user_model.objects.filter(username=username).exists():
            raise CommandError(f"A user named {username!r} already exists.")

        password = getpass.getpass("Password: ")
        password_again = getpass.getpass("Password (again): ")
        if password != password_again:
            raise CommandError("The passwords did not match.")

        user = user_model(username=username, email=email)
        try:
            password_validation.validate_password(password, user=user)
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages)) from exc

        user.set_password(password)
        user.is_staff = role == "admin"
        user.save()
        group = Group.objects.get(name=ROLE_GROUPS[role])
        user.groups.add(group)
        audit_log(None, USER_CREATED, obj=user)
        self.stdout.write(self.style.SUCCESS("User created."))
