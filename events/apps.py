import logging

from django.apps import AppConfig
from django.db.models.signals import post_migrate

from events.roles import ROLE_PERMISSIONS

logger = logging.getLogger(__name__)


def sync_role_groups(sender, using, **kwargs):
    from django.contrib.auth.models import Group, Permission

    for role, permission_names in ROLE_PERMISSIONS.items():
        group, _ = Group.objects.using(using).get_or_create(name=role)
        permissions = []
        for permission_name in permission_names:
            app_label, codename = permission_name.split(".", 1)
            permission = (
                Permission.objects.using(using)
                .filter(content_type__app_label=app_label, codename=codename)
                .first()
            )
            if permission is None:
                logger.debug(
                    "Skipping unavailable role permission %s for group %s",
                    permission_name,
                    role,
                )
                continue
            permissions.append(permission)
        group.permissions.set(permissions)


class EventsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "events"

    def ready(self):
        from events import audit_signals  # noqa: F401

        post_migrate.connect(
            sync_role_groups,
            sender=self,
            dispatch_uid="events.sync_role_groups",
        )
