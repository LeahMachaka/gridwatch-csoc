from types import SimpleNamespace

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver

from events.audit import LOGIN, LOGIN_FAILED, LOGOUT, audit_log


@receiver(user_logged_in, dispatch_uid="events.audit_login")
def audit_login(sender, request, user, **kwargs):
    audit_log(
        _request_with_user(request, user),
        LOGIN,
        obj=user,
    )


@receiver(user_logged_out, dispatch_uid="events.audit_logout")
def audit_logout(sender, request, user, **kwargs):
    audit_log(
        _request_with_user(request, user),
        LOGOUT,
        obj=user,
    )


@receiver(user_login_failed, dispatch_uid="events.audit_login_failed")
def audit_login_failed(sender, credentials, request, **kwargs):
    username = credentials.get("username", "")
    if not isinstance(username, str):
        username = str(username)
    audit_log(request, LOGIN_FAILED, username=username[:150])


def _request_with_user(request, user):
    return SimpleNamespace(
        user=user,
        META=getattr(request, "META", {}) if request is not None else {},
    )
