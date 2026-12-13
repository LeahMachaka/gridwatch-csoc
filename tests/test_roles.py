from io import StringIO
from unittest.mock import Mock, call

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management import call_command
from django.core.management.base import CommandError
from django.urls import reverse

from events.roles import ROLE_PERMISSIONS, user_role


@pytest.mark.django_db
def test_role_groups_exist_with_expected_permissions():
    expected_by_role = {
        "Viewer": {
            "events.view_event",
            "events.view_device",
            "events.view_alert",
            "events.view_case",
            "events.view_casenote",
        },
        "Analyst": {
            "events.view_event",
            "events.view_device",
            "events.view_alert",
            "events.view_case",
            "events.view_casenote",
            "events.change_alert",
            "events.add_case",
            "events.change_case",
            "events.add_casenote",
            "events.export_report",
            "events.view_system_health",
        },
        "Admin": {
            "events.view_event",
            "events.view_device",
            "events.view_alert",
            "events.view_case",
            "events.view_casenote",
            "events.change_alert",
            "events.view_auditlog",
            "events.add_case",
            "events.change_case",
            "events.add_casenote",
            "events.export_report",
            "events.view_system_health",
        },
    }
    assert {
        role: set(permissions)
        for role, permissions in ROLE_PERMISSIONS.items()
    } == expected_by_role
    for role, expected_permissions in expected_by_role.items():
        group = Group.objects.get(name=role)
        actual_permissions = {
            f"{app_label}.{codename}"
            for app_label, codename in group.permissions.values_list(
                "content_type__app_label",
                "codename",
            )
        }
        assert actual_permissions == expected_permissions


@pytest.mark.django_db
def test_role_sync_replaces_group_permissions():
    from events.apps import sync_role_groups

    viewer = Group.objects.get(name="Viewer")
    viewer.permissions.add(
        Group.objects.get(name="Admin").permissions.get(codename="change_alert")
    )

    sync_role_groups(sender=None, using="default")

    actual_permissions = {
        f"{app_label}.{codename}"
        for app_label, codename in viewer.permissions.values_list(
            "content_type__app_label",
            "codename",
        )
    }
    assert actual_permissions == set(ROLE_PERMISSIONS["Viewer"])


@pytest.mark.django_db
@pytest.mark.parametrize("role", ["Viewer", "Analyst"])
def test_viewer_and_analyst_can_open_event_search(client, role):
    user = get_user_model().objects.create_user(username=f"user-{role.lower()}")
    user.groups.add(Group.objects.get(name=role))
    client.force_login(user)

    response = client.get(reverse("events:search"))

    assert response.status_code == 200


@pytest.mark.django_db
def test_authenticated_user_without_role_gets_forbidden(client):
    user = get_user_model().objects.create_user(username="ungrouped")
    client.force_login(user)

    response = client.get(reverse("events:search"))

    assert response.status_code == 403
    assert b"Access is denied" in response.content


@pytest.mark.django_db
def test_anonymous_user_is_redirected_to_login(client):
    response = client.get(reverse("events:search"))

    assert response.status_code == 302
    assert response.url.startswith(reverse("login"))


@pytest.mark.django_db
def test_superuser_can_open_event_search(client):
    user = get_user_model().objects.create_superuser(
        username="superuser",
        password="unused-test-password",
    )
    client.force_login(user)

    response = client.get(reverse("events:search"))

    assert response.status_code == 200


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("role", "group_name", "is_staff"),
    [
        ("viewer", "Viewer", False),
        ("analyst", "Analyst", False),
        ("admin", "Admin", True),
    ],
)
def test_create_user_assigns_role_and_staff_status(
    monkeypatch,
    role,
    group_name,
    is_staff,
):
    from events.management.commands import create_user

    password = "Aa9!zQ4#rP2$"
    getpass_mock = Mock(side_effect=[password, password])
    monkeypatch.setattr(create_user.getpass, "getpass", getpass_mock)
    output = StringIO()

    call_command(
        "create_user",
        f"created-{role}",
        role=role,
        email="user@example.invalid",
        stdout=output,
    )

    user = get_user_model().objects.get(username=f"created-{role}")
    assert list(user.groups.values_list("name", flat=True)) == [group_name]
    assert user.is_staff is is_staff
    assert user.check_password(password)
    assert password not in output.getvalue()
    getpass_mock.assert_has_calls(
        [call("Password: "), call("Password (again): ")]
    )


@pytest.mark.django_db
def test_create_user_refuses_duplicate_username(monkeypatch):
    from events.management.commands import create_user

    getpass_mock = Mock()
    monkeypatch.setattr(create_user.getpass, "getpass", getpass_mock)
    get_user_model().objects.create_user(username="existing")

    with pytest.raises(CommandError, match="already exists"):
        call_command("create_user", "existing", role="viewer")

    getpass_mock.assert_not_called()


@pytest.mark.django_db
def test_user_role_returns_highest_group_role():
    user_model = get_user_model()
    viewer = user_model.objects.create_user(username="role-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    analyst = user_model.objects.create_user(username="role-analyst")
    analyst.groups.add(Group.objects.get(name="Analyst"))
    admin = user_model.objects.create_user(username="role-admin")
    admin.groups.add(Group.objects.get(name="Admin"))
    multiple_roles = user_model.objects.create_user(username="role-multiple")
    multiple_roles.groups.add(
        Group.objects.get(name="Viewer"),
        Group.objects.get(name="Admin"),
    )
    unassigned = user_model.objects.create_user(username="role-none")
    superuser = user_model.objects.create_superuser(
        username="role-superuser",
        password="unused-test-password",
    )

    assert user_role(viewer) == "Viewer"
    assert user_role(analyst) == "Analyst"
    assert user_role(admin) == "Admin"
    assert user_role(multiple_roles) == "Admin"
    assert user_role(unassigned) is None
    assert user_role(superuser) == "Admin"
    assert user_role(None) is None


def test_session_and_csrf_cookie_settings():
    assert settings.SESSION_COOKIE_AGE == 28800
    assert settings.SESSION_COOKIE_HTTPONLY is True
    assert settings.SESSION_COOKIE_SAMESITE == "Lax"
    assert settings.CSRF_COOKIE_SAMESITE == "Lax"
    assert settings.SESSION_COOKIE_SECURE is settings.CSRF_COOKIE_SECURE
