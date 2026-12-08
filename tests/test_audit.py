import json
from unittest.mock import Mock

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management import call_command
from django.test import RequestFactory
from django.urls import reverse

from events.audit import LOGIN, LOGIN_FAILED, LOGOUT, audit_log
from events.models import AuditLog


@pytest.mark.django_db
def test_login_logout_and_failed_login_create_audit_entries(client):
    user = get_user_model().objects.create_user(
        username="audit-test-user",
        password="a-strong-test-password",
    )

    assert client.login(username="audit-test-user", password="a-strong-test-password")
    client.post(reverse("logout"))
    client.post(
        reverse("login"),
        {
            "username": "audit-test-user",
            "password": "do-not-store-this-password",
        },
    )

    entries = list(AuditLog.objects.order_by("timestamp"))
    assert [entry.action for entry in entries] == [LOGIN, LOGOUT, LOGIN_FAILED]
    assert entries[0].actor_username == "audit-test-user"
    assert entries[1].actor_username == "audit-test-user"
    assert entries[0].actor == user
    assert entries[1].actor == user
    assert entries[2].actor is None
    assert entries[2].detail == {"username": "audit-test-user"}
    assert "do-not-store-this-password" not in json.dumps(entries[2].detail)


@pytest.mark.django_db
def test_audit_helper_sanitizes_sensitive_detail_and_truncates_long_values():
    user = get_user_model().objects.create_user(username="audit-helper-user")
    request = RequestFactory().get(
        "/audit/",
        HTTP_USER_AGENT="u" * 350,
        REMOTE_ADDR="192.0.2.42",
        HTTP_X_FORWARDED_FOR="198.51.100.22",
    )
    request.user = user
    long_value = "x" * 501

    audit_log(
        request,
        "TEST_ACTION",
        safe=long_value,
        nested={"api_token": "hidden", "ok": "yes"},
        password="hidden",
        client_secret="hidden",
    )

    entry = AuditLog.objects.get(action="TEST_ACTION")
    assert entry.actor == user
    assert entry.actor_username == "audit-helper-user"
    assert entry.ip_address == "192.0.2.42"
    assert entry.user_agent == "u" * 300
    assert entry.detail == {
        "safe": "x" * 500,
        "nested": {"ok": "yes"},
    }


@pytest.mark.django_db
def test_audit_log_entries_are_append_only():
    entry = AuditLog.objects.create(action="TEST_ACTION")

    with pytest.raises(RuntimeError, match="cannot be updated"):
        entry.save()
    with pytest.raises(RuntimeError, match="cannot be deleted"):
        entry.delete()
    with pytest.raises(RuntimeError, match="cannot be updated"):
        AuditLog.objects.filter(pk=entry.pk).update(action="CHANGED")
    with pytest.raises(RuntimeError, match="cannot be deleted"):
        AuditLog.objects.filter(pk=entry.pk).delete()


@pytest.mark.django_db
def test_actor_deletion_preserves_audit_entry_and_username():
    user = get_user_model().objects.create_user(username="deleted-audit-actor")
    entry = AuditLog.objects.create(
        actor=user,
        actor_username=user.get_username(),
        action="TEST_ACTION",
    )

    user.delete()

    entry.refresh_from_db()
    assert entry.actor is None
    assert entry.actor_username == "deleted-audit-actor"


@pytest.mark.django_db
def test_create_user_command_writes_user_created_audit_entry(monkeypatch):
    from events.management.commands import create_user

    password = "Aa9!zQ4#rP2$"
    monkeypatch.setattr(
        create_user.getpass,
        "getpass",
        Mock(side_effect=[password, password]),
    )

    call_command("create_user", "audited-user", role="viewer")

    entry = AuditLog.objects.get(action="USER_CREATED")
    assert entry.actor is None
    assert entry.object_type == "auth.User"
    created_user = get_user_model().objects.get(username="audited-user")
    assert entry.object_id == str(created_user.pk)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        ("Viewer", False),
        ("Analyst", False),
        ("Admin", True),
    ],
)
def test_audit_page_role_access(client, role, allowed):
    user = get_user_model().objects.create_user(username=f"audit-{role.lower()}")
    user.groups.add(Group.objects.get(name=role))
    client.force_login(user)

    response = client.get(reverse("audit"))

    assert response.status_code == (200 if allowed else 403)


@pytest.mark.django_db
def test_audit_page_is_visible_to_superuser(client):
    user = get_user_model().objects.create_superuser(
        username="audit-superuser",
        password="unused-test-password",
    )
    client.force_login(user)

    response = client.get(reverse("audit"))

    assert response.status_code == 200


@pytest.mark.django_db
def test_audit_page_filters_and_escapes_detail(client):
    admin = get_user_model().objects.create_user(username="audit-admin")
    admin.groups.add(Group.objects.get(name="Admin"))
    client.force_login(admin)
    AuditLog.objects.create(
        actor=admin,
        actor_username=admin.get_username(),
        action="TEST_ACTION",
        detail={"value": "<script>alert(1)</script>"},
    )
    AuditLog.objects.create(
        actor_username="other-user",
        action="OTHER_ACTION",
        detail={"value": "not included"},
    )

    response = client.get(
        reverse("audit"),
        {"actor": "audit-admin", "action": "TEST", "date_from": "2020-01-01"},
    )

    assert response.status_code == 200
    assert len(response.context["audit_entries"]) == 1
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.content
    assert b"<script>alert(1)</script>" not in response.content


@pytest.mark.django_db
def test_audit_helper_never_raises_when_storage_fails(monkeypatch):
    request = RequestFactory().get("/audit/")

    def fail_create(**kwargs):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(AuditLog.objects, "create", fail_create)
    audit_log(request, "INVALID_DATA")
