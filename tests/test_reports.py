from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils import timezone

from events.audit import REPORT_EXPORTED
from events.models import (
    Alert,
    AuditLog,
    Case,
    CaseNote,
    Event,
    Source,
    SourceType,
)
from events.reports import build_report_data, build_report_pdf


@pytest.fixture
def report_case(db):
    user = get_user_model().objects.create_user(username="report-analyst")
    case = Case.objects.create(
        title="Incident review",
        description="Review activity from the affected host.",
        severity=Alert.Severity.HIGH,
        owner=user,
        created_by=user,
    )
    now = timezone.now().replace(microsecond=0)
    alert = Alert.objects.create(
        rule_id="LNX-001",
        rule_title="SSH brute force",
        severity=Alert.Severity.HIGH,
        attack_technique="T1110.001",
        group_key="src_ip=192.0.2.50,user=operator",
        summary="Repeated authentication failures.",
        first_event_time=now - timedelta(minutes=3),
        last_event_time=now,
        event_count=2,
    )
    case.alerts.add(alert)
    source = Source.objects.create(
        name="report-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="e" * 64,
    )
    for index in range(55):
        event = Event.objects.create(
            event_time=now + timedelta(seconds=index),
            domain=Event.Domain.IT,
            source=source,
            source_type=SourceType.LINUX_AUTH,
            host_or_device="lab-host",
            category="authentication",
            action="login_failed",
            outcome=Event.Outcome.FAILURE,
            user="operator",
            src_ip="192.0.2.50",
            raw=f"failed login event {index}",
        )
        alert.events.add(event)
    CaseNote.objects.create(
        case=case,
        author=user,
        body="Reviewed the authentication activity.",
    )
    return case


@pytest.mark.django_db
def test_report_data_has_case_assets_and_capped_timeline(report_case):
    data = build_report_data(report_case)

    assert data["case_id"] == report_case.pk
    assert data["title"] == "Incident review"
    assert data["status"] == "Open"
    assert data["severity"] == "High"
    assert data["owner"] == "report-analyst"
    assert data["alerts"][0]["rule_id"] == "LNX-001"
    assert data["techniques"] == [
        {
            "id": "T1110.001",
            "link": "https://attack.mitre.org/techniques/T1110/001/",
        }
    ]
    assert data["affected_assets"] == {
        "hosts": ["lab-host"],
        "users": ["operator"],
        "source_addresses": ["192.0.2.50"],
    }
    assert len(data["timeline"]) == 50
    assert data["omitted_events"] == 5
    assert "5 additional events" in data["timeline_note"]
    assert data["notes"][0]["body"] == "Reviewed the authentication activity."


@pytest.mark.django_db
def test_report_pdf_is_valid_and_escapes_dynamic_text(report_case):
    alert = report_case.alerts.get()
    alert.group_key = "<b>bold</b> & source"
    alert.save(update_fields=["group_key"])
    event = alert.events.first()
    event.raw = "<script>alert(1)</script> & <b>bold</b>"
    event.user = "<b>operator</b>"
    event.save(update_fields=["raw", "user"])
    CaseNote.objects.create(
        case=report_case,
        body="<b>bold</b> & <script>alert(1)</script>",
    )

    data = build_report_data(report_case)
    pdf = build_report_pdf(data)

    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000


@pytest.mark.django_db
def test_recommendations_merge_and_deduplicate(report_case):
    second = Alert.objects.create(
        rule_id="LNX-002",
        rule_title="SSH password spraying",
        severity=Alert.Severity.HIGH,
        attack_technique="T1110.003",
        group_key="src_ip=192.0.2.50",
        summary="Several accounts were targeted.",
        first_event_time=timezone.now(),
        last_event_time=timezone.now(),
        event_count=5,
    )
    report_case.alerts.add(second)

    data = build_report_data(report_case)

    assert len(data["recommendations"]) == len(set(data["recommendations"]))
    assert "Block or rate limit the source address." in data["recommendations"]
    assert len(data["recommendations"]) > 4


@pytest.mark.django_db
def test_report_view_requires_permission_and_audits_export(
    client,
    report_case,
):
    viewer = get_user_model().objects.create_user(username="report-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(viewer)

    denied = client.get(reverse("case-report", args=[report_case.pk]))
    assert denied.status_code == 403
    assert not AuditLog.objects.filter(action=REPORT_EXPORTED).exists()

    analyst = get_user_model().objects.create_user(username="report-exporter")
    analyst.groups.add(Group.objects.get(name="Analyst"))
    client.force_login(analyst)
    response = client.get(reverse("case-report", args=[report_case.pk]))

    assert response.status_code == 200
    assert response["Content-Type"] == "application/pdf"
    assert response["Content-Disposition"] == (
        f'attachment; filename="GridWatch_incident_{report_case.pk}.pdf"'
    )
    assert response.content.startswith(b"%PDF")
    assert AuditLog.objects.filter(
        action=REPORT_EXPORTED,
        object_id=str(report_case.pk),
    ).exists()
