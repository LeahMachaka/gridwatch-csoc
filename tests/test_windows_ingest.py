import hashlib
import json
from datetime import datetime, timezone

import pytest
from rest_framework.test import APIClient

from events.models import Event, Source, SourceType
from events.structured import ingest_structured_records

INGEST_URL = "/api/ingest/"
WINDOWS_TOKEN = "windows-ingest-token"
RECEIVED_AT = datetime(2026, 12, 8, 13, 15, tzinfo=timezone.utc)


def create_source(name, source_type, token):
    return Source.objects.create(
        name=name,
        source_type=source_type,
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
    )


def post(api_client, token, payload):
    return api_client.post(
        INGEST_URL,
        payload,
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )


def windows_record(**overrides):
    return {
        "Channel": "Security",
        "EventID": 4624,
        "Computer": "workstation-01",
        "TimeCreated": "2026-12-08T12:00:00Z",
        "EventData": {
            "TargetUserName": "analyst",
            "LogonType": "2",
            "IpAddress": "203.0.113.20",
        },
        **overrides,
    }


@pytest.fixture
def windows_source(db):
    return create_source(
        "windows-security-test",
        SourceType.WINDOWS_SECURITY,
        WINDOWS_TOKEN,
    )


@pytest.fixture
def api_client():
    return APIClient()


@pytest.mark.django_db(transaction=True)
def test_windows_style_batch_is_accepted_and_normalized(
    api_client,
    windows_source,
    settings,
):
    settings.WINDOWS_ALLOWED_EVENTS = ["Security:4624", "Security:4625"]
    failed_record = {
        "channel": "Security",
        "EventID": "4625",
        "Computer": "workstation-01",
        "TimeCreated": "2026-12-08T12:00:00Z",
        "EventData": {
            "TargetUserName": "unknown",
            "LogonType": "3",
            "IpAddress": "198.51.100.20",
        },
    }

    response = post(
        api_client,
        WINDOWS_TOKEN,
        {"events": [windows_record(), failed_record]},
    )

    assert response.status_code == 202
    assert response.json() == {"accepted": 2, "ignored": 0}
    event = Event.objects.filter(source=windows_source).order_by("pk").first()
    assert event is not None
    assert event.source_type == SourceType.WINDOWS_SECURITY
    assert event.host_or_device == "workstation-01"
    assert event.action == "login_success"
    assert event.user == "analyst"
    assert event.src_ip == "203.0.113.20"
    assert event.raw == json.dumps(
        windows_record(),
        separators=(",", ":"),
        sort_keys=True,
    )
    assert Event.objects.filter(source=windows_source).count() == 2


@pytest.mark.django_db(transaction=True)
def test_event_outside_allowlist_is_ignored_and_not_stored(
    api_client,
    windows_source,
    settings,
):
    settings.WINDOWS_ALLOWED_EVENTS = ["Security:4624"]
    record = windows_record(EventID=1105)

    response = post(api_client, WINDOWS_TOKEN, [record])

    assert response.status_code == 202
    assert response.json() == {"accepted": 0, "ignored": 1}
    assert not Event.objects.filter(source=windows_source).exists()


@pytest.mark.django_db(transaction=True)
def test_oversize_structured_record_is_rejected_without_storage(
    api_client,
    windows_source,
    settings,
):
    settings.WINDOWS_ALLOWED_EVENTS = ["Security:4624"]
    settings.STRUCTURED_MAX_EVENT_BYTES = 100
    record = windows_record(EventData={"CommandLine": "x" * 200})

    response = post(api_client, WINDOWS_TOKEN, {"events": [record]})

    assert response.status_code == 202
    assert response.json() == {"accepted": 0, "ignored": 0}
    assert not Event.objects.filter(source=windows_source).exists()


@pytest.mark.django_db
def test_structured_ingest_reports_rejected_record_count(
    windows_source,
    settings,
):
    settings.STRUCTURED_MAX_EVENT_BYTES = 100

    counts = ingest_structured_records(
        windows_source,
        [windows_record(EventData={"CommandLine": "x" * 200})],
        RECEIVED_AT,
    )

    assert counts == {"accepted": 0, "ignored": 0, "rejected": 1}


@pytest.mark.django_db
def test_message_only_records_are_rejected_for_windows_sources(
    api_client,
    windows_source,
):
    response = post(
        api_client,
        WINDOWS_TOKEN,
        {"events": [{"message": "a Windows event message"}]},
    )

    assert response.status_code == 400
    assert not Event.objects.filter(source=windows_source).exists()


@pytest.mark.django_db(transaction=True)
def test_other_source_types_keep_message_batch_behavior(api_client):
    source = create_source(
        "linux-auth-test",
        SourceType.LINUX_AUTH,
        "linux-ingest-token",
    )

    response = post(
        api_client,
        "linux-ingest-token",
        {"events": [{"message": "unrecognized event", "host": "linux-01"}]},
    )

    assert response.status_code == 202
    assert response.json() == {"accepted": 1}
    event = Event.objects.get(source=source)
    assert event.raw == "unrecognized event"
    assert event.host_or_device == "linux-01"


@pytest.mark.django_db(transaction=True)
def test_time_created_formats_and_received_time_fallback(
    windows_source,
    settings,
):
    settings.WINDOWS_ALLOWED_EVENTS = ["Security:4624"]
    records = [
        windows_record(TimeCreated="2026-12-08T12:00:00Z"),
        windows_record(TimeCreated="2026-12-08T14:00:00+02:00"),
        windows_record(TimeCreated="2026-12-08 12:00:00"),
        windows_record(TimeCreated="2026-12-08 12:00:00 +0000"),
        windows_record(TimeCreated="not a timestamp"),
    ]

    counts = ingest_structured_records(windows_source, records, RECEIVED_AT)

    assert counts == {"accepted": 5, "ignored": 0, "rejected": 0}
    assert list(
        Event.objects.filter(source=windows_source)
        .order_by("pk")
        .values_list("event_time", flat=True)
    ) == [
        datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc),
        RECEIVED_AT,
    ]


@pytest.mark.django_db
def test_structured_endpoint_requires_matching_source_token(
    api_client,
    windows_source,
    settings,
):
    settings.WINDOWS_ALLOWED_EVENTS = ["Security:4624"]

    response = post(api_client, "incorrect-token", [windows_record()])

    assert response.status_code == 401
    assert not Event.objects.filter(source=windows_source).exists()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "record",
    [
        {
            "Channel": "Security",
            "EventID": 4624,
            "nested": {"a": {"b": {"c": {"d": 1}}}},
        },
        {
            **windows_record(),
            **{f"field_{index}": index for index in range(100)},
        },
    ],
)
def test_structured_endpoint_rejects_excessive_depth_or_key_count(
    api_client,
    windows_source,
    record,
):
    response = post(api_client, WINDOWS_TOKEN, [record])

    assert response.status_code == 400
    assert not Event.objects.filter(source=windows_source).exists()
