from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils import timezone

from events.models import Event, Source, SourceType


@pytest.fixture
def event_source(db):
    return Source.objects.create(
        name="search-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="a" * 64,
    )


@pytest.fixture
def logged_in_client(client, db):
    user = get_user_model().objects.create_user(
        username="analyst",
        password="test-password",
    )
    user.groups.add(Group.objects.get(name="Analyst"))
    client.force_login(user)
    return client


def create_event(source, **overrides):
    values = {
        "event_time": timezone.now() - timedelta(minutes=5),
        "domain": Event.Domain.IT,
        "source": source,
        "source_type": SourceType.LINUX_AUTH,
        "host_or_device": "server-01",
        "category": "authentication",
        "action": "login_failed",
        "outcome": Event.Outcome.FAILURE,
        "user": "analyst",
        "src_ip": "192.0.2.10",
        "severity": 5,
        "raw": "Failed login on server-01",
        "extra": {"method": "password"},
    }
    values.update(overrides)
    return Event.objects.create(**values)


@pytest.mark.django_db
def test_anonymous_user_is_redirected_to_login(client):
    response = client.get(reverse("events:search"))

    assert response.status_code == 302
    assert response.url.startswith(reverse("login"))


def test_root_redirects_to_event_search(client):
    response = client.get("/")

    assert response.status_code == 302
    assert response.url == reverse("events:search")


@pytest.mark.django_db
def test_logged_in_user_sees_events(logged_in_client, event_source):
    event = create_event(event_source)

    response = logged_in_client.get(reverse("events:search"))

    assert response.status_code == 200
    assert list(response.context["events"]) == [event]
    assert b"1 matching event" in response.content


@pytest.mark.django_db
def test_time_range_presets_and_default(logged_in_client, event_source):
    create_event(event_source)
    create_event(
        event_source,
        event_time=timezone.now() - timedelta(days=2),
    )

    default_response = logged_in_client.get(reverse("events:search"))
    week_response = logged_in_client.get(
        reverse("events:search"),
        {"range": "7d"},
    )
    all_response = logged_in_client.get(
        reverse("events:search"),
        {"range": "all"},
    )

    assert default_response.context["paginator"].count == 1
    assert week_response.context["paginator"].count == 2
    assert all_response.context["paginator"].count == 2


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("query", "matched", "unmatched"),
    [
        (
            {"host": "SERVER"},
            {"host_or_device": "server-01"},
            {"host_or_device": "workstation-02"},
        ),
        (
            {"outcome": "failure"},
            {"outcome": Event.Outcome.FAILURE},
            {"outcome": Event.Outcome.SUCCESS},
        ),
        ({"user": "ANALYST"}, {"user": "analyst"}, {"user": "operator"}),
        (
            {"src_ip": "192.0.2.10"},
            {"src_ip": "192.0.2.10"},
            {"src_ip": "192.0.2.11"},
        ),
        (
            {"source_type": "linux_auth"},
            {"source_type": SourceType.LINUX_AUTH},
            {"source_type": SourceType.WEB_ACCESS},
        ),
        (
            {"q": "needle"},
            {"raw": "record with needle text"},
            {"raw": "ordinary record"},
        ),
    ],
)
def test_search_filters(
    logged_in_client,
    event_source,
    query,
    matched,
    unmatched,
):
    create_event(event_source, **matched)
    create_event(event_source, **unmatched)

    response = logged_in_client.get(reverse("events:search"), query)

    assert response.status_code == 200
    assert response.context["paginator"].count == 1


@pytest.mark.django_db
def test_invalid_source_ip_is_ignored_and_shows_message(
    logged_in_client,
    event_source,
):
    event = create_event(event_source)

    response = logged_in_client.get(
        reverse("events:search"),
        {"src_ip": "not-an-ip"},
    )

    assert response.status_code == 200
    assert list(response.context["events"]) == [event]
    assert b"Invalid source IP address." in response.content


@pytest.mark.django_db
def test_pagination_preserves_filters(logged_in_client, event_source):
    for index in range(51):
        create_event(
            event_source,
            host_or_device=f"server-{index:02}",
        )

    response = logged_in_client.get(
        reverse("events:search"),
        {"host": "server", "range": "all"},
    )

    assert response.status_code == 200
    assert response.context["paginator"].count == 51
    assert len(response.context["events"]) == 50
    assert "host=server" in response.context["filter_query"]
    assert "range=all" in response.context["filter_query"]
    assert b"page=2" in response.content


@pytest.mark.django_db
def test_script_text_is_escaped_in_search_and_detail(
    logged_in_client,
    event_source,
):
    script_text = "<script>alert(1)</script>"
    event = create_event(event_source, raw=script_text    )

    list_response = logged_in_client.get(reverse("events:search"))
    detail_response = logged_in_client.get(reverse("events:detail", args=[event.pk]))

    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in list_response.content
    assert b"<script>alert(1)</script>" not in list_response.content
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in detail_response.content
    assert b"<script>alert(1)</script>" not in detail_response.content
