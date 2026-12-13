from datetime import datetime, timedelta, timezone

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management import call_command
from django.urls import reverse

from events.health import (
    LAST_LAG_KEY,
    LAST_PING_KEY,
    LAGS_KEY,
    check_queue,
    check_sources,
    record_worker_lag,
    snapshot,
)
from events.models import Event, Source, SourceType
from events.tasks import health_ping

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


def _source(name="source-01", *, last_seen=None, silent_after=60):
    return Source.objects.create(
        name=name,
        source_type=SourceType.LINUX_AUTH,
        token_hash="0" * 64,
        last_seen=last_seen,
        silent_after_seconds=silent_after,
    )


@pytest.mark.django_db
def test_source_silence_threshold_once_and_recovery():
    source = _source(last_seen=NOW - timedelta(seconds=61))

    assert check_sources(NOW) == 1
    source.refresh_from_db()
    assert source.health_status == "silent"
    assert check_sources(NOW) == 0
    assert Event.objects.filter(action="collector_silent").count() == 1

    source.last_seen = NOW + timedelta(seconds=1)
    source.save(update_fields=["last_seen"])
    assert check_sources(NOW) == 0
    source.refresh_from_db()
    assert source.health_status == "healthy"
    assert source.silent_since is None


@pytest.mark.django_db
def test_queue_and_lag_thresholds_and_deduplication():
    assert check_queue(499, NOW) == 0
    assert record_worker_lag(59, NOW) == 0
    assert check_queue(500, NOW) == 1
    assert check_queue(500, NOW + timedelta(minutes=5)) == 0
    assert record_worker_lag(60, NOW) == 1
    assert record_worker_lag(60, NOW + timedelta(minutes=5)) == 0
    assert Event.objects.filter(action="queue_backlog").count() == 1
    assert Event.objects.filter(action="worker_lag").count() == 1


@pytest.mark.django_db
def test_snapshot_shape(monkeypatch, settings):
    class FakeRedis:
        def ping(self):
            return True

        def llen(self, key):
            return 7

        def get(self, key):
            values = {
                LAST_PING_KEY: NOW.isoformat(),
                LAST_LAG_KEY: "12",
            }
            return values.get(key)

        def close(self):
            return None

    monkeypatch.setattr(
        "redis.Redis.from_url",
        lambda url: FakeRedis(),
    )
    settings.REDIS_URL = "redis://example.test/0"
    _source(last_seen=NOW)

    data = snapshot(NOW)

    assert data["database_ok"] is True
    assert data["redis_ok"] is True
    assert data["worker_ping_age"] == 0
    assert data["worker_lag"] == 12
    assert data["queue_depth"] == 7
    assert data["ingest_5m"] == 0
    assert data["ingest_60m"] == 0
    assert data["ingest_1440m"] == 0
    assert data["sources"][0]["name"] == "source-01"
    assert data["rule_count"] >= 3
    assert len(data["hourly_events"]) == 24


@pytest.mark.django_db
@pytest.mark.parametrize("role", ["Analyst", "Admin"])
def test_system_health_allowed_for_analyst_and_admin(client, role):
    user = get_user_model().objects.create_user(username=f"health-{role.lower()}")
    user.groups.add(Group.objects.get(name=role))
    client.force_login(user)

    response = client.get(reverse("system-health"))

    assert response.status_code == 200


@pytest.mark.django_db
def test_system_health_forbidden_for_viewer(client):
    user = get_user_model().objects.create_user(username="health-viewer")
    user.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(user)

    response = client.get(reverse("system-health"))

    assert response.status_code == 403


@pytest.mark.django_db
def test_deep_health_healthy_and_degraded_without_details(
    client,
    monkeypatch,
):
    healthy = {
        "database_ok": True,
        "redis_ok": True,
        "worker_ping_age": 10,
        "worker_lag": 1,
        "queue_depth": 0,
    }
    monkeypatch.setattr("core.views.snapshot", lambda now: healthy)
    response = client.get("/health/deep/")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "components": {
            "database": True,
            "redis": True,
            "worker": True,
            "queue": True,
        },
    }

    degraded = {**healthy, "database_ok": False}
    monkeypatch.setattr("core.views.snapshot", lambda now: degraded)
    response = client.get("/health/deep/")
    assert response.status_code == 503
    assert response.json()["status"] == "degraded"
    assert "secret" not in response.content.decode()


@pytest.mark.django_db
def test_set_source_monitoring():
    source = _source(last_seen=NOW)

    call_command(
        "set_source_monitoring",
        source.name,
        minutes=5,
    )
    source.refresh_from_db()
    assert source.silent_after_seconds == 300

    call_command(
        "set_source_monitoring",
        source.name,
        minutes=0,
    )
    source.refresh_from_db()
    assert source.silent_after_seconds is None


@pytest.mark.django_db
def test_set_source_monitoring_creates_missing_replay_source():
    call_command(
        "set_source_monitoring",
        "replay-live-firewall",
        minutes=15,
    )

    source = Source.objects.get(name="replay-live-firewall")
    assert source.source_type == SourceType.FIREWALL
    assert source.silent_after_seconds == 900


@pytest.mark.django_db
def test_health_ping_writes_and_reads_redis_keys(monkeypatch, settings):
    class FakeRedis:
        values = {}
        lags = []

        def set(self, key, value):
            self.values[key] = value

        def lpush(self, key, value):
            self.lags.insert(0, value)

        def ltrim(self, key, start, end):
            self.lags[:] = self.lags[start : end + 1]

        def llen(self, key):
            return 4

        def close(self):
            return None

    monkeypatch.setattr("redis.Redis.from_url", lambda url: FakeRedis())
    monkeypatch.setattr("events.tasks.timezone.now", lambda: NOW)
    monkeypatch.setattr("events.tasks.check_queue", lambda depth, now: None)
    monkeypatch.setattr("events.tasks.record_worker_lag", lambda lag, now: None)
    monkeypatch.setattr("events.tasks.check_sources", lambda now: None)
    settings.REDIS_URL = "redis://example.test/0"

    result = health_ping(NOW - timedelta(seconds=12))

    assert result["lag_seconds"] == 12
    assert FakeRedis.values[LAST_PING_KEY] == NOW.isoformat()
    assert FakeRedis.values[LAST_LAG_KEY] == "12.0"
    assert FakeRedis.lags == ["12.0"]
    assert LAGS_KEY in FakeRedis.values or FakeRedis.lags


@pytest.mark.django_db
def test_existing_health_view_is_unchanged(client):
    response = client.get("/health/")

    assert response.status_code == 200
    assert "status" in response.json()
