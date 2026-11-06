import hashlib

import pytest
from rest_framework.test import APIClient

from events.models import Source, SourceType

TOKEN = "known-ingest-token"
INGEST_URL = "/api/ingest/"


@pytest.fixture
def source(db):
    return Source.objects.create(
        name="test-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash=hashlib.sha256(TOKEN.encode("utf-8")).hexdigest(),
    )


@pytest.fixture
def api_client():
    return APIClient()


def post_with_token(api_client, payload, token=TOKEN):
    return api_client.post(
        INGEST_URL,
        payload,
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )


@pytest.mark.django_db
def test_missing_authorization_returns_401(api_client):
    response = api_client.post(
        INGEST_URL,
        {"events": [{"message": "test"}]},
        format="json",
    )

    assert response.status_code == 401


@pytest.mark.django_db
def test_wrong_token_returns_401(api_client, source):
    response = post_with_token(api_client, {"events": [{"message": "test"}]}, "wrong")

    assert response.status_code == 401


@pytest.mark.django_db
def test_inactive_source_returns_401(api_client, source):
    source.is_active = False
    source.save(update_fields=["is_active"])

    response = post_with_token(api_client, {"events": [{"message": "test"}]})

    assert response.status_code == 401


@pytest.mark.django_db
def test_valid_token_accepts_payload_and_updates_last_seen(
    api_client,
    source,
):
    response = post_with_token(
        api_client,
        {"events": [{"message": "test", "host": "server-01"}]},
    )

    assert response.status_code == 202
    assert response.json() == {"accepted": 1}
    source.refresh_from_db()
    assert source.last_seen is not None


@pytest.mark.django_db
def test_empty_events_list_returns_400(api_client, source):
    response = post_with_token(api_client, {"events": []})

    assert response.status_code == 400


@pytest.mark.django_db
def test_missing_message_returns_400(api_client, source):
    response = post_with_token(api_client, {"events": [{"host": "server-01"}]})

    assert response.status_code == 400


@pytest.mark.django_db
def test_more_than_1000_events_returns_400(api_client, source):
    response = post_with_token(
        api_client,
        {"events": [{"message": "test"}] * 1001},
    )

    assert response.status_code == 400


@pytest.mark.django_db
def test_bare_list_payload_is_accepted(api_client, source):
    response = post_with_token(api_client, [{"message": "test"}])

    assert response.status_code == 202
    assert response.json() == {"accepted": 1}
