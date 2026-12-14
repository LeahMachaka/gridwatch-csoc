import pytest
from django.test import Client, override_settings


@pytest.mark.parametrize("debug", [True, False])
def test_app_stylesheet_is_served_with_or_without_debug(debug):
    with override_settings(DEBUG=debug, WHITENOISE_USE_FINDERS=True):
        response = Client().get("/static/events/app.css")

    assert response.status_code == 200
    assert b"font-family" in b"".join(response.streaming_content)
