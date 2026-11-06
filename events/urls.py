from django.urls import path

from events.views import IngestView

urlpatterns = [
    path("ingest/", IngestView.as_view(), name="ingest"),
]
