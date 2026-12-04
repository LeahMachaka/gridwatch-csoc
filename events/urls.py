from django.urls import path

from events.views import EventDetailView, EventSearchView

app_name = "events"
urlpatterns = [
    path("search/", EventSearchView.as_view(), name="search"),
    path("<int:pk>/", EventDetailView.as_view(), name="detail"),
]
