from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path
from django.views.generic.base import RedirectView

from events.views import AuditLogView, IngestView

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/ingest/", IngestView.as_view(), name="ingest"),
    path("audit/", AuditLogView.as_view(), name="audit"),
    path("accounts/login/", auth_views.LoginView.as_view(), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("events/", include("events.urls")),
    path(
        "",
        RedirectView.as_view(pattern_name="events:search", permanent=False),
        name="home",
    ),
    path("", include("core.urls")),
]
