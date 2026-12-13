from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path
from django.views.generic.base import RedirectView

from events.views import (
    AlertAssignView,
    AlertDetailView,
    AlertListView,
    AlertPromoteView,
    AlertStatusView,
    AuditLogView,
    CaseAssignView,
    CaseCloseView,
    CaseDetailView,
    CaseListView,
    CaseNoteView,
    CaseReportView,
    CaseStatusView,
    CoverageNavigatorView,
    CoverageView,
    DashboardView,
    DeviceDetailView,
    DeviceListView,
    IngestView,
    SensorIngestView,
    SystemHealthView,
)

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/ingest/", IngestView.as_view(), name="ingest"),
    path("api/sensor/ingest/", SensorIngestView.as_view(), name="sensor-ingest"),
    path("audit/", AuditLogView.as_view(), name="audit"),
    path("accounts/login/", auth_views.LoginView.as_view(), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("dashboard/", DashboardView.as_view(), name="dashboard"),
    path("coverage/", CoverageView.as_view(), name="coverage"),
    path("system/", SystemHealthView.as_view(), name="system-health"),
    path(
        "coverage/navigator.json",
        CoverageNavigatorView.as_view(),
        name="coverage-navigator",
    ),
    path("devices/", DeviceListView.as_view(), name="device-list"),
    path(
        "devices/<str:device_id>/",
        DeviceDetailView.as_view(),
        name="device-detail",
    ),
    path("alerts/", AlertListView.as_view(), name="alert-list"),
    path("alerts/<int:pk>/", AlertDetailView.as_view(), name="alert-detail"),
    path(
        "alerts/<int:pk>/status/",
        AlertStatusView.as_view(),
        name="alert-status",
    ),
    path(
        "alerts/<int:pk>/assign/",
        AlertAssignView.as_view(),
        name="alert-assign",
    ),
    path(
        "alerts/<int:pk>/promote/",
        AlertPromoteView.as_view(),
        name="alert-promote",
    ),
    path("cases/", CaseListView.as_view(), name="case-list"),
    path(
        "cases/<int:pk>/report.pdf",
        CaseReportView.as_view(),
        name="case-report",
    ),
    path("cases/<int:pk>/", CaseDetailView.as_view(), name="case-detail"),
    path("cases/<int:pk>/note/", CaseNoteView.as_view(), name="case-note"),
    path("cases/<int:pk>/status/", CaseStatusView.as_view(), name="case-status"),
    path("cases/<int:pk>/assign/", CaseAssignView.as_view(), name="case-assign"),
    path("cases/<int:pk>/close/", CaseCloseView.as_view(), name="case-close"),
    path("events/", include("events.urls")),
    path(
        "",
        RedirectView.as_view(pattern_name="dashboard", permanent=False),
        name="home",
    ),
    path("", include("core.urls")),
]
