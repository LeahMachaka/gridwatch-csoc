import ipaddress
import json
import math
from datetime import datetime, time, timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.exceptions import RequestDataTooBig, ValidationError
from django.db.models import Count, Q
from django.db.models.functions import TruncDate
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.dateparse import parse_date
from django.views import View
from django.views.generic import DetailView, ListView
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from events.audit import (
    ALERT_ASSIGNED,
    ALERT_STATUS_CHANGED,
    REPORT_EXPORTED,
    audit_log,
)
from events.authentication import SourceTokenAuthentication
from events.cases import (
    add_note,
    assign_case,
    change_case_status,
    close_case,
    create_case_from_alert,
    link_alert,
)
from events.coverage import build_coverage, build_navigator_layer
from events.dashboard_charts import render_bar_chart, render_sparkline
from events.forms import (
    AlertAssignmentForm,
    AlertStatusForm,
    CaseAssignmentForm,
    CaseCloseForm,
    CaseNoteForm,
    CasePromoteForm,
    CaseStatusForm,
)
from events.health import snapshot
from events.ingest import enqueue_raw_events
from events.mixins import RolePermissionMixin
from events.models import (
    Alert,
    AuditLog,
    Case,
    Device,
    Event,
    Source,
    SourceType,
)
from events.permissions import IsIngestSource
from events.reports import build_report_data, build_report_pdf
from events.sensors import process_sensor_message, validate_sensor_payload
from events.serializers import BatchSerializer
from events.structured import ingest_structured_records
from events.triage import assign_alert, change_alert_status


class EventSearchView(RolePermissionMixin, ListView):
    required_permissions = ("events.view_event",)
    model = Event
    template_name = "events/search.html"
    context_object_name = "events"
    paginate_by = 50

    time_ranges = {
        "15m": timedelta(minutes=15),
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "all": None,
    }

    def get_queryset(self):
        queryset = Event.objects.select_related("source").order_by("-event_time")
        self.filters = {
            key: self.request.GET.get(key, "")
            for key in (
                "range",
                "host",
                "source_type",
                "category",
                "action",
                "outcome",
                "user",
                "src_ip",
                "q",
            )
        }

        range_value = self.filters["range"] or "24h"
        if range_value not in self.time_ranges:
            range_value = "24h"
        self.filters["range"] = range_value
        duration = self.time_ranges[range_value]
        if duration is not None:
            queryset = queryset.filter(event_time__gte=timezone.now() - duration)

        if self.filters["host"]:
            queryset = queryset.filter(host_or_device__icontains=self.filters["host"])
        if self.filters["source_type"]:
            queryset = queryset.filter(source_type=self.filters["source_type"])
        if self.filters["category"]:
            queryset = queryset.filter(category=self.filters["category"])
        if self.filters["action"]:
            queryset = queryset.filter(action=self.filters["action"])
        if self.filters["outcome"]:
            queryset = queryset.filter(outcome=self.filters["outcome"])
        if self.filters["user"]:
            queryset = queryset.filter(user__iexact=self.filters["user"])
        if self.filters["src_ip"]:
            try:
                address = str(ipaddress.ip_address(self.filters["src_ip"]))
            except ValueError:
                messages.error(self.request, "Invalid source IP address.")
            else:
                queryset = queryset.filter(src_ip=address)
        if self.filters["q"]:
            queryset = queryset.filter(raw__icontains=self.filters["q"])

        return queryset

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        category_values = list(
            Event.objects.order_by("category")
            .values_list("category", flat=True)
            .distinct()
        )
        action_values = list(
            Event.objects.order_by("action").values_list("action", flat=True).distinct()
        )
        for values, key in (
            (category_values, "category"),
            (action_values, "action"),
        ):
            selected = self.filters[key]
            if selected and selected not in values:
                values.append(selected)

        query_params = self.request.GET.copy()
        query_params.pop("page", None)
        context.update(
            {
                "filters": self.filters,
                "time_ranges": [
                    ("15m", "Last 15 minutes"),
                    ("1h", "Last hour"),
                    ("24h", "Last 24 hours"),
                    ("7d", "Last 7 days"),
                    ("all", "All time"),
                ],
                "source_types": Event._meta.get_field("source_type").choices,
                "outcomes": Event._meta.get_field("outcome").choices,
                "categories": [(value, value) for value in category_values],
                "actions": [(value, value) for value in action_values],
                "filter_query": query_params.urlencode(),
                "total_count": context["paginator"].count,
            }
        )
        return context


class EventDetailView(RolePermissionMixin, DetailView):
    required_permissions = ("events.view_event",)
    model = Event
    template_name = "events/detail.html"
    context_object_name = "event"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["fields"] = [
            {
                "label": field.verbose_name,
                "name": field.name,
                "value": (
                    json.dumps(self.object.extra, indent=2, sort_keys=True)
                    if field.name == "extra"
                    else getattr(self.object, field.name)
                ),
            }
            for field in self.object._meta.fields
        ]
        return context


class SystemHealthView(RolePermissionMixin, View):
    required_permissions = ("events.view_system_health",)
    template_name = "events/system_health.html"

    def get(self, request):
        data = snapshot(timezone.now())
        worker_ok = (
            data["worker_ping_age"] is not None
            and data["worker_ping_age"] <= settings.WORKER_PING_STALE_SECONDS
        )
        queue_ok = (
            data["queue_depth"] is not None
            and data["queue_depth"] < settings.QUEUE_BACKLOG_THRESHOLD
        )
        context = {
            **data,
            "components": {
                "database": data["database_ok"],
                "redis": data["redis_ok"],
                "worker": worker_ok,
                "queue": queue_ok,
            },
            "hourly_chart_svg": render_bar_chart(
                data["hourly_events"],
                label="Events per hour",
            ),
        }
        return render(request, self.template_name, context)


class CoverageView(RolePermissionMixin, View):
    required_permissions = ("events.view_alert",)

    def get(self, request):
        return render(
            request,
            "events/coverage.html",
            build_coverage(),
        )


class CoverageNavigatorView(RolePermissionMixin, View):
    required_permissions = ("events.view_alert",)

    def get(self, request):
        response = HttpResponse(
            json.dumps(build_navigator_layer()),
            content_type="application/json",
        )
        response["Content-Disposition"] = (
            'attachment; filename="gridwatch_layer.json"'
        )
        return response


def _device_open_alerts(device):
    return Alert.objects.filter(
        status__in=[Alert.Status.NEW, Alert.Status.INVESTIGATING],
        group_key__contains=f"host_or_device={device.device_id}",
    )


def _set_device_display_status(device):
    device.display_status = (
        "never reported"
        if device.last_seen is None
        else device.get_status_display().lower()
    )


def _is_numeric_reading(value):
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and (not isinstance(value, float) or math.isfinite(value))
    )


def _device_sparkline(device):
    battery_values = []
    tilt_values = []
    heartbeats = Event.objects.filter(
        source=device.source,
        action="heartbeat",
    ).order_by("-event_time", "-pk")[:50]

    for event in heartbeats:
        extra = event.extra if isinstance(event.extra, dict) else {}
        battery = extra.get("battery_pct")
        if _is_numeric_reading(battery):
            battery_values.append(battery)

        readings = extra.get("readings")
        tilt = readings.get("tilt_deg") if isinstance(readings, dict) else None
        if _is_numeric_reading(tilt):
            tilt_values.append(tilt)

    if battery_values:
        return render_sparkline(
            reversed(battery_values),
            label=f"{device.device_id} battery percentage",
        )
    return render_sparkline(
        reversed(tilt_values),
        label=f"{device.device_id} tilt degrees",
    )


class DeviceListView(RolePermissionMixin, ListView):
    required_permissions = ("events.view_device",)
    model = Device
    template_name = "events/device_list.html"
    context_object_name = "devices"

    def get_queryset(self):
        devices = list(Device.objects.order_by("device_id"))
        open_alert_group_keys = list(
            Alert.objects.filter(
                status__in=[Alert.Status.NEW, Alert.Status.INVESTIGATING]
            ).values_list("group_key", flat=True)
        )
        for device in devices:
            _set_device_display_status(device)
            search_key = f"host_or_device={device.device_id}"
            device.open_alert_count = sum(
                search_key in group_key for group_key in open_alert_group_keys
            )
        return devices


class DeviceDetailView(RolePermissionMixin, DetailView):
    required_permissions = ("events.view_device",)
    model = Device
    template_name = "events/device_detail.html"
    context_object_name = "device"
    slug_field = "device_id"
    slug_url_kwarg = "device_id"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        device = self.object
        _set_device_display_status(device)
        context.update(
            {
                "open_alert_count": _device_open_alerts(device).count(),
                "events": Event.objects.filter(
                    source=device.source,
                    host_or_device=device.device_id,
                )
                .order_by("-event_time", "-pk")[:50],
                "alerts": Alert.objects.filter(
                    group_key__contains=f"host_or_device={device.device_id}"
                )
                .order_by("-last_event_time", "-pk")[:10],
                "sparkline_svg": _device_sparkline(device),
            }
        )
        return context


class DashboardView(RolePermissionMixin, View):
    required_permissions = ("events.view_alert",)
    template_name = "events/dashboard.html"

    def get(self, request):
        now = timezone.now()
        today = timezone.localdate(now)
        first_day = today - timedelta(days=6)
        next_day = today + timedelta(days=1)
        day_start = timezone.make_aware(datetime.combine(first_day, time.min))
        day_end = timezone.make_aware(datetime.combine(next_day, time.min))
        last_24_hours = now - timedelta(hours=24)
        open_statuses = [Alert.Status.NEW, Alert.Status.INVESTIGATING]

        alert_summary = Alert.objects.aggregate(
            open_alerts=Count("pk", filter=Q(status__in=open_statuses)),
            critical_high_open=Count(
                "pk",
                filter=Q(
                    status__in=open_statuses,
                    severity__in=[
                        Alert.Severity.HIGH,
                        Alert.Severity.CRITICAL,
                    ],
                ),
            ),
            created_last_24_hours=Count(
                "pk",
                filter=Q(created_at__gte=last_24_hours),
            ),
        )
        summary = {
            **alert_summary,
            "silent_devices": Device.objects.filter(
                status=Device.Status.SILENT,
            ).count(),
            "open_cases": Case.objects.filter(
                status__in=["open", "in_progress"]
            ).count(),
            "events_last_24_hours": Event.objects.filter(
                ingest_time__gte=last_24_hours
            ).count(),
        }

        daily_counts = {
            row["day"]: row["count"]
            for row in Alert.objects.filter(
                created_at__gte=day_start,
                created_at__lt=day_end,
            )
            .annotate(day=TruncDate("created_at"))
            .values("day")
            .annotate(count=Count("pk"))
            .order_by("day")
        }
        daily_alerts = [
            {
                "date": first_day + timedelta(days=offset),
                "label": (first_day + timedelta(days=offset)).strftime("%b %d"),
                "count": daily_counts.get(first_day + timedelta(days=offset), 0),
            }
            for offset in range(7)
        ]

        severity_counts = {
            row["severity"]: row["count"]
            for row in Alert.objects.filter(status__in=open_statuses)
            .values("severity")
            .annotate(count=Count("pk"))
        }
        open_alerts_by_severity = [
            {
                "label": label,
                "value": severity_counts.get(value, 0),
            }
            for value, label in Alert.Severity.choices
        ]
        top_rules = list(
            Alert.objects.filter(created_at__gte=day_start)
            .values("rule_id")
            .annotate(alert_count=Count("pk"))
            .order_by("-alert_count", "rule_id")[:5]
        )
        top_failed_sources = list(
            Event.objects.filter(
                ingest_time__gte=last_24_hours,
                outcome=Event.Outcome.FAILURE,
                src_ip__isnull=False,
            )
            .values("src_ip")
            .annotate(event_count=Count("pk"))
            .order_by("-event_count", "src_ip")[:5]
        )
        recent_alerts = Alert.objects.only(
            "id",
            "severity",
            "rule_id",
            "rule_title",
            "group_key",
            "status",
            "last_event_time",
            "created_at",
        ).order_by("-created_at", "-pk")[:10]

        stale_before = now - timedelta(minutes=15)
        sources = list(
            Source.objects.only(
                "id",
                "name",
                "source_type",
                "is_active",
                "last_seen",
            ).order_by("name")
        )
        for source in sources:
            source.is_stale = (
                source.last_seen is None or source.last_seen < stale_before
            )

        context = {
            "summary": summary,
            "daily_alerts": daily_alerts,
            "daily_chart_svg": render_bar_chart(
                [
                    {"label": item["label"], "value": item["count"]}
                    for item in daily_alerts
                ],
                label="Alerts per day for the last seven days",
            ),
            "open_alerts_by_severity": open_alerts_by_severity,
            "severity_chart_svg": render_bar_chart(
                open_alerts_by_severity,
                horizontal=True,
                label="Open alerts by severity",
            ),
            "top_rules": top_rules,
            "top_failed_sources": top_failed_sources,
            "recent_alerts": recent_alerts,
            "sources": sources,
        }
        return render(request, self.template_name, context)


class AlertListView(RolePermissionMixin, ListView):
    required_permissions = ("events.view_alert",)
    model = Alert
    template_name = "events/alert_list.html"
    context_object_name = "alerts"
    paginate_by = 25

    time_ranges = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "all": None,
    }

    def get_queryset(self):
        queryset = Alert.objects.select_related("assigned_to")
        self.filters = {
            key: self.request.GET.get(key, "").strip()
            for key in ("status", "severity", "rule_id", "assignee", "range")
        }
        status = self.filters["status"] or "active"
        self.filters["status"] = status
        if status == "active":
            queryset = queryset.filter(
                status__in=[Alert.Status.NEW, Alert.Status.INVESTIGATING]
            )
        elif status != "all" and status in Alert.Status.values:
            queryset = queryset.filter(status=status)
        if self.filters["severity"] in {
            str(value) for value, _ in Alert.Severity.choices
        }:
            queryset = queryset.filter(severity=self.filters["severity"])
        if self.filters["rule_id"]:
            queryset = queryset.filter(rule_id__icontains=self.filters["rule_id"])
        assignee = self.filters["assignee"]
        if assignee == "me":
            queryset = queryset.filter(assigned_to=self.request.user)
        elif assignee == "unassigned":
            queryset = queryset.filter(assigned_to__isnull=True)
        elif assignee:
            queryset = queryset.filter(assigned_to_id=assignee)

        range_value = self.filters["range"] or "all"
        if range_value not in self.time_ranges:
            range_value = "all"
        self.filters["range"] = range_value
        duration = self.time_ranges[range_value]
        if duration is not None:
            queryset = queryset.filter(last_event_time__gte=timezone.now() - duration)
        return queryset.order_by("-severity", "-last_event_time")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(
            {
                "filters": self.filters,
                "statuses": [("active", "New and investigating"), ("all", "All")]
                + list(Alert.Status.choices),
                "severities": Alert.Severity.choices,
                "assignees": get_user_model().objects.order_by("username"),
                "time_ranges": [
                    ("1h", "Last hour"),
                    ("24h", "Last 24 hours"),
                    ("7d", "Last 7 days"),
                    ("all", "All time"),
                ],
            }
        )
        return context


class AlertDetailView(RolePermissionMixin, DetailView):
    required_permissions = ("events.view_alert",)
    model = Alert
    template_name = "events/alert_detail.html"
    context_object_name = "alert"

    def get_queryset(self):
        return Alert.objects.select_related("assigned_to")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        technique = self.object.attack_technique
        technique_path = technique.replace(".", "/")
        context.update(
            {
                "attack_url": (
                    f"https://attack.mitre.org/techniques/{technique_path}/"
                    if technique
                    else ""
                ),
                "linked_events": self.object.events.order_by("-event_time", "-pk")[
                    :100
                ],
                "notification_logs": self.object.notification_logs.all(),
                "status_form": AlertStatusForm(initial={"status": self.object.status}),
                "assignment_form": AlertAssignmentForm(
                    initial={"assignee": self.object.assigned_to_id}
                ),
                "case_promote_form": CasePromoteForm(),
            }
        )
        return context


class AlertPromoteView(RolePermissionMixin, View):
    required_permissions = ("events.add_case",)

    def dispatch(self, request, *args, **kwargs):
        if request.method == "POST" and request.POST.get("action") == "link":
            self.required_permissions = ("events.change_case",)
        return super().dispatch(request, *args, **kwargs)

    def post(self, request, pk):
        alert = Alert.objects.get(pk=pk)
        form = CasePromoteForm(request.POST)
        if not form.is_valid():
            messages.error(request, "; ".join(
                error
                for errors in form.errors.values()
                for error in errors
            ))
            return redirect("alert-detail", pk=alert.pk)

        if form.cleaned_data["action"] == CasePromoteForm.ACTION_CREATE:
            case = create_case_from_alert(alert, request.user)
            messages.success(request, "Case created from alert.")
        else:
            case = form.cleaned_data["case"]
            try:
                link_alert(case, alert, request.user)
            except ValidationError as exc:
                messages.error(request, " ".join(exc.messages))
                return redirect("alert-detail", pk=alert.pk)
            messages.success(request, "Alert added to case.")
        return redirect("case-detail", pk=case.pk)


class AlertStatusView(RolePermissionMixin, View):
    required_permissions = ("events.change_alert",)

    def post(self, request, pk):
        alert = Alert.objects.get(pk=pk)
        form = AlertStatusForm(request.POST)
        if not form.is_valid():
            errors = [
                message
                for field_errors in form.errors.values()
                for message in field_errors
            ]
            messages.error(request, "; ".join(errors))
            return redirect("alert-detail", pk=alert.pk)
        old_status = alert.status
        try:
            change_alert_status(
                alert,
                form.cleaned_data["status"],
                request.user,
                form.cleaned_data["note"],
            )
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            audit_log(
                request,
                ALERT_STATUS_CHANGED,
                obj=alert,
                old_status=old_status,
                new_status=alert.status,
                note=form.cleaned_data["note"],
            )
            messages.success(request, "Alert status updated.")
        return redirect("alert-detail", pk=alert.pk)


class AlertAssignView(RolePermissionMixin, View):
    required_permissions = ("events.change_alert",)

    def post(self, request, pk):
        alert = Alert.objects.get(pk=pk)
        form = AlertAssignmentForm(request.POST)
        if not form.is_valid():
            messages.error(request, "Select a valid assignee.")
            return redirect("alert-detail", pk=alert.pk)
        old_assignee_id = alert.assigned_to_id
        assignee = form.cleaned_data["assignee"]
        assign_alert(alert, assignee, request.user)
        audit_log(
            request,
            ALERT_ASSIGNED,
            obj=alert,
            old_assignee_id=old_assignee_id,
            assignee_id=assignee.pk if assignee else None,
        )
        messages.success(request, "Alert assignment updated.")
        return redirect("alert-detail", pk=alert.pk)


class AuditLogView(RolePermissionMixin, ListView):
    required_permissions = ("events.view_auditlog",)
    model = AuditLog
    template_name = "events/audit.html"
    context_object_name = "audit_entries"
    paginate_by = 50

    def get_queryset(self):
        queryset = AuditLog.objects.select_related("actor").order_by("-timestamp")
        self.filters = {
            key: self.request.GET.get(key, "").strip()
            for key in ("actor", "action", "date_from", "date_to")
        }
        if self.filters["actor"]:
            queryset = queryset.filter(
                actor_username__icontains=self.filters["actor"]
            )
        if self.filters["action"]:
            queryset = queryset.filter(action__icontains=self.filters["action"])
        if self.filters["date_from"]:
            start_date = parse_date(self.filters["date_from"])
            if start_date is not None:
                queryset = queryset.filter(timestamp__date__gte=start_date)
        if self.filters["date_to"]:
            end_date = parse_date(self.filters["date_to"])
            if end_date is not None:
                queryset = queryset.filter(timestamp__date__lte=end_date)
        return queryset

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        for entry in context["audit_entries"]:
            entry.detail_text = json.dumps(
                entry.detail,
                indent=2,
                sort_keys=True,
                ensure_ascii=True,
            )
        context["filters"] = self.filters
        return context


class CaseListView(RolePermissionMixin, ListView):
    required_permissions = ("events.view_case",)
    model = Case
    template_name = "events/case_list.html"
    context_object_name = "cases"
    paginate_by = 25

    def get_queryset(self):
        queryset = Case.objects.select_related("owner", "created_by")
        self.filters = {
            key: self.request.GET.get(key, "").strip()
            for key in ("status", "owner")
        }
        if self.filters["status"] and self.filters["status"] in Case.Status.values:
            queryset = queryset.filter(status=self.filters["status"])
        if self.filters["owner"] == "me":
            queryset = queryset.filter(owner=self.request.user)
        elif self.filters["owner"] == "unassigned":
            queryset = queryset.filter(owner__isnull=True)
        elif self.filters["owner"].isdecimal():
            queryset = queryset.filter(owner_id=self.filters["owner"])
        return queryset.order_by("-created_at", "-pk")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(
            {
                "filters": self.filters,
                "statuses": Case.Status.choices,
                "owners": get_user_model().objects.order_by("username"),
            }
        )
        return context


class CaseDetailView(RolePermissionMixin, DetailView):
    required_permissions = ("events.view_case",)
    model = Case
    template_name = "events/case_detail.html"
    context_object_name = "case"

    def get_queryset(self):
        return Case.objects.select_related("owner", "created_by").prefetch_related(
            "alerts"
        )

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        event_ids = self.object.alerts.values_list("events__pk", flat=True)
        timeline = list(
            Event.objects.filter(pk__in=event_ids)
            .order_by("event_time", "pk")
            .distinct()[:301]
        )
        context.update(
            {
                "linked_alerts": self.object.alerts.order_by(
                    "-last_event_time", "-pk"
                ),
                "activities": self.object.activities.select_related("actor").all(),
                "notes": self.object.notes.select_related("author").all(),
                "evidence_timeline": timeline[:300],
                "timeline_has_more": len(timeline) > 300,
                "note_form": CaseNoteForm(),
                "status_form": CaseStatusForm(initial={"status": self.object.status}),
                "assignment_form": CaseAssignmentForm(
                    initial={"owner": self.object.owner_id}
                ),
                "close_form": CaseCloseForm(),
            }
        )
        return context


class CaseReportView(RolePermissionMixin, View):
    required_permissions = ("events.export_report",)

    def get(self, request, pk):
        case = get_object_or_404(Case, pk=pk)
        pdf = build_report_pdf(build_report_data(case))
        audit_log(request, REPORT_EXPORTED, obj=case, format="pdf")
        response = HttpResponse(pdf, content_type="application/pdf")
        response["Content-Disposition"] = (
            f'attachment; filename="GridWatch_incident_{case.pk}.pdf"'
        )
        return response


class CaseNoteView(RolePermissionMixin, View):
    required_permissions = ("events.add_casenote",)

    def post(self, request, pk):
        case = Case.objects.get(pk=pk)
        form = CaseNoteForm(request.POST)
        if not form.is_valid():
            messages.error(request, "; ".join(
                error
                for errors in form.errors.values()
                for error in errors
            ))
        else:
            try:
                add_note(case, request.user, form.cleaned_data["body"])
            except ValidationError as exc:
                messages.error(request, " ".join(exc.messages))
            else:
                messages.success(request, "Investigation note added.")
        return redirect("case-detail", pk=case.pk)


class CaseStatusView(RolePermissionMixin, View):
    required_permissions = ("events.change_case",)

    def post(self, request, pk):
        case = Case.objects.get(pk=pk)
        form = CaseStatusForm(request.POST)
        if not form.is_valid():
            messages.error(request, "Select a valid case status.")
        else:
            try:
                change_case_status(case, form.cleaned_data["status"], request.user)
            except ValidationError as exc:
                messages.error(request, " ".join(exc.messages))
            else:
                messages.success(request, "Case status updated.")
        return redirect("case-detail", pk=case.pk)


class CaseAssignView(RolePermissionMixin, View):
    required_permissions = ("events.change_case",)

    def post(self, request, pk):
        case = Case.objects.get(pk=pk)
        form = CaseAssignmentForm(request.POST)
        if not form.is_valid():
            messages.error(request, "Select a valid case owner.")
        else:
            assign_case(case, form.cleaned_data["owner"], request.user)
            messages.success(request, "Case owner updated.")
        return redirect("case-detail", pk=case.pk)


class CaseCloseView(RolePermissionMixin, View):
    required_permissions = ("events.change_case",)

    def post(self, request, pk):
        case = Case.objects.get(pk=pk)
        form = CaseCloseForm(request.POST)
        if not form.is_valid():
            messages.error(request, "; ".join(
                error
                for errors in form.errors.values()
                for error in errors
            ))
        else:
            try:
                close_case(
                    case,
                    request.user,
                    form.cleaned_data["outcome"],
                    form.cleaned_data["summary"],
                )
            except ValidationError as exc:
                messages.error(request, " ".join(exc.messages))
            else:
                messages.success(request, "Case closed.")
        return redirect("case-detail", pk=case.pk)


class IngestView(APIView):
    authentication_classes = [SourceTokenAuthentication]
    permission_classes = [IsIngestSource]

    def post(self, request):
        if request.auth.source_type == SourceType.SENSOR:
            raise PermissionDenied()

        if request.auth.source_type in {
            SourceType.WINDOWS_SECURITY,
            SourceType.SYSMON,
        }:
            return self._post_structured(request)

        payload = (
            {"events": request.data}
            if isinstance(request.data, list)
            else request.data
        )
        serializer = BatchSerializer(data=payload)
        serializer.is_valid(raise_exception=True)

        records = serializer.validated_data["events"]
        enqueue_raw_events(request.auth, records)
        return Response({"accepted": len(records)}, status=202)

    def _post_structured(self, request):
        body = request.data
        records = body if isinstance(body, list) else (
            body.get("events") if isinstance(body, dict) else None
        )
        if (
            not isinstance(records, list)
            or not 1 <= len(records) <= 500
            or any(not _valid_structured_record(record) for record in records)
        ):
            return Response(
                {"detail": "Expected 1 to 500 valid structured event objects."},
                status=400,
            )
        if any(
            "message" in record
            and not _has_structured_event_identity(record)
            for record in records
        ):
            return Response(
                {"detail": "Message-only records are not accepted."},
                status=400,
            )

        counts = ingest_structured_records(
            request.auth,
            records,
            timezone.now(),
        )
        return Response(
            {
                "accepted": counts["accepted"],
                "ignored": counts["ignored"],
            },
            status=202,
        )


def _valid_structured_record(record):
    def valid_value(value, depth):
        if isinstance(value, dict):
            if depth > 4 or len(value) > 100:
                return False
            return all(valid_value(item, depth + 1) for item in value.values())
        if isinstance(value, list):
            if depth > 4:
                return False
            return all(valid_value(item, depth + 1) for item in value)
        return True

    return isinstance(record, dict) and valid_value(record, 1)


def _has_structured_event_identity(record):
    channel = record.get("Channel", record.get("channel"))
    event_id = record.get("EventID", record.get("event_id"))
    system = record.get("System")
    if isinstance(system, dict):
        if channel is None:
            channel = system.get("Channel", system.get("channel"))
        if event_id is None:
            event_id = system.get("EventID", system.get("event_id"))
    return channel is not None and event_id is not None


class SensorIngestView(APIView):
    authentication_classes = [SourceTokenAuthentication]
    permission_classes = [IsIngestSource]

    def post(self, request):
        content_length = request.META.get("CONTENT_LENGTH")
        if content_length:
            try:
                if int(content_length) > settings.SENSOR_MAX_BODY_BYTES:
                    return Response(
                        {"detail": "Request body too large."},
                        status=413,
                    )
            except ValueError:
                pass

        try:
            body = request.body
        except RequestDataTooBig:
            return Response({"detail": "Request body too large."}, status=413)
        if len(body) > settings.SENSOR_MAX_BODY_BYTES:
            return Response({"detail": "Request body too large."}, status=413)

        try:
            raw_text = body.decode("utf-8")
            data = json.loads(raw_text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return Response({"detail": "Invalid JSON."}, status=400)

        try:
            payload = validate_sensor_payload(data)
        except ValidationError as exc:
            detail = (
                exc.message_dict
                if hasattr(exc, "message_dict")
                else exc.messages
            )
            return Response(detail, status=400)

        source = request.auth
        if source.source_type != SourceType.SENSOR:
            raise PermissionDenied()
        device = Device.objects.filter(source=source, is_active=True).first()
        if device is None:
            raise PermissionDenied()
        if payload["device_id"] != device.device_id:
            raise PermissionDenied()

        process_sensor_message(source, raw_text, payload, timezone.now())
        return Response({"accepted": 1}, status=202)
