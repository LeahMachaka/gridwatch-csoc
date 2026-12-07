import ipaddress
import json
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.utils.dateparse import parse_date
from django.views import View
from django.views.generic import DetailView, ListView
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
from events.forms import (
    AlertAssignmentForm,
    AlertStatusForm,
    CaseAssignmentForm,
    CaseCloseForm,
    CaseNoteForm,
    CasePromoteForm,
    CaseStatusForm,
)
from events.ingest import enqueue_raw_events
from events.mixins import RolePermissionMixin
from events.models import Alert, AuditLog, Case, Event
from events.permissions import IsIngestSource
from events.reports import build_report_data, build_report_pdf
from events.serializers import BatchSerializer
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
