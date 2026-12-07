import ipaddress
import json
from datetime import timedelta

from django.contrib import messages
from django.utils import timezone
from django.utils.dateparse import parse_date
from django.views.generic import DetailView, ListView
from rest_framework.response import Response
from rest_framework.views import APIView

from events.authentication import SourceTokenAuthentication
from events.ingest import enqueue_raw_events
from events.mixins import RolePermissionMixin
from events.models import AuditLog, Event
from events.permissions import IsIngestSource
from events.serializers import BatchSerializer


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
