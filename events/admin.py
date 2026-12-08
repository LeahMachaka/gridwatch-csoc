from django.contrib import admin

from events.models import (
    Alert,
    AuditLog,
    Case,
    CaseActivity,
    CaseNote,
    Device,
    Event,
    Source,
)


@admin.register(Source)
class SourceAdmin(admin.ModelAdmin):
    list_display = ("name", "source_type", "is_active", "last_seen", "created_at")
    list_filter = ("source_type", "is_active")
    search_fields = ("name",)


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = (
        "device_id",
        "name",
        "site",
        "device_type",
        "status",
        "is_active",
        "last_seen",
    )
    list_filter = ("device_type", "status", "is_active", "site")
    search_fields = ("device_id", "name", "gateway_host", "site", "location")
    readonly_fields = (
        "status",
        "silent_since",
        "last_seen",
        "last_boot",
        "last_seq",
        "last_battery_pct",
        "last_rssi",
        "created_at",
    )


@admin.register(Event)
class EventAdmin(admin.ModelAdmin):
    list_display = (
        "event_time",
        "source",
        "source_type",
        "category",
        "action",
        "outcome",
        "severity",
        "host_or_device",
    )
    list_filter = ("source_type", "domain", "category", "outcome", "severity")
    search_fields = ("host_or_device", "user", "action", "raw")


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = (
        "rule_id",
        "rule_title",
        "severity",
        "status",
        "first_event_time",
        "last_event_time",
        "event_count",
        "created_at",
    )
    list_filter = ("rule_id", "severity", "status")
    search_fields = ("rule_id", "group_key")
    date_hierarchy = "created_at"
    raw_id_fields = ("events",)
    readonly_fields = ("status", "assigned_to", "resolution_note", "closed_at")


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = (
        "timestamp",
        "actor_username",
        "action",
        "object_type",
        "object_id",
        "ip_address",
    )
    list_filter = ("action",)
    search_fields = ("actor_username", "object_type", "object_id")
    date_hierarchy = "timestamp"

    def get_readonly_fields(self, request, obj=None):
        return tuple(field.name for field in self.model._meta.fields)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Case)
class CaseAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "status", "owner", "created_at")
    list_filter = ("severity", "status")
    search_fields = ("title", "description")
    readonly_fields = (
        "severity",
        "status",
        "outcome",
        "closing_summary",
        "owner",
        "created_by",
        "created_at",
        "updated_at",
        "closed_at",
        "alerts",
    )

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(CaseNote)
class CaseNoteAdmin(admin.ModelAdmin):
    list_display = ("case", "author", "created_at")
    readonly_fields = ("case", "author", "body", "created_at")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(CaseActivity)
class CaseActivityAdmin(admin.ModelAdmin):
    list_display = ("case", "kind", "actor", "created_at")
    readonly_fields = ("case", "actor", "kind", "detail", "created_at")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
