from django.contrib import admin

from events.models import Alert, AuditLog, Event, Source


@admin.register(Source)
class SourceAdmin(admin.ModelAdmin):
    list_display = ("name", "source_type", "is_active", "last_seen", "created_at")
    list_filter = ("source_type", "is_active")
    search_fields = ("name",)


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
