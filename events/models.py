from django.conf import settings
from django.core.validators import (
    MaxValueValidator,
    MinValueValidator,
    RegexValidator,
)
from django.db import models
from django.db.models import QuerySet


class SourceType(models.TextChoices):
    LINUX_AUTH = "linux_auth", "Linux authentication"
    WEB_ACCESS = "web_access", "Web access"
    WINDOWS_SECURITY = "windows_security", "Windows security"
    SYSMON = "sysmon", "Sysmon"
    FIREWALL = "firewall", "Firewall"
    SENSOR = "sensor", "Sensor"
    INTERNAL = "internal", "Internal"


class Source(models.Model):
    name = models.CharField(max_length=255, unique=True)
    source_type = models.CharField(max_length=32, choices=SourceType.choices)
    token_hash = models.CharField(max_length=64)
    is_active = models.BooleanField(default=True)
    silent_after_seconds = models.PositiveIntegerField(null=True, blank=True)
    health_status = models.CharField(
        max_length=16,
        choices=(("healthy", "Healthy"), ("silent", "Silent")),
        default="healthy",
    )
    silent_since = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(null=True, blank=True)

    class Meta:
        permissions = [
            ("view_system_health", "Can view system health"),
        ]

    def __str__(self):
        return self.name


class BaselineProfile(models.Model):
    kind = models.CharField(max_length=64)
    entity = models.CharField(max_length=255)
    data = models.JSONField(default=dict)
    sample_count = models.PositiveIntegerField(default=0)
    computed_at = models.DateTimeField()

    class Meta:
        unique_together = ("kind", "entity")


class ScanCheckpoint(models.Model):
    name = models.CharField(max_length=64, unique=True)
    last_id = models.BigIntegerField(default=0)


class Device(models.Model):
    class DeviceType(models.TextChoices):
        TILT_MOTION = "tilt_motion", "Tilt or motion"
        LEAKAGE = "leakage", "Leakage"
        CONTINUITY = "continuity", "Continuity"
        OTHER = "other", "Other"

    class Status(models.TextChoices):
        HEALTHY = "healthy", "Healthy"
        SILENT = "silent", "Silent"

    source = models.OneToOneField(
        Source,
        on_delete=models.PROTECT,
        related_name="device",
    )
    device_id = models.CharField(
        max_length=64,
        unique=True,
        validators=[
            RegexValidator(
                regex=r"^[a-z0-9][a-z0-9-]{2,63}$",
                message="Use 3 to 64 lowercase letters, digits, or hyphens.",
            )
        ],
    )
    name = models.CharField(max_length=255, blank=True)
    site = models.CharField(max_length=255, blank=True)
    location = models.CharField(max_length=255, blank=True)
    device_type = models.CharField(
        max_length=16,
        choices=DeviceType.choices,
        default=DeviceType.OTHER,
    )
    gateway_host = models.CharField(max_length=255)
    gateway_ip = models.GenericIPAddressField(null=True, blank=True)
    firmware = models.CharField(max_length=20, blank=True)
    heartbeat_interval_seconds = models.PositiveIntegerField(
        default=60,
        validators=[MinValueValidator(5)],
    )
    baseline = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=True)
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.HEALTHY,
    )
    silent_since = models.DateTimeField(null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    last_boot = models.BigIntegerField(null=True, blank=True)
    last_seq = models.BigIntegerField(null=True, blank=True)
    last_battery_pct = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        validators=[MaxValueValidator(100)],
    )
    last_rssi = models.SmallIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(-127), MaxValueValidator(0)],
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.device_id


class Event(models.Model):
    class Domain(models.TextChoices):
        IT = "it", "IT"
        PHYSICAL = "physical", "Physical"

    class Outcome(models.TextChoices):
        SUCCESS = "success", "Success"
        FAILURE = "failure", "Failure"
        UNKNOWN = "unknown", "Unknown"

    event_time = models.DateTimeField()
    ingest_time = models.DateTimeField(auto_now_add=True)
    domain = models.CharField(max_length=16, choices=Domain.choices)
    source = models.ForeignKey(Source, on_delete=models.PROTECT)
    source_type = models.CharField(max_length=32, choices=SourceType.choices)
    host_or_device = models.CharField(max_length=255)
    category = models.CharField(max_length=64)
    action = models.CharField(max_length=128)
    outcome = models.CharField(
        max_length=16, choices=Outcome.choices, default=Outcome.UNKNOWN
    )
    user = models.CharField(max_length=255, blank=True, null=True)
    src_ip = models.GenericIPAddressField(null=True, blank=True)
    dst_ip = models.GenericIPAddressField(null=True, blank=True)
    severity = models.PositiveSmallIntegerField(
        default=0, validators=[MaxValueValidator(10)]
    )
    raw = models.TextField()
    extra = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-event_time"]
        indexes = [
            models.Index(fields=["event_time"], name="events_event_time_idx"),
            models.Index(
                fields=["host_or_device", "event_time"],
                name="events_host_time_idx",
            ),
            models.Index(
                fields=["source_type", "event_time"],
                name="events_type_time_idx",
            ),
            models.Index(fields=["user"], name="events_user_idx"),
            models.Index(fields=["src_ip"], name="events_src_ip_idx"),
        ]

    def __str__(self):
        return f"{self.action} on {self.host_or_device} at {self.event_time}"


class Alert(models.Model):
    class Severity(models.IntegerChoices):
        LOW = 1, "Low"
        MEDIUM = 2, "Medium"
        HIGH = 3, "High"
        CRITICAL = 4, "Critical"

    class Status(models.TextChoices):
        NEW = "new", "New"
        INVESTIGATING = "investigating", "Investigating"
        FALSE_POSITIVE = "false_positive", "False positive"
        TRUE_POSITIVE = "true_positive", "True positive"

    rule_id = models.CharField(max_length=64, db_index=True)
    rule_title = models.CharField(max_length=255)
    severity = models.PositiveSmallIntegerField(
        choices=Severity.choices,
        validators=[
            MinValueValidator(Severity.LOW),
            MaxValueValidator(Severity.CRITICAL),
        ],
    )
    attack_technique = models.CharField(max_length=16, blank=True)
    group_key = models.CharField(max_length=1024)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NEW)
    summary = models.TextField()
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="assigned_alerts",
    )
    resolution_note = models.TextField(blank=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    first_event_time = models.DateTimeField()
    last_event_time = models.DateTimeField()
    event_count = models.PositiveIntegerField()
    events = models.ManyToManyField(Event, blank=True, related_name="alerts")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(
                fields=["rule_id", "group_key", "last_event_time"],
                name="alerts_rule_group_time_idx",
            ),
            models.Index(fields=["status"], name="alerts_status_idx"),
            models.Index(fields=["created_at"], name="alerts_created_idx"),
        ]

    def __str__(self):
        return f"{self.rule_id}: {self.summary}"


class AppendOnlyQuerySet(QuerySet):
    def update(self, **kwargs):
        raise RuntimeError("Append-only records cannot be updated.")

    def delete(self):
        raise RuntimeError("Append-only records cannot be deleted.")


class Case(models.Model):
    class Status(models.TextChoices):
        OPEN = "open", "Open"
        IN_PROGRESS = "in_progress", "In progress"
        CLOSED = "closed", "Closed"

    class Outcome(models.TextChoices):
        TRUE_POSITIVE = "true_positive", "True positive"
        FALSE_POSITIVE = "false_positive", "False positive"
        BENIGN = "benign", "Benign"

    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    severity = models.PositiveSmallIntegerField(choices=Alert.Severity.choices)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.OPEN,
    )
    outcome = models.CharField(
        max_length=20,
        choices=Outcome.choices,
        blank=True,
    )
    closing_summary = models.TextField(blank=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="owned_cases",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_cases",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    alerts = models.ManyToManyField(Alert, blank=True, related_name="cases")

    class Meta:
        ordering = ["-created_at"]
        permissions = [("export_report", "Can export incident reports")]

    def __str__(self):
        return self.title


class CaseNote(models.Model):
    objects = AppendOnlyQuerySet.as_manager()

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="case_notes",
    )
    body = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise RuntimeError("Case notes cannot be updated.")
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise RuntimeError("Case notes cannot be deleted.")


class CaseActivity(models.Model):
    objects = AppendOnlyQuerySet.as_manager()

    class Kind(models.TextChoices):
        CREATED = "created", "Created"
        NOTE = "note", "Note"
        STATUS_CHANGE = "status_change", "Status change"
        ALERT_LINKED = "alert_linked", "Alert linked"
        ASSIGNED = "assigned", "Assigned"
        CLOSED = "closed", "Closed"

    case = models.ForeignKey(
        Case,
        on_delete=models.CASCADE,
        related_name="activities",
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="case_activities",
    )
    kind = models.CharField(max_length=20, choices=Kind.choices)
    detail = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-pk"]

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise RuntimeError("Case activities cannot be updated.")
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise RuntimeError("Case activities cannot be deleted.")


class NotificationLog(models.Model):
    class Channel(models.TextChoices):
        EMAIL = "email", "Email"
        WEBHOOK = "webhook", "Webhook"

    class Status(models.TextChoices):
        SENT = "sent", "Sent"
        FAILED = "failed", "Failed"

    alert = models.ForeignKey(
        Alert,
        on_delete=models.CASCADE,
        related_name="notification_logs",
    )
    channel = models.CharField(max_length=16, choices=Channel.choices)
    status = models.CharField(max_length=16, choices=Status.choices)
    error = models.TextField(blank=True, max_length=500)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-pk"]


class AuditLogQuerySet(QuerySet):
    def update(self, **kwargs):
        raise RuntimeError("Audit log entries cannot be updated.")

    def delete(self):
        raise RuntimeError("Audit log entries cannot be deleted.")


class AuditLog(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_logs",
    )
    actor_username = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=64, db_index=True)
    object_type = models.CharField(max_length=255, blank=True)
    object_id = models.CharField(max_length=255, blank=True)
    detail = models.JSONField(default=dict)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)

    objects = AuditLogQuerySet.as_manager()

    class Meta:
        ordering = ["-timestamp"]

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise RuntimeError("Audit log entries cannot be updated.")
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise RuntimeError("Audit log entries cannot be deleted.")

    def __str__(self):
        return f"{self.timestamp}: {self.action}"
