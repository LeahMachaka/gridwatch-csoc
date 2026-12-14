import os

from celery import Celery
from celery.schedules import crontab

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

app = Celery("gridwatch")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks(["events"], related_name="notifications")
app.autodiscover_tasks()
app.conf.beat_schedule = {
    "purge-old-events-daily": {
        "task": "events.tasks.purge_events",
        "schedule": crontab(hour=3, minute=0),
    },
    "check-device-health-every-30-seconds": {
        "task": "events.tasks.check_device_health",
        "schedule": 30.0,
    },
    "update-baselines-hourly": {
        "task": "events.tasks.update_baselines",
        "schedule": 3600.0,
    },
    "scan-logins-every-60-seconds": {
        "task": "events.tasks.scan_logins",
        "schedule": 60.0,
    },
    "check-volume-every-5-minutes": {
        "task": "events.tasks.check_volume_task",
        "schedule": 300.0,
    },
    "health-ping-every-30-seconds": {
        "task": "events.tasks.health_ping",
        "schedule": 30.0,
        "kwargs": {"sent_at": None},
    },
}
