import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone as django_timezone

from events.demo_logs import HOST, build_scenarios
from events.detection import state
from events.detection.engine import reset_engine
from events.detection.state import MemoryWindowStore
from events.device_health import check_devices
from events.models import Alert, Case, Device, Event, Source, SourceType
from events.sensors import process_sensor_message, validate_sensor_payload
from events.tasks import evaluate_events, process_raw_events

_DEMO_SOURCES = {
    "demo-linux": SourceType.LINUX_AUTH,
    "demo-web": SourceType.WEB_ACCESS,
}
_DEMO_FIREWALL_SOURCE = ("demo-firewall", SourceType.FIREWALL)
_SENSOR_DEVICE_IDS = (
    "demo-node-01",
    "demo-node-02",
    "demo-node-03",
)
_SENSOR_HEARTBEAT_HOURS = (2, 14, 26, 38, 50, 62)
_ATTACK_SCENARIOS = (
    "ssh_bruteforce",
    "password_spraying",
    "success_after_failures",
    "sudo_failures",
    "new_user",
    "web_scan",
    "sqli",
    "traversal",
)


class Command(BaseCommand):
    help = "Seed the database with synthetic demo events and alerts."

    def add_arguments(self, parser):
        parser.add_argument("--reset", action="store_true")
        parser.add_argument("--yes", action="store_true")
        parser.add_argument("--days", type=int, default=3)
        parser.add_argument("--with-sensors", action="store_true")

    def handle(self, *args, **options):
        days = options["days"]
        if days < 1:
            raise CommandError("--days must be at least 1.")
        if options["reset"] and not options["yes"]:
            self.stdout.write(
                self.style.WARNING(
                    "This removes demo devices, sources, events, alerts, and cases "
                    "from the database."
                )
            )
            confirmation = input("Continue? [y/N] ").strip().lower()
            if confirmation not in {"y", "yes"}:
                raise CommandError("Demo reset cancelled.")

        sources = self._ensure_sources(with_sensors=options["with_sensors"])
        sensor_devices = (
            self._ensure_sensor_devices() if options["with_sensors"] else []
        )
        sensor_sources = (
            list(
                Source.objects.filter(
                    name__in=[
                        f"device:{device_id}" for device_id in _SENSOR_DEVICE_IDS
                    ],
                    source_type=SourceType.SENSOR,
                )
            )
            if options["reset"]
            else []
        )
        if options["reset"] and not options["with_sensors"]:
            sensor_devices = list(
                Device.objects.filter(
                    device_id__in=_SENSOR_DEVICE_IDS,
                    source__name__in=[
                        f"device:{device_id}" for device_id in _SENSOR_DEVICE_IDS
                    ],
                    source__source_type=SourceType.SENSOR,
                )
            )
        if options["reset"]:
            reset_sources = list(sources.values())
            if not options["with_sensors"]:
                firewall_source = Source.objects.filter(
                    name=_DEMO_FIREWALL_SOURCE[0],
                    source_type=_DEMO_FIREWALL_SOURCE[1],
                ).first()
                if firewall_source is not None:
                    reset_sources.append(firewall_source)
            self._reset_demo_data(
                reset_sources,
                sensor_devices,
                sensor_sources,
            )
            if options["with_sensors"]:
                sensor_devices = self._ensure_sensor_devices()

        now = django_timezone.now().astimezone(timezone.utc)
        self._seed_events(sources, days, now)
        if options["with_sensors"]:
            self._seed_sensor_events(
                sensor_devices,
                sources[SourceType.LINUX_AUTH],
                sources[SourceType.FIREWALL],
                now,
            )
        self.stdout.write(
            self.style.SUCCESS(
                f"Seeded synthetic demo activity across the last {days} day(s)."
            )
        )

    def _ensure_sources(self, with_sensors=False):
        sources = {}
        source_definitions = list(_DEMO_SOURCES.items())
        if with_sensors:
            source_definitions.append(_DEMO_FIREWALL_SOURCE)
        for name, source_type in source_definitions:
            token = secrets.token_urlsafe(32)
            source, created = Source.objects.get_or_create(
                name=name,
                defaults={
                    "source_type": source_type,
                    "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
                },
            )
            if source.source_type != source_type:
                raise CommandError(
                    f"Existing source {name!r} has the wrong source type."
                )
            sources[source_type] = source
        return sources

    def _ensure_sensor_devices(self):
        devices = []
        baseline = {"tilt_deg": {"min": -10, "max": 15}}
        for device_id in _SENSOR_DEVICE_IDS:
            source, _ = Source.objects.get_or_create(
                name=f"device:{device_id}",
                defaults={
                    "source_type": SourceType.SENSOR,
                    "token_hash": hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
                },
            )
            if source.source_type != SourceType.SENSOR:
                raise CommandError(
                    f"Existing source {source.name!r} has the wrong source type."
                )

            device, created = Device.objects.get_or_create(
                device_id=device_id,
                defaults={
                    "source": source,
                    "name": device_id,
                    "site": "Demo Site",
                    "location": "Demo Rack",
                    "device_type": Device.DeviceType.TILT_MOTION,
                    "gateway_host": HOST,
                    "gateway_ip": (
                        "198.51.100.10" if device_id == "demo-node-03" else None
                    ),
                    "heartbeat_interval_seconds": 60,
                    "baseline": baseline,
                },
            )
            if device.source_id != source.pk:
                raise CommandError(
                    f"Existing device {device_id!r} is linked to another source."
                )
            if not created:
                device.name = device_id
                device.site = "Demo Site"
                device.location = "Demo Rack"
                device.device_type = Device.DeviceType.TILT_MOTION
                device.gateway_host = HOST
                device.gateway_ip = (
                    "198.51.100.10" if device_id == "demo-node-03" else None
                )
                device.heartbeat_interval_seconds = 60
                device.baseline = baseline
                device.save(
                    update_fields=[
                        "name",
                        "site",
                        "location",
                        "device_type",
                        "gateway_host",
                        "gateway_ip",
                        "heartbeat_interval_seconds",
                        "baseline",
                    ]
                )
            devices.append(device)
        return devices

    def _reset_demo_data(self, sources, devices=(), sensor_sources=()):
        source_ids = [source.pk for source in sources]
        device_ids = [device.pk for device in devices]
        sensor_source_ids = {
            source.pk for source in sensor_sources
        } | {device.source_id for device in devices}
        source_ids.extend(sensor_source_ids)
        if not source_ids:
            return

        candidate_alerts = Alert.objects.filter(
            events__source_id__in=source_ids
        ).distinct()
        demo_alert_ids = [
            alert.pk
            for alert in candidate_alerts
            if not alert.events.exclude(source_id__in=source_ids).exists()
        ]
        demo_alert_id_set = set(demo_alert_ids)
        candidate_cases = Case.objects.filter(alerts__pk__in=demo_alert_ids).distinct()
        demo_case_ids = []
        for case in candidate_cases:
            linked_alert_ids = set(case.alerts.values_list("pk", flat=True))
            if linked_alert_ids and linked_alert_ids <= demo_alert_id_set:
                demo_case_ids.append(case.pk)

        with transaction.atomic():
            Case.objects.filter(pk__in=demo_case_ids).delete()
            Alert.objects.filter(pk__in=demo_alert_ids).delete()
            Event.objects.filter(source_id__in=source_ids).delete()
            Device.objects.filter(pk__in=device_ids).delete()
            Source.objects.filter(pk__in=sensor_source_ids).delete()

    def _seed_events(self, sources, days, now):
        if Event.objects.filter(source__in=sources.values()).exists():
            return
        span_seconds = days * 24 * 60 * 60
        scenario_count = len(_ATTACK_SCENARIOS) + 2
        base_start = now - timedelta(days=days)
        scheduled = []
        for index, scenario_id in enumerate(
            (*_ATTACK_SCENARIOS, "benign_linux", "benign_web")
        ):
            offset = int(span_seconds * (index + 0.5) / scenario_count)
            scenario_base = base_start + timedelta(seconds=offset)
            scenario = build_scenarios(scenario_base)[scenario_id]
            source = sources[scenario["source_type"]]
            scheduled.extend(
                (self._line_time(line), source, line) for line in scenario["lines"]
            )
        scheduled.sort(key=lambda item: item[0])

        previous_store = state._store_override
        memory_store = MemoryWindowStore()
        state._store_override = memory_store
        reset_engine()
        event_ids = []
        try:
            with patch(
                "events.tasks.evaluate_events.delay",
                side_effect=lambda ids: event_ids.extend(ids),
            ):
                for _, source, line in scheduled:
                    process_raw_events.run(
                        source.pk,
                        [
                            {
                                "message": line,
                                "host": HOST,
                                "extra": {"demo": True, "synthetic": True},
                            }
                        ],
                    )
            if event_ids:
                evaluate_events.run(event_ids)
        finally:
            memory_store.clear()
            state._store_override = previous_store
            reset_engine()

    def _seed_sensor_events(self, devices, linux_source, firewall_source, now):
        if any(
            event.extra.get("demo") is True
            for event in Event.objects.filter(
                source__device__in=devices
            ).only("extra")
        ):
            return

        base_start = now - timedelta(hours=72)
        actions = []
        for device in devices:
            for hour in _SENSOR_HEARTBEAT_HOURS:
                if device.device_id == "demo-node-03" and hour == 38:
                    continue
                actions.append(
                    (base_start + timedelta(hours=hour), "sensor", device, None)
                )

        def add_sensor_action(device_id, offset, event_name):
            device = next(item for item in devices if item.device_id == device_id)
            actions.append((base_start + offset, "sensor", device, event_name))

        for minutes in (0, 2, 4):
            add_sensor_action(
                "demo-node-01",
                timedelta(hours=18, minutes=minutes),
                "tamper",
            )
        add_sensor_action("demo-node-01", timedelta(hours=60), "tamper")

        for hour in (8, 42, 58):
            add_sensor_action("demo-node-02", timedelta(hours=hour), "tilt")
        add_sensor_action(
            "demo-node-02",
            timedelta(hours=32),
            "replay",
        )
        add_sensor_action(
            "demo-node-02",
            timedelta(hours=34),
            "gap",
        )

        for hour in (10, 55):
            add_sensor_action("demo-node-03", timedelta(hours=hour), "tilt")

        node_three = next(
            device for device in devices if device.device_id == "demo-node-03"
        )
        actions.append(
            (base_start + timedelta(hours=40, minutes=50), "sensor", node_three, None)
        )
        for index in range(15):
            actions.append(
                (
                    base_start
                    + timedelta(hours=40, minutes=50, seconds=5 + index * 10),
                    "firewall",
                    firewall_source,
                    index,
                )
            )
        actions.append(
            (
                base_start + timedelta(hours=40, minutes=53, seconds=1),
                "health_check",
                node_three,
                None,
            )
        )
        actions.append(
            (
                base_start + timedelta(hours=60, minutes=4),
                "login",
                linux_source,
                None,
            )
        )
        actions.sort(key=lambda action: action[0])

        boot_ids = {
            "demo-node-01": 101,
            "demo-node-02": 102,
            "demo-node-03": 103,
        }
        sequences = {device.device_id: 0 for device in devices}
        event_ids = []
        previous_store = state._store_override
        memory_store = MemoryWindowStore()
        state._store_override = memory_store
        reset_engine()

        def process_demo_records(source_id, records):
            for record in records:
                record["extra"] = {
                    **record.get("extra", {}),
                    "demo": True,
                    "synthetic": True,
                }
            process_raw_events.run(source_id, records)

        try:
            with (
                patch(
                    "django.db.transaction.on_commit",
                    side_effect=lambda callback: callback(),
                ),
                patch(
                    "events.sensors.process_raw_events.delay",
                    side_effect=process_demo_records,
                ),
                patch(
                    "events.tasks.evaluate_events.delay",
                    side_effect=lambda ids: event_ids.extend(ids),
                ),
            ):
                for received_at, action, subject, event_name in actions:
                    if action == "health_check":
                        health_events = check_devices(received_at)
                        for event in health_events:
                            event.extra = {
                                **event.extra,
                                "demo": True,
                                "synthetic": True,
                            }
                            event.save(update_fields=["extra"])
                        continue

                    if action == "login":
                        raw = (
                            f"{received_at.isoformat()} {HOST} "
                            "sshd[2000]: Accepted publickey for demouser "
                            "from 203.0.113.70 port 5400 ssh2"
                        )
                        process_raw_events.run(
                            subject.pk,
                            [
                                {
                                    "message": raw,
                                    "host": HOST,
                                    "timestamp": received_at.isoformat(),
                                    "extra": {
                                        "demo": True,
                                        "synthetic": True,
                                    },
                                }
                            ],
                        )
                        continue

                    if action == "firewall":
                        raw = (
                            f"{received_at.isoformat()} {HOST} kernel: "
                            "[UFW BLOCK] IN=eth0 OUT= "
                            "SRC=198.51.100.70 DST=198.51.100.10 "
                            f"PROTO=TCP SPT={54000 + event_name} "
                            f"DPT={2000 + event_name}"
                        )
                        process_raw_events.run(
                            subject.pk,
                            [
                                {
                                    "message": raw,
                                    "host": HOST,
                                    "timestamp": received_at.isoformat(),
                                    "extra": {
                                        "demo": True,
                                        "synthetic": True,
                                    },
                                }
                            ],
                        )
                        continue

                    device = subject
                    sequence = sequences[device.device_id]
                    if event_name == "replay":
                        if sequence == 0:
                            raise CommandError(
                                "Cannot create a replay before a heartbeat."
                            )
                    elif event_name == "gap":
                        sequence += 2
                        sequences[device.device_id] = sequence
                    else:
                        sequence += 1
                        sequences[device.device_id] = sequence

                    payload = {
                        "device_id": device.device_id,
                        "boot": boot_ids[device.device_id],
                        "seq": sequence,
                        "type": (
                            "event"
                            if event_name in {"tilt", "tamper"}
                            else "heartbeat"
                        ),
                        "readings": {"tilt_deg": 2.5},
                    }
                    if event_name in {"tilt", "tamper"}:
                        payload["event"] = event_name
                    raw = json.dumps(payload, separators=(",", ":"))
                    process_sensor_message(
                        device.source,
                        raw,
                        validate_sensor_payload(payload),
                        received_at,
                    )

            if event_ids:
                evaluate_events.run(event_ids)
        finally:
            memory_store.clear()
            state._store_override = previous_store
            reset_engine()

    @staticmethod
    def _line_time(line):
        timestamp = line.split(" ", 1)[0]
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
