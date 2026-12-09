import hashlib
import ipaddress
import json
import math
import re
import secrets
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction

from config.settings import BASE_DIR
from events.audit import DEVICE_CREATED, audit_log
from events.models import Device, Source, SourceType

READING_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
DEVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")


def _reject_json_constant(value):
    raise ValueError(f"Invalid JSON number: {value}")


def _parse_baseline(value):
    try:
        baseline = json.loads(value, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise CommandError("--baseline must be a valid JSON object.") from exc

    if not isinstance(baseline, dict):
        raise CommandError("--baseline must be a JSON object.")

    cleaned = {}
    for reading, bounds in baseline.items():
        if not isinstance(reading, str) or not READING_NAME_RE.fullmatch(reading):
            raise CommandError(f"Invalid baseline reading name: {reading!r}.")
        if not isinstance(bounds, dict) or not {"min", "max"} <= bounds.keys():
            raise CommandError(
                f"Baseline for {reading!r} must include numeric min and max."
            )
        minimum = bounds["min"]
        maximum = bounds["max"]
        if (
            isinstance(minimum, bool)
            or not isinstance(minimum, (int, float))
            or isinstance(maximum, bool)
            or not isinstance(maximum, (int, float))
            or (
                isinstance(minimum, float)
                and not math.isfinite(minimum)
            )
            or (
                isinstance(maximum, float)
                and not math.isfinite(maximum)
            )
            or minimum > maximum
        ):
            raise CommandError(
                f"Baseline for {reading!r} must have numeric min <= max."
            )
        cleaned[reading] = {"min": minimum, "max": maximum}
    return cleaned


def _resolve_token_file(value):
    project_dir = BASE_DIR.resolve()
    path = Path(value)
    if not path.is_absolute():
        path = project_dir / path
    resolved = path.resolve()
    if resolved == project_dir or not resolved.is_relative_to(project_dir):
        raise CommandError("--token-file must be inside the project directory.")
    return resolved


def _append_token_file(path, device_id, token):
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = []
    if path.exists():
        try:
            entries = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CommandError(
                f"Could not read token file {str(path)!r} as a JSON list."
            ) from exc
        if not isinstance(entries, list):
            raise CommandError("The token file must contain a JSON list.")

    entries.append({"device_id": device_id, "token": token})
    try:
        path.write_text(
            json.dumps(entries, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise CommandError(f"Could not write token file {str(path)!r}.") from exc


class Command(BaseCommand):
    help = "Create a physical sensor device and display its token once."

    def add_arguments(self, parser):
        parser.add_argument("--id", required=True, dest="device_id")
        parser.add_argument("--site", default="")
        parser.add_argument("--location", default="")
        parser.add_argument(
            "--type",
            choices=[value for value, _ in Device.DeviceType.choices],
            default=Device.DeviceType.OTHER,
            dest="device_type",
        )
        parser.add_argument("--gateway-host", required=True)
        parser.add_argument("--gateway-ip")
        parser.add_argument("--heartbeat", type=int, default=60)
        parser.add_argument("--baseline", default="{}")
        parser.add_argument("--name", default="")
        parser.add_argument("--token-file")

    def handle(self, *args, **options):
        device_id = options["device_id"]
        if not DEVICE_ID_RE.fullmatch(device_id):
            raise CommandError("Invalid device ID.")
        if options["heartbeat"] < 5:
            raise CommandError("--heartbeat must be at least 5 seconds.")

        gateway_ip = options["gateway_ip"]
        if gateway_ip is not None:
            try:
                gateway_ip = str(ipaddress.ip_address(gateway_ip))
            except ValueError as exc:
                raise CommandError("--gateway-ip must be a valid IP address.") from exc

        baseline = _parse_baseline(options["baseline"])
        token_path = (
            _resolve_token_file(options["token_file"])
            if options["token_file"]
            else None
        )
        token = secrets.token_urlsafe(32)
        source_name = f"device:{device_id}"

        try:
            with transaction.atomic():
                if (
                    Device.objects.filter(device_id=device_id).exists()
                    or Source.objects.filter(name=source_name).exists()
                ):
                    raise CommandError(
                        f"A device with ID {device_id!r} already exists."
                    )

                source = Source.objects.create(
                    name=source_name,
                    source_type=SourceType.SENSOR,
                    token_hash=hashlib.sha256(
                        token.encode("utf-8")
                    ).hexdigest(),
                )
                device = Device.objects.create(
                    source=source,
                    device_id=device_id,
                    name=options["name"],
                    site=options["site"],
                    location=options["location"],
                    device_type=options["device_type"],
                    gateway_host=options["gateway_host"],
                    gateway_ip=gateway_ip,
                    heartbeat_interval_seconds=options["heartbeat"],
                    baseline=baseline,
                )
                audit_log(
                    None,
                    DEVICE_CREATED,
                    obj=device,
                    device_id=device.device_id,
                    source_name=source.name,
                )
                if token_path is not None:
                    _append_token_file(token_path, device_id, token)
        except IntegrityError as exc:
            raise CommandError(
                f"A device with ID {device_id!r} already exists."
            ) from exc

        self.stdout.write(
            self.style.WARNING(
                f"Device created. Token: {token}. It cannot be shown again."
            )
        )
        if token_path is not None:
            self.stdout.write(
                self.style.WARNING(
                    "The token file contains secrets and must stay untracked."
                )
            )
