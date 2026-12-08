import argparse
import json
import math
import random
import secrets
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

SCENARIOS = (
    "normal",
    "tamper_burst",
    "silence",
    "replay",
    "gap",
    "drift",
    "baseline",
    "tamper",
)


@dataclass
class SimulatedDevice:
    device_id: str
    token: str
    boot: int = field(default_factory=lambda: secrets.randbits(32))
    next_seq: int = 0
    created_count: int = 0
    sent_payloads: list = field(default_factory=list)

    def create_payload(self, message_type="heartbeat", event=None, tilt_deg=None):
        if tilt_deg is None:
            tilt_deg = round(random.uniform(1.5, 2.5), 2)

        payload = {
            "device_id": self.device_id,
            "boot": self.boot,
            "seq": self.next_seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "type": message_type,
        }
        self.next_seq += 1
        if message_type == "event":
            payload["event"] = event or "tilt"

        payload.update(
            {
                "readings": {
                    "tilt_deg": tilt_deg,
                    "motion": random.choice((False, True)),
                },
                "battery_pct": max(0, 100 - self.created_count // 10),
                "rssi": random.randint(-63, -57),
                "fw": "sim-0.1",
            }
        )
        self.created_count += 1
        self.sent_payloads.append(payload)
        return payload

    def replay_payload(self):
        if not self.sent_payloads:
            return None
        return dict(self.sent_payloads[0])


def load_tokens(path):
    with Path(path).open(encoding="utf-8") as token_file:
        entries = json.load(token_file)
    if not isinstance(entries, list):
        raise ValueError("Token file must contain a JSON list.")

    devices = {}
    for index, entry in enumerate(entries):
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("device_id"), str)
            or not isinstance(entry.get("token"), str)
            or not entry["token"]
        ):
            raise ValueError(f"Invalid token entry at index {index}.")
        if entry["device_id"] in devices:
            raise ValueError(f"Duplicate device ID at index {index}.")
        devices[entry["device_id"]] = entry["token"]
    return devices


def _build_schedule(scenario, interval, duration):
    if duration <= 0:
        return {}

    heartbeat_offsets = {
        index * interval
        for index in range(math.ceil(duration / interval))
    }

    if scenario == "baseline":
        return {0: ["baseline"]}
    if scenario == "silence":
        heartbeat_offsets = {
            offset for offset in heartbeat_offsets if offset < 30
        }

    schedule = {
        offset: ["drift" if scenario == "drift" else "heartbeat"]
        for offset in heartbeat_offsets
    }

    if scenario == "tamper" and 20 < duration:
        schedule.setdefault(20, []).append("tamper")
    elif scenario == "tamper_burst":
        for offset in (20, 25, 30):
            if offset < duration:
                schedule.setdefault(offset, []).append("tamper")
    elif scenario == "replay" and 20 < duration:
        schedule.setdefault(max(heartbeat_offsets), []).append("replay")
    elif scenario == "gap":
        for offset in (20, 30, 40):
            if offset < duration:
                schedule[offset] = ["gap"]

    return schedule


def _new_payload(device, schedule_kind):
    if schedule_kind == "tamper":
        return device.create_payload("event", "tamper")
    if schedule_kind == "baseline":
        return device.create_payload(tilt_deg=40)
    if schedule_kind == "gap":
        device.next_seq += 3
        return device.create_payload()
    payload = device.create_payload()
    if schedule_kind == "drift":
        future_time = datetime.now(timezone.utc) + timedelta(minutes=10)
        payload["ts"] = future_time.isoformat()
    return payload


def run_simulation(
    devices,
    base_url,
    scenario,
    interval,
    duration,
    dry_run=False,
):
    schedules = {
        device.device_id: _build_schedule(scenario, interval, duration)
        for device in devices
    }
    offsets = sorted(
        {
            offset
            for schedule in schedules.values()
            for offset in schedule
        }
    )
    results = Counter()
    started_at = time.monotonic() if not dry_run else 0.0

    for offset in offsets:
        if not dry_run:
            remaining = started_at + offset - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)

        for device in devices:
            for kind in schedules[device.device_id].get(offset, []):
                if kind == "replay":
                    payload = device.replay_payload()
                    if payload is None:
                        continue
                else:
                    payload = _new_payload(device, kind)

                if dry_run:
                    print(f"DRY-RUN {json.dumps(payload, sort_keys=True)}")
                    results["dry-run"] += 1
                    continue

                try:
                    response = requests.post(
                        f"{base_url.rstrip('/')}/api/sensor/ingest/",
                        json=payload,
                        headers={"Authorization": f"Bearer {device.token}"},
                        timeout=5,
                    )
                except requests.RequestException as error:
                    status = "error"
                    print(
                        f"device={device.device_id} seq={payload['seq']} "
                        f"status=error type={type(error).__name__}"
                    )
                else:
                    status = str(response.status_code)
                    print(
                        f"device={device.device_id} seq={payload['seq']} "
                        f"status={response.status_code}"
                    )
                results[status] += 1

    if not dry_run:
        remaining = started_at + duration - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)

    if dry_run:
        print(f"Summary: dry-run={results['dry-run']} (not sent)")
    else:
        summary = ", ".join(
            f"HTTP {status}={count}"
            if status != "error"
            else f"errors={count}"
            for status, count in sorted(results.items())
        )
        print(f"Summary: {summary or 'no messages sent'}")
    return results


def _positive_float(value):
    try:
        result = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("Must be a number.") from error
    if not math.isfinite(result) or result <= 0:
        raise argparse.ArgumentTypeError("Must be greater than zero.")
    return result


def _nonnegative_float(value):
    try:
        result = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("Must be a number.") from error
    if not math.isfinite(result) or result < 0:
        raise argparse.ArgumentTypeError("Must not be negative.")
    return result


def build_argument_parser():
    parser = argparse.ArgumentParser(description="Simulate GridWatch sensors.")
    parser.add_argument("--base-url", default="http://web:8000")
    parser.add_argument("--tokens", default="captures/sim_tokens.json")
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")
    parser.add_argument("--devices", help="Comma-separated device IDs.")
    parser.add_argument("--interval", type=_positive_float, default=10)
    parser.add_argument("--duration", type=_nonnegative_float, default=60)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv=None):
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    try:
        tokens = load_tokens(args.tokens)
    except FileNotFoundError:
        parser.error(
            f"Token file {args.tokens!r} was not found. Provision devices with "
            "`manage.py create_device --id <device-id> "
            "--gateway-host <gateway-host> "
            "--token-file captures/sim_tokens.json` first. "
            "The token file contains secrets and must stay untracked."
        )
    except (OSError, ValueError) as error:
        parser.error(f"Cannot load token file: {error}")

    selected_ids = (
        [device_id.strip() for device_id in args.devices.split(",")]
        if args.devices
        else list(tokens)
    )
    if not selected_ids or any(not device_id for device_id in selected_ids):
        parser.error("--devices must contain at least one device ID.")
    if len(set(selected_ids)) != len(selected_ids):
        parser.error("--devices contains duplicate device IDs.")

    missing_ids = [device_id for device_id in selected_ids if device_id not in tokens]
    if missing_ids:
        parser.error(
            "Unknown device ID(s): " + ", ".join(missing_ids)
        )

    devices = [
        SimulatedDevice(device_id=device_id, token=tokens[device_id])
        for device_id in selected_ids
    ]
    run_simulation(
        devices,
        args.base_url,
        args.scenario,
        args.interval,
        args.duration,
        dry_run=args.dry_run,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
