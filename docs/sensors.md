# Physical sensor monitoring

## Cable theft and vandalism use case

The prototype node is intended to detect and report disturbance to a cable
through tilt and motion sensing. It reports an observed disturbance to
GridWatch so an operator can investigate; it does not prevent theft or
vandalism. The current prototype uses an ESP32, a tilt sensor, a motion sensor,
and a buzzer. Current leakage sensing and LoRa communication are planned, not
built.

## Design and event path

A physical node reports JSON over HTTP to the sensor API at
`/api/sensor/ingest/`. The API authenticates the source, checks that the active
device registry entry belongs to that source, validates the payload, and passes
the message to the sensor processing path. Processing adds registry metadata,
normalizes the message as an event, and sends it through the same event
processing and detection pipeline as other sources.

Each device has a registry record linked to one sensor source. The registry
stores its device ID, site, location, device type, gateway host, optional
gateway IP address, heartbeat interval, and configured reading baselines. The
gateway IP is registry metadata, not a sensor payload field. It also tracks its
latest accepted sequence, boot ID, last-seen time, and health status. The source
stores a hash of its authentication credential rather than the credential
itself.

Create a device and its source with the `create_device` management command:

```sh
python manage.py create_device \
  --id node-01 \
  --site "Control room" \
  --location "Cabinet 1" \
  --type tilt_motion \
  --gateway-host edge-gateway \
  --gateway-ip 198.51.100.10 \
  --heartbeat 60 \
  --baseline '{"tilt_deg":{"min":-10,"max":15}}'
```

The command validates the device ID and baseline, creates the linked source and
device records, and records the creation in the audit log. The generated
credential must be handled securely and is not included in this guide.

## Message format

A heartbeat reports device health and readings:

```json
{
  "device_id": "node-01",
  "boot": 18,
  "seq": 41,
  "ts": "2026-12-08T12:00:00Z",
  "type": "heartbeat",
  "readings": {
    "tilt_deg": 2.5,
    "motion": false
  },
  "battery_pct": 91,
  "rssi": -60,
  "fw": "1.0.0"
}
```

A tamper event uses the same device and boot identity with the next sequence
number:

```json
{
  "device_id": "node-01",
  "boot": 18,
  "seq": 42,
  "ts": "2026-12-08T12:00:05Z",
  "type": "event",
  "event": "tamper",
  "readings": {
    "tilt_deg": 2.5
  }
}
```

The payload must be a JSON object with no unknown fields. Its required fields
are:

| Field | Rules |
|---|---|
| `device_id` | 3 to 64 lowercase letters, digits, or hyphens; starts with a lowercase letter or digit and must match the registered device. |
| `boot` | Integer from 0 to 4,294,967,295. A new value identifies a device boot. |
| `seq` | Integer from 0 to 4,294,967,295. The device increments it for each new message in the current boot. |
| `type` | One of `heartbeat`, `event`, or `boot`. |

An `event` message requires `event`, with a value of `tilt`, `motion`, or
`tamper`. The optional `ts` must be an ISO 8601 timestamp with a timezone.
Optional `readings` must be an object with no more than ten values. Reading
names start with a lowercase letter and contain only lowercase letters, digits,
or underscores, up to 32 characters. Reading values must be finite numbers or
booleans. Optional `battery_pct` is an integer from 0 to 100, `rssi` is an
integer from -127 to 0, and `fw` is a 1 to 20 character firmware label using
letters, digits, periods, underscores, or hyphens. Integer fields do not accept
booleans.

## API checks and event time

The API requires the active sensor source's bearer credential. A source must
have an active registered device, and the payload's `device_id` must match that
device. The API also enforces a request body size limit and rejects malformed
JSON or invalid fields.

Sequence validation uses the device's stored boot ID and sequence number:

- The first message, or a message with a new boot ID, is accepted and updates
  the stored sequence state.
- With the same boot ID, a sequence number equal to or below the last accepted
  number is marked as a replay. It creates an event for detection but does not
  advance the stored sequence or last-seen time.
- A sequence number greater than the last accepted number plus one is accepted
  and marked with a gap and its missing count.
- A normal next sequence number is accepted without an anomaly.

The optional device timestamp is compared with the API's received time. The
default clock drift tolerance is 120 seconds and can be configured. If the
difference exceeds the tolerance, the event is flagged for clock drift and its
event time is the received time. Otherwise the event time is the device
timestamp. If `ts` is absent, the received time is used. Detection windows use
event time.

The API compares numeric readings with the ranges configured in the device
registry. A value outside a configured range is accepted but marked with
baseline violation metadata for detection. Baselines are not learned
automatically. The gateway host is also taken from the registry, not trusted
from the payload, and is attached to the normalized event as
`extra.gateway_host`. When configured, the registry's gateway IP is attached to
sensor event metadata as `extra.gateway_ip`.

## Silence detection

The health task runs every 30 seconds and calls the device health check with the
current time. A device is marked silent when elapsed time since its last
accepted message is greater than its configured heartbeat interval multiplied
by the missed-heartbeat setting, which defaults to three. The check creates a
`heartbeat_missed` event for detection. When the device has a registered
gateway IP, this health event also includes `extra.gateway_ip`.

This check uses the clock because silence is the absence of a message. There is
no incoming event to trigger a rule at the moment a device stops reporting, so
the scheduled worker must compare the current time with the stored last-seen
time. The comparison receives the current time explicitly; sensor message
processing itself uses the received time supplied by the API.

## Physical and cross-domain rules

The seven `PHY` rules and both cross-domain `XDM` rules are enabled built-in
rules. Physical rules currently have no attack technique mapping.

| ID | Title | Severity | Description |
|---|---|---|---|
| PHY-001 | Device stopped reporting | High | Alerts when a registered device exceeds its missed-heartbeat threshold. |
| PHY-002 | Tamper event detected | Medium | Alerts on a sensor-reported tamper event. |
| PHY-003 | Repeated tamper events | High | Alerts on at least three tamper events from one device within ten minutes. |
| PHY-004 | Sensor reading outside its expected range | Medium | Alerts when a reading is outside a range configured for that device. |
| PHY-005 | Replayed sensor message | High | Alerts when a message repeats or goes backwards in sequence within the same boot. |
| PHY-006 | Repeated sensor message loss | Medium | Alerts on at least three sequence gaps from one device within fifteen minutes. |
| PHY-007 | Device clock drift | Medium | Alerts when a device timestamp exceeds the configured drift tolerance. |
| XDM-001 | Physical tamper followed by a login on the gateway host | Critical | Alerts when a tamper event is followed by a successful login on the associated gateway within ten minutes. |
| XDM-002 | Gateway network scan followed by device silence | High | Alerts when at least fifteen blocked firewall events to a gateway are followed by silence from a registered device on that gateway within ten minutes. |

### Cross-domain gateway linking

`XDM-001` links events using the gateway host name in these steps:

1. The registry stores the host associated with each physical device.
2. Sensor processing copies that registered value to the sensor event's
   `extra.gateway_host` field.
3. The first rule step matches a sensor tamper and groups it by
   `extra.gateway_host`.
4. The Linux authentication parser sets the login event's `host_or_device`
   from the host name in the log line. The second rule step matches a successful
   login and groups it by that field.
5. Both values are compared under the rule's shared `gateway` group label. If
   they match exactly and the login follows the tamper within ten minutes, the
   rule creates an alert.

The host name must be consistent in the device registry and the authentication
log. `XDM-001` does not infer a relationship from site, IP address, or a
similar-looking name.

`XDM-002` links a firewall scan to device silence using the registered gateway
IP. It groups blocked firewall events by `dst_ip`, then compares that value
with `extra.gateway_ip` on the device's `heartbeat_missed` event. Both steps
use the `gateway_ip` group label. The gateway IP must be configured on the
device registry entry; missing addresses do not correlate.

## Simulator

The sensor simulator sends the same JSON message format to the sensor API. It
supports these scenarios:

| Scenario | Behavior |
|---|---|
| `normal` | Sends regular heartbeats with readings. |
| `tamper_burst` | Sends several tamper events during the run. |
| `silence` | Stops sending heartbeats partway through the run. |
| `replay` | Resends an earlier payload unchanged. |
| `gap` | Skips sequence numbers to create sequence gaps. |
| `drift` | Sends timestamps beyond the configured clock drift tolerance. |
| `baseline` | Sends a reading outside the configured baseline. |
| `tamper` | Sends a single tamper event alongside heartbeats. |

The simulator reads the local device credentials for the selected devices.
Dry-run mode prints generated payloads without sending HTTP requests. It is
useful for checking payload shape and scenario behavior without contacting the
API.

## Hardware status

Not tested on hardware. Until a real hardware result is reported, physical
results in docs/results.md come from the simulator through the same API a real
node would use.

## Limitations

- There is no result from real hardware yet.
- The lab uses plain HTTP. TLS through the reverse proxy is planned.
- Tokens authenticate a device, but messages are not signed. Someone who
  obtains a token can impersonate that device.
- Replay protection relies on sequence numbers within one boot.
- Baselines are configured ranges, not learned values.
- Silence detection depends on the beat scheduler and a worker running.
- Cross-domain linking depends on the gateway host name matching exactly.
- Sequence rules still assume events arrive in roughly the right order.
- Leakage and continuity sensing and LoRa are planned and not built.
