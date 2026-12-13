# Security design and threat model

This document describes the security design of GridWatch itself. It does not
claim that the project is production ready.

## Authentication and roles

The web application uses Django authentication. Roles are Viewer, Analyst, and
Admin. Viewers can read events, alerts, cases, and case notes. Analysts can
change alert status and assignment, manage cases and notes, and export reports.
Admins have the broadest application permissions and can view the audit log.
Superusers receive the Admin role. Access to Django administration is controlled
separately by Django staff status.

The ingest API authenticates source bearer credentials. A source must be active
for authentication to succeed. The sensor API additionally requires an active
registered device and a payload device ID matching that device.

## Source and device credentials

Source credentials are generated once and displayed once by the source creation
command. The database stores a SHA-256 hash of the credential, not the
credential itself. Authentication hashes the presented credential and compares
it to the stored hash.

The device creation command creates a linked sensor source and displays its
credential once. The source stores the credential hash. The command and
configuration guides require the credential to be kept out of the repository.

## Audit log and limits

The application audit log records authentication outcomes, alert status and
assignment changes, case actions, report exports, and user creation. Entries
contain the action, timestamp, actor where available, object, request IP,
user agent, and sanitized detail.

The audit helper removes detail keys containing `password`, `token`, or
`secret`, truncates string detail values to 500 characters, and truncates
actor usernames and user-agent values. Audit write failures are logged and do
not interrupt the audited action.

The audit log is append-only at the application level. A database administrator
can still alter or remove rows. The project does not provide database-level
protection such as a hash chain.

## Input validation and size limits

The batch ingest API accepts one to 1,000 records. Each message is a
non-empty string with a maximum length of 8,192 characters. Host values have a
maximum length of 255 characters.

Structured event ingestion accepts one to 500 objects. Objects can contain at
most 100 keys at each object level and a maximum nesting depth of 4. Each
serialized structured record is limited by `STRUCTURED_MAX_EVENT_BYTES`, which
defaults to 16,384 bytes. Unsupported channel and event ID pairs are ignored.

The sensor API limits the request body by `SENSOR_MAX_BODY_BYTES`, which
defaults to 4,096 bytes. Sensor payloads reject unknown fields, require known
device identity fields, validate integer ranges, and limit readings to ten
values. Reading names and firmware labels use constrained formats.

## Log injection and output escaping

Raw event text is stored as received and rendered through Django templates.
Template values are escaped before HTML output. The event detail page renders
raw event text in a `pre` element, and Django template escaping applies to that
value.

The audit helper sanitizes detail keys and values before storing them. It
removes sensitive detail keys and limits string values.

## Webhook signing

Webhook delivery serializes the alert metadata as compact JSON and sends the
exact body bytes. When `WEBHOOK_SECRET` is set, the request header contains:

```text
X-GridWatch-Signature: sha256=<lowercase hexadecimal HMAC-SHA256>
```

The receiver must verify the signature over the original body bytes before
parsing or re-serializing JSON. The signature is calculated with HMAC-SHA256
using the configured shared secret.

## Sensor replay protection

Sensor sequence validation uses the stored boot ID and last accepted sequence.
A sequence equal to or lower than the last accepted sequence is marked as a
replay and does not advance stored sequence or last-seen state. A sequence
greater than the last accepted sequence plus one is marked as a gap. Replay
protection is therefore scoped to one boot and relies on sequence numbers.

## Secrets handling

The `.env` file is local and not committed. Source and device credentials are
shown once and should be stored only in the shipper or device configuration.
Webhook and email secrets belong in environment configuration.

The application does not include raw credentials in notifications. Webhook
metadata contains alert fields and links, not raw log lines.

## Known gaps

- There is no multi-factor authentication.
- There is no single sign-on.
- The lab uses plain HTTP.
- Cookies are not marked secure unless `SECURE_COOKIES` is set.
- Sensor messages are authenticated by bearer credential but are not signed.
- Anyone with a valid sensor credential can impersonate that device.
- The audit log is append-only only at the application level.
- All users can see all alerts and cases. There is no per-team separation.
