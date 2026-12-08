# GridWatch workflow

GridWatch collects and normalizes events, evaluates detection rules, and provides a workflow for investigating alerts as cases. Times shown in the application and generated reports use UTC.

## Roles and permissions

| Capability | Viewer | Analyst | Admin |
|---|---:|---:|---:|
| View events, alerts, cases, and case notes | Yes | Yes | Yes |
| Use the dashboard | Yes | Yes | Yes |
| Change alert status and assignment | No | Yes | Yes |
| Create and update cases, add case notes | No | Yes | Yes |
| Export incident reports | No | Yes | Yes |
| View the audit log | No | No | Yes |

Superusers receive the Admin role. Admin is the application role with the broadest permissions. Access to the Django administration site is controlled separately by Django staff status.

## Alert lifecycle

Alerts begin in `new`. The allowed transitions are:

| Current status | Allowed next status |
|---|---|
| New | Investigating, False positive, True positive |
| Investigating | False positive, True positive |
| False positive | Investigating |
| True positive | Investigating |

Moving an alert to either closing status, False positive or True positive, requires a non-empty note of up to 2,000 characters. Reopening a closed alert also requires a note. The note records the reason for the decision; closing stores it as the resolution note and records the close time. Reopening clears the close time.

Analysts and Admins can assign alerts to a user. Viewers can read alerts but cannot submit changes.

## Cases

An Analyst or Admin can promote an alert into a new case. The new case is linked to that alert, takes its severity, and starts with an owner. If the alert is new, promotion moves it to Investigating. An alert can also be linked to an existing open case. Duplicate links and links to closed cases are refused.

Case notes are append only. Once added, a note cannot be edited or deleted through the application. The investigation log is a record of case activity, such as creation, linking alerts, status changes, assignments, notes, and closure. The evidence timeline is different: it combines the events attached to linked alerts, removes duplicates, sorts them by event time, and displays up to 300 entries. The activity log is newest first; the evidence timeline is chronological.

A case can be open, in progress, or closed. Closing requires one outcome, True positive, False positive, or Benign, and a non-empty summary of up to 3,000 characters. A closed case cannot be closed again or have new notes added.

## Audit log

The audit log records authentication outcomes, alert status and assignment changes, case actions, report exports, and user creation. Entries include the action, timestamp, actor when available, object, request IP address from `REMOTE_ADDR`, user agent, and sanitized detail. A deleted user's recorded actor name is retained.

Passwords are never recorded. Failed login entries contain only the attempted username, truncated to 150 characters. Detail keys containing `password`, `token`, or `secret` are removed, and string detail values are limited to 500 characters. The audit helper logs its own write failures and does not interrupt the action being audited.

Users with the audit-log permission can open **Audit log** in the navigation. The page supports actor, action, and date-range filters, shows UTC timestamps, and lists newest entries first, 50 per page. The displayed detail is formatted for reading.

## Notifications

Notification settings are configured through environment variables. Leave recipient lists and webhook settings empty to disable those channels.

| Setting | Purpose |
|---|---|
| `NOTIFY_MIN_SEVERITY` | Minimum alert severity to notify, as an integer. The default is `3`. |
| `NOTIFY_EMAIL_TO` | Comma-separated email recipients. |
| `WEBHOOK_URL` | Optional HTTP or HTTPS endpoint for JSON notifications. |
| `WEBHOOK_SECRET` | Optional shared secret used to sign webhook request bodies. |
| `SITE_URL` | Base URL used to construct alert links. |
| `EMAIL_BACKEND`, `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS`, `DEFAULT_FROM_EMAIL` | Email delivery configuration. The default backend writes messages to the console. |

Email messages contain the rule identifier and title, severity, group key, summary, first and last event times, and an alert link. Webhook JSON contains corresponding alert metadata, including the technique identifier and link. Neither channel includes raw log lines.

When `WEBHOOK_SECRET` is configured, the signature header is `X-GridWatch-Signature` with the value `sha256=` followed by the lowercase hexadecimal HMAC-SHA256 of the exact request body bytes. Verify the original bytes before parsing or re-serializing JSON. For example:

```python
import hashlib
import hmac
import os

expected = "sha256=" + hmac.new(
    os.environ["WEBHOOK_SECRET"].encode("utf-8"),
    request_body_bytes,
    hashlib.sha256,
).hexdigest()
signature_is_valid = hmac.compare_digest(
    expected,
    received_signature_header,
)
```

Notifications are queued only when a new alert is created and its severity meets the configured minimum. An alert update does not trigger a new notification. Delivery attempts are recorded in the notification log on the alert page.

## Incident reports

Analysts and Admins can export a case as a PDF report. The report captures case status, outcome, severity, owner, dates, description, and closing summary. It includes linked alert details, distinct ATT&CK techniques and links, affected hosts, users and source addresses, up to 50 chronological evidence events, analyst notes, and deduplicated recommendations from the linked detection rules. When there are more than 50 events, the report indicates how many were omitted. Exporting a report is recorded in the audit log. A report reflects the case and event data at export time.

## Dashboard

The dashboard is the landing page after login. Its summary cards show open alerts, high and critical open alerts, alerts created in the last 24 hours, open cases, and events ingested in the last 24 hours. Charts show alert counts by day for the last seven days, open alerts by severity, the top rules for the last seven days, and the most common source addresses among failed events in the last 24 hours. It also lists recent alerts and sources, marking sources stale when they have not been seen in more than 15 minutes or have never been seen.

## Demo

Run `python manage.py seed_demo` to create synthetic Linux and web sources and feed generated activity through the normal event processing and detection paths. Add `--with-sensors` to include three demo sensor devices and physical and cross-domain scenarios. The sensor scenarios cover heartbeats, tilt and tamper events, a replay and sequence gap, and a silent device. The command accepts `--days` to set the Linux and web history span and `--reset` to remove demo data after confirmation. Use `--yes` with `--reset` to skip that confirmation. Demo activity uses documentation-only address ranges, carries a demo marker, and does not send notifications. Repeated runs skip already-seeded activity; use `--reset` to regenerate it.

Screenshots are intended to live under `docs/img/`, and the sample report is intended to be `docs/sample_incident_report.pdf`. These assets are not present in this checkout and are pending.

## Limitations

- The audit log is append only at the application level. A database administrator could still alter or remove rows.
- There is no multi-factor authentication and no single sign-on.
- The lab runs on plain HTTP. Cookies are not marked secure unless `SECURE_COOKIES` is set.
- Notifications are best effort, retry a few times, and have no delivery guarantee.
- Notifications fire only when an alert is created, not when it is updated.
- All users can see all alerts and cases. There is no per-team separation.
- Reports reflect the data available at the moment of export.
- Demo data is synthetic.
