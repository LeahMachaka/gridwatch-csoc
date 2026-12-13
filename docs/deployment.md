# Deployment

## Docker Compose

Copy `.env.example` to `.env`, set local values, and start the stack:

```sh
cp .env.example .env
docker compose up --build
```

The Compose file starts PostgreSQL and Redis, a migration service, the web
service, the Celery worker, and the beat scheduler. The migration service runs
`python manage.py migrate`. Web, worker, and beat wait for it to complete.

The web service publishes port 8000. The basic health endpoint is
`/health/`. The deep endpoint is `/health/deep/`.

## Environment variables

Every variable in `.env.example` is listed here.

| Variable | Meaning |
|---|---|
| `SECRET_KEY` | Django signing key. Set a strong random local value. |
| `DEBUG` | Django debug mode. Use false in production. |
| `SECURE_COOKIES` | Mark secure cookies when the application is served over HTTPS. |
| `ALLOWED_HOSTS` | Comma-separated hosts accepted by Django. |
| `DATABASE_URL` | PostgreSQL connection URL used by Django. |
| `REDIS_URL` | Redis connection URL used by Celery and detection window state. |
| `EVENT_RETENTION_DAYS` | Age in days used by the retention purge. |
| `DEVICE_CLOCK_DRIFT_SECONDS` | Allowed sensor timestamp drift in seconds. |
| `DEVICE_MISSED_HEARTBEATS` | Missed heartbeat multiplier used by device silence checks. |
| `SENSOR_MAX_BODY_BYTES` | Maximum sensor HTTP request body size. |
| `WINDOWS_ALLOWED_EVENTS` | Comma-separated channel and event ID pairs accepted for structured Windows ingestion. |
| `STRUCTURED_MAX_EVENT_BYTES` | Maximum serialized size of one structured event record. |
| `BASELINE_WINDOW_DAYS` | Login history window in days. |
| `BASELINE_MIN_LOGINS` | Minimum login count for a mature user profile. |
| `BASELINE_MIN_DAYS` | Minimum distinct UTC dates for a mature user profile. |
| `BASELINE_RARE_HOUR_FRACTION` | Fraction below which an hour is rare in a login profile. |
| `BASELINE_VOLUME_BUCKET_MINUTES` | Event volume bucket size in minutes. |
| `BASELINE_VOLUME_SIGMA` | Sigma multiplier for volume spike detection. |
| `BASELINE_VOLUME_MIN_COUNT` | Minimum count used by the volume spike threshold. |
| `BASELINE_VOLUME_MIN_MEDIAN_FOR_DROP` | Minimum median count needed for a volume drop. |
| `QUEUE_BACKLOG_THRESHOLD` | Queue depth that triggers a backlog check. |
| `WORKER_LAG_SECONDS` | Worker lag in seconds that triggers a worker-lag check. |
| `WORKER_PING_STALE_SECONDS` | Worker ping age in seconds that makes the worker component stale. |
| `ATTACK_VERSION` | ATT&CK release version used by the project. |
| `NOTIFY_MIN_SEVERITY` | Minimum alert severity for notifications. |
| `NOTIFY_EMAIL_TO` | Comma-separated email recipients. Empty disables email. |
| `WEBHOOK_URL` | Optional webhook endpoint. Empty disables webhook delivery. |
| `WEBHOOK_SECRET` | Optional shared secret for webhook HMAC signatures. |
| `SITE_URL` | Base URL used to build alert links. |
| `EMAIL_BACKEND` | Django email backend. |
| `EMAIL_HOST` | SMTP host. |
| `EMAIL_PORT` | SMTP port. |
| `EMAIL_HOST_USER` | SMTP username. |
| `EMAIL_HOST_PASSWORD` | SMTP password. |
| `EMAIL_USE_TLS` | Whether SMTP uses TLS. |
| `DEFAULT_FROM_EMAIL` | Sender address used by email notifications. |
| `POSTGRES_DB` | PostgreSQL database name used by the database service. |
| `POSTGRES_USER` | PostgreSQL role used by the database service. |
| `POSTGRES_PASSWORD` | PostgreSQL password used by the database service. |

Keep `.env` local and do not commit it. The example file contains placeholders,
not working secrets.

## Create users and sources

Create a user and assign a role:

```sh
docker compose exec web python manage.py create_user <USERNAME> --role analyst
```

The command prompts for a password and validates it. Roles are `viewer`,
`analyst`, and `admin`. An admin role also sets Django staff status.

Create an ingest source:

```sh
docker compose exec web python manage.py create_source <SOURCE_NAME> linux_auth
```

The command prints the source credential once. Store it in the shipper's local
configuration and do not commit it.

## Backups

Create a PostgreSQL dump:

```sh
docker compose exec -T db \
  pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" > gridwatch.sql
```

Restore a dump:

```sh
docker compose exec -T db \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < gridwatch.sql
```

Take a backup before an upgrade or restore. Stop application services while
restoring if the database must not receive writes.

## Retention

The scheduled purge runs daily at 03:00 UTC. It deletes events older than
`EVENT_RETENTION_DAYS`.

Check the deletion count without changing data:

```sh
docker compose exec web python manage.py purge_events --dry-run
```

Run a purge with an explicit age:

```sh
docker compose exec web python manage.py purge_events --days 30
```

The command refuses a non-positive day count.

## Upgrading

1. Back up PostgreSQL.
2. Pull the updated repository files.
3. Rebuild and start the stack:

   ```sh
   docker compose up --build
   ```

4. Confirm that the migration service completes successfully.
5. Check `/health/` and `/health/deep/`.

## Production hardening checklist

- Set `DEBUG=False`.
- Set `SECURE_COOKIES=True` when serving over HTTPS.
- Put the application behind a TLS reverse proxy.
- Restrict database and Redis network access.
- Use strong, unique values for `SECRET_KEY`, database credentials, and SMTP
  credentials.
- Rotate source and device credentials.
- Keep source credentials out of the repository and logs.
- Set a retention period appropriate for the data and incident needs.
- Monitor `/health/deep/` from an external service.
- Keep database and Redis ports inaccessible from untrusted networks.
