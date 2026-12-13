import logging

import redis
from django.conf import settings
from django.db import connection
from django.http import JsonResponse
from django.views.decorators.http import require_GET

from events.health import snapshot

logger = logging.getLogger(__name__)


@require_GET
def health(request):
    database_status = "ok"
    redis_status = "ok"

    try:
        connection.ensure_connection()
    except Exception:
        logger.exception("Database health check failed")
        database_status = "error"

    redis_client = None
    try:
        redis_client = redis.Redis.from_url(settings.REDIS_URL)
        redis_client.ping()
    except Exception:
        logger.exception("Redis health check failed")
        redis_status = "error"
    finally:
        if redis_client is not None:
            try:
                redis_client.close()
            except Exception:
                logger.exception("Redis client cleanup failed")
                redis_status = "error"

    status_code = (
        200 if database_status == "ok" and redis_status == "ok" else 503
    )
    return JsonResponse(
        {
            "status": "ok" if status_code == 200 else "error",
            "database": database_status,
            "redis": redis_status,
        },
        status=status_code,
    )


@require_GET
def deep_health(request):
    from django.utils import timezone

    data = snapshot(timezone.now())
    worker_ok = (
        data["worker_ping_age"] is not None
        and data["worker_ping_age"] <= settings.WORKER_PING_STALE_SECONDS
    )
    queue_ok = (
        data["queue_depth"] is not None
        and data["queue_depth"] < settings.QUEUE_BACKLOG_THRESHOLD
    )
    components = {
        "database": data["database_ok"],
        "redis": data["redis_ok"],
        "worker": worker_ok,
        "queue": queue_ok,
    }
    status_code = 200 if all(components.values()) else 503
    return JsonResponse(
        {
            "status": "ok" if status_code == 200 else "degraded",
            "components": components,
        },
        status=status_code,
    )
