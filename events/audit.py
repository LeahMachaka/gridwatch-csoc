import logging

from events.models import AuditLog

logger = logging.getLogger(__name__)

LOGIN = "LOGIN"
LOGOUT = "LOGOUT"
LOGIN_FAILED = "LOGIN_FAILED"
ALERT_STATUS_CHANGED = "ALERT_STATUS_CHANGED"
ALERT_ASSIGNED = "ALERT_ASSIGNED"
CASE_CREATED = "CASE_CREATED"
CASE_NOTE_ADDED = "CASE_NOTE_ADDED"
CASE_STATUS_CHANGED = "CASE_STATUS_CHANGED"
CASE_ALERT_LINKED = "CASE_ALERT_LINKED"
CASE_ASSIGNED = "CASE_ASSIGNED"
CASE_CLOSED = "CASE_CLOSED"
REPORT_EXPORTED = "REPORT_EXPORTED"
USER_CREATED = "USER_CREATED"
DEVICE_CREATED = "DEVICE_CREATED"

_SENSITIVE_PARTS = ("password", "token", "secret")


def _sanitize(value):
    if isinstance(value, dict):
        return {
            key: _sanitize(item)
            for key, item in value.items()
            if not any(part in str(key).casefold() for part in _SENSITIVE_PARTS)
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    if isinstance(value, str) and len(value) > 500:
        return value[:500]
    return value


def audit_log(request, action, obj=None, **detail):
    try:
        user = getattr(request, "user", None) if request is not None else None
        if not getattr(user, "is_authenticated", False):
            user = None

        actor_username = ""
        if user is not None:
            actor_username = user.get_username()[:150]

        meta = getattr(request, "META", {}) if request is not None else {}
        ip_address = meta.get("REMOTE_ADDR") if isinstance(meta, dict) else None
        user_agent = meta.get("HTTP_USER_AGENT", "") if isinstance(meta, dict) else ""
        if not isinstance(user_agent, str):
            user_agent = str(user_agent)

        object_type = ""
        object_id = ""
        if obj is not None:
            model_meta = getattr(obj, "_meta", None)
            object_type = (
                getattr(model_meta, "label", obj.__class__.__name__)[:255]
            )
            object_pk = getattr(obj, "pk", None)
            if object_pk is not None:
                object_id = str(object_pk)[:255]

        AuditLog.objects.create(
            actor=user,
            actor_username=actor_username,
            action=str(action)[:64],
            object_type=object_type,
            object_id=object_id,
            detail=_sanitize(detail),
            ip_address=ip_address,
            user_agent=user_agent[:300],
        )
    except Exception:
        logger.exception("Could not write audit log entry for action %r", action)
