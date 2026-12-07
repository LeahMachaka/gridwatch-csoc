ROLE_PERMISSIONS = {
    "Viewer": [
        "events.view_event",
        "events.view_alert",
    ],
    "Analyst": [
        "events.view_event",
        "events.view_alert",
        "events.change_alert",
    ],
    "Admin": [
        "events.view_event",
        "events.view_alert",
        "events.change_alert",
        "events.view_auditlog",
    ],
}


def user_role(user):
    if not getattr(user, "is_authenticated", False):
        return None
    if user.is_superuser:
        return "Admin"

    group_names = set(user.groups.values_list("name", flat=True))
    for role in ("Admin", "Analyst", "Viewer"):
        if role in group_names:
            return role
    return None
