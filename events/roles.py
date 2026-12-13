ROLE_PERMISSIONS = {
    "Viewer": [
        "events.view_event",
        "events.view_device",
        "events.view_alert",
        "events.view_case",
        "events.view_casenote",
    ],
    "Analyst": [
        "events.view_event",
        "events.view_device",
        "events.view_alert",
        "events.view_case",
        "events.view_casenote",
        "events.change_alert",
        "events.add_case",
        "events.change_case",
        "events.add_casenote",
        "events.export_report",
        "events.view_system_health",
    ],
    "Admin": [
        "events.view_event",
        "events.view_device",
        "events.view_alert",
        "events.change_alert",
        "events.view_auditlog",
        "events.add_case",
        "events.change_case",
        "events.add_casenote",
        "events.export_report",
        "events.view_case",
        "events.view_casenote",
        "events.view_system_health",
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
