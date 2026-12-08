from events.models import Alert


def navigation_counts(request):
    if request.user.is_authenticated and request.user.has_perm("events.view_alert"):
        return {
            "navigation_new_alert_count": Alert.objects.filter(
                status=Alert.Status.NEW
            ).count()
        }
    return {"navigation_new_alert_count": 0}
