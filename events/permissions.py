from rest_framework.permissions import BasePermission

from events.models import Source


class IsIngestSource(BasePermission):
    def has_permission(self, request, view):
        return isinstance(request.auth, Source)
