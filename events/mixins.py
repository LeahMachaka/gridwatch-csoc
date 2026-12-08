from django.contrib.auth.mixins import LoginRequiredMixin
from django.shortcuts import render


class RolePermissionMixin(LoginRequiredMixin):
    required_permissions = ()

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.is_superuser:
            if not all(
                request.user.has_perm(permission)
                for permission in self.required_permissions
            ):
                return render(request, "403.html", status=403)
        return super().dispatch(request, *args, **kwargs)
