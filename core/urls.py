from django.urls import path

from core.views import deep_health, health

urlpatterns = [
    path("health/", health, name="health"),
    path("health/deep/", deep_health, name="health-deep"),
]
