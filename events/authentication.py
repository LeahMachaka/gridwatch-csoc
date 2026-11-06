import hashlib

from django.contrib.auth.models import AnonymousUser
from django.utils import timezone
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed

from events.models import Source


class SourceTokenAuthentication(BaseAuthentication):
    invalid_credentials_message = "Invalid source credentials."

    def authenticate(self, request):
        authorization = request.META.get("HTTP_AUTHORIZATION", "")
        parts = authorization.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise AuthenticationFailed(self.invalid_credentials_message)

        token_hash = hashlib.sha256(parts[1].encode("utf-8")).hexdigest()
        source = Source.objects.filter(
            token_hash=token_hash,
            is_active=True,
        ).first()
        if source is None:
            raise AuthenticationFailed(self.invalid_credentials_message)

        source.last_seen = timezone.now()
        source.save(update_fields=["last_seen"])
        return AnonymousUser(), source

    def authenticate_header(self, request):
        return "Bearer"
