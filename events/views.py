from rest_framework.response import Response
from rest_framework.views import APIView

from events.authentication import SourceTokenAuthentication
from events.ingest import enqueue_raw_events
from events.permissions import IsIngestSource
from events.serializers import BatchSerializer


class IngestView(APIView):
    authentication_classes = [SourceTokenAuthentication]
    permission_classes = [IsIngestSource]

    def post(self, request):
        payload = (
            {"events": request.data}
            if isinstance(request.data, list)
            else request.data
        )
        serializer = BatchSerializer(data=payload)
        serializer.is_valid(raise_exception=True)

        records = serializer.validated_data["events"]
        enqueue_raw_events(request.auth, records)
        return Response({"accepted": len(records)}, status=202)
