from rest_framework import serializers


class RecordSerializer(serializers.Serializer):
    message = serializers.CharField(
        required=True,
        allow_blank=False,
        max_length=8192,
    )
    host = serializers.CharField(required=False, max_length=255)
    timestamp = serializers.DateTimeField(required=False)

    def to_internal_value(self, data):
        if isinstance(data, dict) and "meta" in data:
            raise serializers.ValidationError(
                {"meta": "This field is not accepted."}
            )
        return super().to_internal_value(data)


class BatchSerializer(serializers.Serializer):
    events = serializers.ListField(
        child=RecordSerializer(),
        min_length=1,
        max_length=1000,
    )
