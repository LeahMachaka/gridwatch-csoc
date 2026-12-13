from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("events", "0009_baseline_models"),
    ]

    operations = [
        migrations.AlterModelOptions(
            name="source",
            options={
                "permissions": [
                    ("view_system_health", "Can view system health"),
                ]
            },
        ),
        migrations.AddField(
            model_name="source",
            name="silent_after_seconds",
            field=models.PositiveIntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="source",
            name="health_status",
            field=models.CharField(
                choices=[("healthy", "Healthy"), ("silent", "Silent")],
                default="healthy",
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name="source",
            name="silent_since",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
