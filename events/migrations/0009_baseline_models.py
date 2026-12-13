from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("events", "0008_device_gateway_ip"),
    ]

    operations = [
        migrations.AlterField(
            model_name="source",
            name="source_type",
            field=models.CharField(
                choices=[
                    ("linux_auth", "Linux authentication"),
                    ("web_access", "Web access"),
                    ("windows_security", "Windows security"),
                    ("sysmon", "Sysmon"),
                    ("firewall", "Firewall"),
                    ("sensor", "Sensor"),
                    ("internal", "Internal"),
                ],
                max_length=32,
            ),
        ),
        migrations.AlterField(
            model_name="event",
            name="source_type",
            field=models.CharField(
                choices=[
                    ("linux_auth", "Linux authentication"),
                    ("web_access", "Web access"),
                    ("windows_security", "Windows security"),
                    ("sysmon", "Sysmon"),
                    ("firewall", "Firewall"),
                    ("sensor", "Sensor"),
                    ("internal", "Internal"),
                ],
                max_length=32,
            ),
        ),
        migrations.CreateModel(
            name="BaselineProfile",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("kind", models.CharField(max_length=64)),
                ("entity", models.CharField(max_length=255)),
                ("data", models.JSONField(default=dict)),
                ("sample_count", models.PositiveIntegerField(default=0)),
                ("computed_at", models.DateTimeField()),
            ],
            options={
                "unique_together": {("kind", "entity")},
            },
        ),
        migrations.CreateModel(
            name="ScanCheckpoint",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("name", models.CharField(max_length=64, unique=True)),
                ("last_id", models.BigIntegerField(default=0)),
            ],
        ),
    ]
