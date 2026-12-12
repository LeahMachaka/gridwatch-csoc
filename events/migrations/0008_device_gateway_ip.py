from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("events", "0007_device"),
    ]

    operations = [
        migrations.AddField(
            model_name="device",
            name="gateway_ip",
            field=models.GenericIPAddressField(blank=True, null=True),
        ),
    ]
